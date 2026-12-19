use super::dag::{is_budget_exhausted, mark_blocked_descendants, ready_tasks_for_wave};
use super::evidence::EvidenceLedger;
use super::planner::{is_role_disabled, plan_and_merge_phase, select_effective_worker_roles};
use super::roles::spec_for_role;
pub use super::roles::{SwarmRunConfig, DEFAULT_MAX_CONCURRENT_WORKERS};
use super::synthesis::{
    build_final_report_md, init_or_load_mission, reset_in_progress, MissionRuntime,
    SwarmCredentialResolver,
};
use super::verifier_pass::{run_skeptic_verifier_pass, WorkerExecContext};
use super::worker_runner::{execute_swarm_worker, WorkerExecOutcome, WorkerTaskInput};
use crate::orchestrator::KillSwitchController;
use crate::provider_helpers::ensure_not_halted;
use crate::providers::routing::{load_admin_task_routing, resolve_routing_config};
use crate::AiError;
use chrono::Utc;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    SwarmBudgetConfig, SwarmMission, SwarmRole, SwarmStreamEvent, MAX_SWARM_PHASES,
};
use soclens_storage::{swarm_repo, swarm_v2_repo, StorageEngine};
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Execution options for [`run_or_resume_swarm_mission`].
#[derive(Clone, Default)]
pub struct SwarmExecutionOptions {
    pub existing_mission_id: Option<String>,
    pub budget: Option<SwarmBudgetConfig>,
    pub credential_resolver: Option<Arc<dyn SwarmCredentialResolver>>,
    pub event_sink: Option<mpsc::UnboundedSender<SwarmStreamEvent>>,
    pub initial_seq_id: Option<i64>,
    pub precreated_mission: Option<SwarmMission>,
}

impl fmt::Debug for SwarmExecutionOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwarmExecutionOptions")
            .field("existing_mission_id", &self.existing_mission_id)
            .field("budget", &self.budget)
            .field(
                "has_credential_resolver",
                &self.credential_resolver.is_some(),
            )
            .field("has_event_sink", &self.event_sink.is_some())
            .field("initial_seq_id", &self.initial_seq_id)
            .field("has_precreated_mission", &self.precreated_mission.is_some())
            .finish()
    }
}

struct WorkerHandlesGuard<T: 'static>(JoinSet<T>);
impl<T: 'static> Drop for WorkerHandlesGuard<T> {
    fn drop(&mut self) {
        self.0.abort_all();
    }
}

/// Atomically reserve one slot from the shared mission-wide tool-call budget.
pub(crate) fn claim_tool_slot(used: &AtomicUsize, limit: usize) -> bool {
    loop {
        let cur = used.load(Ordering::SeqCst);
        if cur >= limit {
            return false;
        }
        if used
            .compare_exchange_weak(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return true;
        }
    }
}

/// Execute a multi-agent SOCLens Swarm mission using the backwards-compatible v1 signature.
pub async fn run_swarm_mission(
    storage: &StorageEngine,
    kill_switch: &KillSwitchController,
    cancel_token: &CancellationToken,
    cfg: SwarmRunConfig,
    event_tx: Option<mpsc::UnboundedSender<SwarmStreamEvent>>,
) -> Result<SwarmMission, AiError> {
    let budget = SwarmBudgetConfig {
        max_phases: cfg.max_waves.clamp(1, MAX_SWARM_PHASES),
        ..Default::default()
    };
    let opts = SwarmExecutionOptions {
        budget: Some(budget),
        event_sink: event_tx,
        ..Default::default()
    };
    run_or_resume_swarm_mission(storage, kill_switch, cancel_token, cfg, opts).await
}

/// Execute a new or resumed multi-phase SOCLens Investigation Swarm mission.
pub async fn run_or_resume_swarm_mission(
    storage: &StorageEngine,
    kill_switch: &KillSwitchController,
    cancel_token: &CancellationToken,
    cfg: SwarmRunConfig,
    options: SwarmExecutionOptions,
) -> Result<SwarmMission, AiError> {
    if kill_switch.is_engaged() || cfg.policy.kill_switch_engaged {
        return Err(AiError::KillSwitchEngaged);
    }
    ensure_not_halted(kill_switch, cancel_token)?;
    let admin = load_admin_task_routing(&storage.pool).await;
    ensure_not_halted(kill_switch, cancel_token)?;
    let routing = resolve_routing_config(&cfg.settings, admin.as_ref());

    let mut rt = init_or_load_mission(storage, &cfg, &routing, &options).await?;
    let tools = Arc::new(AtomicUsize::new(rt.mission.usage.tool_calls_used));
    let ctx = WorkerExecContext {
        storage: storage.clone(),
        kill_switch: kill_switch.clone(),
        cancel_token: cancel_token.clone(),
        cfg,
        routing,
        workspace_id: rt.mission.workspace_id.clone(),
        tenant_id: rt.mission.tenant_id.clone(),
        mission_id: rt.mission.id.clone(),
        seed_wrapped: rt.seed_wrapped.clone(),
        ledger: Arc::new(Mutex::new(EvidenceLedger::default())),
        resolver: options.credential_resolver,
        event_sink: options.event_sink,
        tool_calls_used: Arc::clone(&tools),
        max_total_tool_calls: rt.budget.max_total_tool_calls,
    };
    let outcome = run_phases_loop(&ctx, &mut rt).await;
    finalize_mission(&ctx, &mut rt, &tools, outcome).await
}

async fn finalize_mission(
    ctx: &WorkerExecContext,
    rt: &mut MissionRuntime,
    tools: &AtomicUsize,
    outcome: Result<String, AiError>,
) -> Result<SwarmMission, AiError> {
    rt.sync(tools);
    rt.mission.updated_at = Utc::now();
    let mid = ctx.mission_id.clone();
    match outcome {
        Ok(sum) => {
            rt.mission.status = "completed".into();
            rt.mission.completed_at = Some(rt.mission.updated_at);
            rt.mission.final_report_md =
                build_final_report_md(&rt.mission, &rt.hyps, &rt.tasks, &sum);
            swarm_repo::upsert_mission(&ctx.storage.pool, &rt.mission).await?;
            let seq = ctx
                .emit(SwarmStreamEvent::MissionCompleted {
                    mission_id: mid,
                    status: "completed".into(),
                    summary: redact_secrets(&sum),
                })
                .await;
            rt.mission.last_seq_id = rt.mission.last_seq_id.max(seq);
            Ok(rt.mission.clone())
        }
        Err(AiError::CredentialsUnavailable(_)) => {
            reset_in_progress(&ctx.storage, &mut rt.tasks).await;
            rt.mission.status = "paused_checkpoint".into();
            let _ = swarm_repo::upsert_mission(&ctx.storage.pool, &rt.mission).await;
            let seq = ctx
                .emit(SwarmStreamEvent::MissionCompleted {
                    mission_id: mid,
                    status: "paused_checkpoint".into(),
                    summary: "Mission paused at checkpoint: credentials unavailable.".into(),
                })
                .await;
            rt.mission.last_seq_id = rt.mission.last_seq_id.max(seq);
            Ok(rt.mission.clone())
        }
        Err(err) => {
            let (st, msg) = match &err {
                AiError::KillSwitchEngaged => {
                    ("aborted", "Swarm aborted by AI Kill Switch.".into())
                }
                AiError::Cancelled => ("cancelled", "Swarm cancelled.".into()),
                other => ("error", redact_secrets(&other.to_string())),
            };
            rt.mission.status = st.into();
            let _ = swarm_repo::upsert_mission(&ctx.storage.pool, &rt.mission).await;
            ctx.emit(SwarmStreamEvent::MissionError {
                mission_id: mid,
                error: msg,
            })
            .await;
            Err(err)
        }
    }
}

async fn run_phases_loop(
    ctx: &WorkerExecContext,
    rt: &mut MissionRuntime,
) -> Result<String, AiError> {
    ensure_not_halted(&ctx.kill_switch, &ctx.cancel_token)?;
    let max_w = ctx.cfg.max_concurrent_workers.clamp(1, 8);
    let verifier_off = is_role_disabled(&ctx.cfg, SwarmRole::SkepticVerifier);
    let sem = Arc::new(Semaphore::new(max_w));
    if !rt.started_before {
        ctx.emit(SwarmStreamEvent::MissionStarted {
            mission_id: ctx.mission_id.clone(),
            title: rt.mission.title.clone(),
            coordinator_model: rt.mission.coordinator_model.clone(),
        })
        .await;
        let mut hs: Vec<&str> = select_effective_worker_roles(&ctx.cfg, &rt.clean_obj, max_w)
            .into_iter()
            .map(|r| spec_for_role(r).handle)
            .collect();
        if !verifier_off {
            hs.push("@skeptic-verifier");
        }
        let msg = format!(
            "Dispatched investigation for **{}** across {}.",
            rt.clean_obj,
            hs.join(", ")
        );
        ctx.post_board(
            "@coordinator",
            Some(SwarmRole::Coordinator),
            "brief",
            &msg,
            Vec::new(),
        )
        .await?;
    }

    let mut summary = String::new();
    let start = rt.mission.usage.phases_completed.saturating_add(1).max(1);
    for phase in start..=rt.budget.max_phases {
        ensure_not_halted(&ctx.kill_switch, &ctx.cancel_token)?;
        rt.sync(&ctx.tool_calls_used);
        if is_budget_exhausted(&rt.budget, &rt.mission.usage).is_some() {
            break;
        }
        rt.mission.phase_index = phase;
        ctx.emit(SwarmStreamEvent::PhaseStarted {
            mission_id: ctx.mission_id.clone(),
            phase_index: phase,
            max_phases: rt.budget.max_phases,
            label: format!("Phase {phase}"),
        })
        .await;

        let pending = rt
            .tasks
            .iter()
            .any(|t| t.phase_index <= phase && t.status == "pending");
        let planned = rt.tasks.iter().any(|t| t.phase_index == phase);
        if !pending
            && !planned
            && !plan_and_merge_phase(
                ctx,
                phase,
                rt.budget.max_phases,
                max_w,
                &rt.clean_obj,
                &rt.seed_ents,
                &rt.board,
                &mut rt.hyps,
                &mut rt.tasks,
                &mut rt.mission.usage.estimated_tokens_used,
                &mut summary,
            )
            .await?
        {
            break;
        }
        while !ready_tasks_for_wave(&rt.tasks).is_empty() {
            let ids: Vec<String> = ready_tasks_for_wave(&rt.tasks)
                .into_iter()
                .map(|t| t.id.clone())
                .collect();
            execute_ready_wave(ctx, rt, &sem, phase, &ids).await?;
            for bid in mark_blocked_descendants(&mut rt.tasks, Utc::now()) {
                if let Some(t) = rt.tasks.iter().find(|t| t.id == bid) {
                    swarm_v2_repo::upsert_task(&ctx.storage.pool, t).await?;
                    ctx.emit_task(t).await;
                }
            }
            rt.sync(&ctx.tool_calls_used);
            if is_budget_exhausted(&rt.budget, &rt.mission.usage).is_some() {
                break;
            }
        }
        if !verifier_off
            && !rt.verified.contains(&phase)
            && (!rt.board.is_empty() || !rt.hyps.is_empty())
        {
            ensure_not_halted(&ctx.kill_switch, &ctx.cancel_token)?;
            let vo = run_skeptic_verifier_pass(
                ctx,
                phase,
                &rt.board.join("\n\n"),
                &mut rt.hyps,
                &mut rt.workers,
            )
            .await?;
            rt.workers.push(vo.worker);
            rt.verified.insert(phase);
            rt.board
                .push(format!("[@skeptic-verifier]: {}", vo.summary));
            if !vo.summary.trim().is_empty() {
                summary = vo.summary;
            }
            rt.mission.usage.estimated_tokens_used = rt
                .mission
                .usage
                .estimated_tokens_used
                .saturating_add(vo.estimated_tokens);
        }
        rt.mission.usage.phases_completed = phase;
        rt.sync(&ctx.tool_calls_used);
        rt.mission.updated_at = Utc::now();
        swarm_repo::upsert_mission(&ctx.storage.pool, &rt.mission).await?;
    }
    Ok(if summary.trim().is_empty() {
        rt.board.join("\n")
    } else {
        summary
    })
}

async fn execute_ready_wave(
    ctx: &WorkerExecContext,
    rt: &mut MissionRuntime,
    sem: &Arc<Semaphore>,
    phase: usize,
    ready_ids: &[String],
) -> Result<(), AiError> {
    let bc = rt.board.join("\n\n");
    let mut guard: WorkerHandlesGuard<(String, Result<WorkerExecOutcome, AiError>)> =
        WorkerHandlesGuard(JoinSet::new());
    for tid in ready_ids {
        let Some(t) = rt.tasks.iter_mut().find(|t| &t.id == tid) else {
            continue;
        };
        let wid = format!("wrk_{}_{}", t.role.as_str(), Uuid::new_v4().simple());
        let cp = rt
            .workers
            .iter()
            .rev()
            .find(|w| w.task_id == t.id && w.status == "paused_checkpoint")
            .map(|w| w.checkpoint_messages_json.clone());
        (t.status, t.assigned_worker_id, t.updated_at) =
            ("in_progress".into(), Some(wid.clone()), Utc::now());
        let snap = t.clone();
        swarm_v2_repo::upsert_task(&ctx.storage.pool, &snap).await?;
        ctx.emit_task(&snap).await;

        let (sc, cc, bcc, idc) = (Arc::clone(sem), ctx.clone(), bc.clone(), snap.id.clone());
        guard.0.spawn(async move {
            let _p = tokio::select! {
                biased;
                _ = cc.kill_switch.wait_engaged() => return (idc, Err(AiError::KillSwitchEngaged)),
                _ = cc.cancel_token.cancelled() => return (idc, Err(cc.halt_err())),
                p = sc.acquire_owned() => match p { Ok(g) => g, Err(_) => return (idc, Err(AiError::Cancelled)) },
            };
            let inp = WorkerTaskInput {
                worker_id: wid, worker_name: snap.worker_name, task_id: snap.id, phase_index: snap.phase_index,
                role: snap.role, task_summary: snap.title, board_context: bcc,
                instruction: Some(snap.instruction), prior_checkpoint_json: cp,
            };
            (idc, execute_swarm_worker(&cc, inp).await)
        });
    }
    let ks_wait = ctx.kill_switch.wait_engaged();
    tokio::pin!(ks_wait);
    while let Some(joined) = tokio::select! {
        biased;
        _ = &mut ks_wait => return Err(AiError::KillSwitchEngaged),
        _ = ctx.cancel_token.cancelled() => return Err(ctx.halt_err()),
        item = guard.0.join_next() => item,
    } {
        let (tid, res) =
            joined.map_err(|e| AiError::Provider(format!("Swarm worker panicked: {e}")))?;
        let out = res?;
        ensure_not_halted(&ctx.kill_switch, &ctx.cancel_token)?;
        rt.mission.usage.estimated_tokens_used = rt
            .mission
            .usage
            .estimated_tokens_used
            .saturating_add(out.estimated_tokens);
        if let Some(t) = rt.tasks.iter_mut().find(|t| t.id == tid) {
            t.status = if out.worker.status == "error" {
                "failed"
            } else {
                "completed"
            }
            .into();
            t.result_summary = redact_secrets(&out.summary).chars().take(1_024).collect();
            t.updated_at = Utc::now();
            swarm_v2_repo::upsert_task(&ctx.storage.pool, t).await?;
            ctx.emit_task(t).await;
        }
        let author = if phase >= 2 {
            format!("{} (Wave {phase})", out.worker.name)
        } else {
            out.worker.name.clone()
        };
        ctx.post_board(
            &author,
            Some(out.worker.role),
            "finding",
            &out.summary,
            out.worker.evidence.clone(),
        )
        .await?;
        rt.board.push(format!("[{author}]: {}", out.summary));
        rt.workers.push(out.worker);
    }
    Ok(())
}
