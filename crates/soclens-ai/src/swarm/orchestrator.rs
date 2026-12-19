use super::evidence::EvidenceLedger;
use super::models::{
    resolve_swarm_ca_bundle, resolve_swarm_provider_api_key, validate_swarm_assignments,
};
use super::roles::{
    build_worker_chat_params, filter_tools_for_swarm_role, resolve_role_model,
    select_worker_roles_for_objective, spec_for_role,
};
pub use super::roles::{SwarmRunConfig, DEFAULT_MAX_CONCURRENT_WORKERS};
use crate::orchestrator::KillSwitchController;
use crate::prompt_safety::wrap_untrusted_data;
use crate::provider_helpers::{
    collect_bounded_llm_text, ensure_not_halted, MAX_INTERNAL_LLM_STREAM_BYTES,
};
use crate::providers::routing::{
    extract_json_object, load_admin_task_routing, resolve_routing_config, supports_native_tools,
};
use crate::providers::{
    is_keyless_loopback_openai, resolve_effective_provider, resolve_provider_base_url,
    stream_llm_completion_with_routing, LlmStreamRequest, NativeToolExecutor, StreamDelta,
    StreamDeltaTx, ToolLoopPolicy,
};
use crate::tool_exec::{build_native_tool_declarations, execute_native_tool};
use crate::triage::sanitize_untrusted_delimiters;
use crate::AiError;
use chrono::Utc;
use soclens_core::redaction::{redact_secrets, StreamingSecretRedactor};
use soclens_core::{
    AiTaskRoutingConfig, SwarmBoardEvent, SwarmEvidenceItem, SwarmMission, SwarmRole,
    SwarmStreamEvent, SwarmWorkerAssignment, SwarmWorkerState,
};
use soclens_storage::{swarm_repo, StorageEngine};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{mpsc, Mutex, Semaphore};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

type WorkerTaskHandle = tokio::task::JoinHandle<Result<(SwarmWorkerState, String), AiError>>;

struct WorkerHandlesGuard(std::collections::VecDeque<WorkerTaskHandle>);

impl Drop for WorkerHandlesGuard {
    fn drop(&mut self) {
        for h in self.0.drain(..) {
            h.abort();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn drain_swarm_wave_handles(
    storage: &StorageEngine,
    kill_switch: &KillSwitchController,
    cancel_token: &CancellationToken,
    mission: &mut SwarmMission,
    workspace_id: &str,
    eff_tenant: &str,
    event_tx: Option<&mpsc::UnboundedSender<SwarmStreamEvent>>,
    handles: Vec<WorkerTaskHandle>,
    wave_tag: Option<&str>,
    board_lines: &mut Vec<String>,
) -> Result<(), AiError> {
    let mut handles_guard = WorkerHandlesGuard(handles.into_iter().collect());
    let ks_wait = kill_switch.wait_engaged();
    tokio::pin!(ks_wait);
    while let Some(mut handle) = handles_guard.0.pop_front() {
        let joined = if kill_switch.is_engaged() || cancel_token.is_cancelled() {
            handle.abort();
            None
        } else {
            tokio::select! {
                biased;
                _ = &mut ks_wait => {
                    handle.abort();
                    None
                }
                _ = cancel_token.cancelled() => {
                    handle.abort();
                    None
                }
                res = &mut handle => Some(res),
            }
        };
        let Some(join_res) = joined else {
            for rest in handles_guard.0.drain(..) {
                rest.abort();
            }
            mission.status = "aborted".into();
            mission.updated_at = Utc::now();
            let _ = swarm_repo::upsert_mission(&storage.pool, mission).await;
            let err_msg = if kill_switch.is_engaged() {
                "Swarm aborted by AI Kill Switch.".to_string()
            } else {
                "Swarm cancelled.".to_string()
            };
            emit_event(
                event_tx,
                SwarmStreamEvent::MissionError {
                    mission_id: mission.id.clone(),
                    error: err_msg,
                },
            );
            return Err(if kill_switch.is_engaged() {
                AiError::KillSwitchEngaged
            } else {
                AiError::Cancelled
            });
        };
        match join_res {
            Ok(Ok((worker, summary))) => {
                ensure_not_halted(kill_switch, cancel_token)?;
                let author = match wave_tag {
                    Some(tag) => format!("{} ({tag})", worker.name),
                    None => worker.name.clone(),
                };
                let line_author = match wave_tag {
                    Some(tag) => format!("{} {tag}", worker.name),
                    None => worker.name.clone(),
                };
                let evt = SwarmBoardEvent {
                    id: format!("brd_{}", Uuid::new_v4().simple()),
                    mission_id: mission.id.clone(),
                    workspace_id: workspace_id.to_string(),
                    tenant_id: eff_tenant.to_string(),
                    author,
                    role: Some(worker.role),
                    event_kind: "finding".into(),
                    content: redact_secrets(&summary),
                    evidence: worker.evidence.clone(),
                    created_at: Utc::now(),
                };
                swarm_repo::append_board_event(&storage.pool, &evt).await?;
                emit_event(
                    event_tx,
                    SwarmStreamEvent::BoardPosted {
                        mission_id: mission.id.clone(),
                        event: evt,
                    },
                );
                board_lines.push(format!("[{line_author}]: {summary}"));
            }
            Ok(Err(e)) => return Err(e),
            Err(join_err) => {
                let label = wave_tag.map(|t| format!(" {t}")).unwrap_or_default();
                return Err(AiError::Provider(format!(
                    "Swarm{label} worker task failed: {join_err}"
                )));
            }
        }
    }
    Ok(())
}

fn emit_event(tx: Option<&mpsc::UnboundedSender<SwarmStreamEvent>>, evt: SwarmStreamEvent) {
    if let Some(sender) = tx {
        let _ = sender.send(evt);
    }
}

fn resolve_worker_target(
    cfg: &SwarmRunConfig,
    routing: &AiTaskRoutingConfig,
    role: SwarmRole,
) -> (String, String, String, Option<String>) {
    let assignment = cfg.worker_overrides.iter().find(|w| w.role == role);
    let provider = assignment
        .and_then(|w| w.provider.as_deref())
        .map(crate::providers::normalize_ai_provider_id)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| resolve_effective_provider(&cfg.settings, None));
    let model_id = assignment
        .and_then(|w| w.model_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            let role_model = resolve_role_model(role, routing);
            if !role_model.is_empty() {
                role_model
            } else {
                cfg.settings.llm_model.trim().to_string()
            }
        });
    let base_url = resolve_provider_base_url(&provider, &cfg.settings);
    let instruction = assignment
        .and_then(|w| w.instruction.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    (provider, model_id, base_url, instruction)
}

fn select_effective_worker_roles(
    cfg: &SwarmRunConfig,
    clean_obj: &str,
    max_workers: usize,
) -> Vec<SwarmRole> {
    let mut roles = select_worker_roles_for_objective(clean_obj, max_workers);
    for ov in &cfg.worker_overrides {
        if ov.enabled
            && !matches!(ov.role, SwarmRole::Coordinator | SwarmRole::SkepticVerifier)
            && !roles.contains(&ov.role)
        {
            roles.push(ov.role);
        }
    }
    roles.retain(|role| {
        !cfg.worker_overrides
            .iter()
            .any(|ov| ov.role == *role && !ov.enabled)
    });
    roles.truncate(max_workers.max(1));
    roles
}

#[allow(clippy::too_many_arguments)]
async fn execute_swarm_worker(
    storage: &StorageEngine,
    kill_switch: &KillSwitchController,
    cancel_token: &CancellationToken,
    cfg: &SwarmRunConfig,
    routing: &AiTaskRoutingConfig,
    role: SwarmRole,
    worker_id: String,
    board_context: &str,
    override_instruction: Option<&str>,
    ledger: &Arc<Mutex<EvidenceLedger>>,
) -> Result<(SwarmWorkerState, String), AiError> {
    if kill_switch.is_engaged() || cfg.policy.kill_switch_engaged {
        return Err(AiError::KillSwitchEngaged);
    }
    if cancel_token.is_cancelled() {
        return Err(AiError::Cancelled);
    }

    let spec = spec_for_role(role);
    let (prov, model_id, base_url, custom_instruction) = resolve_worker_target(cfg, routing, role);
    if let Some(accessible) = &cfg.accessible_models {
        let check = SwarmWorkerAssignment {
            role,
            name: None,
            provider: (!prov.is_empty()).then(|| prov.clone()),
            model_id: (!model_id.is_empty()).then(|| model_id.clone()),
            enabled: true,
            task_summary: None,
            instruction: None,
        };
        validate_swarm_assignments(&[check], accessible, &cfg.settings, &cfg.secrets)
            .map_err(AiError::Provider)?;
    }
    let started_timer = Instant::now();
    let now = Utc::now();
    let eff_tenant = if cfg.tenant_id.trim().is_empty() {
        "global".to_string()
    } else {
        cfg.tenant_id.trim().to_string()
    };

    let mut worker_params = build_worker_chat_params(cfg, role);
    worker_params.provider_override = (!prov.is_empty()).then(|| prov.clone());
    worker_params.model_override = (!model_id.is_empty()).then(|| model_id.clone());
    let allow_tools = spec.allow_tools && supports_native_tools(&model_id, routing);
    let tools = if allow_tools {
        filter_tools_for_swarm_role(
            role,
            build_native_tool_declarations(&worker_params, &cfg.effective_cfg),
        )
    } else {
        Vec::new()
    };

    let api_key = resolve_swarm_provider_api_key(&prov, &cfg.settings, &cfg.secrets);
    let has_llm = !prov.is_empty()
        && (!api_key.is_empty()
            || prov == "ollama"
            || is_keyless_loopback_openai(&prov, &base_url));

    let mut raw_output = String::new();
    let mut thinking_buf = String::new();
    let mut worker_status = "completed".to_string();
    let mut evidence_items: Vec<SwarmEvidenceItem> = Vec::new();

    if has_llm {
        let https_proxy = if routing.llm_bypass_proxy {
            None
        } else {
            cfg.settings
                .custom_fields
                .get("https_proxy")
                .cloned()
                .filter(|s| !s.trim().is_empty())
        };
        let verify_ssl = cfg.settings.effective_verify_ssl();
        let safe_obj = sanitize_untrusted_delimiters(&redact_secrets(&cfg.objective));
        let safe_board = sanitize_untrusted_delimiters(&redact_secrets(board_context));
        let prior_block = cfg
            .prior_context
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| {
                let safe_prior = sanitize_untrusted_delimiters(&redact_secrets(p));
                format!(
                    "\n{}",
                    wrap_untrusted_data("prior_chat_context", &safe_prior)
                )
            })
            .unwrap_or_default();
        let effective_instr = override_instruction.or(custom_instruction.as_deref());
        let guidance_block = effective_instr
            .map(|instr| {
                let safe_instr = sanitize_untrusted_delimiters(&redact_secrets(instr))
                    .replace("</coordinator_guidance>", "<\\/coordinator_guidance>");
                format!("\n<coordinator_guidance>\n{safe_instr}\n</coordinator_guidance>")
            })
            .unwrap_or_default();
        let user_prompt = format!(
            "Tenant: {eff_tenant}\nRole: {}\n{}\n{}{}{}",
            spec.handle,
            wrap_untrusted_data("swarm_objective", &safe_obj),
            wrap_untrusted_data("swarm_board", &safe_board),
            prior_block,
            guidance_block,
        );
        let req = LlmStreamRequest {
            provider: prov.clone(),
            base_url,
            api_key,
            model: model_id.clone(),
            system_prompt: spec.system_prompt.to_string(),
            user_prompt,
            history: Vec::new(),
            reasoning_effort: None,
            response_format: None,
            verify_ssl,
            ca_bundle: resolve_swarm_ca_bundle(&cfg.settings),
            https_proxy,
            tools: tools.clone(),
            session_key: None,
            directline_token_endpoint: None,
        };
        let tool_exec: Option<NativeToolExecutor> = if !tools.is_empty() {
            let st_c = storage.clone();
            let ks_c = kill_switch.clone();
            let wp_c = worker_params.clone();
            let ec_c = cfg.effective_cfg.clone();
            let ledger_c = Arc::clone(ledger);
            let ct_c = cancel_token.clone();
            Some(Box::new(move |t_name, args| {
                let st = st_c.clone();
                let ks = ks_c.clone();
                let wp = wp_c.clone();
                let ec = ec_c.clone();
                let lg = Arc::clone(&ledger_c);
                let ct = ct_c.clone();
                Box::pin(async move {
                    let cancelled_out = || crate::tool_exec::ToolExecutionOutput {
                        summary: "Cancelled on workspace lock".into(),
                        result_json: serde_json::json!({ "error": "Run cancelled" }),
                        status: "cancelled".into(),
                        matched_findings: Vec::new(),
                        sigma_card: None,
                        bisection_window: None,
                    };
                    if ct.is_cancelled() {
                        return cancelled_out();
                    }
                    let out = tokio::select! {
                        biased;
                        _ = ct.cancelled() => return cancelled_out(),
                        res = execute_native_tool(&st, &ks, &wp, &ec, &t_name, &args) => res,
                    };
                    let mut guard = lg.lock().await;
                    let _ = guard.record_tool_output(&t_name, &out.result_json.to_string(), 0.8);
                    out
                })
            }))
        } else {
            None
        };

        ensure_not_halted(kill_switch, cancel_token)?;
        const MAX_SWARM_WORKER_BUFFER_BYTES: usize = 2 * 1024 * 1024;
        fn append_capped(buf: &mut String, truncated: &mut bool, chunk: &str, cap: usize) {
            if *truncated || chunk.is_empty() {
                return;
            }
            if buf.len().saturating_add(chunk.len()) <= cap {
                buf.push_str(chunk);
            } else {
                *truncated = true;
            }
        }
        let (d_tx, mut d_rx) = mpsc::channel(256);
        let routing_c = routing.clone();
        struct InnerWorkerAbort(Option<tokio::task::JoinHandle<Result<(), AiError>>>);
        impl Drop for InnerWorkerAbort {
            fn drop(&mut self) {
                if let Some(h) = self.0.take() {
                    h.abort();
                }
            }
        }
        let mut handle_guard = InnerWorkerAbort(Some(tokio::spawn(async move {
            stream_llm_completion_with_routing(
                &req,
                &routing_c,
                StreamDeltaTx::Bounded(d_tx),
                tool_exec,
                ToolLoopPolicy::default(),
            )
            .await
        })));
        let ks_wait = kill_switch.wait_engaged();
        tokio::pin!(ks_wait);
        let mut redactor = StreamingSecretRedactor::default();
        let mut thinking_redactor = StreamingSecretRedactor::default();
        let mut output_truncated = false;
        let mut thinking_truncated = false;
        loop {
            tokio::select! {
                biased;
                _ = &mut ks_wait => {
                    if let Some(h) = handle_guard.0.take() {
                        h.abort();
                    }
                    return Err(AiError::KillSwitchEngaged);
                }
                _ = cancel_token.cancelled() => {
                    if let Some(h) = handle_guard.0.take() {
                        h.abort();
                    }
                    return Err(if kill_switch.is_engaged() {
                        AiError::KillSwitchEngaged
                    } else {
                        AiError::Cancelled
                    });
                }
                maybe_d = d_rx.recv() => {
                    let Some(delta) = maybe_d else { break; };
                    ensure_not_halted(kill_switch, cancel_token)?;
                    match delta {
                        StreamDelta::Token(tok) => {
                            let clean = redactor.push(&tok);
                            append_capped(&mut raw_output, &mut output_truncated, &clean, MAX_SWARM_WORKER_BUFFER_BYTES);
                        }
                        StreamDelta::Thinking(thought) => {
                            let clean = thinking_redactor.push(&thought);
                            append_capped(&mut thinking_buf, &mut thinking_truncated, &clean, MAX_SWARM_WORKER_BUFFER_BYTES);
                        }
                        _ => {}
                    }
                }
            }
        }
        append_capped(
            &mut raw_output,
            &mut output_truncated,
            &redactor.finish(),
            MAX_SWARM_WORKER_BUFFER_BYTES,
        );
        append_capped(
            &mut thinking_buf,
            &mut thinking_truncated,
            &thinking_redactor.finish(),
            MAX_SWARM_WORKER_BUFFER_BYTES,
        );
        if let Some(mut h) = handle_guard.0.take() {
            let join_res = tokio::select! {
                biased;
                _ = &mut ks_wait => {
                    h.abort();
                    return Err(AiError::KillSwitchEngaged);
                }
                _ = cancel_token.cancelled() => {
                    h.abort();
                    return Err(if kill_switch.is_engaged() {
                        AiError::KillSwitchEngaged
                    } else {
                        AiError::Cancelled
                    });
                }
                res = &mut h => res,
            };
            if let Ok(Err(e)) = join_res {
                if matches!(e, AiError::KillSwitchEngaged | AiError::Cancelled) {
                    return Err(e);
                }
                worker_status = "error".to_string();
                raw_output = format!(
                    "Worker `{}` error ({})",
                    spec.handle,
                    redact_secrets(&e.to_string())
                );
            }
        }
    } else {
        raw_output = format!(
            "[{}] Completed offline scoped analysis for tenant `{}` (tools_declared={}, model={}).",
            spec.handle,
            eff_tenant,
            tools.len(),
            model_id
        );
    }

    let ev_item = {
        let mut guard = ledger.lock().await;
        guard.record_tool_output(spec.handle, &raw_output, 0.75)
    };
    let compacted_summary = ev_item.summary.clone();
    evidence_items.push(ev_item);

    let elapsed_ms = u64::try_from(started_timer.elapsed().as_millis()).unwrap_or(u64::MAX);
    let thinking_text =
        (!thinking_buf.trim().is_empty()).then(|| redact_secrets(thinking_buf.trim()));
    let worker = SwarmWorkerState {
        id: worker_id,
        mission_id: cfg.mission_id.clone(),
        workspace_id: cfg.workspace_id.clone(),
        tenant_id: eff_tenant,
        role,
        name: spec.handle.to_string(),
        provider: (!prov.is_empty()).then_some(prov),
        model_id,
        status: worker_status,
        task_summary: redact_secrets(&cfg.objective).chars().take(240).collect(),
        output_summary: compacted_summary.clone(),
        evidence: evidence_items,
        started_at: now,
        updated_at: Utc::now(),
        completed_at: Some(Utc::now()),
        thinking_text,
        latency_ms: Some(elapsed_ms),
        bisection_window: None,
        ..Default::default()
    };
    if cancel_token.is_cancelled() {
        return Err(AiError::Cancelled);
    }
    swarm_repo::upsert_worker(&storage.pool, &worker).await?;
    Ok((worker, compacted_summary))
}

/// Execute a multi-agent SOCLens Swarm mission with bounded concurrency (`max_concurrent_workers`),
/// tenant isolation, turned-on plugin gating, Evidence Ledger compaction, and immediate Kill Switch abort.
pub async fn run_swarm_mission(
    storage: &StorageEngine,
    kill_switch: &KillSwitchController,
    cancel_token: &CancellationToken,
    cfg: SwarmRunConfig,
    event_tx: Option<mpsc::UnboundedSender<SwarmStreamEvent>>,
) -> Result<SwarmMission, AiError> {
    if kill_switch.is_engaged() || cfg.policy.kill_switch_engaged {
        return Err(AiError::KillSwitchEngaged);
    }
    if cancel_token.is_cancelled() {
        return Err(AiError::Cancelled);
    }

    let admin_routing = load_admin_task_routing(&storage.pool).await;
    let routing = resolve_routing_config(&cfg.settings, admin_routing.as_ref());
    let (_, coord_model, _, _) = resolve_worker_target(&cfg, &routing, SwarmRole::Coordinator);
    let eff_tenant = if cfg.tenant_id.trim().is_empty() {
        "global".to_string()
    } else {
        cfg.tenant_id.trim().to_string()
    };
    let clean_title = redact_secrets(&cfg.title);
    let clean_obj = redact_secrets(&cfg.objective);
    let now = Utc::now();

    let mut mission = SwarmMission {
        id: cfg.mission_id.clone(),
        workspace_id: cfg.workspace_id.clone(),
        tenant_id: eff_tenant.clone(),
        scope_type: cfg.scope_type.clone(),
        scope_id: cfg.scope_id.clone(),
        sub_id: cfg.sub_id.clone(),
        title: clean_title.clone(),
        objective: clean_obj.clone(),
        status: "running".into(),
        coordinator_model: coord_model.clone(),
        created_by: redact_secrets(&cfg.created_by),
        created_at: now,
        updated_at: now,
        completed_at: None,
        ..Default::default()
    };
    swarm_repo::upsert_mission(&storage.pool, &mission).await?;
    emit_event(
        event_tx.as_ref(),
        SwarmStreamEvent::MissionStarted {
            mission_id: mission.id.clone(),
            title: clean_title,
            coordinator_model: coord_model,
        },
    );

    let max_workers = cfg.max_concurrent_workers.clamp(1, 8);
    let roles = select_effective_worker_roles(&cfg, &clean_obj, max_workers);
    let verifier_disabled = cfg
        .worker_overrides
        .iter()
        .any(|w| w.role == SwarmRole::SkepticVerifier && !w.enabled);
    let mut assigned_handles: Vec<&str> = roles.iter().map(|r| spec_for_role(*r).handle).collect();
    if !verifier_disabled {
        assigned_handles.push("@skeptic-verifier");
    }
    let brief_evt = SwarmBoardEvent {
        id: format!("brd_{}", Uuid::new_v4().simple()),
        mission_id: mission.id.clone(),
        workspace_id: cfg.workspace_id.clone(),
        tenant_id: eff_tenant.clone(),
        author: "@coordinator".to_string(),
        role: Some(SwarmRole::Coordinator),
        event_kind: "brief".to_string(),
        content: redact_secrets(&format!(
            "Dispatched investigation for **{}** across {}.",
            clean_obj,
            assigned_handles.join(", ")
        )),
        evidence: Vec::new(),
        created_at: Utc::now(),
    };
    swarm_repo::append_board_event(&storage.pool, &brief_evt).await?;
    emit_event(
        event_tx.as_ref(),
        SwarmStreamEvent::BoardPosted {
            mission_id: mission.id.clone(),
            event: brief_evt,
        },
    );

    if kill_switch.is_engaged() {
        return Err(AiError::KillSwitchEngaged);
    }
    if cancel_token.is_cancelled() {
        return Err(AiError::Cancelled);
    }
    let sem = Arc::new(Semaphore::new(max_workers));
    let ledger = Arc::new(Mutex::new(EvidenceLedger::default()));

    let mut handles = Vec::with_capacity(roles.len());
    for role in roles {
        let permit = Arc::clone(&sem);
        let st = storage.clone();
        let ks = kill_switch.clone();
        let ct = cancel_token.clone();
        let cfg_c = cfg.clone();
        let rt_c = routing.clone();
        let lg_c = Arc::clone(&ledger);
        let tx_c = event_tx.clone();
        let spec = spec_for_role(role);
        let (worker_prov, model_id, _, _) = resolve_worker_target(&cfg, &routing, role);
        let worker_id = format!("wrk_{}_{}", role.as_str(), Uuid::new_v4().simple());
        emit_event(
            event_tx.as_ref(),
            SwarmStreamEvent::WorkerSpawned {
                mission_id: mission.id.clone(),
                worker_id: worker_id.clone(),
                role,
                name: spec.handle.to_string(),
                provider: (!worker_prov.is_empty()).then_some(worker_prov),
                model_id,
            },
        );
        handles.push(tokio::spawn(async move {
            let _guard = permit.acquire().await.map_err(|_| AiError::Cancelled)?;
            let (worker, summary) = execute_swarm_worker(
                &st, &ks, &ct, &cfg_c, &rt_c, role, worker_id, "", None, &lg_c,
            )
            .await?;
            emit_event(
                tx_c.as_ref(),
                SwarmStreamEvent::WorkerProgress {
                    mission_id: cfg_c.mission_id.clone(),
                    worker_id: worker.id.clone(),
                    status: worker.status.clone(),
                    summary: redact_secrets(&summary),
                    provider: worker.provider.clone(),
                    model_id: Some(worker.model_id.clone()),
                    thinking_delta: worker.thinking_text.clone(),
                    latency_ms: worker.latency_ms,
                },
            );
            Ok::<(SwarmWorkerState, String), AiError>((worker, summary))
        }));
    }

    let mut board_lines = Vec::new();
    drain_swarm_wave_handles(
        storage,
        kill_switch,
        cancel_token,
        &mut mission,
        &cfg.workspace_id,
        &eff_tenant,
        event_tx.as_ref(),
        handles,
        None,
        &mut board_lines,
    )
    .await?;

    // Wave 2: @coordinator pivot evaluation when Wave 1 uncovered new leads.
    if cfg.max_waves.clamp(1, 3) >= 2 && !board_lines.is_empty() {
        let wave1_board_ctx = board_lines.join("\n\n");
        if let Some((rationale, followups)) = evaluate_coordinator_wave2_pivot(
            &cfg,
            &routing,
            &wave1_board_ctx,
            max_workers,
            cancel_token,
            kill_switch,
        )
        .await?
        {
            ensure_not_halted(kill_switch, cancel_token)?;
            let pivot_evt = SwarmBoardEvent {
                id: format!("brd_{}", Uuid::new_v4().simple()),
                mission_id: mission.id.clone(),
                workspace_id: cfg.workspace_id.clone(),
                tenant_id: eff_tenant.clone(),
                author: "@coordinator".to_string(),
                role: Some(SwarmRole::Coordinator),
                event_kind: "pivot_plan".into(),
                content: redact_secrets(&format!(
                    "Wave 2 Pivot: {} ({} targeted follow-up(s))",
                    rationale,
                    followups.len()
                )),
                evidence: Vec::new(),
                created_at: Utc::now(),
            };
            swarm_repo::append_board_event(&storage.pool, &pivot_evt).await?;
            emit_event(
                event_tx.as_ref(),
                SwarmStreamEvent::BoardPosted {
                    mission_id: mission.id.clone(),
                    event: pivot_evt,
                },
            );
            ensure_not_halted(kill_switch, cancel_token)?;

            let mut w2_handles = Vec::with_capacity(followups.len());
            for (role, instr) in followups {
                let permit = Arc::clone(&sem);
                let st = storage.clone();
                let ks = kill_switch.clone();
                let ct = cancel_token.clone();
                let cfg_c = cfg.clone();
                let rt_c = routing.clone();
                let lg_c = Arc::clone(&ledger);
                let tx_c = event_tx.clone();
                let board_c = wave1_board_ctx.clone();
                let spec = spec_for_role(role);
                let (worker_prov, model_id, _, _) = resolve_worker_target(&cfg, &routing, role);
                let worker_id = format!("wrk_{}_{}", role.as_str(), Uuid::new_v4().simple());
                emit_event(
                    event_tx.as_ref(),
                    SwarmStreamEvent::WorkerSpawned {
                        mission_id: mission.id.clone(),
                        worker_id: worker_id.clone(),
                        role,
                        name: format!("{} (Wave 2)", spec.handle),
                        provider: (!worker_prov.is_empty()).then_some(worker_prov),
                        model_id,
                    },
                );
                w2_handles.push(tokio::spawn(async move {
                    let _guard = permit.acquire().await.map_err(|_| AiError::Cancelled)?;
                    let (worker, summary) = execute_swarm_worker(
                        &st,
                        &ks,
                        &ct,
                        &cfg_c,
                        &rt_c,
                        role,
                        worker_id,
                        &board_c,
                        Some(&instr),
                        &lg_c,
                    )
                    .await?;
                    emit_event(
                        tx_c.as_ref(),
                        SwarmStreamEvent::WorkerProgress {
                            mission_id: cfg_c.mission_id.clone(),
                            worker_id: worker.id.clone(),
                            status: worker.status.clone(),
                            summary: redact_secrets(&summary),
                            provider: worker.provider.clone(),
                            model_id: Some(worker.model_id.clone()),
                            thinking_delta: worker.thinking_text.clone(),
                            latency_ms: worker.latency_ms,
                        },
                    );
                    Ok::<(SwarmWorkerState, String), AiError>((worker, summary))
                }));
            }
            drain_swarm_wave_handles(
                storage,
                kill_switch,
                cancel_token,
                &mut mission,
                &cfg.workspace_id,
                &eff_tenant,
                event_tx.as_ref(),
                w2_handles,
                Some("Wave 2"),
                &mut board_lines,
            )
            .await?;
        }
    }

    // Run @skeptic-verifier (tools = []) to verify worker findings unless explicitly disabled.
    if kill_switch.is_engaged() {
        return Err(AiError::KillSwitchEngaged);
    }
    if cancel_token.is_cancelled() {
        return Err(AiError::Cancelled);
    }
    let final_summary = if verifier_disabled {
        board_lines.join("\n")
    } else {
        let board_ctx = board_lines.join("\n\n");
        let verifier_id = format!(
            "wrk_{}_{}",
            SwarmRole::SkepticVerifier.as_str(),
            Uuid::new_v4().simple()
        );
        let verifier_spec = spec_for_role(SwarmRole::SkepticVerifier);
        let (v_prov, v_model, _, _) =
            resolve_worker_target(&cfg, &routing, SwarmRole::SkepticVerifier);
        emit_event(
            event_tx.as_ref(),
            SwarmStreamEvent::WorkerSpawned {
                mission_id: mission.id.clone(),
                worker_id: verifier_id.clone(),
                role: SwarmRole::SkepticVerifier,
                name: verifier_spec.handle.to_string(),
                provider: (!v_prov.is_empty()).then_some(v_prov),
                model_id: v_model,
            },
        );
        let (verifier, verifier_summary) = execute_swarm_worker(
            storage,
            kill_switch,
            cancel_token,
            &cfg,
            &routing,
            SwarmRole::SkepticVerifier,
            verifier_id,
            &board_ctx,
            None,
            &ledger,
        )
        .await?;
        emit_event(
            event_tx.as_ref(),
            SwarmStreamEvent::WorkerProgress {
                mission_id: mission.id.clone(),
                worker_id: verifier.id.clone(),
                status: verifier.status.clone(),
                summary: redact_secrets(&verifier_summary),
                provider: verifier.provider.clone(),
                model_id: Some(verifier.model_id.clone()),
                thinking_delta: verifier.thinking_text.clone(),
                latency_ms: verifier.latency_ms,
            },
        );
        let verify_evt = SwarmBoardEvent {
            id: format!("brd_{}", Uuid::new_v4().simple()),
            mission_id: mission.id.clone(),
            workspace_id: cfg.workspace_id.clone(),
            tenant_id: eff_tenant.clone(),
            author: verifier.name.clone(),
            role: Some(SwarmRole::SkepticVerifier),
            event_kind: "verification".into(),
            content: redact_secrets(&verifier_summary),
            evidence: verifier.evidence.clone(),
            created_at: Utc::now(),
        };
        swarm_repo::append_board_event(&storage.pool, &verify_evt).await?;
        emit_event(
            event_tx.as_ref(),
            SwarmStreamEvent::BoardPosted {
                mission_id: mission.id.clone(),
                event: verify_evt,
            },
        );
        verifier_summary
    };

    if kill_switch.is_engaged() {
        return Err(AiError::KillSwitchEngaged);
    }
    if cancel_token.is_cancelled() {
        return Err(AiError::Cancelled);
    }
    mission.status = "completed".into();
    mission.updated_at = Utc::now();
    mission.completed_at = Some(Utc::now());
    swarm_repo::upsert_mission(&storage.pool, &mission).await?;
    emit_event(
        event_tx.as_ref(),
        SwarmStreamEvent::MissionCompleted {
            mission_id: mission.id.clone(),
            status: mission.status.clone(),
            summary: redact_secrets(&final_summary),
        },
    );
    Ok(mission)
}

#[derive(Debug, serde::Deserialize)]
struct CoordinatorPivotFollowup {
    role: String,
    instruction: String,
}

#[derive(Debug, serde::Deserialize)]
struct CoordinatorPivotDecision {
    #[serde(default)]
    needs_pivot: bool,
    #[serde(default)]
    rationale: String,
    #[serde(default)]
    followups: Vec<CoordinatorPivotFollowup>,
}

fn parse_pivot_role(raw: &str) -> Option<SwarmRole> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "siem_hunter" | "@siem-hunter" | "siem-hunter" => Some(SwarmRole::SiemHunter),
        "edr_forensics" | "@edr-forensics" | "edr-forensics" => Some(SwarmRole::EdrForensics),
        "ti_osint" | "@ti-osint" | "ti-osint" => Some(SwarmRole::TiOsint),
        "cloud_saas" | "@cloud-saas" | "cloud-saas" => Some(SwarmRole::CloudSaas),
        "sigma_engineer" | "@sigma-engineer" | "sigma-engineer" => Some(SwarmRole::SigmaEngineer),
        _ => None,
    }
}

async fn evaluate_coordinator_wave2_pivot(
    cfg: &SwarmRunConfig,
    routing: &AiTaskRoutingConfig,
    wave1_board: &str,
    max_workers: usize,
    cancel_token: &CancellationToken,
    kill_switch: &KillSwitchController,
) -> Result<Option<(String, Vec<(SwarmRole, String)>)>, AiError> {
    if kill_switch.is_engaged() || cfg.policy.kill_switch_engaged {
        return Err(AiError::KillSwitchEngaged);
    }
    if cancel_token.is_cancelled() {
        return Err(AiError::Cancelled);
    }
    let (prov, model_id, base_url, _) = resolve_worker_target(cfg, routing, SwarmRole::Coordinator);
    let api_key = resolve_swarm_provider_api_key(&prov, &cfg.settings, &cfg.secrets);
    let has_llm = !prov.is_empty()
        && (!api_key.is_empty()
            || prov == "ollama"
            || is_keyless_loopback_openai(&prov, &base_url));
    if !has_llm || model_id.trim().is_empty() {
        return Ok(None);
    }

    let safe_obj = sanitize_untrusted_delimiters(&redact_secrets(&cfg.objective));
    let safe_board = sanitize_untrusted_delimiters(&redact_secrets(wave1_board));
    let prior_block = cfg
        .prior_context
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|p| {
            format!(
                "\n{}",
                wrap_untrusted_data(
                    "prior_chat_context",
                    &sanitize_untrusted_delimiters(&redact_secrets(p))
                )
            )
        })
        .unwrap_or_default();
    let user_prompt = format!(
        "Evaluate Wave 1 findings and decide if a targeted Wave 2 specialist pivot is needed.\n\
         Return ONLY JSON: {{\"needs_pivot\": bool, \"rationale\": \"...\", \"followups\": [{{\"role\": \"edr_forensics|siem_hunter|cloud_saas|ti_osint|sigma_engineer\", \"instruction\": \"...\"}}]}}.\n\
         {}\n{}{}",
        wrap_untrusted_data("swarm_objective", &safe_obj),
        wrap_untrusted_data("swarm_board", &safe_board),
        prior_block
    );
    let req = LlmStreamRequest {
        provider: prov,
        base_url,
        api_key,
        model: model_id,
        system_prompt: spec_for_role(SwarmRole::Coordinator)
            .system_prompt
            .to_string(),
        user_prompt,
        history: Vec::new(),
        reasoning_effort: None,
        response_format: None,
        verify_ssl: cfg.settings.effective_verify_ssl(),
        ca_bundle: resolve_swarm_ca_bundle(&cfg.settings),
        https_proxy: if routing.llm_bypass_proxy {
            None
        } else {
            cfg.settings
                .custom_fields
                .get("https_proxy")
                .cloned()
                .filter(|s| !s.trim().is_empty())
        },
        tools: Vec::new(),
        session_key: None,
        directline_token_endpoint: None,
    };

    let Some(raw) = collect_bounded_llm_text(
        req,
        routing.clone(),
        std::time::Duration::from_secs(20),
        MAX_INTERNAL_LLM_STREAM_BYTES,
        cancel_token,
        kill_switch,
    )
    .await?
    else {
        return Ok(None);
    };
    let Some(json_str) = extract_json_object(&raw) else {
        return Ok(None);
    };
    let Ok(decision) = serde_json::from_str::<CoordinatorPivotDecision>(&json_str) else {
        return Ok(None);
    };
    if !decision.needs_pivot || decision.followups.is_empty() {
        return Ok(None);
    }
    let followups: Vec<(SwarmRole, String)> = decision
        .followups
        .into_iter()
        .filter_map(|f| {
            let role = parse_pivot_role(&f.role)?;
            let instr = sanitize_untrusted_delimiters(&redact_secrets(f.instruction.trim()));
            (!instr.is_empty()).then_some((role, instr))
        })
        .take(max_workers.clamp(1, 8))
        .collect();
    if followups.is_empty() {
        return Ok(None);
    }
    let rationale = sanitize_untrusted_delimiters(&redact_secrets(decision.rationale.trim()));
    Ok(Some((rationale, followups)))
}
