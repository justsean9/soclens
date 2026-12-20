use super::compaction::{
    execute_read_swarm_artifact_tool, persist_and_summarize_tool_output, SwarmArtifactContext,
};
use super::dag::{validate_tool_call_against_allowlist, READ_SWARM_ARTIFACT_TOOL};
use super::evidence::SwarmEvidenceMetadata;
use super::models::validate_swarm_assignments;
use super::orchestrator::claim_tool_slot;
use super::planner::build_worker_prompt;
use super::roles::{build_worker_chat_params, filter_tools_for_swarm_role, spec_for_role};
use super::synthesis::{
    build_llm_request, has_worker_llm, provider_secret_slot, resolve_provider_api_key,
    resolve_worker_target,
};
use super::verifier_pass::{
    build_compactor, checkpoint_to_history, drain_steer, push_cap, status_out, WorkerExecContext,
};
use crate::provider_helpers::ensure_not_halted;
use crate::providers::routing::{estimate_prompt_tokens, supports_native_tools};
use crate::providers::{
    stream_llm_completion_with_options, LlmStreamRequest, NativeToolExecutor, StreamDelta,
    StreamDeltaTx, StreamExecutionOptions, ToolLoopPolicy, MAX_SWARM_TOOL_STEPS,
};
use crate::tool_exec::{
    build_native_tool_declarations_with_rf_capabilities, execute_native_tool_with_scope,
    load_cached_rf_capabilities, ToolExecutionOutput, ToolTenantScope,
};
use crate::AiError;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use soclens_core::redaction::{redact_secrets, StreamingSecretRedactor};
use soclens_core::{
    SwarmEvidenceItem, SwarmRole, SwarmStreamEvent, SwarmWorkerAssignment, SwarmWorkerState,
    ToolTrace,
};
use soclens_storage::swarm_repo;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroize;

const PROGRESS_THROTTLE: Duration = Duration::from_millis(250);

struct AbortHandle(Option<tokio::task::JoinHandle<Result<(), AiError>>>);
impl Drop for AbortHandle {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

fn zeroize_secrets_map(map: &mut std::collections::HashMap<String, String>) {
    for (mut k, mut v) in map.drain() {
        k.zeroize();
        v.zeroize();
    }
}

struct ZeroizeParams(crate::orchestrator::ChatTurnParams);
impl std::ops::Deref for ZeroizeParams {
    type Target = crate::orchestrator::ChatTurnParams;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for ZeroizeParams {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for ZeroizeParams {
    fn drop(&mut self) {
        zeroize_secrets_map(&mut self.0.secrets);
    }
}

pub(crate) struct WorkerTaskInput {
    pub worker_id: String,
    pub worker_name: String,
    pub task_id: String,
    pub phase_index: usize,
    pub role: SwarmRole,
    pub task_summary: String,
    pub board_context: String,
    pub instruction: Option<String>,
    pub prior_checkpoint_json: Option<String>,
}

pub(crate) struct WorkerExecOutcome {
    pub worker: SwarmWorkerState,
    pub summary: String,
    pub raw_output: String,
    pub estimated_tokens: usize,
}

#[derive(Clone)]
struct ToolShared {
    ev: Arc<Mutex<Vec<SwarmEvidenceItem>>>,
    bis: Arc<Mutex<Option<String>>>,
    steer: Arc<Mutex<Option<DateTime<Utc>>>>,
    cerr: Arc<Mutex<Option<String>>>,
    cancel: CancellationToken,
}

#[allow(clippy::too_many_arguments)]
async fn run_tool_call(
    ctx: WorkerExecContext,
    prov: String,
    role: SwarmRole,
    wid: String,
    decl: Vec<Value>,
    sh: ToolShared,
    name: String,
    args: Value,
) -> ToolExecutionOutput {
    if ctx.kill_switch.is_engaged() || sh.cancel.is_cancelled() {
        return status_out("cancelled", "Run cancelled");
    }
    if let Err(e) = validate_tool_call_against_allowlist(role, &name, &decl, &args) {
        return status_out("blocked", &e.to_string());
    }
    let mut wp = ZeroizeParams(build_worker_chat_params(&ctx.cfg, role));
    wp.tenant_id = ctx.tenant_id.clone();
    let tool_scope =
        match ToolTenantScope::from_canonical_scope_and_tenant(&ctx.cfg.scope_type, &ctx.tenant_id)
        {
            Ok(s) => s,
            Err(e) => return status_out("blocked", &e),
        };
    if name == READ_SWARM_ARTIFACT_TOOL {
        zeroize_secrets_map(&mut wp.secrets);
    }
    if let Some(res) = &ctx.resolver {
        zeroize_secrets_map(&mut wp.secrets);
        let kr = resolve_provider_api_key(
            &prov,
            &ctx.cfg.settings,
            &ctx.cfg.secrets,
            Some(res.as_ref()),
        )
        .await;
        if let Err(AiError::CredentialsUnavailable(m)) = kr {
            *sh.cerr.lock().await = Some(m.clone());
            sh.cancel.cancel();
            return status_out("error", &m);
        }
        let local = name == READ_SWARM_ARTIFACT_TOOL
            || name.starts_with("local_")
            || matches!(name.as_str(), "ioc_extract" | "spl_readonly_guard")
            || name.starts_with("sigma_");
        if !local {
            for k in ctx.cfg.secrets.keys() {
                if let Ok(v) = res.resolve(k).await {
                    wp.secrets.insert(k.clone(), v.as_str().into());
                }
            }
        }
    }
    if !claim_tool_slot(&ctx.tool_calls_used, ctx.max_total_tool_calls) {
        return status_out("blocked", "Mission tool call budget exhausted.");
    }
    let ac = SwarmArtifactContext {
        mission_id: ctx.mission_id.clone(),
        workspace_id: ctx.workspace_id.clone(),
        tenant_id: ctx.tenant_id.clone(),
        worker_id: wid,
        actor: ctx.cfg.created_by.clone(),
    };
    let mut out = if name == READ_SWARM_ARTIFACT_TOOL {
        execute_read_swarm_artifact_tool(&ctx.storage, &ac, &args)
            .await
            .unwrap_or_else(|e| status_out("blocked", &e.to_string()))
    } else {
        tokio::select! {
            biased;
            _ = ctx.kill_switch.wait_engaged() => status_out("cancelled", "AI Kill Switch engaged"),
            _ = sh.cancel.cancelled() => status_out("cancelled", "Run cancelled"),
            r = execute_native_tool_with_scope(&ctx.storage, &ctx.kill_switch, &wp, &ctx.cfg.effective_cfg, &tool_scope, &name, &args) => r,
        }
    };
    drop(wp);
    if let Some(ref w) = out.bisection_window {
        *sh.bis.lock().await = Some(w.clone());
    }
    let raw = out.result_json.to_string();
    let mut art_id = None;
    if out.status == "ok" && name != READ_SWARM_ARTIFACT_TOOL {
        if let Ok(p) = persist_and_summarize_tool_output(
            &ctx.storage,
            &ac,
            &name,
            &raw,
            out.bisection_window.as_deref(),
        )
        .await
        {
            if p.offloaded {
                art_id = p.artifact_id.clone();
                out.result_json = json!({"artifact_id": p.artifact_id, "offloaded": true, "summary": p.prompt_text});
            }
        }
    }
    let meta = SwarmEvidenceMetadata {
        verdict: None,
        bisection_window: out.bisection_window.clone(),
        artifact_id: art_id,
    };
    let item = ctx
        .ledger
        .lock()
        .await
        .record_tool_output_with_metadata(&name, &raw, 0.8, meta);
    sh.ev.lock().await.push(item);
    let steer = drain_steer(&ctx, role, &mut *sh.steer.lock().await).await;
    if let Some(sb) = steer {
        if let Value::Object(m) = &mut out.result_json {
            m.insert("analyst_steer".into(), Value::String(sb));
        } else {
            let prev = std::mem::replace(&mut out.result_json, Value::Null);
            out.result_json = json!({"result": prev, "analyst_steer": sb});
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn drive_stream(
    ctx: &WorkerExecContext,
    w: &mut SwarmWorkerState,
    req: LlmStreamRequest,
    exec: Option<NativeToolExecutor>,
    pol: ToolLoopPolicy,
    opts: StreamExecutionOptions,
    cp: &Arc<Mutex<String>>,
    cerr: &Arc<Mutex<Option<String>>>,
) -> Result<(String, String), AiError> {
    ensure_not_halted(&ctx.kill_switch, &ctx.cancel_token)?;
    let (tx, mut rx) = mpsc::channel(256);
    let (rt_c, p_copy) = (ctx.routing.clone(), req.user_prompt.clone());
    let mut guard = AbortHandle(Some(tokio::spawn(async move {
        stream_llm_completion_with_options(&req, &rt_c, StreamDeltaTx::Bounded(tx), exec, pol, opts)
            .await
    })));
    let ks_wait = ctx.kill_switch.wait_engaged();
    tokio::pin!(ks_wait);
    let (mut out, mut think, mut to, mut tt) = (String::new(), String::new(), false, false);
    let (mut ro, mut rt) = (
        StreamingSecretRedactor::default(),
        StreamingSecretRedactor::default(),
    );
    let (mut flushed, mut dirty, mut halted) = (Instant::now(), false, None);
    loop {
        tokio::select! {
            biased;
            _ = &mut ks_wait => { halted = Some(AiError::KillSwitchEngaged); break; }
            _ = ctx.cancel_token.cancelled() => { halted = Some(ctx.halt_err()); break; }
            d = rx.recv() => {
                let Some(delta) = d else { break; };
                match delta {
                    StreamDelta::Token(s) => { push_cap(&mut out, &mut to, &ro.push(&s)); dirty = true; }
                    StreamDelta::Thinking(s) => { push_cap(&mut think, &mut tt, &rt.push(&s)); dirty = true; }
                    StreamDelta::ToolTrace(tr) | StreamDelta::GuardRejection(tr) => {
                        let ctr = ToolTrace { tool_name: redact_secrets(&tr.tool_name), summary: redact_secrets(&tr.summary), status: tr.status, duration_ms: tr.duration_ms };
                        w.tool_traces.push(ctr.clone());
                        ctx.emit(SwarmStreamEvent::WorkerToolTrace { mission_id: ctx.mission_id.clone(), worker_id: w.id.clone(), trace: ctr }).await;
                        dirty = true;
                    }
                    _ => {}
                }
                if dirty && flushed.elapsed() >= PROGRESS_THROTTLE {
                    w.output_summary = redact_secrets(&out).chars().take(1_024).collect();
                    w.thinking_text = (!think.trim().is_empty()).then(|| redact_secrets(think.trim()));
                    w.checkpoint_messages_json = cp.lock().await.clone();
                    w.updated_at = Utc::now();
                    let _ = swarm_repo::upsert_worker(&ctx.storage.pool, w).await;
                    ctx.emit_progress(w, "running", &w.output_summary, None).await;
                    (flushed, dirty) = (Instant::now(), false);
                }
            }
        }
    }
    if let Some(err) = halted {
        drop(guard);
        (w.status, w.updated_at, w.completed_at) =
            ("cancelled".into(), Utc::now(), Some(Utc::now()));
        let _ = swarm_repo::upsert_worker(&ctx.storage.pool, w).await;
        return Err(err);
    }
    push_cap(&mut out, &mut to, &ro.finish());
    push_cap(&mut think, &mut tt, &rt.finish());
    let jres = if let Some(mut h) = guard.0.take() {
        tokio::select! {
            biased;
            _ = &mut ks_wait => { h.abort(); return Err(AiError::KillSwitchEngaged); }
            _ = ctx.cancel_token.cancelled() => { h.abort(); return Err(ctx.halt_err()); }
            r = &mut h => Some(r),
        }
    } else {
        None
    };
    let cmsg = cerr.lock().await.clone().or_else(|| match &jres {
        Some(Ok(Err(AiError::CredentialsUnavailable(m)))) => Some(m.clone()),
        _ => None,
    });
    if let Some(msg) = cmsg {
        let cur = cp.lock().await.clone();
        w.checkpoint_messages_json = if cur.trim().is_empty() || cur.trim() == "[]" {
            let u: String = redact_secrets(&p_copy).chars().take(4_096).collect();
            let a: String = redact_secrets(&out).chars().take(8_192).collect();
            serde_json::to_string(
                &json!([{"role":"user","content":u},{"role":"assistant","content":a}]),
            )
            .unwrap_or_else(|_| "[]".into())
        } else {
            cur
        };
        w.status = "paused_checkpoint".into();
        w.output_summary = redact_secrets(&out).chars().take(1_024).collect();
        w.updated_at = Utc::now();
        let _ = swarm_repo::upsert_worker(&ctx.storage.pool, w).await;
        ctx.emit_progress(w, "paused_checkpoint", &w.output_summary, w.latency_ms)
            .await;
        return Err(AiError::CredentialsUnavailable(msg));
    }
    if let Some(Ok(Err(e))) = jres {
        if matches!(e, AiError::KillSwitchEngaged | AiError::Cancelled) {
            return Err(e);
        }
        w.status = "error".into();
        out = format!(
            "Worker `{}` error ({})",
            w.name,
            redact_secrets(&e.to_string())
        );
    }
    Ok((out, think))
}

pub(crate) async fn execute_swarm_worker(
    ctx: &WorkerExecContext,
    inp: WorkerTaskInput,
) -> Result<WorkerExecOutcome, AiError> {
    if ctx.kill_switch.is_engaged() || ctx.cfg.policy.kill_switch_engaged {
        return Err(AiError::KillSwitchEngaged);
    }
    ensure_not_halted(&ctx.kill_switch, &ctx.cancel_token)?;
    let _tool_scope =
        ToolTenantScope::from_canonical_scope_and_tenant(&ctx.cfg.scope_type, &ctx.tenant_id)
            .map_err(AiError::PermissionDenied)?;
    let spec = spec_for_role(inp.role);
    let (prov, model, url, custom) = resolve_worker_target(&ctx.cfg, &ctx.routing, inp.role);
    let key = resolve_provider_api_key(
        &prov,
        &ctx.cfg.settings,
        &ctx.cfg.secrets,
        ctx.resolver.as_deref(),
    )
    .await?;
    if let Some(acc) = &ctx.cfg.accessible_models {
        let mut sec = ctx.cfg.secrets.clone();
        if let Some(slot) = provider_secret_slot(&prov).filter(|_| !key.is_empty()) {
            sec.insert(slot.into(), key.as_str().into());
        }
        let a = SwarmWorkerAssignment {
            role: inp.role,
            name: None,
            provider: (!prov.is_empty()).then(|| prov.clone()),
            model_id: (!model.is_empty()).then(|| model.clone()),
            enabled: true,
            task_summary: None,
            instruction: None,
        };
        let ok = validate_swarm_assignments(&[a], acc, &ctx.cfg.settings, &sec);
        for (_, mut v) in sec.drain() {
            v.zeroize();
        }
        ok.map_err(AiError::Provider)?;
    }
    let (t0, now) = (Instant::now(), Utc::now());
    let rem = ctx
        .max_total_tool_calls
        .saturating_sub(ctx.tool_calls_used.load(Ordering::SeqCst));
    let mut wp = ZeroizeParams(build_worker_chat_params(&ctx.cfg, inp.role));
    wp.tenant_id = ctx.tenant_id.clone();
    wp.provider_override = (!prov.is_empty()).then(|| prov.clone());
    wp.model_override = (!model.is_empty()).then(|| model.clone());
    let tools = if spec.allow_tools && supports_native_tools(&model, &ctx.routing) && rem > 0 {
        if let Some(res) = &ctx.resolver {
            wp.secrets.clear();
            for k in ctx.cfg.secrets.keys() {
                if res.resolve(k).await.is_ok_and(|v| !v.trim().is_empty()) {
                    wp.secrets.insert(k.clone(), "[present]".into());
                }
            }
        }
        let rf_caps = load_cached_rf_capabilities(&ctx.storage.pool, &wp.settings).await;
        let decls = filter_tools_for_swarm_role(
            inp.role,
            build_native_tool_declarations_with_rf_capabilities(
                &wp,
                &ctx.cfg.effective_cfg,
                rf_caps.as_ref(),
            ),
        );
        if ctx.resolver.is_some() {
            wp.secrets.clear();
        }
        decls
    } else {
        Vec::new()
    };

    let mut w = SwarmWorkerState {
        id: inp.worker_id.clone(),
        mission_id: ctx.mission_id.clone(),
        workspace_id: ctx.workspace_id.clone(),
        tenant_id: ctx.tenant_id.clone(),
        task_id: inp.task_id.clone(),
        phase_index: inp.phase_index,
        role: inp.role,
        name: inp.worker_name.clone(),
        provider: (!prov.is_empty()).then(|| prov.clone()),
        model_id: model.clone(),
        status: "running".into(),
        task_summary: redact_secrets(&inp.task_summary)
            .chars()
            .take(240)
            .collect(),
        started_at: now,
        updated_at: now,
        checkpoint_messages_json: inp
            .prior_checkpoint_json
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "[]".into()),
        ..Default::default()
    };
    swarm_repo::upsert_worker(&ctx.storage.pool, &w).await?;
    ctx.emit(SwarmStreamEvent::WorkerSpawned {
        mission_id: ctx.mission_id.clone(),
        worker_id: w.id.clone(),
        role: inp.role,
        name: w.name.clone(),
        provider: w.provider.clone(),
        model_id: model.clone(),
    })
    .await;

    let sh = ToolShared {
        ev: Arc::new(Mutex::new(Vec::new())),
        bis: Arc::new(Mutex::new(None)),
        steer: Arc::new(Mutex::new(None)),
        cerr: Arc::new(Mutex::new(None)),
        cancel: ctx.cancel_token.child_token(),
    };
    let cp = Arc::new(Mutex::new(w.checkpoint_messages_json.clone()));
    let init_steer = drain_steer(ctx, inp.role, &mut *sh.steer.lock().await).await;
    let (raw_out, think, est) = if has_worker_llm(&prov, &url, &key) {
        let prompt = build_worker_prompt(
            ctx,
            &inp.board_context,
            inp.instruction.as_deref(),
            spec.handle,
            custom.as_deref(),
            init_steer,
        );
        let pt = estimate_prompt_tokens(spec.system_prompt, &prompt, &tools);
        let (cc, pc, dc, role, wid, shc) = (
            ctx.clone(),
            prov.clone(),
            tools.clone(),
            inp.role,
            inp.worker_id.clone(),
            sh.clone(),
        );
        let exec: Option<NativeToolExecutor> = if tools.is_empty() {
            None
        } else {
            Some(Box::new(move |n, a| {
                Box::pin(run_tool_call(
                    cc.clone(),
                    pc.clone(),
                    role,
                    wid.clone(),
                    dc.clone(),
                    shc.clone(),
                    n,
                    a,
                ))
            }))
        };
        let pol = ToolLoopPolicy {
            max_tool_steps: rem.clamp(1, MAX_SWARM_TOOL_STEPS),
            ..Default::default()
        };
        let opts = StreamExecutionOptions::default()
            .with_compactor(build_compactor(&prov, &tools, Arc::clone(&cp)))
            .with_cancel_token(sh.cancel.clone());
        let req = build_llm_request(
            &ctx.cfg.settings,
            &ctx.routing,
            prov,
            url,
            key.as_str().into(),
            model,
            spec.system_prompt.into(),
            prompt,
            checkpoint_to_history(inp.prior_checkpoint_json.as_deref()),
            tools,
        );
        let (o, t) = drive_stream(ctx, &mut w, req, exec, pol, opts, &cp, &sh.cerr).await?;
        let tok = pt.saturating_add(o.len() / 4);
        (o, t, tok)
    } else {
        (format!("[{}] Completed offline scoped analysis for tenant `{}` (tools_declared={}, model={model}).", spec.handle, ctx.tenant_id, tools.len()), String::new(), 0)
    };
    ensure_not_halted(&ctx.kill_switch, &ctx.cancel_token)?;
    let bis = sh.bis.lock().await.clone();
    let meta = SwarmEvidenceMetadata {
        verdict: None,
        bisection_window: bis.clone(),
        artifact_id: None,
    };
    let final_ev = ctx
        .ledger
        .lock()
        .await
        .record_tool_output_with_metadata(&w.name, &raw_out, 0.75, meta);
    let summary = final_ev.summary.clone();
    let mut evs = std::mem::take(&mut *sh.ev.lock().await);
    evs.push(final_ev);
    if w.status == "running" {
        w.status = "completed".into();
    }
    w.output_summary = summary.clone();
    w.evidence = evs;
    w.thinking_text = (!think.trim().is_empty()).then(|| redact_secrets(think.trim()));
    w.latency_ms = Some(u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX));
    w.bisection_window = bis;
    w.checkpoint_messages_json = cp.lock().await.clone();
    w.updated_at = Utc::now();
    w.completed_at = Some(w.updated_at);
    swarm_repo::upsert_worker(&ctx.storage.pool, &w).await?;
    ctx.emit_progress(&w, &w.status, &summary, w.latency_ms)
        .await;
    Ok(WorkerExecOutcome {
        worker: w,
        summary,
        raw_output: raw_out,
        estimated_tokens: est,
    })
}
