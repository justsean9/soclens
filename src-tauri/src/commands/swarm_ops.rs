//! Helper operations and inner implementations for Swarm IPC commands.

use crate::commands::rbac::{
    authorize_analyst_or_admin, redacted_audit_log, require_admin, require_swarm_operator,
    CallerRole,
};
use crate::state::AppState;
use chrono::Utc;
use soclens_ai::benchmark::{evaluate_benchmark_suite_with_config, BenchmarkReport};
use soclens_ai::swarm::{create_cron_schedule, create_watch_schedule};
use soclens_ai::triage::TriageLlmConfig;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    ConnectorSettings, SwarmBoardEvent, SwarmEscalationRequest, SwarmEvidenceItem, SwarmRole,
    SwarmSchedule, SwarmWorkerState,
};
use soclens_storage::{audit_repo, swarm_repo, DbPool};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use url::Url;
use uuid::Uuid;

pub(crate) fn collect_runtime_secrets(state: &AppState) -> Result<HashMap<String, String>, String> {
    let mut out = HashMap::new();
    {
        let sec = state
            .secrets
            .lock()
            .map_err(|_| "Secrets state unavailable.".to_string())?;
        for (k, v) in sec.iter() {
            out.insert(k.clone(), v.to_string());
        }
    }
    {
        let pam = state
            .pam_secrets
            .lock()
            .map_err(|_| "PAM secrets state unavailable.".to_string())?;
        for (k, v) in pam.iter() {
            out.insert(k.clone(), v.to_string());
        }
    }
    Ok(out)
}

pub(crate) fn is_local_llm_provider(settings: &ConnectorSettings) -> bool {
    let prov = settings.llm_provider.trim().to_ascii_lowercase();
    if prov == "ollama" || prov == "local" {
        return true;
    }
    if !matches!(
        prov.as_str(),
        "openai" | "openai_compat" | "vllm" | "llamacpp"
    ) {
        return false;
    }
    let base = settings.llm_base_url.trim();
    if base.is_empty() {
        return false;
    }
    let Ok(parsed) = Url::parse(base) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let clean = host.trim_matches(|c| c == '[' || c == ']');
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match clean.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        Ok(IpAddr::V6(v6)) => v6.is_loopback() || v6.is_unique_local(),
        Err(_) => false,
    }
}

async fn lookup_schedule_meta(
    pool: &DbPool,
    schedule_id: &str,
    workspace_id: &str,
    tenant_id: &str,
) -> Result<(String, String), String> {
    let clean_id = schedule_id.trim();
    let clean_ws = workspace_id.trim();
    let clean_tenant = tenant_id.trim();
    if clean_id.is_empty() || clean_ws.is_empty() || clean_tenant.is_empty() {
        return Err("Workspace ID, tenant ID, and schedule ID are required.".into());
    }
    let row: Option<(String, String)> = match pool {
        DbPool::Sqlite(p) => sqlx::query_as(
            "SELECT kind, created_by FROM swarm_schedules WHERE id = ?1 AND workspace_id = ?2 AND tenant_id = ?3 LIMIT 1",
        )
        .bind(clean_id)
        .bind(clean_ws)
        .bind(clean_tenant)
        .fetch_optional(p)
        .await
        .map_err(|e| e.to_string())?,
        DbPool::Postgres(p) => sqlx::query_as(
            "SELECT kind, created_by FROM swarm_schedules WHERE id = $1 AND workspace_id = $2 AND tenant_id = $3 LIMIT 1",
        )
        .bind(clean_id)
        .bind(clean_ws)
        .bind(clean_tenant)
        .fetch_optional(p)
        .await
        .map_err(|e| e.to_string())?,
    };
    row.ok_or_else(|| format!("Swarm schedule `{clean_id}` not found."))
}

pub(crate) fn collect_mission_evidence(
    workers: &[SwarmWorkerState],
    events: &[SwarmBoardEvent],
) -> Vec<SwarmEvidenceItem> {
    let mut seen_ids = HashSet::new();
    let mut evidence = Vec::new();
    for item in workers
        .iter()
        .flat_map(|w| w.evidence.iter())
        .chain(events.iter().flat_map(|e| e.evidence.iter()))
    {
        if seen_ids.insert(item.id.clone()) {
            evidence.push(item.clone());
        }
    }
    evidence
}

pub async fn request_tier2_swarm_escalation_inner(
    state: &AppState,
    workspace_id: String,
    scope_type: String,
    scope_id: String,
    reason: String,
) -> Result<SwarmEscalationRequest, String> {
    let actor = authorize_analyst_or_admin(state, "request_tier2_swarm_escalation").await?;
    let clean_ws = workspace_id.trim();
    let clean_scope_type = scope_type.trim();
    let clean_scope_id = scope_id.trim();
    let clean_reason = redact_secrets(reason.trim());
    if clean_ws.is_empty()
        || clean_scope_type.is_empty()
        || clean_scope_id.is_empty()
        || clean_reason.is_empty()
    {
        return Err("Workspace, scope, and escalation reason are required.".into());
    }
    let req = SwarmEscalationRequest {
        id: format!("esc_{}", Uuid::new_v4().simple()),
        workspace_id: clean_ws.to_string(),
        tenant_id: "global".to_string(),
        scope_type: clean_scope_type.to_string(),
        scope_id: clean_scope_id.to_string(),
        requested_by: actor.clone(),
        reason: clean_reason,
        status: "pending".to_string(),
        created_at: Utc::now(),
    };
    swarm_repo::create_escalation(&state.storage.pool, &req)
        .await
        .map_err(|e| e.to_string())?;
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "request_tier2_swarm_escalation",
            &req.id,
            "ok",
            &format!("Requested Tier-2 swarm escalation for {clean_scope_type}:{clean_scope_id}"),
        ),
    )
    .await;
    Ok(req)
}

pub async fn steer_swarm_worker_inner(
    state: &AppState,
    workspace_id: String,
    tenant_id: String,
    mission_id: String,
    worker_role: String,
    instruction: String,
) -> Result<(), String> {
    let (actor, caller_role) = require_swarm_operator(state, "steer_swarm_worker").await?;
    let clean_ws = workspace_id.trim();
    let clean_tenant = tenant_id.trim();
    let clean_id = mission_id.trim();
    if clean_ws.is_empty() || clean_tenant.is_empty() || clean_id.is_empty() {
        return Err("Workspace ID, tenant ID, and mission ID are required.".into());
    }
    let clean_instr = redact_secrets(instruction.trim());
    if clean_instr.is_empty() {
        return Err("Steering instruction cannot be empty.".into());
    }
    let mission = swarm_repo::get_mission(&state.storage.pool, clean_id, clean_ws, clean_tenant)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Swarm mission `{clean_id}` not found."))?;
    if mission.workspace_id != clean_ws || mission.tenant_id != clean_tenant {
        return Err(format!("Swarm mission `{clean_id}` not found."));
    }
    if caller_role != CallerRole::Admin && !mission.created_by.eq_ignore_ascii_case(&actor) {
        let _ = audit_repo::append_audit_log(
            &state.storage.pool,
            &redacted_audit_log(
                &actor,
                "steer_swarm_worker",
                &mission.id,
                "denied",
                "Tier-2 analyst attempted to steer another operator's swarm mission",
            ),
        )
        .await;
        return Err(
            "Permission denied: Tier-2 analysts may only steer their own swarm missions.".into(),
        );
    }
    let role = SwarmRole::from_str_lossy(&worker_role);
    let evt = SwarmBoardEvent {
        id: format!("evt_{}", Uuid::new_v4().simple()),
        mission_id: mission.id.clone(),
        workspace_id: clean_ws.to_string(),
        tenant_id: clean_tenant.to_string(),
        author: actor.clone(),
        role: Some(role),
        event_kind: "steer".to_string(),
        content: clean_instr,
        evidence: Vec::new(),
        created_at: Utc::now(),
    };
    swarm_repo::append_board_event(&state.storage.pool, &evt)
        .await
        .map_err(|e| e.to_string())?;
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "steer_swarm_worker",
            &evt.mission_id,
            "ok",
            &format!("Steered worker role {}", role.as_str()),
        ),
    )
    .await;
    Ok(())
}

pub async fn stop_swarm_mission_inner(
    state: &AppState,
    workspace_id: String,
    tenant_id: String,
    mission_id: String,
) -> Result<(), String> {
    let (actor, role) = require_swarm_operator(state, "stop_swarm_mission").await?;
    let clean_ws = workspace_id.trim();
    let clean_tenant = tenant_id.trim();
    let clean_id = mission_id.trim();
    if clean_ws.is_empty() || clean_tenant.is_empty() || clean_id.is_empty() {
        return Err("Workspace ID, tenant ID, and mission ID are required.".into());
    }
    let mut mission =
        swarm_repo::get_mission(&state.storage.pool, clean_id, clean_ws, clean_tenant)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Swarm mission `{clean_id}` not found."))?;
    if mission.workspace_id != clean_ws || mission.tenant_id != clean_tenant {
        return Err(format!("Swarm mission `{clean_id}` not found."));
    }

    if role != CallerRole::Admin && !mission.created_by.eq_ignore_ascii_case(&actor) {
        let _ = audit_repo::append_audit_log(
            &state.storage.pool,
            &redacted_audit_log(
                &actor,
                "stop_swarm_mission",
                &mission.id,
                "denied",
                "Tier-2 analyst attempted to stop another operator's swarm mission",
            ),
        )
        .await;
        return Err(
            "Permission denied: Tier-2 analysts may only stop their own swarm missions.".into(),
        );
    }

    if let Ok(mut tokens) = state.swarm_cancel_tokens.lock() {
        if let Some(tok) = tokens.remove(&mission.id) {
            tok.cancel();
        }
    }
    if mission.status == "running" {
        let now = Utc::now();
        mission.status = "cancelled".to_string();
        mission.updated_at = now;
        mission.completed_at = Some(now);
        swarm_repo::upsert_mission(&state.storage.pool, &mission)
            .await
            .map_err(|e| e.to_string())?;
    }
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "stop_swarm_mission",
            &mission.id,
            "ok",
            "Stopped swarm mission",
        ),
    )
    .await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn create_swarm_schedule_inner(
    state: &AppState,
    workspace_id: String,
    tenant_id: String,
    kind: String,
    prompt: String,
    cron_expr: Option<String>,
    timezone: String,
    ttl_secs: Option<u64>,
) -> Result<SwarmSchedule, String> {
    let clean_kind = kind.trim().to_ascii_lowercase();
    let (actor, sched) = if clean_kind == "watch" {
        let (actor, _role) = require_swarm_operator(state, "create_swarm_schedule").await?;
        let ttl = i64::try_from(ttl_secs.unwrap_or(3600))
            .map_err(|_| "Watch TTL exceeds maximum supported duration.".to_string())?;
        let sched = create_watch_schedule(
            &state.storage,
            workspace_id.trim(),
            tenant_id.trim(),
            &prompt,
            ttl,
            &actor,
        )
        .await
        .map_err(|e| e.to_string())?;
        (actor, sched)
    } else if clean_kind == "cron" {
        let actor = require_admin(state, "create_swarm_schedule").await?;
        let settings = state
            .settings
            .lock()
            .map_err(|_| "Connector settings state unavailable.".to_string())?
            .clone();
        if !is_local_llm_provider(&settings) {
            let _ = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    &actor,
                    "create_swarm_schedule",
                    "cron",
                    "denied",
                    "Rejected standing cron schedule on non-local LLM provider",
                ),
            )
            .await;
            return Err(
                "Permission denied: standing cron schedules require a local LLM provider.".into(),
            );
        }
        let expr = cron_expr.as_deref().unwrap_or("").trim();
        let mut sched = create_cron_schedule(
            &state.storage,
            workspace_id.trim(),
            tenant_id.trim(),
            expr,
            timezone.trim(),
            &prompt,
            &actor,
        )
        .await
        .map_err(|e| e.to_string())?;
        sched.approved_by = Some(actor.clone());
        swarm_repo::upsert_schedule(&state.storage.pool, &sched)
            .await
            .map_err(|e| e.to_string())?;
        (actor, sched)
    } else {
        return Err("Invalid schedule kind; expected 'watch' or 'cron'.".into());
    };

    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "create_swarm_schedule",
            &sched.id,
            "ok",
            &format!("Created {} schedule", sched.kind),
        ),
    )
    .await;
    Ok(sched)
}

pub async fn delete_swarm_schedule_inner(
    state: &AppState,
    workspace_id: String,
    tenant_id: String,
    schedule_id: String,
) -> Result<(), String> {
    let (actor, role) = require_swarm_operator(state, "delete_swarm_schedule").await?;
    let clean_ws = workspace_id.trim();
    let clean_tenant = tenant_id.trim();
    let clean_id = schedule_id.trim();
    let (kind, created_by) =
        lookup_schedule_meta(&state.storage.pool, clean_id, clean_ws, clean_tenant).await?;
    if kind == "cron" {
        let _ = require_admin(state, "delete_swarm_schedule").await?;
    } else if role != CallerRole::Admin && !created_by.eq_ignore_ascii_case(&actor) {
        let _ = audit_repo::append_audit_log(
            &state.storage.pool,
            &redacted_audit_log(
                &actor,
                "delete_swarm_schedule",
                clean_id,
                "denied",
                "Tier-2 analyst attempted to delete another operator's watch schedule",
            ),
        )
        .await;
        return Err(
            "Permission denied: Tier-2 analysts may only delete their own watch schedules.".into(),
        );
    }

    match &state.storage.pool {
        DbPool::Sqlite(p) => {
            sqlx::query(
                "DELETE FROM swarm_schedules WHERE id = ?1 AND workspace_id = ?2 AND tenant_id = ?3",
            )
            .bind(clean_id)
            .bind(clean_ws)
            .bind(clean_tenant)
            .execute(p)
            .await
            .map_err(|e| e.to_string())?;
        }
        DbPool::Postgres(p) => {
            sqlx::query(
                "DELETE FROM swarm_schedules WHERE id = $1 AND workspace_id = $2 AND tenant_id = $3",
            )
            .bind(clean_id)
            .bind(clean_ws)
            .bind(clean_tenant)
            .execute(p)
            .await
            .map_err(|e| e.to_string())?;
        }
    }
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "delete_swarm_schedule",
            clean_id,
            "ok",
            &format!("Deleted {kind} schedule"),
        ),
    )
    .await;
    Ok(())
}

pub async fn run_local_model_benchmark_inner(
    state: &AppState,
    model_id: Option<String>,
) -> Result<BenchmarkReport, String> {
    let (actor, _role) = require_swarm_operator(state, "run_local_model_benchmark").await?;
    let mut settings = state
        .settings
        .lock()
        .map_err(|_| "Connector settings state unavailable.".to_string())?
        .clone();
    if let Some(m) = model_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        settings.llm_model = m.to_string();
    }
    let secrets = collect_runtime_secrets(state)?;
    let llm_cfg = TriageLlmConfig { settings, secrets };
    let report = evaluate_benchmark_suite_with_config(&[], true, Some(&llm_cfg)).await?;
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "run_local_model_benchmark",
            "local_benchmark",
            "ok",
            &format!(
                "Ran local model benchmark ({} scenarios)",
                report.metrics.total_scenarios
            ),
        ),
    )
    .await;
    Ok(report)
}
