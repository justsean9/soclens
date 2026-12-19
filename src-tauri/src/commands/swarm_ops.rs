//! Helper operations and inner implementations for Swarm IPC commands.

use crate::commands::auth::{ensure_still_unlocked_at_epoch, require_unlocked_epoch};
use crate::commands::rbac::{
    authorize_analyst_or_admin, redacted_audit_log, require_admin, require_swarm_operator,
    CallerRole,
};
use crate::state::AppState;
use chrono::Utc;
use soclens_ai::providers::routing::{load_admin_task_routing, resolve_routing_config};
use soclens_ai::swarm::{
    create_cron_schedule, create_watch_schedule, discover_accessible_swarm_models,
    swarm_models_cache_fingerprint,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AccessibleSwarmModelsReport, ConnectorSettings, SwarmBoardEvent, SwarmEscalationRequest,
    SwarmEvidenceItem, SwarmRole, SwarmSchedule, SwarmWorkerState,
};
use soclens_storage::{audit_repo, swarm_repo, DbPool};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use uuid::Uuid;

const SWARM_MODELS_CACHE_TTL: Duration = Duration::from_secs(60);

pub(crate) async fn resolve_cached_or_probe_swarm_models(
    state: &AppState,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    force_refresh: bool,
) -> AccessibleSwarmModelsReport {
    let admin_routing = load_admin_task_routing(&state.pool()).await;
    let routing = resolve_routing_config(settings, admin_routing.as_ref());
    let fingerprint = swarm_models_cache_fingerprint(settings, secrets, &routing);

    if !force_refresh {
        if let Ok(guard) = state.swarm_models_cache.lock() {
            if let Some((cached_fp, cached_at, cached_report)) = guard.as_ref() {
                if cached_fp == &fingerprint && cached_at.elapsed() < SWARM_MODELS_CACHE_TTL {
                    return cached_report.clone();
                }
            }
        }
    }

    let quick = discover_accessible_swarm_models(settings, secrets, &routing, false).await;
    let report = if !quick.configured_providers.is_empty() {
        discover_accessible_swarm_models(settings, secrets, &routing, true).await
    } else {
        quick
    };

    if let Ok(mut guard) = state.swarm_models_cache.lock() {
        *guard = Some((fingerprint, Instant::now(), report.clone()));
    }
    report
}

pub async fn list_swarm_accessible_models_inner(
    state: &AppState,
    force_refresh: Option<bool>,
) -> Result<AccessibleSwarmModelsReport, String> {
    let _actor = authorize_analyst_or_admin(state, "list_swarm_accessible_models").await?;
    let snap = state.snapshot()?;
    Ok(resolve_cached_or_probe_swarm_models(
        state,
        &snap.settings,
        &snap.effective_secrets,
        force_refresh.unwrap_or(false),
    )
    .await)
}

pub(crate) fn is_delegated_interactive_copilot_provider(settings: &ConnectorSettings) -> bool {
    matches!(
        settings.llm_provider.trim().to_ascii_lowercase().as_str(),
        "m365_copilot" | "copilot_studio" | "copilot_directline"
    )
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
    swarm_repo::create_escalation(&state.pool(), &req)
        .await
        .map_err(|e| e.to_string())?;
    let _ = audit_repo::append_audit_log(
        &state.pool(),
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
    let start_epoch = require_unlocked_epoch(state)?;
    let (actor, caller_role) = require_swarm_operator(state, "steer_swarm_worker").await?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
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
    let mission = swarm_repo::get_mission(&state.pool(), clean_id, clean_ws, clean_tenant)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Swarm mission `{clean_id}` not found."))?;
    if mission.workspace_id != clean_ws || mission.tenant_id != clean_tenant {
        return Err(format!("Swarm mission `{clean_id}` not found."));
    }
    if caller_role != CallerRole::Admin && !mission.created_by.eq_ignore_ascii_case(&actor) {
        if state.is_unlocked_at_epoch(start_epoch) {
            let _ = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "steer_swarm_worker",
                    &mission.id,
                    "denied",
                    "Tier-2 analyst attempted to steer another operator's swarm mission",
                ),
            )
            .await;
        }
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
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    swarm_repo::append_board_event(&state.pool(), &evt)
        .await
        .map_err(|e| e.to_string())?;
    if state.is_unlocked_at_epoch(start_epoch) {
        let _ = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "steer_swarm_worker",
                &evt.mission_id,
                "ok",
                &format!("Steered worker role {}", role.as_str()),
            ),
        )
        .await;
    }
    Ok(())
}

pub async fn stop_swarm_mission_inner(
    state: &AppState,
    workspace_id: String,
    tenant_id: String,
    mission_id: String,
) -> Result<(), String> {
    let start_epoch = require_unlocked_epoch(state)?;
    let (actor, role) = require_swarm_operator(state, "stop_swarm_mission").await?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let clean_ws = workspace_id.trim();
    let clean_tenant = tenant_id.trim();
    let clean_id = mission_id.trim();
    if clean_ws.is_empty() || clean_tenant.is_empty() || clean_id.is_empty() {
        return Err("Workspace ID, tenant ID, and mission ID are required.".into());
    }
    let mut mission = swarm_repo::get_mission(&state.pool(), clean_id, clean_ws, clean_tenant)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Swarm mission `{clean_id}` not found."))?;
    if mission.workspace_id != clean_ws || mission.tenant_id != clean_tenant {
        return Err(format!("Swarm mission `{clean_id}` not found."));
    }

    if role != CallerRole::Admin && !mission.created_by.eq_ignore_ascii_case(&actor) {
        if state.is_unlocked_at_epoch(start_epoch) {
            let _ = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "stop_swarm_mission",
                    &mission.id,
                    "denied",
                    "Tier-2 analyst attempted to stop another operator's swarm mission",
                ),
            )
            .await;
        }
        return Err(
            "Permission denied: Tier-2 analysts may only stop their own swarm missions.".into(),
        );
    }

    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    state.swarm_supervisor.stop_mission(state, &mission.id);
    if mission.status == "running" {
        let now = Utc::now();
        mission.status = "cancelled".to_string();
        mission.updated_at = now;
        mission.completed_at = Some(now);
        swarm_repo::upsert_mission(&state.pool(), &mission)
            .await
            .map_err(|e| e.to_string())?;
        state.storage().emit_sync(
            "swarm_mission_updated",
            &mission.scope_type,
            &mission.scope_id,
            &mission.id,
        );
    }
    if state.is_unlocked_at_epoch(start_epoch) {
        let _ = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "stop_swarm_mission",
                &mission.id,
                "ok",
                "Stopped swarm mission",
            ),
        )
        .await;
    }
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
    let start_epoch = require_unlocked_epoch(state)?;
    let clean_ws = workspace_id.trim();
    let clean_tenant = tenant_id.trim();
    if clean_ws.is_empty() || clean_tenant.is_empty() {
        return Err("Workspace ID and tenant ID are required.".into());
    }
    let clean_kind = kind.trim().to_ascii_lowercase();
    let (actor, sched) = if clean_kind == "watch" {
        let (actor, _role) = require_swarm_operator(state, "create_swarm_schedule").await?;
        ensure_still_unlocked_at_epoch(state, start_epoch)?;
        let ttl = i64::try_from(ttl_secs.unwrap_or(3600))
            .map_err(|_| "Watch TTL exceeds maximum supported duration.".to_string())?;
        let mut sched = create_watch_schedule(
            &state.storage(),
            clean_ws,
            clean_tenant,
            &prompt,
            ttl,
            &actor,
        )
        .await
        .map_err(|e| e.to_string())?;
        if sched.expires_at.is_none() {
            ensure_still_unlocked_at_epoch(state, start_epoch)?;
            sched.expires_at = Some(sched.created_at + chrono::Duration::seconds(ttl));
            swarm_repo::upsert_schedule(&state.pool(), &sched)
                .await
                .map_err(|e| e.to_string())?;
        }
        (actor, sched)
    } else if clean_kind == "cron" {
        let actor = require_admin(state, "create_swarm_schedule").await?;
        ensure_still_unlocked_at_epoch(state, start_epoch)?;
        let settings = state.snapshot()?.settings.clone();
        if is_delegated_interactive_copilot_provider(&settings) {
            if state.is_unlocked_at_epoch(start_epoch) {
                let _ = audit_repo::append_audit_log(
                    &state.pool(),
                    &redacted_audit_log(
                        &actor,
                        "create_swarm_schedule",
                        "cron",
                        "denied",
                        "Rejected standing cron schedule on delegated interactive Microsoft 365 Copilot provider",
                    ),
                )
                .await;
            }
            return Err(
                "Permission denied: standing cron schedules cannot use interactive delegated Microsoft 365 Copilot providers.".into(),
            );
        }
        let expr = cron_expr.as_deref().unwrap_or("").trim();
        let mut sched = create_cron_schedule(
            &state.storage(),
            clean_ws,
            clean_tenant,
            expr,
            timezone.trim(),
            &prompt,
            &actor,
        )
        .await
        .map_err(|e| e.to_string())?;
        ensure_still_unlocked_at_epoch(state, start_epoch)?;
        sched.approved_by = Some(actor.clone());
        swarm_repo::upsert_schedule(&state.pool(), &sched)
            .await
            .map_err(|e| e.to_string())?;
        (actor, sched)
    } else {
        return Err("Invalid schedule kind; expected 'watch' or 'cron'.".into());
    };

    if state.is_unlocked_at_epoch(start_epoch) {
        let _ = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "create_swarm_schedule",
                &sched.id,
                "ok",
                &format!("Created {} schedule", sched.kind),
            ),
        )
        .await;
    }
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
        lookup_schedule_meta(&state.pool(), clean_id, clean_ws, clean_tenant).await?;
    if kind == "cron" {
        let _ = require_admin(state, "delete_swarm_schedule").await?;
    } else if role != CallerRole::Admin && !created_by.eq_ignore_ascii_case(&actor) {
        let _ = audit_repo::append_audit_log(
            &state.pool(),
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

    match &state.pool() {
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
        &state.pool(),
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
