//! Swarm IPC commands with fail-closed Tier-2 / Admin RBAC, Kill Switch enforcement,
//! local-provider cron gating, cancellation tracking, and forensic audit logging.

use crate::commands::auth::{ensure_still_unlocked_at_epoch, require_unlocked_epoch};
use crate::commands::ensure_scope_access;
use crate::commands::rbac::{
    authorize_analyst_or_admin, caller_role_str, redacted_audit_log, refresh_active_db_admin_rows,
    require_swarm_operator, resolve_caller_role, resolve_verified_identity, CallerRole,
};
use crate::commands::swarm_ops::{collect_mission_evidence, resolve_cached_or_probe_swarm_models};
pub use crate::commands::swarm_ops::{
    create_swarm_schedule_inner, delete_swarm_schedule_inner, list_swarm_accessible_models_inner,
    request_tier2_swarm_escalation_inner, steer_swarm_worker_inner, stop_swarm_mission_inner,
};
use crate::state::AppState;
use crate::swarm_supervisor::{
    build_credential_lease, resolve_coordinator_model, spawn_channel_forwarder, SpawnMissionParams,
    ZeroizeMapGuard,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use soclens_ai::compaction::build_swarm_prior_context;
use soclens_ai::swarm::{
    plan_swarm_conversation, validate_swarm_assignments, SwarmCredentialResolver,
    SwarmExecutionOptions, SwarmRunConfig, DEFAULT_MAX_CONCURRENT_WORKERS,
};
use soclens_core::integrations::list_enabled_integration_ids;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AIPolicyConfig, AccessibleSwarmModelsReport, ChatToolConfig, SwarmBoardEvent,
    SwarmBudgetConfig, SwarmDraftPlan, SwarmEscalationRequest, SwarmEvidenceItem, SwarmHypothesis,
    SwarmMission, SwarmPlanMessage, SwarmSchedule, SwarmStreamEvent, SwarmTaskNode,
    SwarmWorkerAssignment, SwarmWorkerState,
};
use soclens_storage::{audit_repo, channels_repo, queue_repo, swarm_repo, swarm_v2_repo};
use std::sync::Arc;
use tauri::ipc::Channel;
use tauri::State;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallerRbacRoleInfo {
    pub role: String,
    pub analyst_id: String,
    pub can_launch_swarm: bool,
    pub can_manage_standing_cron: bool,
    pub can_manage_admin_policy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwarmMissionDetail {
    pub mission: SwarmMission,
    pub workers: Vec<SwarmWorkerState>,
    pub events: Vec<SwarmBoardEvent>,
    pub evidence: Vec<SwarmEvidenceItem>,
    #[serde(default)]
    pub hypotheses: Vec<SwarmHypothesis>,
    #[serde(default)]
    pub tasks: Vec<SwarmTaskNode>,
    #[serde(default, rename = "last_seq_id")]
    pub last_seq_id: i64,
}

pub async fn get_caller_rbac_role_inner(state: &AppState) -> Result<CallerRbacRoleInfo, String> {
    let identity = resolve_verified_identity(state)?;
    let _ = refresh_active_db_admin_rows(state).await?;
    let role = resolve_caller_role(state)?;
    Ok(CallerRbacRoleInfo {
        role: caller_role_str(role).to_string(),
        analyst_id: identity.analyst_id,
        can_launch_swarm: role >= CallerRole::Tier2Analyst,
        can_manage_standing_cron: role == CallerRole::Admin,
        can_manage_admin_policy: role == CallerRole::Admin,
    })
}

#[tauri::command]
pub async fn get_caller_rbac_role(
    state: State<'_, AppState>,
) -> Result<CallerRbacRoleInfo, String> {
    crate::commands::auth::require_unlocked(&state)?;
    get_caller_rbac_role_inner(&state).await
}

pub async fn list_swarm_missions_inner(
    state: &AppState,
    workspace_id: String,
    tenant_id: Option<String>,
) -> Result<Vec<SwarmMission>, String> {
    let _actor = authorize_analyst_or_admin(state, "list_swarm_missions").await?;
    let eff_tenant = tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("global");
    swarm_repo::list_missions(&state.pool(), workspace_id.trim(), eff_tenant, 100)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_swarm_missions(
    state: State<'_, AppState>,
    workspace_id: String,
    tenant_id: Option<String>,
) -> Result<Vec<SwarmMission>, String> {
    list_swarm_missions_inner(&state, workspace_id, tenant_id).await
}

pub async fn get_swarm_mission_detail_inner(
    state: &AppState,
    workspace_id: String,
    tenant_id: String,
    mission_id: String,
) -> Result<SwarmMissionDetail, String> {
    let start_epoch = require_unlocked_epoch(state)?;
    let actor = authorize_analyst_or_admin(state, "get_swarm_mission_detail").await?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let (mission, _) = crate::commands::swarm_v2::load_authorized_mission(
        state,
        start_epoch,
        "get_swarm_mission_detail",
        &actor,
        &workspace_id,
        &tenant_id,
        &mission_id,
    )
    .await?;
    let clean_ws = mission.workspace_id.as_str();
    let clean_tenant = mission.tenant_id.as_str();
    let pool = state.pool();
    let mut workers = swarm_repo::list_mission_workers(&pool, &mission.id, clean_tenant)
        .await
        .map_err(|e| e.to_string())?;
    workers.retain(|w| w.workspace_id == clean_ws);
    let mut events = swarm_repo::list_board_events(&pool, &mission.id, clean_tenant, 500)
        .await
        .map_err(|e| e.to_string())?;
    events.retain(|e| e.workspace_id == clean_ws);
    let hypotheses = swarm_v2_repo::list_hypotheses(&pool, &mission.id, clean_ws, clean_tenant)
        .await
        .map_err(|e| e.to_string())?;
    let tasks = swarm_v2_repo::list_tasks(&pool, &mission.id, clean_ws, clean_tenant)
        .await
        .map_err(|e| e.to_string())?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let evidence = collect_mission_evidence(&workers, &events);
    let last_seq_id = mission.last_seq_id;
    Ok(SwarmMissionDetail {
        mission,
        workers,
        events,
        evidence,
        hypotheses,
        tasks,
        last_seq_id,
    })
}

#[tauri::command]
pub async fn get_swarm_mission_detail(
    state: State<'_, AppState>,
    workspace_id: String,
    tenant_id: String,
    mission_id: String,
) -> Result<SwarmMissionDetail, String> {
    let _ = require_unlocked_epoch(&state)?;
    get_swarm_mission_detail_inner(&state, workspace_id, tenant_id, mission_id).await
}

#[tauri::command]
pub async fn request_tier2_swarm_escalation(
    state: State<'_, AppState>,
    workspace_id: String,
    scope_type: String,
    scope_id: String,
    reason: String,
) -> Result<SwarmEscalationRequest, String> {
    request_tier2_swarm_escalation_inner(&state, workspace_id, scope_type, scope_id, reason).await
}

pub async fn list_swarm_escalations_inner(
    state: &AppState,
    workspace_id: String,
    tenant_id: Option<String>,
) -> Result<Vec<SwarmEscalationRequest>, String> {
    let _actor = authorize_analyst_or_admin(state, "list_swarm_escalations").await?;
    let eff_tenant = tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("global");
    swarm_repo::list_escalations(&state.pool(), workspace_id.trim(), eff_tenant)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_swarm_escalations(
    state: State<'_, AppState>,
    workspace_id: String,
    tenant_id: Option<String>,
) -> Result<Vec<SwarmEscalationRequest>, String> {
    list_swarm_escalations_inner(&state, workspace_id, tenant_id).await
}

async fn resolve_swarm_sub_id(
    state: &AppState,
    scope_type: &str,
    scope_id: &str,
    sub_id: Option<&str>,
) -> Result<String, String> {
    if let Some(s) = sub_id.map(str::trim).filter(|s| !s.is_empty()) {
        if scope_type.eq_ignore_ascii_case("queue") {
            let primary_id = format!("thr_{scope_id}_primary");
            if s != primary_id {
                let thr = queue_repo::get_triage_thread(&state.pool(), s)
                    .await
                    .map_err(|e| format!("Storage error: {e}"))?;
                match thr {
                    Some(t) if t.alert_id == scope_id => {}
                    _ => {
                        return Err(format!(
                            "Triage thread '{s}' does not belong to queue alert '{scope_id}'."
                        ));
                    }
                }
            }
        }
        return Ok(s.to_string());
    }
    if scope_type.eq_ignore_ascii_case("queue") {
        if let Ok(threads) = queue_repo::list_triage_threads(&state.pool(), scope_id).await {
            if let Some(primary) = threads
                .iter()
                .find(|t| t.id.ends_with("_primary"))
                .or_else(|| threads.first())
            {
                return Ok(primary.id.clone());
            }
        }
        return Ok(format!("thr_{scope_id}_primary"));
    }
    Ok("default".to_string())
}

async fn bind_swarm_scope_and_tenant(
    state: &AppState,
    clean_ws: &str,
    clean_scope_type: &str,
    clean_scope_id: &str,
    caller_tenant_id: &str,
    actor: &str,
) -> Result<(String, String), String> {
    if clean_ws.is_empty() || clean_scope_type.is_empty() || clean_scope_id.is_empty() {
        return Err("Workspace ID, scope type, and scope ID are required.".into());
    }
    let norm_scope = clean_scope_type.to_ascii_lowercase();
    if norm_scope != "channel" && norm_scope != "queue" {
        return Err(format!(
            "Unsupported Swarm scope_type '{clean_scope_type}'."
        ));
    }
    ensure_scope_access(state, &norm_scope, clean_scope_id, actor).await?;
    let eff_tenant = if norm_scope == "queue" {
        let alert = queue_repo::get_queue_item(&state.pool(), clean_scope_id)
            .await
            .map_err(|e| format!("Storage error: {e}"))?
            .ok_or_else(|| format!("Queue alert '{clean_scope_id}' not found."))?;
        if alert.workspace_id.trim() != clean_ws {
            return Err(
                "Permission denied: queue alert does not belong to the requested workspace.".into(),
            );
        }
        let at = alert.tenant_id.trim();
        match soclens_ai::tool_exec::ToolTenantScope::from_canonical_scope_and_tenant("queue", at)?
        {
            soclens_ai::tool_exec::ToolTenantScope::Scoped(tid) => tid,
            soclens_ai::tool_exec::ToolTenantScope::UnscopedHunt => {
                return Err("Queue-alert Swarm scope must resolve to an explicit tenant.".into());
            }
        }
    } else {
        let _ = soclens_ai::tool_exec::ToolTenantScope::from_canonical_scope_and_tenant(
            &norm_scope,
            caller_tenant_id,
        )?;
        if let Some(ch) = channels_repo::get_channel(&state.pool(), clean_scope_id)
            .await
            .map_err(|e| redact_secrets(&e.to_string()))?
        {
            if !ch.workspace_id.trim().eq_ignore_ascii_case(clean_ws) {
                return Err(
                    "Permission denied: channel does not belong to the requested workspace.".into(),
                );
            }
        }
        // `swarm_v2_repo::require_scope` rejects empty tenant_id; use an explicit non-global
        // sentinel for unscoped Hunt Swarms rather than silently persisting `"global"`.
        if caller_tenant_id.trim().is_empty() {
            "unscoped_hunt".to_string()
        } else {
            caller_tenant_id.trim().to_string()
        }
    };
    Ok((norm_scope, eff_tenant))
}

#[allow(clippy::too_many_arguments)]
pub async fn plan_swarm_mission_inner(
    state: &AppState,
    workspace_id: String,
    tenant_id: String,
    scope_type: String,
    scope_id: String,
    messages: Vec<SwarmPlanMessage>,
    current_draft: Option<SwarmDraftPlan>,
) -> Result<SwarmDraftPlan, String> {
    let _ = crate::commands::auth::require_unlocked_epoch(state)?;
    plan_swarm_mission_with_sub_id_inner(
        state,
        workspace_id,
        tenant_id,
        scope_type,
        scope_id,
        None,
        messages,
        current_draft,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn plan_swarm_mission_with_sub_id_inner(
    state: &AppState,
    workspace_id: String,
    tenant_id: String,
    scope_type: String,
    scope_id: String,
    sub_id: Option<String>,
    messages: Vec<SwarmPlanMessage>,
    current_draft: Option<SwarmDraftPlan>,
) -> Result<SwarmDraftPlan, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let (actor, _role) = require_swarm_operator(state, "plan_swarm_mission").await?;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let snap = state.snapshot()?;
    let policy: AIPolicyConfig = snap.policy.clone();
    if state.kill_switch.is_engaged() || policy.kill_switch_engaged {
        return Err("Global AI Kill Switch is engaged.".into());
    }
    let clean_ws = workspace_id.trim();
    let clean_scope_type = scope_type.trim();
    let clean_scope_id = scope_id.trim();
    let plan_id = format!("swarm_plan_{}", Uuid::new_v4().simple());
    let cancel_token = CancellationToken::new();
    {
        let mut tokens = state
            .swarm_cancel_tokens
            .lock()
            .map_err(|_| "Swarm cancellation state unavailable.".to_string())?;
        tokens.insert(plan_id.clone(), cancel_token.clone());
    }
    struct SwarmPlanGuard<'a> {
        state: &'a AppState,
        plan_id: String,
    }
    impl Drop for SwarmPlanGuard<'_> {
        fn drop(&mut self) {
            if let Ok(mut tokens) = self.state.swarm_cancel_tokens.lock() {
                tokens.remove(&self.plan_id);
            }
        }
    }
    let _plan_guard = SwarmPlanGuard { state, plan_id };
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let (norm_scope, eff_tenant) = bind_swarm_scope_and_tenant(
        state,
        clean_ws,
        clean_scope_type,
        clean_scope_id,
        &tenant_id,
        &actor,
    )
    .await?;
    let resolved_sub_id =
        resolve_swarm_sub_id(state, &norm_scope, clean_scope_id, sub_id.as_deref()).await?;
    let prior_context = build_swarm_prior_context(
        &state.storage(),
        &norm_scope,
        clean_scope_id,
        &resolved_sub_id,
        &eff_tenant,
    )
    .await;
    if cancel_token.is_cancelled() {
        return Err("Swarm mission cancelled due to workspace lock.".into());
    }
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let settings = snap.settings.clone();
    let secrets = snap.effective_secrets.clone();
    let accessible = tokio::select! {
        biased;
        _ = cancel_token.cancelled() => {
            return Err("Swarm mission cancelled due to workspace lock.".into());
        }
        acc = resolve_cached_or_probe_swarm_models(state, &settings, &secrets, false) => acc,
    };
    if cancel_token.is_cancelled() {
        return Err("Swarm mission cancelled due to workspace lock.".into());
    }
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let effective_cfg = ChatToolConfig {
        disabled_tools: policy.disabled_tools.clone(),
        ..Default::default()
    };
    let cfg = SwarmRunConfig {
        workspace_id: clean_ws.to_string(),
        tenant_id: eff_tenant.clone(),
        scope_type: norm_scope.clone(),
        scope_id: clean_scope_id.to_string(),
        sub_id: resolved_sub_id,
        prior_context,
        created_by: actor.clone(),
        settings,
        secrets,
        policy,
        effective_cfg,
        accessible_models: Some(accessible),
        ..Default::default()
    };
    let plan_res = plan_swarm_conversation(
        &state.storage(),
        &state.kill_switch,
        &cancel_token,
        &cfg,
        &norm_scope,
        clean_scope_id,
        &messages,
        current_draft.as_ref(),
    )
    .await;
    drop(_plan_guard);
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    match plan_res {
        Ok(plan) => {
            let _ = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "plan_swarm_mission",
                    &format!("{norm_scope}:{clean_scope_id}"),
                    "ok",
                    &format!(
                        "Planned swarm mission on tenant '{}' (ready_to_launch={})",
                        eff_tenant, plan.ready_to_launch
                    ),
                ),
            )
            .await;
            Ok(plan)
        }
        Err(err) => {
            let err_msg = err.to_string();
            let _ = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "plan_swarm_mission",
                    &format!("{clean_scope_type}:{clean_scope_id}"),
                    "failed",
                    &format!("Swarm planning failed on tenant '{eff_tenant}': {err_msg}"),
                ),
            )
            .await;
            Err(redact_secrets(&err_msg))
        }
    }
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn plan_swarm_mission(
    state: State<'_, AppState>,
    workspace_id: String,
    tenant_id: String,
    scope_type: String,
    scope_id: String,
    sub_id: Option<String>,
    messages: Vec<SwarmPlanMessage>,
    current_draft: Option<SwarmDraftPlan>,
) -> Result<SwarmDraftPlan, String> {
    plan_swarm_mission_with_sub_id_inner(
        &state,
        workspace_id,
        tenant_id,
        scope_type,
        scope_id,
        sub_id,
        messages,
        current_draft,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn start_swarm_mission_inner(
    state: &AppState,
    workspace_id: String,
    scope_type: String,
    scope_id: String,
    tenant_id: String,
    objective: String,
    max_workers: Option<usize>,
    worker_overrides: Option<Vec<SwarmWorkerAssignment>>,
    event_tx: Option<mpsc::UnboundedSender<SwarmStreamEvent>>,
) -> Result<SwarmMission, String> {
    let _ = crate::commands::auth::require_unlocked_epoch(state)?;
    start_swarm_mission_with_sub_id_inner(
        state,
        workspace_id,
        scope_type,
        scope_id,
        None,
        tenant_id,
        objective,
        max_workers,
        worker_overrides,
        event_tx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn start_swarm_mission_with_sub_id_inner(
    state: &AppState,
    workspace_id: String,
    scope_type: String,
    scope_id: String,
    sub_id: Option<String>,
    tenant_id: String,
    objective: String,
    max_workers: Option<usize>,
    worker_overrides: Option<Vec<SwarmWorkerAssignment>>,
    event_tx: Option<mpsc::UnboundedSender<SwarmStreamEvent>>,
) -> Result<SwarmMission, String> {
    let _ = require_unlocked_epoch(state)?;
    start_swarm_mission_with_budget_inner(
        state,
        workspace_id,
        scope_type,
        scope_id,
        sub_id,
        tenant_id,
        objective,
        max_workers,
        worker_overrides,
        event_tx,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn start_swarm_mission_with_budget_inner(
    state: &AppState,
    workspace_id: String,
    scope_type: String,
    scope_id: String,
    sub_id: Option<String>,
    tenant_id: String,
    objective: String,
    max_workers: Option<usize>,
    worker_overrides: Option<Vec<SwarmWorkerAssignment>>,
    event_tx: Option<mpsc::UnboundedSender<SwarmStreamEvent>>,
    budget: Option<SwarmBudgetConfig>,
) -> Result<SwarmMission, String> {
    let start_epoch = require_unlocked_epoch(state)?;
    let (actor, _role) = require_swarm_operator(state, "start_swarm_mission").await?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let snap = state.snapshot()?;
    let policy: AIPolicyConfig = snap.policy.clone();
    if state.kill_switch.is_engaged() || policy.kill_switch_engaged {
        return Err("Global AI Kill Switch is engaged.".into());
    }
    let clean_ws = workspace_id.trim();
    let clean_scope_type = scope_type.trim();
    let clean_scope_id = scope_id.trim();
    let mission_id = format!("swarm_{}", Uuid::new_v4().simple());
    let (reservation, cancel_token) = state.swarm_supervisor.reserve_and_register(
        state,
        &mission_id,
        clean_scope_id,
        sub_id.as_deref().map(str::trim).unwrap_or(""),
        &actor,
    )?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let (norm_scope, eff_tenant) = bind_swarm_scope_and_tenant(
        state,
        clean_ws,
        clean_scope_type,
        clean_scope_id,
        &tenant_id,
        &actor,
    )
    .await?;
    let resolved_sub_id =
        resolve_swarm_sub_id(state, &norm_scope, clean_scope_id, sub_id.as_deref()).await?;
    let clean_obj = redact_secrets(objective.trim());
    if clean_obj.is_empty() {
        return Err("Swarm objective cannot be empty.".into());
    }
    if cancel_token.is_cancelled() {
        return Err("Swarm mission cancelled due to workspace lock.".into());
    }
    ensure_still_unlocked_at_epoch(state, start_epoch)?;

    let settings = snap.settings.clone();
    let secrets = ZeroizeMapGuard(snap.effective_secrets.clone());
    let accessible = tokio::select! {
        biased;
        _ = cancel_token.cancelled() => {
            return Err("Swarm mission cancelled due to workspace lock.".into());
        }
        acc = resolve_cached_or_probe_swarm_models(state, &settings, &secrets.0, false) => acc,
    };
    if cancel_token.is_cancelled() {
        return Err("Swarm mission cancelled due to workspace lock.".into());
    }
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    if let Some(ref ovs) = worker_overrides {
        if !ovs.is_empty() {
            if let Err(reason) = validate_swarm_assignments(ovs, &accessible, &settings, &secrets.0)
            {
                let safe_reason = redact_secrets(&reason);
                if state.is_unlocked_at_epoch(start_epoch) {
                    let _ = audit_repo::append_audit_log(
                        &state.pool(),
                        &redacted_audit_log(
                            &actor,
                            "start_swarm_mission",
                            "model_validation",
                            "denied",
                            &safe_reason,
                        ),
                    )
                    .await;
                }
                return Err(safe_reason);
            }
        }
    }
    let enabled_integrations_len = list_enabled_integration_ids(&settings, Some(&secrets.0)).len();
    let effective_cfg = ChatToolConfig {
        disabled_tools: policy.disabled_tools.clone(),
        ..Default::default()
    };
    if cancel_token.is_cancelled() {
        return Err("Swarm mission cancelled due to workspace lock.".into());
    }
    ensure_still_unlocked_at_epoch(state, start_epoch)?;

    let storage = state.storage();
    let prior_context = tokio::select! {
        biased;
        _ = cancel_token.cancelled() => {
            return Err("Swarm mission cancelled due to workspace lock.".into());
        }
        ctx = build_swarm_prior_context(
            &storage,
            &norm_scope,
            clean_scope_id,
            &resolved_sub_id,
            &eff_tenant,
        ) => ctx,
    };
    #[cfg(test)]
    {
        let key = format!("swarm_pre_spawn:{}", state.workspace_dir.display());
        crate::commands::test_support::maybe_hit_pause_gate(&key).await;
    }
    if cancel_token.is_cancelled() || state.kill_switch.is_engaged() {
        return Err(if state.kill_switch.is_engaged() {
            "Global AI Kill Switch is engaged.".into()
        } else {
            "Swarm mission cancelled due to workspace lock.".into()
        });
    }
    ensure_still_unlocked_at_epoch(state, start_epoch)?;

    let (resolver, placeholder_secrets) = build_credential_lease(&secrets.0);
    drop(secrets);
    let overrides = worker_overrides.unwrap_or_default();
    let eff_budget = budget.unwrap_or_default().clamped();
    let title = format!("Swarm: {}", clean_obj.chars().take(48).collect::<String>());
    let now = Utc::now();
    let mut precreated = SwarmMission {
        id: mission_id.clone(),
        workspace_id: clean_ws.to_string(),
        tenant_id: eff_tenant.clone(),
        scope_type: norm_scope.clone(),
        scope_id: clean_scope_id.to_string(),
        sub_id: resolved_sub_id.clone(),
        title: title.clone(),
        objective: clean_obj.clone(),
        status: "running".into(),
        coordinator_model: resolve_coordinator_model(&settings, &overrides),
        created_by: redact_secrets(&actor),
        created_at: now,
        updated_at: now,
        completed_at: None,
        budget: eff_budget,
        max_phases: eff_budget.max_phases,
        ..Default::default()
    };
    swarm_repo::upsert_mission(&storage.pool, &precreated)
        .await
        .map_err(|e| {
            resolver.clear();
            redact_secrets(&e.to_string())
        })?;

    let cfg = SwarmRunConfig {
        mission_id: mission_id.clone(),
        workspace_id: clean_ws.to_string(),
        tenant_id: eff_tenant.clone(),
        scope_type: norm_scope.clone(),
        scope_id: clean_scope_id.to_string(),
        sub_id: resolved_sub_id,
        title,
        objective: clean_obj,
        prior_context,
        created_by: actor.clone(),
        max_concurrent_workers: max_workers
            .unwrap_or(DEFAULT_MAX_CONCURRENT_WORKERS)
            .clamp(1, 8),
        settings,
        secrets: placeholder_secrets,
        policy,
        effective_cfg,
        worker_overrides: overrides,
        accessible_models: Some(accessible),
        ..Default::default()
    };
    let options = SwarmExecutionOptions {
        existing_mission_id: None,
        budget: Some(eff_budget),
        credential_resolver: Some(Arc::clone(&resolver) as Arc<dyn SwarmCredentialResolver>),
        event_sink: event_tx.clone(),
        initial_seq_id: Some(0),
        precreated_mission: Some(precreated.clone()),
    };
    let params = SpawnMissionParams {
        storage: storage.clone(),
        cancel_token,
        resolver,
        start_epoch,
        cfg,
        options,
        precreated_mission: precreated.clone(),
        event_sink_mirror: event_tx,
        actor: actor.clone(),
        audit_action: "start_swarm_mission",
        enabled_integrations_len,
        post_summary_on_complete: true,
    };
    if let Err(err) = state
        .swarm_supervisor
        .activate_and_spawn(state, reservation, params)
    {
        precreated.status = "cancelled".into();
        precreated.updated_at = Utc::now();
        precreated.completed_at = Some(precreated.updated_at);
        let _ = swarm_repo::upsert_mission(&storage.pool, &precreated).await;
        return Err(err);
    }
    storage.emit_sync(
        "swarm_mission_updated",
        &norm_scope,
        clean_scope_id,
        &precreated.id,
    );
    if state.is_unlocked_at_epoch(start_epoch) {
        let _ = audit_repo::append_audit_log(
            &storage.pool,
            &redacted_audit_log(
                &actor,
                "start_swarm_mission",
                &precreated.id,
                "ok",
                &format!(
                    "Launched detached swarm mission '{}' on tenant '{}' (status=running, enabled_integrations={enabled_integrations_len})",
                    precreated.id, precreated.tenant_id
                ),
            ),
        )
        .await;
    }
    Ok(precreated)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn start_swarm_mission(
    state: State<'_, AppState>,
    workspace_id: String,
    scope_type: String,
    scope_id: String,
    sub_id: Option<String>,
    tenant_id: String,
    objective: String,
    max_workers: Option<usize>,
    worker_overrides: Option<Vec<SwarmWorkerAssignment>>,
    on_event: Channel<SwarmStreamEvent>,
    budget: Option<SwarmBudgetConfig>,
) -> Result<SwarmMission, String> {
    let start_epoch = require_unlocked_epoch(&state)?;
    let tx = spawn_channel_forwarder(
        on_event,
        Arc::clone(&state.auth),
        Arc::clone(&state.auth_epoch),
        start_epoch,
    );
    start_swarm_mission_with_budget_inner(
        &state,
        workspace_id,
        scope_type,
        scope_id,
        sub_id,
        tenant_id,
        objective,
        max_workers,
        worker_overrides,
        Some(tx),
        budget,
    )
    .await
}

#[tauri::command]
pub async fn steer_swarm_worker(
    state: State<'_, AppState>,
    workspace_id: String,
    tenant_id: String,
    mission_id: String,
    worker_role: String,
    instruction: String,
) -> Result<(), String> {
    let _ = require_unlocked_epoch(&state)?;
    steer_swarm_worker_inner(
        &state,
        workspace_id,
        tenant_id,
        mission_id,
        worker_role,
        instruction,
    )
    .await
}

#[tauri::command]
pub async fn stop_swarm_mission(
    state: State<'_, AppState>,
    workspace_id: String,
    tenant_id: String,
    mission_id: String,
) -> Result<(), String> {
    let _ = require_unlocked_epoch(&state)?;
    stop_swarm_mission_inner(&state, workspace_id, tenant_id, mission_id).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn create_swarm_schedule(
    state: State<'_, AppState>,
    workspace_id: String,
    tenant_id: String,
    kind: String,
    prompt: String,
    cron_expr: Option<String>,
    timezone: String,
    ttl_secs: Option<u64>,
) -> Result<SwarmSchedule, String> {
    create_swarm_schedule_inner(
        &state,
        workspace_id,
        tenant_id,
        kind,
        prompt,
        cron_expr,
        timezone,
        ttl_secs,
    )
    .await
}

pub async fn list_swarm_schedules_inner(
    state: &AppState,
    workspace_id: String,
    tenant_id: Option<String>,
) -> Result<Vec<SwarmSchedule>, String> {
    let _actor = authorize_analyst_or_admin(state, "list_swarm_schedules").await?;
    let eff_tenant = tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("global");
    swarm_repo::list_schedules(&state.pool(), workspace_id.trim(), eff_tenant)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_swarm_schedules(
    state: State<'_, AppState>,
    workspace_id: String,
    tenant_id: Option<String>,
) -> Result<Vec<SwarmSchedule>, String> {
    list_swarm_schedules_inner(&state, workspace_id, tenant_id).await
}

#[tauri::command]
pub async fn delete_swarm_schedule(
    state: State<'_, AppState>,
    workspace_id: String,
    tenant_id: String,
    schedule_id: String,
) -> Result<(), String> {
    delete_swarm_schedule_inner(&state, workspace_id, tenant_id, schedule_id).await
}

#[tauri::command]
pub async fn list_swarm_accessible_models(
    state: State<'_, AppState>,
    force_refresh: Option<bool>,
) -> Result<AccessibleSwarmModelsReport, String> {
    list_swarm_accessible_models_inner(&state, force_refresh).await
}
