//! Swarm v2 checkpoint resumption, sequenced event cursor replay, and artifact retrieval IPC.

use crate::commands::auth::{ensure_still_unlocked_at_epoch, require_unlocked_epoch};
use crate::commands::chat_core::ensure_scope_access;
use crate::commands::rbac::{
    authorize_analyst_or_admin, redacted_audit_log, require_swarm_operator, CallerRole,
};
use crate::commands::swarm_ops::resolve_cached_or_probe_swarm_models;
use crate::state::AppState;
use crate::swarm_supervisor::{
    build_credential_lease, spawn_channel_forwarder, SpawnMissionParams, ZeroizeMapGuard,
};
use chrono::Utc;
use soclens_ai::compaction::build_swarm_prior_context;
use soclens_ai::swarm::{
    is_valid_swarm_artifact_id, SwarmCredentialResolver, SwarmExecutionOptions, SwarmRunConfig,
    DEFAULT_MAX_CONCURRENT_WORKERS,
};
use soclens_core::integrations::list_enabled_integration_ids;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    normalize_chat_tenant_id, ChatToolConfig, SwarmArtifactRecord, SwarmMission,
    SwarmSequencedEvent, SwarmStreamEvent,
};
use soclens_storage::{audit_repo, channels_repo, queue_repo, swarm_repo, swarm_v2_repo};
use std::sync::Arc;
use tauri::ipc::{Channel, JavaScriptChannelId};
use tauri::State;
use tokio::sync::mpsc;

pub const ARTIFACT_NOT_FOUND_ERR: &str = "Artifact not found or access denied.";

async fn audit(
    state: &AppState,
    epoch: u64,
    action: &str,
    actor: &str,
    target: &str,
    status: &str,
    detail: &str,
) {
    if state.is_unlocked_at_epoch(epoch) {
        let entry = redacted_audit_log(actor, action, target, status, detail);
        let _ = audit_repo::append_audit_log(&state.pool(), &entry).await;
    }
}

pub(crate) async fn load_authorized_mission(
    state: &AppState,
    epoch: u64,
    action: &str,
    actor: &str,
    workspace_id: &str,
    tenant_id: &str,
    mission_id: &str,
) -> Result<(SwarmMission, String), String> {
    let (ws, ten, id) = (workspace_id.trim(), tenant_id.trim(), mission_id.trim());
    if ws.is_empty() || ten.is_empty() || id.is_empty() {
        return Err("Workspace ID, tenant ID, and mission ID are required.".into());
    }
    let pool = state.pool();
    let mission = swarm_repo::get_mission(&pool, id, ws, ten)
        .await
        .map_err(|e| redact_secrets(&e.to_string()))?
        .filter(|m| m.workspace_id == ws && m.tenant_id == ten)
        .ok_or_else(|| format!("Swarm mission `{}` not found.", redact_secrets(id)))?;
    let norm_scope = mission.scope_type.trim().to_ascii_lowercase();
    if norm_scope != "channel" && norm_scope != "queue" {
        return Err(format!(
            "Unsupported Swarm scope_type '{}'.",
            redact_secrets(&mission.scope_type)
        ));
    }
    if let Err(err) = ensure_scope_access(state, &norm_scope, &mission.scope_id, actor).await {
        audit(state, epoch, action, actor, &mission.id, "denied", &err).await;
        return Err(err);
    }
    if norm_scope == "queue" {
        let alert = queue_repo::get_queue_item(&pool, &mission.scope_id)
            .await
            .map_err(|e| redact_secrets(&e.to_string()))?
            .ok_or_else(|| {
                format!(
                    "Queue alert '{}' not found.",
                    redact_secrets(&mission.scope_id)
                )
            })?;
        if alert.workspace_id.trim() != ws {
            let err = "Permission denied: queue alert does not belong to the requested workspace.";
            audit(state, epoch, action, actor, &mission.id, "denied", err).await;
            return Err(err.into());
        }
        if normalize_chat_tenant_id(&alert.tenant_id) != ten {
            let err = "Permission denied: queue alert tenant does not match mission tenant.";
            audit(state, epoch, action, actor, &mission.id, "denied", err).await;
            return Err(err.into());
        }
    } else if let Some(ch) = channels_repo::get_channel(&pool, &mission.scope_id)
        .await
        .map_err(|e| redact_secrets(&e.to_string()))?
    {
        if !ch.workspace_id.trim().eq_ignore_ascii_case(ws) {
            let err = "Permission denied: channel does not belong to the requested workspace.";
            audit(state, epoch, action, actor, &mission.id, "denied", err).await;
            return Err(err.into());
        }
    }
    Ok((mission, norm_scope))
}

pub async fn resume_swarm_mission_inner(
    state: &AppState,
    workspace_id: String,
    tenant_id: String,
    mission_id: String,
    event_tx: Option<mpsc::UnboundedSender<SwarmStreamEvent>>,
) -> Result<SwarmMission, String> {
    let start_epoch = require_unlocked_epoch(state)?;
    let action = "resume_swarm_mission";
    let (actor, caller_role) = require_swarm_operator(state, action).await?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let snap = state.snapshot()?;
    let policy = snap.policy.clone();
    if state.kill_switch.is_engaged() || policy.kill_switch_engaged {
        return Err("Global AI Kill Switch is engaged.".into());
    }
    let (mut mission, norm_scope) = load_authorized_mission(
        state,
        start_epoch,
        action,
        &actor,
        &workspace_id,
        &tenant_id,
        &mission_id,
    )
    .await?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;

    if caller_role != CallerRole::Admin && !mission.created_by.eq_ignore_ascii_case(&actor) {
        let detail = "Tier-2 analyst attempted to resume another operator's swarm mission";
        audit(
            state,
            start_epoch,
            action,
            &actor,
            &mission.id,
            "denied",
            detail,
        )
        .await;
        return Err(
            "Permission denied: Tier-2 analysts may only resume their own swarm missions.".into(),
        );
    }
    if !matches!(mission.status.as_str(), "paused_checkpoint" | "error") {
        let msg = format!(
            "Swarm mission `{}` cannot be resumed from status '{}'.",
            mission.id, mission.status
        );
        audit(
            state,
            start_epoch,
            action,
            &actor,
            &mission.id,
            "denied",
            &msg,
        )
        .await;
        return Err(msg);
    }

    let (reservation, cancel_token) = state.swarm_supervisor.reserve_and_register(
        state,
        &mission.id,
        &mission.scope_id,
        &mission.sub_id,
        &actor,
    )?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;

    let settings = snap.settings.clone();
    let raw_secrets = ZeroizeMapGuard(snap.effective_secrets.clone());
    let accessible = tokio::select! {
        biased;
        _ = cancel_token.cancelled() => {
            return Err("Swarm mission cancelled due to workspace lock.".into());
        }
        acc = resolve_cached_or_probe_swarm_models(state, &settings, &raw_secrets.0, false) => acc,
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
            &mission.scope_id,
            &mission.sub_id,
            &mission.tenant_id,
        ) => ctx,
    };
    if cancel_token.is_cancelled() || state.kill_switch.is_engaged() {
        return Err("Swarm mission cancelled before resume.".into());
    }
    ensure_still_unlocked_at_epoch(state, start_epoch)?;

    let enabled_integrations_len =
        list_enabled_integration_ids(&settings, Some(&raw_secrets.0)).len();
    let (resolver, placeholder_secrets) = build_credential_lease(&raw_secrets.0);
    drop(raw_secrets);

    let prev_status = mission.status.clone();
    let prev_completed = mission.completed_at;
    let budget = mission.budget.clamped();
    mission.status = "running".into();
    mission.completed_at = None;
    mission.updated_at = Utc::now();
    mission.budget = budget;
    mission.max_phases = budget.max_phases;
    swarm_repo::upsert_mission(&storage.pool, &mission)
        .await
        .map_err(|e| {
            resolver.clear();
            redact_secrets(&e.to_string())
        })?;

    let cfg = SwarmRunConfig {
        mission_id: mission.id.clone(),
        workspace_id: mission.workspace_id.clone(),
        tenant_id: mission.tenant_id.clone(),
        scope_type: norm_scope.clone(),
        scope_id: mission.scope_id.clone(),
        sub_id: mission.sub_id.clone(),
        title: mission.title.clone(),
        objective: mission.objective.clone(),
        prior_context,
        created_by: mission.created_by.clone(),
        max_concurrent_workers: DEFAULT_MAX_CONCURRENT_WORKERS,
        settings,
        secrets: placeholder_secrets,
        policy: policy.clone(),
        effective_cfg: ChatToolConfig {
            disabled_tools: policy.disabled_tools,
            ..Default::default()
        },
        accessible_models: Some(accessible),
        ..Default::default()
    };
    let options = SwarmExecutionOptions {
        existing_mission_id: Some(mission.id.clone()),
        budget: Some(budget),
        credential_resolver: Some(Arc::clone(&resolver) as Arc<dyn SwarmCredentialResolver>),
        event_sink: event_tx.clone(),
        initial_seq_id: Some(mission.last_seq_id),
        precreated_mission: Some(mission.clone()),
    };
    let params = SpawnMissionParams {
        storage: storage.clone(),
        cancel_token,
        resolver,
        start_epoch,
        cfg,
        options,
        precreated_mission: mission.clone(),
        event_sink_mirror: event_tx,
        actor: actor.clone(),
        audit_action: action,
        enabled_integrations_len,
        post_summary_on_complete: true,
    };
    if let Err(err) = state
        .swarm_supervisor
        .activate_and_spawn(state, reservation, params)
    {
        mission.status = prev_status;
        mission.completed_at = prev_completed;
        mission.updated_at = Utc::now();
        let _ = swarm_repo::upsert_mission(&storage.pool, &mission).await;
        return Err(err);
    }
    storage.emit_sync(
        "swarm_mission_updated",
        &norm_scope,
        &mission.scope_id,
        &mission.id,
    );
    audit(
        state,
        start_epoch,
        action,
        &actor,
        &mission.id,
        "ok",
        &format!(
            "Resumed swarm mission '{}' on tenant '{}'",
            mission.id, mission.tenant_id
        ),
    )
    .await;
    Ok(mission)
}

#[tauri::command]
pub async fn resume_swarm_mission<R: tauri::Runtime>(
    webview: tauri::WebviewWindow<R>,
    state: State<'_, AppState>,
    workspace_id: String,
    tenant_id: String,
    mission_id: String,
    on_event: Option<JavaScriptChannelId>,
) -> Result<SwarmMission, String> {
    let start_epoch = require_unlocked_epoch(&state)?;
    let tx = on_event.map(|id| {
        let ch: Channel<SwarmStreamEvent> = id.channel_on(webview.as_ref().clone());
        spawn_channel_forwarder(
            ch,
            Arc::clone(&state.auth),
            Arc::clone(&state.auth_epoch),
            start_epoch,
        )
    });
    resume_swarm_mission_inner(&state, workspace_id, tenant_id, mission_id, tx).await
}

pub async fn get_swarm_events_since_inner(
    state: &AppState,
    workspace_id: String,
    tenant_id: String,
    mission_id: String,
    after_seq_id: i64,
    limit: Option<i64>,
) -> Result<Vec<SwarmSequencedEvent>, String> {
    let start_epoch = require_unlocked_epoch(state)?;
    let action = "get_swarm_events_since";
    let actor = authorize_analyst_or_admin(state, action).await?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let (mission, _) = load_authorized_mission(
        state,
        start_epoch,
        action,
        &actor,
        &workspace_id,
        &tenant_id,
        &mission_id,
    )
    .await?;
    let bounded = limit.unwrap_or(200).clamp(1, 1000);
    let events = swarm_v2_repo::list_events_since(
        &state.pool(),
        &mission.id,
        &mission.workspace_id,
        &mission.tenant_id,
        after_seq_id.max(0),
        bounded,
    )
    .await
    .map_err(|e| redact_secrets(&e.to_string()))?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    Ok(events)
}

#[tauri::command]
pub async fn get_swarm_events_since(
    state: State<'_, AppState>,
    workspace_id: String,
    tenant_id: String,
    mission_id: String,
    after_seq_id: i64,
    limit: Option<i64>,
) -> Result<Vec<SwarmSequencedEvent>, String> {
    let _ = require_unlocked_epoch(&state)?;
    get_swarm_events_since_inner(
        &state,
        workspace_id,
        tenant_id,
        mission_id,
        after_seq_id,
        limit,
    )
    .await
}

pub async fn get_swarm_artifact_inner(
    state: &AppState,
    workspace_id: String,
    tenant_id: String,
    artifact_id: String,
) -> Result<SwarmArtifactRecord, String> {
    let start_epoch = require_unlocked_epoch(state)?;
    let action = "get_swarm_artifact";
    let actor = authorize_analyst_or_admin(state, action).await?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let (ws, ten, art_id) = (workspace_id.trim(), tenant_id.trim(), artifact_id.trim());
    let safe_target = redact_secrets(art_id);
    if ws.is_empty() || ten.is_empty() || !is_valid_swarm_artifact_id(art_id) {
        audit(
            state,
            start_epoch,
            action,
            &actor,
            &safe_target,
            "denied",
            "Invalid artifact ID or empty scope",
        )
        .await;
        return Err(ARTIFACT_NOT_FOUND_ERR.into());
    }
    let Some(artifact) = swarm_v2_repo::get_artifact(&state.pool(), art_id, ws, ten)
        .await
        .ok()
        .flatten()
        .filter(|a| a.workspace_id == ws && a.tenant_id == ten)
    else {
        audit(
            state,
            start_epoch,
            action,
            &actor,
            &safe_target,
            "denied",
            "Artifact not found in scope",
        )
        .await;
        return Err(ARTIFACT_NOT_FOUND_ERR.into());
    };
    if load_authorized_mission(
        state,
        start_epoch,
        action,
        &actor,
        ws,
        ten,
        &artifact.mission_id,
    )
    .await
    .is_err()
    {
        return Err(ARTIFACT_NOT_FOUND_ERR.into());
    }
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    audit(
        state,
        start_epoch,
        action,
        &actor,
        &artifact.id,
        "ok",
        &format!(
            "Read artifact '{}' ({} bytes) for mission '{}'",
            artifact.id, artifact.byte_len, artifact.mission_id
        ),
    )
    .await;
    Ok(artifact)
}

#[tauri::command]
pub async fn get_swarm_artifact(
    state: State<'_, AppState>,
    workspace_id: String,
    tenant_id: String,
    artifact_id: String,
) -> Result<SwarmArtifactRecord, String> {
    let _ = require_unlocked_epoch(&state)?;
    get_swarm_artifact_inner(&state, workspace_id, tenant_id, artifact_id).await
}
