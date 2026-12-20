//! Core workspace bootstrap, dual-chat execution, presence, and queue triage commands.

use crate::commands::queue_v2;
use crate::commands::rbac::{
    redacted_audit_log, refresh_active_db_admin_rows, refresh_and_is_caller_admin,
    resolve_caller_rbac_role, resolve_caller_role, resolve_verified_identity, CallerRole,
};
use crate::hydration::{redact_connector_settings_with_db_rows, summarize_configured_secrets};
use crate::ipc_error::IpcError;
use crate::state::AppState;
use chrono::Utc;
use soclens_ai::naming::{is_generic_placeholder_title, slugify_title};
use soclens_ai::orchestrator::{
    execute_dual_chat_turn_with_stream, ActiveRunInfo, ChatTurnParams, StreamDelta,
    StreamDeltaCallback,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertTriageThread, BootstrapState, Channel, ChannelKind, ChatMessage,
    ChatToolConfig, LiveChatState, ShareScope,
};
use soclens_sigma::SigmaConversionProfile;
use soclens_storage::{
    audit_repo, channels_repo, groups_repo, knowledge_repo, presence_repo, queue_repo,
};
use std::collections::HashSet;
use std::sync::Arc;
use tauri::ipc::{Channel as TauriChannel, JavaScriptChannelId};
use tauri::State;
use uuid::Uuid;

pub(crate) async fn ensure_scope_access(
    state: &AppState,
    scope_type: &str,
    scope_id: &str,
    analyst_id: &str,
) -> Result<(), String> {
    let norm_scope = scope_type.trim().to_ascii_lowercase();
    let clean_id = scope_id.trim();
    if clean_id.is_empty() {
        return Err("Permission denied: scope_id is required.".into());
    }
    match norm_scope.as_str() {
        "channel" => {
            let allowed = channels_repo::can_access_channel(&state.pool(), clean_id, analyst_id)
                .await
                .map_err(|e| e.to_string())?;
            if !allowed {
                return Err(format!(
                    "Permission denied: cannot access channel `{clean_id}`."
                ));
            }
            Ok(())
        }
        "queue" => {
            let alert = queue_repo::get_queue_item(&state.pool(), clean_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("Permission denied: queue alert `{clean_id}` not found."))?;
            if alert.workspace_id.trim().is_empty() {
                return Err(format!(
                    "Permission denied: queue alert `{clean_id}` has no workspace scope."
                ));
            }
            Ok(())
        }
        other => Err(format!(
            "Permission denied: unsupported scope_type `{}`.",
            redact_secrets(other)
        )),
    }
}

pub async fn get_bootstrap_state_inner(state: &AppState) -> Result<BootstrapState, String> {
    crate::commands::auth::require_unlocked(state)?;
    let mut workspaces = state
        .storage()
        .list_workspaces()
        .await
        .map_err(|e| e.to_string())?;
    // Strip any credential-bearing postgres_url before returning over IPC.
    for ws in &mut workspaces {
        ws.postgres_url = None;
    }
    let mut active_workspace = workspaces
        .first()
        .cloned()
        .ok_or_else(|| "No workspace configured".to_string())?;
    active_workspace.postgres_url = None;

    let prev_db_rows = state.snapshot()?.db_admin_rows.clone();
    let mut db_rows = refresh_active_db_admin_rows(state).await?;
    crate::hydration_commit::rehydrate_if_admin_rows_changed(state, &prev_db_rows, &mut db_rows)
        .await;
    let snap = state.snapshot()?;
    let mut prefs = snap.preferences.clone();
    let identity = resolve_verified_identity(state)?;
    let (is_admin, caller_role) = resolve_caller_rbac_role(state)?;
    let (channels, chat_groups, queue_items, discovered_tenants) = tokio::try_join!(
        async {
            channels_repo::list_channels(&state.pool(), &active_workspace.id, &identity.analyst_id)
                .await
                .map_err(|e| e.to_string())
        },
        async {
            groups_repo::list_chat_groups(&state.pool(), &active_workspace.id, &identity.analyst_id)
                .await
                .map_err(|e| e.to_string())
        },
        async {
            queue_repo::list_queue_items(&state.pool(), &active_workspace.id)
                .await
                .map_err(|e| e.to_string())
        },
        async {
            Ok::<Vec<soclens_core::DiscoveredTenant>, String>(
                knowledge_repo::list_discovered_tenants(&state.pool())
                    .await
                    .unwrap_or_default(),
            )
        }
    )?;
    let snap = state.snapshot()?;
    let policy = snap.policy.clone();
    let branding = snap.branding.clone();
    let mut settings = snap.settings.clone();
    settings.custom_fields.retain(|k, _| {
        !matches!(
            k.trim().to_ascii_lowercase().as_str(),
            "db_dsn" | "postgres_url"
        )
    });

    let active_runs: Vec<ActiveRunInfo> = state.kill_switch.list_active_runs();
    let (configured_secrets, secret_sources) =
        summarize_configured_secrets(&snap.effective_secrets, &snap.effective_secret_sources);
    let enabled_integrations: Vec<String> =
        soclens_core::integrations::list_enabled_integration_ids(
            &settings,
            Some(&snap.effective_secrets),
        )
        .into_iter()
        .map(str::to_string)
        .collect();
    let db_controlled_count = db_rows.len();
    redact_connector_settings_with_db_rows(&mut settings, Some(&mut prefs), &db_rows, false);

    Ok(BootstrapState {
        workspaces,
        active_workspace,
        channels,
        chat_groups,
        queue_items,
        identity,
        policy,
        preferences: prefs,
        branding,
        settings,
        active_runs: active_runs
            .into_iter()
            .map(|r| serde_json::to_value(r).unwrap_or_default())
            .collect(),
        configured_secrets,
        secret_sources,
        db_controlled_count,
        discovered_tenants,
        enabled_integrations,
        is_admin,
        caller_role,
        read_only_tool_count: soclens_core::tools::list_readonly_tools().len(),
        redactor_active: true,
    })
}

#[tauri::command]
pub async fn get_bootstrap_state(
    state: State<'_, AppState>,
) -> Result<BootstrapState, crate::ipc_error::IpcError> {
    get_bootstrap_state_inner(&state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[allow(clippy::too_many_arguments)]
pub async fn create_channel_inner(
    state: &AppState,
    name: String,
    kind: String,
    topic: String,
    is_shared: bool,
    share_scope: Option<ShareScope>,
    shared_with: Option<Vec<String>>,
    group_id: Option<String>,
) -> Result<Channel, String> {
    let identity = resolve_verified_identity(state)?;
    let eff_scope = share_scope.unwrap_or(if is_shared {
        ShareScope::Team
    } else {
        ShareScope::Private
    });

    let eff_shared_with = if eff_scope == ShareScope::Users {
        let owner_lower = identity.analyst_id.trim().to_ascii_lowercase();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for u in shared_with.unwrap_or_default() {
            let trimmed = u.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            if lower == owner_lower || !seen.insert(lower) {
                continue;
            }
            out.push(trimmed.to_string());
        }
        if out.is_empty() {
            return Err(
                "Validation error: Select at least one recipient user when sharing with specific users."
                    .into(),
            );
        }
        out
    } else {
        Vec::new()
    };

    let clean_group_id = group_id
        .map(|g| g.trim().to_string())
        .filter(|g| !g.is_empty());
    if let Some(ref gid) = clean_group_id {
        let group = groups_repo::get_chat_group(&state.pool(), gid)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Not found: Chat group `{gid}` not found."))?;
        if !group.is_shared {
            let valid_private = group
                .owner
                .trim()
                .eq_ignore_ascii_case(identity.analyst_id.trim())
                && eff_scope == ShareScope::Private;
            if !valid_private {
                return Err(
                    "Permission denied: Private groups may only contain private channels owned by you."
                        .into(),
                );
            }
        }
    }

    let trimmed_name = name.trim();
    let title_locked = !is_generic_placeholder_title(trimmed_name);
    let display_name = if trimmed_name.is_empty() {
        "New Chat".to_string()
    } else {
        trimmed_name.to_string()
    };
    let now = Utc::now();
    let ch = Channel {
        id: format!("ch_{}", Uuid::new_v4().simple()),
        workspace_id: "ws_default".into(),
        slug: slugify_title(&display_name),
        name: display_name,
        kind: match kind.as_str() {
            "incident_channel" => ChannelKind::IncidentChannel,
            "persona_dm" => ChannelKind::PersonaDm,
            _ => ChannelKind::HuntChannel,
        },
        is_shared: eff_scope == ShareScope::Team,
        share_scope: eff_scope,
        shared_with: eff_shared_with,
        group_id: clean_group_id,
        sort_order: 0,
        is_pinned: false,
        auto_named: false,
        title_locked,
        tool_config: ChatToolConfig::default(),
        owner: identity.analyst_id,
        topic,
        persona_id: None,
        unread_count: 0,
        created_at: now,
        updated_at: now,
    };
    channels_repo::upsert_channel(&state.pool(), &ch)
        .await
        .map_err(|e| e.to_string())?;
    state
        .storage()
        .emit_sync("channels_updated", "channel", &ch.id, "default");
    Ok(ch)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn create_channel(
    state: State<'_, AppState>,
    name: String,
    kind: String,
    topic: String,
    is_shared: bool,
    share_scope: Option<ShareScope>,
    shared_with: Option<Vec<String>>,
    group_id: Option<String>,
) -> Result<Channel, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    create_channel_inner(
        &state,
        name,
        kind,
        topic,
        is_shared,
        share_scope,
        shared_with,
        group_id,
    )
    .await
    .map_err(crate::ipc_error::IpcError::from)
}

pub async fn get_chat_messages_inner(
    state: &AppState,
    scope_type: String,
    scope_id: String,
    sub_id: String,
) -> Result<Vec<ChatMessage>, String> {
    let identity = resolve_verified_identity(state)?;
    ensure_scope_access(state, &scope_type, &scope_id, &identity.analyst_id).await?;
    channels_repo::list_chat_messages(&state.pool(), &scope_type, &scope_id, &sub_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_chat_messages(
    state: State<'_, AppState>,
    scope_type: String,
    scope_id: String,
    sub_id: String,
) -> Result<Vec<ChatMessage>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    get_chat_messages_inner(&state, scope_type, scope_id, sub_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn get_live_chat_states_inner(
    state: &AppState,
    scope_type: String,
    scope_id: String,
    sub_id: String,
) -> Result<Vec<LiveChatState>, String> {
    let identity = resolve_verified_identity(state)?;
    ensure_scope_access(state, &scope_type, &scope_id, &identity.analyst_id).await?;
    presence_repo::list_live_chat_states(&state.pool(), &scope_type, &scope_id, &sub_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_live_chat_states(
    state: State<'_, AppState>,
    scope_type: String,
    scope_id: String,
    sub_id: String,
) -> Result<Vec<LiveChatState>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    get_live_chat_states_inner(&state, scope_type, scope_id, sub_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[allow(clippy::too_many_arguments)]
pub async fn send_chat_message_inner(
    state: &AppState,
    scope_type: String,
    scope_id: String,
    sub_id: String,
    prompt: String,
    tenant_id: String,
    persona_prompt: String,
    provider_override: Option<String>,
    model_override: Option<String>,
    reasoning_effort: Option<String>,
    enable_tools: Option<bool>,
) -> Result<ChatMessage, String> {
    send_chat_message_with_tools_inner(
        state,
        scope_type,
        scope_id,
        sub_id,
        prompt,
        tenant_id,
        persona_prompt,
        provider_override,
        model_override,
        reasoning_effort,
        enable_tools,
        None,
    )
    .await
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum ChatStreamEvent {
    Thinking(String),
    Token(String),
    ToolTrace(soclens_core::ToolTrace),
    MatchedFinding(String),
    SigmaCard(soclens_core::SigmaEmbedCard),
    Done(Box<ChatMessage>),
    Error(IpcError),
}

#[allow(clippy::too_many_arguments)]
pub async fn send_chat_message_with_tools_inner(
    state: &AppState,
    scope_type: String,
    scope_id: String,
    sub_id: String,
    prompt: String,
    tenant_id: String,
    persona_prompt: String,
    provider_override: Option<String>,
    model_override: Option<String>,
    reasoning_effort: Option<String>,
    enable_tools: Option<bool>,
    tool_config: Option<ChatToolConfig>,
) -> Result<ChatMessage, String> {
    send_chat_message_with_stream_inner(
        state,
        scope_type,
        scope_id,
        sub_id,
        prompt,
        tenant_id,
        persona_prompt,
        provider_override,
        model_override,
        reasoning_effort,
        enable_tools,
        tool_config,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn send_chat_message_with_stream_inner(
    state: &AppState,
    scope_type: String,
    scope_id: String,
    sub_id: String,
    prompt: String,
    tenant_id: String,
    persona_prompt: String,
    provider_override: Option<String>,
    model_override: Option<String>,
    reasoning_effort: Option<String>,
    enable_tools: Option<bool>,
    tool_config: Option<ChatToolConfig>,
    on_delta: Option<StreamDeltaCallback>,
) -> Result<ChatMessage, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let identity = resolve_verified_identity(state)?;
    let norm_scope = scope_type.trim().to_ascii_lowercase();
    if norm_scope != "channel" && norm_scope != "queue" {
        return Err(format!(
            "Unsupported chat scope_type `{}`.",
            redact_secrets(scope_type.trim())
        ));
    }
    let pre_run_id = format!("run_{}", uuid::Uuid::new_v4().simple());
    let pre_cancel_tok = state
        .kill_switch
        .try_register_run(soclens_ai::orchestrator::ActiveRunInfo {
            run_id: pre_run_id.clone(),
            scope_type: norm_scope.clone(),
            scope_id: scope_id.clone(),
            sub_id: sub_id.clone(),
            analyst: identity.analyst_id.clone(),
        })
        .map_err(|e| e.to_string())?;
    struct PreRunCleanup<'a> {
        ks: &'a soclens_ai::orchestrator::KillSwitchController,
        id: Option<String>,
    }
    impl Drop for PreRunCleanup<'_> {
        fn drop(&mut self) {
            if let Some(ref id) = self.id {
                self.ks.unregister_run(id);
            }
        }
    }
    let mut pre_cleanup = PreRunCleanup {
        ks: &state.kill_switch,
        id: Some(pre_run_id.clone()),
    };
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;

    ensure_scope_access(state, &norm_scope, &scope_id, &identity.analyst_id).await?;
    let _ = refresh_active_db_admin_rows(state).await?;
    let caller_role = resolve_caller_role(state)?;
    let caller_can_operate_swarm = caller_role >= CallerRole::Tier2Analyst;
    let caller_id = identity.analyst_id.clone();
    let eff_tenant_id = if norm_scope == "queue" {
        let alert = queue_repo::get_queue_item(&state.pool(), scope_id.trim())
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Not found: Queue alert `{}` not found.", scope_id.trim()))?;
        let trimmed_sub = sub_id.trim();
        if !trimmed_sub.is_empty() && !trimmed_sub.eq_ignore_ascii_case("default") {
            if let Some(thr) = queue_repo::get_triage_thread(&state.pool(), trimmed_sub)
                .await
                .map_err(|e| e.to_string())?
            {
                if thr.alert_id.trim() != scope_id.trim() {
                    return Err(
                        "Permission denied: triage thread does not belong to target alert.".into(),
                    );
                }
            }
        }
        let t = alert.tenant_id.trim();
        match soclens_ai::tool_exec::ToolTenantScope::from_canonical_scope_and_tenant("queue", t)? {
            soclens_ai::tool_exec::ToolTenantScope::Scoped(tid) => tid,
            soclens_ai::tool_exec::ToolTenantScope::UnscopedHunt => {
                return Err("Queue scope must resolve to an explicit tenant.".into());
            }
        }
    } else {
        let _ = soclens_ai::tool_exec::ToolTenantScope::from_canonical_scope_and_tenant(
            &norm_scope,
            &tenant_id,
        )?;
        tenant_id
    };
    if pre_cancel_tok.is_cancelled() {
        return Err("Run cancelled".to_string());
    }
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let snap = state.snapshot()?;
    let settings = snap.settings.clone();
    let secrets = snap.effective_secrets.clone();
    let policy = snap.policy.clone();
    pre_cleanup.id = None;

    execute_dual_chat_turn_with_stream(
        &state.storage(),
        &state.kill_switch,
        ChatTurnParams {
            scope_type: norm_scope,
            scope_id,
            sub_id,
            analyst: identity.analyst_id,
            tenant_id: eff_tenant_id,
            prompt,
            persona_system_prompt: persona_prompt,
            settings,
            secrets,
            policy,
            sigma_profile: SigmaConversionProfile::default(),
            provider_override,
            model_override,
            reasoning_effort,
            enable_tools: enable_tools.unwrap_or(true),
            is_swarm_worker: false,
            caller_can_operate_swarm,
            caller_id,
            pre_registered_run: Some((pre_run_id, pre_cancel_tok)),
        },
        tool_config,
        on_delta,
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn send_chat_message<R: tauri::Runtime>(
    webview: tauri::WebviewWindow<R>,
    state: State<'_, AppState>,
    scope_type: String,
    scope_id: String,
    sub_id: String,
    prompt: String,
    tenant_id: String,
    persona_prompt: String,
    provider_override: Option<String>,
    model_override: Option<String>,
    reasoning_effort: Option<String>,
    enable_tools: Option<bool>,
    tool_config: Option<ChatToolConfig>,
    on_event: Option<JavaScriptChannelId>,
) -> Result<ChatMessage, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    let channel: Option<TauriChannel<ChatStreamEvent>> =
        on_event.map(|id| id.channel_on(webview.as_ref().clone()));
    let on_delta: Option<StreamDeltaCallback> = channel.as_ref().map(|ch| {
        let ch = ch.clone();
        Arc::new(move |delta: StreamDelta| {
            let evt = match delta {
                StreamDelta::Thinking(t) => ChatStreamEvent::Thinking(t),
                StreamDelta::Token(t) => ChatStreamEvent::Token(t),
                StreamDelta::ToolTrace(t) | StreamDelta::GuardRejection(t) => {
                    ChatStreamEvent::ToolTrace(t)
                }
                StreamDelta::MatchedFinding(m) => ChatStreamEvent::MatchedFinding(m),
                StreamDelta::SigmaCard(c) => ChatStreamEvent::SigmaCard(c),
            };
            let _ = ch.send(evt);
        }) as StreamDeltaCallback
    });

    match send_chat_message_with_stream_inner(
        &state,
        scope_type,
        scope_id,
        sub_id,
        prompt,
        tenant_id,
        persona_prompt,
        provider_override,
        model_override,
        reasoning_effort,
        enable_tools,
        tool_config,
        on_delta,
    )
    .await
    {
        Ok(msg) => {
            if let Some(ch) = &channel {
                let _ = ch.send(ChatStreamEvent::Done(Box::new(msg.clone())));
            }
            Ok(msg)
        }
        Err(err) => {
            let ipc_err = IpcError::from(err);
            if let Some(ch) = &channel {
                let _ = ch.send(ChatStreamEvent::Error(ipc_err.clone()));
            }
            Err(ipc_err)
        }
    }
}

pub async fn update_typing_presence_inner(
    state: &AppState,
    scope_type: String,
    scope_id: String,
    sub_id: String,
    active: bool,
) -> Result<(), String> {
    let identity = resolve_verified_identity(state)?;
    ensure_scope_access(state, &scope_type, &scope_id, &identity.analyst_id).await?;
    if active {
        let live = LiveChatState {
            scope_type: scope_type.clone(),
            scope_id: scope_id.clone(),
            sub_id: sub_id.clone(),
            kind: "typing".into(),
            status: "typing".into(),
            analyst: identity.analyst_id,
            question: String::new(),
            thinking: vec![],
            content: String::new(),
            tool_events: vec![],
            run_id: None,
            updated_at: Utc::now(),
        };
        presence_repo::upsert_live_chat_state(&state.pool(), &live)
            .await
            .map_err(|e| e.to_string())?;
    } else {
        presence_repo::clear_live_chat_state(
            &state.pool(),
            &scope_type,
            &scope_id,
            &sub_id,
            &identity.analyst_id,
            "typing",
        )
        .await
        .map_err(|e| e.to_string())?;
    }
    state
        .storage()
        .emit_sync("chat_live_state", &scope_type, &scope_id, &sub_id);
    Ok(())
}

#[tauri::command]
pub async fn update_typing_presence(
    state: State<'_, AppState>,
    scope_type: String,
    scope_id: String,
    sub_id: String,
    active: bool,
) -> Result<(), crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    update_typing_presence_inner(&state, scope_type, scope_id, sub_id, active)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn stop_ai_run(
    state: State<'_, AppState>,
    run_id: String,
) -> Result<bool, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    let actor = resolve_verified_identity(&state)?.analyst_id;
    let is_admin = refresh_and_is_caller_admin(&state).await?;
    let target = state
        .kill_switch
        .list_active_runs()
        .into_iter()
        .find(|r| r.run_id == run_id);
    if let Some(run) = target {
        let is_owner = run.analyst.trim().eq_ignore_ascii_case(actor.trim());
        let has_scope = ensure_scope_access(&state, &run.scope_type, &run.scope_id, &actor)
            .await
            .is_ok();
        if !is_admin && !is_owner && !has_scope {
            if let Err(err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "stop_ai_run",
                    &run_id,
                    "denied",
                    "Unauthorized attempt to cancel active AI run",
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return Err("Permission denied: cannot stop an AI run outside your scope.".into());
        }
    }
    Ok(state.kill_switch.cancel_run(&run_id))
}

#[tauri::command]
pub async fn list_active_runs(
    state: State<'_, AppState>,
) -> Result<Vec<ActiveRunInfo>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    let actor = resolve_verified_identity(&state)?.analyst_id;
    let is_admin = refresh_and_is_caller_admin(&state).await?;
    let runs = state.kill_switch.list_active_runs();
    if is_admin {
        return Ok(runs);
    }
    let mut visible = Vec::new();
    for run in runs {
        if run.analyst.trim().eq_ignore_ascii_case(actor.trim())
            || ensure_scope_access(&state, &run.scope_type, &run.scope_id, &actor)
                .await
                .is_ok()
        {
            visible.push(run);
        }
    }
    Ok(visible)
}

#[tauri::command]
pub async fn list_queue_items(
    state: State<'_, AppState>,
) -> Result<Vec<AlertQueueItem>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    queue_repo::list_queue_items(&state.pool(), "ws_default")
        .await
        .map_err(|e| crate::ipc_error::IpcError::from(e.to_string()))
}

#[tauri::command]
pub async fn get_alert_threads(
    state: State<'_, AppState>,
    alert_id: String,
) -> Result<Vec<AlertTriageThread>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    let identity = resolve_verified_identity(&state)?;
    queue_repo::ensure_default_triage_thread(&state.pool(), &alert_id, &identity.analyst_id)
        .await
        .map_err(|e| crate::ipc_error::IpcError::from(e.to_string()))
}

pub async fn create_alert_thread_inner(
    state: &AppState,
    alert_id: String,
    title: String,
) -> Result<AlertTriageThread, String> {
    let identity = resolve_verified_identity(state)?;
    let trimmed_title = title.trim();
    let title_locked = !is_generic_placeholder_title(trimmed_title);
    let display_title = if trimmed_title.is_empty() {
        "Triage Thread".to_string()
    } else {
        trimmed_title.to_string()
    };
    let thread = AlertTriageThread {
        id: format!("thr_{}", Uuid::new_v4().simple()),
        alert_id,
        title: display_title,
        created_by: identity.analyst_id,
        created_at: Utc::now(),
        auto_named: false,
        title_locked,
        tool_config: ChatToolConfig::default(),
    };
    queue_repo::create_triage_thread(&state.pool(), &thread)
        .await
        .map_err(|e| e.to_string())?;
    state
        .storage()
        .emit_sync("thread_updated", "queue", &thread.alert_id, &thread.id);
    Ok(thread)
}

#[tauri::command]
pub async fn create_alert_thread(
    state: State<'_, AppState>,
    alert_id: String,
    title: String,
) -> Result<AlertTriageThread, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    create_alert_thread_inner(&state, alert_id, title)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn closeout_alert_inner(
    state: &AppState,
    alert_id: String,
    status: String,
    disposition: String,
    comment: String,
) -> Result<(), String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let actor = queue_v2::resolve_actor(state)?;
    let clean_comment = redact_secrets(comment.trim());
    let alert = queue_repo::get_queue_item(&state.pool(), &alert_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Not found: Queue alert `{alert_id}` not found."))?;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let self_owner =
        crate::commands::splunk_owner::resolve_closeout_self_owner(state, &alert.source, &actor)?;
    let verified_auth = if !clean_comment.is_empty() {
        let res = crate::commands::personal_token_guard::enforce_personal_note_token(
            state,
            &alert,
            &actor,
            "closeout_comment",
        )
        .await;
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
        res?
    } else {
        None
    };
    let resolved = crate::commands::es_workflow::prepare_and_validate_alert_transition(
        state,
        &actor,
        &alert,
        &status,
        &disposition,
        &clean_comment,
        start_epoch,
    )
    .await?;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;

    let outcome = crate::commands::queue_v2_ops::dispatch_upstream_writeback_outcome(
        state,
        &alert,
        "closeout",
        &resolved.target_status,
        &resolved.upstream_disposition,
        &clean_comment,
        None,
        resolved.es_schema.as_ref(),
        Some(self_owner.as_str()),
        None,
        verified_auth.as_ref(),
    )
    .await;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let (upstream_synced, upstream_message) = match outcome {
        crate::commands::queue_v2_ops::WritebackOutcome::Proceed {
            upstream_synced,
            upstream_message,
        } => (upstream_synced, upstream_message),
        crate::commands::queue_v2_ops::WritebackOutcome::ClientRejected { message } => {
            crate::commands::queue_v2_ops::append_audit(
                state,
                &actor,
                "es_workflow_upstream_rejected",
                &alert_id,
                "rejected",
                &message,
            )
            .await;
            return Err(message);
        }
    };

    let updated = queue_repo::update_alert_closeout_with_labels(
        &state.pool(),
        &alert_id,
        &resolved.target_status,
        &resolved.status_label,
        &resolved.persisted_disposition,
        &resolved.disposition_label,
        &self_owner,
        &clean_comment,
        resolved.is_closing.then_some(actor.as_str()),
        Some(resolved.is_closing),
    )
    .await
    .map_err(|e| e.to_string())?;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    if let Some(updated_alert) = updated {
        let _ = crate::commands::es_workflow::append_closeout_comment_note(
            state,
            updated_alert,
            &clean_comment,
            verified_auth.as_ref(),
            &actor,
        )
        .await;
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    }

    let detail = if upstream_message.is_empty() {
        clean_comment
    } else {
        format!("{clean_comment} [upstream_synced={upstream_synced}: {upstream_message}]")
    };
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "alert_closeout",
            &alert_id,
            &format!(
                "{}/{}",
                resolved.target_status, resolved.persisted_disposition
            ),
            &detail,
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    state
        .storage()
        .emit_sync("queue_updated", "queue", &alert_id, "default");
    Ok(())
}

#[tauri::command]
pub async fn closeout_alert(
    state: State<'_, AppState>,
    alert_id: String,
    status: String,
    disposition: String,
    comment: String,
) -> Result<(), crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    closeout_alert_inner(&state, alert_id, status, disposition, comment)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn assign_alert_to_self_inner(
    state: &AppState,
    alert_id: String,
) -> Result<AlertQueueItem, String> {
    crate::commands::splunk_owner::assign_alert_to_self_inner(state, alert_id).await
}

#[tauri::command]
pub async fn assign_alert_to_self(
    state: State<'_, AppState>,
    alert_id: String,
) -> Result<AlertQueueItem, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    assign_alert_to_self_inner(&state, alert_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[cfg(test)]
mod scope_access_security_tests {
    use super::*;
    use crate::commands::test_support::{set_analyst, TestWorkspace};

    #[tokio::test]
    async fn rejects_non_canonical_scope_types_targeting_private_channel() {
        let ws = TestWorkspace::new("chat_scope_alias_reject");
        let state = ws.state().await;
        set_analyst(&state, "owner.analyst");
        let priv_ch = create_channel_inner(
            &state,
            "Owner Private".into(),
            "hunt_channel".into(),
            "secret".into(),
            false,
            Some(ShareScope::Private),
            None,
            None,
        )
        .await
        .unwrap();

        set_analyst(&state, "intruder.analyst");
        for bad in [
            "hunt",
            "standalone_swarm",
            "hunt_swarm",
            "alert",
            "alert_swarm",
            "unknown",
        ] {
            let err_access = ensure_scope_access(&state, bad, &priv_ch.id, "intruder.analyst")
                .await
                .expect_err("ensure_scope_access must fail closed on non-canonical scope");
            assert!(
                err_access.contains("unsupported scope_type"),
                "got: {err_access}"
            );

            let err_send = send_chat_message_with_stream_inner(
                &state,
                bad.into(),
                priv_ch.id.clone(),
                "default".into(),
                "probe".into(),
                String::new(),
                String::new(),
                None,
                None,
                None,
                Some(false),
                None,
                None,
            )
            .await
            .expect_err("send_chat_message_with_stream_inner must reject scope alias");
            assert!(
                err_send.contains("Unsupported chat scope_type")
                    || err_send.contains("unsupported scope_type"),
                "got: {err_send}"
            );
        }
        assert!(
            ensure_scope_access(&state, "channel", &priv_ch.id, "intruder.analyst")
                .await
                .is_err()
        );
        assert!(
            ensure_scope_access(&state, "queue", "missing_alert_xyz", "intruder.analyst")
                .await
                .is_err()
        );
        assert!(
            ensure_scope_access(&state, "channel", &priv_ch.id, "owner.analyst")
                .await
                .is_ok()
        );
    }
}
