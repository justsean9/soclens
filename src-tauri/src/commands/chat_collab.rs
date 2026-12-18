use crate::commands::ensure_scope_access;
use crate::commands::rbac::{
    redacted_audit_log, refresh_and_is_caller_admin, resolve_verified_identity,
};
use crate::state::AppState;
use chrono::Utc;
use soclens_ai::naming::{generate_chat_title, slugify_title};
use soclens_ai::skills::{list_chat_skills as ai_list_chat_skills, ChatSkillDefinition};
use soclens_core::tools::{list_readonly_tools, ToolDefinition};
use soclens_core::{AlertTriageThread, Channel, ChatGroup, ChatToolConfig, ShareScope};
use soclens_storage::{audit_repo, channels_repo, groups_repo, queue_repo};
use tauri::State;
use uuid::Uuid;

fn resolve_actor(state: &AppState) -> Result<String, String> {
    Ok(resolve_verified_identity(state)?.analyst_id)
}

pub async fn update_channel_sharing_inner(
    state: &AppState,
    channel_id: String,
    share_scope: ShareScope,
    shared_with: Vec<String>,
) -> Result<Channel, String> {
    let actor = resolve_actor(state)?;
    let is_admin = refresh_and_is_caller_admin(state).await?;
    let updated = channels_repo::update_channel_sharing_as(
        &state.pool(),
        &channel_id,
        &actor,
        is_admin,
        share_scope,
        shared_with,
    )
    .await
    .map_err(|e| e.to_string())?;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "channel_sharing_updated",
            &channel_id,
            "ok",
            &format!(
                "Updated channel sharing scope to {:?} (admin={is_admin})",
                updated.share_scope
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    state
        .storage()
        .emit_sync("channels_updated", "channel", &channel_id, "default");
    Ok(updated)
}

#[tauri::command]
pub async fn update_channel_sharing(
    state: State<'_, AppState>,
    channel_id: String,
    share_scope: ShareScope,
    shared_with: Vec<String>,
) -> Result<Channel, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    update_channel_sharing_inner(&state, channel_id, share_scope, shared_with)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn list_known_analysts_inner(state: &AppState) -> Result<Vec<String>, String> {
    let actor = resolve_actor(state)?;
    channels_repo::list_known_analysts(&state.pool(), &actor)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_known_analysts(
    state: State<'_, AppState>,
) -> Result<Vec<String>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    list_known_analysts_inner(&state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn list_chat_groups_inner(state: &AppState) -> Result<Vec<ChatGroup>, String> {
    let actor = resolve_actor(state)?;
    groups_repo::list_chat_groups(&state.pool(), "ws_default", &actor)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_chat_groups(
    state: State<'_, AppState>,
) -> Result<Vec<ChatGroup>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    list_chat_groups_inner(&state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn create_chat_group_inner(
    state: &AppState,
    name: String,
    color: Option<String>,
    is_shared: Option<bool>,
) -> Result<ChatGroup, String> {
    let actor = resolve_actor(state)?;
    let now = Utc::now();
    let group = ChatGroup {
        id: format!("grp_{}", Uuid::new_v4().simple()),
        workspace_id: "ws_default".into(),
        name,
        color: color.unwrap_or_default(),
        owner: actor,
        is_shared: is_shared.unwrap_or(true),
        sort_order: 0,
        is_collapsed: false,
        created_at: now,
        updated_at: now,
    };
    let saved = groups_repo::create_or_update_chat_group(&state.pool(), &group)
        .await
        .map_err(|e| e.to_string())?;
    state
        .storage()
        .emit_sync("group_updated", "group", &saved.id, "default");
    Ok(saved)
}

#[tauri::command]
pub async fn create_chat_group(
    state: State<'_, AppState>,
    name: String,
    color: Option<String>,
    is_shared: Option<bool>,
) -> Result<ChatGroup, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    create_chat_group_inner(&state, name, color, is_shared)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn update_chat_group_inner(
    state: &AppState,
    group_id: String,
    name: Option<String>,
    color: Option<String>,
    is_collapsed: Option<bool>,
    sort_order: Option<i32>,
) -> Result<ChatGroup, String> {
    let actor = resolve_actor(state)?;
    let mut group = groups_repo::get_chat_group(&state.pool(), &group_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Not found: Chat group `{group_id}` not found."))?;
    if !group.is_shared && !group.owner.trim().eq_ignore_ascii_case(actor.trim()) {
        return Err("Permission denied: only the owner may modify a private chat group.".into());
    }
    if let Some(n) = name {
        group.name = n;
    }
    if let Some(c) = color {
        group.color = c;
    }
    if let Some(col) = is_collapsed {
        group.is_collapsed = col;
    }
    if let Some(ord) = sort_order {
        group.sort_order = ord;
    }
    group.updated_at = Utc::now();
    let saved = groups_repo::create_or_update_chat_group(&state.pool(), &group)
        .await
        .map_err(|e| e.to_string())?;
    state
        .storage()
        .emit_sync("group_updated", "group", &saved.id, "default");
    Ok(saved)
}

#[tauri::command]
pub async fn update_chat_group(
    state: State<'_, AppState>,
    group_id: String,
    name: Option<String>,
    color: Option<String>,
    is_collapsed: Option<bool>,
    sort_order: Option<i32>,
) -> Result<ChatGroup, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    update_chat_group_inner(&state, group_id, name, color, is_collapsed, sort_order)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn delete_chat_group_inner(state: &AppState, group_id: String) -> Result<(), String> {
    let actor = resolve_actor(state)?;
    let is_admin = refresh_and_is_caller_admin(state).await?;
    groups_repo::delete_chat_group_as(&state.pool(), &group_id, &actor, is_admin)
        .await
        .map_err(|e| e.to_string())?;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "chat_group_deleted",
            &group_id,
            "ok",
            &format!("Deleted chat group `{group_id}` (admin={is_admin})"),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    state
        .storage()
        .emit_sync("group_updated", "group", &group_id, "default");
    state
        .storage()
        .emit_sync("channels_updated", "channel", "", "default");
    Ok(())
}

#[tauri::command]
pub async fn delete_chat_group(
    state: State<'_, AppState>,
    group_id: String,
) -> Result<(), crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    delete_chat_group_inner(&state, group_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn assign_channel_group_inner(
    state: &AppState,
    channel_id: String,
    group_id: Option<String>,
) -> Result<Channel, String> {
    let actor = resolve_actor(state)?;
    let updated = groups_repo::assign_channel_group(&state.pool(), &channel_id, group_id, &actor)
        .await
        .map_err(|e| e.to_string())?;
    state
        .storage()
        .emit_sync("channels_updated", "channel", &channel_id, "default");
    Ok(updated)
}

#[tauri::command]
pub async fn assign_channel_group(
    state: State<'_, AppState>,
    channel_id: String,
    group_id: Option<String>,
) -> Result<Channel, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    assign_channel_group_inner(&state, channel_id, group_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn rename_channel_inner(
    state: &AppState,
    channel_id: String,
    name: String,
) -> Result<Channel, String> {
    let actor = resolve_actor(state)?;
    let is_admin = refresh_and_is_caller_admin(state).await?;
    let updated =
        channels_repo::rename_channel_as(&state.pool(), &channel_id, &actor, is_admin, &name)
            .await
            .map_err(|e| e.to_string())?;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "channel_renamed",
            &channel_id,
            "ok",
            &format!("Renamed channel `{channel_id}` (admin={is_admin})"),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    state
        .storage()
        .emit_sync("channel_updated", "channel", &channel_id, "default");
    Ok(updated)
}

#[tauri::command]
pub async fn rename_channel(
    state: State<'_, AppState>,
    channel_id: String,
    name: String,
) -> Result<Channel, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    rename_channel_inner(&state, channel_id, name)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn rename_alert_thread_inner(
    state: &AppState,
    thread_id: String,
    title: String,
) -> Result<AlertTriageThread, String> {
    let actor = resolve_actor(state)?;
    let is_admin = refresh_and_is_caller_admin(state).await?;
    let existing = queue_repo::get_triage_thread(&state.pool(), &thread_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Not found: Triage thread `{thread_id}` not found."))?;
    let owner = existing.created_by.trim();
    let is_protected = existing.id.ends_with("_primary") || owner.eq_ignore_ascii_case("system");
    let authorized = if is_protected {
        is_admin
    } else {
        is_admin || (!owner.is_empty() && owner.eq_ignore_ascii_case(actor.trim()))
    };
    if !authorized {
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "rename_alert_thread",
                &thread_id,
                "denied",
                "Unauthorized attempt to rename alert triage thread",
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Err(
            "Permission denied: only the thread creator or an administrator may rename this triage thread."
                .into(),
        );
    }
    let updated = queue_repo::rename_triage_thread(&state.pool(), &thread_id, &title)
        .await
        .map_err(|e| e.to_string())?;
    state
        .storage()
        .emit_sync("thread_updated", "queue", &updated.alert_id, &updated.id);
    Ok(updated)
}

#[tauri::command]
pub async fn rename_alert_thread(
    state: State<'_, AppState>,
    thread_id: String,
    title: String,
) -> Result<AlertTriageThread, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    rename_alert_thread_inner(&state, thread_id, title)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn auto_name_chat_inner(
    state: &AppState,
    scope_type: String,
    scope_id: String,
    sub_id: String,
    force: Option<bool>,
) -> Result<String, String> {
    let actor = resolve_actor(state)?;
    ensure_scope_access(state, &scope_type, &scope_id, &actor).await?;
    let force_rename = force.unwrap_or(false);

    let messages =
        channels_repo::list_chat_messages(&state.pool(), &scope_type, &scope_id, &sub_id)
            .await
            .map_err(|e| e.to_string())?;
    let first_prompt = messages
        .iter()
        .find(|m| m.role == "user")
        .map(|m| m.content.clone());

    if scope_type == "channel" {
        let mut ch = channels_repo::get_channel(&state.pool(), &scope_id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Not found: Channel `{scope_id}` not found."))?;
        if ch.owner.trim().eq_ignore_ascii_case("system")
            || (!force_rename && (ch.title_locked || ch.auto_named))
        {
            return Ok(ch.name);
        }
        let Some(prompt) = first_prompt else {
            return Ok(ch.name);
        };
        let title = generate_chat_title(&prompt);
        let slug = slugify_title(&title);
        if force_rename {
            let is_admin = refresh_and_is_caller_admin(state).await?;
            let owner = ch.owner.trim();
            if !is_admin && (owner.is_empty() || !owner.eq_ignore_ascii_case(actor.trim())) {
                return Err(
                    "Permission denied: only the channel owner or an administrator may force-rename this channel."
                        .into(),
                );
            }
            ch.name = title.clone();
            ch.slug = slug;
            ch.auto_named = true;
            ch.title_locked = false;
            ch.updated_at = Utc::now();
            channels_repo::upsert_channel(&state.pool(), &ch)
                .await
                .map_err(|e| e.to_string())?;
            state
                .storage()
                .emit_sync("channel_updated", "channel", &scope_id, "default");
            return Ok(title);
        }
        if channels_repo::auto_update_channel_name(&state.pool(), &scope_id, &title, &slug)
            .await
            .map_err(|e| e.to_string())?
        {
            state
                .storage()
                .emit_sync("channel_updated", "channel", &scope_id, "default");
            return Ok(title);
        }
        return Ok(ch.name);
    }

    if scope_type == "queue" {
        let thr = queue_repo::get_triage_thread(&state.pool(), &sub_id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Not found: Triage thread `{sub_id}` not found."))?;
        if thr.alert_id.trim() != scope_id.trim() {
            return Err(
                "Permission denied: triage thread does not belong to the specified queue alert."
                    .into(),
            );
        }
        if thr.id.ends_with("_primary") || (!force_rename && (thr.title_locked || thr.auto_named)) {
            return Ok(thr.title);
        }
        let Some(prompt) = first_prompt else {
            return Ok(thr.title);
        };
        let title = generate_chat_title(&prompt);
        if force_rename {
            let is_admin = refresh_and_is_caller_admin(state).await?;
            let owner = thr.created_by.trim();
            if !is_admin && (owner.is_empty() || !owner.eq_ignore_ascii_case(actor.trim())) {
                return Err(
                    "Permission denied: only the thread creator or an administrator may force-rename this triage thread."
                        .into(),
                );
            }
            queue_repo::force_auto_update_triage_thread_name(&state.pool(), &sub_id, &title)
                .await
                .map_err(|e| e.to_string())?;
            state
                .storage()
                .emit_sync("thread_updated", "queue", &scope_id, &sub_id);
            return Ok(title);
        }
        if queue_repo::auto_update_triage_thread_name(&state.pool(), &sub_id, &title)
            .await
            .map_err(|e| e.to_string())?
        {
            state
                .storage()
                .emit_sync("thread_updated", "queue", &scope_id, &sub_id);
            return Ok(title);
        }
        return Ok(thr.title);
    }

    Err(format!(
        "Validation error: unsupported scope_type `{scope_type}` for auto_name_chat."
    ))
}

#[tauri::command]
pub async fn auto_name_chat(
    state: State<'_, AppState>,
    scope_type: String,
    scope_id: String,
    sub_id: String,
    force: Option<bool>,
) -> Result<String, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    auto_name_chat_inner(&state, scope_type, scope_id, sub_id, force)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub fn list_available_tools_for_state(
    settings: &soclens_core::ConnectorSettings,
    secrets: &std::collections::HashMap<String, String>,
    policy: &soclens_core::AIPolicyConfig,
    include_policy_disabled: bool,
) -> Vec<ToolDefinition> {
    list_readonly_tools()
        .iter()
        .copied()
        .filter(|tool| {
            soclens_core::integrations::is_tool_integration_enabled(
                tool.name,
                settings,
                Some(secrets),
                policy,
            )
            .is_ok()
                && (include_policy_disabled
                    || !policy
                        .disabled_tools
                        .iter()
                        .any(|d| d.trim().eq_ignore_ascii_case(tool.name)))
        })
        .collect()
}

pub fn list_available_tools_inner(
    state: &AppState,
    include_policy_disabled: bool,
) -> Result<Vec<ToolDefinition>, String> {
    let settings = state.snapshot()?.settings.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let policy = state.snapshot()?.policy.clone();
    Ok(list_available_tools_for_state(
        &settings,
        &secrets,
        &policy,
        include_policy_disabled,
    ))
}

#[tauri::command]
pub async fn list_available_tools(
    state: State<'_, AppState>,
    include_policy_disabled: Option<bool>,
) -> Result<Vec<ToolDefinition>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    list_available_tools_inner(&state, include_policy_disabled.unwrap_or(false))
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn get_chat_tool_config_inner(
    state: &AppState,
    scope_type: String,
    scope_id: String,
    sub_id: String,
) -> Result<ChatToolConfig, String> {
    let actor = resolve_actor(state)?;
    ensure_scope_access(state, &scope_type, &scope_id, &actor).await?;
    channels_repo::get_chat_tool_config(&state.pool(), &scope_type, &scope_id, &sub_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_chat_tool_config(
    state: State<'_, AppState>,
    scope_type: String,
    scope_id: String,
    sub_id: String,
) -> Result<ChatToolConfig, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    get_chat_tool_config_inner(&state, scope_type, scope_id, sub_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn set_chat_tool_config_inner(
    state: &AppState,
    scope_type: String,
    scope_id: String,
    sub_id: String,
    config: ChatToolConfig,
) -> Result<ChatToolConfig, String> {
    let actor = resolve_actor(state)?;
    ensure_scope_access(state, &scope_type, &scope_id, &actor).await?;
    let saved = channels_repo::upsert_chat_tool_config(
        &state.pool(),
        &scope_type,
        &scope_id,
        &sub_id,
        &config,
        &actor,
    )
    .await
    .map_err(|e| e.to_string())?;
    state
        .storage()
        .emit_sync("tool_config_updated", &scope_type, &scope_id, &sub_id);
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "chat_tool_config_updated",
            &format!("{scope_type}:{scope_id}:{sub_id}"),
            if saved.tools_enabled {
                &saved.mode
            } else {
                "ask_only"
            },
            &serde_json::to_string(&saved).unwrap_or_default(),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    Ok(saved)
}

#[tauri::command]
pub async fn set_chat_tool_config(
    state: State<'_, AppState>,
    scope_type: String,
    scope_id: String,
    sub_id: String,
    config: ChatToolConfig,
) -> Result<ChatToolConfig, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    set_chat_tool_config_inner(&state, scope_type, scope_id, sub_id, config)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn delete_channel_inner(state: &AppState, channel_id: String) -> Result<(), String> {
    let actor = resolve_actor(state)?;
    let is_admin = refresh_and_is_caller_admin(state).await?;
    channels_repo::delete_channel_as(&state.pool(), &channel_id, &actor, is_admin)
        .await
        .map_err(|e| e.to_string())?;
    for run in state.kill_switch.list_active_runs() {
        if run.scope_type == "channel" && run.scope_id == channel_id {
            state.kill_switch.cancel_run(&run.run_id);
        }
    }
    state
        .storage()
        .emit_sync("channels_updated", "channel", &channel_id, "default");
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "channel_deleted",
            &channel_id,
            "ok",
            &format!("Deleted channel {channel_id} (admin={is_admin})"),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    Ok(())
}

#[tauri::command]
pub async fn delete_channel(
    state: State<'_, AppState>,
    channel_id: String,
) -> Result<(), crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    delete_channel_inner(&state, channel_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn clear_channel_messages_inner(
    state: &AppState,
    channel_id: String,
) -> Result<(), String> {
    let actor = resolve_actor(state)?;
    let is_admin = refresh_and_is_caller_admin(state).await?;
    channels_repo::clear_channel_messages_as(&state.pool(), &channel_id, &actor, is_admin)
        .await
        .map_err(|e| e.to_string())?;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "channel_messages_cleared",
            &channel_id,
            "ok",
            &format!("Cleared messages in channel `{channel_id}` (admin={is_admin})"),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    state
        .storage()
        .emit_sync("chat_message_created", "channel", &channel_id, "default");
    Ok(())
}

#[tauri::command]
pub async fn clear_channel_messages(
    state: State<'_, AppState>,
    channel_id: String,
) -> Result<(), crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    clear_channel_messages_inner(&state, channel_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn duplicate_channel_inner(
    state: &AppState,
    channel_id: String,
) -> Result<Channel, String> {
    let actor = resolve_actor(state)?;
    let duplicated = channels_repo::duplicate_channel(&state.pool(), &channel_id, &actor)
        .await
        .map_err(|e| e.to_string())?;
    state
        .storage()
        .emit_sync("channels_updated", "channel", &duplicated.id, "default");
    Ok(duplicated)
}

#[tauri::command]
pub async fn duplicate_channel(
    state: State<'_, AppState>,
    channel_id: String,
) -> Result<Channel, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    duplicate_channel_inner(&state, channel_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn set_channel_pinned_inner(
    state: &AppState,
    channel_id: String,
    pinned: bool,
) -> Result<Channel, String> {
    let actor = resolve_actor(state)?;
    let updated = channels_repo::set_channel_pinned(&state.pool(), &channel_id, &actor, pinned)
        .await
        .map_err(|e| e.to_string())?;
    state
        .storage()
        .emit_sync("channel_updated", "channel", &channel_id, "default");
    Ok(updated)
}

#[tauri::command]
pub async fn set_channel_pinned(
    state: State<'_, AppState>,
    channel_id: String,
    pinned: bool,
) -> Result<Channel, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    set_channel_pinned_inner(&state, channel_id, pinned)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn delete_alert_thread_inner(state: &AppState, thread_id: String) -> Result<(), String> {
    let actor = resolve_actor(state)?;
    let is_admin = refresh_and_is_caller_admin(state).await?;
    let existing = queue_repo::get_triage_thread(&state.pool(), &thread_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Not found: Triage thread `{thread_id}` not found."))?;
    let owner = existing.created_by.trim();
    let is_protected = existing.id.ends_with("_primary") || owner.eq_ignore_ascii_case("system");
    let authorized = if is_protected {
        is_admin
    } else {
        is_admin || (!owner.is_empty() && owner.eq_ignore_ascii_case(actor.trim()))
    };
    if !authorized {
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "delete_alert_thread",
                &thread_id,
                "denied",
                "Unauthorized attempt to delete alert triage thread",
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Err(
            "Permission denied: only the thread creator or an administrator may delete this triage thread."
                .into(),
        );
    }
    for run in state.kill_switch.list_active_runs() {
        if run.scope_type == "queue"
            && run.scope_id == existing.alert_id
            && run.sub_id == existing.id
        {
            let _ = state.kill_switch.cancel_run(&run.run_id);
        }
    }
    let deleted = queue_repo::delete_triage_thread(&state.pool(), &thread_id)
        .await
        .map_err(|e| e.to_string())?;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "alert_thread_deleted",
            &thread_id,
            "ok",
            &format!(
                "Deleted triage thread `{thread_id}` on alert `{}` (admin={is_admin})",
                deleted.alert_id
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    state
        .storage()
        .emit_sync("thread_updated", "queue", &deleted.alert_id, &deleted.id);
    Ok(())
}

#[tauri::command]
pub async fn delete_alert_thread(
    state: State<'_, AppState>,
    thread_id: String,
) -> Result<(), crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    delete_alert_thread_inner(&state, thread_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub fn list_chat_skills_inner() -> Vec<ChatSkillDefinition> {
    ai_list_chat_skills()
}

#[tauri::command]
pub async fn list_chat_skills(
    state: State<'_, AppState>,
) -> Result<Vec<ChatSkillDefinition>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    Ok(list_chat_skills_inner())
}

pub async fn mark_channel_read_inner(
    state: &AppState,
    channel_id: String,
) -> Result<Channel, String> {
    let actor = resolve_actor(state)?;
    ensure_scope_access(state, "channel", &channel_id, &actor).await?;
    let updated = channels_repo::mark_channel_read(&state.pool(), &channel_id)
        .await
        .map_err(|e| e.to_string())?;
    state
        .storage()
        .emit_sync("channel_updated", "channel", &channel_id, "default");
    Ok(updated)
}

#[tauri::command]
pub async fn mark_channel_read(
    state: State<'_, AppState>,
    channel_id: String,
) -> Result<Channel, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    mark_channel_read_inner(&state, channel_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
