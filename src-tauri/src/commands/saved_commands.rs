//! Fail-closed Tauri IPC commands for backend-persisted Saved Commands
//! (personal and team-shared SOC prompt templates).

use crate::commands::auth::require_unlocked;
use crate::commands::rbac::{redacted_audit_log, require_admin, resolve_verified_identity};
use crate::ipc_error::IpcError;
use crate::state::AppState;
use chrono::Utc;
use soclens_core::saved_commands::{
    validate_and_redact_saved_command_input, validate_saved_command_identifier,
};
use soclens_core::{SaveSavedCommandInput, SavedCommand, SavedCommandScope};
use soclens_storage::{audit_repo, saved_commands_repo};
use tauri::State;
use uuid::Uuid;

const DEFAULT_WORKSPACE_ID: &str = "ws_default";

async fn write_audit(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    status: &str,
    detail: &str,
) {
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(actor, action, target, status, detail),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
}

pub async fn list_saved_commands_inner(state: &AppState) -> Result<Vec<SavedCommand>, String> {
    require_unlocked(state)?;
    let actor = resolve_verified_identity(state)?.analyst_id;
    saved_commands_repo::list_saved_commands(&state.pool(), DEFAULT_WORKSPACE_ID, &actor)
        .await
        .map_err(|e| e.to_string())
}

pub async fn save_saved_command_inner(
    state: &AppState,
    input: SaveSavedCommandInput,
) -> Result<SavedCommand, String> {
    require_unlocked(state)?;
    let actor = resolve_verified_identity(state)?.analyst_id;
    let clean = validate_and_redact_saved_command_input(&input)?;
    let existing = match clean.id.as_deref() {
        Some(id) => saved_commands_repo::get_saved_command(&state.pool(), id)
            .await
            .map_err(|e| e.to_string())?,
        None => None,
    };

    let now = Utc::now();
    let (record, action) = if let Some(ex) = existing {
        if ex.is_builtin || ex.scope == SavedCommandScope::Shared {
            require_admin(state, "save_saved_command").await?;
        } else if !ex.owner.trim().eq_ignore_ascii_case(actor.trim()) {
            write_audit(
                state,
                &actor,
                "save_saved_command",
                &ex.id,
                "denied",
                "Cross-analyst personal saved command mutation denied",
            )
            .await;
            return Err(
                "Permission denied: you can only modify your own personal saved commands.".into(),
            );
        }
        if clean.scope == SavedCommandScope::Shared {
            require_admin(state, "save_saved_command").await?;
        }
        if ex.is_builtin && clean.scope != SavedCommandScope::Shared {
            return Err("Validation error: built-in saved commands must remain shared.".into());
        }
        let updated = SavedCommand {
            id: ex.id,
            workspace_id: ex.workspace_id,
            title: clean.title,
            description: clean.description,
            prompt_template: clean.prompt_template,
            category: clean.category,
            scope: clean.scope,
            owner: ex.owner,
            default_persona_id: clean.default_persona_id,
            default_lookback: clean.default_lookback,
            is_builtin: ex.is_builtin,
            use_count: ex.use_count,
            sort_order: clean.sort_order.unwrap_or(ex.sort_order),
            created_at: ex.created_at,
            updated_at: now,
        };
        (updated, "update_saved_command")
    } else {
        if clean.scope == SavedCommandScope::Shared {
            require_admin(state, "save_saved_command").await?;
        }
        let id = clean
            .id
            .unwrap_or_else(|| format!("cmd_{}", Uuid::new_v4().simple()));
        let created = SavedCommand {
            id,
            workspace_id: DEFAULT_WORKSPACE_ID.to_string(),
            title: clean.title,
            description: clean.description,
            prompt_template: clean.prompt_template,
            category: clean.category,
            scope: clean.scope,
            owner: actor.clone(),
            default_persona_id: clean.default_persona_id,
            default_lookback: clean.default_lookback,
            is_builtin: false,
            use_count: 0,
            sort_order: clean.sort_order.unwrap_or(100),
            created_at: now,
            updated_at: now,
        };
        (created, "create_saved_command")
    };

    let saved = saved_commands_repo::upsert_saved_command(&state.pool(), &record)
        .await
        .map_err(|e| e.to_string())?;
    write_audit(
        state,
        &actor,
        action,
        &saved.id,
        "ok",
        &format!(
            "Saved {} command '{}' (category={})",
            saved.scope.as_str(),
            saved.title,
            saved.category
        ),
    )
    .await;
    state.storage().emit_sync(
        "saved_commands_updated",
        "saved_command",
        &saved.id,
        "default",
    );
    Ok(saved)
}

pub async fn delete_saved_command_inner(
    state: &AppState,
    command_id: String,
) -> Result<(), String> {
    require_unlocked(state)?;
    let actor = resolve_verified_identity(state)?.analyst_id;
    let clean_id = validate_saved_command_identifier(&command_id, "command_id")?;
    let existing = saved_commands_repo::get_saved_command(&state.pool(), &clean_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Not found: saved command `{clean_id}` does not exist."))?;

    if existing.is_builtin || existing.scope == SavedCommandScope::Shared {
        require_admin(state, "delete_saved_command").await?;
    } else if !existing.owner.trim().eq_ignore_ascii_case(actor.trim()) {
        write_audit(
            state,
            &actor,
            "delete_saved_command",
            &clean_id,
            "denied",
            "Cross-analyst personal saved command deletion denied",
        )
        .await;
        return Err(
            "Permission denied: you can only delete your own personal saved commands.".into(),
        );
    }

    saved_commands_repo::delete_saved_command(&state.pool(), &clean_id)
        .await
        .map_err(|e| e.to_string())?;
    write_audit(
        state,
        &actor,
        "delete_saved_command",
        &clean_id,
        "ok",
        &format!(
            "Deleted {} saved command '{}'",
            existing.scope.as_str(),
            existing.title
        ),
    )
    .await;
    state.storage().emit_sync(
        "saved_commands_updated",
        "saved_command",
        &clean_id,
        "default",
    );
    Ok(())
}

pub async fn record_saved_command_use_inner(
    state: &AppState,
    command_id: String,
) -> Result<(), String> {
    require_unlocked(state)?;
    let actor = resolve_verified_identity(state)?.analyst_id;
    let clean_id = validate_saved_command_identifier(&command_id, "command_id")?;
    let existing = saved_commands_repo::get_saved_command(&state.pool(), &clean_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Not found: saved command `{clean_id}` does not exist."))?;

    if existing.scope == SavedCommandScope::Personal
        && !existing.owner.trim().eq_ignore_ascii_case(actor.trim())
    {
        return Err("Permission denied: saved command is not accessible to this analyst.".into());
    }

    saved_commands_repo::increment_saved_command_use(&state.pool(), &clean_id)
        .await
        .map_err(|e| e.to_string())?;
    state.storage().emit_sync(
        "saved_commands_updated",
        "saved_command",
        &clean_id,
        "default",
    );
    Ok(())
}

#[tauri::command]
pub async fn list_saved_commands(
    state: State<'_, AppState>,
) -> Result<Vec<SavedCommand>, IpcError> {
    require_unlocked(&state)?;
    list_saved_commands_inner(&state)
        .await
        .map_err(IpcError::from)
}

#[tauri::command]
pub async fn save_saved_command(
    state: State<'_, AppState>,
    input: SaveSavedCommandInput,
) -> Result<SavedCommand, IpcError> {
    require_unlocked(&state)?;
    save_saved_command_inner(&state, input)
        .await
        .map_err(IpcError::from)
}

#[tauri::command]
pub async fn delete_saved_command(
    state: State<'_, AppState>,
    command_id: String,
) -> Result<(), IpcError> {
    require_unlocked(&state)?;
    delete_saved_command_inner(&state, command_id)
        .await
        .map_err(IpcError::from)
}

#[tauri::command]
pub async fn record_saved_command_use(
    state: State<'_, AppState>,
    command_id: String,
) -> Result<(), IpcError> {
    require_unlocked(&state)?;
    record_saved_command_use_inner(&state, command_id)
        .await
        .map_err(IpcError::from)
}
