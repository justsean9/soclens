//! Administrator-controlled database settings commands with fail-closed RBAC,
//! envelope encryption (`AdminSettingsKey`), and forensic audit logging.

use crate::commands::get_bootstrap_state_inner;
use crate::commands::rbac::{
    redacted_audit_log, refresh_and_is_caller_admin, require_admin, resolve_verified_identity,
};
use crate::hydration::rehydrate_state_from_storage;
use crate::state::{persist_runtime_settings_kv, AppState};
use soclens_core::settings_specs::validate_verify_ssl_setting_value;
use soclens_core::{AdminControlledSettingItem, BootstrapState};
use soclens_storage::{admin_settings_repo, audit_repo};
use tauri::State;

pub async fn list_admin_controlled_settings_inner(
    state: &AppState,
    profile: Option<String>,
) -> Result<Vec<AdminControlledSettingItem>, String> {
    let active = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        profile
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&store.active_profile)
            .to_string()
    };
    admin_settings_repo::list_admin_controlled_items(&state.storage.pool, Some(&active))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_admin_controlled_settings(
    state: State<'_, AppState>,
    profile: Option<String>,
) -> Result<Vec<AdminControlledSettingItem>, String> {
    list_admin_controlled_settings_inner(&state, profile).await
}

#[allow(clippy::too_many_arguments)]
pub async fn upsert_admin_controlled_setting_inner(
    state: &AppState,
    profile: Option<String>,
    key: String,
    value: String,
    category: Option<String>,
    is_sensitive: Option<bool>,
    locked_for_analysts: Option<bool>,
) -> Result<Vec<AdminControlledSettingItem>, String> {
    let actor = require_admin(state, "upsert_admin_controlled_setting").await?;
    validate_verify_ssl_setting_value(&key, &value)?;
    let active = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        profile
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&store.active_profile)
            .to_string()
    };
    let admin_key = state.admin_key_clone();

    let items = admin_settings_repo::upsert_admin_controlled_setting_with_key(
        &state.storage.pool,
        Some(&active),
        &key,
        &value,
        category.as_deref(),
        is_sensitive,
        locked_for_analysts,
        &actor,
        admin_key.as_ref(),
    )
    .await
    .map_err(|e| e.to_string())?;

    rehydrate_state_from_storage(state, &state.storage, Some(&active), false).await?;
    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    let _ = persist_runtime_settings_kv(state).await;
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "admin_setting_upserted",
            &key,
            "ok",
            &format!(
                "Upserted admin setting in profile `{active}` (sensitive={}, locked={})",
                is_sensitive.unwrap_or(false),
                locked_for_analysts.unwrap_or(true)
            ),
        ),
    )
    .await;
    state
        .storage
        .emit_sync("settings_updated", "settings", &active, "default");
    Ok(items)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn upsert_admin_controlled_setting(
    state: State<'_, AppState>,
    profile: Option<String>,
    key: String,
    value: String,
    category: Option<String>,
    is_sensitive: Option<bool>,
    locked_for_analysts: Option<bool>,
) -> Result<Vec<AdminControlledSettingItem>, String> {
    upsert_admin_controlled_setting_inner(
        &state,
        profile,
        key,
        value,
        category,
        is_sensitive,
        locked_for_analysts,
    )
    .await
}

pub async fn delete_admin_controlled_setting_inner(
    state: &AppState,
    profile: Option<String>,
    key: String,
) -> Result<Vec<AdminControlledSettingItem>, String> {
    let actor = require_admin(state, "delete_admin_controlled_setting").await?;
    let active = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        profile
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&store.active_profile)
            .to_string()
    };
    admin_settings_repo::delete_admin_controlled_setting(&state.storage.pool, Some(&active), &key)
        .await
        .map_err(|e| e.to_string())?;

    rehydrate_state_from_storage(state, &state.storage, Some(&active), false).await?;
    state.remove_pam_secret_key(&key);
    let _ = persist_runtime_settings_kv(state).await;
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "admin_setting_deleted",
            &key,
            "ok",
            &format!("Deleted admin setting from profile `{active}`"),
        ),
    )
    .await;
    state
        .storage
        .emit_sync("settings_updated", "settings", &active, "default");

    admin_settings_repo::list_admin_controlled_items(&state.storage.pool, Some(&active))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn delete_admin_controlled_setting(
    state: State<'_, AppState>,
    profile: Option<String>,
    key: String,
) -> Result<Vec<AdminControlledSettingItem>, String> {
    delete_admin_controlled_setting_inner(&state, profile, key).await
}

pub async fn rehydrate_settings_inner(
    state: &AppState,
    profile: Option<String>,
) -> Result<BootstrapState, String> {
    let active_profile = state
        .settings_store
        .lock()
        .map_err(|e| e.to_string())?
        .active_profile
        .clone();
    let requested = profile.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(req) = requested {
        if req != active_profile {
            let actor = resolve_verified_identity(state)?.analyst_id;
            if !refresh_and_is_caller_admin(state).await? {
                let _ = audit_repo::append_audit_log(
                    &state.storage.pool,
                    &redacted_audit_log(
                        &actor,
                        "rehydrate_settings",
                        req,
                        "denied",
                        &format!("Non-admin attempted cross-profile rehydrate to `{req}`"),
                    ),
                )
                .await;
                return Err(
                    "Permission denied: administrator role is required to rehydrate another profile."
                        .into(),
                );
            }
        }
    }
    rehydrate_state_from_storage(state, &state.storage, requested, true).await?;
    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    let _ = persist_runtime_settings_kv(state).await;
    get_bootstrap_state_inner(state).await
}

#[tauri::command]
pub async fn rehydrate_settings(
    state: State<'_, AppState>,
    profile: Option<String>,
) -> Result<BootstrapState, String> {
    rehydrate_settings_inner(&state, profile).await
}
