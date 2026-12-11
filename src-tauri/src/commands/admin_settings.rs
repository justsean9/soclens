//! Administrator-controlled database settings commands with fail-closed RBAC,
//! envelope encryption (`AdminSettingsKey`), and forensic audit logging.

use crate::commands::get_bootstrap_state_inner;
use crate::commands::rbac::{
    is_caller_admin, redacted_audit_log, require_admin, resolve_verified_identity,
};
use crate::commands::settings_store_guard::{
    build_locked_value_map, canonicalize_profile_map, effective_values_for_diff,
    ensure_not_system_identity, load_profile_pair_db_rows, map_privileged_differs,
    merge_runtime_baseline, reject_locked_overrides, salesforce_mutates_db_locked_instances,
    validate_profile_security_constraints, webhook_mutates_db_locked_targets,
};
use crate::hydration::rehydrate_state_from_storage;
use crate::state::{persist_runtime_settings_kv, AppState};
use soclens_core::settings_specs::validate_verify_ssl_setting_value;
use soclens_core::{AdminControlledSettingItem, BootstrapState};
use soclens_secrets::legacy_settings::load_original_settings_store;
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
    let (current_active, active) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let cur = if store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            store.active_profile.clone()
        };
        let target = profile
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&cur)
            .to_string();
        (cur, target)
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

    if active == current_active {
        rehydrate_state_from_storage(state, &state.storage, Some(&current_active), false).await?;
        let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
        let _ = persist_runtime_settings_kv(state).await;
    } else {
        state.remove_pam_secret_key(&key);
    }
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
    let (current_active, active) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let cur = if store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            store.active_profile.clone()
        };
        let target = profile
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&cur)
            .to_string();
        (cur, target)
    };
    admin_settings_repo::delete_admin_controlled_setting(&state.storage.pool, Some(&active), &key)
        .await
        .map_err(|e| e.to_string())?;

    if active == current_active {
        rehydrate_state_from_storage(state, &state.storage, Some(&current_active), false).await?;
    }
    state.remove_pam_secret_key(&key);
    if active == current_active {
        let _ = persist_runtime_settings_kv(state).await;
    }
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
    let actor = resolve_verified_identity(state)?.analyst_id;
    let (current_active, current_map) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let cur = if store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            store.active_profile.clone()
        };
        let map = canonicalize_profile_map(&store.profiles.get(&cur).cloned().unwrap_or_default());
        (cur, map)
    };
    let target_profile = profile
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&current_active)
        .to_string();
    let switching_profile = target_profile != current_active;
    let runtime_settings = state.settings.lock().map_err(|e| e.to_string())?.clone();

    let (current_db_rows, target_db_rows) =
        load_profile_pair_db_rows(state, &current_active, &target_profile).await?;
    if let Ok(mut guard) = state.db_admin_rows.lock() {
        *guard = current_db_rows.clone();
    }
    let is_admin = is_caller_admin(state)?;
    if switching_profile {
        let _ = require_admin(state, "rehydrate_settings").await?;
    }

    let loaded = load_original_settings_store(None);
    let disk_exists = std::path::Path::new(&loaded.settings_path).is_file();
    let target_map = if disk_exists {
        canonicalize_profile_map(
            &loaded
                .store
                .profiles
                .get(&target_profile)
                .cloned()
                .unwrap_or_default(),
        )
    } else {
        canonicalize_profile_map(
            &state
                .settings_store
                .lock()
                .map_err(|e| e.to_string())?
                .profiles
                .get(&target_profile)
                .cloned()
                .unwrap_or_default(),
        )
    };

    ensure_not_system_identity(state, &actor, "rehydrate_settings", &target_map).await?;
    validate_profile_security_constraints(&target_map)?;

    let before_baseline = merge_runtime_baseline(&current_map, &runtime_settings);
    let before_effective = effective_values_for_diff(&before_baseline, &current_db_rows);
    let after_effective = effective_values_for_diff(&target_map, &target_db_rows);
    if webhook_mutates_db_locked_targets(
        &current_map,
        &target_map,
        &current_db_rows,
        &target_db_rows,
    ) || salesforce_mutates_db_locked_instances(
        &current_map,
        &target_map,
        &current_db_rows,
        &target_db_rows,
        false,
    ) || salesforce_mutates_db_locked_instances(
        &before_effective,
        &after_effective,
        &current_db_rows,
        &target_db_rows,
        false,
    ) || map_privileged_differs(&current_map, &target_map)
        || map_privileged_differs(&before_effective, &after_effective)
    {
        let _ = require_admin(state, "rehydrate_settings").await?;
    }
    if !is_admin {
        let locked_policy = build_locked_value_map(&target_db_rows);
        reject_locked_overrides(
            state,
            &actor,
            "rehydrate_settings",
            &target_map,
            &[],
            &locked_policy,
        )
        .await?;
    }

    rehydrate_state_from_storage(state, &state.storage, Some(&target_profile), true).await?;
    if switching_profile {
        if let Ok(mut store) = state.settings_store.lock() {
            store.active_profile = target_profile.clone();
        }
        state.clear_pam_secrets();
    }
    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    let _ = persist_runtime_settings_kv(state).await;
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "settings_rehydrated",
            &target_profile,
            "ok",
            &format!(
                "Rehydrated settings profile `{target_profile}` (switched={switching_profile})"
            ),
        ),
    )
    .await;
    get_bootstrap_state_inner(state).await
}

#[tauri::command]
pub async fn rehydrate_settings(
    state: State<'_, AppState>,
    profile: Option<String>,
) -> Result<BootstrapState, String> {
    rehydrate_settings_inner(&state, profile).await
}
