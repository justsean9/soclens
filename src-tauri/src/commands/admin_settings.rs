//! Administrator-controlled database settings commands with fail-closed RBAC,
//! envelope encryption (`AdminSettingsKey`), and forensic audit logging.

use crate::commands::auth::{
    ensure_still_unlocked_at_epoch, require_unlocked, require_unlocked_epoch,
};
use crate::commands::get_bootstrap_state_inner;
use crate::commands::rbac::{
    is_caller_admin, policy_key_aliases, redacted_audit_log, refresh_active_db_admin_rows,
    require_admin, resolve_verified_identity,
};
use crate::commands::settings_store_guard::{
    build_locked_value_map, canonicalize_profile_map, effective_values_for_diff,
    ensure_not_system_identity, map_db_config_changed, map_privileged_differs,
    merge_runtime_baseline, reject_locked_overrides, salesforce_mutates_db_locked_instances,
    validate_profile_security_constraints, webhook_mutates_db_locked_targets,
};
use crate::commands::settings_validation::reject_privileged_vault_keys_for_non_admin;
use crate::hydration_commit::{
    commit_profile_runtime_state, load_runtime_kv_overrides,
    rehydrate_state_from_storage_with_epoch_impl, resolve_vault_baseline_async,
    RuntimeCommitInputs,
};
use crate::state::{persist_runtime_settings_kv, AppState};
use soclens_core::settings_specs::{
    validate_allow_insecure_certs_value, validate_verify_ssl_setting_value,
};
use soclens_core::{AdminControlledSettingItem, BootstrapState};
use soclens_secrets::settings_store::{default_local_keyfile_path, load_settings_from_path_async};
use soclens_storage::admin_crypto::is_pam_reference;
use soclens_storage::admin_settings_repo::load_effective_admin_rows_for_policy;
use soclens_storage::{admin_settings_repo, audit_repo};
use std::path::Path;
use tauri::State;

pub async fn list_admin_controlled_settings_inner(
    state: &AppState,
    profile: Option<String>,
) -> Result<Vec<AdminControlledSettingItem>, String> {
    require_unlocked(state)?;
    let active = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        profile
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&store.active_profile)
            .to_string()
    };
    admin_settings_repo::list_admin_controlled_items(&state.pool(), Some(&active))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_admin_controlled_settings(
    state: State<'_, AppState>,
    profile: Option<String>,
) -> Result<Vec<AdminControlledSettingItem>, crate::ipc_error::IpcError> {
    list_admin_controlled_settings_inner(&state, profile)
        .await
        .map_err(crate::ipc_error::IpcError::from)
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
    let auth_epoch = state.current_auth_epoch();
    validate_allow_insecure_certs_value(&key, &value)?;
    validate_verify_ssl_setting_value(&key, &value)?;
    let (active_profile, target_profile) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let active = if store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            store.active_profile.clone()
        };
        let target = profile
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&active)
            .to_string();
        (active, target)
    };
    let clean_key = key.trim().to_ascii_lowercase();
    let admin_key = state.admin_key_clone();
    let prev_allow_insecure = state
        .snapshot()
        .map(|s| s.settings.allow_insecure_certs_enabled())
        .unwrap_or(false);

    let items = admin_settings_repo::upsert_admin_controlled_setting_with_key(
        &state.pool(),
        Some(&target_profile),
        &clean_key,
        &value,
        category.as_deref(),
        is_sensitive,
        locked_for_analysts,
        &actor,
        admin_key.as_ref(),
    )
    .await
    .map_err(|e| e.to_string())?;

    if target_profile == active_profile || target_profile == "default" {
        rehydrate_state_from_storage_with_epoch_impl(
            state,
            &state.storage(),
            Some(&active_profile),
            false,
            &[],
            Some(auth_epoch),
        )
        .await?;
        let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
        let _ = persist_runtime_settings_kv(state).await;
    } else {
        state.try_remove_pam_secret_key(&clean_key)?;
    }
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "admin_setting_upserted",
            &clean_key,
            "ok",
            &format!(
                "Upserted admin setting in profile `{target_profile}` (sensitive={}, locked={})",
                is_sensitive.unwrap_or(false),
                locked_for_analysts.unwrap_or(true)
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    let next_allow_insecure = state
        .snapshot()
        .map(|s| s.settings.allow_insecure_certs_enabled())
        .unwrap_or(false);
    if next_allow_insecure != prev_allow_insecure {
        crate::commands::onboarding::upgrade_postgres_tls_if_secured(
            state,
            prev_allow_insecure,
            next_allow_insecure,
        )
        .await?;
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "allow_insecure_certs_changed",
                &target_profile,
                "ok",
                &format!(
                    "allow_insecure_certs changed from {} to {}",
                    prev_allow_insecure, next_allow_insecure
                ),
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
    }
    state
        .storage()
        .emit_sync("settings_updated", "settings", &target_profile, "default");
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
) -> Result<Vec<AdminControlledSettingItem>, crate::ipc_error::IpcError> {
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
    .map_err(crate::ipc_error::IpcError::from)
}

pub async fn delete_admin_controlled_setting_inner(
    state: &AppState,
    profile: Option<String>,
    key: String,
) -> Result<Vec<AdminControlledSettingItem>, String> {
    let actor = require_admin(state, "delete_admin_controlled_setting").await?;
    let auth_epoch = state.current_auth_epoch();
    let (active_profile, target_profile) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let active = if store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            store.active_profile.clone()
        };
        let target = profile
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&active)
            .to_string();
        (active, target)
    };
    let clean_key = key.trim().to_ascii_lowercase();
    let prev_allow_insecure = state
        .snapshot()
        .map(|s| s.settings.allow_insecure_certs_enabled())
        .unwrap_or(false);
    admin_settings_repo::delete_admin_controlled_setting(
        &state.pool(),
        Some(&target_profile),
        &clean_key,
    )
    .await
    .map_err(|e| e.to_string())?;

    if target_profile == active_profile || target_profile == "default" {
        let mut cleared_keys = vec![clean_key.clone()];
        for alias in policy_key_aliases(&clean_key) {
            let alias_lc = alias.to_ascii_lowercase();
            if !cleared_keys.contains(&alias_lc) {
                cleared_keys.push(alias_lc);
            }
        }
        rehydrate_state_from_storage_with_epoch_impl(
            state,
            &state.storage(),
            Some(&active_profile),
            false,
            &cleared_keys,
            Some(auth_epoch),
        )
        .await?;
        let still_has_pam_ref = {
            let snap = state.snapshot()?;
            snap.db_admin_rows.iter().any(|r| {
                r.key.trim().eq_ignore_ascii_case(&clean_key)
                    && is_pam_reference(r.value_text.trim())
            })
        };
        if !still_has_pam_ref {
            state.try_remove_pam_secret_key(&clean_key)?;
        }
        let _ = persist_runtime_settings_kv(state).await;
    } else {
        state.try_remove_pam_secret_key(&clean_key)?;
    }
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "admin_setting_deleted",
            &clean_key,
            "ok",
            &format!("Deleted admin setting from profile `{target_profile}`"),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    let next_allow_insecure = state
        .snapshot()
        .map(|s| s.settings.allow_insecure_certs_enabled())
        .unwrap_or(false);
    if next_allow_insecure != prev_allow_insecure {
        crate::commands::onboarding::upgrade_postgres_tls_if_secured(
            state,
            prev_allow_insecure,
            next_allow_insecure,
        )
        .await?;
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "allow_insecure_certs_changed",
                &target_profile,
                "ok",
                &format!(
                    "allow_insecure_certs changed from {} to {}",
                    prev_allow_insecure, next_allow_insecure
                ),
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
    }
    state
        .storage()
        .emit_sync("settings_updated", "settings", &target_profile, "default");

    admin_settings_repo::list_admin_controlled_items(&state.pool(), Some(&target_profile))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn delete_admin_controlled_setting(
    state: State<'_, AppState>,
    profile: Option<String>,
    key: String,
) -> Result<Vec<AdminControlledSettingItem>, crate::ipc_error::IpcError> {
    delete_admin_controlled_setting_inner(&state, profile, key)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn rehydrate_settings_inner(
    state: &AppState,
    profile: Option<String>,
) -> Result<BootstrapState, String> {
    let auth_epoch = require_unlocked_epoch(state)?;
    let actor = resolve_verified_identity(state)?.analyst_id;
    let current_db_rows = refresh_active_db_admin_rows(state).await?;
    let is_admin = is_caller_admin(state)?;

    let (prev_active_profile, prev_active_map, existing_profiles, existing_store) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let active = if store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            store.active_profile.clone()
        };
        let cur =
            canonicalize_profile_map(&store.profiles.get(&active).cloned().unwrap_or_default());
        (active, cur, store.profiles.clone(), store.clone())
    };
    let requested = profile.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(req) = requested {
        if req != prev_active_profile && !is_admin {
            if let Err(err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "rehydrate_settings",
                    req,
                    "denied",
                    &format!("Non-admin attempted cross-profile rehydrate to `{req}`"),
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return Err(
                "Permission denied: administrator role is required to rehydrate another profile."
                    .into(),
            );
        }
    }

    let settings_file = Path::new(&state.settings_path);
    let loaded_file = if settings_file.is_file() {
        let keyfile = default_local_keyfile_path();
        Some(
            load_settings_from_path_async(settings_file.to_path_buf(), keyfile, None)
                .await
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };

    let runtime_settings = state.snapshot()?.settings.clone();
    let admin_key = state.admin_key_clone();
    let (reloaded_store, target_profile, target_db_rows) = if let Some((mut reloaded, summary)) =
        loaded_file
    {
        for prof_map in reloaded.profiles.values() {
            let canon_map = canonicalize_profile_map(prof_map);
            ensure_not_system_identity(state, &actor, "rehydrate_settings", &canon_map).await?;
            validate_profile_security_constraints(&canon_map)?;
        }
        let target = requested
            .map(str::to_string)
            .unwrap_or_else(|| reloaded.active_profile.clone());
        let target_map =
            canonicalize_profile_map(&reloaded.profiles.get(&target).cloned().unwrap_or_default());
        let db_rows = crate::commands::settings_validation::validate_settings_store_update(
            state,
            &actor,
            "rehydrate_settings",
            is_admin,
            &prev_active_profile,
            &existing_profiles,
            &reloaded,
            &target,
            true,
        )
        .await?;
        let before_baseline = merge_runtime_baseline(&prev_active_map, &runtime_settings);
        let before_effective = effective_values_for_diff(&before_baseline, &current_db_rows);
        let after_effective = effective_values_for_diff(&target_map, &db_rows);
        if webhook_mutates_db_locked_targets(
            &prev_active_map,
            &target_map,
            &current_db_rows,
            &db_rows,
        ) || salesforce_mutates_db_locked_instances(
            &prev_active_map,
            &target_map,
            &current_db_rows,
            &db_rows,
            false,
        ) || salesforce_mutates_db_locked_instances(
            &before_effective,
            &after_effective,
            &current_db_rows,
            &db_rows,
            false,
        ) || map_privileged_differs(&before_effective, &after_effective)
        {
            let _ = require_admin(state, "rehydrate_settings").await?;
        }
        if let Some(req) = requested {
            reloaded.profiles.entry(req.to_string()).or_default();
            reloaded.active_profile = req.to_string();
        }
        (Some((reloaded, summary)), target, db_rows)
    } else {
        let target = requested
            .map(str::to_string)
            .unwrap_or_else(|| prev_active_profile.clone());
        let target_map =
            canonicalize_profile_map(&existing_profiles.get(&target).cloned().unwrap_or_default());
        ensure_not_system_identity(state, &actor, "rehydrate_settings", &target_map).await?;
        validate_profile_security_constraints(&target_map)?;
        let db_rows =
            load_effective_admin_rows_for_policy(&state.pool(), Some(&target), admin_key.as_ref())
                .await
                .map_err(|e| format!("Failed to load admin policy settings: {e}"))?;
        let before_baseline = merge_runtime_baseline(&prev_active_map, &runtime_settings);
        let before_effective = effective_values_for_diff(&before_baseline, &current_db_rows);
        let after_effective = effective_values_for_diff(&target_map, &db_rows);
        if webhook_mutates_db_locked_targets(
            &prev_active_map,
            &target_map,
            &current_db_rows,
            &db_rows,
        ) || salesforce_mutates_db_locked_instances(
            &prev_active_map,
            &target_map,
            &current_db_rows,
            &db_rows,
            false,
        ) || salesforce_mutates_db_locked_instances(
            &before_effective,
            &after_effective,
            &current_db_rows,
            &db_rows,
            false,
        ) || map_privileged_differs(&prev_active_map, &target_map)
            || map_privileged_differs(&before_effective, &after_effective)
        {
            let _ = require_admin(state, "rehydrate_settings").await?;
        }
        if !is_admin {
            let locked_policy = build_locked_value_map(&db_rows);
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
        (None, target, db_rows)
    };

    let vault_baseline = resolve_vault_baseline_async(state).await?;
    ensure_still_unlocked_at_epoch(state, auth_epoch)?;
    reject_privileged_vault_keys_for_non_admin(
        state,
        "rehydrate_settings",
        is_admin,
        vault_baseline.as_ref(),
    )
    .await?;

    let (next_store, next_summary, new_active_map) = match reloaded_store {
        Some((reloaded, summary)) => {
            let active_map = canonicalize_profile_map(
                &reloaded
                    .profiles
                    .get(&target_profile)
                    .cloned()
                    .unwrap_or_default(),
            );
            (reloaded, Some(summary), active_map)
        }
        None => {
            let mut st = existing_store;
            let active_map =
                canonicalize_profile_map(st.profiles.entry(target_profile.clone()).or_default());
            st.active_profile = target_profile.clone();
            (st, None, active_map)
        }
    };

    let (kv_policy, kv_branding, kv_prefs) =
        load_runtime_kv_overrides(state, &state.storage()).await;
    let db_changed = map_db_config_changed(&prev_active_map, &new_active_map);
    let switching_profile = target_profile != prev_active_profile;
    commit_profile_runtime_state(
        state,
        RuntimeCommitInputs {
            local_profile: &new_active_map,
            db_rows: &target_db_rows,
            cleared_keys: &[],
            vault_baseline: vault_baseline.as_ref(),
            clear_all_pam: switching_profile,
            new_store: Some(next_store),
            new_encryption_summary: next_summary,
            kv_branding,
            kv_policy,
            kv_prefs,
            persist_kv: true,
            persist_settings_file: false,
            sync_db_backend: db_changed.then_some((&state.workspace_dir, &new_active_map)),
            expected_auth_epoch: Some(auth_epoch),
        },
    )
    .await?;
    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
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
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    let prev_allow_insecure = runtime_settings.allow_insecure_certs_enabled();
    let next_allow_insecure = state
        .snapshot()
        .map(|s| s.settings.allow_insecure_certs_enabled())
        .unwrap_or(false);
    if next_allow_insecure != prev_allow_insecure {
        crate::commands::onboarding::upgrade_postgres_tls_if_secured(
            state,
            prev_allow_insecure,
            next_allow_insecure,
        )
        .await?;
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "allow_insecure_certs_changed",
                &target_profile,
                "ok",
                &format!(
                    "allow_insecure_certs changed from {} to {}",
                    prev_allow_insecure, next_allow_insecure
                ),
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
    }
    get_bootstrap_state_inner(state).await
}

#[tauri::command]
pub async fn rehydrate_settings(
    state: State<'_, AppState>,
    profile: Option<String>,
) -> Result<BootstrapState, crate::ipc_error::IpcError> {
    rehydrate_settings_inner(&state, profile)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
