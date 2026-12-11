//! Structured profile settings commands with fail-closed RBAC on database/policy keys,
//! administrator-locked setting enforcement (including empty locked values), TLS-validated
//! DSN checks, and redacted forensic audit logging.

pub use crate::commands::ui_prefs::*;

use crate::commands::fs_guard::validate_settings_import_file;
use crate::commands::get_bootstrap_state_inner;
use crate::commands::rbac::{
    is_caller_admin, redacted_audit_log, refresh_active_db_admin_rows, require_admin,
    resolve_caller_rbac_role, resolve_verified_identity,
};
use crate::commands::settings_validation::{
    build_locked_value_map, detect_structured_save_privileged_mutation, map_db_config_changed,
    map_privileged_differs, reject_locked_overrides, validate_postgres_dsn_in_map,
    validate_settings_store_update,
};
use crate::hydration::build_sanitized_settings;
use crate::hydration_commit::{
    commit_profile_runtime_state, resolve_vault_baseline, RuntimeCommitInputs,
};
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use soclens_core::settings_specs::{
    is_secret_setting_key, validate_verify_ssl_setting_value, SanitizedSettingItem,
    SettingCategoryInfo, SETTING_CATEGORIES,
};
use soclens_core::{BootstrapState, UserCredentialSummary};
use soclens_secrets::legacy_settings::{default_local_keyfile_path, load_settings_from_path};
use soclens_storage::admin_settings_repo::{
    list_user_credential_summaries, load_effective_admin_rows_for_policy,
};
use soclens_storage::{audit_repo, DbPool};
use std::collections::{HashMap, HashSet};
use tauri::State;

fn default_caller_role() -> String {
    "analyst".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuredSettingsPayload {
    pub categories: Vec<SettingCategoryInfo>,
    pub settings: Vec<SanitizedSettingItem>,
    pub active_profile: String,
    pub target_profile: String,
    pub profiles: Vec<String>,
    pub settings_path: String,
    pub encryption_summary: String,
    pub migrated_from_legacy: bool,
    pub db_controlled_count: usize,
    pub db_backend: String,
    pub user_credentials: Vec<UserCredentialSummary>,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default = "default_caller_role")]
    pub caller_role: String,
}

pub async fn get_structured_settings_inner(
    state: &AppState,
    profile: Option<String>,
) -> Result<StructuredSettingsPayload, String> {
    let store = state
        .settings_store
        .lock()
        .map_err(|e| e.to_string())?
        .clone();
    let enc_summary = state
        .encryption_summary
        .lock()
        .map_err(|e| e.to_string())?
        .clone();
    let target = profile
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&store.active_profile)
        .to_string();
    let prof_map = store.profiles.get(&target).cloned().unwrap_or_default();
    let mut profiles: Vec<String> = store.profiles.keys().cloned().collect();
    profiles.sort();

    let active_db_rows = refresh_active_db_admin_rows(state).await?;
    let db_rows = if target == store.active_profile {
        active_db_rows
    } else {
        let admin_key = state.admin_key_clone();
        load_effective_admin_rows_for_policy(&state.storage.pool, Some(&target), admin_key.as_ref())
            .await
            .map_err(|e| format!("Failed to load admin policy settings: {e}"))?
    };

    let (is_admin, caller_role) = resolve_caller_rbac_role(state)?;
    let secrets = state.effective_secrets_snapshot()?;
    let secret_sources = state.effective_secret_sources_snapshot()?;
    let identity = resolve_verified_identity(state)?;
    let user_credentials =
        list_user_credential_summaries(&state.storage.pool, &identity.analyst_id, Some(&target))
            .await
            .unwrap_or_default();

    let db_backend = match &state.storage.pool {
        DbPool::Postgres(_) => "postgres".to_string(),
        DbPool::Sqlite(_) => "sqlite".to_string(),
    };

    Ok(StructuredSettingsPayload {
        categories: SETTING_CATEGORIES
            .iter()
            .map(|(id, label)| SettingCategoryInfo {
                id: (*id).to_string(),
                label: (*label).to_string(),
            })
            .collect(),
        settings: build_sanitized_settings(&prof_map, &db_rows, &secrets, &secret_sources),
        active_profile: store.active_profile,
        target_profile: target,
        profiles,
        settings_path: state.settings_path.clone(),
        encryption_summary: enc_summary,
        migrated_from_legacy: state.migrated_from_legacy,
        db_controlled_count: db_rows.len(),
        db_backend,
        user_credentials,
        is_admin,
        caller_role,
    })
}

#[tauri::command]
pub async fn get_structured_settings(
    state: State<'_, AppState>,
    profile: Option<String>,
) -> Result<StructuredSettingsPayload, String> {
    get_structured_settings_inner(&state, profile).await
}

pub async fn save_structured_settings_inner(
    state: &AppState,
    profile: String,
    updates: HashMap<String, String>,
    clear_keys: Vec<String>,
    persist_settings_file: bool,
) -> Result<BootstrapState, String> {
    let target_profile = if profile.trim().is_empty() {
        "default".to_string()
    } else {
        profile.trim().to_string()
    };

    let actor = resolve_verified_identity(state)?.analyst_id;
    let active_db_rows = refresh_active_db_admin_rows(state).await?;
    let is_admin = is_caller_admin(state)?;

    let (active_profile, current_active_map, existing_profile, mut next_store) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let active = store.active_profile.clone();
        let cur = store.profiles.get(&active).cloned().unwrap_or_default();
        let existing = store
            .profiles
            .get(&target_profile)
            .cloned()
            .unwrap_or_default();
        (active, cur, existing, store.clone())
    };
    let db_rows = if target_profile == active_profile {
        active_db_rows
    } else {
        let admin_key = state.admin_key_clone();
        load_effective_admin_rows_for_policy(
            &state.storage.pool,
            Some(&target_profile),
            admin_key.as_ref(),
        )
        .await
        .map_err(|e| format!("Permission denied: unable to verify admin policy settings ({e})."))?
    };
    let locked_map = build_locked_value_map(&db_rows);
    let locked_db_keys: HashSet<String> = locked_map.keys().cloned().collect();

    if !is_admin {
        reject_locked_overrides(
            state,
            &actor,
            "save_structured_settings",
            &updates,
            &clear_keys,
            &locked_map,
        )
        .await?;
        if target_profile != active_profile {
            reject_locked_overrides(
                state,
                &actor,
                "save_structured_settings",
                &existing_profile,
                &[],
                &locked_map,
            )
            .await?;
            let _ = require_admin(state, "save_structured_settings").await?;
        }
    }

    let (mut mutates_privileged, mut db_keys_changed) =
        detect_structured_save_privileged_mutation(&existing_profile, &updates, &clear_keys)?;

    let mut effective_cleared: Vec<String> = clear_keys
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty() && !locked_db_keys.contains(k.as_str()))
        .collect();
    let mut candidate = existing_profile.clone();
    for k in &clear_keys {
        let clean = k.trim();
        if !locked_db_keys.contains(&clean.to_ascii_lowercase()) {
            candidate.retain(|ck, _| !ck.trim().eq_ignore_ascii_case(clean));
        }
    }
    for (k, v) in &updates {
        let key = k.trim().to_ascii_lowercase();
        let trimmed = v.trim();
        if key.is_empty()
            || (trimmed == "********" && is_secret_setting_key(&key))
            || locked_db_keys.contains(&key)
        {
            continue;
        }
        let had_existing = candidate
            .keys()
            .any(|ck| ck.trim().eq_ignore_ascii_case(&key));
        candidate.retain(|ck, _| !ck.trim().eq_ignore_ascii_case(&key));
        if trimmed.is_empty() {
            if had_existing {
                effective_cleared.push(key);
            }
        } else {
            candidate.insert(key, trimmed.to_string());
        }
    }
    for (k, v) in &candidate {
        validate_verify_ssl_setting_value(k, v)?;
    }
    if map_privileged_differs(&current_active_map, &candidate) {
        mutates_privileged = true;
    }
    if map_db_config_changed(&current_active_map, &candidate) {
        db_keys_changed = true;
    }
    if mutates_privileged {
        let _ = require_admin(state, "save_structured_settings").await?;
    }
    validate_postgres_dsn_in_map(&candidate)?;

    let vault_baseline = resolve_vault_baseline(state)?;
    next_store
        .profiles
        .insert(target_profile.clone(), candidate.clone());
    next_store.active_profile = target_profile.clone();
    commit_profile_runtime_state(
        state,
        RuntimeCommitInputs {
            local_profile: &candidate,
            db_rows: &db_rows,
            cleared_keys: &effective_cleared,
            vault_baseline: vault_baseline.as_ref(),
            clear_all_pam: target_profile != active_profile,
            new_store: Some(next_store),
            new_encryption_summary: None,
            kv_branding: None,
            kv_policy: None,
            kv_prefs: None,
            persist_kv: true,
            persist_settings_file,
            sync_db_backend: db_keys_changed.then_some((&state.workspace_dir, &candidate)),
        },
    )
    .await?;
    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;

    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "structured_settings_saved",
            &target_profile,
            "ok",
            &format!(
                "Saved {} setting update(s) and {} cleared key(s) (privileged={mutates_privileged})",
                updates.len(),
                effective_cleared.len()
            ),
        ),
    )
    .await;

    get_bootstrap_state_inner(state).await
}

#[tauri::command]
pub async fn save_structured_settings(
    state: State<'_, AppState>,
    profile: String,
    updates: HashMap<String, String>,
    clear_keys: Vec<String>,
) -> Result<BootstrapState, String> {
    save_structured_settings_inner(&state, profile, updates, clear_keys, true).await
}

pub async fn switch_or_create_profile_inner(
    state: &AppState,
    profile: String,
    persist_settings_file: bool,
) -> Result<BootstrapState, String> {
    let clean = profile.trim();
    if clean.is_empty() {
        return Err("Profile name cannot be empty.".into());
    }
    let actor = resolve_verified_identity(state)?.analyst_id;
    let _ = refresh_active_db_admin_rows(state).await?;
    let is_admin = is_caller_admin(state)?;

    let (active_profile, current_map, target_map, mut next_store) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let active = store.active_profile.clone();
        let cur = store.profiles.get(&active).cloned().unwrap_or_default();
        let tgt = store.profiles.get(clean).cloned().unwrap_or_default();
        (active, cur, tgt, store.clone())
    };

    if !is_admin && clean != active_profile {
        let _ = require_admin(state, "switch_or_create_profile").await?;
    }
    if map_privileged_differs(&current_map, &target_map) {
        let _ = require_admin(state, "switch_or_create_profile").await?;
    }

    let admin_key = state.admin_key_clone();
    let db_rows =
        load_effective_admin_rows_for_policy(&state.storage.pool, Some(clean), admin_key.as_ref())
            .await
            .map_err(|e| {
                format!("Permission denied: unable to verify admin policy settings ({e}).")
            })?;
    if !is_admin {
        let locked_map = build_locked_value_map(&db_rows);
        reject_locked_overrides(
            state,
            &actor,
            "switch_or_create_profile",
            &target_map,
            &[],
            &locked_map,
        )
        .await?;
    }
    for (k, v) in &target_map {
        validate_verify_ssl_setting_value(k, v)?;
    }
    validate_postgres_dsn_in_map(&target_map)?;

    let vault_baseline = resolve_vault_baseline(state)?;
    let active_map = next_store
        .profiles
        .entry(clean.to_string())
        .or_default()
        .clone();
    next_store.active_profile = clean.to_string();
    let db_changed = map_db_config_changed(&current_map, &active_map);
    commit_profile_runtime_state(
        state,
        RuntimeCommitInputs {
            local_profile: &active_map,
            db_rows: &db_rows,
            cleared_keys: &[],
            vault_baseline: vault_baseline.as_ref(),
            clear_all_pam: true,
            new_store: Some(next_store),
            new_encryption_summary: None,
            kv_branding: None,
            kv_policy: None,
            kv_prefs: None,
            persist_kv: true,
            persist_settings_file,
            sync_db_backend: db_changed.then_some((&state.workspace_dir, &active_map)),
        },
    )
    .await?;
    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "profile_switched",
            clean,
            "ok",
            &format!("Switched active settings profile to `{clean}`"),
        ),
    )
    .await;
    get_bootstrap_state_inner(state).await
}

#[tauri::command]
pub async fn switch_or_create_profile(
    state: State<'_, AppState>,
    profile: String,
) -> Result<BootstrapState, String> {
    switch_or_create_profile_inner(&state, profile, true).await
}

pub async fn import_settings_from_path_inner(
    state: &AppState,
    path: String,
    persist_settings_file: bool,
) -> Result<BootstrapState, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let _ = refresh_active_db_admin_rows(state).await?;
    let is_admin = is_caller_admin(state)?;
    let canonical_path = validate_settings_import_file(state, &path)?;
    let keyfile = default_local_keyfile_path();
    let (imported, summary) =
        load_settings_from_path(&canonical_path, &keyfile, None).map_err(|e| e.to_string())?;
    let active_profile = imported.active_profile.clone();
    let active_map = imported
        .profiles
        .get(&active_profile)
        .cloned()
        .unwrap_or_default();

    let (prev_active_profile, current_map, existing_profiles) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let active = store.active_profile.clone();
        let cur = store.profiles.get(&active).cloned().unwrap_or_default();
        (active, cur, store.profiles.clone())
    };
    let db_rows = validate_settings_store_update(
        state,
        &actor,
        "import_settings_from_path",
        is_admin,
        &prev_active_profile,
        &existing_profiles,
        &imported,
        &active_profile,
        true,
    )
    .await?;

    let vault_baseline = resolve_vault_baseline(state)?;
    let db_changed = map_db_config_changed(&current_map, &active_map);
    commit_profile_runtime_state(
        state,
        RuntimeCommitInputs {
            local_profile: &active_map,
            db_rows: &db_rows,
            cleared_keys: &[],
            vault_baseline: vault_baseline.as_ref(),
            clear_all_pam: true,
            new_store: Some(imported),
            new_encryption_summary: Some(summary),
            kv_branding: None,
            kv_policy: None,
            kv_prefs: None,
            persist_kv: true,
            persist_settings_file,
            sync_db_backend: db_changed.then_some((&state.workspace_dir, &active_map)),
        },
    )
    .await?;
    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "settings_imported",
            &active_profile,
            "ok",
            "Imported settings profile from validated local path",
        ),
    )
    .await;
    get_bootstrap_state_inner(state).await
}

#[tauri::command]
pub async fn import_settings_from_path(
    state: State<'_, AppState>,
    path: String,
) -> Result<BootstrapState, String> {
    import_settings_from_path_inner(&state, path, true).await
}
