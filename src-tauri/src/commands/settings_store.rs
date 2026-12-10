//! Structured profile settings commands with fail-closed RBAC on database/policy keys,
//! administrator-locked setting enforcement (including empty locked values), TLS-validated
//! DSN checks, and redacted forensic audit logging.

pub use crate::commands::ui_prefs::*;

use crate::commands::fs_guard::validate_settings_import_file;
use crate::commands::get_bootstrap_state_inner;
use crate::commands::rbac::{
    is_caller_admin, is_privileged_setting_key, redacted_audit_log, require_admin,
    resolve_verified_identity,
};
use crate::hydration::{apply_effective_to_runtime, build_sanitized_settings};
use crate::state::{
    persist_runtime_settings_kv, sync_db_backend_file, validate_postgres_dsn, AppState,
};
use serde::Serialize;
use soclens_core::settings_specs::{
    validate_verify_ssl_setting_value, SanitizedSettingItem, SettingCategoryInfo,
    SETTING_CATEGORIES,
};
use soclens_core::{BootstrapState, UserCredentialSummary};
use soclens_secrets::legacy_settings::{
    default_local_keyfile_path, load_settings_from_path, save_original_settings_store,
};
use soclens_storage::admin_settings_repo::{
    list_user_credential_summaries, load_effective_admin_rows_with_key, AdminControlledSettingRow,
};
use soclens_storage::{audit_repo, DbPool};
use std::collections::{HashMap, HashSet};
use tauri::State;

#[derive(Debug, Clone, Serialize)]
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
}

pub(crate) fn build_locked_value_map(
    db_rows: &[AdminControlledSettingRow],
) -> HashMap<String, String> {
    let mut locked = HashMap::new();
    for row in db_rows.iter().filter(|r| r.locked_for_analysts) {
        let key_lc = row.key.trim().to_ascii_lowercase();
        if !key_lc.is_empty() {
            locked.insert(key_lc, row.value_text.trim().to_string());
        }
    }
    locked
}

fn map_privileged_differs(
    current: &HashMap<String, String>,
    incoming: &HashMap<String, String>,
) -> bool {
    let mut keys: HashSet<String> = HashSet::new();
    for k in current.keys().chain(incoming.keys()) {
        if is_privileged_setting_key(k) {
            keys.insert(k.trim().to_ascii_lowercase());
        }
    }
    for k in keys {
        let cur = current
            .iter()
            .find(|(ck, _)| ck.trim().eq_ignore_ascii_case(&k))
            .map(|(_, v)| v.trim())
            .unwrap_or("");
        let inc = incoming
            .iter()
            .find(|(ik, _)| ik.trim().eq_ignore_ascii_case(&k))
            .map(|(_, v)| v.trim())
            .unwrap_or("");
        if inc != "********" && cur != inc {
            return true;
        }
    }
    false
}

fn map_db_config_changed(
    current: &HashMap<String, String>,
    incoming: &HashMap<String, String>,
) -> bool {
    for key in ["db_backend", "db_dsn"] {
        let cur = current.get(key).map(|s| s.trim()).unwrap_or("");
        let inc = incoming.get(key).map(|s| s.trim()).unwrap_or("");
        if inc != "********" && cur != inc {
            return true;
        }
    }
    false
}

fn validate_postgres_dsn_in_map(map: &HashMap<String, String>) -> Result<(), String> {
    let is_pg = map
        .get("db_backend")
        .map(|s| s.trim().eq_ignore_ascii_case("postgres"))
        .unwrap_or(false);
    if is_pg {
        if let Some(raw_dsn) = map
            .get("db_dsn")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && *s != "********")
        {
            validate_postgres_dsn(raw_dsn)?;
        }
    }
    Ok(())
}

pub(crate) async fn reject_locked_overrides(
    state: &AppState,
    actor: &str,
    action: &str,
    incoming: &HashMap<String, String>,
    clear_keys: &[String],
    locked_map: &HashMap<String, String>,
) -> Result<(), String> {
    for k in clear_keys {
        let clean = k.trim();
        if locked_map.contains_key(&clean.to_ascii_lowercase()) {
            let _ = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    actor,
                    action,
                    clean,
                    "denied",
                    &format!("Non-admin attempted to clear locked setting `{clean}`"),
                ),
            )
            .await;
            return Err(format!(
                "Permission denied: setting `{clean}` is locked by administrator policy."
            ));
        }
    }
    for (k, v) in incoming {
        let key = k.trim();
        let trimmed = v.trim();
        if key.is_empty() || trimmed == "********" {
            continue;
        }
        if let Some(locked_val) = locked_map.get(&key.to_ascii_lowercase()) {
            if trimmed != locked_val.as_str() {
                let _ = audit_repo::append_audit_log(
                    &state.storage.pool,
                    &redacted_audit_log(
                        actor,
                        action,
                        key,
                        "denied",
                        &format!("Non-admin attempted to override locked setting `{key}`"),
                    ),
                )
                .await;
                return Err(format!(
                    "Permission denied: setting `{key}` is locked by administrator policy."
                ));
            }
        }
    }
    Ok(())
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

    let admin_key = state.admin_key_clone();
    let db_rows =
        load_effective_admin_rows_with_key(&state.storage.pool, Some(&target), admin_key.as_ref())
            .await
            .unwrap_or_default();
    if target == store.active_profile {
        if let Ok(mut guard) = state.db_admin_rows.lock() {
            *guard = db_rows.clone();
        }
    }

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
    let is_admin = is_caller_admin(state)?;

    let admin_key = state.admin_key_clone();
    let db_rows = load_effective_admin_rows_with_key(
        &state.storage.pool,
        Some(&target_profile),
        admin_key.as_ref(),
    )
    .await
    .unwrap_or_default();
    if let Ok(mut guard) = state.db_admin_rows.lock() {
        *guard = db_rows.clone();
    }
    let locked_map = build_locked_value_map(&db_rows);
    let locked_db_keys: HashSet<String> = locked_map.keys().cloned().collect();

    let existing_profile = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        store
            .profiles
            .get(&target_profile)
            .cloned()
            .unwrap_or_default()
    };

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
    }

    let mut mutates_privileged = false;
    let mut db_keys_changed = false;
    for k in &clear_keys {
        let clean = k.trim();
        if is_privileged_setting_key(clean)
            && existing_profile
                .get(clean)
                .is_some_and(|v| !v.trim().is_empty())
        {
            mutates_privileged = true;
            if clean.eq_ignore_ascii_case("db_backend") || clean.eq_ignore_ascii_case("db_dsn") {
                db_keys_changed = true;
            }
        }
    }
    let mut canonical_grafana_instances: Option<String> = None;
    for (k, v) in &updates {
        let key = k.trim();
        let trimmed = v.trim();
        if trimmed == "********" {
            continue;
        }
        validate_verify_ssl_setting_value(key, trimmed)?;
        if key.eq_ignore_ascii_case("grafana_instances_json") && !trimmed.is_empty() {
            let canonical =
                soclens_connectors::grafana::canonicalize_grafana_instances_json(trimmed)
                    .map_err(|e| format!("Validation error: {e}"))?;
            canonical_grafana_instances = Some(canonical);
        }
        if is_privileged_setting_key(key) {
            let cur = existing_profile.get(key).map(|s| s.trim()).unwrap_or("");
            if cur != trimmed {
                mutates_privileged = true;
                if key.eq_ignore_ascii_case("db_backend") || key.eq_ignore_ascii_case("db_dsn") {
                    db_keys_changed = true;
                }
            }
        }
    }
    if mutates_privileged {
        let _ = require_admin(state, "save_structured_settings").await?;
    }

    let mut effective_cleared: Vec<String> = clear_keys
        .iter()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty() && !locked_db_keys.contains(&k.to_ascii_lowercase()))
        .collect();

    let (active_map, new_summary) = {
        let mut store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let mut candidate = store
            .profiles
            .get(&target_profile)
            .cloned()
            .unwrap_or_default();
        for k in &clear_keys {
            let clean = k.trim();
            if !locked_db_keys.contains(&clean.to_ascii_lowercase()) {
                candidate.remove(clean);
            }
        }
        for (k, v) in &updates {
            let key = k.trim();
            let trimmed = v.trim();
            if trimmed == "********" || locked_db_keys.contains(&key.to_ascii_lowercase()) {
                continue;
            }
            if trimmed.is_empty() {
                if candidate.remove(key).is_some() {
                    effective_cleared.push(key.to_string());
                }
            } else if key.eq_ignore_ascii_case("grafana_instances_json") {
                let canonical = canonical_grafana_instances.as_deref().unwrap_or("").trim();
                if canonical.is_empty() {
                    if candidate.remove(key).is_some() {
                        effective_cleared.push(key.to_string());
                    }
                } else {
                    candidate.insert(key.to_string(), canonical.to_string());
                }
            } else {
                candidate.insert(key.to_string(), trimmed.to_string());
            }
        }
        validate_postgres_dsn_in_map(&candidate)?;
        store
            .profiles
            .insert(target_profile.clone(), candidate.clone());
        store.active_profile = target_profile.clone();
        let summary = if persist_settings_file {
            Some(save_original_settings_store(&store).map_err(|e| e.to_string())?)
        } else {
            None
        };
        (candidate, summary)
    };

    if let Some(summary) = new_summary {
        if let Ok(mut es) = state.encryption_summary.lock() {
            *es = summary;
        }
    }

    if let (Ok(mut s), Ok(mut sec), Ok(mut src), Ok(mut p), Ok(mut pol)) = (
        state.settings.lock(),
        state.secrets.lock(),
        state.secret_sources.lock(),
        state.preferences.lock(),
        state.policy.lock(),
    ) {
        apply_effective_to_runtime(
            &active_map,
            &db_rows,
            &effective_cleared,
            &mut s,
            &mut sec,
            &mut src,
            &mut p,
            &mut pol,
        );
    }
    state.invalidate_es_schema_cache();
    persist_runtime_settings_kv(state).await?;
    if db_keys_changed {
        sync_db_backend_file(&state.workspace_dir, &active_map)?;
    }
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
    let is_admin = is_caller_admin(state)?;

    let (current_map, target_map) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let cur = store
            .profiles
            .get(&store.active_profile)
            .cloned()
            .unwrap_or_default();
        let tgt = store.profiles.get(clean).cloned().unwrap_or_default();
        (cur, tgt)
    };

    if map_privileged_differs(&current_map, &target_map) {
        let _ = require_admin(state, "switch_or_create_profile").await?;
    }

    let admin_key = state.admin_key_clone();
    let db_rows =
        load_effective_admin_rows_with_key(&state.storage.pool, Some(clean), admin_key.as_ref())
            .await
            .unwrap_or_default();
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
    validate_postgres_dsn_in_map(&target_map)?;

    let active_map = {
        let mut store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let map = store.profiles.entry(clean.to_string()).or_default().clone();
        store.active_profile = clean.to_string();
        if persist_settings_file {
            let _ = save_original_settings_store(&store);
        }
        map
    };
    if let Ok(mut guard) = state.db_admin_rows.lock() {
        *guard = db_rows.clone();
    }
    if let (Ok(mut s), Ok(mut sec), Ok(mut src), Ok(mut p), Ok(mut pol)) = (
        state.settings.lock(),
        state.secrets.lock(),
        state.secret_sources.lock(),
        state.preferences.lock(),
        state.policy.lock(),
    ) {
        apply_effective_to_runtime(
            &active_map,
            &db_rows,
            &[],
            &mut s,
            &mut sec,
            &mut src,
            &mut p,
            &mut pol,
        );
    }
    state.invalidate_es_schema_cache();
    persist_runtime_settings_kv(state).await?;
    if map_db_config_changed(&current_map, &active_map) {
        sync_db_backend_file(&state.workspace_dir, &active_map)?;
    }
    state.clear_pam_secrets();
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

    let current_map = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        store
            .profiles
            .get(&store.active_profile)
            .cloned()
            .unwrap_or_default()
    };

    if map_privileged_differs(&current_map, &active_map) {
        let _ = require_admin(state, "import_settings_from_path").await?;
    }

    let admin_key = state.admin_key_clone();
    let db_rows = load_effective_admin_rows_with_key(
        &state.storage.pool,
        Some(&active_profile),
        admin_key.as_ref(),
    )
    .await
    .unwrap_or_default();
    if !is_admin {
        let locked_map = build_locked_value_map(&db_rows);
        reject_locked_overrides(
            state,
            &actor,
            "import_settings_from_path",
            &active_map,
            &[],
            &locked_map,
        )
        .await?;
    }
    validate_postgres_dsn_in_map(&active_map)?;

    {
        let mut store = state.settings_store.lock().map_err(|e| e.to_string())?;
        *store = imported;
        if persist_settings_file {
            let _ = save_original_settings_store(&store);
        }
    }
    if let Ok(mut es) = state.encryption_summary.lock() {
        *es = summary;
    }
    if let Ok(mut guard) = state.db_admin_rows.lock() {
        *guard = db_rows.clone();
    }
    if let (Ok(mut s), Ok(mut sec), Ok(mut src), Ok(mut p), Ok(mut pol)) = (
        state.settings.lock(),
        state.secrets.lock(),
        state.secret_sources.lock(),
        state.preferences.lock(),
        state.policy.lock(),
    ) {
        apply_effective_to_runtime(
            &active_map,
            &db_rows,
            &[],
            &mut s,
            &mut sec,
            &mut src,
            &mut p,
            &mut pol,
        );
    }
    state.invalidate_es_schema_cache();
    persist_runtime_settings_kv(state).await?;
    if map_db_config_changed(&current_map, &active_map) {
        sync_db_backend_file(&state.workspace_dir, &active_map)?;
    }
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
