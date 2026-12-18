//! Structured profile settings commands with fail-closed RBAC on database/policy keys,
//! administrator-locked setting enforcement (including empty locked values), TLS-validated
//! DSN checks, canonical lowercase key normalization, and redacted forensic audit logging.

pub use crate::commands::ui_prefs::*;

use crate::commands::auth::{ensure_still_unlocked_at_epoch, require_unlocked_epoch};
use crate::commands::fs_guard::validate_settings_import_file;
use crate::commands::get_bootstrap_state_inner;
use crate::commands::rbac::{
    is_caller_admin, is_privileged_setting_key, is_secret_store_key, redacted_audit_log,
    refresh_active_db_admin_rows, require_admin, resolve_caller_rbac_role,
    resolve_verified_identity,
};
pub(crate) use crate::commands::settings_store_guard::{
    apply_admin_db_sync, build_locked_value_map, build_validation_overlay_map,
    canonicalize_clear_keys, canonicalize_incoming_updates, canonicalize_profile_map,
    canonicalize_structured_json_setting, collect_admin_db_deletes, collect_admin_db_updates,
    effective_values_for_diff, ensure_not_system_identity, is_postgres_pool,
    load_profile_pair_db_rows, map_db_config_changed, map_privileged_differs,
    merge_runtime_baseline, reject_locked_overrides, salesforce_has_sensitive_locked_input,
    salesforce_mutates_db_locked_instances, validate_notification_setting_value,
    validate_profile_security_constraints, webhook_mutates_db_locked_targets,
};
use crate::commands::settings_validation::reject_privileged_vault_keys_for_non_admin;
use crate::hydration::build_sanitized_settings;
use crate::hydration_commit::{
    commit_profile_runtime_state, resolve_vault_baseline_async, RuntimeCommitInputs,
};
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use soclens_core::settings_specs::{
    is_allow_insecure_certs_key, is_verify_ssl_setting_key, validate_allow_insecure_certs_value,
    validate_verify_ssl_setting_value, SanitizedSettingItem, SettingCategoryInfo,
    SETTING_CATEGORIES,
};
use soclens_core::{BootstrapState, UserCredentialSummary};
use soclens_secrets::settings_store::{default_local_keyfile_path, load_settings_from_path_async};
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
    pub db_controlled_count: usize,
    pub db_backend: String,
    pub user_credentials: Vec<UserCredentialSummary>,
    #[serde(default)]
    pub enabled_integrations: Vec<String>,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default = "default_caller_role")]
    pub caller_role: String,
}

pub async fn get_structured_settings_inner(
    state: &AppState,
    profile: Option<String>,
) -> Result<StructuredSettingsPayload, String> {
    let auth_epoch = require_unlocked_epoch(state)?;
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
    let prof_map =
        canonicalize_profile_map(&store.profiles.get(&target).cloned().unwrap_or_default());
    let mut profiles: Vec<String> = store.profiles.keys().cloned().collect();
    profiles.sort();

    let prev_db_rows = state.snapshot()?.db_admin_rows.clone();
    let mut active_db_rows = refresh_active_db_admin_rows(state).await?;
    crate::hydration_commit::rehydrate_if_admin_rows_changed(
        state,
        &prev_db_rows,
        &mut active_db_rows,
    )
    .await;
    let db_rows = if target == store.active_profile {
        active_db_rows
    } else {
        let admin_key = state.admin_key_clone();
        load_effective_admin_rows_for_policy(&state.pool(), Some(&target), admin_key.as_ref())
            .await
            .map_err(|e| format!("Failed to load admin policy settings: {e}"))?
    };

    let (is_admin, caller_role) = resolve_caller_rbac_role(state)?;
    let (secrets, secret_sources) = if target == store.active_profile {
        (
            state.effective_secrets_snapshot()?,
            state.effective_secret_sources_snapshot()?,
        )
    } else {
        let vault = resolve_vault_baseline_async(state)
            .await?
            .unwrap_or_default();
        let sources = vault
            .keys()
            .map(|k| (k.clone(), "vault".to_string()))
            .collect();
        (vault, sources)
    };
    let identity = resolve_verified_identity(state)?;
    let user_credentials =
        list_user_credential_summaries(&state.pool(), &identity.analyst_id, Some(&target))
            .await
            .unwrap_or_default();

    let db_backend = match &state.pool() {
        DbPool::Postgres(_) => "postgres".to_string(),
        DbPool::Sqlite(_) => "sqlite".to_string(),
    };
    let effective_settings_for_target = if target == store.active_profile {
        state.snapshot()?.settings.clone()
    } else {
        let mut eff_map = prof_map.clone();
        for row in &db_rows {
            if !row.is_sensitive {
                eff_map.insert(row.key.trim().to_ascii_lowercase(), row.value_text.clone());
            }
        }
        let mut s = soclens_core::ConnectorSettings::default();
        let mut tmp_sec = secrets.clone();
        let mut tmp_prefs = soclens_core::AppPreferences::default();
        crate::state::apply_profile_to_runtime(&eff_map, &[], &mut s, &mut tmp_sec, &mut tmp_prefs);
        s
    };
    let enabled_integrations: Vec<String> =
        soclens_core::integrations::list_enabled_integration_ids(
            &effective_settings_for_target,
            Some(&secrets),
        )
        .into_iter()
        .map(str::to_string)
        .collect();

    ensure_still_unlocked_at_epoch(state, auth_epoch)?;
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
        db_controlled_count: db_rows.len(),
        db_backend,
        user_credentials,
        enabled_integrations,
        is_admin,
        caller_role,
    })
}

#[tauri::command]
pub async fn get_structured_settings(
    state: State<'_, AppState>,
    profile: Option<String>,
) -> Result<StructuredSettingsPayload, crate::ipc_error::IpcError> {
    get_structured_settings_inner(&state, profile)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn save_structured_settings_inner(
    state: &AppState,
    profile: String,
    updates: HashMap<String, String>,
    clear_keys: Vec<String>,
    persist_settings_file: bool,
) -> Result<BootstrapState, String> {
    let auth_epoch = require_unlocked_epoch(state)?;
    let target_profile = if profile.trim().is_empty() {
        "default".to_string()
    } else {
        profile.trim().to_string()
    };

    let actor = resolve_verified_identity(state)?.analyst_id;
    let canon_updates = canonicalize_incoming_updates(&updates)?;
    ensure_not_system_identity(state, &actor, "save_structured_settings", &canon_updates).await?;
    let canon_clear = canonicalize_clear_keys(&clear_keys);
    let (active_profile_name, active_profile_map, existing_profile, mut next_store) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let active_name = if store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            store.active_profile.clone()
        };
        let active_map = canonicalize_profile_map(
            &store
                .profiles
                .get(&active_name)
                .cloned()
                .unwrap_or_default(),
        );
        let existing = canonicalize_profile_map(
            &store
                .profiles
                .get(&target_profile)
                .cloned()
                .unwrap_or_default(),
        );
        (active_name, active_map, existing, store.clone())
    };
    let runtime_settings = state.snapshot()?.settings.clone();
    let (current_db_rows, db_rows) =
        load_profile_pair_db_rows(state, &active_profile_name, &target_profile).await?;
    state.update_snapshot_if_unlocked_at_epoch(Some(auth_epoch), |snap| {
        snap.db_admin_rows = current_db_rows.clone();
    })?;
    let is_admin = is_caller_admin(state)?;
    let locked_policy = build_locked_value_map(&db_rows);
    let locked_db_keys: HashSet<String> = locked_policy.values.keys().cloned().collect();

    ensure_not_system_identity(state, &actor, "save_structured_settings", &existing_profile)
        .await?;

    if !is_admin {
        reject_locked_overrides(
            state,
            &actor,
            "save_structured_settings",
            &canon_updates,
            &canon_clear,
            &locked_policy,
        )
        .await?;
        if target_profile != active_profile_name {
            reject_locked_overrides(
                state,
                &actor,
                "save_structured_settings",
                &existing_profile,
                &[],
                &locked_policy,
            )
            .await?;
            let _ = require_admin(state, "save_structured_settings").await?;
        }
    }

    let mut canonical_webhook_targets: Option<String> = None;
    let mut canonical_webhook_rules: Option<String> = None;
    let mut direct_priv_mutation = false;
    let mut db_keys_changed = false;
    let runtime_baseline = merge_runtime_baseline(&existing_profile, &runtime_settings);

    for k in &canon_clear {
        if is_privileged_setting_key(k)
            && (existing_profile
                .get(k)
                .is_some_and(|v| !v.trim().is_empty())
                || runtime_baseline
                    .get(k)
                    .is_some_and(|v| !v.trim().is_empty()))
        {
            direct_priv_mutation = true;
            if matches!(k.as_str(), "db_backend" | "db_dsn" | "postgres_url") {
                db_keys_changed = true;
            }
        }
    }
    let sensitive_keys = crate::hydration::sensitive_keys_from_db_rows(&db_rows);
    let mut canonical_json_updates: HashMap<String, String> = HashMap::new();
    for (key, trimmed) in &canon_updates {
        if trimmed == "********" {
            if is_secret_store_key(key)
                || sensitive_keys.contains(key)
                || locked_policy.sensitive_keys.contains(key)
            {
                continue;
            }
            if !is_admin && is_privileged_setting_key(key) {
                let _ = require_admin(state, "save_structured_settings").await?;
            }
            return Err(format!(
                "Validation error: masked placeholder '********' cannot overwrite non-sensitive setting `{key}`."
            ));
        }
        if !is_admin && (is_allow_insecure_certs_key(key) || is_verify_ssl_setting_key(key)) {
            let _ = require_admin(state, "save_structured_settings").await?;
        }
        validate_allow_insecure_certs_value(key, trimmed)?;
        validate_verify_ssl_setting_value(key, trimmed)?;
        validate_notification_setting_value(key, trimmed)?;
        if soclens_core::integrations::is_integration_enabled_key(key)
            && !trimmed.is_empty()
            && soclens_core::integrations::parse_bool_flag(trimmed).is_none()
        {
            return Err(format!(
                "Validation error: invalid boolean value for integration toggle `{key}`."
            ));
        }
        if let Some(canonical) = canonicalize_structured_json_setting(key, trimmed)? {
            canonical_json_updates.insert(key.clone(), canonical);
        }
        if key == "webhook_targets_json" && !trimmed.is_empty() {
            let canonical =
                soclens_connectors::webhooks::canonicalize_webhook_targets_json(trimmed)
                    .map_err(|e| format!("Validation error: {e}"))?;
            canonical_webhook_targets = Some(canonical);
        }
        if key == "webhook_rules_json" && !trimmed.is_empty() {
            let validated = soclens_connectors::webhooks::validate_notification_rules_json(trimmed)
                .map_err(|e| format!("Validation error: {e}"))?;
            let canonical = if validated.is_empty() {
                String::new()
            } else {
                serde_json::to_string(&validated).map_err(|e| e.to_string())?
            };
            canonical_webhook_rules = Some(canonical);
        }
        if is_privileged_setting_key(key) {
            let cur_prof = existing_profile.get(key).map(|s| s.trim()).unwrap_or("");
            let cur_rt = runtime_baseline.get(key).map(|s| s.trim()).unwrap_or("");
            let priv_secret_probe = is_secret_store_key(key)
                && (!trimmed.is_empty() || !cur_prof.is_empty() || !cur_rt.is_empty());
            if priv_secret_probe || cur_prof != trimmed || cur_rt != trimmed {
                direct_priv_mutation = true;
                if matches!(key.as_str(), "db_backend" | "db_dsn" | "postgres_url") {
                    db_keys_changed = true;
                }
            }
        }
    }

    let baseline_wt = runtime_baseline
        .get("webhook_targets_json")
        .map(String::as_str)
        .unwrap_or("");
    let incoming_wt = if canon_clear.iter().any(|ck| ck == "webhook_targets_json") {
        ""
    } else {
        canonical_webhook_targets.as_deref().unwrap_or(baseline_wt)
    };
    let mut protected_target_ids =
        crate::commands::rbac::locked_webhook_target_ids(&current_db_rows);
    protected_target_ids.extend(crate::commands::rbac::locked_webhook_target_ids(&db_rows));
    for rules_raw in [
        runtime_baseline
            .get("webhook_rules_json")
            .map(String::as_str),
        canonical_webhook_rules.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        protected_target_ids.extend(crate::commands::rbac::rule_referenced_webhook_target_ids(
            rules_raw,
        ));
    }
    for row in current_db_rows.iter().chain(db_rows.iter()) {
        if row.key.trim().eq_ignore_ascii_case("webhook_rules_json") {
            protected_target_ids.extend(crate::commands::rbac::rule_referenced_webhook_target_ids(
                &row.value_text,
            ));
        }
    }
    for k in &canon_clear {
        if crate::commands::rbac::webhook_target_secret_requires_admin(
            baseline_wt,
            incoming_wt,
            &protected_target_ids,
            k,
        ) {
            direct_priv_mutation = true;
        }
    }

    let mut effective_cleared: Vec<String> = canon_clear
        .iter()
        .filter(|k| !locked_db_keys.contains(*k))
        .cloned()
        .collect();
    let mut candidate = existing_profile.clone();
    for clean in &canon_clear {
        if !locked_db_keys.contains(clean) {
            candidate.remove(clean);
        }
    }
    for (key, trimmed) in &canon_updates {
        if locked_db_keys.contains(key)
            || (trimmed == "********" && (is_secret_store_key(key) || sensitive_keys.contains(key)))
        {
            continue;
        }
        if trimmed.is_empty() {
            if candidate.remove(key).is_some() {
                effective_cleared.push(key.clone());
            }
        } else if let Some(canonical) = canonical_json_updates.get(key) {
            let canonical = canonical.trim();
            if canonical.is_empty() {
                if candidate.remove(key).is_some() {
                    effective_cleared.push(key.clone());
                }
            } else {
                candidate.insert(key.clone(), canonical.to_string());
            }
        } else if key == "webhook_targets_json" {
            let canonical = canonical_webhook_targets.as_deref().unwrap_or("").trim();
            if canonical.is_empty() {
                if candidate.remove(key).is_some() {
                    effective_cleared.push(key.clone());
                }
            } else {
                candidate.insert(key.clone(), canonical.to_string());
            }
        } else if key == "webhook_rules_json" {
            let canonical = canonical_webhook_rules.as_deref().unwrap_or("").trim();
            if canonical.is_empty() {
                if candidate.remove(key).is_some() {
                    effective_cleared.push(key.clone());
                }
            } else {
                candidate.insert(key.clone(), canonical.to_string());
            }
        } else {
            candidate.insert(key.clone(), trimmed.clone());
        }
    }

    ensure_not_system_identity(state, &actor, "save_structured_settings", &candidate).await?;
    if !is_admin && target_profile != active_profile_name {
        reject_locked_overrides(
            state,
            &actor,
            "save_structured_settings",
            &candidate,
            &[],
            &locked_policy,
        )
        .await?;
    }

    let before_baseline = merge_runtime_baseline(&active_profile_map, &runtime_settings);
    let before_effective = effective_values_for_diff(&before_baseline, &current_db_rows);
    let after_effective = effective_values_for_diff(&candidate, &db_rows);

    let mutates_privileged = direct_priv_mutation
        || salesforce_has_sensitive_locked_input(
            &canon_updates,
            &canon_clear,
            &current_db_rows,
            &db_rows,
        )
        || webhook_mutates_db_locked_targets(
            &existing_profile,
            &candidate,
            &current_db_rows,
            &db_rows,
        )
        || webhook_mutates_db_locked_targets(
            &active_profile_map,
            &candidate,
            &current_db_rows,
            &db_rows,
        )
        || salesforce_mutates_db_locked_instances(
            &existing_profile,
            &candidate,
            &current_db_rows,
            &db_rows,
            false,
        )
        || salesforce_mutates_db_locked_instances(
            &active_profile_map,
            &candidate,
            &current_db_rows,
            &db_rows,
            false,
        )
        || salesforce_mutates_db_locked_instances(
            &before_effective,
            &after_effective,
            &current_db_rows,
            &db_rows,
            false,
        )
        || map_privileged_differs(&existing_profile, &candidate)
        || map_privileged_differs(&active_profile_map, &candidate)
        || map_privileged_differs(&before_effective, &after_effective);
    db_keys_changed = db_keys_changed
        || map_db_config_changed(&existing_profile, &candidate)
        || map_db_config_changed(&active_profile_map, &candidate);

    let is_pg = is_postgres_pool(&state.pool());
    let pending_db_updates = collect_admin_db_updates(
        is_admin,
        is_pg,
        &canon_updates,
        &canonical_json_updates,
        canonical_webhook_targets.as_deref(),
        canonical_webhook_rules.as_deref(),
        &db_rows,
        &locked_db_keys,
    )?;
    let pending_db_deletes =
        collect_admin_db_deletes(is_admin, is_pg, &canon_updates, &canon_clear, &db_rows);

    if mutates_privileged || !pending_db_updates.is_empty() || !pending_db_deletes.is_empty() {
        let _ = require_admin(state, "save_structured_settings").await?;
    }
    let validation_overlay = build_validation_overlay_map(&candidate, &pending_db_updates);
    ensure_not_system_identity(
        state,
        &actor,
        "save_structured_settings",
        &validation_overlay,
    )
    .await?;
    validate_profile_security_constraints(&validation_overlay)?;
    crate::commands::settings_validation::validate_ai_task_routing_in_map(&validation_overlay)?;

    let vault_baseline = resolve_vault_baseline_async(state).await?;
    ensure_still_unlocked_at_epoch(state, auth_epoch)?;
    reject_privileged_vault_keys_for_non_admin(
        state,
        "save_structured_settings",
        is_admin,
        vault_baseline.as_ref(),
    )
    .await?;
    let prev_allow_insecure = runtime_settings.allow_insecure_certs_enabled();
    let db_rows = if pending_db_updates.is_empty() && pending_db_deletes.is_empty() {
        db_rows
    } else {
        ensure_still_unlocked_at_epoch(state, auth_epoch)?;
        apply_admin_db_sync(
            state,
            &target_profile,
            &actor,
            &pending_db_updates,
            &pending_db_deletes,
        )
        .await?
    };
    if is_pg {
        for upd in &pending_db_updates {
            if upd.locked_for_analysts != Some(false) {
                candidate.remove(&upd.db_key);
                for alias in crate::commands::rbac::policy_key_aliases(&upd.db_key) {
                    candidate.remove(&alias.to_ascii_lowercase());
                }
            }
        }
        for del_key in &pending_db_deletes {
            candidate.remove(del_key);
            effective_cleared.push(del_key.clone());
            for alias in crate::commands::rbac::policy_key_aliases(del_key) {
                let alias_lc = alias.to_ascii_lowercase();
                candidate.remove(&alias_lc);
                effective_cleared.push(alias_lc);
            }
        }
    }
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
            clear_all_pam: target_profile != active_profile_name,
            new_store: Some(next_store),
            new_encryption_summary: None,
            kv_branding: None,
            kv_policy: None,
            kv_prefs: None,
            persist_kv: true,
            persist_settings_file,
            sync_db_backend: db_keys_changed.then_some((&state.workspace_dir, &candidate)),
            expected_auth_epoch: Some(auth_epoch),
        },
    )
    .await?;
    if !pending_db_updates.is_empty() || !pending_db_deletes.is_empty() {
        state
            .storage()
            .emit_sync("settings_updated", "settings", &target_profile, "default");
    }
    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;

    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "structured_settings_saved",
            &target_profile,
            "ok",
            &format!(
                "Saved {} setting update(s) and {} cleared key(s) (privileged={mutates_privileged})",
                canon_updates.len(),
                effective_cleared.len()
            ),
        ),
    ).await {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }

    let new_allow_insecure = state
        .snapshot()
        .map(|s| s.settings.allow_insecure_certs_enabled())
        .unwrap_or(false);
    if new_allow_insecure != prev_allow_insecure {
        crate::commands::onboarding::upgrade_postgres_tls_if_secured(
            state,
            prev_allow_insecure,
            new_allow_insecure,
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
                    prev_allow_insecure, new_allow_insecure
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
pub async fn save_structured_settings(
    state: State<'_, AppState>,
    profile: String,
    updates: HashMap<String, String>,
    clear_keys: Vec<String>,
) -> Result<BootstrapState, crate::ipc_error::IpcError> {
    save_structured_settings_inner(&state, profile, updates, clear_keys, true)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn switch_or_create_profile_inner(
    state: &AppState,
    profile: String,
    persist_settings_file: bool,
) -> Result<BootstrapState, String> {
    let auth_epoch = require_unlocked_epoch(state)?;
    let clean = profile.trim();
    if clean.is_empty() {
        return Err("Profile name cannot be empty.".into());
    }
    let actor = resolve_verified_identity(state)?.analyst_id;
    let (active_profile_name, current_map, target_map, mut next_store) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let active_name = if store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            store.active_profile.clone()
        };
        let cur = canonicalize_profile_map(
            &store
                .profiles
                .get(&active_name)
                .cloned()
                .unwrap_or_default(),
        );
        let tgt = canonicalize_profile_map(&store.profiles.get(clean).cloned().unwrap_or_default());
        (active_name, cur, tgt, store.clone())
    };
    ensure_not_system_identity(state, &actor, "switch_or_create_profile", &target_map).await?;
    let runtime_settings = state.snapshot()?.settings.clone();
    let (current_db_rows, db_rows) =
        load_profile_pair_db_rows(state, &active_profile_name, clean).await?;
    state.update_snapshot_if_unlocked_at_epoch(Some(auth_epoch), |snap| {
        snap.db_admin_rows = current_db_rows.clone();
    })?;
    let is_admin = is_caller_admin(state)?;

    let before_baseline = merge_runtime_baseline(&current_map, &runtime_settings);
    let before_effective = effective_values_for_diff(&before_baseline, &current_db_rows);
    let after_effective = effective_values_for_diff(&target_map, &db_rows);

    if (!is_admin && clean != active_profile_name)
        || webhook_mutates_db_locked_targets(&current_map, &target_map, &current_db_rows, &db_rows)
        || salesforce_mutates_db_locked_instances(
            &current_map,
            &target_map,
            &current_db_rows,
            &db_rows,
            true,
        )
        || salesforce_mutates_db_locked_instances(
            &before_effective,
            &after_effective,
            &current_db_rows,
            &db_rows,
            false,
        )
        || map_privileged_differs(&current_map, &target_map)
        || map_privileged_differs(&before_effective, &after_effective)
    {
        let _ = require_admin(state, "switch_or_create_profile").await?;
    }
    if !is_admin {
        let locked_policy = build_locked_value_map(&db_rows);
        reject_locked_overrides(
            state,
            &actor,
            "switch_or_create_profile",
            &target_map,
            &[],
            &locked_policy,
        )
        .await?;
    }
    validate_profile_security_constraints(&target_map)?;

    let vault_baseline = resolve_vault_baseline_async(state).await?;
    ensure_still_unlocked_at_epoch(state, auth_epoch)?;
    reject_privileged_vault_keys_for_non_admin(
        state,
        "switch_or_create_profile",
        is_admin,
        vault_baseline.as_ref(),
    )
    .await?;
    let active_map =
        canonicalize_profile_map(next_store.profiles.entry(clean.to_string()).or_default());
    next_store
        .profiles
        .insert(clean.to_string(), active_map.clone());
    next_store.active_profile = clean.to_string();
    let prev_allow_insecure = state
        .snapshot()
        .map(|s| s.settings.allow_insecure_certs_enabled())
        .unwrap_or(false);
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
            expected_auth_epoch: Some(auth_epoch),
        },
    )
    .await?;
    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "profile_switched",
            clean,
            "ok",
            &format!("Switched active settings profile to `{clean}`"),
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
                clean,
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
pub async fn switch_or_create_profile(
    state: State<'_, AppState>,
    profile: String,
) -> Result<BootstrapState, crate::ipc_error::IpcError> {
    switch_or_create_profile_inner(&state, profile, true)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn import_settings_from_path_inner(
    state: &AppState,
    path: String,
    persist_settings_file: bool,
) -> Result<BootstrapState, String> {
    let auth_epoch = require_unlocked_epoch(state)?;
    let actor = resolve_verified_identity(state)?.analyst_id;
    let canonical_path = validate_settings_import_file(state, &path)?;
    let keyfile = default_local_keyfile_path();
    let (mut imported, summary) = load_settings_from_path_async(canonical_path, keyfile, None)
        .await
        .map_err(|e| e.to_string())?;
    for prof_map in imported.profiles.values_mut() {
        *prof_map = canonicalize_incoming_updates(prof_map)?;
        prof_map.retain(|k, v| {
            let trimmed = v.trim();
            let keep_masked_priv = is_privileged_setting_key(k) && !is_secret_store_key(k);
            (keep_masked_priv || trimmed != "********")
                && !(trimmed.is_empty() && is_secret_store_key(k))
        });
        ensure_not_system_identity(state, &actor, "import_settings_from_path", prof_map).await?;
        validate_profile_security_constraints(prof_map)?;
    }
    let active_profile = imported.active_profile.clone();
    let active_map = imported
        .profiles
        .get(&active_profile)
        .cloned()
        .unwrap_or_default();

    let (current_profile_name, current_map, existing_profiles) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let active = if store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            store.active_profile.clone()
        };
        let map =
            canonicalize_profile_map(&store.profiles.get(&active).cloned().unwrap_or_default());
        (active, map, store.profiles.clone())
    };
    let runtime_settings = state.snapshot()?.settings.clone();
    let (current_db_rows, db_rows) =
        load_profile_pair_db_rows(state, &current_profile_name, &active_profile).await?;
    state.update_snapshot_if_unlocked_at_epoch(Some(auth_epoch), |snap| {
        snap.db_admin_rows = current_db_rows.clone();
    })?;
    let is_admin = is_caller_admin(state)?;

    let _ = crate::commands::settings_validation::validate_settings_store_update(
        state,
        &actor,
        "import_settings_from_path",
        is_admin,
        &current_profile_name,
        &existing_profiles,
        &imported,
        &active_profile,
        true,
    )
    .await?;

    let before_baseline = merge_runtime_baseline(&current_map, &runtime_settings);
    let before_effective = effective_values_for_diff(&before_baseline, &current_db_rows);
    let after_effective = effective_values_for_diff(&active_map, &db_rows);

    let mut import_mutates_privileged = map_privileged_differs(&current_map, &active_map)
        || map_privileged_differs(&before_effective, &after_effective)
        || salesforce_mutates_db_locked_instances(
            &current_map,
            &active_map,
            &current_db_rows,
            &db_rows,
            true,
        )
        || salesforce_mutates_db_locked_instances(
            &before_effective,
            &after_effective,
            &current_db_rows,
            &db_rows,
            false,
        );
    let admin_key = state.admin_key_clone();
    for (prof_name, prof_map) in &imported.profiles {
        let prof_rows = load_effective_admin_rows_for_policy(
            &state.pool(),
            Some(prof_name),
            admin_key.as_ref(),
        )
        .await
        .map_err(|e| format!("Permission denied: administrator policy state unavailable ({e})."))?;
        let prof_effective = effective_values_for_diff(prof_map, &prof_rows);
        if webhook_mutates_db_locked_targets(&current_map, prof_map, &current_db_rows, &prof_rows)
            || salesforce_mutates_db_locked_instances(
                &current_map,
                prof_map,
                &current_db_rows,
                &prof_rows,
                true,
            )
            || salesforce_mutates_db_locked_instances(
                &before_effective,
                &prof_effective,
                &current_db_rows,
                &prof_rows,
                false,
            )
            || map_privileged_differs(&current_map, prof_map)
            || map_privileged_differs(&before_effective, &prof_effective)
        {
            import_mutates_privileged = true;
        }
        if !is_admin {
            let prof_locked = build_locked_value_map(&prof_rows);
            reject_locked_overrides(
                state,
                &actor,
                "import_settings_from_path",
                prof_map,
                &[],
                &prof_locked,
            )
            .await?;
        }
    }
    if import_mutates_privileged {
        let _ = require_admin(state, "import_settings_from_path").await?;
    }
    if !is_admin {
        let locked_policy = build_locked_value_map(&db_rows);
        reject_locked_overrides(
            state,
            &actor,
            "import_settings_from_path",
            &active_map,
            &[],
            &locked_policy,
        )
        .await?;
    }

    let vault_baseline = resolve_vault_baseline_async(state).await?;
    ensure_still_unlocked_at_epoch(state, auth_epoch)?;
    reject_privileged_vault_keys_for_non_admin(
        state,
        "import_settings_from_path",
        is_admin,
        vault_baseline.as_ref(),
    )
    .await?;
    let prev_allow_insecure = state
        .snapshot()
        .map(|s| s.settings.allow_insecure_certs_enabled())
        .unwrap_or(false);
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
            expected_auth_epoch: Some(auth_epoch),
        },
    )
    .await?;
    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "settings_imported",
            &active_profile,
            "ok",
            "Imported settings profile from validated local path",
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
                &active_profile,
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
pub async fn import_settings_from_path(
    state: State<'_, AppState>,
    path: String,
) -> Result<BootstrapState, crate::ipc_error::IpcError> {
    import_settings_from_path_inner(&state, path, true)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
