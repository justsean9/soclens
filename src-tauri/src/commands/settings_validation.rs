//! Shared settings-store validation helpers enforcing fail-closed RBAC on privileged
//! settings, locked administrator overrides, TLS `verify_ssl`, and PostgreSQL DSNs.

use crate::commands::rbac::{is_privileged_setting_key, redacted_audit_log, require_admin};
use crate::state::{validate_postgres_dsn, AppState};
use soclens_core::settings_specs::{is_secret_setting_key, validate_verify_ssl_setting_value};
use soclens_secrets::legacy_settings::OriginalSettingsStore;
use soclens_storage::admin_settings_repo::{
    load_effective_admin_rows_for_policy, AdminControlledSettingRow,
};
use soclens_storage::audit_repo;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub(crate) struct LockedPolicyValue {
    pub(crate) value: String,
    pub(crate) is_sensitive: bool,
}

pub(crate) fn build_locked_value_map(
    db_rows: &[AdminControlledSettingRow],
) -> HashMap<String, LockedPolicyValue> {
    let mut locked = HashMap::new();
    for row in db_rows.iter().filter(|r| r.locked_for_analysts) {
        let key_trim = row.key.trim();
        let key_lc = key_trim.to_ascii_lowercase();
        if !key_lc.is_empty() {
            let entry = LockedPolicyValue {
                value: row.value_text.trim().to_string(),
                is_sensitive: row.is_sensitive || is_secret_setting_key(key_trim),
            };
            locked.insert(key_lc, entry.clone());
            for alias in crate::commands::rbac::secret_key_aliases(key_trim) {
                locked
                    .entry(alias.to_ascii_lowercase())
                    .or_insert_with(|| entry.clone());
            }
        }
    }
    locked
}

pub(crate) fn map_privileged_differs(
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
        let cur_matches: Vec<(&str, &str)> = current
            .iter()
            .filter(|(ck, _)| ck.trim().eq_ignore_ascii_case(&k))
            .map(|(ck, v)| (ck.as_str(), v.trim()))
            .collect();
        let inc_matches: Vec<(&str, &str)> = incoming
            .iter()
            .filter(|(ik, _)| ik.trim().eq_ignore_ascii_case(&k))
            .map(|(ik, v)| (ik.as_str(), v.trim()))
            .collect();
        if inc_matches.len() > 1 || cur_matches.len() > 1 {
            return true;
        }
        if inc_matches.iter().any(|(ik, _)| *ik != k.as_str()) {
            return true;
        }
        let cur = cur_matches.first().map(|(_, v)| *v).unwrap_or("");
        let inc = inc_matches.first().map(|(_, v)| *v).unwrap_or("");
        if cur != inc {
            return true;
        }
    }
    false
}

pub(crate) fn map_db_config_changed(
    current: &HashMap<String, String>,
    incoming: &HashMap<String, String>,
) -> bool {
    for key in ["db_backend", "db_dsn"] {
        let cur = current
            .iter()
            .find(|(ck, _)| ck.trim().eq_ignore_ascii_case(key))
            .map(|(_, s)| s.trim())
            .unwrap_or("");
        let inc = incoming
            .iter()
            .find(|(ik, _)| ik.trim().eq_ignore_ascii_case(key))
            .map(|(_, s)| s.trim())
            .unwrap_or("");
        let allow_mask = is_secret_setting_key(key) && inc == "********";
        if !allow_mask && cur != inc {
            return true;
        }
    }
    false
}

pub(crate) fn validate_postgres_dsn_in_map(map: &HashMap<String, String>) -> Result<(), String> {
    let is_pg = map.iter().any(|(k, v)| {
        k.trim().eq_ignore_ascii_case("db_backend") && v.trim().eq_ignore_ascii_case("postgres")
    });
    if is_pg {
        for (k, v) in map {
            if k.trim().eq_ignore_ascii_case("db_dsn") {
                let raw_dsn = v.trim();
                if !raw_dsn.is_empty() && raw_dsn != "********" {
                    validate_postgres_dsn(raw_dsn)?;
                }
            }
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
    locked_map: &HashMap<String, LockedPolicyValue>,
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
        if key.is_empty() {
            continue;
        }
        if let Some(locked) = locked_map.get(&key.to_ascii_lowercase()) {
            let violates = if locked.is_sensitive {
                // Reject any non-empty, non-masked value unconditionally (no secret verification oracle).
                !trimmed.is_empty() && trimmed != "********"
            } else {
                trimmed != locked.value.as_str()
            };
            if violates {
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

#[allow(clippy::too_many_arguments)]
pub(crate) async fn validate_settings_store_update(
    state: &AppState,
    actor: &str,
    action: &str,
    is_admin: bool,
    prev_active_profile: &str,
    existing_profiles: &HashMap<String, HashMap<String, String>>,
    incoming: &OriginalSettingsStore,
    target_profile: &str,
    deny_active_profile_change_for_non_admin: bool,
) -> Result<Vec<AdminControlledSettingRow>, String> {
    for prof_map in incoming.profiles.values() {
        for (k, v) in prof_map {
            validate_verify_ssl_setting_value(k, v)?;
        }
        validate_postgres_dsn_in_map(prof_map)?;
    }

    if !is_admin {
        if deny_active_profile_change_for_non_admin
            && incoming.active_profile != prev_active_profile
        {
            let _ = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    actor,
                    action,
                    &incoming.active_profile,
                    "denied",
                    &format!(
                        "Non-admin attempted to switch active profile to `{}`",
                        incoming.active_profile
                    ),
                ),
            )
            .await;
            return Err(
                "Permission denied: administrator role is required to switch active profile."
                    .into(),
            );
        }
        let has_priv_secret = incoming.profiles.values().any(|pm| {
            pm.iter().any(|(k, v)| {
                is_privileged_setting_key(k)
                    && is_secret_setting_key(k)
                    && !v.trim().is_empty()
                    && v.trim() != "********"
            })
        });
        if has_priv_secret {
            let _ = require_admin(state, action).await?;
        }
    }

    let empty_map = HashMap::new();
    let prev_active_map = existing_profiles
        .get(prev_active_profile)
        .unwrap_or(&empty_map);
    let target_map = incoming.profiles.get(target_profile).unwrap_or(&empty_map);
    if map_privileged_differs(prev_active_map, target_map) {
        let _ = require_admin(state, action).await?;
    }

    let admin_key = state.admin_key_clone();
    let db_rows = load_effective_admin_rows_for_policy(
        &state.storage.pool,
        Some(target_profile),
        admin_key.as_ref(),
    )
    .await
    .map_err(|e| format!("Permission denied: unable to verify admin policy settings ({e})."))?;

    if !is_admin {
        let locked_keys = build_locked_value_map(&db_rows);
        reject_locked_overrides(state, actor, action, target_map, &[], &locked_keys).await?;
    }

    let all_profile_names: HashSet<&str> = existing_profiles
        .keys()
        .chain(incoming.profiles.keys())
        .map(String::as_str)
        .collect();
    for prof_name in all_profile_names {
        let existing = existing_profiles.get(prof_name).unwrap_or(&empty_map);
        let inc_prof = incoming.profiles.get(prof_name).unwrap_or(&empty_map);
        if map_privileged_differs(existing, inc_prof) {
            let _ = require_admin(state, action).await?;
            break;
        }
    }

    if !is_admin {
        for (prof_name, prof_map) in &incoming.profiles {
            if prof_name == target_profile {
                continue;
            }
            let prof_rows = load_effective_admin_rows_for_policy(
                &state.storage.pool,
                Some(prof_name),
                admin_key.as_ref(),
            )
            .await
            .map_err(|e| {
                format!("Permission denied: unable to verify admin policy settings ({e}).")
            })?;
            let prof_locked = build_locked_value_map(&prof_rows);
            reject_locked_overrides(state, actor, action, prof_map, &[], &prof_locked).await?;
        }
    }

    Ok(db_rows)
}

pub(crate) async fn reject_privileged_vault_keys_for_non_admin(
    state: &AppState,
    action: &str,
    is_admin: bool,
    vault_baseline: Option<&HashMap<String, String>>,
) -> Result<(), String> {
    if !is_admin {
        if let Some(vault_map) = vault_baseline {
            if vault_map
                .iter()
                .any(|(k, v)| !v.trim().is_empty() && is_privileged_setting_key(k))
            {
                let _ = require_admin(state, action).await?;
            }
        }
    }
    Ok(())
}

pub(crate) fn detect_structured_save_privileged_mutation(
    existing_profile: &HashMap<String, String>,
    updates: &HashMap<String, String>,
    clear_keys: &[String],
) -> Result<(bool, bool), String> {
    let mut mutates_privileged = false;
    let mut db_keys_changed = false;
    for k in clear_keys {
        let clean = k.trim();
        if is_privileged_setting_key(clean)
            && existing_profile
                .iter()
                .any(|(ek, ev)| ek.trim().eq_ignore_ascii_case(clean) && !ev.trim().is_empty())
        {
            mutates_privileged = true;
            if clean.eq_ignore_ascii_case("db_backend") || clean.eq_ignore_ascii_case("db_dsn") {
                db_keys_changed = true;
            }
        }
    }
    let mut seen_priv_updates: HashSet<String> = HashSet::new();
    for (k, v) in updates {
        let key = k.trim();
        let trimmed = v.trim();
        if trimmed == "********" && is_secret_setting_key(key) {
            continue;
        }
        validate_verify_ssl_setting_value(key, trimmed)?;
        if is_privileged_setting_key(key) {
            let key_lc = key.to_ascii_lowercase();
            let cur_matches: Vec<&str> = existing_profile
                .iter()
                .filter(|(ek, _)| ek.trim().eq_ignore_ascii_case(key))
                .map(|(_, ev)| ev.trim())
                .collect();
            let cur = cur_matches.first().copied().unwrap_or("");
            let is_priv_secret_probe =
                is_secret_setting_key(key) && (!trimmed.is_empty() || !cur.is_empty());
            let non_canonical_key = k.as_str() != key_lc.as_str();
            if !seen_priv_updates.insert(key_lc)
                || cur_matches.len() > 1
                || non_canonical_key
                || is_priv_secret_probe
                || cur != trimmed
            {
                mutates_privileged = true;
                if key.eq_ignore_ascii_case("db_backend") || key.eq_ignore_ascii_case("db_dsn") {
                    db_keys_changed = true;
                }
            }
        }
    }
    Ok((mutates_privileged, db_keys_changed))
}

pub(crate) fn build_structured_save_candidate(
    existing_profile: &HashMap<String, String>,
    updates: &HashMap<String, String>,
    clear_keys: &[String],
    locked_db_keys: &HashSet<String>,
) -> Result<(HashMap<String, String>, Vec<String>), String> {
    let mut effective_cleared: Vec<String> = clear_keys
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty() && !locked_db_keys.contains(k.as_str()))
        .collect();
    let mut candidate = existing_profile.clone();
    for k in clear_keys {
        let clean = k.trim();
        if !locked_db_keys.contains(&clean.to_ascii_lowercase()) {
            candidate.retain(|ck, _| !ck.trim().eq_ignore_ascii_case(clean));
        }
    }
    for (k, v) in updates {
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
    Ok((candidate, effective_cleared))
}
