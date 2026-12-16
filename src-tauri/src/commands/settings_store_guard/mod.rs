//! Canonical key normalization, locked-setting enforcement, and privileged-diff
//! guards shared by `settings_store` and `settings_db`.

mod db_admin_sync;
mod runtime_sync;
mod validation;

#[cfg(test)]
pub(crate) use db_admin_sync::PendingDbAdminUpdate;
pub(crate) use db_admin_sync::{
    apply_admin_db_sync, build_validation_overlay_map, collect_admin_db_deletes,
    collect_admin_db_updates, is_postgres_pool,
};
pub(crate) use runtime_sync::{
    apply_profile_runtime_and_sync, commit_profile_candidate, load_profile_pair_db_rows,
    sync_runtime_settings_into_profile_map,
};
pub(crate) use validation::{
    canonicalize_structured_json_setting, ensure_not_system_identity, map_db_config_changed,
    reject_locked_overrides, validate_notification_setting_value,
    validate_profile_security_constraints,
};

use crate::commands::rbac::{is_privileged_setting_key, is_secret_store_key, policy_key_aliases};
use crate::hydration::build_effective_profile;
use soclens_core::ConnectorSettings;
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use std::collections::{HashMap, HashSet};

pub(crate) const DEDICATED_RUNTIME_KEYS: &[&str] = &[
    "allow_insecure_certs",
    "verify_ssl",
    "splunk_host",
    "splunk_verify_ssl",
    "ca_bundle",
    "splunk_ca_bundle",
    "s1_console_url",
    "s1_verify_ssl",
    "rf_base_url",
    "rf_llm_provider",
    "rf_llm_model",
    "rf_llm_base_url",
    "llm_bypass_proxy",
    "ms_copilot_auth_mode",
    "ms_copilot_tenant_id",
    "ms_copilot_client_id",
    "secret_provider",
    "vault_url",
    "onepassword_url",
    "bitwarden_url",
    "tss_url",
    "akeyless_url",
    "soclens_timezone",
    "soclens_analyst_id",
    "db_backend",
    "db_dsn",
    "postgres_url",
];

pub(crate) const EXTRA_RUNTIME_KEYS: &[&str] = &[
    "display_name",
    "rf_user_account",
    "token_expiry_warning_days",
    "rf_portal_url",
    "checkpoint_email_portal_url",
    "knowbe4_phisher_portal_url",
    "wazuh_allowed_active_response_commands",
    "loki_allow_loopback_http",
];

/// Canonicalize all keys of a stored profile map to trimmed ASCII lowercase.
pub(crate) fn canonicalize_profile_map(raw: &HashMap<String, String>) -> HashMap<String, String> {
    let mut entries: Vec<(&String, &String)> = raw.iter().collect();
    entries.sort_by_key(|(a, _)| *a);
    let mut out = HashMap::with_capacity(entries.len());
    for (k, v) in entries {
        let key = k.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        let val = v.trim().to_string();
        if !val.is_empty() || !out.contains_key(&key) {
            out.insert(key, val);
        }
    }
    out
}

/// Canonicalize incoming setting updates to trimmed ASCII lowercase and fail closed on
/// conflicting duplicate case-variant keys (e.g. `foo` and `FOO` with differing values).
pub(crate) fn canonicalize_incoming_updates(
    raw: &HashMap<String, String>,
) -> Result<HashMap<String, String>, String> {
    let mut entries: Vec<(&String, &String)> = raw.iter().collect();
    entries.sort_by_key(|(a, _)| *a);
    let mut out: HashMap<String, String> = HashMap::with_capacity(entries.len());
    for (k, v) in entries {
        let key = k.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        let val = v.trim().to_string();
        if let Some(prev) = out.get(&key) {
            if prev != &val {
                if is_privileged_setting_key(&key) {
                    return Err(format!(
                        "Permission denied: conflicting duplicate privileged setting key `{key}` requires administrator role."
                    ));
                }
                return Err(format!(
                    "Validation error: conflicting duplicate setting key `{key}`."
                ));
            }
        } else {
            out.insert(key, val);
        }
    }
    Ok(out)
}

/// Canonicalize `clear_keys` to deduplicated trimmed ASCII lowercase keys.
pub(crate) fn canonicalize_clear_keys(keys: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(keys.len());
    for k in keys {
        let key = k.trim().to_ascii_lowercase();
        if !key.is_empty() && seen.insert(key.clone()) {
            out.push(key);
        }
    }
    out
}

pub(crate) struct LockedPolicyMap {
    pub(crate) values: HashMap<String, String>,
    pub(crate) sensitive_keys: HashSet<String>,
}

pub(crate) fn build_locked_value_map(db_rows: &[AdminControlledSettingRow]) -> LockedPolicyMap {
    let mut values = HashMap::new();
    let mut sensitive_keys = HashSet::new();
    for row in db_rows.iter().filter(|r| r.locked_for_analysts) {
        let key_lc = row.key.trim().to_ascii_lowercase();
        if !key_lc.is_empty() {
            let val = row.value_text.trim().to_string();
            let is_sensitive = row.is_sensitive || is_secret_store_key(&key_lc);
            for alias in policy_key_aliases(&key_lc) {
                let alias_lc = alias.to_ascii_lowercase();
                values
                    .entry(alias_lc.clone())
                    .or_insert_with(|| val.clone());
                if is_sensitive {
                    sensitive_keys.insert(alias_lc);
                }
            }
            values.insert(key_lc.clone(), val.clone());
            if key_lc == "allow_insecure_certs" && !val.is_empty() {
                values.entry("verify_ssl".to_string()).or_insert_with(|| {
                    crate::commands::rbac::negate_tls_bool_str(&val).to_string()
                });
            } else if key_lc == "verify_ssl" && !val.is_empty() {
                values
                    .entry("allow_insecure_certs".to_string())
                    .or_insert_with(|| {
                        crate::commands::rbac::negate_tls_bool_str(&val).to_string()
                    });
            }
            if is_sensitive {
                sensitive_keys.insert(key_lc);
            }
        }
    }
    LockedPolicyMap {
        values,
        sensitive_keys,
    }
}

/// Merge a canonicalized profile map with live runtime `ConnectorSettings::custom_fields`
/// so admin-configured privileged keys present only in runtime state are never silently lost.
pub(crate) fn merge_runtime_baseline(
    profile_map: &HashMap<String, String>,
    runtime_settings: &ConnectorSettings,
) -> HashMap<String, String> {
    let mut out = canonicalize_profile_map(profile_map);
    for (k, v) in canonicalize_profile_map(&runtime_settings.custom_fields) {
        if !v.is_empty() {
            out.insert(k, v);
        }
    }
    out
}

/// Compute the effective key/value map after applying `db_rows` over `local_map`.
pub(crate) fn effective_values_for_diff(
    local_map: &HashMap<String, String>,
    db_rows: &[AdminControlledSettingRow],
) -> HashMap<String, String> {
    let empty = HashMap::new();
    build_effective_profile(local_map, db_rows, &empty, &empty).values
}

pub(crate) fn map_privileged_differs(
    current: &HashMap<String, String>,
    incoming: &HashMap<String, String>,
) -> bool {
    let cur_canon = canonicalize_profile_map(current);
    let inc_canon = canonicalize_profile_map(incoming);
    let mut keys: HashSet<&str> = HashSet::new();
    for k in cur_canon.keys().chain(inc_canon.keys()) {
        if is_privileged_setting_key(k) {
            keys.insert(k.as_str());
        }
    }
    for k in keys {
        let cur = cur_canon.get(k).map(|v| v.trim()).unwrap_or("");
        let inc = inc_canon.get(k).map(|v| v.trim()).unwrap_or("");
        if (inc != "********" || !is_secret_store_key(k)) && cur != inc {
            return true;
        }
    }
    let cur_wt = cur_canon
        .get("webhook_targets_json")
        .map(|v| v.trim())
        .unwrap_or("");
    let inc_wt = inc_canon
        .get("webhook_targets_json")
        .map(|v| v.trim())
        .unwrap_or("");
    let mut protected_target_ids = crate::commands::rbac::rule_referenced_webhook_target_ids(
        cur_canon
            .get("webhook_rules_json")
            .map(String::as_str)
            .unwrap_or(""),
    );
    protected_target_ids.extend(crate::commands::rbac::rule_referenced_webhook_target_ids(
        inc_canon
            .get("webhook_rules_json")
            .map(String::as_str)
            .unwrap_or(""),
    ));
    if inc_wt != "********"
        && cur_wt != inc_wt
        && crate::commands::rbac::webhook_targets_mutates_privileged_opt_in(
            cur_wt,
            inc_wt,
            &protected_target_ids,
        )
        .unwrap_or(true)
    {
        return true;
    }
    for k in cur_canon.keys().chain(inc_canon.keys()) {
        if crate::commands::rbac::parse_webhook_target_secret_key(k).is_none() {
            continue;
        }
        let cur = cur_canon.get(k).map(|v| v.trim()).unwrap_or("");
        let inc = inc_canon.get(k).map(|v| v.trim()).unwrap_or("");
        if inc != "********"
            && cur != inc
            && crate::commands::rbac::webhook_target_secret_requires_admin(
                cur_wt,
                inc_wt,
                &protected_target_ids,
                k,
            )
        {
            return true;
        }
    }
    false
}

/// Returns `true` when changing `current` to `incoming` alters any webhook target whose
/// secrets are locked in `db_rows_a` or `db_rows_b` (preventing non-admins from switching
/// `auth_mode` or re-pointing/deleting targets with locked DB secrets).
pub(crate) fn webhook_mutates_db_locked_targets(
    current: &HashMap<String, String>,
    incoming: &HashMap<String, String>,
    db_rows_a: &[AdminControlledSettingRow],
    db_rows_b: &[AdminControlledSettingRow],
) -> bool {
    let mut protected_ids = crate::commands::rbac::locked_webhook_target_ids(db_rows_a);
    protected_ids.extend(crate::commands::rbac::locked_webhook_target_ids(db_rows_b));
    if protected_ids.is_empty() {
        return false;
    }
    let cur_canon = canonicalize_profile_map(current);
    let inc_canon = canonicalize_profile_map(incoming);
    let cur_wt = cur_canon
        .get("webhook_targets_json")
        .map(String::as_str)
        .unwrap_or("");
    let inc_wt = inc_canon
        .get("webhook_targets_json")
        .map(String::as_str)
        .unwrap_or("");
    if inc_wt != "********"
        && cur_wt != inc_wt
        && crate::commands::rbac::webhook_targets_mutates_privileged_opt_in(
            cur_wt,
            inc_wt,
            &protected_ids,
        )
        .unwrap_or(true)
    {
        return true;
    }
    cur_canon.keys().chain(inc_canon.keys()).any(|k| {
        crate::commands::rbac::parse_webhook_target_secret_key(k).is_some_and(|(id, _)| {
            protected_ids.contains(&id)
                && inc_canon.get(k).map(|v| v.trim()).unwrap_or("") != "********"
                && cur_canon.get(k).map(|v| v.trim()).unwrap_or("")
                    != inc_canon.get(k).map(|v| v.trim()).unwrap_or("")
        })
    })
}

/// Returns `true` when changing `current` to `incoming` modifies or deletes any Salesforce
/// instance whose credentials are locked in `db_rows_a` or `db_rows_b`. When `check_sensitive`
/// is `true`, any non-`"********"` incoming value on an `is_sensitive` Salesforce key triggers
/// `true` unconditionally to eliminate confirmation oracles.
pub(crate) fn salesforce_mutates_db_locked_instances(
    current: &HashMap<String, String>,
    incoming: &HashMap<String, String>,
    db_rows_a: &[AdminControlledSettingRow],
    db_rows_b: &[AdminControlledSettingRow],
    check_sensitive: bool,
) -> bool {
    let mut locked_ids = crate::commands::rbac::locked_salesforce_instance_ids(db_rows_a);
    locked_ids.extend(crate::commands::rbac::locked_salesforce_instance_ids(
        db_rows_b,
    ));
    let mut sens = HashSet::new();
    if check_sensitive {
        sens.extend(crate::hydration::sensitive_keys_from_db_rows(db_rows_a));
        sens.extend(crate::hydration::sensitive_keys_from_db_rows(db_rows_b));
    }
    crate::commands::rbac::salesforce_mutates_locked_instances(
        current,
        incoming,
        &locked_ids,
        &sens,
    )
}

/// Returns `true` when explicit incoming `updates` or `clear_keys` touch any `is_sensitive`
/// Salesforce key affecting a locked-credential instance without checking value equality.
pub(crate) fn salesforce_has_sensitive_locked_input(
    updates: &HashMap<String, String>,
    clear_keys: &[String],
    db_rows_a: &[AdminControlledSettingRow],
    db_rows_b: &[AdminControlledSettingRow],
) -> bool {
    let mut locked_ids = crate::commands::rbac::locked_salesforce_instance_ids(db_rows_a);
    locked_ids.extend(crate::commands::rbac::locked_salesforce_instance_ids(
        db_rows_b,
    ));
    if locked_ids.is_empty() {
        return false;
    }
    let mut sens = crate::hydration::sensitive_keys_from_db_rows(db_rows_a);
    sens.extend(crate::hydration::sensitive_keys_from_db_rows(db_rows_b));
    let any_sf_field_sens = [
        "salesforce_name",
        "salesforce_enabled",
        "salesforce_api_url",
        "salesforce_login_url",
        "salesforce_web_base_url",
        "salesforce_api_version",
        "salesforce_auth_mode",
        "salesforce_client_id",
        "salesforce_username",
        "salesforce_instances_json",
    ]
    .iter()
    .any(|k| sens.contains(*k));
    let named_locked: Vec<&String> = locked_ids.iter().filter(|id| *id != "primary").collect();
    let touches_locked_key = |k: &str| {
        matches!(
            k,
            "salesforce_name"
                | "salesforce_enabled"
                | "salesforce_api_url"
                | "salesforce_login_url"
                | "salesforce_web_base_url"
                | "salesforce_api_version"
                | "salesforce_auth_mode"
                | "salesforce_client_id"
                | "salesforce_username"
                | "salesforce_instances_json"
        ) && sens.contains(k)
    };
    if clear_keys.iter().any(|k| {
        let kl = k.trim().to_ascii_lowercase();
        touches_locked_key(&kl)
            || (kl == "salesforce_instances_json" && !named_locked.is_empty() && any_sf_field_sens)
    }) {
        return true;
    }
    for (k, v) in updates {
        let kl = k.trim().to_ascii_lowercase();
        let vt = v.trim();
        if vt == "********" {
            continue;
        }
        if touches_locked_key(&kl) {
            return true;
        }
        if kl == "salesforce_instances_json" && !named_locked.is_empty() && any_sf_field_sens {
            let Ok(list) = soclens_connectors::salesforce::validate_salesforce_instances_json(vt)
            else {
                return true;
            };
            if named_locked
                .iter()
                .any(|id| list.iter().any(|m| &m.id == *id))
                || vt.is_empty()
            {
                return true;
            }
        }
    }
    false
}
