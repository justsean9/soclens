//! Canonical key normalization, locked-setting enforcement, and privileged-diff
//! guards shared by `settings_store` and `settings_db`.

use crate::commands::rbac::{
    is_privileged_setting_key, is_secret_store_key, policy_key_aliases, redacted_audit_log,
};
use crate::hydration::{
    apply_effective_to_runtime_zeroizing, build_effective_profile,
    scrub_stale_pam_secrets_from_effective,
};
use crate::state::{
    persist_runtime_settings_kv, sync_db_backend_file, validate_postgres_dsn, AppState,
};
use soclens_core::settings_specs::{validate_verify_ssl_setting_value, SETTING_SPECS};
use soclens_core::{AppPreferences, ConnectorSettings};
use soclens_storage::admin_settings_repo::{
    load_effective_admin_policy_rows_with_key, AdminControlledSettingRow,
};
use soclens_storage::audit_repo;
use std::collections::{HashMap, HashSet};

pub(crate) const DEDICATED_RUNTIME_KEYS: &[&str] = &[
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
            values.insert(key_lc.clone(), val);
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

pub(crate) fn map_db_config_changed(
    current: &HashMap<String, String>,
    incoming: &HashMap<String, String>,
) -> bool {
    let cur_canon = canonicalize_profile_map(current);
    let inc_canon = canonicalize_profile_map(incoming);
    for key in ["db_backend", "db_dsn", "postgres_url"] {
        let cur = cur_canon.get(key).map(|s| s.trim()).unwrap_or("");
        let inc = inc_canon.get(key).map(|s| s.trim()).unwrap_or("");
        if inc != "********" && cur != inc {
            return true;
        }
    }
    false
}

pub(crate) fn validate_postgres_dsn_in_map(map: &HashMap<String, String>) -> Result<(), String> {
    let canon = canonicalize_profile_map(map);
    let is_pg = canon
        .get("db_backend")
        .map(|s| s.trim().eq_ignore_ascii_case("postgres"))
        .unwrap_or(false);
    let db_dsn = canon
        .get("db_dsn")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "********");
    let pg_url = canon
        .get("postgres_url")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "********");
    if let (Some(a), Some(b)) = (db_dsn, pg_url) {
        if a != b {
            return Err("Validation error: conflicting `db_dsn` and `postgres_url` values.".into());
        }
    }
    for raw_dsn in [db_dsn, pg_url].into_iter().flatten() {
        let lower_dsn = raw_dsn.to_ascii_lowercase();
        if is_pg || lower_dsn.starts_with("postgres://") || lower_dsn.starts_with("postgresql://") {
            validate_postgres_dsn(raw_dsn)?;
        }
    }
    Ok(())
}

/// Fail-closed validation for Slack/Teams targets, routing rules, Salesforce instances/URLs,
/// API origins, and proxy URLs.
pub(crate) fn validate_notification_setting_value(key: &str, raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "********" {
        return Ok(());
    }
    let res = match key.trim().to_ascii_lowercase().as_str() {
        "slack_targets_json" => {
            soclens_connectors::slack::parse_slack_targets_json(trimmed).map(|_| ())
        }
        "teams_targets_json" => {
            soclens_connectors::teams::parse_teams_targets_json(trimmed).map(|_| ())
        }
        "notification_routing_rules_json" => {
            soclens_connectors::teams::parse_routing_rules_json(trimmed).map(|_| ())
        }
        "slack_api_base_url" => {
            soclens_connectors::slack::validate_slack_api_base_url(trimmed).map(|_| ())
        }
        "teams_graph_base_url" => {
            soclens_connectors::teams::validate_teams_graph_base_url(trimmed).map(|_| ())
        }
        "https_proxy" => {
            soclens_connectors::http_client::validate_https_proxy_url(trimmed).map(|_| ())
        }
        "salesforce_api_url" => {
            soclens_connectors::salesforce::validate_salesforce_url(trimmed, "API URL", false)
                .map(|_| ())
        }
        "salesforce_login_url" => soclens_connectors::salesforce::validate_salesforce_url(
            trimmed,
            "OAuth login URL",
            false,
        )
        .map(|_| ()),
        "salesforce_web_base_url" => soclens_connectors::salesforce::validate_salesforce_url(
            trimmed,
            "Lightning web base URL",
            false,
        )
        .map(|_| ()),
        "salesforce_api_version" => {
            soclens_connectors::salesforce::validate_salesforce_api_version(trimmed).map(|_| ())
        }
        "salesforce_name" => soclens_connectors::salesforce::validate_salesforce_config_text(
            trimmed,
            "instance name",
            soclens_connectors::salesforce::MAX_SF_NAME_LEN,
        )
        .map(|_| ()),
        "salesforce_client_id" => soclens_connectors::salesforce::validate_salesforce_config_text(
            trimmed,
            "client_id",
            soclens_connectors::salesforce::MAX_SF_CLIENT_ID_LEN,
        )
        .map(|_| ()),
        "salesforce_username" => soclens_connectors::salesforce::validate_salesforce_config_text(
            trimmed,
            "username",
            soclens_connectors::salesforce::MAX_SF_USERNAME_LEN,
        )
        .map(|_| ()),
        "salesforce_auth_mode" => {
            let lc = trimmed.to_ascii_lowercase();
            if matches!(
                lc.as_str(),
                "oauth2_client_credentials"
                    | "oauth2_refresh_token"
                    | "oauth2_password"
                    | "bearer_token"
            ) {
                Ok(())
            } else {
                return Err(format!(
                    "Validation error: unsupported Salesforce auth_mode '{}'.",
                    soclens_core::redaction::redact_secrets(trimmed)
                ));
            }
        }
        "salesforce_instances_json" => {
            soclens_connectors::salesforce::validate_salesforce_instances_json(trimmed).map(|_| ())
        }
        _ => return Ok(()),
    };
    res.map_err(|e| format!("Validation error: {e}"))
}

fn canonicalize_salesforce_url_setting(
    trimmed: &str,
    label: &str,
) -> Result<Option<String>, String> {
    if trimmed.is_empty() || trimmed == "********" {
        Ok(Some(trimmed.to_string()))
    } else {
        soclens_connectors::salesforce::validate_salesforce_url(trimmed, label, false)
            .map(Some)
            .map_err(|e| format!("Validation error: {e}"))
    }
}

/// Canonicalize structured JSON settings (`grafana_instances_json`, `salesforce_instances_json`,
/// `slack_targets_json`, `teams_targets_json`) and Salesforce URL settings if `key_lc` matches;
/// returns `Ok(None)` for unrelated keys.
pub(crate) fn canonicalize_structured_json_setting(
    key_lc: &str,
    trimmed: &str,
) -> Result<Option<String>, String> {
    match key_lc {
        "grafana_instances_json" => {
            if trimmed.is_empty() || trimmed == "********" {
                Ok(Some(trimmed.to_string()))
            } else {
                soclens_connectors::grafana::canonicalize_grafana_instances_json(trimmed)
                    .map(Some)
                    .map_err(|e| format!("Validation error: {e}"))
            }
        }
        "salesforce_instances_json" => {
            if trimmed.is_empty() || trimmed == "********" {
                Ok(Some(trimmed.to_string()))
            } else {
                soclens_connectors::salesforce::canonicalize_salesforce_instances_json(trimmed)
                    .map(Some)
                    .map_err(|e| format!("Validation error: {e}"))
            }
        }
        "salesforce_api_url" => canonicalize_salesforce_url_setting(trimmed, "API URL"),
        "salesforce_login_url" => canonicalize_salesforce_url_setting(trimmed, "OAuth login URL"),
        "salesforce_web_base_url" => {
            canonicalize_salesforce_url_setting(trimmed, "Lightning web base URL")
        }
        "slack_targets_json" => {
            if trimmed.is_empty() || trimmed == "********" {
                Ok(Some(trimmed.to_string()))
            } else {
                soclens_connectors::slack::canonicalize_slack_targets_json(trimmed)
                    .map(Some)
                    .map_err(|e| format!("Validation error: {e}"))
            }
        }
        "teams_targets_json" => {
            if trimmed.is_empty() || trimmed == "********" {
                Ok(Some(trimmed.to_string()))
            } else {
                soclens_connectors::teams::canonicalize_teams_targets_json(trimmed)
                    .map(Some)
                    .map_err(|e| format!("Validation error: {e}"))
            }
        }
        _ => Ok(None),
    }
}

pub(crate) fn validate_profile_security_constraints(
    map: &HashMap<String, String>,
) -> Result<(), String> {
    let wt_raw = map
        .iter()
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("webhook_targets_json"))
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty() && *v != "********");
    let wt_targets = if let Some(raw) = wt_raw {
        let canonical = soclens_connectors::webhooks::canonicalize_webhook_targets_json(raw)
            .map_err(|e| format!("Validation error: {e}"))?;
        soclens_connectors::webhooks::validate_webhook_targets_json(&canonical)
            .map_err(|e| format!("Validation error: {e}"))?
    } else {
        Vec::new()
    };

    for (k, v) in map {
        let trimmed = v.trim();
        if trimmed != "********" {
            validate_verify_ssl_setting_value(k, trimmed)?;
            validate_notification_setting_value(k, trimmed)?;
            let _ = canonicalize_structured_json_setting(&k.trim().to_ascii_lowercase(), trimmed)?;
            if k.trim().eq_ignore_ascii_case("webhook_rules_json") && !trimmed.is_empty() {
                soclens_connectors::webhooks::validate_notification_rules_json(trimmed)
                    .map_err(|e| format!("Validation error: {e}"))?;
            }
            if !trimmed.is_empty() && !crate::pam_auto::has_pam_ref_prefix(trimmed) {
                if let Some((target_id, "_url")) =
                    crate::commands::rbac::parse_webhook_target_secret_key(k)
                {
                    let meta = wt_targets.iter().find(|t| t.id == target_id);
                    if meta.is_some_and(|t| {
                        !matches!(
                            t.auth_mode,
                            soclens_connectors::webhooks::WebhookAuthMode::SignedUrl
                        )
                    }) {
                        return Err(format!(
                            "Validation error: `webhook_target_{target_id}_url` requires auth_mode 'signed_url'."
                        ));
                    }
                    let allow_priv = meta.is_some_and(|t| t.allow_private_network);
                    let allow_http = meta.is_some_and(|t| t.allow_insecure_http);
                    soclens_connectors::webhooks::validate_webhook_url(
                        trimmed, allow_priv, allow_http,
                    )
                    .map_err(|e| format!("Validation error: {e}"))?;
                }
            }
        }
    }
    validate_postgres_dsn_in_map(map)
}

pub(crate) async fn ensure_not_system_identity(
    state: &AppState,
    actor: &str,
    action: &str,
    map: &HashMap<String, String>,
) -> Result<(), String> {
    if map
        .get("soclens_analyst_id")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("system"))
    {
        if let Err(err) = audit_repo::append_audit_log(
            &state.storage.pool,
            &redacted_audit_log(
                actor,
                action,
                "soclens_analyst_id",
                "denied",
                "Attempted to persist reserved `system` analyst identity",
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Err("Permission denied: reserved identity `system` cannot be impersonated.".into());
    }
    Ok(())
}

pub(crate) async fn reject_locked_overrides(
    state: &AppState,
    actor: &str,
    action: &str,
    incoming: &HashMap<String, String>,
    clear_keys: &[String],
    locked_policy: &LockedPolicyMap,
) -> Result<(), String> {
    for k in clear_keys {
        let clean = k.trim().to_ascii_lowercase();
        if locked_policy.values.contains_key(&clean) {
            if let Err(err) = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    actor,
                    action,
                    &clean,
                    "denied",
                    &format!("Non-admin attempted to clear locked setting `{clean}`"),
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return Err(format!(
                "Permission denied: setting `{clean}` is locked by administrator policy."
            ));
        }
    }
    for (k, v) in incoming {
        let key = k.trim().to_ascii_lowercase();
        let trimmed = v.trim();
        if key.is_empty() || trimmed == "********" {
            continue;
        }
        if let Some(locked_val) = locked_policy.values.get(&key) {
            // For locked sensitive settings, reject unconditionally without comparing to
            // `locked_val` so callers cannot confirm secret values via response differential.
            let is_violation =
                locked_policy.sensitive_keys.contains(&key) || trimmed != locked_val.as_str();
            if is_violation {
                if let Err(err) = audit_repo::append_audit_log(
                    &state.storage.pool,
                    &redacted_audit_log(
                        actor,
                        action,
                        &key,
                        "denied",
                        &format!("Non-admin attempted to override locked setting `{key}`"),
                    ),
                )
                .await
                {
                    eprintln!("[soclens] Forensic audit write failed: {err}");
                }
                return Err(format!(
                    "Permission denied: setting `{key}` is locked by administrator policy."
                ));
            }
        }
    }
    Ok(())
}

fn set_or_remove(map: &mut HashMap<String, String>, key: &str, val: &str) {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        map.remove(key);
    } else {
        map.insert(key.to_string(), trimmed.to_string());
    }
}

struct DbSyncOverlay {
    locked_keys: HashSet<String>,
    non_empty_values: HashMap<String, String>,
}

impl DbSyncOverlay {
    fn from_rows(db_rows: &[AdminControlledSettingRow]) -> Self {
        let direct_db_non_empty: HashSet<String> = db_rows
            .iter()
            .filter(|r| !r.value_text.trim().is_empty())
            .map(|r| r.key.trim().to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect();
        let mut locked_keys = HashSet::new();
        let mut non_empty_values = HashMap::new();
        for row in db_rows {
            let key = row.key.trim().to_ascii_lowercase();
            if key.is_empty() {
                continue;
            }
            let aliases = policy_key_aliases(&key);
            if row.locked_for_analysts {
                locked_keys.insert(key.clone());
                for alias in &aliases {
                    locked_keys.insert(alias.to_ascii_lowercase());
                }
            }
            let val = row.value_text.trim();
            if !val.is_empty() {
                non_empty_values.insert(key.clone(), val.to_string());
                for alias in aliases {
                    let alias_lc = alias.to_ascii_lowercase();
                    if alias_lc != key && !direct_db_non_empty.contains(&alias_lc) {
                        non_empty_values
                            .entry(alias_lc)
                            .or_insert_with(|| val.to_string());
                    }
                }
            }
        }
        Self {
            locked_keys,
            non_empty_values,
        }
    }

    fn preserves_prior(
        &self,
        key: &str,
        trimmed_val: &str,
        prior: &HashMap<String, String>,
        is_admin: bool,
    ) -> bool {
        if self.locked_keys.contains(key) {
            return true;
        }
        if !is_admin && is_privileged_setting_key(key) {
            return true;
        }
        !prior.contains_key(key)
            && self
                .non_empty_values
                .get(key)
                .is_some_and(|db_v| db_v == trimmed_val)
    }
}

fn set_or_remove_guarded(
    map: &mut HashMap<String, String>,
    prior: &HashMap<String, String>,
    overlay: &DbSyncOverlay,
    is_admin: bool,
    key: &str,
    val: &str,
) {
    let trimmed = val.trim();
    if overlay.preserves_prior(key, trimmed, prior, is_admin) {
        return;
    }
    set_or_remove(map, key, trimmed);
}

/// Synchronize runtime `ConnectorSettings` and `AppPreferences` updates (from `save_settings`)
/// into the active `settings_store` profile map using canonical lowercase keys without touching
/// secret entries or DB connection metadata, and without leaking DB-controlled policy values or
/// unauthorized privileged keys into `profile_map`.
pub(crate) fn sync_runtime_settings_into_profile_map(
    profile_map: &mut HashMap<String, String>,
    settings: &ConnectorSettings,
    prefs: &AppPreferences,
    db_rows: &[AdminControlledSettingRow],
    is_admin: bool,
) {
    let prior = canonicalize_profile_map(profile_map);
    let overlay = DbSyncOverlay::from_rows(db_rows);
    *profile_map = prior.clone();

    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "splunk_host",
        &settings.splunk_base_url,
    );
    let sp_ssl = settings.splunk_verify_ssl.to_string();
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "splunk_verify_ssl",
        &sp_ssl,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "ca_bundle",
        &settings.splunk_ca_bundle,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "s1_console_url",
        &settings.s1_base_url,
    );
    let s1_ssl = settings.s1_verify_ssl.to_string();
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "s1_verify_ssl",
        &s1_ssl,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "rf_base_url",
        &settings.rf_base_url,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "rf_llm_provider",
        &settings.llm_provider,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "rf_llm_model",
        &settings.llm_model,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "rf_llm_base_url",
        &settings.llm_base_url,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "ms_copilot_auth_mode",
        &settings.copilot_transport,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "ms_copilot_tenant_id",
        &settings.copilot_tenant_id,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "ms_copilot_client_id",
        &settings.copilot_client_id,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "secret_provider",
        &settings.pam_provider,
    );
    let pam_url_key = match settings.pam_provider.trim() {
        "hashicorp_vault" => Some("vault_url"),
        "onepassword_connect" | "one_password_connect" => Some("onepassword_url"),
        "bitwarden" => Some("bitwarden_url"),
        "secret_server" | "delinea_secret_server" => Some("tss_url"),
        "akeyless" => Some("akeyless_url"),
        _ => None,
    };
    if let Some(uk) = pam_url_key {
        set_or_remove_guarded(
            profile_map,
            &prior,
            &overlay,
            is_admin,
            uk,
            &settings.pam_url,
        );
    }
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "soclens_timezone",
        &prefs.timezone,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "soclens_analyst_id",
        prefs.manual_analyst_id.as_deref().unwrap_or(""),
    );

    let secret_keys: HashSet<&str> = SETTING_SPECS
        .iter()
        .filter(|s| s.secret)
        .map(|s| s.key)
        .collect();
    let cf_canon = canonicalize_profile_map(&settings.custom_fields);

    for spec in SETTING_SPECS {
        if spec.secret || DEDICATED_RUNTIME_KEYS.contains(&spec.key) {
            continue;
        }
        let val = cf_canon.get(spec.key).map(String::as_str).unwrap_or("");
        set_or_remove_guarded(profile_map, &prior, &overlay, is_admin, spec.key, val);
    }
    for extra_key in EXTRA_RUNTIME_KEYS {
        let val = cf_canon.get(*extra_key).map(String::as_str).unwrap_or("");
        set_or_remove_guarded(profile_map, &prior, &overlay, is_admin, extra_key, val);
    }
    for (k, v) in cf_canon {
        if DEDICATED_RUNTIME_KEYS.contains(&k.as_str())
            || secret_keys.contains(k.as_str())
            || is_secret_store_key(&k)
        {
            continue;
        }
        set_or_remove_guarded(profile_map, &prior, &overlay, is_admin, &k, &v);
    }
}

/// Load DB-controlled admin policy rows for both `target_profile` and `active_profile`, failing closed on DB/allowlist errors.
pub(crate) async fn load_profile_pair_db_rows(
    state: &AppState,
    active_profile: &str,
    target_profile: &str,
) -> Result<
    (
        Vec<AdminControlledSettingRow>,
        Vec<AdminControlledSettingRow>,
    ),
    String,
> {
    let admin_key = state.admin_key_clone();
    let target_rows = load_effective_admin_policy_rows_with_key(
        &state.storage.pool,
        Some(target_profile),
        admin_key.as_ref(),
    )
    .await
    .map_err(|e| format!("Permission denied: administrator policy state unavailable ({e})."))?;
    let current_rows = if active_profile == target_profile {
        target_rows.clone()
    } else {
        load_effective_admin_policy_rows_with_key(
            &state.storage.pool,
            Some(active_profile),
            admin_key.as_ref(),
        )
        .await
        .map_err(|e| format!("Permission denied: administrator policy state unavailable ({e})."))?
    };
    Ok((current_rows, target_rows))
}

/// Apply effective profile + DB admin rows to runtime state, persist KV settings,
/// optionally sync `db_backend.json`, and refresh PAM secrets in memory.
pub(crate) async fn apply_profile_runtime_and_sync(
    state: &AppState,
    active_map: &HashMap<String, String>,
    db_rows: &[AdminControlledSettingRow],
    cleared_keys: &[String],
    db_keys_changed: bool,
    clear_pam_first: bool,
) -> Result<(), String> {
    let eff_opt = state
        .update_snapshot(|snap| {
            snap.db_admin_rows = db_rows.to_vec();
            apply_effective_to_runtime_zeroizing(
                active_map,
                db_rows,
                cleared_keys,
                &mut snap.settings,
                &mut snap.secrets,
                &mut snap.secret_sources,
                &mut snap.preferences,
                &mut snap.policy,
            )
        })
        .ok();
    if let Some(eff) = eff_opt {
        scrub_stale_pam_secrets_from_effective(state, db_rows, &eff);
    }
    state.invalidate_es_schema_cache();
    persist_runtime_settings_kv(state).await?;
    if db_keys_changed {
        sync_db_backend_file(&state.workspace_dir, active_map)?;
    }
    if clear_pam_first {
        state.clear_pam_secrets();
    }
    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    Ok(())
}
