use super::{canonicalize_profile_map, LockedPolicyMap};
use crate::commands::rbac::redacted_audit_log;
use crate::state::{validate_postgres_dsn, AppState};
use soclens_core::settings_specs::{
    validate_allow_insecure_certs_value, validate_verify_ssl_setting_value,
};
use soclens_storage::audit_repo;
use std::collections::HashMap;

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
        "ollama_base_url" | "rf_llm_base_url" | "llm_base_url" => {
            soclens_connectors::http_client::validate_ollama_base_url(trimmed).map(|_| ())
        }
        "openai_base_url" | "anthropic_base_url" | "gemini_base_url" => {
            return soclens_ai::providers::validate_provider_gateway_base_url(trimmed)
                .map(|_| ())
                .map_err(|e| format!("Validation error: {e}"));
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
        other => {
            if let Some(integ_id) =
                soclens_core::multi_instance::integration_id_for_instances_json_key(other)
            {
                return soclens_core::multi_instance::validate_integration_instances_json(
                    integ_id, trimmed,
                )
                .map(|_| ())
                .map_err(|e| format!("Validation error: {e}"));
            } else {
                return Ok(());
            }
        }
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
        other => {
            if let Some(integ_id) =
                soclens_core::multi_instance::integration_id_for_instances_json_key(other)
            {
                if trimmed.is_empty() || trimmed == "********" {
                    Ok(Some(trimmed.to_string()))
                } else {
                    soclens_core::multi_instance::canonicalize_integration_instances_json(
                        integ_id, trimmed,
                    )
                    .map(Some)
                    .map_err(|e| format!("Validation error: {e}"))
                }
            } else {
                Ok(None)
            }
        }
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
            validate_allow_insecure_certs_value(k, trimmed)?;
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
            &state.pool(),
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
                &state.pool(),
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
                    &state.pool(),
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
