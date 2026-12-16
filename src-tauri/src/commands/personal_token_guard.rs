use crate::commands::connectors::{is_connector_enabled, resolve_connector_http_options};
use crate::commands::connectors_extra::sec_str;
use crate::commands::rbac::redacted_audit_log;
use crate::commands::splunk_owner::{validate_owner_value, SPLUNK_OWNER_REQUIRED_ERR};
use crate::state::AppState;
use crate::state_persistence::lookup_ci;
use sha2::{Digest, Sha256};
use soclens_connectors::splunk::SplunkConnector;
use soclens_core::multi_instance::{
    integration_instance_secret_key, pick_integration_instance_for_alert, DEFAULT_INSTANCE_ID,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertQueueItem, AlertSource};
use soclens_storage::audit_repo;
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub(crate) struct VerifiedPersonalWritebackAuth {
    pub verified_splunk_username: Option<String>,
}

struct PersonalTokenSpec {
    integration_id: &'static str,
    platform_label: &'static str,
    canon_key: &'static str,
    alias_key: Option<&'static str>,
}

fn personal_token_spec(source: &AlertSource) -> Option<PersonalTokenSpec> {
    match source {
        AlertSource::SplunkEs => Some(PersonalTokenSpec {
            integration_id: "splunk",
            platform_label: "Splunk ES",
            canon_key: "splunk_token",
            alias_key: None,
        }),
        AlertSource::SentinelOne => Some(PersonalTokenSpec {
            integration_id: "sentinelone",
            platform_label: "SentinelOne",
            canon_key: "s1_api_token",
            alias_key: Some("s1_token"),
        }),
        AlertSource::RecordedFuture => Some(PersonalTokenSpec {
            integration_id: "recorded_future",
            platform_label: "Recorded Future",
            canon_key: "rf_api_token",
            alias_key: Some("rf_token"),
        }),
        _ => None,
    }
}

fn describe_rejected_source(source: Option<&str>, has_token: bool) -> String {
    if !has_token {
        return "no personal token configured (or basic auth only)".to_string();
    }
    match source.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("db_admin") => "shared org token (db_admin)".to_string(),
        Some("pam") => "PAM-hydrated token (pam)".to_string(),
        Some("pam_ref") => "PAM reference token (pam_ref)".to_string(),
        Some("settings_file") => "settings file token (settings_file)".to_string(),
        Some(other) if !other.is_empty() => format!("non-vault token source ({other})"),
        _ => "unverified token source".to_string(),
    }
}

async fn record_denied_audit(
    state: &AppState,
    actor: &str,
    alert_id: &str,
    operation: &str,
    source: &AlertSource,
    instance_id: &str,
    reason: &str,
) {
    let detail = format!(
        "operation={operation} source={} instance_id={instance_id} reason={reason}",
        source.as_str()
    );
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            actor,
            "note_personal_token_denied",
            alert_id,
            "denied",
            &detail,
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
}

fn resolve_instance_token_and_source(
    spec: &PersonalTokenSpec,
    instance_id: &str,
    inst_secrets: &HashMap<String, String>,
    global_secret_sources: &HashMap<String, String>,
) -> (String, Option<String>) {
    let token = {
        let primary = sec_str(inst_secrets, spec.canon_key);
        if !primary.is_empty() {
            primary
        } else if let Some(alias) = spec.alias_key {
            sec_str(inst_secrets, alias)
        } else {
            String::new()
        }
    };

    let (canon_src, alias_src) = if instance_id == DEFAULT_INSTANCE_ID {
        (
            lookup_ci(global_secret_sources, spec.canon_key).map(str::to_string),
            spec.alias_key
                .and_then(|alias| lookup_ci(global_secret_sources, alias))
                .map(str::to_string),
        )
    } else {
        let inst_key =
            integration_instance_secret_key(spec.integration_id, instance_id, spec.canon_key);
        let alias_inst_key = spec
            .alias_key
            .map(|alias| integration_instance_secret_key(spec.integration_id, instance_id, alias));
        (
            lookup_ci(global_secret_sources, &inst_key).map(str::to_string),
            alias_inst_key
                .as_deref()
                .and_then(|k| lookup_ci(global_secret_sources, k))
                .map(str::to_string),
        )
    };

    // Fail closed if either canonical key or alias has a non-"vault" source (e.g., pam_secrets overlay).
    let source = match (canon_src, alias_src) {
        (Some(s), _) if !s.trim().eq_ignore_ascii_case("vault") => Some(s),
        (_, Some(s)) if !s.trim().eq_ignore_ascii_case("vault") => Some(s),
        (Some(s), _) => Some(s),
        (None, Some(s)) => Some(s),
        (None, None) => None,
    };

    (token, source)
}

fn splunk_token_cache_key(base_url: &str, token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(base_url.trim().trim_end_matches('/').as_bytes());
    hasher.update([0u8]);
    hasher.update(token.trim().as_bytes());
    hex::encode(hasher.finalize())
}

/// Fail-closed guard ensuring standalone notes and closeout comments on personal-token
/// platforms (Splunk ES, SentinelOne, Recorded Future) use an analyst's personal `"vault"`
/// token (and for Splunk ES, that `/services/authentication/current-context` matches the
/// analyst's configured `splunk_es_user`).
pub(crate) async fn enforce_personal_note_token(
    state: &AppState,
    alert: &AlertQueueItem,
    actor: &str,
    operation: &str,
) -> Result<Option<VerifiedPersonalWritebackAuth>, String> {
    let Some(spec) = personal_token_spec(&alert.source) else {
        return Ok(None);
    };
    if alert.external_id.trim().is_empty() {
        return Ok(None);
    }

    let settings = state.snapshot()?.settings.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let secret_sources = state.effective_secret_sources_snapshot()?;

    if !is_connector_enabled(spec.integration_id, &settings, &secrets) {
        return Ok(None);
    }

    let Ok(inst) =
        pick_integration_instance_for_alert(spec.integration_id, &settings, &secrets, alert)
    else {
        return Ok(None);
    };

    let configured_for_upstream = match &alert.source {
        AlertSource::SplunkEs => !inst.settings.splunk_base_url.trim().is_empty(),
        AlertSource::SentinelOne => !inst.settings.s1_base_url.trim().is_empty(),
        AlertSource::RecordedFuture => {
            let rf_url = inst.settings.rf_base_url.trim();
            (!rf_url.is_empty() && !rf_url.eq_ignore_ascii_case("https://api.recordedfuture.com"))
                || !sec_str(&inst.secrets, "rf_api_token").is_empty()
                || !sec_str(&inst.secrets, "rf_token").is_empty()
        }
        _ => false,
    };
    if !configured_for_upstream {
        return Ok(None);
    }

    let (token, source) =
        resolve_instance_token_and_source(&spec, &inst.instance_id, &inst.secrets, &secret_sources);
    let is_vault = source
        .as_deref()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("vault"));

    if token.trim().is_empty() || !is_vault {
        let rejected = describe_rejected_source(source.as_deref(), !token.trim().is_empty());
        let msg = format!(
            "Personal {} token required to send notes or closeout comments (currently using {rejected}). Configure your personal {} token in Settings → Personal Vault.",
            spec.platform_label, spec.platform_label
        );
        record_denied_audit(
            state,
            actor,
            &alert.id,
            operation,
            &alert.source,
            &inst.instance_id,
            &rejected,
        )
        .await;
        return Err(msg);
    }

    if alert.source != AlertSource::SplunkEs {
        return Ok(Some(VerifiedPersonalWritebackAuth {
            verified_splunk_username: None,
        }));
    }

    let expected_owner = {
        let mut resolved = None;
        for key in ["splunk_es_user", "profile_user_splunk"] {
            if let Some(raw) = settings
                .custom_fields
                .get(key)
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unassigned"))
            {
                resolved = Some(raw.to_string());
                break;
            }
        }
        let owner_res = match resolved {
            Some(raw) => validate_owner_value(&raw),
            None => Err(SPLUNK_OWNER_REQUIRED_ERR.to_string()),
        };
        match owner_res {
            Ok(owner) => owner,
            Err(err) => {
                record_denied_audit(
                    state,
                    actor,
                    &alert.id,
                    operation,
                    &alert.source,
                    &inst.instance_id,
                    &err,
                )
                .await;
                return Err(err);
            }
        }
    };

    let (ca, px) = resolve_connector_http_options(&inst.settings);
    let cache_key = splunk_token_cache_key(&inst.settings.splunk_base_url, &token);
    let token_user = if let Some(cached) = state.get_cached_splunk_token_identity(&cache_key) {
        cached
    } else {
        // Token-only connector: username and password are None so basic-auth fallback is impossible.
        let conn = SplunkConnector {
            base_url: inst.settings.splunk_base_url.clone(),
            token: token.clone(),
            username: None,
            password: None,
            app: None,
            verify_ssl: inst.settings.effective_verify_ssl(),
            ca_bundle: ca.clone(),
        };
        let user = match conn
            .fetch_current_context_user_with_http_options(ca.as_deref(), px.as_deref())
            .await
        {
            Ok(u) => u,
            Err(err) => {
                let tok = token.trim();
                let mut scrubbed = err.to_string();
                if !tok.is_empty() {
                    scrubbed = scrubbed.replace(tok, "[REDACTED]");
                }
                let clean_err = redact_secrets(&scrubbed);
                let msg = format!(
                    "Failed to verify personal Splunk token identity via /services/authentication/current-context: {clean_err}"
                );
                record_denied_audit(
                    state,
                    actor,
                    &alert.id,
                    operation,
                    &alert.source,
                    &inst.instance_id,
                    &clean_err,
                )
                .await;
                return Err(msg);
            }
        };
        state.set_cached_splunk_token_identity(cache_key, user.username.clone());
        user.username
    };

    if !token_user
        .trim()
        .eq_ignore_ascii_case(expected_owner.trim())
    {
        let msg = format!(
            "Personal Splunk token belongs to '{token_user}', which does not match your configured Splunk ES User Profile ('{expected_owner}'). Configure your own personal Splunk token in Settings → Personal Vault."
        );
        record_denied_audit(
            state,
            actor,
            &alert.id,
            operation,
            &alert.source,
            &inst.instance_id,
            &format!("token_user_mismatch:{token_user}!={expected_owner}"),
        )
        .await;
        return Err(msg);
    }

    Ok(Some(VerifiedPersonalWritebackAuth {
        verified_splunk_username: Some(token_user),
    }))
}
