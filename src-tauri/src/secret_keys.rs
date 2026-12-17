//! Canonical mapping between internal `secrets` runtime keys and `SETTING_SPECS` keys,
//! locked-row runtime overlay, and locked-empty runtime field scrubbing helpers.

use crate::commands::rbac::secret_key_aliases;
use crate::state_persistence::lookup_ci;
use soclens_core::{AppPreferences, ConnectorSettings};
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use std::collections::HashMap;

pub(crate) fn clear_locked_empty_runtime_field(
    locked_key: &str,
    settings: &mut ConnectorSettings,
    prefs: &mut AppPreferences,
) {
    let trimmed = locked_key.trim();
    settings
        .custom_fields
        .retain(|k, _| !k.trim().eq_ignore_ascii_case(trimmed));
    match trimmed.to_ascii_lowercase().as_str() {
        "allow_insecure_certs" | "verify_ssl" => {
            settings.allow_insecure_certs = false;
            settings.splunk_verify_ssl = true;
            settings.s1_verify_ssl = true;
        }
        "splunk_host" => settings.splunk_base_url.clear(),
        "splunk_verify_ssl" => settings.splunk_verify_ssl = true,
        "ca_bundle" | "splunk_ca_bundle" => settings.splunk_ca_bundle.clear(),
        "s1_console_url" => settings.s1_base_url.clear(),
        "s1_verify_ssl" => settings.s1_verify_ssl = true,
        "rf_base_url" => settings.rf_base_url.clear(),
        "rf_llm_provider" | "llm_provider" => settings.llm_provider.clear(),
        "rf_llm_model" | "llm_model" => settings.llm_model.clear(),
        "rf_llm_base_url" | "llm_base_url" => settings.llm_base_url.clear(),
        "llm_bypass_proxy" => settings.llm_bypass_proxy = false,
        "ms_copilot_auth_mode" | "copilot_auth_mode" => settings.copilot_transport.clear(),
        "ms_copilot_tenant_id" | "copilot_tenant_id" => settings.copilot_tenant_id.clear(),
        "ms_copilot_client_id" | "copilot_client_id" => settings.copilot_client_id.clear(),
        "secret_provider" => settings.pam_provider.clear(),
        "vault_url" | "onepassword_url" | "bitwarden_url" | "tss_url" | "akeyless_url" => {
            settings.pam_url.clear();
        }
        "soclens_timezone" => prefs.timezone = AppPreferences::default().timezone,
        "soclens_analyst_id" => prefs.manual_analyst_id = None,
        _ => {}
    }
}

pub(crate) fn canonical_secret_spec_key(key: &str) -> String {
    let trim_lc = key.trim().to_ascii_lowercase();
    match trim_lc.as_str() {
        "llm_api_key" | "rf_llm_api_key" => "rf_llm_api_key".to_string(),
        _ => SECRET_KEY_PAIRS
            .iter()
            .find(|(spec, runtime)| *spec == trim_lc || *runtime == trim_lc)
            .map(|(spec, _)| (*spec).to_string())
            .unwrap_or(trim_lc),
    }
}

/// Compute canonical secret key names & their sources for `BootstrapState` (never returns values).
pub fn summarize_configured_secrets(
    secrets: &HashMap<String, String>,
    secret_sources: &HashMap<String, String>,
) -> (Vec<String>, HashMap<String, String>) {
    let mut keys = Vec::new();
    let mut sources = HashMap::new();
    for (spec_key, runtime_key) in SECRET_KEY_PAIRS {
        let present = lookup_ci(secrets, runtime_key)
            .or_else(|| lookup_ci(secrets, spec_key))
            .or_else(|| {
                secret_key_aliases(spec_key)
                    .into_iter()
                    .find_map(|alias| lookup_ci(secrets, alias))
            })
            .is_some();
        if present {
            keys.push((*spec_key).to_string());
            let src = lookup_ci(secret_sources, spec_key)
                .or_else(|| lookup_ci(secret_sources, runtime_key))
                .or_else(|| {
                    secret_key_aliases(spec_key)
                        .into_iter()
                        .find_map(|alias| lookup_ci(secret_sources, alias))
                })
                .unwrap_or("vault")
                .to_string();
            sources.insert((*spec_key).to_string(), src);
        }
    }
    if let Some(src) = lookup_ci(secret_sources, "db_dsn") {
        if !keys.iter().any(|k| k == "db_dsn") {
            keys.push("db_dsn".to_string());
            sources.insert("db_dsn".to_string(), src.to_string());
        }
    }
    // Also surface dynamic per-instance/target secret keys (masked, never raw values).
    for (k, v) in secrets {
        let key = k.trim().to_ascii_lowercase();
        if !v.trim().is_empty()
            && (crate::hydration::is_dynamic_secret_key(&key)
                || soclens_core::multi_instance::parse_integration_instance_secret_key(&key)
                    .is_some())
            && !keys.iter().any(|existing| existing == &key)
        {
            let src = lookup_ci(secret_sources, &key)
                .unwrap_or("vault")
                .to_string();
            sources.insert(key.clone(), src);
            keys.push(key);
        }
    }
    for (k, src) in secret_sources {
        let key = k.trim().to_ascii_lowercase();
        if (crate::hydration::is_dynamic_secret_key(&key)
            || soclens_core::multi_instance::parse_integration_instance_secret_key(&key).is_some())
            && !keys.iter().any(|existing| existing == &key)
        {
            sources.insert(key.clone(), src.clone());
            keys.push(key);
        }
    }
    keys.sort();
    (keys, sources)
}

fn scrub_pam_key_targets(
    key: &str,
    pam_secrets: &mut HashMap<String, zeroize::Zeroizing<String>>,
    secret_sources: &mut HashMap<String, String>,
) {
    let mut targets = vec![key.trim().to_ascii_lowercase()];
    for alias in secret_key_aliases(key) {
        targets.push(alias.to_ascii_lowercase());
    }
    pam_secrets.retain(|pk, _| !targets.iter().any(|t| pk.trim().eq_ignore_ascii_case(t)));
    secret_sources
        .retain(|sk, v| !(v == "pam" && targets.iter().any(|t| sk.trim().eq_ignore_ascii_case(t))));
}

pub(crate) fn scrub_pam_maps_for_effective(
    eff: &crate::hydration::EffectiveProfileView,
    pam_secrets: &mut HashMap<String, zeroize::Zeroizing<String>>,
    secret_sources: &mut HashMap<String, String>,
) {
    for lk in &eff.locked_keys {
        let is_pam_ref = eff
            .values
            .iter()
            .find(|(vk, _)| vk.eq_ignore_ascii_case(lk))
            .is_some_and(|(_, v)| soclens_storage::admin_crypto::is_pam_reference(v));
        if !is_pam_ref {
            scrub_pam_key_targets(lk, pam_secrets, secret_sources);
        }
    }
    for (vk, vv) in &eff.values {
        if !soclens_storage::admin_crypto::is_pam_reference(vv.trim()) {
            scrub_pam_key_targets(vk, pam_secrets, secret_sources);
        }
    }
}

pub(crate) fn scrub_pam_maps_for_saved_keys(
    keys: &[String],
    db_rows: &[AdminControlledSettingRow],
    pam_secrets: &mut HashMap<String, zeroize::Zeroizing<String>>,
    secret_sources: &mut HashMap<String, String>,
) {
    for key in keys {
        let mut candidates = vec![key.trim().to_ascii_lowercase()];
        candidates.extend(
            secret_key_aliases(key)
                .into_iter()
                .map(str::to_ascii_lowercase),
        );
        let locked_pam = db_rows.iter().any(|r| {
            r.locked_for_analysts
                && soclens_storage::admin_crypto::is_pam_reference(r.value_text.trim())
                && candidates
                    .iter()
                    .any(|c| r.key.trim().eq_ignore_ascii_case(c))
        });
        if !locked_pam {
            scrub_pam_key_targets(key, pam_secrets, secret_sources);
        }
    }
}

pub(crate) fn scrub_pam_maps_for_locked_rows(
    db_rows: &[AdminControlledSettingRow],
    pam_secrets: &mut HashMap<String, zeroize::Zeroizing<String>>,
    secret_sources: &mut HashMap<String, String>,
) {
    for row in db_rows.iter().filter(|r| r.locked_for_analysts) {
        if !soclens_storage::admin_crypto::is_pam_reference(row.value_text.trim()) {
            scrub_pam_key_targets(&row.key, pam_secrets, secret_sources);
        }
    }
}

pub const SECRET_KEY_PAIRS: &[(&str, &str)] = &[
    ("splunk_token", "splunk_token"),
    ("splunk_password", "splunk_password"),
    ("s1_api_token", "s1_token"),
    ("rf_api_token", "rf_token"),
    ("rf_sandbox_token", "rf_sandbox_token"),
    ("rf_llm_api_key", "rf_llm_api_key"),
    ("ollama_api_key", "ollama_api_key"),
    ("openai_api_key", "openai_api_key"),
    ("gemini_api_key", "gemini_api_key"),
    ("anthropic_api_key", "anthropic_api_key"),
    ("ms_copilot_client_secret", "ms_copilot_client_secret"),
    ("ms_copilot_bearer_token", "ms_copilot_bearer_token"),
    (
        "ms_copilot_directline_secret",
        "ms_copilot_directline_secret",
    ),
    ("ms_copilot_token_endpoint", "ms_copilot_token_endpoint"),
    ("virustotal_api_key", "virustotal_api_key"),
    ("abuseipdb_api_key", "abuseipdb_api_key"),
    ("greynoise_api_key", "greynoise_api_key"),
    ("urlscan_api_key", "urlscan_api_key"),
    ("alienvault_otx_api_key", "alienvault_otx_api_key"),
    ("pulsedive_api_key", "pulsedive_api_key"),
    ("vault_token", "vault_token"),
    ("onepassword_token", "onepassword_token"),
    ("bitwarden_token", "bitwarden_token"),
    ("tss_access_token", "tss_access_token"),
    ("akeyless_token", "akeyless_token"),
    (
        "checkpoint_email_client_secret",
        "checkpoint_email_client_secret",
    ),
    ("knowbe4_phisher_api_token", "knowbe4_phisher_api_token"),
    ("knowbe4_kmsat_api_token", "knowbe4_kmsat_api_token"),
    ("abusech_auth_key", "abusech_auth_key"),
    ("servicenow_password", "servicenow_password"),
    ("servicenow_client_secret", "servicenow_client_secret"),
    ("xmatters_api_key", "xmatters_api_key"),
    ("xmatters_api_secret", "xmatters_api_secret"),
    ("xmatters_password", "xmatters_password"),
    ("xmatters_flow_trigger_url", "xmatters_flow_trigger_url"),
    ("slack_bot_token", "slack_bot_token"),
    ("slack_webhook_url", "slack_webhook_url"),
    ("wazuh_manager_password", "wazuh_manager_password"),
    ("wazuh_indexer_password", "wazuh_indexer_password"),
    ("elastic_api_key", "elastic_api_key"),
    ("elastic_password", "elastic_password"),
    ("opensearch_password", "opensearch_password"),
    ("opensearch_api_token", "opensearch_api_token"),
    ("misp_api_key", "misp_api_key"),
    ("opencti_api_token", "opencti_api_token"),
    ("dfir_iris_api_key", "dfir_iris_api_key"),
    ("jira_api_token", "jira_api_token"),
    ("okta_api_token", "okta_api_token"),
    ("cloudflare_api_token", "cloudflare_api_token"),
    ("github_token", "github_token"),
    ("crowdstrike_client_secret", "crowdstrike_client_secret"),
    ("ms_defender_client_secret", "ms_defender_client_secret"),
    ("ms_sentinel_client_secret", "ms_sentinel_client_secret"),
    ("cortex_xdr_api_key", "cortex_xdr_api_key"),
    ("wiz_client_secret", "wiz_client_secret"),
    ("tenable_access_key", "tenable_access_key"),
    ("tenable_secret_key", "tenable_secret_key"),
    ("proofpoint_tap_secret", "proofpoint_tap_secret"),
    ("grafana_api_token", "grafana_api_token"),
    ("grafana_password", "grafana_password"),
    ("teams_webhook_url", "teams_webhook_url"),
    ("teams_graph_access_token", "teams_graph_access_token"),
    ("salesforce_client_secret", "salesforce_client_secret"),
    ("salesforce_password", "salesforce_password"),
    ("salesforce_security_token", "salesforce_security_token"),
    ("salesforce_refresh_token", "salesforce_refresh_token"),
    ("salesforce_access_token", "salesforce_access_token"),
];
