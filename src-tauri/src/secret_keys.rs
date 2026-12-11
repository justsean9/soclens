//! Canonical mapping between internal `secrets` runtime keys and `SETTING_SPECS` keys,
//! plus locked-empty runtime field scrubbing helper.

use soclens_core::{AppPreferences, ConnectorSettings};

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
        "splunk_host" => settings.splunk_base_url.clear(),
        "ca_bundle" => settings.splunk_ca_bundle.clear(),
        "s1_console_url" => settings.s1_base_url.clear(),
        "rf_base_url" => settings.rf_base_url.clear(),
        "rf_llm_provider" => settings.llm_provider.clear(),
        "rf_llm_model" => settings.llm_model.clear(),
        "rf_llm_base_url" => settings.llm_base_url.clear(),
        "ms_copilot_auth_mode" => settings.copilot_transport.clear(),
        "ms_copilot_tenant_id" => settings.copilot_tenant_id.clear(),
        "ms_copilot_client_id" => settings.copilot_client_id.clear(),
        "secret_provider" => settings.pam_provider.clear(),
        "vault_url" | "onepassword_url" | "bitwarden_url" | "tss_url" | "akeyless_url" => {
            settings.pam_url.clear();
        }
        "soclens_timezone" => prefs.timezone = AppPreferences::default().timezone,
        "soclens_analyst_id" => prefs.manual_analyst_id = None,
        _ => {}
    }
}

pub const SECRET_KEY_PAIRS: &[(&str, &str)] = &[
    ("splunk_token", "splunk_token"),
    ("splunk_password", "splunk_password"),
    ("s1_api_token", "s1_token"),
    ("rf_api_token", "rf_token"),
    ("rf_sandbox_token", "rf_sandbox_token"),
    ("rf_llm_api_key", "rf_llm_api_key"),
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
];
