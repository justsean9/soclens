use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingCategoryInfo {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone)]
pub struct SettingSpec {
    pub key: &'static str,
    pub category: &'static str,
    pub label: &'static str,
    pub secret: bool,
    pub value_type: &'static str,
    pub default_val: &'static str,
    pub description: &'static str,
    pub choices: &'static [&'static str],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizedSettingItem {
    pub key: String,
    pub category: String,
    pub label: String,
    pub secret: bool,
    pub value_type: String,
    pub value: String,
    pub configured: bool,
    pub source: String,
    #[serde(default)]
    pub locked: bool,
    #[serde(default)]
    pub db_controlled: bool,
    #[serde(default)]
    pub updated_by: Option<String>,
    pub description: String,
    pub choices: Vec<String>,
}

pub const SETTING_CATEGORIES: &[(&str, &str)] = &[
    ("recorded_future", "Recorded Future API"),
    ("splunk", "Splunk & Splunk ES"),
    ("sentinelone", "SentinelOne EDR"),
    ("checkpoint_email", "Check Point Harmony Email"),
    ("knowbe4", "KnowBe4 PhishER / KMSAT"),
    ("ai", "AI & LLM Settings"),
    ("secret_manager", "Secret Manager (PAM / Vault)"),
    ("osint", "OSINT Enrichment APIs"),
    ("database", "Database & Storage"),
    ("network", "Network, SSL & Proxy"),
    ("workspace", "Workspace & Tool Defaults"),
];

const MS_COPILOT_D2E_URL_SETTING: &str = "ms_copilot_d2e_url";

pub const SETTING_SPECS: &[SettingSpec] = &[
    // Recorded Future
    SettingSpec { key: "rf_api_token", category: "recorded_future", label: "RF Core API Token", secret: true, value_type: "secret", default_val: "", description: "Primary Recorded Future API token (X-RFToken).", choices: &[] },
    SettingSpec { key: "rf_base_url", category: "recorded_future", label: "RF Core Base URL", secret: false, value_type: "url", default_val: "https://api.recordedfuture.com", description: "Base URL for Recorded Future Core REST APIs.", choices: &[] },
    SettingSpec { key: "rf_verify_ssl", category: "recorded_future", label: "RF SSL Verification", secret: false, value_type: "bool", default_val: "true", description: "Verify Recorded Future TLS certificates.", choices: &["true", "false"] },
    SettingSpec { key: "rf_sandbox_token", category: "recorded_future", label: "RF Sandbox Token", secret: true, value_type: "secret", default_val: "", description: "Optional Recorded Future Sandbox token.", choices: &[] },
    SettingSpec { key: "rf_sandbox_base_url", category: "recorded_future", label: "RF Sandbox Base URL", secret: false, value_type: "url", default_val: "", description: "Optional Recorded Future Sandbox API base URL.", choices: &[] },
    SettingSpec { key: "rf_asi_base_url", category: "recorded_future", label: "RF Attack Surface Base URL", secret: false, value_type: "url", default_val: "", description: "Optional Recorded Future Attack Surface Intelligence base URL.", choices: &[] },
    SettingSpec { key: "rf_pfi_base_url", category: "recorded_future", label: "RF Payment Fraud Base URL", secret: false, value_type: "url", default_val: "", description: "Optional Recorded Future Payment Fraud Intelligence base URL.", choices: &[] },
    SettingSpec { key: "rf_riskrecon_base_url", category: "recorded_future", label: "RF RiskRecon Base URL", secret: false, value_type: "url", default_val: "", description: "Optional Recorded Future RiskRecon API base URL.", choices: &[] },

    // Splunk & Splunk ES
    SettingSpec { key: "splunk_host", category: "splunk", label: "Splunk Management Host", secret: false, value_type: "url", default_val: "", description: "Splunk management API URL (default port 8089).", choices: &[] },
    SettingSpec { key: "splunk_token", category: "splunk", label: "Splunk Bearer Token", secret: true, value_type: "secret", default_val: "", description: "Preferred Splunk REST authentication token.", choices: &[] },
    SettingSpec { key: "splunk_username", category: "splunk", label: "Splunk Username", secret: false, value_type: "str", default_val: "", description: "Splunk username (used when Bearer token is not set).", choices: &[] },
    SettingSpec { key: "splunk_password", category: "splunk", label: "Splunk Password", secret: true, value_type: "secret", default_val: "", description: "Splunk password paired with Splunk Username.", choices: &[] },
    SettingSpec { key: "splunk_app", category: "splunk", label: "Splunk App Namespace", secret: false, value_type: "str", default_val: "SplunkEnterpriseSecuritySuite", description: "Target Splunk app context for saved searches.", choices: &[] },
    SettingSpec { key: "splunk_verify_ssl", category: "splunk", label: "Splunk SSL Verification", secret: false, value_type: "bool", default_val: "true", description: "Verify Splunk TLS certificates (true or false).", choices: &["true", "false"] },
    SettingSpec { key: "splunk_es_tenant_field", category: "splunk", label: "Splunk ES Tenant Field", secret: false, value_type: "str", default_val: "tenant_id", description: "Primary field name for tenant extraction on ES notables.", choices: &[] },
    SettingSpec { key: "splunk_es_tenant_aliases", category: "splunk", label: "Splunk ES Tenant Aliases", secret: false, value_type: "str", default_val: "org_id,client_code,customer_id", description: "Fallback tenant field aliases (CSV).", choices: &[] },

    // SentinelOne
    SettingSpec { key: "s1_console_url", category: "sentinelone", label: "SentinelOne Console URL", secret: false, value_type: "url", default_val: "", description: "SentinelOne management console URL.", choices: &[] },
    SettingSpec { key: "s1_api_token", category: "sentinelone", label: "SentinelOne API Token", secret: true, value_type: "secret", default_val: "", description: "SentinelOne API token.", choices: &[] },
    SettingSpec { key: "s1_verify_ssl", category: "sentinelone", label: "SentinelOne SSL Verification", secret: false, value_type: "bool", default_val: "true", description: "Verify SentinelOne TLS certificate.", choices: &["true", "false"] },

    // Check Point Harmony Email
    SettingSpec { key: "checkpoint_email_api_url", category: "checkpoint_email", label: "Check Point Harmony Email API URL", secret: false, value_type: "url", default_val: "", description: "Check Point Infinity Portal / Harmony Email API base URL.", choices: &[] },
    SettingSpec { key: "checkpoint_email_client_id", category: "checkpoint_email", label: "Check Point API Client ID", secret: false, value_type: "str", default_val: "", description: "Check Point Infinity Portal OAuth2 Client ID.", choices: &[] },
    SettingSpec { key: "checkpoint_email_client_secret", category: "checkpoint_email", label: "Check Point API Client Secret", secret: true, value_type: "secret", default_val: "", description: "Check Point Infinity Portal OAuth2 Client Secret.", choices: &[] },
    SettingSpec { key: "checkpoint_email_region", category: "checkpoint_email", label: "Check Point Cloud Region", secret: false, value_type: "choice", default_val: "us", description: "Check Point Harmony Email regional API gateway.", choices: &["us", "eu", "au", "ca", "uk", "ae", "in"] },
    SettingSpec { key: "checkpoint_email_enabled", category: "checkpoint_email", label: "Enable Check Point Email Polling", secret: false, value_type: "bool", default_val: "false", description: "Enable outbound alert polling and closeout writeback for Check Point Harmony Email.", choices: &["true", "false"] },
    SettingSpec { key: "auto_checkpoint_email_learning_enabled", category: "checkpoint_email", label: "Auto-Learn from Check Point Email", secret: false, value_type: "bool", default_val: "false", description: "Allow optional background SOC knowledge discovery from Check Point Harmony Email.", choices: &["true", "false"] },

    // KnowBe4 PhishER / KMSAT
    SettingSpec { key: "knowbe4_phisher_api_url", category: "knowbe4", label: "KnowBe4 PhishER GraphQL URL", secret: false, value_type: "url", default_val: "", description: "KnowBe4 PhishER GraphQL API endpoint URL.", choices: &[] },
    SettingSpec { key: "knowbe4_phisher_api_token", category: "knowbe4", label: "KnowBe4 PhishER API Token", secret: true, value_type: "secret", default_val: "", description: "KnowBe4 PhishER API bearer token.", choices: &[] },
    SettingSpec { key: "knowbe4_kmsat_api_url", category: "knowbe4", label: "KnowBe4 KMSAT Reporting URL", secret: false, value_type: "url", default_val: "", description: "KnowBe4 KMSAT Reporting API base URL.", choices: &[] },
    SettingSpec { key: "knowbe4_kmsat_api_token", category: "knowbe4", label: "KnowBe4 KMSAT API Token", secret: true, value_type: "secret", default_val: "", description: "KnowBe4 KMSAT Reporting API bearer token.", choices: &[] },
    SettingSpec { key: "knowbe4_enabled", category: "knowbe4", label: "Enable KnowBe4 Polling", secret: false, value_type: "bool", default_val: "false", description: "Enable outbound alert polling and closeout writeback for KnowBe4 PhishER / KMSAT.", choices: &["true", "false"] },
    SettingSpec { key: "auto_knowbe4_learning_enabled", category: "knowbe4", label: "Auto-Learn from KnowBe4", secret: false, value_type: "bool", default_val: "false", description: "Allow optional background SOC knowledge discovery from KnowBe4 PhishER / KMSAT.", choices: &["true", "false"] },

    // AI & LLM
    SettingSpec { key: "rf_llm_provider", category: "ai", label: "Default AI Provider", secret: false, value_type: "choice", default_val: "", description: "Default AI provider for Threat Hunt & Queue Triage.", choices: &["", "ollama", "openai", "anthropic", "gemini", "m365_copilot", "copilot_studio", "copilot_directline", "security_copilot"] },
    SettingSpec { key: "rf_llm_model", category: "ai", label: "Default AI / LLM Model", secret: false, value_type: "str", default_val: "", description: "Default model (e.g. gemini-2.5-flash, gpt-4o-mini, claude-sonnet-4-20250514, llama3.1).", choices: &[] },
    SettingSpec { key: "rf_llm_reasoning_effort", category: "ai", label: "AI Reasoning Effort", secret: false, value_type: "choice", default_val: "", description: "Reasoning effort for supported OpenAI/reasoning models.", choices: &["", "low", "medium", "high"] },
    SettingSpec { key: "rf_llm_base_url", category: "ai", label: "Custom LLM Base URL", secret: false, value_type: "url", default_val: "", description: "Optional custom base URL for Ollama or OpenAI-compatible endpoints.", choices: &[] },
    SettingSpec { key: "rf_llm_api_key", category: "ai", label: "LLM API Key", secret: true, value_type: "secret", default_val: "", description: "API key for OpenAI / Anthropic / Gemini / compatible LLM endpoints.", choices: &[] },
    SettingSpec { key: "rf_llm_verify_ssl", category: "ai", label: "AI / LLM SSL Verification", secret: false, value_type: "choice", default_val: "", description: "Verify LLM TLS certificates (blank inherits global SSL setting).", choices: &["", "true", "false"] },
    SettingSpec { key: "gemini_api_key", category: "ai", label: "Google Gemini API Key", secret: true, value_type: "secret", default_val: "", description: "Google AI Studio / Gemini Developer API key.", choices: &[] },
    SettingSpec { key: "anthropic_api_key", category: "ai", label: "Anthropic API Key", secret: true, value_type: "secret", default_val: "", description: "Anthropic Claude API key.", choices: &[] },
    SettingSpec { key: "llm_visible_providers", category: "ai", label: "Visible AI Analyst Providers", secret: false, value_type: "str", default_val: "", description: "Comma-separated AI providers to display in AI Threat Hunt & Queue Triage (blank = all).", choices: &[] },
    SettingSpec { key: "ms_copilot_auth_mode", category: "ai", label: "MS Copilot Auth Mode", secret: false, value_type: "choice", default_val: "entra_device_code", description: "Microsoft Auth mode for Copilot transports.", choices: &["token", "entra_device_code", "entra_interactive", "entra_client_credentials"] },
    SettingSpec { key: "ms_copilot_tenant_id", category: "ai", label: "MS Entra ID Tenant ID", secret: false, value_type: "str", default_val: "", description: "Microsoft Entra ID Tenant GUID or domain.", choices: &[] },
    SettingSpec { key: "ms_copilot_client_id", category: "ai", label: "MS Entra ID Client ID", secret: false, value_type: "str", default_val: "", description: "Microsoft Entra ID App Registration Client ID.", choices: &[] },
    SettingSpec { key: "ms_copilot_client_secret", category: "ai", label: "MS Entra ID Client Secret", secret: true, value_type: "secret", default_val: "", description: "Optional Entra ID Client Secret.", choices: &[] },
    SettingSpec { key: "ms_copilot_graph_base_url", category: "ai", label: "MS Graph Base URL", secret: false, value_type: "url", default_val: "https://graph.microsoft.com/beta", description: "Microsoft Graph beta endpoint for M365 Copilot.", choices: &[] },
    SettingSpec { key: "ms_copilot_web_grounding", category: "ai", label: "M365 Copilot Web Grounding", secret: false, value_type: "bool", default_val: "true", description: "Enable web search grounding on M365 Copilot Chat turns.", choices: &["true", "false"] },
    SettingSpec { key: MS_COPILOT_D2E_URL_SETTING, category: "ai", label: "Copilot Studio Direct (D2E) URL", secret: false, value_type: "url", default_val: "", description: "Copilot Studio Direct-to-Engine Connection String URL.", choices: &[] },
    SettingSpec { key: "ms_copilot_environment_id", category: "ai", label: "Copilot Studio Environment ID", secret: false, value_type: "str", default_val: "", description: "Power Platform Environment GUID for Copilot Studio.", choices: &[] },
    SettingSpec { key: "ms_copilot_agent_schema", category: "ai", label: "Copilot Studio Agent Schema", secret: false, value_type: "str", default_val: "", description: "Copilot Studio Agent Schema Name.", choices: &[] },
    SettingSpec { key: "ms_copilot_directline_url", category: "ai", label: "Copilot Studio Direct Line URL", secret: false, value_type: "url", default_val: "https://directline.botframework.com/v3/directline", description: "Bot Framework Direct Line v3 base URL.", choices: &[] },
    SettingSpec { key: "ms_copilot_token_endpoint", category: "ai", label: "Copilot Studio Token Endpoint", secret: true, value_type: "secret", default_val: "", description: "Copilot Studio Mobile/Web Channel Token Endpoint URL.", choices: &[] },
    SettingSpec { key: "ms_copilot_directline_secret", category: "ai", label: "Copilot Studio Direct Line Secret", secret: true, value_type: "secret", default_val: "", description: "Copilot Studio Direct Line channel secret.", choices: &[] },
    SettingSpec { key: "ms_copilot_bearer_token", category: "ai", label: "MS Copilot Bearer Token", secret: true, value_type: "secret", default_val: "", description: "Direct OAuth bearer token for Microsoft Copilot transports.", choices: &[] },
    SettingSpec { key: "ms_security_copilot_workspace", category: "ai", label: "Security Copilot Workspace ID", secret: false, value_type: "str", default_val: "default", description: "Microsoft Security Copilot workspace identifier.", choices: &[] },

    // Secret Manager (PAM / Vault)
    SettingSpec { key: "secret_provider", category: "secret_manager", label: "Secret Store Provider", secret: false, value_type: "choice", default_val: "none", description: "Enterprise PAM / Vault provider.", choices: &["none", "hashicorp_vault", "onepassword_connect", "bitwarden", "secret_server", "akeyless"] },
    SettingSpec { key: "vault_url", category: "secret_manager", label: "HashiCorp Vault URL", secret: false, value_type: "url", default_val: "", description: "Vault server base URL.", choices: &[] },
    SettingSpec { key: "vault_token", category: "secret_manager", label: "HashiCorp Vault Token", secret: true, value_type: "secret", default_val: "", description: "Vault authentication token.", choices: &[] },
    SettingSpec { key: "onepassword_url", category: "secret_manager", label: "1Password Connect URL", secret: false, value_type: "url", default_val: "", description: "1Password Connect server URL.", choices: &[] },
    SettingSpec { key: "onepassword_token", category: "secret_manager", label: "1Password Connect Token", secret: true, value_type: "secret", default_val: "", description: "1Password Connect bearer token.", choices: &[] },
    SettingSpec { key: "bitwarden_url", category: "secret_manager", label: "Bitwarden Serve URL", secret: false, value_type: "url", default_val: "", description: "Bitwarden CLI serve URL.", choices: &[] },
    SettingSpec { key: "bitwarden_token", category: "secret_manager", label: "Bitwarden Token", secret: true, value_type: "secret", default_val: "", description: "Bitwarden bearer token.", choices: &[] },
    SettingSpec { key: "tss_url", category: "secret_manager", label: "Delinea Secret Server URL", secret: false, value_type: "url", default_val: "", description: "Secret Server URL.", choices: &[] },
    SettingSpec { key: "tss_access_token", category: "secret_manager", label: "Secret Server Access Token", secret: true, value_type: "secret", default_val: "", description: "Secret Server OAuth bearer token.", choices: &[] },
    SettingSpec { key: "akeyless_url", category: "secret_manager", label: "Akeyless Gateway URL", secret: false, value_type: "url", default_val: "", description: "Akeyless API URL.", choices: &[] },
    SettingSpec { key: "akeyless_token", category: "secret_manager", label: "Akeyless Token", secret: true, value_type: "secret", default_val: "", description: "Akeyless auth token.", choices: &[] },
    SettingSpec { key: "vault_secret_map", category: "secret_manager", label: "Vault Secret Mapping", secret: false, value_type: "str", default_val: "", description: "Comma-separated or JSON map of setting_key=path.", choices: &[] },

    // OSINT
    SettingSpec { key: "virustotal_api_key", category: "osint", label: "VirusTotal API Key", secret: true, value_type: "secret", default_val: "", description: "VirusTotal v3 API key.", choices: &[] },
    SettingSpec { key: "abuseipdb_api_key", category: "osint", label: "AbuseIPDB API Key", secret: true, value_type: "secret", default_val: "", description: "AbuseIPDB v2 API key.", choices: &[] },
    SettingSpec { key: "greynoise_api_key", category: "osint", label: "GreyNoise API Key", secret: true, value_type: "secret", default_val: "", description: "GreyNoise API key.", choices: &[] },
    SettingSpec { key: "urlscan_api_key", category: "osint", label: "URLScan.io API Key", secret: true, value_type: "secret", default_val: "", description: "URLScan.io API key.", choices: &[] },
    SettingSpec { key: "alienvault_otx_api_key", category: "osint", label: "AlienVault OTX API Key", secret: true, value_type: "secret", default_val: "", description: "AlienVault OTX API key.", choices: &[] },
    SettingSpec { key: "pulsedive_api_key", category: "osint", label: "Pulsedive API Key", secret: true, value_type: "secret", default_val: "", description: "Pulsedive API key.", choices: &[] },

    // Database & Storage
    SettingSpec { key: "db_backend", category: "database", label: "Database Backend", secret: false, value_type: "choice", default_val: "sqlite", description: "Local SQLite or shared Team PostgreSQL (LISTEN/NOTIFY).", choices: &["sqlite", "postgres"] },
    SettingSpec { key: "db_dsn", category: "database", label: "PostgreSQL DSN", secret: true, value_type: "secret", default_val: "", description: "PostgreSQL connection URI when db_backend=postgres.", choices: &[] },

    // Network
    SettingSpec { key: "verify_ssl", category: "network", label: "Global SSL Verification", secret: false, value_type: "bool", default_val: "true", description: "Default TLS verification for outbound connectors.", choices: &["true", "false"] },
    SettingSpec { key: "ca_bundle", category: "network", label: "Custom CA Bundle Path", secret: false, value_type: "str", default_val: "", description: "Path to enterprise PEM CA bundle.", choices: &[] },
    SettingSpec { key: "https_proxy", category: "network", label: "HTTPS Proxy URL", secret: false, value_type: "url", default_val: "", description: "Optional outbound HTTPS proxy.", choices: &[] },

    // Workspace
    SettingSpec { key: "soclens_timezone", category: "workspace", label: "Display Timezone", secret: false, value_type: "str", default_val: "America/New_York", description: "IANA timezone (e.g. America/New_York, UTC, local).", choices: &[] },
    SettingSpec { key: "soclens_analyst_id", category: "workspace", label: "Manual Analyst ID", secret: false, value_type: "str", default_val: "", description: "Optional analyst identity override (blank = OS auto-detect).", choices: &[] },
    SettingSpec { key: "soclens_default_table_fields", category: "workspace", label: "Sigma Default Table Fields", secret: false, value_type: "str", default_val: "_time,host,user,Image,CommandLine", description: "Default SPL | table fields for Sigma conversion.", choices: &[] },
    SettingSpec { key: "soclens_default_suppress_fields", category: "workspace", label: "Sigma Default Suppress Fields", secret: false, value_type: "str", default_val: "host,user", description: "Default ES notable suppression fields.", choices: &[] },
    SettingSpec { key: "soclens_tenant_field", category: "workspace", label: "Default Tenant Field", secret: false, value_type: "str", default_val: "", description: "Optional tenant field appended to Sigma SPL outputs.", choices: &[] },
];

pub fn is_secret_setting_key(key: &str) -> bool {
    let trimmed = key.trim();
    if let Some(spec) = SETTING_SPECS.iter().find(|s| s.key == trimmed) {
        return spec.secret;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.contains("secret")
        || low.contains("token")
        || low.contains("password")
        || low.contains("passphrase")
        || low.contains("api_key")
        || low.contains("apikey")
        || low.contains("private_key")
        || low.contains("bearer")
        || low.contains("cookie")
        || low.contains("credential")
        || low.contains("connection_string")
        || low.contains("dsn")
    {
        return true;
    }
    low.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|seg| (seg.starts_with("auth") && !seg.starts_with("author")) || seg.ends_with("auth"))
}

/// Redact embedded URL userinfo credentials (`user:pass@` or `token@`) while preserving
/// scheme, host, port, and path.
pub fn redact_url_userinfo(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(scheme_pos) = trimmed.find("://") {
        let after_scheme = &trimmed[scheme_pos + 3..];
        let auth_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            let host_and_rest = &after_scheme[at_pos + 1..];
            return format!("{}://[REDACTED]@{host_and_rest}", &trimmed[..scheme_pos]);
        }
        return trimmed.to_string();
    }

    let auth_end = trimmed.find(['/', '?', '#']).unwrap_or(trimmed.len());
    let authority = &trimmed[..auth_end];
    if let Some(at_pos) = authority.rfind('@') {
        return format!("[REDACTED]@{}", &trimmed[at_pos + 1..]);
    }
    trimmed.to_string()
}

pub fn setting_category_for_key(key: &str) -> &'static str {
    let trimmed = key.trim();
    if let Some(spec) = SETTING_SPECS.iter().find(|s| s.key == trimmed) {
        return spec.category;
    }
    "workspace"
}

pub fn sanitize_profile_settings(
    profile_map: &HashMap<String, String>,
) -> Vec<SanitizedSettingItem> {
    let empty_sources = HashMap::new();
    let empty_set = HashSet::new();
    let empty_actors = HashMap::new();
    sanitize_effective_settings(
        profile_map,
        &empty_sources,
        &empty_set,
        &empty_set,
        &empty_actors,
    )
}

pub fn sanitize_effective_settings(
    effective_map: &HashMap<String, String>,
    source_map: &HashMap<String, String>,
    locked_keys: &HashSet<String>,
    db_controlled_keys: &HashSet<String>,
    updated_by_map: &HashMap<String, String>,
) -> Vec<SanitizedSettingItem> {
    SETTING_SPECS
        .iter()
        .map(|spec| {
            let raw = effective_map.get(spec.key).map(|s| s.trim()).unwrap_or("");
            let configured = !raw.is_empty();
            let resolved_src = source_map
                .get(spec.key)
                .map(|s| s.as_str())
                .unwrap_or("settings_file");
            let (value, source) = if configured {
                if spec.secret {
                    ("********".to_string(), resolved_src.to_string())
                } else if spec.value_type == "url" || spec.key == "https_proxy" {
                    let sanitized_url = crate::redaction::redact_secrets(&redact_url_userinfo(raw));
                    (sanitized_url, resolved_src.to_string())
                } else {
                    (raw.to_string(), resolved_src.to_string())
                }
            } else if !spec.default_val.is_empty() {
                (spec.default_val.to_string(), "default".to_string())
            } else {
                (String::new(), "unset".to_string())
            };
            SanitizedSettingItem {
                key: spec.key.to_string(),
                category: spec.category.to_string(),
                label: spec.label.to_string(),
                secret: spec.secret,
                value_type: spec.value_type.to_string(),
                value,
                configured,
                source,
                locked: locked_keys.contains(spec.key),
                db_controlled: db_controlled_keys.contains(spec.key),
                updated_by: updated_by_map
                    .get(spec.key)
                    .filter(|u| !u.trim().is_empty())
                    .cloned(),
                description: spec.description.to_string(),
                choices: spec.choices.iter().map(|s| (*s).to_string()).collect(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splunk_verify_ssl_defaults_to_true() {
        let spec = SETTING_SPECS
            .iter()
            .find(|s| s.key == "splunk_verify_ssl")
            .expect("splunk_verify_ssl spec");
        assert_eq!(spec.default_val, "true");

        let sanitized = sanitize_profile_settings(&HashMap::new());
        let item = sanitized
            .into_iter()
            .find(|i| i.key == "splunk_verify_ssl")
            .expect("sanitized splunk_verify_ssl");
        assert_eq!(item.value, "true");
        assert_eq!(item.source, "default");
    }

    #[test]
    fn broadened_secret_key_detection_catches_sensitive_keys_without_false_positives() {
        for sensitive in [
            "session_cookie",
            "proxy_auth",
            "custom_auth_header",
            "oauth_payload",
            "service_credential",
            "tls_private_key",
            "custom_bearer",
            "vendor_apikey",
            "vendor_api_key",
            "redis_dsn",
            "db_dsn",
            "pg_connection_string",
            "rf_api_token",
            "vault_password",
            "master_passphrase",
            "client_secret",
        ] {
            assert!(
                is_secret_setting_key(sensitive),
                "expected '{sensitive}' to be classified as secret"
            );
        }

        for non_sensitive in [
            "ms_copilot_auth_mode",
            "checkpoint_email_client_id",
            "knowbe4_enabled",
            "splunk_host",
            "splunk_verify_ssl",
            "soclens_timezone",
            "rule_author",
            "certificate_authority",
        ] {
            assert!(
                !is_secret_setting_key(non_sensitive),
                "expected '{non_sensitive}' NOT to be classified as secret"
            );
        }
    }

    #[test]
    fn sanitize_redacts_proxy_and_url_userinfo_credentials() {
        let profile = HashMap::from([
            (
                "https_proxy".to_string(),
                "http://alice:SuperSecretProxy123@proxy.example.com:8080/egress".to_string(),
            ),
            (
                "splunk_host".to_string(),
                "https://svc:p@ss:word99@splunk.example.com:8089".to_string(),
            ),
            (
                "rf_base_url".to_string(),
                "https://api.recordedfuture.com".to_string(),
            ),
        ]);
        let sanitized = sanitize_profile_settings(&profile);
        let by_key: HashMap<String, SanitizedSettingItem> = sanitized
            .into_iter()
            .map(|item| (item.key.clone(), item))
            .collect();

        let proxy = &by_key["https_proxy"].value;
        assert_eq!(proxy, "http://[REDACTED]@proxy.example.com:8080/egress");
        assert!(!proxy.contains("SuperSecretProxy123"));
        assert!(!proxy.contains("alice"));

        let splunk = &by_key["splunk_host"].value;
        assert_eq!(splunk, "https://[REDACTED]@splunk.example.com:8089");
        assert!(!splunk.contains("p@ss:word99"));

        assert_eq!(
            by_key["rf_base_url"].value,
            "https://api.recordedfuture.com"
        );
        assert_eq!(
            redact_url_userinfo("user:secret@proxy.example.com:3128"),
            "[REDACTED]@proxy.example.com:3128"
        );
        assert_eq!(
            redact_url_userinfo("https://only_token_here@proxy.example.com:8443"),
            "https://[REDACTED]@proxy.example.com:8443"
        );
    }
}
