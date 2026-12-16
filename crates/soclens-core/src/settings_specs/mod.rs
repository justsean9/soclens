#[cfg(test)]
mod settings_specs_tests;
mod specs_commercial;
mod specs_core;
mod specs_grafana;
mod specs_integrations;
mod specs_notifications;
mod specs_platform;
mod specs_salesforce;
mod specs_webhooks;

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const SETTING_SCOPE_PERSONAL: &str = "personal";
pub const SETTING_SCOPE_WORKSPACE: &str = "workspace";
pub const SETTING_SCOPE_ADMIN: &str = "admin";

fn default_setting_scope() -> String {
    SETTING_SCOPE_ADMIN.to_string()
}

/// Return `true` when `key` governs database connectivity, RBAC allowlists,
/// tenant scoping, or AI learning policy and therefore requires administrator privilege.
pub fn is_privileged_setting_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if lower.starts_with("auto_") && lower.ends_with("_learning_enabled") {
        return true;
    }
    if crate::integrations::is_integration_enabled_key(&lower) {
        return true;
    }
    if is_allow_insecure_certs_key(&lower) || is_verify_ssl_setting_key(&lower) {
        return true;
    }
    matches!(
        lower.as_str(),
        "db_host"
            | "db_port"
            | "db_name"
            | "db_user"
            | "db_password"
            | "idle_auto_lock_minutes"
            | "splunk_es_tenant_field"
            | "splunk_es_tenant_aliases"
            | "soclens_tenant_field"
            | "soclens_admin_analysts"
            | "soclens_tier2_analysts"
            | "rf_llm_base_url"
            | "llm_base_url"
            | "openai_base_url"
            | "anthropic_base_url"
            | "gemini_base_url"
            | "ollama_base_url"
            | "ms_copilot_directline_url"
            | "ms_copilot_d2e_url"
            | "ms_copilot_graph_base_url"
            | "ai_task_routing"
            | "ai_task_routing_json"
            | "llm_bypass_proxy"
            | "triage_fast_model"
            | "chat_tool_model"
            | "reasoning_lead_model"
            | "learn_model"
            | "verifier_report_model"
            | "embedding_model"
            | "failover_chain"
            | "non_tool_models"
            | "swarm_max_concurrent_workers"
            | "learning_mode"
            | "max_tool_steps"
            | "kill_switch_engaged"
            | "ai_kill_switch_active"
            | "disabled_tools"
            | "webhook_rules_json"
            | "protected_blocklist_cidrs"
            | "protected_email_domains"
            | "max_ip_block_duration_days"
            | "wazuh_allowed_active_response_commands"
            | "notification_routing_rules_json"
            | "loki_allow_loopback_http"
            | "lock_provider_field_mappings"
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingCategoryInfo {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, Copy)]
pub struct SettingSpec {
    pub key: &'static str,
    pub category: &'static str,
    pub label: &'static str,
    pub secret: bool,
    pub value_type: &'static str,
    pub default_val: &'static str,
    pub description: &'static str,
    pub choices: &'static [&'static str],
    pub scope: &'static str,
}

impl SettingSpec {
    pub const fn with_scope(mut self, scope: &'static str) -> Self {
        self.scope = scope;
        self
    }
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
    #[serde(default = "default_setting_scope")]
    pub scope: String,
    #[serde(default)]
    pub privileged: bool,
}

pub const SETTING_CATEGORIES: &[(&str, &str)] = &[
    // Core SOC platforms & runtime categories
    ("recorded_future", "Recorded Future API"),
    ("splunk", "Splunk & Splunk ES"),
    ("sentinelone", "SentinelOne EDR"),
    ("checkpoint_email", "Check Point Harmony Email"),
    ("knowbe4", "KnowBe4 PhishER / KMSAT"),
    // Full-featured company trio
    ("servicenow", "ServiceNow ITSM / SecOps SIR"),
    ("salesforce", "Salesforce Service Cloud"),
    ("xmatters", "Everbridge xMatters"),
    ("webhooks", "Outbound Webhooks & Notifications"),
    ("slack", "Slack (Webhooks & Bot API)"),
    ("teams", "Microsoft Teams (Outbound Notifications)"),
    // Free-testable Top-25 integrations
    ("wazuh", "Wazuh SIEM / XDR"),
    ("elastic_security", "Elastic Security"),
    ("opensearch_siem", "OpenSearch Security Analytics"),
    ("misp", "MISP Threat Sharing"),
    ("opencti", "OpenCTI Threat Intelligence"),
    ("dfir_iris", "DFIR-IRIS Incident Response"),
    ("jira_cloud", "Jira Cloud"),
    ("okta", "Okta Identity"),
    ("cloudflare", "Cloudflare WAF / Edge"),
    ("github_security", "GitHub Security (GHAS)"),
    ("grafana", "Grafana (Alerting, Loki & Prometheus)"),
    // Commercial Top-25 integrations
    ("crowdstrike", "CrowdStrike Falcon"),
    ("ms_defender_xdr", "Microsoft Defender XDR"),
    ("ms_sentinel", "Microsoft Sentinel"),
    ("cortex_xdr", "Palo Alto Cortex XDR"),
    ("wiz", "Wiz CNAPP"),
    ("tenable_vm", "Tenable Vulnerability Management"),
    ("proofpoint_tap", "Proofpoint TAP"),
    // Platform services
    ("ai", "AI & LLM Settings"),
    ("secret_manager", "Secret Manager (PAM / Vault)"),
    ("osint", "OSINT Enrichment APIs"),
    ("database", "Database & Storage"),
    ("network", "Network, SSL & Proxy"),
    ("workspace", "Workspace & Tool Defaults"),
];

pub(super) const BOOL_CHOICES: &[&str] = &["true", "false"];

pub const TLS_VERIFICATION_REQUIRED_MSG: &str = "Disabling TLS certificate verification (`verify_ssl = false`) is not permitted. Keep TLS verification enabled and configure a custom PEM CA bundle (`ca_bundle`) for internal or self-signed PKI.";

pub fn is_verify_ssl_setting_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    lower == "verify_ssl" || lower.ends_with("_verify_ssl")
}

pub fn is_allow_insecure_certs_key(key: &str) -> bool {
    key.trim().eq_ignore_ascii_case("allow_insecure_certs")
}

pub fn is_allowed_verify_ssl_value(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("true")
        || trimmed.eq_ignore_ascii_case("false")
        || trimmed == "1"
        || trimmed == "0"
}

pub fn validate_verify_ssl_setting_value(key: &str, val: &str) -> Result<(), String> {
    if is_verify_ssl_setting_key(key) && !is_allowed_verify_ssl_value(val) {
        return Err(format!(
            "Invalid boolean value `{}` for TLS verification setting `{}`. Expected `true`, `false`, `1`, `0`, or empty.",
            val.trim(),
            key.trim()
        ));
    }
    Ok(())
}

pub fn validate_allow_insecure_certs_value(key: &str, val: &str) -> Result<(), String> {
    if is_allow_insecure_certs_key(key) && !is_allowed_verify_ssl_value(val) {
        return Err(format!(
            "Invalid boolean value `{}` for `{}`. Expected `true`, `false`, `1`, `0`, or empty.",
            val.trim(),
            key.trim()
        ));
    }
    Ok(())
}

pub(super) const fn text(
    key: &'static str,
    category: &'static str,
    label: &'static str,
    default_val: &'static str,
    description: &'static str,
) -> SettingSpec {
    SettingSpec {
        key,
        category,
        label,
        secret: false,
        value_type: "str",
        default_val,
        description,
        choices: &[],
        scope: SETTING_SCOPE_ADMIN,
    }
}

pub(super) const fn url(
    key: &'static str,
    category: &'static str,
    label: &'static str,
    default_val: &'static str,
    description: &'static str,
) -> SettingSpec {
    SettingSpec {
        value_type: "url",
        ..text(key, category, label, default_val, description)
    }
}

pub(super) const fn secret(
    key: &'static str,
    category: &'static str,
    label: &'static str,
    description: &'static str,
) -> SettingSpec {
    SettingSpec {
        secret: true,
        value_type: "secret",
        ..text(key, category, label, "", description)
    }
}

pub(super) const fn flag(
    key: &'static str,
    category: &'static str,
    label: &'static str,
    default_val: &'static str,
    description: &'static str,
) -> SettingSpec {
    SettingSpec {
        value_type: "bool",
        choices: BOOL_CHOICES,
        ..text(key, category, label, default_val, description)
    }
}

pub(super) const fn verify_ssl(
    key: &'static str,
    category: &'static str,
    label: &'static str,
) -> SettingSpec {
    SettingSpec {
        choices: BOOL_CHOICES,
        ..flag(
            key,
            category,
            label,
            "true",
            "Verify TLS certificates for outbound HTTPS calls (controlled globally via Network -> Allow Insecure TLS Certificates; defaults to verified).",
        )
    }
}

pub(super) const fn enabled_flag(
    key: &'static str,
    category: &'static str,
    label: &'static str,
) -> SettingSpec {
    flag(
        key,
        category,
        label,
        "false",
        "Enable this integration, its settings, connector sync, and read-only AI tools.",
    )
}

pub(super) const fn instances_json(
    key: &'static str,
    category: &'static str,
    label: &'static str,
) -> SettingSpec {
    text(
        key,
        category,
        label,
        "",
        "Non-secret JSON array of additional named instances; credentials are stored separately in the encrypted secret vault.",
    )
}

pub(super) const fn choice(
    key: &'static str,
    category: &'static str,
    label: &'static str,
    default_val: &'static str,
    description: &'static str,
    choices: &'static [&'static str],
) -> SettingSpec {
    SettingSpec {
        value_type: "choice",
        choices,
        ..text(key, category, label, default_val, description)
    }
}

const TOTAL_SETTING_SPECS: usize = specs_core::CORE_SETTING_SPECS.len()
    + specs_platform::PLATFORM_SETTING_SPECS.len()
    + specs_integrations::INTEGRATION_SETTING_SPECS.len()
    + specs_grafana::GRAFANA_SETTING_SPECS.len()
    + specs_salesforce::SALESFORCE_SETTING_SPECS.len()
    + specs_webhooks::WEBHOOK_SETTING_SPECS.len()
    + specs_notifications::NOTIFICATION_SETTING_SPECS.len()
    + specs_commercial::COMMERCIAL_SETTING_SPECS.len();

const fn copy_slice<const N: usize>(
    mut dst: [SettingSpec; N],
    src: &[SettingSpec],
    offset: usize,
) -> [SettingSpec; N] {
    let mut i = 0;
    while i < src.len() {
        dst[offset + i] = src[i];
        i += 1;
    }
    dst
}

const fn build_all_setting_specs() -> [SettingSpec; TOTAL_SETTING_SPECS] {
    let mut out = [specs_core::CORE_SETTING_SPECS[0]; TOTAL_SETTING_SPECS];
    let mut off = 0;
    out = copy_slice(out, specs_core::CORE_SETTING_SPECS, off);
    off += specs_core::CORE_SETTING_SPECS.len();
    out = copy_slice(out, specs_platform::PLATFORM_SETTING_SPECS, off);
    off += specs_platform::PLATFORM_SETTING_SPECS.len();
    out = copy_slice(out, specs_integrations::INTEGRATION_SETTING_SPECS, off);
    off += specs_integrations::INTEGRATION_SETTING_SPECS.len();
    out = copy_slice(out, specs_grafana::GRAFANA_SETTING_SPECS, off);
    off += specs_grafana::GRAFANA_SETTING_SPECS.len();
    out = copy_slice(out, specs_salesforce::SALESFORCE_SETTING_SPECS, off);
    off += specs_salesforce::SALESFORCE_SETTING_SPECS.len();
    out = copy_slice(out, specs_webhooks::WEBHOOK_SETTING_SPECS, off);
    off += specs_webhooks::WEBHOOK_SETTING_SPECS.len();
    out = copy_slice(out, specs_notifications::NOTIFICATION_SETTING_SPECS, off);
    off += specs_notifications::NOTIFICATION_SETTING_SPECS.len();
    copy_slice(out, specs_commercial::COMMERCIAL_SETTING_SPECS, off)
}

static ALL_SETTING_SPECS_BUF: [SettingSpec; TOTAL_SETTING_SPECS] = build_all_setting_specs();
pub static SETTING_SPECS: &[SettingSpec] = &ALL_SETTING_SPECS_BUF;

pub fn is_secret_setting_key(key: &str) -> bool {
    let low = key.trim().to_ascii_lowercase();
    if low == "token_expiry_warning_days" {
        return false;
    }
    if low == "postgres_url" {
        return true;
    }
    if low.starts_with("webhook_target_") && low.ends_with("_url") {
        return true;
    }
    if crate::multi_instance::parse_integration_instance_secret_key(&low).is_some() {
        return true;
    }
    if let Some(spec) = SETTING_SPECS
        .iter()
        .find(|s| s.key.eq_ignore_ascii_case(&low))
    {
        return spec.secret;
    }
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
        || low.contains("webhook_url")
    {
        return true;
    }
    low.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|seg| (seg.starts_with("auth") && !seg.starts_with("author")) || seg.ends_with("auth"))
}

fn find_scheme_sep(slice: &str) -> Option<(usize, usize)> {
    let bytes = slice.as_bytes();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        if &bytes[i..i + 3] == b"://" {
            return Some((i, 3));
        }
        if i + 9 <= bytes.len()
            && bytes[i] == b'%'
            && bytes[i + 1] == b'3'
            && bytes[i + 2].eq_ignore_ascii_case(&b'a')
            && bytes[i + 3] == b'%'
            && bytes[i + 4] == b'2'
            && bytes[i + 5].eq_ignore_ascii_case(&b'f')
            && bytes[i + 6] == b'%'
            && bytes[i + 7] == b'2'
            && bytes[i + 8].eq_ignore_ascii_case(&b'f')
        {
            return Some((i, 9));
        }
        i += 1;
    }
    None
}

fn starts_with_pct_query_param_key(after_pct_amp: &str) -> bool {
    let bytes = after_pct_amp.as_bytes();
    let mut i = 0;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-' | b'.'))
    {
        i += 1;
    }
    if !(i > 0
        && bytes[0].is_ascii_alphabetic()
        && i + 3 <= bytes.len()
        && bytes[i] == b'%'
        && bytes[i + 1] == b'3'
        && bytes[i + 2].eq_ignore_ascii_case(&b'd'))
    {
        return false;
    }
    let val_slice = &after_pct_amp[i + 3..];
    let val_end = val_slice
        .char_indices()
        .find(|&(_, c)| c.is_whitespace() || matches!(c, '&' | '"' | '\'' | '<' | '>'))
        .map_or(val_slice.len(), |(idx, _)| idx);
    let val = &val_slice[..val_end];
    let val_lc = val.to_ascii_lowercase();
    let after_at = val
        .split_once('@')
        .map(|(_, r)| r.to_ascii_lowercase())
        .or_else(|| val_lc.split_once("%40").map(|(_, r)| r.to_string()));
    if let Some(rest) = after_at {
        if rest
            .chars()
            .any(|c| matches!(c, '/' | '\\' | ':' | '?' | '#'))
            || rest.contains("%2f")
            || rest.contains("%5c")
            || rest.contains("%3a")
            || rest.contains("%3f")
            || rest.contains("%23")
        {
            return false;
        }
    }
    true
}

fn find_auth_end(after_scheme: &str, percent_encoded_scheme: bool, in_query: bool) -> usize {
    let bytes = after_scheme.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b'/' | b'\\' | b'?' | b'#') {
            return i;
        }
        if (percent_encoded_scheme || in_query)
            && bytes[i] == b'&'
            && crate::redaction::credentials::starts_with_query_param_key(&after_scheme[i + 1..])
            && (after_scheme[..i].contains('@')
                || crate::redaction::credentials::is_complete_authority_host_before_amp(
                    &after_scheme[..i],
                ))
        {
            return i;
        }
        if percent_encoded_scheme
            && i + 3 <= bytes.len()
            && bytes[i] == b'%'
            && ((bytes[i + 1] == b'2' && bytes[i + 2].eq_ignore_ascii_case(&b'f'))
                || (bytes[i + 1] == b'2'
                    && bytes[i + 2] == b'6'
                    && starts_with_pct_query_param_key(&after_scheme[i + 3..])
                    && (after_scheme[..i].to_ascii_lowercase().contains("%40")
                        || crate::redaction::credentials::is_complete_authority_host_before_amp(
                            &after_scheme[..i],
                        )))
                || (bytes[i + 1] == b'3' && bytes[i + 2].eq_ignore_ascii_case(&b'f'))
                || (bytes[i + 1] == b'2' && bytes[i + 2] == b'3'))
        {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn rfind_at_delimiter(authority: &str) -> Option<(usize, usize)> {
    let bytes = authority.as_bytes();
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        if bytes[i] == b'@' {
            return Some((i, 1));
        }
        if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"%40" {
            return Some((i, 3));
        }
    }
    None
}

fn find_next_scheme_start(slice: &str) -> Option<usize> {
    let bytes = slice.as_bytes();
    let mut pos = 0;
    while let Some((rel, sep_len)) = find_scheme_sep(&slice[pos..]) {
        let sep = pos + rel;
        let mut start = sep;
        while start > pos {
            let b = bytes[start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                start -= 1;
            } else {
                break;
            }
        }
        while start < sep && !bytes[start].is_ascii_alphabetic() {
            start += 1;
        }
        if start < sep {
            return Some(start);
        }
        pos = sep + sep_len;
    }
    None
}

fn scrub_single_scheme_url(url: &str, preserve_redacted_user: bool, in_query: bool) -> String {
    if let Some((scheme_pos, sep_len)) = find_scheme_sep(url) {
        let mut after_start = scheme_pos + sep_len;
        let bytes = url.as_bytes();
        // Skip extra leading slashes/backslashes (literal or percent-encoded, e.g. `%3A%2F%2F%2F`).
        while after_start < bytes.len() {
            if matches!(bytes[after_start], b'/' | b'\\') {
                after_start += 1;
            } else if sep_len == 9
                && after_start + 3 <= bytes.len()
                && bytes[after_start] == b'%'
                && ((bytes[after_start + 1] == b'2'
                    && bytes[after_start + 2].eq_ignore_ascii_case(&b'f'))
                    || (bytes[after_start + 1] == b'5'
                        && bytes[after_start + 2].eq_ignore_ascii_case(&b'c')))
            {
                after_start += 3;
            } else {
                break;
            }
        }
        let after_scheme = &url[after_start..];
        let auth_end = find_auth_end(after_scheme, sep_len == 9, in_query);
        let authority = &after_scheme[..auth_end];
        if let Some((at_pos, at_len)) = rfind_at_delimiter(authority) {
            let userinfo = &authority[..at_pos];
            let already_redacted =
                crate::redaction::credentials::is_already_redacted_userinfo(userinfo);
            if preserve_redacted_user && already_redacted {
                return url.to_string();
            }
            let host_and_rest = &after_scheme[at_pos + at_len..];
            return format!(
                "{}[REDACTED]{}{host_and_rest}",
                &url[..after_start],
                &authority[at_pos..at_pos + at_len]
            );
        }
    }
    url.to_string()
}

fn redact_urls_in_text_inner(raw: &str, preserve_redacted_user: bool) -> String {
    if find_scheme_sep(raw).is_none() {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut cursor = 0;
    while let Some((rel, sep_len)) = find_scheme_sep(&raw[cursor..]) {
        let sep = cursor + rel;
        let mut scheme_start = sep;
        while scheme_start > cursor {
            let b = bytes[scheme_start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                scheme_start -= 1;
            } else {
                break;
            }
        }
        while scheme_start < sep && !bytes[scheme_start].is_ascii_alphabetic() {
            scheme_start += 1;
        }
        if scheme_start == sep {
            out.push_str(&raw[cursor..sep + sep_len]);
            cursor = sep + sep_len;
            continue;
        }
        let delim_end = raw[sep + sep_len..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
            .map(|r| sep + sep_len + r)
            .unwrap_or(raw.len());
        let next_scheme_end = find_next_scheme_start(&raw[sep + sep_len..delim_end])
            .map(|r| sep + sep_len + r)
            .unwrap_or(delim_end);
        let url_end = delim_end.min(next_scheme_end);
        let in_query = raw[..scheme_start]
            .chars()
            .rev()
            .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '<' | '>' | '{' | '}'))
            .any(|c| c == '?');
        out.push_str(&raw[cursor..scheme_start]);
        out.push_str(&scrub_single_scheme_url(
            &raw[scheme_start..url_end],
            preserve_redacted_user,
            in_query,
        ));
        cursor = url_end;
    }
    out.push_str(&raw[cursor..]);
    out
}

/// Scrub embedded `scheme://userinfo@` credentials across arbitrary text (handling multi-URL
/// lists, quotes/delimiters, bare `token@` userinfo, and nested query/fragment redirect URLs,
/// including percent-encoded `%3A%2F%2F` / `%40` delimiters).
pub fn redact_urls_in_text(raw: &str) -> String {
    redact_urls_in_text_inner(raw, true)
}

/// Redact embedded URL userinfo credentials (`user:pass@` or `token@`) while preserving
/// scheme, host, port, and path, and scrubbing any nested redirect URLs.
pub fn redact_url_userinfo(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((scheme_sep, _)) = find_scheme_sep(trimmed) {
        let auth_end = trimmed.find(['/', '?', '#']).unwrap_or(trimmed.len());
        if scheme_sep < auth_end {
            return redact_urls_in_text_inner(trimmed, false);
        }
        let authority = &trimmed[..auth_end];
        let scrubbed_lead = if let Some((at_pos, at_len)) = rfind_at_delimiter(authority) {
            format!(
                "[REDACTED]{}{}",
                &authority[at_pos..at_pos + at_len],
                &trimmed[at_pos + at_len..]
            )
        } else {
            trimmed.to_string()
        };
        return redact_urls_in_text_inner(&scrubbed_lead, false);
    }

    let auth_end = trimmed.find(['/', '?', '#']).unwrap_or(trimmed.len());
    let authority = &trimmed[..auth_end];
    if let Some((at_pos, at_len)) = rfind_at_delimiter(authority) {
        return format!(
            "[REDACTED]{}{}",
            &authority[at_pos..at_pos + at_len],
            &trimmed[at_pos + at_len..]
        );
    }
    trimmed.to_string()
}

pub fn setting_category_for_key(key: &str) -> &'static str {
    let trimmed = key.trim();
    if trimmed.eq_ignore_ascii_case("grafana_ca_bundle")
        || trimmed.eq_ignore_ascii_case("salesforce_ca_bundle")
        || trimmed.eq_ignore_ascii_case("splunk_ca_bundle")
    {
        return "network";
    }
    if let Some(spec) = SETTING_SPECS
        .iter()
        .find(|s| s.key.eq_ignore_ascii_case(trimmed))
    {
        return spec.category;
    }
    if let Some((integ, _, _)) =
        crate::multi_instance::parse_integration_instance_secret_key(trimmed)
    {
        if let Some(canonical) =
            crate::multi_instance::canonical_multi_instance_integration_id(&integ)
        {
            return canonical;
        }
    }
    "workspace"
}

/// Returns true when `key` is an allowlisted personal analyst profile or
/// integration identity mapping key (`profile_user_<id>` for exact IDs in
/// `INTEGRATION_REGISTRY`). Unknown `profile_user_*` keys fail closed.
pub fn is_personal_profile_mapping_key(key: &str) -> bool {
    let lc = key.trim().to_ascii_lowercase();
    if matches!(
        lc.as_str(),
        "display_name"
            | "analyst_email"
            | "note_signature"
            | "token_expiry_warning_days"
            | "rf_user_account"
            | "dfir_iris_user"
            | "opencti_user"
            | "elastic_user"
            | "misp_user"
            | "s1_user"
            | "grafana_user"
            | "s1_token"
            | "rf_token"
    ) {
        return true;
    }
    if let Some(id) = lc.strip_prefix("profile_user_") {
        return !id.is_empty()
            && crate::integrations::INTEGRATION_REGISTRY
                .iter()
                .any(|desc| desc.id == id);
    }
    false
}

pub fn setting_scope_for_key(key: &str) -> &'static str {
    let trimmed = key.trim();
    if is_privileged_setting_key(trimmed) {
        return SETTING_SCOPE_ADMIN;
    }
    if let Some(spec) = SETTING_SPECS
        .iter()
        .find(|s| s.key.eq_ignore_ascii_case(trimmed))
    {
        return spec.scope;
    }
    if let Some((_, _, canon_secret)) =
        crate::multi_instance::parse_integration_instance_secret_key(trimmed)
    {
        if let Some(spec) = SETTING_SPECS
            .iter()
            .find(|s| s.key.eq_ignore_ascii_case(&canon_secret))
        {
            return spec.scope;
        }
    }
    if is_personal_profile_mapping_key(trimmed) {
        SETTING_SCOPE_PERSONAL
    } else {
        SETTING_SCOPE_ADMIN
    }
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

fn canonical_str_map(map: &HashMap<String, String>) -> HashMap<String, &str> {
    let mut out: HashMap<String, &str> = HashMap::with_capacity(map.len());
    for (k, v) in map {
        let trim_k = k.trim();
        let lc = trim_k.to_ascii_lowercase();
        let val = v.trim();
        if !lc.is_empty() && !val.is_empty() && (!out.contains_key(&lc) || trim_k == lc) {
            out.insert(lc, val);
        }
    }
    out
}

fn canonical_key_set(keys: &HashSet<String>) -> HashSet<String> {
    keys.iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect()
}

pub fn sanitize_effective_settings(
    effective_map: &HashMap<String, String>,
    source_map: &HashMap<String, String>,
    locked_keys: &HashSet<String>,
    db_controlled_keys: &HashSet<String>,
    updated_by_map: &HashMap<String, String>,
) -> Vec<SanitizedSettingItem> {
    let empty_sensitive = HashSet::new();
    sanitize_effective_settings_with_sensitive(
        effective_map,
        source_map,
        locked_keys,
        db_controlled_keys,
        updated_by_map,
        &empty_sensitive,
    )
}

pub fn sanitize_effective_settings_with_sensitive(
    effective_map: &HashMap<String, String>,
    source_map: &HashMap<String, String>,
    locked_keys: &HashSet<String>,
    db_controlled_keys: &HashSet<String>,
    updated_by_map: &HashMap<String, String>,
    sensitive_keys: &HashSet<String>,
) -> Vec<SanitizedSettingItem> {
    let eff_lc = canonical_str_map(effective_map);
    let src_lc = canonical_str_map(source_map);
    let locked_lc = canonical_key_set(locked_keys);
    let db_ctrl_lc = canonical_key_set(db_controlled_keys);
    let upd_lc = canonical_str_map(updated_by_map);
    let sensitive_lc = canonical_key_set(sensitive_keys);

    SETTING_SPECS
        .iter()
        .map(|spec| {
            let raw = eff_lc.get(spec.key).copied().unwrap_or("");
            let configured = !raw.is_empty();
            let resolved_src = src_lc.get(spec.key).copied().unwrap_or("settings_file");
            let is_masked = spec.secret || sensitive_lc.contains(spec.key);
            let (value, source) = if configured {
                if is_masked {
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
            let privileged = is_privileged_setting_key(spec.key);
            SanitizedSettingItem {
                key: spec.key.to_string(),
                category: spec.category.to_string(),
                label: spec.label.to_string(),
                secret: spec.secret,
                value_type: spec.value_type.to_string(),
                value,
                configured,
                source,
                locked: locked_lc.contains(spec.key),
                db_controlled: db_ctrl_lc.contains(spec.key),
                updated_by: upd_lc.get(spec.key).map(|u| (*u).to_string()),
                description: spec.description.to_string(),
                choices: spec.choices.iter().map(|s| (*s).to_string()).collect(),
                scope: if privileged {
                    SETTING_SCOPE_ADMIN
                } else {
                    spec.scope
                }
                .to_string(),
                privileged,
            }
        })
        .collect()
}
