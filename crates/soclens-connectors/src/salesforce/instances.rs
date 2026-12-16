//! Multi-instance Salesforce metadata validation, canonicalization, and
//! origin-bound encrypted secret key resolution.

use super::models::{
    validate_salesforce_api_version, validate_salesforce_url, SalesforceAuthMode, SalesforceConfig,
    DEFAULT_INSTANCE_ID, DEFAULT_SALESFORCE_API_VERSION,
};
use crate::servicenow::is_forbidden_invisible_unicode;
use crate::ConnectorError;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::ConnectorSettings;
use std::collections::{HashMap, HashSet};

pub const MAX_SALESFORCE_INSTANCES: usize = 16;
const MAX_INSTANCES_JSON_BYTES: usize = 64 * 1024;
const MAX_JSON_SCAN_DEPTH: usize = 16;
pub const MAX_SF_NAME_LEN: usize = 128;
pub const MAX_SF_CLIENT_ID_LEN: usize = 256;
pub const MAX_SF_USERNAME_LEN: usize = 256;

/// Validate single-line Salesforce instance metadata text (`name`, `client_id`, `username`)
/// against control chars, invisible/BiDi Unicode, and unbounded lengths.
pub fn validate_salesforce_config_text(
    raw: &str,
    field: &str,
    max_len: usize,
) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed == "********" {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce {field} cannot use masked placeholder '********'."
        )));
    }
    if trimmed.chars().count() > max_len {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce {field} exceeds maximum length ({max_len})."
        )));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || is_forbidden_invisible_unicode(c))
    {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce {field} contains forbidden control or invisible Unicode characters."
        )));
    }
    if !trimmed.is_empty() && looks_like_inline_sf_secret(trimmed) {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce {field} must not embed raw credentials or tokens."
        )));
    }
    Ok(trimmed.to_string())
}

const FORBIDDEN_SECRET_JSON_KEYS: &[&str] = &[
    "clientsecret",
    "password",
    "passwd",
    "securitytoken",
    "refreshtoken",
    "accesstoken",
    "token",
    "secret",
    "authorization",
    "bearer",
    "cookie",
    "apikey",
    "privatekey",
];

fn default_true() -> bool {
    true
}

fn de_null_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SalesforceInstanceMeta {
    #[serde(default, deserialize_with = "de_null_string")]
    pub id: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub api_url: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub login_url: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub web_base_url: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub api_version: String,
    #[serde(default)]
    pub auth_mode: SalesforceAuthMode,
    #[serde(default, deserialize_with = "de_null_string")]
    pub client_id: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub username: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for SalesforceInstanceMeta {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            api_url: String::new(),
            login_url: String::new(),
            web_base_url: String::new(),
            api_version: DEFAULT_SALESFORCE_API_VERSION.to_string(),
            auth_mode: SalesforceAuthMode::OAuth2ClientCredentials,
            client_id: String::new(),
            username: String::new(),
            enabled: true,
        }
    }
}

pub fn validate_salesforce_instance_slug(raw: &str) -> Result<String, ConnectorError> {
    let slug = raw.trim().to_ascii_lowercase();
    if slug.is_empty() || slug.len() > 32 {
        return Err(ConnectorError::GuardBlocked(
            "Salesforce instance id must be 1..=32 lowercase alphanumeric/hyphen/underscore characters.".into(),
        ));
    }
    let bytes = slug.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(ConnectorError::GuardBlocked(format!(
            "Invalid Salesforce instance id '{slug}'."
        )));
    }
    Ok(slug)
}

pub fn sf_instance_secret_key(instance_id: &str, field: &str) -> String {
    let id = instance_id.trim().to_ascii_lowercase();
    if id.is_empty() || id == DEFAULT_INSTANCE_ID {
        format!("salesforce_{field}")
    } else {
        format!("salesforce_instance_{id}_{field}")
    }
}

/// Parse a Salesforce secret setting key into `(instance_id, field_name)`.
pub fn parse_salesforce_instance_secret_key(key: &str) -> Option<(String, &'static str)> {
    let lower = key.trim().to_ascii_lowercase();
    for field in [
        "client_secret",
        "security_token",
        "refresh_token",
        "access_token",
        "password",
    ] {
        if lower == format!("salesforce_{field}") {
            return Some((DEFAULT_INSTANCE_ID.to_string(), field));
        }
    }
    let rest = lower.strip_prefix("salesforce_instance_")?;
    for (suffix, field) in [
        ("_client_secret", "client_secret"),
        ("_security_token", "security_token"),
        ("_refresh_token", "refresh_token"),
        ("_access_token", "access_token"),
        ("_password", "password"),
    ] {
        if let Some(slug) = rest.strip_suffix(suffix) {
            if validate_salesforce_instance_slug(slug).is_ok() && slug != DEFAULT_INSTANCE_ID {
                return Some((slug.to_string(), field));
            }
        }
    }
    None
}

fn looks_like_inline_sf_secret(trimmed: &str) -> bool {
    if redact_secrets(trimmed) != trimmed {
        return true;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("bearer ") || low.starts_with("basic ") {
        return true;
    }
    // Check prefix-separated tokens as well, preventing `"Sandbox 00D...!tok"` smuggling.
    for tok in trimmed.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'')) {
        if let Some((org, rest)) = tok.split_once('!') {
            if org.starts_with("00D")
                && (15..=18).contains(&org.len())
                && org.bytes().all(|b| b.is_ascii_alphanumeric())
                && rest.len() >= 8
            {
                return true;
            }
        }
    }
    false
}

fn scan_for_forbidden_secrets(val: &Value, depth: usize) -> Result<(), ConnectorError> {
    if depth > MAX_JSON_SCAN_DEPTH {
        return Err(ConnectorError::GuardBlocked(
            "Salesforce instances JSON exceeds maximum nesting depth.".into(),
        ));
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let norm: String = k
                    .trim()
                    .to_ascii_lowercase()
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .collect();
                if FORBIDDEN_SECRET_JSON_KEYS.contains(&norm.as_str()) {
                    return Err(ConnectorError::GuardBlocked(format!(
                        "Salesforce instances JSON must not contain raw secret field '{k}'; store credentials in the encrypted secret store."
                    )));
                }
                scan_for_forbidden_secrets(v, depth + 1)?;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                scan_for_forbidden_secrets(item, depth + 1)?;
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() && looks_like_inline_sf_secret(trimmed) {
                return Err(ConnectorError::GuardBlocked(
                    "Salesforce instances JSON must not embed raw credentials or tokens.".into(),
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn validate_salesforce_instances_json(
    raw: &str,
) -> Result<Vec<SalesforceInstanceMeta>, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.len() > MAX_INSTANCES_JSON_BYTES {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce instances JSON exceeds {MAX_INSTANCES_JSON_BYTES} byte cap."
        )));
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!(
            "Invalid Salesforce instances JSON: {e}"
        )))
    })?;
    if !val.is_array() {
        return Err(ConnectorError::GuardBlocked(
            "Salesforce instances JSON must be a JSON array.".into(),
        ));
    }
    scan_for_forbidden_secrets(&val, 0)?;
    let parsed: Vec<SalesforceInstanceMeta> = serde_json::from_value(val).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!(
            "Invalid Salesforce instance metadata: {e}"
        )))
    })?;
    if parsed.len() > MAX_SALESFORCE_INSTANCES {
        return Err(ConnectorError::GuardBlocked(format!(
            "Too many Salesforce instances (max {MAX_SALESFORCE_INSTANCES})."
        )));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(parsed.len());
    for mut meta in parsed {
        let slug = validate_salesforce_instance_slug(&meta.id)?;
        if slug == DEFAULT_INSTANCE_ID {
            return Err(ConnectorError::GuardBlocked(
                "Additional Salesforce instances cannot reuse reserved id 'primary'.".into(),
            ));
        }
        if !seen.insert(slug.clone()) {
            return Err(ConnectorError::GuardBlocked(format!(
                "Duplicate Salesforce instance id '{slug}'."
            )));
        }
        meta.id = slug;
        meta.name = if meta.name.trim().is_empty() {
            meta.id.clone()
        } else {
            validate_salesforce_config_text(&meta.name, "instance name", MAX_SF_NAME_LEN)?
        };
        meta.api_url = validate_salesforce_url(&meta.api_url, "API URL", false)?;
        if !meta.login_url.trim().is_empty() {
            meta.login_url = validate_salesforce_url(&meta.login_url, "OAuth login URL", false)?;
        }
        if !meta.web_base_url.trim().is_empty() {
            meta.web_base_url =
                validate_salesforce_url(&meta.web_base_url, "Lightning web base URL", false)?;
        }
        meta.api_version = validate_salesforce_api_version(&meta.api_version)?;
        meta.client_id =
            validate_salesforce_config_text(&meta.client_id, "client_id", MAX_SF_CLIENT_ID_LEN)?;
        meta.username =
            validate_salesforce_config_text(&meta.username, "username", MAX_SF_USERNAME_LEN)?;
        out.push(meta);
    }
    Ok(out)
}

pub fn canonicalize_salesforce_instances_json(raw: &str) -> Result<String, ConnectorError> {
    let items = validate_salesforce_instances_json(raw)?;
    if items.is_empty() {
        return Ok(String::new());
    }
    serde_json::to_string(&items).map_err(|e| ConnectorError::Http(e.to_string()))
}

fn cf(settings: &ConnectorSettings, key: &str) -> String {
    settings
        .custom_fields
        .get(key)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn sec(secrets: &HashMap<String, String>, key: &str) -> String {
    secrets
        .get(key)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Resolve all enabled Salesforce instances (primary + additional) with origin-bound secrets.
pub fn resolve_salesforce_instances(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> Vec<SalesforceConfig> {
    let global_enabled_raw = cf(settings, "salesforce_enabled");
    if global_enabled_raw.eq_ignore_ascii_case("false") || global_enabled_raw == "0" {
        return Vec::new();
    }
    let ca_bundle = {
        let s = cf(settings, "ca_bundle");
        if !s.is_empty() {
            Some(s)
        } else {
            let fallback = settings.splunk_ca_bundle.trim();
            if !fallback.is_empty() {
                Some(fallback.to_string())
            } else {
                let sf = cf(settings, "salesforce_ca_bundle");
                (!sf.is_empty()).then_some(sf)
            }
        }
    };
    let https_proxy = {
        let s = cf(settings, "https_proxy");
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    };
    let mut out = Vec::new();

    let primary_url = cf(settings, "salesforce_api_url");
    if !primary_url.is_empty() {
        let name = {
            let n = cf(settings, "salesforce_name");
            if n.is_empty() {
                "Primary Salesforce".to_string()
            } else {
                n
            }
        };
        let api_version = {
            let v = cf(settings, "salesforce_api_version");
            if v.is_empty() {
                DEFAULT_SALESFORCE_API_VERSION.to_string()
            } else {
                v
            }
        };
        out.push(SalesforceConfig {
            instance_id: DEFAULT_INSTANCE_ID.to_string(),
            name,
            api_url: primary_url,
            login_url: cf(settings, "salesforce_login_url"),
            web_base_url: cf(settings, "salesforce_web_base_url"),
            api_version,
            auth_mode: SalesforceAuthMode::from_str_lossy(&cf(settings, "salesforce_auth_mode")),
            client_id: cf(settings, "salesforce_client_id"),
            client_secret: sec(
                secrets,
                &sf_instance_secret_key(DEFAULT_INSTANCE_ID, "client_secret"),
            ),
            username: cf(settings, "salesforce_username"),
            password: sec(
                secrets,
                &sf_instance_secret_key(DEFAULT_INSTANCE_ID, "password"),
            ),
            security_token: sec(
                secrets,
                &sf_instance_secret_key(DEFAULT_INSTANCE_ID, "security_token"),
            ),
            refresh_token: sec(
                secrets,
                &sf_instance_secret_key(DEFAULT_INSTANCE_ID, "refresh_token"),
            ),
            access_token: sec(
                secrets,
                &sf_instance_secret_key(DEFAULT_INSTANCE_ID, "access_token"),
            ),
            verify_ssl: settings.effective_verify_ssl(),
            ca_bundle: ca_bundle.clone(),
            https_proxy: https_proxy.clone(),
            timeout_secs: 30,
            allow_loopback_http: false,
            enabled: true,
        });
    }

    let extra_raw = cf(settings, "salesforce_instances_json");
    for meta in validate_salesforce_instances_json(&extra_raw).unwrap_or_default() {
        if !meta.enabled {
            continue;
        }
        out.push(SalesforceConfig {
            instance_id: meta.id.clone(),
            name: meta.name,
            api_url: meta.api_url,
            login_url: meta.login_url,
            web_base_url: meta.web_base_url,
            api_version: meta.api_version,
            auth_mode: meta.auth_mode,
            client_id: meta.client_id,
            client_secret: sec(secrets, &sf_instance_secret_key(&meta.id, "client_secret")),
            username: meta.username,
            password: sec(secrets, &sf_instance_secret_key(&meta.id, "password")),
            security_token: sec(secrets, &sf_instance_secret_key(&meta.id, "security_token")),
            refresh_token: sec(secrets, &sf_instance_secret_key(&meta.id, "refresh_token")),
            access_token: sec(secrets, &sf_instance_secret_key(&meta.id, "access_token")),
            verify_ssl: settings.effective_verify_ssl(),
            ca_bundle: ca_bundle.clone(),
            https_proxy: https_proxy.clone(),
            timeout_secs: 30,
            allow_loopback_http: false,
            enabled: true,
        });
    }
    out
}
