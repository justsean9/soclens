use crate::ConnectorError;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::redact_url_userinfo;
use soclens_core::ConnectorSettings;
use std::collections::{HashMap, HashSet};
use std::fmt;
use zeroize::Zeroize;

pub const MAX_WEBHOOK_TARGETS: usize = 24;
pub const MAX_CUSTOM_HEADERS: usize = 16;
pub const MAX_TEMPLATE_BYTES: usize = 32 * 1024;
pub const MAX_TARGETS_JSON_BYTES: usize = 128 * 1024;
pub const DEFAULT_SIGNATURE_HEADER: &str = "X-SOCLens-Signature";
pub const DEFAULT_TIMEOUT_SECS: u64 = 15;
pub const MAX_TIMEOUT_SECS: u64 = 60;
pub const MAX_RETRIES_CAP: u8 = 3;

const FORBIDDEN_HEADER_NAMES: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "proxy-authorization",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "authorization",
    "cookie",
];

const FORBIDDEN_SECRET_JSON_KEYS: &[&str] = &[
    "authtoken",
    "token",
    "password",
    "passwd",
    "secret",
    "signingsecret",
    "authorization",
    "bearer",
    "cookie",
    "apikey",
    "accesstoken",
    "clientsecret",
    "privatekey",
];

fn default_true() -> bool {
    true
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_max_retries() -> u8 {
    1
}

fn default_signature_header() -> String {
    DEFAULT_SIGNATURE_HEADER.to_string()
}

fn de_null_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

fn mask_secret(val: &str) -> &'static str {
    if val.is_empty() {
        ""
    } else {
        "[REDACTED]"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookTargetKind {
    #[default]
    Generic,
    XmattersFlow,
    XmattersRest,
}

impl WebhookTargetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Generic => "generic",
            Self::XmattersFlow => "xmatters_flow",
            Self::XmattersRest => "xmatters_rest",
        }
    }

    pub fn from_str_strict(raw: &str) -> Result<Self, ConnectorError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "generic" | "webhook" => Ok(Self::Generic),
            "xmatters_flow" | "xmatters" | "xmatters_trigger" => Ok(Self::XmattersFlow),
            "xmatters_rest" => Ok(Self::XmattersRest),
            other => Err(ConnectorError::GuardBlocked(format!(
                "Unsupported webhook target kind '{}'.",
                redact_secrets(other)
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookAuthMode {
    #[default]
    None,
    Bearer,
    Basic,
    ApiKeyHeader,
    SignedUrl,
}

impl WebhookAuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Bearer => "bearer",
            Self::Basic => "basic",
            Self::ApiKeyHeader => "api_key_header",
            Self::SignedUrl => "signed_url",
        }
    }

    pub fn from_str_strict(raw: &str) -> Result<Self, ConnectorError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "none" => Ok(Self::None),
            "bearer" => Ok(Self::Bearer),
            "basic" => Ok(Self::Basic),
            "api_key" | "api_key_header" => Ok(Self::ApiKeyHeader),
            "signed_url" => Ok(Self::SignedUrl),
            other => Err(ConnectorError::GuardBlocked(format!(
                "Unsupported webhook auth mode '{}'.",
                redact_secrets(other)
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum WebhookMethod {
    #[default]
    Post,
    Put,
}

impl WebhookMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Post => "POST",
            Self::Put => "PUT",
        }
    }

    pub fn from_str_strict(raw: &str) -> Result<Self, ConnectorError> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "" | "POST" => Ok(Self::Post),
            "PUT" => Ok(Self::Put),
            other => Err(ConnectorError::GuardBlocked(format!(
                "Unsupported webhook HTTP method '{}'; allowed: POST, PUT.",
                redact_secrets(other)
            ))),
        }
    }
}

/// Non-secret metadata persisted in `webhook_targets_json`.
/// All tokens, passwords, signing secrets, and signed trigger URLs live in the encrypted vault.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WebhookTargetMeta {
    #[serde(default, deserialize_with = "de_null_string")]
    pub id: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub name: String,
    #[serde(default)]
    pub kind: WebhookTargetKind,
    #[serde(default, deserialize_with = "de_null_string")]
    pub url: String,
    #[serde(default)]
    pub method: WebhookMethod,
    #[serde(default)]
    pub auth_mode: WebhookAuthMode,
    #[serde(default, deserialize_with = "de_null_string")]
    pub auth_header_name: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub username: String,
    #[serde(
        default = "default_signature_header",
        deserialize_with = "de_null_string"
    )]
    pub signature_header: String,
    #[serde(default)]
    pub custom_headers: Vec<(String, String)>,
    #[serde(default)]
    pub payload_template: Option<String>,
    #[serde(default, deserialize_with = "de_null_string")]
    pub default_recipients: String,
    #[serde(default)]
    pub allow_private_network: bool,
    #[serde(default)]
    pub allow_insecure_http: bool,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_max_retries")]
    pub max_retries: u8,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for WebhookTargetMeta {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            kind: WebhookTargetKind::Generic,
            url: String::new(),
            method: WebhookMethod::Post,
            auth_mode: WebhookAuthMode::None,
            auth_header_name: String::new(),
            username: String::new(),
            signature_header: default_signature_header(),
            custom_headers: Vec::new(),
            payload_template: None,
            default_recipients: String::new(),
            allow_private_network: false,
            allow_insecure_http: false,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_retries: 1,
            enabled: true,
        }
    }
}

/// Runtime target configuration with zeroized secret buffers and masked Debug formatting.
#[derive(Clone, Serialize, Deserialize)]
pub struct WebhookTargetConfig {
    pub id: String,
    pub name: String,
    pub kind: WebhookTargetKind,
    pub url: String,
    pub method: WebhookMethod,
    pub auth_mode: WebhookAuthMode,
    pub auth_header_name: String,
    pub auth_token: String,
    pub username: String,
    pub password: String,
    pub signing_secret: String,
    pub signature_header: String,
    pub custom_headers: Vec<(String, String)>,
    pub payload_template: Option<String>,
    pub default_recipients: Vec<String>,
    pub allow_private_network: bool,
    pub allow_insecure_http: bool,
    pub timeout_secs: u64,
    pub max_retries: u8,
    pub verify_ssl: bool,
    pub ca_bundle: Option<String>,
    pub https_proxy: Option<String>,
    pub enabled: bool,
}

impl Default for WebhookTargetConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            kind: WebhookTargetKind::Generic,
            url: String::new(),
            method: WebhookMethod::Post,
            auth_mode: WebhookAuthMode::None,
            auth_header_name: String::new(),
            auth_token: String::new(),
            username: String::new(),
            password: String::new(),
            signing_secret: String::new(),
            signature_header: default_signature_header(),
            custom_headers: Vec::new(),
            payload_template: None,
            default_recipients: Vec::new(),
            allow_private_network: false,
            allow_insecure_http: false,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_retries: 1,
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
            enabled: true,
        }
    }
}

impl Drop for WebhookTargetConfig {
    fn drop(&mut self) {
        self.auth_token.zeroize();
        self.password.zeroize();
        self.signing_secret.zeroize();
        if matches!(self.auth_mode, WebhookAuthMode::SignedUrl) {
            self.url.zeroize();
        }
    }
}

impl fmt::Debug for WebhookTargetConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let url_view = if matches!(self.auth_mode, WebhookAuthMode::SignedUrl) {
            mask_secret(&self.url).to_string()
        } else {
            redact_secrets(&self.url)
        };
        f.debug_struct("WebhookTargetConfig")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("url", &url_view)
            .field("method", &self.method)
            .field("auth_mode", &self.auth_mode)
            .field("auth_header_name", &self.auth_header_name)
            .field("auth_token", &mask_secret(&self.auth_token))
            .field("username", &self.username)
            .field("password", &mask_secret(&self.password))
            .field("signing_secret", &mask_secret(&self.signing_secret))
            .field("signature_header", &self.signature_header)
            .field("custom_headers_count", &self.custom_headers.len())
            .field("allow_private_network", &self.allow_private_network)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("timeout_secs", &self.timeout_secs)
            .field("max_retries", &self.max_retries)
            .field("verify_ssl", &self.verify_ssl)
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// Structured alert/investigation context rendered into outbound notification payloads.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NotificationContext {
    pub event_key: String,
    pub source: String,
    pub tenant: String,
    pub severity: String,
    pub title: String,
    pub entities: Vec<String>,
    pub summary: String,
    pub analyst: String,
    pub deep_link: String,
    pub recipients: Vec<String>,
    pub priority: Option<String>,
    pub verdict: Option<String>,
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WebhookDeliveryResult {
    pub ok: bool,
    pub target_id: String,
    pub target_name: String,
    pub status_code: u16,
    pub attempts: u8,
    pub signed: bool,
    pub signature_header: Option<String>,
    pub request_id: String,
    pub detail: String,
    pub payload_preview: String,
}

pub fn validate_webhook_target_slug(raw: &str) -> Result<String, ConnectorError> {
    let slug = raw.trim().to_ascii_lowercase();
    if slug.is_empty() || slug.len() > 32 {
        return Err(ConnectorError::GuardBlocked(
            "Webhook target id must be 1..=32 characters (lowercase alphanumeric, '-', '_')."
                .into(),
        ));
    }
    let bytes = slug.as_bytes();
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    let rest_ok = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_');
    if !first_ok || !rest_ok {
        return Err(ConnectorError::GuardBlocked(format!(
            "Invalid webhook target id '{}'.",
            redact_secrets(&slug)
        )));
    }
    Ok(slug)
}

pub fn webhook_target_auth_secret_key(id: &str) -> String {
    format!(
        "webhook_target_{}_auth_token",
        id.trim().to_ascii_lowercase()
    )
}

pub fn webhook_target_password_secret_key(id: &str) -> String {
    format!("webhook_target_{}_password", id.trim().to_ascii_lowercase())
}

pub fn webhook_target_signing_secret_key(id: &str) -> String {
    format!(
        "webhook_target_{}_signing_secret",
        id.trim().to_ascii_lowercase()
    )
}

pub fn webhook_target_url_secret_key(id: &str) -> String {
    format!("webhook_target_{}_url", id.trim().to_ascii_lowercase())
}

pub fn validate_header_name(name: &str, allow_auth_header: bool) -> Result<String, ConnectorError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(ConnectorError::GuardBlocked(
            "Header name must be 1..=128 characters.".into(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(ConnectorError::GuardBlocked(format!(
            "Invalid header name '{}'.",
            redact_secrets(trimmed)
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    let banned = FORBIDDEN_HEADER_NAMES
        .iter()
        .any(|b| *b == lower && !(allow_auth_header && *b == "authorization"));
    if banned {
        return Err(ConnectorError::GuardBlocked(format!(
            "Header '{}' is forbidden in webhook configuration.",
            redact_secrets(trimmed)
        )));
    }
    Ok(trimmed.to_string())
}

pub fn validate_custom_headers(
    headers: &[(String, String)],
) -> Result<Vec<(String, String)>, ConnectorError> {
    if headers.len() > MAX_CUSTOM_HEADERS {
        return Err(ConnectorError::GuardBlocked(format!(
            "Too many custom headers (max {MAX_CUSTOM_HEADERS})."
        )));
    }
    let mut out = Vec::with_capacity(headers.len());
    for (k, v) in headers {
        let clean_k = validate_header_name(k, false)?;
        let clean_v = v.trim();
        if clean_v.len() > 1024 || clean_v.chars().any(char::is_control) {
            return Err(ConnectorError::GuardBlocked(format!(
                "Invalid value for custom header '{clean_k}'."
            )));
        }
        if redact_secrets(clean_v) != clean_v {
            return Err(ConnectorError::GuardBlocked(format!(
                "Custom header '{clean_k}' appears to contain an inline secret; use auth_token instead."
            )));
        }
        out.push((clean_k, clean_v.to_string()));
    }
    Ok(out)
}

fn scan_json_for_forbidden_secret_keys(val: &Value, depth: usize) -> Result<(), ConnectorError> {
    if depth > 12 {
        return Err(ConnectorError::GuardBlocked(
            "webhook_targets_json exceeds maximum nesting depth.".into(),
        ));
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let norm: String = k
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                if FORBIDDEN_SECRET_JSON_KEYS.contains(&norm.as_str()) {
                    return Err(ConnectorError::GuardBlocked(format!(
                        "Inline secret field '{}' is forbidden in webhook_targets_json.",
                        redact_secrets(k)
                    )));
                }
                scan_json_for_forbidden_secret_keys(v, depth + 1)?;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                scan_json_for_forbidden_secret_keys(item, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn validate_webhook_targets_json(raw: &str) -> Result<Vec<WebhookTargetMeta>, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.len() > MAX_TARGETS_JSON_BYTES {
        return Err(ConnectorError::GuardBlocked(
            "webhook_targets_json exceeds 128 KiB limit.".into(),
        ));
    }
    let parsed_val: Value = serde_json::from_str(trimmed).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!(
            "Invalid webhook_targets_json: {e}"
        )))
    })?;
    scan_json_for_forbidden_secret_keys(&parsed_val, 0)?;
    let metas: Vec<WebhookTargetMeta> = serde_json::from_value(parsed_val).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!(
            "Invalid webhook target schema: {e}"
        )))
    })?;
    if metas.len() > MAX_WEBHOOK_TARGETS {
        return Err(ConnectorError::GuardBlocked(format!(
            "Too many webhook targets (max {MAX_WEBHOOK_TARGETS})."
        )));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(metas.len());
    for mut meta in metas {
        meta.id = validate_webhook_target_slug(&meta.id)?;
        if !seen.insert(meta.id.clone()) {
            return Err(ConnectorError::GuardBlocked(format!(
                "Duplicate webhook target id '{}'.",
                meta.id
            )));
        }
        if meta.name.trim().is_empty() {
            meta.name = meta.id.clone();
        } else {
            meta.name = meta.name.trim().chars().take(120).collect();
        }
        meta.signature_header = if meta.signature_header.trim().is_empty() {
            DEFAULT_SIGNATURE_HEADER.to_string()
        } else {
            validate_header_name(&meta.signature_header, false)?
        };
        if !meta.auth_header_name.trim().is_empty() {
            meta.auth_header_name = validate_header_name(&meta.auth_header_name, true)?;
        }
        meta.custom_headers = validate_custom_headers(&meta.custom_headers)?;
        if !matches!(meta.auth_mode, WebhookAuthMode::SignedUrl) {
            let trimmed_url = meta.url.trim();
            if !trimmed_url.is_empty()
                && (redact_secrets(trimmed_url) != trimmed_url
                    || redact_url_userinfo(trimmed_url) != trimmed_url)
            {
                return Err(ConnectorError::GuardBlocked(format!(
                    "Webhook target '{}' URL appears to embed credentials or query tokens; use auth_mode 'signed_url' to store tokenized URLs in the encrypted vault.",
                    meta.id
                )));
            }
        }
        if let Some(ref tmpl) = meta.payload_template {
            if tmpl.len() > MAX_TEMPLATE_BYTES {
                return Err(ConnectorError::GuardBlocked(
                    "Webhook payload_template exceeds 32 KiB limit.".into(),
                ));
            }
            if redact_secrets(tmpl) != *tmpl {
                return Err(ConnectorError::GuardBlocked(format!(
                    "Webhook target '{}' payload_template must not embed literal credentials or secrets; store credentials in encrypted vault secrets or X-SOCLens-Signature instead.",
                    meta.id
                )));
            }
        }
        meta.timeout_secs = meta.timeout_secs.clamp(1, MAX_TIMEOUT_SECS);
        meta.max_retries = meta.max_retries.min(MAX_RETRIES_CAP);
        out.push(meta);
    }
    Ok(out)
}

/// Validate `webhook_targets_json`, reject plaintext URLs on `signed_url` targets,
/// validate every non-empty target URL against SSRF guards, and return canonical JSON.
pub fn canonicalize_webhook_targets_json(raw: &str) -> Result<String, ConnectorError> {
    let metas = validate_webhook_targets_json(raw)?;
    if metas.is_empty() {
        return Ok(String::new());
    }
    for meta in &metas {
        let trimmed_url = meta.url.trim();
        if matches!(meta.auth_mode, WebhookAuthMode::SignedUrl) {
            if !trimmed_url.is_empty() {
                return Err(ConnectorError::GuardBlocked(format!(
                    "Webhook target '{}' with auth_mode 'signed_url' must store its URL in the encrypted vault secret, not plaintext webhook_targets_json.",
                    meta.id
                )));
            }
        } else if !trimmed_url.is_empty() {
            let _ = super::ssrf::validate_webhook_url(
                trimmed_url,
                meta.allow_private_network,
                meta.allow_insecure_http,
            )?;
        }
    }
    serde_json::to_string(&metas).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!(
            "Failed to serialize canonical webhook_targets_json: {e}"
        )))
    })
}

pub fn resolve_webhook_targets(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> Vec<WebhookTargetConfig> {
    let raw = settings
        .custom_fields
        .get("webhook_targets_json")
        .map(String::as_str)
        .unwrap_or("");
    let ca_bundle = (!settings.splunk_ca_bundle.trim().is_empty())
        .then(|| settings.splunk_ca_bundle.trim().to_string());
    let https_proxy = settings
        .custom_fields
        .get("https_proxy")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    validate_webhook_targets_json(raw)
        .unwrap_or_default()
        .into_iter()
        .map(|meta| {
            let url = if matches!(meta.auth_mode, WebhookAuthMode::SignedUrl) {
                secrets
                    .get(&webhook_target_url_secret_key(&meta.id))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_default()
            } else {
                meta.url.trim().to_string()
            };
            let auth_token = secrets
                .get(&webhook_target_auth_secret_key(&meta.id))
                .cloned()
                .unwrap_or_default();
            let password = secrets
                .get(&webhook_target_password_secret_key(&meta.id))
                .cloned()
                .unwrap_or_default();
            let signing_secret = secrets
                .get(&webhook_target_signing_secret_key(&meta.id))
                .cloned()
                .unwrap_or_default();
            let default_recipients = meta
                .default_recipients
                .split([',', ';'])
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            WebhookTargetConfig {
                id: meta.id,
                name: meta.name,
                kind: meta.kind,
                url,
                method: meta.method,
                auth_mode: meta.auth_mode,
                auth_header_name: meta.auth_header_name,
                auth_token,
                username: meta.username,
                password,
                signing_secret,
                signature_header: meta.signature_header,
                custom_headers: meta.custom_headers,
                payload_template: meta.payload_template,
                default_recipients,
                allow_private_network: meta.allow_private_network,
                allow_insecure_http: meta.allow_insecure_http,
                timeout_secs: meta.timeout_secs,
                max_retries: meta.max_retries,
                verify_ssl: settings.effective_verify_ssl(),
                ca_bundle: ca_bundle.clone(),
                https_proxy: https_proxy.clone(),
                enabled: meta.enabled,
            }
        })
        .collect()
}
