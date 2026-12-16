//! Bounded, read-only live query validation connectors for Splunk and Loki
//! used by Sigma Studio.

mod loki;
mod splunk;

pub use loki::{check_loki_health_with_transport, validate_loki_live_with_transport};
pub use splunk::{check_splunk_health_with_transport, validate_splunk_live_with_transport};

use crate::email_util::redact_json_value;
use crate::grafana::validate_org_id;
use crate::http_client::{
    contains_forbidden_invisible_char, is_disallowed_metadata_domain, is_disallowed_metadata_ip,
    validate_outbound_url_with_loopback,
};
use crate::transport::TransportRequest;
use crate::ConnectorError;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::redact_url_userinfo;
use std::fmt;
use std::net::IpAddr;
use std::time::Instant;
use url::{Host, Url};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const MAX_VALIDATION_RESULTS: usize = 25;
pub const MAX_SAMPLE_EVENTS: usize = 10;
pub const DEFAULT_SPLUNK_EARLIEST: &str = "-15m";
pub const DEFAULT_SPLUNK_LATEST: &str = "now";
pub const DEFAULT_LOKI_LOOKBACK_SECS: i64 = 900;
pub const LIVE_VALIDATION_TIMEOUT_SECS: u64 = 15;

pub(super) const MAX_DIAGNOSTICS: usize = 20;
pub(super) const MAX_DIAGNOSTIC_CHARS: usize = 512;
const MAX_VALIDATION_URL_LEN: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SigmaLiveTarget {
    Splunk,
    Loki,
}

impl SigmaLiveTarget {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Splunk => "splunk",
            Self::Loki => "loki",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaLiveValidationRequest {
    pub target: SigmaLiveTarget,
    pub query: String,
    pub earliest: Option<String>,
    pub latest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaLiveValidationResult {
    pub target: SigmaLiveTarget,
    pub valid: bool,
    pub syntax_ok: bool,
    pub execution_ms: u64,
    pub match_count: Option<usize>,
    pub sample_events: Vec<Value>,
    pub diagnostics: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaValidationTargetStatus {
    pub target: SigmaLiveTarget,
    pub label: String,
    pub endpoint: String,
    pub configured: bool,
    pub healthy: bool,
    pub message: Option<String>,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SplunkValidationConfig {
    pub base_url: String,
    pub token: String,
    pub username: Option<String>,
    pub password: Option<String>,
    #[zeroize(skip)]
    pub verify_ssl: bool,
    pub ca_bundle: Option<String>,
}

impl Default for SplunkValidationConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            token: String::new(),
            username: None,
            password: None,
            verify_ssl: true,
            ca_bundle: None,
        }
    }
}

impl fmt::Debug for SplunkValidationConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SplunkValidationConfig {{ base_url: {:?}, token: {:?}, username: {:?}, password: {:?}, verify_ssl: {}, ca_bundle: {:?} }}",
            self.display_endpoint(),
            if self.token.trim().is_empty() { "" } else { "[REDACTED]" },
            self.username,
            mask_opt(&self.password),
            self.verify_ssl,
            self.ca_bundle
        )
    }
}

fn apply_auth_headers(
    mut req: TransportRequest,
    token: Option<&str>,
    username: Option<&str>,
    password: Option<&str>,
    label: &str,
) -> Result<TransportRequest, ConnectorError> {
    if let Some(t) = token.map(str::trim).filter(|s| !s.is_empty()) {
        if t.chars().any(char::is_control) {
            return Err(ConnectorError::GuardBlocked(format!(
                "{label} token contains disallowed control characters."
            )));
        }
        return Ok(req.header("Authorization", format!("Bearer {t}")));
    }
    if let (Some(u), Some(p)) = (username.map(str::trim), password.map(str::trim)) {
        if !u.is_empty() && !p.is_empty() {
            if u.chars().any(char::is_control) || p.chars().any(char::is_control) {
                return Err(ConnectorError::GuardBlocked(format!(
                    "{label} credentials contain disallowed control characters."
                )));
            }
            let enc = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
            req = req.header("Authorization", format!("Basic {enc}"));
        }
    }
    Ok(req)
}

impl SplunkValidationConfig {
    pub fn is_configured(&self) -> bool {
        !self.base_url.trim().is_empty() && self.has_auth()
    }

    pub fn has_auth(&self) -> bool {
        let has = |o: &Option<String>| o.as_deref().is_some_and(|s| !s.trim().is_empty());
        !self.token.trim().is_empty() || (has(&self.username) && has(&self.password))
    }

    pub fn display_endpoint(&self) -> String {
        safe_display_endpoint(&self.base_url)
    }

    pub(super) fn apply_auth(
        &self,
        req: TransportRequest,
    ) -> Result<TransportRequest, ConnectorError> {
        apply_auth_headers(
            req,
            Some(&self.token),
            self.username.as_deref(),
            self.password.as_deref(),
            "Splunk",
        )
    }

    pub(super) fn scrub_text(&self, text: &str) -> String {
        scrub_secret_values(
            text,
            Some(&self.token),
            self.username.as_deref(),
            self.password.as_deref(),
        )
    }

    pub(super) fn scrub_json(&self, val: &Value) -> Value {
        scrub_json_with(val, &|s| self.scrub_text(s))
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LokiValidationConfig {
    pub base_url: String,
    pub bearer_token: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub org_id: Option<String>,
    #[zeroize(skip)]
    pub verify_ssl: bool,
    pub ca_bundle: Option<String>,
    #[zeroize(skip)]
    pub allow_loopback_http: bool,
}

impl Default for LokiValidationConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            bearer_token: None,
            username: None,
            password: None,
            org_id: None,
            verify_ssl: true,
            ca_bundle: None,
            allow_loopback_http: false,
        }
    }
}

impl fmt::Debug for LokiValidationConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LokiValidationConfig {{ base_url: {:?}, bearer_token: {:?}, username: {:?}, password: {:?}, org_id: {:?}, verify_ssl: {}, ca_bundle: {:?}, allow_loopback_http: {} }}",
            self.display_endpoint(),
            mask_opt(&self.bearer_token),
            self.username,
            mask_opt(&self.password),
            self.org_id,
            self.verify_ssl,
            self.ca_bundle,
            self.allow_loopback_http
        )
    }
}

impl LokiValidationConfig {
    pub fn is_configured(&self) -> bool {
        !self.base_url.trim().is_empty()
    }

    pub fn display_endpoint(&self) -> String {
        safe_display_endpoint(&self.base_url)
    }

    pub(super) fn apply_auth(
        &self,
        req: TransportRequest,
    ) -> Result<TransportRequest, ConnectorError> {
        let mut req = apply_auth_headers(
            req,
            self.bearer_token.as_deref(),
            self.username.as_deref(),
            self.password.as_deref(),
            "Loki",
        )?;
        if let Some(raw) = self
            .org_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(valid_org) = validate_org_id(raw)? {
                req = req.header("X-Scope-OrgID", valid_org);
            }
        }
        Ok(req)
    }

    pub(super) fn scrub_text(&self, text: &str) -> String {
        scrub_secret_values(
            text,
            self.bearer_token.as_deref(),
            self.username.as_deref(),
            self.password.as_deref(),
        )
    }

    pub(super) fn scrub_json(&self, val: &Value) -> Value {
        scrub_json_with(val, &|s| self.scrub_text(s))
    }
}

fn mask_opt(opt: &Option<String>) -> Option<&'static str> {
    opt.as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|_| "[REDACTED]")
}

fn safe_display_endpoint(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        String::new()
    } else {
        redact_secrets(&redact_url_userinfo(t))
    }
}

fn scrub_secret_values(
    text: &str,
    tok: Option<&str>,
    user: Option<&str>,
    pass: Option<&str>,
) -> String {
    let mut out = redact_secrets(text);
    for s in [tok, pass]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|s| s.len() >= 4)
    {
        out = out.replace(s, "[REDACTED]");
    }
    if let (Some(u), Some(p)) = (user.map(str::trim), pass.map(str::trim)) {
        if !u.is_empty() && !p.is_empty() {
            let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
            if b64.len() >= 4 {
                out = out.replace(&b64, "[REDACTED]");
            }
        }
    }
    out
}

fn scrub_json_with(val: &Value, scrub: &dyn Fn(&str) -> String) -> Value {
    fn walk(v: &Value, scrub: &dyn Fn(&str) -> String, d: usize) -> Value {
        if d >= 32 {
            return Value::String(scrub(&v.to_string()));
        }
        match v {
            Value::String(s) => Value::String(scrub(s)),
            Value::Array(a) => Value::Array(a.iter().map(|i| walk(i, scrub, d + 1)).collect()),
            Value::Object(m) => Value::Object(
                m.iter()
                    .map(|(k, v)| (k.clone(), walk(v, scrub, d + 1)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
    walk(&redact_json_value(val), scrub, 0)
}

pub(super) fn has_forbidden_invisible_char(input: &str) -> bool {
    contains_forbidden_invisible_char(input)
}

/// Strictly validate configured Splunk/Loki base URLs against SSRF, embedded userinfo,
/// query/fragment smuggling, non-HTTPS remote schemes, and cloud metadata targets.
pub(super) fn validate_validation_base_url(
    raw: &str,
    allow_loopback_http: bool,
    label: &str,
) -> Result<String, ConnectorError> {
    let blk = |why: &str| ConnectorError::GuardBlocked(format!("{label} {why}"));
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::NotConfigured(format!(
            "{label} URL is not configured."
        )));
    }
    if trimmed.len() > MAX_VALIDATION_URL_LEN
        || trimmed.chars().any(char::is_control)
        || has_forbidden_invisible_char(trimmed)
    {
        return Err(blk(
            "URL contains disallowed characters or exceeds length limit.",
        ));
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err(blk(
            "base URL must not contain query or fragment components.",
        ));
    }
    if let Some((_, after_scheme)) = trimmed.split_once("://") {
        let auth = after_scheme
            .split(['/', '\\', '?', '#'])
            .next()
            .unwrap_or("");
        if auth.contains('@') {
            return Err(blk("URL must not embed credentials."));
        }
    }
    let parsed: Url = validate_outbound_url_with_loopback(trimmed, allow_loopback_http)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(blk("URL must not embed credentials."));
    }
    match parsed.host() {
        Some(Host::Ipv4(v4)) if is_disallowed_metadata_ip(IpAddr::V4(v4)) => {
            return Err(blk(
                "URL targets a disallowed metadata or reserved IPv4 address.",
            ));
        }
        Some(Host::Ipv6(v6)) if is_disallowed_metadata_ip(IpAddr::V6(v6)) => {
            return Err(blk(
                "URL targets a disallowed metadata or reserved IPv6 address.",
            ));
        }
        Some(Host::Domain(dom))
            if is_disallowed_metadata_domain(dom)
                || dom
                    .trim_end_matches('.')
                    .parse::<IpAddr>()
                    .is_ok_and(is_disallowed_metadata_ip) =>
        {
            return Err(blk("URL targets a disallowed metadata or link-local host."));
        }
        None => return Err(blk("URL is missing a valid host.")),
        _ => {}
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

pub(super) fn truncate_diagnostic(msg: String) -> String {
    if msg.len() <= MAX_DIAGNOSTIC_CHARS {
        return msg;
    }
    let mut end = MAX_DIAGNOSTIC_CHARS.saturating_sub(3);
    while end > 0 && !msg.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &msg[..end])
}

pub(super) fn sanitize_error(err: &ConnectorError, scrub: &dyn Fn(&str) -> String) -> String {
    match err {
        ConnectorError::Upstream {
            status: 401 | 403, ..
        } => "Authentication failed against upstream target (HTTP 401/403).".to_string(),
        ConnectorError::Upstream { status, detail } => {
            let clean = scrub(detail);
            if clean.trim().is_empty() {
                format!("Upstream returned HTTP {status}.")
            } else {
                truncate_diagnostic(format!("Upstream returned HTTP {status}: {clean}"))
            }
        }
        other => truncate_diagnostic(scrub(&other.to_string())),
    }
}

pub(super) fn failure_result(
    target: SigmaLiveTarget,
    syntax_ok: bool,
    started: Instant,
    diagnostics: Vec<String>,
    error: String,
    scrub: &dyn Fn(&str) -> String,
) -> SigmaLiveValidationResult {
    let clean_diags = diagnostics
        .into_iter()
        .take(MAX_DIAGNOSTICS)
        .map(|d| truncate_diagnostic(scrub(&d)))
        .collect();
    SigmaLiveValidationResult {
        target,
        valid: false,
        syntax_ok,
        execution_ms: started.elapsed().as_millis() as u64,
        match_count: None,
        sample_events: Vec::new(),
        diagnostics: clean_diags,
        error: Some(truncate_diagnostic(scrub(&error))),
    }
}

#[cfg(test)]
mod tests;
