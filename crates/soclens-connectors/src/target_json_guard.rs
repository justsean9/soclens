//! Shared JSON guardrail helpers for Slack/Teams multi-target and routing settings.
//! Prevents secret smuggling (including JSON Unicode escapes), oversized payloads,
//! and malformed slugs/identifiers across configuration stores.

use crate::ConnectorError;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;

pub(crate) const MAX_NOTIFICATION_JSON_BYTES: usize = 64 * 1024;
pub(crate) const MAX_NOTIFICATION_TARGETS: usize = 16;
pub(crate) const MAX_ROUTING_RULES: usize = 64;
const MAX_JSON_SCAN_DEPTH: usize = 16;

const FORBIDDEN_SECRET_JSON_KEYS: &[&str] = &[
    "apitoken",
    "token",
    "password",
    "passwd",
    "secret",
    "authorization",
    "bearer",
    "cookie",
    "apikey",
    "accesstoken",
    "refreshtoken",
    "clientsecret",
    "privatekey",
    "secretkey",
    "webhookurl",
    "webhook",
    "bottoken",
    "graphaccesstoken",
    "graphtoken",
    "signingsecret",
    "webhooksigningsecret",
    "webhooksecret",
    "sasurl",
    "sig",
];

pub(crate) fn de_null_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

pub(crate) fn looks_like_inline_notification_secret(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if redact_secrets(trimmed) != trimmed {
        return true;
    }
    let low = trimmed.to_ascii_lowercase();
    for needle in [
        "hooks.slack.com/services/",
        "hooks.slack-gov.com/services/",
        "hooks.slack.com/workflows/",
        "hooks.slack-gov.com/workflows/",
        "/services/",
        "/workflows/",
        "webhook.office.com",
        "logic.azure.com",
        "api.powerplatform.com",
        "?sig=",
        "&sig=",
    ] {
        if low.contains(needle) {
            return true;
        }
    }
    if low.starts_with("bearer ")
        || low.starts_with("basic ")
        || low.starts_with("glsa_")
        || low.starts_with("glc_")
    {
        return true;
    }
    low.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '='))
        .any(|tok| {
            let b = tok.as_bytes();
            let is_xox = b.len() >= 5
                && b[0] == b'x'
                && b[1] == b'o'
                && b[2] == b'x'
                && b[3].is_ascii_lowercase()
                && b[4] == b'-';
            let is_xapp = tok.starts_with("xapp-");
            let is_gl = (tok.starts_with("glsa_") || tok.starts_with("glc_")) && tok.len() >= 12;
            is_xox || is_xapp || is_gl
        })
}

fn scan_json_value(val: &Value, label: &str, depth: usize) -> Result<(), ConnectorError> {
    if depth > MAX_JSON_SCAN_DEPTH {
        return Err(ConnectorError::GuardBlocked(format!(
            "{label} exceeds maximum nesting depth."
        )));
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
                        "{label} must not embed raw secret field '{k}'; store credentials in encrypted vault/PAM keys."
                    )));
                }
                scan_json_value(v, label, depth + 1)?;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                scan_json_value(item, label, depth + 1)?;
            }
        }
        Value::String(s) if looks_like_inline_notification_secret(s) => {
            return Err(ConnectorError::GuardBlocked(format!(
                "{label} must not embed raw webhook URLs, tokens, or secrets; store credentials in encrypted vault/PAM keys."
            )));
        }
        _ => {}
    }
    Ok(())
}

/// Bounded parse + recursive AST secret scan for JSON-array notification configs.
pub(crate) fn parse_notification_json_array(
    raw: &str,
    label: &str,
    max_items: usize,
) -> Result<Option<Vec<Value>>, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_NOTIFICATION_JSON_BYTES {
        return Err(ConnectorError::GuardBlocked(format!(
            "{label} exceeds maximum allowed size (64 KiB)."
        )));
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!("Invalid {label}: {e}")))
    })?;
    let Some(items) = val.as_array() else {
        return Err(ConnectorError::GuardBlocked(format!(
            "{label} must be a JSON array."
        )));
    };
    if items.len() > max_items {
        return Err(ConnectorError::GuardBlocked(format!(
            "{label} exceeds maximum {max_items} entries."
        )));
    }
    scan_json_value(&val, label, 0)?;
    Ok(Some(items.clone()))
}
