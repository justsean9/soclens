//! Safe JSON payload template renderer, mandatory secret redaction, and RFC 2104 HMAC-SHA256 signing.

use super::models::{NotificationContext, MAX_TEMPLATE_BYTES};
use crate::email_util::redact_json_value;
use crate::ConnectorError;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use soclens_core::redaction::redact_secrets;

const MAX_RENDERED_BYTES: usize = 256 * 1024;
const HMAC_BLOCK_SIZE: usize = 64;

/// Compute RFC 2104 HMAC-SHA256 using `sha2::Sha256` and return `sha256=<lowercase-hex>`.
pub fn compute_hmac_sha256_signature(secret: &[u8], payload: &[u8]) -> String {
    let mut key_block = [0u8; HMAC_BLOCK_SIZE];
    if secret.len() > HMAC_BLOCK_SIZE {
        let hashed = Sha256::digest(secret);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }
    let mut o_key_pad = [0x5cu8; HMAC_BLOCK_SIZE];
    let mut i_key_pad = [0x36u8; HMAC_BLOCK_SIZE];
    for i in 0..HMAC_BLOCK_SIZE {
        o_key_pad[i] ^= key_block[i];
        i_key_pad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(i_key_pad);
    inner.update(payload);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_key_pad);
    outer.update(inner_hash);
    let mac = outer.finalize();

    format!("sha256={}", hex::encode(mac))
}

/// Constant-time verification of a `sha256=<hex>` HMAC signature header.
pub fn verify_hmac_sha256_signature(secret: &[u8], payload: &[u8], header_value: &str) -> bool {
    let expected = compute_hmac_sha256_signature(secret, payload);
    let actual = header_value.trim();
    if expected.len() != actual.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected.bytes().zip(actual.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// JSON-escape a string value without outer quotes so `"{{ title }}"` stays valid JSON
/// regardless of quotes, newlines, or control characters in untrusted alert text.
fn escape_json_string_inner(raw: &str) -> String {
    let quoted = serde_json::to_string(raw).unwrap_or_else(|_| "\"\"".to_string());
    if quoted.len() >= 2 {
        quoted[1..quoted.len() - 1].to_string()
    } else {
        String::new()
    }
}

fn resolve_template_var(ctx: &NotificationContext, var: &str) -> Option<String> {
    let clean = |s: &str| redact_secrets(s.trim());
    let list_csv = |items: &[String]| -> String {
        items
            .iter()
            .map(|s| redact_secrets(s.trim()))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", ")
    };
    match var {
        "event_key" => Some(escape_json_string_inner(&clean(&ctx.event_key))),
        "source" => Some(escape_json_string_inner(&clean(&ctx.source))),
        "tenant" => Some(escape_json_string_inner(&clean(&ctx.tenant))),
        "severity" => Some(escape_json_string_inner(&clean(&ctx.severity))),
        "title" => Some(escape_json_string_inner(&clean(&ctx.title))),
        "entities" => Some(escape_json_string_inner(&list_csv(&ctx.entities))),
        "entities_json" => {
            let safe: Vec<String> = ctx
                .entities
                .iter()
                .map(|e| redact_secrets(e.trim()))
                .filter(|e| !e.is_empty())
                .collect();
            Some(serde_json::to_string(&safe).unwrap_or_else(|_| "[]".into()))
        }
        "summary" => Some(escape_json_string_inner(&clean(&ctx.summary))),
        "analyst" => Some(escape_json_string_inner(&clean(&ctx.analyst))),
        "deep_link" => Some(escape_json_string_inner(&clean(&ctx.deep_link))),
        "recipients" => Some(escape_json_string_inner(&list_csv(&ctx.recipients))),
        "recipients_json" => {
            let safe: Vec<String> = ctx
                .recipients
                .iter()
                .map(|r| redact_secrets(r.trim()))
                .filter(|r| !r.is_empty())
                .collect();
            Some(serde_json::to_string(&safe).unwrap_or_else(|_| "[]".into()))
        }
        "priority" => Some(escape_json_string_inner(&clean(
            ctx.priority.as_deref().unwrap_or(&ctx.severity),
        ))),
        "verdict" => Some(escape_json_string_inner(&clean(
            ctx.verdict.as_deref().unwrap_or(""),
        ))),
        _ => None,
    }
}

/// Build default redacted JSON payload for generic webhooks.
pub fn build_default_webhook_payload(ctx: &NotificationContext) -> Value {
    let entities: Vec<String> = ctx
        .entities
        .iter()
        .map(|e| redact_secrets(e.trim()))
        .filter(|e| !e.is_empty())
        .collect();
    let recipients: Vec<String> = ctx
        .recipients
        .iter()
        .map(|r| redact_secrets(r.trim()))
        .filter(|r| !r.is_empty())
        .collect();
    let mut payload = json!({
        "event_key": redact_secrets(ctx.event_key.trim()),
        "source": redact_secrets(ctx.source.trim()),
        "tenant": redact_secrets(ctx.tenant.trim()),
        "severity": redact_secrets(ctx.severity.trim()),
        "title": redact_secrets(ctx.title.trim()),
        "entities": entities,
        "summary": redact_secrets(ctx.summary.trim()),
        "analyst": redact_secrets(ctx.analyst.trim()),
        "deep_link": redact_secrets(ctx.deep_link.trim()),
        "recipients": recipients,
        "priority": redact_secrets(ctx.priority.as_deref().unwrap_or(ctx.severity.trim()).trim()),
    });
    if let Some(verdict) = ctx
        .verdict
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        payload["verdict"] = json!(redact_secrets(verdict));
    }
    if !ctx.extra.is_empty() {
        payload["extra"] = redact_json_value(&Value::Object(ctx.extra.clone()));
    }
    redact_json_value(&payload)
}

/// Build structured Everbridge xMatters Flow Designer trigger payload with `properties`,
/// `recipients`, and `priority`, plus backward-compatible top-level summary/severity fields.
pub fn build_xmatters_flow_notification_payload(
    ctx: &NotificationContext,
    default_recipients: &[String],
) -> Value {
    let mut recipients: Vec<String> = ctx
        .recipients
        .iter()
        .map(|r| redact_secrets(r.trim()))
        .filter(|r| !r.is_empty())
        .collect();
    if recipients.is_empty() {
        recipients = default_recipients
            .iter()
            .map(|r| redact_secrets(r.trim()))
            .filter(|r| !r.is_empty())
            .collect();
    }
    let entities: Vec<String> = ctx
        .entities
        .iter()
        .map(|e| redact_secrets(e.trim()))
        .filter(|e| !e.is_empty())
        .collect();
    let priority =
        map_severity_to_xmatters_priority(ctx.priority.as_deref().unwrap_or(&ctx.severity));
    let title = redact_secrets(ctx.title.trim());
    let summary = redact_secrets(ctx.summary.trim());
    let event_key = redact_secrets(ctx.event_key.trim());
    let source = if ctx.source.trim().is_empty() {
        "SOCLens".to_string()
    } else {
        redact_secrets(ctx.source.trim())
    };
    let tenant = redact_secrets(ctx.tenant.trim());
    let analyst = redact_secrets(ctx.analyst.trim());
    let deep_link = redact_secrets(ctx.deep_link.trim());

    let mut props = json!({
        "event_key": event_key,
        "source": source,
        "tenant": tenant,
        "severity": redact_secrets(ctx.severity.trim()).to_ascii_uppercase(),
        "title": title,
        "summary": summary,
        "entities": entities,
        "analyst": analyst,
        "deep_link": deep_link,
    });
    if !ctx.extra.is_empty() {
        props["extra"] = redact_json_value(&Value::Object(ctx.extra.clone()));
    }

    let payload = json!({
        "source": "SOCLens",
        "priority": priority,
        "recipients": recipients,
        "properties": props,
        "summary": title,
        "description": summary,
        "severity": redact_secrets(ctx.severity.trim()).to_ascii_uppercase(),
        "alert_id": event_key,
    });
    redact_json_value(&payload)
}

pub fn map_severity_to_xmatters_priority(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "high" | "p1" | "p2" => "HIGH",
        "low" | "info" | "informational" | "minimal" | "p4" | "p5" => "LOW",
        _ => "MEDIUM",
    }
}

/// Render a Jinja2/Mustache-style `{{ var }}` JSON template against `NotificationContext`,
/// validate that the result parses as JSON, and apply mandatory secret redaction.
pub fn render_webhook_template(
    template: &str,
    ctx: &NotificationContext,
) -> Result<Value, ConnectorError> {
    let trimmed = template.trim();
    if trimmed.is_empty() {
        return Ok(build_default_webhook_payload(ctx));
    }
    if trimmed.len() > MAX_TEMPLATE_BYTES {
        return Err(ConnectorError::GuardBlocked(
            "Webhook payload template exceeds 32 KiB cap.".into(),
        ));
    }

    let mut out = String::with_capacity(trimmed.len() + 256);
    let mut rest = trimmed;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err(ConnectorError::GuardBlocked(
                "Unclosed '{{' placeholder in webhook payload template.".into(),
            ));
        };
        let var_name = after[..end].trim();
        if var_name.is_empty()
            || !var_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(ConnectorError::GuardBlocked(format!(
                "Invalid template variable '{}'.",
                redact_secrets(var_name)
            )));
        }
        let replacement = resolve_template_var(ctx, var_name).ok_or_else(|| {
            ConnectorError::GuardBlocked(format!("Unknown webhook template variable '{var_name}'."))
        })?;
        out.push_str(&replacement);
        if out.len() > MAX_RENDERED_BYTES {
            return Err(ConnectorError::GuardBlocked(
                "Rendered webhook payload exceeds 256 KiB cap.".into(),
            ));
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);

    let parsed: Value = serde_json::from_str(&out).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!(
            "Rendered webhook template is not valid JSON: {e}"
        )))
    })?;
    Ok(redact_json_value(&parsed))
}
