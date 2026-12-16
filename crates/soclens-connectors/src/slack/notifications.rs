//! Rich Slack Block Kit outbound notifications, mrkdwn escaping, and multi-target config.
//! Strictly one-way outbound HTTPS delivery (Incoming Webhooks or chat.postMessage).

use super::client::SlackConnector;
use super::models::{
    validate_slack_api_base_url, validate_slack_id, SlackField, SlackPostedMessage,
};
use crate::http_client::validate_public_https_url;
use crate::target_json_guard::{
    de_null_string, looks_like_inline_notification_secret, parse_notification_json_array,
    MAX_NOTIFICATION_TARGETS,
};
use crate::transport::HttpJsonTransport;
use crate::ConnectorError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use std::collections::HashSet;

const MAX_HEADER_CHARS: usize = 150;
const MAX_SUMMARY_CHARS: usize = 2800;
const MAX_BUTTON_TEXT_CHARS: usize = 75;
const MAX_ACTION_LINKS: usize = 5;
const MAX_ENTITIES: usize = 12;
const MAX_FIELDS: usize = 10;

/// Escape untrusted text for Slack `mrkdwn` blocks so alert metadata cannot inject
/// clickable spoofed links (`<https://...|...>`) or `<!channel>` / `<!here>` mentions.
pub fn escape_slack_mrkdwn(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if c.is_control() && !matches!(c, '\n' | '\t') => {}
            c => out.push(c),
        }
    }
    out
}

/// Truncate a string to `max_chars` Unicode scalar values, appending `…` if truncated.
pub fn truncate_chars(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut chars = input.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        let mut shortened: String = prefix.chars().take(max_chars.saturating_sub(1)).collect();
        shortened.push('…');
        shortened
    } else {
        prefix
    }
}

/// Clickable outbound deep-link attached to a Slack notification (pure client-side URL).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SlackNotificationLink {
    pub label: String,
    pub url: String,
}

/// Rich one-way Slack notification request (Incoming Webhook or Bot `chat.postMessage`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SlackNotificationRequest {
    pub target_id: Option<String>,
    pub channel_id: Option<String>,
    pub prefer_webhook: bool,
    pub title: String,
    pub severity: String,
    pub source: String,
    pub tenant: String,
    pub status: String,
    pub verdict: String,
    pub summary: String,
    pub entities: Vec<String>,
    pub fields: Vec<SlackField>,
    pub links: Vec<SlackNotificationLink>,
    pub thread_ts: Option<String>,
}

/// Named Slack target metadata stored in `slack_targets_json` (non-secret fields only).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SlackTargetMetadata {
    #[serde(default, deserialize_with = "de_null_string")]
    pub id: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub delivery_mode: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub channel_id: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub api_base_url: String,
    #[serde(default)]
    pub enabled: bool,
}

/// Validate a target slug (`[a-z0-9][a-z0-9_-]{0,31}`).
pub fn validate_target_slug(raw: &str) -> Result<String, ConnectorError> {
    let slug = raw.trim().to_ascii_lowercase();
    if slug.is_empty() || slug.len() > 32 {
        return Err(ConnectorError::GuardBlocked(
            "Notification target id must be 1..=32 characters.".into(),
        ));
    }
    let bytes = slug.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        return Err(ConnectorError::GuardBlocked(
            "Notification target id must match [a-z0-9][a-z0-9_-]{0,31}.".into(),
        ));
    }
    Ok(slug)
}

/// Parse `slack_targets_json` while rejecting unknown fields, reserved/duplicate IDs,
/// raw secrets (including JSON Unicode escapes), and poisoned origins/identifiers.
pub fn parse_slack_targets_json(raw: &str) -> Result<Vec<SlackTargetMetadata>, ConnectorError> {
    let Some(items) =
        parse_notification_json_array(raw, "slack_targets_json", MAX_NOTIFICATION_TARGETS)?
    else {
        return Ok(Vec::new());
    };
    let mut seen = HashSet::with_capacity(items.len());
    let mut out = Vec::with_capacity(items.len());
    for val in items {
        let mut item: SlackTargetMetadata = serde_json::from_value(val).map_err(|e| {
            ConnectorError::GuardBlocked(redact_secrets(&format!(
                "Invalid slack_targets_json entry: {e}"
            )))
        })?;
        item.id = validate_target_slug(&item.id)?;
        if item.id == "default" {
            return Err(ConnectorError::GuardBlocked(
                "Slack target id 'default' is reserved for the primary Slack settings.".into(),
            ));
        }
        if !seen.insert(item.id.clone()) {
            return Err(ConnectorError::GuardBlocked(format!(
                "Duplicate Slack target id '{}'.",
                item.id
            )));
        }
        item.delivery_mode = match item.delivery_mode.trim().to_ascii_lowercase().as_str() {
            "" => String::new(),
            "incoming_webhook" | "webhook" => "incoming_webhook".to_string(),
            "bot_api" | "bot" => "bot_api".to_string(),
            _ => {
                return Err(ConnectorError::GuardBlocked(format!(
                    "Unsupported Slack delivery_mode '{}'; expected 'incoming_webhook' or 'bot_api'.",
                    redact_secrets(item.delivery_mode.trim())
                )));
            }
        };
        if !item.channel_id.trim().is_empty() {
            item.channel_id = validate_slack_id(&item.channel_id, "channel_id")?;
        } else {
            item.channel_id.clear();
        }
        if !item.api_base_url.trim().is_empty() {
            item.api_base_url = validate_slack_api_base_url(&item.api_base_url)?;
        } else {
            item.api_base_url.clear();
        }
        if item.name.chars().any(char::is_control)
            || looks_like_inline_notification_secret(&item.name)
        {
            return Err(ConnectorError::GuardBlocked(
                "Slack target name contains forbidden control or secret data.".into(),
            ));
        }
        item.name = redact_secrets(item.name.trim());
        if item.name.is_empty() {
            item.name = item.id.clone();
        }
        out.push(item);
    }
    Ok(out)
}

/// Validate and canonically re-serialize `slack_targets_json` (empty string for blank/empty array).
pub fn canonicalize_slack_targets_json(raw: &str) -> Result<String, ConnectorError> {
    let validated = parse_slack_targets_json(raw)?;
    if validated.is_empty() {
        return Ok(String::new());
    }
    serde_json::to_string(&validated).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!(
            "Failed to canonicalize slack_targets_json: {e}"
        )))
    })
}

fn severity_badge(raw: &str) -> (String, &'static str) {
    let sev = raw.trim().to_ascii_uppercase();
    match sev.as_str() {
        "CRITICAL" | "SEV1" | "P1" => ("CRITICAL".into(), "[CRITICAL]"),
        "HIGH" | "SEV2" | "P2" => ("HIGH".into(), "[HIGH]"),
        "MEDIUM" | "SEV3" | "P3" => ("MEDIUM".into(), "[MEDIUM]"),
        "LOW" | "SEV4" | "P4" => ("LOW".into(), "[LOW]"),
        _ => ("INFO".into(), "[INFO]"),
    }
}

/// Build a redacted, mrkdwn-escaped Slack Block Kit payload with structured fields,
/// IOCs/entities, truncated summary, and validated HTTPS deep-link buttons.
pub fn build_rich_slack_notification_blocks(
    req: &SlackNotificationRequest,
) -> Result<(String, Value), ConnectorError> {
    if req.title.trim().is_empty() && req.summary.trim().is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "Slack notification requires title or summary.".into(),
        ));
    }
    let (sev, badge) = severity_badge(&req.severity);
    let clean_title = redact_secrets(req.title.trim());
    let clean_summary = escape_slack_mrkdwn(&redact_secrets(req.summary.trim()));
    let header_raw = if clean_title.is_empty() {
        format!("{badge} SOCLens Notification")
    } else {
        format!("{badge} {clean_title}")
    };
    // Header blocks are plain_text; strip control characters and enforce 150-char Slack cap.
    let header_clean: String = header_raw.chars().filter(|c| !c.is_control()).collect();
    let header_text = truncate_chars(&header_clean, MAX_HEADER_CHARS);
    let fallback_text = if clean_summary.is_empty() {
        header_text.clone()
    } else {
        format!("{header_text} — {}", truncate_chars(&clean_summary, 300))
    };

    let mut blocks = vec![json!({
        "type": "header",
        "text": { "type": "plain_text", "text": header_text }
    })];

    let mut mrkdwn_fields: Vec<Value> = vec![json!({
        "type": "mrkdwn",
        "text": format!("*Severity:*\n{sev}")
    })];
    for (label, raw_val) in [
        ("Source", req.source.as_str()),
        ("Tenant", req.tenant.as_str()),
        ("Status", req.status.as_str()),
        ("Verdict", req.verdict.as_str()),
    ] {
        if mrkdwn_fields.len() >= MAX_FIELDS {
            break;
        }
        let v = escape_slack_mrkdwn(&redact_secrets(raw_val.trim()));
        if !v.is_empty() {
            mrkdwn_fields.push(json!({
                "type": "mrkdwn",
                "text": format!("*{label}:*\n{v}")
            }));
        }
    }
    for f in &req.fields {
        if mrkdwn_fields.len() >= MAX_FIELDS {
            break;
        }
        let lbl = escape_slack_mrkdwn(&redact_secrets(f.label.trim()));
        let val = escape_slack_mrkdwn(&redact_secrets(f.value.trim()));
        if !lbl.is_empty() && !val.is_empty() {
            mrkdwn_fields.push(json!({
                "type": "mrkdwn",
                "text": format!("*{lbl}:*\n{val}")
            }));
        }
    }
    blocks.push(json!({ "type": "section", "fields": mrkdwn_fields }));

    let clean_entities: Vec<String> = req
        .entities
        .iter()
        .map(|e| escape_slack_mrkdwn(&redact_secrets(e.trim())))
        .filter(|e| !e.is_empty())
        .take(MAX_ENTITIES)
        .collect();
    if !clean_entities.is_empty() {
        let rendered = clean_entities
            .iter()
            .map(|e| format!("`{e}`"))
            .collect::<Vec<_>>()
            .join(", ");
        blocks.push(json!({
            "type": "section",
            "text": { "type": "mrkdwn", "text": format!("*Entities / IOCs:* {rendered}") }
        }));
    }

    if !clean_summary.is_empty() {
        let truncated = truncate_chars(&clean_summary, MAX_SUMMARY_CHARS);
        blocks.push(json!({
            "type": "section",
            "text": { "type": "mrkdwn", "text": truncated }
        }));
    }

    let mut action_buttons = Vec::new();
    for link in req.links.iter().take(MAX_ACTION_LINKS) {
        let raw_url = link.url.trim();
        if raw_url.is_empty() {
            continue;
        }
        let validated = validate_public_https_url(raw_url).map_err(|_| {
            ConnectorError::GuardBlocked(
                "Slack deep-link URL must be a valid public https:// URL without embedded credentials.".into(),
            )
        })?;
        let lbl_raw = redact_secrets(link.label.trim());
        let lbl_clean: String = lbl_raw.chars().filter(|c| !c.is_control()).collect();
        let btn_text = if lbl_clean.is_empty() {
            "Open Link".to_string()
        } else {
            truncate_chars(&lbl_clean, MAX_BUTTON_TEXT_CHARS)
        };
        action_buttons.push(json!({
            "type": "button",
            "text": { "type": "plain_text", "text": btn_text },
            "url": validated.as_str()
        }));
    }
    if !action_buttons.is_empty() {
        blocks.push(json!({ "type": "actions", "elements": action_buttons }));
    }

    blocks.push(json!({
        "type": "context",
        "elements": [{ "type": "mrkdwn", "text": "Sent via *SOCLens v4.0* (one-way outbound notification)" }]
    }));

    Ok((fallback_text, Value::Array(blocks)))
}

impl SlackConnector {
    /// Send a rich one-way Block Kit notification via Incoming Webhook or `chat.postMessage`.
    pub async fn send_rich_notification(
        &self,
        req: &SlackNotificationRequest,
    ) -> Result<SlackPostedMessage, ConnectorError> {
        self.send_rich_notification_with(&self.transport(), req)
            .await
    }

    pub async fn send_rich_notification_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &SlackNotificationRequest,
    ) -> Result<SlackPostedMessage, ConnectorError> {
        let (fallback_text, blocks) = build_rich_slack_notification_blocks(req)?;
        let use_webhook = if req.prefer_webhook {
            self.config.has_webhook()
        } else {
            !self.config.has_bot_token() && self.config.has_webhook()
        };
        if use_webhook {
            return self
                .post_webhook_message_with(tx, &fallback_text, Some(blocks))
                .await;
        }
        if !self.config.has_bot_token() {
            return Err(ConnectorError::NotConfigured(
                "Slack connector requires a Bot Token or Incoming Webhook URL.".into(),
            ));
        }
        self.post_blocks_via_bot_with(
            tx,
            req.channel_id.as_deref(),
            &fallback_text,
            blocks,
            req.thread_ts.as_deref(),
        )
        .await
    }

    /// Send a strictly one-way test notification to verify Slack outbound delivery.
    pub async fn send_test_notification(
        &self,
        channel_id: Option<&str>,
        prefer_webhook: bool,
    ) -> Result<SlackPostedMessage, ConnectorError> {
        self.send_test_notification_with(&self.transport(), channel_id, prefer_webhook)
            .await
    }

    pub async fn send_test_notification_with(
        &self,
        tx: &dyn HttpJsonTransport,
        channel_id: Option<&str>,
        prefer_webhook: bool,
    ) -> Result<SlackPostedMessage, ConnectorError> {
        let req = SlackNotificationRequest {
            channel_id: channel_id.map(str::to_string),
            prefer_webhook,
            title: "SOCLens Outbound Notification Test".into(),
            severity: "INFO".into(),
            source: "SOCLens".into(),
            status: "test".into(),
            summary: "This is a one-way outbound test notification from SOCLens v4.0.".into(),
            ..SlackNotificationRequest::default()
        };
        self.send_rich_notification_with(tx, &req).await
    }
}
