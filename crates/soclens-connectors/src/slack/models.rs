use crate::email_util::redact_json_value;
use crate::http_client::{validate_and_encode_path_segment, validate_public_https_url};
use crate::transport::TransportResponse;
use crate::ConnectorError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use std::fmt;
use zeroize::Zeroize;

const ALLOWED_SLACK_API_HOSTS: &[&str] = &["slack.com", "slack-gov.com"];

/// Validate and canonicalize a Slack Web API base URL against official Slack origins
/// (`https://slack.com/api` or `https://slack-gov.com/api`) so `bot_token` Bearer auth
/// can never be exfiltrated to RFC 1918, metadata, loopback, or arbitrary public endpoints.
pub fn validate_slack_api_base_url(raw: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    let candidate = if trimmed.is_empty() {
        "https://slack.com/api"
    } else {
        trimmed
    };
    let parsed = validate_public_https_url(candidate)?;
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConnectorError::GuardBlocked(
            "Slack api_base_url must not contain query parameters or fragments.".into(),
        ));
    }
    if parsed.port().is_some_and(|p| p != 443) {
        return Err(ConnectorError::GuardBlocked(
            "Slack api_base_url must use standard HTTPS port 443.".into(),
        ));
    }
    let host = parsed
        .host_str()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !ALLOWED_SLACK_API_HOSTS.contains(&host.as_str()) {
        return Err(ConnectorError::GuardBlocked(format!(
            "Slack api_base_url host '{host}' is not an official Slack API origin (slack.com / slack-gov.com)."
        )));
    }
    let path = parsed.path().trim_end_matches('/');
    let canonical_path = match path {
        "" | "/api" => "/api",
        _ => {
            return Err(ConnectorError::GuardBlocked(
                "Slack api_base_url path must be '/api'.".into(),
            ));
        }
    };
    Ok(format!("https://{host}{canonical_path}"))
}

fn default_true() -> bool {
    true
}

fn default_slack_api_base() -> String {
    "https://slack.com/api".into()
}

fn default_war_room_prefix() -> String {
    "inc-".into()
}

fn mask_secret(val: &str) -> &'static str {
    if val.is_empty() {
        ""
    } else {
        "[REDACTED]"
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SlackDeliveryMode {
    #[default]
    IncomingWebhook,
    BotApi,
}

impl SlackDeliveryMode {
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bot_api" | "bot" | "chat_post_message" => Self::BotApi,
            _ => Self::IncomingWebhook,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::IncomingWebhook => "incoming_webhook",
            Self::BotApi => "bot_api",
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SlackConfig {
    #[serde(default = "default_slack_api_base")]
    pub api_base_url: String,
    #[serde(default)]
    pub delivery_mode: SlackDeliveryMode,
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub alert_channel_id: String,
    #[serde(default)]
    pub default_escalation_channel_id: String,
    #[serde(default = "default_war_room_prefix")]
    pub war_room_prefix: String,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for SlackConfig {
    fn default() -> Self {
        Self {
            api_base_url: default_slack_api_base(),
            delivery_mode: SlackDeliveryMode::default(),
            bot_token: String::new(),
            webhook_url: String::new(),
            alert_channel_id: String::new(),
            default_escalation_channel_id: String::new(),
            war_room_prefix: default_war_room_prefix(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl Drop for SlackConfig {
    fn drop(&mut self) {
        self.bot_token.zeroize();
        self.webhook_url.zeroize();
    }
}

impl fmt::Debug for SlackConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlackConfig")
            .field("api_base_url", &redact_secrets(&self.api_base_url))
            .field("delivery_mode", &self.delivery_mode)
            .field("bot_token", &mask_secret(&self.bot_token))
            .field("webhook_url", &mask_secret(&self.webhook_url))
            .field("alert_channel_id", &self.alert_channel_id)
            .field(
                "default_escalation_channel_id",
                &self.default_escalation_channel_id,
            )
            .field("war_room_prefix", &self.war_room_prefix)
            .field("verify_ssl", &self.verify_ssl)
            .field("ca_bundle", &self.ca_bundle)
            .field(
                "https_proxy",
                &self.https_proxy.as_deref().map(redact_secrets),
            )
            .finish()
    }
}

impl SlackConfig {
    pub fn has_bot_token(&self) -> bool {
        !self.bot_token.trim().is_empty()
    }

    pub fn has_webhook(&self) -> bool {
        !self.webhook_url.trim().is_empty()
    }

    pub fn effective_delivery_mode(&self) -> SlackDeliveryMode {
        match self.delivery_mode {
            SlackDeliveryMode::BotApi if self.has_bot_token() => SlackDeliveryMode::BotApi,
            SlackDeliveryMode::IncomingWebhook if self.has_webhook() => {
                SlackDeliveryMode::IncomingWebhook
            }
            _ if self.has_webhook() => SlackDeliveryMode::IncomingWebhook,
            _ if self.has_bot_token() => SlackDeliveryMode::BotApi,
            _ => self.delivery_mode,
        }
    }

    pub fn validated_api_base_url(&self) -> Result<String, ConnectorError> {
        validate_slack_api_base_url(&self.api_base_url)
    }

    pub fn validated_webhook_url(&self) -> Result<String, ConnectorError> {
        let raw = self.webhook_url.trim();
        if raw.is_empty() {
            return Err(ConnectorError::NotConfigured(
                "Slack webhook_url is not configured.".into(),
            ));
        }
        let parsed = validate_public_https_url(raw)?;
        if parsed.fragment().is_some() {
            return Err(ConnectorError::GuardBlocked(
                "Slack webhook_url must not contain a URL fragment.".into(),
            ));
        }
        Ok(parsed.into())
    }
}

pub fn validate_slack_id(raw: &str, label: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    validate_and_encode_path_segment(trimmed).map_err(|_| {
        ConnectorError::GuardBlocked(format!(
            "Slack {label} contains forbidden traversal, delimiter, or control characters."
        ))
    })?;
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(ConnectorError::GuardBlocked(format!(
            "Slack {label} must contain only alphanumeric, '-', or '_' characters."
        )));
    }
    Ok(trimmed.to_string())
}

pub fn validate_slack_ts(raw: &str) -> Result<String, ConnectorError> {
    let t = raw.trim();
    if t.is_empty()
        || !t.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || t.starts_with('.')
        || t.ends_with('.')
        || t.contains("..")
    {
        return Err(ConnectorError::GuardBlocked(
            "Invalid Slack message timestamp.".into(),
        ));
    }
    Ok(t.to_string())
}

pub fn sanitize_slack_channel_name(prefix: &str, slug: &str) -> Result<String, ConnectorError> {
    let p = prefix.trim();
    let s = slug.trim();
    let combined = if p.is_empty() {
        s.to_string()
    } else if s.is_empty() {
        p.to_string()
    } else if p.ends_with('-') || p.ends_with('_') || s.starts_with('-') || s.starts_with('_') {
        format!("{p}{s}")
    } else {
        format!("{p}-{s}")
    };
    let mut out = String::with_capacity(combined.len().min(80));
    let mut prev_dash = false;
    for ch in combined.chars() {
        let lower = ch.to_ascii_lowercase();
        let mapped = if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '_' {
            prev_dash = false;
            Some(lower)
        } else if !prev_dash {
            prev_dash = true;
            Some('-')
        } else {
            None
        };
        if let Some(c) = mapped {
            if out.len() >= 80 {
                break;
            }
            out.push(c);
        }
    }
    let clean = out.trim_matches(|c| c == '-' || c == '_').to_string();
    if clean.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "Slack war room channel name is empty after sanitization.".into(),
        ));
    }
    Ok(clean)
}

pub fn sanitize_slack_emoji(raw: &str) -> Result<String, ConnectorError> {
    let clean = raw.trim().trim_matches(':');
    if clean.is_empty()
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))
    {
        return Err(ConnectorError::GuardBlocked(
            "Invalid Slack reaction emoji name.".into(),
        ));
    }
    Ok(clean.to_ascii_lowercase())
}

pub fn parse_slack_envelope(res: TransportResponse) -> Result<Value, ConnectorError> {
    if res.status == 429 {
        let retry = res
            .headers
            .get("retry-after")
            .map(String::as_str)
            .unwrap_or("unknown");
        return Err(ConnectorError::Upstream {
            status: 429,
            detail: redact_secrets(&format!("Slack rate limited (Retry-After: {retry}s)")),
        });
    }
    let ok_res = res.ensure_success()?;
    let body = ok_res.json()?;
    if body.get("ok").and_then(Value::as_bool) != Some(true) {
        let err = body
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknown_slack_error");
        let needed = body
            .get("needed")
            .and_then(Value::as_str)
            .map(|n| format!(" (needed scope: {n})"))
            .unwrap_or_default();
        return Err(ConnectorError::Upstream {
            status: 200,
            detail: redact_secrets(&format!("Slack API error: {err}{needed}")),
        });
    }
    Ok(body)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SlackAuthInfo {
    pub team: String,
    pub team_id: String,
    pub user: String,
    pub user_id: String,
    pub bot_id: String,
    pub url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SlackChannel {
    pub id: String,
    pub name: String,
    pub is_channel: bool,
    pub is_private: bool,
    pub is_archived: bool,
    pub is_member: bool,
    pub topic: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SlackMessage {
    pub ts: String,
    pub thread_ts: String,
    pub user: String,
    pub text: String,
    pub reply_count: u64,
    pub raw: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SlackUser {
    pub id: String,
    pub team_id: String,
    pub name: String,
    pub real_name: String,
    pub display_name: String,
    pub email: String,
    pub tz: String,
    pub is_bot: bool,
    pub is_admin: bool,
    pub deleted: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SlackField {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SlackAlertEscalationRequest {
    pub channel_id: Option<String>,
    pub alert_title: String,
    pub severity: String,
    pub summary: String,
    pub fields: Vec<SlackField>,
    pub thread_ts: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SlackPostedMessage {
    pub channel: String,
    pub ts: String,
    pub used_webhook: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SlackWarRoomRequest {
    pub slug: String,
    pub topic: String,
    pub invite_user_ids: Vec<String>,
    pub is_private: bool,
    pub briefing_title: String,
    pub briefing_summary: String,
    pub severity: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SlackWarRoomResult {
    pub channel_id: String,
    pub channel_name: String,
    pub is_private: bool,
    pub briefing_ts: String,
    pub invited_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SlackCloseoutRequest {
    pub action: String,
    pub external_id: String,
    pub channel_id: Option<String>,
    pub thread_ts: Option<String>,
    pub alert_title: String,
    pub severity: String,
    pub status: String,
    pub disposition: String,
    pub comment: String,
    pub invite_user_ids: Vec<String>,
    pub is_private: bool,
}

pub(crate) fn jstr(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub(crate) fn parse_channel(row: &Value) -> SlackChannel {
    SlackChannel {
        id: jstr(row, "id"),
        name: jstr(row, "name"),
        is_channel: row
            .get("is_channel")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        is_private: row
            .get("is_private")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        is_archived: row
            .get("is_archived")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        is_member: row
            .get("is_member")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        topic: redact_secrets(
            row.pointer("/topic/value")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        ),
    }
}

pub(crate) fn parse_message(row: &Value) -> SlackMessage {
    SlackMessage {
        ts: jstr(row, "ts"),
        thread_ts: jstr(row, "thread_ts"),
        user: jstr(row, "user"),
        text: redact_secrets(&jstr(row, "text")),
        reply_count: row.get("reply_count").and_then(Value::as_u64).unwrap_or(0),
        raw: redact_json_value(row),
    }
}

pub(crate) fn parse_user(row: &Value) -> SlackUser {
    let profile = row.get("profile").unwrap_or(&Value::Null);
    SlackUser {
        id: jstr(row, "id"),
        team_id: jstr(row, "team_id"),
        name: jstr(row, "name"),
        real_name: {
            let r = jstr(row, "real_name");
            if r.is_empty() {
                jstr(profile, "real_name")
            } else {
                r
            }
        },
        display_name: jstr(profile, "display_name"),
        email: jstr(profile, "email"),
        tz: jstr(row, "tz"),
        is_bot: row.get("is_bot").and_then(Value::as_bool).unwrap_or(false),
        is_admin: row
            .get("is_admin")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        deleted: row.get("deleted").and_then(Value::as_bool).unwrap_or(false),
    }
}
