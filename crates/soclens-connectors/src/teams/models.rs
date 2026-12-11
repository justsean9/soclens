use crate::http_client::{validate_and_encode_path_segment, validate_public_https_url};
use crate::slack::validate_target_slug;
use crate::target_json_guard::{
    de_null_string, looks_like_inline_notification_secret, parse_notification_json_array,
    MAX_NOTIFICATION_TARGETS,
};
use crate::ConnectorError;
use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use std::collections::HashSet;
use std::fmt;
use zeroize::Zeroize;

const ALLOWED_MICROSOFT_GRAPH_HOSTS: &[&str] = &[
    "graph.microsoft.com",
    "graph.microsoft.us",
    "dod-graph.microsoft.us",
    "microsoftgraph.chinacloudapi.cn",
];

/// Validate and canonicalize a Microsoft Graph API base URL against official Microsoft Graph
/// commercial and sovereign cloud origins so `graph_access_token` Bearer auth can never be
/// exfiltrated to RFC 1918, metadata, loopback, or arbitrary public origins.
pub fn validate_teams_graph_base_url(raw: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    let candidate = if trimmed.is_empty() {
        "https://graph.microsoft.com/v1.0"
    } else {
        trimmed
    };
    let parsed = validate_public_https_url(candidate)?;
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConnectorError::GuardBlocked(
            "Teams graph_base_url must not contain query parameters or fragments.".into(),
        ));
    }
    if parsed.port().is_some_and(|p| p != 443) {
        return Err(ConnectorError::GuardBlocked(
            "Teams graph_base_url must use standard HTTPS port 443.".into(),
        ));
    }
    let host = parsed
        .host_str()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !ALLOWED_MICROSOFT_GRAPH_HOSTS.contains(&host.as_str()) {
        return Err(ConnectorError::GuardBlocked(format!(
            "Teams graph_base_url host '{host}' is not an official Microsoft Graph origin."
        )));
    }
    let path = parsed.path().trim_end_matches('/');
    let canonical_path = match path {
        "" | "/v1.0" => "/v1.0",
        "/beta" => "/beta",
        _ => {
            return Err(ConnectorError::GuardBlocked(
                "Teams graph_base_url path must be '/v1.0' or '/beta'.".into(),
            ));
        }
    };
    Ok(format!("https://{host}{canonical_path}"))
}

fn default_true() -> bool {
    true
}

fn default_graph_base_url() -> String {
    "https://graph.microsoft.com/v1.0".into()
}

fn mask_secret(val: &str) -> &'static str {
    if val.is_empty() {
        ""
    } else {
        "[REDACTED]"
    }
}

/// Supported strictly one-way Microsoft Teams outbound delivery modes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeamsDeliveryMode {
    /// Modern Power Automate / Teams Workflows HTTP trigger URL (Adaptive Card attachment).
    #[default]
    WorkflowWebhook,
    /// Legacy O365 Incoming Webhook connector JSON compatibility.
    LegacyConnector,
    /// Optional Microsoft Graph Channel Messages API (`POST /teams/{id}/channels/{id}/messages`).
    GraphApi,
}

impl TeamsDeliveryMode {
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "legacy" | "legacy_connector" | "o365_connector" => Self::LegacyConnector,
            "graph" | "graph_api" | "ms_graph" => Self::GraphApi,
            _ => Self::WorkflowWebhook,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::WorkflowWebhook => "workflow_webhook",
            Self::LegacyConnector => "legacy_connector",
            Self::GraphApi => "graph_api",
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TeamsConfig {
    #[serde(default)]
    pub delivery_mode: TeamsDeliveryMode,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default = "default_graph_base_url")]
    pub graph_base_url: String,
    #[serde(default)]
    pub graph_access_token: String,
    #[serde(default)]
    pub team_id: String,
    #[serde(default)]
    pub channel_id: String,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for TeamsConfig {
    fn default() -> Self {
        Self {
            delivery_mode: TeamsDeliveryMode::WorkflowWebhook,
            webhook_url: String::new(),
            graph_base_url: default_graph_base_url(),
            graph_access_token: String::new(),
            team_id: String::new(),
            channel_id: String::new(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl Drop for TeamsConfig {
    fn drop(&mut self) {
        self.webhook_url.zeroize();
        self.graph_access_token.zeroize();
    }
}

impl fmt::Debug for TeamsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TeamsConfig")
            .field("delivery_mode", &self.delivery_mode)
            .field("webhook_url", &mask_secret(&self.webhook_url))
            .field("graph_base_url", &redact_secrets(&self.graph_base_url))
            .field("graph_access_token", &mask_secret(&self.graph_access_token))
            .field("team_id", &self.team_id)
            .field("channel_id", &self.channel_id)
            .field("verify_ssl", &self.verify_ssl)
            .field("ca_bundle", &self.ca_bundle)
            .field(
                "https_proxy",
                &self.https_proxy.as_deref().map(redact_secrets),
            )
            .finish()
    }
}

impl TeamsConfig {
    pub fn has_webhook(&self) -> bool {
        !self.webhook_url.trim().is_empty()
    }

    pub fn has_graph_credentials(&self) -> bool {
        !self.graph_access_token.trim().is_empty()
            && !self.team_id.trim().is_empty()
            && !self.channel_id.trim().is_empty()
    }

    pub fn is_configured(&self) -> bool {
        match self.delivery_mode {
            TeamsDeliveryMode::WorkflowWebhook | TeamsDeliveryMode::LegacyConnector => {
                self.has_webhook()
            }
            TeamsDeliveryMode::GraphApi => self.has_graph_credentials(),
        }
    }

    pub fn validated_webhook_url(&self) -> Result<String, ConnectorError> {
        let raw = self.webhook_url.trim();
        if raw.is_empty() {
            return Err(ConnectorError::NotConfigured(
                "Microsoft Teams webhook_url is not configured.".into(),
            ));
        }
        let parsed = validate_public_https_url(raw)?;
        if parsed.fragment().is_some() {
            return Err(ConnectorError::GuardBlocked(
                "Microsoft Teams webhook_url must not contain a URL fragment.".into(),
            ));
        }
        Ok(parsed.into())
    }

    pub fn validated_graph_base_url(&self) -> Result<String, ConnectorError> {
        validate_teams_graph_base_url(&self.graph_base_url)
    }
}

/// Validate and URL-encode a Microsoft Teams Graph team ID (GUID/opaque identifier).
pub fn validate_teams_graph_id(raw: &str, label: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(ConnectorError::GuardBlocked(format!(
            "Microsoft Teams {label} must be 1..=256 characters."
        )));
    }
    validate_and_encode_path_segment(trimmed).map_err(|_| {
        ConnectorError::GuardBlocked(format!(
            "Microsoft Teams {label} contains forbidden traversal, delimiter, or control characters."
        ))
    })
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TeamsFact {
    pub title: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TeamsNotificationLink {
    pub label: String,
    pub url: String,
}

/// Rich one-way Microsoft Teams notification request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TeamsNotificationRequest {
    pub target_id: Option<String>,
    pub delivery_mode_override: Option<TeamsDeliveryMode>,
    pub team_id_override: Option<String>,
    pub channel_id_override: Option<String>,
    pub title: String,
    pub severity: String,
    pub source: String,
    pub tenant: String,
    pub status: String,
    pub verdict: String,
    pub summary: String,
    pub entities: Vec<String>,
    pub facts: Vec<TeamsFact>,
    pub links: Vec<TeamsNotificationLink>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeamsNotificationResult {
    pub delivered: bool,
    pub delivery_mode: String,
    pub status_code: u16,
    pub message_id: String,
}

/// Named Microsoft Teams target metadata stored in `teams_targets_json` (non-secret fields only).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TeamsTargetMetadata {
    #[serde(default, deserialize_with = "de_null_string")]
    pub id: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub delivery_mode: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub team_id: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub channel_id: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub graph_base_url: String,
    #[serde(default)]
    pub enabled: bool,
}

/// Parse `teams_targets_json` while rejecting unknown fields, reserved/duplicate IDs,
/// raw secrets (including JSON Unicode escapes), and poisoned origins/identifiers.
pub fn parse_teams_targets_json(raw: &str) -> Result<Vec<TeamsTargetMetadata>, ConnectorError> {
    let Some(items) =
        parse_notification_json_array(raw, "teams_targets_json", MAX_NOTIFICATION_TARGETS)?
    else {
        return Ok(Vec::new());
    };
    let mut seen = HashSet::with_capacity(items.len());
    let mut out = Vec::with_capacity(items.len());
    for val in items {
        let mut item: TeamsTargetMetadata = serde_json::from_value(val).map_err(|e| {
            ConnectorError::GuardBlocked(redact_secrets(&format!(
                "Invalid teams_targets_json entry: {e}"
            )))
        })?;
        item.id = validate_target_slug(&item.id)?;
        if item.id == "default" {
            return Err(ConnectorError::GuardBlocked(
                "Teams target id 'default' is reserved for the primary Teams settings.".into(),
            ));
        }
        if !seen.insert(item.id.clone()) {
            return Err(ConnectorError::GuardBlocked(format!(
                "Duplicate Teams target id '{}'.",
                item.id
            )));
        }
        item.delivery_mode = match item.delivery_mode.trim().to_ascii_lowercase().as_str() {
            "" => String::new(),
            "workflow_webhook" | "workflows" | "workflow" => "workflow_webhook".to_string(),
            "legacy" | "legacy_connector" | "o365_connector" => "legacy_connector".to_string(),
            "graph" | "graph_api" | "ms_graph" => "graph_api".to_string(),
            _ => {
                return Err(ConnectorError::GuardBlocked(format!(
                    "Unsupported Teams delivery_mode '{}'.",
                    redact_secrets(item.delivery_mode.trim())
                )));
            }
        };
        let raw_team = item.team_id.trim().to_string();
        if !raw_team.is_empty() {
            validate_teams_graph_id(&raw_team, "team_id")?;
            item.team_id = raw_team;
        } else {
            item.team_id.clear();
        }
        let raw_channel = item.channel_id.trim().to_string();
        if !raw_channel.is_empty() {
            validate_teams_graph_id(&raw_channel, "channel_id")?;
            item.channel_id = raw_channel;
        } else {
            item.channel_id.clear();
        }
        if !item.graph_base_url.trim().is_empty() {
            item.graph_base_url = validate_teams_graph_base_url(&item.graph_base_url)?;
        } else {
            item.graph_base_url.clear();
        }
        if item.name.chars().any(char::is_control)
            || looks_like_inline_notification_secret(&item.name)
        {
            return Err(ConnectorError::GuardBlocked(
                "Teams target name contains forbidden control or secret data.".into(),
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

/// Validate and canonically re-serialize `teams_targets_json` (empty string for blank/empty array).
pub fn canonicalize_teams_targets_json(raw: &str) -> Result<String, ConnectorError> {
    let validated = parse_teams_targets_json(raw)?;
    if validated.is_empty() {
        return Ok(String::new());
    }
    serde_json::to_string(&validated).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!(
            "Failed to canonicalize teams_targets_json: {e}"
        )))
    })
}
