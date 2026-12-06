use crate::email_util::redact_json_value;
use crate::http_client::{
    validate_and_encode_path_segment, validate_outbound_url, validate_public_https_url,
};
use crate::ConnectorError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use std::fmt;
use url::Url;
use zeroize::Zeroize;

pub(crate) fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

fn default_true() -> bool {
    true
}

fn mask_secret(val: &str) -> &'static str {
    if val.is_empty() {
        ""
    } else {
        "[REDACTED]"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum XMattersAuthMode {
    #[default]
    #[serde(rename = "api_key")]
    ApiKey,
    #[serde(rename = "basic")]
    Basic,
    #[serde(rename = "oauth2")]
    OAuth2,
}

impl XMattersAuthMode {
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "basic" => Self::Basic,
            "oauth2" | "oauth" | "bearer" => Self::OAuth2,
            _ => Self::ApiKey,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct XMattersConfig {
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub auth_mode: XMattersAuthMode,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub api_secret: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub flow_trigger_url: String,
    #[serde(default)]
    pub default_group: String,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for XMattersConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            auth_mode: XMattersAuthMode::ApiKey,
            api_key: String::new(),
            api_secret: String::new(),
            username: String::new(),
            password: String::new(),
            client_id: String::new(),
            flow_trigger_url: String::new(),
            default_group: String::new(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl Drop for XMattersConfig {
    fn drop(&mut self) {
        self.api_key.zeroize();
        self.api_secret.zeroize();
        self.password.zeroize();
        self.flow_trigger_url.zeroize();
    }
}

impl fmt::Debug for XMattersConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XMattersConfig")
            .field("base_url", &redact_secrets(&self.base_url))
            .field("auth_mode", &self.auth_mode)
            .field("api_key", &mask_secret(&self.api_key))
            .field("api_secret", &mask_secret(&self.api_secret))
            .field("username", &self.username)
            .field("password", &mask_secret(&self.password))
            .field("client_id", &self.client_id)
            .field("flow_trigger_url", &mask_secret(&self.flow_trigger_url))
            .field("default_group", &self.default_group)
            .field("verify_ssl", &self.verify_ssl)
            .field("ca_bundle", &self.ca_bundle)
            .field(
                "https_proxy",
                &self.https_proxy.as_deref().map(redact_secrets),
            )
            .finish()
    }
}

impl XMattersConfig {
    pub fn has_credentials(&self) -> bool {
        if self.base_url.trim().is_empty() {
            return false;
        }
        let ok = |s: &str| !s.trim().is_empty();
        match self.auth_mode {
            XMattersAuthMode::ApiKey => ok(&self.api_key) && ok(&self.api_secret),
            XMattersAuthMode::Basic => ok(&self.username) && ok(&self.password),
            XMattersAuthMode::OAuth2 => {
                ok(&self.client_id) && ok(&self.username) && ok(&self.password)
            }
        }
    }

    pub fn validated_base_url(&self) -> Result<String, ConnectorError> {
        let parsed = validate_outbound_url(&self.base_url)?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ConnectorError::GuardBlocked(
                "xMatters base_url must not embed credentials.".into(),
            ));
        }
        let trimmed = self.base_url.trim().trim_end_matches('/');
        let root = trimmed
            .strip_suffix("/api/xm/1")
            .unwrap_or(trimmed)
            .trim_end_matches('/');
        Ok(root.to_string())
    }

    pub fn validated_flow_trigger_url(
        &self,
        override_url: Option<&str>,
    ) -> Result<String, ConnectorError> {
        let override_trimmed = override_url.map(str::trim).filter(|s| !s.is_empty());
        let raw = override_trimmed.unwrap_or_else(|| self.flow_trigger_url.trim());
        if raw.is_empty() {
            return Err(ConnectorError::NotConfigured(
                "xMatters flow_trigger_url is not configured.".into(),
            ));
        }
        let parsed = validate_public_https_url(raw)?;
        if override_trimmed.is_some() {
            let base = self.validated_base_url().map_err(|_| {
                ConnectorError::GuardBlocked(
                    "xMatters trigger_url_override requires a valid configured base_url.".into(),
                )
            })?;
            let base_parsed = Url::parse(&base).map_err(|_| {
                ConnectorError::GuardBlocked("Invalid xMatters base_url for origin check.".into())
            })?;
            if !same_origin(&parsed, &base_parsed) {
                return Err(ConnectorError::GuardBlocked(
                    "xMatters trigger_url_override must match configured base_url origin.".into(),
                ));
            }
        }
        Ok(raw.to_string())
    }
}

pub fn validate_xm_id(raw: &str) -> Result<String, ConnectorError> {
    validate_and_encode_path_segment(raw)
}

pub fn normalize_xm_incident_status(raw: &str) -> Result<&'static str, ConnectorError> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "OPEN" => Ok("OPEN"),
        "IN_PROGRESS" | "INVESTIGATING" => Ok("IN_PROGRESS"),
        "MITIGATED" => Ok("MITIGATED"),
        "RESOLVED" | "CLOSED" => Ok("RESOLVED"),
        "REJECTED" | "FALSE_POSITIVE" | "CANCELLED" => Ok("REJECTED"),
        other => Err(ConnectorError::GuardBlocked(format!(
            "Unsupported xMatters incident status '{other}'."
        ))),
    }
}

pub fn normalize_xm_event_status(raw: &str) -> Result<&'static str, ConnectorError> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "ACTIVE" => Ok("ACTIVE"),
        "SUSPENDED" => Ok("SUSPENDED"),
        "TERMINATED" => Ok("TERMINATED"),
        other => Err(ConnectorError::GuardBlocked(format!(
            "Unsupported xMatters event status '{other}'; allowed: ACTIVE, SUSPENDED, TERMINATED."
        ))),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct XMattersOnCallMember {
    pub position: u32,
    pub delay: u32,
    pub escalation_type: String,
    pub member_id: String,
    pub target_name: String,
    pub first_name: String,
    pub last_name: String,
    pub recipient_type: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct XMattersOnCallShift {
    pub group_id: String,
    pub group_name: String,
    pub shift_id: String,
    pub shift_name: String,
    pub members: Vec<XMattersOnCallMember>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct XMattersIncident {
    pub id: String,
    pub incident_id: String,
    pub summary: String,
    pub description: String,
    pub status: String,
    pub severity: String,
    pub commander: String,
    pub created_at: String,
    pub raw: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct XMattersTimelineEntry {
    pub id: String,
    pub text: String,
    pub author: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct XMattersEvent {
    pub id: String,
    pub event_id: String,
    pub priority: String,
    pub status: String,
    pub created: String,
    pub recipients: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct XMattersGroup {
    pub id: String,
    pub target_name: String,
    pub status: String,
    pub description: String,
    pub site_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct XMattersGroupMember {
    pub id: String,
    pub target_name: String,
    pub recipient_type: String,
    pub first_name: String,
    pub last_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct XMattersPerson {
    pub id: String,
    pub target_name: String,
    pub web_login: String,
    pub first_name: String,
    pub last_name: String,
    pub status: String,
    pub email: String,
    pub site_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct XMattersCreateIncidentRequest {
    pub summary: String,
    pub description: String,
    pub severity: String,
    pub status: Option<String>,
    pub commander_id: Option<String>,
    pub initiating_event_id: Option<String>,
    pub resolver_target_names: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct XMattersFlowTriggerRequest {
    pub summary: String,
    pub description: String,
    pub severity: String,
    pub recipients: Vec<String>,
    pub alert_id: Option<String>,
    pub trigger_url_override: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct XMattersFlowTriggerResult {
    pub accepted: bool,
    pub request_id: String,
    pub status_code: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct XMattersCloseoutRequest {
    pub action: String,
    pub target_id: String,
    pub summary: String,
    pub severity: String,
    pub comment: String,
    pub recipients: Vec<String>,
}

pub(crate) fn jstr(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| {
            x.as_str()
                .map(|s| s.trim().to_string())
                .or_else(|| (x.is_number() || x.is_boolean()).then(|| x.to_string()))
        })
        .unwrap_or_default()
}

pub(crate) fn parse_on_call_shift(row: &Value) -> XMattersOnCallShift {
    let grp = row.get("group").unwrap_or(&Value::Null);
    let shift = row.get("shift").unwrap_or(&Value::Null);
    let members = row
        .pointer("/members/data")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|item| {
                    let m = item.get("member").unwrap_or(&Value::Null);
                    XMattersOnCallMember {
                        position: item.get("position").and_then(Value::as_u64).unwrap_or(0) as u32,
                        delay: item.get("delay").and_then(Value::as_u64).unwrap_or(0) as u32,
                        escalation_type: jstr(item, "escalationType"),
                        member_id: jstr(m, "id"),
                        target_name: jstr(m, "targetName"),
                        first_name: jstr(m, "firstName"),
                        last_name: jstr(m, "lastName"),
                        recipient_type: jstr(m, "recipientType"),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    XMattersOnCallShift {
        group_id: jstr(grp, "id"),
        group_name: jstr(grp, "targetName"),
        shift_id: jstr(shift, "id"),
        shift_name: jstr(shift, "name"),
        members,
    }
}

pub(crate) fn parse_incident(row: &Value) -> XMattersIncident {
    let cmd = row.get("commander").unwrap_or(&Value::Null);
    let commander = [jstr(cmd, "targetName"), jstr(cmd, "id")]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or_default();
    XMattersIncident {
        id: jstr(row, "id"),
        incident_id: jstr(row, "incidentId"),
        summary: redact_secrets(&jstr(row, "summary")),
        description: redact_secrets(&jstr(row, "description")),
        status: jstr(row, "status"),
        severity: jstr(row, "severity"),
        commander,
        created_at: {
            let c = jstr(row, "createdDateTime");
            if c.is_empty() {
                jstr(row, "createdAt")
            } else {
                c
            }
        },
        raw: redact_json_value(row),
    }
}

pub(crate) fn parse_event(row: &Value) -> XMattersEvent {
    let recipients = row
        .pointer("/recipients/data")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|r| {
                    let t = jstr(r, "targetName");
                    if !t.is_empty() {
                        Some(t)
                    } else {
                        let id = jstr(r, "id");
                        (!id.is_empty()).then_some(id)
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    XMattersEvent {
        id: jstr(row, "id"),
        event_id: jstr(row, "eventId"),
        priority: jstr(row, "priority"),
        status: jstr(row, "status"),
        created: jstr(row, "created"),
        recipients,
    }
}

pub(crate) fn parse_group(row: &Value) -> XMattersGroup {
    XMattersGroup {
        id: jstr(row, "id"),
        target_name: jstr(row, "targetName"),
        status: jstr(row, "status"),
        description: redact_secrets(&jstr(row, "description")),
        site_name: jstr(row.get("site").unwrap_or(&Value::Null), "name"),
    }
}

pub(crate) fn parse_group_member(row: &Value) -> XMattersGroupMember {
    let m = row.get("member").unwrap_or(row);
    XMattersGroupMember {
        id: jstr(m, "id"),
        target_name: jstr(m, "targetName"),
        recipient_type: jstr(m, "recipientType"),
        first_name: jstr(m, "firstName"),
        last_name: jstr(m, "lastName"),
    }
}

pub(crate) fn parse_person_with_devices(row: &Value) -> XMattersPerson {
    let email = row
        .pointer("/devices/data")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter().find_map(|d| {
                let is_email = jstr(d, "deviceType").eq_ignore_ascii_case("EMAIL");
                let addr = jstr(d, "emailAddress");
                (is_email && !addr.is_empty()).then_some(addr)
            })
        })
        .unwrap_or_default();
    XMattersPerson {
        id: jstr(row, "id"),
        target_name: jstr(row, "targetName"),
        web_login: jstr(row, "webLogin"),
        first_name: jstr(row, "firstName"),
        last_name: jstr(row, "lastName"),
        status: jstr(row, "status"),
        email,
        site_name: jstr(row.get("site").unwrap_or(&Value::Null), "name"),
    }
}
