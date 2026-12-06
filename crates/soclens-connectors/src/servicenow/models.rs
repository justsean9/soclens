use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::ConnectorError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use std::fmt;
use zeroize::Zeroize;

fn default_true() -> bool {
    true
}

fn default_snow_table() -> String {
    "incident".into()
}

fn mask_secret(val: &str) -> &'static str {
    if val.is_empty() {
        ""
    } else {
        "[REDACTED]"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ServiceNowAuthMode {
    #[serde(rename = "basic")]
    Basic,
    #[default]
    #[serde(rename = "oauth2_client_credentials")]
    OAuth2ClientCredentials,
    #[serde(rename = "oauth2_password")]
    OAuth2Password,
}

impl ServiceNowAuthMode {
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "basic" => Self::Basic,
            "oauth2_password" | "password" | "ropc" => Self::OAuth2Password,
            _ => Self::OAuth2ClientCredentials,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ServiceNowConfig {
    #[serde(default)]
    pub instance_url: String,
    #[serde(default)]
    pub auth_mode: ServiceNowAuthMode,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default = "default_snow_table")]
    pub table: String,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for ServiceNowConfig {
    fn default() -> Self {
        Self {
            instance_url: String::new(),
            auth_mode: ServiceNowAuthMode::OAuth2ClientCredentials,
            username: String::new(),
            password: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            table: default_snow_table(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl Drop for ServiceNowConfig {
    fn drop(&mut self) {
        self.password.zeroize();
        self.client_secret.zeroize();
    }
}

impl fmt::Debug for ServiceNowConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceNowConfig")
            .field("instance_url", &redact_secrets(&self.instance_url))
            .field("auth_mode", &self.auth_mode)
            .field("username", &self.username)
            .field("password", &mask_secret(&self.password))
            .field("client_id", &self.client_id)
            .field("client_secret", &mask_secret(&self.client_secret))
            .field("table", &self.table)
            .field("verify_ssl", &self.verify_ssl)
            .field("ca_bundle", &self.ca_bundle)
            .field(
                "https_proxy",
                &self.https_proxy.as_deref().map(redact_secrets),
            )
            .finish()
    }
}

impl ServiceNowConfig {
    pub fn has_credentials(&self) -> bool {
        if self.instance_url.trim().is_empty() {
            return false;
        }
        let non_empty = |s: &str| !s.trim().is_empty();
        match self.auth_mode {
            ServiceNowAuthMode::Basic => non_empty(&self.username) && non_empty(&self.password),
            ServiceNowAuthMode::OAuth2ClientCredentials => {
                non_empty(&self.client_id) && non_empty(&self.client_secret)
            }
            ServiceNowAuthMode::OAuth2Password => {
                non_empty(&self.client_id)
                    && non_empty(&self.client_secret)
                    && non_empty(&self.username)
                    && non_empty(&self.password)
            }
        }
    }

    pub fn validated_base_url(&self) -> Result<String, ConnectorError> {
        let parsed = validate_outbound_url(&self.instance_url)?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ConnectorError::GuardBlocked(
                "ServiceNow instance_url must not embed credentials.".into(),
            ));
        }
        Ok(self.instance_url.trim().trim_end_matches('/').to_string())
    }

    pub fn resolved_table(&self) -> Result<&'static str, ConnectorError> {
        validate_servicenow_table(&self.table)
    }
}

pub fn validate_servicenow_table(raw: &str) -> Result<&'static str, ConnectorError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "incident" => Ok("incident"),
        "sn_si_incident" => Ok("sn_si_incident"),
        other => Err(ConnectorError::GuardBlocked(format!(
            "Unsupported ServiceNow incident table '{other}'; allowed: incident, sn_si_incident."
        ))),
    }
}

pub fn sanitize_snow_query_term(raw: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.chars().any(char::is_control) {
        return Err(ConnectorError::GuardBlocked(
            "ServiceNow query term cannot contain control characters.".into(),
        ));
    }
    let clean: String = trimmed
        .chars()
        .filter(|c| !matches!(c, '^' | '\r' | '\n'))
        .take(256)
        .collect();
    Ok(clean.trim().to_string())
}

pub fn sanitize_attachment_filename(raw: &str) -> Result<String, ConnectorError> {
    let t = raw.trim();
    if t.is_empty()
        || t.contains("..")
        || t.contains('/')
        || t.contains('\\')
        || t.chars().any(char::is_control)
    {
        return Err(ConnectorError::GuardBlocked(
            "ServiceNow attachment filename contains forbidden path or control characters.".into(),
        ));
    }
    let clean: String = t
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(128)
        .collect();
    let final_name = clean.trim_matches('.');
    if final_name.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "ServiceNow attachment filename is empty after sanitization.".into(),
        ));
    }
    Ok(final_name.to_string())
}

pub fn validate_snow_sys_id(raw: &str) -> Result<String, ConnectorError> {
    let encoded = validate_and_encode_path_segment(raw)?;
    if raw.contains('^') {
        return Err(ConnectorError::GuardBlocked(
            "ServiceNow identifier contains forbidden query delimiter '^'.".into(),
        ));
    }
    Ok(encoded)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowIncident {
    pub sys_id: String,
    pub number: String,
    pub table: String,
    pub short_description: String,
    pub description: String,
    pub state: String,
    pub state_label: String,
    pub priority: String,
    pub impact: String,
    pub urgency: String,
    pub category: String,
    pub assignment_group: String,
    pub assigned_to: String,
    pub caller_id: String,
    pub cmdb_ci: String,
    pub company: String,
    pub close_code: String,
    pub close_notes: String,
    pub created_on: String,
    pub updated_on: String,
    pub url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowJournalEntry {
    pub sys_id: String,
    pub element: String,
    pub value: String,
    pub created_by: String,
    pub created_on: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowIncidentDetail {
    pub incident: ServiceNowIncident,
    pub journal_entries: Vec<ServiceNowJournalEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowCi {
    pub sys_id: String,
    pub name: String,
    pub sys_class_name: String,
    pub ip_address: String,
    pub fqdn: String,
    pub host_name: String,
    pub os: String,
    pub install_status: String,
    pub operational_status: String,
    pub environment: String,
    pub owned_by: String,
    pub support_group: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowUser {
    pub sys_id: String,
    pub user_name: String,
    pub name: String,
    pub first_name: String,
    pub last_name: String,
    pub email: String,
    pub active: bool,
    pub title: String,
    pub department: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowGroup {
    pub sys_id: String,
    pub name: String,
    pub description: String,
    pub email: String,
    pub manager: String,
    pub active: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowUserLookupResult {
    pub users: Vec<ServiceNowUser>,
    pub groups: Vec<ServiceNowGroup>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceNowCreateIncidentRequest {
    pub short_description: String,
    pub description: String,
    pub table: Option<String>,
    pub impact: Option<String>,
    pub urgency: Option<String>,
    pub priority: Option<String>,
    pub category: Option<String>,
    pub assignment_group: Option<String>,
    pub assigned_to: Option<String>,
    pub caller_id: Option<String>,
    pub cmdb_ci: Option<String>,
    pub work_notes: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowCreatedIncident {
    pub sys_id: String,
    pub number: String,
    pub table: String,
    pub url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceNowCloseoutRequest {
    pub sys_id: String,
    pub table: Option<String>,
    pub status: String,
    pub disposition: String,
    pub work_notes: String,
    pub close_code: Option<String>,
    pub close_notes: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowAttachment {
    pub sys_id: String,
    pub file_name: String,
    pub table_name: String,
    pub table_sys_id: String,
    pub content_type: String,
    pub size_bytes: u64,
}

pub(crate) fn snow_val(row: &Value, key: &str) -> String {
    match row.get(key) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Object(obj)) => obj
            .get("value")
            .or_else(|| obj.get("display_value"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
        Some(v) if v.is_number() || v.is_boolean() => v.to_string(),
        _ => String::new(),
    }
}

pub(crate) fn snow_disp(row: &Value, key: &str) -> String {
    if let Some(s) = row
        .get(key)
        .and_then(Value::as_object)
        .and_then(|o| o.get("display_value"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return s.to_string();
    }
    snow_val(row, key)
}

pub fn parse_servicenow_incident(row: &Value, table: &str, base_url: &str) -> ServiceNowIncident {
    let sys_id = snow_val(row, "sys_id");
    let url = if !base_url.is_empty() && !sys_id.is_empty() {
        format!("{base_url}/nav_to.do?uri={table}.do?sys_id={sys_id}")
    } else {
        String::new()
    };
    ServiceNowIncident {
        sys_id,
        number: snow_disp(row, "number"),
        table: table.to_string(),
        short_description: redact_secrets(&snow_disp(row, "short_description")),
        description: redact_secrets(&snow_disp(row, "description")),
        state: snow_val(row, "state"),
        state_label: snow_disp(row, "state"),
        priority: snow_val(row, "priority"),
        impact: snow_val(row, "impact"),
        urgency: snow_val(row, "urgency"),
        category: snow_disp(row, "category"),
        assignment_group: snow_disp(row, "assignment_group"),
        assigned_to: snow_disp(row, "assigned_to"),
        caller_id: snow_disp(row, "caller_id"),
        cmdb_ci: snow_disp(row, "cmdb_ci"),
        company: snow_disp(row, "company"),
        close_code: snow_disp(row, "close_code"),
        close_notes: redact_secrets(&snow_disp(row, "close_notes")),
        created_on: snow_val(row, "sys_created_on"),
        updated_on: snow_val(row, "sys_updated_on"),
        url,
    }
}

pub(crate) fn parse_journal_entry(r: &Value) -> ServiceNowJournalEntry {
    ServiceNowJournalEntry {
        sys_id: snow_val(r, "sys_id"),
        element: snow_val(r, "element"),
        value: redact_secrets(&snow_val(r, "value")),
        created_by: snow_disp(r, "sys_created_by"),
        created_on: snow_val(r, "sys_created_on"),
    }
}

pub(crate) fn parse_ci(r: &Value) -> ServiceNowCi {
    ServiceNowCi {
        sys_id: snow_val(r, "sys_id"),
        name: snow_disp(r, "name"),
        sys_class_name: snow_disp(r, "sys_class_name"),
        ip_address: snow_val(r, "ip_address"),
        fqdn: snow_val(r, "fqdn"),
        host_name: snow_val(r, "host_name"),
        os: snow_disp(r, "os"),
        install_status: snow_disp(r, "install_status"),
        operational_status: snow_disp(r, "operational_status"),
        environment: snow_disp(r, "environment"),
        owned_by: snow_disp(r, "owned_by"),
        support_group: snow_disp(r, "support_group"),
    }
}

pub(crate) fn parse_user(r: &Value) -> ServiceNowUser {
    ServiceNowUser {
        sys_id: snow_val(r, "sys_id"),
        user_name: snow_val(r, "user_name"),
        name: snow_disp(r, "name"),
        first_name: snow_val(r, "first_name"),
        last_name: snow_val(r, "last_name"),
        email: snow_val(r, "email"),
        active: snow_val(r, "active").eq_ignore_ascii_case("true"),
        title: snow_val(r, "title"),
        department: snow_disp(r, "department"),
    }
}

pub(crate) fn parse_group(r: &Value) -> ServiceNowGroup {
    ServiceNowGroup {
        sys_id: snow_val(r, "sys_id"),
        name: snow_disp(r, "name"),
        description: redact_secrets(&snow_val(r, "description")),
        email: snow_val(r, "email"),
        manager: snow_disp(r, "manager"),
        active: snow_val(r, "active").eq_ignore_ascii_case("true"),
    }
}
