//! Core ServiceNow DTOs: auth config, record type enum, incidents, journals, CMDB, users/groups,
//! legacy create/closeout requests, and attachments.

use super::query::validate_servicenow_table;
use crate::http_client::validate_outbound_url;
use crate::ConnectorError;
use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use std::fmt;
use zeroize::Zeroize;

pub(crate) fn default_true() -> bool {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ServiceNowRecordType {
    #[default]
    #[serde(rename = "incident")]
    Incident,
    #[serde(rename = "sn_customerservice_case")]
    CsmCase,
    #[serde(rename = "sc_req_item")]
    Ritm,
    #[serde(rename = "sn_si_incident")]
    SecOpsSir,
    #[serde(rename = "change_request")]
    ChangeRequest,
}

impl ServiceNowRecordType {
    pub fn table_name(self) -> &'static str {
        match self {
            Self::Incident => "incident",
            Self::CsmCase => "sn_customerservice_case",
            Self::Ritm => "sc_req_item",
            Self::SecOpsSir => "sn_si_incident",
            Self::ChangeRequest => "change_request",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::Incident => "ITSM Incident",
            Self::CsmCase => "CSM Case",
            Self::Ritm => "Service Catalog RITM",
            Self::SecOpsSir => "SecOps SIR",
            Self::ChangeRequest => "Change Request",
        }
    }

    pub fn from_table(raw: &str) -> Result<Self, ConnectorError> {
        match validate_servicenow_table(raw)? {
            "sn_customerservice_case" => Ok(Self::CsmCase),
            "sc_req_item" => Ok(Self::Ritm),
            "sn_si_incident" => Ok(Self::SecOpsSir),
            "change_request" => Ok(Self::ChangeRequest),
            _ => Ok(Self::Incident),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ChangeType {
    #[serde(rename = "standard")]
    Standard,
    #[default]
    #[serde(rename = "normal")]
    Normal,
    #[serde(rename = "emergency")]
    Emergency,
}

impl ChangeType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Normal => "normal",
            Self::Emergency => "emergency",
        }
    }

    pub fn parse_strict(raw: &str) -> Result<Self, ConnectorError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "normal" => Ok(Self::Normal),
            "standard" => Ok(Self::Standard),
            "emergency" => Ok(Self::Emergency),
            other => Err(ConnectorError::GuardBlocked(format!(
                "Unsupported ServiceNow change_type '{other}'; expected standard, normal, or emergency."
            ))),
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
    #[serde(default)]
    pub subcategory: String,
    #[serde(default)]
    pub contact_type: String,
    #[serde(default)]
    pub account: String,
    #[serde(default)]
    pub contact: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub resolution_code: String,
    #[serde(default)]
    pub request_number: String,
    #[serde(default)]
    pub cat_item: String,
    #[serde(default)]
    pub requested_for: String,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub change_type: String,
    #[serde(default)]
    pub justification: String,
    #[serde(default)]
    pub backout_plan: String,
    #[serde(default)]
    pub implementation_plan: String,
    #[serde(default)]
    pub test_plan: String,
    #[serde(default)]
    pub risk_impact_analysis: String,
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
    #[serde(default)]
    pub company: String,
    #[serde(default)]
    pub phone: String,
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
#[serde(default)]
pub struct ServiceNowCreateChangeRequest {
    pub short_description: String,
    pub description: String,
    #[serde(alias = "type")]
    pub change_type: ChangeType,
    pub category: Option<String>,
    pub state: Option<String>,
    pub impact: Option<String>,
    pub urgency: Option<String>,
    pub priority: Option<String>,
    pub risk: Option<String>,
    pub assignment_group: Option<String>,
    pub assigned_to: Option<String>,
    pub cmdb_ci: Option<String>,
    pub requested_by: Option<String>,
    pub company: Option<String>,
    pub justification: Option<String>,
    pub backout_plan: Option<String>,
    pub implementation_plan: Option<String>,
    pub test_plan: Option<String>,
    pub risk_impact_analysis: Option<String>,
    pub work_notes: Option<String>,
    pub correlation_id: Option<String>,
    pub correlation_display: Option<String>,
    pub extra_fields: std::collections::BTreeMap<String, String>,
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
