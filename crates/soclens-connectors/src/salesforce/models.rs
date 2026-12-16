//! Salesforce Service Cloud connector configuration, URL validation, and domain models.

use crate::http_client::{
    is_loopback_host, is_public_ip, validate_outbound_url_with_loopback, validate_public_https_url,
};
use crate::servicenow::is_forbidden_invisible_unicode;
use crate::ConnectorError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soclens_core::settings_specs::redact_url_userinfo;
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const DEFAULT_SALESFORCE_API_VERSION: &str = "v60.0";
pub const DEFAULT_INSTANCE_ID: &str = "primary";
pub const DEFAULT_LOGIN_URL: &str = "https://login.salesforce.com";
const MAX_URL_LEN: usize = 2048;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum SalesforceAuthMode {
    #[default]
    #[serde(rename = "oauth2_client_credentials")]
    OAuth2ClientCredentials,
    #[serde(rename = "oauth2_refresh_token")]
    OAuth2RefreshToken,
    #[serde(rename = "oauth2_password")]
    OAuth2Password,
    #[serde(rename = "bearer_token")]
    BearerToken,
}

impl SalesforceAuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OAuth2ClientCredentials => "oauth2_client_credentials",
            Self::OAuth2RefreshToken => "oauth2_refresh_token",
            Self::OAuth2Password => "oauth2_password",
            Self::BearerToken => "bearer_token",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "oauth2_refresh_token" | "refresh_token" | "refresh" => Self::OAuth2RefreshToken,
            "oauth2_password" | "password" | "ropc" => Self::OAuth2Password,
            "bearer_token" | "bearer" | "token" | "access_token" => Self::BearerToken,
            _ => Self::OAuth2ClientCredentials,
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SalesforceConfig {
    pub instance_id: String,
    pub name: String,
    pub api_url: String,
    pub login_url: String,
    pub web_base_url: String,
    pub api_version: String,
    #[zeroize(skip)]
    pub auth_mode: SalesforceAuthMode,
    pub client_id: String,
    pub client_secret: String,
    pub username: String,
    pub password: String,
    pub security_token: String,
    pub refresh_token: String,
    pub access_token: String,
    #[zeroize(skip)]
    pub verify_ssl: bool,
    pub ca_bundle: Option<String>,
    pub https_proxy: Option<String>,
    #[zeroize(skip)]
    pub timeout_secs: u64,
    #[zeroize(skip)]
    pub allow_loopback_http: bool,
    #[zeroize(skip)]
    pub enabled: bool,
}

impl Default for SalesforceConfig {
    fn default() -> Self {
        Self {
            instance_id: DEFAULT_INSTANCE_ID.to_string(),
            name: "Primary Salesforce".to_string(),
            api_url: String::new(),
            login_url: String::new(),
            web_base_url: String::new(),
            api_version: DEFAULT_SALESFORCE_API_VERSION.to_string(),
            auth_mode: SalesforceAuthMode::OAuth2ClientCredentials,
            client_id: String::new(),
            client_secret: String::new(),
            username: String::new(),
            password: String::new(),
            security_token: String::new(),
            refresh_token: String::new(),
            access_token: String::new(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
            timeout_secs: 30,
            allow_loopback_http: false,
            enabled: true,
        }
    }
}

impl fmt::Debug for SalesforceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalesforceConfig")
            .field("instance_id", &self.instance_id)
            .field("name", &self.name)
            .field("api_url", &self.api_url)
            .field("login_url", &self.login_url)
            .field("web_base_url", &self.web_base_url)
            .field("api_version", &self.api_version)
            .field("auth_mode", &self.auth_mode)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &if self.client_secret.is_empty() {
                    "<empty>"
                } else {
                    "[REDACTED]"
                },
            )
            .field("username", &self.username)
            .field(
                "password",
                &if self.password.is_empty() {
                    "<empty>"
                } else {
                    "[REDACTED]"
                },
            )
            .field(
                "security_token",
                &if self.security_token.is_empty() {
                    "<empty>"
                } else {
                    "[REDACTED]"
                },
            )
            .field(
                "refresh_token",
                &if self.refresh_token.is_empty() {
                    "<empty>"
                } else {
                    "[REDACTED]"
                },
            )
            .field(
                "access_token",
                &if self.access_token.is_empty() {
                    "<empty>"
                } else {
                    "[REDACTED]"
                },
            )
            .field("verify_ssl", &self.verify_ssl)
            .field(
                "https_proxy",
                &self.https_proxy.as_deref().map(redact_url_userinfo),
            )
            .field("timeout_secs", &self.timeout_secs)
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// Validate a Salesforce API version string such as `v60.0` (range `v40.0`..=`v99.0`).
pub fn validate_salesforce_api_version(raw: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_SALESFORCE_API_VERSION.to_string());
    }
    let Some(rest) = trimmed.strip_prefix('v') else {
        return Err(ConnectorError::GuardBlocked(format!(
            "Invalid Salesforce API version '{trimmed}'; expected format 'vXX.0' (e.g. v60.0)."
        )));
    };
    let Some((major_s, minor_s)) = rest.split_once('.') else {
        return Err(ConnectorError::GuardBlocked(format!(
            "Invalid Salesforce API version '{trimmed}'; expected format 'vXX.0'."
        )));
    };
    let major: u32 = major_s.parse().map_err(|_| {
        ConnectorError::GuardBlocked(format!("Invalid Salesforce API version '{trimmed}'."))
    })?;
    let minor: u32 = minor_s.parse().map_err(|_| {
        ConnectorError::GuardBlocked(format!("Invalid Salesforce API version '{trimmed}'."))
    })?;
    if !(40..=99).contains(&major) || minor != 0 {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce API version '{trimmed}' out of supported range v40.0..=v99.0."
        )));
    }
    Ok(format!("v{major}.0"))
}

/// Validate a Salesforce instance, OAuth login, or Lightning Web URL.
///
/// Enforces HTTPS (unless loopback HTTP is explicitly allowed), rejects embedded
/// userinfo credentials, blocks private/link-local/metadata IP literals (SSRF),
/// and rejects control or invisible Unicode characters.
pub fn validate_salesforce_url(
    raw: &str,
    label: &str,
    allow_loopback_http: bool,
) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::NotConfigured(format!(
            "Salesforce {label} cannot be empty."
        )));
    }
    if trimmed.len() > MAX_URL_LEN {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce {label} exceeds maximum length ({MAX_URL_LEN})."
        )));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || is_forbidden_invisible_unicode(c))
    {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce {label} contains forbidden control or invisible Unicode characters."
        )));
    }
    let parsed = if allow_loopback_http {
        let candidate = validate_outbound_url_with_loopback(trimmed, true)?;
        let host = candidate.host_str().unwrap_or("");
        if is_loopback_host(host) {
            candidate
        } else {
            validate_public_https_url(trimmed)?
        }
    } else {
        validate_public_https_url(trimmed)?
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce {label} must not embed credentials in URL userinfo."
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce {label} must not include query parameters or fragments."
        )));
    }
    if !matches!(parsed.path(), "" | "/") {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce {label} must be an origin root URL without a path."
        )));
    }
    let host = parsed.host_str().ok_or_else(|| {
        ConnectorError::GuardBlocked(format!("Salesforce {label} is missing a host."))
    })?;
    let bare = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if !is_public_ip(ip) && !(allow_loopback_http && ip.is_loopback()) {
            return Err(ConnectorError::GuardBlocked(format!(
                "Salesforce {label} targets a non-public or restricted IP address ({bare})."
            )));
        }
    } else if !allow_loopback_http && is_loopback_host(bare) {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce {label} cannot target loopback host '{bare}'."
        )));
    } else if bare.eq_ignore_ascii_case("metadata.google.internal")
        || bare.eq_ignore_ascii_case("metadata")
        || bare.ends_with(".internal")
    {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce {label} targets a restricted internal host '{bare}'."
        )));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

impl SalesforceConfig {
    pub fn validated_api_url(&self) -> Result<String, ConnectorError> {
        validate_salesforce_url(&self.api_url, "API URL", self.allow_loopback_http)
    }

    pub fn validated_login_url(&self) -> Result<String, ConnectorError> {
        let candidate = if self.login_url.trim().is_empty() {
            if self.api_url.trim().is_empty() {
                DEFAULT_LOGIN_URL
            } else {
                self.api_url.trim()
            }
        } else {
            self.login_url.trim()
        };
        validate_salesforce_url(candidate, "OAuth login URL", self.allow_loopback_http)
    }

    pub fn validated_web_base_url(&self) -> Result<String, ConnectorError> {
        let candidate = if self.web_base_url.trim().is_empty() {
            self.api_url.trim()
        } else {
            self.web_base_url.trim()
        };
        validate_salesforce_url(
            candidate,
            "Lightning web base URL",
            self.allow_loopback_http,
        )
    }

    pub fn validated_api_version(&self) -> Result<String, ConnectorError> {
        validate_salesforce_api_version(&self.api_version)
    }

    pub fn has_credentials(&self) -> bool {
        match self.auth_mode {
            SalesforceAuthMode::OAuth2ClientCredentials => {
                !self.client_id.trim().is_empty() && !self.client_secret.trim().is_empty()
            }
            SalesforceAuthMode::OAuth2RefreshToken => {
                !self.client_id.trim().is_empty()
                    && !self.client_secret.trim().is_empty()
                    && !self.refresh_token.trim().is_empty()
            }
            SalesforceAuthMode::OAuth2Password => {
                !self.client_id.trim().is_empty()
                    && !self.client_secret.trim().is_empty()
                    && !self.username.trim().is_empty()
                    && !self.password.trim().is_empty()
            }
            SalesforceAuthMode::BearerToken => !self.access_token.trim().is_empty(),
        }
    }
}

/// Build a validated Lightning Web Portal deep-link for a Salesforce Case.
pub fn build_case_lightning_url(
    web_base_url: &str,
    case_id: &str,
    allow_loopback_http: bool,
) -> Result<String, ConnectorError> {
    let base =
        validate_salesforce_url(web_base_url, "Lightning web base URL", allow_loopback_http)?;
    let id = super::soql::validate_sf_id(case_id)?;
    Ok(format!("{base}/lightning/r/Case/{id}/view"))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SalesforceCase {
    pub id: String,
    pub case_number: String,
    pub subject: String,
    pub description: String,
    pub status: String,
    pub priority: String,
    pub origin: String,
    pub case_type: String,
    pub reason: String,
    pub owner_id: String,
    pub owner_name: String,
    pub account_id: String,
    pub account_name: String,
    pub contact_id: String,
    pub contact_name: String,
    pub created_date: String,
    pub last_modified_date: String,
    pub is_closed: bool,
    pub web_url: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SalesforceCaseComment {
    pub id: String,
    pub parent_id: String,
    pub comment_body: String,
    pub is_published: bool,
    pub created_by_id: String,
    pub created_by_name: String,
    pub created_date: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SalesforceCaseDetail {
    pub case: SalesforceCase,
    pub comments: Vec<SalesforceCaseComment>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SalesforceUser {
    pub id: String,
    pub name: String,
    pub email: String,
    pub username: String,
    pub is_active: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SalesforceQueue {
    pub id: String,
    pub name: String,
    pub developer_name: String,
    pub email: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SalesforceAccount {
    pub id: String,
    pub name: String,
    pub account_type: String,
    pub industry: String,
    pub account_number: String,
    pub website: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SalesforceContact {
    pub id: String,
    pub name: String,
    pub email: String,
    pub account_id: String,
    pub title: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SalesforcePicklistValue {
    pub value: String,
    pub label: String,
    pub active: bool,
    pub default_value: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SalesforceRecordTypeInfo {
    pub record_type_id: String,
    pub name: String,
    pub developer_name: String,
    pub available: bool,
    pub default_record_type_mapping: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SalesforceCasePicklists {
    pub status: Vec<SalesforcePicklistValue>,
    pub priority: Vec<SalesforcePicklistValue>,
    pub origin: Vec<SalesforcePicklistValue>,
    pub case_type: Vec<SalesforcePicklistValue>,
    pub reason: Vec<SalesforcePicklistValue>,
    pub record_types: Vec<SalesforceRecordTypeInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SalesforceHydrationBundle {
    pub instance_id: String,
    pub hydrated_at: String,
    pub users: Vec<SalesforceUser>,
    pub queues: Vec<SalesforceQueue>,
    pub accounts: Vec<SalesforceAccount>,
    pub contacts: Vec<SalesforceContact>,
    pub picklists: SalesforceCasePicklists,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SalesforceCaseFilter {
    pub status: Option<String>,
    pub priority: Option<String>,
    pub owner_id: Option<String>,
    pub account_id: Option<String>,
    pub case_type: Option<String>,
    pub origin: Option<String>,
    pub created_after: Option<String>,
    pub created_before: Option<String>,
    pub keyword: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SalesforceCreateCaseRequest {
    pub subject: String,
    pub description: String,
    pub status: Option<String>,
    pub priority: Option<String>,
    pub origin: Option<String>,
    pub case_type: Option<String>,
    pub reason: Option<String>,
    pub account_id: Option<String>,
    pub contact_id: Option<String>,
    pub owner_id: Option<String>,
    pub record_type_id: Option<String>,
    #[serde(default)]
    pub extra_fields: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SalesforceUpdateCaseRequest {
    pub subject: Option<String>,
    pub description: Option<String>,
    pub status: Option<String>,
    pub priority: Option<String>,
    pub case_type: Option<String>,
    pub reason: Option<String>,
    pub owner_id: Option<String>,
    pub resolution_summary: Option<String>,
    #[serde(default)]
    pub extra_fields: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SalesforceAddCommentRequest {
    pub case_id: String,
    pub comment_body: String,
    #[serde(default)]
    pub is_published: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SalesforceCreatedRecord {
    pub id: String,
    pub success: bool,
    pub web_url: Option<String>,
}
