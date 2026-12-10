//! Typed Grafana, Loki, and Prometheus models and zeroizing configuration.

pub use super::instances::{
    canonicalize_grafana_instances_json, grafana_instance_password_secret_key,
    grafana_instance_token_secret_key, resolve_grafana_instances, validate_grafana_instances_json,
    GrafanaInstanceMeta, MAX_GRAFANA_INSTANCES,
};
use crate::http_client::validate_outbound_url;
use crate::ConnectorError;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use zeroize::Zeroize;

pub const DEFAULT_INSTANCE_ID: &str = "default";

fn default_true() -> bool {
    true
}

fn default_instance_id() -> String {
    DEFAULT_INSTANCE_ID.to_string()
}

fn default_instance_name() -> String {
    "Grafana".to_string()
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrafanaAuthMode {
    #[default]
    Bearer,
    Basic,
}

impl GrafanaAuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::Basic => "basic",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "basic" | "basic_auth" => Self::Basic,
            _ => Self::Bearer,
        }
    }
}

impl fmt::Display for GrafanaAuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct GrafanaConfig {
    #[serde(default = "default_instance_id")]
    pub instance_id: String,
    #[serde(default = "default_instance_name")]
    pub name: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub auth_mode: GrafanaAuthMode,
    #[serde(default)]
    pub api_token: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub org_id: String,
    #[serde(default)]
    pub default_loki_uid: String,
    #[serde(default)]
    pub default_prom_uid: String,
    #[serde(default)]
    pub loki_direct_url: String,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for GrafanaConfig {
    fn default() -> Self {
        Self {
            instance_id: default_instance_id(),
            name: default_instance_name(),
            base_url: String::new(),
            auth_mode: GrafanaAuthMode::Bearer,
            api_token: String::new(),
            username: String::new(),
            password: String::new(),
            org_id: String::new(),
            default_loki_uid: String::new(),
            default_prom_uid: String::new(),
            loki_direct_url: String::new(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl Drop for GrafanaConfig {
    fn drop(&mut self) {
        self.api_token.zeroize();
        self.password.zeroize();
    }
}

impl fmt::Debug for GrafanaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mask = |s: &str| if s.is_empty() { "" } else { "[REDACTED]" };
        f.debug_struct("GrafanaConfig")
            .field("instance_id", &self.instance_id)
            .field("name", &self.name)
            .field("base_url", &self.base_url)
            .field("auth_mode", &self.auth_mode)
            .field("api_token", &mask(&self.api_token))
            .field("username", &self.username)
            .field("password", &mask(&self.password))
            .field("org_id", &self.org_id)
            .field("default_loki_uid", &self.default_loki_uid)
            .field("default_prom_uid", &self.default_prom_uid)
            .field("loki_direct_url", &self.loki_direct_url)
            .field("verify_ssl", &self.verify_ssl)
            .field("ca_bundle", &self.ca_bundle)
            .field("https_proxy", &self.https_proxy.as_deref().map(mask))
            .finish()
    }
}

pub(super) fn validate_grafana_base_url(raw: &str, label: &str) -> Result<String, ConnectorError> {
    let base = raw.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err(ConnectorError::NotConfigured(format!(
            "{label} URL is not configured."
        )));
    }
    let parsed = validate_outbound_url(base)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConnectorError::GuardBlocked(format!(
            "{label} URL must not embed credentials."
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConnectorError::GuardBlocked(format!(
            "{label} base URL must not contain query or fragment components."
        )));
    }
    Ok(base.to_string())
}

impl GrafanaConfig {
    pub fn has_credentials(&self) -> bool {
        match self.auth_mode {
            GrafanaAuthMode::Bearer => !self.api_token.trim().is_empty(),
            GrafanaAuthMode::Basic => {
                !self.username.trim().is_empty() && !self.password.trim().is_empty()
            }
        }
    }

    pub fn normalized_base_url(&self) -> Result<String, ConnectorError> {
        validate_grafana_base_url(&self.base_url, "Grafana")
    }

    pub fn normalized_loki_direct_url(&self) -> Result<Option<String>, ConnectorError> {
        let trimmed = self.loki_direct_url.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        validate_grafana_base_url(trimmed, "Grafana direct Loki").map(Some)
    }

    pub fn org_id_opt(&self) -> Option<&str> {
        let s = self.org_id.trim();
        (!s.is_empty()).then_some(s)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrafanaDatasource {
    #[serde(default)]
    pub id: u64,
    #[serde(default)]
    pub uid: String,
    #[serde(default)]
    pub name: String,
    #[serde(default, rename = "type")]
    pub ds_type: String,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub access: String,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrafanaAlertRule {
    #[serde(default)]
    pub uid: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub health: String,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub labels: HashMap<String, String>,
    #[serde(default)]
    pub annotations: HashMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrafanaActiveAlert {
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub rule_uid: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub starts_at: String,
    #[serde(default)]
    pub ends_at: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub labels: HashMap<String, String>,
    #[serde(default)]
    pub annotations: HashMap<String, String>,
    #[serde(default)]
    pub silenced_by: Vec<String>,
    #[serde(default)]
    pub inhibited_by: Vec<String>,
    #[serde(default)]
    pub instance_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrafanaSilence {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub starts_at: String,
    #[serde(default)]
    pub ends_at: String,
    #[serde(default)]
    pub matchers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrafanaAnnotation {
    #[serde(default)]
    pub id: u64,
    #[serde(default)]
    pub dashboard_id: Option<u64>,
    #[serde(default)]
    pub dashboard_uid: String,
    #[serde(default)]
    pub panel_id: Option<u64>,
    #[serde(default)]
    pub time_ms: i64,
    #[serde(default)]
    pub time_end_ms: Option<i64>,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub login: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrafanaDashboardSummary {
    #[serde(default)]
    pub uid: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub folder_uid: String,
    #[serde(default)]
    pub folder_title: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub dashboard_url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrafanaPanelTarget {
    #[serde(default)]
    pub panel_id: Option<u64>,
    #[serde(default)]
    pub panel_title: String,
    #[serde(default)]
    pub panel_type: String,
    #[serde(default)]
    pub datasource_uid: String,
    #[serde(default)]
    pub datasource_type: String,
    #[serde(default)]
    pub ref_id: String,
    #[serde(default)]
    pub expr: String,
    #[serde(default)]
    pub legend_format: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrafanaTemplateVar {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub var_type: String,
    #[serde(default)]
    pub current: String,
    #[serde(default)]
    pub query: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrafanaDashboardDetail {
    #[serde(default)]
    pub uid: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub folder_uid: String,
    #[serde(default)]
    pub folder_title: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub panels: Vec<GrafanaPanelTarget>,
    #[serde(default)]
    pub template_vars: Vec<GrafanaTemplateVar>,
    #[serde(default)]
    pub dashboard_url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LokiQueryRequest {
    pub query: String,
    #[serde(default)]
    pub datasource_uid: Option<String>,
    #[serde(default)]
    pub start_secs: Option<i64>,
    #[serde(default)]
    pub end_secs: Option<i64>,
    #[serde(default)]
    pub lookback_minutes: Option<u64>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub direction: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LokiLogEntry {
    #[serde(default)]
    pub timestamp_ns: String,
    #[serde(default)]
    pub timestamp_rfc3339: String,
    #[serde(default)]
    pub line: String,
    #[serde(default)]
    pub labels: HashMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PromSeries {
    #[serde(default)]
    pub metric: HashMap<String, String>,
    #[serde(default)]
    pub latest_value: Option<f64>,
    #[serde(default)]
    pub min_value: Option<f64>,
    #[serde(default)]
    pub max_value: Option<f64>,
    #[serde(default)]
    pub avg_value: Option<f64>,
    #[serde(default)]
    pub sample_count: usize,
    #[serde(default)]
    pub samples: Vec<(f64, String)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LokiQueryResult {
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub datasource_uid: String,
    #[serde(default)]
    pub result_type: String,
    #[serde(default)]
    pub total_entries: usize,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub entries: Vec<LokiLogEntry>,
    #[serde(default)]
    pub metrics: Vec<PromSeries>,
    #[serde(default)]
    pub explore_url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PromQueryRequest {
    pub query: String,
    #[serde(default)]
    pub datasource_uid: Option<String>,
    #[serde(default)]
    pub range_query: bool,
    #[serde(default)]
    pub start_secs: Option<i64>,
    #[serde(default)]
    pub end_secs: Option<i64>,
    #[serde(default)]
    pub lookback_minutes: Option<u64>,
    #[serde(default)]
    pub step_secs: Option<u64>,
    #[serde(default)]
    pub baseline_offset_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PromBaselineComparison {
    #[serde(default)]
    pub offset_secs: u64,
    #[serde(default)]
    pub current_avg: Option<f64>,
    #[serde(default)]
    pub baseline_avg: Option<f64>,
    #[serde(default)]
    pub delta_pct: Option<f64>,
    #[serde(default)]
    pub baseline_series_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PromQueryResult {
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub datasource_uid: String,
    #[serde(default)]
    pub result_type: String,
    #[serde(default)]
    pub total_series: usize,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub series: Vec<PromSeries>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<PromBaselineComparison>,
    #[serde(default)]
    pub explore_url: String,
}
