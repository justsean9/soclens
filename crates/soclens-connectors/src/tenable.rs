//! Tenable Vulnerability Management (Tenable.io) connector (X-ApiKeys, /server/status, Workbenches).

use crate::email_util::{json_str_at, redact_json_value};
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::provider::compute_alert_fingerprint;
use crate::transport::{HttpJsonTransport, ReqwestTransport, TransportRequest};
use crate::ConnectorError;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertQueueItem, AlertSource, EvidenceFact, NormalizedAlertEvidence};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const DEFAULT_TENABLE_BASE_URL: &str = "https://cloud.tenable.com";

pub(crate) fn or_def(raw: &str, fb: &str) -> String {
    let t = raw.trim().trim_end_matches('/');
    if !t.is_empty() {
        t.into()
    } else {
        fb.into()
    }
}

pub(crate) fn ev_fact(label: &str, value: String, group: &str) -> EvidenceFact {
    EvidenceFact {
        label: label.into(),
        value,
        group: group.into(),
    }
}

pub(crate) fn scrub_secrets_text(text: &str, secrets: &[&str]) -> String {
    let mut out = redact_secrets(text);
    for raw in secrets {
        let s = raw.trim();
        if !s.is_empty() {
            out = out.replace(s, "[REDACTED]");
        }
    }
    out
}

pub(crate) fn scrub_secrets_err(err: ConnectorError, secrets: &[&str]) -> ConnectorError {
    match err {
        ConnectorError::Http(m) => ConnectorError::Http(scrub_secrets_text(&m, secrets)),
        ConnectorError::Upstream { status, detail } => ConnectorError::Upstream {
            status,
            detail: scrub_secrets_text(&detail, secrets),
        },
        ConnectorError::GuardBlocked(m) => {
            ConnectorError::GuardBlocked(scrub_secrets_text(&m, secrets))
        }
        ConnectorError::NotConfigured(m) => {
            ConnectorError::NotConfigured(scrub_secrets_text(&m, secrets))
        }
    }
}

pub(crate) fn scrub_secret_text(text: &str, secret: &str) -> String {
    scrub_secrets_text(text, &[secret])
}

pub(crate) fn scrub_secret_err(err: ConnectorError, secret: &str) -> ConnectorError {
    scrub_secrets_err(err, &[secret])
}

fn default_base_url() -> String {
    DEFAULT_TENABLE_BASE_URL.into()
}
pub(crate) fn default_true() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TenableConfig {
    #[serde(default = "default_base_url")]
    pub base_url: String,
    #[serde(default)]
    pub access_key: String,
    #[serde(default)]
    pub secret_key: String,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for TenableConfig {
    fn default() -> Self {
        Self {
            base_url: default_base_url(),
            access_key: String::new(),
            secret_key: String::new(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl fmt::Debug for TenableConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenableConfig")
            .field("base_url", &self.base_url)
            .field("access_key", &"[REDACTED]")
            .field("secret_key", &"[REDACTED]")
            .field("verify_ssl", &self.verify_ssl)
            .finish()
    }
}

impl TenableConfig {
    pub fn has_credentials(&self) -> bool {
        !self.access_key.trim().is_empty() && !self.secret_key.trim().is_empty()
    }

    pub fn resolved_base_url(&self) -> String {
        let u = self.base_url.trim().trim_end_matches('/');
        if u.is_empty() {
            DEFAULT_TENABLE_BASE_URL.into()
        } else {
            u.into()
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TenableConnector {
    pub config: TenableConfig,
}

impl TenableConnector {
    pub fn new(config: TenableConfig) -> Self {
        Self { config }
    }

    fn transport(&self) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: self.config.verify_ssl,
            ca_bundle: self.config.ca_bundle.clone(),
            https_proxy: self.config.https_proxy.clone(),
            ..ReqwestTransport::default()
        }
    }

    fn scrub(&self, text: &str) -> String {
        let mut out = redact_secrets(text);
        for key in [self.config.access_key.trim(), self.config.secret_key.trim()] {
            if !key.is_empty() {
                out = out.replace(key, "[REDACTED]");
            }
        }
        out
    }

    fn scrub_err(&self, err: ConnectorError) -> ConnectorError {
        match err {
            ConnectorError::Http(m) => ConnectorError::Http(self.scrub(&m)),
            ConnectorError::Upstream { status, detail } => ConnectorError::Upstream {
                status,
                detail: self.scrub(&detail),
            },
            other => other,
        }
    }

    fn api_keys_header(&self) -> Result<(String, Zeroizing<String>), ConnectorError> {
        if !self.config.has_credentials() {
            return Err(ConnectorError::NotConfigured(
                "Tenable access_key and secret_key are required.".into(),
            ));
        }
        let (ak, sk) = (self.config.access_key.trim(), self.config.secret_key.trim());
        if ak.contains(';')
            || sk.contains(';')
            || ak.chars().any(char::is_control)
            || sk.chars().any(char::is_control)
        {
            return Err(ConnectorError::GuardBlocked(
                "Tenable API keys contain disallowed delimiter or control characters.".into(),
            ));
        }
        let base = self.config.resolved_base_url();
        validate_outbound_url(&base)?;
        Ok((
            base,
            Zeroizing::new(format!("accessKey={ak}; secretKey={sk}")),
        ))
    }

    async fn get_json(
        &self,
        path: &str,
        query: Vec<(String, String)>,
        transport: &dyn HttpJsonTransport,
    ) -> Result<(String, Value), ConnectorError> {
        let (base, hdr) = self.api_keys_header()?;
        let mut req = TransportRequest::get(format!("{base}{path}"))
            .header("X-ApiKeys", hdr.as_str())
            .header("Accept", "application/json");
        req.query = query;
        let json = transport
            .execute(req)
            .await
            .map_err(|e| self.scrub_err(e))?
            .ensure_success()
            .map_err(|e| self.scrub_err(e))?
            .json()
            .map_err(|e| self.scrub_err(e))?;
        Ok((base, json))
    }

    pub async fn check_connection(&self) -> Result<String, ConnectorError> {
        self.check_connection_with_transport(&self.transport())
            .await
    }

    pub async fn check_connection_with_transport(
        &self,
        transport: &dyn HttpJsonTransport,
    ) -> Result<String, ConnectorError> {
        let (base, json) = self
            .get_json("/server/status", Vec::new(), transport)
            .await?;
        let state = json
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("connected");
        Ok(format!("Tenable VM {state} ({base})"))
    }

    pub async fn list_vulns(&self, limit: usize) -> Result<Vec<Value>, ConnectorError> {
        self.list_vulns_with_transport(limit, &self.transport())
            .await
    }

    pub async fn list_vulns_with_transport(
        &self,
        limit: usize,
        transport: &dyn HttpJsonTransport,
    ) -> Result<Vec<Value>, ConnectorError> {
        let (_, json) = self
            .get_json(
                "/workbenches/vulnerabilities",
                vec![("date_range".into(), "30".into())],
                transport,
            )
            .await?;
        Ok(json
            .get("vulnerabilities")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .take(limit.clamp(1, 5000))
                    .map(redact_json_value)
                    .collect()
            })
            .unwrap_or_default())
    }

    pub async fn fetch_vulns(
        &self,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        self.fetch_vulns_with_transport(workspace_id, limit, &self.transport())
            .await
    }

    pub async fn fetch_vulns_with_transport(
        &self,
        workspace_id: &str,
        limit: usize,
        transport: &dyn HttpJsonTransport,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let rows = self.list_vulns_with_transport(limit, transport).await?;
        Ok(rows
            .iter()
            .map(|r| parse_tenable_vuln_row(r, workspace_id))
            .collect())
    }

    pub async fn list_assets(&self, limit: usize) -> Result<Vec<Value>, ConnectorError> {
        self.list_assets_with_transport(limit, &self.transport())
            .await
    }

    pub async fn list_assets_with_transport(
        &self,
        limit: usize,
        transport: &dyn HttpJsonTransport,
    ) -> Result<Vec<Value>, ConnectorError> {
        let (_, json) = self
            .get_json("/workbenches/assets", Vec::new(), transport)
            .await?;
        Ok(json
            .get("assets")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .take(limit.clamp(1, 5000))
                    .map(redact_json_value)
                    .collect()
            })
            .unwrap_or_default())
    }

    pub async fn list_asset_vulns(
        &self,
        asset_id: &str,
        limit: usize,
    ) -> Result<Vec<Value>, ConnectorError> {
        self.list_asset_vulns_with_transport(asset_id, limit, &self.transport())
            .await
    }

    pub async fn list_asset_vulns_with_transport(
        &self,
        asset_id: &str,
        limit: usize,
        transport: &dyn HttpJsonTransport,
    ) -> Result<Vec<Value>, ConnectorError> {
        let enc_asset = validate_and_encode_path_segment(asset_id)?;
        let path = format!("/workbenches/assets/{enc_asset}/vulnerabilities");
        let (_, json) = self.get_json(&path, Vec::new(), transport).await?;
        Ok(json
            .get("vulnerabilities")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .take(limit.clamp(1, 5000))
                    .map(redact_json_value)
                    .collect()
            })
            .unwrap_or_default())
    }
}

fn map_tenable_severity(row: &Value) -> String {
    if let Some(n) = row
        .get("severity")
        .and_then(Value::as_u64)
        .or_else(|| row.get("severity_id").and_then(Value::as_u64))
    {
        return match n {
            4 => "critical",
            3 => "high",
            2 => "medium",
            1 => "low",
            _ => "info",
        }
        .into();
    }
    match json_str_at(row, &["/severity"])
        .to_ascii_lowercase()
        .as_str()
    {
        "critical" => "critical",
        "high" => "high",
        "medium" => "medium",
        "low" => "low",
        _ => "info",
    }
    .into()
}

pub fn parse_tenable_vuln_row(row: &Value, workspace_id: &str) -> AlertQueueItem {
    let plugin_id = row
        .get("plugin_id")
        .and_then(|v| {
            v.as_u64()
                .map(|n| n.to_string())
                .or_else(|| v.as_str().map(str::to_string))
        })
        .unwrap_or_else(|| "unknown".into());
    let ext_id = format!("plugin_{plugin_id}");
    let title = redact_secrets(&{
        let n = json_str_at(row, &["/plugin_name"]);
        if n.is_empty() {
            format!("Tenable Plugin {plugin_id}")
        } else {
            n
        }
    });
    let family = json_str_at(row, &["/plugin_family"]);
    let count = row.get("count").and_then(Value::as_u64).unwrap_or(1);
    let vpr_score = row
        .pointer("/vpr/score")
        .and_then(Value::as_f64)
        .map(|v| format!("{v:.1}"))
        .unwrap_or_else(|| "n/a".into());
    let status = {
        let s = json_str_at(row, &["/vulnerability_state"]).to_ascii_lowercase();
        if s.is_empty() {
            "open".into()
        } else {
            s
        }
    };
    let summary = redact_secrets(&format!(
        "{} — {count} affected asset(s), VPR={vpr_score}",
        if family.is_empty() {
            "Vulnerability"
        } else {
            &family
        }
    ));
    let fingerprint =
        compute_alert_fingerprint(&AlertSource::TenableVm, "global", &[&ext_id, &title]);
    let fact = |l: &str, v: String| EvidenceFact {
        label: l.into(),
        value: v,
        group: "vuln".into(),
    };
    AlertQueueItem {
        id: format!("tenable_{plugin_id}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::TenableVm,
        external_id: ext_id,
        title,
        severity: map_tenable_severity(row),
        status,
        tenant_id: "global".into(),
        summary,
        raw_json: redact_json_value(row),
        occurred_at: Utc::now(),
        updated_at: Utc::now(),
        source_label: "Tenable VM".into(),
        source_category: "vuln_mgmt".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "generic_kv".into(),
            facts: vec![
                fact("Plugin ID", plugin_id),
                fact("Plugin Family", family),
                fact("Affected Assets", count.to_string()),
                fact("VPR Score", vpr_score),
            ],
            ..NormalizedAlertEvidence::default()
        }),
        fingerprint,
        ..AlertQueueItem::default()
    }
}
