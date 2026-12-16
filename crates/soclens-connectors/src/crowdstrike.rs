//! CrowdStrike Falcon connector (OAuth2, Alerts v2/v3, Hosts scroll/entities/containment).

use crate::email_util::{json_rfc3339_at, json_str_at, redact_json_value};
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::tenable::{ev_fact, or_def, scrub_secret_err, scrub_secret_text};
use crate::transport::{
    HttpJsonTransport, HttpMethod, ReqwestTransport, TransportBody, TransportRequest,
};
use crate::ConnectorError;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EndpointEvidence, NormalizedAlertEvidence, NormalizedObservable,
};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const DEFAULT_CROWDSTRIKE_BASE_URL: &str = "https://api.crowdstrike.com";
type Res<T> = Result<T, ConnectorError>;
fn guard(m: impl Into<String>) -> ConnectorError {
    ConnectorError::GuardBlocked(m.into())
}

fn def_cs_base() -> String {
    DEFAULT_CROWDSTRIKE_BASE_URL.into()
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CrowdStrikeConfig {
    #[serde(default = "def_cs_base")]
    pub base_url: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default = "crate::tenable::default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for CrowdStrikeConfig {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_CROWDSTRIKE_BASE_URL.into(),
            client_id: String::new(),
            client_secret: String::new(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl fmt::Debug for CrowdStrikeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CrowdStrikeConfig {{ base_url: {:?}, client_id: {:?}, client_secret: \"[REDACTED]\", verify_ssl: {} }}",
            self.base_url, self.client_id, self.verify_ssl
        )
    }
}

impl CrowdStrikeConfig {
    pub fn has_credentials(&self) -> bool {
        !self.client_id.trim().is_empty() && !self.client_secret.trim().is_empty()
    }
    pub fn resolved_base_url(&self) -> String {
        or_def(&self.base_url, DEFAULT_CROWDSTRIKE_BASE_URL)
    }
}

#[derive(Debug, Clone, Default)]
pub struct CrowdStrikeConnector {
    pub config: CrowdStrikeConfig,
}

impl CrowdStrikeConnector {
    pub fn new(config: CrowdStrikeConfig) -> Self {
        Self { config }
    }

    fn tx(&self) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: self.config.verify_ssl,
            ca_bundle: self.config.ca_bundle.clone(),
            https_proxy: self.config.https_proxy.clone(),
            ..ReqwestTransport::default()
        }
    }

    async fn send_json(&self, req: TransportRequest, tx: &dyn HttpJsonTransport) -> Res<Value> {
        let sec = &self.config.client_secret;
        let json = tx
            .execute(req)
            .await
            .and_then(|r| r.ensure_success())
            .and_then(|r| r.json())
            .map_err(|e| scrub_secret_err(e, sec))?;
        if let Some(errs) = json
            .get("errors")
            .and_then(Value::as_array)
            .filter(|e| !e.is_empty())
        {
            let detail = scrub_secret_text(&format!("CrowdStrike API error: {errs:?}"), sec);
            return Err(ConnectorError::Upstream {
                status: 400,
                detail,
            });
        }
        Ok(json)
    }

    async fn auth(&self, tx: &dyn HttpJsonTransport) -> Res<(String, Zeroizing<String>)> {
        if !self.config.has_credentials() {
            return Err(ConnectorError::NotConfigured(
                "CrowdStrike creds required.".into(),
            ));
        }
        let base = self.config.resolved_base_url();
        validate_outbound_url(&base)?;
        let mut req = TransportRequest::post(format!("{base}/oauth2/token"))
            .header("Accept", "application/json");
        req.body = Some(TransportBody::Form(vec![
            ("grant_type".into(), "client_credentials".into()),
            ("client_id".into(), self.config.client_id.trim().into()),
            (
                "client_secret".into(),
                self.config.client_secret.trim().into(),
            ),
        ]));
        let json = self.send_json(req, tx).await?;
        let tok = json
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim);
        let tok = tok
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ConnectorError::Upstream {
                status: 502,
                detail: "CrowdStrike OAuth2 missing access_token.".into(),
            })?;
        Ok((base, Zeroizing::new(tok.to_string())))
    }

    fn bearer(m: HttpMethod, url: String, tok: &str) -> TransportRequest {
        TransportRequest::new(m, url)
            .header("Authorization", format!("Bearer {tok}"))
            .header("Accept", "application/json")
    }

    pub async fn check_connection(&self) -> Res<String> {
        self.check_connection_with_transport(&self.tx()).await
    }

    pub async fn check_connection_with_transport(&self, tx: &dyn HttpJsonTransport) -> Res<String> {
        let (base, tok) = self.auth(tx).await?;
        let url = format!("{base}/alerts/queries/alerts/v2");
        let mut req = Self::bearer(HttpMethod::Get, url, &tok);
        req.query.push(("limit".into(), "1".into()));
        let _ = self.send_json(req, tx).await?;
        Ok(format!("CrowdStrike Falcon connected ({base})"))
    }

    pub async fn search_alerts(&self, filter: Option<&str>, limit: usize) -> Res<Vec<Value>> {
        self.search_alerts_with_transport(filter, limit, &self.tx())
            .await
    }

    pub async fn search_alerts_with_transport(
        &self,
        filter: Option<&str>,
        limit: usize,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<Value>> {
        let (base, tok) = self.auth(tx).await?;
        let mut q = Self::bearer(
            HttpMethod::Get,
            format!("{base}/alerts/queries/alerts/v2"),
            &tok,
        );
        q.query = vec![
            ("limit".into(), limit.clamp(1, 500).to_string()),
            ("sort".into(), "created_timestamp.desc".into()),
        ];
        if let Some(f) = filter.map(str::trim).filter(|s| !s.is_empty()) {
            if f.chars().any(char::is_control) {
                return Err(guard("CrowdStrike FQL filter contains control chars."));
            }
            q.query.push(("filter".into(), f.into()));
        }
        let ids = str_resources(&self.send_json(q, tx).await?);
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let url = format!("{base}/alerts/entities/alerts/v2");
        let mut e = Self::bearer(HttpMethod::Post, url, &tok);
        e.body = Some(TransportBody::Json(json!({ "composite_ids": ids })));
        let res = self.send_json(e, tx).await?;
        let arr = res.get("resources").and_then(Value::as_array);
        Ok(arr
            .map(|a| a.iter().map(redact_json_value).collect())
            .unwrap_or_default())
    }

    pub async fn fetch_alerts(&self, ws_id: &str, limit: usize) -> Res<Vec<AlertQueueItem>> {
        self.fetch_alerts_with_transport(ws_id, limit, &self.tx())
            .await
    }

    pub async fn fetch_alerts_with_transport(
        &self,
        ws_id: &str,
        limit: usize,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<AlertQueueItem>> {
        let rows = self.search_alerts_with_transport(None, limit, tx).await?;
        Ok(rows
            .iter()
            .map(|r| parse_crowdstrike_alert_row(r, ws_id))
            .collect())
    }

    pub async fn get_device(&self, id_or_host: &str) -> Res<Option<Value>> {
        self.get_device_with_transport(id_or_host, &self.tx()).await
    }

    pub async fn get_device_with_transport(
        &self,
        id_or_host: &str,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Option<Value>> {
        let needle = id_or_host.trim();
        let _ = validate_and_encode_path_segment(needle)?;
        let ok = needle
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
        if !ok {
            return Err(guard("CrowdStrike device id contains disallowed chars."));
        }
        let (base, tok) = self.auth(tx).await?;
        let is_aid = needle.len() == 32 && needle.chars().all(|c| c.is_ascii_hexdigit());
        let fql = if is_aid {
            format!("device_id:'{needle}'")
        } else {
            format!("hostname:'{needle}',device_id:'{needle}'")
        };
        let mut s = Self::bearer(
            HttpMethod::Get,
            format!("{base}/devices/queries/devices-scroll/v1"),
            &tok,
        );
        s.query = vec![("limit".into(), "5".into()), ("filter".into(), fql)];
        let ids = str_resources(&self.send_json(s, tx).await?);
        if ids.is_empty() {
            return Ok(None);
        }
        let url = format!("{base}/devices/entities/devices/v2");
        let mut d = Self::bearer(HttpMethod::Post, url, &tok);
        d.body = Some(TransportBody::Json(json!({ "ids": ids })));
        let res = self.send_json(d, tx).await?;
        let first = res
            .get("resources")
            .and_then(Value::as_array)
            .and_then(|a| a.first());
        Ok(first.map(redact_json_value))
    }

    pub async fn update_alert_status(
        &self,
        ids: &[String],
        status: &str,
        comment: Option<&str>,
    ) -> Res<CloseoutWritebackResult> {
        self.update_alert_status_with_transport(ids, status, comment, &self.tx())
            .await
    }

    pub async fn update_alert_status_with_transport(
        &self,
        ids: &[String],
        status: &str,
        comment: Option<&str>,
        tx: &dyn HttpJsonTransport,
    ) -> Res<CloseoutWritebackResult> {
        let clean: Vec<String> = ids
            .iter()
            .map(|s| s.trim().into())
            .filter(|s: &String| !s.is_empty())
            .collect();
        if clean.is_empty() || clean.iter().any(|s| s.chars().any(char::is_control)) {
            return Err(guard("CrowdStrike composite_ids invalid or empty."));
        }
        let cs_status = match status.trim().to_ascii_lowercase().as_str() {
            "new" => "new",
            "in_progress" => "in_progress",
            "reopened" => "reopened",
            "closed" | "resolved" => "closed",
            other => return Err(guard(format!("Unsupported CrowdStrike status '{other}'."))),
        };
        let mut params = vec![json!({ "name": "update_status", "value": cs_status })];
        if let Some(c) = comment.map(str::trim).filter(|s| !s.is_empty()) {
            let clean_c = scrub_secret_text(c, &self.config.client_secret);
            params.push(json!({ "name": "append_comment", "value": clean_c }));
        }
        let (base, tok) = self.auth(tx).await?;
        let url = format!("{base}/alerts/entities/alerts/v3");
        let mut req = Self::bearer(HttpMethod::Patch, url, &tok);
        req.body = Some(TransportBody::Json(
            json!({ "composite_ids": clean, "action_parameters": params }),
        ));
        let _ = self.send_json(req, tx).await?;
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!(
                "CrowdStrike v3 alert status set to '{cs_status}' ({}).",
                clean.len()
            ),
            upstream_action: format!("update_status={cs_status}"),
        })
    }

    pub async fn host_containment(&self, id: &str, contain: bool) -> Res<CloseoutWritebackResult> {
        self.host_containment_with_transport(id, contain, &self.tx())
            .await
    }

    pub async fn host_containment_with_transport(
        &self,
        id: &str,
        contain: bool,
        tx: &dyn HttpJsonTransport,
    ) -> Res<CloseoutWritebackResult> {
        let clean_id = id.trim();
        let _ = validate_and_encode_path_segment(clean_id)?;
        let action = if contain {
            "contain"
        } else {
            "lift_containment"
        };
        let (base, tok) = self.auth(tx).await?;
        let url = format!("{base}/devices/entities/devices-actions/v2");
        let mut req = Self::bearer(HttpMethod::Post, url, &tok);
        req.query.push(("action_name".into(), action.into()));
        req.body = Some(TransportBody::Json(
            json!({ "ids": [clean_id], "action_parameters": [] }),
        ));
        let _ = self.send_json(req, tx).await?;
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("CrowdStrike host action '{action}' queued for {clean_id}."),
            upstream_action: action.into(),
        })
    }
}

fn str_resources(v: &Value) -> Vec<String> {
    let arr = v.get("resources").and_then(Value::as_array);
    arr.into_iter()
        .flatten()
        .filter_map(|x| {
            x.as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(Into::into)
        })
        .collect()
}

fn map_cs_severity(row: &Value) -> String {
    let n = row.get("severity").and_then(Value::as_u64);
    if let Some(v) = n.or_else(|| row.get("severity_numeric").and_then(Value::as_u64)) {
        return match v {
            80.. => "critical",
            60..=79 => "high",
            40..=59 => "medium",
            20..=39 => "low",
            _ => "info",
        }
        .into();
    }
    let s = json_str_at(row, &["/severity_name", "/severity"]).to_ascii_lowercase();
    match s.as_str() {
        "critical" | "high" | "low" => s,
        "informational" | "info" => "info".into(),
        _ => "medium".into(),
    }
}

pub fn parse_crowdstrike_alert_row(row: &Value, workspace_id: &str) -> AlertQueueItem {
    let p = |ptrs: &[&str]| json_str_at(row, ptrs);
    let ext_id = or_def(&p(&["/composite_id", "/id"]), "unknown");
    let tenant_id = or_def(&p(&["/cid"]), "global");
    let title = redact_secrets(&or_def(
        &p(&["/name", "/display_name", "/description"]),
        "CrowdStrike Falcon Alert",
    ));
    let (host, dev_id) = (
        p(&["/device/hostname", "/hostname"]),
        p(&["/device/device_id", "/agent_id"]),
    );
    let cont = p(&["/device/containment_status", "/device/status"]);
    let sha256 = p(&["/behaviors/0/sha256", "/sha256"]);
    let (lip, eip) = (p(&["/device/local_ip"]), p(&["/device/external_ip"]));
    let (mut entities, mut observables) = (Vec::new(), Vec::new());
    for (k, role, val) in [
        ("host", "endpoint", &host),
        ("ip", "local_ip", &lip),
        ("ip", "external_ip", &eip),
        ("sha256", "binary", &sha256),
    ] {
        if !val.is_empty() && !entities.contains(val) {
            entities.push(val.clone());
            observables.push(NormalizedObservable {
                kind: k.into(),
                value: val.clone(),
                role: role.into(),
                reputation: "unknown".into(),
                detail: String::new(),
            });
        }
    }
    let summary = redact_secrets(&or_def(
        &p(&["/description"]),
        &format!("CrowdStrike alert on {host}"),
    ));
    let fp = compute_alert_fingerprint(
        &AlertSource::CrowdStrike,
        &tenant_id,
        &[&host, &ext_id, &title],
    );
    AlertQueueItem {
        id: format!("cs_{ext_id}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::CrowdStrike,
        external_id: ext_id,
        title,
        severity: map_cs_severity(row),
        status: or_def(&p(&["/status"]).to_ascii_lowercase(), "new"),
        assignee: p(&["/assigned_to_name", "/assigned_to_uid"]),
        tenant_id: tenant_id.clone(),
        entities,
        summary,
        raw_json: redact_json_value(row),
        occurred_at: json_rfc3339_at(row, &["/created_timestamp", "/timestamp"]),
        updated_at: Utc::now(),
        source_label: "CrowdStrike Falcon".into(),
        source_category: "edr".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "endpoint_process".into(),
            endpoint: Some(EndpointEvidence {
                hostname: host,
                agent_id: dev_id.clone(),
                os_name: p(&["/device/os_version", "/device/platform_name"]),
                username: p(&["/behaviors/0/user_name", "/user_name"]),
                process_name: p(&["/behaviors/0/filename", "/filename"]),
                command_line: redact_secrets(&p(&["/behaviors/0/cmdline", "/cmdline"])),
                file_path: p(&["/behaviors/0/filepath", "/filepath"]),
                sha256,
                network_status: cont.clone(),
                is_isolated: cont.to_ascii_lowercase().contains("contain"),
                ..EndpointEvidence::default()
            }),
            facts: vec![
                ev_fact("CID", tenant_id, "overview"),
                ev_fact("Device ID", dev_id, "endpoint"),
                ev_fact("Containment", cont, "endpoint"),
            ],
            observables,
            ..NormalizedAlertEvidence::default()
        }),
        fingerprint: fp,
        ..AlertQueueItem::default()
    }
}
