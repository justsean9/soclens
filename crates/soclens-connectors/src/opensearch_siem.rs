//! OpenSearch Security Analytics (2.x / 3.x) SIEM connector.
//! Verified endpoints: `GET /`, `POST /_plugins/_security_analytics/detectors/_search`,
//! `GET /_plugins/_security_analytics/findings/_search?size={limit}`,
//! `GET /_plugins/_security_analytics/alerts`, and
//! `POST /_plugins/_security_analytics/detectors/{detector_id}/_acknowledge/alerts`.

use crate::email_util::redact_json_value;
use crate::http_client::{
    is_loopback_host, validate_and_encode_path_segment, validate_outbound_url,
};
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::transport::{
    HttpJsonTransport, HttpMethod, ReqwestTransport, TransportBody, TransportRequest,
};
use crate::ConnectorError;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EvidenceFact, NetworkEvidence, NormalizedAlertEvidence,
};
use std::collections::HashSet;
use std::fmt;
use zeroize::Zeroize;

type Res<T> = Result<T, ConnectorError>;
type Tx<'a> = &'a dyn HttpJsonTransport;
type Alert = AlertQueueItem;
type Writeback = CloseoutWritebackResult;

fn default_true() -> bool {
    true
}

const KNOWN_TYPES: &str = "windows,linux,network,cloudtrail,dns,s3,waf,apache_access,ad_ldap,netflow,okta,github,m365,gworkspace,azure,others_application,others_apt,others_cloud,others_compliance,others_macos,others_proxy,others_web";

#[derive(Clone, Serialize, Deserialize)]
pub struct OpenSearchSiemConfig {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub api_token: String,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for OpenSearchSiemConfig {
    fn default() -> Self {
        Self {
            url: "".into(),
            username: "".into(),
            password: "".into(),
            api_token: "".into(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl Drop for OpenSearchSiemConfig {
    fn drop(&mut self) {
        self.password.zeroize();
        self.api_token.zeroize();
    }
}

impl fmt::Debug for OpenSearchSiemConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = |s: &str| if s.is_empty() { "" } else { "[REDACTED]" };
        write!(
            f,
            "OpenSearchSiemConfig {{ url: {:?}, username: {:?}, password: {:?}, api_token: {:?}, verify_ssl: {} }}",
            self.url, self.username, m(&self.password), m(&self.api_token), self.verify_ssl
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenSearchDetector {
    pub id: String,
    pub name: String,
    pub detector_type: String,
    pub enabled: bool,
    pub last_update_time: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenSearchFinding {
    pub id: String,
    pub index: String,
    pub timestamp: Option<i64>,
    pub rule_names: Vec<String>,
    pub tags: Vec<String>,
    pub related_doc_ids: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct OpenSearchSiemConnector {
    pub config: OpenSearchSiemConfig,
}

impl OpenSearchSiemConnector {
    pub fn new(config: OpenSearchSiemConfig) -> Self {
        Self { config }
    }
    pub fn transport(&self) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: self.config.verify_ssl,
            ca_bundle: self.config.ca_bundle.clone(),
            https_proxy: self.config.https_proxy.clone(),
            ..ReqwestTransport::default()
        }
    }
    fn base_and_auth(&self) -> Res<(String, Option<String>)> {
        let (miss, grd) = (ConnectorError::NotConfigured, ConnectorError::GuardBlocked);
        let base = self.config.url.trim().trim_end_matches('/');
        if base.is_empty() {
            return Err(miss("OpenSearch URL missing.".into()));
        }
        let u = validate_outbound_url(base)?;
        if !u.username().is_empty() || u.password().is_some() {
            return Err(grd("OpenSearch URL must not embed credentials.".into()));
        }
        let (tok, usr, pwd) = (
            self.config.api_token.trim(),
            self.config.username.trim(),
            self.config.password.trim(),
        );
        let auth = if !tok.is_empty() {
            Some(format!("Bearer {tok}"))
        } else if !usr.is_empty() && !pwd.is_empty() {
            Some(format!("Basic {}", BASE64.encode(format!("{usr}:{pwd}"))))
        } else if u.host_str().is_some_and(is_loopback_host) {
            None
        } else {
            return Err(miss(
                "OpenSearch requires api_token or username/password.".into(),
            ));
        };
        Ok((base.into(), auth))
    }

    fn scrub(&self, text: &str) -> String {
        let mut out = redact_secrets(text);
        for s in [&self.config.password, &self.config.api_token] {
            if s.trim().len() >= 4 {
                out = out.replace(s.trim(), "[REDACTED]");
            }
        }
        out
    }

    fn map_err(&self, err: ConnectorError) -> ConnectorError {
        match err {
            ConnectorError::Http(m) => ConnectorError::Http(self.scrub(&m)),
            ConnectorError::Upstream { status, detail } => ConnectorError::Upstream {
                status,
                detail: self.scrub(&detail),
            },
            e => e,
        }
    }

    async fn send(&self, tx: Tx<'_>, m: HttpMethod, path: &str, body: Option<Value>) -> Res<Value> {
        let (base, auth) = self.base_and_auth()?;
        let mut req = TransportRequest::new(m, format!("{base}{path}"));
        if let Some(h) = auth {
            req = req.header("Authorization", h);
        }
        if let Some(v) = body {
            req = req.header("Content-Type", "application/json");
            req.body = Some(TransportBody::Json(v));
        }
        let r = tx.execute(req).await.and_then(|r| r.ensure_success());
        r.and_then(|r| r.json()).map_err(|e| self.map_err(e))
    }

    pub async fn check_connection(&self) -> Res<String> {
        let t = self.transport();
        self.check_connection_with_transport(&t).await
    }
    pub async fn check_connection_with_transport(&self, tx: Tx<'_>) -> Res<String> {
        let b = self.send(tx, HttpMethod::Get, "/", None).await?;
        let cl = or_def(s_at(&b, "cluster_name"), "opensearch");
        let v = b
            .pointer("/version/number")
            .and_then(Value::as_str)
            .unwrap_or("2.x");
        Ok(self.scrub(&format!(
            "OpenSearch Security Analytics connected (cluster={cl}, v{v})"
        )))
    }
    pub async fn list_detectors(&self) -> Res<Vec<OpenSearchDetector>> {
        self.list_detectors_with_transport(&self.transport()).await
    }

    pub async fn list_detectors_with_transport(&self, tx: Tx<'_>) -> Res<Vec<OpenSearchDetector>> {
        let q = json!({"nested": {"path": "detector", "query": {"match_all": {}}}});
        let dsl = json!({"from": 0, "size": 50, "query": q});
        let p = "/_plugins/_security_analytics/detectors/_search";
        let b = self.send(tx, HttpMethod::Post, p, Some(dsl)).await?;
        let hits = b
            .pointer("/hits/hits")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        Ok(hits.iter().filter_map(parse_detector).collect())
    }

    pub async fn list_findings(&self, lim: usize) -> Res<Vec<OpenSearchFinding>> {
        let t = self.transport();
        self.list_findings_with_transport(lim, &t).await
    }

    pub async fn list_findings_with_transport(
        &self,
        lim: usize,
        tx: Tx<'_>,
    ) -> Res<Vec<OpenSearchFinding>> {
        let sz = lim.clamp(1, 200);
        let p = format!("/_plugins/_security_analytics/findings/_search?size={sz}");
        let b = self.send(tx, HttpMethod::Get, &p, None).await?;
        let rows = b
            .get("findings")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        Ok(rows.iter().map(parse_finding).collect())
    }

    pub async fn fetch_alerts(&self, ws: &str, det: Option<&str>, lim: usize) -> Res<Vec<Alert>> {
        self.fetch_alerts_with_transport(ws, det, lim, &self.transport())
            .await
    }

    pub async fn fetch_alerts_with_transport(
        &self,
        ws: &str,
        det: Option<&str>,
        lim: usize,
        tx: Tx<'_>,
    ) -> Res<Vec<Alert>> {
        let cap = lim.clamp(1, 200);
        let targets = match det.map(str::trim).filter(|s| !s.is_empty()) {
            Some(spec) => {
                if let Some(dt) = spec.strip_prefix("type:") {
                    vec![("detectorType", validate_and_encode_path_segment(dt)?)]
                } else {
                    let enc = validate_and_encode_path_segment(spec)?;
                    let is_t = KNOWN_TYPES.split(',').any(|t| t.eq_ignore_ascii_case(spec));
                    vec![(if is_t { "detectorType" } else { "detector_id" }, enc)]
                }
            }
            None => self
                .list_detectors_with_transport(tx)
                .await?
                .into_iter()
                .filter(|d| d.enabled && !d.id.is_empty())
                .take(20)
                .map(|d| Ok(("detector_id", validate_and_encode_path_segment(&d.id)?)))
                .collect::<Res<Vec<_>>>()?,
        };
        let (mut out, mut seen) = (Vec::new(), HashSet::new());
        for (k, v) in targets {
            if out.len() >= cap {
                break;
            }
            let p = format!(
                "/_plugins/_security_analytics/alerts?{k}={v}&size={}",
                cap - out.len()
            );
            let b = self.send(tx, HttpMethod::Get, &p, None).await?;
            for raw in b
                .get("alerts")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let item = parse_opensearch_alert(raw, ws);
                if seen.insert(item.external_id.clone()) && out.len() < cap {
                    out.push(item);
                }
            }
        }
        Ok(out)
    }

    pub async fn acknowledge_alerts(&self, det: &str, ids: &[String]) -> Res<Writeback> {
        self.acknowledge_alerts_with_transport(det, ids, &self.transport())
            .await
    }

    pub async fn acknowledge_alerts_with_transport(
        &self,
        det: &str,
        ids: &[String],
        tx: Tx<'_>,
    ) -> Res<Writeback> {
        let enc = validate_and_encode_path_segment(det)?;
        let ids: Vec<String> = ids
            .iter()
            .map(|s| s.trim().into())
            .filter(|s: &String| !s.is_empty())
            .collect();
        if ids.is_empty() || ids.iter().any(|s| s.chars().any(char::is_control)) {
            return Err(ConnectorError::GuardBlocked(
                "OpenSearch requires valid alert_ids.".into(),
            ));
        }
        let p = format!("/_plugins/_security_analytics/detectors/{enc}/_acknowledge/alerts");
        let b = self
            .send(tx, HttpMethod::Post, &p, Some(json!({"alerts": ids})))
            .await?;
        let acked = b
            .get("acknowledged")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let failed = b
            .get("failed")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        if acked == 0 && failed > 0 {
            let d = self.scrub(&format!(
                "OpenSearch failed to ack {failed} alert(s) on {enc}."
            ));
            return Err(ConnectorError::Upstream {
                status: 409,
                detail: d,
            });
        }
        Ok(Writeback {
            synced: acked > 0,
            message: self.scrub(&format!(
                "OpenSearch acknowledged {acked} alert(s) on detector {enc}"
            )),
            upstream_action: "acknowledge_alert".into(),
        })
    }
}

fn s_at(val: &Value, k: &str) -> String {
    match val.get(k) {
        Some(Value::String(s)) => s.trim().into(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn or_def(s: String, d: &str) -> String {
    if s.is_empty() {
        d.into()
    } else {
        s
    }
}

fn parse_detector(h: &Value) -> Option<OpenSearchDetector> {
    let id = h.get("_id").and_then(Value::as_str)?.trim().into();
    let d = h.pointer("/_source/detector").unwrap_or(h);
    Some(OpenSearchDetector {
        id,
        name: redact_secrets(&s_at(d, "name")),
        detector_type: s_at(d, "detector_type"),
        enabled: d.get("enabled").and_then(Value::as_bool).unwrap_or(true),
        last_update_time: d.get("last_update_time").and_then(Value::as_i64),
    })
}

fn parse_finding(f: &Value) -> OpenSearchFinding {
    let (mut rule_names, mut tags) = (Vec::new(), Vec::new());
    for q in f
        .get("queries")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(n) = q.get("name").and_then(Value::as_str) {
            rule_names.push(redact_secrets(n));
        }
        tags.extend(
            q.get("tags")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_string),
        );
    }
    let related_doc_ids = f
        .get("related_doc_ids")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    OpenSearchFinding {
        id: s_at(f, "id"),
        index: s_at(f, "index"),
        timestamp: f.get("timestamp").and_then(Value::as_i64),
        rule_names,
        tags,
        related_doc_ids,
    }
}

pub fn parse_opensearch_alert(raw: &Value, workspace_id: &str) -> AlertQueueItem {
    let ext = or_def(s_at(raw, "id"), "opensearch-unknown");
    let det = s_at(raw, "detector_id");
    let title = redact_secrets(&or_def(
        s_at(raw, "trigger_name"),
        "OpenSearch Security Analytics Alert",
    ));
    let sev = match s_at(raw, "severity").to_ascii_lowercase().as_str() {
        "1" | "critical" => "critical",
        "2" | "high" => "high",
        "3" | "medium" | "" => "medium",
        "4" | "low" => "low",
        _ => "info",
    };
    let status = match s_at(raw, "state").to_ascii_lowercase().as_str() {
        "acknowledged" => "acknowledged",
        "completed" => "completed",
        "deleted" => "closed",
        _ => "active",
    };
    let ts = raw
        .get("start_time")
        .and_then(Value::as_i64)
        .and_then(DateTime::from_timestamp_millis)
        .unwrap_or_else(Utc::now);
    let fids: Vec<String> = raw
        .get("finding_ids")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(Into::into).collect())
        .unwrap_or_default();
    let summary = redact_secrets(&format!(
        "Detector '{det}' triggered '{title}' ({} finding(s), state={status})",
        fids.len()
    ));
    let fp = compute_alert_fingerprint(&AlertSource::OpenSearchSiem, "global", &[&det, &ext]);
    let f = |l: &str, v: String| EvidenceFact {
        label: l.into(),
        value: v,
        group: "siem".into(),
    };
    let facts = vec![f("Detector ID", det), f("Findings", fids.join(", "))];
    let net = NetworkEvidence {
        rule_name: title.clone(),
        ..Default::default()
    };
    let ev = NormalizedAlertEvidence {
        ui_card_type: "siem_notable".into(),
        network: Some(net),
        facts,
        ..Default::default()
    };
    AlertQueueItem {
        id: format!("os_{ext}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::OpenSearchSiem,
        external_id: ext,
        title,
        severity: sev.into(),
        status: status.into(),
        entities: fids,
        summary,
        raw_json: redact_json_value(raw),
        occurred_at: ts,
        source_label: "OpenSearch Security Analytics".into(),
        source_category: "siem".into(),
        evidence: Some(ev),
        fingerprint: fp,
        ..AlertQueueItem::default()
    }
}
