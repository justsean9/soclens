//! Elastic Security (8.x / 9.x Basic Free) SIEM connector.
//! Verified endpoints: `GET {es_url}/` or `{kibana}/api/status`,
//! `POST {kibana}/api/detection_engine/signals/search` (fallback ES `POST /.alerts-security.alerts-*/_search`),
//! `POST {kibana}/api/detection_engine/signals/status` with `kbn-xsrf: true` and optional `/s/{space_id}`.

use crate::email_util::redact_json_value;
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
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
    AlertQueueItem, AlertSource, EndpointEvidence, EvidenceFact, NetworkEvidence,
    NormalizedAlertEvidence, NormalizedObservable,
};
use std::fmt;
use zeroize::Zeroize;

type Res<T> = Result<T, ConnectorError>;
type Tx<'a> = &'a dyn HttpJsonTransport;
type Alert = AlertQueueItem;
type Writeback = CloseoutWritebackResult;

fn default_true() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ElasticSecurityConfig {
    #[serde(default)]
    pub es_url: String,
    #[serde(default)]
    pub kibana_url: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub space_id: String,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for ElasticSecurityConfig {
    fn default() -> Self {
        Self {
            es_url: "".into(),
            kibana_url: "".into(),
            api_key: "".into(),
            username: "".into(),
            password: "".into(),
            space_id: "".into(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl Drop for ElasticSecurityConfig {
    fn drop(&mut self) {
        self.api_key.zeroize();
        self.password.zeroize();
    }
}

impl fmt::Debug for ElasticSecurityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = |s: &str| if s.is_empty() { "" } else { "[REDACTED]" };
        write!(
            f,
            "ElasticSecurityConfig {{ es_url: {:?}, kibana_url: {:?}, api_key: {:?}, username: {:?}, password: {:?}, space_id: {:?}, verify_ssl: {} }}",
            self.es_url, self.kibana_url, m(&self.api_key), self.username, m(&self.password), self.space_id, self.verify_ssl
        )
    }
}

#[derive(Debug, Clone, Default)]
pub struct ElasticSecurityConnector {
    pub config: ElasticSecurityConfig,
}

impl ElasticSecurityConnector {
    pub fn new(config: ElasticSecurityConfig) -> Self {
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

    fn clean_url(raw: &str, lbl: &str) -> Res<String> {
        let base = raw.trim().trim_end_matches('/');
        if base.is_empty() {
            return Err(ConnectorError::NotConfigured(format!(
                "Elastic {lbl} URL missing."
            )));
        }
        let u = validate_outbound_url(base)?;
        if !u.username().is_empty() || u.password().is_some() {
            return Err(ConnectorError::GuardBlocked(
                "URL embeds credentials.".into(),
            ));
        }
        Ok(base.into())
    }
    pub(crate) fn kibana_prefix(&self) -> Res<String> {
        let base = Self::clean_url(&self.config.kibana_url, "Kibana")?;
        let sp = self.config.space_id.trim();
        if sp.is_empty() || sp.eq_ignore_ascii_case("default") {
            Ok(base)
        } else {
            Ok(format!(
                "{base}/s/{}",
                validate_and_encode_path_segment(sp)?
            ))
        }
    }
    fn auth_header(&self) -> Res<String> {
        let key = self.config.api_key.trim();
        if !key.is_empty() {
            return Ok(format!("ApiKey {key}"));
        }
        let (u, p) = (self.config.username.trim(), self.config.password.trim());
        if !u.is_empty() && !p.is_empty() {
            return Ok(format!("Basic {}", BASE64.encode(format!("{u}:{p}"))));
        }
        Err(ConnectorError::NotConfigured(
            "Elastic credentials missing.".into(),
        ))
    }

    pub(crate) fn scrub(&self, text: &str) -> String {
        let mut out = redact_secrets(text);
        for s in [&self.config.api_key, &self.config.password] {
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

    pub(crate) async fn send(
        &self,
        tx: Tx<'_>,
        m: HttpMethod,
        url: String,
        kbn: bool,
        body: Option<Value>,
    ) -> Res<Value> {
        let mut req = TransportRequest::new(m, url).header("Authorization", self.auth_header()?);
        if kbn {
            req = req.header("kbn-xsrf", "true");
        }
        if let Some(v) = body {
            req = req.header("Content-Type", "application/json");
            req.body = Some(TransportBody::Json(v));
        }
        let r = tx.execute(req).await.and_then(|r| r.ensure_success());
        r.and_then(|r| r.json()).map_err(|e| self.map_err(e))
    }

    pub async fn check_connection(&self) -> Res<String> {
        self.check_connection_with_transport(&self.transport())
            .await
    }

    pub async fn check_connection_with_transport(&self, tx: Tx<'_>) -> Res<String> {
        if !self.config.es_url.trim().is_empty() {
            let es = Self::clean_url(&self.config.es_url, "Elasticsearch")?;
            let b = self
                .send(tx, HttpMethod::Get, format!("{es}/"), false, None)
                .await?;
            let cl = or_def(ptr(&b, "/cluster_name"), "elasticsearch");
            let v = or_def(ptr(&b, "/version/number"), "8.x");
            return Ok(self.scrub(&format!(
                "Elastic Security connected (cluster={cl}, ES v{v})"
            )));
        }
        let kbn = self.kibana_prefix()?;
        let b = self
            .send(tx, HttpMethod::Get, format!("{kbn}/api/status"), true, None)
            .await?;
        let v = or_def(ptr(&b, "/version/number"), "8.x");
        Ok(self.scrub(&format!("Elastic Security Kibana connected (v{v})")))
    }

    pub async fn fetch_alerts(&self, ws: &str, lim: usize) -> Res<Vec<Alert>> {
        self.query_alerts(ws, None, lim, &self.transport()).await
    }

    pub async fn fetch_alerts_with_transport(
        &self,
        ws: &str,
        lim: usize,
        tx: Tx<'_>,
    ) -> Res<Vec<Alert>> {
        self.query_alerts(ws, None, lim, tx).await
    }

    pub async fn search_alerts(&self, q: Option<&str>, lim: usize) -> Res<Vec<Alert>> {
        self.query_alerts("ws_default", q, lim, &self.transport())
            .await
    }

    pub async fn search_alerts_with_transport(
        &self,
        q: Option<&str>,
        lim: usize,
        tx: Tx<'_>,
    ) -> Res<Vec<Alert>> {
        self.query_alerts("ws_default", q, lim, tx).await
    }

    async fn query_alerts(
        &self,
        ws: &str,
        q: Option<&str>,
        lim: usize,
        tx: Tx<'_>,
    ) -> Res<Vec<Alert>> {
        let (url, kbn) = if !self.config.kibana_url.trim().is_empty() {
            (
                format!(
                    "{}/api/detection_engine/signals/search",
                    self.kibana_prefix()?
                ),
                true,
            )
        } else if !self.config.es_url.trim().is_empty() {
            let es = Self::clean_url(&self.config.es_url, "Elasticsearch")?;
            (format!("{es}/.alerts-security.alerts-*/_search"), false)
        } else {
            return Err(ConnectorError::NotConfigured(
                "Elastic requires kibana_url or es_url.".into(),
            ));
        };
        let q_dsl = match q.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => {
                json!({"simple_query_string": {"query": s, "lenient": true, "fields": ["kibana.alert.rule.name", "host.name", "user.name", "source.ip", "destination.ip", "process.name"]}})
            }
            None => {
                json!({"bool": {"filter": [{"term": {"kibana.alert.workflow_status": "open"}}]}})
            }
        };
        let dsl = json!({"size": lim.clamp(1, 200), "from": 0, "sort": [{"@timestamp": {"order": "desc"}}], "query": q_dsl});
        let b = self.send(tx, HttpMethod::Post, url, kbn, Some(dsl)).await?;
        let hits = b.pointer("/hits/hits").and_then(Value::as_array);
        Ok(hits
            .into_iter()
            .flatten()
            .map(|h| parse_elastic_signal_hit(h, ws, &self.config.space_id))
            .collect())
    }

    pub async fn update_alert_status(
        &self,
        ids: &[String],
        st: &str,
        rsn: Option<&str>,
    ) -> Res<Writeback> {
        self.update_alert_status_with_transport(ids, st, rsn, &self.transport())
            .await
    }

    pub async fn update_alert_status_with_transport(
        &self,
        ids: &[String],
        status: &str,
        rsn: Option<&str>,
        tx: Tx<'_>,
    ) -> Res<Writeback> {
        let grd = ConnectorError::GuardBlocked;
        let ids: Vec<String> = ids
            .iter()
            .map(|s| s.trim().into())
            .filter(|s: &String| !s.is_empty())
            .collect();
        if ids.is_empty() || ids.iter().any(|s| s.chars().any(char::is_control)) {
            return Err(grd("Elastic requires valid signal_ids.".into()));
        }
        let st = status.trim().to_ascii_lowercase();
        if !matches!(
            st.as_str(),
            "open" | "acknowledged" | "in-progress" | "closed"
        ) {
            return Err(grd(format!("Invalid Elastic status '{st}'.")));
        }
        let mut body = json!({"signal_ids": ids, "status": st});
        if let Some(r) = rsn.map(str::trim).filter(|s| !s.is_empty()) {
            if r.chars().any(char::is_control) {
                return Err(grd("Reason contains control chars.".into()));
            }
            body["reason"] = json!(redact_secrets(r));
        }
        let url = format!(
            "{}/api/detection_engine/signals/status",
            self.kibana_prefix()?
        );
        let res = self
            .send(tx, HttpMethod::Post, url, true, Some(body))
            .await?;
        let updated = res.get("updated").and_then(Value::as_u64).unwrap_or(0);
        let fails = res
            .get("failures")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        if updated == 0 && fails > 0 {
            let d = self.scrub(&format!("Elastic signal update had {fails} failure(s)."));
            return Err(ConnectorError::Upstream {
                status: 409,
                detail: d,
            });
        }
        Ok(Writeback {
            synced: updated > 0,
            message: self.scrub(&format!(
                "Elastic Security updated {updated} signal(s) to '{st}'"
            )),
            upstream_action: format!("elastic_status:{st}"),
        })
    }
}

fn ptr(val: &Value, p: &str) -> String {
    let found = val.pointer(p).or_else(|| {
        let dotted = p.trim_start_matches('/').replace('/', ".");
        val.get(&dotted)
    });
    match found {
        Some(Value::String(s)) => s.trim().into(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn rptr(val: &Value, p: &str) -> String {
    redact_secrets(&ptr(val, p))
}

fn or_def(s: String, d: &str) -> String {
    if s.is_empty() {
        d.into()
    } else {
        s
    }
}

pub fn parse_elastic_signal_hit(hit: &Value, workspace_id: &str, space_id: &str) -> AlertQueueItem {
    let s = hit.get("_source").unwrap_or(hit);
    let ext = or_def(
        or_def(ptr(hit, "/_id"), &ptr(s, "/kibana/alert/uuid")),
        "elastic-unknown",
    );
    let title = redact_secrets(&or_def(
        ptr(s, "/kibana/alert/rule/name"),
        "Elastic Security Signal",
    ));
    let raw_sev = ptr(s, "/kibana/alert/severity").to_ascii_lowercase();
    let risk = s
        .pointer("/kibana/alert/risk_score")
        .or_else(|| s.get("kibana.alert.risk_score"))
        .and_then(Value::as_u64);
    let sev = match raw_sev.as_str() {
        "critical" | "high" | "medium" | "low" => raw_sev,
        _ => match risk.unwrap_or(47) {
            73.. => "critical",
            47..=72 => "high",
            21..=46 => "medium",
            _ => "low",
        }
        .into(),
    };
    let status = or_def(
        ptr(s, "/kibana/alert/workflow_status").to_ascii_lowercase(),
        "open",
    );
    let (host, usr, prc) = (
        rptr(s, "/host/name"),
        rptr(s, "/user/name"),
        rptr(s, "/process/name"),
    );
    let (sip, dip, rid) = (
        ptr(s, "/source/ip"),
        ptr(s, "/destination/ip"),
        ptr(s, "/kibana/alert/rule/rule_id"),
    );
    let tenant = or_def(space_id.trim().into(), "global");
    let ts = DateTime::parse_from_rfc3339(&ptr(s, "/@timestamp"))
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let risk_s = risk.map_or_else(|| "n/a".into(), |r| r.to_string());
    let desc = rptr(s, "/kibana/alert/rule/description");
    let summary = if !desc.is_empty() {
        desc
    } else {
        redact_secrets(&format!(
            "Rule '{title}' on '{host}' (user '{usr}', src '{sip}', risk {risk_s})"
        ))
    };
    let mut entities: Vec<String> = Vec::new();
    for v in [&host, &usr, &prc, &sip, &dip] {
        if !v.is_empty() && !entities.contains(v) {
            entities.push(v.clone());
        }
    }
    let mk_obs = |k: &str, v: &str, r: &str, d: &str| NormalizedObservable {
        kind: k.into(),
        value: v.into(),
        role: r.into(),
        reputation: "unknown".into(),
        detail: d.into(),
    };
    let observables: Vec<_> = [
        (!host.is_empty()).then(|| mk_obs("host", &host, "endpoint", &tenant)),
        (!sip.is_empty()).then(|| mk_obs("ip", &sip, "source", "elastic")),
    ]
    .into_iter()
    .flatten()
    .collect();
    let fp =
        compute_alert_fingerprint(&AlertSource::ElasticSecurity, &tenant, &[&rid, &host, &ext]);
    let ep = EndpointEvidence {
        hostname: host,
        username: usr,
        process_name: prc,
        command_line: rptr(s, "/process/command_line"),
        parent_process: rptr(s, "/process/parent/name"),
        sha256: rptr(s, "/file/hash/sha256"),
        ..Default::default()
    };
    let net = NetworkEvidence {
        src_ip: sip,
        dest_ip: dip,
        rule_name: title.clone(),
        ..Default::default()
    };
    let f = |l: &str, v: String| EvidenceFact {
        label: l.into(),
        value: v,
        group: "siem".into(),
    };
    let facts = vec![f("Rule ID", rid), f("Risk Score", risk_s)];
    let ev = NormalizedAlertEvidence {
        ui_card_type: "siem_notable".into(),
        endpoint: Some(ep),
        network: Some(net),
        facts,
        observables,
        ..Default::default()
    };
    let mut merged_raw = s.clone();
    if let (Some(dst), Some(src_obj)) = (merged_raw.as_object_mut(), hit.as_object()) {
        for meta_key in ["_index", "_id", "_score"] {
            if !dst.contains_key(meta_key) {
                if let Some(v) = src_obj.get(meta_key) {
                    dst.insert(meta_key.to_string(), v.clone());
                }
            }
        }
    }
    AlertQueueItem {
        id: format!("elastic_{ext}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::ElasticSecurity,
        external_id: ext,
        title,
        severity: sev,
        status,
        assignee: crate::elastic_notes::parse_elastic_assignee(s),
        tenant_id: tenant,
        entities,
        summary,
        raw_json: redact_json_value(&merged_raw),
        occurred_at: ts,
        source_label: "Elastic Security".into(),
        source_category: "siem".into(),
        evidence: Some(ev),
        fingerprint: fp,
        ..AlertQueueItem::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flat_dotted_elastic_security_signal() {
        let hit = json!({
            "_id": "hellpot-dot-1",
            "_source": {
                "@timestamp": "2026-12-13T05:00:00Z",
                "kibana.alert.workflow_status": "closed",
                "kibana.alert.severity": "critical",
                "kibana.alert.risk_score": 92,
                "kibana.alert.rule.name": "HellPot Sensitive Path Probe (/.env)",
                "kibana.alert.rule.rule_id": "hellpot-rule-1",
                "host.name": "homelab-honeypot",
                "source.ip": "198.51.100.42"
            }
        });
        let item = parse_elastic_signal_hit(&hit, "ws_default", "default");
        assert_eq!(item.external_id, "hellpot-dot-1");
        assert_eq!(item.status, "closed");
        assert_eq!(item.severity, "critical");
        assert_eq!(item.title, "HellPot Sensitive Path Probe (/.env)");
        assert!(item.entities.contains(&"198.51.100.42".to_string()));
    }

    #[test]
    fn distinguishes_missing_vs_empty_workflow_assignee_ids() {
        use crate::elastic_notes::{parse_elastic_assignee_state, ElasticAssigneeState};

        let missing = json!({ "_id": "e1", "_source": { "kibana.alert.rule.name": "R" } });
        assert_eq!(
            parse_elastic_assignee_state(&missing["_source"]),
            ElasticAssigneeState::Missing
        );
        let item_missing = parse_elastic_signal_hit(&missing, "ws", "default");
        assert!(item_missing.assignee.is_empty());
        assert!(item_missing
            .raw_json
            .get("kibana.alert.workflow_assignee_ids")
            .is_none());

        let empty = json!({
            "_id": "e2",
            "_source": {
                "kibana.alert.rule.name": "R",
                "kibana.alert.workflow_assignee_ids": []
            }
        });
        assert_eq!(
            parse_elastic_assignee_state(&empty["_source"]),
            ElasticAssigneeState::Unassigned
        );
        let item_empty = parse_elastic_signal_hit(&empty, "ws", "default");
        assert!(item_empty.assignee.is_empty());
        assert_eq!(
            item_empty
                .raw_json
                .get("kibana.alert.workflow_assignee_ids")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0)
        );
    }
}
