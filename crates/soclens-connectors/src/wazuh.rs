//! Wazuh 4.x SIEM/XDR connector (Manager REST :55000 + Indexer OpenSearch :9200).
//! Verified 4.8+ endpoints: JWT `/security/user/authenticate?raw=true`, `/agents`,
//! Indexer `/wazuh-alerts-*/_search`, `/wazuh-states-vulnerabilities-*/_search`,
//! and Active Response `PUT /active-response?agents_list={encoded_agent_id}`.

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
type O<'a> = Option<&'a str>;
type Al = Vec<AlertQueueItem>;
type Ag = Vec<WazuhAgent>;
type Vu = Vec<WazuhVulnerability>;
type Wb = CloseoutWritebackResult;
fn default_true() -> bool {
    true
}
#[derive(Clone, Serialize, Deserialize)]
pub struct WazuhConfig {
    #[serde(default)]
    pub manager_url: String,
    #[serde(default)]
    pub manager_user: String,
    #[serde(default)]
    pub manager_password: String,
    #[serde(default)]
    pub indexer_url: String,
    #[serde(default)]
    pub indexer_user: String,
    #[serde(default)]
    pub indexer_password: String,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for WazuhConfig {
    fn default() -> Self {
        let e = String::new;
        Self {
            manager_url: e(),
            manager_user: e(),
            manager_password: e(),
            indexer_url: e(),
            indexer_user: e(),
            indexer_password: e(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}
impl Drop for WazuhConfig {
    fn drop(&mut self) {
        self.manager_password.zeroize();
        self.indexer_password.zeroize();
    }
}
impl fmt::Debug for WazuhConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = |s: &str| if s.is_empty() { "" } else { "[REDACTED]" };
        let (mp, ip) = (m(&self.manager_password), m(&self.indexer_password));
        write!(f, "WazuhConfig {{ manager_url: {:?}, manager_user: {:?}, manager_password: {:?}, indexer_url: {:?}, indexer_user: {:?}, indexer_password: {:?}, verify_ssl: {} }}", self.manager_url, self.manager_user, mp, self.indexer_url, self.indexer_user, ip, self.verify_ssl)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WazuhAgent {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub status: String,
    pub version: String,
    pub os_name: String,
    pub os_platform: String,
    pub os_version: String,
    pub last_keep_alive: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WazuhVulnerability {
    pub cve: String,
    pub severity: String,
    pub status: String,
    pub score: Option<f64>,
    pub package_name: String,
    pub package_version: String,
    pub agent_id: String,
    pub agent_name: String,
    pub os_name: String,
}
#[derive(Debug, Clone, Default)]
pub struct WazuhConnector {
    pub config: WazuhConfig,
}
impl WazuhConnector {
    pub fn new(config: WazuhConfig) -> Self {
        Self { config }
    }
    pub fn transport(&self) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: self.config.verify_ssl,
            ca_bundle: self.config.ca_bundle.clone(),
            https_proxy: self.config.https_proxy.clone(),
            ..Default::default()
        }
    }
    fn ep(&self, is_mgr: bool) -> Res<(String, String)> {
        let (miss, grd) = (ConnectorError::NotConfigured, ConnectorError::GuardBlocked);
        let c = &self.config;
        let (raw, u, p) = if is_mgr {
            (&c.manager_url, &c.manager_user, &c.manager_password)
        } else {
            (&c.indexer_url, &c.indexer_user, &c.indexer_password)
        };
        let base = raw.trim().trim_end_matches('/');
        if base.is_empty() {
            return Err(miss("Wazuh URL missing.".into()));
        }
        let parsed = validate_outbound_url(base)?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(grd("Wazuh URL embeds credentials.".into()));
        }
        let (u, p) = (u.trim(), p.trim());
        if u.is_empty() || p.is_empty() {
            return Err(miss("Wazuh credentials missing.".into()));
        }
        let b64 = BASE64.encode(format!("{u}:{p}"));
        Ok((base.into(), format!("Basic {b64}")))
    }
    fn scrub(&self, text: &str) -> String {
        let mut out = redact_secrets(text);
        for s in [&self.config.manager_password, &self.config.indexer_password] {
            let t = s.trim();
            if t.len() >= 4 {
                out = out.replace(t, "[REDACTED]");
            }
        }
        out
    }
    fn map_err(&self, err: ConnectorError) -> ConnectorError {
        match err {
            ConnectorError::Http(m) => ConnectorError::Http(self.scrub(&m)),
            ConnectorError::Upstream { status, detail } => {
                let d = self.scrub(&detail);
                ConnectorError::Upstream { status, detail: d }
            }
            e => e,
        }
    }
    pub async fn authenticate_manager_with_transport(&self, tx: Tx<'_>) -> Res<String> {
        let (base, auth) = self.ep(true)?;
        let req = TransportRequest::post(format!("{base}/security/user/authenticate?raw=true"))
            .header("Authorization", auth);
        let body = tx
            .execute(req)
            .await
            .and_then(|r| r.ensure_success())
            .map_err(|e| self.map_err(e))?
            .body;
        let t = body.trim();
        let tok = if t.starts_with('{') {
            let v: Value = serde_json::from_str(t)
                .map_err(|e| ConnectorError::Http(self.scrub(&e.to_string())))?;
            or_def(ptr(&v, "/data/token"), &ptr(&v, "/token"))
        } else {
            t.trim_matches('"').trim().into()
        };
        if tok.is_empty() {
            return Err(ConnectorError::Upstream {
                status: 502,
                detail: "Missing JWT.".into(),
            });
        }
        Ok(tok)
    }
    async fn exec(&self, tx: Tx<'_>, mut req: TransportRequest, body: Option<Value>) -> Res<Value> {
        if let Some(v) = body {
            req = req.header("Content-Type", "application/json");
            req.body = Some(TransportBody::Json(v));
        }
        let r = tx.execute(req).await.and_then(|r| r.ensure_success());
        r.and_then(|r| r.json()).map_err(|e| self.map_err(e))
    }
    async fn mgr(&self, tx: Tx<'_>, m: HttpMethod, p: &str, b: Option<Value>) -> Res<Value> {
        let base = self.config.manager_url.trim().trim_end_matches('/');
        let hdr = format!(
            "Bearer {}",
            self.authenticate_manager_with_transport(tx).await?
        );
        let req = TransportRequest::new(m, format!("{base}{p}")).header("Authorization", hdr);
        self.exec(tx, req, b).await
    }
    async fn idx(&self, tx: Tx<'_>, m: HttpMethod, p: &str, b: Option<Value>) -> Res<Value> {
        let (base, auth) = self.ep(false)?;
        let req = TransportRequest::new(m, format!("{base}{p}")).header("Authorization", auth);
        self.exec(tx, req, b).await
    }
    pub async fn check_connection(&self) -> Res<String> {
        self.check_connection_with_transport(&self.transport())
            .await
    }
    pub async fn check_connection_with_transport(&self, tx: Tx<'_>) -> Res<String> {
        let mb = self.mgr(tx, HttpMethod::Get, "/", None).await?;
        let ver = or_def(ptr(&mb, "/data/api_version"), "4.x");
        if self.config.indexer_url.trim().is_empty() {
            return Ok(self.scrub(&format!("Wazuh Manager connected (API v{ver})")));
        }
        let ib = self.idx(tx, HttpMethod::Get, "/_cluster/health", None);
        let ib = ib.await?;
        let st = or_def(ptr(&ib, "/status"), "unknown");
        let msg = format!("Wazuh Manager connected (API v{ver}); Indexer health: {st}");
        Ok(self.scrub(&msg))
    }
    pub async fn list_agents(&self, n: usize, q: O<'_>) -> Res<Ag> {
        let t = self.transport();
        self.list_agents_with_transport(n, q, &t).await
    }
    pub async fn list_agents_with_transport(&self, n: usize, q: O<'_>, tx: Tx<'_>) -> Res<Ag> {
        let base = self.config.manager_url.trim().trim_end_matches('/');
        let jwt = self.authenticate_manager_with_transport(tx).await?;
        let hdr = format!("Bearer {jwt}");
        let mut req = TransportRequest::get(format!("{base}/agents")).header("Authorization", hdr);
        let lim = n.clamp(1, 500).to_string();
        req.query.push(("limit".into(), lim));
        if let Some(s) = q.map(str::trim).filter(|s| !s.is_empty()) {
            req.query.push(("search".into(), s.into()));
        }
        let b = self.exec(tx, req, None).await?;
        let xs = arr(&b, "/data/affected_items");
        Ok(xs.iter().map(parse_agent).collect())
    }
    pub async fn fetch_alerts(&self, ws: &str, n: usize) -> Res<Al> {
        self.query_alerts(ws, None, n, &self.transport()).await
    }
    pub async fn fetch_alerts_with_transport(&self, ws: &str, n: usize, tx: Tx<'_>) -> Res<Al> {
        self.query_alerts(ws, None, n, tx).await
    }
    pub async fn search_alerts(&self, q: O<'_>, n: usize) -> Res<Al> {
        let t = self.transport();
        self.query_alerts("ws_default", q, n, &t).await
    }
    pub async fn search_alerts_with_transport(&self, q: O<'_>, n: usize, t: Tx<'_>) -> Res<Al> {
        self.query_alerts("ws_default", q, n, t).await
    }
    async fn query_alerts(&self, ws: &str, q: O<'_>, n: usize, tx: Tx<'_>) -> Res<Al> {
        const FS: &str = "rule.description,rule.id,agent.name,agent.ip,full_log";
        let f: Vec<_> = FS.split(',').collect();
        let q_dsl = match q.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => json!({"simple_query_string": {"query": s, "fields": f}}),
            None => json!({"bool": {"filter": [{"range": {"rule.level": {"gte": 7}}}]}}),
        };
        let sort = json!([{"timestamp": {"order": "desc"}}]);
        let dsl = json!({"size": n.clamp(1, 200), "from": 0, "sort": sort, "query": q_dsl});
        let p = "/wazuh-alerts-*/_search";
        let b = self.idx(tx, HttpMethod::Post, p, Some(dsl)).await?;
        let h = arr(&b, "/hits/hits");
        Ok(h.iter().map(|x| parse_wazuh_alert_hit(x, ws)).collect())
    }
    pub async fn search_vulns(&self, id: O<'_>, n: usize) -> Res<Vu> {
        let t = self.transport();
        self.search_vulns_with_transport(id, n, &t).await
    }
    pub async fn search_vulns_with_transport(&self, id: O<'_>, n: usize, t: Tx<'_>) -> Res<Vu> {
        let query = match id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(aid) => {
                validate_and_encode_path_segment(aid)?;
                json!({"bool": {"filter": [{"term": {"agent.id": aid}}]}})
            }
            None => json!({"match_all": {}}),
        };
        let dsl = json!({"size": n.clamp(1, 200), "query": query});
        let p = "/wazuh-states-vulnerabilities-*/_search";
        let b = self.idx(t, HttpMethod::Post, p, Some(dsl)).await?;
        Ok(arr(&b, "/hits/hits").iter().map(parse_vuln).collect())
    }
    pub async fn trigger_active_response(&self, id: &str, cmd: &str, a: Option<Value>) -> Res<Wb> {
        let t = self.transport();
        self.trigger_active_response_with_transport(id, cmd, a, &t)
            .await
    }
    pub async fn trigger_active_response_with_transport(
        &self,
        id: &str,
        cmd: &str,
        alert: Option<Value>,
        tx: Tx<'_>,
    ) -> Res<Wb> {
        let enc = validate_and_encode_path_segment(id)?;
        let c = cmd.trim();
        if c.is_empty() || c.chars().any(char::is_control) {
            return Err(ConnectorError::GuardBlocked("Invalid command.".into()));
        }
        let mut body = json!({"command": c, "custom": c.starts_with('!')});
        if let Some(a) = alert {
            body["alert"] = redact_json_value(&a);
        }
        let p = format!("/active-response?agents_list={enc}");
        let res = self.mgr(tx, HttpMethod::Put, &p, Some(body)).await?;
        let err = res.get("error").and_then(Value::as_i64).unwrap_or(0);
        let fail = ptr(&res, "/data/total_failed_items");
        if err != 0 || (!fail.is_empty() && fail != "0") {
            let detail = self.scrub(&or_def(ptr(&res, "/message"), "Active response failed"));
            return Err(ConnectorError::Upstream {
                status: 502,
                detail,
            });
        }
        let msg = self.scrub(&format!(
            "Wazuh Active Response '{c}' dispatched to agent {enc}"
        ));
        Ok(Wb {
            synced: true,
            message: msg,
            upstream_action: "active_response_block".into(),
        })
    }
}

fn arr<'a>(v: &'a Value, p: &str) -> &'a [Value] {
    v.pointer(p)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}
fn ptr(val: &Value, p: &str) -> String {
    match val.pointer(p) {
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
fn parse_agent(a: &Value) -> WazuhAgent {
    let g = |p| ptr(a, p);
    WazuhAgent {
        id: g("/id"),
        name: redact_secrets(&g("/name")),
        ip: g("/ip"),
        status: g("/status"),
        version: g("/version"),
        os_name: g("/os/name"),
        os_platform: g("/os/platform"),
        os_version: g("/os/version"),
        last_keep_alive: g("/lastKeepAlive"),
    }
}
fn parse_vuln(h: &Value) -> WazuhVulnerability {
    let s = h.get("_source").unwrap_or(h);
    let g = |p| ptr(s, p);
    WazuhVulnerability {
        cve: g("/vulnerability/id"),
        severity: g("/vulnerability/severity"),
        status: g("/vulnerability/status"),
        score: g("/vulnerability/score/base").parse().ok(),
        package_name: g("/package/name"),
        package_version: g("/package/version"),
        agent_id: g("/agent/id"),
        agent_name: redact_secrets(&g("/agent/name")),
        os_name: g("/host/os/name"),
    }
}
pub fn parse_wazuh_alert_hit(hit: &Value, workspace_id: &str) -> AlertQueueItem {
    const LVLS: &str = "info,info,info,low,low,medium,medium,medium,high,high,high,high,critical";
    let s = hit.get("_source").unwrap_or(hit);
    let (g, rg) = (|p| ptr(s, p), |p| redact_secrets(&ptr(s, p)));
    let ext = or_def(or_def(ptr(hit, "/_id"), &g("/id")), "wazuh-unknown");
    let rid = g("/rule/id");
    let lvl: u64 = g("/rule/level").parse().unwrap_or(5);
    let sev = LVLS
        .split(',')
        .nth(lvl.min(12) as usize)
        .unwrap_or("medium");
    let title = redact_secrets(&or_def(g("/rule/description"), "Wazuh Security Alert"));
    let (aid, aname, aip) = (g("/agent/id"), rg("/agent/name"), g("/agent/ip"));
    let (sip, dip, usr) = (g("/data/srcip"), g("/data/dstip"), rg("/data/srcuser"));
    let (fpth, sha) = (rg("/syscheck/path"), g("/syscheck/sha256_after"));
    let ms = arr(s, "/rule/mitre/id");
    let mitre: Vec<String> = ms
        .iter()
        .filter_map(Value::as_str)
        .map(|x| x.trim().into())
        .collect();
    let fb = redact_secrets(&format!("Rule {rid} (level {lvl}) on {aname} ({aip})"));
    let summary = or_def(rg("/full_log"), &fb);
    let ts_s = g("/timestamp");
    let ts = DateTime::parse_from_rfc3339(&ts_s)
        .or_else(|_| DateTime::parse_from_str(&ts_s, "%Y-%m-%dT%H:%M:%S%.f%z"))
        .map_or_else(|_| Utc::now(), |d| d.with_timezone(&Utc));
    let mut entities = Vec::new();
    for v in [&aname, &aip, &sip, &dip, &usr, &sha] {
        if !v.is_empty() && !entities.contains(v) {
            entities.push(v.clone());
        }
    }
    let observables: Vec<_> = [
        ("host", aname.as_str(), "agent", aip.as_str()),
        ("ip", sip.as_str(), "source", "wazuh"),
    ]
    .into_iter()
    .filter(|(_, v, _, _)| !v.is_empty())
    .map(|(k, v, r, d)| NormalizedObservable {
        kind: k.into(),
        value: v.into(),
        role: r.into(),
        reputation: "unknown".into(),
        detail: d.into(),
    })
    .collect();
    let fp = compute_alert_fingerprint(&AlertSource::Wazuh, "global", &[&aid, &rid, &ext]);
    let f = |l: &str, v: String| EvidenceFact {
        label: l.into(),
        value: v,
        group: "siem".into(),
    };
    let facts = vec![
        f("Rule ID", rid.clone()),
        f("Rule Level", lvl.to_string()),
        f("MITRE", mitre.join(", ")),
    ];
    let ep = EndpointEvidence {
        hostname: aname,
        agent_id: aid,
        username: usr,
        file_path: fpth,
        sha256: sha,
        classification: rid,
        ..Default::default()
    };
    let net = NetworkEvidence {
        src_ip: or_def(sip, &aip),
        dest_ip: dip,
        rule_name: title.clone(),
        mitre_techniques: mitre,
        ..Default::default()
    };
    let ev = NormalizedAlertEvidence {
        ui_card_type: "siem_notable".into(),
        endpoint: Some(ep),
        network: Some(net),
        facts,
        observables,
        ..Default::default()
    };
    AlertQueueItem {
        id: format!("wazuh_{ext}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::Wazuh,
        external_id: ext,
        title,
        severity: sev.into(),
        entities,
        summary,
        raw_json: redact_json_value(s),
        occurred_at: ts,
        source_label: "Wazuh".into(),
        source_category: "siem".into(),
        evidence: Some(ev),
        fingerprint: fp,
        ..AlertQueueItem::default()
    }
}
