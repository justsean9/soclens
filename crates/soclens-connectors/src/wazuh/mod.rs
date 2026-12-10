//! Wazuh 4.x SIEM/XDR connector (Manager REST :55000 + Indexer OpenSearch :9200).
//! Verified 4.8+ endpoints: JWT `/security/user/authenticate?raw=true`, `/agents`,
//! Indexer `/wazuh-alerts-*/_search`, `/wazuh-states-vulnerabilities-*/_search`,
//! and Active Response `PUT /active-response?agents_list={encoded_agent_id}`.

mod parser;

pub use parser::{parse_wazuh_alert_hit, WazuhAgent, WazuhVulnerability};

use crate::containment_guard::{
    is_forbidden_invisible_unicode, parse_cidr, validate_containment_ip,
};
use crate::email_util::redact_json_value;
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::provider::CloseoutWritebackResult;
use crate::transport::{
    HttpJsonTransport, HttpMethod, ReqwestTransport, TransportBody, TransportRequest,
};
use crate::ConnectorError;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use parser::{arr, or_def, parse_agent, parse_vuln, ptr};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertQueueItem;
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
        self.trigger_active_response_with_guard_and_transport(id, cmd, alert, &[], tx)
            .await
    }
    pub async fn trigger_active_response_with_guard(
        &self,
        id: &str,
        cmd: &str,
        alert: Option<Value>,
        protected_cidrs: &[String],
    ) -> Res<Wb> {
        let t = self.transport();
        self.trigger_active_response_with_guard_and_transport(id, cmd, alert, protected_cidrs, &t)
            .await
    }
    pub async fn trigger_active_response_with_guard_and_transport(
        &self,
        id: &str,
        cmd: &str,
        alert: Option<Value>,
        protected_cidrs: &[String],
        tx: Tx<'_>,
    ) -> Res<Wb> {
        let enc = validate_and_encode_path_segment(id)?;
        let c = cmd.trim();
        if c.is_empty()
            || c.chars().any(char::is_control)
            || c.chars().any(is_forbidden_invisible_unicode)
        {
            return Err(ConnectorError::GuardBlocked("Invalid command.".into()));
        }
        if let Some(raw_ip) = extract_alert_target_ip(alert.as_ref()) {
            let _ = validate_containment_ip(&raw_ip, protected_cidrs)?;
        } else {
            for cidr in protected_cidrs {
                let _ = parse_cidr(cidr)?;
            }
            if is_ip_blocking_command(c) {
                return Err(ConnectorError::GuardBlocked(
                    "Wazuh IP-blocking active response requires a valid source or target IP in alert.".into(),
                ));
            }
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

fn extract_alert_target_ip(alert: Option<&Value>) -> Option<String> {
    let a = alert?;
    for ptr_path in ["/data/srcip", "/data/src_ip", "/srcip", "/target_ip"] {
        if let Some(ip) = a.pointer(ptr_path).and_then(Value::as_str).map(str::trim) {
            if !ip.is_empty() {
                return Some(ip.to_string());
            }
        }
    }
    None
}

fn is_ip_blocking_command(cmd: &str) -> bool {
    let norm = cmd.trim().trim_start_matches('!').to_ascii_lowercase();
    norm.contains("firewall")
        || norm.contains("host-deny")
        || norm.contains("route-null")
        || norm.contains("ip-block")
        || norm.contains("block_ip")
        || norm.contains("block-ip")
        || norm.contains("drop")
        || matches!(norm.as_str(), "pf" | "ipfw" | "npf" | "netsh")
}
