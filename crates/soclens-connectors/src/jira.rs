//! Jira Cloud REST API v3 connector (`/rest/api/3/search/jql`, ADF v1 bodies, 204 transitions).

use crate::email_util::{json_rfc3339_at, json_str_at, redact_json_value};
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::transport::{
    HttpJsonTransport, HttpMethod as M, ReqwestTransport, TransportBody, TransportRequest,
    TransportResponse,
};
use crate::user_directory::{normalize_and_dedup_users, IntegrationUserOption};
use crate::ConnectorError::{self, GuardBlocked as Guard, NotConfigured};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::ioc::extract_iocs;
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertQueueItem, AlertSource, EvidenceFact, NormalizedAlertEvidence};
use std::fmt;
use uuid::Uuid;
use zeroize::Zeroize;

type Res<T> = Result<T, ConnectorError>;
type Tx<'a> = &'a dyn HttpJsonTransport;
type Cwr = CloseoutWritebackResult;
type Aqi = AlertQueueItem;
const JIRA_FIELDS: &str = "*navigable,comment";

fn d_true() -> bool {
    true
}
fn d_type() -> String {
    "Task".into()
}
fn d_jql() -> String {
    "updated >= -30d ORDER BY updated DESC".into()
}

#[derive(Clone, Serialize, Deserialize)]
pub struct JiraCloudConfig {
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub api_token: String,
    #[serde(default)]
    pub project_key: String,
    #[serde(default = "d_type")]
    pub issue_type: String,
    #[serde(default = "d_jql")]
    pub jql_filter: String,
    #[serde(default = "d_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for JiraCloudConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            email: String::new(),
            api_token: String::new(),
            project_key: String::new(),
            issue_type: "Task".into(),
            jql_filter: "updated >= -30d ORDER BY updated DESC".into(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl fmt::Debug for JiraCloudConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tok = ["", "[REDACTED]"][usize::from(!self.api_token.is_empty())];
        f.debug_struct("JiraCloudConfig")
            .field("base_url", &self.base_url)
            .field("email", &self.email)
            .field("api_token", &tok)
            .field("project_key", &self.project_key)
            .field("verify_ssl", &self.verify_ssl)
            .finish()
    }
}

impl Drop for JiraCloudConfig {
    fn drop(&mut self) {
        self.api_token.zeroize();
    }
}

impl JiraCloudConfig {
    pub fn has_credentials(&self) -> bool {
        !self.base_url.trim().is_empty()
            && !self.email.trim().is_empty()
            && !self.api_token.trim().is_empty()
    }
    pub fn resolved_base_url(&self) -> Res<String> {
        let trimmed = self.base_url.trim().trim_end_matches('/');
        let u = validate_outbound_url(trimmed)?;
        if !u.username().is_empty() || u.password().is_some() {
            return Err(Guard("Jira URL embeds creds.".into()));
        }
        Ok(trimmed.into())
    }
    fn auth_header(&self) -> Res<String> {
        if !self.has_credentials() {
            return Err(NotConfigured("Jira creds missing.".into()));
        }
        let mut creds = format!("{}:{}", self.email.trim(), self.api_token.trim());
        let b64 = BASE64.encode(&creds);
        creds.zeroize();
        Ok(format!("Basic {b64}"))
    }
}

#[derive(Debug, Clone, Default)]
pub struct JiraCloudConnector {
    pub config: JiraCloudConfig,
}

impl JiraCloudConnector {
    pub fn new(config: JiraCloudConfig) -> Self {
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
    fn scrub(&self, err: ConnectorError) -> ConnectorError {
        let t = self.config.api_token.trim();
        let c = |mut s: String| {
            if t.len() >= 4 {
                s = s.replace(t, "[REDACTED]");
            }
            redact_secrets(&s)
        };
        match err {
            ConnectorError::Http(m) => ConnectorError::Http(c(m)),
            ConnectorError::Upstream { status, detail } => ConnectorError::Upstream {
                status,
                detail: c(detail),
            },
            e => e,
        }
    }
    async fn exec(&self, m: M, p: &str, b: Option<Value>, tx: Tx<'_>) -> Res<TransportResponse> {
        let (auth, base) = (self.config.auth_header()?, self.config.resolved_base_url()?);
        let mut r = TransportRequest::new(m, format!("{base}{p}"))
            .header("Authorization", auth)
            .header("Accept", "application/json");
        if let Some(val) = b {
            r = r.header("Content-Type", "application/json");
            r.body = Some(TransportBody::Json(val));
        }
        tx.execute(r)
            .await
            .and_then(TransportResponse::ensure_success)
            .map_err(|e| self.scrub(e))
    }
    async fn send_json(&self, m: M, p: &str, b: Option<Value>, tx: Tx<'_>) -> Res<Value> {
        let val = self
            .exec(m, p, b, tx)
            .await?
            .json()
            .map_err(|e| self.scrub(e))?;
        Ok(redact_json_value(&val))
    }
    async fn search_page(
        &self,
        jql: &str,
        max: usize,
        tok: Option<&str>,
        tx: Tx<'_>,
    ) -> Res<Value> {
        let flds: Vec<&str> = JIRA_FIELDS.split(',').collect();
        let bq = ensure_bounded_jql(jql, &self.config.project_key);
        let mut body = json!({ "jql": bq, "maxResults": max.clamp(1, 100), "fields": flds });
        if let Some(t) = tok.map(str::trim).filter(|s| !s.is_empty()) {
            body["nextPageToken"] = Value::String(t.into());
        }
        self.send_json(M::Post, "/rest/api/3/search/jql", Some(body), tx)
            .await
    }
    pub async fn check_connection(&self) -> Res<String> {
        self.check_connection_with_transport(&self.transport())
            .await
    }
    pub async fn check_connection_with_transport(&self, tx: Tx<'_>) -> Res<String> {
        let body = self
            .send_json(M::Get, "/rest/api/3/myself", None, tx)
            .await?;
        let name = json_str_at(&body, &["/displayName", "/accountId", "/emailAddress"]);
        let who = pick(&[&name], "authenticated");
        Ok(format!("Jira Cloud connected ({who})"))
    }
    pub async fn search_issues(&self, jql: &str, max: usize) -> Res<Value> {
        self.search_issues_with_transport(jql, max, &self.transport())
            .await
    }
    pub async fn search_issues_with_transport(
        &self,
        jql: &str,
        max: usize,
        tx: Tx<'_>,
    ) -> Res<Value> {
        self.search_page(jql, max, None, tx).await
    }
    pub async fn fetch_issues(&self, ws: &str, lim: usize) -> Res<Vec<Aqi>> {
        self.fetch_issues_with_transport(ws, lim, &self.transport())
            .await
    }
    pub async fn fetch_issues_with_transport(
        &self,
        ws: &str,
        lim: usize,
        tx: Tx<'_>,
    ) -> Res<Vec<Aqi>> {
        let (target, mut out, mut tok) = (lim.clamp(1, 200), Vec::new(), None::<String>);
        for _ in 0..5 {
            let rem = target.saturating_sub(out.len());
            if rem == 0 {
                break;
            }
            let pg = self
                .search_page(&self.config.jql_filter, rem.min(100), tok.as_deref(), tx)
                .await?;
            let rows = pg["issues"].as_array().cloned().unwrap_or_default();
            for r in rows.iter().take(rem) {
                out.push(parse_jira_issue_to_alert(r, ws));
            }
            tok = non_empty(pg.get("nextPageToken"));
            if pg["isLast"].as_bool().unwrap_or(rows.is_empty()) || tok.is_none() {
                break;
            }
        }
        Ok(out)
    }
    pub async fn create_issue(
        &self,
        p: &str,
        t: &str,
        s: &str,
        d: &str,
        pr: Option<&str>,
    ) -> Res<Value> {
        self.create_issue_with_transport(p, t, s, d, pr, &self.transport())
            .await
    }
    pub async fn create_issue_with_transport(
        &self,
        p: &str,
        t: &str,
        s: &str,
        d: &str,
        pr: Option<&str>,
        tx: Tx<'_>,
    ) -> Res<Value> {
        let proj = pick(&[p, &self.config.project_key], "");
        let clean_sum = redact_secrets(s.trim());
        if proj.is_empty() || clean_sum.is_empty() {
            return Err(Guard("Jira project_key and summary required.".into()));
        }
        let itype = pick(&[t, &self.config.issue_type], "Task");
        let mut flds = json!({
            "project": { "key": proj },
            "summary": clean_sum,
            "issuetype": { "name": itype },
            "description": text_to_adf(d),
        });
        if let Some(pv) = pr.map(str::trim).filter(|x| !x.is_empty()) {
            flds["priority"] = json!({ "name": pv });
        }
        let b = Some(json!({ "fields": flds }));
        self.send_json(M::Post, "/rest/api/3/issue", b, tx).await
    }
    pub async fn add_comment(&self, key: &str, text: &str) -> Res<Cwr> {
        self.add_comment_with_transport(key, text, &self.transport())
            .await
    }
    pub async fn add_comment_with_transport(&self, key: &str, text: &str, tx: Tx<'_>) -> Res<Cwr> {
        let enc = validate_and_encode_path_segment(key)?;
        if text.trim().is_empty() {
            return Err(Guard("Jira comment cannot be empty.".into()));
        }
        let p = format!("/rest/api/3/issue/{enc}/comment");
        let b = Some(json!({ "body": text_to_adf(text) }));
        self.exec(M::Post, &p, b, tx).await?;
        Ok(Cwr {
            synced: true,
            message: format!("ADF comment added to Jira {}.", key.trim()),
            upstream_action: "add_comment".into(),
        })
    }
    pub async fn transition_issue(&self, key: &str, target: &str) -> Res<Cwr> {
        self.transition_issue_with_transport(key, target, &self.transport())
            .await
    }
    pub async fn transition_issue_with_transport(
        &self,
        key: &str,
        tgt: &str,
        tx: Tx<'_>,
    ) -> Res<Cwr> {
        let (enc, tgt) = (validate_and_encode_path_segment(key)?, tgt.trim());
        if tgt.is_empty() {
            return Err(Guard("Jira transition target required.".into()));
        }
        let p = format!("/rest/api/3/issue/{enc}/transitions");
        let list = self.send_json(M::Get, &p, None, tx).await?;
        let ptrs = ["/id", "/name", "/to/name", "/to/id"];
        let hit = |t: &&Value| {
            ptrs.iter()
                .any(|x| json_str_at(t, &[x]).eq_ignore_ascii_case(tgt))
        };
        let tr = list["transitions"]
            .as_array()
            .and_then(|a| a.iter().find(hit))
            .ok_or_else(|| Guard(format!("No Jira transition '{tgt}' for '{}'.", key.trim())))?;
        let (tid, tname) = (
            json_str_at(tr, &["/id"]),
            json_str_at(tr, &["/name", "/to/name"]),
        );
        // Jira returns 204 No Content (empty body) on transition success — do NOT parse JSON.
        let b = Some(json!({ "transition": { "id": tid } }));
        self.exec(M::Post, &p, b, tx).await?;
        let lbl = pick(&[&tname], tgt);
        Ok(Cwr {
            synced: true,
            message: format!("Jira {} -> '{lbl}' (id={tid}).", key.trim()),
            upstream_action: format!("transition:{tid}"),
        })
    }
    pub async fn list_users(&self) -> Res<Vec<IntegrationUserOption>> {
        self.list_users_with_transport(&self.transport()).await
    }
    pub async fn list_users_with_transport(&self, tx: Tx<'_>) -> Res<Vec<IntegrationUserOption>> {
        let body = self
            .send_json(M::Get, "/rest/api/3/users/search?maxResults=200", None, tx)
            .await?;
        let users = body
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| {
                r.get("active").and_then(Value::as_bool) == Some(true)
                    && r.get("accountType").and_then(Value::as_str) == Some("atlassian")
            })
            .map(|r| {
                let id = json_str_at(r, &["/accountId"]);
                let email = json_str_at(r, &["/emailAddress"]);
                let display = json_str_at(r, &["/displayName"]);
                let username = pick(&[&email, &id], "").to_string();
                let display_name = pick(&[&display, &username], "").to_string();
                IntegrationUserOption {
                    id,
                    username,
                    display_name,
                    email: (!email.is_empty()).then_some(email),
                    source: "jira_cloud".into(),
                }
            })
            .collect();
        Ok(normalize_and_dedup_users(users, 500))
    }
}

fn pick<'a>(vals: &[&'a str], fb: &'a str) -> &'a str {
    vals.iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .unwrap_or(fb)
}
fn non_empty(v: Option<&Value>) -> Option<String> {
    v?.as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}
/// Ensure JQL complies with Jira Cloud `/rest/api/3/search/jql` bounded-query requirements.
pub fn ensure_bounded_jql(raw_jql: &str, project_key: &str) -> String {
    let (t, p) = (raw_jql.trim(), project_key.trim().replace('"', ""));
    let b = if p.is_empty() {
        "updated >= -30d".into()
    } else {
        format!("project = \"{p}\"")
    };
    if t.is_empty() {
        format!("{b} ORDER BY updated DESC")
    } else if t.to_ascii_lowercase().starts_with("order by ") {
        format!("{b} {t}")
    } else {
        t.into()
    }
}
/// Convert plain text into a valid Atlassian Document Format (ADF) v1 JSON document.
pub fn text_to_adf(text: &str) -> Value {
    let para = |l: &str| json!({ "type": "paragraph", "content": [{ "type": "text", "text": l }] });
    let safe = redact_secrets(text.trim());
    let mut ps: Vec<Value> = safe
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(para)
        .collect();
    if ps.is_empty() {
        ps.push(para("No details provided."));
    }
    json!({ "type": "doc", "version": 1, "content": ps })
}
/// Extract readable plain text from an ADF JSON value (depth-bounded).
pub fn extract_adf_text(val: &Value) -> String {
    let (mut parts, mut stack) = (Vec::new(), vec![(val, 0usize)]);
    while let Some((v, d)) = stack.pop() {
        match v {
            _ if d > 16 => {}
            Value::String(s) if !s.trim().is_empty() => parts.push(s.trim().into()),
            Value::Object(m) => {
                stack.extend(m.get("content").map(|c| (c, d + 1)));
                parts.extend(non_empty(m.get("text")));
            }
            Value::Array(a) => a.iter().rev().for_each(|i| stack.push((i, d + 1))),
            _ => {}
        }
    }
    redact_secrets(&parts.join(" "))
}
pub fn parse_jira_issue_to_alert(row: &Value, ws: &str) -> Aqi {
    let g = |p: &str| json_str_at(row, &[p]);
    let key = json_str_at(row, &["/key", "/id"]);
    let fallback_id = format!("jira_{}", Uuid::new_v4().simple());
    let ext_id = pick(&[&key], &fallback_id).to_string();
    let sf = redact_secrets(&g("/fields/summary"));
    let title = if sf.is_empty() {
        format!("Jira Issue {ext_id}")
    } else {
        format!("{ext_id}: {sf}")
    };
    let dp = row.pointer("/fields/description");
    let desc = dp.map(extract_adf_text).unwrap_or_default();
    let summary: String = pick(&[&desc], &sf).chars().take(600).collect();
    let (prio, st_name) = (g("/fields/priority/name"), g("/fields/status/name"));
    let sev = match prio.to_ascii_lowercase().as_str() {
        "highest" | "critical" | "blocker" => "critical",
        "high" => "high",
        "low" => "low",
        "lowest" => "info",
        _ => "medium",
    };
    let status = match st_name.to_ascii_lowercase().as_str() {
        "done" | "resolved" => "done",
        "closed" => "closed",
        "in progress" | "in review" => "in_progress",
        _ => "new",
    };
    let mut entities = vec![ext_id.clone()];
    for i in extract_iocs(&format!("{title} {summary}")) {
        if !entities.contains(&i.value) {
            entities.push(i.value);
        }
    }
    let facts = [
        ("Issue Key", ext_id.as_str(), "overview"),
        ("Status", pick(&[&st_name], status), "itsm"),
        ("Priority", pick(&[&prio], sev), "itsm"),
    ]
    .map(|(l, v, g)| EvidenceFact {
        label: l.into(),
        value: v.into(),
        group: g.into(),
    })
    .to_vec();
    let a_ptrs = ["/fields/assignee/displayName", "/fields/assignee/accountId"];
    let fp = compute_alert_fingerprint(&AlertSource::JiraCloud, "global", &[&ext_id, &title]);
    let mut item = Aqi {
        id: format!("jira_{ext_id}"),
        workspace_id: ws.into(),
        source: AlertSource::JiraCloud,
        external_id: ext_id,
        title,
        severity: sev.into(),
        status: status.into(),
        assignee: json_str_at(row, &a_ptrs),
        entities,
        summary,
        raw_json: redact_json_value(row),
        occurred_at: json_rfc3339_at(row, &["/fields/created", "/fields/updated"]),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "generic_kv".into(),
            facts,
            ..Default::default()
        }),
        fingerprint: fp,
        ..Aqi::default()
    };
    item.ensure_defaults();
    item
}
