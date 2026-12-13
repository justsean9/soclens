//! DFIR-IRIS (v2.4+ / v3.x) Incident Response connector.
//! Verified endpoints: `GET /api/v2/alerts`, `PATCH /api/v2/alerts/{id}`,
//! `POST /alerts/escalate/{id}`, `GET /api/v2/cases`, `POST /api/v2/cases/{id}/iocs`.

use crate::email_util::redact_json_value;
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::tenable::{ev_fact, or_def, scrub_secret_err, scrub_secret_text};
use crate::transport::{
    HttpJsonTransport, HttpMethod, ReqwestTransport, TransportBody, TransportRequest,
    TransportResponse,
};
use crate::ConnectorError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertQueueItem, AlertSource, NormalizedAlertEvidence, NormalizedObservable};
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
pub struct DfirIrisConfig {
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for DfirIrisConfig {
    fn default() -> Self {
        Self {
            base_url: "".into(),
            api_key: "".into(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}
impl Drop for DfirIrisConfig {
    fn drop(&mut self) {
        self.api_key.zeroize();
    }
}
impl fmt::Debug for DfirIrisConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let k = if self.api_key.is_empty() {
            ""
        } else {
            "[REDACTED]"
        };
        write!(
            f,
            "DfirIrisConfig {{ base_url: {:?}, api_key: {:?}, verify_ssl: {} }}",
            self.base_url, k, self.verify_ssl
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IrisCase {
    pub case_id: String,
    pub name: String,
    pub description: String,
    pub customer_id: String,
    pub customer_name: String,
    pub state: String,
    pub open_date: String,
    pub soc_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IrisCaseIocResult {
    pub ioc_id: String,
    pub case_id: String,
    pub ioc_value: String,
    pub ioc_type_id: u32,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct DfirIrisConnector {
    pub config: DfirIrisConfig,
}

impl DfirIrisConnector {
    pub fn new(config: DfirIrisConfig) -> Self {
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
    fn base_and_auth(&self) -> Res<(String, String)> {
        let (miss, grd) = (ConnectorError::NotConfigured, ConnectorError::GuardBlocked);
        let base = self.config.base_url.trim().trim_end_matches('/');
        if base.is_empty() {
            return Err(miss("DFIR-IRIS base_url missing.".into()));
        }
        let u = validate_outbound_url(base)?;
        if !u.username().is_empty() || u.password().is_some() {
            return Err(grd("DFIR-IRIS URL must not embed credentials.".into()));
        }
        let key = self.config.api_key.trim();
        if key.is_empty() {
            return Err(miss("DFIR-IRIS api_key missing.".into()));
        }
        Ok((base.into(), format!("Bearer {key}")))
    }

    pub(crate) fn scrub(&self, text: &str) -> String {
        scrub_secret_text(text, &self.config.api_key)
    }
    pub(crate) async fn send_raw(
        &self,
        tx: Tx<'_>,
        m: HttpMethod,
        p: &str,
        body: Option<Value>,
    ) -> Res<TransportResponse> {
        let (base, auth) = self.base_and_auth()?;
        let mut req = TransportRequest::new(m, format!("{base}{p}")).header("Authorization", auth);
        if let Some(v) = body {
            req = req.header("Content-Type", "application/json");
            req.body = Some(TransportBody::Json(v));
        }
        let r = tx.execute(req).await.and_then(|r| r.ensure_success());
        r.map_err(|e| scrub_secret_err(e, &self.config.api_key))
    }
    async fn send_raw_fb(
        &self,
        tx: Tx<'_>,
        p1: (HttpMethod, &str),
        p2: Option<(HttpMethod, &str)>,
        body: Option<Value>,
    ) -> Res<TransportResponse> {
        match (self.send_raw(tx, p1.0, p1.1, body.clone()).await, p2) {
            (
                Err(ConnectorError::Upstream {
                    status: 404 | 405, ..
                }),
                Some((m, p)),
            ) => self.send_raw(tx, m, p, body).await,
            (other, _) => other,
        }
    }
    async fn send_fb(
        &self,
        tx: Tx<'_>,
        p1: (HttpMethod, &str),
        p2: Option<(HttpMethod, &str)>,
        body: Option<Value>,
    ) -> Res<Value> {
        let r = self.send_raw_fb(tx, p1, p2, body).await?;
        r.json()
            .map_err(|e| scrub_secret_err(e, &self.config.api_key))
    }

    pub async fn check_connection(&self) -> Res<String> {
        self.check_connection_with_transport(&self.transport())
            .await
    }
    pub async fn check_connection_with_transport(&self, tx: Tx<'_>) -> Res<String> {
        let g = HttpMethod::Get;
        let b = self
            .send_fb(
                tx,
                (g, "/api/v2/alerts?per_page=1"),
                Some((g, "/alerts/filter?per_page=1")),
                None,
            )
            .await?;
        let n = b
            .get("total")
            .or_else(|| b.pointer("/data/total"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        Ok(self.scrub(&format!("DFIR-IRIS API v2 connected (total_alerts={n})")))
    }
    pub async fn fetch_alerts(&self, ws: &str, lim: usize) -> Res<Vec<Alert>> {
        self.fetch_alerts_with_transport(ws, lim, &self.transport())
            .await
    }
    pub async fn fetch_alerts_with_transport(
        &self,
        ws: &str,
        lim: usize,
        tx: Tx<'_>,
    ) -> Res<Vec<Alert>> {
        let lim = lim.clamp(1, 200);
        let (p1, p2) = (
            format!("/api/v2/alerts?per_page={lim}"),
            format!("/alerts/filter?per_page={lim}"),
        );
        let g = HttpMethod::Get;
        let b = self.send_fb(tx, (g, &p1), Some((g, &p2)), None).await?;
        Ok(arr_any(&b, &["/data/alerts", "/data"])
            .iter()
            .map(|r| parse_iris_alert(r, ws))
            .collect())
    }
    pub async fn search_cases(&self, lim: usize) -> Res<Vec<IrisCase>> {
        self.search_cases_with_transport(lim, &self.transport())
            .await
    }
    pub async fn search_cases_with_transport(&self, lim: usize, tx: Tx<'_>) -> Res<Vec<IrisCase>> {
        let lim = lim.clamp(1, 200);
        let p1 = format!("/api/v2/cases?per_page={lim}");
        let g = HttpMethod::Get;
        let b = self
            .send_fb(tx, (g, &p1), Some((g, "/manage/cases/list")), None)
            .await?;
        Ok(arr_any(&b, &["/data/cases", "/data"])
            .iter()
            .take(lim)
            .map(parse_case)
            .collect())
    }

    pub async fn escalate_alert_to_case(
        &self,
        id: &str,
        t: &str,
        iocs: &[String],
    ) -> Res<Writeback> {
        self.escalate_alert_to_case_with_transport(id, t, iocs, &self.transport())
            .await
    }

    pub async fn escalate_alert_to_case_with_transport(
        &self,
        id: &str,
        title: &str,
        iocs: &[String],
        tx: Tx<'_>,
    ) -> Res<Writeback> {
        let enc = validate_and_encode_path_segment(id)?;
        let t = redact_secrets(title.trim());
        if t.is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "Escalation requires case_title.".into(),
            ));
        }
        let body = json!({"case_title": t, "case_tags": "soclens", "import_as_event": true, "iocs_import_list": iocs, "assets_import_list": [], "note": "Escalated via SOCLens"});
        let p = format!("/alerts/escalate/{enc}");
        let res = self
            .send_fb(tx, (HttpMethod::Post, &p), None, Some(body))
            .await?;
        let raw_lbl = first(&res, &["/data/case_id", "/case_id", "/data/id"]);
        let lbl = or_def(&raw_lbl, "created");
        Ok(Writeback {
            synced: true,
            message: self.scrub(&format!("DFIR-IRIS alert {enc} escalated to case {lbl}")),
            upstream_action: "escalate_to_case".into(),
        })
    }

    pub async fn update_alert_status(&self, id: &str, st: u32, note: &str) -> Res<Writeback> {
        self.update_alert_status_with_transport(id, st, note, &self.transport())
            .await
    }
    pub async fn update_alert_status_with_transport(
        &self,
        id: &str,
        st: u32,
        note: &str,
        tx: Tx<'_>,
    ) -> Res<Writeback> {
        let enc = validate_and_encode_path_segment(id)?;
        let body = json!({"alert_status_id": st, "alert_note": redact_secrets(note.trim())});
        let (p1, p2) = (
            format!("/api/v2/alerts/{enc}"),
            format!("/alerts/update/{enc}"),
        );
        self.send_raw_fb(
            tx,
            (HttpMethod::Patch, &p1),
            Some((HttpMethod::Post, &p2)),
            Some(body),
        )
        .await?;
        Ok(Writeback {
            synced: true,
            message: self.scrub(&format!("DFIR-IRIS alert {enc} updated to status_id={st}")),
            upstream_action: "update_alert_status".into(),
        })
    }
    pub async fn add_case_ioc(
        &self,
        cid: &str,
        val: &str,
        tid: u32,
        d: &str,
    ) -> Res<IrisCaseIocResult> {
        self.add_case_ioc_with_transport(cid, val, tid, d, &self.transport())
            .await
    }
    pub async fn add_case_ioc_with_transport(
        &self,
        cid: &str,
        val: &str,
        tid: u32,
        desc: &str,
        tx: Tx<'_>,
    ) -> Res<IrisCaseIocResult> {
        let enc = validate_and_encode_path_segment(cid)?;
        let v = val.trim();
        if v.is_empty() || v.chars().any(char::is_control) {
            return Err(ConnectorError::GuardBlocked(
                "DFIR-IRIS IOC value invalid.".into(),
            ));
        }
        let body = json!({"ioc_value": v, "ioc_type_id": tid, "ioc_tlp_id": 2, "ioc_description": redact_secrets(desc.trim()), "ioc_tags": "soclens"});
        let (p1, p2) = (
            format!("/api/v2/cases/{enc}/iocs"),
            format!("/case/ioc/add?cid={enc}"),
        );
        let post = HttpMethod::Post;
        let res = self
            .send_fb(tx, (post, &p1), Some((post, &p2)), Some(body))
            .await?;
        let msg = res
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("IOC added to DFIR-IRIS case");
        Ok(IrisCaseIocResult {
            ioc_id: first(&res, &["/data/ioc_id", "/ioc_id", "/id"]),
            case_id: enc,
            ioc_value: v.into(),
            ioc_type_id: tid,
            message: self.scrub(msg),
        })
    }
}

fn first(val: &Value, ptrs: &[&str]) -> String {
    for p in ptrs {
        let s = match val.pointer(p) {
            Some(Value::String(s)) => s.trim().into(),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        };
        if !s.is_empty() {
            return s;
        }
    }
    String::new()
}
fn arr_any<'a>(val: &'a Value, ptrs: &[&str]) -> &'a [Value] {
    ptrs.iter()
        .find_map(|p| val.pointer(p).and_then(Value::as_array).map(Vec::as_slice))
        .unwrap_or(&[])
}
fn parse_case(c: &Value) -> IrisCase {
    IrisCase {
        case_id: first(c, &["/case_id", "/id"]),
        name: redact_secrets(&first(c, &["/case_name", "/name"])),
        description: redact_secrets(&first(c, &["/case_description", "/description"])),
        customer_id: first(c, &["/client_id", "/customer_id", "/client/customer_id"]),
        customer_name: redact_secrets(&first(
            c,
            &["/client/customer_name", "/customer_name", "/client_name"],
        )),
        state: first(c, &["/state/state_name", "/state_name", "/state"]),
        open_date: first(c, &["/open_date", "/created_at"]),
        soc_id: first(c, &["/case_soc_id", "/soc_id"]),
    }
}

pub fn parse_iris_alert(row: &Value, workspace_id: &str) -> AlertQueueItem {
    let ext = or_def(&first(row, &["/alert_id", "/id"]), "iris-unknown");
    let title = redact_secrets(&or_def(
        &first(row, &["/alert_title", "/title"]),
        "DFIR-IRIS Alert",
    ));
    let cname = first(row, &["/customer/customer_name", "/customer_name"]);
    let cid = first(
        row,
        &[
            "/alert_customer_id",
            "/customer_id",
            "/customer/customer_id",
        ],
    );
    let tenant = if !cname.is_empty() {
        redact_secrets(&cname)
    } else if !cid.is_empty() {
        format!("customer_{cid}")
    } else {
        "global".into()
    };
    let sev_id = row
        .get("alert_severity_id")
        .and_then(Value::as_u64)
        .unwrap_or(4)
        .min(6) as usize;
    let sev = match first(row, &["/severity/severity_name", "/alert_severity"])
        .to_ascii_lowercase()
        .as_str()
    {
        "critical" => "critical",
        "high" => "high",
        "medium" => "medium",
        "low" => "low",
        "informational" | "info" => "info",
        _ => "info,info,info,low,medium,high,critical"
            .split(',')
            .nth(sev_id)
            .unwrap_or("medium"),
    };
    let st_id = row
        .get("alert_status_id")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .min(7) as usize;
    let status = match first(row, &["/status/status_name", "/alert_status"])
        .to_ascii_lowercase()
        .as_str()
    {
        "closed" => "closed",
        "merged" | "escalated" => "escalated",
        "in progress" | "in_progress" => "in_progress",
        "" => "new,new,new,in_progress,escalated,closed,closed,closed"
            .split(',')
            .nth(st_id)
            .unwrap_or("new"),
        _ => "new",
    };
    let ts = first(row, &["/alert_source_event_time", "/alert_creation_time"])
        .parse::<DateTime<Utc>>()
        .unwrap_or_else(|_| Utc::now());
    let (mut entities, mut observables) = (Vec::new(), Vec::new());
    for ioc in arr_any(row, &["/iocs"]) {
        let val = redact_secrets(&first(ioc, &["/ioc_value"]));
        if val.is_empty() {
            continue;
        }
        if !entities.contains(&val) {
            entities.push(val.clone());
        }
        let d = first(ioc, &["/ioc_type/type_name"]);
        observables.push(NormalizedObservable {
            kind: "ioc".into(),
            value: val,
            role: "indicator".into(),
            reputation: "unknown".into(),
            detail: d,
        });
    }
    let fp = compute_alert_fingerprint(&AlertSource::DfirIris, &tenant, &[&ext, &title]);
    let facts = vec![
        ev_fact("Customer / Tenant", tenant.clone(), "overview"),
        ev_fact("Alert Source", first(row, &["/alert_source"]), "overview"),
    ];
    let ev = NormalizedAlertEvidence {
        ui_card_type: "generic_kv".into(),
        facts,
        observables,
        ..Default::default()
    };
    AlertQueueItem {
        id: format!("iris_{ext}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::DfirIris,
        external_id: ext,
        title,
        severity: sev.into(),
        status: status.into(),
        assignee: crate::dfir_iris_notes::parse_iris_assignee(row),
        tenant_id: tenant,
        entities,
        summary: redact_secrets(&first(row, &["/alert_description", "/description"])),
        notes: crate::dfir_iris_notes::parse_iris_alert_notes(row),
        raw_json: redact_json_value(row),
        occurred_at: ts,
        source_label: "DFIR-IRIS".into(),
        source_category: "incident_response".into(),
        evidence: Some(ev),
        fingerprint: fp,
        ..AlertQueueItem::default()
    }
}
