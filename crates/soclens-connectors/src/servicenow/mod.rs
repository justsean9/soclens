//! ServiceNow ITSM (`incident`), SecOps SIR (`sn_si_incident`), CMDB, Users/Groups,
//! Journal History (`sys_journal_field`), and Attachment API connector.

mod client;
mod models;

pub use client::*;
pub use models::*;

use crate::email_util::redact_json_value;
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::ConnectorError;
use chrono::{DateTime, NaiveDateTime, Utc};
use serde_json::{json, Value};
use soclens_core::ioc::{extract_iocs, IocKind};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EvidenceFact, NormalizedAlertEvidence, NormalizedObservable,
};

pub fn map_servicenow_closeout_state(
    table: &str,
    status: &str,
    disposition: &str,
) -> Result<&'static str, ConnectorError> {
    let st = status.trim().to_ascii_lowercase();
    let disp = disposition.trim().to_ascii_lowercase();
    if table == "sn_si_incident" {
        return match st.as_str() {
            "draft" | "new" | "10" => Ok("10"),
            "analysis" | "in_progress" | "investigating" | "16" => Ok("16"),
            "contain" | "18" => Ok("18"),
            "eradicate" | "19" => Ok("19"),
            "recover" | "20" => Ok("20"),
            "review" | "resolved" | "100" => Ok("100"),
            "closed" | "3" if disp == "false_positive" => Ok("7"),
            "closed" | "3" => Ok("3"),
            "cancelled" | "canceled" | "7" => Ok("7"),
            other => Err(ConnectorError::GuardBlocked(format!(
                "Unsupported ServiceNow sn_si_incident state '{other}'."
            ))),
        };
    }
    match st.as_str() {
        "new" | "1" => Ok("1"),
        "in_progress" | "investigating" | "2" => Ok("2"),
        "on_hold" | "hold" | "3" => Ok("3"),
        "resolved" | "6" => Ok("6"),
        "closed" | "7" => Ok("7"),
        "cancelled" | "canceled" | "8" => Ok("8"),
        other => Err(ConnectorError::GuardBlocked(format!(
            "Unsupported ServiceNow incident state '{other}'."
        ))),
    }
}

pub fn normalize_snow_severity(priority: &str, impact: &str, urgency: &str) -> String {
    match priority.trim().to_ascii_lowercase().as_str() {
        "1" | "1 - critical" | "critical" => return "critical".into(),
        "2" | "2 - high" | "high" => return "high".into(),
        "3" | "3 - moderate" | "moderate" | "medium" => return "medium".into(),
        "4" | "4 - low" | "low" => return "low".into(),
        "5" | "5 - planning" | "planning" | "info" => return "info".into(),
        _ => {}
    }
    let imp = impact.trim().parse::<u8>().unwrap_or(3);
    let urg = urgency.trim().parse::<u8>().unwrap_or(3);
    match imp.saturating_add(urg) {
        0..=2 => "critical",
        3 => "high",
        4 => "medium",
        _ => "low",
    }
    .into()
}

fn normalize_snow_status(table: &str, state: &str, label: &str) -> String {
    if table == "sn_si_incident" {
        return match state.trim() {
            "10" => "new",
            "16" | "18" | "19" | "20" => "in_progress",
            "100" => "resolved",
            "3" => "closed",
            "7" => "cancelled",
            _ => match label.trim().to_ascii_lowercase().as_str() {
                "draft" => "new",
                "closed" => "closed",
                "cancelled" | "canceled" => "cancelled",
                "review" => "resolved",
                _ => "in_progress",
            },
        }
        .into();
    }
    match state.trim() {
        "1" => "new",
        "2" => "in_progress",
        "3" => "on_hold",
        "6" => "resolved",
        "7" => "closed",
        "8" => "cancelled",
        _ => match label.trim().to_ascii_lowercase().as_str() {
            "new" => "new",
            "on hold" => "on_hold",
            "resolved" => "resolved",
            "closed" => "closed",
            "cancelled" | "canceled" => "cancelled",
            _ => "in_progress",
        },
    }
    .into()
}

fn parse_snow_timestamp(raw: &str) -> DateTime<Utc> {
    let t = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(t) {
        return dt.with_timezone(&Utc);
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(t, "%Y-%m-%d %H:%M:%S") {
        return DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc);
    }
    Utc::now()
}

pub(crate) fn build_create_payload(req: &ServiceNowCreateIncidentRequest) -> Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "short_description".into(),
        json!(redact_secrets(req.short_description.trim())),
    );
    if !req.description.trim().is_empty() {
        map.insert(
            "description".into(),
            json!(redact_secrets(req.description.trim())),
        );
    }
    let opts = [
        ("impact", &req.impact),
        ("urgency", &req.urgency),
        ("priority", &req.priority),
        ("category", &req.category),
        ("assignment_group", &req.assignment_group),
        ("assigned_to", &req.assigned_to),
        ("caller_id", &req.caller_id),
        ("cmdb_ci", &req.cmdb_ci),
        ("work_notes", &req.work_notes),
    ];
    for (k, v) in opts {
        if let Some(s) = v.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            map.insert(k.into(), json!(redact_secrets(s)));
        }
    }
    Value::Object(map)
}

pub(crate) fn build_closeout_payload(
    table: &str,
    state_code: &str,
    req: &ServiceNowCloseoutRequest,
) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("state".into(), json!(state_code));
    let wn = req.work_notes.trim();
    if !wn.is_empty() {
        map.insert("work_notes".into(), json!(redact_secrets(wn)));
    }
    let closing = matches!(
        (table, state_code),
        ("incident", "6" | "7") | ("sn_si_incident", "3" | "7" | "100")
    );
    let disp = req.disposition.trim().to_ascii_lowercase();
    let code = req
        .close_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            closing.then(|| match disp.as_str() {
                "false_positive" => "False Positive".into(),
                "benign_positive" => "Not Solved (Not Reproducible)".into(),
                _ => "Solved (Permanently)".into(),
            })
        });
    if let Some(c) = code {
        map.insert("close_code".into(), json!(redact_secrets(&c)));
    }
    let notes = req
        .close_notes
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| (closing && !wn.is_empty()).then_some(wn));
    if let Some(n) = notes {
        map.insert("close_notes".into(), json!(redact_secrets(n)));
    }
    Value::Object(map)
}

fn fact(label: &str, value: impl Into<String>, group: &str) -> EvidenceFact {
    EvidenceFact {
        label: label.into(),
        value: value.into(),
        group: group.into(),
    }
}

pub fn parse_servicenow_incident_to_alert(
    row: &Value,
    table: &str,
    base_url: &str,
    workspace_id: &str,
) -> AlertQueueItem {
    let inc = parse_servicenow_incident(row, table, base_url);
    let ext_id = if !inc.sys_id.is_empty() {
        inc.sys_id.clone()
    } else if !inc.number.is_empty() {
        inc.number.clone()
    } else {
        "unknown".into()
    };
    let title = if !inc.number.is_empty() && !inc.short_description.is_empty() {
        format!("[{}] {}", inc.number, inc.short_description)
    } else if !inc.short_description.is_empty() {
        inc.short_description.clone()
    } else {
        format!("ServiceNow {table} {ext_id}")
    };
    let tenant_id = if inc.company.is_empty() {
        "global".into()
    } else {
        inc.company.clone()
    };
    let severity = normalize_snow_severity(&inc.priority, &inc.impact, &inc.urgency);
    let status = normalize_snow_status(table, &inc.state, &inc.state_label);
    let combined = format!("{}\n{}", inc.short_description, inc.description);
    let mut entities = Vec::new();
    for val in [&inc.number, &inc.cmdb_ci, &inc.assigned_to] {
        if !val.is_empty() && !entities.contains(val) {
            entities.push(val.clone());
        }
    }
    let mut observables = Vec::new();
    for ioc in extract_iocs(&combined).into_iter().take(24) {
        if !entities.contains(&ioc.value) {
            entities.push(ioc.value.clone());
        }
        let kind = match ioc.kind {
            IocKind::Ipv4 => "ip",
            IocKind::Sha256 => "sha256",
            IocKind::Sha1 => "sha1",
            IocKind::Md5 => "md5",
            IocKind::Domain => "domain",
            IocKind::Url => "url",
            IocKind::Cve => "cve",
            IocKind::Email => "email",
        };
        observables.push(NormalizedObservable {
            kind: kind.into(),
            value: ioc.value,
            role: "indicator".into(),
            reputation: "unknown".into(),
            detail: format!("Extracted from ServiceNow {table}"),
        });
    }
    let mut facts = vec![
        fact("Table", table, "itsm"),
        fact("Ticket Number", &inc.number, "itsm"),
        fact("Priority", &inc.priority, "itsm"),
        fact("Assignment Group", &inc.assignment_group, "itsm"),
    ];
    if !inc.cmdb_ci.is_empty() {
        facts.push(fact("CMDB CI", &inc.cmdb_ci, "asset"));
    }
    if !inc.url.is_empty() {
        facts.push(fact("Ticket URL", &inc.url, "itsm"));
    }
    let summary = if inc.description.is_empty() {
        inc.short_description.clone()
    } else {
        inc.description.chars().take(500).collect()
    };
    let fp_parts = [table, inc.number.as_str(), inc.short_description.as_str()];
    let fingerprint = compute_alert_fingerprint(&AlertSource::ServiceNow, &tenant_id, &fp_parts);
    AlertQueueItem {
        id: format!("snow_{ext_id}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::ServiceNow,
        external_id: ext_id,
        title: redact_secrets(&title),
        severity,
        status,
        disposition: "undetermined".into(),
        assignee: inc.assigned_to,
        tenant_id,
        entities,
        summary: redact_secrets(&summary),
        raw_json: redact_json_value(row),
        occurred_at: parse_snow_timestamp(&inc.created_on),
        updated_at: parse_snow_timestamp(&inc.updated_on),
        unread: true,
        source_label: "ServiceNow".into(),
        source_category: "itsm".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "generic_kv".into(),
            facts,
            observables,
            ..NormalizedAlertEvidence::default()
        }),
        fingerprint,
        ..AlertQueueItem::default()
    }
}

pub(crate) fn parse_attachment(
    body: &Value,
    table: &str,
    clean_id: String,
    safe_file: String,
    mime: &str,
) -> ServiceNowAttachment {
    let res = body.get("result").unwrap_or(&Value::Null);
    let resp_file = snow_val(res, "file_name");
    ServiceNowAttachment {
        sys_id: snow_val(res, "sys_id"),
        file_name: if resp_file.is_empty() {
            safe_file
        } else {
            resp_file
        },
        table_name: table.into(),
        table_sys_id: clean_id,
        content_type: mime.into(),
        size_bytes: snow_val(res, "size_bytes").parse::<u64>().unwrap_or(0),
    }
}

pub(crate) fn require_term(query: &str, msg: &str) -> Result<String, ConnectorError> {
    let term = sanitize_snow_query_term(query)?;
    if term.is_empty() {
        return Err(ConnectorError::GuardBlocked(msg.into()));
    }
    Ok(term)
}

pub(crate) fn resolve_opt_table(
    cfg: &ServiceNowConfig,
    opt: Option<&str>,
) -> Result<&'static str, ConnectorError> {
    match opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => validate_servicenow_table(t),
        None => cfg.resolved_table(),
    }
}

pub(crate) fn result_array(body: &Value) -> &[Value] {
    body.get("result")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

impl ServiceNowConnector {
    pub async fn check_connection(&self) -> Result<String, ConnectorError> {
        self.check_connection_with(&self.transport()).await
    }

    pub async fn fetch_incidents(
        &self,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        self.fetch_incidents_with(&self.transport(), workspace_id, limit)
            .await
    }

    pub async fn fetch_journal_entries(
        &self,
        sys_id: &str,
    ) -> Result<Vec<ServiceNowJournalEntry>, ConnectorError> {
        self.fetch_journal_entries_with(&self.transport(), sys_id)
            .await
    }

    pub async fn get_incident(
        &self,
        sys_id_or_number: &str,
    ) -> Result<ServiceNowIncidentDetail, ConnectorError> {
        self.get_incident_with(&self.transport(), sys_id_or_number)
            .await
    }

    pub async fn search_incidents(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowIncident>, ConnectorError> {
        self.search_incidents_with(&self.transport(), query, limit)
            .await
    }

    pub async fn lookup_ci(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowCi>, ConnectorError> {
        self.lookup_ci_with(&self.transport(), query, limit).await
    }

    pub async fn lookup_user(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<ServiceNowUserLookupResult, ConnectorError> {
        self.lookup_user_with(&self.transport(), query, limit).await
    }

    pub async fn create_incident(
        &self,
        req: &ServiceNowCreateIncidentRequest,
    ) -> Result<ServiceNowCreatedIncident, ConnectorError> {
        self.create_incident_with(&self.transport(), req).await
    }

    pub async fn update_closeout(
        &self,
        req: &ServiceNowCloseoutRequest,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        self.update_closeout_with(&self.transport(), req).await
    }

    pub async fn upload_attachment_text(
        &self,
        table_name: &str,
        table_sys_id: &str,
        file_name: &str,
        content_type: &str,
        text_body: &str,
    ) -> Result<ServiceNowAttachment, ConnectorError> {
        self.upload_attachment_text_with(
            &self.transport(),
            table_name,
            table_sys_id,
            file_name,
            content_type,
            text_body,
        )
        .await
    }
}
