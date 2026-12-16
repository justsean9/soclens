//! Everbridge xMatters REST (`xmAPI` `/api/xm/1`) and Flow Designer HTTP Trigger connector.

mod client;
mod models;

pub use client::*;
pub use models::*;

use crate::email_util::redact_json_value;
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::transport::HttpJsonTransport;
use crate::ConnectorError;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use soclens_core::ioc::{extract_iocs, IocKind};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EvidenceFact, NormalizedAlertEvidence, NormalizedObservable,
};
use url::Url;

pub(crate) type NextPageLink = (String, Vec<(String, String)>);

pub(crate) fn parse_next_page_link(
    base: &str,
    body: &Value,
) -> Result<Option<NextPageLink>, ConnectorError> {
    let Some(next) = body
        .pointer("/links/next")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let base_parsed = Url::parse(base).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!("Invalid xMatters base URL: {e}")))
    })?;
    let resolved = if next.starts_with('/') {
        base_parsed.join(next)
    } else {
        Url::parse(next)
    }
    .map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!("Invalid xMatters next link: {e}")))
    })?;
    if resolved.scheme() != base_parsed.scheme()
        || resolved.host_str() != base_parsed.host_str()
        || resolved.port_or_known_default() != base_parsed.port_or_known_default()
    {
        return Err(ConnectorError::GuardBlocked(
            "xMatters pagination links.next attempted cross-origin redirect.".into(),
        ));
    }
    let query: Vec<(String, String)> = resolved
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let mut clean_url = resolved;
    clean_url.set_query(None);
    clean_url.set_fragment(None);
    Ok(Some((clean_url.to_string(), query)))
}

pub(crate) fn build_create_incident_payload(req: &XMattersCreateIncidentRequest) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("summary".into(), json!(redact_secrets(req.summary.trim())));
    if !req.description.trim().is_empty() {
        map.insert(
            "description".into(),
            json!(redact_secrets(req.description.trim())),
        );
    }
    let sev = match req.severity.trim().to_ascii_uppercase().as_str() {
        "MINIMAL" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" => {
            req.severity.trim().to_ascii_uppercase()
        }
        _ => "HIGH".into(),
    };
    map.insert("severity".into(), json!(sev));
    if let Some(st) = req
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        map.insert("status".into(), json!(st.to_ascii_uppercase()));
    }
    if let Some(cid) = req
        .commander_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        map.insert("commander".into(), json!({ "id": cid }));
    }
    if let Some(ev) = req
        .initiating_event_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        map.insert("initiatingEvent".into(), json!({ "id": ev }));
    }
    if !req.resolver_target_names.is_empty() {
        let resolvers: Vec<Value> = req
            .resolver_target_names
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|t| json!({ "targetName": t }))
            .collect();
        if !resolvers.is_empty() {
            map.insert("resolvers".into(), Value::Array(resolvers));
        }
    }
    Value::Object(map)
}

pub(crate) fn build_flow_payload(req: &XMattersFlowTriggerRequest, default_group: &str) -> Value {
    let mut recipients: Vec<String> = req
        .recipients
        .iter()
        .map(|r| redact_secrets(r.trim()))
        .filter(|r| !r.is_empty())
        .collect();
    if recipients.is_empty() && !default_group.trim().is_empty() {
        recipients.push(default_group.trim().to_string());
    }
    let sev = req.severity.trim().to_ascii_uppercase();
    let priority = crate::webhooks::map_severity_to_xmatters_priority(&sev);
    let clean_summary = redact_secrets(req.summary.trim());
    let clean_desc = redact_secrets(req.description.trim());
    let clean_alert_id = req
        .alert_id
        .as_deref()
        .map(redact_secrets)
        .unwrap_or_default();
    json!({
        "source": "SOCLens",
        "priority": priority,
        "summary": clean_summary,
        "description": clean_desc,
        "severity": sev,
        "recipients": recipients,
        "alert_id": clean_alert_id,
        "properties": {
            "source": "SOCLens",
            "summary": clean_summary,
            "description": clean_desc,
            "severity": sev,
            "alert_id": clean_alert_id,
        },
    })
}

fn wb(msg: &str, action: &str) -> CloseoutWritebackResult {
    CloseoutWritebackResult {
        synced: true,
        message: msg.into(),
        upstream_action: action.into(),
    }
}

pub fn parse_xmatters_incident_to_alert(
    inc: &XMattersIncident,
    workspace_id: &str,
) -> AlertQueueItem {
    let ext_id = if !inc.id.is_empty() {
        inc.id.clone()
    } else if !inc.incident_id.is_empty() {
        inc.incident_id.clone()
    } else {
        "unknown".into()
    };
    let title = if !inc.incident_id.is_empty() && !inc.summary.is_empty() {
        format!("[{}] {}", inc.incident_id, inc.summary)
    } else if !inc.summary.is_empty() {
        inc.summary.clone()
    } else {
        format!("xMatters Incident {ext_id}")
    };
    let severity = match inc.severity.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => "critical",
        "HIGH" => "high",
        "MEDIUM" => "medium",
        "LOW" => "low",
        "MINIMAL" => "info",
        _ => "high",
    }
    .to_string();
    let status = match inc.status.trim().to_ascii_uppercase().as_str() {
        "OPEN" => "open",
        "IN_PROGRESS" => "in_progress",
        "MITIGATED" => "mitigated",
        "RESOLVED" => "resolved",
        "REJECTED" => "rejected",
        _ => "open",
    }
    .to_string();
    let combined = format!("{}\n{}", inc.summary, inc.description);
    let mut entities = Vec::new();
    for val in [&inc.incident_id, &inc.commander] {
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
            detail: "Extracted from xMatters incident".into(),
        });
    }
    let facts = vec![
        EvidenceFact {
            label: "Incident ID".into(),
            value: inc.incident_id.clone(),
            group: "incident".into(),
        },
        EvidenceFact {
            label: "Status".into(),
            value: inc.status.clone(),
            group: "incident".into(),
        },
        EvidenceFact {
            label: "Severity".into(),
            value: inc.severity.clone(),
            group: "incident".into(),
        },
        EvidenceFact {
            label: "Commander".into(),
            value: inc.commander.clone(),
            group: "incident".into(),
        },
    ];
    let occurred_at = DateTime::parse_from_rfc3339(inc.created_at.trim())
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let summary = if inc.description.is_empty() {
        inc.summary.clone()
    } else {
        inc.description.chars().take(500).collect()
    };
    let fingerprint = compute_alert_fingerprint(
        &AlertSource::XMatters,
        "global",
        &[&inc.incident_id, &inc.summary],
    );
    AlertQueueItem {
        id: format!("xm_{ext_id}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::XMatters,
        external_id: ext_id,
        title: redact_secrets(&title),
        severity,
        status,
        disposition: "undetermined".into(),
        assignee: inc.commander.clone(),
        tenant_id: "global".into(),
        entities,
        summary: redact_secrets(&summary),
        raw_json: redact_json_value(&inc.raw),
        occurred_at,
        updated_at: Utc::now(),
        unread: true,
        source_label: "xMatters".into(),
        source_category: "incident_response".into(),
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

impl XMattersConnector {
    pub async fn check_connection(&self) -> Result<String, ConnectorError> {
        self.check_connection_with(&self.transport()).await
    }

    pub async fn list_on_call(
        &self,
        groups: &[String],
        members_per_shift: Option<u32>,
    ) -> Result<Vec<XMattersOnCallShift>, ConnectorError> {
        self.list_on_call_with(&self.transport(), groups, members_per_shift)
            .await
    }

    pub async fn list_incidents(
        &self,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<XMattersIncident>, ConnectorError> {
        self.list_incidents_with(&self.transport(), status, limit)
            .await
    }

    pub async fn fetch_incidents(
        &self,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        self.fetch_incidents_with(&self.transport(), workspace_id, limit)
            .await
    }

    pub async fn list_events(
        &self,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<XMattersEvent>, ConnectorError> {
        self.list_events_with(&self.transport(), status, limit)
            .await
    }

    pub async fn search_groups(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<XMattersGroup>, ConnectorError> {
        self.search_groups_with(&self.transport(), query, limit)
            .await
    }

    pub async fn get_group_members(
        &self,
        group_id: &str,
        limit: usize,
    ) -> Result<Vec<XMattersGroupMember>, ConnectorError> {
        self.get_group_members_with(&self.transport(), group_id, limit)
            .await
    }

    pub async fn search_people(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<XMattersPerson>, ConnectorError> {
        self.search_people_with(&self.transport(), query, limit)
            .await
    }

    pub async fn create_incident(
        &self,
        req: &XMattersCreateIncidentRequest,
    ) -> Result<XMattersIncident, ConnectorError> {
        self.create_incident_with(&self.transport(), req).await
    }

    pub async fn add_timeline_entry(
        &self,
        incident_id: &str,
        text: &str,
    ) -> Result<XMattersTimelineEntry, ConnectorError> {
        self.add_timeline_entry_with(&self.transport(), incident_id, text)
            .await
    }

    pub async fn update_incident_status(
        &self,
        incident_id: &str,
        status: &str,
        rationale: Option<&str>,
    ) -> Result<XMattersIncident, ConnectorError> {
        self.update_incident_status_with(&self.transport(), incident_id, status, rationale)
            .await
    }

    pub async fn update_event_status(
        &self,
        event_id: &str,
        status: &str,
    ) -> Result<XMattersEvent, ConnectorError> {
        self.update_event_status_with(&self.transport(), event_id, status)
            .await
    }

    pub async fn trigger_flow_alert(
        &self,
        req: &XMattersFlowTriggerRequest,
    ) -> Result<XMattersFlowTriggerResult, ConnectorError> {
        self.trigger_flow_alert_with(&self.transport(), req).await
    }

    pub async fn writeback_closeout(
        &self,
        req: &XMattersCloseoutRequest,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        self.writeback_closeout_with(&self.transport(), req).await
    }

    pub async fn writeback_closeout_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &XMattersCloseoutRequest,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        match req.action.trim().to_ascii_lowercase().as_str() {
            "resolve_incident" => {
                self.update_incident_status_with(
                    tx,
                    &req.target_id,
                    "RESOLVED",
                    Some(&req.comment),
                )
                .await?;
                Ok(wb("xMatters incident resolved.", "resolve_incident"))
            }
            "mitigate_incident" => {
                self.update_incident_status_with(
                    tx,
                    &req.target_id,
                    "MITIGATED",
                    Some(&req.comment),
                )
                .await?;
                Ok(wb(
                    "xMatters incident marked mitigated.",
                    "mitigate_incident",
                ))
            }
            "add_timeline_note" => {
                self.add_timeline_entry_with(tx, &req.target_id, &req.comment)
                    .await?;
                Ok(wb("xMatters timeline entry posted.", "add_timeline_note"))
            }
            "terminate_event" => {
                self.update_event_status_with(tx, &req.target_id, "TERMINATED")
                    .await?;
                Ok(wb("xMatters alert event terminated.", "terminate_event"))
            }
            "trigger_escalation" => {
                let flow = XMattersFlowTriggerRequest {
                    summary: if req.summary.trim().is_empty() {
                        req.comment.clone()
                    } else {
                        req.summary.clone()
                    },
                    description: req.comment.clone(),
                    severity: req.severity.clone(),
                    recipients: req.recipients.clone(),
                    alert_id: (!req.target_id.trim().is_empty()).then(|| req.target_id.clone()),
                    trigger_url_override: None,
                };
                self.trigger_flow_alert_with(tx, &flow).await?;
                Ok(wb(
                    "xMatters Flow Designer alert triggered.",
                    "trigger_escalation",
                ))
            }
            other => Err(ConnectorError::GuardBlocked(format!(
                "Unsupported xMatters writeback action '{other}'."
            ))),
        }
    }
}
