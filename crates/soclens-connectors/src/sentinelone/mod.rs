//! SentinelOne Singularity EDR connector (threats, notes, sites, agents, activities, packages, unified exclusions, Deep Visibility).

pub mod client;
pub mod deep_visibility;
pub mod models;

pub use client::*;
pub use deep_visibility::*;
pub use models::*;

use self::client::Res;
use self::models::{join_clean_csv, rstr};
use crate::email_util::redact_json_value;
use crate::http_client::validate_and_encode_path_segment;
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::splunk::notes::MAX_ALERT_NOTE_BYTES;
use crate::transport::HttpJsonTransport;
use crate::ConnectorError;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertNote, AlertQueueItem, AlertSource, EndpointEvidence, EvidenceFact,
    NormalizedAlertEvidence, NormalizedObservable,
};
use std::collections::HashMap;

pub fn parse_s1_threat_row(
    row: &Value,
    workspace_id: &str,
    site_tenant_map: &HashMap<String, String>,
) -> AlertQueueItem {
    let id = match rstr(row, &["/id"]) {
        s if s.is_empty() => "unknown".into(),
        s => s,
    };
    let title = match rstr(row, &["/threatInfo/threatName", "/title"]) {
        s if s.is_empty() => "SentinelOne Threat".into(),
        s => s,
    };
    let site_id = rstr(
        row,
        &[
            "/agentRealtimeInfo/siteId",
            "/agentDetectionInfo/siteId",
            "/siteId",
        ],
    );
    let site_name = rstr(
        row,
        &[
            "/agentRealtimeInfo/siteName",
            "/agentDetectionInfo/siteName",
            "/siteName",
        ],
    );
    let tenant_id = site_tenant_map
        .get(&site_id)
        .or_else(|| site_tenant_map.get(&site_name))
        .cloned()
        .or_else(|| (!site_name.is_empty()).then_some(site_name.clone()))
        .unwrap_or_else(|| "global".into());

    let confidence = rstr(row, &["/threatInfo/confidenceLevel", "/confidenceLevel"]).to_lowercase();
    let severity = match confidence.as_str() {
        "malicious" | "critical" => "critical",
        "suspicious" | "high" => "high",
        "medium" | "moderate" => "medium",
        "low" => "low",
        _ => "high",
    }
    .to_string();

    let mut entities = Vec::new();
    for ptr in [
        "/agentRealtimeInfo/agentComputerName",
        "/agentDetectionInfo/agentIpV4",
        "/agentDetectionInfo/agentLastLoggedInUserName",
        "/threatInfo/sha256",
        "/threatInfo/sha1",
    ] {
        let val = rstr(row, &[ptr]);
        if !val.is_empty() && !entities.iter().any(|e| e == &val) {
            entities.push(val);
        }
    }

    let classification = rstr(row, &["/threatInfo/classification"]);
    let file_path = rstr(row, &["/threatInfo/filePath"]);
    let summary = match (classification.is_empty(), file_path.is_empty()) {
        (false, false) => format!("{classification} — {file_path}"),
        (false, true) => classification.clone(),
        (true, false) => file_path.clone(),
        (true, true) => "Synced from SentinelOne Singularity Threats API".into(),
    };

    let occurred_at = row
        .pointer("/threatInfo/createdAt")
        .or_else(|| row.get("createdAt"))
        .and_then(|v| v.as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);

    let hostname = rstr(row, &["/agentRealtimeInfo/agentComputerName"]);
    let sha256 = rstr(row, &["/threatInfo/sha256"]);
    let sha1 = rstr(row, &["/threatInfo/sha1"]);
    let net_status = rstr(row, &["/agentRealtimeInfo/agentNetworkStatus"]);
    let is_isolated = net_status.eq_ignore_ascii_case("disconnected")
        || net_status.eq_ignore_ascii_case("isolated");
    let cmdline = rstr(row, &["/threatInfo/maliciousProcessArguments"]);
    let endpoint_ev = EndpointEvidence {
        hostname: hostname.clone(),
        agent_id: rstr(row, &["/agentRealtimeInfo/agentId"]),
        os_name: rstr(row, &["/agentRealtimeInfo/agentOsName"]),
        site_name: site_name.clone(),
        username: rstr(row, &["/agentDetectionInfo/agentLastLoggedInUserName"]),
        process_name: rstr(row, &["/threatInfo/originatorProcess"]),
        parent_process: cmdline.clone(),
        command_line: cmdline,
        file_path: file_path.clone(),
        sha256: sha256.clone(),
        sha1,
        mitigation_status: rstr(row, &["/threatInfo/mitigationStatus"]),
        classification: classification.clone(),
        network_status: net_status,
        is_isolated,
    };
    let mut observables = Vec::new();
    if !hostname.is_empty() {
        observables.push(NormalizedObservable {
            kind: "host".into(),
            value: hostname.clone(),
            role: "endpoint".into(),
            reputation: "unknown".into(),
            detail: site_name,
        });
    }
    if !sha256.is_empty() {
        observables.push(NormalizedObservable {
            kind: "sha256".into(),
            value: sha256.clone(),
            role: "binary".into(),
            reputation: "malicious".into(),
            detail: file_path,
        });
    }
    let facts = vec![
        EvidenceFact {
            label: "Tenant".into(),
            value: tenant_id.clone(),
            group: "overview".into(),
        },
        EvidenceFact {
            label: "Classification".into(),
            value: classification.clone(),
            group: "endpoint".into(),
        },
        EvidenceFact {
            label: "Mitigation".into(),
            value: endpoint_ev.mitigation_status.clone(),
            group: "endpoint".into(),
        },
    ];
    let fp_key = if !sha256.is_empty() {
        sha256.as_str()
    } else {
        title.as_str()
    };
    let fingerprint = compute_alert_fingerprint(
        &AlertSource::SentinelOne,
        &tenant_id,
        &[&hostname, fp_key, &classification],
    );
    let status = match rstr(row, &["/threatInfo/incidentStatus"]).to_lowercase() {
        s if s.is_empty() => "unresolved".into(),
        s => s,
    };
    let disposition = match rstr(row, &["/threatInfo/analystVerdict"]).to_lowercase() {
        d if d.is_empty() => "undefined".into(),
        d => d,
    };

    AlertQueueItem {
        id: format!("s1_{id}"),
        workspace_id: workspace_id.to_string(),
        source: AlertSource::SentinelOne,
        external_id: id,
        title,
        severity,
        status,
        disposition,
        assignee: String::new(),
        tenant_id,
        entities,
        summary,
        raw_json: redact_json_value(row),
        occurred_at,
        updated_at: Utc::now(),
        unread: true,
        source_label: "SentinelOne".into(),
        source_category: "edr".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "endpoint_process".into(),
            email: None,
            endpoint: Some(endpoint_ev),
            network: None,
            facts,
            observables,
        }),
        fingerprint,
        ..AlertQueueItem::default()
    }
}

impl SentinelOneConnector {
    pub async fn fetch_threats(
        &self,
        workspace_id: &str,
        limit: usize,
    ) -> Res<Vec<AlertQueueItem>> {
        self.fetch_threats_with_site_map(workspace_id, limit, &HashMap::new())
            .await
    }

    pub async fn fetch_threats_with_site_map(
        &self,
        workspace_id: &str,
        limit: usize,
        site_tenant_map: &HashMap<String, String>,
    ) -> Res<Vec<AlertQueueItem>> {
        self.fetch_threats_with_site_map_and_http_options(
            workspace_id,
            limit,
            site_tenant_map,
            None,
            None,
        )
        .await
    }

    pub async fn fetch_threats_with_site_map_and_http_options(
        &self,
        workspace_id: &str,
        limit: usize,
        site_tenant_map: &HashMap<String, String>,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Res<Vec<AlertQueueItem>> {
        let tx = self.transport_with_options(ca_bundle, https_proxy, 30);
        self.fetch_threats_with_site_map_and_transport(workspace_id, limit, site_tenant_map, &tx)
            .await
    }

    pub async fn fetch_threats_with_transport(
        &self,
        workspace_id: &str,
        limit: usize,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<AlertQueueItem>> {
        self.fetch_threats_with_site_map_and_transport(workspace_id, limit, &HashMap::new(), tx)
            .await
    }

    pub async fn fetch_threats_with_site_map_and_transport(
        &self,
        workspace_id: &str,
        limit: usize,
        site_tenant_map: &HashMap<String, String>,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<AlertQueueItem>> {
        self.fetch_threats_for_sites_with_transport(workspace_id, limit, &[], site_tenant_map, tx)
            .await
    }

    pub async fn fetch_threats_for_sites_with_transport(
        &self,
        workspace_id: &str,
        limit: usize,
        site_ids: &[String],
        site_tenant_map: &HashMap<String, String>,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<AlertQueueItem>> {
        let mut query = vec![
            ("sortBy".into(), "createdAt".into()),
            ("sortOrder".into(), "desc".into()),
        ];
        if let Some(csv) = join_clean_csv(site_ids, "siteIds")? {
            query.push(("siteIds".into(), csv));
        }
        let rows = self
            .paginate_s1_rows(
                "/web/api/v2.1/threats",
                query,
                None,
                limit,
                tx,
                S1RetryPolicy::default(),
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| parse_s1_threat_row(r, workspace_id, site_tenant_map))
            .collect())
    }

    pub async fn resolve_threat(
        &self,
        threat_id: &str,
        verdict: &str,
        incident_status: &str,
        note: &str,
    ) -> Res<CloseoutWritebackResult> {
        self.resolve_threat_with_http_options(threat_id, verdict, incident_status, note, None, None)
            .await
    }

    pub async fn resolve_threat_with_http_options(
        &self,
        threat_id: &str,
        verdict: &str,
        incident_status: &str,
        note: &str,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Res<CloseoutWritebackResult> {
        let tx = self.transport_with_options(ca_bundle, https_proxy, 30);
        self.resolve_threat_with_transport(threat_id, verdict, incident_status, note, &tx)
            .await
    }

    pub async fn resolve_threat_with_transport(
        &self,
        threat_id: &str,
        verdict: &str,
        incident_status: &str,
        note: &str,
        tx: &dyn HttpJsonTransport,
    ) -> Res<CloseoutWritebackResult> {
        let tid = threat_id.trim();
        if tid.is_empty() || tid.chars().any(char::is_control) {
            return Err(ConnectorError::GuardBlocked(
                "SentinelOne threat_id cannot be empty or contain control characters.".into(),
            ));
        }
        let s1_verdict = match verdict.trim().to_ascii_lowercase().as_str() {
            "false_positive" => "false_positive",
            "true_positive" => "true_positive",
            "suspicious" => "suspicious",
            _ => "undefined",
        };
        let s1_status = match incident_status.trim().to_ascii_lowercase().as_str() {
            "resolved" | "closed" => "resolved",
            "in_progress" => "in_progress",
            _ => "unresolved",
        };
        for (path, payload) in [
            (
                "/web/api/v2.1/threats/analyst-verdict",
                json!({ "filter": { "ids": [tid] }, "data": { "analystVerdict": s1_verdict } }),
            ),
            (
                "/web/api/v2.1/threats/incident",
                json!({ "filter": { "ids": [tid] }, "data": { "incidentStatus": s1_status } }),
            ),
        ] {
            let _ = self.post_s1_json(path, payload, tx).await?;
        }
        let clean_note = redact_secrets(note.trim());
        if !clean_note.is_empty() {
            let _ = self
                .post_s1_json(
                    "/web/api/v2.1/threats/notes",
                    json!({ "filter": { "ids": [tid] }, "data": { "text": clean_note } }),
                    tx,
                )
                .await?;
        }
        let action_desc = format!("verdict={s1_verdict},status={s1_status}");
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("SentinelOne threat updated ({action_desc})."),
            upstream_action: action_desc,
        })
    }

    pub async fn list_threat_notes(&self, threat_id: &str) -> Res<Vec<AlertNote>> {
        self.list_threat_notes_with_http_options(threat_id, None, None)
            .await
    }

    pub async fn list_threat_notes_with_http_options(
        &self,
        threat_id: &str,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Res<Vec<AlertNote>> {
        let tx = self.transport_with_options(ca_bundle, https_proxy, 15);
        self.list_threat_notes_with_transport(threat_id, &tx).await
    }

    pub async fn list_threat_notes_with_transport(
        &self,
        threat_id: &str,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<AlertNote>> {
        let encoded = validate_and_encode_path_segment(threat_id)?;
        let rows = self
            .paginate_s1_rows(
                &format!("/web/api/v2.1/threats/{encoded}/notes"),
                Vec::new(),
                None,
                100,
                tx,
                S1RetryPolicy::default(),
            )
            .await?;
        Ok(parse_s1_threat_notes(&json!({ "data": rows })))
    }

    pub async fn add_threat_note(&self, threat_id: &str, text: &str) -> Res<AlertNote> {
        self.add_threat_note_with_http_options(threat_id, text, None, None)
            .await
    }

    pub async fn add_threat_note_with_http_options(
        &self,
        threat_id: &str,
        text: &str,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Res<AlertNote> {
        let tx = self.transport_with_options(ca_bundle, https_proxy, 15);
        self.add_threat_note_with_transport(threat_id, text, &tx)
            .await
    }

    pub async fn add_threat_note_with_transport(
        &self,
        threat_id: &str,
        text: &str,
        tx: &dyn HttpJsonTransport,
    ) -> Res<AlertNote> {
        let tid = threat_id.trim();
        let _ = validate_and_encode_path_segment(tid)?;
        let raw_text = text.trim();
        if raw_text.is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "SentinelOne note text cannot be empty.".into(),
            ));
        }
        if raw_text.len() > MAX_ALERT_NOTE_BYTES {
            return Err(ConnectorError::GuardBlocked(
                "SentinelOne note text exceeds 10,000 byte limit.".into(),
            ));
        }
        let clean_text = redact_secrets(raw_text);
        if clean_text.len() > MAX_ALERT_NOTE_BYTES {
            return Err(ConnectorError::GuardBlocked(
                "SentinelOne note text exceeds 10,000 byte limit.".into(),
            ));
        }
        let json = self
            .post_s1_json(
                "/web/api/v2.1/threats/notes",
                json!({ "filter": { "ids": [tid] }, "data": { "text": clean_text } }),
                tx,
            )
            .await?;
        if let Some(errs) = json
            .get("errors")
            .and_then(Value::as_array)
            .filter(|e| !e.is_empty())
        {
            return Err(ConnectorError::Upstream {
                status: 400,
                detail: self.scrub_text(&format!("SentinelOne add note error: {errs:?}")),
            });
        }
        Ok(AlertNote {
            id: format!("s1_note_{}", Utc::now().timestamp_millis()),
            text: clean_text,
            title: String::new(),
            author: String::new(),
            created_at: Utc::now().to_rfc3339(),
            source: "sentinel_one".into(),
            kind: "note".into(),
        })
    }
}
