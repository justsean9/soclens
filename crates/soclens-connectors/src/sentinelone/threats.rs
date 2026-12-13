//! SentinelOne threat row normalization into `AlertQueueItem`.

use super::models::rstr;
use crate::email_util::redact_json_value;
use crate::provider::compute_alert_fingerprint;
use chrono::{DateTime, Utc};
use serde_json::Value;
use soclens_core::{
    AlertQueueItem, AlertSource, EndpointEvidence, EvidenceFact, NormalizedAlertEvidence,
    NormalizedObservable,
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
        parent_process: rstr(
            row,
            &[
                "/threatInfo/parentProcessName",
                "/threatInfo/initiatingProcessName",
            ],
        ),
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
