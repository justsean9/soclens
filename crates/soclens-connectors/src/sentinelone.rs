use crate::http_client::{
    build_http_client_with_options, read_bounded_json, read_bounded_text,
    validate_and_encode_path_segment, validate_outbound_url, HttpClientOptions,
    MAX_ERROR_BODY_BYTES, MAX_PAYLOAD_BYTES,
};
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::splunk::normalize_and_dedupe_notes;
use crate::ConnectorError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertNote, AlertQueueItem, AlertSource, EndpointEvidence, EvidenceFact,
    NormalizedAlertEvidence, NormalizedObservable,
};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S1SiteInfo {
    pub site_id: String,
    pub site_name: String,
    pub account_name: String,
    pub tenant_id: String,
}

#[derive(Debug, Clone)]
pub struct SentinelOneConnector {
    pub base_url: String,
    pub api_token: String,
    pub verify_ssl: bool,
}

impl Default for SentinelOneConnector {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            api_token: String::new(),
            verify_ssl: true,
        }
    }
}

pub fn parse_s1_threat_row(
    row: &serde_json::Value,
    workspace_id: &str,
    site_tenant_map: &HashMap<String, String>,
) -> AlertQueueItem {
    let id = row
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let title = row
        .pointer("/threatInfo/threatName")
        .or_else(|| row.get("title"))
        .and_then(|v| v.as_str())
        .unwrap_or("SentinelOne Threat")
        .to_string();
    let site_id = row
        .pointer("/agentRealtimeInfo/siteId")
        .or_else(|| row.pointer("/agentDetectionInfo/siteId"))
        .or_else(|| row.get("siteId"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let site_name = row
        .pointer("/agentRealtimeInfo/siteName")
        .or_else(|| row.pointer("/agentDetectionInfo/siteName"))
        .or_else(|| row.get("siteName"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let tenant_id = site_tenant_map
        .get(&site_id)
        .or_else(|| site_tenant_map.get(&site_name))
        .cloned()
        .or_else(|| (!site_name.is_empty()).then_some(site_name.clone()))
        .unwrap_or_else(|| "global".into());

    let confidence = row
        .pointer("/threatInfo/confidenceLevel")
        .or_else(|| row.get("confidenceLevel"))
        .and_then(|v| v.as_str())
        .unwrap_or("high")
        .to_lowercase();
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
        if let Some(val) = row
            .pointer(ptr)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !entities.iter().any(|e| e == val) {
                entities.push(val.to_string());
            }
        }
    }

    let classification = row
        .pointer("/threatInfo/classification")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let file_path = row
        .pointer("/threatInfo/filePath")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let summary = match (classification.is_empty(), file_path.is_empty()) {
        (false, false) => format!("{classification} — {file_path}"),
        (false, true) => classification.to_string(),
        (true, false) => file_path.to_string(),
        (true, true) => "Synced from SentinelOne Singularity Threats API".into(),
    };

    let occurred_at = row
        .pointer("/threatInfo/createdAt")
        .or_else(|| row.get("createdAt"))
        .and_then(|v| v.as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);

    let ptr_str = |p: &str| {
        row.pointer(p)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("")
            .to_string()
    };
    let hostname = ptr_str("/agentRealtimeInfo/agentComputerName");
    let sha256 = ptr_str("/threatInfo/sha256");
    let sha1 = ptr_str("/threatInfo/sha1");
    let net_status = ptr_str("/agentRealtimeInfo/agentNetworkStatus");
    let is_isolated = net_status.eq_ignore_ascii_case("disconnected")
        || net_status.eq_ignore_ascii_case("isolated");
    let endpoint_ev = EndpointEvidence {
        hostname: hostname.clone(),
        agent_id: ptr_str("/agentRealtimeInfo/agentId"),
        os_name: ptr_str("/agentRealtimeInfo/agentOsName"),
        site_name: site_name.clone(),
        username: ptr_str("/agentDetectionInfo/agentLastLoggedInUserName"),
        process_name: ptr_str("/threatInfo/originatorProcess"),
        parent_process: ptr_str("/threatInfo/maliciousProcessArguments"),
        command_line: ptr_str("/threatInfo/maliciousProcessArguments"),
        file_path: file_path.to_string(),
        sha256: sha256.clone(),
        sha1: sha1.clone(),
        mitigation_status: ptr_str("/threatInfo/mitigationStatus"),
        classification: classification.to_string(),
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
            detail: site_name.clone(),
        });
    }
    if !sha256.is_empty() {
        observables.push(NormalizedObservable {
            kind: "sha256".into(),
            value: sha256.clone(),
            role: "binary".into(),
            reputation: "malicious".into(),
            detail: file_path.to_string(),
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
            value: classification.to_string(),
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
        &[&hostname, fp_key, classification],
    );

    AlertQueueItem {
        id: format!("s1_{id}"),
        workspace_id: workspace_id.to_string(),
        source: AlertSource::SentinelOne,
        external_id: id,
        title,
        severity,
        status: row
            .pointer("/threatInfo/incidentStatus")
            .and_then(|v| v.as_str())
            .unwrap_or("unresolved")
            .to_lowercase(),
        disposition: row
            .pointer("/threatInfo/analystVerdict")
            .and_then(|v| v.as_str())
            .unwrap_or("undefined")
            .to_lowercase(),
        assignee: String::new(),
        tenant_id,
        entities,
        summary,
        raw_json: row.clone(),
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
    pub async fn check_connection(&self) -> Result<String, ConnectorError> {
        self.check_connection_with_http_options(None, None).await
    }

    pub async fn check_connection_with_http_options(
        &self,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<String, ConnectorError> {
        if self.base_url.trim().is_empty() || self.api_token.trim().is_empty() {
            return Err(ConnectorError::NotConfigured(
                "SentinelOne URL or token not configured.".into(),
            ));
        }
        validate_outbound_url(&self.base_url)?;
        let client = build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.verify_ssl,
            ca_bundle_path: ca_bundle,
            https_proxy,
            timeout_secs: 6,
            connect_timeout_secs: 6,
        })?;
        let url = format!(
            "{}/web/api/v2.1/system/info",
            self.base_url.trim_end_matches('/')
        );
        let res = client
            .get(url)
            .header(
                "Authorization",
                format!("ApiToken {}", self.api_token.trim()),
            )
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let status = res.status().as_u16();
        if status >= 400 {
            let detail = read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default();
            return Err(ConnectorError::Upstream {
                status,
                detail: redact_secrets(&detail),
            });
        }
        let json = read_bounded_json(res, MAX_PAYLOAD_BYTES).await?;
        let ver = json
            .pointer("/data/version")
            .or_else(|| json.pointer("/data/release"))
            .and_then(|v| v.as_str())
            .unwrap_or("connected");
        Ok(format!("SentinelOne {ver} ({})", self.base_url))
    }

    pub async fn fetch_sites(&self, limit: usize) -> Result<Vec<S1SiteInfo>, ConnectorError> {
        self.fetch_sites_with_http_options(limit, None, None).await
    }

    pub async fn fetch_sites_with_http_options(
        &self,
        limit: usize,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<Vec<S1SiteInfo>, ConnectorError> {
        if self.base_url.trim().is_empty() || self.api_token.trim().is_empty() {
            return Err(ConnectorError::NotConfigured(
                "SentinelOne URL or token not configured.".into(),
            ));
        }
        validate_outbound_url(&self.base_url)?;
        let client = build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.verify_ssl,
            ca_bundle_path: ca_bundle,
            https_proxy,
            timeout_secs: 15,
            connect_timeout_secs: 10,
        })?;
        let url = format!(
            "{}/web/api/v2.1/sites?limit={limit}",
            self.base_url.trim_end_matches('/')
        );
        let res = client
            .get(url)
            .header(
                "Authorization",
                format!("ApiToken {}", self.api_token.trim()),
            )
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let status = res.status().as_u16();
        if status >= 400 {
            let detail = read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default();
            return Err(ConnectorError::Upstream {
                status,
                detail: redact_secrets(&detail),
            });
        }
        let json = read_bounded_json(res, MAX_PAYLOAD_BYTES).await?;
        let sites_arr = json
            .pointer("/data/sites")
            .or_else(|| json.get("data"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::new();
        for s in sites_arr {
            let site_id = s
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let site_name = s
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if site_id.is_empty() && site_name.is_empty() {
                continue;
            }
            let account_name = s
                .get("accountName")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let tenant_id = s
                .get("tenant_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .unwrap_or(&site_name)
                .to_string();
            out.push(S1SiteInfo {
                site_id,
                site_name,
                account_name,
                tenant_id,
            });
        }
        Ok(out)
    }

    pub async fn fetch_threats(
        &self,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        self.fetch_threats_with_site_map(workspace_id, limit, &HashMap::new())
            .await
    }

    pub async fn fetch_threats_with_site_map(
        &self,
        workspace_id: &str,
        limit: usize,
        site_tenant_map: &HashMap<String, String>,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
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
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        if self.base_url.trim().is_empty() || self.api_token.trim().is_empty() {
            return Err(ConnectorError::NotConfigured(
                "SentinelOne URL or token not configured.".into(),
            ));
        }
        validate_outbound_url(&self.base_url)?;
        let client = build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.verify_ssl,
            ca_bundle_path: ca_bundle,
            https_proxy,
            ..Default::default()
        })?;
        let url = format!(
            "{}/web/api/v2.1/threats?limit={limit}&sortBy=createdAt&sortOrder=desc",
            self.base_url.trim_end_matches('/')
        );
        let res = client
            .get(url)
            .header(
                "Authorization",
                format!("ApiToken {}", self.api_token.trim()),
            )
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let status = res.status().as_u16();
        if status >= 400 {
            let detail = read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default();
            return Err(ConnectorError::Upstream {
                status,
                detail: redact_secrets(&detail),
            });
        }
        let json = read_bounded_json(res, MAX_PAYLOAD_BYTES).await?;
        let data = json
            .get("data")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(data
            .iter()
            .map(|row| parse_s1_threat_row(row, workspace_id, site_tenant_map))
            .collect())
    }

    pub async fn resolve_threat(
        &self,
        threat_id: &str,
        verdict: &str,
        incident_status: &str,
        note: &str,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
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
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        if self.base_url.trim().is_empty() || self.api_token.trim().is_empty() {
            return Err(ConnectorError::NotConfigured(
                "SentinelOne URL or token not configured.".into(),
            ));
        }
        let tid = threat_id.trim();
        if tid.is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "SentinelOne threat_id cannot be empty.".into(),
            ));
        }
        validate_outbound_url(&self.base_url)?;
        let client = build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.verify_ssl,
            ca_bundle_path: ca_bundle,
            https_proxy,
            ..Default::default()
        })?;
        let base = self.base_url.trim_end_matches('/');
        let auth_val = format!("ApiToken {}", self.api_token.trim());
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
                "threats/analyst-verdict",
                serde_json::json!({ "filter": { "ids": [tid] }, "data": { "analystVerdict": s1_verdict } }),
            ),
            (
                "threats/incident",
                serde_json::json!({ "filter": { "ids": [tid] }, "data": { "incidentStatus": s1_status } }),
            ),
        ] {
            let res = client
                .post(format!("{base}/web/api/v2.1/{path}"))
                .header("Authorization", &auth_val)
                .json(&payload)
                .send()
                .await
                .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
            let code = res.status().as_u16();
            if code >= 400 {
                let detail = read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default();
                return Err(ConnectorError::Upstream {
                    status: code,
                    detail: redact_secrets(&detail),
                });
            }
        }
        let clean_note = redact_secrets(note.trim());
        if !clean_note.is_empty() {
            let res = client
                .post(format!("{base}/web/api/v2.1/threats/notes"))
                .header("Authorization", &auth_val)
                .json(&serde_json::json!({ "filter": { "ids": [tid] }, "data": { "text": clean_note } }))
                .send()
                .await
                .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
            let code = res.status().as_u16();
            if code >= 400 {
                let detail = read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default();
                return Err(ConnectorError::Upstream {
                    status: code,
                    detail: redact_secrets(&detail),
                });
            }
        }
        let action_desc = format!("verdict={s1_verdict},status={s1_status}");
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("SentinelOne threat updated ({action_desc})."),
            upstream_action: action_desc,
        })
    }

    pub async fn list_threat_notes_with_http_options(
        &self,
        threat_id: &str,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<Vec<AlertNote>, ConnectorError> {
        if self.base_url.trim().is_empty() || self.api_token.trim().is_empty() {
            return Err(ConnectorError::NotConfigured(
                "SentinelOne URL or token not configured.".into(),
            ));
        }
        let encoded = validate_and_encode_path_segment(threat_id)?;
        validate_outbound_url(&self.base_url)?;
        let client = build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.verify_ssl,
            ca_bundle_path: ca_bundle,
            https_proxy,
            timeout_secs: 15,
            connect_timeout_secs: 8,
        })?;
        let url = format!(
            "{}/web/api/v2.1/threats/{encoded}/notes?limit=100",
            self.base_url.trim_end_matches('/')
        );
        let res = client
            .get(&url)
            .header(
                "Authorization",
                format!("ApiToken {}", self.api_token.trim()),
            )
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let status = res.status().as_u16();
        if status >= 400 {
            let detail = read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default();
            return Err(ConnectorError::Upstream {
                status,
                detail: redact_secrets(&detail),
            });
        }
        let json = read_bounded_json(res, MAX_PAYLOAD_BYTES).await?;
        Ok(parse_s1_threat_notes(&json))
    }

    pub async fn add_threat_note_with_http_options(
        &self,
        threat_id: &str,
        text: &str,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<AlertNote, ConnectorError> {
        if self.base_url.trim().is_empty() || self.api_token.trim().is_empty() {
            return Err(ConnectorError::NotConfigured(
                "SentinelOne URL or token not configured.".into(),
            ));
        }
        let tid = threat_id.trim();
        let _ = validate_and_encode_path_segment(tid)?;
        let raw_text = text.trim();
        if raw_text.is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "SentinelOne note text cannot be empty.".into(),
            ));
        }
        if raw_text.len() > crate::splunk::notes::MAX_ALERT_NOTE_BYTES {
            return Err(ConnectorError::GuardBlocked(
                "SentinelOne note text exceeds 10,000 byte limit.".into(),
            ));
        }
        let clean_text = redact_secrets(raw_text);
        if clean_text.len() > crate::splunk::notes::MAX_ALERT_NOTE_BYTES {
            return Err(ConnectorError::GuardBlocked(
                "SentinelOne note text exceeds 10,000 byte limit.".into(),
            ));
        }
        validate_outbound_url(&self.base_url)?;
        let client = build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.verify_ssl,
            ca_bundle_path: ca_bundle,
            https_proxy,
            timeout_secs: 15,
            connect_timeout_secs: 8,
        })?;
        let url = format!(
            "{}/web/api/v2.1/threats/notes",
            self.base_url.trim_end_matches('/')
        );
        let res = client
            .post(&url)
            .header(
                "Authorization",
                format!("ApiToken {}", self.api_token.trim()),
            )
            .json(&serde_json::json!({
                "filter": { "ids": [tid] },
                "data": { "text": clean_text }
            }))
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let status = res.status().as_u16();
        if status >= 400 {
            let detail = read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default();
            return Err(ConnectorError::Upstream {
                status,
                detail: redact_secrets(&detail),
            });
        }
        let json = read_bounded_json(res, MAX_PAYLOAD_BYTES)
            .await
            .unwrap_or(serde_json::Value::Null);
        if let Some(errs) = json.get("errors").and_then(|v| v.as_array()) {
            if !errs.is_empty() {
                return Err(ConnectorError::Upstream {
                    status: 400,
                    detail: redact_secrets(&format!("SentinelOne add note error: {errs:?}")),
                });
            }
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

pub fn parse_s1_threat_notes(json: &serde_json::Value) -> Vec<AlertNote> {
    let items = json
        .get("data")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let notes = items
        .iter()
        .filter_map(|row| {
            let text = row
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if text.is_empty() {
                return None;
            }
            let id = row
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let author = row
                .get("creator")
                .or_else(|| row.get("creatorName"))
                .or_else(|| row.get("creatorId"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let created_at = row
                .get("createdAt")
                .or_else(|| row.get("updatedAt"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            Some(AlertNote {
                id,
                text: text.to_string(),
                title: String::new(),
                author,
                created_at,
                source: "sentinel_one".into(),
                kind: "note".into(),
            })
        })
        .collect();
    normalize_and_dedupe_notes(notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_s1_threat_with_severity_entities_and_site_mapping() {
        let row = serde_json::json!({
            "id": "sim-s1-1",
            "agentDetectionInfo": {
                "siteId": "9900",
                "siteName": "SIM-SITE-LIVE",
                "agentIpV4": "192.0.2.42",
                "agentLastLoggedInUserName": "simuser"
            },
            "agentRealtimeInfo": {
                "siteId": "9900",
                "siteName": "SIM-SITE-LIVE",
                "agentComputerName": "wks-01"
            },
            "threatInfo": {
                "threatName": "Encoded PowerShell",
                "confidenceLevel": "malicious",
                "incidentStatus": "unresolved",
                "analystVerdict": "undefined",
                "classification": "Trojan",
                "filePath": "C:\\Temp\\bad.exe",
                "createdAt": "2026-12-06T11:30:00Z"
            }
        });
        let map = HashMap::from([("9900".into(), "TENANT-99".into())]);
        let item = parse_s1_threat_row(&row, "ws_default", &map);
        assert_eq!(item.id, "s1_sim-s1-1");
        assert_eq!(item.severity, "critical");
        assert_eq!(item.tenant_id, "TENANT-99");
        assert!(item.entities.contains(&"wks-01".to_string()));
        assert!(item.entities.contains(&"192.0.2.42".to_string()));
    }

    #[test]
    fn sentinelone_omits_isolate_action_and_parses_redacted_notes() {
        let s1_desc = crate::provider::builtin_provider_descriptors()
            .into_iter()
            .find(|p| p.id == "sentinel_one")
            .expect("s1 provider");
        assert!(!s1_desc
            .actions
            .iter()
            .any(|a| a.id == "resolve_and_isolate"
                || a.label.to_ascii_lowercase().contains("isolate")));

        let raw = serde_json::json!({
            "data": [
                {
                    "id": "n-old",
                    "text": "Initial check Bearer secret_token_1234567890ab",
                    "creator": "alice",
                    "createdAt": "2026-12-06T10:00:00Z"
                },
                {
                    "id": "n-new",
                    "text": "Confirmed false positive",
                    "creatorName": "bob",
                    "createdAt": "2026-12-06T11:00:00Z"
                }
            ]
        });
        let notes = parse_s1_threat_notes(&raw);
        assert_eq!(notes.len(), 2);
        assert_eq!(notes[0].id, "n-new");
        assert_eq!(notes[0].author, "bob");
        assert!(!notes[1].text.contains("secret_token_1234567890ab"));
        assert!(notes[1].text.contains("[REDACTED]"));
    }
}
