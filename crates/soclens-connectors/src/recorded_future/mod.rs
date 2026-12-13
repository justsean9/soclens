use crate::http_client::{
    build_http_client_with_options, encode_path_segment, read_bounded_json, read_bounded_text,
    validate_and_encode_path_segment, validate_external_ioc_target, validate_outbound_url,
    HttpClientOptions, MAX_ERROR_BODY_BYTES, MAX_PAYLOAD_BYTES,
};
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::splunk::normalize_and_dedupe_notes;
use crate::ConnectorError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertNote, AlertQueueItem, AlertSource, EvidenceFact, NormalizedAlertEvidence,
    NormalizedObservable,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfEnrichment {
    pub entity: String,
    pub risk_score: i64,
    pub criticality: String,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct RecordedFutureConnector {
    pub base_url: String,
    pub api_token: String,
    pub verify_ssl: bool,
}

impl Default for RecordedFutureConnector {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            api_token: String::new(),
            verify_ssl: true,
        }
    }
}

fn validate_rf_entity_lookup(
    entity_type: &str,
    value: &str,
) -> Result<(&'static str, String), ConnectorError> {
    let norm_type = match entity_type.trim().to_ascii_lowercase().as_str() {
        "ip" => "ip",
        "domain" => "domain",
        "hash" => "hash",
        "url" => "url",
        "vulnerability" => "vulnerability",
        other => {
            return Err(ConnectorError::GuardBlocked(format!(
                "Unsupported Recorded Future entity_type '{other}'."
            )));
        }
    };
    let trimmed_val = value.trim();
    if trimmed_val.is_empty() || trimmed_val.chars().any(char::is_control) {
        return Err(ConnectorError::GuardBlocked(
            "Recorded Future entity value cannot be empty or contain control characters.".into(),
        ));
    }
    validate_external_ioc_target(trimmed_val, Some(norm_type))?;
    let encoded_val = if norm_type == "url" {
        encode_path_segment(trimmed_val)
    } else {
        validate_and_encode_path_segment(trimmed_val)?
    };
    Ok((norm_type, encoded_val))
}

fn normalize_rf_priority(raw: &str) -> String {
    match raw.trim().to_lowercase().as_str() {
        "critical" | "very high" => "critical",
        "high" => "high",
        "moderate" | "medium" => "medium",
        "low" => "low",
        "informational" | "info" => "info",
        _ => "medium",
    }
    .to_string()
}

pub fn is_rf_playbook_alert(
    alert_id: &str,
    external_id: &str,
    raw_json: &serde_json::Value,
) -> bool {
    let ext = external_id.trim();
    alert_id.starts_with("rf_pb_")
        || raw_json.get("playbook_alert_id").is_some()
        || ext.starts_with("sim-pb-")
        || ext.starts_with("task:")
        || ext.starts_with("playbook:")
}

pub fn map_rf_classic_status(status: &str) -> String {
    let trimmed = status.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "new" => "New".into(),
        "pending" | "in_progress" | "investigating" => "Pending".into(),
        "resolved" => "Resolved".into(),
        "dismissed" => "Dismissed".into(),
        "no-action" | "no_action" | "closed" => "no-action".into(),
        "tuning" | "flag for tuning" => "Flag for Tuning".into(),
        "" => "Resolved".into(),
        _ => trimmed.to_string(),
    }
}

pub fn map_rf_playbook_status(status: &str) -> String {
    let trimmed = status.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "new" => "New".into(),
        "in_progress" | "inprogress" | "investigating" => "InProgress".into(),
        "pending" => "Pending".into(),
        "resolved" => "Resolved".into(),
        "dismissed" | "no-action" | "no_action" => "Dismissed".into(),
        "closed" => "Closed".into(),
        "" => "Resolved".into(),
        _ => trimmed.to_string(),
    }
}

fn first_ptr_str(val: &serde_json::Value, ptrs: &[&str]) -> String {
    ptrs.iter()
        .find_map(|p| {
            val.pointer(p)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("")
        .to_string()
}

pub fn parse_rf_classic_review_note(row: &serde_json::Value, ext_id: &str) -> Vec<AlertNote> {
    let note = first_ptr_str(row, &["/review/note", "/note"]);
    if note.is_empty() {
        return Vec::new();
    }
    normalize_and_dedupe_notes(vec![AlertNote {
        id: format!("rf_note_{ext_id}"),
        text: note,
        title: String::new(),
        author: first_ptr_str(row, &["/log/status_change_by", "/review/assignee"]),
        created_at: first_ptr_str(
            row,
            &["/log/note_date", "/log/status_date", "/log/triggered"],
        ),
        source: "recorded_future".into(),
        kind: "review_note".into(),
    }])
}

pub fn parse_rf_playbook_notes(data: &serde_json::Value) -> Vec<AlertNote> {
    let mut notes = Vec::new();
    for key in ["panel_log_v2", "panel_log"] {
        for entry in data
            .get(key)
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let text = first_ptr_str(entry, &["/log_entry", "/text", "/message"]);
            if text.is_empty() {
                continue;
            }
            notes.push(AlertNote {
                id: first_ptr_str(entry, &["/id"]),
                text,
                title: String::new(),
                author: first_ptr_str(entry, &["/author_name", "/actor_name", "/author"]),
                created_at: first_ptr_str(entry, &["/created", "/modified"]),
                source: "recorded_future_playbook".into(),
                kind: "log_entry".into(),
            });
        }
    }
    normalize_and_dedupe_notes(notes)
}

pub fn build_rf_classic_update_payload(
    alert_id: &str,
    status: Option<&str>,
    note: Option<&str>,
) -> serde_json::Value {
    build_rf_classic_update_payload_with_assignee(alert_id, status, note, None)
}

pub fn build_rf_classic_update_payload_with_assignee(
    alert_id: &str,
    status: Option<&str>,
    note: Option<&str>,
    assignee: Option<&str>,
) -> serde_json::Value {
    let mut item = serde_json::Map::new();
    item.insert("id".into(), serde_json::Value::String(alert_id.into()));
    if let Some(st) = status.map(str::trim).filter(|s| !s.is_empty()) {
        item.insert(
            "statusInPortal".into(),
            serde_json::Value::String(map_rf_classic_status(st)),
        );
    }
    if let Some(n) = note.map(str::trim).filter(|s| !s.is_empty()) {
        item.insert("note".into(), serde_json::Value::String(n.into()));
    }
    if let Some(own) = assignee
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unassigned"))
    {
        item.insert("assignee".into(), serde_json::Value::String(own.into()));
    }
    serde_json::Value::Array(vec![serde_json::Value::Object(item)])
}

pub fn build_rf_playbook_update_payload(
    status: Option<&str>,
    log_entry: Option<&str>,
) -> serde_json::Value {
    build_rf_playbook_update_payload_with_assignee(status, log_entry, None)
}

pub fn build_rf_playbook_update_payload_with_assignee(
    status: Option<&str>,
    log_entry: Option<&str>,
    assignee: Option<&str>,
) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    if let Some(st) = status.map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert(
            "status".into(),
            serde_json::Value::String(map_rf_playbook_status(st)),
        );
    }
    if let Some(log) = log_entry.map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("log_entry".into(), serde_json::Value::String(log.into()));
    }
    if let Some(own) = assignee
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unassigned"))
    {
        obj.insert("assignee".into(), serde_json::Value::String(own.into()));
    }
    serde_json::Value::Object(obj)
}

pub fn validate_rf_classic_update_response(json: &serde_json::Value) -> Result<(), ConnectorError> {
    if let Some(errs) = json.get("error").and_then(|v| v.as_array()) {
        if !errs.is_empty() {
            return Err(ConnectorError::Upstream {
                status: 400,
                detail: redact_secrets(&format!("Recorded Future update failed: {errs:?}")),
            });
        }
    }
    Ok(())
}

pub fn validate_rf_playbook_response(json: &serde_json::Value) -> Result<(), ConnectorError> {
    let status_code = json
        .pointer("/status/status_code")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if status_code.eq_ignore_ascii_case("error") {
        let msg = json
            .pointer("/status/status_message")
            .and_then(|v| v.as_str())
            .unwrap_or("Recorded Future playbook update returned Error");
        return Err(ConnectorError::Upstream {
            status: 400,
            detail: redact_secrets(msg),
        });
    }
    Ok(())
}

pub fn append_rf_classic_note(prior_note: Option<&str>, new_note: &str, actor: &str) -> String {
    let clean_new = redact_secrets(new_note.trim());
    let clean_prior = prior_note
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(redact_secrets)
        .unwrap_or_default();
    let combined = if clean_prior.is_empty() {
        clean_new
    } else if clean_prior.ends_with(&clean_new) {
        clean_prior
    } else if actor.trim().is_empty() {
        format!("{clean_prior}\n{clean_new}")
    } else {
        format!(
            "{clean_prior}\n[{}]: {clean_new}",
            redact_secrets(actor.trim())
        )
    };
    combined.chars().take(2000).collect()
}

pub fn parse_rf_v3_alert(row: &serde_json::Value, workspace_id: &str) -> AlertQueueItem {
    let ext_id = row
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let title = soclens_core::redaction::redact_secrets(
        row.get("title")
            .and_then(|v| v.as_str())
            .or_else(|| row.pointer("/rule/name").and_then(|v| v.as_str()))
            .unwrap_or("Recorded Future Alert"),
    );
    let priority = row
        .pointer("/review/priority")
        .or_else(|| row.get("priority"))
        .and_then(|v| v.as_str())
        .unwrap_or("medium");
    let raw_status = row
        .pointer("/review/statusInPortal")
        .or_else(|| row.pointer("/review/status"))
        .or_else(|| row.get("status"))
        .and_then(|v| v.as_str())
        .unwrap_or("New");
    let status = raw_status.to_lowercase();
    let status_label = raw_status.trim().to_string();
    let notes = parse_rf_classic_review_note(row, &ext_id);
    let assignee = row
        .pointer("/review/assignee")
        .or_else(|| row.get("assignee"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let rule_name = row
        .pointer("/rule/name")
        .and_then(|v| v.as_str())
        .unwrap_or("Recorded Future v3 Alert");
    let occurred_at = row
        .pointer("/log/triggered")
        .or_else(|| row.get("triggered"))
        .and_then(|v| v.as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);

    let mut entities = Vec::new();
    if let Some(hits) = row.get("hits").and_then(|v| v.as_array()) {
        for hit in hits.iter().take(6) {
            if let Some(ents) = hit.get("entities").and_then(|v| v.as_array()) {
                for ent in ents {
                    if let Some(name) = ent
                        .get("name")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if !entities.iter().any(|e| e == name) {
                            entities.push(name.to_string());
                        }
                    }
                }
            }
        }
    }

    let observables: Vec<NormalizedObservable> = entities
        .iter()
        .map(|e| NormalizedObservable {
            kind: "entity".into(),
            value: e.clone(),
            role: "rf_hit".into(),
            reputation: "suspicious".into(),
            detail: rule_name.to_string(),
        })
        .collect();
    let facts = vec![
        EvidenceFact {
            label: "Rule".into(),
            value: rule_name.to_string(),
            group: "threat_intel".into(),
        },
        EvidenceFact {
            label: "Priority".into(),
            value: priority.to_string(),
            group: "threat_intel".into(),
        },
    ];
    let fingerprint =
        compute_alert_fingerprint(&AlertSource::RecordedFuture, "global", &[rule_name, &title]);

    AlertQueueItem {
        id: format!("rf_{ext_id}"),
        workspace_id: workspace_id.to_string(),
        source: AlertSource::RecordedFuture,
        external_id: ext_id,
        title,
        severity: normalize_rf_priority(priority),
        status,
        disposition: "undetermined".into(),
        assignee,
        tenant_id: "global".into(),
        entities,
        summary: soclens_core::redaction::redact_secrets(&format!(
            "Recorded Future Rule: {rule_name}"
        )),
        raw_json: crate::email_util::redact_json_value(row),
        occurred_at,
        updated_at: Utc::now(),
        unread: true,
        source_label: "Recorded Future".into(),
        source_category: "threat_intel".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "threat_intel".into(),
            email: None,
            endpoint: None,
            network: None,
            facts,
            observables,
        }),
        fingerprint,
        status_label,
        notes,
        ..AlertQueueItem::default()
    }
}

pub fn parse_rf_playbook_alert(row: &serde_json::Value, workspace_id: &str) -> AlertQueueItem {
    let ext_id = row
        .get("playbook_alert_id")
        .or_else(|| row.get("id"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let title = soclens_core::redaction::redact_secrets(
        row.get("title")
            .or_else(|| row.pointer("/panel_status/entity_name"))
            .and_then(|v| v.as_str())
            .unwrap_or("Recorded Future Playbook Alert"),
    );
    let priority = row
        .get("priority")
        .or_else(|| row.pointer("/panel_status/priority"))
        .and_then(|v| v.as_str())
        .unwrap_or("moderate");
    let raw_status = row
        .get("status")
        .or_else(|| row.pointer("/panel_status/status"))
        .and_then(|v| v.as_str())
        .unwrap_or("New");
    let status = raw_status.to_lowercase();
    let status_label = raw_status.trim().to_string();
    let notes = parse_rf_playbook_notes(row);
    let assignee = row
        .get("assignee")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let category = row
        .get("category")
        .or_else(|| row.pointer("/panel_status/category"))
        .and_then(|v| v.as_str())
        .unwrap_or("playbook");
    let risk_score = row
        .get("risk_score")
        .or_else(|| row.pointer("/panel_status/risk_score"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let occurred_at = row
        .get("created")
        .or_else(|| row.get("updated"))
        .and_then(|v| v.as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);

    let mut entities = Vec::new();
    if let Some(ent) = row
        .pointer("/panel_status/entity_name")
        .or_else(|| row.get("entity_name"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        entities.push(ent.to_string());
    }
    if let Some(targets) = row
        .pointer("/panel_status/targets")
        .or_else(|| row.get("targets"))
        .and_then(|v| v.as_array())
    {
        for t in targets.iter().take(5) {
            if let Some(s) = t.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                if !entities.iter().any(|e| e == s) {
                    entities.push(s.to_string());
                }
            }
        }
    }

    let observables: Vec<NormalizedObservable> = entities
        .iter()
        .map(|e| NormalizedObservable {
            kind: "entity".into(),
            value: e.clone(),
            role: "playbook_target".into(),
            reputation: if risk_score >= 65 {
                "malicious"
            } else {
                "suspicious"
            }
            .into(),
            detail: format!("Risk Score {risk_score}"),
        })
        .collect();
    let facts = vec![
        EvidenceFact {
            label: "Playbook".into(),
            value: category.to_string(),
            group: "threat_intel".into(),
        },
        EvidenceFact {
            label: "Risk Score".into(),
            value: risk_score.to_string(),
            group: "threat_intel".into(),
        },
    ];
    let fingerprint =
        compute_alert_fingerprint(&AlertSource::RecordedFuture, "global", &[category, &title]);

    AlertQueueItem {
        id: format!("rf_pb_{ext_id}"),
        workspace_id: workspace_id.to_string(),
        source: AlertSource::RecordedFuture,
        external_id: ext_id,
        title,
        severity: normalize_rf_priority(priority),
        status,
        disposition: "undetermined".into(),
        assignee,
        tenant_id: "global".into(),
        entities,
        summary: soclens_core::redaction::redact_secrets(&format!(
            "RF Playbook ({category}) • Risk Score: {risk_score}"
        )),
        raw_json: crate::email_util::redact_json_value(row),
        occurred_at,
        updated_at: Utc::now(),
        unread: true,
        source_label: "Recorded Future".into(),
        source_category: "threat_intel".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "threat_intel".into(),
            email: None,
            endpoint: None,
            network: None,
            facts,
            observables,
        }),
        fingerprint,
        status_label,
        notes,
        ..AlertQueueItem::default()
    }
}

impl RecordedFutureConnector {
    fn root_base(&self) -> String {
        let trimmed = self.base_url.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            "https://api.recordedfuture.com".to_string()
        } else {
            trimmed
                .strip_suffix("/v2")
                .unwrap_or(trimmed)
                .trim_end_matches('/')
                .to_string()
        }
    }

    fn validated_root_base(&self) -> Result<String, ConnectorError> {
        let base = self.root_base();
        validate_outbound_url(&base)?;
        Ok(base)
    }

    fn prepare_client(
        &self,
        timeout_secs: u64,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<(reqwest::Client, String), ConnectorError> {
        if self.api_token.trim().is_empty() {
            return Err(ConnectorError::NotConfigured(
                "Recorded Future API token not configured.".into(),
            ));
        }
        let base = self.validated_root_base()?;
        let client = build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.verify_ssl,
            ca_bundle_path: ca_bundle,
            https_proxy,
            timeout_secs,
            connect_timeout_secs: timeout_secs.clamp(1, 10),
        })?;
        Ok((client, base))
    }

    async fn finish_rf_json(res: reqwest::Response) -> Result<serde_json::Value, ConnectorError> {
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
        read_bounded_json(res, MAX_PAYLOAD_BYTES).await
    }

    async fn finish_rf_mutation_response(
        res: reqwest::Response,
        is_playbook: bool,
    ) -> Result<(), ConnectorError> {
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
        let body = read_bounded_text(res, MAX_PAYLOAD_BYTES).await?;
        let trimmed = body.trim();
        if !trimmed.is_empty() {
            let json: serde_json::Value =
                serde_json::from_str(trimmed).map_err(|e| ConnectorError::Upstream {
                    status: code,
                    detail: redact_secrets(&format!(
                        "Invalid JSON in Recorded Future response: {e}"
                    )),
                })?;
            if is_playbook {
                validate_rf_playbook_response(&json)?;
            } else {
                validate_rf_classic_update_response(&json)?;
            }
        }
        Ok(())
    }

    pub async fn check_connection(&self) -> Result<String, ConnectorError> {
        self.check_connection_with_http_options(None, None).await
    }

    pub async fn check_connection_with_http_options(
        &self,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<String, ConnectorError> {
        let (client, base) = self.prepare_client(6, ca_bundle, https_proxy)?;
        let res = client
            .get(format!("{base}/alert/v3?limit=1"))
            .header("X-RFToken", self.api_token.trim())
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let status = res.status().as_u16();
        if status < 400 {
            return Ok(format!("Recorded Future API connected ({base})"));
        }
        if status == 404 {
            let fb = client
                .get(format!("{base}/v2/ip/203.0.113.1?fields=entity,risk"))
                .header("X-RFToken", self.api_token.trim())
                .send()
                .await
                .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
            if fb.status().as_u16() < 400 {
                return Ok(format!("Recorded Future v2 API connected ({base})"));
            }
            let _ = Self::finish_rf_json(fb).await?;
        }
        let _ = Self::finish_rf_json(res).await?;
        Ok(format!("Recorded Future API connected ({base})"))
    }

    pub async fn fetch_alerts(
        &self,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        self.fetch_alerts_with_http_options(workspace_id, limit, None, None)
            .await
    }

    pub async fn fetch_alerts_with_http_options(
        &self,
        workspace_id: &str,
        limit: usize,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let (client, base) = self.prepare_client(30, ca_bundle, https_proxy)?;
        let res = client
            .get(format!("{base}/alert/v3?limit={limit}"))
            .header("X-RFToken", self.api_token.trim())
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let json = Self::finish_rf_json(res).await?;
        let rows = json
            .pointer("/data/results")
            .or_else(|| json.get("data"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(rows
            .iter()
            .map(|r| parse_rf_v3_alert(r, workspace_id))
            .collect())
    }

    pub async fn fetch_playbook_alerts(
        &self,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        self.fetch_playbook_alerts_with_http_options(workspace_id, limit, None, None)
            .await
    }

    pub async fn fetch_playbook_alerts_with_http_options(
        &self,
        workspace_id: &str,
        limit: usize,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let (client, base) = self.prepare_client(30, ca_bundle, https_proxy)?;
        let res = client
            .post(format!("{base}/playbook-alert/search"))
            .header("X-RFToken", self.api_token.trim())
            .json(&serde_json::json!({ "limit": limit }))
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let json = Self::finish_rf_json(res).await?;
        let rows = json
            .get("data")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(rows
            .iter()
            .map(|r| parse_rf_playbook_alert(r, workspace_id))
            .collect())
    }

    pub async fn lookup_entity(
        &self,
        entity_type: &str,
        value: &str,
    ) -> Result<RfEnrichment, ConnectorError> {
        self.lookup_entity_with_http_options(entity_type, value, None, None)
            .await
    }

    pub async fn lookup_entity_with_http_options(
        &self,
        entity_type: &str,
        value: &str,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<RfEnrichment, ConnectorError> {
        let (client, base) = self.prepare_client(30, ca_bundle, https_proxy)?;
        let (safe_type, encoded_val) = validate_rf_entity_lookup(entity_type, value)?;
        let res = client
            .get(format!(
                "{base}/v2/{safe_type}/{encoded_val}?fields=entity,risk"
            ))
            .header("X-RFToken", self.api_token.trim())
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let json = Self::finish_rf_json(res).await?;
        Ok(RfEnrichment {
            entity: value.to_string(),
            risk_score: json
                .pointer("/data/risk/score")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            criticality: json
                .pointer("/data/risk/criticalityLabel")
                .and_then(|v| v.as_str())
                .unwrap_or("Unusual")
                .to_string(),
            summary: json
                .pointer("/data/risk/riskString")
                .and_then(|v| v.as_str())
                .unwrap_or("No risk string")
                .to_string(),
        })
    }

    pub async fn update_alert_status(
        &self,
        alert_id: &str,
        status: &str,
        note: &str,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        let is_pb = is_rf_playbook_alert("", alert_id, &serde_json::Value::Null);
        self.update_alert_status_with_http_options(alert_id, is_pb, status, note, None, None)
            .await
    }

    pub async fn update_alert_status_with_http_options(
        &self,
        alert_id: &str,
        is_playbook: bool,
        status: &str,
        note: &str,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        self.update_alert_status_with_owner_and_http_options(
            alert_id,
            is_playbook,
            status,
            note,
            None,
            ca_bundle,
            https_proxy,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_alert_status_with_owner_and_http_options(
        &self,
        alert_id: &str,
        is_playbook: bool,
        status: &str,
        note: &str,
        assignee: Option<&str>,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        let (client, base) = self.prepare_client(30, ca_bundle, https_proxy)?;
        let aid = alert_id.trim();
        let encoded = validate_and_encode_path_segment(aid)?;
        let clean_note = redact_secrets(note.trim());
        let note_opt = (!clean_note.is_empty()).then_some(clean_note.as_str());
        let clean_assignee = match assignee {
            Some(raw) => {
                let t = raw.trim();
                if t.is_empty() || t.eq_ignore_ascii_case("unassigned") {
                    None
                } else {
                    Some(crate::splunk::validate_splunk_owner(t)?)
                }
            }
            None => None,
        };
        let res = if is_playbook {
            client
                .put(format!("{base}/playbook-alert/common/{encoded}"))
                .header("X-RFToken", self.api_token.trim())
                .json(&build_rf_playbook_update_payload_with_assignee(
                    Some(status),
                    note_opt,
                    clean_assignee.as_deref(),
                ))
                .send()
                .await
        } else {
            client
                .post(format!("{base}/alert/v2/update"))
                .header("X-RFToken", self.api_token.trim())
                .json(&build_rf_classic_update_payload_with_assignee(
                    aid,
                    Some(status),
                    note_opt,
                    clean_assignee.as_deref(),
                ))
                .send()
                .await
        }
        .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        Self::finish_rf_mutation_response(res, is_playbook).await?;
        let eff_st = if is_playbook {
            map_rf_playbook_status(status)
        } else {
            map_rf_classic_status(status)
        };
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("Recorded Future alert status updated to '{eff_st}'."),
            upstream_action: format!("rf_status({eff_st})"),
        })
    }

    pub async fn assign_alert_owner_with_http_options(
        &self,
        alert_id: &str,
        is_playbook: bool,
        assignee: &str,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        let clean_assignee = crate::splunk::validate_splunk_owner(assignee)?;
        let (client, base) = self.prepare_client(20, ca_bundle, https_proxy)?;
        let aid = alert_id.trim();
        let encoded = validate_and_encode_path_segment(aid)?;
        let res = if is_playbook {
            client
                .put(format!("{base}/playbook-alert/common/{encoded}"))
                .header("X-RFToken", self.api_token.trim())
                .json(&build_rf_playbook_update_payload_with_assignee(
                    None,
                    None,
                    Some(&clean_assignee),
                ))
                .send()
                .await
        } else {
            client
                .post(format!("{base}/alert/v2/update"))
                .header("X-RFToken", self.api_token.trim())
                .json(&build_rf_classic_update_payload_with_assignee(
                    aid,
                    None,
                    None,
                    Some(&clean_assignee),
                ))
                .send()
                .await
        }
        .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        Self::finish_rf_mutation_response(res, is_playbook).await?;
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("Assigned Recorded Future alert to '{clean_assignee}'."),
            upstream_action: format!("rf_assign({clean_assignee})"),
        })
    }

    pub async fn fetch_alert_notes_with_http_options(
        &self,
        alert_id: &str,
        is_playbook: bool,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<Vec<AlertNote>, ConnectorError> {
        let (client, base) = self.prepare_client(15, ca_bundle, https_proxy)?;
        let aid = alert_id.trim();
        let encoded = validate_and_encode_path_segment(aid)?;
        let url = if is_playbook {
            format!("{base}/playbook-alert/common/{encoded}")
        } else {
            format!("{base}/alert/v3/{encoded}")
        };
        let res = client
            .get(&url)
            .header("X-RFToken", self.api_token.trim())
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let json = Self::finish_rf_json(res).await?;
        let data = json.get("data").unwrap_or(&json);
        Ok(if is_playbook {
            parse_rf_playbook_notes(data)
        } else {
            parse_rf_classic_review_note(data, aid)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn add_note_only_with_http_options(
        &self,
        alert_id: &str,
        is_playbook: bool,
        note: &str,
        prior_note: Option<&str>,
        actor: &str,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<AlertNote, ConnectorError> {
        let (client, base) = self.prepare_client(15, ca_bundle, https_proxy)?;
        let aid = alert_id.trim();
        let encoded = validate_and_encode_path_segment(aid)?;
        let raw_note = note.trim();
        if raw_note.is_empty() || raw_note.len() > crate::splunk::notes::MAX_ALERT_NOTE_BYTES {
            return Err(ConnectorError::GuardBlocked(
                "Recorded Future note must be 1..=10,000 bytes.".into(),
            ));
        }
        let clean_note = redact_secrets(raw_note);
        if clean_note.len() > crate::splunk::notes::MAX_ALERT_NOTE_BYTES {
            return Err(ConnectorError::GuardBlocked(
                "Recorded Future note exceeds 10,000 byte limit.".into(),
            ));
        }
        let res = if is_playbook {
            client
                .put(format!("{base}/playbook-alert/common/{encoded}"))
                .header("X-RFToken", self.api_token.trim())
                .json(&build_rf_playbook_update_payload(None, Some(&clean_note)))
                .send()
                .await
        } else {
            let eff_note = append_rf_classic_note(prior_note, &clean_note, actor);
            client
                .post(format!("{base}/alert/v2/update"))
                .header("X-RFToken", self.api_token.trim())
                .json(&build_rf_classic_update_payload(aid, None, Some(&eff_note)))
                .send()
                .await
        }
        .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let json = Self::finish_rf_json(res).await?;
        if is_playbook {
            validate_rf_playbook_response(&json)?;
        } else {
            validate_rf_classic_update_response(&json)?;
        }
        Ok(AlertNote {
            id: format!("rf_note_{}", Utc::now().timestamp_millis()),
            text: clean_note,
            title: String::new(),
            author: redact_secrets(actor.trim()),
            created_at: Utc::now().to_rfc3339(),
            source: if is_playbook {
                "recorded_future_playbook"
            } else {
                "recorded_future"
            }
            .into(),
            kind: if is_playbook {
                "log_entry"
            } else {
                "review_note"
            }
            .into(),
        })
    }
}

#[cfg(test)]
mod tests;
