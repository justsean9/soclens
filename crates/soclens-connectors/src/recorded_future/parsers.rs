use crate::provider::compute_alert_fingerprint;
use crate::splunk::normalize_and_dedupe_notes;
use crate::ConnectorError;
use chrono::{DateTime, Utc};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertNote, AlertQueueItem, AlertSource, EvidenceFact, NormalizedAlertEvidence,
    NormalizedObservable,
};

pub(super) fn normalize_rf_priority(raw: &str) -> String {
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

pub(super) fn first_ptr_str(val: &serde_json::Value, ptrs: &[&str]) -> String {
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

const MAX_SIGMA_YAML_CHARS: usize = 64 * 1024;
const MAX_CTI_TEXT_CHARS: usize = 2000;
const MAX_CTI_ITEMS: usize = 500;

fn rf_rows<'a>(json: &'a serde_json::Value, keys: &[&str]) -> &'a [serde_json::Value] {
    for ptr in ["/data/results", "/data", "/result", "/identities"] {
        if let Some(arr) = json.pointer(ptr).and_then(serde_json::Value::as_array) {
            return arr.as_slice();
        }
    }
    for k in keys {
        if let Some(arr) = json.get(*k).and_then(serde_json::Value::as_array) {
            return arr.as_slice();
        }
    }
    &[]
}

fn clean_cti_str(raw: &str, api_token: &str, max_chars: usize) -> String {
    let tok = api_token.trim();
    let scrubbed = crate::osint::scrub_secret(raw.trim(), (!tok.is_empty()).then_some(tok));
    let stripped = crate::http_guards::strip_forbidden_invisible_chars(&scrubbed);
    crate::osint::truncate_chars(&stripped, max_chars)
}

fn clean_cti_ptr(
    row: &serde_json::Value,
    ptrs: &[&str],
    api_token: &str,
    max_chars: usize,
) -> String {
    clean_cti_str(&first_ptr_str(row, ptrs), api_token, max_chars)
}

fn is_sigma_kind(raw: &str) -> bool {
    raw.trim().eq_ignore_ascii_case("sigma")
}

fn extract_sigma_entries(
    row: &serde_json::Value,
    rule_id: &str,
    title: &str,
    api_token: &str,
) -> Vec<super::cti_queries::RfSigmaRule> {
    let mut out = Vec::new();
    let row_type = first_ptr_str(row, &["/type", "/rule_type", "/format"]);
    let direct = if is_sigma_kind(&row_type) {
        first_ptr_str(row, &["/content", "/sigma", "/sigma_yaml", "/body", "/raw"])
    } else {
        first_ptr_str(row, &["/sigma_yaml", "/sigma_rule", "/sigma"])
    };
    if !direct.is_empty() {
        let yaml = clean_cti_str(&direct, api_token, MAX_SIGMA_YAML_CHARS);
        let file_name = clean_cti_ptr(row, &["/file_name", "/filename"], api_token, 200);
        out.push(super::cti_queries::RfSigmaRule {
            rule_id: rule_id.into(),
            title: title.into(),
            file_name,
            yaml,
        });
    }
    for sub in row
        .get("rules")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        let sub_type = first_ptr_str(sub, &["/type", "/rule_type", "/format"]);
        if !is_sigma_kind(&sub_type) {
            continue;
        }
        let content = first_ptr_str(sub, &["/content", "/body", "/raw"]);
        if content.is_empty() {
            continue;
        }
        out.push(super::cti_queries::RfSigmaRule {
            rule_id: rule_id.into(),
            title: title.into(),
            file_name: clean_cti_ptr(sub, &["/file_name", "/filename", "/name"], api_token, 200),
            yaml: clean_cti_str(&content, api_token, MAX_SIGMA_YAML_CHARS),
        });
    }
    out
}

const MAX_REDACT_DEPTH: usize = 32;

fn is_sensitive_cred_key(key: &str) -> bool {
    let norm: String = key
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    [
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "privatekey",
        "hash",
        "ntlm",
        "bcrypt",
        "argon",
        "salt",
        "plaintext",
        "credential",
        "cookie",
        "sessionid",
        "authorization",
        "bearer",
    ]
    .iter()
    .any(|needle| norm.contains(needle))
}

fn redact_rf_credential_json(val: &serde_json::Value, api_token: &str) -> serde_json::Value {
    redact_rf_credential_json_depth(val, api_token, 0)
}

fn redact_rf_credential_json_depth(
    val: &serde_json::Value,
    api_token: &str,
    depth: usize,
) -> serde_json::Value {
    if depth >= MAX_REDACT_DEPTH
        && matches!(
            val,
            serde_json::Value::Object(_) | serde_json::Value::Array(_)
        )
    {
        return serde_json::Value::String("[REDACTED:depth]".into());
    }
    match val {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if is_sensitive_cred_key(k) {
                    out.insert(k.clone(), serde_json::Value::String("[REDACTED]".into()));
                } else {
                    out.insert(
                        k.clone(),
                        redact_rf_credential_json_depth(v, api_token, depth + 1),
                    );
                }
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|v| redact_rf_credential_json_depth(v, api_token, depth + 1))
                .collect(),
        ),
        serde_json::Value::String(s) => {
            serde_json::Value::String(clean_cti_str(s, api_token, MAX_CTI_TEXT_CHARS))
        }
        other => other.clone(),
    }
}

pub(super) fn parse_rf_threat_maps(
    json: &serde_json::Value,
    api_token: &str,
) -> super::cti_queries::RfThreatMapsResponse {
    let items = rf_rows(json, &["maps"])
        .iter()
        .take(MAX_CTI_ITEMS)
        .map(|row| super::cti_queries::RfThreatMapItem {
            id: clean_cti_ptr(row, &["/id"], api_token, 200),
            name: clean_cti_ptr(row, &["/name", "/title"], api_token, 240),
            category: clean_cti_ptr(row, &["/category", "/type"], api_token, 120),
            description: clean_cti_ptr(row, &["/description"], api_token, MAX_CTI_TEXT_CHARS),
        })
        .collect();
    super::cti_queries::RfThreatMapsResponse {
        items,
        untrusted_source: "recorded_future:threat_maps".into(),
        untrusted_notice: super::cti_queries::RF_UNTRUSTED_NOTICE.into(),
    }
}

pub(super) fn parse_rf_vulnerabilities(
    json: &serde_json::Value,
    api_token: &str,
) -> super::cti_queries::RfVulnerabilitiesResponse {
    let items = rf_rows(json, &["results"])
        .iter()
        .take(MAX_CTI_ITEMS)
        .map(|row| super::cti_queries::RfVulnerabilityItem {
            id: clean_cti_ptr(row, &["/entity/id", "/id"], api_token, 200),
            cve: clean_cti_ptr(row, &["/entity/name", "/cve", "/name"], api_token, 120),
            risk_score: row
                .pointer("/risk/score")
                .or_else(|| row.get("risk_score"))
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(0),
            criticality: clean_cti_ptr(
                row,
                &["/risk/criticalityLabel", "/criticality"],
                api_token,
                80,
            ),
            summary: clean_cti_ptr(
                row,
                &["/risk/riskString", "/description", "/summary"],
                api_token,
                MAX_CTI_TEXT_CHARS,
            ),
        })
        .collect();
    super::cti_queries::RfVulnerabilitiesResponse {
        items,
        untrusted_source: "recorded_future:vulnerabilities".into(),
        untrusted_notice: super::cti_queries::RF_UNTRUSTED_NOTICE.into(),
    }
}

pub(super) fn parse_rf_detection_rules(
    json: &serde_json::Value,
    api_token: &str,
) -> super::cti_queries::RfDetectionRulesResponse {
    let mut items = Vec::new();
    let mut sigma_rules = Vec::new();
    for row in rf_rows(json, &["rules"]).iter().take(MAX_CTI_ITEMS) {
        let id = clean_cti_ptr(row, &["/id"], api_token, 200);
        let title = clean_cti_ptr(row, &["/title", "/name"], api_token, 240);
        let rule_type = clean_cti_ptr(row, &["/type", "/rule_type", "/format"], api_token, 80);
        let description = clean_cti_ptr(row, &["/description"], api_token, MAX_CTI_TEXT_CHARS);
        let extracted = extract_sigma_entries(row, &id, &title, api_token);
        let sigma_yaml = extracted.first().map(|s| s.yaml.clone());
        sigma_rules.extend(extracted);
        items.push(super::cti_queries::RfDetectionRuleItem {
            id,
            title,
            rule_type,
            description,
            sigma_yaml,
        });
    }
    super::cti_queries::RfDetectionRulesResponse {
        items,
        sigma_rules,
        untrusted_source: "recorded_future:detection_rules".into(),
        untrusted_notice: super::cti_queries::RF_UNTRUSTED_NOTICE.into(),
    }
}

pub(super) fn parse_rf_analyst_notes(
    json: &serde_json::Value,
    api_token: &str,
) -> super::cti_queries::RfAnalystNotesResponse {
    let items = rf_rows(json, &["notes"])
        .iter()
        .take(MAX_CTI_ITEMS)
        .map(|row| {
            let topics = row
                .pointer("/attributes/topic")
                .or_else(|| row.pointer("/attributes/topics"))
                .or_else(|| row.get("topics"))
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|t| {
                    t.as_str()
                        .or_else(|| t.get("name").and_then(serde_json::Value::as_str))
                        .map(|s| clean_cti_str(s, api_token, 120))
                        .filter(|s| !s.is_empty())
                })
                .take(20)
                .collect();
            super::cti_queries::RfAnalystNoteItem {
                id: clean_cti_ptr(row, &["/id"], api_token, 200),
                title: clean_cti_ptr(
                    row,
                    &["/attributes/title", "/title", "/name"],
                    api_token,
                    300,
                ),
                summary: clean_cti_ptr(
                    row,
                    &[
                        "/attributes/text",
                        "/attributes/summary",
                        "/text",
                        "/summary",
                    ],
                    api_token,
                    MAX_CTI_TEXT_CHARS,
                ),
                published_at: clean_cti_ptr(
                    row,
                    &["/attributes/published", "/published"],
                    api_token,
                    80,
                ),
                topics,
            }
        })
        .collect();
    super::cti_queries::RfAnalystNotesResponse {
        items,
        untrusted_source: "recorded_future:analyst_notes".into(),
        untrusted_notice: super::cti_queries::RF_UNTRUSTED_NOTICE.into(),
    }
}

pub(super) fn parse_rf_lists(
    json: &serde_json::Value,
    api_token: &str,
) -> super::cti_queries::RfListsResponse {
    let items = rf_rows(json, &["lists"])
        .iter()
        .take(MAX_CTI_ITEMS)
        .map(|row| super::cti_queries::RfListItem {
            id: clean_cti_ptr(row, &["/id"], api_token, 200),
            name: clean_cti_ptr(row, &["/name", "/title"], api_token, 240),
            list_type: clean_cti_ptr(row, &["/type", "/list_type"], api_token, 100),
            owner: clean_cti_ptr(row, &["/owner/name", "/owner"], api_token, 160),
        })
        .collect();
    super::cti_queries::RfListsResponse {
        items,
        untrusted_source: "recorded_future:lists".into(),
        untrusted_notice: super::cti_queries::RF_UNTRUSTED_NOTICE.into(),
    }
}

pub(super) fn parse_rf_identity_credentials(
    json: &serde_json::Value,
    api_token: &str,
) -> super::cti_queries::RfIdentityCredentialsResponse {
    let items = rf_rows(json, &["credentials"])
        .iter()
        .take(MAX_CTI_ITEMS)
        .map(|row| {
            let safe_raw =
                crate::email_util::redact_json_value(&redact_rf_credential_json(row, api_token));
            super::cti_queries::RfIdentityCredentialItem {
                login: clean_cti_ptr(row, &["/login", "/username", "/identity"], api_token, 240),
                domain: clean_cti_ptr(row, &["/domain"], api_token, 240),
                dump_name: clean_cti_ptr(
                    row,
                    &["/dump/name", "/dump_name", "/breach"],
                    api_token,
                    240,
                ),
                exposed_at: clean_cti_ptr(
                    row,
                    &["/exposed", "/discovered", "/date"],
                    api_token,
                    80,
                ),
                raw_redacted: safe_raw,
            }
        })
        .collect();
    super::cti_queries::RfIdentityCredentialsResponse {
        items,
        untrusted_source: "recorded_future:identity_credentials".into(),
        untrusted_notice: super::cti_queries::RF_UNTRUSTED_NOTICE.into(),
    }
}

pub(super) fn parse_rf_collective_insights(
    json: &serde_json::Value,
    api_token: &str,
) -> super::cti_queries::RfCollectiveInsightsResponse {
    let items = rf_rows(json, &["insights"])
        .iter()
        .take(MAX_CTI_ITEMS)
        .map(|row| super::cti_queries::RfCollectiveInsightItem {
            id: clean_cti_ptr(row, &["/id"], api_token, 200),
            ioc: clean_cti_ptr(row, &["/ioc", "/entity/name", "/value"], api_token, 240),
            sightings: row
                .get("sightings")
                .or_else(|| row.get("count"))
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(0),
            source: clean_cti_ptr(row, &["/source", "/source_name"], api_token, 120),
            last_seen: clean_cti_ptr(row, &["/last_seen", "/timestamp", "/date"], api_token, 80),
        })
        .collect();
    super::cti_queries::RfCollectiveInsightsResponse {
        items,
        untrusted_source: "recorded_future:collective_insights".into(),
        untrusted_notice: super::cti_queries::RF_UNTRUSTED_NOTICE.into(),
    }
}
