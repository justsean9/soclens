use crate::http_client::{
    build_http_client_with_options, encode_path_segment, read_bounded_json, read_bounded_text,
    validate_outbound_url, HttpClientOptions, MAX_ERROR_BODY_BYTES, MAX_PAYLOAD_BYTES,
};
use crate::splunk::SplunkConnector;
use crate::ConnectorError;
use chrono::{DateTime, Utc};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertNote;
use std::collections::{HashMap, HashSet};

pub const MAX_ALERT_NOTE_BYTES: usize = 10_000;

/// Validate and redact an outbound alert note: enforces 1..=10,000 byte bounds
/// and rejects NUL, disallowed control chars, invisible Unicode, and BiDi overrides.
pub fn validate_alert_note_text(raw: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "Note text cannot be empty.".into(),
        ));
    }
    if trimmed.len() > MAX_ALERT_NOTE_BYTES {
        return Err(ConnectorError::GuardBlocked(
            "Note text exceeds 10,000 byte limit.".into(),
        ));
    }
    for ch in trimmed.chars() {
        let cp = ch as u32;
        let disallowed_ctrl = ch == '\0' || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'));
        let invisible_unicode = matches!(cp, 0x200B..=0x200D | 0x2060 | 0xFEFF | 0xE0000..=0xE007F);
        let bidi_override = matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069);
        if disallowed_ctrl || invisible_unicode || bidi_override {
            return Err(ConnectorError::GuardBlocked(
                "Note text contains disallowed control, invisible Unicode, or BiDi characters."
                    .into(),
            ));
        }
    }
    let clean = redact_secrets(trimmed);
    if clean.len() > MAX_ALERT_NOTE_BYTES {
        return Err(ConnectorError::GuardBlocked(
            "Note text exceeds 10,000 byte limit.".into(),
        ));
    }
    Ok(clean)
}

pub(crate) fn validate_notable_event_id(event_id: &str) -> Result<&str, ConnectorError> {
    let trimmed = event_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'@' | b'.' | b':'))
    {
        return Err(ConnectorError::GuardBlocked(
            "Invalid Splunk ES notable event_id.".into(),
        ));
    }
    Ok(trimmed)
}

pub(crate) fn splunk_ts_to_rfc3339(val: Option<&Value>) -> String {
    match val {
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                String::new()
            } else if let Ok(dt) = DateTime::parse_from_rfc3339(t) {
                dt.with_timezone(&Utc).to_rfc3339()
            } else if let Ok(ep) = t.parse::<f64>() {
                if ep.is_finite() && ep > 0.0 {
                    DateTime::<Utc>::from_timestamp(ep.trunc() as i64, 0)
                        .map(|d| d.to_rfc3339())
                        .unwrap_or_else(|| t.to_string())
                } else {
                    t.to_string()
                }
            } else {
                t.to_string()
            }
        }
        Some(Value::Number(n)) => n
            .as_f64()
            .filter(|ep| ep.is_finite() && *ep > 0.0)
            .and_then(|ep| DateTime::<Utc>::from_timestamp(ep.trunc() as i64, 0))
            .map(|d| d.to_rfc3339())
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn note_sort_key(ts: &str) -> i64 {
    DateTime::parse_from_rfc3339(ts)
        .map(|dt| dt.timestamp_millis())
        .or_else(|_| {
            ts.parse::<f64>().map(|ep| {
                if ep.is_finite() {
                    (ep * 1000.0) as i64
                } else {
                    0
                }
            })
        })
        .unwrap_or(0)
}

fn canonical_body_for_dedupe(title: &str, text: &str) -> String {
    let clean_title = title.trim();
    let mut clean_text = text.trim();
    if !clean_title.is_empty() {
        if let Some(rest) = clean_text.strip_prefix(clean_title) {
            clean_text = rest.trim_start_matches(['\n', '\r', ' ', ':', '-']);
        }
    }
    clean_text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

pub fn normalize_and_dedupe_notes(raw: Vec<AlertNote>) -> Vec<AlertNote> {
    let (mut by_id, mut by_sig, mut out) = (HashSet::new(), HashSet::new(), Vec::new());
    for mut note in raw {
        note.title = redact_secrets(note.title.trim());
        note.text = redact_secrets(note.text.trim());
        note.author = redact_secrets(note.author.trim());
        if note.text.is_empty() && !note.title.is_empty() {
            note.text = note.title.clone();
        }
        if note.text.is_empty() {
            continue;
        }
        if !note.title.is_empty() {
            if let Some(stripped) = note.text.strip_prefix(&format!("{}\n", note.title)) {
                if !stripped.trim().is_empty() {
                    note.text = stripped.trim().to_string();
                }
            }
        }
        let id_clean = note.id.trim().to_string();
        if !id_clean.is_empty() && !by_id.insert(id_clean) {
            continue;
        }
        let ts_bucket: String = note.created_at.chars().take(16).collect();
        if !by_sig.insert((
            canonical_body_for_dedupe(&note.title, &note.text),
            ts_bucket,
        )) {
            continue;
        }
        out.push(note);
    }
    out.sort_by(|a, b| {
        note_sort_key(&b.created_at)
            .cmp(&note_sort_key(&a.created_at))
            .then_with(|| b.created_at.cmp(&a.created_at))
    });
    out
}

pub(crate) fn parse_mc_note_item(item: &Value) -> Option<AlertNote> {
    let src_type = item
        .get("source_type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if !src_type.is_empty()
        && !src_type.eq_ignore_ascii_case("incident")
        && !src_type.eq_ignore_ascii_case("task")
    {
        return None;
    }
    let text = item
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let title = item
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if text.is_empty() && title.is_empty() {
        return None;
    }
    let id = item
        .get("id")
        .or_else(|| item.get("_key"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let author = item
        .pointer("/author/realname")
        .or_else(|| item.pointer("/author/username"))
        .or_else(|| item.get("author"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    Some(AlertNote {
        id,
        text: redact_secrets(text),
        title: redact_secrets(title),
        author: redact_secrets(author),
        created_at: splunk_ts_to_rfc3339(
            item.get("create_time").or_else(|| item.get("update_time")),
        ),
        source: "splunk_mc".into(),
        kind: "note".into(),
    })
}

fn parse_incident_review_row(row: &Value) -> Option<AlertNote> {
    let comment = row
        .get("comment")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if comment.is_empty() {
        return None;
    }
    Some(AlertNote {
        id: row
            .get("_key")
            .or_else(|| row.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string(),
        text: redact_secrets(comment),
        title: String::new(),
        author: redact_secrets(
            row.get("user")
                .or_else(|| row.get("reviewer"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim(),
        ),
        created_at: splunk_ts_to_rfc3339(row.get("time").or_else(|| row.get("_time"))),
        source: "splunk_es".into(),
        kind: "comment".into(),
    })
}

impl SplunkConnector {
    fn notes_client(
        &self,
        timeout_secs: u64,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<reqwest::Client, ConnectorError> {
        if self.base_url.trim().is_empty() || !self.has_auth() {
            return Err(ConnectorError::NotConfigured(
                "Splunk URL or credentials not configured.".into(),
            ));
        }
        validate_outbound_url(&self.base_url)?;
        build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.verify_ssl,
            ca_bundle_path: ca_bundle.or(self.ca_bundle.as_deref()),
            https_proxy,
            timeout_secs,
            connect_timeout_secs: 8,
        })
    }

    pub async fn fetch_notes_bulk_with_http_options(
        &self,
        event_ids: &[String],
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<HashMap<String, Vec<AlertNote>>, ConnectorError> {
        if event_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let client = self.notes_client(15, ca_bundle, https_proxy)?;
        let base = self.base_url.trim_end_matches('/');
        let mut by_event: HashMap<String, Vec<AlertNote>> = HashMap::new();

        for chunk in event_ids.chunks(50) {
            let (mut inc_to_events, mut inc_ids): (HashMap<String, Vec<String>>, Vec<String>) =
                (HashMap::new(), Vec::new());
            for eid in chunk {
                let inc = eid.split("@@").next().unwrap_or(eid).to_string();
                inc_to_events
                    .entry(inc.clone())
                    .or_default()
                    .push(eid.clone());
                if !inc_ids.contains(&inc) {
                    inc_ids.push(inc);
                }
            }
            let mc_query = serde_json::json!({ "$or": [{ "notable_id": { "$in": chunk } }, { "incident_id": { "$in": inc_ids } }] }).to_string();
            let mc_url = format!(
                "{base}/servicesNS/nobody/missioncontrol/storage/collections/data/mc_notes"
            );
            if let Ok(res) = self
                .apply_auth(client.get(&mc_url))
                .query(&[
                    ("query", mc_query.as_str()),
                    ("limit", "500"),
                    ("skip", "0"),
                ])
                .send()
                .await
            {
                if res.status().is_success() {
                    if let Ok(Value::Array(rows)) = read_bounded_json(res, MAX_PAYLOAD_BYTES).await
                    {
                        for row in &rows {
                            let Some(note) = parse_mc_note_item(row) else {
                                continue;
                            };
                            if let Some(nid) = row
                                .get("notable_id")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                by_event.entry(nid.to_string()).or_default().push(note);
                            } else if let Some(iid) = row
                                .get("incident_id")
                                .and_then(Value::as_str)
                                .map(str::trim)
                            {
                                for tid in inc_to_events.get(iid).into_iter().flatten() {
                                    by_event.entry(tid.clone()).or_default().push(note.clone());
                                }
                            }
                        }
                    }
                }
            }
            let ir_query = serde_json::json!({ "rule_id": { "$in": chunk } }).to_string();
            for app_ns in ["SA-ThreatIntelligence", "DA-ESS-ThreatIntelligence"] {
                let ir_url = format!(
                    "{base}/servicesNS/nobody/{app_ns}/storage/collections/data/incident_review"
                );
                let Ok(res) = self
                    .apply_auth(client.get(&ir_url))
                    .query(&[("query", ir_query.as_str()), ("limit", "500")])
                    .send()
                    .await
                else {
                    break;
                };
                if res.status().as_u16() == 404 {
                    continue;
                }
                if res.status().is_success() {
                    if let Ok(Value::Array(rows)) = read_bounded_json(res, MAX_PAYLOAD_BYTES).await
                    {
                        for row in &rows {
                            if let (Some(note), Some(rid)) = (
                                parse_incident_review_row(row),
                                row.get("rule_id")
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty()),
                            ) {
                                by_event.entry(rid.to_string()).or_default().push(note);
                            }
                        }
                    }
                }
                break;
            }
        }
        for notes in by_event.values_mut() {
            let taken = std::mem::take(notes);
            *notes = normalize_and_dedupe_notes(taken);
        }
        Ok(by_event)
    }

    pub async fn list_notes_for_notable_with_http_options(
        &self,
        event_id: &str,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<Vec<AlertNote>, ConnectorError> {
        let clean_id = validate_notable_event_id(event_id)?;
        let client = self.notes_client(15, ca_bundle, https_proxy)?;
        let base = self.base_url.trim_end_matches('/');
        let encoded = encode_path_segment(clean_id);
        let (mut collected, mut any_ok) = (Vec::new(), false);

        let mc_url = format!("{base}/servicesNS/nobody/missioncontrol/public/v2/investigations/{encoded}/notes?limit=50");
        if let Ok(res) = self.apply_auth(client.get(&mc_url)).send().await {
            if res.status().is_success() {
                any_ok = true;
                if let Ok(json) = read_bounded_json(res, MAX_PAYLOAD_BYTES).await {
                    for item in json
                        .get("items")
                        .and_then(Value::as_array)
                        .or_else(|| json.as_array())
                        .into_iter()
                        .flatten()
                    {
                        if let Some(note) = parse_mc_note_item(item) {
                            collected.push(note);
                        }
                    }
                }
            }
        }
        let inc = clean_id.split("@@").next().unwrap_or(clean_id);
        let mc_kv_query =
            serde_json::json!({ "$or": [{ "notable_id": clean_id }, { "incident_id": inc }] })
                .to_string();
        let mc_kv_url =
            format!("{base}/servicesNS/nobody/missioncontrol/storage/collections/data/mc_notes");
        if let Ok(res) = self
            .apply_auth(client.get(&mc_kv_url))
            .query(&[
                ("query", mc_kv_query.as_str()),
                ("limit", "100"),
                ("skip", "0"),
            ])
            .send()
            .await
        {
            if res.status().is_success() {
                if let Ok(Value::Array(rows)) = read_bounded_json(res, MAX_PAYLOAD_BYTES).await {
                    if !rows.is_empty() {
                        any_ok = true;
                        collected.extend(rows.iter().filter_map(parse_mc_note_item));
                    }
                }
            }
        }
        let ir_query = serde_json::json!({ "rule_id": clean_id }).to_string();
        for app_ns in ["SA-ThreatIntelligence", "DA-ESS-ThreatIntelligence"] {
            let ir_url = format!(
                "{base}/servicesNS/nobody/{app_ns}/storage/collections/data/incident_review"
            );
            let Ok(res) = self
                .apply_auth(client.get(&ir_url))
                .query(&[("query", ir_query.as_str()), ("limit", "100")])
                .send()
                .await
            else {
                break;
            };
            if res.status().as_u16() == 404 {
                continue;
            }
            if res.status().is_success() {
                if let Ok(Value::Array(rows)) = read_bounded_json(res, MAX_PAYLOAD_BYTES).await {
                    if !rows.is_empty() {
                        any_ok = true;
                        collected.extend(rows.iter().filter_map(parse_incident_review_row));
                    }
                }
            }
            break;
        }
        let safe_spl_id = clean_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'@' | b'.' | b':'));
        if !any_ok && safe_spl_id {
            let spl = format!("`incident_review` | search (rule_id=\"{clean_id}\" OR event_id=\"{clean_id}\") | where isnotnull(comment) AND comment!=\"\" | head 50");
            if let Ok(res) = self
                .oneshot_search_with_http_options(
                    &spl,
                    "-30d",
                    "now",
                    50,
                    Some("SplunkEnterpriseSecuritySuite"),
                    15,
                    https_proxy,
                )
                .await
            {
                collected.extend(res.results.iter().filter_map(parse_incident_review_row));
            }
        }
        Ok(normalize_and_dedupe_notes(collected))
    }

    pub async fn add_note_only_with_http_options(
        &self,
        event_id: &str,
        content: &str,
        title: Option<&str>,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<AlertNote, ConnectorError> {
        let clean_id = validate_notable_event_id(event_id)?;
        let clean_content = validate_alert_note_text(content)?;
        let clean_title = title
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| redact_secrets(&s.chars().take(512).collect::<String>()))
            .unwrap_or_default();
        let safe_author = self
            .username
            .as_deref()
            .map(str::trim)
            .map(redact_secrets)
            .unwrap_or_default();
        let client = self.notes_client(20, ca_bundle, https_proxy)?;
        let base = self.base_url.trim_end_matches('/');
        let encoded = encode_path_segment(clean_id);

        let mc_url = format!(
            "{base}/servicesNS/nobody/missioncontrol/public/v2/investigations/{encoded}/notes"
        );
        let mut payload = serde_json::json!({ "content": clean_content });
        if !clean_title.is_empty() {
            payload["title"] = Value::String(clean_title.clone());
        }
        let mc_res = self
            .apply_auth(client.post(&mc_url))
            .json(&payload)
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let mc_code = mc_res.status().as_u16();
        if (200..300).contains(&mc_code) {
            let body = read_bounded_json(mc_res, MAX_PAYLOAD_BYTES)
                .await
                .unwrap_or(Value::Null);
            return Ok(parse_mc_note_item(&body).unwrap_or_else(|| AlertNote {
                id: body
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                text: clean_content,
                title: clean_title,
                author: safe_author.clone(),
                created_at: Utc::now().to_rfc3339(),
                source: "splunk_mc".into(),
                kind: "note".into(),
            }));
        }
        let mc_detail = read_bounded_text(mc_res, MAX_ERROR_BODY_BYTES)
            .await
            .unwrap_or_default();

        // Fallback 1: MC v2 investigations/bulk_update with investigation_note only (preserves status/disposition/owner).
        let mut last_status = mc_code;
        let mut last_detail = mc_detail;
        let bulk_url =
            format!("{base}/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update");
        let bulk_payload =
            crate::splunk::build_mc_bulk_update_payload(clean_id, "", "", &clean_content, None);
        if let Ok(bulk_res) = self
            .apply_auth(client.post(&bulk_url))
            .json(&bulk_payload)
            .send()
            .await
        {
            let bulk_code = bulk_res.status().as_u16();
            if (200..300).contains(&bulk_code) {
                match read_bounded_text(bulk_res, MAX_PAYLOAD_BYTES).await {
                    Ok(body) => match crate::splunk::validate_mc_bulk_update_response(&body) {
                        Ok(()) => {
                            return Ok(AlertNote {
                                id: String::new(),
                                text: clean_content,
                                title: clean_title,
                                author: safe_author,
                                created_at: Utc::now().to_rfc3339(),
                                source: "splunk_mc".into(),
                                kind: "note".into(),
                            });
                        }
                        Err(ConnectorError::Upstream { status, detail }) => {
                            last_status = status;
                            last_detail = detail;
                        }
                        Err(e) => {
                            last_status = 400;
                            last_detail = e.to_string();
                        }
                    },
                    Err(e) => {
                        last_status = bulk_code;
                        last_detail = e.to_string();
                    }
                }
            } else {
                last_status = bulk_code;
                last_detail = read_bounded_text(bulk_res, MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default();
            }
        }

        // Fallback 2: Classic Splunk ES /services/notable_update with ruleUIDs + comment.
        let classic_url = format!("{base}/services/notable_update");
        if let Ok(classic_res) = self
            .apply_auth(client.post(&classic_url))
            .form(&[
                ("ruleUIDs", clean_id),
                ("comment", clean_content.as_str()),
                ("output_mode", "json"),
            ])
            .send()
            .await
        {
            let classic_code = classic_res.status().as_u16();
            if (200..300).contains(&classic_code) {
                let body = read_bounded_text(classic_res, MAX_PAYLOAD_BYTES)
                    .await
                    .unwrap_or_default();
                let ok_flag = serde_json::from_str::<Value>(&body)
                    .ok()
                    .and_then(|v| v.get("success").and_then(Value::as_bool))
                    .unwrap_or(true);
                if ok_flag {
                    return Ok(AlertNote {
                        id: String::new(),
                        text: clean_content,
                        title: clean_title,
                        author: safe_author,
                        created_at: Utc::now().to_rfc3339(),
                        source: "splunk_es".into(),
                        kind: "comment".into(),
                    });
                }
                last_status = 400;
                last_detail = body;
            } else {
                last_status = classic_code;
                last_detail = read_bounded_text(classic_res, MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default();
            }
        }

        Err(ConnectorError::Upstream {
            status: last_status,
            detail: redact_secrets(&last_detail),
        })
    }
}
