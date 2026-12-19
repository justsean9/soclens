use crate::http_client::{
    build_http_client_with_options, encode_path_segment, ensure_no_redirect_status,
    read_bounded_json, read_bounded_text, validate_outbound_url, HttpClientOptions,
    MAX_ERROR_BODY_BYTES, MAX_PAYLOAD_BYTES,
};
use crate::splunk::SplunkConnector;
use crate::ConnectorError;
use chrono::{DateTime, NaiveDateTime, Utc};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertNote;
use std::collections::{HashMap, HashSet};

pub const MAX_ALERT_NOTE_BYTES: usize = 10_000;
const MAX_ALERT_NOTE_TITLE_CHARS: usize = 512;

fn is_disallowed_note_char(ch: char, allow_multiline: bool) -> bool {
    let cp = ch as u32;
    let disallowed_ctrl =
        ch == '\0' || (ch.is_control() && !(allow_multiline && matches!(ch, '\n' | '\r' | '\t')));
    let invisible_unicode = matches!(cp, 0x200B..=0x200D | 0x2060 | 0xFEFF | 0xE0000..=0xE007F);
    let bidi_override = matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069);
    disallowed_ctrl || invisible_unicode || bidi_override
}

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
    if trimmed.chars().any(|ch| is_disallowed_note_char(ch, true)) {
        return Err(ConnectorError::GuardBlocked(
            "Note text contains disallowed control, invisible Unicode, or BiDi characters.".into(),
        ));
    }
    let clean = redact_secrets(trimmed);
    if clean.len() > MAX_ALERT_NOTE_BYTES {
        return Err(ConnectorError::GuardBlocked(
            "Note text exceeds 10,000 byte limit.".into(),
        ));
    }
    Ok(clean)
}

fn validate_optional_note_title(title: Option<&str>) -> Result<String, ConnectorError> {
    let Some(trimmed) = title.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(String::new());
    };
    if trimmed.chars().any(|ch| is_disallowed_note_char(ch, false)) {
        return Err(ConnectorError::GuardBlocked(
            "Note title contains disallowed control, invisible Unicode, or BiDi characters.".into(),
        ));
    }
    let capped: String = trimmed.chars().take(MAX_ALERT_NOTE_TITLE_CHARS).collect();
    Ok(redact_secrets(&capped))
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

fn epoch_f64_to_rfc3339(ep: f64) -> Option<String> {
    if !ep.is_finite() || ep <= 0.0 {
        return None;
    }
    let secs_f64 = if ep > 1e14 {
        ep / 1_000_000.0
    } else if ep > 1e11 {
        ep / 1_000.0
    } else {
        ep
    };
    let mut secs = secs_f64.trunc() as i64;
    let mut nsecs = (secs_f64.fract() * 1_000_000_000.0).round() as u32;
    if nsecs >= 1_000_000_000 {
        secs = secs.checked_add(1)?;
        nsecs -= 1_000_000_000;
    }
    DateTime::<Utc>::from_timestamp(secs, nsecs).map(|d| d.to_rfc3339())
}

fn parse_decimal_epoch_str(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() || t.starts_with('-') {
        return None;
    }
    if t.contains(['e', 'E']) {
        return t.parse::<f64>().ok().and_then(epoch_f64_to_rfc3339);
    }
    let (whole_s, frac_s) = match t.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (t, None),
    };
    if whole_s.is_empty() || !whole_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(f) = frac_s {
        if !f.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let whole = whole_s.parse::<i64>().ok()?;
    if whole <= 0 {
        return None;
    }
    if whole > 100_000_000_000_000 {
        return DateTime::<Utc>::from_timestamp_micros(whole).map(|d| d.to_rfc3339());
    }
    if whole > 100_000_000_000 {
        return DateTime::<Utc>::from_timestamp_millis(whole).map(|d| d.to_rfc3339());
    }
    let nsecs = match frac_s {
        Some(f) if !f.is_empty() => {
            let mut padded = [b'0'; 9];
            for (dst, src) in padded.iter_mut().zip(f.bytes().take(9)) {
                *dst = src;
            }
            std::str::from_utf8(&padded).ok()?.parse::<u32>().ok()?
        }
        _ => 0,
    };
    DateTime::<Utc>::from_timestamp(whole, nsecs).map(|d| d.to_rfc3339())
}

fn parse_iso8601_str(t: &str) -> Option<String> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(t) {
        return Some(dt.with_timezone(&Utc).to_rfc3339());
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f%#z",
        "%Y-%m-%d %H:%M:%S%.f%#z",
        "%Y-%m-%dT%H:%M:%S%#z",
        "%Y-%m-%d %H:%M:%S%#z",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(t, fmt) {
            return Some(dt.with_timezone(&Utc).to_rfc3339());
        }
    }
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(t, fmt) {
            return Some(ndt.and_utc().to_rfc3339());
        }
    }
    None
}

pub(crate) fn splunk_ts_to_rfc3339(val: Option<&Value>) -> String {
    match val {
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                String::new()
            } else if let Some(iso) = parse_iso8601_str(t) {
                iso
            } else if let Some(ep) = parse_decimal_epoch_str(t) {
                ep
            } else if t.parse::<f64>().is_ok() {
                String::new()
            } else {
                redact_secrets(t)
            }
        }
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                if i <= 0 {
                    return String::new();
                }
                if i > 100_000_000_000_000 {
                    DateTime::<Utc>::from_timestamp_micros(i)
                } else if i > 100_000_000_000 {
                    DateTime::<Utc>::from_timestamp_millis(i)
                } else {
                    DateTime::<Utc>::from_timestamp(i, 0)
                }
                .map(|d| d.to_rfc3339())
                .unwrap_or_default()
            } else {
                parse_decimal_epoch_str(&n.to_string())
                    .or_else(|| n.as_f64().and_then(epoch_f64_to_rfc3339))
                    .unwrap_or_default()
            }
        }
        _ => String::new(),
    }
}

fn note_sort_key(ts: &str) -> i64 {
    DateTime::parse_from_rfc3339(ts.trim())
        .map(|dt| dt.timestamp_millis())
        .or_else(|_| {
            ts.trim().parse::<f64>().map(|ep| {
                if !ep.is_finite() || ep <= 0.0 {
                    0
                } else if ep > 1e14 {
                    (ep / 1_000.0).round() as i64
                } else if ep > 1e11 {
                    ep.round() as i64
                } else {
                    (ep * 1000.0).round() as i64
                }
            })
        })
        .unwrap_or(0)
}

fn timestamp_minute_bucket(ts: &str) -> String {
    let trimmed = ts.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return dt.with_timezone(&Utc).format("%Y-%m-%dT%H:%M").to_string();
    }
    trimmed.chars().take(16).collect()
}

fn canonical_body_for_dedupe(title: &str, text: &str) -> String {
    let clean_title = title.trim();
    let mut clean_text = text.trim();
    if !clean_title.is_empty() {
        if let Some(rest) = clean_text.strip_prefix(clean_title) {
            let trimmed_rest = rest.trim_start_matches(['\n', '\r', ' ', ':', '-']);
            if !trimmed_rest.is_empty() {
                clean_text = trimmed_rest;
            }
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
        let ts_bucket = timestamp_minute_bucket(&note.created_at);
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

fn extract_mc_author(item: &Value) -> String {
    let realname = item
        .pointer("/author/realname")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let username = item
        .pointer("/author/username")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match (realname, username) {
        (Some(rn), Some(un)) if !rn.eq_ignore_ascii_case(un) => format!("{rn} ({un})"),
        (Some(rn), _) => rn.to_string(),
        (None, Some(un)) => un.to_string(),
        (None, None) => item
            .get("author")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string(),
    }
}

fn first_non_empty_str<'a>(vals: &[Option<&'a Value>]) -> &'a str {
    vals.iter()
        .flatten()
        .filter_map(|v| v.as_str())
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or("")
}

fn first_non_empty_ts(vals: &[Option<&Value>]) -> String {
    vals.iter()
        .copied()
        .map(splunk_ts_to_rfc3339)
        .find(|s| !s.is_empty())
        .unwrap_or_default()
}

pub(crate) fn parse_mc_note_item(item: &Value) -> Option<AlertNote> {
    let src_type = item
        .get("source_type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let allowed_src = src_type.is_empty()
        || matches!(
            src_type.to_ascii_lowercase().as_str(),
            "incident" | "task" | "finding" | "notable" | "investigation"
        );
    if !allowed_src {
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
    let effective_text = if text.is_empty() { title } else { text };
    let id = first_non_empty_str(&[item.get("id"), item.get("_key")]).to_string();
    let author = extract_mc_author(item);
    let created_at = first_non_empty_ts(&[
        item.get("create_time"),
        item.get("update_time"),
        item.get("record_time"),
    ]);
    Some(AlertNote {
        id,
        text: redact_secrets(effective_text),
        title: redact_secrets(title),
        author: redact_secrets(&author),
        created_at,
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
    let id = first_non_empty_str(&[row.get("_key"), row.get("id")]).to_string();
    let author = first_non_empty_str(&[row.get("user"), row.get("reviewer")]);
    let created_at = first_non_empty_ts(&[row.get("time"), row.get("_time")]);
    Some(AlertNote {
        id,
        text: redact_secrets(comment),
        title: String::new(),
        author: redact_secrets(author),
        created_at,
        source: "splunk_es".into(),
        kind: "comment".into(),
    })
}

fn is_unsupported_endpoint_status(status: u16) -> bool {
    matches!(status, 404 | 405 | 501)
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

    async fn fetch_mc_notes_kvstore(
        &self,
        client: &reqwest::Client,
        base: &str,
        query: &str,
        limit: &str,
    ) -> Result<Vec<Value>, ConnectorError> {
        let url =
            format!("{base}/servicesNS/nobody/missioncontrol/storage/collections/data/mc_notes");
        let Ok(res) = self
            .apply_auth(client.get(&url))
            .query(&[("query", query), ("limit", limit), ("skip", "0")])
            .send()
            .await
        else {
            return Ok(Vec::new());
        };
        ensure_no_redirect_status(res.status().as_u16(), "Splunk MC notes KVStore")?;
        if res.status().is_success() {
            if let Ok(Value::Array(rows)) = read_bounded_json(res, MAX_PAYLOAD_BYTES).await {
                return Ok(rows);
            }
        }
        Ok(Vec::new())
    }

    async fn fetch_incident_review_kvstore(
        &self,
        client: &reqwest::Client,
        base: &str,
        query: &str,
        limit: &str,
    ) -> Result<Vec<Value>, ConnectorError> {
        for app_ns in ["SA-ThreatIntelligence", "DA-ESS-ThreatIntelligence"] {
            let url = format!(
                "{base}/servicesNS/nobody/{app_ns}/storage/collections/data/incident_review"
            );
            let Ok(res) = self
                .apply_auth(client.get(&url))
                .query(&[("query", query), ("limit", limit)])
                .send()
                .await
            else {
                break;
            };
            let code = res.status().as_u16();
            ensure_no_redirect_status(code, "Splunk incident_review KVStore")?;
            if code == 404 {
                continue;
            }
            if res.status().is_success() {
                if let Ok(Value::Array(rows)) = read_bounded_json(res, MAX_PAYLOAD_BYTES).await {
                    return Ok(rows);
                }
            }
            break;
        }
        Ok(Vec::new())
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
            let mc_query = serde_json::json!({
                "$or": [{ "notable_id": { "$in": chunk } }, { "incident_id": { "$in": inc_ids } }]
            })
            .to_string();
            for row in self
                .fetch_mc_notes_kvstore(&client, base, &mc_query, "500")
                .await?
            {
                let Some(note) = parse_mc_note_item(&row) else {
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
            let ir_query = serde_json::json!({ "rule_id": { "$in": chunk } }).to_string();
            for row in self
                .fetch_incident_review_kvstore(&client, base, &ir_query, "500")
                .await?
            {
                if let (Some(note), Some(rid)) = (
                    parse_incident_review_row(&row),
                    row.get("rule_id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                ) {
                    by_event.entry(rid.to_string()).or_default().push(note);
                }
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
        let mut collected = Vec::new();

        let mc_url = format!(
            "{base}/servicesNS/nobody/missioncontrol/public/v2/investigations/{encoded}/notes?limit=50&offset=0&sort=update_time:1"
        );
        if let Ok(res) = self.apply_auth(client.get(&mc_url)).send().await {
            ensure_no_redirect_status(res.status().as_u16(), "Splunk MC notes")?;
            if res.status().is_success() {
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
        let mc_rows = self
            .fetch_mc_notes_kvstore(&client, base, &mc_kv_query, "100")
            .await?;
        collected.extend(mc_rows.iter().filter_map(parse_mc_note_item));

        let ir_query = serde_json::json!({ "rule_id": clean_id }).to_string();
        let ir_rows = self
            .fetch_incident_review_kvstore(&client, base, &ir_query, "100")
            .await?;
        collected.extend(ir_rows.iter().filter_map(parse_incident_review_row));

        // Do NOT short-circuit classic ES SPL fallback when MC v2 / KVStore returned empty items.
        if collected.is_empty() {
            let spl = format!("`incident_review` | search (rule_id=\"{clean_id}\" OR event_id=\"{clean_id}\") | where isnotnull(comment) AND comment!=\"\" | head 50");
            match self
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
                Ok(res) => {
                    collected.extend(res.results.iter().filter_map(parse_incident_review_row));
                }
                Err(err @ ConnectorError::GuardBlocked(_)) => return Err(err),
                Err(_) => {}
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
        let clean_title = validate_optional_note_title(title)?;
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
        ensure_no_redirect_status(mc_code, "Splunk MC create note")?;
        if (200..300).contains(&mc_code) {
            let body = read_bounded_json(mc_res, MAX_PAYLOAD_BYTES)
                .await
                .unwrap_or(Value::Null);
            let mut created = parse_mc_note_item(&body).unwrap_or_else(|| AlertNote {
                id: first_non_empty_str(&[body.get("id"), body.get("_key")]).to_string(),
                text: clean_content,
                title: clean_title.clone(),
                author: safe_author.clone(),
                created_at: Utc::now().to_rfc3339(),
                source: "splunk_mc".into(),
                kind: "note".into(),
            });
            if created.author.is_empty() {
                created.author = safe_author;
            }
            if created.created_at.is_empty() {
                created.created_at = Utc::now().to_rfc3339();
            }
            if created.title.is_empty() && !clean_title.is_empty() {
                created.title = clean_title;
            }
            return Ok(created);
        }
        let mc_detail = read_bounded_text(mc_res, MAX_ERROR_BODY_BYTES)
            .await
            .unwrap_or_default();
        if !is_unsupported_endpoint_status(mc_code) {
            return Err(ConnectorError::Upstream {
                status: mc_code,
                detail: redact_secrets(&mc_detail),
            });
        }

        // Fallback 1 (older ES returning 404/405/501): MC v2 bulk_update with investigation_note only.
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
            ensure_no_redirect_status(bulk_code, "Splunk MC bulk_update")?;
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
                let bulk_detail = read_bounded_text(bulk_res, MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default();
                if !is_unsupported_endpoint_status(bulk_code) {
                    return Err(ConnectorError::Upstream {
                        status: bulk_code,
                        detail: redact_secrets(&bulk_detail),
                    });
                }
                last_status = bulk_code;
                last_detail = bulk_detail;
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
            ensure_no_redirect_status(classic_code, "Splunk notable_update")?;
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

#[cfg(test)]
#[path = "notes_tests.rs"]
mod notes_tests;
