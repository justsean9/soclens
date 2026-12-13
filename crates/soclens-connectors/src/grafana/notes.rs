//! Grafana annotation-based alert notes (`GET/POST /api/annotations`).

use super::client::{build_auth_header, map_scrubbed_err};
use super::query_guard::validate_org_id;
use super::writeback::GrafanaQueueWriteback;
use crate::http_client::validate_and_encode_path_segment;
use crate::splunk::normalize_and_dedupe_notes;
use crate::splunk::notes::validate_alert_note_text;
use crate::transport::{HttpJsonTransport, HttpMethod, TransportRequest};
use crate::ConnectorError;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertNote;

type Res<T> = Result<T, ConnectorError>;
type Tx<'a> = &'a dyn HttpJsonTransport;

fn sanitize_alert_tag_id(external_id: &str) -> Res<String> {
    let clean = external_id.trim();
    let _ = validate_and_encode_path_segment(clean)?;
    if clean.chars().any(char::is_whitespace) || clean.len() > 120 {
        return Err(ConnectorError::GuardBlocked(
            "Grafana alert external_id must be 1..=120 non-whitespace chars.".into(),
        ));
    }
    Ok(clean.to_string())
}

fn millis_to_rfc3339(ms: i64) -> String {
    DateTime::from_timestamp_millis(ms)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_default()
}

pub fn parse_grafana_annotation_note(row: &Value) -> Option<AlertNote> {
    let raw_text = row
        .get("text")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let id = match row.get("id") {
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) => s.trim().to_string(),
        _ => String::new(),
    };
    let author = ["login", "userName", "email", "createdBy"]
        .iter()
        .filter_map(|k| row.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or("");
    let created_at = row
        .get("time")
        .and_then(Value::as_i64)
        .map(millis_to_rfc3339)
        .unwrap_or_default();
    Some(AlertNote {
        id,
        text: redact_secrets(raw_text),
        title: String::new(),
        author: redact_secrets(author),
        created_at,
        source: "grafana".into(),
        kind: "annotation".into(),
    })
}

impl GrafanaQueueWriteback {
    pub async fn list_alert_notes(&self, external_id: &str) -> Res<Vec<AlertNote>> {
        self.list_alert_notes_with_transport(external_id, &self.transport())
            .await
    }

    pub async fn list_alert_notes_with_transport(
        &self,
        external_id: &str,
        tx: Tx<'_>,
    ) -> Res<Vec<AlertNote>> {
        let clean_ext = sanitize_alert_tag_id(external_id)?;
        let alert_tag = format!("alert:{clean_ext}");
        let base = self.config.normalized_base_url()?;
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("tags", "soclens")
            .append_pair("tags", &alert_tag)
            .append_pair("limit", "100")
            .finish();
        let url = format!("{base}/api/annotations?{query}");
        let mut req = TransportRequest::new(HttpMethod::Get, url)
            .header("Authorization", build_auth_header(&self.config)?)
            .header("Accept", "application/json");
        if let Some(org) = validate_org_id(&self.config.org_id)? {
            req = req.header("X-Grafana-Org-Id", org);
        }
        let res = tx.execute(req).await.and_then(|r| r.ensure_success());
        let body = res
            .and_then(|r| r.json())
            .map_err(|e| map_scrubbed_err(&self.config, e))?;
        let rows = body.as_array().map_or(&[][..], Vec::as_slice);
        let mut notes = Vec::new();
        for row in rows {
            let matches_tag = row
                .get("tags")
                .and_then(Value::as_array)
                .map(|tags| tags.iter().any(|t| t.as_str() == Some(alert_tag.as_str())))
                .unwrap_or(false);
            if matches_tag {
                if let Some(note) = parse_grafana_annotation_note(row) {
                    notes.push(note);
                }
            }
        }
        Ok(normalize_and_dedupe_notes(notes))
    }

    pub async fn add_alert_note(
        &self,
        alert_title: &str,
        external_id: &str,
        text: &str,
    ) -> Res<AlertNote> {
        self.add_alert_note_with_transport(alert_title, external_id, text, &self.transport())
            .await
    }

    pub async fn add_alert_note_with_transport(
        &self,
        alert_title: &str,
        external_id: &str,
        text: &str,
        tx: Tx<'_>,
    ) -> Res<AlertNote> {
        let clean_ext = sanitize_alert_tag_id(external_id)?;
        if alert_title.contains('\0') {
            return Err(ConnectorError::GuardBlocked(
                "Grafana alert note fields must not contain NUL bytes.".into(),
            ));
        }
        let clean_text = self.scrub(&validate_alert_note_text(text)?);
        let clean_title = self.scrub(alert_title.trim());
        let formatted = if !clean_title.is_empty() {
            format!("[SOCLens] {clean_title} ({clean_ext}): {clean_text}")
        } else {
            format!("[SOCLens] ({clean_ext}): {clean_text}")
        };
        let tags = vec!["soclens".to_string(), format!("alert:{clean_ext}")];
        let base = self.config.normalized_base_url()?;
        let now_ms = Utc::now().timestamp_millis();
        let body = json!({
            "time": now_ms,
            "tags": tags,
            "text": formatted,
        });
        let resp = self
            .post_json(tx, format!("{base}/api/annotations"), body)
            .await?;
        let ann_id = match resp.get("id") {
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::String(s)) => s.trim().to_string(),
            _ => String::new(),
        };
        Ok(AlertNote {
            id: ann_id,
            text: clean_text,
            title: clean_title,
            author: String::new(),
            created_at: millis_to_rfc3339(now_ms),
            source: "grafana".into(),
            kind: "annotation".into(),
        })
    }
}
