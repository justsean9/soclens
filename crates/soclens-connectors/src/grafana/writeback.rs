//! Analyst-initiated Grafana Alert Queue writeback client.
//!
//! SECURITY INVARIANT: This struct is strictly separated from the read-only
//! `GrafanaClient` and must ONLY be invoked from analyst-initiated Tauri IPC
//! queue closeout workflows (never exposed to AI tool dispatch).

use super::client::{build_auth_header, map_scrubbed_err, scrub_with_config};
use super::models::GrafanaConfig;
use super::query_guard::validate_org_id;
use crate::provider::CloseoutWritebackResult;
use crate::transport::{
    HttpJsonTransport, HttpMethod, ReqwestTransport, TransportBody, TransportRequest,
};
use crate::ConnectorError;
use chrono::{Duration, Utc};
use serde_json::{json, Value};

type Res<T> = Result<T, ConnectorError>;
type Tx<'a> = &'a dyn HttpJsonTransport;

pub const MIN_SILENCE_MINUTES: u64 = 5;
pub const MAX_SILENCE_MINUTES: u64 = 10_080;
const MAX_ANNOTATION_TEXT_LEN: usize = 4000;
const MAX_SILENCE_COMMENT_LEN: usize = 2000;
const MAX_SILENCE_MATCHERS: usize = 32;

#[derive(Debug, Clone, Default)]
pub struct GrafanaQueueWriteback {
    pub config: GrafanaConfig,
}

impl GrafanaQueueWriteback {
    pub fn new(config: GrafanaConfig) -> Self {
        Self { config }
    }

    pub fn transport(&self) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: self.config.verify_ssl,
            ca_bundle: self.config.ca_bundle.clone(),
            https_proxy: self.config.https_proxy.clone(),
            ..ReqwestTransport::default()
        }
    }

    pub(super) fn scrub(&self, text: &str) -> String {
        scrub_with_config(&self.config, text)
    }

    pub(super) async fn post_json(&self, tx: Tx<'_>, url: String, body: Value) -> Res<Value> {
        let mut req = TransportRequest::new(HttpMethod::Post, url)
            .header("Authorization", build_auth_header(&self.config)?)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json");
        if let Some(org) = validate_org_id(&self.config.org_id)? {
            req = req.header("X-Grafana-Org-Id", org);
        }
        req.body = Some(TransportBody::Json(body));
        let res = tx.execute(req).await.and_then(|r| r.ensure_success());
        res.and_then(|r| r.json())
            .map_err(|e| map_scrubbed_err(&self.config, e))
    }

    /// Post an analyst acknowledgement / closeout annotation (`POST /api/annotations`).
    pub async fn post_acknowledgement_annotation(
        &self,
        alert_title: &str,
        external_id: &str,
        text: &str,
        tags: &[String],
    ) -> Res<CloseoutWritebackResult> {
        self.post_acknowledgement_annotation_with_transport(
            alert_title,
            external_id,
            text,
            tags,
            &self.transport(),
        )
        .await
    }

    pub async fn post_acknowledgement_annotation_with_transport(
        &self,
        alert_title: &str,
        external_id: &str,
        text: &str,
        tags: &[String],
        tx: Tx<'_>,
    ) -> Res<CloseoutWritebackResult> {
        let trimmed_text = text.trim();
        if trimmed_text.is_empty() || trimmed_text.len() > MAX_ANNOTATION_TEXT_LEN {
            return Err(ConnectorError::GuardBlocked(
                "Grafana annotation text must be 1..=4000 characters.".into(),
            ));
        }
        if trimmed_text.contains('\0') || alert_title.contains('\0') || external_id.contains('\0') {
            return Err(ConnectorError::GuardBlocked(
                "Grafana annotation fields must not contain NUL bytes.".into(),
            ));
        }

        let clean_title = self.scrub(alert_title.trim());
        let clean_ext = self.scrub(external_id.trim());
        let clean_text = self.scrub(trimmed_text);
        let formatted = if !clean_title.is_empty() && !clean_ext.is_empty() {
            format!("[SOCLens] {clean_title} ({clean_ext}): {clean_text}")
        } else if !clean_title.is_empty() {
            format!("[SOCLens] {clean_title}: {clean_text}")
        } else {
            format!("[SOCLens] {clean_text}")
        };

        let mut clean_tags = vec!["soclens".to_string()];
        for raw in tags.iter().take(15) {
            let t = self.scrub(raw.trim());
            if !t.is_empty()
                && t.len() <= 64
                && !t.chars().any(char::is_control)
                && !clean_tags.contains(&t)
            {
                clean_tags.push(t);
            }
        }

        let base = self.config.normalized_base_url()?;
        let body = json!({
            "time": Utc::now().timestamp_millis(),
            "tags": clean_tags,
            "text": formatted,
        });
        let resp = self
            .post_json(tx, format!("{base}/api/annotations"), body)
            .await?;
        let ann_id = resp
            .get("id")
            .and_then(Value::as_u64)
            .map(|id| id.to_string())
            .unwrap_or_else(|| "created".into());
        Ok(CloseoutWritebackResult {
            synced: true,
            message: self.scrub(&format!(
                "Grafana annotation posted (id={ann_id}, instance={})",
                self.config.instance_id
            )),
            upstream_action: "grafana_annotation".into(),
        })
    }

    /// Create a time-bounded Alertmanager silence (`POST /api/alertmanager/grafana/api/v2/silences`).
    pub async fn create_silence(
        &self,
        matchers: &[(String, String)],
        duration_minutes: u64,
        created_by: &str,
        comment: &str,
    ) -> Res<CloseoutWritebackResult> {
        self.create_silence_with_transport(
            matchers,
            duration_minutes,
            created_by,
            comment,
            &self.transport(),
        )
        .await
    }

    pub async fn create_silence_with_transport(
        &self,
        matchers: &[(String, String)],
        duration_minutes: u64,
        created_by: &str,
        comment: &str,
        tx: Tx<'_>,
    ) -> Res<CloseoutWritebackResult> {
        if matchers.is_empty() || matchers.len() > MAX_SILENCE_MATCHERS {
            return Err(ConnectorError::GuardBlocked(
                "Grafana silence requires 1..=32 non-empty label matchers.".into(),
            ));
        }
        let mut json_matchers = Vec::with_capacity(matchers.len());
        for (raw_name, raw_val) in matchers {
            let name = raw_name.trim();
            let val = raw_val.trim();
            let valid_name = !name.is_empty()
                && name.len() <= 128
                && (name.as_bytes()[0].is_ascii_alphabetic() || name.as_bytes()[0] == b'_')
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            if !valid_name {
                return Err(ConnectorError::GuardBlocked(format!(
                    "Invalid Grafana silence matcher label name '{name}'."
                )));
            }
            if val.is_empty() || val.len() > 512 || val.chars().any(char::is_control) {
                return Err(ConnectorError::GuardBlocked(format!(
                    "Invalid Grafana silence matcher value for label '{name}'."
                )));
            }
            json_matchers.push(json!({
                "name": name,
                "value": self.scrub(val),
                "isRegex": false,
                "isEqual": true,
            }));
        }

        let trimmed_comment = comment.trim();
        if trimmed_comment.is_empty()
            || trimmed_comment.len() > MAX_SILENCE_COMMENT_LEN
            || trimmed_comment.contains('\0')
        {
            return Err(ConnectorError::GuardBlocked(
                "Grafana silence comment must be 1..=2000 characters without NUL bytes.".into(),
            ));
        }
        let safe_comment = self.scrub(trimmed_comment);
        let safe_author = {
            let a = self.scrub(created_by.trim());
            if a.is_empty() || a.chars().any(char::is_control) {
                "soclens-analyst".to_string()
            } else {
                a.chars().take(128).collect()
            }
        };

        let clamped_mins = duration_minutes.clamp(MIN_SILENCE_MINUTES, MAX_SILENCE_MINUTES);
        let starts = Utc::now();
        let ends = starts + Duration::minutes(clamped_mins as i64);

        let base = self.config.normalized_base_url()?;
        let body = json!({
            "matchers": json_matchers,
            "startsAt": starts.to_rfc3339(),
            "endsAt": ends.to_rfc3339(),
            "createdBy": safe_author,
            "comment": safe_comment,
        });
        let resp = self
            .post_json(
                tx,
                format!("{base}/api/alertmanager/grafana/api/v2/silences"),
                body,
            )
            .await?;
        let silence_id = resp
            .get("silenceID")
            .and_then(Value::as_str)
            .unwrap_or("created");
        Ok(CloseoutWritebackResult {
            synced: true,
            message: self.scrub(&format!(
                "Grafana Alertmanager silence created (id={silence_id}, duration={clamped_mins}m)"
            )),
            upstream_action: "grafana_silence".into(),
        })
    }
}
