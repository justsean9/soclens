//! SentinelOne Singularity EDR connector (threats, notes, sites, agents, activities, packages, unified exclusions, Deep Visibility).

pub mod client;
pub mod deep_visibility;
pub mod models;
pub mod retry;
pub mod scope;
pub mod threats;

pub use client::*;
pub use deep_visibility::*;
pub use models::*;
pub use retry::*;
pub use scope::*;
pub use threats::*;

use self::client::Res;
use self::models::join_clean_csv;
use crate::http_client::validate_and_encode_path_segment;
use crate::provider::CloseoutWritebackResult;
use crate::splunk::notes::MAX_ALERT_NOTE_BYTES;
use crate::transport::HttpJsonTransport;
use crate::ConnectorError;
use chrono::Utc;
use serde_json::{json, Value};
use soclens_core::{AlertNote, AlertQueueItem};
use std::collections::HashMap;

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
        self.fetch_threats_filtered_with_transport(
            workspace_id,
            limit,
            &[],
            &[],
            site_tenant_map,
            tx,
        )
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
        self.fetch_threats_filtered_with_transport(
            workspace_id,
            limit,
            &[],
            site_ids,
            site_tenant_map,
            tx,
        )
        .await
    }

    /// Fetch SentinelOne threats optionally filtered by `ids` and `siteIds` (validated via CSV guard).
    pub async fn fetch_threats_filtered_with_transport(
        &self,
        workspace_id: &str,
        limit: usize,
        threat_ids: &[String],
        site_ids: &[String],
        site_tenant_map: &HashMap<String, String>,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<AlertQueueItem>> {
        let mut query = vec![
            ("sortBy".into(), "createdAt".into()),
            ("sortOrder".into(), "desc".into()),
        ];
        if let Some(csv) = join_clean_csv(threat_ids, "ids")? {
            query.push(("ids".into(), csv));
        }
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
        let clean_note = self.scrub_text(note.trim());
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
        let clean_text = self.scrub_text(raw_text);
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
