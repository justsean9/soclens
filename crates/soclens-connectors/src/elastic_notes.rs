//! Elastic Security / Kibana 8.17 Basic user, case-based notes, and signal assignee helpers.

use crate::elastic_security::ElasticSecurityConnector;
use crate::http_client::validate_and_encode_path_segment;
use crate::provider::CloseoutWritebackResult;
use crate::splunk::normalize_and_dedupe_notes;
use crate::splunk::notes::validate_alert_note_text;
use crate::splunk::validate_splunk_owner;
use crate::transport::{HttpJsonTransport, HttpMethod};
use crate::ConnectorError;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertNote;

type Res<T> = Result<T, ConnectorError>;
type Tx<'a> = &'a dyn HttpJsonTransport;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ElasticUser {
    pub username: String,
    pub full_name: String,
    pub email: String,
    pub roles: Vec<String>,
}

pub fn parse_elastic_assignee(s: &Value) -> String {
    let arr = s
        .pointer("/kibana/alert/workflow_assignee_ids")
        .or_else(|| s.get("kibana.alert.workflow_assignee_ids"))
        .and_then(Value::as_array);
    if let Some(items) = arr {
        for item in items {
            if let Some(val) = item.as_str().map(str::trim).filter(|v| !v.is_empty()) {
                return redact_secrets(val);
            }
        }
    }
    String::new()
}

pub fn parse_kibana_case_comment(row: &Value) -> Option<AlertNote> {
    let raw = row
        .get("comment")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let author = row
        .pointer("/created_by/username")
        .or_else(|| row.pointer("/created_by/full_name"))
        .or_else(|| row.pointer("/created_by/email"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    Some(AlertNote {
        id: row
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string(),
        text: redact_secrets(raw),
        title: String::new(),
        author: redact_secrets(author),
        created_at: row
            .get("created_at")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string(),
        source: "elastic_security".into(),
        kind: "comment".into(),
    })
}

impl ElasticSecurityConnector {
    pub async fn get_current_user(&self) -> Res<ElasticUser> {
        self.get_current_user_with_transport(&self.transport())
            .await
    }

    pub async fn get_current_user_with_transport(&self, tx: Tx<'_>) -> Res<ElasticUser> {
        let kbn = self.kibana_prefix()?;
        let body = self
            .send(
                tx,
                HttpMethod::Get,
                format!("{kbn}/api/security/v1/me"),
                true,
                None,
            )
            .await?;
        let roles = body
            .get("roles")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        Ok(ElasticUser {
            username: redact_secrets(
                body.get("username")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim(),
            ),
            full_name: redact_secrets(
                body.get("full_name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim(),
            ),
            email: redact_secrets(
                body.get("email")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim(),
            ),
            roles,
        })
    }

    async fn find_alert_case_ids(&self, clean_id: &str, tx: Tx<'_>) -> Res<Vec<String>> {
        let kbn = self.kibana_prefix()?;
        let enc_id = validate_and_encode_path_segment(clean_id)?;
        let alert_tag = format!("alert:{clean_id}");
        let url = format!("{kbn}/api/cases/_find?tags=soclens&tags=alert%3A{enc_id}&perPage=20");
        let resp = self.send(tx, HttpMethod::Get, url, true, None).await?;
        let cases = resp
            .get("cases")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        let mut ids = Vec::new();
        for c in cases {
            let has_tag = c
                .get("tags")
                .and_then(Value::as_array)
                .map(|t| t.iter().any(|v| v.as_str() == Some(alert_tag.as_str())))
                .unwrap_or(false);
            if has_tag {
                if let Some(cid) = c.get("id").and_then(Value::as_str).map(str::trim) {
                    if !cid.is_empty() {
                        ids.push(cid.to_string());
                    }
                }
            }
        }
        Ok(ids)
    }

    pub async fn list_alert_notes(&self, alert_id: &str) -> Res<Vec<AlertNote>> {
        self.list_alert_notes_with_transport(alert_id, &self.transport())
            .await
    }

    pub async fn list_alert_notes_with_transport(
        &self,
        alert_id: &str,
        tx: Tx<'_>,
    ) -> Res<Vec<AlertNote>> {
        let clean_id = alert_id.trim();
        let _ = validate_and_encode_path_segment(clean_id)?;
        let kbn = self.kibana_prefix()?;
        let case_ids = self.find_alert_case_ids(clean_id, tx).await?;
        let mut notes = Vec::new();
        for cid in case_ids {
            let enc_cid = validate_and_encode_path_segment(&cid)?;
            let url = format!("{kbn}/api/cases/{enc_cid}/comments");
            if let Ok(resp) = self.send(tx, HttpMethod::Get, url, true, None).await {
                if let Some(arr) = resp.as_array() {
                    notes.extend(arr.iter().filter_map(parse_kibana_case_comment));
                }
            }
        }
        Ok(normalize_and_dedupe_notes(notes))
    }

    pub async fn add_alert_note(&self, alert_id: &str, text: &str) -> Res<AlertNote> {
        self.add_alert_note_with_transport(alert_id, text, &self.transport())
            .await
    }

    pub async fn add_alert_note_with_transport(
        &self,
        alert_id: &str,
        text: &str,
        tx: Tx<'_>,
    ) -> Res<AlertNote> {
        let clean_id = alert_id.trim();
        let _ = validate_and_encode_path_segment(clean_id)?;
        let clean = self.scrub(&validate_alert_note_text(text)?);
        let kbn = self.kibana_prefix()?;
        let case_id = match self
            .find_alert_case_ids(clean_id, tx)
            .await?
            .into_iter()
            .next()
        {
            Some(existing) => existing,
            None => {
                // Elastic 8.17 Basic: MUST omit `assignees` when creating a case (403 Platinum-only).
                let create_body = json!({
                    "title": format!("SOCLens Alert {clean_id}"),
                    "description": format!("SOCLens analyst notes for Elastic Security alert {clean_id}"),
                    "tags": ["soclens", format!("alert:{clean_id}")],
                    "owner": "securitySolution",
                    "connector": {
                        "id": "none",
                        "name": "none",
                        "type": ".none",
                        "fields": null
                    },
                    "settings": { "syncAlerts": false }
                });
                let created = self
                    .send(
                        tx,
                        HttpMethod::Post,
                        format!("{kbn}/api/cases"),
                        true,
                        Some(create_body),
                    )
                    .await?;
                created
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .ok_or_else(|| ConnectorError::Upstream {
                        status: 502,
                        detail: "Elastic Kibana POST /api/cases did not return case id.".into(),
                    })?
            }
        };
        let enc_cid = validate_and_encode_path_segment(&case_id)?;
        let comment_body = json!({
            "type": "user",
            "comment": clean,
            "owner": "securitySolution"
        });
        let resp = self
            .send(
                tx,
                HttpMethod::Post,
                format!("{kbn}/api/cases/{enc_cid}/comments"),
                true,
                Some(comment_body),
            )
            .await?;
        Ok(
            parse_kibana_case_comment(&resp).unwrap_or_else(|| AlertNote {
                id: resp
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string(),
                text: clean,
                title: String::new(),
                author: String::new(),
                created_at: Utc::now().to_rfc3339(),
                source: "elastic_security".into(),
                kind: "comment".into(),
            }),
        )
    }

    pub async fn assign_alert_owner(
        &self,
        alert_id: &str,
        alert_index: Option<&str>,
        owner: &str,
    ) -> Res<CloseoutWritebackResult> {
        self.assign_alert_owner_with_transport(alert_id, alert_index, owner, &self.transport())
            .await
    }

    pub async fn assign_alert_owner_with_transport(
        &self,
        alert_id: &str,
        alert_index: Option<&str>,
        owner: &str,
        tx: Tx<'_>,
    ) -> Res<CloseoutWritebackResult> {
        let clean_id = alert_id.trim();
        let _ = validate_and_encode_path_segment(clean_id)?;
        let clean_owner = validate_splunk_owner(owner)?;
        let kbn = self.kibana_prefix()?;
        let index = alert_index
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(".alerts-security.alerts-default");
        let body = json!({
            "ids": [clean_id],
            "assignees": {
                "add": [clean_owner],
                "remove": []
            },
            "index": index
        });
        self.send(
            tx,
            HttpMethod::Post,
            format!("{kbn}/api/detection_engine/signals/assignees"),
            true,
            Some(body),
        )
        .await?;
        Ok(CloseoutWritebackResult {
            synced: true,
            message: self.scrub(&format!(
                "Assigned Elastic Security alert {clean_id} to '{clean_owner}'."
            )),
            upstream_action: format!("elastic_assign({clean_owner})"),
        })
    }
}
