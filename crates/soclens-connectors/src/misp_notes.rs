//! MISP current user, event comment attributes, and `soclens:assignee:<owner>` tag helpers.

use crate::http_client::validate_and_encode_path_segment;
use crate::misp::MispConnector;
use crate::provider::CloseoutWritebackResult;
use crate::splunk::normalize_and_dedupe_notes;
use crate::splunk::notes::validate_alert_note_text;
use crate::splunk::validate_splunk_owner;
use crate::transport::{HttpJsonTransport, TransportBody, TransportRequest};
use crate::user_directory::{normalize_and_dedup_users, IntegrationUserOption};
use crate::ConnectorError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertNote;

const ASSIGNEE_TAG_PREFIX: &str = "soclens:assignee:";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MispUser {
    pub id: String,
    pub email: String,
    pub org_id: String,
    pub role_name: String,
}

fn s_at(v: &Value, ptr: &str) -> String {
    match v.pointer(ptr) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn epoch_to_rfc3339(raw: &str) -> String {
    raw.trim()
        .parse::<i64>()
        .ok()
        .and_then(|s| DateTime::from_timestamp(s, 0))
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_default()
}

pub fn parse_misp_comment_attr(attr: &Value) -> Option<AlertNote> {
    let attr_type = s_at(attr, "/type");
    if !attr_type.eq_ignore_ascii_case("comment") {
        return None;
    }
    let val = s_at(attr, "/value");
    if val.is_empty() {
        return None;
    }
    Some(AlertNote {
        id: s_at(attr, "/id"),
        text: redact_secrets(&val),
        title: String::new(),
        author: redact_secrets(&s_at(attr, "/comment")),
        created_at: epoch_to_rfc3339(&s_at(attr, "/timestamp")),
        source: "misp".into(),
        kind: "comment".into(),
    })
}

pub fn parse_misp_event_notes(ev: &Value) -> Vec<AlertNote> {
    let notes: Vec<AlertNote> = ev
        .get("Attribute")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(parse_misp_comment_attr)
        .collect();
    normalize_and_dedupe_notes(notes)
}

pub fn parse_misp_event_assignee(ev: &Value) -> String {
    let mut found = String::new();
    for tag in ev
        .get("Tag")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = s_at(tag, "/name");
        if let Some(owner) = name.strip_prefix(ASSIGNEE_TAG_PREFIX) {
            let trimmed = owner.trim();
            if !trimmed.is_empty() {
                found = redact_secrets(trimmed);
            }
        }
    }
    found
}

impl MispConnector {
    pub async fn get_current_user(&self) -> Result<MispUser, ConnectorError> {
        self.get_current_user_with_transport(&self.transport())
            .await
    }

    pub async fn get_current_user_with_transport(
        &self,
        tx: &dyn HttpJsonTransport,
    ) -> Result<MispUser, ConnectorError> {
        let (base, key) = self.base_and_raw_key()?;
        let req = TransportRequest::get(format!("{base}/users/view/me"))
            .header("Authorization", key)
            .header("Accept", "application/json");
        let body = self.exec_json(tx, req).await?;
        let user = body.get("User").unwrap_or(&body);
        Ok(MispUser {
            id: s_at(user, "/id"),
            email: redact_secrets(&s_at(user, "/email")),
            org_id: s_at(user, "/org_id"),
            role_name: redact_secrets(&s_at(&body, "/Role/name")),
        })
    }

    pub async fn list_event_notes(&self, event_id: &str) -> Result<Vec<AlertNote>, ConnectorError> {
        self.list_event_notes_with_transport(event_id, &self.transport())
            .await
    }

    pub async fn list_event_notes_with_transport(
        &self,
        event_id: &str,
        tx: &dyn HttpJsonTransport,
    ) -> Result<Vec<AlertNote>, ConnectorError> {
        let (base, key) = self.base_and_raw_key()?;
        let enc = validate_and_encode_path_segment(event_id)?;
        let req = TransportRequest::get(format!("{base}/events/view/{enc}"))
            .header("Authorization", key)
            .header("Accept", "application/json");
        let body = self.exec_json(tx, req).await?;
        let ev = body.get("Event").unwrap_or(&body);
        Ok(parse_misp_event_notes(ev))
    }

    pub async fn add_event_note(
        &self,
        event_id: &str,
        text: &str,
    ) -> Result<AlertNote, ConnectorError> {
        self.add_event_note_with_transport(event_id, text, &self.transport())
            .await
    }

    pub async fn add_event_note_with_transport(
        &self,
        event_id: &str,
        text: &str,
        tx: &dyn HttpJsonTransport,
    ) -> Result<AlertNote, ConnectorError> {
        let (base, key) = self.base_and_raw_key()?;
        let enc = validate_and_encode_path_segment(event_id)?;
        let clean = self.scrub(&validate_alert_note_text(text)?);
        let mut req = TransportRequest::post(format!("{base}/attributes/add/{enc}"))
            .header("Authorization", key)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json");
        req.body = Some(TransportBody::Json(json!({
            "category": "Other",
            "type": "comment",
            "value": clean,
            "to_ids": false
        })));
        let body = self.exec_json(tx, req).await?;
        let attr = body.get("Attribute").unwrap_or(&body);
        Ok(parse_misp_comment_attr(attr).unwrap_or_else(|| AlertNote {
            id: s_at(attr, "/id"),
            text: clean,
            title: String::new(),
            author: String::new(),
            created_at: Utc::now().to_rfc3339(),
            source: "misp".into(),
            kind: "comment".into(),
        }))
    }

    pub async fn assign_event_owner(
        &self,
        event_id: &str,
        owner: &str,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        self.assign_event_owner_with_transport(event_id, owner, &self.transport())
            .await
    }

    pub async fn assign_event_owner_with_transport(
        &self,
        event_id: &str,
        owner: &str,
        tx: &dyn HttpJsonTransport,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        let (base, key) = self.base_and_raw_key()?;
        let clean_id = event_id.trim();
        let enc = validate_and_encode_path_segment(clean_id)?;
        let clean_owner = validate_splunk_owner(owner)?;
        let tag_name = format!("{ASSIGNEE_TAG_PREFIX}{clean_owner}");

        // Remove any prior managed `soclens:assignee:` tags while preserving unrelated tags.
        let view_req = TransportRequest::get(format!("{base}/events/view/{enc}"))
            .header("Authorization", key.clone())
            .header("Accept", "application/json");
        if let Ok(ev_body) = self.exec_json(tx, view_req).await {
            let ev = ev_body.get("Event").unwrap_or(&ev_body);
            for tag in ev
                .get("Tag")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let existing = s_at(tag, "/name");
                if existing.starts_with(ASSIGNEE_TAG_PREFIX) && existing != tag_name {
                    let mut rm_req = TransportRequest::post(format!("{base}/events/removeTag"))
                        .header("Authorization", key.clone())
                        .header("Accept", "application/json")
                        .header("Content-Type", "application/json");
                    rm_req.body = Some(TransportBody::Json(json!({
                        "event": clean_id,
                        "tag": existing
                    })));
                    let rm_resp = self.exec_json(tx, rm_req).await?;
                    if rm_resp.get("saved").and_then(Value::as_bool) == Some(false) {
                        let detail = rm_resp
                            .get("errors")
                            .or_else(|| rm_resp.get("message"))
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "MISP removeTag returned saved=false".into());
                        return Err(ConnectorError::Upstream {
                            status: 400,
                            detail: self.scrub(&format!(
                                "Failed to remove previous MISP assignee tag: {detail}"
                            )),
                        });
                    }
                }
            }
        }

        // Create tag first so MISP's /events/addTag does not reject an unseen tag.
        let mut tag_req = TransportRequest::post(format!("{base}/tags/add"))
            .header("Authorization", key.clone())
            .header("Accept", "application/json")
            .header("Content-Type", "application/json");
        tag_req.body = Some(TransportBody::Json(json!({
            "name": tag_name,
            "colour": "#3b82f6"
        })));
        let _ = self.exec_json(tx, tag_req).await;

        let mut add_req = TransportRequest::post(format!("{base}/events/addTag"))
            .header("Authorization", key)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json");
        add_req.body = Some(TransportBody::Json(json!({
            "event": clean_id,
            "tag": tag_name
        })));
        let add_resp = self.exec_json(tx, add_req).await?;
        if add_resp.get("saved").and_then(Value::as_bool) == Some(false) {
            let detail = add_resp
                .get("errors")
                .or_else(|| add_resp.get("message"))
                .or_else(|| add_resp.get("name"))
                .map(|v| v.to_string())
                .unwrap_or_else(|| "MISP addTag returned saved=false".into());
            return Err(ConnectorError::Upstream {
                status: 400,
                detail: self.scrub(&format!("MISP addTag failed: {detail}")),
            });
        }
        Ok(CloseoutWritebackResult {
            synced: true,
            message: self.scrub(&format!(
                "Assigned MISP event {clean_id} to '{clean_owner}' via tag."
            )),
            upstream_action: format!("misp_assign({clean_owner})"),
        })
    }

    pub async fn list_users(&self) -> Result<Vec<IntegrationUserOption>, ConnectorError> {
        self.list_users_with_transport(&self.transport()).await
    }

    pub async fn list_users_with_transport(
        &self,
        tx: &dyn HttpJsonTransport,
    ) -> Result<Vec<IntegrationUserOption>, ConnectorError> {
        let (base, key) = self.base_and_raw_key()?;
        let req = TransportRequest::get(format!("{base}/admin/users/index"))
            .header("Authorization", key)
            .header("Accept", "application/json");
        match self.exec_json(tx, req).await {
            Ok(body) => {
                let rows = body
                    .as_array()
                    .or_else(|| body.get("users").and_then(Value::as_array));
                let users = rows
                    .into_iter()
                    .flatten()
                    .map(|row| {
                        let u = row.get("User").unwrap_or(row);
                        let id_raw = s_at(u, "/id");
                        let email = self.scrub(&s_at(u, "/email"));
                        let id = if !email.is_empty() {
                            email.clone()
                        } else {
                            id_raw
                        };
                        let username = if !email.is_empty() {
                            email.clone()
                        } else {
                            id.clone()
                        };
                        IntegrationUserOption {
                            id,
                            username: username.clone(),
                            display_name: username,
                            email: (!email.is_empty()).then_some(email),
                            source: "misp".into(),
                        }
                    })
                    .collect();
                Ok(normalize_and_dedup_users(users, 500))
            }
            Err(ConnectorError::Upstream {
                status: 401 | 403, ..
            }) => {
                let me = self.get_current_user_with_transport(tx).await?;
                let id = if !me.email.is_empty() {
                    me.email.clone()
                } else {
                    me.id
                };
                let username = if !me.email.is_empty() {
                    me.email.clone()
                } else {
                    id.clone()
                };
                Ok(normalize_and_dedup_users(
                    vec![IntegrationUserOption {
                        id,
                        username: username.clone(),
                        display_name: username,
                        email: (!me.email.is_empty()).then_some(me.email),
                        source: "misp".into(),
                    }],
                    500,
                ))
            }
            Err(e) => Err(e),
        }
    }
}
