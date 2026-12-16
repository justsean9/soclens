//! DFIR-IRIS users, alert notes/comments, and owner assignment helpers.

use crate::dfir_iris::DfirIrisConnector;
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
pub struct IrisUser {
    pub user_id: u64,
    pub user_uuid: String,
    pub user_name: String,
    pub user_login: String,
    pub user_email: String,
    pub user_active: bool,
}

fn s_field(v: &Value, ptr: &str) -> String {
    match v.pointer(ptr) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

pub fn parse_iris_comment(row: &Value) -> Option<AlertNote> {
    let raw_text = s_field(row, "/comment_text");
    if raw_text.is_empty() {
        return None;
    }
    let author = ["/user/user_login", "/user/user_name", "/user/user_email"]
        .iter()
        .map(|p| s_field(row, p))
        .find(|s| !s.is_empty())
        .unwrap_or_default();
    Some(AlertNote {
        id: s_field(row, "/comment_id"),
        text: redact_secrets(&raw_text),
        title: String::new(),
        author: redact_secrets(&author),
        created_at: s_field(row, "/comment_date"),
        source: "dfir_iris".into(),
        kind: "comment".into(),
    })
}

pub fn parse_iris_alert_notes(row: &Value) -> Vec<AlertNote> {
    let mut notes = Vec::new();
    if let Some(arr) = row.get("comments").and_then(Value::as_array) {
        notes.extend(arr.iter().filter_map(parse_iris_comment));
    }
    let alert_note = s_field(row, "/alert_note");
    if !alert_note.is_empty() {
        let id = s_field(row, "/alert_id");
        notes.push(AlertNote {
            id: if id.is_empty() {
                "iris_alert_note".into()
            } else {
                format!("iris_alert_note_{id}")
            },
            text: redact_secrets(&alert_note),
            title: "Alert Note".into(),
            author: String::new(),
            created_at: s_field(row, "/alert_creation_time"),
            source: "dfir_iris".into(),
            kind: "alert_note".into(),
        });
    }
    normalize_and_dedupe_notes(notes)
}

pub fn parse_iris_assignee(row: &Value) -> String {
    let candidate = [
        "/owner/user_login",
        "/owner/user_name",
        "/owner/user_email",
        "/alert_owner/user_login",
        "/alert_owner/user_name",
        "/alert_owner_id",
    ]
    .iter()
    .map(|p| s_field(row, p))
    .find(|s| !s.is_empty() && s != "0")
    .unwrap_or_default();
    redact_secrets(&candidate)
}

impl DfirIrisConnector {
    pub async fn list_users(&self) -> Res<Vec<IrisUser>> {
        self.list_users_with_transport(&self.transport()).await
    }

    pub async fn list_users_with_transport(&self, tx: Tx<'_>) -> Res<Vec<IrisUser>> {
        let resp = self
            .send_raw(tx, HttpMethod::Get, "/manage/users/list", None)
            .await?;
        let json = resp.json()?;
        let rows = json
            .get("data")
            .and_then(Value::as_array)
            .or_else(|| json.as_array())
            .map_or(&[][..], Vec::as_slice);
        let mut users = Vec::new();
        for u in rows {
            let Some(user_id) = u.get("user_id").and_then(Value::as_u64) else {
                continue;
            };
            let active = u
                .get("user_active")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let is_svc = u
                .get("user_is_service_account")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !active || is_svc {
                continue;
            }
            users.push(IrisUser {
                user_id,
                user_uuid: s_field(u, "/user_uuid"),
                user_name: redact_secrets(&s_field(u, "/user_name")),
                user_login: redact_secrets(&s_field(u, "/user_login")),
                user_email: redact_secrets(&s_field(u, "/user_email")),
                user_active: active,
            });
        }
        Ok(users)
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
        let enc = validate_and_encode_path_segment(alert_id)?;
        let mut notes = Vec::new();
        let comments_resp = self
            .send_raw(
                tx,
                HttpMethod::Get,
                &format!("/alerts/{enc}/comments/list"),
                None,
            )
            .await?;
        let comments_json = comments_resp.json()?;
        if let Some(arr) = comments_json.get("data").and_then(Value::as_array) {
            notes.extend(arr.iter().filter_map(parse_iris_comment));
        }

        if let Ok(alert_resp) = self
            .send_raw(tx, HttpMethod::Get, &format!("/alerts/{enc}"), None)
            .await
        {
            if let Ok(alert_json) = alert_resp.json() {
                let data = alert_json.get("data").unwrap_or(&alert_json);
                notes.extend(parse_iris_alert_notes(data));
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
        let enc = validate_and_encode_path_segment(alert_id)?;
        let clean = self.scrub(&validate_alert_note_text(text)?);
        let resp = self
            .send_raw(
                tx,
                HttpMethod::Post,
                &format!("/alerts/{enc}/comments/add"),
                Some(json!({ "comment_text": clean })),
            )
            .await?;
        let json = resp.json()?;
        let data = json.get("data").unwrap_or(&json);
        Ok(parse_iris_comment(data).unwrap_or_else(|| AlertNote {
            id: s_field(data, "/comment_id"),
            text: clean,
            title: String::new(),
            author: String::new(),
            created_at: Utc::now().to_rfc3339(),
            source: "dfir_iris".into(),
            kind: "comment".into(),
        }))
    }

    pub async fn assign_alert_owner(
        &self,
        alert_id: &str,
        owner: &str,
    ) -> Res<CloseoutWritebackResult> {
        self.assign_alert_owner_with_transport(alert_id, owner, &self.transport())
            .await
    }

    pub async fn assign_alert_owner_with_transport(
        &self,
        alert_id: &str,
        owner: &str,
        tx: Tx<'_>,
    ) -> Res<CloseoutWritebackResult> {
        let enc = validate_and_encode_path_segment(alert_id)?;
        let clean_owner = validate_splunk_owner(owner)?;
        let owner_id = if let Ok(id) = clean_owner.parse::<u64>() {
            id
        } else {
            let users = self.list_users_with_transport(tx).await?;
            users
                .into_iter()
                .find(|u| {
                    u.user_login.eq_ignore_ascii_case(&clean_owner)
                        || u.user_email.eq_ignore_ascii_case(&clean_owner)
                        || u.user_name.eq_ignore_ascii_case(&clean_owner)
                })
                .map(|u| u.user_id)
                .ok_or_else(|| ConnectorError::Upstream {
                    status: 404,
                    detail: redact_secrets(&format!("DFIR-IRIS user '{clean_owner}' not found.")),
                })?
        };
        self.send_raw(
            tx,
            HttpMethod::Post,
            &format!("/alerts/update/{enc}"),
            Some(json!({ "alert_owner_id": owner_id })),
        )
        .await?;
        Ok(CloseoutWritebackResult {
            synced: true,
            message: self.scrub(&format!(
                "Assigned DFIR-IRIS alert {enc} to '{clean_owner}' (id={owner_id})."
            )),
            upstream_action: format!("iris_assign({clean_owner})"),
        })
    }
}
