//! Elastic Security / Kibana 8.17 Basic user, case-based notes, and signal assignee helpers.

use crate::elastic_security::ElasticSecurityConnector;
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::provider::CloseoutWritebackResult;
use crate::splunk::normalize_and_dedupe_notes;
use crate::splunk::notes::validate_alert_note_text;
use crate::splunk::validate_splunk_owner;
use crate::transport::{HttpJsonTransport, HttpMethod};
use crate::user_directory::{normalize_and_dedup_users, IntegrationUserOption};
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
    #[serde(default)]
    pub profile_uid: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElasticAssigneeState {
    Missing,
    Unassigned,
    Assigned(String),
}

pub fn parse_elastic_assignee_state(s: &Value) -> ElasticAssigneeState {
    let arr = s
        .pointer("/kibana/alert/workflow_assignee_ids")
        .or_else(|| s.get("kibana.alert.workflow_assignee_ids"))
        .or_else(|| s.get("workflow_assignee_ids"))
        .and_then(Value::as_array);
    let Some(items) = arr else {
        return ElasticAssigneeState::Missing;
    };
    for item in items {
        if let Some(val) = item.as_str().map(str::trim).filter(|v| !v.is_empty()) {
            return ElasticAssigneeState::Assigned(redact_secrets(val));
        }
    }
    ElasticAssigneeState::Unassigned
}

pub fn parse_elastic_assignee(s: &Value) -> String {
    match parse_elastic_assignee_state(s) {
        ElasticAssigneeState::Assigned(v) => v,
        ElasticAssigneeState::Missing | ElasticAssigneeState::Unassigned => String::new(),
    }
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
            profile_uid: body
                .get("profile_uid")
                .or_else(|| body.get("uid"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string(),
        })
    }

    async fn find_alert_case_ids(&self, clean_id: &str, tx: Tx<'_>) -> Res<Vec<String>> {
        let kbn = self.kibana_prefix()?;
        let enc_id = validate_and_encode_path_segment(clean_id)?;
        let alert_tag = format!("alert:{clean_id}");
        let mut ids = Vec::new();
        let per_page: u64 = 50;
        let max_pages: u64 = 20;
        for page in 1..=max_pages {
            let url = format!(
                "{kbn}/api/cases/_find?tags=alert%3A{enc_id}&perPage={per_page}&page={page}"
            );
            let resp = self.send(tx, HttpMethod::Get, url, true, None).await?;
            let cases = resp
                .get("cases")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            if cases.is_empty() {
                break;
            }
            for c in cases {
                let has_tag = c
                    .get("tags")
                    .and_then(Value::as_array)
                    .map(|t| t.iter().any(|v| v.as_str() == Some(alert_tag.as_str())))
                    .unwrap_or(false);
                if has_tag {
                    if let Some(cid) = c.get("id").and_then(Value::as_str).map(str::trim) {
                        if !cid.is_empty() && !ids.iter().any(|x| x == cid) {
                            ids.push(cid.to_string());
                        }
                    }
                }
            }
            let total = resp.get("total").and_then(Value::as_u64);
            let resp_per_page = resp
                .get("per_page")
                .and_then(Value::as_u64)
                .unwrap_or(per_page)
                .max(1);
            if let Some(t) = total {
                if page * resp_per_page >= t {
                    break;
                }
            } else if (cases.len() as u64) < per_page {
                break;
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
        let extracted = parse_kibana_case_comment(&resp).or_else(|| {
            let comments = resp.get("comments").and_then(Value::as_array)?;
            comments
                .iter()
                .rev()
                .filter_map(parse_kibana_case_comment)
                .find(|note| note.text == clean)
                .or_else(|| comments.last().and_then(parse_kibana_case_comment))
        });
        Ok(extracted.unwrap_or_else(|| AlertNote {
            id: String::new(),
            text: clean,
            title: String::new(),
            author: String::new(),
            created_at: Utc::now().to_rfc3339(),
            source: "elastic_security".into(),
            kind: "comment".into(),
        }))
    }

    async fn resolve_profile_uid(&self, clean_owner: &str, tx: Tx<'_>) -> Res<String> {
        if clean_owner.starts_with("u_") && clean_owner.len() > 16 {
            return Ok(clean_owner.to_string());
        }
        if let Ok(me) = self.get_current_user_with_transport(tx).await {
            if !me.profile_uid.is_empty()
                && (me.username.eq_ignore_ascii_case(clean_owner)
                    || me.email.eq_ignore_ascii_case(clean_owner)
                    || me.profile_uid == clean_owner)
            {
                return Ok(me.profile_uid);
            }
        }
        let kbn = self.kibana_prefix()?;
        let suggest_body = json!({ "name": clean_owner, "size": 10 });
        if let Ok(resp) = self
            .send(
                tx,
                HttpMethod::Post,
                format!("{kbn}/internal/security/profiles/_suggest"),
                true,
                Some(suggest_body),
            )
            .await
        {
            if let Some(profiles) = resp.get("profiles").and_then(Value::as_array) {
                for prof in profiles {
                    let uid = prof.get("uid").and_then(Value::as_str).unwrap_or("").trim();
                    let uname = prof
                        .pointer("/user/username")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    let email = prof
                        .pointer("/user/email")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if !uid.is_empty()
                        && (uname.eq_ignore_ascii_case(clean_owner)
                            || email.eq_ignore_ascii_case(clean_owner)
                            || uid == clean_owner)
                    {
                        return Ok(uid.to_string());
                    }
                }
                return Err(ConnectorError::Upstream {
                    status: 404,
                    detail: self.scrub(&format!("Elastic user profile '{clean_owner}' not found.")),
                });
            }
        }
        Ok(clean_owner.to_string())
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
        let profile_uid = self.resolve_profile_uid(&clean_owner, tx).await?;
        let kbn = self.kibana_prefix()?;
        let index = alert_index
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(".alerts-security.alerts-default");
        let body = json!({
            "ids": [clean_id],
            "assignees": {
                "add": [profile_uid],
                "remove": []
            },
            "index": index
        });
        let res = self
            .send(
                tx,
                HttpMethod::Post,
                format!("{kbn}/api/detection_engine/signals/assignees"),
                true,
                Some(body),
            )
            .await?;
        let updated = res.get("updated").and_then(Value::as_u64).unwrap_or(0);
        let fails = res
            .get("failures")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        if fails > 0 && updated == 0 {
            return Err(ConnectorError::Upstream {
                status: 409,
                detail: self.scrub(&format!(
                    "Elastic signal assignee update had {fails} failure(s)."
                )),
            });
        }
        let synced = updated > 0 && fails == 0;
        Ok(CloseoutWritebackResult {
            synced,
            message: self.scrub(&format!(
                "Elastic Security assignee update for {clean_id} ('{clean_owner}'): updated={updated}, failures={fails}."
            )),
            upstream_action: format!("elastic_assign({clean_owner})"),
        })
    }

    pub async fn list_users(&self) -> Res<Vec<IntegrationUserOption>> {
        self.list_users_with_transport(&self.transport()).await
    }

    pub async fn list_users_with_transport(&self, tx: Tx<'_>) -> Res<Vec<IntegrationUserOption>> {
        let es_raw = self.config.es_url.trim().trim_end_matches('/');
        if !es_raw.is_empty() {
            let parsed = validate_outbound_url(es_raw)?;
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err(ConnectorError::GuardBlocked(
                    "URL embeds credentials.".into(),
                ));
            }
            match self
                .send(
                    tx,
                    HttpMethod::Get,
                    format!("{es_raw}/_security/user"),
                    false,
                    None,
                )
                .await
            {
                Ok(body) => {
                    let users = body
                        .as_object()
                        .into_iter()
                        .flat_map(|m| m.iter())
                        .filter(|(_, v)| v.get("enabled").and_then(Value::as_bool) != Some(false))
                        .map(|(k, v)| {
                            let uname = v
                                .get("username")
                                .and_then(Value::as_str)
                                .unwrap_or(k)
                                .trim();
                            let full = v
                                .get("full_name")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .trim();
                            let email = v.get("email").and_then(Value::as_str).unwrap_or("").trim();
                            IntegrationUserOption {
                                id: uname.to_string(),
                                username: uname.to_string(),
                                display_name: if full.is_empty() { uname } else { full }
                                    .to_string(),
                                email: (!email.is_empty()).then(|| email.to_string()),
                                source: "elastic_security".into(),
                            }
                        })
                        .collect();
                    return Ok(normalize_and_dedup_users(users, 500));
                }
                Err(ConnectorError::Upstream {
                    status: 401 | 403, ..
                }) => {}
                Err(e) => return Err(e),
            }
        }
        let me = self.get_current_user_with_transport(tx).await?;
        let uname = me.username;
        let display_name = if me.full_name.is_empty() {
            uname.clone()
        } else {
            me.full_name
        };
        Ok(normalize_and_dedup_users(
            vec![IntegrationUserOption {
                id: uname.clone(),
                username: uname,
                display_name,
                email: (!me.email.is_empty()).then_some(me.email),
                source: "elastic_security".into(),
            }],
            500,
        ))
    }
}
