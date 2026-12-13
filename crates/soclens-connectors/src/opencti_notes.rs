//! OpenCTI 6.5.10 users, STIX object notes, and `object-assignee` relation helpers.

use crate::email_util::json_str_at;
use crate::http_client::validate_and_encode_path_segment;
use crate::opencti::OpenCtiConnector;
use crate::provider::CloseoutWritebackResult;
use crate::splunk::normalize_and_dedupe_notes;
use crate::splunk::notes::validate_alert_note_text;
use crate::splunk::validate_splunk_owner;
use crate::transport::HttpJsonTransport;
use crate::ConnectorError;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertNote;
use uuid::Uuid;

const Q_USERS: &str =
    "query GetOpenCTIUsers($first: Int, $after: ID, $search: String) { users(first: $first, after: $after, search: $search) { edges { node { id name user_email } } pageInfo { hasNextPage endCursor } } }";
const Q_OBJECT_NOTES: &str = "query ObjectNotes($id: String!) { stixCoreObject(id: $id) { notes(first: 50) { edges { node { id attribute_abstract content created createdBy { id name } } } } } }";
const Q_OBJECT_ASSIGNEES: &str =
    "query ObjectAssignees($id: String!) { stixCoreObject(id: $id) { objectAssignee { id } } }";
const M_NOTE_ADD_FULL: &str = "mutation AddNote($input: NoteAddInput!) { noteAdd(input: $input) { id standard_id attribute_abstract content created createdBy { id name } } }";
const M_ASSIGN_OWNER: &str = "mutation AssignObjectOwner($id: ID!, $input: StixRefRelationshipAddInput!) { stixCoreObjectEdit(id: $id) { relationAdd(input: $input) { id relationship_type } } }";
const M_REMOVE_OWNER: &str = "mutation RemoveObjectOwner($id: ID!, $toId: StixRef!, $relationship_type: String!) { stixCoreObjectEdit(id: $id) { relationDelete(toId: $toId, relationship_type: $relationship_type) { id } } }";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenCtiUser {
    pub id: String,
    pub name: String,
    pub user_email: String,
}

pub fn parse_opencti_note_node(node: &Value) -> Option<AlertNote> {
    let raw_content = json_str_at(node, &["/content"]);
    if raw_content.is_empty() {
        return None;
    }
    let author = json_str_at(node, &["/createdBy/name", "/createdBy/id"]);
    Some(AlertNote {
        id: json_str_at(node, &["/id", "/standard_id"]),
        text: redact_secrets(&raw_content),
        title: redact_secrets(&json_str_at(node, &["/attribute_abstract"])),
        author: redact_secrets(&author),
        created_at: json_str_at(node, &["/created"]),
        source: "opencti".into(),
        kind: "note".into(),
    })
}

pub fn parse_opencti_notes_from_object(obj: &Value) -> Vec<AlertNote> {
    let notes: Vec<AlertNote> = obj
        .pointer("/notes/edges")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|edge| edge.get("node").and_then(parse_opencti_note_node))
        .collect();
    normalize_and_dedupe_notes(notes)
}

pub fn parse_opencti_assignee(node: &Value) -> String {
    if let Some(arr) = node.get("objectAssignee").and_then(Value::as_array) {
        for entry in arr {
            let name = json_str_at(entry, &["/name", "/id"]);
            if !name.is_empty() {
                return redact_secrets(&name);
            }
        }
    }
    redact_secrets(&json_str_at(
        node,
        &["/objectAssignee/name", "/objectAssignee/id"],
    ))
}

impl OpenCtiConnector {
    pub async fn list_users(&self) -> Result<Vec<OpenCtiUser>, ConnectorError> {
        self.list_users_with_transport(&self.transport()).await
    }

    pub async fn list_users_with_transport(
        &self,
        transport: &dyn HttpJsonTransport,
    ) -> Result<Vec<OpenCtiUser>, ConnectorError> {
        self.query_users_paginated(None, transport).await
    }

    async fn query_users_paginated(
        &self,
        search: Option<&str>,
        transport: &dyn HttpJsonTransport,
    ) -> Result<Vec<OpenCtiUser>, ConnectorError> {
        let mut users = Vec::new();
        let mut after: Option<String> = None;
        let max_pages = 20;
        for _ in 0..max_pages {
            let vars = json!({
                "first": 100,
                "after": after,
                "search": search,
            });
            let body = self.graphql_post(Q_USERS, vars, transport).await?;
            let edges = body
                .pointer("/data/users/edges")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            for edge in edges {
                let Some(node) = edge.get("node") else {
                    continue;
                };
                let id = json_str_at(node, &["/id"]);
                if id.is_empty() {
                    continue;
                }
                users.push(OpenCtiUser {
                    id,
                    name: redact_secrets(&json_str_at(node, &["/name"])),
                    user_email: redact_secrets(&json_str_at(node, &["/user_email"])),
                });
            }
            let has_next = body
                .pointer("/data/users/pageInfo/hasNextPage")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let end_cursor = body
                .pointer("/data/users/pageInfo/endCursor")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if !has_next || end_cursor.is_none() || end_cursor == after {
                break;
            }
            after = end_cursor;
        }
        Ok(users)
    }

    pub async fn list_object_notes(
        &self,
        object_id: &str,
    ) -> Result<Vec<AlertNote>, ConnectorError> {
        self.list_object_notes_with_transport(object_id, &self.transport())
            .await
    }

    pub async fn list_object_notes_with_transport(
        &self,
        object_id: &str,
        transport: &dyn HttpJsonTransport,
    ) -> Result<Vec<AlertNote>, ConnectorError> {
        let clean_id = validate_and_encode_path_segment(object_id)?;
        let body = self
            .graphql_post(Q_OBJECT_NOTES, json!({ "id": clean_id }), transport)
            .await?;
        let obj = body.pointer("/data/stixCoreObject").unwrap_or(&Value::Null);
        Ok(parse_opencti_notes_from_object(obj))
    }

    pub async fn add_alert_note(
        &self,
        object_id: &str,
        text: &str,
    ) -> Result<AlertNote, ConnectorError> {
        self.add_alert_note_with_transport(object_id, text, &self.transport())
            .await
    }

    pub async fn add_alert_note_with_transport(
        &self,
        object_id: &str,
        text: &str,
        transport: &dyn HttpJsonTransport,
    ) -> Result<AlertNote, ConnectorError> {
        let clean_id = validate_and_encode_path_segment(object_id)?;
        let clean_note = validate_alert_note_text(text)?;
        let vars = json!({
            "input": {
                "content": clean_note,
                "objects": [clean_id],
            }
        });
        let body = self.graphql_post(M_NOTE_ADD_FULL, vars, transport).await?;
        let node = body.pointer("/data/noteAdd").unwrap_or(&Value::Null);
        Ok(parse_opencti_note_node(node).unwrap_or_else(|| AlertNote {
            id: json_str_at(node, &["/id", "/standard_id"]),
            text: clean_note,
            title: String::new(),
            author: String::new(),
            created_at: Utc::now().to_rfc3339(),
            source: "opencti".into(),
            kind: "note".into(),
        }))
    }

    pub async fn assign_object_owner(
        &self,
        object_id: &str,
        owner: &str,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        self.assign_object_owner_with_transport(object_id, owner, &self.transport())
            .await
    }

    pub async fn assign_object_owner_with_transport(
        &self,
        object_id: &str,
        owner: &str,
        transport: &dyn HttpJsonTransport,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        let clean_id = validate_and_encode_path_segment(object_id)?;
        let clean_owner = validate_splunk_owner(owner)?;
        let user_id = if Uuid::parse_str(&clean_owner).is_ok() {
            clean_owner.clone()
        } else {
            let mut users = self
                .query_users_paginated(Some(&clean_owner), transport)
                .await?;
            let find_match = |list: &[OpenCtiUser]| {
                list.iter()
                    .find(|u| {
                        u.name.eq_ignore_ascii_case(&clean_owner)
                            || u.user_email.eq_ignore_ascii_case(&clean_owner)
                            || u.id.eq_ignore_ascii_case(&clean_owner)
                    })
                    .map(|u| u.id.clone())
            };
            let matched = find_match(&users);
            if let Some(uid) = matched {
                uid
            } else {
                users = self.query_users_paginated(None, transport).await?;
                find_match(&users).ok_or_else(|| ConnectorError::Upstream {
                    status: 404,
                    detail: redact_secrets(&format!("OpenCTI user '{clean_owner}' not found.")),
                })?
            }
        };
        if let Ok(existing_body) = self
            .graphql_post(Q_OBJECT_ASSIGNEES, json!({ "id": clean_id }), transport)
            .await
        {
            if let Some(arr) = existing_body
                .pointer("/data/stixCoreObject/objectAssignee")
                .and_then(Value::as_array)
            {
                for entry in arr {
                    let old_id = json_str_at(entry, &["/id"]);
                    if !old_id.is_empty() && old_id != user_id {
                        let del_vars = json!({
                            "id": clean_id,
                            "toId": old_id,
                            "relationship_type": "object-assignee"
                        });
                        self.graphql_post(M_REMOVE_OWNER, del_vars, transport)
                            .await?;
                    }
                }
            }
        }
        let vars = json!({
            "id": clean_id,
            "input": {
                "toId": user_id,
                "relationship_type": "object-assignee"
            }
        });
        self.graphql_post(M_ASSIGN_OWNER, vars, transport).await?;
        Ok(CloseoutWritebackResult {
            synced: true,
            message: redact_secrets(&format!(
                "Assigned OpenCTI object {clean_id} to '{clean_owner}'."
            )),
            upstream_action: format!("opencti_assign({clean_owner})"),
        })
    }
}
