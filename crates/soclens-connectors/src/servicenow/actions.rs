//! Analyst-initiated ServiceNow ticket lifecycle operations:
//! state transitions, assignment, internal work notes vs customer-visible comments,
//! and attachment metadata listing.

use super::auth::ServiceNowConnector;
use super::models::ServiceNowAttachment;
use super::models_extended::{ServiceNowUpdateRecordRequest, ServiceNowUpdatedRecord};
use super::payloads::{build_update_record_payload, resolve_opt_table};
use super::query::{
    build_snow_record_url, result_array, snow_disp, snow_val, validate_servicenow_table,
    validate_snow_hex_sys_id,
};
use crate::transport::HttpJsonTransport;
use crate::ConnectorError;
use serde_json::Value;
use soclens_core::redaction::redact_secrets;

const ATTACHMENT_FIELDS: &str = "sys_id,file_name,table_name,table_sys_id,content_type,size_bytes";

impl ServiceNowConnector {
    pub async fn list_attachments_with(
        &self,
        tx: &dyn HttpJsonTransport,
        table_name: &str,
        table_sys_id: &str,
    ) -> Result<Vec<ServiceNowAttachment>, ConnectorError> {
        let table = validate_servicenow_table(table_name)?;
        let clean_id = validate_snow_hex_sys_id(table_sys_id)?;
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        let fq = format!("table_name={table}^table_sys_id={clean_id}^ORDERBYfile_name");
        let body = self
            .table_list(
                tx,
                &base,
                "sys_attachment",
                &auth,
                (&fq, ATTACHMENT_FIELDS, "50"),
            )
            .await?;
        Ok(result_array(&body)
            .iter()
            .map(|r| ServiceNowAttachment {
                sys_id: snow_val(r, "sys_id"),
                file_name: redact_secrets(&snow_disp(r, "file_name")),
                table_name: {
                    let t = snow_val(r, "table_name");
                    if t.is_empty() {
                        table.into()
                    } else {
                        t
                    }
                },
                table_sys_id: {
                    let id = snow_val(r, "table_sys_id");
                    if id.is_empty() {
                        clean_id.clone()
                    } else {
                        id
                    }
                },
                content_type: snow_val(r, "content_type"),
                size_bytes: snow_val(r, "size_bytes").parse::<u64>().unwrap_or(0),
            })
            .collect())
    }

    pub async fn update_record_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &ServiceNowUpdateRecordRequest,
    ) -> Result<ServiceNowUpdatedRecord, ConnectorError> {
        let base = self.config.validated_base_url()?;
        let portal_base = self.config.validated_portal_base_url()?;
        let table = resolve_opt_table(&self.config, req.table.as_deref())?;
        let encoded_id = validate_snow_hex_sys_id(&req.sys_id)?;
        let payload = build_update_record_payload(table, req)?;
        let auth = self.resolve_auth(tx, &base).await?;
        let body = self
            .table_patch(tx, &base, table, &encoded_id, &auth, payload)
            .await?;
        let res = body.get("result").unwrap_or(&Value::Null);
        let sys_id = {
            let s = snow_val(res, "sys_id");
            if s.is_empty() {
                encoded_id.clone()
            } else {
                s
            }
        };
        Ok(ServiceNowUpdatedRecord {
            url: build_snow_record_url(&portal_base, table, &sys_id),
            sys_id,
            number: redact_secrets(&snow_disp(res, "number")),
            table: table.into(),
            state: snow_val(res, "state"),
            state_label: snow_disp(res, "state"),
            assigned_to: redact_secrets(&snow_disp(res, "assigned_to")),
            assignment_group: redact_secrets(&snow_disp(res, "assignment_group")),
        })
    }

    pub async fn assign_record_with(
        &self,
        tx: &dyn HttpJsonTransport,
        table: Option<&str>,
        sys_id: &str,
        assigned_to: Option<&str>,
        assignment_group: Option<&str>,
    ) -> Result<ServiceNowUpdatedRecord, ConnectorError> {
        let req = ServiceNowUpdateRecordRequest {
            sys_id: sys_id.to_string(),
            table: table.map(str::to_string),
            assigned_to: assigned_to.map(str::to_string),
            assignment_group: assignment_group.map(str::to_string),
            ..ServiceNowUpdateRecordRequest::default()
        };
        self.update_record_with(tx, &req).await
    }

    pub async fn post_journal_note_with(
        &self,
        tx: &dyn HttpJsonTransport,
        table: Option<&str>,
        sys_id: &str,
        note: &str,
        customer_visible: bool,
    ) -> Result<ServiceNowUpdatedRecord, ConnectorError> {
        let trimmed = note.trim();
        if trimmed.is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "ServiceNow journal note cannot be empty.".into(),
            ));
        }
        let mut req = ServiceNowUpdateRecordRequest {
            sys_id: sys_id.to_string(),
            table: table.map(str::to_string),
            ..ServiceNowUpdateRecordRequest::default()
        };
        if customer_visible {
            req.comments = Some(trimmed.to_string());
        } else {
            req.work_notes = Some(trimmed.to_string());
        }
        self.update_record_with(tx, &req).await
    }
}
