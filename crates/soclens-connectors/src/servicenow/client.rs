//! Core ServiceNow Table & Attachment API operations across ITSM Incidents,
//! CSM Cases, Service Catalog RITMs, and SecOps SIRs.

use super::auth::ServiceNowConnector;
use super::models::{
    ServiceNowAttachment, ServiceNowCi, ServiceNowCloseoutRequest, ServiceNowCreateChangeRequest,
    ServiceNowCreateIncidentRequest, ServiceNowCreatedIncident, ServiceNowIncident,
    ServiceNowIncidentDetail, ServiceNowJournalEntry, ServiceNowUserLookupResult,
};
use super::models_extended::{ServiceNowCreateRecordRequest, ServiceNowCreatedRecord};
use super::parsers::{
    parse_attachment, parse_ci, parse_group, parse_journal_entry, parse_servicenow_incident,
    parse_servicenow_incident_to_alert, parse_user,
};
use super::payloads::{
    build_closeout_payload, build_create_change_payload, build_create_payload,
    build_create_record_payload, map_servicenow_closeout_state, resolve_opt_table,
};
use super::query::{
    build_snow_record_url, kv, require_term, result_array, sanitize_attachment_filename,
    sanitize_snow_query_term, snow_disp, snow_val, validate_servicenow_table,
    validate_snow_hex_sys_id, validate_snow_sys_id, validate_snow_ticket_number,
};
use crate::provider::CloseoutWritebackResult;
use crate::transport::{HttpJsonTransport, TransportBody, TransportRequest};
use crate::ConnectorError;
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertQueueItem;

pub(crate) const INC_FIELDS: &str = "sys_id,number,short_description,description,state,priority,impact,urgency,severity,category,subcategory,contact_type,assignment_group,assigned_to,caller_id,opened_by,opened_at,resolved_at,closed_at,sla_due,business_service,cmdb_ci,company,close_code,close_notes,comments_and_work_notes,sys_tags,sys_created_on,sys_updated_on";
pub(crate) const SIR_FIELDS: &str = "sys_id,number,short_description,description,state,substate,priority,impact,urgency,severity,risk_score,business_impact,category,subcategory,contact_type,assignment_group,assigned_to,caller_id,affected_user,requested_by,source,attack_vector,mitre_tactic,mitre_technique,source_ip,dest_ip,malware_hash,opened_at,resolved_at,closed_at,sla_due,cmdb_ci,company,close_code,close_notes,comments_and_work_notes,sys_tags,sys_created_on,sys_updated_on";
pub(crate) const CASE_FIELDS: &str = "sys_id,number,short_description,description,state,priority,impact,urgency,category,subcategory,contact_type,account,contact,consumer,product,asset,cmdb_ci,assignment_group,assigned_to,opened_at,resolved_at,closed_at,sla_due,resolution_code,close_notes,cause,correlation_id,entitlement,contract,comments_and_work_notes,sys_class_name,sys_created_on,sys_updated_on";
pub(crate) const RITM_FIELDS: &str = "sys_id,number,request,cat_item,requested_for,company,requested_for.company,quantity,short_description,description,state,stage,approval,priority,impact,urgency,assignment_group,assigned_to,opened_at,due_date,cmdb_ci,close_notes,comments_and_work_notes,correlation_id,sys_created_on,sys_updated_on";
pub(crate) const CHANGE_FIELDS: &str = "sys_id,number,short_description,description,type,state,priority,impact,urgency,risk,category,assignment_group,assigned_to,requested_by,cmdb_ci,company,justification,backout_plan,implementation_plan,test_plan,risk_impact_analysis,start_date,end_date,close_code,close_notes,comments_and_work_notes,sys_created_on,sys_updated_on";
pub(crate) const CI_FIELDS: &str = "sys_id,name,sys_class_name,ip_address,fqdn,host_name,os,install_status,operational_status,environment,owned_by,support_group";
pub(crate) const USER_FIELDS: &str =
    "sys_id,user_name,name,first_name,last_name,email,active,title,department,company,phone";
pub(crate) const GROUP_FIELDS: &str = "sys_id,name,description,email,manager,active";
const JOURNAL_FIELDS: &str = "sys_id,element,value,sys_created_by,sys_created_on";

pub(crate) fn fields_for_table(table: &str) -> &'static str {
    match table {
        "sn_si_incident" => SIR_FIELDS,
        "sn_customerservice_case" => CASE_FIELDS,
        "sc_req_item" => RITM_FIELDS,
        "change_request" => CHANGE_FIELDS,
        _ => INC_FIELDS,
    }
}

impl ServiceNowConnector {
    pub async fn check_connection_with(
        &self,
        tx: &dyn HttpJsonTransport,
    ) -> Result<String, ConnectorError> {
        let (base, table, auth) = self.prepare(tx).await?;
        let q = [
            ("sysparm_limit", "1"),
            ("sysparm_fields", "sys_id,number"),
            ("sysparm_exclude_reference_link", "true"),
        ];
        let body = self.table_get(tx, &base, table, &auth, &q).await?;
        if body.get("result").is_none() {
            return Err(ConnectorError::Upstream {
                status: 502,
                detail: "ServiceNow Table API response missing 'result' envelope.".into(),
            });
        }
        Ok(format!("ServiceNow connected ({base}, table={table})"))
    }

    pub async fn fetch_incidents_with(
        &self,
        tx: &dyn HttpJsonTransport,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let portal_base = self.config.validated_portal_base_url()?;
        let (base, table, auth) = self.prepare(tx).await?;
        let lim = limit.clamp(1, 100).to_string();
        let body = self
            .table_list(
                tx,
                &base,
                table,
                &auth,
                (
                    "active=true^ORDERBYDESCsys_updated_on",
                    fields_for_table(table),
                    &lim,
                ),
            )
            .await?;
        Ok(result_array(&body)
            .iter()
            .map(|r| parse_servicenow_incident_to_alert(r, table, &portal_base, workspace_id))
            .collect())
    }

    pub(crate) async fn fetch_journal_entries_with_auth(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        auth: &str,
        sys_id: &str,
    ) -> Result<Vec<ServiceNowJournalEntry>, ConnectorError> {
        let clean = validate_snow_hex_sys_id(sys_id)?;
        let fq = format!("element_id={clean}^elementINwork_notes,comments^ORDERBYsys_created_on");
        let q = [
            ("sysparm_query", fq.as_str()),
            ("sysparm_fields", JOURNAL_FIELDS),
            ("sysparm_limit", "100"),
            ("sysparm_display_value", "all"),
            ("sysparm_exclude_reference_link", "true"),
        ];
        let body = self
            .table_get(tx, base, "sys_journal_field", auth, &q)
            .await?;
        Ok(result_array(&body)
            .iter()
            .map(parse_journal_entry)
            .collect())
    }

    pub async fn fetch_journal_entries_with(
        &self,
        tx: &dyn HttpJsonTransport,
        sys_id: &str,
    ) -> Result<Vec<ServiceNowJournalEntry>, ConnectorError> {
        let clean = validate_snow_hex_sys_id(sys_id)?;
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        self.fetch_journal_entries_with_auth(tx, &base, &auth, &clean)
            .await
    }

    pub async fn get_record_with(
        &self,
        tx: &dyn HttpJsonTransport,
        table: Option<&str>,
        sys_id_or_number: &str,
    ) -> Result<ServiceNowIncidentDetail, ConnectorError> {
        let _ = validate_snow_sys_id(sys_id_or_number)?;
        let valid_table = resolve_opt_table(&self.config, table)?;
        let t = sys_id_or_number.trim();
        let is_hex = t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit());
        let validated_id = if is_hex {
            validate_snow_hex_sys_id(t)?
        } else {
            validate_snow_ticket_number(t)?
        };
        let base = self.config.validated_base_url()?;
        let portal_base = self.config.validated_portal_base_url()?;
        let fields = fields_for_table(valid_table);
        let auth = self.resolve_auth(tx, &base).await?;
        let row = if is_hex {
            let p = format!("{valid_table}/{validated_id}");
            let q = [
                ("sysparm_fields", fields),
                ("sysparm_display_value", "all"),
                ("sysparm_exclude_reference_link", "true"),
            ];
            self.table_get(tx, &base, &p, &auth, &q)
                .await?
                .get("result")
                .cloned()
        } else {
            let fq = format!("number={validated_id}");
            let body = self
                .table_list(tx, &base, valid_table, &auth, (&fq, fields, "1"))
                .await?;
            result_array(&body).first().cloned()
        };
        let Some(row) = row else {
            return Err(ConnectorError::Upstream {
                status: 404,
                detail: format!("ServiceNow {valid_table} record '{t}' not found."),
            });
        };
        let incident = parse_servicenow_incident(&row, valid_table, &portal_base);
        let journal_entries = if !incident.sys_id.is_empty() {
            self.fetch_journal_entries_with_auth(tx, &base, &auth, &incident.sys_id)
                .await?
        } else {
            Vec::new()
        };
        Ok(ServiceNowIncidentDetail {
            incident,
            journal_entries,
        })
    }

    pub async fn get_incident_with(
        &self,
        tx: &dyn HttpJsonTransport,
        sys_id_or_number: &str,
    ) -> Result<ServiceNowIncidentDetail, ConnectorError> {
        self.get_record_with(tx, None, sys_id_or_number).await
    }

    pub async fn search_records_with(
        &self,
        tx: &dyn HttpJsonTransport,
        table: Option<&str>,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowIncident>, ConnectorError> {
        let term = sanitize_snow_query_term(query)?;
        let base = self.config.validated_base_url()?;
        let portal_base = self.config.validated_portal_base_url()?;
        let valid_table = resolve_opt_table(&self.config, table)?;
        let auth = self.resolve_auth(tx, &base).await?;
        let fq = if term.is_empty() {
            "ORDERBYDESCsys_updated_on".into()
        } else {
            format!("short_descriptionLIKE{term}^ORdescriptionLIKE{term}^ORnumberLIKE{term}^ORDERBYDESCsys_updated_on")
        };
        let lim = limit.clamp(1, 50).to_string();
        let body = self
            .table_list(
                tx,
                &base,
                valid_table,
                &auth,
                (&fq, fields_for_table(valid_table), &lim),
            )
            .await?;
        Ok(result_array(&body)
            .iter()
            .map(|r| parse_servicenow_incident(r, valid_table, &portal_base))
            .collect())
    }

    pub async fn search_incidents_with(
        &self,
        tx: &dyn HttpJsonTransport,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowIncident>, ConnectorError> {
        self.search_records_with(tx, None, query, limit).await
    }

    pub async fn lookup_ci_with(
        &self,
        tx: &dyn HttpJsonTransport,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowCi>, ConnectorError> {
        let term = require_term(query, "ServiceNow CMDB CI lookup query cannot be empty.")?;
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        let fq = format!(
            "nameLIKE{term}^ORip_addressLIKE{term}^ORfqdnLIKE{term}^ORhost_nameLIKE{term}^ORDERBYname"
        );
        let lim = limit.clamp(1, 50).to_string();
        let body = self
            .table_list(tx, &base, "cmdb_ci", &auth, (&fq, CI_FIELDS, &lim))
            .await?;
        Ok(result_array(&body).iter().map(parse_ci).collect())
    }

    pub async fn lookup_user_with(
        &self,
        tx: &dyn HttpJsonTransport,
        query: &str,
        limit: usize,
    ) -> Result<ServiceNowUserLookupResult, ConnectorError> {
        let term = require_term(query, "ServiceNow user lookup query cannot be empty.")?;
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        let lim = limit.clamp(1, 50).to_string();
        let uq = format!(
            "active=true^user_nameLIKE{term}^ORnameLIKE{term}^ORemailLIKE{term}^ORDERBYname"
        );
        let u_body = self
            .table_list(tx, &base, "sys_user", &auth, (&uq, USER_FIELDS, &lim))
            .await?;
        let gq = format!("active=true^nameLIKE{term}^ORemailLIKE{term}^ORDERBYname");
        let g_body = self
            .table_list(
                tx,
                &base,
                "sys_user_group",
                &auth,
                (&gq, GROUP_FIELDS, &lim),
            )
            .await?;
        Ok(ServiceNowUserLookupResult {
            users: result_array(&u_body).iter().map(parse_user).collect(),
            groups: result_array(&g_body).iter().map(parse_group).collect(),
        })
    }

    pub async fn create_incident_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &ServiceNowCreateIncidentRequest,
    ) -> Result<ServiceNowCreatedIncident, ConnectorError> {
        let base = self.config.validated_base_url()?;
        let portal_base = self.config.validated_portal_base_url()?;
        let table = resolve_opt_table(&self.config, req.table.as_deref())?;
        if req.short_description.trim().is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "ServiceNow short_description cannot be empty.".into(),
            ));
        }
        let auth = self.resolve_auth(tx, &base).await?;
        let body = self
            .table_post(tx, &base, table, &auth, build_create_payload(req))
            .await?;
        let res = body.get("result").unwrap_or(&Value::Null);
        let sys_id = snow_val(res, "sys_id");
        if sys_id.is_empty() {
            return Err(ConnectorError::Upstream {
                status: 502,
                detail: "ServiceNow create_incident response missing result.sys_id.".into(),
            });
        }
        Ok(ServiceNowCreatedIncident {
            url: build_snow_record_url(&portal_base, table, &sys_id),
            sys_id,
            number: snow_disp(res, "number"),
            table: table.into(),
        })
    }

    pub async fn create_record_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &ServiceNowCreateRecordRequest,
    ) -> Result<ServiceNowCreatedRecord, ConnectorError> {
        let table = resolve_opt_table(&self.config, req.table.as_deref())?;
        if table == "sc_req_item" {
            return self.create_ritm_with(tx, req).await;
        }
        let base = self.config.validated_base_url()?;
        let portal_base = self.config.validated_portal_base_url()?;
        let payload = build_create_record_payload(table, req)?;
        let auth = self.resolve_auth(tx, &base).await?;
        let body = self.table_post(tx, &base, table, &auth, payload).await?;
        let res = body.get("result").unwrap_or(&Value::Null);
        let sys_id = snow_val(res, "sys_id");
        if sys_id.is_empty() {
            return Err(ConnectorError::Upstream {
                status: 502,
                detail: format!(
                    "ServiceNow create_record ({table}) response missing result.sys_id."
                ),
            });
        }
        Ok(ServiceNowCreatedRecord {
            url: build_snow_record_url(&portal_base, table, &sys_id),
            sys_id,
            number: snow_disp(res, "number"),
            table: table.into(),
            ..ServiceNowCreatedRecord::default()
        })
    }

    pub async fn create_change_request_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &ServiceNowCreateChangeRequest,
    ) -> Result<ServiceNowCreatedRecord, ConnectorError> {
        let base = self.config.validated_base_url()?;
        let portal_base = self.config.validated_portal_base_url()?;
        let payload = build_create_change_payload(req)?;
        let auth = self.resolve_auth(tx, &base).await?;
        let body = self
            .table_post(tx, &base, "change_request", &auth, payload)
            .await?;
        let res = body.get("result").unwrap_or(&Value::Null);
        let sys_id = snow_val(res, "sys_id");
        if sys_id.is_empty() {
            return Err(ConnectorError::Upstream {
                status: 502,
                detail: "ServiceNow create_change_request response missing result.sys_id.".into(),
            });
        }
        Ok(ServiceNowCreatedRecord {
            url: build_snow_record_url(&portal_base, "change_request", &sys_id),
            sys_id,
            number: snow_disp(res, "number"),
            table: "change_request".into(),
            ..ServiceNowCreatedRecord::default()
        })
    }

    pub async fn update_closeout_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &ServiceNowCloseoutRequest,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        let base = self.config.validated_base_url()?;
        let table = resolve_opt_table(&self.config, req.table.as_deref())?;
        let encoded_id = validate_snow_sys_id(&req.sys_id)?;
        let state_code = map_servicenow_closeout_state(table, &req.status, &req.disposition)?;
        let auth = self.resolve_auth(tx, &base).await?;
        let payload = build_closeout_payload(table, state_code, req);
        self.table_patch(tx, &base, table, &encoded_id, &auth, payload)
            .await?;
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("ServiceNow {table} record updated to state {state_code}."),
            upstream_action: format!("{table}:state={state_code}"),
        })
    }

    pub async fn upload_attachment_text_with(
        &self,
        tx: &dyn HttpJsonTransport,
        table_name: &str,
        table_sys_id: &str,
        file_name: &str,
        content_type: &str,
        text_body: &str,
    ) -> Result<ServiceNowAttachment, ConnectorError> {
        let base = self.config.validated_base_url()?;
        let table = validate_servicenow_table(table_name)?;
        let clean_id = validate_snow_sys_id(table_sys_id)?;
        let safe_file = sanitize_attachment_filename(file_name)?;
        let mime = if content_type.trim().is_empty() {
            "text/plain"
        } else {
            content_type.trim()
        };
        if mime.chars().any(char::is_control) {
            return Err(ConnectorError::GuardBlocked(
                "ServiceNow attachment content_type contains control characters.".into(),
            ));
        }
        let auth = self.resolve_auth(tx, &base).await?;
        let mut req = TransportRequest::post(format!("{base}/api/now/attachment/file"))
            .header("Content-Type", mime);
        req.query = kv(&[
            ("table_name", table),
            ("table_sys_id", &clean_id),
            ("file_name", &safe_file),
        ]);
        req.body = Some(TransportBody::Text(redact_secrets(text_body)));
        let body = self.send_json(tx, req, &auth).await?;
        Ok(parse_attachment(&body, table, clean_id, safe_file, mime))
    }
}
