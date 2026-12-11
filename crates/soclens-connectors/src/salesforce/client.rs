//! Salesforce Service Cloud Case querying, inspection, creation, update, assignment,
//! and CaseComment operations over `HttpJsonTransport`.

use super::auth::SalesforceClient;
use super::models::{
    build_case_lightning_url, SalesforceAddCommentRequest, SalesforceCase, SalesforceCaseComment,
    SalesforceCaseDetail, SalesforceCaseFilter, SalesforceCreateCaseRequest,
    SalesforceCreatedRecord, SalesforceUpdateCaseRequest,
};
use super::soql::{
    build_case_filter_soql, validate_readonly_soql, validate_sf_field_name, validate_sf_id,
    MAX_SOQL_LIMIT,
};
use crate::servicenow::is_forbidden_invisible_unicode;
use crate::transport::{HttpJsonTransport, HttpMethod, TransportBody, TransportRequest};
use crate::ConnectorError;
use serde_json::{json, Map, Value};
use soclens_core::redaction::redact_secrets;
use std::collections::BTreeMap;

const MAX_CASE_SUBJECT_LEN: usize = 255;
const MAX_CASE_PICKLIST_LEN: usize = 128;
const MAX_CASE_DESC_LEN: usize = 32_768;
const MAX_CASE_RESOLUTION_LEN: usize = 4_000;
const MAX_EXTRA_FIELDS: usize = 32;

const RESERVED_EXTRA_FIELD_KEYS: &[&str] = &[
    "id",
    "ownerid",
    "accountid",
    "contactid",
    "recordtypeid",
    "isdeleted",
    "isclosed",
    "createddate",
    "lastmodifieddate",
    "systemmodstamp",
    "casenumber",
    "subject",
    "description",
    "status",
    "priority",
    "type",
    "reason",
    "origin",
    "comments",
    "parentid",
    "entitlementid",
    "assetid",
    "businesshoursid",
    "suppliedemail",
    "suppliedname",
    "suppliedphone",
    "suppliedcompany",
    "isescalated",
    "createdbyid",
    "lastmodifiedbyid",
    "masterrecordid",
    "closeddate",
    "slastartdate",
    "slaexitdate",
    "milestonestatus",
    "stopstartdate",
];

fn validate_single_line_field(
    raw: &str,
    field: &str,
    max_len: usize,
) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.chars().count() > max_len {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce {field} exceeds maximum length ({max_len})."
        )));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || is_forbidden_invisible_unicode(c))
    {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce {field} contains forbidden control or invisible Unicode characters."
        )));
    }
    Ok(redact_secrets(trimmed))
}

fn validate_multiline_field(
    raw: &str,
    field: &str,
    max_len: usize,
) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.chars().count() > max_len {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce {field} exceeds maximum length ({max_len})."
        )));
    }
    if trimmed.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || is_forbidden_invisible_unicode(c)
    }) {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce {field} contains forbidden control or invisible Unicode characters."
        )));
    }
    Ok(redact_secrets(trimmed))
}

fn validate_extra_fields(
    extra: &BTreeMap<String, Value>,
) -> Result<Vec<(String, Value)>, ConnectorError> {
    if extra.len() > MAX_EXTRA_FIELDS {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce extra_fields exceeds maximum count ({MAX_EXTRA_FIELDS})."
        )));
    }
    let mut out = Vec::with_capacity(extra.len());
    for (k, v) in extra {
        let safe_key = validate_sf_field_name(k)?;
        let low = safe_key.to_ascii_lowercase();
        if RESERVED_EXTRA_FIELD_KEYS.contains(&low.as_str()) {
            return Err(ConnectorError::GuardBlocked(format!(
                "Salesforce extra_fields cannot override reserved field '{safe_key}'."
            )));
        }
        if !low.ends_with("__c") {
            return Err(ConnectorError::GuardBlocked(format!(
                "Salesforce extra_fields only permits custom '__c' fields (rejected '{safe_key}')."
            )));
        }
        let clean_val = match v {
            Value::Null | Value::Bool(_) | Value::Number(_) => v.clone(),
            Value::String(s) => Value::String(validate_multiline_field(
                s,
                &format!("extra_fields.{safe_key}"),
                MAX_CASE_RESOLUTION_LEN,
            )?),
            Value::Array(_) | Value::Object(_) => {
                return Err(ConnectorError::GuardBlocked(format!(
                    "Salesforce extra_fields.{safe_key} must be a scalar value."
                )));
            }
        };
        out.push((safe_key, clean_val));
    }
    Ok(out)
}

fn str_field(obj: &Value, key: &str) -> String {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string()
}

fn nested_str(obj: &Value, parent: &str, key: &str) -> String {
    obj.get(parent)
        .and_then(|p| p.get(key))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string()
}

pub(crate) fn parse_case_record(
    rec: &Value,
    web_base: Option<&str>,
    allow_loopback: bool,
) -> SalesforceCase {
    let id = str_field(rec, "Id");
    let web_url =
        web_base.and_then(|base| build_case_lightning_url(base, &id, allow_loopback).ok());
    SalesforceCase {
        id,
        case_number: str_field(rec, "CaseNumber"),
        subject: str_field(rec, "Subject"),
        description: str_field(rec, "Description"),
        status: str_field(rec, "Status"),
        priority: str_field(rec, "Priority"),
        origin: str_field(rec, "Origin"),
        case_type: str_field(rec, "Type"),
        reason: str_field(rec, "Reason"),
        owner_id: str_field(rec, "OwnerId"),
        owner_name: nested_str(rec, "Owner", "Name"),
        account_id: str_field(rec, "AccountId"),
        account_name: nested_str(rec, "Account", "Name"),
        contact_id: str_field(rec, "ContactId"),
        contact_name: nested_str(rec, "Contact", "Name"),
        created_date: str_field(rec, "CreatedDate"),
        last_modified_date: str_field(rec, "LastModifiedDate"),
        is_closed: rec
            .get("IsClosed")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        web_url,
    }
}

pub(crate) fn parse_case_comment(rec: &Value) -> SalesforceCaseComment {
    SalesforceCaseComment {
        id: str_field(rec, "Id"),
        parent_id: str_field(rec, "ParentId"),
        comment_body: str_field(rec, "CommentBody"),
        is_published: rec
            .get("IsPublished")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        created_by_id: str_field(rec, "CreatedById"),
        created_by_name: nested_str(rec, "CreatedBy", "Name"),
        created_date: str_field(rec, "CreatedDate"),
    }
}

impl SalesforceClient {
    /// Verify connectivity and OAuth2/Bearer auth using a lightweight Case query.
    pub async fn check_connection_with(
        &self,
        tx: &dyn HttpJsonTransport,
    ) -> Result<String, ConnectorError> {
        let body = self
            .execute_authed_json(tx, |base, ver| {
                let mut req = TransportRequest::get(format!("{base}/services/data/{ver}/query"));
                req.query = vec![("q".into(), "SELECT Id FROM Case LIMIT 1".into())];
                req
            })
            .await?;
        let total = body.get("totalSize").and_then(Value::as_u64).unwrap_or(0);
        Ok(format!(
            "Salesforce Service Cloud connected ({}, sample_count={total})",
            self.config.validated_api_version().unwrap_or_default()
        ))
    }

    /// Execute a bounded, strictly read-only SOQL query.
    pub async fn query_soql_with(
        &self,
        tx: &dyn HttpJsonTransport,
        soql: &str,
    ) -> Result<Vec<Value>, ConnectorError> {
        let safe_soql = validate_readonly_soql(soql)?;
        let body = self
            .execute_authed_json(tx, |base, ver| {
                let mut req = TransportRequest::get(format!("{base}/services/data/{ver}/query"));
                req.query = vec![("q".into(), safe_soql.clone())];
                req
            })
            .await?;
        Ok(body
            .get("records")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    /// Search Salesforce Service Cloud Cases using structured filters.
    pub async fn search_cases_with(
        &self,
        tx: &dyn HttpJsonTransport,
        filter: &SalesforceCaseFilter,
    ) -> Result<Vec<SalesforceCase>, ConnectorError> {
        let soql = build_case_filter_soql(filter)?;
        let records = self.query_soql_with(tx, &soql).await?;
        let web_base = self.config.validated_web_base_url().ok();
        Ok(records
            .iter()
            .map(|r| parse_case_record(r, web_base.as_deref(), self.config.allow_loopback_http))
            .collect())
    }

    /// Fetch CaseComments for a single Case, distinguishing internal vs published comments.
    pub async fn get_case_comments_with(
        &self,
        tx: &dyn HttpJsonTransport,
        case_id: &str,
        limit: usize,
    ) -> Result<Vec<SalesforceCaseComment>, ConnectorError> {
        let id = validate_sf_id(case_id)?;
        let lim = limit.clamp(1, MAX_SOQL_LIMIT);
        let soql = format!(
            "SELECT Id, ParentId, CommentBody, IsPublished, CreatedById, CreatedBy.Name, CreatedDate FROM CaseComment WHERE ParentId = '{id}' ORDER BY CreatedDate ASC LIMIT {lim}"
        );
        let records = self.query_soql_with(tx, &soql).await?;
        Ok(records.iter().map(parse_case_comment).collect())
    }

    /// Fetch a single Case record along with its CaseComment history.
    pub async fn get_case_with(
        &self,
        tx: &dyn HttpJsonTransport,
        case_id: &str,
    ) -> Result<SalesforceCaseDetail, ConnectorError> {
        let id = validate_sf_id(case_id)?;
        let soql = format!(
            "SELECT Id, CaseNumber, Subject, Description, Status, Priority, Origin, Type, Reason, OwnerId, Owner.Name, AccountId, Account.Name, ContactId, Contact.Name, CreatedDate, LastModifiedDate, IsClosed FROM Case WHERE Id = '{id}' LIMIT 1"
        );
        let records = self.query_soql_with(tx, &soql).await?;
        let rec = records.first().ok_or_else(|| ConnectorError::Upstream {
            status: 404,
            detail: format!("Salesforce Case '{id}' not found."),
        })?;
        let web_base = self.config.validated_web_base_url().ok();
        let case = parse_case_record(rec, web_base.as_deref(), self.config.allow_loopback_http);
        let comments = match self.get_case_comments_with(tx, &id, 100).await {
            Ok(c) => c,
            Err(ConnectorError::Upstream {
                status: 403 | 404, ..
            }) => Vec::new(),
            Err(e) => return Err(e),
        };
        Ok(SalesforceCaseDetail { case, comments })
    }

    /// Create a new Salesforce Service Cloud Case (analyst-initiated only).
    pub async fn create_case_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &SalesforceCreateCaseRequest,
    ) -> Result<SalesforceCreatedRecord, ConnectorError> {
        let subject = validate_single_line_field(&req.subject, "Subject", MAX_CASE_SUBJECT_LEN)?;
        if subject.is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "Salesforce Case subject cannot be empty.".into(),
            ));
        }
        let mut payload = Map::new();
        for (k, v) in validate_extra_fields(&req.extra_fields)? {
            payload.insert(k, v);
        }
        payload.insert("Subject".into(), json!(subject));
        if !req.description.trim().is_empty() {
            let desc =
                validate_multiline_field(&req.description, "Description", MAX_CASE_DESC_LEN)?;
            payload.insert("Description".into(), json!(desc));
        }
        if let Some(s) = req
            .status
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert(
                "Status".into(),
                json!(validate_single_line_field(
                    s,
                    "Status",
                    MAX_CASE_PICKLIST_LEN
                )?),
            );
        }
        if let Some(p) = req
            .priority
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert(
                "Priority".into(),
                json!(validate_single_line_field(
                    p,
                    "Priority",
                    MAX_CASE_PICKLIST_LEN
                )?),
            );
        }
        if let Some(o) = req
            .origin
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert(
                "Origin".into(),
                json!(validate_single_line_field(
                    o,
                    "Origin",
                    MAX_CASE_PICKLIST_LEN
                )?),
            );
        }
        if let Some(t) = req
            .case_type
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert(
                "Type".into(),
                json!(validate_single_line_field(
                    t,
                    "Type",
                    MAX_CASE_PICKLIST_LEN
                )?),
            );
        }
        if let Some(r) = req
            .reason
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert(
                "Reason".into(),
                json!(validate_single_line_field(
                    r,
                    "Reason",
                    MAX_CASE_PICKLIST_LEN
                )?),
            );
        }
        if let Some(aid) = req
            .account_id
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert("AccountId".into(), json!(validate_sf_id(aid)?));
        }
        if let Some(cid) = req
            .contact_id
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert("ContactId".into(), json!(validate_sf_id(cid)?));
        }
        if let Some(oid) = req
            .owner_id
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert("OwnerId".into(), json!(validate_sf_id(oid)?));
        }
        if let Some(rtid) = req
            .record_type_id
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert("RecordTypeId".into(), json!(validate_sf_id(rtid)?));
        }

        let body = Value::Object(payload);
        let res = self
            .execute_authed_json(tx, |base, ver| {
                let mut tr =
                    TransportRequest::post(format!("{base}/services/data/{ver}/sobjects/Case"));
                tr.body = Some(TransportBody::Json(body.clone()));
                tr
            })
            .await?;
        let id = str_field(&res, "id");
        if id.is_empty() {
            return Err(ConnectorError::Upstream {
                status: 502,
                detail: "Salesforce Case create response missing record id.".into(),
            });
        }
        let web_url =
            self.config.validated_web_base_url().ok().and_then(|b| {
                build_case_lightning_url(&b, &id, self.config.allow_loopback_http).ok()
            });
        Ok(SalesforceCreatedRecord {
            id,
            success: res.get("success").and_then(Value::as_bool).unwrap_or(true),
            web_url,
        })
    }

    /// Update fields on an existing Salesforce Case (handles HTTP 204 No Content).
    pub async fn update_case_with(
        &self,
        tx: &dyn HttpJsonTransport,
        case_id: &str,
        req: &SalesforceUpdateCaseRequest,
    ) -> Result<(), ConnectorError> {
        let id = validate_sf_id(case_id)?;
        let mut payload = Map::new();
        for (k, v) in validate_extra_fields(&req.extra_fields)? {
            payload.insert(k, v);
        }
        if let Some(s) = req
            .subject
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert(
                "Subject".into(),
                json!(validate_single_line_field(
                    s,
                    "Subject",
                    MAX_CASE_SUBJECT_LEN
                )?),
            );
        }
        if let Some(d) = req
            .description
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert(
                "Description".into(),
                json!(validate_multiline_field(
                    d,
                    "Description",
                    MAX_CASE_DESC_LEN
                )?),
            );
        }
        if let Some(st) = req
            .status
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert(
                "Status".into(),
                json!(validate_single_line_field(
                    st,
                    "Status",
                    MAX_CASE_PICKLIST_LEN
                )?),
            );
        }
        if let Some(p) = req
            .priority
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert(
                "Priority".into(),
                json!(validate_single_line_field(
                    p,
                    "Priority",
                    MAX_CASE_PICKLIST_LEN
                )?),
            );
        }
        if let Some(t) = req
            .case_type
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert(
                "Type".into(),
                json!(validate_single_line_field(
                    t,
                    "Type",
                    MAX_CASE_PICKLIST_LEN
                )?),
            );
        }
        if let Some(r) = req
            .reason
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert(
                "Reason".into(),
                json!(validate_single_line_field(
                    r,
                    "Reason",
                    MAX_CASE_PICKLIST_LEN
                )?),
            );
        }
        if let Some(oid) = req
            .owner_id
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert("OwnerId".into(), json!(validate_sf_id(oid)?));
        }
        if let Some(res_sum) = req
            .resolution_summary
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert(
                "Comments".into(),
                json!(validate_multiline_field(
                    res_sum,
                    "Comments",
                    MAX_CASE_RESOLUTION_LEN
                )?),
            );
        }
        if payload.is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "Salesforce Case update requires at least one field.".into(),
            ));
        }
        let body = Value::Object(payload);
        let _ = self
            .execute_authed(tx, |base, ver| {
                let mut tr = TransportRequest::new(
                    HttpMethod::Patch,
                    format!("{base}/services/data/{ver}/sobjects/Case/{id}"),
                );
                tr.body = Some(TransportBody::Json(body.clone()));
                tr
            })
            .await?;
        Ok(())
    }

    /// Assign a Salesforce Case to a specific User or Queue (`OwnerId`).
    pub async fn assign_case_with(
        &self,
        tx: &dyn HttpJsonTransport,
        case_id: &str,
        owner_id: &str,
    ) -> Result<(), ConnectorError> {
        let valid_owner = validate_sf_id(owner_id)?;
        let req = SalesforceUpdateCaseRequest {
            owner_id: Some(valid_owner),
            ..SalesforceUpdateCaseRequest::default()
        };
        self.update_case_with(tx, case_id, &req).await
    }

    /// Post an internal (`IsPublished = false`) or client-visible (`IsPublished = true`) CaseComment.
    pub async fn add_case_comment_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &SalesforceAddCommentRequest,
    ) -> Result<SalesforceCreatedRecord, ConnectorError> {
        let parent_id = validate_sf_id(&req.case_id)?;
        let comment =
            validate_multiline_field(&req.comment_body, "CommentBody", MAX_CASE_DESC_LEN)?;
        if comment.is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "Salesforce CaseComment body cannot be empty.".into(),
            ));
        }
        let body = json!({
            "ParentId": parent_id,
            "CommentBody": comment,
            "IsPublished": req.is_published,
        });
        let res = self
            .execute_authed_json(tx, |base, ver| {
                let mut tr = TransportRequest::post(format!(
                    "{base}/services/data/{ver}/sobjects/CaseComment"
                ));
                tr.body = Some(TransportBody::Json(body.clone()));
                tr
            })
            .await?;
        let id = str_field(&res, "id");
        if id.is_empty() {
            return Err(ConnectorError::Upstream {
                status: 502,
                detail: "Salesforce CaseComment create response missing record id.".into(),
            });
        }
        Ok(SalesforceCreatedRecord {
            id,
            success: res.get("success").and_then(Value::as_bool).unwrap_or(true),
            web_url: None,
        })
    }
}
