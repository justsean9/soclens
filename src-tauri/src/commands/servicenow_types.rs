//! Serde DTOs for standalone ServiceNow ticketing IPC commands.

use serde::{Deserialize, Serialize};
use soclens_connectors::servicenow::{
    ServiceNowAttachment, ServiceNowIncident, ServiceNowJournalEntry, ServiceNowUpdatedRecord,
};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowSearchResult {
    pub ok: bool,
    pub table: String,
    pub records: Vec<ServiceNowIncident>,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowRecordDetailResult {
    pub ok: bool,
    pub table: String,
    pub record: Option<ServiceNowIncident>,
    pub journal_entries: Vec<ServiceNowJournalEntry>,
    pub attachments: Vec<ServiceNowAttachment>,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowCreateRecordResult {
    pub ok: bool,
    pub table: String,
    pub sys_id: String,
    pub number: String,
    pub request_number: String,
    pub url: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowUpdateRecordResult {
    pub ok: bool,
    pub record: Option<ServiceNowUpdatedRecord>,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceNowCreateInput {
    pub table: Option<String>,
    pub short_description: String,
    pub description: String,
    pub work_notes: Option<String>,
    pub comments: Option<String>,
    pub account_sys_id: Option<String>,
    pub contact_sys_id: Option<String>,
    pub caller_sys_id: Option<String>,
    pub requested_for_sys_id: Option<String>,
    pub product_sys_id: Option<String>,
    pub cmdb_ci_sys_id: Option<String>,
    pub assignment_group_sys_id: Option<String>,
    pub assigned_to_sys_id: Option<String>,
    pub category: Option<String>,
    pub subcategory: Option<String>,
    pub contact_type: Option<String>,
    pub priority: Option<String>,
    pub urgency: Option<String>,
    pub impact: Option<String>,
    pub cat_item_sys_id: Option<String>,
    pub change_type: Option<String>,
    pub justification: Option<String>,
    pub backout_plan: Option<String>,
    pub implementation_plan: Option<String>,
    pub test_plan: Option<String>,
    pub risk_impact_analysis: Option<String>,
    pub catalog_variables: Option<BTreeMap<String, String>>,
    pub extra_fields: Option<BTreeMap<String, String>>,
    pub confirmed_snow: Option<bool>,
    pub confirmed_customer_visible: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceNowUpdateInput {
    pub table: Option<String>,
    pub sys_id: String,
    pub state: Option<String>,
    pub disposition: Option<String>,
    pub assigned_to: Option<String>,
    pub assignment_group: Option<String>,
    pub work_notes: Option<String>,
    pub comments: Option<String>,
    pub close_code: Option<String>,
    pub close_notes: Option<String>,
    pub extra_fields: Option<BTreeMap<String, String>>,
    pub confirmed_customer_visible: Option<bool>,
    pub confirmed_snow: Option<bool>,
}
