//! Serde DTOs for ServiceNow hydration, catalog schema, and one-click Escalate+Close IPC.
//! Field names strictly match `ui/src/types/servicenow.ts`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowAccountOption {
    pub sys_id: String,
    pub name: String,
    pub number: String,
    pub source_table: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowContactOption {
    pub sys_id: String,
    pub name: String,
    pub email: String,
    pub title: String,
    pub phone: String,
    pub account_sys_id: String,
    pub account_name: String,
    pub source_table: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowProductOption {
    pub sys_id: String,
    pub name: String,
    pub model_number: String,
    pub manufacturer: String,
    pub class_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowGroupOption {
    pub sys_id: String,
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowAssigneeOption {
    pub sys_id: String,
    pub name: String,
    pub email: String,
    pub title: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowCiOption {
    pub sys_id: String,
    pub name: String,
    pub fqdn: String,
    pub ip_address: String,
    pub class_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowCatalogItemOption {
    pub sys_id: String,
    pub name: String,
    pub short_description: String,
    pub category: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowChoiceOption {
    pub value: String,
    pub label: String,
    pub dependent_value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowHydrateOptionsResult {
    pub ok: bool,
    pub table: String,
    pub accounts: Vec<ServiceNowAccountOption>,
    pub contacts: Vec<ServiceNowContactOption>,
    pub products: Vec<ServiceNowProductOption>,
    pub groups: Vec<ServiceNowGroupOption>,
    pub assignees: Vec<ServiceNowAssigneeOption>,
    pub cis: Vec<ServiceNowCiOption>,
    pub catalog_items: Vec<ServiceNowCatalogItemOption>,
    pub choices: BTreeMap<String, Vec<ServiceNowChoiceOption>>,
    pub warnings: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowCatalogVariableChoice {
    pub value: String,
    pub label: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowCatalogVariable {
    pub name: String,
    pub label: String,
    pub field_type: String,
    pub mandatory: bool,
    pub default_value: String,
    pub reference: String,
    pub choices: Vec<ServiceNowCatalogVariableChoice>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowCatalogItemDetailResult {
    pub ok: bool,
    pub sys_id: String,
    pub name: String,
    pub short_description: String,
    pub variables: Vec<ServiceNowCatalogVariable>,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowEscalateAndCloseResult {
    pub ok: bool,
    pub snow_ok: bool,
    pub snow_table: String,
    pub snow_sys_id: String,
    pub snow_number: String,
    pub snow_request_number: String,
    pub snow_url: String,
    pub closing_note: String,
    pub source_closed: bool,
    pub source_synced: bool,
    pub source_message: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SnowEscalateAndCloseInput {
    pub alert_id: String,
    pub table: String,
    pub short_description: String,
    pub description: String,
    pub ai_description: Option<String>,
    pub work_notes: Option<String>,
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
    pub close_source: bool,
    pub source_action_id: Option<String>,
    pub source_status: Option<String>,
    pub source_disposition: Option<String>,
    pub confirmed_snow: Option<bool>,
    pub confirmed_source: Option<bool>,
}
