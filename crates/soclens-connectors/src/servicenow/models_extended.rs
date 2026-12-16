//! Extended ServiceNow DTOs for CSM Cases, Service Catalog RITMs, and Live Hydration.

use super::models::{default_true, ServiceNowCi, ServiceNowGroup, ServiceNowUser};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceNowCreateRecordRequest {
    pub table: Option<String>,
    pub short_description: String,
    pub description: String,
    pub account: Option<String>,
    pub contact: Option<String>,
    pub consumer: Option<String>,
    pub caller_id: Option<String>,
    pub requested_for: Option<String>,
    pub product: Option<String>,
    pub asset: Option<String>,
    pub cmdb_ci: Option<String>,
    pub category: Option<String>,
    pub subcategory: Option<String>,
    pub contact_type: Option<String>,
    pub assignment_group: Option<String>,
    pub assigned_to: Option<String>,
    pub priority: Option<String>,
    pub impact: Option<String>,
    pub urgency: Option<String>,
    pub correlation_id: Option<String>,
    pub correlation_display: Option<String>,
    pub work_notes: Option<String>,
    pub comments: Option<String>,
    pub cat_item: Option<String>,
    pub quantity: Option<u32>,
    pub change_type: Option<String>,
    pub justification: Option<String>,
    pub backout_plan: Option<String>,
    pub implementation_plan: Option<String>,
    pub test_plan: Option<String>,
    pub risk_impact_analysis: Option<String>,
    pub catalog_variables: BTreeMap<String, String>,
    pub extra_fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowCreatedRecord {
    pub sys_id: String,
    pub number: String,
    pub table: String,
    pub url: String,
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub request_number: String,
    #[serde(default)]
    pub used_fallback: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowAccount {
    pub sys_id: String,
    pub name: String,
    pub number: String,
    pub source_table: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub country: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowContact {
    pub sys_id: String,
    pub name: String,
    pub email: String,
    #[serde(default)]
    pub user_name: String,
    pub title: String,
    pub phone: String,
    pub account_sys_id: String,
    pub account_name: String,
    pub source_table: String,
    #[serde(default = "default_true")]
    pub active: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowProduct {
    pub sys_id: String,
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    pub model_number: String,
    pub manufacturer: String,
    #[serde(default)]
    pub short_description: String,
    pub class_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowCatalogChoice {
    pub value: String,
    pub label: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowCatalogVariable {
    #[serde(default)]
    pub sys_id: String,
    pub name: String,
    pub label: String,
    #[serde(default)]
    pub var_type: i32,
    pub field_type: String,
    pub mandatory: bool,
    #[serde(default)]
    pub read_only: bool,
    pub default_value: String,
    pub reference: String,
    #[serde(default)]
    pub help_text: String,
    pub choices: Vec<ServiceNowCatalogChoice>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowCatalogItem {
    pub sys_id: String,
    pub name: String,
    pub short_description: String,
    pub category: String,
    #[serde(default)]
    pub price: String,
    #[serde(default)]
    pub item_type: String,
    #[serde(default)]
    pub variables: Vec<ServiceNowCatalogVariable>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowChoice {
    pub value: String,
    pub label: String,
    pub dependent_value: String,
    #[serde(default)]
    pub sequence: i32,
    #[serde(default)]
    pub source_table: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowHydrationBundle {
    pub table: String,
    pub accounts: Vec<ServiceNowAccount>,
    pub contacts: Vec<ServiceNowContact>,
    pub products: Vec<ServiceNowProduct>,
    pub groups: Vec<ServiceNowGroup>,
    pub assignees: Vec<ServiceNowUser>,
    pub cis: Vec<ServiceNowCi>,
    pub catalog_items: Vec<ServiceNowCatalogItem>,
    pub choices: BTreeMap<String, Vec<ServiceNowChoice>>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceNowUpdateRecordRequest {
    pub sys_id: String,
    pub table: Option<String>,
    pub state: Option<String>,
    pub disposition: Option<String>,
    pub assigned_to: Option<String>,
    pub assignment_group: Option<String>,
    pub work_notes: Option<String>,
    pub comments: Option<String>,
    pub close_code: Option<String>,
    pub close_notes: Option<String>,
    pub extra_fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceNowUpdatedRecord {
    pub sys_id: String,
    pub number: String,
    pub table: String,
    pub state: String,
    pub state_label: String,
    pub assigned_to: String,
    pub assignment_group: String,
    pub url: String,
}
