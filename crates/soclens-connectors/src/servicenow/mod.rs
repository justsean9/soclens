//! ServiceNow ITSM (`incident`), CSM Case (`sn_customerservice_case`),
//! Service Catalog RITM (`sc_req_item`), SecOps SIR (`sn_si_incident`),
//! CMDB, Users/Groups, Live Hydration, Journal History, and Attachment API connector.

mod actions;
mod auth;
mod catalog;
mod catalog_parse;
mod choices;
mod client;
mod hydration;
mod models;
mod models_extended;
mod parsers;
mod payloads;
mod query;

pub use auth::ServiceNowConnector;
pub use models::*;
pub use models_extended::*;
pub use parsers::{
    normalize_snow_severity, normalize_snow_status, parse_servicenow_incident,
    parse_servicenow_incident_to_alert,
};
pub use payloads::map_servicenow_closeout_state;
pub use query::{
    extract_dv_pair, format_escalated_closing_note, is_forbidden_invisible_unicode,
    sanitize_attachment_filename, sanitize_snow_exact_identity, sanitize_snow_query_term,
    validate_catalog_var_name, validate_extra_field_name, validate_servicenow_reference_table,
    validate_servicenow_table, validate_servicenow_url, validate_snow_hex_sys_id,
    validate_snow_sys_id, validate_snow_ticket_number, SNOW_RECORD_TABLES, SNOW_REFERENCE_TABLES,
};

use crate::provider::CloseoutWritebackResult;
use crate::ConnectorError;
use soclens_core::AlertQueueItem;
use std::collections::BTreeMap;

impl ServiceNowConnector {
    pub async fn check_connection(&self) -> Result<String, ConnectorError> {
        self.check_connection_with(&self.transport()).await
    }

    pub async fn fetch_incidents(
        &self,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        self.fetch_incidents_with(&self.transport(), workspace_id, limit)
            .await
    }

    pub async fn fetch_journal_entries(
        &self,
        sys_id: &str,
    ) -> Result<Vec<ServiceNowJournalEntry>, ConnectorError> {
        self.fetch_journal_entries_with(&self.transport(), sys_id)
            .await
    }

    pub async fn get_incident(
        &self,
        sys_id_or_number: &str,
    ) -> Result<ServiceNowIncidentDetail, ConnectorError> {
        self.get_incident_with(&self.transport(), sys_id_or_number)
            .await
    }

    pub async fn get_record(
        &self,
        table: Option<&str>,
        sys_id_or_number: &str,
    ) -> Result<ServiceNowIncidentDetail, ConnectorError> {
        self.get_record_with(&self.transport(), table, sys_id_or_number)
            .await
    }

    pub async fn search_incidents(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowIncident>, ConnectorError> {
        self.search_incidents_with(&self.transport(), query, limit)
            .await
    }

    pub async fn search_records(
        &self,
        table: Option<&str>,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowIncident>, ConnectorError> {
        self.search_records_with(&self.transport(), table, query, limit)
            .await
    }

    pub async fn lookup_ci(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowCi>, ConnectorError> {
        self.lookup_ci_with(&self.transport(), query, limit).await
    }

    pub async fn lookup_user(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<ServiceNowUserLookupResult, ConnectorError> {
        self.lookup_user_with(&self.transport(), query, limit).await
    }

    pub async fn create_incident(
        &self,
        req: &ServiceNowCreateIncidentRequest,
    ) -> Result<ServiceNowCreatedIncident, ConnectorError> {
        self.create_incident_with(&self.transport(), req).await
    }

    pub async fn create_record(
        &self,
        req: &ServiceNowCreateRecordRequest,
    ) -> Result<ServiceNowCreatedRecord, ConnectorError> {
        self.create_record_with(&self.transport(), req).await
    }

    pub async fn create_ritm(
        &self,
        req: &ServiceNowCreateRecordRequest,
    ) -> Result<ServiceNowCreatedRecord, ConnectorError> {
        self.create_ritm_with(&self.transport(), req).await
    }

    pub async fn create_change_request(
        &self,
        req: &ServiceNowCreateChangeRequest,
    ) -> Result<ServiceNowCreatedRecord, ConnectorError> {
        self.create_change_request_with(&self.transport(), req)
            .await
    }

    pub async fn list_catalog_items(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowCatalogItem>, ConnectorError> {
        self.list_catalog_items_with(&self.transport(), query, limit)
            .await
    }

    pub async fn get_catalog_item(
        &self,
        cat_item_sys_id: &str,
    ) -> Result<ServiceNowCatalogItem, ConnectorError> {
        self.get_catalog_item_with(&self.transport(), cat_item_sys_id)
            .await
    }

    pub async fn search_accounts(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowAccount>, ConnectorError> {
        self.search_accounts_with(&self.transport(), query, limit)
            .await
    }

    pub async fn search_contacts(
        &self,
        query: &str,
        account_sys_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ServiceNowContact>, ConnectorError> {
        self.search_contacts_with(&self.transport(), query, account_sys_id, limit)
            .await
    }

    pub async fn search_products(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowProduct>, ConnectorError> {
        self.search_products_with(&self.transport(), query, limit)
            .await
    }

    pub async fn search_groups(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowGroup>, ConnectorError> {
        self.search_groups_with(&self.transport(), query, limit)
            .await
    }

    pub async fn search_assignees(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowUser>, ConnectorError> {
        self.search_assignees_with(&self.transport(), query, limit)
            .await
    }

    pub async fn find_active_assignees_exact(
        &self,
        identity: &str,
    ) -> Result<Vec<ServiceNowUser>, ConnectorError> {
        self.find_active_assignees_exact_with(&self.transport(), identity)
            .await
    }

    pub async fn fetch_table_choices(
        &self,
        table: &str,
    ) -> Result<BTreeMap<String, Vec<ServiceNowChoice>>, ConnectorError> {
        self.fetch_table_choices_with(&self.transport(), table)
            .await
    }

    pub async fn hydrate_options(
        &self,
        table: Option<&str>,
        query: Option<&str>,
        account_sys_id: Option<&str>,
        limit: usize,
    ) -> Result<ServiceNowHydrationBundle, ConnectorError> {
        self.hydrate_options_with(&self.transport(), table, query, account_sys_id, limit)
            .await
    }

    pub async fn update_closeout(
        &self,
        req: &ServiceNowCloseoutRequest,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        self.update_closeout_with(&self.transport(), req).await
    }

    pub async fn list_attachments(
        &self,
        table_name: &str,
        table_sys_id: &str,
    ) -> Result<Vec<ServiceNowAttachment>, ConnectorError> {
        self.list_attachments_with(&self.transport(), table_name, table_sys_id)
            .await
    }

    pub async fn update_record(
        &self,
        req: &ServiceNowUpdateRecordRequest,
    ) -> Result<ServiceNowUpdatedRecord, ConnectorError> {
        self.update_record_with(&self.transport(), req).await
    }

    pub async fn assign_record(
        &self,
        table: Option<&str>,
        sys_id: &str,
        assigned_to: Option<&str>,
        assignment_group: Option<&str>,
    ) -> Result<ServiceNowUpdatedRecord, ConnectorError> {
        self.assign_record_with(
            &self.transport(),
            table,
            sys_id,
            assigned_to,
            assignment_group,
        )
        .await
    }

    pub async fn post_journal_note(
        &self,
        table: Option<&str>,
        sys_id: &str,
        note: &str,
        customer_visible: bool,
    ) -> Result<ServiceNowUpdatedRecord, ConnectorError> {
        self.post_journal_note_with(&self.transport(), table, sys_id, note, customer_visible)
            .await
    }

    pub async fn upload_attachment_text(
        &self,
        table_name: &str,
        table_sys_id: &str,
        file_name: &str,
        content_type: &str,
        text_body: &str,
    ) -> Result<ServiceNowAttachment, ConnectorError> {
        self.upload_attachment_text_with(
            &self.transport(),
            table_name,
            table_sys_id,
            file_name,
            content_type,
            text_body,
        )
        .await
    }
}
