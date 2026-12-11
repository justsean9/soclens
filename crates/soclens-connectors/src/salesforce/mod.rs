//! Salesforce Service Cloud connector (OAuth2, Cases, CaseComments, SOQL guard,
//! multi-instance config, and reference data hydration).

mod auth;
mod client;
mod hydration;
mod instances;
mod models;
mod soql;

pub use auth::{parse_salesforce_error_detail, SalesforceClient};
pub use instances::{
    canonicalize_salesforce_instances_json, parse_salesforce_instance_secret_key,
    resolve_salesforce_instances, sf_instance_secret_key, validate_salesforce_config_text,
    validate_salesforce_instance_slug, validate_salesforce_instances_json, SalesforceInstanceMeta,
    MAX_SALESFORCE_INSTANCES, MAX_SF_CLIENT_ID_LEN, MAX_SF_NAME_LEN, MAX_SF_USERNAME_LEN,
};
pub use models::*;
pub use soql::{
    build_case_filter_soql, escape_soql_literal, validate_readonly_soql, validate_sf_field_name,
    validate_sf_id, validate_soql_datetime, ALLOWED_SOQL_OBJECTS, DEFAULT_SOQL_LIMIT, MAX_SOQL_LEN,
    MAX_SOQL_LIMIT,
};

use crate::ConnectorError;
use serde_json::Value;

impl SalesforceClient {
    pub async fn check_connection(&self) -> Result<String, ConnectorError> {
        self.check_connection_with(&self.transport()).await
    }

    pub async fn query_soql(&self, soql: &str) -> Result<Vec<Value>, ConnectorError> {
        self.query_soql_with(&self.transport(), soql).await
    }

    pub async fn search_cases(
        &self,
        filter: &SalesforceCaseFilter,
    ) -> Result<Vec<SalesforceCase>, ConnectorError> {
        self.search_cases_with(&self.transport(), filter).await
    }

    pub async fn get_case(&self, case_id: &str) -> Result<SalesforceCaseDetail, ConnectorError> {
        self.get_case_with(&self.transport(), case_id).await
    }

    pub async fn get_case_comments(
        &self,
        case_id: &str,
        limit: usize,
    ) -> Result<Vec<SalesforceCaseComment>, ConnectorError> {
        self.get_case_comments_with(&self.transport(), case_id, limit)
            .await
    }

    pub async fn create_case(
        &self,
        req: &SalesforceCreateCaseRequest,
    ) -> Result<SalesforceCreatedRecord, ConnectorError> {
        self.create_case_with(&self.transport(), req).await
    }

    pub async fn update_case(
        &self,
        case_id: &str,
        req: &SalesforceUpdateCaseRequest,
    ) -> Result<(), ConnectorError> {
        self.update_case_with(&self.transport(), case_id, req).await
    }

    pub async fn assign_case(&self, case_id: &str, owner_id: &str) -> Result<(), ConnectorError> {
        self.assign_case_with(&self.transport(), case_id, owner_id)
            .await
    }

    pub async fn add_case_comment(
        &self,
        req: &SalesforceAddCommentRequest,
    ) -> Result<SalesforceCreatedRecord, ConnectorError> {
        self.add_case_comment_with(&self.transport(), req).await
    }

    pub async fn hydrate_reference_data(
        &self,
        limit: usize,
    ) -> Result<SalesforceHydrationBundle, ConnectorError> {
        self.hydrate_reference_data_with(&self.transport(), limit)
            .await
    }
}
