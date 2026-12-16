//! Salesforce Service Cloud reference data hydration: Users, Queues, Accounts,
//! Contacts, and Case SObject Describe picklists with graceful permission-error degradation.

use super::auth::SalesforceClient;
use super::models::{
    SalesforceAccount, SalesforceCasePicklists, SalesforceContact, SalesforceHydrationBundle,
    SalesforcePicklistValue, SalesforceQueue, SalesforceRecordTypeInfo, SalesforceUser,
};
use super::soql::MAX_SOQL_LIMIT;
use crate::transport::{HttpJsonTransport, TransportRequest};
use crate::ConnectorError;
use chrono::Utc;
use serde_json::Value;
use soclens_core::redaction::redact_secrets;

fn s(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string()
}

fn parse_picklist_values(field: &Value) -> Vec<SalesforcePicklistValue> {
    field
        .get("picklistValues")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let value = s(item, "value");
                    if value.is_empty() {
                        return None;
                    }
                    let label = {
                        let l = s(item, "label");
                        if l.is_empty() {
                            value.clone()
                        } else {
                            l
                        }
                    };
                    Some(SalesforcePicklistValue {
                        value,
                        label,
                        active: item.get("active").and_then(Value::as_bool).unwrap_or(true),
                        default_value: item
                            .get("defaultValue")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    })
                })
                .filter(|p| p.active)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_case_describe(val: &Value) -> SalesforceCasePicklists {
    let mut out = SalesforceCasePicklists::default();
    if let Some(fields) = val.get("fields").and_then(Value::as_array) {
        for f in fields {
            match s(f, "name").as_str() {
                "Status" => out.status = parse_picklist_values(f),
                "Priority" => out.priority = parse_picklist_values(f),
                "Origin" => out.origin = parse_picklist_values(f),
                "Type" => out.case_type = parse_picklist_values(f),
                "Reason" => out.reason = parse_picklist_values(f),
                _ => {}
            }
        }
    }
    if let Some(rts) = val.get("recordTypeInfos").and_then(Value::as_array) {
        out.record_types = rts
            .iter()
            .filter_map(|rt| {
                let id = s(rt, "recordTypeId");
                if id.is_empty() {
                    return None;
                }
                Some(SalesforceRecordTypeInfo {
                    record_type_id: id,
                    name: s(rt, "name"),
                    developer_name: s(rt, "developerName"),
                    available: rt
                        .get("available")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    default_record_type_mapping: rt
                        .get("defaultRecordTypeMapping")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                })
            })
            .filter(|rt| rt.available)
            .collect();
    }
    out
}

fn is_permission_or_missing_err(err: &ConnectorError) -> bool {
    matches!(
        err,
        ConnectorError::Upstream {
            status: 403 | 404,
            ..
        }
    )
}

impl SalesforceClient {
    pub async fn list_active_users_with(
        &self,
        tx: &dyn HttpJsonTransport,
        limit: usize,
    ) -> Result<Vec<SalesforceUser>, ConnectorError> {
        let lim = limit.clamp(1, MAX_SOQL_LIMIT);
        let soql = format!(
            "SELECT Id, Name, Email, Username, IsActive FROM User WHERE IsActive = true AND UserType = 'Standard' ORDER BY Name ASC LIMIT {lim}"
        );
        let recs = self.query_soql_with(tx, &soql).await?;
        Ok(recs
            .iter()
            .map(|r| SalesforceUser {
                id: s(r, "Id"),
                name: s(r, "Name"),
                email: s(r, "Email"),
                username: s(r, "Username"),
                is_active: r.get("IsActive").and_then(Value::as_bool).unwrap_or(true),
            })
            .collect())
    }

    pub async fn list_queues_with(
        &self,
        tx: &dyn HttpJsonTransport,
        limit: usize,
    ) -> Result<Vec<SalesforceQueue>, ConnectorError> {
        let lim = limit.clamp(1, MAX_SOQL_LIMIT);
        let soql = format!(
            "SELECT Id, Name, DeveloperName, Email FROM Group WHERE Type = 'Queue' ORDER BY Name ASC LIMIT {lim}"
        );
        let recs = self.query_soql_with(tx, &soql).await?;
        Ok(recs
            .iter()
            .map(|r| SalesforceQueue {
                id: s(r, "Id"),
                name: s(r, "Name"),
                developer_name: s(r, "DeveloperName"),
                email: s(r, "Email"),
            })
            .collect())
    }

    pub async fn list_accounts_with(
        &self,
        tx: &dyn HttpJsonTransport,
        limit: usize,
    ) -> Result<Vec<SalesforceAccount>, ConnectorError> {
        let lim = limit.clamp(1, MAX_SOQL_LIMIT);
        let soql = format!(
            "SELECT Id, Name, Type, Industry, AccountNumber, Website FROM Account ORDER BY Name ASC LIMIT {lim}"
        );
        let recs = self.query_soql_with(tx, &soql).await?;
        Ok(recs
            .iter()
            .map(|r| SalesforceAccount {
                id: s(r, "Id"),
                name: s(r, "Name"),
                account_type: s(r, "Type"),
                industry: s(r, "Industry"),
                account_number: s(r, "AccountNumber"),
                website: s(r, "Website"),
            })
            .collect())
    }

    pub async fn list_contacts_with(
        &self,
        tx: &dyn HttpJsonTransport,
        limit: usize,
    ) -> Result<Vec<SalesforceContact>, ConnectorError> {
        let lim = limit.clamp(1, MAX_SOQL_LIMIT);
        let soql = format!(
            "SELECT Id, Name, Email, AccountId, Title FROM Contact ORDER BY Name ASC LIMIT {lim}"
        );
        let recs = self.query_soql_with(tx, &soql).await?;
        Ok(recs
            .iter()
            .map(|r| SalesforceContact {
                id: s(r, "Id"),
                name: s(r, "Name"),
                email: s(r, "Email"),
                account_id: s(r, "AccountId"),
                title: s(r, "Title"),
            })
            .collect())
    }

    pub async fn describe_case_picklists_with(
        &self,
        tx: &dyn HttpJsonTransport,
    ) -> Result<SalesforceCasePicklists, ConnectorError> {
        let val = self
            .execute_authed_json(tx, |base, ver| {
                TransportRequest::get(format!("{base}/services/data/{ver}/sobjects/Case/describe"))
            })
            .await?;
        Ok(parse_case_describe(&val))
    }

    /// Hydrate Users, Queues, Accounts, Contacts, and Case Describe picklists.
    /// Permission-restricted (403/404) sub-queries record warnings rather than aborting hydration.
    pub async fn hydrate_reference_data_with(
        &self,
        tx: &dyn HttpJsonTransport,
        limit: usize,
    ) -> Result<SalesforceHydrationBundle, ConnectorError> {
        let mut bundle = SalesforceHydrationBundle {
            instance_id: self.config.instance_id.clone(),
            hydrated_at: Utc::now().to_rfc3339(),
            ..SalesforceHydrationBundle::default()
        };

        match self.list_active_users_with(tx, limit).await {
            Ok(v) => bundle.users = v,
            Err(e) if is_permission_or_missing_err(&e) => {
                bundle.warnings.push(format!(
                    "User hydration skipped: {}",
                    redact_secrets(&e.to_string())
                ));
            }
            Err(e) => return Err(e),
        }
        match self.list_queues_with(tx, limit).await {
            Ok(v) => bundle.queues = v,
            Err(e) if is_permission_or_missing_err(&e) => {
                bundle.warnings.push(format!(
                    "Queue hydration skipped: {}",
                    redact_secrets(&e.to_string())
                ));
            }
            Err(e) => return Err(e),
        }
        match self.list_accounts_with(tx, limit).await {
            Ok(v) => bundle.accounts = v,
            Err(e) if is_permission_or_missing_err(&e) => {
                bundle.warnings.push(format!(
                    "Account hydration skipped: {}",
                    redact_secrets(&e.to_string())
                ));
            }
            Err(e) => return Err(e),
        }
        match self.list_contacts_with(tx, limit).await {
            Ok(v) => bundle.contacts = v,
            Err(e) if is_permission_or_missing_err(&e) => {
                bundle.warnings.push(format!(
                    "Contact hydration skipped: {}",
                    redact_secrets(&e.to_string())
                ));
            }
            Err(e) => return Err(e),
        }
        match self.describe_case_picklists_with(tx).await {
            Ok(v) => bundle.picklists = v,
            Err(e) if is_permission_or_missing_err(&e) => {
                bundle.warnings.push(format!(
                    "Case Describe skipped: {}",
                    redact_secrets(&e.to_string())
                ));
            }
            Err(e) => return Err(e),
        }

        Ok(bundle)
    }
}
