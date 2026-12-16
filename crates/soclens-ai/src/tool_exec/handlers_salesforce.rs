//! Strictly read-only AI tool handlers for Salesforce Service Cloud Cases,
//! CaseComments, and hydrated Users/Queues/Accounts/Contacts.

use super::helpers::{
    blocked_out, err_out, missing_arg_out, not_configured_out, ok_out, setting_str,
};
use super::{tenant_matches_scope, ToolExecutionOutput};
use crate::learning::discover_salesforce_tenant_and_unmapped_fields;
use crate::orchestrator::ChatTurnParams;
use serde_json::{json, Map, Value};
use soclens_connectors::salesforce::{
    resolve_salesforce_instances, validate_sf_id, SalesforceAccount, SalesforceCase,
    SalesforceCaseFilter, SalesforceClient, SalesforceConfig, SalesforceContact,
    SalesforceHydrationBundle,
};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_connectors::ConnectorError;
use soclens_core::redaction::redact_secrets;
use soclens_storage::{audit_repo, StorageEngine};
use std::collections::HashSet;

fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn arg_usize(args: &Value, key: &str, default_val: usize, max_val: usize) -> usize {
    args.get(key)
        .and_then(Value::as_u64)
        .map(|v| (v as usize).clamp(1, max_val))
        .unwrap_or(default_val)
}

fn is_salesforce_setting_disabled(params: &ChatTurnParams) -> bool {
    let raw = setting_str(params, "salesforce_enabled");
    raw.eq_ignore_ascii_case("false") || raw == "0"
}

fn resolve_target_sf_config(
    params: &ChatTurnParams,
    instance_id: Option<&str>,
) -> Result<SalesforceConfig, Box<ToolExecutionOutput>> {
    if is_salesforce_setting_disabled(params) {
        return Err(Box::new(blocked_out(
            "Salesforce connector is disabled",
            "Salesforce connector is disabled in settings (`salesforce_enabled = false`).",
        )));
    }
    let instances = resolve_salesforce_instances(&params.settings, &params.secrets);
    if let Some(wanted) = instance_id.map(str::trim).filter(|s| !s.is_empty()) {
        let Some(cfg) = instances
            .into_iter()
            .find(|c| c.instance_id.eq_ignore_ascii_case(wanted))
        else {
            return Err(Box::new(not_configured_out(
                "Salesforce",
                &format!(
                    "instance '{}' is not configured or disabled",
                    redact_secrets(wanted)
                ),
            )));
        };
        if !cfg.has_credentials() {
            return Err(Box::new(not_configured_out(
                "Salesforce",
                &format!(
                    "credentials required for instance '{}'",
                    redact_secrets(wanted)
                ),
            )));
        }
        return Ok(cfg);
    }
    instances
        .into_iter()
        .find(SalesforceConfig::has_credentials)
        .ok_or_else(|| {
            Box::new(not_configured_out(
                "Salesforce",
                "base URL and credentials required",
            ))
        })
}

fn candidates_match_sf_tenant(
    account_name: Option<&str>,
    account_id: Option<&str>,
    account_number: Option<&str>,
    active_tenant: &str,
    configured_fields: &[String],
) -> bool {
    let (discovered, _, scope, _) = discover_salesforce_tenant_and_unmapped_fields(
        account_name,
        account_id,
        account_number,
        &Map::new(),
        configured_fields,
    );
    let mut candidates: Vec<&str> = Vec::new();
    if let Some(n) = account_name.map(str::trim).filter(|s| !s.is_empty()) {
        candidates.push(n);
    }
    if let Some(id) = account_id.map(str::trim).filter(|s| !s.is_empty()) {
        candidates.push(id);
    }
    if let Some(num) = account_number.map(str::trim).filter(|s| !s.is_empty()) {
        candidates.push(num);
    }
    if scope == "tenant" && !discovered.trim().is_empty() {
        candidates.push(discovered.trim());
    }

    let active = active_tenant.trim();
    if active.is_empty() || active.eq_ignore_ascii_case("global") {
        // Global scope only sees explicitly unscoped or `global` records.
        return candidates.is_empty()
            || candidates.iter().all(|c| c.eq_ignore_ascii_case("global"));
    }
    if candidates.is_empty() {
        // Fail closed: tenant-scoped triage never exposes unattributed records.
        return false;
    }
    candidates
        .iter()
        .filter(|c| !c.eq_ignore_ascii_case("global"))
        .any(|c| tenant_matches_scope(c, active))
}

fn case_matches_tenant(
    case: &SalesforceCase,
    active_tenant: &str,
    configured_fields: &[String],
) -> bool {
    candidates_match_sf_tenant(
        (!case.account_name.trim().is_empty()).then_some(case.account_name.as_str()),
        (!case.account_id.trim().is_empty()).then_some(case.account_id.as_str()),
        None,
        active_tenant,
        configured_fields,
    )
}

fn account_matches_tenant(
    acct: &SalesforceAccount,
    active_tenant: &str,
    configured_fields: &[String],
) -> bool {
    candidates_match_sf_tenant(
        (!acct.name.trim().is_empty()).then_some(acct.name.as_str()),
        (!acct.id.trim().is_empty()).then_some(acct.id.as_str()),
        (!acct.account_number.trim().is_empty()).then_some(acct.account_number.as_str()),
        active_tenant,
        configured_fields,
    )
}

fn map_sf_err(summary: &str, err: ConnectorError) -> ToolExecutionOutput {
    match err {
        ConnectorError::GuardBlocked(reason) => blocked_out(format!("{summary}: {reason}"), reason),
        ConnectorError::NotConfigured(detail) => not_configured_out("Salesforce", &detail),
        other => err_out(summary, other),
    }
}

async fn load_cached_bundle(
    storage: &StorageEngine,
    instance_id: &str,
) -> Option<SalesforceHydrationBundle> {
    let key = format!("salesforce_hydrated_cache:{instance_id}");
    let raw = audit_repo::get_kv_setting(&storage.pool, &key)
        .await
        .ok()??;
    serde_json::from_str::<SalesforceHydrationBundle>(&raw).ok()
}

pub async fn execute_salesforce_tool(
    storage: &StorageEngine,
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
) -> ToolExecutionOutput {
    execute_salesforce_tool_inner(storage, params, tool_name, args, None).await
}

pub async fn execute_salesforce_tool_with_transport(
    storage: &StorageEngine,
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
    tx: &dyn HttpJsonTransport,
) -> ToolExecutionOutput {
    execute_salesforce_tool_inner(storage, params, tool_name, args, Some(tx)).await
}

async fn execute_salesforce_tool_inner(
    storage: &StorageEngine,
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
    tx_opt: Option<&dyn HttpJsonTransport>,
) -> ToolExecutionOutput {
    let instance_id = arg_str(args, "instance_id");
    let cfg = match resolve_target_sf_config(params, instance_id) {
        Ok(c) => c,
        Err(out) => return *out,
    };
    let inst_id = cfg.instance_id.clone();
    let client = SalesforceClient::new(cfg);
    let live_tx = client.transport();
    let tx: &dyn HttpJsonTransport = tx_opt.unwrap_or(&live_tx);
    let tenant_fields = &params.policy.env_tenant_fields;

    match tool_name {
        "sf_search_cases" => {
            let filter = SalesforceCaseFilter {
                status: arg_str(args, "status").map(str::to_string),
                priority: arg_str(args, "priority").map(str::to_string),
                owner_id: arg_str(args, "owner_id").map(str::to_string),
                account_id: arg_str(args, "account_id").map(str::to_string),
                case_type: arg_str(args, "case_type").map(str::to_string),
                origin: arg_str(args, "origin").map(str::to_string),
                created_after: arg_str(args, "created_after").map(str::to_string),
                created_before: arg_str(args, "created_before").map(str::to_string),
                keyword: arg_str(args, "keyword").map(str::to_string),
                limit: Some(arg_usize(args, "limit", 25, 100)),
            };
            match client.search_cases_with(tx, &filter).await {
                Ok(cases) => {
                    let scoped: Vec<SalesforceCase> = cases
                        .into_iter()
                        .filter(|c| case_matches_tenant(c, &params.tenant_id, tenant_fields))
                        .collect();
                    let count = scoped.len();
                    ok_out(
                        format!("Found {count} Salesforce Case(s) in '{inst_id}'."),
                        json!({ "instance_id": inst_id, "count": count, "cases": scoped }),
                    )
                }
                Err(e) => map_sf_err("Salesforce case search failed", e),
            }
        }
        "sf_get_case" => {
            let Some(case_id) = arg_str(args, "case_id") else {
                return missing_arg_out(tool_name, "case_id");
            };
            match client.get_case_with(tx, case_id).await {
                Ok(detail) => {
                    if !case_matches_tenant(&detail.case, &params.tenant_id, tenant_fields) {
                        return blocked_out(
                            "Blocked cross-tenant Salesforce Case access",
                            format!("Case {case_id} is outside the active tenant scope."),
                        );
                    }
                    ok_out(
                        format!(
                            "Retrieved Salesforce Case {} ({} comments).",
                            detail.case.case_number,
                            detail.comments.len()
                        ),
                        json!({ "instance_id": inst_id, "detail": detail }),
                    )
                }
                Err(e) => map_sf_err("Salesforce get_case failed", e),
            }
        }
        "sf_get_case_comments" => {
            let Some(case_id) = arg_str(args, "case_id") else {
                return missing_arg_out(tool_name, "case_id");
            };
            let valid_id = match validate_sf_id(case_id) {
                Ok(id) => id,
                Err(e) => return map_sf_err("Invalid Salesforce case_id", e),
            };
            // Fail closed: fetch parent Case first to enforce strict tenant scope before
            // exposing any CaseComment entries.
            let case_soql = format!(
                "SELECT Id, CaseNumber, AccountId, Account.Name FROM Case WHERE Id = '{valid_id}' LIMIT 1"
            );
            let records = match client.query_soql_with(tx, &case_soql).await {
                Ok(r) => r,
                Err(e) => return map_sf_err("Salesforce Case tenant check failed", e),
            };
            let Some(parent_rec) = records.first() else {
                return err_out(
                    "Salesforce Case not found",
                    format!("Salesforce Case '{valid_id}' was not found."),
                );
            };
            let parent_case = SalesforceCase {
                id: valid_id.clone(),
                account_id: parent_rec
                    .get("AccountId")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string(),
                account_name: parent_rec
                    .get("Account")
                    .and_then(|a| a.get("Name"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string(),
                ..SalesforceCase::default()
            };
            if !case_matches_tenant(&parent_case, &params.tenant_id, tenant_fields) {
                return blocked_out(
                    "Blocked cross-tenant Salesforce CaseComment access",
                    format!("Case {valid_id} is outside the active tenant scope."),
                );
            }

            let limit = arg_usize(args, "limit", 50, 200);
            match client.get_case_comments_with(tx, &valid_id, limit).await {
                Ok(comments) => {
                    let count = comments.len();
                    ok_out(
                        format!("Fetched {count} CaseComment(s) for Case {valid_id}."),
                        json!({ "instance_id": inst_id, "case_id": valid_id, "comments": comments }),
                    )
                }
                Err(e) => map_sf_err("Salesforce get_case_comments failed", e),
            }
        }
        "sf_list_hydrated_users" => {
            let limit = arg_usize(args, "limit", 50, 200);
            if let Some(bundle) = load_cached_bundle(storage, &inst_id).await {
                let users: Vec<_> = bundle.users.into_iter().take(limit).collect();
                let queues: Vec<_> = bundle.queues.into_iter().take(limit).collect();
                return ok_out(
                    format!(
                        "Loaded {} hydrated Salesforce user(s) and {} queue(s) from cache.",
                        users.len(),
                        queues.len()
                    ),
                    json!({ "instance_id": inst_id, "source": "cache", "users": users, "queues": queues }),
                );
            }
            match client.list_active_users_with(tx, limit).await {
                Ok(users) => {
                    let queues = client.list_queues_with(tx, limit).await.unwrap_or_default();
                    ok_out(
                        format!(
                            "Queried {} Salesforce user(s) and {} queue(s).",
                            users.len(),
                            queues.len()
                        ),
                        json!({ "instance_id": inst_id, "source": "live", "users": users, "queues": queues }),
                    )
                }
                Err(e) => map_sf_err("Salesforce user lookup failed", e),
            }
        }
        "sf_list_hydrated_accounts" => {
            let limit = arg_usize(args, "limit", 50, 200);
            if let Some(bundle) = load_cached_bundle(storage, &inst_id).await {
                let accounts: Vec<SalesforceAccount> = bundle
                    .accounts
                    .into_iter()
                    .filter(|a| account_matches_tenant(a, &params.tenant_id, tenant_fields))
                    .take(limit)
                    .collect();
                let acct_ids: HashSet<&str> = accounts
                    .iter()
                    .map(|a| a.id.trim())
                    .filter(|id| !id.is_empty())
                    .collect();
                let contacts: Vec<SalesforceContact> = bundle
                    .contacts
                    .into_iter()
                    .filter(|c| {
                        let cid = c.account_id.trim();
                        !cid.is_empty() && acct_ids.contains(cid)
                    })
                    .take(limit)
                    .collect();
                let (_, _, _, unmapped_tenant_fields) =
                    discover_salesforce_tenant_and_unmapped_fields(
                        accounts.first().map(|a| a.name.as_str()),
                        accounts.first().map(|a| a.id.as_str()),
                        accounts.first().map(|a| a.account_number.as_str()),
                        &Map::new(),
                        tenant_fields,
                    );
                return ok_out(
                    format!(
                        "Loaded {} hydrated Salesforce account(s) and {} contact(s) from cache.",
                        accounts.len(),
                        contacts.len()
                    ),
                    json!({
                        "instance_id": inst_id,
                        "source": "cache",
                        "accounts": accounts,
                        "contacts": contacts,
                        "unmapped_tenant_fields": unmapped_tenant_fields
                    }),
                );
            }
            match client.list_accounts_with(tx, limit).await {
                Ok(accounts) => {
                    let scoped: Vec<SalesforceAccount> = accounts
                        .into_iter()
                        .filter(|a| account_matches_tenant(a, &params.tenant_id, tenant_fields))
                        .collect();
                    let acct_ids: HashSet<&str> = scoped
                        .iter()
                        .map(|a| a.id.trim())
                        .filter(|id| !id.is_empty())
                        .collect();
                    let contacts: Vec<SalesforceContact> = client
                        .list_contacts_with(tx, limit)
                        .await
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|c| {
                            let cid = c.account_id.trim();
                            !cid.is_empty() && acct_ids.contains(cid)
                        })
                        .collect();
                    let (_, _, _, unmapped_tenant_fields) =
                        discover_salesforce_tenant_and_unmapped_fields(
                            scoped.first().map(|a| a.name.as_str()),
                            scoped.first().map(|a| a.id.as_str()),
                            scoped.first().map(|a| a.account_number.as_str()),
                            &Map::new(),
                            tenant_fields,
                        );
                    ok_out(
                        format!(
                            "Queried {} Salesforce account(s) and {} contact(s).",
                            scoped.len(),
                            contacts.len()
                        ),
                        json!({
                            "instance_id": inst_id,
                            "source": "live",
                            "accounts": scoped,
                            "contacts": contacts,
                            "unmapped_tenant_fields": unmapped_tenant_fields
                        }),
                    )
                }
                Err(e) => map_sf_err("Salesforce account lookup failed", e),
            }
        }
        _ => err_out(
            "Unsupported Salesforce tool",
            format!("Unsupported Salesforce tool '{tool_name}'."),
        ),
    }
}
