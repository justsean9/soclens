//! Standalone ServiceNow read/search/inspect Tauri IPC handlers with fail-closed RBAC,
//! denial forensic audit logging, and graceful ACL attachment handling.

use crate::commands::servicenow_types::{ServiceNowRecordDetailResult, ServiceNowSearchResult};
use crate::commands::servicenow_write::{
    audit_snow_denied, audit_snow_err, load_snow_connector, validate_opt_table, NOT_CONFIGURED_MSG,
};
use crate::commands::trio_actions::resolve_verified_actor;
use crate::state::AppState;
use soclens_connectors::servicenow::ServiceNowConnector;
use soclens_connectors::transport::HttpJsonTransport;
use soclens_connectors::ConnectorError;
use soclens_core::redaction::redact_secrets;

type SnowReadCtx = (
    String,
    Option<&'static str>,
    String,
    ServiceNowConnector,
    bool,
);

async fn prepare_snow_read_ctx(
    state: &AppState,
    action: &str,
    target: &str,
    table: Option<&str>,
) -> Result<SnowReadCtx, String> {
    let actor = resolve_verified_actor(state, action, target).await?;
    let valid_table =
        audit_snow_err(state, &actor, action, target, validate_opt_table(table)).await?;
    let (_, conn, ready) =
        audit_snow_err(state, &actor, action, target, load_snow_connector(state)).await?;
    let eff_table = valid_table
        .unwrap_or_else(|| conn.config.resolved_table().unwrap_or("incident"))
        .to_string();
    Ok((actor, valid_table, eff_table, conn, ready))
}

pub async fn servicenow_search_records_with_transport(
    state: &AppState,
    table: Option<String>,
    query: Option<String>,
    limit: Option<usize>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<ServiceNowSearchResult, String> {
    let raw_target = redact_secrets(
        table
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default"),
    );
    let (actor, valid_table, eff_table, conn, ready) = prepare_snow_read_ctx(
        state,
        "servicenow_search_records",
        &raw_target,
        table.as_deref(),
    )
    .await?;
    if !ready {
        return Ok(ServiceNowSearchResult {
            ok: false,
            table: eff_table,
            records: Vec::new(),
            message: NOT_CONFIGURED_MSG.into(),
        });
    }
    let q = query.unwrap_or_default();
    let lim = limit.unwrap_or(25).clamp(1, 50);
    let res = match tx_override {
        Some(tx) => conn.search_records_with(tx, valid_table, &q, lim).await,
        None => conn.search_records(valid_table, &q, lim).await,
    };
    match res {
        Ok(records) => Ok(ServiceNowSearchResult {
            ok: true,
            table: eff_table,
            message: format!("Found {} ServiceNow record(s).", records.len()),
            records,
        }),
        Err(ConnectorError::GuardBlocked(msg)) => {
            audit_snow_denied(state, &actor, "servicenow_search_records", &eff_table, &msg).await
        }
        Err(e) => Ok(ServiceNowSearchResult {
            ok: false,
            table: eff_table,
            records: Vec::new(),
            message: format!(
                "ServiceNow search failed: {}",
                redact_secrets(&e.to_string())
            ),
        }),
    }
}

pub async fn servicenow_get_record_with_transport(
    state: &AppState,
    table: Option<String>,
    sys_id_or_number: String,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<ServiceNowRecordDetailResult, String> {
    let clean_id = redact_secrets(sys_id_or_number.trim());
    let (actor, valid_table, eff_table, conn, ready) =
        prepare_snow_read_ctx(state, "servicenow_get_record", &clean_id, table.as_deref()).await?;
    if !ready {
        return Ok(ServiceNowRecordDetailResult {
            ok: false,
            table: eff_table,
            message: NOT_CONFIGURED_MSG.into(),
            ..ServiceNowRecordDetailResult::default()
        });
    }
    let detail_res = match tx_override {
        Some(tx) => {
            conn.get_record_with(tx, valid_table, &sys_id_or_number)
                .await
        }
        None => conn.get_record(valid_table, &sys_id_or_number).await,
    };
    match detail_res {
        Ok(detail) => {
            let attachments = if !detail.incident.sys_id.is_empty() {
                let att_res = match tx_override {
                    Some(tx) => {
                        conn.list_attachments_with(tx, &eff_table, &detail.incident.sys_id)
                            .await
                    }
                    None => {
                        conn.list_attachments(&eff_table, &detail.incident.sys_id)
                            .await
                    }
                };
                match att_res {
                    Ok(list) => list,
                    Err(ConnectorError::Upstream {
                        status: 400 | 403 | 404,
                        ..
                    }) => Vec::new(),
                    Err(ConnectorError::GuardBlocked(msg)) => {
                        return audit_snow_denied(
                            state,
                            &actor,
                            "servicenow_get_record",
                            &eff_table,
                            &msg,
                        )
                        .await;
                    }
                    Err(e) => {
                        return Ok(ServiceNowRecordDetailResult {
                            ok: false,
                            table: eff_table,
                            message: format!(
                                "ServiceNow attachment lookup failed: {}",
                                redact_secrets(&e.to_string())
                            ),
                            ..ServiceNowRecordDetailResult::default()
                        });
                    }
                }
            } else {
                Vec::new()
            };
            let num = detail.incident.number.clone();
            Ok(ServiceNowRecordDetailResult {
                ok: true,
                table: eff_table,
                record: Some(detail.incident),
                journal_entries: detail.journal_entries,
                attachments,
                message: format!("Loaded ServiceNow record {num}."),
            })
        }
        Err(ConnectorError::GuardBlocked(msg)) => {
            audit_snow_denied(state, &actor, "servicenow_get_record", &eff_table, &msg).await
        }
        Err(e) => Ok(ServiceNowRecordDetailResult {
            ok: false,
            table: eff_table,
            message: format!(
                "ServiceNow get_record failed: {}",
                redact_secrets(&e.to_string())
            ),
            ..ServiceNowRecordDetailResult::default()
        }),
    }
}
