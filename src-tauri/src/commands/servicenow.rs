//! Standalone ServiceNow ticketing Tauri IPC commands:
//! multi-table query/inspect (with journal & attachment metadata), standalone record creation,
//! analyst-initiated updates, one-click Assign to Me, and local reference hydration cache refresh.

pub use crate::commands::servicenow_read::{
    servicenow_get_record_with_transport, servicenow_search_records_with_transport,
};
pub use crate::commands::servicenow_types::*;
pub use crate::commands::servicenow_write::{
    servicenow_assign_to_me_with_transport, servicenow_update_record_with_transport,
};

use crate::commands::servicenow_write::{
    audit_snow_err, check_comments_gate, check_snow_table_gate, clean_kv_map, load_snow_connector,
    validate_opt_table, NOT_CONFIGURED_MSG,
};
use crate::commands::trio_actions::{log_trio_audit, resolve_verified_actor};
use crate::commands::trio_actions_snow_hydrate::{
    cf_opt, clean_scale_digit, hydrate_servicenow_options_cached_with_transport, opt_redacted,
};
use crate::commands::trio_actions_snow_types::ServiceNowHydrateOptionsResult;
use crate::state::AppState;
use soclens_connectors::servicenow::{
    validate_catalog_var_name, validate_extra_field_name, validate_snow_hex_sys_id,
    ServiceNowCreateRecordRequest,
};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_connectors::ConnectorError;
use soclens_core::redaction::redact_secrets;
use tauri::State;

pub async fn servicenow_create_record_with_transport(
    state: &AppState,
    input: ServiceNowCreateInput,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<ServiceNowCreateRecordResult, String> {
    let raw_table = redact_secrets(
        input
            .table
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default"),
    );
    let actor = resolve_verified_actor(state, "servicenow_create_record", &raw_table).await?;
    let valid_opt = audit_snow_err(
        state,
        &actor,
        "servicenow_create_record",
        &raw_table,
        validate_opt_table(input.table.as_deref()),
    )
    .await?;
    let (settings, conn, ready) = audit_snow_err(
        state,
        &actor,
        "servicenow_create_record",
        &raw_table,
        load_snow_connector(state),
    )
    .await?;
    let valid_table = match valid_opt {
        Some(t) => t,
        None => {
            audit_snow_err(
                state,
                &actor,
                "servicenow_create_record",
                &raw_table,
                conn.config.resolved_table().map_err(|e| e.to_string()),
            )
            .await?
        }
    };
    let clean_short = redact_secrets(input.short_description.trim());
    if clean_short.is_empty() {
        let msg = "Validation error: short_description cannot be empty.".to_string();
        log_trio_audit(
            state,
            &actor,
            "servicenow_create_record",
            valid_table,
            "denied",
            &msg,
        )
        .await;
        return Err(msg);
    }
    check_comments_gate(
        state,
        &actor,
        "servicenow_create_record",
        valid_table,
        input.comments.as_deref(),
        input.confirmed_customer_visible,
    )
    .await?;
    check_snow_table_gate(
        state,
        &actor,
        "servicenow_create_record",
        valid_table,
        valid_table,
        input.confirmed_snow,
        "creation",
    )
    .await?;
    let [clean_pri, clean_urg, clean_imp] = audit_snow_err(
        state,
        &actor,
        "servicenow_create_record",
        valid_table,
        (|| -> Result<[Option<String>; 3], String> {
            Ok([
                clean_scale_digit(input.priority.as_deref(), "priority")?,
                clean_scale_digit(input.urgency.as_deref(), "urgency")?,
                clean_scale_digit(input.impact.as_deref(), "impact")?,
            ])
        })(),
    )
    .await?;
    let clean_extra = audit_snow_err(
        state,
        &actor,
        "servicenow_create_record",
        valid_table,
        clean_kv_map(input.extra_fields, validate_extra_field_name),
    )
    .await?;
    let clean_vars = audit_snow_err(
        state,
        &actor,
        "servicenow_create_record",
        valid_table,
        clean_kv_map(input.catalog_variables, validate_catalog_var_name),
    )
    .await?;
    let clean_cat = match input
        .cat_item_sys_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(id) => Some(
            audit_snow_err(
                state,
                &actor,
                "servicenow_create_record",
                valid_table,
                validate_snow_hex_sys_id(id).map_err(|e| e.to_string()),
            )
            .await?,
        ),
        None => None,
    };
    if !ready {
        log_trio_audit(
            state,
            &actor,
            "servicenow_create_record",
            valid_table,
            "not_configured",
            NOT_CONFIGURED_MSG,
        )
        .await;
        return Ok(ServiceNowCreateRecordResult {
            ok: false,
            table: valid_table.into(),
            message: NOT_CONFIGURED_MSG.into(),
            ..ServiceNowCreateRecordResult::default()
        });
    }
    let req = ServiceNowCreateRecordRequest {
        table: Some(valid_table.into()),
        short_description: clean_short.clone(),
        description: redact_secrets(input.description.trim()),
        account: opt_redacted(input.account_sys_id),
        contact: opt_redacted(input.contact_sys_id),
        caller_id: opt_redacted(input.caller_sys_id),
        requested_for: opt_redacted(input.requested_for_sys_id),
        product: opt_redacted(input.product_sys_id),
        cmdb_ci: opt_redacted(input.cmdb_ci_sys_id),
        assignment_group: opt_redacted(input.assignment_group_sys_id)
            .or_else(|| cf_opt(&settings, "servicenow_default_assignment_group")),
        assigned_to: opt_redacted(input.assigned_to_sys_id),
        category: opt_redacted(input.category)
            .or_else(|| cf_opt(&settings, "servicenow_default_category")),
        subcategory: opt_redacted(input.subcategory),
        contact_type: opt_redacted(input.contact_type),
        priority: clean_pri,
        urgency: clean_urg,
        impact: clean_imp,
        work_notes: opt_redacted(input.work_notes),
        comments: opt_redacted(input.comments),
        cat_item: clean_cat,
        change_type: opt_redacted(input.change_type),
        justification: opt_redacted(input.justification),
        backout_plan: opt_redacted(input.backout_plan),
        implementation_plan: opt_redacted(input.implementation_plan),
        test_plan: opt_redacted(input.test_plan),
        risk_impact_analysis: opt_redacted(input.risk_impact_analysis),
        catalog_variables: clean_vars,
        extra_fields: clean_extra,
        ..ServiceNowCreateRecordRequest::default()
    };
    let res = match tx_override {
        Some(tx) => conn.create_record_with(tx, &req).await,
        None => conn.create_record(&req).await,
    };
    match res {
        Ok(rec) => {
            let num = redact_secrets(&rec.number);
            log_trio_audit(
                state,
                &actor,
                "servicenow_create_record",
                &num,
                "ok",
                &format!("table={} number={num} short={clean_short}", rec.table),
            )
            .await;
            Ok(ServiceNowCreateRecordResult {
                ok: true,
                table: rec.table,
                sys_id: redact_secrets(&rec.sys_id),
                number: num.clone(),
                request_number: redact_secrets(&rec.request_number),
                url: redact_secrets(&rec.url),
                message: format!("Created ServiceNow {valid_table} {num}."),
            })
        }
        Err(ConnectorError::GuardBlocked(msg)) => {
            let clean = redact_secrets(&msg);
            log_trio_audit(
                state,
                &actor,
                "servicenow_create_record",
                valid_table,
                "denied",
                &clean,
            )
            .await;
            Err(clean)
        }
        Err(e) => {
            let msg = format!(
                "ServiceNow create failed: {}",
                redact_secrets(&e.to_string())
            );
            log_trio_audit(
                state,
                &actor,
                "servicenow_create_record",
                valid_table,
                "error",
                &msg,
            )
            .await;
            Ok(ServiceNowCreateRecordResult {
                ok: false,
                table: valid_table.into(),
                message: msg,
                ..ServiceNowCreateRecordResult::default()
            })
        }
    }
}

pub async fn servicenow_refresh_hydration_cache_with_transport(
    state: &AppState,
    table: Option<String>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<ServiceNowHydrateOptionsResult, String> {
    let actor =
        resolve_verified_actor(state, "servicenow_refresh_hydration", "hydration_cache").await?;
    match hydrate_servicenow_options_cached_with_transport(
        state,
        table,
        None,
        None,
        Some(50),
        true,
        tx_override,
    )
    .await
    {
        Ok(res) => {
            log_trio_audit(
                state,
                &actor,
                "servicenow_refresh_hydration",
                &res.table,
                if res.ok { "ok" } else { "error" },
                &res.message,
            )
            .await;
            Ok(res)
        }
        Err(err) => {
            log_trio_audit(
                state,
                &actor,
                "servicenow_refresh_hydration",
                "hydration_cache",
                "denied",
                &err,
            )
            .await;
            Err(err)
        }
    }
}

#[tauri::command]
pub async fn servicenow_search_records(
    state: State<'_, AppState>,
    table: Option<String>,
    query: Option<String>,
    limit: Option<usize>,
) -> Result<ServiceNowSearchResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    servicenow_search_records_with_transport(&state, table, query, limit, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn servicenow_get_record(
    state: State<'_, AppState>,
    table: Option<String>,
    sys_id_or_number: String,
) -> Result<ServiceNowRecordDetailResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    servicenow_get_record_with_transport(&state, table, sys_id_or_number, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn servicenow_create_record(
    state: State<'_, AppState>,
    input: ServiceNowCreateInput,
) -> Result<ServiceNowCreateRecordResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    servicenow_create_record_with_transport(&state, input, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn servicenow_update_record(
    state: State<'_, AppState>,
    input: ServiceNowUpdateInput,
) -> Result<ServiceNowUpdateRecordResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    servicenow_update_record_with_transport(&state, input, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn servicenow_assign_to_me(
    state: State<'_, AppState>,
    table: Option<String>,
    sys_id: String,
) -> Result<ServiceNowUpdateRecordResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    servicenow_assign_to_me_with_transport(&state, table, sys_id, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn servicenow_refresh_hydration_cache(
    state: State<'_, AppState>,
    table: Option<String>,
) -> Result<ServiceNowHydrateOptionsResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    servicenow_refresh_hydration_cache_with_transport(&state, table, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
