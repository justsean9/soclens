//! ServiceNow one-click Escalate-to-SNOW + Close-Source-Portal Tauri IPC commands
//! plus re-exported live hydration and Service Catalog schema commands.

pub(crate) use crate::commands::trio_actions_snow_hydrate::dispatch_snow_create_action;
pub use crate::commands::trio_actions_snow_hydrate::{
    get_servicenow_catalog_item_with_transport, hydrate_servicenow_options_with_transport,
};
pub use crate::commands::trio_actions_snow_types::*;

use crate::commands::connectors_extra::connector_not_disabled;
use crate::commands::connectors_top25::build_servicenow_connector;
use crate::commands::queue_v2_ops::close_queue_item_internal;
use crate::commands::trio_actions::{log_trio_audit, resolve_verified_actor};
use crate::commands::trio_actions_snow_hydrate::{
    cf_opt, clean_scale_digit, opt_redacted, source_action_requires_confirmation,
};
use crate::state::AppState;
use soclens_connectors::servicenow::{
    format_escalated_closing_note, validate_catalog_var_name, validate_extra_field_name,
    validate_servicenow_table, validate_snow_hex_sys_id, ServiceNowCreateRecordRequest,
};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_connectors::ConnectorError;
use soclens_core::redaction::redact_secrets;
use soclens_storage::queue_repo;
use std::collections::BTreeMap;
use tauri::State;

pub async fn escalate_to_servicenow_and_close_source_with_transport(
    state: &AppState,
    input: SnowEscalateAndCloseInput,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<ServiceNowEscalateAndCloseResult, String> {
    let clean_alert_id = input.alert_id.trim().to_string();
    let actor =
        resolve_verified_actor(state, "servicenow_escalate_and_close", &clean_alert_id).await?;
    if clean_alert_id.is_empty() {
        return Err("Validation error: alert_id cannot be empty.".into());
    }
    let clean_short = redact_secrets(input.short_description.trim());
    if clean_short.is_empty() {
        return Err("Validation error: short_description cannot be empty.".into());
    }
    let clean_desc = redact_secrets(input.description.trim());
    let valid_table = validate_servicenow_table(&input.table).map_err(|e| e.to_string())?;
    let clean_urg = clean_scale_digit(input.urgency.as_deref(), "urgency")?;
    let clean_imp = clean_scale_digit(input.impact.as_deref(), "impact")?;

    let mut clean_extra = BTreeMap::new();
    for (k, v) in input.extra_fields.unwrap_or_default() {
        let vk = validate_extra_field_name(&k).map_err(|e| e.to_string())?;
        clean_extra.insert(vk.to_string(), redact_secrets(v.trim()));
    }
    let mut clean_vars = BTreeMap::new();
    for (k, v) in input.catalog_variables.unwrap_or_default() {
        let vk = validate_catalog_var_name(&k).map_err(|e| e.to_string())?;
        clean_vars.insert(vk.to_string(), redact_secrets(v.trim()));
    }
    let clean_cat_item = match input
        .cat_item_sys_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(id) => Some(validate_snow_hex_sys_id(id).map_err(|e| e.to_string())?),
        None => None,
    };

    if matches!(valid_table, "sn_si_incident" | "change_request")
        && input.confirmed_snow != Some(true)
    {
        let label = if valid_table == "change_request" {
            "Change Request (change_request)"
        } else {
            "SecOps SIR (sn_si_incident)"
        };
        let msg = format!(
            "Confirmation required: ServiceNow {label} escalation requires explicit confirmation."
        );
        log_trio_audit(
            state,
            &actor,
            "servicenow_escalate_and_close",
            &clean_alert_id,
            "denied",
            &msg,
        )
        .await;
        return Err(msg);
    }

    let alert = queue_repo::get_queue_item(&state.storage.pool, &clean_alert_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Not found: alert '{clean_alert_id}' not found."))?;

    if input.close_source {
        let eff_action = input
            .source_action_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("close_true_positive");
        let eff_status = input
            .source_status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("closed");
        let eff_disp = input
            .source_disposition
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("true_positive");
        let needs_confirm = source_action_requires_confirmation(
            Some(&alert.source),
            eff_action,
            eff_status,
            eff_disp,
        );
        if needs_confirm && input.confirmed_source != Some(true) {
            let msg = format!(
                "Confirmation required: source closeout (action='{eff_action}', status='{eff_status}', disposition='{eff_disp}') requires explicit confirmation before creating a ServiceNow ticket and closing."
            );
            log_trio_audit(
                state,
                &actor,
                "servicenow_escalate_and_close",
                &clean_alert_id,
                "denied",
                &msg,
            )
            .await;
            return Err(msg);
        }
    }

    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let conn = build_servicenow_connector(&settings, &secrets);
    if !conn.config.has_credentials() || !connector_not_disabled(&settings, "servicenow_enabled") {
        let msg = "ServiceNow connector is not configured or disabled in Settings.".to_string();
        log_trio_audit(
            state,
            &actor,
            "servicenow_escalate_and_close",
            &clean_alert_id,
            "not_configured",
            &msg,
        )
        .await;
        return Ok(ServiceNowEscalateAndCloseResult {
            snow_table: valid_table.into(),
            message: msg,
            ..ServiceNowEscalateAndCloseResult::default()
        });
    }

    let work_notes = opt_redacted(input.work_notes).or_else(|| {
        Some(format!(
            "Escalated from SOCLens alert {} by {}: {clean_short}",
            redact_secrets(&clean_alert_id),
            redact_secrets(&actor),
        ))
    });
    let req = ServiceNowCreateRecordRequest {
        table: Some(valid_table.into()),
        short_description: clean_short.clone(),
        description: clean_desc.clone(),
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
        urgency: clean_urg,
        impact: clean_imp,
        correlation_id: Some(redact_secrets(&clean_alert_id)),
        correlation_display: Some("SOCLens".into()),
        work_notes,
        cat_item: clean_cat_item,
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

    let created = match tx_override {
        Some(tx) => conn.create_record_with(tx, &req).await,
        None => conn.create_record(&req).await,
    };
    let rec = match created {
        Ok(r) => r,
        Err(ConnectorError::GuardBlocked(msg)) => {
            let clean = redact_secrets(&msg);
            log_trio_audit(
                state,
                &actor,
                "servicenow_escalate_and_close",
                &clean_alert_id,
                "denied",
                &clean,
            )
            .await;
            return Err(clean);
        }
        Err(e) => {
            let msg = format!(
                "ServiceNow escalation failed: {}",
                redact_secrets(&e.to_string())
            );
            log_trio_audit(
                state,
                &actor,
                "servicenow_escalate_and_close",
                &clean_alert_id,
                "error",
                &msg,
            )
            .await;
            return Ok(ServiceNowEscalateAndCloseResult {
                snow_table: valid_table.into(),
                message: msg,
                ..ServiceNowEscalateAndCloseResult::default()
            });
        }
    };

    let snow_number = redact_secrets(&rec.number);
    let snow_sys_id = redact_secrets(&rec.sys_id);
    let snow_req_num = redact_secrets(&rec.request_number);
    let snow_url = redact_secrets(&rec.url);
    log_trio_audit(
        state,
        &actor,
        "servicenow_record_created",
        &clean_alert_id,
        "ok",
        &format!(
            "table={} number={snow_number} request={snow_req_num} short={clean_short}",
            rec.table
        ),
    )
    .await;

    let fallback_desc = if !clean_desc.is_empty() {
        clean_desc.as_str()
    } else {
        clean_short.as_str()
    };
    let closing_note = format_escalated_closing_note(
        input.ai_description.as_deref().unwrap_or(""),
        fallback_desc,
        &snow_number,
    );

    let (source_closed, source_synced, source_message) = if input.close_source {
        match close_queue_item_internal(
            state,
            clean_alert_id.clone(),
            input.source_action_id,
            input.source_status,
            input.source_disposition,
            closing_note.clone(),
            input.confirmed_source == Some(true),
        )
        .await
        {
            Ok(closed) => {
                let smsg = redact_secrets(&closed.upstream_message);
                log_trio_audit(
                    state,
                    &actor,
                    "servicenow_escalate_and_close",
                    &clean_alert_id,
                    "ok",
                    &format!(
                        "snow={snow_number} source_synced={} note={closing_note}",
                        closed.upstream_synced
                    ),
                )
                .await;
                (true, closed.upstream_synced, smsg)
            }
            Err(err) => {
                let smsg = redact_secrets(&err);
                log_trio_audit(
                    state,
                    &actor,
                    "servicenow_escalate_and_close",
                    &clean_alert_id,
                    "partial_error",
                    &format!("snow={snow_number} source_close_error={smsg}"),
                )
                .await;
                (false, false, smsg)
            }
        }
    } else {
        (
            false,
            false,
            "Source alert left open (close_source=false).".into(),
        )
    };

    let base_msg = if !snow_req_num.is_empty() {
        format!(
            "Created ServiceNow {} {snow_number} (Parent {snow_req_num}).",
            rec.table
        )
    } else {
        format!("Created ServiceNow {} {snow_number}.", rec.table)
    };
    let ok = if input.close_source {
        source_closed
    } else {
        true
    };
    let message = if input.close_source && !source_closed {
        format!("{base_msg} Source closeout failed: {source_message}")
    } else {
        base_msg
    };

    Ok(ServiceNowEscalateAndCloseResult {
        ok,
        snow_ok: true,
        snow_table: rec.table,
        snow_sys_id,
        snow_number,
        snow_request_number: snow_req_num,
        snow_url,
        closing_note,
        source_closed,
        source_synced,
        source_message,
        message,
    })
}

#[tauri::command]
pub async fn hydrate_servicenow_options(
    state: State<'_, AppState>,
    table: Option<String>,
    query: Option<String>,
    account_sys_id: Option<String>,
    limit: Option<usize>,
) -> Result<ServiceNowHydrateOptionsResult, String> {
    hydrate_servicenow_options_with_transport(&state, table, query, account_sys_id, limit, None)
        .await
}

#[tauri::command]
pub async fn get_servicenow_catalog_item(
    state: State<'_, AppState>,
    cat_item_sys_id: String,
) -> Result<ServiceNowCatalogItemDetailResult, String> {
    get_servicenow_catalog_item_with_transport(&state, cat_item_sys_id, None).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn escalate_to_servicenow_and_close_source(
    state: State<'_, AppState>,
    alert_id: String,
    table: String,
    short_description: String,
    description: String,
    ai_description: Option<String>,
    work_notes: Option<String>,
    account_sys_id: Option<String>,
    contact_sys_id: Option<String>,
    caller_sys_id: Option<String>,
    requested_for_sys_id: Option<String>,
    product_sys_id: Option<String>,
    cmdb_ci_sys_id: Option<String>,
    assignment_group_sys_id: Option<String>,
    assigned_to_sys_id: Option<String>,
    category: Option<String>,
    subcategory: Option<String>,
    contact_type: Option<String>,
    urgency: Option<String>,
    impact: Option<String>,
    cat_item_sys_id: Option<String>,
    catalog_variables: Option<BTreeMap<String, String>>,
    extra_fields: Option<BTreeMap<String, String>>,
    close_source: bool,
    source_action_id: Option<String>,
    source_status: Option<String>,
    source_disposition: Option<String>,
    confirmed_snow: Option<bool>,
    confirmed_source: Option<bool>,
    change_type: Option<String>,
    justification: Option<String>,
    backout_plan: Option<String>,
    implementation_plan: Option<String>,
    test_plan: Option<String>,
    risk_impact_analysis: Option<String>,
) -> Result<ServiceNowEscalateAndCloseResult, String> {
    let input = SnowEscalateAndCloseInput {
        alert_id,
        table,
        short_description,
        description,
        ai_description,
        work_notes,
        account_sys_id,
        contact_sys_id,
        caller_sys_id,
        requested_for_sys_id,
        product_sys_id,
        cmdb_ci_sys_id,
        assignment_group_sys_id,
        assigned_to_sys_id,
        category,
        subcategory,
        contact_type,
        urgency,
        impact,
        cat_item_sys_id,
        change_type,
        justification,
        backout_plan,
        implementation_plan,
        test_plan,
        risk_impact_analysis,
        catalog_variables,
        extra_fields,
        close_source,
        source_action_id,
        source_status,
        source_disposition,
        confirmed_snow,
        confirmed_source,
    };
    escalate_to_servicenow_and_close_source_with_transport(&state, input, None).await
}
