//! Standalone ServiceNow update, Assign-to-Me, and shared IPC guard helpers.

use crate::commands::connectors_extra::connector_not_disabled;
use crate::commands::connectors_top25::build_servicenow_connector;
use crate::commands::servicenow_types::{ServiceNowUpdateInput, ServiceNowUpdateRecordResult};
use crate::commands::trio_actions::{log_trio_audit, resolve_verified_actor};
use crate::commands::trio_actions_snow_hydrate::opt_redacted;
use crate::state::AppState;
use soclens_connectors::servicenow::{
    validate_extra_field_name, validate_servicenow_table, validate_snow_hex_sys_id,
    ServiceNowConnector, ServiceNowUpdateRecordRequest, ServiceNowUser,
};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_connectors::ConnectorError;
use soclens_core::redaction::redact_secrets;
use soclens_core::ConnectorSettings;
use std::collections::{BTreeMap, HashSet};

pub(crate) const NOT_CONFIGURED_MSG: &str =
    "ServiceNow connector is not configured or disabled in Settings.";

pub(crate) fn validate_opt_table(table: Option<&str>) -> Result<Option<&'static str>, String> {
    match table.map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => validate_servicenow_table(t)
            .map(Some)
            .map_err(|e| redact_secrets(&e.to_string())),
        None => Ok(None),
    }
}

pub(crate) fn load_snow_connector(
    state: &AppState,
) -> Result<(ConnectorSettings, ServiceNowConnector, bool), String> {
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let conn = build_servicenow_connector(&settings, &secrets);
    let ready =
        conn.config.has_credentials() && connector_not_disabled(&settings, "servicenow_enabled");
    Ok((settings, conn, ready))
}

pub(crate) fn clean_kv_map(
    items: Option<BTreeMap<String, String>>,
    validate_key: fn(&str) -> Result<&str, ConnectorError>,
) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (k, v) in items.unwrap_or_default() {
        let vk = validate_key(&k).map_err(|e| redact_secrets(&e.to_string()))?;
        out.insert(vk.to_string(), redact_secrets(v.trim()));
    }
    Ok(out)
}

pub(crate) async fn check_comments_gate(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    comments: Option<&str>,
    confirmed: Option<bool>,
) -> Result<bool, String> {
    let has_comments = comments.map(str::trim).is_some_and(|s| !s.is_empty());
    if has_comments && confirmed != Some(true) {
        let msg = "Confirmation required: customer-visible comments require explicit confirmation (confirmed_customer_visible=true).".to_string();
        log_trio_audit(state, actor, action, target, "denied", &msg).await;
        return Err(msg);
    }
    Ok(has_comments)
}

pub(crate) async fn check_snow_table_gate(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    table: &str,
    confirmed: Option<bool>,
    verb: &str,
) -> Result<(), String> {
    if matches!(table, "sn_si_incident" | "change_request") && confirmed != Some(true) {
        let label = if table == "change_request" {
            "Change Request (change_request)"
        } else {
            "SecOps SIR (sn_si_incident)"
        };
        let msg = format!(
            "Confirmation required: ServiceNow {label} {verb} requires explicit confirmation."
        );
        log_trio_audit(state, actor, action, target, "denied", &msg).await;
        return Err(msg);
    }
    Ok(())
}

fn resolve_exact_active_assignee<'a>(
    users: &'a [ServiceNowUser],
    actor: &str,
) -> Result<&'a ServiceNowUser, (&'static str, String)> {
    let mut seen = HashSet::new();
    let mut matches = Vec::new();
    for u in users {
        if !u.active || u.sys_id.trim().is_empty() {
            continue;
        }
        let exact = u.user_name.eq_ignore_ascii_case(actor) || u.email.eq_ignore_ascii_case(actor);
        if exact && seen.insert(u.sys_id.to_ascii_lowercase()) {
            matches.push(u);
        }
    }
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err((
            "not_found",
            format!("No active ServiceNow sys_user record matched verified analyst '{actor}'."),
        )),
        n => Err((
            "ambiguous",
            format!(
                "Ambiguous ServiceNow sys_user match for verified analyst '{actor}' ({n} active matches)."
            ),
        )),
    }
}

pub(crate) async fn audit_snow_denied<T>(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    msg: &str,
) -> Result<T, String> {
    let clean = redact_secrets(msg);
    log_trio_audit(state, actor, action, target, "denied", &clean).await;
    Err(clean)
}

pub(crate) async fn audit_snow_err<T>(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    res: Result<T, String>,
) -> Result<T, String> {
    match res {
        Ok(v) => Ok(v),
        Err(msg) => {
            let clean = redact_secrets(&msg);
            log_trio_audit(state, actor, action, target, "denied", &clean).await;
            Err(clean)
        }
    }
}

pub async fn servicenow_update_record_with_transport(
    state: &AppState,
    input: ServiceNowUpdateInput,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<ServiceNowUpdateRecordResult, String> {
    let raw_id = input.sys_id.trim().to_string();
    let audit_id = redact_secrets(&raw_id);
    let actor = resolve_verified_actor(state, "servicenow_update_record", &audit_id).await?;
    let hex_id = audit_snow_err(
        state,
        &actor,
        "servicenow_update_record",
        &audit_id,
        validate_snow_hex_sys_id(&raw_id).map_err(|e| e.to_string()),
    )
    .await?;
    let valid_table = audit_snow_err(
        state,
        &actor,
        "servicenow_update_record",
        &audit_id,
        validate_opt_table(input.table.as_deref()),
    )
    .await?;
    let (_, conn, ready) = audit_snow_err(
        state,
        &actor,
        "servicenow_update_record",
        &audit_id,
        load_snow_connector(state),
    )
    .await?;
    let eff_table = match valid_table {
        Some(t) => t,
        None => {
            audit_snow_err(
                state,
                &actor,
                "servicenow_update_record",
                &audit_id,
                conn.config.resolved_table().map_err(|e| e.to_string()),
            )
            .await?
        }
    };
    let has_comments = check_comments_gate(
        state,
        &actor,
        "servicenow_update_record",
        &audit_id,
        input.comments.as_deref(),
        input.confirmed_customer_visible,
    )
    .await?;
    check_snow_table_gate(
        state,
        &actor,
        "servicenow_update_record",
        &audit_id,
        eff_table,
        input.confirmed_snow,
        "record update",
    )
    .await?;
    let clean_extra = audit_snow_err(
        state,
        &actor,
        "servicenow_update_record",
        &audit_id,
        clean_kv_map(input.extra_fields, validate_extra_field_name),
    )
    .await?;
    if !ready {
        log_trio_audit(
            state,
            &actor,
            "servicenow_update_record",
            &audit_id,
            "not_configured",
            NOT_CONFIGURED_MSG,
        )
        .await;
        return Ok(ServiceNowUpdateRecordResult {
            ok: false,
            record: None,
            message: NOT_CONFIGURED_MSG.into(),
        });
    }
    let req = ServiceNowUpdateRecordRequest {
        sys_id: hex_id,
        table: Some(eff_table.to_string()),
        state: opt_redacted(input.state),
        disposition: opt_redacted(input.disposition),
        assigned_to: opt_redacted(input.assigned_to),
        assignment_group: opt_redacted(input.assignment_group),
        work_notes: opt_redacted(input.work_notes),
        comments: opt_redacted(input.comments),
        close_code: opt_redacted(input.close_code),
        close_notes: opt_redacted(input.close_notes),
        extra_fields: clean_extra,
    };
    let res = match tx_override {
        Some(tx) => conn.update_record_with(tx, &req).await,
        None => conn.update_record(&req).await,
    };
    match res {
        Ok(rec) => {
            log_trio_audit(
                state,
                &actor,
                "servicenow_update_record",
                &audit_id,
                "ok",
                &format!(
                    "table={} number={} state={} customer_visible={has_comments}",
                    rec.table, rec.number, rec.state
                ),
            )
            .await;
            Ok(ServiceNowUpdateRecordResult {
                ok: true,
                message: format!("Updated ServiceNow {} {}.", rec.table, rec.number),
                record: Some(rec),
            })
        }
        Err(ConnectorError::GuardBlocked(msg)) => {
            let clean = redact_secrets(&msg);
            log_trio_audit(
                state,
                &actor,
                "servicenow_update_record",
                &audit_id,
                "denied",
                &clean,
            )
            .await;
            Err(clean)
        }
        Err(e) => {
            let msg = format!(
                "ServiceNow update failed: {}",
                redact_secrets(&e.to_string())
            );
            log_trio_audit(
                state,
                &actor,
                "servicenow_update_record",
                &audit_id,
                "error",
                &msg,
            )
            .await;
            Ok(ServiceNowUpdateRecordResult {
                ok: false,
                record: None,
                message: msg,
            })
        }
    }
}

pub async fn servicenow_assign_to_me_with_transport(
    state: &AppState,
    table: Option<String>,
    sys_id: String,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<ServiceNowUpdateRecordResult, String> {
    let raw_id = sys_id.trim().to_string();
    let audit_id = redact_secrets(&raw_id);
    let actor = resolve_verified_actor(state, "servicenow_assign_to_me", &audit_id).await?;
    let hex_id = audit_snow_err(
        state,
        &actor,
        "servicenow_assign_to_me",
        &audit_id,
        validate_snow_hex_sys_id(&raw_id).map_err(|e| e.to_string()),
    )
    .await?;
    let valid_table = audit_snow_err(
        state,
        &actor,
        "servicenow_assign_to_me",
        &audit_id,
        validate_opt_table(table.as_deref()),
    )
    .await?;
    let (_, conn, ready) = audit_snow_err(
        state,
        &actor,
        "servicenow_assign_to_me",
        &audit_id,
        load_snow_connector(state),
    )
    .await?;
    if !ready {
        log_trio_audit(
            state,
            &actor,
            "servicenow_assign_to_me",
            &audit_id,
            "not_configured",
            NOT_CONFIGURED_MSG,
        )
        .await;
        return Ok(ServiceNowUpdateRecordResult {
            ok: false,
            record: None,
            message: NOT_CONFIGURED_MSG.into(),
        });
    }
    let users_res = match tx_override {
        Some(tx) => conn.find_active_assignees_exact_with(tx, &actor).await,
        None => conn.find_active_assignees_exact(&actor).await,
    };
    let users = match users_res {
        Ok(u) => u,
        Err(ConnectorError::GuardBlocked(msg)) => {
            let clean = redact_secrets(&msg);
            log_trio_audit(
                state,
                &actor,
                "servicenow_assign_to_me",
                &audit_id,
                "denied",
                &clean,
            )
            .await;
            return Err(clean);
        }
        Err(e) => {
            let msg = format!(
                "ServiceNow user lookup for Assign-to-Me failed: {}",
                redact_secrets(&e.to_string())
            );
            log_trio_audit(
                state,
                &actor,
                "servicenow_assign_to_me",
                &audit_id,
                "error",
                &msg,
            )
            .await;
            return Ok(ServiceNowUpdateRecordResult {
                ok: false,
                record: None,
                message: msg,
            });
        }
    };
    let user = match resolve_exact_active_assignee(&users, &actor) {
        Ok(u) => u,
        Err((status, msg)) => {
            log_trio_audit(
                state,
                &actor,
                "servicenow_assign_to_me",
                &audit_id,
                status,
                &msg,
            )
            .await;
            return Ok(ServiceNowUpdateRecordResult {
                ok: false,
                record: None,
                message: msg,
            });
        }
    };
    let assign_res = match tx_override {
        Some(tx) => {
            conn.assign_record_with(tx, valid_table, &hex_id, Some(&user.sys_id), None)
                .await
        }
        None => {
            conn.assign_record(valid_table, &hex_id, Some(&user.sys_id), None)
                .await
        }
    };
    match assign_res {
        Ok(rec) => {
            let display_assignee = if user.name.trim().is_empty() {
                user.user_name.as_str()
            } else {
                user.name.as_str()
            };
            log_trio_audit(
                state,
                &actor,
                "servicenow_assign_to_me",
                &audit_id,
                "ok",
                &format!("assigned_to={} ({})", user.user_name, user.sys_id),
            )
            .await;
            let clean_assignee = redact_secrets(display_assignee);
            Ok(ServiceNowUpdateRecordResult {
                ok: true,
                message: format!("Assigned ServiceNow {} to {clean_assignee}.", rec.number),
                record: Some(rec),
            })
        }
        Err(ConnectorError::GuardBlocked(msg)) => {
            let clean = redact_secrets(&msg);
            log_trio_audit(
                state,
                &actor,
                "servicenow_assign_to_me",
                &audit_id,
                "denied",
                &clean,
            )
            .await;
            Err(clean)
        }
        Err(e) => {
            let msg = format!(
                "ServiceNow self-assign failed: {}",
                redact_secrets(&e.to_string())
            );
            log_trio_audit(
                state,
                &actor,
                "servicenow_assign_to_me",
                &audit_id,
                "error",
                &msg,
            )
            .await;
            Ok(ServiceNowUpdateRecordResult {
                ok: false,
                record: None,
                message: msg,
            })
        }
    }
}
