//! Full-featured Company Trio Tauri IPC commands (ServiceNow, xMatters, Slack).
//! Enforces verified analyst identity/RBAC, strict input validation, outbound & audit secret
//! redaction, and redacted forensic audit logging on every mutating escalation action.

pub use crate::commands::trio_actions_slack::{
    list_slack_channels_with_transport, slack_escalate_or_war_room_with_transport,
};
pub use crate::commands::trio_actions_xm::{
    get_xmatters_on_call_with_transport, page_on_call_xmatters_with_transport,
};

use crate::commands::connectors_extra::connector_not_disabled;
use crate::commands::connectors_top25::build_servicenow_connector;
use crate::commands::rbac::{redacted_audit_log, resolve_verified_identity};
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use soclens_connectors::servicenow::{validate_servicenow_table, ServiceNowCreateIncidentRequest};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::redaction::redact_secrets;
use soclens_storage::audit_repo;
use tauri::State;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceNowEscalationResult {
    pub ok: bool,
    pub sys_id: String,
    pub number: String,
    pub url: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XMattersOnCallResponder {
    pub name: String,
    pub target_name: String,
    pub shift: String,
    pub escalation_order: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XMattersOnCallResult {
    pub ok: bool,
    pub group: String,
    pub responders: Vec<XMattersOnCallResponder>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XMattersPageResult {
    pub ok: bool,
    pub id: String,
    pub status: String,
    pub message: String,
    pub on_call_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlackChannelInfo {
    pub id: String,
    pub name: String,
    pub is_private: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlackChannelListResult {
    pub ok: bool,
    pub channels: Vec<SlackChannelInfo>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlackEscalateResult {
    pub ok: bool,
    pub channel_id: String,
    pub channel_name: String,
    pub ts: String,
    pub message: String,
}

pub(crate) async fn resolve_verified_actor(
    state: &AppState,
    action: &str,
    target: &str,
) -> Result<String, String> {
    match resolve_verified_identity(state) {
        Ok(id) if !id.analyst_id.trim().is_empty() => Ok(id.analyst_id),
        Ok(_) => {
            let msg = "Permission denied: verified analyst identity is empty.".to_string();
            log_trio_audit(state, "unknown", action, target, "denied", &msg).await;
            Err(msg)
        }
        Err(err) => {
            let clean = redact_secrets(&err);
            log_trio_audit(state, "unknown", action, target, "denied", &clean).await;
            Err(clean)
        }
    }
}

pub(crate) async fn log_trio_audit(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    status: &str,
    detail: &str,
) {
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(actor, action, target, status, detail),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
}

fn clean_scale_digit(raw: Option<&str>, field: &str) -> Result<Option<String>, String> {
    let Some(v) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if matches!(v, "1" | "2" | "3" | "4" | "5") {
        Ok(Some(v.to_string()))
    } else {
        Err(format!(
            "Validation error: invalid ServiceNow {field} '{v}'; expected 1..=5."
        ))
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn escalate_alert_to_servicenow_with_transport(
    state: &AppState,
    alert_id: String,
    table: Option<String>,
    short_description: String,
    description: String,
    urgency: Option<String>,
    impact: Option<String>,
    confirmed: Option<bool>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<ServiceNowEscalationResult, String> {
    let clean_alert_id = alert_id.trim().to_string();
    let actor = resolve_verified_actor(state, "servicenow_escalation", &clean_alert_id).await?;
    if clean_alert_id.is_empty() {
        return Err("Validation error: alert_id cannot be empty.".into());
    }
    let clean_short = redact_secrets(short_description.trim());
    if clean_short.is_empty() {
        return Err("Validation error: short_description cannot be empty.".into());
    }
    let clean_desc = redact_secrets(description.trim());
    let validated_table = match table.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => Some(
            validate_servicenow_table(t)
                .map_err(|e| e.to_string())?
                .to_string(),
        ),
        None => None,
    };
    let clean_urg = clean_scale_digit(urgency.as_deref(), "urgency")?;
    let clean_imp = clean_scale_digit(impact.as_deref(), "impact")?;

    let settings = state.snapshot()?.settings.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let conn = build_servicenow_connector(&settings, &secrets);
    let effective_table = validated_table
        .as_deref()
        .unwrap_or_else(|| conn.config.table.trim());
    if effective_table.eq_ignore_ascii_case("sn_si_incident") && confirmed != Some(true) {
        let msg = "Confirmation required: ServiceNow SecOps SIR (sn_si_incident) escalation requires explicit confirmation.".to_string();
        log_trio_audit(
            state,
            &actor,
            "servicenow_escalation",
            &clean_alert_id,
            "denied",
            &msg,
        )
        .await;
        return Err(msg);
    }
    if !conn.config.has_credentials() || !connector_not_disabled(&settings, "servicenow_enabled") {
        let msg = "ServiceNow connector is not configured or disabled in Settings.".to_string();
        log_trio_audit(
            state,
            &actor,
            "servicenow_escalation",
            &clean_alert_id,
            "not_configured",
            &msg,
        )
        .await;
        return Ok(ServiceNowEscalationResult {
            ok: false,
            sys_id: String::new(),
            number: String::new(),
            url: String::new(),
            message: msg,
        });
    }

    let req = ServiceNowCreateIncidentRequest {
        short_description: clean_short.clone(),
        description: clean_desc,
        table: validated_table,
        urgency: clean_urg,
        impact: clean_imp,
        work_notes: Some(format!(
            "Escalated from SOCLens alert {} by {}: {clean_short}",
            redact_secrets(&clean_alert_id),
            redact_secrets(&actor),
        )),
        ..ServiceNowCreateIncidentRequest::default()
    };
    let res = match tx_override {
        Some(tx) => conn.create_incident_with(tx, &req).await,
        None => conn.create_incident(&req).await,
    };
    match res {
        Ok(created) => {
            let msg = format!(
                "Created ServiceNow {} ticket {} (sys_id={}).",
                created.table, created.number, created.sys_id
            );
            log_trio_audit(
                state,
                &actor,
                "servicenow_escalation",
                &clean_alert_id,
                "ok",
                &format!(
                    "table={} number={} short={clean_short}",
                    created.table, created.number
                ),
            )
            .await;
            Ok(ServiceNowEscalationResult {
                ok: true,
                sys_id: created.sys_id,
                number: created.number,
                url: redact_secrets(&created.url),
                message: msg,
            })
        }
        Err(e) => {
            let msg = format!(
                "ServiceNow escalation failed: {}",
                redact_secrets(&e.to_string())
            );
            log_trio_audit(
                state,
                &actor,
                "servicenow_escalation",
                &clean_alert_id,
                "error",
                &msg,
            )
            .await;
            Ok(ServiceNowEscalationResult {
                ok: false,
                sys_id: String::new(),
                number: String::new(),
                url: String::new(),
                message: msg,
            })
        }
    }
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn escalate_alert_to_servicenow(
    state: State<'_, AppState>,
    alert_id: String,
    table: Option<String>,
    short_description: String,
    description: String,
    urgency: Option<String>,
    impact: Option<String>,
    confirmed: Option<bool>,
) -> Result<ServiceNowEscalationResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    escalate_alert_to_servicenow_with_transport(
        &state,
        alert_id,
        table,
        short_description,
        description,
        urgency,
        impact,
        confirmed,
        None,
    )
    .await
    .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn get_xmatters_on_call(
    state: State<'_, AppState>,
    group: Option<String>,
) -> Result<XMattersOnCallResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    get_xmatters_on_call_with_transport(&state, group, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn page_on_call_xmatters(
    state: State<'_, AppState>,
    alert_id: String,
    target_group: Option<String>,
    summary: String,
    priority: String,
    create_incident: bool,
    confirmed: Option<bool>,
) -> Result<XMattersPageResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    page_on_call_xmatters_with_transport(
        &state,
        alert_id,
        target_group,
        summary,
        priority,
        create_incident,
        confirmed,
        None,
    )
    .await
    .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn list_slack_channels(
    state: State<'_, AppState>,
) -> Result<SlackChannelListResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    list_slack_channels_with_transport(&state, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn slack_escalate_or_war_room(
    state: State<'_, AppState>,
    alert_id: String,
    mode: String,
    channel_id: Option<String>,
    war_room_slug: Option<String>,
    topic: Option<String>,
    invite_users: Option<Vec<String>>,
    summary: String,
    confirmed: Option<bool>,
) -> Result<SlackEscalateResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    slack_escalate_or_war_room_with_transport(
        &state,
        alert_id,
        mode,
        channel_id,
        war_room_slug,
        topic,
        invite_users,
        summary,
        confirmed,
        None,
    )
    .await
    .map_err(crate::ipc_error::IpcError::from)
}
