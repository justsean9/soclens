//! Audited Salesforce Service Cloud escalation + source alert closeout Tauri IPC command.
//! Mirrors `escalate_to_servicenow_and_close_source` with fail-closed RBAC, pre-validated
//! dual confirmation gates, secret scrubbing, and forensic audit logging.

use crate::commands::queue_v2_ops::close_queue_item_internal;
use crate::commands::salesforce_types::{
    emit_sf_audit, resolve_config_or_audit, SensitiveSfScrubber,
};
use crate::commands::trio_actions::{log_trio_audit, resolve_verified_actor};
use crate::commands::trio_actions_snow_hydrate::source_action_requires_confirmation;
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use soclens_connectors::salesforce::{SalesforceClient, SalesforceCreateCaseRequest};
use soclens_connectors::servicenow::format_escalated_closing_note;
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::redaction::redact_secrets;
use soclens_storage::queue_repo;
use tauri::State;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SalesforceEscalateAndCloseInput {
    pub alert_id: String,
    pub instance_id: Option<String>,
    pub subject: String,
    pub description: String,
    pub priority: Option<String>,
    pub case_type: Option<String>,
    pub origin: Option<String>,
    pub account_id: Option<String>,
    pub contact_id: Option<String>,
    pub owner_id: Option<String>,
    pub ai_description: Option<String>,
    pub close_source: bool,
    pub source_action_id: Option<String>,
    pub source_status: Option<String>,
    pub source_disposition: Option<String>,
    pub confirmed_salesforce: Option<bool>,
    pub confirmed_source: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SalesforceEscalateAndCloseResult {
    pub ok: bool,
    pub salesforce_ok: bool,
    pub case_id: String,
    pub case_url: String,
    pub instance_id: String,
    pub closing_note: String,
    pub source_closed: bool,
    pub source_synced: bool,
    pub source_message: String,
    pub message: String,
}

fn opt_clean(val: Option<String>) -> Option<String> {
    val.map(|s| redact_secrets(s.trim()))
        .filter(|s| !s.is_empty())
}

pub async fn escalate_to_salesforce_and_close_source_with_transport(
    state: &AppState,
    input: SalesforceEscalateAndCloseInput,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<SalesforceEscalateAndCloseResult, String> {
    let clean_alert_id = input.alert_id.trim().to_string();
    let actor =
        resolve_verified_actor(state, "salesforce_escalate_and_close", &clean_alert_id).await?;
    if clean_alert_id.is_empty() {
        return Err("Validation error: alert_id cannot be empty.".into());
    }
    let clean_subject = redact_secrets(input.subject.trim());
    if clean_subject.is_empty() {
        return Err("Validation error: subject cannot be empty.".into());
    }
    let clean_desc = redact_secrets(input.description.trim());

    if input.confirmed_salesforce != Some(true) {
        let msg = "Confirmation required: creating a Salesforce Case requires explicit analyst confirmation.".to_string();
        log_trio_audit(
            state,
            &actor,
            "salesforce_escalate_and_close",
            &clean_alert_id,
            "denied",
            &msg,
        )
        .await;
        return Err(msg);
    }

    let alert = queue_repo::get_queue_item(&state.pool(), &clean_alert_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Not found: alert '{clean_alert_id}' not found."))?;

    // Pre-validate destructive source closeout confirmation BEFORE creating the Salesforce Case
    // so an unconfirmed closeout cannot leave an orphan ticket behind.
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
                "Confirmation required: source closeout (action='{eff_action}', status='{eff_status}', disposition='{eff_disp}') requires explicit confirmation before creating a Salesforce Case and closing."
            );
            log_trio_audit(
                state,
                &actor,
                "salesforce_escalate_and_close",
                &clean_alert_id,
                "denied",
                &msg,
            )
            .await;
            return Err(msg);
        }
    }

    let settings = state.snapshot()?.settings.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let iid_label = input
        .instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("primary");
    let cfg = resolve_config_or_audit(
        state,
        &actor,
        "salesforce_escalate_and_close",
        iid_label,
        &settings,
        &secrets,
        input.instance_id.as_deref(),
    )
    .await?;
    let iid = cfg.instance_id.clone();
    let scrubber = SensitiveSfScrubber::from_state(state, &cfg)?;

    let sf_req = SalesforceCreateCaseRequest {
        subject: clean_subject.clone(),
        description: clean_desc.clone(),
        priority: opt_clean(input.priority),
        case_type: opt_clean(input.case_type),
        origin: opt_clean(input.origin),
        account_id: opt_clean(input.account_id),
        contact_id: opt_clean(input.contact_id),
        owner_id: opt_clean(input.owner_id),
        ..SalesforceCreateCaseRequest::default()
    };

    let client = SalesforceClient::new(cfg);
    let live_tx = client.transport();
    let tx: &dyn HttpJsonTransport = tx_override.unwrap_or(&live_tx);
    let mut created = match client.create_case_with(tx, &sf_req).await {
        Ok(c) => c,
        Err(e) => {
            let msg = scrubber.scrub(&e.to_string());
            emit_sf_audit(
                state,
                &actor,
                "salesforce_escalate_and_close",
                &iid,
                "error",
                &msg,
            )
            .await;
            return Err(msg);
        }
    };
    scrubber.strip_web_url_if_sensitive(&mut created.web_url);

    let case_id = redact_secrets(&created.id);
    let case_url = created
        .web_url
        .as_deref()
        .map(redact_secrets)
        .unwrap_or_default();

    emit_sf_audit(
        state,
        &actor,
        "salesforce_create_case",
        &format!("{iid}:{case_id}"),
        "ok",
        &format!("Created Salesforce Case {case_id} for alert {clean_alert_id}"),
    )
    .await;

    let fallback_desc = if !clean_desc.is_empty() {
        clean_desc.as_str()
    } else {
        clean_subject.as_str()
    };
    let ticket_ref = format!("SF Case {case_id}");
    let closing_note = format_escalated_closing_note(
        input.ai_description.as_deref().unwrap_or(""),
        fallback_desc,
        &ticket_ref,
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
                    "salesforce_escalate_and_close",
                    &clean_alert_id,
                    "ok",
                    &format!(
                        "sf_case={case_id} source_synced={} note={closing_note}",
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
                    "salesforce_escalate_and_close",
                    &clean_alert_id,
                    "partial_error",
                    &format!("sf_case={case_id} source_close_error={smsg}"),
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

    let base_msg = format!("Created Salesforce Case {case_id}.");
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

    Ok(SalesforceEscalateAndCloseResult {
        ok,
        salesforce_ok: true,
        case_id,
        case_url,
        instance_id: iid,
        closing_note,
        source_closed,
        source_synced,
        source_message,
        message,
    })
}

#[tauri::command]
pub async fn escalate_to_salesforce_and_close_source(
    state: State<'_, AppState>,
    input: SalesforceEscalateAndCloseInput,
) -> Result<SalesforceEscalateAndCloseResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    escalate_to_salesforce_and_close_source_with_transport(&state, input, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
