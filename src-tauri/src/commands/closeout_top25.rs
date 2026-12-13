//! Upstream closeout & remediation writeback dispatcher for all 20 Top-25 SOC `AlertSource`
//! variants, enforcing verified identity/RBAC, destructive confirmation, secret redaction,
//! and redacted forensic audit logging.

use crate::commands::closeout_containment::execute_provider_containment_with_transport;
use crate::commands::closeout_top25_ext::{
    dispatch_cloudflare, dispatch_commercial, dispatch_github, dispatch_okta, dispatch_siem_cti_ir,
};
use crate::commands::connectors_extra::connector_not_disabled;
use crate::commands::connectors_top25::{
    build_servicenow_connector, build_slack_connector, build_xmatters_connector,
};
use crate::commands::queue_v2_validate::has_destructive_confirmation;
use crate::commands::rbac::{redacted_audit_log, resolve_verified_identity};
use crate::state::AppState;
use serde_json::Value;
use soclens_connectors::provider::CloseoutWritebackResult;
use soclens_connectors::servicenow::ServiceNowCloseoutRequest;
use soclens_connectors::slack::SlackCloseoutRequest;
use soclens_connectors::transport::HttpJsonTransport;
use soclens_connectors::xmatters::XMattersCloseoutRequest;
use soclens_connectors::ConnectorError;
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertQueueItem, AlertSource, ConnectorSettings};
use soclens_storage::audit_repo;
use std::collections::HashMap;

pub(crate) fn extra_str(extra: Option<&Value>, key: &str) -> Option<String> {
    extra?
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub(crate) fn extra_str_list(extra: Option<&Value>, key: &str) -> Vec<String> {
    extra
        .and_then(|v| v.get(key))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn wb_res(
    lbl: &str,
    res: Result<CloseoutWritebackResult, ConnectorError>,
) -> (bool, String) {
    match res {
        Ok(r) => (r.synced, redact_secrets(&r.message)),
        Err(e) => (
            false,
            format!(
                "Saved locally; {lbl} writeback failed: {}",
                redact_secrets(&e.to_string())
            ),
        ),
    }
}

pub(crate) fn json_ptr_str(v: &Value, ptr: &str) -> Option<String> {
    v.pointer(ptr)
        .and_then(|x| {
            x.as_str()
                .map(str::to_string)
                .or_else(|| x.as_i64().map(|n| n.to_string()))
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub(crate) fn find_agent_id(
    alert: &AlertQueueItem,
    extra: Option<&Value>,
    keys: &[&str],
) -> Option<String> {
    for k in keys {
        if let Some(v) = extra_str(extra, k) {
            return Some(v);
        }
    }
    if let Some(id) = alert
        .evidence
        .as_ref()
        .and_then(|e| e.endpoint.as_ref())
        .map(|ep| ep.agent_id.trim())
        .filter(|s| !s.is_empty())
    {
        return Some(id.to_string());
    }
    for ptr in [
        "/agent/id",
        "/device/device_id",
        "/alerts/0/machineId",
        "/hosts/0",
    ] {
        if let Some(v) = json_ptr_str(&alert.raw_json, ptr) {
            return Some(v);
        }
    }
    None
}

pub(crate) fn need_confirm(label: &str) -> (bool, String) {
    (
        false,
        format!("Saved locally ({label} requires explicit confirmation)."),
    )
}

fn is_top25_source(source: &AlertSource) -> bool {
    matches!(
        source,
        AlertSource::ServiceNow
            | AlertSource::XMatters
            | AlertSource::Slack
            | AlertSource::Wazuh
            | AlertSource::ElasticSecurity
            | AlertSource::OpenSearchSiem
            | AlertSource::Misp
            | AlertSource::OpenCti
            | AlertSource::DfirIris
            | AlertSource::JiraCloud
            | AlertSource::Okta
            | AlertSource::Cloudflare
            | AlertSource::GitHubSecurity
            | AlertSource::CrowdStrike
            | AlertSource::MicrosoftDefenderXdr
            | AlertSource::MicrosoftSentinel
            | AlertSource::CortexXdr
            | AlertSource::Wiz
            | AlertSource::TenableVm
            | AlertSource::ProofpointTap
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_top25_writeback(
    state: &AppState,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    alert: &AlertQueueItem,
    action_id: &str,
    status: &str,
    disposition: &str,
    clean_comment: &str,
    extra: Option<&Value>,
) -> Option<(bool, String)> {
    dispatch_top25_writeback_with_transport(
        state,
        settings,
        secrets,
        alert,
        action_id,
        status,
        disposition,
        clean_comment,
        extra,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_top25_writeback_with_transport(
    state: &AppState,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    alert: &AlertQueueItem,
    action_id: &str,
    status: &str,
    disposition: &str,
    clean_comment: &str,
    extra: Option<&Value>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Option<(bool, String)> {
    if !is_top25_source(&alert.source) {
        return None;
    }
    let actor = match resolve_verified_identity(state) {
        Ok(id) if !id.analyst_id.trim().is_empty() => id.analyst_id,
        _ => {
            if let Err(err) = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    "unknown",
                    "top25_upstream_writeback",
                    &alert.id,
                    "denied",
                    "Blocked upstream writeback: verified analyst identity unavailable",
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return Some((
                false,
                "Permission denied: analyst identity could not be verified.".into(),
            ));
        }
    };
    let act = action_id.trim().to_ascii_lowercase();
    let disp = disposition.trim().to_ascii_lowercase();
    let st = status.trim().to_ascii_lowercase();
    let note = redact_secrets(clean_comment.trim());
    let confirmed = has_destructive_confirmation(extra);

    let outcome = match &alert.source {
        AlertSource::ServiceNow => {
            dispatch_snow(
                settings, secrets, alert, &act, status, &disp, &note, extra, confirmed,
            )
            .await
        }
        AlertSource::XMatters => {
            dispatch_xm(settings, secrets, alert, &act, &st, &note, extra, confirmed).await
        }
        AlertSource::Slack => {
            dispatch_slack(
                settings,
                secrets,
                alert,
                &act,
                status,
                disposition,
                &note,
                extra,
                confirmed,
            )
            .await
        }
        AlertSource::Wazuh => {
            dispatch_wazuh(
                state,
                settings,
                secrets,
                alert,
                &act,
                &note,
                extra,
                confirmed,
                &actor,
                tx_override,
            )
            .await
        }
        AlertSource::ElasticSecurity
        | AlertSource::OpenSearchSiem
        | AlertSource::Misp
        | AlertSource::OpenCti
        | AlertSource::DfirIris
        | AlertSource::JiraCloud => {
            dispatch_siem_cti_ir(
                settings, secrets, alert, &act, &st, &disp, &note, extra, confirmed,
            )
            .await
        }
        AlertSource::Okta => {
            dispatch_okta(
                settings, secrets, alert, &act, &disp, &note, extra, confirmed,
            )
            .await
        }
        AlertSource::Cloudflare => {
            dispatch_cloudflare(
                state,
                settings,
                secrets,
                alert,
                &act,
                &disp,
                &note,
                extra,
                confirmed,
                &actor,
                tx_override,
            )
            .await
        }
        AlertSource::GitHubSecurity => {
            dispatch_github(settings, secrets, alert, &act, &disp, &note, confirmed).await
        }
        AlertSource::CrowdStrike
        | AlertSource::MicrosoftDefenderXdr
        | AlertSource::MicrosoftSentinel
        | AlertSource::CortexXdr
        | AlertSource::Wiz
        | AlertSource::TenableVm
        | AlertSource::ProofpointTap => {
            dispatch_commercial(
                state,
                settings,
                secrets,
                alert,
                &act,
                status,
                disposition,
                &note,
                extra,
                confirmed,
                &actor,
                tx_override,
            )
            .await
        }
        _ => return None,
    };

    if let Err(err) = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "top25_upstream_writeback",
            &alert.id,
            if outcome.0 { "synced" } else { "local" },
            &format!(
                "source={} action={} synced={} msg={}",
                alert.source.as_str(),
                act,
                outcome.0,
                outcome.1
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    Some(outcome)
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_snow(
    s: &ConnectorSettings,
    sec: &HashMap<String, String>,
    alert: &AlertQueueItem,
    act: &str,
    status: &str,
    disp: &str,
    note: &str,
    extra: Option<&Value>,
    confirmed: bool,
) -> (bool, String) {
    let c = build_servicenow_connector(s, sec);
    if !c.config.has_credentials() || !connector_not_disabled(s, "servicenow_enabled") {
        return (false, "Saved locally (ServiceNow not configured).".into());
    }
    if matches!(
        act,
        "escalate_sir" | "escalate_case" | "escalate_ritm" | "escalate_change"
    ) {
        if matches!(act, "escalate_sir" | "escalate_change") && !confirmed {
            let lbl = if act == "escalate_change" {
                "ServiceNow Change Request escalation"
            } else {
                "ServiceNow SIR escalation"
            };
            return need_confirm(lbl);
        }
        let target_table = match act {
            "escalate_case" => "sn_customerservice_case",
            "escalate_ritm" => "sc_req_item",
            "escalate_change" => "change_request",
            _ => "sn_si_incident",
        };
        return crate::commands::trio_actions_snow::dispatch_snow_create_action(
            &c,
            s,
            alert,
            target_table,
            note,
            extra,
        )
        .await;
    }
    let ext = alert.external_id.trim();
    if ext.is_empty() {
        return (false, "Saved locally (ServiceNow sys_id missing).".into());
    }
    let req = ServiceNowCloseoutRequest {
        sys_id: ext.into(),
        table: extra_str(extra, "table"),
        status: status.into(),
        disposition: disp.into(),
        work_notes: note.into(),
        close_code: extra_str(extra, "close_code"),
        close_notes: extra_str(extra, "close_notes"),
    };
    wb_res("ServiceNow", c.update_closeout(&req).await)
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_xm(
    s: &ConnectorSettings,
    sec: &HashMap<String, String>,
    alert: &AlertQueueItem,
    act: &str,
    st: &str,
    note: &str,
    extra: Option<&Value>,
    confirmed: bool,
) -> (bool, String) {
    let c = build_xmatters_connector(s, sec);
    let eff = match act {
        "resolve_incident" | "mitigate_incident" | "add_timeline_note" | "terminate_event"
        | "trigger_escalation" => act,
        _ if st == "resolved" || st == "closed" => "resolve_incident",
        _ if st == "mitigated" => "mitigate_incident",
        _ => "add_timeline_note",
    };
    if matches!(eff, "terminate_event" | "trigger_escalation") && !confirmed {
        return need_confirm(&format!("xMatters {eff}"));
    }
    let ready = if eff == "trigger_escalation" {
        !c.config.flow_trigger_url.trim().is_empty()
    } else {
        c.config.has_credentials() && !alert.external_id.trim().is_empty()
    };
    if !ready || !connector_not_disabled(s, "xmatters_enabled") {
        return (false, "Saved locally (xMatters not configured).".into());
    }
    let req = XMattersCloseoutRequest {
        action: eff.into(),
        target_id: alert.external_id.trim().into(),
        summary: redact_secrets(&alert.title),
        severity: alert.severity.clone(),
        comment: note.into(),
        recipients: extra_str_list(extra, "recipients"),
    };
    wb_res("xMatters", c.writeback_closeout(&req).await)
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_slack(
    s: &ConnectorSettings,
    sec: &HashMap<String, String>,
    alert: &AlertQueueItem,
    act: &str,
    status: &str,
    disposition: &str,
    note: &str,
    extra: Option<&Value>,
    confirmed: bool,
) -> (bool, String) {
    let c = build_slack_connector(s, sec);
    let eff = match act {
        "post_closeout" | "post_false_positive" | "post_thread_update" | "create_war_room" => act,
        _ if disposition.eq_ignore_ascii_case("false_positive") => "post_false_positive",
        _ => "post_closeout",
    };
    if eff == "create_war_room" && !confirmed {
        return need_confirm("Slack war room creation");
    }
    let ready = if eff == "create_war_room" {
        c.config.has_bot_token()
    } else {
        c.config.has_bot_token() || c.config.has_webhook()
    };
    if !ready || !connector_not_disabled(s, "slack_enabled") {
        return (false, "Saved locally (Slack not configured).".into());
    }
    let req = SlackCloseoutRequest {
        action: eff.into(),
        external_id: alert.external_id.trim().into(),
        channel_id: extra_str(extra, "channel_id"),
        thread_ts: extra_str(extra, "thread_ts"),
        alert_title: redact_secrets(&alert.title),
        severity: alert.severity.clone(),
        status: status.into(),
        disposition: disposition.into(),
        comment: note.into(),
        invite_user_ids: extra_str_list(extra, "invite_users"),
        is_private: extra
            .and_then(|v| v.get("is_private"))
            .and_then(Value::as_bool)
            .unwrap_or(true),
    };
    wb_res("Slack", c.writeback_closeout(&req).await)
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_wazuh(
    state: &AppState,
    s: &ConnectorSettings,
    sec: &HashMap<String, String>,
    alert: &AlertQueueItem,
    act: &str,
    note: &str,
    extra: Option<&Value>,
    confirmed: bool,
    actor: &str,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> (bool, String) {
    execute_provider_containment_with_transport(
        state,
        s,
        sec,
        alert,
        act,
        note,
        extra,
        confirmed,
        actor,
        tx_override,
    )
    .await
}
