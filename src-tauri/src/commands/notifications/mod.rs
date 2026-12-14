//! Strictly one-way Slack and Microsoft Teams outbound notification Tauri IPC commands (#14).
//! Enforces verified analyst identity/RBAC, explicit confirmation gates, Emergency AI Kill Switch
//! enforcement for policy routing, outbound & audit secret redaction, and forensic audit logging.

use crate::commands::connectors_extra::{
    cf_str, connector_not_disabled, resolve_connector_http_options, sec_str,
};
use crate::commands::connectors_top25::{build_slack_connector, resolve_verify_ssl};
use crate::commands::rbac::resolve_verified_identity;
use crate::commands::trio_actions::log_trio_audit;
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use soclens_connectors::slack::{
    parse_slack_targets_json, validate_target_slug, SlackConfig, SlackConnector, SlackDeliveryMode,
    SlackNotificationRequest,
};
use soclens_connectors::teams::{
    parse_teams_targets_json, MatchedNotificationRoute, RoutingAlertContext, TeamsConfig,
    TeamsConnector, TeamsDeliveryMode, TeamsNotificationRequest,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::ConnectorSettings;
use std::collections::HashMap;
use tauri::State;

type Secrets = HashMap<String, String>;

pub(super) fn or_def(val: String, fallback: &str) -> String {
    if val.trim().is_empty() {
        fallback.to_string()
    } else {
        val
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationTargetSummary {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub delivery_mode: String,
    pub configured: bool,
    pub enabled: bool,
    #[serde(default)]
    pub has_webhook: bool,
    #[serde(default)]
    pub has_bot_token: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationTargetListResult {
    pub ok: bool,
    pub targets: Vec<NotificationTargetSummary>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationDispatchResult {
    pub ok: bool,
    pub platform: String,
    pub target_id: String,
    pub delivery_mode: String,
    pub message_id: String,
    pub status_code: u16,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationRoutingEvalResult {
    pub ok: bool,
    pub kill_switch_engaged: bool,
    pub matched: Vec<MatchedNotificationRoute>,
    pub message: String,
}

/// Build the primary Microsoft Teams connector from effective settings + vault/PAM secrets.
pub fn build_teams_connector(s: &ConnectorSettings, sec: &Secrets) -> TeamsConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    TeamsConnector::new(TeamsConfig {
        delivery_mode: TeamsDeliveryMode::from_str_lossy(&cf_str(s, "teams_delivery_mode")),
        webhook_url: sec_str(sec, "teams_webhook_url"),
        graph_base_url: or_def(
            cf_str(s, "teams_graph_base_url"),
            "https://graph.microsoft.com/v1.0",
        ),
        graph_access_token: sec_str(sec, "teams_graph_access_token"),
        team_id: cf_str(s, "teams_team_id"),
        channel_id: cf_str(s, "teams_channel_id"),
        verify_ssl: resolve_verify_ssl(s, "teams_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub(super) async fn audit_resolve_err<T>(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    err: String,
) -> Result<T, String> {
    let clean = redact_secrets(&err);
    log_trio_audit(state, actor, action, target, "error", &clean).await;
    Err(clean)
}

pub(super) fn sanitize_audit_token(raw: &str) -> String {
    redact_secrets(raw.trim())
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

pub(super) fn resolve_slack_connector(
    s: &ConnectorSettings,
    sec: &Secrets,
    target_id: Option<&str>,
) -> Result<(String, SlackConnector, bool), String> {
    let raw_target = target_id.map(str::trim).unwrap_or("");
    if raw_target.is_empty() || raw_target.eq_ignore_ascii_case("default") {
        return Ok((
            "default".into(),
            build_slack_connector(s, sec),
            connector_not_disabled(s, "slack_enabled"),
        ));
    }
    let slug = validate_target_slug(raw_target).map_err(|e| redact_secrets(&e.to_string()))?;
    let targets = parse_slack_targets_json(&cf_str(s, "slack_targets_json"))
        .map_err(|e| redact_secrets(&e.to_string()))?;
    let meta = targets
        .into_iter()
        .find(|t| t.id == slug)
        .ok_or_else(|| format!("Unknown Slack notification target '{slug}'."))?;
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    let raw_bot = sec_str(sec, &format!("slack_target_{slug}_bot_token"));
    let raw_hook = sec_str(sec, &format!("slack_target_{slug}_webhook_url"));
    let (bot_token, webhook_url) = match meta.delivery_mode.trim() {
        "incoming_webhook" => (String::new(), raw_hook),
        "bot_api" => (raw_bot, String::new()),
        _ => (raw_bot, raw_hook),
    };
    let conn = SlackConnector::new(SlackConfig {
        api_base_url: or_def(meta.api_base_url, "https://slack.com/api"),
        delivery_mode: SlackDeliveryMode::from_str_lossy(&meta.delivery_mode),
        bot_token,
        webhook_url,
        alert_channel_id: meta.channel_id.clone(),
        default_escalation_channel_id: meta.channel_id,
        war_room_prefix: or_def(cf_str(s, "slack_war_room_prefix"), "inc-"),
        verify_ssl: resolve_verify_ssl(s, "slack_verify_ssl"),
        ca_bundle,
        https_proxy,
    });
    let enabled = connector_not_disabled(s, "slack_enabled") && meta.enabled;
    Ok((slug, conn, enabled))
}

pub(super) fn resolve_teams_connector(
    s: &ConnectorSettings,
    sec: &Secrets,
    target_id: Option<&str>,
) -> Result<(String, TeamsConnector, bool, bool), String> {
    let raw_target = target_id.map(str::trim).unwrap_or("");
    if raw_target.is_empty() || raw_target.eq_ignore_ascii_case("default") {
        return Ok((
            "default".into(),
            build_teams_connector(s, sec),
            connector_not_disabled(s, "teams_enabled"),
            false,
        ));
    }
    let slug = validate_target_slug(raw_target).map_err(|e| redact_secrets(&e.to_string()))?;
    let targets = parse_teams_targets_json(&cf_str(s, "teams_targets_json"))
        .map_err(|e| redact_secrets(&e.to_string()))?;
    let meta = targets
        .into_iter()
        .find(|t| t.id == slug)
        .ok_or_else(|| format!("Unknown Teams notification target '{slug}'."))?;
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    let delivery_mode = TeamsDeliveryMode::from_str_lossy(&meta.delivery_mode);
    let raw_hook = sec_str(sec, &format!("teams_target_{slug}_webhook_url"));
    let raw_token = sec_str(sec, &format!("teams_target_{slug}_graph_token"));
    let pinned = !meta.delivery_mode.trim().is_empty();
    let (webhook_url, graph_access_token) = if !pinned {
        (raw_hook, raw_token)
    } else {
        match delivery_mode {
            TeamsDeliveryMode::WorkflowWebhook => (raw_hook, String::new()),
            TeamsDeliveryMode::GraphApi => (String::new(), raw_token),
        }
    };
    let conn = TeamsConnector::new(TeamsConfig {
        delivery_mode,
        webhook_url,
        graph_base_url: or_def(meta.graph_base_url, "https://graph.microsoft.com/v1.0"),
        graph_access_token,
        team_id: meta.team_id,
        channel_id: meta.channel_id,
        verify_ssl: resolve_verify_ssl(s, "teams_verify_ssl"),
        ca_bundle,
        https_proxy,
    });
    let enabled = connector_not_disabled(s, "teams_enabled") && meta.enabled;
    Ok((slug, conn, enabled, pinned))
}

pub async fn list_notification_targets_inner(
    state: &AppState,
) -> Result<NotificationTargetListResult, String> {
    let _ = resolve_verified_identity(state)?;
    let settings = state.snapshot()?.settings.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let mut targets = Vec::new();

    let sl_def = build_slack_connector(&settings, &secrets);
    let sl_has_wh = sl_def.config.has_webhook();
    let sl_has_bot = sl_def.config.has_bot_token();
    let sl_mode = sl_def.config.effective_delivery_mode().as_str();
    targets.push(NotificationTargetSummary {
        id: "default".into(),
        name: "Slack (Default)".into(),
        platform: "slack".into(),
        delivery_mode: sl_mode.into(),
        configured: sl_has_bot || sl_has_wh,
        enabled: connector_not_disabled(&settings, "slack_enabled"),
        has_webhook: sl_has_wh,
        has_bot_token: sl_has_bot,
    });
    if let Ok(extra_sl) = parse_slack_targets_json(&cf_str(&settings, "slack_targets_json")) {
        for meta in extra_sl {
            let has_wh =
                !sec_str(&secrets, &format!("slack_target_{}_webhook_url", meta.id)).is_empty();
            let has_bot =
                !sec_str(&secrets, &format!("slack_target_{}_bot_token", meta.id)).is_empty();
            targets.push(NotificationTargetSummary {
                id: meta.id,
                name: meta.name,
                platform: "slack".into(),
                delivery_mode: or_def(meta.delivery_mode, "incoming_webhook"),
                configured: has_wh || has_bot,
                enabled: connector_not_disabled(&settings, "slack_enabled") && meta.enabled,
                has_webhook: has_wh,
                has_bot_token: has_bot,
            });
        }
    }

    let tm_def = build_teams_connector(&settings, &secrets);
    targets.push(NotificationTargetSummary {
        id: "default".into(),
        name: "Microsoft Teams (Default)".into(),
        platform: "teams".into(),
        delivery_mode: tm_def.config.delivery_mode.as_str().into(),
        configured: tm_def.config.is_configured(),
        enabled: connector_not_disabled(&settings, "teams_enabled"),
        has_webhook: tm_def.config.has_webhook(),
        has_bot_token: false,
    });
    if let Ok(extra_tm) = parse_teams_targets_json(&cf_str(&settings, "teams_targets_json")) {
        for meta in extra_tm {
            let mode = TeamsDeliveryMode::from_str_lossy(&meta.delivery_mode);
            let has_wh =
                !sec_str(&secrets, &format!("teams_target_{}_webhook_url", meta.id)).is_empty();
            let has_gr = !sec_str(&secrets, &format!("teams_target_{}_graph_token", meta.id))
                .is_empty()
                && !meta.team_id.trim().is_empty()
                && !meta.channel_id.trim().is_empty();
            let configured = match mode {
                TeamsDeliveryMode::GraphApi => has_gr,
                _ => has_wh,
            };
            targets.push(NotificationTargetSummary {
                id: meta.id,
                name: meta.name,
                platform: "teams".into(),
                delivery_mode: mode.as_str().into(),
                configured,
                enabled: connector_not_disabled(&settings, "teams_enabled") && meta.enabled,
                has_webhook: has_wh,
                has_bot_token: false,
            });
        }
    }

    let count = targets.len();
    Ok(NotificationTargetListResult {
        ok: true,
        targets,
        message: format!("Loaded {count} notification target(s)."),
    })
}

mod dispatch;
mod routing;

pub use dispatch::{
    send_slack_notification_with_transport, send_teams_notification_with_transport,
};
pub use routing::{evaluate_notification_routing_inner, send_test_notification_with_transport};

#[tauri::command]
pub async fn list_notification_targets(
    state: State<'_, AppState>,
) -> Result<NotificationTargetListResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    list_notification_targets_inner(&state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn send_slack_notification(
    state: State<'_, AppState>,
    request: SlackNotificationRequest,
    confirmed: Option<bool>,
) -> Result<NotificationDispatchResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    send_slack_notification_with_transport(&state, request, confirmed, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn send_teams_notification(
    state: State<'_, AppState>,
    request: TeamsNotificationRequest,
    confirmed: Option<bool>,
) -> Result<NotificationDispatchResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    send_teams_notification_with_transport(&state, request, confirmed, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn send_test_notification(
    state: State<'_, AppState>,
    platform: String,
    target_id: Option<String>,
    channel_id: Option<String>,
    confirmed: Option<bool>,
) -> Result<NotificationDispatchResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    send_test_notification_with_transport(&state, platform, target_id, channel_id, confirmed, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn evaluate_notification_routing(
    state: State<'_, AppState>,
    context: RoutingAlertContext,
) -> Result<NotificationRoutingEvalResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    evaluate_notification_routing_inner(&state, context)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
