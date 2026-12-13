use super::{
    audit_resolve_err, resolve_slack_connector, resolve_teams_connector, sanitize_audit_token,
    NotificationDispatchResult,
};

use crate::commands::trio_actions::{log_trio_audit, resolve_verified_actor};
use crate::state::AppState;
use soclens_connectors::slack::{SlackDeliveryMode, SlackNotificationRequest};
use soclens_connectors::teams::TeamsNotificationRequest;
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::redaction::redact_secrets;

pub async fn send_slack_notification_with_transport(
    state: &AppState,
    req: SlackNotificationRequest,
    confirmed: Option<bool>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<NotificationDispatchResult, String> {
    let target_label = {
        let s = sanitize_audit_token(
            req.target_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("default"),
        );
        if s.is_empty() {
            "default".to_string()
        } else {
            s
        }
    };
    let actor = resolve_verified_actor(state, "slack_notification_sent", &target_label).await?;
    if confirmed != Some(true) {
        let msg = "Confirmation required: sending an outbound Slack notification requires explicit analyst confirmation.".to_string();
        log_trio_audit(
            state,
            &actor,
            "slack_notification_sent",
            &target_label,
            "denied",
            &msg,
        )
        .await;
        return Err(msg);
    }
    let snap = state.snapshot()?;
    let settings = &snap.settings;
    let secrets = &snap.effective_secrets;
    let (slug, conn, enabled) =
        match resolve_slack_connector(settings, secrets, req.target_id.as_deref()) {
            Ok(v) => v,
            Err(e) => {
                return audit_resolve_err(
                    state,
                    &actor,
                    "slack_notification_sent",
                    &target_label,
                    e,
                )
                .await;
            }
        };
    if !enabled || (!conn.config.has_bot_token() && !conn.config.has_webhook()) {
        let msg = format!("Slack target '{slug}' is not configured or disabled in Settings.");
        log_trio_audit(
            state,
            &actor,
            "slack_notification_sent",
            &slug,
            "not_configured",
            &msg,
        )
        .await;
        return Ok(NotificationDispatchResult {
            ok: false,
            platform: "slack".into(),
            target_id: slug,
            delivery_mode: String::new(),
            message_id: String::new(),
            status_code: 0,
            message: msg,
        });
    }
    let mut effective_req = req;
    if effective_req
        .channel_id
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
        && !effective_req.prefer_webhook
        && conn.config.effective_delivery_mode() == SlackDeliveryMode::IncomingWebhook
        && conn.config.has_webhook()
    {
        effective_req.prefer_webhook = true;
    }
    let res = match tx_override {
        Some(tx) => conn.send_rich_notification_with(tx, &effective_req).await,
        None => conn.send_rich_notification(&effective_req).await,
    };
    match res {
        Ok(posted) => {
            let mode = if posted.used_webhook {
                "incoming_webhook"
            } else {
                "bot_api"
            };
            let msg = format!("Delivered Slack notification via {mode} to target '{slug}'.");
            log_trio_audit(
                state,
                &actor,
                "slack_notification_sent",
                &slug,
                "ok",
                &format!("mode={mode} channel={} ts={}", posted.channel, posted.ts),
            )
            .await;
            Ok(NotificationDispatchResult {
                ok: true,
                platform: "slack".into(),
                target_id: slug,
                delivery_mode: mode.into(),
                message_id: posted.ts,
                status_code: 200,
                message: msg,
            })
        }
        Err(e) => {
            let msg = format!(
                "Slack notification failed: {}",
                redact_secrets(&e.to_string())
            );
            log_trio_audit(
                state,
                &actor,
                "slack_notification_sent",
                &slug,
                "error",
                &msg,
            )
            .await;
            Ok(NotificationDispatchResult {
                ok: false,
                platform: "slack".into(),
                target_id: slug,
                delivery_mode: String::new(),
                message_id: String::new(),
                status_code: 0,
                message: msg,
            })
        }
    }
}

pub async fn send_teams_notification_with_transport(
    state: &AppState,
    req: TeamsNotificationRequest,
    confirmed: Option<bool>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<NotificationDispatchResult, String> {
    let target_label = {
        let s = sanitize_audit_token(
            req.target_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("default"),
        );
        if s.is_empty() {
            "default".to_string()
        } else {
            s
        }
    };
    let actor = resolve_verified_actor(state, "teams_notification_sent", &target_label).await?;
    if confirmed != Some(true) {
        let msg = "Confirmation required: sending an outbound Microsoft Teams notification requires explicit analyst confirmation.".to_string();
        log_trio_audit(
            state,
            &actor,
            "teams_notification_sent",
            &target_label,
            "denied",
            &msg,
        )
        .await;
        return Err(msg);
    }
    let snap = state.snapshot()?;
    let settings = &snap.settings;
    let secrets = &snap.effective_secrets;
    let (slug, conn, enabled, pinned) =
        match resolve_teams_connector(settings, secrets, req.target_id.as_deref()) {
            Ok(v) => v,
            Err(e) => {
                return audit_resolve_err(
                    state,
                    &actor,
                    "teams_notification_sent",
                    &target_label,
                    e,
                )
                .await;
            }
        };
    if pinned
        && req
            .delivery_mode_override
            .is_some_and(|ov| ov != conn.config.delivery_mode)
    {
        return audit_resolve_err(
            state,
            &actor,
            "teams_notification_sent",
            &slug,
            format!(
                "Teams target '{slug}' pins delivery_mode '{}'; conflicting delivery_mode_override is not permitted.",
                conn.config.delivery_mode.as_str()
            ),
        )
        .await;
    }
    if !enabled || !conn.config.is_configured() {
        let msg =
            format!("Microsoft Teams target '{slug}' is not configured or disabled in Settings.");
        log_trio_audit(
            state,
            &actor,
            "teams_notification_sent",
            &slug,
            "not_configured",
            &msg,
        )
        .await;
        return Ok(NotificationDispatchResult {
            ok: false,
            platform: "teams".into(),
            target_id: slug,
            delivery_mode: conn.config.delivery_mode.as_str().into(),
            message_id: String::new(),
            status_code: 0,
            message: msg,
        });
    }
    let res = match tx_override {
        Some(tx) => conn.send_notification_with(tx, &req).await,
        None => conn.send_notification(&req).await,
    };
    match res {
        Ok(sent) => {
            let msg = format!(
                "Delivered Microsoft Teams notification via {} to target '{slug}'.",
                sent.delivery_mode
            );
            log_trio_audit(
                state,
                &actor,
                "teams_notification_sent",
                &slug,
                "ok",
                &format!(
                    "mode={} status={} id={}",
                    sent.delivery_mode, sent.status_code, sent.message_id
                ),
            )
            .await;
            Ok(NotificationDispatchResult {
                ok: true,
                platform: "teams".into(),
                target_id: slug,
                delivery_mode: sent.delivery_mode,
                message_id: sent.message_id,
                status_code: sent.status_code,
                message: msg,
            })
        }
        Err(e) => {
            let msg = format!(
                "Microsoft Teams notification failed: {}",
                redact_secrets(&e.to_string())
            );
            log_trio_audit(
                state,
                &actor,
                "teams_notification_sent",
                &slug,
                "error",
                &msg,
            )
            .await;
            Ok(NotificationDispatchResult {
                ok: false,
                platform: "teams".into(),
                target_id: slug,
                delivery_mode: conn.config.delivery_mode.as_str().into(),
                message_id: String::new(),
                status_code: 0,
                message: msg,
            })
        }
    }
}
