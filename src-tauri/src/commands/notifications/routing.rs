use super::{
    audit_resolve_err, resolve_slack_connector, resolve_teams_connector, sanitize_audit_token,
    NotificationDispatchResult, NotificationRoutingEvalResult,
};

use crate::commands::connectors_extra::cf_str;
use crate::commands::trio_actions::{log_trio_audit, resolve_verified_actor};
use crate::state::AppState;
use chrono::Utc;
use soclens_connectors::slack::SlackDeliveryMode;
use soclens_connectors::teams::{
    evaluate_routing_rules, parse_routing_rules_json, RoutingAlertContext,
};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::redaction::redact_secrets;

pub async fn send_test_notification_with_transport(
    state: &AppState,
    platform: String,
    target_id: Option<String>,
    channel_id: Option<String>,
    confirmed: Option<bool>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<NotificationDispatchResult, String> {
    let clean_platform = sanitize_audit_token(&platform);
    let norm = clean_platform.to_ascii_lowercase();
    let target_label = {
        let s = sanitize_audit_token(
            target_id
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
    let audit_target = format!("{norm}:{target_label}");
    let actor = resolve_verified_actor(state, "notification_test_sent", &audit_target).await?;
    if confirmed != Some(true) {
        let msg = "Confirmation required: sending an outbound test notification requires explicit analyst confirmation.".to_string();
        log_trio_audit(
            state,
            &actor,
            "notification_test_sent",
            &audit_target,
            "denied",
            &msg,
        )
        .await;
        return Err(msg);
    }
    let settings = state.snapshot()?.settings.clone();
    let secrets = state.effective_secrets_snapshot()?;
    match norm.as_str() {
        "slack" => {
            let (slug, conn, enabled) =
                match resolve_slack_connector(&settings, &secrets, target_id.as_deref()) {
                    Ok(v) => v,
                    Err(e) => {
                        return audit_resolve_err(
                            state,
                            &actor,
                            "notification_test_sent",
                            &audit_target,
                            e,
                        )
                        .await;
                    }
                };
            if !enabled || (!conn.config.has_bot_token() && !conn.config.has_webhook()) {
                let msg =
                    format!("Slack target '{slug}' is not configured or disabled in Settings.");
                log_trio_audit(
                    state,
                    &actor,
                    "notification_test_sent",
                    &audit_target,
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
            let has_explicit_ch = channel_id.as_deref().is_some_and(|c| !c.trim().is_empty());
            let prefer_wh = !has_explicit_ch
                && conn.config.effective_delivery_mode() == SlackDeliveryMode::IncomingWebhook
                && conn.config.has_webhook();
            let res = match tx_override {
                Some(tx) => {
                    conn.send_test_notification_with(tx, channel_id.as_deref(), prefer_wh)
                        .await
                }
                None => {
                    conn.send_test_notification(channel_id.as_deref(), prefer_wh)
                        .await
                }
            };
            match res {
                Ok(posted) => {
                    let mode = if posted.used_webhook {
                        "incoming_webhook"
                    } else {
                        "bot_api"
                    };
                    let msg = format!("Test Slack notification delivered via {mode}.");
                    log_trio_audit(
                        state,
                        &actor,
                        "notification_test_sent",
                        &audit_target,
                        "ok",
                        &msg,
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
                        "Test Slack notification failed: {}",
                        redact_secrets(&e.to_string())
                    );
                    log_trio_audit(
                        state,
                        &actor,
                        "notification_test_sent",
                        &audit_target,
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
        "teams" => {
            let (slug, conn, enabled, _pinned) =
                match resolve_teams_connector(&settings, &secrets, target_id.as_deref()) {
                    Ok(v) => v,
                    Err(e) => {
                        return audit_resolve_err(
                            state,
                            &actor,
                            "notification_test_sent",
                            &audit_target,
                            e,
                        )
                        .await;
                    }
                };
            if !enabled || !conn.config.is_configured() {
                let msg = format!(
                    "Microsoft Teams target '{slug}' is not configured or disabled in Settings."
                );
                log_trio_audit(
                    state,
                    &actor,
                    "notification_test_sent",
                    &audit_target,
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
                Some(tx) => conn.send_test_notification_with(tx).await,
                None => conn.send_test_notification().await,
            };
            match res {
                Ok(sent) => {
                    let msg = format!(
                        "Test Microsoft Teams notification delivered via {}.",
                        sent.delivery_mode
                    );
                    log_trio_audit(
                        state,
                        &actor,
                        "notification_test_sent",
                        &audit_target,
                        "ok",
                        &msg,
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
                        "Test Microsoft Teams notification failed: {}",
                        redact_secrets(&e.to_string())
                    );
                    log_trio_audit(
                        state,
                        &actor,
                        "notification_test_sent",
                        &audit_target,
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
        other => {
            let msg = format!(
                "Validation error: unsupported notification platform '{other}'; expected 'slack' or 'teams'."
            );
            log_trio_audit(
                state,
                &actor,
                "notification_test_sent",
                &audit_target,
                "error",
                &msg,
            )
            .await;
            Err(msg)
        }
    }
}

pub async fn evaluate_notification_routing_inner(
    state: &AppState,
    ctx: RoutingAlertContext,
) -> Result<NotificationRoutingEvalResult, String> {
    let clean_alert_id = sanitize_audit_token(&ctx.alert_id);
    let actor =
        resolve_verified_actor(state, "notification_routing_evaluated", &clean_alert_id).await?;
    let ks = state.kill_switch.is_engaged();
    if ks {
        let msg = "Emergency AI Kill Switch is active; automated notification routing is blocked."
            .to_string();
        log_trio_audit(
            state,
            &actor,
            "notification_routing_evaluated",
            &clean_alert_id,
            "blocked_kill_switch",
            &msg,
        )
        .await;
        return Ok(NotificationRoutingEvalResult {
            ok: false,
            kill_switch_engaged: true,
            matched: Vec::new(),
            message: msg,
        });
    }
    let settings = state.snapshot()?.settings.clone();
    let rules =
        match parse_routing_rules_json(&cf_str(&settings, "notification_routing_rules_json")) {
            Ok(r) => r,
            Err(e) => {
                let msg = sanitize_audit_token(&e.to_string());
                log_trio_audit(
                    state,
                    &actor,
                    "notification_routing_evaluated",
                    &clean_alert_id,
                    "error",
                    &msg,
                )
                .await;
                return Err(msg);
            }
        };
    let now = Utc::now().timestamp();
    let matched = {
        let mut guard = state
            .notification_cooldowns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        evaluate_routing_rules(&rules, &ctx, false, &mut guard, now)
    };
    let active_count = matched.iter().filter(|m| !m.suppressed_by_cooldown).count();
    let suppressed_count = matched.iter().filter(|m| m.suppressed_by_cooldown).count();
    let status = if active_count > 0 {
        "matched"
    } else if suppressed_count > 0 {
        "suppressed_cooldown"
    } else {
        "no_match"
    };
    let route_summary = matched
        .iter()
        .take(10)
        .map(|m| {
            let state_lbl = if m.suppressed_by_cooldown {
                "cooldown"
            } else {
                "active"
            };
            format!("{}:{}:{}({state_lbl})", m.rule_id, m.platform, m.target_id)
        })
        .collect::<Vec<_>>()
        .join(", ");
    let clean_source = sanitize_audit_token(&ctx.source);
    let clean_severity = sanitize_audit_token(&ctx.severity);
    let detail = if route_summary.is_empty() {
        format!("source={clean_source} severity={clean_severity} matched=0 suppressed=0")
    } else {
        format!(
            "source={clean_source} severity={clean_severity} active={active_count} suppressed={suppressed_count} routes=[{}]",
            sanitize_audit_token(&route_summary)
        )
    };
    log_trio_audit(
        state,
        &actor,
        "notification_routing_evaluated",
        &clean_alert_id,
        status,
        &detail,
    )
    .await;
    Ok(NotificationRoutingEvalResult {
        ok: true,
        kill_switch_engaged: false,
        matched,
        message: format!("Matched {active_count} active notification route(s)."),
    })
}
