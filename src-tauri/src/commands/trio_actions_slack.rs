//! Slack channel listing, Block Kit alert escalation, and war room creation handlers.

use crate::commands::connectors_extra::connector_not_disabled;
use crate::commands::connectors_top25::build_slack_connector;
use crate::commands::rbac::resolve_verified_identity;
use crate::commands::trio_actions::{
    log_trio_audit, resolve_verified_actor, SlackChannelInfo, SlackChannelListResult,
    SlackEscalateResult,
};
use crate::state::AppState;
use soclens_connectors::slack::{SlackAlertEscalationRequest, SlackField, SlackWarRoomRequest};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::redaction::redact_secrets;
use soclens_storage::queue_repo;

pub async fn list_slack_channels_with_transport(
    state: &AppState,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<SlackChannelListResult, String> {
    let _ = resolve_verified_identity(state)?;
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let conn = build_slack_connector(&settings, &secrets);
    if !conn.config.has_bot_token() || !connector_not_disabled(&settings, "slack_enabled") {
        return Ok(SlackChannelListResult {
            ok: false,
            channels: Vec::new(),
            message: "Slack Bot Token is not configured or Slack is disabled in Settings.".into(),
        });
    }
    let res = match tx_override {
        Some(tx) => {
            conn.list_channels_with(tx, Some("public_channel,private_channel"), 200)
                .await
        }
        None => {
            conn.list_channels(Some("public_channel,private_channel"), 200)
                .await
        }
    };
    match res {
        Ok(list) => {
            let channels: Vec<SlackChannelInfo> = list
                .into_iter()
                .filter(|c| !c.is_archived && !c.id.is_empty())
                .map(|c| SlackChannelInfo {
                    id: c.id,
                    name: redact_secrets(&c.name),
                    is_private: c.is_private,
                })
                .collect();
            let msg = format!("Loaded {} Slack channel(s).", channels.len());
            Ok(SlackChannelListResult {
                ok: true,
                channels,
                message: msg,
            })
        }
        Err(e) => Ok(SlackChannelListResult {
            ok: false,
            channels: Vec::new(),
            message: format!(
                "Slack channel list failed: {}",
                redact_secrets(&e.to_string())
            ),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn slack_escalate_or_war_room_with_transport(
    state: &AppState,
    alert_id: String,
    mode: String,
    channel_id: Option<String>,
    war_room_slug: Option<String>,
    topic: Option<String>,
    invite_users: Option<Vec<String>>,
    summary: String,
    confirmed: Option<bool>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<SlackEscalateResult, String> {
    let clean_id = alert_id.trim().to_string();
    let norm_mode = mode.trim().to_ascii_lowercase();
    let audit_act = if norm_mode == "create_war_room" {
        "slack_war_room_created"
    } else {
        "slack_alert_escalated"
    };
    let actor = resolve_verified_actor(state, audit_act, &clean_id).await?;
    if clean_id.is_empty() {
        return Err("Validation error: alert_id cannot be empty.".into());
    }
    if !matches!(norm_mode.as_str(), "post_alert" | "create_war_room") {
        return Err(format!(
            "Validation error: unsupported Slack mode '{norm_mode}'; expected 'post_alert' or 'create_war_room'."
        ));
    }
    let clean_sum = redact_secrets(summary.trim());
    if clean_sum.is_empty() {
        return Err("Validation error: summary cannot be empty.".into());
    }
    if norm_mode == "create_war_room" && confirmed != Some(true) {
        let msg = "Confirmation required: creating a Slack war room channel requires explicit confirmation.".to_string();
        log_trio_audit(state, &actor, audit_act, &clean_id, "denied", &msg).await;
        return Err(msg);
    }
    let clean_topic = topic
        .as_deref()
        .map(|t| redact_secrets(t.trim()))
        .unwrap_or_default();

    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let conn = build_slack_connector(&settings, &secrets);
    let enabled = connector_not_disabled(&settings, "slack_enabled");
    let alert_opt = queue_repo::get_queue_item(&state.storage.pool, &clean_id)
        .await
        .ok()
        .flatten();
    let alert_title = alert_opt
        .as_ref()
        .map(|a| redact_secrets(&a.title))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("SOC Alert {}", redact_secrets(&clean_id)));
    let severity = alert_opt
        .as_ref()
        .map(|a| a.severity.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "high".into());

    if norm_mode == "create_war_room" {
        if !conn.config.has_bot_token() || !enabled {
            let msg = "Slack Bot Token is required to create a war room channel.".to_string();
            log_trio_audit(state, &actor, audit_act, &clean_id, "not_configured", &msg).await;
            return Ok(SlackEscalateResult {
                ok: false,
                channel_id: String::new(),
                channel_name: String::new(),
                ts: String::new(),
                message: msg,
            });
        }
        let slug = war_room_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&clean_id)
            .to_string();
        let req = SlackWarRoomRequest {
            slug,
            topic: clean_topic,
            invite_user_ids: invite_users.unwrap_or_default(),
            is_private: true,
            briefing_title: alert_title,
            briefing_summary: clean_sum.clone(),
            severity,
        };
        let res = match tx_override {
            Some(tx) => conn.create_war_room_with(tx, &req).await,
            None => conn.create_war_room(&req).await,
        };
        return match res {
            Ok(room) => {
                let msg = format!(
                    "Created private Slack war room #{} ({}) and posted briefing.",
                    room.channel_name, room.channel_id
                );
                log_trio_audit(
                    state,
                    &actor,
                    audit_act,
                    &clean_id,
                    "ok",
                    &format!(
                        "channel={} ({}) summary={clean_sum}",
                        room.channel_name, room.channel_id
                    ),
                )
                .await;
                Ok(SlackEscalateResult {
                    ok: true,
                    channel_id: room.channel_id,
                    channel_name: room.channel_name,
                    ts: room.briefing_ts,
                    message: redact_secrets(&msg),
                })
            }
            Err(e) => {
                let msg = format!(
                    "Slack war room creation failed: {}",
                    redact_secrets(&e.to_string())
                );
                log_trio_audit(state, &actor, audit_act, &clean_id, "error", &msg).await;
                Ok(SlackEscalateResult {
                    ok: false,
                    channel_id: String::new(),
                    channel_name: String::new(),
                    ts: String::new(),
                    message: msg,
                })
            }
        };
    }

    if (!conn.config.has_bot_token() && !conn.config.has_webhook()) || !enabled {
        let msg = "Slack connector is not configured or disabled in Settings.".to_string();
        log_trio_audit(state, &actor, audit_act, &clean_id, "not_configured", &msg).await;
        return Ok(SlackEscalateResult {
            ok: false,
            channel_id: String::new(),
            channel_name: String::new(),
            ts: String::new(),
            message: msg,
        });
    }
    let req = SlackAlertEscalationRequest {
        channel_id: channel_id
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty()),
        alert_title,
        severity,
        summary: clean_sum.clone(),
        fields: vec![
            SlackField {
                label: "Alert ID".into(),
                value: redact_secrets(&clean_id),
            },
            SlackField {
                label: "Escalated By".into(),
                value: redact_secrets(&actor),
            },
        ],
        thread_ts: None,
    };
    let res = match tx_override {
        Some(tx) => conn.post_alert_escalation_with(tx, &req).await,
        None => conn.post_alert_escalation(&req).await,
    };
    match res {
        Ok(posted) => {
            let ch_name = if posted.used_webhook {
                "incoming-webhook".to_string()
            } else {
                posted.channel.trim_start_matches('#').to_string()
            };
            let msg = format!("Posted Block Kit alert escalation to #{ch_name}.");
            log_trio_audit(
                state,
                &actor,
                audit_act,
                &clean_id,
                "ok",
                &format!(
                    "channel={} ts={} summary={clean_sum}",
                    posted.channel, posted.ts
                ),
            )
            .await;
            Ok(SlackEscalateResult {
                ok: true,
                channel_id: posted.channel,
                channel_name: ch_name,
                ts: posted.ts,
                message: msg,
            })
        }
        Err(e) => {
            let msg = format!(
                "Slack escalation failed: {}",
                redact_secrets(&e.to_string())
            );
            log_trio_audit(state, &actor, audit_act, &clean_id, "error", &msg).await;
            Ok(SlackEscalateResult {
                ok: false,
                channel_id: String::new(),
                channel_name: String::new(),
                ts: String::new(),
                message: msg,
            })
        }
    }
}
