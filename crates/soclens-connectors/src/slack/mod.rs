//! Slack Outbound Web API & Incoming Webhook connector (ZERO inbound webserver / zero sockets).

mod client;
mod models;
mod notifications;

pub use client::*;
pub use models::*;
pub use notifications::*;

use crate::email_util::redact_json_value;
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::transport::HttpJsonTransport;
use crate::ConnectorError;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use soclens_core::ioc::{extract_iocs, IocKind};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EvidenceFact, NormalizedAlertEvidence, NormalizedObservable,
};

pub fn build_alert_blocks(req: &SlackAlertEscalationRequest) -> (String, Value) {
    let sev = if req.severity.trim().is_empty() {
        "INFO".into()
    } else {
        req.severity.trim().to_ascii_uppercase()
    };
    let clean_title = redact_secrets(req.alert_title.trim());
    let clean_summary = redact_secrets(req.summary.trim());
    let header_text: String = format!("[{sev}] {clean_title}").chars().take(150).collect();
    let fallback_text = if clean_summary.is_empty() {
        header_text.clone()
    } else {
        format!(
            "{header_text} — {}",
            clean_summary.chars().take(300).collect::<String>()
        )
    };
    let mut blocks = vec![json!({
        "type": "header",
        "text": { "type": "plain_text", "text": header_text }
    })];
    let mut mrkdwn_fields: Vec<Value> = vec![json!({
        "type": "mrkdwn",
        "text": format!("*Severity:*\n{sev}")
    })];
    for f in req.fields.iter().take(9) {
        let lbl = redact_secrets(f.label.trim());
        let val = redact_secrets(f.value.trim());
        if !lbl.is_empty() && !val.is_empty() {
            mrkdwn_fields.push(json!({
                "type": "mrkdwn",
                "text": format!("*{lbl}:*\n{val}")
            }));
        }
    }
    blocks.push(json!({ "type": "section", "fields": mrkdwn_fields }));
    if !clean_summary.is_empty() {
        let truncated: String = clean_summary.chars().take(2800).collect();
        blocks.push(json!({
            "type": "section",
            "text": { "type": "mrkdwn", "text": truncated }
        }));
    }
    blocks.push(json!({
        "type": "context",
        "elements": [{ "type": "mrkdwn", "text": "Sent via *SOCLens v4.0* (outbound Web API)" }]
    }));
    (fallback_text, Value::Array(blocks))
}

fn parse_slack_ts_to_utc(ts: &str) -> DateTime<Utc> {
    let secs = ts
        .split('.')
        .next()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    DateTime::from_timestamp(secs, 0).unwrap_or_else(Utc::now)
}

fn infer_slack_severity(text: &str) -> String {
    let upper = text.to_ascii_uppercase();
    if upper.contains("[CRITICAL]") || upper.contains("SEV1") || upper.contains("P1 ") {
        "critical"
    } else if upper.contains("[HIGH]") || upper.contains("SEV2") || upper.contains("P2 ") {
        "high"
    } else if upper.contains("[LOW]") || upper.contains("SEV4") {
        "low"
    } else if upper.contains("[INFO]") {
        "info"
    } else {
        "medium"
    }
    .into()
}

pub fn parse_slack_message_to_alert(
    msg: &SlackMessage,
    channel_id: &str,
    workspace_id: &str,
) -> AlertQueueItem {
    let ext_id = format!("{channel_id}:{}", msg.ts);
    let safe_id = format!("slack_{channel_id}_{}", msg.ts.replace('.', "_"));
    let first_line = msg
        .text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("Slack Security Alert");
    let title: String = first_line.chars().take(120).collect();
    let severity = infer_slack_severity(&msg.text);
    let mut entities = Vec::new();
    if !msg.user.is_empty() {
        entities.push(msg.user.clone());
    }
    let mut observables = Vec::new();
    for ioc in extract_iocs(&msg.text).into_iter().take(24) {
        if !entities.contains(&ioc.value) {
            entities.push(ioc.value.clone());
        }
        let kind = match ioc.kind {
            IocKind::Ipv4 => "ip",
            IocKind::Sha256 => "sha256",
            IocKind::Sha1 => "sha1",
            IocKind::Md5 => "md5",
            IocKind::Domain => "domain",
            IocKind::Url => "url",
            IocKind::Cve => "cve",
            IocKind::Email => "email",
        };
        observables.push(NormalizedObservable {
            kind: kind.into(),
            value: ioc.value,
            role: "indicator".into(),
            reputation: "unknown".into(),
            detail: format!("Extracted from Slack channel {channel_id}"),
        });
    }
    let facts = vec![
        EvidenceFact {
            label: "Channel ID".into(),
            value: channel_id.into(),
            group: "slack".into(),
        },
        EvidenceFact {
            label: "Message TS".into(),
            value: msg.ts.clone(),
            group: "slack".into(),
        },
        EvidenceFact {
            label: "Author".into(),
            value: msg.user.clone(),
            group: "slack".into(),
        },
        EvidenceFact {
            label: "Replies".into(),
            value: msg.reply_count.to_string(),
            group: "slack".into(),
        },
    ];
    let fingerprint =
        compute_alert_fingerprint(&AlertSource::Slack, "global", &[channel_id, &msg.ts]);
    let occurred_at = parse_slack_ts_to_utc(&msg.ts);
    let summary: String = msg.text.chars().take(500).collect();
    AlertQueueItem {
        id: safe_id,
        workspace_id: workspace_id.into(),
        source: AlertSource::Slack,
        external_id: ext_id,
        title: redact_secrets(&title),
        severity,
        status: "new".into(),
        disposition: "undetermined".into(),
        assignee: String::new(),
        tenant_id: "global".into(),
        entities,
        summary: redact_secrets(&summary),
        raw_json: redact_json_value(&msg.raw),
        occurred_at,
        updated_at: occurred_at,
        unread: true,
        source_label: "Slack".into(),
        source_category: "collaboration".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "generic_kv".into(),
            facts,
            observables,
            ..NormalizedAlertEvidence::default()
        }),
        fingerprint,
        ..AlertQueueItem::default()
    }
}

fn split_slack_external_id(ext_id: &str) -> (Option<String>, Option<String>) {
    if let Some((ch, ts)) = ext_id.trim().split_once(':') {
        let ch = ch.trim();
        let ts = ts.trim();
        return (
            (!ch.is_empty()).then(|| ch.to_string()),
            (!ts.is_empty()).then(|| ts.to_string()),
        );
    }
    (None, None)
}

impl SlackConnector {
    pub async fn auth_test(&self) -> Result<SlackAuthInfo, ConnectorError> {
        self.auth_test_with(&self.transport()).await
    }

    pub async fn check_connection(&self) -> Result<String, ConnectorError> {
        self.check_connection_with(&self.transport()).await
    }

    pub async fn list_channels(
        &self,
        types: Option<&str>,
        limit: usize,
    ) -> Result<Vec<SlackChannel>, ConnectorError> {
        self.list_channels_with(&self.transport(), types, limit)
            .await
    }

    pub async fn read_channel_history(
        &self,
        channel_id: &str,
        limit: usize,
    ) -> Result<Vec<SlackMessage>, ConnectorError> {
        self.read_channel_history_with(&self.transport(), channel_id, limit)
            .await
    }

    pub async fn fetch_channel_alerts(
        &self,
        workspace_id: &str,
        channel_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        self.fetch_channel_alerts_with(&self.transport(), workspace_id, channel_id, limit)
            .await
    }

    pub async fn fetch_channel_alerts_with(
        &self,
        tx: &dyn HttpJsonTransport,
        workspace_id: &str,
        channel_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let ch = channel_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.config.alert_channel_id.trim());
        if ch.is_empty() {
            return Err(ConnectorError::NotConfigured(
                "Slack alert_channel_id is not configured.".into(),
            ));
        }
        let messages = self.read_channel_history_with(tx, ch, limit).await?;
        Ok(messages
            .iter()
            .map(|m| parse_slack_message_to_alert(m, ch, workspace_id))
            .collect())
    }

    pub async fn read_thread(
        &self,
        channel_id: &str,
        thread_ts: &str,
        limit: usize,
    ) -> Result<Vec<SlackMessage>, ConnectorError> {
        self.read_thread_with(&self.transport(), channel_id, thread_ts, limit)
            .await
    }

    pub async fn lookup_user(&self, email_or_id: &str) -> Result<SlackUser, ConnectorError> {
        self.lookup_user_with(&self.transport(), email_or_id).await
    }

    pub async fn post_alert_escalation(
        &self,
        req: &SlackAlertEscalationRequest,
    ) -> Result<SlackPostedMessage, ConnectorError> {
        self.post_alert_escalation_with(&self.transport(), req)
            .await
    }

    pub async fn post_webhook_message(
        &self,
        text: &str,
        blocks: Option<Value>,
    ) -> Result<SlackPostedMessage, ConnectorError> {
        self.post_webhook_message_with(&self.transport(), text, blocks)
            .await
    }

    pub async fn add_reaction(
        &self,
        channel_id: &str,
        timestamp: &str,
        emoji: &str,
    ) -> Result<(), ConnectorError> {
        self.add_reaction_with(&self.transport(), channel_id, timestamp, emoji)
            .await
    }

    pub async fn create_war_room(
        &self,
        req: &SlackWarRoomRequest,
    ) -> Result<SlackWarRoomResult, ConnectorError> {
        self.create_war_room_with(&self.transport(), req).await
    }

    pub async fn writeback_closeout(
        &self,
        req: &SlackCloseoutRequest,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        self.writeback_closeout_with(&self.transport(), req).await
    }

    pub async fn writeback_closeout_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &SlackCloseoutRequest,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        let action = req.action.trim().to_ascii_lowercase();
        match action.as_str() {
            "post_closeout" | "post_false_positive" | "post_thread_update" => {
                let (ext_ch, ext_ts) = split_slack_external_id(&req.external_id);
                let channel_id = req.channel_id.clone().or(ext_ch);
                let thread_ts = req.thread_ts.clone().or(ext_ts);
                let title = if req.alert_title.trim().is_empty() {
                    format!("SOCLens Triage Update ({action})")
                } else {
                    req.alert_title.clone()
                };
                let post_req = SlackAlertEscalationRequest {
                    channel_id,
                    alert_title: title,
                    severity: req.severity.clone(),
                    summary: req.comment.clone(),
                    fields: vec![
                        SlackField {
                            label: "Status".into(),
                            value: req.status.clone(),
                        },
                        SlackField {
                            label: "Disposition".into(),
                            value: req.disposition.clone(),
                        },
                    ],
                    thread_ts: thread_ts.clone(),
                };
                let posted = self.post_alert_escalation_with(tx, &post_req).await?;
                let should_react =
                    matches!(action.as_str(), "post_closeout" | "post_false_positive");
                if should_react && !posted.used_webhook {
                    if let Some(ref ts) = thread_ts {
                        let _ = self
                            .add_reaction_with(tx, &posted.channel, ts, "white_check_mark")
                            .await;
                    }
                }
                Ok(CloseoutWritebackResult {
                    synced: true,
                    message: format!("Slack closeout posted to {}.", posted.channel),
                    upstream_action: action,
                })
            }
            "create_war_room" => {
                let slug = if !req.alert_title.trim().is_empty() {
                    req.alert_title.clone()
                } else {
                    req.external_id.clone()
                };
                let room = self
                    .create_war_room_with(
                        tx,
                        &SlackWarRoomRequest {
                            slug,
                            topic: req.comment.clone(),
                            invite_user_ids: req.invite_user_ids.clone(),
                            is_private: req.is_private,
                            briefing_title: req.alert_title.clone(),
                            briefing_summary: req.comment.clone(),
                            severity: req.severity.clone(),
                        },
                    )
                    .await?;
                Ok(CloseoutWritebackResult {
                    synced: true,
                    message: format!(
                        "Slack war room #{} ({}) created.",
                        room.channel_name, room.channel_id
                    ),
                    upstream_action: "create_war_room".into(),
                })
            }
            other => Err(ConnectorError::GuardBlocked(format!(
                "Unsupported Slack writeback action '{other}'."
            ))),
        }
    }
}
