use super::build_alert_blocks;
use super::models::{
    jstr, parse_channel, parse_message, parse_slack_envelope, parse_user,
    sanitize_slack_channel_name, sanitize_slack_emoji, validate_slack_id, validate_slack_ts,
    SlackAlertEscalationRequest, SlackAuthInfo, SlackChannel, SlackConfig, SlackDeliveryMode,
    SlackField, SlackMessage, SlackPostedMessage, SlackUser, SlackWarRoomRequest,
    SlackWarRoomResult,
};
use crate::email_util::redact_json_value;
use crate::tenable::scrub_secrets_err;
use crate::transport::{
    HttpJsonTransport, SsrfPinnedReqwestTransport, TransportBody, TransportRequest,
};
use crate::user_directory::{normalize_and_dedup_users, IntegrationUserOption};
use crate::ConnectorError;
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use zeroize::Zeroizing;

const MAX_CURSOR_PAGES: usize = 8;

#[derive(Debug, Clone, Default)]
pub struct SlackConnector {
    pub config: SlackConfig,
}

impl SlackConnector {
    pub fn new(config: SlackConfig) -> Self {
        Self { config }
    }

    pub fn transport(&self) -> SsrfPinnedReqwestTransport {
        SsrfPinnedReqwestTransport {
            verify_ssl: self.config.verify_ssl,
            ca_bundle: self.config.ca_bundle.clone(),
            https_proxy: self.config.https_proxy.clone(),
            timeout_secs: 30,
        }
    }

    fn scrub_err(&self, err: ConnectorError) -> ConnectorError {
        scrub_secrets_err(
            err,
            &[
                self.config.webhook_url.as_str(),
                self.config.bot_token.as_str(),
            ],
        )
    }

    fn require_bearer(&self) -> Result<Zeroizing<String>, ConnectorError> {
        let tok = self.config.bot_token.trim();
        if tok.is_empty() {
            return Err(ConnectorError::NotConfigured(
                "Slack bot_token is not configured.".into(),
            ));
        }
        Ok(Zeroizing::new(format!("Bearer {tok}")))
    }

    async fn api_get(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        method: &str,
        query: Vec<(String, String)>,
    ) -> Result<Value, ConnectorError> {
        let auth = self.require_bearer()?;
        let mut req = TransportRequest::get(format!("{base}/{method}"))
            .header("Accept", "application/json")
            .header("Authorization", auth.as_str());
        req.query = query;
        tx.execute(req)
            .await
            .and_then(parse_slack_envelope)
            .map_err(|e| self.scrub_err(e))
    }

    async fn api_post_json(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        method: &str,
        payload: Option<Value>,
    ) -> Result<Value, ConnectorError> {
        let auth = self.require_bearer()?;
        let mut req = TransportRequest::post(format!("{base}/{method}"))
            .header("Accept", "application/json")
            .header("Authorization", auth.as_str());
        if let Some(body) = payload {
            req = req.header("Content-Type", "application/json; charset=utf-8");
            req.body = Some(TransportBody::Json(body));
        }
        tx.execute(req)
            .await
            .and_then(parse_slack_envelope)
            .map_err(|e| self.scrub_err(e))
    }

    pub async fn auth_test_with(
        &self,
        tx: &dyn HttpJsonTransport,
    ) -> Result<SlackAuthInfo, ConnectorError> {
        let base = self.config.validated_api_base_url()?;
        let body = self.api_post_json(tx, &base, "auth.test", None).await?;
        Ok(SlackAuthInfo {
            team: jstr(&body, "team"),
            team_id: jstr(&body, "team_id"),
            user: jstr(&body, "user"),
            user_id: jstr(&body, "user_id"),
            bot_id: jstr(&body, "bot_id"),
            url: jstr(&body, "url"),
        })
    }

    pub async fn check_connection_with(
        &self,
        tx: &dyn HttpJsonTransport,
    ) -> Result<String, ConnectorError> {
        let info = self.auth_test_with(tx).await?;
        Ok(format!(
            "Slack connected (team={}, bot={}, user_id={})",
            info.team, info.user, info.user_id
        ))
    }

    async fn cursor_collect(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        method: &str,
        array_key: &str,
        base_query: Vec<(String, String)>,
        cap: usize,
    ) -> Result<Vec<Value>, ConnectorError> {
        let mut out = Vec::new();
        let mut cursor = String::new();
        for _ in 0..MAX_CURSOR_PAGES {
            let mut query = base_query.clone();
            if !cursor.is_empty() {
                query.push(("cursor".into(), cursor.clone()));
            }
            let body = self.api_get(tx, base, method, query).await?;
            if let Some(arr) = body.get(array_key).and_then(Value::as_array) {
                for row in arr {
                    out.push(row.clone());
                    if out.len() >= cap {
                        return Ok(out);
                    }
                }
            }
            cursor = next_cursor(&body);
            if cursor.is_empty() {
                break;
            }
        }
        Ok(out)
    }

    pub async fn list_channels_with(
        &self,
        tx: &dyn HttpJsonTransport,
        types: Option<&str>,
        limit: usize,
    ) -> Result<Vec<SlackChannel>, ConnectorError> {
        let base = self.config.validated_api_base_url()?;
        let cap = limit.clamp(1, 500);
        let type_str = types
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("public_channel,private_channel");
        if type_str.chars().any(char::is_control) {
            return Err(ConnectorError::GuardBlocked(
                "Slack channel types contains control characters.".into(),
            ));
        }
        let q = vec![
            ("types".into(), type_str.into()),
            ("exclude_archived".into(), "true".into()),
            ("limit".into(), cap.min(200).to_string()),
        ];
        let rows = self
            .cursor_collect(tx, &base, "conversations.list", "channels", q, cap)
            .await?;
        Ok(rows.iter().map(parse_channel).collect())
    }

    pub async fn read_channel_history_with(
        &self,
        tx: &dyn HttpJsonTransport,
        channel_id: &str,
        limit: usize,
    ) -> Result<Vec<SlackMessage>, ConnectorError> {
        let base = self.config.validated_api_base_url()?;
        let ch = validate_slack_id(channel_id, "channel_id")?;
        let cap = limit.clamp(1, 200);
        let q = vec![
            ("channel".into(), ch),
            ("limit".into(), cap.min(100).to_string()),
        ];
        let rows = self
            .cursor_collect(tx, &base, "conversations.history", "messages", q, cap)
            .await?;
        Ok(rows.iter().map(parse_message).collect())
    }

    pub async fn read_thread_with(
        &self,
        tx: &dyn HttpJsonTransport,
        channel_id: &str,
        thread_ts: &str,
        limit: usize,
    ) -> Result<Vec<SlackMessage>, ConnectorError> {
        let base = self.config.validated_api_base_url()?;
        let ch = validate_slack_id(channel_id, "channel_id")?;
        let ts = validate_slack_ts(thread_ts)?;
        let cap = limit.clamp(1, 200);
        let q = vec![
            ("channel".into(), ch),
            ("ts".into(), ts),
            ("limit".into(), cap.min(100).to_string()),
        ];
        let rows = self
            .cursor_collect(tx, &base, "conversations.replies", "messages", q, cap)
            .await?;
        Ok(rows.iter().map(parse_message).collect())
    }

    pub async fn lookup_user_with(
        &self,
        tx: &dyn HttpJsonTransport,
        email_or_id: &str,
    ) -> Result<SlackUser, ConnectorError> {
        let base = self.config.validated_api_base_url()?;
        let target = email_or_id.trim();
        if target.is_empty() || target.chars().any(char::is_control) {
            return Err(ConnectorError::GuardBlocked(
                "Slack user lookup target cannot be empty or contain control characters.".into(),
            ));
        }
        let body = if target.contains('@') {
            if target.contains("..") || target.contains('/') || target.contains('\\') {
                return Err(ConnectorError::GuardBlocked(
                    "Slack user email contains forbidden characters.".into(),
                ));
            }
            self.api_get(
                tx,
                &base,
                "users.lookupByEmail",
                vec![("email".into(), target.into())],
            )
            .await?
        } else {
            let uid = validate_slack_id(target, "user_id")?;
            self.api_get(tx, &base, "users.info", vec![("user".into(), uid)])
                .await?
        };
        let user_obj = body.get("user").ok_or_else(|| ConnectorError::Upstream {
            status: 502,
            detail: "Slack user lookup response missing 'user' object.".into(),
        })?;
        Ok(parse_user(user_obj))
    }

    pub(crate) async fn post_blocks_via_bot_with(
        &self,
        tx: &dyn HttpJsonTransport,
        channel_id: Option<&str>,
        fallback_text: &str,
        blocks: Value,
        thread_ts: Option<&str>,
    ) -> Result<SlackPostedMessage, ConnectorError> {
        let base = self.config.validated_api_base_url()?;
        let raw_ch = channel_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let c = self.config.default_escalation_channel_id.trim();
                (!c.is_empty()).then_some(c)
            })
            .or_else(|| {
                let c = self.config.alert_channel_id.trim();
                (!c.is_empty()).then_some(c)
            })
            .ok_or_else(|| {
                ConnectorError::NotConfigured(
                    "Slack escalation channel_id is not configured.".into(),
                )
            })?;
        let ch = validate_slack_id(raw_ch, "channel_id")?;
        let mut payload = serde_json::Map::new();
        payload.insert("channel".into(), json!(ch));
        payload.insert("text".into(), json!(fallback_text));
        payload.insert("blocks".into(), blocks);
        if let Some(ts) = thread_ts.map(str::trim).filter(|s| !s.is_empty()) {
            payload.insert("thread_ts".into(), json!(validate_slack_ts(ts)?));
        }
        let body = self
            .api_post_json(tx, &base, "chat.postMessage", Some(Value::Object(payload)))
            .await?;
        Ok(SlackPostedMessage {
            channel: {
                let resp_ch = jstr(&body, "channel");
                if resp_ch.is_empty() {
                    ch
                } else {
                    resp_ch
                }
            },
            ts: jstr(&body, "ts"),
            used_webhook: false,
        })
    }

    pub async fn post_alert_escalation_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &SlackAlertEscalationRequest,
    ) -> Result<SlackPostedMessage, ConnectorError> {
        if req.alert_title.trim().is_empty() && req.summary.trim().is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "Slack escalation requires alert_title or summary.".into(),
            ));
        }
        let (fallback_text, blocks) = build_alert_blocks(req);
        let has_explicit_channel = req
            .channel_id
            .as_deref()
            .is_some_and(|c| !c.trim().is_empty());
        if (!has_explicit_channel
            && self.config.effective_delivery_mode() == SlackDeliveryMode::IncomingWebhook
            && self.config.has_webhook())
            || (!self.config.has_bot_token() && self.config.has_webhook())
        {
            return self
                .post_webhook_message_with(tx, &fallback_text, Some(blocks))
                .await;
        }
        self.post_blocks_via_bot_with(
            tx,
            req.channel_id.as_deref(),
            &fallback_text,
            blocks,
            req.thread_ts.as_deref(),
        )
        .await
    }

    pub async fn post_webhook_message_with(
        &self,
        tx: &dyn HttpJsonTransport,
        text: &str,
        blocks: Option<Value>,
    ) -> Result<SlackPostedMessage, ConnectorError> {
        let url = self
            .config
            .validated_webhook_url()
            .map_err(|e| self.scrub_err(e))?;
        let clean_text = redact_secrets(text.trim());
        if clean_text.is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "Slack webhook message text cannot be empty.".into(),
            ));
        }
        let mut payload = serde_json::Map::new();
        payload.insert("text".into(), json!(clean_text));
        if let Some(b) = blocks {
            payload.insert("blocks".into(), redact_json_value(&b));
        }
        let mut req = TransportRequest::post(url).header("Content-Type", "application/json");
        req.body = Some(TransportBody::Json(Value::Object(payload)));
        let raw_res = tx.execute(req).await.map_err(|e| self.scrub_err(e))?;
        if raw_res.status == 429 {
            let retry = raw_res
                .headers
                .get("retry-after")
                .map(String::as_str)
                .unwrap_or("unknown");
            return Err(self.scrub_err(ConnectorError::Upstream {
                status: 429,
                detail: redact_secrets(&format!(
                    "Slack webhook rate limited (Retry-After: {retry}s)"
                )),
            }));
        }
        let res = raw_res.ensure_success().map_err(|e| self.scrub_err(e))?;
        let body_trim = res.body.trim();
        if !body_trim.eq_ignore_ascii_case("ok") {
            return Err(self.scrub_err(ConnectorError::Upstream {
                status: res.status,
                detail: format!("Slack webhook returned unexpected body: {body_trim}"),
            }));
        }
        Ok(SlackPostedMessage {
            channel: "webhook".into(),
            ts: String::new(),
            used_webhook: true,
        })
    }

    pub async fn add_reaction_with(
        &self,
        tx: &dyn HttpJsonTransport,
        channel_id: &str,
        timestamp: &str,
        emoji: &str,
    ) -> Result<(), ConnectorError> {
        let base = self.config.validated_api_base_url()?;
        let ch = validate_slack_id(channel_id, "channel_id")?;
        let ts = validate_slack_ts(timestamp)?;
        let name = sanitize_slack_emoji(emoji)?;
        let payload = json!({ "channel": ch, "timestamp": ts, "name": name });
        self.api_post_json(tx, &base, "reactions.add", Some(payload))
            .await?;
        Ok(())
    }

    pub async fn create_war_room_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &SlackWarRoomRequest,
    ) -> Result<SlackWarRoomResult, ConnectorError> {
        let base = self.config.validated_api_base_url()?;
        let name = sanitize_slack_channel_name(&self.config.war_room_prefix, &req.slug)?;
        let create_body = self
            .api_post_json(
                tx,
                &base,
                "conversations.create",
                Some(json!({ "name": name, "is_private": req.is_private })),
            )
            .await?;
        let ch_obj = create_body.get("channel").unwrap_or(&Value::Null);
        let channel_id = jstr(ch_obj, "id");
        if channel_id.is_empty() {
            return Err(ConnectorError::Upstream {
                status: 502,
                detail: "Slack conversations.create response missing channel.id.".into(),
            });
        }
        let clean_id = validate_slack_id(&channel_id, "channel_id")?;
        let topic: String = redact_secrets(req.topic.trim()).chars().take(250).collect();
        if !topic.is_empty() {
            self.api_post_json(
                tx,
                &base,
                "conversations.setTopic",
                Some(json!({ "channel": clean_id, "topic": topic })),
            )
            .await?;
        }
        let mut valid_users = Vec::new();
        for uid in &req.invite_user_ids {
            if !uid.trim().is_empty() {
                valid_users.push(validate_slack_id(uid, "user_id")?);
            }
        }
        if !valid_users.is_empty() {
            self.api_post_json(
                tx,
                &base,
                "conversations.invite",
                Some(json!({ "channel": clean_id, "users": valid_users.join(",") })),
            )
            .await?;
        }
        let briefing_title = if req.briefing_title.trim().is_empty() {
            format!("Incident War Room: #{name}")
        } else {
            req.briefing_title.clone()
        };
        let briefing = self
            .post_alert_escalation_with(
                tx,
                &SlackAlertEscalationRequest {
                    channel_id: Some(clean_id.clone()),
                    alert_title: briefing_title,
                    severity: if req.severity.trim().is_empty() {
                        "HIGH".into()
                    } else {
                        req.severity.clone()
                    },
                    summary: req.briefing_summary.clone(),
                    fields: vec![SlackField {
                        label: "Channel".into(),
                        value: format!("#{name}"),
                    }],
                    thread_ts: None,
                },
            )
            .await?;
        Ok(SlackWarRoomResult {
            channel_id: clean_id,
            channel_name: {
                let n = jstr(ch_obj, "name");
                if n.is_empty() {
                    name
                } else {
                    n
                }
            },
            is_private: req.is_private,
            briefing_ts: briefing.ts,
            invited_count: valid_users.len(),
        })
    }

    pub async fn list_users_with(
        &self,
        tx: &dyn HttpJsonTransport,
    ) -> Result<Vec<IntegrationUserOption>, ConnectorError> {
        let base = self.config.validated_api_base_url()?;
        let rows = self
            .cursor_collect(
                tx,
                &base,
                "users.list",
                "members",
                vec![("limit".into(), "200".into())],
                500,
            )
            .await?;
        let users = rows
            .iter()
            .map(parse_user)
            .filter(|u| !u.deleted && !u.is_bot && u.id != "USLACKBOT")
            .map(|u| {
                let username = if u.name.is_empty() {
                    u.id.clone()
                } else {
                    u.name.clone()
                };
                let display_name = if !u.real_name.is_empty() {
                    u.real_name
                } else if !u.display_name.is_empty() {
                    u.display_name
                } else {
                    username.clone()
                };
                IntegrationUserOption {
                    id: u.id,
                    username,
                    display_name,
                    email: (!u.email.is_empty()).then_some(u.email),
                    source: "slack".into(),
                }
            })
            .collect();
        Ok(normalize_and_dedup_users(users, 500))
    }
}

fn next_cursor(body: &Value) -> String {
    body.pointer("/response_metadata/next_cursor")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default()
        .to_string()
}
