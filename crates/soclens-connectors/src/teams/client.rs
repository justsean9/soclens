use super::card::{
    build_graph_channel_message_payload, build_legacy_connector_payload,
    build_workflow_webhook_envelope,
};
use super::models::{
    validate_teams_graph_id, TeamsConfig, TeamsDeliveryMode, TeamsNotificationRequest,
    TeamsNotificationResult,
};
use crate::tenable::scrub_secrets_err;
use crate::transport::{HttpJsonTransport, ReqwestTransport, TransportBody, TransportRequest};
use crate::ConnectorError;
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Default)]
pub struct TeamsConnector {
    pub config: TeamsConfig,
}

impl TeamsConnector {
    pub fn new(config: TeamsConfig) -> Self {
        Self { config }
    }

    pub fn transport(&self) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: self.config.verify_ssl,
            ca_bundle: self.config.ca_bundle.clone(),
            https_proxy: self.config.https_proxy.clone(),
            timeout_secs: 30,
            allow_loopback_http: false,
        }
    }

    fn scrub_err(&self, err: ConnectorError) -> ConnectorError {
        scrub_secrets_err(
            err,
            &[
                self.config.webhook_url.as_str(),
                self.config.graph_access_token.as_str(),
            ],
        )
    }

    fn require_graph_bearer(&self) -> Result<Zeroizing<String>, ConnectorError> {
        let tok = self.config.graph_access_token.trim();
        if tok.is_empty() {
            return Err(ConnectorError::NotConfigured(
                "Microsoft Teams Graph access token is not configured.".into(),
            ));
        }
        Ok(Zeroizing::new(format!("Bearer {tok}")))
    }

    fn handle_rate_limit(&self, status: u16, retry_after: Option<&str>) -> Option<ConnectorError> {
        if status == 429 {
            let retry = retry_after.unwrap_or("unknown");
            return Some(self.scrub_err(ConnectorError::Upstream {
                status: 429,
                detail: redact_secrets(&format!(
                    "Microsoft Teams rate limited (Retry-After: {retry}s)"
                )),
            }));
        }
        None
    }

    /// Send a one-way notification using the configured (or overridden) Teams delivery mode.
    pub async fn send_notification_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &TeamsNotificationRequest,
    ) -> Result<TeamsNotificationResult, ConnectorError> {
        let mode = req
            .delivery_mode_override
            .unwrap_or(self.config.delivery_mode);
        match mode {
            TeamsDeliveryMode::WorkflowWebhook => self.post_workflow_webhook_with(tx, req).await,
            TeamsDeliveryMode::LegacyConnector => self.post_legacy_connector_with(tx, req).await,
            TeamsDeliveryMode::GraphApi => self.post_graph_channel_message_with(tx, req).await,
        }
    }

    /// Send an Adaptive Card message to a Power Automate / Teams Workflows webhook trigger.
    pub async fn post_workflow_webhook_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &TeamsNotificationRequest,
    ) -> Result<TeamsNotificationResult, ConnectorError> {
        let url = self
            .config
            .validated_webhook_url()
            .map_err(|e| self.scrub_err(e))?;
        let payload = build_workflow_webhook_envelope(req)?;
        let mut http_req = TransportRequest::post(url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json");
        http_req.body = Some(TransportBody::Json(payload));
        let raw = tx.execute(http_req).await.map_err(|e| self.scrub_err(e))?;
        if let Some(err) = self.handle_rate_limit(
            raw.status,
            raw.headers.get("retry-after").map(String::as_str),
        ) {
            return Err(err);
        }
        let ok_res = raw.ensure_success().map_err(|e| self.scrub_err(e))?;
        let msg_id = ok_res
            .headers
            .get("x-ms-workflow-run-id")
            .cloned()
            .or_else(|| {
                serde_json::from_str::<Value>(&ok_res.body)
                    .ok()
                    .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
            })
            .unwrap_or_default();
        Ok(TeamsNotificationResult {
            delivered: true,
            delivery_mode: TeamsDeliveryMode::WorkflowWebhook.as_str().into(),
            status_code: ok_res.status,
            message_id: msg_id,
        })
    }

    /// Send a MessageCard payload to a legacy O365 Incoming Webhook connector.
    pub async fn post_legacy_connector_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &TeamsNotificationRequest,
    ) -> Result<TeamsNotificationResult, ConnectorError> {
        let url = self
            .config
            .validated_webhook_url()
            .map_err(|e| self.scrub_err(e))?;
        let payload = build_legacy_connector_payload(req)?;
        let mut http_req = TransportRequest::post(url).header("Content-Type", "application/json");
        http_req.body = Some(TransportBody::Json(payload));
        let raw = tx.execute(http_req).await.map_err(|e| self.scrub_err(e))?;
        if let Some(err) = self.handle_rate_limit(
            raw.status,
            raw.headers.get("retry-after").map(String::as_str),
        ) {
            return Err(err);
        }
        let ok_res = raw.ensure_success().map_err(|e| self.scrub_err(e))?;
        let body_trim = ok_res.body.trim();
        if !body_trim.is_empty()
            && body_trim != "1"
            && !body_trim.eq_ignore_ascii_case("ok")
            && !body_trim.starts_with('{')
        {
            return Err(self.scrub_err(ConnectorError::Upstream {
                status: ok_res.status,
                detail: redact_secrets(&format!(
                    "Teams legacy webhook returned unexpected body: {body_trim}"
                )),
            }));
        }
        Ok(TeamsNotificationResult {
            delivered: true,
            delivery_mode: TeamsDeliveryMode::LegacyConnector.as_str().into(),
            status_code: ok_res.status,
            message_id: String::new(),
        })
    }

    /// Post an Adaptive Card channel message via Microsoft Graph API.
    pub async fn post_graph_channel_message_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &TeamsNotificationRequest,
    ) -> Result<TeamsNotificationResult, ConnectorError> {
        let base = self
            .config
            .validated_graph_base_url()
            .map_err(|e| self.scrub_err(e))?;
        let auth = self.require_graph_bearer()?;
        let raw_team = req
            .team_id_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.config.team_id.trim());
        let raw_channel = req
            .channel_id_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.config.channel_id.trim());
        if raw_team.is_empty() || raw_channel.is_empty() {
            return Err(ConnectorError::NotConfigured(
                "Microsoft Teams Graph delivery requires team_id and channel_id.".into(),
            ));
        }
        let team_seg = validate_teams_graph_id(raw_team, "team_id")?;
        let ch_seg = validate_teams_graph_id(raw_channel, "channel_id")?;
        let payload = build_graph_channel_message_payload(req)?;
        let endpoint = format!("{base}/teams/{team_seg}/channels/{ch_seg}/messages");
        let mut http_req = TransportRequest::post(endpoint)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .header("Authorization", auth.as_str());
        http_req.body = Some(TransportBody::Json(payload));
        let raw = tx.execute(http_req).await.map_err(|e| self.scrub_err(e))?;
        if let Some(err) = self.handle_rate_limit(
            raw.status,
            raw.headers.get("retry-after").map(String::as_str),
        ) {
            return Err(err);
        }
        let ok_res = raw.ensure_success().map_err(|e| self.scrub_err(e))?;
        let msg_id = ok_res
            .json()
            .ok()
            .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_default();
        Ok(TeamsNotificationResult {
            delivered: true,
            delivery_mode: TeamsDeliveryMode::GraphApi.as_str().into(),
            status_code: ok_res.status,
            message_id: msg_id,
        })
    }

    /// Send a one-way test notification to verify Microsoft Teams outbound delivery.
    pub async fn send_test_notification_with(
        &self,
        tx: &dyn HttpJsonTransport,
    ) -> Result<TeamsNotificationResult, ConnectorError> {
        let req = TeamsNotificationRequest {
            title: "SOCLens Outbound Notification Test".into(),
            severity: "INFO".into(),
            source: "SOCLens".into(),
            status: "test".into(),
            summary: "This is a one-way outbound test notification from SOCLens v4.0.".into(),
            ..TeamsNotificationRequest::default()
        };
        self.send_notification_with(tx, &req).await
    }
}
