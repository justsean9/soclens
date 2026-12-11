//! SSRF-hardened outbound webhook & xMatters notification dispatcher over `HttpJsonTransport`.

use super::models::{
    validate_custom_headers, validate_header_name, NotificationContext, WebhookAuthMode,
    WebhookDeliveryResult, WebhookMethod, WebhookTargetConfig, WebhookTargetKind,
    DEFAULT_SIGNATURE_HEADER, MAX_RETRIES_CAP, MAX_TIMEOUT_SECS,
};
use super::ssrf::{validate_webhook_url, WebhookPinnedTransport};
use super::template::{
    build_default_webhook_payload, build_xmatters_flow_notification_payload,
    compute_hmac_sha256_signature, render_webhook_template,
};
use crate::http_client::TLS_VERIFICATION_REQUIRED_MSG;
use crate::tenable::scrub_secrets_err;
use crate::transport::{HttpJsonTransport, HttpMethod, TransportBody, TransportRequest};
use crate::ConnectorError;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct WebhookDispatcher {
    /// Base retry backoff in milliseconds (set to 0 in unit/mock tests for instant execution).
    pub retry_base_delay_ms: u64,
}

impl Default for WebhookDispatcher {
    fn default() -> Self {
        Self {
            retry_base_delay_ms: 250,
        }
    }
}

impl WebhookDispatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_retry_delay_ms(retry_base_delay_ms: u64) -> Self {
        Self {
            retry_base_delay_ms,
        }
    }

    pub fn transport_for(&self, target: &WebhookTargetConfig) -> WebhookPinnedTransport {
        WebhookPinnedTransport {
            verify_ssl: target.verify_ssl,
            ca_bundle: target.ca_bundle.clone(),
            https_proxy: target.https_proxy.clone(),
            timeout_secs: target.timeout_secs.clamp(1, MAX_TIMEOUT_SECS),
            allow_private_network: target.allow_private_network,
            allow_insecure_http: target.allow_insecure_http,
        }
    }

    fn scrub_target_err(
        &self,
        target: &WebhookTargetConfig,
        parsed_url: Option<&Url>,
        err: ConnectorError,
    ) -> ConnectorError {
        let mut owned_url_secrets: Vec<String> = Vec::new();
        if matches!(target.auth_mode, WebhookAuthMode::SignedUrl) {
            if !target.url.trim().is_empty() {
                owned_url_secrets.push(target.url.trim().to_string());
                owned_url_secrets.push(redact_secrets(target.url.trim()));
            }
            let raw_parsed = parsed_url
                .is_none()
                .then(|| Url::parse(target.url.trim()).ok())
                .flatten();
            for u in parsed_url.into_iter().chain(raw_parsed.as_ref()) {
                owned_url_secrets.push(u.as_str().to_string());
                owned_url_secrets.push(redact_secrets(u.as_str()));
                if u.path().len() > 1 {
                    owned_url_secrets.push(u.path().to_string());
                    owned_url_secrets.push(redact_secrets(u.path()));
                }
                if let Some(q) = u.query() {
                    if !q.is_empty() {
                        owned_url_secrets.push(q.to_string());
                        owned_url_secrets.push(redact_secrets(q));
                        for raw_pair in q.split('&') {
                            if !raw_pair.is_empty() {
                                owned_url_secrets.push(raw_pair.to_string());
                                if let Some((_, rv)) = raw_pair.split_once('=') {
                                    if rv.len() >= 6 {
                                        owned_url_secrets.push(rv.to_string());
                                    }
                                }
                            }
                        }
                        for (k, v) in u.query_pairs() {
                            if !k.is_empty() && !v.is_empty() {
                                owned_url_secrets.push(format!("{k}={v}"));
                            }
                            if v.len() >= 6 {
                                owned_url_secrets.push(v.into_owned());
                            }
                        }
                    }
                }
            }
            owned_url_secrets.sort_by_key(|a| std::cmp::Reverse(a.len()));
            owned_url_secrets.dedup();
        }
        let scrub_urls = |msg: String| -> String {
            let mut out = msg;
            for pat in &owned_url_secrets {
                if !pat.is_empty() {
                    out = out.replace(pat.as_str(), "[REDACTED]");
                }
            }
            out
        };
        let pre_scrubbed = if owned_url_secrets.is_empty() {
            err
        } else {
            match err {
                ConnectorError::Http(m) => ConnectorError::Http(scrub_urls(m)),
                ConnectorError::Upstream { status, detail } => ConnectorError::Upstream {
                    status,
                    detail: scrub_urls(detail),
                },
                ConnectorError::GuardBlocked(m) => ConnectorError::GuardBlocked(scrub_urls(m)),
                ConnectorError::NotConfigured(m) => ConnectorError::NotConfigured(scrub_urls(m)),
            }
        };
        scrub_secrets_err(
            pre_scrubbed,
            &[
                target.auth_token.as_str(),
                target.password.as_str(),
                target.signing_secret.as_str(),
            ],
        )
    }

    fn build_auth_header(
        &self,
        target: &WebhookTargetConfig,
    ) -> Result<Option<(String, Zeroizing<String>)>, ConnectorError> {
        match target.auth_mode {
            WebhookAuthMode::None | WebhookAuthMode::SignedUrl => Ok(None),
            WebhookAuthMode::Bearer => {
                let tok = target.auth_token.trim();
                if tok.is_empty() {
                    return Err(ConnectorError::NotConfigured(
                        "Bearer webhook target requires auth_token.".into(),
                    ));
                }
                Ok(Some((
                    "Authorization".to_string(),
                    Zeroizing::new(format!("Bearer {tok}")),
                )))
            }
            WebhookAuthMode::Basic => {
                let (u, p) = (target.username.trim(), target.password.trim());
                if u.is_empty() || p.is_empty() {
                    return Err(ConnectorError::NotConfigured(
                        "Basic webhook target requires username and password.".into(),
                    ));
                }
                let raw = Zeroizing::new(format!("{u}:{p}"));
                let b64 = Zeroizing::new(BASE64.encode(raw.as_bytes()));
                Ok(Some((
                    "Authorization".to_string(),
                    Zeroizing::new(format!("Basic {}", b64.as_str())),
                )))
            }
            WebhookAuthMode::ApiKeyHeader => {
                let tok = target.auth_token.trim();
                if tok.is_empty() {
                    return Err(ConnectorError::NotConfigured(
                        "API Key webhook target requires auth_token.".into(),
                    ));
                }
                let hdr_name = if target.auth_header_name.trim().is_empty() {
                    "X-API-Key".to_string()
                } else {
                    validate_header_name(&target.auth_header_name, true)?
                };
                Ok(Some((hdr_name, Zeroizing::new(tok.to_string()))))
            }
        }
    }

    pub async fn send(
        &self,
        target: &WebhookTargetConfig,
        ctx: &NotificationContext,
    ) -> Result<WebhookDeliveryResult, ConnectorError> {
        let tx = self.transport_for(target);
        self.send_with(&tx, target, ctx).await
    }

    pub async fn send_test(
        &self,
        target: &WebhookTargetConfig,
        analyst: &str,
    ) -> Result<WebhookDeliveryResult, ConnectorError> {
        let tx = self.transport_for(target);
        self.send_test_with(&tx, target, analyst).await
    }

    pub async fn send_test_with(
        &self,
        tx: &dyn HttpJsonTransport,
        target: &WebhookTargetConfig,
        analyst: &str,
    ) -> Result<WebhookDeliveryResult, ConnectorError> {
        let ctx = NotificationContext {
            event_key: format!("test-{}", target.id),
            source: "SOCLens".into(),
            tenant: "global".into(),
            severity: "info".into(),
            title: format!("SOCLens test notification for {}", target.name),
            summary: "Verification test notification dispatched from SOCLens v4.0.".into(),
            analyst: redact_secrets(analyst),
            recipients: target.default_recipients.clone(),
            priority: Some("LOW".into()),
            ..NotificationContext::default()
        };
        self.send_with(tx, target, &ctx).await
    }

    pub async fn send_with(
        &self,
        tx: &dyn HttpJsonTransport,
        target: &WebhookTargetConfig,
        ctx: &NotificationContext,
    ) -> Result<WebhookDeliveryResult, ConnectorError> {
        if !target.enabled {
            return Err(ConnectorError::GuardBlocked(format!(
                "Webhook target '{}' is disabled.",
                redact_secrets(&target.id)
            )));
        }
        if !target.verify_ssl {
            return Err(ConnectorError::GuardBlocked(
                TLS_VERIFICATION_REQUIRED_MSG.into(),
            ));
        }
        let parsed_url = validate_webhook_url(
            &target.url,
            target.allow_private_network,
            target.allow_insecure_http,
        )
        .map_err(|e| self.scrub_target_err(target, None, e))?;

        let payload_val: Value = match (&target.payload_template, target.kind) {
            (Some(tmpl), _) if !tmpl.trim().is_empty() => render_webhook_template(tmpl, ctx)?,
            (_, WebhookTargetKind::XmattersFlow | WebhookTargetKind::XmattersRest) => {
                build_xmatters_flow_notification_payload(ctx, &target.default_recipients)
            }
            (_, WebhookTargetKind::Generic) => build_default_webhook_payload(ctx),
        };
        let serialized = serde_json::to_string(&payload_val).map_err(|e| {
            ConnectorError::Http(redact_secrets(&format!("Payload serialization error: {e}")))
        })?;
        // Final defense-in-depth redaction pass on the serialized JSON string.
        let final_body = redact_secrets(&serialized);

        let auth_header = self.build_auth_header(target)?;
        let custom_headers = validate_custom_headers(&target.custom_headers)?;
        let sig_header_name = if target.signature_header.trim().is_empty() {
            DEFAULT_SIGNATURE_HEADER.to_string()
        } else {
            validate_header_name(&target.signature_header, false)?
        };
        let signature = (!target.signing_secret.trim().is_empty()).then(|| {
            compute_hmac_sha256_signature(
                target.signing_secret.trim().as_bytes(),
                final_body.as_bytes(),
            )
        });

        let method = match target.method {
            WebhookMethod::Post => HttpMethod::Post,
            WebhookMethod::Put => HttpMethod::Put,
        };
        let max_attempts = target.max_retries.min(MAX_RETRIES_CAP).saturating_add(1);
        let mut last_err: Option<ConnectorError> = None;

        for attempt in 1..=max_attempts {
            let mut req = TransportRequest::new(method, parsed_url.as_str())
                .header("Accept", "application/json")
                .header("Content-Type", "application/json");
            if let Some((ref k, ref v)) = auth_header {
                req = req.header(k.as_str(), v.as_str());
            }
            for (k, v) in &custom_headers {
                req = req.header(k.as_str(), v.as_str());
            }
            if let Some(ref sig) = signature {
                req = req.header(sig_header_name.as_str(), sig.as_str());
            }
            req.body = Some(TransportBody::Text(final_body.clone()));

            let res = tx
                .execute(req)
                .await
                .and_then(|r| r.ensure_success())
                .map_err(|e| self.scrub_target_err(target, Some(&parsed_url), e));

            match res {
                Ok(resp) => {
                    let req_id = resp
                        .json()
                        .ok()
                        .and_then(|v| {
                            v.get("requestId")
                                .or_else(|| v.get("id"))
                                .and_then(Value::as_str)
                                .map(|s| redact_secrets(s.trim()))
                        })
                        .unwrap_or_default();
                    return Ok(WebhookDeliveryResult {
                        ok: true,
                        target_id: target.id.clone(),
                        target_name: target.name.clone(),
                        status_code: resp.status,
                        attempts: attempt,
                        signed: signature.is_some(),
                        signature_header: signature.as_ref().map(|_| sig_header_name.clone()),
                        request_id: req_id,
                        detail: format!("Delivered (HTTP {})", resp.status),
                        payload_preview: final_body.chars().take(240).collect(),
                    });
                }
                Err(err) => {
                    let retryable = match &err {
                        ConnectorError::Upstream { status, .. } => {
                            matches!(*status, 429 | 500 | 502 | 503 | 504)
                        }
                        ConnectorError::Http(_) => true,
                        ConnectorError::GuardBlocked(_) | ConnectorError::NotConfigured(_) => false,
                    };
                    last_err = Some(err);
                    if !retryable || attempt >= max_attempts {
                        break;
                    }
                    if self.retry_base_delay_ms > 0 {
                        let delay = self
                            .retry_base_delay_ms
                            .saturating_mul(1u64 << (attempt - 1).min(4))
                            .min(5_000);
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                }
            }
        }

        Err(last_err.unwrap_or_else(|| ConnectorError::Http("Webhook delivery failed.".into())))
    }
}
