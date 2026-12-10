//! SSRF-hardened outbound webhook & xMatters notification dispatcher over `HttpJsonTransport`.

use super::models::{
    validate_custom_headers, validate_header_name, NotificationContext, WebhookAuthMode,
    WebhookDeliveryResult, WebhookMethod, WebhookTargetConfig, WebhookTargetKind,
    DEFAULT_SIGNATURE_HEADER, MAX_RETRIES_CAP, MAX_TIMEOUT_SECS,
};
use super::template::{
    build_default_webhook_payload, build_xmatters_flow_notification_payload,
    compute_hmac_sha256_signature, render_webhook_template,
};
use crate::http_client::{is_public_ip, validate_public_https_url, TLS_VERIFICATION_REQUIRED_MSG};
use crate::tenable::scrub_secrets_err;
use crate::transport::{
    HttpJsonTransport, HttpMethod, ReqwestTransport, TransportBody, TransportRequest,
};
use crate::ConnectorError;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use std::net::IpAddr;
use std::time::Duration;
use url::{Host, Url};
use zeroize::Zeroizing;

const MAX_URL_LEN: usize = 2048;

fn is_metadata_or_link_local_host(raw_host: &str) -> bool {
    let lower = raw_host.trim().to_ascii_lowercase();
    let bare = lower
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if bare == "metadata"
        || bare == "metadata.google.internal"
        || bare == "instance-data"
        || bare.ends_with(".metadata.google.internal")
    {
        return true;
    }
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    v4.is_link_local() || v4.is_unspecified()
                } else {
                    let seg = v6.segments();
                    let is_ll = (seg[0] & 0xffc0) == 0xfe80;
                    v6.is_unspecified() || v6.is_multicast() || is_ll
                }
            }
        };
    }
    false
}

/// Validate an outbound webhook/xMatters endpoint URL against SSRF vectors.
///
/// - Default (`allow_private_network = false`, `allow_insecure_http = false`): strictly enforces
///   `validate_public_https_url` (HTTPS only, public routable host/IP, no embedded creds).
/// - Per-target opt-in `allow_private_network = true`: permits private/internal hosts/RFC 1918,
///   while still blocking cloud metadata endpoints, link-local (`169.254.0.0/16`, `fe80::/10`),
///   unspecified addresses (`0.0.0.0`, `::`), embedded credentials, and non-HTTP(S) schemes.
/// - Per-target opt-in `allow_insecure_http = true`: permits `http://` only for that target,
///   still enforcing all host/SSRF checks above.
pub fn validate_webhook_url(
    raw: &str,
    allow_private_network: bool,
    allow_insecure_http: bool,
) -> Result<Url, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::NotConfigured(
            "Webhook target URL cannot be empty.".into(),
        ));
    }
    if trimmed.len() > MAX_URL_LEN || trimmed.chars().any(char::is_control) {
        return Err(ConnectorError::GuardBlocked(
            "Webhook URL exceeds length cap or contains control characters.".into(),
        ));
    }
    if !allow_private_network && !allow_insecure_http {
        return validate_public_https_url(trimmed);
    }
    let parsed = Url::parse(trimmed).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!("Invalid webhook URL: {e}")))
    })?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        "http" => {
            return Err(ConnectorError::GuardBlocked(
                "Plaintext http:// requires explicit allow_insecure_http opt-in on this target."
                    .into(),
            ));
        }
        other => {
            return Err(ConnectorError::GuardBlocked(format!(
                "Unsupported webhook URL scheme '{other}'; only https (or opt-in http) is allowed."
            )));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConnectorError::GuardBlocked(
            "Webhook URL must not contain embedded credentials.".into(),
        ));
    }
    let host_str = parsed.host_str().ok_or_else(|| {
        ConnectorError::GuardBlocked("Webhook URL is missing a valid host.".into())
    })?;
    if is_metadata_or_link_local_host(host_str) {
        return Err(ConnectorError::GuardBlocked(
            "Webhook URL targets a blocked cloud metadata or link-local address.".into(),
        ));
    }
    if !allow_private_network {
        match parsed.host() {
            Some(Host::Ipv4(v4)) if !is_public_ip(IpAddr::V4(v4)) => {
                return Err(ConnectorError::GuardBlocked(
                    "Webhook URL targets a non-public IPv4 address without allow_private_network opt-in."
                        .into(),
                ));
            }
            Some(Host::Ipv6(v6)) if !is_public_ip(IpAddr::V6(v6)) => {
                return Err(ConnectorError::GuardBlocked(
                    "Webhook URL targets a non-public IPv6 address without allow_private_network opt-in."
                        .into(),
                ));
            }
            Some(Host::Domain(dom)) => {
                let bare = dom.trim().to_ascii_lowercase();
                let bare = bare.trim_end_matches('.');
                if bare == "localhost"
                    || bare.ends_with(".localhost")
                    || bare.ends_with(".local")
                    || bare.ends_with(".internal")
                    || bare.ends_with(".home.arpa")
                    || !bare.contains('.')
                {
                    return Err(ConnectorError::GuardBlocked(
                        "Webhook URL targets a local/internal host without allow_private_network opt-in."
                            .into(),
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(parsed)
}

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

    pub fn transport_for(&self, target: &WebhookTargetConfig) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: target.verify_ssl,
            ca_bundle: target.ca_bundle.clone(),
            https_proxy: target.https_proxy.clone(),
            timeout_secs: target.timeout_secs.clamp(1, MAX_TIMEOUT_SECS),
            allow_loopback_http: target.allow_insecure_http && target.allow_private_network,
        }
    }

    fn scrub_target_err(
        &self,
        target: &WebhookTargetConfig,
        err: ConnectorError,
    ) -> ConnectorError {
        let url_secret = if matches!(target.auth_mode, WebhookAuthMode::SignedUrl) {
            target.url.as_str()
        } else {
            ""
        };
        scrub_secrets_err(
            err,
            &[
                target.auth_token.as_str(),
                target.password.as_str(),
                target.signing_secret.as_str(),
                url_secret,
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
        .map_err(|e| self.scrub_target_err(target, e))?;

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
                .map_err(|e| self.scrub_target_err(target, e));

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
