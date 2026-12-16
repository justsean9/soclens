//! Salesforce OAuth2 authentication (Client Credentials, Refresh Token, Password, Bearer),
//! zeroized in-memory token cache, 401 refresh retry, and Salesforce error parsing.

use super::models::{validate_salesforce_url, SalesforceAuthMode, SalesforceConfig};
use crate::http_client::MAX_ERROR_BODY_BYTES;
use crate::servicenow::is_forbidden_invisible_unicode;
use crate::tenable::{scrub_secrets_err, scrub_secrets_text};
use crate::transport::{
    HttpJsonTransport, SsrfPinnedReqwestTransport, TransportBody, TransportRequest,
    TransportResponse,
};
use crate::ConnectorError;
use serde_json::Value;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::Url;
use zeroize::Zeroizing;

const DEFAULT_OAUTH_TTL_SECS: u64 = 300;

struct CachedSalesforceToken {
    key: String,
    bearer: Zeroizing<String>,
    instance_url: Option<String>,
    expires_at: Instant,
}

#[derive(Clone, Default)]
struct SalesforceTokenCache(Arc<Mutex<Option<CachedSalesforceToken>>>);

impl fmt::Debug for SalesforceTokenCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SalesforceTokenCache([REDACTED])")
    }
}

impl SalesforceTokenCache {
    fn get(&self, key: &str) -> Option<(Zeroizing<String>, Option<String>)> {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().and_then(|entry| {
            (entry.key == key && Instant::now() < entry.expires_at)
                .then(|| (entry.bearer.clone(), entry.instance_url.clone()))
        })
    }

    fn set(
        &self,
        key: String,
        bearer: Zeroizing<String>,
        instance_url: Option<String>,
        ttl_secs: u64,
    ) {
        if ttl_secs < 60 {
            return;
        }
        const MAX_OAUTH_TTL_SECS: u64 = 86_400;
        let ttl = Duration::from_secs(ttl_secs.min(MAX_OAUTH_TTL_SECS).saturating_sub(30).max(30));
        let Some(expires_at) = Instant::now().checked_add(ttl) else {
            return;
        };
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(CachedSalesforceToken {
            key,
            bearer,
            instance_url,
            expires_at,
        });
    }

    fn invalidate(&self) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }
}

#[derive(Debug, Clone, Default)]
pub struct SalesforceClient {
    pub config: SalesforceConfig,
    oauth_cache: SalesforceTokenCache,
}

/// Parse Salesforce REST API error arrays (`[{"errorCode":...,"message":...}]`) or
/// OAuth2 error objects (`{"error":...,"error_description":...}`) into a concise, redacted message.
pub fn parse_salesforce_error_detail(body: &str, extra_secrets: &[&str]) -> String {
    let bounded = if body.len() > MAX_ERROR_BODY_BYTES {
        let mut end = MAX_ERROR_BODY_BYTES;
        while end > 0 && !body.is_char_boundary(end) {
            end -= 1;
        }
        &body[..end]
    } else {
        body
    };
    let trimmed = bounded.trim();
    if trimmed.is_empty() {
        return "Empty error response from Salesforce.".to_string();
    }
    let formatted = if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        if let Some(arr) = val.as_array() {
            let parts: Vec<String> = arr
                .iter()
                .take(4)
                .filter_map(|item| {
                    let code = item
                        .get("errorCode")
                        .and_then(Value::as_str)
                        .unwrap_or("SALESFORCE_ERROR");
                    let msg = item
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if msg.is_empty() {
                        return None;
                    }
                    let fields: Vec<&str> = item
                        .get("fields")
                        .and_then(Value::as_array)
                        .map(|f| f.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    if fields.is_empty() {
                        Some(format!("{code}: {msg}"))
                    } else {
                        Some(format!("{code}: {msg} (fields: {})", fields.join(", ")))
                    }
                })
                .collect();
            if parts.is_empty() {
                trimmed.chars().take(400).collect()
            } else {
                parts.join("; ")
            }
        } else if let Some(err) = val.get("error").and_then(Value::as_str) {
            let desc = val
                .get("error_description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if desc.is_empty() {
                err.to_string()
            } else {
                format!("{err}: {desc}")
            }
        } else {
            trimmed.chars().take(400).collect()
        }
    } else {
        trimmed.chars().take(400).collect()
    };
    scrub_secrets_text(&formatted, extra_secrets)
        .chars()
        .filter(|c| !c.is_control() && !is_forbidden_invisible_unicode(*c))
        .collect()
}

impl SalesforceClient {
    pub fn new(config: SalesforceConfig) -> Self {
        Self {
            config,
            oauth_cache: SalesforceTokenCache::default(),
        }
    }

    pub fn transport(&self) -> SsrfPinnedReqwestTransport {
        SsrfPinnedReqwestTransport {
            verify_ssl: self.config.verify_ssl,
            ca_bundle: self.config.ca_bundle.clone(),
            https_proxy: self.config.https_proxy.clone(),
            timeout_secs: self.config.timeout_secs.max(1),
        }
    }

    pub(crate) fn secret_slices(&self) -> [&str; 5] {
        [
            self.config.client_secret.as_str(),
            self.config.password.as_str(),
            self.config.security_token.as_str(),
            self.config.refresh_token.as_str(),
            self.config.access_token.as_str(),
        ]
    }

    pub(crate) fn collect_secret_slices<'a>(
        &'a self,
        auth: Option<&'a str>,
        extra: Option<&'a str>,
    ) -> Vec<&'a str> {
        let mut out = self.secret_slices().to_vec();
        if let Some(ex) = extra.map(str::trim).filter(|s| !s.is_empty()) {
            out.push(ex);
        }
        if let Some(a) = auth.map(str::trim).filter(|s| !s.is_empty()) {
            out.push(a);
            if let Some((_, tok)) = a.split_once(' ') {
                let t = tok.trim();
                if !t.is_empty() {
                    out.push(t);
                }
            }
        }
        out
    }

    pub(crate) fn scrub_err(&self, err: ConnectorError) -> ConnectorError {
        scrub_secrets_err(err, &self.secret_slices())
    }

    pub(crate) fn scrub_err_with_secrets(
        &self,
        err: ConnectorError,
        auth: Option<&str>,
        extra: Option<&str>,
    ) -> ConnectorError {
        let slices = self.collect_secret_slices(auth, extra);
        scrub_secrets_err(err, &slices)
    }

    fn oauth_cache_key(&self, api_base: &str, login_base: &str) -> String {
        format!(
            "{}|{api_base}|{login_base}|{:?}|{}|{}",
            self.config.instance_id.trim(),
            self.config.auth_mode,
            self.config.client_id.trim(),
            self.config.username.trim()
        )
    }

    /// Resolve an Authorization Bearer header and validated API base URL.
    pub(crate) async fn resolve_auth(
        &self,
        tx: &dyn HttpJsonTransport,
        force_refresh: bool,
    ) -> Result<(String, Zeroizing<String>), ConnectorError> {
        let api_base = self.config.validated_api_url()?;
        let miss = |m: &str| Err(ConnectorError::NotConfigured(m.into()));

        if self.config.auth_mode == SalesforceAuthMode::BearerToken {
            let tok = self.config.access_token.trim();
            if tok.is_empty() {
                return miss("Salesforce Bearer auth requires access_token.");
            }
            return Ok((api_base, Zeroizing::new(format!("Bearer {tok}"))));
        }

        let login_base = self.config.validated_login_url()?;
        let cache_key = self.oauth_cache_key(&api_base, &login_base);
        if !force_refresh {
            if let Some((cached_bearer, cached_url)) = self.oauth_cache.get(&cache_key) {
                let resolved_base = cached_url.unwrap_or(api_base);
                return Ok((resolved_base, cached_bearer));
            }
        }

        let cid = self.config.client_id.trim();
        let csec = self.config.client_secret.trim();
        let mut combined_pw_guard: Option<Zeroizing<String>> = None;
        let form: Vec<(String, String)> = match self.config.auth_mode {
            SalesforceAuthMode::OAuth2ClientCredentials => {
                if cid.is_empty() || csec.is_empty() {
                    return miss(
                        "Salesforce OAuth2 client_credentials requires client_id and client_secret.",
                    );
                }
                vec![
                    ("grant_type".into(), "client_credentials".into()),
                    ("client_id".into(), cid.into()),
                    ("client_secret".into(), csec.into()),
                ]
            }
            SalesforceAuthMode::OAuth2RefreshToken => {
                let rtok = self.config.refresh_token.trim();
                if cid.is_empty() || csec.is_empty() || rtok.is_empty() {
                    return miss(
                        "Salesforce OAuth2 refresh_token requires client_id, client_secret, and refresh_token.",
                    );
                }
                vec![
                    ("grant_type".into(), "refresh_token".into()),
                    ("client_id".into(), cid.into()),
                    ("client_secret".into(), csec.into()),
                    ("refresh_token".into(), rtok.into()),
                ]
            }
            SalesforceAuthMode::OAuth2Password => {
                let user = self.config.username.trim();
                let pass = self.config.password.trim();
                let sec_tok = self.config.security_token.trim();
                if cid.is_empty() || csec.is_empty() || user.is_empty() || pass.is_empty() {
                    return miss(
                        "Salesforce OAuth2 password grant requires client_id, client_secret, username, and password.",
                    );
                }
                let combined_pw = Zeroizing::new(format!("{pass}{sec_tok}"));
                let pw_str = combined_pw.as_str().to_string();
                combined_pw_guard = Some(combined_pw);
                vec![
                    ("grant_type".into(), "password".into()),
                    ("client_id".into(), cid.into()),
                    ("client_secret".into(), csec.into()),
                    ("username".into(), user.into()),
                    ("password".into(), pw_str),
                ]
            }
            SalesforceAuthMode::BearerToken => unreachable!(),
        };

        let mut req = TransportRequest::post(format!("{login_base}/services/oauth2/token"))
            .header("Accept", "application/json");
        req.body = Some(TransportBody::Form(form));

        let extra_secret = combined_pw_guard.as_deref().map(String::as_str);
        let resp = tx
            .execute(req)
            .await
            .map_err(|e| self.scrub_err_with_secrets(e, None, extra_secret))?;
        let secrets = self.collect_secret_slices(None, extra_secret);
        let resp = self.ensure_sf_success(resp, &secrets)?;
        let body = resp
            .json()
            .map_err(|e| self.scrub_err_with_secrets(e, None, extra_secret))?;
        let tok = body
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ConnectorError::Upstream {
                status: 502,
                detail: "Salesforce OAuth2 token response missing access_token.".into(),
            })?;

        // Enforce origin-binding on OAuth2 `instance_url` against the configured API URL.
        let returned_url = body
            .get("instance_url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|u| {
                let validated = validate_salesforce_url(
                    u,
                    "OAuth instance_url",
                    self.config.allow_loopback_http,
                )?;
                let api_parsed = Url::parse(&api_base).map_err(|e| {
                    ConnectorError::GuardBlocked(format!("Invalid Salesforce API URL: {e}"))
                })?;
                let ret_parsed = Url::parse(&validated).map_err(|e| {
                    ConnectorError::GuardBlocked(format!(
                        "Invalid Salesforce OAuth instance_url: {e}"
                    ))
                })?;
                if (
                    ret_parsed.scheme(),
                    ret_parsed.host_str(),
                    ret_parsed.port_or_known_default(),
                ) != (
                    api_parsed.scheme(),
                    api_parsed.host_str(),
                    api_parsed.port_or_known_default(),
                ) {
                    return Err(ConnectorError::GuardBlocked(
                        "Salesforce OAuth2 instance_url origin does not match configured API URL."
                            .into(),
                    ));
                }
                Ok(validated)
            })
            .transpose()?;
        let resolved_base = returned_url.clone().unwrap_or(api_base);
        let bearer = Zeroizing::new(format!("Bearer {tok}"));
        let ttl = body
            .get("expires_in")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_OAUTH_TTL_SECS);
        self.oauth_cache
            .set(cache_key, bearer.clone(), returned_url, ttl);
        Ok((resolved_base, bearer))
    }

    pub(crate) fn ensure_sf_success(
        &self,
        resp: TransportResponse,
        extra_secrets: &[&str],
    ) -> Result<TransportResponse, ConnectorError> {
        let status = resp.status;
        match status {
            300..=399 => Err(ConnectorError::GuardBlocked(format!(
                "Salesforce returned redirect ({status}); redirects are blocked."
            ))),
            400.. => Err(ConnectorError::Upstream {
                status,
                detail: parse_salesforce_error_detail(&resp.body, extra_secrets),
            }),
            _ => Ok(resp),
        }
    }

    /// Execute an authenticated Salesforce REST request with automatic single 401 refresh retry
    /// for OAuth2 flows.
    pub(crate) async fn execute_authed(
        &self,
        tx: &dyn HttpJsonTransport,
        build_req: impl Fn(&str, &str) -> TransportRequest,
    ) -> Result<TransportResponse, ConnectorError> {
        let ver = self.config.validated_api_version()?;
        let (base, bearer) = self.resolve_auth(tx, false).await?;
        let req = build_req(&base, &ver)
            .header("Accept", "application/json")
            .header("Authorization", bearer.as_str());
        let resp = tx
            .execute(req)
            .await
            .map_err(|e| self.scrub_err_with_secrets(e, Some(bearer.as_str()), None))?;

        if resp.status == 401 && self.config.auth_mode != SalesforceAuthMode::BearerToken {
            self.oauth_cache.invalidate();
            let (new_base, new_bearer) = self.resolve_auth(tx, true).await?;
            let retry_req = build_req(&new_base, &ver)
                .header("Accept", "application/json")
                .header("Authorization", new_bearer.as_str());
            let retry_resp = tx
                .execute(retry_req)
                .await
                .map_err(|e| self.scrub_err_with_secrets(e, Some(new_bearer.as_str()), None))?;
            let secrets = self.collect_secret_slices(Some(new_bearer.as_str()), None);
            return self.ensure_sf_success(retry_resp, &secrets);
        }

        let secrets = self.collect_secret_slices(Some(bearer.as_str()), None);
        self.ensure_sf_success(resp, &secrets)
    }

    pub(crate) async fn execute_authed_json(
        &self,
        tx: &dyn HttpJsonTransport,
        build_req: impl Fn(&str, &str) -> TransportRequest,
    ) -> Result<Value, ConnectorError> {
        let resp = self.execute_authed(tx, build_req).await?;
        resp.json().map_err(|e| self.scrub_err(e))
    }
}
