//! ServiceNow authentication (Basic, OAuth2 client_credentials, OAuth2 ROPC),
//! zeroized in-memory OAuth token cache, and low-level Table API transport helpers.

use super::models::{ServiceNowAuthMode, ServiceNowConfig};
use super::query::kv;
use crate::tenable::scrub_secrets_err;
use crate::transport::{
    HttpJsonTransport, HttpMethod, ReqwestTransport, TransportBody, TransportRequest,
};
use crate::ConnectorError;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde_json::Value;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

struct CachedOAuthToken {
    key: String,
    header: Zeroizing<String>,
    expires_at: Instant,
}

#[derive(Clone, Default)]
struct OAuthTokenCache(Arc<Mutex<Option<CachedOAuthToken>>>);

impl fmt::Debug for OAuthTokenCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OAuthTokenCache([REDACTED])")
    }
}

impl OAuthTokenCache {
    fn get(&self, key: &str) -> Option<Zeroizing<String>> {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().and_then(|entry| {
            (entry.key == key && Instant::now() < entry.expires_at).then(|| entry.header.clone())
        })
    }

    fn set(&self, key: String, header: Zeroizing<String>, expires_in_secs: u64) {
        if expires_in_secs < 120 {
            return;
        }
        let bounded = expires_in_secs.min(86_400);
        let ttl = Duration::from_secs(bounded.saturating_sub(60));
        let Some(expires_at) = Instant::now().checked_add(ttl) else {
            return;
        };
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(CachedOAuthToken {
            key,
            header,
            expires_at,
        });
    }

    fn invalidate(&self, key: &str) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if guard.as_ref().is_some_and(|entry| entry.key == key) {
            *guard = None;
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ServiceNowConnector {
    pub config: ServiceNowConfig,
    oauth_cache: OAuthTokenCache,
}

impl ServiceNowConnector {
    pub fn new(config: ServiceNowConfig) -> Self {
        Self {
            config,
            oauth_cache: OAuthTokenCache::default(),
        }
    }

    pub fn transport(&self) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: self.config.verify_ssl,
            ca_bundle: self.config.ca_bundle.clone(),
            https_proxy: self.config.https_proxy.clone(),
            timeout_secs: self.config.timeout_secs.clamp(5, 120),
            allow_loopback_http: true,
        }
    }

    fn oauth_cache_key(&self, base: &str) -> String {
        serde_json::json!([base, self.config.credential_fingerprint()]).to_string()
    }

    pub(crate) fn scrub_err(&self, err: ConnectorError) -> ConnectorError {
        scrub_secrets_err(
            err,
            &[
                self.config.password.as_str(),
                self.config.client_secret.as_str(),
            ],
        )
    }

    pub(crate) fn scrub_err_with_auth(&self, err: ConnectorError, auth: &str) -> ConnectorError {
        let mut extras = vec![
            self.config.password.as_str(),
            self.config.client_secret.as_str(),
        ];
        let trimmed = auth.trim();
        if !trimmed.is_empty() {
            extras.push(trimmed);
            if let Some((_, token_part)) = trimmed.split_once(' ') {
                let tok = token_part.trim();
                if !tok.is_empty() {
                    extras.push(tok);
                }
            }
        }
        scrub_secrets_err(err, &extras)
    }

    pub(crate) async fn resolve_auth(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
    ) -> Result<Zeroizing<String>, ConnectorError> {
        let (u, p) = (self.config.username.trim(), self.config.password.trim());
        let (cid, cs) = (
            self.config.client_id.trim(),
            self.config.client_secret.trim(),
        );
        let miss = |m: &str| Err(ConnectorError::NotConfigured(m.into()));
        let cache_key = self.oauth_cache_key(base);
        let form = match self.config.auth_mode {
            ServiceNowAuthMode::Basic => {
                if u.is_empty() || p.is_empty() {
                    return miss("ServiceNow Basic auth requires username and password.");
                }
                let raw = Zeroizing::new(format!("{u}:{p}"));
                let b64 = Zeroizing::new(BASE64.encode(raw.as_bytes()));
                return Ok(Zeroizing::new(format!("Basic {}", b64.as_str())));
            }
            ServiceNowAuthMode::OAuth2ClientCredentials => {
                if cid.is_empty() || cs.is_empty() {
                    return miss("ServiceNow OAuth2 requires client_id and client_secret.");
                }
                if let Some(cached) = self.oauth_cache.get(&cache_key) {
                    return Ok(cached);
                }
                kv(&[
                    ("grant_type", "client_credentials"),
                    ("client_id", cid),
                    ("client_secret", cs),
                ])
            }
            ServiceNowAuthMode::OAuth2Password => {
                if cid.is_empty() || cs.is_empty() || u.is_empty() || p.is_empty() {
                    return miss("ServiceNow OAuth2 password grant requires client_id, client_secret, username, and password.");
                }
                if let Some(cached) = self.oauth_cache.get(&cache_key) {
                    return Ok(cached);
                }
                kv(&[
                    ("grant_type", "password"),
                    ("client_id", cid),
                    ("client_secret", cs),
                    ("username", u),
                    ("password", p),
                ])
            }
        };
        let mut req = TransportRequest::post(format!("{base}/oauth_token.do"))
            .header("Accept", "application/json");
        req.body = Some(TransportBody::Form(form));
        let body = tx
            .execute(req)
            .await
            .and_then(|r| r.ensure_success())
            .and_then(|r| r.json())
            .map_err(|e| self.scrub_err(e))?;
        let tok = body
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(tok) = tok else {
            return Err(ConnectorError::Upstream {
                status: 502,
                detail: "ServiceNow /oauth_token.do response missing access_token.".into(),
            });
        };
        let header = Zeroizing::new(format!("Bearer {tok}"));
        let exp_secs = body.get("expires_in").and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
        });
        if let Some(exp) = exp_secs {
            self.oauth_cache.set(cache_key, header.clone(), exp);
        }
        Ok(header)
    }

    pub(crate) async fn prepare(
        &self,
        tx: &dyn HttpJsonTransport,
    ) -> Result<(String, &'static str, Zeroizing<String>), ConnectorError> {
        let base = self.config.validated_base_url()?;
        let table = self.config.resolved_table()?;
        let auth = self.resolve_auth(tx, &base).await?;
        Ok((base, table, auth))
    }

    pub(crate) fn retry_delay(&self, attempt: u8, retry_after_header: Option<&str>) -> Duration {
        if self.config.retry_base_delay_ms == 0 {
            return Duration::ZERO;
        }
        if let Some(raw) = retry_after_header.map(str::trim) {
            if let Ok(secs) = raw.parse::<u64>() {
                return Duration::from_secs(secs.min(5));
            }
        }
        let mult = 1u64 << attempt.min(4);
        Duration::from_millis(
            self.config
                .retry_base_delay_ms
                .saturating_mul(mult)
                .min(5_000),
        )
    }

    pub(crate) async fn send_json(
        &self,
        tx: &dyn HttpJsonTransport,
        req: TransportRequest,
        auth: &str,
    ) -> Result<Value, ConnectorError> {
        let max_retries = self.config.max_retries.min(3);
        let is_idempotent = req.method == HttpMethod::Get;
        let mut current_auth = Zeroizing::new(auth.to_string());
        let mut refreshed_oauth = false;
        let mut attempt: u8 = 0;

        loop {
            let outbound = req
                .clone()
                .header("Accept", "application/json")
                .header("Authorization", current_auth.as_str());
            let resp = match tx.execute(outbound).await {
                Ok(r) => r,
                Err(e) => return Err(self.scrub_err_with_auth(e, current_auth.as_str())),
            };

            if resp.status == 401
                && !refreshed_oauth
                && self.config.auth_mode != ServiceNowAuthMode::Basic
            {
                let base = self.config.validated_base_url()?;
                let key = self.oauth_cache_key(&base);
                self.oauth_cache.invalidate(&key);
                match self.resolve_auth(tx, &base).await {
                    Ok(fresh) => {
                        refreshed_oauth = true;
                        current_auth = fresh;
                        continue;
                    }
                    Err(e) => return Err(self.scrub_err_with_auth(e, current_auth.as_str())),
                }
            }

            let retryable =
                resp.status == 429 || (is_idempotent && matches!(resp.status, 502..=504));
            if retryable && attempt < max_retries {
                let retry_after = resp
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
                    .map(|(_, v)| v.as_str());
                let delay = self.retry_delay(attempt, retry_after);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                attempt = attempt.saturating_add(1);
                continue;
            }

            return resp
                .ensure_success()
                .and_then(|r| r.json())
                .map_err(|e| self.scrub_err_with_auth(e, current_auth.as_str()));
        }
    }

    pub(crate) async fn table_get(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        path: &str,
        auth: &str,
        query: &[(&str, &str)],
    ) -> Result<Value, ConnectorError> {
        let mut req = TransportRequest::get(format!("{base}/api/now/table/{path}"));
        req.query = kv(query);
        self.send_json(tx, req, auth).await
    }

    pub(crate) async fn table_list(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        table: &str,
        auth: &str,
        params: (&str, &str, &str),
    ) -> Result<Value, ConnectorError> {
        let q = [
            ("sysparm_query", params.0),
            ("sysparm_fields", params.1),
            ("sysparm_limit", params.2),
            ("sysparm_display_value", "all"),
            ("sysparm_exclude_reference_link", "true"),
        ];
        self.table_get(tx, base, table, auth, &q).await
    }

    pub(crate) async fn table_post(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        table: &str,
        auth: &str,
        payload: Value,
    ) -> Result<Value, ConnectorError> {
        let mut req = TransportRequest::post(format!("{base}/api/now/table/{table}"));
        req.query = kv(&[
            ("sysparm_display_value", "all"),
            ("sysparm_exclude_reference_link", "true"),
        ]);
        req.body = Some(TransportBody::Json(payload));
        self.send_json(tx, req, auth).await
    }

    pub(crate) async fn table_patch(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        table: &str,
        encoded_id: &str,
        auth: &str,
        payload: Value,
    ) -> Result<Value, ConnectorError> {
        let mut req = TransportRequest::new(
            HttpMethod::Patch,
            format!("{base}/api/now/table/{table}/{encoded_id}"),
        );
        req.query = kv(&[
            ("sysparm_display_value", "all"),
            ("sysparm_exclude_reference_link", "true"),
        ]);
        req.body = Some(TransportBody::Json(payload));
        self.send_json(tx, req, auth).await
    }
}
