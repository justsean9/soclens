//! Hardened outbound HTTP transport for `soclens-mcp` datasource adapters.
//!
//! Enforces TLS >= 1.2, `verify_ssl = true`, `redirect::Policy::none()`,
//! origin-bound credential attachment, bounded response reads, and secret redaction.

use crate::error::McpError;
use crate::redact::SecretScrubber;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Client;
use soclens_connectors::http_client::{
    build_http_client_with_options, validate_and_encode_path_segment as shared_encode_path_segment,
    validate_outbound_url as shared_validate_outbound_url, HttpClientOptions,
};
use soclens_connectors::ConnectorError;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use url::Url;

const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Strictly read-only HTTP methods permitted by `soclens-mcp`.
/// Splunk oneshot search requires `POST` form submission; Loki & Prometheus use `GET` only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}

/// Outbound HTTP request descriptor passed to an `HttpExecutor`.
#[derive(Clone)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub query: Vec<(String, String)>,
    pub form: Vec<(String, String)>,
    pub verify_ssl: bool,
    pub ca_bundle: Option<String>,
    pub https_proxy: Option<String>,
    pub timeout_secs: u64,
    pub max_response_bytes: usize,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header_keys: Vec<&str> = self.headers.iter().map(|(k, _)| k.as_str()).collect();
        let query_keys: Vec<&str> = self.query.iter().map(|(k, _)| k.as_str()).collect();
        let form_keys: Vec<&str> = self.form.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("header_keys", &header_keys)
            .field("query_keys", &query_keys)
            .field("form_keys", &form_keys)
            .field("verify_ssl", &self.verify_ssl)
            .field("ca_bundle", &self.ca_bundle)
            .field(
                "https_proxy",
                &self.https_proxy.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout_secs", &self.timeout_secs)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

/// Bounded HTTP response returned by an `HttpExecutor`.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

/// Pure-Rust async HTTP execution trait (enables zero-socket in-memory mocking in unit tests).
pub trait HttpExecutor: Send + Sync {
    fn execute<'a>(
        &'a self,
        req: HttpRequest,
        scrubber: &'a SecretScrubber,
    ) -> BoxFuture<'a, Result<HttpResponse, McpError>>;
}

/// Validate an outbound datasource base URL via SOCLens's shared connector URL validator.
/// Requires `https://` for remote hosts; permits `http://` only for loopback hosts.
/// Rejects embedded credentials (`user:pass@host`), query/fragment strings, obfuscated IPs,
/// and control/whitespace characters.
pub fn validate_outbound_url(raw: &str) -> Result<Url, McpError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(McpError::NotConfigured("Datasource URL is empty.".into()));
    }
    let parsed = shared_validate_outbound_url(trimmed).map_err(|err| match err {
        ConnectorError::NotConfigured(msg) => McpError::NotConfigured(msg),
        other => McpError::Config(other.to_string()),
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(McpError::Config(
            "Datasource URL must not embed username/password credentials.".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(McpError::Config(
            "Datasource base URL must not contain query parameters or fragments.".into(),
        ));
    }
    Ok(parsed)
}

/// Validate and percent-encode a single URL path segment (prevents path traversal/injection).
pub fn validate_and_encode_path_segment(segment: &str) -> Result<String, McpError> {
    let trimmed = segment.trim();
    if trimmed.len() > 256 {
        return Err(McpError::InvalidParams(
            "Path segment exceeds 256 characters.".into(),
        ));
    }
    shared_encode_path_segment(trimmed).map_err(|err| McpError::InvalidParams(err.to_string()))
}

/// Production `reqwest` (`rustls-tls`) executor enforcing SOCLens outbound HTTP hardening.
#[derive(Debug, Default, Clone)]
pub struct ReqwestExecutor;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct McpClientPoolKey {
    verify_ssl: bool,
    ca_bundle: Option<String>,
    https_proxy: Option<String>,
    timeout_secs: u64,
    connect_timeout_secs: u64,
}

const MAX_POOLED_MCP_CLIENTS: usize = 16;

fn mcp_client_pool() -> &'static Mutex<HashMap<McpClientPoolKey, Client>> {
    static POOL: OnceLock<Mutex<HashMap<McpClientPoolKey, Client>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

impl ReqwestExecutor {
    fn build_client(req: &HttpRequest, scrubber: &SecretScrubber) -> Result<Client, McpError> {
        let timeout_secs = req.timeout_secs.clamp(1, 120);
        let connect_timeout_secs = req.timeout_secs.clamp(1, 10);
        let key = McpClientPoolKey {
            verify_ssl: req.verify_ssl,
            ca_bundle: req.ca_bundle.clone(),
            https_proxy: req.https_proxy.clone(),
            timeout_secs,
            connect_timeout_secs,
        };
        if let Ok(guard) = mcp_client_pool().lock() {
            if let Some(cached) = guard.get(&key) {
                return Ok(cached.clone());
            }
        }
        let opts = HttpClientOptions {
            verify_ssl: req.verify_ssl,
            ca_bundle_path: req.ca_bundle.as_deref(),
            https_proxy: req.https_proxy.as_deref(),
            timeout_secs,
            connect_timeout_secs,
        };
        let client = build_http_client_with_options(&opts)
            .map_err(|e| McpError::Config(scrubber.scrub(&e.to_string())))?;
        if let Ok(mut guard) = mcp_client_pool().lock() {
            if guard.len() >= MAX_POOLED_MCP_CLIENTS {
                guard.clear();
            }
            guard.insert(key, client.clone());
        }
        Ok(client)
    }
}

async fn read_bounded_body(
    mut res: reqwest::Response,
    max_bytes: usize,
    scrubber: &SecretScrubber,
) -> Result<String, McpError> {
    let mut buf = Vec::with_capacity(max_bytes.min(16 * 1024));
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|e| McpError::Http(scrubber.scrub(&format!("Response read error: {e}"))))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(McpError::Http(format!(
                "Upstream response exceeded maximum allowed size ({max_bytes} bytes)."
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

impl HttpExecutor for ReqwestExecutor {
    fn execute<'a>(
        &'a self,
        req: HttpRequest,
        scrubber: &'a SecretScrubber,
    ) -> BoxFuture<'a, Result<HttpResponse, McpError>> {
        Box::pin(async move {
            let url = validate_outbound_url(&req.url)?;
            let client = Self::build_client(&req, scrubber)?;
            let mut header_map = HeaderMap::new();
            for (k, v) in &req.headers {
                let name = HeaderName::from_bytes(k.as_bytes())
                    .map_err(|_| McpError::Config(format!("Invalid HTTP header name '{k}'.")))?;
                let val = HeaderValue::from_str(v)
                    .map_err(|_| McpError::Config("Invalid HTTP header value.".into()))?;
                header_map.insert(name, val);
            }
            let mut builder = match req.method {
                HttpMethod::Get => client.get(url),
                HttpMethod::Post => client.post(url),
            };
            builder = builder.headers(header_map);
            if !req.query.is_empty() {
                builder = builder.query(&req.query);
            }
            if !req.form.is_empty() {
                builder = builder.form(&req.form);
            }
            let res = builder
                .send()
                .await
                .map_err(|e| McpError::Http(scrubber.scrub(&e.to_string())))?;
            let status = res.status().as_u16();
            if (300..400).contains(&status) {
                return Err(McpError::Http(format!(
                    "Blocked HTTP redirect ({status}) from upstream datasource."
                )));
            }
            if status >= 400 {
                let detail = read_bounded_body(res, MAX_ERROR_BODY_BYTES, scrubber)
                    .await
                    .unwrap_or_default();
                return Err(McpError::Upstream {
                    status,
                    detail: scrubber.scrub(&detail),
                });
            }
            let body = read_bounded_body(res, req.max_response_bytes, scrubber).await?;
            Ok(HttpResponse { status, body })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbound_url_blocks_remote_http_and_embedded_creds() {
        assert!(validate_outbound_url("https://splunk.example.com:8089").is_ok());
        assert!(validate_outbound_url("http://127.0.0.1:3100").is_ok());
        assert!(validate_outbound_url("http://localhost:9090").is_ok());
        assert!(validate_outbound_url("http://splunk.example.com:8089").is_err());
        assert!(validate_outbound_url("https://user:pass@splunk.example.com:8089").is_err());
        assert!(validate_outbound_url("https://splunk.example.com:8089?q=1").is_err());
        assert!(validate_outbound_url("https://splunk.example.com:8089#frag").is_err());
        assert!(validate_outbound_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn path_segment_blocks_traversal_and_encodes() {
        assert_eq!(validate_and_encode_path_segment("host").unwrap(), "host");
        assert!(validate_and_encode_path_segment("../admin").is_err());
        assert!(validate_and_encode_path_segment("a/b").is_err());
        assert!(validate_and_encode_path_segment("").is_err());
    }

    #[test]
    fn http_request_debug_redacts_secret_values() {
        let req = HttpRequest {
            method: HttpMethod::Post,
            url: "https://splunk.example.com:8089/services/search".into(),
            headers: vec![("Authorization".into(), "Bearer super-secret-tok".into())],
            query: vec![("api_key".into(), "query-secret-val".into())],
            form: vec![("password".into(), "form-secret-pass".into())],
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: Some("https://user:pass@proxy.example.com:8443".into()),
            timeout_secs: 30,
            max_response_bytes: 1024,
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("super-secret-tok"));
        assert!(!dbg.contains("query-secret-val"));
        assert!(!dbg.contains("form-secret-pass"));
        assert!(!dbg.contains("user:pass"));
        assert!(dbg.contains("Authorization"));
    }
}
