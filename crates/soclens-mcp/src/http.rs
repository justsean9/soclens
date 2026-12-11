//! Hardened outbound HTTP transport for `soclens-mcp` datasource adapters.
//!
//! Enforces TLS >= 1.2, `verify_ssl = true`, `redirect::Policy::none()`,
//! origin-bound credential attachment, bounded response reads, and secret redaction.

use crate::error::McpError;
use crate::redact::SecretScrubber;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Client;
use soclens_connectors::http_client::{build_http_client_with_options, HttpClientOptions};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use url::Url;

const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;
const PATH_SEG_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Strictly read-only HTTP methods permitted by `soclens-mcp`.
/// Splunk oneshot search requires `POST` form submission; Loki & Prometheus use `GET` only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}

/// Outbound HTTP request descriptor passed to an `HttpExecutor`.
#[derive(Debug, Clone)]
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

/// Returns `true` for localhost / IPv4 loopback / IPv6 loopback host strings.
pub fn is_loopback_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    let bare = lower
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    bare == "localhost"
        || bare.ends_with(".localhost")
        || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Validate an outbound datasource base URL.
/// Requires `https://` for remote hosts; permits `http://` only for loopback hosts.
/// Rejects embedded credentials (`user:pass@host`) and control characters.
pub fn validate_outbound_url(raw: &str) -> Result<Url, McpError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(McpError::NotConfigured("Datasource URL is empty.".into()));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(McpError::Config(
            "Datasource URL contains control characters.".into(),
        ));
    }
    let parsed =
        Url::parse(trimmed).map_err(|_| McpError::Config("Datasource URL is malformed.".into()))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(McpError::Config(
            "Datasource URL must not embed username/password credentials.".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| McpError::Config("Datasource URL must include a host.".into()))?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if is_loopback_host(host) => Ok(parsed),
        "http" => Err(McpError::Config(
            "Plaintext http:// is blocked for remote datasources; use https://.".into(),
        )),
        other => Err(McpError::Config(format!(
            "Unsupported datasource URL scheme '{other}'; only https is allowed."
        ))),
    }
}

/// Validate and percent-encode a single URL path segment (prevents path traversal/injection).
pub fn validate_and_encode_path_segment(segment: &str) -> Result<String, McpError> {
    let trimmed = segment.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(char::is_control)
    {
        return Err(McpError::InvalidParams(
            "Path segment is empty, oversized, or contains disallowed characters.".into(),
        ));
    }
    Ok(utf8_percent_encode(trimmed, PATH_SEG_ENCODE_SET).to_string())
}

/// Production `reqwest` (`rustls-tls`) executor enforcing SOCLens outbound HTTP hardening.
#[derive(Debug, Default, Clone)]
pub struct ReqwestExecutor;

impl ReqwestExecutor {
    fn build_client(req: &HttpRequest, scrubber: &SecretScrubber) -> Result<Client, McpError> {
        let opts = HttpClientOptions {
            verify_ssl: req.verify_ssl,
            ca_bundle_path: req.ca_bundle.as_deref(),
            https_proxy: req.https_proxy.as_deref(),
            timeout_secs: req.timeout_secs.clamp(1, 120),
            connect_timeout_secs: req.timeout_secs.clamp(1, 10),
        };
        build_http_client_with_options(&opts)
            .map_err(|e| McpError::Config(scrubber.scrub(&e.to_string())))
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
        assert!(validate_outbound_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn path_segment_blocks_traversal_and_encodes() {
        assert_eq!(validate_and_encode_path_segment("host").unwrap(), "host");
        assert!(validate_and_encode_path_segment("../admin").is_err());
        assert!(validate_and_encode_path_segment("a/b").is_err());
        assert!(validate_and_encode_path_segment("").is_err());
    }
}
