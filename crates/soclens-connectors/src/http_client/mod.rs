mod dns_ca;
mod io_helpers;
mod ioc_guards;
mod url_guards;

pub use crate::http_guards::{
    contains_forbidden_invisible_char, is_disallowed_metadata_domain, is_disallowed_metadata_ip,
};
pub use dns_ca::SsrfValidatingDnsResolver;
use dns_ca::{preload_ca_bundle_async, read_ca_bundle_cached_sync};
pub use io_helpers::{
    compute_exponential_backoff_ms, encode_path_segment, ensure_no_redirect_status,
    is_retryable_connector_error, read_bounded_json, read_bounded_text, sleep_retry_backoff,
    validate_and_encode_path_segment,
};
pub use ioc_guards::{is_public_ip, validate_external_ioc_target, validate_scheme_tokens_in_text};
pub(crate) use url_guards::{
    extract_raw_url_authority_host, has_explicit_http_scheme_authority,
    is_obfuscated_ipv4_url_host, validate_canonical_parsed_ipv4,
};
pub use url_guards::{
    is_loopback_host, validate_https_proxy_url, validate_ollama_base_url, validate_outbound_url,
    validate_outbound_url_with_loopback, validate_public_https_url, validate_resolved_addrs,
};

use crate::ConnectorError;
use reqwest::{redirect, tls, Certificate, Client};
use soclens_core::redaction::redact_secrets;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use url::{Host, Url};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ClientCacheKey {
    verify_ssl: bool,
    ca_bundle_path: Option<String>,
    https_proxy: Option<String>,
    timeout_secs: u64,
    connect_timeout_secs: u64,
    no_proxy: bool,
    require_public_ip: bool,
    allow_loopback_dns: bool,
    streaming_read_timeout: bool,
}

static CLIENT_POOL: OnceLock<Mutex<HashMap<ClientCacheKey, Client>>> = OnceLock::new();
const MAX_CACHED_CLIENTS: usize = 64;

pub const MAX_PAYLOAD_BYTES: usize = 5 * 1024 * 1024;
pub const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
pub use soclens_core::settings_specs::TLS_VERIFICATION_REQUIRED_MSG;

#[derive(Debug, Clone)]
pub struct HttpClientConfig {
    pub verify_ssl: bool,
    pub ca_bundle: Option<String>,
    pub timeout_secs: u64,
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            verify_ssl: true,
            ca_bundle: None,
            timeout_secs: 20,
        }
    }
}

/// Outbound HTTP client configuration with explicit `bypass_proxy` control.
#[derive(Debug, Clone)]
pub struct OutboundHttpClientConfig {
    pub verify_ssl: bool,
    pub ca_bundle: Option<String>,
    pub https_proxy: Option<String>,
    pub bypass_proxy: bool,
    pub timeout_secs: u64,
    pub connect_timeout_secs: u64,
}

impl Default for OutboundHttpClientConfig {
    fn default() -> Self {
        Self {
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
            bypass_proxy: false,
            timeout_secs: 30,
            connect_timeout_secs: 10,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpClientOptions<'a> {
    pub verify_ssl: bool,
    pub ca_bundle_path: Option<&'a str>,
    pub https_proxy: Option<&'a str>,
    pub timeout_secs: u64,
    pub connect_timeout_secs: u64,
}

impl Default for HttpClientOptions<'_> {
    fn default() -> Self {
        Self {
            verify_ssl: true,
            ca_bundle_path: None,
            https_proxy: None,
            timeout_secs: 30,
            connect_timeout_secs: 10,
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TlsCertVerification {
    Enforced = 0,
    OptInInsecure = 1,
}

impl TlsCertVerification {
    #[inline]
    pub(crate) fn from_verify_ssl(verify_ssl: bool) -> Self {
        if verify_ssl {
            Self::Enforced
        } else {
            Self::OptInInsecure
        }
    }

    #[inline]
    pub(crate) fn should_accept_invalid_certs(self) -> bool {
        (self as u8) != (Self::Enforced as u8)
    }
}

pub fn build_http_client(
    verify_ssl: bool,
    ca_bundle_path: Option<&str>,
) -> Result<Client, ConnectorError> {
    build_http_client_with_timeout(verify_ssl, ca_bundle_path, 30)
}

pub(crate) fn configure_client_builder(
    verify_ssl: bool,
    ca_bundle_path: Option<&str>,
    https_proxy: Option<&str>,
    timeout_secs: u64,
    connect_timeout_secs: u64,
) -> Result<reqwest::ClientBuilder, ConnectorError> {
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .connect_timeout(Duration::from_secs(connect_timeout_secs.max(1)))
        .redirect(redirect::Policy::none())
        .min_tls_version(tls::Version::TLS_1_2)
        .user_agent("SOCLens-Desktop/4.0")
        .danger_accept_invalid_certs(
            TlsCertVerification::from_verify_ssl(verify_ssl).should_accept_invalid_certs(),
        );

    if let Some(path) = ca_bundle_path.map(str::trim).filter(|s| !s.is_empty()) {
        let pem = read_ca_bundle_cached_sync(path)?;
        let certs = Certificate::from_pem_bundle(&pem).map_err(|e| {
            ConnectorError::Http(redact_secrets(&format!("Invalid CA bundle PEM: {e}")))
        })?;
        if certs.is_empty() {
            return Err(ConnectorError::Http(redact_secrets(&format!(
                "CA bundle '{path}' contained no valid PEM certificates"
            ))));
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }

    if let Some(proxy_raw) = https_proxy.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = validate_https_proxy_url(proxy_raw)?;
        let proxy = reqwest::Proxy::all(parsed.as_str())
            .map_err(|e| ConnectorError::Http(redact_secrets(&format!("Invalid proxy URL: {e}"))))?
            .no_proxy(reqwest::NoProxy::from_env());
        builder = builder.proxy(proxy);
    }

    Ok(builder)
}

pub fn build_http_client_with_options(
    opts: &HttpClientOptions<'_>,
) -> Result<Client, ConnectorError> {
    build_http_client_with_options_pinned(opts, None)
}

pub fn build_http_client_with_options_pinned(
    opts: &HttpClientOptions<'_>,
    pinned_addrs: Option<(&str, &[SocketAddr])>,
) -> Result<Client, ConnectorError> {
    build_http_client_with_options_pinned_no_proxy(opts, pinned_addrs, false)
}

pub fn build_http_client_with_options_pinned_no_proxy(
    opts: &HttpClientOptions<'_>,
    pinned_addrs: Option<(&str, &[SocketAddr])>,
    no_proxy: bool,
) -> Result<Client, ConnectorError> {
    build_http_client_internal(opts, pinned_addrs, no_proxy, false, true)
}

/// Build an outbound `reqwest::Client` with optional `bypass_proxy` (`.no_proxy()`),
/// preserving `verify_ssl = true`, TLS >= 1.2, `redirect::Policy::none()`, custom
/// `ca_bundle`, and `SsrfValidatingDnsResolver`.
pub fn build_http_client_with_bypass_proxy(
    opts: &HttpClientOptions<'_>,
    bypass_proxy: bool,
) -> Result<Client, ConnectorError> {
    build_http_client_with_options_pinned_no_proxy(opts, None, bypass_proxy)
}

/// Build an outbound `reqwest::Client` from `OutboundHttpClientConfig`.
pub fn build_outbound_http_client(
    cfg: &OutboundHttpClientConfig,
) -> Result<Client, ConnectorError> {
    let opts = HttpClientOptions {
        verify_ssl: cfg.verify_ssl,
        ca_bundle_path: cfg.ca_bundle.as_deref(),
        https_proxy: cfg.https_proxy.as_deref(),
        timeout_secs: cfg.timeout_secs,
        connect_timeout_secs: cfg.connect_timeout_secs,
    };
    build_http_client_with_bypass_proxy(&opts, cfg.bypass_proxy)
}

fn build_http_client_internal(
    opts: &HttpClientOptions<'_>,
    pinned_addrs: Option<(&str, &[SocketAddr])>,
    no_proxy: bool,
    require_public_ip: bool,
    allow_loopback_dns: bool,
) -> Result<Client, ConnectorError> {
    let effective_proxy = if no_proxy { None } else { opts.https_proxy };
    let clean_ca = opts
        .ca_bundle_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let clean_proxy = effective_proxy
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if pinned_addrs.is_none() {
        let key = ClientCacheKey {
            verify_ssl: opts.verify_ssl,
            ca_bundle_path: clean_ca,
            https_proxy: clean_proxy,
            timeout_secs: opts.timeout_secs.max(1),
            connect_timeout_secs: opts.connect_timeout_secs.max(1),
            no_proxy,
            require_public_ip,
            allow_loopback_dns,
            streaming_read_timeout: false,
        };
        if let Some(cached) = CLIENT_POOL
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .ok()
            .and_then(|g| g.get(&key).cloned())
        {
            return Ok(cached);
        }
        let mut builder = configure_client_builder(
            opts.verify_ssl,
            opts.ca_bundle_path,
            effective_proxy,
            opts.timeout_secs,
            opts.connect_timeout_secs,
        )?;
        if no_proxy {
            builder = builder.no_proxy();
        }
        builder = builder.dns_resolver(std::sync::Arc::new(SsrfValidatingDnsResolver {
            require_public_ip,
            allow_loopback: allow_loopback_dns,
        }));
        let client = builder.build().map_err(|e| {
            ConnectorError::Http(redact_secrets(&format!("Client build error: {e}")))
        })?;
        if let Ok(mut guard) = CLIENT_POOL
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
        {
            if guard.len() >= MAX_CACHED_CLIENTS {
                guard.clear();
            }
            guard.insert(key, client.clone());
        }
        return Ok(client);
    }

    let mut builder = configure_client_builder(
        opts.verify_ssl,
        opts.ca_bundle_path,
        effective_proxy,
        opts.timeout_secs,
        opts.connect_timeout_secs,
    )?;
    if no_proxy {
        builder = builder.no_proxy();
    }
    if let Some((dom, addrs)) = pinned_addrs {
        builder = builder.resolve_to_addrs(dom, addrs);
    }
    builder
        .build()
        .map_err(|e| ConnectorError::Http(redact_secrets(&format!("Client build error: {e}"))))
}

/// Build a cached pooled `reqwest::Client` for long-lived SSE/NDJSON streaming requests
/// using `.read_timeout(...)` (per-chunk idle timeout) instead of a wall-clock `.timeout(...)`.
pub fn build_streaming_http_client(
    verify_ssl: bool,
    ca_bundle_path: Option<&str>,
    https_proxy: Option<&str>,
    read_timeout_secs: u64,
    connect_timeout_secs: u64,
) -> Result<Client, ConnectorError> {
    build_streaming_http_client_with_bypass_proxy(
        verify_ssl,
        ca_bundle_path,
        https_proxy,
        read_timeout_secs,
        connect_timeout_secs,
        false,
    )
}

/// Build a cached pooled `reqwest::Client` for SSE/NDJSON streaming with optional
/// ambient proxy bypass (`no_proxy = true` disables env `HTTP_PROXY`/`HTTPS_PROXY`).
pub fn build_streaming_http_client_with_bypass_proxy(
    verify_ssl: bool,
    ca_bundle_path: Option<&str>,
    https_proxy: Option<&str>,
    read_timeout_secs: u64,
    connect_timeout_secs: u64,
    no_proxy: bool,
) -> Result<Client, ConnectorError> {
    let clean_ca = ca_bundle_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let clean_proxy = if no_proxy {
        None
    } else {
        https_proxy
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let key = ClientCacheKey {
        verify_ssl,
        ca_bundle_path: clean_ca,
        https_proxy: clean_proxy,
        timeout_secs: read_timeout_secs.max(1),
        connect_timeout_secs: connect_timeout_secs.max(1),
        no_proxy,
        require_public_ip: false,
        allow_loopback_dns: true,
        streaming_read_timeout: true,
    };
    if let Some(cached) = CLIENT_POOL
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .ok()
        .and_then(|g| g.get(&key).cloned())
    {
        return Ok(cached);
    }

    let mut builder = Client::builder()
        .read_timeout(Duration::from_secs(read_timeout_secs.max(1)))
        .connect_timeout(Duration::from_secs(connect_timeout_secs.max(1)))
        .redirect(redirect::Policy::none())
        .min_tls_version(tls::Version::TLS_1_2)
        .user_agent("SOCLens-Desktop/4.0")
        .dns_resolver(std::sync::Arc::new(SsrfValidatingDnsResolver {
            require_public_ip: false,
            allow_loopback: true,
        }))
        .danger_accept_invalid_certs(
            TlsCertVerification::from_verify_ssl(verify_ssl).should_accept_invalid_certs(),
        );

    if let Some(path) = ca_bundle_path.map(str::trim).filter(|s| !s.is_empty()) {
        let pem = read_ca_bundle_cached_sync(path)?;
        let certs = Certificate::from_pem_bundle(&pem).map_err(|e| {
            ConnectorError::Http(redact_secrets(&format!("Invalid CA bundle PEM: {e}")))
        })?;
        if certs.is_empty() {
            return Err(ConnectorError::Http(redact_secrets(&format!(
                "CA bundle '{path}' contained no valid PEM certificates"
            ))));
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }

    if no_proxy {
        builder = builder.no_proxy();
    } else if let Some(proxy_raw) = https_proxy.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = validate_https_proxy_url(proxy_raw)?;
        let proxy = reqwest::Proxy::all(parsed.as_str())
            .map_err(|e| ConnectorError::Http(redact_secrets(&format!("Invalid proxy URL: {e}"))))?
            .no_proxy(reqwest::NoProxy::from_env());
        builder = builder.proxy(proxy);
    }

    let client = builder
        .build()
        .map_err(|e| ConnectorError::Http(redact_secrets(&format!("Client build error: {e}"))))?;
    if let Ok(mut guard) = CLIENT_POOL
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
    {
        if guard.len() >= MAX_CACHED_CLIENTS {
            guard.clear();
        }
        guard.insert(key, client.clone());
    }
    Ok(client)
}

pub fn build_http_client_with_timeout(
    verify_ssl: bool,
    ca_bundle_path: Option<&str>,
    timeout_secs: u64,
) -> Result<Client, ConnectorError> {
    build_http_client_with_options(&HttpClientOptions {
        verify_ssl,
        ca_bundle_path,
        https_proxy: None,
        timeout_secs,
        connect_timeout_secs: 10,
    })
}

/// Validate a public HTTPS URL, resolve DNS upfront, fail closed if any resolved IP is non-public,
/// and return a TLS 1.2+ `reqwest::Client` pinned to those verified socket addresses.
pub async fn build_ssrf_pinned_client(
    raw_url: &str,
    cfg: &HttpClientConfig,
) -> Result<(Client, Url), ConnectorError> {
    build_ssrf_pinned_client_with_options(
        raw_url,
        &HttpClientOptions {
            verify_ssl: cfg.verify_ssl,
            ca_bundle_path: cfg.ca_bundle.as_deref(),
            https_proxy: None,
            timeout_secs: cfg.timeout_secs,
            connect_timeout_secs: 10,
        },
    )
    .await
}

/// Validate a public HTTPS URL with full `HttpClientOptions` (CA bundle, proxy, timeouts),
/// resolve DNS upfront, fail closed if any resolved IP is non-public, and pin socket addresses.
pub async fn build_ssrf_pinned_client_with_options(
    raw_url: &str,
    opts: &HttpClientOptions<'_>,
) -> Result<(Client, Url), ConnectorError> {
    build_ssrf_pinned_client_with_bypass_proxy(raw_url, opts, false).await
}

/// Validate a public HTTPS URL with `HttpClientOptions` and explicit `bypass_proxy`
/// (calling `.no_proxy()` when `true` while preserving TLS >= 1.2, `verify_ssl = true`,
/// `redirect::Policy::none()`, `ca_bundle`, and `SsrfValidatingDnsResolver`).
pub async fn build_ssrf_pinned_client_with_bypass_proxy(
    raw_url: &str,
    opts: &HttpClientOptions<'_>,
    bypass_proxy: bool,
) -> Result<(Client, Url), ConnectorError> {
    let parsed = validate_public_https_url(raw_url)?;
    if let Some(ca_path) = opts.ca_bundle_path.map(str::trim).filter(|s| !s.is_empty()) {
        let _ = preload_ca_bundle_async(ca_path).await?;
    }
    let has_proxy = !bypass_proxy
        && opts
            .https_proxy
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
    let port = parsed.port_or_known_default().unwrap_or(443);

    match parsed.host() {
        Some(Host::Domain(dom)) => {
            if !has_proxy {
                let resolved: Vec<SocketAddr> = tokio::net::lookup_host((dom, port))
                    .await
                    .map_err(|e| {
                        ConnectorError::Http(redact_secrets(&format!(
                            "DNS resolution failed for '{dom}': {e}"
                        )))
                    })?
                    .collect();
                let _ = validate_resolved_addrs(dom, &resolved)?;
            }
        }
        Some(Host::Ipv4(v4)) => {
            if !is_public_ip(IpAddr::V4(v4)) {
                return Err(ConnectorError::GuardBlocked(
                    "URL targets a disallowed non-public IPv4 address.".into(),
                ));
            }
        }
        Some(Host::Ipv6(v6)) => {
            if !is_public_ip(IpAddr::V6(v6)) {
                return Err(ConnectorError::GuardBlocked(
                    "URL targets a disallowed non-public IPv6 address.".into(),
                ));
            }
        }
        None => {
            return Err(ConnectorError::GuardBlocked(
                "URL is missing a host.".into(),
            ));
        }
    }

    let client = build_http_client_internal(opts, None, bypass_proxy, true, false)?;
    Ok((client, parsed))
}

#[cfg(test)]
#[path = "../http_client_tests.rs"]
mod tests;
