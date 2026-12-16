//! SSRF URL validation, DNS-resolution IP pinning, and pinned `HttpJsonTransport`
//! for outbound webhooks and xMatters notification triggers.

use crate::http_client::{
    build_ssrf_pinned_client, configure_client_builder, extract_raw_url_authority_host,
    has_explicit_http_scheme_authority, is_loopback_host, is_obfuscated_ipv4_url_host,
    is_public_ip, read_bounded_text, validate_canonical_parsed_ipv4, validate_public_https_url,
    HttpClientConfig, HttpClientOptions, MAX_ERROR_BODY_BYTES, MAX_PAYLOAD_BYTES,
};
use crate::transport::{
    BoxFuture, HttpJsonTransport, TransportBody, TransportRequest, TransportResponse,
    TransportResult,
};
use crate::ConnectorError;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Client;
use soclens_core::redaction::redact_secrets;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use url::{Host, Url};

const MAX_URL_LEN: usize = 2048;

fn embedded_ipv4_from_special_v6(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    if !v6.is_loopback() {
        if let Some(v4) = v6.to_ipv4() {
            return Some(v4);
        }
    }
    let seg = v6.segments();
    let is_ipv4_translated =
        seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0xffff && seg[5] == 0;
    let is_nat64_well_known = seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0;
    let is_nat64_local = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001;
    if is_ipv4_translated || is_nat64_well_known || is_nat64_local {
        return Some(Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        ));
    }
    if seg[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (seg[1] >> 8) as u8,
            (seg[1] & 0xff) as u8,
            (seg[2] >> 8) as u8,
            (seg[2] & 0xff) as u8,
        ));
    }
    None
}

/// Returns `true` for cloud metadata (AWS/GCP/Azure/Alibaba/Oracle), link-local,
/// unspecified, broadcast, multicast, or IPv6-tunneled equivalents that are ALWAYS
/// blocked even when `allow_private_network = true`.
pub fn is_always_blocked_webhook_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || o[0] >= 240
                // Alibaba Cloud IMDS (100.100.100.200)
                || o == [100, 100, 100, 200]
                // Oracle Cloud v1 IMDS metadata (192.0.0.192)
                || o == [192, 0, 0, 192]
                // Azure WireServer / host agent (168.63.129.16)
                || o == [168, 63, 129, 16]
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            // NAT64 local-use prefix (RFC 8215, 64:ff9b:1::/48) can translate arbitrary formats.
            let is_nat64_local = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001;
            if is_nat64_local {
                return true;
            }
            if let Some(v4) = embedded_ipv4_from_special_v6(v6) {
                return is_always_blocked_webhook_ip(IpAddr::V4(v4));
            }
            let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
            let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
            // AWS IPv6 IMDS (fd00:ec2::254 / fd00:ec2::/32)
            let is_aws_imds_v6 = seg[0] == 0xfd00 && seg[1] == 0x0ec2;
            v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || is_site_local
                || is_aws_imds_v6
        }
    }
}

pub(crate) fn is_metadata_or_link_local_host(raw_host: &str) -> bool {
    let lower = raw_host.trim().to_ascii_lowercase();
    let bare = lower
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if bare == "metadata"
        || bare == "metadata.google.internal"
        || bare.ends_with(".metadata.google.internal")
        || bare == "metadata.goog"
        || bare == "instance-data"
        || bare.ends_with(".instance-data")
        || bare == "instance-data.ec2.internal"
    {
        return true;
    }
    bare.parse::<IpAddr>()
        .is_ok_and(is_always_blocked_webhook_ip)
}

/// Validate an outbound webhook/xMatters endpoint URL against SSRF vectors.
///
/// - Default (`allow_private_network = false`, `allow_insecure_http = false`): strictly enforces
///   `validate_public_https_url` (HTTPS only, public routable host/IP, no obfuscated IPv4, no creds).
/// - Per-target opt-in `allow_private_network = true`: permits private/internal hosts/RFC 1918
///   over HTTPS, while still blocking obfuscated IPv4s, cloud metadata endpoints (169.254.169.254,
///   100.100.100.200, fd00:ec2::254, metadata.google.internal), link-local, unspecified addresses,
///   embedded credentials, and non-HTTP(S) schemes.
/// - Plaintext `http://` is aligned with `ReqwestTransport` loopback-only HTTP: permitted ONLY
///   when both `allow_insecure_http = true` and `allow_private_network = true` AND the target
///   is an explicit loopback host (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`).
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
    if trimmed.len() > MAX_URL_LEN
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_ascii_whitespace())
    {
        return Err(ConnectorError::GuardBlocked(
            "Webhook URL exceeds length cap or contains control/whitespace characters.".into(),
        ));
    }
    if !has_explicit_http_scheme_authority(trimmed) {
        return Err(ConnectorError::GuardBlocked(
            "Webhook URL must use an explicit `https://` or `http://` authority.".into(),
        ));
    }
    if extract_raw_url_authority_host(trimmed).is_some_and(|h| h.contains('%')) {
        return Err(ConnectorError::GuardBlocked(
            "Webhook URL host must not contain percent-encoded characters.".into(),
        ));
    }
    if is_obfuscated_ipv4_url_host(trimmed) {
        return Err(ConnectorError::GuardBlocked(
            "Webhook URL uses a disallowed obfuscated or non-canonical numeric IP address.".into(),
        ));
    }
    if !allow_private_network && !allow_insecure_http {
        return validate_public_https_url(trimmed);
    }

    let parsed = Url::parse(trimmed).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!("Invalid webhook URL: {e}")))
    })?;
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
    match parsed.scheme() {
        "https" => {}
        "http" if allow_insecure_http && allow_private_network && is_loopback_host(host_str) => {}
        "http" => {
            return Err(ConnectorError::GuardBlocked(
                "Plaintext http:// is only permitted for explicit loopback targets (localhost, 127.0.0.1, [::1]) when both allow_private_network and allow_insecure_http are enabled."
                    .into(),
            ));
        }
        other => {
            return Err(ConnectorError::GuardBlocked(format!(
                "Unsupported webhook URL scheme '{other}'; only https (or loopback opt-in http) is allowed."
            )));
        }
    }

    let is_http = parsed.scheme() == "http";
    match parsed.host() {
        Some(Host::Ipv4(v4)) => {
            validate_canonical_parsed_ipv4(trimmed, v4)?;
            let ip = IpAddr::V4(v4);
            if is_always_blocked_webhook_ip(ip) {
                return Err(ConnectorError::GuardBlocked(
                    "Webhook URL targets a blocked cloud metadata, link-local, or reserved IPv4 address."
                        .into(),
                ));
            }
            if is_http && !ip.is_loopback() {
                return Err(ConnectorError::GuardBlocked(
                    "Plaintext http:// is blocked for non-loopback IPv4 targets.".into(),
                ));
            }
            if !allow_private_network && !is_public_ip(ip) {
                return Err(ConnectorError::GuardBlocked(
                    "Webhook URL targets a non-public IPv4 address without allow_private_network opt-in."
                        .into(),
                ));
            }
        }
        Some(Host::Ipv6(v6)) => {
            let ip = IpAddr::V6(v6);
            if is_always_blocked_webhook_ip(ip) {
                return Err(ConnectorError::GuardBlocked(
                    "Webhook URL targets a blocked cloud metadata, link-local, or reserved IPv6 address."
                        .into(),
                ));
            }
            if is_http && !ip.is_loopback() {
                return Err(ConnectorError::GuardBlocked(
                    "Plaintext http:// is blocked for non-loopback IPv6 targets.".into(),
                ));
            }
            if !allow_private_network && !is_public_ip(ip) {
                return Err(ConnectorError::GuardBlocked(
                    "Webhook URL targets a non-public IPv6 address without allow_private_network opt-in."
                        .into(),
                ));
            }
        }
        Some(Host::Domain(dom)) => {
            if dom.contains('%') {
                return Err(ConnectorError::GuardBlocked(
                    "Webhook URL host must not contain percent-encoded characters.".into(),
                ));
            }
            let bare = dom.trim().to_ascii_lowercase();
            let bare = bare.trim_end_matches('.');
            if !allow_private_network
                && (bare == "localhost"
                    || bare.ends_with(".localhost")
                    || bare.ends_with(".local")
                    || bare.ends_with(".internal")
                    || bare.ends_with(".home.arpa")
                    || !bare.contains('.'))
            {
                return Err(ConnectorError::GuardBlocked(
                    "Webhook URL targets a local/internal host without allow_private_network opt-in."
                        .into(),
                ));
            }
        }
        None => {
            return Err(ConnectorError::GuardBlocked(
                "Webhook URL is missing a valid host.".into(),
            ));
        }
    }
    Ok(parsed)
}

/// Fail-closed validation of DNS-resolved webhook socket addresses.
pub fn validate_webhook_resolved_addrs(
    host: &str,
    addrs: &[SocketAddr],
    allow_private_network: bool,
    is_http_scheme: bool,
) -> Result<Vec<SocketAddr>, ConnectorError> {
    if addrs.is_empty() {
        return Err(ConnectorError::GuardBlocked(format!(
            "DNS resolution returned no addresses for '{host}'."
        )));
    }
    for addr in addrs {
        let ip = addr.ip();
        if is_always_blocked_webhook_ip(ip) {
            return Err(ConnectorError::GuardBlocked(format!(
                "Webhook host '{host}' resolved to a blocked metadata, link-local, or reserved IP address."
            )));
        }
        if is_http_scheme && !ip.is_loopback() {
            return Err(ConnectorError::GuardBlocked(format!(
                "Plaintext http:// webhook host '{host}' resolved to a non-loopback IP address."
            )));
        }
        if !allow_private_network && !is_public_ip(ip) {
            return Err(ConnectorError::GuardBlocked(format!(
                "Webhook host '{host}' resolved to a disallowed non-public IP address."
            )));
        }
    }
    Ok(addrs.to_vec())
}

/// Validate a webhook URL and optional `https_proxy`, resolve any domain hostnames via
/// `lookup_fn`, fail closed on disallowed/IMDS/rebound IPs or proxy==target host collision,
/// and return the parsed `Url` alongside `(hostname, verified_addrs)` pairs for DNS pinning.
///
/// Note: when an `http://` or `socks5h://` proxy is configured, DNS resolution for the
/// destination hostname happens at the proxy server by HTTP proxy semantics, while any
/// domain-based proxy hostname is resolved and pinned locally here.
pub async fn resolve_webhook_host_pins_with<F, Fut>(
    raw_url: &str,
    allow_private_network: bool,
    allow_insecure_http: bool,
    https_proxy: Option<&str>,
    mut lookup_fn: F,
) -> Result<(Url, Vec<(String, Vec<SocketAddr>)>), ConnectorError>
where
    F: FnMut(String, u16) -> Fut,
    Fut: Future<Output = Result<Vec<SocketAddr>, std::io::Error>>,
{
    let parsed = validate_webhook_url(raw_url, allow_private_network, allow_insecure_http)?;
    let mut pins: Vec<(String, Vec<SocketAddr>)> = Vec::new();

    if let Some(proxy_raw) = https_proxy.map(str::trim).filter(|s| !s.is_empty()) {
        if proxy_raw
            .chars()
            .any(|c| c.is_control() || c.is_ascii_whitespace())
            || is_obfuscated_ipv4_url_host(proxy_raw)
            || extract_raw_url_authority_host(proxy_raw).is_some_and(|h| h.contains('%'))
        {
            return Err(ConnectorError::GuardBlocked(
                "Proxy URL contains control/whitespace characters, percent encoding, or obfuscated IP notation."
                    .into(),
            ));
        }
        let proxy_url = Url::parse(proxy_raw).map_err(|_| {
            ConnectorError::GuardBlocked("Webhook HTTPS proxy URL is invalid.".into())
        })?;
        if !matches!(proxy_url.scheme(), "http" | "https" | "socks5" | "socks5h") {
            return Err(ConnectorError::GuardBlocked(
                "Webhook HTTPS proxy URL scheme must be http, https, socks5, or socks5h.".into(),
            ));
        }
        let proxy_host = proxy_url.host_str().ok_or_else(|| {
            ConnectorError::GuardBlocked("Webhook HTTPS proxy URL is missing a host.".into())
        })?;
        if is_metadata_or_link_local_host(proxy_host) {
            return Err(ConnectorError::GuardBlocked(
                "Proxy host targets a blocked cloud metadata or link-local address.".into(),
            ));
        }
        let proxy_port = proxy_url.port_or_known_default().unwrap_or(8080);
        match proxy_url.host() {
            Some(Host::Ipv4(v4)) => {
                validate_canonical_parsed_ipv4(proxy_raw, v4)?;
                if is_always_blocked_webhook_ip(IpAddr::V4(v4)) {
                    return Err(ConnectorError::GuardBlocked(
                        "Proxy IPv4 host targets a blocked cloud metadata or link-local address."
                            .into(),
                    ));
                }
            }
            Some(Host::Ipv6(v6)) => {
                if is_always_blocked_webhook_ip(IpAddr::V6(v6)) {
                    return Err(ConnectorError::GuardBlocked(
                        "Proxy IPv6 host targets a blocked cloud metadata or link-local address."
                            .into(),
                    ));
                }
            }
            Some(Host::Domain(proxy_dom)) => {
                if let Some(Host::Domain(target_dom)) = parsed.host() {
                    if proxy_dom.eq_ignore_ascii_case(target_dom) {
                        return Err(ConnectorError::GuardBlocked(
                            "Proxy hostname cannot match webhook target hostname.".into(),
                        ));
                    }
                }
                let resolved = lookup_fn(proxy_dom.to_string(), proxy_port)
                    .await
                    .map_err(|e| {
                        ConnectorError::Http(redact_secrets(&format!(
                            "Proxy DNS resolution failed for '{proxy_dom}': {e}"
                        )))
                    })?;
                let verified_proxy =
                    validate_webhook_resolved_addrs(proxy_dom, &resolved, true, false)?;
                pins.push((proxy_dom.to_string(), verified_proxy));
            }
            None => {
                return Err(ConnectorError::GuardBlocked(
                    "Webhook HTTPS proxy URL is missing a host.".into(),
                ));
            }
        }
    }

    let port = parsed.port_or_known_default().unwrap_or_else(|| {
        if parsed.scheme() == "http" {
            80
        } else {
            443
        }
    });
    let is_http = parsed.scheme() == "http";

    match parsed.host() {
        Some(Host::Domain(dom)) => {
            let resolved = lookup_fn(dom.to_string(), port).await.map_err(|e| {
                ConnectorError::Http(redact_secrets(&format!(
                    "DNS resolution failed for '{dom}': {e}"
                )))
            })?;
            let verified =
                validate_webhook_resolved_addrs(dom, &resolved, allow_private_network, is_http)?;
            pins.push((dom.to_string(), verified));
        }
        Some(Host::Ipv4(v4)) => {
            let host = parsed.host_str().unwrap_or("");
            let _ = validate_webhook_resolved_addrs(
                host,
                &[SocketAddr::new(IpAddr::V4(v4), port)],
                allow_private_network,
                is_http,
            )?;
        }
        Some(Host::Ipv6(v6)) => {
            let host = parsed.host_str().unwrap_or("");
            let _ = validate_webhook_resolved_addrs(
                host,
                &[SocketAddr::new(IpAddr::V6(v6), port)],
                allow_private_network,
                is_http,
            )?;
        }
        None => {
            return Err(ConnectorError::GuardBlocked(
                "Webhook URL is missing a host.".into(),
            ));
        }
    }

    Ok((parsed, pins))
}

/// Validate a webhook URL, resolve DNS upfront, fail closed on disallowed/IMDS/rebound IPs,
/// and return a TLS 1.2+ `reqwest::Client` pinned to the verified socket addresses.
pub async fn build_webhook_pinned_client(
    raw_url: &str,
    allow_private_network: bool,
    allow_insecure_http: bool,
    opts: &HttpClientOptions<'_>,
) -> Result<(Client, Url), ConnectorError> {
    let has_proxy = opts
        .https_proxy
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());

    if !allow_private_network && !allow_insecure_http && !has_proxy {
        return build_ssrf_pinned_client(
            raw_url.trim(),
            &HttpClientConfig {
                verify_ssl: opts.verify_ssl,
                ca_bundle: opts.ca_bundle_path.map(str::to_string),
                timeout_secs: opts.timeout_secs.max(1),
            },
        )
        .await;
    }

    let (parsed, pins) = resolve_webhook_host_pins_with(
        raw_url,
        allow_private_network,
        allow_insecure_http,
        opts.https_proxy,
        |host, port| async move {
            tokio::net::lookup_host((host.as_str(), port))
                .await
                .map(|iter| iter.collect())
        },
    )
    .await?;

    let mut builder = configure_client_builder(
        opts.verify_ssl,
        opts.ca_bundle_path,
        opts.https_proxy,
        opts.timeout_secs.max(1),
        opts.connect_timeout_secs.max(1),
    )?;
    for (dom, verified) in pins {
        builder = builder.resolve_to_addrs(&dom, &verified);
    }

    let client = builder
        .build()
        .map_err(|e| ConnectorError::Http(redact_secrets(&format!("Client build error: {e}"))))?;
    Ok((client, parsed))
}

/// DNS-resolution IP-pinned `HttpJsonTransport` for outbound webhook and xMatters delivery.
#[derive(Debug, Clone)]
pub struct WebhookPinnedTransport {
    pub verify_ssl: bool,
    pub ca_bundle: Option<String>,
    pub https_proxy: Option<String>,
    pub timeout_secs: u64,
    pub allow_private_network: bool,
    pub allow_insecure_http: bool,
}

impl Default for WebhookPinnedTransport {
    fn default() -> Self {
        Self {
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
            timeout_secs: 15,
            allow_private_network: false,
            allow_insecure_http: false,
        }
    }
}

impl HttpJsonTransport for WebhookPinnedTransport {
    fn execute<'a>(&'a self, req: TransportRequest) -> BoxFuture<'a, TransportResult> {
        Box::pin(async move {
            const BANNED: &str = "host,content-length,transfer-encoding,proxy-authorization,connection,upgrade,te,trailer";
            let guard = ConnectorError::GuardBlocked;
            let http = |e: String| ConnectorError::Http(redact_secrets(&e));

            let mut hmap = HeaderMap::new();
            for (name, val) in &req.headers {
                let k = name.trim();
                if BANNED.split(',').any(|b| b.eq_ignore_ascii_case(k)) {
                    return Err(guard(format!("Header '{k}' is forbidden.")));
                }
                let bad = || guard(format!("Invalid outbound header '{k}'."));
                let hn = HeaderName::from_bytes(k.as_bytes()).map_err(|_| bad())?;
                hmap.append(hn, HeaderValue::from_str(val).map_err(|_| bad())?);
            }

            let opts = HttpClientOptions {
                verify_ssl: self.verify_ssl,
                ca_bundle_path: self.ca_bundle.as_deref(),
                https_proxy: self.https_proxy.as_deref(),
                timeout_secs: self.timeout_secs.max(1),
                connect_timeout_secs: self.timeout_secs.clamp(1, 10),
            };
            let (client, url) = build_webhook_pinned_client(
                &req.url,
                self.allow_private_network,
                self.allow_insecure_http,
                &opts,
            )
            .await?;

            let m = req
                .method
                .as_str()
                .parse()
                .map_err(|_| http("Bad method".into()))?;
            let mut rb = client.request(m, url).headers(hmap);
            if !req.query.is_empty() {
                rb = rb.query(&req.query);
            }
            let rb = match req.body {
                Some(TransportBody::Json(v)) => rb.json(&v),
                Some(TransportBody::Form(p)) => rb.form(&p),
                Some(TransportBody::Text(t)) => rb.body(t),
                None => rb,
            };
            let res = rb.send().await.map_err(|e| http(e.to_string()))?;
            let status = res.status().as_u16();
            let mut out = TransportResponse::new(status, String::new());
            let pair = |(k, v): (&HeaderName, &HeaderValue)| {
                Some((k.as_str().to_ascii_lowercase(), v.to_str().ok()?.to_owned()))
            };
            out.headers = res.headers().iter().filter_map(pair).collect();
            out.body = if status >= 400 {
                let raw = read_bounded_text(res, MAX_ERROR_BODY_BYTES).await;
                redact_secrets(&raw.unwrap_or_else(|_| "(error body exceeded 64 KiB cap)".into()))
            } else {
                read_bounded_text(res, MAX_PAYLOAD_BYTES).await?
            };
            Ok(out)
        })
    }
}
