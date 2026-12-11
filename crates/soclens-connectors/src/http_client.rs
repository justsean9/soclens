pub use crate::http_guards::{
    contains_forbidden_invisible_char, is_disallowed_metadata_domain, is_disallowed_metadata_ip,
};
use crate::ConnectorError;
use reqwest::{redirect, tls, Certificate, Client, Response};
use soclens_core::redaction::redact_secrets;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use url::{Host, Url};

pub const MAX_PAYLOAD_BYTES: usize = 5 * 1024 * 1024;
pub const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
pub const TLS_VERIFICATION_REQUIRED_MSG: &str = "Disabling TLS certificate verification (`verify_ssl = false`) is not permitted. Keep TLS verification enabled and configure a custom PEM CA bundle (`ca_bundle`) for internal or self-signed PKI.";
const MAX_URL_LEN: usize = 2048;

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
    if !verify_ssl {
        return Err(ConnectorError::GuardBlocked(
            TLS_VERIFICATION_REQUIRED_MSG.into(),
        ));
    }

    let mut builder = Client::builder()
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .connect_timeout(Duration::from_secs(connect_timeout_secs.max(1)))
        .redirect(redirect::Policy::none())
        .min_tls_version(tls::Version::TLS_1_2)
        .user_agent("SOCLens-Desktop/4.0");

    if let Some(path) = ca_bundle_path.map(str::trim).filter(|s| !s.is_empty()) {
        let pem = fs::read(path).map_err(|e| {
            ConnectorError::Http(redact_secrets(&format!(
                "Failed to read CA bundle '{path}': {e}"
            )))
        })?;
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
    let mut builder = configure_client_builder(
        opts.verify_ssl,
        opts.ca_bundle_path,
        if no_proxy { None } else { opts.https_proxy },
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

pub fn build_http_client_with_timeout(
    verify_ssl: bool,
    ca_bundle_path: Option<&str>,
    timeout_secs: u64,
) -> Result<Client, ConnectorError> {
    configure_client_builder(verify_ssl, ca_bundle_path, None, timeout_secs, 10)?
        .build()
        .map_err(|e| ConnectorError::Http(redact_secrets(&format!("Client build error: {e}"))))
}

/// Returns `true` for localhost / IPv4 loopback / IPv6 loopback (including IPv4-mapped) host strings.
pub fn is_loopback_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    let bare = lower
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    bare == "localhost"
        || bare.ends_with(".localhost")
        || bare
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

/// Validate that an outbound connector URL uses `https://` for remote endpoints.
/// Explicit loopback targets (`localhost`, `127.0.0.1`, `::1`) may use `http://` when permitted.
pub fn validate_outbound_url(raw: &str) -> Result<Url, ConnectorError> {
    validate_outbound_url_with_loopback(raw, true)
}

fn reject_control_or_whitespace(raw: &str, label: &str) -> Result<(), ConnectorError> {
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_ascii_whitespace())
    {
        return Err(ConnectorError::GuardBlocked(format!(
            "{label} cannot contain control or whitespace characters."
        )));
    }
    Ok(())
}

fn is_disallowed_proxy_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.octets()[0] == 0
                || v4.octets() == [100, 100, 100, 200]
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_disallowed_proxy_ip(IpAddr::V4(v4));
            }
            if v6.to_ipv4().is_some() {
                return true;
            }
            let seg = v6.segments();
            let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
            let is_aws_imds_v6 = seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || is_aws_imds_v6
        }
    }
}

/// Validate `https_proxy` URL against SSRF targets (loopback, link-local, cloud IMDS,
/// unspecified/multicast IPs, metadata hosts, and obfuscated numeric IPs).
pub fn validate_https_proxy_url(raw: &str) -> Result<Url, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::NotConfigured(
            "Proxy URL cannot be empty.".into(),
        ));
    }
    if trimmed.len() > MAX_URL_LEN {
        return Err(ConnectorError::GuardBlocked(format!(
            "Proxy URL exceeds {MAX_URL_LEN} characters."
        )));
    }
    reject_control_or_whitespace(trimmed, "Proxy URL")?;
    if extract_raw_url_authority_host(trimmed).is_some_and(has_leading_zero_numeric_label) {
        return Err(ConnectorError::GuardBlocked(
            "Proxy URL cannot use obfuscated or non-canonical numeric IP addresses.".into(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!("Invalid proxy URL: {e}")))
    })?;
    match parsed.scheme() {
        "https" | "http" | "socks5" | "socks5h" => {}
        other => {
            return Err(ConnectorError::GuardBlocked(format!(
                "Unsupported proxy scheme '{other}'."
            )));
        }
    }
    if parsed.fragment().is_some() {
        return Err(ConnectorError::GuardBlocked(
            "Proxy URL must not contain a URL fragment.".into(),
        ));
    }
    if parsed.port() == Some(0) {
        return Err(ConnectorError::GuardBlocked(
            "Proxy URL cannot specify port 0.".into(),
        ));
    }
    match parsed.host() {
        Some(Host::Ipv4(v4)) => {
            if is_disallowed_proxy_ip(IpAddr::V4(v4)) {
                return Err(ConnectorError::GuardBlocked(
                    "Proxy URL cannot target loopback, link-local, metadata, or unspecified IP addresses.".into(),
                ));
            }
        }
        Some(Host::Ipv6(v6)) => {
            if is_disallowed_proxy_ip(IpAddr::V6(v6)) {
                return Err(ConnectorError::GuardBlocked(
                    "Proxy URL cannot target loopback, link-local, metadata, or unspecified IPv6 addresses.".into(),
                ));
            }
        }
        Some(Host::Domain(dom)) => {
            let lower = dom.trim().to_ascii_lowercase();
            let bare = lower.trim_end_matches('.');
            if bare.is_empty()
                || bare == "localhost"
                || bare.ends_with(".localhost")
                || bare == "metadata"
                || bare == "metadata.google.internal"
                || bare == "instance-data"
                || bare.ends_with(".internal")
            {
                return Err(ConnectorError::GuardBlocked(
                    "Proxy URL targets a disallowed local or metadata host.".into(),
                ));
            }
            if let Ok(ip) = bare.parse::<IpAddr>() {
                if is_disallowed_proxy_ip(ip) {
                    return Err(ConnectorError::GuardBlocked(
                        "Proxy URL targets a disallowed local or metadata IP address.".into(),
                    ));
                }
            }
        }
        None => {
            return Err(ConnectorError::GuardBlocked(
                "Proxy URL must include a valid host.".into(),
            ));
        }
    }
    Ok(parsed)
}

pub fn validate_outbound_url_with_loopback(
    raw: &str,
    allow_loopback_http: bool,
) -> Result<Url, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::NotConfigured(
            "Outbound connector URL cannot be empty.".into(),
        ));
    }
    reject_control_or_whitespace(trimmed, "Outbound URL")?;
    if !has_explicit_http_scheme_authority(trimmed) {
        return Err(ConnectorError::GuardBlocked(
            "Outbound URL must use explicit http:// or https:// scheme.".into(),
        ));
    }
    if extract_raw_url_authority_host(trimmed).is_some_and(|h| h.contains('%')) {
        return Err(ConnectorError::GuardBlocked(
            "Outbound URL host must not contain percent-encoded characters.".into(),
        ));
    }
    if extract_raw_url_authority_host(trimmed).is_some_and(has_leading_zero_numeric_label) {
        return Err(ConnectorError::GuardBlocked(
            "Outbound URL cannot use obfuscated or non-canonical numeric IP addresses.".into(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!("Invalid outbound URL: {e}")))
    })?;
    match parsed.host() {
        Some(Host::Ipv4(v4)) => validate_canonical_parsed_ipv4(trimmed, v4)?,
        Some(Host::Domain(dom)) if dom.contains('%') => {
            return Err(ConnectorError::GuardBlocked(
                "Outbound URL host must not contain percent-encoded characters.".into(),
            ));
        }
        _ => {}
    }
    let host = parsed.host_str().ok_or_else(|| {
        ConnectorError::GuardBlocked("Outbound URL must include a valid host.".into())
    })?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if allow_loopback_http && is_loopback_host(host) => Ok(parsed),
        "http" => Err(ConnectorError::GuardBlocked(
            "Plaintext http:// is blocked for remote endpoints; use https://.".into(),
        )),
        other => Err(ConnectorError::GuardBlocked(format!(
            "Unsupported outbound URL scheme '{other}'; only https is allowed."
        ))),
    }
}

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let non_public = v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || o[0] >= 240
        // Azure WireServer / host metadata endpoint
        || o == [168, 63, 129, 16];
    !non_public
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    if v6.to_ipv4().is_some() {
        return false;
    }
    let seg = v6.segments();
    let is_ipv4_translated =
        seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0xffff && seg[5] == 0;
    let is_ula = (seg[0] & 0xfe00) == 0xfc00;
    let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
    let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
    let is_doc =
        (seg[0] == 0x2001 && seg[1] == 0x0db8) || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000);
    let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
    let is_benchmarking = seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000;
    let is_orchid = seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0010;
    let is_orchid_v2 = seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0020;
    let is_discard = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0;
    let is_nat64_well_known = seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0;
    let is_nat64_local = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001;
    // Reject all 6to4 (2002::/16, deprecated RFC 7526) to prevent IPv4 CIDR bypass.
    let is_6to4 = seg[0] == 0x2002;

    !(v6.is_unspecified()
        || v6.is_loopback()
        || v6.is_multicast()
        || is_ula
        || is_link_local
        || is_site_local
        || is_doc
        || is_teredo
        || is_benchmarking
        || is_orchid
        || is_orchid_v2
        || is_discard
        || is_nat64_well_known
        || is_nat64_local
        || is_6to4
        || is_ipv4_translated)
}

/// Returns `true` strictly for globally routable public IPv4/IPv6 addresses.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn has_leading_zero_numeric_label(host: &str) -> bool {
    let bare = host.trim_end_matches('.');
    if bare.is_empty() {
        return false;
    }
    let labels: Vec<&str> = bare.split('.').collect();
    if labels.is_empty() || labels.len() > 4 {
        return false;
    }
    let all_numeric_style = labels.iter().all(|lbl| {
        !lbl.is_empty()
            && (lbl.chars().all(|c| c.is_ascii_digit())
                || lbl
                    .strip_prefix("0x")
                    .or_else(|| lbl.strip_prefix("0X"))
                    .is_some_and(|hex| {
                        !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit())
                    }))
    });
    if !all_numeric_style {
        return false;
    }
    labels.iter().any(|lbl| {
        lbl.len() > 1 && lbl.starts_with('0') || lbl.starts_with("0x") || lbl.starts_with("0X")
    }) || labels.len() < 4
}

pub(crate) fn extract_raw_url_authority_host(raw_url: &str) -> Option<&str> {
    let (_, after_scheme) = raw_url.split_once("://")?;
    let authority = after_scheme
        .split(['/', '\\', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.starts_with('[') {
        host_port.find(']').map(|end| &host_port[1..end])
    } else {
        Some(host_port.split(':').next().unwrap_or(host_port))
    }
}

pub(crate) fn has_explicit_http_scheme_authority(raw_url: &str) -> bool {
    raw_url
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        || raw_url
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
}

pub(crate) fn validate_canonical_parsed_ipv4(
    raw_url: &str,
    v4: Ipv4Addr,
) -> Result<(), ConnectorError> {
    let raw_host = extract_raw_url_authority_host(raw_url).ok_or_else(|| {
        ConnectorError::GuardBlocked("URL is missing an explicit `://` authority host.".into())
    })?;
    if raw_host.contains('%') {
        return Err(ConnectorError::GuardBlocked(
            "URL uses a disallowed obfuscated or percent-encoded host.".into(),
        ));
    }
    let bare = raw_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if bare != v4.to_string() {
        return Err(ConnectorError::GuardBlocked(
            "URL uses a disallowed obfuscated or non-canonical numeric IP address.".into(),
        ));
    }
    Ok(())
}

pub(crate) fn is_obfuscated_ipv4_url_host(raw_url: &str) -> bool {
    extract_raw_url_authority_host(raw_url).is_some_and(|raw_host| {
        let bare = raw_host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.');
        !bare.is_empty() && has_leading_zero_numeric_label(bare)
    })
}

fn validate_external_host_target(raw_host: &str) -> Result<(), ConnectorError> {
    let lower = raw_host.trim().to_ascii_lowercase();
    let bare = lower
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if bare.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "External indicator host cannot be empty.".into(),
        ));
    }
    if bare == "localhost"
        || bare.ends_with(".localhost")
        || bare.ends_with(".local")
        || bare.ends_with(".internal")
        || bare.ends_with(".home.arpa")
        || bare == "metadata"
        || bare == "metadata.google.internal"
        || bare == "instance-data"
    {
        return Err(ConnectorError::GuardBlocked(
            "Blocked outbound enrichment for local or metadata host.".into(),
        ));
    }
    if has_leading_zero_numeric_label(bare) {
        return Err(ConnectorError::GuardBlocked(
            "Blocked outbound enrichment for obfuscated/non-canonical numeric IP.".into(),
        ));
    }
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return Err(ConnectorError::GuardBlocked(
                "Blocked outbound enrichment for non-public IP address.".into(),
            ));
        }
        return Ok(());
    }
    match Host::parse(bare) {
        Ok(Host::Ipv4(v4)) => {
            if !is_public_ip(IpAddr::V4(v4)) {
                return Err(ConnectorError::GuardBlocked(
                    "Blocked outbound enrichment for non-public IPv4 address.".into(),
                ));
            }
        }
        Ok(Host::Ipv6(v6)) => {
            if !is_public_ip(IpAddr::V6(v6)) {
                return Err(ConnectorError::GuardBlocked(
                    "Blocked outbound enrichment for non-public IPv6 address.".into(),
                ));
            }
        }
        Ok(Host::Domain(_)) => {}
        Err(_) => {
            return Err(ConnectorError::GuardBlocked(
                "Blocked outbound enrichment for malformed host/IP indicator.".into(),
            ));
        }
    }
    Ok(())
}

/// Fail-closed validation preventing non-public IPs, obfuscated IPv4 notations
/// (`010.0.0.1`, `127.00.00.01`, `0x7f000001`, `2130706433`, `127.1`), or URLs targeting
/// internal/private/metadata hosts from leaving SOCLens to external OSINT or threat-intel feeds.
pub fn validate_external_ioc_target(
    indicator: &str,
    expected_kind: Option<&str>,
) -> Result<(), ConnectorError> {
    let trimmed = indicator.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(ConnectorError::GuardBlocked(
            "External indicator cannot be empty or contain control characters.".into(),
        ));
    }
    let kind_lower = expected_kind.map(|k| k.trim().to_ascii_lowercase());
    match kind_lower.as_deref() {
        Some("hash" | "sha256" | "sha1" | "md5" | "cve" | "vulnerability") => Ok(()),
        Some("ip" | "ipv4" | "ipv6") => {
            if has_leading_zero_numeric_label(trimmed) {
                return Err(ConnectorError::GuardBlocked(
                    "Blocked non-canonical/obfuscated IP indicator.".into(),
                ));
            }
            let bare = trimmed.trim_start_matches('[').trim_end_matches(']');
            let ip = bare.parse::<IpAddr>().map_err(|_| {
                ConnectorError::GuardBlocked(
                    "Blocked malformed or non-canonical IP indicator.".into(),
                )
            })?;
            if !is_public_ip(ip) {
                return Err(ConnectorError::GuardBlocked(
                    "Blocked outbound enrichment for non-public IP address.".into(),
                ));
            }
            Ok(())
        }
        Some("email") => {
            let (_, domain) = trimmed.rsplit_once('@').ok_or_else(|| {
                ConnectorError::GuardBlocked("Blocked malformed email indicator.".into())
            })?;
            validate_external_host_target(domain)
        }
        Some("url") => {
            if trimmed.chars().any(char::is_whitespace) {
                return Err(ConnectorError::GuardBlocked(
                    "URL indicator cannot contain whitespace.".into(),
                ));
            }
            let raw_host = extract_raw_url_authority_host(trimmed).ok_or_else(|| {
                ConnectorError::GuardBlocked("Blocked malformed URL indicator.".into())
            })?;
            if raw_host.contains('%') {
                return Err(ConnectorError::GuardBlocked(
                    "Blocked obfuscated or percent-encoded URL host.".into(),
                ));
            }
            validate_external_host_target(raw_host)?;
            let parsed = Url::parse(trimmed).map_err(|_| {
                ConnectorError::GuardBlocked("Blocked malformed URL indicator.".into())
            })?;
            match parsed.host() {
                Some(Host::Ipv4(v4)) => {
                    validate_canonical_parsed_ipv4(trimmed, v4)?;
                    if !is_public_ip(IpAddr::V4(v4)) {
                        return Err(ConnectorError::GuardBlocked(
                            "Blocked outbound enrichment for non-public IP address.".into(),
                        ));
                    }
                    Ok(())
                }
                Some(Host::Ipv6(v6)) => {
                    if !is_public_ip(IpAddr::V6(v6)) {
                        return Err(ConnectorError::GuardBlocked(
                            "Blocked outbound enrichment for non-public IP address.".into(),
                        ));
                    }
                    Ok(())
                }
                Some(Host::Domain(dom)) => validate_external_host_target(dom),
                None => Err(ConnectorError::GuardBlocked(
                    "URL indicator missing host.".into(),
                )),
            }
        }
        _ => {
            let has_scheme_without_authority = !trimmed.contains("://")
                && (trimmed
                    .get(..5)
                    .is_some_and(|p| p.eq_ignore_ascii_case("http:"))
                    || trimmed
                        .get(..6)
                        .is_some_and(|p| p.eq_ignore_ascii_case("https:")));
            if has_scheme_without_authority {
                return Err(ConnectorError::GuardBlocked(
                    "Blocked malformed URL indicator missing `://` authority.".into(),
                ));
            }
            if trimmed.contains("://") {
                if trimmed.chars().any(char::is_whitespace) {
                    return Err(ConnectorError::GuardBlocked(
                        "URL indicator cannot contain whitespace.".into(),
                    ));
                }
                if let Some(raw_host) = extract_raw_url_authority_host(trimmed) {
                    if raw_host.contains('%') {
                        return Err(ConnectorError::GuardBlocked(
                            "Blocked obfuscated or percent-encoded URL host.".into(),
                        ));
                    }
                    validate_external_host_target(raw_host)?;
                } else {
                    return Err(ConnectorError::GuardBlocked(
                        "Blocked malformed URL indicator.".into(),
                    ));
                }
                if let Ok(parsed) = Url::parse(trimmed) {
                    match parsed.host() {
                        Some(Host::Ipv4(v4)) => {
                            validate_canonical_parsed_ipv4(trimmed, v4)?;
                            if !is_public_ip(IpAddr::V4(v4)) {
                                return Err(ConnectorError::GuardBlocked(
                                    "Blocked outbound enrichment for non-public IP address.".into(),
                                ));
                            }
                        }
                        Some(Host::Ipv6(v6)) => {
                            if !is_public_ip(IpAddr::V6(v6)) {
                                return Err(ConnectorError::GuardBlocked(
                                    "Blocked outbound enrichment for non-public IP address.".into(),
                                ));
                            }
                        }
                        Some(Host::Domain(dom)) => validate_external_host_target(dom)?,
                        None => {
                            return Err(ConnectorError::GuardBlocked(
                                "Blocked malformed URL indicator.".into(),
                            ));
                        }
                    }
                    return Ok(());
                }
                return Err(ConnectorError::GuardBlocked(
                    "Blocked malformed URL indicator.".into(),
                ));
            }
            if let Some((_, domain)) = trimmed.rsplit_once('@') {
                return validate_external_host_target(domain);
            }
            validate_external_host_target(trimmed)
        }
    }
}

/// Read an HTTP response body with a strict byte cap and parse as JSON.
pub async fn read_bounded_json(
    res: Response,
    max_bytes: usize,
) -> Result<serde_json::Value, ConnectorError> {
    let body = read_bounded_text(res, max_bytes).await?;
    serde_json::from_str(&body)
        .map_err(|e| ConnectorError::Http(redact_secrets(&format!("Invalid JSON response: {e}"))))
}

/// Strictly validate a user-supplied public HTTPS URL against SSRF vectors.
pub fn validate_public_https_url(raw: &str) -> Result<Url, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "Public HTTPS URL cannot be empty.".into(),
        ));
    }
    if trimmed.len() > MAX_URL_LEN {
        return Err(ConnectorError::GuardBlocked(format!(
            "Public HTTPS URL exceeds {MAX_URL_LEN} characters."
        )));
    }
    reject_control_or_whitespace(trimmed, "Public HTTPS URL")?;
    if !trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        return Err(ConnectorError::GuardBlocked(
            "URL must use https://.".into(),
        ));
    }
    if extract_raw_url_authority_host(trimmed).is_some_and(|h| h.contains('%')) {
        return Err(ConnectorError::GuardBlocked(
            "URL host must not contain percent-encoded characters.".into(),
        ));
    }
    if is_obfuscated_ipv4_url_host(trimmed) {
        return Err(ConnectorError::GuardBlocked(
            "URL uses a disallowed obfuscated or non-canonical numeric IP address.".into(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| ConnectorError::GuardBlocked(format!("Invalid URL: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(ConnectorError::GuardBlocked(
            "URL must use https://.".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConnectorError::GuardBlocked(
            "URL must not contain embedded credentials.".into(),
        ));
    }
    match parsed.host() {
        Some(Host::Ipv4(v4)) => {
            validate_canonical_parsed_ipv4(trimmed, v4)?;
            if !is_public_ip(IpAddr::V4(v4)) {
                return Err(ConnectorError::GuardBlocked(
                    "URL cannot target loopback, private, link-local, documentation, or reserved IP addresses.".into(),
                ));
            }
        }
        Some(Host::Ipv6(v6)) => {
            if !is_public_ip(IpAddr::V6(v6)) {
                return Err(ConnectorError::GuardBlocked(
                    "URL cannot target loopback, private, link-local, NAT64, or reserved IPv6 addresses.".into(),
                ));
            }
        }
        Some(Host::Domain(dom)) => {
            if dom.contains('%') {
                return Err(ConnectorError::GuardBlocked(
                    "URL host must not contain percent-encoded characters.".into(),
                ));
            }
            let lower = dom.trim().to_ascii_lowercase();
            let bare = lower.trim_end_matches('.');
            if bare.is_empty()
                || bare == "localhost"
                || bare.ends_with(".localhost")
                || bare.ends_with(".local")
                || bare.ends_with(".internal")
                || bare.ends_with(".home.arpa")
                || bare == "metadata"
                || bare == "metadata.google.internal"
                || bare == "instance-data"
            {
                return Err(ConnectorError::GuardBlocked(
                    "URL targets a disallowed local or metadata host.".into(),
                ));
            }
            if let Ok(ip) = bare.parse::<IpAddr>() {
                if !is_public_ip(ip) {
                    return Err(ConnectorError::GuardBlocked(
                        "URL targets a non-public IP address.".into(),
                    ));
                }
            } else if !bare.contains('.') {
                return Err(ConnectorError::GuardBlocked(
                    "URL must use a fully qualified public domain name.".into(),
                ));
            }
        }
        None => {
            return Err(ConnectorError::GuardBlocked(
                "URL is missing a host.".into(),
            ));
        }
    }
    Ok(parsed)
}

/// Verify that every DNS-resolved socket address targets a public IP (fail closed on any violation).
pub fn validate_resolved_addrs(
    host: &str,
    addrs: &[SocketAddr],
) -> Result<Vec<SocketAddr>, ConnectorError> {
    if addrs.is_empty() {
        return Err(ConnectorError::GuardBlocked(format!(
            "DNS resolution returned no addresses for '{host}'."
        )));
    }
    for addr in addrs {
        if !is_public_ip(addr.ip()) {
            return Err(ConnectorError::GuardBlocked(format!(
                "Host '{host}' resolved to a disallowed non-public IP address."
            )));
        }
    }
    Ok(addrs.to_vec())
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
    let parsed = validate_public_https_url(raw_url)?;
    let port = parsed.port_or_known_default().unwrap_or(443);
    let mut builder = configure_client_builder(
        opts.verify_ssl,
        opts.ca_bundle_path,
        opts.https_proxy,
        opts.timeout_secs,
        opts.connect_timeout_secs,
    )?;

    match parsed.host() {
        Some(Host::Domain(dom)) => {
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((dom, port))
                .await
                .map_err(|e| {
                    ConnectorError::Http(redact_secrets(&format!(
                        "DNS resolution failed for '{dom}': {e}"
                    )))
                })?
                .collect();
            let verified = validate_resolved_addrs(dom, &resolved)?;
            builder = builder.resolve_to_addrs(dom, &verified);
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

    let client = builder
        .build()
        .map_err(|e| ConnectorError::Http(redact_secrets(&format!("Client build error: {e}"))))?;
    Ok((client, parsed))
}

/// Stream an HTTP response body incrementally and abort immediately if total bytes exceed `max_bytes`.
pub async fn read_bounded_text(
    mut res: Response,
    max_bytes: usize,
) -> Result<String, ConnectorError> {
    if let Some(len) = res.content_length() {
        if len > max_bytes as u64 {
            return Err(ConnectorError::GuardBlocked(format!(
                "HTTP response exceeds maximum allowed size ({max_bytes} bytes)."
            )));
        }
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ConnectorError::GuardBlocked(format!(
                "HTTP response exceeds maximum allowed size ({max_bytes} bytes)."
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Validate that a single URL path segment contains no traversal/query/fragment characters,
/// then percent-encode it per RFC 3986.
pub fn validate_and_encode_path_segment(segment: &str) -> Result<String, ConnectorError> {
    let trimmed = segment.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "URL path segment cannot be empty.".into(),
        ));
    }
    if trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('%')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ConnectorError::GuardBlocked(
            "URL path segment contains forbidden traversal or delimiter characters.".into(),
        ));
    }
    Ok(encode_path_segment(trimmed))
}

/// Percent-encode a single URL path segment per RFC 3986 unreserved characters.
pub fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
#[path = "http_client_tests.rs"]
mod tests;
