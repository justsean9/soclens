use super::ioc_guards::{has_leading_zero_numeric_label, is_public_ip};
use super::{is_disallowed_metadata_domain, is_disallowed_metadata_ip};
use crate::ConnectorError;
use soclens_core::redaction::redact_secrets;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use url::{Host, Url};

pub(super) const MAX_URL_LEN: usize = 2048;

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

/// Validate an Ollama LLM base URL, permitting both `http://` and `https://`
/// (including non-loopback local/LAN hosts) while strictly blocking cloud metadata,
/// link-local, reserved, obfuscated numeric IPs, embedded credentials, and query/fragment smuggling.
pub fn validate_ollama_base_url(raw: &str) -> Result<Url, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_URL_LEN {
        return Err(ConnectorError::GuardBlocked(format!(
            "Ollama base URL exceeds {MAX_URL_LEN} characters."
        )));
    }
    if trimmed.contains('\\') {
        return Err(ConnectorError::GuardBlocked(
            "Ollama base URL must not contain backslashes.".into(),
        ));
    }
    let parsed = validate_outbound_url_inner(trimmed, true, true)?;
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConnectorError::GuardBlocked(
            "Ollama base URL must not contain query or fragment.".into(),
        ));
    }
    Ok(parsed)
}

pub(super) fn reject_control_or_whitespace(raw: &str, label: &str) -> Result<(), ConnectorError> {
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
    if is_disallowed_metadata_ip(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_disallowed_proxy_ip(IpAddr::V4(v4));
            }
            v6.to_ipv4().is_some() || v6.is_loopback()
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
                || bare.ends_with(".internal")
                || is_disallowed_metadata_domain(bare)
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
    validate_outbound_url_inner(raw, allow_loopback_http, false)
}

fn validate_outbound_url_inner(
    raw: &str,
    allow_loopback_http: bool,
    allow_remote_http: bool,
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
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConnectorError::GuardBlocked(
            "Outbound URL must not contain embedded credentials.".into(),
        ));
    }
    match parsed.host() {
        Some(Host::Ipv4(v4)) => {
            validate_canonical_parsed_ipv4(trimmed, v4)?;
            if is_disallowed_metadata_ip(IpAddr::V4(v4)) {
                return Err(ConnectorError::GuardBlocked(
                    "Outbound URL cannot target link-local, metadata, or reserved IP addresses."
                        .into(),
                ));
            }
        }
        Some(Host::Ipv6(v6)) => {
            if is_disallowed_metadata_ip(IpAddr::V6(v6)) {
                return Err(ConnectorError::GuardBlocked(
                    "Outbound URL cannot target link-local, metadata, NAT64, or reserved IPv6 addresses."
                        .into(),
                ));
            }
        }
        Some(Host::Domain(dom)) => {
            if dom.contains('%') {
                return Err(ConnectorError::GuardBlocked(
                    "Outbound URL host must not contain percent-encoded characters.".into(),
                ));
            }
            if is_disallowed_metadata_domain(dom) {
                return Err(ConnectorError::GuardBlocked(
                    "Outbound URL targets a disallowed metadata host.".into(),
                ));
            }
            if let Ok(ip) = dom.trim_end_matches('.').parse::<IpAddr>() {
                if is_disallowed_metadata_ip(ip) {
                    return Err(ConnectorError::GuardBlocked(
                        "Outbound URL targets a disallowed metadata or link-local IP address."
                            .into(),
                    ));
                }
            }
        }
        None => {}
    }
    let host = parsed.host_str().ok_or_else(|| {
        ConnectorError::GuardBlocked("Outbound URL must include a valid host.".into())
    })?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if allow_remote_http || (allow_loopback_http && is_loopback_host(host)) => {
            Ok(parsed)
        }
        "http" => Err(ConnectorError::GuardBlocked(
            "Plaintext http:// is blocked for remote endpoints; use https://.".into(),
        )),
        other => Err(ConnectorError::GuardBlocked(format!(
            "Unsupported outbound URL scheme '{other}'; only https is allowed."
        ))),
    }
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
                || is_disallowed_metadata_domain(bare)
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
