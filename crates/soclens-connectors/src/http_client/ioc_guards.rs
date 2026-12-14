use super::url_guards::{extract_raw_url_authority_host, validate_canonical_parsed_ipv4};
use super::{is_disallowed_metadata_domain, is_disallowed_metadata_ip};
use crate::ConnectorError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::{Host, Url};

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
        || is_disallowed_metadata_ip(IpAddr::V4(v4));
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

pub(super) fn has_leading_zero_numeric_label(host: &str) -> bool {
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
        || is_disallowed_metadata_domain(bare)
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
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err(ConnectorError::GuardBlocked(
                    "Blocked URL indicator containing embedded credentials.".into(),
                ));
            }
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
