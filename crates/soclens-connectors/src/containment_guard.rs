//! Shared fail-closed containment guardrails for IP/CIDR blocklists,
//! canonical email/domain targets, protected org allowlists, and block TTL bounds.

use crate::http_client::{is_public_ip, validate_external_ioc_target};
use crate::ConnectorError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const DEFAULT_BLOCK_DURATION_DAYS: u32 = 30;
pub const MAX_BLOCK_DURATION_DAYS: u32 = 365;

fn guard(msg: impl Into<String>) -> ConnectorError {
    ConnectorError::GuardBlocked(msg.into())
}

pub(crate) fn is_forbidden_invisible_unicode(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2060}'
            | '\u{FEFF}'
    )
}

fn check_clean_token<'a>(raw: &'a str, label: &str) -> Result<&'a str, ConnectorError> {
    if raw.chars().any(char::is_control) {
        return Err(guard(format!("{label} cannot contain control characters.")));
    }
    if raw.chars().any(is_forbidden_invisible_unicode) {
        return Err(guard(format!(
            "{label} cannot contain invisible or BiDi Unicode characters."
        )));
    }
    let t = raw.trim();
    if t.is_empty() {
        return Err(guard(format!("{label} cannot be empty.")));
    }
    if t.chars().any(char::is_whitespace) {
        return Err(guard(format!("{label} cannot contain whitespace.")));
    }
    Ok(t)
}

fn has_obfuscated_ipv4_label(raw: &str) -> bool {
    let labels: Vec<&str> = raw.split('.').collect();
    if labels.is_empty() || labels.len() > 4 {
        return false;
    }
    let numeric_style = labels.iter().all(|lbl| {
        !lbl.is_empty()
            && (lbl.chars().all(|c| c.is_ascii_digit())
                || lbl
                    .strip_prefix("0x")
                    .or_else(|| lbl.strip_prefix("0X"))
                    .is_some_and(|hex| {
                        !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit())
                    }))
    });
    if !numeric_style {
        return false;
    }
    labels.iter().any(|lbl| {
        (lbl.len() > 1 && lbl.starts_with('0')) || lbl.starts_with("0x") || lbl.starts_with("0X")
    }) || labels.len() < 4
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 @ IpAddr::V4(_) => v4,
    }
}

fn ipv4_matches(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix >= 32 {
        return ip == net;
    }
    let mask = u32::MAX << (32 - prefix);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn ipv6_matches(ip: Ipv6Addr, net: Ipv6Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix >= 128 {
        return ip == net;
    }
    let mask = u128::MAX << (128 - prefix);
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

/// Split a comma/semicolon/newline-delimited allowlist string into trimmed non-empty entries.
pub fn parse_protected_list(raw: &str) -> Vec<String> {
    raw.split([',', ';', '\n', '\r'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Parse a canonical IPv4/IPv6 CIDR (`a.b.c.d/0..=32` or `v6/0..=128`) or bare IP (`/32` or `/128`),
/// rejecting obfuscated, bracketed, control, or malformed inputs and normalizing `::ffff:a.b.c.d`.
pub fn parse_cidr(raw: &str) -> Result<(IpAddr, u8), ConnectorError> {
    let t = check_clean_token(raw, "CIDR")?;
    if t.contains('[') || t.contains(']') {
        return Err(guard("CIDR cannot contain bracket characters."));
    }
    if let Some((addr_str, prefix_str)) = t.split_once('/') {
        if addr_str.is_empty() || prefix_str.is_empty() || prefix_str.contains('/') {
            return Err(guard(format!("Malformed CIDR '{t}'.")));
        }
        if !prefix_str.bytes().all(|b| b.is_ascii_digit())
            || (prefix_str.len() > 1 && prefix_str.starts_with('0'))
        {
            return Err(guard(format!("Invalid CIDR prefix length in '{t}'.")));
        }
        if has_obfuscated_ipv4_label(addr_str) {
            return Err(guard(format!("Obfuscated IP rejected in CIDR '{t}'.")));
        }
        let addr: IpAddr = addr_str
            .parse()
            .map_err(|_| guard(format!("Invalid IP address in CIDR '{t}'.")))?;
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|_| guard(format!("Invalid CIDR prefix length in '{t}'.")))?;
        match addr {
            IpAddr::V4(_) if prefix <= 32 => Ok((addr, prefix)),
            IpAddr::V6(v6) if prefix <= 128 => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if prefix >= 96 {
                        return Ok((IpAddr::V4(v4), prefix - 96));
                    }
                }
                Ok((IpAddr::V6(v6), prefix))
            }
            _ => Err(guard(format!("CIDR prefix out of range in '{t}'."))),
        }
    } else {
        if has_obfuscated_ipv4_label(t) {
            return Err(guard(format!("Obfuscated IP rejected in CIDR '{t}'.")));
        }
        let addr: IpAddr = t
            .parse()
            .map_err(|_| guard(format!("Invalid IP/CIDR entry '{t}'.")))?;
        let norm = normalize_ip(addr);
        let prefix = match norm {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Ok((norm, prefix))
    }
}

/// Check whether `ip` falls inside `cidr`, handling `/0` safely, normalizing IPv4-mapped IPv6
/// symmetrically across all IPv4 and IPv6 CIDRs, and matching 6to4 embedded IPv4 against IPv4 CIDRs.
pub fn ip_matches_cidr(ip: IpAddr, cidr: &str) -> Result<bool, ConnectorError> {
    let (net, prefix) = parse_cidr(cidr)?;
    let norm_ip = normalize_ip(ip);
    match (norm_ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => Ok(ipv4_matches(a, b, prefix)),
        (IpAddr::V6(a), IpAddr::V6(b)) => Ok(ipv6_matches(a, b, prefix)),
        (IpAddr::V6(a), IpAddr::V4(b)) => {
            let seg = a.segments();
            if seg[0] == 0x2002 {
                let embedded = Ipv4Addr::from((u32::from(seg[1]) << 16) | u32::from(seg[2]));
                return Ok(ipv4_matches(embedded, b, prefix));
            }
            Ok(false)
        }
        (IpAddr::V4(_), IpAddr::V6(_)) => Ok(false),
    }
}

/// Validate a public containment IP against non-public/obfuscated ranges and protected org CIDRs.
pub fn validate_containment_ip(
    ip: &str,
    protected_cidrs: &[String],
) -> Result<String, ConnectorError> {
    let t = check_clean_token(ip, "Containment IP")?;
    validate_external_ioc_target(t, Some("ip"))?;
    let bare = t.trim_start_matches('[').trim_end_matches(']');
    let parsed: IpAddr = bare
        .parse()
        .map_err(|_| guard("Invalid containment IP address."))?;
    if !is_public_ip(parsed) {
        return Err(guard("Blocked containment for non-public IP address."));
    }
    let canonical = normalize_ip(parsed).to_string();
    for cidr in protected_cidrs {
        if ip_matches_cidr(parsed, cidr)? {
            return Err(guard(format!(
                "Containment blocked: IP '{canonical}' matches protected CIDR '{cidr}'."
            )));
        }
    }
    Ok(canonical)
}

fn validate_domain_syntax(raw: &str, label: &str) -> Result<String, ConnectorError> {
    let t = check_clean_token(raw, label)?;
    if t.contains('*') {
        return Err(guard(format!("{label} cannot contain wildcards '*'.")));
    }
    if t.len() > 253 {
        return Err(guard(format!("{label} exceeds 253 characters.")));
    }
    if !t.is_ascii()
        || t.starts_with('.')
        || t.ends_with('.')
        || t.contains("..")
        || !t.contains('.')
    {
        return Err(guard(format!("{label} must be a canonical FQDN.")));
    }
    if t.parse::<IpAddr>().is_ok() || has_obfuscated_ipv4_label(t) {
        return Err(guard(format!("{label} cannot be an IP address.")));
    }
    let labels: Vec<&str> = t.split('.').collect();
    for seg in &labels {
        if seg.is_empty()
            || seg.len() > 63
            || seg.starts_with('-')
            || seg.ends_with('-')
            || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(guard(format!(
                "{label} contains an invalid DNS label '{seg}'."
            )));
        }
    }
    let tld = labels.last().copied().unwrap_or("");
    if tld.bytes().all(|b| b.is_ascii_digit()) {
        return Err(guard(format!("{label} cannot use a numeric-only TLD.")));
    }
    Ok(t.to_ascii_lowercase())
}

fn is_disallowed_local_domain(lower_fqdn: &str) -> bool {
    lower_fqdn == "localhost"
        || lower_fqdn.ends_with(".localhost")
        || lower_fqdn == "local"
        || lower_fqdn.ends_with(".local")
        || lower_fqdn == "internal"
        || lower_fqdn.ends_with(".internal")
        || lower_fqdn == "home.arpa"
        || lower_fqdn.ends_with(".home.arpa")
        || lower_fqdn == "localdomain"
        || lower_fqdn.ends_with(".localdomain")
        || lower_fqdn == "arpa"
        || lower_fqdn == "in-addr.arpa"
        || lower_fqdn.ends_with(".in-addr.arpa")
        || lower_fqdn.ends_with(".ip6.arpa")
        || lower_fqdn == "metadata"
        || lower_fqdn == "metadata.google.internal"
        || lower_fqdn == "instance-data"
}

fn validate_canonical_email(raw: &str) -> Result<(String, String), ConnectorError> {
    if raw.len() > 320 {
        return Err(guard("Email block target exceeds 320 characters."));
    }
    let (local, domain_raw) = raw
        .split_once('@')
        .ok_or_else(|| guard("Malformed email address."))?;
    if domain_raw.contains('@')
        || local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return Err(guard("Email block target has an invalid local-part."));
    }
    let local_valid = local.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '!' | '#'
                    | '$'
                    | '%'
                    | '&'
                    | '\''
                    | '+'
                    | '-'
                    | '/'
                    | '='
                    | '?'
                    | '^'
                    | '_'
                    | '`'
                    | '{'
                    | '|'
                    | '}'
                    | '~'
                    | '.'
            )
    });
    if !local_valid {
        return Err(guard(
            "Email block target contains unsupported local-part characters.",
        ));
    }
    let domain = validate_domain_syntax(domain_raw, "Email domain")?;
    if is_disallowed_local_domain(&domain) {
        return Err(guard(
            "Blocked containment targeting local or reserved email domain.",
        ));
    }
    let canonical = format!("{}@{domain}", local.to_ascii_lowercase());
    Ok((canonical, domain))
}

/// Validate an email address or FQDN containment target against syntax/local guards
/// and fail closed on malformed or matching `protected_domains` (exact or subdomain).
pub fn validate_email_or_domain_block_target(
    target: &str,
    protected_domains: &[String],
) -> Result<String, ConnectorError> {
    let mut validated_protected = Vec::with_capacity(protected_domains.len());
    for entry in protected_domains {
        validated_protected.push(validate_domain_syntax(entry, "Protected email domain")?);
    }

    let clean = check_clean_token(target, "Email/domain block target")?;
    if clean.contains('*') {
        return Err(guard(
            "Email/domain block target cannot contain wildcards '*'.",
        ));
    }
    let (canonical, target_domain) = if clean.contains('@') {
        validate_canonical_email(clean)?
    } else {
        let dom = validate_domain_syntax(clean, "Domain block target")?;
        if is_disallowed_local_domain(&dom) {
            return Err(guard(
                "Blocked containment targeting local or reserved domain.",
            ));
        }
        (dom.clone(), dom)
    };

    for pd in &validated_protected {
        if &target_domain == pd || target_domain.ends_with(&format!(".{pd}")) {
            return Err(guard(format!(
                "Containment blocked: target '{canonical}' matches protected domain '{pd}'."
            )));
        }
    }
    Ok(canonical)
}

/// Resolve and enforce containment block duration in days (`1..=365`, default `30`),
/// failing closed on malformed settings or requested durations exceeding the maximum.
pub fn resolve_block_duration_days(
    requested_days: Option<u32>,
    max_days_setting: Option<&str>,
) -> Result<u32, ConnectorError> {
    let max_days = match max_days_setting {
        Some(orig)
            if orig
                .chars()
                .any(|c| c.is_control() || is_forbidden_invisible_unicode(c)) =>
        {
            return Err(guard(
                "Invalid max_ip_block_duration_days setting; expected integer 1..=365.",
            ));
        }
        Some(orig) => {
            let raw = orig.trim();
            if raw.is_empty() {
                DEFAULT_BLOCK_DURATION_DAYS
            } else if !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err(guard(
                    "Invalid max_ip_block_duration_days setting; expected integer 1..=365.",
                ));
            } else {
                let parsed = raw.parse::<u32>().map_err(|_| {
                    guard("Invalid max_ip_block_duration_days setting; expected integer 1..=365.")
                })?;
                if !(1..=MAX_BLOCK_DURATION_DAYS).contains(&parsed) {
                    return Err(guard(format!(
                        "Invalid max_ip_block_duration_days '{parsed}'; must be within 1..={MAX_BLOCK_DURATION_DAYS}."
                    )));
                }
                parsed
            }
        }
        None => DEFAULT_BLOCK_DURATION_DAYS,
    };

    match requested_days {
        None => Ok(DEFAULT_BLOCK_DURATION_DAYS.min(max_days)),
        Some(days) => {
            if !(1..=MAX_BLOCK_DURATION_DAYS).contains(&days) {
                return Err(guard(format!(
                    "Block duration {days} days must be within 1..={MAX_BLOCK_DURATION_DAYS}."
                )));
            }
            if days > max_days {
                return Err(guard(format!(
                    "Requested block duration {days} days exceeds maximum allowed ({max_days} days)."
                )));
            }
            Ok(days)
        }
    }
}
