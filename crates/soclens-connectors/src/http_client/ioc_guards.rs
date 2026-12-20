use super::url_guards::{
    extract_raw_url_authority_host, has_explicit_http_scheme_authority,
    validate_canonical_parsed_ipv4,
};
use super::{
    contains_forbidden_invisible_char, is_disallowed_metadata_domain, is_disallowed_metadata_ip,
};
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
    // Enforce IANA IPv6 Global Unicast (2000::/3) after handling IPv4-mapped/compatible forms.
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }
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

fn check_host_blocklists(norm: &str) -> Result<(), ConnectorError> {
    if norm.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "External indicator host cannot be empty.".into(),
        ));
    }
    if norm == "localhost"
        || norm.ends_with(".localhost")
        || norm.ends_with(".local")
        || norm.ends_with(".internal")
        || norm == "home.arpa"
        || norm.ends_with(".home.arpa")
        || is_disallowed_metadata_domain(norm)
    {
        return Err(ConnectorError::GuardBlocked(
            "Blocked outbound enrichment for local or metadata host.".into(),
        ));
    }
    if has_leading_zero_numeric_label(norm) {
        return Err(ConnectorError::GuardBlocked(
            "Blocked outbound enrichment for obfuscated/non-canonical numeric IP.".into(),
        ));
    }
    if let Ok(ip) = norm.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return Err(ConnectorError::GuardBlocked(
                "Blocked outbound enrichment for non-public IP address.".into(),
            ));
        }
    }
    Ok(())
}

fn validate_external_host_target(raw_host: &str) -> Result<(), ConnectorError> {
    if raw_host.contains('%') {
        return Err(ConnectorError::GuardBlocked(
            "Blocked obfuscated or percent-encoded host indicator.".into(),
        ));
    }
    let lower = raw_host.trim().to_ascii_lowercase();
    // Only accept square brackets around canonical IPv6 literals, never domains or IPv4.
    let bare = if lower.starts_with('[') || lower.ends_with(']') {
        let inner = lower
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .ok_or_else(|| {
                ConnectorError::GuardBlocked("Blocked malformed bracketed host indicator.".into())
            })?;
        if inner.parse::<Ipv6Addr>().is_err() {
            return Err(ConnectorError::GuardBlocked(
                "Blocked malformed bracketed non-IPv6 host indicator.".into(),
            ));
        }
        inner
    } else {
        lower.trim_end_matches('.')
    };
    check_host_blocklists(bare)?;
    if bare.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    match Host::parse(bare) {
        Ok(Host::Ipv4(_)) | Ok(Host::Ipv6(_)) => {
            // Canonical public IPv4/IPv6 already succeeded in `bare.parse::<IpAddr>()` above;
            // any IP parsed only via Host::parse is non-canonical/obfuscated (e.g. IDNA-dot or
            // fullwidth octal/shorthand notation) and must fail closed.
            return Err(ConnectorError::GuardBlocked(
                "Blocked outbound enrichment for non-canonical or obfuscated IP address.".into(),
            ));
        }
        Ok(Host::Domain(dom)) => {
            let norm = dom.trim_end_matches('.').to_ascii_lowercase();
            if norm.is_empty()
                || norm.starts_with('.')
                || norm.contains("..")
                || !norm.contains('.')
            {
                return Err(ConnectorError::GuardBlocked(
                    "Blocked outbound enrichment for malformed or single-label internal hostname."
                        .into(),
                ));
            }
            check_host_blocklists(&norm)?;
        }
        Err(_) => {
            return Err(ConnectorError::GuardBlocked(
                "Blocked outbound enrichment for malformed host/IP indicator.".into(),
            ));
        }
    }
    Ok(())
}

fn lossy_percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn has_nested_credentialed_url(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !matches!(bytes[i], b':' | b'/') {
            i += 1;
            continue;
        }
        let sep_len = if raw[i..].starts_with("://") {
            3
        } else if (raw[i..].starts_with(":/") || raw[i..].starts_with(":\\")) && i > 0 {
            let mut s = i;
            while s > 0
                && (bytes[s - 1].is_ascii_alphanumeric()
                    || matches!(bytes[s - 1], b'+' | b'-' | b'.'))
            {
                s -= 1;
            }
            if s < i && bytes[s].is_ascii_alphabetic() {
                2
            } else {
                0
            }
        } else if raw[i..].starts_with("//")
            && soclens_core::redaction::is_protocol_relative_boundary(raw, i)
        {
            2
        } else {
            0
        };

        if sep_len == 0 {
            i += 1;
            continue;
        }

        let mut after_start = i + sep_len;
        while after_start < bytes.len() && matches!(bytes[after_start], b'/' | b'\\') {
            after_start += 1;
        }
        let after = &raw[after_start..];
        let in_query = raw[..i]
            .chars()
            .rev()
            .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '<' | '>'))
            .any(|c| c == '?');
        let mut auth_end = after.len();
        for (idx, c) in after.char_indices() {
            if c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#' | '"' | '\'' | '<' | '>') {
                auth_end = idx;
                break;
            }
            if c == '&' && in_query {
                let before_amp = &after[..idx];
                let after_amp = &after[idx + 1..];
                if soclens_core::redaction::starts_with_query_param_key(after_amp)
                    && (before_amp.contains('@')
                        || soclens_core::redaction::is_complete_authority_host_before_amp(
                            before_amp,
                        ))
                {
                    auth_end = idx;
                    break;
                }
            }
        }
        let authority = &after[..auth_end];
        if authority.contains('@') || authority.to_ascii_lowercase().contains("%40") {
            return true;
        }
        i = after_start;
    }
    false
}

fn contains_embedded_secret(input: &str) -> bool {
    // Reject already-redacted placeholders (e.g. `[REDACTED]@example.com`, `[REDACTED_SLACK_WEBHOOK]`)
    // case-insensitively so redacted chat prompts never leak surrounding hosts/URLs to OSINT.
    if input.to_ascii_uppercase().contains("[REDACTED") {
        return true;
    }
    if soclens_core::redaction::redact_secrets(input) != input || has_nested_credentialed_url(input)
    {
        return true;
    }
    let refanged = soclens_core::ioc::refang_text(input);
    if soclens_core::redaction::redact_secrets(&refanged) != refanged
        || has_nested_credentialed_url(&refanged)
    {
        return true;
    }
    if refanged.contains('%') {
        let decoded = lossy_percent_decode_once(&refanged);
        if decoded.to_ascii_uppercase().contains("[REDACTED")
            || soclens_core::redaction::redact_secrets(&decoded) != decoded
            || has_nested_credentialed_url(&decoded)
        {
            return true;
        }
    }
    false
}

fn validate_external_url_target(trimmed: &str) -> Result<(), ConnectorError> {
    if trimmed.chars().any(char::is_whitespace) {
        return Err(ConnectorError::GuardBlocked(
            "URL indicator cannot contain whitespace.".into(),
        ));
    }
    if contains_embedded_secret(trimmed) {
        return Err(ConnectorError::GuardBlocked(
            "Blocked outbound enrichment for URL containing embedded credentials or secrets."
                .into(),
        ));
    }
    if !has_explicit_http_scheme_authority(trimmed) {
        return Err(ConnectorError::GuardBlocked(
            "Blocked URL indicator missing explicit `http://` or `https://` authority.".into(),
        ));
    }
    let raw_host = extract_raw_url_authority_host(trimmed)
        .ok_or_else(|| ConnectorError::GuardBlocked("Blocked malformed URL indicator.".into()))?;
    if raw_host.contains('%') {
        return Err(ConnectorError::GuardBlocked(
            "Blocked obfuscated or percent-encoded URL host.".into(),
        ));
    }
    validate_external_host_target(raw_host)?;
    let parsed = Url::parse(trimmed)
        .map_err(|_| ConnectorError::GuardBlocked("Blocked malformed URL indicator.".into()))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ConnectorError::GuardBlocked(format!(
            "Blocked unsupported URL scheme '{}' for external OSINT enrichment.",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConnectorError::GuardBlocked(
            "Blocked URL indicator containing embedded credentials.".into(),
        ));
    }
    // Re-run secret/webhook/credential detection on the WHATWG-normalized URL so backslash
    // paths (`\`), dot-segments (`/./`, `/../`), and UTS #46 / IDNA fullwidth host mappings
    // cannot bypass raw-string secret detection.
    if contains_embedded_secret(parsed.as_str()) {
        return Err(ConnectorError::GuardBlocked(
            "Blocked outbound enrichment for normalized URL containing embedded credentials or secrets."
                .into(),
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

fn is_canonical_hex(trimmed: &str, len: usize) -> bool {
    trimmed.len() == len && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_canonical_cve(trimmed: &str) -> bool {
    let Some(rest) = trimmed
        .get(..4)
        .filter(|p| p.eq_ignore_ascii_case("cve-"))
        .and_then(|_| trimmed.get(4..))
    else {
        return false;
    };
    if let Some((year, num)) = rest.split_once('-') {
        return year.len() == 4
            && year.bytes().all(|b| b.is_ascii_digit())
            && (4..=7).contains(&num.len())
            && num.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn is_canonical_hash_or_cve(trimmed: &str) -> bool {
    matches!(trimmed.len(), 32 | 40 | 64) && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        || is_canonical_cve(trimmed)
}

fn validate_email_local_part(local: &str) -> Result<(), ConnectorError> {
    if local.is_empty()
        || local.chars().any(|c| {
            matches!(c, ':' | '/' | '\\' | '@' | '%' | '[' | ']')
                || c.is_whitespace()
                || c.is_control()
        })
    {
        return Err(ConnectorError::GuardBlocked(
            "Blocked malformed or credentialed email/userinfo indicator.".into(),
        ));
    }
    Ok(())
}

fn has_disallowed_scheme_without_authority(trimmed: &str) -> bool {
    let Some((scheme, rest)) = trimmed.split_once(':') else {
        return false;
    };
    // Only exempt when the scheme's own colon is immediately followed by `//`;
    // a later `://` in a query or fragment (e.g. `https:010.0.0.1#://8.0.0.1`) must fail closed.
    if rest.starts_with("//") {
        return false;
    }
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http"
            | "https"
            | "hxxp"
            | "hxxps"
            | "ftp"
            | "ftps"
            | "file"
            | "javascript"
            | "data"
            | "ssh"
            | "sftp"
            | "postgres"
            | "postgresql"
            | "mysql"
            | "redis"
            | "rediss"
            | "ldap"
            | "ldaps"
            | "mailto"
            | "smb"
            | "telnet"
    )
}

/// Fail-closed validation scanning every whitespace-delimited token in arbitrary text so
/// multi-word payloads containing URLs, non-HTTP schemes, or colon-separated credentials
/// (e.g. `Alert ftp://u:p@host`, `Alert alice:pw@example.com`, `ftp:u:p@host`) cannot slip
/// past single-token checks and leak credentials via sub-token extraction.
pub fn validate_scheme_tokens_in_text(text: &str) -> Result<(), ConnectorError> {
    if contains_forbidden_invisible_char(text) {
        return Err(ConnectorError::GuardBlocked(
            "External indicator cannot contain invisible Unicode or BiDi override characters."
                .into(),
        ));
    }
    if contains_embedded_secret(text) {
        return Err(ConnectorError::GuardBlocked(
            "Blocked outbound enrichment for indicator containing embedded credentials or secrets."
                .into(),
        ));
    }
    for raw_tok in text.split_whitespace() {
        let tok = raw_tok.trim_matches(|c| {
            matches!(
                c,
                '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';'
            )
        });
        let has_bad_scheme = has_disallowed_scheme_without_authority(tok)
            || tok.split('=').any(|seg| {
                let seg_trim = seg.trim_matches(|c| {
                    matches!(
                        c,
                        '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';'
                    )
                });
                has_disallowed_scheme_without_authority(seg_trim)
            });
        if has_bad_scheme {
            return Err(ConnectorError::GuardBlocked(
                "Blocked malformed URL indicator missing `://` authority.".into(),
            ));
        } else if tok.contains("://") {
            validate_external_url_target(tok)?;
        } else if let Some((local, domain)) = tok.rsplit_once('@') {
            validate_email_local_part(local)?;
            validate_external_host_target(domain)?;
        }
    }
    Ok(())
}

/// Fail-closed validation preventing non-public IPs, obfuscated IPv4 notations
/// (`010.0.0.1`, `127.00.00.01`, `0x7f000001`, `2130706433`, `127.1`), single-label internal
/// hostnames, or URLs targeting internal/private/metadata hosts or containing credentials
/// from leaving SOCLens to external OSINT or threat-intel feeds.
pub fn validate_external_ioc_target(
    indicator: &str,
    expected_kind: Option<&str>,
) -> Result<(), ConnectorError> {
    let trimmed = indicator.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_control)
        || contains_forbidden_invisible_char(trimmed)
    {
        return Err(ConnectorError::GuardBlocked(
            "External indicator cannot be empty or contain control or invisible Unicode characters."
                .into(),
        ));
    }
    if contains_embedded_secret(trimmed) {
        return Err(ConnectorError::GuardBlocked(
            "Blocked outbound enrichment for indicator containing embedded credentials or secrets."
                .into(),
        ));
    }
    let kind_lower = expected_kind.map(|k| k.trim().to_ascii_lowercase());
    match kind_lower.as_deref() {
        Some("sha256") => {
            if is_canonical_hex(trimmed, 64) {
                Ok(())
            } else {
                Err(ConnectorError::GuardBlocked(
                    "Blocked non-canonical SHA-256 hash indicator.".into(),
                ))
            }
        }
        Some("sha1") => {
            if is_canonical_hex(trimmed, 40) {
                Ok(())
            } else {
                Err(ConnectorError::GuardBlocked(
                    "Blocked non-canonical SHA-1 hash indicator.".into(),
                ))
            }
        }
        Some("md5") => {
            if is_canonical_hex(trimmed, 32) {
                Ok(())
            } else {
                Err(ConnectorError::GuardBlocked(
                    "Blocked non-canonical MD5 hash indicator.".into(),
                ))
            }
        }
        Some("hash") => {
            if is_canonical_hex(trimmed, 32)
                || is_canonical_hex(trimmed, 40)
                || is_canonical_hex(trimmed, 64)
            {
                Ok(())
            } else {
                Err(ConnectorError::GuardBlocked(
                    "Blocked non-canonical hash indicator.".into(),
                ))
            }
        }
        Some("cve" | "vulnerability") => {
            if is_canonical_cve(trimmed) {
                Ok(())
            } else {
                Err(ConnectorError::GuardBlocked(
                    "Blocked non-canonical CVE/vulnerability indicator.".into(),
                ))
            }
        }
        Some("ip" | "ipv4" | "ipv6") => {
            if has_leading_zero_numeric_label(trimmed) {
                return Err(ConnectorError::GuardBlocked(
                    "Blocked non-canonical/obfuscated IP indicator.".into(),
                ));
            }
            let ip = if trimmed.starts_with('[') || trimmed.ends_with(']') {
                let inner = trimmed
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .ok_or_else(|| {
                        ConnectorError::GuardBlocked(
                            "Blocked malformed bracketed IP indicator.".into(),
                        )
                    })?;
                IpAddr::V6(inner.parse::<Ipv6Addr>().map_err(|_| {
                    ConnectorError::GuardBlocked(
                        "Blocked bracketed non-IPv6 address indicator.".into(),
                    )
                })?)
            } else {
                trimmed.parse::<IpAddr>().map_err(|_| {
                    ConnectorError::GuardBlocked(
                        "Blocked malformed or non-canonical IP indicator.".into(),
                    )
                })?
            };
            if !is_public_ip(ip) {
                return Err(ConnectorError::GuardBlocked(
                    "Blocked outbound enrichment for non-public IP address.".into(),
                ));
            }
            Ok(())
        }
        Some("domain") => {
            if trimmed.contains("://")
                || trimmed.contains('@')
                || trimmed.contains('/')
                || trimmed.contains('\\')
                || trimmed.contains(':')
                || trimmed.starts_with('[')
                || trimmed.ends_with(']')
                || trimmed.trim_end_matches('.').parse::<IpAddr>().is_ok()
            {
                return Err(ConnectorError::GuardBlocked(
                    "Blocked non-domain indicator supplied as domain.".into(),
                ));
            }
            validate_external_host_target(trimmed)
        }
        Some("email") => {
            let (local, domain) = trimmed.rsplit_once('@').ok_or_else(|| {
                ConnectorError::GuardBlocked("Blocked malformed email indicator.".into())
            })?;
            validate_email_local_part(local)?;
            validate_external_host_target(domain)
        }
        Some("url") => validate_external_url_target(trimmed),
        _ => {
            if has_disallowed_scheme_without_authority(trimmed) {
                return Err(ConnectorError::GuardBlocked(
                    "Blocked malformed URL indicator missing `://` authority.".into(),
                ));
            }
            if trimmed.contains("://") {
                return validate_external_url_target(trimmed);
            }
            if let Some((local, domain)) = trimmed.rsplit_once('@') {
                validate_email_local_part(local)?;
                return validate_external_host_target(domain);
            }
            if is_canonical_hash_or_cve(trimmed) {
                return Ok(());
            }
            validate_external_host_target(trimmed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{contains_embedded_secret, has_nested_credentialed_url};

    #[test]
    fn nested_credentialed_url_handles_braces_boundaries_non_tld_and_utf8() {
        let scheme = "https";
        let brace_cred = format!("https://ok.example/?next={scheme}://tok{{pw}}@evil.example");
        assert!(has_nested_credentialed_url(&brace_cred));

        let comma_proto = "https://ok.example/?next=a,//tok@evil.example";
        let semi_proto = "https://ok.example/?next=a;//tok@evil.example";
        let lt_proto = "https://ok.example/?next=<//tok@evil.example";
        assert!(has_nested_credentialed_url(comma_proto));
        assert!(has_nested_credentialed_url(semi_proto));
        assert!(has_nested_credentialed_url(lt_proto));

        let non_tld = format!("https://ok.example/?next={scheme}://tok.v1&a=1@evil.example");
        assert!(has_nested_credentialed_url(&non_tld));

        let user_pw_dot_amp =
            format!("https://ok.example/?u={scheme}://alice:pw.1&a=1@evil.example");
        assert!(has_nested_credentialed_url(&user_pw_dot_amp));

        let at_host_path =
            format!("https://ok.example/?next={scheme}://tok&a=1@evil.example/login");
        assert!(has_nested_credentialed_url(&at_host_path));

        let safe_query = "https://ok.example/?u=https://other.example&contact=ops@example.com";
        assert!(!has_nested_credentialed_url(safe_query));

        let utf8_safe =
            "https://ok.example/?q=caf\u{00E9}&next=https://other.example&contact=ops@example.com";
        assert!(!has_nested_credentialed_url(utf8_safe));

        let utf8_cred =
            format!("https://ok.example/?next={scheme}://b\u{00FC}cher:pw@evil.example");
        assert!(has_nested_credentialed_url(&utf8_cred));

        assert!(contains_embedded_secret(
            "https://example.com/?u=%5BREDACTED%5D@evil.example"
        ));
    }
}
