use crate::ast::SigmaModifier;
use crate::error::SigmaError;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::net::IpAddr;

/// Parse a Sigma selection key such as `CommandLine|contains|all` into
/// `(Option<field>, Vec<SigmaModifier>)`.
pub fn parse_field_and_modifiers(raw_key: &str) -> (Option<String>, Vec<SigmaModifier>) {
    let mut parts = raw_key.split('|');
    let field_raw = parts.next().unwrap_or("").trim();
    let field = if field_raw.is_empty() {
        None
    } else {
        Some(field_raw.to_string())
    };

    let mut mods = Vec::new();
    for raw_mod in parts {
        let normalized = raw_mod.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            continue;
        }
        let m = match normalized.as_str() {
            "contains" => SigmaModifier::Contains,
            "startswith" => SigmaModifier::StartsWith,
            "endswith" => SigmaModifier::EndsWith,
            "all" => SigmaModifier::All,
            "re" => SigmaModifier::Re,
            "i" => SigmaModifier::CaseInsensitive,
            "cased" => SigmaModifier::CaseSensitive,
            "cidr" => SigmaModifier::Cidr,
            "base64" => SigmaModifier::Base64,
            "base64offset" => SigmaModifier::Base64Offset,
            "windash" => SigmaModifier::Windash,
            "exists" => SigmaModifier::Exists,
            "gt" => SigmaModifier::Gt,
            "gte" => SigmaModifier::Gte,
            "lt" => SigmaModifier::Lt,
            "lte" => SigmaModifier::Lte,
            other => SigmaModifier::Unknown(other.to_string()),
        };
        mods.push(m);
    }
    (field, mods)
}

/// Validate a field identifier against strict ASCII identifier rules
/// (`^[A-Za-z0-9_.-]+$`, non-empty, <= 128 chars, not `.` or `..`).
pub fn validate_field_identifier(field: &str) -> Result<&str, SigmaError> {
    let trimmed = field.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(SigmaError::InvalidFieldIdentifier {
            field: trimmed.to_string(),
            reason: "must be between 1 and 128 characters".into(),
        });
    }
    if trimmed == "." || trimmed == ".." {
        return Err(SigmaError::InvalidFieldIdentifier {
            field: trimmed.to_string(),
            reason: "must not be '.' or '..'".into(),
        });
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(SigmaError::InvalidFieldIdentifier {
            field: trimmed.to_string(),
            reason: "only ASCII alphanumeric, '_', '.', and '-' are allowed".into(),
        });
    }
    Ok(trimmed)
}

/// Validate an IPv4 or IPv6 CIDR literal (e.g. `10.0.0.0/8`, `2001:db8::/32`).
/// Returns `Ok(true)` for IPv4 CIDR, `Ok(false)` for IPv6 CIDR.
pub fn validate_cidr(field: &str, cidr: &str) -> Result<bool, SigmaError> {
    let trimmed = cidr.trim();
    let Some((ip_part, prefix_part)) = trimmed.split_once('/') else {
        return Err(SigmaError::InvalidValue {
            field: field.to_string(),
            message: format!("Invalid CIDR '{trimmed}': missing '/prefix'"),
        });
    };
    let ip: IpAddr = ip_part.parse().map_err(|_| SigmaError::InvalidValue {
        field: field.to_string(),
        message: format!("Invalid CIDR '{trimmed}': invalid IP address"),
    })?;
    let prefix: u8 = prefix_part.parse().map_err(|_| SigmaError::InvalidValue {
        field: field.to_string(),
        message: format!("Invalid CIDR '{trimmed}': invalid prefix length"),
    })?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return Err(SigmaError::InvalidValue {
            field: field.to_string(),
            message: format!("Invalid CIDR '{trimmed}': prefix {prefix} exceeds /{max_prefix}"),
        });
    }
    Ok(ip.is_ipv4())
}

/// Expand Sigma `windash` modifier variants (`-` <-> `/`).
pub fn expand_windash(input: &str) -> Vec<String> {
    if !input.contains('-') && !input.contains('/') {
        return vec![input.to_string()];
    }
    let mut out = vec![input.to_string()];
    let swapped = if let Some(stripped) = input.strip_prefix('-') {
        format!("/{stripped}")
    } else if let Some(stripped) = input.strip_prefix('/') {
        format!("-{stripped}")
    } else if input.contains(" -") {
        input.replace(" -", " /")
    } else {
        input.replace(" /", " -")
    };
    if swapped != input {
        out.push(swapped);
    }
    out
}

/// Encode a string into Base64, or into all 3 Base64 alignment offset variants
/// per the Sigma `base64offset` specification.
pub fn encode_base64_variants(input: &str, with_offsets: bool) -> Vec<String> {
    if !with_offsets {
        return vec![STANDARD.encode(input.as_bytes())];
    }
    let bytes = input.as_bytes();
    let mut variants = Vec::with_capacity(3);
    for offset in 0..3usize {
        let mut buf = vec![b' '; offset];
        buf.extend_from_slice(bytes);
        let encoded = STANDARD.encode(&buf);
        let start = match offset {
            0 => 0,
            1 => 2,
            _ => 3,
        };
        let rem = (offset + bytes.len()) % 3;
        let trim_end = match rem {
            0 => 0,
            1 => 3,
            _ => 2,
        };
        let end = encoded.len().saturating_sub(trim_end);
        let slice = if end > start {
            encoded[start..end].to_string()
        } else {
            encoded[start..].trim_end_matches('=').to_string()
        };
        if !slice.is_empty() && !variants.contains(&slice) {
            variants.push(slice);
        }
    }
    variants
}

/// Non-backtracking glob matcher supporting `*` and `?` for Sigma selection patterns.
pub fn wildcard_matches(pattern: &str, candidate: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let s: Vec<char> = candidate.chars().collect();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = si;
            pi += 1;
        } else if let Some(star) = star_idx {
            pi = star + 1;
            match_idx += 1;
            si = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
