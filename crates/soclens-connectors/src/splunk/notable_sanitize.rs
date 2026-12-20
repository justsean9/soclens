use soclens_core::redaction::redact_secrets;

const MAX_AD_USER_RAW_BYTES: usize = 2_048;
const MAX_AD_USER_LEN: usize = 160;
const MAX_ENTITY_RAW_BYTES: usize = 4_096;
const MAX_HASH_ARRAY_SCAN: usize = 16;

const PLACEHOLDER_SHA256: &[&str] = &[
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", // SHA-256("")
    "01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b", // SHA-256("\n")
    "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945", // SHA-256("[]")
    "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a", // SHA-256("{}")
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d", // SHA-256("\0")
];

const EMPTY_MD5: &str = "d41d8cd98f00b204e9800998ecf8427e";
const EMPTY_SHA1: &str = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
const EMPTY_SHA512: &str = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e";

/// Remove ASCII/Unicode control characters, zero-width format characters, tag characters,
/// and BiDi override characters from untrusted telemetry strings.
pub(crate) fn strip_invisible_and_control(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !c.is_control() && !soclens_core::redaction::is_forbidden_invisible_char(c))
        .collect()
}

/// Return true for known empty-input or repeated-sentinel 64-hex SHA-256 digests.
pub(crate) fn is_placeholder_sha256(raw: &str) -> bool {
    let cleaned = strip_invisible_and_control(raw);
    let clean = cleaned.trim().to_ascii_lowercase();
    clean.len() == 64
        && clean.bytes().all(|b| b.is_ascii_hexdigit())
        && (PLACEHOLDER_SHA256.contains(&clean.as_str())
            || clean.bytes().all(|b| b == b'0')
            || clean.bytes().all(|b| b == b'f'))
}

fn is_valid_non_placeholder_hex_digest(val: &str, expected_len: Option<usize>) -> bool {
    let lc = val.trim().to_ascii_lowercase();
    let len_ok = match expected_len {
        Some(n) => lc.len() == n,
        None => matches!(lc.len(), 32 | 40 | 64 | 128),
    };
    if !len_ok || !lc.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    if lc.bytes().all(|b| b == b'0') || lc.bytes().all(|b| b == b'f') {
        return false;
    }
    match lc.len() {
        32 => lc != EMPTY_MD5,
        40 => lc != EMPTY_SHA1,
        64 => !PLACEHOLDER_SHA256.contains(&lc.as_str()),
        128 => lc != EMPTY_SHA512,
        _ => false,
    }
}

fn pick_non_placeholder_hash_from_str(raw: &str) -> Option<String> {
    if raw.len() > 4_096 {
        return None;
    }
    let cleaned = strip_invisible_and_control(raw);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Single bare digest: fail closed unless strictly valid non-placeholder hex (32/40/64/128).
    if !trimmed.contains(',')
        && !trimmed.contains(';')
        && !trimmed.contains('=')
        && !trimmed.contains(':')
    {
        return is_valid_non_placeholder_hex_digest(trimmed, None).then(|| redact_secrets(trimmed));
    }
    // Sysmon-style multi-hash lists: allowlist algorithm keys and verify exact digest length.
    let mut sha256_candidate: Option<String> = None;
    let mut fallback_hash: Option<String> = None;
    for part in trimmed.split([',', ';']) {
        let tok = part.trim();
        if tok.is_empty() {
            continue;
        }
        if let Some((k, v)) = tok.split_once('=').or_else(|| tok.split_once(':')) {
            let key_lc = k.trim().to_ascii_lowercase();
            let val = v.trim();
            let (canon_key, expected_len) = match key_lc.as_str() {
                "sha256" | "sha-256" => ("SHA256", 64),
                "sha1" | "sha-1" => ("SHA1", 40),
                "md5" => ("MD5", 32),
                "imphash" => ("IMPHASH", 32),
                "sha512" | "sha-512" => ("SHA512", 128),
                _ => continue,
            };
            if !is_valid_non_placeholder_hex_digest(val, Some(expected_len)) {
                continue;
            }
            if canon_key == "SHA256" && sha256_candidate.is_none() {
                sha256_candidate = Some(redact_secrets(val));
            } else if fallback_hash.is_none() {
                fallback_hash = Some(format!("{canon_key}={}", redact_secrets(val)));
            }
        } else if is_valid_non_placeholder_hex_digest(tok, None) {
            if tok.len() == 64 && sha256_candidate.is_none() {
                sha256_candidate = Some(redact_secrets(tok));
            } else if fallback_hash.is_none() {
                fallback_hash = Some(redact_secrets(tok));
            }
        }
    }
    sha256_candidate.or(fallback_hash)
}

/// Extract the first non-placeholder hash from a raw JSON string or bounded array value.
pub(crate) fn extract_non_placeholder_hash_from_value(val: &serde_json::Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        return pick_non_placeholder_hash_from_str(s);
    }
    if let Some(arr) = val.as_array() {
        for item in arr.iter().take(MAX_HASH_ARRAY_SCAN) {
            if let Some(s) = item.as_str() {
                if let Some(picked) = pick_non_placeholder_hash_from_str(s) {
                    return Some(picked);
                }
            }
        }
    }
    None
}

/// Return true if a display-entity candidate is a Windows machine account (`$`) or OS sentinel.
pub(crate) fn is_rejected_display_user_or_machine(val: &str) -> bool {
    let t = val.trim();
    t.ends_with('$')
        || matches!(
            t.to_ascii_lowercase().as_str(),
            "unknown"
                | "none"
                | "n/a"
                | "na"
                | "null"
                | "-"
                | "unassigned"
                | "system"
                | "nt authority\\system"
                | "anonymous logon"
                | "local service"
                | "network service"
                | "nt authority\\local service"
                | "nt authority\\network service"
                | "nt authority\\anonymous logon"
                | "nt authority\\iusr"
        )
}

/// Sanitize and validate a candidate AD/SIEM username with bounded pre-redaction length,
/// invisible/BiDi stripping, secret redaction, machine-account rejection, and sentinel filtering.
pub(crate) fn sanitize_ad_user(raw: &str) -> Option<String> {
    if raw.len() > MAX_AD_USER_RAW_BYTES {
        return None;
    }
    let cleaned = strip_invisible_and_control(raw);
    let trimmed_clean = cleaned.trim();
    if trimmed_clean.is_empty() {
        return None;
    }
    let redacted = redact_secrets(trimmed_clean);
    let val = redacted.trim();
    if val.is_empty() || val.len() > MAX_AD_USER_LEN || is_rejected_display_user_or_machine(val) {
        return None;
    }
    Some(val.to_string())
}

/// Sanitize a generic entity string with bounded pre-redaction length,
/// invisible/BiDi stripping, and secret redaction.
pub(crate) fn sanitize_entity_text(raw: &str) -> Option<String> {
    if raw.len() > MAX_ENTITY_RAW_BYTES {
        return None;
    }
    let cleaned = strip_invisible_and_control(raw);
    let trimmed_clean = cleaned.trim();
    if trimmed_clean.is_empty() {
        return None;
    }
    let redacted = redact_secrets(trimmed_clean);
    let val = redacted.trim();
    (!val.is_empty()).then(|| val.to_string())
}
