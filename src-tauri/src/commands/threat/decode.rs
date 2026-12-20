//! Bounded offline payload decoder (`<= 64 KiB` input and output) with IOC extraction
//! and secret redaction. Zero `eval`, zero network calls, zero JWT signature exposure.

use serde::{Deserialize, Serialize};
use soclens_connectors::http_client::{is_public_ip, validate_external_ioc_target};
use soclens_core::ioc::{extract_iocs, IocKind};
use soclens_core::redaction::redact_secrets;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};

const MAX_JWT_REDACT_DEPTH: usize = 32;
const MAX_DECODED_IPV6_IOCS: usize = 64;

pub const MAX_DECODE_BYTES: usize = 65_536;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DecodedIoc {
    pub kind: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_private_or_reserved: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OfflineDecodeResult {
    Ok {
        ok: bool,
        mode: String,
        output: String,
        #[serde(rename = "byteLength")]
        byte_length: usize,
        iocs: Vec<DecodedIoc>,
        #[serde(skip_serializing_if = "Option::is_none")]
        warning: Option<String>,
        #[serde(rename = "jwtHeader", skip_serializing_if = "Option::is_none")]
        jwt_header: Option<serde_json::Value>,
        #[serde(rename = "jwtPayload", skip_serializing_if = "Option::is_none")]
        jwt_payload: Option<serde_json::Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        unverified: Option<bool>,
    },
    Err {
        ok: bool,
        mode: String,
        error: String,
        code: String,
    },
}

type DecErr = (&'static str, &'static str);

fn b64_decode(raw: &str, url_safe: bool) -> Result<Vec<u8>, DecErr> {
    let mut work: Vec<u8> = raw.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if work.is_empty() {
        return Err(("invalid_input", "Encoded input is empty."));
    }
    if url_safe {
        while !work.len().is_multiple_of(4) {
            work.push(b'=');
        }
    } else if !work.len().is_multiple_of(4) {
        return Err(("invalid_input", "Base64 length must be a multiple of 4."));
    }
    let mut out = Vec::with_capacity((work.len() / 4 * 3).min(MAX_DECODE_BYTES));
    let mut seen_pad = false;
    for chunk in work.as_chunks::<4>().0 {
        let (mut vals, mut pad) = ([0u8; 4], 0usize);
        for (i, &b) in chunk.iter().enumerate() {
            let d = match b {
                b'A'..=b'Z' => Some(b - b'A'),
                b'a'..=b'z' => Some(b - b'a' + 26),
                b'0'..=b'9' => Some(b - b'0' + 52),
                b'+' if !url_safe => Some(62),
                b'/' if !url_safe => Some(63),
                b'-' if url_safe => Some(62),
                b'_' if url_safe => Some(63),
                b'=' => None,
                _ => return Err(("invalid_input", "Invalid base64 characters.")),
            };
            match d {
                Some(v) if !seen_pad => vals[i] = v,
                Some(_) => return Err(("invalid_input", "Invalid base64 padding.")),
                None => {
                    seen_pad = true;
                    pad += 1;
                }
            }
        }
        if pad > 2 {
            return Err(("invalid_input", "Invalid base64 padding length."));
        }
        let n = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | (vals[3] as u32);
        if out.len() + (3 - pad) > MAX_DECODE_BYTES {
            return Err(("output_too_large", "Decoded output exceeds 64 KiB limit."));
        }
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

fn percent_decode(raw: &str) -> Result<Vec<u8>, DecErr> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(raw.len().min(MAX_DECODE_BYTES));
    let mut i = 0usize;
    while i < bytes.len() {
        let b = if bytes[i] == b'%' {
            let h = bytes
                .get(i + 1..i + 3)
                .and_then(|s| std::str::from_utf8(s).ok())
                .ok_or(("invalid_input", "Invalid percent-encoding sequence."))?;
            i += 3;
            u8::from_str_radix(h, 16).map_err(|_| ("invalid_input", "Invalid hex escape."))?
        } else {
            i += 1;
            bytes[i - 1]
        };
        if out.len() >= MAX_DECODE_BYTES {
            return Err(("output_too_large", "Decoded output exceeds 64 KiB limit."));
        }
        out.push(b);
    }
    Ok(out)
}

fn is_sensitive_jwt_key(key: &str) -> bool {
    let norm: String = key
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    [
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "privatekey",
        "hash",
        "ntlm",
        "bcrypt",
        "argon",
        "salt",
        "plaintext",
        "credential",
        "cookie",
        "sessionid",
        "authorization",
        "bearer",
    ]
    .iter()
    .any(|needle| norm.contains(needle))
}

fn redact_json_leaves(v: &mut serde_json::Value) {
    redact_json_leaves_depth(v, 0);
}

fn redact_json_leaves_depth(v: &mut serde_json::Value, depth: usize) {
    if depth >= MAX_JWT_REDACT_DEPTH
        && matches!(
            v,
            serde_json::Value::Object(_) | serde_json::Value::Array(_)
        )
    {
        *v = serde_json::Value::String("[REDACTED:depth]".into());
        return;
    }
    match v {
        serde_json::Value::String(s) => *s = redact_secrets(s),
        serde_json::Value::Array(arr) => arr
            .iter_mut()
            .for_each(|item| redact_json_leaves_depth(item, depth + 1)),
        serde_json::Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                if is_sensitive_jwt_key(k) {
                    *val = serde_json::Value::String("[REDACTED]".into());
                } else {
                    redact_json_leaves_depth(val, depth + 1);
                }
            }
        }
        _ => {}
    }
}

fn collect_decoded_iocs(text: &str) -> Vec<DecodedIoc> {
    let mut out: Vec<DecodedIoc> = extract_iocs(text)
        .into_iter()
        .filter_map(|ioc| {
            let kind = match ioc.kind {
                IocKind::Ipv4 => "ipv4",
                IocKind::Domain => "domain",
                IocKind::Url => "url",
                IocKind::Sha256 => "sha256",
                IocKind::Md5 => "md5",
                IocKind::Cve => "cve",
                IocKind::Email => "email",
                IocKind::Sha1 => return None,
            };
            let priv_flag = match kind {
                "ipv4" => ioc
                    .value
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| !is_public_ip(ip))
                    .then_some(true),
                "url" | "domain" | "email" => validate_external_ioc_target(&ioc.value, Some(kind))
                    .is_err()
                    .then_some(true),
                _ => None,
            };
            Some(DecodedIoc {
                kind: kind.to_string(),
                value: ioc.value,
                is_private_or_reserved: priv_flag,
            })
        })
        .collect();

    let mut seen_v6 = BTreeSet::new();
    for raw in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';' | '=' | '{' | '}'
            )
    }) {
        if seen_v6.len() >= MAX_DECODED_IPV6_IOCS {
            break;
        }
        if raw.contains("://") || !raw.contains(':') {
            continue;
        }
        let cand = raw.trim_matches('.');
        if let Ok(v6) = cand.parse::<Ipv6Addr>() {
            let norm = cand.to_ascii_lowercase();
            if seen_v6.insert(norm) {
                out.push(DecodedIoc {
                    kind: "ipv6".to_string(),
                    value: cand.to_string(),
                    is_private_or_reserved: (!is_public_ip(IpAddr::V6(v6))).then_some(true),
                });
            }
        }
    }
    out
}

fn decode_mode_inner(
    input: &str,
    mode: &str,
) -> Result<(String, Option<serde_json::Value>, Option<serde_json::Value>), DecErr> {
    let utf8 = |b: Vec<u8>| {
        String::from_utf8(b).map_err(|_| ("invalid_output", "Decoded bytes are not valid UTF-8."))
    };
    match mode {
        "base64" => Ok((utf8(b64_decode(input, false)?)?, None, None)),
        "powershell_utf16le" => {
            let bytes = b64_decode(input, false)?;
            if !bytes.len().is_multiple_of(2) {
                return Err(("invalid_output", "UTF-16LE payload has odd byte count."));
            }
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let s = String::from_utf16(&units)
                .map_err(|_| ("invalid_output", "Invalid UTF-16LE sequence."))?;
            Ok((s, None, None))
        }
        "url" => Ok((utf8(percent_decode(input)?)?, None, None)),
        "hex" => {
            let stripped: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            if stripped.is_empty() || !stripped.len().is_multiple_of(2) {
                return Err((
                    "invalid_input",
                    "Hex input must be non-empty with even length.",
                ));
            }
            let bytes =
                hex::decode(&stripped).map_err(|_| ("invalid_input", "Invalid hex characters."))?;
            Ok((utf8(bytes)?, None, None))
        }
        "jwt" => {
            let parts: Vec<&str> = input.trim().split('.').collect();
            if !matches!(parts.len(), 2 | 3) || parts[0].is_empty() || parts[1].is_empty() {
                return Err((
                    "invalid_input",
                    "JWT must contain header.payload[.signature].",
                ));
            }
            let mut hdr: serde_json::Value = serde_json::from_slice(&b64_decode(parts[0], true)?)
                .ok()
                .filter(|v: &serde_json::Value| v.is_object())
                .ok_or(("invalid_output", "JWT header is not a JSON object."))?;
            let mut pay: serde_json::Value = serde_json::from_slice(&b64_decode(parts[1], true)?)
                .ok()
                .filter(|v: &serde_json::Value| v.is_object())
                .ok_or(("invalid_output", "JWT payload is not a JSON object."))?;
            redact_json_leaves(&mut hdr);
            redact_json_leaves(&mut pay);
            let pretty =
                serde_json::to_string_pretty(&serde_json::json!({ "header": hdr, "payload": pay }))
                    .unwrap_or_else(|_| "{}".into());
            Ok((pretty, Some(hdr), Some(pay)))
        }
        _ => unreachable!(),
    }
}

pub fn decode_offline_payload_sync(input: &str, mode: &str) -> Result<OfflineDecodeResult, String> {
    let clean_mode = mode.trim().to_ascii_lowercase();
    if !matches!(
        clean_mode.as_str(),
        "base64" | "powershell_utf16le" | "url" | "hex" | "jwt"
    ) {
        return Err(format!(
            "Validation error: unsupported decode mode `{clean_mode}`."
        ));
    }
    if input.len() > MAX_DECODE_BYTES {
        return Ok(OfflineDecodeResult::Err {
            ok: false,
            mode: clean_mode,
            error: "Input exceeds 64 KiB offline decode limit.".into(),
            code: "too_large".into(),
        });
    }
    let (output, jwt_header, jwt_payload) = match decode_mode_inner(input, &clean_mode) {
        Ok(v) => v,
        Err((code, msg)) => {
            return Ok(OfflineDecodeResult::Err {
                ok: false,
                mode: clean_mode,
                error: msg.into(),
                code: code.into(),
            });
        }
    };
    if output.len() > MAX_DECODE_BYTES {
        return Ok(OfflineDecodeResult::Err {
            ok: false,
            mode: clean_mode,
            error: "Decoded output exceeds 64 KiB limit.".into(),
            code: "output_too_large".into(),
        });
    }
    let is_jwt = clean_mode == "jwt";
    let byte_length = output.len();
    let safe_output = redact_secrets(&output);
    let iocs = collect_decoded_iocs(&safe_output);
    Ok(OfflineDecodeResult::Ok {
        ok: true,
        mode: clean_mode,
        output: safe_output,
        byte_length,
        iocs,
        warning: is_jwt
            .then(|| "Signature NOT verified — offline structural inspection only.".into()),
        jwt_header,
        jwt_payload,
        unverified: is_jwt.then_some(true),
    })
}
