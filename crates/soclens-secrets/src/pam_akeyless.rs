//! Akeyless PAM transport helpers:
//! - Dual credential parsing (`p-<access-id>:<access-key>` API key exchange via `/auth`,
//!   or direct short-lived `t-...` token).
//! - Origin-pinned `/auth` URL construction and normalized `/...` secret path formatting.
//! - JSON secret bundle unpacking and nested path leaf extraction.

use crate::pam::{
    redact_pam_error_multi, send_and_read_json, validate_pam_base_url,
    validate_secret_path_segments,
};
use crate::SecretError;
use serde::Serialize;
use soclens_core::redaction::redact_secrets;
use std::collections::HashMap;
use std::fmt;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_AKEYLESS_BASE_URL: &str = "https://api.akeyless.io";
const MIN_ACCESS_ID_LEN: usize = 3;
const MAX_ACCESS_ID_LEN: usize = 128;

#[derive(PartialEq, Eq)]
pub enum AkeylessCredential {
    DirectToken(Zeroizing<String>),
    AccessKey {
        access_id: String,
        access_key: Zeroizing<String>,
    },
}

impl fmt::Debug for AkeylessCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DirectToken(_) => f.debug_tuple("DirectToken").field(&"[REDACTED]").finish(),
            Self::AccessKey { access_id, .. } => f
                .debug_struct("AccessKey")
                .field("access_id", access_id)
                .field("access_key", &"[REDACTED]")
                .finish(),
        }
    }
}

#[derive(Serialize)]
struct AkeylessAuthBody<'a> {
    #[serde(rename = "access-type")]
    access_type: &'static str,
    #[serde(rename = "access-id")]
    access_id: &'a str,
    #[serde(rename = "access-key")]
    access_key: &'a str,
}

#[derive(Serialize)]
struct AkeylessGetSecretBody<'a> {
    names: [&'a str; 1],
    token: &'a str,
}

/// Parse an Akeyless credential into either:
/// - `AccessKey` for `<access_id>:<access_key>` where `access_id` begins with `p-`
///   (`3..=128` ASCII `[A-Za-z0-9_-]` chars) and `access_key` is non-empty without whitespace/control chars.
/// - `DirectToken` for a short-lived `t-...` or generic token without `p-` prefix.
pub fn parse_akeyless_credential(raw: &str) -> Result<AkeylessCredential, SecretError> {
    if raw.is_empty() {
        return Err(SecretError::Http(
            "Akeyless credential cannot be empty".into(),
        ));
    }
    if raw != raw.trim() {
        return Err(SecretError::Http(
            "Akeyless credential must not contain leading or trailing whitespace".into(),
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(SecretError::Http(
            "Akeyless credential contains forbidden control characters".into(),
        ));
    }

    if raw.starts_with("p-") {
        let Some((access_id, access_key)) = raw.split_once(':') else {
            return Err(SecretError::Http(
                "Akeyless access-id (p-...) must be formatted as '<access_id>:<access_key>'".into(),
            ));
        };
        if !(MIN_ACCESS_ID_LEN..=MAX_ACCESS_ID_LEN).contains(&access_id.len())
            || !access_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(SecretError::Http(
                "Invalid Akeyless access_id: expected 'p-' prefix and 3..=128 ASCII [A-Za-z0-9_-] characters"
                    .into(),
            ));
        }
        if access_key.is_empty()
            || access_key != access_key.trim()
            || access_key
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(SecretError::Http(
                "Invalid Akeyless access_key: must be non-empty without whitespace or control characters"
                    .into(),
            ));
        }
        return Ok(AkeylessCredential::AccessKey {
            access_id: access_id.to_string(),
            access_key: Zeroizing::new(access_key.to_string()),
        });
    }

    if raw.chars().any(char::is_whitespace) {
        return Err(SecretError::Http(
            "Akeyless token must not contain whitespace".into(),
        ));
    }
    Ok(AkeylessCredential::DirectToken(Zeroizing::new(
        raw.to_string(),
    )))
}

/// Build and origin-verify the Akeyless `/auth` endpoint URL from a validated `base_url`.
pub fn build_akeyless_auth_url(base_url: &str) -> Result<Url, SecretError> {
    let parsed_base = validate_pam_base_url(base_url)?;
    let base_trimmed = parsed_base.as_str().trim_end_matches('/');
    let auth_str = format!("{base_trimmed}/auth");
    let auth_url = Url::parse(&auth_str).map_err(|e| {
        SecretError::Http(redact_secrets(&format!("Invalid Akeyless auth URL: {e}")))
    })?;

    if auth_url.origin() != parsed_base.origin() {
        return Err(SecretError::Http(
            "Constructed Akeyless auth URL origin diverged from validated base_url".into(),
        ));
    }
    if auth_url.query().is_some() || auth_url.fragment().is_some() {
        return Err(SecretError::Http(
            "Constructed Akeyless auth URL unexpectedly contained query or fragment".into(),
        ));
    }
    Ok(auth_url)
}

/// Validate `secret_path` segments and normalize with a leading `/` for Akeyless `names`.
pub fn normalize_akeyless_secret_path(secret_path: &str) -> Result<String, SecretError> {
    let segments = validate_secret_path_segments(secret_path)?;
    Ok(format!("/{}", segments.join("/")))
}

pub(crate) fn extract_akeyless_auth_token(
    json: &mut serde_json::Value,
) -> Result<Zeroizing<String>, SecretError> {
    let raw_token = json.get("token").and_then(|v| v.as_str()).ok_or_else(|| {
        SecretError::Http("Akeyless /auth response missing non-empty 'token' field".into())
    })?;
    if raw_token.is_empty() {
        return Err(SecretError::Http(
            "Akeyless /auth response missing non-empty 'token' field".into(),
        ));
    }
    if raw_token
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(SecretError::Http(
            "Akeyless /auth returned malformed token containing control or whitespace characters"
                .into(),
        ));
    }
    let out = Zeroizing::new(raw_token.to_string());
    if let Some(serde_json::Value::String(s)) = json.get_mut("token") {
        s.zeroize();
    }
    Ok(out)
}

fn insert_object_strings_if_absent(
    out: &mut HashMap<String, String>,
    map: &serde_json::Map<String, serde_json::Value>,
) {
    for (inner_k, inner_v) in map {
        let key = inner_k.trim();
        if key.is_empty() {
            continue;
        }
        if let Some(val) = inner_v.as_str() {
            if !val.trim().is_empty() {
                out.entry(key.to_string())
                    .or_insert_with(|| val.to_string());
            }
        }
    }
}

/// Unpack an Akeyless `/get-secret-value` JSON response deterministically:
/// 1. Explicit top-level scalar keys take highest precedence.
/// 2. JSON object string values (`"{\"k\":\"v\"}"`) and direct JSON object values unpack next.
/// 3. Derived `/` leaf basenames from plain path keys fill in last without clobbering.
///
/// Empty or non-string fields are safely ignored.
pub fn parse_akeyless_secret_response(json: &serde_json::Value) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Some(obj) = json.as_object() else {
        return out;
    };

    let mut bundles: Vec<serde_json::Map<String, serde_json::Value>> = Vec::new();
    let mut leaf_candidates: Vec<(String, String)> = Vec::new();

    // Pass 1: explicit scalar top-level keys (highest precedence) and collect bundles/leaves.
    for (k, v) in obj {
        if let Some(map) = v.as_object() {
            bundles.push(map.clone());
            continue;
        }
        let Some(s) = v.as_str() else {
            continue;
        };
        let trimmed = s.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('{') {
            if let Ok(serde_json::Value::Object(map)) =
                serde_json::from_str::<serde_json::Value>(trimmed)
            {
                bundles.push(map);
                continue;
            }
        }
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        out.insert(key.to_string(), s.to_string());
        if key.starts_with('/') {
            if let Some(leaf) = key
                .rsplit('/')
                .next()
                .map(str::trim)
                .filter(|leaf| !leaf.is_empty() && *leaf != key)
            {
                leaf_candidates.push((leaf.to_string(), s.to_string()));
            }
        }
    }

    // Pass 2: unpacked JSON bundles/objects (never clobber explicit top-level scalar keys).
    for map in &bundles {
        insert_object_strings_if_absent(&mut out, map);
    }

    // Pass 3: derived `/` leaf basenames (lowest precedence, never clobber explicit/bundle keys).
    for (leaf, val) in leaf_candidates {
        out.entry(leaf).or_insert(val);
    }
    out
}

pub(crate) async fn fetch_akeyless_secrets(
    client: &reqwest::Client,
    base_url: &str,
    endpoint: Url,
    auth_token: &Zeroizing<String>,
    secret_path: &str,
) -> Result<HashMap<String, String>, SecretError> {
    let normalized_path = normalize_akeyless_secret_path(secret_path)?;
    let cred = parse_akeyless_credential(auth_token.as_str())?;

    let (session_token, access_key_opt) = match cred {
        AkeylessCredential::DirectToken(tok) => (tok, Zeroizing::new(String::new())),
        AkeylessCredential::AccessKey {
            access_id,
            access_key,
        } => {
            let auth_url = build_akeyless_auth_url(base_url)?;
            let auth_scrub = [auth_token.as_str(), access_key.as_str()];
            let mut auth_json = send_and_read_json(
                client.post(auth_url).json(&AkeylessAuthBody {
                    access_type: "access_key",
                    access_id: &access_id,
                    access_key: access_key.as_str(),
                }),
                &auth_scrub,
            )
            .await?;
            let exchanged = extract_akeyless_auth_token(&mut auth_json).map_err(|e| {
                SecretError::Http(redact_pam_error_multi(&e.to_string(), &auth_scrub))
            })?;
            (exchanged, access_key)
        }
    };

    let all_secrets = [
        auth_token.as_str(),
        access_key_opt.as_str(),
        session_token.as_str(),
    ];
    let secret_json = send_and_read_json(
        client.post(endpoint).json(&AkeylessGetSecretBody {
            names: [normalized_path.as_str()],
            token: session_token.as_str(),
        }),
        &all_secrets,
    )
    .await?;

    Ok(parse_akeyless_secret_response(&secret_json))
}
