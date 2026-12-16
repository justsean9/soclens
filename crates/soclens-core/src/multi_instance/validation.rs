//! Validation and canonicalization of `<integration>_instances_json` metadata arrays.

use super::{
    canonical_multi_instance_integration_id, is_forbidden_control_or_invisible,
    validate_instance_slug, ConnectorInstanceMeta, MAX_INSTANCES_JSON_BYTES,
    MAX_INTEGRATION_INSTANCES,
};
use crate::integrations::{integration_meta, parse_bool_flag};
use crate::redaction::redact_secrets;
use crate::settings_specs::{
    is_secret_setting_key, is_verify_ssl_setting_key, validate_verify_ssl_setting_value,
    SETTING_SPECS,
};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use url::{Host, Url};

const MAX_JSON_SCAN_DEPTH: usize = 16;
const MAX_NAME_LEN: usize = 128;
const MAX_URL_LEN: usize = 2048;

const FORBIDDEN_SECRET_JSON_KEYS: &[&str] = &[
    "apitoken",
    "token",
    "password",
    "passwd",
    "secret",
    "authorization",
    "bearer",
    "cookie",
    "apikey",
    "accesstoken",
    "refreshtoken",
    "clientsecret",
    "privatekey",
    "secretkey",
    "passphrase",
    "credential",
    "dsn",
    "connectionstring",
    "webhookurl",
];

fn looks_like_inline_secret_value(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if redact_secrets(trimmed) != trimmed {
        return true;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("glsa_")
        || low.starts_with("glc_")
        || low.starts_with("bearer ")
        || low.starts_with("basic ")
        || low.starts_with("ssws ")
        || low.starts_with("apikey ")
    {
        return true;
    }
    low.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\''))
        .any(|tok| (tok.starts_with("glsa_") || tok.starts_with("glc_")) && tok.len() >= 12)
}

fn scan_for_forbidden_secrets(val: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_JSON_SCAN_DEPTH {
        return Err("Instances JSON exceeds maximum nesting depth (16).".into());
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let norm: String = k
                    .trim()
                    .to_ascii_lowercase()
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .collect();
                if FORBIDDEN_SECRET_JSON_KEYS.contains(&norm.as_str()) || is_secret_setting_key(k) {
                    return Err(format!(
                        "Instances JSON must not contain secret field '{k}'; store credentials in the encrypted secret store."
                    ));
                }
                scan_for_forbidden_secrets(v, depth + 1)?;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                scan_for_forbidden_secrets(item, depth + 1)?;
            }
        }
        Value::String(s) if looks_like_inline_secret_value(s) => {
            return Err(
                "Instances JSON must not contain inline secret or token values; store credentials in the encrypted secret store."
                    .into(),
            );
        }
        _ => {}
    }
    Ok(())
}

fn is_disallowed_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_disallowed_metadata_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            v6.is_unspecified() || v6.is_multicast() || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn validate_instance_url(raw: &str, key: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_URL_LEN {
        return Err(format!(
            "Instance URL '{key}' exceeds {MAX_URL_LEN} characters."
        ));
    }
    if trimmed
        .chars()
        .any(|c| is_forbidden_control_or_invisible(c) || c.is_ascii_whitespace())
    {
        return Err(format!(
            "Instance URL '{key}' contains forbidden whitespace or control chars."
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|e| {
        format!(
            "Invalid URL for '{key}': {}",
            redact_secrets(&e.to_string())
        )
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("Instance URL '{key}' must not embed credentials."));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!(
            "Instance URL '{key}' must not contain query or fragment components."
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("Instance URL '{key}' must include a valid host."))?;
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback_host(host) => {}
        "http" => {
            return Err(format!(
                "Plaintext http:// is blocked for remote URL '{key}'; use https://."
            ));
        }
        other => {
            return Err(format!(
                "Unsupported URL scheme '{other}' for '{key}'; only https:// is allowed."
            ));
        }
    }
    match parsed.host() {
        Some(Host::Ipv4(v4)) if is_disallowed_metadata_ip(IpAddr::V4(v4)) => {
            return Err(format!(
                "Instance URL '{key}' cannot target link-local or reserved IP addresses."
            ));
        }
        Some(Host::Ipv6(v6)) if is_disallowed_metadata_ip(IpAddr::V6(v6)) => {
            return Err(format!(
                "Instance URL '{key}' cannot target link-local or reserved IPv6 addresses."
            ));
        }
        Some(Host::Domain(dom)) => {
            let low = dom.trim_end_matches('.').to_ascii_lowercase();
            if dom.contains('%')
                || matches!(
                    low.as_str(),
                    "metadata.google.internal" | "metadata.goog" | "instance-data"
                )
            {
                return Err(format!("Instance URL '{key}' targets a disallowed host."));
            }
        }
        _ => {}
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

/// Strictly validate `<integration>_instances_json` metadata array.
pub fn validate_integration_instances_json(
    integration_id: &str,
    raw: &str,
) -> Result<Vec<ConnectorInstanceMeta>, String> {
    let Some(canonical_id) = canonical_multi_instance_integration_id(integration_id) else {
        return Err(format!(
            "Integration '{}' does not use generic multi-instance metadata.",
            integration_id.trim()
        ));
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.len() > MAX_INSTANCES_JSON_BYTES {
        return Err(format!(
            "Instances JSON for '{canonical_id}' exceeds maximum allowed size (64 KiB)."
        ));
    }
    let val: Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("Invalid instances JSON for '{canonical_id}': {e}"))?;
    let Some(items) = val.as_array() else {
        return Err(format!(
            "Instances JSON for '{canonical_id}' must be a JSON array."
        ));
    };
    if items.len() > MAX_INTEGRATION_INSTANCES {
        return Err(format!(
            "Instances JSON for '{canonical_id}' exceeds maximum {MAX_INTEGRATION_INSTANCES} instances."
        ));
    }
    scan_for_forbidden_secrets(&val, 0)?;

    let enabled_key = integration_meta(canonical_id)
        .map(|m| m.enabled_key)
        .unwrap_or("");
    let instances_key = format!("{canonical_id}_instances_json");
    let mut seen_ids = HashSet::new();
    let mut out = Vec::with_capacity(items.len());

    for item in items {
        if !item.is_object() {
            return Err(format!(
                "Each instance entry for '{canonical_id}' must be a JSON object."
            ));
        }
        let mut meta: ConnectorInstanceMeta = serde_json::from_value(item.clone())
            .map_err(|e| format!("Invalid instance entry for '{canonical_id}': {e}"))?;
        meta.id = validate_instance_slug(&meta.id)?;
        if !seen_ids.insert(meta.id.clone()) {
            return Err(format!(
                "Duplicate instance ID '{}' for '{canonical_id}'.",
                meta.id
            ));
        }
        if meta.name.chars().any(is_forbidden_control_or_invisible)
            || looks_like_inline_secret_value(&meta.name)
        {
            return Err(format!(
                "Instance '{}' name contains forbidden control or secret data.",
                meta.id
            ));
        }
        meta.name = meta.name.trim().to_string();
        if meta.name.is_empty() {
            meta.name = meta.id.clone();
        }
        if meta.name.len() > MAX_NAME_LEN {
            return Err(format!(
                "Instance '{}' name exceeds {MAX_NAME_LEN} characters.",
                meta.id
            ));
        }

        let mut clean_settings = HashMap::with_capacity(meta.settings.len());
        for (raw_k, raw_v) in meta.settings {
            let trimmed_k = raw_k.trim();
            let Some(spec) = SETTING_SPECS
                .iter()
                .find(|s| s.key.eq_ignore_ascii_case(trimmed_k))
            else {
                return Err(format!(
                    "Unknown setting key '{trimmed_k}' in instance '{}' for '{canonical_id}'.",
                    meta.id
                ));
            };
            if spec.category != canonical_id {
                return Err(format!(
                    "Setting key '{}' belongs to '{}', not '{canonical_id}'.",
                    spec.key, spec.category
                ));
            }
            if spec.secret || is_secret_setting_key(spec.key) {
                return Err(format!(
                    "Secret setting '{}' is not permitted in instances JSON; store it in the encrypted secret vault.",
                    spec.key
                ));
            }
            if spec.key == enabled_key || spec.key == instances_key {
                return Err(format!(
                    "Setting '{}' is not permitted inside instance settings.",
                    spec.key
                ));
            }
            if raw_v.chars().any(is_forbidden_control_or_invisible)
                || looks_like_inline_secret_value(&raw_v)
            {
                return Err(format!(
                    "Setting '{}' in instance '{}' contains forbidden control or secret data.",
                    spec.key, meta.id
                ));
            }
            let mut val_clean = raw_v.trim().to_string();
            if is_verify_ssl_setting_key(spec.key) {
                validate_verify_ssl_setting_value(spec.key, &val_clean)?;
            } else if spec.value_type == "url" && !val_clean.is_empty() {
                val_clean = validate_instance_url(&val_clean, spec.key)?;
            } else if spec.value_type == "choice"
                && !val_clean.is_empty()
                && !spec.choices.is_empty()
                && !spec
                    .choices
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(&val_clean))
            {
                return Err(format!(
                    "Unsupported choice value '{}' for '{}'.",
                    val_clean, spec.key
                ));
            } else if spec.value_type == "bool"
                && !val_clean.is_empty()
                && parse_bool_flag(&val_clean).is_none()
            {
                return Err(format!(
                    "Invalid boolean value '{}' for '{}'.",
                    val_clean, spec.key
                ));
            }
            if clean_settings
                .insert(spec.key.to_string(), val_clean)
                .is_some()
            {
                return Err(format!(
                    "Duplicate setting key '{}' in instance '{}'.",
                    spec.key, meta.id
                ));
            }
        }
        meta.settings = clean_settings;
        out.push(meta);
    }

    Ok(out)
}

#[derive(Serialize)]
struct CanonicalInstanceView<'a> {
    id: &'a str,
    name: &'a str,
    enabled: bool,
    settings: BTreeMap<&'a str, &'a str>,
}

/// Validate and canonically re-serialize `<integration>_instances_json` (empty string for empty).
pub fn canonicalize_integration_instances_json(
    integration_id: &str,
    raw: &str,
) -> Result<String, String> {
    let validated = validate_integration_instances_json(integration_id, raw)?;
    if validated.is_empty() {
        return Ok(String::new());
    }
    let views: Vec<CanonicalInstanceView<'_>> = validated
        .iter()
        .map(|m| CanonicalInstanceView {
            id: &m.id,
            name: &m.name,
            enabled: m.enabled,
            settings: m
                .settings
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect(),
        })
        .collect();
    serde_json::to_string(&views).map_err(|e| format!("Failed to canonicalize instances JSON: {e}"))
}
