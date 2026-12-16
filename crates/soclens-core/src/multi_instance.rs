//! Universal multi-instance integration metadata validation, origin-bound
//! credential projection, fail-closed alert instance routing, and provenance stamping.

mod routing;
mod validation;

pub use routing::{
    alert_instance_id, pick_integration_instance_for_alert, resolve_integration_instances,
    stamp_alert_instance_provenance,
};
pub use validation::{
    canonicalize_integration_instances_json, validate_integration_instances_json,
};

use crate::models::ConnectorSettings;
use crate::settings_specs::SETTING_SPECS;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;

pub const DEFAULT_INSTANCE_ID: &str = "default";
pub const MAX_INTEGRATION_INSTANCES: usize = 16;
pub const MAX_INSTANCES_JSON_BYTES: usize = 64 * 1024;
const MAX_SLUG_LEN: usize = 32;

/// All 24 generic multi-instance integrations.
/// Excludes `osint` (single passive-feed key bundle) and integrations with dedicated schemas
/// (`grafana`, `salesforce`, `webhooks`, `slack`, `teams`).
pub const MULTI_INSTANCE_INTEGRATIONS: &[&str] = &[
    "splunk",
    "sentinelone",
    "recorded_future",
    "checkpoint_email",
    "knowbe4",
    "servicenow",
    "xmatters",
    "wazuh",
    "elastic_security",
    "opensearch_siem",
    "misp",
    "opencti",
    "dfir_iris",
    "jira_cloud",
    "okta",
    "cloudflare",
    "github_security",
    "crowdstrike",
    "ms_defender_xdr",
    "ms_sentinel",
    "cortex_xdr",
    "proofpoint_tap",
    "wiz",
    "tenable_vm",
];

fn default_true() -> bool {
    true
}

fn de_null_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConnectorInstanceMeta {
    #[serde(default, deserialize_with = "de_null_string")]
    pub id: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub settings: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct ResolvedIntegrationInstance {
    pub integration_id: String,
    pub instance_id: String,
    pub instance_name: String,
    pub enabled: bool,
    pub settings: ConnectorSettings,
    pub secrets: HashMap<String, String>,
}

pub fn canonical_multi_instance_integration_id(id: &str) -> Option<&'static str> {
    let trimmed = id.trim();
    MULTI_INSTANCE_INTEGRATIONS
        .iter()
        .copied()
        .find(|m| m.eq_ignore_ascii_case(trimmed))
}

pub fn is_multi_instance_integration(id: &str) -> bool {
    canonical_multi_instance_integration_id(id).is_some()
}

pub fn instances_json_setting_key(integration_id: &str) -> Option<String> {
    canonical_multi_instance_integration_id(integration_id).map(|id| format!("{id}_instances_json"))
}

pub fn integration_id_for_instances_json_key(key: &str) -> Option<&'static str> {
    let low = key.trim().to_ascii_lowercase();
    let prefix = low.strip_suffix("_instances_json")?;
    canonical_multi_instance_integration_id(prefix)
}

pub(super) fn is_forbidden_control_or_invisible(c: char) -> bool {
    c.is_control()
        || matches!(
            c as u32,
            0x200B..=0x200F
                | 0x202A..=0x202E
                | 0x2060..=0x2069
                | 0xFEFF
                | 0xE0000..=0xE007F
        )
}

/// Strictly validate an instance slug (`[a-z0-9][a-z0-9_-]{0,31}`), rejecting reserved IDs
/// (`default`, `all`, `primary`), traversal characters, colons, uppercase, and control chars.
pub fn validate_instance_slug(slug: &str) -> Result<String, String> {
    if slug.chars().any(is_forbidden_control_or_invisible) {
        return Err("Instance ID contains forbidden control or invisible characters.".into());
    }
    let s = slug.trim();
    if s.is_empty() || s.len() > MAX_SLUG_LEN {
        return Err(
            "Instance ID must be 1..=32 lowercase ASCII alphanumeric, '-', or '_' characters."
                .into(),
        );
    }
    let bytes = s.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err("Instance ID must start with [a-z0-9] and contain only [a-z0-9_-].".into());
    }
    if matches!(s, "default" | "all" | "primary") {
        return Err(format!("Instance ID '{s}' is reserved."));
    }
    Ok(s.to_string())
}

/// Compute the encrypted vault secret key for an integration instance's canonical secret field.
/// Returns `canonical_secret_key` unchanged when `instance_id` is empty or `"default"`.
pub fn integration_instance_secret_key(
    integration_id: &str,
    instance_id: &str,
    canonical_secret_key: &str,
) -> String {
    let integ = integration_id.trim().to_ascii_lowercase();
    let inst = instance_id.trim().to_ascii_lowercase();
    let canon = canonical_secret_key.trim().to_ascii_lowercase();
    if inst.is_empty() || inst == DEFAULT_INSTANCE_ID {
        canon
    } else {
        format!("{integ}_instance_{inst}_{canon}")
    }
}

/// Parse `<integration>_instance_<slug>_<canonical_secret_key>` back into
/// `(integration_id, instance_slug, canonical_secret_key)`, validating all three parts against
/// `MULTI_INSTANCE_INTEGRATIONS`, `validate_instance_slug`, and secret specs in `SETTING_SPECS`.
pub fn parse_integration_instance_secret_key(key: &str) -> Option<(String, String, String)> {
    let low = key.trim().to_ascii_lowercase();
    for &integ in MULTI_INSTANCE_INTEGRATIONS {
        let prefix = format!("{integ}_instance_");
        let Some(rest) = low.strip_prefix(&prefix) else {
            continue;
        };
        let mut secret_keys: Vec<&'static str> = SETTING_SPECS
            .iter()
            .filter(|s| s.category == integ && s.secret)
            .map(|s| s.key)
            .collect();
        secret_keys.sort_by_key(|k| std::cmp::Reverse(k.len()));
        for spec_key in secret_keys {
            let suffix = format!("_{spec_key}");
            if let Some(slug_part) = rest.strip_suffix(&suffix) {
                if let Ok(valid_slug) = validate_instance_slug(slug_part) {
                    return Some((integ.to_string(), valid_slug, spec_key.to_string()));
                }
            }
        }
        return None;
    }
    None
}
