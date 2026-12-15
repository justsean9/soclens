//! Multi-instance Grafana metadata validation, canonicalization, and
//! origin-bound credential resolution.

use super::models::{
    validate_grafana_base_url, GrafanaAuthMode, GrafanaConfig, DEFAULT_INSTANCE_ID,
};
use super::query_guard::{validate_instance_slug, validate_org_id};
use crate::http_client::validate_and_encode_path_segment;
use crate::ConnectorError;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::ConnectorSettings;
use std::collections::{HashMap, HashSet};

pub const MAX_GRAFANA_INSTANCES: usize = 16;
const MAX_INSTANCES_JSON_BYTES: usize = 64 * 1024;
const MAX_JSON_SCAN_DEPTH: usize = 16;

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
pub struct GrafanaInstanceMeta {
    #[serde(default, deserialize_with = "de_null_string")]
    pub id: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub base_url: String,
    #[serde(default)]
    pub auth_mode: GrafanaAuthMode,
    #[serde(default, deserialize_with = "de_null_string")]
    pub username: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub org_id: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub default_loki_uid: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub default_prom_uid: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub loki_direct_url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for GrafanaInstanceMeta {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            base_url: String::new(),
            auth_mode: GrafanaAuthMode::Bearer,
            username: String::new(),
            org_id: String::new(),
            default_loki_uid: String::new(),
            default_prom_uid: String::new(),
            loki_direct_url: String::new(),
            enabled: true,
        }
    }
}

/// Encrypted secret key name for a Grafana instance's Bearer API token.
pub fn grafana_instance_token_secret_key(instance_id: &str) -> String {
    let id = instance_id.trim().to_ascii_lowercase();
    if id.is_empty() || id == DEFAULT_INSTANCE_ID {
        "grafana_api_token".to_string()
    } else {
        format!("grafana_instance_{id}_api_token")
    }
}

/// Encrypted secret key name for a Grafana instance's Basic Auth password.
pub fn grafana_instance_password_secret_key(instance_id: &str) -> String {
    let id = instance_id.trim().to_ascii_lowercase();
    if id.is_empty() || id == DEFAULT_INSTANCE_ID {
        "grafana_password".to_string()
    } else {
        format!("grafana_instance_{id}_password")
    }
}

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
    {
        return true;
    }
    low.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\''))
        .any(|tok| (tok.starts_with("glsa_") || tok.starts_with("glc_")) && tok.len() >= 12)
}

fn scan_for_forbidden_secrets(val: &Value, depth: usize) -> Result<(), ConnectorError> {
    if depth > MAX_JSON_SCAN_DEPTH {
        return Err(ConnectorError::GuardBlocked(
            "Grafana instances JSON exceeds maximum nesting depth.".into(),
        ));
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
                if FORBIDDEN_SECRET_JSON_KEYS.contains(&norm.as_str()) {
                    return Err(ConnectorError::GuardBlocked(format!(
                        "Grafana instances JSON must not contain raw secret field '{k}'; store credentials in the encrypted secret store."
                    )));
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
            return Err(ConnectorError::GuardBlocked(
                "Grafana instances JSON must not contain raw secret or token values; store credentials in the encrypted secret store."
                    .into(),
            ));
        }
        _ => {}
    }
    Ok(())
}

/// Strictly validate `grafana_instances_json` metadata array.
/// Fails closed on unknown fields, raw secret keys or values, >16 instances, invalid slugs,
/// `"default"` collisions, duplicate IDs, invalid/non-HTTPS URLs, embedded userinfo, or invalid org IDs.
pub fn validate_grafana_instances_json(
    raw: &str,
) -> Result<Vec<GrafanaInstanceMeta>, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.len() > MAX_INSTANCES_JSON_BYTES {
        return Err(ConnectorError::GuardBlocked(
            "Grafana instances JSON exceeds maximum allowed size (64 KiB).".into(),
        ));
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| {
        ConnectorError::GuardBlocked(format!("Invalid Grafana instances JSON: {e}"))
    })?;
    let Some(items) = val.as_array() else {
        return Err(ConnectorError::GuardBlocked(
            "Grafana instances JSON must be a JSON array.".into(),
        ));
    };
    if items.len() > MAX_GRAFANA_INSTANCES {
        return Err(ConnectorError::GuardBlocked(format!(
            "Grafana instances JSON exceeds maximum {MAX_GRAFANA_INSTANCES} instances."
        )));
    }
    scan_for_forbidden_secrets(&val, 0)?;

    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(obj) = item.as_object() else {
            return Err(ConnectorError::GuardBlocked(
                "Each Grafana instance entry must be a JSON object.".into(),
            ));
        };
        if let Some(mode_val) = obj.get("auth_mode") {
            if let Some(m) = mode_val.as_str() {
                let low = m.trim().to_ascii_lowercase();
                if !matches!(low.as_str(), "" | "bearer" | "basic") {
                    return Err(ConnectorError::GuardBlocked(format!(
                        "Unsupported Grafana auth_mode '{m}'; expected 'bearer' or 'basic'."
                    )));
                }
            } else if !mode_val.is_null() {
                return Err(ConnectorError::GuardBlocked(
                    "Grafana instance auth_mode must be 'bearer' or 'basic'.".into(),
                ));
            }
        }
        let mut meta: GrafanaInstanceMeta = serde_json::from_value(item.clone()).map_err(|e| {
            ConnectorError::GuardBlocked(format!("Invalid Grafana instance entry: {e}"))
        })?;
        meta.id = validate_instance_slug(&meta.id)?;
        if meta.id == DEFAULT_INSTANCE_ID {
            return Err(ConnectorError::GuardBlocked(
                "Grafana instance ID 'default' is reserved for the primary Grafana settings."
                    .into(),
            ));
        }
        if !seen.insert(meta.id.clone()) {
            return Err(ConnectorError::GuardBlocked(format!(
                "Duplicate Grafana instance ID '{}'.",
                meta.id
            )));
        }
        meta.base_url = validate_grafana_base_url(&meta.base_url, "Grafana instance")?;
        if !meta.loki_direct_url.trim().is_empty() {
            meta.loki_direct_url =
                validate_grafana_base_url(&meta.loki_direct_url, "Grafana instance direct Loki")?;
        } else {
            meta.loki_direct_url.clear();
        }
        meta.org_id = validate_org_id(&meta.org_id)?.unwrap_or_default();
        meta.default_loki_uid = meta.default_loki_uid.trim().to_string();
        if !meta.default_loki_uid.is_empty() {
            validate_and_encode_path_segment(&meta.default_loki_uid)?;
        }
        meta.default_prom_uid = meta.default_prom_uid.trim().to_string();
        if !meta.default_prom_uid.is_empty() {
            validate_and_encode_path_segment(&meta.default_prom_uid)?;
        }
        meta.username = meta.username.trim().to_string();
        meta.name = meta.name.trim().to_string();
        if meta.name.is_empty() {
            meta.name = meta.id.clone();
        }
        for field in [
            &meta.name,
            &meta.username,
            &meta.default_loki_uid,
            &meta.default_prom_uid,
        ] {
            if field.chars().any(char::is_control) || looks_like_inline_secret_value(field) {
                return Err(ConnectorError::GuardBlocked(
                    "Grafana instance metadata field contains forbidden control or secret data."
                        .into(),
                ));
            }
        }
        out.push(meta);
    }
    Ok(out)
}

/// Validate and canonically re-serialize `grafana_instances_json` (empty string for blank/empty array).
pub fn canonicalize_grafana_instances_json(raw: &str) -> Result<String, ConnectorError> {
    let validated = validate_grafana_instances_json(raw)?;
    if validated.is_empty() {
        return Ok(String::new());
    }
    serde_json::to_string(&validated).map_err(|e| {
        ConnectorError::GuardBlocked(format!(
            "Failed to canonicalize Grafana instances JSON: {e}"
        ))
    })
}

fn cf_trimmed(settings: &ConnectorSettings, key: &str) -> String {
    settings
        .custom_fields
        .get(key)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Resolve all configured & enabled Grafana instances from `ConnectorSettings` and `secrets`.
/// Primary `"default"` uses `grafana_base_url` + `grafana_api_token`/`grafana_password`.
/// Additional instances from `grafana_instances_json` are strictly paired with their own
/// origin-bound `grafana_instance_<id>_api_token` / `_password` keys (never falling back to primary).
pub fn resolve_grafana_instances(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> Vec<GrafanaConfig> {
    let verify_ssl = settings.effective_verify_ssl();
    let ca_bundle = settings
        .custom_fields
        .get("ca_bundle")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            (!settings.splunk_ca_bundle.trim().is_empty())
                .then(|| settings.splunk_ca_bundle.trim().to_string())
        })
        .or_else(|| {
            settings
                .custom_fields
                .get("grafana_ca_bundle")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let https_proxy = settings
        .custom_fields
        .get("https_proxy")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut out = Vec::new();
    let primary_url = cf_trimmed(settings, "grafana_base_url");
    if !primary_url.is_empty() {
        let auth_mode = GrafanaAuthMode::from_str_lossy(&cf_trimmed(settings, "grafana_auth_mode"));
        let name = {
            let n = cf_trimmed(settings, "grafana_name");
            if n.is_empty() {
                "Grafana".to_string()
            } else {
                n
            }
        };
        out.push(GrafanaConfig {
            instance_id: DEFAULT_INSTANCE_ID.to_string(),
            name,
            base_url: primary_url,
            auth_mode,
            api_token: secrets
                .get(&grafana_instance_token_secret_key(DEFAULT_INSTANCE_ID))
                .map(|s| s.trim().to_string())
                .unwrap_or_default(),
            username: cf_trimmed(settings, "grafana_username"),
            password: secrets
                .get(&grafana_instance_password_secret_key(DEFAULT_INSTANCE_ID))
                .map(|s| s.trim().to_string())
                .unwrap_or_default(),
            org_id: cf_trimmed(settings, "grafana_org_id"),
            default_loki_uid: cf_trimmed(settings, "grafana_default_loki_uid"),
            default_prom_uid: cf_trimmed(settings, "grafana_default_prom_uid"),
            loki_direct_url: cf_trimmed(settings, "grafana_loki_direct_url"),
            verify_ssl,
            ca_bundle: ca_bundle.clone(),
            https_proxy: https_proxy.clone(),
        });
    }

    let raw_instances = cf_trimmed(settings, "grafana_instances_json");
    if let Ok(metas) = validate_grafana_instances_json(&raw_instances) {
        for meta in metas {
            if !meta.enabled {
                continue;
            }
            let tok_key = grafana_instance_token_secret_key(&meta.id);
            let pwd_key = grafana_instance_password_secret_key(&meta.id);
            out.push(GrafanaConfig {
                instance_id: meta.id,
                name: meta.name,
                base_url: meta.base_url,
                auth_mode: meta.auth_mode,
                api_token: secrets
                    .get(&tok_key)
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default(),
                username: meta.username,
                password: secrets
                    .get(&pwd_key)
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default(),
                org_id: meta.org_id,
                default_loki_uid: meta.default_loki_uid,
                default_prom_uid: meta.default_prom_uid,
                loki_direct_url: meta.loki_direct_url,
                verify_ssl,
                ca_bundle: ca_bundle.clone(),
                https_proxy: https_proxy.clone(),
            });
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_grafana_instances_follows_global_allow_insecure_certs() {
        let mut settings = ConnectorSettings::default();
        settings
            .custom_fields
            .insert("grafana_enabled".into(), "true".into());
        settings.custom_fields.insert(
            "grafana_base_url".into(),
            "https://grafana.sim-corp.test".into(),
        );
        settings
            .custom_fields
            .insert("grafana_verify_ssl".into(), "false".into());
        let secrets = HashMap::from([(
            "grafana_api_token".to_string(),
            "mock-grafana-token".to_string(),
        )]);

        let strict = resolve_grafana_instances(&settings, &secrets);
        assert_eq!(strict.len(), 1);
        assert!(
            strict[0].verify_ssl,
            "per-connector grafana_verify_ssl=false must not bypass global strict TLS"
        );

        settings.allow_insecure_certs = true;
        let insecure = resolve_grafana_instances(&settings, &secrets);
        assert_eq!(insecure.len(), 1);
        assert!(!insecure[0].verify_ssl);
    }
}
