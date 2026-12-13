//! Multi-instance Salesforce settings persistence, sanitized listing,
//! RBAC/lock enforcement, secret zeroization, and local SQLite KV reference hydration cache.

use crate::commands::connectors::connector_not_disabled;
use crate::commands::rbac::resolve_verified_identity;
use crate::commands::salesforce::{SalesforceInstanceSecretInput, SalesforceInstanceSummary};
use crate::state::AppState;
use soclens_connectors::salesforce::{
    sf_instance_secret_key, validate_salesforce_instances_json, SalesforceAuthMode,
    SalesforceHydrationBundle, DEFAULT_INSTANCE_ID, DEFAULT_SALESFORCE_API_VERSION,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::redact_url_userinfo;
use soclens_core::ConnectorSettings;
use soclens_storage::audit_repo;
use std::collections::HashMap;
use zeroize::Zeroize;

const SECRET_FIELDS: &[&str] = &[
    "client_secret",
    "password",
    "security_token",
    "refresh_token",
    "access_token",
];

pub(super) struct ZeroizeSalesforceSecretMap(
    Option<HashMap<String, SalesforceInstanceSecretInput>>,
);

impl Drop for ZeroizeSalesforceSecretMap {
    fn drop(&mut self) {
        if let Some(ref mut map) = self.0 {
            for sec in map.values_mut() {
                for v in [
                    &mut sec.client_secret,
                    &mut sec.password,
                    &mut sec.security_token,
                    &mut sec.refresh_token,
                    &mut sec.access_token,
                ]
                .into_iter()
                .flatten()
                {
                    v.zeroize();
                }
            }
        }
    }
}

pub(super) struct ZeroizeVaultSecretsMap(HashMap<String, String>);

impl Drop for ZeroizeVaultSecretsMap {
    fn drop(&mut self) {
        for v in self.0.values_mut() {
            v.zeroize();
        }
    }
}

pub(super) fn cf(settings: &ConnectorSettings, key: &str) -> String {
    settings
        .custom_fields
        .get(key)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn sanitize_url(raw: &str) -> String {
    redact_secrets(&redact_url_userinfo(raw))
}

pub(super) fn has_sec(secrets: &HashMap<String, String>, id: &str, field: &str) -> bool {
    let k = sf_instance_secret_key(id, field);
    secrets.get(&k).is_some_and(|v| !v.trim().is_empty())
}

pub(super) fn resolve_secret_source(
    secret_sources: &HashMap<String, String>,
    id: &str,
    any_present: bool,
) -> String {
    for field in SECRET_FIELDS {
        let k = sf_instance_secret_key(id, field);
        if let Some(src) = secret_sources.get(&k) {
            return src.clone();
        }
    }
    if any_present {
        "vault".to_string()
    } else {
        "unset".to_string()
    }
}

pub(super) fn set_or_clear(
    updates: &mut HashMap<String, String>,
    clear_keys: &mut Vec<String>,
    key: &str,
    val: &str,
) {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        clear_keys.push(key.to_string());
    } else {
        updates.insert(key.to_string(), trimmed.to_string());
    }
}

fn hydration_cache_key(instance_id: &str) -> String {
    let slug = instance_id.trim().to_ascii_lowercase();
    let clean = if slug.is_empty() {
        DEFAULT_INSTANCE_ID
    } else {
        slug.as_str()
    };
    format!("salesforce_hydrated_cache:{clean}")
}

pub async fn save_cached_salesforce_hydration(
    state: &AppState,
    instance_id: &str,
    bundle: &SalesforceHydrationBundle,
) -> Result<(), String> {
    let payload = serde_json::to_string(bundle).map_err(|e| e.to_string())?;
    audit_repo::set_kv_setting(
        &state.storage.pool,
        &hydration_cache_key(instance_id),
        &payload,
    )
    .await
    .map_err(|e| e.to_string())
}

pub async fn get_cached_salesforce_hydration_inner(
    state: &AppState,
    instance_id: &str,
) -> Result<Option<SalesforceHydrationBundle>, String> {
    let raw = audit_repo::get_kv_setting(&state.storage.pool, &hydration_cache_key(instance_id))
        .await
        .map_err(|e| e.to_string())?;
    match raw {
        Some(json_str) if !json_str.trim().is_empty() => {
            let parsed = serde_json::from_str::<SalesforceHydrationBundle>(&json_str)
                .map_err(|e| format!("Corrupt Salesforce hydration cache: {e}"))?;
            Ok(Some(parsed))
        }
        _ => Ok(None),
    }
}

pub fn list_salesforce_instances_inner(
    state: &AppState,
) -> Result<Vec<SalesforceInstanceSummary>, String> {
    let _ = resolve_verified_identity(state)?;
    let settings = state.snapshot()?.settings.clone();
    let db_rows = state
        .snapshot()
        .map_err(|_| "Admin policy state unavailable.".to_string())?
        .db_admin_rows
        .clone();
    let sensitive_keys = crate::hydration::sensitive_keys_from_db_rows(&db_rows);
    let mask_primary = |key: &str, value: String| -> String {
        if !value.trim().is_empty() && sensitive_keys.contains(key) {
            "********".to_string()
        } else {
            value
        }
    };
    let mask_inst_all = db_rows.iter().any(|r| {
        r.is_sensitive
            && r.key
                .trim()
                .eq_ignore_ascii_case("salesforce_instances_json")
    });
    let mask_named = |key: &str, value: String| -> String {
        if !value.trim().is_empty() && (mask_inst_all || sensitive_keys.contains(key)) {
            "********".to_string()
        } else {
            value
        }
    };
    let secrets = state.effective_secrets_snapshot()?;
    let secret_sources = state.effective_secret_sources_snapshot()?;
    let mut out = Vec::new();

    let primary_url = cf(&settings, "salesforce_api_url");
    let has_csec = has_sec(&secrets, DEFAULT_INSTANCE_ID, "client_secret");
    let has_pwd = has_sec(&secrets, DEFAULT_INSTANCE_ID, "password");
    let has_rtok = has_sec(&secrets, DEFAULT_INSTANCE_ID, "refresh_token");
    let has_atok = has_sec(&secrets, DEFAULT_INSTANCE_ID, "access_token");
    let any_primary_sec = has_csec || has_pwd || has_rtok || has_atok;
    if !primary_url.is_empty() || any_primary_sec {
        let name = {
            let n = cf(&settings, "salesforce_name");
            if n.is_empty() {
                "Primary Salesforce".to_string()
            } else {
                n
            }
        };
        let api_version = {
            let v = cf(&settings, "salesforce_api_version");
            if v.is_empty() {
                DEFAULT_SALESFORCE_API_VERSION.to_string()
            } else {
                v
            }
        };
        out.push(SalesforceInstanceSummary {
            id: DEFAULT_INSTANCE_ID.to_string(),
            name: mask_primary("salesforce_name", name),
            api_url: mask_primary("salesforce_api_url", sanitize_url(&primary_url)),
            login_url: mask_primary(
                "salesforce_login_url",
                sanitize_url(&cf(&settings, "salesforce_login_url")),
            ),
            web_base_url: mask_primary(
                "salesforce_web_base_url",
                sanitize_url(&cf(&settings, "salesforce_web_base_url")),
            ),
            api_version: mask_primary("salesforce_api_version", api_version),
            auth_mode: mask_primary(
                "salesforce_auth_mode",
                SalesforceAuthMode::from_str_lossy(&cf(&settings, "salesforce_auth_mode"))
                    .as_str()
                    .to_string(),
            ),
            client_id: mask_primary(
                "salesforce_client_id",
                cf(&settings, "salesforce_client_id"),
            ),
            username: mask_primary("salesforce_username", cf(&settings, "salesforce_username")),
            enabled: connector_not_disabled(&settings, "salesforce_enabled"),
            has_client_secret: has_csec,
            has_password: has_pwd,
            has_refresh_token: has_rtok,
            has_access_token: has_atok,
            secret_source: resolve_secret_source(
                &secret_sources,
                DEFAULT_INSTANCE_ID,
                any_primary_sec,
            ),
        });
    }

    let raw_json = cf(&settings, "salesforce_instances_json");
    for meta in validate_salesforce_instances_json(&raw_json).unwrap_or_default() {
        let has_csec = has_sec(&secrets, &meta.id, "client_secret");
        let has_pwd = has_sec(&secrets, &meta.id, "password");
        let has_rtok = has_sec(&secrets, &meta.id, "refresh_token");
        let has_atok = has_sec(&secrets, &meta.id, "access_token");
        let any_sec = has_csec || has_pwd || has_rtok || has_atok;
        out.push(SalesforceInstanceSummary {
            id: meta.id.clone(),
            name: mask_named("salesforce_name", meta.name),
            api_url: mask_named("salesforce_api_url", sanitize_url(&meta.api_url)),
            login_url: mask_named("salesforce_login_url", sanitize_url(&meta.login_url)),
            web_base_url: mask_named("salesforce_web_base_url", sanitize_url(&meta.web_base_url)),
            api_version: mask_named("salesforce_api_version", meta.api_version),
            auth_mode: mask_named("salesforce_auth_mode", meta.auth_mode.as_str().to_string()),
            client_id: mask_named("salesforce_client_id", meta.client_id),
            username: mask_named("salesforce_username", meta.username),
            enabled: meta.enabled,
            has_client_secret: has_csec,
            has_password: has_pwd,
            has_refresh_token: has_rtok,
            has_access_token: has_atok,
            secret_source: resolve_secret_source(&secret_sources, &meta.id, any_sec),
        });
    }
    Ok(out)
}

mod save;

pub use save::save_salesforce_instances_inner;
