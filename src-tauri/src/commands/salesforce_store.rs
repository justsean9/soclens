//! Multi-instance Salesforce settings persistence, sanitized listing,
//! RBAC/lock enforcement, secret zeroization, and local SQLite KV reference hydration cache.

use crate::commands::connectors::connector_not_disabled;
use crate::commands::get_bootstrap_state_inner;
use crate::commands::rbac::{
    is_caller_admin, is_secret_store_key, redacted_audit_log, require_admin,
    resolve_verified_identity,
};
use crate::commands::salesforce::{
    SalesforceInstanceInput, SalesforceInstanceSecretInput, SalesforceInstanceSummary,
};
use crate::commands::salesforce_types::{
    emit_sf_audit, resolve_masked_sf_field, validate_auth_mode_str, validate_primary_input,
};
use crate::commands::settings_store_guard::{
    apply_profile_runtime_and_sync, build_locked_value_map, canonicalize_profile_map,
    effective_values_for_diff, ensure_not_system_identity, load_profile_pair_db_rows,
    map_db_config_changed, map_privileged_differs, merge_runtime_baseline, reject_locked_overrides,
    salesforce_mutates_db_locked_instances, validate_profile_security_constraints,
};
use crate::state::AppState;
use soclens_connectors::salesforce::{
    canonicalize_salesforce_instances_json, sf_instance_secret_key,
    validate_salesforce_api_version, validate_salesforce_instance_slug,
    validate_salesforce_instances_json, SalesforceAuthMode, SalesforceHydrationBundle,
    SalesforceInstanceMeta, DEFAULT_INSTANCE_ID, DEFAULT_SALESFORCE_API_VERSION,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::redact_url_userinfo;
use soclens_core::{BootstrapState, ConnectorSettings};
use soclens_secrets::local_vault::{load_encrypted_secrets_async, save_encrypted_secrets_async};
use soclens_secrets::settings_store::save_settings_store_async;
use soclens_storage::audit_repo;
use std::collections::{HashMap, HashSet};
use zeroize::Zeroize;

const SECRET_FIELDS: &[&str] = &[
    "client_secret",
    "password",
    "security_token",
    "refresh_token",
    "access_token",
];

struct ZeroizeSalesforceSecretMap(Option<HashMap<String, SalesforceInstanceSecretInput>>);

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

struct ZeroizeVaultSecretsMap(HashMap<String, String>);

impl Drop for ZeroizeVaultSecretsMap {
    fn drop(&mut self) {
        for v in self.0.values_mut() {
            v.zeroize();
        }
    }
}

fn cf(settings: &ConnectorSettings, key: &str) -> String {
    settings
        .custom_fields
        .get(key)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn sanitize_url(raw: &str) -> String {
    redact_secrets(&redact_url_userinfo(raw))
}

fn has_sec(secrets: &HashMap<String, String>, id: &str, field: &str) -> bool {
    let k = sf_instance_secret_key(id, field);
    secrets.get(&k).is_some_and(|v| !v.trim().is_empty())
}

fn resolve_secret_source(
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

fn set_or_clear(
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

fn apply_secret_slot(
    updates: &mut HashMap<String, String>,
    clear_keys: &mut Vec<String>,
    id: &str,
    field: &str,
    value: Option<&str>,
    clear: bool,
) {
    let key = sf_instance_secret_key(id, field);
    if clear {
        clear_keys.push(key);
    } else if let Some(val) = value
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "********")
    {
        updates.insert(key, val.to_string());
    }
}

pub async fn save_salesforce_instances_inner(
    state: &AppState,
    profile: String,
    instances: Vec<SalesforceInstanceInput>,
    instance_secrets: Option<HashMap<String, SalesforceInstanceSecretInput>>,
    persist_settings_file: bool,
) -> Result<BootstrapState, String> {
    let sec_guard = ZeroizeSalesforceSecretMap(instance_secrets);
    let target_profile = if profile.trim().is_empty() {
        "default".to_string()
    } else {
        profile.trim().to_string()
    };
    let actor = resolve_verified_identity(state)?.analyst_id;
    let is_admin = is_caller_admin(state)?;

    let (active_profile_name, active_profile_map, existing_profile) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let active_name = if store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            store.active_profile.clone()
        };
        let active_map = canonicalize_profile_map(
            &store
                .profiles
                .get(&store.active_profile)
                .cloned()
                .unwrap_or_default(),
        );
        let existing = canonicalize_profile_map(
            &store
                .profiles
                .get(&target_profile)
                .cloned()
                .unwrap_or_default(),
        );
        (active_name, active_map, existing)
    };
    let (current_db_rows, db_rows) =
        load_profile_pair_db_rows(state, &active_profile_name, &target_profile).await?;
    let _ = state.update_snapshot(|snap| snap.db_admin_rows = current_db_rows.clone());
    let locked_policy = build_locked_value_map(&db_rows);
    let locked_db_keys: HashSet<String> = locked_policy.values.keys().cloned().collect();
    let runtime_settings = state.snapshot()?.settings.clone();
    let sensitive_keys = crate::hydration::sensitive_keys_from_db_rows(&db_rows);
    let target_baseline = if target_profile == active_profile_name {
        merge_runtime_baseline(&existing_profile, &runtime_settings)
    } else {
        existing_profile.clone()
    };
    let existing_target_eff = effective_values_for_diff(&target_baseline, &db_rows);
    let existing_named_map: HashMap<String, SalesforceInstanceMeta> = existing_target_eff
        .get("salesforce_instances_json")
        .and_then(|raw| validate_salesforce_instances_json(raw).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|m| (m.id.clone(), m))
        .collect();

    let direct_inst_json_sensitive = db_rows.iter().any(|r| {
        r.is_sensitive
            && r.key
                .trim()
                .eq_ignore_ascii_case("salesforce_instances_json")
    });
    let mut oracle_sensitive_keys = sensitive_keys.clone();
    oracle_sensitive_keys.extend(crate::hydration::sensitive_keys_from_db_rows(
        &current_db_rows,
    ));
    let oracle_inst_json_sens = direct_inst_json_sensitive
        || current_db_rows.iter().any(|r| {
            r.is_sensitive
                && r.key
                    .trim()
                    .eq_ignore_ascii_case("salesforce_instances_json")
        });
    let mut locked_sf_ids = crate::commands::rbac::locked_salesforce_instance_ids(&current_db_rows);
    locked_sf_ids.extend(crate::commands::rbac::locked_salesforce_instance_ids(
        &db_rows,
    ));
    let mut force_admin_for_locked_sf = false;

    let mut primary_inst: Option<SalesforceInstanceInput> = None;
    let mut primary_masked: HashSet<&'static str> = HashSet::new();
    let mut named_metas: Vec<SalesforceInstanceMeta> = Vec::new();
    for inst in &instances {
        let id_clean = inst.id.trim().to_ascii_lowercase();
        let inst_locked = locked_sf_ids.contains(&id_clean);
        let inst_sens = id_clean != DEFAULT_INSTANCE_ID && oracle_inst_json_sens;
        for (k, raw_v) in [
            ("salesforce_name", inst.name.as_str()),
            ("salesforce_api_url", inst.api_url.as_str()),
            ("salesforce_login_url", inst.login_url.as_str()),
            ("salesforce_web_base_url", inst.web_base_url.as_str()),
            ("salesforce_api_version", inst.api_version.as_str()),
            ("salesforce_auth_mode", inst.auth_mode.as_str()),
            ("salesforce_client_id", inst.client_id.as_str()),
            ("salesforce_username", inst.username.as_str()),
        ] {
            if inst_locked
                && raw_v.trim() != "********"
                && (inst_sens || oracle_sensitive_keys.contains(k))
            {
                force_admin_for_locked_sf = true;
            }
        }
        if inst_locked && (inst_sens || oracle_sensitive_keys.contains("salesforce_enabled")) {
            force_admin_for_locked_sf = true;
        }
        if id_clean == DEFAULT_INSTANCE_ID {
            if primary_inst.is_some() {
                let msg = "Validation error: duplicate 'primary' Salesforce instance.".to_string();
                emit_sf_audit(
                    state,
                    &actor,
                    "salesforce_instances_save",
                    &target_profile,
                    "error",
                    &msg,
                )
                .await;
                return Err(msg);
            }
            let has_primary_cfg = existing_target_eff.contains_key("salesforce_api_url");
            let prev = |k: &str| {
                existing_target_eff
                    .get(k)
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| match k {
                        "salesforce_api_version" if has_primary_cfg => {
                            Some(DEFAULT_SALESFORCE_API_VERSION)
                        }
                        "salesforce_auth_mode" if has_primary_cfg => {
                            Some(SalesforceAuthMode::OAuth2ClientCredentials.as_str())
                        }
                        "salesforce_name" if has_primary_cfg => Some("Primary Salesforce"),
                        _ => None,
                    })
            };
            let mut resolve_p = |raw: &str,
                                 key: &'static str,
                                 label: &str|
             -> Result<String, String> {
                let (val, was_masked) =
                    resolve_masked_sf_field(raw, key, false, &sensitive_keys, prev(key), label)?;
                if was_masked {
                    primary_masked.insert(key);
                }
                Ok(val)
            };
            let unmasked_primary = (|| -> Result<SalesforceInstanceInput, String> {
                Ok(SalesforceInstanceInput {
                    id: DEFAULT_INSTANCE_ID.to_string(),
                    name: resolve_p(&inst.name, "salesforce_name", "name")?,
                    api_url: resolve_p(&inst.api_url, "salesforce_api_url", "api_url")?,
                    login_url: resolve_p(&inst.login_url, "salesforce_login_url", "login_url")?,
                    web_base_url: resolve_p(
                        &inst.web_base_url,
                        "salesforce_web_base_url",
                        "web_base_url",
                    )?,
                    api_version: resolve_p(
                        &inst.api_version,
                        "salesforce_api_version",
                        "api_version",
                    )?,
                    auth_mode: resolve_p(&inst.auth_mode, "salesforce_auth_mode", "auth_mode")?,
                    client_id: resolve_p(&inst.client_id, "salesforce_client_id", "client_id")?,
                    username: resolve_p(&inst.username, "salesforce_username", "username")?,
                    enabled: inst.enabled,
                })
            })();
            let resolved_primary = match unmasked_primary {
                Ok(r) => r,
                Err(msg) => {
                    emit_sf_audit(
                        state,
                        &actor,
                        "salesforce_instances_save",
                        &target_profile,
                        "error",
                        &msg,
                    )
                    .await;
                    return Err(msg);
                }
            };
            match validate_primary_input(&resolved_primary) {
                Ok(canon) => primary_inst = Some(canon),
                Err(msg) => {
                    emit_sf_audit(
                        state,
                        &actor,
                        "salesforce_instances_save",
                        &target_profile,
                        "error",
                        &msg,
                    )
                    .await;
                    return Err(msg);
                }
            }
            continue;
        }
        let slug = match validate_salesforce_instance_slug(&id_clean) {
            Ok(s) => s,
            Err(e) => {
                let msg = format!("Validation error: {e}");
                emit_sf_audit(
                    state,
                    &actor,
                    "salesforce_instances_save",
                    &target_profile,
                    "error",
                    &msg,
                )
                .await;
                return Err(msg);
            }
        };
        let inst_sensitive = direct_inst_json_sensitive;
        let prev_meta = existing_named_map.get(&slug);
        let unmask_named_field = |raw: &str, key: &str, prev_v: Option<&str>, label: &str| {
            resolve_masked_sf_field(raw, key, inst_sensitive, &sensitive_keys, prev_v, label)
                .map(|(v, _)| v)
        };
        let built_meta = (|| -> Result<SalesforceInstanceMeta, String> {
            let name = unmask_named_field(
                &inst.name,
                "salesforce_name",
                prev_meta.map(|m| m.name.as_str()),
                "name",
            )?;
            let api_url = unmask_named_field(
                &inst.api_url,
                "salesforce_api_url",
                prev_meta.map(|m| m.api_url.as_str()),
                "api_url",
            )?;
            let login_url = unmask_named_field(
                &inst.login_url,
                "salesforce_login_url",
                prev_meta.map(|m| m.login_url.as_str()),
                "login_url",
            )?;
            let web_base_url = unmask_named_field(
                &inst.web_base_url,
                "salesforce_web_base_url",
                prev_meta.map(|m| m.web_base_url.as_str()),
                "web_base_url",
            )?;
            let api_version = unmask_named_field(
                &inst.api_version,
                "salesforce_api_version",
                prev_meta.map(|m| m.api_version.as_str()),
                "api_version",
            )?;
            let auth_mode = if inst.auth_mode.trim() == "********" {
                let prev_mode = prev_meta.map(|m| m.auth_mode.as_str());
                let (m_str, _) = resolve_masked_sf_field(
                    &inst.auth_mode,
                    "salesforce_auth_mode",
                    inst_sensitive,
                    &sensitive_keys,
                    prev_mode,
                    "auth_mode",
                )?;
                SalesforceAuthMode::from_str_lossy(&m_str)
            } else {
                validate_auth_mode_str(&inst.auth_mode)?;
                SalesforceAuthMode::from_str_lossy(&inst.auth_mode)
            };
            let client_id = unmask_named_field(
                &inst.client_id,
                "salesforce_client_id",
                prev_meta.map(|m| m.client_id.as_str()),
                "client_id",
            )?;
            let username = unmask_named_field(
                &inst.username,
                "salesforce_username",
                prev_meta.map(|m| m.username.as_str()),
                "username",
            )?;
            Ok(SalesforceInstanceMeta {
                id: slug,
                name,
                api_url,
                login_url,
                web_base_url,
                api_version,
                auth_mode,
                client_id,
                username,
                enabled: inst.enabled,
            })
        })();
        match built_meta {
            Ok(meta) => named_metas.push(meta),
            Err(msg) => {
                emit_sf_audit(
                    state,
                    &actor,
                    "salesforce_instances_save",
                    &target_profile,
                    "error",
                    &msg,
                )
                .await;
                return Err(msg);
            }
        }
    }

    let serialized_named = if named_metas.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&named_metas).map_err(|e| e.to_string())?
    };
    let canonical_named = match canonicalize_salesforce_instances_json(&serialized_named) {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("Validation error: {e}");
            emit_sf_audit(
                state,
                &actor,
                "salesforce_instances_save",
                &target_profile,
                "error",
                &msg,
            )
            .await;
            return Err(msg);
        }
    };
    let validated_named = validate_salesforce_instances_json(&canonical_named)
        .map_err(|e| format!("Validation error: {e}"))?;
    let valid_named_ids: HashSet<String> = validated_named.iter().map(|m| m.id.clone()).collect();

    let mut updates: HashMap<String, String> = HashMap::new();
    let mut clear_keys: Vec<String> = Vec::new();

    if let Some(ref p) = primary_inst {
        for (key, val) in [
            ("salesforce_name", p.name.as_str()),
            ("salesforce_api_url", p.api_url.as_str()),
            ("salesforce_login_url", p.login_url.as_str()),
            ("salesforce_web_base_url", p.web_base_url.as_str()),
            ("salesforce_client_id", p.client_id.as_str()),
            ("salesforce_username", p.username.as_str()),
        ] {
            if primary_masked.contains(key) {
                updates.insert(key.into(), "********".into());
            } else {
                set_or_clear(&mut updates, &mut clear_keys, key, val);
            }
        }
        let ver = validate_salesforce_api_version(&p.api_version)
            .map_err(|e| format!("Validation error: {e}"))?;
        updates.insert(
            "salesforce_api_version".into(),
            if primary_masked.contains("salesforce_api_version") {
                "********".into()
            } else {
                ver
            },
        );
        let mode = SalesforceAuthMode::from_str_lossy(&p.auth_mode).as_str();
        updates.insert(
            "salesforce_auth_mode".into(),
            if primary_masked.contains("salesforce_auth_mode") {
                "********".into()
            } else {
                mode.into()
            },
        );
        updates.insert(
            "salesforce_enabled".into(),
            if p.enabled { "true" } else { "false" }.into(),
        );
    } else if !validated_named.is_empty()
        && existing_profile
            .get("salesforce_enabled")
            .is_none_or(|v| v.trim().is_empty())
    {
        updates.insert("salesforce_enabled".into(), "true".into());
    }

    if canonical_named.is_empty() {
        clear_keys.push("salesforce_instances_json".into());
    } else {
        updates.insert("salesforce_instances_json".into(), canonical_named);
    }

    if let Some(prev_raw) = existing_profile.get("salesforce_instances_json") {
        for prev in validate_salesforce_instances_json(prev_raw).unwrap_or_default() {
            if !valid_named_ids.contains(&prev.id) {
                for field in SECRET_FIELDS {
                    clear_keys.push(sf_instance_secret_key(&prev.id, field));
                }
            }
        }
    }

    if let Some(ref sec_map) = sec_guard.0 {
        for (raw_id, sec_in) in sec_map {
            let id = raw_id.trim().to_ascii_lowercase();
            let allowed = if id == DEFAULT_INSTANCE_ID {
                primary_inst.is_some()
                    || existing_profile
                        .get("salesforce_api_url")
                        .is_some_and(|v| !v.trim().is_empty())
            } else {
                if let Err(e) = validate_salesforce_instance_slug(&id) {
                    let msg = format!("Validation error: {e}");
                    emit_sf_audit(
                        state,
                        &actor,
                        "salesforce_instances_save",
                        &target_profile,
                        "error",
                        &msg,
                    )
                    .await;
                    return Err(msg);
                }
                valid_named_ids.contains(&id)
            };
            if !allowed {
                let msg = format!(
                    "Validation error: unknown Salesforce instance ID '{}' in instance_secrets.",
                    redact_secrets(&id)
                );
                emit_sf_audit(
                    state,
                    &actor,
                    "salesforce_instances_save",
                    &target_profile,
                    "error",
                    &msg,
                )
                .await;
                return Err(msg);
            }
            for (field, val, clr) in [
                (
                    "client_secret",
                    sec_in.client_secret.as_deref(),
                    sec_in.clear_client_secret,
                ),
                (
                    "password",
                    sec_in.password.as_deref(),
                    sec_in.clear_password,
                ),
                (
                    "security_token",
                    sec_in.security_token.as_deref(),
                    sec_in.clear_security_token,
                ),
                (
                    "refresh_token",
                    sec_in.refresh_token.as_deref(),
                    sec_in.clear_refresh_token,
                ),
                (
                    "access_token",
                    sec_in.access_token.as_deref(),
                    sec_in.clear_access_token,
                ),
            ] {
                apply_secret_slot(&mut updates, &mut clear_keys, &id, field, val, clr);
            }
        }
    }

    if !is_admin {
        reject_locked_overrides(
            state,
            &actor,
            "save_salesforce_instances",
            &updates,
            &clear_keys,
            &locked_policy,
        )
        .await?;
    }

    let mut effective_cleared: Vec<String> = clear_keys
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty() && !locked_db_keys.contains(k))
        .collect();
    let mut candidate = existing_profile.clone();
    for k in &effective_cleared {
        candidate.remove(k);
    }
    for (k, v) in &updates {
        let key = k.trim().to_ascii_lowercase();
        let trimmed = v.trim();
        if trimmed == "********" || locked_db_keys.contains(&key) {
            continue;
        }
        if trimmed.is_empty() {
            if candidate.remove(&key).is_some() {
                effective_cleared.push(key);
            }
        } else {
            candidate.insert(key, trimmed.to_string());
        }
    }

    ensure_not_system_identity(state, &actor, "save_salesforce_instances", &candidate).await?;
    if !is_admin && target_profile != active_profile_name {
        reject_locked_overrides(
            state,
            &actor,
            "save_salesforce_instances",
            &candidate,
            &[],
            &locked_policy,
        )
        .await?;
    }
    if let Err(msg) = validate_profile_security_constraints(&candidate) {
        emit_sf_audit(
            state,
            &actor,
            "salesforce_instances_save",
            &target_profile,
            "error",
            &msg,
        )
        .await;
        return Err(msg);
    }

    let before_baseline = merge_runtime_baseline(&active_profile_map, &runtime_settings);
    let before_effective = effective_values_for_diff(&before_baseline, &current_db_rows);
    let after_effective = effective_values_for_diff(&candidate, &db_rows);
    if force_admin_for_locked_sf
        || salesforce_mutates_db_locked_instances(
            &existing_profile,
            &candidate,
            &current_db_rows,
            &db_rows,
            false,
        )
        || salesforce_mutates_db_locked_instances(
            &active_profile_map,
            &candidate,
            &current_db_rows,
            &db_rows,
            false,
        )
        || salesforce_mutates_db_locked_instances(
            &before_effective,
            &after_effective,
            &current_db_rows,
            &db_rows,
            false,
        )
        || map_privileged_differs(&existing_profile, &candidate)
        || map_privileged_differs(&active_profile_map, &candidate)
        || map_privileged_differs(&before_effective, &after_effective)
    {
        let _ = require_admin(state, "save_salesforce_instances").await?;
    }
    let db_changed = map_db_config_changed(&active_profile_map, &candidate);

    // Sync/prune cleared or superseded Salesforce secret keys in vault.enc.json BEFORE committing
    // settings_store so deleted or rotated vault credentials fail closed instead of resurrecting.
    let mut touched_vault_keys: HashSet<String> = effective_cleared
        .iter()
        .chain(updates.keys())
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| is_secret_store_key(k))
        .collect();
    // Do not prune keys whose update is masked ("********") since the existing secret is retained.
    for (k, v) in &updates {
        if v.trim() == "********" {
            touched_vault_keys.remove(&k.trim().to_ascii_lowercase());
        }
    }
    let vault_path = state.workspace_dir.join("vault.enc.json");
    if !touched_vault_keys.is_empty() && vault_path.is_file() {
        let Some(pass) = state.vault_master_key_for_read() else {
            let msg = "Encrypted secret vault is locked: unlock the vault before modifying or clearing Salesforce credentials.".to_string();
            emit_sf_audit(
                state,
                &actor,
                "salesforce_instances_save",
                &target_profile,
                "denied",
                &msg,
            )
            .await;
            return Err(msg);
        };
        let raw_vault = match load_encrypted_secrets_async(
            vault_path.clone(),
            pass.clone(),
            "ws_default".to_string(),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                let msg = redact_secrets(&format!(
                    "Failed to open encrypted secret vault while updating Salesforce credentials: {e}"
                ));
                emit_sf_audit(
                    state,
                    &actor,
                    "salesforce_instances_save",
                    &target_profile,
                    "error",
                    &msg,
                )
                .await;
                return Err(msg);
            }
        };
        let mut vault_map = ZeroizeVaultSecretsMap(raw_vault);
        let before_len = vault_map.0.len();
        let mut removed_vals = Vec::new();
        vault_map.0.retain(|k, v| {
            if touched_vault_keys.contains(&k.trim().to_ascii_lowercase()) {
                removed_vals.push(std::mem::take(v));
                false
            } else {
                true
            }
        });
        for mut rv in removed_vals {
            rv.zeroize();
        }
        if vault_map.0.len() != before_len {
            if let Err(e) = save_encrypted_secrets_async(
                vault_path,
                pass,
                "ws_default".to_string(),
                vault_map.0.clone(),
            )
            .await
            {
                let msg = redact_secrets(&format!(
                    "Failed to prune cleared/rotated Salesforce secrets from encrypted vault: {e}"
                ));
                emit_sf_audit(
                    state,
                    &actor,
                    "salesforce_instances_save",
                    &target_profile,
                    "error",
                    &msg,
                )
                .await;
                return Err(msg);
            }
        }
    }

    let next_store = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let mut next_store = store.clone();
        next_store
            .profiles
            .insert(target_profile.clone(), candidate.clone());
        next_store.active_profile = target_profile.clone();
        next_store
    };
    let new_summary = if persist_settings_file {
        Some(
            save_settings_store_async(next_store.clone())
                .await
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    {
        let mut store = state.settings_store.lock().map_err(|e| e.to_string())?;
        *store = next_store;
    }
    let active_map = candidate;
    if let Some(summary) = new_summary {
        if let Ok(mut es) = state.encryption_summary.lock() {
            *es = summary;
        }
    }
    for cleared in &effective_cleared {
        state.remove_pam_secret_key(cleared);
    }
    apply_profile_runtime_and_sync(
        state,
        &active_map,
        &db_rows,
        &effective_cleared,
        db_changed,
        target_profile != active_profile_name,
    )
    .await?;

    if let Err(err) = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "salesforce_instances_saved",
            &target_profile,
            "ok",
            &format!(
                "Saved {} Salesforce instance(s) ({} key updates, {} cleared)",
                instances.len(),
                updates.len(),
                effective_cleared.len()
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }

    get_bootstrap_state_inner(state).await
}
