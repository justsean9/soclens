//! Multi-instance Grafana settings persistence, sanitized listing, and
//! connection probe helpers backed by the encrypted settings store and RBAC.

use crate::commands::connectors::connector_not_disabled;
use crate::commands::get_bootstrap_state_inner;
use crate::commands::grafana::{
    GrafanaInstanceInput, GrafanaInstanceSecretInput, GrafanaInstanceSummary,
};
use crate::commands::rbac::{is_caller_admin, redacted_audit_log, resolve_verified_identity};
use crate::commands::settings_store::{build_locked_value_map, reject_locked_overrides};
use crate::commands::settings_store_guard::load_profile_pair_db_rows;
use crate::hydration::apply_effective_to_runtime;
use crate::state::{persist_runtime_settings_kv, AppState};
use soclens_connectors::grafana::{
    canonicalize_grafana_instances_json, grafana_instance_password_secret_key,
    grafana_instance_token_secret_key, validate_grafana_instances_json, validate_instance_slug,
    validate_org_id, GrafanaAuthMode, GrafanaConfig, GrafanaInstanceMeta, DEFAULT_INSTANCE_ID,
};
use soclens_connectors::http_client::validate_and_encode_path_segment;
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::redact_url_userinfo;
use soclens_core::{BootstrapState, ConnectorSettings};
use soclens_secrets::legacy_settings::save_original_settings_store;
use soclens_storage::audit_repo;
use std::collections::{HashMap, HashSet};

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

fn resolve_secret_source(
    secret_sources: &HashMap<String, String>,
    tok_key: &str,
    pwd_key: &str,
    has_token: bool,
    has_password: bool,
) -> String {
    secret_sources
        .get(tok_key)
        .or_else(|| secret_sources.get(pwd_key))
        .cloned()
        .unwrap_or_else(|| {
            if has_token || has_password {
                "vault".to_string()
            } else {
                "unset".to_string()
            }
        })
}

pub fn list_grafana_instances_inner(
    state: &AppState,
) -> Result<Vec<GrafanaInstanceSummary>, String> {
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let secret_sources = state.effective_secret_sources_snapshot()?;
    let mut out = Vec::new();

    let primary_url = cf(&settings, "grafana_base_url");
    let primary_tok_key = grafana_instance_token_secret_key(DEFAULT_INSTANCE_ID);
    let primary_pwd_key = grafana_instance_password_secret_key(DEFAULT_INSTANCE_ID);
    let has_primary_tok = secrets
        .get(&primary_tok_key)
        .is_some_and(|v| !v.trim().is_empty());
    let has_primary_pwd = secrets
        .get(&primary_pwd_key)
        .is_some_and(|v| !v.trim().is_empty());
    if !primary_url.is_empty() || has_primary_tok || has_primary_pwd {
        let name = {
            let n = cf(&settings, "grafana_name");
            if n.is_empty() {
                "Primary Grafana".to_string()
            } else {
                n
            }
        };
        out.push(GrafanaInstanceSummary {
            id: DEFAULT_INSTANCE_ID.to_string(),
            name,
            base_url: sanitize_url(&primary_url),
            auth_mode: GrafanaAuthMode::from_str_lossy(&cf(&settings, "grafana_auth_mode"))
                .as_str()
                .to_string(),
            username: cf(&settings, "grafana_username"),
            org_id: cf(&settings, "grafana_org_id"),
            default_loki_uid: cf(&settings, "grafana_default_loki_uid"),
            default_prom_uid: cf(&settings, "grafana_default_prom_uid"),
            loki_direct_url: sanitize_url(&cf(&settings, "grafana_loki_direct_url")),
            enabled: connector_not_disabled(&settings, "grafana_enabled"),
            has_token: has_primary_tok,
            has_password: has_primary_pwd,
            secret_source: resolve_secret_source(
                &secret_sources,
                &primary_tok_key,
                &primary_pwd_key,
                has_primary_tok,
                has_primary_pwd,
            ),
        });
    }

    let raw_json = cf(&settings, "grafana_instances_json");
    for meta in validate_grafana_instances_json(&raw_json).unwrap_or_default() {
        let tok_key = grafana_instance_token_secret_key(&meta.id);
        let pwd_key = grafana_instance_password_secret_key(&meta.id);
        let has_tok = secrets.get(&tok_key).is_some_and(|v| !v.trim().is_empty());
        let has_pwd = secrets.get(&pwd_key).is_some_and(|v| !v.trim().is_empty());
        out.push(GrafanaInstanceSummary {
            id: meta.id,
            name: meta.name,
            base_url: sanitize_url(&meta.base_url),
            auth_mode: meta.auth_mode.as_str().to_string(),
            username: meta.username,
            org_id: meta.org_id,
            default_loki_uid: meta.default_loki_uid,
            default_prom_uid: meta.default_prom_uid,
            loki_direct_url: sanitize_url(&meta.loki_direct_url),
            enabled: meta.enabled,
            has_token: has_tok,
            has_password: has_pwd,
            secret_source: resolve_secret_source(
                &secret_sources,
                &tok_key,
                &pwd_key,
                has_tok,
                has_pwd,
            ),
        });
    }
    Ok(out)
}

fn validate_primary_instance_input(inst: &GrafanaInstanceInput) -> Result<(), String> {
    let mode_lc = inst.auth_mode.trim().to_ascii_lowercase();
    if !matches!(mode_lc.as_str(), "" | "bearer" | "basic") {
        return Err(format!(
            "Validation error: unsupported Grafana auth_mode '{}'; expected 'bearer' or 'basic'.",
            redact_secrets(&inst.auth_mode)
        ));
    }
    let mut cfg = GrafanaConfig::default();
    cfg.base_url = inst.base_url.trim().to_string();
    cfg.loki_direct_url = inst.loki_direct_url.trim().to_string();
    cfg.org_id = inst.org_id.trim().to_string();
    if !cfg.base_url.is_empty() {
        cfg.normalized_base_url()
            .map_err(|e| format!("Validation error: {e}"))?;
    }
    cfg.normalized_loki_direct_url()
        .map_err(|e| format!("Validation error: {e}"))?;
    validate_org_id(&cfg.org_id).map_err(|e| format!("Validation error: {e}"))?;
    if !inst.default_loki_uid.trim().is_empty() {
        validate_and_encode_path_segment(inst.default_loki_uid.trim())
            .map_err(|e| format!("Validation error: {e}"))?;
    }
    if !inst.default_prom_uid.trim().is_empty() {
        validate_and_encode_path_segment(inst.default_prom_uid.trim())
            .map_err(|e| format!("Validation error: {e}"))?;
    }
    Ok(())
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

pub async fn save_grafana_instances_inner(
    state: &AppState,
    profile: String,
    instances: Vec<GrafanaInstanceInput>,
    instance_secrets: Option<HashMap<String, GrafanaInstanceSecretInput>>,
    persist_settings_file: bool,
) -> Result<BootstrapState, String> {
    let target_profile = if profile.trim().is_empty() {
        "default".to_string()
    } else {
        profile.trim().to_string()
    };
    let actor = resolve_verified_identity(state)?.analyst_id;
    let active_profile = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        if store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            store.active_profile.clone()
        }
    };
    let (current_db_rows, db_rows) =
        load_profile_pair_db_rows(state, &active_profile, &target_profile).await?;
    if let Ok(mut guard) = state.db_admin_rows.lock() {
        *guard = current_db_rows;
    }
    let is_admin = is_caller_admin(state)?;
    let locked_map = build_locked_value_map(&db_rows);
    let locked_db_keys: HashSet<String> = locked_map.keys().cloned().collect();
    let existing_profile = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        store
            .profiles
            .get(&target_profile)
            .cloned()
            .unwrap_or_default()
    };

    let mut primary_inst: Option<&GrafanaInstanceInput> = None;
    let mut named_metas: Vec<GrafanaInstanceMeta> = Vec::new();
    for inst in &instances {
        let id_clean = inst.id.trim().to_ascii_lowercase();
        if id_clean == DEFAULT_INSTANCE_ID {
            if primary_inst.is_some() {
                return Err("Validation error: duplicate 'default' Grafana instance.".into());
            }
            validate_primary_instance_input(inst)?;
            primary_inst = Some(inst);
            continue;
        }
        let mode_lc = inst.auth_mode.trim().to_ascii_lowercase();
        if !matches!(mode_lc.as_str(), "" | "bearer" | "basic") {
            return Err(format!(
                "Validation error: unsupported Grafana auth_mode '{}'; expected 'bearer' or 'basic'.",
                redact_secrets(&inst.auth_mode)
            ));
        }
        named_metas.push(GrafanaInstanceMeta {
            id: id_clean,
            name: inst.name.trim().to_string(),
            base_url: inst.base_url.trim().to_string(),
            auth_mode: GrafanaAuthMode::from_str_lossy(&mode_lc),
            username: inst.username.trim().to_string(),
            org_id: inst.org_id.trim().to_string(),
            default_loki_uid: inst.default_loki_uid.trim().to_string(),
            default_prom_uid: inst.default_prom_uid.trim().to_string(),
            loki_direct_url: inst.loki_direct_url.trim().to_string(),
            enabled: inst.enabled,
        });
    }

    let serialized_named = if named_metas.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&named_metas).map_err(|e| e.to_string())?
    };
    let canonical_named = canonicalize_grafana_instances_json(&serialized_named)
        .map_err(|e| format!("Validation error: {e}"))?;
    let validated_named = validate_grafana_instances_json(&canonical_named)
        .map_err(|e| format!("Validation error: {e}"))?;
    let valid_named_ids: HashSet<String> = validated_named.iter().map(|m| m.id.clone()).collect();

    let mut updates: HashMap<String, String> = HashMap::new();
    let mut clear_keys: Vec<String> = Vec::new();

    if let Some(p) = primary_inst {
        set_or_clear(
            &mut updates,
            &mut clear_keys,
            "grafana_base_url",
            &p.base_url,
        );
        let mode = GrafanaAuthMode::from_str_lossy(&p.auth_mode).as_str();
        updates.insert("grafana_auth_mode".into(), mode.into());
        set_or_clear(
            &mut updates,
            &mut clear_keys,
            "grafana_username",
            &p.username,
        );
        set_or_clear(&mut updates, &mut clear_keys, "grafana_org_id", &p.org_id);
        set_or_clear(
            &mut updates,
            &mut clear_keys,
            "grafana_default_loki_uid",
            &p.default_loki_uid,
        );
        set_or_clear(
            &mut updates,
            &mut clear_keys,
            "grafana_default_prom_uid",
            &p.default_prom_uid,
        );
        set_or_clear(
            &mut updates,
            &mut clear_keys,
            "grafana_loki_direct_url",
            &p.loki_direct_url,
        );
        updates.insert(
            "grafana_enabled".into(),
            if p.enabled { "true" } else { "false" }.into(),
        );
    } else if !validated_named.is_empty()
        && existing_profile
            .get("grafana_enabled")
            .is_none_or(|v| v.trim().is_empty())
    {
        updates.insert("grafana_enabled".into(), "true".into());
    }

    if canonical_named.is_empty() {
        clear_keys.push("grafana_instances_json".into());
    } else {
        updates.insert("grafana_instances_json".into(), canonical_named);
    }

    if let Some(prev_raw) = existing_profile.get("grafana_instances_json") {
        for prev in validate_grafana_instances_json(prev_raw).unwrap_or_default() {
            if !valid_named_ids.contains(&prev.id) {
                clear_keys.push(grafana_instance_token_secret_key(&prev.id));
                clear_keys.push(grafana_instance_password_secret_key(&prev.id));
            }
        }
    }

    if let Some(sec_map) = instance_secrets {
        for (raw_id, sec_in) in sec_map {
            let id = raw_id.trim().to_ascii_lowercase();
            let allowed = if id == DEFAULT_INSTANCE_ID {
                primary_inst.is_some()
                    || existing_profile
                        .get("grafana_base_url")
                        .is_some_and(|v| !v.trim().is_empty())
            } else {
                validate_instance_slug(&id).map_err(|e| format!("Validation error: {e}"))?;
                valid_named_ids.contains(&id)
            };
            if !allowed {
                return Err(format!(
                    "Validation error: unknown Grafana instance ID '{}' in instance_secrets.",
                    redact_secrets(&id)
                ));
            }
            let tok_key = grafana_instance_token_secret_key(&id);
            let pwd_key = grafana_instance_password_secret_key(&id);
            if sec_in.clear_token {
                clear_keys.push(tok_key);
            } else if let Some(tok) = sec_in
                .api_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "********")
            {
                updates.insert(tok_key, tok.to_string());
            }
            if sec_in.clear_password {
                clear_keys.push(pwd_key);
            } else if let Some(pwd) = sec_in
                .password
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "********")
            {
                updates.insert(pwd_key, pwd.to_string());
            }
        }
    }

    if !is_admin {
        reject_locked_overrides(
            state,
            &actor,
            "save_grafana_instances",
            &updates,
            &clear_keys,
            &locked_map,
        )
        .await?;
    }
    if let Ok(mut guard) = state.db_admin_rows.lock() {
        *guard = db_rows.clone();
    }

    let mut effective_cleared: Vec<String> = clear_keys
        .iter()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty() && !locked_db_keys.contains(&k.to_ascii_lowercase()))
        .collect();

    let (active_map, new_summary) = {
        let mut store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let mut candidate = store
            .profiles
            .get(&target_profile)
            .cloned()
            .unwrap_or_default();
        for k in &effective_cleared {
            candidate.remove(k);
        }
        for (k, v) in &updates {
            let key = k.trim();
            let trimmed = v.trim();
            if trimmed == "********" || locked_db_keys.contains(&key.to_ascii_lowercase()) {
                continue;
            }
            if trimmed.is_empty() {
                if candidate.remove(key).is_some() {
                    effective_cleared.push(key.to_string());
                }
            } else {
                candidate.insert(key.to_string(), trimmed.to_string());
            }
        }
        store
            .profiles
            .insert(target_profile.clone(), candidate.clone());
        store.active_profile = target_profile.clone();
        let summary = if persist_settings_file {
            Some(save_original_settings_store(&store).map_err(|e| e.to_string())?)
        } else {
            None
        };
        (candidate, summary)
    };

    if let Some(summary) = new_summary {
        if let Ok(mut es) = state.encryption_summary.lock() {
            *es = summary;
        }
    }
    for cleared in &effective_cleared {
        state.remove_pam_secret_key(cleared);
    }
    if let (Ok(mut s), Ok(mut sec), Ok(mut src), Ok(mut p), Ok(mut pol)) = (
        state.settings.lock(),
        state.secrets.lock(),
        state.secret_sources.lock(),
        state.preferences.lock(),
        state.policy.lock(),
    ) {
        apply_effective_to_runtime(
            &active_map,
            &db_rows,
            &effective_cleared,
            &mut s,
            &mut sec,
            &mut src,
            &mut p,
            &mut pol,
        );
    }
    persist_runtime_settings_kv(state).await?;
    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;

    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "grafana_instances_saved",
            &target_profile,
            "ok",
            &format!(
                "Saved {} Grafana instance(s) ({} key updates, {} cleared)",
                instances.len(),
                updates.len(),
                effective_cleared.len()
            ),
        ),
    )
    .await;

    get_bootstrap_state_inner(state).await
}
