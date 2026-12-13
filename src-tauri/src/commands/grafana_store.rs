//! Multi-instance Grafana settings persistence, sanitized listing, and
//! connection probe helpers backed by the encrypted settings store and RBAC.

use crate::commands::connectors::connector_not_disabled;
use crate::commands::get_bootstrap_state_inner;
use crate::commands::grafana::{
    GrafanaInstanceInput, GrafanaInstanceSecretInput, GrafanaInstanceSummary,
};
use crate::commands::rbac::{
    is_caller_admin, redacted_audit_log, require_admin, resolve_verified_identity,
};
use crate::commands::settings_store_guard::{
    apply_profile_runtime_and_sync, build_locked_value_map, canonicalize_profile_map,
    effective_values_for_diff, ensure_not_system_identity, load_profile_pair_db_rows,
    map_db_config_changed, map_privileged_differs, merge_runtime_baseline, reject_locked_overrides,
    validate_profile_security_constraints,
};
use crate::state::AppState;
use soclens_connectors::grafana::{
    canonicalize_grafana_instances_json, grafana_instance_password_secret_key,
    grafana_instance_token_secret_key, validate_grafana_instances_json, validate_instance_slug,
    validate_org_id, GrafanaAuthMode, GrafanaConfig, GrafanaInstanceMeta, DEFAULT_INSTANCE_ID,
};
use soclens_connectors::http_client::validate_and_encode_path_segment;
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::redact_url_userinfo;
use soclens_core::{BootstrapState, ConnectorSettings};
use soclens_secrets::local_vault::{load_encrypted_secrets_async, save_encrypted_secrets_async};
use soclens_secrets::settings_store::save_settings_store_async;
use soclens_storage::audit_repo;
use std::collections::{HashMap, HashSet};
use zeroize::Zeroize;

struct ZeroizeGrafanaSecretMap(Option<HashMap<String, GrafanaInstanceSecretInput>>);

impl Drop for ZeroizeGrafanaSecretMap {
    fn drop(&mut self) {
        if let Some(ref mut map) = self.0 {
            for sec in map.values_mut() {
                if let Some(ref mut tok) = sec.api_token {
                    tok.zeroize();
                }
                if let Some(ref mut pwd) = sec.password {
                    pwd.zeroize();
                }
            }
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
    let settings = state.snapshot()?.settings.clone();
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
    let instance_secrets = ZeroizeGrafanaSecretMap(instance_secrets);
    let target_profile = if profile.trim().is_empty() {
        "default".to_string()
    } else {
        profile.trim().to_string()
    };
    let actor = resolve_verified_identity(state)?.analyst_id;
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
                .get(&active_name)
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
    let runtime_settings = state.snapshot()?.settings.clone();
    let (current_db_rows, db_rows) =
        load_profile_pair_db_rows(state, &active_profile_name, &target_profile).await?;
    let _ = state.update_snapshot(|snap| snap.db_admin_rows = current_db_rows.clone());
    let is_admin = is_caller_admin(state)?;
    let locked_policy = build_locked_value_map(&db_rows);
    let locked_db_keys: HashSet<String> = locked_policy.values.keys().cloned().collect();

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

    if let Some(ref sec_map) = instance_secrets.0 {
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

    ensure_not_system_identity(state, &actor, "save_grafana_instances", &candidate).await?;
    if !is_admin && target_profile != active_profile_name {
        reject_locked_overrides(
            state,
            &actor,
            "save_grafana_instances",
            &candidate,
            &[],
            &locked_policy,
        )
        .await?;
    }
    validate_profile_security_constraints(&candidate)?;

    let before_baseline = merge_runtime_baseline(&active_profile_map, &runtime_settings);
    let before_effective = effective_values_for_diff(&before_baseline, &current_db_rows);
    let after_effective = effective_values_for_diff(&candidate, &db_rows);
    if map_privileged_differs(&existing_profile, &candidate)
        || map_privileged_differs(&active_profile_map, &candidate)
        || map_privileged_differs(&before_effective, &after_effective)
    {
        let _ = require_admin(state, "save_grafana_instances").await?;
    }
    let db_changed = map_db_config_changed(&active_profile_map, &candidate);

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
    let has_cleared_secrets = effective_cleared
        .iter()
        .any(|k| crate::commands::rbac::is_secret_store_key(k));
    let vault_path = state.workspace_dir.join("vault.enc.json");
    if has_cleared_secrets && vault_path.is_file() {
        let pass = state
            .vault_master_key_for_read_async()
            .await
            .ok_or_else(|| {
                "Vault is locked; unlock vault before clearing Grafana secrets.".to_string()
            })?;
        let mut raw_vault = load_encrypted_secrets_async(
            vault_path.clone(),
            pass.clone(),
            "ws_default".to_string(),
        )
        .await
        .map_err(|e| redact_secrets(&format!("Failed to load vault for secret pruning: {e}")))?;
        let cleared_lc: HashSet<String> = effective_cleared
            .iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .collect();
        let before_len = raw_vault.len();
        let mut removed_vals = Vec::new();
        raw_vault.retain(|k, v| {
            if cleared_lc.contains(&k.trim().to_ascii_lowercase()) {
                removed_vals.push(std::mem::take(v));
                false
            } else {
                true
            }
        });
        for mut rv in removed_vals {
            rv.zeroize();
        }
        if raw_vault.len() != before_len {
            save_encrypted_secrets_async(vault_path, pass, "ws_default".to_string(), raw_vault)
                .await
                .map_err(|e| {
                    redact_secrets(&format!(
                        "Failed to prune cleared Grafana secrets from vault: {e}"
                    ))
                })?;
        }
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
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }

    get_bootstrap_state_inner(state).await
}
