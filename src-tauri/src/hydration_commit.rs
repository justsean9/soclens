//! Atomic two-phase state and persistence commit helpers for settings hydration,
//! profile switches, imports, and local vault/KV synchronization.

use crate::commands::rbac::is_caller_admin;
use crate::hydration::{
    apply_effective_to_runtime_with_vault, redact_connector_settings_with_db_rows,
    scrub_pam_maps_for_effective, EffectiveProfileView,
};
use crate::pam_auto::has_pam_ref_prefix;
use crate::state::{
    load_local_preferences, save_local_preferences, sync_db_backend_file_async, AppState,
};
use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings, UiBranding};
use soclens_secrets::local_vault::{load_encrypted_secrets, load_encrypted_secrets_async};
use soclens_secrets::settings_store::{
    default_local_keyfile_path, load_settings_from_path_async, save_settings_store_async,
    SettingsStore,
};
use soclens_storage::admin_settings_repo::{
    load_effective_admin_rows_for_policy, AdminControlledSettingRow,
};
use soclens_storage::{audit_repo, DbPool, StorageEngine};
use std::collections::HashMap;
use std::path::Path;
use zeroize::Zeroizing;

pub(crate) struct RuntimeCommitInputs<'a> {
    pub local_profile: &'a HashMap<String, String>,
    pub db_rows: &'a [AdminControlledSettingRow],
    pub cleared_keys: &'a [String],
    pub vault_baseline: Option<&'a HashMap<String, String>>,
    pub clear_all_pam: bool,
    pub new_store: Option<SettingsStore>,
    pub new_encryption_summary: Option<String>,
    pub kv_branding: Option<UiBranding>,
    pub kv_policy: Option<AIPolicyConfig>,
    pub kv_prefs: Option<AppPreferences>,
    pub persist_kv: bool,
    pub persist_settings_file: bool,
    pub sync_db_backend: Option<(&'a Path, &'a HashMap<String, String>)>,
}

pub(crate) async fn resolve_vault_baseline_async(
    state: &AppState,
) -> Result<Option<HashMap<String, String>>, String> {
    let Some(pass) = state.vault_master_key_for_read_async().await else {
        return Ok(None);
    };
    let vault_path = state.workspace_dir.join("vault.enc.json");
    if !vault_path.is_file() {
        return Ok(None);
    }
    let raw = load_encrypted_secrets_async(vault_path, pass, "ws_default".to_string())
        .await
        .map_err(|e| format!("Failed to load local vault secrets: {e}"))?;
    let mut out = HashMap::new();
    for (k, v) in raw {
        let trim_k = k.trim();
        let key_lc = trim_k.to_ascii_lowercase();
        let val = v.trim();
        if !key_lc.is_empty()
            && !val.is_empty()
            && !has_pam_ref_prefix(val)
            && (!out.contains_key(&key_lc) || trim_k == key_lc.as_str())
        {
            out.insert(key_lc, val.to_string());
        }
    }
    Ok(Some(out))
}

pub(crate) fn resolve_vault_baseline(
    state: &AppState,
) -> Result<Option<HashMap<String, String>>, String> {
    let Some(pass) = state.vault_master_key_for_read() else {
        return Ok(None);
    };
    let vault_path = state.workspace_dir.join("vault.enc.json");
    if !vault_path.is_file() {
        return Ok(None);
    }
    let raw = load_encrypted_secrets(&vault_path, &pass, "ws_default")
        .map_err(|e| format!("Failed to load local vault secrets: {e}"))?;
    let mut out = HashMap::new();
    for (k, v) in raw {
        let trim_k = k.trim();
        let key_lc = trim_k.to_ascii_lowercase();
        let val = v.trim();
        if !key_lc.is_empty()
            && !val.is_empty()
            && !has_pam_ref_prefix(val)
            && (!out.contains_key(&key_lc) || trim_k == key_lc.as_str())
        {
            out.insert(key_lc, val.to_string());
        }
    }
    Ok(Some(out))
}

async fn load_kv<T: serde::de::DeserializeOwned>(storage: &StorageEngine, key: &str) -> Option<T> {
    let raw = audit_repo::get_kv_setting(&storage.pool, key)
        .await
        .ok()??;
    serde_json::from_str(&raw).ok()
}

pub(crate) async fn persist_kv_snapshot(
    state: &AppState,
    settings: &ConnectorSettings,
    prefs: &AppPreferences,
    db_rows: &[AdminControlledSettingRow],
) -> Result<(), String> {
    let mut kv_settings = settings.clone();
    let mut kv_prefs = prefs.clone();
    redact_connector_settings_with_db_rows(&mut kv_settings, Some(&mut kv_prefs), db_rows, true);
    let settings_json = serde_json::to_string(&kv_settings).map_err(|e| e.to_string())?;
    let shared_admin = if state.is_shared_db_mode() {
        Some(is_caller_admin(state)?)
    } else {
        None
    };

    match shared_admin {
        Some(true) => {
            audit_repo::set_kv_setting(&state.storage.pool, "connector_settings", &settings_json)
                .await
                .map_err(|e| e.to_string())?;
        }
        Some(false) => {}
        None => {
            let prefs_json = serde_json::to_string(&kv_prefs).map_err(|e| e.to_string())?;
            audit_repo::set_kv_setting(&state.storage.pool, "connector_settings", &settings_json)
                .await
                .map_err(|e| e.to_string())?;
            audit_repo::set_kv_setting(&state.storage.pool, "app_preferences", &prefs_json)
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    save_local_preferences(&state.workspace_dir, prefs)?;
    Ok(())
}

/// Atomically preflight all runtime locks, compute next state on clones, persist KV/files,
/// and commit all runtime mutexes only after all fallible steps succeed.
pub(crate) async fn commit_profile_runtime_state(
    state: &AppState,
    inputs: RuntimeCommitInputs<'_>,
) -> Result<EffectiveProfileView, String> {
    let _commit_guard = state.runtime_commit_gate.lock().await;
    let apply_kill_switch = inputs.kv_policy.is_some();
    if inputs.persist_settings_file && inputs.new_store.is_none() {
        if let Ok(err_g) = state.settings_load_error.lock() {
            if let Some(ref load_err) = *err_g {
                return Err(format!(
                    "Settings store is locked or corrupt ({load_err}); refusing to overwrite with defaults."
                ));
            }
        }
    }
    let (
        eff,
        next_store,
        next_enc,
        next_brand,
        next_pol,
        next_pref,
        next_set,
        next_sec,
        next_pam,
        next_src,
    ) = {
        let store_g = state.settings_store.lock().map_err(|e| e.to_string())?;
        let enc_g = state.encryption_summary.lock().map_err(|e| e.to_string())?;
        let brand_g = state.branding.lock().map_err(|e| e.to_string())?;
        let pol_g = state.policy.lock().map_err(|e| e.to_string())?;
        let pref_g = state.preferences.lock().map_err(|e| e.to_string())?;
        let _db_g = state
            .db_admin_rows
            .lock()
            .map_err(|_| "Permission denied: admin settings state unavailable.".to_string())?;
        let set_g = state.settings.lock().map_err(|e| e.to_string())?;
        let sec_g = state.secrets.lock().map_err(|e| e.to_string())?;
        let pam_g = state
            .pam_secrets
            .lock()
            .map_err(|_| "PAM secrets state unavailable.".to_string())?;
        let src_g = state
            .secret_sources
            .lock()
            .map_err(|_| "Secret sources state unavailable.".to_string())?;

        let next_store = inputs.new_store.unwrap_or_else(|| store_g.clone());
        let next_enc = inputs
            .new_encryption_summary
            .unwrap_or_else(|| enc_g.clone());
        let next_brand = inputs.kv_branding.unwrap_or_else(|| brand_g.clone());
        let mut next_pol = inputs.kv_policy.unwrap_or_else(|| pol_g.clone());
        let mut next_pref = inputs.kv_prefs.unwrap_or_else(|| pref_g.clone());
        let mut next_set = set_g.clone();
        let mut next_sec: HashMap<String, String> = sec_g
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().to_string()))
            .collect();
        let mut next_pam = pam_g.clone();
        let mut next_src = src_g.clone();

        let eff = apply_effective_to_runtime_with_vault(
            inputs.local_profile,
            inputs.db_rows,
            inputs.cleared_keys,
            inputs.vault_baseline,
            &mut next_set,
            &mut next_sec,
            &mut next_src,
            &mut next_pref,
            &mut next_pol,
        );
        if inputs.clear_all_pam {
            next_pam.clear();
            next_src.retain(|_, v| v != "pam");
        } else {
            scrub_pam_maps_for_effective(&eff, &mut next_pam, &mut next_src);
        }
        (
            eff, next_store, next_enc, next_brand, next_pol, next_pref, next_set, next_sec,
            next_pam, next_src,
        )
    };

    if inputs.persist_kv {
        persist_kv_snapshot(state, &next_set, &next_pref, inputs.db_rows).await?;
    }
    let saved_summary = if inputs.persist_settings_file {
        Some(
            save_settings_store_async(next_store.clone())
                .await
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    if let Some((dir, map)) = inputs.sync_db_backend {
        sync_db_backend_file_async(dir.to_path_buf(), map.clone()).await?;
    }

    {
        let mut store_g = state.settings_store.lock().map_err(|e| e.to_string())?;
        let mut enc_g = state.encryption_summary.lock().map_err(|e| e.to_string())?;
        let mut brand_g = state.branding.lock().map_err(|e| e.to_string())?;
        let mut pol_g = state.policy.lock().map_err(|e| e.to_string())?;
        let mut pref_g = state.preferences.lock().map_err(|e| e.to_string())?;
        let mut db_g = state
            .db_admin_rows
            .lock()
            .map_err(|_| "Permission denied: admin settings state unavailable.".to_string())?;
        let mut set_g = state.settings.lock().map_err(|e| e.to_string())?;
        let mut sec_g = state.secrets.lock().map_err(|e| e.to_string())?;
        let mut pam_g = state
            .pam_secrets
            .lock()
            .map_err(|_| "PAM secrets state unavailable.".to_string())?;
        let mut src_g = state
            .secret_sources
            .lock()
            .map_err(|_| "Secret sources state unavailable.".to_string())?;

        *store_g = next_store;
        *enc_g = saved_summary.unwrap_or(next_enc);
        *brand_g = next_brand;
        *pol_g = next_pol;
        *pref_g = next_pref;
        *db_g = inputs.db_rows.to_vec();
        *set_g = next_set;
        *sec_g = next_sec
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v)))
            .collect();
        *pam_g = next_pam;
        *src_g = next_src;
        if apply_kill_switch {
            state.kill_switch.set_engaged(pol_g.kill_switch_engaged);
        } else {
            pol_g.kill_switch_engaged = state.kill_switch.is_engaged();
        }
    }
    state.invalidate_es_schema_cache();
    Ok(eff)
}

pub(crate) async fn load_runtime_kv_overrides(
    state: &AppState,
    storage: &StorageEngine,
) -> (
    Option<AIPolicyConfig>,
    Option<UiBranding>,
    Option<AppPreferences>,
) {
    let kv_policy: Option<AIPolicyConfig> =
        load_kv(storage, "ai_policy")
            .await
            .map(|mut p: AIPolicyConfig| {
                p.normalize_manual_only();
                p
            });
    let kv_branding: Option<UiBranding> = load_kv(storage, "ui_branding").await;
    let is_shared = matches!(storage.pool, DbPool::Postgres(_)) || state.is_shared_db_mode();
    let kv_prefs: Option<AppPreferences> = if is_shared {
        load_local_preferences(&state.workspace_dir)
    } else {
        load_local_preferences(&state.workspace_dir).or(load_kv(storage, "app_preferences").await)
    };
    (kv_policy, kv_branding, kv_prefs)
}

pub(crate) async fn rehydrate_state_from_storage_impl(
    state: &AppState,
    storage: &StorageEngine,
    profile_override: Option<&str>,
    reload_local_file: bool,
) -> Result<(), String> {
    rehydrate_state_from_storage_with_cleared_impl(
        state,
        storage,
        profile_override,
        reload_local_file,
        &[],
    )
    .await
}

pub(crate) async fn rehydrate_state_from_storage_with_cleared_impl(
    state: &AppState,
    storage: &StorageEngine,
    profile_override: Option<&str>,
    reload_local_file: bool,
    cleared_keys: &[String],
) -> Result<(), String> {
    let (kv_policy, kv_branding, kv_prefs) = load_runtime_kv_overrides(state, storage).await;

    let (new_store, new_enc, active_profile, local_profile) = {
        let mut loaded_pair = None;
        if reload_local_file {
            let settings_file = Path::new(&state.settings_path);
            if settings_file.is_file() {
                let keyfile = default_local_keyfile_path();
                loaded_pair = Some(
                    load_settings_from_path_async(settings_file.to_path_buf(), keyfile, None)
                        .await
                        .map_err(|e| e.to_string())?,
                );
            }
        }
        let existing_store = state
            .settings_store
            .lock()
            .map_err(|e| e.to_string())?
            .clone();
        let (store_ref, enc_opt, new_store_opt) = match loaded_pair {
            Some((st, sum)) => (st.clone(), Some(sum), Some(st)),
            None => (existing_store, None, None),
        };
        let target = profile_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&store_ref.active_profile)
            .to_string();
        let map = store_ref.profiles.get(&target).cloned().unwrap_or_default();
        (new_store_opt, enc_opt, target, map)
    };

    let vault_baseline = resolve_vault_baseline_async(state).await?;
    let admin_key = state.admin_key_clone();
    let db_rows = load_effective_admin_rows_for_policy(
        &storage.pool,
        Some(&active_profile),
        admin_key.as_ref(),
    )
    .await
    .map_err(|e| format!("Failed to load admin policy settings: {e}"))?;

    commit_profile_runtime_state(
        state,
        RuntimeCommitInputs {
            local_profile: &local_profile,
            db_rows: &db_rows,
            cleared_keys,
            vault_baseline: vault_baseline.as_ref(),
            clear_all_pam: false,
            new_store,
            new_encryption_summary: new_enc,
            kv_branding,
            kv_policy,
            kv_prefs,
            persist_kv: false,
            persist_settings_file: false,
            sync_db_backend: None,
        },
    )
    .await?;
    Ok(())
}
