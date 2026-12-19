use super::{canonicalize_profile_map, DEDICATED_RUNTIME_KEYS, EXTRA_RUNTIME_KEYS};
use crate::commands::rbac::{is_privileged_setting_key, is_secret_store_key, policy_key_aliases};
use crate::hydration::{
    apply_effective_to_runtime_zeroizing, scrub_stale_pam_secrets_from_effective,
};
use crate::state::{persist_runtime_settings_kv, AppState};
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::SETTING_SPECS;
use soclens_core::{AppPreferences, ConnectorSettings};
use soclens_secrets::local_vault::{load_encrypted_secrets_async, save_encrypted_secrets_async};
use soclens_storage::admin_settings_repo::{
    load_effective_admin_policy_rows_with_key, AdminControlledSettingRow,
};
use std::collections::{HashMap, HashSet};
use zeroize::Zeroize;

struct ZeroizeVaultSecretsMap(HashMap<String, String>);

impl Drop for ZeroizeVaultSecretsMap {
    fn drop(&mut self) {
        for v in self.0.values_mut() {
            v.zeroize();
        }
    }
}

fn set_or_remove(map: &mut HashMap<String, String>, key: &str, val: &str) {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        map.remove(key);
    } else {
        map.insert(key.to_string(), trimmed.to_string());
    }
}

struct DbSyncOverlay {
    locked_keys: HashSet<String>,
    non_empty_values: HashMap<String, String>,
}

impl DbSyncOverlay {
    fn from_rows(db_rows: &[AdminControlledSettingRow]) -> Self {
        let direct_db_non_empty: HashSet<String> = db_rows
            .iter()
            .filter(|r| !r.value_text.trim().is_empty())
            .map(|r| r.key.trim().to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect();
        let mut locked_keys = HashSet::new();
        let mut non_empty_values = HashMap::new();
        for row in db_rows {
            let key = row.key.trim().to_ascii_lowercase();
            if key.is_empty() {
                continue;
            }
            let aliases = policy_key_aliases(&key);
            if row.locked_for_analysts {
                locked_keys.insert(key.clone());
                for alias in &aliases {
                    locked_keys.insert(alias.to_ascii_lowercase());
                }
            }
            let val = row.value_text.trim();
            if !val.is_empty() {
                non_empty_values.insert(key.clone(), val.to_string());
                for alias in aliases {
                    let alias_lc = alias.to_ascii_lowercase();
                    if alias_lc != key && !direct_db_non_empty.contains(&alias_lc) {
                        non_empty_values
                            .entry(alias_lc)
                            .or_insert_with(|| val.to_string());
                    }
                }
            }
        }
        Self {
            locked_keys,
            non_empty_values,
        }
    }

    fn preserves_prior(
        &self,
        key: &str,
        trimmed_val: &str,
        prior: &HashMap<String, String>,
        is_admin: bool,
    ) -> bool {
        if self.locked_keys.contains(key) {
            return true;
        }
        if !is_admin && is_privileged_setting_key(key) {
            return true;
        }
        !prior.contains_key(key)
            && self
                .non_empty_values
                .get(key)
                .is_some_and(|db_v| db_v == trimmed_val)
    }
}

fn set_or_remove_guarded(
    map: &mut HashMap<String, String>,
    prior: &HashMap<String, String>,
    overlay: &DbSyncOverlay,
    is_admin: bool,
    key: &str,
    val: &str,
) {
    let trimmed = val.trim();
    if overlay.preserves_prior(key, trimmed, prior, is_admin) {
        return;
    }
    set_or_remove(map, key, trimmed);
}

/// Synchronize runtime `ConnectorSettings` and `AppPreferences` updates (from `save_settings`)
/// into the active `settings_store` profile map using canonical lowercase keys without touching
/// secret entries or DB connection metadata, and without leaking DB-controlled policy values or
/// unauthorized privileged keys into `profile_map`.
pub(crate) fn sync_runtime_settings_into_profile_map(
    profile_map: &mut HashMap<String, String>,
    settings: &ConnectorSettings,
    prefs: &AppPreferences,
    db_rows: &[AdminControlledSettingRow],
    is_admin: bool,
) {
    let prior = canonicalize_profile_map(profile_map);
    let overlay = DbSyncOverlay::from_rows(db_rows);
    *profile_map = prior.clone();

    let allow_insecure = settings.allow_insecure_certs.to_string();
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "allow_insecure_certs",
        &allow_insecure,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "splunk_host",
        &settings.splunk_base_url,
    );
    let sp_ssl = settings.splunk_verify_ssl.to_string();
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "splunk_verify_ssl",
        &sp_ssl,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "ca_bundle",
        &settings.splunk_ca_bundle,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "s1_console_url",
        &settings.s1_base_url,
    );
    let s1_ssl = settings.s1_verify_ssl.to_string();
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "s1_verify_ssl",
        &s1_ssl,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "rf_base_url",
        &settings.rf_base_url,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "rf_llm_provider",
        &settings.llm_provider,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "rf_llm_model",
        &settings.llm_model,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "rf_llm_base_url",
        &settings.llm_base_url,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "llm_bypass_proxy",
        &settings.llm_bypass_proxy.to_string(),
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "ms_copilot_auth_mode",
        &settings.copilot_transport,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "ms_copilot_tenant_id",
        &settings.copilot_tenant_id,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "ms_copilot_client_id",
        &settings.copilot_client_id,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "secret_provider",
        &settings.pam_provider,
    );
    let pam_url_key = match settings.pam_provider.trim() {
        "hashicorp_vault" => Some("vault_url"),
        "onepassword_connect" | "one_password_connect" => Some("onepassword_url"),
        "bitwarden" => Some("bitwarden_url"),
        "secret_server" | "delinea_secret_server" => Some("tss_url"),
        "akeyless" => Some("akeyless_url"),
        _ => None,
    };
    if let Some(uk) = pam_url_key {
        set_or_remove_guarded(
            profile_map,
            &prior,
            &overlay,
            is_admin,
            uk,
            &settings.pam_url,
        );
    }
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "soclens_timezone",
        &prefs.timezone,
    );
    set_or_remove_guarded(
        profile_map,
        &prior,
        &overlay,
        is_admin,
        "soclens_analyst_id",
        prefs.manual_analyst_id.as_deref().unwrap_or(""),
    );

    let secret_keys: HashSet<&str> = SETTING_SPECS
        .iter()
        .filter(|s| s.secret)
        .map(|s| s.key)
        .collect();
    let cf_canon = canonicalize_profile_map(&settings.custom_fields);

    for spec in SETTING_SPECS {
        if spec.secret || DEDICATED_RUNTIME_KEYS.contains(&spec.key) {
            continue;
        }
        let val = cf_canon.get(spec.key).map(String::as_str).unwrap_or("");
        set_or_remove_guarded(profile_map, &prior, &overlay, is_admin, spec.key, val);
    }
    for extra_key in EXTRA_RUNTIME_KEYS {
        let val = cf_canon.get(*extra_key).map(String::as_str).unwrap_or("");
        set_or_remove_guarded(profile_map, &prior, &overlay, is_admin, extra_key, val);
    }
    for (k, v) in cf_canon {
        if DEDICATED_RUNTIME_KEYS.contains(&k.as_str())
            || secret_keys.contains(k.as_str())
            || is_secret_store_key(&k)
        {
            continue;
        }
        set_or_remove_guarded(profile_map, &prior, &overlay, is_admin, &k, &v);
    }
}

/// Load DB-controlled admin policy rows for both `target_profile` and `active_profile`, failing closed on DB/allowlist errors.
pub(crate) async fn load_profile_pair_db_rows(
    state: &AppState,
    active_profile: &str,
    target_profile: &str,
) -> Result<
    (
        Vec<AdminControlledSettingRow>,
        Vec<AdminControlledSettingRow>,
    ),
    String,
> {
    let admin_key = state.admin_key_clone();
    let target_rows = load_effective_admin_policy_rows_with_key(
        &state.pool(),
        Some(target_profile),
        admin_key.as_ref(),
    )
    .await
    .map_err(|e| format!("Permission denied: administrator policy state unavailable ({e})."))?;
    let current_rows = if active_profile == target_profile {
        target_rows.clone()
    } else {
        load_effective_admin_policy_rows_with_key(
            &state.pool(),
            Some(active_profile),
            admin_key.as_ref(),
        )
        .await
        .map_err(|e| format!("Permission denied: administrator policy state unavailable ({e})."))?
    };
    Ok((current_rows, target_rows))
}

/// Apply effective profile + DB admin rows to runtime state, persist KV settings,
/// optionally sync `db_backend.json`, and refresh PAM secrets in memory.
pub(crate) async fn apply_profile_runtime_and_sync(
    state: &AppState,
    active_map: &HashMap<String, String>,
    db_rows: &[AdminControlledSettingRow],
    cleared_keys: &[String],
    db_keys_changed: bool,
    clear_pam_first: bool,
    expected_auth_epoch: u64,
) -> Result<(), String> {
    let eff = state.update_snapshot_if_unlocked_at_epoch(Some(expected_auth_epoch), |snap| {
        snap.db_admin_rows = db_rows.to_vec();
        apply_effective_to_runtime_zeroizing(
            active_map,
            db_rows,
            cleared_keys,
            &mut snap.settings,
            &mut snap.secrets,
            &mut snap.secret_sources,
            &mut snap.preferences,
            &mut snap.policy,
        )
    })?;
    scrub_stale_pam_secrets_from_effective(state, db_rows, &eff);
    state.invalidate_es_schema_cache();
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, expected_auth_epoch)?;
    persist_runtime_settings_kv(state).await?;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, expected_auth_epoch)?;
    if db_keys_changed {
        state
            .sync_db_backend_for_state_at_epoch_async(
                state.workspace_dir.clone(),
                active_map.clone(),
                Some(expected_auth_epoch),
            )
            .await?;
    }
    if clear_pam_first {
        state.clear_pam_secrets();
    }
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, expected_auth_epoch)?;
    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    Ok(())
}

/// Persist an updated `candidate` profile map into `AppState.settings_store` (and disk when
/// `persist_settings_file` is true), prune any cleared secrets from `vault.enc.json`, and
/// synchronize effective runtime settings/secrets/PAM state.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn commit_profile_candidate(
    state: &AppState,
    target_profile: &str,
    candidate: HashMap<String, String>,
    db_rows: &[AdminControlledSettingRow],
    effective_cleared: &[String],
    db_changed: bool,
    clear_pam_first: bool,
    persist_settings_file: bool,
    vault_locked_context: &str,
    expected_auth_epoch: u64,
) -> Result<(), String> {
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, expected_auth_epoch)?;
    let next_store = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, expected_auth_epoch)?;
        let mut next_store = store.clone();
        next_store
            .profiles
            .insert(target_profile.to_string(), candidate.clone());
        next_store.active_profile = target_profile.to_string();
        next_store
    };
    let new_summary = if persist_settings_file {
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, expected_auth_epoch)?;
        Some(crate::commands::auth::save_settings_store_for_state(state, next_store.clone()).await?)
    } else {
        None
    };
    {
        let mut store = state.settings_store.lock().map_err(|e| e.to_string())?;
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, expected_auth_epoch)?;
        *store = next_store;
    }
    if let Some(summary) = new_summary {
        let mut es = state.encryption_summary.lock().map_err(|e| e.to_string())?;
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, expected_auth_epoch)?;
        *es = summary;
    }
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, expected_auth_epoch)?;
    for cleared in effective_cleared {
        state.remove_pam_secret_key(cleared);
    }
    let has_cleared_secrets = effective_cleared.iter().any(|k| is_secret_store_key(k));
    let vault_path = state.workspace_dir.join("vault.enc.json");
    if has_cleared_secrets && vault_path.is_file() {
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, expected_auth_epoch)?;
        let pass = state
            .vault_master_key_for_read_async()
            .await
            .ok_or_else(|| {
                format!("Vault is locked; unlock vault before clearing {vault_locked_context}.")
            })?;
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, expected_auth_epoch)?;
        let raw_vault = load_encrypted_secrets_async(
            vault_path.clone(),
            pass.clone(),
            "ws_default".to_string(),
        )
        .await
        .map_err(|e| redact_secrets(&format!("Failed to load vault for secret pruning: {e}")))?;
        let mut vault_map = ZeroizeVaultSecretsMap(raw_vault);
        let cleared_lc: HashSet<String> = effective_cleared
            .iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .collect();
        let before_len = vault_map.0.len();
        let mut removed_vals = Vec::new();
        vault_map.0.retain(|k, v| {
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
        if vault_map.0.len() != before_len {
            crate::commands::auth::ensure_still_unlocked_at_epoch(state, expected_auth_epoch)?;
            save_encrypted_secrets_async(
                vault_path,
                pass,
                "ws_default".to_string(),
                vault_map.0.clone(),
            )
            .await
            .map_err(|e| {
                redact_secrets(&format!(
                    "Failed to prune cleared {vault_locked_context} from vault: {e}"
                ))
            })?;
        }
    }
    apply_profile_runtime_and_sync(
        state,
        &candidate,
        db_rows,
        effective_cleared,
        db_changed,
        clear_pam_first,
        expected_auth_epoch,
    )
    .await
}
