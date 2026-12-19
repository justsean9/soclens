//! Unlock-mode preferences, `SettingsStore` persistence helper, and `AdminSettingsKey`
//! import/export IPC commands.

use crate::auth_state::{AuthPhase, UnlockMode};
use crate::commands::auth::{ensure_still_unlocked_at_epoch, require_unlocked_epoch};
use crate::commands::rbac::{
    authorize_analyst_or_admin, redacted_audit_log, require_admin, secret_key_aliases,
};
use crate::hydration_commit::{
    rehydrate_state_from_storage_with_epoch_impl, resolve_vault_baseline_async,
};
use crate::pam_auto::has_pam_ref_prefix;
use crate::state::AppState;
use crate::state_persistence::ADMIN_KEYRING_ACCOUNT;
use serde::{Deserialize, Serialize};
use soclens_secrets::local_vault::save_encrypted_secrets_zeroizing_async;
use soclens_secrets::save_settings_with_passphrase_async;
use soclens_secrets::settings_store::{
    default_local_keyfile_path, KeystoreFallbackPolicy, SettingsStore,
};
use soclens_secrets::OsAuthAvailability;
use soclens_storage::{audit_repo, AdminSettingsKey, DbPool};
use std::collections::HashMap;
use std::path::PathBuf;
use subtle::ConstantTimeEq;
use tauri::State;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleElevationSummary {
    pub base_role: String,
    pub effective_role: String,
    pub elevated_until_epoch_ms: Option<i64>,
    pub can_write_admin_settings: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthStatusPayload {
    pub phase: AuthPhase,
    pub os_auth: OsAuthAvailability,
    pub unlock_mode: UnlockMode,
    pub idle_auto_lock_minutes: u64,
    pub os_identity: String,
    pub backend_kind: String,
    pub role_elevation: RoleElevationSummary,
    pub admin_settings_key_present: bool,
    pub db_connection_error: Option<String>,
    pub settings_load_error: Option<String>,
}

/// Persist `SettingsStore` using passphrase encryption when `UnlockMode::MasterPassphrase`
/// is active, or OS keystore encryption otherwise.
pub async fn save_settings_store_for_state(
    state: &AppState,
    store: SettingsStore,
) -> Result<String, String> {
    let (unlock_mode, pass) = {
        let auth = state.auth.lock().map_err(|e| e.to_string())?;
        (auth.unlock_mode, auth.settings_passphrase.clone())
    };
    let settings_path = PathBuf::from(&state.settings_path);
    if unlock_mode == UnlockMode::MasterPassphrase {
        let passphrase = pass.ok_or_else(|| {
            "Master passphrase unavailable in memory; unlock workspace first.".to_string()
        })?;
        save_settings_with_passphrase_async(store, settings_path, passphrase)
            .await
            .map_err(|e| e.to_string())
    } else {
        state
            .keybag
            .save_settings_to_path_async(
                store,
                settings_path,
                default_local_keyfile_path(),
                KeystoreFallbackPolicy::FailClosed,
            )
            .await
            .map_err(|e| e.to_string())
    }
}

async fn has_encrypted_admin_rows(pool: &DbPool) -> bool {
    let sql =
        "SELECT EXISTS(SELECT 1 FROM admin_controlled_settings WHERE value_text LIKE 'enc:v1:%')";
    match pool {
        DbPool::Sqlite(sq) => sqlx::query_scalar::<_, bool>(sql)
            .fetch_one(sq)
            .await
            .unwrap_or(false),
        DbPool::Postgres(pg) => sqlx::query_scalar::<_, bool>(sql)
            .fetch_one(pg)
            .await
            .unwrap_or(false),
    }
}

pub(crate) async fn resolve_admin_key_on_unlock(
    state: &AppState,
    pool: &DbPool,
    is_postgres: bool,
    unlock_mode: UnlockMode,
    unlock_epoch: u64,
) -> Option<AdminSettingsKey> {
    if let Ok(Some(env_key)) = AdminSettingsKey::from_env() {
        return Some(env_key);
    }
    if unlock_mode != UnlockMode::OsNative {
        return None;
    }
    if let Ok(Some(raw)) = state.keybag.get(ADMIN_KEYRING_ACCOUNT) {
        if let Ok(key) = AdminSettingsKey::from_base64(&raw) {
            return Some(key);
        }
    }
    if has_encrypted_admin_rows(pool).await || is_postgres {
        return None;
    }
    let generated = AdminSettingsKey::generate();
    let guard = state.keybag_epoch_guard(unlock_epoch);
    matches!(
        state
            .keybag
            .set_if_async(ADMIN_KEYRING_ACCOUNT.into(), generated.to_base64(), guard)
            .await,
        Ok(true)
    )
    .then_some(generated)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAuthPreferencesPayload {
    pub unlock_mode: UnlockMode,
    pub current_passphrase: Option<String>,
    pub new_master_passphrase: Option<String>,
}

impl Drop for UpdateAuthPreferencesPayload {
    fn drop(&mut self) {
        if let Some(ref mut p) = self.current_passphrase {
            p.zeroize();
        }
        if let Some(ref mut p) = self.new_master_passphrase {
            p.zeroize();
        }
    }
}

pub async fn update_auth_preferences_inner(
    state: &AppState,
    payload: UpdateAuthPreferencesPayload,
) -> Result<AuthStatusPayload, String> {
    let start_epoch = require_unlocked_epoch(state)?;
    let actor = authorize_analyst_or_admin(state, "update_auth_preferences").await?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;

    let current_mode = {
        let auth = state.auth.lock().map_err(|e| e.to_string())?;
        auth.unlock_mode
    };
    if current_mode == UnlockMode::OsNative || payload.unlock_mode == UnlockMode::OsNative {
        let os_auth = state.os_authenticator.clone();
        tokio::task::spawn_blocking(move || {
            os_auth.verify_local_user("Update SOCLens unlock preferences")
        })
        .await
        .map_err(|e| format!("OS authentication task failed: {e}"))?
        .map_err(|e| format!("Permission denied: {e}"))?;
        ensure_still_unlocked_at_epoch(state, start_epoch)?;
    } else if current_mode == UnlockMode::MasterPassphrase {
        {
            let mut auth = state.auth.lock().map_err(|e| e.to_string())?;
            if let Err(secs) = auth.role_rate_limiter.check("update_auth_preferences") {
                return Err(format!(
                    "Too many failed passphrase attempts. Try again in {secs}s."
                ));
            }
        }
        let cur = payload
            .current_passphrase
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Current master passphrase is required.".to_string())?;
        let cached = state
            .auth
            .lock()
            .ok()
            .and_then(|a| a.settings_passphrase.clone());
        let matches = cached
            .as_deref()
            .map(|c| bool::from(c.as_bytes().ct_eq(cur.as_bytes())))
            .unwrap_or(false);
        if !matches {
            let mut lockout_msg = None;
            if let Ok(mut auth) = state.auth.lock() {
                if let Some(secs) = auth
                    .role_rate_limiter
                    .record_failure("update_auth_preferences")
                {
                    lockout_msg = Some(secs);
                }
            }
            return Err(match lockout_msg {
                Some(secs) => format!(
                    "Permission denied: current master passphrase is incorrect. Too many attempts; locked out for {secs}s."
                ),
                None => "Permission denied: current master passphrase is incorrect.".to_string(),
            });
        }
        if let Ok(mut auth) = state.auth.lock() {
            auth.role_rate_limiter.reset("update_auth_preferences");
        }
    }

    let store_clone = state
        .settings_store
        .lock()
        .map_err(|e| e.to_string())?
        .clone();
    let settings_path = PathBuf::from(&state.settings_path);
    let vault_path = state.workspace_dir.join("vault.enc.json");
    let existing_secrets: HashMap<String, Zeroizing<String>> = if vault_path.is_file() {
        let existing_vault = resolve_vault_baseline_async(state).await?.ok_or_else(|| {
            "Existing local vault could not be decrypted with current credentials; unlock first before re-encrypting.".to_string()
        })?;
        existing_vault
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v)))
            .collect()
    } else {
        let snap = state.snapshot()?;
        snap.secrets
            .iter()
            .filter(|(k, v)| {
                let kl = k.trim().to_ascii_lowercase();
                let val = v.trim();
                if kl.is_empty() || val.is_empty() || has_pam_ref_prefix(val) {
                    return false;
                }
                let non_vault_src = [kl.as_str()]
                    .into_iter()
                    .chain(secret_key_aliases(&kl))
                    .any(|alias| {
                        matches!(
                            snap.secret_sources.get(alias).map(String::as_str),
                            Some("pam" | "pam_ref" | "db_admin" | "settings_file")
                        )
                    });
                let supplied_by_db = snap.db_admin_rows.iter().any(|r| {
                    let rk = r.key.trim().to_ascii_lowercase();
                    !r.value_text.trim().is_empty()
                        && (rk == kl
                            || secret_key_aliases(&kl)
                                .into_iter()
                                .any(|a| a.eq_ignore_ascii_case(&rk)))
                });
                !non_vault_src && !supplied_by_db
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };

    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let mut rollback = None;
    let (new_summary, next_vault_key, next_settings_pass) = match payload.unlock_mode {
        UnlockMode::MasterPassphrase => {
            let new_pw = payload
                .new_master_passphrase
                .as_deref()
                .map(str::trim)
                .filter(|s| s.chars().count() >= 12)
                .map(|s| Zeroizing::new(s.to_string()))
                .ok_or_else(|| {
                    "New master passphrase must be at least 12 characters.".to_string()
                })?;
            let summary =
                save_settings_with_passphrase_async(store_clone, settings_path, new_pw.clone())
                    .await
                    .map_err(|e| e.to_string())?;
            ensure_still_unlocked_at_epoch(state, start_epoch)?;
            save_encrypted_secrets_zeroizing_async(
                vault_path,
                new_pw.clone(),
                "ws_default".to_string(),
                existing_secrets,
            )
            .await
            .map_err(|e| e.to_string())?;
            (summary, new_pw.clone(), Some(new_pw))
        }
        UnlockMode::OsNative => {
            if current_mode == UnlockMode::MasterPassphrase {
                rollback = Some(
                    crate::keybag_bridge::RollbackKeybagToPassphraseOnDrop::armed(
                        &state.keybag,
                        &state.auth_epoch,
                        start_epoch,
                    ),
                );
            }
            state
                .keybag
                .unlock_os_native_if_async(false, state.keybag_epoch_guard(start_epoch))
                .await
                .map_err(crate::keybag_bridge::format_keybag_unavailable_error)?;
            ensure_still_unlocked_at_epoch(state, start_epoch)?;
            let vk = state
                .provision_os_native_vault_key_at_epoch_async(start_epoch)
                .await?;
            ensure_still_unlocked_at_epoch(state, start_epoch)?;
            let summary = state
                .keybag
                .save_settings_to_path_async(
                    store_clone,
                    settings_path,
                    default_local_keyfile_path(),
                    KeystoreFallbackPolicy::FailClosed,
                )
                .await
                .map_err(|e| e.to_string())?;
            ensure_still_unlocked_at_epoch(state, start_epoch)?;
            save_encrypted_secrets_zeroizing_async(
                vault_path,
                vk.clone(),
                "ws_default".to_string(),
                existing_secrets,
            )
            .await
            .map_err(|e| e.to_string())?;
            (summary, vk, None)
        }
    };
    let status = crate::commands::auth_preferences_commit::commit_auth_preferences_at_epoch(
        state,
        start_epoch,
        &actor,
        payload.unlock_mode,
        new_summary,
        next_vault_key,
        next_settings_pass,
    )
    .await?;
    if let Some(mut guard) = rollback {
        guard.disarm();
    }
    Ok(status)
}

#[tauri::command]
pub async fn update_auth_preferences(
    state: State<'_, AppState>,
    payload: UpdateAuthPreferencesPayload,
) -> Result<AuthStatusPayload, crate::ipc_error::IpcError> {
    update_auth_preferences_inner(&state, payload)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub(crate) async fn validate_admin_settings_key_against_db(
    pool: &DbPool,
    key: &AdminSettingsKey,
) -> Result<(), String> {
    soclens_storage::admin_settings_repo::validate_admin_settings_key_all_profiles(pool, key)
        .await
        .map_err(|e| match e {
            soclens_storage::StorageError::Crypto(_) => {
                "Provided AdminSettingsKey cannot decrypt existing encrypted admin settings.".into()
            }
            other => soclens_core::redaction::redact_secrets(&other.to_string()),
        })
}

pub(crate) async fn commit_admin_settings_key_at_epoch_async(
    state: &AppState,
    key: AdminSettingsKey,
    persist_keyring: bool,
    auth_epoch: u64,
) -> Result<(), String> {
    let lock_err = || "Permission denied: workspace locked during key import.".to_string();
    if !state.is_unlocked_at_epoch(auth_epoch) {
        return Err(lock_err());
    }
    if persist_keyring {
        state
            .persist_admin_settings_key_in_keybag_at_epoch_async(&key, auth_epoch)
            .await?;
    }
    let prior = {
        let mut guard = state.admin_settings_key.lock().map_err(|e| e.to_string())?;
        if !state.is_unlocked_at_epoch(auth_epoch) {
            return Err(lock_err());
        }
        guard.replace(key)
    };
    let storage = state.storage();
    let rehydrate = rehydrate_state_from_storage_with_epoch_impl(
        state,
        &storage,
        None,
        false,
        &[],
        Some(auth_epoch),
    );
    if let Err(err) = rehydrate.await {
        if let Ok(mut guard) = state.admin_settings_key.lock() {
            if state.is_unlocked_at_epoch(auth_epoch) {
                *guard = prior;
            }
        }
        return Err(err);
    }
    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    Ok(())
}

pub async fn set_admin_settings_key_inner(
    state: &AppState,
    key_base64: String,
) -> Result<(), String> {
    let key_base64 = Zeroizing::new(key_base64);
    let auth_epoch = require_unlocked_epoch(state)?;
    let actor = authorize_analyst_or_admin(state, "set_admin_settings_key").await?;
    let key = AdminSettingsKey::from_base64(key_base64.trim()).map_err(|e| e.to_string())?;

    validate_admin_settings_key_against_db(&state.pool(), &key).await?;
    commit_admin_settings_key_at_epoch_async(state, key, true, auth_epoch).await?;

    let _ = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "admin_settings_key_imported",
            "admin_settings_key",
            "ok",
            "Imported and verified AdminSettingsKey",
        ),
    )
    .await;
    state.emit_auth_state_changed();
    Ok(())
}

#[tauri::command]
pub async fn set_admin_settings_key(
    state: State<'_, AppState>,
    key_base64: String,
) -> Result<(), crate::ipc_error::IpcError> {
    set_admin_settings_key_inner(&state, key_base64)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn export_admin_settings_key_inner(state: &AppState) -> Result<String, String> {
    let _ = require_unlocked_epoch(state)?;
    let actor = require_admin(state, "export_admin_settings_key").await?;

    let os_auth = state.os_authenticator.clone();
    tokio::task::spawn_blocking(move || {
        os_auth.verify_local_user("Export SOCLens administrator settings key")
    })
    .await
    .map_err(|e| format!("OS authentication task failed: {e}"))?
    .map_err(|e| format!("Permission denied: {e}"))?;

    let key = state
        .admin_key_clone()
        .ok_or_else(|| "AdminSettingsKey is not present in memory.".to_string())?;

    let _ = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "admin_settings_key_exported",
            "admin_settings_key",
            "ok",
            "Exported AdminSettingsKey after OS verification",
        ),
    )
    .await;

    Ok(key.to_base64().to_string())
}

#[tauri::command]
pub async fn export_admin_settings_key(
    state: State<'_, AppState>,
) -> Result<String, crate::ipc_error::IpcError> {
    export_admin_settings_key_inner(&state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
