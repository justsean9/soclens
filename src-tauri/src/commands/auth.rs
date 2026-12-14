//! Workspace authentication, lock/unlock lifecycle, idle auto-lock enforcement,
//! unlock-mode preferences, and AdminSettingsKey management IPC commands.

use crate::auth_state::{
    load_onboarding_state, save_onboarding_state, AuthPhase, UnlockMode,
    DEFAULT_IDLE_AUTO_LOCK_MINUTES, MAX_IDLE_AUTO_LOCK_MINUTES,
};
use crate::commands::chat_core::get_bootstrap_state_inner;
use crate::commands::rbac::{redacted_audit_log, require_admin, resolve_verified_identity};
use crate::hydration::rehydrate_state_from_storage;
use crate::state::{
    format_postgres_connection_error, load_db_dsn_from_keyring_async, read_db_backend_kind,
    resolve_vault_master_key_for_read_async, store_db_dsn_in_keyring_async, AppState,
};
use crate::state_persistence::{ADMIN_KEYRING_ACCOUNT, VAULT_KEYRING_SERVICE};
use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use soclens_core::BootstrapState;
use soclens_secrets::local_vault::{
    load_encrypted_secrets_zeroizing_async, load_from_os_keyring_zeroizing_async,
    save_encrypted_secrets_zeroizing_async, store_in_os_keyring_async,
};
use soclens_secrets::settings_store::{
    default_local_keyfile_path, load_settings_from_path_async, save_settings_store_async,
    save_settings_to_path_async, KeystoreFallbackPolicy, SettingsStore,
};
use soclens_secrets::{
    inspect_settings_protection_mode, save_settings_with_passphrase_async, OsAuthAvailability,
    SettingsProtectionMode,
};
use soclens_storage::{admin_crypto, audit_repo, AdminSettingsKey, DbPool, StorageEngine};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};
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
}

fn read_idle_auto_lock_minutes(state: &AppState) -> u64 {
    let Ok(snap) = state.snapshot() else {
        return DEFAULT_IDLE_AUTO_LOCK_MINUTES;
    };
    let raw = snap
        .db_admin_rows
        .iter()
        .find(|r| r.key.trim().eq_ignore_ascii_case("idle_auto_lock_minutes"))
        .map(|r| r.value_text.trim().to_string())
        .or_else(|| {
            snap.settings
                .custom_fields
                .get("idle_auto_lock_minutes")
                .map(|v| v.trim().to_string())
        });
    raw.and_then(|v| v.parse::<u64>().ok())
        .map(|m| m.min(MAX_IDLE_AUTO_LOCK_MINUTES))
        .unwrap_or(DEFAULT_IDLE_AUTO_LOCK_MINUTES)
}

/// Scrub all in-memory secrets, keys, elevated roles, and active runs, then set `Locked`.
pub fn perform_lock_workspace_sync(state: &AppState) {
    if let Ok(mut tokens) = state.swarm_cancel_tokens.lock() {
        for (_, tok) in tokens.drain() {
            tok.cancel();
        }
    }
    if let Ok(mut vk) = state.vault_master_key.lock() {
        *vk = None;
    }
    state.set_admin_settings_key_in_memory(None);
    let _ = state.update_snapshot(|snap| {
        snap.secrets.clear();
        snap.pam_secrets.clear();
        snap.secret_sources.clear();
        snap.effective_secrets.clear();
        snap.effective_secret_sources.clear();
    });
    if let Ok(mut rbac) = state.rbac.lock() {
        rbac.elevated_role = None;
        rbac.elevated_until = None;
    }
    if let Ok(mut auth) = state.auth.lock() {
        auth.wipe_secrets_and_lock();
    }
    state.emit_auth_state_changed();
}

/// Fail-closed check that workspace is `Unlocked` and has not exceeded `idle_auto_lock_minutes`.
/// Must be called at the start of all operational, DB, settings, role-elevation, and admin IPC commands.
pub fn require_unlocked(state: &AppState) -> Result<(), String> {
    let idle_minutes = read_idle_auto_lock_minutes(state);
    let mut should_auto_lock = false;
    {
        let mut auth = state
            .auth
            .lock()
            .map_err(|_| "Permission denied: auth state unavailable.".to_string())?;
        if auth.phase != AuthPhase::Unlocked {
            return Err("Permission denied: workspace is locked.".to_string());
        }
        if idle_minutes > 0
            && auth.last_activity_at.elapsed() >= Duration::from_secs(idle_minutes * 60)
        {
            should_auto_lock = true;
        } else {
            auth.touch_activity();
        }
    }
    if should_auto_lock {
        perform_lock_workspace_sync(state);
        return Err("Permission denied: workspace locked due to inactivity.".to_string());
    }
    Ok(())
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
    } else if settings_path == soclens_secrets::settings_store::default_settings_path() {
        save_settings_store_async(store)
            .await
            .map_err(|e| e.to_string())
    } else {
        save_settings_to_path_async(
            store,
            settings_path,
            default_local_keyfile_path(),
            KeystoreFallbackPolicy::FailClosed,
        )
        .await
        .map_err(|e| e.to_string())
    }
}

pub async fn get_auth_status_inner(state: &AppState) -> Result<AuthStatusPayload, String> {
    let (phase, unlock_mode, db_connection_error) = {
        let auth = state
            .auth
            .lock()
            .map_err(|_| "Auth state unavailable.".to_string())?;
        (
            auth.phase,
            auth.unlock_mode,
            auth.db_connection_error.clone(),
        )
    };
    let os_auth = state.os_authenticator.availability();
    let idle_auto_lock_minutes = read_idle_auto_lock_minutes(state);
    let backend_kind = match state.pool() {
        DbPool::Postgres(_) => "postgres".to_string(),
        DbPool::Sqlite(_) => "sqlite".to_string(),
    };
    let (os_identity, can_write_admin_settings, elevated_until_epoch_ms) = {
        let rbac = state
            .rbac
            .lock()
            .map_err(|_| "RBAC state unavailable.".to_string())?;
        let until_ms = rbac.elevated_until.and_then(|u| {
            let now = Instant::now();
            (u > now).then(|| {
                let rem = u.saturating_duration_since(now);
                (chrono::Utc::now() + chrono::Duration::from_std(rem).unwrap_or_default())
                    .timestamp_millis()
            })
        });
        (
            rbac.os_identity.analyst_id.clone(),
            rbac.can_write_admin_settings,
            until_ms,
        )
    };
    let (_, effective_role) =
        crate::commands::rbac::resolve_caller_rbac_role(state).unwrap_or((false, "analyst".into()));
    let admin_settings_key_present = state.admin_key_clone().is_some();

    Ok(AuthStatusPayload {
        phase,
        os_auth,
        unlock_mode,
        idle_auto_lock_minutes,
        os_identity,
        backend_kind,
        role_elevation: RoleElevationSummary {
            base_role: effective_role.clone(),
            effective_role,
            elevated_until_epoch_ms,
            can_write_admin_settings,
        },
        admin_settings_key_present,
        db_connection_error,
    })
}

#[tauri::command]
pub async fn get_auth_status(
    state: State<'_, AppState>,
) -> Result<AuthStatusPayload, crate::ipc_error::IpcError> {
    get_auth_status_inner(&state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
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

async fn resolve_admin_key_on_unlock(pool: &DbPool, is_postgres: bool) -> Option<AdminSettingsKey> {
    if let Ok(Some(env_key)) = AdminSettingsKey::from_env() {
        return Some(env_key);
    }
    if let Ok(Some(raw)) = load_from_os_keyring_zeroizing_async(
        VAULT_KEYRING_SERVICE.to_string(),
        ADMIN_KEYRING_ACCOUNT.to_string(),
    )
    .await
    {
        if let Ok(key) = AdminSettingsKey::from_base64(&raw) {
            return Some(key);
        }
    }
    if has_encrypted_admin_rows(pool).await || is_postgres {
        return None;
    }
    let generated = AdminSettingsKey::generate();
    let encoded = generated.to_base64();
    if store_in_os_keyring_async(
        VAULT_KEYRING_SERVICE.to_string(),
        ADMIN_KEYRING_ACCOUNT.to_string(),
        encoded,
    )
    .await
    .is_ok()
    {
        Some(generated)
    } else {
        None
    }
}

pub async fn unlock_workspace_inner(
    state: &AppState,
    passphrase: Option<String>,
) -> Result<BootstrapState, String> {
    let (phase, mut unlock_mode) = {
        let auth = state.auth.lock().map_err(|e| e.to_string())?;
        (auth.phase, auth.unlock_mode)
    };
    if phase == AuthPhase::OnboardingRequired {
        return Err("Onboarding is required before unlocking the workspace.".to_string());
    }
    let settings_path = PathBuf::from(&state.settings_path);
    if inspect_settings_protection_mode(&settings_path) == SettingsProtectionMode::Passphrase {
        unlock_mode = UnlockMode::MasterPassphrase;
    }

    let (store, enc_summary, load_error, vault_key, pass_to_cache) = match unlock_mode {
        UnlockMode::MasterPassphrase => {
            {
                let mut auth = state.auth.lock().map_err(|e| e.to_string())?;
                if let Err(secs) = auth.role_rate_limiter.check("unlock") {
                    return Err(format!(
                        "Too many failed unlock attempts. Try again in {secs}s."
                    ));
                }
            }
            let raw_pass = passphrase
                .map(Zeroizing::new)
                .filter(|p| !p.is_empty())
                .ok_or_else(|| "Master passphrase is required to unlock.".to_string())?;

            let (store, summary) = match load_settings_from_path_async(
                settings_path,
                default_local_keyfile_path(),
                Some(raw_pass.clone()),
            )
            .await
            {
                Ok(res) => res,
                Err(err) => {
                    let mut lockout_msg = None;
                    if let Ok(mut auth) = state.auth.lock() {
                        if let Some(secs) = auth.role_rate_limiter.record_failure("unlock") {
                            lockout_msg = Some(secs);
                        }
                    }
                    let detail = redact_secrets(&err.to_string());
                    return Err(match lockout_msg {
                        Some(secs) => format!(
                            "Unlock failed ({detail}). Too many attempts; locked out for {secs}s."
                        ),
                        None => format!("Unlock failed: {detail}"),
                    });
                }
            };
            let vault_path = state.workspace_dir.join("vault.enc.json");
            if vault_path.is_file() {
                if let Err(e) = load_encrypted_secrets_zeroizing_async(
                    vault_path,
                    raw_pass.clone(),
                    "ws_default".to_string(),
                )
                .await
                {
                    if let Ok(mut auth) = state.auth.lock() {
                        auth.role_rate_limiter.record_failure("unlock");
                    }
                    return Err(format!(
                        "Vault decryption failed: {}",
                        redact_secrets(&e.to_string())
                    ));
                }
            }
            if let Ok(mut auth) = state.auth.lock() {
                auth.role_rate_limiter.reset("unlock");
            }
            (store, summary, None, Some(raw_pass.clone()), Some(raw_pass))
        }
        UnlockMode::OsNative => {
            let os_auth = state.os_authenticator.clone();
            tokio::task::spawn_blocking(move || {
                os_auth.verify_local_user("Unlock SOCLens credential vault")
            })
            .await
            .map_err(|e| format!("OS authentication task failed: {e}"))?
            .map_err(|e| format!("Permission denied: {e}"))?;

            let (store, summary, load_err) = match load_settings_from_path_async(
                settings_path,
                default_local_keyfile_path(),
                None,
            )
            .await
            {
                Ok((s, sum)) => (s, sum, None),
                Err(e) => {
                    let msg = redact_secrets(&e.to_string());
                    (
                        SettingsStore::default(),
                        format!("Locked/Error: {msg}"),
                        Some(msg),
                    )
                }
            };
            let vault_key = resolve_vault_master_key_for_read_async(None).await;
            (store, summary, load_err, vault_key, None)
        }
    };

    let active_prof_map = store
        .profiles
        .get(&store.active_profile)
        .cloned()
        .unwrap_or_default();
    let prof_backend =
        crate::state_persistence::lookup_ci(&active_prof_map, "db_backend").map(str::to_lowercase);
    let file_backend = read_db_backend_kind(&state.workspace_dir);
    let wants_postgres = prof_backend.as_deref() == Some("postgres")
        || (prof_backend.is_none() && file_backend.as_deref() == Some("postgres"));

    let mut db_conn_err: Option<String> = None;
    let next_engine = if wants_postgres {
        let pg_url = match crate::state_persistence::lookup_ci(&active_prof_map, "db_dsn")
            .filter(|s| *s != "********")
            .map(|s| Zeroizing::new(s.to_string()))
        {
            Some(dsn) => Some(dsn),
            None => load_db_dsn_from_keyring_async().await,
        };
        if let Some(url) = pg_url {
            match tokio::time::timeout(
                Duration::from_secs(8),
                StorageEngine::connect_postgres_with_options(
                    &url,
                    Some(state.events_tx.clone()),
                    false,
                ),
            )
            .await
            {
                Ok(Ok(pg)) => {
                    store_db_dsn_in_keyring_async(url).await;
                    pg
                }
                Ok(Err(e)) => {
                    db_conn_err = Some(format_postgres_connection_error(&e.to_string()));
                    StorageEngine::connect_sqlite_with_options(
                        &state.workspace_dir.join("soclens.db"),
                        false,
                    )
                    .await
                    .map_err(|e| e.to_string())?
                }
                Err(_) => {
                    db_conn_err = Some("PostgreSQL connection timed out after 8s.".to_string());
                    StorageEngine::connect_sqlite_with_options(
                        &state.workspace_dir.join("soclens.db"),
                        false,
                    )
                    .await
                    .map_err(|e| e.to_string())?
                }
            }
        } else {
            db_conn_err = Some("PostgreSQL DSN is not configured in keyring.".to_string());
            StorageEngine::connect_sqlite_with_options(
                &state.workspace_dir.join("soclens.db"),
                false,
            )
            .await
            .map_err(|e| e.to_string())?
        }
    } else {
        StorageEngine::connect_sqlite_with_options(&state.workspace_dir.join("soclens.db"), false)
            .await
            .map_err(|e| e.to_string())?
    };

    let is_pg = matches!(next_engine.pool, DbPool::Postgres(_));
    let admin_key = resolve_admin_key_on_unlock(&next_engine.pool, is_pg).await;
    state.set_admin_settings_key_in_memory(admin_key);

    if let Ok(mut vk) = state.vault_master_key.lock() {
        *vk = vault_key;
    }
    if let Ok(mut st) = state.settings_store.lock() {
        *st = store.clone();
    }
    if let Ok(mut es) = state.encryption_summary.lock() {
        *es = enc_summary;
    }
    if let Ok(mut le) = state.settings_load_error.lock() {
        *le = load_error;
    }

    state.swap_storage(next_engine).await;
    let storage = state.storage();
    let _ = rehydrate_state_from_storage(state, &storage, Some(&store.active_profile), false).await;

    {
        let mut auth = state.auth.lock().map_err(|e| e.to_string())?;
        auth.phase = AuthPhase::Unlocked;
        auth.unlock_mode = unlock_mode;
        auth.settings_passphrase = pass_to_cache;
        auth.db_connection_error = db_conn_err;
        auth.touch_activity();
    }

    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    state.emit_auth_state_changed();

    if let Ok(id) = resolve_verified_identity(state) {
        let _ = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &id.analyst_id,
                "workspace_unlocked",
                "auth",
                "ok",
                "Workspace unlocked",
            ),
        )
        .await;
    }

    get_bootstrap_state_inner(state).await
}

#[tauri::command]
pub async fn unlock_workspace(
    state: State<'_, AppState>,
    passphrase: Option<String>,
) -> Result<BootstrapState, crate::ipc_error::IpcError> {
    unlock_workspace_inner(&state, passphrase)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn lock_workspace_inner(state: &AppState) -> Result<(), String> {
    let actor = resolve_verified_identity(state)
        .map(|i| i.analyst_id)
        .unwrap_or_else(|_| "unknown".to_string());
    perform_lock_workspace_sync(state);
    let _ = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(&actor, "workspace_locked", "auth", "ok", "Workspace locked"),
    )
    .await;
    Ok(())
}

#[tauri::command]
pub async fn lock_workspace(state: State<'_, AppState>) -> Result<(), crate::ipc_error::IpcError> {
    lock_workspace_inner(&state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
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
    require_unlocked(state)?;
    let actor =
        crate::commands::rbac::authorize_analyst_or_admin(state, "update_auth_preferences").await?;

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
    } else if current_mode == UnlockMode::MasterPassphrase {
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
        if cached.as_deref().map(String::as_str) != Some(cur) {
            return Err("Permission denied: current master passphrase is incorrect.".to_string());
        }
    }

    let store_clone = state
        .settings_store
        .lock()
        .map_err(|e| e.to_string())?
        .clone();
    let settings_path = PathBuf::from(&state.settings_path);
    let vault_path = state.workspace_dir.join("vault.enc.json");
    let existing_secrets: HashMap<String, Zeroizing<String>> = state.snapshot()?.secrets.clone();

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
            let summary = save_settings_to_path_async(
                store_clone,
                settings_path,
                default_local_keyfile_path(),
                KeystoreFallbackPolicy::FailClosed,
            )
            .await
            .map_err(|e| e.to_string())?;
            let vk = state.resolve_vault_master_key_for_write_async(None).await?;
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

    if let Ok(mut es) = state.encryption_summary.lock() {
        *es = new_summary;
    }
    if let Ok(mut vk) = state.vault_master_key.lock() {
        *vk = Some(next_vault_key);
    }
    if let Some(mut ob) = load_onboarding_state(&state.workspace_dir) {
        ob.unlock_mode = payload.unlock_mode;
        let _ = save_onboarding_state(&state.workspace_dir, &ob);
    }
    if let Ok(mut auth) = state.auth.lock() {
        auth.unlock_mode = payload.unlock_mode;
        auth.settings_passphrase = next_settings_pass;
    }

    let _ = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "auth_preferences_updated",
            "auth",
            "ok",
            "Updated workspace unlock mode",
        ),
    )
    .await;
    state.emit_auth_state_changed();
    get_auth_status_inner(state).await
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

pub async fn set_admin_settings_key_inner(
    state: &AppState,
    key_base64: String,
) -> Result<(), String> {
    require_unlocked(state)?;
    let actor =
        crate::commands::rbac::authorize_analyst_or_admin(state, "set_admin_settings_key").await?;
    let key = AdminSettingsKey::from_base64(key_base64.trim()).map_err(|e| e.to_string())?;

    let rows =
        soclens_storage::admin_settings_repo::list_admin_controlled_rows(&state.pool(), None)
            .await
            .map_err(|e| e.to_string())?;
    for row in &rows {
        if admin_crypto::is_encrypted_envelope(&row.value_text) {
            admin_crypto::decrypt_admin_value(&key, &row.profile_name, &row.key, &row.value_text)
                .map_err(|_| {
                "Provided AdminSettingsKey cannot decrypt existing encrypted admin settings."
                    .to_string()
            })?;
        }
    }

    store_in_os_keyring_async(
        VAULT_KEYRING_SERVICE.to_string(),
        ADMIN_KEYRING_ACCOUNT.to_string(),
        key.to_base64(),
    )
    .await
    .map_err(|e| format!("Failed to store AdminSettingsKey in keyring: {e}"))?;

    state.set_admin_settings_key_in_memory(Some(key));
    let storage = state.storage();
    let _ = rehydrate_state_from_storage(state, &storage, None, false).await;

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
    require_unlocked(state)?;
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
