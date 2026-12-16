//! Workspace authentication, lock/unlock lifecycle, and idle auto-lock enforcement.

use crate::auth_state::{
    AuthPhase, UnlockMode, DEFAULT_IDLE_AUTO_LOCK_MINUTES, MAX_IDLE_AUTO_LOCK_MINUTES,
};
use crate::commands::auth_preferences::resolve_admin_key_on_unlock;
use crate::commands::chat_core::get_bootstrap_state_inner;
use crate::commands::onboarding::reconcile_allow_insecure_certs_if_locked_false as reconcile_tls;
use crate::commands::rbac::{redacted_audit_log, resolve_verified_identity};
use crate::hydration::rehydrate_state_from_storage;
use crate::state::{
    format_postgres_connection_error, load_db_dsn_from_keyring_async, read_db_backend_kind,
    resolve_vault_master_key_for_read_async, store_db_dsn_in_keyring_async, AppState,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::BootstrapState;
use soclens_secrets::local_vault::load_encrypted_secrets_zeroizing_async;
use soclens_secrets::settings_store::{
    default_local_keyfile_path, load_settings_from_path_async, SettingsStore,
};
use soclens_secrets::{inspect_settings_protection_mode, SettingsProtectionMode};
use soclens_storage::{audit_repo, DbPool, StorageEngine};
use std::path::PathBuf;
use std::sync::{atomic::Ordering, Arc};
use std::time::{Duration, Instant};
use tauri::State;
use zeroize::{Zeroize, Zeroizing};

pub use crate::commands::auth_preferences::*;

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
    if let Ok(mut auth) = state.auth.lock() {
        state.auth_epoch.fetch_add(1, Ordering::SeqCst);
        auth.wipe_secrets_and_lock();
    }
    if let Ok(mut tokens) = state.swarm_cancel_tokens.lock() {
        for (_, tok) in tokens.drain() {
            tok.cancel();
        }
    }
    if let Ok(mut vk) = state.vault_master_key.lock() {
        *vk = None;
    }
    state.set_admin_settings_key_in_memory(None);
    if let Ok(mut store) = state.settings_store.lock() {
        for profile_map in store.profiles.values_mut() {
            for val in profile_map.values_mut() {
                val.zeroize();
            }
        }
        *store = SettingsStore::default();
    }
    let _ = state.update_snapshot(|snap| {
        snap.secrets.clear();
        snap.pam_secrets.clear();
        snap.secret_sources.clear();
        snap.effective_secrets.clear();
        snap.effective_secret_sources.clear();
        snap.settings = Default::default();
        snap.db_admin_rows.clear();
    });
    state.invalidate_splunk_token_identity_cache();
    if let Ok(mut rbac) = state.rbac.lock() {
        rbac.elevated_role = None;
        rbac.elevated_until = None;
        rbac.elevated_pg_session = false;
    }
    if matches!(state.pool(), DbPool::Postgres(_)) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let storage_cell = Arc::clone(&state.storage_cell);
            let rbac_arc = Arc::clone(&state.rbac);
            let workspace_dir = state.workspace_dir.clone();
            handle.spawn(async move {
                if let Ok(boot_sqlite) = StorageEngine::connect_sqlite_with_options(
                    &workspace_dir.join("soclens.db"),
                    false,
                )
                .await
                {
                    let old = {
                        let mut guard = storage_cell.write().unwrap_or_else(|e| e.into_inner());
                        std::mem::replace(&mut *guard, boot_sqlite)
                    };
                    old.shutdown().await;
                    if let Ok(mut rbac) = rbac_arc.lock() {
                        rbac.shared_db_mode = false;
                        rbac.db_session_user = None;
                        rbac.db_role_is_admin = false;
                        rbac.db_role_is_tier2 = false;
                        rbac.can_write_admin_settings = true;
                        rbac.elevated_role = None;
                        rbac.elevated_until = None;
                        rbac.elevated_pg_session = false;
                    }
                }
            });
        }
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
    crate::commands::role_elevation::clear_expired_elevation_and_revert_pg_if_needed(state);
    Ok(())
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
    let pool = state.pool();
    if phase == AuthPhase::Unlocked {
        crate::commands::role_elevation::sync_role_policy_flags_into_rbac(&state.rbac, &pool).await;
    }
    let os_auth = state.os_authenticator.availability();
    let idle_auto_lock_minutes = read_idle_auto_lock_minutes(state);
    let backend_kind = match pool {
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
    let base_role = crate::commands::rbac::caller_role_str(
        crate::commands::rbac::resolve_base_caller_role(state)
            .unwrap_or(crate::commands::rbac::CallerRole::Analyst),
    )
    .to_string();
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
            base_role,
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

    let (mut db_conn_err, mut insecure_pg_url) = (None, None);
    let next_engine = if wants_postgres {
        let pg_url = match crate::state_persistence::lookup_ci(&active_prof_map, "db_dsn")
            .filter(|s| *s != "********")
            .map(|s| Zeroizing::new(s.to_string()))
        {
            Some(dsn) => Some(dsn),
            None => load_db_dsn_from_keyring_async().await,
        };
        let allow_insecure_certs =
            crate::state_persistence::resolve_allow_insecure_certs_from_profile(&active_prof_map);
        if let Some(url) = pg_url {
            match tokio::time::timeout(
                Duration::from_secs(8),
                StorageEngine::connect_postgres_with_tls_options(
                    &url,
                    Some(state.events_tx.clone()),
                    false,
                    allow_insecure_certs,
                ),
            )
            .await
            {
                Ok(Ok(pg)) => {
                    if allow_insecure_certs {
                        insecure_pg_url = Some(url.clone());
                    }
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
    let prof = &store.active_profile;
    let _ = rehydrate_state_from_storage(state, &state.storage(), Some(prof), false).await;
    reconcile_tls(
        state,
        pass_to_cache.as_ref(),
        insecure_pg_url.as_ref(),
        prof,
    )
    .await?;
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
        let log = redacted_audit_log(
            &id.analyst_id,
            "workspace_unlocked",
            "auth",
            "ok",
            "Workspace unlocked",
        );
        let _ = audit_repo::append_audit_log(&state.pool(), &log).await;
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
    let log = redacted_audit_log(&actor, "workspace_locked", "auth", "ok", "Workspace locked");
    let _ = audit_repo::append_audit_log(&state.pool(), &log).await;
    if matches!(state.pool(), DbPool::Postgres(_)) {
        if let Ok(boot_sqlite) = StorageEngine::connect_sqlite_with_options(
            &state.workspace_dir.join("soclens.db"),
            false,
        )
        .await
        {
            state.swap_storage(boot_sqlite).await;
        }
    }
    perform_lock_workspace_sync(state);
    Ok(())
}

#[tauri::command]
pub async fn lock_workspace(state: State<'_, AppState>) -> Result<(), crate::ipc_error::IpcError> {
    lock_workspace_inner(&state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
