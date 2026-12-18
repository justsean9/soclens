//! Workspace authentication, lock/unlock lifecycle, and idle auto-lock enforcement.

use crate::auth_state::{
    check_settings_load_error_blocks_unlock, commit_settings_load_error, read_settings_load_error,
    AuthPhase, UnlockMode, DEFAULT_IDLE_AUTO_LOCK_MINUTES, MAX_IDLE_AUTO_LOCK_MINUTES,
};
use crate::commands::auth_preferences::resolve_admin_key_on_unlock;
use crate::commands::chat_core::get_bootstrap_state_inner;
use crate::commands::onboarding::reconcile_allow_insecure_certs_if_locked_false as reconcile_tls;
use crate::commands::rbac::{redacted_audit_log, resolve_verified_identity};
use crate::commands::role_elevation as role_elev;
use crate::hydration::rehydrate_state_from_storage;
use crate::state::{
    format_postgres_connection_error, load_db_dsn_from_keyring_async,
    maybe_mirror_db_dsn_on_unlock_with as mirror_dsn, read_db_backend_kind,
    resolve_vault_master_key_for_read_async, store_db_dsn_in_keyring_async as store_dsn, AppState,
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
use std::sync::atomic::Ordering;
use std::time::Duration;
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

fn lock_workspace_sync_with_epoch(state: &AppState) -> u64 {
    let lock_epoch = if let Ok(mut auth) = state.auth.lock() {
        let ep = state.auth_epoch.fetch_add(1, Ordering::SeqCst) + 1;
        auth.wipe_secrets_and_lock();
        ep
    } else {
        state.auth_epoch.fetch_add(1, Ordering::SeqCst) + 1
    };
    state.kill_switch.cancel_all_runs();
    soclens_ai::providers::clear_directline_session_cache();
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
    if let Ok(mut r) = state.rbac.lock() {
        r.reset_for_workspace_lock();
    }
    state.emit_auth_state_changed();
    lock_epoch
}

/// Scrub all in-memory secrets, keys, elevated roles, and active runs, then set `Locked`.
pub fn perform_lock_workspace_sync(state: &AppState) {
    let lock_epoch = lock_workspace_sync_with_epoch(state);
    crate::commands::role_elevation::spawn_lock_sqlite_revert(state, lock_epoch);
}

pub fn require_unlocked_epoch(state: &AppState) -> Result<u64, String> {
    let idle_minutes = read_idle_auto_lock_minutes(state);
    let mut epoch = 0u64;
    let should_auto_lock = {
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
            true
        } else {
            auth.touch_activity();
            epoch = state.auth_epoch.load(Ordering::SeqCst);
            false
        }
    };
    if should_auto_lock {
        perform_lock_workspace_sync(state);
        return Err("Permission denied: workspace locked due to inactivity.".to_string());
    }
    crate::commands::role_elevation::clear_expired_elevation_and_revert_pg_if_needed(state);
    Ok(epoch)
}

pub fn ensure_still_unlocked_at_epoch(state: &AppState, expected_epoch: u64) -> Result<(), String> {
    let auth = state
        .auth
        .lock()
        .map_err(|_| "Permission denied: auth state unavailable.".to_string())?;
    if auth.phase != AuthPhase::Unlocked
        || state.auth_epoch.load(Ordering::SeqCst) != expected_epoch
    {
        return Err("Permission denied: workspace locked during operation.".to_string());
    }
    Ok(())
}

/// Fail-closed check that workspace is `Unlocked` and has not exceeded `idle_auto_lock_minutes`.
pub fn require_unlocked(state: &AppState) -> Result<(), String> {
    require_unlocked_epoch(state).map(|_| ())
}

pub async fn get_auth_status_inner(state: &AppState) -> Result<AuthStatusPayload, String> {
    let (phase, unlock_mode, db_connection_error, start_epoch) = {
        let auth = state.auth.lock().map_err(|_| "Auth state unavailable.")?;
        (
            auth.phase,
            auth.unlock_mode,
            auth.db_connection_error.clone(),
            state.current_auth_epoch(),
        )
    };
    let pool = state.pool();
    if phase == AuthPhase::Unlocked {
        role_elev::sync_role_policy_flags_for_epoch(state, &pool, start_epoch).await;
    }
    let os_auth = state.os_authenticator.availability();
    let idle_auto_lock_minutes = read_idle_auto_lock_minutes(state);
    let backend_kind = match pool {
        DbPool::Postgres(_) => "postgres".to_string(),
        DbPool::Sqlite(_) => "sqlite".to_string(),
    };
    let (os_identity, role_elevation) = role_elev::summarize_rbac_for_auth_status(state)?;
    let admin_settings_key_present = state.admin_key_clone().is_some();

    Ok(AuthStatusPayload {
        phase,
        os_auth,
        unlock_mode,
        idle_auto_lock_minutes,
        os_identity,
        backend_kind,
        role_elevation,
        admin_settings_key_present,
        db_connection_error,
        settings_load_error: read_settings_load_error(&state.settings_load_error),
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
    let _unlock_guard = state.unlock_gate.lock().await;
    let mut unlock_mode = {
        let auth = state.auth.lock().map_err(|e| e.to_string())?;
        if auth.phase == AuthPhase::OnboardingRequired {
            return Err("Onboarding is required before unlocking the workspace.".to_string());
        }
        if auth.phase == AuthPhase::Unlocked {
            return Err("Workspace is already unlocked.".to_string());
        }
        auth.unlock_mode
    };
    let settings_path = PathBuf::from(&state.settings_path);
    check_settings_load_error_blocks_unlock(&state.settings_load_error, &settings_path)?;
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
                settings_path.clone(),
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
                settings_path.clone(),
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
    check_settings_load_error_blocks_unlock(&state.settings_load_error, &settings_path)?;

    let unlock_epoch = {
        let auth = state.auth.lock().map_err(|e| e.to_string())?;
        if auth.phase != AuthPhase::Locked {
            return Err("Workspace state changed during authentication.".to_string());
        }
        state.auth_epoch.fetch_add(1, Ordering::SeqCst) + 1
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
    let connect_local_sqlite = || async {
        StorageEngine::connect_sqlite_with_options(&state.workspace_dir.join("soclens.db"), false)
            .await
            .map_err(|e| e.to_string())
    };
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
                    let cur = state.auth_epoch.load(Ordering::SeqCst);
                    mirror_dsn(unlock_mode, cur, unlock_epoch, url, store_dsn).await;
                    pg
                }
                Ok(Err(e)) => {
                    db_conn_err = Some(format_postgres_connection_error(&e.to_string()));
                    connect_local_sqlite().await?
                }
                Err(_) => {
                    db_conn_err = Some("PostgreSQL connection timed out after 8s.".to_string());
                    connect_local_sqlite().await?
                }
            }
        } else {
            db_conn_err = Some("PostgreSQL DSN is not configured in keyring.".to_string());
            connect_local_sqlite().await?
        }
    } else {
        connect_local_sqlite().await?
    };

    if state.auth_epoch.load(Ordering::SeqCst) != unlock_epoch {
        next_engine.shutdown().await;
        return Err("Workspace lock state changed during unlock.".to_string());
    }
    let is_pg = matches!(next_engine.pool, DbPool::Postgres(_));
    let admin_key = resolve_admin_key_on_unlock(&next_engine.pool, is_pg).await;
    if state.auth_epoch.load(Ordering::SeqCst) != unlock_epoch {
        next_engine.shutdown().await;
        return Err("Workspace lock state changed during unlock.".to_string());
    }
    state.set_admin_settings_key_in_memory(admin_key);
    if let Ok(mut vk) = state.vault_master_key.lock() {
        *vk = vault_key;
    }
    let st_committed = if let Ok(mut st) = state.settings_store.lock() {
        if state.auth_epoch.load(Ordering::SeqCst) != unlock_epoch {
            false
        } else {
            *st = store.clone();
            true
        }
    } else {
        true
    };
    if !st_committed {
        next_engine.shutdown().await;
        perform_lock_workspace_sync(state);
        return Err("Workspace lock state changed during unlock.".to_string());
    }
    if let Ok(mut es) = state.encryption_summary.lock() {
        *es = enc_summary;
    }
    commit_settings_load_error(&state.settings_load_error, &settings_path, load_error);
    if let Err(e) = state
        .swap_storage_at_epoch(next_engine, unlock_epoch, false)
        .await
    {
        perform_lock_workspace_sync(state);
        return Err(e);
    }
    let prof = &store.active_profile;
    let _ = rehydrate_state_from_storage(state, &state.storage(), Some(prof), false).await;
    if state.auth_epoch.load(Ordering::SeqCst) != unlock_epoch {
        perform_lock_workspace_sync(state);
        return Err("Workspace locked during unlock.".to_string());
    }
    let pass_ref = pass_to_cache.as_ref();
    let dsn_ref = insecure_pg_url.as_ref();
    if let Err(e) = reconcile_tls(state, pass_ref, dsn_ref, prof, unlock_epoch).await {
        perform_lock_workspace_sync(state);
        return Err(e);
    }
    let committed = {
        let mut auth = state.auth.lock().map_err(|e| e.to_string())?;
        if state.auth_epoch.load(Ordering::SeqCst) != unlock_epoch {
            false
        } else {
            auth.phase = AuthPhase::Unlocked;
            auth.unlock_mode = unlock_mode;
            auth.settings_passphrase = pass_to_cache;
            auth.db_connection_error = db_conn_err;
            auth.touch_activity();
            true
        }
    };
    if !committed {
        perform_lock_workspace_sync(state);
        return Err("Workspace locked during unlock.".to_string());
    }

    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    state.emit_auth_state_changed();

    if let Ok(id) = resolve_verified_identity(state) {
        let who = &id.analyst_id;
        let log = redacted_audit_log(who, "workspace_unlocked", "auth", "ok", "Unlocked");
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
    let audit_pool = state.pool();
    let lock_epoch = lock_workspace_sync_with_epoch(state);
    let log = redacted_audit_log(&actor, "workspace_locked", "auth", "ok", "Workspace locked");
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        audit_repo::append_audit_log(&audit_pool, &log),
    )
    .await;
    crate::commands::role_elevation::revert_pg_to_sqlite_for_lock(state, lock_epoch).await;
    Ok(())
}

#[tauri::command]
pub async fn lock_workspace(state: State<'_, AppState>) -> Result<(), crate::ipc_error::IpcError> {
    lock_workspace_inner(&state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
