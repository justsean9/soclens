//! First-run onboarding IPC commands (`probe_onboarding_database`, `complete_onboarding`).

use crate::auth_state::{save_onboarding_state, AuthPhase, OnboardingStateFile, UnlockMode};
use crate::commands::chat_core::get_bootstrap_state_inner;
use crate::commands::rbac::{redacted_audit_log, resolve_verified_identity};
use crate::hydration::rehydrate_state_from_storage;
use crate::state::{
    format_postgres_connection_error, store_db_dsn_in_keyring_async, validate_postgres_dsn,
    write_db_backend_kind, AppState,
};
use crate::state_persistence::{ADMIN_KEYRING_ACCOUNT, VAULT_KEYRING_SERVICE};
use serde::Deserialize;
use soclens_core::redaction::redact_secrets;
use soclens_core::BootstrapState;
use soclens_secrets::local_vault::{
    save_encrypted_secrets_zeroizing_async, store_in_os_keyring_async,
};
use soclens_secrets::settings_store::{
    default_local_keyfile_path, save_settings_to_path_async, KeystoreFallbackPolicy, SettingsStore,
};
use soclens_secrets::{hash_role_password, save_settings_with_passphrase_async};
use soclens_storage::role_passwords_repo::upsert_role_policy;
use soclens_storage::{
    audit_repo, probe_postgres_onboarding, AdminSettingsKey, PostgresOnboardingProbe, StorageEngine,
};
use std::collections::HashMap;
use std::path::PathBuf;
use tauri::State;
use zeroize::{Zeroize, Zeroizing};

pub async fn probe_onboarding_database_inner(
    state: &AppState,
    postgres_url: String,
) -> Result<PostgresOnboardingProbe, String> {
    let phase = state
        .auth
        .lock()
        .map_err(|_| "Auth state unavailable.".to_string())?
        .phase;
    if !matches!(phase, AuthPhase::OnboardingRequired | AuthPhase::Unlocked) {
        return Err("Permission denied: workspace must be unlocked or in onboarding.".to_string());
    }
    let valid_dsn = validate_postgres_dsn(&postgres_url)?;
    probe_postgres_onboarding(&valid_dsn)
        .await
        .map_err(|e| format_postgres_connection_error(&e.to_string()))
}

#[tauri::command]
pub async fn probe_onboarding_database(
    state: State<'_, AppState>,
    postgres_url: String,
) -> Result<PostgresOnboardingProbe, crate::ipc_error::IpcError> {
    probe_onboarding_database_inner(&state, postgres_url)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompleteOnboardingPayload {
    pub setup_mode: String,
    pub unlock_mode: UnlockMode,
    pub master_passphrase: Option<String>,
    pub postgres_url: Option<String>,
    #[serde(default)]
    pub seed_demo_alerts: bool,
    pub admin_settings_key_b64: Option<String>,
    pub initial_admin_password: Option<String>,
    pub initial_tier2_password: Option<String>,
    pub role_session_ttl_minutes: Option<i32>,
}

impl Drop for CompleteOnboardingPayload {
    fn drop(&mut self) {
        if let Some(ref mut p) = self.master_passphrase {
            p.zeroize();
        }
        if let Some(ref mut p) = self.postgres_url {
            p.zeroize();
        }
        if let Some(ref mut p) = self.admin_settings_key_b64 {
            p.zeroize();
        }
        if let Some(ref mut p) = self.initial_admin_password {
            p.zeroize();
        }
        if let Some(ref mut p) = self.initial_tier2_password {
            p.zeroize();
        }
    }
}

pub async fn complete_onboarding_inner(
    state: &AppState,
    payload: CompleteOnboardingPayload,
) -> Result<BootstrapState, String> {
    {
        let auth = state
            .auth
            .lock()
            .map_err(|_| "Auth state unavailable.".to_string())?;
        if auth.phase != AuthPhase::OnboardingRequired {
            return Err("Onboarding has already been completed.".to_string());
        }
    }

    let onboarding_file = OnboardingStateFile::new(payload.unlock_mode, &payload.setup_mode)?;
    let setup_mode = onboarding_file.setup_mode.as_str();
    let is_local_sqlite = setup_mode == "local_sqlite";

    let valid_dsn = if is_local_sqlite {
        None
    } else {
        let raw = payload
            .postgres_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "PostgreSQL DSN is required for team onboarding.".to_string())?;
        Some(Zeroizing::new(validate_postgres_dsn(raw)?))
    };

    let provided_admin_key = if let Some(raw_b64) = payload
        .admin_settings_key_b64
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(AdminSettingsKey::from_base64(raw_b64).map_err(|e| e.to_string())?)
    } else {
        None
    };

    let pass_for_mode = match payload.unlock_mode {
        UnlockMode::OsNative => {
            let os_auth = state.os_authenticator.clone();
            tokio::task::spawn_blocking(move || {
                os_auth.verify_local_user("Initialize SOCLens credential vault")
            })
            .await
            .map_err(|e| format!("OS authentication task failed: {e}"))?
            .map_err(|e| format!("Permission denied: {e}"))?;
            None
        }
        UnlockMode::MasterPassphrase => {
            let pw = payload
                .master_passphrase
                .as_deref()
                .map(str::trim)
                .filter(|s| s.chars().count() >= 12)
                .map(|s| Zeroizing::new(s.to_string()))
                .ok_or_else(|| "Master passphrase must be at least 12 characters.".to_string())?;
            Some(pw)
        }
    };

    let backend_kind = if valid_dsn.is_some() {
        "postgres"
    } else {
        "sqlite"
    };
    write_db_backend_kind(&state.workspace_dir, backend_kind)?;

    let mut store = SettingsStore::default();
    let prof = store
        .profiles
        .entry(store.active_profile.clone())
        .or_default();
    prof.insert("db_backend".to_string(), backend_kind.to_string());
    if let Some(ref dsn) = valid_dsn {
        prof.insert("db_dsn".to_string(), dsn.as_str().to_string());
        if payload.unlock_mode == UnlockMode::OsNative {
            store_db_dsn_in_keyring_async(dsn.clone()).await;
        }
    }

    let settings_path = PathBuf::from(&state.settings_path);
    let vault_path = state.workspace_dir.join("vault.enc.json");
    let (enc_summary, vault_key, cached_pass) = match pass_for_mode {
        Some(pw) => {
            let summary =
                save_settings_with_passphrase_async(store.clone(), settings_path, pw.clone())
                    .await
                    .map_err(|e| redact_secrets(&e.to_string()))?;
            save_encrypted_secrets_zeroizing_async(
                vault_path,
                pw.clone(),
                "ws_default".to_string(),
                HashMap::new(),
            )
            .await
            .map_err(|e| redact_secrets(&e.to_string()))?;
            (summary, pw.clone(), Some(pw))
        }
        None => {
            let summary = save_settings_to_path_async(
                store.clone(),
                settings_path,
                default_local_keyfile_path(),
                KeystoreFallbackPolicy::FailClosed,
            )
            .await
            .map_err(|e| redact_secrets(&e.to_string()))?;
            let vk = state.resolve_vault_master_key_for_write_async(None).await?;
            save_encrypted_secrets_zeroizing_async(
                vault_path,
                vk.clone(),
                "ws_default".to_string(),
                HashMap::new(),
            )
            .await
            .map_err(|e| redact_secrets(&e.to_string()))?;
            (summary, vk, None)
        }
    };

    let next_engine = if let Some(ref dsn) = valid_dsn {
        StorageEngine::connect_postgres_with_options(dsn, Some(state.events_tx.clone()), false)
            .await
            .map_err(|e| format_postgres_connection_error(&e.to_string()))?
    } else {
        StorageEngine::connect_sqlite_with_options(
            &state.workspace_dir.join("soclens.db"),
            payload.seed_demo_alerts,
        )
        .await
        .map_err(|e| e.to_string())?
    };

    let admin_key = match provided_admin_key {
        Some(k) => {
            let _ = store_in_os_keyring_async(
                VAULT_KEYRING_SERVICE.to_string(),
                ADMIN_KEYRING_ACCOUNT.to_string(),
                k.to_base64(),
            )
            .await;
            Some(k)
        }
        None if setup_mode == "team_admin" || is_local_sqlite => {
            let k = AdminSettingsKey::generate();
            let _ = store_in_os_keyring_async(
                VAULT_KEYRING_SERVICE.to_string(),
                ADMIN_KEYRING_ACCOUNT.to_string(),
                k.to_base64(),
            )
            .await;
            Some(k)
        }
        None => None,
    };

    state.set_admin_settings_key_in_memory(admin_key);
    if let Ok(mut vk) = state.vault_master_key.lock() {
        *vk = Some(vault_key);
    }
    if let Ok(mut st) = state.settings_store.lock() {
        *st = store.clone();
    }
    if let Ok(mut es) = state.encryption_summary.lock() {
        *es = enc_summary;
    }

    state.swap_storage(next_engine).await;

    if setup_mode == "team_admin" {
        let ttl = payload
            .role_session_ttl_minutes
            .unwrap_or(60)
            .clamp(1, 1440);
        let actor = resolve_verified_identity(state)
            .map(|i| i.analyst_id)
            .unwrap_or_else(|_| "onboarding_admin".to_string());
        for (role_name, raw_pw) in [
            ("admin", payload.initial_admin_password.as_deref()),
            ("tier2", payload.initial_tier2_password.as_deref()),
        ] {
            if let Some(pw_str) = raw_pw.map(str::trim).filter(|s| !s.is_empty()) {
                let pw_zero = Zeroizing::new(pw_str.to_string());
                let hash =
                    tokio::task::spawn_blocking(move || hash_role_password(pw_zero.as_str()))
                        .await
                        .map_err(|e| format!("Role password hash task failed: {e}"))?
                        .map_err(|e| e.to_string())?;
                upsert_role_policy(&state.pool(), role_name, &hash, true, ttl, &actor)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
    }

    save_onboarding_state(&state.workspace_dir, &onboarding_file)?;
    let storage = state.storage();
    let _ = rehydrate_state_from_storage(state, &storage, Some(&store.active_profile), false).await;

    {
        let mut auth = state.auth.lock().map_err(|e| e.to_string())?;
        auth.phase = AuthPhase::Unlocked;
        auth.unlock_mode = payload.unlock_mode;
        auth.settings_passphrase = cached_pass;
        auth.db_connection_error = None;
        auth.touch_activity();
    }

    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    state.emit_auth_state_changed();

    if let Ok(id) = resolve_verified_identity(state) {
        let _ = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &id.analyst_id,
                "onboarding_completed",
                setup_mode,
                "ok",
                &format!("Completed onboarding in `{setup_mode}` mode"),
            ),
        )
        .await;
    }

    get_bootstrap_state_inner(state).await
}

#[tauri::command]
pub async fn complete_onboarding(
    state: State<'_, AppState>,
    payload: CompleteOnboardingPayload,
) -> Result<BootstrapState, crate::ipc_error::IpcError> {
    complete_onboarding_inner(&state, payload)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
