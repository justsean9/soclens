//! Privileged kill-switch, workspace settings persistence, and database backend commands.

use crate::auth_state::{read_settings_load_error, AuthPhase, UnlockMode};
use crate::commands::auth::{
    ensure_still_unlocked_at_epoch, require_unlocked, require_unlocked_epoch,
    save_settings_store_for_state,
};
use crate::commands::rbac::{authorize_analyst_or_admin, redacted_audit_log};
use crate::commands::settings_store_guard::canonicalize_profile_map;
use crate::state::{
    format_postgres_connection_error, persist_runtime_settings_kv_at_epoch,
    write_db_backend_kind_async, AppState,
};
use crate::state_persistence::validate_postgres_dsn_with_insecure;
use soclens_storage::{audit_repo, StorageEngine};
use zeroize::Zeroizing;

pub async fn test_database_connection_impl_zeroizing(
    postgres_url: Option<Zeroizing<String>>,
    db_backend: Option<String>,
) -> serde_json::Value {
    test_database_connection_impl_zeroizing_with_options(postgres_url, db_backend, false).await
}

pub async fn test_database_connection_impl_zeroizing_with_options(
    postgres_url: Option<Zeroizing<String>>,
    db_backend: Option<String>,
    allow_insecure_certs: bool,
) -> serde_json::Value {
    let backend = db_backend
        .as_deref()
        .map(str::trim)
        .map(str::to_lowercase)
        .unwrap_or_default();
    let cleaned = postgres_url
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "********");

    if backend == "sqlite" || (cleaned.is_none() && backend != "postgres") {
        return serde_json::json!({
            "ok": true,
            "dialect": "sqlite",
            "detail": "Local-first SQLite backend ready.",
        });
    }
    let Some(raw_url) = cleaned else {
        return serde_json::json!({
            "ok": false,
            "dialect": "postgres",
            "detail": "PostgreSQL DSN is required when db_backend is postgres.",
        });
    };
    let valid_url = match validate_postgres_dsn_with_insecure(raw_url, allow_insecure_certs) {
        Ok(u) => Zeroizing::new(u),
        Err(msg) => {
            return serde_json::json!({
                "ok": false,
                "dialect": "postgres",
                "detail": msg,
            });
        }
    };
    match soclens_storage::test_postgres_connection_with_options(&valid_url, allow_insecure_certs)
        .await
    {
        Ok(()) => serde_json::json!({
            "ok": true,
            "dialect": "postgres",
            "detail": "PostgreSQL connection verified (TLS & query probe ready).",
        }),
        Err(e) => serde_json::json!({
            "ok": false,
            "dialect": "postgres",
            "detail": format_postgres_connection_error(&format!("PostgreSQL connection failed: {e}")),
        }),
    }
}

pub async fn test_database_connection_impl(
    postgres_url: Option<String>,
    db_backend: Option<String>,
) -> serde_json::Value {
    test_database_connection_impl_zeroizing(postgres_url.map(Zeroizing::new), db_backend).await
}

pub async fn test_database_connection_with_state(
    state: &AppState,
    postgres_url: Option<String>,
    db_backend: Option<String>,
) -> Result<serde_json::Value, String> {
    require_unlocked(state)?;
    let actor = authorize_analyst_or_admin(state, "test_database_connection").await?;
    let active_map = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        canonicalize_profile_map(
            &store
                .profiles
                .get(&store.active_profile)
                .cloned()
                .unwrap_or_default(),
        )
    };
    let eff_backend = db_backend
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .or_else(|| {
            crate::state_persistence::lookup_ci(&active_map, "db_backend").map(str::to_lowercase)
        })
        .unwrap_or_default();

    let provided_url = postgres_url
        .map(|raw| Zeroizing::new(raw.trim().to_string()))
        .filter(|s| !s.is_empty() && s.as_str() != "********");

    let eff_url = if provided_url.is_some() {
        provided_url
    } else if eff_backend == "postgres" {
        match crate::state_persistence::lookup_ci(&active_map, "db_dsn")
            .filter(|s| *s != "********")
            .map(|s| Zeroizing::new(s.to_string()))
        {
            Some(dsn) => Some(dsn),
            None => {
                let mode = state
                    .auth
                    .lock()
                    .map(|a| a.unlock_mode)
                    .unwrap_or(UnlockMode::MasterPassphrase);
                state.load_db_dsn_from_keybag_async(mode).await
            }
        }
    } else {
        None
    };

    let allow_insecure = state
        .snapshot()
        .map(|s| s.settings.allow_insecure_certs_enabled())
        .unwrap_or(false);
    let result = test_database_connection_impl_zeroizing_with_options(
        eff_url,
        Some(eff_backend),
        allow_insecure,
    )
    .await;
    let ok = result.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    let dialect = result
        .get("dialect")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let detail = result.get("detail").and_then(|v| v.as_str()).unwrap_or("");
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "database_connection_tested",
            dialect,
            if ok { "ok" } else { "error" },
            detail,
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    Ok(result)
}

pub async fn configure_database_backend_inner(
    state: &AppState,
    postgres_url: Option<String>,
    persist_settings_file: bool,
) -> Result<String, String> {
    let start_epoch = require_unlocked_epoch(state)?;
    let actor = authorize_analyst_or_admin(state, "configure_database_backend").await?;
    if postgres_url.as_deref().map(str::trim) == Some("********") {
        return Err(
            "Enter a valid PostgreSQL connection string or clear the URL to switch to SQLite."
                .into(),
        );
    }
    let cleaned = postgres_url
        .map(|s| Zeroizing::new(s.trim().to_string()))
        .filter(|s| !s.is_empty());
    let allow_insecure = state
        .snapshot()
        .map(|s| s.settings.allow_insecure_certs_enabled())
        .unwrap_or(false);
    let valid_url = if let Some(url) = &cleaned {
        let parsed = Zeroizing::new(validate_postgres_dsn_with_insecure(url, allow_insecure)?);
        soclens_storage::test_postgres_connection_with_options(&parsed, allow_insecure)
            .await
            .map_err(|e| {
                format_postgres_connection_error(&format!("PostgreSQL connection test failed: {e}"))
            })?;
        Some(parsed)
    } else {
        None
    };

    let backend_val = if valid_url.is_some() {
        "postgres"
    } else {
        "sqlite"
    };

    // Preflight all target mutexes in canonical order BEFORE mutating keyring, disk, or runtime state.
    {
        let _store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let _es = state.encryption_summary.lock().map_err(|e| e.to_string())?;
        let _snap = state.snapshot()?;
    }

    let new_engine = if let Some(ref url) = valid_url {
        StorageEngine::connect_postgres_with_tls_options(
            url,
            Some(state.events_tx.clone()),
            false,
            allow_insecure,
        )
        .await
        .map_err(|e| {
            format_postgres_connection_error(&format!("PostgreSQL connection failed: {e}"))
        })?
    } else {
        StorageEngine::connect_sqlite_with_options(&state.workspace_dir.join("soclens.db"), false)
            .await
            .map_err(|e| e.to_string())?
    };

    let unlock_mode = state
        .auth
        .lock()
        .map(|a| a.unlock_mode)
        .unwrap_or(UnlockMode::MasterPassphrase);
    commit_database_backend_switch_with_keyring(
        state,
        BackendSwitchCommit {
            start_epoch,
            actor: &actor,
            backend_val,
            valid_url: valid_url.as_ref(),
            new_engine,
            persist_settings_file,
        },
        || state.load_db_dsn_from_keybag_result_async(unlock_mode),
        |dsn| state.store_db_dsn_in_keybag_at_epoch_async(dsn, unlock_mode, start_epoch),
        |prev| async move {
            match prev {
                Some(old) => {
                    if let Err(err) = state
                        .store_db_dsn_in_keybag_at_epoch_async(old, unlock_mode, start_epoch)
                        .await
                    {
                        eprintln!(
                            "[soclens] Keybag DSN rollback restore failed: {}",
                            soclens_core::redaction::redact_secrets(&err)
                        );
                    }
                }
                None => {
                    if let Err(err) = state
                        .delete_db_dsn_in_keybag_at_epoch_async(unlock_mode, start_epoch)
                        .await
                    {
                        eprintln!(
                            "[soclens] Keybag DSN rollback delete failed: {}",
                            soclens_core::redaction::redact_secrets(&err)
                        );
                    }
                }
            }
        },
    )
    .await?;

    Ok(if cleaned.is_some() {
        "PostgreSQL verified & connected.".into()
    } else {
        "Switched to local-first SQLite backend.".into()
    })
}

fn patch_store_db_backend(
    store: &soclens_secrets::settings_store::SettingsStore,
    backend_val: &str,
    valid_url: Option<&Zeroizing<String>>,
) -> soclens_secrets::settings_store::SettingsStore {
    let mut next_store = store.clone();
    let active = next_store.active_profile.clone();
    let entry = next_store.profiles.entry(active).or_default();
    entry.retain(|k, _| {
        !matches!(
            k.trim().to_ascii_lowercase().as_str(),
            "db_backend" | "db_dsn" | "postgres_url"
        )
    });
    entry.insert("db_backend".into(), backend_val.into());
    if let Some(url) = valid_url {
        entry.insert("db_dsn".into(), url.as_str().to_string());
    }
    next_store
}

struct BackendSwitchCommit<'a> {
    start_epoch: u64,
    actor: &'a str,
    backend_val: &'a str,
    valid_url: Option<&'a Zeroizing<String>>,
    new_engine: StorageEngine,
    persist_settings_file: bool,
}

#[cfg(test)]
async fn commit_database_backend_switch<F, Fut>(
    state: &AppState,
    commit: BackendSwitchCommit<'_>,
    store_dsn: F,
) -> Result<(), String>
where
    F: FnOnce(Zeroizing<String>) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    commit_database_backend_switch_with_keyring(
        state,
        commit,
        || async { Ok(None) },
        store_dsn,
        |_prev| async {},
    )
    .await
}

async fn commit_database_backend_switch_with_keyring<FL, FutL, FS, FutS, FR, FutR>(
    state: &AppState,
    commit: BackendSwitchCommit<'_>,
    load_dsn: FL,
    store_dsn: FS,
    restore_dsn: FR,
) -> Result<(), String>
where
    FL: FnOnce() -> FutL,
    FutL: std::future::Future<Output = Result<Option<Zeroizing<String>>, String>>,
    FS: FnOnce(Zeroizing<String>) -> FutS,
    FutS: std::future::Future<Output = Result<(), String>>,
    FR: FnOnce(Option<Zeroizing<String>>) -> FutR,
    FutR: std::future::Future<Output = ()>,
{
    let BackendSwitchCommit {
        start_epoch,
        actor,
        backend_val,
        valid_url,
        new_engine,
        persist_settings_file,
    } = commit;

    if let Err(err) = ensure_still_unlocked_at_epoch(state, start_epoch) {
        new_engine.shutdown().await;
        return Err(err);
    }

    if persist_settings_file && read_settings_load_error(&state.settings_load_error).is_some() {
        new_engine.shutdown().await;
        return Err(
            "Refusing to overwrite settings.json while a settings load error is active.".into(),
        );
    }

    let unlock_mode = { state.auth.lock().ok().map(|auth| auth.unlock_mode) };
    let Some(unlock_mode) = unlock_mode else {
        new_engine.shutdown().await;
        return Err("Permission denied: auth state unavailable.".into());
    };

    // Only write the PostgreSQL DSN mirror to OS keyring in OsNative mode (matching onboarding),
    // and perform it BEFORE `swap_storage_at_epoch` so keyring failure leaves live storage, RBAC,
    // `db_backend.json`, and `settings.json` untouched. Snapshot the prior DSN so a failed epoch
    // check or storage swap restores the previous keyring state instead of leaving split-brain.
    let mut prior_dsn_for_rollback: Option<Option<Zeroizing<String>>> = None;
    if unlock_mode == UnlockMode::OsNative {
        if let Some(url) = valid_url {
            let prev = match load_dsn().await {
                Ok(existing) => existing,
                Err(e) => {
                    new_engine.shutdown().await;
                    return Err(format!(
                        "Failed to read existing PostgreSQL DSN from OS keyring: {e}"
                    ));
                }
            };
            if let Err(err) = ensure_still_unlocked_at_epoch(state, start_epoch) {
                new_engine.shutdown().await;
                return Err(err);
            }
            if let Err(e) = store_dsn(url.clone()).await {
                new_engine.shutdown().await;
                return Err(format!("Failed to save PostgreSQL DSN in OS keyring: {e}"));
            }
            prior_dsn_for_rollback = Some(prev);
            if let Err(err) = ensure_still_unlocked_at_epoch(state, start_epoch) {
                new_engine.shutdown().await;
                if let Some(old) = prior_dsn_for_rollback.take() {
                    restore_dsn(old).await;
                }
                return Err(err);
            }
        }
    }

    // `swap_storage_at_epoch` shuts down `new_engine` internally on lock/epoch mismatch before swap.
    if let Err(err) = state
        .swap_storage_at_epoch(new_engine, start_epoch, true)
        .await
    {
        if let Some(old) = prior_dsn_for_rollback.take() {
            restore_dsn(old).await;
        }
        return Err(err);
    }

    // Persist non-secret backend metadata and optional settings file only AFTER
    // `swap_storage_at_epoch` commits so a concurrent lock never creates split-brain persistence.
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    write_db_backend_kind_async(state.workspace_dir.clone(), backend_val.to_string()).await?;
    // Serialize `settings_store` read-patch-save-commit under `runtime_commit_gate` (acquired
    // strictly after `swap_storage_at_epoch` and dropped before rehydration to avoid deadlock)
    // so concurrent settings updates during the connection await are never clobbered.
    let active_profile = {
        let _commit_guard = state.runtime_commit_gate.lock().await;
        ensure_still_unlocked_at_epoch(state, start_epoch)?;
        let patched_store = {
            let store = state.settings_store.lock().map_err(|e| e.to_string())?;
            patch_store_db_backend(&store, backend_val, valid_url)
        };
        let new_summary = if persist_settings_file {
            if read_settings_load_error(&state.settings_load_error).is_some() {
                return Err(
                    "Refusing to overwrite settings.json while a settings load error is active."
                        .into(),
                );
            }
            ensure_still_unlocked_at_epoch(state, start_epoch)?;
            Some(save_settings_store_for_state(state, patched_store.clone()).await?)
        } else {
            None
        };
        let mut store = state.settings_store.lock().map_err(|e| e.to_string())?;
        ensure_still_unlocked_at_epoch(state, start_epoch)?;
        let mut es = state.encryption_summary.lock().map_err(|e| e.to_string())?;
        *store = patched_store;
        if let Some(summary) = new_summary {
            *es = summary;
        }
        store.active_profile.clone()
    };
    state.update_snapshot_if_unlocked_at_epoch(Some(start_epoch), |snap| {
        snap.settings.custom_fields.retain(|k, _| {
            !matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "db_backend" | "db_dsn" | "postgres_url"
            )
        });
        snap.settings
            .custom_fields
            .insert("db_backend".into(), backend_val.into());
    })?;
    if let Ok(mut auth) = state.auth.lock() {
        if auth.phase == AuthPhase::Unlocked && state.current_auth_epoch() == start_epoch {
            auth.db_connection_error = None;
        }
    }
    let storage = state.storage();
    let audit_pool = storage.pool.clone();
    let _ = crate::hydration_commit::rehydrate_state_from_storage_with_epoch_impl(
        state,
        &storage,
        Some(&active_profile),
        false,
        &[],
        Some(start_epoch),
    )
    .await;
    let _ = persist_runtime_settings_kv_at_epoch(state, Some(start_epoch)).await;
    if let Err(err) = audit_repo::append_audit_log(
        &audit_pool,
        &redacted_audit_log(
            actor,
            "database_backend_configured",
            backend_val,
            "ok",
            &format!("Configured database backend selector to `{backend_val}`"),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    state.emit_auth_state_changed();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::auth::perform_lock_workspace_sync;
    use crate::commands::test_support::TestWorkspace;
    use crate::state::read_db_backend_kind;
    use soclens_secrets::settings_store::{
        default_local_keyfile_path, load_settings_from_path_async,
        save_settings_with_passphrase_async, SettingsStore,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn sample_pg_dsn() -> Zeroizing<String> {
        Zeroizing::new(
            [
                "postgres://",
                "soclens",
                ":",
                "TestBackendPw99",
                "@db.example.com:5432/soclens?sslmode=require",
            ]
            .concat(),
        )
    }

    #[tokio::test]
    async fn backend_master_passphrase_skips_keyring_write_and_commits() {
        let ws = TestWorkspace::new("backend_master_passphrase_skips_keyring");
        let state = AppState::new_for_test(ws.path_buf()).await;
        let pass = "CorrectHorse-BatteryStaple-42!";
        {
            let mut auth = state.auth.lock().unwrap();
            auth.unlock_mode = UnlockMode::MasterPassphrase;
            auth.settings_passphrase = Some(Zeroizing::new(pass.to_string()));
        }
        let start_epoch = state.current_auth_epoch();
        let next_engine = StorageEngine::connect_sqlite(&ws.path().join("soclens_next.db"))
            .await
            .expect("open next sqlite");
        let dsn = sample_pg_dsn();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = Arc::clone(&calls);

        commit_database_backend_switch(
            &state,
            BackendSwitchCommit {
                start_epoch,
                actor: "analyst.example",
                backend_val: "postgres",
                valid_url: Some(&dsn),
                new_engine: next_engine,
                persist_settings_file: true,
            },
            move |_url| async move {
                calls_cb.fetch_add(1, Ordering::SeqCst);
                Err("OS keyring unavailable".to_string())
            },
        )
        .await
        .expect("MasterPassphrase mode must skip failing keyring write");

        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(read_db_backend_kind(ws.path()).as_deref(), Some("postgres"));
        let (reloaded, _) = load_settings_from_path_async(
            std::path::PathBuf::from(&state.settings_path),
            default_local_keyfile_path(),
            Some(Zeroizing::new(pass.to_string())),
        )
        .await
        .expect("reload settings.json");
        assert_eq!(
            reloaded
                .profiles
                .get("default")
                .and_then(|m| m.get("db_backend"))
                .map(String::as_str),
            Some("postgres")
        );
        let logs = audit_repo::list_audit_logs(&state.pool(), 20)
            .await
            .expect("list audit logs");
        assert!(logs
            .iter()
            .any(|l| l.action == "database_backend_configured" && l.target == "postgres"));
    }

    #[tokio::test]
    async fn backend_os_native_keyring_failure_aborts_before_swap_or_disk_writes() {
        let ws = TestWorkspace::new("backend_os_native_keyring_fail");
        let state = AppState::new_for_test(ws.path_buf()).await;
        let pass = "CorrectHorse-BatteryStaple-42!";
        let mut initial_store = SettingsStore::default();
        initial_store
            .profiles
            .entry("default".into())
            .or_default()
            .insert(
                "splunk_url".into(),
                "https://initial.example.test:8089".into(),
            );
        save_settings_with_passphrase_async(
            initial_store.clone(),
            std::path::PathBuf::from(&state.settings_path),
            Zeroizing::new(pass.to_string()),
        )
        .await
        .expect("seed settings.json");
        let before_settings_bytes = std::fs::read(&state.settings_path).expect("read settings");
        crate::state::write_db_backend_kind(ws.path(), "sqlite").expect("seed db_backend.json");
        audit_repo::set_kv_setting(&state.pool(), "orig_marker", "still-original")
            .await
            .expect("seed marker");
        {
            *state.settings_store.lock().unwrap() = initial_store;
            state.auth.lock().unwrap().unlock_mode = UnlockMode::OsNative;
        }
        let rbac_before = {
            let r = state.rbac.lock().unwrap();
            (
                r.shared_db_mode,
                r.can_write_admin_settings,
                r.db_role_is_admin,
            )
        };
        let start_epoch = state.current_auth_epoch();
        let next_engine = StorageEngine::connect_sqlite(&ws.path().join("soclens_next.db"))
            .await
            .expect("open next sqlite");
        let dsn = sample_pg_dsn();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = Arc::clone(&calls);

        let err = commit_database_backend_switch(
            &state,
            BackendSwitchCommit {
                start_epoch,
                actor: "analyst.example",
                backend_val: "postgres",
                valid_url: Some(&dsn),
                new_engine: next_engine,
                persist_settings_file: true,
            },
            move |_url| async move {
                calls_cb.fetch_add(1, Ordering::SeqCst);
                Err("credential store policy locked".to_string())
            },
        )
        .await
        .expect_err("OsNative must fail closed when keyring write fails");

        assert!(err.contains("Failed to save PostgreSQL DSN in OS keyring:"));
        assert!(err.contains("credential store policy locked"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            audit_repo::get_kv_setting(&state.pool(), "orig_marker")
                .await
                .expect("read marker")
                .as_deref(),
            Some("still-original"),
            "storage_cell must remain pointing to the original database"
        );
        let rbac_after = {
            let r = state.rbac.lock().unwrap();
            (
                r.shared_db_mode,
                r.can_write_admin_settings,
                r.db_role_is_admin,
            )
        };
        assert_eq!(rbac_after, rbac_before);
        assert_eq!(read_db_backend_kind(ws.path()).as_deref(), Some("sqlite"));
        assert_eq!(
            std::fs::read(&state.settings_path).expect("read settings after"),
            before_settings_bytes
        );
        assert_eq!(
            state
                .settings_store
                .lock()
                .unwrap()
                .profiles
                .get("default")
                .and_then(|m| m.get("db_backend")),
            None
        );
    }

    #[tokio::test]
    async fn backend_os_native_lock_during_keyring_write_aborts_before_swap() {
        let ws = TestWorkspace::new("backend_os_native_lock_mid_keyring");
        let state = Arc::new(AppState::new_for_test(ws.path_buf()).await);
        crate::state::write_db_backend_kind(ws.path(), "sqlite").expect("seed db_backend.json");
        audit_repo::set_kv_setting(&state.pool(), "orig_marker", "still-original")
            .await
            .expect("seed marker");
        state.auth.lock().unwrap().unlock_mode = UnlockMode::OsNative;
        let start_epoch = state.current_auth_epoch();
        let next_engine = StorageEngine::connect_sqlite(&ws.path().join("soclens_next.db"))
            .await
            .expect("open next sqlite");
        let dsn = sample_pg_dsn();
        let state_cb = Arc::clone(&state);

        let err = commit_database_backend_switch(
            &state,
            BackendSwitchCommit {
                start_epoch,
                actor: "analyst.example",
                backend_val: "postgres",
                valid_url: Some(&dsn),
                new_engine: next_engine,
                persist_settings_file: false,
            },
            move |_url| async move {
                perform_lock_workspace_sync(&state_cb);
                Ok(())
            },
        )
        .await
        .expect_err("lock during keyring write must abort before swap");

        assert!(err.contains("workspace locked"), "unexpected err: {err}");
        assert_eq!(
            audit_repo::get_kv_setting(&state.pool(), "orig_marker")
                .await
                .expect("read marker")
                .as_deref(),
            Some("still-original")
        );
        assert_eq!(read_db_backend_kind(ws.path()).as_deref(), Some("sqlite"));
    }

    #[tokio::test]
    async fn backend_refuses_to_overwrite_settings_when_load_error_is_active() {
        let ws = TestWorkspace::new("backend_refuses_overwrite_on_load_error");
        let state = AppState::new_for_test(ws.path_buf()).await;
        std::fs::write(&state.settings_path, b"original-encrypted-settings").unwrap();
        *state.settings_load_error.lock().unwrap() = Some("transient AV lock".into());
        crate::state::write_db_backend_kind(ws.path(), "sqlite").unwrap();
        let start_epoch = state.current_auth_epoch();
        let next_engine = StorageEngine::connect_sqlite(&ws.path().join("soclens_next.db"))
            .await
            .unwrap();
        let dsn = sample_pg_dsn();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = Arc::clone(&calls);

        let err = commit_database_backend_switch(
            &state,
            BackendSwitchCommit {
                start_epoch,
                actor: "analyst.example",
                backend_val: "postgres",
                valid_url: Some(&dsn),
                new_engine: next_engine,
                persist_settings_file: true,
            },
            move |_| async move {
                calls_cb.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .expect_err("must refuse overwrite while settings_load_error is set");

        assert!(err.contains("settings load error"), "unexpected err: {err}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            std::fs::read(&state.settings_path).unwrap(),
            b"original-encrypted-settings"
        );
        assert_eq!(read_db_backend_kind(ws.path()).as_deref(), Some("sqlite"));
    }

    #[tokio::test]
    async fn backend_os_native_rolls_back_keyring_dsn_when_locked_after_store() {
        let ws = TestWorkspace::new("backend_keyring_rollback");
        let state = Arc::new(AppState::new_for_test(ws.path_buf()).await);
        state.auth.lock().unwrap().unlock_mode = UnlockMode::OsNative;
        let start_epoch = state.current_auth_epoch();
        let prior =
            Zeroizing::new(["postgres://", "old:pw@", "old.example.com:5432/soclens"].concat());
        let next = sample_pg_dsn();
        let restored = Arc::new(std::sync::Mutex::new(None::<Option<String>>));
        let restored_cb = Arc::clone(&restored);
        let prior_cb = prior.clone();
        let state_cb = Arc::clone(&state);
        let next_engine = StorageEngine::connect_sqlite(&ws.path().join("soclens_next.db"))
            .await
            .unwrap();

        let err = commit_database_backend_switch_with_keyring(
            &state,
            BackendSwitchCommit {
                start_epoch,
                actor: "analyst.example",
                backend_val: "postgres",
                valid_url: Some(&next),
                new_engine: next_engine,
                persist_settings_file: false,
            },
            move || async move { Ok(Some(prior_cb)) },
            move |_| async move {
                perform_lock_workspace_sync(&state_cb);
                Ok(())
            },
            move |old| async move {
                *restored_cb.lock().unwrap() = Some(old.map(|z| z.to_string()));
            },
        )
        .await
        .expect_err("lock after store must abort");
        assert!(err.contains("workspace locked"), "unexpected err: {err}");
        assert_eq!(
            *restored.lock().unwrap(),
            Some(Some(prior.to_string())),
            "prior keyring DSN must be restored on abort"
        );
    }

    #[tokio::test]
    async fn backend_commit_preserves_concurrent_settings_store_update() {
        let ws = TestWorkspace::new("backend_preserves_concurrent_settings");
        let state = AppState::new_for_test(ws.path_buf()).await;
        let pass = "CorrectHorse-BatteryStaple-42!";
        {
            let mut auth = state.auth.lock().unwrap();
            auth.unlock_mode = UnlockMode::MasterPassphrase;
            auth.settings_passphrase = Some(Zeroizing::new(pass.to_string()));
            let mut store = state.settings_store.lock().unwrap();
            store.profiles.entry("default".into()).or_default().insert(
                "splunk_url".into(),
                "https://concurrent.example.test:8089".into(),
            );
        }
        let start_epoch = state.current_auth_epoch();
        let next_engine = StorageEngine::connect_sqlite(&ws.path().join("soclens_next.db"))
            .await
            .unwrap();
        let dsn = sample_pg_dsn();
        commit_database_backend_switch(
            &state,
            BackendSwitchCommit {
                start_epoch,
                actor: "analyst.example",
                backend_val: "postgres",
                valid_url: Some(&dsn),
                new_engine: next_engine,
                persist_settings_file: true,
            },
            |_| async { Ok(()) },
        )
        .await
        .unwrap();

        let store = state.settings_store.lock().unwrap();
        let prof = store.profiles.get("default").unwrap();
        assert_eq!(
            prof.get("splunk_url").map(String::as_str),
            Some("https://concurrent.example.test:8089")
        );
        assert_eq!(prof.get("db_backend").map(String::as_str), Some("postgres"));
    }

    #[tokio::test]
    async fn persist_runtime_settings_kv_at_epoch_rejects_stale_epoch_without_kv_write() {
        let ws = TestWorkspace::new("persist_kv_stale_epoch");
        let state = AppState::new_for_test(ws.path_buf()).await;
        let stale_epoch = state.current_auth_epoch();
        perform_lock_workspace_sync(&state);
        let err = persist_runtime_settings_kv_at_epoch(&state, Some(stale_epoch))
            .await
            .expect_err("stale epoch must be rejected");
        assert!(err.contains("locked"), "unexpected err: {err}");
        assert_eq!(
            audit_repo::get_kv_setting(&state.pool(), "connector_settings")
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            audit_repo::get_kv_setting(&state.pool(), "app_preferences")
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn backend_os_native_load_dsn_error_aborts_without_storing_or_deleting() {
        let ws = TestWorkspace::new("backend_keyring_load_err");
        let state = AppState::new_for_test(ws.path_buf()).await;
        state.auth.lock().unwrap().unlock_mode = UnlockMode::OsNative;
        let start_epoch = state.current_auth_epoch();
        let next = sample_pg_dsn();
        let store_calls = Arc::new(AtomicUsize::new(0));
        let restore_calls = Arc::new(AtomicUsize::new(0));
        let sc = Arc::clone(&store_calls);
        let rc = Arc::clone(&restore_calls);
        let next_engine = StorageEngine::connect_sqlite(&ws.path().join("soclens_next.db"))
            .await
            .unwrap();

        let err = commit_database_backend_switch_with_keyring(
            &state,
            BackendSwitchCommit {
                start_epoch,
                actor: "analyst.example",
                backend_val: "postgres",
                valid_url: Some(&next),
                new_engine: next_engine,
                persist_settings_file: false,
            },
            || async { Err("dbus timeout".into()) },
            move |_| async move {
                sc.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            move |_| async move {
                rc.fetch_add(1, Ordering::SeqCst);
            },
        )
        .await
        .expect_err("transient keyring read error must abort fail-closed");

        assert!(
            err.contains("Failed to read existing PostgreSQL DSN"),
            "got: {err}"
        );
        assert_eq!(store_calls.load(Ordering::SeqCst), 0);
        assert_eq!(restore_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn backend_os_native_deletes_new_keyring_dsn_when_prior_was_no_entry() {
        let ws = TestWorkspace::new("backend_keyring_rollback_none");
        let state = Arc::new(AppState::new_for_test(ws.path_buf()).await);
        state.auth.lock().unwrap().unlock_mode = UnlockMode::OsNative;
        let start_epoch = state.current_auth_epoch();
        let next = sample_pg_dsn();
        let restored = Arc::new(std::sync::Mutex::new(None::<Option<String>>));
        let restored_cb = Arc::clone(&restored);
        let state_cb = Arc::clone(&state);
        let next_engine = StorageEngine::connect_sqlite(&ws.path().join("soclens_next.db"))
            .await
            .unwrap();

        let err = commit_database_backend_switch_with_keyring(
            &state,
            BackendSwitchCommit {
                start_epoch,
                actor: "analyst.example",
                backend_val: "postgres",
                valid_url: Some(&next),
                new_engine: next_engine,
                persist_settings_file: false,
            },
            || async { Ok(None) },
            move |_| async move {
                perform_lock_workspace_sync(&state_cb);
                Ok(())
            },
            move |old| async move {
                *restored_cb.lock().unwrap() = Some(old.map(|z| z.to_string()));
            },
        )
        .await
        .expect_err("lock after store must abort");

        assert!(err.contains("workspace locked"), "got: {err}");
        assert_eq!(
            *restored.lock().unwrap(),
            Some(None),
            "must delete newly added DSN"
        );
    }
}
