//! Privileged kill-switch, workspace settings persistence, and database backend commands.

use crate::commands::auth::{require_unlocked, save_settings_store_for_state};
use crate::commands::rbac::{authorize_analyst_or_admin, redacted_audit_log};
use crate::commands::settings_store_guard::canonicalize_profile_map;
use crate::state::{
    format_postgres_connection_error, load_db_dsn_from_keyring, persist_runtime_settings_kv,
    write_db_backend_kind, AppState,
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
        crate::state_persistence::lookup_ci(&active_map, "db_dsn")
            .filter(|s| *s != "********")
            .map(|s| Zeroizing::new(s.to_string()))
            .or_else(load_db_dsn_from_keyring)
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
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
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
    let (next_store, next_settings) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let _es = state.encryption_summary.lock().map_err(|e| e.to_string())?;
        let snap = state.snapshot()?;
        let s = &snap.settings;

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
        if let Some(url) = &valid_url {
            entry.insert("db_dsn".into(), url.as_str().to_string());
        }

        let mut next_settings = s.clone();
        next_settings.custom_fields.retain(|k, _| {
            !matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "db_backend" | "db_dsn" | "postgres_url"
            )
        });
        next_settings
            .custom_fields
            .insert("db_backend".into(), backend_val.into());
        (next_store, next_settings)
    };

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

    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    state
        .swap_storage_at_epoch(new_engine, start_epoch, true)
        .await?;

    // Persist non-secret backend metadata, optional settings file, and keyring DSN only AFTER
    // `swap_storage_at_epoch` commits so a concurrent lock never creates split-brain persistence.
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    write_db_backend_kind(&state.workspace_dir, backend_val)?;
    let new_summary = if persist_settings_file {
        Some(save_settings_store_for_state(state, next_store.clone()).await?)
    } else {
        None
    };
    if let Some(url) = &valid_url {
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
        crate::state::store_db_dsn_in_keyring_async(url.clone()).await;
    }

    let active_profile = {
        let mut store = state.settings_store.lock().map_err(|e| e.to_string())?;
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
        let mut es = state.encryption_summary.lock().map_err(|e| e.to_string())?;
        *store = next_store;
        if let Some(summary) = new_summary {
            *es = summary;
        }
        store.active_profile.clone()
    };
    state.update_snapshot_if_unlocked_at_epoch(Some(start_epoch), |snap| {
        snap.settings = next_settings;
    })?;
    if let Ok(mut auth) = state.auth.lock() {
        if auth.phase == crate::auth_state::AuthPhase::Unlocked
            && state.current_auth_epoch() == start_epoch
        {
            auth.db_connection_error = None;
        }
    }
    let storage = state.storage();
    let _ = crate::hydration_commit::rehydrate_state_from_storage_with_epoch_impl(
        state,
        &storage,
        Some(&active_profile),
        false,
        &[],
        Some(start_epoch),
    )
    .await;
    let _ = persist_runtime_settings_kv(state).await;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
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

    Ok(if cleaned.is_some() {
        "PostgreSQL verified & connected.".into()
    } else {
        "Switched to local-first SQLite backend.".into()
    })
}
