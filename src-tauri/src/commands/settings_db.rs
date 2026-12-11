//! Privileged kill-switch, workspace settings persistence, and database backend commands.

use crate::commands::chat_core::get_bootstrap_state_inner;
use crate::commands::rbac::{
    enforce_save_settings_rbac, redacted_audit_log, refresh_active_db_admin_rows, require_admin,
};
use crate::secret_keys::{
    apply_vault_plan_to_runtime, prepare_vault_update_plan, scrub_pam_maps_for_locked_rows,
};
use crate::state::{
    format_postgres_connection_error, load_db_dsn_from_keyring, persist_runtime_settings_kv,
    save_local_preferences, store_db_dsn_in_keyring, validate_postgres_dsn, write_db_backend_kind,
    AppState,
};
use serde::Deserialize;
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::{
    validate_verify_ssl_setting_value, TLS_VERIFICATION_REQUIRED_MSG,
};
use soclens_core::{AIPolicyConfig, AppPreferences, BootstrapState, ConnectorSettings, UiBranding};
use soclens_secrets::legacy_settings::save_original_settings_store;
use soclens_secrets::local_vault::save_encrypted_secrets;
use soclens_storage::audit_repo;
use std::collections::HashMap;
use tauri::State;

/// Apply a kill-switch state transition across in-memory controller, `AIPolicyConfig`,
/// persistent `ai_policy` KV store, `workspace:sync_event`, and redacted `ForensicAuditLog`.
pub async fn apply_kill_switch_state(
    state: &AppState,
    engaged: bool,
    actor: &str,
    origin: &str,
) -> Result<bool, String> {
    state.kill_switch.set_engaged(engaged);
    let policy_json = {
        let mut p = state.policy.lock().map_err(|e| e.to_string())?;
        p.kill_switch_engaged = engaged;
        serde_json::to_string(&*p).map_err(|e| e.to_string())?
    };
    audit_repo::set_kv_setting(&state.storage.pool, "ai_policy", &policy_json)
        .await
        .map_err(|e| e.to_string())?;
    state
        .storage
        .emit_sync("policy_updated", "policy", "kill_switch", "default");
    let status = if engaged { "engaged" } else { "disengaged" };
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            actor,
            "kill_switch_updated",
            "ai_policy",
            status,
            &format!("AI Kill Switch {status} via {origin}"),
        ),
    )
    .await;
    Ok(engaged)
}

pub async fn set_kill_switch_inner(state: &AppState, engaged: bool) -> Result<bool, String> {
    let actor = require_admin(state, "set_kill_switch").await?;
    apply_kill_switch_state(state, engaged, &actor, "ipc").await
}

#[tauri::command]
pub async fn set_kill_switch(state: State<'_, AppState>, engaged: bool) -> Result<bool, String> {
    set_kill_switch_inner(&state, engaged).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveSettingsPayload {
    pub settings: ConnectorSettings,
    pub policy: AIPolicyConfig,
    pub preferences: AppPreferences,
    pub branding: UiBranding,
    pub secrets: Option<HashMap<String, String>>,
    #[serde(alias = "vault_passphrase")]
    pub vault_passphrase: Option<String>,
}

pub async fn save_settings_inner(
    state: &AppState,
    payload: SaveSettingsPayload,
) -> Result<BootstrapState, String> {
    let db_rows = refresh_active_db_admin_rows(state).await?;

    let (actor, is_admin) = enforce_save_settings_rbac(state, &payload, &db_rows).await?;

    if !payload.settings.splunk_verify_ssl || !payload.settings.s1_verify_ssl {
        return Err(TLS_VERIFICATION_REQUIRED_MSG.into());
    }
    for (k, v) in &payload.settings.custom_fields {
        validate_verify_ssl_setting_value(k, v)?;
    }

    let mut clean_settings = payload.settings.clone();
    clean_settings.custom_fields.retain(|k, _| {
        !matches!(
            k.trim().to_ascii_lowercase().as_str(),
            "db_dsn" | "postgres_url"
        )
    });

    // Preflight all mutexes & build candidate vault + post-overlay runtime clones BEFORE writing disk/DB/state.
    let vault_plan =
        prepare_vault_update_plan(state, payload.secrets, payload.vault_passphrase.as_deref())?;

    let (
        mut next_settings,
        mut next_secrets,
        mut next_sources,
        mut next_prefs,
        mut next_policy,
        next_branding,
        mut next_pam,
    ) = {
        let _s = state.settings.lock().map_err(|e| e.to_string())?;
        let sec = state.secrets.lock().map_err(|e| e.to_string())?;
        let src = state.secret_sources.lock().map_err(|e| e.to_string())?;
        let _pr = state.preferences.lock().map_err(|e| e.to_string())?;
        let pol = state.policy.lock().map_err(|e| e.to_string())?;
        let b = state.branding.lock().map_err(|e| e.to_string())?;
        let pam = state
            .pam_secrets
            .lock()
            .map_err(|_| "PAM secrets state unavailable.".to_string())?;
        (
            clean_settings,
            sec.clone(),
            src.clone(),
            payload.preferences,
            if is_admin {
                payload.policy.clone()
            } else {
                pol.clone()
            },
            if is_admin {
                payload.branding.clone()
            } else {
                b.clone()
            },
            pam.clone(),
        )
    };

    if let Some(ref plan) = vault_plan {
        apply_vault_plan_to_runtime(plan, &mut next_secrets, &mut next_sources);
    }

    crate::secret_keys::overlay_locked_admin_rows_on_runtime(
        &db_rows,
        &mut next_settings,
        &mut next_secrets,
        &mut next_sources,
        &mut next_prefs,
        &mut next_policy,
    );
    scrub_pam_maps_for_locked_rows(&db_rows, &mut next_pam, &mut next_sources);

    if let Some(ref plan) = vault_plan {
        save_encrypted_secrets(
            &state.workspace_dir.join("vault.enc.json"),
            &plan.pass,
            "ws_default",
            &plan.candidate,
        )
        .map_err(|e| redact_secrets(&e.to_string()))?;
    }

    let is_shared = state.is_shared_db_mode();
    if !is_shared {
        audit_repo::set_kv_setting(
            &state.storage.pool,
            "connector_settings",
            &serde_json::to_string(&next_settings).map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| e.to_string())?;
        audit_repo::set_kv_setting(
            &state.storage.pool,
            "app_preferences",
            &serde_json::to_string(&next_prefs).map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| e.to_string())?;
    } else if is_admin {
        audit_repo::set_kv_setting(
            &state.storage.pool,
            "connector_settings",
            &serde_json::to_string(&next_settings).map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| e.to_string())?;
    }
    if is_admin {
        audit_repo::set_kv_setting(
            &state.storage.pool,
            "ai_policy",
            &serde_json::to_string(&next_policy).map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| e.to_string())?;
        audit_repo::set_kv_setting(
            &state.storage.pool,
            "ui_branding",
            &serde_json::to_string(&next_branding).map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| e.to_string())?;
    }
    save_local_preferences(&state.workspace_dir, &next_prefs)?;

    {
        let mut s = state.settings.lock().map_err(|e| e.to_string())?;
        let mut sec = state.secrets.lock().map_err(|e| e.to_string())?;
        let mut src = state.secret_sources.lock().map_err(|e| e.to_string())?;
        let mut pr = state.preferences.lock().map_err(|e| e.to_string())?;
        let mut pol = state.policy.lock().map_err(|e| e.to_string())?;
        let mut b = state.branding.lock().map_err(|e| e.to_string())?;
        let mut pam = state
            .pam_secrets
            .lock()
            .map_err(|_| "PAM secrets state unavailable.".to_string())?;

        *s = next_settings;
        *sec = next_secrets;
        *src = next_sources;
        *pr = next_prefs;
        if is_admin {
            *pol = next_policy;
            *b = next_branding;
            state.kill_switch.set_engaged(pol.kill_switch_engaged);
        }
        *pam = next_pam;
    }
    state.invalidate_es_schema_cache();

    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "settings_saved",
            "workspace_settings",
            "ok",
            &format!(
                "Saved settings (admin={is_admin}, shared_db={is_shared}, kill_switch={})",
                state.kill_switch.is_engaged()
            ),
        ),
    )
    .await;

    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    get_bootstrap_state_inner(state).await
}

#[tauri::command]
pub async fn save_settings(
    state: State<'_, AppState>,
    payload: SaveSettingsPayload,
) -> Result<BootstrapState, String> {
    save_settings_inner(&state, payload).await
}

pub async fn test_database_connection_impl(
    postgres_url: Option<String>,
    db_backend: Option<String>,
) -> serde_json::Value {
    let backend = db_backend
        .as_deref()
        .map(str::trim)
        .map(str::to_lowercase)
        .unwrap_or_default();
    let cleaned = postgres_url
        .as_deref()
        .map(str::trim)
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
    let valid_url = match validate_postgres_dsn(raw_url) {
        Ok(u) => u,
        Err(msg) => {
            return serde_json::json!({
                "ok": false,
                "dialect": "postgres",
                "detail": msg,
            });
        }
    };
    match soclens_storage::test_postgres_connection(&valid_url).await {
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

pub async fn test_database_connection_with_state(
    state: &AppState,
    postgres_url: Option<String>,
    db_backend: Option<String>,
) -> Result<serde_json::Value, String> {
    let active_map = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        store
            .profiles
            .get(&store.active_profile)
            .cloned()
            .unwrap_or_default()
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
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "********")
        .map(str::to_string);

    let eff_url = if provided_url.is_some() {
        provided_url
    } else if eff_backend == "postgres" {
        crate::state_persistence::lookup_ci(&active_map, "db_dsn")
            .filter(|s| *s != "********")
            .map(str::to_string)
            .or_else(|| load_db_dsn_from_keyring().map(|z| z.as_str().to_string()))
    } else {
        None
    };

    Ok(test_database_connection_impl(eff_url, Some(eff_backend)).await)
}

#[tauri::command]
pub async fn test_database_connection(
    state: State<'_, AppState>,
    postgres_url: Option<String>,
    db_backend: Option<String>,
) -> Result<serde_json::Value, String> {
    test_database_connection_with_state(&state, postgres_url, db_backend).await
}

pub async fn configure_database_backend_inner(
    state: &AppState,
    postgres_url: Option<String>,
    persist_settings_file: bool,
) -> Result<String, String> {
    let actor = require_admin(state, "configure_database_backend").await?;
    let cleaned = postgres_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != "********");
    if let Some(url) = &cleaned {
        let valid_url = validate_postgres_dsn(url)?;
        soclens_storage::test_postgres_connection(&valid_url)
            .await
            .map_err(|e| {
                format_postgres_connection_error(&format!("PostgreSQL connection test failed: {e}"))
            })?;
        store_db_dsn_in_keyring(&valid_url);
    }

    let backend_val = if cleaned.is_some() {
        "postgres"
    } else {
        "sqlite"
    };
    // Persist ONLY non-secret backend metadata to db_backend.json (never plaintext DSN).
    write_db_backend_kind(&state.workspace_dir, backend_val)?;

    let summary = {
        let mut store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let active = store.active_profile.clone();
        let entry = store.profiles.entry(active).or_default();
        entry.retain(|k, _| {
            !matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "db_backend" | "db_dsn"
            )
        });
        entry.insert("db_backend".into(), backend_val.into());
        if let Some(url) = &cleaned {
            entry.insert("db_dsn".into(), url.clone());
        }
        if persist_settings_file {
            Some(save_original_settings_store(&store).map_err(|e| e.to_string())?)
        } else {
            None
        }
    };
    if let Some(new_summary) = summary {
        let mut es = state.encryption_summary.lock().map_err(|e| e.to_string())?;
        *es = new_summary;
    }
    {
        let mut s = state.settings.lock().map_err(|e| e.to_string())?;
        s.custom_fields.retain(|k, _| {
            !matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "db_backend" | "db_dsn" | "postgres_url"
            )
        });
        s.custom_fields
            .insert("db_backend".into(), backend_val.into());
    }
    let _ = persist_runtime_settings_kv(state).await;
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "database_backend_configured",
            backend_val,
            "ok",
            &format!("Configured database backend selector to `{backend_val}`"),
        ),
    )
    .await;

    Ok(if cleaned.is_some() {
        "PostgreSQL verified & saved (restart SOCLens to switch active pool).".into()
    } else {
        "Reverted to local-first SQLite backend.".into()
    })
}

#[tauri::command]
pub async fn configure_database_backend(
    state: State<'_, AppState>,
    postgres_url: Option<String>,
) -> Result<String, String> {
    configure_database_backend_inner(&state, postgres_url, true).await
}
