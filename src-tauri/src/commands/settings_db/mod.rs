//! Privileged kill-switch, workspace settings persistence, and database backend commands.

use crate::commands::rbac::{redacted_audit_log, require_admin};
use crate::state::AppState;
use serde::Deserialize;
use soclens_core::{AIPolicyConfig, AppPreferences, BootstrapState, ConnectorSettings, UiBranding};
use soclens_storage::audit_repo;
use std::collections::HashMap;
use tauri::State;
use zeroize::Zeroize;

/// Apply a kill-switch state transition across in-memory controller, `AIPolicyConfig`,
/// persistent `ai_policy` KV store, `workspace:sync_event`, and redacted `ForensicAuditLog`.
pub async fn apply_kill_switch_state(
    state: &AppState,
    engaged: bool,
    actor: &str,
    origin: &str,
    expected_epoch: Option<u64>,
) -> Result<bool, String> {
    let _commit_guard = state.runtime_commit_gate.lock().await;
    if let Some(epoch) = expected_epoch {
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, epoch)?;
    }
    let policy_json = state.update_snapshot_if_unlocked_at_epoch(expected_epoch, |snap| {
        snap.policy.kill_switch_engaged = engaged;
        serde_json::to_string(&snap.policy).map_err(|e| e.to_string())
    })??;
    state.kill_switch.set_engaged(engaged);
    if engaged {
        if let Ok(mut tokens) = state.swarm_cancel_tokens.lock() {
            for (_, tok) in tokens.drain() {
                tok.cancel();
            }
        }
    }
    crate::tray::update_tray_kill_switch(state, engaged);
    if let Some(epoch) = expected_epoch {
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, epoch)?;
    }
    audit_repo::set_kv_setting(&state.pool(), "ai_policy", &policy_json)
        .await
        .map_err(|e| e.to_string())?;
    state
        .storage()
        .emit_sync("policy_updated", "policy", "kill_switch", "default");
    let status = if engaged { "engaged" } else { "disengaged" };
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            actor,
            "kill_switch_updated",
            "ai_policy",
            status,
            &format!("AI Kill Switch {status} via {origin}"),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    Ok(engaged)
}

pub async fn set_kill_switch_inner(state: &AppState, engaged: bool) -> Result<bool, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let actor = require_admin(state, "set_kill_switch").await?;
    apply_kill_switch_state(state, engaged, &actor, "ipc", Some(start_epoch)).await
}

#[tauri::command]
pub async fn set_kill_switch(
    state: State<'_, AppState>,
    engaged: bool,
) -> Result<bool, crate::ipc_error::IpcError> {
    set_kill_switch_inner(&state, engaged)
        .await
        .map_err(crate::ipc_error::IpcError::from)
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

impl Drop for SaveSettingsPayload {
    fn drop(&mut self) {
        if let Some(ref mut p) = self.vault_passphrase {
            p.zeroize();
        }
        if let Some(ref mut sec) = self.secrets {
            for v in sec.values_mut() {
                v.zeroize();
            }
        }
    }
}

pub(super) struct ZeroizeSecretMap(HashMap<String, String>);

impl Drop for ZeroizeSecretMap {
    fn drop(&mut self) {
        for v in self.0.values_mut() {
            v.zeroize();
        }
    }
}

mod backend;
mod save;

pub use backend::{
    configure_database_backend_inner, test_database_connection_impl,
    test_database_connection_impl_zeroizing, test_database_connection_with_state,
};
pub use save::save_settings_inner;

#[tauri::command]
pub async fn save_settings(
    state: State<'_, AppState>,
    payload: SaveSettingsPayload,
) -> Result<BootstrapState, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    save_settings_inner(&state, payload)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn test_database_connection(
    state: State<'_, AppState>,
    postgres_url: Option<String>,
    db_backend: Option<String>,
) -> Result<serde_json::Value, crate::ipc_error::IpcError> {
    test_database_connection_with_state(&state, postgres_url, db_backend)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn configure_database_backend(
    state: State<'_, AppState>,
    postgres_url: Option<String>,
) -> Result<String, crate::ipc_error::IpcError> {
    configure_database_backend_inner(&state, postgres_url, true)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
