//! Epoch-guarded commit helper for `update_auth_preferences_inner`.

use crate::auth_state::{load_onboarding_state, save_onboarding_state, AuthPhase, UnlockMode};
use crate::commands::auth::{ensure_still_unlocked_at_epoch, get_auth_status_inner};
use crate::commands::auth_preferences::AuthStatusPayload;
use crate::commands::rbac::redacted_audit_log;
use crate::state::AppState;
use soclens_storage::audit_repo;
use zeroize::Zeroizing;

pub(crate) async fn commit_auth_preferences_at_epoch(
    state: &AppState,
    start_epoch: u64,
    actor: &str,
    unlock_mode: UnlockMode,
    new_summary: String,
    next_vault_key: Zeroizing<String>,
    next_settings_pass: Option<Zeroizing<String>>,
) -> Result<AuthStatusPayload, String> {
    let _commit_guard = state.runtime_commit_gate.lock().await;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    if let Some(mut ob) = load_onboarding_state(&state.workspace_dir) {
        ob.unlock_mode = unlock_mode;
        let _ = save_onboarding_state(&state.workspace_dir, &ob);
    }
    {
        let mut es = state.encryption_summary.lock().map_err(|e| e.to_string())?;
        ensure_still_unlocked_at_epoch(state, start_epoch)?;
        *es = new_summary;
    }
    {
        let mut vk = state.vault_master_key.lock().map_err(|e| e.to_string())?;
        ensure_still_unlocked_at_epoch(state, start_epoch)?;
        *vk = Some(next_vault_key);
    }
    {
        let mut auth = state.auth.lock().map_err(|e| e.to_string())?;
        if auth.phase != AuthPhase::Unlocked || state.current_auth_epoch() != start_epoch {
            return Err("Permission denied: workspace locked during operation.".to_string());
        }
        auth.unlock_mode = unlock_mode;
        auth.settings_passphrase = next_settings_pass;
        if unlock_mode == UnlockMode::MasterPassphrase {
            state.keybag.unlock_master_passphrase();
        }
    }
    state.invalidate_splunk_token_identity_cache();
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let _ = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            actor,
            "auth_preferences_updated",
            "auth",
            "ok",
            "Updated workspace unlock mode",
        ),
    )
    .await;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    state.emit_auth_state_changed();
    get_auth_status_inner(state).await
}
