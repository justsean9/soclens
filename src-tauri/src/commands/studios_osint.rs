//! Hardened OSINT portal browser-launch IPC command with strict 16-host allowlist & audit logging.

use crate::commands::queue_event_link::launch_verified_browser_url;
use crate::commands::rbac::{redacted_audit_log, resolve_verified_identity};
use crate::state::AppState;
use soclens_connectors::osint::{redact_indicator_for_display, validate_osint_external_url};
use soclens_core::redaction::redact_secrets;
use soclens_storage::audit_repo;
use tauri::State;

pub async fn open_osint_external_url_with_opener<F>(
    state: &AppState,
    url: String,
    opener: F,
) -> Result<String, String>
where
    F: FnOnce(&str) -> Result<(), String>,
{
    crate::commands::auth::require_unlocked(state)?;
    let actor = resolve_verified_identity(state)?.analyst_id;
    let verified = match validate_osint_external_url(&url) {
        Ok(u) => u,
        Err(err) => {
            let reason = redact_secrets(&err.to_string());
            let safe_target: String = redact_indicator_for_display(&url)
                .chars()
                .take(240)
                .collect();
            if let Err(audit_err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "osint_external_url_blocked",
                    &safe_target,
                    "denied",
                    &reason,
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {audit_err}");
            }
            return Err(reason);
        }
    };

    match opener(&verified) {
        Ok(()) => {
            if let Err(audit_err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "osint_external_url_opened",
                    &verified,
                    "ok",
                    "Opened verified allowlisted OSINT portal URL in default OS browser.",
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {audit_err}");
            }
            Ok(verified)
        }
        Err(err) => {
            let clean_err = redact_secrets(&err);
            if let Err(audit_err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "osint_external_url_opened",
                    &verified,
                    "error",
                    &clean_err,
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {audit_err}");
            }
            Err(clean_err)
        }
    }
}

pub async fn open_osint_external_url_inner(
    state: &AppState,
    url: String,
) -> Result<String, String> {
    open_osint_external_url_with_opener(state, url, launch_verified_browser_url).await
}

#[tauri::command]
pub async fn open_osint_external_url(
    state: State<'_, AppState>,
    url: String,
) -> Result<String, crate::ipc_error::IpcError> {
    open_osint_external_url_inner(&state, url)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
