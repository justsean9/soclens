//! Hardened OSINT portal browser-launch IPC command with strict 16-host allowlist & audit logging.

use crate::commands::queue_event_link::launch_verified_browser_url_async;
use crate::commands::rbac::{redacted_audit_log, resolve_verified_identity};
use crate::state::AppState;
use soclens_connectors::osint::{redact_indicator_for_display, validate_osint_external_url};
use soclens_core::redaction::redact_secrets;
use soclens_storage::audit_repo;
use std::future::Future;
use tauri::State;

async fn open_osint_external_url_with_async_opener<F, Fut>(
    state: &AppState,
    url: String,
    opener: F,
) -> Result<String, String>
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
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

    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let audit_pool = state.pool();
    match opener(verified.clone()).await {
        Ok(()) => {
            if let Err(audit_err) = audit_repo::append_audit_log(
                &audit_pool,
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
                &audit_pool,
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

pub async fn open_osint_external_url_with_opener<F>(
    state: &AppState,
    url: String,
    opener: F,
) -> Result<String, String>
where
    F: FnOnce(&str) -> Result<(), String>,
{
    open_osint_external_url_with_async_opener(
        state,
        url,
        |verified| async move { opener(&verified) },
    )
    .await
}

pub async fn open_osint_external_url_inner(
    state: &AppState,
    url: String,
) -> Result<String, String> {
    open_osint_external_url_with_async_opener(state, url, launch_verified_browser_url_async).await
}

#[tauri::command]
pub async fn open_osint_external_url(
    state: State<'_, AppState>,
    url: String,
) -> Result<String, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    open_osint_external_url_inner(&state, url)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::test_support::TestWorkspace;
    use soclens_connectors::osint::ALLOWED_OSINT_PORTAL_HOSTS;

    #[tokio::test]
    async fn open_osint_external_url_inner_rejects_disallowed_urls_without_launching() {
        let dir = TestWorkspace::new("osint_url_inner_reject");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;

        for bad in [
            "",
            "   ",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,hi",
            "ftp://example.com/resource",
            "https://example.com/\r\nSet-Cookie:a=b",
            "https://example.com/\x00tail",
        ] {
            let err = open_osint_external_url_inner(&state, bad.to_string())
                .await
                .expect_err("disallowed OSINT URL must fail closed");
            assert!(
                err.to_ascii_lowercase().contains("blocked"),
                "expected blocked error for `{bad:?}`, got: {err}"
            );
        }

        let logs = audit_repo::list_audit_logs(&state.pool(), 50)
            .await
            .expect("audit logs");
        assert!(logs
            .iter()
            .any(|l| l.action == "osint_external_url_blocked"));
        assert!(!logs.iter().any(|l| l.action == "osint_external_url_opened"));
    }

    #[tokio::test]
    async fn open_osint_external_url_with_async_opener_audits_and_blocks_locked_workspace() {
        let dir = TestWorkspace::new("osint_url_async_opener");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;
        let allowed_url = format!("https://{}/host/1.1.1.1", ALLOWED_OSINT_PORTAL_HOSTS[0]);

        let mut received = None;
        let slot = &mut received;
        let ok = open_osint_external_url_with_async_opener(
            &state,
            allowed_url.clone(),
            |u| async move {
                *slot = Some(u);
                Ok(())
            },
        )
        .await
        .expect("allowlisted URL should open");
        assert_eq!(ok, allowed_url);
        assert_eq!(received.as_deref(), Some(allowed_url.as_str()));

        let err =
            open_osint_external_url_with_async_opener(&state, allowed_url.clone(), |_| async {
                Err("launch failed".into())
            })
            .await
            .expect_err("async opener error must propagate");
        assert_eq!(err, "launch failed");

        let logs = audit_repo::list_audit_logs(&state.pool(), 20)
            .await
            .expect("audit logs");
        assert!(logs
            .iter()
            .any(|l| l.action == "osint_external_url_opened" && l.status == "ok"));
        assert!(logs
            .iter()
            .any(|l| l.action == "osint_external_url_opened" && l.status == "error"));

        crate::commands::auth::perform_lock_workspace_sync(&state);
        let mut called = false;
        let locked_err = open_osint_external_url_with_opener(&state, allowed_url, |_| {
            called = true;
            Ok(())
        })
        .await
        .expect_err("locked workspace must block OSINT URL launch");
        assert!(!called, "opener must never run while workspace is locked");
        assert!(
            locked_err.to_ascii_lowercase().contains("locked"),
            "expected locked error, got: {locked_err}"
        );
    }
}
