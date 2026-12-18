use crate::commands::queue_v2_ops::{append_audit, load_custom_providers, resolve_actor};
use crate::state::AppState;
use soclens_connectors::event_links::{build_alert_event_url, validate_event_deep_link};
use soclens_connectors::http_guards::contains_forbidden_invisible_char;
use soclens_connectors::ConnectorError;
use soclens_core::redaction::redact_secrets;
use soclens_storage::queue_repo;
use std::future::Future;
use tauri::State;

fn verify_browser_url(raw_url: &str) -> Result<String, String> {
    if raw_url.chars().any(char::is_control) || contains_forbidden_invisible_char(raw_url) {
        return Err("Blocked invalid or malformed event deep-link URL.".into());
    }
    let verified = validate_event_deep_link(raw_url).map_err(|e| redact_secrets(&e.to_string()))?;
    if !(verified.starts_with("https://") || verified.starts_with("http://")) {
        return Err("Blocked unsupported event URL scheme.".into());
    }
    Ok(verified)
}

fn dispatch_os_open(verified: &str) -> Result<(), String> {
    // Use `opener::open` (not the `BROWSER`-env-reading helper) so an inherited `BROWSER`
    // variable cannot spawn an arbitrary subprocess (Windows CWD hijack / extra subprocess)
    // or break on POSIX colon-delimited lists. For `https://` and `http://` URLs it routes
    // straight to the platform default URI handler (e.g. Win32 `ShellExecuteW` on Windows).
    opener::open(verified)
        .map_err(|e| redact_secrets(&format!("Failed to launch browser for event link: {e}")))
}

/// Launch a fail-closed verified HTTPS (or loopback HTTP) URL in the user's default OS browser
/// without invoking a shell or enabling broad Tauri opener/shell capabilities.
pub fn launch_verified_browser_url(raw_url: &str) -> Result<(), String> {
    let verified = verify_browser_url(raw_url)?;
    dispatch_os_open(&verified)
}

async fn launch_verified_browser_url_async_with<F>(
    raw_url: String,
    launcher: F,
) -> Result<(), String>
where
    F: FnOnce(&str) -> Result<(), String> + Send + 'static,
{
    let verified = verify_browser_url(&raw_url)?;
    tokio::task::spawn_blocking(move || launcher(&verified))
        .await
        .map_err(|e| redact_secrets(&format!("Browser launch task failed: {e}")))?
}

/// Validate `raw_url` fail-closed before spawning and offload `opener::open` to
/// Tokio's blocking pool so native desktop handlers never block async worker threads.
pub(crate) async fn launch_verified_browser_url_async(raw_url: String) -> Result<(), String> {
    launch_verified_browser_url_async_with(raw_url, dispatch_os_open).await
}

pub async fn get_alert_event_url_inner(
    state: &AppState,
    alert_id: String,
) -> Result<Option<String>, String> {
    let clean_id = alert_id.trim();
    if clean_id.is_empty() {
        return Err("Validation error: alert_id cannot be empty.".into());
    }
    let settings = state.snapshot()?.settings.clone();
    let alert = queue_repo::get_queue_item(&state.pool(), clean_id)
        .await
        .map_err(|e| redact_secrets(&e.to_string()))?
        .ok_or_else(|| format!("Not found: alert '{clean_id}' not found."))?;
    let custom_providers = load_custom_providers(&state.pool()).await;

    match build_alert_event_url(&alert, &settings, &custom_providers) {
        Ok(url) => Ok(Some(url)),
        Err(ConnectorError::NotConfigured(_)) => Ok(None),
        Err(e) => Err(redact_secrets(&e.to_string())),
    }
}

async fn open_alert_event_url_with_async_opener<F, Fut>(
    state: &AppState,
    alert_id: String,
    opener: F,
) -> Result<String, String>
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let actor = resolve_actor(state)?;
    let clean_id = alert_id.trim();
    if clean_id.is_empty() {
        return Err("Validation error: alert_id cannot be empty.".into());
    }
    let settings = state.snapshot()?.settings.clone();
    let alert = queue_repo::get_queue_item(&state.pool(), clean_id)
        .await
        .map_err(|e| redact_secrets(&e.to_string()))?
        .ok_or_else(|| format!("Not found: alert '{clean_id}' not found."))?;
    let custom_providers = load_custom_providers(&state.pool()).await;

    let built = match build_alert_event_url(&alert, &settings, &custom_providers) {
        Ok(url) => url,
        Err(e) => {
            let msg = redact_secrets(&e.to_string());
            if matches!(e, ConnectorError::GuardBlocked(_)) {
                append_audit(
                    state,
                    &actor,
                    "alert_event_link_blocked",
                    &alert.id,
                    "denied",
                    &format!("source={} error={msg}", alert.source),
                )
                .await;
            }
            return Err(msg);
        }
    };

    let verified = verify_browser_url(&built)?;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let audit_pool = state.pool();
    opener(verified.clone()).await?;

    if let Err(audit_err) = soclens_storage::audit_repo::append_audit_log(
        &audit_pool,
        &crate::commands::rbac::redacted_audit_log(
            &actor,
            "alert_event_link_opened",
            &alert.id,
            "ok",
            &redact_secrets(&format!("source={} url={verified}", alert.source)),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {audit_err}");
    }

    Ok(verified)
}

pub async fn open_alert_event_url_with_opener<F>(
    state: &AppState,
    alert_id: String,
    opener: F,
) -> Result<String, String>
where
    F: FnOnce(&str) -> Result<(), String>,
{
    open_alert_event_url_with_async_opener(
        state,
        alert_id,
        |verified| async move { opener(&verified) },
    )
    .await
}

pub async fn open_alert_event_url_inner(
    state: &AppState,
    alert_id: String,
) -> Result<String, String> {
    open_alert_event_url_with_async_opener(state, alert_id, launch_verified_browser_url_async).await
}

#[tauri::command]
pub async fn get_alert_event_url(
    state: State<'_, AppState>,
    alert_id: String,
) -> Result<Option<String>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    get_alert_event_url_inner(&state, alert_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn open_alert_event_url(
    state: State<'_, AppState>,
    alert_id: String,
) -> Result<String, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    open_alert_event_url_inner(&state, alert_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use serde_json::json;
    use soclens_core::{AlertQueueItem, AlertSource, ConnectorSettings};
    use soclens_storage::audit_repo;
    use std::path::PathBuf;
    use uuid::Uuid;

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let p =
                std::env::temp_dir().join(format!("soclens_{prefix}_{}", Uuid::new_v4().simple()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn test_state(settings: ConnectorSettings) -> (TempDirGuard, AppState) {
        let dir = TempDirGuard::new("event_links");
        let state = AppState::new_for_test(dir.0.clone()).await;
        state
            .update_snapshot(|snap| {
                snap.settings = settings;
            })
            .expect("update settings");
        (dir, state)
    }

    #[tokio::test]
    async fn gets_opens_and_audits_verified_splunk_event_link() {
        let settings = ConnectorSettings {
            splunk_base_url: "https://splunk.example.com:8089".into(),
            ..ConnectorSettings::default()
        };
        let (_dir, state) = test_state(settings).await;
        let alert = AlertQueueItem {
            id: "es_alert_1".into(),
            workspace_id: "ws_default".into(),
            source: AlertSource::SplunkEs,
            external_id: "ES-NOTABLE-4821".into(),
            title: "Encoded PowerShell".into(),
            raw_json: json!({ "portal_url": "javascript:alert(1)", "url": "file:///etc/passwd" }),
            occurred_at: Utc::now(),
            updated_at: Utc::now(),
            ..AlertQueueItem::default()
        };
        queue_repo::upsert_queue_item(&state.pool(), &alert)
            .await
            .expect("upsert");

        let preview = get_alert_event_url_inner(&state, "es_alert_1".into())
            .await
            .expect("get url")
            .expect("some url");
        assert!(preview.starts_with(
            "https://splunk.example.com:8000/en-US/app/SplunkEnterpriseSecuritySuite/incident_review?"
        ));
        assert!(!preview.contains("javascript:"));
        assert!(!preview.contains("file:"));

        let mut opened = String::new();
        let ret = open_alert_event_url_with_opener(&state, "es_alert_1".into(), |u| {
            opened = u.to_string();
            Ok(())
        })
        .await
        .expect("open url");
        assert_eq!(ret, preview);
        assert_eq!(opened, preview);

        let logs = audit_repo::list_audit_logs(&state.pool(), 10)
            .await
            .expect("logs");
        assert!(logs
            .iter()
            .any(|l| l.action == "alert_event_link_opened" && l.target == "es_alert_1"));
    }

    #[tokio::test]
    async fn returns_none_when_connector_unconfigured_and_blocks_bad_schemes() {
        let (_dir, state) = test_state(ConnectorSettings::default()).await;
        let alert = AlertQueueItem {
            id: "s1_unconf".into(),
            workspace_id: "ws_default".into(),
            source: AlertSource::SentinelOne,
            external_id: "1849201948".into(),
            title: "Unconfigured S1".into(),
            ..AlertQueueItem::default()
        };
        queue_repo::upsert_queue_item(&state.pool(), &alert)
            .await
            .expect("upsert");

        assert_eq!(
            get_alert_event_url_inner(&state, "s1_unconf".into())
                .await
                .expect("ok none"),
            None
        );

        for evil in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "smb://evil.example/share",
            "http://evil.example/phish",
        ] {
            assert!(
                launch_verified_browser_url(evil).is_err(),
                "expected launch_verified_browser_url to block {evil}"
            );
        }
    }

    #[tokio::test]
    async fn concurrent_run_alert_ai_triage_executes_in_parallel() {
        let (_dir, state) = test_state(ConnectorSettings::default()).await;
        for (id, ext, title) in [
            ("triage_a", "ES-101", "Encoded PowerShell A"),
            ("triage_b", "ES-102", "Credential Dumping B"),
        ] {
            queue_repo::upsert_queue_item(
                &state.pool(),
                &AlertQueueItem {
                    id: id.into(),
                    workspace_id: "ws_default".into(),
                    source: AlertSource::SplunkEs,
                    external_id: ext.into(),
                    title: title.into(),
                    occurred_at: Utc::now(),
                    updated_at: Utc::now(),
                    ..AlertQueueItem::default()
                },
            )
            .await
            .expect("upsert");
        }
        let (res_a, res_b) = tokio::join!(
            crate::commands::queue_v2::run_alert_ai_triage_inner(
                &state,
                "triage_a".into(),
                Some(true)
            ),
            crate::commands::queue_v2::run_alert_ai_triage_inner(
                &state,
                "triage_b".into(),
                Some(true)
            ),
        );
        let a = res_a.expect("triage a");
        let b = res_b.expect("triage b");
        assert_eq!(a.id, "triage_a");
        assert_eq!(b.id, "triage_b");
        assert_eq!(
            a.ai_triage.as_ref().map(|t| t.status.as_str()),
            Some("ready")
        );
        assert_eq!(
            b.ai_triage.as_ref().map(|t| t.status.as_str()),
            Some("ready")
        );
    }

    #[tokio::test]
    async fn launch_verified_browser_url_and_async_reject_disallowed_urls_before_spawning() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let cred_url = ["https://", "analyst:pw123", "@example.com/view"].concat();
        let zwsp_url = format!("https://example.com/{}view", '\u{200B}');
        let bidi_url = format!("https://example.com/{}view", '\u{202E}');
        let blocked = [
            "",
            "   ",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,<h1>blocked</h1>",
            "ftp://example.com/archive",
            "smb://evil.example/share",
            "ms-msdt:/id%20PCWDiagnostic",
            "http://evil.example/phish",
            "https://example.com/\r\nSet-Cookie:a=b",
            "https://example.com/\x00tail",
            "\nhttps://example.com/",
            "https://example.com/\t",
            cred_url.as_str(),
            zwsp_url.as_str(),
            bidi_url.as_str(),
        ];

        for bad in blocked {
            assert!(
                launch_verified_browser_url(bad).is_err(),
                "expected sync launcher to reject `{bad:?}`"
            );
            assert!(
                launch_verified_browser_url_async(bad.to_string())
                    .await
                    .is_err(),
                "expected async launcher to reject `{bad:?}`"
            );
            let called = Arc::new(AtomicBool::new(false));
            let called_flag = Arc::clone(&called);
            let err = launch_verified_browser_url_async_with(bad.to_string(), move |_| {
                called_flag.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;
            assert!(
                err.is_err(),
                "expected async seam to reject `{bad:?}` before spawning"
            );
            assert!(
                !called.load(Ordering::SeqCst),
                "blocking launcher must never run for `{bad:?}`"
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn launch_verified_browser_url_async_with_offloads_to_blocking_pool_and_handles_errors() {
        use std::sync::{Arc, Mutex};

        let caller_tid = std::thread::current().id();
        let seen = Arc::new(Mutex::new(None::<(String, std::thread::ThreadId)>));
        let seen_clone = Arc::clone(&seen);
        let url = "https://splunk.example.com/en-US/app/search";
        launch_verified_browser_url_async_with(url.to_string(), move |verified| {
            *seen_clone.lock().unwrap() = Some((verified.to_string(), std::thread::current().id()));
            Ok(())
        })
        .await
        .expect("verified URL should offload cleanly");
        let (received, worker_tid) = seen.lock().unwrap().clone().expect("launcher executed");
        assert_eq!(received, url);
        assert_ne!(
            worker_tid, caller_tid,
            "browser launch must execute on Tokio blocking pool, not caller worker thread"
        );

        let err = launch_verified_browser_url_async_with(url.to_string(), |_| {
            Err("simulated open failure".into())
        })
        .await
        .expect_err("launcher error must propagate");
        assert_eq!(err, "simulated open failure");

        let join_err = launch_verified_browser_url_async_with(url.to_string(), |_| {
            panic!("simulated blocking task panic");
        })
        .await
        .expect_err("blocking task panic must map to Err");
        assert!(
            join_err.starts_with("Browser launch task failed:"),
            "unexpected JoinError message: {join_err}"
        );
    }

    #[tokio::test]
    async fn open_alert_event_url_blocks_when_workspace_locked() {
        let (_dir, state) = test_state(ConnectorSettings::default()).await;
        crate::commands::auth::perform_lock_workspace_sync(&state);

        let mut called = false;
        let err = open_alert_event_url_with_opener(&state, "es_alert_1".into(), |_| {
            called = true;
            Ok(())
        })
        .await
        .expect_err("locked workspace must block opening alert event URL");
        assert!(!called, "opener must never run while workspace is locked");
        assert!(
            err.to_ascii_lowercase().contains("locked"),
            "expected locked error, got: {err}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn open_alert_event_url_blocks_mid_flight_lock_and_stale_epoch() {
        use crate::auth_state::AuthPhase;
        use crate::commands::auth::{ensure_still_unlocked_at_epoch, perform_lock_workspace_sync};
        use soclens_storage::DbPool;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::task::{Context, Poll, Waker};
        use std::time::Duration;

        let splunk_settings = || ConnectorSettings {
            splunk_base_url: "https://splunk.example.com:8089".into(),
            ..ConnectorSettings::default()
        };
        let (_dir, state) = test_state(splunk_settings()).await;
        let alert = AlertQueueItem {
            id: "es_midflight".into(),
            workspace_id: "ws_default".into(),
            source: AlertSource::SplunkEs,
            external_id: "ES-NOTABLE-9901".into(),
            title: "Mid-flight lock probe".into(),
            occurred_at: Utc::now(),
            updated_at: Utc::now(),
            ..AlertQueueItem::default()
        };
        queue_repo::upsert_queue_item(&state.pool(), &alert)
            .await
            .expect("upsert");

        let DbPool::Sqlite(sq) = state.pool() else {
            panic!("expected SQLite test pool");
        };
        let cap = sq.options().get_max_connections();
        assert!(cap >= 1);

        for unlock_after_lock in [false, true] {
            state
                .update_snapshot(|snap| snap.settings = splunk_settings())
                .unwrap();
            state.auth.lock().unwrap().phase = AuthPhase::Unlocked;
            let start_epoch = state.current_auth_epoch();

            let mut held = Vec::with_capacity(cap as usize);
            for _ in 0..cap {
                held.push(sq.acquire().await.expect("acquire pool slot"));
            }

            let called = Arc::new(AtomicBool::new(false));
            let called_flag = Arc::clone(&called);
            let mut fut = std::pin::pin!(open_alert_event_url_with_async_opener(
                &state,
                "es_midflight".into(),
                move |_| {
                    called_flag.store(true, Ordering::SeqCst);
                    async { Ok(()) }
                },
            ));

            let mut cx = Context::from_waker(Waker::noop());
            assert!(
                matches!(fut.as_mut().poll(&mut cx), Poll::Pending),
                "future must suspend on DB acquire after capturing start_epoch"
            );

            perform_lock_workspace_sync(&state);
            if unlock_after_lock {
                state.auth.lock().unwrap().phase = AuthPhase::Unlocked;
                assert!(
                    ensure_still_unlocked_at_epoch(&state, start_epoch).is_err(),
                    "stale epoch must be rejected even after unlocking again"
                );
                assert!(ensure_still_unlocked_at_epoch(&state, state.current_auth_epoch()).is_ok());
            }

            drop(held);
            let err = tokio::time::timeout(Duration::from_secs(5), fut)
                .await
                .expect("future must complete once pool slot is released")
                .expect_err("mid-flight lock or epoch advance must abort launch");
            assert!(
                !called.load(Ordering::SeqCst),
                "opener must never run when lock/epoch changed mid-flight (unlock_after_lock={unlock_after_lock})"
            );
            assert!(
                err.to_ascii_lowercase().contains("locked"),
                "expected locked error (unlock_after_lock={unlock_after_lock}), got: {err}"
            );
        }

        let logs = audit_repo::list_audit_logs(&state.pool(), 20)
            .await
            .expect("audit logs");
        assert!(!logs.iter().any(|l| l.action == "alert_event_link_opened"));
    }
}
