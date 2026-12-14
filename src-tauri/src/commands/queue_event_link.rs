use crate::commands::queue_v2_ops::{append_audit, load_custom_providers, resolve_actor};
use crate::state::AppState;
use soclens_connectors::event_links::{build_alert_event_url, validate_event_deep_link};
use soclens_connectors::ConnectorError;
use soclens_core::redaction::redact_secrets;
use soclens_storage::queue_repo;
use std::process::{Command, Stdio};
use tauri::State;

/// Launch a fail-closed verified HTTPS (or loopback HTTP) URL in the user's default OS browser
/// without invoking a shell or enabling broad Tauri opener/shell capabilities.
pub fn launch_verified_browser_url(raw_url: &str) -> Result<(), String> {
    let verified = validate_event_deep_link(raw_url).map_err(|e| redact_secrets(&e.to_string()))?;
    if !(verified.starts_with("https://") || verified.starts_with("http://")) {
        return Err("Blocked unsupported event URL scheme.".into());
    }

    #[cfg(target_os = "macos")]
    let spawn_res = Command::new("/usr/bin/open")
        .arg("-u")
        .arg(&verified)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    #[cfg(target_os = "linux")]
    let spawn_res = Command::new("xdg-open")
        .arg(&verified)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    #[cfg(target_os = "windows")]
    let spawn_res = Command::new("rundll32.exe")
        .args(["url.dll,FileProtocolHandler", &verified])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    let spawn_res: std::io::Result<std::process::Child> = Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Unsupported platform for opening external browser URLs.",
    ));

    match spawn_res {
        Ok(mut child) => {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            Ok(())
        }
        Err(e) => Err(redact_secrets(&format!(
            "Failed to launch browser for event link: {e}"
        ))),
    }
}

pub async fn get_alert_event_url_inner(
    state: &AppState,
    alert_id: String,
) -> Result<Option<String>, String> {
    let clean_id = alert_id.trim();
    if clean_id.is_empty() {
        return Err("Validation error: alert_id cannot be empty.".into());
    }
    let alert = queue_repo::get_queue_item(&state.storage.pool, clean_id)
        .await
        .map_err(|e| redact_secrets(&e.to_string()))?
        .ok_or_else(|| format!("Not found: alert '{clean_id}' not found."))?;
    let settings = state.snapshot()?.settings.clone();
    let custom_providers = load_custom_providers(&state.storage.pool).await;

    match build_alert_event_url(&alert, &settings, &custom_providers) {
        Ok(url) => Ok(Some(url)),
        Err(ConnectorError::NotConfigured(_)) => Ok(None),
        Err(e) => Err(redact_secrets(&e.to_string())),
    }
}

pub async fn open_alert_event_url_with_opener<F>(
    state: &AppState,
    alert_id: String,
    opener: F,
) -> Result<String, String>
where
    F: FnOnce(&str) -> Result<(), String>,
{
    let actor = resolve_actor(state)?;
    let clean_id = alert_id.trim();
    if clean_id.is_empty() {
        return Err("Validation error: alert_id cannot be empty.".into());
    }
    let alert = queue_repo::get_queue_item(&state.storage.pool, clean_id)
        .await
        .map_err(|e| redact_secrets(&e.to_string()))?
        .ok_or_else(|| format!("Not found: alert '{clean_id}' not found."))?;
    let settings = state.snapshot()?.settings.clone();
    let custom_providers = load_custom_providers(&state.storage.pool).await;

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

    let verified = validate_event_deep_link(&built).map_err(|e| redact_secrets(&e.to_string()))?;
    opener(&verified)?;

    append_audit(
        state,
        &actor,
        "alert_event_link_opened",
        &alert.id,
        "ok",
        &redact_secrets(&format!("source={} url={verified}", alert.source)),
    )
    .await;

    Ok(verified)
}

pub async fn open_alert_event_url_inner(
    state: &AppState,
    alert_id: String,
) -> Result<String, String> {
    open_alert_event_url_with_opener(state, alert_id, launch_verified_browser_url).await
}

#[tauri::command]
pub async fn get_alert_event_url(
    state: State<'_, AppState>,
    alert_id: String,
) -> Result<Option<String>, crate::ipc_error::IpcError> {
    get_alert_event_url_inner(&state, alert_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn open_alert_event_url(
    state: State<'_, AppState>,
    alert_id: String,
) -> Result<String, crate::ipc_error::IpcError> {
    open_alert_event_url_inner(&state, alert_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::rbac::RbacContext;
    use chrono::Utc;
    use serde_json::json;
    use soclens_ai::orchestrator::KillSwitchController;
    use soclens_core::{AlertQueueItem, AlertSource, ConnectorSettings};
    use soclens_secrets::settings_store::SettingsStore;
    use soclens_storage::{audit_repo, StorageEngine};
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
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
        let db = dir.0.join("event_links.db");
        let storage = StorageEngine::connect_sqlite(&db).await.expect("sqlite");
        let mut snap = crate::state::RuntimeSnapshot {
            settings,
            ..Default::default()
        };
        snap.recompute_effective();
        let state = AppState {
            workspace_dir: dir.0.clone(),
            storage,
            kill_switch: KillSwitchController::default(),
            runtime_snapshot: Arc::new(std::sync::RwLock::new(Arc::new(snap))),
            settings_store: Arc::new(Mutex::new(SettingsStore::default())),
            settings_path: dir.0.join("settings.json").display().to_string(),
            encryption_summary: Arc::new(Mutex::new("test".into())),
            vault_master_key: Arc::new(Mutex::new(None)),
            admin_settings_key: None,
            rbac: Arc::new(Mutex::new(RbacContext::for_local_sqlite())),
            extra_allowed_fs_roots: Arc::new(Mutex::new(Vec::new())),
            es_schema_cache: Arc::new(Mutex::new(None)),
            es_users_cache: Arc::new(Mutex::new(None)),
            snow_hydration_cache: Arc::new(Mutex::new(HashMap::new())),
            notification_cooldowns: Arc::new(Mutex::new(
                soclens_connectors::teams::NotificationCooldownTracker::new(),
            )),
            webhook_cooldowns: Arc::new(Mutex::new(
                soclens_connectors::webhooks::NotificationCooldownTracker::new(),
            )),
            tray_icon: Arc::new(Mutex::new(None)),
            entity_rebuild_pending: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            settings_load_error: Arc::new(Mutex::new(None)),
            runtime_commit_gate: tokio::sync::Mutex::new(()),
            ui_prefs_gate: tokio::sync::Mutex::new(()),
            custom_themes_gate: tokio::sync::Mutex::new(()),
            swarm_cancel_tokens: Arc::new(Mutex::new(HashMap::new())),
            swarm_models_cache: Arc::new(Mutex::new(None)),
        };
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
        queue_repo::upsert_queue_item(&state.storage.pool, &alert)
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

        let logs = audit_repo::list_audit_logs(&state.storage.pool, 10)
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
        queue_repo::upsert_queue_item(&state.storage.pool, &alert)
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
                &state.storage.pool,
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
}
