use crate::commands::connectors::{
    build_splunk_connector, is_connector_enabled, resolve_connector_http_options,
};
use crate::commands::platform_owner::{dispatch_assign_alert_owner, resolve_sync_self_owner};
use crate::commands::rbac::{redacted_audit_log, resolve_verified_identity};
use crate::state::AppState;
use chrono::Utc;
use soclens_connectors::splunk::validate_splunk_owner;
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertQueueItem, AlertSource, SplunkEsUser};
use soclens_storage::{audit_repo, queue_repo};
use tauri::State;

pub const SPLUNK_OWNER_REQUIRED_ERR: &str =
    "Configure your Splunk ES User Profile (Default Owner) in User Settings before assigning or closing Splunk ES notables.";

/// Validate an analyst/owner identifier strictly (1..=128 chars, non-empty,
/// non-"unassigned", zero control chars/newlines/invisible Unicode).
pub fn validate_owner_value(raw: &str) -> Result<String, String> {
    validate_splunk_owner(raw).map_err(|e| redact_secrets(&e.to_string()))
}

/// Return true when Splunk ES integration is enabled and base URL + credentials are configured.
pub fn is_splunk_es_configured(state: &AppState) -> bool {
    let Ok(settings) = state.snapshot().map(|s| s.settings.clone()) else {
        return false;
    };
    let Ok(secrets) = state.effective_secrets_snapshot() else {
        return false;
    };
    if !is_connector_enabled("splunk", &settings, &secrets) {
        return false;
    }
    let conn = build_splunk_connector(&settings, &secrets);
    !conn.base_url.trim().is_empty() && conn.has_auth()
}

pub fn resolve_self_owner_for_alert(
    state: &AppState,
    source: &AlertSource,
) -> Result<String, String> {
    resolve_sync_self_owner(state, source)
}

/// Resolve the self-owner to assign during alert closeout.
/// When Splunk ES is configured, this fails closed if no Splunk ES owner is configured;
/// in offline/unconfigured/demo mode it falls back safely to the verified analyst actor
/// unless an explicitly configured owner value is malformed (e.g., control chars).
pub fn resolve_closeout_self_owner(
    state: &AppState,
    source: &AlertSource,
    fallback_actor: &str,
) -> Result<String, String> {
    match resolve_self_owner_for_alert(state, source) {
        Ok(owner) => Ok(owner),
        Err(err)
            if *source == AlertSource::SplunkEs
                && err == SPLUNK_OWNER_REQUIRED_ERR
                && !is_splunk_es_configured(state) =>
        {
            validate_owner_value(fallback_actor)
        }
        Err(err) => Err(err),
    }
}

pub async fn list_splunk_es_users_inner(
    state: &AppState,
    refresh: Option<bool>,
) -> Result<Vec<SplunkEsUser>, String> {
    let settings = state.snapshot()?.settings.clone();
    let secrets = state.effective_secrets_snapshot()?;
    if !is_connector_enabled("splunk", &settings, &secrets) {
        return Ok(Vec::new());
    }
    let conn = build_splunk_connector(&settings, &secrets);
    let base = conn.base_url.trim().to_string();
    if base.is_empty() || !conn.has_auth() {
        return Ok(Vec::new());
    }
    let app_key = conn.app.as_deref().unwrap_or("").trim().to_string();
    if refresh != Some(true) {
        if let Some(cached) = state.get_cached_es_users(&base, &app_key) {
            return Ok(cached);
        }
    }
    let (ca_bundle, https_proxy) = resolve_connector_http_options(&settings);
    let users = conn
        .fetch_es_users_with_http_options(ca_bundle.as_deref(), https_proxy.as_deref())
        .await
        .map_err(|e| redact_secrets(&e.to_string()))?;
    state.set_cached_es_users(&base, &app_key, users.clone());
    Ok(users)
}

#[tauri::command]
pub async fn list_splunk_es_users(
    state: State<'_, AppState>,
    refresh: Option<bool>,
) -> Result<Vec<SplunkEsUser>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    list_splunk_es_users_inner(&state, refresh)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn assign_alert_to_self_inner(
    state: &AppState,
    alert_id: String,
) -> Result<AlertQueueItem, String> {
    let clean_id = alert_id.trim();
    if clean_id.is_empty() {
        return Err("Validation error: alert_id cannot be empty.".into());
    }
    let identity = resolve_verified_identity(state)?;
    let mut item = queue_repo::get_queue_item(&state.pool(), clean_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Alert '{clean_id}' not found."))?;

    let sync_owner = resolve_self_owner_for_alert(state, &item.source)?;
    let (owner, upstream_synced) =
        dispatch_assign_alert_owner(state, &item, &sync_owner, &identity.analyst_id).await?;

    item.assignee = owner.clone();
    item.updated_at = Utc::now();
    item.unread = false;
    queue_repo::upsert_queue_item(&state.pool(), &item)
        .await
        .map_err(|e| e.to_string())?;
    let fresh = queue_repo::get_queue_item(&state.pool(), &item.id)
        .await
        .map_err(|e| e.to_string())?
        .unwrap_or(item);

    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &identity.analyst_id,
            "alert_assigned",
            &fresh.id,
            "ok",
            &format!(
                "Assigned alert to {} (source={}, upstream_synced={upstream_synced})",
                fresh.assignee, fresh.source
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    state
        .storage()
        .emit_sync("queue_updated", "queue", &fresh.id, "default");
    Ok(fresh)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::closeout_alert_inner;
    use crate::commands::queue_v2::{bulk_closeout_alerts_inner, execute_provider_action_inner};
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

    fn sample_splunk_alert(id: &str, ext_id: &str) -> AlertQueueItem {
        AlertQueueItem {
            id: id.into(),
            workspace_id: "ws_default".into(),
            source: AlertSource::SplunkEs,
            external_id: ext_id.into(),
            title: "Encoded PowerShell Activity".into(),
            severity: "high".into(),
            status: "new".into(),
            disposition: "undetermined".into(),
            assignee: String::new(),
            tenant_id: "acme-corp".into(),
            occurred_at: Utc::now(),
            updated_at: Utc::now(),
            unread: true,
            ..AlertQueueItem::default()
        }
    }

    #[tokio::test]
    async fn resolve_self_owner_enforces_priority_fail_closed_and_injection_guard() {
        let dir = TempDirGuard::new("splunk_owner_resolve");
        let state = AppState::new_for_test(dir.0.clone()).await;
        state
            .update_snapshot(|snap| {
                snap.preferences.manual_analyst_id = Some("local.analyst".into());
            })
            .unwrap();

        // Splunk ES with neither splunk_es_user nor splunk_username MUST fail closed.
        let err = resolve_self_owner_for_alert(&state, &AlertSource::SplunkEs).unwrap_err();
        assert_eq!(err, SPLUNK_OWNER_REQUIRED_ERR);

        // Explicit "unassigned" also fails closed.
        state
            .update_snapshot(|snap| {
                snap.settings
                    .custom_fields
                    .insert("splunk_es_user".into(), "unassigned".into());
            })
            .unwrap();
        assert_eq!(
            resolve_self_owner_for_alert(&state, &AlertSource::SplunkEs).unwrap_err(),
            SPLUNK_OWNER_REQUIRED_ERR
        );

        // Control-character / newline injection fails closed immediately.
        state
            .update_snapshot(|snap| {
                snap.settings.custom_fields.insert(
                    "splunk_es_user".into(),
                    "daniel.brooks\r\nnewOwner=evil".into(),
                );
            })
            .unwrap();
        assert!(resolve_self_owner_for_alert(&state, &AlertSource::SplunkEs).is_err());

        // Falls back to splunk_username when splunk_es_user is cleared.
        state
            .update_snapshot(|snap| {
                let s = &mut snap.settings;
                s.custom_fields.remove("splunk_es_user");
                s.custom_fields
                    .insert("splunk_username".into(), "svc.analyst".into());
            })
            .unwrap();
        assert_eq!(
            resolve_self_owner_for_alert(&state, &AlertSource::SplunkEs).unwrap(),
            "svc.analyst"
        );

        // Priority 1: splunk_es_user overrides splunk_username.
        state
            .update_snapshot(|snap| {
                snap.settings
                    .custom_fields
                    .insert("splunk_es_user".into(), "daniel.brooks".into());
            })
            .unwrap();
        assert_eq!(
            resolve_self_owner_for_alert(&state, &AlertSource::SplunkEs).unwrap(),
            "daniel.brooks"
        );

        // Recorded Future prefers rf_user_account then analyst identity.
        assert_eq!(
            resolve_self_owner_for_alert(&state, &AlertSource::RecordedFuture).unwrap(),
            "local.analyst"
        );
        state
            .update_snapshot(|snap| {
                snap.settings
                    .custom_fields
                    .insert("rf_user_account".into(), "rf.analyst@example.com".into());
            })
            .unwrap();
        assert_eq!(
            resolve_self_owner_for_alert(&state, &AlertSource::RecordedFuture).unwrap(),
            "rf.analyst@example.com"
        );
    }

    #[tokio::test]
    async fn es_users_cache_and_invalidation_work_cleanly() {
        let dir = TempDirGuard::new("splunk_users_cache");
        let state = AppState::new_for_test(dir.0.clone()).await;

        // Unconfigured Splunk returns empty list cleanly.
        assert!(list_splunk_es_users_inner(&state, Some(false))
            .await
            .unwrap()
            .is_empty());

        state
            .update_snapshot(|snap| {
                snap.settings.splunk_base_url = "https://splunk.example.com:8089".into();
                snap.secrets.insert(
                    "splunk_token".into(),
                    zeroize::Zeroizing::new("demo-tok".into()),
                );
            })
            .unwrap();
        state.set_cached_es_users(
            "https://splunk.example.com:8089",
            "",
            vec![SplunkEsUser {
                username: "daniel.brooks".into(),
                realname: "Daniel Brooks".into(),
                email: "daniel@example.com".into(),
                roles: vec!["ess_admin".into()],
            }],
        );
        let cached = list_splunk_es_users_inner(&state, Some(false))
            .await
            .unwrap();
        assert_eq!(cached.len(), 1);
        assert_eq!(cached[0].username, "daniel.brooks");

        state.invalidate_es_schema_cache();
        assert!(state
            .get_cached_es_users("https://splunk.example.com:8089", "")
            .is_none());
    }

    #[tokio::test]
    async fn assign_and_closeout_enforce_owner_and_persist_assignee() {
        let dir = TempDirGuard::new("splunk_assign_close");
        let state = AppState::new_for_test(dir.0.clone()).await;
        state
            .update_snapshot(|snap| {
                snap.preferences.manual_analyst_id = Some("local.analyst".into());
            })
            .unwrap();

        let a1 = sample_splunk_alert("splunk_evt_1", "evt-1@@notable@@1");
        let a2 = sample_splunk_alert("splunk_evt_2", "evt-2@@notable@@2");
        let a3 = sample_splunk_alert("splunk_evt_3", "evt-3@@notable@@3");
        for a in [&a1, &a2, &a3] {
            queue_repo::upsert_queue_item(&state.pool(), a)
                .await
                .unwrap();
        }

        // 1. Assigning a Splunk ES alert with no configured owner MUST fail closed.
        let assign_err = assign_alert_to_self_inner(&state, a1.id.clone())
            .await
            .unwrap_err();
        assert_eq!(assign_err, SPLUNK_OWNER_REQUIRED_ERR);
        assert_eq!(
            queue_repo::get_queue_item(&state.pool(), &a1.id)
                .await
                .unwrap()
                .unwrap()
                .assignee,
            ""
        );

        // 2. Closing a Splunk ES alert when Splunk IS configured without owner MUST fail closed!
        state
            .update_snapshot(|snap| {
                snap.settings.splunk_base_url = "https://splunk.example.com:8089".into();
                snap.secrets.insert(
                    "splunk_token".into(),
                    zeroize::Zeroizing::new("demo-tok".into()),
                );
            })
            .unwrap();
        let close_err = execute_provider_action_inner(
            &state,
            a1.id.clone(),
            "close_true_positive".into(),
            "closed".into(),
            "true_positive".into(),
            "Verified malicious".into(),
            Some(false),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(close_err, SPLUNK_OWNER_REQUIRED_ERR);

        let missing_owner_err = closeout_alert_inner(
            &state,
            a1.id.clone(),
            "closed".into(),
            "true_positive".into(),
            "Close without owner".into(),
        )
        .await
        .unwrap_err();
        assert_eq!(missing_owner_err, SPLUNK_OWNER_REQUIRED_ERR);

        // 3. Configure Splunk ES User Profile (offline mode without network host so unit tests stay pure)
        state
            .update_snapshot(|snap| {
                let s = &mut snap.settings;
                s.splunk_base_url.clear();
                s.custom_fields
                    .insert("splunk_es_user".into(), "daniel.brooks".into());
            })
            .unwrap();

        // Assign to self persists splunk_es_user & writes redacted audit log `alert_assigned`.
        let assigned = assign_alert_to_self_inner(&state, a1.id.clone())
            .await
            .unwrap();
        assert_eq!(assigned.assignee, "daniel.brooks");
        assert!(!assigned.unread);

        // Malicious extra_params["owner"] with newline injection rejected fail-closed.
        assert!(execute_provider_action_inner(
            &state,
            a2.id.clone(),
            "close_true_positive".into(),
            "closed".into(),
            "true_positive".into(),
            "Bad owner test".into(),
            Some(false),
            Some(serde_json::json!({ "owner": "daniel.brooks\nnewOwner=evil" })),
        )
        .await
        .is_err());

        // execute_provider_action_inner auto-assigns to self (`daniel.brooks`) on close!
        let closed = execute_provider_action_inner(
            &state,
            a2.id.clone(),
            "close_true_positive".into(),
            "closed".into(),
            "true_positive".into(),
            "Confirmed and closed".into(),
            Some(false),
            None,
        )
        .await
        .unwrap();
        assert_eq!(closed.alert.status, "closed");
        assert_eq!(closed.alert.assignee, "daniel.brooks");

        // bulk_closeout_alerts_inner + closeout_alert_inner also auto-assign to self!
        let bulk = bulk_closeout_alerts_inner(
            &state,
            vec![a3.id.clone()],
            Some("closed".into()),
            Some("false_positive".into()),
            Some("Bulk verified".into()),
            Some(false),
        )
        .await
        .unwrap();
        assert_eq!(bulk.len(), 1);
        assert_eq!(bulk[0].alert.assignee, "daniel.brooks");

        closeout_alert_inner(
            &state,
            a1.id.clone(),
            "closed".into(),
            "true_positive".into(),
            "Close with self owner".into(),
        )
        .await
        .unwrap();
        let a1_after = queue_repo::get_queue_item(&state.pool(), &a1.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(a1_after.assignee, "daniel.brooks");

        let audits = audit_repo::list_audit_logs(&state.pool(), 20)
            .await
            .unwrap();
        assert!(audits
            .iter()
            .any(|l| l.action == "alert_assigned" && l.target == a1.id && l.status == "ok"));
    }
}
