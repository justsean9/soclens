//! Negative security tests T-01..T-08 for Native OS Auth, Role Elevation,
//! Onboarding, Idle Auto-Lock, and Lock-State Secret Scrubbing.

use crate::auth_state::{AuthPhase, UnlockMode};
use crate::commands::admin_settings::{
    list_admin_controlled_settings_inner, rehydrate_settings_inner,
};
use crate::commands::auth::{
    export_admin_settings_key_inner, get_auth_status_inner, lock_workspace_inner,
    perform_lock_workspace_sync, require_unlocked, unlock_workspace_inner,
};
use crate::commands::auth_preferences::{
    update_auth_preferences_inner, UpdateAuthPreferencesPayload,
};
use crate::commands::chat_core::get_bootstrap_state_inner;
use crate::commands::grafana_store::save_grafana_instances_inner;
use crate::commands::onboarding::{
    complete_onboarding_inner, probe_onboarding_database_inner, CompleteOnboardingPayload,
};
use crate::commands::rbac::{resolve_caller_role, CallerRole};
use crate::commands::role_elevation::{
    configure_role_password_inner, drop_elevated_role_inner, elevate_session_role_inner,
};
use crate::commands::settings_db::{
    configure_database_backend_inner, set_kill_switch_inner, test_database_connection_with_state,
};
use crate::commands::test_support::TestWorkspace;
use crate::state::AppState;
use soclens_secrets::StaticOsAuthenticator;
use soclens_storage::{audit_repo, AdminSettingsKey};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[tokio::test]
async fn t01_locked_and_onboarding_states_reject_operational_ipc() {
    let ws = TestWorkspace::new("t01_locked");
    let state =
        AppState::new_locked_for_test(ws.path_buf(), Arc::new(StaticOsAuthenticator::always_ok()))
            .await;

    assert!(require_unlocked(&state)
        .unwrap_err()
        .contains("workspace is locked"));
    assert!(set_kill_switch_inner(&state, true)
        .await
        .unwrap_err()
        .contains("locked"));
    assert!(test_database_connection_with_state(&state, None, None)
        .await
        .unwrap_err()
        .contains("locked"));
    assert!(configure_database_backend_inner(&state, None, false)
        .await
        .unwrap_err()
        .contains("locked"));
    assert!(configure_role_password_inner(
        &state,
        "tier2".into(),
        "correct-horse-battery-123".into(),
        Some(30)
    )
    .await
    .unwrap_err()
    .contains("locked"));
    assert!(
        elevate_session_role_inner(&state, "tier2".into(), "pw".into(), None, None)
            .await
            .unwrap_err()
            .contains("locked")
    );
    assert!(export_admin_settings_key_inner(&state)
        .await
        .unwrap_err()
        .contains("locked"));

    let ob_ws = TestWorkspace::new("t01_ob");
    let ob_state = AppState::new_onboarding_for_test(
        ob_ws.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
    )
    .await;
    assert!(require_unlocked(&ob_state)
        .unwrap_err()
        .contains("workspace is locked"));
}

#[tokio::test]
async fn t02_cold_boot_locked_and_onboarding_hold_zero_secrets() {
    let ws = TestWorkspace::new("t02_zero");
    let locked =
        AppState::new_locked_for_test(ws.path_buf(), Arc::new(StaticOsAuthenticator::always_ok()))
            .await;

    assert!(locked.vault_master_key.lock().unwrap().is_none());
    assert!(locked.admin_key_clone().is_none());
    assert!(locked.auth.lock().unwrap().settings_passphrase.is_none());
    let snap = locked.snapshot().unwrap();
    assert!(snap.secrets.is_empty());
    assert!(snap.pam_secrets.is_empty());
    assert!(snap.effective_secrets.is_empty());
}

#[tokio::test]
async fn t03_role_elevation_rate_limits_after_five_failures_and_audits() {
    let ws = TestWorkspace::new("t03_ratelimit");
    let state = ws.state().await;
    configure_role_password_inner(
        &state,
        "tier2".to_string(),
        "valid-tier2-passphrase-99".to_string(),
        Some(30),
    )
    .await
    .unwrap();

    for attempt in 1..=5 {
        let err = elevate_session_role_inner(
            &state,
            "tier2".to_string(),
            "wrong-password".to_string(),
            None,
            None,
        )
        .await
        .unwrap_err();
        if attempt == 5 {
            assert!(
                err.contains("Locked out"),
                "5th failure should trigger 60s lockout, got: {err}"
            );
        } else {
            assert!(err.contains("invalid role elevation password"));
        }
    }

    let locked_err = elevate_session_role_inner(
        &state,
        "tier2".to_string(),
        "valid-tier2-passphrase-99".to_string(),
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(locked_err.contains("Too many failed role elevation attempts"));

    let logs = audit_repo::list_audit_logs(&state.pool(), 20)
        .await
        .unwrap();
    let denied_count = logs
        .iter()
        .filter(|l| l.action == "role_elevation_failed" && l.status == "denied")
        .count();
    assert_eq!(denied_count, 5);
}

#[tokio::test]
async fn t04_os_auth_denied_or_cancelled_fails_closed() {
    let ws_denied = TestWorkspace::new("t04_denied");
    let denied_state = AppState::new_locked_for_test(
        ws_denied.path_buf(),
        Arc::new(StaticOsAuthenticator::always_denied()),
    )
    .await;
    let err_denied = unlock_workspace_inner(&denied_state, None)
        .await
        .unwrap_err();
    assert!(err_denied.contains("denied"));
    assert_eq!(denied_state.auth.lock().unwrap().phase, AuthPhase::Locked);
    assert!(denied_state.admin_key_clone().is_none());

    let ws_cancel = TestWorkspace::new("t04_cancel");
    let cancel_state = AppState::new_onboarding_for_test(
        ws_cancel.path_buf(),
        Arc::new(StaticOsAuthenticator::always_cancelled()),
    )
    .await;
    let err_cancel = complete_onboarding_inner(
        &cancel_state,
        CompleteOnboardingPayload {
            setup_mode: "local_sqlite".into(),
            unlock_mode: UnlockMode::OsNative,
            master_passphrase: None,
            postgres_url: None,
            seed_demo_alerts: false,
            admin_settings_key_b64: None,
            initial_admin_password: None,
            initial_tier2_password: None,
            role_session_ttl_minutes: None,
            display_name: None,
            timezone: None,
            network: None,
            pam: None,
            integrations: vec![],
            ai_config: None,
            personal_overrides: Default::default(),
        },
    )
    .await
    .unwrap_err();
    assert!(err_cancel.contains("cancelled"));
    assert_eq!(
        cancel_state.auth.lock().unwrap().phase,
        AuthPhase::OnboardingRequired
    );
}

#[tokio::test]
async fn t05_post_onboarding_rejects_complete_and_locked_rejects_probe() {
    let ws = TestWorkspace::new("t05_post_ob");
    let unlocked = ws.state().await;
    let err = complete_onboarding_inner(
        &unlocked,
        CompleteOnboardingPayload {
            setup_mode: "local_sqlite".into(),
            unlock_mode: UnlockMode::OsNative,
            master_passphrase: None,
            postgres_url: None,
            seed_demo_alerts: false,
            admin_settings_key_b64: None,
            initial_admin_password: None,
            initial_tier2_password: None,
            role_session_ttl_minutes: None,
            display_name: None,
            timezone: None,
            network: None,
            pam: None,
            integrations: vec![],
            ai_config: None,
            personal_overrides: Default::default(),
        },
    )
    .await
    .unwrap_err();
    assert!(err.contains("already been completed"));

    let locked =
        AppState::new_locked_for_test(ws.path_buf(), Arc::new(StaticOsAuthenticator::always_ok()))
            .await;
    let probe_err =
        probe_onboarding_database_inner(&locked, "postgres://localhost:5432/soclens".into())
            .await
            .unwrap_err();
    assert!(probe_err.contains("unlocked or in onboarding"));
}

#[tokio::test]
async fn t06_lock_workspace_scrubs_all_secrets_and_elevated_role() {
    let ws = TestWorkspace::new("t06_scrub");
    let state = ws.state().await;
    state.set_admin_settings_key_in_memory(Some(AdminSettingsKey::generate()));
    {
        let mut auth = state.auth.lock().unwrap();
        auth.settings_passphrase = Some(Zeroizing::new("secret-passphrase-123".into()));
    }
    state
        .update_snapshot(|snap| {
            snap.secrets
                .insert("splunk_token".into(), Zeroizing::new("tok-123".into()));
            snap.pam_secrets
                .insert("s1_api_token".into(), Zeroizing::new("pam-456".into()));
        })
        .unwrap();
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.elevated_role = Some(CallerRole::Admin);
        rbac.elevated_until = Some(Instant::now() + Duration::from_secs(300));
    }

    lock_workspace_inner(&state).await.unwrap();

    assert_eq!(state.auth.lock().unwrap().phase, AuthPhase::Locked);
    assert!(state.auth.lock().unwrap().settings_passphrase.is_none());
    assert!(state.vault_master_key.lock().unwrap().is_none());
    assert!(state.admin_key_clone().is_none());
    let snap = state.snapshot().unwrap();
    assert!(snap.secrets.is_empty());
    assert!(snap.pam_secrets.is_empty());
    assert!(snap.effective_secrets.is_empty());
    let rbac = state.rbac.lock().unwrap();
    assert!(rbac.elevated_role.is_none());
    assert!(rbac.elevated_until.is_none());
}

#[tokio::test]
async fn t07_solo_sqlite_resolves_admin_without_role_passwords() {
    let ws = TestWorkspace::new("t07_solo");
    let state = AppState::new_onboarding_for_test(
        ws.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
    )
    .await;
    let _bs = complete_onboarding_inner(
        &state,
        CompleteOnboardingPayload {
            setup_mode: "local_sqlite".into(),
            unlock_mode: UnlockMode::MasterPassphrase,
            master_passphrase: Some("strong-solo-passphrase-123".into()),
            postgres_url: None,
            seed_demo_alerts: false,
            admin_settings_key_b64: None,
            initial_admin_password: None,
            initial_tier2_password: None,
            role_session_ttl_minutes: None,
            display_name: None,
            timezone: None,
            network: None,
            pam: None,
            integrations: vec![],
            ai_config: None,
            personal_overrides: Default::default(),
        },
    )
    .await
    .unwrap();

    assert_eq!(resolve_caller_role(&state).unwrap(), CallerRole::Admin);
    let status = get_auth_status_inner(&state).await.unwrap();
    assert_eq!(status.phase, AuthPhase::Unlocked);
    assert_eq!(status.unlock_mode, UnlockMode::MasterPassphrase);
    assert_eq!(status.backend_kind, "sqlite");
}

#[tokio::test]
async fn t08_idle_auto_lock_enforced_and_zeroizes_workspace() {
    let ws = TestWorkspace::new("t08_idle");
    let state = ws.state().await;
    state
        .update_snapshot(|snap| {
            snap.settings
                .custom_fields
                .insert("idle_auto_lock_minutes".into(), "1".into());
            snap.secrets
                .insert("splunk_token".into(), Zeroizing::new("secret-val".into()));
        })
        .unwrap();
    {
        let mut auth = state.auth.lock().unwrap();
        auth.last_activity_at = Instant::now() - Duration::from_secs(65);
    }

    let err = require_unlocked(&state).unwrap_err();
    assert!(err.contains("inactivity"));
    assert_eq!(state.auth.lock().unwrap().phase, AuthPhase::Locked);
    assert!(state.snapshot().unwrap().secrets.is_empty());
    assert!(state.vault_master_key.lock().unwrap().is_none());
}

#[tokio::test]
async fn t09_drop_elevated_role_and_ttl_expiry_reset_elevated_pg_session() {
    let ws = TestWorkspace::new("t09_drop_pg");
    let state = ws.state().await;
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.elevated_role = Some(CallerRole::Tier2Analyst);
        rbac.elevated_until = Some(Instant::now() + Duration::from_secs(300));
        rbac.elevated_pg_session = true;
    }

    drop_elevated_role_inner(&state).await.unwrap();

    {
        let rbac = state.rbac.lock().unwrap();
        assert!(rbac.elevated_role.is_none());
        assert!(rbac.elevated_until.is_none());
        assert!(!rbac.elevated_pg_session);
    }

    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.elevated_role = Some(CallerRole::Tier2Analyst);
        rbac.elevated_until = Some(Instant::now() - Duration::from_secs(5));
        rbac.elevated_pg_session = true;
    }

    let _ = resolve_caller_role(&state).unwrap();
    let rbac = state.rbac.lock().unwrap();
    assert!(rbac.elevated_role.is_none());
    assert!(rbac.elevated_until.is_none());
    assert!(!rbac.elevated_pg_session);
}

#[test]
fn t10_auth_modules_stay_within_500_loc_discipline() {
    let auth_loc = include_str!("auth.rs").lines().count();
    let prefs_loc = include_str!("auth_preferences.rs").lines().count();
    assert!(
        auth_loc <= 500,
        "auth.rs must be <= 500 LOC, got {auth_loc}"
    );
    assert!(
        prefs_loc <= 500,
        "auth_preferences.rs must be <= 500 LOC, got {prefs_loc}"
    );
}

#[tokio::test]
async fn t11_locked_workspace_rejects_reads_rehydrate_and_connector_saves() {
    let ws = TestWorkspace::new("t11_locked_reads_saves");
    let state =
        AppState::new_locked_for_test(ws.path_buf(), Arc::new(StaticOsAuthenticator::always_ok()))
            .await;

    assert!(get_bootstrap_state_inner(&state)
        .await
        .unwrap_err()
        .contains("locked"));
    assert!(get_structured_settings_inner_check(&state).await);
    assert!(list_admin_controlled_settings_inner(&state, None)
        .await
        .unwrap_err()
        .contains("locked"));
    assert!(rehydrate_settings_inner(&state, None)
        .await
        .unwrap_err()
        .contains("locked"));
    assert!(
        save_grafana_instances_inner(&state, "default".into(), vec![], None, false)
            .await
            .unwrap_err()
            .contains("locked")
    );
}

async fn get_structured_settings_inner_check(state: &AppState) -> bool {
    crate::commands::settings_store::get_structured_settings_inner(state, None)
        .await
        .unwrap_err()
        .contains("locked")
}

#[tokio::test]
async fn t12_perform_lock_workspace_sync_scrubs_settings_store_and_snapshot() {
    let ws = TestWorkspace::new("t12_lock_scrub");
    let state = ws.state().await;
    {
        let mut store = state.settings_store.lock().unwrap();
        store.active_profile = "prod".to_string();
        let mut prof = std::collections::HashMap::new();
        prof.insert(
            "db_dsn".to_string(),
            "postgres://socuser:supersecret@db.example.com/soclens".to_string(),
        );
        store.profiles.insert("prod".to_string(), prof);
    }
    state
        .update_snapshot(|snap| {
            snap.settings.custom_fields.insert(
                "splunk_base_url".into(),
                "https://splunk.example.com".into(),
            );
            snap.db_admin_rows.push(
                soclens_storage::admin_settings_repo::AdminControlledSettingRow {
                    profile_name: "prod".into(),
                    key: "splunk_base_url".into(),
                    value_text: "https://splunk.example.com".into(),
                    category: "connectors".into(),
                    is_sensitive: false,
                    locked_for_analysts: true,
                    updated_by: "admin".into(),
                    updated_at: 1_700_000_000.0,
                },
            );
        })
        .unwrap();

    perform_lock_workspace_sync(&state);

    assert_eq!(state.auth.lock().unwrap().phase, AuthPhase::Locked);
    {
        let store = state.settings_store.lock().unwrap();
        assert_eq!(store.active_profile, "default");
        assert_eq!(store.profiles.len(), 1);
        assert!(store.profiles.get("default").is_some_and(|m| m.is_empty()));
    }
    let snap = state.snapshot().unwrap();
    assert!(snap.settings.custom_fields.is_empty());
    assert!(snap.db_admin_rows.is_empty());
}

#[tokio::test]
async fn t13_update_auth_preferences_rate_limits_wrong_current_passphrase() {
    let ws = TestWorkspace::new("t13_auth_prefs_rl");
    let state = ws.state().await;
    {
        let mut auth = state.auth.lock().unwrap();
        auth.unlock_mode = UnlockMode::MasterPassphrase;
        auth.settings_passphrase = Some(Zeroizing::new("correct-master-passphrase-99".into()));
    }

    for attempt in 1..=5 {
        let err = update_auth_preferences_inner(
            &state,
            UpdateAuthPreferencesPayload {
                unlock_mode: UnlockMode::MasterPassphrase,
                current_passphrase: Some("wrong-passphrase".into()),
                new_master_passphrase: Some("new-master-passphrase-123".into()),
            },
        )
        .await
        .unwrap_err();
        if attempt == 5 {
            assert!(
                err.contains("locked out"),
                "expected lockout on 5th attempt, got: {err}"
            );
        } else {
            assert!(err.contains("incorrect"));
        }
    }

    let blocked = update_auth_preferences_inner(
        &state,
        UpdateAuthPreferencesPayload {
            unlock_mode: UnlockMode::MasterPassphrase,
            current_passphrase: Some("correct-master-passphrase-99".into()),
            new_master_passphrase: Some("new-master-passphrase-123".into()),
        },
    )
    .await
    .unwrap_err();
    assert!(blocked.contains("Too many failed passphrase attempts"));
}

#[tokio::test]
async fn t12_shared_pg_enabled_role_passwords_cap_db_admin_to_tier1_until_elevated_and_relock_on_drop(
) {
    use crate::commands::rbac::{require_admin, resolve_caller_role, CallerRole};
    use crate::commands::role_elevation::{
        configure_role_password_inner, drop_elevated_role_inner, elevate_session_role_inner,
        get_role_elevation_status_inner, sync_role_policy_flags_into_rbac,
    };

    let ws = TestWorkspace::new("t12_shared_pg_role_gate");
    let state = ws.state().await;

    configure_role_password_inner(&state, "tier2".into(), "password1234".into(), Some(60))
        .await
        .expect("configure tier2 password");
    configure_role_password_inner(&state, "admin".into(), "password1234".into(), Some(30))
        .await
        .expect("configure admin password");

    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.shared_db_mode = true;
        rbac.db_session_user = Some("soclens_pg_admin".into());
        rbac.db_role_is_admin = true;
        rbac.db_role_is_tier2 = true;
        rbac.elevated_role = None;
        rbac.elevated_until = None;
    }
    sync_role_policy_flags_into_rbac(&state.rbac, &state.pool()).await;

    assert_eq!(resolve_caller_role(&state).unwrap(), CallerRole::Analyst);
    assert!(require_admin(&state, "test_admin_gate").await.is_err());
    let status_before = get_role_elevation_status_inner(&state).await.unwrap();
    assert_eq!(status_before.base_role, "analyst");
    assert_eq!(status_before.effective_role, "analyst");
    assert!(status_before.elevated_until_epoch_ms.is_none());

    let t2_status =
        elevate_session_role_inner(&state, "tier2".into(), "password1234".into(), None, None)
            .await
            .expect("elevate tier2");
    assert_eq!(t2_status.effective_role, "tier2_analyst");
    assert_eq!(
        resolve_caller_role(&state).unwrap(),
        CallerRole::Tier2Analyst
    );

    let adm_status =
        elevate_session_role_inner(&state, "admin".into(), "password1234".into(), None, None)
            .await
            .expect("elevate admin");
    assert_eq!(adm_status.effective_role, "admin");
    assert!(adm_status.elevated_until_epoch_ms.is_some());
    assert_eq!(resolve_caller_role(&state).unwrap(), CallerRole::Admin);
    assert!(require_admin(&state, "test_admin_gate").await.is_ok());

    let dropped = drop_elevated_role_inner(&state).await.expect("drop role");
    assert_eq!(dropped.effective_role, "analyst");
    assert!(dropped.elevated_until_epoch_ms.is_none());
    assert_eq!(resolve_caller_role(&state).unwrap(), CallerRole::Analyst);
    assert!(require_admin(&state, "test_admin_gate").await.is_err());
}
