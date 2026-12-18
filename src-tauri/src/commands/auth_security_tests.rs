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
    fn random_test_password() -> String {
        uuid::Uuid::new_v4().simple().to_string()
    }

    let locked_tier2_pw = random_test_password();
    let locked_elevate_pw = random_test_password();
    assert!(
        configure_role_password_inner(&state, "tier2".into(), locked_tier2_pw, Some(30))
            .await
            .unwrap_err()
            .contains("locked")
    );
    assert!(
        elevate_session_role_inner(&state, "tier2".into(), locked_elevate_pw, None, None)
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
    let valid_pw = uuid::Uuid::new_v4().simple().to_string();
    let mut wrong_pw = uuid::Uuid::new_v4().simple().to_string();
    while wrong_pw == valid_pw {
        wrong_pw = uuid::Uuid::new_v4().simple().to_string();
    }
    configure_role_password_inner(&state, "tier2".to_string(), valid_pw.clone(), Some(30))
        .await
        .unwrap();

    for attempt in 1..=5 {
        let err =
            elevate_session_role_inner(&state, "tier2".to_string(), wrong_pw.clone(), None, None)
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

    let locked_err = elevate_session_role_inner(&state, "tier2".to_string(), valid_pw, None, None)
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
            allow_insecure_certs: false,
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
            allow_insecure_certs: false,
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
        probe_onboarding_database_inner(&locked, "postgres://localhost:5432/soclens".into(), None)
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
    let bs = complete_onboarding_inner(
        &state,
        CompleteOnboardingPayload {
            setup_mode: "local_sqlite".into(),
            unlock_mode: UnlockMode::MasterPassphrase,
            master_passphrase: Some("strong-solo-passphrase-123".into()),
            postgres_url: None,
            seed_demo_alerts: false,
            allow_insecure_certs: true,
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
    assert!(bs.settings.allow_insecure_certs);
    assert!(!bs.settings.effective_verify_ssl());
    {
        let store = state.settings_store.lock().unwrap();
        let active = store.profiles.get(&store.active_profile).unwrap();
        assert_eq!(
            active.get("allow_insecure_certs").map(String::as_str),
            Some("true")
        );
    }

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
    let tier2_pw = uuid::Uuid::new_v4().simple().to_string();
    let admin_pw = uuid::Uuid::new_v4().simple().to_string();

    configure_role_password_inner(&state, "tier2".into(), tier2_pw.clone(), Some(60))
        .await
        .expect("configure tier2 password");
    configure_role_password_inner(&state, "admin".into(), admin_pw.clone(), Some(30))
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

    let t2_status = elevate_session_role_inner(&state, "tier2".into(), tier2_pw, None, None)
        .await
        .expect("elevate tier2");
    assert_eq!(t2_status.effective_role, "tier2_analyst");
    assert_eq!(
        resolve_caller_role(&state).unwrap(),
        CallerRole::Tier2Analyst
    );

    let adm_status = elevate_session_role_inner(&state, "admin".into(), admin_pw, None, None)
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

#[tokio::test]
async fn t15_team_join_reconciles_allow_insecure_certs_to_locked_false_policy() {
    use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
    use crate::commands::onboarding::reconcile_team_join_allow_insecure_certs;
    use crate::hydration::rehydrate_state_from_storage;
    use soclens_secrets::settings_store::{
        default_local_keyfile_path, load_settings_from_path_async,
    };

    let ws = TestWorkspace::new("t15_team_join_tls");
    let state = ws.state().await;

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "allow_insecure_certs".into(),
        "false".into(),
        Some("network".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();

    {
        let mut st = state.settings_store.lock().unwrap();
        st.profiles
            .entry("default".into())
            .or_default()
            .insert("allow_insecure_certs".into(), "true".into());
    }
    let storage = state.storage();
    rehydrate_state_from_storage(&state, &storage, Some("default"), false)
        .await
        .unwrap();
    assert!(!state.snapshot().unwrap().settings.allow_insecure_certs);

    let pass = Zeroizing::new("strong-team-join-pass-123".to_string());
    reconcile_team_join_allow_insecure_certs(&state, Some(&pass), state.current_auth_epoch())
        .await
        .unwrap();

    {
        let st = state.settings_store.lock().unwrap();
        let active = st.profiles.get("default").unwrap();
        assert_eq!(
            active.get("allow_insecure_certs").map(String::as_str),
            Some("false")
        );
    }
    let (loaded_store, _) = load_settings_from_path_async(
        std::path::PathBuf::from(&state.settings_path),
        default_local_keyfile_path(),
        Some(pass),
    )
    .await
    .unwrap();
    assert_eq!(
        loaded_store
            .profiles
            .get("default")
            .and_then(|m| m.get("allow_insecure_certs"))
            .map(String::as_str),
        Some("false")
    );
}

#[tokio::test]
async fn t16_unlock_workspace_reconciles_stale_local_allow_insecure_certs_to_locked_false() {
    use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
    use crate::commands::auth::unlock_workspace_inner;
    use soclens_secrets::save_settings_with_passphrase_async;
    use soclens_secrets::settings_store::{
        default_local_keyfile_path, load_settings_from_path_async, SettingsStore,
    };

    let ws = TestWorkspace::new("t16_unlock_tls");
    let pass = Zeroizing::new("strong-unlock-reconcile-123".to_string());
    let ob_state = AppState::new_onboarding_for_test(
        ws.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
    )
    .await;
    complete_onboarding_inner(
        &ob_state,
        CompleteOnboardingPayload {
            setup_mode: "local_sqlite".into(),
            unlock_mode: UnlockMode::MasterPassphrase,
            master_passphrase: Some(pass.as_str().to_string()),
            postgres_url: None,
            seed_demo_alerts: false,
            allow_insecure_certs: false,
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
            personal_overrides: std::collections::HashMap::new(),
        },
    )
    .await
    .unwrap();

    upsert_admin_controlled_setting_inner(
        &ob_state,
        Some("default".into()),
        "allow_insecure_certs".into(),
        "false".into(),
        Some("network".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();

    let mut stale_store = SettingsStore::default();
    stale_store
        .profiles
        .entry("default".into())
        .or_default()
        .insert("allow_insecure_certs".into(), "true".into());
    save_settings_with_passphrase_async(
        stale_store,
        std::path::PathBuf::from(&ob_state.settings_path),
        pass.clone(),
    )
    .await
    .unwrap();
    drop(ob_state);

    let locked =
        AppState::new_locked_for_test(ws.path_buf(), Arc::new(StaticOsAuthenticator::always_ok()))
            .await;
    let bs = unlock_workspace_inner(&locked, Some(pass.as_str().to_string()))
        .await
        .unwrap();
    assert!(!bs.settings.allow_insecure_certs);
    assert!(bs.settings.effective_verify_ssl());

    let (reloaded, _) = load_settings_from_path_async(
        std::path::PathBuf::from(&locked.settings_path),
        default_local_keyfile_path(),
        Some(pass),
    )
    .await
    .unwrap();
    assert_eq!(
        reloaded
            .profiles
            .get("default")
            .and_then(|m| m.get("allow_insecure_certs"))
            .map(String::as_str),
        Some("false")
    );
}

#[tokio::test]
async fn t17_unlock_workspace_reconciles_stale_verify_ssl_false_and_prunes_key() {
    use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
    use crate::commands::auth::unlock_workspace_inner;
    use soclens_secrets::save_settings_with_passphrase_async;
    use soclens_secrets::settings_store::{
        default_local_keyfile_path, load_settings_from_path_async, SettingsStore,
    };

    let ws = TestWorkspace::new("t17_unlock_verify_ssl");
    let pass = Zeroizing::new("strong-unlock-verify-ssl-123".to_string());
    let ob_state = AppState::new_onboarding_for_test(
        ws.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
    )
    .await;
    complete_onboarding_inner(
        &ob_state,
        CompleteOnboardingPayload {
            setup_mode: "local_sqlite".into(),
            unlock_mode: UnlockMode::MasterPassphrase,
            master_passphrase: Some(pass.as_str().to_string()),
            postgres_url: None,
            seed_demo_alerts: false,
            allow_insecure_certs: false,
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
            personal_overrides: std::collections::HashMap::new(),
        },
    )
    .await
    .unwrap();

    upsert_admin_controlled_setting_inner(
        &ob_state,
        Some("default".into()),
        "allow_insecure_certs".into(),
        "false".into(),
        Some("network".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();

    let mut stale_store = SettingsStore::default();
    stale_store
        .profiles
        .entry("default".into())
        .or_default()
        .insert("verify_ssl".into(), "false".into());
    save_settings_with_passphrase_async(
        stale_store,
        std::path::PathBuf::from(&ob_state.settings_path),
        pass.clone(),
    )
    .await
    .unwrap();
    drop(ob_state);

    let locked =
        AppState::new_locked_for_test(ws.path_buf(), Arc::new(StaticOsAuthenticator::always_ok()))
            .await;
    let bs = unlock_workspace_inner(&locked, Some(pass.as_str().to_string()))
        .await
        .unwrap();
    assert!(!bs.settings.allow_insecure_certs);
    assert!(bs.settings.effective_verify_ssl());

    let (reloaded, _) = load_settings_from_path_async(
        std::path::PathBuf::from(&locked.settings_path),
        default_local_keyfile_path(),
        Some(pass),
    )
    .await
    .unwrap();
    let prof = reloaded.profiles.get("default").unwrap();
    assert!(!crate::state_persistence::resolve_allow_insecure_certs_from_profile(prof));
    assert_eq!(
        prof.get("allow_insecure_certs").map(String::as_str),
        Some("false")
    );
    assert!(!prof.contains_key("verify_ssl"));
}

#[tokio::test]
async fn t18_unlocked_non_admin_cannot_probe_onboarding_db_with_allow_insecure_certs() {
    let ws = TestWorkspace::new("t18_probe_rbac");
    let state = ws.state().await;
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let err = probe_onboarding_database_inner(
        &state,
        "postgres://u:p@db.example:5432/soclens?sslmode=require".into(),
        Some(true),
    )
    .await
    .unwrap_err();
    assert!(err.contains("Permission denied"), "got: {err}");

    let logs = soclens_storage::audit_repo::list_audit_logs(&state.pool(), 20)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "probe_onboarding_database" && l.status == "denied"));
}

#[tokio::test]
async fn t19_sqlite_onboarding_and_unlock_preserve_events_tx_for_multi_turn_chat_sync() {
    use crate::commands::chat_core::{create_channel_inner, send_chat_message_inner};

    let ws = TestWorkspace::new("t19_sqlite_events_tx_sync");
    let pass = "CorrectHorseBatteryStaple-2026-Sync!";

    let ob_state = AppState::new_onboarding_for_test(
        ws.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
    )
    .await;
    // Subscribe BEFORE onboarding swaps storage, matching src-tauri/src/lib.rs boot listener.
    let mut boot_rx = ob_state.events_tx.subscribe();

    complete_onboarding_inner(
        &ob_state,
        CompleteOnboardingPayload {
            setup_mode: "local_sqlite".into(),
            unlock_mode: UnlockMode::MasterPassphrase,
            master_passphrase: Some(pass.to_string()),
            postgres_url: None,
            seed_demo_alerts: false,
            allow_insecure_certs: false,
            admin_settings_key_b64: None,
            initial_admin_password: None,
            initial_tier2_password: None,
            role_session_ttl_minutes: None,
            display_name: Some("sqlite.analyst".into()),
            timezone: Some("UTC".into()),
            network: None,
            pam: None,
            integrations: vec![],
            ai_config: None,
            personal_overrides: std::collections::HashMap::new(),
        },
    )
    .await
    .expect("sqlite onboarding should succeed");

    let ch = create_channel_inner(
        &ob_state,
        "New Chat".into(),
        "hunt_channel".into(),
        String::new(),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("create_channel_inner should succeed");

    // Drain any prior events, then verify BOTH turn 1 and turn 2 emit chat_message_created on boot_rx.
    while boot_rx.try_recv().is_ok() {}
    send_chat_message_inner(
        &ob_state,
        "channel".into(),
        ch.id.clone(),
        "default".into(),
        "First message on sqlite".into(),
        String::new(),
        String::new(),
        None,
        None,
        None,
        Some(false),
    )
    .await
    .expect("turn 1 should succeed");

    let mut turn1_created = 0usize;
    while let Ok(evt) = boot_rx.try_recv() {
        if evt.event_type == "chat_message_created" && evt.scope_id == ch.id {
            turn1_created += 1;
        }
    }
    assert_eq!(
        turn1_created, 2,
        "SQLite post-onboarding turn 1 must emit chat_message_created for both user and assistant messages"
    );

    send_chat_message_inner(
        &ob_state,
        "channel".into(),
        ch.id.clone(),
        "default".into(),
        "Second message on sqlite".into(),
        String::new(),
        String::new(),
        None,
        None,
        None,
        Some(false),
    )
    .await
    .expect("turn 2 should succeed");

    let mut turn2_created = 0usize;
    while let Ok(evt) = boot_rx.try_recv() {
        if evt.event_type == "chat_message_created" && evt.scope_id == ch.id {
            turn2_created += 1;
        }
    }
    assert_eq!(
        turn2_created, 2,
        "SQLite post-onboarding turn 2 must emit chat_message_created for both user and assistant messages"
    );
    drop(ob_state);

    // Cold-boot locked AppState -> subscribe BEFORE unlock -> unlock SQLite -> send turn 3.
    let locked =
        AppState::new_locked_for_test(ws.path_buf(), Arc::new(StaticOsAuthenticator::always_ok()))
            .await;
    let mut cold_boot_rx = locked.events_tx.subscribe();
    unlock_workspace_inner(&locked, Some(pass.to_string()))
        .await
        .expect("sqlite unlock should succeed");
    while cold_boot_rx.try_recv().is_ok() {}

    send_chat_message_inner(
        &locked,
        "channel".into(),
        ch.id.clone(),
        "default".into(),
        "Third message after cold-boot sqlite unlock".into(),
        String::new(),
        String::new(),
        None,
        None,
        None,
        Some(false),
    )
    .await
    .expect("turn 3 should succeed");

    let mut turn3_created = 0usize;
    while let Ok(evt) = cold_boot_rx.try_recv() {
        if evt.event_type == "chat_message_created" && evt.scope_id == ch.id {
            turn3_created += 1;
        }
    }
    assert_eq!(
        turn3_created, 2,
        "SQLite cold-boot unlock turn 3 must emit chat_message_created on boot events_tx"
    );
}

#[tokio::test]
async fn t20_lock_cancels_active_chat_runs_and_blocks_locked_sync_or_stale_epoch_revert() {
    use crate::commands::role_elevation::is_lock_revert_epoch_valid;
    use crate::should_emit_workspace_sync_event;
    use soclens_ai::orchestrator::ActiveRunInfo;

    let ws = TestWorkspace::new("t20_lock_epoch_and_sync_gate");
    let state = ws.state().await;
    assert!(should_emit_workspace_sync_event(&state));

    let run_tok = state.kill_switch.register_run(ActiveRunInfo {
        run_id: "run_lock_test_1".into(),
        scope_type: "channel".into(),
        scope_id: "ch_general_hunt".into(),
        sub_id: "default".into(),
        analyst: "alice".into(),
    });
    assert!(!run_tok.is_cancelled());

    let pre_lock_epoch = state.auth_epoch.load(std::sync::atomic::Ordering::SeqCst);
    perform_lock_workspace_sync(&state);

    // 1. Active dual-chat runs must be cancelled immediately upon lock (without permanently engaging kill switch).
    assert!(run_tok.is_cancelled());
    assert!(!state.kill_switch.is_engaged());

    // 2. Workspace sync events must be suppressed while locked.
    assert!(!should_emit_workspace_sync_event(&state));

    // 3. Stale epoch from before lock (or after a subsequent unlock) must fail lock-revert validation.
    let locked_epoch = state.auth_epoch.load(std::sync::atomic::Ordering::SeqCst);
    assert!(locked_epoch > pre_lock_epoch);
    assert!(!is_lock_revert_epoch_valid(
        &state.auth,
        &state.auth_epoch,
        pre_lock_epoch
    ));
    assert!(is_lock_revert_epoch_valid(
        &state.auth,
        &state.auth_epoch,
        locked_epoch
    ));

    state.auth.lock().unwrap().phase = AuthPhase::Unlocked;
    assert!(!is_lock_revert_epoch_valid(
        &state.auth,
        &state.auth_epoch,
        locked_epoch
    ));
}

#[tokio::test]
async fn t21_unlock_blocks_and_preserves_settings_load_error_when_settings_missing() {
    let ws = TestWorkspace::new("t21_unlock_blocks_missing_settings_err");
    let state =
        AppState::new_locked_for_test(ws.path_buf(), Arc::new(StaticOsAuthenticator::always_ok()))
            .await;
    let settings_path = std::path::PathBuf::from(&state.settings_path);
    assert!(
        !settings_path.exists(),
        "test workspace must start without settings.json"
    );

    let msg = "Failed to migrate settings: access denied";
    *state.settings_load_error.lock().unwrap() = Some(msg.to_string());

    let err = unlock_workspace_inner(&state, None).await.expect_err(
        "unlock must fail closed when settings_load_error is set and settings.json is missing",
    );
    assert!(
        err.contains(msg),
        "expected error containing '{msg}', got: {err}"
    );
    assert_eq!(
        state.settings_load_error.lock().unwrap().as_deref(),
        Some(msg),
        "settings_load_error must not be wiped on blocked unlock"
    );

    let status = get_auth_status_inner(&state).await.unwrap();
    assert_eq!(status.phase, AuthPhase::Locked);
    assert_eq!(status.settings_load_error.as_deref(), Some(msg));

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(ws.path_buf().join("missing_target.json"), &settings_path)
            .unwrap();
        let sym_err = unlock_workspace_inner(&state, None)
            .await
            .expect_err("unlock must treat dangling symlink settings.json as missing");
        assert!(sym_err.contains(msg), "got: {sym_err}");
        assert_eq!(
            state.settings_load_error.lock().unwrap().as_deref(),
            Some(msg)
        );
        std::fs::remove_file(&settings_path).unwrap();
    }

    state.auth.lock().unwrap().unlock_mode = UnlockMode::MasterPassphrase;
    let pass_err = unlock_workspace_inner(&state, Some("unused-passphrase-123".into()))
        .await
        .expect_err("passphrase unlock must also fail closed when settings.json is missing");
    assert!(pass_err.contains(msg), "got: {pass_err}");
    assert_eq!(
        state.settings_load_error.lock().unwrap().as_deref(),
        Some(msg)
    );
    assert_eq!(state.auth.lock().unwrap().phase, AuthPhase::Locked);
}

#[tokio::test]
async fn t22_unlock_clears_settings_load_error_once_regular_settings_file_recovers() {
    use soclens_secrets::save_settings_with_passphrase_async;
    use soclens_secrets::settings_store::SettingsStore;

    let ws = TestWorkspace::new("t22_unlock_recovers_regular_settings");
    let state =
        AppState::new_locked_for_test(ws.path_buf(), Arc::new(StaticOsAuthenticator::always_ok()))
            .await;
    let settings_path = std::path::PathBuf::from(&state.settings_path);
    let pass = Zeroizing::new("recovery-master-passphrase-123".to_string());
    let mut store = SettingsStore::default();
    store.profiles.entry("default".into()).or_default().insert(
        "splunk_base_url".into(),
        "https://splunk.example.com".into(),
    );
    save_settings_with_passphrase_async(store, settings_path, pass.clone())
        .await
        .unwrap();

    *state.settings_load_error.lock().unwrap() =
        Some("Failed to migrate settings: access denied".to_string());

    unlock_workspace_inner(&state, Some(pass.as_str().to_string()))
        .await
        .expect("unlock should succeed once a regular settings.json exists and loads");
    assert!(state.settings_load_error.lock().unwrap().is_none());
    let status = get_auth_status_inner(&state).await.unwrap();
    assert_eq!(status.phase, AuthPhase::Unlocked);
    assert_eq!(status.settings_load_error, None);
}
