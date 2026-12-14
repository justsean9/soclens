//! Negative regression tests for vault unlock integrity, alias hydration,
//! concurrent mutex lock-order safety, and defense-in-depth RBAC boundaries.

use crate::commands::admin_settings::{
    rehydrate_settings_inner, upsert_admin_controlled_setting_inner,
};
use crate::commands::rbac::{is_caller_admin, CallerRole};
use crate::commands::settings_db::{
    configure_database_backend_inner, test_database_connection_with_state,
};
use crate::commands::settings_store::{
    get_structured_settings_inner, save_structured_settings_inner, switch_or_create_profile_inner,
};
use crate::commands::{get_bootstrap_state_inner, save_settings_inner, SaveSettingsPayload};
use crate::state::AppState;
use soclens_secrets::local_vault::load_encrypted_secrets;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "soclens_vault_alias_{prefix}_{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn clear_rbac_overrides(state: &AppState) {
    let mut rbac = state.rbac.lock().unwrap();
    rbac.admin_analysts.clear();
    rbac.role_override = None;
}

fn base_payload(
    state: &AppState,
    secrets: Option<HashMap<String, String>>,
    pass: Option<String>,
) -> SaveSettingsPayload {
    SaveSettingsPayload {
        settings: state.snapshot().unwrap().settings.clone(),
        policy: state.snapshot().unwrap().policy.clone(),
        preferences: state.snapshot().unwrap().preferences.clone(),
        branding: state.snapshot().unwrap().branding.clone(),
        secrets,
        vault_passphrase: pass,
    }
}

#[tokio::test]
async fn medium2_wrong_passphrase_save_settings_fails_closed_without_wiping_vault() {
    let dir = TempDir::new("med2_wrong_pass");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    clear_rbac_overrides(&state);
    *state.vault_master_key.lock().unwrap() = None;

    save_settings_inner(
        &state,
        base_payload(
            &state,
            Some(HashMap::from([
                ("virustotal_api_key".into(), "vt-secret-1".into()),
                ("abuseipdb_api_key".into(), "abuse-secret-1".into()),
            ])),
            Some("correct-pass-1".into()),
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        state
            .vault_master_key
            .lock()
            .unwrap()
            .as_deref()
            .map(|z| z.as_str()),
        Some("correct-pass-1")
    );

    let mut wrong_payload = base_payload(
        &state,
        Some(HashMap::from([(
            "urlscan_api_key".into(),
            "new-key-should-not-write".into(),
        )])),
        Some("wrong-pass-2".into()),
    );
    wrong_payload.settings.splunk_base_url = "https://should-not-commit.example.test:8089".into();
    let err = save_settings_inner(&state, wrong_payload)
        .await
        .expect_err("wrong passphrase must fail closed when vault.enc.json exists");
    assert!(err.contains("unlock existing vault"), "unexpected: {err}");

    // Cached master key and runtime settings remain untouched.
    assert_eq!(
        state
            .vault_master_key
            .lock()
            .unwrap()
            .as_deref()
            .map(|z| z.as_str()),
        Some("correct-pass-1")
    );
    assert!(state
        .snapshot()
        .unwrap()
        .settings
        .splunk_base_url
        .is_empty());

    // Original secrets remain intact on disk under the real passphrase.
    let intact = load_encrypted_secrets(
        &dir.path().join("vault.enc.json"),
        "correct-pass-1",
        "ws_default",
    )
    .unwrap();
    assert_eq!(
        intact.get("virustotal_api_key").map(String::as_str),
        Some("vt-secret-1")
    );
    assert_eq!(
        intact.get("abuseipdb_api_key").map(String::as_str),
        Some("abuse-secret-1")
    );
    assert!(!intact.contains_key("urlscan_api_key"));
}

#[tokio::test]
async fn medium3_llm_api_key_and_alias_rows_hydrate_across_vault_db_and_settings() {
    let dir = TempDir::new("med3_aliases");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    clear_rbac_overrides(&state);

    // 1. Save llm_api_key (alternate alias) into vault.enc.json, then rehydrate and save structured.
    save_settings_inner(
        &state,
        base_payload(
            &state,
            Some(HashMap::from([(
                "llm_api_key".into(),
                "vault-llm-key".into(),
            )])),
            None,
        ),
    )
    .await
    .unwrap();

    let bs_rehyd = rehydrate_settings_inner(&state, None).await.unwrap();
    assert!(bs_rehyd
        .configured_secrets
        .iter()
        .any(|k| k == "rf_llm_api_key"));
    let sec_after_rehyd = state.effective_secrets_snapshot().unwrap();
    assert_eq!(
        sec_after_rehyd.get("rf_llm_api_key").map(String::as_str),
        Some("vault-llm-key")
    );
    assert_eq!(
        sec_after_rehyd.get("llm_api_key").map(String::as_str),
        Some("vault-llm-key")
    );
    assert_eq!(
        state
            .effective_secret_sources_snapshot()
            .unwrap()
            .get("rf_llm_api_key")
            .map(String::as_str),
        Some("vault")
    );

    // 2. Also hydrate aliases stored under rf_token (settings_file) and s1_token (db_admin).
    {
        let mut store = state.settings_store.lock().unwrap();
        store
            .profiles
            .entry("default".into())
            .or_default()
            .insert("rf_token".into(), "local-rf-alias".into());
    }
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "s1_token".into(),
        "db-s1-alias".into(),
        None,
        Some(true),
        Some(true),
    )
    .await
    .unwrap();

    let bs_saved = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("soclens_timezone".into(), "UTC".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();
    assert!(bs_saved
        .configured_secrets
        .iter()
        .any(|k| k == "rf_llm_api_key"));
    let structured = get_structured_settings_inner(&state, Some("default".into()))
        .await
        .unwrap();
    let llm_item = structured
        .settings
        .iter()
        .find(|s| s.key == "rf_llm_api_key")
        .unwrap();
    let s1_item = structured
        .settings
        .iter()
        .find(|s| s.key == "s1_api_token")
        .unwrap();
    let rf_item = structured
        .settings
        .iter()
        .find(|s| s.key == "rf_api_token")
        .unwrap();
    assert!(llm_item.configured && llm_item.source == "vault");
    assert!(s1_item.configured && s1_item.locked && s1_item.source == "db_admin");
    assert!(rf_item.configured && rf_item.source == "settings_file");
}

#[tokio::test]
async fn low1_to_low6_defense_in_depth_regressions() {
    let dir = TempDir::new("low_1_6");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    clear_rbac_overrides(&state);

    // LOW-6: Unlocked pam:// row overridden by personal save_settings scrubs stale pam_secrets.
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "jira_api_token".into(),
        "pam:///soclens/secrets#jira_api_token".into(),
        None,
        Some(true),
        Some(false),
    )
    .await
    .unwrap();
    state
        .apply_pam_secrets_in_memory(HashMap::from([(
            "jira_api_token".into(),
            "stale-pam-jira".into(),
        )]))
        .unwrap();
    save_settings_inner(
        &state,
        base_payload(
            &state,
            Some(HashMap::from([(
                "jira_api_token".into(),
                "personal-jira-override".into(),
            )])),
            None,
        ),
    )
    .await
    .unwrap();
    assert!(state.snapshot().unwrap().pam_secrets.is_empty());
    assert_eq!(
        state
            .effective_secrets_snapshot()
            .unwrap()
            .get("jira_api_token")
            .map(String::as_str),
        Some("personal-jira-override")
    );

    // LOW-4: Non-active profile view does not inherit active profile's pam_secrets/db_admin secrets.
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_token".into(),
        "active-only-splunk".into(),
        None,
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    state
        .apply_pam_secrets_in_memory(HashMap::from([(
            "okta_api_token".into(),
            "active-pam-okta".into(),
        )]))
        .unwrap();
    let active_view = get_structured_settings_inner(&state, Some("default".into()))
        .await
        .unwrap();
    let active_okta = active_view
        .settings
        .iter()
        .find(|s| s.key == "okta_api_token")
        .unwrap();
    assert!(active_okta.configured && active_okta.source == "pam");

    let other_view = get_structured_settings_inner(&state, Some("other_profile".into()))
        .await
        .unwrap();
    let okta_item = other_view
        .settings
        .iter()
        .find(|s| s.key == "okta_api_token")
        .unwrap();
    assert!(!okta_item.configured && okta_item.source == "unset");

    // LOW-3: Masked placeholder rejected by configure_database_backend.
    let err_mask = configure_database_backend_inner(&state, Some("********".into()), false)
        .await
        .expect_err("masked placeholder must not silently wipe postgres to sqlite");
    assert!(
        err_mask.contains("valid PostgreSQL"),
        "unexpected: {err_mask}"
    );

    // LOW-1 & LOW-2: Non-admin blocked from test_database_connection and save_structured with privileged vault key.
    save_settings_inner(
        &state,
        base_payload(
            &state,
            Some(HashMap::from([(
                "db_password".into(),
                "admin-db-pass".into(),
            )])),
            None,
        ),
    )
    .await
    .unwrap();
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    let db_res = test_database_connection_with_state(
        &state,
        Some("postgres://u:p@db.example.com:5432/soclens".into()),
        Some("postgres".into()),
    )
    .await
    .unwrap();
    assert_eq!(db_res["ok"], serde_json::json!(false));
    assert!(save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("soclens_timezone".into(), "UTC".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));
    assert!(
        switch_or_create_profile_inner(&state, "default".into(), false)
            .await
            .unwrap_err()
            .contains("Permission denied")
    );

    // LOW-5: shared_db_mode with db_session_user=None never falls back to OS identity allowlist.
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.role_override = None;
        rbac.shared_db_mode = true;
        rbac.db_session_user = None;
        rbac.db_role_is_admin = false;
        let os_id = rbac.os_identity.analyst_id.to_ascii_lowercase();
        rbac.admin_analysts.insert(os_id);
    }
    assert!(!is_caller_admin(&state).unwrap());

    // LOW-3b: Poisoned settings mutex in configure_database_backend fails closed before writing db_backend.json.
    let dir2 = TempDir::new("low3_poison");
    let state2 = AppState::new_for_test(dir2.path().to_path_buf()).await;
    clear_rbac_overrides(&state2);
    let set_arc = state2.runtime_snapshot.clone();
    let _ = std::thread::spawn(move || {
        let _g = set_arc.write().unwrap();
        panic!("intentional settings poison");
    })
    .join();
    assert!(configure_database_backend_inner(&state2, None, false)
        .await
        .is_err());
    assert!(!dir2.path().join("db_backend.json").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn medium1_concurrent_save_and_snapshots_no_deadlock() {
    let dir = TempDir::new("med1_concurrent");
    let state = std::sync::Arc::new(AppState::new_for_test(dir.path().to_path_buf()).await);
    clear_rbac_overrides(&state);

    let fut = async {
        for _ in 0..8 {
            let s1 = state.clone();
            let s2 = state.clone();
            let s3 = state.clone();
            let s4 = state.clone();
            let payload = base_payload(&s1, None, None);
            let h1 = tokio::spawn(async move { save_settings_inner(&s1, payload).await });
            let h2 = tokio::spawn(async move { get_bootstrap_state_inner(&s2).await });
            let h3 = tokio::spawn(async move { get_structured_settings_inner(&s3, None).await });
            let h4 = tokio::spawn(async move {
                let _ = s4.apply_pam_secrets_in_memory(HashMap::from([(
                    "splunk_token".into(),
                    "pam-tok".into(),
                )]));
                let _ = s4.effective_secret_sources_snapshot();
                let _ = s4.effective_secrets_snapshot();
                Ok::<(), String>(())
            });
            let (r1, r2, r3, r4) = tokio::join!(h1, h2, h3, h4);
            assert!(r1.unwrap().is_ok());
            assert!(r2.unwrap().is_ok());
            assert!(r3.unwrap().is_ok());
            assert!(r4.unwrap().is_ok());
        }
    };
    tokio::time::timeout(Duration::from_secs(15), fut)
        .await
        .expect("concurrent canonical-lock operations must never deadlock");
}
