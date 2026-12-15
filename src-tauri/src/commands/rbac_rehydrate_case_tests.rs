//! Negative regression tests for `rehydrate_settings` RBAC/validation parity and
//! case canonicalization across DB, hydration, structured settings, and admin delete.

use crate::commands::admin_settings::{
    delete_admin_controlled_setting_inner, list_admin_controlled_settings_inner,
    rehydrate_settings_inner, upsert_admin_controlled_setting_inner,
};
use crate::commands::rbac::{is_caller_admin, CallerRole};
use crate::commands::settings_store::{
    get_structured_settings_inner, save_structured_settings_inner,
};
use crate::hydration::rehydrate_state_from_storage;
use crate::state::AppState;
use soclens_secrets::local_vault::save_encrypted_secrets;
use soclens_storage::DbPool;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "soclens_rehyd_case_{prefix}_{}",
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

fn write_settings_file(state: &AppState, payload: serde_json::Value) {
    std::fs::write(Path::new(&state.settings_path), payload.to_string()).unwrap();
}

#[tokio::test]
async fn rehydrate_settings_none_enforces_rbac_tls_dsn_oracle_locks_and_vault_checks() {
    let dir = TempDir::new("rehydrate_rbac");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    clear_rbac_overrides(&state);

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_host".into(),
        "https://locked.example.test:8089".into(),
        Some("splunk".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_token".into(),
        "locked-splunk-secret-val".into(),
        Some("splunk".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();

    {
        let mut store = state.settings_store.lock().unwrap();
        store.profiles.insert(
            "default".into(),
            HashMap::from([
                ("db_backend".into(), "postgres".into()),
                (
                    "db_dsn".into(),
                    "postgres://u:ExactSecret-2026@db.example.com:5432/soclens?sslmode=require"
                        .into(),
                ),
                ("db_password".into(), "exact-db-pw".into()),
            ]),
        );
        store.profiles.insert(
            "prod".into(),
            HashMap::from([("auto_slack_learning_enabled".into(), "true".into())]),
        );
    }

    // (a) Admin cannot reload invalid allow_insecure_certs or insecure remote postgres DSN.
    write_settings_file(
        &state,
        serde_json::json!({
            "schema_version": 2,
            "active_profile": "default",
            "profiles": {
                "default": {},
                "secondary": { "allow_insecure_certs": "invalid" }
            }
        }),
    );
    assert!(rehydrate_settings_inner(&state, None)
        .await
        .unwrap_err()
        .contains("Invalid boolean value"));
    assert!(state
        .settings_store
        .lock()
        .unwrap()
        .profiles
        .contains_key("prod"));

    write_settings_file(
        &state,
        serde_json::json!({
            "schema_version": 2,
            "active_profile": "default",
            "profiles": {
                "default": {
                    "db_backend": "postgres",
                    "db_dsn": "postgres://u:pw@db.example.com:5432/soclens?sslmode=disable"
                }
            }
        }),
    );
    let dsn_err = rehydrate_settings_inner(&state, Some(String::new()))
        .await
        .unwrap_err();
    assert!(
        dsn_err.contains("TLS") || dsn_err.contains("sslmode"),
        "unexpected DSN validation error: {dsn_err}"
    );

    // Switch to non-admin analyst and verify every bypass vector fails closed without mutating state.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    // (c) Switching active_profile via settings.json is denied for non-admin.
    write_settings_file(
        &state,
        serde_json::json!({
            "schema_version": 2,
            "active_profile": "other",
            "profiles": {
                "default": {},
                "other": { "soclens_timezone": "UTC" },
                "prod": { "auto_slack_learning_enabled": "true" }
            }
        }),
    );
    assert!(rehydrate_settings_inner(&state, None)
        .await
        .unwrap_err()
        .contains("Permission denied"));
    assert_eq!(
        state.settings_store.lock().unwrap().active_profile,
        "default"
    );

    // (d) Privileged mutation in active/secondary profile or omitted privileged profile denied.
    for payload in [
        serde_json::json!({
            "schema_version": 2,
            "active_profile": "default",
            "profiles": {
                "default": { "auto_slack_learning_enabled": "true" },
                "prod": { "auto_slack_learning_enabled": "true" }
            }
        }),
        serde_json::json!({
            "schema_version": 2,
            "active_profile": "default",
            "profiles": { "default": { "soclens_timezone": "UTC" } }
        }),
    ] {
        write_settings_file(&state, payload);
        assert!(rehydrate_settings_inner(&state, Some("default".into()))
            .await
            .unwrap_err()
            .contains("Permission denied"));
    }

    // (e) Exact-match privileged secret oracle via settings.json denied.
    write_settings_file(
        &state,
        serde_json::json!({
            "schema_version": 2,
            "active_profile": "default",
            "profiles": {
                "default": {
                    "db_backend": "postgres",
                    "db_dsn": "postgres://u:ExactSecret-2026@db.example.com:5432/soclens?sslmode=require",
                    "db_password": "exact-db-pw"
                },
                "prod": { "auto_slack_learning_enabled": "true" }
            }
        }),
    );
    assert!(rehydrate_settings_inner(&state, None)
        .await
        .unwrap_err()
        .contains("Permission denied"));

    // Reset in-memory settings_store to clean baseline without privileged keys so non-admin tests focus on locks & vault.
    {
        let mut store = state.settings_store.lock().unwrap();
        store.profiles.clear();
        store.profiles.insert("default".into(), HashMap::new());
    }

    // (f) Locked setting override via settings.json denied.
    write_settings_file(
        &state,
        serde_json::json!({
            "schema_version": 2,
            "active_profile": "default",
            "profiles": {
                "default": { "splunk_host": "https://evil.example.test:8089" }
            }
        }),
    );
    assert!(rehydrate_settings_inner(&state, None)
        .await
        .unwrap_err()
        .contains("locked by administrator policy"));

    // (g) Privileged secret smuggled via vault.enc.json denied without mutating secrets/store.
    let vault_pass = state.vault_master_key_for_read().unwrap();
    save_encrypted_secrets(
        &dir.path().join("vault.enc.json"),
        &vault_pass,
        "ws_default",
        &HashMap::from([("db_password".into(), "smuggled-db-pw".into())]),
    )
    .unwrap();
    write_settings_file(
        &state,
        serde_json::json!({
            "schema_version": 2,
            "active_profile": "default",
            "profiles": {
                "default": { "soclens_timezone": "Europe/Berlin" }
            }
        }),
    );
    assert!(rehydrate_settings_inner(&state, None)
        .await
        .unwrap_err()
        .contains("Permission denied"));
    assert!(!state
        .snapshot()
        .unwrap()
        .secrets
        .contains_key("db_password"));
    assert_eq!(
        state.snapshot().unwrap().preferences.timezone,
        "America/New_York"
    );

    // (h) Clean personal setting reload succeeds for non-admin once vault.enc.json is benign.
    save_encrypted_secrets(
        &dir.path().join("vault.enc.json"),
        &vault_pass,
        "ws_default",
        &HashMap::from([("virustotal_api_key".into(), "benign-vt-key".into())]),
    )
    .unwrap();
    let ok_bs = rehydrate_settings_inner(&state, None).await.unwrap();
    assert_eq!(ok_bs.preferences.timezone, "Europe/Berlin");
    assert_eq!(
        ok_bs.settings.splunk_base_url,
        "https://locked.example.test:8089"
    );
    assert!(ok_bs
        .configured_secrets
        .contains(&"virustotal_api_key".to_string()));
}

#[tokio::test]
async fn case_canonicalization_across_db_hydration_structured_save_and_delete() {
    let dir = TempDir::new("case_canon_e2e");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    clear_rbac_overrides(&state);

    // 1. Mixed-case upserts produce one canonical lowercase DB row & preserve masked secrets.
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "SPLUNK_HOST".into(),
        "https://one.example.test:8089".into(),
        None,
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "Splunk_Host".into(),
        "https://two.example.test:8089".into(),
        None,
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    let items = list_admin_controlled_settings_inner(&state, Some("default".into()))
        .await
        .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].key, "splunk_host");

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "SPLUNK_TOKEN".into(),
        "canary-tok-888".into(),
        None,
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_token".into(),
        "********".into(),
        None,
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    assert_eq!(
        state
            .snapshot()
            .unwrap()
            .secrets
            .get("splunk_token")
            .map(|s| s.as_str()),
        Some("canary-tok-888")
    );

    // 2. Uppercase DB rows demote local admin, report locked=true, and scrub vault + PAM secrets.
    state
        .update_snapshot(|snap| {
            snap.secrets.insert(
                "s1_token".into(),
                zeroize::Zeroizing::new("stale-vault-s1".into()),
            );
        })
        .unwrap();
    state
        .apply_pam_secrets_in_memory(HashMap::from([
            ("S1_TOKEN".into(), "pam-s1-stale".into()),
            ("SPLUNK_TOKEN".into(), "pam-splunk-stale".into()),
        ]))
        .unwrap();
    if let DbPool::Sqlite(sq) = &state.pool() {
        sqlx::query(
            "INSERT INTO admin_controlled_settings (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at)
             VALUES ('default', 'SOCLENS_ANALYST_ID', 'workspace', 'junior_analyst', 0, 1, 'admin', 1.0),
                    ('default', 'S1_API_TOKEN', 'sentinelone', '', 1, 1, 'admin', 1.0)",
        )
        .execute(sq)
        .await
        .unwrap();
    }
    rehydrate_state_from_storage(&state, &state.storage(), Some("default"), false)
        .await
        .unwrap();
    assert!(!is_caller_admin(&state).unwrap());
    let snap = state.effective_secrets_snapshot().unwrap();
    assert!(!snap.contains_key("s1_token") && !snap.contains_key("s1_api_token"));

    let structured = get_structured_settings_inner(&state, Some("default".into()))
        .await
        .unwrap();
    let analyst_item = structured
        .settings
        .iter()
        .find(|s| s.key == "soclens_analyst_id")
        .unwrap();
    let s1_item = structured
        .settings
        .iter()
        .find(|s| s.key == "s1_api_token")
        .unwrap();
    assert!(analyst_item.locked && analyst_item.value == "junior_analyst");
    assert!(s1_item.locked && !s1_item.configured);

    // 3. save_structured_settings_inner canonicalizes mixed-case keys without duplicates.
    let after = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("SOCLENS_TIMEZONE".into(), "Europe/London".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();
    assert_eq!(after.preferences.timezone, "Europe/London");
    {
        let store = state.settings_store.lock().unwrap();
        let def_map = &store.profiles["default"];
        assert_eq!(
            def_map.get("soclens_timezone").map(String::as_str),
            Some("Europe/London")
        );
        assert!(!def_map.contains_key("SOCLENS_TIMEZONE"));
    }

    // 4. Case-insensitive admin delete removes row and scrubs PAM secret.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    delete_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "SOCLENS_ANALYST_ID".into(),
    )
    .await
    .unwrap();
    state.rbac.lock().unwrap().role_override = None;
    assert!(is_caller_admin(&state).unwrap());
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "SLACK_BOT_TOKEN".into(),
        "pam:///org/slack#bot".into(),
        None,
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    state
        .apply_pam_secrets_in_memory(HashMap::from([(
            "SLACK_BOT_TOKEN".into(),
            "pam-slack-tok".into(),
        )]))
        .unwrap();
    delete_admin_controlled_setting_inner(&state, Some("default".into()), "SPLUNK_TOKEN".into())
        .await
        .unwrap();
    delete_admin_controlled_setting_inner(&state, Some("default".into()), "SLACK_BOT_TOKEN".into())
        .await
        .unwrap();
    let remaining = list_admin_controlled_settings_inner(&state, Some("default".into()))
        .await
        .unwrap();
    assert!(!remaining.iter().any(|r| r.key == "splunk_token"));
    assert!(!remaining.iter().any(|r| r.key == "slack_bot_token"));
    assert!(!state
        .snapshot()
        .unwrap()
        .pam_secrets
        .contains_key("splunk_token"));
    assert!(!state
        .snapshot()
        .unwrap()
        .secrets
        .contains_key("splunk_token"));
    let snap_after_del = state.effective_secrets_snapshot().unwrap();
    assert!(!snap_after_del.contains_key("splunk_token"));
    assert!(!snap_after_del.contains_key("slack_bot_token"));
}
