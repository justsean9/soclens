//! Regression tests for Round 2 adversarial findings:
//! - Secret-key alias lock enforcement in `save_structured_settings` & `import_settings_from_path`
//! - Secondary-profile `"system"` impersonation & `"********"` persistence guards on import/switch
//! - Fresh `db_admin_rows` refresh before `is_caller_admin` / `require_admin` on store & Grafana saves

use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
use crate::commands::grafana::GrafanaInstanceInput;
use crate::commands::grafana_store::save_grafana_instances_inner;
use crate::commands::rbac::CallerRole;
use crate::commands::settings_store::{
    import_settings_from_path_inner, save_structured_settings_inner, switch_or_create_profile_inner,
};
use crate::commands::top25_contract_tests::TempDirGuard;
use crate::state::AppState;
use soclens_storage::admin_settings_repo::upsert_admin_controlled_setting;
use std::collections::HashMap;

#[tokio::test]
async fn non_admin_cannot_bypass_locked_secret_aliases_via_structured_settings_or_import() {
    let dir = TempDirGuard::new("alias_lock");
    let state = AppState::new_for_test(dir.0.clone()).await;

    for (locked_key, locked_val, cat) in [
        ("s1_token", "locked-s1-secret", "sentinelone"),
        ("rf_token", "locked-rf-secret", "recorded_future"),
        ("llm_api_key", "locked-llm-secret", "ai"),
    ] {
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            locked_key.into(),
            locked_val.into(),
            Some(cat.into()),
            Some(true),
            Some(true),
        )
        .await
        .unwrap();
    }

    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    for (alias_key, attempt_val) in [
        ("s1_api_token", "attacker-s1-override"),
        ("S1_API_TOKEN", "attacker-s1-upper"),
        ("rf_api_token", "attacker-rf-override"),
        ("rf_llm_api_key", "attacker-llm-override"),
    ] {
        let err = save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([(alias_key.into(), attempt_val.into())]),
            vec![],
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("locked by administrator policy"),
            "expected alias lock error for {alias_key}, got: {err}"
        );
    }

    // Also verify `import_settings_from_path_inner` rejects locked alias in imported profile.
    let import_path = dir.0.join("alias_import.json");
    std::fs::write(
        &import_path,
        r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"s1_api_token":"attacker-imported-s1"}}}"#,
    )
    .unwrap();

    let imp_err =
        import_settings_from_path_inner(&state, import_path.to_string_lossy().into(), false)
            .await
            .unwrap_err();
    assert!(
        imp_err.contains("locked by administrator policy"),
        "expected alias lock error on import, got: {imp_err}"
    );

    let sec = state.secrets.lock().unwrap();
    assert_eq!(
        sec.get("s1_token").map(String::as_str),
        Some("locked-s1-secret")
    );
    assert_eq!(
        sec.get("rf_token").map(String::as_str),
        Some("locked-rf-secret")
    );
    assert_eq!(
        sec.get("llm_api_key").map(String::as_str),
        Some("locked-llm-secret")
    );
}

#[tokio::test]
async fn import_and_profile_switch_reject_secondary_system_id_and_strip_masked_placeholders() {
    let dir = TempDirGuard::new("import_sys");
    let state = AppState::new_for_test(dir.0.clone()).await;
    state
        .secrets
        .lock()
        .unwrap()
        .insert("splunk_token".into(), "real-splunk-secret".into());

    // 1. Secondary profile containing `soclens_analyst_id = "System"` must fail import cleanly.
    let sys_import_path = dir.0.join("sys_secondary.json");
    std::fs::write(
        &sys_import_path,
        r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"splunk_app":"search"},"alt":{"SOCLENS_ANALYST_ID":"System"}}}"#,
    )
    .unwrap();
    let sys_err =
        import_settings_from_path_inner(&state, sys_import_path.to_string_lossy().into(), false)
            .await
            .unwrap_err();
    assert!(sys_err.contains("cannot be impersonated"), "got: {sys_err}");

    // 2. Direct profile switch to a stored profile containing `soclens_analyst_id = "system"` fails closed.
    state.settings_store.lock().unwrap().profiles.insert(
        "poison_alt".into(),
        HashMap::from([("soclens_analyst_id".into(), "system".into())]),
    );
    let sw_err = switch_or_create_profile_inner(&state, "poison_alt".into(), false)
        .await
        .unwrap_err();
    assert!(sw_err.contains("cannot be impersonated"), "got: {sw_err}");
    assert_ne!(
        state
            .preferences
            .lock()
            .unwrap()
            .manual_analyst_id
            .as_deref(),
        Some("system")
    );

    // 3. Importing `"********"` placeholders must strip them rather than corrupting `secrets` or `settings_store`.
    let mask_import_path = dir.0.join("mask_import.json");
    std::fs::write(
        &mask_import_path,
        r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"splunk_token":"********","splunk_app":"********","display_name":"Alice SOC"}}}"#,
    )
    .unwrap();
    let bs =
        import_settings_from_path_inner(&state, mask_import_path.to_string_lossy().into(), false)
            .await
            .unwrap();
    assert_eq!(
        state
            .secrets
            .lock()
            .unwrap()
            .get("splunk_token")
            .map(String::as_str),
        Some("real-splunk-secret")
    );
    assert!(!bs.settings.custom_fields.contains_key("splunk_app"));
    let prof = state
        .settings_store
        .lock()
        .unwrap()
        .profiles
        .get("default")
        .cloned()
        .unwrap_or_default();
    assert!(!prof.contains_key("splunk_token"));
    assert!(!prof.contains_key("splunk_app"));
}

#[tokio::test]
async fn store_and_grafana_commands_refresh_db_admin_rows_before_rbac_check() {
    let dir = TempDirGuard::new("stale_admin");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // Shared DB mode where `alice` starts in DB `soclens_admin_analysts`, then is revoked in DB
    // without calling `rehydrate_settings`.
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.shared_db_mode = true;
        rbac.db_session_user = Some("alice".into());
        rbac.db_role_is_admin = false;
    }
    // Seed stale `state.db_admin_rows` cache holding `alice`, while DB itself has revoked `alice`
    // and locked `https_proxy` & `grafana_base_url`.
    state.db_admin_rows.lock().unwrap().push(
        soclens_storage::admin_settings_repo::AdminControlledSettingRow {
            profile_name: "default".into(),
            key: "soclens_admin_analysts".into(),
            category: "rbac".into(),
            value_text: "alice".into(),
            is_sensitive: false,
            locked_for_analysts: true,
            updated_by: "bootstrap".into(),
            updated_at: 1.0,
        },
    );

    upsert_admin_controlled_setting(
        &state.storage.pool,
        Some("default"),
        "soclens_admin_analysts",
        "other_admin",
        Some("rbac"),
        Some(false),
        Some(true),
        "bootstrap",
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting(
        &state.storage.pool,
        Some("default"),
        "https_proxy",
        "",
        Some("network"),
        Some(false),
        Some(true),
        "other_admin",
    )
    .await
    .unwrap();

    let err1 = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("https_proxy".into(), "https://proxy.example:8080".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(
        err1.contains("locked by administrator policy"),
        "got: {err1}"
    );

    // Also verify `save_grafana_instances_inner` refreshes `db_admin_rows` and refuses stale admin bypass
    // against a locked `grafana_base_url`.
    upsert_admin_controlled_setting(
        &state.storage.pool,
        Some("default"),
        "grafana_base_url",
        "https://locked-grafana.example.com",
        Some("grafana"),
        Some(false),
        Some(true),
        "other_admin",
    )
    .await
    .unwrap();
    let err2 = save_grafana_instances_inner(
        &state,
        "default".into(),
        vec![GrafanaInstanceInput {
            id: "default".into(),
            name: "Primary".into(),
            base_url: "https://rogue-grafana.example.com".into(),
            auth_mode: "bearer".into(),
            username: String::new(),
            org_id: "1".into(),
            default_loki_uid: String::new(),
            default_prom_uid: String::new(),
            loki_direct_url: String::new(),
            enabled: true,
        }],
        None,
        false,
    )
    .await
    .unwrap_err();
    assert!(
        err2.contains("locked by administrator policy"),
        "got: {err2}"
    );
}
