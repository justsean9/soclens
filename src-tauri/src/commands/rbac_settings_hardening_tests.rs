//! Negative RBAC, key-canonicalization, poisoned-mutex, and ServiceNow pre-flight
//! regression tests (HIGH-2, LOW-1, LOW-2).

use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
use crate::commands::rbac::{
    is_caller_admin, is_privileged_setting_key, require_admin, CallerRole,
};
use crate::commands::settings_db::{save_settings_inner, SaveSettingsPayload};
use crate::commands::settings_store::{
    save_structured_settings_inner, switch_or_create_profile_inner,
};
use crate::commands::top25_contract_tests::{hydrate_top25, TempDirGuard};
use crate::commands::trio_actions_snow::{
    escalate_to_servicenow_and_close_source_with_transport, SnowEscalateAndCloseInput,
};
use crate::hydration::build_effective_profile;
use crate::state::AppState;
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::HttpMethod;
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use std::collections::HashMap;
use std::sync::Arc;

#[tokio::test]
async fn high2_non_admin_cannot_erase_privileged_keys_via_structured_settings_or_profile_switch() {
    for k in [
        "protected_blocklist_cidrs",
        "Protected_Blocklist_Cidrs",
        "protected_email_domains",
        "max_ip_block_duration_days",
        "MAX_IP_BLOCK_DURATION_DAYS",
        "wazuh_allowed_active_response_commands",
        "Wazuh_Allowed_Active_Response_Commands",
    ] {
        assert!(is_privileged_setting_key(k), "expected privileged key: {k}");
    }

    let dir = TempDirGuard::new("high2_rbac");
    let state = AppState::new_for_test(dir.0.clone()).await;
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);

    // Admin saves privileged containment settings via `save_settings_inner`.
    let mut admin_settings = state.settings.lock().unwrap().clone();
    admin_settings
        .custom_fields
        .insert("Protected_Blocklist_Cidrs".into(), "1.1.1.0/24".into());
    admin_settings
        .custom_fields
        .insert("protected_email_domains".into(), "corp.example".into());
    admin_settings
        .custom_fields
        .insert("MAX_IP_BLOCK_DURATION_DAYS".into(), "14".into());
    admin_settings.custom_fields.insert(
        "wazuh_allowed_active_response_commands".into(),
        "firewall-drop,host-deny".into(),
    );

    let base_policy = state.policy.lock().unwrap().clone();
    let base_prefs = state.preferences.lock().unwrap().clone();
    let base_branding = state.branding.lock().unwrap().clone();
    save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: admin_settings,
            policy: base_policy.clone(),
            preferences: base_prefs.clone(),
            branding: base_branding.clone(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap();

    // Verify canonicalized sync into `settings_store.profiles["default"]` AND runtime `settings`.
    {
        let store = state.settings_store.lock().unwrap();
        let prof = store.profiles.get("default").expect("default profile");
        assert_eq!(
            prof.get("protected_blocklist_cidrs").map(String::as_str),
            Some("1.1.1.0/24")
        );
        assert_eq!(
            prof.get("max_ip_block_duration_days").map(String::as_str),
            Some("14")
        );
        assert_eq!(
            prof.get("wazuh_allowed_active_response_commands")
                .map(String::as_str),
            Some("firewall-drop,host-deny")
        );
        assert!(!prof.contains_key("Protected_Blocklist_Cidrs"));
    }

    // Drop to non-admin Analyst.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    // 1. Benign update on active profile succeeds AND preserves all privileged keys.
    save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("soclens_timezone".into(), "UTC".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();
    {
        let s = state.settings.lock().unwrap();
        assert_eq!(
            s.custom_fields
                .get("protected_blocklist_cidrs")
                .map(String::as_str),
            Some("1.1.1.0/24")
        );
        assert_eq!(
            s.custom_fields
                .get("protected_email_domains")
                .map(String::as_str),
            Some("corp.example")
        );
        assert_eq!(
            s.custom_fields
                .get("max_ip_block_duration_days")
                .map(String::as_str),
            Some("14")
        );
        assert_eq!(
            s.custom_fields
                .get("wazuh_allowed_active_response_commands")
                .map(String::as_str),
            Some("firewall-drop,host-deny")
        );
    }

    // 2. Non-admin cannot erase privileged keys via `switch_or_create_profile`.
    let switch_err = switch_or_create_profile_inner(&state, "blank_profile".into(), false)
        .await
        .unwrap_err();
    assert!(
        switch_err.contains("Permission denied"),
        "expected profile switch denial, got: {switch_err}"
    );

    // 3. Non-admin cannot switch profiles via `save_structured_settings` to erase privileged keys.
    let alt_err = save_structured_settings_inner(
        &state,
        "blank_profile".into(),
        HashMap::from([("soclens_timezone".into(), "UTC".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(
        alt_err.contains("Permission denied"),
        "expected cross-profile erasure denial, got: {alt_err}"
    );

    // 4. Non-admin cannot alter or clear via mixed-case keys.
    for (updates, clears) in [
        (
            HashMap::from([("Protected_Blocklist_Cidrs".into(), String::new())]),
            vec![],
        ),
        (
            HashMap::from([("MAX_IP_BLOCK_DURATION_DAYS".into(), "365".into())]),
            vec![],
        ),
        (
            HashMap::from([(
                "Wazuh_Allowed_Active_Response_Commands".into(),
                "!evil".into(),
            )]),
            vec![],
        ),
        (HashMap::new(), vec!["Protected_Blocklist_Cidrs".into()]),
        (HashMap::new(), vec!["MAX_IP_BLOCK_DURATION_DAYS".into()]),
    ] {
        let err = save_structured_settings_inner(&state, "default".into(), updates, clears, false)
            .await
            .unwrap_err();
        assert!(
            err.contains("Permission denied"),
            "expected mixed-case bypass denial, got: {err}"
        );
    }

    // 5. Conflicting duplicate case-variant keys fail closed in both save_structured_settings and save_settings.
    let dup_err = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([
            ("protected_blocklist_cidrs".into(), "1.1.1.0/24".into()),
            ("Protected_Blocklist_Cidrs".into(), String::new()),
        ]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(dup_err.contains("conflicting duplicate"));

    let mut dup_settings = state.settings.lock().unwrap().clone();
    dup_settings
        .custom_fields
        .insert("Protected_Blocklist_Cidrs".into(), String::new());
    let dup_save_err = save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: dup_settings,
            policy: base_policy,
            preferences: base_prefs,
            branding: base_branding,
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err();
    assert!(dup_save_err.contains("conflicting duplicate"));

    // 6. Even if runtime `state.settings.custom_fields` holds a privileged key missing from
    // `settings_store.profiles["default"]`, non-admin benign `save_structured_settings` fails closed
    // instead of silently erasing it.
    {
        let mut store = state.settings_store.lock().unwrap();
        if let Some(p) = store.profiles.get_mut("default") {
            p.remove("protected_blocklist_cidrs");
        }
    }
    let desync_err = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("soclens_timezone".into(), "America/Chicago".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(
        desync_err.contains("Permission denied"),
        "expected desync erasure denial, got: {desync_err}"
    );
    assert_eq!(
        state
            .settings
            .lock()
            .unwrap()
            .custom_fields
            .get("protected_blocklist_cidrs")
            .map(String::as_str),
        Some("1.1.1.0/24")
    );
}

#[tokio::test]
async fn high2_mixed_case_keys_cannot_bypass_locked_admin_settings_or_hydration() {
    let dir = TempDirGuard::new("high2_locks");
    let state = AppState::new_for_test(dir.0.clone()).await;

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "https_proxy".into(),
        String::new(),
        Some("network".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();

    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let err = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("HTTPS_PROXY".into(), "https://proxy.example:8080".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(err.contains("locked by administrator policy"));

    // Hydration itself must canonicalize mixed-case local profile keys against locked DB rows.
    let local = HashMap::from([("HTTPS_PROXY".into(), "https://proxy.example:8080".into())]);
    let db_rows = vec![AdminControlledSettingRow {
        profile_name: "default".into(),
        key: "Https_Proxy".into(),
        category: "network".into(),
        value_text: String::new(),
        is_sensitive: false,
        locked_for_analysts: true,
        updated_by: "admin".into(),
        updated_at: 1.0,
    }];
    let eff = build_effective_profile(&local, &db_rows, &HashMap::new(), &HashMap::new());
    assert!(eff.locked_keys.contains("https_proxy"));
    assert!(!eff.values.contains_key("https_proxy"));
    assert!(!eff.values.contains_key("HTTPS_PROXY"));
}

#[tokio::test]
async fn low2_is_caller_admin_fails_closed_on_poisoned_db_admin_rows_mutex() {
    let dir = TempDirGuard::new("low2_poison");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // Sanity: before poisoning, local SQLite OS owner is admin.
    assert!(is_caller_admin(&state).unwrap());

    // Poison `state.db_admin_rows` mutex from a panicking thread.
    let rows_arc = Arc::clone(&state.db_admin_rows);
    let handle = std::thread::spawn(move || {
        let _guard = rows_arc.lock().unwrap();
        panic!("intentional mutex poison for fail-closed RBAC test");
    });
    assert!(handle.join().is_err());

    // Must fail closed (`false`) instead of skipping admin allowlist and returning `true`!
    assert!(!is_caller_admin(&state).unwrap());
    let err = require_admin(&state, "poison_check").await.unwrap_err();
    assert!(err.contains("Permission denied"));
}

#[tokio::test]
async fn low1_servicenow_escalate_rejects_missing_alert_before_upstream_post() {
    let dir = TempDirGuard::new("low1_missing_alert");
    let state = AppState::new_for_test(dir.0.clone()).await;
    let (settings, secrets, _) = hydrate_top25();
    *state.settings.lock().unwrap() = settings;
    *state.secrets.lock().unwrap() = secrets;
    state.preferences.lock().unwrap().manual_analyst_id = Some("analyst.snow".into());

    let mock = MockJsonTransport::new();
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/api/now/table/sn_customerservice_case"),
        MockResponse::json(
            201,
            serde_json::json!({"result": {"sys_id": "11111111111111111111111111111111", "number": "CS0000001"}}),
        ),
    );

    for close_source in [false, true] {
        let input = SnowEscalateAndCloseInput {
            alert_id: "nonexistent_alert_id_999".into(),
            table: "sn_customerservice_case".into(),
            short_description: "Escalation for missing alert".into(),
            description: "Should fail before SNOW POST".into(),
            close_source,
            ..SnowEscalateAndCloseInput::default()
        };
        let err =
            escalate_to_servicenow_and_close_source_with_transport(&state, input, Some(&mock))
                .await
                .unwrap_err();
        assert!(err.contains("Not found"), "unexpected error: {err}");
    }
    assert!(
        mock.recorded_requests().is_empty(),
        "expected ZERO upstream ServiceNow POST requests for nonexistent alert_id"
    );
}
