use crate::commands::admin_settings::{
    list_admin_controlled_settings_inner, rehydrate_settings_inner,
    upsert_admin_controlled_setting_inner,
};
use crate::commands::rbac::CallerRole;
use crate::commands::settings_store::{
    get_structured_settings_inner, save_structured_settings_inner,
};
use crate::commands::test_support::TestWorkspace;
use crate::state::AppState;
use soclens_core::integrations::INTEGRATION_REGISTRY;
use soclens_storage::admin_settings_repo::delete_admin_controlled_setting;
use std::collections::HashMap;

#[tokio::test]
async fn all_30_integrations_toggle_on_and_off_when_locked_in_admin_db_and_block_non_admin() {
    let dir = TestWorkspace::new("all30_locked_toggle");
    let state = AppState::new_for_test(dir.path_buf().clone()).await;

    // Seed all 30 integration *_enabled keys as locked DB-controlled settings set to "false".
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    for meta in INTEGRATION_REGISTRY {
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            meta.enabled_key.into(),
            "false".into(),
            Some(meta.id.into()),
            Some(false),
            Some(true),
        )
        .await
        .unwrap();
    }

    // Non-admin Analyst must fail closed on every single integration toggle.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    for meta in INTEGRATION_REGISTRY {
        let err = save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([(meta.enabled_key.into(), "true".into())]),
            vec![],
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("Permission denied"),
            "Analyst must be denied toggling `{}`: {err}",
            meta.enabled_key
        );
    }

    // Admin enables each of the 30 integrations, verifies DB + Bootstrap + Structured + Rehydrate, then disables.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    for meta in INTEGRATION_REGISTRY {
        let boot_on = save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([(meta.enabled_key.into(), "true".into())]),
            vec![],
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("Admin failed to enable `{}`: {e}", meta.enabled_key));

        assert!(
            boot_on.enabled_integrations.iter().any(|id| id == meta.id),
            "BootstrapState missing `{}` after enable",
            meta.id
        );

        let structured = get_structured_settings_inner(&state, None).await.unwrap();
        assert!(
            structured
                .enabled_integrations
                .iter()
                .any(|id| id == meta.id),
            "StructuredSettingsPayload missing `{}` after enable",
            meta.id
        );
        let item = structured
            .settings
            .iter()
            .find(|s| s.key == meta.enabled_key)
            .unwrap();
        assert_eq!(item.value, "true");
        assert!(
            item.locked,
            "Enabled flag `{}` must remain locked",
            meta.enabled_key
        );

        let admin_rows = list_admin_controlled_settings_inner(&state, Some("default".into()))
            .await
            .unwrap();
        let row = admin_rows
            .iter()
            .find(|r| r.key == meta.enabled_key)
            .unwrap();
        assert_eq!(row.value_display, "true");
        assert!(row.locked_for_analysts);

        let rehydrated = rehydrate_settings_inner(&state, Some("default".into()))
            .await
            .unwrap();
        assert!(
            rehydrated
                .enabled_integrations
                .iter()
                .any(|id| id == meta.id),
            "Rehydrate lost `{}` after enable",
            meta.id
        );

        let boot_off = save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([(meta.enabled_key.into(), "false".into())]),
            vec![],
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("Admin failed to disable `{}`: {e}", meta.enabled_key));
        assert!(
            !boot_off.enabled_integrations.iter().any(|id| id == meta.id),
            "BootstrapState still contains `{}` after disable",
            meta.id
        );
    }
}

#[tokio::test]
async fn admin_locked_db_settings_negative_and_security_invariants() {
    let dir = TestWorkspace::new("locked_db_neg");
    let mut state = AppState::new_for_test(dir.path_buf().clone()).await;
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "osint_enabled".into(),
        "false".into(),
        Some("osint".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_host".into(),
        "https://splunk1.example.com:8089".into(),
        Some("splunk".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();

    // 1. Invalid boolean on integration toggle fails closed and does not mutate DB.
    let bad_bool = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("osint_enabled".into(), "maybe".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(bad_bool.contains("Validation error"), "got: {bad_bool}");

    // 2. Empty string / clear_keys from Admin never clobbers locked DB settings.
    let after_empty = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("splunk_host".into(), String::new())]),
        vec!["splunk_host".into(), "osint_enabled".into()],
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        after_empty.settings.splunk_base_url,
        "https://splunk1.example.com:8089"
    );

    // 3. Admin updating locked non-empty setting persists to DB and runtime.
    let after_update = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([(
            "splunk_host".into(),
            "https://splunk2.example.com:8089".into(),
        )]),
        vec![],
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        after_update.settings.splunk_base_url,
        "https://splunk2.example.com:8089"
    );

    // 4. Invalid TLS verify_ssl=false fails closed before touching DB.
    let tls_err = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("splunk_verify_ssl".into(), "false".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(tls_err.contains("TLS"), "got: {tls_err}");

    // 5. Sensitive locked update without AdminSettingsKey fails closed (never writes plaintext)
    // AND rolls back / avoids partial writes to other DB rows in the same batch (e.g. osint_enabled).
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_token".into(),
        "initial-secret-token".into(),
        Some("splunk".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    state.admin_settings_key = None;
    let keyless_err = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([
            ("osint_enabled".into(), "true".into()),
            ("splunk_token".into(), "rotated-secret-token".into()),
        ]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(
        keyless_err.contains("AdminSettingsKey"),
        "Expected fail-closed AdminSettingsKey error, got: {keyless_err}"
    );
    let admin_rows = list_admin_controlled_settings_inner(&state, Some("default".into()))
        .await
        .unwrap();
    let osint_row = admin_rows
        .iter()
        .find(|r| r.key == "osint_enabled")
        .unwrap();
    assert_eq!(
        osint_row.value_display, "false",
        "Atomic batch failure must not partially commit osint_enabled=true"
    );
}

#[tokio::test]
#[ignore = "requires active PostgreSQL service via SOCLENS_TEST_POSTGRES_URL"]
async fn postgres_live_all_30_integrations_and_osint_toggle() {
    let url = std::env::var("SOCLENS_TEST_POSTGRES_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .expect("SOCLENS_TEST_POSTGRES_URL must be set");

    let dir = TestWorkspace::new("pg_live_toggle");
    let mut state = AppState::new_for_test(dir.path_buf().clone()).await;
    let pg_storage = soclens_storage::StorageEngine::connect_postgres(&url)
        .await
        .expect("connect_postgres");
    state.storage = pg_storage;
    state.rbac.lock().unwrap().shared_db_mode = true;
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);

    let test_profile = "__test_integ_toggle__";
    {
        let mut st = state.settings_store.lock().unwrap();
        st.active_profile = test_profile.to_string();
        st.profiles.insert(test_profile.to_string(), HashMap::new());
    }

    // Clean any leftover rows from prior aborted runs first
    for meta in INTEGRATION_REGISTRY {
        let _ = delete_admin_controlled_setting(
            &state.storage.pool,
            Some(test_profile),
            meta.enabled_key,
        )
        .await;
    }

    let mut rx = state.storage.events_tx.subscribe();

    // Seed all 30 *_enabled = "false" (locked) on the isolated Postgres profile
    for meta in INTEGRATION_REGISTRY {
        upsert_admin_controlled_setting_inner(
            &state,
            Some(test_profile.into()),
            meta.enabled_key.into(),
            "false".into(),
            Some(meta.id.into()),
            Some(false),
            Some(true),
        )
        .await
        .unwrap();
    }

    // Verify OSINT and all 30 integrations can be enabled & disabled on live PostgreSQL
    for meta in INTEGRATION_REGISTRY {
        let boot_on = save_structured_settings_inner(
            &state,
            test_profile.into(),
            HashMap::from([(meta.enabled_key.into(), "true".into())]),
            vec![],
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("Postgres enable failed for `{}`: {e}", meta.enabled_key));

        assert!(
            boot_on.enabled_integrations.iter().any(|id| id == meta.id),
            "Postgres BootstrapState missing `{}`",
            meta.id
        );

        let structured = get_structured_settings_inner(&state, Some(test_profile.into()))
            .await
            .unwrap();
        assert_eq!(structured.db_backend, "postgres");
        assert!(
            structured
                .enabled_integrations
                .iter()
                .any(|id| id == meta.id),
            "Postgres StructuredSettings missing `{}`",
            meta.id
        );

        let boot_off = save_structured_settings_inner(
            &state,
            test_profile.into(),
            HashMap::from([(meta.enabled_key.into(), "false".into())]),
            vec![],
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("Postgres disable failed for `{}`: {e}", meta.enabled_key));
        assert!(
            !boot_off.enabled_integrations.iter().any(|id| id == meta.id),
            "Postgres BootstrapState did not disable `{}`",
            meta.id
        );
    }

    // Verify LISTEN/NOTIFY sync event was emitted
    let evt = tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv())
        .await
        .expect("timed out waiting for settings_updated sync event")
        .expect("sync channel closed");
    assert_eq!(evt.event_type, "settings_updated");

    // Cleanup isolated test profile rows from active Postgres DB
    for meta in INTEGRATION_REGISTRY {
        let _ = delete_admin_controlled_setting(
            &state.storage.pool,
            Some(test_profile),
            meta.enabled_key,
        )
        .await;
    }
}
