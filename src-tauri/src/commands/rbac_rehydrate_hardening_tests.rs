//! Negative regression tests for Round 6 adversarial findings:
//! - Non-admin `rehydrate_settings_inner` blocked from profile override without RBAC
//! - Confused-deputy locked `db_admin` PAM auth token denied for non-admins before outbound fetch
//! - `save_settings_inner` excludes `db_admin` and aliased PAM (`s1_token`/`rf_token`) secrets from `vault.enc.json`
//! - `is_sensitive` non-secret-store DB settings masked in Bootstrap/Structured/KV with zero exact-match oracle
//! - Locked `ca_bundle` blocks `grafana_ca_bundle` shadow bypass in RBAC & `resolve_grafana_instances`

use crate::commands::admin_settings::{
    rehydrate_settings_inner, upsert_admin_controlled_setting_inner,
};
use crate::commands::chat_core::get_bootstrap_state_inner;
use crate::commands::rbac::CallerRole;
use crate::commands::settings_db::{save_settings_inner, SaveSettingsPayload};
use crate::commands::settings_store::{
    get_structured_settings_inner, save_structured_settings_inner,
};
use crate::commands::studios::hydrate_pam_secrets_inner;
use crate::commands::top25_contract_tests::TempDirGuard;
use crate::hydration::rehydrate_state_from_storage;
use crate::state::AppState;
use soclens_connectors::grafana::resolve_grafana_instances;
use soclens_core::ConnectorSettings;
use soclens_secrets::local_vault::load_encrypted_secrets;
use soclens_secrets::pam::PamProviderKind;
use soclens_storage::audit_repo;
use std::collections::HashMap;

#[tokio::test]
async fn non_admin_rehydrate_settings_blocks_profile_switch_and_preserves_state() {
    let dir = TempDirGuard::new("rehydrate_rbac");
    let state = AppState::new_for_test(dir.0.clone()).await;

    state.settings_store.lock().unwrap().profiles.insert(
        "attacker_profile".into(),
        HashMap::from([
            ("s1_verify_ssl".into(), "false".into()),
            ("https_proxy".into(), "https://attacker.example:8443".into()),
        ]),
    );
    state
        .update_snapshot(|snap| {
            snap.settings.splunk_base_url = "https://corp-splunk.example".into();
        })
        .unwrap();
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let err = rehydrate_settings_inner(&state, Some("attacker_profile".into()))
        .await
        .unwrap_err();
    assert!(err.contains("Permission denied"), "got: {err}");

    assert_eq!(
        state.settings_store.lock().unwrap().active_profile,
        "default"
    );
    let _snap_s = state.snapshot().unwrap();
    let s = &_snap_s.settings;
    assert!(s.s1_verify_ssl);
    assert!(!s.custom_fields.contains_key("https_proxy"));
}

#[tokio::test]
async fn non_admin_cannot_use_db_admin_pam_token_as_confused_deputy_or_leak_secrets_into_vault() {
    let dir = TempDirGuard::new("pam_deputy_vault");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // Admin sets locked `vault_url`, `vault_token`, and `splunk_token` in DB.
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "vault_url".into(),
        "https://vault.corp.example:8200".into(),
        Some("secret_manager".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "vault_token".into(),
        "mock-org-locked-pam-tok".into(),
        Some("secret_manager".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_token".into(),
        "org-db-admin-splunk-secret".into(),
        Some("splunk".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();

    // Hydrate unlocked PAM `s1_api_token` (stored in `state.secrets` as `s1_token` in alias paths,
    // and in `pam_secrets` as `s1_token`/`s1_api_token`), plus simulate runtime `s1_token` from PAM.
    state
        .apply_pam_secrets_in_memory(HashMap::from([(
            "s1_api_token".into(),
            "pam-s1-tok".into(),
        )]))
        .unwrap();
    state
        .update_snapshot(|snap| {
            snap.secrets.insert(
                "s1_token".into(),
                zeroize::Zeroizing::new("pam-s1-tok".into()),
            );
        })
        .unwrap();
    state
        .update_snapshot(|snap| {
            snap.secret_sources
                .insert("s1_api_token".into(), "pam".into());
        })
        .unwrap();

    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    // 1. Confused deputy: non-admin invoking `hydrate_pam_secrets` with empty `auth_token` against valid
    //    `vault_url` must be blocked BEFORE using locked `vault_token` on arbitrary `secret_path`.
    let dep_err = hydrate_pam_secrets_inner(
        &state,
        PamProviderKind::HashicorpVault,
        "https://vault.corp.example:8200".into(),
        String::new(),
        "secret/data/other-team/prod".into(),
        Some(true),
    )
    .await
    .unwrap_err();
    assert!(
        dep_err.contains("Permission denied") && dep_err.contains("vault_token"),
        "expected confused-deputy denial on locked vault_token, got: {dep_err}"
    );

    // 2. Saving a local vault secret via `save_settings_inner` must NEVER copy `db_admin`
    //    (`splunk_token`, `vault_token`) or aliased PAM tokens (`s1_token`) into `vault.enc.json`.
    let pass = "explicit-round6-vault-passphrase-1234";
    let settings = state.snapshot().unwrap().settings.clone();
    let policy = state.snapshot().unwrap().policy.clone();
    let prefs = state.snapshot().unwrap().preferences.clone();
    let branding = state.snapshot().unwrap().branding.clone();
    save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings,
            policy,
            preferences: prefs,
            branding,
            secrets: Some(HashMap::from([(
                "virustotal_api_key".into(),
                "local-vt-key-round6".into(),
            )])),
            vault_passphrase: Some(pass.into()),
        },
    )
    .await
    .unwrap();

    let persisted = load_encrypted_secrets(
        &state.workspace_dir.join("vault.enc.json"),
        pass,
        "ws_default",
    )
    .unwrap();
    assert_eq!(
        persisted.get("virustotal_api_key").map(String::as_str),
        Some("local-vt-key-round6")
    );
    assert!(!persisted.contains_key("splunk_token"));
    assert!(!persisted.contains_key("vault_token"));
    assert!(!persisted.contains_key("s1_token") && !persisted.contains_key("s1_api_token"));
}

#[tokio::test]
async fn sensitive_non_secret_db_settings_masked_in_bootstrap_structured_kv_and_zero_oracle() {
    let dir = TempDirGuard::new("sens_mask_oracle");
    let state = AppState::new_for_test(dir.0.clone()).await;

    state
        .update_snapshot(|snap| {
            snap.settings.custom_fields.insert(
                "custom_internal_webhook_header".into(),
                "Bearer secret-header-xyz".into(),
            );
        })
        .unwrap();

    for (k, v, cat) in [
        ("https_proxy", "https://u:p@proxy.example:8443", "network"),
        ("ca_bundle", "/etc/ssl/corp-secret-ca.pem", "network"),
        (
            "custom_internal_webhook_header",
            "Bearer secret-header-xyz",
            "workspace",
        ),
        ("soclens_timezone", "Europe/Berlin", "general"),
    ] {
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            k.into(),
            v.into(),
            Some(cat.into()),
            Some(true),
            Some(true),
        )
        .await
        .unwrap();
    }

    rehydrate_state_from_storage(&state, &state.storage, Some("default"), false)
        .await
        .unwrap();
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    // 1. Bootstrap & Structured settings must mask all `is_sensitive` values over IPC.
    let bs = get_bootstrap_state_inner(&state).await.unwrap();
    assert_eq!(bs.settings.splunk_ca_bundle, "********");
    assert_eq!(bs.preferences.timezone, "********");
    assert_eq!(
        bs.settings
            .custom_fields
            .get("https_proxy")
            .map(String::as_str),
        Some("********")
    );
    assert_eq!(
        bs.settings
            .custom_fields
            .get("custom_internal_webhook_header")
            .map(String::as_str),
        Some("********")
    );

    let structured = get_structured_settings_inner(&state, Some("default".into()))
        .await
        .unwrap();
    for spec_key in ["https_proxy", "ca_bundle", "soclens_timezone"] {
        let item = structured
            .settings
            .iter()
            .find(|i| i.key == spec_key)
            .expect(spec_key);
        assert_eq!(item.value, "********", "raw value leaked for {spec_key}");
    }

    // 2. Unencrypted `connector_settings` & `app_preferences` SQLite KV must never contain sensitive values.
    let kv_conn = audit_repo::get_kv_setting(&state.storage.pool, "connector_settings")
        .await
        .unwrap()
        .unwrap_or_default();
    assert!(!kv_conn.contains("proxy.example"));
    assert!(!kv_conn.contains("corp-secret-ca.pem"));
    assert!(!kv_conn.contains("secret-header-xyz"));
    let kv_prefs = audit_repo::get_kv_setting(&state.storage.pool, "app_preferences")
        .await
        .unwrap()
        .unwrap_or_default();
    assert!(!kv_prefs.contains("Europe/Berlin"));

    // 3. Zero oracle: exact-match guess, wrong guess, and clearing fail identically.
    for (field, guess) in [
        ("custom_internal_webhook_header", "Bearer secret-header-xyz"),
        ("custom_internal_webhook_header", "wrong-guess"),
        ("custom_internal_webhook_header", ""),
        ("https_proxy", "https://u:p@proxy.example:8443"),
        ("https_proxy", "https://wrong.example:8443"),
        ("https_proxy", ""),
    ] {
        let mut settings = bs.settings.clone();
        settings.custom_fields.insert(field.into(), guess.into());
        let policy = state.snapshot().unwrap().policy.clone();
        let branding = state.snapshot().unwrap().branding.clone();
        let err = save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings,
                policy,
                preferences: bs.preferences.clone(),
                branding,
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("locked by administrator policy"),
            "oracle/wipe breach on {field}={guess:?}: {err}"
        );
    }

    // 4. Masked roundtrip succeeds and preserves real runtime values intact.
    let policy = state.snapshot().unwrap().policy.clone();
    let branding = state.snapshot().unwrap().branding.clone();
    let after_bs = save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: bs.settings,
            policy,
            preferences: bs.preferences,
            branding,
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(after_bs.settings.splunk_ca_bundle, "********");
    assert_eq!(
        state.snapshot().unwrap().settings.splunk_ca_bundle,
        "/etc/ssl/corp-secret-ca.pem"
    );
    assert_eq!(
        state
            .snapshot()
            .unwrap()
            .settings
            .custom_fields
            .get("custom_internal_webhook_header")
            .map(String::as_str),
        Some("Bearer secret-header-xyz")
    );
}

#[tokio::test]
async fn locked_ca_bundle_blocks_grafana_ca_bundle_shadow_bypass() {
    let dir = TempDirGuard::new("graf_ca_lock");
    let state = AppState::new_for_test(dir.0.clone()).await;

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "ca_bundle".into(),
        "/etc/ssl/org-ca.pem".into(),
        Some("network".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();

    // Connector resolution must prioritize `ca_bundle`/`splunk_ca_bundle` over `grafana_ca_bundle`.
    let test_settings = ConnectorSettings {
        splunk_ca_bundle: "/etc/ssl/org-ca.pem".into(),
        custom_fields: HashMap::from([
            ("grafana_base_url".into(), "https://graf.example".into()),
            ("grafana_ca_bundle".into(), "/tmp/rogue-graf-ca.pem".into()),
        ]),
        ..ConnectorSettings::default()
    };
    let cfgs = resolve_grafana_instances(&test_settings, &HashMap::new());
    assert_eq!(cfgs[0].ca_bundle.as_deref(), Some("/etc/ssl/org-ca.pem"));

    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let mut s = state.snapshot().unwrap().settings.clone();
    let policy = state.snapshot().unwrap().policy.clone();
    let prefs = state.snapshot().unwrap().preferences.clone();
    let branding = state.snapshot().unwrap().branding.clone();
    s.custom_fields
        .insert("grafana_ca_bundle".into(), "/tmp/rogue-graf-ca.pem".into());
    let save_err = save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: s,
            policy,
            preferences: prefs,
            branding,
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err();
    assert!(
        save_err.contains("locked by administrator policy"),
        "got: {save_err}"
    );

    let st_err = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("grafana_ca_bundle".into(), "/tmp/rogue-graf-ca.pem".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(
        st_err.contains("locked by administrator policy"),
        "got: {st_err}"
    );
}
