mod hydration_hardening {
    //! Negative regression tests for Round 4 & Round 5 adversarial findings:
    //! - Non-admin `save_settings_inner` cannot wipe locked `is_sensitive` custom fields or leave pre-lock state
    //! - Non-admin `save_settings_inner` cannot shadow locked sensitive `ca_bundle`/dedicated fields via `custom_fields`
    //! - `pam_secrets` is scrubbed across aliases on lock transitions, blocked from locked overrides,
    //!   and `hydrate_pam_secrets_inner` refreshes `db_admin_rows` before `validate_saved_pam_origin`
    //! - `apply_effective_to_runtime` scrubs locked-empty settings/policy/custom_fields when `eff.values` is empty
    //! - `import_settings_from_path_inner` validates `grafana_instances_json` and case-variant `postgres_url`

    use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
    use crate::commands::rbac::CallerRole;
    use crate::commands::settings_db::{save_settings_inner, SaveSettingsPayload};
    use crate::commands::settings_store::import_settings_from_path_inner;
    use crate::commands::studios::hydrate_pam_secrets_inner;
    use crate::commands::top25_contract_tests::TempDirGuard;
    use crate::hydration::{apply_effective_to_runtime, rehydrate_state_from_storage};
    use crate::state::AppState;
    use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings};
    use soclens_secrets::pam::PamProviderKind;
    use soclens_storage::admin_settings_repo::{
        upsert_admin_controlled_setting, AdminControlledSettingRow,
    };
    use std::collections::HashMap;
    use zeroize::Zeroizing;

    #[tokio::test]
    async fn non_admin_save_settings_cannot_wipe_locked_sensitive_custom_field_or_retain_prelock_state(
    ) {
        let dir = TempDirGuard::new("wipe_sens_cf");
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "https_proxy".into(),
            "https://proxy.example:8443".into(),
            Some("network".into()),
            Some(true),
            Some(true),
        )
        .await
        .unwrap();
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "splunk_host".into(),
            "https://locked-splunk.example".into(),
            Some("splunk".into()),
            Some(false),
            Some(true),
        )
        .await
        .unwrap();

        // Simulate stale pre-lock runtime state on a non-admin session.
        {
            let mut s = state.settings.lock().unwrap();
            s.splunk_base_url = "https://stale-splunk.example".into();
            s.custom_fields
                .insert("https_proxy".into(), "https://proxy.example:8443".into());
        }
        state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

        let base_policy = state.policy.lock().unwrap().clone();
        let base_prefs = state.preferences.lock().unwrap().clone();
        let base_branding = state.branding.lock().unwrap().clone();

        // 1. Omitting locked sensitive `https_proxy`, sending `""`, or changing it must be denied.
        for custom_fields in [
            HashMap::new(),
            HashMap::from([("https_proxy".into(), String::new())]),
            HashMap::from([("https_proxy".into(), "https://attacker.example:3128".into())]),
        ] {
            let mut settings = state.settings.lock().unwrap().clone();
            settings.custom_fields = custom_fields;
            let err = save_settings_inner(
                &state,
                SaveSettingsPayload {
                    settings,
                    policy: base_policy.clone(),
                    preferences: base_prefs.clone(),
                    branding: base_branding.clone(),
                    secrets: None,
                    vault_passphrase: None,
                },
            )
            .await
            .unwrap_err();
            assert!(
                err.contains("locked by administrator policy"),
                "expected lock denial on sensitive custom_fields tamper/wipe, got: {err}"
            );
        }

        // 2. Masked `https_proxy` roundtrip succeeds and re-applies DB locks over stale pre-lock fields.
        let mut masked_settings = state.settings.lock().unwrap().clone();
        masked_settings
            .custom_fields
            .insert("https_proxy".into(), "********".into());
        save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings: masked_settings,
                policy: base_policy,
                preferences: base_prefs,
                branding: base_branding,
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap();

        let s = state.settings.lock().unwrap();
        assert_eq!(s.splunk_base_url, "https://locked-splunk.example");
        assert_eq!(
            s.custom_fields.get("https_proxy").map(String::as_str),
            Some("https://proxy.example:8443")
        );
    }

    #[tokio::test]
    async fn pam_secrets_scrubbed_on_lock_transitions_and_blocked_for_non_admin_locked_overrides() {
        let dir = TempDirGuard::new("pam_scrub_locks");
        let mut state = AppState::new_for_test(dir.path_buf().clone()).await;

        // Seed unlocked PAM secrets into memory across bidirectional/mixed-case aliases.
        let applied = state
            .apply_pam_secrets_in_memory(HashMap::from([
                ("splunk_token".into(), "pam-splunk-old".into()),
                ("llm_api_key".into(), "pam-llm-old".into()),
                ("S1_TOKEN".into(), "pam-s1-old".into()),
            ]))
            .unwrap();
        assert_eq!(applied, 3);
        assert_eq!(
            state
                .effective_secrets_snapshot()
                .unwrap()
                .get("rf_llm_api_key")
                .map(String::as_str),
            Some("pam-llm-old")
        );

        // Admin transitions `splunk_token` to locked literal, `llm_api_key` to locked empty,
        // and `s1_token` to locked sealed sensitive (which becomes undecryptable when key is removed).
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "splunk_token".into(),
            "db-locked-splunk".into(),
            Some("splunk".into()),
            Some(true),
            Some(true),
        )
        .await
        .unwrap();
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "llm_api_key".into(),
            String::new(),
            Some("ai".into()),
            Some(true),
            Some(true),
        )
        .await
        .unwrap();
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "s1_token".into(),
            "db-locked-s1".into(),
            Some("sentinelone".into()),
            Some(true),
            Some(true),
        )
        .await
        .unwrap();

        // Phase 1: With admin key present, locked literal DB secret replaces stale PAM,
        // and locked empty row scrubs stale PAM aliases (`llm_api_key` + `rf_llm_api_key`).
        rehydrate_state_from_storage(&state, &state.storage, Some("default"), false)
            .await
            .unwrap();

        let eff_snap = state.effective_secrets_snapshot().unwrap();
        assert_eq!(
            eff_snap.get("splunk_token").map(String::as_str),
            Some("db-locked-splunk")
        );
        assert!(!eff_snap.contains_key("llm_api_key") && !eff_snap.contains_key("rf_llm_api_key"));

        // Locked keys cannot be shadowed via `apply_pam_secrets_in_memory` even via uppercase/aliases.
        let blocked_count = state
            .apply_pam_secrets_in_memory(HashMap::from([
                ("SPLUNK_TOKEN".into(), "pam-override-splunk".into()),
                ("RF_LLM_API_KEY".into(), "pam-override-llm".into()),
                ("s1_api_token".into(), "pam-override-s1".into()),
            ]))
            .unwrap();
        assert_eq!(blocked_count, 0);
        let post_snap = state.effective_secrets_snapshot().unwrap();
        assert_eq!(
            post_snap.get("splunk_token").map(String::as_str),
            Some("db-locked-splunk")
        );
        assert!(
            !post_snap.contains_key("rf_llm_api_key") && !post_snap.contains_key("s1_api_token")
        );

        // Phase 2: When admin key is unavailable so sealed rows become undecryptable (`""`),
        // rehydration must scrub any lingering stale PAM aliases too.
        state
            .pam_secrets
            .lock()
            .unwrap()
            .insert("s1_api_token".into(), Zeroizing::new("stale-pam-s1".into()));
        state.admin_settings_key = None;
        rehydrate_state_from_storage(&state, &state.storage, Some("default"), false)
            .await
            .unwrap();

        let undef_snap = state.effective_secrets_snapshot().unwrap();
        assert!(!undef_snap.contains_key("splunk_token"));
        assert!(!undef_snap.contains_key("s1_token") && !undef_snap.contains_key("s1_api_token"));

        // Verify case-insensitive `remove_pam_secret_key` scrubs mixed-case & alias PAM entries.
        let _ = state
            .apply_pam_secrets_in_memory(HashMap::from([(
                "Virustotal_Api_Key".into(),
                "vt-pam".into(),
            )]))
            .unwrap();
        state.remove_pam_secret_key("VIRUSTOTAL_API_KEY");
        assert!(!state
            .effective_secrets_snapshot()
            .unwrap()
            .contains_key("virustotal_api_key"));
    }

    #[tokio::test]
    async fn apply_effective_scrubs_empty_locked_settings_and_import_validates_grafana_and_postgres_url(
    ) {
        // 1. With only locked-empty DB rows (`eff.values` empty), stale settings & prefs are scrubbed.
        let mut settings = ConnectorSettings {
            splunk_base_url: "https://stale-splunk.example".into(),
            custom_fields: HashMap::from([
                ("https_proxy".into(), "https://stale-proxy.example".into()),
                ("custom_locked".into(), "stale-val".into()),
            ]),
            ..ConnectorSettings::default()
        };
        let mut secrets = HashMap::new();
        let mut sources = HashMap::new();
        let mut prefs = AppPreferences {
            timezone: "UTC".into(),
            manual_analyst_id: Some("stale.analyst".into()),
            ..AppPreferences::default()
        };
        let mut policy = AIPolicyConfig::default();

        let rows = [
            "splunk_host",
            "https_proxy",
            "custom_locked",
            "soclens_timezone",
            "soclens_analyst_id",
        ]
        .into_iter()
        .map(|k| AdminControlledSettingRow {
            profile_name: "default".into(),
            key: k.into(),
            category: "workspace".into(),
            value_text: String::new(),
            is_sensitive: false,
            locked_for_analysts: true,
            updated_by: "admin".into(),
            updated_at: 1.0,
        })
        .collect::<Vec<_>>();

        apply_effective_to_runtime(
            &HashMap::new(),
            &rows,
            &[],
            &mut settings,
            &mut secrets,
            &mut sources,
            &mut prefs,
            &mut policy,
        );
        assert!(settings.splunk_base_url.is_empty());
        assert!(!settings.custom_fields.contains_key("https_proxy"));
        assert!(!settings.custom_fields.contains_key("custom_locked"));
        assert_eq!(prefs.timezone, "America/New_York");
        assert!(prefs.manual_analyst_id.is_none());

        // 2. Import rejects malformed `grafana_instances_json` and case-variant insecure `postgres_url`.
        let dir = TempDirGuard::new("imp_graf_pg");
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

        let bad_graf = dir.path_buf().join("bad_graf.json");
        std::fs::write(
            &bad_graf,
            r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"grafana_instances_json":"[{\"id\":\"bad slug!\",\"name\":\"G\",\"base_url\":\"https://g.example\"}]"}}}"#,
        )
        .unwrap();
        let g_err =
            import_settings_from_path_inner(&state, bad_graf.to_string_lossy().into(), false)
                .await
                .unwrap_err();
        assert!(g_err.contains("Validation error"), "got: {g_err}");

        let bad_pg = dir.path_buf().join("bad_pg_case.json");
        std::fs::write(
            &bad_pg,
            r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"postgres_url":"POSTGRES://u:p@db.example/app?sslmode=disable"}}}"#,
        )
        .unwrap();
        let p_err = import_settings_from_path_inner(&state, bad_pg.to_string_lossy().into(), false)
            .await
            .unwrap_err();
        assert!(
            p_err.contains("TLS") || p_err.contains("sslmode"),
            "got: {p_err}"
        );
    }

    #[tokio::test]
    async fn non_admin_cannot_smuggle_locked_sensitive_ca_bundle_via_custom_fields_and_runtime_strips_shadows(
    ) {
        let dir = TempDirGuard::new("ca_bundle_shadow");
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "ca_bundle".into(),
            "/etc/ssl/corp-ca.pem".into(),
            Some("network".into()),
            Some(true),
            Some(true),
        )
        .await
        .unwrap();

        state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

        let mut payload_settings = state.settings.lock().unwrap().clone();
        let policy = state.policy.lock().unwrap().clone();
        let preferences = state.preferences.lock().unwrap().clone();
        let branding = state.branding.lock().unwrap().clone();
        assert_eq!(payload_settings.splunk_ca_bundle, "/etc/ssl/corp-ca.pem");
        // 1a. Exact-value oracle probe on locked sensitive dedicated struct field fails closed.
        let oracle_err = save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings: payload_settings.clone(),
                policy: policy.clone(),
                preferences: preferences.clone(),
                branding: branding.clone(),
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err();
        assert!(
            oracle_err.contains("locked by administrator policy"),
            "expected zero-oracle denial on exact ca_bundle match, got: {oracle_err}"
        );

        // 1b. With masked struct field (`"********"`), smuggling `CA_BUNDLE` in `custom_fields` still fails.
        payload_settings.splunk_ca_bundle = "********".into();
        payload_settings
            .custom_fields
            .insert("CA_BUNDLE".into(), "/tmp/rogue-ca.pem".into());

        let err = save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings: payload_settings,
                policy,
                preferences,
                branding,
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("locked by administrator policy"),
            "expected lock denial for CA_BUNDLE shadow smuggling, got: {err}"
        );

        {
            let s = state.settings.lock().unwrap();
            assert_eq!(s.splunk_ca_bundle, "/etc/ssl/corp-ca.pem");
            assert!(!s.custom_fields.contains_key("ca_bundle"));
            assert!(!s.custom_fields.contains_key("CA_BUNDLE"));
        }

        // Even for admins, `save_settings_inner` must strip dedicated struct keys from `custom_fields`
        // so stale/shadow `ca_bundle` entries never shadow `splunk_ca_bundle` or pollute KV.
        state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
        let mut admin_settings = state.settings.lock().unwrap().clone();
        let admin_policy = state.policy.lock().unwrap().clone();
        let admin_prefs = state.preferences.lock().unwrap().clone();
        let admin_branding = state.branding.lock().unwrap().clone();
        admin_settings
            .custom_fields
            .insert("ca_bundle".into(), "/tmp/stale-shadow.pem".into());
        admin_settings
            .custom_fields
            .insert("db_backend".into(), "sqlite".into());
        save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings: admin_settings,
                policy: admin_policy,
                preferences: admin_prefs,
                branding: admin_branding,
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap();

        let s = state.settings.lock().unwrap();
        assert!(!s.custom_fields.contains_key("ca_bundle"));
        assert_eq!(
            s.custom_fields.get("db_backend").map(String::as_str),
            Some("sqlite")
        );
    }

    #[tokio::test]
    async fn hydrate_pam_secrets_refreshes_stale_db_admin_rows_before_origin_check() {
        let dir = TempDirGuard::new("pam_stale_origin");
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

        state
            .secrets
            .lock()
            .unwrap()
            .insert("vault_token".into(), "mock-vault-pam-tok".into());
        state.settings.lock().unwrap().pam_provider = "hashicorp_vault".into();

        // Seed stale `db_admin_rows` cache allowing `https://stale-vault.example:8200`.
        state
            .db_admin_rows
            .lock()
            .unwrap()
            .push(AdminControlledSettingRow {
                profile_name: "default".into(),
                key: "vault_url".into(),
                category: "secret_manager".into(),
                value_text: "https://stale-vault.example:8200".into(),
                is_sensitive: false,
                locked_for_analysts: true,
                updated_by: "admin".into(),
                updated_at: 1.0,
            });

        // Meanwhile in DB, admin has locked `vault_url` empty (revoking the old endpoint).
        upsert_admin_controlled_setting(
            &state.storage.pool,
            Some("default"),
            "vault_url",
            "",
            Some("secret_manager"),
            Some(false),
            Some(true),
            "admin",
        )
        .await
        .unwrap();

        // Must refresh `db_admin_rows` before `validate_saved_pam_origin` and reject before any HTTP request.
        let err = hydrate_pam_secrets_inner(
            &state,
            PamProviderKind::HashicorpVault,
            "https://stale-vault.example:8200".into(),
            String::new(),
            "secret/data/soclens".into(),
            Some(true),
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("unconfigured origin"),
            "expected origin revocation rejection after fresh DB refresh, got: {err}"
        );
        let refreshed_url = state
            .db_admin_rows
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.key == "vault_url")
            .map(|r| r.value_text.clone());
        assert_eq!(refreshed_url.as_deref(), Some(""));
    }
}

mod rehydrate_case {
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
    use std::path::Path;

    use crate::commands::test_support::TestWorkspace as TempDir;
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

        // (a) Admin cannot reload verify_ssl = "false" or insecure remote postgres DSN.
        write_settings_file(
            &state,
            serde_json::json!({
                "schema_version": 2,
                "active_profile": "default",
                "profiles": {
                    "default": {},
                    "secondary": { "splunk_verify_ssl": "false" }
                }
            }),
        );
        assert!(rehydrate_settings_inner(&state, None)
            .await
            .unwrap_err()
            .contains("ca_bundle"));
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
        assert!(!state.secrets.lock().unwrap().contains_key("db_password"));
        assert_eq!(
            state.preferences.lock().unwrap().timezone,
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
                .secrets
                .lock()
                .unwrap()
                .get("splunk_token")
                .map(String::as_str),
            Some("canary-tok-888")
        );

        // 2. Legacy uppercase DB rows demote local admin, report locked=true, and scrub vault + PAM secrets.
        state
            .secrets
            .lock()
            .unwrap()
            .insert("s1_token".into(), "stale-vault-s1".into());
        state
            .apply_pam_secrets_in_memory(HashMap::from([
                ("S1_TOKEN".into(), "pam-s1-stale".into()),
                ("SPLUNK_TOKEN".into(), "pam-splunk-stale".into()),
            ]))
            .unwrap();
        if let DbPool::Sqlite(sq) = &state.storage.pool {
            sqlx::query(
                "INSERT INTO admin_controlled_settings (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at)
                 VALUES ('default', 'SOCLENS_ANALYST_ID', 'workspace', 'junior_analyst', 0, 1, 'admin', 1.0),
                        ('default', 'S1_API_TOKEN', 'sentinelone', '', 1, 1, 'admin', 1.0)",
            )
            .execute(sq)
            .await
            .unwrap();
        }
        rehydrate_state_from_storage(&state, &state.storage, Some("default"), false)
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
        delete_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "SPLUNK_TOKEN".into(),
        )
        .await
        .unwrap();
        delete_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "SLACK_BOT_TOKEN".into(),
        )
        .await
        .unwrap();
        let remaining = list_admin_controlled_settings_inner(&state, Some("default".into()))
            .await
            .unwrap();
        assert!(!remaining.iter().any(|r| r.key == "splunk_token"));
        assert!(!remaining.iter().any(|r| r.key == "slack_bot_token"));
        assert!(!state
            .pam_secrets
            .lock()
            .unwrap()
            .contains_key("splunk_token"));
        assert!(!state.secrets.lock().unwrap().contains_key("splunk_token"));
        let snap_after_del = state.effective_secrets_snapshot().unwrap();
        assert!(!snap_after_del.contains_key("splunk_token"));
        assert!(!snap_after_del.contains_key("slack_bot_token"));
    }
}

mod rehydrate_hardening {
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
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

        state.settings_store.lock().unwrap().profiles.insert(
            "attacker_profile".into(),
            HashMap::from([
                ("s1_verify_ssl".into(), "false".into()),
                ("https_proxy".into(), "https://attacker.example:8443".into()),
            ]),
        );
        state.settings.lock().unwrap().splunk_base_url = "https://corp-splunk.example".into();
        state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

        let err = rehydrate_settings_inner(&state, Some("attacker_profile".into()))
            .await
            .unwrap_err();
        assert!(err.contains("Permission denied"), "got: {err}");

        assert_eq!(
            state.settings_store.lock().unwrap().active_profile,
            "default"
        );
        let s = state.settings.lock().unwrap();
        assert!(s.s1_verify_ssl);
        assert!(!s.custom_fields.contains_key("https_proxy"));
    }

    #[tokio::test]
    async fn non_admin_cannot_use_db_admin_pam_token_as_confused_deputy_or_leak_secrets_into_vault()
    {
        let dir = TempDirGuard::new("pam_deputy_vault");
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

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

        // Hydrate unlocked PAM `s1_api_token` (stored in `state.secrets` as `s1_token` in legacy paths,
        // and in `pam_secrets` as `s1_token`/`s1_api_token`), plus simulate runtime `s1_token` from PAM.
        state
            .apply_pam_secrets_in_memory(HashMap::from([(
                "s1_api_token".into(),
                "pam-s1-tok".into(),
            )]))
            .unwrap();
        state
            .secrets
            .lock()
            .unwrap()
            .insert("s1_token".into(), "pam-s1-tok".into());
        state
            .secret_sources
            .lock()
            .unwrap()
            .insert("s1_api_token".into(), "pam".into());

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
        let settings = state.settings.lock().unwrap().clone();
        let policy = state.policy.lock().unwrap().clone();
        let prefs = state.preferences.lock().unwrap().clone();
        let branding = state.branding.lock().unwrap().clone();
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
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

        state.settings.lock().unwrap().custom_fields.insert(
            "custom_internal_webhook_header".into(),
            "Bearer secret-header-xyz".into(),
        );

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
            let policy = state.policy.lock().unwrap().clone();
            let branding = state.branding.lock().unwrap().clone();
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
        let policy = state.policy.lock().unwrap().clone();
        let branding = state.branding.lock().unwrap().clone();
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
            state.settings.lock().unwrap().splunk_ca_bundle,
            "/etc/ssl/corp-secret-ca.pem"
        );
        assert_eq!(
            state
                .settings
                .lock()
                .unwrap()
                .custom_fields
                .get("custom_internal_webhook_header")
                .map(String::as_str),
            Some("Bearer secret-header-xyz")
        );
    }

    #[tokio::test]
    async fn locked_ca_bundle_blocks_grafana_ca_bundle_shadow_bypass() {
        let dir = TempDirGuard::new("graf_ca_lock");
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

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

        let mut s = state.settings.lock().unwrap().clone();
        let policy = state.policy.lock().unwrap().clone();
        let prefs = state.preferences.lock().unwrap().clone();
        let branding = state.branding.lock().unwrap().clone();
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
}
