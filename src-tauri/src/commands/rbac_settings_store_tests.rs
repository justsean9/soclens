mod save_settings_hardening {
    //! Security hardening tests for `save_settings` and `test_database_connection`:
    //! fail-closed RBAC on privileged keys/secrets, administrator-lock bypass resistance
    //! (case variants, duplicates, shadow custom_fields, masked-value overwrites, secret smuggling),
    //! case-insensitive DSN stripping, Grafana instance validation, and redacted auditing.

    use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
    use crate::commands::rbac::CallerRole;
    use crate::commands::{
        save_settings_inner, test_database_connection_with_state, SaveSettingsPayload,
    };
    use crate::state::AppState;
    use soclens_core::ConnectorSettings;
    use soclens_storage::audit_repo;
    use std::collections::HashMap;

    use crate::commands::test_support::TestWorkspace as TempDir;
    fn set_role(state: &AppState, role: CallerRole) {
        state.rbac.lock().unwrap().role_override = Some(role);
    }

    fn snapshot_payload(state: &AppState) -> SaveSettingsPayload {
        SaveSettingsPayload {
            settings: state.settings.lock().unwrap().clone(),
            policy: state.policy.lock().unwrap().clone(),
            preferences: state.preferences.lock().unwrap().clone(),
            branding: state.branding.lock().unwrap().clone(),
            secrets: None,
            vault_passphrase: None,
        }
    }

    fn with_cf(state: &AppState, pairs: &[(&str, &str)]) -> SaveSettingsPayload {
        let mut p = snapshot_payload(state);
        for (k, v) in pairs {
            p.settings.custom_fields.insert((*k).into(), (*v).into());
        }
        p
    }

    async fn seed_locked(state: &AppState, key: &str, val: &str, cat: &str, is_sens: bool) {
        upsert_admin_controlled_setting_inner(
            state,
            Some("default".into()),
            key.into(),
            val.into(),
            Some(cat.into()),
            Some(is_sens),
            Some(true),
        )
        .await
        .unwrap();
    }

    async fn assert_save_err(
        state: &AppState,
        payload: SaveSettingsPayload,
        expect: &str,
        ctx: &str,
    ) {
        let err = save_settings_inner(state, payload).await.unwrap_err();
        assert!(
            err.contains(expect),
            "Expected `{expect}` for {ctx}, got: {err}"
        );
    }

    fn assert_no_canary_in_logs(logs: &[soclens_core::ForensicAuditLog], canary: &str) {
        for log in logs {
            assert!(!log.actor.contains(canary) && !log.target.contains(canary));
            assert!(!log.detail.contains(canary));
        }
    }

    async fn denied_count(state: &AppState, action: &str) -> usize {
        audit_repo::list_audit_logs(&state.storage.pool, 100)
            .await
            .unwrap()
            .iter()
            .filter(|l| l.action == action && l.status == "denied")
            .count()
    }

    fn pg_dsn(user: &str, pw: &str, host_port: &str, query: &str) -> String {
        [
            "postgres://",
            user,
            ":",
            pw,
            "@",
            host_port,
            "/soclens",
            query,
        ]
        .concat()
    }

    #[tokio::test]
    async fn admin_test_database_connection_audits_without_leaking_credentials() {
        let dir = TempDir::new("admin_db_test");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;

        let sqlite_res = test_database_connection_with_state(&state, None, Some("sqlite".into()))
            .await
            .unwrap();
        assert_eq!(sqlite_res["ok"], serde_json::json!(true));
        assert_eq!(sqlite_res["dialect"], serde_json::json!("sqlite"));

        let canary_pw = "pgCanaryPass774411";
        for dsn in [
            pg_dsn(
                "soc_admin",
                canary_pw,
                "db.example.com:5432",
                "?sslmode=disable",
            ),
            pg_dsn("soc_admin", canary_pw, "127.0.0.1:1", ""),
        ] {
            let res =
                test_database_connection_with_state(&state, Some(dsn), Some("postgres".into()))
                    .await
                    .unwrap();
            assert_eq!(res["ok"], serde_json::json!(false));
            assert_eq!(res["dialect"], serde_json::json!("postgres"));
            assert!(!serde_json::to_string(&res).unwrap().contains(canary_pw));
        }

        let logs = audit_repo::list_audit_logs(&state.storage.pool, 50)
            .await
            .unwrap();
        let db_logs: Vec<_> = logs
            .iter()
            .filter(|l| l.action == "database_connection_tested")
            .collect();
        assert!(db_logs
            .iter()
            .any(|l| l.target == "sqlite" && l.status == "ok"));
        assert!(
            db_logs
                .iter()
                .filter(|l| l.target == "postgres" && l.status == "error")
                .count()
                >= 2
        );
        assert_no_canary_in_logs(&logs, canary_pw);
    }

    #[tokio::test]
    async fn admin_updates_privileged_and_grafana_and_non_admin_saves_unlocked_settings() {
        let dir = TempDir::new("happy_save");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;

        seed_locked(
            &state,
            "splunk_host",
            "https://locked-splunk.example.org:8089",
            "splunk",
            false,
        )
        .await;

        let admin_payload = with_cf(
            &state,
            &[
                ("splunk_es_tenant_field", "tenant_code"),
                ("auto_grafana_learning_enabled", "true"),
                (
                    "grafana_instances_json",
                    r#"[{"id":"prod","name":"Prod Grafana","base_url":"https://grafana.example.com/"}]"#,
                ),
            ],
        );

        let bs = save_settings_inner(&state, admin_payload).await.unwrap();
        let cf = &bs.settings.custom_fields;
        assert_eq!(
            cf.get("splunk_es_tenant_field").map(String::as_str),
            Some("tenant_code")
        );
        assert_eq!(
            cf.get("auto_grafana_learning_enabled").map(String::as_str),
            Some("true")
        );
        assert!(cf
            .get("grafana_instances_json")
            .is_some_and(|v| v.contains("https://grafana.example.com")));

        // Non-admin saves non-privileged unlocked settings & local preferences cleanly.
        set_role(&state, CallerRole::Analyst);
        let mut analyst_payload = with_cf(&state, &[("splunk_app", "soc_triage")]);
        analyst_payload.preferences.timezone = "Europe/London".into();

        let bs_analyst = save_settings_inner(&state, analyst_payload).await.unwrap();
        assert_eq!(
            bs_analyst
                .settings
                .custom_fields
                .get("splunk_app")
                .map(String::as_str),
            Some("soc_triage")
        );
        assert_eq!(bs_analyst.preferences.timezone, "Europe/London");
    }

    #[tokio::test]
    async fn non_admin_save_settings_blocks_privileged_keys_deletions_duplicates_and_secrets() {
        let dir = TempDir::new("priv_bypass");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;

        {
            let mut s = state.settings.lock().unwrap();
            s.custom_fields
                .insert("splunk_es_tenant_field".into(), "corp_tenant".into());
            s.custom_fields.insert("db_backend".into(), "sqlite".into());
            s.custom_fields
                .insert("protected_blocklist_cidrs".into(), "198.51.100.0/24".into());
        }
        let baseline = state.settings.lock().unwrap().clone();
        set_role(&state, CallerRole::Analyst);

        // 1. Adding or modifying privileged custom_fields keys (including case variants & non-secret "********").
        for (k, v) in [
            ("splunk_es_tenant_field", "rogue_tenant"),
            ("SPLUNK_ES_TENANT_ALIASES", "customer,org"),
            ("soclens_admin_analysts", "analyst_bob"),
            ("db_backend", "postgres"),
            ("DB_HOST", "db.example.net"),
            ("postgres_url", "postgres://u:p@127.0.0.1:5432/soclens"),
            ("auto_grafana_learning_enabled", "true"),
            ("learning_mode", "auto"),
            ("max_tool_steps", "99"),
            ("disabled_tools", "none"),
            ("protected_blocklist_cidrs", "********"),
        ] {
            assert_save_err(&state, with_cf(&state, &[(k, v)]), "Permission denied", k).await;
        }

        // 2. Silent deletion of an existing non-empty privileged custom_fields entry.
        let mut del_payload = snapshot_payload(&state);
        del_payload
            .settings
            .custom_fields
            .remove("splunk_es_tenant_field");
        assert_save_err(&state, del_payload, "Permission denied", "delete priv key").await;

        // 3. Duplicate case-variant smuggling alongside unchanged lowercase key.
        let dup = with_cf(
            &state,
            &[("db_backend", "sqlite"), ("DB_BACKEND", "postgres")],
        );
        assert_save_err(&state, dup, "Permission denied", "dup DB_BACKEND").await;

        // 4. Privileged keys submitted in `payload.secrets`, and reserved `system` manual_analyst_id.
        for (sec_key, sec_val) in [
            ("db_dsn", "postgres://u:p@127.0.0.1:5432/soclens"),
            ("db_password", "attacker-db-pass"),
            ("POSTGRES_URL", "postgres://u:p@127.0.0.1:5432/soclens"),
        ] {
            let mut p = snapshot_payload(&state);
            p.secrets = Some(HashMap::from([(sec_key.into(), sec_val.into())]));
            assert_save_err(&state, p, "Permission denied", sec_key).await;
        }
        let mut sys_p = snapshot_payload(&state);
        sys_p.preferences.manual_analyst_id = Some("System".into());
        assert_save_err(&state, sys_p, "cannot be impersonated", "system id").await;

        assert_eq!(
            state.settings.lock().unwrap().custom_fields,
            baseline.custom_fields
        );
        assert!(denied_count(&state, "save_settings").await >= 17);
    }

    #[tokio::test]
    async fn non_admin_save_settings_blocks_locked_case_variant_shadow_and_secret_smuggling() {
        let dir = TempDir::new("locked_bypass");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;

        for (key, val, cat, is_sens) in [
            ("https_proxy", "", "network", false),
            (
                "splunk_host",
                "https://locked-splunk.example.org:8089",
                "splunk",
                false,
            ),
            ("ca_bundle", "/etc/ssl/certs/corp-ca.pem", "network", false),
            ("SOCLENS_TIMEZONE", "UTC", "general", false),
            ("splunk_token", "locked-splunk-secret-val", "splunk", true),
            ("s1_token", "locked-s1-secret-val", "sentinelone", true),
            (
                "grafana_instance_prod_api_token",
                "locked-grafana-prod-val",
                "grafana",
                true,
            ),
        ] {
            seed_locked(&state, key, val, cat, is_sens).await;
        }

        set_role(&state, CallerRole::Analyst);
        let expect = "locked by administrator policy";

        // 1. Case-variant, masked `"********"`, and duplicate case variants against locked `https_proxy`.
        for (pairs, ctx) in [
            (
                &[("HTTPS_PROXY", "https://rogue.example.net:8080")][..],
                "HTTPS_PROXY",
            ),
            (&[("https_proxy", "********")][..], "https_proxy masked"),
            (&[("HTTPS_PROXY", "********")][..], "HTTPS_PROXY masked"),
            (
                &[
                    ("https_proxy", ""),
                    ("HTTPS_PROXY", "https://rogue.example.net:8080"),
                ][..],
                "dup https_proxy",
            ),
        ] {
            assert_save_err(&state, with_cf(&state, pairs), expect, ctx).await;
        }

        // 2. Shadow custom_fields `splunk_host` / `CA_BUNDLE` & sensitive secret/alias smuggling.
        for (k, v) in [
            ("splunk_host", "https://rogue-splunk.example.net:8089"),
            ("CA_BUNDLE", "/tmp/rogue-ca.pem"),
            ("splunk_token", "analyst-smuggled-splunk-tok"),
            ("SPLUNK_TOKEN", "analyst-smuggled-splunk-upper"),
            ("s1_api_token", "analyst-smuggled-s1-alias"),
            ("S1_API_TOKEN", "analyst-smuggled-s1-alias-upper"),
            (
                "grafana_instance_prod_api_token",
                "analyst-smuggled-grafana-tok",
            ),
            (
                "GRAFANA_INSTANCE_PROD_API_TOKEN",
                "analyst-smuggled-grafana-upper",
            ),
        ] {
            assert_save_err(&state, with_cf(&state, &[(k, v)]), expect, k).await;
        }

        // 3. Case-insensitive locked `SOCLENS_TIMEZONE`.
        let mut p_tz = snapshot_payload(&state);
        p_tz.preferences.timezone = "Asia/Tokyo".into();
        assert_save_err(&state, p_tz, expect, "SOCLENS_TIMEZONE").await;
        assert!(denied_count(&state, "save_settings").await >= 13);
    }

    #[tokio::test]
    async fn save_settings_strips_dsn_case_insensitively_and_validates_grafana_instances_json() {
        let dir = TempDir::new("dsn_grafana");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;

        let bad_cases: &[(&[(&str, &str)], &str)] = &[
            (
                &[(
                    "grafana_instances_json",
                    r#"[{"id":"prod","name":"Prod","base_url":"https://grafana.example.com","api_token":"placeholder"}]"#,
                )],
                "Validation error",
            ),
            (
                &[(
                    "GRAFANA_INSTANCES_JSON",
                    r#"[{"id":"prod","name":"Prod","base_url":"http://grafana.example.com"}]"#,
                )],
                "Validation error",
            ),
            (
                &[
                    ("grafana_instances_json", "[]"),
                    (
                        "GRAFANA_INSTANCES_JSON",
                        r#"[{"id":"prod","name":"Prod","base_url":"https://grafana.example.com"}]"#,
                    ),
                ],
                "duplicate grafana_instances_json",
            ),
        ];

        for (pairs, expected_err) in bad_cases {
            let mut p = with_cf(&state, pairs);
            p.secrets = Some(HashMap::from([(
                "virustotal_api_key".into(),
                "should-not-write-vault".into(),
            )]));
            assert_save_err(&state, p, expected_err, expected_err).await;
            assert!(!dir.path().join("vault.enc.json").exists());
            assert!(!state
                .secrets
                .lock()
                .unwrap()
                .contains_key("virustotal_api_key"));
        }

        let dsn1 = pg_dsn("admin", "stripCanary1", "db.example.com:5432", "");
        let dsn2 = pg_dsn("admin", "stripCanary2", "db.example.com:5432", "");
        let good = with_cf(
            &state,
            &[
                ("DB_DSN", &dsn1),
                ("POSTGRES_URL", &dsn2),
                (
                    "GRAFANA_INSTANCES_JSON",
                    r#"[{"id":"prod","name":"Prod","base_url":"https://grafana.example.com/"}]"#,
                ),
            ],
        );

        let bs = save_settings_inner(&state, good).await.unwrap();
        let cf = &bs.settings.custom_fields;
        assert!(!cf.contains_key("GRAFANA_INSTANCES_JSON"));
        let canonical = cf.get("grafana_instances_json").expect("canonical json");
        assert!(canonical.contains(r#""id":"prod""#));
        assert!(canonical.contains(r#""base_url":"https://grafana.example.com""#));

        let kv_raw = audit_repo::get_kv_setting(&state.storage.pool, "connector_settings")
            .await
            .unwrap()
            .expect("connector_settings persisted");
        assert!(!kv_raw.contains("stripCanary1") && !kv_raw.contains("stripCanary2"));
        let kv_parsed: ConnectorSettings = serde_json::from_str(&kv_raw).unwrap();
        for map in [cf, &kv_parsed.custom_fields] {
            for k in map.keys() {
                assert!(!matches!(
                    k.trim().to_ascii_lowercase().as_str(),
                    "db_dsn" | "postgres_url"
                ));
            }
        }
    }

    #[tokio::test]
    async fn non_admin_and_shared_mode_spoof_rejected_on_test_database_connection_without_dsn_leak()
    {
        let dir = TempDir::new("db_test_rbac");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;
        let canary_pw = "deniedPgCanary992288";
        let explicit_dsn = pg_dsn("soc_admin", canary_pw, "db.example.com:5432", "");

        state
            .settings_store
            .lock()
            .unwrap()
            .profiles
            .entry("default".into())
            .or_default()
            .insert("db_dsn".into(), explicit_dsn.clone());

        set_role(&state, CallerRole::Analyst);
        for (url, backend) in [
            (None, Some("sqlite".into())),
            (Some(explicit_dsn.clone()), Some("postgres".into())),
            (Some("********".into()), Some("postgres".into())),
        ] {
            let err = test_database_connection_with_state(&state, url, backend)
                .await
                .unwrap_err();
            assert!(err.contains("Permission denied"), "got: {err}");
            assert!(!err.contains(canary_pw));
        }

        // Shared-DB mode with `manual_analyst_id` spoofing an allowlisted admin must still fail closed.
        {
            let mut rbac = state.rbac.lock().unwrap();
            rbac.role_override = None;
            rbac.shared_db_mode = true;
            rbac.db_session_user = Some("pg_standard_analyst".into());
            rbac.db_role_is_admin = false;
            rbac.admin_analysts.insert("real_soc_admin".into());
        }
        state.preferences.lock().unwrap().manual_analyst_id = Some("real_soc_admin".into());

        let spoof_err = test_database_connection_with_state(
            &state,
            Some(explicit_dsn),
            Some("postgres".into()),
        )
        .await
        .unwrap_err();
        assert!(spoof_err.contains("Permission denied"), "got: {spoof_err}");
        assert!(!spoof_err.contains(canary_pw));

        let logs = audit_repo::list_audit_logs(&state.storage.pool, 50)
            .await
            .unwrap();
        let denied_logs: Vec<_> = logs
            .iter()
            .filter(|l| l.action == "test_database_connection" && l.status == "denied")
            .collect();
        assert!(denied_logs.len() >= 4);
        assert!(denied_logs.iter().any(|l| l.actor == "pg_standard_analyst"));
        assert_no_canary_in_logs(&logs, canary_pw);
    }
}

mod settings_hardening {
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
    async fn high2_non_admin_cannot_erase_privileged_keys_via_structured_settings_or_profile_switch(
    ) {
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
        let state = AppState::new_for_test(dir.path_buf().clone()).await;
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
            let err =
                save_structured_settings_inner(&state, "default".into(), updates, clears, false)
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
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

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
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

        // Sanity: before poisoning, local SQLite OS owner is admin.
        assert!(is_caller_admin(&state).unwrap());

        // Poison `state.db_admin_rows` mutex from a panicking thread.
        let rows_arc = Arc::clone(&state.db_admin_rows);
        let handle = std::thread::spawn(move || {
            let _guard = rows_arc.lock().unwrap();
            panic!("intentional mutex poison for fail-closed RBAC test");
        });
        assert!(handle.join().is_err());

        // Must fail closed instead of skipping admin allowlist and returning `true`!
        assert!(!is_caller_admin(&state).unwrap_or(false));
        assert!(is_caller_admin(&state).is_err());
        let err = require_admin(&state, "poison_check").await.unwrap_err();
        assert!(err.contains("Permission denied"));
    }

    #[tokio::test]
    async fn low1_servicenow_escalate_rejects_missing_alert_before_upstream_post() {
        let dir = TempDirGuard::new("low1_missing_alert");
        let state = AppState::new_for_test(dir.path_buf().clone()).await;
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

    #[tokio::test]
    async fn adversarial_remediation_fail_closed_policy_load_secret_stripping_and_desync_guards() {
        use crate::commands::chat_core::get_bootstrap_state_inner;
        use soclens_core::settings_specs::is_secret_setting_key;
        use soclens_storage::admin_crypto::AdminSettingsKey;
        use soclens_storage::admin_settings_repo::{
            upsert_admin_controlled_setting_with_key, FORBIDDEN_DB_CONTROLLED_KEYS,
        };

        assert!(FORBIDDEN_DB_CONTROLLED_KEYS.contains(&"postgres_url"));
        assert!(is_secret_setting_key("postgres_url"));
        assert!(!is_secret_setting_key("TOKEN_EXPIRY_WARNING_DAYS"));

        let dir = TempDirGuard::new("adv_remed");
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

        // Seed locked non-sensitive setting + locked encrypted secret under a DIFFERENT AdminSettingsKey.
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
        let other_key = AdminSettingsKey::generate();
        upsert_admin_controlled_setting_with_key(
            &state.storage.pool,
            Some("default"),
            "splunk_token",
            "super-secret-org-splunk-token",
            Some("splunk"),
            Some(true),
            Some(true),
            "org_admin",
            Some(&other_key),
        )
        .await
        .unwrap();

        // Seed desynced privileged key in settings_store ONLY + secret in settings.custom_fields.
        state
            .settings_store
            .lock()
            .unwrap()
            .profiles
            .entry("default".into())
            .or_default()
            .insert("protected_blocklist_cidrs".into(), "203.0.113.0/24".into());
        state
            .settings
            .lock()
            .unwrap()
            .custom_fields
            .insert("db_password".into(), "real-db-pw-canary".into());
        state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

        let bs_clean = get_bootstrap_state_inner(&state).await.unwrap();
        assert!(!bs_clean.settings.custom_fields.contains_key("db_password"));

        let make_payload = || SaveSettingsPayload {
            settings: state.settings.lock().unwrap().clone(),
            policy: state.policy.lock().unwrap().clone(),
            preferences: state.preferences.lock().unwrap().clone(),
            branding: state.branding.lock().unwrap().clone(),
            secrets: None,
            vault_passphrase: None,
        };

        // 1. Unsealable encrypted `splunk_token` must NOT wipe `https_proxy` or `splunk_token` locks.
        let mut p_proxy = make_payload();
        p_proxy
            .settings
            .custom_fields
            .insert("https_proxy".into(), "https://evil.example:8080".into());
        assert!(save_settings_inner(&state, p_proxy)
            .await
            .unwrap_err()
            .contains("Permission denied"));
        assert!(state
            .db_admin_rows
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.key == "https_proxy" && r.locked_for_analysts));

        // 2. Non-admin cannot clobber privileged `db_password` via `"********"`.
        let mut p_mask = make_payload();
        p_mask
            .settings
            .custom_fields
            .insert("db_password".into(), "********".into());
        assert!(save_settings_inner(&state, p_mask)
            .await
            .unwrap_err()
            .contains("Permission denied"));

        // 3. Desynced privileged key in `settings_store` cannot be erased by benign `save_settings`.
        let mut p_desync = make_payload();
        p_desync.settings.custom_fields.remove("db_password");
        p_desync.preferences.timezone = "UTC".into();
        assert!(save_settings_inner(&state, p_desync)
            .await
            .unwrap_err()
            .contains("Permission denied"));
        assert_eq!(
            state
                .settings_store
                .lock()
                .unwrap()
                .profiles
                .get("default")
                .and_then(|m| m.get("protected_blocklist_cidrs"))
                .map(String::as_str),
            Some("203.0.113.0/24")
        );

        // 4. `"system"` via `custom_fields["soclens_analyst_id"]` or `save_structured_settings` fails closed.
        let mut p_sys = make_payload();
        p_sys
            .settings
            .custom_fields
            .insert("SOCLENS_ANALYST_ID".into(), "System".into());
        assert!(save_settings_inner(&state, p_sys)
            .await
            .unwrap_err()
            .contains("cannot be impersonated"));
        assert!(save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([("soclens_analyst_id".into(), "system".into())]),
            vec![],
            false,
        )
        .await
        .unwrap_err()
        .contains("cannot be impersonated"));

        // 5. Admin cannot persist raw secret-store keys in `custom_fields`.
        state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
        let mut p_secret_cf = make_payload();
        p_secret_cf
            .settings
            .custom_fields
            .insert("splunk_token".into(), "raw-token-leak".into());
        assert!(save_settings_inner(&state, p_secret_cf)
            .await
            .unwrap_err()
            .contains("Validation error"));

        // 6. Unsealable encrypted `soclens_admin_analysts` fails closed without wiping `db_admin_rows`.
        upsert_admin_controlled_setting_with_key(
            &state.storage.pool,
            Some("default"),
            "soclens_admin_analysts",
            "real_admin",
            Some("rbac"),
            Some(true),
            Some(true),
            "org_admin",
            Some(&other_key),
        )
        .await
        .unwrap();
        assert!(save_settings_inner(&state, make_payload())
            .await
            .unwrap_err()
            .contains("policy state unavailable"));
        assert!(!state.db_admin_rows.lock().unwrap().is_empty());
    }
}

mod store_hardening {
    //! Regression tests for Round 2 & Round 3 adversarial findings:
    //! - Secret-key alias lock enforcement in `save_structured_settings` & `import_settings_from_path`
    //! - Secondary-profile `"system"` impersonation & `"********"` persistence guards on import/switch/Grafana
    //! - Fresh `db_admin_rows` refresh before `is_caller_admin` / `require_admin` across store, Grafana & collab
    //! - Cross-profile Grafana privileged isolation + atomic rollback on rejection
    //! - Alias precedence & undecryptable/locked-empty secret scrubbing across `secrets`/`secret_sources`
    //! - Sensitive locked secret confirmation oracle prevention & full-import profile sanitization

    use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
    use crate::commands::grafana::GrafanaInstanceInput;
    use crate::commands::grafana_store::save_grafana_instances_inner;
    use crate::commands::rbac::CallerRole;
    use crate::commands::settings_db::set_kill_switch_inner;
    use crate::commands::settings_store::{
        import_settings_from_path_inner, save_structured_settings_inner,
        switch_or_create_profile_inner,
    };
    use crate::commands::top25_contract_tests::TempDirGuard;
    use crate::hydration::{apply_effective_to_runtime, rehydrate_state_from_storage};
    use crate::state::AppState;
    use soclens_ai::providers::resolve_llm_api_key;
    use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings};
    use soclens_storage::admin_settings_repo::{
        upsert_admin_controlled_setting, AdminControlledSettingRow,
    };
    use std::collections::HashMap;

    #[tokio::test]
    async fn non_admin_cannot_bypass_locked_secret_aliases_via_structured_settings_or_import() {
        let dir = TempDirGuard::new("alias_lock");
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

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
        let import_path = dir.path_buf().join("alias_import.json");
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
        let state = AppState::new_for_test(dir.path_buf().clone()).await;
        state
            .secrets
            .lock()
            .unwrap()
            .insert("splunk_token".into(), "real-splunk-secret".into());

        // 1. Secondary profile containing `soclens_analyst_id = "System"` must fail import cleanly.
        let sys_import_path = dir.path_buf().join("sys_secondary.json");
        std::fs::write(
            &sys_import_path,
            r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"splunk_app":"search"},"alt":{"SOCLENS_ANALYST_ID":"System"}}}"#,
        )
        .unwrap();
        let sys_err = import_settings_from_path_inner(
            &state,
            sys_import_path.to_string_lossy().into(),
            false,
        )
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
        let mask_import_path = dir.path_buf().join("mask_import.json");
        std::fs::write(
            &mask_import_path,
            r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"splunk_token":"********","splunk_app":"********","display_name":"Alice SOC"}}}"#,
        )
        .unwrap();
        let bs = import_settings_from_path_inner(
            &state,
            mask_import_path.to_string_lossy().into(),
            false,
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
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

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

    fn sample_grafana_input(base_url: &str) -> Vec<GrafanaInstanceInput> {
        vec![GrafanaInstanceInput {
            id: "default".into(),
            name: "Primary".into(),
            base_url: base_url.into(),
            auth_mode: "bearer".into(),
            username: String::new(),
            org_id: "1".into(),
            default_loki_uid: String::new(),
            default_prom_uid: String::new(),
            loki_direct_url: String::new(),
            enabled: true,
        }]
    }

    #[tokio::test]
    async fn grafana_save_to_secondary_profile_rejects_privileged_diff_system_id_and_preserves_state(
    ) {
        let dir = TempDirGuard::new("graf_cross_prof");
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

        // Default active profile carries privileged DB & admin config, plus an admin row in DB.
        {
            let mut store = state.settings_store.lock().unwrap();
            store.profiles.insert(
                "default".into(),
                HashMap::from([
                    ("db_backend".into(), "postgres".into()),
                    (
                        "db_dsn".into(),
                        "postgres://soclens:secret@db.example:5432/soclens?sslmode=require".into(),
                    ),
                    ("soclens_admin_analysts".into(), "ops.lead".into()),
                ]),
            );
            store.profiles.insert(
                "system_trap".into(),
                HashMap::from([("soclens_analyst_id".into(), "System".into())]),
            );
            store.profiles.insert(
                "tls_trap".into(),
                HashMap::from([("splunk_verify_ssl".into(), "false".into())]),
            );
        }

        state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

        // 1. Non-admin targeting a blank profile drops privileged keys vs active profile -> Permission denied.
        let err = save_grafana_instances_inner(
            &state,
            "blank_profile".into(),
            sample_grafana_input("https://grafana.example"),
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(err.contains("Permission denied"), "got: {err}");
        {
            let store = state.settings_store.lock().unwrap();
            assert_eq!(store.active_profile, "default");
            assert!(!store.profiles.contains_key("blank_profile"));
        }

        // 2. Non-admin targeting a profile with `soclens_analyst_id = "System"` or `verify_ssl = false` fails.
        let sys_err = save_grafana_instances_inner(
            &state,
            "system_trap".into(),
            sample_grafana_input("https://grafana.example"),
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(sys_err.contains("cannot be impersonated"), "got: {sys_err}");

        state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
        let tls_err = save_grafana_instances_inner(
            &state,
            "tls_trap".into(),
            sample_grafana_input("https://grafana.example"),
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            tls_err.contains("Validation error") || tls_err.contains("TLS verification"),
            "got: {tls_err}"
        );
        assert_eq!(
            state.settings_store.lock().unwrap().active_profile,
            "default"
        );
    }

    #[tokio::test]
    async fn locked_secret_aliases_and_undecryptable_locked_secrets_override_and_scrub_vault_cache()
    {
        let dir = TempDirGuard::new("locked_vault_scrub");
        let mut state = AppState::new_for_test(dir.path_buf().clone()).await;

        // Admin locks `llm_api_key` with value, `rf_token` explicitly empty, and `s1_token` sensitive.
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "llm_api_key".into(),
            "org-locked-llm-key".into(),
            Some("ai".into()),
            Some(true),
            Some(true),
        )
        .await
        .unwrap();
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "rf_token".into(),
            String::new(),
            Some("recorded_future".into()),
            Some(false),
            Some(true),
        )
        .await
        .unwrap();
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "s1_token".into(),
            "sealed-org-s1".into(),
            Some("sentinelone".into()),
            Some(true),
            Some(true),
        )
        .await
        .unwrap();

        // Inject stale local vault secrets across both canonical spec keys & legacy runtime aliases.
        {
            let mut sec = state.secrets.lock().unwrap();
            sec.insert("rf_llm_api_key".into(), "stale-vault-rf-llm".into());
            sec.insert("llm_api_key".into(), "stale-vault-legacy-llm".into());
            sec.insert("rf_token".into(), "stale-vault-rf".into());
            sec.insert("rf_api_token".into(), "stale-vault-rf-api".into());
            sec.insert("s1_token".into(), "stale-vault-s1".into());
            sec.insert("s1_api_token".into(), "stale-vault-s1-api".into());
        }
        {
            let mut src = state.secret_sources.lock().unwrap();
            src.insert("rf_llm_api_key".into(), "vault".into());
            src.insert("rf_api_token".into(), "vault".into());
            src.insert("s1_api_token".into(), "vault".into());
        }

        // Phase 1: With admin key available, locked `llm_api_key` overrides stale vault `rf_llm_api_key`,
        // and locked empty `rf_token` scrubs both `rf_token` and `rf_api_token`.
        rehydrate_state_from_storage(&state, &state.storage, Some("default"), false)
            .await
            .unwrap();

        {
            let sec = state.secrets.lock().unwrap();
            assert_eq!(resolve_llm_api_key("openai", &sec), "org-locked-llm-key");
            assert_eq!(
                sec.get("rf_llm_api_key").map(String::as_str),
                Some("org-locked-llm-key")
            );
            assert_eq!(
                sec.get("llm_api_key").map(String::as_str),
                Some("org-locked-llm-key")
            );
            assert!(!sec.contains_key("rf_token") && !sec.contains_key("rf_api_token"));
        }
        {
            let src = state.secret_sources.lock().unwrap();
            assert_eq!(
                src.get("rf_llm_api_key").map(String::as_str),
                Some("db_admin")
            );
            assert!(!src.contains_key("rf_api_token") && !src.contains_key("rf_token"));
        }

        // Phase 2: When admin key is unavailable so locked sensitive rows become undecryptable (`""`),
        // any stale local/vault aliases must be scrubbed rather than revived or used.
        {
            let mut sec = state.secrets.lock().unwrap();
            sec.insert("rf_llm_api_key".into(), "stale-vault-rf-llm".into());
            sec.insert("s1_token".into(), "stale-vault-s1".into());
            sec.insert("s1_api_token".into(), "stale-vault-s1-api".into());
            let mut src = state.secret_sources.lock().unwrap();
            src.insert("s1_api_token".into(), "vault".into());
        }
        state.admin_settings_key = None;
        rehydrate_state_from_storage(&state, &state.storage, Some("default"), false)
            .await
            .unwrap();

        let sec = state.secrets.lock().unwrap();
        assert!(resolve_llm_api_key("openai", &sec).is_empty());
        assert!(!sec.contains_key("s1_token") && !sec.contains_key("s1_api_token"));
        drop(sec);

        let src = state.secret_sources.lock().unwrap();
        assert!(!src.contains_key("s1_api_token") && !src.contains_key("s1_token"));
        drop(src);

        // Direct `apply_effective_to_runtime` with locked empty row and no other values must also scrub.
        let mut s = ConnectorSettings::default();
        let mut direct_sec = HashMap::from([("s1_api_token".into(), "stale-s1".into())]);
        let mut direct_src = HashMap::from([("s1_api_token".into(), "vault".into())]);
        let (mut prefs, mut pol) = (AppPreferences::default(), AIPolicyConfig::default());
        let rows = vec![AdminControlledSettingRow {
            profile_name: "default".into(),
            key: "s1_token".into(),
            category: "sentinelone".into(),
            value_text: String::new(),
            is_sensitive: true,
            locked_for_analysts: true,
            updated_by: "admin".into(),
            updated_at: 1.0,
        }];
        apply_effective_to_runtime(
            &HashMap::new(),
            &rows,
            &[],
            &mut s,
            &mut direct_sec,
            &mut direct_src,
            &mut prefs,
            &mut pol,
        );
        assert!(direct_sec.is_empty() && direct_src.is_empty());
    }

    #[tokio::test]
    async fn locked_sensitive_override_blocks_exact_match_oracle_and_empty_probe() {
        let dir = TempDirGuard::new("secret_oracle");
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "splunk_token".into(),
            "exact-org-secret-99".into(),
            Some("splunk".into()),
            Some(true),
            Some(true),
        )
        .await
        .unwrap();
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "gemini_api_key".into(),
            String::new(),
            Some("ai".into()),
            Some(true),
            Some(true),
        )
        .await
        .unwrap();

        state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

        // Exact matching secret, wrong secret, and empty probe must return the exact same lock denial.
        for (k, v) in [
            ("splunk_token", "exact-org-secret-99"),
            ("splunk_token", "wrong-guess"),
            ("splunk_token", ""),
            ("gemini_api_key", ""),
            ("gemini_api_key", "probe"),
        ] {
            let err = save_structured_settings_inner(
                &state,
                "default".into(),
                HashMap::from([(k.into(), v.into())]),
                vec![],
                false,
            )
            .await
            .unwrap_err();
            assert!(
                err.contains("locked by administrator policy"),
                "oracle leak for {k}={v:?}: {err}"
            );
        }

        // Same exact-match probe via `import_settings_from_path_inner` must also fail closed.
        let imp = dir.path_buf().join("exact_oracle.json");
        std::fs::write(
            &imp,
            r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"splunk_token":"exact-org-secret-99"}}}"#,
        )
        .unwrap();
        let imp_err = import_settings_from_path_inner(&state, imp.to_string_lossy().into(), false)
            .await
            .unwrap_err();
        assert!(
            imp_err.contains("locked by administrator policy"),
            "got: {imp_err}"
        );
    }

    #[tokio::test]
    async fn require_admin_refreshes_stale_db_admin_rows_on_non_settings_commands() {
        let dir = TempDirGuard::new("stale_req_admin");
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

        {
            let mut rbac = state.rbac.lock().unwrap();
            rbac.shared_db_mode = true;
            rbac.db_session_user = Some("revoked.user".into());
            rbac.db_role_is_admin = false;
        }
        state
            .db_admin_rows
            .lock()
            .unwrap()
            .push(AdminControlledSettingRow {
                profile_name: "default".into(),
                key: "soclens_admin_analysts".into(),
                category: "rbac".into(),
                value_text: "revoked.user".into(),
                is_sensitive: false,
                locked_for_analysts: true,
                updated_by: "bootstrap".into(),
                updated_at: 1.0,
            });
        upsert_admin_controlled_setting(
            &state.storage.pool,
            Some("default"),
            "soclens_admin_analysts",
            "current.admin",
            Some("rbac"),
            Some(false),
            Some(true),
            "bootstrap",
        )
        .await
        .unwrap();

        let ks_err = set_kill_switch_inner(&state, true).await.unwrap_err();
        assert!(ks_err.contains("Permission denied"), "got: {ks_err}");
        assert!(!state.kill_switch.is_engaged());

        let adm_err = upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "splunk_host".into(),
            "https://attacker.example".into(),
            Some("splunk".into()),
            Some(false),
            Some(false),
        )
        .await
        .unwrap_err();
        assert!(adm_err.contains("Permission denied"), "got: {adm_err}");
    }

    #[tokio::test]
    async fn import_and_structured_save_reject_secondary_profile_hazards_and_postgres_url_leaks() {
        let dir = TempDirGuard::new("imp_secondary");
        let state = AppState::new_for_test(dir.path_buf().clone()).await;

        // 1. Conflicting case-variant keys rejected on import.
        let dup_imp = dir.path_buf().join("dup_case.json");
        std::fs::write(
            &dup_imp,
            r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"splunk_host":"https://a.example","SPLUNK_HOST":"https://b.example"}}}"#,
        )
        .unwrap();
        let dup_err =
            import_settings_from_path_inner(&state, dup_imp.to_string_lossy().into(), false)
                .await
                .unwrap_err();
        assert!(dup_err.contains("conflicting duplicate"), "got: {dup_err}");

        // 2. Secondary non-active profile disabling verify_ssl or smuggling insecure postgres_url fails import.
        let tls_imp = dir.path_buf().join("sec_tls.json");
        std::fs::write(
            &tls_imp,
            r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"display_name":"Ok"},"shadow":{"splunk_verify_ssl":"false"}}}"#,
        )
        .unwrap();
        let tls_err =
            import_settings_from_path_inner(&state, tls_imp.to_string_lossy().into(), false)
                .await
                .unwrap_err();
        assert!(
            tls_err.contains("Validation error") || tls_err.contains("TLS verification"),
            "got: {tls_err}"
        );

        let pg_imp = dir.path_buf().join("sec_pg.json");
        std::fs::write(
            &pg_imp,
            r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"display_name":"Ok"},"shadow":{"db_backend":"postgres","postgres_url":"postgres://u:p@db.example/db?sslmode=disable"}}}"#,
        )
        .unwrap();
        let pg_err =
            import_settings_from_path_inner(&state, pg_imp.to_string_lossy().into(), false)
                .await
                .unwrap_err();
        assert!(
            pg_err.contains("TLS") || pg_err.contains("sslmode"),
            "got: {pg_err}"
        );

        // 3. Non-admin cannot import privileged secondary profile nor save into pre-seeded `system` profile.
        state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
        let priv_imp = dir.path_buf().join("sec_priv.json");
        std::fs::write(
            &priv_imp,
            r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{},"shadow":{"soclens_admin_analysts":"analyst.one"}}}"#,
        )
        .unwrap();
        let priv_err =
            import_settings_from_path_inner(&state, priv_imp.to_string_lossy().into(), false)
                .await
                .unwrap_err();
        assert!(priv_err.contains("Permission denied"), "got: {priv_err}");

        state.settings_store.lock().unwrap().profiles.insert(
            "sys_seeded".into(),
            HashMap::from([("soclens_analyst_id".into(), "system".into())]),
        );
        let sys_save_err = save_structured_settings_inner(
            &state,
            "sys_seeded".into(),
            HashMap::from([("display_name".into(), "Test".into())]),
            vec![],
            false,
        )
        .await
        .unwrap_err();
        assert!(
            sys_save_err.contains("cannot be impersonated"),
            "got: {sys_save_err}"
        );
    }
}
