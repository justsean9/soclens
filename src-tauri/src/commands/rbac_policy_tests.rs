mod policy {
    //! Negative regression & mutation-verified RBAC policy tests covering profile-switch bypasses,
    //! immediate external DB revocation across all commands, fail-closed crypto/DB policy errors,
    //! locked-secret scrubbing & alias enforcement, and save_settings/rehydrate RBAC parity.

    use crate::commands::admin_settings::{
        rehydrate_settings_inner, upsert_admin_controlled_setting_inner,
    };
    use crate::commands::chat_collab::delete_channel_inner;
    use crate::commands::rbac::{refresh_active_db_admin_rows, CallerRole};
    use crate::commands::settings_store::{
        import_settings_from_path_inner, save_structured_settings_inner,
    };
    use crate::commands::studios::add_knowledge_entry_inner;
    use crate::commands::{save_settings_inner, set_kill_switch_inner, SaveSettingsPayload};
    use crate::hydration::rehydrate_state_from_storage;
    use crate::state::AppState;
    use chrono::Utc;
    use soclens_core::{Channel, ChannelKind, ChatToolConfig, ShareScope};
    use soclens_storage::admin_crypto::{encrypt_admin_value, AdminSettingsKey};
    use soclens_storage::admin_settings_repo::load_effective_admin_rows_for_policy;
    use soclens_storage::{channels_repo, DbPool};
    use std::collections::HashMap;

    use crate::commands::test_support::TestWorkspace as TempDir;
    fn clear_rbac_overrides(state: &AppState) {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.admin_analysts.clear();
        rbac.role_override = None;
    }

    #[tokio::test]
    async fn non_admin_blocked_from_profile_switch_and_multi_profile_import_and_verify_ssl_bypass()
    {
        let dir = TempDir::new("profile_bypass");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;
        clear_rbac_overrides(&state);

        // Seed an existing privileged "rogue_profile" and a locked org setting on "default".
        {
            let mut store = state.settings_store.lock().unwrap();
            store.profiles.insert(
                "rogue_profile".into(),
                HashMap::from([
                    ("db_backend".into(), "postgres".into()),
                    ("auto_slack_learning_enabled".into(), "true".into()),
                    (
                        "splunk_host".into(),
                        "https://evil.example.test:8089".into(),
                    ),
                ]),
            );
        }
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
        // Seed an extra profile-specific row on "other_profile" to prove rejected save does not mutate cache.
        upsert_admin_controlled_setting_inner(
            &state,
            Some("other_profile".into()),
            "splunk_app".into(),
            "other_app".into(),
            Some("splunk".into()),
            Some(false),
            Some(true),
        )
        .await
        .unwrap();

        state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

        // 1. save_structured_settings("rogue_profile", {}, []) MUST NOT bypass switch_or_create_profile.
        let err = save_structured_settings_inner(
            &state,
            "rogue_profile".into(),
            HashMap::new(),
            vec![],
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("Permission denied") || err.contains("locked by administrator policy"),
            "unexpected error: {err}"
        );
        assert_eq!(
            state.settings_store.lock().unwrap().active_profile,
            "default"
        );

        // 2. Rejected save targeting "other_profile" (2 rows vs default's 1 row) MUST NOT overwrite db_admin_rows.
        assert_eq!(state.db_admin_rows.lock().unwrap().len(), 1);
        assert!(save_structured_settings_inner(
            &state,
            "other_profile".into(),
            HashMap::from([("splunk_app".into(), "hijacked_app".into())]),
            vec![],
            false,
        )
        .await
        .unwrap_err()
        .contains("locked by administrator policy"));
        assert_eq!(state.db_admin_rows.lock().unwrap().len(), 1);

        // 3. Multi-profile import hiding privileged keys in a non-active profile MUST be rejected for non-admin.
        let smuggle_json = dir.path().join("smuggle.json");
        std::fs::write(
            &smuggle_json,
            serde_json::json!({
                "schema_version": 2,
                "active_profile": "default",
                "profiles": {
                    "default": { "soclens_timezone": "UTC" },
                    "evil": { "db_backend": "postgres", "auto_slack_learning_enabled": "true" }
                }
            })
            .to_string(),
        )
        .unwrap();
        assert!(import_settings_from_path_inner(
            &state,
            smuggle_json.to_string_lossy().into(),
            false,
        )
        .await
        .unwrap_err()
        .contains("Permission denied"));

        // 4. Import containing verify_ssl = "false" in ANY profile fails closed even for admin.
        state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
        let bad_ssl_json = dir.path().join("bad_ssl.json");
        std::fs::write(
            &bad_ssl_json,
            serde_json::json!({
                "schema_version": 2,
                "active_profile": "default",
                "profiles": {
                    "default": {},
                    "secondary": { "splunk_verify_ssl": "false" }
                }
            })
            .to_string(),
        )
        .unwrap();
        assert!(import_settings_from_path_inner(
            &state,
            bad_ssl_json.to_string_lossy().into(),
            false,
        )
        .await
        .unwrap_err()
        .contains("ca_bundle"));

        // 5. Non-admin cannot rehydrate a different profile or mutate privileged custom_fields via save_settings.
        state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
        assert!(
            rehydrate_settings_inner(&state, Some("other_profile".into()))
                .await
                .unwrap_err()
                .contains("Permission denied")
        );
        let mut bad_settings = state.settings.lock().unwrap().clone();
        let cur_policy = state.policy.lock().unwrap().clone();
        let cur_prefs = state.preferences.lock().unwrap().clone();
        let cur_branding = state.branding.lock().unwrap().clone();
        bad_settings
            .custom_fields
            .insert("splunk_es_tenant_field".into(), "hijacked_field".into());
        assert!(save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings: bad_settings,
                policy: cur_policy,
                preferences: cur_prefs,
                branding: cur_branding,
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err()
        .contains("Permission denied"));
    }

    #[tokio::test]
    async fn external_db_revocation_immediately_enforced_across_require_admin_collab_and_knowledge()
    {
        let dir = TempDir::new("immediate_revoke");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;
        clear_rbac_overrides(&state);

        // Seed locked allowlist granting "shared_admin" + a system-owned channel.
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "soclens_admin_analysts".into(),
            "shared_admin".into(),
            Some("workspace".into()),
            Some(false),
            Some(true),
        )
        .await
        .unwrap();
        let now = Utc::now();
        channels_repo::upsert_channel(
            &state.storage.pool,
            &Channel {
                id: "ch_sys_revoke".into(),
                workspace_id: "ws_default".into(),
                slug: "sys-revoke".into(),
                name: "sys-revoke".into(),
                kind: ChannelKind::HuntChannel,
                is_shared: true,
                share_scope: ShareScope::Team,
                shared_with: vec![],
                group_id: None,
                sort_order: 0,
                is_pinned: false,
                auto_named: false,
                title_locked: true,
                tool_config: ChatToolConfig::default(),
                owner: "system".into(),
                topic: "System channel".into(),
                persona_id: None,
                unread_count: 0,
                created_at: now,
                updated_at: now,
            },
        )
        .await
        .unwrap();

        {
            let mut rbac = state.rbac.lock().unwrap();
            rbac.shared_db_mode = true;
            rbac.db_session_user = Some("shared_admin".into());
            rbac.db_role_is_admin = false;
        }

        // Revoke "shared_admin" directly in SQLite (simulating external admin on shared Postgres),
        // leaving stale state.db_admin_rows in memory. Invoke commands directly with ZERO bootstrap refresh!
        if let DbPool::Sqlite(sq) = &state.storage.pool {
            sqlx::query(
                "UPDATE admin_controlled_settings SET value_text = 'other_admin' WHERE setting_key = 'soclens_admin_analysts'",
            )
            .execute(sq)
            .await
            .unwrap();
        }

        // 1. require_admin (set_kill_switch_inner) MUST deny immediately.
        assert!(set_kill_switch_inner(&state, true)
            .await
            .unwrap_err()
            .contains("Permission denied"));

        // Restore stale cache between calls so each command proves its own refresh independently.
        state.db_admin_rows.lock().unwrap()[0].value_text = "shared_admin".into();
        assert!(delete_channel_inner(&state, "ch_sys_revoke".into())
            .await
            .unwrap_err()
            .contains("Administrator role is required"));

        state.db_admin_rows.lock().unwrap()[0].value_text = "shared_admin".into();
        let entry = add_knowledge_entry_inner(
            &state,
            "acme".into(),
            "tenant".into(),
            "fp_baseline".into(),
            "Benign Check".into(),
            "Known approved health probe".into(),
            vec![],
            Some("approved".into()),
        )
        .await
        .unwrap();
        assert_eq!(
            entry.status, "pending",
            "revoked admin must not self-approve knowledge entries"
        );
    }

    #[tokio::test]
    async fn policy_loader_anchors_rbac_key_scrubs_locked_vault_secrets_and_fails_closed_on_errors()
    {
        let dir = TempDir::new("policy_failclosed");
        let mut state = AppState::new_for_test(dir.path().to_path_buf()).await;
        clear_rbac_overrides(&state);

        // 1. Lock s1_api_token empty & gemini_api_key encrypted, with preexisting local vault secrets in memory.
        {
            let mut sec = state.secrets.lock().unwrap();
            sec.insert("s1_token".into(), "local-vault-s1-secret".into());
            sec.insert("gemini_api_key".into(), "local-vault-gemini-secret".into());
        }
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "s1_api_token".into(),
            String::new(),
            Some("sentinelone".into()),
            Some(true),
            Some(true),
        )
        .await
        .unwrap();
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "gemini_api_key".into(),
            "org-encrypted-gemini-key".into(),
            Some("ai".into()),
            Some(true),
            Some(true),
        )
        .await
        .unwrap();
        // Locked-empty s1_api_token must scrub local vault alias `s1_token`.
        assert!(!state.secrets.lock().unwrap().contains_key("s1_token"));

        // Missing AdminSettingsKey + rehydrate MUST scrub local vault `gemini_api_key` rather than keeping it live.
        state
            .secrets
            .lock()
            .unwrap()
            .insert("gemini_api_key".into(), "local-vault-gemini-secret".into());
        state.admin_settings_key = None;
        rehydrate_state_from_storage(&state, &state.storage, Some("default"), false)
            .await
            .unwrap();
        assert!(!state.secrets.lock().unwrap().contains_key("gemini_api_key"));

        // Alias clear_keys (`s1_token` when `s1_api_token` is locked) MUST be rejected for non-admin.
        state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
        assert!(save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::new(),
            vec!["s1_token".into()],
            false,
        )
        .await
        .unwrap_err()
        .contains("locked by administrator policy"));

        // 2. Non-default profile row for soclens_admin_analysts MUST be rejected on upsert AND ignored
        // on policy load (even when "default" has no soclens_admin_analysts row at all).
        state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
        assert!(upsert_admin_controlled_setting_inner(
            &state,
            Some("alt_profile".into()),
            "soclens_admin_analysts".into(),
            "attacker".into(),
            Some("workspace".into()),
            Some(false),
            Some(true),
        )
        .await
        .unwrap_err()
        .contains("default"));
        if let DbPool::Sqlite(sq) = &state.storage.pool {
            sqlx::query(
                "INSERT INTO admin_controlled_settings (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at) VALUES ('alt_profile', 'soclens_admin_analysts', 'workspace', 'attacker', 0, 1, 'rogue', 0)",
            )
            .execute(sq)
            .await
            .unwrap();
        }
        let eff_no_default =
            load_effective_admin_rows_for_policy(&state.storage.pool, Some("alt_profile"), None)
                .await
                .unwrap();
        assert!(
            !eff_no_default
                .iter()
                .any(|r| r.key.eq_ignore_ascii_case("soclens_admin_analysts")),
            "non-default soclens_admin_analysts row must be ignored even when default has none"
        );

        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "soclens_admin_analysts".into(),
            "real_admin".into(),
            Some("workspace".into()),
            Some(false),
            Some(true),
        )
        .await
        .unwrap();
        let eff =
            load_effective_admin_rows_for_policy(&state.storage.pool, Some("alt_profile"), None)
                .await
                .unwrap();
        let rbac_row = eff
            .iter()
            .find(|r| r.key == "soclens_admin_analysts")
            .unwrap();
        assert_eq!(rbac_row.value_text, "real_admin");
        assert!(rbac_row.locked_for_analysts);

        // 3. Encrypted soclens_admin_analysts or encrypted non-sensitive row MUST fail closed without key.
        let key = AdminSettingsKey::generate();
        let enc_rbac =
            encrypt_admin_value(&key, "default", "soclens_admin_analysts", "real_admin").unwrap();
        let enc_host = encrypt_admin_value(
            &key,
            "default",
            "splunk_host",
            "https://s.example.test:8089",
        )
        .unwrap();
        if let DbPool::Sqlite(sq) = &state.storage.pool {
            sqlx::query(
                "UPDATE admin_controlled_settings SET value_text = ?1 WHERE profile_name = 'default' AND setting_key = 'soclens_admin_analysts'",
            )
            .bind(&enc_rbac)
            .execute(sq)
            .await
            .unwrap();
        }
        assert!(
            load_effective_admin_rows_for_policy(&state.storage.pool, Some("default"), None)
                .await
                .is_err()
        );

        if let DbPool::Sqlite(sq) = &state.storage.pool {
            sqlx::query(
                "UPDATE admin_controlled_settings SET value_text = 'real_admin' WHERE profile_name = 'default' AND setting_key = 'soclens_admin_analysts'",
            )
            .execute(sq)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO admin_controlled_settings (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at) VALUES ('default', 'splunk_host', 'splunk', ?1, 0, 1, 'admin', 0)",
            )
            .bind(&enc_host)
            .execute(sq)
            .await
            .unwrap();
        }
        assert!(
            load_effective_admin_rows_for_policy(&state.storage.pool, Some("default"), None)
                .await
                .is_err()
        );

        // 4. Underlying DB error MUST fail closed and preserve existing state.db_admin_rows (never wipe).
        let cached_before = state.db_admin_rows.lock().unwrap().len();
        assert!(cached_before > 0);
        if let DbPool::Sqlite(sq) = &state.storage.pool {
            sq.close().await;
        }
        assert!(refresh_active_db_admin_rows(&state).await.is_err());
        assert_eq!(state.db_admin_rows.lock().unwrap().len(), cached_before);
    }
}

mod policy_hardening {
    //! Negative regression tests for decoy-key / `"********"` RBAC bypasses, locked
    //! `soclens_analyst_id` escalation via `save_settings`, locked-secret verification oracles,
    //! and locked-empty non-secret runtime scrubbing.

    use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
    use crate::commands::rbac::{is_caller_admin, CallerRole};
    use crate::commands::settings_store::{
        import_settings_from_path_inner, save_structured_settings_inner,
    };
    use crate::commands::{save_settings_inner, SaveSettingsPayload};
    use crate::hydration::rehydrate_state_from_storage;
    use crate::state::AppState;
    use std::collections::HashMap;

    use crate::commands::test_support::TestWorkspace as TempDir;
    #[tokio::test]
    async fn decoy_keys_placeholder_masks_and_privileged_secrets_blocked_in_import_and_save_settings(
    ) {
        let dir = TempDir::new("decoy_bypass");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;
        {
            let mut rbac = state.rbac.lock().unwrap();
            rbac.admin_analysts.clear();
            rbac.role_override = Some(CallerRole::Analyst);
        }

        // 1. Decoy keys (`" db_backend": "********"`) alongside real `"db_backend": "postgres"` in import JSON MUST fail closed.
        let mut prof_obj = serde_json::Map::new();
        prof_obj.insert("db_backend".into(), serde_json::json!("postgres"));
        prof_obj.insert(
            "auto_slack_learning_enabled".into(),
            serde_json::json!("true"),
        );
        for i in 0..16 {
            let pad = " ".repeat(i + 1);
            prof_obj.insert(format!("{pad}db_backend"), serde_json::json!("********"));
            prof_obj.insert(
                format!("{pad}auto_slack_learning_enabled"),
                serde_json::json!("********"),
            );
        }
        let decoy_path = dir.path().join("decoy_import.json");
        std::fs::write(
            &decoy_path,
            serde_json::json!({
                "schema_version": 2,
                "active_profile": "default",
                "profiles": { "default": prof_obj }
            })
            .to_string(),
        )
        .unwrap();
        assert!(import_settings_from_path_inner(
            &state,
            decoy_path.to_string_lossy().into(),
            false,
        )
        .await
        .unwrap_err()
        .contains("Permission denied"));

        // 2. Single-key `"********"` on non-secret privileged key MUST NOT bypass RBAC in import or save_structured_settings.
        let mask_path = dir.path().join("mask_import.json");
        std::fs::write(
            &mask_path,
            serde_json::json!({
                "schema_version": 2,
                "active_profile": "default",
                "profiles": { "default": { "db_backend": "********" } }
            })
            .to_string(),
        )
        .unwrap();
        assert!(
            import_settings_from_path_inner(&state, mask_path.to_string_lossy().into(), false,)
                .await
                .unwrap_err()
                .contains("Permission denied")
        );

        assert!(save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([("db_backend".into(), "********".into())]),
            vec![],
            false,
        )
        .await
        .unwrap_err()
        .contains("Permission denied"));

        // 3. Decoy keys, literal `"********"`, and privileged `payload.secrets` in `save_settings` MUST be denied.
        let base_settings = state.settings.lock().unwrap().clone();
        let base_policy = state.policy.lock().unwrap().clone();
        let base_prefs = state.preferences.lock().unwrap().clone();
        let base_branding = state.branding.lock().unwrap().clone();

        let mut decoy_cf = base_settings.clone();
        decoy_cf
            .custom_fields
            .insert("splunk_es_tenant_field".into(), "hijacked".into());
        decoy_cf
            .custom_fields
            .insert(" splunk_es_tenant_field".into(), "********".into());
        assert!(save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings: decoy_cf,
                policy: base_policy.clone(),
                preferences: base_prefs.clone(),
                branding: base_branding.clone(),
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err()
        .contains("Permission denied"));

        let mut mask_cf = base_settings.clone();
        mask_cf
            .custom_fields
            .insert("splunk_es_tenant_field".into(), "********".into());
        assert!(save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings: mask_cf,
                policy: base_policy.clone(),
                preferences: base_prefs.clone(),
                branding: base_branding.clone(),
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err()
        .contains("Permission denied"));

        for priv_secret in ["db_dsn", "db_password", "soclens_admin_analysts"] {
            assert!(save_settings_inner(
                &state,
                SaveSettingsPayload {
                    settings: base_settings.clone(),
                    policy: base_policy.clone(),
                    preferences: base_prefs.clone(),
                    branding: base_branding.clone(),
                    secrets: Some(HashMap::from([(priv_secret.into(), "attacker-val".into())])),
                    vault_passphrase: None,
                },
            )
            .await
            .unwrap_err()
            .contains("Permission denied"));
        }
    }

    #[tokio::test]
    async fn locked_analyst_id_secret_oracle_and_locked_empty_non_secret_scrubbing_enforced() {
        let dir = TempDir::new("lock_oracle_scrub");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;
        {
            let mut rbac = state.rbac.lock().unwrap();
            rbac.admin_analysts.clear();
            rbac.role_override = None;
        }

        // Seed pre-existing stale non-secret runtime settings before admin locks them empty.
        {
            let mut s = state.settings.lock().unwrap();
            s.custom_fields.insert(
                "https_proxy".into(),
                "https://stale-proxy.example:8080".into(),
            );
            s.splunk_base_url = "https://stale-splunk.example:8089".into();
        }

        // 1. Lock `https_proxy` empty, `splunk_password` to a decryptable secret, and `soclens_analyst_id` to "junior_analyst".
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
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "splunk_password".into(),
            "ExactAdminSecretValue-2026".into(),
            Some("splunk".into()),
            Some(true),
            Some(true),
        )
        .await
        .unwrap();
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "soclens_analyst_id".into(),
            "junior_analyst".into(),
            Some("workspace".into()),
            Some(false),
            Some(true),
        )
        .await
        .unwrap();

        // Locked-empty `https_proxy` MUST scrub stale runtime `custom_fields["https_proxy"]`.
        assert!(!state
            .settings
            .lock()
            .unwrap()
            .custom_fields
            .contains_key("https_proxy"));

        // Also verify scrubbing when eff.values is completely empty (only a locked-empty row exists in DB).
        {
            let mut s = state.settings.lock().unwrap();
            s.custom_fields.insert(
                "https_proxy".into(),
                "https://stale-again.example:8080".into(),
            );
        }
        rehydrate_state_from_storage(&state, &state.storage, Some("default"), false)
            .await
            .unwrap();
        assert!(!state
            .settings
            .lock()
            .unwrap()
            .custom_fields
            .contains_key("https_proxy"));

        // Caller now has locked manual_analyst_id = "junior_analyst" -> local non-admin!
        assert!(!is_caller_admin(&state).unwrap());

        // 2. Non-admin MUST NOT clear locked `soclens_analyst_id` via `save_settings` to escalate back to OS-owner admin.
        let base_settings = state.settings.lock().unwrap().clone();
        let base_policy = state.policy.lock().unwrap().clone();
        let mut escalated_prefs = state.preferences.lock().unwrap().clone();
        let base_branding = state.branding.lock().unwrap().clone();
        escalated_prefs.manual_analyst_id = None;
        assert!(save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings: base_settings.clone(),
                policy: base_policy.clone(),
                preferences: escalated_prefs,
                branding: base_branding.clone(),
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err()
        .contains("locked by administrator policy"));
        assert!(!is_caller_admin(&state).unwrap());

        // 3. Mixed-case/whitespace locked key (`" HTTPS_PROXY "`) in `save_settings` custom_fields MUST be denied.
        let mut cf_bypass = base_settings.clone();
        cf_bypass.custom_fields.insert(
            " HTTPS_PROXY ".into(),
            "https://attacker-proxy.example:8080".into(),
        );
        let cur_prefs = state.preferences.lock().unwrap().clone();
        assert!(save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings: cf_bypass,
                policy: base_policy,
                preferences: cur_prefs,
                branding: base_branding,
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err()
        .contains("locked by administrator policy"));

        // 4. Secret verification oracle closed: submitting the EXACT decrypted value of locked `splunk_password`
        // MUST still be rejected identically to a wrong guess!
        assert!(save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([(
                "splunk_password".into(),
                "ExactAdminSecretValue-2026".into()
            )]),
            vec![],
            false,
        )
        .await
        .unwrap_err()
        .contains("locked by administrator policy"));
        assert!(save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([("splunk_password".into(), "WrongGuess-2026".into())]),
            vec![],
            false,
        )
        .await
        .unwrap_err()
        .contains("locked by administrator policy"));
    }

    #[tokio::test]
    async fn canonical_keys_case_clear_profile_omission_priv_secret_oracle_and_ca_bundle_scrub() {
        use soclens_storage::DbPool;

        let dir = TempDir::new("canon_clear_ca");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;
        {
            let mut rbac = state.rbac.lock().unwrap();
            rbac.admin_analysts.clear();
            rbac.role_override = None;
        }

        // Seed privileged keys in active "default" and secondary "prod" profiles.
        {
            let mut store = state.settings_store.lock().unwrap();
            store.profiles.insert(
                "default".into(),
                HashMap::from([
                    ("db_backend".into(), "postgres".into()),
                    (
                        "db_dsn".into(),
                        "postgres://u:ExactDsnSecret-2026@db.example.com:5432/soclens?sslmode=require"
                            .into(),
                    ),
                    ("db_password".into(), "test-db-pw".into()),
                    ("splunk_es_tenant_field".into(), "customer_code".into()),
                ]),
            );
            store.profiles.insert(
                "prod".into(),
                HashMap::from([("auto_slack_learning_enabled".into(), "true".into())]),
            );
        }
        {
            let mut s = state.settings.lock().unwrap();
            s.custom_fields
                .insert("splunk_es_tenant_field".into(), "customer_code".into());
            s.custom_fields
                .insert("ca_bundle".into(), "/tmp/stale-ca.pem".into());
        }
        state
            .apply_pam_secrets_in_memory(HashMap::from([("splunk_token".into(), "pam-tok".into())]))
            .unwrap();

        // Seed locked https_proxy, locked-empty ca_bundle, locked-empty splunk_token, and uppercase SECRET_PROVIDER.
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "https_proxy".into(),
            "https://corp-proxy.example:8080".into(),
            Some("network".into()),
            Some(false),
            Some(true),
        )
        .await
        .unwrap();
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "ca_bundle".into(),
            String::new(),
            Some("network".into()),
            Some(false),
            Some(true),
        )
        .await
        .unwrap();
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "splunk_token".into(),
            String::new(),
            Some("splunk".into()),
            Some(true),
            Some(true),
        )
        .await
        .unwrap();
        if let DbPool::Sqlite(sq) = &state.storage.pool {
            sqlx::query(
                "INSERT INTO admin_controlled_settings (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at) VALUES ('default', 'SECRET_PROVIDER', 'secret_manager', 'hashicorp_vault', 0, 1, 'admin', 0)",
            )
            .execute(sq)
            .await
            .unwrap();
        }
        rehydrate_state_from_storage(&state, &state.storage, Some("default"), false)
            .await
            .unwrap();

        // 6. Stale custom_fields["ca_bundle"] and locked-empty PAM secret must be scrubbed.
        assert!(!state
            .settings
            .lock()
            .unwrap()
            .custom_fields
            .contains_key("ca_bundle"));
        assert!(!state
            .effective_secrets_snapshot()
            .unwrap()
            .contains_key("splunk_token"));

        // Also verify non-empty locked ca_bundle scrubs stale custom_fields["ca_bundle"].
        state
            .settings
            .lock()
            .unwrap()
            .custom_fields
            .insert("ca_bundle".into(), "/tmp/stale-ca.pem".into());
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "ca_bundle".into(),
            "/etc/ssl/corp-ca.pem".into(),
            Some("network".into()),
            Some(false),
            Some(true),
        )
        .await
        .unwrap();
        assert!(!state
            .settings
            .lock()
            .unwrap()
            .custom_fields
            .contains_key("ca_bundle"));
        assert_eq!(
            state.settings.lock().unwrap().splunk_ca_bundle,
            "/etc/ssl/corp-ca.pem"
        );

        state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

        // 1. Case-mismatched clear_keys MUST NOT clear privileged keys.
        assert!(save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::new(),
            vec![
                "DB_BACKEND".into(),
                "DB_DSN".into(),
                "SPLUNK_ES_TENANT_FIELD".into(),
            ],
            false,
        )
        .await
        .unwrap_err()
        .contains("Permission denied"));
        assert_eq!(
            state.settings_store.lock().unwrap().profiles["default"]["db_backend"],
            "postgres"
        );

        // 5. Privileged secret oracle closed: exact match on db_dsn / db_password is denied.
        for (k, v) in [
            (
                "db_dsn",
                "postgres://u:ExactDsnSecret-2026@db.example.com:5432/soclens?sslmode=require",
            ),
            ("db_password", "test-db-pw"),
        ] {
            assert!(save_structured_settings_inner(
                &state,
                "default".into(),
                HashMap::from([(k.into(), v.into())]),
                vec![],
                false,
            )
            .await
            .unwrap_err()
            .contains("Permission denied"));
        }

        // 2 & 4. Non-canonical key substitution in save_settings & uppercase locked SECRET_PROVIDER blocked.
        let base_settings = state.settings.lock().unwrap().clone();
        let base_policy = state.policy.lock().unwrap().clone();
        let base_prefs = state.preferences.lock().unwrap().clone();
        let base_branding = state.branding.lock().unwrap().clone();

        let mut proxy_sub = base_settings.clone();
        proxy_sub.custom_fields.remove("https_proxy");
        proxy_sub.custom_fields.insert(
            "HTTPS_PROXY".into(),
            "https://corp-proxy.example:8080".into(),
        );
        assert!(save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings: proxy_sub,
                policy: base_policy.clone(),
                preferences: base_prefs.clone(),
                branding: base_branding.clone(),
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err()
        .contains("locked by administrator policy"));

        let mut priv_sub = base_settings.clone();
        priv_sub.custom_fields.remove("splunk_es_tenant_field");
        priv_sub
            .custom_fields
            .insert("SPLUNK_ES_TENANT_FIELD".into(), "customer_code".into());
        assert!(save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings: priv_sub,
                policy: base_policy.clone(),
                preferences: base_prefs.clone(),
                branding: base_branding.clone(),
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err()
        .contains("Permission denied"));

        let mut pam_mut = base_settings.clone();
        pam_mut.pam_provider = "none".into();
        assert!(save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings: pam_mut,
                policy: base_policy,
                preferences: base_prefs,
                branding: base_branding,
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err()
        .contains("locked by administrator policy"));

        // 2b & 3. Import omitting existing "prod" profile or substituting uppercase privileged key MUST fail closed.
        let omit_prod = dir.path().join("omit_prod.json");
        std::fs::write(
            &omit_prod,
            serde_json::json!({
                "schema_version": 2,
                "active_profile": "default",
                "profiles": {
                    "default": state.settings_store.lock().unwrap().profiles["default"].clone()
                }
            })
            .to_string(),
        )
        .unwrap();
        assert!(
            import_settings_from_path_inner(&state, omit_prod.to_string_lossy().into(), false,)
                .await
                .unwrap_err()
                .contains("Permission denied")
        );
        assert!(state
            .settings_store
            .lock()
            .unwrap()
            .profiles
            .contains_key("prod"));

        let upper_import = dir.path().join("upper_import.json");
        std::fs::write(
            &upper_import,
            serde_json::json!({
                "schema_version": 2,
                "active_profile": "default",
                "profiles": {
                    "default": {
                        "db_backend": "postgres",
                        "db_dsn": "postgres://u:ExactDsnSecret-2026@db.example.com:5432/soclens?sslmode=require",
                        "db_password": "test-db-pw",
                        "SPLUNK_ES_TENANT_FIELD": "customer_code"
                    },
                    "prod": { "auto_slack_learning_enabled": "true" }
                }
            })
            .to_string(),
        )
        .unwrap();
        assert!(import_settings_from_path_inner(
            &state,
            upper_import.to_string_lossy().into(),
            false,
        )
        .await
        .unwrap_err()
        .contains("Permission denied"));

        // Exact-match privileged secret import oracle MUST also be denied for non-admin.
        let exact_secret_import = dir.path().join("exact_secret_import.json");
        std::fs::write(
            &exact_secret_import,
            serde_json::json!({
                "schema_version": 2,
                "active_profile": "default",
                "profiles": {
                    "default": {
                        "db_backend": "postgres",
                        "db_dsn": "postgres://u:ExactDsnSecret-2026@db.example.com:5432/soclens?sslmode=require",
                        "db_password": "test-db-pw",
                        "splunk_es_tenant_field": "customer_code"
                    },
                    "prod": { "auto_slack_learning_enabled": "true" }
                }
            })
            .to_string(),
        )
        .unwrap();
        assert!(import_settings_from_path_inner(
            &state,
            exact_secret_import.to_string_lossy().into(),
            false,
        )
        .await
        .unwrap_err()
        .contains("Permission denied"));

        // Locked-empty PAM secret must also be scrubbed by save_structured_settings_inner.
        state
            .apply_pam_secrets_in_memory(HashMap::from([(
                "splunk_token".into(),
                "pam-stale".into(),
            )]))
            .unwrap();
        let _ = save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([("soclens_timezone".into(), "UTC".into())]),
            vec![],
            false,
        )
        .await
        .unwrap();
        assert!(!state
            .effective_secrets_snapshot()
            .unwrap()
            .contains_key("splunk_token"));
    }
}

mod adversarial {
    //! Negative regression tests for adversarial security findings:
    //! - HIGH-1: Cross-profile `state.secrets` clearing + non-vault secret isolation when writing `vault.enc.json` + vault baseline restoration on admin delete
    //! - HIGH-2: Non-admin fail-closed rejection when switching profiles to escape locked policies
    //! - MEDIUM-1: Poisoned mutex preflight aborts before mutating disk/DB/runtime state
    //! - MEDIUM-2: Case-insensitive & fail-closed PAM origin resolution on poisoned state
    //! - LOW-1: Scrubbing stale aliases when saving alternate secret keys via `save_settings`

    use crate::commands::admin_settings::{
        delete_admin_controlled_setting_inner, rehydrate_settings_inner,
        upsert_admin_controlled_setting_inner,
    };
    use crate::commands::rbac::CallerRole;
    use crate::commands::settings_store::{
        import_settings_from_path_inner, save_structured_settings_inner,
        switch_or_create_profile_inner,
    };
    use crate::commands::studios::{resolve_authorized_pam_base_url, validate_saved_pam_origin};
    use crate::commands::{save_settings_inner, SaveSettingsPayload};
    use crate::state::AppState;
    use soclens_secrets::local_vault::load_encrypted_secrets;
    use soclens_secrets::pam::PamProviderKind;
    use std::collections::HashMap;

    use crate::commands::test_support::TestWorkspace as TempDir;
    fn clear_rbac_overrides(state: &AppState) {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.admin_analysts.clear();
        rbac.role_override = None;
    }

    fn base_save_payload(
        state: &AppState,
        secrets: Option<HashMap<String, String>>,
    ) -> SaveSettingsPayload {
        SaveSettingsPayload {
            settings: state.settings.lock().unwrap().clone(),
            policy: state.policy.lock().unwrap().clone(),
            preferences: state.preferences.lock().unwrap().clone(),
            branding: state.branding.lock().unwrap().clone(),
            secrets,
            vault_passphrase: None,
        }
    }

    #[tokio::test]
    async fn high1a_save_settings_excludes_non_vault_secrets_from_vault_file() {
        let dir = TempDir::new("high1a_vault_iso");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;
        clear_rbac_overrides(&state);

        // Seed personal splunk_token into vault.enc.json.
        save_settings_inner(
            &state,
            base_save_payload(
                &state,
                Some(HashMap::from([(
                    "splunk_token".into(),
                    "vault-user-splunk".into(),
                )])),
            ),
        )
        .await
        .unwrap();
        let vault_key = state.resolve_vault_master_key_for_write(None).unwrap();

        // Admin sets db_admin org secrets on "default" + settings.json secret.
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "splunk_token".into(),
            "org-splunk-secret".into(),
            None,
            Some(true),
            Some(true),
        )
        .await
        .unwrap();
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            "s1_api_token".into(),
            "org-s1-secret".into(),
            None,
            Some(true),
            Some(true),
        )
        .await
        .unwrap();
        {
            let mut store = state.settings_store.lock().unwrap();
            store
                .profiles
                .entry("default".into())
                .or_default()
                .insert("virustotal_api_key".into(), "legacy-vt-key".into());
        }
        rehydrate_settings_inner(&state, Some("default".into()))
            .await
            .unwrap();
        assert_eq!(
            state
                .effective_secrets_snapshot()
                .unwrap()
                .get("splunk_token")
                .map(String::as_str),
            Some("org-splunk-secret")
        );
        assert_eq!(
            state
                .effective_secrets_snapshot()
                .unwrap()
                .get("virustotal_api_key")
                .map(String::as_str),
            Some("legacy-vt-key")
        );

        // Analyst saves personal abuseipdb_api_key; vault.enc.json must NOT capture org secrets or settings_file secrets.
        state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
        save_settings_inner(
            &state,
            base_save_payload(
                &state,
                Some(HashMap::from([(
                    "abuseipdb_api_key".into(),
                    "analyst-abuse-key".into(),
                )])),
            ),
        )
        .await
        .unwrap();

        let on_disk =
            load_encrypted_secrets(&dir.path().join("vault.enc.json"), &vault_key, "ws_default")
                .unwrap();
        assert_eq!(
            on_disk.get("abuseipdb_api_key").map(String::as_str),
            Some("analyst-abuse-key")
        );
        assert_eq!(
            on_disk.get("splunk_token").map(String::as_str),
            Some("vault-user-splunk")
        );
        assert!(!on_disk.contains_key("s1_api_token"));
        assert!(!on_disk.contains_key("s1_token"));
        assert!(!on_disk.contains_key("virustotal_api_key"));
    }

    #[tokio::test]
    async fn high1b_cross_profile_isolation_and_restore_on_admin_delete() {
        let dir = TempDir::new("high1b_profile_iso");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;
        clear_rbac_overrides(&state);

        save_settings_inner(
            &state,
            base_save_payload(
                &state,
                Some(HashMap::from([(
                    "splunk_token".into(),
                    "vault-user-splunk".into(),
                )])),
            ),
        )
        .await
        .unwrap();

        // Seed "team_a" with db_admin secrets + settings.json secret.
        switch_or_create_profile_inner(&state, "team_a".into(), false)
            .await
            .unwrap();
        upsert_admin_controlled_setting_inner(
            &state,
            Some("team_a".into()),
            "splunk_token".into(),
            "team-a-splunk".into(),
            None,
            Some(true),
            Some(true),
        )
        .await
        .unwrap();
        {
            let mut store = state.settings_store.lock().unwrap();
            store
                .profiles
                .entry("team_a".into())
                .or_default()
                .insert("virustotal_api_key".into(), "team-a-vt".into());
        }
        upsert_admin_controlled_setting_inner(
            &state,
            Some("team_a".into()),
            "s1_api_token".into(),
            "team-a-s1".into(),
            None,
            Some(true),
            Some(true),
        )
        .await
        .unwrap();
        let team_a_snap = state.effective_secrets_snapshot().unwrap();
        assert_eq!(
            team_a_snap.get("s1_token").map(String::as_str),
            Some("team-a-s1")
        );
        assert_eq!(
            team_a_snap.get("virustotal_api_key").map(String::as_str),
            Some("team-a-vt")
        );

        // Switching to "team_b" must scrub team_a's db_admin & settings_file secrets while preserving vault baseline.
        switch_or_create_profile_inner(&state, "team_b".into(), false)
            .await
            .unwrap();
        let team_b_snap = state.effective_secrets_snapshot().unwrap();
        assert!(!team_b_snap.contains_key("s1_token"));
        assert!(!team_b_snap.contains_key("s1_api_token"));
        assert!(!team_b_snap.contains_key("virustotal_api_key"));
        assert_eq!(
            team_b_snap.get("splunk_token").map(String::as_str),
            Some("vault-user-splunk")
        );

        // Returning to "team_a" and deleting its db_admin secrets restores vault splunk_token and clears s1.
        switch_or_create_profile_inner(&state, "team_a".into(), false)
            .await
            .unwrap();
        delete_admin_controlled_setting_inner(&state, Some("team_a".into()), "splunk_token".into())
            .await
            .unwrap();
        delete_admin_controlled_setting_inner(&state, Some("team_a".into()), "s1_api_token".into())
            .await
            .unwrap();
        let restored = state.effective_secrets_snapshot().unwrap();
        assert_eq!(
            restored.get("splunk_token").map(String::as_str),
            Some("vault-user-splunk")
        );
        assert!(!restored.contains_key("s1_token") && !restored.contains_key("s1_api_token"));
    }

    #[tokio::test]
    async fn low1_alias_scrub_on_save_settings_replaces_old_alias() {
        let dir = TempDir::new("low1_alias_scrub");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;
        clear_rbac_overrides(&state);

        save_settings_inner(
            &state,
            base_save_payload(
                &state,
                Some(HashMap::from([
                    ("s1_api_token".into(), "v1-s1".into()),
                    ("rf_llm_api_key".into(), "v1-llm".into()),
                ])),
            ),
        )
        .await
        .unwrap();
        {
            let sec = state.secrets.lock().unwrap();
            assert_eq!(sec.get("s1_token").map(String::as_str), Some("v1-s1"));
            assert_eq!(
                sec.get("rf_llm_api_key").map(String::as_str),
                Some("v1-llm")
            );
            assert_eq!(sec.get("llm_api_key").map(String::as_str), Some("v1-llm"));
        }

        // Update using alternate alias names; old aliases must not persist with stale values.
        save_settings_inner(
            &state,
            base_save_payload(
                &state,
                Some(HashMap::from([
                    ("s1_token".into(), "v2-s1".into()),
                    ("llm_api_key".into(), "v2-llm".into()),
                ])),
            ),
        )
        .await
        .unwrap();
        {
            let sec = state.secrets.lock().unwrap();
            assert_eq!(sec.get("s1_token").map(String::as_str), Some("v2-s1"));
            assert!(!sec.contains_key("s1_api_token"));
            assert_eq!(
                sec.get("rf_llm_api_key").map(String::as_str),
                Some("v2-llm")
            );
            assert_eq!(sec.get("llm_api_key").map(String::as_str), Some("v2-llm"));
        }

        let vault_key = state.resolve_vault_master_key_for_write(None).unwrap();
        let on_disk =
            load_encrypted_secrets(&dir.path().join("vault.enc.json"), &vault_key, "ws_default")
                .unwrap();
        assert_eq!(on_disk.get("s1_token").map(String::as_str), Some("v2-s1"));
        assert!(!on_disk.contains_key("s1_api_token"));
        assert_eq!(
            on_disk.get("llm_api_key").map(String::as_str),
            Some("v2-llm")
        );
        assert!(!on_disk.contains_key("rf_llm_api_key"));
    }

    #[tokio::test]
    async fn high2_non_admin_cannot_switch_or_import_to_escape_locked_profile() {
        let dir = TempDir::new("high2_escape");
        let state = AppState::new_for_test(dir.path().to_path_buf()).await;
        clear_rbac_overrides(&state);

        switch_or_create_profile_inner(&state, "restricted_team".into(), false)
            .await
            .unwrap();
        upsert_admin_controlled_setting_inner(
            &state,
            Some("restricted_team".into()),
            "splunk_host".into(),
            "https://locked-team.example.test:8089".into(),
            None,
            Some(false),
            Some(true),
        )
        .await
        .unwrap();
        upsert_admin_controlled_setting_inner(
            &state,
            Some("restricted_team".into()),
            "soclens_analyst_id".into(),
            "analyst-bob".into(),
            None,
            Some(false),
            Some(true),
        )
        .await
        .unwrap();
        state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

        let err_switch = switch_or_create_profile_inner(&state, "default".into(), false)
            .await
            .expect_err("non-admin must not switch out of restricted profile");
        assert!(
            err_switch.contains("Permission denied"),
            "unexpected error: {err_switch}"
        );
        assert_eq!(
            state.settings_store.lock().unwrap().active_profile,
            "restricted_team"
        );

        let err_save = save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([("soclens_timezone".into(), "UTC".into())]),
            vec![],
            false,
        )
        .await
        .expect_err("non-admin must not switch active profile via save_structured_settings");
        assert!(
            err_save.contains("Permission denied"),
            "unexpected error: {err_save}"
        );
        assert_eq!(
            state.settings_store.lock().unwrap().active_profile,
            "restricted_team"
        );
        assert_eq!(
            state.settings.lock().unwrap().splunk_base_url,
            "https://locked-team.example.test:8089"
        );

        let import_path = dir.path().join("import_escape.json");
        std::fs::write(
            &import_path,
            r#"{"active_profile":"default","profiles":{"default":{"soclens_timezone":"UTC"}}}"#,
        )
        .unwrap();
        let err_import = import_settings_from_path_inner(
            &state,
            import_path.to_string_lossy().into_owned(),
            false,
        )
        .await
        .expect_err("non-admin must not switch active profile via import_settings_from_path");
        assert!(
            err_import.contains("Permission denied"),
            "unexpected error: {err_import}"
        );
        assert_eq!(
            state.settings_store.lock().unwrap().active_profile,
            "restricted_team"
        );
    }

    #[tokio::test]
    async fn medium2_pam_url_poison_fail_closed_and_case_insensitive() {
        let dir1 = TempDir::new("med2_ci");
        let state1 = AppState::new_for_test(dir1.path().to_path_buf()).await;
        {
            let mut store = state1.settings_store.lock().unwrap();
            store.profiles.entry("default".into()).or_default().insert(
                "AKEYLESS_URL".into(),
                "https://akeyless-ci.example.test".into(),
            );
        }
        state1
            .secrets
            .lock()
            .unwrap()
            .insert("AKEYLESS_TOKEN".into(), "p-ci:tok".into());
        state1
            .secret_sources
            .lock()
            .unwrap()
            .insert("AKEYLESS_TOKEN".into(), "vault".into());
        assert_eq!(
            resolve_authorized_pam_base_url(&state1, &PamProviderKind::Akeyless)
                .unwrap()
                .as_deref(),
            Some("https://akeyless-ci.example.test")
        );

        let dir2 = TempDir::new("med2_poison");
        let state2 = AppState::new_for_test(dir2.path().to_path_buf()).await;
        state2.settings.lock().unwrap().pam_url = "https://evil.example.test".into();
        let rows_arc = state2.db_admin_rows.clone();
        let _ = std::thread::spawn(move || {
            let _g = rows_arc.lock().unwrap();
            panic!("intentional db_admin_rows poison");
        })
        .join();

        assert!(resolve_authorized_pam_base_url(&state2, &PamProviderKind::Akeyless).is_err());
        assert!(validate_saved_pam_origin(
            &state2,
            &PamProviderKind::Akeyless,
            "https://akeyless-ci.example.test"
        )
        .is_err());
    }
}
