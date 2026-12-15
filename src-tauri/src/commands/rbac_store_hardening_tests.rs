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
    import_settings_from_path_inner, save_structured_settings_inner, switch_or_create_profile_inner,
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

    let _snap_sec = state.snapshot().unwrap();
    let sec = &_snap_sec.secrets;
    assert_eq!(
        sec.get("s1_token").map(|s| s.as_str()),
        Some("locked-s1-secret")
    );
    assert_eq!(
        sec.get("rf_token").map(|s| s.as_str()),
        Some("locked-rf-secret")
    );
    assert_eq!(
        sec.get("llm_api_key").map(|s| s.as_str()),
        Some("locked-llm-secret")
    );
}

#[tokio::test]
async fn import_and_profile_switch_reject_secondary_system_id_and_strip_masked_placeholders() {
    let dir = TempDirGuard::new("import_sys");
    let state = AppState::new_for_test(dir.0.clone()).await;
    state
        .update_snapshot(|snap| {
            snap.secrets.insert(
                "splunk_token".into(),
                zeroize::Zeroizing::new("real-splunk-secret".into()),
            );
        })
        .unwrap();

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
            .snapshot()
            .unwrap()
            .preferences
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
            .snapshot()
            .unwrap()
            .secrets
            .get("splunk_token")
            .map(|s| s.as_str()),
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
    state
        .update_snapshot(|snap| {
            snap.db_admin_rows.push(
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
        })
        .unwrap();

    upsert_admin_controlled_setting(
        &state.pool(),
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
        &state.pool(),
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
        &state.pool(),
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
async fn grafana_save_to_secondary_profile_rejects_privileged_diff_system_id_and_preserves_state() {
    let dir = TempDirGuard::new("graf_cross_prof");
    let state = AppState::new_for_test(dir.0.clone()).await;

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
            HashMap::from([("allow_insecure_certs".into(), "invalid".into())]),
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
        tls_err.contains("Validation error") || tls_err.contains("Invalid boolean value"),
        "got: {tls_err}"
    );
    assert_eq!(
        state.settings_store.lock().unwrap().active_profile,
        "default"
    );
}

#[tokio::test]
async fn locked_secret_aliases_and_undecryptable_locked_secrets_override_and_scrub_vault_cache() {
    let dir = TempDirGuard::new("locked_vault_scrub");
    let state = AppState::new_for_test(dir.0.clone()).await;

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

    // Inject stale local vault secrets across both canonical spec keys & runtime aliases.
    state
        .update_snapshot(|snap| {
            let sec = &mut snap.secrets;
            sec.insert(
                "rf_llm_api_key".into(),
                zeroize::Zeroizing::new("stale-vault-rf-llm".into()),
            );
            sec.insert(
                "llm_api_key".into(),
                zeroize::Zeroizing::new("stale-vault-alias-llm".into()),
            );
            sec.insert(
                "rf_token".into(),
                zeroize::Zeroizing::new("stale-vault-rf".into()),
            );
            sec.insert(
                "rf_api_token".into(),
                zeroize::Zeroizing::new("stale-vault-rf-api".into()),
            );
            sec.insert(
                "s1_token".into(),
                zeroize::Zeroizing::new("stale-vault-s1".into()),
            );
            sec.insert(
                "s1_api_token".into(),
                zeroize::Zeroizing::new("stale-vault-s1-api".into()),
            );
        })
        .unwrap();
    state
        .update_snapshot(|snap| {
            let src = &mut snap.secret_sources;
            src.insert("rf_llm_api_key".into(), "vault".into());
            src.insert("rf_api_token".into(), "vault".into());
            src.insert("s1_api_token".into(), "vault".into());
        })
        .unwrap();

    // Phase 1: With admin key available, locked `llm_api_key` overrides stale vault `rf_llm_api_key`,
    // and locked empty `rf_token` scrubs both `rf_token` and `rf_api_token`.
    rehydrate_state_from_storage(&state, &state.storage(), Some("default"), false)
        .await
        .unwrap();

    {
        let _snap_sec = state.snapshot().unwrap();
        let sec = &_snap_sec.secrets;
        let sec_plain: HashMap<String, String> = sec
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().to_string()))
            .collect();
        assert_eq!(
            resolve_llm_api_key("openai", &sec_plain),
            "org-locked-llm-key"
        );
        assert_eq!(
            sec.get("rf_llm_api_key").map(|s| s.as_str()),
            Some("org-locked-llm-key")
        );
        assert_eq!(
            sec.get("llm_api_key").map(|s| s.as_str()),
            Some("org-locked-llm-key")
        );
        assert!(!sec.contains_key("rf_token") && !sec.contains_key("rf_api_token"));
    }
    {
        let _snap_src = state.snapshot().unwrap();
        let src = &_snap_src.secret_sources;
        assert_eq!(
            src.get("rf_llm_api_key").map(String::as_str),
            Some("db_admin")
        );
        assert!(!src.contains_key("rf_api_token") && !src.contains_key("rf_token"));
    }

    // Phase 2: When admin key is unavailable so locked sensitive rows become undecryptable (`""`),
    // any stale local/vault aliases must be scrubbed rather than revived or used.
    state
        .update_snapshot(|snap| {
            let sec = &mut snap.secrets;
            sec.insert(
                "rf_llm_api_key".into(),
                zeroize::Zeroizing::new("stale-vault-rf-llm".into()),
            );
            sec.insert(
                "s1_token".into(),
                zeroize::Zeroizing::new("stale-vault-s1".into()),
            );
            sec.insert(
                "s1_api_token".into(),
                zeroize::Zeroizing::new("stale-vault-s1-api".into()),
            );
            let src = &mut snap.secret_sources;
            src.insert("s1_api_token".into(), "vault".into());
        })
        .unwrap();
    state.set_admin_settings_key_in_memory(None);
    rehydrate_state_from_storage(&state, &state.storage(), Some("default"), false)
        .await
        .unwrap();

    let _snap_sec = state.snapshot().unwrap();
    let sec = &_snap_sec.secrets;
    let sec_plain: HashMap<String, String> = sec
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().to_string()))
        .collect();
    assert!(resolve_llm_api_key("openai", &sec_plain).is_empty());
    assert!(!sec.contains_key("s1_token") && !sec.contains_key("s1_api_token"));
    let _ = sec;

    let _snap_src = state.snapshot().unwrap();
    let src = &_snap_src.secret_sources;
    assert!(!src.contains_key("s1_api_token") && !src.contains_key("s1_token"));
    let _ = src;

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
    let state = AppState::new_for_test(dir.0.clone()).await;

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
    let imp = dir.0.join("exact_oracle.json");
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
    let state = AppState::new_for_test(dir.0.clone()).await;

    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.shared_db_mode = true;
        rbac.db_session_user = Some("revoked.user".into());
        rbac.db_role_is_admin = false;
    }
    state
        .update_snapshot(|snap| {
            snap.db_admin_rows.push(AdminControlledSettingRow {
                profile_name: "default".into(),
                key: "soclens_admin_analysts".into(),
                category: "rbac".into(),
                value_text: "revoked.user".into(),
                is_sensitive: false,
                locked_for_analysts: true,
                updated_by: "bootstrap".into(),
                updated_at: 1.0,
            });
        })
        .unwrap();
    upsert_admin_controlled_setting(
        &state.pool(),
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
    let state = AppState::new_for_test(dir.0.clone()).await;

    // 1. Conflicting case-variant keys rejected on import.
    let dup_imp = dir.0.join("dup_case.json");
    std::fs::write(
        &dup_imp,
        r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"splunk_host":"https://a.example","SPLUNK_HOST":"https://b.example"}}}"#,
    )
    .unwrap();
    let dup_err = import_settings_from_path_inner(&state, dup_imp.to_string_lossy().into(), false)
        .await
        .unwrap_err();
    assert!(dup_err.contains("conflicting duplicate"), "got: {dup_err}");

    // 2. Secondary non-active profile with invalid allow_insecure_certs or smuggling insecure postgres_url fails import.
    let tls_imp = dir.0.join("sec_tls.json");
    std::fs::write(
        &tls_imp,
        r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"display_name":"Ok"},"shadow":{"allow_insecure_certs":"invalid"}}}"#,
    )
    .unwrap();
    let tls_err = import_settings_from_path_inner(&state, tls_imp.to_string_lossy().into(), false)
        .await
        .unwrap_err();
    assert!(
        tls_err.contains("Validation error") || tls_err.contains("Invalid boolean value"),
        "got: {tls_err}"
    );

    let pg_imp = dir.0.join("sec_pg.json");
    std::fs::write(
        &pg_imp,
        r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"display_name":"Ok"},"shadow":{"db_backend":"postgres","postgres_url":"postgres://u:p@db.example/db?sslmode=disable"}}}"#,
    )
    .unwrap();
    let pg_err = import_settings_from_path_inner(&state, pg_imp.to_string_lossy().into(), false)
        .await
        .unwrap_err();
    assert!(
        pg_err.contains("TLS") || pg_err.contains("sslmode"),
        "got: {pg_err}"
    );

    // 3. Non-admin cannot import privileged secondary profile nor save into pre-seeded `system` profile.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    let priv_imp = dir.0.join("sec_priv.json");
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

#[tokio::test]
async fn analyst_blocked_from_disabling_tls_across_all_settings_entrypoints() {
    use crate::commands::admin_settings::{
        rehydrate_settings_inner, upsert_admin_controlled_setting_inner,
    };
    use crate::commands::settings_db::{save_settings_inner, SaveSettingsPayload};
    use crate::commands::studios::hydrate_pam_secrets_inner;
    use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings, UiBranding};
    use soclens_secrets::pam::PamProviderKind;
    use soclens_storage::audit_repo;

    let dir = TempDirGuard::new("analyst_tls_rbac");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // Seed an admin-locked `allow_insecure_certs = "false"` row and switch caller to Analyst.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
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
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    // 1. save_settings_inner with allow_insecure_certs = true
    let insecure_s = ConnectorSettings {
        allow_insecure_certs: true,
        ..Default::default()
    };
    let err = save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: insecure_s,
            policy: AIPolicyConfig::default(),
            preferences: AppPreferences::default(),
            branding: UiBranding::default(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err();
    assert!(err.contains("Permission denied"), "got: {err}");
    assert!(state.snapshot().unwrap().settings.effective_verify_ssl());

    // 2. save_settings_inner with custom_fields["verify_ssl"] = "false"
    let mut cf_s = ConnectorSettings::default();
    cf_s.custom_fields
        .insert("verify_ssl".into(), "false".into());
    let err_cf = save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: cf_s,
            policy: AIPolicyConfig::default(),
            preferences: AppPreferences::default(),
            branding: UiBranding::default(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err();
    assert!(err_cf.contains("Permission denied"), "got: {err_cf}");
    assert!(state.snapshot().unwrap().settings.effective_verify_ssl());

    // 3. save_structured_settings_inner with allow_insecure_certs / verify_ssl / grafana_verify_ssl
    for (k, v) in [
        ("allow_insecure_certs", "true"),
        ("verify_ssl", "false"),
        ("grafana_verify_ssl", "false"),
    ] {
        let e = save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([(k.into(), v.into())]),
            vec![],
            false,
        )
        .await
        .unwrap_err();
        assert!(e.contains("Permission denied"), "for {k}={v} got: {e}");
        assert!(state.snapshot().unwrap().settings.effective_verify_ssl());
    }

    // 4. import_settings_from_path_inner and rehydrate_settings_inner
    for (k, v) in [("allow_insecure_certs", "true"), ("verify_ssl", "false")] {
        let imp_path = dir.0.join(format!("analyst_{k}.json"));
        let content = serde_json::json!({
            "schema_version": 2,
            "active_profile": "default",
            "profiles": { "default": { k: v } }
        })
        .to_string();
        std::fs::write(&imp_path, &content).unwrap();
        let imp_err =
            import_settings_from_path_inner(&state, imp_path.to_string_lossy().into(), false)
                .await
                .unwrap_err();
        assert!(imp_err.contains("Permission denied"), "got: {imp_err}");

        std::fs::write(&state.settings_path, &content).unwrap();
        let reh_err = rehydrate_settings_inner(&state, None).await.unwrap_err();
        assert!(reh_err.contains("Permission denied"), "got: {reh_err}");
        assert!(state.snapshot().unwrap().settings.effective_verify_ssl());
    }

    // 5. hydrate_pam_secrets_inner with verify_ssl: Some(false) while allow_insecure_certs == false
    let pam_err = hydrate_pam_secrets_inner(
        &state,
        PamProviderKind::HashicorpVault,
        "https://vault.example.com:8200".into(),
        "tok-secret".into(),
        "secret/data/soclens".into(),
        Some(false),
    )
    .await
    .unwrap_err();
    assert!(pam_err.contains("Permission denied"), "got: {pam_err}");

    let logs = audit_repo::list_audit_logs(&state.pool(), 50)
        .await
        .unwrap();
    assert!(logs.iter().any(|l| l.status == "denied"));
    assert!(logs
        .iter()
        .any(|l| l.action == "pam_secrets_hydrate_denied" && l.status == "denied"));
}

#[tokio::test]
async fn allow_insecure_certs_changed_audit_log_emitted_across_all_mutation_paths() {
    use crate::commands::admin_settings::{
        delete_admin_controlled_setting_inner, rehydrate_settings_inner,
        upsert_admin_controlled_setting_inner,
    };
    use crate::commands::settings_store::switch_or_create_profile_inner;
    use soclens_storage::audit_repo;

    let dir = TempDirGuard::new("tls_audit_paths");
    let state = AppState::new_for_test(dir.0.clone()).await;
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);

    // 1. upsert_admin_controlled_setting_inner: false -> true
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "allow_insecure_certs".into(),
        "true".into(),
        Some("network".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();

    // 2. delete_admin_controlled_setting_inner: true -> false
    delete_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "allow_insecure_certs".into(),
    )
    .await
    .unwrap();

    // 3. switch_or_create_profile_inner to profile with allow_insecure_certs = "true": false -> true
    state.settings_store.lock().unwrap().profiles.insert(
        "lab_insecure".into(),
        HashMap::from([("allow_insecure_certs".into(), "true".into())]),
    );
    switch_or_create_profile_inner(&state, "lab_insecure".into(), false)
        .await
        .unwrap();

    // 4. import_settings_from_path_inner back to default (false): true -> false
    let imp_path = dir.0.join("secure_default.json");
    std::fs::write(
        &imp_path,
        r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"allow_insecure_certs":"false"}}}"#,
    )
    .unwrap();
    import_settings_from_path_inner(&state, imp_path.to_string_lossy().into(), false)
        .await
        .unwrap();

    // 5. rehydrate_settings_inner from settings file with allow_insecure_certs = "true": false -> true
    std::fs::write(
        &state.settings_path,
        r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"allow_insecure_certs":"true"}}}"#,
    )
    .unwrap();
    rehydrate_settings_inner(&state, None).await.unwrap();

    let logs = audit_repo::list_audit_logs(&state.pool(), 50)
        .await
        .unwrap();
    let changed_count = logs
        .iter()
        .filter(|l| l.action == "allow_insecure_certs_changed" && l.status == "ok")
        .count();
    assert!(
        changed_count >= 5,
        "expected >= 5 allow_insecure_certs_changed audit logs, got {changed_count}"
    );
}

#[tokio::test]
async fn cross_polarity_verify_ssl_hydration_locking_unlocked_analyst_and_audit_regressions() {
    use crate::commands::admin_settings::{
        rehydrate_settings_inner, upsert_admin_controlled_setting_inner,
    };
    use crate::commands::settings_db::{save_settings_inner, SaveSettingsPayload};
    use crate::hydration::build_effective_profile;
    use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings, UiBranding};
    use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
    use soclens_storage::audit_repo;

    let dir = TempDirGuard::new("cross_polarity_tls");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // (a) Hydrating {"verify_ssl": "true"} from settings_file, unlocked db_admin, and locked db_admin
    //     results in allow_insecure_certs == false and effective_verify_ssl() == true.
    let local_verify_true = HashMap::from([("verify_ssl".to_string(), "true".to_string())]);
    let eff_local =
        build_effective_profile(&local_verify_true, &[], &HashMap::new(), &HashMap::new());
    assert_ne!(
        eff_local
            .values
            .get("allow_insecure_certs")
            .map(String::as_str),
        Some("true")
    );
    let mut rt_s = ConnectorSettings::default();
    let mut rt_sec = HashMap::new();
    let mut rt_prefs = AppPreferences::default();
    crate::state::apply_profile_to_runtime(
        &eff_local.values,
        &[],
        &mut rt_s,
        &mut rt_sec,
        &mut rt_prefs,
    );
    assert!(!rt_s.allow_insecure_certs);
    assert!(rt_s.effective_verify_ssl());

    for locked in [false, true] {
        let row = AdminControlledSettingRow {
            profile_name: "default".into(),
            key: "verify_ssl".into(),
            value_text: "true".into(),
            category: "network".into(),
            is_sensitive: false,
            locked_for_analysts: locked,
            updated_by: "admin".into(),
            updated_at: 1.0,
        };
        let eff_db =
            build_effective_profile(&HashMap::new(), &[row], &HashMap::new(), &HashMap::new());
        if locked {
            assert_eq!(
                eff_db
                    .values
                    .get("allow_insecure_certs")
                    .map(String::as_str),
                Some("false")
            );
            assert!(eff_db.locked_keys.contains("allow_insecure_certs"));
        }
        crate::state::apply_profile_to_runtime(
            &eff_db.values,
            &[],
            &mut rt_s,
            &mut rt_sec,
            &mut rt_prefs,
        );
        assert!(!rt_s.allow_insecure_certs);
        assert!(rt_s.effective_verify_ssl());
    }

    // (b) Admin save_structured_settings_inner({"verify_ssl": "true"}) with locked allow_insecure_certs = "false"
    //     never flips DB allow_insecure_certs to "true".
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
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
    let bs_b = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("verify_ssl".into(), "true".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();
    assert!(!bs_b.settings.allow_insecure_certs);
    assert!(bs_b.settings.effective_verify_ssl());

    // (d) Unlocked CallerRole::Analyst (zero db_admin_rows) is rejected across all 4 entrypoints,
    //     AND a benign Analyst save_settings_inner succeeds when "verify_ssl" is present in profile state.
    let dir_unlocked = TempDirGuard::new("unlocked_analyst_tls");
    let st_u = AppState::new_for_test(dir_unlocked.0.clone()).await;
    {
        let mut store = st_u.settings_store.lock().unwrap();
        store
            .profiles
            .entry("default".into())
            .or_default()
            .insert("verify_ssl".into(), "true".into());
    }
    st_u.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let benign_ok = save_settings_inner(
        &st_u,
        SaveSettingsPayload {
            settings: st_u.snapshot().unwrap().settings.clone(),
            policy: AIPolicyConfig::default(),
            preferences: AppPreferences::default(),
            branding: UiBranding::default(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await;
    assert!(benign_ok.is_ok(), "benign save failed: {benign_ok:?}");

    let bad_s = ConnectorSettings {
        allow_insecure_certs: true,
        ..Default::default()
    };
    assert!(save_settings_inner(
        &st_u,
        SaveSettingsPayload {
            settings: bad_s,
            policy: AIPolicyConfig::default(),
            preferences: AppPreferences::default(),
            branding: UiBranding::default(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));
    assert!(save_structured_settings_inner(
        &st_u,
        "default".into(),
        HashMap::from([("allow_insecure_certs".into(), "true".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));
    let imp_u = dir_unlocked.0.join("unlocked_imp.json");
    let u_json = r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"allow_insecure_certs":"true"}}}"#;
    std::fs::write(&imp_u, u_json).unwrap();
    assert!(
        import_settings_from_path_inner(&st_u, imp_u.to_string_lossy().into(), false)
            .await
            .unwrap_err()
            .contains("Permission denied")
    );
    std::fs::write(&st_u.settings_path, u_json).unwrap();
    assert!(rehydrate_settings_inner(&st_u, None)
        .await
        .unwrap_err()
        .contains("Permission denied"));
    let _ = std::fs::remove_file(&st_u.settings_path);

    // (c) Locking verify_ssl = "true" rejects non-admin allow_insecure_certs = "true" across all 4 entrypoints.
    let dir_v = TempDirGuard::new("locked_verify_ssl_true");
    let st_v = AppState::new_for_test(dir_v.0.clone()).await;
    st_v.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    upsert_admin_controlled_setting_inner(
        &st_v,
        Some("default".into()),
        "verify_ssl".into(),
        "true".into(),
        Some("network".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    st_v.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let bad_v = ConnectorSettings {
        allow_insecure_certs: true,
        ..Default::default()
    };
    assert!(save_settings_inner(
        &st_v,
        SaveSettingsPayload {
            settings: bad_v,
            policy: AIPolicyConfig::default(),
            preferences: AppPreferences::default(),
            branding: UiBranding::default(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));
    assert!(save_structured_settings_inner(
        &st_v,
        "default".into(),
        HashMap::from([("allow_insecure_certs".into(), "true".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));
    let imp_v = dir_v.0.join("locked_v_imp.json");
    std::fs::write(&imp_v, u_json).unwrap();
    assert!(
        import_settings_from_path_inner(&st_v, imp_v.to_string_lossy().into(), false)
            .await
            .unwrap_err()
            .contains("Permission denied")
    );
    std::fs::write(&st_v.settings_path, u_json).unwrap();
    assert!(rehydrate_settings_inner(&st_v, None)
        .await
        .unwrap_err()
        .contains("Permission denied"));

    // (e) allow_insecure_certs_changed audit log emitted for save_settings_inner (unlocked) and
    //     save_structured_settings_inner (both unlocked and DB-locked, false -> true and true -> false).
    st_u.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    let s_on = ConnectorSettings {
        allow_insecure_certs: true,
        ..Default::default()
    };
    save_settings_inner(
        &st_u,
        SaveSettingsPayload {
            settings: s_on,
            policy: AIPolicyConfig::default(),
            preferences: AppPreferences::default(),
            branding: UiBranding::default(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap();
    save_settings_inner(
        &st_u,
        SaveSettingsPayload {
            settings: ConnectorSettings::default(),
            policy: AIPolicyConfig::default(),
            preferences: AppPreferences::default(),
            branding: UiBranding::default(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap();

    // Unlocked save_structured_settings_inner false -> true -> false
    save_structured_settings_inner(
        &st_u,
        "default".into(),
        HashMap::from([("allow_insecure_certs".into(), "true".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();
    save_structured_settings_inner(
        &st_u,
        "default".into(),
        HashMap::from([("allow_insecure_certs".into(), "false".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();

    // DB-locked save_structured_settings_inner false -> true -> false
    save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("allow_insecure_certs".into(), "true".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();
    save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("allow_insecure_certs".into(), "false".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();

    let logs_u = audit_repo::list_audit_logs(&st_u.pool(), 50).await.unwrap();
    let cnt_u = logs_u
        .iter()
        .filter(|l| l.action == "allow_insecure_certs_changed" && l.status == "ok")
        .count();
    assert!(
        cnt_u >= 4,
        "expected >= 4 allow_insecure_certs_changed logs on st_u, got {cnt_u}"
    );
    let logs_db = audit_repo::list_audit_logs(&state.pool(), 50)
        .await
        .unwrap();
    let cnt_db = logs_db
        .iter()
        .filter(|l| l.action == "allow_insecure_certs_changed" && l.status == "ok")
        .count();
    assert!(
        cnt_db >= 2,
        "expected >= 2 allow_insecure_certs_changed logs on state, got {cnt_db}"
    );

    // LOW-1: Admin save_structured_settings_inner({"verify_ssl": "false"}) updates canonical
    //        "allow_insecure_certs" row to "true" without creating a duplicate "verify_ssl" row.
    use crate::commands::admin_settings::list_admin_controlled_settings_inner;
    save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("verify_ssl".into(), "false".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();
    let admin_items = list_admin_controlled_settings_inner(&state, Some("default".into()))
        .await
        .unwrap();
    assert!(
        !admin_items.iter().any(|i| i.key == "verify_ssl"),
        "must not create duplicate verify_ssl row in admin_controlled_settings"
    );
    let allow_item = admin_items
        .iter()
        .find(|i| i.key == "allow_insecure_certs")
        .expect("allow_insecure_certs row must exist");
    assert_eq!(allow_item.value_display, "true");

    // MEDIUM-1: switch_or_create_profile_inner & import_settings_from_path_inner transitioning
    //           allow_insecure_certs true -> false
    use crate::commands::settings_store::switch_or_create_profile_inner;
    st_u.settings_store.lock().unwrap().profiles.insert(
        "secure_prof".into(),
        HashMap::from([("allow_insecure_certs".into(), "false".into())]),
    );
    save_structured_settings_inner(
        &st_u,
        "default".into(),
        HashMap::from([("allow_insecure_certs".into(), "true".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();
    let sw_bs = switch_or_create_profile_inner(&st_u, "secure_prof".into(), false)
        .await
        .unwrap();
    assert!(!sw_bs.settings.allow_insecure_certs);
    assert!(sw_bs.settings.effective_verify_ssl());

    save_structured_settings_inner(
        &st_u,
        "secure_prof".into(),
        HashMap::from([("allow_insecure_certs".into(), "true".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();
    let imp_sec = dir_unlocked.0.join("revert_secure.json");
    std::fs::write(
        &imp_sec,
        r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"allow_insecure_certs":"false"}}}"#,
    )
    .unwrap();
    let imp_bs = import_settings_from_path_inner(&st_u, imp_sec.to_string_lossy().into(), false)
        .await
        .unwrap();
    assert!(!imp_bs.settings.allow_insecure_certs);
    assert!(imp_bs.settings.effective_verify_ssl());

    // LOW-2: save_settings_inner with secrets: None reverting allow_insecure_certs true -> false
    //        persists "false" to settings.json on disk.
    let pass_mp = zeroize::Zeroizing::new("strong-low2-save-settings-123".to_string());
    {
        let mut auth = st_u.auth.lock().unwrap();
        auth.unlock_mode = crate::auth_state::UnlockMode::MasterPassphrase;
        auth.settings_passphrase = Some(pass_mp.clone());
    }
    let cloned_store = st_u.settings_store.lock().unwrap().clone();
    crate::commands::auth::save_settings_store_for_state(&st_u, cloned_store)
        .await
        .unwrap();
    let mut on_s = ConnectorSettings {
        allow_insecure_certs: true,
        ..Default::default()
    };
    save_settings_inner(
        &st_u,
        SaveSettingsPayload {
            settings: on_s.clone(),
            policy: AIPolicyConfig::default(),
            preferences: AppPreferences::default(),
            branding: UiBranding::default(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap();
    on_s.allow_insecure_certs = false;
    save_settings_inner(
        &st_u,
        SaveSettingsPayload {
            settings: on_s,
            policy: AIPolicyConfig::default(),
            preferences: AppPreferences::default(),
            branding: UiBranding::default(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap();
    let (disk_store, _) = soclens_secrets::settings_store::load_settings_from_path_async(
        std::path::PathBuf::from(&st_u.settings_path),
        soclens_secrets::settings_store::default_local_keyfile_path(),
        Some(pass_mp),
    )
    .await
    .unwrap();
    let active_p = disk_store.profiles.get(&disk_store.active_profile).unwrap();
    assert_eq!(
        active_p.get("allow_insecure_certs").map(String::as_str),
        Some("false")
    );
    assert!(!active_p.contains_key("verify_ssl"));
}
