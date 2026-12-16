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
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let p =
            std::env::temp_dir().join(format!("soclens_rbac_{prefix}_{}", Uuid::new_v4().simple()));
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

fn set_role(state: &AppState, role: CallerRole) {
    state.rbac.lock().unwrap().role_override = Some(role);
}

fn snapshot_payload(state: &AppState) -> SaveSettingsPayload {
    SaveSettingsPayload {
        settings: state.snapshot().unwrap().settings.clone(),
        policy: state.snapshot().unwrap().policy.clone(),
        preferences: state.snapshot().unwrap().preferences.clone(),
        branding: state.snapshot().unwrap().branding.clone(),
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

async fn assert_save_err(state: &AppState, payload: SaveSettingsPayload, expect: &str, ctx: &str) {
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
    audit_repo::list_audit_logs(&state.pool(), 100)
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
        let res = test_database_connection_with_state(&state, Some(dsn), Some("postgres".into()))
            .await
            .unwrap();
        assert_eq!(res["ok"], serde_json::json!(false));
        assert_eq!(res["dialect"], serde_json::json!("postgres"));
        assert!(!serde_json::to_string(&res).unwrap().contains(canary_pw));
    }

    let logs = audit_repo::list_audit_logs(&state.pool(), 50)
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

    state
        .update_snapshot(|snap| {
            let s = &mut snap.settings;
            s.custom_fields
                .insert("splunk_es_tenant_field".into(), "corp_tenant".into());
            s.custom_fields.insert("db_backend".into(), "sqlite".into());
            s.custom_fields
                .insert("protected_blocklist_cidrs".into(), "198.51.100.0/24".into());
        })
        .unwrap();
    let baseline = state.snapshot().unwrap().settings.clone();
    set_role(&state, CallerRole::Analyst);

    // 1. Adding or modifying privileged custom_fields keys (including case variants & non-secret "********").
    for (k, v) in [
        ("splunk_es_tenant_field", "rogue_tenant"),
        ("SPLUNK_ES_TENANT_ALIASES", "customer,org"),
        ("soclens_admin_analysts", "analyst_bob"),
        ("idle_auto_lock_minutes", "0"),
        ("DB_HOST", "db.example.net"),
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
        &[
            ("splunk_es_tenant_field", "corp_tenant"),
            ("SPLUNK_ES_TENANT_FIELD", "rogue_tenant"),
        ],
    );
    assert_save_err(
        &state,
        dup,
        "Permission denied",
        "dup SPLUNK_ES_TENANT_FIELD",
    )
    .await;

    // 4. Privileged keys submitted in `payload.secrets`, and reserved `system` manual_analyst_id.
    for (sec_key, sec_val) in [("db_password", "attacker-db-pass")] {
        let mut p = snapshot_payload(&state);
        p.secrets = Some(HashMap::from([(sec_key.into(), sec_val.into())]));
        assert_save_err(&state, p, "Permission denied", sec_key).await;
    }
    let mut sys_p = snapshot_payload(&state);
    sys_p.preferences.manual_analyst_id = Some("System".into());
    assert_save_err(&state, sys_p, "cannot be impersonated", "system id").await;

    assert_eq!(
        state.snapshot().unwrap().settings.custom_fields,
        baseline.custom_fields
    );
    assert!(denied_count(&state, "save_settings").await >= 14);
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
            .snapshot()
            .unwrap()
            .secrets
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

    let kv_raw = audit_repo::get_kv_setting(&state.pool(), "connector_settings")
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
async fn non_admin_and_shared_mode_spoof_rejected_on_test_database_connection_without_dsn_leak() {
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

    // Verified analysts can test DB connectivity (AnalystVerified), while reserved `system` identity is rejected without leaking DSN.
    set_role(&state, CallerRole::Analyst);
    let ok_sqlite = test_database_connection_with_state(&state, None, Some("sqlite".into()))
        .await
        .unwrap();
    assert_eq!(ok_sqlite["ok"], serde_json::json!(true));

    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("system".into());
        })
        .unwrap();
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
    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = None;
        })
        .unwrap();

    // Shared-DB mode with `manual_analyst_id` spoofing an allowlisted admin must still fail closed.
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.role_override = None;
        rbac.shared_db_mode = true;
        rbac.db_session_user = Some("pg_standard_analyst".into());
        rbac.db_role_is_admin = false;
        rbac.admin_analysts.insert("real_soc_admin".into());
    }
    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("real_soc_admin".into());
        })
        .unwrap();

    let spoof_res =
        test_database_connection_with_state(&state, Some(explicit_dsn), Some("postgres".into()))
            .await
            .unwrap();
    assert_eq!(spoof_res["ok"], serde_json::json!(false));
    assert!(!serde_json::to_string(&spoof_res)
        .unwrap()
        .contains(canary_pw));

    let logs = audit_repo::list_audit_logs(&state.pool(), 50)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "database_connection_tested" && l.actor == "pg_standard_analyst"));
    let denied_logs: Vec<_> = logs
        .iter()
        .filter(|l| l.action == "test_database_connection" && l.status == "denied")
        .collect();
    assert!(denied_logs.len() >= 3);
    assert_no_canary_in_logs(&logs, canary_pw);
}
