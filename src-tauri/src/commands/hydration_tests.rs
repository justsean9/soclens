use crate::commands::admin_settings::{
    delete_admin_controlled_setting_inner, list_admin_controlled_settings_inner,
    rehydrate_settings_inner, upsert_admin_controlled_setting_inner,
};
use crate::commands::connectors::test_connector_health_mode_inner;
use crate::commands::get_bootstrap_state_inner;
use crate::commands::settings_store::{
    get_structured_settings_inner, save_structured_settings_inner,
};
use crate::state::{
    format_postgres_connection_error, read_db_backend_kind, sync_db_backend_file, AppState,
    DbBackendFile,
};
use crate::state_persistence::migrate_legacy_db_backend_file_with;
use soclens_core::redaction::redact_secrets;
use soclens_core::AIPolicyConfig;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("soclens_{prefix}_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn db_controlled_settings_hydrate_lock_and_resist_local_clobber() {
    let dir = TempTestDir::new("hydration");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.admin_analysts.clear();
        rbac.role_override = None;
    }

    // 1. Seed DB-controlled settings (locked URL + locked sensitive token + unlocked URL)
    let items = upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_host".into(),
        "https://splunk.example.test:8089".into(),
        Some("splunk".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].value_display, "https://splunk.example.test:8089");

    let items = upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_token".into(),
        "demo-splunk-bearer-secret-9999".into(),
        Some("splunk".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    let tok_row = items.iter().find(|i| i.key == "splunk_token").unwrap();
    assert_eq!(tok_row.value_display, "********");
    assert!(tok_row.is_sensitive);
    assert!(tok_row.locked_for_analysts);

    let _ = upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_es_tenant_field".into(),
        "org_fi".into(),
        Some("splunk".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();

    let _ = upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "gemini_api_key".into(),
        "demo-gemini-secret-1234567890".into(),
        Some("ai".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();

    let _ = upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "rf_llm_provider".into(),
        "gemini".into(),
        Some("ai".into()),
        Some(false),
        Some(false), // unlocked so analyst can override locally
    )
    .await
    .unwrap();

    // 2. Verify BootstrapState reflects hydrated settings, policy tenant field, and secret names (never values!)
    let bs = get_bootstrap_state_inner(&state).await.unwrap();
    assert!(bs.is_admin);
    assert_eq!(bs.caller_role, "admin");
    assert_eq!(
        bs.settings.splunk_base_url,
        "https://splunk.example.test:8089"
    );
    assert_eq!(bs.settings.llm_provider, "gemini");
    assert_eq!(bs.db_controlled_count, 5);
    assert!(bs.configured_secrets.contains(&"splunk_token".to_string()));
    assert!(bs
        .configured_secrets
        .contains(&"gemini_api_key".to_string()));
    assert_eq!(
        bs.secret_sources.get("splunk_token").map(String::as_str),
        Some("db_admin")
    );
    assert!(bs.policy.env_tenant_fields.iter().any(|f| f == "org_fi"));
    let bs_json = serde_json::to_string(&bs).unwrap();
    assert!(!bs_json.contains("demo-splunk-bearer-secret-9999"));
    assert!(!bs_json.contains("demo-gemini-secret-1234567890"));

    // 3. Verify get_structured_settings merges db_admin with locked/db_controlled flags and masked secrets
    let structured = get_structured_settings_inner(&state, Some("default".into()))
        .await
        .unwrap();
    assert!(structured.is_admin);
    assert_eq!(structured.caller_role, "admin");
    assert_eq!(
        structured.settings.len(),
        soclens_core::settings_specs::SETTING_SPECS.len()
    );
    for item in &structured.settings {
        assert!(
            matches!(item.scope.as_str(), "personal" | "workspace" | "admin"),
            "Unexpected scope `{}` for `{}`",
            item.scope,
            item.key
        );
        assert_eq!(
            item.privileged,
            crate::commands::rbac::is_privileged_setting_key(&item.key),
            "Privileged flag drift on `{}`",
            item.key
        );
        if item.privileged {
            assert_eq!(
                item.scope, "admin",
                "Privileged `{}` must be admin-scoped",
                item.key
            );
        }
    }
    assert_eq!(structured.db_controlled_count, 5);
    let sp_host = structured
        .settings
        .iter()
        .find(|s| s.key == "splunk_host")
        .unwrap();
    assert_eq!(sp_host.value, "https://splunk.example.test:8089");
    assert_eq!(sp_host.source, "db_admin");
    assert!(sp_host.locked);
    assert!(sp_host.db_controlled);

    let sp_tok = structured
        .settings
        .iter()
        .find(|s| s.key == "splunk_token")
        .unwrap();
    assert_eq!(sp_tok.value, "********");
    assert!(sp_tok.configured);
    assert_eq!(sp_tok.source, "db_admin");
    assert!(sp_tok.locked);

    // 4. Local save attempting to clobber locked splunk_host/splunk_token with empty strings MUST NOT clobber them!
    // Meanwhile overriding unlocked rf_llm_provider locally MUST succeed.
    let updates = HashMap::from([
        ("splunk_host".into(), String::new()),
        ("splunk_token".into(), String::new()),
        ("rf_llm_provider".into(), "openai".into()),
        ("soclens_timezone".into(), "UTC".into()),
    ]);
    let after_save = save_structured_settings_inner(
        &state,
        "default".into(),
        updates,
        vec!["splunk_host".into(), "splunk_token".into()],
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        after_save.settings.splunk_base_url,
        "https://splunk.example.test:8089"
    );
    assert!(after_save
        .configured_secrets
        .contains(&"splunk_token".to_string()));
    assert_eq!(after_save.settings.llm_provider, "openai");
    assert_eq!(after_save.preferences.timezone, "UTC");

    // 5. Updating metadata of a sensitive DB-controlled setting with "********" preserves the secret value
    let _ = upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_token".into(),
        "********".into(),
        Some("splunk".into()),
        Some(true),
        Some(false),
    )
    .await
    .unwrap();
    {
        let sec = state.secrets.lock().unwrap();
        assert_eq!(
            sec.get("splunk_token").map(String::as_str),
            Some("demo-splunk-bearer-secret-9999")
        );
    }

    // 6. Health card offline check reports source=db_admin & ok=true for Splunk
    let health = test_connector_health_mode_inner(&state, false)
        .await
        .unwrap();
    let sp_card = health.iter().find(|c| c["id"] == "splunk").unwrap();
    assert_eq!(sp_card["ok"], serde_json::json!(true));
    assert_eq!(sp_card["source"], serde_json::json!("db_admin"));

    // 7. Delete a DB-controlled setting and verify list + rehydrate succeed
    let remaining = delete_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "rf_llm_provider".into(),
    )
    .await
    .unwrap();
    assert_eq!(remaining.len(), 4);
    let listed = list_admin_controlled_settings_inner(&state, Some("default".into()))
        .await
        .unwrap();
    assert_eq!(listed.len(), 4);

    let rehydrated = rehydrate_settings_inner(&state, Some("default".into()))
        .await
        .unwrap();
    assert_eq!(rehydrated.db_controlled_count, 4);

    // 8. Without an AdminSettingsKey, refusing plaintext sensitive admin secrets still fails closed!
    let mut keyless_state = state;
    keyless_state.admin_settings_key = None;
    let err = upsert_admin_controlled_setting_inner(
        &keyless_state,
        Some("default".into()),
        "rf_api_token".into(),
        "plaintext-secret-without-key".into(),
        Some("recorded_future".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("AdminSettingsKey") && err.contains("refusing to store plaintext"),
        "Expected fail-closed admin_crypto error, got: {err}"
    );
}

#[test]
fn sync_db_backend_file_preserves_existing_backend_selector_when_profile_omits_db_backend() {
    let dir = TempTestDir::new("preserve_backend");
    let cfg = DbBackendFile {
        backend_kind: "postgres".into(),
    };
    std::fs::write(
        dir.path().join("db_backend.json"),
        serde_json::to_string_pretty(&cfg).unwrap(),
    )
    .unwrap();

    // Saving an unrelated profile map without db_backend MUST NOT wipe db_backend.json
    let unrelated = HashMap::from([("soclens_timezone".into(), "UTC".into())]);
    sync_db_backend_file(dir.path(), &unrelated).unwrap();
    let raw = std::fs::read_to_string(dir.path().join("db_backend.json")).unwrap();
    assert!(!raw.contains("postgres://"));
    let after: DbBackendFile = serde_json::from_str(&raw).unwrap();
    assert_eq!(after.backend_kind, "postgres");
}

#[test]
fn manual_policy_normalization_and_extended_redaction() {
    let mut pol: AIPolicyConfig = serde_json::from_str(
        r#"{"kill_switch_engaged":false,"env_tenant_fields":["org_fi"],"max_tool_steps":50,"learning_mode":"auto"}"#,
    )
    .unwrap();
    pol.normalize_manual_only();
    assert_eq!(pol.env_tenant_fields, vec!["org_fi"]);
    assert_eq!(pol.max_tool_steps, 50);
    assert_eq!(pol.learning_mode, "manual");

    let redacted = redact_secrets(
        "Failed https://api.example/models?key=secret_query_token_123456 with AQ.Ab8RN6DemoFakeKey1234567890 and ApiToken s1_demo_secret_token_999999",
    );
    assert!(!redacted.contains("secret_query_token_123456"));
    assert!(!redacted.contains("AQ.Ab8RN6DemoFakeKey1234567890"));
    assert!(!redacted.contains("s1_demo_secret_token_999999"));
}

#[test]
fn migrate_legacy_db_backend_file_scrubs_plaintext_dsn_and_enforces_0600() {
    let dir = TempTestDir::new("legacy_db_migrate");
    let db_path = dir.path().join("db_backend.json");
    let legacy_dsn =
        "postgresql://soclens:super_secret_pw@db.example.com:5432/soclens?sslmode=verify-full";
    std::fs::write(
        &db_path,
        serde_json::json!({ "postgres_url": legacy_dsn }).to_string(),
    )
    .unwrap();

    let mut stored_in_keyring: Option<String> = None;
    let migrated = migrate_legacy_db_backend_file_with(dir.path(), |dsn| {
        stored_in_keyring = Some(dsn.to_string());
    });
    assert_eq!(migrated.as_deref().map(String::as_str), Some(legacy_dsn));
    assert_eq!(stored_in_keyring.as_deref(), Some(legacy_dsn));

    // Plaintext DSN must be completely scrubbed from db_backend.json.
    let scrubbed = std::fs::read_to_string(&db_path).unwrap();
    assert!(!scrubbed.contains("super_secret_pw"));
    assert!(!scrubbed.contains("postgres_url"));
    assert!(!scrubbed.contains("db.example.com"));
    assert_eq!(
        read_db_backend_kind(dir.path()).as_deref(),
        Some("postgres")
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "scrubbed db_backend.json must have 0600 mode");
    }

    // Subsequent call on already-migrated file is a clean no-op.
    let mut called_again = false;
    assert!(migrate_legacy_db_backend_file_with(dir.path(), |_| {
        called_again = true;
    })
    .is_none());
    assert!(!called_again);
}

#[test]
fn migrate_legacy_db_backend_file_scrubs_insecure_dsn_without_persisting_to_keyring() {
    let dir = TempTestDir::new("legacy_db_insecure");
    let db_path = dir.path().join("db_backend.json");
    std::fs::write(
        &db_path,
        serde_json::json!({
            "postgres_url": "postgresql://soclens:pw123@db.example.com:5432/soclens?sslmode=disable"
        })
        .to_string(),
    )
    .unwrap();

    let mut stored_in_keyring = false;
    let _ = migrate_legacy_db_backend_file_with(dir.path(), |_| {
        stored_in_keyring = true;
    });
    assert!(
        !stored_in_keyring,
        "Insecure remote sslmode=disable DSN must not be cached in OS keyring"
    );
    let scrubbed = std::fs::read_to_string(&db_path).unwrap();
    assert!(!scrubbed.contains("pw123"));
    assert!(!scrubbed.contains("postgres_url"));
}

#[test]
fn format_postgres_connection_error_adds_tls_hints_and_redacts_secrets() {
    let no_tls = format_postgres_connection_error(
        "Database error: server does not support TLS for postgres://soc:TopSecretPass99@db.example.com:5432/soclens",
    );
    assert!(!no_tls.contains("TopSecretPass99"));
    assert!(no_tls.contains("ssl=on"));

    let bad_cert = format_postgres_connection_error(
        "error occurred while attempting to establish a TLS connection: invalid peer certificate: UnknownIssuer",
    );
    assert!(bad_cert.contains("sslrootcert"));
    assert!(bad_cert.contains("sslmode=require"));
}

#[test]
fn lib_rs_registers_new_hydration_and_admin_ipc_commands() {
    let lib_src = include_str!("../lib.rs");
    for cmd in [
        "commands::connectors::sync_connectors_detailed",
        "commands::connectors::list_discovered_tenants",
        "commands::studios::list_static_context",
        "commands::studios::upsert_static_context",
        "commands::studios::delete_static_context",
        "commands::studios::import_static_context_bulk",
        "commands::studios::list_entity_suggestions",
        "commands::studios::resolve_entity_suggestion",
        "commands::admin_settings::list_admin_controlled_settings",
        "commands::admin_settings::upsert_admin_controlled_setting",
        "commands::admin_settings::delete_admin_controlled_setting",
        "commands::admin_settings::rehydrate_settings",
    ] {
        assert!(lib_src.contains(cmd), "Missing invoke_handler entry: {cmd}");
    }
}
