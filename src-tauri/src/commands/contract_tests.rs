use crate::commands::{test_database_connection_impl, SaveSettingsPayload};
use crate::state::{
    apply_profile_to_runtime, sync_db_backend_file, validate_postgres_dsn, DbBackendFile,
};
use chrono::Utc;
use soclens_ai::orchestrator::{resolve_effective_llm_request, ChatTurnParams};
use soclens_ai::providers::resolve_llm_api_key;
use soclens_core::settings_specs::SETTING_SPECS;
use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings, LiveChatState};
use soclens_secrets::pam::PamProviderKind;
use soclens_sigma::SigmaConversionProfile;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct TestDir(PathBuf);

impl TestDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("soclens_{prefix}_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn save_settings_payload_camel_case_and_alias() {
    let camel_json = serde_json::json!({
        "settings": ConnectorSettings::default(),
        "policy": AIPolicyConfig::default(),
        "preferences": AppPreferences::default(),
        "branding": soclens_core::UiBranding::default(),
        "secrets": { "rf_llm_api_key": "demo-token-1" },
        "vaultPassphrase": "pass-camel"
    });
    let parsed: SaveSettingsPayload =
        serde_json::from_value(camel_json).expect("camelCase SaveSettingsPayload");
    assert_eq!(parsed.vault_passphrase.as_deref(), Some("pass-camel"));

    let snake_alias_json = serde_json::json!({
        "settings": ConnectorSettings::default(),
        "policy": AIPolicyConfig::default(),
        "preferences": AppPreferences::default(),
        "branding": soclens_core::UiBranding::default(),
        "vault_passphrase": "pass-snake"
    });
    let parsed_alias: SaveSettingsPayload =
        serde_json::from_value(snake_alias_json).expect("snake alias SaveSettingsPayload");
    assert_eq!(parsed_alias.vault_passphrase.as_deref(), Some("pass-snake"));

    #[derive(serde::Deserialize)]
    struct Wrapped {
        payload: SaveSettingsPayload,
    }
    let wrapped: Wrapped = serde_json::from_value(serde_json::json!({
        "payload": {
            "settings": ConnectorSettings::default(),
            "policy": AIPolicyConfig::default(),
            "preferences": AppPreferences::default(),
            "branding": soclens_core::UiBranding::default(),
        }
    }))
    .expect("wrapped { payload }");
    assert!(wrapped.payload.vault_passphrase.is_none());
}

#[test]
fn pam_provider_kind_deserializes_settings_specs_aliases() {
    let cases = [
        ("\"hashicorp_vault\"", PamProviderKind::HashicorpVault),
        (
            "\"onepassword_connect\"",
            PamProviderKind::OnePasswordConnect,
        ),
        (
            "\"one_password_connect\"",
            PamProviderKind::OnePasswordConnect,
        ),
        ("\"bitwarden\"", PamProviderKind::Bitwarden),
        ("\"secret_server\"", PamProviderKind::DelineaSecretServer),
        (
            "\"delinea_secret_server\"",
            PamProviderKind::DelineaSecretServer,
        ),
        ("\"akeyless\"", PamProviderKind::Akeyless),
    ];
    for (raw, expected) in cases {
        let decoded: PamProviderKind = serde_json::from_str(raw).expect("PamProviderKind");
        assert_eq!(decoded, expected);
    }
}

#[test]
fn ai_policy_and_live_chat_state_backward_compatible_defaults() {
    let old_policy = serde_json::json!({
        "kill_switch_engaged": false,
        "max_tool_steps": 8,
        "learning_mode": "auto",
        "env_tenant_fields": ["tenant"],
        "auto_splunk_learning_enabled": true,
        "auto_s1_learning_enabled": false,
        "auto_rf_learning_enabled": false
    });
    let policy: AIPolicyConfig =
        serde_json::from_value(old_policy).expect("minimal AIPolicyConfig");
    assert!(policy.disabled_tools.is_empty());
    assert_eq!(policy.max_identical_tool_calls, 4);
    assert_eq!(policy.max_same_tool_failures, 3);

    let old_live = serde_json::json!({
        "scope_type": "channel",
        "scope_id": "ch_general_hunt",
        "sub_id": "default",
        "kind": "stream",
        "status": "running",
        "analyst": "alice",
        "question": "q",
        "thinking": [],
        "content": "",
        "tool_events": [],
        "updated_at": Utc::now().to_rfc3339()
    });
    let live: LiveChatState = serde_json::from_value(old_live).expect("minimal LiveChatState");
    assert!(live.run_id.is_none());
}

#[test]
fn setting_specs_include_ai_and_copilot_keys() {
    let keys: Vec<&str> = SETTING_SPECS.iter().map(|s| s.key).collect();
    for required in [
        "rf_llm_reasoning_effort",
        "rf_llm_verify_ssl",
        "llm_visible_providers",
        "ms_copilot_graph_base_url",
        "ms_copilot_web_grounding",
        "ms_copilot_d2e_url",
        "ms_copilot_environment_id",
        "ms_copilot_agent_schema",
        "ms_copilot_directline_url",
        "ms_copilot_token_endpoint",
        "ms_copilot_directline_secret",
        "ms_copilot_bearer_token",
        "ms_security_copilot_workspace",
    ] {
        assert!(
            keys.contains(&required),
            "Missing SETTING_SPEC key: {required}"
        );
    }
}

#[test]
fn apply_profile_preserves_distinct_llm_keys_maps_pam_and_resets_cleared_keys() {
    let mut profile = HashMap::from([
        (
            "splunk_host".into(),
            "https://splunk.example.org:8089".into(),
        ),
        ("splunk_verify_ssl".into(), "true".into()),
        ("s1_console_url".into(), "https://s1.example.org".into()),
        ("s1_verify_ssl".into(), "false".into()),
        ("rf_llm_provider".into(), "gemini".into()),
        ("rf_llm_model".into(), "gemini-2.5-flash".into()),
        ("rf_llm_reasoning_effort".into(), "high".into()),
        ("rf_llm_api_key".into(), "demo-openai-key".into()),
        ("gemini_api_key".into(), "demo-gemini-key".into()),
        ("anthropic_api_key".into(), "demo-anthropic-key".into()),
        (
            "ms_copilot_bearer_token".into(),
            "demo-copilot-bearer".into(),
        ),
        ("secret_provider".into(), "onepassword_connect".into()),
        ("onepassword_url".into(), "https://op.example.com".into()),
        ("onepassword_token".into(), "demo-op-token".into()),
        ("vault_secret_map".into(), "rf_api_token=kv/rf".into()),
        ("soclens_timezone".into(), "UTC".into()),
        ("soclens_analyst_id".into(), "analyst_zero".into()),
        ("splunk_es_user".into(), "daniel.brooks".into()),
    ]);

    let mut settings = ConnectorSettings::default();
    let mut secrets = HashMap::from([("vault_only_secret".into(), "keep-me".into())]);
    let mut prefs = AppPreferences::default();

    apply_profile_to_runtime(&profile, &[], &mut settings, &mut secrets, &mut prefs);

    assert_eq!(settings.splunk_base_url, "https://splunk.example.org:8089");
    assert!(settings.splunk_verify_ssl);
    assert!(!settings.s1_verify_ssl);
    assert_eq!(settings.pam_provider, "onepassword_connect");
    assert_eq!(settings.pam_url, "https://op.example.com");
    assert_eq!(
        settings
            .custom_fields
            .get("vault_secret_map")
            .map(String::as_str),
        Some("rf_api_token=kv/rf")
    );
    assert_eq!(
        settings
            .custom_fields
            .get("rf_llm_reasoning_effort")
            .map(String::as_str),
        Some("high")
    );
    assert_eq!(prefs.timezone, "UTC");
    assert_eq!(prefs.manual_analyst_id.as_deref(), Some("analyst_zero"));
    assert_eq!(
        settings
            .custom_fields
            .get("splunk_es_user")
            .map(String::as_str),
        Some("daniel.brooks")
    );

    assert_eq!(
        secrets.get("vault_only_secret").map(String::as_str),
        Some("keep-me")
    );
    assert_eq!(
        secrets.get("rf_llm_api_key").map(String::as_str),
        Some("demo-openai-key")
    );
    assert_eq!(
        secrets.get("gemini_api_key").map(String::as_str),
        Some("demo-gemini-key")
    );
    assert_eq!(
        secrets.get("anthropic_api_key").map(String::as_str),
        Some("demo-anthropic-key")
    );
    assert_eq!(
        secrets.get("ms_copilot_bearer_token").map(String::as_str),
        Some("demo-copilot-bearer")
    );
    assert_eq!(
        secrets.get("onepassword_token").map(String::as_str),
        Some("demo-op-token")
    );

    // Clearing profile keys resets non-secret settings to secure defaults (verify_ssl = true)
    // while preserving vault/PAM secrets not listed in cleared_keys.
    profile.clear();
    apply_profile_to_runtime(&profile, &[], &mut settings, &mut secrets, &mut prefs);
    assert!(settings.splunk_base_url.is_empty());
    assert!(settings.splunk_verify_ssl);
    assert!(settings.s1_verify_ssl);
    assert!(settings.pam_provider.is_empty());
    assert!(settings.pam_url.is_empty());
    assert!(!settings.custom_fields.contains_key("vault_secret_map"));
    assert!(!settings
        .custom_fields
        .contains_key("rf_llm_reasoning_effort"));
    assert_eq!(prefs.timezone, "America/New_York");
    assert!(prefs.manual_analyst_id.is_none());
    assert_eq!(
        secrets.get("gemini_api_key").map(String::as_str),
        Some("demo-gemini-key")
    );
    assert_eq!(
        secrets.get("vault_only_secret").map(String::as_str),
        Some("keep-me")
    );

    // Explicit opt-out for splunk_verify_ssl is honored when set.
    let opt_out = HashMap::from([("splunk_verify_ssl".into(), "false".into())]);
    apply_profile_to_runtime(&opt_out, &[], &mut settings, &mut secrets, &mut prefs);
    assert!(!settings.splunk_verify_ssl);

    let explicit_clear = vec![
        "gemini_api_key".to_string(),
        "anthropic_api_key".to_string(),
        "rf_llm_api_key".to_string(),
    ];
    apply_profile_to_runtime(
        &profile,
        &explicit_clear,
        &mut settings,
        &mut secrets,
        &mut prefs,
    );
    assert!(!secrets.contains_key("gemini_api_key"));
    assert!(!secrets.contains_key("anthropic_api_key"));
    assert!(!secrets.contains_key("rf_llm_api_key"));
    assert!(!secrets.contains_key("llm_api_key"));
    assert_eq!(
        secrets.get("vault_only_secret").map(String::as_str),
        Some("keep-me")
    );
}

#[test]
fn resolve_llm_api_key_follows_provider_precedence() {
    let secrets = HashMap::from([
        ("rf_llm_api_key".into(), "demo-openai".into()),
        ("gemini_api_key".into(), "demo-gemini".into()),
        ("anthropic_api_key".into(), "demo-anthropic".into()),
        ("ms_copilot_bearer_token".into(), "demo-ms-bearer".into()),
    ]);
    assert_eq!(resolve_llm_api_key("gemini", &secrets), "demo-gemini");
    assert_eq!(resolve_llm_api_key("anthropic", &secrets), "demo-anthropic");
    assert_eq!(resolve_llm_api_key("openai", &secrets), "demo-openai");
    assert_eq!(
        resolve_llm_api_key("m365_copilot", &secrets),
        "demo-ms-bearer"
    );

    let fallback_only = HashMap::from([("llm_api_key".into(), "demo-fallback".into())]);
    assert_eq!(
        resolve_llm_api_key("gemini", &fallback_only),
        "demo-fallback"
    );
}

#[tokio::test]
async fn db_backend_file_sync_and_test_database_connection_validation() {
    let dir = TestDir::new("case");
    let pg_map = HashMap::from([
        ("db_backend".into(), "postgres".into()),
        (
            "db_dsn".into(),
            "postgres://soc:pw@db.example.com:5432/soclens".into(),
        ),
    ]);
    sync_db_backend_file(dir.path(), &pg_map).unwrap();
    let raw_text = std::fs::read_to_string(dir.path().join("db_backend.json")).unwrap();
    assert!(!raw_text.contains("postgres://"));
    assert!(!raw_text.contains("pw@"));
    let raw: DbBackendFile = serde_json::from_str(&raw_text).unwrap();
    assert_eq!(raw.backend_kind, "postgres");

    let sqlite_map = HashMap::from([("db_backend".into(), "sqlite".into())]);
    sync_db_backend_file(dir.path(), &sqlite_map).unwrap();
    let cleared: DbBackendFile =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("db_backend.json")).unwrap())
            .unwrap();
    assert_eq!(cleared.backend_kind, "sqlite");

    assert!(validate_postgres_dsn("postgres://u:p@db.example.com:5432/soclens").is_ok());
    assert!(validate_postgres_dsn("postgresql://u:p@db.example.com:5432/soclens").is_ok());
    assert!(validate_postgres_dsn("mysql://u:p@db.example.com:3306/soclens").is_err());

    let sqlite_res = test_database_connection_impl(None, Some("sqlite".into())).await;
    assert_eq!(sqlite_res["ok"], serde_json::json!(true));
    assert_eq!(sqlite_res["dialect"], serde_json::json!("sqlite"));

    let bad_scheme = test_database_connection_impl(
        Some("http://db.example.com".into()),
        Some("postgres".into()),
    )
    .await;
    assert_eq!(bad_scheme["ok"], serde_json::json!(false));
    assert_eq!(bad_scheme["dialect"], serde_json::json!("postgres"));

    let after: DbBackendFile =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("db_backend.json")).unwrap())
            .unwrap();
    assert_eq!(after.backend_kind, "sqlite");
}

#[test]
fn lib_rs_registers_all_required_ipc_commands_and_camel_case_contracts() {
    let lib_src = include_str!("../lib.rs");
    for cmd in [
        "commands::get_bootstrap_state",
        "commands::send_chat_message",
        "commands::list_active_runs",
        "commands::assign_alert_to_self",
        "commands::splunk_owner::list_splunk_es_users",
        "commands::save_settings",
        "commands::test_database_connection",
        "commands::configure_database_backend",
        "commands::settings_store::save_structured_settings",
        "commands::settings_store::switch_or_create_profile",
        "commands::settings_store::import_settings_from_path",
        "commands::studios::hydrate_pam_secrets",
        "commands::studios::list_ai_models",
        "commands::studios::list_personas",
        "commands::studios::upsert_persona",
        "commands::studios::add_knowledge_entry",
        "commands::studios::update_knowledge_entry",
        "commands::studios::test_connector_health",
    ] {
        assert!(lib_src.contains(cmd), "Missing invoke_handler entry: {cmd}");
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SaveStructuredArgs {
        profile: String,
        updates: HashMap<String, String>,
        clear_keys: Vec<String>,
    }
    let ssa: SaveStructuredArgs = serde_json::from_value(serde_json::json!({
        "profile": "default",
        "updates": { "rf_llm_provider": "gemini" },
        "clearKeys": ["splunk_host"]
    }))
    .unwrap();
    assert_eq!(ssa.profile, "default");
    assert_eq!(ssa.updates["rf_llm_provider"], "gemini");
    assert_eq!(ssa.clear_keys, vec!["splunk_host"]);

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ConfigureDbArgs {
        postgres_url: Option<String>,
    }
    let cda: ConfigureDbArgs = serde_json::from_value(serde_json::json!({
        "postgresUrl": "postgres://u:p@db.example.com:5432/soclens"
    }))
    .unwrap();
    assert!(cda.postgres_url.is_some());

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SendChatArgs {
        scope_type: String,
        scope_id: String,
        sub_id: String,
        prompt: String,
        tenant_id: String,
        persona_prompt: String,
        provider_override: Option<String>,
        model_override: Option<String>,
        reasoning_effort: Option<String>,
        enable_tools: Option<bool>,
    }
    let sca: SendChatArgs = serde_json::from_value(serde_json::json!({
        "scopeType": "channel",
        "scopeId": "ch_general_hunt",
        "subId": "default",
        "prompt": "triage",
        "tenantId": "global",
        "personaPrompt": "",
        "providerOverride": "openai",
        "modelOverride": "gpt-4o-mini",
        "reasoningEffort": "medium",
        "enableTools": false
    }))
    .unwrap();
    assert_eq!(sca.scope_type, "channel");
    assert_eq!(sca.scope_id, "ch_general_hunt");
    assert_eq!(sca.sub_id, "default");
    assert_eq!(sca.prompt, "triage");
    assert_eq!(sca.tenant_id, "global");
    assert_eq!(sca.persona_prompt, "");
    assert_eq!(sca.provider_override.as_deref(), Some("openai"));
    assert_eq!(sca.model_override.as_deref(), Some("gpt-4o-mini"));
    assert_eq!(sca.reasoning_effort.as_deref(), Some("medium"));
    assert_eq!(sca.enable_tools, Some(false));
}

#[test]
fn sync_db_backend_file_rejects_invalid_dsn_scheme_and_ignores_masked_placeholder() {
    let dir = TestDir::new("dsn_guard");
    let invalid_map = HashMap::from([
        ("db_backend".into(), "postgres".into()),
        (
            "db_dsn".into(),
            "mysql://analyst:pass@db.example.com:3306/soclens".into(),
        ),
    ]);
    assert!(
        sync_db_backend_file(dir.path(), &invalid_map).is_err(),
        "sync_db_backend_file must reject non-postgres DSN schemes when db_backend=postgres"
    );

    let masked_map = HashMap::from([
        ("db_backend".into(), "postgres".into()),
        ("db_dsn".into(), "********".into()),
    ]);
    assert!(
        sync_db_backend_file(dir.path(), &masked_map).is_err()
            || !std::fs::read_to_string(dir.path().join("db_backend.json"))
                .unwrap_or_default()
                .contains("********"),
        "sync_db_backend_file must never write masked '********' into db_backend.json"
    );
}

#[test]
fn cross_provider_override_does_not_inherit_previous_model_or_base_url() {
    let base_params = ChatTurnParams {
        scope_type: "channel".into(),
        scope_id: "ch_general_hunt".into(),
        sub_id: "default".into(),
        analyst: "alice".into(),
        tenant_id: "global".into(),
        prompt: "summarize alert".into(),
        persona_system_prompt: String::new(),
        settings: ConnectorSettings {
            llm_provider: "openai".into(),
            llm_model: "gpt-4o".into(),
            llm_base_url: "https://llm.example.com/v1".into(),
            ..Default::default()
        },
        secrets: HashMap::from([
            ("rf_llm_api_key".into(), "demo-openai".into()),
            ("gemini_api_key".into(), "demo-gemini".into()),
        ]),
        policy: AIPolicyConfig::default(),
        sigma_profile: SigmaConversionProfile::default(),
        provider_override: Some("gemini".into()),
        model_override: None,
        reasoning_effort: None,
        enable_tools: true,
    };
    let cross = resolve_effective_llm_request(&base_params);
    assert_eq!(cross.provider, "gemini");
    assert!(cross.model.is_empty());
    assert!(cross.base_url.is_empty());
    assert_eq!(cross.api_key, "demo-gemini");

    let same_params = ChatTurnParams {
        provider_override: None,
        ..base_params
    };
    let same = resolve_effective_llm_request(&same_params);
    assert_eq!(same.provider, "openai");
    assert_eq!(same.model, "gpt-4o");
    assert_eq!(same.base_url, "https://llm.example.com/v1");
}
