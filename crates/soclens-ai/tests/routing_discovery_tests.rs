use soclens_ai::providers::discover_ai_models;
use soclens_ai::providers::routing::{
    load_admin_task_routing, resolve_routing_config, validate_ai_task_routing_json,
};
use soclens_core::ConnectorSettings;
use soclens_storage::{admin_settings_repo, migrations, StorageEngine};
use std::collections::HashMap;
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[test]
fn validate_ai_task_routing_json_rejects_oversized_invalid_and_non_chat_models() {
    let oversized = format!("{{\"triage_fast_model\":\"{}\"}}", "a".repeat(16_400));
    assert!(oversized.len() > 16_384);
    let err = validate_ai_task_routing_json(&oversized).unwrap_err();
    assert!(err.contains("16384"));

    assert!(validate_ai_task_routing_json("not json").is_err());
    assert!(validate_ai_task_routing_json("[]").is_err());

    for (slot, bad_model) in [
        ("triage_fast_model", "nomic-embed-text"),
        ("chat_tool_model", "text-embedding-3-small"),
        ("reasoning_lead_model", "gemini-embedding-001"),
        ("learn_model", "dall-e-3"),
        ("verifier_report_model", "whisper-1"),
        ("naming_model", "gpt-4o-mini-tts"),
        ("naming_model", "mxbai-embed-large"),
    ] {
        let payload = serde_json::json!({ slot: bad_model }).to_string();
        let err = validate_ai_task_routing_json(&payload)
            .expect_err(&format!("expected {slot}={bad_model} to be rejected"));
        assert!(err.contains(slot));
        assert!(err.contains(bad_model));
    }

    let valid = serde_json::json!({
        "triage_fast_model": "gpt-4o-mini",
        "chat_tool_model": "gpt-4o",
        "reasoning_lead_model": "o3-mini",
        "learn_model": "gpt-4o-mini",
        "verifier_report_model": "gpt-4o",
        "naming_model": "gpt-4o-mini",
        "embedding_model": "text-embedding-3-small"
    })
    .to_string();
    let parsed = validate_ai_task_routing_json(&valid).expect("valid routing JSON");
    assert_eq!(parsed.triage_fast_model, "gpt-4o-mini");
    assert_eq!(parsed.embedding_model, "text-embedding-3-small");
}

#[test]
fn resolve_routing_config_prefers_ai_task_routing_over_alias_json() {
    let mut settings = ConnectorSettings::default();
    settings.custom_fields.insert(
        "ai_task_routing_json".into(),
        r#"{"triage_fast_model":"fallback-model"}"#.into(),
    );
    let cfg_alias = resolve_routing_config(&settings, None);
    assert_eq!(cfg_alias.triage_fast_model, "fallback-model");

    settings.custom_fields.insert(
        "ai_task_routing".into(),
        r#"{"triage_fast_model":"primary-model"}"#.into(),
    );
    let cfg_primary = resolve_routing_config(&settings, None);
    assert_eq!(cfg_primary.triage_fast_model, "primary-model");
}

#[tokio::test]
async fn load_admin_task_routing_prefers_primary_and_falls_back_to_alias() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("routing_test.db"))
        .await
        .unwrap();
    migrations::run_migrations(&engine.pool).await.unwrap();
    admin_settings_repo::upsert_admin_controlled_setting(
        &engine.pool,
        None,
        "ai_task_routing_json",
        r#"{"chat_tool_model":"fallback-admin-model"}"#,
        Some("ai"),
        Some(false),
        Some(true),
        "admin-alice",
    )
    .await
    .unwrap();
    let alias_cfg = load_admin_task_routing(&engine.pool).await.unwrap();
    assert_eq!(alias_cfg.chat_tool_model, "fallback-admin-model");

    admin_settings_repo::upsert_admin_controlled_setting(
        &engine.pool,
        None,
        "ai_task_routing",
        r#"{"chat_tool_model":"primary-admin-model"}"#,
        Some("ai"),
        Some(false),
        Some(true),
        "admin-alice",
    )
    .await
    .unwrap();
    let primary = load_admin_task_routing(&engine.pool).await.unwrap();
    assert_eq!(primary.chat_tool_model, "primary-admin-model");
}

#[tokio::test]
async fn discover_ai_models_excludes_unconfigured_and_populates_curated_embeddings() {
    let settings = ConnectorSettings {
        llm_provider: "openai".into(),
        ..Default::default()
    };
    let secrets = HashMap::from([("openai_api_key".into(), "sk-test-openai".into())]);
    let res = discover_ai_models(&settings, &secrets, None, None, false).await;
    let providers = res["providers"].as_array().unwrap();

    let openai = providers
        .iter()
        .find(|p| p["provider"] == "openai")
        .unwrap();
    assert_eq!(openai["configured"], true);
    assert_eq!(openai["ok"], true);
    assert!(!openai["models"].as_array().unwrap().is_empty());
    assert_eq!(
        openai["embedding_models"],
        serde_json::json!(["text-embedding-3-small", "text-embedding-3-large"])
    );

    let anthropic = providers
        .iter()
        .find(|p| p["provider"] == "anthropic")
        .unwrap();
    assert_eq!(anthropic["configured"], false);
    assert_eq!(anthropic["ok"], false);
    assert!(anthropic["models"].as_array().unwrap().is_empty());
    assert!(anthropic["embedding_models"].as_array().unwrap().is_empty());

    let all_emb = res["embedding_models"].as_array().unwrap();
    assert!(all_emb.contains(&serde_json::json!("text-embedding-3-small")));
    assert!(!all_emb.contains(&serde_json::json!("nomic-embed-text")));
}

#[tokio::test]
async fn discover_ai_models_probe_only_probes_configured_and_falls_back_embeddings() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "object": "list",
            "data": [
                { "id": "gpt-4o-mini" },
                { "id": "gpt-4o" }
            ]
        })))
        .mount(&server)
        .await;

    let settings = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: format!("{}/v1", server.uri()),
        ..Default::default()
    };
    let secrets = HashMap::from([("rf_llm_api_key".into(), "sk-test-gateway".into())]);

    let res = discover_ai_models(&settings, &secrets, None, None, true).await;
    let providers = res["providers"].as_array().unwrap();

    let openai = providers
        .iter()
        .find(|p| p["provider"] == "openai")
        .unwrap();
    assert_eq!(openai["configured"], true);
    assert_eq!(openai["ok"], true);
    assert_eq!(openai["live_verified"], true);
    assert_eq!(
        openai["models"],
        serde_json::json!(["gpt-4o-mini", "gpt-4o"])
    );
    assert_eq!(
        openai["embedding_models"],
        serde_json::json!(["text-embedding-3-small", "text-embedding-3-large"])
    );

    let gemini = providers
        .iter()
        .find(|p| p["provider"] == "gemini")
        .unwrap();
    assert_eq!(gemini["configured"], false);
    assert_eq!(gemini["ok"], false);
    assert!(gemini["models"].as_array().unwrap().is_empty());
    assert!(gemini["embedding_models"].as_array().unwrap().is_empty());
    assert!(gemini["error"].is_null());
}
