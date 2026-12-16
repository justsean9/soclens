use soclens_ai::providers::can_attach_provider_key;
use soclens_ai::swarm::{
    clamp_worker_assignments_to_accessible, discover_accessible_swarm_models,
    is_swarm_provider_configured, resolve_swarm_provider_api_key, validate_swarm_assignments,
};
use soclens_core::{AiTaskRoutingConfig, ConnectorSettings, SwarmRole, SwarmWorkerAssignment};
use std::collections::HashMap;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn live_probe_returns_only_accessible_chat_models_from_configured_openai_gateway() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "object": "list",
            "data": [
                { "id": "gemma-4-26B" },
                { "id": "gemma-4-31B-w4a16" },
                { "id": "muse-glimmer-30b" },
                { "id": "nomic-embed-text" }
            ]
        })))
        .mount(&server)
        .await;

    let settings = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: format!("{}/v1", server.uri()),
        llm_model: "gemma-4-26B".into(),
        ..Default::default()
    };
    let secrets = HashMap::from([("rf_llm_api_key".into(), "sk-test-gateway".into())]);
    let routing = AiTaskRoutingConfig {
        non_tool_models: vec!["muse-glimmer-30b".into()],
        ..Default::default()
    };

    let report = discover_accessible_swarm_models(&settings, &secrets, &routing, true).await;
    assert!(report.probed);
    assert_eq!(report.configured_providers, vec!["openai".to_string()]);
    assert_eq!(report.default_provider, "openai");
    assert_eq!(report.default_model, "gemma-4-26B");

    let ids: Vec<&str> = report.models.iter().map(|m| m.model_id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["gemma-4-26B", "gemma-4-31B-w4a16", "muse-glimmer-30b"]
    );
    assert!(!ids.contains(&"nomic-embed-text"));
    assert!(report
        .models
        .iter()
        .all(|m| m.provider == "openai" && m.source == "live_probe"));

    let muse = report
        .models
        .iter()
        .find(|m| m.model_id == "muse-glimmer-30b")
        .unwrap();
    assert!(!muse.supports_tools);
    let gemma = report
        .models
        .iter()
        .find(|m| m.model_id == "gemma-4-26B")
        .unwrap();
    assert!(gemma.supports_tools);
}

#[tokio::test]
async fn live_probe_401_fails_closed_with_zero_models_and_redacted_warning() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(ResponseTemplate::new(401).set_body_string("Unauthorized"))
        .mount(&server)
        .await;

    let settings = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: format!("{}/v1", server.uri()),
        ..Default::default()
    };
    let secrets = HashMap::from([("openai_api_key".into(), "sk-invalid-secret".into())]);
    let routing = AiTaskRoutingConfig::default();

    let report = discover_accessible_swarm_models(&settings, &secrets, &routing, true).await;
    assert!(report.probed);
    assert!(
        report.models.is_empty(),
        "401 must yield 0 models, never curated fallbacks"
    );
    assert!(!report.warnings.is_empty());
    assert!(!report.warnings.join(" ").contains("sk-invalid-secret"));
}

#[test]
fn generic_llm_key_does_not_leak_or_mark_other_providers_configured() {
    let settings = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: "https://gateway.example.com/v1".into(),
        ..Default::default()
    };
    let secrets = HashMap::from([("rf_llm_api_key".into(), "sk-gateway-only".into())]);

    assert_eq!(
        resolve_swarm_provider_api_key("openai", &settings, &secrets),
        "sk-gateway-only"
    );
    assert_eq!(
        resolve_swarm_provider_api_key("anthropic", &settings, &secrets),
        ""
    );
    assert!(is_swarm_provider_configured("openai", &settings, &secrets));
    assert!(!is_swarm_provider_configured(
        "anthropic",
        &settings,
        &secrets
    ));
    assert!(!is_swarm_provider_configured("gemini", &settings, &secrets));
    assert!(!is_swarm_provider_configured("ollama", &settings, &secrets));
}

#[tokio::test]
async fn swarm_allowed_models_policy_filters_discovered_models_and_validation_rejects_unlisted() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [
                { "id": "gemma-4-26B" },
                { "id": "unapproved-model" }
            ]
        })))
        .mount(&server)
        .await;

    let mut settings = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: format!("{}/v1", server.uri()),
        llm_model: "gemma-4-26B".into(),
        ..Default::default()
    };
    settings
        .custom_fields
        .insert("swarm_allowed_models".into(), "gemma-4-26B".into());
    let secrets = HashMap::from([("openai_api_key".into(), "sk-valid".into())]);
    let routing = AiTaskRoutingConfig::default();

    let report = discover_accessible_swarm_models(&settings, &secrets, &routing, true).await;
    assert_eq!(report.models.len(), 1);
    assert_eq!(report.models[0].model_id, "gemma-4-26B");

    let valid = vec![SwarmWorkerAssignment {
        role: SwarmRole::SiemHunter,
        name: None,
        provider: Some("openai".into()),
        model_id: Some("gemma-4-26B".into()),
        enabled: true,
        task_summary: None,
        instruction: None,
    }];
    assert!(validate_swarm_assignments(&valid, &report, &settings, &secrets).is_ok());

    let unapproved = vec![SwarmWorkerAssignment {
        role: SwarmRole::SiemHunter,
        name: None,
        provider: Some("openai".into()),
        model_id: Some("unapproved-model".into()),
        enabled: true,
        task_summary: None,
        instruction: None,
    }];
    assert!(validate_swarm_assignments(&unapproved, &report, &settings, &secrets).is_err());

    let unconfigured_provider = vec![SwarmWorkerAssignment {
        role: SwarmRole::EdrForensics,
        name: None,
        provider: Some("anthropic".into()),
        model_id: Some("claude-sonnet-4".into()),
        enabled: true,
        task_summary: None,
        instruction: None,
    }];
    assert!(
        validate_swarm_assignments(&unconfigured_provider, &report, &settings, &secrets).is_err()
    );

    let embed_model = vec![SwarmWorkerAssignment {
        role: SwarmRole::TiOsint,
        name: None,
        provider: Some("openai".into()),
        model_id: Some("nomic-embed-text".into()),
        enabled: true,
        task_summary: None,
        instruction: None,
    }];
    assert!(validate_swarm_assignments(&embed_model, &report, &settings, &secrets).is_err());

    // Prompt-injected or stale worker assignment gets clamped to accessible model.
    let clamped = clamp_worker_assignments_to_accessible(unapproved, &report, &routing);
    assert_eq!(clamped[0].provider.as_deref(), Some("openai"));
    assert_eq!(clamped[0].model_id.as_deref(), Some("gemma-4-26B"));
}

#[test]
fn secondary_provider_custom_base_url_key_attachment_enforces_origin() {
    let mut settings = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: "https://primary.example.com/v1".into(),
        ..Default::default()
    };
    settings.custom_fields.insert(
        "anthropic_base_url".into(),
        "https://anthropic-proxy.example.com/v1".into(),
    );

    assert!(can_attach_provider_key(
        "anthropic",
        "https://anthropic-proxy.example.com/v1",
        &settings
    ));
    assert!(!can_attach_provider_key(
        "anthropic",
        "https://api.anthropic.com/v1",
        &settings
    ));
    assert!(!can_attach_provider_key(
        "anthropic",
        "https://evil.example.net/v1",
        &settings
    ));
}

#[tokio::test]
async fn inherited_non_streaming_provider_rejected_even_without_probe() {
    let settings = ConnectorSettings {
        llm_provider: "m365_copilot".into(),
        ..Default::default()
    };
    let secrets = HashMap::new();
    let routing = AiTaskRoutingConfig::default();
    let report = discover_accessible_swarm_models(&settings, &secrets, &routing, false).await;

    let inherited_worker = vec![SwarmWorkerAssignment {
        role: SwarmRole::SiemHunter,
        name: None,
        provider: None,
        model_id: Some("m365-copilot-chat".into()),
        enabled: true,
        task_summary: None,
        instruction: None,
    }];
    assert!(validate_swarm_assignments(&inherited_worker, &report, &settings, &secrets).is_err());
}

#[tokio::test]
async fn gemini_discovery_filters_non_chat_modalities_and_unsupported_generation_methods() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1beta/models"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "models": [
                {
                    "name": "models/gemini-2.5-flash",
                    "supportedGenerationMethods": ["generateContent", "countTokens"]
                },
                {
                    "name": "models/gemini-2.5-flash-preview-tts",
                    "supportedGenerationMethods": ["generateContent"]
                },
                {
                    "name": "models/gemini-2.5-flash-image-generation",
                    "supportedGenerationMethods": ["generateContent"]
                },
                {
                    "name": "models/imagen-3.0-generate-002",
                    "supportedGenerationMethods": ["predict"]
                },
                {
                    "name": "models/veo-2.0-generate-001",
                    "supportedGenerationMethods": ["predictLongRunning"]
                },
                {
                    "name": "models/text-embedding-004",
                    "supportedGenerationMethods": ["embedContent"]
                }
            ]
        })))
        .mount(&server)
        .await;

    let mut settings = ConnectorSettings {
        llm_provider: "gemini".into(),
        llm_base_url: format!("{}/v1beta", server.uri()),
        ..Default::default()
    };
    settings
        .custom_fields
        .insert("gemini_base_url".into(), format!("{}/v1beta", server.uri()));
    let secrets = HashMap::from([("gemini_api_key".into(), "AIzaTestKey123".into())]);
    let routing = AiTaskRoutingConfig::default();

    let report = discover_accessible_swarm_models(&settings, &secrets, &routing, true).await;
    let ids: Vec<&str> = report.models.iter().map(|m| m.model_id.as_str()).collect();
    assert_eq!(ids, vec!["gemini-2.5-flash"]);
}
