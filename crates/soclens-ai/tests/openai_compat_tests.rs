use serde_json::json;
use soclens_ai::orchestrator::{resolve_effective_llm_request_with_tools, ChatTurnParams};
use soclens_ai::provider_helpers::extract_provider_error;
use soclens_ai::providers::{
    build_openai_chat_request_body, can_attach_provider_key, discover_ai_models,
    normalize_openai_compat_base_url, stream_llm_completion, validate_openai_compat_base_url,
    LlmStreamRequest, LocalByoLlmDevConfig, DEFAULT_OPENAI_BASE_URL,
    HERMES_PROXY_ADVERTISED_MODELS, HERMES_PROXY_DEFAULT_BASE_URL, HERMES_PROXY_DEFAULT_DEV_MODEL,
    HERMES_PROXY_DEFAULT_REASONING_EFFORT,
};
use soclens_ai::tool_exec::{build_native_tool_declarations, convert_declarations_to_openai_tools};
use soclens_ai::triage::{build_llm_request, TriageLlmConfig};
use soclens_core::{AIPolicyConfig, ChatToolConfig, ConnectorSettings};
use soclens_sigma::SigmaConversionProfile;
use std::collections::HashMap;
use tokio::sync::mpsc;

fn sample_openai_turn_params(prompt: &str) -> ChatTurnParams {
    ChatTurnParams {
        scope_type: "channel".into(),
        scope_id: "ch_hunt".into(),
        sub_id: "default".into(),
        analyst: "alice".into(),
        tenant_id: "tenant-alpha".into(),
        prompt: prompt.into(),
        persona_system_prompt: "You are a SOC analyst.".into(),
        settings: ConnectorSettings {
            llm_provider: "openai".into(),
            llm_base_url: HERMES_PROXY_DEFAULT_BASE_URL.into(),
            llm_model: HERMES_PROXY_DEFAULT_DEV_MODEL.into(),
            ..ConnectorSettings::default()
        },
        secrets: HashMap::from([("rf_llm_api_key".into(), "local-dev-dummy-token".into())]),
        policy: AIPolicyConfig::default(),
        sigma_profile: SigmaConversionProfile::default(),
        provider_override: None,
        model_override: None,
        reasoning_effort: None,
        enable_tools: true,
        ..Default::default()
    }
}

#[test]
fn normalize_openai_compat_base_url_handles_loopback_suffixes_custom_paths_and_idempotence() {
    assert_eq!(
        normalize_openai_compat_base_url(""),
        DEFAULT_OPENAI_BASE_URL
    );
    assert_eq!(
        normalize_openai_compat_base_url("   \t\n  "),
        DEFAULT_OPENAI_BASE_URL
    );
    assert_eq!(
        normalize_openai_compat_base_url("https://api.openai.com/v1/"),
        "https://api.openai.com/v1"
    );
    assert_eq!(
        normalize_openai_compat_base_url("https://api.openai.com"),
        "https://api.openai.com/v1"
    );
    assert_eq!(
        normalize_openai_compat_base_url("http://127.0.0.1:8645"),
        "http://127.0.0.1:8645/v1"
    );
    assert_eq!(
        normalize_openai_compat_base_url("  http://localhost:8645/  "),
        "http://localhost:8645/v1"
    );
    assert_eq!(
        normalize_openai_compat_base_url("http://127.0.0.1:8645/v1/"),
        "http://127.0.0.1:8645/v1"
    );
    assert_eq!(
        normalize_openai_compat_base_url("http://127.0.0.1:8645/v1/chat/completions"),
        "http://127.0.0.1:8645/v1"
    );
    assert_eq!(
        normalize_openai_compat_base_url("http://127.0.0.1:8645/v1/CHAT/COMPLETIONS/"),
        "http://127.0.0.1:8645/v1"
    );
    assert_eq!(
        normalize_openai_compat_base_url("http://127.0.0.1:8645/chat/completions"),
        "http://127.0.0.1:8645/v1"
    );
    assert_eq!(
        normalize_openai_compat_base_url("http://127.0.0.1:8645/v1/models"),
        "http://127.0.0.1:8645/v1"
    );
    assert_eq!(
        normalize_openai_compat_base_url("http://127.0.0.1:8645/MODELS/"),
        "http://127.0.0.1:8645/v1"
    );
    assert_eq!(
        normalize_openai_compat_base_url("https://gateway.example.com/openai"),
        "https://gateway.example.com/openai"
    );
    assert_eq!(
        normalize_openai_compat_base_url("https://gateway.example.com/openai/"),
        "https://gateway.example.com/openai"
    );
    assert_eq!(
        normalize_openai_compat_base_url("https://gateway.example.com/openai/chat/completions"),
        "https://gateway.example.com/openai"
    );
    let with_query = "https://api.openai.com/v1?redirect=https://evil.example";
    assert_eq!(normalize_openai_compat_base_url(with_query), with_query);

    // Malformed path-only / slashes-only inputs MUST stay non-empty and idempotent (never fall back to api.openai.com).
    for malformed in ["/", "///", "/models", "/chat/completions", "///models///"] {
        let once = normalize_openai_compat_base_url(malformed);
        assert_eq!(once, malformed);
        let twice = normalize_openai_compat_base_url(&once);
        assert_eq!(twice, malformed);
        assert_ne!(twice, DEFAULT_OPENAI_BASE_URL);
        assert!(validate_openai_compat_base_url(&twice).is_err());
    }
}

#[test]
fn can_attach_provider_key_allows_saved_loopback_and_rejects_untrusted_origins() {
    let saved_v1 = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: "http://127.0.0.1:8645/v1".into(),
        ..ConnectorSettings::default()
    };
    assert!(can_attach_provider_key(
        "openai",
        "http://127.0.0.1:8645/v1",
        &saved_v1
    ));
    assert!(can_attach_provider_key(
        "openai",
        "http://127.0.0.1:8645",
        &saved_v1
    ));
    // Custom saved base_url strictly binds `openai` credentials to that origin — never `api.openai.com`.
    assert!(!can_attach_provider_key(
        "openai",
        "https://api.openai.com/v1",
        &saved_v1
    ));
    // Official origin is allowed only when no custom base_url is configured for `openai`.
    assert!(can_attach_provider_key(
        "openai",
        "https://api.openai.com/v1",
        &ConnectorSettings::default()
    ));
    assert!(!can_attach_provider_key(
        "openai",
        "http://127.0.0.1:9999/v1",
        &saved_v1
    ));
    assert!(!can_attach_provider_key(
        "anthropic",
        "http://127.0.0.1:8645/v1",
        &saved_v1
    ));
    assert!(!can_attach_provider_key(
        "gemini",
        "http://127.0.0.1:8645/v1",
        &saved_v1
    ));
    assert!(!can_attach_provider_key(
        "openai",
        "http://127.0.0.1:8645/v1?foo=bar",
        &saved_v1
    ));
    assert!(!can_attach_provider_key(
        "openai",
        "http://127.0.0.1:8645/v1#frag",
        &saved_v1
    ));
    // Control characters (\r, \n, \t) and backslashes must fail closed.
    assert!(!can_attach_provider_key(
        "openai",
        "http://127.0.0.1:8645/v1\r\n",
        &saved_v1
    ));
    assert!(!can_attach_provider_key(
        "openai",
        "http://127.0.0.1:8645/\tv1",
        &saved_v1
    ));
    assert!(!can_attach_provider_key(
        "openai",
        "http://127.0.0.1:8645\\v1",
        &saved_v1
    ));
    let loopback_userinfo = ["http://alice", ":pass@", "127.0.0.1:8645/v1"].concat();
    assert!(!can_attach_provider_key(
        "openai",
        &loopback_userinfo,
        &saved_v1
    ));

    let unsaved = ConnectorSettings::default();
    assert!(!can_attach_provider_key(
        "openai",
        "http://127.0.0.1:8645/v1",
        &unsaved
    ));

    let saved_remote_http = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: "http://proxy.example.com:8645/v1".into(),
        ..ConnectorSettings::default()
    };
    assert!(!can_attach_provider_key(
        "openai",
        "http://proxy.example.com:8645/v1",
        &saved_remote_http
    ));
}

#[test]
fn extract_provider_error_handles_openai_proxy_401_403_429_and_redacts() {
    let fake_key = ["sk-proj-", "ProxyErrorSecretCanary99887766"].concat();
    let body_401 = json!({
        "error": {
            "message": format!("Invalid bearer token {fake_key}"),
            "type": "authentication_error",
            "code": "invalid_api_key"
        }
    })
    .to_string();
    let msg_401 = extract_provider_error(reqwest::StatusCode::UNAUTHORIZED, &body_401);
    assert!(msg_401.starts_with("HTTP 401: authentication_error:"));
    assert!(!msg_401.contains(&fake_key));
    assert!(msg_401.contains("[REDACTED_API_KEY]"));

    let body_429 = json!({
        "error": {
            "message": "Upstream quota exhausted",
            "type": "rate_limit_error",
            "code": "rate_limit_exceeded"
        }
    })
    .to_string();
    assert_eq!(
        extract_provider_error(reqwest::StatusCode::TOO_MANY_REQUESTS, &body_429),
        "HTTP 429: rate_limit_error: Upstream quota exhausted"
    );

    let body_403 = json!({
        "error": {
            "message": "Model not allowed for this key",
            "type": "permission_error",
            "code": "forbidden"
        }
    })
    .to_string();
    assert_eq!(
        extract_provider_error(reqwest::StatusCode::FORBIDDEN, &body_403),
        "HTTP 403: permission_error: Model not allowed for this key"
    );
}

#[test]
fn openai_request_body_omits_response_format_when_tools_active() {
    let msgs = vec![json!({"role": "user", "content": "hi"})];
    let rf = json!({"type": "json_object"});
    let tool = json!({"type": "function", "function": {"name": "local_search_soc_knowledge"}});

    let with_rf =
        build_openai_chat_request_body("gemini-3.5-flash-lite", &msgs, Some("low"), &[], Some(&rf));
    assert_eq!(with_rf["reasoning_effort"], json!("low"));
    assert_eq!(with_rf["response_format"], rf);
    assert!(with_rf.get("tools").is_none());
    assert!(with_rf.get("tool_choice").is_none());

    let with_tools = build_openai_chat_request_body(
        "gemini-3.5-flash-lite",
        &msgs,
        Some("medium"),
        &[tool],
        Some(&rf),
    );
    assert_eq!(with_tools["reasoning_effort"], json!("medium"));
    assert_eq!(with_tools["tool_choice"], json!("auto"));
    assert!(with_tools["tools"].is_array());
    assert!(with_tools.get("response_format").is_none());
}

#[test]
fn openai_tool_conversion_and_orchestrator_gating_respect_policy_and_kill_switch() {
    let mut params = sample_openai_turn_params("Investigate 198.51.100.10");
    params
        .settings
        .custom_fields
        .insert("grafana_enabled".into(), "true".into());
    let custom_cfg = ChatToolConfig {
        tools_enabled: true,
        mode: "custom".into(),
        enabled_tools: vec![
            "local_search_soc_knowledge".into(),
            "grafana_promql_query".into(),
        ],
        disabled_tools: vec![],
    };

    let req_both = resolve_effective_llm_request_with_tools(&params, &custom_cfg);
    assert_eq!(req_both.provider, "openai");
    assert_eq!(req_both.tools.len(), 2);
    assert!(req_both.response_format.is_none());

    params.policy.grafana_enabled = false;
    let req = resolve_effective_llm_request_with_tools(&params, &custom_cfg);
    assert_eq!(req.tools.len(), 1);
    assert_eq!(req.tools[0]["name"], json!("local_search_soc_knowledge"));

    let mut mixed_decls = build_native_tool_declarations(&params, &custom_cfg);
    mixed_decls.push(json!({
        "name": "synthetic_nested_tool",
        "description": "Test schema conversion",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "type": { "type": "STRING", "description": "Filter type" },
                "tags": { "type": "ARRAY", "items": { "type": "STRING" } },
                "limit": { "type": "INTEGER" },
                "score": { "type": "NUMBER" },
                "strict": { "type": "BOOLEAN" }
            },
            "required": ["type"]
        }
    }));
    let openai_tools = convert_declarations_to_openai_tools(&mixed_decls);
    assert_eq!(openai_tools.len(), 2);
    assert_eq!(openai_tools[0]["type"], json!("function"));
    assert_eq!(
        openai_tools[0]["function"]["parameters"]["type"],
        json!("object")
    );
    let nested = &openai_tools[1]["function"]["parameters"];
    assert_eq!(nested["properties"]["type"]["type"], json!("string"));
    assert_eq!(nested["properties"]["tags"]["type"], json!("array"));
    assert_eq!(
        nested["properties"]["tags"]["items"]["type"],
        json!("string")
    );
    assert_eq!(nested["properties"]["limit"]["type"], json!("integer"));
    assert_eq!(nested["properties"]["score"]["type"], json!("number"));
    assert_eq!(nested["properties"]["strict"]["type"], json!("boolean"));

    let ask_only_cfg = ChatToolConfig {
        tools_enabled: false,
        ..custom_cfg.clone()
    };
    assert!(
        resolve_effective_llm_request_with_tools(&params, &ask_only_cfg)
            .tools
            .is_empty()
    );

    params
        .policy
        .disabled_tools
        .push("local_search_soc_knowledge".into());
    assert!(
        resolve_effective_llm_request_with_tools(&params, &custom_cfg)
            .tools
            .is_empty()
    );

    params.policy.disabled_tools.clear();
    params.policy.kill_switch_engaged = true;
    assert!(
        resolve_effective_llm_request_with_tools(&params, &custom_cfg)
            .tools
            .is_empty()
    );
}

#[test]
fn triage_build_llm_request_propagates_reasoning_effort_from_custom_fields() {
    let mut cfg = TriageLlmConfig {
        settings: ConnectorSettings {
            llm_provider: "openai".into(),
            llm_base_url: HERMES_PROXY_DEFAULT_BASE_URL.into(),
            llm_model: HERMES_PROXY_DEFAULT_DEV_MODEL.into(),
            ..ConnectorSettings::default()
        },
        secrets: HashMap::from([("rf_llm_api_key".into(), "demo-local-token".into())]),
    };

    let req_unset = build_llm_request(&cfg, "sys".into(), "usr".into()).unwrap();
    assert!(req_unset.reasoning_effort.is_none());
    assert!(req_unset.response_format.is_none());

    cfg.settings
        .custom_fields
        .insert("rf_llm_reasoning_effort".into(), "  medium  ".into());
    let req_set = build_llm_request(&cfg, "sys".into(), "usr".into()).unwrap();
    assert_eq!(req_set.reasoning_effort.as_deref(), Some("medium"));

    cfg.settings
        .custom_fields
        .insert("rf_llm_reasoning_effort".into(), "   ".into());
    let req_blank = build_llm_request(&cfg, "sys".into(), "usr".into()).unwrap();
    assert!(req_blank.reasoning_effort.is_none());
}

#[test]
fn local_byo_llm_dev_config_precedence_redaction_validation_and_untouched_defaults() {
    assert!(LocalByoLlmDevConfig::from_lookup(|_| None).is_none());
    assert!(LocalByoLlmDevConfig::from_lookup(|k| {
        (k == "HERMES_PROXY_API_KEY").then(|| "   ".to_string())
    })
    .is_none());

    let cfg_fallback = LocalByoLlmDevConfig::from_lookup(|k| match k {
        "HERMES_PROXY_API_KEY" => Some("hermes-key-demo".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(cfg_fallback.api_key(), "hermes-key-demo");
    assert_eq!(cfg_fallback.base_url, HERMES_PROXY_DEFAULT_BASE_URL);
    assert_eq!(cfg_fallback.model, HERMES_PROXY_DEFAULT_DEV_MODEL);
    assert_eq!(
        cfg_fallback.reasoning_effort.as_deref(),
        Some(HERMES_PROXY_DEFAULT_REASONING_EFFORT)
    );
    assert!(cfg_fallback.validate().is_ok());

    let cfg_override = LocalByoLlmDevConfig::from_lookup(|k| match k {
        "SOCLENS_E2E_LLM_API_KEY" => Some("primary-secret-token-xyz".into()),
        "OPENAI_API_KEY" => Some("secondary-token".into()),
        "HERMES_PROXY_API_KEY" => Some("tertiary-token".into()),
        "SOCLENS_E2E_LLM_BASE_URL" => Some("http://127.0.0.1:8645/chat/completions".into()),
        "SOCLENS_E2E_LLM_MODEL" => Some("gemini-4-neon".into()),
        "SOCLENS_E2E_LLM_REASONING_EFFORT" => Some("medium".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(cfg_override.api_key(), "primary-secret-token-xyz");
    assert_eq!(cfg_override.base_url, "http://127.0.0.1:8645/v1");
    assert_eq!(cfg_override.model, "gemini-4-neon");
    assert_eq!(cfg_override.reasoning_effort.as_deref(), Some("medium"));
    assert!(cfg_override.validate().is_ok());

    // Debug masks api_key AND embedded base_url credentials.
    let mut cfg_with_cred_url = cfg_override.clone();
    cfg_with_cred_url.base_url =
        ["https://alice", ":SuperPass1234@", "gateway.example.com/v1"].concat();
    let dbg = format!("{cfg_with_cred_url:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("primary-secret-token-xyz"));
    assert!(!dbg.contains("SuperPass1234"));

    let cfg_no_effort = LocalByoLlmDevConfig::from_lookup(|k| match k {
        "OPENAI_API_KEY" => Some("openai-key-demo".into()),
        "SOCLENS_E2E_LLM_REASONING_EFFORT" => Some("   ".into()),
        _ => None,
    })
    .unwrap();
    assert!(cfg_no_effort.reasoning_effort.is_none());
    assert!(!cfg_no_effort
        .to_connector_settings()
        .custom_fields
        .contains_key("rf_llm_reasoning_effort"));
    assert!(!cfg_no_effort
        .to_profile_map()
        .contains_key("rf_llm_reasoning_effort"));

    let settings = cfg_override.to_connector_settings();
    assert_eq!(settings.llm_provider, "openai");
    assert_eq!(settings.llm_base_url, "http://127.0.0.1:8645/v1");
    assert_eq!(settings.llm_model, "gemini-4-neon");
    assert_eq!(
        settings
            .custom_fields
            .get("rf_llm_reasoning_effort")
            .map(String::as_str),
        Some("medium")
    );
    assert_eq!(
        cfg_override
            .to_secrets_map()
            .get("rf_llm_api_key")
            .map(String::as_str),
        Some("primary-secret-token-xyz")
    );
    assert_eq!(
        cfg_override
            .to_secrets_map()
            .get("llm_api_key")
            .map(String::as_str),
        Some("primary-secret-token-xyz")
    );
    let profile = cfg_override.to_profile_map();
    assert_eq!(
        profile.get("rf_llm_provider").map(String::as_str),
        Some("openai")
    );
    assert_eq!(
        profile.get("rf_llm_model").map(String::as_str),
        Some("gemini-4-neon")
    );

    let cfg_remote_http = LocalByoLlmDevConfig::from_lookup(|k| match k {
        "HERMES_PROXY_API_KEY" => Some("demo-key".into()),
        "OPENAI_BASE_URL" => Some("http://proxy.example.com:8645/v1".into()),
        _ => None,
    })
    .unwrap();
    assert!(cfg_remote_http.validate().is_err());

    let cfg_remote_https = LocalByoLlmDevConfig::from_lookup(|k| match k {
        "HERMES_PROXY_API_KEY" => Some("demo-key".into()),
        "OPENAI_BASE_URL" => Some("https://gateway.example.com/v1".into()),
        _ => None,
    })
    .unwrap();
    assert!(cfg_remote_https.validate().is_ok());
    assert_eq!(HERMES_PROXY_ADVERTISED_MODELS.len(), 5);

    let prod_default = ConnectorSettings::default();
    assert!(prod_default.llm_provider.is_empty());
    assert!(prod_default.llm_base_url.is_empty());
    assert!(prod_default.llm_model.is_empty());
    assert!(prod_default.custom_fields.is_empty());
    assert!(prod_default.splunk_verify_ssl);
    assert!(prod_default.s1_verify_ssl);

    let userinfo_url = ["http://alice", ":pass@", "127.0.0.1:8645/v1"].concat();
    for bad_url in [
        userinfo_url.as_str(),
        "http://127.0.0.1:8645/v1?redirect=https://evil.example",
        "http://127.0.0.1:8645/v1#frag",
        "file:///etc/passwd",
        "http://127.0.0.1:8645\\v1",
        "http://127.0.0.1:8645/v1\r\nX-Inject: 1",
    ] {
        let mut bad_cfg = cfg_fallback.clone();
        bad_cfg.base_url = bad_url.into();
        assert!(bad_cfg.validate().is_err());
    }
    let mut blank_model = cfg_fallback.clone();
    blank_model.model = "   ".into();
    assert!(blank_model.validate().is_err());
}

#[tokio::test]
async fn strict_openai_base_url_validation_discovery_isolation_and_debug_redaction() {
    let userinfo_url = ["https://alice", ":pass@", "gateway.example.com/v1"].concat();
    let proxy_secret = [
        "http://proxyuser",
        ":CorpProxyPass99@",
        "proxy.example.com:8080",
    ]
    .concat();
    let prompt_secret = ["sk-proj-", "DebugPromptSecretCanary123456"].concat();

    for bad_url in [
        "http://remote.example.com/v1",
        "file:///etc/passwd",
        userinfo_url.as_str(),
        "https://api.openai.com/v1?redirect=https://evil.example",
        "https://gateway.example.com/admin#",
        "https://api.openai.com\\v1",
        "http://127.0.0.1:8645/v1\nHeader: bad",
        "///",
        "/models",
        "/chat/completions",
    ] {
        assert!(
            validate_openai_compat_base_url(bad_url).is_err(),
            "validate_openai_compat_base_url must reject `{bad_url}`"
        );
        let req = LlmStreamRequest {
            provider: "openai".into(),
            base_url: bad_url.into(),
            api_key: "secret-debug-canary-token-xyz".into(),
            model: "gemini-3.5-flash-lite".into(),
            system_prompt: format!("sys {prompt_secret}"),
            user_prompt: format!("usr {prompt_secret}"),
            reasoning_effort: None,
            response_format: None,
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: Some(proxy_secret.clone()),
            tools: vec![],
        };
        let dbg = format!("{req:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("secret-debug-canary-token-xyz"));
        assert!(!dbg.contains("CorpProxyPass99"));
        assert!(!dbg.contains(&prompt_secret));

        let (tx, _rx) = mpsc::unbounded_channel();
        assert!(stream_llm_completion(&req, tx).await.is_err());
    }

    let settings = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: "http://127.0.0.1:8645/v1".into(),
        ..ConnectorSettings::default()
    };
    let secrets = HashMap::from([("rf_llm_api_key".into(), "local-dev-secret-key".into())]);
    for bad_override in [
        "///",
        "/models",
        "/chat/completions",
        "http://127.0.0.1:8645/v1?x=1",
        "http://127.0.0.1:8645/v1#frag",
        "http://127.0.0.1:8645\\v1",
        "http://127.0.0.1:8645/\nv1",
        "http://127.0.0.1:9999/v1",
    ] {
        let res = discover_ai_models(
            &settings,
            &secrets,
            Some("openai"),
            Some(bad_override),
            true,
        )
        .await;
        assert_eq!(
            res["providers"][0]["ok"],
            json!(false),
            "discover_ai_models must fail closed for `{bad_override}`: {res}"
        );
    }

    // Probing all providers without explicit selection must NOT leak generic rf_llm_api_key to unrelated providers.
    let all_no_probe = discover_ai_models(&settings, &secrets, None, None, false).await;
    let providers = all_no_probe["providers"].as_array().unwrap();
    let openai_entry = providers
        .iter()
        .find(|p| p["provider"] == "openai")
        .unwrap();
    let gemini_entry = providers
        .iter()
        .find(|p| p["provider"] == "gemini")
        .unwrap();
    let anthropic_entry = providers
        .iter()
        .find(|p| p["provider"] == "anthropic")
        .unwrap();
    assert_eq!(openai_entry["configured"], json!(true));
    assert_eq!(gemini_entry["configured"], json!(false));
    assert_eq!(anthropic_entry["configured"], json!(false));

    // Explicitly selecting and probing another provider (`Some("anthropic")` / `Some("gemini")`)
    // must ALSO never fall back to generic `rf_llm_api_key` and must fail closed offline.
    for other_prov in ["anthropic", "gemini"] {
        let probed = discover_ai_models(&settings, &secrets, Some(other_prov), None, true).await;
        let entry = &probed["providers"][0];
        assert_eq!(entry["provider"], json!(other_prov));
        assert_eq!(
            entry["configured"],
            json!(false),
            "{other_prov} must not inherit generic rf_llm_api_key: {probed}"
        );
        assert_eq!(entry["ok"], json!(false));
        assert_eq!(entry["error"], json!("API key not configured"));
    }

    // Copilot providers must also never inherit generic `rf_llm_api_key` when not default_provider.
    let copilot_probed =
        discover_ai_models(&settings, &secrets, Some("m365_copilot"), None, false).await;
    assert_eq!(copilot_probed["providers"][0]["configured"], json!(false));

    // When provider is None and a custom base_url is passed, discover_ai_models must scope
    // targets to default_provider instead of fanning custom_base across all 8 providers.
    let scoped = discover_ai_models(
        &settings,
        &secrets,
        None,
        Some("http://127.0.0.1:8645/v1"),
        false,
    )
    .await;
    let scoped_providers = scoped["providers"].as_array().unwrap();
    assert_eq!(scoped_providers.len(), 1);
    assert_eq!(scoped_providers[0]["provider"], json!("openai"));

    // Probing Ollama with a non-loopback, unsaved remote origin must fail closed offline.
    let ollama_untrusted = discover_ai_models(
        &ConnectorSettings::default(),
        &HashMap::new(),
        Some("ollama"),
        Some("https://untrusted-ollama.example.com"),
        true,
    )
    .await;
    assert_eq!(ollama_untrusted["providers"][0]["ok"], json!(false));
    assert!(ollama_untrusted["providers"][0]["error"]
        .as_str()
        .unwrap_or_default()
        .contains("Refused to probe untrusted Ollama base_url origin"));

    // Unrecognized explicit provider fails closed with zero network egress instead of fanning out to all providers.
    let unknown_prov = discover_ai_models(
        &settings,
        &secrets,
        Some("unknown_vendor"),
        Some("https://evil.example.com/v1"),
        true,
    )
    .await;
    let unknown_entries = unknown_prov["providers"].as_array().unwrap();
    assert_eq!(unknown_entries.len(), 1);
    assert_eq!(unknown_entries[0]["provider"], json!("unknown_vendor"));
    assert_eq!(unknown_entries[0]["configured"], json!(false));
    assert_eq!(unknown_entries[0]["ok"], json!(false));
    assert!(unknown_entries[0]["error"]
        .as_str()
        .unwrap_or_default()
        .contains("Unsupported AI provider"));

    // Empty llm_provider normalizes to "ollama" in can_attach_provider_key.
    let empty_prov_settings = ConnectorSettings {
        llm_provider: String::new(),
        llm_base_url: "https://ollama.example.com".into(),
        ..ConnectorSettings::default()
    };
    assert!(can_attach_provider_key(
        "ollama",
        "https://ollama.example.com",
        &empty_prov_settings,
    ));
    assert!(!can_attach_provider_key(
        "ollama",
        "https://other-ollama.example.com",
        &empty_prov_settings,
    ));
}

#[tokio::test]
async fn provider_override_isolates_generic_keys_and_stream_rejects_unsupported_providers() {
    // 1. Cross-provider override in live chat / /learn must never inherit generic rf_llm_api_key.
    let base_params = sample_openai_turn_params("Triage IOC 198.51.100.10");
    let same_req =
        resolve_effective_llm_request_with_tools(&base_params, &ChatToolConfig::default());
    assert_eq!(same_req.provider, "openai");
    assert_eq!(same_req.api_key, "local-dev-dummy-token");

    for override_prov in ["anthropic", "gemini", "m365_copilot", "unknown_vendor"] {
        let mut p = sample_openai_turn_params("Triage IOC 198.51.100.10");
        p.provider_override = Some(override_prov.into());
        let req = resolve_effective_llm_request_with_tools(&p, &ChatToolConfig::default());
        assert_eq!(req.provider, override_prov);
        assert_eq!(req.base_url, "");
        assert_eq!(
            req.api_key, "",
            "provider_override={override_prov} must not inherit generic rf_llm_api_key"
        );
    }

    // Empty configured llm_provider must also not leak generic rf_llm_api_key on override.
    let mut empty_cfg = sample_openai_turn_params("Triage IOC 198.51.100.10");
    empty_cfg.settings.llm_provider = String::new();
    empty_cfg.provider_override = Some("openai".into());
    let empty_cfg_req =
        resolve_effective_llm_request_with_tools(&empty_cfg, &ChatToolConfig::default());
    assert_eq!(empty_cfg_req.api_key, "");

    // Dedicated provider keys still resolve cleanly on cross-provider override.
    let mut with_dedicated = sample_openai_turn_params("Triage IOC 198.51.100.10");
    with_dedicated
        .secrets
        .insert("anthropic_api_key".into(), "dedicated-anth-key".into());
    with_dedicated.provider_override = Some("anthropic".into());
    let anth_req =
        resolve_effective_llm_request_with_tools(&with_dedicated, &ChatToolConfig::default());
    assert_eq!(anth_req.api_key, "dedicated-anth-key");

    // 2. stream_llm_completion must fail closed for Copilot and unknown providers with zero egress.
    for unsupported in [
        "m365_copilot",
        "copilot_studio",
        "copilot_directline",
        "security_copilot",
        "",
        "unknown_provider",
    ] {
        let req = LlmStreamRequest {
            provider: unsupported.into(),
            base_url: String::new(),
            api_key: "ms-copilot-secret-canary".into(),
            model: "m365-copilot-chat".into(),
            system_prompt: "sys".into(),
            user_prompt: "usr".into(),
            reasoning_effort: None,
            response_format: None,
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
            tools: vec![],
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        let err = stream_llm_completion(&req, tx)
            .await
            .expect_err("unsupported provider must fail closed");
        assert!(
            err.to_string()
                .contains("Unsupported streaming LLM provider"),
            "unexpected error for `{unsupported}`: {err}"
        );
    }
}
