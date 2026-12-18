use serde_json::json;
use soclens_ai::orchestrator::{resolve_effective_llm_request_with_tools, ChatTurnParams};
use soclens_ai::provider_helpers::extract_provider_error;
use soclens_ai::providers::{
    build_openai_chat_request_body, can_attach_provider_key, discover_ai_models,
    normalize_openai_compat_base_url, stream_llm_completion, validate_openai_compat_base_url,
    LlmStreamRequest, DEFAULT_OPENAI_BASE_URL,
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
            llm_base_url: "http://127.0.0.1:8645/v1".into(),
            llm_model: "gpt-4o-mini".into(),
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
            llm_base_url: "http://127.0.0.1:8645/v1".into(),
            llm_model: "gpt-4o-mini".into(),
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
fn connector_settings_defaults_remain_empty_and_tls_strict() {
    let prod_default = ConnectorSettings::default();
    assert!(prod_default.llm_provider.is_empty());
    assert!(prod_default.llm_base_url.is_empty());
    assert!(prod_default.llm_model.is_empty());
    assert!(prod_default.custom_fields.is_empty());
    assert!(prod_default.splunk_verify_ssl);
    assert!(prod_default.s1_verify_ssl);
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
            history: Vec::new(),
            reasoning_effort: None,
            response_format: None,
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: Some(proxy_secret.clone()),
            tools: vec![],
            session_key: None,
            directline_token_endpoint: None,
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
        assert_ne!(req.base_url, p.settings.llm_base_url);
        assert_eq!(
            req.base_url,
            soclens_ai::providers::resolve_provider_base_url(override_prov, &p.settings)
        );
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

    // 2. stream_llm_completion must fail closed for unsupported Copilot transports and unknown providers with zero egress.
    for unsupported in [
        "m365_copilot",
        "copilot_studio",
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
            history: Vec::new(),
            reasoning_effort: None,
            response_format: None,
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
            tools: vec![],
            session_key: None,
            directline_token_endpoint: None,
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

#[tokio::test]
async fn ollama_supports_saved_http_and_https_while_blocking_unsaved_ssrf_and_other_providers_http()
{
    // 1. Saved non-loopback HTTP Ollama origin is allowed via llm_base_url or custom_fields.
    let saved_ollama_http = ConnectorSettings {
        llm_provider: "ollama".into(),
        llm_base_url: "http://192.0.2.50:11434".into(),
        ..ConnectorSettings::default()
    };
    assert!(can_attach_provider_key(
        "ollama",
        "http://192.0.2.50:11434",
        &saved_ollama_http
    ));
    // Unsaved remote HTTP Ollama origin is rejected.
    assert!(!can_attach_provider_key(
        "ollama",
        "http://192.0.2.99:11434",
        &saved_ollama_http
    ));

    let mut cf_settings = ConnectorSettings {
        llm_provider: "openai".into(),
        ..ConnectorSettings::default()
    };
    cf_settings
        .custom_fields
        .insert("ollama_base_url".into(), "http://192.0.2.60:11434".into());
    assert!(can_attach_provider_key(
        "ollama",
        "http://192.0.2.60:11434",
        &cf_settings
    ));

    // Saved HTTPS Ollama origin continues to work.
    let saved_ollama_https = ConnectorSettings {
        llm_provider: "ollama".into(),
        llm_base_url: "https://ollama.example.test:11434".into(),
        ..ConnectorSettings::default()
    };
    assert!(can_attach_provider_key(
        "ollama",
        "https://ollama.example.test:11434",
        &saved_ollama_https
    ));

    // 2. Cloud metadata HTTP is rejected even if saved in settings.
    let metadata_settings = ConnectorSettings {
        llm_provider: "ollama".into(),
        llm_base_url: "http://169.254.169.254".into(),
        ..ConnectorSettings::default()
    };
    assert!(!can_attach_provider_key(
        "ollama",
        "http://169.254.169.254",
        &metadata_settings
    ));
    let meta_probe = discover_ai_models(
        &metadata_settings,
        &HashMap::new(),
        Some("ollama"),
        Some("http://169.254.169.254"),
        true,
    )
    .await;
    assert_eq!(meta_probe["providers"][0]["ok"], json!(false));

    // 3. Unsaved remote HTTP Ollama probe fails closed offline.
    let unsaved_http_probe = discover_ai_models(
        &ConnectorSettings::default(),
        &HashMap::new(),
        Some("ollama"),
        Some("http://192.0.2.99:11434"),
        true,
    )
    .await;
    assert_eq!(unsaved_http_probe["providers"][0]["ok"], json!(false));
    assert!(unsaved_http_probe["providers"][0]["error"]
        .as_str()
        .unwrap_or_default()
        .contains("Refused to probe untrusted Ollama base_url origin"));

    // 4. Non-Ollama providers MUST STILL reject remote plaintext HTTP even if saved.
    for prov in ["openai", "anthropic", "gemini"] {
        let s = ConnectorSettings {
            llm_provider: prov.into(),
            llm_base_url: "http://192.0.2.50:8080/v1".into(),
            ..ConnectorSettings::default()
        };
        assert!(
            !can_attach_provider_key(prov, "http://192.0.2.50:8080/v1", &s),
            "provider `{prov}` must reject remote plaintext http://"
        );
    }

    // 5. stream_llm_completion for Ollama rejects metadata IP and non-HTTP schemes before egress.
    let cred_url = format!("http://{}:{}@192.0.2.50:11434", "usr", "pwd");
    for bad_url in [
        "http://169.254.169.254",
        "ftp://ollama.example.test:11434",
        cred_url.as_str(),
    ] {
        let req = LlmStreamRequest {
            provider: "ollama".into(),
            base_url: bad_url.into(),
            api_key: String::new(),
            model: "llama3.1".into(),
            system_prompt: "sys".into(),
            user_prompt: "usr".into(),
            history: Vec::new(),
            reasoning_effort: None,
            response_format: None,
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
            tools: vec![],
            session_key: None,
            directline_token_endpoint: None,
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        assert!(
            stream_llm_completion(&req, tx).await.is_err(),
            "stream_ollama must reject '{bad_url}'"
        );
    }

    // 6. Non-Ollama streaming providers still reject remote plaintext HTTP before egress.
    for prov in ["anthropic", "gemini", "openai"] {
        let req = LlmStreamRequest {
            provider: prov.into(),
            base_url: "http://192.0.2.50:8080/v1".into(),
            api_key: "sk-test-canary".into(),
            model: "test-model".into(),
            system_prompt: "sys".into(),
            user_prompt: "usr".into(),
            history: Vec::new(),
            reasoning_effort: None,
            response_format: None,
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
            tools: vec![],
            session_key: None,
            directline_token_endpoint: None,
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        let err = stream_llm_completion(&req, tx)
            .await
            .expect_err("non-ollama remote http must fail closed");
        assert!(
            err.to_string().contains("http://") || err.to_string().contains("https://"),
            "unexpected error for `{prov}`: {err}"
        );
    }
}

#[test]
fn per_provider_base_urls_and_local_api_key_stay_isolated_across_provider_switches() {
    use soclens_ai::providers::{
        normalize_ai_provider_id, resolve_dedicated_llm_api_key, resolve_llm_api_key,
        resolve_provider_base_url, validate_provider_gateway_base_url,
    };

    // 1. Provider aliases normalize to canonical "ollama" and satisfy has_credentials keyless.
    assert_eq!(normalize_ai_provider_id("ollama"), "ollama");
    assert_eq!(normalize_ai_provider_id("Local"), "ollama");
    assert_eq!(normalize_ai_provider_id("local_llm"), "ollama");
    assert_eq!(normalize_ai_provider_id(" OpenAI "), "openai");
    for alias in ["ollama", "local", "local_llm"] {
        let req = LlmStreamRequest {
            provider: alias.into(),
            base_url: "http://127.0.0.1:1234/v1".into(),
            api_key: String::new(),
            model: "qwen2.5-coder".into(),
            system_prompt: "sys".into(),
            user_prompt: "usr".into(),
            history: Vec::new(),
            reasoning_effort: None,
            response_format: None,
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
            tools: vec![],
            session_key: None,
            directline_token_endpoint: None,
        };
        assert!(req.has_credentials(), "alias `{alias}` must run keyless");
    }

    // 2. Prior shared llm_base_url owned by ollama_base_url must NOT bleed into OpenAI after switching default provider.
    let mut settings = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: "http://192.0.2.50:11434".into(),
        ..ConnectorSettings::default()
    };
    settings
        .custom_fields
        .insert("ollama_base_url".into(), "http://192.0.2.50:11434".into());
    assert_eq!(
        resolve_provider_base_url("openai", &settings),
        "https://api.openai.com/v1"
    );
    assert_eq!(
        resolve_provider_base_url("ollama", &settings),
        "http://192.0.2.50:11434"
    );
    assert!(can_attach_provider_key(
        "openai",
        "https://api.openai.com/v1",
        &settings
    ));
    assert!(!can_attach_provider_key(
        "openai",
        "http://192.0.2.50:11434",
        &settings
    ));

    // 3. Dedicated per-provider gateway URLs isolate can_attach_provider_key per provider.
    settings
        .custom_fields
        .insert("openai_base_url".into(), "https://gw.example.com/v1".into());
    settings.custom_fields.insert(
        "anthropic_base_url".into(),
        "https://anth.example.com/v1".into(),
    );
    settings.custom_fields.insert(
        "gemini_base_url".into(),
        "https://gem.example.com/v1beta".into(),
    );
    assert_eq!(
        resolve_provider_base_url("openai", &settings),
        "https://gw.example.com/v1"
    );
    assert!(can_attach_provider_key(
        "openai",
        "https://gw.example.com/v1",
        &settings
    ));
    assert!(!can_attach_provider_key(
        "openai",
        "https://api.openai.com/v1",
        &settings
    ));
    assert!(can_attach_provider_key(
        "anthropic",
        "https://anth.example.com/v1",
        &settings
    ));
    assert!(can_attach_provider_key(
        "gemini",
        "https://gem.example.com/v1beta",
        &settings
    ));

    // 4. ollama_api_key stays isolated from rf_llm_api_key and openai_api_key.
    let cloud_only_secrets = HashMap::from([
        ("rf_llm_api_key".into(), "demo-generic-key".into()),
        ("openai_api_key".into(), "demo-openai-key".into()),
    ]);
    assert_eq!(resolve_llm_api_key("ollama", &cloud_only_secrets), "");
    assert_eq!(resolve_llm_api_key("local_llm", &cloud_only_secrets), "");
    assert_eq!(
        resolve_dedicated_llm_api_key("ollama", &cloud_only_secrets),
        ""
    );

    let local_secrets = HashMap::from([
        ("ollama_api_key".into(), "demo-local-key".into()),
        ("rf_llm_api_key".into(), "demo-generic-key".into()),
    ]);
    assert_eq!(
        resolve_llm_api_key("ollama", &local_secrets),
        "demo-local-key"
    );
    assert_eq!(
        resolve_dedicated_llm_api_key("local", &local_secrets),
        "demo-local-key"
    );
    assert_eq!(resolve_dedicated_llm_api_key("openai", &local_secrets), "");

    // 5. Gateway validator enforces https:// (or loopback http://) and blocks query/fragment/backslash.
    assert!(validate_provider_gateway_base_url("https://gw.example.com/v1").is_ok());
    assert!(validate_provider_gateway_base_url("http://127.0.0.1:8080/v1").is_ok());
    assert!(validate_provider_gateway_base_url("http://192.0.2.50:8080/v1").is_err());
    assert!(validate_provider_gateway_base_url("https://gw.example.com/v1?x=1").is_err());
}

#[tokio::test]
async fn unified_local_llm_auto_probes_ollama_and_openai_compat_dialects_and_caches_catalog() {
    use soclens_ai::providers::{
        is_local_openai_compat_target, resolve_local_probe_plan, LocalLlmDialect,
    };
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // 1. Pasted endpoint suffixes normalize cleanly without /v1/models/models or /api/tags/api/tags.
    let p_v1_models = resolve_local_probe_plan("http://127.0.0.1:1234/v1/models").unwrap();
    assert_eq!(p_v1_models.primary_dialect, LocalLlmDialect::OpenAiCompat);
    assert_eq!(p_v1_models.openai_base, "http://127.0.0.1:1234/v1");
    assert_eq!(p_v1_models.ollama_root, "http://127.0.0.1:1234");

    let p_chat = resolve_local_probe_plan("http://127.0.0.1:1234/v1/chat/completions/").unwrap();
    assert_eq!(p_chat.primary_dialect, LocalLlmDialect::OpenAiCompat);
    assert_eq!(p_chat.openai_base, "http://127.0.0.1:1234/v1");

    let p_tags = resolve_local_probe_plan("http://127.0.0.1:11434/api/tags").unwrap();
    assert_eq!(p_tags.primary_dialect, LocalLlmDialect::OllamaNative);
    assert_eq!(p_tags.ollama_root, "http://127.0.0.1:11434");
    assert_eq!(p_tags.openai_base, "http://127.0.0.1:11434/v1");

    // 2. Bare root OpenAI-compatible server (LM Studio / vLLM): /api/tags -> 404, /v1/models -> 200.
    let compat_srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&compat_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .and(header("authorization", "Bearer demo-local-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "data": [
                {"id": "qwen2.5-coder-32b"},
                {"id": "nomic-embed-text"}
            ]
        })))
        .mount(&compat_srv)
        .await;

    let mut compat_settings = ConnectorSettings {
        llm_provider: "ollama".into(),
        ..ConnectorSettings::default()
    };
    compat_settings
        .custom_fields
        .insert("ollama_base_url".into(), compat_srv.uri());
    let local_secrets = HashMap::from([("ollama_api_key".into(), "demo-local-key".into())]);

    let probed =
        discover_ai_models(&compat_settings, &local_secrets, Some("ollama"), None, true).await;
    let entry = &probed["providers"][0];
    assert_eq!(entry["ok"], json!(true), "compat probe failed: {probed}");
    assert_eq!(entry["detected_dialect"], json!("openai_compat"));
    assert_eq!(entry["models"], json!(["qwen2.5-coder-32b"]));
    assert_eq!(entry["embedding_models"], json!(["nomic-embed-text"]));
    assert!(is_local_openai_compat_target(&compat_srv.uri()));

    // Subsequent probe=false must return the cached live models instead of static curated placeholders.
    let cached = discover_ai_models(&compat_settings, &local_secrets, None, None, false).await;
    let cached_entry = cached["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["provider"] == "ollama")
        .unwrap();
    assert_eq!(cached_entry["ok"], json!(true));
    assert_eq!(cached_entry["detected_dialect"], json!("openai_compat"));
    assert_eq!(cached_entry["models"], json!(["qwen2.5-coder-32b"]));

    // 3. Explicit /v1/models URL probes /v1/models directly without hitting /api/tags.
    let direct_srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"id": "vllm-llama3-70b"}]
        })))
        .mount(&direct_srv)
        .await;
    let mut direct_settings = ConnectorSettings {
        llm_provider: "local_llm".into(),
        ..ConnectorSettings::default()
    };
    direct_settings.custom_fields.insert(
        "ollama_base_url".into(),
        format!("{}/v1/models", direct_srv.uri()),
    );
    let direct_res =
        discover_ai_models(&direct_settings, &HashMap::new(), Some("local"), None, true).await;
    assert_eq!(direct_res["providers"][0]["ok"], json!(true));
    assert_eq!(
        direct_res["providers"][0]["detected_dialect"],
        json!("openai_compat")
    );
    assert_eq!(
        direct_res["providers"][0]["models"],
        json!(["vllm-llama3-70b"])
    );

    // 4. Native Ollama server returns /api/tags -> detected_dialect = "ollama".
    let ollama_srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": [{"name": "llama3.3:70b"}]
        })))
        .mount(&ollama_srv)
        .await;
    let mut ollama_settings = ConnectorSettings {
        llm_provider: "ollama".into(),
        ..ConnectorSettings::default()
    };
    ollama_settings
        .custom_fields
        .insert("ollama_base_url".into(), ollama_srv.uri());
    let ollama_res = discover_ai_models(
        &ollama_settings,
        &HashMap::new(),
        Some("ollama"),
        None,
        true,
    )
    .await;
    assert_eq!(ollama_res["providers"][0]["ok"], json!(true));
    assert_eq!(
        ollama_res["providers"][0]["detected_dialect"],
        json!("ollama")
    );
    assert_eq!(
        ollama_res["providers"][0]["models"],
        json!(["llama3.3:70b"])
    );
    assert!(!is_local_openai_compat_target(&ollama_srv.uri()));

    // 5. Offline local port fails fast with explicit redacted error, and unconfigured default openai surfaces error.
    let mut offline_settings = ConnectorSettings {
        llm_provider: "ollama".into(),
        ..ConnectorSettings::default()
    };
    offline_settings
        .custom_fields
        .insert("ollama_base_url".into(), "http://127.0.0.1:9".into());
    let offline_res = discover_ai_models(
        &offline_settings,
        &HashMap::new(),
        Some("ollama"),
        None,
        true,
    )
    .await;
    assert_eq!(offline_res["providers"][0]["ok"], json!(false));
    assert!(!offline_res["providers"][0]["error"].is_null());

    let unconfigured_openai = ConnectorSettings {
        llm_provider: "openai".into(),
        ..ConnectorSettings::default()
    };
    let all_probed =
        discover_ai_models(&unconfigured_openai, &HashMap::new(), None, None, true).await;
    let openai_entry = all_probed["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["provider"] == "openai")
        .unwrap();
    assert_eq!(openai_entry["ok"], json!(false));
    assert_eq!(openai_entry["error"], json!("API key not configured"));
}

#[tokio::test]
async fn unified_local_llm_streams_tools_cold_fallback_embeddings_and_redacts_secrets() {
    use soclens_ai::embeddings::embed_texts_with_config;
    use soclens_ai::naming::{generate_chat_title, generate_chat_title_with_llm};
    use soclens_ai::providers::{
        stream_llm_completion_with_tools, NativeToolExecutor, StreamDelta,
    };
    use std::sync::{Arc, Mutex};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // 1. Cold-start bare root OpenAI-compatible server: POST /api/chat -> 404,
    //    fallback to POST /v1/chat/completions with native tool call + secret redaction.
    let srv = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&srv)
        .await;

    let tool_sse = concat!(
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_loc_1\",\"function\":{\"name\":\"get_ioc_summary\",\"arguments\":\"{\\\"ioc\\\":\\\"192.0.2.55\\\"}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"finish_reason\":\"tool_calls\",\"delta\":{}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let final_sse = concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"Verified local tool output without demo-secret-token.\"}}]}\n\n",
        "data: {\"choices\":[{\"finish_reason\":\"stop\",\"delta\":{}}]}\n\n",
        "data: [DONE]\n\n"
    );
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_string(tool_sse))
        .up_to_n_times(1)
        .mount(&srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_string(final_sse))
        .mount(&srv)
        .await;

    let executed = Arc::new(Mutex::new(Vec::<String>::new()));
    let exec_ref = Arc::clone(&executed);
    let tool_exec: NativeToolExecutor = Box::new(move |name, _args| {
        let ref_clone = Arc::clone(&exec_ref);
        Box::pin(async move {
            ref_clone.lock().unwrap().push(name);
            soclens_ai::tool_exec::ToolExecutionOutput {
                summary: "clean".into(),
                result_json: json!({"status": "clean", "ioc": "192.0.2.55"}),
                status: "ok".into(),
                matched_findings: vec![],
                sigma_card: None,
            }
        })
    });

    let req = LlmStreamRequest {
        provider: "ollama".into(),
        base_url: srv.uri(),
        api_key: String::new(),
        model: "qwen2.5-coder".into(),
        system_prompt: "Analyze IOC.".into(),
        user_prompt: format!(
            "Check 192.0.2.55 with token {}canary98765432109876543210",
            "sk-ant-"
        ),
        history: Vec::new(),
        reasoning_effort: None,
        response_format: None,
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
        tools: vec![json!({
            "name": "get_ioc_summary",
            "description": "Lookup IOC",
            "parameters": {"type": "object", "properties": {"ioc": {"type": "string"}}}
        })],
        session_key: None,
        directline_token_endpoint: None,
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    stream_llm_completion_with_tools(&req, tx, Some(tool_exec), 4)
        .await
        .expect("cold-start fallback to /v1/chat/completions must succeed");
    assert_eq!(
        *executed.lock().unwrap(),
        vec!["get_ioc_summary".to_string()]
    );
    let mut streamed_text = String::new();
    while let Ok(d) = rx.try_recv() {
        if let StreamDelta::Token(t) = d {
            streamed_text.push_str(&t);
        }
    }
    assert!(streamed_text.contains("Verified local tool output"));
    let canary = format!("{}canary98765432109876543210", "sk-ant-");
    let wire_reqs = srv.received_requests().await.expect("wire requests");
    assert!(
        wire_reqs
            .iter()
            .all(|r| !String::from_utf8_lossy(&r.body).contains(&canary)),
        "canary secret must be redacted from outbound wire HTTP body"
    );

    // 2. Tool declarations on "ollama": both /v1 OpenAI-compat and native /api/chat attach tools
    //    (native Ollama tool-calling landed via `ollama::stream_ollama_with_tools`); disabling
    //    tools switches to Ask-Only without declarations.
    let mut compat_turn = sample_openai_turn_params("Investigate 192.0.2.55");
    compat_turn.settings.llm_provider = "ollama".into();
    compat_turn.settings.llm_base_url.clear();
    compat_turn
        .settings
        .custom_fields
        .insert("ollama_base_url".into(), format!("{}/v1", srv.uri()));
    compat_turn.secrets.clear();
    let compat_req =
        resolve_effective_llm_request_with_tools(&compat_turn, &ChatToolConfig::default());
    assert!(
        !compat_req.tools.is_empty(),
        "OpenAI-compat local endpoint must attach tool declarations"
    );

    let native_srv = MockServer::start().await;
    soclens_ai::providers::invalidate_local_dialect_cache_url(&native_srv.uri());
    let mut native_turn = compat_turn.clone();
    native_turn
        .settings
        .custom_fields
        .insert("ollama_base_url".into(), native_srv.uri());
    let native_req =
        resolve_effective_llm_request_with_tools(&native_turn, &ChatToolConfig::default());
    assert!(
        !native_req.tools.is_empty(),
        "native /api/chat root must attach tool declarations for Ollama native tool-calling"
    );
    let ask_only_cfg = ChatToolConfig {
        tools_enabled: false,
        ..ChatToolConfig::default()
    };
    let ask_only_req = resolve_effective_llm_request_with_tools(&native_turn, &ask_only_cfg);
    assert!(ask_only_req.tools.is_empty());
    assert!(ask_only_req
        .system_prompt
        .contains("Do not emit function calls"));

    // 3. Keyless local embeddings work for both /v1/embeddings and /api/embed, and block IMDS.
    Mock::given(method("POST"))
        .and(path("/v1/embeddings"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"index": 0, "embedding": [0.25, 0.75]}]
        })))
        .mount(&srv)
        .await;
    let emb_compat = embed_texts_with_config(
        &compat_turn.settings,
        &HashMap::new(),
        None,
        &["hello".into()],
    )
    .await
    .expect("local OpenAI-compat embeddings");
    assert_eq!(emb_compat, vec![vec![0.25, 0.75]]);

    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "embeddings": [[0.5, 0.5]]
        })))
        .mount(&native_srv)
        .await;
    let emb_native = embed_texts_with_config(
        &native_turn.settings,
        &HashMap::new(),
        None,
        &["hello".into()],
    )
    .await
    .expect("local Ollama /api/embed embeddings");
    assert_eq!(emb_native, vec![vec![0.5, 0.5]]);

    let mut imds_settings = native_turn.settings.clone();
    imds_settings.custom_fields.insert(
        "ollama_base_url".into(),
        "http://169.254.169.254:11434".into(),
    );
    assert!(
        embed_texts_with_config(&imds_settings, &HashMap::new(), None, &["hello".into()])
            .await
            .is_none()
    );

    // 4. Keyless local title generation succeeds and falls back offline cleanly.
    let title = generate_chat_title_with_llm(
        "Check 192.0.2.55",
        &compat_turn.settings,
        &HashMap::new(),
        None,
    )
    .await;
    assert!(!title.is_empty());
    let mut offline_title_settings = compat_turn.settings.clone();
    offline_title_settings
        .custom_fields
        .insert("ollama_base_url".into(), "http://127.0.0.1:9/v1".into());
    assert_eq!(
        generate_chat_title_with_llm(
            "Investigate lateral movement",
            &offline_title_settings,
            &HashMap::new(),
            None,
        )
        .await,
        generate_chat_title("Investigate lateral movement")
    );

    // 5. Security regressions (HIGH-1, MEDIUM-2, MEDIUM-3, MEDIUM-4):
    // 5a. Stored ollama_api_key must NEVER be sent to an unsaved loopback endpoint during discovery.
    let rogue_local = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": [{"name": "llama3.1:8b"}]
        })))
        .mount(&rogue_local)
        .await;
    let mut saved_remote_ollama = ConnectorSettings {
        llm_provider: "ollama".into(),
        ..Default::default()
    };
    saved_remote_ollama.custom_fields.insert(
        "ollama_base_url".into(),
        "https://ollama.example.test:11434".into(),
    );
    let mut remote_secrets = HashMap::new();
    remote_secrets.insert("ollama_api_key".into(), "canary-local-gateway-token".into());
    let _ = soclens_ai::providers::discover_ai_models(
        &saved_remote_ollama,
        &remote_secrets,
        Some("ollama"),
        Some(&rogue_local.uri()),
        true,
    )
    .await;
    let rogue_reqs = rogue_local.received_requests().await.expect("rogue reqs");
    assert!(
        rogue_reqs.iter().all(|r| {
            r.headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .is_none_or(|v| !v.contains("canary-local-gateway-token"))
        }),
        "stored ollama_api_key must never be exfiltrated to an unsaved loopback probe URL"
    );

    // 5b. *.localhost subdomains are not treated as loopback hosts.
    assert!(!soclens_connectors::http_client::is_loopback_host(
        "evil.localhost"
    ));
    assert!(soclens_connectors::http_client::is_loopback_host(
        "localhost"
    ));

    // 5c. Cloud discovery rejects metadata IP openai_base_url before network I/O.
    let mut ssrf_cloud = ConnectorSettings {
        llm_provider: "openai".into(),
        ..Default::default()
    };
    ssrf_cloud.custom_fields.insert(
        "openai_base_url".into(),
        "https://169.254.169.254/v1".into(),
    );
    let mut ssrf_sec = HashMap::new();
    ssrf_sec.insert("openai_api_key".into(), "fixture-key-value".into());
    let ssrf_cat = soclens_ai::providers::discover_ai_models(
        &ssrf_cloud,
        &ssrf_sec,
        Some("openai"),
        None,
        true,
    )
    .await;
    let openai_entry = ssrf_cat["providers"]
        .as_array()
        .and_then(|arr| arr.iter().find(|p| p["provider"] == "openai"))
        .expect("openai entry");
    assert_eq!(openai_entry["ok"], false);
    assert!(
        openai_entry["error"]
            .as_str()
            .unwrap_or("")
            .contains("untrusted base_url origin"),
        "expected untrusted origin rejection, got: {}",
        openai_entry["error"]
    );

    // 5d. Swarm assignment validation accepts "local" / "local_llm" aliases and rejects unsupported providers.
    let accessible = soclens_core::AccessibleSwarmModelsReport {
        models: vec![],
        configured_providers: vec!["ollama".into()],
        probed: false,
        default_provider: "ollama".into(),
        default_model: "llama3.1:8b".into(),
        warnings: vec![],
    };
    let local_alias_settings = ConnectorSettings {
        llm_provider: "local_llm".into(),
        ..Default::default()
    };
    let ok_alias = soclens_ai::swarm::models::validate_swarm_assignments(
        &[soclens_core::SwarmWorkerAssignment {
            role: soclens_core::SwarmRole::SiemHunter,
            name: None,
            enabled: true,
            provider: Some("local".into()),
            model_id: Some("llama3.1:8b".into()),
            task_summary: None,
            instruction: None,
        }],
        &accessible,
        &local_alias_settings,
        &HashMap::new(),
    );
    assert!(
        ok_alias.is_ok(),
        "local alias should be accepted: {ok_alias:?}"
    );
    let bad_prov = soclens_ai::swarm::models::validate_swarm_assignments(
        &[soclens_core::SwarmWorkerAssignment {
            role: soclens_core::SwarmRole::SiemHunter,
            name: None,
            enabled: true,
            provider: Some("m365_copilot".into()),
            model_id: None,
            task_summary: None,
            instruction: None,
        }],
        &accessible,
        &local_alias_settings,
        &HashMap::new(),
    );
    assert!(bad_prov.is_err());

    // 5e. Invalidation restores uncached native dialect detection on reused root URLs.
    let cache_root = native_srv.uri();
    assert!(!soclens_ai::providers::is_local_openai_compat_target(
        &cache_root
    ));
    soclens_ai::providers::invalidate_local_dialect_cache_url(&cache_root);
    assert!(!soclens_ai::providers::is_local_openai_compat_target(
        &cache_root
    ));

    // 5f. Ephemeral OpenAI probe (`write_cache = false`) must NOT populate LIVE_CATALOG_CACHE.
    let dry_run_srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [{ "id": "ephemeral-probe-only-model" }]
        })))
        .mount(&dry_run_srv)
        .await;
    let dry_run_base = format!("{}/v1", dry_run_srv.uri());
    let dry_settings = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: dry_run_base.clone(),
        ..Default::default()
    };
    let dry_secrets = HashMap::from([("openai_api_key".into(), "sk-test-dryrun-key".into())]);
    let dry_res = soclens_ai::providers::discover_ai_models_with_options(
        &dry_settings,
        &dry_secrets,
        Some("openai"),
        Some(&dry_run_base),
        true,
        false,
    )
    .await;
    let dry_prov = &dry_res["providers"][0];
    assert_eq!(
        dry_prov["live_verified"].as_bool(),
        Some(true),
        "live dry-run probe itself should report live_verified=true: {dry_res}"
    );
    assert!(
        dry_prov["models"].as_array().is_some_and(|arr| arr
            .iter()
            .any(|m| m.as_str() == Some("ephemeral-probe-only-model"))),
        "live dry-run probe should return discovered model: {dry_res}"
    );
    let cached_after = soclens_ai::providers::discover_ai_models_with_options(
        &dry_settings,
        &dry_secrets,
        Some("openai"),
        Some(&dry_run_base),
        false,
        false,
    )
    .await;
    let cached_prov = &cached_after["providers"][0];
    assert_eq!(
        cached_prov["live_verified"].as_bool(),
        Some(false),
        "write_cache=false must NOT populate LIVE_CATALOG_CACHE for subsequent probe=false calls: {cached_after}"
    );
    assert!(
        !cached_prov["models"].as_array().is_some_and(|arr| arr
            .iter()
            .any(|m| m.as_str() == Some("ephemeral-probe-only-model"))),
        "dry-run model must not bleed into unprobed cache lookup: {cached_after}"
    );
}
