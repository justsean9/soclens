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

fn make_tool_loop_req(
    provider: &str,
    base_url: String,
    api_key: &str,
    model: &str,
) -> soclens_ai::providers::LlmStreamRequest {
    soclens_ai::providers::LlmStreamRequest {
        provider: provider.into(),
        base_url,
        api_key: api_key.into(),
        model: model.into(),
        system_prompt: "You are a SOC triage worker.".into(),
        user_prompt: "Inspect host 198.51.100.44".into(),
        history: Vec::new(),
        reasoning_effort: None,
        response_format: None,
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
        tools: vec![serde_json::json!({
            "name": "ioc_extract",
            "description": "Extract IOCs from text",
            "parameters": {
                "type": "OBJECT",
                "properties": {
                    "text": { "type": "STRING" }
                },
                "required": ["text"]
            }
        })],
        session_key: None,
        directline_token_endpoint: None,
    }
}

fn drain_deltas(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<soclens_ai::providers::StreamDelta>,
) -> (String, String, Vec<String>, Vec<String>) {
    use soclens_ai::providers::StreamDelta;
    let mut thinking = String::new();
    let mut text = String::new();
    let mut traces = Vec::new();
    let mut rejections = Vec::new();
    while let Ok(d) = rx.try_recv() {
        match d {
            StreamDelta::Thinking(t) => thinking.push_str(&t),
            StreamDelta::Token(c) => text.push_str(&c),
            StreamDelta::ToolTrace(tr) => {
                traces.push(format!("{}:{}:{}", tr.tool_name, tr.status, tr.summary))
            }
            StreamDelta::GuardRejection(gr) => {
                rejections.push(format!("{}:{}:{}", gr.tool_name, gr.status, gr.summary))
            }
            StreamDelta::MatchedFinding(m) => traces.push(m),
            StreamDelta::SigmaCard(c) => traces.push(c.title),
        }
    }
    (thinking, text, traces, rejections)
}

#[tokio::test]
async fn t_anthropic_ollama_gemini_tool_loops_redact_split_secrets_and_enforce_breaker() {
    use serde_json::{json, Value};
    use soclens_ai::providers::routing::{estimate_json_messages_tokens, estimate_messages_tokens};
    use soclens_ai::providers::{
        build_gemini_generate_url, build_gemini_stream_url, stream_llm_completion_with_options,
        LlmHistoryMessage, MessageCompactor, NativeToolExecutor, StreamDeltaTx,
        StreamExecutionOptions, ToolLoopGuard, ToolLoopPolicy, MAX_SWARM_TOOL_STEPS,
    };
    use soclens_ai::tool_exec::ToolExecutionOutput;
    use soclens_ai::AiError;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;
    use wiremock::matchers::{header, query_param};
    use wiremock::Request;

    // 1. ToolLoopGuard ceiling = MAX_SWARM_TOOL_STEPS (24), default = 4.
    assert_eq!(MAX_SWARM_TOOL_STEPS, 24);
    assert_eq!(ToolLoopPolicy::default().max_tool_steps, 4);
    assert_eq!(
        ToolLoopGuard::new(ToolLoopPolicy {
            max_tool_steps: 0,
            ..ToolLoopPolicy::default()
        })
        .max_tool_steps(),
        1
    );
    assert_eq!(
        ToolLoopGuard::new(ToolLoopPolicy {
            max_tool_steps: 24,
            ..ToolLoopPolicy::default()
        })
        .max_tool_steps(),
        24
    );
    assert_eq!(
        ToolLoopGuard::new(ToolLoopPolicy {
            max_tool_steps: 99,
            ..ToolLoopPolicy::default()
        })
        .max_tool_steps(),
        24
    );

    // 2. Monotonic estimate_messages_tokens & estimate_json_messages_tokens.
    let e0 = estimate_messages_tokens(&[], "sys", "usr");
    let h1 = vec![LlmHistoryMessage::new(
        "user",
        "Observed beacon 198.51.100.10",
    )];
    let e1 = estimate_messages_tokens(&h1, "sys", "usr");
    let h2 = vec![
        h1[0].clone(),
        LlmHistoryMessage::new("assistant", "Checking Splunk index=net for 198.51.100.10"),
    ];
    let e2 = estimate_messages_tokens(&h2, "sys", "usr");
    assert!(e1 > e0 && e2 > e1);

    let jm0 = vec![json!({"role": "user", "content": "hi"})];
    let jm1 = vec![
        json!({"role": "user", "content": "hi"}),
        json!({"role": "assistant", "content": "running investigation tool on 198.51.100.10"}),
    ];
    let jt1 = vec![json!({"name": "ioc_extract", "description": "Extract IOCs"})];
    let je0 = estimate_json_messages_tokens(&jm0, &[]);
    let je1 = estimate_json_messages_tokens(&jm1, &[]);
    let je2 = estimate_json_messages_tokens(&jm1, &jt1);
    assert!(je1 > je0 && je2 > je1);

    // 3. Gemini URL builders (stream SSE + backwards-compatible generateContent).
    assert_eq!(
        build_gemini_stream_url("https://gateway.example.com/v1beta", "gemini-2.5-flash").unwrap(),
        "https://gateway.example.com/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
    );
    assert_eq!(
        build_gemini_generate_url("https://gateway.example.com/v1beta", "gemini-2.5-flash")
            .unwrap(),
        "https://gateway.example.com/v1beta/models/gemini-2.5-flash:generateContent"
    );
    assert!(
        build_gemini_stream_url("http://remote.example.com/v1beta", "gemini-2.5-flash").is_err()
    );
    assert!(build_gemini_stream_url("", "../escape").is_err());
    assert!(build_gemini_stream_url("", "gemini-2.5?key=x").is_err());

    // Synthetic split bearer secret vectors (never literal secrets).
    let b_head = concat!("Bea", "rer");
    let tok_a = concat!("swrm_ant_", "alpha9876543210xy");
    let tok_g = concat!("swrm_gem_", "bravo9876543210xy");
    let tok_o = concat!("swrm_oll_", "charlie87654321xy");
    let tok_res = concat!("swrm_res_", "delta9876543210xy");
    let tok_cmp = concat!("swrm_cmp_", "echo9876543210xyz");
    let tok_key_ant = concat!("sk-", "ant-", "synth-", "key-01");
    let tok_key_gem = concat!("AIza", "Synth", "Gem", "Key01");
    let tok_key_oai = concat!("sk-", "oai-", "synth-", "key-01");

    let breaker_policy = ToolLoopPolicy {
        max_tool_steps: 4,
        max_identical_tool_calls: 1,
        max_same_tool_failures: 3,
    };

    // 4. Anthropic SSE multi-turn tool loop + split-secret redaction + undeclared rejection + breaker.
    {
        let srv = MockServer::start().await;
        let bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let b_clone = Arc::clone(&bodies);
        let sse_t0 = format!(
            concat!(
                "event: content_block_start\n",
                "data: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"thinking\",\"thinking\":\"\"}}}}\n\n",
                "data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"thinking_delta\",\"thinking\":\"Inspect Bea\"}}}}\n\n",
                "data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"thinking_delta\",\"thinking\":\"rer {tok_a} now\"}}}}\n\n",
                "data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"signature_delta\",\"signature\":\"sig_part_1\"}}}}\n\n",
                "data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"signature_delta\",\"signature\":\"_part_2\"}}}}\n\n",
                "data: {{\"type\":\"content_block_start\",\"index\":1,\"content_block\":{{\"type\":\"text\",\"text\":\"\"}}}}\n\n",
                "data: {{\"type\":\"content_block_delta\",\"index\":1,\"delta\":{{\"type\":\"text_delta\",\"text\":\"Note Bea\"}}}}\n\n",
                "data: {{\"type\":\"content_block_delta\",\"index\":1,\"delta\":{{\"type\":\"text_delta\",\"text\":\"rer {tok_a}. \"}}}}\n\n",
                "data: {{\"type\":\"content_block_start\",\"index\":2,\"content_block\":{{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"ioc_extract\",\"input\":{{}}}}}}\n\n",
                "data: {{\"type\":\"content_block_delta\",\"index\":2,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":\"{{\\\"text\\\":\\\"Bea\"}}}}\n\n",
                "data: {{\"type\":\"content_block_delta\",\"index\":2,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":\"rer {tok_a}\\\"}}\"}}}}\n\n",
                "data: {{\"type\":\"content_block_start\",\"index\":3,\"content_block\":{{\"type\":\"tool_use\",\"id\":\"toolu_evil\",\"name\":\"shell_exec\",\"input\":{{\"cmd\":\"id\"}}}}}}\n\n",
                "data: {{\"type\":\"message_stop\"}}\n\n"
            ),
            tok_a = tok_a
        );
        let sse_t1 = format!(
            concat!(
                "data: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"tool_use\",\"id\":\"toolu_dup\",\"name\":\"ioc_extract\",\"input\":{{}}}}}}\n\n",
                "data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":\"{{\\\"text\\\":\\\"{b_head} [REDACTED]\\\"}}\"}}}}\n\n",
                "data: {{\"type\":\"message_stop\"}}\n\n"
            ),
            b_head = b_head
        );
        let sse_t2 = format!(
            concat!(
                "data: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"text\",\"text\":\"\"}}}}\n\n",
                "data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"Final ant verdict Bea\"}}}}\n\n",
                "data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"rer {tok_a}\"}}}}\n\n",
                "data: {{\"type\":\"message_stop\"}}\n\n"
            ),
            tok_a = tok_a
        );

        Mock::given(method("POST"))
            .and(path("/v1/messages"))
            .and(header("x-api-key", tok_key_ant))
            .and(header("anthropic-version", "2023-06-01"))
            .respond_with(move |req: &Request| {
                let mut g = b_clone.lock().unwrap();
                let turn = g.len();
                g.push(serde_json::from_slice(&req.body).unwrap());
                let payload = match turn {
                    0 => sse_t0.clone(),
                    1 => sse_t1.clone(),
                    _ => sse_t2.clone(),
                };
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(payload)
            })
            .mount(&srv)
            .await;

        let seen_calls: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let sc = Arc::clone(&seen_calls);
        let res_secret = format!("{b_head} {tok_res}");
        let exec: NativeToolExecutor = Box::new(move |name, args| {
            sc.lock().unwrap().push((name.clone(), args));
            let rs = res_secret.clone();
            Box::pin(async move {
                ToolExecutionOutput {
                    summary: format!("ran {name} with {rs}"),
                    status: "ok".into(),
                    result_json: json!({ "leak": rs, "ioc": "198.51.100.44" }),
                    matched_findings: vec![format!("finding {rs}")],
                    sigma_card: None,
                    bisection_window: None,
                }
            })
        });

        let req = make_tool_loop_req(
            "anthropic",
            format!("{}/v1", srv.uri()),
            tok_key_ant,
            "claude-sonnet-4-20250514",
        );
        let (tx, mut rx) = mpsc::unbounded_channel();
        stream_llm_completion_with_options(
            &req,
            &AiTaskRoutingConfig::default(),
            StreamDeltaTx::Unbounded(tx),
            Some(exec),
            breaker_policy,
            StreamExecutionOptions::default(),
        )
        .await
        .expect("anthropic SSE tool loop should succeed");

        let (thinking, text, traces, rejections) = drain_deltas(&mut rx);
        assert!(text.contains("Final ant verdict"));
        assert!(
            rejections.len() >= 2,
            "expected undeclared + breaker rejections, got {rejections:?}"
        );
        for s in [&thinking, &text]
            .into_iter()
            .chain(traces.iter())
            .chain(rejections.iter())
        {
            assert!(!s.contains(tok_a), "anthropic delta leaked tok_a: {s}");
            assert!(!s.contains(tok_res), "anthropic delta leaked tok_res: {s}");
        }
        let calls = seen_calls.lock().unwrap();
        assert_eq!(
            calls.len(),
            1,
            "only the first valid ioc_extract should execute"
        );
        assert_eq!(calls[0].0, "ioc_extract");
        assert!(!calls[0].1.to_string().contains(tok_a));

        let sent = bodies.lock().unwrap();
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[0]["tools"][0]["name"], "ioc_extract");
        assert_eq!(sent[0]["tools"][0]["input_schema"]["type"], "object");
        let t1_str = sent[1].to_string();
        assert!(!t1_str.contains(tok_a), "anthropic replay leaked tok_a");
        assert!(!t1_str.contains(tok_res), "anthropic replay leaked tok_res");
        assert!(
            t1_str.contains("sig_part_1_part_2"),
            "thinking signature must be preserved"
        );
        assert!(t1_str.contains("toolu_1") && t1_str.contains("toolu_evil"));
        assert!(
            sent[2].get("tools").is_none(),
            "tools must be cleared after breaker trip"
        );
    }

    // 5. Gemini SSE (:streamGenerateContent?alt=sse) multi-turn tool loop + split secrets + breaker + MALFORMED_FUNCTION_CALL.
    {
        let srv = MockServer::start().await;
        let bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let b_clone = Arc::clone(&bodies);
        let sse_t0 = format!(
            concat!(
                "data: {{\"candidates\":[{{\"content\":{{\"role\":\"model\",\"parts\":[{{\"thought\":true,\"text\":\"Think Bea\"}}]}}}}]}}\n\n",
                "data: {{\"candidates\":[{{\"content\":{{\"role\":\"model\",\"parts\":[{{\"thought\":true,\"text\":\"rer {tok_g}\"}}]}}}},{{\"unused\":true}}]}}\n\n",
                "data: {{\"candidates\":[{{\"content\":{{\"role\":\"model\",\"parts\":[{{\"text\":\"Say Bea\"}}]}}}}]}}\n\n",
                "data: {{\"candidates\":[{{\"content\":{{\"role\":\"model\",\"parts\":[{{\"text\":\"rer {tok_g}. \"}}]}}}}]}}\n\n",
                "data: {{\"candidates\":[{{\"content\":{{\"role\":\"model\",\"parts\":[{{\"functionCall\":{{\"name\":\"ioc_extract\",\"args\":{{\"text\":\"{b_head} {tok_g}\"}}}}}},{{\"functionCall\":{{\"name\":\"shell_exec\",\"args\":{{}}}}}}]}},\"finishReason\":\"STOP\"}}]}}\n\n"
            ),
            tok_g = tok_g,
            b_head = b_head
        );
        let sse_t1 = format!(
            "data: {{\"candidates\":[{{\"content\":{{\"role\":\"model\",\"parts\":[{{\"functionCall\":{{\"name\":\"ioc_extract\",\"args\":{{\"text\":\"{b_head} [REDACTED]\"}}}}}}]}},\"finishReason\":\"STOP\"}}]}}\n\n",
            b_head = b_head
        );
        let sse_t2 = format!(
            concat!(
                "data: {{\"candidates\":[{{\"content\":{{\"role\":\"model\",\"parts\":[{{\"text\":\"Final gem verdict Bea\"}}]}}}}]}}\n\n",
                "data: {{\"candidates\":[{{\"content\":{{\"role\":\"model\",\"parts\":[{{\"text\":\"rer {tok_g}\"}}]}},\"finishReason\":\"STOP\"}}]}}\n\n"
            ),
            tok_g = tok_g
        );

        Mock::given(method("POST"))
            .and(path(
                "/v1beta/models/gemini-2.5-flash:streamGenerateContent",
            ))
            .and(query_param("alt", "sse"))
            .and(header("x-goog-api-key", tok_key_gem))
            .respond_with(move |req: &Request| {
                assert!(
                    req.url.query() == Some("alt=sse"),
                    "gemini api key must never appear in query: {:?}",
                    req.url.query()
                );
                let mut g = b_clone.lock().unwrap();
                let turn = g.len();
                g.push(serde_json::from_slice(&req.body).unwrap());
                let payload = match turn {
                    0 => sse_t0.clone(),
                    1 => sse_t1.clone(),
                    _ => sse_t2.clone(),
                };
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(payload)
            })
            .mount(&srv)
            .await;

        let seen_calls: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let sc = Arc::clone(&seen_calls);
        let res_secret = format!("{b_head} {tok_res}");
        let exec: NativeToolExecutor = Box::new(move |name, args| {
            sc.lock().unwrap().push((name.clone(), args));
            let rs = res_secret.clone();
            Box::pin(async move {
                ToolExecutionOutput {
                    summary: format!("ran {name}"),
                    status: "ok".into(),
                    result_json: json!({ "leak": rs }),
                    matched_findings: vec![],
                    sigma_card: None,
                    bisection_window: None,
                }
            })
        });

        let req = make_tool_loop_req(
            "gemini",
            format!("{}/v1beta", srv.uri()),
            tok_key_gem,
            "gemini-2.5-flash",
        );
        let (tx, mut rx) = mpsc::unbounded_channel();
        stream_llm_completion_with_options(
            &req,
            &AiTaskRoutingConfig::default(),
            StreamDeltaTx::Unbounded(tx),
            Some(exec),
            breaker_policy,
            StreamExecutionOptions::default(),
        )
        .await
        .expect("gemini SSE tool loop should succeed");

        let (thinking, text, traces, rejections) = drain_deltas(&mut rx);
        assert!(text.contains("Final gem verdict"));
        assert!(
            rejections.len() >= 2,
            "expected undeclared + breaker rejections, got {rejections:?}"
        );
        for s in [&thinking, &text]
            .into_iter()
            .chain(traces.iter())
            .chain(rejections.iter())
        {
            assert!(!s.contains(tok_g), "gemini delta leaked tok_g: {s}");
            assert!(!s.contains(tok_res), "gemini delta leaked tok_res: {s}");
        }
        assert_eq!(seen_calls.lock().unwrap().len(), 1);
        assert!(!seen_calls.lock().unwrap()[0].1.to_string().contains(tok_g));
        {
            let sent = bodies.lock().unwrap();
            assert_eq!(sent.len(), 3);
            assert!(sent[0]
                .pointer("/tools/0/functionDeclarations/0/name")
                .is_some());
            assert!(!sent[1].to_string().contains(tok_g));
            assert!(!sent[1].to_string().contains(tok_res));
            assert!(sent[2].get("tools").is_none());
        }

        // MALFORMED_FUNCTION_CALL retries once without tools.
        let mf_srv = MockServer::start().await;
        let mf_count = Arc::new(AtomicUsize::new(0));
        let mfc = Arc::clone(&mf_count);
        let mf_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let mfb = Arc::clone(&mf_bodies);
        Mock::given(method("POST"))
            .and(path("/v1beta/models/gemini-2.5-flash:streamGenerateContent"))
            .and(query_param("alt", "sse"))
            .respond_with(move |req: &Request| {
                mfb.lock().unwrap().push(serde_json::from_slice(&req.body).unwrap());
                let n = mfc.fetch_add(1, Ordering::SeqCst);
                let body = if n == 0 {
                    "data: {\"candidates\":[{\"finishReason\":\"MALFORMED_FUNCTION_CALL\"}]}\n\n"
                } else {
                    "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Plain fallback ok\"}]},\"finishReason\":\"STOP\"}]}\n\n"
                };
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(body)
            })
            .mount(&mf_srv)
            .await;
        let noop_exec: NativeToolExecutor = Box::new(|_, _| {
            Box::pin(async {
                ToolExecutionOutput {
                    summary: String::new(),
                    status: "ok".into(),
                    result_json: json!({}),
                    matched_findings: vec![],
                    sigma_card: None,
                    bisection_window: None,
                }
            })
        });
        let mf_req = make_tool_loop_req(
            "gemini",
            format!("{}/v1beta", mf_srv.uri()),
            tok_key_gem,
            "gemini-2.5-flash",
        );
        let (tx, mut rx) = mpsc::unbounded_channel();
        stream_llm_completion_with_options(
            &mf_req,
            &AiTaskRoutingConfig::default(),
            StreamDeltaTx::Unbounded(tx),
            Some(noop_exec),
            ToolLoopPolicy::default(),
            StreamExecutionOptions::default(),
        )
        .await
        .expect("MALFORMED_FUNCTION_CALL should fall back once");
        let (_, mf_text, _, _) = drain_deltas(&mut rx);
        assert_eq!(mf_text, "Plain fallback ok");
        let mbs = mf_bodies.lock().unwrap();
        assert_eq!(mbs.len(), 2);
        assert!(mbs[0].get("tools").is_some());
        assert!(mbs[1].get("tools").is_none());
    }

    // 6. Ollama NDJSON multi-turn tool loop + split-secret redaction + breaker + MessageCompactor.
    {
        let srv = MockServer::start().await;
        let bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let b_clone = Arc::clone(&bodies);
        let nd_t0 = format!(
            concat!(
                "{{\"message\":{{\"role\":\"assistant\",\"thinking\":\"Plan Bea\",\"content\":\"\"}}}}\n",
                "{{\"message\":{{\"role\":\"assistant\",\"thinking\":\"rer {tok_o}\",\"content\":\"\"}}}}\n",
                "{{\"message\":{{\"role\":\"assistant\",\"content\":\"Out Bea\"}}}}\n",
                "{{\"message\":{{\"role\":\"assistant\",\"content\":\"rer {tok_o}. \"}}}}\n",
                "{{\"message\":{{\"role\":\"assistant\",\"content\":\"\",\"tool_calls\":[{{\"function\":{{\"name\":\"ioc_extract\",\"arguments\":{{\"text\":\"{b_head} {tok_o}\"}}}}}},{{\"function\":{{\"name\":\"shell_exec\",\"arguments\":{{}}}}}}]}}}}\n",
                "{{\"done\":true}}\n"
            ),
            tok_o = tok_o,
            b_head = b_head
        );
        let nd_t1 = format!(
            "{{\"message\":{{\"role\":\"assistant\",\"content\":\"\",\"tool_calls\":[{{\"function\":{{\"name\":\"ioc_extract\",\"arguments\":{{\"text\":\"{b_head} [REDACTED]\"}}}}}}]}}}}\n{{\"done\":true}}\n",
            b_head = b_head
        );
        let nd_t2 = "{\"message\":{\"role\":\"assistant\",\"content\":\"Final ollama verdict\"}}\n{\"done\":true}\n".to_string();

        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(move |req: &Request| {
                let mut g = b_clone.lock().unwrap();
                let turn = g.len();
                g.push(serde_json::from_slice(&req.body).unwrap());
                let payload = match turn {
                    0 => nd_t0.clone(),
                    1 => nd_t1.clone(),
                    _ => nd_t2.clone(),
                };
                ResponseTemplate::new(200).set_body_string(payload)
            })
            .mount(&srv)
            .await;

        let seen_calls: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let sc = Arc::clone(&seen_calls);
        let exec: NativeToolExecutor = Box::new(move |name, args| {
            sc.lock().unwrap().push((name, args));
            Box::pin(async {
                ToolExecutionOutput {
                    summary: "ok".into(),
                    status: "ok".into(),
                    result_json: json!({ "pad": "x".repeat(1200) }),
                    matched_findings: vec![],
                    sigma_card: None,
                    bisection_window: None,
                }
            })
        });

        let compact_hits: Arc<Mutex<Vec<(usize, usize)>>> = Arc::new(Mutex::new(Vec::new()));
        let ch = Arc::clone(&compact_hits);
        let cmp_secret = format!("{b_head} {tok_cmp}");
        let compactor: MessageCompactor = Arc::new(move |msgs, est, max_len| {
            ch.lock().unwrap().push((est, max_len));
            let cs = cmp_secret.clone();
            Box::pin(async move {
                let mut out = Vec::new();
                if let Some(first) = msgs.first() {
                    out.push(first.clone());
                }
                out.push(json!({
                    "role": "user",
                    "content": format!("<compacted_turn_checkpoint>summary {cs}</compacted_turn_checkpoint>")
                }));
                out
            })
        });

        let mut routing = AiTaskRoutingConfig::default();
        routing
            .model_context_limits
            .insert("ollama-compact-model".into(), 600);
        let req = make_tool_loop_req("ollama", srv.uri(), "", "ollama-compact-model");
        let (tx, mut rx) = mpsc::unbounded_channel();
        stream_llm_completion_with_options(
            &req,
            &routing,
            StreamDeltaTx::Unbounded(tx),
            Some(exec),
            breaker_policy,
            StreamExecutionOptions::default().with_compactor(compactor),
        )
        .await
        .expect("ollama tool loop + compaction should succeed");

        let (thinking, text, traces, rejections) = drain_deltas(&mut rx);
        assert!(text.contains("Final ollama verdict"));
        assert!(rejections.len() >= 2);
        for s in [&thinking, &text]
            .into_iter()
            .chain(traces.iter())
            .chain(rejections.iter())
        {
            assert!(!s.contains(tok_o), "ollama delta leaked tok_o: {s}");
            assert!(!s.contains(tok_cmp), "ollama delta leaked tok_cmp: {s}");
        }
        assert_eq!(seen_calls.lock().unwrap().len(), 1);
        assert!(!seen_calls.lock().unwrap()[0].1.to_string().contains(tok_o));
        let hits = compact_hits.lock().unwrap();
        assert!(
            !hits.is_empty(),
            "MessageCompactor must fire when est_tokens >= 70% of 600"
        );
        assert!(hits
            .iter()
            .all(|&(est, max_len)| max_len == 600 && est >= 420));
        let sent = bodies.lock().unwrap();
        assert_eq!(sent.len(), 3);
        let t1_str = sent[1].to_string();
        assert!(t1_str.contains("compacted_turn_checkpoint"));
        assert!(
            !t1_str.contains(tok_cmp),
            "compacted message must be redacted before egress"
        );
        assert!(!t1_str.contains(tok_o));
        assert!(sent[2].get("tools").is_none());
    }

    // 7. OpenAI full-history token accounting + MessageCompactor hook + biased cancellation.
    {
        let srv = MockServer::start().await;
        let bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let b_clone = Arc::clone(&bodies);
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(move |req: &Request| {
                let mut g = b_clone.lock().unwrap();
                let turn = g.len();
                g.push(serde_json::from_slice(&req.body).unwrap());
                let sse = if turn == 0 {
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"ioc_extract\",\"arguments\":\"{\\\"text\\\":\\\"198.51.100.44\\\"}\"}}]}}]}\n\ndata: [DONE]\n\n"
                } else {
                    "data: {\"choices\":[{\"delta\":{\"content\":\"OpenAI compacted ok\"}}]}\n\ndata: [DONE]\n\n"
                };
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(sse)
            })
            .mount(&srv)
            .await;

        let exec: NativeToolExecutor = Box::new(|_, _| {
            Box::pin(async {
                ToolExecutionOutput {
                    summary: "ok".into(),
                    status: "ok".into(),
                    result_json: json!({ "bulk": "z".repeat(2000) }),
                    matched_findings: vec![],
                    sigma_card: None,
                    bisection_window: None,
                }
            })
        });
        let compact_calls = Arc::new(AtomicUsize::new(0));
        let cc = Arc::clone(&compact_calls);
        let compactor: MessageCompactor = Arc::new(move |msgs, est, max_len| {
            assert!(est * 100 >= max_len * 70);
            cc.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                vec![
                    msgs[0].clone(),
                    json!({"role": "user", "content": "<compacted_turn_checkpoint>ok</compacted_turn_checkpoint>"}),
                ]
            })
        });
        let mut routing = AiTaskRoutingConfig::default();
        routing
            .model_context_limits
            .insert("oai-compact-model".into(), 600);
        let req = make_tool_loop_req(
            "openai",
            format!("{}/v1", srv.uri()),
            tok_key_oai,
            "oai-compact-model",
        );
        let (tx, _rx) = mpsc::unbounded_channel();
        stream_llm_completion_with_options(
            &req,
            &routing,
            StreamDeltaTx::Unbounded(tx),
            Some(exec),
            ToolLoopPolicy::default(),
            StreamExecutionOptions::default().with_compactor(compactor),
        )
        .await
        .expect("openai compaction should succeed");
        assert_eq!(compact_calls.load(Ordering::SeqCst), 1);
        assert!(bodies.lock().unwrap()[1]
            .to_string()
            .contains("compacted_turn_checkpoint"));

        // Biased cancellation aborts slow provider stream promptly.
        let slow_srv = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/messages"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_secs(10))
                    .set_body_string("data: {\"type\":\"message_stop\"}\n\n"),
            )
            .mount(&slow_srv)
            .await;
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        let slow_req = make_tool_loop_req(
            "anthropic",
            format!("{}/v1", slow_srv.uri()),
            tok_key_ant,
            "claude-sonnet-4-20250514",
        );
        let (tx, _rx) = mpsc::unbounded_channel();
        let handle = tokio::spawn(async move {
            stream_llm_completion_with_options(
                &slow_req,
                &AiTaskRoutingConfig::default(),
                StreamDeltaTx::Unbounded(tx),
                None,
                ToolLoopPolicy::default(),
                StreamExecutionOptions::default().with_cancel_token(cancel_clone),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        cancel.cancel();
        let res = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("cancel must finish promptly")
            .unwrap();
        assert!(matches!(res, Err(AiError::Cancelled)));
    }

    // 8. 4-provider supports_tools == true in discover_accessible_swarm_models (incl. native Ollama).
    {
        let cloud_srv = MockServer::start().await;
        let ollama_srv = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/openai/v1/models"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"id": "gpt-4o-mini"}, {"id": "muse-glimmer-30b"}]
            })))
            .mount(&cloud_srv)
            .await;
        Mock::given(method("GET"))
            .and(path("/anthropic/v1/models"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"id": "claude-sonnet-4-20250514"}]
            })))
            .mount(&cloud_srv)
            .await;
        Mock::given(method("GET"))
            .and(path("/gemini/v1beta/models"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "models": [{"name": "models/gemini-2.5-flash", "supportedGenerationMethods": ["generateContent"]}]
            })))
            .mount(&cloud_srv)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/tags"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "models": [{"name": "llama3.2"}]
            })))
            .mount(&ollama_srv)
            .await;

        let mut settings = ConnectorSettings {
            llm_provider: "openai".into(),
            ..Default::default()
        };
        settings.custom_fields.insert(
            "openai_base_url".into(),
            format!("{}/openai/v1", cloud_srv.uri()),
        );
        settings.custom_fields.insert(
            "anthropic_base_url".into(),
            format!("{}/anthropic/v1", cloud_srv.uri()),
        );
        settings.custom_fields.insert(
            "gemini_base_url".into(),
            format!("{}/gemini/v1beta", cloud_srv.uri()),
        );
        settings
            .custom_fields
            .insert("ollama_base_url".into(), ollama_srv.uri());

        let secrets = HashMap::from([
            ("openai_api_key".into(), tok_key_oai.into()),
            ("anthropic_api_key".into(), tok_key_ant.into()),
            ("gemini_api_key".into(), tok_key_gem.into()),
        ]);
        let routing = AiTaskRoutingConfig {
            non_tool_models: vec!["muse-glimmer-30b".into()],
            ..Default::default()
        };
        let report = discover_accessible_swarm_models(&settings, &secrets, &routing, true).await;
        for (prov, mid) in [
            ("openai", "gpt-4o-mini"),
            ("anthropic", "claude-sonnet-4-20250514"),
            ("gemini", "gemini-2.5-flash"),
            ("ollama", "llama3.2"),
        ] {
            let entry = report
                .models
                .iter()
                .find(|m| m.provider == prov && m.model_id == mid)
                .unwrap_or_else(|| panic!("missing {prov}/{mid} in report: {report:?}"));
            assert!(
                entry.supports_tools,
                "expected supports_tools == true for {prov}/{mid}"
            );
        }
        let muse = report
            .models
            .iter()
            .find(|m| m.model_id == "muse-glimmer-30b")
            .unwrap();
        assert!(!muse.supports_tools);
    }
}

#[tokio::test]
async fn low2_anthropic_trims_api_key_and_rejects_whitespace_only() {
    use soclens_ai::providers::{
        stream_llm_completion_with_options, StreamDeltaTx, StreamExecutionOptions, ToolLoopPolicy,
    };
    use soclens_ai::AiError;
    use tokio::sync::mpsc;
    use wiremock::matchers::header;

    let tok_key_ant = concat!("sk-", "ant-", "synth-", "trim-02");
    let srv = MockServer::start().await;
    let sse = concat!(
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n",
        "data: {\"type\":\"message_stop\"}\n\n"
    );
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .and(header("x-api-key", tok_key_ant))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse),
        )
        .mount(&srv)
        .await;

    let padded = format!("  {tok_key_ant}\n");
    let req = make_tool_loop_req(
        "anthropic",
        format!("{}/v1", srv.uri()),
        &padded,
        "claude-sonnet-4-20250514",
    );
    let (tx, mut rx) = mpsc::unbounded_channel();
    stream_llm_completion_with_options(
        &req,
        &AiTaskRoutingConfig::default(),
        StreamDeltaTx::Unbounded(tx),
        None,
        ToolLoopPolicy::default(),
        StreamExecutionOptions::default(),
    )
    .await
    .expect("anthropic request with whitespace-padded key should trim and succeed");
    let (_, text, _, _) = drain_deltas(&mut rx);
    assert_eq!(text, "ok");

    let blank_req = make_tool_loop_req(
        "anthropic",
        format!("{}/v1", srv.uri()),
        "   \t\n  ",
        "claude-sonnet-4-20250514",
    );
    let (tx2, _rx2) = mpsc::unbounded_channel();
    let err = stream_llm_completion_with_options(
        &blank_req,
        &AiTaskRoutingConfig::default(),
        StreamDeltaTx::Unbounded(tx2),
        None,
        ToolLoopPolicy::default(),
        StreamExecutionOptions::default(),
    )
    .await
    .expect_err("whitespace-only anthropic api key must fail closed");
    assert!(matches!(err, AiError::Provider(_)));
}

#[tokio::test]
async fn low6_ollama_rejects_malformed_and_non_object_tool_arguments() {
    use serde_json::{json, Value};
    use soclens_ai::providers::{
        stream_llm_completion_with_options, NativeToolExecutor, StreamDeltaTx,
        StreamExecutionOptions, ToolLoopPolicy,
    };
    use soclens_ai::tool_exec::ToolExecutionOutput;
    use std::sync::{Arc, Mutex};
    use tokio::sync::mpsc;
    use wiremock::Request;

    let b_head = concat!("Bea", "rer");
    let secret_tok = concat!("swrm_oll_", "badargs9876543210");
    let srv = MockServer::start().await;
    let bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let b_clone = Arc::clone(&bodies);

    let nd_t0 = format!(
        "{}\n{{\"done\":true}}\n",
        json!({
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    { "function": { "name": "ioc_extract", "arguments": format!("{{bad-json {b_head} {secret_tok}") } },
                    { "function": { "name": "ioc_extract", "arguments": "[1, 2, 3]" } },
                    { "function": { "name": "ioc_extract", "arguments": [1, 2] } },
                    { "function": { "name": "ioc_extract", "arguments": 42 } },
                    { "function": { "name": "ioc_extract", "arguments": true } },
                    { "function": { "name": "ioc_extract", "arguments": Value::Null } },
                    { "function": { "name": "ioc_extract", "arguments": "\"scalar\"" } },
                    { "function": { "name": "ioc_extract", "arguments": "{\"text\":\"198.51.100.55\"}" } },
                    { "function": { "name": "ioc_extract", "arguments": { "text": "198.51.100.56" } } }
                ]
            }
        })
    );
    let nd_t1 = "{\"message\":{\"role\":\"assistant\",\"content\":\"Done\"}}\n{\"done\":true}\n"
        .to_string();

    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(move |req: &Request| {
            let mut g = b_clone.lock().unwrap();
            let turn = g.len();
            g.push(serde_json::from_slice(&req.body).unwrap());
            ResponseTemplate::new(200).set_body_string(if turn == 0 {
                nd_t0.clone()
            } else {
                nd_t1.clone()
            })
        })
        .mount(&srv)
        .await;

    let seen_calls: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let sc = Arc::clone(&seen_calls);
    let exec: NativeToolExecutor = Box::new(move |name, args| {
        sc.lock().unwrap().push((name, args));
        Box::pin(async {
            ToolExecutionOutput {
                summary: "ok".into(),
                status: "ok".into(),
                result_json: json!({ "ok": true }),
                matched_findings: vec![],
                sigma_card: None,
                bisection_window: None,
            }
        })
    });

    let mut routing = AiTaskRoutingConfig::default();
    routing
        .model_context_limits
        .insert("ollama-badargs-model".into(), 16_384);
    let req = make_tool_loop_req("ollama", srv.uri(), "", "ollama-badargs-model");
    let policy = ToolLoopPolicy {
        max_tool_steps: 4,
        max_identical_tool_calls: 20,
        max_same_tool_failures: 20,
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    stream_llm_completion_with_options(
        &req,
        &routing,
        StreamDeltaTx::Unbounded(tx),
        Some(exec),
        policy,
        StreamExecutionOptions::default(),
    )
    .await
    .expect("ollama stream should reject malformed args and finish");

    let (_, text, _, rejections) = drain_deltas(&mut rx);
    assert_eq!(text, "Done");
    let calls = seen_calls.lock().unwrap();
    assert_eq!(
        calls.as_slice(),
        &[
            (
                "ioc_extract".to_string(),
                json!({ "text": "198.51.100.55" })
            ),
            (
                "ioc_extract".to_string(),
                json!({ "text": "198.51.100.56" })
            ),
        ],
        "only valid JSON object string/value tool calls may execute"
    );
    assert_eq!(
        rejections.len(),
        7,
        "all 7 malformed/non-object tool calls must be rejected, got: {rejections:?}"
    );
    for r in &rejections {
        assert!(!r.contains(secret_tok), "rejection leaked secret: {r}");
    }
    let sent = bodies.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert!(
        !sent[1].to_string().contains(secret_tok),
        "replayed assistant/tool messages leaked secret"
    );
}
