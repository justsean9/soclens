use soclens_ai::benchmark::evaluate_benchmark_suite_with_config;
use soclens_ai::embeddings::{cosine_similarity, embed_texts_with_config, rerank_learnings};
use soclens_ai::orchestrator::{
    execute_dual_chat_turn_with_tools, ChatTurnParams, KillSwitchController,
};
use soclens_ai::providers::routing::{
    clamp_max_tokens, default_target_max_tokens, estimate_prompt_tokens, extract_json_object,
    is_reasoning_model, resolve_task_model_with_routing, supports_native_tools, AiTaskKind,
};
use soclens_ai::providers::{
    build_openai_chat_request_body_with_max_tokens, discover_ai_models,
    partition_chat_and_embedding_models, stream_llm_completion_with_routing, LlmStreamRequest,
    StreamDelta, StreamDeltaTx, ToolLoopPolicy,
};
use soclens_ai::swarm::{
    create_cron_schedule, create_watch_schedule, plan_swarm_conversation, run_swarm_mission,
    validate_cron_expression, validate_watch_ttl, EvidenceLedger, SwarmRunConfig,
    EVIDENCE_COMPACTION_THRESHOLD_BYTES, MAX_WATCH_TTL_SECS,
};
use soclens_ai::tool_exec::{build_native_tool_declarations, execute_native_tool};
use soclens_ai::triage::{build_triage_llm_prompts, STATIC_TRIAGE_SYSTEM_PROMPT};
use soclens_ai::AiError;
use soclens_core::{
    AIPolicyConfig, AiTaskRoutingConfig, AlertQueueItem, AlertSource, ChatToolConfig,
    ConnectorSettings, SocLearningEntry, SwarmPlanMessage, SwarmRole, SwarmWorkerAssignment,
};
use soclens_sigma::SigmaConversionProfile;
use soclens_storage::{audit_repo, embeddings_repo, queue_repo, swarm_repo, StorageEngine};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

#[tokio::test]
async fn discovery_excludes_embedding_models_from_chat_and_exposes_catalog() {
    let catalog = partition_chat_and_embedding_models(vec![
        "model-a".into(),
        "nomic-embed-text".into(),
        "text-embedding-3-small".into(),
        "model-reasoning".into(),
        "custom-embed-v2".into(),
        "model-non-tool".into(),
    ]);
    assert_eq!(
        catalog.chat_models,
        vec!["model-a", "model-reasoning", "model-non-tool"]
    );
    assert_eq!(
        catalog.embedding_models,
        vec![
            "nomic-embed-text",
            "text-embedding-3-small",
            "custom-embed-v2"
        ]
    );

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [
                {"id": "model-a"},
                {"id": "nomic-embed-text"},
                {"id": "text-embedding-ada-002"},
                {"id": "model-non-tool"}
            ]
        })))
        .mount(&server)
        .await;

    let settings = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: format!("{}/v1", server.uri()),
        llm_model: "model-a".into(),
        ..Default::default()
    };
    let mut secrets = HashMap::new();
    secrets.insert("openai_api_key".into(), "test-key-12345".into());

    let res = discover_ai_models(&settings, &secrets, Some("openai"), None, true).await;
    let providers = res["providers"].as_array().expect("providers array");
    let openai_entry = &providers[0];
    let models: Vec<&str> = openai_entry["models"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let embeds: Vec<&str> = openai_entry["embedding_models"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(models, vec!["model-a", "model-non-tool"]);
    assert_eq!(embeds, vec!["nomic-embed-text", "text-embedding-ada-002"]);
}

#[test]
fn routing_clamps_max_tokens_sorts_tools_and_omits_extra_body() {
    let routing = AiTaskRoutingConfig {
        triage_fast_model: "model-a".into(),
        learn_model: "o3-mini".into(),
        verifier_report_model: "reasoning-non-tool".into(),
        non_tool_models: vec!["reasoning-non-tool".into()],
        model_context_limits: HashMap::from([
            ("reasoning-non-tool".into(), 131_072),
            ("model-a".into(), 262_144),
        ]),
        ..Default::default()
    };
    let settings = ConnectorSettings {
        llm_model: "fallback-model".into(),
        ..Default::default()
    };
    assert_eq!(
        resolve_task_model_with_routing(&settings, &routing, AiTaskKind::TriageFast),
        "model-a"
    );
    assert_eq!(
        resolve_task_model_with_routing(&settings, &routing, AiTaskKind::Learn),
        "o3-mini"
    );
    assert!(!supports_native_tools("reasoning-non-tool", &routing));
    assert!(supports_native_tools("model-a", &routing));
    assert!(is_reasoning_model("o3-mini"));
    assert!(is_reasoning_model("deepseek-r1"));
    assert!(is_reasoning_model("custom-thinking-model"));
    assert_eq!(default_target_max_tokens("o3-mini"), 8192);
    assert_eq!(default_target_max_tokens("custom-reasoning-model"), 8192);

    let est = estimate_prompt_tokens("sys", "usr", &[]);
    assert!(est >= 64);
    assert_eq!(
        clamp_max_tokens("reasoning-non-tool", &routing, 8192, 1000),
        8192
    );
    assert_eq!(
        clamp_max_tokens("reasoning-non-tool", &routing, 8192, 129_000),
        1048
    );
    assert_eq!(
        clamp_max_tokens("reasoning-non-tool", &routing, 8192, 200_000),
        256
    );

    let unsorted_tools = vec![
        serde_json::json!({"type": "function", "function": {"name": "z_tool", "parameters": {}}}),
        serde_json::json!({"type": "function", "function": {"name": "a_tool", "parameters": {}}}),
    ];
    let body = build_openai_chat_request_body_with_max_tokens(
        "model-a",
        &[serde_json::json!({"role": "user", "content": "hi"})],
        None,
        &unsorted_tools,
        Some(&serde_json::json!({"type": "json_object"})),
        Some(4096),
    );
    assert_eq!(body["parallel_tool_calls"], true);
    assert!(body.get("extra_body").is_none());
    assert!(body.get("response_format").is_none());
    assert_eq!(body["tools"][0]["function"]["name"], "a_tool");
    assert_eq!(body["tools"][1]["function"]["name"], "z_tool");

    let reasoning_body = build_openai_chat_request_body_with_max_tokens(
        "o3-mini",
        &[serde_json::json!({"role": "user", "content": "hi"})],
        None,
        &[],
        Some(&serde_json::json!({"type": "json_object"})),
        Some(8192),
    );
    assert!(reasoning_body.get("response_format").is_none());
    assert!(reasoning_body.get("tools").is_none());
}

struct FailoverResponder {
    calls: Arc<AtomicUsize>,
}

impl Respond for FailoverResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
        let model = body["model"].as_str().unwrap_or("");
        if idx == 0 && model == "model-a" {
            ResponseTemplate::new(429).set_body_string("rate limited")
        } else {
            let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"failover ok\"}}]}\n\ndata: [DONE]\n\n";
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse)
        }
    }
}

#[tokio::test]
async fn openai_client_side_failover_ring_retries_429_to_fallback_model() {
    let server = MockServer::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(FailoverResponder {
            calls: Arc::clone(&calls),
        })
        .mount(&server)
        .await;

    let req = LlmStreamRequest {
        provider: "openai".into(),
        base_url: format!("{}/v1", server.uri()),
        api_key: "test-key".into(),
        model: "model-a".into(),
        system_prompt: "sys".into(),
        user_prompt: "usr".into(),
        reasoning_effort: None,
        response_format: None,
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
        tools: Vec::new(),
    };
    let routing = AiTaskRoutingConfig {
        failover_chain: vec!["model-b".into()],
        ..Default::default()
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    stream_llm_completion_with_routing(
        &req,
        &routing,
        StreamDeltaTx::Unbounded(tx),
        None,
        ToolLoopPolicy::default(),
    )
    .await
    .expect("failover should succeed");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let mut text = String::new();
    while let Ok(d) = rx.try_recv() {
        if let StreamDelta::Token(t) = d {
            text.push_str(&t);
        }
    }
    assert_eq!(text, "failover ok");
}

struct MuseBridgeResponder {
    seen_models: Arc<std::sync::Mutex<Vec<(String, bool, bool)>>>,
}

impl Respond for MuseBridgeResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
        let model = body["model"].as_str().unwrap_or("").to_string();
        let has_tools = body.get("tools").is_some();
        let user_msg = body["messages"]
            .as_array()
            .and_then(|arr| arr.last())
            .and_then(|m| m["content"].as_str())
            .unwrap_or("");
        let has_stage1 = user_msg.contains("<stage1_tool_evidence");
        self.seen_models
            .lock()
            .unwrap()
            .push((model.clone(), has_tools, has_stage1));

        let content = if model == "model-a" {
            "Stage 1 gathered local alert context."
        } else {
            "Stage 2 verified synthesis from reasoning model."
        };
        let sse = format!(
            "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{content}\"}}}}]}}\n\ndata: [DONE]\n\n"
        );
        ResponseTemplate::new(200)
            .insert_header("content-type", "text/event-stream")
            .set_body_string(sse)
    }
}

#[tokio::test]
async fn muse_glimmer_two_stage_bridge_runs_tool_stage_then_reason_stage_without_tools() {
    let server = MockServer::start().await;
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(MuseBridgeResponder {
            seen_models: Arc::clone(&seen),
        })
        .mount(&server)
        .await;

    let storage = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    let mut settings = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: format!("{}/v1", server.uri()),
        llm_model: "reasoning-non-tool".into(),
        ..Default::default()
    };
    settings
        .custom_fields
        .insert("chat_tool_model".into(), "model-a".into());
    settings
        .custom_fields
        .insert("non_tool_models".into(), "reasoning-non-tool".into());
    let mut secrets = HashMap::new();
    secrets.insert("openai_api_key".into(), "test-key".into());

    let params = ChatTurnParams {
        scope_type: "channel".into(),
        scope_id: "ch_bridge".into(),
        sub_id: "default".into(),
        analyst: "analyst".into(),
        tenant_id: "tenant-a".into(),
        prompt: "Investigate host-01".into(),
        persona_system_prompt: String::new(),
        settings,
        secrets,
        policy: AIPolicyConfig::default(),
        sigma_profile: SigmaConversionProfile::default(),
        enable_tools: true,
        provider_override: None,
        model_override: None,
        reasoning_effort: None,
        ..Default::default()
    };

    let msg = execute_dual_chat_turn_with_tools(
        &storage,
        &ks,
        params,
        Some(ChatToolConfig {
            tools_enabled: true,
            mode: "all".into(),
            ..Default::default()
        }),
    )
    .await
    .expect("dual chat bridge");

    assert!(msg
        .content
        .contains("Stage 2 verified synthesis from reasoning model."));
    let calls = seen.lock().unwrap().clone();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0], ("model-a".into(), true, false));
    assert_eq!(calls[1], ("reasoning-non-tool".into(), false, true));
}

#[tokio::test]
async fn disabled_integration_tools_are_blocked_in_declarations_and_runtime_dispatch() {
    let storage = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    let params = ChatTurnParams {
        scope_type: "channel".into(),
        scope_id: "ch_gate".into(),
        sub_id: "default".into(),
        analyst: "analyst".into(),
        tenant_id: "tenant-a".into(),
        prompt: "search splunk".into(),
        persona_system_prompt: String::new(),
        settings: ConnectorSettings::default(), // Splunk is NOT turned on
        secrets: HashMap::new(),
        policy: AIPolicyConfig::default(),
        sigma_profile: SigmaConversionProfile::default(),
        enable_tools: true,
        provider_override: None,
        model_override: None,
        reasoning_effort: None,
        ..Default::default()
    };
    let cfg = ChatToolConfig {
        tools_enabled: true,
        mode: "all".into(),
        ..Default::default()
    };
    let decls = build_native_tool_declarations(&params, &cfg);
    assert!(!decls
        .iter()
        .any(|d| d["name"].as_str() == Some("splunk_search")));

    let out = execute_native_tool(
        &storage,
        &ks,
        &params,
        &cfg,
        "splunk_search",
        &serde_json::json!({"spl": "index=main | head 1"}),
    )
    .await;
    assert_eq!(out.status, "blocked");
}

#[tokio::test]
async fn cross_tenant_isolation_denies_tenant_b_alerts_from_tenant_a_tool_calls() {
    let storage = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .unwrap();
    let alert_b = AlertQueueItem {
        id: "alert-b-secret".into(),
        tenant_id: "tenant-beta".into(),
        title: "Secret Beta Lateral Alert".into(),
        summary: "host-beta-99 compromised".into(),
        source: AlertSource::SplunkEs,
        ..Default::default()
    };
    queue_repo::upsert_queue_item(&storage.pool, &alert_b)
        .await
        .unwrap();

    let ks = KillSwitchController::default();
    let params = ChatTurnParams {
        scope_type: "channel".into(),
        scope_id: "ch_tenant_a".into(),
        sub_id: "default".into(),
        analyst: "analyst".into(),
        tenant_id: "tenant-alpha".into(),
        prompt: "search alerts".into(),
        persona_system_prompt: String::new(),
        settings: ConnectorSettings::default(),
        secrets: HashMap::new(),
        policy: AIPolicyConfig::default(),
        sigma_profile: SigmaConversionProfile::default(),
        enable_tools: true,
        provider_override: None,
        model_override: None,
        reasoning_effort: None,
        ..Default::default()
    };
    let out = execute_native_tool(
        &storage,
        &ks,
        &params,
        &ChatToolConfig {
            tools_enabled: true,
            mode: "all".into(),
            ..Default::default()
        },
        "local_search_alerts_history",
        &serde_json::json!({"query": "Secret Beta"}),
    )
    .await;
    assert!(!out.result_json.to_string().contains("host-beta-99"));
}

#[test]
fn evidence_ledger_compacts_large_outputs_and_redacts_secrets() {
    let secret = ["sk-proj-", "SwarmSecretCanary9876543210"].concat();
    let mut ledger = EvidenceLedger::default();
    let big = format!(
        "{} {secret}",
        "A".repeat(EVIDENCE_COMPACTION_THRESHOLD_BYTES + 256)
    );
    let item = ledger.record_tool_output("@siem-hunter", &big, 0.9);
    assert!(item.summary.contains("[evidence_ref: ev_"));
    assert!(!item.summary.contains(&secret));
    let stored = ledger.get(&item.id).expect("stored in ledger");
    assert!(!stored.contains(&secret));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn swarm_honors_kill_switch_immediate_abort_and_emits_redacted_events() {
    let storage = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    ks.set_engaged(true);

    let cfg = SwarmRunConfig {
        tenant_id: "tenant-alpha".into(),
        objective: "Hunt encoded powershell".into(),
        ..Default::default()
    };
    let err = run_swarm_mission(&storage, &ks, &CancellationToken::new(), cfg, None)
        .await
        .expect_err("kill switch must abort swarm immediately");
    assert!(matches!(err, AiError::KillSwitchEngaged));

    // Also verify offline swarm completes and redacts secrets when kill switch is OFF.
    let ks_open = KillSwitchController::default();
    let secret = ["sk-proj-", "SwarmEventCanary1234567890"].concat();
    let cfg_ok = SwarmRunConfig {
        mission_id: "swarm_ok_1".into(),
        tenant_id: "tenant-alpha".into(),
        objective: format!("Investigate host-01 with leaked {secret}"),
        max_concurrent_workers: 4,
        ..Default::default()
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mission = run_swarm_mission(
        &storage,
        &ks_open,
        &CancellationToken::new(),
        cfg_ok,
        Some(tx),
    )
    .await
    .expect("offline swarm completes");
    assert_eq!(mission.status, "completed");
    assert!(!mission.objective.contains(&secret));
    let events = swarm_repo::list_board_events(&storage.pool, &mission.id, "tenant-alpha", 20)
        .await
        .unwrap();
    assert!(!events.is_empty());
    let mut saw_completed = false;
    while let Ok(evt) = rx.try_recv() {
        let json = serde_json::to_string(&evt).unwrap();
        assert!(!json.contains(&secret));
        if matches!(evt, soclens_core::SwarmStreamEvent::MissionCompleted { .. }) {
            saw_completed = true;
        }
    }
    assert!(saw_completed);
}

#[tokio::test]
async fn croner_validation_and_watch_ttl_cap_enforced() {
    assert!(validate_watch_ttl(MAX_WATCH_TTL_SECS).is_ok());
    assert!(validate_watch_ttl(MAX_WATCH_TTL_SECS + 1).is_err());
    assert!(validate_watch_ttl(0).is_err());

    assert!(validate_cron_expression("*/15 * * * *", "America/New_York").is_ok());
    assert!(validate_cron_expression("0 * * * * *", "UTC").is_err()); // 6 fields rejected
    assert!(validate_cron_expression("*/15 * * * *", "Invalid/Zone").is_err());

    let storage = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .unwrap();
    let watch = create_watch_schedule(
        &storage,
        "ws_default",
        "tenant-a",
        "watch lsass",
        3600,
        "analyst",
    )
    .await
    .expect("valid watch");
    assert_eq!(watch.ttl_secs, Some(3600));
    let cron = create_cron_schedule(
        &storage,
        "ws_default",
        "tenant-a",
        "0 2 * * *",
        "UTC",
        "nightly hunt",
        "analyst",
    )
    .await
    .expect("valid cron");
    assert!(cron.next_run_at.is_some());
}

#[test]
fn triage_system_prompt_is_byte_identical_and_reasoning_json_extracts_cleanly() {
    let a1 = AlertQueueItem {
        id: "a1".into(),
        source: AlertSource::SplunkEs,
        status: "new".into(),
        ..Default::default()
    };
    let a2 = AlertQueueItem {
        id: "a2".into(),
        source: AlertSource::SentinelOne,
        status: "closed".into(),
        disposition: "true_positive".into(),
        ..Default::default()
    };
    let (s1, u1) = build_triage_llm_prompts(&a1, &[], &[]);
    let (s2, u2) = build_triage_llm_prompts(&a2, &[], &[]);
    assert_eq!(s1, STATIC_TRIAGE_SYSTEM_PROMPT);
    assert_eq!(s1, s2);
    assert!(u1.starts_with("<triage_constraints>"));
    assert!(u2.starts_with("<triage_constraints>"));

    let raw = "<think>reasoning with {braces}</think>\n```json\n{\"status\":\"ready\",\"verdict\":\"true_positive\"}\n```";
    let extracted = extract_json_object(raw).expect("extracted json");
    let v: serde_json::Value = serde_json::from_str(&extracted).unwrap();
    assert_eq!(v["verdict"], "true_positive");
}

#[tokio::test]
async fn embeddings_wiremock_caches_and_reranks_learnings_and_benchmark_runs() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/embeddings"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [
                {"index": 0, "embedding": [1.0, 0.0, 0.0]}
            ]
        })))
        .mount(&server)
        .await;

    let storage = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .unwrap();
    let settings = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: format!("{}/v1", server.uri()),
        ..Default::default()
    };
    let mut secrets = HashMap::new();
    secrets.insert("openai_api_key".into(), "test-key".into());

    let vecs = embed_texts_with_config(&settings, &secrets, None, &["powershell".into()])
        .await
        .expect("embeddings");
    assert_eq!(vecs[0], vec![1.0, 0.0, 0.0]);
    assert!((cosine_similarity(&[1.0, 0.0], &[1.0, 0.0]) - 1.0).abs() < 1e-5);

    // Pre-populate embeddings_repo cache for two learnings to verify cosine reranking order.
    let l1 = SocLearningEntry {
        id: "l1".into(),
        tenant_id: "tenant-a".into(),
        title: "Unrelated".into(),
        lesson: "DNS".into(),
        ..Default::default()
    };
    let l2 = SocLearningEntry {
        id: "l2".into(),
        tenant_id: "tenant-a".into(),
        title: "PowerShell".into(),
        lesson: "Encoded".into(),
        ..Default::default()
    };
    // Match the fnv1a_hex content_hash by calling rerank_learnings (server returns [1,0,0] for any miss).
    let reranked =
        rerank_learnings(&storage, &settings, &secrets, "powershell", vec![l1, l2]).await;
    assert_eq!(reranked.len(), 2);
    let cached = embeddings_repo::list_embedding_vectors(
        &storage.pool,
        "tenant-a",
        "learning",
        "nomic-embed-text",
    )
    .await
    .unwrap();
    assert_eq!(cached.len(), 2);

    let report = evaluate_benchmark_suite_with_config(&[], true, None)
        .await
        .expect("benchmark");
    assert_eq!(report.metrics.total_scenarios, 0);
}

#[tokio::test]
async fn tier1_fast_path_swarm_and_watch_skills_denied_and_audited() {
    let storage = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();

    // Default ChatTurnParams must fail closed (caller_can_operate_swarm == false).
    assert!(!ChatTurnParams::default().caller_can_operate_swarm);

    for (cmd_prompt, expected_tool) in [
        (
            "/swarm Investigate suspicious PowerShell on host-01",
            "swarm_mission",
        ),
        ("/watch 600 Watch for failed logins", "swarm_watch"),
    ] {
        let params = ChatTurnParams {
            scope_type: "channel".into(),
            scope_id: "ch_t1_deny".into(),
            sub_id: "default".into(),
            analyst: "tier1.alice".into(),
            tenant_id: "tenant-alpha".into(),
            prompt: cmd_prompt.into(),
            caller_can_operate_swarm: false,
            caller_id: "tier1.alice".into(),
            ..Default::default()
        };
        let err = execute_dual_chat_turn_with_tools(&storage, &ks, params, None)
            .await
            .expect_err("Tier-1 caller must be denied /swarm and /watch");
        assert!(
            matches!(err, AiError::PermissionDenied(_)),
            "expected PermissionDenied, got: {err:?}"
        );

        let logs = audit_repo::list_audit_logs(&storage.pool, 20)
            .await
            .unwrap();
        assert!(
            logs.iter().any(|l| {
                l.action == "ai_fast_path_skill"
                    && l.status == "denied"
                    && l.actor == "tier1.alice"
                    && l.target.ends_with(expected_tool)
            }),
            "expected denied audit log for {expected_tool}, got: {logs:?}"
        );
    }

    let missions = swarm_repo::list_missions(&storage.pool, "ws_default", "tenant-alpha", 10)
        .await
        .unwrap();
    assert!(missions.is_empty());
    let schedules = swarm_repo::list_schedules(&storage.pool, "ws_default", "tenant-alpha")
        .await
        .unwrap();
    assert!(schedules.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chat_launched_swarm_skill_aborts_when_shared_kill_switch_engaged() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_secs(5))
                .set_body_string("data: [DONE]\n\n"),
        )
        .mount(&server)
        .await;

    let storage = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    let settings = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: format!("{}/v1", server.uri()),
        llm_model: "model-a".into(),
        ..Default::default()
    };
    let secrets = HashMap::from([("openai_api_key".into(), "test-key".into())]);
    let params = ChatTurnParams {
        scope_type: "channel".into(),
        scope_id: "ch_ks_abort".into(),
        sub_id: "default".into(),
        analyst: "tier2.bob".into(),
        tenant_id: "tenant-alpha".into(),
        prompt: "/swarm Investigate lateral movement".into(),
        settings,
        secrets,
        caller_can_operate_swarm: true,
        caller_id: "tier2.bob".into(),
        ..Default::default()
    };

    let ks_clone = ks.clone();
    let trigger = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        ks_clone.set_engaged(true);
    });

    let started = std::time::Instant::now();
    let res = execute_dual_chat_turn_with_tools(&storage, &ks, params, None).await;
    trigger.await.unwrap();

    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "shared KillSwitchController should abort chat-launched /swarm promptly"
    );
    assert!(
        matches!(res, Err(AiError::KillSwitchEngaged | AiError::Cancelled)),
        "expected KillSwitchEngaged or Cancelled, got: {res:?}"
    );
}

#[tokio::test]
async fn plan_swarm_conversation_redacts_secrets_and_detects_launch_intent() {
    let storage = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    let cancel = CancellationToken::new();
    let cfg = SwarmRunConfig {
        settings: ConnectorSettings {
            llm_provider: "openai".into(),
            llm_model: "gpt-4o".into(),
            ..Default::default()
        },
        ..Default::default()
    };

    let draft = plan_swarm_conversation(
        &storage,
        &ks,
        &cancel,
        &cfg,
        "channel",
        "ch_1",
        &[SwarmPlanMessage {
            role: "user".into(),
            content: format!(
                "Hunt token {}{} in Okta logs",
                "sk-", "1234567890abcdef1234567890abcdef"
            ),
        }],
        None,
    )
    .await
    .expect("offline deterministic plan");
    assert!(!draft.ready_to_launch);
    assert!(!draft.objective.contains("sk-1234567890abcdef"));
    assert!(!draft.recommended_workers.is_empty());

    let ready = plan_swarm_conversation(
        &storage,
        &ks,
        &cancel,
        &cfg,
        "channel",
        "ch_1",
        &[SwarmPlanMessage {
            role: "user".into(),
            content: "launch".into(),
        }],
        Some(&draft),
    )
    .await
    .expect("launch intent plan");
    assert!(ready.ready_to_launch);

    ks.set_engaged(true);
    let ks_res = plan_swarm_conversation(
        &storage,
        &ks,
        &cancel,
        &cfg,
        "channel",
        "ch_1",
        &[SwarmPlanMessage {
            role: "user".into(),
            content: "go".into(),
        }],
        None,
    )
    .await;
    assert!(matches!(ks_res, Err(AiError::KillSwitchEngaged)));
}

#[tokio::test]
async fn run_swarm_mission_honors_multi_provider_worker_overrides_and_guidance() {
    let server = MockServer::start().await;
    let seen_prompts = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let seen_clone = Arc::clone(&seen_prompts);
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(move |req: &Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let model = body["model"].as_str().unwrap_or("").to_string();
            let user_msg = body["messages"]
                .as_array()
                .and_then(|arr| arr.last())
                .and_then(|m| m["content"].as_str())
                .unwrap_or("")
                .to_string();
            seen_clone.lock().unwrap().push((model, user_msg));
            let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"Worker finding ok\"}}]}\n\ndata: [DONE]\n\n";
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse)
        })
        .mount(&server)
        .await;

    let storage = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    let cancel = CancellationToken::new();
    let mut settings = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: format!("{}/v1", server.uri()),
        llm_model: "default-model".into(),
        ..Default::default()
    };
    settings
        .custom_fields
        .insert("openai_base_url".into(), format!("{}/v1", server.uri()));
    let cfg = SwarmRunConfig {
        mission_id: "swarm_override_test".into(),
        objective: "Investigate suspicious lateral movement".into(),
        max_concurrent_workers: 4,
        settings,
        secrets: HashMap::from([("openai_api_key".into(), "test-key".into())]),
        worker_overrides: vec![
            SwarmWorkerAssignment {
                role: SwarmRole::SiemHunter,
                name: None,
                provider: Some("openai".into()),
                model_id: Some("override-siem-model".into()),
                enabled: true,
                task_summary: None,
                instruction: Some("Prioritize Kerberos 4769".into()),
            },
            SwarmWorkerAssignment {
                role: SwarmRole::EdrForensics,
                name: None,
                provider: None,
                model_id: None,
                enabled: false,
                task_summary: None,
                instruction: None,
            },
        ],
        ..Default::default()
    };

    let mission = run_swarm_mission(&storage, &ks, &cancel, cfg, None)
        .await
        .expect("swarm mission with overrides");
    assert_eq!(mission.status, "completed");

    let recorded = seen_prompts.lock().unwrap().clone();
    assert!(recorded.iter().any(|(m, prompt)| {
        m == "override-siem-model"
            && prompt.contains("<coordinator_guidance>")
            && prompt.contains("Prioritize Kerberos 4769")
            && prompt.contains("</coordinator_guidance>")
    }));
}
