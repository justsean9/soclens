use chrono::Utc;
use soclens_ai::orchestrator::{
    execute_dual_chat_turn, execute_dual_chat_turn_with_tools, ChatTurnParams, KillSwitchController,
};
use soclens_ai::providers::{
    discover_ai_models, stream_llm_completion, LlmStreamRequest, LocalByoLlmDevConfig, StreamDelta,
    HERMES_PROXY_ADVERTISED_MODELS,
};
use soclens_ai::triage::{analyze_alert_deterministic, run_alert_triage, TriageLlmConfig};
use soclens_core::{
    AIPolicyConfig, AlertQueueItem, AlertSource, Channel, ChannelKind, ChatToolConfig, ShareScope,
    SocLearningEntry,
};
use soclens_sigma::SigmaConversionProfile;
use soclens_storage::{audit_repo, channels_repo, knowledge_repo, queue_repo, StorageEngine};
use std::collections::HashMap;
use tempfile::TempDir;
use tokio::sync::mpsc;

fn load_live_config() -> Option<LocalByoLlmDevConfig> {
    let Some(cfg) = LocalByoLlmDevConfig::from_env() else {
        eprintln!(
            "[skip] Set SOCLENS_E2E_LLM_API_KEY, OPENAI_API_KEY, or HERMES_PROXY_API_KEY to run opt-in live BYO-LLM E2E tests."
        );
        return None;
    };
    cfg.validate()
        .expect("LocalByoLlmDevConfig failed fail-closed validation");
    Some(cfg)
}

fn synthetic_hunt_channel(id: &str, name: &str) -> Channel {
    let now = Utc::now();
    Channel {
        id: id.into(),
        workspace_id: "ws_default".into(),
        slug: name.into(),
        name: name.into(),
        kind: ChannelKind::HuntChannel,
        is_shared: true,
        share_scope: ShareScope::Team,
        shared_with: vec![],
        group_id: None,
        sort_order: 1,
        is_pinned: false,
        auto_named: true,
        title_locked: false,
        tool_config: ChatToolConfig::default(),
        owner: "alice".into(),
        topic: "Synthetic RFC 5737 / RFC 2606 local BYO-LLM E2E test".into(),
        persona_id: None,
        unread_count: 0,
        created_at: now,
        updated_at: now,
    }
}

#[tokio::test]
#[ignore = "opt-in live local BYO-LLM E2E test"]
async fn live_e2e_hermes_proxy_model_discovery_and_auth_guard() {
    let Some(cfg) = load_live_config() else {
        return;
    };
    let settings = cfg.to_connector_settings();
    let secrets = cfg.to_secrets_map();

    // Probe configured `/v1` base URL.
    let res_v1 = discover_ai_models(&settings, &secrets, Some("openai"), None, true).await;
    let prov_v1 = &res_v1["providers"][0];
    assert_eq!(prov_v1["ok"], serde_json::json!(true), "res_v1={res_v1}");
    let models_v1: Vec<&str> = prov_v1["models"]
        .as_array()
        .expect("models array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for expected in HERMES_PROXY_ADVERTISED_MODELS {
        assert!(
            models_v1.contains(expected),
            "expected advertised model `{expected}` in {models_v1:?}"
        );
    }

    // Probe bare loopback host (without `/v1`) — must auto-normalize to `/v1` and succeed.
    let bare_base = cfg
        .base_url
        .strip_suffix("/v1")
        .unwrap_or(&cfg.base_url)
        .to_string();
    let res_bare =
        discover_ai_models(&settings, &secrets, Some("openai"), Some(&bare_base), true).await;
    let prov_bare = &res_bare["providers"][0];
    assert_eq!(
        prov_bare["ok"],
        serde_json::json!(true),
        "res_bare={res_bare}"
    );
    assert!(
        prov_bare["base_url"]
            .as_str()
            .unwrap_or("")
            .ends_with("/v1"),
        "expected normalized /v1 base_url: {prov_bare}"
    );
    let models_bare: Vec<&str> = prov_bare["models"]
        .as_array()
        .expect("models array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for expected in HERMES_PROXY_ADVERTISED_MODELS {
        assert!(
            models_bare.contains(expected),
            "expected advertised model `{expected}` from bare host probe: {models_bare:?}"
        );
    }

    // Invalid bearer token must fail with HTTP 401 without leaking the bad token.
    let bad_token = ["invalid-byo-llm-canary-", "998877665544"].concat();
    let bad_secrets = HashMap::from([("rf_llm_api_key".to_string(), bad_token.clone())]);
    let res_401 = discover_ai_models(&settings, &bad_secrets, Some("openai"), None, true).await;
    let prov_401 = &res_401["providers"][0];
    assert_eq!(
        prov_401["ok"],
        serde_json::json!(false),
        "res_401={res_401}"
    );
    let err_str = prov_401["error"].as_str().unwrap_or("");
    assert!(
        err_str.contains("401"),
        "expected HTTP 401 error, got `{err_str}`"
    );
    assert!(
        !err_str.contains(&bad_token),
        "error message must never echo invalid bearer token"
    );
}

#[tokio::test]
#[ignore = "opt-in live local BYO-LLM E2E test"]
async fn live_e2e_hermes_proxy_streaming_chat_and_dual_chat_turn() {
    let Some(cfg) = load_live_config() else {
        return;
    };

    // 1. Direct streaming completion via `stream_llm_completion`.
    let req = LlmStreamRequest {
        provider: "openai".into(),
        base_url: cfg.base_url.clone(),
        api_key: cfg.api_key().to_string(),
        model: cfg.model.clone(),
        system_prompt: "You are a concise SOC analyst. Answer in 2 short sentences.".into(),
        user_prompt: "Summarize synthetic alert on host-lab.example.test involving 198.51.100.42."
            .into(),
        reasoning_effort: cfg.reasoning_effort.clone(),
        response_format: None,
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
        tools: Vec::new(),
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    stream_llm_completion(&req, tx)
        .await
        .expect("stream_llm_completion succeeded");

    let mut streamed = String::new();
    while let Ok(delta) = rx.try_recv() {
        if let StreamDelta::Token(tok) = delta {
            streamed.push_str(&tok);
        }
    }
    assert!(
        !streamed.trim().is_empty(),
        "expected non-empty streamed text"
    );

    // 2. Full `execute_dual_chat_turn` over TempDir SQLite with synthetic RFC 5737 / RFC 2606 prompt.
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("live_dual_chat.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    channels_repo::upsert_channel(
        &engine.pool,
        &synthetic_hunt_channel("ch_live_stream", "live-stream-e2e"),
    )
    .await
    .unwrap();

    let params = ChatTurnParams {
        scope_type: "channel".into(),
        scope_id: "ch_live_stream".into(),
        sub_id: "default".into(),
        analyst: "alice".into(),
        tenant_id: "tenant-lab".into(),
        prompt: "Provide a concise 2-sentence SOC hypothesis for synthetic beacon traffic from host-lab.example.test to 203.0.113.25.".into(),
        persona_system_prompt: "You are a senior SOC analyst. Respond concisely.".into(),
        settings: cfg.to_connector_settings(),
        secrets: cfg.to_secrets_map(),
        policy: AIPolicyConfig::default(),
        sigma_profile: SigmaConversionProfile::default(),
        provider_override: None,
        model_override: None,
        reasoning_effort: cfg.reasoning_effort.clone(),
        enable_tools: false,
        ..Default::default()
    };

    let msg = execute_dual_chat_turn(&engine, &ks, params)
        .await
        .expect("execute_dual_chat_turn succeeded");
    assert!(!msg.content.trim().is_empty());
    assert!(
        !msg.content.contains("**AI Error"),
        "unexpected AI error bubble: {}",
        msg.content
    );
    let stored =
        channels_repo::list_chat_messages(&engine.pool, "channel", "ch_live_stream", "default")
            .await
            .unwrap();
    assert_eq!(stored.len(), 2);
}

#[tokio::test]
#[ignore = "opt-in live local BYO-LLM E2E test"]
async fn live_e2e_hermes_proxy_structured_json_triage() {
    let Some(cfg) = load_live_config() else {
        return;
    };

    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("live_triage.db"))
        .await
        .unwrap();

    let alert = AlertQueueItem {
        id: "splunk_live_e2e_1".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SplunkEs,
        external_id: "es-notable-live-e2e-1".into(),
        title: "Repeated Outbound Beaconing to Synthetic C2 IP".into(),
        severity: "high".into(),
        status: "new".into(),
        status_label: "New".into(),
        disposition: "undetermined".into(),
        tenant_id: "tenant-lab".into(),
        entities: vec!["198.51.100.42".into(), "host-lab.example.test".into()],
        summary: "Synthetic Splunk ES notable: host-lab.example.test initiated periodic HTTPS beacons to 198.51.100.42 every 60 seconds with anomalous user-agent.".into(),
        ..AlertQueueItem::default()
    };
    queue_repo::upsert_queue_item(&engine.pool, &alert)
        .await
        .unwrap();

    // 1. Direct `response_format: {"type": "json_object"}` check against the proxy.
    let json_req = LlmStreamRequest {
        provider: "openai".into(),
        base_url: cfg.base_url.clone(),
        api_key: cfg.api_key().to_string(),
        model: cfg.model.clone(),
        system_prompt:
            "Return ONLY a JSON object with keys {\"ok\": true, \"ioc\": \"198.51.100.42\"}.".into(),
        user_prompt: "Produce the synthetic JSON status object now.".into(),
        reasoning_effort: cfg.reasoning_effort.clone(),
        response_format: Some(serde_json::json!({ "type": "json_object" })),
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
        tools: Vec::new(),
    };
    let (jtx, mut jrx) = mpsc::unbounded_channel();
    stream_llm_completion(&json_req, jtx)
        .await
        .expect("json_object stream_llm_completion succeeded");
    let mut raw_json = String::new();
    while let Ok(delta) = jrx.try_recv() {
        if let StreamDelta::Token(tok) = delta {
            raw_json.push_str(&tok);
        }
    }
    let parsed_json: serde_json::Value =
        serde_json::from_str(raw_json.trim()).expect("proxy returned strict valid JSON object");
    assert!(
        parsed_json.is_object(),
        "expected JSON object from json_object mode, got: {parsed_json}"
    );

    // 2. Full `run_alert_triage` end-to-end check proving live LLM output (not deterministic fallback).
    let baseline = analyze_alert_deterministic(&alert, &[], &[]);
    let llm_cfg = TriageLlmConfig {
        settings: cfg.to_connector_settings(),
        secrets: cfg.to_secrets_map(),
    };
    let triaged = run_alert_triage(
        &engine,
        &llm_cfg,
        &AIPolicyConfig::default(),
        &alert.id,
        true,
    )
    .await
    .expect("run_alert_triage succeeded");

    let assessment = triaged
        .ai_triage
        .expect("expected persisted AiTriageAssessment");
    assert_eq!(assessment.status, "ready");
    assert!(
        !assessment.executive_summary.trim().is_empty(),
        "expected non-empty executive_summary"
    );
    assert_ne!(
        assessment.executive_summary.trim(),
        baseline.executive_summary.trim(),
        "run_alert_triage fell back to deterministic baseline instead of live LLM triage JSON"
    );
    assert!(
        !assessment.draft_closeout_note.trim().is_empty(),
        "expected non-empty draft_closeout_note"
    );
    assert!(
        matches!(
            assessment.verdict.as_str(),
            "true_positive" | "false_positive" | "benign_positive" | "suspicious" | "inconclusive"
        ),
        "unexpected verdict: {}",
        assessment.verdict
    );
}

#[tokio::test]
#[ignore = "opt-in live local BYO-LLM E2E test"]
async fn live_e2e_hermes_proxy_native_readonly_tool_call() {
    let Some(cfg) = load_live_config() else {
        return;
    };

    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("live_tool_call.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();

    channels_repo::upsert_channel(
        &engine.pool,
        &synthetic_hunt_channel("ch_live_tools", "live-tools-e2e"),
    )
    .await
    .unwrap();
    knowledge_repo::upsert_learning(
        &engine.pool,
        &SocLearningEntry {
            id: "learn_lab_scanner_10".into(),
            tenant_id: "tenant-lab".into(),
            tenant_field: "tenant".into(),
            tenant_scope: "tenant".into(),
            category: "scanner".into(),
            title: "Authorized Synthetic Lab Scanner 198.51.100.10".into(),
            lesson: "198.51.100.10 (scanner.example.test) is the authorized synthetic lab vulnerability scanner running Sundays at 02:00 UTC.".into(),
            status: "approved".into(),
            source: "analyst".into(),
            tags: vec!["scanner".into(), "synthetic-e2e".into()],
            created_at: Utc::now(),
            ..SocLearningEntry::default()
        },
    )
    .await
    .unwrap();

    let tool_cfg = ChatToolConfig {
        tools_enabled: true,
        mode: "custom".into(),
        enabled_tools: vec!["local_search_soc_knowledge".into()],
        disabled_tools: vec![],
    };
    let params = ChatTurnParams {
        scope_type: "channel".into(),
        scope_id: "ch_live_tools".into(),
        sub_id: "default".into(),
        analyst: "alice".into(),
        tenant_id: "tenant-lab".into(),
        prompt: "You MUST invoke the `local_search_soc_knowledge` function with `{\"query\": \"198.51.100.10\"}` before answering, then summarize the synthetic knowledge entry returned for 198.51.100.10.".into(),
        persona_system_prompt: "You are a SOC analyst. Always call the attached `local_search_soc_knowledge` tool when asked to check local SOC knowledge.".into(),
        settings: cfg.to_connector_settings(),
        secrets: cfg.to_secrets_map(),
        policy: AIPolicyConfig::default(),
        sigma_profile: SigmaConversionProfile::default(),
        provider_override: None,
        model_override: None,
        reasoning_effort: cfg.reasoning_effort.clone(),
        enable_tools: true,
        ..Default::default()
    };

    let msg = execute_dual_chat_turn_with_tools(&engine, &ks, params, Some(tool_cfg))
        .await
        .expect("execute_dual_chat_turn_with_tools succeeded");

    assert!(!msg.content.trim().is_empty());
    assert!(
        !msg.content.contains("**AI Error"),
        "unexpected AI error bubble: {}",
        msg.content
    );
    assert!(
        msg.tool_calls
            .iter()
            .any(|t| t.tool_name == "local_search_soc_knowledge" && t.status == "ok"),
        "expected ToolTrace for local_search_soc_knowledge (status=ok), got: {:?}",
        msg.tool_calls
    );

    let audit_logs = audit_repo::list_audit_logs(&engine.pool, 50).await.unwrap();
    assert!(
        audit_logs.iter().any(|l| {
            l.action == "ai_tool_call"
                && l.target.ends_with(":local_search_soc_knowledge")
                && l.status == "ok"
        }),
        "expected forensic ai_tool_call audit log entry, got: {audit_logs:?}"
    );
}
