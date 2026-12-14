use chrono::Utc;
use serde_json::json;
use soclens_ai::orchestrator::{
    execute_dual_chat_turn, resolve_effective_llm_request_with_tools, ChatTurnParams,
    KillSwitchController,
};
use soclens_ai::provider_helpers::{extract_provider_error, parse_gemini_response};
use soclens_ai::tool_exec::{build_native_tool_declarations, execute_native_tool};
use soclens_core::{
    AIPolicyConfig, Channel, ChannelKind, ChatToolConfig, ConnectorSettings, ShareScope,
    SocLearningEntry,
};
use soclens_sigma::SigmaConversionProfile;
use soclens_storage::{channels_repo, knowledge_repo, StorageEngine};
use std::collections::HashMap;
use tempfile::TempDir;

fn base_turn_params(prompt: &str) -> ChatTurnParams {
    ChatTurnParams {
        scope_type: "channel".into(),
        scope_id: "ch_test".into(),
        sub_id: "default".into(),
        analyst: "alice".into(),
        tenant_id: "tenant-alpha".into(),
        prompt: prompt.into(),
        persona_system_prompt: "You are a SOC analyst.".into(),
        settings: ConnectorSettings {
            llm_provider: "gemini".into(),
            llm_model: "gemini-3.6-flash".into(),
            ..Default::default()
        },
        secrets: HashMap::new(),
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
fn extract_provider_error_parses_json_and_redacts_secrets() {
    let synthetic_key = format!("{}{}", "AIza", "SyTestFakeKeyValue1234567890123456789");
    let body = json!({
        "error": {
            "code": 400,
            "message": format!("API key not valid: {synthetic_key}"),
            "status": "INVALID_ARGUMENT"
        }
    })
    .to_string();
    let msg = extract_provider_error(reqwest::StatusCode::BAD_REQUEST, &body);
    assert!(msg.starts_with("HTTP 400: INVALID_ARGUMENT: API key not valid:"));
    assert!(!msg.contains(&synthetic_key));
    assert!(msg.contains("[REDACTED_GEMINI_KEY]"));

    let plain = extract_provider_error(
        reqwest::StatusCode::TOO_MANY_REQUESTS,
        "rate limit exceeded",
    );
    assert_eq!(plain, "HTTP 429: rate limit exceeded");
}

#[test]
fn parse_gemini_response_catches_malformed_function_call_blocks_and_tools() {
    let malformed = json!({
        "candidates": [{
            "finishReason": "MALFORMED_FUNCTION_CALL",
            "content": { "parts": [{ "text": "" }] }
        }]
    });
    let err = parse_gemini_response(&malformed).unwrap_err().to_string();
    assert!(err.contains("MALFORMED_FUNCTION_CALL"));

    let blocked = json!({
        "promptFeedback": {
            "blockReason": "SAFETY",
            "blockReasonMessage": "Blocked by safety policy"
        }
    });
    let err_blk = parse_gemini_response(&blocked).unwrap_err().to_string();
    assert!(err_blk.contains("SAFETY"));

    let fc_resp = json!({
        "candidates": [{
            "finishReason": "STOP",
            "content": {
                "role": "model",
                "parts": [
                    { "thought": true, "text": "Need to enrich 1.1.1.1" },
                    { "functionCall": { "name": "osint_lookup_ioc", "args": { "indicator": "1.1.1.1" } } }
                ]
            }
        }]
    });
    let parsed = parse_gemini_response(&fc_resp).unwrap();
    assert_eq!(parsed.thinking, vec!["Need to enrich 1.1.1.1"]);
    assert_eq!(parsed.function_calls.len(), 1);
    assert_eq!(parsed.function_calls[0].name, "osint_lookup_ioc");
    assert!(parsed.raw_model_content.is_some());
}

#[tokio::test]
async fn native_tool_gating_and_tenant_isolation_enforced() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("tool_exec.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();

    knowledge_repo::upsert_learning(
        &engine.pool,
        &SocLearningEntry {
            id: "l_alpha".into(),
            tenant_id: "tenant-alpha".into(),
            tenant_field: "tenant_code".into(),
            tenant_scope: "tenant".into(),
            category: "benign".into(),
            title: "Alpha Scanner".into(),
            lesson: "198.51.100.10 is Alpha scanner".into(),
            status: "approved".into(),
            source: "analyst".into(),
            tags: vec![],
            created_at: Utc::now(),
            ..SocLearningEntry::default()
        },
    )
    .await
    .unwrap();
    knowledge_repo::upsert_learning(
        &engine.pool,
        &SocLearningEntry {
            id: "l_beta".into(),
            tenant_id: "tenant-beta".into(),
            tenant_field: "tenant_code".into(),
            tenant_scope: "tenant".into(),
            category: "benign".into(),
            title: "Beta Secret".into(),
            lesson: "203.0.113.99 is Beta scanner".into(),
            status: "approved".into(),
            source: "analyst".into(),
            tags: vec![],
            created_at: Utc::now(),
            ..SocLearningEntry::default()
        },
    )
    .await
    .unwrap();

    let mut params = base_turn_params("search knowledge");
    let ask_cfg = ChatToolConfig {
        tools_enabled: false,
        ..Default::default()
    };
    assert!(build_native_tool_declarations(&params, &ask_cfg).is_empty());

    let custom_cfg = ChatToolConfig {
        tools_enabled: true,
        mode: "custom".into(),
        enabled_tools: vec!["local_search_soc_knowledge".into()],
        disabled_tools: vec![],
    };
    let decls = build_native_tool_declarations(&params, &custom_cfg);
    assert_eq!(decls.len(), 1);
    assert_eq!(decls[0]["name"], "local_search_soc_knowledge");

    let req = resolve_effective_llm_request_with_tools(&params, &custom_cfg);
    assert_eq!(req.tools.len(), 1);

    let out = execute_native_tool(
        &engine,
        &ks,
        &params,
        &custom_cfg,
        "local_search_soc_knowledge",
        &json!({ "query": "" }),
    )
    .await;
    assert_eq!(out.status, "ok");
    let serialized = out.result_json.to_string();
    assert!(serialized.contains("Alpha Scanner"));
    assert!(!serialized.contains("Beta Secret"));

    params.enable_tools = false;
    let blocked = execute_native_tool(
        &engine,
        &ks,
        &params,
        &custom_cfg,
        "local_search_soc_knowledge",
        &json!({ "query": "" }),
    )
    .await;
    assert_eq!(blocked.status, "blocked");
}

#[tokio::test]
async fn failed_provider_turn_persists_non_empty_ai_error_bubble() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("err_bubble.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();

    let now = Utc::now();
    channels_repo::upsert_channel(
        &engine.pool,
        &Channel {
            id: "ch_err".into(),
            workspace_id: "ws_default".into(),
            slug: "err-test".into(),
            name: "err-test".into(),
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
            topic: String::new(),
            persona_id: None,
            unread_count: 0,
            created_at: now,
            updated_at: now,
        },
    )
    .await
    .unwrap();

    let mut params = base_turn_params("research 1.1.1.1");
    params.scope_id = "ch_err".into();
    // Point to an unused local port so the request fails deterministically offline
    params.settings.llm_base_url = "http://127.0.0.1:9".into();
    let synthetic_key = format!("{}{}", "AIza", "SyTestFakeKeyValue1234567890123456789");
    params
        .secrets
        .insert("gemini_api_key".into(), synthetic_key.clone());

    let msg = execute_dual_chat_turn(&engine, &ks, params).await.unwrap();
    assert!(!msg.content.trim().is_empty());
    assert!(msg
        .content
        .starts_with("**AI Error (gemini / gemini-3.6-flash):**"));
    assert!(!msg.content.contains(&synthetic_key));
}
