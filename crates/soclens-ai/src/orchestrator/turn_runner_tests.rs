use super::*;
use crate::orchestrator::resolve_effective_llm_request;
use crate::swarm::{run_swarm_mission, SwarmRunConfig};
use soclens_core::{AIPolicyConfig, ConnectorSettings};
use soclens_sigma::SigmaConversionProfile;
use std::collections::HashMap;
use std::path::PathBuf;

#[tokio::test]
async fn run_inner_turn_persists_run_id_on_live_state_and_cross_provider_override() {
    let dir = std::env::temp_dir().join(format!("soclens_orch_{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.join("orch_unit.db"))
        .await
        .unwrap();
    let params = ChatTurnParams {
        scope_type: "channel".into(),
        scope_id: "ch_general_hunt".into(),
        sub_id: "default".into(),
        analyst: "alice".into(),
        tenant_id: "global".into(),
        prompt: "/sigma".into(),
        persona_system_prompt: String::new(),
        settings: ConnectorSettings {
            llm_provider: "openai".into(),
            llm_model: "gpt-4o".into(),
            llm_base_url: "https://openai.example.com/v1".into(),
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
        ..Default::default()
    };
    let req = resolve_effective_llm_request(&params);
    assert_eq!(req.provider, "gemini");
    assert!(req.model.is_empty());
    assert!(req.base_url.is_empty());
    assert_eq!(req.api_key, "demo-gemini");

    let mut live = LiveChatState {
        scope_type: params.scope_type.clone(),
        scope_id: params.scope_id.clone(),
        sub_id: params.sub_id.clone(),
        kind: "stream".into(),
        status: "running".into(),
        analyst: params.analyst.clone(),
        question: params.prompt.clone(),
        thinking: vec![],
        content: String::new(),
        tool_events: vec![],
        run_id: Some("run_live_42".into()),
        updated_at: Utc::now(),
    };
    let cancel = CancellationToken::new();
    let ks = KillSwitchController::default();
    let default_cfg = ChatToolConfig::default();
    let msg = run_inner_turn(
        &engine,
        &params,
        &default_cfg,
        &params.prompt,
        None,
        &mut live,
        &cancel,
        &ks,
        None,
    )
    .await
    .unwrap();
    assert!(msg.sigma_card.is_some());
    let rows =
        presence_repo::list_live_chat_states(&engine.pool, "channel", "ch_general_hunt", "default")
            .await
            .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].run_id.as_deref(), Some("run_live_42"));

    // GuardRejection writes a redacted ai_tool_call forensic audit entry; ToolTrace does not double-log.
    let secret = ["sk-proj-", "GuardAuditCanarySecret123456"].concat();
    let mut traces = Vec::new();
    let mut findings = Vec::new();
    let mut card = None;
    apply_stream_delta_audit(
        &engine,
        &params,
        "tenant-alpha",
        StreamDelta::ToolTrace(soclens_core::ToolTrace {
            tool_name: "local_search_soc_knowledge".into(),
            summary: "executed tool".into(),
            status: "error".into(),
            duration_ms: 0,
        }),
        &mut live,
        &mut traces,
        &mut findings,
        &mut card,
        None,
    )
    .await;
    let logs_after_exec = audit_repo::list_audit_logs(&engine.pool, 20).await.unwrap();
    assert!(
        !logs_after_exec.iter().any(|l| l.action == "ai_tool_call"),
        "StreamDelta::ToolTrace must not double-log ai_tool_call"
    );

    apply_stream_delta_audit(
        &engine,
        &params,
        "tenant-alpha",
        StreamDelta::GuardRejection(soclens_core::ToolTrace {
            tool_name: secret.clone(),
            summary: format!("Blocked undeclared tool with {secret}"),
            status: "blocked".into(),
            duration_ms: 0,
        }),
        &mut live,
        &mut traces,
        &mut findings,
        &mut card,
        None,
    )
    .await;
    let logs_after_guard = audit_repo::list_audit_logs(&engine.pool, 20).await.unwrap();
    let guard_logs: Vec<_> = logs_after_guard
        .iter()
        .filter(|l| l.action == "ai_tool_call")
        .collect();
    assert_eq!(guard_logs.len(), 1);
    assert_eq!(guard_logs[0].status, "blocked");
    assert!(!guard_logs[0].target.contains(&secret));
    assert!(!guard_logs[0].detail.contains(&secret));
    assert!(traces.iter().all(|t| !t.tool_name.contains(&secret)));

    let _ = std::fs::remove_dir_all(PathBuf::from(&dir));
}

#[tokio::test]
async fn execute_dual_chat_turn_with_stream_emits_deltas_for_channel_and_queue() {
    use std::sync::{Arc, Mutex};
    let dir = std::env::temp_dir().join(format!("soclens_stream_{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.join("stream.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();

    for scope in ["channel", "queue"] {
        let scope_id = if scope == "queue" {
            let item = soclens_core::AlertQueueItem {
                id: "alert_stream_1".into(),
                source: soclens_core::AlertSource::SplunkEs,
                external_id: "EXT-1".into(),
                title: "Test".into(),
                severity: "high".into(),
                status: "new".into(),
                tenant_id: "default".into(),
                ..Default::default()
            };
            queue_repo::upsert_queue_item(&engine.pool, &item)
                .await
                .unwrap();
            "alert_stream_1"
        } else {
            "ch_general_hunt"
        };
        let events: Arc<Mutex<Vec<StreamDelta>>> = Arc::new(Mutex::new(Vec::new()));
        let events_ref = events.clone();
        let cb: StreamDeltaCallback = Arc::new(move |d| {
            events_ref.lock().unwrap().push(d);
        });
        let params = ChatTurnParams {
            scope_type: scope.into(),
            scope_id: scope_id.into(),
            sub_id: "default".into(),
            analyst: "alice".into(),
            tenant_id: "default".into(),
            prompt: "Check 8.8.8.8".into(),
            persona_system_prompt: String::new(),
            settings: ConnectorSettings::default(),
            secrets: HashMap::new(),
            policy: AIPolicyConfig::default(),
            sigma_profile: SigmaConversionProfile::default(),
            provider_override: None,
            model_override: None,
            reasoning_effort: None,
            enable_tools: true,
            ..Default::default()
        };
        let msg = crate::orchestrator::execute_dual_chat_turn_with_stream(
            &engine,
            &ks,
            params,
            None,
            Some(cb),
        )
        .await
        .unwrap();
        assert!(!msg.content.is_empty());
        let captured = events.lock().unwrap();
        assert!(
            captured
                .iter()
                .any(|e| matches!(e, StreamDelta::Thinking(_))),
            "expected Thinking delta for {scope}"
        );
        assert!(
            captured.iter().any(|e| matches!(e, StreamDelta::Token(_))),
            "expected Token delta for {scope}"
        );
    }
    let _ = std::fs::remove_dir_all(PathBuf::from(&dir));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_token_blocks_stage1_stage2_skills_and_swarm_without_http_egress() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_string("data: [DONE]\n\n"))
        .mount(&server)
        .await;

    let dir = std::env::temp_dir().join(format!("soclens_tr_cancel_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.join("soclens.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    let tok = CancellationToken::new();
    tok.cancel();

    let mut settings = ConnectorSettings {
        llm_provider: "ollama".into(),
        llm_base_url: format!("{}/v1", server.uri()),
        llm_model: "deepseek-r1".into(),
        ..Default::default()
    };
    settings
        .custom_fields
        .insert("llm_chat_tool_model".into(), "llama3.2".into());

    for prompt in [
        "Triage host 198.51.100.42",
        "/learn Scanner runs 02:00 UTC",
        "/ioc 198.51.100.42",
        "/compact",
    ] {
        let params = ChatTurnParams {
            scope_type: "channel".into(),
            scope_id: "ch_general_hunt".into(),
            sub_id: "default".into(),
            analyst: "alice".into(),
            tenant_id: "default".into(),
            prompt: prompt.into(),
            settings: settings.clone(),
            enable_tools: true,
            ..Default::default()
        };
        let mut live = LiveChatState {
            scope_type: "channel".into(),
            scope_id: "ch_general_hunt".into(),
            sub_id: "default".into(),
            kind: "stream".into(),
            status: "running".into(),
            analyst: "alice".into(),
            question: prompt.into(),
            thinking: vec![],
            content: String::new(),
            tool_events: vec![],
            run_id: Some("run_cancelled_test".into()),
            updated_at: Utc::now(),
        };
        let res = run_inner_turn(
            &engine,
            &params,
            &ChatToolConfig::default(),
            prompt,
            None,
            &mut live,
            &tok,
            &ks,
            None,
        )
        .await;
        assert!(
            matches!(res, Err(AiError::Cancelled)),
            "expected Cancelled for `{prompt}`, got: {res:?}"
        );
    }

    let swarm_cfg = SwarmRunConfig {
        mission_id: "swarm_cancelled_test".into(),
        workspace_id: "ws_default".into(),
        tenant_id: "default".into(),
        scope_type: "channel".into(),
        scope_id: "ch_general_hunt".into(),
        sub_id: "default".into(),
        title: "Cancelled Swarm".into(),
        objective: "Investigate host and network".into(),
        created_by: "alice".into(),
        max_concurrent_workers: 3,
        settings,
        ..Default::default()
    };
    let plan_res = crate::swarm::plan_swarm_conversation(
        &engine,
        &ks,
        &tok,
        &swarm_cfg,
        "channel",
        "ch_general_hunt",
        &[],
        None,
    )
    .await;
    assert!(matches!(plan_res, Err(AiError::Cancelled)));

    let swarm_res = run_swarm_mission(&engine, &ks, &tok, swarm_cfg.clone(), None).await;
    assert!(matches!(swarm_res, Err(AiError::Cancelled)));

    assert_eq!(
        server.received_requests().await.unwrap_or_default().len(),
        0
    );

    // Cross-alert triage thread auto-rename protection: scope_id="alert_b" must NEVER rename alert_a's thread.
    let thr_a = soclens_core::AlertTriageThread {
        id: "thr_alert_a_custom".into(),
        alert_id: "alert_a".into(),
        title: "New Triage".into(),
        created_by: "alice".into(),
        created_at: Utc::now(),
        auto_named: false,
        title_locked: false,
        tool_config: ChatToolConfig::default(),
    };
    queue_repo::create_triage_thread(&engine.pool, &thr_a)
        .await
        .unwrap();
    maybe_auto_name_chat(
        &engine,
        &ChatTurnParams {
            scope_type: "queue".into(),
            scope_id: "alert_b".into(),
            sub_id: thr_a.id.clone(),
            analyst: "alice".into(),
            ..Default::default()
        },
        "Investigate alert B indicator 198.51.100.99",
    )
    .await;
    let reloaded_thr = queue_repo::get_triage_thread(&engine.pool, &thr_a.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        reloaded_thr.title, "New Triage",
        "maybe_auto_name_chat must refuse to rename a triage thread belonging to a different alert"
    );

    // Mid-flight multi-worker cancellation: first turn emits a tool call after 60ms; cancelling at 20ms
    // MUST abort the inner `tokio::spawn` (`InnerWorkerAbort`) so zero follow-up tool-loop requests occur.
    server.reset().await;
    let hit_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hit_count_c = std::sync::Arc::clone(&hit_count);
    let follow_ups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let follow_ups_c = std::sync::Arc::clone(&follow_ups);
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(move |req: &wiremock::Request| {
            let body_str = String::from_utf8_lossy(&req.body);
            if body_str.contains("\"role\":\"tool\"") {
                follow_ups_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            hit_count_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(60))
                .set_body_string(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"local_search_soc_knowledge\",\"arguments\":\"{\\\"query\\\":\\\"test\\\"}\"}}]}}]}\n\ndata: [DONE]\n\n",
                )
        })
        .mount(&server)
        .await;

    let live_tok = CancellationToken::new();
    let tok_cancel = live_tok.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        tok_cancel.cancel();
    });
    let mid_res = run_swarm_mission(&engine, &ks, &live_tok, swarm_cfg, None).await;
    assert!(matches!(mid_res, Err(AiError::Cancelled)));
    // Wait well past the 60ms response delay to verify inner tasks were truly aborted, not detached!
    tokio::time::sleep(std::time::Duration::from_millis(140)).await;
    assert_eq!(
        follow_ups.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "aborted swarm workers must never detach and continue executing follow-up tool-loop HTTP requests"
    );

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn swarm_wave2_pivot_and_worker_cancellation_aborts_cleanly() {
    use soclens_storage::swarm_repo;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    let dir = std::env::temp_dir().join(format!("soclens_w2_cancel_{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.join("w2_cancel.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    let server = MockServer::start().await;

    // (a) Cancel mid-Wave-2 @coordinator pivot: must abort immediately with zero `pivot_plan` rows
    // and zero Wave 2 worker requests.
    let pivot_started = Arc::new(tokio::sync::Notify::new());
    let pivot_started_c = Arc::clone(&pivot_started);
    let w2_hits = Arc::new(AtomicUsize::new(0));
    let w2_hits_c = Arc::clone(&w2_hits);
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(move |req: &Request| {
            let body = String::from_utf8_lossy(&req.body);
            if body.contains("w2-pivot-cancel-marker") {
                w2_hits_c.fetch_add(1, Ordering::SeqCst);
                return ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string("data: {\"choices\":[{\"delta\":{\"content\":\"w2\"}}]}\n\ndata: [DONE]\n\n");
            }
            if body.contains("Evaluate Wave 1 findings and decide if a targeted Wave 2") {
                pivot_started_c.notify_one();
                let payload = r#"{"needs_pivot":true,"rationale":"pivot","followups":[{"role":"edr_forensics","instruction":"w2-pivot-cancel-marker-1"},{"role":"siem_hunter","instruction":"w2-pivot-cancel-marker-2"}]}"#;
                let escaped = serde_json::to_string(payload).unwrap();
                return ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_delay(Duration::from_millis(250))
                    .set_body_string(format!("data: {{\"choices\":[{{\"delta\":{{\"content\":{escaped}}}}}]}}\n\ndata: [DONE]\n\n"));
            }
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string("data: {\"choices\":[{\"delta\":{\"content\":\"Wave 1 observed 198.51.100.55\"}}]}\n\ndata: [DONE]\n\n")
        })
        .mount(&server)
        .await;

    let base_cfg = SwarmRunConfig {
        mission_id: "swarm_w2_pivot_cancel".into(),
        workspace_id: "ws_default".into(),
        tenant_id: "tenant-w2".into(),
        scope_type: "channel".into(),
        scope_id: "ch_general_hunt".into(),
        sub_id: "default".into(),
        title: "Wave 2 Pivot Cancel".into(),
        objective: "Investigate suspicious lateral movement on 198.51.100.55".into(),
        created_by: "alice".into(),
        max_waves: 2,
        max_concurrent_workers: 2,
        settings: ConnectorSettings {
            llm_provider: "openai".into(),
            llm_base_url: format!("{}/v1", server.uri()),
            llm_model: "gemma-4-26B".into(),
            ..Default::default()
        },
        ..Default::default()
    };

    let tok_a = CancellationToken::new();
    let tok_a_c = tok_a.clone();
    let cancel_ts = Arc::new(std::sync::Mutex::new(None::<Instant>));
    let cancel_ts_c = Arc::clone(&cancel_ts);
    tokio::spawn(async move {
        pivot_started.notified().await;
        tokio::time::sleep(Duration::from_millis(15)).await;
        *cancel_ts_c.lock().unwrap() = Some(Instant::now());
        tok_a_c.cancel();
    });
    let res_a = run_swarm_mission(&engine, &ks, &tok_a, base_cfg.clone(), None).await;
    assert!(matches!(res_a, Err(AiError::Cancelled)), "got: {res_a:?}");
    let after_cancel_a = cancel_ts
        .lock()
        .unwrap()
        .expect("pivot cancel fired")
        .elapsed();
    assert!(
        after_cancel_a < Duration::from_millis(150),
        "Wave 2 pivot cancel took {after_cancel_a:?} (expected < 150ms)"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        w2_hits.load(Ordering::SeqCst),
        0,
        "no Wave 2 workers may launch after pivot cancel"
    );
    let events_a =
        swarm_repo::list_board_events(&engine.pool, "swarm_w2_pivot_cancel", "tenant-w2", 50)
            .await
            .unwrap();
    assert!(
        !events_a.iter().any(|e| e.event_kind == "pivot_plan"),
        "cancelled pivot must persist zero pivot_plan board events"
    );

    // (b) Cancel mid-Wave-2 multi-worker tool loop: both Wave 2 workers emit a delayed tool call;
    // cancelling mid-flight MUST abort all Wave 2 `JoinHandle`s via `WorkerHandlesGuard` with zero
    // follow-up `"role":"tool"` requests.
    server.reset().await;
    let w2_started = Arc::new(tokio::sync::Notify::new());
    let w2_started_c = Arc::clone(&w2_started);
    let follow_ups = Arc::new(AtomicUsize::new(0));
    let follow_ups_c = Arc::clone(&follow_ups);
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(move |req: &Request| {
            let body = String::from_utf8_lossy(&req.body);
            if body.contains("\"role\":\"tool\"") {
                follow_ups_c.fetch_add(1, Ordering::SeqCst);
            }
            if body.contains("w2-loop-cancel-marker") {
                w2_started_c.notify_one();
                return ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_delay(Duration::from_millis(180))
                    .set_body_string(
                        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_w2\",\"type\":\"function\",\"function\":{\"name\":\"local_search_soc_knowledge\",\"arguments\":\"{\\\"query\\\":\\\"test\\\"}\"}}]}}]}\n\ndata: [DONE]\n\n",
                    );
            }
            if body.contains("Evaluate Wave 1 findings and decide if a targeted Wave 2") {
                let payload = r#"{"needs_pivot":true,"rationale":"pivot","followups":[{"role":"edr_forensics","instruction":"w2-loop-cancel-marker-1"},{"role":"siem_hunter","instruction":"w2-loop-cancel-marker-2"}]}"#;
                let escaped = serde_json::to_string(payload).unwrap();
                return ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(format!("data: {{\"choices\":[{{\"delta\":{{\"content\":{escaped}}}}}]}}\n\ndata: [DONE]\n\n"));
            }
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string("data: {\"choices\":[{\"delta\":{\"content\":\"Wave 1 observed 198.51.100.55\"}}]}\n\ndata: [DONE]\n\n")
        })
        .mount(&server)
        .await;

    let mut cfg_b = base_cfg;
    cfg_b.mission_id = "swarm_w2_loop_cancel".into();
    let tok_b = CancellationToken::new();
    let tok_b_c = tok_b.clone();
    let cancel_ts_b = Arc::new(std::sync::Mutex::new(None::<Instant>));
    let cancel_ts_bc = Arc::clone(&cancel_ts_b);
    tokio::spawn(async move {
        w2_started.notified().await;
        tokio::time::sleep(Duration::from_millis(15)).await;
        *cancel_ts_bc.lock().unwrap() = Some(Instant::now());
        tok_b_c.cancel();
    });
    let res_b = run_swarm_mission(&engine, &ks, &tok_b, cfg_b, None).await;
    assert!(matches!(res_b, Err(AiError::Cancelled)), "got: {res_b:?}");
    let after_cancel_b = cancel_ts_b
        .lock()
        .unwrap()
        .expect("w2 cancel fired")
        .elapsed();
    assert!(
        after_cancel_b < Duration::from_millis(150),
        "Wave 2 worker cancel took {after_cancel_b:?} (expected < 150ms)"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        follow_ups.load(Ordering::SeqCst),
        0,
        "aborted Wave 2 swarm workers must never detach and issue follow-up tool-loop HTTP requests"
    );

    let _ = std::fs::remove_dir_all(dir);
}
