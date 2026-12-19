use crate::commands::rbac::CallerRole;
use crate::commands::swarm::{
    plan_swarm_mission_with_sub_id_inner, start_swarm_mission_with_sub_id_inner,
};
use crate::commands::test_support::{set_analyst, set_role, TestWorkspace};
use soclens_core::{AlertQueueItem, AlertSource, SwarmPlanMessage};
use soclens_storage::queue_repo;

#[tokio::test]
async fn queue_scoped_swarm_ipc_binds_tenant_and_validates_scope_and_sub_id() {
    let ws = TestWorkspace::new("swarm_queue_scope_rbac");
    let state = ws.state().await;
    set_role(&state, CallerRole::Tier2Analyst);
    set_analyst(&state, "tier2.scope");

    let alert_alpha = AlertQueueItem {
        id: "alert_alpha_1".into(),
        tenant_id: "tenant-alpha".into(),
        source: AlertSource::SplunkEs,
        external_id: "ext-a1".into(),
        title: "Alpha alert".into(),
        severity: "high".into(),
        status: "new".into(),
        ..Default::default()
    };
    let alert_beta = AlertQueueItem {
        id: "alert_beta_1".into(),
        tenant_id: "tenant-beta".into(),
        external_id: "ext-b1".into(),
        title: "Beta alert".into(),
        ..alert_alpha.clone()
    };
    queue_repo::upsert_queue_item(&state.pool(), &alert_alpha)
        .await
        .unwrap();
    queue_repo::upsert_queue_item(&state.pool(), &alert_beta)
        .await
        .unwrap();
    let thr_beta = soclens_core::AlertTriageThread {
        id: "thr_alert_beta_1_extra".into(),
        alert_id: "alert_beta_1".into(),
        title: "Beta thread".into(),
        created_by: "tier2.scope".into(),
        created_at: chrono::Utc::now(),
        auto_named: false,
        title_locked: false,
        tool_config: soclens_core::ChatToolConfig::default(),
    };
    queue_repo::create_triage_thread(&state.pool(), &thr_beta)
        .await
        .unwrap();

    // 1. Missing queue alert fails closed on both plan and start.
    let err_missing_plan = plan_swarm_mission_with_sub_id_inner(
        &state,
        "ws_default".into(),
        "tenant-alpha".into(),
        "queue".into(),
        "nonexistent_alert".into(),
        None,
        vec![SwarmPlanMessage {
            role: "user".into(),
            content: "Investigate".into(),
        }],
        None,
    )
    .await
    .unwrap_err();
    assert!(err_missing_plan.contains("not found"));

    let err_missing_start = start_swarm_mission_with_sub_id_inner(
        &state,
        "ws_default".into(),
        "queue".into(),
        "nonexistent_alert".into(),
        None,
        "tenant-alpha".into(),
        "Investigate".into(),
        Some(1),
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(err_missing_start.contains("not found"));

    // 2. Invalid scope_type and empty workspace_id fail closed.
    let err_scope = start_swarm_mission_with_sub_id_inner(
        &state,
        "ws_default".into(),
        "tenant_other".into(),
        "alert_alpha_1".into(),
        None,
        "tenant-alpha".into(),
        "Investigate".into(),
        Some(1),
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(err_scope.contains("Unsupported Swarm scope_type"));

    let err_empty_ws = start_swarm_mission_with_sub_id_inner(
        &state,
        "   ".into(),
        "queue".into(),
        "alert_alpha_1".into(),
        None,
        "tenant-alpha".into(),
        "Investigate".into(),
        Some(1),
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(err_empty_ws.contains("required"));

    // 3. Foreign sub_id belonging to alert_beta_1 fails closed when targeting alert_alpha_1.
    let err_foreign_sub = plan_swarm_mission_with_sub_id_inner(
        &state,
        "ws_default".into(),
        "tenant-alpha".into(),
        "queue".into(),
        "alert_alpha_1".into(),
        Some(thr_beta.id.clone()),
        vec![SwarmPlanMessage {
            role: "user".into(),
            content: "Investigate".into(),
        }],
        None,
    )
    .await
    .unwrap_err();
    assert!(err_foreign_sub.contains("does not belong"));

    // 4. Caller passing mismatched tenant_id="tenant-beta" for alert_alpha_1 is forced to "tenant-alpha".
    let draft = plan_swarm_mission_with_sub_id_inner(
        &state,
        "ws_default".into(),
        "tenant-beta".into(),
        "queue".into(),
        "alert_alpha_1".into(),
        None,
        vec![SwarmPlanMessage {
            role: "user".into(),
            content: "Investigate".into(),
        }],
        None,
    )
    .await
    .unwrap();
    assert!(!draft.summary.is_empty());

    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/v1/models"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"data":[{"id":"gpt-4o"}]})),
        )
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/v1/chat/completions"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string("data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"done\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"),
        )
        .mount(&server)
        .await;

    // Verify start_swarm_mission_with_sub_id_inner also binds mission.tenant_id to "tenant-alpha".
    state
        .update_snapshot(|snap| {
            snap.settings.llm_provider = "openai".into();
            snap.settings.llm_base_url = format!("{}/v1", server.uri());
            snap.settings.llm_model = "gpt-4o".into();
            snap.secrets
                .insert("openai_api_key".into(), "test-key".to_string().into());
        })
        .unwrap();
    let mission = start_swarm_mission_with_sub_id_inner(
        &state,
        "ws_default".into(),
        "queue".into(),
        "alert_alpha_1".into(),
        None,
        "tenant-beta".into(),
        "Check alert_alpha_1".into(),
        Some(1),
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(mission.tenant_id, "tenant-alpha");
    assert_eq!(mission.sub_id, "thr_alert_alpha_1_primary");

    // 5. Mixed-case scope_type "Queue" normalizes cleanly and persists summary to chat_messages.
    let mission_mixed = start_swarm_mission_with_sub_id_inner(
        &state,
        "ws_default".into(),
        "Queue".into(),
        "alert_alpha_1".into(),
        None,
        "tenant-alpha".into(),
        "Verify mixed-case Queue scope".into(),
        Some(1),
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(mission_mixed.scope_type, "queue");
    assert_eq!(mission_mixed.status, "running");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while (state.swarm_supervisor.is_mission_running(&mission.id)
        || state.swarm_supervisor.is_mission_running(&mission_mixed.id))
        && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let msgs = soclens_storage::channels_repo::list_chat_messages_for_tenant(
        &state.pool(),
        "queue",
        "alert_alpha_1",
        "thr_alert_alpha_1_primary",
        "tenant-alpha",
        20,
    )
    .await
    .unwrap();
    assert!(msgs.iter().any(|m| m.author == "SOCLens Swarm"));
}
