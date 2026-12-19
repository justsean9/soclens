use chrono::Utc;
use soclens_core::{
    SwarmBoardEvent, SwarmEscalationRequest, SwarmEvidenceItem, SwarmMission, SwarmRole,
    SwarmSchedule, SwarmWorkerState,
};
use soclens_storage::embeddings_repo::{
    bytes_to_f32_vec, delete_embedding_vector, f32_slice_to_bytes, get_embedding_vector,
    list_embedding_vectors, upsert_embedding_vector, EmbeddingVectorRecord,
};
use soclens_storage::swarm_repo::{
    append_board_event, create_escalation, get_mission, list_board_events, list_escalations,
    list_mission_workers, list_missions, list_schedules, update_escalation_status, upsert_mission,
    upsert_schedule, upsert_worker,
};
use soclens_storage::StorageEngine;
use std::path::Path;

#[tokio::test]
async fn swarm_repos_crud_tenant_isolation_and_redaction() {
    let engine = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .expect("sqlite memory");
    let now = Utc::now();

    let fake_sk = ["sk-ant-", "api03-testonly000000000000"].concat();
    let fake_ghp = ["ghp_", "000000000000000000000000000000000000"].concat();
    let fake_aws = ["AKIA", "0000000000000000"].concat();

    let mission_a = SwarmMission {
        id: "m_a".into(),
        workspace_id: "ws_1".into(),
        tenant_id: "tenant_alpha".into(),
        scope_type: "channel".into(),
        scope_id: "ch_1".into(),
        sub_id: String::new(),
        title: format!("Investigate host with token {fake_sk}"),
        objective: "Check Authorization: Bearer test-only-jwt-token-value".into(),
        status: "running".into(),
        coordinator_model: "gemma-4-31B-w4a16".into(),
        created_by: "analyst_a".into(),
        created_at: now,
        updated_at: now,
        completed_at: None,
        ..Default::default()
    };
    upsert_mission(&engine.pool, &mission_a)
        .await
        .expect("upsert mission");

    let fetched_a = get_mission(&engine.pool, "m_a", "ws_1", "tenant_alpha")
        .await
        .expect("get mission")
        .expect("mission present");
    assert!(!fetched_a.title.contains(&fake_sk));
    assert!(!fetched_a.objective.contains("test-only-jwt-token-value"));

    // Tenant isolation: tenant_beta must not see tenant_alpha's mission
    let cross_tenant = get_mission(&engine.pool, "m_a", "ws_1", "tenant_beta")
        .await
        .expect("cross-tenant query");
    assert!(cross_tenant.is_none());
    assert!(list_missions(&engine.pool, "ws_1", "tenant_beta", 10)
        .await
        .expect("list beta")
        .is_empty());

    let worker = SwarmWorkerState {
        id: "w_1".into(),
        mission_id: "m_a".into(),
        workspace_id: "ws_1".into(),
        tenant_id: "tenant_alpha".into(),
        role: SwarmRole::SiemHunter,
        name: "siem-1".into(),
        provider: None,
        model_id: "gemma-4-26B".into(),
        status: "completed".into(),
        task_summary: "Search Splunk".into(),
        output_summary: format!("Found key {fake_aws} in logs"),
        evidence: vec![SwarmEvidenceItem {
            id: "ev_1".into(),
            source: "splunk".into(),
            summary: format!("Matched token {fake_ghp}"),
            entities: vec!["win-01.example.com".into()],
            confidence: 0.9,
            observed_at: now,
            ..Default::default()
        }],
        started_at: now,
        updated_at: now,
        completed_at: Some(now),
        thinking_text: None,
        latency_ms: None,
        bisection_window: None,
        ..Default::default()
    };
    upsert_worker(&engine.pool, &worker)
        .await
        .expect("upsert worker");
    let workers_a = list_mission_workers(&engine.pool, "m_a", "tenant_alpha")
        .await
        .expect("list workers alpha");
    assert_eq!(workers_a.len(), 1);
    assert!(!workers_a[0].output_summary.contains(&fake_aws));
    assert!(!workers_a[0].evidence[0].summary.contains(&fake_ghp));
    assert!(list_mission_workers(&engine.pool, "m_a", "tenant_beta")
        .await
        .expect("list workers beta")
        .is_empty());

    let board_evt = SwarmBoardEvent {
        id: "be_1".into(),
        mission_id: "m_a".into(),
        workspace_id: "ws_1".into(),
        tenant_id: "tenant_alpha".into(),
        author: "siem-1".into(),
        role: Some(SwarmRole::SiemHunter),
        event_kind: "finding".into(),
        content: format!("Observed secret {fake_sk}"),
        evidence: vec![],
        created_at: now,
    };
    append_board_event(&engine.pool, &board_evt)
        .await
        .expect("append board event");
    let events_a = list_board_events(&engine.pool, "m_a", "tenant_alpha", 20)
        .await
        .expect("list board events");
    assert_eq!(events_a.len(), 1);
    assert!(!events_a[0].content.contains(&fake_sk));

    let sched = SwarmSchedule {
        id: "sch_1".into(),
        kind: "cron".into(),
        cron_expr: "*/15 * * * *".into(),
        timezone: "UTC".into(),
        ttl_secs: None,
        enabled: true,
        approved_by: Some("lead_analyst".into()),
        workspace_id: "ws_1".into(),
        tenant_id: "tenant_alpha".into(),
        prompt: "Run hourly check".into(),
        last_run_at: None,
        next_run_at: None,
        created_by: "analyst_a".into(),
        created_at: now,
        ..Default::default()
    };
    upsert_schedule(&engine.pool, &sched)
        .await
        .expect("upsert schedule");
    assert_eq!(
        list_schedules(&engine.pool, "ws_1", "tenant_alpha")
            .await
            .expect("list schedules")
            .len(),
        1
    );
    assert!(list_schedules(&engine.pool, "ws_1", "tenant_beta")
        .await
        .expect("list schedules beta")
        .is_empty());

    let esc = SwarmEscalationRequest {
        id: "esc_1".into(),
        workspace_id: "ws_1".into(),
        tenant_id: "tenant_alpha".into(),
        scope_type: "queue".into(),
        scope_id: "alert_1".into(),
        requested_by: "analyst_t1".into(),
        reason: "Needs Tier-2 containment".into(),
        status: "pending".into(),
        created_at: now,
    };
    create_escalation(&engine.pool, &esc)
        .await
        .expect("create escalation");
    assert!(
        !update_escalation_status(&engine.pool, "esc_1", "ws_1", "tenant_beta", "approved")
            .await
            .expect("cross-tenant escalation update")
    );
    assert!(
        update_escalation_status(&engine.pool, "esc_1", "ws_1", "tenant_alpha", "approved")
            .await
            .expect("same-tenant escalation update")
    );
    let escalations = list_escalations(&engine.pool, "ws_1", "tenant_alpha")
        .await
        .expect("list escalations");
    assert_eq!(escalations[0].status, "approved");
}

#[tokio::test]
async fn embedding_vectors_crud_and_tenant_isolation() {
    let engine = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .expect("sqlite memory");
    let now = Utc::now();
    let vec_data = vec![0.25_f32, -0.5, 1.0, 0.125];
    let rec = EmbeddingVectorRecord {
        entity_kind: "learning".into(),
        entity_id: "learn_1".into(),
        tenant_id: "tenant_alpha".into(),
        model_id: "nomic-embed-text".into(),
        content_hash: "sha256:abc123".into(),
        vector_bytes: f32_slice_to_bytes(&vec_data),
        updated_at: now,
    };
    upsert_embedding_vector(&engine.pool, &rec)
        .await
        .expect("upsert embedding");

    let fetched = get_embedding_vector(
        &engine.pool,
        "learning",
        "learn_1",
        "tenant_alpha",
        "nomic-embed-text",
    )
    .await
    .expect("get embedding")
    .expect("embedding present");
    assert_eq!(bytes_to_f32_vec(&fetched.vector_bytes), vec_data);

    // Tenant isolation
    assert!(get_embedding_vector(
        &engine.pool,
        "learning",
        "learn_1",
        "tenant_beta",
        "nomic-embed-text",
    )
    .await
    .expect("cross-tenant get")
    .is_none());
    assert!(
        list_embedding_vectors(&engine.pool, "tenant_beta", "learning", "nomic-embed-text")
            .await
            .expect("list beta")
            .is_empty()
    );

    assert!(delete_embedding_vector(
        &engine.pool,
        "learning",
        "learn_1",
        "tenant_alpha",
        "nomic-embed-text",
    )
    .await
    .expect("delete embedding"));
}
