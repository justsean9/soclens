use chrono::{Duration, Utc};
use serde_json::json;
use soclens_core::{
    SwarmArtifactRecord, SwarmBoardEvent, SwarmBudgetConfig, SwarmEscalationRequest,
    SwarmEvidenceItem, SwarmEvidenceVerdict, SwarmHypothesis, SwarmMission, SwarmRole,
    SwarmSchedule, SwarmStreamEvent, SwarmTaskNode, SwarmUsageStats, SwarmWorkerState, ToolTrace,
    MAX_SWARM_ARTIFACT_BYTES,
};
use soclens_storage::embeddings_repo::{
    bytes_to_f32_vec, delete_embedding_vector, f32_slice_to_bytes, get_embedding_vector,
    list_embedding_vectors, upsert_embedding_vector, EmbeddingVectorRecord,
};
use soclens_storage::migrations::run_migrations;
use soclens_storage::swarm_repo::{
    append_board_event, create_escalation, get_mission, list_board_events, list_escalations,
    list_mission_workers, list_missions, list_schedules, update_escalation_status, upsert_mission,
    upsert_schedule, upsert_worker,
};
use soclens_storage::swarm_v2_repo::{
    append_sequenced_event, claim_due_schedule_lease, disable_expired_watch_schedules,
    get_artifact, insert_artifact, list_artifacts, list_events_since, list_hypotheses, list_tasks,
    list_unread_steer_events, mark_orphaned_running_missions_paused, upsert_hypothesis,
    upsert_task,
};
use soclens_storage::{migrations_swarm_v2, DbPool, StorageEngine, StorageError};
use sqlx::sqlite::SqlitePoolOptions;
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

async fn seed_mission(engine: &StorageEngine, id: &str, ws: &str, tenant: &str, status: &str) {
    let now = Utc::now();
    let mission = SwarmMission {
        id: id.into(),
        workspace_id: ws.into(),
        tenant_id: tenant.into(),
        scope_type: "channel".into(),
        scope_id: "ch_hunt".into(),
        title: format!("Mission {id}"),
        objective: "Investigate host-01.example.com".into(),
        status: status.into(),
        coordinator_model: "model-coord".into(),
        created_by: "analyst_a".into(),
        created_at: now,
        updated_at: now,
        ..Default::default()
    };
    upsert_mission(&engine.pool, &mission)
        .await
        .expect("seed mission");
}

#[tokio::test]
async fn swarm_v2_extended_entities_round_trip_losslessly_and_redact_secrets() {
    let engine = StorageEngine::connect_sqlite_with_options(Path::new(":memory:"), false)
        .await
        .expect("sqlite memory");
    let now = Utc::now();
    let fake_sk = concat!("sk-ant-", "api03-roundtrip0000000000");
    let fake_ghp = concat!("ghp_", "roundtrip000000000000000000000000000");

    let mission = SwarmMission {
        id: "m_rt".into(),
        workspace_id: "ws_1".into(),
        tenant_id: "tenant-a".into(),
        scope_type: "queue".into(),
        scope_id: "alert_99".into(),
        sub_id: "thread_1".into(),
        title: "Kerberos anomaly".into(),
        objective: "Verify TGS requests for host-01.example.com".into(),
        status: "running".into(),
        coordinator_model: "model-a".into(),
        created_by: "analyst_a".into(),
        created_at: now,
        updated_at: now,
        completed_at: Some(now + Duration::seconds(45)),
        phase_index: 2,
        max_phases: 6,
        budget: SwarmBudgetConfig {
            max_phases: 6,
            max_total_tool_calls: 64,
            max_wall_clock_secs: 7_200,
            max_total_tokens: 750_000,
        },
        usage: SwarmUsageStats {
            phases_completed: 1,
            tool_calls_used: 11,
            estimated_tokens_used: 18_420,
            elapsed_secs: 92,
        },
        seed_context: json!({
            "host": "host-01.example.com",
            "src_ip": "198.51.100.12",
            "api_key": "raw-secret-value-should-redact",
            "note": format!("Saw key {fake_sk}")
        }),
        final_report_md: format!("## Summary\nHost clean; token {fake_ghp} scrubbed."),
        last_seq_id: 4,
    };
    upsert_mission(&engine.pool, &mission)
        .await
        .expect("upsert v2 mission");

    // Cross-tenant overwrite attempt with same mission ID must fail closed.
    let mut hijack_mission = mission.clone();
    hijack_mission.tenant_id = "tenant-b".into();
    hijack_mission.title = "Hijacked".into();
    assert!(matches!(
        upsert_mission(&engine.pool, &hijack_mission).await,
        Err(StorageError::Forbidden(_))
    ));

    let fetched_m = get_mission(&engine.pool, "m_rt", "ws_1", "tenant-a")
        .await
        .expect("get mission")
        .expect("mission exists");
    assert_eq!(fetched_m.title, "Kerberos anomaly");
    assert_eq!(fetched_m.phase_index, 2);
    assert_eq!(fetched_m.max_phases, 6);
    assert_eq!(fetched_m.budget, mission.budget);
    assert_eq!(fetched_m.usage, mission.usage);
    assert_eq!(fetched_m.last_seq_id, 4);
    assert_eq!(fetched_m.seed_context["host"], "host-01.example.com");
    assert_eq!(fetched_m.seed_context["src_ip"], "198.51.100.12");
    assert!(!fetched_m
        .seed_context
        .to_string()
        .contains("raw-secret-value"));
    assert!(!fetched_m.seed_context.to_string().contains(fake_sk));
    assert!(!fetched_m.final_report_md.contains(fake_ghp));
    assert!(fetched_m.final_report_md.contains("## Summary"));

    let worker = SwarmWorkerState {
        id: "w_rt".into(),
        mission_id: "m_rt".into(),
        workspace_id: "ws_1".into(),
        tenant_id: "tenant-a".into(),
        task_id: "task_1".into(),
        phase_index: 2,
        role: SwarmRole::SkepticVerifier,
        name: "@skeptic-verifier#1".into(),
        provider: Some("anthropic".into()),
        model_id: "claude-test".into(),
        status: "completed".into(),
        task_summary: "Falsify hypothesis".into(),
        output_summary: "Counter-query ran".into(),
        evidence: vec![SwarmEvidenceItem {
            id: "ev_rt".into(),
            source: "splunk".into(),
            summary: "Observed 4769".into(),
            entities: vec!["203.0.113.5".into()],
            confidence: 0.88,
            observed_at: now,
            verdict: Some(SwarmEvidenceVerdict::Disputed),
            bisection_window: Some("7d -> 24h".into()),
            artifact_id: Some("art_123".into()),
        }],
        started_at: now,
        updated_at: now,
        completed_at: Some(now + Duration::seconds(10)),
        thinking_text: Some(format!("Checking token {fake_sk} in memory")),
        latency_ms: Some(1_245),
        bisection_window: Some("24h -> 6h".into()),
        tool_traces: vec![ToolTrace {
            tool_name: "splunk_search".into(),
            summary: format!("Ran search ignoring {fake_ghp}"),
            status: "ok".into(),
            duration_ms: 610,
        }],
        checkpoint_messages_json: json!([
            {"role": "assistant", "content": format!("checkpoint with {fake_sk}")}
        ])
        .to_string(),
    };
    upsert_worker(&engine.pool, &worker)
        .await
        .expect("upsert v2 worker");

    // Cross-tenant overwrite attempt on worker ID must fail closed.
    let mut hijack_worker = worker.clone();
    hijack_worker.tenant_id = "tenant-b".into();
    assert!(matches!(
        upsert_worker(&engine.pool, &hijack_worker).await,
        Err(StorageError::Forbidden(_))
    ));

    let workers = list_mission_workers(&engine.pool, "m_rt", "tenant-a")
        .await
        .expect("list workers");
    assert_eq!(workers.len(), 1);
    let fw = &workers[0];
    assert_eq!(fw.task_id, "task_1");
    assert_eq!(fw.phase_index, 2);
    assert_eq!(fw.provider.as_deref(), Some("anthropic"));
    assert_eq!(fw.latency_ms, Some(1_245));
    assert_eq!(fw.bisection_window.as_deref(), Some("24h -> 6h"));
    assert!(!fw.thinking_text.as_deref().unwrap_or("").contains(fake_sk));
    assert!(fw
        .thinking_text
        .as_deref()
        .unwrap_or("")
        .contains("Checking token"));
    assert_eq!(fw.tool_traces.len(), 1);
    assert_eq!(fw.tool_traces[0].tool_name, "splunk_search");
    assert_eq!(fw.tool_traces[0].duration_ms, 610);
    assert!(!fw.tool_traces[0].summary.contains(fake_ghp));
    assert!(!fw.checkpoint_messages_json.contains(fake_sk));
    let parsed_ckpt: serde_json::Value =
        serde_json::from_str(&fw.checkpoint_messages_json).expect("valid checkpoint json");
    assert_eq!(parsed_ckpt[0]["role"], "assistant");
    assert_eq!(fw.evidence[0].verdict, Some(SwarmEvidenceVerdict::Disputed));
    assert_eq!(
        fw.evidence[0].bisection_window.as_deref(),
        Some("7d -> 24h")
    );
    assert_eq!(fw.evidence[0].artifact_id.as_deref(), Some("art_123"));

    // Worker with None provider/thinking_text/latency_ms stays None.
    let min_worker = SwarmWorkerState {
        id: "w_none".into(),
        mission_id: "m_rt".into(),
        workspace_id: "ws_1".into(),
        tenant_id: "tenant-a".into(),
        role: SwarmRole::TiOsint,
        name: "@ti-osint".into(),
        model_id: "model-a".into(),
        status: "queued".into(),
        started_at: now + Duration::seconds(1),
        updated_at: now + Duration::seconds(1),
        ..Default::default()
    };
    upsert_worker(&engine.pool, &min_worker)
        .await
        .expect("upsert minimal worker");
    let workers2 = list_mission_workers(&engine.pool, "m_rt", "tenant-a")
        .await
        .expect("list workers 2");
    assert_eq!(workers2[1].provider, None);
    assert_eq!(workers2[1].thinking_text, None);
    assert_eq!(workers2[1].latency_ms, None);

    let lease_until = now + Duration::seconds(120);
    let expires_at = now + Duration::seconds(3_600);
    let sched = SwarmSchedule {
        id: "sch_rt".into(),
        kind: "watch".into(),
        cron_expr: "*/5 * * * *".into(),
        timezone: "UTC".into(),
        ttl_secs: Some(3_600),
        enabled: true,
        approved_by: Some("lead".into()),
        workspace_id: "ws_1".into(),
        tenant_id: "tenant-a".into(),
        prompt: "Watch 198.51.100.12".into(),
        last_run_at: Some(now - Duration::seconds(300)),
        next_run_at: Some(now + Duration::seconds(300)),
        created_by: "analyst_a".into(),
        created_at: now,
        leased_by: Some("desktop-node-1".into()),
        lease_until: Some(lease_until),
        expires_at: Some(expires_at),
    };
    upsert_schedule(&engine.pool, &sched)
        .await
        .expect("upsert v2 schedule");
    let fetched_s = list_schedules(&engine.pool, "ws_1", "tenant-a")
        .await
        .expect("list schedules")
        .pop()
        .expect("schedule exists");
    assert_eq!(fetched_s, sched);
}

#[tokio::test]
async fn swarm_v2_hypotheses_and_tasks_enforce_tenant_isolation_and_redaction() {
    let engine = StorageEngine::connect_sqlite_with_options(Path::new(":memory:"), false)
        .await
        .expect("sqlite memory");
    seed_mission(&engine, "m_1", "ws_1", "tenant-a", "running").await;
    seed_mission(&engine, "m_1_b", "ws_1", "tenant-b", "running").await;
    let now = Utc::now();
    let fake_sk = concat!("sk-proj-", "hyptasktest0000000000000");

    // Cross-tenant initial insert of a new hypothesis ID targeting tenant-a's mission must fail closed.
    let cross_hyp = SwarmHypothesis {
        id: "hyp_cross_new".into(),
        mission_id: "m_1".into(),
        workspace_id: "ws_1".into(),
        tenant_id: "tenant-b".into(),
        statement: "Unauthorized cross-tenant hypothesis".into(),
        kind: "attack".into(),
        status: "open".into(),
        confidence: 0.5,
        supporting_evidence_ids: vec![],
        refuting_evidence_ids: vec![],
        verifier_note: String::new(),
        updated_at: now,
    };
    assert!(matches!(
        upsert_hypothesis(&engine.pool, &cross_hyp).await,
        Err(StorageError::NotFound(_))
    ));
    assert!(list_hypotheses(&engine.pool, "m_1", "ws_1", "tenant-b")
        .await
        .expect("list cross hyp b")
        .is_empty());

    let hyp = SwarmHypothesis {
        id: "hyp_1".into(),
        mission_id: "m_1".into(),
        workspace_id: "ws_1".into(),
        tenant_id: "tenant-a".into(),
        statement: format!("Compromised key {fake_sk} on host-01.example.com"),
        kind: "attack".into(),
        status: "open".into(),
        confidence: 0.75,
        supporting_evidence_ids: vec!["ev_1".into()],
        refuting_evidence_ids: vec![],
        verifier_note: "Pending counter-query".into(),
        updated_at: now,
    };
    upsert_hypothesis(&engine.pool, &hyp)
        .await
        .expect("upsert hypothesis");

    // Cross-tenant & cross-workspace reads must return empty.
    assert!(list_hypotheses(&engine.pool, "m_1", "ws_1", "tenant-b")
        .await
        .expect("list hyp b")
        .is_empty());
    assert!(list_hypotheses(&engine.pool, "m_1", "ws_other", "tenant-a")
        .await
        .expect("list hyp ws_other")
        .is_empty());

    // Cross-tenant overwrite reusing ID on tenant-a's mission fails with NotFound;
    // reusing ID on tenant-b's own mission fails with Forbidden, leaving tenant-a intact.
    let mut hijack_hyp = hyp.clone();
    hijack_hyp.tenant_id = "tenant-b".into();
    hijack_hyp.status = "refuted".into();
    assert!(matches!(
        upsert_hypothesis(&engine.pool, &hijack_hyp).await,
        Err(StorageError::NotFound(_))
    ));
    let mut dup_hyp = hijack_hyp.clone();
    dup_hyp.mission_id = "m_1_b".into();
    assert!(matches!(
        upsert_hypothesis(&engine.pool, &dup_hyp).await,
        Err(StorageError::Forbidden(_))
    ));

    let hyps_a = list_hypotheses(&engine.pool, "m_1", "ws_1", "tenant-a")
        .await
        .expect("list hyp a");
    assert_eq!(hyps_a.len(), 1);
    assert_eq!(hyps_a[0].status, "open");
    assert!(!hyps_a[0].statement.contains(fake_sk));

    // Same-tenant update succeeds.
    let mut updated_hyp = hyp.clone();
    updated_hyp.status = "confirmed".into();
    updated_hyp.confidence = 0.92;
    upsert_hypothesis(&engine.pool, &updated_hyp)
        .await
        .expect("update hypothesis");
    let hyps_a2 = list_hypotheses(&engine.pool, "m_1", "ws_1", "tenant-a")
        .await
        .expect("list hyp a2");
    assert_eq!(hyps_a2[0].status, "confirmed");
    assert!((hyps_a2[0].confidence - 0.92).abs() < 1e-9);

    // Cross-tenant initial insert of a new task ID targeting tenant-a's mission must fail closed.
    let cross_task = SwarmTaskNode {
        id: "task_cross_new".into(),
        mission_id: "m_1".into(),
        workspace_id: "ws_1".into(),
        tenant_id: "tenant-b".into(),
        phase_index: 1,
        role: SwarmRole::EdrForensics,
        worker_name: "@edr-forensics#cross".into(),
        title: "Unauthorized cross-tenant task".into(),
        instruction: "Must not attach".into(),
        target_entities: vec![],
        depends_on: vec![],
        status: "pending".into(),
        assigned_worker_id: None,
        result_summary: String::new(),
        retry_count: 0,
        created_at: now,
        updated_at: now,
    };
    assert!(matches!(
        upsert_task(&engine.pool, &cross_task).await,
        Err(StorageError::NotFound(_))
    ));

    let task = SwarmTaskNode {
        id: "task_1".into(),
        mission_id: "m_1".into(),
        workspace_id: "ws_1".into(),
        tenant_id: "tenant-a".into(),
        phase_index: 1,
        role: SwarmRole::EdrForensics,
        worker_name: "@edr-forensics#1".into(),
        title: "Inspect process tree".into(),
        instruction: format!("Check token {fake_sk} on 203.0.113.10"),
        target_entities: vec!["203.0.113.10".into()],
        depends_on: vec!["task_0".into()],
        status: "pending".into(),
        assigned_worker_id: None,
        result_summary: String::new(),
        retry_count: 1,
        created_at: now,
        updated_at: now,
    };
    upsert_task(&engine.pool, &task).await.expect("upsert task");

    assert!(list_tasks(&engine.pool, "m_1", "ws_1", "tenant-b")
        .await
        .expect("list tasks b")
        .is_empty());

    let mut hijack_task = task.clone();
    hijack_task.tenant_id = "tenant-b".into();
    hijack_task.status = "cancelled".into();
    assert!(matches!(
        upsert_task(&engine.pool, &hijack_task).await,
        Err(StorageError::NotFound(_))
    ));
    let mut dup_task = hijack_task.clone();
    dup_task.mission_id = "m_1_b".into();
    assert!(matches!(
        upsert_task(&engine.pool, &dup_task).await,
        Err(StorageError::Forbidden(_))
    ));

    let tasks_a = list_tasks(&engine.pool, "m_1", "ws_1", "tenant-a")
        .await
        .expect("list tasks a");
    assert_eq!(tasks_a.len(), 1);
    assert_eq!(tasks_a[0].role, SwarmRole::EdrForensics);
    assert_eq!(tasks_a[0].depends_on, vec!["task_0"]);
    assert_eq!(tasks_a[0].status, "pending");
    assert_eq!(tasks_a[0].retry_count, 1);
    assert!(!tasks_a[0].instruction.contains(fake_sk));
}

#[tokio::test]
async fn swarm_v2_artifacts_redact_cap_size_and_enforce_mission_ownership() {
    let engine = StorageEngine::connect_sqlite_with_options(Path::new(":memory:"), false)
        .await
        .expect("sqlite memory");
    seed_mission(&engine, "m_art", "ws_1", "tenant-a", "running").await;
    let now = Utc::now();
    let fake_aws = concat!("AKIA", "0000111122223333");

    // Attaching an artifact to another tenant's mission must fail closed.
    let cross_art = SwarmArtifactRecord {
        id: "art_cross".into(),
        mission_id: "m_art".into(),
        workspace_id: "ws_1".into(),
        tenant_id: "tenant-b".into(),
        worker_id: "w_b".into(),
        tool_name: "splunk_search".into(),
        summary: "hijack".into(),
        redacted_payload: "data".into(),
        byte_len: 4,
        entities: vec![],
        bisection_window: None,
        created_at: now,
    };
    assert!(matches!(
        insert_artifact(&engine.pool, &cross_art).await,
        Err(StorageError::NotFound(_))
    ));

    // Oversized multi-byte UTF-8 payload with embedded secret is redacted and safely truncated.
    let prefix = format!("secret={fake_aws} ");
    let filler = "é".repeat(MAX_SWARM_ARTIFACT_BYTES); // 2 bytes each => > 512 KiB
    let big_payload = format!("{prefix}{filler}");
    assert!(big_payload.len() > MAX_SWARM_ARTIFACT_BYTES);

    let art = SwarmArtifactRecord {
        id: "art_1".into(),
        mission_id: "m_art".into(),
        workspace_id: "ws_1".into(),
        tenant_id: "tenant-a".into(),
        worker_id: "w_1".into(),
        tool_name: "splunk_search".into(),
        summary: format!("Summary leaking {fake_aws}"),
        redacted_payload: big_payload,
        byte_len: 999_999,
        entities: vec!["198.51.100.7".into()],
        bisection_window: Some("24h -> 6h".into()),
        created_at: now,
    };
    let stored = insert_artifact(&engine.pool, &art)
        .await
        .expect("insert artifact");
    assert!(!stored.summary.contains(fake_aws));
    assert!(!stored.redacted_payload.contains(fake_aws));
    assert!(stored.byte_len <= MAX_SWARM_ARTIFACT_BYTES);
    assert_eq!(stored.byte_len, stored.redacted_payload.len());

    // Duplicate artifact ID reuse by another tenant fails closed.
    seed_mission(&engine, "m_art_b", "ws_1", "tenant-b", "running").await;
    let mut dup_art = art.clone();
    dup_art.mission_id = "m_art_b".into();
    dup_art.tenant_id = "tenant-b".into();
    dup_art.redacted_payload = "overwrite".into();
    assert!(matches!(
        insert_artifact(&engine.pool, &dup_art).await,
        Err(StorageError::Forbidden(_))
    ));

    assert!(get_artifact(&engine.pool, "art_1", "ws_1", "tenant-b")
        .await
        .expect("cross-tenant get")
        .is_none());
    let fetched = get_artifact(&engine.pool, "art_1", "ws_1", "tenant-a")
        .await
        .expect("same-tenant get")
        .expect("artifact exists");
    assert_eq!(fetched.byte_len, stored.byte_len);
    assert_eq!(fetched.redacted_payload.len(), fetched.byte_len);
    assert_eq!(
        list_artifacts(&engine.pool, "m_art", "ws_1", "tenant-a")
            .await
            .expect("list artifacts")
            .len(),
        1
    );
}

#[tokio::test]
async fn swarm_v2_sequenced_events_are_monotonic_atomic_and_tenant_isolated() {
    let engine = StorageEngine::connect_sqlite_with_options(Path::new(":memory:"), false)
        .await
        .expect("sqlite memory");
    seed_mission(&engine, "m_seq", "ws_1", "tenant-a", "running").await;
    let fake_sk = concat!("sk-ant-", "api03-streamseq0000000000");

    // Cross-tenant append must fail closed.
    let bad = append_sequenced_event(
        &engine.pool,
        "m_seq",
        "ws_1",
        "tenant-b",
        &SwarmStreamEvent::PhaseStarted {
            mission_id: "m_seq".into(),
            phase_index: 1,
            max_phases: 4,
            label: "spoof".into(),
        },
    )
    .await;
    assert!(matches!(bad, Err(StorageError::NotFound(_))));

    let e1 = append_sequenced_event(
        &engine.pool,
        "m_seq",
        "ws_1",
        "tenant-a",
        &SwarmStreamEvent::PhaseStarted {
            mission_id: "m_seq".into(),
            phase_index: 1,
            max_phases: 4,
            label: format!("Phase 1 x-api-key: {fake_sk}"),
        },
    )
    .await
    .expect("append e1");
    let e2 = append_sequenced_event(
        &engine.pool,
        "m_seq",
        "ws_1",
        "tenant-a",
        &SwarmStreamEvent::MissionError {
            mission_id: "m_seq".into(),
            error: "Transient timeout".into(),
        },
    )
    .await
    .expect("append e2");
    assert_eq!(e1.seq_id, 1);
    assert_eq!(e2.seq_id, 2);

    let mission = get_mission(&engine.pool, "m_seq", "ws_1", "tenant-a")
        .await
        .expect("get mission")
        .expect("mission present");
    assert_eq!(mission.last_seq_id, 2);

    // Upserting a stale mission snapshot must never regress last_seq_id.
    let mut stale = mission.clone();
    stale.last_seq_id = 0;
    upsert_mission(&engine.pool, &stale)
        .await
        .expect("upsert stale mission");
    assert_eq!(
        get_mission(&engine.pool, "m_seq", "ws_1", "tenant-a")
            .await
            .unwrap()
            .unwrap()
            .last_seq_id,
        2
    );

    let replayed = list_events_since(&engine.pool, "m_seq", "ws_1", "tenant-a", 0, 10)
        .await
        .expect("list all events");
    assert_eq!(replayed.len(), 2);
    assert_eq!(replayed[0].seq_id, 1);
    assert_eq!(replayed[1].seq_id, 2);
    assert!(!serde_json::to_string(&replayed[0].event)
        .unwrap()
        .contains(fake_sk));

    let after_one = list_events_since(&engine.pool, "m_seq", "ws_1", "tenant-a", 1, 1)
        .await
        .expect("list after 1");
    assert_eq!(after_one.len(), 1);
    assert_eq!(after_one[0].seq_id, 2);

    // Zero limit & cross-tenant return empty.
    assert!(
        list_events_since(&engine.pool, "m_seq", "ws_1", "tenant-a", 0, 0)
            .await
            .expect("zero limit")
            .is_empty()
    );
    assert!(
        list_events_since(&engine.pool, "m_seq", "ws_1", "tenant-b", 0, 10)
            .await
            .expect("cross-tenant events")
            .is_empty()
    );
}

#[tokio::test]
async fn swarm_v2_marks_orphaned_running_missions_paused_and_lists_steer_events() {
    let engine = StorageEngine::connect_sqlite_with_options(Path::new(":memory:"), false)
        .await
        .expect("sqlite memory");
    for (id, status) in [
        ("m_r1", "running"),
        ("m_r2", "running"),
        ("m_done", "completed"),
        ("m_abort", "aborted"),
        ("m_cancel", "cancelled"),
        ("m_err", "error"),
        ("m_paused", "paused_checkpoint"),
    ] {
        seed_mission(&engine, id, "ws_1", "tenant-a", status).await;
    }

    let updated = mark_orphaned_running_missions_paused(&engine.pool)
        .await
        .expect("mark orphaned");
    assert_eq!(updated, 2);

    for (id, expected) in [
        ("m_r1", "paused_checkpoint"),
        ("m_r2", "paused_checkpoint"),
        ("m_done", "completed"),
        ("m_abort", "aborted"),
        ("m_cancel", "cancelled"),
        ("m_err", "error"),
        ("m_paused", "paused_checkpoint"),
    ] {
        let m = get_mission(&engine.pool, id, "ws_1", "tenant-a")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(m.status, expected, "unexpected status for {id}");
    }

    // Steer event query filters by kind, scope, and timestamp cursor.
    let t0 = Utc::now();
    for (id, kind, tenant, offset) in [
        ("b1", "finding", "tenant-a", 1),
        ("b2", "steer", "tenant-a", 2),
        ("b3", "steer", "tenant-b", 3),
        ("b4", "steer", "tenant-a", 4),
    ] {
        append_board_event(
            &engine.pool,
            &SwarmBoardEvent {
                id: id.into(),
                mission_id: "m_r1".into(),
                workspace_id: "ws_1".into(),
                tenant_id: tenant.into(),
                author: "analyst".into(),
                role: None,
                event_kind: kind.into(),
                content: format!("msg {id}"),
                evidence: vec![],
                created_at: t0 + Duration::seconds(offset),
            },
        )
        .await
        .unwrap();
    }
    let steers = list_unread_steer_events(
        &engine.pool,
        "m_r1",
        "ws_1",
        "tenant-a",
        Some(t0 + Duration::seconds(2)),
        10,
    )
    .await
    .unwrap();
    assert_eq!(steers.len(), 1);
    assert_eq!(steers[0].id, "b4");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn swarm_v2_concurrent_schedule_lease_claims_single_winner_and_expires_watch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = StorageEngine::connect_sqlite_with_options(&dir.path().join("sched.db"), false)
        .await
        .expect("file sqlite");
    let now = Utc::now();

    let due_cron = SwarmSchedule {
        id: "sch_due".into(),
        kind: "cron".into(),
        cron_expr: "*/15 * * * *".into(),
        timezone: "UTC".into(),
        ttl_secs: None,
        enabled: true,
        workspace_id: "ws_1".into(),
        tenant_id: "tenant-a".into(),
        prompt: "Periodic hunt".into(),
        next_run_at: Some(now - Duration::seconds(5)),
        created_by: "analyst_a".into(),
        created_at: now - Duration::seconds(600),
        ..Default::default()
    };
    upsert_schedule(&engine.pool, &due_cron)
        .await
        .expect("upsert due cron");

    let expired_watch = SwarmSchedule {
        id: "sch_expired_watch".into(),
        kind: "watch".into(),
        cron_expr: "*/1 * * * *".into(),
        timezone: "UTC".into(),
        ttl_secs: Some(60),
        enabled: true,
        workspace_id: "ws_1".into(),
        tenant_id: "tenant-a".into(),
        prompt: "Expired watch".into(),
        next_run_at: Some(now - Duration::seconds(10)),
        created_by: "analyst_a".into(),
        created_at: now - Duration::seconds(120),
        expires_at: Some(now),
        ..Default::default()
    };
    upsert_schedule(&engine.pool, &expired_watch)
        .await
        .expect("upsert expired watch");

    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for i in 0..8 {
        let pool = engine.pool.clone();
        let b = barrier.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            claim_due_schedule_lease(&pool, "ws_1", "tenant-a", &format!("node-{i}"), 120, now)
                .await
                .expect("claim lease")
        }));
    }

    let mut winners = Vec::new();
    for h in handles {
        if let Some(claimed) = h.await.expect("join") {
            winners.push(claimed);
        }
    }
    assert_eq!(winners.len(), 1, "exactly one caller must win the lease");
    assert_eq!(winners[0].id, "sch_due");
    assert_eq!(winners[0].lease_until, Some(now + Duration::seconds(120)));

    // Expired watch must have been auto-disabled and never claimed.
    let all = list_schedules(&engine.pool, "ws_1", "tenant-a")
        .await
        .expect("list schedules");
    let watch_row = all.iter().find(|s| s.id == "sch_expired_watch").unwrap();
    assert!(!watch_row.enabled);
    assert!(watch_row.leased_by.is_none());

    // Subsequent claim while lease_until > now returns None; cross-tenant also None.
    assert!(claim_due_schedule_lease(
        &engine.pool,
        "ws_1",
        "tenant-a",
        "node-late",
        120,
        now + Duration::seconds(60),
    )
    .await
    .unwrap()
    .is_none());
    assert!(claim_due_schedule_lease(
        &engine.pool,
        "ws_1",
        "tenant-b",
        "node-other-tenant",
        120,
        now + Duration::seconds(200),
    )
    .await
    .unwrap()
    .is_none());

    // Once lease_until < now, another caller can reclaim.
    let reclaimed = claim_due_schedule_lease(
        &engine.pool,
        "ws_1",
        "tenant-a",
        "node-reclaim",
        120,
        now + Duration::seconds(121),
    )
    .await
    .unwrap()
    .expect("reclaimed after lease expiry");
    assert_eq!(reclaimed.leased_by.as_deref(), Some("node-reclaim"));

    // Invalid lease_secs and cross-tenant schedule hijack fail closed; direct expiry helper works.
    assert!(matches!(
        claim_due_schedule_lease(&engine.pool, "ws_1", "tenant-a", "node-x", 0, now).await,
        Err(StorageError::Validation(_))
    ));
    let mut hijack_sched = due_cron.clone();
    hijack_sched.tenant_id = "tenant-b".into();
    assert!(matches!(
        upsert_schedule(&engine.pool, &hijack_sched).await,
        Err(StorageError::Forbidden(_))
    ));
    let mut watch_2 = expired_watch.clone();
    watch_2.id = "sch_expired_watch_2".into();
    watch_2.expires_at = Some(now + Duration::seconds(300));
    upsert_schedule(&engine.pool, &watch_2).await.unwrap();
    assert_eq!(
        disable_expired_watch_schedules(
            &engine.pool,
            "ws_1",
            "tenant-b",
            now + Duration::seconds(400),
        )
        .await
        .unwrap(),
        0
    );
    assert_eq!(
        disable_expired_watch_schedules(
            &engine.pool,
            "ws_1",
            "tenant-a",
            now + Duration::seconds(400),
        )
        .await
        .unwrap(),
        1
    );

    engine.shutdown().await;
}

#[tokio::test]
async fn swarm_v2_migrations_upgrade_from_v6_and_are_idempotent() {
    let sq = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::query(
        "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)",
    )
    .execute(&sq)
    .await
    .unwrap();
    for v in 1..=6 {
        sqlx::query("INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, 'v_pre', '2026-01-01T00:00:00Z')")
            .bind(v)
            .execute(&sq)
            .await
            .unwrap();
    }
    let pool = DbPool::Sqlite(sq.clone());
    assert!(!migrations_swarm_v2::is_applied(&pool).await.unwrap());

    run_migrations(&pool).await.expect("upgrade v6 to swarm v2");
    assert!(migrations_swarm_v2::is_applied(&pool).await.unwrap());

    // Re-running both full migrations and direct Swarm v2 DDL must be idempotent.
    migrations_swarm_v2::run_migrations(&pool)
        .await
        .expect("idempotent direct swarm v2 ddl");
    sqlx::query("PRAGMA query_only = ON")
        .execute(&sq)
        .await
        .unwrap();
    run_migrations(&pool)
        .await
        .expect("zero-DDL fast path after swarm v2 upgrade");
}
