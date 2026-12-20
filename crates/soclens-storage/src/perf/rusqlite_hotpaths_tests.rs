use super::*;
use crate::embeddings_repo::{self, f32_slice_to_bytes, EmbeddingVectorRecord};
use crate::perf::migrations_perf;
use crate::perf::rusqlite_engine::SqliteFastEngine;
use crate::perf::{BatchIngestReport, QueueItemSummary, QueueListOptions};
use crate::{
    channels_repo, entity_repo, knowledge_repo, queue_repo, static_context_repo, StorageEngine,
    StorageError,
};
use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::json;
use soclens_core::entity_map::{EntityKind, SocEntity, SocEntityEdge};
use soclens_core::static_context::{StaticContextEntry, StaticContextKind};
use soclens_core::{
    AiTriageAssessment, AlertNote, AlertQueueItem, AlertSource, ChatMessage, LearningProposalCard,
    NormalizedAlertEvidence, ProposedLearningItem, SigmaEmbedCard, SocLearningEntry, ToolTrace,
};
use std::collections::HashSet;
use tempfile::TempDir;

const WS_ID: &str = "ws_default";

struct TestDb {
    _dir: TempDir,
    sqlx_engine: StorageEngine,
    fast_engine: SqliteFastEngine,
}

impl TestDb {
    async fn new(name: &str) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let db_path = dir.path().join(name);
        let sqlx_engine = StorageEngine::connect_sqlite_with_options(&db_path, false)
            .await
            .expect("connect sqlite");
        migrations_perf::run_migrations(&sqlx_engine.pool)
            .await
            .expect("run perf migration v7");
        let fast_engine = SqliteFastEngine::open(&db_path, 4)
            .expect("open fast engine")
            .expect("file-backed fast engine");
        Self {
            _dir: dir,
            sqlx_engine,
            fast_engine,
        }
    }

    async fn shutdown(self) {
        self.fast_engine.shutdown().await.expect("fast shutdown");
        self.sqlx_engine.shutdown().await;
    }
}

fn base_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 11, 1, 12, 0, 0)
        .single()
        .expect("valid base timestamp")
}

fn synthetic_secret() -> String {
    ["sk-proj-", "hotpathTestSecretValue998877"].concat()
}

fn project_summary(item: &AlertQueueItem) -> QueueItemSummary {
    QueueItemSummary {
        id: item.id.clone(),
        workspace_id: item.workspace_id.clone(),
        source: item.source.clone(),
        external_id: item.external_id.clone(),
        title: item.title.clone(),
        severity: item.severity.clone(),
        status: item.status.clone(),
        disposition: item.disposition.clone(),
        assignee: item.assignee.clone(),
        tenant_id: item.tenant_id.clone(),
        entities: item.entities.clone(),
        summary: item.summary.clone(),
        occurred_at: item.occurred_at,
        updated_at: item.updated_at,
        unread: item.unread,
        source_label: item.source_label.clone(),
        source_category: item.source_category.clone(),
        ai_triage: item.ai_triage.clone(),
        closeout_note: item.closeout_note.clone(),
        closed_at: item.closed_at,
        closed_by: item.closed_by.clone(),
        fingerprint: item.fingerprint.clone(),
        status_label: item.status_label.clone(),
        disposition_label: item.disposition_label.clone(),
        notes: item.notes.clone(),
        instance_id: item.instance_id.clone(),
        instance_name: item.instance_name.clone(),
    }
}

fn make_alert(idx: usize, tenant_id: &str, occurred_at: DateTime<Utc>) -> AlertQueueItem {
    let closed = idx.is_multiple_of(7);
    AlertQueueItem {
        id: format!("alert_{idx:05}"),
        workspace_id: WS_ID.into(),
        source: if idx.is_multiple_of(2) {
            AlertSource::SplunkEs
        } else {
            AlertSource::SentinelOne
        },
        external_id: format!("EXT-{idx:05}"),
        title: format!("Alert Title {idx} host-{}.example", idx % 50),
        severity: match idx % 4 {
            0 => "critical",
            1 => "high",
            2 => "medium",
            _ => "low",
        }
        .into(),
        status: if closed {
            "resolved"
        } else if idx.is_multiple_of(3) {
            "in_progress"
        } else {
            "new"
        }
        .into(),
        disposition: if closed {
            "false_positive"
        } else {
            "undetermined"
        }
        .into(),
        assignee: if idx.is_multiple_of(5) {
            "alice".into()
        } else {
            String::new()
        },
        tenant_id: tenant_id.into(),
        entities: vec![
            format!("host-{}.example", idx % 50),
            format!("198.51.100.{}", (idx % 200) + 1),
        ],
        summary: format!("Summary detail for event {idx} on tenant {tenant_id}"),
        raw_json: json!({
            "idx": idx,
            "raw_only_marker": format!("raw-payload-{idx}"),
            "tenant": tenant_id,
        }),
        occurred_at,
        updated_at: occurred_at + Duration::seconds(5),
        unread: idx % 2 == 1,
        source_label: if idx.is_multiple_of(2) {
            "Splunk ES".into()
        } else {
            String::new()
        },
        source_category: if idx.is_multiple_of(3) {
            "siem".into()
        } else {
            String::new()
        },
        ai_triage: (idx.is_multiple_of(4)).then(|| AiTriageAssessment {
            status: "completed".into(),
            verdict: "suspicious".into(),
            confidence: 82,
            executive_summary: format!("AI summary {idx}"),
            recommended_disposition: "undetermined".into(),
            recommended_status: "in_progress".into(),
            recommended_actions: vec!["inspect_host".into()],
            triaged_at: Some(occurred_at + Duration::seconds(10)),
            ..AiTriageAssessment::default()
        }),
        evidence: (idx.is_multiple_of(3)).then(|| NormalizedAlertEvidence {
            ui_card_type: format!("endpoint_{idx}"),
            ..NormalizedAlertEvidence::default()
        }),
        closeout_note: if closed {
            format!("Closed {idx}")
        } else {
            String::new()
        },
        closed_at: closed.then_some(occurred_at + Duration::seconds(60)),
        closed_by: closed.then(|| "analyst_bob".into()),
        fingerprint: format!("fp-{:03}", idx % 30),
        status_label: if closed {
            "Resolved".into()
        } else {
            "New".into()
        },
        disposition_label: if closed {
            "False Positive".into()
        } else {
            String::new()
        },
        notes: if idx.is_multiple_of(6) {
            vec![AlertNote {
                id: format!("remote_note_{idx}"),
                title: "Triage".into(),
                text: format!("Checked host-{}.example", idx % 50),
                author: "alice".into(),
                created_at: (occurred_at + Duration::seconds(30)).to_rfc3339(),
                source: "splunk_mc".into(),
                kind: "note".into(),
            }]
        } else {
            vec![]
        },
        instance_id: format!("inst-{}", idx % 3),
        instance_name: format!("Instance {}", idx % 3),
    }
}

fn make_chat_msg(
    idx: usize,
    scope_id: &str,
    tenant_id: &str,
    role: &str,
    created_at: DateTime<Utc>,
) -> ChatMessage {
    ChatMessage {
        id: format!("msg_{idx:05}"),
        scope_type: "channel".into(),
        scope_id: scope_id.into(),
        sub_id: "main".into(),
        tenant_id: tenant_id.into(),
        role: role.into(),
        author: if role == "user" {
            "alice".into()
        } else {
            "assistant".into()
        },
        content: format!("Message content {idx}"),
        thinking_steps: if idx.is_multiple_of(5) {
            vec![format!("step-{idx}")]
        } else {
            vec![]
        },
        tool_calls: if idx.is_multiple_of(4) {
            vec![ToolTrace {
                tool_name: "splunk_search".into(),
                summary: format!("ran query {idx}"),
                status: "ok".into(),
                duration_ms: 42 + idx as u64,
            }]
        } else {
            vec![]
        },
        matched_findings: if idx.is_multiple_of(6) {
            vec![format!("finding-{idx}")]
        } else {
            vec![]
        },
        sigma_card: (idx.is_multiple_of(10)).then(|| SigmaEmbedCard {
            title: format!("Rule {idx}"),
            pipeline: "windows".into(),
            spl: "index=win".into(),
            cim_tstats: "| tstats count".into(),
            savedsearch: "[rule]".into(),
            s1ql: "event.type = 'PROCESS'".into(),
        }),
        learning_proposal: (idx.is_multiple_of(15)).then(|| LearningProposalCard {
            status: "pending".into(),
            source_summary: format!("src {idx}"),
            items: vec![ProposedLearningItem {
                proposal_id: format!("prop_{idx}"),
                tenant_id: tenant_id.into(),
                tenant_field: "tenant".into(),
                tenant_scope: tenant_id.into(),
                category: "environment_fact".into(),
                title: format!("Title {idx}"),
                lesson: format!("Lesson {idx}"),
                rationale: "verified".into(),
                tags: vec!["tag1".into()],
                selected: true,
            }],
            committed_ids: vec![],
        }),
        created_at,
    }
}

fn make_entity(idx: usize, entity_id: &str, tenant_id: &str, ts: DateTime<Utc>) -> SocEntity {
    SocEntity {
        entity_id: entity_id.into(),
        entity_type: match idx % 4 {
            0 => EntityKind::Host,
            1 => EntityKind::Ip,
            2 => EntityKind::User,
            _ => EntityKind::Domain,
        },
        canonical_name: format!("ent-{idx:04}.example"),
        display_name: format!("Entity {idx}"),
        tenant_id: tenant_id.into(),
        aliases: vec![format!("alias-{idx}")],
        attributes: json!({ "idx": idx }),
        source: "alert".into(),
        confidence: 0.7 + (idx % 3) as f64 * 0.1,
        sighting_count: (idx % 25) as i64 + 1,
        risk_level: match idx % 4 {
            0 => "malicious",
            1 => "suspicious",
            2 => "benign",
            _ => "neutral",
        }
        .into(),
        priority: "high".into(),
        category_tags: vec![format!("cat-{}", idx % 3)],
        bunit: "corp".into(),
        owner: "secops".into(),
        mapping_status: "mapped".into(),
        source_platforms: vec!["splunk_es".into()],
        first_seen_at: ts,
        last_seen_at: ts + Duration::seconds(idx as i64),
    }
}

fn make_edge(
    edge_id: &str,
    src: &str,
    dst: &str,
    tenant_id: &str,
    ts: DateTime<Utc>,
) -> SocEntityEdge {
    SocEntityEdge {
        edge_id: edge_id.into(),
        src_entity_id: src.into(),
        rel_type: "connected_to".into(),
        dst_entity_id: dst.into(),
        tenant_id: tenant_id.into(),
        source: "alert".into(),
        evidence_summary: format!("Observed {src} -> {dst}"),
        confidence: 0.9,
        observation_count: 1,
        first_seen_at: ts,
        last_seen_at: ts,
    }
}

#[tokio::test]
async fn queue_reads_match_sqlx_across_1050_rows_with_summary_omission_and_pagination() {
    let db = TestDb::new("queue_parity.db").await;
    let t0 = base_time();

    let mut seeded = Vec::with_capacity(1050);
    for i in 0..1050usize {
        let tenant = match i % 5 {
            0 => "tenant-a",
            1 => " Tenant-A ",
            2 => "tenant-b",
            3 => "global",
            _ => "",
        };
        let item = make_alert(i, tenant, t0 + Duration::seconds(i as i64));
        queue_repo::upsert_queue_item(&db.sqlx_engine.pool, &item)
            .await
            .expect("seed alert");
        seeded.push(item);
    }

    let sqlx_all = queue_repo::list_queue_items(&db.sqlx_engine.pool, WS_ID)
        .await
        .expect("sqlx list_queue_items");
    assert_eq!(sqlx_all.len(), 1050);

    // Full 29-column struct-for-struct parity.
    let fast_full =
        list_queue_items_fast_full(&db.fast_engine, WS_ID, &QueueListOptions::default())
            .await
            .expect("fast full");
    assert_eq!(fast_full.len(), 1050);
    assert_eq!(
        serde_json::to_value(&fast_full).unwrap(),
        serde_json::to_value(&sqlx_all).unwrap(),
        "full 29-column rows must match sqlx identically"
    );

    // Summary 27-column parity (omits raw_json and evidence).
    let fast_summary =
        list_queue_items_fast_summary(&db.fast_engine, WS_ID, &QueueListOptions::default())
            .await
            .expect("fast summary");
    let expected_summary: Vec<QueueItemSummary> = sqlx_all.iter().map(project_summary).collect();
    assert_eq!(fast_summary, expected_summary);
    let summary_json = serde_json::to_value(&fast_summary[0]).unwrap();
    assert!(summary_json.get("raw_json").is_none());
    assert!(summary_json.get("evidence").is_none());

    // Strict tenant scoping: global sees ONLY global and empty.
    let global_opts = QueueListOptions {
        tenant_id: Some("global".into()),
        ..Default::default()
    };
    let global_rows = list_queue_items_fast_summary(&db.fast_engine, WS_ID, &global_opts)
        .await
        .expect("global summary");
    assert_eq!(global_rows.len(), 420);
    assert!(global_rows.iter().all(
        |r| r.tenant_id.trim().is_empty() || r.tenant_id.trim().eq_ignore_ascii_case("global")
    ));

    // Strict tenant scoping: tenant-a sees tenant-a (case/trim) + global/empty, never tenant-b.
    let ta_opts = QueueListOptions {
        tenant_id: Some("  TENANT-A  ".into()),
        status: Some("resolved".into()),
        ..Default::default()
    };
    let ta_rows = list_queue_items_fast_summary(&db.fast_engine, WS_ID, &ta_opts)
        .await
        .expect("tenant-a resolved");
    let expected_ta: Vec<QueueItemSummary> = sqlx_all
        .iter()
        .filter(|r| {
            let t = r.tenant_id.trim().to_ascii_lowercase();
            (t == "tenant-a" || t == "global" || t.is_empty())
                && r.status.eq_ignore_ascii_case("resolved")
        })
        .map(project_summary)
        .collect();
    assert_eq!(ta_rows, expected_ta);
    assert!(ta_rows
        .iter()
        .all(|r| !r.tenant_id.trim().eq_ignore_ascii_case("tenant-b")));

    // Keyset pagination across all 1050 rows without gaps or duplicates.
    let mut collected_ids = Vec::with_capacity(1050);
    let mut cursor_occ: Option<String> = None;
    let mut cursor_id: Option<String> = None;
    loop {
        let page = list_queue_items_fast_summary(
            &db.fast_engine,
            WS_ID,
            &QueueListOptions {
                limit: Some(130),
                before_occurred_at: cursor_occ.clone(),
                before_id: cursor_id.clone(),
                ..Default::default()
            },
        )
        .await
        .expect("paged queue read");
        if page.is_empty() {
            break;
        }
        let last = page.last().unwrap();
        cursor_occ = Some(last.occurred_at.to_rfc3339());
        cursor_id = Some(last.id.clone());
        collected_ids.extend(page.into_iter().map(|r| r.id));
    }
    let expected_ids: Vec<String> = sqlx_all.iter().map(|r| r.id.clone()).collect();
    assert_eq!(collected_ids, expected_ids);

    // limit = Some(0) returns empty; before_id without before_occurred_at fails closed.
    let empty_page = list_queue_items_fast_summary(
        &db.fast_engine,
        WS_ID,
        &QueueListOptions {
            limit: Some(0),
            ..Default::default()
        },
    )
    .await
    .expect("zero limit");
    assert!(empty_page.is_empty());

    let bad_cursor = list_queue_items_fast_summary(
        &db.fast_engine,
        WS_ID,
        &QueueListOptions {
            before_id: Some("alert_00010".into()),
            ..Default::default()
        },
    )
    .await;
    assert!(matches!(bad_cursor, Err(StorageError::Validation(_))));

    // M-03: explicit opts.limit = Some(usize::MAX) clamps to MAX_QUEUE_LIMIT (1000).
    let clamped_summary = list_queue_items_fast_summary(
        &db.fast_engine,
        WS_ID,
        &QueueListOptions {
            limit: Some(usize::MAX),
            ..Default::default()
        },
    )
    .await
    .expect("clamped summary");
    assert_eq!(clamped_summary.len(), 1000);
    let clamped_full = list_queue_items_fast_full(
        &db.fast_engine,
        WS_ID,
        &QueueListOptions {
            limit: Some(usize::MAX),
            ..Default::default()
        },
    )
    .await
    .expect("clamped full");
    assert_eq!(clamped_full.len(), 1000);

    // M-03: status "all" / "__all__" matches fast_queries.rs (literal filter, not wildcard).
    for status_lit in ["all", "__all__"] {
        let rows = list_queue_items_fast_summary(
            &db.fast_engine,
            WS_ID,
            &QueueListOptions {
                status: Some(status_lit.into()),
                ..Default::default()
            },
        )
        .await
        .expect("literal status filter");
        assert!(
            rows.is_empty(),
            "status={status_lit} must not act as wildcard"
        );
    }

    db.shutdown().await;
}

#[tokio::test]
async fn batch_upsert_preserves_closed_at_merges_notes_and_rolls_back_on_cross_tenant_collision() {
    let db = TestDb::new("batch_upsert.db").await;
    let t0 = base_time();

    // Empty batch is a no-op returning default report.
    let noop = upsert_queue_items_and_entities_fast(&db.fast_engine, &[], &[], &[])
        .await
        .expect("empty batch");
    assert_eq!(noop, BatchIngestReport::default());

    let secret = synthetic_secret();
    let mut closed_alert = make_alert(1, "tenant-a", t0);
    closed_alert.id = "alert_closed".into();
    closed_alert.status = "99".into(); // custom End Status code
    closed_alert.status_label = "Custom Closed".into();
    closed_alert.closed_at = Some(t0 + Duration::seconds(60));
    closed_alert.closed_by = Some("lead_soc".into());
    closed_alert.entities = vec!["Host-Alpha.example".into(), "203.0.113.10".into()];
    closed_alert.notes = vec![AlertNote {
        id: "closeout_note_abc".into(),
        title: String::new(),
        text: format!("Confirmed benign scanner with {secret}"),
        author: "alice".into(),
        created_at: "2026-11-01T12:00:05Z".into(),
        source: "splunk_es".into(),
        kind: "comment".into(),
    }];

    let ent_a = make_entity(0, "ent_shared_a", "tenant-a", t0);
    let edge_a = make_edge("edge_1", "ent_shared_a", "ent_dst", "tenant-a", t0);

    let report = upsert_queue_items_and_entities_fast(
        &db.fast_engine,
        std::slice::from_ref(&closed_alert),
        std::slice::from_ref(&ent_a),
        std::slice::from_ref(&edge_a),
    )
    .await
    .expect("initial batch upsert");
    assert_eq!(report.alerts_upserted, 1);
    assert_eq!(report.entities_upserted, 1);
    assert_eq!(report.edges_upserted, 1);
    assert_eq!(report.alert_entity_links_upserted, 2);

    // Re-upsert closed alert with regressing status 'new', updated entity list, and remote synced note.
    let mut regress = closed_alert.clone();
    regress.status = "new".into();
    regress.status_label = "New".into();
    regress.closed_at = None;
    regress.closed_by = None;
    regress.entities = vec!["203.0.113.10".into(), "new-host.example".into()];
    regress.notes = vec![AlertNote {
        id: "mc_remote_99".into(),
        title: "Synced Closeout".into(),
        text: "Confirmed benign scanner with [REDACTED_API_KEY]".into(),
        author: "Alice (alice)".into(),
        created_at: "2026-11-01T12:00:25Z".into(),
        source: "splunk_mc".into(),
        kind: "note".into(),
    }];
    upsert_queue_items_and_entities_fast(&db.fast_engine, &[regress], &[], &[])
        .await
        .expect("regressing upsert");

    let stored = queue_repo::get_queue_item(&db.sqlx_engine.pool, "alert_closed")
        .await
        .expect("get alert_closed")
        .expect("alert_closed exists");
    assert_eq!(
        stored.status, "99",
        "closed_at IS NOT NULL must block regression"
    );
    assert_eq!(stored.status_label, "Custom Closed");
    assert_eq!(stored.closed_at, closed_alert.closed_at);
    assert_eq!(stored.closed_by.as_deref(), Some("lead_soc"));
    assert_eq!(
        stored.notes.len(),
        1,
        "synthetic closeout note must dedupe with remote note"
    );
    assert_eq!(stored.notes[0].id, "mc_remote_99");
    assert!(!stored.notes[0].text.contains(&secret));

    // Stale alert_entities link ("host-alpha.example") removed; new link present.
    let old_hits =
        query_alerts_for_entity_fts_fast(&db.fast_engine, "tenant-a", "host-alpha.example", 10)
            .await
            .expect("fts old entity");
    assert!(old_hits.is_empty(), "removed entity link must not remain");
    let new_hits =
        query_alerts_for_entity_fts_fast(&db.fast_engine, "tenant-a", "new-host.example", 10)
            .await
            .expect("fts new entity");
    assert_eq!(new_hits.len(), 1);
    assert_eq!(new_hits[0].id, "alert_closed");

    // Explicit upstream reopen clears closed_at and closed_by.
    let mut reopen = closed_alert.clone();
    reopen.status = "reopened".into();
    reopen.closed_at = None;
    reopen.closed_by = None;
    reopen.notes = vec![];
    upsert_queue_items_and_entities_fast(&db.fast_engine, &[reopen], &[], &[])
        .await
        .expect("reopen upsert");
    let reopened = queue_repo::get_queue_item(&db.sqlx_engine.pool, "alert_closed")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reopened.status, "reopened");
    assert!(reopened.closed_at.is_none());
    assert!(reopened.closed_by.is_none());

    // NEGATIVE: Cross-tenant entity_id collision must reject and roll back ENTIRE batch.
    let victim_alert = make_alert(99, "tenant-b", t0 + Duration::seconds(99));
    let mut new_ent_b = make_entity(1, "ent_fresh_b", "tenant-b", t0);
    new_ent_b.canonical_name = "fresh-b.example".into();
    let colliding_ent = make_entity(2, "ent_shared_a", "tenant-b", t0);
    let new_edge_b = make_edge(
        "edge_rollback",
        "ent_fresh_b",
        "ent_shared_a",
        "tenant-b",
        t0,
    );

    let err = upsert_queue_items_and_entities_fast(
        &db.fast_engine,
        std::slice::from_ref(&victim_alert),
        &[new_ent_b, colliding_ent],
        &[new_edge_b],
    )
    .await
    .expect_err("cross-tenant entity_id collision must fail closed");
    assert!(
        matches!(err, StorageError::Validation(ref m) if m.contains("Cross-tenant entity_id collision")),
        "unexpected collision error: {err}"
    );
    assert!(
        queue_repo::get_queue_item(&db.sqlx_engine.pool, &victim_alert.id)
            .await
            .unwrap()
            .is_none(),
        "rolled-back batch must leave zero alerts committed"
    );
    assert!(
        entity_repo::get_entity_by_id(&db.sqlx_engine.pool, "ent_fresh_b")
            .await
            .unwrap()
            .is_none(),
        "rolled-back batch must leave zero entities committed"
    );
    let edge_ids: HashSet<String> =
        entity_repo::list_edges_for_tenant(&db.sqlx_engine.pool, Some("tenant-b"), 100)
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.edge_id)
            .collect();
    assert!(
        !edge_ids.contains("edge_rollback"),
        "rolled-back batch must leave zero edges committed"
    );
    let orig_ent = entity_repo::get_entity_by_id(&db.sqlx_engine.pool, "ent_shared_a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(orig_ent.tenant_id, "tenant-a");

    // Verify FTS5 & alert_entities also rolled back with zero orphan rows.
    let orphan_hits =
        query_alerts_for_entity_fts_fast(&db.fast_engine, "tenant-b", "EXT-00099", 10)
            .await
            .unwrap();
    assert!(orphan_hits.is_empty());
    let orphan_summary_hits =
        query_alerts_for_entity_fts_fast(&db.fast_engine, "tenant-b", "host-49.example", 10)
            .await
            .unwrap();
    assert!(orphan_summary_hits.is_empty());

    // NEGATIVE: Same-batch cross-tenant entity_id collision also rolls back entirely.
    let victim_same = make_alert(100, "tenant-a", t0 + Duration::seconds(100));
    let first_ent = make_entity(3, "ent_in_batch", "tenant-a", t0);
    let clash_ent = make_entity(4, "ent_in_batch", "tenant-b", t0);
    let same_err = upsert_queue_items_and_entities_fast(
        &db.fast_engine,
        std::slice::from_ref(&victim_same),
        &[first_ent, clash_ent],
        &[],
    )
    .await
    .expect_err("in-batch cross-tenant entity_id collision must fail closed");
    assert!(
        matches!(same_err, StorageError::Validation(ref m) if m.contains("Cross-tenant entity_id collision"))
    );
    assert!(
        queue_repo::get_queue_item(&db.sqlx_engine.pool, &victim_same.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        entity_repo::get_entity_by_id(&db.sqlx_engine.pool, "ent_in_batch")
            .await
            .unwrap()
            .is_none()
    );

    // H-02 (a): Cross-tenant edge_id collision against existing Tenant A edge rolls back ALL writes.
    let edge_a_v1 = SocEntityEdge {
        edge_id: "edge_obs_test".into(),
        src_entity_id: "ent_shared_a".into(),
        rel_type: "connected_to".into(),
        dst_entity_id: "ent_dst".into(),
        tenant_id: "tenant-a".into(),
        source: "alert".into(),
        evidence_summary: "first".into(),
        confidence: 0.6,
        observation_count: 2,
        first_seen_at: t0 + Duration::seconds(10),
        last_seen_at: t0 + Duration::seconds(20),
    };
    let edge_a_v2 = SocEntityEdge {
        evidence_summary: "second".into(),
        confidence: 0.9,
        observation_count: 3,
        first_seen_at: t0 + Duration::seconds(5),
        last_seen_at: t0 + Duration::seconds(30),
        ..edge_a_v1.clone()
    };
    upsert_queue_items_and_entities_fast(&db.fast_engine, &[], &[], &[edge_a_v1, edge_a_v2])
        .await
        .expect("in-batch same-tenant edge pre-merge");
    let merged_edge =
        entity_repo::list_edges_for_tenant(&db.sqlx_engine.pool, Some("tenant-a"), 100)
            .await
            .unwrap()
            .into_iter()
            .find(|e| e.edge_id == "edge_obs_test")
            .expect("edge_obs_test stored");
    assert_eq!(merged_edge.observation_count, 5);
    assert_eq!(merged_edge.first_seen_at, t0 + Duration::seconds(5));
    assert_eq!(merged_edge.last_seen_at, t0 + Duration::seconds(30));
    assert!((merged_edge.confidence - 0.9).abs() < f64::EPSILON);

    let edge_a_v3 = SocEntityEdge {
        evidence_summary: "third".into(),
        confidence: 0.7,
        observation_count: 4,
        first_seen_at: t0,
        last_seen_at: t0 + Duration::seconds(40),
        ..merged_edge.clone()
    };
    upsert_queue_items_and_entities_fast(&db.fast_engine, &[], &[], &[edge_a_v3])
        .await
        .expect("second upsert adds observation_count");
    let updated_edge =
        entity_repo::list_edges_for_tenant(&db.sqlx_engine.pool, Some("tenant-a"), 100)
            .await
            .unwrap()
            .into_iter()
            .find(|e| e.edge_id == "edge_obs_test")
            .unwrap();
    assert_eq!(updated_edge.observation_count, 9);
    assert_eq!(updated_edge.first_seen_at, t0);
    assert_eq!(updated_edge.last_seen_at, t0 + Duration::seconds(40));
    assert!((updated_edge.confidence - 0.9).abs() < f64::EPSILON);

    let edge_rb_alert = make_alert(101, "tenant-b", t0 + Duration::seconds(101));
    let edge_rb_ent = make_entity(5, "ent_edge_rb", "tenant-b", t0);
    let edge_spoof = make_edge("edge_obs_test", "ent_edge_rb", "ent_dst", "tenant-b", t0);
    let edge_err = upsert_queue_items_and_entities_fast(
        &db.fast_engine,
        std::slice::from_ref(&edge_rb_alert),
        &[edge_rb_ent],
        &[edge_spoof],
    )
    .await
    .expect_err("cross-tenant edge_id collision must fail closed");
    assert!(
        matches!(edge_err, StorageError::Validation(ref m) if m.contains("Cross-tenant edge_id collision")),
        "unexpected edge collision error: {edge_err}"
    );
    assert!(
        queue_repo::get_queue_item(&db.sqlx_engine.pool, &edge_rb_alert.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        entity_repo::get_entity_by_id(&db.sqlx_engine.pool, "ent_edge_rb")
            .await
            .unwrap()
            .is_none()
    );
    let kept_edge = entity_repo::list_edges_for_tenant(&db.sqlx_engine.pool, Some("tenant-a"), 100)
        .await
        .unwrap()
        .into_iter()
        .find(|e| e.edge_id == "edge_obs_test")
        .unwrap();
    assert_eq!(kept_edge.tenant_id, "tenant-a");
    assert_eq!(kept_edge.observation_count, 9);

    // H-02 (b): Same-batch cross-tenant edge_id collision rolls back atomically.
    let same_edge_alert = make_alert(102, "tenant-a", t0 + Duration::seconds(102));
    let same_edge_err = upsert_queue_items_and_entities_fast(
        &db.fast_engine,
        std::slice::from_ref(&same_edge_alert),
        &[],
        &[
            make_edge("edge_in_batch", "a", "b", "tenant-a", t0),
            make_edge("edge_in_batch", "a", "b", "tenant-b", t0),
        ],
    )
    .await
    .expect_err("in-batch cross-tenant edge_id collision must fail closed");
    assert!(
        matches!(same_edge_err, StorageError::Validation(ref m) if m.contains("Cross-tenant edge_id collision"))
    );
    assert!(
        queue_repo::get_queue_item(&db.sqlx_engine.pool, &same_edge_alert.id)
            .await
            .unwrap()
            .is_none()
    );

    // M-01: Existing-DB and intra-batch cross-tenant queue_items.id collision (empty notes).
    let mut alert_takeover = make_alert(1, "tenant-b", t0 + Duration::seconds(200));
    alert_takeover.id = "alert_closed".into();
    alert_takeover.notes = vec![];
    alert_takeover.entities = vec!["hijack.example".into()];
    let bystander = make_alert(103, "tenant-b", t0 + Duration::seconds(103));
    let q_err = upsert_queue_items_and_entities_fast(
        &db.fast_engine,
        &[bystander.clone(), alert_takeover],
        &[],
        &[],
    )
    .await
    .expect_err("cross-tenant queue_items.id collision must fail closed");
    assert!(
        matches!(q_err, StorageError::Validation(ref m) if m.contains("Cross-tenant queue_items.id collision")),
        "unexpected queue collision error: {q_err}"
    );
    let kept_closed = queue_repo::get_queue_item(&db.sqlx_engine.pool, "alert_closed")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept_closed.tenant_id, "tenant-a");
    assert!(
        queue_repo::get_queue_item(&db.sqlx_engine.pool, &bystander.id)
            .await
            .unwrap()
            .is_none()
    );
    let dup_q_a = make_alert(104, "tenant-a", t0);
    let mut dup_q_b = make_alert(104, "tenant-b", t0);
    dup_q_b.id = dup_q_a.id.clone();
    let dup_q_err = upsert_queue_items_and_entities_fast(
        &db.fast_engine,
        &[dup_q_a.clone(), dup_q_b],
        &[],
        &[],
    )
    .await
    .expect_err("in-batch cross-tenant queue_items.id collision must fail closed");
    assert!(
        matches!(dup_q_err, StorageError::Validation(ref m) if m.contains("Cross-tenant queue_items.id collision"))
    );
    assert!(
        queue_repo::get_queue_item(&db.sqlx_engine.pool, &dup_q_a.id)
            .await
            .unwrap()
            .is_none()
    );

    // Verify summary SQL omits raw_json and evidence_json columns.
    assert!(!QUEUE_SUMMARY_COLS.contains("raw_json"));
    assert!(!QUEUE_SUMMARY_COLS.contains("evidence_json"));

    db.shutdown().await;
}

#[tokio::test]
async fn chat_messages_parity_pagination_existence_and_first_user_message() {
    let db = TestDb::new("chat_parity.db").await;
    let t0 = base_time();

    // Empty scope checks.
    assert!(
        !has_any_chat_message_fast(&db.fast_engine, "channel", "empty_ch", "main")
            .await
            .expect("has_any empty")
    );
    assert_eq!(
        get_first_user_message_fast(&db.fast_engine, "channel", "empty_ch", "main")
            .await
            .expect("first_user empty"),
        None
    );

    // Scope with only assistant messages -> has_any=true, first_user=None.
    let mut only_asst = make_chat_msg(0, "asst_only", "global", "assistant", t0);
    only_asst.id = "msg_asst_only".into();
    channels_repo::append_chat_message(&db.sqlx_engine.pool, &only_asst)
        .await
        .unwrap();
    assert!(
        has_any_chat_message_fast(&db.fast_engine, "channel", "asst_only", "main")
            .await
            .unwrap()
    );
    assert_eq!(
        get_first_user_message_fast(&db.fast_engine, "channel", "asst_only", "main")
            .await
            .unwrap(),
        None
    );

    // Seed 1,050 messages into ch_big (first two are assistant, third is first user).
    for i in 0..1050usize {
        let role = if i < 2 {
            "assistant"
        } else if i.is_multiple_of(2) {
            "user"
        } else {
            "assistant"
        };
        let tenant = match i % 3 {
            0 => "tenant-a",
            1 => "",
            _ => "global",
        };
        let msg = make_chat_msg(i, "ch_big", tenant, role, t0 + Duration::seconds(i as i64));
        channels_repo::append_chat_message(&db.sqlx_engine.pool, &msg)
            .await
            .expect("seed chat msg");
    }

    assert!(
        has_any_chat_message_fast(&db.fast_engine, "channel", "ch_big", "main")
            .await
            .unwrap()
    );
    assert_eq!(
        get_first_user_message_fast(&db.fast_engine, "channel", "ch_big", "main")
            .await
            .unwrap(),
        Some("Message content 2".into())
    );

    // Full 14-column read parity.
    let sqlx_msgs =
        channels_repo::list_chat_messages(&db.sqlx_engine.pool, "channel", "ch_big", "main")
            .await
            .expect("sqlx list_chat_messages");
    assert_eq!(sqlx_msgs.len(), 1050);

    let full_page = list_chat_messages_fast(
        &db.fast_engine,
        "channel",
        "ch_big",
        "main",
        None,
        None,
        None,
    )
    .await
    .expect("fast full chat");
    assert!(!full_page.has_more);
    assert_eq!(full_page.messages.len(), 1050);
    assert_eq!(
        serde_json::to_value(&full_page.messages).unwrap(),
        serde_json::to_value(&sqlx_msgs).unwrap(),
        "full 14-column chat messages must match sqlx identically"
    );

    // Walk backward with page size 140 and verify exact reconstruction.
    let mut pages_rev = Vec::new();
    let mut before_ts: Option<String> = None;
    let mut before_id: Option<String> = None;
    let mut saw_has_more = false;
    loop {
        let page = list_chat_messages_fast(
            &db.fast_engine,
            "channel",
            "ch_big",
            "main",
            before_ts.as_deref(),
            before_id.as_deref(),
            Some(140),
        )
        .await
        .expect("paged chat read");
        assert!(!page.messages.is_empty());
        if page.has_more {
            saw_has_more = true;
            assert_eq!(page.messages.len(), 140);
        }
        before_ts = page.oldest_created_at.clone();
        before_id = page.oldest_id.clone();
        let more = page.has_more;
        pages_rev.push(page.messages);
        if !more {
            break;
        }
    }
    assert!(saw_has_more);
    let mut reconstructed = Vec::with_capacity(1050);
    for p in pages_rev.into_iter().rev() {
        reconstructed.extend(p);
    }
    assert_eq!(
        serde_json::to_value(&reconstructed).unwrap(),
        serde_json::to_value(&sqlx_msgs).unwrap(),
        "paged chat reconstruction must match full list identically"
    );

    let bad_cursor = list_chat_messages_fast(
        &db.fast_engine,
        "channel",
        "ch_big",
        "main",
        None,
        Some("msg_00010"),
        Some(10),
    )
    .await;
    assert!(matches!(bad_cursor, Err(StorageError::Validation(_))));

    db.shutdown().await;
}

#[tokio::test]
async fn entities_edges_fts_learnings_static_context_and_embeddings_parity_and_isolation() {
    let db = TestDb::new("knowledge_parity.db").await;
    let t0 = base_time();

    // Seed entities and edges across tenants.
    for i in 0..60usize {
        let tenant = match i % 4 {
            0 => "tenant-a",
            1 => "tenant-b",
            2 => "tenant-c",
            _ => "tenant-d",
        };
        let ent = make_entity(
            i,
            &format!("ent_{i:03}"),
            tenant,
            t0 + Duration::seconds(i as i64),
        );
        entity_repo::upsert_entity(&db.sqlx_engine.pool, &ent)
            .await
            .unwrap();
        if i >= 1 {
            let edge = make_edge(
                &format!("edge_{i:03}"),
                &format!("ent_{:03}", i - 1),
                &format!("ent_{i:03}"),
                tenant,
                t0 + Duration::seconds(i as i64),
            );
            entity_repo::upsert_edge(&db.sqlx_engine.pool, &edge)
                .await
                .unwrap();
        }
    }

    let sqlx_ents_a = entity_repo::list_entities(
        &db.sqlx_engine.pool,
        Some("tenant-a"),
        Some("host"),
        Some("ent-"),
        500,
    )
    .await
    .unwrap();
    let fast_ents_a = list_entities_fast(
        &db.fast_engine,
        " Tenant-A ",
        Some("host"),
        Some("ent-"),
        500,
    )
    .await
    .unwrap();
    assert_eq!(
        serde_json::to_value(&fast_ents_a).unwrap(),
        serde_json::to_value(&sqlx_ents_a).unwrap()
    );
    assert!(fast_ents_a
        .iter()
        .all(|e| !e.tenant_id.eq_ignore_ascii_case("tenant-b")));

    let fast_ents_global = list_entities_fast(&db.fast_engine, "global", None, None, 500)
        .await
        .unwrap();
    assert!(fast_ents_global.iter().all(
        |e| e.tenant_id.trim().is_empty() || e.tenant_id.trim().eq_ignore_ascii_case("global")
    ));

    let sqlx_edges_a =
        entity_repo::list_edges_for_tenant(&db.sqlx_engine.pool, Some("tenant-a"), 1000)
            .await
            .unwrap();
    let fast_edges_a = list_edges_fast(&db.fast_engine, "tenant-a", None, 1000)
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&fast_edges_a).unwrap(),
        serde_json::to_value(&sqlx_edges_a).unwrap()
    );
    let edges_for_ent = list_edges_fast(&db.fast_engine, "tenant-a", Some("ent_004"), 100)
        .await
        .unwrap();
    assert!(edges_for_ent.iter().all(|e| (e.src_entity_id == "ent_004"
        || e.dst_entity_id == "ent_004")
        && !e.tenant_id.eq_ignore_ascii_case("tenant-b")));

    // FTS5 + alert_entities + injection neutralization + tenant isolation.
    let mut alert_a = make_alert(1, "tenant-a", t0);
    alert_a.id = "fts_a".into();
    alert_a.title = "Alpha Kerberoasting Activity".into();
    alert_a.summary = "Observed SPN request on dc01.alpha.example".into();
    alert_a.entities = vec!["dc01.alpha.example".into()];
    let mut alert_b = make_alert(2, "tenant-b", t0 + Duration::seconds(1));
    alert_b.id = "fts_b".into();
    alert_b.title = "Beta Secret Kerberoasting".into();
    alert_b.summary = "Observed secret activity on dc01.beta.example".into();
    alert_b.entities = vec!["dc01.beta.example".into()];
    upsert_queue_items_and_entities_fast(&db.fast_engine, &[alert_a, alert_b], &[], &[])
        .await
        .unwrap();

    let hits_a = query_alerts_for_entity_fts_fast(&db.fast_engine, "tenant-a", "Kerberoasting", 20)
        .await
        .unwrap();
    assert_eq!(hits_a.len(), 1);
    assert_eq!(hits_a[0].id, "fts_a");

    let hits_global =
        query_alerts_for_entity_fts_fast(&db.fast_engine, "global", "Kerberoasting", 20)
            .await
            .unwrap();
    assert!(
        hits_global.is_empty(),
        "global must not see tenant-a or tenant-b alerts"
    );

    // FTS5 injection needles neutralized (never widen across tenants or match boolean OR).
    for inj in [
        "Alpha OR Secret",
        "title:Secret",
        "Kerberoast*",
        "\" OR \"1\"=\"1",
        "NEAR(Alpha Beta, 10)",
    ] {
        let res = query_alerts_for_entity_fts_fast(&db.fast_engine, "tenant-a", inj, 20)
            .await
            .expect("injection needle must be neutralized safely, not cause SQL syntax error");
        assert!(res.is_empty(), "injection `{inj}` must return 0 rows");
    }

    // Empty, oversized, too many tokens, punctuation-only, invisible-only fail closed.
    let oversized = "a".repeat(257);
    for bad in [
        "",
        "   ",
        "bad\0needle",
        oversized.as_str(),
        "a b c d e f g h i",
        "*** \"\" ()",
        "\u{200b}\u{2060}",
    ] {
        let err = query_alerts_for_entity_fts_fast(&db.fast_engine, "tenant-a", bad, 20)
            .await
            .expect_err("invalid FTS5 needle must fail closed");
        assert!(matches!(err, StorageError::Validation(_)));
    }

    // M-03: limit == 0 short-circuits empty across readers, and \0 / >512-byte queries fail closed.
    assert!(
        list_entities_fast(&db.fast_engine, "tenant-a", None, None, 0)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(list_edges_fast(&db.fast_engine, "tenant-a", None, 0)
        .await
        .unwrap()
        .is_empty());
    assert!(
        query_alerts_for_entity_fts_fast(&db.fast_engine, "tenant-a", "Kerberoasting", 0)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        query_relevant_learnings_fast(&db.fast_engine, "tenant-a", None, 0)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        list_static_context_fast(&db.fast_engine, "tenant-a", None, 0)
            .await
            .unwrap()
            .is_empty()
    );
    let long_q = "q".repeat(513);
    for bad_q in ["bad\0query", long_q.as_str()] {
        assert!(matches!(
            list_entities_fast(&db.fast_engine, "tenant-a", None, Some(bad_q), 10).await,
            Err(StorageError::Validation(_))
        ));
        assert!(matches!(
            query_relevant_learnings_fast(&db.fast_engine, "tenant-a", Some(bad_q), 10).await,
            Err(StorageError::Validation(_))
        ));
    }

    // Learnings parity + isolation.
    for i in 0..30usize {
        let tenant = match i % 3 {
            0 => "tenant-a",
            1 => "tenant-b",
            _ => "global",
        };
        let entry = SocLearningEntry {
            id: format!("learn_{i:03}"),
            tenant_id: tenant.into(),
            tenant_field: "tenant".into(),
            tenant_scope: tenant.into(),
            category: "environment_fact".into(),
            title: format!("Scanner rule {i}"),
            lesson: format!("Authorized scanner traffic item {i}"),
            status: "approved".into(),
            source: "manual_ui".into(),
            tags: vec![format!("tag-{i}")],
            created_at: t0 + Duration::seconds(i as i64),
            pinned: i.is_multiple_of(5),
            confidence: 0.9,
            seen_count: 2,
            use_count: i as i64,
            linked_entities: vec![format!("host-{i}.example")],
            predicates: vec!["authorized".into()],
            ..SocLearningEntry::default()
        };
        knowledge_repo::upsert_learning(&db.sqlx_engine.pool, &entry)
            .await
            .unwrap();
    }
    // H-01: seed pending/rejected/draft learnings for both tenant-a and global.
    for (tid, status) in [
        ("tenant-a", "pending"),
        ("tenant-a", "rejected"),
        ("tenant-a", "draft"),
        ("global", "pending"),
        ("global", "rejected"),
        ("global", "draft"),
    ] {
        knowledge_repo::upsert_learning(
            &db.sqlx_engine.pool,
            &SocLearningEntry {
                id: format!("learn_bad_{tid}_{status}"),
                tenant_id: tid.into(),
                tenant_field: "tenant".into(),
                tenant_scope: tid.into(),
                category: "environment_fact".into(),
                title: format!("Unapproved rule {status} {tid}"),
                lesson: format!("Should never be returned rule 12 {status}"),
                status: status.into(),
                source: "manual_ui".into(),
                created_at: t0 + Duration::seconds(100),
                ..SocLearningEntry::default()
            },
        )
        .await
        .unwrap();
    }
    let sqlx_learn_all =
        knowledge_repo::query_relevant_learnings(&db.sqlx_engine.pool, Some("tenant-a"), None)
            .await
            .unwrap();
    let sqlx_learn = knowledge_repo::query_relevant_learnings(
        &db.sqlx_engine.pool,
        Some("tenant-a"),
        Some("approved"),
    )
    .await
    .unwrap();
    let fast_learn = query_relevant_learnings_fast(&db.fast_engine, "  tenant-a  ", None, 500)
        .await
        .unwrap();
    assert_eq!(sqlx_learn_all.len(), sqlx_learn.len() + 6);
    assert!(
        fast_learn
            .iter()
            .all(|l| l.status.trim().eq_ignore_ascii_case("approved")),
        "H-01: query_relevant_learnings_fast must NEVER return non-approved rows"
    );
    assert_eq!(
        serde_json::to_value(&fast_learn).unwrap(),
        serde_json::to_value(&sqlx_learn).unwrap()
    );
    assert!(fast_learn
        .iter()
        .all(|l| !l.tenant_id.eq_ignore_ascii_case("tenant-b")));
    let fast_learn_filtered =
        query_relevant_learnings_fast(&db.fast_engine, "tenant-a", Some("rule 12"), 50)
            .await
            .unwrap();
    assert_eq!(fast_learn_filtered.len(), 1);
    assert_eq!(fast_learn_filtered[0].id, "learn_012");
    // M-03: SQL LIKE parity matches title/lesson/category/tags_json only (not linked_entities/predicates), and escapes '%'.
    assert!(query_relevant_learnings_fast(
        &db.fast_engine,
        "tenant-a",
        Some("host-12.example"),
        50
    )
    .await
    .unwrap()
    .is_empty());
    assert!(
        query_relevant_learnings_fast(&db.fast_engine, "tenant-a", Some("%"), 50)
            .await
            .unwrap()
            .is_empty()
    );

    // Static context parity + isolation.
    for i in 0..24usize {
        let tenant = match i % 3 {
            0 => "tenant-a",
            1 => "tenant-b",
            _ => "global",
        };
        let sc = StaticContextEntry {
            id: format!("sc_{i:03}"),
            tenant_id: tenant.into(),
            kind: if i.is_multiple_of(2) {
                StaticContextKind::AssetIdentity
            } else {
                StaticContextKind::AuthorizedTool
            },
            key: format!("asset-{i:03}.example"),
            title: format!("Asset {i:03}"),
            body: format!("Context body {i}"),
            priority: "high".into(),
            category_tags: vec!["prod".into()],
            bunit: "eng".into(),
            owner: "team-sec".into(),
            expected_ips: vec![format!("192.0.2.{}", i + 1)],
            expected_processes: vec!["sshd".into()],
            aliases: vec![format!("alias-{i}")],
            predicates: vec!["expected".into()],
            source: "manual_ui".into(),
            created_at: t0 + Duration::seconds(i as i64),
            updated_at: t0 + Duration::seconds(i as i64),
        };
        static_context_repo::upsert_static_context(&db.sqlx_engine.pool, &sc)
            .await
            .unwrap();
    }
    let sqlx_sc = static_context_repo::list_static_context(
        &db.sqlx_engine.pool,
        Some("tenant-a"),
        Some("asset_identity"),
        None,
        500,
    )
    .await
    .unwrap();
    let fast_sc =
        list_static_context_fast(&db.fast_engine, "tenant-a", Some("asset_identity"), 500)
            .await
            .unwrap();
    assert_eq!(
        serde_json::to_value(&fast_sc).unwrap(),
        serde_json::to_value(&sqlx_sc).unwrap()
    );
    let fast_sc_global = list_static_context_fast(&db.fast_engine, "global", None, 500)
        .await
        .unwrap();
    assert!(fast_sc_global.iter().all(
        |s| s.tenant_id.trim().is_empty() || s.tenant_id.trim().eq_ignore_ascii_case("global")
    ));

    // Embeddings batch (>1000 ids -> multiple <=500 chunks) + strict (tenant, kind, model) scope.
    let mut requested_ids = Vec::with_capacity(1050);
    for i in 0..1050usize {
        let eid = format!("emb_{i:04}");
        let vec_data = vec![i as f32 * 0.25, -1.5, 3.75];
        let rec = EmbeddingVectorRecord {
            entity_kind: "learning".into(),
            entity_id: eid.clone(),
            tenant_id: "tenant-a".into(),
            model_id: "model-v1".into(),
            content_hash: format!("hash-{i}"),
            vector_bytes: f32_slice_to_bytes(&vec_data),
            updated_at: t0 + Duration::seconds(i as i64),
        };
        embeddings_repo::upsert_embedding_vector(&db.sqlx_engine.pool, &rec)
            .await
            .unwrap();
        requested_ids.push(eid);
    }
    // Same entity_id in wrong tenant / wrong kind / wrong model must never leak.
    for (tid, kind, model) in [
        ("tenant-b", "learning", "model-v1"),
        ("tenant-a", "alert", "model-v1"),
        ("tenant-a", "learning", "model-v2"),
    ] {
        let decoy = EmbeddingVectorRecord {
            entity_kind: kind.into(),
            entity_id: "emb_0001".into(),
            tenant_id: tid.into(),
            model_id: model.into(),
            content_hash: "decoy".into(),
            vector_bytes: f32_slice_to_bytes(&[999.0, 999.0, 999.0]),
            updated_at: t0,
        };
        embeddings_repo::upsert_embedding_vector(&db.sqlx_engine.pool, &decoy)
            .await
            .unwrap();
    }
    assert!(get_embedding_vectors_batch_fast(
        &db.fast_engine,
        "tenant-a",
        "learning",
        "model-v1",
        &[]
    )
    .await
    .unwrap()
    .is_empty());

    let mut ids_with_dup = requested_ids.clone();
    ids_with_dup.push("emb_0001".into());
    ids_with_dup.push("missing_id".into());
    let batch = get_embedding_vectors_batch_fast(
        &db.fast_engine,
        "tenant-a",
        "learning",
        "model-v1",
        &ids_with_dup,
    )
    .await
    .unwrap();
    assert_eq!(batch.len(), 1050);
    for (i, eid) in requested_ids.iter().enumerate() {
        let got = batch.get(eid).expect("embedding present");
        let expected = [i as f32 * 0.25, -1.5_f32, 3.75_f32];
        assert_eq!(got.len(), expected.len());
        for (a, b) in got.iter().zip(expected.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }
    }

    db.shutdown().await;
}
