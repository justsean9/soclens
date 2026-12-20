use super::*;
use crate::perf::migrations_perf;
use crate::perf::pool_config::SqlitePoolPair;
use crate::{entity_repo, migrations, queue_repo, static_context_repo, DbPool, StorageError};
use chrono::{DateTime, Duration, Utc};
use soclens_core::entity_drift::{EntityMappingSuggestion, SuggestionKind};
use soclens_core::entity_map::{EntityKind, SocEntity, SocEntityEdge};
use soclens_core::static_context::StaticContextKind;
use soclens_core::{AlertNote, AlertQueueItem, AlertSource};
use sqlx::Row;
use std::path::Path;
use tempfile::TempDir;

fn base_time() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-19T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn synthetic_secret() -> String {
    ["sk-proj-", "batchingesttestsecret987654321"].concat()
}

fn sample_alert(id: &str, tenant_id: &str, entities: Vec<&str>, idx: i64) -> AlertQueueItem {
    let ts = base_time() + Duration::seconds(idx);
    AlertQueueItem {
        id: id.into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SplunkEs,
        external_id: format!("ext-{id}"),
        title: format!("Alert {id}"),
        severity: "high".into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        assignee: String::new(),
        tenant_id: tenant_id.into(),
        entities: entities.into_iter().map(String::from).collect(),
        summary: format!("Summary for {id}"),
        raw_json: serde_json::json!({ "id": id }),
        occurred_at: ts,
        updated_at: ts,
        unread: true,
        source_label: "Splunk ES".into(),
        source_category: "siem".into(),
        ..Default::default()
    }
}

fn sample_entity(
    id: &str,
    tenant_id: &str,
    name: &str,
    risk: &str,
    count: i64,
    offset_secs: i64,
) -> SocEntity {
    let ts = base_time() + Duration::seconds(offset_secs);
    SocEntity {
        entity_id: id.into(),
        entity_type: EntityKind::Host,
        canonical_name: name.into(),
        display_name: name.into(),
        tenant_id: tenant_id.into(),
        aliases: vec![format!("alias-{offset_secs}")],
        attributes: serde_json::json!({ "env": "prod" }),
        source: "alert".into(),
        confidence: 0.7,
        sighting_count: count,
        risk_level: risk.into(),
        priority: "unknown".into(),
        category_tags: vec!["server".into()],
        bunit: String::new(),
        owner: String::new(),
        mapping_status: "unmapped".into(),
        source_platforms: vec!["splunk_es".into()],
        first_seen_at: ts,
        last_seen_at: ts,
    }
}

fn sample_edge(
    id: &str,
    src: &str,
    dst: &str,
    tenant_id: &str,
    count: i64,
    evidence: &str,
    offset_secs: i64,
) -> SocEntityEdge {
    let ts = base_time() + Duration::seconds(offset_secs);
    SocEntityEdge {
        edge_id: id.into(),
        src_entity_id: src.into(),
        rel_type: "uses_ip".into(),
        dst_entity_id: dst.into(),
        tenant_id: tenant_id.into(),
        source: "alert".into(),
        evidence_summary: evidence.into(),
        confidence: 0.8,
        observation_count: count,
        first_seen_at: ts,
        last_seen_at: ts,
    }
}

fn sample_suggestion(
    id: &str,
    tenant_id: &str,
    entity_id: &str,
    title: &str,
    status: &str,
) -> EntityMappingSuggestion {
    let ts = base_time();
    EntityMappingSuggestion {
        suggestion_id: id.into(),
        tenant_id: tenant_id.into(),
        entity_id: entity_id.into(),
        entity_type: EntityKind::Host,
        entity_name: "host-01.contoso.example".into(),
        kind: SuggestionKind::UnmappedEntity,
        severity: "medium".into(),
        title: title.into(),
        reason: format!("Reason for {id}"),
        observed_value: "203.0.113.10".into(),
        expected_value: "198.51.100.10".into(),
        recommended_static_kind: StaticContextKind::AssetIdentity,
        recommended_action: "Add asset context".into(),
        status: status.into(),
        created_at: ts,
        updated_at: ts,
    }
}

async fn setup_sqlite_pool() -> DbPool {
    let pair = SqlitePoolPair::open(Path::new(":memory:")).await.unwrap();
    let pool = DbPool::Sqlite(pair.writer);
    migrations::run_migrations(&pool).await.unwrap();
    migrations_perf::run_migrations(&pool).await.unwrap();
    pool
}

async fn setup_file_sqlite_pool(dir: &TempDir) -> (DbPool, SqlitePoolPair) {
    let db_path = dir.path().join("batch_ingest.db");
    let pair = SqlitePoolPair::open(&db_path).await.unwrap();
    let pool = DbPool::Sqlite(pair.writer.clone());
    migrations::run_migrations(&pool).await.unwrap();
    migrations_perf::run_migrations(&pool).await.unwrap();
    (pool, pair)
}

#[tokio::test]
async fn empty_batches_return_ok_with_zero_writes() {
    let pool = setup_sqlite_pool().await;
    let DbPool::Sqlite(ref sq) = pool else {
        unreachable!()
    };

    let rep = upsert_queue_items_and_entities_batch(&pool, &[], &[], &[])
        .await
        .unwrap();
    assert_eq!(rep, BatchIngestReport::default());

    let rebuild_rep = rebuild_entity_map_batched(&pool, &[], &[], &[], Some("tenant-a"))
        .await
        .unwrap();
    assert_eq!(rebuild_rep, BatchIngestReport::default());

    let (merged_ent, merged_edge) = pre_merge_entities_and_edges(&[], &[]).unwrap();
    assert!(merged_ent.is_empty());
    assert!(merged_edge.is_empty());

    let data_ver_before: i64 = sqlx::query_scalar("SELECT total_changes()")
        .fetch_one(sq)
        .await
        .unwrap();
    let _ = upsert_queue_items_and_entities_batch(&pool, &[], &[], &[])
        .await
        .unwrap();
    let _ = rebuild_entity_map_batched(&pool, &[], &[], &[], None)
        .await
        .unwrap();
    let data_ver_after: i64 = sqlx::query_scalar("SELECT total_changes()")
        .fetch_one(sq)
        .await
        .unwrap();
    assert_eq!(data_ver_before, data_ver_after);
}

#[tokio::test]
async fn batch_ingests_240_alerts_overlapping_entities_edges_fts_and_alert_entities() {
    let dir = TempDir::new().unwrap();
    let (pool, pair) = setup_file_sqlite_pool(&dir).await;
    let DbPool::Sqlite(ref sq) = pool else {
        unreachable!()
    };

    let mut items = Vec::with_capacity(240);
    let mut entities = Vec::new();
    let mut edges = Vec::new();
    for i in 0..240i64 {
        let host = format!("WIN-WKS-{:02}.contoso.example", i % 10);
        let ip = format!("203.0.113.{}", (i % 5) + 10);
        items.push(sample_alert(
            &format!("alert_{i:03}"),
            if i % 2 == 0 {
                "Contoso-Prod"
            } else {
                "contoso-prod"
            },
            vec![
                host.as_str(),
                ip.as_str(),
                host.to_lowercase().as_str(),
                "  ",
            ],
            i,
        ));
        let mut ent = sample_entity(
            &format!("ent_host_{:02}", i % 10),
            "contoso-prod",
            &host,
            if i == 20 { "malicious" } else { "neutral" },
            1,
            i,
        );
        if i == 20 {
            ent.priority = "critical".into();
            ent.bunit = "finance".into();
            ent.owner = "secops".into();
            ent.mapping_status = "mapped".into();
            ent.confidence = 0.95;
        }
        entities.push(ent);
        edges.push(sample_edge(
            &format!("edge_{:02}", i % 5),
            &format!("ent_host_{:02}", i % 10),
            &format!("ent_ip_{:02}", i % 5),
            "contoso-prod",
            1,
            if i % 5 == 0 { "updated evidence" } else { "" },
            i,
        ));
    }

    let rep = upsert_queue_items_and_entities_batch(&pool, &items, &entities, &edges)
        .await
        .unwrap();
    assert_eq!(rep.alerts_upserted, 240);
    assert_eq!(rep.entities_upserted, 10);
    assert_eq!(rep.edges_upserted, 5);
    assert_eq!(rep.alert_entity_links_upserted, 480);

    let queue_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM queue_items")
        .fetch_one(&pair.reader)
        .await
        .unwrap();
    assert_eq!(queue_count, 240);

    let link_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alert_entities")
        .fetch_one(&pair.reader)
        .await
        .unwrap();
    assert_eq!(link_count, 480);

    let sample_tenant: String = sqlx::query_scalar(
        "SELECT tenant_id FROM alert_entities WHERE alert_id = 'alert_000' LIMIT 1",
    )
    .fetch_one(&pair.reader)
    .await
    .unwrap();
    assert_eq!(sample_tenant, "contoso-prod");

    let ent0 = entity_repo::get_entity_by_id(&pool, "ent_host_00")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ent0.sighting_count, 24);
    assert_eq!(ent0.risk_level, "malicious");
    assert_eq!(ent0.priority, "critical");
    assert_eq!(ent0.bunit, "finance");
    assert_eq!(ent0.owner, "secops");
    assert_eq!(ent0.mapping_status, "mapped");
    assert!((ent0.confidence - 0.95).abs() < 1e-9);
    assert_eq!(ent0.first_seen_at, base_time());
    assert_eq!(ent0.last_seen_at, base_time() + Duration::seconds(230));

    let edge0_obs: i64 = sqlx::query_scalar(
        "SELECT observation_count FROM soc_entity_edges WHERE edge_id = 'edge_00'",
    )
    .fetch_one(sq)
    .await
    .unwrap();
    assert_eq!(edge0_obs, 48);

    // FTS5 triggers stay synced on batched inserts.
    let fts_hits: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM queue_items_fts WHERE queue_items_fts MATCH '\"alert_199\"'",
    )
    .fetch_one(&pair.reader)
    .await
    .unwrap();
    assert_eq!(fts_hits, 1);

    // Re-ingesting alert_000 with fewer entities prunes stale alert_entities rows.
    let updated_alert = sample_alert(
        "alert_000",
        "contoso-prod",
        vec!["new-host.contoso.example"],
        300,
    );
    let rep2 = upsert_queue_items_and_entities_batch(&pool, &[updated_alert], &[], &[])
        .await
        .unwrap();
    assert_eq!(rep2.alert_entity_links_upserted, 1);
    let alert0_links: Vec<String> = sqlx::query_scalar(
        "SELECT entity_lower FROM alert_entities WHERE alert_id = 'alert_000' ORDER BY entity_lower",
    )
    .fetch_all(&pair.reader)
    .await
    .unwrap();
    assert_eq!(alert0_links, vec!["new-host.contoso.example"]);
}

#[tokio::test]
async fn batch_preserves_closed_at_non_regression_reopen_assignee_clear_and_notes_merge() {
    let pool = setup_sqlite_pool().await;
    let secret = synthetic_secret();

    // Seed a locally closed alert with a local closeout note and assignee.
    let mut closed = sample_alert(
        "a_closed",
        "contoso-prod",
        vec!["host-a.contoso.example"],
        1,
    );
    closed.status = "custom_end_99".into();
    closed.status_label = "Resolved Benign".into();
    closed.disposition = "benign_positive".into();
    closed.disposition_label = "Authorized".into();
    closed.assignee = "alice".into();
    closed.closed_at = Some(base_time() + Duration::seconds(5));
    closed.closed_by = Some("alice".into());
    closed.notes = vec![AlertNote {
        id: "closeout_note_1111".into(),
        title: String::new(),
        text: "Confirmed benign scanner traffic.".into(),
        author: "alice".into(),
        created_at: "2026-12-19T10:00:05Z".into(),
        source: "splunk_es".into(),
        kind: "comment".into(),
    }];
    queue_repo::upsert_queue_item(&pool, &closed).await.unwrap();

    // Seed a second closed alert that upstream explicitly reopens.
    let mut reopened_seed = sample_alert(
        "a_reopen",
        "contoso-prod",
        vec!["host-b.contoso.example"],
        2,
    );
    reopened_seed.status = "closed".into();
    reopened_seed.closed_at = Some(base_time() + Duration::seconds(6));
    reopened_seed.closed_by = Some("bob".into());
    queue_repo::upsert_queue_item(&pool, &reopened_seed)
        .await
        .unwrap();

    // Seed an alert with assignee that receives explicit empty workflow_assignee_ids.
    let mut assigned = sample_alert("a_clear", "contoso-prod", vec!["host-c.contoso.example"], 3);
    assigned.assignee = "carol".into();
    queue_repo::upsert_queue_item(&pool, &assigned)
        .await
        .unwrap();

    // Incoming batch: tries to regress a_closed to 'open' while sending remote note + secret.
    let mut incoming_closed = sample_alert(
        "a_closed",
        "contoso-prod",
        vec!["host-a.contoso.example"],
        10,
    );
    incoming_closed.status = "open".into();
    incoming_closed.status_label = String::new();
    incoming_closed.disposition = "undetermined".into();
    incoming_closed.assignee = String::new();
    incoming_closed.closed_at = None;
    incoming_closed.closed_by = None;
    incoming_closed.notes = vec![AlertNote {
        id: "mc_key_9001".into(),
        title: format!("Closeout {secret}"),
        text: "Confirmed benign scanner traffic.".into(),
        author: format!("Alice ({secret})"),
        created_at: "2026-12-19T10:00:12Z".into(),
        source: "splunk_mc".into(),
        kind: "note".into(),
    }];

    let mut incoming_reopen = sample_alert(
        "a_reopen",
        "contoso-prod",
        vec!["host-b.contoso.example"],
        11,
    );
    incoming_reopen.status = "in_progress".into();
    incoming_reopen.closed_at = None;
    incoming_reopen.closed_by = None;

    let mut incoming_clear = sample_alert(
        "a_clear",
        "contoso-prod",
        vec!["host-c.contoso.example"],
        12,
    );
    incoming_clear.assignee = String::new();
    incoming_clear.raw_json = serde_json::json!({
        "kibana": { "alert": { "workflow_assignee_ids": [] } }
    });

    upsert_queue_items_and_entities_batch(
        &pool,
        &[incoming_closed, incoming_reopen, incoming_clear],
        &[],
        &[],
    )
    .await
    .unwrap();

    let got_closed = queue_repo::get_queue_item(&pool, "a_closed")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got_closed.status, "custom_end_99");
    assert_eq!(got_closed.status_label, "Resolved Benign");
    assert_eq!(got_closed.disposition, "benign_positive");
    assert_eq!(got_closed.assignee, "alice");
    assert!(got_closed.closed_at.is_some());
    assert_eq!(got_closed.closed_by.as_deref(), Some("alice"));
    assert_eq!(got_closed.notes.len(), 1);
    assert_eq!(got_closed.notes[0].id, "mc_key_9001");
    assert_eq!(got_closed.notes[0].source, "splunk_mc");
    assert!(!got_closed.notes[0].title.contains(&secret));
    assert!(!got_closed.notes[0].author.contains(&secret));
    assert!(got_closed.notes[0].title.contains("[REDACTED_API_KEY]"));
    assert!(got_closed.notes[0].author.contains("[REDACTED_API_KEY]"));

    let got_reopen = queue_repo::get_queue_item(&pool, "a_reopen")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got_reopen.status, "in_progress");
    assert!(got_reopen.closed_at.is_none());
    assert!(got_reopen.closed_by.is_none());

    let got_clear = queue_repo::get_queue_item(&pool, "a_clear")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got_clear.assignee, "");

    // Duplicate alert.id in the same batch preserves closed_at, merges notes, and keeps last alert_entities.
    let mut dup_first = sample_alert("a_dup", "contoso-prod", vec!["old.contoso.example"], 20);
    dup_first.status = "closed".into();
    dup_first.closed_at = Some(base_time() + Duration::seconds(20));
    dup_first.closed_by = Some("dana".into());
    dup_first.notes = vec![AlertNote {
        id: "n_dup_1".into(),
        title: String::new(),
        text: "First note in batch".into(),
        author: "dana".into(),
        created_at: "2026-12-19T10:00:20Z".into(),
        source: "splunk_es".into(),
        kind: "comment".into(),
    }];
    let mut dup_second = sample_alert("a_dup", "contoso-prod", vec!["new.contoso.example"], 21);
    dup_second.status = "open".into();
    dup_second.closed_at = None;
    dup_second.notes = vec![AlertNote {
        id: "n_dup_2".into(),
        title: String::new(),
        text: "Second note in batch".into(),
        author: "eve".into(),
        created_at: "2026-12-19T10:00:21Z".into(),
        source: "splunk_mc".into(),
        kind: "note".into(),
    }];
    upsert_queue_items_and_entities_batch(&pool, &[dup_first, dup_second], &[], &[])
        .await
        .unwrap();
    let got_dup = queue_repo::get_queue_item(&pool, "a_dup")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got_dup.status, "closed");
    assert!(got_dup.closed_at.is_some());
    assert_eq!(got_dup.notes.len(), 2);
    let DbPool::Sqlite(ref sq) = pool else {
        unreachable!()
    };
    let dup_links: Vec<String> = sqlx::query_scalar(
        "SELECT entity_lower FROM alert_entities WHERE alert_id = 'a_dup' ORDER BY entity_lower",
    )
    .fetch_all(sq)
    .await
    .unwrap();
    assert_eq!(dup_links, vec!["new.contoso.example"]);
}

#[tokio::test]
async fn cross_tenant_entity_and_edge_collision_rolls_back_entire_batch_fail_closed() {
    let pool = setup_sqlite_pool().await;
    let DbPool::Sqlite(ref sq) = pool else {
        unreachable!()
    };

    // Case 1: In-batch cross-tenant entity collision.
    let e_a = sample_entity("ent_shared", "tenant-a", "srv-1.example", "neutral", 1, 1);
    let e_b = sample_entity("ent_shared", "tenant-b", "srv-1.example", "neutral", 1, 2);
    let err = pre_merge_entities_and_edges(&[e_a, e_b], &[]).unwrap_err();
    assert!(matches!(err, StorageError::Validation(_)), "got {err:?}");
    assert!(err.to_string().to_lowercase().contains("cross-tenant"));

    // Case 2: In-batch cross-tenant edge collision.
    let ed_a = sample_edge("edge_shared", "e1", "e2", "tenant-a", 1, "a", 1);
    let ed_b = sample_edge("edge_shared", "e1", "e2", "tenant-b", 1, "b", 2);
    let err = pre_merge_entities_and_edges(&[], &[ed_a, ed_b]).unwrap_err();
    assert!(matches!(err, StorageError::Validation(_)), "got {err:?}");
    assert!(err.to_string().to_lowercase().contains("cross-tenant"));

    // Case 3: Collision against existing DB entity aborts and rolls back alerts, entities, edges, links.
    let existing = sample_entity("ent_tenant_a", "tenant-a", "srv-a.example", "neutral", 1, 0);
    entity_repo::upsert_entity(&pool, &existing).await.unwrap();

    let items = vec![
        sample_alert("rollback_alert_1", "tenant-b", vec!["x.example"], 10),
        sample_alert("rollback_alert_2", "tenant-b", vec!["y.example"], 11),
    ];
    let entities = vec![
        sample_entity("ent_valid_b", "tenant-b", "valid.example", "neutral", 1, 10),
        sample_entity(
            "ent_tenant_a",
            "tenant-b",
            "hijack.example",
            "malicious",
            5,
            11,
        ),
    ];
    let edges = vec![sample_edge(
        "edge_valid_b",
        "ent_valid_b",
        "ent_other",
        "tenant-b",
        1,
        "ev",
        10,
    )];

    let err = upsert_queue_items_and_entities_batch(&pool, &items, &entities, &edges)
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::Validation(_)), "got {err:?}");
    assert!(err.to_string().to_lowercase().contains("cross-tenant"));

    let alerts_left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM queue_items")
        .fetch_one(sq)
        .await
        .unwrap();
    let links_left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alert_entities")
        .fetch_one(sq)
        .await
        .unwrap();
    let entities_left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM soc_entities")
        .fetch_one(sq)
        .await
        .unwrap();
    let edges_left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM soc_entity_edges")
        .fetch_one(sq)
        .await
        .unwrap();
    assert_eq!(alerts_left, 0, "alerts must roll back completely");
    assert_eq!(links_left, 0, "alert_entities must roll back completely");
    assert_eq!(
        entities_left, 1,
        "only pre-existing tenant-a entity may remain"
    );
    assert_eq!(edges_left, 0, "edges must roll back completely");
    let kept = entity_repo::get_entity_by_id(&pool, "ent_tenant_a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept.tenant_id, "tenant-a");
    assert_eq!(kept.sighting_count, 1);

    // Case 4: Collision against existing DB edge aborts and rolls back.
    let existing_edge = sample_edge(
        "edge_tenant_a",
        "ent_tenant_a",
        "ent_z",
        "tenant-a",
        1,
        "orig",
        0,
    );
    entity_repo::upsert_edge(&pool, &existing_edge)
        .await
        .unwrap();
    let err = upsert_queue_items_and_entities_batch(
        &pool,
        &items,
        &[sample_entity(
            "ent_valid_b",
            "tenant-b",
            "valid.example",
            "neutral",
            1,
            10,
        )],
        &[sample_edge(
            "edge_tenant_a",
            "ent_valid_b",
            "ent_z",
            "tenant-b",
            1,
            "spoof",
            12,
        )],
    )
    .await
    .unwrap_err();
    assert!(matches!(err, StorageError::Validation(_)), "got {err:?}");
    assert!(err.to_string().to_lowercase().contains("cross-tenant"));
    let alerts_after_edge_fail: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM queue_items")
        .fetch_one(sq)
        .await
        .unwrap();
    assert_eq!(alerts_after_edge_fail, 0);

    // Case 5 (M-01): Existing queue_items.id collision (with empty notes!) aborts and rolls back.
    let existing_alert = sample_alert("alert_tenant_a", "tenant-a", vec!["orig-a.example"], 0);
    upsert_queue_items_and_entities_batch(&pool, std::slice::from_ref(&existing_alert), &[], &[])
        .await
        .unwrap();
    let mut spoof_alert = sample_alert("alert_tenant_a", "tenant-b", vec!["hijack.example"], 5);
    spoof_alert.notes = vec![];
    let bystander_alert = sample_alert("alert_bystander_b", "tenant-b", vec!["b.example"], 6);
    let err = upsert_queue_items_and_entities_batch(
        &pool,
        &[bystander_alert, spoof_alert],
        &[sample_entity(
            "ent_bystander_b",
            "tenant-b",
            "bystander.example",
            "neutral",
            1,
            6,
        )],
        &[],
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, StorageError::Validation(ref m) if m.contains("Cross-tenant queue_items.id collision")),
        "got {err:?}"
    );
    let kept_alert = queue_repo::get_queue_item(&pool, "alert_tenant_a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept_alert.tenant_id, "tenant-a");
    let kept_links: Vec<String> = sqlx::query_scalar(
        "SELECT entity_lower FROM alert_entities WHERE alert_id = 'alert_tenant_a'",
    )
    .fetch_all(sq)
    .await
    .unwrap();
    assert_eq!(kept_links, vec!["orig-a.example"]);
    assert!(queue_repo::get_queue_item(&pool, "alert_bystander_b")
        .await
        .unwrap()
        .is_none());
    assert!(entity_repo::get_entity_by_id(&pool, "ent_bystander_b")
        .await
        .unwrap()
        .is_none());

    // Case 6 (M-01): Intra-batch duplicate queue_items.id with mismatched tenant_id rolls back.
    let dup_a = sample_alert("alert_in_batch_dup", "tenant-a", vec!["a.example"], 1);
    let dup_b = sample_alert("alert_in_batch_dup", "tenant-b", vec!["b.example"], 2);
    let err = upsert_queue_items_and_entities_batch(&pool, &[dup_a, dup_b], &[], &[])
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::Validation(ref m) if m.contains("Cross-tenant queue_items.id collision")),
        "got {err:?}"
    );
    assert!(queue_repo::get_queue_item(&pool, "alert_in_batch_dup")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn rebuild_entity_map_batched_pre_merges_preserves_accepted_dismissed_and_prunes_stale_open()
{
    let pool = setup_sqlite_pool().await;
    let DbPool::Sqlite(ref sq) = pool else {
        unreachable!()
    };

    // Seed existing suggestions in tenant-a and tenant-b.
    let seed_suggestions = vec![
        sample_suggestion(
            "sug_keep_accepted",
            "tenant-a",
            "ent_1",
            "Old accepted",
            "accepted",
        ),
        sample_suggestion(
            "sug_keep_dismissed",
            "tenant-a",
            "ent_1",
            "Old dismissed",
            "dismissed",
        ),
        sample_suggestion("sug_stale_open", "tenant-a", "ent_1", "Stale open", "open"),
        sample_suggestion(
            "sug_stale_pending",
            "tenant-a",
            "ent_1",
            "Stale pending",
            "pending",
        ),
        sample_suggestion("sug_still_open", "tenant-a", "ent_1", "Open v1", "open"),
        sample_suggestion(
            "sug_other_tenant_open",
            "tenant-b",
            "ent_b",
            "Tenant B open",
            "open",
        ),
    ];
    {
        let mut tx = sq.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let (upserted, pruned) =
            upsert_entity_suggestions_tx(StorageTx::Sqlite(&mut tx), &seed_suggestions, None)
                .await
                .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(upserted, 6);
        assert_eq!(pruned, 0);
    }

    // Duplicate entities/edges in batch + updated accepted/dismissed/still-open + new suggestion.
    let entities = vec![
        sample_entity(
            "ent_1",
            "tenant-a",
            "host-01.contoso.example",
            "neutral",
            1,
            1,
        ),
        sample_entity(
            "ent_1",
            "tenant-a",
            "host-01.contoso.example",
            "suspicious",
            2,
            10,
        ),
    ];
    let edges = vec![
        sample_edge("ed_1", "ent_1", "ent_2", "tenant-a", 1, "", 1),
        sample_edge("ed_1", "ent_1", "ent_2", "tenant-a", 3, "proc launch", 20),
    ];
    let incoming_suggestions = vec![
        sample_suggestion(
            "sug_keep_accepted",
            "tenant-a",
            "ent_1",
            "Updated accepted",
            "open",
        ),
        sample_suggestion(
            "sug_keep_dismissed",
            "tenant-a",
            "ent_1",
            "Updated dismissed",
            "open",
        ),
        sample_suggestion("sug_still_open", "tenant-a", "ent_1", "Open v2", "open"),
        sample_suggestion("sug_new_open", "tenant-a", "ent_1", "Brand new", "open"),
    ];

    let rep = rebuild_entity_map_batched(
        &pool,
        &entities,
        &edges,
        &incoming_suggestions,
        Some("tenant-a"),
    )
    .await
    .unwrap();
    assert_eq!(rep.entities_upserted, 1);
    assert_eq!(rep.edges_upserted, 1);
    assert_eq!(rep.suggestions_upserted, 4);
    assert_eq!(rep.suggestions_pruned, 2);

    let ent = entity_repo::get_entity_by_id(&pool, "ent_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ent.sighting_count, 3);
    assert_eq!(ent.risk_level, "suspicious");
    assert_eq!(ent.aliases.len(), 2);

    let edge_row = sqlx::query(
        "SELECT observation_count, evidence_summary FROM soc_entity_edges WHERE edge_id = 'ed_1'",
    )
    .fetch_one(sq)
    .await
    .unwrap();
    assert_eq!(edge_row.get::<i64, _>("observation_count"), 4);
    assert_eq!(edge_row.get::<String, _>("evidence_summary"), "proc launch");

    // Accepted and dismissed statuses preserved while titles refreshed.
    let acc = static_context_repo::get_entity_suggestion_by_id(&pool, "sug_keep_accepted")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(acc.status, "accepted");
    assert_eq!(acc.title, "Updated accepted");

    let dis = static_context_repo::get_entity_suggestion_by_id(&pool, "sug_keep_dismissed")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dis.status, "dismissed");
    assert_eq!(dis.title, "Updated dismissed");

    // Stale open/pending in tenant-a pruned; active open updated; new open inserted.
    assert!(
        static_context_repo::get_entity_suggestion_by_id(&pool, "sug_stale_open")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        static_context_repo::get_entity_suggestion_by_id(&pool, "sug_stale_pending")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        static_context_repo::get_entity_suggestion_by_id(&pool, "sug_still_open")
            .await
            .unwrap()
            .unwrap()
            .title,
        "Open v2"
    );
    assert!(
        static_context_repo::get_entity_suggestion_by_id(&pool, "sug_new_open")
            .await
            .unwrap()
            .is_some()
    );
    // Tenant B suggestion untouched!
    assert!(
        static_context_repo::get_entity_suggestion_by_id(&pool, "sug_other_tenant_open")
            .await
            .unwrap()
            .is_some()
    );

    // Cross-tenant suggestion collision inside rebuild rolls back entities/edges/suggestions.
    let spoof_sug = sample_suggestion(
        "sug_other_tenant_open",
        "tenant-a",
        "ent_1",
        "Hijack",
        "open",
    );
    let err = rebuild_entity_map_batched(
        &pool,
        &[sample_entity(
            "ent_should_rollback",
            "tenant-a",
            "rb.example",
            "neutral",
            1,
            50,
        )],
        &[],
        &[spoof_sug],
        Some("tenant-a"),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, StorageError::Validation(_)), "got {err:?}");
    assert!(err.to_string().to_lowercase().contains("cross-tenant"));
    assert!(entity_repo::get_entity_by_id(&pool, "ent_should_rollback")
        .await
        .unwrap()
        .is_none());
}

#[test]
fn postgres_chunked_unnest_sql_builders_are_parameterized_and_injection_safe() {
    assert_eq!(PG_CHUNK_SIZE, 250);
    const {
        assert!(PG_CHUNK_SIZE > 0 && PG_CHUNK_SIZE <= 500);
    }

    let q_normal = build_pg_upsert_queue_items_sql(false);
    let q_clear = build_pg_upsert_queue_items_sql(true);
    assert!(q_normal.contains("UNNEST("));
    assert!(q_normal.contains("$1::text[]"));
    assert!(q_normal.contains("$29::text[]"));
    assert!(q_normal.contains("$16::int4[]"));
    assert!(q_normal.contains("ON CONFLICT(id) DO UPDATE SET"));
    assert!(q_normal.contains("queue_items.closed_at IS NOT NULL"));
    assert!(q_normal.contains("EXCLUDED.assignee <> ''"));
    assert!(!q_clear.contains("EXCLUDED.assignee <> ''"));
    assert!(q_clear.contains("assignee=EXCLUDED.assignee"));
    assert!(q_clear.contains("queue_items.closed_at IS NOT NULL"));

    for sql in [
        PG_UPSERT_ENTITIES_UNNEST_SQL,
        PG_UPSERT_EDGES_UNNEST_SQL,
        PG_UPSERT_ALERT_ENTITIES_UNNEST_SQL,
        PG_UPSERT_SUGGESTIONS_UNNEST_SQL,
    ] {
        assert!(sql.contains("UNNEST("), "expected UNNEST in: {sql}");
        assert!(
            sql.contains("ON CONFLICT"),
            "expected ON CONFLICT in: {sql}"
        );
        assert!(!sql.contains(';'), "unexpected semicolon in: {sql}");
        assert!(
            !sql.contains("?1"),
            "unexpected SQLite placeholder in: {sql}"
        );
    }
    assert!(PG_UPSERT_ENTITIES_UNNEST_SQL.contains("$19::text[]"));
    assert!(PG_UPSERT_ENTITIES_UNNEST_SQL.contains("$9::float8[]"));
    assert!(PG_UPSERT_ENTITIES_UNNEST_SQL.contains("$10::bigint[]"));
    assert!(PG_UPSERT_EDGES_UNNEST_SQL.contains("$11::text[]"));
    assert!(PG_UPSERT_EDGES_UNNEST_SQL.contains("$9::bigint[]"));
    assert!(PG_UPSERT_SUGGESTIONS_UNNEST_SQL.contains("$16::text[]"));
    assert!(!PG_UPSERT_SUGGESTIONS_UNNEST_SQL.contains("status=EXCLUDED.status"));

    assert!(PG_SELECT_QUEUE_NOTES_BATCH_SQL.contains("ANY($1::text[])"));
    assert!(PG_SELECT_QUEUE_NOTES_BATCH_SQL.contains("tenant_id"));
    assert!(PG_SELECT_QUEUE_NOTES_BATCH_SQL.contains("FOR UPDATE"));
    assert!(!PG_UPSERT_QUEUE_ITEMS_UNNEST_SQL.contains("tenant_id=EXCLUDED.tenant_id"));
    assert!(
        !PG_UPSERT_QUEUE_ITEMS_CLEAR_ASSIGNEE_UNNEST_SQL.contains("tenant_id=EXCLUDED.tenant_id")
    );
    assert!(PG_SELECT_ENTITY_TENANTS_SQL.contains("ANY($1::text[])"));
    assert!(PG_SELECT_EDGE_TENANTS_SQL.contains("ANY($1::text[])"));
    assert!(PG_SELECT_SUGGESTION_TENANTS_SQL.contains("ANY($1::text[])"));
    assert!(PG_DELETE_ALERT_ENTITIES_BY_ALERT_IDS_SQL.contains("ANY($1::text[])"));
    assert!(PG_DELETE_SUGGESTIONS_BY_IDS_SQL.contains("ANY($1::text[])"));
}
