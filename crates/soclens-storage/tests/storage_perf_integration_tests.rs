//! End-to-end integration tests for Plan 1 Task 8 shared runtime wiring:
//! split SQLite pools + `SqliteFastEngine` activation, clean shutdown/checkpoint,
//! v7 bootstrap, repo parity, atomic batch rollback, tenant isolation, and
//! live-chat tick throttling.

use chrono::{TimeZone, Utc};
use soclens_core::entity_map::{EntityKind, SocEntity, SocEntityEdge};
use soclens_core::static_context::{StaticContextEntry, StaticContextKind};
use soclens_core::{AlertQueueItem, AlertSource, ChatMessage, SocLearningEntry};
use soclens_storage::embeddings_repo::{self, f32_slice_to_bytes, EmbeddingVectorRecord};
use soclens_storage::migrations::{self, CURRENT_SCHEMA_VERSION};
use soclens_storage::perf::migrations_perf;
use soclens_storage::perf::pg_fast::{should_persist_live_chat_tick, LiveChatFlushReason};
use soclens_storage::perf::pool_config::lookup_sqlite_perf;
use soclens_storage::perf::rusqlite_engine::SqliteFastEngine;
use soclens_storage::{
    channels_repo, entity_repo, knowledge_repo, queue_repo, static_context_repo, DbPool,
    StorageEngine,
};
use std::path::Path;
use tempfile::TempDir;

fn sample_alert(id: &str, tenant_id: &str, title: &str, entities: Vec<&str>) -> AlertQueueItem {
    let ts = Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap();
    AlertQueueItem {
        id: id.into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SplunkEs,
        external_id: format!("EXT-{id}"),
        title: title.into(),
        severity: "high".into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        assignee: String::new(),
        tenant_id: tenant_id.into(),
        entities: entities.into_iter().map(str::to_string).collect(),
        summary: format!("Summary for {title}"),
        raw_json: serde_json::json!({ "alert_id": id }),
        occurred_at: ts,
        updated_at: ts,
        unread: true,
        ..AlertQueueItem::default()
    }
}

fn sample_entity(id: &str, tenant_id: &str, name: &str) -> SocEntity {
    let ts = Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap();
    SocEntity {
        entity_id: id.into(),
        entity_type: EntityKind::Host,
        canonical_name: name.into(),
        display_name: name.into(),
        tenant_id: tenant_id.into(),
        aliases: vec![],
        attributes: serde_json::json!({}),
        source: "alert".into(),
        confidence: 0.9,
        sighting_count: 1,
        risk_level: "suspicious".into(),
        priority: "high".into(),
        category_tags: vec![],
        bunit: String::new(),
        owner: String::new(),
        mapping_status: "unmapped".into(),
        source_platforms: vec!["splunk".into()],
        first_seen_at: ts,
        last_seen_at: ts,
    }
}

#[tokio::test]
async fn file_backed_sqlite_activates_split_pools_fast_engine_and_clean_shutdown() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("runtime_wired.db");

    let mem = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .expect("memory sqlite");
    assert!(
        !mem.has_fast_engine(),
        ":memory: SQLite must keep fast engine disabled"
    );
    mem.shutdown().await;

    let engine = StorageEngine::connect_sqlite_with_options(&db_path, false)
        .await
        .expect("file sqlite");
    assert!(
        engine.has_fast_engine(),
        "file-backed SQLite must activate SqliteFastEngine"
    );

    let DbPool::Sqlite(writer) = &engine.pool else {
        panic!("expected sqlite pool");
    };
    let (read_pool, reg_path, is_mem, fast_any) =
        lookup_sqlite_perf(writer).expect("sqlite perf registry entry must be populated");
    assert!(!is_mem);
    assert_eq!(reg_path, db_path);
    let fast_engine = fast_any
        .expect("fast engine registered")
        .downcast::<SqliteFastEngine>()
        .expect("downcast SqliteFastEngine");

    let query_only: i64 = sqlx::query_scalar("PRAGMA query_only")
        .fetch_one(&read_pool)
        .await
        .expect("query_only pragma");
    assert_eq!(query_only, 1, "read pool must enforce PRAGMA query_only=ON");

    let write_err = sqlx::query("CREATE TABLE should_fail (id TEXT PRIMARY KEY)")
        .execute(&read_pool)
        .await;
    assert!(write_err.is_err(), "read pool must reject DDL/writes");

    // Seed a write so WAL has frames before shutdown.
    let alert = sample_alert(
        "al_ckpt",
        "tenant-a",
        "Checkpoint Alert",
        vec!["host-a.example"],
    );
    queue_repo::upsert_queue_item(&engine.pool, &alert)
        .await
        .unwrap();

    // Clone shares the engine; calling shutdown twice must be idempotent.
    let clone = engine.clone();
    engine.shutdown().await;
    clone.shutdown().await;

    assert!(
        lookup_sqlite_perf(writer).is_none(),
        "shutdown must unregister sqlite perf entry"
    );
    assert!(
        fast_engine.is_shut_down(),
        "shutdown must stop SqliteFastEngine"
    );
    let err = fast_engine
        .write(|tx| {
            tx.execute("SELECT 1", [])
                .map(|_| ())
                .map_err(|e| soclens_storage::StorageError::Validation(e.to_string()))
        })
        .await;
    assert!(
        err.is_err(),
        "fast engine must reject writes after shutdown"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [
            db_path.clone(),
            db_path.with_extension("db-wal"),
            db_path.with_extension("db-shm"),
        ] {
            if path.exists() {
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "SQLite file {path:?} must remain 0600");
            }
        }
    }
    let wal_path = std::path::PathBuf::from(format!("{}-wal", db_path.display()));
    if wal_path.exists() {
        let len = std::fs::metadata(&wal_path).unwrap().len();
        assert_eq!(len, 0, "shutdown must truncate WAL file");
    }
}

#[tokio::test]
async fn migration_v7_is_applied_and_supports_query_only_fast_path() {
    assert_eq!(CURRENT_SCHEMA_VERSION, 7);
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("mig_v7.db");
    let engine = StorageEngine::connect_sqlite_with_options(&db_path, false)
        .await
        .unwrap();

    assert!(
        migrations_perf::is_applied(&engine.pool).await.unwrap(),
        "v7 migration must be marked applied"
    );
    let DbPool::Sqlite(sq) = &engine.pool else {
        panic!("expected sqlite");
    };
    let has_v7: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM schema_migrations WHERE version = 7")
            .fetch_one(sq)
            .await
            .unwrap();
    assert_eq!(has_v7, 1);

    for tbl in ["alert_entities", "queue_items_fts"] {
        let exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        )
        .bind(tbl)
        .fetch_one(sq)
        .await
        .unwrap();
        assert_eq!(exists, 1, "missing v7 table {tbl}");
    }

    // Re-running migrations under query_only=ON must succeed with zero DDL.
    sqlx::query("PRAGMA query_only = ON")
        .execute(sq)
        .await
        .unwrap();
    migrations::run_migrations(&engine.pool)
        .await
        .expect("v7 zero-DDL fast path");
    sqlx::query("PRAGMA query_only = OFF")
        .execute(sq)
        .await
        .unwrap();

    engine.shutdown().await;
}

#[tokio::test]
async fn repo_wiring_parity_batch_rollback_and_tenant_isolation() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("repo_parity.db");
    let engine = StorageEngine::connect_sqlite_with_options(&db_path, false)
        .await
        .unwrap();

    // 1. Atomic batched alert + entity upsert + alert_entities + FTS5.
    let a1 = sample_alert(
        "al_1",
        "tenant-a",
        "Suspicious Mimikatz on host-alpha",
        vec!["host-alpha.example", "203.0.113.10"],
    );
    let a2 = sample_alert(
        "al_2",
        "tenant-b",
        "Benign scan on host-beta",
        vec!["host-beta.example", "203.0.113.20"],
    );
    let e1 = sample_entity("ent_host_a", "tenant-a", "host-alpha.example");
    let e2 = sample_entity("ent_host_b", "tenant-b", "host-beta.example");
    let report = queue_repo::upsert_queue_items_and_entities_batch(
        &engine.pool,
        &[a1.clone(), a2.clone()],
        &[e1.clone(), e2.clone()],
        &[],
    )
    .await
    .expect("batch upsert");
    assert_eq!(report.alerts_upserted, 2);
    assert_eq!(report.entities_upserted, 2);
    assert_eq!(report.alert_entity_links_upserted, 4);

    let listed = queue_repo::list_queue_items(&engine.pool, "ws_default")
        .await
        .unwrap();
    assert_eq!(listed.len(), 2);

    // Cross-tenant entity_id collision must roll back the entire batch atomically.
    let colliding_alert = sample_alert("al_rollback", "tenant-b", "Should rollback", vec![]);
    let colliding_entity = sample_entity("ent_host_a", "tenant-b", "host-alpha.example");
    let err = queue_repo::upsert_queue_items_and_entities_batch(
        &engine.pool,
        &[colliding_alert],
        &[colliding_entity],
        &[],
    )
    .await;
    assert!(
        err.is_err(),
        "cross-tenant entity_id collision must fail closed"
    );
    assert!(
        queue_repo::get_queue_item(&engine.pool, "al_rollback")
            .await
            .unwrap()
            .is_none(),
        "rolled-back alert must not persist"
    );

    // 2. Cross-tenant edge_id collision must roll back atomically too.
    let edge_a = SocEntityEdge {
        edge_id: "edge_shared".into(),
        src_entity_id: "ent_host_a".into(),
        rel_type: "communicated_with".into(),
        dst_entity_id: "ent_host_a".into(),
        tenant_id: "tenant-a".into(),
        source: "alert".into(),
        evidence_summary: "initial".into(),
        confidence: 0.9,
        observation_count: 1,
        first_seen_at: Utc::now(),
        last_seen_at: Utc::now(),
    };
    queue_repo::upsert_queue_items_and_entities_batch(
        &engine.pool,
        &[],
        &[],
        std::slice::from_ref(&edge_a),
    )
    .await
    .unwrap();
    let mut edge_b = edge_a;
    edge_b.tenant_id = "tenant-b".into();
    let edge_err = queue_repo::upsert_queue_items_and_entities_batch(
        &engine.pool,
        &[sample_alert(
            "al_edge_rb",
            "tenant-b",
            "Rollback edge",
            vec![],
        )],
        &[],
        &[edge_b],
    )
    .await;
    assert!(
        edge_err.is_err(),
        "cross-tenant edge_id collision must fail closed"
    );
    assert!(queue_repo::get_queue_item(&engine.pool, "al_edge_rb")
        .await
        .unwrap()
        .is_none());

    // 3. Entity/edge/neighborhood tenant isolation.
    let ents_a = entity_repo::list_entities(&engine.pool, Some("tenant-a"), None, None, 50)
        .await
        .unwrap();
    assert_eq!(ents_a.len(), 1);
    assert_eq!(ents_a[0].entity_id, "ent_host_a");
    let edges_a = entity_repo::list_edges_for_tenant(&engine.pool, Some("tenant-a"), 50)
        .await
        .unwrap();
    assert_eq!(edges_a.len(), 1);
    let edges_b = entity_repo::list_edges_for_tenant(&engine.pool, Some("tenant-b"), 50)
        .await
        .unwrap();
    assert!(edges_b.is_empty());
    let nb_a = entity_repo::get_entity_neighborhood(&engine.pool, "ent_host_a", Some("tenant-a"))
        .await
        .unwrap()
        .expect("neighborhood for tenant-a");
    assert!(nb_a.linked_alerts.iter().any(|a| a.id == "al_1"));
    assert!(!nb_a.linked_alerts.iter().any(|a| a.id == "al_2"));

    // 4. Chat probes & list_chat_messages fast path.
    assert!(
        !channels_repo::has_any_chat_message(&engine.pool, "channel", "ch_1", "default")
            .await
            .unwrap()
    );
    let m_asst = ChatMessage {
        id: "m0".into(),
        scope_type: "channel".into(),
        scope_id: "ch_1".into(),
        sub_id: "default".into(),
        tenant_id: "tenant-a".into(),
        role: "assistant".into(),
        author: "bot".into(),
        content: "Welcome".into(),
        thinking_steps: vec![],
        tool_calls: vec![],
        matched_findings: vec![],
        sigma_card: None,
        learning_proposal: None,
        created_at: Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap(),
    };
    let m_user = ChatMessage {
        id: "m1".into(),
        role: "user".into(),
        author: "alice".into(),
        content: "Investigate host-alpha".into(),
        created_at: Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 1).unwrap(),
        ..m_asst.clone()
    };
    channels_repo::append_chat_message(&engine.pool, &m_asst)
        .await
        .unwrap();
    channels_repo::append_chat_message(&engine.pool, &m_user)
        .await
        .unwrap();
    assert!(
        channels_repo::has_any_chat_message(&engine.pool, "channel", "ch_1", "default")
            .await
            .unwrap()
    );
    assert_eq!(
        channels_repo::get_first_user_message_content(&engine.pool, "channel", "ch_1", "default")
            .await
            .unwrap()
            .as_deref(),
        Some("Investigate host-alpha")
    );
    let msgs = channels_repo::list_chat_messages(&engine.pool, "channel", "ch_1", "default")
        .await
        .unwrap();
    assert_eq!(msgs.len(), 2);

    // 5. Learnings approved-only + tenant isolation.
    for (id, tid, status) in [
        ("l_app_a", "tenant-a", "approved"),
        ("l_pend_a", "tenant-a", "pending"),
        ("l_app_b", "tenant-b", "approved"),
        ("l_app_g", "global", "approved"),
    ] {
        knowledge_repo::upsert_learning(
            &engine.pool,
            &SocLearningEntry {
                id: id.into(),
                tenant_id: tid.into(),
                category: "fp".into(),
                title: format!("Title {id}"),
                lesson: format!("Lesson {id}"),
                status: status.into(),
                source: "manual".into(),
                created_at: Utc::now(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    }
    let app_a =
        knowledge_repo::query_relevant_learnings(&engine.pool, Some("tenant-a"), Some("approved"))
            .await
            .unwrap();
    let app_a_ids: Vec<&str> = app_a.iter().map(|l| l.id.as_str()).collect();
    assert!(app_a_ids.contains(&"l_app_a"));
    assert!(app_a_ids.contains(&"l_app_g"));
    assert!(!app_a_ids.contains(&"l_pend_a"));
    assert!(!app_a_ids.contains(&"l_app_b"));

    let app_g =
        knowledge_repo::query_relevant_learnings(&engine.pool, Some("global"), Some("approved"))
            .await
            .unwrap();
    assert_eq!(app_g.len(), 1);
    assert_eq!(app_g[0].id, "l_app_g");

    // 6. Static context tenant isolation.
    static_context_repo::upsert_static_context(
        &engine.pool,
        &StaticContextEntry {
            id: "sc_a".into(),
            tenant_id: "tenant-a".into(),
            kind: StaticContextKind::AssetIdentity,
            key: "host-alpha.example".into(),
            title: "Alpha Host".into(),
            body: "Prod app".into(),
            priority: "high".into(),
            category_tags: vec![],
            bunit: "eng".into(),
            owner: "ops".into(),
            expected_ips: vec![],
            expected_processes: vec![],
            aliases: vec![],
            predicates: vec![],
            source: "manual_ui".into(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        },
    )
    .await
    .unwrap();
    static_context_repo::upsert_static_context(
        &engine.pool,
        &StaticContextEntry {
            id: "sc_b".into(),
            tenant_id: "tenant-b".into(),
            kind: StaticContextKind::AssetIdentity,
            key: "host-beta.example".into(),
            title: "Beta Host".into(),
            body: "Prod db".into(),
            priority: "high".into(),
            category_tags: vec![],
            bunit: "fin".into(),
            owner: "dba".into(),
            expected_ips: vec![],
            expected_processes: vec![],
            aliases: vec![],
            predicates: vec![],
            source: "manual_ui".into(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        },
    )
    .await
    .unwrap();
    let sc_global =
        static_context_repo::list_static_context(&engine.pool, Some("global"), None, None, 20)
            .await
            .unwrap();
    assert!(sc_global.is_empty());
    let sc_a =
        static_context_repo::list_static_context(&engine.pool, Some("tenant-a"), None, None, 20)
            .await
            .unwrap();
    assert_eq!(sc_a.len(), 1);
    assert_eq!(sc_a[0].id, "sc_a");

    // 7. Batched embedding lookup tenant/model isolation.
    embeddings_repo::upsert_embedding_vector(
        &engine.pool,
        &EmbeddingVectorRecord {
            entity_kind: "learning".into(),
            entity_id: "e1".into(),
            tenant_id: "tenant-a".into(),
            model_id: "m1".into(),
            content_hash: "h1".into(),
            vector_bytes: f32_slice_to_bytes(&[1.0, 2.0]),
            updated_at: Utc::now(),
        },
    )
    .await
    .unwrap();
    embeddings_repo::upsert_embedding_vector(
        &engine.pool,
        &EmbeddingVectorRecord {
            entity_kind: "learning".into(),
            entity_id: "e2".into(),
            tenant_id: "tenant-b".into(),
            model_id: "m1".into(),
            content_hash: "h2".into(),
            vector_bytes: f32_slice_to_bytes(&[9.0, 9.0]),
            updated_at: Utc::now(),
        },
    )
    .await
    .unwrap();
    let batch = embeddings_repo::get_embedding_vectors_batch(
        &engine.pool,
        "tenant-a",
        "learning",
        "m1",
        &["e1".into(), "e2".into()],
    )
    .await
    .unwrap();
    assert_eq!(batch.len(), 1);
    assert_eq!(batch.get("e1"), Some(&vec![1.0, 2.0]));

    // 8. Live-chat tick throttling across SQLite vs PostgreSQL.
    assert!(!should_persist_live_chat_tick(
        &engine.pool,
        LiveChatFlushReason::PeriodicTick
    ));
    assert!(should_persist_live_chat_tick(
        &engine.pool,
        LiveChatFlushReason::Start
    ));
    assert!(should_persist_live_chat_tick(
        &engine.pool,
        LiveChatFlushReason::ToolEvent
    ));
    assert!(should_persist_live_chat_tick(
        &engine.pool,
        LiveChatFlushReason::Final
    ));
    let (tx, _) = tokio::sync::broadcast::channel(4);
    let lazy_pg = StorageEngine::new_lazy_postgres_for_test(tx);
    assert!(should_persist_live_chat_tick(
        &lazy_pg.pool,
        LiveChatFlushReason::PeriodicTick
    ));

    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_begin_immediate_writes_succeed_without_busy_snapshot() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("concurrent.db");
    let engine = StorageEngine::connect_sqlite_with_options(&db_path, false)
        .await
        .unwrap();

    let mut set = tokio::task::JoinSet::new();
    for i in 0..16 {
        let pool = engine.pool.clone();
        set.spawn(async move {
            let alert = sample_alert(
                &format!("al_c_{i}"),
                "tenant-a",
                &format!("Concurrent {i}"),
                vec!["host-c.example"],
            );
            queue_repo::upsert_queue_item(&pool, &alert).await.unwrap();
            knowledge_repo::upsert_learning(
                &pool,
                &SocLearningEntry {
                    id: format!("l_c_{i}"),
                    tenant_id: "tenant-a".into(),
                    category: "hunt".into(),
                    title: format!("Concurrent Lesson {i}"),
                    lesson: format!("Body {i}"),
                    status: "approved".into(),
                    source: "manual".into(),
                    created_at: Utc::now(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        });
    }
    while let Some(res) = set.join_next().await {
        res.expect("concurrent writer task panicked");
    }

    let alerts = queue_repo::list_queue_items(&engine.pool, "ws_default")
        .await
        .unwrap();
    assert_eq!(alerts.len(), 16);
    engine.shutdown().await;
}

#[tokio::test]
async fn m02_entity_neighborhood_fails_closed_on_invalid_needles_and_l04_rejects_parent_dir() {
    use soclens_storage::perf::pool_config::SqlitePoolPair;
    use soclens_storage::StorageError;

    // L-04: SqlitePoolPair::open rejects path traversal (`..`) fail-closed.
    let dir = TempDir::new().unwrap();
    let bad_path = dir.path().join("..").join("escape.db");
    let err = match SqlitePoolPair::open(&bad_path).await {
        Ok(_) => panic!("path with '..' must be rejected"),
        Err(e) => e,
    };
    assert!(matches!(err, StorageError::Validation(_)), "got {err:?}");

    // M-02: test both file-backed (rusqlite fast engine) and :memory: (fast_queries).
    let file_db = dir.path().join("m02_check.db");
    let file_engine = StorageEngine::connect_sqlite_with_options(&file_db, false)
        .await
        .unwrap();
    let mem_engine = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .unwrap();

    let oversized = "a".repeat(257);
    let too_many_tokens = "t1 t2 t3 t4 t5 t6 t7 t8 t9";
    let bad_cases = [
        ("ent_nul", "bad\0host"),
        ("ent_long", oversized.as_str()),
        ("ent_tok", too_many_tokens),
        ("ent_inv", "\u{200b}\u{2060}"),
    ];
    for engine in [&file_engine, &mem_engine] {
        // Seed a decoy alert so any LIKE fallback leak would be observable.
        let alert = sample_alert(
            "al_decoy",
            "tenant-a",
            "Decoy alert",
            vec!["host-decoy.example"],
        );
        queue_repo::upsert_queue_item(&engine.pool, &alert)
            .await
            .unwrap();
        for (eid, name) in bad_cases {
            let ent = sample_entity(eid, "tenant-a", name);
            entity_repo::upsert_entity(&engine.pool, &ent)
                .await
                .unwrap();
            let err = entity_repo::get_entity_neighborhood(&engine.pool, eid, Some("tenant-a"))
                .await
                .expect_err(&format!("needle `{name:?}` must fail closed"));
            assert!(
                matches!(err, StorageError::Validation(_)),
                "expected Validation error for `{eid}`, got: {err:?}"
            );
        }
    }

    mem_engine.shutdown().await;
    file_engine.shutdown().await;
}
