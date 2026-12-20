//! PostgreSQL backend integration tests (schema isolation, ALTER migrations,
//! admin_pg_meta, pg_pubsub LISTEN/NOTIFY, and core CRUD/ACL parity).
//!
//! Marked `#[ignore]` for default offline SQLite unit runs; when invoked
//! explicitly via `cargo test -- --ignored`, `SOCLENS_TEST_POSTGRES_URL` MUST
//! be set or the test fails closed rather than silently passing.

use chrono::Utc;
use soclens_core::{Channel, ChannelKind, ChatToolConfig, ShareScope, SocLearningEntry};
use soclens_storage::admin_settings_repo::{
    delete_admin_controlled_setting, list_admin_controlled_items, upsert_admin_controlled_setting,
};
use soclens_storage::{
    audit_repo, channels_repo, knowledge_repo, migrations, presence_repo, queue_repo, StorageEngine,
};
use std::time::Duration;

fn require_test_postgres_url() -> String {
    std::env::var("SOCLENS_TEST_POSTGRES_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .expect("SOCLENS_TEST_POSTGRES_URL must be set when running postgres_integration tests")
}

#[tokio::test]
#[ignore = "requires PostgreSQL service (set SOCLENS_TEST_POSTGRES_URL and run with --ignored)"]
async fn postgres_migrations_admin_meta_pubsub_and_crud_parity() {
    let url = require_test_postgres_url();
    StorageEngine::test_postgres_connection(&url)
        .await
        .expect("test_postgres_connection failed");

    let engine1 = StorageEngine::connect_postgres(&url)
        .await
        .expect("connect_postgres engine1");
    let engine2 = StorageEngine::connect_postgres(&url)
        .await
        .expect("connect_postgres engine2");

    // Re-running migrations (including POSTGRES_ALTER_COLUMNS) must be idempotent.
    migrations::run_migrations(&engine1.pool)
        .await
        .expect("idempotent postgres migrations");

    // Admin controlled settings & admin_pg_meta round-trip
    upsert_admin_controlled_setting(
        &engine1.pool,
        Some("default"),
        "pg_test_policy_key",
        "enforced",
        Some("security"),
        Some(false),
        Some(true),
        "admin.pg",
    )
    .await
    .expect("upsert admin setting");
    let listed = list_admin_controlled_items(&engine1.pool, Some("default"))
        .await
        .expect("list admin settings");
    assert!(listed
        .iter()
        .any(|r| r.key == "pg_test_policy_key" && r.locked_for_analysts));
    delete_admin_controlled_setting(&engine1.pool, Some("default"), "pg_test_policy_key")
        .await
        .expect("delete admin setting");

    // pg_pubsub LISTEN/NOTIFY cross-engine delivery
    let mut rx2 = engine2.events_tx.subscribe();
    tokio::time::sleep(Duration::from_millis(150)).await;
    engine1.emit_sync("message_created", "channel", "ch_pg_pubsub", "default");
    let evt = tokio::time::timeout(Duration::from_secs(5), rx2.recv())
        .await
        .expect("timed out waiting for pg_notify event")
        .expect("pubsub channel closed");
    assert_eq!(evt.scope_id, "ch_pg_pubsub");

    // Core CRUD & tenant isolation parity
    let ch = Channel {
        id: "ch_pg_alice".into(),
        workspace_id: "ws_default".into(),
        slug: "pg-alice-hunt".into(),
        name: "pg-alice-hunt".into(),
        kind: ChannelKind::HuntChannel,
        is_shared: false,
        share_scope: ShareScope::Private,
        shared_with: Vec::new(),
        group_id: None,
        sort_order: 1,
        is_pinned: false,
        auto_named: false,
        title_locked: true,
        tool_config: ChatToolConfig::default(),
        owner: "alice".into(),
        topic: "PG test".into(),
        persona_id: None,
        unread_count: 0,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    channels_repo::upsert_channel(&engine1.pool, &ch)
        .await
        .expect("upsert pg channel");
    assert!(
        channels_repo::set_channel_shared(&engine1.pool, "ch_pg_alice", "bob", true)
            .await
            .is_err(),
        "non-owner must be rejected on postgres"
    );

    let l = SocLearningEntry {
        id: "pg_learn_1".into(),
        tenant_id: "tenant-pg-a".into(),
        tenant_field: "tenant".into(),
        tenant_scope: "tenant".into(),
        category: "network".into(),
        title: "PG tenant lesson".into(),
        lesson: "Verified PG tenant isolation.".into(),
        status: "approved".into(),
        source: "manual".into(),
        tags: vec![],
        created_at: Utc::now(),
        ..SocLearningEntry::default()
    };
    knowledge_repo::upsert_learning(&engine1.pool, &l)
        .await
        .expect("upsert pg learning");
    let found = knowledge_repo::query_relevant_learnings(
        &engine1.pool,
        Some("tenant-pg-a"),
        Some("approved"),
    )
    .await
    .expect("query pg learnings");
    assert!(found.iter().any(|e| e.id == "pg_learn_1"));

    let _ = queue_repo::list_queue_items(&engine1.pool, "ws_default")
        .await
        .expect("list pg queue items");
    let _ =
        presence_repo::list_live_chat_states(&engine1.pool, "channel", "ch_pg_alice", "default")
            .await
            .expect("list pg presence");
    audit_repo::set_kv_setting(&engine1.pool, "pg_kv_test", "{\"ok\":true}")
        .await
        .expect("set pg kv");
    assert_eq!(
        audit_repo::get_kv_setting(&engine1.pool, "pg_kv_test")
            .await
            .unwrap()
            .as_deref(),
        Some("{\"ok\":true}")
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL service (set SOCLENS_TEST_POSTGRES_URL and run with --ignored)"]
async fn postgres_v7_perf_admin_refresh_cte_echo_suppression_and_batch_sync() {
    use soclens_core::entity_map::{EntityKind, SocEntity};
    use soclens_core::{AlertQueueItem, AlertSource, SwarmMission, SwarmStreamEvent};
    use soclens_storage::migrations::CURRENT_SCHEMA_VERSION;
    use soclens_storage::perf::{migrations_perf, pg_fast};
    use soclens_storage::{swarm_repo, swarm_v2_repo, DbPool};

    let url = require_test_postgres_url();
    let engine1 = StorageEngine::connect_postgres(&url)
        .await
        .expect("connect_postgres engine1");
    let engine2 = StorageEngine::connect_postgres(&url)
        .await
        .expect("connect_postgres engine2");
    let DbPool::Postgres(pg1) = &engine1.pool else {
        panic!("expected postgres pool");
    };

    // 1. v7 migration schema artifacts (alert_entities + GIN tsvector index).
    assert_eq!(CURRENT_SCHEMA_VERSION, 8);
    assert!(migrations_perf::is_applied(&engine1.pool).await.unwrap());
    let has_alert_entities: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'alert_entities')",
    )
    .fetch_one(pg1)
    .await
    .unwrap();
    assert!(has_alert_entities);
    let has_gin_idx: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'idx_queue_items_search_tsv')",
    )
    .fetch_one(pg1)
    .await
    .unwrap();
    assert!(has_gin_idx);

    // 2. 1-RTT effective admin refresh orders 'default' baseline before active profile.
    upsert_admin_controlled_setting(
        &engine1.pool,
        Some("default"),
        "pg_perf_rtt_key",
        "baseline",
        Some("general"),
        Some(false),
        Some(true),
        "admin.pg",
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting(
        &engine1.pool,
        Some("pg_perf_prof"),
        "pg_perf_rtt_key",
        "override",
        Some("general"),
        Some(false),
        Some(true),
        "admin.pg",
    )
    .await
    .unwrap();
    let rows = pg_fast::fetch_effective_raw_admin_rows_pg(pg1, "pg_perf_prof")
        .await
        .expect("1-RTT fetch_effective_raw_admin_rows_pg");
    let rtt_rows: Vec<_> = rows
        .iter()
        .filter(|r| r.key == "pg_perf_rtt_key")
        .map(|r| r.profile_name.as_str())
        .collect();
    assert_eq!(rtt_rows, vec!["default", "pg_perf_prof"]);
    let _ = delete_admin_controlled_setting(&engine1.pool, Some("pg_perf_prof"), "pg_perf_rtt_key")
        .await;
    let _ =
        delete_admin_controlled_setting(&engine1.pool, Some("default"), "pg_perf_rtt_key").await;

    // 3. CTE sequenced events + 4. self-echo suppression across engine1/engine2.
    let mission_id = format!("m_pg_cte_{}", uuid::Uuid::new_v4().simple());
    swarm_repo::upsert_mission(
        &engine1.pool,
        &SwarmMission {
            id: mission_id.clone(),
            workspace_id: "ws_default".into(),
            tenant_id: "tenant-pg-cte".into(),
            scope_type: "channel".into(),
            scope_id: "ch_pg_cte".into(),
            title: "PG CTE test".into(),
            objective: "Verify single-RTT CTE + origin notify".into(),
            status: "running".into(),
            ..SwarmMission::default()
        },
    )
    .await
    .unwrap();
    let mut rx1 = engine1.events_tx.subscribe();
    let mut rx2 = engine2.events_tx.subscribe();
    tokio::time::sleep(Duration::from_millis(150)).await;

    let ev1 = SwarmStreamEvent::MissionStarted {
        mission_id: mission_id.clone(),
        title: "PG CTE test".into(),
        coordinator_model: "test-model".into(),
    };
    let s1 = swarm_v2_repo::append_sequenced_event(
        &engine1.pool,
        &mission_id,
        "ws_default",
        "tenant-pg-cte",
        &ev1,
    )
    .await
    .unwrap();
    assert_eq!(s1.seq_id, 1);
    let remote_evt = tokio::time::timeout(Duration::from_secs(5), rx2.recv())
        .await
        .expect("engine2 must receive CTE notify")
        .expect("rx2 open");
    assert_eq!(remote_evt.scope_id, mission_id);
    assert_eq!(remote_evt.sub_id, "1");
    assert!(
        tokio::time::timeout(Duration::from_millis(300), rx1.recv())
            .await
            .is_err(),
        "engine1 must suppress its own origin-tagged pg_notify echo"
    );

    // 5. Batched sync + rollback on cross-tenant entity_id collision.
    let now = Utc::now();
    let a_id = format!("pg_batch_{}", uuid::Uuid::new_v4().simple());
    let ent_id = format!("pg_ent_{}", uuid::Uuid::new_v4().simple());
    let item = AlertQueueItem {
        id: a_id.clone(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SplunkEs,
        external_id: a_id.clone(),
        title: "PG batched alert".into(),
        severity: "high".into(),
        status: "new".into(),
        tenant_id: "tenant-pg-a".into(),
        entities: vec!["pg-host-1.example".into()],
        summary: "Batched PG summary".into(),
        raw_json: serde_json::json!({}),
        occurred_at: now,
        updated_at: now,
        ..AlertQueueItem::default()
    };
    let ent = SocEntity {
        entity_id: ent_id.clone(),
        entity_type: EntityKind::Host,
        canonical_name: "pg-host-1.example".into(),
        display_name: "pg-host-1.example".into(),
        tenant_id: "tenant-pg-a".into(),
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
        first_seen_at: now,
        last_seen_at: now,
    };
    let rep = queue_repo::upsert_queue_items_and_entities_batch(
        &engine1.pool,
        &[item],
        std::slice::from_ref(&ent),
        &[],
    )
    .await
    .expect("pg batch upsert");
    assert_eq!(rep.alerts_upserted, 1);
    assert_eq!(rep.entities_upserted, 1);

    let rb_id = format!("pg_batch_rb_{}", uuid::Uuid::new_v4().simple());
    let rb_item = AlertQueueItem {
        id: rb_id.clone(),
        tenant_id: "tenant-pg-b".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SplunkEs,
        external_id: rb_id.clone(),
        title: "Should rollback".into(),
        occurred_at: now,
        updated_at: now,
        ..AlertQueueItem::default()
    };
    let mut rb_ent = ent;
    rb_ent.tenant_id = "tenant-pg-b".into();
    assert!(queue_repo::upsert_queue_items_and_entities_batch(
        &engine1.pool,
        &[rb_item],
        &[rb_ent],
        &[]
    )
    .await
    .is_err());
    assert!(queue_repo::get_queue_item(&engine1.pool, &rb_id)
        .await
        .unwrap()
        .is_none());

    engine1.shutdown().await;
    engine2.shutdown().await;
}
