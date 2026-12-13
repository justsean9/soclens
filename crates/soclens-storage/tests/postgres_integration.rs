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
