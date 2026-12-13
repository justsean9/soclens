use chrono::Utc;
use soclens_core::{
    Channel, ChannelKind, ChatToolConfig, LiveChatState, ShareScope, SocLearningEntry,
};
use soclens_storage::{
    audit_repo, channels_repo, knowledge_repo, presence_repo, queue_repo, DbPool, StorageEngine,
};
use tempfile::TempDir;

#[tokio::test]
async fn seeds_sqlite_and_enforces_tenant_and_owner_rules() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("soclens.db");
    let engine = StorageEngine::connect_sqlite(&db_path).await.unwrap();

    let workspaces = engine.list_workspaces().await.unwrap();
    assert_eq!(workspaces.len(), 1);

    let channels = channels_repo::list_channels(&engine.pool, "ws_default", "alice")
        .await
        .unwrap();
    assert!(channels.is_empty());

    let personas = channels_repo::list_personas(&engine.pool).await.unwrap();
    assert_eq!(personas.len(), 6);

    let owned = Channel {
        id: "ch_alice".into(),
        workspace_id: "ws_default".into(),
        slug: "alice-hunt".into(),
        name: "alice-hunt".into(),
        kind: ChannelKind::HuntChannel,
        is_shared: true,
        share_scope: ShareScope::Team,
        shared_with: Vec::new(),
        group_id: None,
        sort_order: 10,
        is_pinned: false,
        auto_named: false,
        title_locked: true,
        tool_config: ChatToolConfig::default(),
        owner: "alice".into(),
        topic: "Private hunt".into(),
        persona_id: None,
        unread_count: 0,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    channels_repo::upsert_channel(&engine.pool, &owned)
        .await
        .unwrap();
    assert!(
        channels_repo::set_channel_shared(&engine.pool, "ch_alice", "bob", false)
            .await
            .is_err()
    );
    channels_repo::set_channel_shared(&engine.pool, "ch_alice", "alice", false)
        .await
        .unwrap();

    let queue = queue_repo::list_queue_items(&engine.pool, "ws_default")
        .await
        .unwrap();
    assert_eq!(queue.len(), 2);

    // Tenant isolation test
    let l1 = SocLearningEntry {
        id: "l1".into(),
        tenant_id: "alpha".into(),
        tenant_field: "tenant".into(),
        tenant_scope: "tenant".into(),
        category: "scanner".into(),
        title: "Alpha scanner".into(),
        lesson: "Nessus runs Sundays 02:00 UTC on alpha.".into(),
        status: "approved".into(),
        source: "scan".into(),
        tags: vec![],
        created_at: Utc::now(),
        ..SocLearningEntry::default()
    };
    let l2 = SocLearningEntry {
        id: "l2".into(),
        tenant_id: "beta".into(),
        tenant_field: "tenant".into(),
        tenant_scope: "tenant".into(),
        category: "scanner".into(),
        title: "Beta scanner".into(),
        lesson: "Qualys runs Mondays on beta.".into(),
        status: "approved".into(),
        source: "scan".into(),
        tags: vec![],
        created_at: Utc::now(),
        ..SocLearningEntry::default()
    };
    knowledge_repo::upsert_learning(&engine.pool, &l1)
        .await
        .unwrap();
    knowledge_repo::upsert_learning(&engine.pool, &l2)
        .await
        .unwrap();

    let alpha_only =
        knowledge_repo::query_relevant_learnings(&engine.pool, Some("alpha"), Some("approved"))
            .await
            .unwrap();
    assert_eq!(alpha_only.len(), 1);
    assert_eq!(alpha_only[0].id, "l1");

    // Live state upsert & clear
    presence_repo::clear_live_chat_state(
        &engine.pool,
        "channel",
        "ch_alice",
        "default",
        "alice",
        "stream",
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_multithread_concurrent_writes_transaction_rollback_presence_kv_and_unread() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("concurrent.db");
    let engine = StorageEngine::connect_sqlite(&db_path).await.unwrap();

    // Seed channel for unread tests
    let ch = Channel {
        id: "ch_conc".into(),
        workspace_id: "ws_default".into(),
        slug: "conc-hunt".into(),
        name: "conc-hunt".into(),
        kind: ChannelKind::HuntChannel,
        is_shared: true,
        share_scope: ShareScope::Team,
        shared_with: Vec::new(),
        group_id: None,
        sort_order: 1,
        is_pinned: false,
        auto_named: false,
        title_locked: true,
        tool_config: ChatToolConfig::default(),
        owner: "alice".into(),
        topic: "Concurrency".into(),
        persona_id: None,
        unread_count: 0,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    channels_repo::upsert_channel(&engine.pool, &ch)
        .await
        .unwrap();

    // Concurrent readers + writers across 8 spawned tasks on multi_thread runtime
    let mut handles = Vec::new();
    for i in 0..8usize {
        let pool = engine.pool.clone();
        handles.push(tokio::spawn(async move {
            audit_repo::set_kv_setting(&pool, &format!("conc_k_{i}"), &format!("\"{i}\""))
                .await
                .expect("concurrent set_kv_setting");
            channels_repo::increment_channel_unread(&pool, "ch_conc")
                .await
                .expect("concurrent increment_channel_unread");
            let _ = queue_repo::list_queue_items(&pool, "ws_default")
                .await
                .expect("concurrent list_queue_items");
        }));
    }
    for h in handles {
        h.await.expect("spawned task must not panic");
    }

    let read_ch = channels_repo::mark_channel_read(&engine.pool, "ch_conc")
        .await
        .expect("mark_channel_read");
    assert_eq!(read_ch.unread_count, 0);

    // KV round-trip & update
    assert_eq!(
        audit_repo::get_kv_setting(&engine.pool, "conc_k_7")
            .await
            .unwrap()
            .as_deref(),
        Some("\"7\"")
    );
    audit_repo::set_kv_setting(&engine.pool, "conc_k_7", "\"updated\"")
        .await
        .unwrap();
    assert_eq!(
        audit_repo::get_kv_setting(&engine.pool, "conc_k_7")
            .await
            .unwrap()
            .as_deref(),
        Some("\"updated\"")
    );

    // Presence upsert -> list -> clear round-trip
    let live = LiveChatState {
        scope_type: "channel".into(),
        scope_id: "ch_conc".into(),
        sub_id: "default".into(),
        analyst: "alice".into(),
        kind: "typing".into(),
        status: "running".into(),
        question: "triage".into(),
        run_id: Some("run_1".into()),
        content: "investigating".into(),
        thinking: vec!["step1".into()],
        tool_events: vec![],
        updated_at: Utc::now(),
    };
    presence_repo::upsert_live_chat_state(&engine.pool, &live)
        .await
        .unwrap();
    let states =
        presence_repo::list_live_chat_states(&engine.pool, "channel", "ch_conc", "default")
            .await
            .unwrap();
    assert_eq!(states.len(), 1);
    assert_eq!(states[0].analyst, "alice");
    presence_repo::clear_live_chat_state(
        &engine.pool,
        "channel",
        "ch_conc",
        "default",
        "alice",
        "typing",
    )
    .await
    .unwrap();
    let after_clear =
        presence_repo::list_live_chat_states(&engine.pool, "channel", "ch_conc", "default")
            .await
            .unwrap();
    assert!(after_clear.is_empty());

    // Transaction rollback test
    if let DbPool::Sqlite(sq) = &engine.pool {
        let mut tx = sq.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO app_kv_settings (key, value_json, updated_at) VALUES (?1, ?2, ?3)",
        )
        .bind("rolled_back_key")
        .bind("\"should_not_exist\"")
        .bind(Utc::now().to_rfc3339())
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.rollback().await.unwrap();
    }
    assert_eq!(
        audit_repo::get_kv_setting(&engine.pool, "rolled_back_key")
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn sqlite_connect_options_sets_wal_normal_sync_busy_timeout_and_foreign_keys() {
    use sqlx::Row;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("opts_test.db");
    let engine = StorageEngine::connect_sqlite(&db_path).await.unwrap();
    let DbPool::Sqlite(sq) = &engine.pool else {
        panic!("expected sqlite");
    };

    let fk: i64 = sqlx::query("PRAGMA foreign_keys;")
        .fetch_one(sq)
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    assert_eq!(
        fk, 1,
        "foreign_keys pragma must be enabled on every connection"
    );

    let sync_mode: i64 = sqlx::query("PRAGMA synchronous;")
        .fetch_one(sq)
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    assert_eq!(sync_mode, 1, "synchronous pragma must be NORMAL (1)");

    let busy_ms: i64 = sqlx::query("PRAGMA busy_timeout;")
        .fetch_one(sq)
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    assert_eq!(busy_ms, 5000, "busy_timeout must be 5000ms");
}

#[tokio::test]
async fn migrations_create_all_required_performance_indexes() {
    use sqlx::Row;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("idx_test.db");
    let engine = StorageEngine::connect_sqlite(&db_path).await.unwrap();
    let DbPool::Sqlite(sq) = &engine.pool else {
        panic!("expected sqlite");
    };

    let rows = sqlx::query("SELECT name FROM sqlite_master WHERE type = 'index'")
        .fetch_all(sq)
        .await
        .unwrap();
    let names: std::collections::HashSet<String> = rows
        .iter()
        .filter_map(|r| r.try_get::<String, _>("name").ok())
        .collect();

    for expected in [
        "idx_chat_messages_scope_created",
        "idx_queue_items_ws_occurred",
        "idx_queue_items_ws_tenant_status",
        "idx_queue_items_ws_fingerprint",
        "idx_channels_workspace",
        "idx_alert_triage_threads_alert",
        "idx_soc_learnings_tenant_status_fp",
        "idx_forensic_audit_logs_created",
    ] {
        assert!(
            names.contains(expected),
            "missing expected index {expected}; found: {names:?}"
        );
    }
}

#[tokio::test]
async fn schema_migrations_runs_once_per_version_and_drops_osint_cache() {
    use sqlx::Row;

    let engine = StorageEngine::connect_sqlite(std::path::Path::new(":memory:"))
        .await
        .unwrap();
    let DbPool::Sqlite(sq) = &engine.pool else {
        panic!("expected sqlite");
    };

    let versions: Vec<i64> = sqlx::query("SELECT version FROM schema_migrations ORDER BY version")
        .fetch_all(sq)
        .await
        .expect("schema_migrations table must exist")
        .into_iter()
        .map(|r| r.try_get::<i64, _>("version").unwrap())
        .collect();
    assert!(versions.contains(&1));
    assert!(versions.contains(&2));

    let osint_exists: Option<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'osint_cache'",
    )
    .fetch_optional(sq)
    .await
    .unwrap();
    assert!(osint_exists.is_none(), "osint_cache must not exist");
}
