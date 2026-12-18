use chrono::{Duration, Utc};
use soclens_core::{AnchoredCaseLedger, Channel, ChannelKind, ChatContextCheckpoint, ChatMessage};
use soclens_storage::{
    channels_repo, delete_context_checkpoint, get_context_checkpoint,
    list_chat_messages_for_tenant,
    migrations::{run_migrations, CURRENT_SCHEMA_VERSION},
    upsert_context_checkpoint, DbPool,
};
use sqlx::{sqlite::SqlitePoolOptions, Row};

async fn make_memory_pool() -> DbPool {
    let sq = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let pool = DbPool::Sqlite(sq);
    run_migrations(&pool).await.unwrap();
    pool
}

fn sample_msg(
    id: &str,
    scope_id: &str,
    tenant_id: &str,
    content: &str,
    offset_secs: i64,
) -> ChatMessage {
    ChatMessage {
        id: id.into(),
        scope_type: "channel".into(),
        scope_id: scope_id.into(),
        sub_id: "default".into(),
        tenant_id: tenant_id.into(),
        role: "user".into(),
        author: "alice".into(),
        content: content.into(),
        thinking_steps: vec![],
        tool_calls: vec![],
        matched_findings: vec![],
        sigma_card: None,
        learning_proposal: None,
        created_at: Utc::now() + Duration::seconds(offset_secs),
    }
}

#[tokio::test]
async fn v5_to_v6_migration_adds_chat_tenant_id_and_checkpoints_table() {
    let sq = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();

    // Simulate a pre-v6 (v5) schema where chat_messages has no tenant_id column
    // and chat_context_checkpoints does not exist.
    sqlx::query(
        "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)",
    )
    .execute(&sq)
    .await
    .unwrap();
    for v in 1..=5 {
        sqlx::query("INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, 'v_pre', '2026-01-01T00:00:00Z')")
            .bind(v)
            .execute(&sq)
            .await
            .unwrap();
    }
    sqlx::query(
        "CREATE TABLE chat_messages (
            id TEXT PRIMARY KEY,
            scope_type TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            sub_id TEXT NOT NULL,
            role TEXT NOT NULL,
            author TEXT NOT NULL,
            content TEXT NOT NULL,
            thinking_steps_json TEXT NOT NULL DEFAULT '[]',
            tool_calls_json TEXT NOT NULL DEFAULT '[]',
            matched_findings_json TEXT NOT NULL DEFAULT '[]',
            sigma_card_json TEXT,
            learning_proposal_json TEXT,
            created_at TEXT NOT NULL
        )",
    )
    .execute(&sq)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chat_messages (id, scope_type, scope_id, sub_id, role, author, content, created_at)
         VALUES ('m_prior_v5', 'channel', 'ch_1', 'default', 'user', 'alice', 'old v5 msg', '2026-01-01T00:00:00Z')",
    )
    .execute(&sq)
    .await
    .unwrap();

    let pool = DbPool::Sqlite(sq.clone());
    assert_eq!(CURRENT_SCHEMA_VERSION, 6);
    let pre_v6: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM schema_migrations WHERE version = 6")
            .fetch_one(&sq)
            .await
            .unwrap();
    assert_eq!(pre_v6, 0);

    run_migrations(&pool).await.unwrap();
    let post_v6: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM schema_migrations WHERE version = 6")
            .fetch_one(&sq)
            .await
            .unwrap();
    assert_eq!(post_v6, 1);

    // Idempotent second run must succeed cleanly.
    run_migrations(&pool).await.unwrap();

    // Existing row defaults to 'global'.
    let tenant: String =
        sqlx::query_scalar("SELECT tenant_id FROM chat_messages WHERE id = 'm_prior_v5'")
            .fetch_one(&sq)
            .await
            .unwrap();
    assert_eq!(tenant, "global");

    // Index and checkpoints table exist.
    let idx_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_chat_messages_scope_tenant_created'",
    )
    .fetch_one(&sq)
    .await
    .unwrap();
    assert_eq!(idx_count, 1);

    let tbl_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'chat_context_checkpoints'",
    )
    .fetch_one(&sq)
    .await
    .unwrap();
    assert_eq!(tbl_count, 1);

    // Check column list of chat_context_checkpoints.
    let cols: Vec<String> = sqlx::query("PRAGMA table_info(chat_context_checkpoints)")
        .fetch_all(&sq)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get::<String, _>("name"))
        .collect();
    for expected in [
        "scope_type",
        "scope_id",
        "sub_id",
        "tenant_id",
        "ledger_json",
        "last_compacted_message_id",
        "compacted_through_at",
        "compacted_message_count",
        "estimated_tokens",
        "updated_at",
    ] {
        assert!(
            cols.contains(&expected.to_string()),
            "missing col {expected}"
        );
    }
}

#[tokio::test]
async fn chat_messages_enforce_strict_tenant_isolation_and_limit() {
    let pool = &make_memory_pool().await;

    channels_repo::append_chat_message(pool, &sample_msg("m1", "ch_multi", "tenant-a", "a-1", 1))
        .await
        .unwrap();
    channels_repo::append_chat_message(pool, &sample_msg("m2", "ch_multi", "tenant-b", "b-1", 2))
        .await
        .unwrap();
    channels_repo::append_chat_message(pool, &sample_msg("m3", "ch_multi", "tenant-a", "a-2", 3))
        .await
        .unwrap();
    channels_repo::append_chat_message(pool, &sample_msg("m4", "ch_multi", "", "global-1", 4))
        .await
        .unwrap();
    channels_repo::append_chat_message(pool, &sample_msg("m5", "ch_multi", "tenant-a", "a-3", 5))
        .await
        .unwrap();

    let a_msgs =
        list_chat_messages_for_tenant(pool, "channel", "ch_multi", "default", "tenant-a", 10)
            .await
            .unwrap();
    assert_eq!(a_msgs.len(), 3);
    assert_eq!(a_msgs[0].id, "m1");
    assert_eq!(a_msgs[1].id, "m3");
    assert_eq!(a_msgs[2].id, "m5");

    // Limit returns the newest N in chronological ASC order.
    let a_limited =
        list_chat_messages_for_tenant(pool, "channel", "ch_multi", "default", "tenant-a", 2)
            .await
            .unwrap();
    assert_eq!(a_limited.len(), 2);
    assert_eq!(a_limited[0].id, "m3");
    assert_eq!(a_limited[1].id, "m5");

    // Tenant B sees only its own message.
    let b_msgs =
        list_chat_messages_for_tenant(pool, "channel", "ch_multi", "default", "tenant-b", 10)
            .await
            .unwrap();
    assert_eq!(b_msgs.len(), 1);
    assert_eq!(b_msgs[0].id, "m2");

    // Blank tenant normalizes to "global".
    let g_msgs =
        list_chat_messages_for_tenant(pool, "channel", "ch_multi", "default", "global", 10)
            .await
            .unwrap();
    assert_eq!(g_msgs.len(), 1);
    assert_eq!(g_msgs[0].id, "m4");
    assert_eq!(g_msgs[0].tenant_id, "global");

    // Zero limit fails closed with empty result.
    let zero_msgs =
        list_chat_messages_for_tenant(pool, "channel", "ch_multi", "default", "tenant-a", 0)
            .await
            .unwrap();
    assert!(zero_msgs.is_empty());
}

#[tokio::test]
async fn context_checkpoints_crud_roundtrip_and_channel_cleanup() {
    let pool = &make_memory_pool().await;

    let now = Utc::now();
    let ch = Channel {
        id: "ch_ckpt".into(),
        workspace_id: "ws_default".into(),
        slug: "ckpt".into(),
        name: "Checkpoint Hunt".into(),
        kind: ChannelKind::HuntChannel,
        is_shared: false,
        share_scope: Default::default(),
        shared_with: vec![],
        group_id: None,
        sort_order: 0,
        is_pinned: false,
        auto_named: false,
        title_locked: false,
        tool_config: Default::default(),
        owner: "alice".into(),
        topic: String::new(),
        persona_id: None,
        unread_count: 0,
        created_at: now,
        updated_at: now,
    };
    channels_repo::upsert_channel(pool, &ch).await.unwrap();

    assert!(
        get_context_checkpoint(pool, "channel", "ch_ckpt", "default", "tenant-a")
            .await
            .unwrap()
            .is_none()
    );

    let cp_a = ChatContextCheckpoint {
        scope_type: "channel".into(),
        scope_id: "ch_ckpt".into(),
        sub_id: "default".into(),
        tenant_id: "tenant-a".into(),
        ledger: AnchoredCaseLedger {
            schema_version: 1,
            exact_iocs: vec!["203.0.113.42".into()],
            entities: vec!["win-wks-042.example".into()],
            mitre_ids: vec!["T1059.001".into()],
            tool_verdicts: vec!["splunk_search:ok".into()],
            open_hypotheses: vec!["Lateral movement via WMI".into()],
            next_steps: vec!["Check DC01 logon events".into()],
            narrative_summary: "Initial staging observed.".into(),
        },
        last_compacted_message_id: "msg_10".into(),
        compacted_through_at: now,
        compacted_message_count: 10,
        estimated_tokens: 4200,
        updated_at: now,
    };
    upsert_context_checkpoint(pool, &cp_a).await.unwrap();

    let cp_b = ChatContextCheckpoint {
        tenant_id: "tenant-b".into(),
        last_compacted_message_id: "msg_b1".into(),
        compacted_message_count: 3,
        ..cp_a.clone()
    };
    upsert_context_checkpoint(pool, &cp_b).await.unwrap();

    let fetched_a = get_context_checkpoint(pool, "channel", "ch_ckpt", "default", "tenant-a")
        .await
        .unwrap()
        .expect("tenant-a checkpoint should exist");
    assert_eq!(fetched_a.last_compacted_message_id, "msg_10");
    assert_eq!(fetched_a.ledger.exact_iocs, vec!["203.0.113.42"]);
    assert_eq!(fetched_a.compacted_message_count, 10);

    // Upsert updates existing row without touching tenant-b.
    let mut cp_a_updated = cp_a.clone();
    cp_a_updated.last_compacted_message_id = "msg_22".into();
    cp_a_updated.compacted_message_count = 22;
    upsert_context_checkpoint(pool, &cp_a_updated)
        .await
        .unwrap();

    let fetched_a2 = get_context_checkpoint(pool, "channel", "ch_ckpt", "default", "tenant-a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched_a2.last_compacted_message_id, "msg_22");
    assert_eq!(fetched_a2.compacted_message_count, 22);

    let fetched_b = get_context_checkpoint(pool, "channel", "ch_ckpt", "default", "tenant-b")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched_b.last_compacted_message_id, "msg_b1");

    // Explicit delete removes only tenant-a.
    delete_context_checkpoint(pool, "channel", "ch_ckpt", "default", "tenant-a")
        .await
        .unwrap();
    assert!(
        get_context_checkpoint(pool, "channel", "ch_ckpt", "default", "tenant-a")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        get_context_checkpoint(pool, "channel", "ch_ckpt", "default", "tenant-b")
            .await
            .unwrap()
            .is_some()
    );

    // Clearing channel messages also cleans up remaining checkpoints for that channel.
    channels_repo::clear_channel_messages(pool, "ch_ckpt", "alice")
        .await
        .unwrap();
    assert!(
        get_context_checkpoint(pool, "channel", "ch_ckpt", "default", "tenant-b")
            .await
            .unwrap()
            .is_none()
    );
}
