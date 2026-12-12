use chrono::Utc;
use soclens_core::{Channel, ChannelKind, ChatToolConfig, ShareScope, SocLearningEntry};
use soclens_storage::{channels_repo, knowledge_repo, presence_repo, queue_repo, StorageEngine};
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
