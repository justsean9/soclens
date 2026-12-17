use chrono::Utc;
use soclens_core::{
    AlertTriageThread, Channel, ChannelKind, ChatGroup, ChatToolConfig, ShareScope,
};
use soclens_storage::{
    channels_repo, groups_repo, migrations, queue_repo, StorageEngine, StorageError,
};
use tempfile::TempDir;

fn make_channel(id: &str, owner: &str, share_scope: ShareScope) -> Channel {
    let now = Utc::now();
    Channel {
        id: id.into(),
        workspace_id: "ws_default".into(),
        slug: id.replace('_', "-"),
        name: id.into(),
        kind: ChannelKind::HuntChannel,
        is_shared: share_scope == ShareScope::Team,
        share_scope,
        shared_with: Vec::new(),
        group_id: None,
        sort_order: 20,
        is_pinned: false,
        auto_named: false,
        title_locked: false,
        tool_config: ChatToolConfig::default(),
        owner: owner.into(),
        topic: "SOC investigation".into(),
        persona_id: None,
        unread_count: 0,
        created_at: now,
        updated_at: now,
    }
}

#[tokio::test]
async fn sharing_visibility_owner_auth_and_system_channel_protection() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("collab_share.db"))
        .await
        .unwrap();

    let ch = make_channel("ch_alpha_hunt", "alice", ShareScope::Private);
    channels_repo::upsert_channel(&engine.pool, &ch)
        .await
        .unwrap();

    // Private visibility: only alice can access
    assert!(
        channels_repo::can_access_channel(&engine.pool, "ch_alpha_hunt", "alice")
            .await
            .unwrap()
    );
    assert!(
        !channels_repo::can_access_channel(&engine.pool, "ch_alpha_hunt", "bob")
            .await
            .unwrap()
    );
    let bob_list = channels_repo::list_channels(&engine.pool, "ws_default", "bob")
        .await
        .unwrap();
    assert!(!bob_list.iter().any(|c| c.id == "ch_alpha_hunt"));

    // Non-owner cannot mutate sharing
    let err = channels_repo::update_channel_sharing(
        &engine.pool,
        "ch_alpha_hunt",
        "bob",
        ShareScope::Team,
        vec![],
    )
    .await
    .unwrap_err();
    assert!(matches!(err, StorageError::Forbidden(_)));

    // Empty / owner-only recipient list is rejected for ShareScope::Users
    let val_err = channels_repo::update_channel_sharing(
        &engine.pool,
        "ch_alpha_hunt",
        "alice",
        ShareScope::Users,
        vec!["  ".into(), "ALICE".into()],
    )
    .await
    .unwrap_err();
    assert!(matches!(val_err, StorageError::Validation(_)));

    // Individual user sharing: bob granted, carol denied
    let updated = channels_repo::update_channel_sharing(
        &engine.pool,
        "ch_alpha_hunt",
        "alice",
        ShareScope::Users,
        vec![" bob ".into(), "BOB".into(), "alice".into()],
    )
    .await
    .unwrap();
    assert!(!updated.is_shared);
    assert_eq!(updated.share_scope, ShareScope::Users);
    assert_eq!(updated.shared_with, vec!["bob".to_string()]);

    assert!(
        channels_repo::can_access_channel(&engine.pool, "ch_alpha_hunt", "bob")
            .await
            .unwrap()
    );
    assert!(
        !channels_repo::can_access_channel(&engine.pool, "ch_alpha_hunt", "carol")
            .await
            .unwrap()
    );
    let bob_channels = channels_repo::list_channels(&engine.pool, "ws_default", "bob")
        .await
        .unwrap();
    let bob_seen = bob_channels
        .iter()
        .find(|c| c.id == "ch_alpha_hunt")
        .expect("bob sees user-shared channel");
    assert_eq!(bob_seen.shared_with, vec!["bob".to_string()]);

    // Team sharing opens access to everyone and clears channel_shares
    let team_ch = channels_repo::update_channel_sharing(
        &engine.pool,
        "ch_alpha_hunt",
        "alice",
        ShareScope::Team,
        vec![],
    )
    .await
    .unwrap();
    assert!(team_ch.is_shared);
    assert_eq!(team_ch.share_scope, ShareScope::Team);
    assert!(team_ch.shared_with.is_empty());
    assert!(
        channels_repo::can_access_channel(&engine.pool, "ch_alpha_hunt", "carol")
            .await
            .unwrap()
    );

    // System-owned channels fail closed for non-admin analysts; explicit admin role succeeds
    let sys_ch = make_channel("ch_sys_admin", "system", ShareScope::Team);
    channels_repo::upsert_channel(&engine.pool, &sys_ch)
        .await
        .unwrap();
    let non_admin_err = channels_repo::update_channel_sharing(
        &engine.pool,
        "ch_sys_admin",
        "alice",
        ShareScope::Private,
        vec![],
    )
    .await
    .unwrap_err();
    assert!(matches!(non_admin_err, StorageError::Forbidden(_)));

    let updated_sys = channels_repo::update_channel_sharing_as(
        &engine.pool,
        "ch_sys_admin",
        "alice",
        true,
        ShareScope::Private,
        vec![],
    )
    .await
    .unwrap();
    assert_eq!(updated_sys.share_scope, ShareScope::Private);
}

#[tokio::test]
async fn migration_backfills_share_scope_and_system_title_lock() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("collab_mig.db"))
        .await
        .unwrap();

    // Simulate rows with empty share_scope, unlocked system channel, and empty system default
    if let soclens_storage::DbPool::Sqlite(ref sq) = engine.pool {
        sqlx::query(
            "INSERT INTO channels (id, workspace_id, slug, name, kind, is_shared, share_scope, owner, topic, unread_count, created_at, updated_at)
             VALUES ('ch_mig_shared', 'ws_default', 'mig-shared', 'mig-shared', 'hunt_channel', 1, '', 'alice', '', 0, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
                    ('ch_mig_priv', 'ws_default', 'mig-priv', 'mig-priv', 'hunt_channel', 0, '', 'alice', '', 0, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
                    ('ch_general_hunt', 'ws_default', 'general-hunt', 'general-hunt', 'hunt_channel', 1, 'team', 'system', '', 0, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
                    ('ch_incident_resp', 'ws_default', 'incident-response', 'incident-response', 'incident_channel', 1, 'team', 'system', '', 0, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
        )
        .execute(sq)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO chat_messages (id, scope_type, scope_id, sub_id, role, author, content, created_at)
             VALUES ('m_keep', 'channel', 'ch_incident_resp', 'default', 'user', 'alice', 'active incident', '2026-01-01T00:00:00Z')",
        )
        .execute(sq)
        .await
        .unwrap();
        sqlx::query("DELETE FROM schema_migrations WHERE version = 1")
            .execute(sq)
            .await
            .unwrap();
    }

    migrations::run_migrations(&engine.pool).await.unwrap();

    let mig_shared = channels_repo::get_channel(&engine.pool, "ch_mig_shared")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mig_shared.share_scope, ShareScope::Team);
    assert!(mig_shared.is_shared);

    let mig_priv = channels_repo::get_channel(&engine.pool, "ch_mig_priv")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mig_priv.share_scope, ShareScope::Private);
    assert!(!mig_priv.is_shared);

    // Empty system-seeded channel was cleaned up; non-empty one was preserved & title_locked
    assert!(channels_repo::get_channel(&engine.pool, "ch_general_hunt")
        .await
        .unwrap()
        .is_none());
    let kept_sys = channels_repo::get_channel(&engine.pool, "ch_incident_resp")
        .await
        .unwrap()
        .unwrap();
    assert!(kept_sys.title_locked);
}

#[tokio::test]
async fn chat_groups_crud_safe_delete_and_sharing_consistency() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("collab_groups.db"))
        .await
        .unwrap();
    let now = Utc::now();

    let bad_group = ChatGroup {
        id: "grp_bad".into(),
        workspace_id: "ws_default".into(),
        name: "   ".into(),
        color: "".into(),
        owner: "alice".into(),
        is_shared: false,
        sort_order: 0,
        is_collapsed: false,
        created_at: now,
        updated_at: now,
    };
    assert!(matches!(
        groups_repo::create_or_update_chat_group(&engine.pool, &bad_group)
            .await
            .unwrap_err(),
        StorageError::Validation(_)
    ));

    let shared_group = groups_repo::create_or_update_chat_group(
        &engine.pool,
        &ChatGroup {
            id: "grp_shared".into(),
            workspace_id: "ws_default".into(),
            name: "Active Incidents".into(),
            color: "#38bdf8".into(),
            owner: "alice".into(),
            is_shared: true,
            sort_order: 1,
            is_collapsed: false,
            created_at: now,
            updated_at: now,
        },
    )
    .await
    .unwrap();

    let priv_group = groups_repo::create_or_update_chat_group(
        &engine.pool,
        &ChatGroup {
            id: "grp_alice_priv".into(),
            workspace_id: "ws_default".into(),
            name: "Alice Scratchpad".into(),
            color: "".into(),
            owner: "alice".into(),
            is_shared: false,
            sort_order: 2,
            is_collapsed: false,
            created_at: now,
            updated_at: now,
        },
    )
    .await
    .unwrap();

    let alice_groups = groups_repo::list_chat_groups(&engine.pool, "ws_default", "alice")
        .await
        .unwrap();
    assert_eq!(alice_groups.len(), 2);
    let bob_groups = groups_repo::list_chat_groups(&engine.pool, "ws_default", "bob")
        .await
        .unwrap();
    assert_eq!(bob_groups.len(), 1);
    assert_eq!(bob_groups[0].id, shared_group.id);

    // Create channels for consistency checks
    channels_repo::upsert_channel(
        &engine.pool,
        &make_channel("ch_alice_priv", "alice", ShareScope::Private),
    )
    .await
    .unwrap();
    channels_repo::upsert_channel(
        &engine.pool,
        &make_channel("ch_alice_team", "alice", ShareScope::Team),
    )
    .await
    .unwrap();
    channels_repo::upsert_channel(
        &engine.pool,
        &make_channel("ch_bob_priv", "bob", ShareScope::Private),
    )
    .await
    .unwrap();

    // Private group rejects team channel and another user's channel
    assert!(matches!(
        groups_repo::assign_channel_group(
            &engine.pool,
            "ch_alice_team",
            Some(priv_group.id.clone()),
            "alice"
        )
        .await
        .unwrap_err(),
        StorageError::Forbidden(_)
    ));
    assert!(matches!(
        groups_repo::assign_channel_group(
            &engine.pool,
            "ch_bob_priv",
            Some(priv_group.id.clone()),
            "bob"
        )
        .await
        .unwrap_err(),
        StorageError::Forbidden(_)
    ));

    // Private group accepts owner's private channel
    let assigned_priv = groups_repo::assign_channel_group(
        &engine.pool,
        "ch_alice_priv",
        Some(priv_group.id.clone()),
        "alice",
    )
    .await
    .unwrap();
    assert_eq!(assigned_priv.group_id.as_deref(), Some("grp_alice_priv"));

    // Shared group accepts Bob's private channel (for Bob), while Alice still cannot see ch_bob_priv
    groups_repo::assign_channel_group(
        &engine.pool,
        "ch_bob_priv",
        Some(shared_group.id.clone()),
        "bob",
    )
    .await
    .unwrap();
    let alice_visible = channels_repo::list_channels(&engine.pool, "ws_default", "alice")
        .await
        .unwrap();
    assert!(!alice_visible.iter().any(|c| c.id == "ch_bob_priv"));

    // Collapse toggle
    groups_repo::set_group_collapsed(&engine.pool, &priv_group.id, true)
        .await
        .unwrap();
    assert!(
        groups_repo::get_chat_group(&engine.pool, &priv_group.id)
            .await
            .unwrap()
            .unwrap()
            .is_collapsed
    );

    // Non-owner cannot delete group
    assert!(matches!(
        groups_repo::delete_chat_group(&engine.pool, &priv_group.id, "bob")
            .await
            .unwrap_err(),
        StorageError::Forbidden(_)
    ));
    assert!(matches!(
        groups_repo::delete_chat_group(&engine.pool, &shared_group.id, "bob")
            .await
            .unwrap_err(),
        StorageError::Forbidden(_)
    ));

    // Deleting group safely ungroups channels without deleting them
    groups_repo::delete_chat_group(&engine.pool, &priv_group.id, "alice")
        .await
        .unwrap();
    assert!(groups_repo::get_chat_group(&engine.pool, &priv_group.id)
        .await
        .unwrap()
        .is_none());
    let preserved = channels_repo::get_channel(&engine.pool, "ch_alice_priv")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(preserved.group_id, None);
}

#[tokio::test]
async fn channel_and_thread_naming_lock_invariants() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("collab_naming.db"))
        .await
        .unwrap();

    let ch = make_channel("ch_auto_test", "alice", ShareScope::Private);
    channels_repo::upsert_channel(&engine.pool, &ch)
        .await
        .unwrap();

    // Auto-name succeeds once, then locks
    assert!(channels_repo::auto_update_channel_name(
        &engine.pool,
        "ch_auto_test",
        "IOC Sweep: example.com",
        "ioc-sweep-example-com",
    )
    .await
    .unwrap());
    assert!(!channels_repo::auto_update_channel_name(
        &engine.pool,
        "ch_auto_test",
        "Should Not Overwrite",
        "should-not-overwrite",
    )
    .await
    .unwrap());

    // System channel is protected from auto-naming
    assert!(!channels_repo::auto_update_channel_name(
        &engine.pool,
        "ch_general_hunt",
        "Renamed System",
        "renamed-system",
    )
    .await
    .unwrap());

    // Manual rename enforces access control and sets title_locked = true, auto_named = false
    assert!(matches!(
        channels_repo::rename_channel(&engine.pool, "ch_auto_test", "bob", "Hacked Name")
            .await
            .unwrap_err(),
        StorageError::Forbidden(_)
    ));
    let renamed =
        channels_repo::rename_channel(&engine.pool, "ch_auto_test", "alice", "Contoso Incident 7")
            .await
            .unwrap();
    assert_eq!(renamed.name, "Contoso Incident 7");
    assert_eq!(renamed.slug, "contoso-incident-7");
    assert!(!renamed.auto_named);
    assert!(renamed.title_locked);

    // Triage thread naming invariants
    let defaults = queue_repo::ensure_default_triage_thread(&engine.pool, "alert_demo_1", "alice")
        .await
        .unwrap();
    assert!(defaults[0].title_locked);
    assert!(!queue_repo::auto_update_triage_thread_name(
        &engine.pool,
        &defaults[0].id,
        "New Title"
    )
    .await
    .unwrap());

    let custom_thr = AlertTriageThread {
        id: "thr_custom_1".into(),
        alert_id: "alert_demo_1".into(),
        title: "Hunt Thread #1".into(),
        created_by: "alice".into(),
        created_at: Utc::now(),
        auto_named: false,
        title_locked: false,
        tool_config: ChatToolConfig::default(),
    };
    queue_repo::create_triage_thread(&engine.pool, &custom_thr)
        .await
        .unwrap();
    assert!(queue_repo::auto_update_triage_thread_name(
        &engine.pool,
        "thr_custom_1",
        "PowerShell C2 Check",
    )
    .await
    .unwrap());
    assert!(!queue_repo::auto_update_triage_thread_name(
        &engine.pool,
        "thr_custom_1",
        "Overwrite Attempt",
    )
    .await
    .unwrap());

    let renamed_thr =
        queue_repo::rename_triage_thread(&engine.pool, "thr_custom_1", "Manual Triage Pivot")
            .await
            .unwrap();
    assert_eq!(renamed_thr.title, "Manual Triage Pivot");
    assert!(!renamed_thr.auto_named);
    assert!(renamed_thr.title_locked);
}

#[tokio::test]
async fn per_chat_tool_config_isolation_and_mode_validation() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("collab_tools.db"))
        .await
        .unwrap();

    channels_repo::upsert_channel(
        &engine.pool,
        &make_channel("ch_a", "alice", ShareScope::Team),
    )
    .await
    .unwrap();
    channels_repo::upsert_channel(&engine.pool, &make_channel("ch_b", "bob", ShareScope::Team))
        .await
        .unwrap();

    // Default config when absent
    let def_cfg = channels_repo::get_chat_tool_config(&engine.pool, "channel", "ch_a", "default")
        .await
        .unwrap();
    assert!(def_cfg.tools_enabled);
    assert_eq!(def_cfg.mode, "all");

    // Reject unrecognized mode
    let bad_cfg = ChatToolConfig {
        tools_enabled: true,
        mode: "allowlist".into(),
        enabled_tools: vec!["splunk_search".into()],
        disabled_tools: vec![],
    };
    assert!(matches!(
        channels_repo::upsert_chat_tool_config(
            &engine.pool,
            "channel",
            "ch_a",
            "default",
            &bad_cfg,
            "bob",
        )
        .await
        .unwrap_err(),
        StorageError::Validation(_)
    ));

    // Persist custom subset for ch_a (any user can update)
    let saved = channels_repo::upsert_chat_tool_config(
        &engine.pool,
        "channel",
        "ch_a",
        "default",
        &ChatToolConfig {
            tools_enabled: true,
            mode: " CUSTOM ".into(),
            enabled_tools: vec![
                "splunk_search".into(),
                "SPLUNK_SEARCH".into(),
                "osint_lookup_ioc".into(),
            ],
            disabled_tools: vec![],
        },
        "bob",
    )
    .await
    .unwrap();
    assert_eq!(saved.mode, "custom");
    assert_eq!(
        saved.enabled_tools,
        vec!["splunk_search".to_string(), "osint_lookup_ioc".to_string()]
    );

    // ch_b and queue thread remain isolated at defaults
    let ch_b_cfg = channels_repo::get_chat_tool_config(&engine.pool, "channel", "ch_b", "default")
        .await
        .unwrap();
    assert_eq!(ch_b_cfg, ChatToolConfig::default());

    let thr = AlertTriageThread {
        id: "thr_iso_1".into(),
        alert_id: "alert_demo_1".into(),
        title: "Isolated Thread".into(),
        created_by: "carol".into(),
        created_at: Utc::now(),
        auto_named: false,
        title_locked: false,
        tool_config: ChatToolConfig {
            tools_enabled: false,
            mode: "all".into(),
            enabled_tools: vec![],
            disabled_tools: vec![],
        },
    };
    queue_repo::create_triage_thread(&engine.pool, &thr)
        .await
        .unwrap();

    // Batch-loading populates tool_config in list_channels and list_triage_threads
    let listed_channels = channels_repo::list_channels(&engine.pool, "ws_default", "alice")
        .await
        .unwrap();
    let ch_a = listed_channels.iter().find(|c| c.id == "ch_a").unwrap();
    let ch_b = listed_channels.iter().find(|c| c.id == "ch_b").unwrap();
    assert_eq!(ch_a.tool_config.mode, "custom");
    assert_eq!(ch_b.tool_config, ChatToolConfig::default());

    let listed_threads = queue_repo::list_triage_threads(&engine.pool, "alert_demo_1")
        .await
        .unwrap();
    let loaded_thr = listed_threads.iter().find(|t| t.id == "thr_iso_1").unwrap();
    assert!(!loaded_thr.tool_config.tools_enabled);

    // Known analysts includes alice, bob, carol, dave (and excludes system)
    let analysts = channels_repo::list_known_analysts(&engine.pool, "dave")
        .await
        .unwrap();
    assert!(analysts.contains(&"alice".to_string()));
    assert!(analysts.contains(&"bob".to_string()));
    assert!(analysts.contains(&"carol".to_string()));
    assert!(analysts.contains(&"dave".to_string()));
    assert!(!analysts.iter().any(|a| a.eq_ignore_ascii_case("system")));
}

#[tokio::test]
async fn updating_channel_sharing_never_leaves_shared_channel_in_private_group() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("collab_priv_grp_conflict.db"))
        .await
        .unwrap();
    let now = Utc::now();

    let priv_group = groups_repo::create_or_update_chat_group(
        &engine.pool,
        &ChatGroup {
            id: "grp_alice_only".into(),
            workspace_id: "ws_default".into(),
            name: "Alice Private Folder".into(),
            color: String::new(),
            owner: "alice".into(),
            is_shared: false,
            sort_order: 0,
            is_collapsed: false,
            created_at: now,
            updated_at: now,
        },
    )
    .await
    .unwrap();

    channels_repo::upsert_channel(
        &engine.pool,
        &make_channel("ch_priv_grouped", "alice", ShareScope::Private),
    )
    .await
    .unwrap();
    groups_repo::assign_channel_group(
        &engine.pool,
        "ch_priv_grouped",
        Some(priv_group.id.clone()),
        "alice",
    )
    .await
    .unwrap();

    let updated = channels_repo::update_channel_sharing(
        &engine.pool,
        "ch_priv_grouped",
        "alice",
        ShareScope::Team,
        vec![],
    )
    .await
    .expect("update_channel_sharing must succeed");
    assert_eq!(
        updated.group_id, None,
        "Team-shared channel must not remain assigned to a private group ({:?})",
        updated.group_id
    );
}

#[tokio::test]
async fn channel_crud_delete_clear_duplicate_pin_and_delete_triage_thread() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("collab_crud.db"))
        .await
        .unwrap();
    let now = Utc::now();

    let ch1 = make_channel("ch_crud_1", "alice", ShareScope::Team);
    let ch2 = make_channel("ch_crud_2", "alice", ShareScope::Team);
    channels_repo::upsert_channel(&engine.pool, &ch1)
        .await
        .unwrap();
    channels_repo::upsert_channel(&engine.pool, &ch2)
        .await
        .unwrap();

    // Pin ch2 and verify ordering puts pinned first
    let pinned = channels_repo::set_channel_pinned(&engine.pool, "ch_crud_2", "bob", true)
        .await
        .unwrap();
    assert!(pinned.is_pinned);
    let list = channels_repo::list_channels(&engine.pool, "ws_default", "alice")
        .await
        .unwrap();
    assert_eq!(list[0].id, "ch_crud_2");

    // Add a message + custom tool config to ch1, then duplicate
    let msg = soclens_core::ChatMessage {
        id: "msg_orig".into(),
        scope_type: "channel".into(),
        scope_id: "ch_crud_1".into(),
        sub_id: "default".into(),
        tenant_id: "global".into(),
        role: "user".into(),
        author: "alice".into(),
        content: "hello hunt".into(),
        thinking_steps: vec![],
        tool_calls: vec![],
        matched_findings: vec![],
        sigma_card: None,
        learning_proposal: None,
        created_at: now,
    };
    channels_repo::append_chat_message(&engine.pool, &msg)
        .await
        .unwrap();
    let custom_cfg = ChatToolConfig {
        tools_enabled: true,
        mode: "custom".into(),
        enabled_tools: vec!["osint_lookup_ioc".into()],
        disabled_tools: vec![],
    };
    channels_repo::upsert_chat_tool_config(
        &engine.pool,
        "channel",
        "ch_crud_1",
        "default",
        &custom_cfg,
        "alice",
    )
    .await
    .unwrap();

    let dup = channels_repo::duplicate_channel(&engine.pool, "ch_crud_1", "bob")
        .await
        .unwrap();
    assert_eq!(dup.name, "ch_crud_1 (Copy)");
    assert_eq!(dup.owner, "bob");
    assert_eq!(dup.share_scope, ShareScope::Private);
    assert!(!dup.is_pinned);
    let dup_msgs = channels_repo::list_chat_messages(&engine.pool, "channel", &dup.id, "default")
        .await
        .unwrap();
    assert_eq!(dup_msgs.len(), 1);
    assert_eq!(dup_msgs[0].content, "hello hunt");
    assert_ne!(dup_msgs[0].id, "msg_orig");
    assert_eq!(dup.tool_config, custom_cfg);

    // Non-owner cannot clear messages on ch1; owner can
    let clear_err = channels_repo::clear_channel_messages(&engine.pool, "ch_crud_1", "bob")
        .await
        .unwrap_err();
    assert!(matches!(clear_err, StorageError::Forbidden(_)));
    assert_eq!(
        channels_repo::list_chat_messages(&engine.pool, "channel", "ch_crud_1", "default")
            .await
            .unwrap()
            .len(),
        1
    );
    channels_repo::clear_channel_messages(&engine.pool, "ch_crud_1", "alice")
        .await
        .unwrap();
    assert!(
        channels_repo::list_chat_messages(&engine.pool, "channel", "ch_crud_1", "default")
            .await
            .unwrap()
            .is_empty()
    );

    // Non-owner cannot delete ch1, owner can
    let del_err = channels_repo::delete_channel(&engine.pool, "ch_crud_1", "bob")
        .await
        .unwrap_err();
    assert!(matches!(del_err, StorageError::Forbidden(_)));
    channels_repo::delete_channel(&engine.pool, "ch_crud_1", "alice")
        .await
        .unwrap();
    assert!(channels_repo::get_channel(&engine.pool, "ch_crud_1")
        .await
        .unwrap()
        .is_none());

    // Delete triage thread: _primary rejected, non-primary deleted
    let defaults = queue_repo::ensure_default_triage_thread(&engine.pool, "alert_demo_1", "alice")
        .await
        .unwrap();
    let prim_err = queue_repo::delete_triage_thread(&engine.pool, &defaults[0].id)
        .await
        .unwrap_err();
    assert!(matches!(prim_err, StorageError::Validation(_)));

    let custom_thr = AlertTriageThread {
        id: "thr_custom_del".into(),
        alert_id: "alert_demo_1".into(),
        title: "Custom Pivot".into(),
        created_by: "alice".into(),
        created_at: now,
        auto_named: false,
        title_locked: false,
        tool_config: ChatToolConfig::default(),
    };
    queue_repo::create_triage_thread(&engine.pool, &custom_thr)
        .await
        .unwrap();
    let deleted_thr = queue_repo::delete_triage_thread(&engine.pool, "thr_custom_del")
        .await
        .unwrap();
    assert_eq!(deleted_thr.id, "thr_custom_del");
    assert!(
        queue_repo::get_triage_thread(&engine.pool, "thr_custom_del")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn list_known_analysts_includes_credentials_and_allowlists_and_excludes_system_and_pg_roles()
{
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("known_analysts.db"))
        .await
        .unwrap();
    migrations::run_migrations(&engine.pool).await.unwrap();

    // Seed channel owned by system + soclens ai + alice
    channels_repo::upsert_channel(
        &engine.pool,
        &make_channel("ch_sys", "system", ShareScope::Team),
    )
    .await
    .unwrap();
    channels_repo::upsert_channel(
        &engine.pool,
        &make_channel("ch_ai", "SOCLens AI", ShareScope::Team),
    )
    .await
    .unwrap();
    channels_repo::upsert_channel(
        &engine.pool,
        &make_channel("ch_alice", "alice", ShareScope::Team),
    )
    .await
    .unwrap();

    // Verify missing user_credentials table is ignored gracefully before creating it
    let initial_analysts = groups_repo::list_known_analysts(&engine.pool, "eve")
        .await
        .unwrap();
    assert_eq!(
        initial_analysts,
        vec!["alice".to_string(), "eve".to_string()]
    );

    // Seed user_credentials (including a pg_* prefix that must be filtered out)
    if let soclens_storage::DbPool::Sqlite(sq) = &engine.pool {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS user_credentials (analyst_id TEXT NOT NULL, integration_id TEXT NOT NULL, auth_json TEXT NOT NULL, updated_at TEXT NOT NULL)",
        )
        .execute(sq)
        .await
        .unwrap();
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO user_credentials (analyst_id, integration_id, auth_json, updated_at) VALUES (?1, ?2, ?3, ?4)",
        )
        .bind("cred_bob")
        .bind("splunk")
        .bind("{}")
        .bind(&now)
        .execute(sq)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO user_credentials (analyst_id, integration_id, auth_json, updated_at) VALUES (?1, ?2, ?3, ?4)",
        )
        .bind("pg_read_all_data")
        .bind("splunk")
        .bind("{}")
        .bind(&now)
        .execute(sq)
        .await
        .unwrap();
    }

    // Seed admin_controlled_settings allowlists with CSV/semicolon/newline + duplicate case + pg_*
    soclens_storage::admin_settings_repo::upsert_admin_controlled_setting(
        &engine.pool,
        None,
        "soclens_admin_analysts",
        "Alice, charlie; pg_monitor\nsystem",
        Some("ai"),
        Some(false),
        Some(true),
        "alice",
    )
    .await
    .unwrap();
    soclens_storage::admin_settings_repo::upsert_admin_controlled_setting(
        &engine.pool,
        None,
        "soclens_tier2_analysts",
        "dana; BOB\nSOCLens AI",
        Some("ai"),
        Some(false),
        Some(true),
        "alice",
    )
    .await
    .unwrap();

    let analysts = groups_repo::list_known_analysts(&engine.pool, "eve")
        .await
        .unwrap();

    assert_eq!(
        analysts,
        vec![
            "alice".to_string(),
            "BOB".to_string(),
            "charlie".to_string(),
            "cred_bob".to_string(),
            "dana".to_string(),
            "eve".to_string(),
        ]
    );
    assert!(!analysts.iter().any(|a| a.eq_ignore_ascii_case("system")));
    assert!(!analysts
        .iter()
        .any(|a| a.eq_ignore_ascii_case("soclens ai")));
    assert!(!analysts
        .iter()
        .any(|a| a.to_ascii_lowercase().starts_with("pg_")));
}
