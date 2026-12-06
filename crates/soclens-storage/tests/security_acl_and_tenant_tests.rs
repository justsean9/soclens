use chrono::Utc;
use soclens_core::{
    Channel, ChannelKind, ChatGroup, ChatMessage, ChatToolConfig, ShareScope, SocLearningEntry,
};
use soclens_storage::{
    admin_settings_repo, channels_repo, fs_perms, groups_repo, knowledge_repo, StorageEngine,
    StorageError,
};
use tempfile::TempDir;

fn make_channel(id: &str, owner: &str, scope: ShareScope) -> Channel {
    let now = Utc::now();
    Channel {
        id: id.to_string(),
        workspace_id: "ws_default".into(),
        slug: id.to_string(),
        name: id.to_string(),
        kind: ChannelKind::HuntChannel,
        is_shared: scope == ShareScope::Team,
        share_scope: scope,
        shared_with: Vec::new(),
        group_id: None,
        sort_order: 0,
        is_pinned: false,
        auto_named: false,
        title_locked: owner.eq_ignore_ascii_case("system"),
        tool_config: ChatToolConfig::default(),
        owner: owner.to_string(),
        topic: "Test channel".into(),
        persona_id: None,
        unread_count: 0,
        created_at: now,
        updated_at: now,
    }
}

fn make_learning(id: &str, tenant_id: &str, tenant_scope: &str, title: &str) -> SocLearningEntry {
    SocLearningEntry {
        id: id.to_string(),
        tenant_id: tenant_id.to_string(),
        tenant_field: "tenant".into(),
        tenant_scope: tenant_scope.to_string(),
        category: "benign_tool".into(),
        title: title.to_string(),
        lesson: format!("Lesson for {tenant_id}"),
        status: "approved".into(),
        source: "manual_ui".into(),
        tags: vec!["test".into()],
        created_at: Utc::now(),
    }
}

#[tokio::test]
async fn knowledge_repo_enforces_case_insensitive_tenant_isolation_and_blocks_global_scope_leak() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("tenant_iso.db"))
        .await
        .unwrap();

    for entry in [
        make_learning("lrn_a_lower", "tenant-a", "tenant", "Tenant A Lower"),
        make_learning("lrn_a_mixed", "Tenant-A", "tenant", "Tenant A Mixed"),
        // Adversarial row: belongs to tenant-b but carries tenant_scope="global"
        make_learning(
            "lrn_b_spoof_global",
            "tenant-b",
            "global",
            "Tenant B Cross-Tenant Leak Attempt",
        ),
        make_learning("lrn_true_global", "global", "global", "True Global Rule"),
    ] {
        knowledge_repo::upsert_learning(&engine.pool, &entry)
            .await
            .unwrap();
    }

    let tenant_a_rows =
        knowledge_repo::query_relevant_learnings(&engine.pool, Some("tenant-a"), Some("approved"))
            .await
            .unwrap();
    let ids_a: Vec<&str> = tenant_a_rows.iter().map(|e| e.id.as_str()).collect();
    assert!(ids_a.contains(&"lrn_a_lower"));
    assert!(
        ids_a.contains(&"lrn_a_mixed"),
        "Tenant matching should be case-insensitive"
    );
    assert!(ids_a.contains(&"lrn_true_global"));
    assert!(
        !ids_a.contains(&"lrn_b_spoof_global"),
        "Row belonging to tenant-b with tenant_scope='global' must never leak into tenant-a"
    );

    let global_rows =
        knowledge_repo::query_relevant_learnings(&engine.pool, Some("global"), Some("approved"))
            .await
            .unwrap();
    let ids_g: Vec<&str> = global_rows.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(ids_g, vec!["lrn_true_global"]);
}

#[tokio::test]
async fn system_and_other_owner_chat_groups_and_channels_enforce_admin_rbac_parity() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("acl_parity.db"))
        .await
        .unwrap();
    let now = Utc::now();

    let sys_group = ChatGroup {
        id: "grp_sys_shared".into(),
        workspace_id: "ws_default".into(),
        name: "System Operations".into(),
        color: "#38bdf8".into(),
        owner: "system".into(),
        is_shared: true,
        sort_order: 0,
        is_collapsed: false,
        created_at: now,
        updated_at: now,
    };
    groups_repo::create_or_update_chat_group(&engine.pool, &sys_group)
        .await
        .unwrap();

    let sys_ch = make_channel("ch_sys_acl", "system", ShareScope::Team);
    let alice_ch = make_channel("ch_alice_acl", "alice", ShareScope::Team);
    channels_repo::upsert_channel(&engine.pool, &sys_ch)
        .await
        .unwrap();
    channels_repo::upsert_channel(&engine.pool, &alice_ch)
        .await
        .unwrap();

    for (msg_id, scope_id) in [("m_sys_1", "ch_sys_acl"), ("m_alice_1", "ch_alice_acl")] {
        let msg = ChatMessage {
            id: msg_id.into(),
            scope_type: "channel".into(),
            scope_id: scope_id.into(),
            sub_id: "default".into(),
            role: "user".into(),
            author: "alice".into(),
            content: "important investigation note".into(),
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
    }

    // Non-admin and spoofed "system" actor fail closed on system group deletion,
    // system channel rename/clear, and another owner's shared channel rename/clear.
    for actor in ["bob", "system"] {
        assert!(matches!(
            groups_repo::delete_chat_group(&engine.pool, "grp_sys_shared", actor)
                .await
                .unwrap_err(),
            StorageError::Forbidden(_)
        ));
        assert!(matches!(
            channels_repo::rename_channel(&engine.pool, "ch_sys_acl", actor, "Hijacked")
                .await
                .unwrap_err(),
            StorageError::Forbidden(_)
        ));
        assert!(matches!(
            channels_repo::clear_channel_messages(&engine.pool, "ch_sys_acl", actor)
                .await
                .unwrap_err(),
            StorageError::Forbidden(_)
        ));
        assert!(matches!(
            channels_repo::rename_channel(&engine.pool, "ch_alice_acl", actor, "Hijacked")
                .await
                .unwrap_err(),
            StorageError::Forbidden(_)
        ));
        assert!(matches!(
            channels_repo::clear_channel_messages(&engine.pool, "ch_alice_acl", actor)
                .await
                .unwrap_err(),
            StorageError::Forbidden(_)
        ));
    }

    // Verify all protected state remained untouched.
    assert!(groups_repo::get_chat_group(&engine.pool, "grp_sys_shared")
        .await
        .unwrap()
        .is_some());
    assert_eq!(
        channels_repo::list_chat_messages(&engine.pool, "channel", "ch_sys_acl", "default")
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        channels_repo::list_chat_messages(&engine.pool, "channel", "ch_alice_acl", "default")
            .await
            .unwrap()
            .len(),
        1
    );

    // Explicit admin role succeeds across all three operations.
    let renamed = channels_repo::rename_channel_as(
        &engine.pool,
        "ch_sys_acl",
        "admin-alice",
        true,
        "Official System Hunt",
    )
    .await
    .unwrap();
    assert_eq!(renamed.name, "Official System Hunt");

    channels_repo::clear_channel_messages_as(&engine.pool, "ch_sys_acl", "admin-alice", true)
        .await
        .unwrap();
    assert!(
        channels_repo::list_chat_messages(&engine.pool, "channel", "ch_sys_acl", "default")
            .await
            .unwrap()
            .is_empty()
    );

    groups_repo::delete_chat_group_as(&engine.pool, "grp_sys_shared", "admin-alice", true)
        .await
        .unwrap();
    assert!(groups_repo::get_chat_group(&engine.pool, "grp_sys_shared")
        .await
        .unwrap()
        .is_none());
}

#[cfg(unix)]
#[tokio::test]
async fn fs_perms_rejects_symlinks_for_dir_file_and_sidecars() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = TempDir::new().unwrap();
    let real_file = dir.path().join("victim.txt");
    std::fs::write(&real_file, b"untouched").unwrap();
    std::fs::set_permissions(&real_file, std::fs::Permissions::from_mode(0o644)).unwrap();

    // Symlink at DB file path must be rejected before open/chmod.
    let symlink_db = dir.path().join("linked.db");
    symlink(&real_file, &symlink_db).unwrap();
    let file_err = StorageEngine::connect_sqlite(&symlink_db)
        .await
        .err()
        .expect("connecting through symlink DB path must fail");
    assert!(
        matches!(file_err, StorageError::Io(_)) && file_err.to_string().contains("symlink"),
        "Expected symlink Io error, got: {file_err:?}"
    );
    assert_eq!(
        std::fs::metadata(&real_file).unwrap().permissions().mode() & 0o777,
        0o644,
        "Symlink target permissions must remain unchanged"
    );

    // Symlink at directory path must be rejected.
    let real_dir = dir.path().join("real_dir");
    std::fs::create_dir(&real_dir).unwrap();
    std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let symlink_dir = dir.path().join("linked_dir");
    symlink(&real_dir, &symlink_dir).unwrap();
    let dir_err = fs_perms::ensure_private_dir(&symlink_dir).unwrap_err();
    assert!(matches!(dir_err, StorageError::Io(_)) && dir_err.to_string().contains("symlink"));
    assert_eq!(
        std::fs::metadata(&real_dir).unwrap().permissions().mode() & 0o777,
        0o755
    );

    // Symlink at -wal sidecar path must be rejected without modifying target permissions.
    let legit_db = dir.path().join("legit.db");
    fs_perms::ensure_private_file(&legit_db).unwrap();
    let wal_link = dir.path().join("legit.db-wal");
    symlink(&real_file, &wal_link).unwrap();
    let sidecar_err = fs_perms::restrict_sqlite_sidecars(&legit_db).unwrap_err();
    assert!(
        matches!(sidecar_err, StorageError::Io(_)) && sidecar_err.to_string().contains("symlink")
    );
    assert_eq!(
        std::fs::metadata(&real_file).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

#[tokio::test]
async fn admin_settings_rejects_mixed_case_forbidden_keys_and_redacts_url_userinfo() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("admin_sanitized.db"))
        .await
        .unwrap();

    for forbidden_key in ["DB_DSN", "Db_Password", "VAULT_SECRET_MAP", "db_backend"] {
        let err = admin_settings_repo::upsert_admin_controlled_setting_with_key(
            &engine.pool,
            Some("default"),
            forbidden_key,
            "anything",
            Some("database"),
            Some(false),
            Some(true),
            "admin-alice",
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, StorageError::Validation(_)),
            "Expected Validation rejection for forbidden key '{forbidden_key}', got: {err:?}"
        );
    }

    let proxy_pw = ["P@ss", "proxy", "word99"].join("");
    let splunk_pw = ["Splunk", "Pass", "123456"].join("");
    let proxy_val = format!("http://svc_user:{proxy_pw}@proxy.example.com:8080/egress");
    let splunk_val = format!("https://svc_admin:{splunk_pw}@splunk.example.com:8089");

    admin_settings_repo::upsert_admin_controlled_setting_with_key(
        &engine.pool,
        Some("default"),
        "https_proxy",
        &proxy_val,
        Some("network"),
        Some(false),
        Some(true),
        "admin-alice",
        None,
    )
    .await
    .unwrap();
    admin_settings_repo::upsert_admin_controlled_setting_with_key(
        &engine.pool,
        Some("default"),
        "splunk_host",
        &splunk_val,
        Some("splunk"),
        Some(false),
        Some(true),
        "admin-alice",
        None,
    )
    .await
    .unwrap();
    admin_settings_repo::upsert_admin_controlled_setting_with_key(
        &engine.pool,
        Some("default"),
        "soc_contact",
        "soc-team@example.com",
        Some("workspace"),
        Some(false),
        Some(false),
        "admin-alice",
        None,
    )
    .await
    .unwrap();

    let items = admin_settings_repo::list_admin_controlled_items(&engine.pool, Some("default"))
        .await
        .unwrap();
    let proxy_item = items.iter().find(|i| i.key == "https_proxy").unwrap();
    assert_eq!(
        proxy_item.value_display,
        "http://[REDACTED]@proxy.example.com:8080/egress"
    );
    assert!(!proxy_item.value_display.contains("svc_user"));
    assert!(!proxy_item.value_display.contains("word99"));

    let splunk_item = items.iter().find(|i| i.key == "splunk_host").unwrap();
    assert_eq!(
        splunk_item.value_display,
        "https://[REDACTED]@splunk.example.com:8089"
    );
    assert!(!splunk_item.value_display.contains(&splunk_pw));

    let contact_item = items.iter().find(|i| i.key == "soc_contact").unwrap();
    assert_eq!(contact_item.value_display, "soc-team@example.com");
}
