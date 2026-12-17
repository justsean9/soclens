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
        ..SocLearningEntry::default()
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
            tenant_id: "global".into(),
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

#[tokio::test]
async fn entity_repo_enforces_cross_tenant_isolation_and_knowledge_dedupes_fingerprints() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("entity_iso.db"))
        .await
        .unwrap();

    let alert_a = soclens_core::AlertQueueItem {
        id: "a_ten_a".into(),
        source: soclens_core::AlertSource::SplunkEs,
        title: "Tenant A Scanner".into(),
        severity: "low".into(),
        tenant_id: "tenant-a".into(),
        entities: vec!["scanner-a.corp.example".into(), "192.0.2.10".into()],
        raw_json: serde_json::json!({
            "host": "scanner-a.corp.example",
            "src_ip": "192.0.2.10",
            "service_account": "svc-nessus-a",
            "change_ticket": "CHG0001001"
        }),
        ..soclens_core::AlertQueueItem::default()
    };
    let alert_b = soclens_core::AlertQueueItem {
        id: "a_ten_b".into(),
        source: soclens_core::AlertSource::SplunkEs,
        title: "Tenant B Secret Host".into(),
        severity: "high".into(),
        tenant_id: "tenant-b".into(),
        entities: vec!["dc-secret-b.corp.example".into(), "198.51.100.99".into()],
        raw_json: serde_json::json!({
            "host": "dc-secret-b.corp.example",
            "src_ip": "198.51.100.99",
            "user": "bob_admin"
        }),
        ..soclens_core::AlertQueueItem::default()
    };

    soclens_storage::queue_repo::upsert_queue_item(&engine.pool, &alert_a)
        .await
        .unwrap();
    soclens_storage::entity_repo::ingest_alert_entities(&engine.pool, &alert_a)
        .await
        .unwrap();
    soclens_storage::entity_repo::ingest_alert_entities(&engine.pool, &alert_b)
        .await
        .unwrap();

    let ents_a = soclens_storage::entity_repo::list_entities(
        &engine.pool,
        Some("tenant-a"),
        None,
        None,
        100,
    )
    .await
    .unwrap();
    assert!(ents_a
        .iter()
        .any(|e| e.canonical_name == "scanner-a.corp.example"));
    assert!(!ents_a
        .iter()
        .any(|e| e.canonical_name == "dc-secret-b.corp.example"));

    // Cross-tenant neighborhood lookup MUST fail closed (None).
    let b_id = soclens_core::entity_map::make_entity_id(
        soclens_core::entity_map::EntityKind::Host,
        "tenant-b",
        "dc-secret-b.corp.example",
    );
    let cross_nb = soclens_storage::entity_repo::get_entity_neighborhood(
        &engine.pool,
        &b_id,
        Some("tenant-a"),
    )
    .await
    .unwrap();
    assert!(cross_nb.is_none());

    // Fingerprint deduplication: two identical-meaning entries with different IDs merge into 1 row with seen_count=2.
    let mut e1 = make_learning("lrn_dup_1", "tenant-a", "tenant", "Authorized Nessus");
    e1.lesson = "192.0.2.10 is authorized Nessus scanner under CHG0001001.".into();
    let mut e2 = make_learning("lrn_dup_2", "tenant-a", "tenant", "  authorized nessus ");
    e2.lesson = "192.0.2.10 is   authorized Nessus scanner under CHG0001001.".into();
    knowledge_repo::upsert_learning(&engine.pool, &e1)
        .await
        .unwrap();
    knowledge_repo::upsert_learning(&engine.pool, &e2)
        .await
        .unwrap();

    let all_a = knowledge_repo::query_relevant_learnings(&engine.pool, Some("tenant-a"), None)
        .await
        .unwrap();
    assert_eq!(all_a.len(), 1);
    assert_eq!(all_a[0].seen_count, 2);

    // Unapproved (pending) and rejected learnings MUST NOT be ingested into the Entity Map
    // or returned in get_entity_neighborhood().linked_learnings.
    let mut pending_e = make_learning("lrn_pend_iso", "tenant-a", "tenant", "Pending Evil IP");
    pending_e.status = "pending".into();
    pending_e.lesson = "198.51.100.222 on scanner-a.corp.example is pending".into();
    let mut rejected_e = make_learning("lrn_rej_iso", "tenant-a", "tenant", "Rejected Evil IP");
    rejected_e.status = "rejected".into();
    rejected_e.lesson = "203.0.113.222 on scanner-a.corp.example is rejected".into();
    knowledge_repo::upsert_learning(&engine.pool, &pending_e)
        .await
        .unwrap();
    knowledge_repo::upsert_learning(&engine.pool, &rejected_e)
        .await
        .unwrap();
    soclens_storage::entity_repo::rebuild_entity_map_from_storage(&engine.pool)
        .await
        .unwrap();

    let ents_after = soclens_storage::entity_repo::list_entities(
        &engine.pool,
        Some("tenant-a"),
        None,
        None,
        100,
    )
    .await
    .unwrap();
    assert!(!ents_after
        .iter()
        .any(|e| e.canonical_name == "198.51.100.222"));
    assert!(!ents_after
        .iter()
        .any(|e| e.canonical_name == "203.0.113.222"));

    let a_scanner_id = soclens_core::entity_map::make_entity_id(
        soclens_core::entity_map::EntityKind::Host,
        "tenant-a",
        "scanner-a.corp.example",
    );
    let hood_a = soclens_storage::entity_repo::get_entity_neighborhood(
        &engine.pool,
        &a_scanner_id,
        Some("tenant-a"),
    )
    .await
    .unwrap()
    .expect("scanner-a neighborhood");
    assert!(hood_a
        .linked_learnings
        .iter()
        .all(|l| l.status.eq_ignore_ascii_case("approved")));

    // Colon in tenant_id MUST NOT cause entity_id collision across tenants.
    let col1 = soclens_core::entity_map::make_entity_id(
        soclens_core::entity_map::EntityKind::Host,
        "a:b",
        "c",
    );
    let col2 = soclens_core::entity_map::make_entity_id(
        soclens_core::entity_map::EntityKind::Host,
        "a",
        "b:c",
    );
    assert_ne!(col1, col2);

    // Cross-tenant entity_id collision MUST fail closed with Validation error and leave tenant-a intact.
    let mut cross_tenant_ent =
        soclens_storage::entity_repo::get_entity_by_id(&engine.pool, &a_scanner_id)
            .await
            .unwrap()
            .expect("scanner-a entity exists");
    let orig_name = cross_tenant_ent.canonical_name.clone();
    cross_tenant_ent.tenant_id = "tenant-b".into();
    let collision_err =
        soclens_storage::entity_repo::upsert_entity(&engine.pool, &cross_tenant_ent)
            .await
            .unwrap_err();
    assert!(
        matches!(collision_err, soclens_storage::StorageError::Validation(_)),
        "expected cross-tenant collision Validation error, got {collision_err:?}"
    );
    let intact = soclens_storage::entity_repo::get_entity_by_id(&engine.pool, &a_scanner_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(intact.tenant_id, "tenant-a");
    assert_eq!(intact.canonical_name, orig_name);
}

#[tokio::test]
async fn static_context_and_drift_enforce_tenant_isolation_and_dismiss_persistence() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("static_drift.db"))
        .await
        .unwrap();

    let mut sc_a = soclens_core::static_context::StaticContextEntry {
        tenant_id: "tenant-a".into(),
        kind: soclens_core::static_context::StaticContextKind::AssetIdentity,
        key: "srv-backup-14.corp.example".into(),
        title: "Backup Server A".into(),
        body: "Authorized Veeam host".into(),
        priority: "high".into(),
        bunit: "IT-Ops".into(),
        owner: "backup@example.com".into(),
        expected_ips: vec!["192.0.2.14".into()],
        expected_processes: vec!["Veeam.Backup.Agent.exe".into()],
        ..Default::default()
    };
    sc_a = soclens_storage::static_context_repo::upsert_static_context(&engine.pool, &sc_a)
        .await
        .unwrap();

    // Cross-tenant static context ID collision MUST fail closed.
    let mut sc_b_coll = sc_a.clone();
    sc_b_coll.tenant_id = "tenant-b".into();
    let err = soclens_storage::static_context_repo::upsert_static_context(&engine.pool, &sc_b_coll)
        .await
        .unwrap_err();
    assert!(matches!(err, soclens_storage::StorageError::Validation(_)));

    // Tenant-B & global-only ("") queries MUST NOT see Tenant-A static entries.
    let b_list = soclens_storage::static_context_repo::list_static_context(
        &engine.pool,
        Some("tenant-b"),
        None,
        None,
        50,
    )
    .await
    .unwrap();
    assert!(b_list.is_empty());
    let g_list = soclens_storage::static_context_repo::list_static_context(
        &engine.pool,
        Some(""),
        None,
        None,
        50,
    )
    .await
    .unwrap();
    assert!(g_list.is_empty());

    // Ingest drifted alert on tenant-a & rebuild entity map
    let alert_a = soclens_core::AlertQueueItem {
        id: "al_drift_a1".into(),
        source: soclens_core::AlertSource::SplunkEs,
        title: "Unexpected vssadmin on backup host".into(),
        severity: "high".into(),
        tenant_id: "tenant-a".into(),
        entities: vec![
            "srv-backup-14.corp.example".into(),
            "vssadmin.exe".into(),
            "198.51.100.77".into(),
        ],
        raw_json: serde_json::json!({
            "host": "srv-backup-14.corp.example",
            "src_ip": "198.51.100.77",
            "process_name": "vssadmin.exe"
        }),
        ..Default::default()
    };
    soclens_storage::queue_repo::upsert_queue_item(&engine.pool, &alert_a)
        .await
        .unwrap();
    soclens_storage::entity_repo::rebuild_entity_map_from_storage(&engine.pool)
        .await
        .unwrap();

    let sugs_a = soclens_storage::static_context_repo::list_entity_suggestions(
        &engine.pool,
        Some("tenant-a"),
        Some("open"),
        50,
    )
    .await
    .unwrap();
    assert!(sugs_a
        .iter()
        .any(|s| s.kind == soclens_core::entity_drift::SuggestionKind::UnexpectedProcess));
    assert!(sugs_a
        .iter()
        .any(|s| s.kind == soclens_core::entity_drift::SuggestionKind::IpHostDrift));

    // Tenant-B MUST NOT see Tenant-A suggestions.
    let sugs_b = soclens_storage::static_context_repo::list_entity_suggestions(
        &engine.pool,
        Some("tenant-b"),
        Some("open"),
        50,
    )
    .await
    .unwrap();
    assert!(sugs_b.is_empty());

    // Dismissing a suggestion MUST persist across entity map rebuilds.
    let first_id = sugs_a[0].suggestion_id.clone();
    soclens_storage::static_context_repo::set_entity_suggestion_status(
        &engine.pool,
        &first_id,
        "dismissed",
    )
    .await
    .unwrap();
    soclens_storage::entity_repo::rebuild_entity_map_from_storage(&engine.pool)
        .await
        .unwrap();
    let open_after = soclens_storage::static_context_repo::list_entity_suggestions(
        &engine.pool,
        Some("tenant-a"),
        Some("open"),
        50,
    )
    .await
    .unwrap();
    assert!(!open_after.iter().any(|s| s.suggestion_id == first_id));
}
