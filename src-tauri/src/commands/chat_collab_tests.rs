use crate::commands::chat_collab::{
    assign_channel_group_inner, auto_name_chat_inner, clear_channel_messages_inner,
    create_chat_group_inner, delete_alert_thread_inner, delete_channel_inner,
    delete_chat_group_inner, duplicate_channel_inner, get_chat_tool_config_inner,
    list_available_tools_inner, list_chat_groups_inner, list_chat_skills_inner,
    list_known_analysts_inner, mark_channel_read_inner, rename_alert_thread_inner,
    rename_channel_inner, set_channel_pinned_inner, set_chat_tool_config_inner,
    update_channel_sharing_inner, update_chat_group_inner,
};
use crate::commands::settings_store::{get_ui_prefs_inner, save_ui_prefs_inner};
use crate::commands::studios::{commit_learning_proposals_inner, dismiss_learning_proposal_inner};
use crate::commands::{
    create_alert_thread_inner, create_channel_inner, get_bootstrap_state_inner,
    get_chat_messages_inner, get_live_chat_states_inner, send_chat_message_inner,
    send_chat_message_with_tools_inner, update_typing_presence_inner,
};
use crate::state::AppState;
use soclens_core::{ChatToolConfig, ShareScope};
use soclens_storage::{audit_repo, channels_repo, queue_repo};
use std::path::PathBuf;
use uuid::Uuid;

struct TestDir(PathBuf);

impl TestDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("soclens_{prefix}_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn set_analyst(state: &AppState, analyst: &str) {
    let mut prefs = state.preferences.lock().unwrap();
    prefs.manual_analyst_id = Some(analyst.to_string());
}

#[test]
fn lib_rs_registers_collab_commands_and_camel_case_contracts() {
    let lib_src = include_str!("../lib.rs");
    for cmd in [
        "commands::chat_collab::update_channel_sharing",
        "commands::chat_collab::list_known_analysts",
        "commands::chat_collab::list_chat_groups",
        "commands::chat_collab::create_chat_group",
        "commands::chat_collab::update_chat_group",
        "commands::chat_collab::delete_chat_group",
        "commands::chat_collab::assign_channel_group",
        "commands::chat_collab::rename_channel",
        "commands::chat_collab::rename_alert_thread",
        "commands::chat_collab::auto_name_chat",
        "commands::chat_collab::list_available_tools",
        "commands::chat_collab::get_chat_tool_config",
        "commands::chat_collab::set_chat_tool_config",
        "commands::chat_collab::delete_channel",
        "commands::chat_collab::clear_channel_messages",
        "commands::chat_collab::duplicate_channel",
        "commands::chat_collab::set_channel_pinned",
        "commands::chat_collab::delete_alert_thread",
        "commands::chat_collab::list_chat_skills",
        "commands::chat_collab::mark_channel_read",
        "commands::studios::commit_learning_proposals",
        "commands::studios::dismiss_learning_proposal",
    ] {
        assert!(lib_src.contains(cmd), "Missing invoke_handler entry: {cmd}");
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct UpdateSharingArgs {
        channel_id: String,
        share_scope: ShareScope,
        shared_with: Vec<String>,
    }
    let usa: UpdateSharingArgs = serde_json::from_value(serde_json::json!({
        "channelId": "ch_1",
        "shareScope": "users",
        "sharedWith": ["bob"]
    }))
    .unwrap();
    assert_eq!(usa.channel_id, "ch_1");
    assert_eq!(usa.share_scope, ShareScope::Users);
    assert_eq!(usa.shared_with, vec!["bob"]);

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SetToolsArgs {
        scope_type: String,
        scope_id: String,
        sub_id: String,
        config: ChatToolConfig,
    }
    let sta: SetToolsArgs = serde_json::from_value(serde_json::json!({
        "scopeType": "channel",
        "scopeId": "ch_1",
        "subId": "default",
        "config": {
            "tools_enabled": true,
            "mode": "custom",
            "enabled_tools": ["osint_lookup_ioc"],
            "disabled_tools": []
        }
    }))
    .unwrap();
    assert_eq!(sta.scope_type, "channel");
    assert_eq!(sta.scope_id, "ch_1");
    assert_eq!(sta.sub_id, "default");
    assert_eq!(sta.config.mode, "custom");

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct UpdateGroupArgs {
        group_id: String,
        is_collapsed: Option<bool>,
        sort_order: Option<i32>,
    }
    let uga: UpdateGroupArgs = serde_json::from_value(serde_json::json!({
        "groupId": "grp_1",
        "isCollapsed": true,
        "sortOrder": 3
    }))
    .unwrap();
    assert_eq!(uga.group_id, "grp_1");
    assert_eq!(uga.is_collapsed, Some(true));
    assert_eq!(uga.sort_order, Some(3));
}

#[tokio::test]
async fn channel_sharing_and_command_access_control_enforced() {
    let dir = TestDir::new("ipc_sharing");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // Alice creates a private channel with generic placeholder name
    set_analyst(&state, "alice");
    let ch = create_channel_inner(
        &state,
        "New Hunt".into(),
        "hunt_channel".into(),
        "Private investigation".into(),
        false,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(ch.share_scope, ShareScope::Private);
    assert!(!ch.is_shared);
    assert!(!ch.title_locked);

    // Bob cannot access Alice's private channel on ANY channel-scoped command
    set_analyst(&state, "bob");
    let boot_bob = get_bootstrap_state_inner(&state).await.unwrap();
    assert!(!boot_bob.channels.iter().any(|c| c.id == ch.id));

    for res in [
        get_chat_messages_inner(&state, "channel".into(), ch.id.clone(), "default".into())
            .await
            .map(|_| ()),
        get_live_chat_states_inner(&state, "channel".into(), ch.id.clone(), "default".into())
            .await
            .map(|_| ()),
        send_chat_message_inner(
            &state,
            "channel".into(),
            ch.id.clone(),
            "default".into(),
            "hello".into(),
            "global".into(),
            String::new(),
            None,
            None,
            None,
            Some(true),
        )
        .await
        .map(|_| ()),
        update_typing_presence_inner(
            &state,
            "channel".into(),
            ch.id.clone(),
            "default".into(),
            true,
        )
        .await,
        get_chat_tool_config_inner(&state, "channel".into(), ch.id.clone(), "default".into())
            .await
            .map(|_| ()),
        set_chat_tool_config_inner(
            &state,
            "channel".into(),
            ch.id.clone(),
            "default".into(),
            ChatToolConfig::default(),
        )
        .await
        .map(|_| ()),
        rename_channel_inner(&state, ch.id.clone(), "Hijack".into())
            .await
            .map(|_| ()),
        auto_name_chat_inner(
            &state,
            "channel".into(),
            ch.id.clone(),
            "default".into(),
            None,
        )
        .await
        .map(|_| ()),
        assign_channel_group_inner(&state, ch.id.clone(), None)
            .await
            .map(|_| ()),
        update_channel_sharing_inner(&state, ch.id.clone(), ShareScope::Team, vec![])
            .await
            .map(|_| ()),
    ] {
        let err = res.unwrap_err();
        assert!(
            err.contains("Permission denied"),
            "Expected Permission denied, got: {err}"
        );
    }

    // Alice shares channel specifically with Bob
    set_analyst(&state, "alice");
    let shared_bob =
        update_channel_sharing_inner(&state, ch.id.clone(), ShareScope::Users, vec!["bob".into()])
            .await
            .unwrap();
    assert_eq!(shared_bob.share_scope, ShareScope::Users);
    assert_eq!(shared_bob.shared_with, vec!["bob".to_string()]);

    // Bob now sees channel & can read/send messages, but STILL cannot mutate sharing; Carol is denied
    set_analyst(&state, "bob");
    let boot_bob2 = get_bootstrap_state_inner(&state).await.unwrap();
    assert!(boot_bob2.channels.iter().any(|c| c.id == ch.id));
    assert!(
        update_channel_sharing_inner(&state, ch.id.clone(), ShareScope::Team, vec![])
            .await
            .unwrap_err()
            .contains("Only the channel owner")
    );
    let reply = send_chat_message_inner(
        &state,
        "channel".into(),
        ch.id.clone(),
        "default".into(),
        "/lookup 203.0.113.88".into(),
        "global".into(),
        String::new(),
        None,
        None,
        None,
        Some(true),
    )
    .await
    .unwrap();
    // Bob is authorized to invoke slash commands in Alice's shared channel, and the
    // non-public RFC 5737 documentation IP is blocked fail-closed before outbound OSINT egress.
    assert_eq!(reply.tool_calls[0].tool_name, "osint_lookup_ioc");
    assert_eq!(reply.tool_calls[0].status, "blocked");
    let bob_msgs =
        get_chat_messages_inner(&state, "channel".into(), ch.id.clone(), "default".into())
            .await
            .unwrap();
    assert!(!bob_msgs.is_empty());

    set_analyst(&state, "carol");
    assert!(
        get_chat_messages_inner(&state, "channel".into(), ch.id.clone(), "default".into())
            .await
            .unwrap_err()
            .contains("Permission denied")
    );
    let analysts_during_user_share = list_known_analysts_inner(&state).await.unwrap();
    assert!(analysts_during_user_share.contains(&"alice".to_string()));
    assert!(analysts_during_user_share.contains(&"bob".to_string()));
    assert!(analysts_during_user_share.contains(&"carol".to_string()));

    // Alice upgrades to Team share -> Carol gains access
    set_analyst(&state, "alice");
    update_channel_sharing_inner(&state, ch.id.clone(), ShareScope::Team, vec![])
        .await
        .unwrap();
    set_analyst(&state, "carol");
    let msgs = get_chat_messages_inner(&state, "channel".into(), ch.id.clone(), "default".into())
        .await
        .unwrap();
    assert_eq!(msgs.len(), 2);

    let analysts = list_known_analysts_inner(&state).await.unwrap();
    assert!(analysts.contains(&"alice".to_string()));
    assert!(analysts.contains(&"carol".to_string()));
}

#[tokio::test]
async fn chat_groups_auto_naming_and_per_chat_tools_ipc_lifecycle() {
    let dir = TestDir::new("ipc_collab");
    let state = AppState::new_for_test(dir.0.clone()).await;
    let mut rx = state.storage.events_tx.subscribe();

    assert_eq!(list_available_tools_inner(&state, false).unwrap().len(), 7);

    set_analyst(&state, "alice");
    let shared_group = create_chat_group_inner(
        &state,
        "Incident Hunts".into(),
        Some("#38bdf8".into()),
        Some(true),
    )
    .await
    .unwrap();
    let priv_group = create_chat_group_inner(&state, "Alice Private".into(), None, Some(false))
        .await
        .unwrap();

    let boot = get_bootstrap_state_inner(&state).await.unwrap();
    assert_eq!(boot.chat_groups.len(), 2);

    // Private group rejects team-shared channel creation
    let bad_create = create_channel_inner(
        &state,
        "New Chat".into(),
        "hunt_channel".into(),
        "".into(),
        true,
        Some(ShareScope::Team),
        None,
        Some(priv_group.id.clone()),
    )
    .await
    .unwrap_err();
    assert!(bad_create.contains("Permission denied"));

    // Create two unlocked channels under shared_group
    let ch_a = create_channel_inner(
        &state,
        "New Chat".into(),
        "hunt_channel".into(),
        "Alpha".into(),
        true,
        Some(ShareScope::Team),
        None,
        Some(shared_group.id.clone()),
    )
    .await
    .unwrap();
    let ch_b = create_channel_inner(
        &state,
        "Dedicated Investigation".into(),
        "hunt_channel".into(),
        "Beta".into(),
        true,
        Some(ShareScope::Team),
        None,
        None,
    )
    .await
    .unwrap();
    assert!(!ch_a.title_locked);
    assert!(ch_b.title_locked);

    assign_channel_group_inner(&state, ch_b.id.clone(), Some(shared_group.id.clone()))
        .await
        .unwrap();
    update_chat_group_inner(
        &state,
        shared_group.id.clone(),
        Some("Active Incidents".into()),
        None,
        Some(true),
        Some(5),
    )
    .await
    .unwrap();
    let groups = list_chat_groups_inner(&state).await.unwrap();
    let updated_grp = groups.iter().find(|g| g.id == shared_group.id).unwrap();
    assert_eq!(updated_grp.name, "Active Incidents");
    assert!(updated_grp.is_collapsed);
    assert_eq!(updated_grp.sort_order, 5);

    // Non-admin Bob switches Chat A to custom [osint_lookup_ioc] and tests isolation vs Chat B
    set_analyst(&state, "bob");
    let saved_cfg = set_chat_tool_config_inner(
        &state,
        "channel".into(),
        ch_a.id.clone(),
        "default".into(),
        ChatToolConfig {
            tools_enabled: true,
            mode: "custom".into(),
            enabled_tools: vec!["osint_lookup_ioc".into()],
            disabled_tools: vec![],
        },
    )
    .await
    .unwrap();
    assert_eq!(saved_cfg.mode, "custom");

    let loaded_a =
        get_chat_tool_config_inner(&state, "channel".into(), ch_a.id.clone(), "default".into())
            .await
            .unwrap();
    assert_eq!(loaded_a.enabled_tools, vec!["osint_lookup_ioc".to_string()]);
    let loaded_b =
        get_chat_tool_config_inner(&state, "channel".into(), ch_b.id.clone(), "default".into())
            .await
            .unwrap();
    assert_eq!(loaded_b, ChatToolConfig::default());

    // Audit log & sync event emitted for tool config update
    let audits = audit_repo::list_audit_logs(&state.storage.pool, 20)
        .await
        .unwrap();
    assert!(audits
        .iter()
        .any(|a| a.action == "chat_tool_config_updated" && a.actor == "bob"));

    let mut saw_tool_sync = false;
    while let Ok(evt) = rx.try_recv() {
        if evt.event_type == "tool_config_updated" && evt.scope_id == ch_a.id {
            saw_tool_sync = true;
        }
    }
    assert!(saw_tool_sync);

    // Chat A blocks /sigma (and auto-names ch_a!), while Chat B allows /sigma (and stays locked!)
    let res_a = send_chat_message_with_tools_inner(
        &state,
        "channel".into(),
        ch_a.id.clone(),
        "default".into(),
        "/sigma\ntitle: Evil PowerShell Cradle".into(),
        "global".into(),
        String::new(),
        None,
        None,
        None,
        Some(true),
        None,
    )
    .await
    .unwrap();
    assert_eq!(res_a.tool_calls[0].status, "blocked");

    let res_b = send_chat_message_with_tools_inner(
        &state,
        "channel".into(),
        ch_b.id.clone(),
        "default".into(),
        "/sigma".into(),
        "global".into(),
        String::new(),
        None,
        None,
        None,
        Some(true),
        None,
    )
    .await
    .unwrap();
    assert_eq!(res_b.tool_calls[0].status, "ok");
    assert!(res_b.sigma_card.is_some());

    // Non-owner Bob cannot rename Alice's channel; owner Alice can rename and lock title.
    assert!(
        rename_channel_inner(&state, ch_a.id.clone(), "Unauthorized Rename".into())
            .await
            .unwrap_err()
            .contains("Permission denied")
    );
    set_analyst(&state, "alice");
    let renamed = rename_channel_inner(&state, ch_a.id.clone(), "Manual Hunt Title".into())
        .await
        .unwrap();
    assert!(renamed.title_locked);
    assert_eq!(
        auto_name_chat_inner(
            &state,
            "channel".into(),
            ch_a.id.clone(),
            "default".into(),
            None
        )
        .await
        .unwrap(),
        "Manual Hunt Title"
    );
    let forced = auto_name_chat_inner(
        &state,
        "channel".into(),
        ch_a.id.clone(),
        "default".into(),
        Some(true),
    )
    .await
    .unwrap();
    assert_eq!(forced, "Sigma: Evil PowerShell Cradle");
    let ch_forced = channels_repo::get_channel(&state.storage.pool, &ch_a.id)
        .await
        .unwrap()
        .unwrap();
    assert!(ch_forced.auto_named);
    assert!(!ch_forced.title_locked);

    // Queue triage thread parity: create, auto-name on first message, manual rename, force auto-name, per-thread tools
    let thr = create_alert_thread_inner(&state, "alert_demo_1".into(), "Hunt Thread #1".into())
        .await
        .unwrap();
    assert!(!thr.title_locked);
    send_chat_message_inner(
        &state,
        "queue".into(),
        "alert_demo_1".into(),
        thr.id.clone(),
        "/lookup 198.51.100.42".into(),
        "contoso-prod".into(),
        String::new(),
        None,
        None,
        None,
        Some(true),
    )
    .await
    .unwrap();
    let thr_renamed = rename_alert_thread_inner(&state, thr.id.clone(), "Confirmed C2 IP".into())
        .await
        .unwrap();
    assert!(thr_renamed.title_locked);
    assert_eq!(thr_renamed.title, "Confirmed C2 IP");
    assert_eq!(
        auto_name_chat_inner(
            &state,
            "queue".into(),
            "alert_demo_1".into(),
            thr.id.clone(),
            None
        )
        .await
        .unwrap(),
        "Confirmed C2 IP"
    );
    let thr_forced_title = auto_name_chat_inner(
        &state,
        "queue".into(),
        "alert_demo_1".into(),
        thr.id.clone(),
        Some(true),
    )
    .await
    .unwrap();
    assert_eq!(thr_forced_title, "OSINT: 198.51.100.42");
    let thr_after_force = queue_repo::get_triage_thread(&state.storage.pool, &thr.id)
        .await
        .unwrap()
        .unwrap();
    assert!(thr_after_force.auto_named);
    assert!(!thr_after_force.title_locked);

    // Alice deletes shared_group -> channels remain intact with group_id = None
    set_analyst(&state, "alice");
    delete_chat_group_inner(&state, shared_group.id.clone())
        .await
        .unwrap();
    let boot_after = get_bootstrap_state_inner(&state).await.unwrap();
    assert!(!boot_after
        .chat_groups
        .iter()
        .any(|g| g.id == shared_group.id));
    let ch_a_after = boot_after
        .channels
        .iter()
        .find(|c| c.id == ch_a.id)
        .unwrap();
    assert_eq!(ch_a_after.group_id, None);
}

#[tokio::test]
async fn channel_and_thread_crud_commands_and_ui_prefs_zoom_clamping() {
    let dir = TestDir::new("collab_cmd_crud");
    let state = AppState::new_for_test(dir.0.clone()).await;
    set_analyst(&state, "alice");

    // Fresh workspace has 0 pre-baked channels
    let boot = get_bootstrap_state_inner(&state).await.unwrap();
    assert!(boot.channels.is_empty());

    // Create, pin, send message, duplicate, clear, delete
    let ch = create_channel_inner(
        &state,
        "Hunt Alpha".into(),
        "hunt_channel".into(),
        "Test".into(),
        true,
        Some(ShareScope::Team),
        None,
        None,
    )
    .await
    .unwrap();
    let pinned = set_channel_pinned_inner(&state, ch.id.clone(), true)
        .await
        .unwrap();
    assert!(pinned.is_pinned);

    send_chat_message_inner(
        &state,
        "channel".into(),
        ch.id.clone(),
        "default".into(),
        "/help".into(),
        "global".into(),
        String::new(),
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();

    let after_send = channels_repo::get_channel(&state.storage.pool, &ch.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_send.unread_count, 1);

    let after_read = mark_channel_read_inner(&state, ch.id.clone())
        .await
        .unwrap();
    assert_eq!(after_read.unread_count, 0);

    set_analyst(&state, "bob");
    let dup = duplicate_channel_inner(&state, ch.id.clone())
        .await
        .unwrap();
    assert_eq!(dup.name, "Hunt Alpha (Copy)");
    assert_eq!(dup.owner, "bob");
    let dup_msgs =
        get_chat_messages_inner(&state, "channel".into(), dup.id.clone(), "default".into())
            .await
            .unwrap();
    assert_eq!(dup_msgs.len(), 2);

    clear_channel_messages_inner(&state, dup.id.clone())
        .await
        .unwrap();
    assert!(
        get_chat_messages_inner(&state, "channel".into(), dup.id.clone(), "default".into())
            .await
            .unwrap()
            .is_empty()
    );

    delete_channel_inner(&state, dup.id.clone()).await.unwrap();
    assert!(channels_repo::get_channel(&state.storage.pool, &dup.id)
        .await
        .unwrap()
        .is_none());

    // Delete alert thread
    let thr = create_alert_thread_inner(&state, "alert_demo_1".into(), "Side Pivot".into())
        .await
        .unwrap();
    delete_alert_thread_inner(&state, thr.id.clone())
        .await
        .unwrap();
    assert!(queue_repo::get_triage_thread(&state.storage.pool, &thr.id)
        .await
        .unwrap()
        .is_none());

    // list_chat_skills
    assert_eq!(list_chat_skills_inner().len(), 10);

    // UI prefs zoom & text_scale clamping + preservation
    let defaults = get_ui_prefs_inner(&state).await.unwrap();
    assert_eq!(defaults["ui_zoom"], serde_json::json!(1.0));
    assert_eq!(defaults["text_scale"], serde_json::json!(1.0));

    save_ui_prefs_inner(
        &state,
        "nord".into(),
        "vertical".into(),
        Some(2.5),
        Some(0.2),
    )
    .await
    .unwrap();
    let clamped = get_ui_prefs_inner(&state).await.unwrap();
    assert_eq!(clamped["ui_zoom"], serde_json::json!(1.5));
    assert_eq!(clamped["text_scale"], serde_json::json!(0.85));

    // Omitting zoom/scale preserves existing values
    save_ui_prefs_inner(&state, "dark".into(), "horizontal".into(), None, None)
        .await
        .unwrap();
    let preserved = get_ui_prefs_inner(&state).await.unwrap();
    assert_eq!(preserved["analyst_theme"], serde_json::json!("dark"));
    assert_eq!(preserved["ui_zoom"], serde_json::json!(1.5));
    assert_eq!(preserved["text_scale"], serde_json::json!(0.85));
}

#[tokio::test]
async fn ai_learn_proposal_commit_and_dismiss_lifecycle() {
    let dir = TestDir::new("learn_proposal_ipc");
    let state = AppState::new_for_test(dir.0.clone()).await;
    set_analyst(&state, "alice");

    let ch = create_channel_inner(
        &state,
        "Learn IPC".into(),
        "hunt_channel".into(),
        "Test".into(),
        true,
        Some(ShareScope::Team),
        None,
        None,
    )
    .await
    .unwrap();

    // /learn returns a proposed card and writes 0 rows to soc_learnings
    let msg = send_chat_message_inner(
        &state,
        "channel".into(),
        ch.id.clone(),
        "default".into(),
        "/learn Contoso scanner runs Sundays 02:00 UTC".into(),
        "contoso-prod".into(),
        String::new(),
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let card = msg.learning_proposal.expect("proposal card");
    assert_eq!(card.status, "proposed");
    assert!(soclens_storage::knowledge_repo::query_relevant_learnings(
        &state.storage.pool,
        Some("contoso-prod"),
        None,
    )
    .await
    .unwrap()
    .is_empty());

    // Commit as approved (requires administrator/reviewer role)
    state.rbac.lock().unwrap().role_override = Some(crate::commands::rbac::CallerRole::Admin);
    let committed = commit_learning_proposals_inner(
        &state,
        msg.id.clone(),
        card.items.clone(),
        Some("approved".into()),
    )
    .await
    .unwrap();
    state.rbac.lock().unwrap().role_override = None;
    assert_eq!(committed.saved_entries.len(), 1);
    assert_eq!(committed.saved_entries[0].status, "approved");
    assert_eq!(committed.saved_entries[0].source, "slash_learn_ai");
    assert_eq!(committed.updated_card.status, "approved");

    // Second /learn -> commit as pending (staged), and a third -> dismiss
    let msg2 = send_chat_message_inner(
        &state,
        "channel".into(),
        ch.id.clone(),
        "default".into(),
        "/learn Fabrikam VPN gateway rotates certs monthly".into(),
        "fabrikam-eu".into(),
        String::new(),
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let card2 = msg2.learning_proposal.expect("proposal card 2");
    let staged = commit_learning_proposals_inner(
        &state,
        msg2.id.clone(),
        card2.items,
        Some("pending".into()),
    )
    .await
    .unwrap();
    assert_eq!(staged.saved_entries[0].status, "pending");
    assert_eq!(staged.updated_card.status, "staged");

    let msg3 = send_chat_message_inner(
        &state,
        "channel".into(),
        ch.id.clone(),
        "default".into(),
        "/learn Temporary note to dismiss".into(),
        "global".into(),
        String::new(),
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let dismissed = dismiss_learning_proposal_inner(&state, msg3.id.clone())
        .await
        .unwrap();
    assert_eq!(dismissed.status, "dismissed");
}

#[tokio::test]
async fn integration_enablement_rbac_and_filtered_tool_catalog_roundtrip() {
    use crate::commands::rbac::CallerRole;
    use crate::commands::settings_store::{
        get_structured_settings_inner, save_structured_settings_inner,
    };
    use std::collections::HashMap;

    let dir = TestDir::new("integ_rbac");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // 1. Non-admin analyst is denied from toggling any integration *_enabled key.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    for key in [
        "splunk_enabled",
        "servicenow_enabled",
        "osint_enabled",
        "grafana_enabled",
    ] {
        let err = save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([(key.into(), "true".into())]),
            vec![],
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("Permission denied"),
            "Non-admin must be denied toggling `{key}`, got: {err}"
        );
    }

    // 2. Admin enables splunk_enabled -> 7 core + 11 splunk = 18 tools, reflected in Bootstrap & StructuredSettings.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    let boot_on = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("splunk_enabled".into(), "true".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();
    assert!(boot_on.enabled_integrations.contains(&"splunk".to_string()));
    let structured_on = get_structured_settings_inner(&state, None).await.unwrap();
    assert!(structured_on
        .enabled_integrations
        .contains(&"splunk".to_string()));

    let tools_on = list_available_tools_inner(&state, false).unwrap();
    assert_eq!(tools_on.len(), 18);
    assert!(tools_on.iter().any(|t| t.name == "splunk_search"));
    assert!(!tools_on.iter().any(|t| t.name == "grafana_loki_query"));

    // 3. Policy disabled_tools is excluded when include_policy_disabled=false, included when true,
    //    while disabled integrations (e.g. grafana) stay excluded in BOTH modes.
    state
        .policy
        .lock()
        .unwrap()
        .disabled_tools
        .push("splunk_search".into());
    let tools_filtered = list_available_tools_inner(&state, false).unwrap();
    assert_eq!(tools_filtered.len(), 17);
    assert!(!tools_filtered.iter().any(|t| t.name == "splunk_search"));

    let tools_for_policy_ui = list_available_tools_inner(&state, true).unwrap();
    assert_eq!(tools_for_policy_ui.len(), 18);
    assert!(tools_for_policy_ui
        .iter()
        .any(|t| t.name == "splunk_search"));
    assert!(!tools_for_policy_ui
        .iter()
        .any(|t| t.name == "grafana_loki_query"));

    // 4. Admin disables splunk_enabled -> immediately reverts to 7 core tools.
    let boot_off = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("splunk_enabled".into(), "false".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();
    assert!(!boot_off
        .enabled_integrations
        .contains(&"splunk".to_string()));
    let tools_off = list_available_tools_inner(&state, true).unwrap();
    assert_eq!(tools_off.len(), 7);
    assert!(!tools_off.iter().any(|t| t.name == "splunk_search"));
}

#[tokio::test]
async fn disabled_integrations_block_dry_run_grafana_webhooks_writebacks_and_sensitive_placeholder()
{
    use crate::commands::settings_store::save_structured_settings_inner;
    use std::collections::HashMap;

    let dir = TestDir::new("integ_block_matrix");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // Configure credentials + settings, but explicitly disable all 5 integrations.
    let cfg_updates = HashMap::from([
        ("splunk_base_url".into(), "https://splunk.example.com:8089".into()),
        ("splunk_token".into(), "tok-splunk".into()),
        ("splunk_enabled".into(), "false".into()),
        ("s1_base_url".into(), "https://s1.example.com".into()),
        ("s1_api_token".into(), "tok-s1".into()),
        ("sentinelone_enabled".into(), "false".into()),
        ("rf_api_token".into(), "tok-rf".into()),
        ("recorded_future_enabled".into(), "false".into()),
        ("grafana_enabled".into(), "false".into()),
        ("webhooks_enabled".into(), "false".into()),
        (
            "webhook_targets_json".into(),
            r#"[{"id":"wh1","name":"SOC Hook","kind":"generic","url":"https://hooks.example.com/1","method":"POST","auth_mode":"none"}]"#.into(),
        ),
        (
            "webhook_rules_json".into(),
            r#"[{"id":"r1","name":"Rule 1","enabled":true,"target_ids":["wh1"],"min_severity":"high"}]"#.into(),
        ),
    ]);
    save_structured_settings_inner(&state, "default".into(), cfg_updates, vec![], false)
        .await
        .unwrap();
    {
        let mut s = state.settings.lock().unwrap();
        s.splunk_base_url = "https://splunk.example.com:8089".into();
        s.s1_base_url = "https://s1.example.com".into();
        let mut sec = state.secrets.lock().unwrap();
        sec.insert("splunk_token".into(), "tok-splunk".into());
        sec.insert("s1_api_token".into(), "tok-s1".into());
        sec.insert("rf_api_token".into(), "tok-rf".into());
    }

    // 1. dry_run_splunk_query fails closed when splunk_enabled=false.
    let dry_err = crate::commands::studios::dry_run_splunk_query_inner(
        &state,
        "search index=_internal | head 1".into(),
    )
    .await
    .unwrap_err();
    assert!(dry_err.contains("disabled"));

    // 2. test_grafana_connection fails closed when grafana_enabled=false.
    let graf_err =
        crate::commands::grafana::test_grafana_connection_with_transport(&state, None, None)
            .await
            .unwrap_err();
    assert!(graf_err.contains("disabled"));

    // 3. list_webhook_targets & list_notification_rules return empty when webhooks_enabled=false.
    assert!(
        crate::commands::webhooks_store::list_webhook_targets_inner(&state)
            .unwrap()
            .is_empty()
    );
    assert!(
        crate::commands::webhooks_store::list_notification_rules_inner(&state)
            .unwrap()
            .is_empty()
    );

    // 4. execute_closeout_writeback skips SplunkEs, SentinelOne, and RecordedFuture when disabled.
    for (src, label) in [
        (soclens_core::models::AlertSource::SplunkEs, "Splunk"),
        (
            soclens_core::models::AlertSource::SentinelOne,
            "SentinelOne",
        ),
        (
            soclens_core::models::AlertSource::RecordedFuture,
            "Recorded Future",
        ),
    ] {
        let alert = soclens_core::models::AlertQueueItem {
            id: format!("test_{label}"),
            external_id: "EXT-123".into(),
            source: src,
            ..Default::default()
        };
        let (synced, msg) =
            crate::commands::queue_v2_ops::dispatch_upstream_writeback_with_schema_and_transport(
                &state,
                &alert,
                "closed",
                "false_positive",
                "test",
                "test",
                None,
                None,
                None,
                None,
            )
            .await;
        assert!(!synced);
        assert!(msg.contains("disabled"), "{label}: {msg}");
    }

    // 5. Unlocked is_sensitive non-secret-store key never persists "********" placeholder.
    soclens_storage::admin_settings_repo::upsert_admin_controlled_setting(
        &state.storage.pool,
        Some("default"),
        "splunk_host",
        "pam://vault/splunk/url",
        Some("splunk"),
        Some(true),
        Some(false),
        "admin",
    )
    .await
    .unwrap();
    save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("splunk_host".into(), "********".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();
    let host_after = state
        .settings
        .lock()
        .unwrap()
        .custom_fields
        .get("splunk_host")
        .cloned()
        .unwrap_or_default();
    assert_ne!(host_after, "********");
}
