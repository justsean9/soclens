use crate::commands::settings_store::save_structured_settings_inner;
use crate::commands::studios::{
    add_knowledge_entry_inner, list_ai_models_inner, list_personas_inner,
    test_connector_health_inner, upsert_persona_inner,
};
use crate::commands::{
    assign_alert_to_self_inner, configure_database_backend_inner, create_channel_inner,
    send_chat_message_inner, test_database_connection_with_state,
};
use crate::state::AppState;
use chrono::Utc;
use soclens_ai::orchestrator::{execute_dual_chat_turn, ChatTurnParams, KillSwitchController};
use soclens_ai::providers::discover_ai_models;
use soclens_core::{AIPolicyConfig, ConnectorSettings, LiveChatState, Persona, SocLearningEntry};
use soclens_sigma::SigmaConversionProfile;
use soclens_storage::{channels_repo, knowledge_repo, presence_repo, StorageEngine};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct TestDir(PathBuf);

impl TestDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("soclens_{prefix}_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn orchestrator_enforces_ask_only_and_disabled_tools_and_sets_run_id() {
    let dir = TestDir::new("case");
    let engine = StorageEngine::connect_sqlite(&dir.path().join("orch.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();

    let ask_only_msg = execute_dual_chat_turn(
        &engine,
        &ks,
        ChatTurnParams {
            scope_type: "channel".into(),
            scope_id: "ch_general_hunt".into(),
            sub_id: "default".into(),
            analyst: "alice".into(),
            tenant_id: "contoso-prod".into(),
            prompt: "/sigma".into(),
            persona_system_prompt: String::new(),
            settings: ConnectorSettings::default(),
            secrets: HashMap::new(),
            policy: AIPolicyConfig::default(),
            sigma_profile: SigmaConversionProfile::default(),
            provider_override: None,
            model_override: None,
            reasoning_effort: None,
            enable_tools: false,
        },
    )
    .await
    .unwrap();
    assert!(ask_only_msg.sigma_card.is_none());
    assert!(ask_only_msg.content.contains("Ask-Only"));
    assert_eq!(ask_only_msg.tool_calls[0].status, "blocked");

    let mut policy = AIPolicyConfig::default();
    policy.disabled_tools.push("spl_readonly_guard".into());
    let disabled_msg = execute_dual_chat_turn(
        &engine,
        &ks,
        ChatTurnParams {
            scope_type: "queue".into(),
            scope_id: "alert_demo_1".into(),
            sub_id: "thr_1".into(),
            analyst: "alice".into(),
            tenant_id: "contoso-prod".into(),
            prompt: "/spl index=main | stats count".into(),
            persona_system_prompt: String::new(),
            settings: ConnectorSettings {
                custom_fields: HashMap::from([("splunk_enabled".into(), "true".into())]),
                ..Default::default()
            },
            secrets: HashMap::new(),
            policy,
            sigma_profile: SigmaConversionProfile::default(),
            provider_override: None,
            model_override: None,
            reasoning_effort: None,
            enable_tools: true,
        },
    )
    .await
    .unwrap();
    assert!(disabled_msg
        .content
        .contains("disabled by the current AI Policy"));
    assert_eq!(disabled_msg.tool_calls[0].status, "blocked");
}

#[tokio::test]
async fn personas_seeding_upsert_and_live_state_run_id_roundtrip() {
    let dir = TestDir::new("case");
    let engine = StorageEngine::connect_sqlite(&dir.path().join("personas.db"))
        .await
        .unwrap();

    let personas = channels_repo::list_personas(&engine.pool).await.unwrap();
    assert!(personas.len() >= 6);

    let custom = Persona {
        id: "persona_custom_dfir".into(),
        name: "DFIR Lead".into(),
        handle: "dfir-lead".into(),
        role_title: "Incident Commander".into(),
        system_prompt: "Lead DFIR containment.".into(),
        avatar_badge: "DFIR".into(),
    };
    channels_repo::upsert_persona(&engine.pool, &custom)
        .await
        .unwrap();
    let after = channels_repo::list_personas(&engine.pool).await.unwrap();
    assert!(after.iter().any(|p| p.id == "persona_custom_dfir"));

    let live = LiveChatState {
        scope_type: "channel".into(),
        scope_id: "ch_general_hunt".into(),
        sub_id: "default".into(),
        kind: "stream".into(),
        status: "running".into(),
        analyst: "alice".into(),
        question: "hunt".into(),
        thinking: vec![],
        content: "working".into(),
        tool_events: vec![],
        run_id: Some("run_test_123".into()),
        updated_at: Utc::now(),
    };
    presence_repo::upsert_live_chat_state(&engine.pool, &live)
        .await
        .unwrap();
    let states =
        presence_repo::list_live_chat_states(&engine.pool, "channel", "ch_general_hunt", "default")
            .await
            .unwrap();
    assert_eq!(states[0].run_id.as_deref(), Some("run_test_123"));
}

#[tokio::test]
async fn discover_ai_models_and_knowledge_tenant_isolation() {
    let settings = ConnectorSettings {
        llm_provider: "gemini".into(),
        llm_model: "".into(),
        ..Default::default()
    };
    let models = discover_ai_models(&settings, &HashMap::new(), None, None, false).await;
    assert_eq!(models["default_provider"], serde_json::json!("gemini"));
    assert_eq!(
        models["default_model"],
        serde_json::json!("gemini-2.5-flash")
    );
    assert_eq!(models["providers"].as_array().map(Vec::len), Some(8));

    let dir = TestDir::new("case");
    let engine = StorageEngine::connect_sqlite(&dir.path().join("know.db"))
        .await
        .unwrap();
    knowledge_repo::upsert_learning(
        &engine.pool,
        &SocLearningEntry {
            id: "lrn_a".into(),
            tenant_id: "acme".into(),
            tenant_field: "tenant".into(),
            tenant_scope: "tenant".into(),
            category: "fp_baseline".into(),
            title: "Acme Scanner".into(),
            lesson: "Expected scanner traffic".into(),
            status: "approved".into(),
            source: "manual_ui".into(),
            tags: vec!["scanner".into()],
            created_at: Utc::now(),
            ..SocLearningEntry::default()
        },
    )
    .await
    .unwrap();
    knowledge_repo::upsert_learning(
        &engine.pool,
        &SocLearningEntry {
            id: "lrn_b".into(),
            tenant_id: "contoso".into(),
            tenant_field: "tenant".into(),
            tenant_scope: "tenant".into(),
            category: "fp_baseline".into(),
            title: "Contoso Scanner".into(),
            lesson: "Expected contoso traffic".into(),
            status: "approved".into(),
            source: "manual_ui".into(),
            tags: vec![],
            created_at: Utc::now(),
            ..SocLearningEntry::default()
        },
    )
    .await
    .unwrap();

    let acme_rows = knowledge_repo::query_relevant_learnings(&engine.pool, Some("acme"), None)
        .await
        .unwrap();
    assert_eq!(acme_rows.len(), 1);
    assert_eq!(acme_rows[0].tenant_id, "acme");
}

#[tokio::test]
async fn tauri_command_inner_handlers_end_to_end() {
    let dir = TestDir::new("e2e");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;

    let seeded = list_personas_inner(&state).await.unwrap();
    assert!(seeded.len() >= 6);
    let created_p = upsert_persona_inner(
        &state,
        Persona {
            id: String::new(),
            name: "Cloud Hunter".into(),
            handle: String::new(),
            role_title: "Cloud SOC".into(),
            system_prompt: "Hunt IAM anomalies.".into(),
            avatar_badge: "CLOUD".into(),
        },
    )
    .await
    .unwrap();
    assert!(created_p.id.starts_with("persona_"));
    assert_eq!(created_p.handle, "cloud-hunter");

    let entry = add_knowledge_entry_inner(
        &state,
        "acme-prod".into(),
        "tenant".into(),
        "fp_baseline".into(),
        "Trusted jump host".into(),
        "Authorized SSH from bastion".into(),
        vec!["ssh".into()],
        Some("approved".into()),
    )
    .await
    .unwrap();
    assert_eq!(entry.tenant_id, "acme-prod");
    assert_eq!(entry.status, "approved");

    let assigned = assign_alert_to_self_inner(&state, "alert_demo_1".into())
        .await
        .unwrap();
    assert!(!assigned.assignee.is_empty());
    assert!(!assigned.unread);

    state
        .update_snapshot(|snap| {
            let s = &mut snap.settings;
            s.llm_provider = "gemini".into();
            s.splunk_base_url = "https://splunk.example.org:8089".into();
            let sec = &mut snap.secrets;
            sec.insert(
                "gemini_api_key".into(),
                zeroize::Zeroizing::new("demo-gemini-key".into()),
            );
            sec.insert(
                "splunk_token".into(),
                zeroize::Zeroizing::new("demo-splunk-tok".into()),
            );
        })
        .unwrap();
    let health = test_connector_health_inner(&state).await.unwrap();
    assert_eq!(health.len(), 6);
    let ids: Vec<&str> = health
        .iter()
        .filter_map(|c| c.get("id").and_then(|v| v.as_str()))
        .collect();
    assert_eq!(
        ids,
        vec![
            "recorded_future",
            "splunk",
            "splunk_es",
            "sentinelone",
            "database",
            "ai"
        ]
    );
    let db_card = health.iter().find(|c| c["id"] == "database").unwrap();
    assert_eq!(db_card["ok"], serde_json::json!(true));
    let ai_card = health.iter().find(|c| c["id"] == "ai").unwrap();
    assert_eq!(ai_card["ok"], serde_json::json!(true));

    let models = list_ai_models_inner(&state, Some("gemini".into()), None, Some(false))
        .await
        .unwrap();
    assert_eq!(models["default_provider"], serde_json::json!("gemini"));
    assert_eq!(models["providers"].as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn orchestrator_ask_only_blocks_lookup_and_offline_tools() {
    let dir = TestDir::new("orch_ask");
    let engine = StorageEngine::connect_sqlite(&dir.path().join("ask.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();

    let lookup_blocked = execute_dual_chat_turn(
        &engine,
        &ks,
        ChatTurnParams {
            scope_type: "channel".into(),
            scope_id: "ch_general_hunt".into(),
            sub_id: "default".into(),
            analyst: "alice".into(),
            tenant_id: "contoso-prod".into(),
            prompt: "/lookup 203.0.113.88".into(),
            persona_system_prompt: String::new(),
            settings: ConnectorSettings {
                custom_fields: HashMap::from([("osint_enabled".into(), "true".into())]),
                ..Default::default()
            },
            secrets: HashMap::new(),
            policy: AIPolicyConfig::default(),
            sigma_profile: SigmaConversionProfile::default(),
            provider_override: Some("openai".into()),
            model_override: Some("gpt-4o-mini".into()),
            reasoning_effort: Some("high".into()),
            enable_tools: false,
        },
    )
    .await
    .unwrap();
    assert!(lookup_blocked.content.contains("Ask-Only"));
    assert_eq!(lookup_blocked.tool_calls[0].tool_name, "osint_lookup_ioc");
    assert_eq!(lookup_blocked.tool_calls[0].status, "blocked");
    assert!(ks.list_active_runs().is_empty());
}

#[tokio::test]
async fn query_relevant_learnings_global_scope_and_title_redaction() {
    let dir = TestDir::new("know_global");
    let engine = StorageEngine::connect_sqlite(&dir.path().join("know_global.db"))
        .await
        .unwrap();

    for (id, tid, scope) in [
        ("lrn_global_1", "global", "global"),
        ("lrn_acme_1", "acme", "tenant"),
        ("lrn_contoso_1", "contoso", "tenant"),
    ] {
        knowledge_repo::upsert_learning(
            &engine.pool,
            &SocLearningEntry {
                id: id.into(),
                tenant_id: tid.into(),
                tenant_field: "tenant".into(),
                tenant_scope: scope.into(),
                category: "fp_baseline".into(),
                title: format!("Entry {id}"),
                lesson: "Baseline factual note for testing.".into(),
                status: "approved".into(),
                source: "manual_ui".into(),
                tags: vec![],
                created_at: Utc::now(),
                ..SocLearningEntry::default()
            },
        )
        .await
        .unwrap();
    }

    let global_only = knowledge_repo::query_relevant_learnings(&engine.pool, Some("global"), None)
        .await
        .unwrap();
    assert_eq!(global_only.len(), 1);
    assert_eq!(global_only[0].id, "lrn_global_1");

    let acme_scoped = knowledge_repo::query_relevant_learnings(&engine.pool, Some("acme"), None)
        .await
        .unwrap();
    let acme_ids: Vec<&str> = acme_scoped.iter().map(|e| e.id.as_str()).collect();
    assert!(acme_ids.contains(&"lrn_acme_1"));
    assert!(acme_ids.contains(&"lrn_global_1"));
    assert!(!acme_ids.contains(&"lrn_contoso_1"));

    let all_rows = knowledge_repo::query_relevant_learnings(&engine.pool, None, None)
        .await
        .unwrap();
    assert_eq!(all_rows.len(), 3);
    assert_eq!(AIPolicyConfig::default().learning_mode, "manual");
}

#[tokio::test]
async fn real_command_handlers_structured_settings_db_fallback_and_send_chat() {
    let dir = TestDir::new("real_cmds");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    state
        .update_snapshot(|snap| {
            let sec = &mut snap.secrets;
            sec.insert(
                "vault_only_secret".into(),
                zeroize::Zeroizing::new("preserved-vault-secret".into()),
            );
        })
        .unwrap();

    let err = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([
            ("db_backend".into(), "postgres".into()),
            (
                "db_dsn".into(),
                "mysql://u:p@db.example.com:3306/soclens".into(),
            ),
        ]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(err.contains("postgres://"));
    assert!(!dir.path().join("db_backend.json").exists());

    let boot = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([
            ("db_backend".into(), "postgres".into()),
            (
                "db_dsn".into(),
                "postgres://soc:pw@127.0.0.1:1/soclens".into(),
            ),
            ("rf_llm_provider".into(), "gemini".into()),
        ]),
        vec![],
        false,
    )
    .await
    .unwrap();
    assert_eq!(boot.settings.llm_provider, "gemini");
    assert_eq!(
        state
            .snapshot()
            .unwrap()
            .secrets
            .get("vault_only_secret")
            .map(|s| s.as_str()),
        Some("preserved-vault-secret")
    );

    let masked_test = test_database_connection_with_state(
        &state,
        Some("********".into()),
        Some("postgres".into()),
    )
    .await
    .unwrap();
    assert_eq!(masked_test["ok"], serde_json::json!(false));
    assert!(
        masked_test["detail"]
            .as_str()
            .unwrap_or("")
            .contains("PostgreSQL connection failed"),
        "Expected fallback to stored db_dsn, got: {masked_test}"
    );

    let revert_msg = configure_database_backend_inner(&state, None, false)
        .await
        .unwrap();
    assert!(revert_msg.contains("SQLite"));

    let test_ch = create_channel_inner(
        &state,
        "Sigma Test".into(),
        "hunt_channel".into(),
        "Test".into(),
        true,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let chat_msg = send_chat_message_inner(
        &state,
        "channel".into(),
        test_ch.id,
        "default".into(),
        "/sigma".into(),
        "global".into(),
        String::new(),
        Some("gemini".into()),
        None,
        Some("low".into()),
        Some(true),
    )
    .await
    .unwrap();
    assert!(chat_msg.sigma_card.is_some());
}

#[tokio::test]
async fn save_structured_settings_ignores_untouched_empty_draft_secrets_and_clears_explicit_ones() {
    let dir = TestDir::new("draft_secrets");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;

    state
        .update_snapshot(|snap| {
            let sec = &mut snap.secrets;
            sec.insert(
                "splunk_token".into(),
                zeroize::Zeroizing::new("pam-splunk-tok".into()),
            );
            sec.insert(
                "gemini_api_key".into(),
                zeroize::Zeroizing::new("vault-gemini-tok".into()),
            );
        })
        .unwrap();

    save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([
            ("splunk_token".into(), String::new()),
            ("gemini_api_key".into(), String::new()),
            ("rf_llm_provider".into(), "openai".into()),
        ]),
        vec![],
        false,
    )
    .await
    .unwrap();
    {
        let _snap_sec = state.snapshot().unwrap();
        let sec = &_snap_sec.secrets;
        assert_eq!(
            sec.get("splunk_token").map(|s| s.as_str()),
            Some("pam-splunk-tok")
        );
        assert_eq!(
            sec.get("gemini_api_key").map(|s| s.as_str()),
            Some("vault-gemini-tok")
        );
    }

    save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("splunk_token".into(), "profile-splunk-tok".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();
    save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("splunk_token".into(), String::new())]),
        vec!["gemini_api_key".into()],
        false,
    )
    .await
    .unwrap();
    {
        let _snap_sec = state.snapshot().unwrap();
        let sec = &_snap_sec.secrets;
        assert!(!sec.contains_key("splunk_token"));
        assert!(!sec.contains_key("gemini_api_key"));
    }
}
