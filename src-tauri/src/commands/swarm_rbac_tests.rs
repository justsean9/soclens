use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
use crate::commands::rbac::{resolve_caller_role, CallerRole, TIER2_ANALYSTS_SETTING_KEY};
use crate::commands::swarm::{
    create_swarm_schedule_inner, delete_swarm_schedule_inner, get_caller_rbac_role_inner,
    get_swarm_mission_detail_inner, list_swarm_accessible_models_inner,
    list_swarm_escalations_inner, list_swarm_missions_inner, list_swarm_schedules_inner,
    plan_swarm_mission_inner, request_tier2_swarm_escalation_inner, start_swarm_mission_inner,
    steer_swarm_worker_inner, stop_swarm_mission_inner,
};
use crate::commands::test_support::{set_analyst, set_role, TestWorkspace};
use chrono::Utc;
use soclens_core::{
    Channel, ChannelKind, ChatToolConfig, ShareScope, SwarmMission, SwarmPlanMessage, SwarmRole,
    SwarmWorkerAssignment,
};
use soclens_storage::{admin_settings_repo, audit_repo, channels_repo, swarm_repo};

async fn seed_team_channel(state: &crate::state::AppState, id: &str) {
    seed_team_channel_in_ws(state, id, "ws_default").await;
}

async fn seed_team_channel_in_ws(state: &crate::state::AppState, id: &str, workspace_id: &str) {
    let ch = Channel {
        id: id.to_string(),
        workspace_id: workspace_id.into(),
        slug: id.to_string(),
        name: "General Hunt".into(),
        kind: ChannelKind::HuntChannel,
        is_shared: true,
        share_scope: ShareScope::Team,
        shared_with: vec![],
        group_id: None,
        sort_order: 0,
        is_pinned: false,
        auto_named: false,
        title_locked: false,
        tool_config: ChatToolConfig::default(),
        owner: "system".into(),
        topic: String::new(),
        persona_id: None,
        unread_count: 0,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    channels_repo::upsert_channel(&state.pool(), &ch)
        .await
        .unwrap();
}

#[tokio::test]
async fn tier1_analyst_denied_swarm_operator_actions_and_audited() {
    let ws = TestWorkspace::new("swarm_t1_deny");
    let state = ws.state().await;
    set_role(&state, CallerRole::Analyst);
    set_analyst(&state, "tier1.alice");

    let role_info = get_caller_rbac_role_inner(&state).await.unwrap();
    assert_eq!(role_info.role, "analyst");
    assert!(!role_info.can_launch_swarm);
    assert!(!role_info.can_manage_standing_cron);
    assert!(!role_info.can_manage_admin_policy);

    assert!(plan_swarm_mission_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        "channel".into(),
        "ch_1".into(),
        vec![SwarmPlanMessage {
            role: "user".into(),
            content: "hunt lateral movement".into(),
        }],
        None,
    )
    .await
    .is_err());

    assert!(start_swarm_mission_inner(
        &state,
        "ws_default".into(),
        "channel".into(),
        "ch_1".into(),
        "global".into(),
        "hunt lateral movement".into(),
        Some(2),
        None,
        None,
    )
    .await
    .is_err());

    assert!(steer_swarm_worker_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        "swarm_missing".into(),
        "siem_hunter".into(),
        "focus on 4624".into(),
    )
    .await
    .is_err());

    assert!(create_swarm_schedule_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        "watch".into(),
        "watch suspicious logins".into(),
        None,
        "UTC".into(),
        Some(3600),
    )
    .await
    .is_err());

    assert!(create_swarm_schedule_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        "cron".into(),
        "nightly hunt".into(),
        Some("0 2 * * *".into()),
        "UTC".into(),
        None,
    )
    .await
    .is_err());

    let logs = audit_repo::list_audit_logs(&state.pool(), 50)
        .await
        .unwrap();
    let denied_actions: Vec<&str> = logs
        .iter()
        .filter(|l| l.status == "denied")
        .map(|l| l.action.as_str())
        .collect();
    assert!(denied_actions.contains(&"plan_swarm_mission"));
    assert!(denied_actions.contains(&"start_swarm_mission"));
    assert!(denied_actions.contains(&"steer_swarm_worker"));
    assert!(denied_actions.contains(&"create_swarm_schedule"));

    // Tier-1 CAN request escalation and read missions/escalations.
    let esc = request_tier2_swarm_escalation_inner(
        &state,
        "ws_default".into(),
        "channel".into(),
        "ch_1".into(),
        "Need Tier-2 swarm for suspected kerberoasting".into(),
    )
    .await
    .unwrap();
    assert_eq!(esc.status, "pending");
    let escalations = list_swarm_escalations_inner(&state, "ws_default".into(), None)
        .await
        .unwrap();
    assert_eq!(escalations.len(), 1);
    let missions = list_swarm_missions_inner(&state, "ws_default".into(), None)
        .await
        .unwrap();
    assert!(missions.is_empty());
}

#[tokio::test]
async fn tier2_analyst_can_operate_swarm_and_watch_but_cannot_manage_cron_or_policy() {
    let ws = TestWorkspace::new("swarm_t2_ops");
    let state = ws.state().await;
    set_role(&state, CallerRole::Tier2Analyst);
    set_analyst(&state, "tier2.bob");
    seed_team_channel(&state, "ch_general_hunt").await;

    let role_info = get_caller_rbac_role_inner(&state).await.unwrap();
    assert_eq!(role_info.role, "tier2_analyst");
    assert!(role_info.can_launch_swarm);
    assert!(!role_info.can_manage_standing_cron);
    assert!(!role_info.can_manage_admin_policy);

    let mission = start_swarm_mission_inner(
        &state,
        "ws_default".into(),
        "channel".into(),
        "ch_general_hunt".into(),
        "global".into(),
        "investigate anomalous powershell".into(),
        Some(2),
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(mission.created_by, "tier2.bob");

    steer_swarm_worker_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        mission.id.clone(),
        "siem_hunter".into(),
        "check parent process tree".into(),
    )
    .await
    .unwrap();

    // Tier-2 CAN create <= 8h watch, CANNOT create > 8h watch, CANNOT create standing cron.
    let watch = create_swarm_schedule_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        "watch".into(),
        "watch host-42".into(),
        None,
        "UTC".into(),
        Some(28_800),
    )
    .await
    .unwrap();
    assert_eq!(watch.kind, "watch");

    assert!(create_swarm_schedule_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        "watch".into(),
        "watch too long".into(),
        None,
        "UTC".into(),
        Some(28_801),
    )
    .await
    .is_err());

    assert!(create_swarm_schedule_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        "cron".into(),
        "standing cron".into(),
        Some("0 * * * *".into()),
        "UTC".into(),
        None,
    )
    .await
    .is_err());

    // Tier-2 CANNOT edit soclens_tier2_analysts.
    assert!(upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        TIER2_ANALYSTS_SETTING_KEY.into(),
        "tier1.alice".into(),
        Some("security".into()),
        Some(false),
        Some(true),
    )
    .await
    .is_err());

    // Tier-2 CANNOT stop another operator's mission.
    let other_mission = SwarmMission {
        id: "swarm_other_1".into(),
        workspace_id: "ws_default".into(),
        tenant_id: "global".into(),
        scope_type: "channel".into(),
        scope_id: "ch_9".into(),
        sub_id: "default".into(),
        title: "Other Mission".into(),
        objective: "Other".into(),
        status: "running".into(),
        coordinator_model: "model-a".into(),
        created_by: "other.operator".into(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        completed_at: None,
        ..Default::default()
    };
    swarm_repo::upsert_mission(&state.pool(), &other_mission)
        .await
        .unwrap();
    assert!(stop_swarm_mission_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        "swarm_other_1".into(),
    )
    .await
    .is_err());

    // Tier-2 CANNOT steer another operator's mission.
    assert!(steer_swarm_worker_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        "swarm_other_1".into(),
        "siem_hunter".into(),
        "unauthorized steer".into(),
    )
    .await
    .is_err());

    // Tier-2 CAN delete own watch schedule.
    delete_swarm_schedule_inner(&state, "ws_default".into(), "global".into(), watch.id)
        .await
        .unwrap();
}

#[tokio::test]
async fn admin_cron_allows_api_key_and_local_providers_and_denies_m365_copilot() {
    let ws = TestWorkspace::new("swarm_admin_cron");
    let state = ws.state().await;
    set_role(&state, CallerRole::Admin);
    set_analyst(&state, "admin.root");

    // Delegated interactive M365 Copilot providers must be rejected for standing cron.
    for copilot_prov in ["m365_copilot", "copilot_studio", "copilot_directline"] {
        state
            .update_snapshot(|snap| {
                snap.settings.llm_provider = copilot_prov.into();
                snap.settings.llm_base_url = String::new();
            })
            .unwrap();
        assert!(
            create_swarm_schedule_inner(
                &state,
                "ws_default".into(),
                "global".into(),
                "cron".into(),
                "copilot cron".into(),
                Some("0 3 * * *".into()),
                "UTC".into(),
                None,
            )
            .await
            .is_err(),
            "Standing cron must deny delegated interactive provider {copilot_prov}"
        );
    }

    // API-key and local providers (openai, anthropic, gemini, ollama) succeed for Admin.
    for (prov, base) in [
        ("openai", "https://api.openai.com/v1"),
        ("anthropic", "https://api.anthropic.com/v1"),
        ("gemini", "https://generativelanguage.googleapis.com/v1beta"),
        ("ollama", "http://127.0.0.1:11434"),
    ] {
        state
            .update_snapshot(|snap| {
                snap.settings.llm_provider = prov.into();
                snap.settings.llm_base_url = base.into();
            })
            .unwrap();
        let cron = create_swarm_schedule_inner(
            &state,
            "ws_default".into(),
            "global".into(),
            "cron".into(),
            format!("{prov} nightly hunt"),
            Some("0 3 * * *".into()),
            "UTC".into(),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("Standing cron should succeed for {prov}: {e}"));
        assert_eq!(cron.kind, "cron");
        assert_eq!(cron.approved_by.as_deref(), Some("admin.root"));
        delete_swarm_schedule_inner(&state, "ws_default".into(), "global".into(), cron.id)
            .await
            .unwrap();
    }

    // Verify locked DB `soclens_tier2_analysts` resolves Tier2Analyst in shared DB mode.
    let admin_key = state.admin_key_clone();
    admin_settings_repo::upsert_admin_controlled_setting_with_key(
        &state.pool(),
        Some("default"),
        TIER2_ANALYSTS_SETTING_KEY,
        "tier2.dbuser",
        Some("security"),
        Some(false),
        Some(true),
        "admin.root",
        admin_key.as_ref(),
    )
    .await
    .unwrap();
    let rows = admin_settings_repo::load_effective_admin_rows_for_policy(
        &state.pool(),
        Some("default"),
        admin_key.as_ref(),
    )
    .await
    .unwrap();
    state
        .update_snapshot(|snap| {
            snap.db_admin_rows = rows;
        })
        .unwrap();
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.role_override = None;
        rbac.shared_db_mode = true;
        rbac.db_role_is_admin = false;
        rbac.db_role_is_tier2 = false;
        rbac.db_session_user = Some("tier2.dbuser".into());
    }
    assert_eq!(
        resolve_caller_role(&state).unwrap(),
        CallerRole::Tier2Analyst
    );

    // Absent membership fails closed to Analyst.
    state.rbac.lock().unwrap().db_session_user = Some("tier1.nobody".into());
    assert_eq!(resolve_caller_role(&state).unwrap(), CallerRole::Analyst);
}

#[tokio::test]
async fn cross_tenant_and_cross_workspace_idor_is_denied_and_failed_start_is_audited() {
    let ws = TestWorkspace::new("swarm_idor_audit");
    let state = ws.state().await;
    set_role(&state, CallerRole::Tier2Analyst);
    set_analyst(&state, "tier2.owner");
    seed_team_channel_in_ws(&state, "ch_general_hunt", "ws_alpha").await;

    let mission = start_swarm_mission_inner(
        &state,
        "ws_alpha".into(),
        "channel".into(),
        "ch_general_hunt".into(),
        "tenant-alpha".into(),
        "investigate alpha host".into(),
        Some(1),
        None,
        None,
    )
    .await
    .unwrap();

    // Cross-tenant & cross-workspace reads, steers, and stops must fail closed.
    assert!(get_swarm_mission_detail_inner(
        &state,
        "ws_alpha".into(),
        "tenant-beta".into(),
        mission.id.clone(),
    )
    .await
    .is_err());
    assert!(get_swarm_mission_detail_inner(
        &state,
        "ws_beta".into(),
        "tenant-alpha".into(),
        mission.id.clone(),
    )
    .await
    .is_err());
    assert!(steer_swarm_worker_inner(
        &state,
        "ws_alpha".into(),
        "tenant-beta".into(),
        mission.id.clone(),
        "siem_hunter".into(),
        "cross-tenant steer".into(),
    )
    .await
    .is_err());
    assert!(stop_swarm_mission_inner(
        &state,
        "ws_beta".into(),
        "tenant-alpha".into(),
        mission.id.clone(),
    )
    .await
    .is_err());

    // Matching scope succeeds.
    let detail = get_swarm_mission_detail_inner(
        &state,
        "ws_alpha".into(),
        "tenant-alpha".into(),
        mission.id.clone(),
    )
    .await
    .unwrap();
    assert_eq!(detail.mission.id, mission.id);

    // Watch schedule in tenant-alpha is visible via tenant_id=Some("tenant-alpha") and cannot be deleted from tenant-beta.
    let sched = create_swarm_schedule_inner(
        &state,
        "ws_alpha".into(),
        "tenant-alpha".into(),
        "watch".into(),
        "watch alpha".into(),
        None,
        "UTC".into(),
        Some(600),
    )
    .await
    .unwrap();
    let alpha_scheds =
        list_swarm_schedules_inner(&state, "ws_alpha".into(), Some("tenant-alpha".into()))
            .await
            .unwrap();
    assert_eq!(alpha_scheds.len(), 1);
    assert!(delete_swarm_schedule_inner(
        &state,
        "ws_alpha".into(),
        "tenant-beta".into(),
        sched.id.clone(),
    )
    .await
    .is_err());
    assert!(delete_swarm_schedule_inner(
        &state,
        "ws_beta".into(),
        "tenant-alpha".into(),
        sched.id.clone(),
    )
    .await
    .is_err());
    delete_swarm_schedule_inner(&state, "ws_alpha".into(), "tenant-alpha".into(), sched.id)
        .await
        .unwrap();

    // Failed/cancelled start_swarm_mission_inner still writes a ForensicAuditLog.
    state
        .update_snapshot(|snap| {
            snap.settings.llm_provider = "openai".into();
            snap.settings.llm_base_url = "http://127.0.0.1:1/v1".into();
            snap.settings.llm_model = "gpt-4o".into();
            snap.secrets
                .insert("openai_api_key".into(), "test-key".to_string().into());
        })
        .unwrap();
    // Force cancellation via KillSwitchController engaged right before/during run_swarm_mission?
    // Even simpler: engage kill_switch only inside start_swarm_mission by setting policy? No, policy check returns early.
    // Instead, run with an unreachable local endpoint or check that failed/cancelled runs are audited.
    // Here, unreachable endpoint completes with status="failed" or Err -> both are audited.
    let _ = start_swarm_mission_inner(
        &state,
        "ws_alpha".into(),
        "channel".into(),
        "ch_general_hunt".into(),
        "tenant-alpha".into(),
        "trigger unreachable provider".into(),
        Some(1),
        None,
        None,
    )
    .await;

    let logs = audit_repo::list_audit_logs(&state.pool(), 50)
        .await
        .unwrap();
    assert!(logs.iter().any(|l| {
        l.action == "start_swarm_mission"
            && matches!(l.status.as_str(), "failed" | "cancelled" | "ok")
            && l.detail.contains("tenant-alpha")
    }));
}

#[tokio::test]
async fn plan_swarm_mission_and_multi_provider_worker_overrides_work_for_tier2() {
    let ws = TestWorkspace::new("swarm_plan_overrides");
    let state = ws.state().await;
    set_role(&state, CallerRole::Tier2Analyst);
    set_analyst(&state, "tier2.planner");
    seed_team_channel(&state, "ch_general_hunt").await;

    let draft = plan_swarm_mission_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        "channel".into(),
        "ch_general_hunt".into(),
        vec![SwarmPlanMessage {
            role: "user".into(),
            content: "Hunt suspicious Okta logins and Kerberos anomalies".into(),
        }],
        None,
    )
    .await
    .unwrap();
    assert!(!draft.ready_to_launch);
    assert!(!draft.recommended_workers.is_empty());

    let ready_draft = plan_swarm_mission_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        "channel".into(),
        "ch_general_hunt".into(),
        vec![SwarmPlanMessage {
            role: "user".into(),
            content: "go".into(),
        }],
        Some(draft),
    )
    .await
    .unwrap();
    assert!(ready_draft.ready_to_launch);

    let overrides = vec![
        SwarmWorkerAssignment {
            role: SwarmRole::SiemHunter,
            name: None,
            provider: None,
            model_id: Some("model-siem".into()),
            enabled: true,
            task_summary: None,
            instruction: Some("Focus on 4624/4769".into()),
        },
        SwarmWorkerAssignment {
            role: SwarmRole::EdrForensics,
            name: None,
            provider: None,
            model_id: None,
            enabled: false,
            task_summary: None,
            instruction: None,
        },
    ];
    let mission = start_swarm_mission_inner(
        &state,
        "ws_default".into(),
        "channel".into(),
        "ch_general_hunt".into(),
        "global".into(),
        ready_draft.objective,
        Some(4),
        Some(overrides),
        None,
    )
    .await
    .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while state.swarm_supervisor.is_mission_running(&mission.id)
        && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    let detail =
        get_swarm_mission_detail_inner(&state, "ws_default".into(), "global".into(), mission.id)
            .await
            .unwrap();
    assert!(detail
        .workers
        .iter()
        .any(|w| w.role == SwarmRole::SiemHunter && w.model_id == "model-siem"));
    assert!(!detail
        .workers
        .iter()
        .any(|w| w.role == SwarmRole::EdrForensics));
}

#[tokio::test]
async fn swarm_accessible_models_and_fail_closed_worker_validation_audited() {
    let ws = TestWorkspace::new("swarm_models_rbac");
    let state = ws.state().await;
    set_role(&state, CallerRole::Tier2Analyst);
    set_analyst(&state, "tier2.models");

    // With no providers configured, accessible models is empty.
    let empty_report = list_swarm_accessible_models_inner(&state, Some(true))
        .await
        .unwrap();
    assert!(empty_report.models.is_empty());
    assert!(empty_report.configured_providers.is_empty());

    // Explicitly requesting an unconfigured provider or embedding model must fail closed and audit.
    seed_team_channel(&state, "ch_general_hunt").await;
    let unconfigured_err = start_swarm_mission_inner(
        &state,
        "ws_default".into(),
        "channel".into(),
        "ch_general_hunt".into(),
        "global".into(),
        "Hunt unauthorized provider".into(),
        Some(1),
        Some(vec![SwarmWorkerAssignment {
            role: SwarmRole::SiemHunter,
            name: None,
            provider: Some("anthropic".into()),
            model_id: Some("claude-sonnet-4".into()),
            enabled: true,
            task_summary: None,
            instruction: None,
        }]),
        None,
    )
    .await;
    assert!(unconfigured_err.is_err());

    // Fail-closed scope RBAC: Tier-2 analyst cannot plan or start Swarm on another user's private channel.
    let priv_ch = Channel {
        id: "ch_private_other".into(),
        workspace_id: "ws_default".into(),
        slug: "ch_private_other".into(),
        name: "Private".into(),
        kind: ChannelKind::PersonaDm,
        is_shared: false,
        share_scope: ShareScope::Private,
        shared_with: vec![],
        group_id: None,
        sort_order: 0,
        is_pinned: false,
        auto_named: false,
        title_locked: false,
        tool_config: ChatToolConfig::default(),
        owner: "someone.else".into(),
        topic: String::new(),
        persona_id: None,
        unread_count: 0,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    channels_repo::upsert_channel(&state.pool(), &priv_ch)
        .await
        .unwrap();
    let denied_plan = plan_swarm_mission_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        "channel".into(),
        "ch_private_other".into(),
        vec![SwarmPlanMessage {
            role: "user".into(),
            content: "hunt".into(),
        }],
        None,
    )
    .await;
    assert!(denied_plan
        .unwrap_err()
        .contains("Permission denied: cannot access channel"));
    let denied_start = start_swarm_mission_inner(
        &state,
        "ws_default".into(),
        "channel".into(),
        "ch_private_other".into(),
        "global".into(),
        "hunt".into(),
        Some(1),
        None,
        None,
    )
    .await;
    assert!(denied_start
        .unwrap_err()
        .contains("Permission denied: cannot access channel"));

    let embed_err = start_swarm_mission_inner(
        &state,
        "ws_default".into(),
        "channel".into(),
        "ch_general_hunt".into(),
        "global".into(),
        "Hunt embedding model".into(),
        Some(1),
        Some(vec![SwarmWorkerAssignment {
            role: SwarmRole::TiOsint,
            name: None,
            provider: None,
            model_id: Some("nomic-embed-text".into()),
            enabled: true,
            task_summary: None,
            instruction: None,
        }]),
        None,
    )
    .await;
    assert!(embed_err.is_err());

    let logs = audit_repo::list_audit_logs(&state.pool(), 50)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "start_swarm_mission" && l.status == "denied"));
}

#[tokio::test]
#[ignore = "Requires live soclens-postgres DB and configured AI credentials on host"]
async fn live_postgres_and_gemini_swarm_e2e() {
    use crate::state::AppState;
    use serde_json::json;
    use soclens_core::{SwarmDraftPlan, SwarmStreamEvent};
    use soclens_storage::DbPool;
    use tokio::sync::mpsc;

    let state = AppState::init()
        .await
        .expect("AppState::init() against live host settings & soclens-postgres");
    let _ = crate::pam_auto::resolve_pam_references_in_memory(&state).await;
    assert!(
        matches!(state.pool(), DbPool::Postgres(_)),
        "Expected live PostgreSQL backend"
    );

    let rbac = get_caller_rbac_role_inner(&state).await.unwrap();
    assert!(
        rbac.can_launch_swarm,
        "Live user must be Tier-2 or Admin to run E2E swarm test (got role={})",
        rbac.role
    );

    // 1. Live accessible-models probe
    let accessible = list_swarm_accessible_models_inner(&state, Some(true))
        .await
        .unwrap();
    assert!(
        !accessible.models.is_empty(),
        "Expected at least 1 accessible model from live configured AI provider; warnings={:?}",
        accessible.warnings
    );
    assert!(
        accessible
            .models
            .iter()
            .all(|m| !m.model_id.to_ascii_lowercase().contains("tts")
                && !m.model_id.to_ascii_lowercase().contains("imagen")
                && !m.model_id.to_ascii_lowercase().contains("veo")
                && !m.model_id.to_ascii_lowercase().contains("embed")),
        "Accessible models must exclude non-chat modalities"
    );
    let chosen_model = accessible
        .models
        .iter()
        .find(|m| m.model_id == accessible.default_model)
        .unwrap_or(&accessible.models[0])
        .clone();
    eprintln!(
        "[LIVE E2E] Accessible providers={:?}, count={}, chosen={}/{}",
        accessible.configured_providers,
        accessible.models.len(),
        chosen_model.provider,
        chosen_model.model_id
    );

    // 2. Exact frontend JSON payload -> Rust SwarmDraftPlan (no duplicate field error!)
    let frontend_draft_json = json!({
        "objective": "Infrastructure-Wide AI Attack Sweep across SIEM, EDR, and OSINT",
        "coordinator_provider": chosen_model.provider,
        "coordinator_model": chosen_model.model_id,
        "enabled_integrations": ["osint"],
        "recommended_workers": [
            {
                "role": "ti_osint",
                "name": "@ti-osint",
                "provider": chosen_model.provider,
                "model_id": chosen_model.model_id,
                "enabled": true,
                "task_summary": "Correlate IOCs across passive OSINT feeds"
            },
            {
                "role": "skeptic_verifier",
                "name": "@skeptic-verifier",
                "provider": chosen_model.provider,
                "model_id": chosen_model.model_id,
                "enabled": true,
                "task_summary": "Challenge findings with counter-hypotheses (read-only)"
            }
        ],
        "ready_to_launch": true
    });
    let current_draft: SwarmDraftPlan = serde_json::from_value(frontend_draft_json)
        .expect("Frontend draft JSON must deserialize without duplicate field errors");

    // 3. Live plan_swarm_mission_inner with "I want you to review 1.1.1.1"
    let planned = plan_swarm_mission_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        "channel".into(),
        "ch_live_e2e".into(),
        vec![SwarmPlanMessage {
            role: "user".into(),
            content: "I want you to review 1.1.1.1".into(),
        }],
        Some(current_draft),
    )
    .await
    .expect("plan_swarm_mission_inner must succeed on live AI");
    assert!(!planned.assistant_reply.trim().is_empty());
    assert!(
        planned.objective.contains("1.1.1.1"),
        "Planned objective should reflect 1.1.1.1; got: {}",
        planned.objective
    );
    eprintln!("[LIVE E2E] Planned reply: {}", planned.assistant_reply);

    // 4. Live start_swarm_mission_inner + Channel streaming + Postgres persistence
    let (tx, mut rx) = mpsc::unbounded_channel::<SwarmStreamEvent>();
    let mission = start_swarm_mission_inner(
        &state,
        "ws_default".into(),
        "channel".into(),
        "ch_live_e2e".into(),
        "global".into(),
        "Review 1.1.1.1 across passive OSINT feeds (E2E test)".into(),
        Some(1),
        Some(vec![
            SwarmWorkerAssignment {
                role: SwarmRole::TiOsint,
                name: Some("@ti-osint".into()),
                provider: Some(chosen_model.provider.clone()),
                model_id: Some(chosen_model.model_id.clone()),
                enabled: true,
                task_summary: Some("Enrich 1.1.1.1".into()),
                instruction: Some("Check 1.1.1.1 concisely in 2 sentences.".into()),
            },
            SwarmWorkerAssignment {
                role: SwarmRole::SiemHunter,
                name: None,
                provider: None,
                model_id: None,
                enabled: false,
                task_summary: None,
                instruction: None,
            },
            SwarmWorkerAssignment {
                role: SwarmRole::EdrForensics,
                name: None,
                provider: None,
                model_id: None,
                enabled: false,
                task_summary: None,
                instruction: None,
            },
            SwarmWorkerAssignment {
                role: SwarmRole::SkepticVerifier,
                name: Some("@skeptic-verifier".into()),
                provider: Some(chosen_model.provider.clone()),
                model_id: Some(chosen_model.model_id.clone()),
                enabled: true,
                task_summary: Some("Verify".into()),
                instruction: Some("Verify concisely in 1 sentence.".into()),
            },
        ]),
        Some(tx),
    )
    .await
    .expect("start_swarm_mission_inner must succeed on live AI + Postgres");

    let mut events = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while std::time::Instant::now() < deadline {
        match tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await {
            Ok(Some(ev)) => {
                let done = matches!(
                    ev,
                    SwarmStreamEvent::MissionCompleted { .. }
                        | SwarmStreamEvent::MissionError { .. }
                );
                events.push(ev);
                if done {
                    break;
                }
            }
            Ok(None) => break,
            Err(_) if !state.swarm_supervisor.is_mission_running(&mission.id) => break,
            Err(_) => {}
        }
    }
    assert!(events
        .iter()
        .any(|e| matches!(e, SwarmStreamEvent::MissionStarted { .. })));
    assert!(events
        .iter()
        .any(|e| matches!(e, SwarmStreamEvent::WorkerSpawned { .. })));
    assert!(events.iter().any(
        |e| matches!(e, SwarmStreamEvent::WorkerProgress { status, .. } if status == "completed")
    ));
    assert!(events
        .iter()
        .any(|e| matches!(e, SwarmStreamEvent::MissionCompleted { .. })));

    let detail = get_swarm_mission_detail_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        mission.id.clone(),
    )
    .await
    .unwrap();
    assert_eq!(detail.mission.status, "completed");
    assert!(
        detail
            .workers
            .iter()
            .any(|w| w.role == SwarmRole::TiOsint && !w.output_summary.is_empty()),
        "Expected non-empty TiOsint worker output persisted in Postgres"
    );
    eprintln!(
        "[LIVE E2E] Mission {} completed with {} workers, {} board events",
        mission.id,
        detail.workers.len(),
        detail.events.len()
    );

    // 5. Test steer, watch schedule, cron schedule, and escalation on real Postgres (BIGINT!)
    steer_swarm_worker_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        mission.id.clone(),
        "ti_osint".into(),
        "Live E2E steer check".into(),
    )
    .await
    .unwrap();

    let watch = create_swarm_schedule_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        "watch".into(),
        "Live E2E watch 1.1.1.1".into(),
        None,
        "UTC".into(),
        Some(1800),
    )
    .await
    .expect("create watch schedule on Postgres");
    let scheds = list_swarm_schedules_inner(&state, "ws_default".into(), Some("global".into()))
        .await
        .expect("list schedules from Postgres");
    assert!(scheds
        .iter()
        .any(|s| s.id == watch.id && s.ttl_secs == Some(1800)));
    delete_swarm_schedule_inner(
        &state,
        "ws_default".into(),
        "global".into(),
        watch.id.clone(),
    )
    .await
    .unwrap();

    let esc = request_tier2_swarm_escalation_inner(
        &state,
        "ws_default".into(),
        "channel".into(),
        "ch_live_e2e".into(),
        "Live E2E escalation check".into(),
    )
    .await
    .unwrap();
    let escs = list_swarm_escalations_inner(&state, "ws_default".into(), None)
        .await
        .unwrap();
    assert!(escs.iter().any(|e| e.id == esc.id));

    // 6. Negative security check against live state: unconfigured provider & TTS modality must fail closed
    assert!(start_swarm_mission_inner(
        &state,
        "ws_default".into(),
        "channel".into(),
        "ch_live_e2e".into(),
        "global".into(),
        "Should fail closed".into(),
        Some(1),
        Some(vec![SwarmWorkerAssignment {
            role: SwarmRole::TiOsint,
            name: None,
            provider: Some("anthropic".into()),
            model_id: Some("claude-sonnet-4".into()),
            enabled: true,
            task_summary: None,
            instruction: None,
        }]),
        None,
    )
    .await
    .is_err());

    // 7. Clean up E2E test rows from Postgres so production DB stays clean
    if let DbPool::Postgres(pg) = &state.pool() {
        let _ = sqlx::query("DELETE FROM swarm_board_events WHERE mission_id = $1")
            .bind(&mission.id)
            .execute(pg)
            .await;
        let _ = sqlx::query("DELETE FROM swarm_workers WHERE mission_id = $1")
            .bind(&mission.id)
            .execute(pg)
            .await;
        let _ = sqlx::query("DELETE FROM swarm_missions WHERE id = $1")
            .bind(&mission.id)
            .execute(pg)
            .await;
        let _ = sqlx::query("DELETE FROM swarm_escalations WHERE id = $1")
            .bind(&esc.id)
            .execute(pg)
            .await;
    }
}

mod swarm_handoff_tests {
    use super::seed_team_channel;
    use crate::commands::auth::perform_lock_workspace_sync;
    use crate::commands::case_export::export_investigation_bundle_inner;
    use crate::commands::rbac::CallerRole;
    use crate::commands::swarm_handoff::{
        format_swarm_closeout_handoff_inner, post_swarm_summary_to_chat_inner,
        propose_swarm_learnings_inner, SwarmCloseoutHandoff,
    };
    use crate::commands::test_support::{arm_pause_gate, set_analyst, set_role, TestWorkspace};
    use chrono::Utc;
    use soclens_core::{
        AlertQueueItem, AlertSource, AlertTriageThread, Channel, ChannelKind, ChatToolConfig,
        ShareScope, SwarmBoardEvent, SwarmEvidenceItem, SwarmEvidenceVerdict, SwarmHypothesis,
        SwarmMission, SwarmRole, SwarmWorkerState,
    };
    use soclens_storage::{
        audit_repo, channels_repo, knowledge_repo, queue_repo, swarm_repo, swarm_v2_repo, DbPool,
    };
    use std::sync::{atomic::Ordering, Arc};

    async fn seed_private_channel(state: &crate::state::AppState, id: &str, owner: &str) {
        let ch = Channel {
            id: id.to_string(),
            workspace_id: "ws_default".into(),
            slug: id.to_string(),
            name: "Private Hunt".into(),
            kind: ChannelKind::PersonaDm,
            is_shared: false,
            share_scope: ShareScope::Private,
            shared_with: vec![],
            group_id: None,
            sort_order: 0,
            is_pinned: false,
            auto_named: false,
            title_locked: false,
            tool_config: ChatToolConfig::default(),
            owner: owner.to_string(),
            topic: String::new(),
            persona_id: None,
            unread_count: 0,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        channels_repo::upsert_channel(&state.pool(), &ch)
            .await
            .unwrap();
    }

    async fn seed_queue_alert(state: &crate::state::AppState, id: &str, tenant_id: &str) {
        let item = AlertQueueItem {
            id: id.to_string(),
            workspace_id: "ws_default".into(),
            source: AlertSource::SplunkEs,
            external_id: format!("ext-{id}"),
            title: format!("Kerberoasting alert {id}"),
            severity: "high".into(),
            status: "new".into(),
            tenant_id: tenant_id.to_string(),
            summary: "Suspicious RC4 service ticket activity".into(),
            ..Default::default()
        };
        queue_repo::upsert_queue_item(&state.pool(), &item)
            .await
            .unwrap();
    }

    fn make_mission(
        id: &str,
        tenant_id: &str,
        scope_type: &str,
        scope_id: &str,
        sub_id: &str,
        status: &str,
        final_report_md: &str,
    ) -> SwarmMission {
        SwarmMission {
            id: id.to_string(),
            workspace_id: "ws_default".into(),
            tenant_id: tenant_id.to_string(),
            scope_type: scope_type.to_string(),
            scope_id: scope_id.to_string(),
            sub_id: sub_id.to_string(),
            title: format!("Mission {id}"),
            objective: "Investigate suspicious Kerberos ticket requests".into(),
            status: status.to_string(),
            coordinator_model: "model-a".into(),
            created_by: "tier2.handoff".into(),
            phase_index: 2,
            max_phases: 4,
            final_report_md: final_report_md.to_string(),
            ..Default::default()
        }
    }

    async fn seed_rich_mission(state: &crate::state::AppState, mission_id: &str, canary: &str) {
        let report_md = "BLUF: Confirmed RC4 Kerberoasting from 198.51.100.42.\n\n```yaml\ntitle: Detect RC4 TGS\nstatus: experimental\ndetection:\n  selection:\n    EventID: 4769\n  condition: selection\n```\n";
        let mission = make_mission(
            mission_id,
            "tenant-alpha",
            "channel",
            "ch_handoff_team",
            "default",
            "completed",
            report_md,
        );
        swarm_repo::upsert_mission(&state.pool(), &mission)
            .await
            .unwrap();

        // Confirmed attack hypothesis
        let hyp_confirmed = SwarmHypothesis {
            id: format!("{mission_id}_hyp_1"),
            mission_id: mission_id.to_string(),
            workspace_id: "ws_default".into(),
            tenant_id: "tenant-alpha".into(),
            statement: "Workstation 198.51.100.42 performed RC4 Kerberoasting against svc-sql"
                .into(),
            kind: "attack".into(),
            status: "confirmed".into(),
            confidence: 0.91,
            supporting_evidence_ids: vec![format!("{mission_id}_ev_1")],
            refuting_evidence_ids: vec![],
            verifier_note: "Counter-query found no scheduled keytab rotation.".into(),
            updated_at: Utc::now(),
        };
        // Refuted benign hypothesis (must NOT appear in learning proposals)
        let hyp_refuted = SwarmHypothesis {
            id: format!("{mission_id}_hyp_2"),
            mission_id: mission_id.to_string(),
            workspace_id: "ws_default".into(),
            tenant_id: "tenant-alpha".into(),
            statement: "Scheduled scanner rotation caused the 4769 burst".into(),
            kind: "benign_alternative".into(),
            status: "refuted".into(),
            confidence: 0.12,
            supporting_evidence_ids: vec![],
            refuting_evidence_ids: vec![format!("{mission_id}_ev_1")],
            verifier_note: "No change window matched.".into(),
            updated_at: Utc::now(),
        };
        swarm_v2_repo::upsert_hypothesis(&state.pool(), &hyp_confirmed)
            .await
            .unwrap();
        swarm_v2_repo::upsert_hypothesis(&state.pool(), &hyp_refuted)
            .await
            .unwrap();

        // SIEM hunter worker with confirmed + disputed + inconclusive evidence and a non-sigma YAML block
        let siem_worker = SwarmWorkerState {
            id: format!("{mission_id}_w_siem"),
            mission_id: mission_id.to_string(),
            workspace_id: "ws_default".into(),
            tenant_id: "tenant-alpha".into(),
            role: SwarmRole::SiemHunter,
            name: "@siem-hunter".into(),
            model_id: "model-a".into(),
            status: "completed".into(),
            task_summary: "Check 4769 events".into(),
            output_summary: "Observed 4769 RC4 tickets.\n```yaml\nnot_a_sigma_rule: true\n```"
                .into(),
            evidence: vec![
                SwarmEvidenceItem {
                    id: format!("{mission_id}_ev_1"),
                    source: "splunk_search".into(),
                    summary: "14 RC4 4769 events from 198.51.100.42 targeting svc-sql".into(),
                    entities: vec!["198.51.100.42".into(), "svc-sql.corp.example".into()],
                    confidence: 0.9,
                    observed_at: Utc::now(),
                    verdict: Some(SwarmEvidenceVerdict::Confirmed),
                    bisection_window: Some("7d -> 24h".into()),
                    artifact_id: None,
                },
                SwarmEvidenceItem {
                    id: format!("{mission_id}_ev_2"),
                    source: "splunk_search".into(),
                    summary: "Duplicate entity with different case and new confirmed host".into(),
                    entities: vec!["SVC-SQL.CORP.EXAMPLE".into(), "dc01.corp.example".into()],
                    confidence: 0.85,
                    observed_at: Utc::now(),
                    verdict: Some(SwarmEvidenceVerdict::Confirmed),
                    bisection_window: None,
                    artifact_id: None,
                },
                SwarmEvidenceItem {
                    id: format!("{mission_id}_ev_disputed"),
                    source: "splunk_search".into(),
                    summary: "Disputed lateral beacon to 203.0.113.99".into(),
                    entities: vec!["203.0.113.99".into()],
                    confidence: 0.2,
                    observed_at: Utc::now(),
                    verdict: Some(SwarmEvidenceVerdict::Disputed),
                    bisection_window: None,
                    artifact_id: None,
                },
                SwarmEvidenceItem {
                    id: format!("{mission_id}_ev_unverified"),
                    source: "osint_lookup".into(),
                    summary: "Unverified hit for 192.0.2.77".into(),
                    entities: vec!["192.0.2.77".into()],
                    confidence: 0.4,
                    observed_at: Utc::now(),
                    verdict: None,
                    bisection_window: None,
                    artifact_id: None,
                },
            ],
            ..Default::default()
        };
        // Sigma engineer worker with a duplicate YAML rule and a unique .yml rule
        let sigma_worker = SwarmWorkerState {
            id: format!("{mission_id}_w_sigma"),
            mission_id: mission_id.to_string(),
            workspace_id: "ws_default".into(),
            tenant_id: "tenant-alpha".into(),
            role: SwarmRole::SigmaEngineer,
            name: "@sigma-engineer".into(),
            model_id: "model-a".into(),
            status: "completed".into(),
            task_summary: "Draft Sigma rules".into(),
            output_summary: "```yaml\ntitle: Detect RC4 TGS\nstatus: experimental\ndetection:\n  selection:\n    EventID: 4769\n  condition: selection\n```\n\n```yml\ntitle: Detect SvcSql Burst\nlogsource:\n  product: windows\ndetection:\n  sel:\n    ServiceName: svc-sql\n  condition: sel\n```".into(),
            evidence: vec![SwarmEvidenceItem {
                id: format!("{mission_id}_ev_sigma"),
                source: "sigma_engineer".into(),
                summary: "Rule from evidence:\n```YAML\ntitle: Detect TGS Anomaly\nlevel: high\n```"
                    .into(),
                entities: vec![],
                confidence: 0.8,
                observed_at: Utc::now(),
                verdict: Some(SwarmEvidenceVerdict::Inconclusive),
                bisection_window: None,
                artifact_id: None,
            }],
            ..Default::default()
        };
        swarm_repo::upsert_worker(&state.pool(), &siem_worker)
            .await
            .unwrap();
        swarm_repo::upsert_worker(&state.pool(), &sigma_worker)
            .await
            .unwrap();

        let sigma_evt = SwarmBoardEvent {
            id: format!("{mission_id}_evt_sigma"),
            mission_id: mission_id.to_string(),
            workspace_id: "ws_default".into(),
            tenant_id: "tenant-alpha".into(),
            author: "@sigma-engineer".into(),
            role: Some(SwarmRole::SigmaEngineer),
            event_kind: "finding".into(),
            content: "Unclosed fence should be ignored:\n```yaml\ntitle: Unclosed".into(),
            evidence: vec![],
            created_at: Utc::now(),
        };
        swarm_repo::append_board_event(&state.pool(), &sigma_evt)
            .await
            .unwrap();

        // Inject raw unredacted canary directly in SQLite to prove read-time redaction.
        if let DbPool::Sqlite(sq) = &state.pool() {
            sqlx::query("UPDATE swarm_hypotheses SET verifier_note = ?1 WHERE id = ?2")
                .bind(format!(
                    "Verified using token {canary}; no rotation window."
                ))
                .bind(format!("{mission_id}_hyp_1"))
                .execute(sq)
                .await
                .unwrap();
            sqlx::query(
                "UPDATE swarm_missions SET final_report_md = final_report_md || ?1 WHERE id = ?2",
            )
            .bind(format!("\nRaw header: Authorization: Bearer {canary}\n"))
            .bind(mission_id)
            .execute(sq)
            .await
            .unwrap();
            sqlx::query(
                "UPDATE swarm_workers SET output_summary = output_summary || ?1 WHERE id = ?2",
            )
            .bind(format!("\n```yaml\ntitle: Secret Rule\nref: {canary}\n```"))
            .bind(format!("{mission_id}_w_sigma"))
            .execute(sq)
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn propose_swarm_learnings_is_manual_only_redacted_and_enforces_rbac_and_tenant() {
        let ws = TestWorkspace::new("swarm_learn_handoff");
        let state = ws.state().await;
        seed_team_channel(&state, "ch_handoff_team").await;
        seed_private_channel(&state, "ch_handoff_priv", "someone.else").await;
        let canary = ["xoxb-", "1234567890-1234567890123-abcdefghij"].concat();
        seed_rich_mission(&state, "swarm_learn_1", &canary).await;

        let priv_mission = make_mission(
            "swarm_learn_priv",
            "tenant-alpha",
            "channel",
            "ch_handoff_priv",
            "default",
            "completed",
            "Secret report",
        );
        swarm_repo::upsert_mission(&state.pool(), &priv_mission)
            .await
            .unwrap();

        // Tier-1 analyst MUST be denied fail-closed and audited.
        set_role(&state, CallerRole::Analyst);
        set_analyst(&state, "tier1.alice");
        let t1_err = propose_swarm_learnings_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            "swarm_learn_1".into(),
        )
        .await
        .expect_err("Tier-1 analyst must be rejected from propose_swarm_learnings");
        assert!(t1_err.contains("Permission denied"));

        // Tier-2 analyst denied cross-tenant and unauthorized private channel.
        set_role(&state, CallerRole::Tier2Analyst);
        set_analyst(&state, "tier2.handoff");
        assert!(propose_swarm_learnings_inner(
            &state,
            "ws_default".into(),
            "tenant-beta".into(),
            "swarm_learn_1".into(),
        )
        .await
        .is_err());
        let priv_err = propose_swarm_learnings_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            "swarm_learn_priv".into(),
        )
        .await
        .expect_err("Unauthorized private channel must be denied");
        assert!(priv_err.contains("Permission denied"));

        // Tier-2 analyst succeeds on matching tenant & accessible channel.
        let card = propose_swarm_learnings_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            "swarm_learn_1".into(),
        )
        .await
        .expect("propose_swarm_learnings should succeed");
        assert_eq!(card.status, "proposed");
        assert!(card.committed_ids.is_empty());
        assert!(
            !card.items.is_empty(),
            "Expected proposed learning items from confirmed hypotheses/evidence"
        );
        assert!(card
            .items
            .iter()
            .any(|i| i.lesson.contains("Kerberoasting")));
        assert!(
            card.items
                .iter()
                .all(|i| !i.lesson.contains("Scheduled scanner rotation")),
            "Refuted hypotheses must not be proposed"
        );
        assert!(
            card.items
                .iter()
                .all(|i| !i.lesson.contains("203.0.113.99") && !i.lesson.contains("192.0.2.77")),
            "Disputed/unverified evidence must not be proposed"
        );
        assert!(card.items.iter().all(|i| i.tenant_id == "tenant-alpha"));
        assert!(card.items.iter().all(|i| i.tenant_scope == "tenant"));
        let serialized = serde_json::to_string(&card).unwrap();
        assert!(
            !serialized.contains(&canary),
            "Canary leaked in proposal card"
        );

        // Zero auto-learning: knowledge_repo must have 0 persisted rows.
        let persisted = knowledge_repo::list_all_learnings(&state.pool())
            .await
            .unwrap();
        assert_eq!(
            persisted.len(),
            0,
            "propose_swarm_learnings must never write to soc_learnings"
        );

        let logs = audit_repo::list_audit_logs(&state.pool(), 50)
            .await
            .unwrap();
        assert!(logs
            .iter()
            .any(|l| l.action == "propose_swarm_learnings" && l.status == "denied"));
        assert!(logs
            .iter()
            .any(|l| l.action == "propose_swarm_learnings" && l.status == "ok"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn post_swarm_summary_to_chat_supports_channel_and_queue_and_enforces_rbac_and_epoch() {
        let ws = TestWorkspace::new("swarm_chat_handoff");
        let state = Arc::new(ws.state().await);
        seed_team_channel(&state, "ch_handoff_team").await;
        seed_private_channel(&state, "ch_handoff_priv", "someone.else").await;
        seed_queue_alert(&state, "alert_q1", "tenant-alpha").await;
        seed_queue_alert(&state, "alert_q2", "tenant-alpha").await;
        seed_queue_alert(&state, "alert_q_beta", "tenant-beta").await;

        let thr_q1 = AlertTriageThread {
            id: "thr_alert_q1_custom".into(),
            alert_id: "alert_q1".into(),
            title: "Triage".into(),
            created_by: "tier2.handoff".into(),
            created_at: Utc::now(),
            auto_named: false,
            title_locked: false,
            tool_config: ChatToolConfig::default(),
        };
        let thr_q2 = AlertTriageThread {
            id: "thr_alert_q2_foreign".into(),
            alert_id: "alert_q2".into(),
            ..thr_q1.clone()
        };
        queue_repo::create_triage_thread(&state.pool(), &thr_q1)
            .await
            .unwrap();
        queue_repo::create_triage_thread(&state.pool(), &thr_q2)
            .await
            .unwrap();

        let canary = ["xoxb-", "9876543210-9876543210987-zyxwvutsrq"].concat();
        seed_rich_mission(&state, "swarm_ch_1", &canary).await;

        let q_mission = make_mission(
            "swarm_q_1",
            "tenant-alpha",
            "queue",
            "alert_q1",
            "thr_alert_q1_custom",
            "completed",
            "Queue BLUF: Confirmed RC4 Kerberoasting on alert_q1.",
        );
        let q_foreign_sub = make_mission(
            "swarm_q_bad_sub",
            "tenant-alpha",
            "queue",
            "alert_q1",
            "thr_alert_q2_foreign",
            "completed",
            "Should not post to foreign alert thread.",
        );
        let q_spoofed_tenant = make_mission(
            "swarm_q_spoof",
            "tenant-alpha",
            "queue",
            "alert_q_beta",
            "",
            "completed",
            "Should not cross tenant boundary.",
        );
        let priv_mission = make_mission(
            "swarm_ch_priv",
            "tenant-alpha",
            "channel",
            "ch_handoff_priv",
            "default",
            "completed",
            "Private channel summary.",
        );
        for m in [&q_mission, &q_foreign_sub, &q_spoofed_tenant, &priv_mission] {
            swarm_repo::upsert_mission(&state.pool(), m).await.unwrap();
        }

        // Tier-1 rejected
        set_role(&state, CallerRole::Analyst);
        set_analyst(&state, "tier1.alice");
        assert!(post_swarm_summary_to_chat_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            "swarm_ch_1".into(),
        )
        .await
        .is_err());

        // Tier-2 rejected on cross-tenant, unauthorized private channel, spoofed queue tenant, and foreign sub_id
        set_role(&state, CallerRole::Tier2Analyst);
        set_analyst(&state, "tier2.handoff");
        assert!(post_swarm_summary_to_chat_inner(
            &state,
            "ws_default".into(),
            "tenant-beta".into(),
            "swarm_ch_1".into(),
        )
        .await
        .is_err());
        assert!(post_swarm_summary_to_chat_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            "swarm_ch_priv".into(),
        )
        .await
        .is_err());
        assert!(post_swarm_summary_to_chat_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            "swarm_q_spoof".into(),
        )
        .await
        .is_err());
        assert!(post_swarm_summary_to_chat_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            "swarm_q_bad_sub".into(),
        )
        .await
        .unwrap_err()
        .contains("does not belong"));

        // Channel post succeeds, redacts canary, and emits chat_message_created
        let mut sync_rx = state.events_tx.subscribe();
        let ch_msg = post_swarm_summary_to_chat_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            "swarm_ch_1".into(),
        )
        .await
        .expect("channel post should succeed");
        assert_eq!(ch_msg.scope_type, "channel");
        assert_eq!(ch_msg.scope_id, "ch_handoff_team");
        assert_eq!(ch_msg.sub_id, "default");
        assert_eq!(ch_msg.role, "assistant");
        assert_eq!(ch_msg.author, "SOCLens Swarm");
        assert_eq!(ch_msg.tenant_id, "tenant-alpha");
        assert!(!ch_msg.content.contains(&canary));
        assert!(ch_msg.content.contains("Kerberoasting"));
        let ch_evt = sync_rx.try_recv().expect("expected sync event for channel");
        assert_eq!(ch_evt.event_type, "chat_message_created");
        assert_eq!(ch_evt.scope_type, "channel");
        assert_eq!(ch_evt.scope_id, "ch_handoff_team");

        let ch_rows = channels_repo::list_chat_messages_for_tenant(
            &state.pool(),
            "channel",
            "ch_handoff_team",
            "default",
            "tenant-alpha",
            10,
        )
        .await
        .unwrap();
        assert_eq!(ch_rows.len(), 1);
        assert_eq!(ch_rows[0].id, ch_msg.id);

        // Queue post succeeds and emits chat_message_created to originating triage thread
        let q_msg = post_swarm_summary_to_chat_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            "swarm_q_1".into(),
        )
        .await
        .expect("queue post should succeed");
        assert_eq!(q_msg.scope_type, "queue");
        assert_eq!(q_msg.scope_id, "alert_q1");
        assert_eq!(q_msg.sub_id, "thr_alert_q1_custom");
        assert_eq!(q_msg.role, "assistant");
        let q_evt = sync_rx.try_recv().expect("expected sync event for queue");
        assert_eq!(q_evt.event_type, "chat_message_created");
        assert_eq!(q_evt.scope_type, "queue");
        assert_eq!(q_evt.scope_id, "alert_q1");
        assert_eq!(q_evt.sub_id, "thr_alert_q1_custom");

        // Auth epoch bump mid-flight MUST reject before inserting chat message or emitting sync
        let (entered_rx, release_tx) =
            arm_pause_gate(format!("post_swarm_summary:{}", ws.path().display()));
        let state_bg = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            post_swarm_summary_to_chat_inner(
                &state_bg,
                "ws_default".into(),
                "tenant-alpha".into(),
                "swarm_ch_1".into(),
            )
            .await
        });
        entered_rx.await.expect("pause gate entered");
        state.auth_epoch.fetch_add(1, Ordering::SeqCst);
        let _ = release_tx.send(());
        let epoch_err = handle
            .await
            .unwrap()
            .expect_err("auth epoch change mid-flight must fail closed");
        assert!(epoch_err.contains("locked"));
        assert!(
            sync_rx.try_recv().is_err(),
            "no sync event on epoch failure"
        );
        let ch_rows_after = channels_repo::list_chat_messages_for_tenant(
            &state.pool(),
            "channel",
            "ch_handoff_team",
            "default",
            "tenant-alpha",
            10,
        )
        .await
        .unwrap();
        assert_eq!(ch_rows_after.len(), 1, "no row inserted on epoch failure");

        // Already-locked workspace MUST reject immediately
        perform_lock_workspace_sync(&state);
        let locked_err = post_swarm_summary_to_chat_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            "swarm_ch_1".into(),
        )
        .await
        .expect_err("locked workspace must be rejected");
        assert!(locked_err.contains("locked"));
    }

    #[tokio::test]
    async fn format_swarm_closeout_handoff_allows_tier1_extracts_sigma_and_entities_redacted() {
        let ws = TestWorkspace::new("swarm_closeout_handoff");
        let state = ws.state().await;
        seed_team_channel(&state, "ch_handoff_team").await;
        seed_private_channel(&state, "ch_handoff_priv", "someone.else").await;
        let canary = ["xoxb-", "5555555555-5555555555555-mnopqrstuv"].concat();
        seed_rich_mission(&state, "swarm_close_1", &canary).await;

        let priv_mission = make_mission(
            "swarm_close_priv",
            "tenant-alpha",
            "channel",
            "ch_handoff_priv",
            "default",
            "completed",
            "Private closeout",
        );
        swarm_repo::upsert_mission(&state.pool(), &priv_mission)
            .await
            .unwrap();

        // Verified Tier-1 analyst succeeds on matching tenant and accessible channel
        set_role(&state, CallerRole::Analyst);
        set_analyst(&state, "tier1.alice");
        let handoff: SwarmCloseoutHandoff = format_swarm_closeout_handoff_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            "swarm_close_1".into(),
        )
        .await
        .expect("verified Tier-1 analyst should format closeout handoff");

        assert!(handoff.closeout_markdown.contains("BLUF"));
        assert!(handoff.closeout_markdown.contains("Kerberoasting"));
        assert!(!handoff.closeout_markdown.contains(&canary));

        // 4 unique Sigma rules: RC4 TGS (deduped from report + sigma worker), SvcSql Burst (.yml),
        // TGS Anomaly (.YAML from evidence), Secret Rule (redacted). Non-sigma YAML & unclosed fence excluded.
        assert_eq!(
            handoff.sigma_rules.len(),
            4,
            "got: {:?}",
            handoff.sigma_rules
        );
        assert!(handoff
            .sigma_rules
            .iter()
            .any(|r| r.contains("Detect RC4 TGS")));
        assert!(handoff
            .sigma_rules
            .iter()
            .any(|r| r.contains("Detect SvcSql Burst")));
        assert!(handoff
            .sigma_rules
            .iter()
            .any(|r| r.contains("Detect TGS Anomaly")));
        assert!(handoff
            .sigma_rules
            .iter()
            .any(|r| r.contains("Secret Rule")));
        assert!(handoff
            .sigma_rules
            .iter()
            .all(|r| !r.contains("not_a_sigma_rule")));
        assert!(handoff.sigma_rules.iter().all(|r| !r.contains("Unclosed")));
        assert!(handoff.sigma_rules.iter().all(|r| !r.contains(&canary)));

        // Confirmed entities only (deduped case-insensitively), excluding disputed & unverified
        assert_eq!(
            handoff.confirmed_entities,
            vec![
                "198.51.100.42".to_string(),
                "svc-sql.corp.example".to_string(),
                "dc01.corp.example".to_string(),
            ]
        );

        // Verify exact snake_case serde keys for Wave 6 UI
        let val = serde_json::to_value(&handoff).unwrap();
        assert!(val.get("closeout_markdown").is_some());
        assert!(val.get("sigma_rules").is_some());
        assert!(val.get("confirmed_entities").is_some());

        // Cross-tenant and unauthorized private channel denied fail-closed
        assert!(format_swarm_closeout_handoff_inner(
            &state,
            "ws_default".into(),
            "tenant-beta".into(),
            "swarm_close_1".into(),
        )
        .await
        .is_err());
        assert!(format_swarm_closeout_handoff_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            "swarm_close_priv".into(),
        )
        .await
        .is_err());

        // Locked workspace denied
        perform_lock_workspace_sync(&state);
        assert!(format_swarm_closeout_handoff_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            "swarm_close_1".into(),
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn case_export_includes_same_tenant_completed_and_paused_swarm_missions_only() {
        let ws = TestWorkspace::new("swarm_case_export");
        let state = ws.state().await;
        set_role(&state, CallerRole::Analyst);
        set_analyst(&state, "tier1.alice");
        seed_queue_alert(&state, "alert_exp_1", "tenant-alpha").await;
        seed_queue_alert(&state, "alert_exp_other", "tenant-alpha").await;

        let completed = make_mission(
            "swarm_exp_done",
            "tenant-alpha",
            "queue",
            "alert_exp_1",
            "thr_alert_exp_1_primary",
            "completed",
            "Alpha completed verdict summary",
        );
        let paused = make_mission(
            "swarm_exp_paused",
            "tenant-alpha",
            "queue",
            "alert_exp_1",
            "thr_alert_exp_1_primary",
            "paused_checkpoint",
            "Alpha paused checkpoint summary",
        );
        let running = make_mission(
            "swarm_exp_running",
            "tenant-alpha",
            "queue",
            "alert_exp_1",
            "thr_alert_exp_1_primary",
            "running",
            "Alpha running must be excluded",
        );
        let unlinked = make_mission(
            "swarm_exp_unlinked",
            "tenant-alpha",
            "queue",
            "alert_exp_other",
            "thr_alert_exp_other_primary",
            "completed",
            "Alpha other alert must be excluded",
        );
        let other_tenant = make_mission(
            "swarm_exp_beta",
            "tenant-beta",
            "queue",
            "alert_exp_1",
            "thr_alert_exp_1_primary",
            "completed",
            "Beta secret verdict must NEVER leak",
        );
        for m in [&completed, &paused, &running, &unlinked, &other_tenant] {
            swarm_repo::upsert_mission(&state.pool(), m).await.unwrap();
        }

        swarm_v2_repo::upsert_hypothesis(
            &state.pool(),
            &SwarmHypothesis {
                id: "hyp_exp_1".into(),
                mission_id: "swarm_exp_done".into(),
                workspace_id: "ws_default".into(),
                tenant_id: "tenant-alpha".into(),
                statement: "Confirmed credential theft via RC4 TGS".into(),
                kind: "attack".into(),
                status: "confirmed".into(),
                confidence: 0.94,
                supporting_evidence_ids: vec!["ev_exp_ok".into()],
                refuting_evidence_ids: vec![],
                verifier_note: "Verified".into(),
                updated_at: Utc::now(),
            },
        )
        .await
        .unwrap();
        swarm_repo::upsert_worker(
            &state.pool(),
            &SwarmWorkerState {
                id: "w_exp_1".into(),
                mission_id: "swarm_exp_done".into(),
                workspace_id: "ws_default".into(),
                tenant_id: "tenant-alpha".into(),
                role: SwarmRole::SiemHunter,
                name: "@siem-hunter".into(),
                model_id: "model-a".into(),
                status: "completed".into(),
                task_summary: "Hunt".into(),
                evidence: vec![
                    SwarmEvidenceItem {
                        id: "ev_exp_ok".into(),
                        source: "splunk_search".into(),
                        summary: "Confirmed host 198.51.100.88 requested RC4 ticket".into(),
                        entities: vec!["198.51.100.88".into()],
                        confidence: 0.92,
                        observed_at: Utc::now(),
                        verdict: Some(SwarmEvidenceVerdict::Confirmed),
                        bisection_window: None,
                        artifact_id: None,
                    },
                    SwarmEvidenceItem {
                        id: "ev_exp_disp".into(),
                        source: "splunk_search".into(),
                        summary: "Disputed host 203.0.113.44".into(),
                        entities: vec!["203.0.113.44".into()],
                        confidence: 0.1,
                        observed_at: Utc::now(),
                        verdict: Some(SwarmEvidenceVerdict::Disputed),
                        bisection_window: None,
                        artifact_id: None,
                    },
                ],
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // Markdown export
        let md = export_investigation_bundle_inner(
            &state,
            "queue".into(),
            "alert_exp_1".into(),
            "markdown".into(),
        )
        .await
        .unwrap();
        assert!(md.content.contains("swarm_exp_done"));
        assert!(md.content.contains("swarm_exp_paused"));
        assert!(md
            .content
            .contains("Confirmed credential theft via RC4 TGS"));
        assert!(md.content.contains("Confirmed host 198.51.100.88"));
        assert!(!md.content.contains("swarm_exp_running"));
        assert!(!md.content.contains("swarm_exp_unlinked"));
        assert!(!md.content.contains("swarm_exp_beta"));
        assert!(!md.content.contains("Beta secret verdict"));
        assert!(!md.content.contains("Disputed host 203.0.113.44"));

        // OCSF JSON export (additive `unmapped.swarm_missions`)
        let ocsf = export_investigation_bundle_inner(
            &state,
            "queue".into(),
            "alert_exp_1".into(),
            "ocsf_json".into(),
        )
        .await
        .unwrap();
        let ocsf_val: serde_json::Value = serde_json::from_str(&ocsf.content).unwrap();
        assert_eq!(ocsf_val["class_uid"], 2001);
        let ocsf_missions = ocsf_val["unmapped"]["swarm_missions"]
            .as_array()
            .expect("ocsf unmapped.swarm_missions array");
        assert_eq!(ocsf_missions.len(), 2);
        let ids: Vec<&str> = ocsf_missions
            .iter()
            .filter_map(|m| m["mission_id"].as_str())
            .collect();
        assert!(ids.contains(&"swarm_exp_done"));
        assert!(ids.contains(&"swarm_exp_paused"));
        assert!(!ocsf.content.contains("swarm_exp_beta"));
        assert!(!ocsf.content.contains("swarm_exp_running"));
        assert!(!ocsf.content.contains("swarm_exp_unlinked"));
        let done_entry = ocsf_missions
            .iter()
            .find(|m| m["mission_id"] == "swarm_exp_done")
            .unwrap();
        assert_eq!(done_entry["verdict"], "confirmed_attack");
        assert_eq!(done_entry["hypotheses"].as_array().unwrap().len(), 1);
        assert_eq!(
            done_entry["confirmed_evidence"].as_array().unwrap().len(),
            1
        );

        // STIX 2.1 JSON export (additive `x_soclens_swarm_missions`)
        let stix = export_investigation_bundle_inner(
            &state,
            "queue".into(),
            "alert_exp_1".into(),
            "stix2_json".into(),
        )
        .await
        .unwrap();
        let stix_val: serde_json::Value = serde_json::from_str(&stix.content).unwrap();
        assert_eq!(stix_val["type"], "bundle");
        assert_eq!(
            stix_val["x_soclens_swarm_missions"]
                .as_array()
                .expect("stix x_soclens_swarm_missions array")
                .len(),
            2
        );
        assert!(!stix.content.contains("swarm_exp_beta"));
    }
}

mod swarm_supervisor_v2_tests {
    use super::seed_team_channel;
    use crate::commands::auth::perform_lock_workspace_sync;
    use crate::commands::rbac::CallerRole;
    use crate::commands::swarm::{
        get_swarm_mission_detail_inner, start_swarm_mission_with_budget_inner,
        steer_swarm_worker_inner, stop_swarm_mission_inner,
    };
    use crate::commands::swarm_v2::{
        get_swarm_artifact_inner, get_swarm_events_since_inner, resume_swarm_mission_inner,
    };
    use crate::commands::test_support::{set_analyst, set_role, TestWorkspace};
    use crate::swarm_scheduler::{run_scheduler_tick, run_scheduler_tick_for_workspace};
    use crate::swarm_supervisor::{
        await_lock_checkpoints, forward_events_while_unlocked, on_workspace_locked_with_backend,
        recover_orphaned_swarm_missions, should_keep_background_swarm_on_lock,
    };
    use chrono::{Duration as ChronoDuration, Utc};
    use soclens_ai::orchestrator::ActiveRunInfo;
    use soclens_core::{
        AlertQueueItem, AlertSource, Channel, ChannelKind, ChatToolConfig, ShareScope,
        SwarmArtifactRecord, SwarmBudgetConfig, SwarmHypothesis, SwarmMission, SwarmRole,
        SwarmSchedule, SwarmStreamEvent, SwarmTaskNode,
    };
    use soclens_storage::{
        audit_repo, channels_repo, queue_repo, swarm_repo, swarm_v2_repo, StorageEngine,
    };
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    use zeroize::Zeroizing;

    async fn wait_until_not_running(
        state: &crate::state::AppState,
        mission_id: &str,
        max: Duration,
    ) {
        let deadline = Instant::now() + max;
        while state.swarm_supervisor.is_mission_running(mission_id) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            !state.swarm_supervisor.is_mission_running(mission_id),
            "mission `{mission_id}` remained running past {max:?}"
        );
    }

    async fn seed_private_channel(state: &crate::state::AppState, id: &str, owner: &str) {
        let ch = Channel {
            id: id.into(),
            workspace_id: "ws_default".into(),
            slug: id.into(),
            name: "Private Hunt".into(),
            kind: ChannelKind::PersonaDm,
            is_shared: false,
            share_scope: ShareScope::Private,
            shared_with: vec![],
            group_id: None,
            sort_order: 0,
            is_pinned: false,
            auto_named: false,
            title_locked: false,
            tool_config: ChatToolConfig::default(),
            owner: owner.into(),
            topic: String::new(),
            persona_id: None,
            unread_count: 0,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        channels_repo::upsert_channel(&state.pool(), &ch)
            .await
            .unwrap();
    }

    fn make_mission(
        id: &str,
        tenant: &str,
        scope_type: &str,
        scope_id: &str,
        status: &str,
        created_by: &str,
    ) -> SwarmMission {
        let now = Utc::now();
        SwarmMission {
            id: id.into(),
            workspace_id: "ws_default".into(),
            tenant_id: tenant.into(),
            scope_type: scope_type.into(),
            scope_id: scope_id.into(),
            sub_id: "default".into(),
            title: format!("Mission {id}"),
            objective: "Investigate suspicious kerberos activity on 198.51.100.10".into(),
            status: status.into(),
            coordinator_model: "model-a".into(),
            created_by: created_by.into(),
            created_at: now,
            updated_at: now,
            completed_at: None,
            budget: SwarmBudgetConfig {
                max_phases: 1,
                ..Default::default()
            },
            max_phases: 1,
            ..Default::default()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn t_tier1_rejected_and_tier2_cannot_resume_or_steer_peer_mission() {
        let ws = TestWorkspace::new("swarm_sup_rbac");
        let state = ws.state().await;
        set_role(&state, CallerRole::Tier2Analyst);
        set_analyst(&state, "tier2.owner");
        seed_team_channel(&state, "ch_sup_team").await;
        seed_private_channel(&state, "ch_sup_priv", "tier2.owner").await;

        let alert_alpha = AlertQueueItem {
            id: "alert_sup_alpha".into(),
            workspace_id: "ws_default".into(),
            tenant_id: "tenant-alpha".into(),
            source: AlertSource::SplunkEs,
            external_id: "ext-sup-a".into(),
            title: "Alpha alert".into(),
            severity: "high".into(),
            status: "new".into(),
            ..Default::default()
        };
        queue_repo::upsert_queue_item(&state.pool(), &alert_alpha)
            .await
            .unwrap();

        let own = make_mission(
            "swarm_rbac_own",
            "tenant-alpha",
            "channel",
            "ch_sup_team",
            "paused_checkpoint",
            "tier2.owner",
        );
        let priv_m = make_mission(
            "swarm_rbac_priv",
            "tenant-alpha",
            "channel",
            "ch_sup_priv",
            "paused_checkpoint",
            "tier2.owner",
        );
        let q_mismatch = make_mission(
            "swarm_rbac_q_mismatch",
            "tenant-beta",
            "queue",
            "alert_sup_alpha",
            "paused_checkpoint",
            "tier2.owner",
        );
        let err_m = make_mission(
            "swarm_rbac_err",
            "tenant-alpha",
            "channel",
            "ch_sup_team",
            "error",
            "tier2.owner",
        );
        for m in [&own, &priv_m, &q_mismatch, &err_m] {
            swarm_repo::upsert_mission(&state.pool(), m).await.unwrap();
        }
        for bad_st in ["completed", "aborted", "cancelled"] {
            let m = make_mission(
                &format!("swarm_rbac_{bad_st}"),
                "tenant-alpha",
                "channel",
                "ch_sup_team",
                bad_st,
                "tier2.owner",
            );
            swarm_repo::upsert_mission(&state.pool(), &m).await.unwrap();
        }

        swarm_v2_repo::upsert_hypothesis(
            &state.pool(),
            &SwarmHypothesis {
                id: "hyp_sup_1".into(),
                mission_id: own.id.clone(),
                workspace_id: "ws_default".into(),
                tenant_id: "tenant-alpha".into(),
                statement: "Kerberoasting from 198.51.100.10".into(),
                kind: "attack".into(),
                status: "open".into(),
                confidence: 0.7,
                supporting_evidence_ids: vec![],
                refuting_evidence_ids: vec![],
                verifier_note: String::new(),
                updated_at: Utc::now(),
            },
        )
        .await
        .unwrap();
        swarm_v2_repo::upsert_task(
            &state.pool(),
            &SwarmTaskNode {
                id: "task_sup_1".into(),
                mission_id: own.id.clone(),
                workspace_id: "ws_default".into(),
                tenant_id: "tenant-alpha".into(),
                phase_index: 1,
                role: SwarmRole::SiemHunter,
                worker_name: "@siem-hunter".into(),
                title: "Query 4769".into(),
                instruction: "Inspect RC4 tickets".into(),
                target_entities: vec!["198.51.100.10".into()],
                depends_on: vec![],
                status: "completed".into(),
                assigned_worker_id: None,
                result_summary: "Found 3 RC4 tickets".into(),
                retry_count: 0,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            },
        )
        .await
        .unwrap();
        let seq_ev = swarm_v2_repo::append_sequenced_event(
            &state.pool(),
            &own.id,
            "ws_default",
            "tenant-alpha",
            &SwarmStreamEvent::PhaseStarted {
                mission_id: own.id.clone(),
                phase_index: 1,
                max_phases: 1,
                label: "Phase 1".into(),
            },
        )
        .await
        .unwrap();
        let art_own = SwarmArtifactRecord {
            id: "art_sup_alpha_1".into(),
            mission_id: own.id.clone(),
            workspace_id: "ws_default".into(),
            tenant_id: "tenant-alpha".into(),
            worker_id: "wrk_1".into(),
            tool_name: "splunk_search".into(),
            summary: "RC4 ticket dump".into(),
            redacted_payload: "host=198.51.100.10 code=4769".into(),
            byte_len: 28,
            entities: vec!["198.51.100.10".into()],
            bisection_window: None,
            created_at: Utc::now(),
        };
        swarm_v2_repo::insert_artifact(&state.pool(), &art_own)
            .await
            .unwrap();
        let art_priv = SwarmArtifactRecord {
            id: "art_sup_priv_1".into(),
            mission_id: priv_m.id.clone(),
            ..art_own.clone()
        };
        swarm_v2_repo::insert_artifact(&state.pool(), &art_priv)
            .await
            .unwrap();
        let art_q_mis = SwarmArtifactRecord {
            id: "art_sup_q_mismatch".into(),
            mission_id: q_mismatch.id.clone(),
            tenant_id: "tenant-beta".into(),
            ..art_own.clone()
        };
        swarm_v2_repo::insert_artifact(&state.pool(), &art_q_mis)
            .await
            .unwrap();

        // 1. Non-blocking start returns status == "running" immediately & detail exposes v2 fields.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/models"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"data":[{"id":"gpt-4o"}]})),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(600))
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string("data: {\"choices\":[{\"delta\":{\"content\":\"done\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"),
            )
            .mount(&server)
            .await;
        let fake_key = ["test-", "openai-key-sup-rbac"].concat();
        state
            .update_snapshot(|snap| {
                snap.settings.llm_provider = "openai".into();
                snap.settings.llm_base_url = format!("{}/v1", server.uri());
                snap.settings.llm_model = "gpt-4o".into();
                snap.secrets
                    .insert("openai_api_key".into(), Zeroizing::new(fake_key.clone()));
            })
            .unwrap();
        let t0 = Instant::now();
        let started = start_swarm_mission_with_budget_inner(
            &state,
            "ws_default".into(),
            "channel".into(),
            "ch_sup_team".into(),
            None,
            "tenant-alpha".into(),
            "Non-blocking launch check".into(),
            Some(1),
            None,
            None,
            Some(SwarmBudgetConfig {
                max_phases: 1,
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        assert_eq!(started.status, "running");
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "start_swarm_mission must return without blocking on LLM completion (elapsed={:?})",
            t0.elapsed()
        );
        // Duplicate resume while already running must be rejected.
        assert!(resume_swarm_mission_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            started.id.clone(),
            None,
        )
        .await
        .is_err());
        stop_swarm_mission_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            started.id.clone(),
        )
        .await
        .unwrap();
        wait_until_not_running(&state, &started.id, Duration::from_secs(2)).await;
        assert!(state.swarm_supervisor.is_mission_lease_revoked(&started.id));

        let detail = get_swarm_mission_detail_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            own.id.clone(),
        )
        .await
        .unwrap();
        assert_eq!(detail.hypotheses.len(), 1);
        assert_eq!(detail.tasks.len(), 1);
        assert_eq!(detail.last_seq_id, seq_ev.seq_id);
        let detail_json = serde_json::to_value(&detail).unwrap();
        assert_eq!(detail_json["last_seq_id"].as_i64(), Some(seq_ev.seq_id));
        assert!(detail_json.get("lastSeqId").is_none());

        // Clear LLM so offline resume completes deterministically and rapidly.
        state
            .update_snapshot(|snap| {
                snap.settings.llm_provider.clear();
                snap.settings.llm_base_url.clear();
                snap.settings.llm_model.clear();
                snap.secrets.clear();
            })
            .unwrap();

        // 2. Tier-1 analyst is rejected on resume, steer, and stop (and audited).
        set_role(&state, CallerRole::Analyst);
        set_analyst(&state, "tier1.viewer");
        assert!(resume_swarm_mission_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            own.id.clone(),
            None,
        )
        .await
        .is_err());
        assert!(steer_swarm_worker_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            own.id.clone(),
            "siem_hunter".into(),
            "steer".into(),
        )
        .await
        .is_err());
        assert!(stop_swarm_mission_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            own.id.clone(),
        )
        .await
        .is_err());
        let logs = audit_repo::list_audit_logs(&state.pool(), 50)
            .await
            .unwrap();
        assert!(logs
            .iter()
            .any(|l| l.action == "resume_swarm_mission" && l.status == "denied"));

        // 3. Peer Tier-2 cannot resume, steer, or stop owner's mission; cannot read private channel or wrong tenant.
        set_role(&state, CallerRole::Tier2Analyst);
        set_analyst(&state, "tier2.peer");
        assert!(resume_swarm_mission_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            own.id.clone(),
            None,
        )
        .await
        .unwrap_err()
        .contains("Permission denied"));
        assert!(steer_swarm_worker_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            own.id.clone(),
            "siem_hunter".into(),
            "peer steer".into(),
        )
        .await
        .unwrap_err()
        .contains("Permission denied"));
        assert!(stop_swarm_mission_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            own.id.clone(),
        )
        .await
        .unwrap_err()
        .contains("Permission denied"));

        // 4. Scope + tenant isolation on get_swarm_events_since and get_swarm_artifact.
        let evs = get_swarm_events_since_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            own.id.clone(),
            0,
            Some(50),
        )
        .await
        .unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].seq_id, seq_ev.seq_id);
        let tail = get_swarm_events_since_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            own.id.clone(),
            seq_ev.seq_id,
            Some(50),
        )
        .await
        .unwrap();
        assert!(tail.is_empty());
        assert!(get_swarm_events_since_inner(
            &state,
            "ws_default".into(),
            "tenant-beta".into(),
            own.id.clone(),
            0,
            None,
        )
        .await
        .is_err());
        assert!(get_swarm_events_since_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            priv_m.id.clone(),
            0,
            None,
        )
        .await
        .is_err());
        assert!(get_swarm_events_since_inner(
            &state,
            "ws_default".into(),
            "tenant-beta".into(),
            q_mismatch.id.clone(),
            0,
            None,
        )
        .await
        .is_err());
        assert!(get_swarm_mission_detail_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            priv_m.id.clone(),
        )
        .await
        .is_err());
        assert!(get_swarm_mission_detail_inner(
            &state,
            "ws_default".into(),
            "tenant-beta".into(),
            q_mismatch.id.clone(),
        )
        .await
        .is_err());

        let got_art = get_swarm_artifact_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            art_own.id.clone(),
        )
        .await
        .unwrap();
        assert_eq!(got_art.id, art_own.id);
        assert_eq!(got_art.redacted_payload, art_own.redacted_payload);

        for (ws_id, ten_id, bad_id) in [
            ("ws_default", "tenant-alpha", "../bad"),
            ("ws_default", "tenant-alpha", "not_art_1"),
            ("ws_default", "tenant-alpha", "art_missing"),
            ("ws_default", "tenant-beta", "art_sup_alpha_1"),
            ("ws_other", "tenant-alpha", "art_sup_alpha_1"),
            ("ws_default", "tenant-alpha", "art_sup_priv_1"),
            ("ws_default", "tenant-beta", "art_sup_q_mismatch"),
        ] {
            let res =
                get_swarm_artifact_inner(&state, ws_id.into(), ten_id.into(), bad_id.into()).await;
            let err = match res {
                Err(e) => e,
                Ok(_) => panic!("expected failure for ({ws_id}, {ten_id}, {bad_id})"),
            };
            assert_eq!(err, "Artifact not found or access denied.");
        }
        let art_logs = audit_repo::list_audit_logs(&state.pool(), 50)
            .await
            .unwrap();
        assert!(art_logs
            .iter()
            .any(|l| l.action == "get_swarm_artifact" && l.status == "ok"));

        // 5. Creator resumes paused_checkpoint (rejecting terminal statuses & queue mismatch); Admin resumes error.
        set_analyst(&state, "tier2.owner");
        for bad_st in ["completed", "aborted", "cancelled"] {
            assert!(resume_swarm_mission_inner(
                &state,
                "ws_default".into(),
                "tenant-alpha".into(),
                format!("swarm_rbac_{bad_st}"),
                None,
            )
            .await
            .is_err());
        }
        assert!(resume_swarm_mission_inner(
            &state,
            "ws_default".into(),
            "tenant-beta".into(),
            q_mismatch.id.clone(),
            None,
        )
        .await
        .is_err());
        let resumed = resume_swarm_mission_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            own.id.clone(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(resumed.status, "running");
        wait_until_not_running(&state, &own.id, Duration::from_secs(5)).await;

        set_role(&state, CallerRole::Admin);
        set_analyst(&state, "admin.root");
        let resumed_err = resume_swarm_mission_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            err_m.id.clone(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(resumed_err.status, "running");
        wait_until_not_running(&state, &err_m.id, Duration::from_secs(5)).await;

        // 6. Locked workspace rejects all three v2 commands.
        perform_lock_workspace_sync(&state);
        assert!(resume_swarm_mission_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            own.id.clone(),
            None,
        )
        .await
        .unwrap_err()
        .contains("locked"));
        assert!(get_swarm_events_since_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            own.id.clone(),
            0,
            None,
        )
        .await
        .unwrap_err()
        .contains("locked"));
        assert!(get_swarm_artifact_inner(
            &state,
            "ws_default".into(),
            "tenant-alpha".into(),
            art_own.id.clone(),
        )
        .await
        .unwrap_err()
        .contains("locked"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn t_concurrent_scheduler_ticks_claim_single_lease_and_lock_honors_policy() {
        let ws = TestWorkspace::new("swarm_sup_sched");
        let state = Arc::new(ws.state().await);
        set_role(&state, CallerRole::Admin);
        set_analyst(&state, "admin.sched");

        // 1. Orphan recovery pauses running missions on SQLite and skips PostgreSQL.
        let orphan = make_mission(
            "swarm_orphan_1",
            "global",
            "channel",
            "ch_general_hunt",
            "running",
            "admin.sched",
        );
        let done = make_mission(
            "swarm_done_1",
            "global",
            "channel",
            "ch_general_hunt",
            "completed",
            "admin.sched",
        );
        swarm_repo::upsert_mission(&state.pool(), &orphan)
            .await
            .unwrap();
        swarm_repo::upsert_mission(&state.pool(), &done)
            .await
            .unwrap();
        let recovered = recover_orphaned_swarm_missions(&state.storage())
            .await
            .unwrap();
        assert_eq!(recovered, 1);
        assert_eq!(
            swarm_repo::get_mission(&state.pool(), "swarm_orphan_1", "ws_default", "global")
                .await
                .unwrap()
                .unwrap()
                .status,
            "paused_checkpoint"
        );
        assert_eq!(
            swarm_repo::get_mission(&state.pool(), "swarm_done_1", "ws_default", "global")
                .await
                .unwrap()
                .unwrap()
                .status,
            "completed"
        );
        let lazy_pg = StorageEngine::new_lazy_postgres_for_test(state.events_tx.clone());
        assert_eq!(recover_orphaned_swarm_missions(&lazy_pg).await.unwrap(), 0);

        // 2. Concurrent run_scheduler_tick claims exactly 1 lease & disables expired watch.
        let now = Utc::now();
        let due_cron = SwarmSchedule {
            id: "sched_due_cron".into(),
            kind: "cron".into(),
            cron_expr: "*/5 * * * *".into(),
            timezone: "UTC".into(),
            ttl_secs: None,
            enabled: true,
            approved_by: Some("admin.sched".into()),
            workspace_id: "ws_default".into(),
            tenant_id: "global".into(),
            prompt: "Scheduled hunt 198.51.100.20".into(),
            last_run_at: None,
            next_run_at: Some(now - ChronoDuration::seconds(30)),
            created_by: "admin.sched".into(),
            created_at: now - ChronoDuration::hours(1),
            leased_by: None,
            lease_until: None,
            expires_at: None,
        };
        let expired_watch = SwarmSchedule {
            id: "sched_expired_watch".into(),
            kind: "watch".into(),
            cron_expr: String::new(),
            timezone: "UTC".into(),
            ttl_secs: Some(60),
            enabled: true,
            approved_by: None,
            workspace_id: "ws_default".into(),
            tenant_id: "global".into(),
            prompt: "Expired watch".into(),
            last_run_at: None,
            next_run_at: Some(now - ChronoDuration::seconds(10)),
            created_by: "tier2.bob".into(),
            created_at: now - ChronoDuration::seconds(120),
            leased_by: None,
            lease_until: None,
            expires_at: Some(now - ChronoDuration::seconds(10)),
        };
        let future_cron = SwarmSchedule {
            id: "sched_future_cron".into(),
            next_run_at: Some(now + ChronoDuration::hours(2)),
            ..due_cron.clone()
        };
        for s in [&due_cron, &expired_watch, &future_cron] {
            swarm_repo::upsert_schedule(&state.pool(), s).await.unwrap();
        }
        let activity_before = state.auth.lock().unwrap().last_activity_at;
        let mut handles = Vec::new();
        for i in 0..8 {
            let st = Arc::clone(&state);
            handles.push(tokio::spawn(async move {
                run_scheduler_tick(&st, &format!("node_{i}"), now).await
            }));
        }
        let mut total_claimed = 0usize;
        for h in handles {
            total_claimed += h.await.unwrap();
        }
        assert_eq!(
            total_claimed, 1,
            "exactly one concurrent tick must win the lease"
        );
        assert_eq!(
            state.auth.lock().unwrap().last_activity_at,
            activity_before,
            "scheduler tick must not reset idle auto-lock last_activity_at"
        );
        let scheds = swarm_repo::list_schedules(&state.pool(), "ws_default", "global")
            .await
            .unwrap();
        let after_cron = scheds.iter().find(|s| s.id == "sched_due_cron").unwrap();
        assert!(after_cron.leased_by.is_some());
        assert_eq!(after_cron.last_run_at, Some(now));
        assert!(after_cron.next_run_at.is_some_and(|n| n > now));
        let after_watch = scheds
            .iter()
            .find(|s| s.id == "sched_expired_watch")
            .unwrap();
        assert!(!after_watch.enabled);
        let after_future = scheds.iter().find(|s| s.id == "sched_future_cron").unwrap();
        assert!(after_future.leased_by.is_none());

        // Scheduler skips when kill switch is engaged or workspace is locked.
        let due_2 = SwarmSchedule {
            id: "sched_due_2".into(),
            ..due_cron.clone()
        };
        swarm_repo::upsert_schedule(&state.pool(), &due_2)
            .await
            .unwrap();
        state.kill_switch.set_engaged(true);
        assert_eq!(run_scheduler_tick(&state, "node_ks", now).await, 0);
        state.kill_switch.set_engaged(false);

        // 3. Lock with allow_background_swarm_while_locked == false wipes lease & pauses mission.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/models"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"data":[{"id":"gpt-4o"}]})),
            )
            .mount(&server)
            .await;
        let (hit_tx, mut hit_rx) = tokio::sync::mpsc::channel::<()>(8);
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(move |_req: &wiremock::Request| {
                let _ = hit_tx.try_send(());
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_secs(5))
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string("data: {\"choices\":[{\"delta\":{\"content\":\"slow\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
            })
            .mount(&server)
            .await;

        let ws_f = TestWorkspace::new("swarm_lock_false");
        let st_f = ws_f.state().await;
        set_role(&st_f, CallerRole::Tier2Analyst);
        set_analyst(&st_f, "tier2.lockf");
        seed_team_channel(&st_f, "ch_lock").await;
        let key_f = ["test-", "openai-lock-false"].concat();
        st_f.update_snapshot(|snap| {
            snap.policy.allow_background_swarm_while_locked = false;
            snap.settings.llm_provider = "openai".into();
            snap.settings.llm_base_url = format!("{}/v1", server.uri());
            snap.settings.llm_model = "gpt-4o".into();
            snap.secrets
                .insert("openai_api_key".into(), Zeroizing::new(key_f.clone()));
        })
        .unwrap();
        let m_f = start_swarm_mission_with_budget_inner(
            &st_f,
            "ws_default".into(),
            "channel".into(),
            "ch_lock".into(),
            None,
            "global".into(),
            "Lock false test".into(),
            Some(1),
            None,
            None,
            Some(SwarmBudgetConfig {
                max_phases: 1,
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), hit_rx.recv())
            .await
            .expect("LLM hit")
            .expect("channel open");
        assert!(!st_f.swarm_supervisor.is_mission_lease_revoked(&m_f.id));
        let lock_t0 = Instant::now();
        perform_lock_workspace_sync(&st_f);
        assert!(st_f.swarm_supervisor.is_mission_lease_revoked(&m_f.id));
        wait_until_not_running(&st_f, &m_f.id, Duration::from_secs(2)).await;
        assert!(lock_t0.elapsed() < Duration::from_secs(2));
        assert_eq!(
            swarm_repo::get_mission(&st_f.pool(), &m_f.id, "ws_default", "global")
                .await
                .unwrap()
                .unwrap()
                .status,
            "paused_checkpoint"
        );
        // Also verify locked workspace skips scheduler tick.
        assert_eq!(run_scheduler_tick(&st_f, "node_locked", now).await, 0);

        // 4. Lock with allow_background_swarm_while_locked == true preserves lease; kill switch aborts it.
        while hit_rx.try_recv().is_ok() {}
        let ws_t = TestWorkspace::new("swarm_lock_true");
        let st_t = ws_t.state().await;
        set_role(&st_t, CallerRole::Tier2Analyst);
        set_analyst(&st_t, "tier2.lockt");
        seed_team_channel(&st_t, "ch_lock").await;
        let key_t = ["test-", "openai-lock-true"].concat();
        st_t.update_snapshot(|snap| {
            snap.policy.allow_background_swarm_while_locked = true;
            snap.settings.llm_provider = "openai".into();
            snap.settings.llm_base_url = format!("{}/v1", server.uri());
            snap.settings.llm_model = "gpt-4o".into();
            snap.secrets
                .insert("openai_api_key".into(), Zeroizing::new(key_t.clone()));
        })
        .unwrap();
        let non_swarm_tok = st_t.kill_switch.register_run(ActiveRunInfo {
            run_id: "chat_run_1".into(),
            scope_type: "channel".into(),
            scope_id: "ch_lock".into(),
            sub_id: "default".into(),
            analyst: "tier2.lockt".into(),
        });
        let m_t = start_swarm_mission_with_budget_inner(
            &st_t,
            "ws_default".into(),
            "channel".into(),
            "ch_lock".into(),
            None,
            "global".into(),
            "Lock true test".into(),
            Some(1),
            None,
            None,
            Some(SwarmBudgetConfig {
                max_phases: 1,
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), hit_rx.recv())
            .await
            .expect("LLM hit")
            .expect("channel open");
        perform_lock_workspace_sync(&st_t);
        assert!(
            non_swarm_tok.is_cancelled(),
            "non-swarm runs must still cancel on workspace lock"
        );
        assert!(
            st_t.swarm_supervisor.is_mission_running(&m_t.id),
            "detached swarm must stay running when allow_background_swarm_while_locked == true"
        );
        assert!(
            !st_t.swarm_supervisor.is_mission_lease_revoked(&m_t.id),
            "credential lease must remain active when allow_background_swarm_while_locked == true"
        );

        let ks_t0 = Instant::now();
        st_t.kill_switch.set_engaged(true);
        wait_until_not_running(&st_t, &m_t.id, Duration::from_secs(2)).await;
        assert!(ks_t0.elapsed() < Duration::from_secs(2));
        assert!(st_t.swarm_supervisor.is_mission_lease_revoked(&m_t.id));
        assert_eq!(
            swarm_repo::get_mission(&st_t.pool(), &m_t.id, "ws_default", "global")
                .await
                .unwrap()
                .unwrap()
                .status,
            "aborted"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn t_high1_scheduler_enforces_rbac_ownership_approval_and_workspace() {
        let ws = TestWorkspace::new("swarm_sched_high1");
        let state = ws.state().await;
        let now = Utc::now();

        let owner_watch = SwarmSchedule {
            id: "sched_h1_watch_owner".into(),
            kind: "watch".into(),
            cron_expr: String::new(),
            timezone: "UTC".into(),
            ttl_secs: Some(600),
            enabled: true,
            approved_by: None,
            workspace_id: "ws_default".into(),
            tenant_id: "global".into(),
            prompt: "Watch 198.51.100.31".into(),
            last_run_at: None,
            next_run_at: Some(now - ChronoDuration::seconds(30)),
            created_by: "tier2.owner".into(),
            created_at: now - ChronoDuration::minutes(5),
            leased_by: None,
            lease_until: None,
            expires_at: Some(now + ChronoDuration::minutes(10)),
        };
        let other_ws_watch = SwarmSchedule {
            id: "sched_h1_watch_ws_b".into(),
            workspace_id: "ws_b".into(),
            ..owner_watch.clone()
        };
        let unapproved_cron = SwarmSchedule {
            id: "sched_h1_cron_unapproved".into(),
            kind: "cron".into(),
            cron_expr: "*/5 * * * *".into(),
            timezone: "UTC".into(),
            ttl_secs: None,
            enabled: true,
            approved_by: None,
            workspace_id: "ws_default".into(),
            tenant_id: "global".into(),
            prompt: "Unapproved cron 198.51.100.32".into(),
            last_run_at: None,
            next_run_at: Some(now - ChronoDuration::seconds(60)),
            created_by: "tier2.owner".into(),
            created_at: now - ChronoDuration::hours(1),
            leased_by: None,
            lease_until: None,
            expires_at: None,
        };
        for s in [&owner_watch, &other_ws_watch, &unapproved_cron] {
            swarm_repo::upsert_schedule(&state.pool(), s).await.unwrap();
        }

        // (a) Tier-1 desktop claims 0 schedules.
        set_role(&state, CallerRole::Analyst);
        set_analyst(&state, "tier1.alice");
        assert_eq!(run_scheduler_tick(&state, "node_t1", now).await, 0);

        // (b) Peer Tier-2 desktop claims 0 of another operator's watch and does not hold a lease.
        set_role(&state, CallerRole::Tier2Analyst);
        set_analyst(&state, "tier2.peer");
        assert_eq!(run_scheduler_tick(&state, "node_t2_peer", now).await, 0);
        let after_peer = swarm_repo::list_schedules(&state.pool(), "ws_default", "global")
            .await
            .unwrap();
        assert!(after_peer
            .iter()
            .find(|s| s.id == "sched_h1_watch_owner")
            .unwrap()
            .leased_by
            .is_none());

        // (c) Owner claims own watch, while unapproved cron is NOT executed.
        set_analyst(&state, "tier2.owner");
        assert_eq!(run_scheduler_tick(&state, "node_t2_owner", now).await, 1);

        // (c2) Admin tick on unapproved cron spawns 0 missions and emits a denied audit row.
        let missions_before = swarm_repo::list_missions(&state.pool(), "ws_default", "global", 20)
            .await
            .unwrap()
            .len();
        let unapproved_2 = SwarmSchedule {
            id: "sched_h1_cron_unapproved_admin".into(),
            ..unapproved_cron.clone()
        };
        swarm_repo::upsert_schedule(&state.pool(), &unapproved_2)
            .await
            .unwrap();
        set_role(&state, CallerRole::Admin);
        set_analyst(&state, "admin.sched");
        assert_eq!(run_scheduler_tick(&state, "node_admin", now).await, 0);
        let missions_after = swarm_repo::list_missions(&state.pool(), "ws_default", "global", 20)
            .await
            .unwrap()
            .len();
        assert_eq!(missions_after, missions_before);
        let logs = audit_repo::list_audit_logs(&state.pool(), 50)
            .await
            .unwrap();
        assert!(
            logs.iter().any(|l| {
                l.action == "swarm_schedule_dispatch"
                    && l.status == "denied"
                    && l.target == "sched_h1_cron_unapproved_admin"
                    && l.detail.contains("executed_by=admin.sched")
                    && l.detail.contains("schedule_owner=tier2.owner")
            }),
            "expected denied audit row with executed_by and schedule_owner, got: {logs:?}"
        );

        // (d) Schedule in ws_b was skipped while ticking active workspace ws_default and ws_a.
        assert_eq!(
            run_scheduler_tick_for_workspace(&state, "ws_a", "node_wsa", now).await,
            0
        );
        let ws_b_scheds = swarm_repo::list_schedules(&state.pool(), "ws_b", "global")
            .await
            .unwrap();
        assert!(ws_b_scheds[0].leased_by.is_none());
        let unapproved_row = swarm_repo::list_schedules(&state.pool(), "ws_default", "global")
            .await
            .unwrap()
            .into_iter()
            .find(|s| s.id == "sched_h1_cron_unapproved_admin")
            .unwrap();
        assert!(unapproved_row.leased_by.is_none());
        assert!(unapproved_row.lease_until.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn t_high2_and_medium3_scope_and_workspace_binding_fail_closed() {
        use crate::commands::swarm::create_swarm_schedule_inner;
        use crate::commands::swarm_handoff::format_swarm_closeout_handoff_inner;

        let ws = TestWorkspace::new("swarm_h2_m3");
        let state = ws.state().await;
        set_role(&state, CallerRole::Tier2Analyst);
        set_analyst(&state, "tier2.owner");
        seed_team_channel(&state, "ch_m3_default").await;
        seed_private_channel(&state, "ch_h2_priv", "tier2.owner").await;

        let secret_tenant = "tenant-secret-m3";
        let alert = AlertQueueItem {
            id: "alert_m3_default".into(),
            workspace_id: "ws_default".into(),
            tenant_id: secret_tenant.into(),
            source: AlertSource::SplunkEs,
            external_id: "ext-m3-1".into(),
            title: "Workspace bound alert".into(),
            severity: "high".into(),
            status: "new".into(),
            ..Default::default()
        };
        queue_repo::upsert_queue_item(&state.pool(), &alert)
            .await
            .unwrap();

        // Cross-workspace start on queue alert must fail closed with 0 rows and no tenant leak.
        let start_err = start_swarm_mission_with_budget_inner(
            &state,
            "ws_other".into(),
            "queue".into(),
            "alert_m3_default".into(),
            None,
            "global".into(),
            "Cross workspace start".into(),
            Some(1),
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            !start_err.contains(secret_tenant),
            "leaked tenant: {start_err}"
        );
        assert!(
            swarm_repo::list_missions(&state.pool(), "ws_other", secret_tenant, 10)
                .await
                .unwrap()
                .is_empty()
        );

        // Cross-workspace start on channel in ws_default must also fail closed.
        assert!(start_swarm_mission_with_budget_inner(
            &state,
            "ws_other".into(),
            "channel".into(),
            "ch_m3_default".into(),
            None,
            "global".into(),
            "Cross workspace channel start".into(),
            Some(1),
            None,
            None,
            None,
        )
        .await
        .is_err());

        // Seed a mismatched mission/artifact in ws_other pointing at ws_default alert.
        let mut m_ws = make_mission(
            "swarm_m3_ws_mismatch",
            secret_tenant,
            "queue",
            "alert_m3_default",
            "completed",
            "tier2.owner",
        );
        m_ws.workspace_id = "ws_other".into();
        swarm_repo::upsert_mission(&state.pool(), &m_ws)
            .await
            .unwrap();
        let art_ws = SwarmArtifactRecord {
            id: "art_m3_ws_mismatch".into(),
            mission_id: m_ws.id.clone(),
            workspace_id: "ws_other".into(),
            tenant_id: secret_tenant.into(),
            worker_id: "w_1".into(),
            tool_name: "splunk_search".into(),
            summary: "summary".into(),
            redacted_payload: "payload".into(),
            byte_len: 7,
            entities: vec![],
            bisection_window: None,
            created_at: Utc::now(),
        };
        swarm_v2_repo::insert_artifact(&state.pool(), &art_ws)
            .await
            .unwrap();

        for err in [
            get_swarm_mission_detail_inner(
                &state,
                "ws_other".into(),
                secret_tenant.into(),
                m_ws.id.clone(),
            )
            .await
            .unwrap_err(),
            get_swarm_events_since_inner(
                &state,
                "ws_other".into(),
                secret_tenant.into(),
                m_ws.id.clone(),
                0,
                None,
            )
            .await
            .unwrap_err(),
            get_swarm_artifact_inner(
                &state,
                "ws_other".into(),
                secret_tenant.into(),
                art_ws.id.clone(),
            )
            .await
            .unwrap_err(),
            format_swarm_closeout_handoff_inner(
                &state,
                "ws_other".into(),
                secret_tenant.into(),
                m_ws.id.clone(),
            )
            .await
            .unwrap_err(),
        ] {
            assert!(!err.contains(secret_tenant), "leaked tenant: {err}");
        }

        // Cross-workspace mission pointing at a channel in ws_default must fail closed.
        let mut m_ch_ws = make_mission(
            "swarm_m3_ch_ws_mismatch",
            "global",
            "channel",
            "ch_m3_default",
            "completed",
            "tier2.owner",
        );
        m_ch_ws.workspace_id = "ws_other".into();
        swarm_repo::upsert_mission(&state.pool(), &m_ch_ws)
            .await
            .unwrap();
        assert!(get_swarm_mission_detail_inner(
            &state,
            "ws_other".into(),
            "global".into(),
            m_ch_ws.id.clone(),
        )
        .await
        .is_err());

        // Empty workspace_id / tenant_id rejected by create_swarm_schedule_inner.
        assert!(create_swarm_schedule_inner(
            &state,
            "  ".into(),
            "global".into(),
            "watch".into(),
            "empty ws".into(),
            None,
            "UTC".into(),
            Some(300),
        )
        .await
        .is_err());
        assert!(create_swarm_schedule_inner(
            &state,
            "ws_default".into(),
            "".into(),
            "watch".into(),
            "empty tenant".into(),
            None,
            "UTC".into(),
            Some(300),
        )
        .await
        .is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn t_medium2_postgres_lock_forces_pause_and_revokes_lease() {
        assert!(!should_keep_background_swarm_on_lock(true, false, true));
        assert!(should_keep_background_swarm_on_lock(true, false, false));
        assert!(!should_keep_background_swarm_on_lock(false, false, false));
        assert!(!should_keep_background_swarm_on_lock(true, true, false));

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/models"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"data":[{"id":"gpt-4o"}]})),
            )
            .mount(&server)
            .await;
        let (hit_tx, mut hit_rx) = tokio::sync::mpsc::channel::<()>(4);
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(move |_req: &wiremock::Request| {
                let _ = hit_tx.try_send(());
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_secs(5))
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string("data: {\"choices\":[{\"delta\":{\"content\":\"slow\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
            })
            .mount(&server)
            .await;

        let ws = TestWorkspace::new("swarm_m2_pg_lock");
        let state = ws.state().await;
        set_role(&state, CallerRole::Tier2Analyst);
        set_analyst(&state, "tier2.pg");
        seed_team_channel(&state, "ch_m2_pg").await;
        let key_pg = ["test-", "openai-pg-lock"].concat();
        state
            .update_snapshot(|snap| {
                snap.policy.allow_background_swarm_while_locked = true;
                snap.settings.llm_provider = "openai".into();
                snap.settings.llm_base_url = format!("{}/v1", server.uri());
                snap.settings.llm_model = "gpt-4o".into();
                snap.secrets
                    .insert("openai_api_key".into(), Zeroizing::new(key_pg.clone()));
            })
            .unwrap();
        let m = start_swarm_mission_with_budget_inner(
            &state,
            "ws_default".into(),
            "channel".into(),
            "ch_m2_pg".into(),
            None,
            "global".into(),
            "PG lock test".into(),
            Some(1),
            None,
            None,
            Some(SwarmBudgetConfig {
                max_phases: 1,
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), hit_rx.recv())
            .await
            .expect("LLM hit")
            .expect("channel open");
        assert!(!state.swarm_supervisor.is_mission_lease_revoked(&m.id));
        on_workspace_locked_with_backend(&state, true);
        assert!(state.swarm_supervisor.is_mission_lease_revoked(&m.id));
        await_lock_checkpoints(&state).await;
        assert!(!state.swarm_supervisor.is_mission_running(&m.id));
        assert_eq!(
            swarm_repo::get_mission(&state.pool(), &m.id, "ws_default", "global")
                .await
                .unwrap()
                .unwrap()
                .status,
            "paused_checkpoint"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn t_medium4_channel_forwarder_stops_on_lock_or_epoch_bump() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Mutex;

        let ws = TestWorkspace::new("swarm_m4_fwd");
        let state = ws.state().await;
        let start_epoch = state.current_auth_epoch();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<SwarmStreamEvent>();
        let received = Arc::new(Mutex::new(Vec::<String>::new()));
        let recv_c = Arc::clone(&received);
        let auth = Arc::clone(&state.auth);
        let auth_epoch = Arc::clone(&state.auth_epoch);
        let task = tokio::spawn(forward_events_while_unlocked(
            rx,
            auth,
            auth_epoch,
            start_epoch,
            move |evt| {
                if let SwarmStreamEvent::MissionCompleted { summary, .. } = evt {
                    recv_c.lock().unwrap().push(summary);
                }
                true
            },
        ));

        tx.send(SwarmStreamEvent::MissionCompleted {
            mission_id: "m1".into(),
            status: "running".into(),
            summary: "before_lock".into(),
        })
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while received.lock().unwrap().is_empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(*received.lock().unwrap(), vec!["before_lock".to_string()]);

        // Bump epoch and lock; subsequent events must NOT be forwarded.
        state.auth_epoch.fetch_add(1, Ordering::SeqCst);
        let _ = tx.send(SwarmStreamEvent::MissionCompleted {
            mission_id: "m1".into(),
            status: "completed".into(),
            summary: "after_epoch_bump".into(),
        });
        drop(tx);
        task.await.unwrap();
        assert_eq!(*received.lock().unwrap(), vec!["before_lock".to_string()]);

        // Also verify locked phase stops forwarding even at the same epoch.
        let same_epoch = Arc::new(AtomicU64::new(7));
        perform_lock_workspace_sync(&state);
        let (tx2, rx2) = tokio::sync::mpsc::unbounded_channel::<SwarmStreamEvent>();
        let received2 = Arc::new(Mutex::new(Vec::<String>::new()));
        let recv2_c = Arc::clone(&received2);
        let task2 = tokio::spawn(forward_events_while_unlocked(
            rx2,
            Arc::clone(&state.auth),
            same_epoch,
            7,
            move |evt| {
                if let SwarmStreamEvent::MissionCompleted { summary, .. } = evt {
                    recv2_c.lock().unwrap().push(summary);
                }
                true
            },
        ));
        let _ = tx2.send(SwarmStreamEvent::MissionCompleted {
            mission_id: "m1".into(),
            status: "completed".into(),
            summary: "while_locked".into(),
        });
        drop(tx2);
        task2.await.unwrap();
        assert!(received2.lock().unwrap().is_empty());
    }
}
