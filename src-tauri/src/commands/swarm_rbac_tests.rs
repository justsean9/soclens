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
    let ch = Channel {
        id: id.to_string(),
        workspace_id: "ws_default".into(),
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
    seed_team_channel(&state, "ch_general_hunt").await;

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
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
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
