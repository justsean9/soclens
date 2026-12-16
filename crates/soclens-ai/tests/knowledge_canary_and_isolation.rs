//! Offline deterministic validation for:
//! 1. Canary knowledge planting -> auto-discovery/retrieval -> triage verdict flip ->
//!    self-learning round-trip -> cross-tenant isolation.
//! 2. Knowledge noise gates, entity graph isolation, and chat auto-learning guardrails.

use chrono::Utc;
use serde_json::json;
use soclens_ai::learning::is_noisy_learning_entry;
use soclens_ai::orchestrator::{ChatTurnParams, KillSwitchController};
use soclens_ai::tool_exec::execute_native_tool;
use soclens_ai::triage::{run_alert_triage, TriageLlmConfig};
use soclens_core::{
    AIPolicyConfig, AlertQueueItem, AlertSource, ChatToolConfig, ConnectorSettings,
    SocLearningEntry,
};
use soclens_sigma::SigmaConversionProfile;
use soclens_storage::{knowledge_repo, queue_repo, StorageEngine};
use std::collections::HashMap;
use std::path::Path;

fn make_canary_alert(
    id: &str,
    tenant_id: &str,
    title: &str,
    summary: &str,
    entities: Vec<&str>,
) -> AlertQueueItem {
    let now = Utc::now();
    AlertQueueItem {
        id: id.to_string(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SplunkEs,
        external_id: format!("ext-{id}"),
        title: title.to_string(),
        severity: "high".into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        assignee: String::new(),
        tenant_id: tenant_id.to_string(),
        entities: entities.into_iter().map(str::to_string).collect(),
        summary: summary.to_string(),
        raw_json: json!({ "canary": true, "tenant": tenant_id }),
        occurred_at: now,
        updated_at: now,
        unread: true,
        source_label: "Splunk ES".into(),
        source_category: "siem".into(),
        ai_triage: None,
        evidence: None,
        closeout_note: String::new(),
        closed_at: None,
        closed_by: None,
        fingerprint: id.to_string(),
        status_label: "New".into(),
        disposition_label: String::new(),
        instance_id: String::new(),
        instance_name: String::new(),
        notes: Vec::new(),
    }
}

fn make_tool_params(tenant_id: &str) -> ChatTurnParams {
    ChatTurnParams {
        scope_type: "channel".into(),
        scope_id: "ch-canary".into(),
        sub_id: "main".into(),
        analyst: "analyst@corp.example".into(),
        tenant_id: tenant_id.to_string(),
        prompt: String::new(),
        persona_system_prompt: String::new(),
        settings: ConnectorSettings::default(),
        secrets: HashMap::new(),
        policy: AIPolicyConfig::default(),
        sigma_profile: SigmaConversionProfile::default(),
        provider_override: None,
        model_override: None,
        reasoning_effort: None,
        enable_tools: true,
        ..Default::default()
    }
}

#[tokio::test]
async fn canary_knowledge_plant_autofind_triage_flip_and_self_learning_roundtrip() {
    let engine = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .expect("init in-memory sqlite");
    let policy = AIPolicyConfig::default();
    let llm_cfg = TriageLlmConfig::default();

    // Part A: Planted Canary Auto-Retrieval & Triage Flip
    let alert_a = make_canary_alert(
        "canary-alert-9942",
        "purple-team-lab",
        "Suspicious Fanout from svc-purple-canary",
        "Host canary-host-9942.corp.example observed svc-purple-canary scan from 198.51.100.99 under CHG9942001.",
        vec!["svc-purple-canary", "canary-host-9942.corp.example", "198.51.100.99"],
    );
    queue_repo::upsert_queue_item(&engine.pool, &alert_a)
        .await
        .expect("upsert alert_a");

    let before = run_alert_triage(&engine, &llm_cfg, &policy, &alert_a.id, false)
        .await
        .expect("triage before planting");
    let t_before = before.ai_triage.as_ref().expect("triage present");
    assert_ne!(t_before.verdict, "false_positive");
    assert!(t_before.matched_memory_ids.is_empty());

    // Plant canary as pending first — must NOT auto-apply before approval.
    let canary = SocLearningEntry {
        id: "lrn_canary_fp_9942".into(),
        tenant_id: "purple-team-lab".into(),
        tenant_field: "tenant".into(),
        tenant_scope: "tenant".into(),
        category: "false_positive".into(),
        title: "Canary Authorized Scanner svc-purple-canary".into(),
        lesson: "False positive: svc-purple-canary on canary-host-9942.corp.example from 198.51.100.99 is authorized under CHG9942001.".into(),
        status: "pending".into(),
        source: "analyst".into(),
        tags: vec!["canary".into(), "scanner".into()],
        created_at: Utc::now(),
        ..SocLearningEntry::default()
    };
    knowledge_repo::upsert_learning(&engine.pool, &canary)
        .await
        .expect("plant pending canary");

    let while_pending = run_alert_triage(&engine, &llm_cfg, &policy, &alert_a.id, true)
        .await
        .expect("triage while pending");
    let t_pending = while_pending.ai_triage.as_ref().expect("triage present");
    assert!(
        t_pending.matched_memory_ids.is_empty(),
        "pending knowledge must not auto-apply"
    );
    assert_ne!(t_pending.verdict, "false_positive");

    // Approve canary -> triage must auto-find it and flip verdict to false_positive.
    knowledge_repo::update_learning_status(&engine.pool, &canary.id, "approved")
        .await
        .expect("approve canary");

    let after = run_alert_triage(&engine, &llm_cfg, &policy, &alert_a.id, true)
        .await
        .expect("triage after approval");
    let t_after = after.ai_triage.as_ref().expect("triage present");
    assert!(t_after.matched_memory_ids.contains(&canary.id));
    assert!(t_after
        .reasoning_steps
        .iter()
        .any(|s| s.label == "Tenant Knowledge Match" && s.outcome == "pass"));
    assert_eq!(t_after.verdict, "false_positive");
    assert_eq!(
        t_after.recommended_action_id.as_deref(),
        Some("close_false_positive")
    );

    println!(
        "[PROOF-A] alert={} before_verdict={} -> approved_canary={} -> after_verdict={} action={:?} matched={:?}",
        alert_a.id,
        t_before.verdict,
        canary.id,
        t_after.verdict,
        t_after.recommended_action_id,
        t_after.matched_memory_ids
    );

    // Part B: Cross-Tenant Isolation Proof
    let alert_other = make_canary_alert(
        "canary-alert-9942-other-tenant",
        "tenant-isolated-other",
        "Suspicious Fanout from svc-purple-canary",
        "Host canary-host-9942.corp.example observed svc-purple-canary scan from 198.51.100.99 under CHG9942001.",
        vec!["svc-purple-canary", "canary-host-9942.corp.example", "198.51.100.99"],
    );
    queue_repo::upsert_queue_item(&engine.pool, &alert_other)
        .await
        .expect("upsert other tenant alert");
    let other_res = run_alert_triage(&engine, &llm_cfg, &policy, &alert_other.id, false)
        .await
        .expect("triage other tenant");
    let t_other = other_res.ai_triage.as_ref().expect("triage present");
    assert!(t_other.matched_memory_ids.is_empty());
    assert_ne!(t_other.verdict, "false_positive");

    println!(
        "[PROOF-B] cross_tenant={} matched={:?} verdict={}",
        alert_other.tenant_id, t_other.matched_memory_ids, t_other.verdict
    );

    // Part C: Chat Tool Auto-Find Proof (`local_search_soc_knowledge`)
    let ks = KillSwitchController::default();
    let cfg = ChatToolConfig::default();
    let tool_ok = execute_native_tool(
        &engine,
        &ks,
        &make_tool_params("purple-team-lab"),
        &cfg,
        "local_search_soc_knowledge",
        &json!({ "query": "svc-purple-canary" }),
    )
    .await;
    assert_eq!(tool_ok.status, "ok");
    assert_eq!(tool_ok.result_json["data"]["count"], json!(1));
    assert_eq!(
        tool_ok.result_json["data"]["entries"][0]["id"],
        json!(canary.id)
    );

    let tool_iso = execute_native_tool(
        &engine,
        &ks,
        &make_tool_params("tenant-isolated-other"),
        &cfg,
        "local_search_soc_knowledge",
        &json!({ "query": "svc-purple-canary" }),
    )
    .await;
    assert_eq!(tool_iso.status, "ok");
    assert_eq!(tool_iso.result_json["data"]["count"], json!(0));

    println!(
        "[PROOF-C] local_search_soc_knowledge(purple-team-lab) count={} id={} | (tenant-isolated-other) count={}",
        tool_ok.result_json["data"]["count"],
        tool_ok.result_json["data"]["entries"][0]["id"],
        tool_iso.result_json["data"]["count"]
    );

    // Part D: Manual Knowledge Entry + Static Reference Context -> Triage Round-Trip (no auto-learning)
    let learned = soclens_core::SocLearningEntry {
        id: "lrn_manual_7731".into(),
        tenant_id: "purple-team-lab".into(),
        tenant_field: "tenant".into(),
        tenant_scope: "tenant".into(),
        category: "false_positive_baseline".into(),
        title: "Nightly Veeam Backup on host-7731.corp.example".into(),
        lesson: "False positive: host-7731.corp.example runs authorized nightly backup via Veeam.Backup.Agent.exe during 02:00Z-04:00Z.".into(),
        status: "approved".into(),
        source: "manual_ui".into(),
        tags: vec!["veeam".into()],
        created_at: Utc::now(),
        ..Default::default()
    };
    knowledge_repo::upsert_learning(&engine.pool, &learned)
        .await
        .expect("upsert manual learning");

    let static_ref = soclens_core::static_context::StaticContextEntry {
        tenant_id: "purple-team-lab".into(),
        kind: soclens_core::static_context::StaticContextKind::AssetIdentity,
        key: "host-7731.corp.example".into(),
        title: "Backup Host 7731".into(),
        body: "Primary backup node".into(),
        priority: "high".into(),
        bunit: "IT-Ops".into(),
        owner: "backup@example.com".into(),
        expected_processes: vec!["Veeam.Backup.Agent.exe".into()],
        ..Default::default()
    };
    soclens_storage::static_context_repo::upsert_static_context(&engine.pool, &static_ref)
        .await
        .expect("upsert static ref");

    let alert_backup = make_canary_alert(
        "canary-alert-backup-7731",
        "purple-team-lab",
        "VSS Snapshot Activity on host-7731.corp.example",
        "Veeam.Backup.Agent.exe accessed volume shadow copy on host-7731.corp.example at 02:15Z.",
        vec!["host-7731.corp.example", "Veeam.Backup.Agent.exe"],
    );
    queue_repo::upsert_queue_item(&engine.pool, &alert_backup)
        .await
        .expect("upsert backup alert");
    let backup_res = run_alert_triage(&engine, &llm_cfg, &policy, &alert_backup.id, false)
        .await
        .expect("triage backup alert");
    let t_backup = backup_res.ai_triage.as_ref().expect("triage present");
    assert!(t_backup.matched_memory_ids.contains(&learned.id));
    assert_eq!(t_backup.verdict, "false_positive");

    // Cross-tenant local_lookup_static_context MUST fail closed.
    let sc_iso = execute_native_tool(
        &engine,
        &ks,
        &make_tool_params("other-tenant"),
        &cfg,
        "local_lookup_static_context",
        &json!({ "query": "host-7731", "tenant_id": "purple-team-lab" }),
    )
    .await;
    assert_eq!(sc_iso.result_json["data"]["count"].as_u64(), Some(0));

    println!(
        "[PROOF-D] manual_learned_id={} status={} -> new_alert={} matched={:?} verdict={}",
        learned.id, learned.status, alert_backup.id, t_backup.matched_memory_ids, t_backup.verdict
    );
}

#[tokio::test]
async fn knowledge_noise_gate_predicates_and_entity_graph_isolation() {
    let engine = StorageEngine::connect_sqlite(std::path::Path::new(":memory:"))
        .await
        .expect("in-memory sqlite");

    // 1. Noisy chat entries are flagged by is_noisy_learning_entry.
    for (prompt, reply) in [
        ("Hello", "Hi! How can I help you with SOC triage today?"),
        ("Test", "System check OK."),
        ("/help", "Available commands: /learn, /ioc, /spl, /sigma"),
    ] {
        let e = soclens_core::SocLearningEntry {
            source: "chat".into(),
            title: prompt.into(),
            lesson: reply.into(),
            ..Default::default()
        };
        assert!(
            is_noisy_learning_entry(&e),
            "Expected chat noise prompt `{prompt}` to be flagged"
        );
    }

    // 2. Genuine manual baseline is deduplicated on repeat and condition-bound via predicates.
    let first = soclens_core::SocLearningEntry {
        id: "lrn_veeam_1".into(),
        tenant_id: "purple-team-lab".into(),
        tenant_field: "tenant".into(),
        tenant_scope: "tenant".into(),
        category: "false_positive_baseline".into(),
        title: "Check Veeam on srv-backup-14.corp.example".into(),
        lesson: "False positive: srv-backup-14.corp.example runs authorized nightly Veeam.Backup.Agent.exe during 02:00Z-04:00Z.".into(),
        status: "approved".into(),
        source: "manual_ui".into(),
        created_at: Utc::now(),
        ..Default::default()
    };
    knowledge_repo::upsert_learning(&engine.pool, &first)
        .await
        .expect("first save");
    let mut second = first.clone();
    second.id = "lrn_veeam_2".into();
    knowledge_repo::upsert_learning(&engine.pool, &second)
        .await
        .expect("second save");
    let stored = knowledge_repo::list_all_learnings(&engine.pool)
        .await
        .expect("list learnings");
    assert_eq!(
        stored.len(),
        1,
        "duplicate baseline must merge in DB by fingerprint"
    );
    assert_eq!(stored[0].id, first.id);
    assert!(
        stored[0]
            .predicates
            .iter()
            .any(|p| p.contains("veeam.backup.agent.exe")),
        "expected process predicate on Veeam baseline, got {:?}",
        stored[0].predicates
    );
    assert!(
        stored[0].seen_count >= 2,
        "seen_count must increment on duplicate"
    );

    // 4. Condition-bound predicates MUST NOT suppress vssadmin ransomware on the same host/tenant!
    let mut vss_alert = make_canary_alert(
        "edr-08-same-host-test",
        "purple-team-lab",
        "Ransomware Shadow Copy Deletion on srv-backup-14.corp.example",
        "vssadmin.exe delete shadows /all /quiet executed on srv-backup-14.corp.example",
        vec!["srv-backup-14.corp.example", "vssadmin.exe"],
    );
    vss_alert.severity = "critical".into();
    queue_repo::upsert_queue_item(&engine.pool, &vss_alert)
        .await
        .expect("upsert vss alert");
    let vss_triaged = run_alert_triage(
        &engine,
        &TriageLlmConfig::default(),
        &AIPolicyConfig::default(),
        &vss_alert.id,
        false,
    )
    .await
    .expect("triage vss");
    let t_vss = vss_triaged.ai_triage.as_ref().expect("triage present");
    assert!(
        !t_vss.matched_memory_ids.contains(&first.id),
        "Veeam baseline must NOT match vssadmin ransomware alert"
    );
    assert_eq!(t_vss.verdict, "true_positive");

    // 5. local_lookup_entity_graph MUST strictly enforce tenant isolation.
    let _ = soclens_storage::entity_repo::rebuild_entity_map_from_storage(&engine.pool)
        .await
        .expect("rebuild entity map");
    let tool_cfg = ChatToolConfig {
        tools_enabled: true,
        mode: "custom".into(),
        enabled_tools: vec!["local_lookup_entity_graph".into()],
        disabled_tools: vec![],
    };
    let ks = KillSwitchController::default();
    let params_a = make_tool_params("purple-team-lab");
    let out_a = execute_native_tool(
        &engine,
        &ks,
        &params_a,
        &tool_cfg,
        "local_lookup_entity_graph",
        &serde_json::json!({ "query": "srv-backup-14.corp.example" }),
    )
    .await;
    assert_eq!(out_a.status, "ok");
    let count_a = out_a.result_json["data"]["count"].as_u64().unwrap_or(0);
    assert!(
        count_a >= 1,
        "expected entity graph match for purple-team-lab, got {}",
        out_a.result_json
    );

    let params_b = make_tool_params("other-isolated-tenant");
    let out_b = execute_native_tool(
        &engine,
        &ks,
        &params_b,
        &tool_cfg,
        "local_lookup_entity_graph",
        &serde_json::json!({ "query": "srv-backup-14.corp.example", "tenant_id": "purple-team-lab" }),
    )
    .await;
    let count_b = out_b.result_json["data"]["count"].as_u64().unwrap_or(0);
    assert_eq!(count_b, 0, "cross-tenant entity graph lookup MUST return 0");
}

#[tokio::test]
async fn normal_chat_turn_writes_zero_auto_learnings_and_zero_static_context() {
    let engine = StorageEngine::connect_sqlite(std::path::Path::new(":memory:"))
        .await
        .expect("in-memory sqlite");
    let now = Utc::now();
    let channel = soclens_core::Channel {
        id: "ch_manual_only_test".into(),
        workspace_id: "default".into(),
        slug: "manual-only-hunt".into(),
        name: "Manual Only Hunt".into(),
        kind: soclens_core::ChannelKind::HuntChannel,
        is_shared: false,
        share_scope: soclens_core::ShareScope::Private,
        shared_with: Vec::new(),
        group_id: None,
        sort_order: 0,
        is_pinned: false,
        auto_named: false,
        title_locked: true,
        tool_config: soclens_core::ChatToolConfig::default(),
        owner: "analyst".into(),
        topic: String::new(),
        persona_id: None,
        unread_count: 0,
        created_at: now,
        updated_at: now,
    };
    soclens_storage::channels_repo::upsert_channel(&engine.pool, &channel)
        .await
        .expect("upsert channel");

    let ks = KillSwitchController::default();
    for (scope_type, scope_id) in [
        ("channel", channel.id.as_str()),
        ("queue", "al_manual_only"),
    ] {
        let mut params = soclens_ai::orchestrator::ChatTurnParams {
            scope_type: scope_type.into(),
            scope_id: scope_id.into(),
            sub_id: "default".into(),
            analyst: "analyst".into(),
            tenant_id: "purple-team-lab".into(),
            prompt: "Summarize why svchost.exe spawned powershell.exe with encoded command.".into(),
            persona_system_prompt: String::new(),
            settings: soclens_core::ConnectorSettings::default(),
            secrets: std::collections::HashMap::new(),
            policy: AIPolicyConfig::default(),
            sigma_profile: soclens_sigma::SigmaConversionProfile::default(),
            provider_override: None,
            model_override: None,
            reasoning_effort: None,
            enable_tools: false,
            ..Default::default()
        };
        params
            .settings
            .custom_fields
            .insert("rf_llm_provider".into(), "ollama".into());
        params
            .settings
            .custom_fields
            .insert("ollama_base_url".into(), "http://127.0.0.1:1".into());
        let _res = soclens_ai::orchestrator::execute_dual_chat_turn(&engine, &ks, params).await;
    }

    let learnings = knowledge_repo::list_all_learnings(&engine.pool)
        .await
        .expect("list learnings");
    let statics = soclens_storage::static_context_repo::list_static_context(
        &engine.pool,
        Some("purple-team-lab"),
        None,
        None,
        50,
    )
    .await
    .expect("list static context");
    assert_eq!(
        learnings.len(),
        0,
        "normal chat turn must never auto-write soc_learnings"
    );
    assert_eq!(
        statics.len(),
        0,
        "normal chat turn must never auto-write soc_static_context"
    );
}
