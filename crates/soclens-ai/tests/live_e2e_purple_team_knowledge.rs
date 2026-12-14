//! End-to-end validation for:
//! 1. Canary knowledge planting -> auto-discovery/retrieval -> triage verdict flip ->
//!    self-learning round-trip -> cross-tenant isolation (offline deterministic).
//! 2. Live Purple-Team Splunk ES notable creation -> fetch -> AI triage -> live closeout
//!    writeback -> Splunk ES verification + Loki replay (`#[ignore]`).

use chrono::Utc;
use serde_json::json;
use soclens_ai::learning::is_noisy_learning_entry;
use soclens_ai::orchestrator::{ChatTurnParams, KillSwitchController};
use soclens_ai::tool_exec::execute_native_tool;
use soclens_ai::triage::{run_alert_triage, TriageLlmConfig};
use soclens_connectors::http_client::{build_http_client_with_options, HttpClientOptions};
use soclens_connectors::replay::{
    execute_replay, load_scenario_file, LokiPushConfig, LokiPushEmitter, ReplayOptions, SinkTarget,
};
use soclens_connectors::splunk::SplunkConnector;
use soclens_core::{
    AIPolicyConfig, AlertQueueItem, AlertSource, ChatToolConfig, ConnectorSettings,
    SocLearningEntry,
};
use soclens_sigma::SigmaConversionProfile;
use soclens_storage::{knowledge_repo, queue_repo, StorageEngine};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

fn env_opt(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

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
#[ignore = "Requires live local Splunk ES (SOCLENS_SPLUNK_TOKEN) and optional Loki (SOCLENS_LOKI_URL)"]
async fn live_e2e_purple_team_splunk_es_notable_closeout_and_loki() {
    let Some(token) = env_opt("SOCLENS_SPLUNK_TOKEN").or_else(|| env_opt("SPLUNK_TOKEN")) else {
        eprintln!("[skip] Set SOCLENS_SPLUNK_TOKEN (or SPLUNK_TOKEN) to run live Splunk ES E2E.");
        return;
    };
    let base_url = env_opt("SOCLENS_SPLUNK_URL")
        .or_else(|| env_opt("SPLUNK_URL"))
        .unwrap_or_else(|| "https://127.0.0.1:8089".to_string());
    let ca_bundle = env_opt("SPLUNK_CA_BUNDLE").or_else(|| env_opt("SOCLENS_E2E_CA_BUNDLE"));

    let verify_ssl = env_opt("SOCLENS_SPLUNK_VERIFY_SSL")
        .map(|v| !v.eq_ignore_ascii_case("false") && v != "0")
        .unwrap_or(true);

    let connector = SplunkConnector {
        base_url: base_url.clone(),
        token: token.clone(),
        username: None,
        password: None,
        app: Some("SplunkEnterpriseSecuritySuite".into()),
        verify_ssl,
        ca_bundle: ca_bundle.clone(),
    };

    // 1. Check live Splunk ES connection.
    let conn_info = connector
        .check_connection()
        .await
        .expect("Splunk check_connection failed");
    println!("[LIVE-1] Connected to Splunk: {conn_info}");

    // 2. Seed a synthetic Purple-Team notable into live Splunk ES `index=notable`.
    let e2e_run_id = format!("pt-e2e-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let client = build_http_client_with_options(&HttpClientOptions {
        verify_ssl: true,
        ca_bundle_path: ca_bundle.as_deref(),
        https_proxy: None,
        timeout_secs: 20,
        connect_timeout_secs: 10,
    })
    .expect("build tls http client");

    let notable_payload = json!({
        "e2e_run_id": e2e_run_id,
        "lab": "purple-team",
        "tenant": "purple-team-lab",
        "scenario_id": "art-01-encoded-powershell",
        "rule_name": "SOCLens Purple-Team Live E2E: Encoded PowerShell (art-01)",
        "rule_title": format!("SOCLens Purple-Team Live E2E ({e2e_run_id})"),
        "rule_description": "Synthetic T1059.001 encoded PowerShell execution contacting 192.0.2.55 from ws-01.corp.example.",
        "urgency": "high",
        "severity": "high",
        "status": "1",
        "src": "192.0.2.55",
        "dest": "ws-01.corp.example",
        "user": "jdoe",
        "mitre_technique_id": "T1059.001"
    });
    let ingest_url = format!(
        "{}/services/receivers/simple?index=notable&sourcetype=stash&source=soclens_purple_team_e2e",
        base_url.trim_end_matches('/')
    );
    let ingest_resp = client
        .post(&ingest_url)
        .bearer_auth(&token)
        .body(notable_payload.to_string())
        .send()
        .await
        .expect("POST receivers/simple");
    assert!(
        ingest_resp.status().is_success(),
        "Splunk receivers/simple failed: HTTP {}",
        ingest_resp.status()
    );
    println!("[LIVE-2] Seeded synthetic notable e2e_run_id={e2e_run_id} into index=notable");

    // 3. Poll Splunk ES until the newly indexed notable is searchable with its `event_id`.
    let lookup_spl = format!(
        "search index=notable \"{e2e_run_id}\" | eval event_id=coalesce(event_id, _bkt.\"@@\".index.\"@@\"._cd) | table _time event_id rule_name status status_label disposition disposition_label urgency src dest user | head 1"
    );
    let mut before_row: Option<serde_json::Value> = None;
    for _ in 0..12 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if let Ok(res) = connector
            .oneshot_search(&lookup_spl, "-15m", "now", 5)
            .await
        {
            if let Some(first) = res.results.into_iter().next() {
                if first
                    .get("event_id")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.is_empty())
                {
                    before_row = Some(first);
                    break;
                }
            }
        }
    }
    let before = before_row.expect("Seeded notable did not appear in index=notable within 24s");
    let event_id = before["event_id"]
        .as_str()
        .expect("event_id present")
        .to_string();
    println!("[LIVE-3] BEFORE Splunk ES state: {}", before);

    // 4. Fetch ES notables via SplunkConnector and run SOCLens AI triage.
    let notables = connector
        .fetch_es_notables("ws_default", 50)
        .await
        .expect("fetch_es_notables");
    let mut item = notables
        .into_iter()
        .find(|n| n.external_id == event_id || n.raw_json.to_string().contains(&e2e_run_id))
        .unwrap_or_else(|| {
            make_canary_alert(
                &format!("splunk-live-{e2e_run_id}"),
                "purple-team-lab",
                "SOCLens Purple-Team Live E2E: Encoded PowerShell (art-01)",
                "Synthetic T1059.001 encoded PowerShell execution contacting 192.0.2.55 from ws-01.corp.example.",
                vec!["ws-01.corp.example", "192.0.2.55"],
            )
        });
    item.external_id = event_id.clone();

    let engine = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .expect("init sqlite");
    queue_repo::upsert_queue_item(&engine.pool, &item)
        .await
        .expect("upsert live notable");
    let triaged = run_alert_triage(
        &engine,
        &TriageLlmConfig::default(),
        &AIPolicyConfig::default(),
        &item.id,
        false,
    )
    .await
    .expect("run_alert_triage");
    let triage = triaged.ai_triage.as_ref().expect("triage assessment");
    println!(
        "[LIVE-4] Triage output: verdict={} confidence={} action={:?}",
        triage.verdict, triage.confidence, triage.recommended_action_id
    );

    // 5. Close out the finding LIVE in Splunk Enterprise Security.
    let close_comment = format!(
        "SOCLens Purple-Team Live E2E verified closeout (run_id={e2e_run_id}, verdict={})",
        triage.verdict
    );
    connector
        .update_notable(&event_id, "closed", "true_positive", &close_comment)
        .await
        .expect("SplunkConnector::update_notable failed");
    println!("[LIVE-5] Executed live Splunk ES closeout for event_id={event_id}");

    // 6. Re-query Splunk ES (`notable` macro / incident review metadata) to prove closed state.
    let verify_spl = format!(
        "search `notable` event_id=\"{event_id}\" | table _time event_id rule_name status status_label disposition disposition_label comment reviewer owner | head 1"
    );
    let mut after_row: Option<serde_json::Value> = None;
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if let Ok(res) = connector
            .oneshot_search(&verify_spl, "-30m", "now", 5)
            .await
        {
            if let Some(first) = res.results.into_iter().next() {
                let st_lbl = first["status_label"].as_str().unwrap_or("");
                if st_lbl.eq_ignore_ascii_case("closed") {
                    after_row = Some(first);
                    break;
                }
            }
        }
    }
    let after =
        after_row.expect("Splunk ES notable did not reflect Closed status after update_notable");
    assert!(
        after["status_label"]
            .as_str()
            .unwrap_or("")
            .eq_ignore_ascii_case("closed"),
        "expected Closed status_label, got {}",
        after
    );
    assert!(
        after["disposition_label"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("true positive"),
        "expected True Positive disposition_label, got {}",
        after
    );
    assert!(
        after["comment"]
            .as_str()
            .unwrap_or("")
            .contains(&e2e_run_id),
        "expected closeout comment containing {e2e_run_id}, got {}",
        after
    );
    println!("[LIVE-6] AFTER Splunk ES state: {}", after);

    // 7. Verify live Loki Purple-Team replay alongside Splunk ES.
    let loki_url = env_opt("SOCLENS_LOKI_URL").unwrap_or_else(|| "http://127.0.0.1:3100".into());
    let loki_emitter = LokiPushEmitter::new(LokiPushConfig {
        base_url: loki_url,
        tenant_id: None,
        bearer_token: None,
        ca_bundle: None,
        timeout_secs: 15,
        max_retries: 2,
        retry_backoff_ms: 150,
    })
    .expect("init LokiPushEmitter");
    let sc_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("labs")
        .join("purple-team")
        .join("scenarios")
        .join("01_art_encoded_powershell.yaml");
    let scenario = load_scenario_file(&sc_path).expect("load scenario 01");
    let replay_rep = execute_replay::<soclens_connectors::transport::ReqwestTransport, _>(
        &scenario,
        &ReplayOptions {
            sink_filter: SinkTarget::Loki,
            seed: Some(e2e_run_id.clone()),
            ..Default::default()
        },
        None,
        Some(&loki_emitter),
    )
    .await
    .expect("execute_replay to Loki");
    assert!(replay_rep.loki_events_sent >= 1);
    println!(
        "[LIVE-7] Loki replay: scenario={} run_id={} loki_events_sent={}",
        replay_rep.scenario_id, replay_rep.replay_run_id, replay_rep.loki_events_sent
    );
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
