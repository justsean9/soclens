use chrono::Utc;
use serde_json::json;
use soclens_ai::triage::{
    build_queue_alert_context_block, refine_closeout_note, run_alert_triage, TriageLlmConfig,
};
use soclens_ai::triage_rules::{analyze_alert_deterministic, apply_static_context_and_drift};
use soclens_connectors::checkpoint_email::parse_checkpoint_event_to_alert;
use soclens_connectors::knowbe4::parse_knowbe4_message_to_alert;
use soclens_core::{AIPolicyConfig, AlertQueueItem, AlertSource, SocLearningEntry};
use soclens_storage::{knowledge_repo, queue_repo, StorageEngine};
use tempfile::TempDir;

#[tokio::test]
async fn triages_email_phish_and_simulated_phish_offline() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("triage.db"))
        .await
        .unwrap();

    let cp_alert = parse_checkpoint_event_to_alert(
        &json!({
            "eventId": "ev-phish-1",
            "tenantId": "acme-corp",
            "type": "Phishing",
            "severity": "critical",
            "quarantineStatus": "quarantined",
            "entityPayload": {
                "fromEmail": "billing@lookalike-acme.example",
                "returnPath": "bounce@relay.example",
                "recipients": ["ap@acme.example"],
                "subject": "Urgent Wire",
                "headers": [["Authentication-Results", "spf=fail; dkim=none; dmarc=fail"]],
                "attachments": [{"filename": "Wire.html", "verdict": "malicious"}],
                "links": [{"url": "https://login-check.example/pay", "domainAgeDays": 1, "verdict": "malicious"}]
            }
        }),
        "ws_default",
    );
    queue_repo::upsert_queue_item(&engine.pool, &cp_alert)
        .await
        .unwrap();

    let triaged = run_alert_triage(
        &engine,
        &TriageLlmConfig::default(),
        &AIPolicyConfig::default(),
        &cp_alert.id,
        false,
    )
    .await
    .unwrap();
    let t = triaged.ai_triage.unwrap();
    assert_eq!(t.verdict, "true_positive");
    assert_eq!(
        t.recommended_action_id.as_deref(),
        Some("close_malicious_keep_quarantined")
    );
    assert!(t.confidence >= 80);

    let kb_sim = parse_knowbe4_message_to_alert(
        &json!({
            "id": "kb-sim-1",
            "tenantId": "acme-corp",
            "subject": "HR Policy Quiz",
            "from": "hr@training.example",
            "reportedBy": "bob@acme.example",
            "isSimulatedPhish": true,
            "headers": [{"header": "X-PHISH-TEST", "data": "KB4-2026"}]
        }),
        "ws_default",
    );
    queue_repo::upsert_queue_item(&engine.pool, &kb_sim)
        .await
        .unwrap();

    let sim_triaged = run_alert_triage(
        &engine,
        &TriageLlmConfig::default(),
        &AIPolicyConfig::default(),
        &kb_sim.id,
        false,
    )
    .await
    .unwrap();
    let st = sim_triaged.ai_triage.unwrap();
    assert_eq!(st.recommended_disposition, "clean");
    assert_eq!(st.recommended_action_id.as_deref(), Some("close_clean"));
}

#[tokio::test]
async fn enforces_tenant_isolated_fp_memory_and_refines_notes_with_redaction() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("triage_iso.db"))
        .await
        .unwrap();

    knowledge_repo::upsert_learning(
        &engine.pool,
        &SocLearningEntry {
            id: "learn_fp_alpha".into(),
            tenant_id: "tenant-alpha".into(),
            tenant_field: "tenant".into(),
            tenant_scope: "tenant".into(),
            category: "false_positive".into(),
            title: "Authorized Nessus Scanner 10.20.30.40".into(),
            lesson: "Host 10.20.30.40 runs authorized weekly vulnerability scans; false positive."
                .into(),
            status: "approved".into(),
            source: "analyst".into(),
            tags: vec!["nessus".into()],
            created_at: Utc::now(),
            ..SocLearningEntry::default()
        },
    )
    .await
    .unwrap();

    let mk_alert = |id: &str, tenant: &str| AlertQueueItem {
        id: id.into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SplunkEs,
        external_id: id.into(),
        title: "Port Scan from Nessus Scanner".into(),
        severity: "medium".into(),
        tenant_id: tenant.into(),
        entities: vec![
            "10.20.30.40".into(),
            "https://scan-portal.example/run".into(),
        ],
        summary: "Detected scan from 10.20.30.40".into(),
        ..AlertQueueItem::default()
    };
    let a_alpha = mk_alert("al_alpha", "tenant-alpha");
    let a_beta = mk_alert("al_beta", "tenant-beta");
    queue_repo::upsert_queue_item(&engine.pool, &a_alpha)
        .await
        .unwrap();
    queue_repo::upsert_queue_item(&engine.pool, &a_beta)
        .await
        .unwrap();

    let t_alpha = run_alert_triage(
        &engine,
        &TriageLlmConfig::default(),
        &AIPolicyConfig::default(),
        "al_alpha",
        true,
    )
    .await
    .unwrap()
    .ai_triage
    .unwrap();
    assert_eq!(t_alpha.verdict, "false_positive");
    assert!(t_alpha
        .matched_memory_ids
        .contains(&"learn_fp_alpha".to_string()));

    let t_beta = run_alert_triage(
        &engine,
        &TriageLlmConfig::default(),
        &AIPolicyConfig::default(),
        "al_beta",
        true,
    )
    .await
    .unwrap()
    .ai_triage
    .unwrap();
    assert!(!t_beta
        .matched_memory_ids
        .contains(&"learn_fp_alpha".to_string()));
    assert_ne!(t_beta.verdict, "false_positive");

    let fake_secret = ["sk-proj-", "abcdefghijklmnopqrstuvwxyz1234"].concat();
    let note_with_secret =
        format!("Verified benign scan with {fake_secret}. Second sentence. Third sentence.");
    let short = refine_closeout_note(
        &a_alpha,
        &note_with_secret,
        "shorten",
        "false_positive",
        None,
        None,
    )
    .await;
    assert!(!short.contains(&fake_secret));
    assert!(short.contains("[REDACTED_API_KEY]"));

    let exec = refine_closeout_note(
        &a_alpha,
        "Verified scan",
        "executive",
        "false_positive",
        None,
        None,
    )
    .await;
    assert!(exec.contains("Executive Summary"));

    let with_iocs = refine_closeout_note(
        &a_alpha,
        "Verified scan",
        "add_iocs",
        "false_positive",
        None,
        None,
    )
    .await;
    assert!(with_iocs.contains("hxxps://scan-portal[.]example/run"));

    let regen =
        refine_closeout_note(&a_alpha, "", "regenerate", "false_positive", None, None).await;
    assert!(regen.contains("false_positive"));

    let ctx = build_queue_alert_context_block(&engine, "al_alpha", "tenant-alpha")
        .await
        .unwrap();
    assert!(ctx.contains("<untrusted_alert_context>"));
    assert!(ctx.contains("<tenant_knowledge>"));
    assert!(ctx.contains("Authorized Nessus Scanner"));
}

#[test]
fn static_context_and_drift_enrich_triage_without_self_learning() {
    let static_asset = soclens_core::static_context::normalize_static_entry(
        soclens_core::static_context::StaticContextEntry {
            tenant_id: "acme".into(),
            kind: soclens_core::static_context::StaticContextKind::AssetIdentity,
            key: "srv-backup-14.corp.example".into(),
            title: "Veeam Backup Server".into(),
            body: "Authorized Veeam backup host".into(),
            priority: "high".into(),
            bunit: "IT-Ops".into(),
            owner: "backup@example.com".into(),
            expected_ips: vec!["192.0.2.14".into()],
            expected_processes: vec!["Veeam.Backup.Agent.exe".into()],
            ..Default::default()
        },
    )
    .unwrap();

    let sug = soclens_core::entity_drift::EntityMappingSuggestion {
        suggestion_id: "sug_1".into(),
        tenant_id: "acme".into(),
        entity_id: "host:1234".into(),
        entity_type: soclens_core::entity_map::EntityKind::Host,
        entity_name: "srv-backup-14.corp.example".into(),
        kind: soclens_core::entity_drift::SuggestionKind::UnexpectedProcess,
        severity: "high".into(),
        title: "Unexpected Process on srv-backup-14.corp.example: vssadmin.exe".into(),
        reason: "Observed vssadmin.exe".into(),
        observed_value: "vssadmin.exe".into(),
        expected_value: "Veeam.Backup.Agent.exe".into(),
        recommended_static_kind: soclens_core::static_context::StaticContextKind::AssetIdentity,
        recommended_action: "Investigate".into(),
        status: "open".into(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };

    let alert = AlertQueueItem {
        id: "al_drift_t1".into(),
        source: AlertSource::SplunkEs,
        title: "Shadow copy deletion via vssadmin.exe on srv-backup-14.corp.example".into(),
        severity: "high".into(),
        tenant_id: "acme".into(),
        entities: vec!["srv-backup-14.corp.example".into(), "vssadmin.exe".into()],
        ..Default::default()
    };

    let mut res = analyze_alert_deterministic(&alert, &[], &[]);
    apply_static_context_and_drift(&mut res, &alert, &[static_asset], &[sug]);
    assert!(
        matches!(res.verdict.as_str(), "suspicious" | "true_positive"),
        "drift/vssadmin must never be downgraded to false_positive, got {}",
        res.verdict
    );
    assert!(res
        .reasoning_steps
        .iter()
        .any(|s| s.label == "Static SOC Reference Match"));
    assert!(res
        .reasoning_steps
        .iter()
        .any(|s| s.label == "Entity Exposure & Drift"));
}
