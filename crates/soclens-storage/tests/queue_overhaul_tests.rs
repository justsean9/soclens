use chrono::{Duration, Utc};
use soclens_core::{
    AiTriageAssessment, AlertQueueItem, AlertSource, EmailAuthResults, EmailEvidence,
    NormalizedAlertEvidence, TriageReasoningStep,
};
use soclens_storage::{migrations, queue_repo, DbPool, StorageEngine};
use sqlx::SqlitePool;
use tempfile::TempDir;

#[tokio::test]
async fn sqlite_prior_schema_upgrades_and_preserves_custom_sources() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("prior_queue.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());
    let sq = SqlitePool::connect(&url).await.unwrap();

    // Simulate a pre-overhaul queue_items table lacking the 8 additive columns.
    sqlx::query(
        "CREATE TABLE queue_items (
            id TEXT PRIMARY KEY,
            workspace_id TEXT NOT NULL,
            source TEXT NOT NULL,
            external_id TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            disposition TEXT NOT NULL DEFAULT 'undetermined',
            assignee TEXT NOT NULL DEFAULT '',
            tenant_id TEXT NOT NULL DEFAULT 'global',
            entities_json TEXT NOT NULL DEFAULT '[]',
            summary TEXT NOT NULL DEFAULT '',
            raw_json TEXT NOT NULL DEFAULT '{}',
            occurred_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            unread INTEGER NOT NULL DEFAULT 1
        )",
    )
    .execute(&sq)
    .await
    .unwrap();

    let now = Utc::now().to_rfc3339();
    for (id, src, ext, title) in [
        (
            "prior_cp",
            "checkpoint_harmony_email",
            "CP-100",
            "Quarantined Spoofed Wire Email",
        ),
        (
            "prior_pp",
            "proofpoint_tap",
            "PP-200",
            "Blocked Credential Harvester",
        ),
        (
            "prior_custom",
            "acme_mail_gw",
            "ACME-300",
            "Custom Mail Gateway Alert",
        ),
    ] {
        sqlx::query(
            "INSERT INTO queue_items (id, workspace_id, source, external_id, title, severity, status, disposition, assignee, tenant_id, entities_json, summary, raw_json, occurred_at, updated_at, unread)
             VALUES (?1, 'ws_default', ?2, ?3, ?4, 'high', 'new', 'undetermined', '', 'acme-corp', '[]', 'prior row', '{}', ?5, ?5, 1)",
        )
        .bind(id)
        .bind(src)
        .bind(ext)
        .bind(title)
        .bind(&now)
        .execute(&sq)
        .await
        .unwrap();
    }

    let pool = DbPool::Sqlite(sq);
    // Run migrations twice to verify ALTER TABLE idempotency.
    migrations::run_migrations(&pool).await.unwrap();
    migrations::run_migrations(&pool).await.unwrap();

    let cp = queue_repo::get_queue_item(&pool, "prior_cp")
        .await
        .unwrap()
        .expect("prior_cp found");
    assert_eq!(cp.source, AlertSource::CheckpointHarmonyEmail);
    assert_eq!(cp.source_label, "Check Point Email");
    assert_eq!(cp.source_category, "email_security");
    assert!(cp.ai_triage.is_none());
    assert!(cp.evidence.is_none());
    assert!(cp.closeout_note.is_empty());
    assert!(cp.closed_at.is_none());
    assert!(cp.closed_by.is_none());

    let pp = queue_repo::get_queue_item(&pool, "prior_pp")
        .await
        .unwrap()
        .expect("prior_pp found");
    assert_eq!(pp.source, AlertSource::ProofpointTap);
    assert_eq!(pp.source_label, "Proofpoint TAP");
    assert_eq!(pp.source_category, "email_security");

    let custom = queue_repo::get_queue_item(&pool, "prior_custom")
        .await
        .unwrap()
        .expect("prior_custom found");
    assert_eq!(custom.source, AlertSource::Custom("acme_mail_gw".into()));
    assert_ne!(custom.source, AlertSource::Demo);
    assert_eq!(custom.source_label, "Acme Mail Gw");
    assert_eq!(custom.source_category, "custom");
}

#[tokio::test]
async fn ai_triage_closeout_note_and_reupsert_persistence() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("soclens.db"))
        .await
        .unwrap();

    let item = AlertQueueItem {
        id: "cp_alert_1".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::CheckpointHarmonyEmail,
        external_id: "CP-9001".into(),
        title: "URGENT: Updated Q4 Wire Instructions".into(),
        severity: "high".into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        tenant_id: "acme-corp".into(),
        entities: vec![
            "billing@lookalike-acme.example".into(),
            "ap-team@acme.example".into(),
        ],
        summary: "Quarantined spoofed vendor invoice email.".into(),
        raw_json: serde_json::json!({"sender": "billing@lookalike-acme.example"}),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "email_security".into(),
            email: Some(EmailEvidence {
                sender_email: "billing@lookalike-acme.example".into(),
                sender_domain: "lookalike-acme.example".into(),
                recipients: vec!["ap-team@acme.example".into()],
                subject: "URGENT: Updated Q4 Wire Instructions".into(),
                auth: EmailAuthResults {
                    spf: "fail".into(),
                    dkim: "none".into(),
                    dmarc: "fail".into(),
                },
                quarantine_status: "quarantined".into(),
                ..EmailEvidence::default()
            }),
            ..NormalizedAlertEvidence::default()
        }),
        fingerprint: "checkpoint_harmony_email:acme-corp:wire_q4".into(),
        ..AlertQueueItem::default()
    };

    queue_repo::upsert_queue_item(&engine.pool, &item)
        .await
        .unwrap();

    let triage = AiTriageAssessment {
        status: "ready".into(),
        verdict: "true_positive".into(),
        confidence: 96,
        executive_summary: "Confirmed lookalike billing domain failing SPF and DMARC.".into(),
        reasoning_steps: vec![TriageReasoningStep {
            label: "Email Auth".into(),
            outcome: "fail".into(),
            detail: "SPF fail + DMARC fail".into(),
        }],
        recommended_disposition: "true_positive".into(),
        recommended_status: "closed".into(),
        recommended_action_id: Some("close_malicious_keep_quarantined".into()),
        recommended_actions: vec!["close_malicious_keep_quarantined".into()],
        draft_closeout_note: "Confirmed phishing; message remains quarantined.".into(),
        matched_memory_ids: vec![],
        similar_alert_ids: vec![],
        triaged_at: Some(Utc::now()),
    };

    let after_triage = queue_repo::update_alert_ai_triage(&engine.pool, "cp_alert_1", &triage)
        .await
        .unwrap()
        .expect("alert exists after triage");
    assert_eq!(after_triage.ai_triage.as_ref().unwrap().confidence, 96);
    assert_eq!(
        after_triage.ai_triage.as_ref().unwrap().verdict,
        "true_positive"
    );

    let after_close = queue_repo::update_alert_closeout_with_note(
        &engine.pool,
        "cp_alert_1",
        "closed",
        "true_positive",
        "analyst.jane",
        "Verified spoofed domain; kept quarantined in Harmony Email.",
        Some("analyst.jane"),
    )
    .await
    .unwrap()
    .expect("alert exists after closeout");
    assert_eq!(after_close.status, "closed");
    assert_eq!(after_close.disposition, "true_positive");
    assert_eq!(
        after_close.closeout_note,
        "Verified spoofed domain; kept quarantined in Harmony Email."
    );
    assert!(after_close.closed_at.is_some());
    assert_eq!(after_close.closed_by.as_deref(), Some("analyst.jane"));
    assert!(!after_close.unread);

    // Simulate a subsequent connector poll re-upserting the same alert without triage/note fields.
    let repoll = AlertQueueItem {
        id: "cp_alert_1".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::CheckpointHarmonyEmail,
        external_id: "CP-9001".into(),
        title: "URGENT: Updated Q4 Wire Instructions".into(),
        severity: "high".into(),
        status: "closed".into(),
        disposition: "true_positive".into(),
        assignee: "analyst.jane".into(),
        tenant_id: "acme-corp".into(),
        entities: item.entities.clone(),
        summary: item.summary.clone(),
        raw_json: item.raw_json.clone(),
        ..AlertQueueItem::default()
    };
    queue_repo::upsert_queue_item(&engine.pool, &repoll)
        .await
        .unwrap();

    let after_repoll = queue_repo::get_queue_item(&engine.pool, "cp_alert_1")
        .await
        .unwrap()
        .unwrap();
    assert!(after_repoll.ai_triage.is_some());
    assert!(after_repoll.evidence.is_some());
    assert_eq!(
        after_repoll.closeout_note,
        "Verified spoofed domain; kept quarantined in Harmony Email."
    );
    assert!(after_repoll.closed_at.is_some());
    assert_eq!(after_repoll.closed_by.as_deref(), Some("analyst.jane"));
    assert_eq!(
        after_repoll.fingerprint,
        "checkpoint_harmony_email:acme-corp:wire_q4"
    );

    // Reopening clears closed_at/closed_by while preserving historical closeout_note.
    let reopened = queue_repo::update_alert_closeout_with_note(
        &engine.pool,
        "cp_alert_1",
        "in_progress",
        "undetermined",
        "analyst.jane",
        "",
        None,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(reopened.status, "in_progress");
    assert!(reopened.closed_at.is_none());
    assert!(reopened.closed_by.is_none());
    assert_eq!(
        reopened.closeout_note,
        "Verified spoofed domain; kept quarantined in Harmony Email."
    );
}

#[tokio::test]
async fn find_similar_alerts_enforces_strict_tenant_isolation_and_ranks_matches() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("similar.db"))
        .await
        .unwrap();
    let base_time = Utc::now();

    let target = AlertQueueItem {
        id: "sim_target".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::KnowBe4Phisher,
        external_id: "KB4-1".into(),
        title: "Payroll Direct Deposit Phishing Campaign".into(),
        severity: "high".into(),
        tenant_id: "acme-corp".into(),
        entities: vec![
            "hr-updates@spoof-acme.example".into(),
            "203.0.113.77".into(),
        ],
        fingerprint: "kb4:acme-corp:payroll_campaign_1".into(),
        occurred_at: base_time,
        updated_at: base_time,
        ..AlertQueueItem::default()
    };

    let same_fp = AlertQueueItem {
        id: "sim_fp_match".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::KnowBe4Phisher,
        external_id: "KB4-2".into(),
        title: "Unrelated Subject Line".into(),
        tenant_id: "acme-corp".into(),
        fingerprint: "kb4:acme-corp:payroll_campaign_1".into(),
        occurred_at: base_time - Duration::minutes(10),
        updated_at: base_time - Duration::minutes(10),
        ..AlertQueueItem::default()
    };

    let same_entity = AlertQueueItem {
        id: "sim_entity_match".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SplunkEs,
        external_id: "ES-99".into(),
        title: "Outbound HTTP to Newly Registered Host".into(),
        tenant_id: "acme-corp".into(),
        entities: vec!["203.0.113.77".into()],
        occurred_at: base_time - Duration::minutes(5),
        updated_at: base_time - Duration::minutes(5),
        ..AlertQueueItem::default()
    };

    let same_source_title = AlertQueueItem {
        id: "sim_title_match".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::KnowBe4Phisher,
        external_id: "KB4-3".into(),
        title: "Payroll Direct Deposit Credential Lure".into(),
        tenant_id: "acme-corp".into(),
        occurred_at: base_time - Duration::minutes(2),
        updated_at: base_time - Duration::minutes(2),
        ..AlertQueueItem::default()
    };

    let unrelated_same_tenant = AlertQueueItem {
        id: "sim_unrelated".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SentinelOne,
        external_id: "S1-500".into(),
        title: "Unsigned Printer Driver Blocked".into(),
        tenant_id: "acme-corp".into(),
        entities: vec!["198.51.100.9".into()],
        occurred_at: base_time - Duration::minutes(1),
        updated_at: base_time - Duration::minutes(1),
        ..AlertQueueItem::default()
    };

    // Identical fingerprint/entities/title in OTHER tenants MUST NEVER leak!
    let other_tenant_clone = AlertQueueItem {
        id: "sim_other_tenant".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::KnowBe4Phisher,
        external_id: "KB4-OTHER".into(),
        title: "Payroll Direct Deposit Phishing Campaign".into(),
        tenant_id: "fabrikam-eu".into(),
        entities: target.entities.clone(),
        fingerprint: target.fingerprint.clone(),
        occurred_at: base_time,
        updated_at: base_time,
        ..AlertQueueItem::default()
    };
    let global_tenant_clone = AlertQueueItem {
        id: "sim_global_tenant".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::KnowBe4Phisher,
        external_id: "KB4-GLOBAL".into(),
        title: "Payroll Direct Deposit Phishing Campaign".into(),
        tenant_id: "global".into(),
        entities: target.entities.clone(),
        fingerprint: target.fingerprint.clone(),
        occurred_at: base_time,
        updated_at: base_time,
        ..AlertQueueItem::default()
    };

    for item in [
        &target,
        &same_fp,
        &same_entity,
        &same_source_title,
        &unrelated_same_tenant,
        &other_tenant_clone,
        &global_tenant_clone,
    ] {
        queue_repo::upsert_queue_item(&engine.pool, item)
            .await
            .unwrap();
    }

    let matches = queue_repo::find_similar_alerts_in_tenant(&engine.pool, "sim_target", 10)
        .await
        .unwrap();
    let ids: Vec<&str> = matches.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["sim_fp_match", "sim_title_match", "sim_entity_match"]
    );
    assert!(!ids.contains(&"sim_unrelated"));
    assert!(!ids.contains(&"sim_other_tenant"));
    assert!(!ids.contains(&"sim_global_tenant"));
    assert!(matches.iter().all(|a| a.tenant_id == "acme-corp"));

    // Limit respected
    let limited = queue_repo::find_similar_alerts_in_tenant(&engine.pool, "sim_target", 2)
        .await
        .unwrap();
    assert_eq!(limited.len(), 2);
    assert_eq!(limited[0].id, "sim_fp_match");
}

#[tokio::test]
async fn upsert_preserves_closed_status_and_disposition_on_resync() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("soclens.db"))
        .await
        .unwrap();

    let mk = |title: &str| AlertQueueItem {
        id: "misp_1".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::Misp,
        external_id: "1".into(),
        title: title.into(),
        severity: "high".into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        occurred_at: Utc::now(),
        updated_at: Utc::now(),
        ..AlertQueueItem::default()
    };

    let initial = mk("Initial Title");
    queue_repo::upsert_queue_item(&engine.pool, &initial)
        .await
        .unwrap();

    queue_repo::update_alert_closeout_with_note(
        &engine.pool,
        "misp_1",
        "closed",
        "true_positive",
        "sean",
        "Confirmed malicious",
        Some("sean"),
    )
    .await
    .unwrap();

    // Re-sync from upstream platform that does not store closed/disposition state
    let resynced = mk("Updated Title");
    queue_repo::upsert_queue_item(&engine.pool, &resynced)
        .await
        .unwrap();

    let after = queue_repo::get_queue_item(&engine.pool, "misp_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.status, "closed");
    assert_eq!(after.disposition, "true_positive");
    assert_eq!(after.title, "Updated Title");
}

#[tokio::test]
async fn sqlite_upsert_merges_local_and_upstream_notes_and_preserves_assignee() {
    use soclens_core::AlertNote;

    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("notes_merge.db");
    let engine = StorageEngine::connect_sqlite(&db_path).await.unwrap();

    let base_item = AlertQueueItem {
        id: "wazuh_merge_1".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::Wazuh,
        external_id: "WZ-1".into(),
        title: "Wazuh SSH Brute Force".into(),
        severity: "high".into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        assignee: "analyst-one".into(),
        occurred_at: Utc::now(),
        updated_at: Utc::now(),
        notes: vec![AlertNote {
            id: "local-1".into(),
            text: "Local triage note".into(),
            title: "".into(),
            author: "analyst-one".into(),
            created_at: "2026-01-01T10:00:00Z".into(),
            source: "local_soclens".into(),
            kind: "local_note".into(),
        }],
        ..AlertQueueItem::default()
    };
    queue_repo::upsert_queue_item(&engine.pool, &base_item)
        .await
        .unwrap();

    // Re-sync with empty assignee and a new upstream note + duplicate of local-1
    let resynced = AlertQueueItem {
        assignee: "".into(),
        notes: vec![
            AlertNote {
                id: "upstream-2".into(),
                text: "Upstream enrichment note".into(),
                title: "".into(),
                author: "connector".into(),
                created_at: "2026-01-01T11:00:00Z".into(),
                source: "upstream".into(),
                kind: "comment".into(),
            },
            AlertNote {
                id: "local-1".into(),
                text: "Local triage note".into(),
                title: "".into(),
                author: "analyst-one".into(),
                created_at: "2026-01-01T10:00:00Z".into(),
                source: "local_soclens".into(),
                kind: "local_note".into(),
            },
        ],
        ..base_item.clone()
    };
    queue_repo::upsert_queue_item(&engine.pool, &resynced)
        .await
        .unwrap();

    let after = queue_repo::get_queue_item(&engine.pool, "wazuh_merge_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.assignee, "analyst-one");
    assert_eq!(after.notes.len(), 2);
    assert_eq!(after.notes[0].id, "upstream-2");
    assert_eq!(after.notes[1].id, "local-1");

    // Re-sync with empty notes and explicit new assignee
    let resynced_empty_notes = AlertQueueItem {
        assignee: "analyst-two".into(),
        notes: vec![],
        ..base_item
    };
    queue_repo::upsert_queue_item(&engine.pool, &resynced_empty_notes)
        .await
        .unwrap();

    let after_second = queue_repo::get_queue_item(&engine.pool, "wazuh_merge_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_second.assignee, "analyst-two");
    assert_eq!(after_second.notes.len(), 2);
}

#[tokio::test]
async fn distinct_identified_notes_same_minute_preserved_and_elastic_unassign_clears_assignee() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("q_notes_unassign.db"))
        .await
        .unwrap();

    let n1 = soclens_core::AlertNote {
        id: "note-id-1".into(),
        text: "Investigating host".into(),
        title: String::new(),
        author: "alice".into(),
        created_at: "2026-02-01T12:00:05Z".into(),
        source: "elastic".into(),
        kind: "comment".into(),
    };
    let n2 = soclens_core::AlertNote {
        id: "note-id-2".into(),
        text: "Investigating host".into(),
        title: String::new(),
        author: "bob".into(),
        created_at: "2026-02-01T12:00:45Z".into(),
        source: "elastic".into(),
        kind: "comment".into(),
    };

    let base = AlertQueueItem {
        id: "es_unassign_1".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::ElasticSecurity,
        external_id: "es-1".into(),
        title: "Elastic Alert".into(),
        severity: "high".into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        assignee: "alice".into(),
        tenant_id: "tenant_a".into(),
        entities: vec![],
        summary: "summary".into(),
        raw_json: serde_json::json!({"kibana": {"alert": {"workflow_assignee_ids": ["alice"]}}}),
        occurred_at: Utc::now(),
        updated_at: Utc::now(),
        unread: true,
        notes: vec![n1, n2],
        ..Default::default()
    };
    queue_repo::upsert_queue_item(&engine.pool, &base)
        .await
        .unwrap();

    let stored = queue_repo::get_queue_item(&engine.pool, "es_unassign_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.notes.len(),
        2,
        "two notes with different stable IDs must both be preserved even with matching text+minute"
    );
    assert_eq!(stored.assignee, "alice");

    // Explicit empty workflow_assignee_ids: [] clears stored assignee
    let unassigned = AlertQueueItem {
        assignee: String::new(),
        raw_json: serde_json::json!({"kibana": {"alert": {"workflow_assignee_ids": []}}}),
        notes: vec![],
        ..base.clone()
    };
    queue_repo::upsert_queue_item(&engine.pool, &unassigned)
        .await
        .unwrap();
    let after_unassign = queue_repo::get_queue_item(&engine.pool, "es_unassign_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after_unassign.assignee, "",
        "explicit empty workflow_assignee_ids: [] must clear stored assignee"
    );
}
