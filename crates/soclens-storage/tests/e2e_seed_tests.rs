use soclens_storage::e2e_seed::fixtures::{
    E2E_ADMIN_ANALYST, E2E_SEED_EPOCH_RFC3339, E2E_STANDARD_ANALYST, E2E_WORKSPACE_ID,
};
use soclens_storage::e2e_seed::{export_e2e_snapshot, seed_e2e_demo};
use soclens_storage::StorageEngine;

#[tokio::test]
async fn e2e_seed_is_deterministic_idempotent_and_rbac_scoped() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("e2e_seed.db");
    let engine = StorageEngine::connect_sqlite(&db_path)
        .await
        .expect("connect sqlite");

    let report1 = seed_e2e_demo(&engine.pool, true).await.expect("first seed");
    assert_eq!(report1.epoch, E2E_SEED_EPOCH_RFC3339);
    assert_eq!(report1.workspace_id, E2E_WORKSPACE_ID);
    assert_eq!(report1.personas, 6);
    assert_eq!(report1.chat_groups, 3);
    assert_eq!(report1.channels, 4);
    assert_eq!(report1.queue_items, 8);
    assert_eq!(report1.alert_threads, 2);
    assert_eq!(report1.chat_messages, 6);
    assert_eq!(report1.discovered_tenants, 3);
    assert_eq!(report1.soc_learnings, 5);
    assert_eq!(report1.forensic_audit_logs, 8);
    assert_eq!(report1.admin_controlled_settings, 5);

    let snap1 = export_e2e_snapshot(&engine.pool, Some(E2E_ADMIN_ANALYST))
        .await
        .expect("export snapshot 1");
    let json1 = serde_json::to_string_pretty(&snap1).expect("serialize snap1");

    // Re-running with reset=true must produce byte-identical output.
    let report2 = seed_e2e_demo(&engine.pool, true)
        .await
        .expect("second seed");
    assert_eq!(report1, report2);

    let snap2 = export_e2e_snapshot(&engine.pool, Some(E2E_ADMIN_ANALYST))
        .await
        .expect("export snapshot 2");
    let json2 = serde_json::to_string_pretty(&snap2).expect("serialize snap2");
    assert_eq!(json1, json2, "repeated E2E seed must be byte-deterministic");

    // RBAC channel visibility check: admin sees private ch_sigma_tuning; analyst does not.
    let admin_ch_ids: Vec<&str> = snap1
        .bootstrap
        .channels
        .iter()
        .map(|c| c.id.as_str())
        .collect();
    assert!(admin_ch_ids.contains(&"ch_sigma_tuning"));
    assert!(admin_ch_ids.contains(&"ch_phishing_triage"));

    let analyst_snap = export_e2e_snapshot(&engine.pool, Some(E2E_STANDARD_ANALYST))
        .await
        .expect("export analyst snapshot");
    let analyst_ch_ids: Vec<&str> = analyst_snap
        .bootstrap
        .channels
        .iter()
        .map(|c| c.id.as_str())
        .collect();
    assert!(!analyst_ch_ids.contains(&"ch_sigma_tuning"));
    assert!(analyst_ch_ids.contains(&"ch_phishing_triage"));
    assert!(analyst_ch_ids.contains(&"ch_ir_bridge"));

    // Hygiene check: no secret values or DSNs leaked into snapshot.
    assert!(snap1.bootstrap.active_workspace.postgres_url.is_none());
    assert!(snap1.bootstrap.configured_secrets.is_empty());
    assert!(!json1.contains("postgres://"));
    assert!(!json1.contains("postgresql://"));
    assert!(!json1.contains("sk-"));
}
