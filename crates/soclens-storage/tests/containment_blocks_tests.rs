use chrono::{Duration, Utc};
use soclens_storage::containment_blocks_repo::{
    find_active_block_by_rule_or_target, get_containment_block, insert_containment_block,
    list_containment_blocks, mark_expired_containment_blocks, mark_unblocked_by_external_rule_id,
    update_containment_block_status, validate_containment_status, ContainmentBlockRecord,
};
use soclens_storage::{StorageEngine, StorageError};
use tempfile::TempDir;

fn synthetic_openai_key() -> String {
    ["sk-proj-", "storage9876543210abcdef123456"].concat()
}

fn sample_block(
    id: &str,
    provider: &str,
    target: &str,
    rule_id: &str,
    expires_at: Option<chrono::DateTime<Utc>>,
    status: &str,
) -> ContainmentBlockRecord {
    ContainmentBlockRecord {
        id: id.into(),
        action_id: "block_ip".into(),
        provider: provider.into(),
        target: target.into(),
        external_rule_id: rule_id.into(),
        actor: "analyst.alice".into(),
        reason: "Confirmed C2 traffic".into(),
        ticket_number: "INC001001".into(),
        created_at: Utc::now(),
        expires_at,
        status: status.into(),
    }
}

#[tokio::test]
async fn containment_blocks_crud_redaction_status_validation_and_expiration() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("soclens.db");
    let engine = StorageEngine::connect_sqlite(&db_path).await.unwrap();

    // Status validation rejects unknown values.
    assert!(matches!(
        validate_containment_status("pending"),
        Err(StorageError::Validation(_))
    ));
    for valid in ["active", "ACTIVE", "expired", "unblocked"] {
        assert!(validate_containment_status(valid).is_ok());
    }

    // Secret redaction on text fields and invalid status rejection on insert.
    let secret = synthetic_openai_key();
    let mut bad_status = sample_block(
        "blk_bad",
        "cloudflare",
        "1.1.1.1",
        "rule-bad",
        None,
        "deleted",
    );
    assert!(matches!(
        insert_containment_block(&engine.pool, &bad_status).await,
        Err(StorageError::Validation(_))
    ));
    bad_status.id = String::new();
    bad_status.status = "active".into();
    assert!(matches!(
        insert_containment_block(&engine.pool, &bad_status).await,
        Err(StorageError::Validation(_))
    ));

    let future = Utc::now() + Duration::days(14);
    let past = Utc::now() - Duration::hours(2);
    let mut rec_cf = sample_block(
        "blk_cf_1",
        "cloudflare",
        "1.1.1.1",
        "cf-rule-123",
        Some(future),
        "active",
    );
    rec_cf.reason = format!("Blocked IP leaked token {secret}");
    rec_cf.actor = format!("analyst {secret}");
    rec_cf.ticket_number = format!("CHG001 {secret}");
    insert_containment_block(&engine.pool, &rec_cf)
        .await
        .unwrap();

    let rec_expired = sample_block(
        "blk_cf_old",
        "cloudflare",
        "8.8.8.8",
        "cf-rule-old",
        Some(past),
        "active",
    );
    insert_containment_block(&engine.pool, &rec_expired)
        .await
        .unwrap();

    let mut rec_mde = sample_block(
        "blk_mde_1",
        "ms_defender_xdr",
        "bad@phish.example",
        "mde-sub-9",
        Some(future),
        "active",
    );
    rec_mde.action_id = "block_email_sender".into();
    insert_containment_block(&engine.pool, &rec_mde)
        .await
        .unwrap();

    let fetched = get_containment_block(&engine.pool, "blk_cf_1")
        .await
        .unwrap()
        .expect("saved block");
    assert!(!fetched.reason.contains(&secret));
    assert!(!fetched.actor.contains(&secret));
    assert!(!fetched.ticket_number.contains(&secret));
    assert_eq!(fetched.external_rule_id, "cf-rule-123");
    assert_eq!(fetched.status, "active");

    // Find active block by external_rule_id or target.
    let by_rule =
        find_active_block_by_rule_or_target(&engine.pool, "cloudflare", Some("cf-rule-123"), None)
            .await
            .unwrap()
            .expect("by rule");
    assert_eq!(by_rule.id, "blk_cf_1");
    let by_target = find_active_block_by_rule_or_target(
        &engine.pool,
        "ms_defender_xdr",
        None,
        Some("bad@phish.example"),
    )
    .await
    .unwrap()
    .expect("by target");
    assert_eq!(by_target.external_rule_id, "mde-sub-9");

    // Filter validation + list filtering.
    assert!(matches!(
        list_containment_blocks(&engine.pool, Some("bogus"), None, 50).await,
        Err(StorageError::Validation(_))
    ));
    let cf_only = list_containment_blocks(&engine.pool, Some("active"), Some("cloudflare"), 50)
        .await
        .unwrap();
    assert_eq!(cf_only.len(), 2);

    // Expire overdue blocks.
    let expired_count = mark_expired_containment_blocks(&engine.pool, Utc::now())
        .await
        .unwrap();
    assert_eq!(expired_count, 1);
    let old_after = get_containment_block(&engine.pool, "blk_cf_old")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(old_after.status, "expired");

    // Reject invalid status update, then mark unblocked by rule id.
    assert!(matches!(
        update_containment_block_status(&engine.pool, "blk_cf_1", "invalid").await,
        Err(StorageError::Validation(_))
    ));
    let unblocked_count =
        mark_unblocked_by_external_rule_id(&engine.pool, "cloudflare", "cf-rule-123")
            .await
            .unwrap();
    assert_eq!(unblocked_count, 1);
    let cf_after = get_containment_block(&engine.pool, "blk_cf_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cf_after.status, "unblocked");
}
