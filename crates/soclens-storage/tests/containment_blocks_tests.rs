use chrono::{Duration, Utc};
use soclens_storage::containment_blocks_repo::{
    find_active_block_by_rule_or_target, get_containment_block, insert_containment_block,
    list_containment_blocks, list_due_expired_containment_blocks, mark_expired_containment_blocks,
    mark_unblocked_by_external_rule_id, update_containment_block_status,
    validate_containment_status, ContainmentBlockRecord,
};
use soclens_storage::migrations::run_migrations;
use soclens_storage::{DbPool, StorageEngine, StorageError};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::str::FromStr;
use tempfile::TempDir;

fn synthetic_openai_key() -> String {
    ["sk-proj-", "storage9876543210abcdef123456"].concat()
}

fn sample_block_scoped(
    id: &str,
    scope: (&str, &str),
    provider: &str,
    target: &str,
    rule_id: &str,
    expires_at: Option<chrono::DateTime<Utc>>,
    status: &str,
) -> ContainmentBlockRecord {
    ContainmentBlockRecord {
        id: id.into(),
        workspace_id: scope.0.into(),
        tenant_id: scope.1.into(),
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

fn sample_block(
    id: &str,
    provider: &str,
    target: &str,
    rule_id: &str,
    expires_at: Option<chrono::DateTime<Utc>>,
    status: &str,
) -> ContainmentBlockRecord {
    sample_block_scoped(
        id,
        ("ws_default", "tenant-alpha"),
        provider,
        target,
        rule_id,
        expires_at,
        status,
    )
}

#[tokio::test]
async fn containment_blocks_crud_redaction_status_validation_and_expiration() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("soclens.db");
    let engine = StorageEngine::connect_sqlite(&db_path).await.unwrap();
    let ws = "ws_default";
    let tn = "tenant-alpha";

    // Status validation rejects unknown values.
    assert!(matches!(
        validate_containment_status("pending"),
        Err(StorageError::Validation(_))
    ));
    for valid in ["active", "ACTIVE", "expired", "unblocked"] {
        assert!(validate_containment_status(valid).is_ok());
    }

    // Secret redaction on text fields and invalid status / empty scope rejection on insert.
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
    let mut bad_ws = sample_block("blk_bad_ws", "cloudflare", "1.1.1.1", "r", None, "active");
    bad_ws.workspace_id = "   ".into();
    assert!(matches!(
        insert_containment_block(&engine.pool, &bad_ws).await,
        Err(StorageError::Validation(_))
    ));
    let mut bad_tn = sample_block("blk_bad_tn", "cloudflare", "1.1.1.1", "r", None, "active");
    bad_tn.tenant_id = String::new();
    assert!(matches!(
        insert_containment_block(&engine.pool, &bad_tn).await,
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

    let fetched = get_containment_block(&engine.pool, ws, tn, "blk_cf_1")
        .await
        .unwrap()
        .expect("saved block");
    assert!(!fetched.reason.contains(&secret));
    assert!(!fetched.actor.contains(&secret));
    assert!(!fetched.ticket_number.contains(&secret));
    assert_eq!(fetched.workspace_id, ws);
    assert_eq!(fetched.tenant_id, tn);
    assert_eq!(fetched.external_rule_id, "cf-rule-123");
    assert_eq!(fetched.status, "active");

    // Find active block by external_rule_id or target.
    let by_rule = find_active_block_by_rule_or_target(
        &engine.pool,
        ws,
        tn,
        "cloudflare",
        Some("cf-rule-123"),
        None,
    )
    .await
    .unwrap()
    .expect("by rule");
    assert_eq!(by_rule.id, "blk_cf_1");
    let by_target = find_active_block_by_rule_or_target(
        &engine.pool,
        ws,
        tn,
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
        list_containment_blocks(&engine.pool, ws, tn, Some("bogus"), None, 50).await,
        Err(StorageError::Validation(_))
    ));
    let cf_only =
        list_containment_blocks(&engine.pool, ws, tn, Some("active"), Some("cloudflare"), 50)
            .await
            .unwrap();
    assert_eq!(cf_only.len(), 2);

    // Expire overdue blocks.
    let expired_count = mark_expired_containment_blocks(&engine.pool, ws, tn, Utc::now())
        .await
        .unwrap();
    assert_eq!(expired_count, 1);
    let old_after = get_containment_block(&engine.pool, ws, tn, "blk_cf_old")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(old_after.status, "expired");

    // Reject invalid status update, then mark unblocked by rule id.
    assert!(matches!(
        update_containment_block_status(&engine.pool, ws, tn, "blk_cf_1", "invalid").await,
        Err(StorageError::Validation(_))
    ));
    let unblocked_count =
        mark_unblocked_by_external_rule_id(&engine.pool, ws, tn, "cloudflare", "cf-rule-123")
            .await
            .unwrap();
    assert_eq!(unblocked_count, 1);
    let cf_after = get_containment_block(&engine.pool, ws, tn, "blk_cf_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cf_after.status, "unblocked");
}

#[tokio::test]
async fn high4_cross_workspace_and_cross_tenant_isolation_fails_closed() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("iso.db"))
        .await
        .unwrap();
    let past = Utc::now() - Duration::hours(1);

    let blk_a = sample_block_scoped(
        "blk_tenant_a",
        ("ws_alpha", "tenant-a"),
        "cloudflare",
        "8.8.8.8",
        "cf-rule-tenant-a",
        Some(past),
        "active",
    );
    insert_containment_block(&engine.pool, &blk_a)
        .await
        .unwrap();

    // Cross-tenant (same workspace) AND cross-workspace (same tenant) must not read or mutate.
    for (other_ws, other_tn) in [("ws_alpha", "tenant-b"), ("ws_beta", "tenant-a")] {
        assert!(
            get_containment_block(&engine.pool, other_ws, other_tn, "blk_tenant_a")
                .await
                .unwrap()
                .is_none()
        );
        assert!(find_active_block_by_rule_or_target(
            &engine.pool,
            other_ws,
            other_tn,
            "cloudflare",
            Some("cf-rule-tenant-a"),
            None,
        )
        .await
        .unwrap()
        .is_none());
        assert!(find_active_block_by_rule_or_target(
            &engine.pool,
            other_ws,
            other_tn,
            "cloudflare",
            None,
            Some("8.8.8.8"),
        )
        .await
        .unwrap()
        .is_none());
        assert!(
            list_containment_blocks(&engine.pool, other_ws, other_tn, None, None, 50)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(list_due_expired_containment_blocks(
            &engine.pool,
            other_ws,
            other_tn,
            Utc::now(),
            50
        )
        .await
        .unwrap()
        .is_empty());
        assert!(!update_containment_block_status(
            &engine.pool,
            other_ws,
            other_tn,
            "blk_tenant_a",
            "unblocked"
        )
        .await
        .unwrap());
        assert_eq!(
            mark_unblocked_by_external_rule_id(
                &engine.pool,
                other_ws,
                other_tn,
                "cloudflare",
                "cf-rule-tenant-a",
            )
            .await
            .unwrap(),
            0
        );
        assert_eq!(
            mark_expired_containment_blocks(&engine.pool, other_ws, other_tn, Utc::now())
                .await
                .unwrap(),
            0
        );

        // Upsert with colliding id from another scope must fail closed.
        let hijack = sample_block_scoped(
            "blk_tenant_a",
            (other_ws, other_tn),
            "cloudflare",
            "9.9.9.9",
            "cf-rule-hijack",
            None,
            "unblocked",
        );
        assert!(matches!(
            insert_containment_block(&engine.pool, &hijack).await,
            Err(StorageError::Validation(_))
        ));
    }

    // Tenant A's original record remains completely intact and active.
    let intact = get_containment_block(&engine.pool, "ws_alpha", "tenant-a", "blk_tenant_a")
        .await
        .unwrap()
        .expect("tenant-a record intact");
    assert_eq!(intact.status, "active");
    assert_eq!(intact.target, "8.8.8.8");
    assert_eq!(intact.external_rule_id, "cf-rule-tenant-a");
}

#[tokio::test]
async fn medium2_due_expired_blocks_do_not_starve_behind_500_newer_active_rows() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("starve.db"))
        .await
        .unwrap();
    let ws = "ws_default";
    let tn = "tenant-starve";
    let now = Utc::now();

    // Two old expired rows created 40 days ago.
    let mut old_1 = sample_block_scoped(
        "blk_old_expired_1",
        (ws, tn),
        "cloudflare",
        "8.8.4.4",
        "cf-old-1",
        Some(now - Duration::hours(5)),
        "active",
    );
    old_1.created_at = now - Duration::days(40);
    insert_containment_block(&engine.pool, &old_1)
        .await
        .unwrap();

    let mut old_2 = sample_block_scoped(
        "blk_old_expired_2",
        (ws, tn),
        "cloudflare",
        "8.8.8.8",
        "cf-old-2",
        Some(now - Duration::hours(2)),
        "active",
    );
    old_2.created_at = now - Duration::days(39);
    insert_containment_block(&engine.pool, &old_2)
        .await
        .unwrap();

    // Insert 520 newer non-expired active rows (exceeding the old 500-row scan cap).
    let future = now + Duration::days(30);
    for idx in 0..520 {
        let mut newer = sample_block_scoped(
            &format!("blk_new_{idx:04}"),
            (ws, tn),
            "cloudflare",
            "1.1.1.1",
            &format!("cf-new-{idx:04}"),
            Some(future),
            "active",
        );
        newer.created_at = now + Duration::milliseconds(idx);
        insert_containment_block(&engine.pool, &newer)
            .await
            .unwrap();
    }

    // list_due_expired_containment_blocks finds both old rows ordered expires_at ASC.
    let due = list_due_expired_containment_blocks(&engine.pool, ws, tn, now, 50)
        .await
        .unwrap();
    assert_eq!(due.len(), 2);
    assert_eq!(due[0].id, "blk_old_expired_1");
    assert_eq!(due[1].id, "blk_old_expired_2");

    // mark_expired_containment_blocks expires both old rows without starving them.
    let expired = mark_expired_containment_blocks(&engine.pool, ws, tn, now)
        .await
        .unwrap();
    assert_eq!(expired, 2);
    assert_eq!(
        get_containment_block(&engine.pool, ws, tn, "blk_old_expired_1")
            .await
            .unwrap()
            .unwrap()
            .status,
        "expired"
    );
    assert_eq!(
        get_containment_block(&engine.pool, ws, tn, "blk_old_expired_2")
            .await
            .unwrap()
            .unwrap()
            .status,
        "expired"
    );
    // Newer rows remain active.
    assert_eq!(
        get_containment_block(&engine.pool, ws, tn, "blk_new_0519")
            .await
            .unwrap()
            .unwrap()
            .status,
        "active"
    );
}

#[tokio::test]
async fn low2_and_high4_schema_migration_idempotency_and_invalid_timestamp_fail_closed() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("prior_blocks.db");
    let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", db_path.display()))
        .unwrap()
        .create_if_missing(true);
    let sq = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap();

    // Simulate an earlier DB schema created before workspace_id / tenant_id existed.
    sqlx::query(
        "CREATE TABLE containment_blocks (
            id TEXT PRIMARY KEY,
            action_id TEXT NOT NULL,
            provider TEXT NOT NULL,
            target TEXT NOT NULL,
            external_rule_id TEXT NOT NULL DEFAULT '',
            actor TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            ticket_number TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            expires_at TEXT,
            status TEXT NOT NULL DEFAULT 'active'
        )",
    )
    .execute(&sq)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO containment_blocks
            (id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status)
         VALUES ('blk_mig_1', 'block_ip', 'cloudflare', '8.8.8.8', 'cf-mig-1', 'alice', 'migrated', '', '2026-01-01T00:00:00.000Z', NULL, 'active')",
    )
    .execute(&sq)
    .await
    .unwrap();

    let pool = DbPool::Sqlite(sq.clone());
    // Run migrations twice to verify idempotency on existing DB.
    run_migrations(&pool).await.unwrap();
    run_migrations(&pool).await.unwrap();

    let migrated = get_containment_block(&pool, "default", "global", "blk_mig_1")
        .await
        .unwrap()
        .expect("prior row migrated to default/global");
    assert_eq!(migrated.workspace_id, "default");
    assert_eq!(migrated.tenant_id, "global");

    // LOW-2: malformed created_at must fail closed instead of substituting Utc::now().
    sqlx::query(
        "INSERT INTO containment_blocks
            (id, workspace_id, tenant_id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status)
         VALUES ('blk_bad_created', 'ws_bad', 'tn_bad', 'block_ip', 'cloudflare', '8.8.8.8', 'r1', 'alice', '', '', 'not-a-timestamp', NULL, 'active')",
    )
    .execute(&sq)
    .await
    .unwrap();
    assert!(matches!(
        get_containment_block(&pool, "ws_bad", "tn_bad", "blk_bad_created").await,
        Err(StorageError::Validation(_))
    ));
    assert!(matches!(
        list_containment_blocks(&pool, "ws_bad", "tn_bad", None, None, 10).await,
        Err(StorageError::Validation(_))
    ));

    // LOW-2: malformed expires_at must fail closed instead of silently becoming None.
    sqlx::query(
        "INSERT INTO containment_blocks
            (id, workspace_id, tenant_id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status)
         VALUES ('blk_bad_expires', 'ws_bad2', 'tn_bad2', 'block_ip', 'cloudflare', '8.8.8.8', 'r2', 'alice', '', '', '2026-01-01T00:00:00.000Z', 'corrupt-expiry', 'active')",
    )
    .execute(&sq)
    .await
    .unwrap();
    assert!(matches!(
        get_containment_block(&pool, "ws_bad2", "tn_bad2", "blk_bad_expires").await,
        Err(StorageError::Validation(_))
    ));
}
