use chrono::Utc;
use soclens_core::multi_instance::stamp_alert_instance_provenance;
use soclens_core::{AlertQueueItem, AlertSource};
use soclens_storage::{migrations, queue_repo, DbPool, StorageEngine};
use sqlx::SqlitePool;
use tempfile::TempDir;

#[tokio::test]
async fn sqlite_queue_persists_hydrates_and_namespaces_multi_instance_alerts() {
    let engine = StorageEngine::connect_sqlite(std::path::Path::new(":memory:"))
        .await
        .unwrap();

    let mut primary = AlertQueueItem {
        id: "s1_9988".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SentinelOne,
        external_id: "9988".into(),
        title: "Primary S1 Threat".into(),
        severity: "high".into(),
        status: "new".into(),
        ..AlertQueueItem::default()
    };
    stamp_alert_instance_provenance(&mut primary, "sentinelone", "default", "Primary");

    let mut mssp = AlertQueueItem {
        id: "s1_9988".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SentinelOne,
        external_id: "9988".into(),
        title: "MSSP EU S1 Threat".into(),
        severity: "critical".into(),
        status: "new".into(),
        ..AlertQueueItem::default()
    };
    stamp_alert_instance_provenance(&mut mssp, "sentinelone", "mssp-eu", "SentinelOne MSSP EU");

    queue_repo::upsert_queue_item(&engine.pool, &primary)
        .await
        .unwrap();
    queue_repo::upsert_queue_item(&engine.pool, &mssp)
        .await
        .unwrap();

    let loaded_primary = queue_repo::get_queue_item(&engine.pool, "s1_9988")
        .await
        .unwrap()
        .expect("primary alert present");
    assert_eq!(loaded_primary.external_id, "9988");
    assert_eq!(loaded_primary.instance_id, "default");
    assert_eq!(loaded_primary.instance_name, "Primary");

    let loaded_mssp = queue_repo::get_queue_item(&engine.pool, "s1_mssp-eu_9988")
        .await
        .unwrap()
        .expect("mssp alert present without colliding with primary");
    assert_eq!(loaded_mssp.external_id, "9988");
    assert_eq!(loaded_mssp.instance_id, "mssp-eu");
    assert_eq!(loaded_mssp.instance_name, "SentinelOne MSSP EU");
    assert_eq!(
        loaded_mssp.source_label,
        "SentinelOne · SentinelOne MSSP EU"
    );

    // Partial re-upsert with blank instance_id/instance_name preserves existing provenance
    let partial_update = AlertQueueItem {
        id: "s1_mssp-eu_9988".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SentinelOne,
        external_id: "9988".into(),
        title: "MSSP EU S1 Threat Updated".into(),
        severity: "critical".into(),
        status: "in_progress".into(),
        instance_id: String::new(),
        instance_name: String::new(),
        ..AlertQueueItem::default()
    };
    queue_repo::upsert_queue_item(&engine.pool, &partial_update)
        .await
        .unwrap();
    let after = queue_repo::get_queue_item(&engine.pool, "s1_mssp-eu_9988")
        .await
        .unwrap()
        .expect("mssp alert still present");
    assert_eq!(after.title, "MSSP EU S1 Threat Updated");
    assert_eq!(after.instance_id, "mssp-eu");
    assert_eq!(after.instance_name, "SentinelOne MSSP EU");
}

#[tokio::test]
async fn sqlite_v4_database_upgrades_additively_to_v5_with_instance_columns() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("v4_upgrade.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());
    let sq = SqlitePool::connect(&url).await.unwrap();

    // Simulate an existing v4 database with schema_migrations 1..=4 and queue_items lacking instance_id/instance_name.
    sqlx::query(
        "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)",
    )
    .execute(&sq)
    .await
    .unwrap();
    let now = Utc::now().to_rfc3339();
    for (v, name) in [
        (1, "initial_schema_and_backfills"),
        (2, "drop_osint_cache_and_align_64bit_counters"),
        (3, "role_elevation_policies"),
        (4, "saved_commands"),
    ] {
        sqlx::query(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
        )
        .bind(v)
        .bind(name)
        .bind(&now)
        .execute(&sq)
        .await
        .unwrap();
    }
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
            unread INTEGER NOT NULL DEFAULT 1,
            source_label TEXT NOT NULL DEFAULT '',
            source_category TEXT NOT NULL DEFAULT '',
            ai_triage_json TEXT NOT NULL DEFAULT '',
            evidence_json TEXT NOT NULL DEFAULT '',
            closeout_note TEXT NOT NULL DEFAULT '',
            closed_at TEXT,
            closed_by TEXT,
            fingerprint TEXT NOT NULL DEFAULT '',
            status_label TEXT NOT NULL DEFAULT '',
            disposition_label TEXT NOT NULL DEFAULT '',
            notes_json TEXT NOT NULL DEFAULT '[]'
        )",
    )
    .execute(&sq)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO queue_items (id, workspace_id, source, external_id, title, severity, status, occurred_at, updated_at)
         VALUES ('s1_prior_1', 'ws_default', 'sentinel_one', 'prior_1', 'Prior S1 Alert', 'medium', 'new', ?1, ?1)",
    )
    .bind(&now)
    .execute(&sq)
    .await
    .unwrap();

    let pool = DbPool::Sqlite(sq);
    migrations::run_migrations(&pool).await.unwrap();
    migrations::run_migrations(&pool).await.unwrap();

    let prior = queue_repo::get_queue_item(&pool, "s1_prior_1")
        .await
        .unwrap()
        .expect("prior row preserved");
    assert_eq!(prior.instance_id, "");
    assert_eq!(prior.instance_name, "");

    let mut fresh = AlertQueueItem {
        id: "splunk_777".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SplunkEs,
        external_id: "777".into(),
        title: "MSSP Splunk Notable".into(),
        ..AlertQueueItem::default()
    };
    stamp_alert_instance_provenance(&mut fresh, "splunk", "splunk-eu", "Splunk EU");
    queue_repo::upsert_queue_item(&pool, &fresh).await.unwrap();

    let hydrated = queue_repo::get_queue_item(&pool, "splunk_splunk-eu_777")
        .await
        .unwrap()
        .expect("v5 row hydrated");
    assert_eq!(hydrated.instance_id, "splunk-eu");
    assert_eq!(hydrated.instance_name, "Splunk EU");
}
