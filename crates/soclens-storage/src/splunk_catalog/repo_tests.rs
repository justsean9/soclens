use super::*;
use crate::{entity_repo, migrations, DbPool, StorageEngine};
use chrono::{Duration, Utc};
use soclens_core::entity_map::{try_make_entity_id, EntityKind, SocEntity, SocEntityEdge};
use soclens_core::splunk_catalog::SplunkCatalogRecord;
use tempfile::TempDir;

fn sample_catalog_row(
    tenant: &str,
    index: &str,
    sourcetype: &str,
    source: &str,
    last_seen_at: Option<chrono::DateTime<Utc>>,
    now: chrono::DateTime<Utc>,
) -> SplunkCatalogRecord {
    SplunkCatalogRecord {
        tenant_id: tenant.into(),
        instance_id: "splunk-dev".into(),
        index_name: index.into(),
        sourcetype: sourcetype.into(),
        source: source.into(),
        event_count: 42,
        host_count: 3,
        first_seen_at: last_seen_at.map(|ts| ts - Duration::hours(12)),
        last_seen_at,
        cim_data_models: Vec::new(),
        updated_at: now,
    }
}

fn sample_entity(tenant: &str, name: &str, now: chrono::DateTime<Utc>) -> SocEntity {
    SocEntity {
        entity_id: try_make_entity_id(EntityKind::Host, tenant, name).unwrap(),
        entity_type: EntityKind::Host,
        canonical_name: name.into(),
        display_name: name.into(),
        tenant_id: tenant.into(),
        aliases: Vec::new(),
        attributes: serde_json::json!({}),
        source: "splunk_es".into(),
        confidence: 0.9,
        sighting_count: 1,
        risk_level: "neutral".into(),
        priority: "unknown".into(),
        category_tags: Vec::new(),
        bunit: String::new(),
        owner: String::new(),
        mapping_status: "unmapped".into(),
        source_platforms: vec!["splunk_es".into()],
        first_seen_at: now,
        last_seen_at: now,
    }
}

#[tokio::test]
async fn migration_v8_is_idempotent_and_quarantines_prior_global_entities_nondestructively() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("mig_v8.db");
    let engine = StorageEngine::connect_sqlite(&db_path).await.unwrap();
    let pool = &engine.pool;

    // Prior v7 DB may contain pre-existing "global" or "" entity rows.
    let now = Utc::now().to_rfc3339();
    if let DbPool::Sqlite(sq) = pool {
        sqlx::query(
            "INSERT INTO soc_entities (entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, first_seen_at, last_seen_at)
             VALUES (?1, 'host', 'prior-g', 'prior-g', 'global', '[]', '{}', 'prior', 0.8, 1, 'neutral', ?2, ?2),
                    (?3, 'host', 'prior-empty', 'prior-empty', '', '[]', '{}', 'prior', 0.8, 1, 'neutral', ?2, ?2),
                    (?4, 'host', 'real-a', 'real-a', 'tenant-a', '[]', '{}', 'splunk', 0.9, 1, 'neutral', ?2, ?2)",
        )
        .bind("host:prior_global")
        .bind(&now)
        .bind("host:prior_empty")
        .bind("host:real_a")
        .execute(sq)
        .await
        .unwrap();
        // Simulate a prior v7 database before exercising the v7 -> v8 quarantine migration.
        sqlx::query("DELETE FROM schema_migrations WHERE version = 8")
            .execute(sq)
            .await
            .unwrap();
    }

    assert!(!is_applied(pool).await.unwrap());
    run_migrations(pool).await.unwrap();
    assert!(is_applied(pool).await.unwrap());
    // Second run must be an idempotent no-op.
    run_migrations(pool).await.unwrap();
    assert!(is_applied(pool).await.unwrap());

    if let DbPool::Sqlite(sq) = pool {
        // Prior rows are PRESERVED (non-destructive) and flagged tenant_quarantined = 1.
        let quarantined: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM soc_entities WHERE tenant_quarantined = 1")
                .fetch_one(sq)
                .await
                .unwrap();
        assert_eq!(quarantined, 2);
        let active: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM soc_entities WHERE tenant_quarantined = 0")
                .fetch_one(sq)
                .await
                .unwrap();
        assert_eq!(active, 1);
    }

    // Quarantined prior "global" / "" entities must NEVER surface in tenant or global entity reads.
    let ents_a = entity_repo::list_entities(pool, Some("tenant-a"), None, None, 100)
        .await
        .unwrap();
    assert_eq!(ents_a.len(), 1);
    assert_eq!(ents_a[0].canonical_name, "real-a");
    let ents_global = entity_repo::list_entities(pool, Some("global"), None, None, 100)
        .await
        .unwrap();
    assert!(ents_global.is_empty());
    let ents_empty = entity_repo::list_entities(pool, Some(""), None, None, 100)
        .await
        .unwrap();
    assert!(ents_empty.is_empty());

    // Read-only probe must succeed under PRAGMA query_only = ON.
    if let DbPool::Sqlite(sq) = pool {
        sqlx::query("PRAGMA query_only = ON")
            .execute(sq)
            .await
            .unwrap();
        assert!(is_applied(pool).await.unwrap());
        sqlx::query("PRAGMA query_only = OFF")
            .execute(sq)
            .await
            .unwrap();
    }

    engine.shutdown().await;
}

#[tokio::test]
async fn entity_repo_rejects_global_and_blank_tenants_fail_closed() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("no_global.db"))
        .await
        .unwrap();
    let pool = &engine.pool;
    let now = Utc::now();

    for bad in ["", "   ", "global", "GLOBAL"] {
        let mut ent = sample_entity("tenant-a", "srv-01.corp.example", now);
        ent.tenant_id = bad.into();
        let err = entity_repo::upsert_entity(pool, &ent).await.unwrap_err();
        assert!(
            matches!(err, StorageError::Validation(_)),
            "expected Validation error for entity tenant `{bad:?}`, got {err:?}"
        );

        let edge = SocEntityEdge {
            edge_id: "edge_bad".into(),
            src_entity_id: "host:a".into(),
            rel_type: "runs_process".into(),
            dst_entity_id: "process:b".into(),
            tenant_id: bad.into(),
            source: "test".into(),
            evidence_summary: "test".into(),
            confidence: 0.9,
            observation_count: 1,
            first_seen_at: now,
            last_seen_at: now,
        };
        let err = entity_repo::upsert_edge(pool, &edge).await.unwrap_err();
        assert!(
            matches!(err, StorageError::Validation(_)),
            "expected Validation error for edge tenant `{bad:?}`, got {err:?}"
        );
    }

    engine.shutdown().await;
}

#[tokio::test]
async fn splunk_catalog_enforces_cross_tenant_isolation_and_filters() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("catalog_iso.db"))
        .await
        .unwrap();
    let pool = &engine.pool;
    run_migrations(pool).await.unwrap();

    let now = Utc::now();
    // Reject blank/global reads & writes fail-closed.
    for bad in ["", "   ", "global", "GLOBAL"] {
        assert!(matches!(
            upsert_splunk_catalog(pool, bad, &[]).await.unwrap_err(),
            StorageError::Validation(_)
        ));
        assert!(matches!(
            list_splunk_catalog(pool, bad, None, false, now)
                .await
                .unwrap_err(),
            StorageError::Validation(_)
        ));
    }

    let rows_a = vec![
        sample_catalog_row(
            "tenant-a",
            "wineventlog",
            "WinEventLog:Security",
            "WinEventLog:Security",
            Some(now - Duration::minutes(10)),
            now,
        ),
        sample_catalog_row(
            "tenant-a",
            "network",
            "pan:traffic",
            "udp:514",
            Some(now - Duration::hours(36)),
            now,
        ),
    ];
    let rows_b = vec![sample_catalog_row(
        "tenant-b",
        "secret_idx",
        "zeek:dns",
        "stream:dns",
        Some(now - Duration::minutes(2)),
        now,
    )];

    // Cross-tenant write inside Tenant A batch MUST reject atomically.
    let mut mixed = rows_a.clone();
    mixed.push(rows_b[0].clone());
    assert!(matches!(
        upsert_splunk_catalog(pool, "tenant-a", &mixed)
            .await
            .unwrap_err(),
        StorageError::Validation(_)
    ));
    let empty_a = list_splunk_catalog(pool, "tenant-a", None, false, now)
        .await
        .unwrap();
    assert_eq!(empty_a.total_indexes, 0);

    // Invalid index/sourcetype rejected fail-closed.
    let bad_row = sample_catalog_row(
        "tenant-a",
        "bad|delete",
        "pan:traffic",
        "udp:514",
        Some(now),
        now,
    );
    assert!(matches!(
        upsert_splunk_catalog(pool, "tenant-a", &[bad_row])
            .await
            .unwrap_err(),
        StorageError::Validation(_)
    ));

    assert_eq!(
        upsert_splunk_catalog(pool, "tenant-a", &rows_a)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        upsert_splunk_catalog(pool, "tenant-b", &rows_b)
            .await
            .unwrap(),
        1
    );

    let cat_a = list_splunk_catalog(pool, "tenant-a", None, false, now)
        .await
        .unwrap();
    assert_eq!(cat_a.total_indexes, 2);
    assert_eq!(cat_a.silent_sources, 1);
    assert!(!cat_a.indexes.iter().any(|i| i.index == "secret_idx"));

    let silent_a = list_splunk_catalog(pool, "tenant-a", None, true, now)
        .await
        .unwrap();
    assert_eq!(silent_a.total_indexes, 1);
    assert_eq!(silent_a.indexes[0].index, "network");

    let search_a = list_splunk_catalog(pool, "tenant-a", Some("secret_idx"), false, now)
        .await
        .unwrap();
    assert_eq!(search_a.total_indexes, 0);

    let cat_b = list_splunk_catalog(pool, "tenant-b", None, false, now)
        .await
        .unwrap();
    assert_eq!(cat_b.total_indexes, 1);
    assert_eq!(cat_b.indexes[0].index, "secret_idx");

    engine.shutdown().await;
}

#[tokio::test]
async fn list_tenant_summaries_supports_60_tenants_search_issues_only_and_pagination() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("summaries_60.db"))
        .await
        .unwrap();
    let pool = &engine.pool;
    run_migrations(pool).await.unwrap();
    let now = Utc::now();

    // Seed 60 distinct tenants; every 5th tenant has a silent source (> 24h).
    // Also insert a prior global entity that must be excluded from summaries.
    if let DbPool::Sqlite(sq) = pool {
        sqlx::query(
            "INSERT INTO soc_entities (entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, first_seen_at, last_seen_at, tenant_quarantined)
             VALUES ('host:prior_g', 'host', 'prior', 'prior', 'global', '[]', '{}', 'prior', 0.5, 1, 'neutral', ?1, ?1, 1)",
        )
        .bind(now.to_rfc3339())
        .execute(sq)
        .await
        .unwrap();
    }

    for i in 0..60usize {
        let tid = format!("tenant-{i:02}");
        let ent = sample_entity(&tid, &format!("host-{i:02}.corp.example"), now);
        entity_repo::upsert_entity(pool, &ent).await.unwrap();
        let last_seen = if i % 5 == 0 {
            Some(now - Duration::hours(30))
        } else {
            Some(now - Duration::minutes(15))
        };
        let row = sample_catalog_row(&tid, "main", "syslog", "udp:514", last_seen, now);
        upsert_splunk_catalog(pool, &tid, &[row]).await.unwrap();
    }

    // Also run base migrations idempotency check doesn't break v8.
    migrations::run_migrations(pool).await.unwrap();
    assert!(is_applied(pool).await.unwrap());

    let page1 = list_tenant_summaries(pool, None, false, 20, 0, now)
        .await
        .unwrap();
    let page2 = list_tenant_summaries(pool, None, false, 20, 20, now)
        .await
        .unwrap();
    let page3 = list_tenant_summaries(pool, None, false, 20, 40, now)
        .await
        .unwrap();
    assert_eq!(page1.len(), 20);
    assert_eq!(page2.len(), 20);
    assert_eq!(page3.len(), 20);
    assert!(!page1
        .iter()
        .chain(page2.iter())
        .chain(page3.iter())
        .any(|s| s.tenant_id.eq_ignore_ascii_case("global")));

    let issues_only = list_tenant_summaries(pool, None, true, 100, 0, now)
        .await
        .unwrap();
    assert_eq!(issues_only.len(), 12);
    assert!(issues_only.iter().all(|s| s.silent_sources == 1));

    let searched = list_tenant_summaries(pool, Some("tenant-4"), false, 50, 0, now)
        .await
        .unwrap();
    assert_eq!(searched.len(), 10);
    assert!(searched.iter().all(|s| s.tenant_id.starts_with("tenant-4")));

    // LIKE wildcard characters must be treated literally.
    let wildcard = list_tenant_summaries(pool, Some("%_"), false, 50, 0, now)
        .await
        .unwrap();
    assert!(wildcard.is_empty());

    engine.shutdown().await;
}

#[test]
fn postgres_migration_v8_ddl_is_well_formed_and_nondestructive() {
    let joined = PG_MIGRATION_V8_STATEMENTS.join("\n").to_ascii_lowercase();
    assert!(joined.contains("create table if not exists splunk_telemetry_catalog"));
    assert!(joined.contains("add column if not exists tenant_quarantined"));
    assert!(joined.contains("update soc_entities set tenant_quarantined = 1"));
    assert!(!joined.contains("delete from soc_entities"));
    assert!(!joined.contains("drop table"));
    assert!(!joined.contains("concurrently"));
}
