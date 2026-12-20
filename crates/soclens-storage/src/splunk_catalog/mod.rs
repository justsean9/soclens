//! Migration v8 (`splunk_telemetry_catalog` + non-destructive `soc_entities.tenant_quarantined`)
//! and tenant-first Splunk telemetry catalog persistence.

mod repo;

pub use repo::{list_splunk_catalog, list_tenant_summaries, upsert_splunk_catalog};

use crate::perf::pool_config::begin_immediate_sqlite;
use crate::{DbPool, StorageError};
use chrono::Utc;
use soclens_core::entity_map::require_explicit_entity_tenant;
use sqlx::Row;

pub const MIGRATION_V8_VERSION: i32 = 8;
pub const MIGRATION_V8_NAME: &str = "splunk_telemetry_catalog_and_entity_quarantine_v8";

const SCHEMA_MIGRATIONS_DDL: &str = "CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
)";

/// Additive SQLite DDL statements for migration v8 (executed after `tenant_quarantined` column check).
pub const SQLITE_MIGRATION_V8_STATEMENTS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS splunk_telemetry_catalog (
        tenant_id TEXT NOT NULL,
        instance_id TEXT NOT NULL DEFAULT '',
        index_name TEXT NOT NULL,
        sourcetype TEXT NOT NULL,
        source TEXT NOT NULL DEFAULT '',
        event_count BIGINT NOT NULL DEFAULT 0,
        host_count BIGINT NOT NULL DEFAULT 0,
        first_seen_at TEXT,
        last_seen_at TEXT,
        cim_data_models_json TEXT NOT NULL DEFAULT '[]',
        updated_at TEXT NOT NULL,
        PRIMARY KEY (tenant_id, instance_id, index_name, sourcetype, source)
    )",
    "CREATE INDEX IF NOT EXISTS idx_splunk_catalog_tenant_idx_st ON splunk_telemetry_catalog (LOWER(TRIM(tenant_id)), index_name, sourcetype)",
    "CREATE INDEX IF NOT EXISTS idx_splunk_catalog_tenant_last_seen ON splunk_telemetry_catalog (LOWER(TRIM(tenant_id)), last_seen_at)",
    "CREATE INDEX IF NOT EXISTS idx_soc_entities_tenant_quarantined ON soc_entities (LOWER(TRIM(tenant_id)), tenant_quarantined)",
    "CREATE INDEX IF NOT EXISTS idx_soc_static_context_tenant_lc ON soc_static_context (LOWER(TRIM(tenant_id)), kind)",
    "CREATE INDEX IF NOT EXISTS idx_soc_entity_suggestions_tenant_lc_status ON soc_entity_suggestions (LOWER(TRIM(tenant_id)), LOWER(TRIM(status)))",
    "UPDATE soc_entities SET tenant_quarantined = 1 WHERE TRIM(tenant_id) = '' OR LOWER(TRIM(tenant_id)) = 'global'",
];

/// Additive PostgreSQL DDL statements for migration v8 (single-transaction safe; no `CONCURRENTLY`).
pub const PG_MIGRATION_V8_STATEMENTS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS splunk_telemetry_catalog (
        tenant_id TEXT NOT NULL,
        instance_id TEXT NOT NULL DEFAULT '',
        index_name TEXT NOT NULL,
        sourcetype TEXT NOT NULL,
        source TEXT NOT NULL DEFAULT '',
        event_count BIGINT NOT NULL DEFAULT 0,
        host_count BIGINT NOT NULL DEFAULT 0,
        first_seen_at TEXT,
        last_seen_at TEXT,
        cim_data_models_json TEXT NOT NULL DEFAULT '[]',
        updated_at TEXT NOT NULL,
        PRIMARY KEY (tenant_id, instance_id, index_name, sourcetype, source)
    )",
    "ALTER TABLE soc_entities ADD COLUMN IF NOT EXISTS tenant_quarantined INTEGER NOT NULL DEFAULT 0",
    "CREATE INDEX IF NOT EXISTS idx_splunk_catalog_tenant_idx_st ON splunk_telemetry_catalog (LOWER(TRIM(tenant_id)), index_name, sourcetype)",
    "CREATE INDEX IF NOT EXISTS idx_splunk_catalog_tenant_last_seen ON splunk_telemetry_catalog (LOWER(TRIM(tenant_id)), last_seen_at)",
    "CREATE INDEX IF NOT EXISTS idx_soc_entities_tenant_quarantined ON soc_entities (LOWER(TRIM(tenant_id)), tenant_quarantined)",
    "CREATE INDEX IF NOT EXISTS idx_soc_static_context_tenant_lc ON soc_static_context (LOWER(TRIM(tenant_id)), kind)",
    "CREATE INDEX IF NOT EXISTS idx_soc_entity_suggestions_tenant_lc_status ON soc_entity_suggestions (LOWER(TRIM(tenant_id)), LOWER(TRIM(status)))",
    "UPDATE soc_entities SET tenant_quarantined = 1 WHERE TRIM(tenant_id) = '' OR LOWER(TRIM(tenant_id)) = 'global'",
];

/// Fail-closed entity/IOC/catalog tenant validator mapped to `StorageError::Validation`.
pub fn validate_entity_tenant(tenant_id: &str) -> Result<String, StorageError> {
    require_explicit_entity_tenant(tenant_id).map_err(StorageError::Validation)
}

/// Fail-closed tenant matcher for `soc_entities` / `soc_entity_edges` (never treats `global`/`""` as wildcard).
pub(crate) fn entity_tenant_matches(entry_tid: &str, scope: Option<&str>) -> bool {
    let et = entry_tid.trim();
    match scope {
        Some(raw) => match require_explicit_entity_tenant(raw) {
            Ok(tid) => et.eq_ignore_ascii_case(&tid),
            Err(_) => false,
        },
        None => !et.is_empty() && !et.eq_ignore_ascii_case("global"),
    }
}

/// Strictly read-only probe returning `true` when migration v8 is recorded in `schema_migrations`.
///
/// Safe under SQLite `PRAGMA query_only = ON` and least-privilege PostgreSQL roles.
pub async fn is_applied(pool: &DbPool) -> Result<bool, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let has_table: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations')",
            )
            .fetch_one(sq)
            .await?;
            if !has_table {
                return Ok(false);
            }
            let applied: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?1)",
            )
            .bind(MIGRATION_V8_VERSION)
            .fetch_one(sq)
            .await?;
            Ok(applied)
        }
        DbPool::Postgres(pg) => {
            let has_table: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'schema_migrations')",
            )
            .fetch_one(pg)
            .await?;
            if !has_table {
                return Ok(false);
            }
            let applied: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = $1)",
            )
            .bind(MIGRATION_V8_VERSION)
            .fetch_one(pg)
            .await?;
            Ok(applied)
        }
    }
}

/// Apply migration v8 idempotently on SQLite or PostgreSQL without deleting prior rows.
pub async fn run_migrations(pool: &DbPool) -> Result<(), StorageError> {
    if is_applied(pool).await? {
        return Ok(());
    }
    let now = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = begin_immediate_sqlite(sq).await?;
            sqlx::query(SCHEMA_MIGRATIONS_DDL).execute(&mut *tx).await?;
            let already: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?1)",
            )
            .bind(MIGRATION_V8_VERSION)
            .fetch_one(&mut *tx)
            .await?;
            if already {
                tx.commit().await?;
                return Ok(());
            }
            let cols = sqlx::query("PRAGMA table_info(soc_entities)")
                .fetch_all(&mut *tx)
                .await?;
            let has_quarantine = cols.iter().any(|r| {
                r.try_get::<String, _>("name").ok().as_deref() == Some("tenant_quarantined")
            });
            if !has_quarantine {
                sqlx::query(
                    "ALTER TABLE soc_entities ADD COLUMN tenant_quarantined INTEGER NOT NULL DEFAULT 0",
                )
                .execute(&mut *tx)
                .await?;
            }
            for &stmt in SQLITE_MIGRATION_V8_STATEMENTS {
                sqlx::query(stmt).execute(&mut *tx).await?;
            }
            sqlx::query(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3) ON CONFLICT(version) DO NOTHING",
            )
            .bind(MIGRATION_V8_VERSION)
            .bind(MIGRATION_V8_NAME)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            sqlx::query(SCHEMA_MIGRATIONS_DDL).execute(&mut *tx).await?;
            let already: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = $1)",
            )
            .bind(MIGRATION_V8_VERSION)
            .fetch_one(&mut *tx)
            .await?;
            if already {
                tx.commit().await?;
                return Ok(());
            }
            for &stmt in PG_MIGRATION_V8_STATEMENTS {
                sqlx::query(stmt).execute(&mut *tx).await?;
            }
            sqlx::query(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES ($1, $2, $3) ON CONFLICT(version) DO NOTHING",
            )
            .bind(MIGRATION_V8_VERSION)
            .bind(MIGRATION_V8_NAME)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "repo_tests.rs"]
mod tests;
