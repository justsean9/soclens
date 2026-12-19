//! Tier 2A idempotent migration v7: `alert_entities`, SQLite FTS5, PostgreSQL
//! GIN `tsvector`, lowercase expression/covering indexes, PG HOT fillfactor,
//! fail-closed FTS5 query sanitizer, and single-transaction fresh SQLite bootstrap.

use crate::{DbPool, StorageError};
use chrono::Utc;
use sqlx::{Postgres, Row, Sqlite, SqlitePool, Transaction};
use std::collections::HashSet;

pub const MIGRATION_V7_VERSION: i32 = 7;
pub const MIGRATION_V7_NAME: &str = "storage_perf_v7_indexes_fts_alert_entities";

const MAX_FTS5_QUERY_BYTES: usize = 256;
const MAX_FTS5_QUERY_TOKENS: usize = 8;
const BACKFILL_PAGE_SIZE: i64 = 500;

const SCHEMA_MIGRATIONS_DDL: &str = "CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
)";

/// Additive PostgreSQL DDL for migration v7.
///
/// Requires zero superuser extensions (no `pg_trgm`) and avoids `CONCURRENTLY`
/// so all statements can execute inside a single transaction.
pub const PG_MIGRATION_V7_STATEMENTS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS alert_entities (
        alert_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        entity_value TEXT NOT NULL,
        entity_lower TEXT NOT NULL,
        PRIMARY KEY (alert_id, entity_lower)
    )",
    "CREATE INDEX IF NOT EXISTS idx_alert_entities_tenant_entity_alert ON alert_entities (tenant_id, entity_lower, alert_id)",
    "CREATE INDEX IF NOT EXISTS idx_alert_entities_alert ON alert_entities (alert_id)",
    "CREATE INDEX IF NOT EXISTS idx_queue_items_search_tsv ON queue_items USING GIN (to_tsvector('simple', coalesce(title,'') || ' ' || coalesce(summary,'') || ' ' || coalesce(entities_json,'') || ' ' || coalesce(external_id,'')))",
    "CREATE INDEX IF NOT EXISTS idx_queue_items_ws_occurred_id_desc ON queue_items (workspace_id, occurred_at DESC, id DESC)",
    "CREATE INDEX IF NOT EXISTS idx_queue_items_tenant_lc_occurred ON queue_items (LOWER(TRIM(tenant_id)), occurred_at DESC, id DESC)",
    "CREATE INDEX IF NOT EXISTS idx_queue_items_ws_tenant_lc_status_lc ON queue_items (workspace_id, LOWER(TRIM(tenant_id)), LOWER(TRIM(status)), occurred_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_soc_learnings_tenant_lc_status_lc_created ON soc_learnings (LOWER(tenant_id), LOWER(status), pinned DESC, created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_soc_learnings_tenant_lc_fp ON soc_learnings (LOWER(tenant_id), fingerprint, LOWER(status), created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_soc_entities_tenant_lc_type_name_lc ON soc_entities (LOWER(TRIM(tenant_id)), entity_type, LOWER(canonical_name))",
    "CREATE INDEX IF NOT EXISTS idx_soc_entities_tenant_lc_sighting ON soc_entities (LOWER(TRIM(tenant_id)), sighting_count DESC, last_seen_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_chat_messages_scope_tenant_created_id_desc ON chat_messages (scope_type, scope_id, sub_id, tenant_id, created_at DESC, id DESC)",
    "CREATE INDEX IF NOT EXISTS idx_chat_messages_scope_tenant_lc_created ON chat_messages (scope_type, scope_id, sub_id, LOWER(TRIM(tenant_id)), created_at DESC, id DESC)",
    "ALTER TABLE chat_live_states SET (fillfactor = 70)",
];

/// Additive SQLite DDL for migration v7, including `alert_entities`, external-content
/// FTS5 index + sync triggers, and lowercase expression/covering indexes.
pub const SQLITE_MIGRATION_V7_STATEMENTS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS alert_entities (
        alert_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        entity_value TEXT NOT NULL,
        entity_lower TEXT NOT NULL,
        PRIMARY KEY (alert_id, entity_lower)
    )",
    "CREATE INDEX IF NOT EXISTS idx_alert_entities_tenant_entity_alert ON alert_entities (tenant_id, entity_lower, alert_id)",
    "CREATE INDEX IF NOT EXISTS idx_alert_entities_alert ON alert_entities (alert_id)",
    "CREATE VIRTUAL TABLE IF NOT EXISTS queue_items_fts USING fts5(
        title,
        summary,
        entities_json,
        external_id,
        content='queue_items',
        content_rowid='rowid',
        tokenize='unicode61'
    )",
    "CREATE TRIGGER IF NOT EXISTS queue_items_fts_ai AFTER INSERT ON queue_items BEGIN
        INSERT INTO queue_items_fts(rowid, title, summary, entities_json, external_id)
        VALUES (new.rowid, new.title, new.summary, new.entities_json, new.external_id);
    END",
    "CREATE TRIGGER IF NOT EXISTS queue_items_fts_ad AFTER DELETE ON queue_items BEGIN
        INSERT INTO queue_items_fts(queue_items_fts, rowid, title, summary, entities_json, external_id)
        VALUES ('delete', old.rowid, old.title, old.summary, old.entities_json, old.external_id);
    END",
    "CREATE TRIGGER IF NOT EXISTS queue_items_fts_au AFTER UPDATE OF title, summary, entities_json, external_id ON queue_items BEGIN
        INSERT INTO queue_items_fts(queue_items_fts, rowid, title, summary, entities_json, external_id)
        VALUES ('delete', old.rowid, old.title, old.summary, old.entities_json, old.external_id);
        INSERT INTO queue_items_fts(rowid, title, summary, entities_json, external_id)
        VALUES (new.rowid, new.title, new.summary, new.entities_json, new.external_id);
    END",
    "CREATE INDEX IF NOT EXISTS idx_queue_items_ws_occurred_id_desc ON queue_items (workspace_id, occurred_at DESC, id DESC)",
    "CREATE INDEX IF NOT EXISTS idx_queue_items_tenant_lc_occurred ON queue_items (LOWER(TRIM(tenant_id)), occurred_at DESC, id DESC)",
    "CREATE INDEX IF NOT EXISTS idx_queue_items_ws_tenant_lc_status_lc ON queue_items (workspace_id, LOWER(TRIM(tenant_id)), LOWER(TRIM(status)), occurred_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_soc_learnings_tenant_lc_status_lc_created ON soc_learnings (LOWER(tenant_id), LOWER(status), pinned DESC, created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_soc_learnings_tenant_lc_fp ON soc_learnings (LOWER(tenant_id), fingerprint, LOWER(status), created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_soc_entities_tenant_lc_type_name_lc ON soc_entities (LOWER(TRIM(tenant_id)), entity_type, LOWER(canonical_name))",
    "CREATE INDEX IF NOT EXISTS idx_soc_entities_tenant_lc_sighting ON soc_entities (LOWER(TRIM(tenant_id)), sighting_count DESC, last_seen_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_chat_messages_scope_tenant_created_id_desc ON chat_messages (scope_type, scope_id, sub_id, tenant_id, created_at DESC, id DESC)",
    "CREATE INDEX IF NOT EXISTS idx_chat_messages_scope_tenant_lc_created ON chat_messages (scope_type, scope_id, sub_id, LOWER(TRIM(tenant_id)), created_at DESC, id DESC)",
];

fn normalize_tenant_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "global".to_string()
    } else {
        trimmed.to_lowercase()
    }
}

fn is_invisible_unicode(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'..='\u{200D}'
            | '\u{2060}'
            | '\u{FEFF}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Sanitize user input into a literal-only SQLite FTS5 `MATCH` expression.
///
/// Behavior:
/// - Rejects empty/whitespace-only inputs and inputs exceeding 256 raw bytes with
///   `StorageError::Validation`.
/// - Splits on Unicode whitespace and strips embedded double quotes (`"`),
///   control characters, and invisible/BiDi Unicode format characters.
/// - Drops punctuation-only tokens containing zero alphanumeric characters.
/// - Rejects if zero valid tokens remain or if more than 8 valid tokens remain.
/// - Wraps every remaining token in double quotes joined by single spaces so
///   FTS5 operators (`OR`, `NOT`, `AND`, `NEAR`, `*`, `title:`, `^`, `()`) are
///   evaluated strictly as literal text rather than query syntax.
pub fn sanitize_fts5_match_query(raw: &str) -> Result<String, StorageError> {
    if raw.len() > MAX_FTS5_QUERY_BYTES {
        return Err(StorageError::Validation(format!(
            "FTS5 search query exceeds {MAX_FTS5_QUERY_BYTES} bytes"
        )));
    }
    if raw.trim().is_empty() {
        return Err(StorageError::Validation(
            "FTS5 search query must not be empty".into(),
        ));
    }

    let mut tokens: Vec<String> = Vec::with_capacity(MAX_FTS5_QUERY_TOKENS);
    for part in raw.split_whitespace() {
        let cleaned: String = part
            .chars()
            .filter(|ch| !ch.is_control() && !is_invisible_unicode(*ch) && *ch != '"')
            .collect();
        if !cleaned.chars().any(char::is_alphanumeric) {
            continue;
        }
        if tokens.len() >= MAX_FTS5_QUERY_TOKENS {
            return Err(StorageError::Validation(format!(
                "FTS5 search query exceeds {MAX_FTS5_QUERY_TOKENS} terms"
            )));
        }
        tokens.push(format!("\"{cleaned}\""));
    }

    if tokens.is_empty() {
        return Err(StorageError::Validation(
            "FTS5 search query contains no searchable terms".into(),
        ));
    }

    Ok(tokens.join(" "))
}

fn extract_normalized_alert_entities(entities_json: &str) -> Vec<(String, String)> {
    let Ok(values) = serde_json::from_str::<Vec<String>>(entities_json) else {
        return Vec::new();
    };
    let mut seen = HashSet::with_capacity(values.len());
    let mut out = Vec::with_capacity(values.len());
    for raw in values {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_lowercase();
        if seen.insert(lower.clone()) {
            out.push((trimmed.to_string(), lower));
        }
    }
    out
}

/// Strictly read-only probe returning `true` when migration v7 is recorded in `schema_migrations`.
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
            .bind(MIGRATION_V7_VERSION)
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
            .bind(MIGRATION_V7_VERSION)
            .fetch_one(pg)
            .await?;
            Ok(applied)
        }
    }
}

async fn has_v7_sqlite_tx(tx: &mut Transaction<'_, Sqlite>) -> Result<bool, StorageError> {
    let applied: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?1)")
            .bind(MIGRATION_V7_VERSION)
            .fetch_one(&mut **tx)
            .await?;
    Ok(applied)
}

async fn has_v7_pg_tx(tx: &mut Transaction<'_, Postgres>) -> Result<bool, StorageError> {
    let applied: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = $1)")
            .bind(MIGRATION_V7_VERSION)
            .fetch_one(&mut **tx)
            .await?;
    Ok(applied)
}

async fn backfill_alert_entities_sqlite_tx(
    tx: &mut Transaction<'_, Sqlite>,
) -> Result<(), StorageError> {
    let mut last_rowid: i64 = 0;
    loop {
        let rows = sqlx::query(
            "SELECT rowid, id, tenant_id, entities_json
             FROM queue_items
             WHERE rowid > ?1
             ORDER BY rowid ASC
             LIMIT ?2",
        )
        .bind(last_rowid)
        .bind(BACKFILL_PAGE_SIZE)
        .fetch_all(&mut **tx)
        .await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            last_rowid = row.try_get::<i64, _>("rowid")?;
            let alert_id: String = row.try_get("id")?;
            let tenant_id = normalize_tenant_id(&row.try_get::<String, _>("tenant_id")?);
            let entities_json: String = row.try_get("entities_json")?;
            for (entity_value, entity_lower) in extract_normalized_alert_entities(&entities_json) {
                sqlx::query(
                    "INSERT OR IGNORE INTO alert_entities (alert_id, tenant_id, entity_value, entity_lower)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .bind(&alert_id)
                .bind(&tenant_id)
                .bind(&entity_value)
                .bind(&entity_lower)
                .execute(&mut **tx)
                .await?;
            }
        }
    }
    Ok(())
}

async fn backfill_alert_entities_pg_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<(), StorageError> {
    let mut last_id = String::new();
    loop {
        let rows = sqlx::query(
            "SELECT id, tenant_id, entities_json
             FROM queue_items
             WHERE id > $1
             ORDER BY id ASC
             LIMIT $2",
        )
        .bind(&last_id)
        .bind(BACKFILL_PAGE_SIZE)
        .fetch_all(&mut **tx)
        .await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let alert_id: String = row.try_get("id")?;
            let tenant_id = normalize_tenant_id(&row.try_get::<String, _>("tenant_id")?);
            let entities_json: String = row.try_get("entities_json")?;
            last_id.clone_from(&alert_id);
            for (entity_value, entity_lower) in extract_normalized_alert_entities(&entities_json) {
                sqlx::query(
                    "INSERT INTO alert_entities (alert_id, tenant_id, entity_value, entity_lower)
                     VALUES ($1, $2, $3, $4)
                     ON CONFLICT (alert_id, entity_lower) DO NOTHING",
                )
                .bind(&alert_id)
                .bind(&tenant_id)
                .bind(&entity_value)
                .bind(&entity_lower)
                .execute(&mut **tx)
                .await?;
            }
        }
    }
    Ok(())
}

/// Apply SQLite migration v7 DDL, idempotent backfills, and migration record inside
/// an existing write transaction.
pub(crate) async fn run_v7_sqlite_tx(tx: &mut Transaction<'_, Sqlite>) -> Result<(), StorageError> {
    sqlx::query(SCHEMA_MIGRATIONS_DDL)
        .execute(&mut **tx)
        .await?;
    if has_v7_sqlite_tx(tx).await? {
        return Ok(());
    }

    for &stmt in SQLITE_MIGRATION_V7_STATEMENTS {
        sqlx::query(stmt).execute(&mut **tx).await?;
    }
    backfill_alert_entities_sqlite_tx(tx).await?;
    sqlx::query("INSERT INTO queue_items_fts(queue_items_fts) VALUES('rebuild')")
        .execute(&mut **tx)
        .await?;

    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO schema_migrations (version, name, applied_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(version) DO NOTHING",
    )
    .bind(MIGRATION_V7_VERSION)
    .bind(MIGRATION_V7_NAME)
    .bind(&now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn run_v7_pg_tx(tx: &mut Transaction<'_, Postgres>) -> Result<(), StorageError> {
    sqlx::query(SCHEMA_MIGRATIONS_DDL)
        .execute(&mut **tx)
        .await?;
    if has_v7_pg_tx(tx).await? {
        return Ok(());
    }

    for &stmt in PG_MIGRATION_V7_STATEMENTS {
        sqlx::query(stmt).execute(&mut **tx).await?;
    }
    backfill_alert_entities_pg_tx(tx).await?;

    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO schema_migrations (version, name, applied_at)
         VALUES ($1, $2, $3)
         ON CONFLICT(version) DO NOTHING",
    )
    .bind(MIGRATION_V7_VERSION)
    .bind(MIGRATION_V7_NAME)
    .bind(&now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Apply migration v7 idempotently on SQLite or PostgreSQL.
///
/// Probes `is_applied` read-only first so already-migrated databases perform zero DDL
/// or write locks.
pub async fn run_migrations(pool: &DbPool) -> Result<(), StorageError> {
    if is_applied(pool).await? {
        return Ok(());
    }
    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = sq.begin_with("BEGIN IMMEDIATE").await?;
            run_v7_sqlite_tx(&mut tx).await?;
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            run_v7_pg_tx(&mut tx).await?;
            tx.commit().await?;
        }
    }
    Ok(())
}

/// Initialize a fresh SQLite database's base DDL statements plus migration v7 inside
/// a single `BEGIN IMMEDIATE` transaction.
///
/// Rolls back cleanly on any SQL error and never swallows duplicate-column errors.
pub async fn run_fresh_sqlite_bootstrap_in_tx(
    sq: &SqlitePool,
    statements: &[&str],
) -> Result<(), StorageError> {
    let mut tx = sq.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(SCHEMA_MIGRATIONS_DDL).execute(&mut *tx).await?;
    for &stmt in statements {
        // Callers supply trusted internal schema DDL slices (never user input).
        sqlx::query(sqlx::AssertSqlSafe(stmt))
            .execute(&mut *tx)
            .await?;
    }
    run_v7_sqlite_tx(&mut tx).await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
#[path = "migrations_perf_tests.rs"]
mod tests;
