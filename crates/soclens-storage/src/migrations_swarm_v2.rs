//! Idempotent dual-backend (SQLite & PostgreSQL) schema migrations for Swarm v2.

use crate::{DbPool, StorageError};
use sqlx::{Row, SqlitePool};
use std::collections::HashSet;

const REQUIRED_TABLES: &[&str] = &[
    "swarm_hypotheses",
    "swarm_tasks",
    "swarm_artifacts",
    "swarm_stream_log",
];

/// `(table, column, sqlite_ddl, postgres_ddl)` tuples for additive Swarm v2 columns.
const ALTER_COLUMNS: &[(&str, &str, &str, &str)] = &[
    (
        "swarm_missions",
        "phase_index",
        "ALTER TABLE swarm_missions ADD COLUMN phase_index BIGINT NOT NULL DEFAULT 0",
        "ALTER TABLE swarm_missions ADD COLUMN IF NOT EXISTS phase_index BIGINT NOT NULL DEFAULT 0",
    ),
    (
        "swarm_missions",
        "max_phases",
        "ALTER TABLE swarm_missions ADD COLUMN max_phases BIGINT NOT NULL DEFAULT 4",
        "ALTER TABLE swarm_missions ADD COLUMN IF NOT EXISTS max_phases BIGINT NOT NULL DEFAULT 4",
    ),
    (
        "swarm_missions",
        "budget_json",
        "ALTER TABLE swarm_missions ADD COLUMN budget_json TEXT NOT NULL DEFAULT '{}'",
        "ALTER TABLE swarm_missions ADD COLUMN IF NOT EXISTS budget_json TEXT NOT NULL DEFAULT '{}'",
    ),
    (
        "swarm_missions",
        "usage_json",
        "ALTER TABLE swarm_missions ADD COLUMN usage_json TEXT NOT NULL DEFAULT '{}'",
        "ALTER TABLE swarm_missions ADD COLUMN IF NOT EXISTS usage_json TEXT NOT NULL DEFAULT '{}'",
    ),
    (
        "swarm_missions",
        "seed_context_json",
        "ALTER TABLE swarm_missions ADD COLUMN seed_context_json TEXT NOT NULL DEFAULT '{}'",
        "ALTER TABLE swarm_missions ADD COLUMN IF NOT EXISTS seed_context_json TEXT NOT NULL DEFAULT '{}'",
    ),
    (
        "swarm_missions",
        "final_report_md",
        "ALTER TABLE swarm_missions ADD COLUMN final_report_md TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE swarm_missions ADD COLUMN IF NOT EXISTS final_report_md TEXT NOT NULL DEFAULT ''",
    ),
    (
        "swarm_missions",
        "last_seq_id",
        "ALTER TABLE swarm_missions ADD COLUMN last_seq_id BIGINT NOT NULL DEFAULT 0",
        "ALTER TABLE swarm_missions ADD COLUMN IF NOT EXISTS last_seq_id BIGINT NOT NULL DEFAULT 0",
    ),
    (
        "swarm_workers",
        "task_id",
        "ALTER TABLE swarm_workers ADD COLUMN task_id TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE swarm_workers ADD COLUMN IF NOT EXISTS task_id TEXT NOT NULL DEFAULT ''",
    ),
    (
        "swarm_workers",
        "phase_index",
        "ALTER TABLE swarm_workers ADD COLUMN phase_index BIGINT NOT NULL DEFAULT 1",
        "ALTER TABLE swarm_workers ADD COLUMN IF NOT EXISTS phase_index BIGINT NOT NULL DEFAULT 1",
    ),
    (
        "swarm_workers",
        "provider",
        "ALTER TABLE swarm_workers ADD COLUMN provider TEXT",
        "ALTER TABLE swarm_workers ADD COLUMN IF NOT EXISTS provider TEXT",
    ),
    (
        "swarm_workers",
        "thinking_text",
        "ALTER TABLE swarm_workers ADD COLUMN thinking_text TEXT",
        "ALTER TABLE swarm_workers ADD COLUMN IF NOT EXISTS thinking_text TEXT",
    ),
    (
        "swarm_workers",
        "latency_ms",
        "ALTER TABLE swarm_workers ADD COLUMN latency_ms BIGINT",
        "ALTER TABLE swarm_workers ADD COLUMN IF NOT EXISTS latency_ms BIGINT",
    ),
    (
        "swarm_workers",
        "bisection_window",
        "ALTER TABLE swarm_workers ADD COLUMN bisection_window TEXT",
        "ALTER TABLE swarm_workers ADD COLUMN IF NOT EXISTS bisection_window TEXT",
    ),
    (
        "swarm_workers",
        "tool_traces_json",
        "ALTER TABLE swarm_workers ADD COLUMN tool_traces_json TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE swarm_workers ADD COLUMN IF NOT EXISTS tool_traces_json TEXT NOT NULL DEFAULT '[]'",
    ),
    (
        "swarm_workers",
        "checkpoint_messages_json",
        "ALTER TABLE swarm_workers ADD COLUMN checkpoint_messages_json TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE swarm_workers ADD COLUMN IF NOT EXISTS checkpoint_messages_json TEXT NOT NULL DEFAULT '[]'",
    ),
    (
        "swarm_schedules",
        "leased_by",
        "ALTER TABLE swarm_schedules ADD COLUMN leased_by TEXT",
        "ALTER TABLE swarm_schedules ADD COLUMN IF NOT EXISTS leased_by TEXT",
    ),
    (
        "swarm_schedules",
        "lease_until",
        "ALTER TABLE swarm_schedules ADD COLUMN lease_until TEXT",
        "ALTER TABLE swarm_schedules ADD COLUMN IF NOT EXISTS lease_until TEXT",
    ),
    (
        "swarm_schedules",
        "expires_at",
        "ALTER TABLE swarm_schedules ADD COLUMN expires_at TEXT",
        "ALTER TABLE swarm_schedules ADD COLUMN IF NOT EXISTS expires_at TEXT",
    ),
];

const TABLE_AND_INDEX_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS swarm_hypotheses (
        id TEXT PRIMARY KEY,
        mission_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL DEFAULT 'global',
        statement TEXT NOT NULL,
        kind TEXT NOT NULL,
        status TEXT NOT NULL,
        confidence DOUBLE PRECISION NOT NULL DEFAULT 0.5,
        supporting_evidence_ids_json TEXT NOT NULL DEFAULT '[]',
        refuting_evidence_ids_json TEXT NOT NULL DEFAULT '[]',
        verifier_note TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS swarm_tasks (
        id TEXT PRIMARY KEY,
        mission_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL DEFAULT 'global',
        phase_index BIGINT NOT NULL,
        role TEXT NOT NULL,
        worker_name TEXT NOT NULL,
        title TEXT NOT NULL,
        instruction TEXT NOT NULL,
        target_entities_json TEXT NOT NULL DEFAULT '[]',
        depends_on_json TEXT NOT NULL DEFAULT '[]',
        status TEXT NOT NULL,
        assigned_worker_id TEXT,
        result_summary TEXT NOT NULL DEFAULT '',
        retry_count BIGINT NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS swarm_artifacts (
        id TEXT PRIMARY KEY,
        mission_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL DEFAULT 'global',
        worker_id TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        summary TEXT NOT NULL,
        redacted_payload TEXT NOT NULL,
        byte_len BIGINT NOT NULL,
        entities_json TEXT NOT NULL DEFAULT '[]',
        bisection_window TEXT,
        created_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS swarm_stream_log (
        mission_id TEXT NOT NULL,
        seq_id BIGINT NOT NULL,
        workspace_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL DEFAULT 'global',
        event_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (mission_id, seq_id)
    )",
    "CREATE INDEX IF NOT EXISTS idx_swarm_hypotheses_mission_scope ON swarm_hypotheses (mission_id, workspace_id, tenant_id)",
    "CREATE INDEX IF NOT EXISTS idx_swarm_tasks_mission_scope_phase ON swarm_tasks (mission_id, workspace_id, tenant_id, phase_index, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_swarm_artifacts_mission_scope ON swarm_artifacts (mission_id, workspace_id, tenant_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_swarm_stream_log_scope_seq ON swarm_stream_log (mission_id, workspace_id, tenant_id, seq_id)",
    "CREATE INDEX IF NOT EXISTS idx_swarm_schedules_due ON swarm_schedules (enabled, next_run_at, lease_until)",
];

async fn sqlite_table_columns(
    sq: &SqlitePool,
    table: &str,
) -> Result<HashSet<String>, StorageError> {
    let pragma = match table {
        "swarm_missions" => "PRAGMA table_info(swarm_missions)",
        "swarm_workers" => "PRAGMA table_info(swarm_workers)",
        "swarm_schedules" => "PRAGMA table_info(swarm_schedules)",
        _ => return Ok(HashSet::new()),
    };
    let rows = sqlx::query(pragma).fetch_all(sq).await?;
    let mut cols = HashSet::with_capacity(rows.len());
    for row in rows {
        cols.insert(row.try_get::<String, _>("name")?);
    }
    Ok(cols)
}

async fn sqlite_all_target_columns(
    sq: &SqlitePool,
) -> Result<HashSet<(String, String)>, StorageError> {
    let mut existing = HashSet::new();
    for table in ["swarm_missions", "swarm_workers", "swarm_schedules"] {
        for col in sqlite_table_columns(sq, table).await? {
            existing.insert((table.to_string(), col));
        }
    }
    Ok(existing)
}

/// Read-only probe returning `true` when every Swarm v2 table and additive column is present.
///
/// Safe under SQLite `PRAGMA query_only = ON` and least-privilege PostgreSQL analyst roles.
pub async fn is_applied(pool: &DbPool) -> Result<bool, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let table_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('swarm_hypotheses', 'swarm_tasks', 'swarm_artifacts', 'swarm_stream_log')",
            )
            .fetch_one(sq)
            .await?;
            if table_count != i64::try_from(REQUIRED_TABLES.len()).unwrap_or(0) {
                return Ok(false);
            }
            let existing = sqlite_all_target_columns(sq).await?;
            Ok(ALTER_COLUMNS
                .iter()
                .all(|(t, c, _, _)| existing.contains(&((*t).to_string(), (*c).to_string()))))
        }
        DbPool::Postgres(pg) => {
            let table_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name IN ('swarm_hypotheses', 'swarm_tasks', 'swarm_artifacts', 'swarm_stream_log')",
            )
            .fetch_one(pg)
            .await?;
            if table_count != i64::try_from(REQUIRED_TABLES.len()).unwrap_or(0) {
                return Ok(false);
            }
            let rows = sqlx::query(
                "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name IN ('swarm_missions', 'swarm_workers', 'swarm_schedules')",
            )
            .fetch_all(pg)
            .await?;
            let mut existing = HashSet::with_capacity(rows.len());
            for row in rows {
                let t: String = row.try_get("table_name")?;
                let c: String = row.try_get("column_name")?;
                existing.insert((t, c));
            }
            Ok(ALTER_COLUMNS
                .iter()
                .all(|(t, c, _, _)| existing.contains(&((*t).to_string(), (*c).to_string()))))
        }
    }
}

/// Apply all additive Swarm v2 columns, tables, and indexes idempotently.
pub async fn run_migrations(pool: &DbPool) -> Result<(), StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let existing = sqlite_all_target_columns(sq).await?;
            for &(table, col, sqlite_sql, _) in ALTER_COLUMNS {
                if existing.contains(&(table.to_string(), col.to_string())) {
                    continue;
                }
                if let Err(err) = sqlx::query(sqlite_sql).execute(sq).await {
                    if !err.to_string().to_lowercase().contains("duplicate column") {
                        return Err(StorageError::Sqlx(err));
                    }
                }
            }
        }
        DbPool::Postgres(pg) => {
            for &(_, _, _, pg_sql) in ALTER_COLUMNS {
                sqlx::query(pg_sql).execute(pg).await?;
            }
        }
    }

    for &stmt in TABLE_AND_INDEX_DDL {
        crate::exec_sql(pool, stmt).await?;
    }
    Ok(())
}
