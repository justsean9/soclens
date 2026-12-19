//! PostgreSQL roundtrip-collapsing queries, origin-tagged swarm `pg_notify`
//! envelopes, and local SQLite live-chat tick throttling helpers.

use crate::admin_settings_repo::{normalize_profile, AdminControlledSettingRow};
use crate::swarm_repo::{fmt_dt, redact_json_value};
use crate::{pg_pubsub, DbPool, StorageError, WorkspaceSyncEvent};
use chrono::Utc;
use soclens_core::SwarmStreamEvent;
use sqlx::{PgPool, Row};

const MISSION_SCOPE_NOT_FOUND_ERR: &str =
    "Swarm mission not found in the requested workspace and tenant scope.";

/// Single-RTT PostgreSQL query loading both `'default'` baseline and active profile rows
/// from `public.admin_controlled_settings`, ordering `'default'` before the active profile.
pub const FETCH_EFFECTIVE_ADMIN_ROWS_PG_SQL: &str = "\
SELECT profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at
FROM public.admin_controlled_settings
WHERE profile_name IN ('default', $1)
ORDER BY CASE WHEN profile_name = 'default' THEN 0 ELSE 1 END ASC, category ASC, setting_key ASC";

/// Single-RTT writable-CTE SQL atomically incrementing `swarm_missions.last_seq_id`,
/// inserting the redacted event into `swarm_stream_log`, and emitting an origin-tagged
/// `pg_notify('soclens_events', ...)` payload strictly from the inserted row.
///
/// Bind parameters:
/// - `$1`: `mission_id` (`TEXT`)
/// - `$2`: `workspace_id` (`TEXT`)
/// - `$3`: `tenant_id` (`TEXT`)
/// - `$4`: RFC 3339 UTC timestamp (`TEXT`, used for `updated_at`, `created_at`, and notify `timestamp`)
/// - `$5`: redacted `SwarmStreamEvent` JSON (`TEXT`)
/// - `$6`: `origin_id` (`TEXT`, local instance ID for self-echo suppression)
pub const APPEND_SEQUENCED_EVENT_PG_CTE_SQL: &str = "\
WITH updated_mission AS (
    UPDATE swarm_missions
    SET last_seq_id = GREATEST(
            last_seq_id,
            COALESCE((SELECT MAX(seq_id) FROM swarm_stream_log WHERE mission_id = $1), 0)
        ) + 1,
        updated_at = $4
    WHERE id = $1 AND workspace_id = $2 AND tenant_id = $3
    RETURNING id, workspace_id, tenant_id, last_seq_id
),
inserted_log AS (
    INSERT INTO swarm_stream_log (mission_id, seq_id, workspace_id, tenant_id, event_json, created_at)
    SELECT id, last_seq_id, workspace_id, tenant_id, $5, $4
    FROM updated_mission
    RETURNING mission_id, seq_id
)
SELECT inserted_log.seq_id,
       pg_notify(
           'soclens_events',
           json_build_object(
               'origin_id', $6::text,
               'event', json_build_object(
                   'event_type', 'swarm_stream_event',
                   'scope_type', 'swarm_mission',
                   'scope_id', inserted_log.mission_id,
                   'sub_id', inserted_log.seq_id::text,
                   'timestamp', $4::text
               )
           )::text
       )
FROM inserted_log";

/// Reason for attempting to persist a `chat_live_states` snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveChatFlushReason {
    Start,
    ToolEvent,
    Final,
    PeriodicTick,
}

fn require_non_empty(value: &str, field: &str) -> Result<(), StorageError> {
    if value.trim().is_empty() {
        return Err(StorageError::Validation(format!(
            "{field} must not be empty."
        )));
    }
    Ok(())
}

/// Returns `true` only when `err` is PostgreSQL SQLSTATE `42P01` (`undefined_table`).
pub fn is_pg_undefined_table_error(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("42P01")
    )
}

/// Treats only SQLSTATE `42P01` (`undefined_table`) as an empty row set and
/// propagates every other database, permission (`42501`), auth, TLS, or I/O error fail-closed.
pub fn classify_pg_admin_fetch_result<T>(
    res: Result<Vec<T>, sqlx::Error>,
) -> Result<Vec<T>, StorageError> {
    match res {
        Ok(rows) => Ok(rows),
        Err(err) if is_pg_undefined_table_error(&err) => Ok(Vec::new()),
        Err(err) => Err(StorageError::Sqlx(err)),
    }
}

/// Fetch `'default'` baseline and `active_profile` rows from
/// `public.admin_controlled_settings` in a single PostgreSQL roundtrip.
pub async fn fetch_effective_raw_admin_rows_pg(
    pg: &PgPool,
    active_profile: &str,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    let prof = normalize_profile(Some(active_profile));
    let rows = classify_pg_admin_fetch_result(
        sqlx::query(FETCH_EFFECTIVE_ADMIN_ROWS_PG_SQL)
            .bind(&prof)
            .fetch_all(pg)
            .await,
    )?;
    rows.iter()
        .map(|r| {
            Ok(AdminControlledSettingRow {
                profile_name: r.try_get("profile_name")?,
                key: r.try_get("setting_key")?,
                category: r.try_get("category")?,
                value_text: r.try_get("value_text")?,
                is_sensitive: r.try_get("is_sensitive")?,
                locked_for_analysts: r.try_get("locked_for_analysts")?,
                updated_by: r.try_get("updated_by")?,
                updated_at: r.try_get("updated_at")?,
            })
        })
        .collect()
}

/// Map the optional `seq_id` returned by `APPEND_SEQUENCED_EVENT_PG_CTE_SQL` into
/// `StorageError::NotFound` when the mission is missing or outside tenant/workspace scope.
pub fn map_cte_seq_result(row: Option<i64>, mission_id: &str) -> Result<i64, StorageError> {
    let _ = mission_id;
    row.ok_or_else(|| StorageError::NotFound(MISSION_SCOPE_NOT_FOUND_ERR.into()))
}

/// Encode a `WorkspaceSyncEvent` into the origin-tagged envelope consumed by
/// `pg_pubsub::decode_remote_event`.
pub fn encode_origin_pg_notify(
    origin_id: &str,
    event: WorkspaceSyncEvent,
) -> Result<String, StorageError> {
    require_non_empty(origin_id, "origin_id")?;
    Ok(pg_pubsub::encode_sync_envelope(origin_id, event)?)
}

/// Atomically assign the next sequence ID, append a redacted `SwarmStreamEvent`
/// into `swarm_stream_log`, and emit an origin-tagged `pg_notify` in one roundtrip.
pub async fn append_sequenced_event_pg_cte(
    pg: &PgPool,
    origin_id: &str,
    mission_id: &str,
    workspace_id: &str,
    tenant_id: &str,
    event: &SwarmStreamEvent,
) -> Result<i64, StorageError> {
    require_non_empty(origin_id, "origin_id")?;
    require_non_empty(mission_id, "mission_id")?;
    require_non_empty(workspace_id, "workspace_id")?;
    require_non_empty(tenant_id, "tenant_id")?;

    let redacted_val = redact_json_value(&serde_json::to_value(event)?);
    let event_json = serde_json::to_string(&redacted_val)?;
    let now_s = fmt_dt(Utc::now());

    let row = sqlx::query(APPEND_SEQUENCED_EVENT_PG_CTE_SQL)
        .bind(mission_id)
        .bind(workspace_id)
        .bind(tenant_id)
        .bind(&now_s)
        .bind(&event_json)
        .bind(origin_id)
        .fetch_optional(pg)
        .await?;

    let seq_id = match row {
        Some(r) => Some(r.try_get::<i64, _>("seq_id")?),
        None => None,
    };
    map_cte_seq_result(seq_id, mission_id)
}

/// Decide whether a `chat_live_states` upsert should be written to disk.
///
/// Local `DbPool::Sqlite` skips periodic mid-stream ticks (persisting forced
/// `Start`, `ToolEvent`, and `Final` flushes only), while shared `DbPool::Postgres`
/// preserves periodic flushes so other analysts see live progress.
pub fn should_persist_live_chat_tick(pool: &DbPool, reason: LiveChatFlushReason) -> bool {
    match reason {
        LiveChatFlushReason::Start
        | LiveChatFlushReason::ToolEvent
        | LiveChatFlushReason::Final => true,
        LiveChatFlushReason::PeriodicTick => matches!(pool, DbPool::Postgres(_)),
    }
}

#[cfg(test)]
#[path = "pg_fast_tests.rs"]
mod tests;
