use crate::{DbPool, StorageError};
use chrono::{DateTime, Utc};
use soclens_core::LiveChatState;
use sqlx::Row;

pub async fn upsert_live_chat_state(
    pool: &DbPool,
    state: &LiveChatState,
) -> Result<(), StorageError> {
    let thinking_json = serde_json::to_string(&state.thinking)?;
    let tool_json = serde_json::to_string(&state.tool_events)?;
    let updated = state.updated_at.to_rfc3339();

    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO chat_live_states (scope_type, scope_id, sub_id, kind, status, analyst, question, thinking_json, content, tool_events_json, run_id, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(scope_type, scope_id, sub_id, analyst, kind)
                 DO UPDATE SET status=excluded.status, question=excluded.question, thinking_json=excluded.thinking_json, content=excluded.content, tool_events_json=excluded.tool_events_json, run_id=excluded.run_id, updated_at=excluded.updated_at",
            )
            .bind(&state.scope_type)
            .bind(&state.scope_id)
            .bind(&state.sub_id)
            .bind(&state.kind)
            .bind(&state.status)
            .bind(&state.analyst)
            .bind(&state.question)
            .bind(&thinking_json)
            .bind(&state.content)
            .bind(&tool_json)
            .bind(&state.run_id)
            .bind(&updated)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO chat_live_states (scope_type, scope_id, sub_id, kind, status, analyst, question, thinking_json, content, tool_events_json, run_id, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                 ON CONFLICT(scope_type, scope_id, sub_id, analyst, kind)
                 DO UPDATE SET status=EXCLUDED.status, question=EXCLUDED.question, thinking_json=EXCLUDED.thinking_json, content=EXCLUDED.content, tool_events_json=EXCLUDED.tool_events_json, run_id=EXCLUDED.run_id, updated_at=EXCLUDED.updated_at",
            )
            .bind(&state.scope_type)
            .bind(&state.scope_id)
            .bind(&state.sub_id)
            .bind(&state.kind)
            .bind(&state.status)
            .bind(&state.analyst)
            .bind(&state.question)
            .bind(&thinking_json)
            .bind(&state.content)
            .bind(&tool_json)
            .bind(&state.run_id)
            .bind(&updated)
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}

pub async fn clear_live_chat_state(
    pool: &DbPool,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
    analyst: &str,
    kind: &str,
) -> Result<(), StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "DELETE FROM chat_live_states WHERE scope_type = ?1 AND scope_id = ?2 AND sub_id = ?3 AND analyst = ?4 AND kind = ?5",
            )
            .bind(scope_type)
            .bind(scope_id)
            .bind(sub_id)
            .bind(analyst)
            .bind(kind)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "DELETE FROM chat_live_states WHERE scope_type = $1 AND scope_id = $2 AND sub_id = $3 AND analyst = $4 AND kind = $5",
            )
            .bind(scope_type)
            .bind(scope_id)
            .bind(sub_id)
            .bind(analyst)
            .bind(kind)
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}

fn map_live_row<R: Row>(r: &R) -> Result<LiveChatState, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let t_s: String = r.try_get("thinking_json")?;
    let te_s: String = r.try_get("tool_events_json")?;
    let upd_s: String = r.try_get("updated_at")?;
    let run_id: Option<String> = r.try_get("run_id").unwrap_or(None);
    Ok(LiveChatState {
        scope_type: r.try_get("scope_type")?,
        scope_id: r.try_get("scope_id")?,
        sub_id: r.try_get("sub_id")?,
        kind: r.try_get("kind")?,
        status: r.try_get("status")?,
        analyst: r.try_get("analyst")?,
        question: r.try_get("question")?,
        thinking: serde_json::from_str(&t_s).unwrap_or_default(),
        content: r.try_get("content")?,
        tool_events: serde_json::from_str(&te_s).unwrap_or_default(),
        run_id,
        updated_at: DateTime::parse_from_rfc3339(&upd_s)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now()),
    })
}

pub async fn list_live_chat_states(
    pool: &DbPool,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
) -> Result<Vec<LiveChatState>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query(
                "SELECT scope_type, scope_id, sub_id, kind, status, analyst, question, thinking_json, content, tool_events_json, run_id, updated_at
                 FROM chat_live_states WHERE scope_type = ?1 AND scope_id = ?2 AND sub_id = ?3",
            )
            .bind(scope_type)
            .bind(scope_id)
            .bind(sub_id)
            .fetch_all(sq)
            .await?;
            rows.iter().map(map_live_row).collect()
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query(
                "SELECT scope_type, scope_id, sub_id, kind, status, analyst, question, thinking_json, content, tool_events_json, run_id, updated_at
                 FROM chat_live_states WHERE scope_type = $1 AND scope_id = $2 AND sub_id = $3",
            )
            .bind(scope_type)
            .bind(scope_id)
            .bind(sub_id)
            .fetch_all(pg)
            .await?;
            rows.iter().map(map_live_row).collect()
        }
    }
}
