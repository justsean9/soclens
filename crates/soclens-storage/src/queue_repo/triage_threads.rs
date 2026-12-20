use crate::{channels_repo, DbPool, StorageError};
use chrono::{DateTime, Utc};
use soclens_core::{AlertTriageThread, ChatToolConfig};
use sqlx::Row;
use std::collections::HashMap;

pub async fn ensure_default_triage_thread(
    pool: &DbPool,
    alert_id: &str,
    analyst: &str,
) -> Result<Vec<AlertTriageThread>, StorageError> {
    let existing = list_triage_threads(pool, alert_id).await?;
    if !existing.is_empty() {
        return Ok(existing);
    }
    let thread = AlertTriageThread {
        id: format!("thr_{alert_id}_primary"),
        alert_id: alert_id.to_string(),
        title: "Primary Triage".into(),
        created_by: analyst.to_string(),
        created_at: Utc::now(),
        auto_named: false,
        title_locked: true,
        tool_config: ChatToolConfig::default(),
    };
    let created = thread.created_at.to_rfc3339();
    let auto_named_i = i32::from(thread.auto_named);
    let title_locked_i = i32::from(thread.title_locked);
    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = crate::perf::pool_config::begin_immediate_sqlite(sq).await?;
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM alert_triage_threads WHERE alert_id = ?1")
                    .bind(alert_id)
                    .fetch_one(&mut *tx)
                    .await?;
            if count == 0 {
                sqlx::query("INSERT INTO alert_triage_threads (id, alert_id, title, created_by, created_at, auto_named, title_locked) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT(id) DO NOTHING")
                    .bind(&thread.id)
                    .bind(&thread.alert_id)
                    .bind(&thread.title)
                    .bind(&thread.created_by)
                    .bind(&created)
                    .bind(auto_named_i)
                    .bind(title_locked_i)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM alert_triage_threads WHERE alert_id = $1")
                    .bind(alert_id)
                    .fetch_one(&mut *tx)
                    .await?;
            if count == 0 {
                sqlx::query("INSERT INTO alert_triage_threads (id, alert_id, title, created_by, created_at, auto_named, title_locked) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT(id) DO NOTHING")
                    .bind(&thread.id)
                    .bind(&thread.alert_id)
                    .bind(&thread.title)
                    .bind(&thread.created_by)
                    .bind(&created)
                    .bind(auto_named_i)
                    .bind(title_locked_i)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
        }
    }
    list_triage_threads(pool, alert_id).await
}

pub async fn create_triage_thread(
    pool: &DbPool,
    thread: &AlertTriageThread,
) -> Result<(), StorageError> {
    let created = thread.created_at.to_rfc3339();
    let auto_named_i = i32::from(thread.auto_named);
    let title_locked_i = i32::from(thread.title_locked);
    let has_custom_cfg = thread.tool_config != ChatToolConfig::default();
    let cfg_json = if has_custom_cfg {
        Some(serde_json::to_string(&thread.tool_config)?)
    } else {
        None
    };
    let now_s = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = crate::perf::pool_config::begin_immediate_sqlite(sq).await?;
            sqlx::query("INSERT INTO alert_triage_threads (id, alert_id, title, created_by, created_at, auto_named, title_locked) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")
                .bind(&thread.id)
                .bind(&thread.alert_id)
                .bind(&thread.title)
                .bind(&thread.created_by)
                .bind(&created)
                .bind(auto_named_i)
                .bind(title_locked_i)
                .execute(&mut *tx)
                .await?;
            if let Some(ref cfg) = cfg_json {
                sqlx::query(
                    "INSERT INTO chat_tool_configs (scope_type, scope_id, sub_id, config_json, updated_by, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(scope_type, scope_id, sub_id) DO UPDATE SET config_json=excluded.config_json, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
                )
                .bind("queue")
                .bind(&thread.alert_id)
                .bind(&thread.id)
                .bind(cfg)
                .bind(&thread.created_by)
                .bind(&now_s)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            sqlx::query("INSERT INTO alert_triage_threads (id, alert_id, title, created_by, created_at, auto_named, title_locked) VALUES ($1, $2, $3, $4, $5, $6, $7)")
                .bind(&thread.id)
                .bind(&thread.alert_id)
                .bind(&thread.title)
                .bind(&thread.created_by)
                .bind(&created)
                .bind(auto_named_i)
                .bind(title_locked_i)
                .execute(&mut *tx)
                .await?;
            if let Some(ref cfg) = cfg_json {
                sqlx::query(
                    "INSERT INTO chat_tool_configs (scope_type, scope_id, sub_id, config_json, updated_by, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6)
                     ON CONFLICT(scope_type, scope_id, sub_id) DO UPDATE SET config_json=EXCLUDED.config_json, updated_by=EXCLUDED.updated_by, updated_at=EXCLUDED.updated_at",
                )
                .bind("queue")
                .bind(&thread.alert_id)
                .bind(&thread.id)
                .bind(cfg)
                .bind(&thread.created_by)
                .bind(&now_s)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
        }
    }
    Ok(())
}

fn map_thread_row<R: Row>(r: &R) -> Result<AlertTriageThread, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let created_s: String = r.try_get("created_at")?;
    let auto_named_i: i32 = r.try_get("auto_named")?;
    let title_locked_i: i32 = r.try_get("title_locked")?;
    Ok(AlertTriageThread {
        id: r.try_get("id")?,
        alert_id: r.try_get("alert_id")?,
        title: r.try_get("title")?,
        created_by: r.try_get("created_by")?,
        created_at: DateTime::parse_from_rfc3339(&created_s)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now()),
        auto_named: auto_named_i != 0,
        title_locked: title_locked_i != 0,
        tool_config: ChatToolConfig::default(),
    })
}

pub async fn get_triage_thread(
    pool: &DbPool,
    thread_id: &str,
) -> Result<Option<AlertTriageThread>, StorageError> {
    let mut thread = match pool {
        DbPool::Sqlite(sq) => {
            let row = sqlx::query("SELECT id, alert_id, title, created_by, created_at, auto_named, title_locked FROM alert_triage_threads WHERE id = ?1")
                .bind(thread_id)
                .fetch_optional(sq)
                .await?;
            row.as_ref().map(map_thread_row).transpose()?
        }
        DbPool::Postgres(pg) => {
            let row = sqlx::query("SELECT id, alert_id, title, created_by, created_at, auto_named, title_locked FROM alert_triage_threads WHERE id = $1")
                .bind(thread_id)
                .fetch_optional(pg)
                .await?;
            row.as_ref().map(map_thread_row).transpose()?
        }
    };
    if let Some(ref mut t) = thread {
        t.tool_config =
            channels_repo::get_chat_tool_config(pool, "queue", &t.alert_id, &t.id).await?;
    }
    Ok(thread)
}

pub async fn list_triage_threads(
    pool: &DbPool,
    alert_id: &str,
) -> Result<Vec<AlertTriageThread>, StorageError> {
    let mut threads: Vec<AlertTriageThread> = match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query("SELECT id, alert_id, title, created_by, created_at, auto_named, title_locked FROM alert_triage_threads WHERE alert_id = ?1 ORDER BY created_at ASC")
                .bind(alert_id)
                .fetch_all(sq)
                .await?;
            rows.iter()
                .map(map_thread_row)
                .collect::<Result<Vec<_>, _>>()?
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query("SELECT id, alert_id, title, created_by, created_at, auto_named, title_locked FROM alert_triage_threads WHERE alert_id = $1 ORDER BY created_at ASC")
                .bind(alert_id)
                .fetch_all(pg)
                .await?;
            rows.iter()
                .map(map_thread_row)
                .collect::<Result<Vec<_>, _>>()?
        }
    };
    if threads.is_empty() {
        return Ok(threads);
    }

    let mut tools_map: HashMap<String, ChatToolConfig> = HashMap::new();
    match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query(
                "SELECT sub_id, config_json FROM chat_tool_configs WHERE scope_type = 'queue' AND scope_id = ?1",
            )
            .bind(alert_id)
            .fetch_all(sq)
            .await?;
            for r in rows {
                let sid: String = r.try_get("sub_id")?;
                let raw: String = r.try_get("config_json")?;
                if let Ok(cfg) = serde_json::from_str::<ChatToolConfig>(&raw) {
                    tools_map.insert(sid, cfg);
                }
            }
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query(
                "SELECT sub_id, config_json FROM chat_tool_configs WHERE scope_type = 'queue' AND scope_id = $1",
            )
            .bind(alert_id)
            .fetch_all(pg)
            .await?;
            for r in rows {
                let sid: String = r.try_get("sub_id")?;
                let raw: String = r.try_get("config_json")?;
                if let Ok(cfg) = serde_json::from_str::<ChatToolConfig>(&raw) {
                    tools_map.insert(sid, cfg);
                }
            }
        }
    }
    for t in &mut threads {
        if let Some(cfg) = tools_map.remove(&t.id) {
            t.tool_config = cfg;
        }
    }
    Ok(threads)
}

pub async fn rename_triage_thread(
    pool: &DbPool,
    thread_id: &str,
    title: &str,
) -> Result<AlertTriageThread, StorageError> {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return Err(StorageError::Validation(
            "Triage thread title cannot be empty.".into(),
        ));
    }
    let affected = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "UPDATE alert_triage_threads SET title = ?1, auto_named = 0, title_locked = 1 WHERE id = ?2",
        )
        .bind(trimmed)
        .bind(thread_id)
        .execute(sq)
        .await?
        .rows_affected(),
        DbPool::Postgres(pg) => sqlx::query(
            "UPDATE alert_triage_threads SET title = $1, auto_named = 0, title_locked = 1 WHERE id = $2",
        )
        .bind(trimmed)
        .bind(thread_id)
        .execute(pg)
        .await?
        .rows_affected(),
    };
    if affected == 0 {
        return Err(StorageError::NotFound(format!(
            "Triage thread `{thread_id}` not found."
        )));
    }
    get_triage_thread(pool, thread_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Triage thread `{thread_id}` not found.")))
}

pub async fn auto_update_triage_thread_name(
    pool: &DbPool,
    thread_id: &str,
    title: &str,
) -> Result<bool, StorageError> {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let affected = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "UPDATE alert_triage_threads SET title = ?1, auto_named = 1 WHERE id = ?2 AND auto_named = 0 AND title_locked = 0",
        )
        .bind(trimmed)
        .bind(thread_id)
        .execute(sq)
        .await?
        .rows_affected(),
        DbPool::Postgres(pg) => sqlx::query(
            "UPDATE alert_triage_threads SET title = $1, auto_named = 1 WHERE id = $2 AND auto_named = 0 AND title_locked = 0",
        )
        .bind(trimmed)
        .bind(thread_id)
        .execute(pg)
        .await?
        .rows_affected(),
    };
    Ok(affected > 0)
}

pub async fn force_auto_update_triage_thread_name(
    pool: &DbPool,
    thread_id: &str,
    title: &str,
) -> Result<bool, StorageError> {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let affected = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "UPDATE alert_triage_threads SET title = ?1, auto_named = 1, title_locked = 0 WHERE id = ?2",
        )
        .bind(trimmed)
        .bind(thread_id)
        .execute(sq)
        .await?
        .rows_affected(),
        DbPool::Postgres(pg) => sqlx::query(
            "UPDATE alert_triage_threads SET title = $1, auto_named = 1, title_locked = 0 WHERE id = $2",
        )
        .bind(trimmed)
        .bind(thread_id)
        .execute(pg)
        .await?
        .rows_affected(),
    };
    Ok(affected > 0)
}

pub async fn delete_triage_thread(
    pool: &DbPool,
    thread_id: &str,
) -> Result<AlertTriageThread, StorageError> {
    let thread = get_triage_thread(pool, thread_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Triage thread `{thread_id}` not found.")))?;
    if thread.id.ends_with("_primary") {
        return Err(StorageError::Validation(
            "The primary triage thread cannot be deleted.".into(),
        ));
    }
    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = crate::perf::pool_config::begin_immediate_sqlite(sq).await?;
            for sql in [
                "DELETE FROM chat_messages WHERE scope_type = 'queue' AND scope_id = ?1 AND sub_id = ?2",
                "DELETE FROM chat_live_states WHERE scope_type = 'queue' AND scope_id = ?1 AND sub_id = ?2",
                "DELETE FROM chat_tool_configs WHERE scope_type = 'queue' AND scope_id = ?1 AND sub_id = ?2",
                "DELETE FROM chat_context_checkpoints WHERE scope_type = 'queue' AND scope_id = ?1 AND sub_id = ?2",
            ] {
                sqlx::query(sql)
                    .bind(&thread.alert_id)
                    .bind(&thread.id)
                    .execute(&mut *tx)
                    .await?;
            }
            sqlx::query("DELETE FROM alert_triage_threads WHERE id = ?1")
                .bind(&thread.id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            for sql in [
                "DELETE FROM chat_messages WHERE scope_type = 'queue' AND scope_id = $1 AND sub_id = $2",
                "DELETE FROM chat_live_states WHERE scope_type = 'queue' AND scope_id = $1 AND sub_id = $2",
                "DELETE FROM chat_tool_configs WHERE scope_type = 'queue' AND scope_id = $1 AND sub_id = $2",
                "DELETE FROM chat_context_checkpoints WHERE scope_type = 'queue' AND scope_id = $1 AND sub_id = $2",
            ] {
                sqlx::query(sql)
                    .bind(&thread.alert_id)
                    .bind(&thread.id)
                    .execute(&mut *tx)
                    .await?;
            }
            sqlx::query("DELETE FROM alert_triage_threads WHERE id = $1")
                .bind(&thread.id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }
    }
    Ok(thread)
}
