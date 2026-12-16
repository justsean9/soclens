use crate::{DbPool, StorageError};
use chrono::{DateTime, Utc};
use soclens_core::redaction::redact_secrets;
use soclens_core::ForensicAuditLog;
use sqlx::Row;

pub async fn append_audit_log(pool: &DbPool, log: &ForensicAuditLog) -> Result<(), StorageError> {
    let safe_actor = redact_secrets(&log.actor);
    let safe_target = redact_secrets(&log.target);
    let safe_detail = redact_secrets(&log.detail);
    let created = log.created_at.to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO forensic_audit_logs (id, actor, action, target, status, detail, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT(id) DO NOTHING",
            )
            .bind(&log.id)
            .bind(&safe_actor)
            .bind(&log.action)
            .bind(&safe_target)
            .bind(&log.status)
            .bind(&safe_detail)
            .bind(&created)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO forensic_audit_logs (id, actor, action, target, status, detail, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT(id) DO NOTHING",
            )
            .bind(&log.id)
            .bind(&safe_actor)
            .bind(&log.action)
            .bind(&safe_target)
            .bind(&log.status)
            .bind(&safe_detail)
            .bind(&created)
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}

fn map_audit_row<R: Row>(r: &R) -> Result<ForensicAuditLog, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let created_s: String = r.try_get("created_at")?;
    Ok(ForensicAuditLog {
        id: r.try_get("id")?,
        actor: r.try_get("actor")?,
        action: r.try_get("action")?,
        target: r.try_get("target")?,
        status: r.try_get("status")?,
        detail: r.try_get("detail")?,
        created_at: DateTime::parse_from_rfc3339(&created_s)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now()),
    })
}

pub async fn list_audit_logs(
    pool: &DbPool,
    limit: i64,
) -> Result<Vec<ForensicAuditLog>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query("SELECT id, actor, action, target, status, detail, created_at FROM forensic_audit_logs ORDER BY created_at DESC LIMIT ?1")
                .bind(limit)
                .fetch_all(sq)
                .await?;
            rows.iter().map(map_audit_row).collect()
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query("SELECT id, actor, action, target, status, detail, created_at FROM forensic_audit_logs ORDER BY created_at DESC LIMIT $1")
                .bind(limit)
                .fetch_all(pg)
                .await?;
            rows.iter().map(map_audit_row).collect()
        }
    }
}

pub async fn get_kv_setting(pool: &DbPool, key: &str) -> Result<Option<String>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let row = sqlx::query("SELECT value_json FROM app_kv_settings WHERE key = ?1")
                .bind(key)
                .fetch_optional(sq)
                .await?;
            row.map(|r| r.try_get("value_json"))
                .transpose()
                .map_err(Into::into)
        }
        DbPool::Postgres(pg) => {
            let row = sqlx::query("SELECT value_json FROM app_kv_settings WHERE key = $1")
                .bind(key)
                .fetch_optional(pg)
                .await?;
            row.map(|r| r.try_get("value_json"))
                .transpose()
                .map_err(Into::into)
        }
    }
}

pub async fn set_kv_setting(
    pool: &DbPool,
    key: &str,
    value_json: &str,
) -> Result<(), StorageError> {
    let now = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO app_kv_settings (key, value_json, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at",
            )
            .bind(key)
            .bind(value_json)
            .bind(&now)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO app_kv_settings (key, value_json, updated_at) VALUES ($1, $2, $3)
                 ON CONFLICT(key) DO UPDATE SET value_json=EXCLUDED.value_json, updated_at=EXCLUDED.updated_at",
            )
            .bind(key)
            .bind(value_json)
            .bind(&now)
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}
