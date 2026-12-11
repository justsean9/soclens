use crate::{DbPool, StorageError};
use chrono::{DateTime, Utc};
use soclens_core::{DiscoveredTenant, LearningProposalCard, SocLearningEntry};
use sqlx::Row;

pub async fn upsert_learning(pool: &DbPool, entry: &SocLearningEntry) -> Result<(), StorageError> {
    let tags_json = serde_json::to_string(&entry.tags)?;
    let created = entry.created_at.to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO soc_learnings (id, tenant_id, tenant_field, tenant_scope, category, title, lesson, status, source, tags_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(id) DO UPDATE SET status=excluded.status, category=excluded.category, tenant_field=excluded.tenant_field, tags_json=excluded.tags_json, title=excluded.title, lesson=excluded.lesson, tenant_id=excluded.tenant_id, tenant_scope=excluded.tenant_scope",
            )
            .bind(&entry.id)
            .bind(&entry.tenant_id)
            .bind(&entry.tenant_field)
            .bind(&entry.tenant_scope)
            .bind(&entry.category)
            .bind(&entry.title)
            .bind(&entry.lesson)
            .bind(&entry.status)
            .bind(&entry.source)
            .bind(&tags_json)
            .bind(&created)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO soc_learnings (id, tenant_id, tenant_field, tenant_scope, category, title, lesson, status, source, tags_json, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                 ON CONFLICT(id) DO UPDATE SET status=EXCLUDED.status, category=EXCLUDED.category, tenant_field=EXCLUDED.tenant_field, tags_json=EXCLUDED.tags_json, title=EXCLUDED.title, lesson=EXCLUDED.lesson, tenant_id=EXCLUDED.tenant_id, tenant_scope=EXCLUDED.tenant_scope",
            )
            .bind(&entry.id)
            .bind(&entry.tenant_id)
            .bind(&entry.tenant_field)
            .bind(&entry.tenant_scope)
            .bind(&entry.category)
            .bind(&entry.title)
            .bind(&entry.lesson)
            .bind(&entry.status)
            .bind(&entry.source)
            .bind(&tags_json)
            .bind(&created)
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}

/// Strictly enforce cross-tenant isolation:
/// - `Some("global")` (or `Some("")`) returns ONLY `global` entries (never tenant-specific).
/// - `Some(tenant_id)` returns ONLY entries for that `tenant_id` plus `global` entries.
/// - `None` returns all entries (for admin/knowledge overview).
pub async fn query_relevant_learnings(
    pool: &DbPool,
    tenant_id: Option<&str>,
    status_filter: Option<&str>,
) -> Result<Vec<SocLearningEntry>, StorageError> {
    let all = list_all_learnings(pool).await?;
    let scoped = tenant_id.map(str::trim);

    Ok(all
        .into_iter()
        .filter(|e| {
            if let Some(st) = status_filter {
                if e.status != st {
                    return false;
                }
            }
            match scoped {
                Some(raw) if raw.is_empty() || raw.eq_ignore_ascii_case("global") => {
                    let entry_tid = e.tenant_id.trim();
                    entry_tid.eq_ignore_ascii_case("global") || entry_tid.is_empty()
                }
                Some(tid) => {
                    let entry_tid = e.tenant_id.trim();
                    entry_tid.eq_ignore_ascii_case(tid)
                        || entry_tid.is_empty()
                        || entry_tid.eq_ignore_ascii_case("global")
                }
                None => true,
            }
        })
        .collect())
}

fn map_learning_row<R: Row>(r: &R) -> Result<SocLearningEntry, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let tags_s: String = r.try_get("tags_json")?;
    let created_s: String = r.try_get("created_at")?;
    Ok(SocLearningEntry {
        id: r.try_get("id")?,
        tenant_id: r.try_get("tenant_id")?,
        tenant_field: r.try_get("tenant_field")?,
        tenant_scope: r.try_get("tenant_scope")?,
        category: r.try_get("category")?,
        title: r.try_get("title")?,
        lesson: r.try_get("lesson")?,
        status: r.try_get("status")?,
        source: r.try_get("source")?,
        tags: serde_json::from_str(&tags_s).unwrap_or_default(),
        created_at: DateTime::parse_from_rfc3339(&created_s)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now()),
    })
}

pub async fn get_learning_by_id(
    pool: &DbPool,
    id: &str,
) -> Result<Option<SocLearningEntry>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let row = sqlx::query(
                "SELECT id, tenant_id, tenant_field, tenant_scope, category, title, lesson, status, source, tags_json, created_at FROM soc_learnings WHERE id = ?1",
            )
            .bind(id)
            .fetch_optional(sq)
            .await?;
            row.as_ref().map(map_learning_row).transpose()
        }
        DbPool::Postgres(pg) => {
            let row = sqlx::query(
                "SELECT id, tenant_id, tenant_field, tenant_scope, category, title, lesson, status, source, tags_json, created_at FROM soc_learnings WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(pg)
            .await?;
            row.as_ref().map(map_learning_row).transpose()
        }
    }
}

pub async fn list_all_learnings(pool: &DbPool) -> Result<Vec<SocLearningEntry>, StorageError> {
    let sql = "SELECT id, tenant_id, tenant_field, tenant_scope, category, title, lesson, status, source, tags_json, created_at FROM soc_learnings ORDER BY created_at DESC";
    match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query(sql).fetch_all(sq).await?;
            rows.iter().map(map_learning_row).collect()
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query(sql).fetch_all(pg).await?;
            rows.iter().map(map_learning_row).collect()
        }
    }
}

pub async fn update_learning_status(
    pool: &DbPool,
    id: &str,
    status: &str,
) -> Result<(), StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("UPDATE soc_learnings SET status = ?1 WHERE id = ?2")
                .bind(status)
                .bind(id)
                .execute(sq)
                .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query("UPDATE soc_learnings SET status = $1 WHERE id = $2")
                .bind(status)
                .bind(id)
                .execute(pg)
                .await?;
        }
    }
    Ok(())
}

pub async fn upsert_discovered_tenant(
    pool: &DbPool,
    tenant_id: &str,
    tenant_field: &str,
    source: &str,
) -> Result<(), StorageError> {
    let now = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO discovered_tenants (tenant_id, tenant_field, source, last_seen_at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(tenant_id) DO UPDATE SET last_seen_at=excluded.last_seen_at",
            )
            .bind(tenant_id)
            .bind(tenant_field)
            .bind(source)
            .bind(&now)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO discovered_tenants (tenant_id, tenant_field, source, last_seen_at) VALUES ($1, $2, $3, $4)
                 ON CONFLICT(tenant_id) DO UPDATE SET last_seen_at=EXCLUDED.last_seen_at",
            )
            .bind(tenant_id)
            .bind(tenant_field)
            .bind(source)
            .bind(&now)
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}

pub async fn list_discovered_tenants(pool: &DbPool) -> Result<Vec<DiscoveredTenant>, StorageError> {
    let sql = "SELECT tenant_id, tenant_field, source, last_seen_at FROM discovered_tenants ORDER BY last_seen_at DESC, tenant_id ASC";
    let map_row = |tenant_id: String, tenant_field: String, source: String, last_seen: String| {
        DiscoveredTenant {
            tenant_id,
            tenant_field,
            source,
            last_seen_at: DateTime::parse_from_rfc3339(&last_seen)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now()),
        }
    };
    match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query(sql).fetch_all(sq).await?;
            rows.iter()
                .map(|r| {
                    Ok(map_row(
                        r.try_get("tenant_id")?,
                        r.try_get("tenant_field")?,
                        r.try_get("source")?,
                        r.try_get("last_seen_at")?,
                    ))
                })
                .collect()
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query(sql).fetch_all(pg).await?;
            rows.iter()
                .map(|r| {
                    Ok(map_row(
                        r.try_get("tenant_id")?,
                        r.try_get("tenant_field")?,
                        r.try_get("source")?,
                        r.try_get("last_seen_at")?,
                    ))
                })
                .collect()
        }
    }
}

fn map_proposal_row<R: Row>(
    r: &R,
) -> Result<(String, String, String, Option<LearningProposalCard>), StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let scope_type: String = r.try_get("scope_type")?;
    let scope_id: String = r.try_get("scope_id")?;
    let sub_id: String = r.try_get("sub_id")?;
    let raw: Option<String> = r.try_get("learning_proposal_json")?;
    let card = raw.as_deref().and_then(|s| serde_json::from_str(s).ok());
    Ok((scope_type, scope_id, sub_id, card))
}

pub async fn get_chat_message_learning_proposal(
    pool: &DbPool,
    message_id: &str,
) -> Result<Option<(String, String, String, Option<LearningProposalCard>)>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "SELECT scope_type, scope_id, sub_id, learning_proposal_json FROM chat_messages WHERE id = ?1",
        )
        .bind(message_id)
        .fetch_optional(sq)
        .await?
        .as_ref()
        .map(map_proposal_row)
        .transpose(),
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT scope_type, scope_id, sub_id, learning_proposal_json FROM chat_messages WHERE id = $1",
        )
        .bind(message_id)
        .fetch_optional(pg)
        .await?
        .as_ref()
        .map(map_proposal_row)
        .transpose(),
    }
}

pub async fn update_chat_message_learning_proposal(
    pool: &DbPool,
    message_id: &str,
    card: &LearningProposalCard,
) -> Result<(), StorageError> {
    let json = serde_json::to_string(card)?;
    let affected = match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("UPDATE chat_messages SET learning_proposal_json = ?1 WHERE id = ?2")
                .bind(&json)
                .bind(message_id)
                .execute(sq)
                .await?
                .rows_affected()
        }
        DbPool::Postgres(pg) => {
            sqlx::query("UPDATE chat_messages SET learning_proposal_json = $1 WHERE id = $2")
                .bind(&json)
                .bind(message_id)
                .execute(pg)
                .await?
                .rows_affected()
        }
    };
    if affected == 0 {
        return Err(StorageError::NotFound(format!(
            "Chat message `{message_id}` not found."
        )));
    }
    Ok(())
}
