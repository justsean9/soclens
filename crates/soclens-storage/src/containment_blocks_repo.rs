//! Durable persistence for containment blocks (Cloudflare IP access rules,
//! Wazuh active responses, Defender XDR email threat submissions) across SQLite and PostgreSQL.

use crate::{DbPool, StorageError};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use sqlx::Row;

pub const VALID_CONTAINMENT_STATUSES: &[&str] = &["active", "expired", "unblocked"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainmentBlockRecord {
    pub id: String,
    pub action_id: String,
    pub provider: String,
    pub target: String,
    pub external_rule_id: String,
    pub actor: String,
    pub reason: String,
    pub ticket_number: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub status: String,
}

/// Strictly validate containment block lifecycle status (`active`, `expired`, `unblocked`).
pub fn validate_containment_status(raw: &str) -> Result<&'static str, StorageError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "active" => Ok("active"),
        "expired" => Ok("expired"),
        "unblocked" => Ok("unblocked"),
        other => Err(StorageError::Validation(format!(
            "Invalid containment block status '{other}'; expected active, expired, or unblocked."
        ))),
    }
}

fn require_non_empty<'a>(raw: &'a str, field: &str) -> Result<&'a str, StorageError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StorageError::Validation(format!(
            "Containment block '{field}' cannot be empty."
        )));
    }
    Ok(trimmed)
}

fn format_utc_opt(dt: Option<DateTime<Utc>>) -> Option<String> {
    dt.map(|d| d.to_rfc3339_opts(SecondsFormat::Millis, true))
}

fn map_block_row<R: Row>(r: &R) -> Result<ContainmentBlockRecord, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let created_s: String = r.try_get("created_at")?;
    let expires_s: Option<String> = r.try_get("expires_at")?;
    let created_at = DateTime::parse_from_rfc3339(&created_s)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let expires_at = expires_s
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc));
    Ok(ContainmentBlockRecord {
        id: r.try_get("id")?,
        action_id: r.try_get("action_id")?,
        provider: r.try_get("provider")?,
        target: r.try_get("target")?,
        external_rule_id: r.try_get("external_rule_id")?,
        actor: r.try_get("actor")?,
        reason: r.try_get("reason")?,
        ticket_number: r.try_get("ticket_number")?,
        created_at,
        expires_at,
        status: r.try_get("status")?,
    })
}

pub async fn insert_containment_block(
    pool: &DbPool,
    rec: &ContainmentBlockRecord,
) -> Result<(), StorageError> {
    let id = redact_secrets(require_non_empty(&rec.id, "id")?);
    let action_id = redact_secrets(require_non_empty(&rec.action_id, "action_id")?);
    let provider = redact_secrets(require_non_empty(&rec.provider, "provider")?);
    let target = redact_secrets(require_non_empty(&rec.target, "target")?);
    let actor = redact_secrets(require_non_empty(&rec.actor, "actor")?);
    let external_rule_id = redact_secrets(rec.external_rule_id.trim());
    let reason = redact_secrets(rec.reason.trim());
    let ticket_number = redact_secrets(rec.ticket_number.trim());
    let status = validate_containment_status(&rec.status)?;
    let created_at = rec.created_at.to_rfc3339_opts(SecondsFormat::Millis, true);
    let expires_at = format_utc_opt(rec.expires_at);

    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO containment_blocks
                    (id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(id) DO UPDATE SET
                    action_id = excluded.action_id,
                    provider = excluded.provider,
                    target = excluded.target,
                    external_rule_id = excluded.external_rule_id,
                    actor = excluded.actor,
                    reason = excluded.reason,
                    ticket_number = excluded.ticket_number,
                    created_at = excluded.created_at,
                    expires_at = excluded.expires_at,
                    status = excluded.status",
            )
            .bind(&id)
            .bind(&action_id)
            .bind(&provider)
            .bind(&target)
            .bind(&external_rule_id)
            .bind(&actor)
            .bind(&reason)
            .bind(&ticket_number)
            .bind(&created_at)
            .bind(&expires_at)
            .bind(status)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO containment_blocks
                    (id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                 ON CONFLICT(id) DO UPDATE SET
                    action_id = EXCLUDED.action_id,
                    provider = EXCLUDED.provider,
                    target = EXCLUDED.target,
                    external_rule_id = EXCLUDED.external_rule_id,
                    actor = EXCLUDED.actor,
                    reason = EXCLUDED.reason,
                    ticket_number = EXCLUDED.ticket_number,
                    created_at = EXCLUDED.created_at,
                    expires_at = EXCLUDED.expires_at,
                    status = EXCLUDED.status",
            )
            .bind(&id)
            .bind(&action_id)
            .bind(&provider)
            .bind(&target)
            .bind(&external_rule_id)
            .bind(&actor)
            .bind(&reason)
            .bind(&ticket_number)
            .bind(&created_at)
            .bind(&expires_at)
            .bind(status)
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}

pub async fn get_containment_block(
    pool: &DbPool,
    id: &str,
) -> Result<Option<ContainmentBlockRecord>, StorageError> {
    let clean_id = require_non_empty(id, "id")?;
    let row = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "SELECT id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
             FROM containment_blocks WHERE id = ?1",
        )
        .bind(clean_id)
        .fetch_optional(sq)
        .await?
        .map(|r| map_block_row(&r))
        .transpose()?,
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
             FROM containment_blocks WHERE id = $1",
        )
        .bind(clean_id)
        .fetch_optional(pg)
        .await?
        .map(|r| map_block_row(&r))
        .transpose()?,
    };
    Ok(row)
}

pub async fn find_active_block_by_rule_or_target(
    pool: &DbPool,
    provider: &str,
    external_rule_id: Option<&str>,
    target: Option<&str>,
) -> Result<Option<ContainmentBlockRecord>, StorageError> {
    let prov = require_non_empty(provider, "provider")?;
    let rule = external_rule_id.map(str::trim).filter(|s| !s.is_empty());
    let tgt = target.map(str::trim).filter(|s| !s.is_empty());
    if rule.is_none() && tgt.is_none() {
        return Ok(None);
    }
    if let Some(rid) = rule {
        let hit = match pool {
            DbPool::Sqlite(sq) => sqlx::query(
                "SELECT id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
                 FROM containment_blocks
                 WHERE provider = ?1 AND external_rule_id = ?2 AND status = 'active'
                 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(prov)
            .bind(rid)
            .fetch_optional(sq)
            .await?
            .map(|r| map_block_row(&r))
            .transpose()?,
            DbPool::Postgres(pg) => sqlx::query(
                "SELECT id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
                 FROM containment_blocks
                 WHERE provider = $1 AND external_rule_id = $2 AND status = 'active'
                 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(prov)
            .bind(rid)
            .fetch_optional(pg)
            .await?
            .map(|r| map_block_row(&r))
            .transpose()?,
        };
        if hit.is_some() {
            return Ok(hit);
        }
    }
    if let Some(t) = tgt {
        let hit = match pool {
            DbPool::Sqlite(sq) => sqlx::query(
                "SELECT id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
                 FROM containment_blocks
                 WHERE provider = ?1 AND target = ?2 AND status = 'active'
                 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(prov)
            .bind(t)
            .fetch_optional(sq)
            .await?
            .map(|r| map_block_row(&r))
            .transpose()?,
            DbPool::Postgres(pg) => sqlx::query(
                "SELECT id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
                 FROM containment_blocks
                 WHERE provider = $1 AND target = $2 AND status = 'active'
                 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(prov)
            .bind(t)
            .fetch_optional(pg)
            .await?
            .map(|r| map_block_row(&r))
            .transpose()?,
        };
        return Ok(hit);
    }
    Ok(None)
}

pub async fn list_containment_blocks(
    pool: &DbPool,
    status_filter: Option<&str>,
    provider_filter: Option<&str>,
    limit: i64,
) -> Result<Vec<ContainmentBlockRecord>, StorageError> {
    let valid_status = match status_filter.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => Some(validate_containment_status(s)?),
        None => None,
    };
    let clean_prov = provider_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let lim = limit.clamp(1, 500);

    match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query(
                "SELECT id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
                 FROM containment_blocks
                 WHERE (?1 IS NULL OR status = ?1)
                   AND (?2 IS NULL OR provider = ?2)
                 ORDER BY created_at DESC
                 LIMIT ?3",
            )
            .bind(valid_status)
            .bind(clean_prov.as_deref())
            .bind(lim)
            .fetch_all(sq)
            .await?;
            rows.iter().map(map_block_row).collect()
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query(
                "SELECT id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
                 FROM containment_blocks
                 WHERE ($1::text IS NULL OR status = $1)
                   AND ($2::text IS NULL OR provider = $2)
                 ORDER BY created_at DESC
                 LIMIT $3",
            )
            .bind(valid_status)
            .bind(clean_prov.as_deref())
            .bind(lim)
            .fetch_all(pg)
            .await?;
            rows.iter().map(map_block_row).collect()
        }
    }
}

pub async fn update_containment_block_status(
    pool: &DbPool,
    id: &str,
    new_status: &str,
) -> Result<bool, StorageError> {
    let clean_id = require_non_empty(id, "id")?;
    let valid_status = validate_containment_status(new_status)?;
    let affected = match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("UPDATE containment_blocks SET status = ?1 WHERE id = ?2")
                .bind(valid_status)
                .bind(clean_id)
                .execute(sq)
                .await?
                .rows_affected()
        }
        DbPool::Postgres(pg) => {
            sqlx::query("UPDATE containment_blocks SET status = $1 WHERE id = $2")
                .bind(valid_status)
                .bind(clean_id)
                .execute(pg)
                .await?
                .rows_affected()
        }
    };
    Ok(affected > 0)
}

pub async fn mark_unblocked_by_external_rule_id(
    pool: &DbPool,
    provider: &str,
    external_rule_id: &str,
) -> Result<u64, StorageError> {
    let prov = require_non_empty(provider, "provider")?;
    let rid = require_non_empty(external_rule_id, "external_rule_id")?;
    let affected = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "UPDATE containment_blocks
             SET status = 'unblocked'
             WHERE provider = ?1 AND external_rule_id = ?2 AND status = 'active'",
        )
        .bind(prov)
        .bind(rid)
        .execute(sq)
        .await?
        .rows_affected(),
        DbPool::Postgres(pg) => sqlx::query(
            "UPDATE containment_blocks
             SET status = 'unblocked'
             WHERE provider = $1 AND external_rule_id = $2 AND status = 'active'",
        )
        .bind(prov)
        .bind(rid)
        .execute(pg)
        .await?
        .rows_affected(),
    };
    Ok(affected)
}

pub async fn mark_expired_containment_blocks(
    pool: &DbPool,
    now: DateTime<Utc>,
) -> Result<u64, StorageError> {
    let active_rows = list_containment_blocks(pool, Some("active"), None, 500).await?;
    let mut updated = 0u64;
    for row in active_rows {
        if let Some(exp) = row.expires_at {
            if exp <= now && update_containment_block_status(pool, &row.id, "expired").await? {
                updated += 1;
            }
        }
    }
    Ok(updated)
}
