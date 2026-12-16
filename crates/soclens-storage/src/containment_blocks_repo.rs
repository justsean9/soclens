//! Durable multi-tenant/workspace-scoped persistence for containment blocks
//! (Cloudflare IP access rules, Wazuh active responses, Defender XDR email threat
//! submissions) across SQLite and PostgreSQL.

use crate::{DbPool, StorageError};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use sqlx::Row;

pub const VALID_CONTAINMENT_STATUSES: &[&str] = &["active", "expired", "unblocked"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainmentBlockRecord {
    pub id: String,
    pub workspace_id: String,
    pub tenant_id: String,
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

fn format_utc(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn parse_rfc3339_utc(raw: &str, field: &str) -> Result<DateTime<Utc>, StorageError> {
    DateTime::parse_from_rfc3339(raw.trim())
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| {
            let safe_val = redact_secrets(raw.trim());
            StorageError::Validation(format!(
                "Invalid containment block {field} timestamp '{safe_val}': {e}"
            ))
        })
}

fn map_block_row<R: Row>(r: &R) -> Result<ContainmentBlockRecord, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let created_s: String = r.try_get("created_at")?;
    let expires_s: Option<String> = r.try_get("expires_at")?;
    let created_at = parse_rfc3339_utc(&created_s, "created_at")?;
    let expires_at = match expires_s
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => Some(parse_rfc3339_utc(s, "expires_at")?),
        None => None,
    };
    Ok(ContainmentBlockRecord {
        id: r.try_get("id")?,
        workspace_id: r.try_get("workspace_id")?,
        tenant_id: r.try_get("tenant_id")?,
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

fn map_rows<R: Row>(rows: &[R]) -> Result<Vec<ContainmentBlockRecord>, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    rows.iter().map(map_block_row).collect()
}

fn require_scope<'a>(ws: &'a str, tn: &'a str) -> Result<(&'a str, &'a str), StorageError> {
    Ok((
        require_non_empty(ws, "workspace_id")?,
        require_non_empty(tn, "tenant_id")?,
    ))
}

async fn exec_affected_4(
    pool: &DbPool,
    sq_sql: &'static str,
    pg_sql: &'static str,
    a: &str,
    b: &str,
    c: &str,
    d: &str,
) -> Result<u64, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => Ok(sqlx::query(sq_sql)
            .bind(a)
            .bind(b)
            .bind(c)
            .bind(d)
            .execute(sq)
            .await?
            .rows_affected()),
        DbPool::Postgres(pg) => Ok(sqlx::query(pg_sql)
            .bind(a)
            .bind(b)
            .bind(c)
            .bind(d)
            .execute(pg)
            .await?
            .rows_affected()),
    }
}

async fn fetch_optional_4(
    pool: &DbPool,
    sq_sql: &'static str,
    pg_sql: &'static str,
    a: &str,
    b: &str,
    c: &str,
    d: &str,
) -> Result<Option<ContainmentBlockRecord>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => sqlx::query(sq_sql)
            .bind(a)
            .bind(b)
            .bind(c)
            .bind(d)
            .fetch_optional(sq)
            .await?
            .map(|r| map_block_row(&r))
            .transpose(),
        DbPool::Postgres(pg) => sqlx::query(pg_sql)
            .bind(a)
            .bind(b)
            .bind(c)
            .bind(d)
            .fetch_optional(pg)
            .await?
            .map(|r| map_block_row(&r))
            .transpose(),
    }
}

pub async fn insert_containment_block(
    pool: &DbPool,
    rec: &ContainmentBlockRecord,
) -> Result<(), StorageError> {
    let id = redact_secrets(require_non_empty(&rec.id, "id")?);
    let ws = redact_secrets(require_non_empty(&rec.workspace_id, "workspace_id")?);
    let tn = redact_secrets(require_non_empty(&rec.tenant_id, "tenant_id")?);
    let action_id = redact_secrets(require_non_empty(&rec.action_id, "action_id")?);
    let provider = redact_secrets(require_non_empty(&rec.provider, "provider")?);
    let target = redact_secrets(require_non_empty(&rec.target, "target")?);
    let actor = redact_secrets(require_non_empty(&rec.actor, "actor")?);
    let external_rule_id = redact_secrets(rec.external_rule_id.trim());
    let reason = redact_secrets(rec.reason.trim());
    let ticket_number = redact_secrets(rec.ticket_number.trim());
    let status = validate_containment_status(&rec.status)?;
    let created_at = format_utc(rec.created_at);
    let expires_at = rec.expires_at.map(format_utc);

    macro_rules! bind_block {
        ($q:expr) => {
            sqlx::query($q)
                .bind(&id)
                .bind(&ws)
                .bind(&tn)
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
        };
    }

    let affected = match pool {
        DbPool::Sqlite(sq) => bind_block!(
            "INSERT INTO containment_blocks
                (id, workspace_id, tenant_id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(id) DO UPDATE SET
                action_id = excluded.action_id, provider = excluded.provider, target = excluded.target,
                external_rule_id = excluded.external_rule_id, actor = excluded.actor, reason = excluded.reason,
                ticket_number = excluded.ticket_number, created_at = excluded.created_at,
                expires_at = excluded.expires_at, status = excluded.status
             WHERE containment_blocks.workspace_id = excluded.workspace_id
               AND containment_blocks.tenant_id = excluded.tenant_id"
        )
        .execute(sq)
        .await?
        .rows_affected(),
        DbPool::Postgres(pg) => bind_block!(
            "INSERT INTO containment_blocks
                (id, workspace_id, tenant_id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             ON CONFLICT(id) DO UPDATE SET
                action_id = EXCLUDED.action_id, provider = EXCLUDED.provider, target = EXCLUDED.target,
                external_rule_id = EXCLUDED.external_rule_id, actor = EXCLUDED.actor, reason = EXCLUDED.reason,
                ticket_number = EXCLUDED.ticket_number, created_at = EXCLUDED.created_at,
                expires_at = EXCLUDED.expires_at, status = EXCLUDED.status
             WHERE containment_blocks.workspace_id = EXCLUDED.workspace_id
               AND containment_blocks.tenant_id = EXCLUDED.tenant_id"
        )
        .execute(pg)
        .await?
        .rows_affected(),
    };
    if affected == 0 {
        return Err(StorageError::Validation(
            "Containment block id belongs to a different workspace or tenant.".into(),
        ));
    }
    Ok(())
}

pub async fn get_containment_block(
    pool: &DbPool,
    workspace_id: &str,
    tenant_id: &str,
    id: &str,
) -> Result<Option<ContainmentBlockRecord>, StorageError> {
    let (ws, tn) = require_scope(workspace_id, tenant_id)?;
    let clean_id = require_non_empty(id, "id")?;
    match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "SELECT id, workspace_id, tenant_id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
             FROM containment_blocks WHERE id = ?1 AND workspace_id = ?2 AND tenant_id = ?3",
        )
        .bind(clean_id).bind(ws).bind(tn)
        .fetch_optional(sq).await?
        .map(|r| map_block_row(&r)).transpose(),
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT id, workspace_id, tenant_id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
             FROM containment_blocks WHERE id = $1 AND workspace_id = $2 AND tenant_id = $3",
        )
        .bind(clean_id).bind(ws).bind(tn)
        .fetch_optional(pg).await?
        .map(|r| map_block_row(&r)).transpose(),
    }
}

pub async fn find_active_block_by_rule_or_target(
    pool: &DbPool,
    workspace_id: &str,
    tenant_id: &str,
    provider: &str,
    external_rule_id: Option<&str>,
    target: Option<&str>,
) -> Result<Option<ContainmentBlockRecord>, StorageError> {
    let (ws, tn) = require_scope(workspace_id, tenant_id)?;
    let prov = require_non_empty(provider, "provider")?;
    let rule = external_rule_id.map(str::trim).filter(|s| !s.is_empty());
    let tgt = target.map(str::trim).filter(|s| !s.is_empty());
    if rule.is_none() && tgt.is_none() {
        return Ok(None);
    }
    if let Some(rid) = rule {
        let hit = fetch_optional_4(
            pool,
            "SELECT id, workspace_id, tenant_id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
             FROM containment_blocks
             WHERE workspace_id = ?1 AND tenant_id = ?2 AND provider = ?3 AND external_rule_id = ?4 AND status = 'active'
             ORDER BY created_at DESC LIMIT 1",
            "SELECT id, workspace_id, tenant_id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
             FROM containment_blocks
             WHERE workspace_id = $1 AND tenant_id = $2 AND provider = $3 AND external_rule_id = $4 AND status = 'active'
             ORDER BY created_at DESC LIMIT 1",
            ws,
            tn,
            prov,
            rid,
        )
        .await?;
        if hit.is_some() {
            return Ok(hit);
        }
    }
    if let Some(t) = tgt {
        return fetch_optional_4(
            pool,
            "SELECT id, workspace_id, tenant_id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
             FROM containment_blocks
             WHERE workspace_id = ?1 AND tenant_id = ?2 AND provider = ?3 AND target = ?4 AND status = 'active'
             ORDER BY created_at DESC LIMIT 1",
            "SELECT id, workspace_id, tenant_id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
             FROM containment_blocks
             WHERE workspace_id = $1 AND tenant_id = $2 AND provider = $3 AND target = $4 AND status = 'active'
             ORDER BY created_at DESC LIMIT 1",
            ws,
            tn,
            prov,
            t,
        )
        .await;
    }
    Ok(None)
}

pub async fn list_containment_blocks(
    pool: &DbPool,
    workspace_id: &str,
    tenant_id: &str,
    status_filter: Option<&str>,
    provider_filter: Option<&str>,
    limit: i64,
) -> Result<Vec<ContainmentBlockRecord>, StorageError> {
    let (ws, tn) = require_scope(workspace_id, tenant_id)?;
    let valid_status = match status_filter.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => Some(validate_containment_status(s)?),
        None => None,
    };
    let clean_prov = provider_filter.map(str::trim).filter(|s| !s.is_empty());
    let lim = limit.clamp(1, 500);

    match pool {
        DbPool::Sqlite(sq) => map_rows(
            &sqlx::query(
                "SELECT id, workspace_id, tenant_id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
                 FROM containment_blocks
                 WHERE workspace_id = ?1 AND tenant_id = ?2
                   AND (?3 IS NULL OR status = ?3) AND (?4 IS NULL OR provider = ?4)
                 ORDER BY created_at DESC LIMIT ?5",
            )
            .bind(ws)
            .bind(tn)
            .bind(valid_status)
            .bind(clean_prov)
            .bind(lim)
            .fetch_all(sq)
            .await?,
        ),
        DbPool::Postgres(pg) => map_rows(
            &sqlx::query(
                "SELECT id, workspace_id, tenant_id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
                 FROM containment_blocks
                 WHERE workspace_id = $1 AND tenant_id = $2
                   AND ($3::text IS NULL OR status = $3) AND ($4::text IS NULL OR provider = $4)
                 ORDER BY created_at DESC LIMIT $5",
            )
            .bind(ws)
            .bind(tn)
            .bind(valid_status)
            .bind(clean_prov)
            .bind(lim)
            .fetch_all(pg)
            .await?,
        ),
    }
}

/// List active containment blocks whose `expires_at <= now`, ordered oldest-expired first
/// (`expires_at ASC`), scoped strictly to `(workspace_id, tenant_id)` without starving old rows.
pub async fn list_due_expired_containment_blocks(
    pool: &DbPool,
    workspace_id: &str,
    tenant_id: &str,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<ContainmentBlockRecord>, StorageError> {
    let (ws, tn) = require_scope(workspace_id, tenant_id)?;
    let now_s = format_utc(now);
    let lim = limit.clamp(1, 500);

    let mapped = match pool {
        DbPool::Sqlite(sq) => map_rows(
            &sqlx::query(
                "SELECT id, workspace_id, tenant_id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
                 FROM containment_blocks
                 WHERE workspace_id = ?1 AND tenant_id = ?2
                   AND status = 'active' AND expires_at IS NOT NULL AND expires_at <> '' AND expires_at <= ?3
                 ORDER BY expires_at ASC LIMIT ?4",
            )
            .bind(ws)
            .bind(tn)
            .bind(&now_s)
            .bind(lim)
            .fetch_all(sq)
            .await?,
        )?,
        DbPool::Postgres(pg) => map_rows(
            &sqlx::query(
                "SELECT id, workspace_id, tenant_id, action_id, provider, target, external_rule_id, actor, reason, ticket_number, created_at, expires_at, status
                 FROM containment_blocks
                 WHERE workspace_id = $1 AND tenant_id = $2
                   AND status = 'active' AND expires_at IS NOT NULL AND expires_at <> '' AND expires_at <= $3
                 ORDER BY expires_at ASC LIMIT $4",
            )
            .bind(ws)
            .bind(tn)
            .bind(&now_s)
            .bind(lim)
            .fetch_all(pg)
            .await?,
        )?,
    };
    Ok(mapped
        .into_iter()
        .filter(|row| row.expires_at.is_some_and(|exp| exp <= now))
        .collect())
}

pub async fn update_containment_block_status(
    pool: &DbPool,
    workspace_id: &str,
    tenant_id: &str,
    id: &str,
    new_status: &str,
) -> Result<bool, StorageError> {
    let (ws, tn) = require_scope(workspace_id, tenant_id)?;
    let clean_id = require_non_empty(id, "id")?;
    let valid_status = validate_containment_status(new_status)?;
    let affected = exec_affected_4(
        pool,
        "UPDATE containment_blocks SET status = ?1 WHERE id = ?2 AND workspace_id = ?3 AND tenant_id = ?4",
        "UPDATE containment_blocks SET status = $1 WHERE id = $2 AND workspace_id = $3 AND tenant_id = $4",
        valid_status,
        clean_id,
        ws,
        tn,
    )
    .await?;
    Ok(affected > 0)
}

pub async fn mark_unblocked_by_external_rule_id(
    pool: &DbPool,
    workspace_id: &str,
    tenant_id: &str,
    provider: &str,
    external_rule_id: &str,
) -> Result<u64, StorageError> {
    let (ws, tn) = require_scope(workspace_id, tenant_id)?;
    let prov = require_non_empty(provider, "provider")?;
    let rid = require_non_empty(external_rule_id, "external_rule_id")?;
    exec_affected_4(
        pool,
        "UPDATE containment_blocks SET status = 'unblocked'
         WHERE workspace_id = ?1 AND tenant_id = ?2 AND provider = ?3 AND external_rule_id = ?4 AND status = 'active'",
        "UPDATE containment_blocks SET status = 'unblocked'
         WHERE workspace_id = $1 AND tenant_id = $2 AND provider = $3 AND external_rule_id = $4 AND status = 'active'",
        ws,
        tn,
        prov,
        rid,
    )
    .await
}

pub async fn mark_expired_containment_blocks(
    pool: &DbPool,
    workspace_id: &str,
    tenant_id: &str,
    now: DateTime<Utc>,
) -> Result<u64, StorageError> {
    let (ws, tn) = require_scope(workspace_id, tenant_id)?;
    let now_s = format_utc(now);
    let affected = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "UPDATE containment_blocks
             SET status = 'expired'
             WHERE workspace_id = ?1 AND tenant_id = ?2
               AND status = 'active' AND expires_at IS NOT NULL AND expires_at <> '' AND expires_at <= ?3",
        )
        .bind(ws)
        .bind(tn)
        .bind(&now_s)
        .execute(sq)
        .await?
        .rows_affected(),
        DbPool::Postgres(pg) => sqlx::query(
            "UPDATE containment_blocks
             SET status = 'expired'
             WHERE workspace_id = $1 AND tenant_id = $2
               AND status = 'active' AND expires_at IS NOT NULL AND expires_at <> '' AND expires_at <= $3",
        )
        .bind(ws)
        .bind(tn)
        .bind(&now_s)
        .execute(pg)
        .await?
        .rows_affected(),
    };
    Ok(affected)
}
