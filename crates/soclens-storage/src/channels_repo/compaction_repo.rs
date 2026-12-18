//! Persisted anchored context compaction checkpoints for Dual-Chat threads.

use super::parse_dt;
use crate::{DbPool, StorageError};
use soclens_core::{normalize_chat_tenant_id, AnchoredCaseLedger, ChatContextCheckpoint};
use sqlx::Row;

fn map_checkpoint_row<R: Row>(
    r: &R,
    expected_tenant: &str,
) -> Result<ChatContextCheckpoint, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let tenant_id: String = r.try_get("tenant_id")?;
    if tenant_id != expected_tenant {
        return Err(StorageError::Forbidden(
            "Checkpoint tenant scope mismatch.".into(),
        ));
    }
    let ledger_json: String = r.try_get("ledger_json")?;
    let ledger: AnchoredCaseLedger = serde_json::from_str(&ledger_json)?;
    let compacted_through_s: String = r.try_get("compacted_through_at")?;
    let updated_s: String = r.try_get("updated_at")?;
    Ok(ChatContextCheckpoint {
        scope_type: r.try_get("scope_type")?,
        scope_id: r.try_get("scope_id")?,
        sub_id: r.try_get("sub_id")?,
        tenant_id,
        ledger,
        last_compacted_message_id: r.try_get("last_compacted_message_id")?,
        compacted_through_at: parse_dt(&compacted_through_s),
        compacted_message_count: r.try_get("compacted_message_count")?,
        estimated_tokens: r.try_get("estimated_tokens")?,
        updated_at: parse_dt(&updated_s),
    })
}

/// Fetch the persisted context compaction checkpoint for `(scope_type, scope_id, sub_id, tenant_id)`.
pub async fn get_context_checkpoint(
    pool: &DbPool,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
    tenant_id: &str,
) -> Result<Option<ChatContextCheckpoint>, StorageError> {
    let eff_tenant = normalize_chat_tenant_id(tenant_id);
    let row = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "SELECT scope_type, scope_id, sub_id, tenant_id, ledger_json, last_compacted_message_id, compacted_through_at, compacted_message_count, estimated_tokens, updated_at
             FROM chat_context_checkpoints
             WHERE scope_type = ?1 AND scope_id = ?2 AND sub_id = ?3 AND tenant_id = ?4",
        )
        .bind(scope_type)
        .bind(scope_id)
        .bind(sub_id)
        .bind(&eff_tenant)
        .fetch_optional(sq)
        .await?
        .map(|r| map_checkpoint_row(&r, &eff_tenant))
        .transpose()?,
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT scope_type, scope_id, sub_id, tenant_id, ledger_json, last_compacted_message_id, compacted_through_at, compacted_message_count, estimated_tokens, updated_at
             FROM chat_context_checkpoints
             WHERE scope_type = $1 AND scope_id = $2 AND sub_id = $3 AND tenant_id = $4",
        )
        .bind(scope_type)
        .bind(scope_id)
        .bind(sub_id)
        .bind(&eff_tenant)
        .fetch_optional(pg)
        .await?
        .map(|r| map_checkpoint_row(&r, &eff_tenant))
        .transpose()?,
    };
    Ok(row)
}

/// Insert or update the context compaction checkpoint for `(scope_type, scope_id, sub_id, tenant_id)`.
pub async fn upsert_context_checkpoint(
    pool: &DbPool,
    checkpoint: &ChatContextCheckpoint,
) -> Result<(), StorageError> {
    let eff_tenant = normalize_chat_tenant_id(&checkpoint.tenant_id);
    let ledger_json = serde_json::to_string(&checkpoint.ledger)?;
    let compacted_through_s = checkpoint.compacted_through_at.to_rfc3339();
    let updated_s = checkpoint.updated_at.to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO chat_context_checkpoints (scope_type, scope_id, sub_id, tenant_id, ledger_json, last_compacted_message_id, compacted_through_at, compacted_message_count, estimated_tokens, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT (scope_type, scope_id, sub_id, tenant_id) DO UPDATE SET
                    ledger_json = excluded.ledger_json,
                    last_compacted_message_id = excluded.last_compacted_message_id,
                    compacted_through_at = excluded.compacted_through_at,
                    compacted_message_count = excluded.compacted_message_count,
                    estimated_tokens = excluded.estimated_tokens,
                    updated_at = excluded.updated_at",
            )
            .bind(&checkpoint.scope_type)
            .bind(&checkpoint.scope_id)
            .bind(&checkpoint.sub_id)
            .bind(&eff_tenant)
            .bind(&ledger_json)
            .bind(&checkpoint.last_compacted_message_id)
            .bind(&compacted_through_s)
            .bind(checkpoint.compacted_message_count)
            .bind(checkpoint.estimated_tokens)
            .bind(&updated_s)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO chat_context_checkpoints (scope_type, scope_id, sub_id, tenant_id, ledger_json, last_compacted_message_id, compacted_through_at, compacted_message_count, estimated_tokens, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                 ON CONFLICT (scope_type, scope_id, sub_id, tenant_id) DO UPDATE SET
                    ledger_json = EXCLUDED.ledger_json,
                    last_compacted_message_id = EXCLUDED.last_compacted_message_id,
                    compacted_through_at = EXCLUDED.compacted_through_at,
                    compacted_message_count = EXCLUDED.compacted_message_count,
                    estimated_tokens = EXCLUDED.estimated_tokens,
                    updated_at = EXCLUDED.updated_at",
            )
            .bind(&checkpoint.scope_type)
            .bind(&checkpoint.scope_id)
            .bind(&checkpoint.sub_id)
            .bind(&eff_tenant)
            .bind(&ledger_json)
            .bind(&checkpoint.last_compacted_message_id)
            .bind(&compacted_through_s)
            .bind(checkpoint.compacted_message_count)
            .bind(checkpoint.estimated_tokens)
            .bind(&updated_s)
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}

/// Delete the context compaction checkpoint for `(scope_type, scope_id, sub_id, tenant_id)`.
pub async fn delete_context_checkpoint(
    pool: &DbPool,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
    tenant_id: &str,
) -> Result<(), StorageError> {
    let eff_tenant = normalize_chat_tenant_id(tenant_id);
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "DELETE FROM chat_context_checkpoints
                 WHERE scope_type = ?1 AND scope_id = ?2 AND sub_id = ?3 AND tenant_id = ?4",
            )
            .bind(scope_type)
            .bind(scope_id)
            .bind(sub_id)
            .bind(&eff_tenant)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "DELETE FROM chat_context_checkpoints
                 WHERE scope_type = $1 AND scope_id = $2 AND sub_id = $3 AND tenant_id = $4",
            )
            .bind(scope_type)
            .bind(scope_id)
            .bind(sub_id)
            .bind(&eff_tenant)
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}
