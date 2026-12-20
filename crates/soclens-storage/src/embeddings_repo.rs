use crate::{DbPool, StorageError};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use sqlx::Row;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmbeddingVectorRecord {
    pub entity_kind: String,
    pub entity_id: String,
    pub tenant_id: String,
    pub model_id: String,
    pub content_hash: String,
    pub vector_bytes: Vec<u8>,
    pub updated_at: DateTime<Utc>,
}

/// Encode an `f32` embedding slice into little-endian bytes without `unsafe`.
pub fn f32_slice_to_bytes(values: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 4);
    for &v in values {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

/// Decode little-endian bytes back into an `f32` vector (ignoring trailing partial bytes).
pub fn bytes_to_f32_vec(bytes: &[u8]) -> Vec<f32> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(f32::from_le_bytes)
        .collect()
}

fn parse_dt(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn map_embedding_row<R: Row>(r: &R) -> Result<EmbeddingVectorRecord, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Vec<u8>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let updated_s: String = r.try_get("updated_at")?;
    Ok(EmbeddingVectorRecord {
        entity_kind: r.try_get("entity_kind")?,
        entity_id: r.try_get("entity_id")?,
        tenant_id: r.try_get("tenant_id")?,
        model_id: r.try_get("model_id")?,
        content_hash: r.try_get("content_hash")?,
        vector_bytes: r.try_get("vector_bytes")?,
        updated_at: parse_dt(&updated_s),
    })
}

pub async fn upsert_embedding_vector(
    pool: &DbPool,
    record: &EmbeddingVectorRecord,
) -> Result<(), StorageError> {
    let entity_kind = redact_secrets(&record.entity_kind);
    let entity_id = redact_secrets(&record.entity_id);
    let content_hash = redact_secrets(&record.content_hash);
    let updated_at = record.updated_at.to_rfc3339();

    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO embedding_vectors (entity_kind, entity_id, tenant_id, model_id, content_hash, vector_bytes, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(entity_kind, entity_id, tenant_id, model_id) DO UPDATE SET
                   content_hash=excluded.content_hash, vector_bytes=excluded.vector_bytes, updated_at=excluded.updated_at",
            )
            .bind(&entity_kind)
            .bind(&entity_id)
            .bind(&record.tenant_id)
            .bind(&record.model_id)
            .bind(&content_hash)
            .bind(&record.vector_bytes)
            .bind(&updated_at)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO embedding_vectors (entity_kind, entity_id, tenant_id, model_id, content_hash, vector_bytes, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT(entity_kind, entity_id, tenant_id, model_id) DO UPDATE SET
                   content_hash=EXCLUDED.content_hash, vector_bytes=EXCLUDED.vector_bytes, updated_at=EXCLUDED.updated_at",
            )
            .bind(&entity_kind)
            .bind(&entity_id)
            .bind(&record.tenant_id)
            .bind(&record.model_id)
            .bind(&content_hash)
            .bind(&record.vector_bytes)
            .bind(&updated_at)
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}

pub async fn get_embedding_vector(
    pool: &DbPool,
    entity_kind: &str,
    entity_id: &str,
    tenant_id: &str,
    model_id: &str,
) -> Result<Option<EmbeddingVectorRecord>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let row = sqlx::query(
                "SELECT entity_kind, entity_id, tenant_id, model_id, content_hash, vector_bytes, updated_at
                 FROM embedding_vectors WHERE entity_kind = ?1 AND entity_id = ?2 AND tenant_id = ?3 AND model_id = ?4",
            )
            .bind(entity_kind)
            .bind(entity_id)
            .bind(tenant_id)
            .bind(model_id)
            .fetch_optional(sq)
            .await?;
            row.as_ref().map(map_embedding_row).transpose()
        }
        DbPool::Postgres(pg) => {
            let row = sqlx::query(
                "SELECT entity_kind, entity_id, tenant_id, model_id, content_hash, vector_bytes, updated_at
                 FROM embedding_vectors WHERE entity_kind = $1 AND entity_id = $2 AND tenant_id = $3 AND model_id = $4",
            )
            .bind(entity_kind)
            .bind(entity_id)
            .bind(tenant_id)
            .bind(model_id)
            .fetch_optional(pg)
            .await?;
            row.as_ref().map(map_embedding_row).transpose()
        }
    }
}

pub async fn list_embedding_vectors(
    pool: &DbPool,
    tenant_id: &str,
    entity_kind: &str,
    model_id: &str,
) -> Result<Vec<EmbeddingVectorRecord>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query(
                "SELECT entity_kind, entity_id, tenant_id, model_id, content_hash, vector_bytes, updated_at
                 FROM embedding_vectors WHERE tenant_id = ?1 AND entity_kind = ?2 AND model_id = ?3 ORDER BY updated_at DESC",
            )
            .bind(tenant_id)
            .bind(entity_kind)
            .bind(model_id)
            .fetch_all(sq)
            .await?;
            rows.iter().map(map_embedding_row).collect()
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query(
                "SELECT entity_kind, entity_id, tenant_id, model_id, content_hash, vector_bytes, updated_at
                 FROM embedding_vectors WHERE tenant_id = $1 AND entity_kind = $2 AND model_id = $3 ORDER BY updated_at DESC",
            )
            .bind(tenant_id)
            .bind(entity_kind)
            .bind(model_id)
            .fetch_all(pg)
            .await?;
            rows.iter().map(map_embedding_row).collect()
        }
    }
}

pub async fn delete_embedding_vector(
    pool: &DbPool,
    entity_kind: &str,
    entity_id: &str,
    tenant_id: &str,
    model_id: &str,
) -> Result<bool, StorageError> {
    let affected = match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "DELETE FROM embedding_vectors WHERE entity_kind = ?1 AND entity_id = ?2 AND tenant_id = ?3 AND model_id = ?4",
            )
            .bind(entity_kind)
            .bind(entity_id)
            .bind(tenant_id)
            .bind(model_id)
            .execute(sq)
            .await?
            .rows_affected()
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "DELETE FROM embedding_vectors WHERE entity_kind = $1 AND entity_id = $2 AND tenant_id = $3 AND model_id = $4",
            )
            .bind(entity_kind)
            .bind(entity_id)
            .bind(tenant_id)
            .bind(model_id)
            .execute(pg)
            .await?
            .rows_affected()
        }
    };
    Ok(affected > 0)
}

/// Batched embedding vector lookup scoped strictly to `(tenant_id, entity_kind, model_id)`.
pub async fn get_embedding_vectors_batch(
    pool: &DbPool,
    tenant_id: &str,
    entity_kind: &str,
    model_id: &str,
    entity_ids: &[String],
) -> Result<std::collections::HashMap<String, Vec<f32>>, StorageError> {
    if let DbPool::Sqlite(sq) = pool {
        if let Some(fast) = crate::lookup_fast_engine(sq) {
            return crate::perf::rusqlite_hotpaths::get_embedding_vectors_batch_fast(
                &fast,
                tenant_id,
                entity_kind,
                model_id,
                entity_ids,
            )
            .await;
        }
        let read_pool = DbPool::Sqlite(crate::lookup_read_pool(sq));
        return crate::perf::fast_queries::get_embedding_vectors_batch(
            &read_pool,
            tenant_id,
            entity_kind,
            model_id,
            entity_ids,
        )
        .await;
    }
    crate::perf::fast_queries::get_embedding_vectors_batch(
        pool,
        tenant_id,
        entity_kind,
        model_id,
        entity_ids,
    )
    .await
}
