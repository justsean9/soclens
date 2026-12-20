use crate::{DbPool, StorageError};
use chrono::{DateTime, Utc};
use soclens_core::ProviderFieldMapping;
use sqlx::Row;

fn parse_dt(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn map_row<R: Row>(r: &R) -> Result<ProviderFieldMapping, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let locked: i32 = r.try_get("locked_for_analysts")?;
    let created_s: String = r.try_get("created_at")?;
    let updated_s: String = r.try_get("updated_at")?;
    Ok(ProviderFieldMapping {
        id: r.try_get("id")?,
        provider_id: r.try_get("provider_id")?,
        field_path: r.try_get("field_path")?,
        display_label: r.try_get("display_label")?,
        target_section: r.try_get("target_section")?,
        semantic_type: r.try_get("semantic_type")?,
        description: r.try_get("description")?,
        locked_for_analysts: locked != 0,
        created_by: r.try_get("created_by")?,
        updated_by: r.try_get("updated_by")?,
        created_at: parse_dt(&created_s),
        updated_at: parse_dt(&updated_s),
    })
}

pub async fn list_provider_field_mappings(
    pool: &DbPool,
    provider_id: Option<&str>,
) -> Result<Vec<ProviderFieldMapping>, StorageError> {
    let filter_pid = provider_id
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut rows = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "SELECT id, provider_id, field_path, display_label, target_section, semantic_type, description, locked_for_analysts, created_by, updated_by, created_at, updated_at
             FROM provider_field_mappings
             ORDER BY provider_id ASC, field_path_lc ASC",
        )
        .fetch_all(sq)
        .await?
        .iter()
        .map(map_row)
        .collect::<Result<Vec<_>, _>>()?,
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT id, provider_id, field_path, display_label, target_section, semantic_type, description, locked_for_analysts, created_by, updated_by, created_at, updated_at
             FROM provider_field_mappings
             ORDER BY provider_id ASC, field_path_lc ASC",
        )
        .fetch_all(pg)
        .await?
        .iter()
        .map(map_row)
        .collect::<Result<Vec<_>, _>>()?,
    };

    if let Some(pid) = filter_pid {
        rows.retain(|m| m.provider_id == pid || m.provider_id == "*");
    }
    Ok(rows)
}

pub async fn get_provider_field_mapping_by_id(
    pool: &DbPool,
    id: &str,
) -> Result<Option<ProviderFieldMapping>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "SELECT id, provider_id, field_path, display_label, target_section, semantic_type, description, locked_for_analysts, created_by, updated_by, created_at, updated_at
             FROM provider_field_mappings WHERE id = ?1",
        )
        .bind(id)
        .fetch_optional(sq)
        .await?
        .as_ref()
        .map(map_row)
        .transpose(),
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT id, provider_id, field_path, display_label, target_section, semantic_type, description, locked_for_analysts, created_by, updated_by, created_at, updated_at
             FROM provider_field_mappings WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(pg)
        .await?
        .as_ref()
        .map(map_row)
        .transpose(),
    }
}

pub async fn get_provider_field_mapping_by_key(
    pool: &DbPool,
    provider_id: &str,
    field_path: &str,
) -> Result<Option<ProviderFieldMapping>, StorageError> {
    let pid = provider_id.trim().to_ascii_lowercase();
    let fp_lc = field_path.trim().to_ascii_lowercase();
    match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "SELECT id, provider_id, field_path, display_label, target_section, semantic_type, description, locked_for_analysts, created_by, updated_by, created_at, updated_at
             FROM provider_field_mappings WHERE provider_id = ?1 AND field_path_lc = ?2",
        )
        .bind(&pid)
        .bind(&fp_lc)
        .fetch_optional(sq)
        .await?
        .as_ref()
        .map(map_row)
        .transpose(),
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT id, provider_id, field_path, display_label, target_section, semantic_type, description, locked_for_analysts, created_by, updated_by, created_at, updated_at
             FROM provider_field_mappings WHERE provider_id = $1 AND field_path_lc = $2",
        )
        .bind(&pid)
        .bind(&fp_lc)
        .fetch_optional(pg)
        .await?
        .as_ref()
        .map(map_row)
        .transpose(),
    }
}

pub async fn upsert_provider_field_mapping(
    pool: &DbPool,
    mapping: &ProviderFieldMapping,
) -> Result<ProviderFieldMapping, StorageError> {
    upsert_provider_field_mapping_with_unlock(pool, mapping, false).await
}

pub async fn upsert_provider_field_mapping_with_unlock(
    pool: &DbPool,
    mapping: &ProviderFieldMapping,
    allow_unlock: bool,
) -> Result<ProviderFieldMapping, StorageError> {
    let pid = mapping.provider_id.trim().to_ascii_lowercase();
    let fp_lc = mapping.field_path.trim().to_ascii_lowercase();
    let locked_int: i32 = if mapping.locked_for_analysts { 1 } else { 0 };
    let allow_unlock_int: i32 = if allow_unlock { 1 } else { 0 };
    let created_s = mapping.created_at.to_rfc3339();
    let updated_s = mapping.updated_at.to_rfc3339();

    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = crate::perf::pool_config::begin_immediate_sqlite(sq).await?;
            let existing = sqlx::query(
                "SELECT locked_for_analysts FROM provider_field_mappings WHERE id = ?1",
            )
            .bind(&mapping.id)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(row) = existing {
                let is_locked: i32 = row.try_get("locked_for_analysts")?;
                if is_locked != 0 && !mapping.locked_for_analysts && !allow_unlock {
                    return Err(StorageError::Forbidden(format!(
                        "Provider field mapping `{}` is locked for analysts",
                        mapping.id
                    )));
                }
                sqlx::query(
                    "UPDATE provider_field_mappings
                     SET provider_id = ?2, field_path = ?3, field_path_lc = ?4, display_label = ?5,
                         target_section = ?6, semantic_type = ?7, description = ?8,
                         locked_for_analysts = ?9, updated_by = ?10, updated_at = ?11
                     WHERE id = ?1 AND (locked_for_analysts = 0 OR ?9 = 1 OR ?12 = 1)",
                )
                .bind(&mapping.id)
                .bind(&pid)
                .bind(&mapping.field_path)
                .bind(&fp_lc)
                .bind(&mapping.display_label)
                .bind(&mapping.target_section)
                .bind(&mapping.semantic_type)
                .bind(&mapping.description)
                .bind(locked_int)
                .bind(&mapping.updated_by)
                .bind(&updated_s)
                .bind(allow_unlock_int)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                return get_provider_field_mapping_by_id(pool, &mapping.id)
                    .await?
                    .ok_or_else(|| {
                        StorageError::NotFound("Updated provider field mapping missing".into())
                    });
            }
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            let existing = sqlx::query(
                "SELECT locked_for_analysts FROM provider_field_mappings WHERE id = $1 FOR UPDATE",
            )
            .bind(&mapping.id)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(row) = existing {
                let is_locked: i32 = row.try_get("locked_for_analysts")?;
                if is_locked != 0 && !mapping.locked_for_analysts && !allow_unlock {
                    return Err(StorageError::Forbidden(format!(
                        "Provider field mapping `{}` is locked for analysts",
                        mapping.id
                    )));
                }
                sqlx::query(
                    "UPDATE provider_field_mappings
                     SET provider_id = $2, field_path = $3, field_path_lc = $4, display_label = $5,
                         target_section = $6, semantic_type = $7, description = $8,
                         locked_for_analysts = $9, updated_by = $10, updated_at = $11
                     WHERE id = $1 AND (locked_for_analysts = 0 OR $9 = 1 OR $12 = 1)",
                )
                .bind(&mapping.id)
                .bind(&pid)
                .bind(&mapping.field_path)
                .bind(&fp_lc)
                .bind(&mapping.display_label)
                .bind(&mapping.target_section)
                .bind(&mapping.semantic_type)
                .bind(&mapping.description)
                .bind(locked_int)
                .bind(&mapping.updated_by)
                .bind(&updated_s)
                .bind(allow_unlock_int)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                return get_provider_field_mapping_by_id(pool, &mapping.id)
                    .await?
                    .ok_or_else(|| {
                        StorageError::NotFound("Updated provider field mapping missing".into())
                    });
            }
            tx.commit().await?;
        }
    }

    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO provider_field_mappings (
                    id, provider_id, field_path, field_path_lc, display_label, target_section,
                    semantic_type, description, locked_for_analysts, created_by, updated_by, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                 ON CONFLICT(provider_id, field_path_lc) DO UPDATE SET
                    field_path = excluded.field_path,
                    display_label = excluded.display_label,
                    target_section = excluded.target_section,
                    semantic_type = excluded.semantic_type,
                    description = excluded.description,
                    locked_for_analysts = excluded.locked_for_analysts,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at
                 WHERE provider_field_mappings.locked_for_analysts = 0 OR excluded.locked_for_analysts = 1 OR ?14 = 1",
            )
            .bind(&mapping.id)
            .bind(&pid)
            .bind(&mapping.field_path)
            .bind(&fp_lc)
            .bind(&mapping.display_label)
            .bind(&mapping.target_section)
            .bind(&mapping.semantic_type)
            .bind(&mapping.description)
            .bind(locked_int)
            .bind(&mapping.created_by)
            .bind(&mapping.updated_by)
            .bind(&created_s)
            .bind(&updated_s)
            .bind(allow_unlock_int)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO provider_field_mappings (
                    id, provider_id, field_path, field_path_lc, display_label, target_section,
                    semantic_type, description, locked_for_analysts, created_by, updated_by, created_at, updated_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                 ON CONFLICT(provider_id, field_path_lc) DO UPDATE SET
                    field_path = EXCLUDED.field_path,
                    display_label = EXCLUDED.display_label,
                    target_section = EXCLUDED.target_section,
                    semantic_type = EXCLUDED.semantic_type,
                    description = EXCLUDED.description,
                    locked_for_analysts = EXCLUDED.locked_for_analysts,
                    updated_by = EXCLUDED.updated_by,
                    updated_at = EXCLUDED.updated_at
                 WHERE provider_field_mappings.locked_for_analysts = 0 OR EXCLUDED.locked_for_analysts = 1 OR $14 = 1",
            )
            .bind(&mapping.id)
            .bind(&pid)
            .bind(&mapping.field_path)
            .bind(&fp_lc)
            .bind(&mapping.display_label)
            .bind(&mapping.target_section)
            .bind(&mapping.semantic_type)
            .bind(&mapping.description)
            .bind(locked_int)
            .bind(&mapping.created_by)
            .bind(&mapping.updated_by)
            .bind(&created_s)
            .bind(&updated_s)
            .bind(allow_unlock_int)
            .execute(pg)
            .await?;
        }
    }

    get_provider_field_mapping_by_key(pool, &pid, &mapping.field_path)
        .await?
        .ok_or_else(|| StorageError::NotFound("Upserted provider field mapping missing".into()))
}

pub async fn delete_provider_field_mapping(
    pool: &DbPool,
    id: &str,
) -> Result<Option<ProviderFieldMapping>, StorageError> {
    let existing = get_provider_field_mapping_by_id(pool, id).await?;
    let Some(item) = existing else {
        return Ok(None);
    };
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("DELETE FROM provider_field_mappings WHERE id = ?1")
                .bind(id)
                .execute(sq)
                .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query("DELETE FROM provider_field_mappings WHERE id = $1")
                .bind(id)
                .execute(pg)
                .await?;
        }
    }
    Ok(Some(item))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StorageEngine;
    use uuid::Uuid;

    #[tokio::test]
    async fn sqlite_field_mappings_crud_and_case_insensitive_upsert() {
        let dir = std::env::temp_dir().join(format!("soclens_fm_test_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");
        let engine = StorageEngine::connect_sqlite(&db_path).await.unwrap();

        let now = Utc::now();
        let m1 = ProviderFieldMapping {
            id: "fm_1".into(),
            provider_id: "splunk_es".into(),
            field_path: "Tenant_Code".into(),
            display_label: "Tenant FI".into(),
            target_section: "overview".into(),
            semantic_type: "tenant".into(),
            description: "Org tenant code".into(),
            locked_for_analysts: false,
            created_by: "alice".into(),
            updated_by: "alice".into(),
            created_at: now,
            updated_at: now,
        };
        let saved = upsert_provider_field_mapping(&engine.pool, &m1)
            .await
            .unwrap();
        assert_eq!(saved.id, "fm_1");

        // Upsert same key with different casing updates existing row
        let mut m2 = m1.clone();
        m2.id = "fm_2".into();
        m2.field_path = "tenant_code".into();
        m2.display_label = "Customer FI".into();
        m2.locked_for_analysts = true;
        let updated = upsert_provider_field_mapping(&engine.pool, &m2)
            .await
            .unwrap();
        assert_eq!(updated.id, "fm_1");
        assert_eq!(updated.display_label, "Customer FI");
        assert!(updated.locked_for_analysts);

        let all = list_provider_field_mappings(&engine.pool, Some("splunk_es"))
            .await
            .unwrap();
        assert_eq!(all.len(), 1);

        let deleted = delete_provider_field_mapping(&engine.pool, "fm_1")
            .await
            .unwrap();
        assert!(deleted.is_some());
        assert!(list_provider_field_mappings(&engine.pool, None)
            .await
            .unwrap()
            .is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
