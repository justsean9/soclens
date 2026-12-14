//! Role elevation password policy repository (Tier 2 / Admin).
//!
//! Stores Argon2id/salted password hashes in `role_elevation_policies` for
//! backend verification and exposes sanitized summaries (`RoleElevationPolicySummary`)
//! that never include `password_hash`.

use crate::{DbPool, StorageError};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::Row;

/// Full role elevation policy record including `password_hash` for backend verification.
/// Intentionally does not implement `Serialize` so hashes cannot be sent over IPC.
#[derive(Debug, Clone)]
pub struct RoleElevationPolicyRecord {
    pub role_name: String,
    pub password_hash: String,
    pub enabled: bool,
    pub session_ttl_minutes: i32,
    pub updated_by: String,
    pub updated_at: String,
}

/// Sanitized role elevation policy summary safe for UI/IPC responses.
/// Never includes `password_hash`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleElevationPolicySummary {
    pub role_name: String,
    pub configured: bool,
    pub enabled: bool,
    pub session_ttl_minutes: i32,
    pub updated_by: String,
    pub updated_at: String,
}

impl RoleElevationPolicyRecord {
    pub fn to_summary(&self) -> RoleElevationPolicySummary {
        RoleElevationPolicySummary {
            role_name: self.role_name.clone(),
            configured: !self.password_hash.trim().is_empty(),
            enabled: self.enabled,
            session_ttl_minutes: self.session_ttl_minutes,
            updated_by: self.updated_by.clone(),
            updated_at: self.updated_at.clone(),
        }
    }
}

fn normalize_role_name(role_name: &str) -> Result<String, StorageError> {
    let clean = role_name.trim().to_ascii_lowercase();
    if clean.is_empty() {
        return Err(StorageError::Validation(
            "role_name must not be empty.".into(),
        ));
    }
    if clean.len() > 64
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(StorageError::Validation(
            "role_name contains invalid characters.".into(),
        ));
    }
    Ok(clean)
}

fn validate_ttl(session_ttl_minutes: i32) -> Result<i32, StorageError> {
    if !(1..=1440).contains(&session_ttl_minutes) {
        return Err(StorageError::Validation(
            "session_ttl_minutes must be between 1 and 1440.".into(),
        ));
    }
    Ok(session_ttl_minutes)
}

fn map_sqlite_row(r: &sqlx::sqlite::SqliteRow) -> Result<RoleElevationPolicyRecord, StorageError> {
    let enabled_int: i32 = r.try_get("enabled")?;
    Ok(RoleElevationPolicyRecord {
        role_name: r.try_get("role_name")?,
        password_hash: r.try_get("password_hash")?,
        enabled: enabled_int != 0,
        session_ttl_minutes: r.try_get("session_ttl_minutes")?,
        updated_by: r.try_get("updated_by")?,
        updated_at: r.try_get("updated_at")?,
    })
}

fn map_pg_row(r: &sqlx::postgres::PgRow) -> Result<RoleElevationPolicyRecord, StorageError> {
    Ok(RoleElevationPolicyRecord {
        role_name: r.try_get("role_name")?,
        password_hash: r.try_get("password_hash")?,
        enabled: r.try_get("enabled")?,
        session_ttl_minutes: r.try_get("session_ttl_minutes")?,
        updated_by: r.try_get("updated_by")?,
        updated_at: r.try_get("updated_at")?,
    })
}

/// Fetch a single role elevation policy (including `password_hash` for backend verification).
pub async fn get_role_policy(
    pool: &DbPool,
    role_name: &str,
) -> Result<Option<RoleElevationPolicyRecord>, StorageError> {
    let clean_role = normalize_role_name(role_name)?;
    let sql_sqlite =
        "SELECT role_name, password_hash, enabled, session_ttl_minutes, updated_by, updated_at
                      FROM role_elevation_policies WHERE role_name = ?1";
    let sql_pg =
        "SELECT role_name, password_hash, enabled, session_ttl_minutes, updated_by, updated_at
                  FROM role_elevation_policies WHERE role_name = $1";
    match pool {
        DbPool::Sqlite(sq) => {
            let row = sqlx::query(sql_sqlite)
                .bind(&clean_role)
                .fetch_optional(sq)
                .await?;
            row.as_ref().map(map_sqlite_row).transpose()
        }
        DbPool::Postgres(pg) => {
            let row = sqlx::query(sql_pg)
                .bind(&clean_role)
                .fetch_optional(pg)
                .await?;
            row.as_ref().map(map_pg_row).transpose()
        }
    }
}

/// List all role elevation policies as sanitized summaries (never exposing `password_hash`).
pub async fn list_role_policies(
    pool: &DbPool,
) -> Result<Vec<RoleElevationPolicySummary>, StorageError> {
    let sql = "SELECT role_name, (length(TRIM(password_hash)) > 0) AS configured, enabled, session_ttl_minutes, updated_by, updated_at
               FROM role_elevation_policies ORDER BY role_name ASC";
    match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query(sql).fetch_all(sq).await?;
            rows.iter()
                .map(|r| {
                    let configured: i32 = r.try_get("configured")?;
                    let enabled: i32 = r.try_get("enabled")?;
                    Ok(RoleElevationPolicySummary {
                        role_name: r.try_get("role_name")?,
                        configured: configured != 0,
                        enabled: enabled != 0,
                        session_ttl_minutes: r.try_get("session_ttl_minutes")?,
                        updated_by: r.try_get("updated_by")?,
                        updated_at: r.try_get("updated_at")?,
                    })
                })
                .collect()
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query(sql).fetch_all(pg).await?;
            rows.iter()
                .map(|r| {
                    Ok(RoleElevationPolicySummary {
                        role_name: r.try_get("role_name")?,
                        configured: r.try_get("configured")?,
                        enabled: r.try_get("enabled")?,
                        session_ttl_minutes: r.try_get("session_ttl_minutes")?,
                        updated_by: r.try_get("updated_by")?,
                        updated_at: r.try_get("updated_at")?,
                    })
                })
                .collect()
        }
    }
}

/// Create or update a role elevation policy and return its sanitized summary.
pub async fn upsert_role_policy(
    pool: &DbPool,
    role_name: &str,
    password_hash: &str,
    enabled: bool,
    session_ttl_minutes: i32,
    updated_by: &str,
) -> Result<RoleElevationPolicySummary, StorageError> {
    let clean_role = normalize_role_name(role_name)?;
    let clean_hash = password_hash.trim();
    if clean_hash.is_empty() {
        return Err(StorageError::Validation(
            "password_hash must not be empty.".into(),
        ));
    }
    let ttl = validate_ttl(session_ttl_minutes)?;
    let clean_actor = updated_by.trim().to_string();
    let now = Utc::now().to_rfc3339();

    match pool {
        DbPool::Sqlite(sq) => {
            let enabled_int: i32 = if enabled { 1 } else { 0 };
            sqlx::query(
                "INSERT INTO role_elevation_policies
                    (role_name, password_hash, enabled, session_ttl_minutes, updated_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(role_name) DO UPDATE SET
                    password_hash = excluded.password_hash,
                    enabled = excluded.enabled,
                    session_ttl_minutes = excluded.session_ttl_minutes,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at",
            )
            .bind(&clean_role)
            .bind(clean_hash)
            .bind(enabled_int)
            .bind(ttl)
            .bind(&clean_actor)
            .bind(&now)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO role_elevation_policies
                    (role_name, password_hash, enabled, session_ttl_minutes, updated_by, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT(role_name) DO UPDATE SET
                    password_hash = excluded.password_hash,
                    enabled = excluded.enabled,
                    session_ttl_minutes = excluded.session_ttl_minutes,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at",
            )
            .bind(&clean_role)
            .bind(clean_hash)
            .bind(enabled)
            .bind(ttl)
            .bind(&clean_actor)
            .bind(&now)
            .execute(pg)
            .await?;
        }
    }

    Ok(RoleElevationPolicySummary {
        role_name: clean_role,
        configured: true,
        enabled,
        session_ttl_minutes: ttl,
        updated_by: clean_actor,
        updated_at: now,
    })
}

/// Disable an existing role elevation policy without deleting its record.
/// Returns `true` if a matching policy row was updated.
pub async fn disable_role_policy(
    pool: &DbPool,
    role_name: &str,
    updated_by: &str,
) -> Result<bool, StorageError> {
    let clean_role = normalize_role_name(role_name)?;
    let clean_actor = updated_by.trim().to_string();
    let now = Utc::now().to_rfc3339();

    let affected = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "UPDATE role_elevation_policies
                 SET enabled = 0, updated_by = ?2, updated_at = ?3
                 WHERE role_name = ?1",
        )
        .bind(&clean_role)
        .bind(&clean_actor)
        .bind(&now)
        .execute(sq)
        .await?
        .rows_affected(),
        DbPool::Postgres(pg) => sqlx::query(
            "UPDATE role_elevation_policies
                 SET enabled = FALSE, updated_by = $2, updated_at = $3
                 WHERE role_name = $1",
        )
        .bind(&clean_role)
        .bind(&clean_actor)
        .bind(&now)
        .execute(pg)
        .await?
        .rows_affected(),
    };
    Ok(affected > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StorageEngine;

    #[tokio::test]
    async fn role_policy_crud_and_sanitized_summary_never_leaks_hash() {
        let engine = StorageEngine::connect_sqlite(std::path::Path::new(":memory:"))
            .await
            .unwrap();

        let err = upsert_role_policy(&engine.pool, "", "$argon2id$hash", true, 60, "admin")
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::Validation(_)));

        let err_ttl = upsert_role_policy(&engine.pool, "tier2", "$argon2id$hash", true, 0, "admin")
            .await
            .unwrap_err();
        assert!(matches!(err_ttl, StorageError::Validation(_)));

        let summary = upsert_role_policy(
            &engine.pool,
            "Tier2",
            "$argon2id$v=19$m=19456,t=2,p=1$secret_hash_value",
            true,
            45,
            "admin.alice",
        )
        .await
        .unwrap();
        assert_eq!(summary.role_name, "tier2");
        assert!(summary.configured);
        assert!(summary.enabled);
        assert_eq!(summary.session_ttl_minutes, 45);

        let json = serde_json::to_string(&summary).unwrap();
        assert!(!json.contains("secret_hash_value"));
        assert!(!json.contains("password_hash"));

        let record = get_role_policy(&engine.pool, "tier2")
            .await
            .unwrap()
            .expect("policy record");
        assert_eq!(
            record.password_hash,
            "$argon2id$v=19$m=19456,t=2,p=1$secret_hash_value"
        );

        let list = list_role_policies(&engine.pool).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0], summary);

        assert!(disable_role_policy(&engine.pool, "tier2", "admin.bob")
            .await
            .unwrap());
        assert!(
            !disable_role_policy(&engine.pool, "nonexistent", "admin.bob")
                .await
                .unwrap()
        );

        let disabled = get_role_policy(&engine.pool, "tier2")
            .await
            .unwrap()
            .unwrap();
        assert!(!disabled.enabled);
        assert_eq!(disabled.updated_by, "admin.bob");
    }
}
