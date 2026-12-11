//! Admin controlled-settings schema helper and PostgreSQL v3/v4 read-only metadata lookups.

use crate::admin_settings_repo::normalize_profile;
use crate::{DbPool, StorageError};
use soclens_core::UserCredentialSummary;
use sqlx::Row;
use std::collections::HashMap;

pub async fn ensure_admin_settings_table(pool: &DbPool) -> Result<(), StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS admin_controlled_settings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    profile_name TEXT NOT NULL,
                    setting_key TEXT NOT NULL,
                    category TEXT NOT NULL DEFAULT 'workspace',
                    value_text TEXT NOT NULL DEFAULT '',
                    is_sensitive INTEGER NOT NULL DEFAULT 0,
                    locked_for_analysts INTEGER NOT NULL DEFAULT 1,
                    updated_by TEXT NOT NULL DEFAULT '',
                    updated_at REAL NOT NULL DEFAULT 0,
                    UNIQUE (profile_name, setting_key)
                )",
            )
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS public.admin_controlled_settings (
                    id SERIAL PRIMARY KEY,
                    profile_name VARCHAR(128) NOT NULL,
                    setting_key VARCHAR(128) NOT NULL,
                    category VARCHAR(64) NOT NULL DEFAULT 'workspace',
                    value_text TEXT NOT NULL DEFAULT '',
                    is_sensitive BOOLEAN NOT NULL DEFAULT FALSE,
                    locked_for_analysts BOOLEAN NOT NULL DEFAULT TRUE,
                    updated_by VARCHAR(128) NOT NULL DEFAULT '',
                    updated_at DOUBLE PRECISION NOT NULL DEFAULT 0,
                    CONSTRAINT uq_admin_ctrl_setting_prof_key UNIQUE (profile_name, setting_key)
                )",
            )
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}

/// Load non-secret metadata for an analyst's rows in `public.user_credentials` (Postgres v3/v4).
pub async fn list_user_credential_summaries(
    pool: &DbPool,
    analyst_id: &str,
    profile_name: Option<&str>,
) -> Result<Vec<UserCredentialSummary>, StorageError> {
    let DbPool::Postgres(pg) = pool else {
        return Ok(Vec::new());
    };
    let exists: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('public.user_credentials')::text")
            .fetch_one(pg)
            .await
            .unwrap_or(None);
    if exists.is_none() {
        return Ok(Vec::new());
    }
    let prof = normalize_profile(profile_name);
    let clean_analyst = analyst_id.trim();
    let rows = sqlx::query(
        "SELECT service, instance_id, username, (length(COALESCE(secret_enc, '')) > 0) AS has_secret, expires_at, updated_at
         FROM public.user_credentials
         WHERE LOWER(TRIM(analyst_id)) = LOWER(TRIM($1)) AND profile_name = $2
         ORDER BY service ASC, instance_id ASC",
    )
    .bind(clean_analyst)
    .bind(&prof)
    .fetch_all(pg)
    .await?;

    rows.iter()
        .map(|r| {
            Ok(UserCredentialSummary {
                service: r.try_get("service")?,
                instance_id: r.try_get("instance_id")?,
                username: r.try_get("username")?,
                has_secret: r.try_get("has_secret")?,
                expires_at: r.try_get("expires_at")?,
                updated_at: r.try_get("updated_at")?,
            })
        })
        .collect()
}

/// Load SentinelOne site_id/site_name -> tenant_id mappings from `public.s1_site_mappings`.
pub async fn load_s1_site_tenant_map(pool: &DbPool) -> HashMap<String, String> {
    let DbPool::Postgres(pg) = pool else {
        return HashMap::new();
    };
    let exists: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('public.s1_site_mappings')::text")
            .fetch_one(pg)
            .await
            .unwrap_or(None);
    if exists.is_none() {
        return HashMap::new();
    }
    let Ok(rows) = sqlx::query(
        "SELECT site_id, site_name, tenant_id, account_name FROM public.s1_site_mappings",
    )
    .fetch_all(pg)
    .await
    else {
        return HashMap::new();
    };
    let mut out = HashMap::new();
    for r in rows {
        let site_id: String = r.try_get("site_id").unwrap_or_default();
        let site_name: String = r.try_get("site_name").unwrap_or_default();
        let tenant_id: String = r.try_get("tenant_id").unwrap_or_default();
        let resolved = if !tenant_id.trim().is_empty() {
            tenant_id.trim().to_string()
        } else if !site_name.trim().is_empty() {
            site_name.trim().to_string()
        } else {
            continue;
        };
        if !site_id.trim().is_empty() {
            out.insert(site_id.trim().to_string(), resolved.clone());
        }
        if !site_name.trim().is_empty() {
            out.insert(site_name.trim().to_string(), resolved);
        }
    }
    out
}
