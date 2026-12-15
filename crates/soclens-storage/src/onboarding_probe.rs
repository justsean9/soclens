//! Read-only PostgreSQL onboarding and privilege probe helpers.
//!
//! Uses `build_hardened_pg_connect_options` (TLS enforced for non-loopback
//! hosts) and executes strictly read-only metadata queries without any DDL.

use crate::admin_crypto::{is_encrypted_envelope, is_pam_reference};
use crate::pg_tls::build_hardened_pg_connect_options_with_insecure;
use crate::{DbPool, StorageError};
use serde::{Deserialize, Serialize};
use soclens_core::integrations::is_integration_enabled_key;
use soclens_core::settings_specs::redact_url_userinfo;
use sqlx::postgres::{PgPoolOptions, PgSslMode};
use sqlx::{PgPool, Row};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostgresOnboardingProbe {
    pub tls_verified: bool,
    pub schema_initialized: bool,
    pub schema_version: Option<i32>,
    pub workspace_name: Option<String>,
    pub pg_session_user: String,
    pub can_write_admin_settings: bool,
    pub db_role_is_admin: bool,
    pub db_role_is_tier2: bool,
    pub admin_settings_count: i64,
    pub enabled_integrations: Vec<String>,
    pub pam_provider: Option<String>,
    pub pam_url: Option<String>,
    pub uses_pam_references: bool,
    pub has_encrypted_admin_secrets: bool,
    pub tier2_password_configured: bool,
    pub admin_password_configured: bool,
    pub locked_personal_keys: Vec<String>,
}

/// Lightweight runtime check for whether the active database connection can
/// write to `public.admin_controlled_settings`.
pub async fn probe_can_write_admin_settings(pool: &DbPool) -> bool {
    let DbPool::Postgres(pg) = pool else {
        return true;
    };
    probe_pg_can_write_admin_settings(pg).await
}

async fn probe_pg_can_write_admin_settings(pg: &PgPool) -> bool {
    let exists: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('public.admin_controlled_settings')::text")
            .fetch_one(pg)
            .await
            .unwrap_or(None);
    if exists.is_none() {
        return false;
    }
    sqlx::query_scalar::<_, bool>(
        "SELECT has_table_privilege(current_user, 'public.admin_controlled_settings', 'INSERT, UPDATE')",
    )
    .fetch_one(pg)
    .await
    .unwrap_or(false)
}

async fn probe_pg_role_membership(pg: &PgPool, role_name: &str) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname = $1)
         AND pg_has_role(current_user, $1, 'MEMBER')",
    )
    .bind(role_name)
    .fetch_one(pg)
    .await
    .unwrap_or(false)
}

fn is_truthy_flag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "on"
    )
}

/// Connect to PostgreSQL with hardened TLS options and inspect schema, role
/// privileges, admin settings, PAM configuration, and role elevation policies
/// using strictly read-only queries.
pub async fn probe_postgres_onboarding(
    postgres_url: &str,
) -> Result<PostgresOnboardingProbe, StorageError> {
    probe_postgres_onboarding_with_options(postgres_url, false).await
}

/// Connect to PostgreSQL with hardened TLS options (or opt-in `allow_insecure_certs`)
/// and inspect schema, role privileges, admin settings, PAM configuration, and role
/// elevation policies using strictly read-only queries.
pub async fn probe_postgres_onboarding_with_options(
    postgres_url: &str,
    allow_insecure_certs: bool,
) -> Result<PostgresOnboardingProbe, StorageError> {
    let connect_opts =
        build_hardened_pg_connect_options_with_insecure(postgres_url, allow_insecure_certs)?;
    let tls_verified = matches!(
        connect_opts.get_ssl_mode(),
        PgSslMode::VerifyCa | PgSslMode::VerifyFull
    );

    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(6))
        .connect_with(connect_opts)
        .await?;

    let result = inspect_postgres_pool(&pool, tls_verified).await;
    pool.close().await;
    result
}

async fn inspect_postgres_pool(
    pg: &PgPool,
    tls_verified: bool,
) -> Result<PostgresOnboardingProbe, StorageError> {
    let pg_session_user: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(pg)
        .await?;

    let can_write_admin_settings = probe_pg_can_write_admin_settings(pg).await;
    let is_superuser: bool = sqlx::query_scalar(
        "SELECT COALESCE((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), FALSE)",
    )
    .fetch_one(pg)
    .await
    .unwrap_or(false);
    let db_role_is_admin = can_write_admin_settings
        || is_superuser
        || probe_pg_role_membership(pg, "soclens_admin").await;
    let db_role_is_tier2 = probe_pg_role_membership(pg, "soclens_tier2").await;

    let schema_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM information_schema.schemata WHERE schema_name = 'soclens_v4')",
    )
    .fetch_one(pg)
    .await
    .unwrap_or(false);

    let migrations_table: Option<String> = if schema_exists {
        sqlx::query_scalar("SELECT to_regclass('soclens_v4.schema_migrations')::text")
            .fetch_one(pg)
            .await
            .unwrap_or(None)
    } else {
        None
    };

    let schema_version: Option<i32> = if migrations_table.is_some() {
        sqlx::query_scalar::<_, Option<i32>>(
            "SELECT MAX(version) FROM soclens_v4.schema_migrations",
        )
        .fetch_one(pg)
        .await
        .unwrap_or(None)
    } else {
        None
    };
    let schema_initialized =
        schema_exists && migrations_table.is_some() && schema_version.is_some();

    let workspaces_table: Option<String> = if schema_exists {
        sqlx::query_scalar("SELECT to_regclass('soclens_v4.workspaces')::text")
            .fetch_one(pg)
            .await
            .unwrap_or(None)
    } else {
        None
    };
    let workspace_name: Option<String> = if workspaces_table.is_some() {
        sqlx::query_scalar("SELECT name FROM soclens_v4.workspaces ORDER BY created_at ASC LIMIT 1")
            .fetch_optional(pg)
            .await
            .unwrap_or(None)
    } else {
        None
    };

    let admin_table: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('public.admin_controlled_settings')::text")
            .fetch_one(pg)
            .await
            .unwrap_or(None);

    let mut admin_settings_count: i64 = 0;
    let mut enabled_integrations: Vec<String> = Vec::new();
    let mut pam_provider: Option<String> = None;
    let mut pam_url: Option<String> = None;
    let mut uses_pam_references = false;
    let mut has_encrypted_admin_secrets = false;
    let mut locked_personal_keys: Vec<String> = Vec::new();

    if admin_table.is_some() {
        if let Ok(rows) = sqlx::query(
            "SELECT setting_key, value_text, locked_for_analysts
             FROM public.admin_controlled_settings
             WHERE profile_name = 'default'
             ORDER BY setting_key ASC",
        )
        .fetch_all(pg)
        .await
        {
            admin_settings_count = rows.len() as i64;
            for r in rows {
                let key: String = r.try_get("setting_key").unwrap_or_default();
                let val: String = r.try_get("value_text").unwrap_or_default();
                let locked: bool = r.try_get("locked_for_analysts").unwrap_or(false);
                let key_lc = key.trim().to_ascii_lowercase();

                if locked {
                    locked_personal_keys.push(key_lc.clone());
                }
                if is_pam_reference(&val) {
                    uses_pam_references = true;
                }
                if is_encrypted_envelope(&val) {
                    has_encrypted_admin_secrets = true;
                }
                if is_integration_enabled_key(&key_lc) && is_truthy_flag(&val) {
                    let integration = key_lc
                        .strip_suffix("_enabled")
                        .unwrap_or(&key_lc)
                        .to_string();
                    if !enabled_integrations.contains(&integration) {
                        enabled_integrations.push(integration);
                    }
                }
                if (key_lc == "secret_provider" || key_lc == "pam_provider")
                    && !val.trim().is_empty()
                    && !val.trim().eq_ignore_ascii_case("none")
                {
                    pam_provider = Some(val.trim().to_string());
                }
                if key_lc == "pam_url" && !val.trim().is_empty() {
                    pam_url = Some(redact_url_userinfo(val.trim()));
                }
            }
        }
    }

    let role_table: Option<String> = if schema_exists {
        sqlx::query_scalar("SELECT to_regclass('soclens_v4.role_elevation_policies')::text")
            .fetch_one(pg)
            .await
            .unwrap_or(None)
    } else {
        None
    };

    let mut tier2_password_configured = false;
    let mut admin_password_configured = false;
    if role_table.is_some() {
        if let Ok(rows) = sqlx::query(
            "SELECT role_name
             FROM soclens_v4.role_elevation_policies
             WHERE enabled = TRUE AND length(TRIM(password_hash)) > 0",
        )
        .fetch_all(pg)
        .await
        {
            for r in rows {
                let role: String = r.try_get("role_name").unwrap_or_default();
                match role.trim().to_ascii_lowercase().as_str() {
                    "tier2" => tier2_password_configured = true,
                    "admin" => admin_password_configured = true,
                    _ => {}
                }
            }
        }
    }

    Ok(PostgresOnboardingProbe {
        tls_verified,
        schema_initialized,
        schema_version,
        workspace_name,
        pg_session_user,
        can_write_admin_settings,
        db_role_is_admin,
        db_role_is_tier2,
        admin_settings_count,
        enabled_integrations,
        pam_provider,
        pam_url,
        uses_pam_references,
        has_encrypted_admin_secrets,
        tier2_password_configured,
        admin_password_configured,
        locked_personal_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sqlite_probe_can_write_admin_settings_returns_true() {
        let engine = crate::StorageEngine::connect_sqlite(std::path::Path::new(":memory:"))
            .await
            .unwrap();
        assert!(probe_can_write_admin_settings(&engine.pool).await);
    }

    #[tokio::test]
    async fn probe_postgres_onboarding_rejects_insecure_remote_dsn_fail_closed() {
        let err = probe_postgres_onboarding(
            "postgres://analyst:pw@db.example.com:5432/soclens?sslmode=disable",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, StorageError::Validation(_)));
    }
}
