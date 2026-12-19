//! Local-first SQLite and optional shared PostgreSQL (`LISTEN/NOTIFY`)
//! persistence engine for SOCLens.

pub mod admin_crypto;
pub mod admin_pg_meta;
pub mod admin_settings_repo;
pub mod audit_repo;
pub mod channels_repo;
pub mod containment_blocks_repo;
pub mod embeddings_repo;
pub mod entity_repo;
pub mod field_mappings_repo;
pub mod fs_perms;
pub mod groups_repo;
pub mod knowledge_repo;
pub mod migrations;
pub mod migrations_swarm_v2;
pub mod onboarding_probe;
pub mod perf;
pub mod pg_pubsub;
pub mod pg_tls;
pub mod presence_repo;
mod queue_notes_merge;
pub mod queue_repo;
pub mod role_passwords_repo;
pub mod saved_commands_repo;
pub mod static_context_repo;
pub mod swarm_repo;
pub mod swarm_v2_repo;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use soclens_core::WorkspaceProfile;
use sqlx::{
    postgres::PgPoolOptions,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
    PgPool, SqlitePool,
};
use std::path::Path;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

pub use admin_crypto::AdminSettingsKey;
pub use channels_repo::{
    delete_context_checkpoint, get_context_checkpoint, list_chat_messages_for_tenant,
    upsert_context_checkpoint,
};
pub use onboarding_probe::{
    probe_can_write_admin_settings, probe_postgres_onboarding,
    probe_postgres_onboarding_with_options, PostgresOnboardingProbe,
};
pub use pg_tls::{
    build_hardened_pg_connect_options, build_hardened_pg_connect_options_with_insecure,
};

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("Database error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Permission denied: {0}")]
    Forbidden(String),
    #[error("Not found: {0}")]
    NotFound(String),
    #[error("Validation error: {0}")]
    Validation(String),
    #[error("Cryptography error: {0}")]
    Crypto(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceSyncEvent {
    pub event_type: String,
    pub scope_type: String,
    pub scope_id: String,
    pub sub_id: String,
    pub timestamp: DateTime<Utc>,
}

#[derive(Clone)]
pub enum DbPool {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

/// Execute a parameterless SQL statement against either SQLite or PostgreSQL.
pub(crate) async fn exec_sql(pool: &DbPool, sql: &'static str) -> Result<(), StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(sql).execute(sq).await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(sql).execute(pg).await?;
        }
    }
    Ok(())
}

#[derive(Clone)]
pub struct StorageEngine {
    pub pool: DbPool,
    pub events_tx: broadcast::Sender<WorkspaceSyncEvent>,
    pub(crate) instance_id: String,
    pub(crate) shutdown_token: CancellationToken,
}

/// Test PostgreSQL connectivity cleanly without spawning background LISTEN tasks.
///
/// Validates TLS policy for non-loopback hosts, executes a lightweight `SELECT 1`,
/// and closes the temporary connection pool before returning.
pub async fn test_postgres_connection(postgres_url: &str) -> Result<(), StorageError> {
    test_postgres_connection_with_options(postgres_url, false).await
}

pub async fn test_postgres_connection_with_options(
    postgres_url: &str,
    allow_insecure_certs: bool,
) -> Result<(), StorageError> {
    let connect_opts = pg_tls::build_hardened_pg_connect_options_with_insecure(
        postgres_url,
        allow_insecure_certs,
    )?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(connect_opts)
        .await?;
    let probe = sqlx::query("SELECT 1").execute(&pool).await;
    pool.close().await;
    probe?;
    Ok(())
}

impl StorageEngine {
    pub async fn connect_sqlite(db_path: &Path) -> Result<Self, StorageError> {
        Self::connect_sqlite_with_options(db_path, true).await
    }

    pub async fn connect_sqlite_with_options(
        db_path: &Path,
        seed_demo_alerts: bool,
    ) -> Result<Self, StorageError> {
        let is_memory = db_path == Path::new(":memory:");
        if !is_memory {
            if let Some(parent) = db_path.parent() {
                fs_perms::ensure_private_dir(parent)?;
            }
            fs_perms::ensure_private_file(db_path)?;
        }
        let pool = if is_memory {
            let connect_opts = SqliteConnectOptions::new()
                .in_memory(true)
                .busy_timeout(Duration::from_secs(5))
                .foreign_keys(true);
            SqlitePoolOptions::new()
                .min_connections(1)
                .max_connections(1)
                .idle_timeout(None)
                .max_lifetime(None)
                .connect_with(connect_opts)
                .await?
        } else {
            let connect_opts = SqliteConnectOptions::new()
                .filename(db_path)
                .create_if_missing(true)
                .journal_mode(SqliteJournalMode::Wal)
                .synchronous(SqliteSynchronous::Normal)
                .busy_timeout(Duration::from_secs(5))
                .foreign_keys(true);
            SqlitePoolOptions::new()
                .max_connections(5)
                .connect_with(connect_opts)
                .await?
        };
        if !is_memory {
            fs_perms::restrict_sqlite_sidecars(db_path)?;
        }
        let (events_tx, _) = broadcast::channel(256);
        let engine = Self {
            pool: DbPool::Sqlite(pool),
            events_tx,
            instance_id: uuid::Uuid::new_v4().to_string(),
            shutdown_token: CancellationToken::new(),
        };
        migrations::run_migrations(&engine.pool).await?;
        migrations::seed_defaults_if_empty(&engine, seed_demo_alerts).await?;
        if !is_memory {
            fs_perms::restrict_sqlite_sidecars(db_path)?;
        }
        Ok(engine)
    }

    pub async fn test_postgres_connection(postgres_url: &str) -> Result<(), StorageError> {
        test_postgres_connection(postgres_url).await
    }

    pub async fn test_postgres_connection_with_options(
        postgres_url: &str,
        allow_insecure_certs: bool,
    ) -> Result<(), StorageError> {
        test_postgres_connection_with_options(postgres_url, allow_insecure_certs).await
    }

    pub async fn connect_postgres(postgres_url: &str) -> Result<Self, StorageError> {
        Self::connect_postgres_with_options(postgres_url, None, false).await
    }

    pub async fn connect_postgres_with_options(
        postgres_url: &str,
        events_tx: Option<broadcast::Sender<WorkspaceSyncEvent>>,
        seed_demo_alerts: bool,
    ) -> Result<Self, StorageError> {
        Self::connect_postgres_with_tls_options(postgres_url, events_tx, seed_demo_alerts, false)
            .await
    }

    pub async fn connect_postgres_with_tls_options(
        postgres_url: &str,
        events_tx: Option<broadcast::Sender<WorkspaceSyncEvent>>,
        seed_demo_alerts: bool,
        allow_insecure_certs: bool,
    ) -> Result<Self, StorageError> {
        let bootstrap_opts = pg_tls::build_hardened_pg_connect_options_with_insecure(
            postgres_url,
            allow_insecure_certs,
        )?;
        let bootstrap_pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(6))
            .connect_with(bootstrap_opts)
            .await?;

        let schema_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM information_schema.schemata WHERE schema_name = 'soclens_v4')",
        )
        .fetch_one(&bootstrap_pool)
        .await
        .unwrap_or(false);

        if !schema_exists {
            let schema_res = sqlx::query("CREATE SCHEMA IF NOT EXISTS soclens_v4")
                .execute(&bootstrap_pool)
                .await;
            if let Err(err) = schema_res {
                bootstrap_pool.close().await;
                return Err(migrations::map_ddl_error(StorageError::Sqlx(err)));
            }
        }
        bootstrap_pool.close().await;

        let connect_opts = pg_tls::build_hardened_pg_connect_options_with_insecure(
            postgres_url,
            allow_insecure_certs,
        )?
        .options([
            ("search_path", "soclens_v4"),
            ("statement_timeout", "30000"),
        ]);
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .acquire_timeout(Duration::from_secs(6))
            .idle_timeout(Duration::from_secs(300))
            .max_lifetime(Duration::from_secs(1800))
            .connect_with(connect_opts)
            .await?;
        let tx = events_tx.unwrap_or_else(|| broadcast::channel(256).0);
        let instance_id = uuid::Uuid::new_v4().to_string();
        let shutdown_token = CancellationToken::new();
        let engine = Self {
            pool: DbPool::Postgres(pool.clone()),
            events_tx: tx.clone(),
            instance_id: instance_id.clone(),
            shutdown_token: shutdown_token.clone(),
        };
        migrations::run_migrations(&engine.pool).await?;
        migrations::seed_defaults_if_empty(&engine, seed_demo_alerts).await?;
        drop(pg_pubsub::spawn_pg_listener(
            pool,
            tx,
            instance_id,
            shutdown_token,
        ));
        Ok(engine)
    }

    pub fn cancel_listener(&self) {
        self.shutdown_token.cancel();
    }

    pub async fn shutdown(&self) {
        self.shutdown_token.cancel();
        match &self.pool {
            DbPool::Sqlite(sq) => sq.close().await,
            DbPool::Postgres(pg) => pg.close().await,
        }
    }

    pub fn emit_sync(&self, event_type: &str, scope_type: &str, scope_id: &str, sub_id: &str) {
        let evt = WorkspaceSyncEvent {
            event_type: event_type.to_string(),
            scope_type: scope_type.to_string(),
            scope_id: scope_id.to_string(),
            sub_id: sub_id.to_string(),
            timestamp: Utc::now(),
        };
        let _ = self.events_tx.send(evt.clone());
        if let DbPool::Postgres(pg) = &self.pool {
            let pg_clone = pg.clone();
            let instance_id = self.instance_id.clone();
            tokio::spawn(async move {
                if let Ok(payload) = pg_pubsub::encode_sync_envelope(&instance_id, evt) {
                    let _ = sqlx::query("SELECT pg_notify('soclens_events', $1)")
                        .bind(payload)
                        .execute(&pg_clone)
                        .await;
                }
            });
        }
    }

    pub async fn list_workspaces(&self) -> Result<Vec<WorkspaceProfile>, StorageError> {
        channels_repo::list_workspaces(&self.pool).await
    }

    #[doc(hidden)]
    pub fn new_lazy_postgres_for_test(events_tx: broadcast::Sender<WorkspaceSyncEvent>) -> Self {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy("postgres://soclens_test@127.0.0.1:1/soclens_offline_test")
            .expect("lazy PgPool options valid");
        Self {
            pool: DbPool::Postgres(pool),
            events_tx,
            instance_id: uuid::Uuid::new_v4().to_string(),
            shutdown_token: CancellationToken::new(),
        }
    }

    #[doc(hidden)]
    pub fn instance_id_for_test(&self) -> &str {
        &self.instance_id
    }
}
