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
pub mod splunk_catalog;
pub mod static_context_repo;
pub mod swarm_repo;
pub mod swarm_v2_repo;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use soclens_core::WorkspaceProfile;
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    PgPool, SqlitePool,
};
use std::any::Any;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, OnceLock, RwLock, Weak};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{broadcast, Mutex as AsyncMutex};
use tokio_util::sync::CancellationToken;

pub use admin_crypto::AdminSettingsKey;
pub use channels_repo::{
    delete_context_checkpoint, get_context_checkpoint, get_first_user_message_content,
    has_any_chat_message, list_chat_messages_for_tenant, upsert_context_checkpoint,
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
    sqlite_pair: Option<perf::pool_config::SqlitePoolPair>,
    sqlite_fast: Option<Arc<perf::rusqlite_engine::SqliteFastEngine>>,
    shutdown_once: Arc<AsyncMutex<bool>>,
}

struct RegisteredPgOrigin {
    opts: Weak<PgConnectOptions>,
    origin_id: String,
}

fn pg_origin_registry() -> &'static RwLock<HashMap<usize, RegisteredPgOrigin>> {
    static REGISTRY: OnceLock<RwLock<HashMap<usize, RegisteredPgOrigin>>> = OnceLock::new();
    REGISTRY.get_or_init(|| RwLock::new(HashMap::new()))
}

fn register_pg_origin(pool: &PgPool, origin_id: &str) {
    let opts = pool.connect_options();
    let key = Arc::as_ptr(&opts) as usize;
    let mut map = pg_origin_registry()
        .write()
        .unwrap_or_else(|err| err.into_inner());
    map.retain(|_, entry| entry.opts.strong_count() > 0);
    map.insert(
        key,
        RegisteredPgOrigin {
            opts: Arc::downgrade(&opts),
            origin_id: origin_id.to_string(),
        },
    );
}

pub(crate) fn lookup_pg_origin_id(pool: &PgPool) -> Option<String> {
    let opts = pool.connect_options();
    let key = Arc::as_ptr(&opts) as usize;
    let map = pg_origin_registry()
        .read()
        .unwrap_or_else(|err| err.into_inner());
    let entry = map.get(&key)?;
    let upgraded = entry.opts.upgrade()?;
    Arc::ptr_eq(&upgraded, &opts).then(|| entry.origin_id.clone())
}

fn unregister_pg_origin(pool: &PgPool) {
    let opts = pool.connect_options();
    let key = Arc::as_ptr(&opts) as usize;
    let mut map = pg_origin_registry()
        .write()
        .unwrap_or_else(|err| err.into_inner());
    if map.get(&key).is_some_and(|entry| {
        entry
            .opts
            .upgrade()
            .is_some_and(|upgraded| Arc::ptr_eq(&upgraded, &opts))
    }) {
        map.remove(&key);
    }
    map.retain(|_, entry| entry.opts.strong_count() > 0);
}

pub(crate) fn lookup_fast_engine(
    sq: &SqlitePool,
) -> Option<Arc<perf::rusqlite_engine::SqliteFastEngine>> {
    let (_, _, is_memory, fast_any) = perf::pool_config::lookup_sqlite_perf(sq)?;
    if is_memory {
        return None;
    }
    fast_any?
        .downcast::<perf::rusqlite_engine::SqliteFastEngine>()
        .ok()
}

pub(crate) fn lookup_read_pool(sq: &SqlitePool) -> SqlitePool {
    perf::pool_config::lookup_sqlite_perf(sq)
        .map(|(read_pool, _, _, _)| read_pool)
        .unwrap_or_else(|| sq.clone())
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
        let pair = perf::pool_config::SqlitePoolPair::open(db_path).await?;
        let is_memory = pair.is_memory;
        let (events_tx, _) = broadcast::channel(256);
        let mut engine = Self {
            pool: DbPool::Sqlite(pair.writer.clone()),
            events_tx,
            instance_id: uuid::Uuid::new_v4().to_string(),
            shutdown_token: CancellationToken::new(),
            sqlite_pair: Some(pair.clone()),
            sqlite_fast: None,
            shutdown_once: Arc::new(AsyncMutex::new(false)),
        };
        if let Err(err) = migrations::run_migrations(&engine.pool).await {
            let _ = perf::pool_config::shutdown_sqlite_pair(&pair).await;
            return Err(err);
        }
        if let Err(err) = migrations::seed_defaults_if_empty(&engine, seed_demo_alerts).await {
            let _ = perf::pool_config::shutdown_sqlite_pair(&pair).await;
            return Err(err);
        }
        let fast = if is_memory {
            None
        } else {
            let read_size = perf::pool_config::SQLITE_READER_MAX_CONNECTIONS as usize;
            match perf::rusqlite_engine::SqliteFastEngine::open(db_path, read_size) {
                Ok(maybe_fast) => maybe_fast.map(Arc::new),
                Err(err) => {
                    let _ = perf::pool_config::shutdown_sqlite_pair(&pair).await;
                    return Err(err);
                }
            }
        };
        if !is_memory {
            if let Err(err) = fs_perms::restrict_sqlite_sidecars(db_path) {
                if let Some(ref f) = fast {
                    let _ = f.shutdown().await;
                }
                let _ = perf::pool_config::shutdown_sqlite_pair(&pair).await;
                return Err(err);
            }
        }
        perf::pool_config::register_sqlite_perf(
            &pair.writer,
            pair.reader.clone(),
            db_path.to_path_buf(),
            is_memory,
            fast.as_ref()
                .map(|f| Arc::clone(f) as Arc<dyn Any + Send + Sync>),
        );
        engine.sqlite_fast = fast;
        Ok(engine)
    }

    pub fn has_fast_engine(&self) -> bool {
        self.sqlite_fast.is_some()
    }

    pub fn sqlite_fast_engine(&self) -> Option<Arc<perf::rusqlite_engine::SqliteFastEngine>> {
        self.sqlite_fast.clone()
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

        let connect_opts =
            perf::pool_config::build_perf_pg_connect_options(postgres_url, allow_insecure_certs)?;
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
        register_pg_origin(&pool, &instance_id);
        let engine = Self {
            pool: DbPool::Postgres(pool.clone()),
            events_tx: tx.clone(),
            instance_id: instance_id.clone(),
            shutdown_token: shutdown_token.clone(),
            sqlite_pair: None,
            sqlite_fast: None,
            shutdown_once: Arc::new(AsyncMutex::new(false)),
        };
        if let Err(err) = migrations::run_migrations(&engine.pool).await {
            unregister_pg_origin(&pool);
            pool.close().await;
            return Err(err);
        }
        if let Err(err) = migrations::seed_defaults_if_empty(&engine, seed_demo_alerts).await {
            unregister_pg_origin(&pool);
            pool.close().await;
            return Err(err);
        }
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
        let mut completed = self.shutdown_once.lock().await;
        if *completed {
            return;
        }
        self.shutdown_token.cancel();
        if let Some(ref fast) = self.sqlite_fast {
            let _ = fast.shutdown().await;
        }
        if let Some(ref pair) = self.sqlite_pair {
            let _ = perf::pool_config::shutdown_sqlite_pair(pair).await;
        } else {
            match &self.pool {
                DbPool::Sqlite(sq) => {
                    perf::pool_config::unregister_sqlite_perf(sq);
                    sq.close().await;
                }
                DbPool::Postgres(pg) => {
                    unregister_pg_origin(pg);
                    pg.close().await;
                }
            }
        }
        *completed = true;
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
                if let Ok(payload) = perf::pg_fast::encode_origin_pg_notify(&instance_id, evt) {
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
            sqlite_pair: None,
            sqlite_fast: None,
            shutdown_once: Arc::new(AsyncMutex::new(false)),
        }
    }

    #[doc(hidden)]
    pub fn instance_id_for_test(&self) -> &str {
        &self.instance_id
    }
}
