//! Split SQLite read/write pool configuration, PRAGMA tuning, `BEGIN IMMEDIATE`
//! helpers, ABA-proof per-pool sidecar registry, and hardened PostgreSQL options.

use crate::{fs_perms, StorageError};
use sqlx::{
    postgres::PgConnectOptions,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
    SqlitePool,
};
use std::any::Any;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock, Weak};
use std::time::Duration;

pub const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);
pub const SQLITE_WRITER_CACHE_SIZE: &str = "-64000";
pub const SQLITE_READER_CACHE_SIZE: &str = "-16000";
pub const SQLITE_TEMP_STORE: &str = "MEMORY";
pub const SQLITE_MMAP_SIZE: &str = "268435456";
pub const SQLITE_WAL_AUTOCHECKPOINT: &str = "1000";
pub const SQLITE_JOURNAL_SIZE_LIMIT: &str = "67108864";
pub const SQLITE_STATEMENT_CACHE_CAPACITY: usize = 512;
pub const SQLITE_READER_MAX_CONNECTIONS: u32 = 4;
pub const PG_STATEMENT_CACHE_CAPACITY: usize = 512;
pub const PG_APPLICATION_NAME: &str = "soclens";
pub const PERF_PG_SESSION_OPTIONS: &[(&str, &str)] = &[
    ("search_path", "soclens_v4"),
    ("lock_timeout", "5000"),
    ("idle_in_transaction_session_timeout", "30000"),
    ("statement_timeout", "30000"),
];

/// Split SQLite pool pair keeping writes serialized on one connection and reads
/// isolated on a dedicated `read_only` / `query_only=ON` pool (except `:memory:`).
#[derive(Clone)]
pub struct SqlitePoolPair {
    pub writer: SqlitePool,
    pub reader: SqlitePool,
    pub db_path: PathBuf,
    pub is_memory: bool,
}

/// Sidecar entry bound to a specific `SqlitePool`'s `Arc<SqliteConnectOptions>` identity.
pub struct RegisteredSqlitePerf {
    pub opts: Weak<SqliteConnectOptions>,
    pub read_pool: SqlitePool,
    pub db_path: PathBuf,
    pub is_memory: bool,
    pub fast_engine: Option<Arc<dyn Any + Send + Sync>>,
}

pub type RegisteredSqlitePerfEntry = (
    SqlitePool,
    PathBuf,
    bool,
    Option<Arc<dyn Any + Send + Sync>>,
);

fn sqlite_perf_registry() -> &'static RwLock<HashMap<usize, RegisteredSqlitePerf>> {
    static REGISTRY: OnceLock<RwLock<HashMap<usize, RegisteredSqlitePerf>>> = OnceLock::new();
    REGISTRY.get_or_init(|| RwLock::new(HashMap::new()))
}

fn entry_matches_opts(entry: &RegisteredSqlitePerf, opts: &Arc<SqliteConnectOptions>) -> bool {
    entry.opts.upgrade().is_some_and(|w| Arc::ptr_eq(&w, opts))
}

/// Build hardened, WAL-tuned connect options for the single SQLite writer connection.
pub fn writer_connect_options(db_path: &Path) -> SqliteConnectOptions {
    SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(SQLITE_BUSY_TIMEOUT)
        .foreign_keys(true)
        .pragma("cache_size", SQLITE_WRITER_CACHE_SIZE)
        .pragma("temp_store", SQLITE_TEMP_STORE)
        .pragma("mmap_size", SQLITE_MMAP_SIZE)
        .pragma("wal_autocheckpoint", SQLITE_WAL_AUTOCHECKPOINT)
        .pragma("journal_size_limit", SQLITE_JOURNAL_SIZE_LIMIT)
        .statement_cache_capacity(SQLITE_STATEMENT_CACHE_CAPACITY)
        .optimize_on_close(true, None)
}

/// Build strictly read-only connect options for the SQLite reader pool.
///
/// Intentionally omits `create_if_missing(true)`, `journal_mode(Wal)`, and
/// `optimize_on_close(true, None)` so readers never mutate database state.
pub fn reader_connect_options(db_path: &Path) -> SqliteConnectOptions {
    SqliteConnectOptions::new()
        .filename(db_path)
        .read_only(true)
        .pragma("query_only", "ON")
        .pragma("cache_size", SQLITE_READER_CACHE_SIZE)
        .pragma("temp_store", SQLITE_TEMP_STORE)
        .pragma("mmap_size", SQLITE_MMAP_SIZE)
        .busy_timeout(SQLITE_BUSY_TIMEOUT)
        .foreign_keys(true)
        .statement_cache_capacity(SQLITE_STATEMENT_CACHE_CAPACITY)
}

/// Build connect options for a single shared `:memory:` SQLite connection.
pub fn memory_connect_options() -> SqliteConnectOptions {
    SqliteConnectOptions::new()
        .in_memory(true)
        .busy_timeout(SQLITE_BUSY_TIMEOUT)
        .foreign_keys(true)
        .statement_cache_capacity(SQLITE_STATEMENT_CACHE_CAPACITY)
}

impl SqlitePoolPair {
    /// Open a split SQLite read/write pool pair (or a single 1-connection pool for `:memory:`).
    ///
    /// For file-backed databases, parent/file/sidecar paths are validated and restricted to
    /// owner-only permissions before connecting, and the read-only pool is opened only after
    /// the writer establishes WAL mode and restricts newly created sidecars.
    pub async fn open(db_path: &Path) -> Result<Self, StorageError> {
        let is_memory = db_path == Path::new(":memory:");
        if is_memory {
            let pool = SqlitePoolOptions::new()
                .min_connections(1)
                .max_connections(1)
                .idle_timeout(None)
                .max_lifetime(None)
                .connect_with(memory_connect_options())
                .await?;
            return Ok(Self {
                writer: pool.clone(),
                reader: pool,
                db_path: db_path.to_path_buf(),
                is_memory: true,
            });
        }

        if db_path.as_os_str().is_empty()
            || db_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(StorageError::Validation(
                "SQLite database path must be non-empty and must not contain '..'.".into(),
            ));
        }

        if let Some(parent) = db_path.parent() {
            fs_perms::ensure_private_dir(parent)?;
        }
        fs_perms::ensure_private_file(db_path)?;
        fs_perms::restrict_sqlite_sidecars(db_path)?;

        let writer = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(writer_connect_options(db_path))
            .await?;

        if let Err(err) = sqlx::query("SELECT 1").execute(&writer).await {
            writer.close().await;
            return Err(err.into());
        }
        if let Err(err) = fs_perms::restrict_sqlite_sidecars(db_path) {
            writer.close().await;
            return Err(err);
        }

        let reader = match SqlitePoolOptions::new()
            .max_connections(SQLITE_READER_MAX_CONNECTIONS)
            .connect_with(reader_connect_options(db_path))
            .await
        {
            Ok(pool) => pool,
            Err(err) => {
                writer.close().await;
                return Err(err.into());
            }
        };

        Ok(Self {
            writer,
            reader,
            db_path: db_path.to_path_buf(),
            is_memory: false,
        })
    }
}

/// Acquire a SQLite transaction immediately via `BEGIN IMMEDIATE` to serialize writers
/// upfront and avoid `SQLITE_BUSY_SNAPSHOT` on read-modify-write sequences.
pub async fn begin_immediate_sqlite(
    sq: &SqlitePool,
) -> Result<sqlx::Transaction<'static, sqlx::Sqlite>, StorageError> {
    Ok(sq.begin_with("BEGIN IMMEDIATE").await?)
}

/// Cleanly optimize, checkpoint, close, and re-restrict permissions on a `SqlitePoolPair`.
pub async fn shutdown_sqlite_pair(pair: &SqlitePoolPair) -> Result<(), StorageError> {
    unregister_sqlite_perf(&pair.writer);
    if pair.is_memory {
        pair.writer.close().await;
        return Ok(());
    }

    let optimize_res = sqlx::query("PRAGMA optimize").execute(&pair.writer).await;
    let checkpoint_res = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(&pair.writer)
        .await;

    pair.reader.close().await;
    pair.writer.close().await;

    fs_perms::restrict_sqlite_sidecars(&pair.db_path)?;
    optimize_res?;
    checkpoint_res?;
    Ok(())
}

/// Register sidecar metadata for a SQLite writer pool, pruning any dead entries.
pub fn register_sqlite_perf(
    writer: &SqlitePool,
    read_pool: SqlitePool,
    db_path: PathBuf,
    is_memory: bool,
    fast_engine: Option<Arc<dyn Any + Send + Sync>>,
) {
    let opts = writer.connect_options();
    let key = Arc::as_ptr(&opts) as usize;
    let mut map = sqlite_perf_registry()
        .write()
        .unwrap_or_else(|err| err.into_inner());
    map.retain(|_, entry| entry.opts.strong_count() > 0);
    map.insert(
        key,
        RegisteredSqlitePerf {
            opts: Arc::downgrade(&opts),
            read_pool,
            db_path,
            is_memory,
            fast_engine,
        },
    );
}

/// Look up sidecar metadata for a SQLite writer pool using ABA-safe `Arc::ptr_eq`.
pub fn lookup_sqlite_perf(writer: &SqlitePool) -> Option<RegisteredSqlitePerfEntry> {
    let opts = writer.connect_options();
    let key = Arc::as_ptr(&opts) as usize;
    let map = sqlite_perf_registry()
        .read()
        .unwrap_or_else(|err| err.into_inner());
    let entry = map.get(&key)?;
    if !entry_matches_opts(entry, &opts) {
        return None;
    }
    Some((
        entry.read_pool.clone(),
        entry.db_path.clone(),
        entry.is_memory,
        entry.fast_engine.clone(),
    ))
}

/// Remove sidecar metadata for a SQLite writer pool if its options identity still matches.
pub fn unregister_sqlite_perf(writer: &SqlitePool) {
    let opts = writer.connect_options();
    let key = Arc::as_ptr(&opts) as usize;
    let mut map = sqlite_perf_registry()
        .write()
        .unwrap_or_else(|err| err.into_inner());
    if map
        .get(&key)
        .is_some_and(|entry| entry_matches_opts(entry, &opts))
    {
        map.remove(&key);
    }
    map.retain(|_, entry| entry.opts.strong_count() > 0);
}

/// Build hardened PostgreSQL connect options with statement caching and session timeouts.
///
/// Delegates TLS validation to `crate::pg_tls::build_hardened_pg_connect_options_with_insecure`
/// so non-loopback `sslmode=disable`/`allow`/`prefer` remain rejected fail-closed.
pub fn build_perf_pg_connect_options(
    postgres_url: &str,
    allow_insecure_certs: bool,
) -> Result<PgConnectOptions, StorageError> {
    let opts = crate::pg_tls::build_hardened_pg_connect_options_with_insecure(
        postgres_url,
        allow_insecure_certs,
    )?;
    Ok(opts
        .statement_cache_capacity(PG_STATEMENT_CACHE_CAPACITY)
        .application_name(PG_APPLICATION_NAME)
        .options(PERF_PG_SESSION_OPTIONS.iter().copied()))
}

#[cfg(test)]
#[path = "pool_config_tests.rs"]
mod tests;
