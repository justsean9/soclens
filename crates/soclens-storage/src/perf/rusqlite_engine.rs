//! Hybrid `rusqlite` SQLite engine core: one dedicated single-writer OS thread
//! paired with a bounded read-only connection pool dispatched via `spawn_blocking`.

use crate::{fs_perms, StorageError};
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex as StdMutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex, Notify, RwLock, Semaphore};

const WRITER_THREAD_NAME: &str = "soclens-sqlite-writer";
const WRITER_QUEUE_CAPACITY: usize = 256;
const MIN_READ_POOL_SIZE: usize = 1;
const MAX_READ_POOL_SIZE: usize = 8;
const BUSY_TIMEOUT_MS: u64 = 5_000;
const SHUTDOWN_READER_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const WRITER_PRAGMAS: &str = "PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA cache_size = -64000; PRAGMA temp_store = MEMORY; PRAGMA mmap_size = 268435456; PRAGMA wal_autocheckpoint = 1000; PRAGMA journal_size_limit = 67108864;";
const READER_PRAGMAS: &str = "PRAGMA foreign_keys = ON; PRAGMA query_only = ON; PRAGMA cache_size = -16000; PRAGMA temp_store = MEMORY; PRAGMA mmap_size = 268435456;";

type WriteJob = Box<dyn FnOnce(&mut Connection) + Send + 'static>;

enum WriterCommand {
    Write(WriteJob),
    Shutdown {
        reply: oneshot::Sender<Result<(), StorageError>>,
    },
}

struct ReadPoolState {
    closed: bool,
    conns: Vec<Connection>,
}

struct EngineInner {
    db_path: PathBuf,
    writer_tx: mpsc::Sender<WriterCommand>,
    writer_handle: StdMutex<Option<JoinHandle<()>>>,
    read_pool: Arc<StdMutex<ReadPoolState>>,
    read_semaphore: Arc<Semaphore>,
    read_pool_size: usize,
    active_readers: Arc<AtomicUsize>,
    readers_idle: Arc<Notify>,
    shutting_down: AtomicBool,
    shutdown_gate: RwLock<bool>,
    shutdown_once: AsyncMutex<bool>,
}

struct ActiveReaderGuard {
    count: Arc<AtomicUsize>,
    idle_notify: Arc<Notify>,
}

impl Drop for ActiveReaderGuard {
    fn drop(&mut self) {
        if self.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.idle_notify.notify_waiters();
        }
    }
}

struct PooledReader {
    conn: Option<Connection>,
    pool: Arc<StdMutex<ReadPoolState>>,
}

impl Drop for PooledReader {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            if !conn.is_autocommit() {
                let _ = conn.execute_batch("ROLLBACK;");
            }
            let mut state = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            if !state.closed {
                state.conns.push(conn);
            }
        }
    }
}

/// Thread-safe hybrid SQLite engine backed by a single writer actor thread and
/// a bounded pool of read-only connections.
#[derive(Clone)]
pub struct SqliteFastEngine {
    inner: Arc<EngineInner>,
}

impl SqliteFastEngine {
    /// Open a file-backed `SqliteFastEngine`. Returns `Ok(None)` for `:memory:`
    /// so callers fall back to `sqlx`. Rejects empty paths, `..` traversal,
    /// symlinks, and directories fail-closed via `fs_perms` and `SQLITE_OPEN_NOFOLLOW`.
    pub fn open(db_path: &Path, read_pool_size: usize) -> Result<Option<Self>, StorageError> {
        if db_path == Path::new(":memory:") {
            return Ok(None);
        }
        validate_db_path(db_path)?;
        if let Some(parent) = db_path.parent() {
            fs_perms::ensure_private_dir(parent)?;
        }
        fs_perms::ensure_private_file(db_path)?;

        let (writer_tx, writer_rx) = mpsc::channel::<WriterCommand>(WRITER_QUEUE_CAPACITY);
        let (writer_handle, init_res) = spawn_writer_thread(db_path.to_path_buf(), writer_rx)?;
        if let Err(err) = init_res {
            stop_writer_during_open_failure(writer_tx, writer_handle);
            return Err(err);
        }
        // Harden any WAL/SHM sidecars created during writer init before opening readers.
        if let Err(err) = fs_perms::restrict_sqlite_sidecars(db_path) {
            stop_writer_during_open_failure(writer_tx, writer_handle);
            return Err(err);
        }
        let pool_size = read_pool_size.clamp(MIN_READ_POOL_SIZE, MAX_READ_POOL_SIZE);
        let read_conns = match open_read_pool(db_path, pool_size) {
            Ok(conns) => conns,
            Err(err) => {
                stop_writer_during_open_failure(writer_tx, writer_handle);
                return Err(err);
            }
        };

        Ok(Some(Self {
            inner: Arc::new(EngineInner {
                db_path: db_path.to_path_buf(),
                writer_tx,
                writer_handle: StdMutex::new(Some(writer_handle)),
                read_pool: Arc::new(StdMutex::new(ReadPoolState {
                    closed: false,
                    conns: read_conns,
                })),
                read_semaphore: Arc::new(Semaphore::new(pool_size)),
                read_pool_size: pool_size,
                active_readers: Arc::new(AtomicUsize::new(0)),
                readers_idle: Arc::new(Notify::new()),
                shutting_down: AtomicBool::new(false),
                shutdown_gate: RwLock::new(false),
                shutdown_once: AsyncMutex::new(false),
            }),
        }))
    }

    /// Execute `op` inside a `TransactionBehavior::Immediate` transaction on the
    /// dedicated single-writer OS thread.
    pub async fn write<T, F>(&self, op: F) -> Result<T, StorageError>
    where
        F: FnOnce(&mut rusqlite::Transaction<'_>) -> Result<T, StorageError> + Send + 'static,
        T: Send + 'static,
    {
        if self.is_shut_down() {
            return Err(shut_down_error());
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let job: WriteJob = Box::new(move |conn: &mut Connection| {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_rusqlite_err)?;
                let out = op(&mut tx)?;
                tx.commit().map_err(map_rusqlite_err)?;
                Ok(out)
            }))
            .unwrap_or_else(|_| Err(validation_err("SQLite write task panicked")));
            let _ = reply_tx.send(result);
        });

        let gate = self.inner.shutdown_gate.read().await;
        if *gate {
            return Err(shut_down_error());
        }
        self.inner
            .writer_tx
            .send(WriterCommand::Write(job))
            .await
            .map_err(|_| shut_down_error())?;
        drop(gate);
        reply_rx.await.map_err(|_| shut_down_error())?
    }

    /// Execute `op` on a pooled `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`
    /// connection via `tokio::task::spawn_blocking`.
    pub async fn read<T, F>(&self, op: F) -> Result<T, StorageError>
    where
        F: FnOnce(&Connection) -> Result<T, StorageError> + Send + 'static,
        T: Send + 'static,
    {
        if self.is_shut_down() {
            return Err(shut_down_error());
        }
        let permit = self
            .inner
            .read_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| shut_down_error())?;
        if self.is_shut_down() {
            return Err(shut_down_error());
        }
        self.inner.active_readers.fetch_add(1, Ordering::AcqRel);
        let active_guard = ActiveReaderGuard {
            count: Arc::clone(&self.inner.active_readers),
            idle_notify: Arc::clone(&self.inner.readers_idle),
        };
        if self.is_shut_down() {
            return Err(shut_down_error());
        }

        let pool = Arc::clone(&self.inner.read_pool);
        tokio::task::spawn_blocking(move || {
            // LIFO drop order guarantees conn returns to pool before permit releases.
            let _permit = permit;
            let _active_guard = active_guard;
            let conn = {
                let mut state = pool
                    .lock()
                    .map_err(|_| validation_err("SQLite read pool lock poisoned"))?;
                if state.closed {
                    return Err(shut_down_error());
                }
                state
                    .conns
                    .pop()
                    .ok_or_else(|| validation_err("SQLite read pool exhausted unexpectedly"))?
            };
            let reader = PooledReader {
                conn: Some(conn),
                pool: Arc::clone(&pool),
            };
            op(reader
                .conn
                .as_ref()
                .expect("pooled reader connection present"))
        })
        .await
        .map_err(|_| validation_err("SQLite read task failed"))?
    }

    /// Drain queued writes, run `PRAGMA optimize` and `PRAGMA wal_checkpoint(TRUNCATE)`,
    /// close all connections, and tighten `0600` permissions. Idempotent.
    pub async fn shutdown(&self) -> Result<(), StorageError> {
        let mut completed = self.inner.shutdown_once.lock().await;
        if *completed {
            return Ok(());
        }
        self.inner.shutting_down.store(true, Ordering::Release);
        {
            let mut gate = self.inner.shutdown_gate.write().await;
            *gate = true;
        }
        self.inner.read_semaphore.close();
        let idle_conns = {
            let mut state = self
                .inner
                .read_pool
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            state.closed = true;
            std::mem::take(&mut state.conns)
        };
        drop(idle_conns);

        if tokio::time::timeout(SHUTDOWN_READER_DRAIN_TIMEOUT, async {
            loop {
                let notified = self.inner.readers_idle.notified();
                if self.inner.active_readers.load(Ordering::Acquire) == 0 {
                    break;
                }
                notified.await;
            }
        })
        .await
        .is_err()
        {
            tracing::warn!("Timed out waiting for active SQLite readers to drain during shutdown");
        }

        let mut first_err = self.shutdown_writer().await.err();
        if let Err(err) = fs_perms::restrict_sqlite_sidecars(&self.inner.db_path) {
            first_err.get_or_insert(err);
        }
        *completed = true;
        first_err.map_or(Ok(()), Err)
    }

    async fn shutdown_writer(&self) -> Result<(), StorageError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let mut first_err: Option<StorageError> = None;
        if self
            .inner
            .writer_tx
            .send(WriterCommand::Shutdown { reply: reply_tx })
            .await
            .is_ok()
        {
            match reply_rx.await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => first_err = Some(err),
                Err(_) => {
                    first_err = Some(validation_err(
                        "SQLite writer thread exited before acknowledging shutdown",
                    ));
                }
            }
        } else {
            first_err = Some(validation_err("SQLite writer channel closed unexpectedly"));
        }
        let handle = self
            .inner
            .writer_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = handle {
            let joined = tokio::task::spawn_blocking(move || handle.join()).await;
            if !matches!(joined, Ok(Ok(()))) {
                first_err.get_or_insert_with(|| {
                    validation_err("SQLite writer thread failed to join cleanly")
                });
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    pub fn db_path(&self) -> &Path {
        &self.inner.db_path
    }

    pub fn is_shut_down(&self) -> bool {
        self.inner.shutting_down.load(Ordering::Acquire)
    }

    pub fn read_pool_size(&self) -> usize {
        self.inner.read_pool_size
    }
}

fn validate_db_path(db_path: &Path) -> Result<(), StorageError> {
    if db_path.as_os_str().is_empty() {
        return Err(validation_err("SQLite database path must not be empty"));
    }
    if db_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(validation_err("SQLite database path must not contain '..'"));
    }
    Ok(())
}

fn spawn_writer_thread(
    db_path: PathBuf,
    mut rx: mpsc::Receiver<WriterCommand>,
) -> Result<(JoinHandle<()>, Result<(), StorageError>), StorageError> {
    let (init_tx, init_rx) = std_mpsc::sync_channel::<Result<(), StorageError>>(1);
    let handle = thread::Builder::new()
        .name(WRITER_THREAD_NAME.to_string())
        .spawn(move || {
            let mut conn = match open_writer_connection(&db_path) {
                Ok(c) => {
                    let _ = init_tx.send(Ok(()));
                    c
                }
                Err(err) => {
                    let _ = init_tx.send(Err(err));
                    return;
                }
            };
            while let Some(cmd) = rx.blocking_recv() {
                match cmd {
                    WriterCommand::Write(job) => job(&mut conn),
                    WriterCommand::Shutdown { reply } => {
                        let res = finalize_writer(&conn);
                        drop(conn);
                        let _ = reply.send(res);
                        return;
                    }
                }
            }
        })
        .map_err(StorageError::Io)?;
    let init_res = init_rx
        .recv()
        .unwrap_or_else(|_| Err(validation_err("SQLite writer thread failed during init")));
    Ok((handle, init_res))
}

fn open_writer_connection(db_path: &Path) -> Result<Connection, StorageError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(db_path, flags).map_err(map_rusqlite_err)?;
    conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
        .map_err(map_rusqlite_err)?;
    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
        .map_err(map_rusqlite_err)?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(validation_err(format!(
            "SQLite failed to enter WAL journal mode (got '{mode}')"
        )));
    }
    conn.execute_batch(WRITER_PRAGMAS)
        .map_err(map_rusqlite_err)?;
    conn.set_prepared_statement_cache_capacity(64);
    Ok(conn)
}

fn open_read_pool(db_path: &Path, pool_size: usize) -> Result<Vec<Connection>, StorageError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let mut conns = Vec::with_capacity(pool_size);
    for _ in 0..pool_size {
        let conn = Connection::open_with_flags(db_path, flags).map_err(map_rusqlite_err)?;
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
            .map_err(map_rusqlite_err)?;
        conn.execute_batch(READER_PRAGMAS)
            .map_err(map_rusqlite_err)?;
        let query_only: i64 = conn
            .query_row("PRAGMA query_only;", [], |row| row.get(0))
            .map_err(map_rusqlite_err)?;
        if query_only != 1 {
            return Err(validation_err(
                "SQLite read-only connection failed to enforce query_only = ON",
            ));
        }
        conn.set_prepared_statement_cache_capacity(32);
        conns.push(conn);
    }
    Ok(conns)
}

fn finalize_writer(conn: &Connection) -> Result<(), StorageError> {
    let opt_res = conn.execute_batch("PRAGMA optimize;");
    let ckpt_res = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
        ))
    });
    let mut first_err = opt_res.err().map(map_rusqlite_err);
    match ckpt_res {
        Ok((busy, log_frames, checkpointed_frames)) if busy != 0 => {
            tracing::warn!(
                busy,
                log_frames,
                checkpointed_frames,
                "SQLite WAL truncate checkpoint reported busy frames during shutdown"
            );
        }
        Ok(_) => {}
        Err(err) => {
            first_err.get_or_insert_with(|| map_rusqlite_err(err));
        }
    }
    first_err.map_or(Ok(()), Err)
}

fn stop_writer_during_open_failure(writer_tx: mpsc::Sender<WriterCommand>, handle: JoinHandle<()>) {
    drop(writer_tx);
    let _ = handle.join();
}

fn map_rusqlite_err(err: rusqlite::Error) -> StorageError {
    validation_err(format!("SQLite error: {err}"))
}

fn validation_err(msg: impl Into<String>) -> StorageError {
    StorageError::Validation(msg.into())
}

fn shut_down_error() -> StorageError {
    validation_err("SQLite fast engine is shut down")
}
