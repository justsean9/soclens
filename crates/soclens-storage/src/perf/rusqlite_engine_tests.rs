use super::rusqlite_engine::SqliteFastEngine;
use crate::StorageError;
use rusqlite::{params, Connection, OpenFlags};
use std::fs;
use std::path::Path;
use std::sync::mpsc as std_mpsc;
use std::sync::Arc;
use tempfile::TempDir;

fn open_test_engine(dir: &TempDir, name: &str, readers: usize) -> SqliteFastEngine {
    let db_path = dir.path().join(name);
    SqliteFastEngine::open(&db_path, readers)
        .expect("open should succeed")
        .expect("file-backed db should return Some(engine)")
}

fn db_err(err: rusqlite::Error) -> StorageError {
    StorageError::Validation(format!("test sqlite error: {err}"))
}

#[test]
fn memory_path_returns_none() {
    let res = SqliteFastEngine::open(Path::new(":memory:"), 4).expect("memory path should be Ok");
    assert!(res.is_none(), ":memory: must return Ok(None)");
}

#[test]
fn empty_and_parent_traversal_paths_rejected() {
    let dir = TempDir::new().expect("tempdir");
    let empty_err = SqliteFastEngine::open(Path::new(""), 2)
        .err()
        .expect("empty path must fail closed");
    assert!(
        empty_err.to_string().contains("empty"),
        "unexpected empty path error: {empty_err}"
    );
    let traversal = dir.path().join("sub").join("..").join("escape.db");
    let trav_err = SqliteFastEngine::open(&traversal, 2)
        .err()
        .expect("path containing '..' must fail closed");
    assert!(
        trav_err.to_string().contains(".."),
        "unexpected traversal error: {trav_err}"
    );
}

#[test]
fn symlink_and_directory_paths_rejected() {
    let dir = TempDir::new().expect("tempdir");
    let sub_dir = dir.path().join("is_a_dir.db");
    fs::create_dir(&sub_dir).expect("create dir");
    let dir_err = SqliteFastEngine::open(&sub_dir, 2)
        .err()
        .expect("directory path must fail closed");
    assert!(
        dir_err
            .to_string()
            .to_ascii_lowercase()
            .contains("directory"),
        "unexpected directory error: {dir_err}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let target = dir.path().join("real.db");
        fs::write(&target, b"").expect("create target file");
        let file_link = dir.path().join("link_existing.db");
        symlink(&target, &file_link).expect("create symlink");
        let link_err = SqliteFastEngine::open(&file_link, 2)
            .err()
            .expect("symlink to existing file must fail closed");
        assert!(
            link_err
                .to_string()
                .to_ascii_lowercase()
                .contains("symlink"),
            "unexpected symlink error: {link_err}"
        );

        let dangling_link = dir.path().join("link_dangling.db");
        symlink(dir.path().join("nonexistent.db"), &dangling_link).expect("dangling symlink");
        let dangling_err = SqliteFastEngine::open(&dangling_link, 2)
            .err()
            .expect("dangling symlink must fail closed");
        assert!(
            dangling_err
                .to_string()
                .to_ascii_lowercase()
                .contains("symlink"),
            "unexpected dangling symlink error: {dangling_err}"
        );

        let real_parent = dir.path().join("real_parent");
        fs::create_dir(&real_parent).expect("create real parent");
        let link_parent = dir.path().join("link_parent");
        symlink(&real_parent, &link_parent).expect("symlink parent");
        let parent_err = SqliteFastEngine::open(&link_parent.join("child.db"), 2)
            .err()
            .expect("symlink parent directory must fail closed");
        assert!(
            parent_err
                .to_string()
                .to_ascii_lowercase()
                .contains("symlink"),
            "unexpected symlink parent error: {parent_err}"
        );
    }
}

#[tokio::test]
async fn writer_and_reader_pragmas_and_thread_name_configured() {
    let dir = TempDir::new().expect("tempdir");
    let engine = open_test_engine(&dir, "pragmas.db", 2);
    assert_eq!(engine.db_path(), dir.path().join("pragmas.db").as_path());
    assert!(!engine.is_shut_down());

    let writer_info = engine
        .write(|tx| {
            let thread_name = std::thread::current()
                .name()
                .unwrap_or("<unnamed>")
                .to_string();
            let journal_mode: String = tx
                .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                .map_err(db_err)?;
            let synchronous: i64 = tx
                .query_row("PRAGMA synchronous", [], |r| r.get(0))
                .map_err(db_err)?;
            let busy_timeout: i64 = tx
                .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
                .map_err(db_err)?;
            let foreign_keys: i64 = tx
                .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
                .map_err(db_err)?;
            let cache_size: i64 = tx
                .query_row("PRAGMA cache_size", [], |r| r.get(0))
                .map_err(db_err)?;
            let temp_store: i64 = tx
                .query_row("PRAGMA temp_store", [], |r| r.get(0))
                .map_err(db_err)?;
            let mmap_size: i64 = tx
                .query_row("PRAGMA mmap_size", [], |r| r.get(0))
                .map_err(db_err)?;
            let wal_autocheckpoint: i64 = tx
                .query_row("PRAGMA wal_autocheckpoint", [], |r| r.get(0))
                .map_err(db_err)?;
            let journal_size_limit: i64 = tx
                .query_row("PRAGMA journal_size_limit", [], |r| r.get(0))
                .map_err(db_err)?;

            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v INTEGER NOT NULL);",
            )
            .map_err(db_err)?;
            {
                let mut stmt = tx
                    .prepare_cached("INSERT INTO kv (k, v) VALUES (?1, ?2)")
                    .map_err(db_err)?;
                stmt.execute(params!["alpha", 42]).map_err(db_err)?;
            }

            Ok((
                thread_name,
                journal_mode,
                synchronous,
                busy_timeout,
                foreign_keys,
                cache_size,
                temp_store,
                mmap_size,
                wal_autocheckpoint,
                journal_size_limit,
            ))
        })
        .await
        .expect("writer pragma query should succeed");

    assert_eq!(writer_info.0, "soclens-sqlite-writer");
    assert_eq!(writer_info.1.to_ascii_lowercase(), "wal");
    assert_eq!(writer_info.2, 1, "synchronous must be NORMAL (1)");
    assert_eq!(writer_info.3, 5000, "busy_timeout must be 5000 ms");
    assert_eq!(writer_info.4, 1, "foreign_keys must be ON");
    assert_eq!(writer_info.5, -64_000, "writer cache_size must be -64000");
    assert_eq!(writer_info.6, 2, "temp_store must be MEMORY (2)");
    assert_eq!(writer_info.7, 268_435_456, "mmap_size must be 256 MiB");
    assert_eq!(writer_info.8, 1000, "wal_autocheckpoint must be 1000");
    assert_eq!(
        writer_info.9, 67_108_864,
        "journal_size_limit must be 64 MiB"
    );

    let reader_info = engine
        .read(|conn| {
            let busy_timeout: i64 = conn
                .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
                .map_err(db_err)?;
            let foreign_keys: i64 = conn
                .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
                .map_err(db_err)?;
            let query_only: i64 = conn
                .query_row("PRAGMA query_only", [], |r| r.get(0))
                .map_err(db_err)?;
            let cache_size: i64 = conn
                .query_row("PRAGMA cache_size", [], |r| r.get(0))
                .map_err(db_err)?;
            let temp_store: i64 = conn
                .query_row("PRAGMA temp_store", [], |r| r.get(0))
                .map_err(db_err)?;
            let mmap_size: i64 = conn
                .query_row("PRAGMA mmap_size", [], |r| r.get(0))
                .map_err(db_err)?;
            let val: i64 = conn
                .prepare_cached("SELECT v FROM kv WHERE k = ?1")
                .map_err(db_err)?
                .query_row(params!["alpha"], |r| r.get(0))
                .map_err(db_err)?;
            Ok((
                busy_timeout,
                foreign_keys,
                query_only,
                cache_size,
                temp_store,
                mmap_size,
                val,
            ))
        })
        .await
        .expect("reader pragma query should succeed");

    assert_eq!(reader_info.0, 5000);
    assert_eq!(reader_info.1, 1);
    assert_eq!(reader_info.2, 1, "query_only must be ON");
    assert_eq!(reader_info.3, -16_000, "reader cache_size must be -16000");
    assert_eq!(reader_info.4, 2, "reader temp_store must be MEMORY (2)");
    assert_eq!(
        reader_info.5, 268_435_456,
        "reader mmap_size must be 256 MiB"
    );
    assert_eq!(reader_info.6, 42);

    engine.shutdown().await.expect("shutdown should succeed");
}

#[tokio::test]
async fn writer_uses_immediate_transaction_fk_and_rollback() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("tx.db");
    let engine = open_test_engine(&dir, "tx.db", 1);

    engine
        .write(|tx| {
            tx.execute_batch(
                "CREATE TABLE parents (id INTEGER PRIMARY KEY);
                 CREATE TABLE children (
                     id INTEGER PRIMARY KEY,
                     parent_id INTEGER NOT NULL REFERENCES parents(id)
                 );",
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
        .expect("schema setup");

    // Verify foreign key constraint rejects orphan insert.
    let fk_err = engine
        .write(|tx| {
            tx.execute("INSERT INTO children (id, parent_id) VALUES (1, 999)", [])
                .map_err(db_err)?;
            Ok(())
        })
        .await;
    assert!(fk_err.is_err(), "foreign key violation must fail");

    // Verify error inside closure rolls back earlier insert in the same transaction.
    let rb_err: Result<(), StorageError> = engine
        .write(|tx| {
            tx.execute("INSERT INTO parents (id) VALUES (10)", [])
                .map_err(db_err)?;
            Err(StorageError::Validation("intentional rollback".into()))
        })
        .await;
    assert!(rb_err.is_err());

    let parent_count: i64 = engine
        .read(|conn| {
            conn.query_row("SELECT COUNT(*) FROM parents", [], |r| r.get(0))
                .map_err(db_err)
        })
        .await
        .expect("count parents");
    assert_eq!(parent_count, 0, "rolled-back write must not persist");

    // Verify IMMEDIATE behavior: before any write statement runs in the closure,
    // a second connection with busy_timeout=0 must fail BEGIN IMMEDIATE with BUSY.
    let probe_path = db_path.clone();
    let other_busy = engine
        .write(move |tx| {
            assert!(!tx.is_autocommit(), "writer must be inside a transaction");
            let other = Connection::open_with_flags(
                &probe_path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(db_err)?;
            other
                .busy_timeout(std::time::Duration::from_millis(0))
                .map_err(db_err)?;
            let res = other.execute_batch("BEGIN IMMEDIATE;");
            Ok(res.is_err())
        })
        .await
        .expect("probe immediate lock");
    assert!(
        other_busy,
        "BEGIN IMMEDIATE must already hold the write lock before first statement"
    );

    engine.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn read_pool_rejects_write_sql_fail_closed() {
    let dir = TempDir::new().expect("tempdir");
    let engine = open_test_engine(&dir, "readonly.db", 2);

    engine
        .write(|tx| {
            tx.execute_batch("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL);")
                .map_err(db_err)?;
            Ok(())
        })
        .await
        .expect("create table");

    let create_err = engine
        .read(|conn| {
            conn.execute_batch("CREATE TABLE evil (id INTEGER);")
                .map_err(db_err)?;
            Ok(())
        })
        .await;
    assert!(create_err.is_err(), "read pool must reject CREATE TABLE");

    let insert_err = engine
        .read(|conn| {
            conn.execute("INSERT INTO items (id, label) VALUES (1, 'x')", [])
                .map_err(db_err)?;
            Ok(())
        })
        .await;
    assert!(insert_err.is_err(), "read pool must reject INSERT");

    let bypass_err = engine
        .read(|conn| {
            let _ = conn.execute_batch("PRAGMA query_only = OFF;");
            conn.execute("INSERT INTO items (id, label) VALUES (2, 'bypass')", [])
                .map_err(db_err)?;
            Ok(())
        })
        .await;
    assert!(
        bypass_err.is_err(),
        "SQLITE_OPEN_READ_ONLY must reject writes even after PRAGMA query_only = OFF"
    );

    let count: i64 = engine
        .read(|conn| {
            conn.query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))
                .map_err(db_err)
        })
        .await
        .expect("count items");
    assert_eq!(count, 0);

    engine.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn read_pool_size_is_clamped_to_one_through_eight() {
    let dir = TempDir::new().expect("tempdir");
    let small = open_test_engine(&dir, "small.db", 0);
    assert_eq!(small.read_pool_size(), 1);
    let one: i64 = small
        .read(|conn| conn.query_row("SELECT 1", [], |r| r.get(0)).map_err(db_err))
        .await
        .expect("clamped-to-1 read");
    assert_eq!(one, 1);
    small.shutdown().await.expect("shutdown small");

    let valid = open_test_engine(&dir, "valid.db", 3);
    assert_eq!(valid.read_pool_size(), 3);
    valid.shutdown().await.expect("shutdown valid");

    let large = open_test_engine(&dir, "large.db", 64);
    assert_eq!(large.read_pool_size(), 8);
    let two: i64 = large
        .read(|conn| conn.query_row("SELECT 2", [], |r| r.get(0)).map_err(db_err))
        .await
        .expect("clamped-to-8 read");
    assert_eq!(two, 2);
    large.shutdown().await.expect("shutdown large");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_writers_and_readers_stress_zero_busy() {
    let dir = TempDir::new().expect("tempdir");
    let engine = Arc::new(open_test_engine(&dir, "stress.db", 4));

    engine
        .write(|tx| {
            tx.execute_batch(
                "CREATE TABLE events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    writer_id INTEGER NOT NULL,
                    seq INTEGER NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX idx_events_writer ON events(writer_id);",
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
        .expect("create stress table");

    const WRITERS: i64 = 8;
    const WRITES_PER_WRITER: i64 = 80; // 640 writes
    const READERS: i64 = 16;
    const READS_PER_READER: i64 = 40; // 640 reads (1,280 total ops)

    let mut handles = Vec::new();
    for writer_id in 0..WRITERS {
        let eng = Arc::clone(&engine);
        handles.push(tokio::spawn(async move {
            for seq in 0..WRITES_PER_WRITER {
                eng.write(move |tx| {
                    let mut stmt = tx
                        .prepare_cached(
                            "INSERT INTO events (writer_id, seq, payload) VALUES (?1, ?2, ?3)",
                        )
                        .map_err(db_err)?;
                    let payload = format!("w{writer_id}-s{seq}");
                    stmt.execute(params![writer_id, seq, payload])
                        .map_err(db_err)?;
                    Ok(())
                })
                .await
                .expect("concurrent write must not fail with SQLITE_BUSY");
            }
        }));
    }

    for reader_id in 0..READERS {
        let eng = Arc::clone(&engine);
        handles.push(tokio::spawn(async move {
            let target_writer = reader_id % WRITERS;
            for _ in 0..READS_PER_READER {
                let count = eng
                    .read(move |conn| {
                        let mut stmt = conn
                            .prepare_cached("SELECT COUNT(*) FROM events WHERE writer_id = ?1")
                            .map_err(db_err)?;
                        stmt.query_row(params![target_writer], |r| r.get::<_, i64>(0))
                            .map_err(db_err)
                    })
                    .await
                    .expect("concurrent read must not fail with SQLITE_BUSY");
                assert!((0..=WRITES_PER_WRITER).contains(&count));
            }
        }));
    }

    for h in handles {
        h.await.expect("stress task join");
    }

    let (total_rows, seq_sum): (i64, i64) = engine
        .read(|conn| {
            conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(seq), 0) FROM events",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(db_err)
        })
        .await
        .expect("final verification read");

    let expected_rows = WRITERS * WRITES_PER_WRITER;
    let expected_sum = WRITERS * (WRITES_PER_WRITER * (WRITES_PER_WRITER - 1) / 2);
    assert_eq!(total_rows, expected_rows);
    assert_eq!(seq_sum, expected_sum);

    engine.shutdown().await.expect("shutdown after stress");
}

#[cfg(unix)]
#[tokio::test]
async fn unix_file_and_sidecar_permissions_tightened_to_0600() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().expect("tempdir");
    let nested_dir = dir.path().join("secure_db_dir");
    let db_path = nested_dir.join("perms.db");
    let engine = SqliteFastEngine::open(&db_path, 2)
        .expect("open")
        .expect("file engine");

    engine
        .write(|tx| {
            tx.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);")
                .map_err(db_err)?;
            Ok(())
        })
        .await
        .expect("seed write");

    let dir_mode = fs::metadata(&nested_dir)
        .expect("dir meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700, "parent dir must be 0700");

    // Deliberately widen permissions before shutdown and confirm shutdown tightens back to 0600.
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).expect("widen db perms");
    for suffix in ["-wal", "-shm"] {
        let sidecar = nested_dir.join(format!("perms.db{suffix}"));
        if sidecar.exists() {
            fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o644))
                .expect("widen sidecar perms");
        }
    }

    engine.shutdown().await.expect("shutdown");

    let db_mode = fs::metadata(&db_path)
        .expect("db meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(db_mode, 0o600, "db file must be 0600 after shutdown");
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = nested_dir.join(format!("perms.db{suffix}"));
        if sidecar.exists() {
            let mode = fs::metadata(&sidecar)
                .expect("sidecar meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "sidecar {suffix} must be 0600 after shutdown");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_drains_queued_writes_checkpoints_and_rejects_subsequent_ops() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("drain.db");
    let engine = Arc::new(open_test_engine(&dir, "drain.db", 2));

    engine
        .write(|tx| {
            tx.execute_batch("CREATE TABLE log (id INTEGER PRIMARY KEY);")
                .map_err(db_err)?;
            Ok(())
        })
        .await
        .expect("create table");

    let (entered_tx, entered_rx) = std_mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std_mpsc::sync_channel::<()>(1);

    let eng_blocker = Arc::clone(&engine);
    let blocker = tokio::spawn(async move {
        eng_blocker
            .write(move |tx| {
                let _ = entered_tx.send(());
                release_rx
                    .recv()
                    .map_err(|_| StorageError::Validation("release channel closed".into()))?;
                tx.execute("INSERT INTO log (id) VALUES (0)", [])
                    .map_err(db_err)?;
                Ok(())
            })
            .await
    });

    tokio::task::spawn_blocking(move || entered_rx.recv().expect("blocker entered writer"))
        .await
        .expect("join entered wait");

    // Enqueue 31 additional writes while the writer thread is paused on row 0.
    let mut write_tasks = Vec::new();
    for id in 1..=31_i64 {
        let eng = Arc::clone(&engine);
        write_tasks.push(tokio::spawn(async move {
            eng.write(move |tx| {
                let mut stmt = tx
                    .prepare_cached("INSERT INTO log (id) VALUES (?1)")
                    .map_err(db_err)?;
                stmt.execute(params![id]).map_err(db_err)?;
                Ok(())
            })
            .await
        }));
    }

    // Give tasks a brief window to enqueue into the mpsc channel before shutdown fires.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let eng_shutdown = Arc::clone(&engine);
    let shutdown_task = tokio::spawn(async move { eng_shutdown.shutdown().await });

    // Release the blocker so blocker + all queued writes drain before shutdown finishes.
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    release_tx.send(()).expect("release blocker");

    shutdown_task
        .await
        .expect("join shutdown")
        .expect("shutdown should succeed");
    blocker
        .await
        .expect("join blocker")
        .expect("blocker write should commit");
    for task in write_tasks {
        task.await
            .expect("join queued write")
            .expect("queued write must drain before shutdown");
    }

    assert!(engine.is_shut_down());
    assert!(
        engine.shutdown().await.is_ok(),
        "repeated shutdown must be idempotent"
    );
    assert!(
        engine.write(|_tx| Ok(())).await.is_err(),
        "write after shutdown must fail closed"
    );
    assert!(
        engine.read(|_conn| Ok(())).await.is_err(),
        "read after shutdown must fail closed"
    );

    // Confirm WAL was truncated and all 32 rows persisted cleanly to the main DB file.
    let wal_path = dir.path().join("drain.db-wal");
    if wal_path.exists() {
        let wal_len = fs::metadata(&wal_path).expect("wal meta").len();
        assert_eq!(
            wal_len, 0,
            "wal_checkpoint(TRUNCATE) must truncate WAL to 0 bytes"
        );
    }
    let verify_conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .expect("reopen db read-only");
    let count: i64 = verify_conn
        .query_row("SELECT COUNT(*) FROM log", [], |r| r.get(0))
        .expect("count rows");
    assert_eq!(count, 32, "all queued writes must survive shutdown");
}

#[tokio::test]
async fn writer_and_reader_survive_closure_panic() {
    let dir = TempDir::new().expect("tempdir");
    let engine = open_test_engine(&dir, "panic.db", 1);

    engine
        .write(|tx| {
            tx.execute_batch("CREATE TABLE p (id INTEGER PRIMARY KEY);")
                .map_err(db_err)?;
            Ok(())
        })
        .await
        .expect("create table");

    let write_panic = engine
        .write(|tx| -> Result<(), StorageError> {
            tx.execute("INSERT INTO p (id) VALUES (1)", [])
                .map_err(db_err)?;
            panic!("simulated writer panic");
        })
        .await;
    assert!(write_panic.is_err(), "panicking write must return Err");

    engine
        .write(|tx| {
            tx.execute("INSERT INTO p (id) VALUES (2)", [])
                .map_err(db_err)?;
            Ok(())
        })
        .await
        .expect("writer thread must remain alive after panic");

    let read_panic = engine
        .read(|_conn| -> Result<(), StorageError> {
            panic!("simulated reader panic");
        })
        .await;
    assert!(read_panic.is_err(), "panicking read must return Err");

    let ids: Vec<i64> = engine
        .read(|conn| {
            let mut stmt = conn
                .prepare_cached("SELECT id FROM p ORDER BY id")
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], |r| r.get(0))
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
        .expect("single-connection read pool must recover after panic");
    assert_eq!(
        ids,
        vec![2],
        "panicked write must roll back and row 2 must exist"
    );

    engine.shutdown().await.expect("shutdown");
}
