use super::*;
use crate::perf::{BatchIngestReport, ChatMessagePage, QueueItemSummary, QueueListOptions};
use chrono::Utc;
use soclens_core::{AlertSource, ChatMessage};
use sqlx::postgres::PgSslMode;
use sqlx::sqlite::SqlitePoolOptions;
use std::io::ErrorKind;
use std::sync::Arc;
use tempfile::TempDir;

async fn pragma_i64(pool: &SqlitePool, sql: &'static str) -> i64 {
    sqlx::query_scalar::<_, i64>(sql)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql} failed: {e}"))
}

async fn pragma_string(pool: &SqlitePool, sql: &'static str) -> String {
    sqlx::query_scalar::<_, String>(sql)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql} failed: {e}"))
}

#[tokio::test]
async fn sqlite_pool_pair_applies_wal_and_tuned_pragmas_on_writer_and_reader() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("soclens-perf.db");
    let pair = SqlitePoolPair::open(&db_path).await.expect("open pair");

    assert!(!pair.is_memory);
    assert_eq!(pair.db_path, db_path);
    assert_eq!(pair.writer.options().get_max_connections(), 1);
    assert_eq!(
        pair.reader.options().get_max_connections(),
        SQLITE_READER_MAX_CONNECTIONS
    );

    assert_eq!(
        pragma_string(&pair.writer, "PRAGMA journal_mode")
            .await
            .to_ascii_lowercase(),
        "wal"
    );
    assert_eq!(pragma_i64(&pair.writer, "PRAGMA synchronous").await, 1);
    assert_eq!(pragma_i64(&pair.writer, "PRAGMA busy_timeout").await, 5000);
    assert_eq!(pragma_i64(&pair.writer, "PRAGMA foreign_keys").await, 1);
    assert_eq!(pragma_i64(&pair.writer, "PRAGMA cache_size").await, -64000);
    assert_eq!(pragma_i64(&pair.writer, "PRAGMA temp_store").await, 2);
    assert_eq!(
        pragma_i64(&pair.writer, "PRAGMA mmap_size").await,
        268_435_456
    );
    assert_eq!(
        pragma_i64(&pair.writer, "PRAGMA wal_autocheckpoint").await,
        1000
    );
    assert_eq!(
        pragma_i64(&pair.writer, "PRAGMA journal_size_limit").await,
        67_108_864
    );

    assert_eq!(pragma_i64(&pair.reader, "PRAGMA query_only").await, 1);
    assert_eq!(pragma_i64(&pair.reader, "PRAGMA cache_size").await, -16000);
    assert_eq!(pragma_i64(&pair.reader, "PRAGMA temp_store").await, 2);
    assert_eq!(
        pragma_i64(&pair.reader, "PRAGMA mmap_size").await,
        268_435_456
    );
    assert_eq!(pragma_i64(&pair.reader, "PRAGMA busy_timeout").await, 5000);
    assert_eq!(pragma_i64(&pair.reader, "PRAGMA foreign_keys").await, 1);

    let writer_dbg = format!("{:?}", pair.writer.connect_options());
    assert!(
        writer_dbg.contains("statement_cache_capacity: 512"),
        "missing statement_cache_capacity(512) in writer opts: {writer_dbg}"
    );
    assert!(
        writer_dbg.contains("optimize_on_close: Enabled { analysis_limit: None }"),
        "missing optimize_on_close(true, None) in writer opts: {writer_dbg}"
    );

    let reader_dbg = format!("{:?}", pair.reader.connect_options());
    assert!(
        reader_dbg.contains("statement_cache_capacity: 512"),
        "missing statement_cache_capacity(512) in reader opts: {reader_dbg}"
    );
    assert!(
        reader_dbg.contains("read_only: true"),
        "missing read_only(true) in reader opts: {reader_dbg}"
    );
    assert!(
        reader_dbg.contains("create_if_missing: false"),
        "reader must not set create_if_missing(true): {reader_dbg}"
    );
    assert!(
        reader_dbg.contains("optimize_on_close: Disabled"),
        "reader must not set optimize_on_close(true, None): {reader_dbg}"
    );
    assert!(
        reader_dbg.contains("\"journal_mode\": None"),
        "reader must not set journal_mode pragma: {reader_dbg}"
    );

    shutdown_sqlite_pair(&pair).await.expect("shutdown pair");
}

#[tokio::test]
async fn reader_pool_rejects_writes_fail_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("readonly-check.db");
    let pair = SqlitePoolPair::open(&db_path).await.expect("open pair");

    sqlx::query("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL)")
        .execute(&pair.writer)
        .await
        .expect("create table");
    sqlx::query("INSERT INTO items (id, label) VALUES (1, 'ok')")
        .execute(&pair.writer)
        .await
        .expect("seed row");

    let label: String = sqlx::query_scalar("SELECT label FROM items WHERE id = 1")
        .fetch_one(&pair.reader)
        .await
        .expect("reader select");
    assert_eq!(label, "ok");

    for stmt in [
        "INSERT INTO items (id, label) VALUES (2, 'blocked')",
        "UPDATE items SET label = 'mutated' WHERE id = 1",
        "CREATE TABLE should_fail (id INTEGER PRIMARY KEY)",
    ] {
        let err = sqlx::query(stmt)
            .execute(&pair.reader)
            .await
            .expect_err("reader must reject write");
        let sqlx::Error::Database(db_err) = err else {
            panic!("expected Database error for `{stmt}`, got: {err:?}");
        };
        let msg = db_err.message().to_ascii_lowercase();
        let code = db_err.code().map(|c| c.to_string()).unwrap_or_default();
        assert!(
            msg.contains("readonly") || code == "8" || code == "1032",
            "expected SQLITE_READONLY for `{stmt}`, got code={code:?} msg={msg:?}"
        );
    }

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM items")
        .fetch_one(&pair.reader)
        .await
        .expect("count");
    assert_eq!(count, 1);

    shutdown_sqlite_pair(&pair).await.expect("shutdown pair");
}

#[tokio::test]
async fn memory_pool_pair_shares_single_connection() {
    let pair = SqlitePoolPair::open(Path::new(":memory:"))
        .await
        .expect("open memory pair");

    assert!(pair.is_memory);
    assert_eq!(pair.db_path, Path::new(":memory:"));
    assert!(Arc::ptr_eq(
        &pair.writer.connect_options(),
        &pair.reader.connect_options()
    ));
    assert_eq!(pair.writer.options().get_min_connections(), 1);
    assert_eq!(pair.writer.options().get_max_connections(), 1);
    assert!(pair.writer.options().get_idle_timeout().is_none());
    assert!(pair.writer.options().get_max_lifetime().is_none());

    let dbg = format!("{:?}", pair.writer.connect_options());
    assert!(
        dbg.contains("statement_cache_capacity: 512"),
        "missing statement_cache_capacity(512) in memory opts: {dbg}"
    );
    assert_eq!(pragma_i64(&pair.writer, "PRAGMA busy_timeout").await, 5000);
    assert_eq!(pragma_i64(&pair.writer, "PRAGMA foreign_keys").await, 1);

    sqlx::query("CREATE TABLE mem_check (id INTEGER PRIMARY KEY, val TEXT NOT NULL)")
        .execute(&pair.writer)
        .await
        .expect("create mem table");
    sqlx::query("INSERT INTO mem_check (id, val) VALUES (7, 'shared')")
        .execute(&pair.writer)
        .await
        .expect("insert mem row");
    let got: String = sqlx::query_scalar("SELECT val FROM mem_check WHERE id = 7")
        .fetch_one(&pair.reader)
        .await
        .expect("read mem row");
    assert_eq!(got, "shared");

    shutdown_sqlite_pair(&pair).await.expect("shutdown memory");
    assert!(pair.writer.is_closed());
    assert!(pair.reader.is_closed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_writers_using_begin_immediate_serialize_without_busy_snapshot() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("concurrent-immediate.db");
    let pair = SqlitePoolPair::open(&db_path).await.expect("open pair");

    sqlx::query("CREATE TABLE counter (id INTEGER PRIMARY KEY, value INTEGER NOT NULL)")
        .execute(&pair.writer)
        .await
        .expect("create counter");
    sqlx::query("INSERT INTO counter (id, value) VALUES (1, 0)")
        .execute(&pair.writer)
        .await
        .expect("seed counter");

    // Open distinct writer pools against the same WAL file so SQLite truly faces
    // concurrent read-modify-write transactions across separate OS connections.
    let mut pools = vec![pair.writer.clone()];
    for _ in 0..3 {
        let extra = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(writer_connect_options(&db_path))
            .await
            .expect("open extra writer");
        pools.push(extra);
    }

    let workers = 8usize;
    let iters = 25usize;
    let mut handles = Vec::with_capacity(workers);
    for worker_idx in 0..workers {
        let pool = pools[worker_idx % pools.len()].clone();
        handles.push(tokio::spawn(async move {
            for _ in 0..iters {
                let mut tx = begin_immediate_sqlite(&pool)
                    .await
                    .expect("begin immediate must not fail with SQLITE_BUSY_SNAPSHOT");
                let cur: i64 = sqlx::query_scalar("SELECT value FROM counter WHERE id = 1")
                    .fetch_one(&mut *tx)
                    .await
                    .expect("select counter");
                tokio::task::yield_now().await;
                sqlx::query("UPDATE counter SET value = ?1 WHERE id = 1")
                    .bind(cur + 1)
                    .execute(&mut *tx)
                    .await
                    .expect("update counter");
                tx.commit().await.expect("commit counter");
            }
        }));
    }

    for handle in handles {
        handle.await.expect("writer task join");
    }

    let final_val: i64 = sqlx::query_scalar("SELECT value FROM counter WHERE id = 1")
        .fetch_one(&pair.reader)
        .await
        .expect("read final counter");
    assert_eq!(final_val, (workers * iters) as i64);

    for extra in pools.into_iter().skip(1) {
        extra.close().await;
    }
    shutdown_sqlite_pair(&pair).await.expect("shutdown pair");
}

#[cfg(unix)]
#[tokio::test]
async fn symlink_db_target_parent_and_sidecar_rejected_fail_closed() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let target = tmp.path().join("real.db");
    std::fs::write(&target, b"untouched").expect("write target");

    let link_db = tmp.path().join("link.db");
    symlink(&target, &link_db).expect("symlink db");
    let err = match SqlitePoolPair::open(&link_db).await {
        Ok(_) => panic!("symlink db target must fail"),
        Err(e) => e,
    };
    match err {
        StorageError::Io(io_err) => assert_eq!(io_err.kind(), ErrorKind::InvalidInput),
        other => panic!("expected InvalidInput Io error, got: {other:?}"),
    }
    assert_eq!(std::fs::read(&target).expect("read target"), b"untouched");

    let dir_as_db = tmp.path().join("dir-target");
    std::fs::create_dir(&dir_as_db).expect("mkdir");
    let err = match SqlitePoolPair::open(&dir_as_db).await {
        Ok(_) => panic!("directory db target must fail"),
        Err(e) => e,
    };
    match err {
        StorageError::Io(io_err) => assert_eq!(io_err.kind(), ErrorKind::InvalidInput),
        other => panic!("expected InvalidInput Io error, got: {other:?}"),
    }

    let real_parent = tmp.path().join("real-parent");
    std::fs::create_dir(&real_parent).expect("mkdir real parent");
    let link_parent = tmp.path().join("link-parent");
    symlink(&real_parent, &link_parent).expect("symlink parent");
    let err = match SqlitePoolPair::open(&link_parent.join("child.db")).await {
        Ok(_) => panic!("symlink parent must fail"),
        Err(e) => e,
    };
    match err {
        StorageError::Io(io_err) => assert_eq!(io_err.kind(), ErrorKind::InvalidInput),
        other => panic!("expected InvalidInput Io error, got: {other:?}"),
    }

    let sidecar_db = tmp.path().join("sidecar.db");
    let sidecar_target = tmp.path().join("wal-target");
    std::fs::write(&sidecar_target, b"keep").expect("write wal target");
    symlink(&sidecar_target, tmp.path().join("sidecar.db-wal")).expect("symlink wal");
    let err = match SqlitePoolPair::open(&sidecar_db).await {
        Ok(_) => panic!("symlink wal sidecar must fail"),
        Err(e) => e,
    };
    match err {
        StorageError::Io(io_err) => assert_eq!(io_err.kind(), ErrorKind::InvalidInput),
        other => panic!("expected InvalidInput Io error, got: {other:?}"),
    }
    assert_eq!(
        std::fs::read(&sidecar_target).expect("read wal target"),
        b"keep"
    );
}

#[tokio::test]
async fn shutdown_sqlite_pair_optimizes_checkpoints_and_restricts_sidecars() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("shutdown-check.db");
    let pair = SqlitePoolPair::open(&db_path).await.expect("open pair");

    sqlx::query("CREATE TABLE events (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
        .execute(&pair.writer)
        .await
        .expect("create events");
    let big_payload = "x".repeat(4096);
    for i in 0..64i64 {
        sqlx::query("INSERT INTO events (id, payload) VALUES (?1, ?2)")
            .bind(i)
            .bind(&big_payload)
            .execute(&pair.writer)
            .await
            .expect("insert event");
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events")
        .fetch_one(&pair.reader)
        .await
        .expect("reader count");
    assert_eq!(count, 64);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644))
            .expect("loosen db perms");
        for suffix in ["-wal", "-shm"] {
            let p = tmp.path().join(format!("shutdown-check.db{suffix}"));
            if p.exists() {
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644))
                    .expect("loosen sidecar perms");
            }
        }
    }

    register_sqlite_perf(
        &pair.writer,
        pair.reader.clone(),
        pair.db_path.clone(),
        pair.is_memory,
        None,
    );
    shutdown_sqlite_pair(&pair).await.expect("shutdown pair");

    assert!(pair.reader.is_closed());
    assert!(pair.writer.is_closed());
    assert!(lookup_sqlite_perf(&pair.writer).is_none());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let db_mode = std::fs::metadata(&db_path)
            .expect("db metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(db_mode, 0o600, "db file must be 0600 after shutdown");
        for suffix in ["-wal", "-shm", "-journal"] {
            let p = tmp.path().join(format!("shutdown-check.db{suffix}"));
            if p.exists() {
                let mode = std::fs::metadata(&p)
                    .expect("sidecar metadata")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "sidecar {suffix} must be 0600 after shutdown");
                if suffix == "-wal" {
                    assert_eq!(
                        std::fs::metadata(&p).expect("wal meta").len(),
                        0,
                        "wal sidecar should be truncated when present"
                    );
                }
            }
        }
    }

    // Re-open read-only and verify all rows survived checkpoint + optimize.
    let reopened = SqlitePoolPair::open(&db_path).await.expect("reopen pair");
    let persisted: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events")
        .fetch_one(&reopened.reader)
        .await
        .expect("reopened count");
    assert_eq!(persisted, 64);
    shutdown_sqlite_pair(&reopened)
        .await
        .expect("shutdown reopened");
}

#[tokio::test]
async fn sqlite_perf_sidecar_registry_is_aba_safe_and_prunes_dead_entries() {
    let pair = SqlitePoolPair::open(Path::new(":memory:"))
        .await
        .expect("open pair");
    let other = SqlitePoolPair::open(Path::new(":memory:"))
        .await
        .expect("open other");

    assert!(lookup_sqlite_perf(&pair.writer).is_none());

    let sentinel: Arc<dyn Any + Send + Sync> = Arc::new(42u64);
    register_sqlite_perf(
        &pair.writer,
        pair.reader.clone(),
        pair.db_path.clone(),
        pair.is_memory,
        Some(sentinel),
    );

    let cloned_writer = pair.writer.clone();
    let (found_reader, found_path, found_mem, found_engine) =
        lookup_sqlite_perf(&cloned_writer).expect("lookup hit");
    assert!(Arc::ptr_eq(
        &found_reader.connect_options(),
        &pair.reader.connect_options()
    ));
    assert_eq!(found_path, Path::new(":memory:"));
    assert!(found_mem);
    let value = found_engine
        .expect("engine present")
        .downcast::<u64>()
        .expect("u64 sentinel");
    assert_eq!(*value, 42);
    assert!(lookup_sqlite_perf(&other.writer).is_none());

    {
        let ephemeral = SqlitePoolPair::open(Path::new(":memory:"))
            .await
            .expect("open ephemeral");
        register_sqlite_perf(
            &ephemeral.writer,
            ephemeral.reader.clone(),
            ephemeral.db_path.clone(),
            ephemeral.is_memory,
            None,
        );
        shutdown_sqlite_pair(&ephemeral)
            .await
            .expect("shutdown ephemeral");
    }

    // Re-registering triggers dead Weak pruning without disturbing live entries.
    register_sqlite_perf(
        &other.writer,
        other.reader.clone(),
        other.db_path.clone(),
        other.is_memory,
        None,
    );
    assert!(lookup_sqlite_perf(&pair.writer).is_some());
    assert!(lookup_sqlite_perf(&other.writer).is_some());

    unregister_sqlite_perf(&pair.writer);
    assert!(lookup_sqlite_perf(&pair.writer).is_none());
    assert!(lookup_sqlite_perf(&other.writer).is_some());

    shutdown_sqlite_pair(&other).await.expect("shutdown other");
    assert!(lookup_sqlite_perf(&other.writer).is_none());
    shutdown_sqlite_pair(&pair).await.expect("shutdown pair");
}

#[test]
fn pg_perf_connect_options_adds_tuning_and_preserves_tls_fail_closed() {
    let remote = build_perf_pg_connect_options(
        "postgres://soclens_test@db.example.com:5432/soclens?sslmode=verify-full",
        false,
    )
    .expect("valid remote tls url");
    assert_eq!(remote.get_application_name(), Some("soclens"));
    assert!(matches!(remote.get_ssl_mode(), PgSslMode::VerifyFull));
    let opts = remote.get_options().expect("pg session options");
    for (k, v) in PERF_PG_SESSION_OPTIONS {
        let needle = format!("-c {k}={v}");
        assert!(opts.contains(&needle), "missing `{needle}` in `{opts}`");
    }
    let dbg = format!("{remote:?}");
    assert!(
        dbg.contains("statement_cache_capacity: 512"),
        "missing statement_cache_capacity(512) in pg opts: {dbg}"
    );

    let upgraded =
        build_perf_pg_connect_options("postgres://soclens_test@db.example.com:5432/soclens", false)
            .expect("omitted sslmode upgrades to verify-full");
    assert!(matches!(upgraded.get_ssl_mode(), PgSslMode::VerifyFull));

    let loopback = build_perf_pg_connect_options(
        "postgres://soclens_test@127.0.0.1:5432/soclens?sslmode=disable",
        false,
    )
    .expect("loopback disable permitted");
    assert_eq!(loopback.get_application_name(), Some("soclens"));
    let loopback_opts = loopback.get_options().expect("loopback options");
    assert!(loopback_opts.contains("-c lock_timeout=5000"));
    assert!(loopback_opts.contains("-c idle_in_transaction_session_timeout=30000"));
    assert!(loopback_opts.contains("-c statement_timeout=30000"));

    for bad_mode in ["disable", "allow", "prefer"] {
        for allow_insecure in [false, true] {
            let url =
                format!("postgres://soclens_test@203.0.113.10:5432/soclens?sslmode={bad_mode}");
            let err = build_perf_pg_connect_options(&url, allow_insecure)
                .expect_err("non-loopback insecure sslmode must be rejected fail-closed");
            assert!(
                matches!(err, StorageError::Validation(_)),
                "expected Validation error for sslmode={bad_mode} allow_insecure={allow_insecure}, got: {err:?}"
            );
        }
    }
}

#[test]
fn shared_perf_dtos_roundtrip_and_omit_heavy_json_fields() {
    let now = Utc::now();
    let summary = QueueItemSummary {
        id: "alert-1".to_string(),
        workspace_id: "ws_default".to_string(),
        source: AlertSource::SplunkEs,
        external_id: "ext-1".to_string(),
        title: "Test alert".to_string(),
        severity: "high".to_string(),
        status: "new".to_string(),
        disposition: "undetermined".to_string(),
        assignee: String::new(),
        tenant_id: "tenant_a".to_string(),
        entities: vec!["203.0.113.5".to_string()],
        summary: "Short summary".to_string(),
        occurred_at: now,
        updated_at: now,
        unread: true,
        source_label: "Splunk ES".to_string(),
        source_category: "siem".to_string(),
        ai_triage: None,
        closeout_note: String::new(),
        closed_at: None,
        closed_by: None,
        fingerprint: "fp-1".to_string(),
        status_label: "New".to_string(),
        disposition_label: "Undetermined".to_string(),
        notes: Vec::new(),
        instance_id: "inst-1".to_string(),
        instance_name: "Primary".to_string(),
    };
    let val = serde_json::to_value(&summary).expect("serialize summary");
    let obj = val.as_object().expect("json object");
    assert!(!obj.contains_key("raw_json"));
    assert!(!obj.contains_key("evidence"));
    assert!(!obj.contains_key("evidence_json"));
    let roundtrip: QueueItemSummary = serde_json::from_value(val).expect("deserialize summary");
    assert_eq!(roundtrip, summary);

    let list_opts = QueueListOptions::default();
    assert!(!list_opts.summary_only);
    assert!(list_opts.limit.is_none());

    let page = ChatMessagePage {
        messages: vec![ChatMessage {
            id: "m1".to_string(),
            scope_type: "channel".to_string(),
            scope_id: "c1".to_string(),
            sub_id: "main".to_string(),
            tenant_id: "tenant_a".to_string(),
            role: "user".to_string(),
            author: "analyst".to_string(),
            content: "hello".to_string(),
            thinking_steps: Vec::new(),
            tool_calls: Vec::new(),
            matched_findings: Vec::new(),
            sigma_card: None,
            learning_proposal: None,
            created_at: now,
        }],
        has_more: true,
        oldest_created_at: Some(now.to_rfc3339()),
        oldest_id: Some("m1".to_string()),
    };
    let page_json = serde_json::to_string(&page).expect("serialize page");
    let page_rt: ChatMessagePage = serde_json::from_str(&page_json).expect("deserialize page");
    assert!(page_rt.has_more);
    assert_eq!(page_rt.messages.len(), 1);

    let report = BatchIngestReport {
        alerts_upserted: 2,
        entities_upserted: 3,
        edges_upserted: 1,
        alert_entity_links_upserted: 4,
        suggestions_upserted: 1,
        suggestions_pruned: 0,
    };
    let report_json = serde_json::to_string(&report).expect("serialize report");
    let report_rt: BatchIngestReport =
        serde_json::from_str(&report_json).expect("deserialize report");
    assert_eq!(report_rt, report);
}
