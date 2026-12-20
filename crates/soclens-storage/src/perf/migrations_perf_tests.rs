use super::*;
use crate::{DbPool, StorageError};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::Row;
use std::collections::HashSet;
use std::time::Duration;
use tempfile::TempDir;

async fn open_file_sqlite_rw_and_ro(dir: &TempDir) -> (SqlitePool, SqlitePool) {
    let db_path = dir.path().join("perf_mig_test.db");
    let rw_opts = SqliteConnectOptions::new()
        .filename(&db_path)
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5))
        .foreign_keys(true);
    let rw = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(rw_opts)
        .await
        .expect("open rw sqlite");
    sqlx::query("SELECT 1").execute(&rw).await.unwrap();

    let ro_opts = SqliteConnectOptions::new()
        .filename(&db_path)
        .read_only(true)
        .pragma("query_only", "ON")
        .busy_timeout(Duration::from_secs(5));
    let ro = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(ro_opts)
        .await
        .expect("open ro sqlite");
    (rw, ro)
}

async fn open_memory_sqlite() -> SqlitePool {
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("open memory sqlite")
}

async fn seed_pre_v7_schema(sq: &SqlitePool) {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)",
    )
    .execute(sq)
    .await
    .unwrap();
    for v in 1..=6 {
        sqlx::query(
            "INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?1, 'v_pre', '2026-01-01T00:00:00Z')",
        )
        .bind(v)
        .execute(sq)
        .await
        .unwrap();
    }
    for ddl in [
        "CREATE TABLE IF NOT EXISTS queue_items (id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, source TEXT NOT NULL, external_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, status TEXT NOT NULL, tenant_id TEXT NOT NULL DEFAULT 'global', entities_json TEXT NOT NULL DEFAULT '[]', summary TEXT NOT NULL DEFAULT '', occurred_at TEXT NOT NULL, updated_at TEXT NOT NULL, unread INTEGER NOT NULL DEFAULT 1)",
        "CREATE TABLE IF NOT EXISTS soc_learnings (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'global', status TEXT NOT NULL DEFAULT 'pending', pinned INTEGER NOT NULL DEFAULT 0, fingerprint TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS soc_entities (entity_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'global', entity_type TEXT NOT NULL, canonical_name TEXT NOT NULL, sighting_count BIGINT NOT NULL DEFAULT 1, last_seen_at TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS chat_messages (id TEXT PRIMARY KEY, scope_type TEXT NOT NULL, scope_id TEXT NOT NULL, sub_id TEXT NOT NULL, tenant_id TEXT NOT NULL DEFAULT 'global', created_at TEXT NOT NULL)",
    ] {
        sqlx::query(ddl).execute(sq).await.unwrap();
    }
}

async fn insert_queue_item(
    sq: &SqlitePool,
    id: &str,
    tenant_id: &str,
    external_id: &str,
    title: &str,
    summary: &str,
    entities_json: &str,
) {
    sqlx::query(
        "INSERT INTO queue_items (id, workspace_id, source, external_id, title, severity, status, tenant_id, entities_json, summary, occurred_at, updated_at)
         VALUES (?1, 'ws_default', 'demo', ?2, ?3, 'high', 'new', ?4, ?5, ?6, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
    )
    .bind(id)
    .bind(external_id)
    .bind(title)
    .bind(tenant_id)
    .bind(entities_json)
    .bind(summary)
    .execute(sq)
    .await
    .expect("insert queue item");
}

fn fresh_post_v6_sqlite_ddl() -> Vec<&'static str> {
    vec![
        "CREATE TABLE queue_items (
            id TEXT PRIMARY KEY,
            workspace_id TEXT NOT NULL,
            source TEXT NOT NULL,
            external_id TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            disposition TEXT NOT NULL DEFAULT 'undetermined',
            assignee TEXT NOT NULL DEFAULT '',
            tenant_id TEXT NOT NULL DEFAULT 'global',
            entities_json TEXT NOT NULL DEFAULT '[]',
            summary TEXT NOT NULL DEFAULT '',
            raw_json TEXT NOT NULL DEFAULT '{}',
            occurred_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            unread INTEGER NOT NULL DEFAULT 1,
            source_label TEXT NOT NULL DEFAULT '',
            source_category TEXT NOT NULL DEFAULT '',
            ai_triage_json TEXT NOT NULL DEFAULT '',
            evidence_json TEXT NOT NULL DEFAULT '',
            closeout_note TEXT NOT NULL DEFAULT '',
            closed_at TEXT,
            closed_by TEXT,
            fingerprint TEXT NOT NULL DEFAULT '',
            status_label TEXT NOT NULL DEFAULT '',
            disposition_label TEXT NOT NULL DEFAULT '',
            notes_json TEXT NOT NULL DEFAULT '[]',
            instance_id TEXT NOT NULL DEFAULT '',
            instance_name TEXT NOT NULL DEFAULT ''
        )",
        "CREATE TABLE soc_learnings (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL DEFAULT 'global',
            tenant_field TEXT NOT NULL DEFAULT '',
            tenant_scope TEXT NOT NULL DEFAULT 'global',
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            lesson TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            source TEXT NOT NULL DEFAULT 'chat',
            tags_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL,
            fingerprint TEXT NOT NULL DEFAULT '',
            confidence REAL NOT NULL DEFAULT 0.75,
            seen_count INTEGER NOT NULL DEFAULT 1,
            use_count INTEGER NOT NULL DEFAULT 0,
            pinned INTEGER NOT NULL DEFAULT 0,
            expires_at TEXT,
            updated_at TEXT,
            linked_entities_json TEXT NOT NULL DEFAULT '[]',
            predicates_json TEXT NOT NULL DEFAULT '[]'
        )",
        "CREATE TABLE soc_entities (
            entity_id TEXT PRIMARY KEY,
            entity_type TEXT NOT NULL,
            canonical_name TEXT NOT NULL,
            display_name TEXT NOT NULL,
            tenant_id TEXT NOT NULL DEFAULT 'global',
            aliases_json TEXT NOT NULL DEFAULT '[]',
            attributes_json TEXT NOT NULL DEFAULT '{}',
            source TEXT NOT NULL DEFAULT 'alert',
            confidence REAL NOT NULL DEFAULT 0.85,
            sighting_count BIGINT NOT NULL DEFAULT 1,
            risk_level TEXT NOT NULL DEFAULT 'neutral',
            priority TEXT NOT NULL DEFAULT 'unknown',
            category_tags_json TEXT NOT NULL DEFAULT '[]',
            bunit TEXT NOT NULL DEFAULT '',
            owner TEXT NOT NULL DEFAULT '',
            mapping_status TEXT NOT NULL DEFAULT 'unmapped',
            source_platforms_json TEXT NOT NULL DEFAULT '[]',
            first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL
        )",
        "CREATE TABLE chat_messages (
            id TEXT PRIMARY KEY,
            scope_type TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            sub_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL DEFAULT 'global',
            role TEXT NOT NULL,
            author TEXT NOT NULL,
            content TEXT NOT NULL,
            thinking_steps_json TEXT NOT NULL DEFAULT '[]',
            tool_calls_json TEXT NOT NULL DEFAULT '[]',
            matched_findings_json TEXT NOT NULL DEFAULT '[]',
            sigma_card_json TEXT,
            learning_proposal_json TEXT,
            created_at TEXT NOT NULL
        )",
    ]
}

async fn sqlite_objects(sq: &SqlitePool, kind: &str) -> HashSet<String> {
    let rows = sqlx::query("SELECT name FROM sqlite_master WHERE type = ?1")
        .bind(kind)
        .fetch_all(sq)
        .await
        .expect("query sqlite_master");
    rows.into_iter()
        .map(|r| r.get::<String, _>("name"))
        .collect()
}

#[tokio::test]
async fn is_applied_is_read_only_under_query_only_before_and_after_migration() {
    let dir = TempDir::new().unwrap();
    let (rw, ro) = open_file_sqlite_rw_and_ro(&dir).await;
    let rw_pool = DbPool::Sqlite(rw.clone());
    let ro_pool = DbPool::Sqlite(ro.clone());

    // Brand new DB without schema_migrations must still return Ok(false) under query_only.
    assert!(!is_applied(&ro_pool).await.unwrap());

    // Confirm query_only truly rejects writes on the reader pool.
    let write_err = sqlx::query("CREATE TABLE should_fail (id TEXT PRIMARY KEY)")
        .execute(&ro)
        .await
        .unwrap_err();
    let err_msg = write_err.to_string().to_lowercase();
    assert!(
        err_msg.contains("readonly") || err_msg.contains("read-only"),
        "expected read-only rejection, got: {write_err}"
    );

    // After v6 migrations, schema_migrations exists but v7 is still not applied.
    seed_pre_v7_schema(&rw).await;
    assert!(!is_applied(&ro_pool).await.unwrap());

    // Apply v7 and verify read-only probe returns Ok(true).
    run_migrations(&rw_pool).await.unwrap();
    assert!(is_applied(&ro_pool).await.unwrap());
}

#[tokio::test]
async fn run_migrations_creates_objects_backfills_syncs_triggers_and_is_idempotent() {
    let sq = open_memory_sqlite().await;
    let pool = DbPool::Sqlite(sq.clone());
    seed_pre_v7_schema(&sq).await;

    // Seed pre-v7 alerts including mixed-case entities, duplicates, empty tenant, and malformed JSON.
    insert_queue_item(
        &sq,
        "alert_1",
        "Contoso-Prod",
        "ES-1001",
        "Encoded PowerShell Staging",
        "winword spawned powershell",
        r#"["WIN-WKS-042.contoso.example","win-wks-042.contoso.example","203.0.113.42","  "]"#,
    )
    .await;
    insert_queue_item(
        &sq,
        "alert_2",
        "",
        "S1-2002",
        "LSASS Dump Attempt",
        "comsvcs minidump observed",
        r#"not-valid-json"#,
    )
    .await;

    run_migrations(&pool).await.unwrap();
    assert!(is_applied(&pool).await.unwrap());

    let tables = sqlite_objects(&sq, "table").await;
    assert!(tables.contains("alert_entities"), "tables: {tables:?}");
    assert!(tables.contains("queue_items_fts"), "tables: {tables:?}");

    let triggers = sqlite_objects(&sq, "trigger").await;
    for expected in [
        "queue_items_fts_ai",
        "queue_items_fts_ad",
        "queue_items_fts_au",
    ] {
        assert!(triggers.contains(expected), "missing trigger {expected}");
    }

    let indexes = sqlite_objects(&sq, "index").await;
    for expected in [
        "idx_alert_entities_tenant_entity_alert",
        "idx_alert_entities_alert",
        "idx_queue_items_ws_occurred_id_desc",
        "idx_queue_items_tenant_lc_occurred",
        "idx_queue_items_ws_tenant_lc_status_lc",
        "idx_soc_learnings_tenant_lc_status_lc_created",
        "idx_soc_learnings_tenant_lc_fp",
        "idx_soc_entities_tenant_lc_type_name_lc",
        "idx_soc_entities_tenant_lc_sighting",
        "idx_chat_messages_scope_tenant_created_id_desc",
        "idx_chat_messages_scope_tenant_lc_created",
    ] {
        assert!(
            indexes.contains(expected),
            "missing index {expected}; got {indexes:?}"
        );
    }

    // Verify backfilled alert_entities deduplicated and normalized tenant_id.
    let entity_rows = sqlx::query(
        "SELECT alert_id, tenant_id, entity_value, entity_lower FROM alert_entities ORDER BY alert_id, entity_lower",
    )
    .fetch_all(&sq)
    .await
    .unwrap();
    assert_eq!(entity_rows.len(), 2);
    assert_eq!(entity_rows[0].get::<String, _>("alert_id"), "alert_1");
    assert_eq!(entity_rows[0].get::<String, _>("tenant_id"), "contoso-prod");
    assert_eq!(
        entity_rows[0].get::<String, _>("entity_lower"),
        "203.0.113.42"
    );
    assert_eq!(
        entity_rows[1].get::<String, _>("entity_lower"),
        "win-wks-042.contoso.example"
    );

    // Verify FTS5 backfill matches alert_1 and alert_2.
    let q1 = sanitize_fts5_match_query("PowerShell").unwrap();
    let hit_ids: Vec<String> = sqlx::query_scalar(
        "SELECT q.id FROM queue_items_fts f JOIN queue_items q ON q.rowid = f.rowid WHERE queue_items_fts MATCH ?1",
    )
    .bind(&q1)
    .fetch_all(&sq)
    .await
    .unwrap();
    assert_eq!(hit_ids, vec!["alert_1"]);

    // Insert trigger sync.
    insert_queue_item(
        &sq,
        "alert_3",
        "fabrikam-eu",
        "ES-3003",
        "Kerberoasting Spike",
        "unusual rc4 tgs requests",
        r#"["dc-01.fabrikam.example"]"#,
    )
    .await;
    let q_kerb = sanitize_fts5_match_query("Kerberoasting").unwrap();
    let hit_ids: Vec<String> = sqlx::query_scalar(
        "SELECT q.id FROM queue_items_fts f JOIN queue_items q ON q.rowid = f.rowid WHERE queue_items_fts MATCH ?1",
    )
    .bind(&q_kerb)
    .fetch_all(&sq)
    .await
    .unwrap();
    assert_eq!(hit_ids, vec!["alert_3"]);

    // Non-indexed column update preserves FTS5 entry.
    sqlx::query("UPDATE queue_items SET unread = 0 WHERE id = 'alert_3'")
        .execute(&sq)
        .await
        .unwrap();
    let still_found: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM queue_items_fts WHERE queue_items_fts MATCH ?1")
            .bind(&q_kerb)
            .fetch_one(&sq)
            .await
            .unwrap();
    assert_eq!(still_found, 1);

    // Indexed column update replaces old term with new term.
    sqlx::query("UPDATE queue_items SET title = 'Golden Ticket Forgery' WHERE id = 'alert_3'")
        .execute(&sq)
        .await
        .unwrap();
    let old_hits: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM queue_items_fts WHERE queue_items_fts MATCH ?1")
            .bind(&q_kerb)
            .fetch_one(&sq)
            .await
            .unwrap();
    assert_eq!(old_hits, 0);
    let q_golden = sanitize_fts5_match_query("Golden Ticket").unwrap();
    let new_hits: Vec<String> = sqlx::query_scalar(
        "SELECT q.id FROM queue_items_fts f JOIN queue_items q ON q.rowid = f.rowid WHERE queue_items_fts MATCH ?1",
    )
    .bind(&q_golden)
    .fetch_all(&sq)
    .await
    .unwrap();
    assert_eq!(new_hits, vec!["alert_3"]);

    // Delete trigger removes entry from FTS5.
    sqlx::query("DELETE FROM queue_items WHERE id = 'alert_3'")
        .execute(&sq)
        .await
        .unwrap();
    let after_del: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM queue_items_fts WHERE queue_items_fts MATCH ?1")
            .bind(&q_golden)
            .fetch_one(&sq)
            .await
            .unwrap();
    assert_eq!(after_del, 0);

    // Repeated run_migrations must be strictly idempotent.
    let fts_count_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM queue_items_fts")
        .fetch_one(&sq)
        .await
        .unwrap();
    let ae_count_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alert_entities")
        .fetch_one(&sq)
        .await
        .unwrap();
    run_migrations(&pool).await.unwrap();
    let fts_count_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM queue_items_fts")
        .fetch_one(&sq)
        .await
        .unwrap();
    let ae_count_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alert_entities")
        .fetch_one(&sq)
        .await
        .unwrap();
    let mig_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM schema_migrations WHERE version = ?1")
            .bind(MIGRATION_V7_VERSION)
            .fetch_one(&sq)
            .await
            .unwrap();
    assert_eq!(MIGRATION_V7_VERSION, 7);
    assert_eq!(
        MIGRATION_V7_NAME,
        "storage_perf_v7_indexes_fts_alert_entities"
    );
    assert_eq!(fts_count_before, 2);
    assert_eq!(fts_count_after, 2);
    assert_eq!(ae_count_after, ae_count_before);
    assert_eq!(mig_rows, 1);
}

#[test]
fn postgres_ddl_has_gin_tsvector_alert_entities_fillfactor_and_no_extensions() {
    assert!(!PG_MIGRATION_V7_STATEMENTS.is_empty());
    let joined = PG_MIGRATION_V7_STATEMENTS.join("\n");
    let lower = joined.to_lowercase();

    assert!(lower.contains("create table if not exists alert_entities"));
    assert!(lower.contains("idx_alert_entities_tenant_entity_alert"));
    assert!(lower.contains("idx_alert_entities_alert"));
    assert!(lower.contains("idx_queue_items_search_tsv"));
    assert!(lower.contains("using gin"));
    assert!(lower.contains("to_tsvector('simple'"));
    assert!(lower.contains("coalesce(title,'')"));
    assert!(lower.contains("coalesce(summary,'')"));
    assert!(lower.contains("coalesce(entities_json,'')"));
    assert!(lower.contains("coalesce(external_id,'')"));
    assert!(lower.contains("alter table chat_live_states set (fillfactor = 70)"));

    for idx in [
        "idx_queue_items_ws_occurred_id_desc",
        "idx_queue_items_tenant_lc_occurred",
        "idx_queue_items_ws_tenant_lc_status_lc",
        "idx_soc_learnings_tenant_lc_status_lc_created",
        "idx_soc_learnings_tenant_lc_fp",
        "idx_soc_entities_tenant_lc_type_name_lc",
        "idx_soc_entities_tenant_lc_sighting",
        "idx_chat_messages_scope_tenant_created_id_desc",
        "idx_chat_messages_scope_tenant_lc_created",
    ] {
        assert!(lower.contains(idx), "PG DDL missing index {idx}");
    }

    assert!(!lower.contains("create extension"));
    assert!(!lower.contains("pg_trgm"));
    assert!(!lower.contains("concurrently"));
}

#[tokio::test]
async fn sanitize_fts5_match_query_neutralizes_operators_and_fails_closed() {
    for bad in [
        "",
        "   \t\r\n  ",
        "***",
        "\"\"\"",
        "() ^ :",
        "\u{200b}\u{202e}\u{e0001}",
        "a b c d e f g h i",
    ] {
        let err = sanitize_fts5_match_query(bad).unwrap_err();
        assert!(
            matches!(err, StorageError::Validation(_)),
            "expected Validation error for {bad:?}, got {err:?}"
        );
    }

    let oversized = "a".repeat(257);
    assert!(matches!(
        sanitize_fts5_match_query(&oversized),
        Err(StorageError::Validation(_))
    ));
    let oversized_ws = " ".repeat(257);
    assert!(matches!(
        sanitize_fts5_match_query(&oversized_ws),
        Err(StorageError::Validation(_))
    ));

    assert_eq!(sanitize_fts5_match_query("OR").unwrap(), "\"OR\"");
    assert_eq!(sanitize_fts5_match_query("NOT").unwrap(), "\"NOT\"");
    assert_eq!(sanitize_fts5_match_query("NEAR/3").unwrap(), "\"NEAR/3\"");
    assert_eq!(
        sanitize_fts5_match_query("foo* bar").unwrap(),
        "\"foo*\" \"bar\""
    );
    assert_eq!(
        sanitize_fts5_match_query("title:powershell").unwrap(),
        "\"title:powershell\""
    );
    assert_eq!(
        sanitize_fts5_match_query("\"unmatched quote").unwrap(),
        "\"unmatched\" \"quote\""
    );
    assert_eq!(
        sanitize_fts5_match_query("a\u{200b}b\x07c").unwrap(),
        "\"abc\""
    );

    // Prove in real SQLite FTS5 that operator injection is strictly neutralized.
    let sq = open_memory_sqlite().await;
    run_fresh_sqlite_bootstrap_in_tx(&sq, &fresh_post_v6_sqlite_ddl())
        .await
        .unwrap();
    insert_queue_item(
        &sq,
        "a1",
        "tenant-a",
        "EXT-1",
        "PowerShell Script",
        "normal alpha summary",
        "[]",
    )
    .await;
    insert_queue_item(
        &sq,
        "a2",
        "tenant-a",
        "EXT-2",
        "Benign Task",
        "foobar beta summary",
        "[]",
    )
    .await;

    for injected in [
        "foo*",
        "alpha OR beta",
        "alpha NOT beta",
        "title:alpha",
        "\"unmatched OR beta",
        "NEAR/2",
        "^alpha",
        "(alpha)",
    ] {
        let safe = sanitize_fts5_match_query(injected).unwrap();
        let res = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM queue_items_fts WHERE queue_items_fts MATCH ?1",
        )
        .bind(&safe)
        .fetch_one(&sq)
        .await;
        assert!(
            res.is_ok(),
            "sanitized query {safe} failed in FTS5: {res:?}"
        );
    }

    // Prefix wildcard "foo*" must NOT match "foobar".
    let prefix_safe = sanitize_fts5_match_query("foo*").unwrap();
    let prefix_hits: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM queue_items_fts WHERE queue_items_fts MATCH ?1")
            .bind(&prefix_safe)
            .fetch_one(&sq)
            .await
            .unwrap();
    assert_eq!(prefix_hits, 0);

    // Column filter "title:alpha" must NOT match summary-only "alpha".
    let col_safe = sanitize_fts5_match_query("title:alpha").unwrap();
    let col_hits: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM queue_items_fts WHERE queue_items_fts MATCH ?1")
            .bind(&col_safe)
            .fetch_one(&sq)
            .await
            .unwrap();
    assert_eq!(col_hits, 0);

    // "alpha OR beta" must require literal "OR", not act as boolean union.
    let or_safe = sanitize_fts5_match_query("alpha OR beta").unwrap();
    let or_hits: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM queue_items_fts WHERE queue_items_fts MATCH ?1")
            .bind(&or_safe)
            .fetch_one(&sq)
            .await
            .unwrap();
    assert_eq!(or_hits, 0);
}

#[tokio::test]
async fn run_fresh_sqlite_bootstrap_in_tx_commits_atomically_and_rolls_back_on_error() {
    let sq = open_memory_sqlite().await;
    let pool = DbPool::Sqlite(sq.clone());
    let ddl = fresh_post_v6_sqlite_ddl();

    run_fresh_sqlite_bootstrap_in_tx(&sq, &ddl).await.unwrap();
    assert!(is_applied(&pool).await.unwrap());

    let tables = sqlite_objects(&sq, "table").await;
    for t in [
        "queue_items",
        "soc_learnings",
        "soc_entities",
        "chat_messages",
        "alert_entities",
        "queue_items_fts",
        "schema_migrations",
    ] {
        assert!(tables.contains(t), "missing table {t}");
    }

    // Passing a duplicate ALTER TABLE ADD COLUMN must fail (never swallowed!).
    let dup_sq = open_memory_sqlite().await;
    let mut dup_ddl = fresh_post_v6_sqlite_ddl();
    dup_ddl.push("ALTER TABLE queue_items ADD COLUMN source_label TEXT NOT NULL DEFAULT ''");
    let dup_err = run_fresh_sqlite_bootstrap_in_tx(&dup_sq, &dup_ddl)
        .await
        .unwrap_err();
    assert!(
        dup_err
            .to_string()
            .to_lowercase()
            .contains("duplicate column"),
        "expected duplicate column error, got: {dup_err}"
    );
    let dup_tables = sqlite_objects(&dup_sq, "table").await;
    assert!(
        !dup_tables.contains("queue_items"),
        "transaction must roll back on error, left tables: {dup_tables:?}"
    );
    assert!(
        !dup_tables.contains("schema_migrations"),
        "schema_migrations must roll back on error"
    );

    // Invalid statement at the end rolls back all prior tables atomically.
    let bad_sq = open_memory_sqlite().await;
    let mut bad_ddl = fresh_post_v6_sqlite_ddl();
    bad_ddl.push("CREATE TABLE broken (");
    assert!(run_fresh_sqlite_bootstrap_in_tx(&bad_sq, &bad_ddl)
        .await
        .is_err());
    assert!(sqlite_objects(&bad_sq, "table").await.is_empty());
}
