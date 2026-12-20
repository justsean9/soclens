use crate::common::{production_rs_files, rel_unix, repo_root, strip_production_code};
use regex::Regex;

fn find_bare_sqlite_begin(prod: &str) -> Vec<String> {
    let re = Regex::new(r"\bsq\s*\.\s*begin\s*\(").unwrap();
    let mut hits = Vec::new();
    for m in re.find_iter(prod) {
        let start = prod[..m.start()].rfind('\n').map_or(0, |i| i + 1);
        let end = prod[m.end()..]
            .find('\n')
            .map_or(prod.len(), |i| m.end() + i);
        hits.push(prod[start..end].trim().to_string());
    }
    hits
}

#[test]
fn zero_bare_sqlite_begin_in_storage_production_code() {
    // Self-check matcher catches bare sq.begin() and ignores begin_immediate_sqlite / pg.begin().
    let bad_sample = strip_production_code("let mut tx = sq.begin().await?;");
    assert_eq!(find_bare_sqlite_begin(&bad_sample).len(), 1);
    let ok_sample = strip_production_code(
        "// sq.begin()\nlet mut tx = begin_immediate_sqlite(sq).await?;\nlet mut ptx = pg.begin().await?;",
    );
    assert!(find_bare_sqlite_begin(&ok_sample).is_empty());

    let root = repo_root();
    let storage_src = root.join("crates/soclens-storage/src");
    let mut scanned = 0usize;
    let mut violations = Vec::new();
    let unsafe_re = Regex::new(r"\bunsafe\b").unwrap();
    for path in production_rs_files(&root) {
        if !path.starts_with(&storage_src) {
            continue;
        }
        scanned += 1;
        let rel = rel_unix(&root, &path);
        let raw = std::fs::read_to_string(&path).unwrap();
        let prod = strip_production_code(&raw);
        for hit in find_bare_sqlite_begin(&prod) {
            violations.push(format!("{rel}: `{hit}`"));
        }
        assert!(!unsafe_re.is_match(&prod), "unsafe token found in {rel}");
    }
    assert!(scanned > 10, "expected to scan soclens-storage src files");
    assert!(
        violations.is_empty(),
        "Bare SQLite `sq.begin()` calls must use `begin_immediate_sqlite(sq)`:\n{}",
        violations.join("\n")
    );
}

#[test]
fn storage_perf_v7_and_runtime_wiring_invariants_hold() {
    let root = repo_root();
    let read_prod = |rel: &str| {
        let raw = std::fs::read_to_string(root.join(rel)).unwrap();
        strip_production_code(&raw)
    };

    let migrations = read_prod("crates/soclens-storage/src/migrations.rs");
    assert!(
        migrations.contains("CURRENT_SCHEMA_VERSION: i32 = 8"),
        "migrations.rs must set CURRENT_SCHEMA_VERSION = 8"
    );
    assert!(
        migrations.contains("migrations_perf::run_migrations"),
        "migrations.rs must delegate v7 migration to migrations_perf::run_migrations"
    );
    assert!(
        migrations.contains("splunk_catalog::run_migrations"),
        "migrations.rs must delegate v8 migration to splunk_catalog::run_migrations"
    );

    let storage_lib = read_prod("crates/soclens-storage/src/lib.rs");
    for required in [
        "SqlitePoolPair::open",
        "SqliteFastEngine::open",
        "register_sqlite_perf",
        "unregister_sqlite_perf",
        "shutdown_sqlite_pair",
    ] {
        assert!(
            storage_lib.contains(required),
            "crates/soclens-storage/src/lib.rs must wire `{required}`"
        );
    }

    let tauri_lib = read_prod("src-tauri/src/lib.rs");
    assert!(
        tauri_lib.contains("shutdown_storage_once_bounded"),
        "src-tauri/src/lib.rs must call bounded once-only storage shutdown"
    );
    assert!(
        tauri_lib.matches("shutdown_storage_once_bounded").count() >= 3,
        "shutdown_storage_once_bounded must be defined and called in both ExitRequested and Exit"
    );

    let connectors = read_prod("src-tauri/src/commands/connectors.rs");
    assert!(
        connectors.contains("upsert_queue_items_and_entities_batch"),
        "connectors.rs must batch alert and entity upserts atomically"
    );

    let orch = read_prod("crates/soclens-ai/src/orchestrator/mod.rs");
    assert!(
        orch.contains("has_any_chat_message"),
        "orchestrator/mod.rs must use has_any_chat_message"
    );

    let turn_runner = read_prod("crates/soclens-ai/src/orchestrator/turn_runner.rs");
    assert!(
        turn_runner.contains("should_persist_live_chat_tick"),
        "turn_runner.rs must throttle local SQLite live-state ticks"
    );

    let chat_collab = read_prod("src-tauri/src/commands/chat_collab.rs");
    assert!(
        chat_collab.contains("get_first_user_message_content"),
        "chat_collab.rs must use get_first_user_message_content"
    );

    let embeddings = read_prod("crates/soclens-ai/src/embeddings.rs");
    assert!(
        embeddings.contains("get_embedding_vectors_batch"),
        "embeddings.rs must batch cache lookups with get_embedding_vectors_batch"
    );
}
