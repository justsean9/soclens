# Storage Performance & High-Volume Scaling Specification

**Status:** Canonical (verified on branch `dev` at `f15f471`)
**Crates:** `crates/soclens-storage`, `crates/soclens-ai`, `src-tauri`, `crates/soclens-arch-tests`

## 1. Goals & Scope

SOCLens supports single-analyst local SQLite databases and optional shared PostgreSQL (`LISTEN/NOTIFY`) deployments ingesting high-volume SOC workloads (~600 detections/week, tens of thousands of `queue_items` and entity/edge records, and thousands of `chat_messages` per channel) while preserving:

- Zero webserver backends and zero listening ports
- `#![forbid(unsafe_code)]` (`unsafe_code = "forbid"` in workspace lints)
- Unchanged `DbPool::Sqlite(SqlitePool)` enum shape for compatibility across all repository callers
- Strict fail-closed multi-tenant isolation, TLS verification (`pg_tls`), and `0700`/`0600` local file/sidecar permissions

## 2. Tier 1: Pool Configuration, PRAGMAs, `BEGIN IMMEDIATE`, & Clean Shutdown

Implemented in `crates/soclens-storage/src/perf/pool_config.rs` and wired in `crates/soclens-storage/src/lib.rs`:

- **Split SQLite Read/Write Pools (`SqlitePoolPair`):**
  - File-backed local DBs validate non-empty paths and reject `..` (`Component::ParentDir`), directories, and symlinks via `fs_perms::ensure_private_dir` and `fs_perms::ensure_private_file` before connecting.
  - Writer pool (`max_connections(1)`): `create_if_missing(true)`, `journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout=5000`, `foreign_keys=ON`, `cache_size=-64000`, `temp_store=MEMORY`, `mmap_size=268435456`, `wal_autocheckpoint=1000`, `journal_size_limit=67108864`, `statement_cache_capacity(512)`, `optimize_on_close(true, None)`. Sidecars are restricted to `0600` before opening readers.
  - Reader pool (`max_connections(4)`): `read_only(true)`, `PRAGMA query_only = ON`, `cache_size=-16000`, `temp_store=MEMORY`, `mmap_size=268435456`, `busy_timeout=5000`, `foreign_keys=ON`, `statement_cache_capacity(512)` (no `create_if_missing`, `journal_mode`, or `optimize_on_close`). Writes fail closed with `SQLITE_READONLY`.
  - `:memory:` databases stay on a single shared 1-connection pool (`is_memory = true`).
- **ABA-Safe Sidecar Registry:** `register_sqlite_perf`, `lookup_sqlite_perf`, and `unregister_sqlite_perf` store per-pool read pools and optional `SqliteFastEngine` handles keyed by `Arc::as_ptr` and verified with `Weak::upgrade()` + `Arc::ptr_eq`, pruning dead entries automatically without `unsafe`.
- **`BEGIN IMMEDIATE` Write Transactions:** `begin_immediate_sqlite(sq)` wraps `sq.begin_with("BEGIN IMMEDIATE").await`. All SQLite write transactions across `crates/soclens-storage/src/` use `begin_immediate_sqlite` — enforced mechanically by `crates/soclens-arch-tests/tests/fitness/storage_perf.rs` (`zero_bare_sqlite_begin_in_storage_production_code`).
- **Hardened PostgreSQL Pool Options:** `build_perf_pg_connect_options` layers `statement_cache_capacity(512)`, `application_name("soclens")`, `search_path=soclens_v4`, `lock_timeout=5000`, `idle_in_transaction_session_timeout=30000`, and `statement_timeout=30000` atop `pg_tls::build_hardened_pg_connect_options_with_insecure` (still rejecting non-loopback `sslmode=disable`/`allow`/`prefer` fail-closed).
- **Clean Exit Shutdown:** `StorageEngine::shutdown()` cancels the PG listener, unregisters sidecars, drains and shuts down `SqliteFastEngine`, executes `PRAGMA optimize` + `PRAGMA wal_checkpoint(TRUNCATE)`, closes reader then writer pools, and re-tightens `0600` sidecar permissions. `src-tauri/src/lib.rs` invokes bounded once-only `shutdown_storage_once_bounded(..., Duration::from_secs(3))` on `RunEvent::ExitRequested` and `RunEvent::Exit` on a dedicated `current_thread` Tokio runtime thread after tray cleanup.

## 3. Tier 2: Schema Migration v7, Batched Ingestion, SQL-Pushed Queries, & PG Roundtrip Collapsing

### Migration v7 (`perf/migrations_perf.rs`, `CURRENT_SCHEMA_VERSION = 7`)

- Strictly additive schema upgrade (`MIGRATION_V7_NAME = "storage_perf_v7_indexes_fts_alert_entities"`), idempotent across repeated runs, and safe to probe read-only via `is_applied` under `PRAGMA query_only = ON`.
- **SQLite:** Creates `alert_entities(alert_id, tenant_id, entity_value, entity_lower)` with composite indexes, external-content FTS5 virtual table `queue_items_fts` (`tokenize='unicode61'`) with insert/update/delete sync triggers and idempotent keyset backfill, and lowercase expression/covering indexes on `queue_items`, `soc_learnings`, `soc_entities`, and `chat_messages`.
- **PostgreSQL:** Creates `alert_entities` + composite indexes, `idx_queue_items_search_tsv` GIN `to_tsvector('simple', ...)` (zero superuser extensions such as `pg_trgm`), lowercase/covering indexes, and `ALTER TABLE chat_live_states SET (fillfactor = 70)`.
- **FTS5 Sanitizer:** `sanitize_fts5_match_query` rejects empty/whitespace, `> 256` bytes, zero-alphanumeric, and `> 8`-token needles fail-closed with `StorageError::Validation`, strips quotes, control, and invisible/BiDi characters, and wraps every term in double quotes so FTS5 operators (`OR`, `NOT`, `NEAR`, `*`, `title:`, `^`) are strictly literalized.
- **Single-Tx Fresh Bootstrap:** `run_fresh_sqlite_bootstrap_in_tx` executes fresh SQLite bootstrap statements and v7 inside one `BEGIN IMMEDIATE` transaction with atomic rollback on error.

### Batched Ingestion (`perf/batch_ingest.rs`)

- `pre_merge_entities_and_edges` merges duplicate IDs in memory and rejects cross-tenant collisions within the same batch fail-closed.
- `upsert_queue_items_and_entities_batch` returns `Ok(default)` with zero writes on empty input; otherwise runs atomically via `BEGIN IMMEDIATE` (SQLite) or chunked `UNNEST` (PostgreSQL, `PG_CHUNK_SIZE = 250`). It preserves `closed_at IS NOT NULL` non-regression, `queue_notes_merge` parity, `alert_entities` sync/pruning, and rejects cross-tenant `queue_items.id`, `entity_id`, and `edge_id` collisions (both intra-batch and against existing rows) with atomic rollback. PG queue `UNNEST` upserts omit `tenant_id = EXCLUDED.tenant_id`.
- `rebuild_entity_map_batched` and `upsert_entity_suggestions_tx` pre-merge entities/edges, preserve `accepted`/`dismissed` suggestions, prune stale open/pending suggestions within scope, and roll back on cross-tenant `suggestion_id` collisions.
- `src-tauri/src/commands/connectors.rs` batches alert + entity sync via `upsert_queue_items_and_entities_batch`.

### SQL-Pushed Reads, Projections, & Chat Probes (`perf/fast_queries.rs`)

- Shared DTOs in `perf/mod.rs`: `QueueItemSummary` (27 `AlertQueueItem` fields omitting `raw_json` and `evidence`), `QueueListOptions`, `ChatMessagePage`, `BatchIngestReport`.
- `list_queue_items_bounded` supports summary projection (omitting `raw_json`/`evidence_json` in SQL), `(occurred_at, id)` keyset pagination, normalized tenant/status filtering, default 200 / max 1,000 clamp, and `limit == 0` empty short-circuit.
- `query_relevant_learnings_sql`, `list_entities_sql`, `list_edges_sql`, and `list_static_context_sql` push tenant/status/type/escaped-`LIKE`/`LIMIT` filters into SQL with post-query ASCII-case-insensitive tenant checks (`global` sees only `global`/empty; tenant `X` sees `X` + `global`).
- `query_alerts_for_entity_fast` pairs `alert_entities` with sanitized FTS5 (SQLite) or `plainto_tsquery('simple', $2)` (PostgreSQL, binding control/invisible-stripped text). `entity_repo::query_alerts_for_entity_neighborhood` rejects `\0`, `> 256` B, `> 8`-token, and invisible-only needles fail-closed instead of falling back to `raw_json` `LIKE` scans.
- `has_any_chat_message`, `get_first_user_message_content`, and `list_chat_messages_paged` avoid loading full channel histories (`orchestrator/mod.rs` and `chat_collab.rs` wired).
- `get_embedding_vectors_batch` batches cache reads scoped to `(tenant_id, entity_kind, model_id)` (`IN (...)` chunked `<= 500` on SQLite, `= ANY($4)` on PostgreSQL; `soclens-ai/src/embeddings.rs` wired).

### PostgreSQL Fast Paths & Live-State Throttle (`perf/pg_fast.rs`)

- `fetch_effective_raw_admin_rows_pg` fetches `'default'` and active `profile_name` rows from `public.admin_controlled_settings` in 1 RTT; treats ONLY SQLSTATE `42P01` (`undefined_table`) as empty and propagates all other errors (`42501`, auth, TLS, timeout, I/O) fail-closed.
- `append_sequenced_event_pg_cte` atomically increments `swarm_missions.last_seq_id` (scoped to `id`, `workspace_id`, `tenant_id`), inserts redacted `event_json` into `swarm_stream_log`, and invokes origin-enveloped `pg_notify('soclens_events', ...)` from the inserted row in one writable CTE (returning `StorageError::NotFound` with zero insert/notify on missing or cross-tenant missions).
- `encode_origin_pg_notify` delegates to `pg_pubsub::encode_sync_envelope` so self-originated echoes return `None` from `pg_pubsub::decode_remote_event`.
- `should_persist_live_chat_tick` skips mid-stream `PeriodicTick` disk writes on local `DbPool::Sqlite` while preserving `Start`/`ToolEvent`/`Final` flushes and all flushes on shared `DbPool::Postgres` (`turn_runner.rs` wired).

## 4. Tier 3: `rusqlite` Hybrid Engine & Zero-Dup Wide-Row Hot Paths

- **Supply-Chain Pin:** `rusqlite = "=0.43.0"` (`default-features = false`, `features = ["bundled", "cache", "wal"]`, MIT license, linked to a single `libsqlite3-sys 0.40.0` matching `sqlx-sqlite 0.9.1`).
- **`SqliteFastEngine` (`perf/rusqlite_engine.rs`):**
  - Returns `Ok(None)` for `:memory:` (transparent `sqlx` fallback); activated automatically for file-backed SQLite DBs in `StorageEngine::connect_sqlite_with_options` (`has_fast_engine() == true`).
  - Validates paths against empty/`..`/symlink/dir targets via `fs_perms` plus `SQLITE_OPEN_NOFOLLOW`.
  - Runs one dedicated OS writer thread (`"soclens-sqlite-writer"`) over a bounded `mpsc::channel(256)` + `oneshot` replies with `TransactionBehavior::Immediate`, `prepare_cached`, WAL/NORMAL/`-64000` cache/`MEMORY` temp/`256 MiB` mmap/`foreign_keys=ON`, and panic containment (rolling back and keeping the thread alive).
  - Opens `read_pool_size.clamp(1, 8)` `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX | SQLITE_OPEN_NOFOLLOW` reader connections (`PRAGMA query_only = ON`, `-16000` cache) guarded by `tokio::sync::Semaphore` + `spawn_blocking` + RAII `PooledReader` (never holding `std::sync::MutexGuard` across `.await`).
  - `shutdown()` is idempotent, drains active readers and queued writes, runs `PRAGMA optimize` + `wal_checkpoint(TRUNCATE)`, tightens `0600` sidecars, and rejects subsequent operations fail-closed.
- **Wide-Row Hot Paths (`perf/rusqlite_hotpaths.rs`):**
  - Provides exact parity with `sqlx` for `list_queue_items_fast_summary`/`full`, `upsert_queue_items_and_entities_fast`, `list_chat_messages_fast`, `has_any_chat_message_fast`, `get_first_user_message_fast`, `list_entities_fast`, `list_edges_fast`, `query_alerts_for_entity_fts_fast`, `query_relevant_learnings_fast`, `list_static_context_fast`, and `get_embedding_vectors_batch_fast`.
  - Enforces `status = 'approved'` in SQL and Rust on `query_relevant_learnings_fast`, `pre_merge_entities_and_edges` + `check_batch_item_tenants` + existing-row `tenant_id` checks on `queue_items`, `soc_entities`, and `soc_entity_edges`, `MAX_QUEUE_LIMIT` clamping, `limit == 0` empty short-circuits, `\0`/length bounds, and SQL-pushed filter/`LIKE`/`LIMIT` predicates.

## 5. Verification & Security Sign-Off

- Verified at `f15f471` with clean-rebuilt `soclens-arch-tests` (49/49, including `fitness::storage_perf::*`), `soclens-storage` (130 passed, 2 `#[ignore]` PG tests), `clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (at `ea25eb6` prior to `f15f471` storage-only remediation), `cargo fmt --all -- --check`, `leak_check`, `gitleaks`, `cargo audit`, and `cargo deny check`.
- Fresh-context adversarial security re-review verdict (`ab402d6..f15f471`): **`PASS`** (zero Critical/High findings; H-01, H-02, M-01 SQLite/intra-batch, M-02, M-03, L-04, and L-08 resolved).

## 6. Tracked Follow-Ups & Open Hardening Notes

- **M-NEW-01 (Medium, PostgreSQL concurrency hardening):** Add normalized tenant-equality `WHERE` clauses plus `rows_affected` verification on all PostgreSQL `ON CONFLICT DO UPDATE` statements in `perf/batch_ingest.rs` (and sort `all_ids` before locking per `L-NEW-01`) to eliminate concurrent first-insert TOCTOU races across multi-tenant PG writers.
- **Pre-existing untouched surfaces noted during review:** single-item `upsert_edge` cross-tenant check (`entity_repo.rs`), `O_NOFOLLOW` in `fs_perms::ensure_private_file`, `tenant_id = excluded.tenant_id` removal + pre-check in single-item `queue_repo/mod.rs` upserts, `content_hash` staleness check in `soclens-ai/src/embeddings.rs::rerank_by_embedding`, and UI-side virtualized infinite-scroll pagination / retention archival policies.
