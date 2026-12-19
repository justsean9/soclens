use super::*;
use crate::{pg_pubsub, StorageEngine};
use chrono::Utc;
use sqlx::error::{DatabaseError, ErrorKind};
use std::borrow::Cow;
use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::path::Path;
use std::time::Duration;
use tokio::sync::broadcast;

#[derive(Debug)]
struct FakePgDbError {
    code: Option<&'static str>,
    message: &'static str,
}

impl fmt::Display for FakePgDbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message)
    }
}

impl StdError for FakePgDbError {}

impl DatabaseError for FakePgDbError {
    fn message(&self) -> &str {
        self.message
    }

    fn code(&self) -> Option<Cow<'_, str>> {
        self.code.map(Cow::Borrowed)
    }

    fn as_error(&self) -> &(dyn StdError + Send + Sync + 'static) {
        self
    }

    fn as_error_mut(&mut self) -> &mut (dyn StdError + Send + Sync + 'static) {
        self
    }

    fn into_error(self: Box<Self>) -> Box<dyn StdError + Send + Sync + 'static> {
        self
    }

    fn kind(&self) -> ErrorKind {
        ErrorKind::Other
    }
}

fn pg_db_err(code: Option<&'static str>, message: &'static str) -> sqlx::Error {
    sqlx::Error::Database(Box::new(FakePgDbError { code, message }))
}

fn sample_sync_event() -> WorkspaceSyncEvent {
    WorkspaceSyncEvent {
        event_type: "swarm_stream_event".into(),
        scope_type: "swarm_mission".into(),
        scope_id: "mission-1".into(),
        sub_id: "7".into(),
        timestamp: Utc::now(),
    }
}

fn sample_swarm_event(title: &str) -> SwarmStreamEvent {
    SwarmStreamEvent::MissionStarted {
        mission_id: "mission-1".into(),
        title: title.into(),
        coordinator_model: "model-alpha".into(),
    }
}

#[test]
fn fetch_effective_admin_rows_pg_sql_uses_single_rtt_and_exact_schema() {
    let sql = FETCH_EFFECTIVE_ADMIN_ROWS_PG_SQL.trim();
    assert!(!sql.is_empty(), "SQL must not be empty");
    assert!(
        !sql.contains(';'),
        "SQL must be a single statement without semicolons: {sql}"
    );
    let lower = sql.to_ascii_lowercase();
    assert!(
        !lower.contains("to_regclass"),
        "must not issue a separate to_regclass probe: {sql}"
    );
    assert!(
        lower.contains("from public.admin_controlled_settings"),
        "must query public.admin_controlled_settings: {sql}"
    );
    assert!(
        !lower.contains("profile_id"),
        "admin_controlled_settings uses profile_name, not profile_id: {sql}"
    );
    assert!(
        lower.contains("where profile_name in ('default', $1)"),
        "must fetch 'default' and $1 in a single WHERE IN clause: {sql}"
    );
    for col in [
        "profile_name",
        "setting_key",
        "category",
        "value_text",
        "is_sensitive",
        "locked_for_analysts",
        "updated_by",
        "updated_at",
    ] {
        assert!(lower.contains(col), "missing expected column {col}: {sql}");
    }
    assert!(
        lower.contains("case when profile_name = 'default' then 0 else 1 end"),
        "should order 'default' baseline rows before active profile rows: {sql}"
    );
    assert!(
        lower.contains("category asc, setting_key asc"),
        "must preserve deterministic category/key ordering: {sql}"
    );
}

#[test]
fn is_pg_undefined_table_error_and_classify_fail_closed() {
    // Only SQLSTATE 42P01 (undefined_table) is treated as empty.
    let err_42p01 = pg_db_err(
        Some("42P01"),
        "relation \"public.admin_controlled_settings\" does not exist",
    );
    assert!(is_pg_undefined_table_error(&err_42p01));
    let empty: Result<Vec<String>, StorageError> = classify_pg_admin_fetch_result(Err(err_42p01));
    assert!(empty.expect("42P01 should map to empty vec").is_empty());

    // Ok rows pass through intact.
    let ok = classify_pg_admin_fetch_result(Ok(vec!["default".to_string(), "team-a".to_string()]))
        .expect("ok rows pass through");
    assert_eq!(ok, vec!["default".to_string(), "team-a".to_string()]);

    // Every other DB SQLSTATE or transport/auth error must fail closed.
    let rejected_cases = [
        pg_db_err(Some("42501"), "permission denied for table"),
        pg_db_err(Some("28P01"), "password authentication failed"),
        pg_db_err(Some("28000"), "invalid authorization specification"),
        pg_db_err(Some("08006"), "connection failure"),
        pg_db_err(Some("42703"), "column does not exist"),
        pg_db_err(None, "database error without sqlstate"),
        sqlx::Error::PoolTimedOut,
        sqlx::Error::PoolClosed,
        sqlx::Error::RowNotFound,
        sqlx::Error::Io(io::Error::new(io::ErrorKind::ConnectionRefused, "refused")),
    ];
    for err in rejected_cases {
        assert!(
            !is_pg_undefined_table_error(&err),
            "must NOT treat error as 42P01: {err:?}"
        );
        let classified: Result<Vec<String>, StorageError> =
            classify_pg_admin_fetch_result(Err(err));
        assert!(
            matches!(classified, Err(StorageError::Sqlx(_))),
            "expected fail-closed StorageError::Sqlx, got {classified:?}"
        );
    }
}

fn lazy_pg_pool_fast_fail() -> PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_millis(300))
        .connect_lazy("postgres://soclens_test@127.0.0.1:1/soclens_offline_test")
        .expect("lazy PgPool options valid")
}

#[tokio::test]
async fn fetch_effective_raw_admin_rows_pg_propagates_connection_error() {
    let pg = lazy_pg_pool_fast_fail();
    let res = tokio::time::timeout(
        Duration::from_secs(3),
        fetch_effective_raw_admin_rows_pg(&pg, "soc-team"),
    )
    .await
    .expect("connection failure must return promptly");
    assert!(
        matches!(res, Err(StorageError::Sqlx(_))),
        "connection failure must propagate fail-closed as StorageError::Sqlx, got {res:?}"
    );
}

#[test]
fn append_sequenced_event_pg_cte_sql_is_atomic_scoped_and_notifies_from_inserted_row() {
    let sql = APPEND_SEQUENCED_EVENT_PG_CTE_SQL.trim();
    assert!(!sql.is_empty(), "CTE SQL must not be empty");
    assert!(
        !sql.contains(';'),
        "CTE SQL must be a single statement: {sql}"
    );
    let lower = sql.to_ascii_lowercase();
    assert!(lower.starts_with("with "), "must be a writable CTE: {sql}");
    assert!(
        lower.contains("update swarm_missions"),
        "must update swarm_missions: {sql}"
    );
    assert!(
        lower.contains("set last_seq_id ="),
        "must atomically increment last_seq_id: {sql}"
    );
    assert!(
        lower.contains("where id = $1 and workspace_id = $2 and tenant_id = $3"),
        "must enforce id + workspace_id + tenant_id scope on mission update: {sql}"
    );
    assert!(
        lower.contains("returning id, workspace_id, tenant_id, last_seq_id"),
        "updated_mission CTE must return scoped mission identity and last_seq_id: {sql}"
    );
    assert!(
        lower.contains("insert into swarm_stream_log (mission_id, seq_id, workspace_id, tenant_id, event_json, created_at)"),
        "must insert into swarm_stream_log with exact columns: {sql}"
    );
    assert!(
        lower.contains("from updated_mission"),
        "swarm_stream_log insert must derive from updated_mission so missing/cross-tenant missions insert 0 rows: {sql}"
    );
    assert!(
        lower.contains("pg_notify(") && lower.contains("'soclens_events'"),
        "must invoke pg_notify on soclens_events: {sql}"
    );
    assert!(
        lower.contains("json_build_object(")
            && lower.contains("'origin_id'")
            && lower.contains("'event'")
            && lower.contains("'event_type'")
            && lower.contains("'scope_type'")
            && lower.contains("'scope_id'")
            && lower.contains("'sub_id'")
            && lower.contains("'timestamp'"),
        "pg_notify payload must build the origin-enveloped WorkspaceSyncEvent JSON: {sql}"
    );
    assert!(
        lower.ends_with("from inserted_log"),
        "outer SELECT invoking pg_notify must read FROM inserted_log so missing/cross-tenant missions emit 0 notifies: {sql}"
    );
    assert_eq!(map_cte_seq_result(Some(9), "m-9").unwrap(), 9);
    let missing = map_cte_seq_result(None, "m-missing");
    assert!(
        matches!(missing, Err(StorageError::NotFound(_))),
        "missing or cross-tenant mission must fail closed with NotFound, got {missing:?}"
    );
}

#[tokio::test]
async fn append_sequenced_event_pg_cte_rejects_empty_scope_and_propagates_db_error() {
    let pg = lazy_pg_pool_fast_fail();
    let evt = sample_swarm_event("Investigate alert");

    for (origin, mission, ws, tenant) in [
        ("", "m-1", "ws-1", "t-1"),
        ("   ", "m-1", "ws-1", "t-1"),
        ("inst-a", "", "ws-1", "t-1"),
        ("inst-a", "m-1", " ", "t-1"),
        ("inst-a", "m-1", "ws-1", ""),
    ] {
        let res = append_sequenced_event_pg_cte(&pg, origin, mission, ws, tenant, &evt).await;
        assert!(
            matches!(res, Err(StorageError::Validation(_))),
            "empty parameter ({origin:?}, {mission:?}, {ws:?}, {tenant:?}) must return Validation, got {res:?}"
        );
    }

    let res = tokio::time::timeout(
        Duration::from_secs(3),
        append_sequenced_event_pg_cte(&pg, "inst-a", "m-1", "ws-1", "t-1", &evt),
    )
    .await
    .expect("connection failure must return promptly");
    assert!(
        matches!(res, Err(StorageError::Sqlx(_))),
        "DB error must propagate fail-closed as StorageError::Sqlx, got {res:?}"
    );
}

#[test]
fn encode_origin_pg_notify_suppresses_self_echo_and_delivers_remote() {
    let evt = sample_sync_event();
    let payload = encode_origin_pg_notify("inst-alpha", evt.clone()).expect("encode envelope");
    assert!(
        pg_pubsub::decode_remote_event(&payload, "inst-alpha").is_none(),
        "self-originated echo must be suppressed"
    );
    let delivered =
        pg_pubsub::decode_remote_event(&payload, "inst-beta").expect("remote instance receives");
    assert_eq!(delivered.event_type, evt.event_type);
    assert_eq!(delivered.scope_type, evt.scope_type);
    assert_eq!(delivered.scope_id, evt.scope_id);
    assert_eq!(delivered.sub_id, evt.sub_id);

    // Empty/whitespace origin_id must fail closed so two instances cannot collide on "".
    assert!(matches!(
        encode_origin_pg_notify("", evt.clone()),
        Err(StorageError::Validation(_))
    ));
    assert!(matches!(
        encode_origin_pg_notify("   ", evt),
        Err(StorageError::Validation(_))
    ));

    // Verify the exact JSON shape emitted by APPEND_SEQUENCED_EVENT_PG_CTE_SQL decodes cleanly.
    let ts = "2026-12-19T23:30:00.123456789Z";
    let cte_json = serde_json::json!({
        "origin_id": "inst-alpha",
        "event": {
            "event_type": "swarm_stream_event",
            "scope_type": "swarm_mission",
            "scope_id": "mission-42",
            "sub_id": "12",
            "timestamp": ts,
        }
    })
    .to_string();
    assert!(pg_pubsub::decode_remote_event(&cte_json, "inst-alpha").is_none());
    let cte_remote =
        pg_pubsub::decode_remote_event(&cte_json, "inst-beta").expect("CTE envelope decodes");
    assert_eq!(cte_remote.event_type, "swarm_stream_event");
    assert_eq!(cte_remote.scope_type, "swarm_mission");
    assert_eq!(cte_remote.scope_id, "mission-42");
    assert_eq!(cte_remote.sub_id, "12");
}

#[tokio::test]
async fn should_persist_live_chat_tick_skips_periodic_only_on_sqlite() {
    let sqlite_engine = StorageEngine::connect_sqlite_with_options(Path::new(":memory:"), false)
        .await
        .expect("in-memory sqlite");
    let (tx, _) = broadcast::channel(4);
    let pg_engine = StorageEngine::new_lazy_postgres_for_test(tx);

    assert!(should_persist_live_chat_tick(
        &sqlite_engine.pool,
        LiveChatFlushReason::Start
    ));
    assert!(should_persist_live_chat_tick(
        &sqlite_engine.pool,
        LiveChatFlushReason::ToolEvent
    ));
    assert!(should_persist_live_chat_tick(
        &sqlite_engine.pool,
        LiveChatFlushReason::Final
    ));
    assert!(
        !should_persist_live_chat_tick(&sqlite_engine.pool, LiveChatFlushReason::PeriodicTick),
        "SQLite must skip periodic mid-stream live-state disk upserts"
    );

    assert!(should_persist_live_chat_tick(
        &pg_engine.pool,
        LiveChatFlushReason::Start
    ));
    assert!(should_persist_live_chat_tick(
        &pg_engine.pool,
        LiveChatFlushReason::ToolEvent
    ));
    assert!(should_persist_live_chat_tick(
        &pg_engine.pool,
        LiveChatFlushReason::Final
    ));
    assert!(
        should_persist_live_chat_tick(&pg_engine.pool, LiveChatFlushReason::PeriodicTick),
        "PostgreSQL must preserve periodic live-state flushes for shared team presence"
    );
}
