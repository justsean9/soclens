use soclens_storage::migrations::{run_migrations, CURRENT_SCHEMA_VERSION};
use soclens_storage::role_passwords_repo::{
    disable_role_policy, get_role_policy, list_role_policies, upsert_role_policy,
};
use soclens_storage::{probe_can_write_admin_settings, queue_repo, DbPool, StorageEngine};
use sqlx::sqlite::SqlitePoolOptions;
use std::path::Path;

#[tokio::test]
async fn migration_v5_creates_role_elevation_and_saved_commands_and_skips_ddl_when_current() {
    const { assert!(CURRENT_SCHEMA_VERSION >= 5) };

    let sq = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let pool = DbPool::Sqlite(sq.clone());
    run_migrations(&pool).await.unwrap();

    // T-08: When schema is already at CURRENT_SCHEMA_VERSION (5), run_migrations
    // must execute ZERO DDL statements. Enabling PRAGMA query_only = ON causes
    // any DDL/write to fail, proving the fast-path skips all DDL.
    sqlx::query("PRAGMA query_only = ON")
        .execute(&sq)
        .await
        .unwrap();
    run_migrations(&pool)
        .await
        .expect("run_migrations at v5 must execute zero DDL");
    sqlx::query("PRAGMA query_only = OFF")
        .execute(&sq)
        .await
        .unwrap();

    // Verify role_elevation_policies table exists and supports CRUD.
    let summary = upsert_role_policy(
        &pool,
        "admin",
        "$argon2id$v=19$m=19456,t=2,p=1$test_salt$test_hash",
        true,
        30,
        "setup.admin",
    )
    .await
    .unwrap();
    assert_eq!(summary.role_name, "admin");
    assert!(summary.configured);
    assert!(summary.enabled);
    assert_eq!(summary.session_ttl_minutes, 30);

    let serialized = serde_json::to_string(&summary).unwrap();
    assert!(!serialized.contains("test_hash"));
    assert!(!serialized.contains("password_hash"));

    let full = get_role_policy(&pool, "admin").await.unwrap().unwrap();
    assert_eq!(
        full.password_hash,
        "$argon2id$v=19$m=19456,t=2,p=1$test_salt$test_hash"
    );

    let all = list_role_policies(&pool).await.unwrap();
    assert_eq!(all.len(), 1);

    assert!(disable_role_policy(&pool, "admin", "sec.admin")
        .await
        .unwrap());
    let after_disable = get_role_policy(&pool, "admin").await.unwrap().unwrap();
    assert!(!after_disable.enabled);

    // Verify saved_commands table & seeding exist at v4.
    let seeded = soclens_storage::saved_commands_repo::seed_default_saved_commands_if_empty(
        &pool,
        "ws_default",
    )
    .await
    .unwrap();
    assert_eq!(seeded, 6);
    let cmds =
        soclens_storage::saved_commands_repo::list_saved_commands(&pool, "ws_default", "analyst.a")
            .await
            .unwrap();
    assert_eq!(cmds.len(), 6);
}

#[tokio::test]
async fn connect_sqlite_with_options_controls_demo_alert_seeding() {
    let dir = tempfile::tempdir().unwrap();
    let no_demo_db = dir.path().join("no_demo.db");
    let engine_no_demo = StorageEngine::connect_sqlite_with_options(&no_demo_db, false)
        .await
        .unwrap();
    let items_no_demo = queue_repo::list_queue_items(&engine_no_demo.pool, "ws_default")
        .await
        .unwrap();
    assert!(
        items_no_demo.is_empty(),
        "seed_demo_alerts=false must not insert demo alerts"
    );
    assert!(probe_can_write_admin_settings(&engine_no_demo.pool).await);
    engine_no_demo.shutdown().await;

    let with_demo_db = dir.path().join("with_demo.db");
    let engine_with_demo = StorageEngine::connect_sqlite_with_options(&with_demo_db, true)
        .await
        .unwrap();
    let items_with_demo = queue_repo::list_queue_items(&engine_with_demo.pool, "ws_default")
        .await
        .unwrap();
    assert!(
        !items_with_demo.is_empty(),
        "seed_demo_alerts=true must insert demo alerts"
    );
    engine_with_demo.shutdown().await;

    let default_mem = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .unwrap();
    default_mem.cancel_listener();
    default_mem.shutdown().await;
}
