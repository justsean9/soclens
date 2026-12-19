//! Multi-threaded concurrency & TOCTOU negative regression tests for workspace
//! lock/unlock epoch synchronization, pre-registration AI run cancellation,
//! and expired role-elevation storage swaps.

use crate::auth_state::{save_onboarding_state, AuthPhase, OnboardingStateFile, UnlockMode};
use crate::commands::auth::{
    lock_workspace_inner, perform_lock_workspace_sync, unlock_workspace_inner,
};
use crate::commands::chat_core::{create_channel_inner, send_chat_message_with_stream_inner};
use crate::commands::rbac::CallerRole;
use crate::commands::role_elevation::clear_expired_elevation_and_revert_pg_if_needed;
use crate::commands::test_support::{set_analyst, set_role, TestWorkspace};
use crate::state::AppState;
use soclens_secrets::settings_store::{save_settings_with_passphrase_async, SettingsStore};
use soclens_secrets::StaticOsAuthenticator;
use soclens_storage::{DbPool, StorageEngine};
use sqlx::{Connection, Executor};
use std::sync::{atomic::Ordering, Arc};
use std::time::{Duration, Instant};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zeroize::Zeroizing;

async fn prepare_passphrase_locked_workspace(ws: &TestWorkspace, pass: &str) -> Arc<AppState> {
    save_onboarding_state(
        ws.path(),
        &OnboardingStateFile::new(UnlockMode::MasterPassphrase, "local_sqlite")
            .expect("onboarding state file"),
    )
    .expect("save onboarding state");

    let mut store = SettingsStore::default();
    store
        .profiles
        .entry("default".into())
        .or_default()
        .insert("llm_provider".into(), "ollama".into());
    let state = Arc::new(
        AppState::new_locked_for_test(ws.path_buf(), Arc::new(StaticOsAuthenticator::always_ok()))
            .await,
    );
    save_settings_with_passphrase_async(
        store,
        std::path::PathBuf::from(&state.settings_path),
        Zeroizing::new(pass.to_string()),
    )
    .await
    .expect("save encrypted settings");
    state
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r1_unlock_workspace_aborts_stale_lock_revert_and_fails_closed_on_concurrent_lock() {
    let pass = "CorrectHorse-BatteryStaple-42!";
    let ws = TestWorkspace::new("r1_unlock_lock_race");
    let state = prepare_passphrase_locked_workspace(&ws, pass).await;

    // 1. Concurrent lock firing mid-unlock (deterministically parked at `swap_storage` via a read guard
    // on `storage_cell` right after `settings_store` is populated, before `auth.phase = Unlocked`)
    // must NOT allow `unlock_workspace_inner` to finish in `AuthPhase::Unlocked` with wiped settings/secrets.
    let state_hold = Arc::clone(&state);
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let holder = std::thread::spawn(move || {
        let _read_guard = state_hold.storage_cell.read().unwrap();
        let _ = entered_tx.send(());
        let _ = release_rx.blocking_recv();
    });
    entered_rx.await.unwrap();

    let state_for_unlock = Arc::clone(&state);
    let pass_owned = pass.to_string();
    let unlock_task =
        tokio::spawn(
            async move { unlock_workspace_inner(&state_for_unlock, Some(pass_owned)).await },
        );

    let deadline = Instant::now() + Duration::from_secs(90);
    let mut injected_lock = false;
    while Instant::now() < deadline {
        let populated_while_still_locked = state
            .settings_store
            .lock()
            .map(|st| {
                st.profiles
                    .get("default")
                    .and_then(|m| m.get("llm_provider"))
                    .is_some()
            })
            .unwrap_or(false)
            && state
                .auth
                .lock()
                .map(|a| a.phase == AuthPhase::Locked)
                .unwrap_or(false);
        if populated_while_still_locked {
            perform_lock_workspace_sync(&state);
            injected_lock = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let _ = release_tx.send(());
    holder.join().unwrap();
    assert!(
        injected_lock,
        "test harness must observe mid-unlock window before auth.phase flips"
    );

    let res = unlock_task.await.expect("unlock task join");
    assert!(
        res.is_err(),
        "unlock_workspace_inner must fail closed when a concurrent lock intervenes mid-unlock"
    );
    assert_eq!(
        state.auth.lock().unwrap().phase,
        AuthPhase::Locked,
        "workspace must remain Locked after concurrent lock during unlock"
    );
    assert!(
        state
            .settings_store
            .lock()
            .unwrap()
            .profiles
            .get("default")
            .and_then(|m| m.get("llm_provider"))
            .is_none(),
        "settings_store must remain scrubbed after aborted unlock"
    );

    // 2. Stale in-flight `spawn_lock_sqlite_revert` from a prior lock MUST abort immediately once
    // `unlock_workspace_inner` claims a new `unlock_epoch` at entry (never clobbering unlocked storage or RBAC).
    *state.storage_cell.write().unwrap() =
        StorageEngine::new_lazy_postgres_for_test(state.events_tx.clone());
    perform_lock_workspace_sync(&state);
    unlock_workspace_inner(&state, Some(pass.to_string()))
        .await
        .expect("clean unlock while stale lock revert is in flight must succeed");
    let unlocked_instance_id = state.storage().instance_id_for_test().to_string();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(state.auth.lock().unwrap().phase, AuthPhase::Unlocked);
    assert_eq!(
        state.storage().instance_id_for_test(),
        unlocked_instance_id,
        "stale spawn_lock_sqlite_revert must never overwrite storage_cell after unlock_workspace_inner starts"
    );

    // 3. lock_workspace_inner from PG-backed state locks & cancels runs BEFORE reverting to SQLite.
    let lazy_pg = StorageEngine::new_lazy_postgres_for_test(state.events_tx.clone());
    *state.storage_cell.write().unwrap() = lazy_pg;
    let active_tok = state
        .kill_switch
        .register_run(soclens_ai::orchestrator::ActiveRunInfo {
            run_id: "run_pg_lock_1".into(),
            scope_type: "channel".into(),
            scope_id: "ch_general_hunt".into(),
            sub_id: "default".into(),
            analyst: "alice".into(),
        });
    lock_workspace_inner(&state)
        .await
        .expect("lock_workspace_inner must succeed");
    assert!(active_tok.is_cancelled());
    assert_eq!(state.auth.lock().unwrap().phase, AuthPhase::Locked);
    assert!(state.vault_master_key.lock().unwrap().is_none());
    assert!(matches!(state.pool(), DbPool::Sqlite(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_pre_registration_lock_aborts_send_chat_without_llm_egress() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "data: {\"choices\":[{\"delta\":{\"content\":\"SHOULD_NEVER_STREAM\"}}]}\n\ndata: [DONE]\n\n",
        ))
        .mount(&server)
        .await;

    let ws = TestWorkspace::new("r2_pre_reg_lock_race");
    let state = Arc::new(ws.state().await);
    let ch = create_channel_inner(
        &state,
        "Hunt Race".into(),
        "hunt_channel".into(),
        String::new(),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("create channel");

    state
        .update_snapshot(|snap| {
            snap.settings.llm_provider = "ollama".into();
            snap.settings.llm_base_url = format!("{}/v1", server.uri());
            snap.settings.llm_model = "llama3.2".into();
        })
        .unwrap();

    // Acquire a temporary SQLite IMMEDIATE write lock on a separate connection so
    // `send_chat_message_with_stream_inner` blocks right inside DB setup (`append_chat_message`)
    // BEFORE `run_inner_turn` issues any outbound HTTP LLM request.
    let db_path = ws.path().join("test.db");
    let mut blocker = sqlx::sqlite::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&db_path)
            .busy_timeout(Duration::from_secs(5)),
    )
    .await
    .expect("open sqlite blocker conn");
    blocker
        .execute("BEGIN IMMEDIATE;")
        .await
        .expect("begin immediate write lock");

    let state_chat = Arc::clone(&state);
    let ch_id = ch.id.clone();
    let chat_task = tokio::spawn(async move {
        send_chat_message_with_stream_inner(
            &state_chat,
            "channel".into(),
            ch_id,
            "default".into(),
            "Triage while locking".into(),
            String::new(),
            String::new(),
            None,
            None,
            None,
            Some(false),
            None,
            None,
        )
        .await
    });

    // Give chat_task 60ms to enter `send_chat_message_with_stream_inner` and suspend on SQLite write lock.
    tokio::time::sleep(Duration::from_millis(60)).await;
    perform_lock_workspace_sync(&state);
    let _ = blocker.execute("ROLLBACK;").await;
    let _ = blocker.close().await;

    let chat_res = chat_task.await.expect("chat task join");
    assert!(
        chat_res.is_err(),
        "chat turn must abort fail-closed when workspace locks during pre-LLM setup, got: {chat_res:?}"
    );
    let reqs = server.received_requests().await.unwrap_or_default();
    assert_eq!(
        reqs.len(),
        0,
        "locked chat turn must issue ZERO outbound LLM HTTP requests"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_expired_elevation_revert_does_not_overwrite_locked_storage_cell() {
    let ws = TestWorkspace::new("r3_elevation_revert_lock_race");
    let empty_revert_dir = TestWorkspace::new("r3_empty_revert_target");
    let mut raw_state = ws.state().await;
    raw_state.workspace_dir = empty_revert_dir.path_buf();
    let state = Arc::new(raw_state);

    let lazy_pg = StorageEngine::new_lazy_postgres_for_test(state.events_tx.clone());
    *state.storage_cell.write().unwrap() = lazy_pg;
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.shared_db_mode = true;
        rbac.elevated_role = Some(CallerRole::Admin);
        rbac.elevated_pg_session = true;
        rbac.elevated_until = Some(Instant::now() - Duration::from_secs(5));
    }

    // Hold a read lock on storage_cell so clear_expired_elevation_and_revert_pg_if_needed's
    // background task passes its pre-write `still_valid` check while Unlocked, then blocks on
    // `storage_cell.write()`.
    let state_hold = Arc::clone(&state);
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let holder = std::thread::spawn(move || {
        let _read_guard = state_hold.storage_cell.read().unwrap();
        let _ = entered_tx.send(());
        let _ = release_rx.blocking_recv();
    });
    entered_rx.await.unwrap();

    clear_expired_elevation_and_revert_pg_if_needed(&state);
    // Wait until the spawned revert task has actually created `soclens.db` in `empty_revert_dir`
    // and finished migrations so it has evaluated pre-write `still_valid == true` and parked on `storage_cell.write()`.
    let target_db = empty_revert_dir.path().join("soclens.db");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !target_db.exists() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        target_db.exists(),
        "revert task must create target sqlite db"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;

    state.auth_epoch.fetch_add(1, Ordering::SeqCst);
    state.auth.lock().unwrap().wipe_secrets_and_lock();
    let _ = release_tx.send(());
    holder.join().unwrap();

    // Give the unblocked elevation task a moment to complete/abort.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Because `state` transitioned to Locked before `storage_cell.write()` executed, the expired-elevation
    // task MUST NOT have overwritten the lazy_pg engine in `storage_cell`!
    assert!(
        matches!(state.pool(), DbPool::Postgres(_)),
        "expired-elevation revert task must abort inside storage_cell.write() once workspace is Locked"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_lock_workspace_locks_immediately_before_unreachable_pg_audit_and_serializes_concurrent_unlocks(
) {
    let pass = "CorrectHorse-BatteryStaple-42!";
    let ws = TestWorkspace::new("r4_immediate_lock_and_unlock_gate");
    let state = prepare_passphrase_locked_workspace(&ws, pass).await;

    // 1. Concurrent unlock_workspace_inner calls serialize via unlock_gate: the first unlocks cleanly,
    // and the second rejects `already unlocked` WITHOUT incrementing auth_epoch or clobbering the session.
    let s1 = Arc::clone(&state);
    let s2 = Arc::clone(&state);
    let p1 = pass.to_string();
    let p2 = pass.to_string();
    let (u1, u2) = tokio::join!(
        tokio::spawn(async move { unlock_workspace_inner(&s1, Some(p1)).await }),
        tokio::spawn(async move { unlock_workspace_inner(&s2, Some(p2)).await }),
    );
    let r1 = u1.unwrap();
    let r2 = u2.unwrap();
    assert_eq!(
        usize::from(r1.is_ok()) + usize::from(r2.is_ok()),
        1,
        "exactly one concurrent unlock succeeds while the second rejects already-unlocked"
    );
    assert_eq!(state.auth.lock().unwrap().phase, AuthPhase::Unlocked);
    let epoch_while_unlocked = state.current_auth_epoch();
    assert!(
        unlock_workspace_inner(&state, None).await.is_err(),
        "calling unlock_workspace_inner while already Unlocked must reject immediately"
    );
    assert_eq!(
        state.current_auth_epoch(),
        epoch_while_unlocked,
        "failed unlock call while Unlocked must NOT advance auth_epoch"
    );

    // 2. When connected to an unreachable/hung PostgreSQL server (127.0.0.1:1), lock_workspace_inner
    // MUST flip AuthPhase::Locked, wipe vault_master_key, reset RBAC, and cancel active runs immediately (< 100ms).
    *state.storage_cell.write().unwrap() =
        StorageEngine::new_lazy_postgres_for_test(state.events_tx.clone());
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.shared_db_mode = true;
        rbac.db_role_is_admin = true;
        rbac.db_session_user = Some("pg_admin".into());
    }
    *state.vault_master_key.lock().unwrap() = Some(Zeroizing::new("ephemeral-vault-key".into()));
    let active_tok = state
        .kill_switch
        .register_run(soclens_ai::orchestrator::ActiveRunInfo {
            run_id: "run_immediate_lock".into(),
            scope_type: "channel".into(),
            scope_id: "ch_general_hunt".into(),
            sub_id: "default".into(),
            analyst: "alice".into(),
        });

    let state_lock = Arc::clone(&state);
    let lock_task = tokio::spawn(async move { lock_workspace_inner(&state_lock).await });

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        state.auth.lock().unwrap().phase,
        AuthPhase::Locked,
        "lock_workspace_inner must transition to Locked synchronously before awaiting PG audit write"
    );
    assert!(state.vault_master_key.lock().unwrap().is_none());
    assert!(active_tok.is_cancelled());
    {
        let rbac = state.rbac.lock().unwrap();
        assert!(!rbac.shared_db_mode && !rbac.db_role_is_admin && rbac.db_session_user.is_none());
    }

    lock_task.await.unwrap().expect("lock_workspace_inner");
    assert!(matches!(state.pool(), DbPool::Sqlite(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_failed_unlock_never_aborts_pg_lock_revert_and_swap_storage_at_epoch_blocks_locked_commit(
) {
    let pass = "CorrectHorse-BatteryStaple-42!";
    let ws = TestWorkspace::new("r5_failed_unlock_and_epoch_swap");
    let state = prepare_passphrase_locked_workspace(&ws, pass).await;

    // 1. Failed unlock (None or wrong passphrase) right after perform_lock_workspace_sync on PG
    // MUST NOT advance auth_epoch or abort the in-flight PG -> SQLite revert.
    unlock_workspace_inner(&state, Some(pass.to_string()))
        .await
        .expect("initial unlock");
    *state.storage_cell.write().unwrap() =
        StorageEngine::new_lazy_postgres_for_test(state.events_tx.clone());
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.shared_db_mode = true;
        rbac.db_role_is_admin = true;
        rbac.db_session_user = Some("pg_elevated".into());
    }
    perform_lock_workspace_sync(&state);
    let lock_ep = state.current_auth_epoch();

    assert!(unlock_workspace_inner(&state, None).await.is_err());
    assert!(
        unlock_workspace_inner(&state, Some("wrong-passphrase-attempt!".into()))
            .await
            .is_err()
    );
    assert_eq!(
        state.current_auth_epoch(),
        lock_ep,
        "failed unlock attempts must NOT mutate auth_epoch"
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    while !matches!(state.pool(), DbPool::Sqlite(_)) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        matches!(state.pool(), DbPool::Sqlite(_)),
        "in-flight spawn_lock_sqlite_revert must finish reverting PG -> SQLite despite failed unlock attempts"
    );
    {
        let rbac = state.rbac.lock().unwrap();
        assert!(!rbac.shared_db_mode && !rbac.db_role_is_admin && rbac.db_session_user.is_none());
    }

    // 2. `swap_storage_at_epoch(..., start_epoch, true)` (used by role elevation / backend switch / TLS upgrade)
    // parked before `storage_cell.write()` MUST fail closed and never restore PG or RBAC once locked.
    unlock_workspace_inner(&state, Some(pass.to_string()))
        .await
        .expect("re-unlock");
    let start_epoch = state.current_auth_epoch();

    let state_hold = Arc::clone(&state);
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let holder = std::thread::spawn(move || {
        let _read_guard = state_hold.storage_cell.read().unwrap();
        let _ = entered_tx.send(());
        let _ = release_rx.blocking_recv();
    });
    entered_rx.await.unwrap();

    let state_swap = Arc::clone(&state);
    let elevated_pg = StorageEngine::new_lazy_postgres_for_test(state.events_tx.clone());
    let swap_task = tokio::spawn(async move {
        state_swap
            .swap_storage_at_epoch(elevated_pg, start_epoch, true)
            .await
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    perform_lock_workspace_sync(&state);
    let _ = release_tx.send(());
    holder.join().unwrap();

    let swap_res = swap_task.await.unwrap();
    assert!(
        swap_res.is_err(),
        "swap_storage_at_epoch must reject once workspace locks"
    );
    assert_eq!(state.auth.lock().unwrap().phase, AuthPhase::Locked);
    assert!(matches!(state.pool(), DbPool::Sqlite(_)));
    let rbac = state.rbac.lock().unwrap();
    assert!(!rbac.shared_db_mode && rbac.elevated_role.is_none());
    assert!(state.snapshot().unwrap().secrets.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_reconcile_tls_rejects_stale_epoch_without_clobbering_encrypted_settings_and_failed_pg_switch_avoids_split_brain(
) {
    use crate::commands::onboarding::reconcile_allow_insecure_certs_if_locked_false;
    use crate::commands::settings_db::configure_database_backend_inner;
    use crate::state::read_db_backend_kind;
    use soclens_secrets::settings_store::{
        default_local_keyfile_path, load_settings_from_path_async,
    };

    let pass = "CorrectHorse-BatteryStaple-42!";
    let ws = TestWorkspace::new("r6_reconcile_tls_and_backend_split_brain");
    let state = prepare_passphrase_locked_workspace(&ws, pass).await;

    // Seed an encrypted profile with a real connector URL + allow_insecure_certs=true on disk.
    let mut rich_store = SettingsStore::default();
    let prof_map = rich_store.profiles.entry("default".into()).or_default();
    prof_map.insert(
        "splunk_url".into(),
        "https://splunk.example.test:8089".into(),
    );
    prof_map.insert("allow_insecure_certs".into(), "true".into());
    save_settings_with_passphrase_async(
        rich_store,
        std::path::PathBuf::from(&state.settings_path),
        Zeroizing::new(pass.to_string()),
    )
    .await
    .expect("save rich settings");

    unlock_workspace_inner(&state, Some(pass.to_string()))
        .await
        .expect("unlock");
    let pre_lock_epoch = state.current_auth_epoch();

    // Lock the workspace (bumping auth_epoch and scrubbing in-memory settings_store to empty defaults),
    // then attempt TLS reconciliation with the stale pre-lock epoch: it MUST fail closed and NEVER
    // overwrite `settings.json` on disk with the scrubbed empty profile!
    perform_lock_workspace_sync(&state);
    let pass_z = Zeroizing::new(pass.to_string());
    let tls_res = reconcile_allow_insecure_certs_if_locked_false(
        &state,
        Some(&pass_z),
        None,
        "default",
        pre_lock_epoch,
    )
    .await;
    assert!(
        tls_res.is_err(),
        "reconcile_allow_insecure_certs_if_locked_false must reject stale pre-lock epoch"
    );

    let (disk_store, _) = load_settings_from_path_async(
        std::path::PathBuf::from(&state.settings_path),
        default_local_keyfile_path(),
        Some(pass_z),
    )
    .await
    .expect("reload encrypted settings from disk");
    assert_eq!(
        disk_store
            .profiles
            .get("default")
            .and_then(|m| m.get("splunk_url"))
            .map(String::as_str),
        Some("https://splunk.example.test:8089"),
        "stale TLS reconciliation after lock must NEVER clobber encrypted settings on disk"
    );

    // Failed PostgreSQL backend switch must fail closed BEFORE writing `"postgres"` to `db_backend.json`.
    unlock_workspace_inner(&state, Some(pass.to_string()))
        .await
        .expect("re-unlock");
    let bad_pg = configure_database_backend_inner(
        &state,
        Some("postgresql://soclens@127.0.0.1:1/unreachable?sslmode=disable".into()),
        false,
    )
    .await;
    assert!(bad_pg.is_err());
    assert_ne!(
        read_db_backend_kind(&state.workspace_dir).as_deref(),
        Some("postgres"),
        "failed PostgreSQL switch must not persist split-brain postgres marker to db_backend.json"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_queue_ai_batch_import_triage_and_refine_abort_on_lock_or_kill_switch_and_auto_name_rejects_cross_alert_thread(
) {
    use crate::commands::chat_collab::auto_name_chat_inner;
    use crate::commands::queue_v2::{
        import_alert_payload_inner, refine_closeout_note_inner, run_alert_ai_triage_inner,
    };
    use chrono::Utc;
    use soclens_core::{AlertQueueItem, AlertSource, AlertTriageThread, ChatMessage};
    use soclens_storage::{channels_repo, queue_repo};
    use std::sync::atomic::AtomicUsize;

    struct CountingDelayedLlm {
        hits: Arc<AtomicUsize>,
        notify: Arc<tokio::sync::Notify>,
    }
    impl wiremock::Respond for CountingDelayedLlm {
        fn respond(&self, _req: &wiremock::Request) -> ResponseTemplate {
            self.hits.fetch_add(1, Ordering::SeqCst);
            self.notify.notify_waiters();
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(3))
                .set_body_string(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"status\\\":\\\"ready\\\",\\\"verdict\\\":\\\"true_positive\\\"}\"}}]}\n\ndata: [DONE]\n\n",
                )
        }
    }

    let hits = Arc::new(AtomicUsize::new(0));
    let notify = Arc::new(tokio::sync::Notify::new());
    let llm_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(CountingDelayedLlm {
            hits: Arc::clone(&hits),
            notify: Arc::clone(&notify),
        })
        .mount(&llm_server)
        .await;

    let pass = "CorrectHorse-BatteryStaple-42!";
    let ws = TestWorkspace::new("r7_queue_ai_lock_and_kill_switch");
    let state = prepare_passphrase_locked_workspace(&ws, pass).await;
    unlock_workspace_inner(&state, Some(pass.to_string()))
        .await
        .expect("unlock");

    let configure_llm = |st: &AppState, base_uri: String| {
        st.update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("alice.analyst".into());
            snap.settings.llm_provider = "openai".into();
            snap.settings.llm_base_url = format!("{base_uri}/v1");
            snap.settings.llm_model = "gpt-4o-mini".into();
            snap.secrets.insert(
                "openai_api_key".into(),
                Zeroizing::new("synthetic-llm-key-for-race-test".into()),
            );
            snap.effective_secrets.insert(
                "openai_api_key".into(),
                "synthetic-llm-key-for-race-test".into(),
            );
        })
        .unwrap();
    };
    configure_llm(&state, llm_server.uri());

    // (a) Batch `import_alert_payload_inner(..., Some(true))` with 3 alerts:
    // lock fires during alert #1's delayed LLM call -> aborts alert #1 immediately,
    // sends ZERO outbound HTTP requests for alerts #2 and #3, and writes no post-lock triage!
    let batch_cp = serde_json::json!({
        "responseData": [
            {"entityId": "cp-batch-1", "senderEmail": "a@bad.example", "recipients": ["u@acme.example"], "subject": "Phish 1", "quarantineStatus": "quarantined", "threatType": "Phishing", "severity": "high", "tenant": "acme-corp"},
            {"entityId": "cp-batch-2", "senderEmail": "b@bad.example", "recipients": ["u@acme.example"], "subject": "Phish 2", "quarantineStatus": "quarantined", "threatType": "Phishing", "severity": "high", "tenant": "acme-corp"},
            {"entityId": "cp-batch-3", "senderEmail": "c@bad.example", "recipients": ["u@acme.example"], "subject": "Phish 3", "quarantineStatus": "quarantined", "threatType": "Phishing", "severity": "high", "tenant": "acme-corp"}
        ]
    })
    .to_string();

    let notified_first = notify.notified();
    tokio::pin!(notified_first);
    notified_first.as_mut().enable();
    let state_import = Arc::clone(&state);
    let import_task = tokio::spawn(async move {
        import_alert_payload_inner(
            &state_import,
            batch_cp,
            None,
            None,
            Some("acme-corp".into()),
            Some(true),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), notified_first)
        .await
        .expect("alert #1 LLM request reached wiremock");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let lock_t0 = Instant::now();
    lock_workspace_inner(&state)
        .await
        .expect("lock_workspace_inner");
    let import_res = tokio::time::timeout(Duration::from_millis(900), import_task)
        .await
        .expect("batch import must abort promptly on workspace lock without waiting 3s")
        .expect("join import_task");
    assert!(
        import_res.is_err(),
        "batch import must fail closed when workspace locks mid-triage"
    );
    assert!(lock_t0.elapsed() < Duration::from_millis(900));
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "alerts #2 and #3 must send ZERO outbound LLM HTTP requests after workspace lock"
    );

    // Re-unlock and verify alert #1 never received a post-lock ai_triage write, and alerts #2/#3 were never inserted.
    unlock_workspace_inner(&state, Some(pass.to_string()))
        .await
        .expect("re-unlock");
    configure_llm(&state, llm_server.uri());
    let items_after = queue_repo::list_queue_items(&state.pool(), "ws_default")
        .await
        .expect("list queue items");
    for item in &items_after {
        if item.external_id.starts_with("cp-batch-") {
            assert!(
                item.ai_triage.is_none(),
                "locked mid-flight alert `{}` must not persist ai_triage",
                item.external_id
            );
        }
    }
    assert!(
        !items_after.iter().any(|i| i.external_id == "cp-batch-2"),
        "post-lock batch iteration #2 must not insert alerts"
    );

    // (b) Global AI Kill Switch engagement mid-flight aborts `run_alert_ai_triage_inner` and `refine_closeout_note_inner`.
    let alert_a = AlertQueueItem {
        id: "alert_ks_a".into(),
        workspace_id: "ws_default".into(),
        tenant_id: "tenant-alpha".into(),
        source: AlertSource::SplunkEs,
        external_id: "ext-ks-a".into(),
        title: "Suspicious Lateral SMB".into(),
        severity: "high".into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        ..AlertQueueItem::default()
    };
    let alert_b = AlertQueueItem {
        id: "alert_ks_b".into(),
        workspace_id: "ws_default".into(),
        tenant_id: "tenant-bravo".into(),
        source: AlertSource::SplunkEs,
        external_id: "ext-ks-b".into(),
        title: "Foreign Tenant Alert".into(),
        severity: "medium".into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        ..AlertQueueItem::default()
    };
    queue_repo::upsert_queue_item(&state.pool(), &alert_a)
        .await
        .unwrap();
    queue_repo::upsert_queue_item(&state.pool(), &alert_b)
        .await
        .unwrap();

    let notified_triage = notify.notified();
    tokio::pin!(notified_triage);
    notified_triage.as_mut().enable();
    let st_triage = Arc::clone(&state);
    let triage_task = tokio::spawn(async move {
        run_alert_ai_triage_inner(&st_triage, "alert_ks_a".into(), Some(true)).await
    });
    tokio::time::timeout(Duration::from_secs(5), notified_triage)
        .await
        .expect("single triage request reached wiremock");
    state.kill_switch.set_engaged(true);
    let triage_res = tokio::time::timeout(Duration::from_millis(900), triage_task)
        .await
        .expect("run_alert_ai_triage_inner must abort immediately when Kill Switch engages")
        .expect("join triage_task");
    assert!(triage_res.is_err());
    assert!(queue_repo::get_queue_item(&state.pool(), "alert_ks_a")
        .await
        .unwrap()
        .unwrap()
        .ai_triage
        .is_none());
    state.kill_switch.set_engaged(false);

    let notified_refine = notify.notified();
    tokio::pin!(notified_refine);
    notified_refine.as_mut().enable();
    let st_refine = Arc::clone(&state);
    let refine_task = tokio::spawn(async move {
        refine_closeout_note_inner(
            &st_refine,
            "alert_ks_a".into(),
            "Analyst draft note".into(),
            "executive".into(),
            "true_positive".into(),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), notified_refine)
        .await
        .expect("refine note request reached wiremock");
    state.kill_switch.set_engaged(true);
    let refine_res = tokio::time::timeout(Duration::from_millis(900), refine_task)
        .await
        .expect("refine_closeout_note_inner must abort immediately when Kill Switch engages")
        .expect("join refine_task");
    assert!(refine_res.is_err());
    state.kill_switch.set_engaged(false);

    // (c) `auto_name_chat_inner` and `send_chat_message_with_stream_inner` reject cross-alert `sub_id`.
    let thr_a = AlertTriageThread {
        id: "th_alert_ks_a_custom".into(),
        alert_id: "alert_ks_a".into(),
        title: "Original Alert A Thread".into(),
        created_by: "alice.analyst".into(),
        created_at: Utc::now(),
        title_locked: false,
        auto_named: false,
        tool_config: Default::default(),
    };
    queue_repo::create_triage_thread(&state.pool(), &thr_a)
        .await
        .unwrap();
    channels_repo::append_chat_message(
        &state.pool(),
        &ChatMessage {
            id: "msg_cross_1".into(),
            scope_type: "queue".into(),
            scope_id: "alert_ks_b".into(),
            sub_id: thr_a.id.clone(),
            tenant_id: "global".into(),
            role: "user".into(),
            author: "alice.analyst".into(),
            content: "Spoofed cross alert title".into(),
            thinking_steps: vec![],
            tool_calls: vec![],
            matched_findings: vec![],
            sigma_card: None,
            learning_proposal: None,
            created_at: Utc::now(),
        },
    )
    .await
    .unwrap();

    for force_flag in [false, true] {
        let rename_err = auto_name_chat_inner(
            &state,
            "queue".into(),
            "alert_ks_b".into(),
            thr_a.id.clone(),
            Some(force_flag),
        )
        .await
        .expect_err("cross-alert auto_name_chat_inner must fail closed");
        assert!(
            rename_err.contains("Permission denied"),
            "got: {rename_err}"
        );
    }
    let persisted_thr_a = queue_repo::get_triage_thread(&state.pool(), &thr_a.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(persisted_thr_a.title, "Original Alert A Thread");

    let cross_send_err = send_chat_message_with_stream_inner(
        &state,
        "queue".into(),
        "alert_ks_b".into(),
        thr_a.id.clone(),
        "Attempt cross-alert thread post".into(),
        "tenant-bravo".into(),
        String::new(),
        None,
        None,
        None,
        Some(false),
        None,
        None,
    )
    .await
    .expect_err("cross-alert send_chat_message must fail closed");
    assert!(
        cross_send_err.contains("Permission denied"),
        "got: {cross_send_err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_complete_onboarding_and_configure_role_password_rollback_cleanly_on_concurrent_lock() {
    use crate::commands::onboarding::{complete_onboarding_inner, CompleteOnboardingPayload};
    use crate::commands::role_elevation::configure_role_password_inner;

    // (a) Concurrent lock during `complete_onboarding_inner` (parked at `swap_storage_at_epoch`
    // via a `storage_cell` read guard) must fail closed, stay `AuthPhase::Locked`, and leave
    // `vault_master_key`, `admin_settings_key`, `settings_store`, and `runtime_snapshot` scrubbed.
    let ws_ob = TestWorkspace::new("r8_onboarding_lock_race");
    let state_ob = Arc::new(
        AppState::new_locked_for_test(
            ws_ob.path_buf(),
            Arc::new(StaticOsAuthenticator::always_ok()),
        )
        .await,
    );
    state_ob.auth.lock().unwrap().phase = AuthPhase::OnboardingRequired;

    let st_hold = Arc::clone(&state_ob);
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let holder = std::thread::spawn(move || {
        let _rg = st_hold.storage_cell.read().unwrap();
        let _ = entered_tx.send(());
        let _ = release_rx.blocking_recv();
    });
    entered_rx.await.unwrap();

    let payload: CompleteOnboardingPayload = serde_json::from_value(serde_json::json!({
        "setupMode": "local_sqlite",
        "unlockMode": "master_passphrase",
        "masterPassphrase": "OnboardingPassphrase-Strong-2026!",
        "seedDemoAlerts": false,
        "allowInsecureCerts": false,
        "ai": {
            "provider": "openai",
            "model": "gpt-4o",
            "apiKey": "synthetic-onboarding-key-for-race-test"
        }
    }))
    .expect("deserialize CompleteOnboardingPayload");

    let st_run = Arc::clone(&state_ob);
    let ob_task = tokio::spawn(async move { complete_onboarding_inner(&st_run, payload).await });

    let vault_file = state_ob.workspace_dir.join("vault.enc.json");
    let deadline = Instant::now() + Duration::from_secs(90);
    while Instant::now() < deadline && !vault_file.exists() {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        vault_file.exists(),
        "onboarding did not reach storage swap stage before deadline"
    );
    tokio::time::sleep(Duration::from_millis(30)).await;

    perform_lock_workspace_sync(&state_ob);
    let _ = release_tx.send(());
    holder.join().unwrap();

    let ob_res = ob_task.await.unwrap();
    assert!(
        ob_res.is_err(),
        "complete_onboarding_inner must reject when workspace locks mid-onboarding"
    );
    assert_eq!(state_ob.auth.lock().unwrap().phase, AuthPhase::Locked);
    assert!(state_ob.vault_master_key.lock().unwrap().is_none());
    assert!(state_ob.admin_key_clone().is_none());
    assert!(state_ob
        .settings_store
        .lock()
        .unwrap()
        .profiles
        .values()
        .all(|m| m.is_empty()));
    assert!(state_ob.snapshot().unwrap().secrets.is_empty());

    // (b) Concurrent lock during `configure_role_password_inner` (parked at `upsert_role_policy`
    // via SQLite IMMEDIATE lock) must reject and leave `rbac.elevated_role == None`.
    let pass = "CorrectHorse-BatteryStaple-42!";
    let ws_rp = TestWorkspace::new("r8_role_password_lock_race");
    let state_rp = prepare_passphrase_locked_workspace(&ws_rp, pass).await;
    unlock_workspace_inner(&state_rp, Some(pass.to_string()))
        .await
        .expect("unlock");

    let db_path = state_rp.workspace_dir.join("soclens.db");
    let mut blocker = sqlx::sqlite::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&db_path)
            .busy_timeout(Duration::from_secs(5)),
    )
    .await
    .expect("open sqlite blocker");
    blocker
        .execute("BEGIN IMMEDIATE;")
        .await
        .expect("begin immediate");

    let st_cfg = Arc::clone(&state_rp);
    let role_admin_pw = uuid::Uuid::new_v4().simple().to_string();
    let cfg_task = tokio::spawn(async move {
        configure_role_password_inner(&st_cfg, "admin".into(), role_admin_pw, Some(60)).await
    });

    tokio::time::sleep(Duration::from_millis(80)).await;
    perform_lock_workspace_sync(&state_rp);
    let _ = blocker.execute("ROLLBACK;").await;
    drop(blocker);

    let cfg_res = cfg_task.await.unwrap();
    assert!(
        cfg_res.is_err(),
        "configure_role_password_inner must reject when workspace locks mid-execution"
    );
    assert_eq!(state_rp.auth.lock().unwrap().phase, AuthPhase::Locked);
    assert!(state_rp.rbac.lock().unwrap().elevated_role.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_swarm_lock_before_summary_write_rejects_and_persists_zero_messages() {
    use crate::commands::swarm::start_swarm_mission_with_sub_id_inner;
    use crate::commands::test_support::{set_analyst, set_role};
    use soclens_core::SwarmStreamEvent;

    let pass = "CorrectHorse-BatteryStaple-42!";
    let ws = TestWorkspace::new("r9_swarm_summary_lock_race");
    let state = prepare_passphrase_locked_workspace(&ws, pass).await;
    unlock_workspace_inner(&state, Some(pass.to_string()))
        .await
        .expect("unlock");
    set_role(&state, CallerRole::Tier2Analyst);
    set_analyst(&state, "tier2.race");

    let ch = create_channel_inner(
        &state,
        "Swarm Lock Race".into(),
        "hunt_channel".into(),
        String::new(),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("create channel");

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"data":[{"id":"gpt-4o"}]})),
        )
        .mount(&server)
        .await;

    let (hit_tx, mut hit_rx) = tokio::sync::mpsc::channel::<()>(1);
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(move |_req: &wiremock::Request| {
            let _ = hit_tx.try_send(());
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(80))
                .insert_header("content-type", "text/event-stream")
                .set_body_string(
                    "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"done\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
                )
        })
        .mount(&server)
        .await;

    let fake_key = ["test-", "openai-key-r9"].concat();
    state
        .update_snapshot(|snap| {
            snap.settings.llm_provider = "openai".into();
            snap.settings.llm_base_url = format!("{}/v1", server.uri());
            snap.settings.llm_model = "gpt-4o".into();
            snap.secrets
                .insert("openai_api_key".into(), fake_key.clone().into());
            snap.effective_secrets
                .insert("openai_api_key".into(), fake_key.clone());
        })
        .unwrap();

    // (a) Lock firing before the detached mission spawns rejects `start_swarm_mission_with_sub_id_inner`
    // and persists zero mission or summary rows.
    let (pre_entered_rx, pre_release_tx) = crate::commands::test_support::arm_pause_gate(format!(
        "swarm_pre_spawn:{}",
        ws.path().display()
    ));
    let st_pre = Arc::clone(&state);
    let ch_pre = ch.id.clone();
    let pre_task = tokio::spawn(async move {
        start_swarm_mission_with_sub_id_inner(
            &st_pre,
            "ws_default".into(),
            "channel".into(),
            ch_pre,
            None,
            "global".into(),
            "Verify pre-spawn lock-epoch gate".into(),
            Some(1),
            None,
            None,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(10), pre_entered_rx)
        .await
        .expect("pre-spawn gate timeout")
        .expect("pre-spawn gate channel open");
    perform_lock_workspace_sync(&state);
    let _ = pre_release_tx.send(());
    let pre_res = pre_task.await.expect("pre-spawn task join");
    assert!(
        pre_res.is_err(),
        "start_swarm_mission_with_sub_id_inner must reject when locked before spawn, got: {pre_res:?}"
    );
    assert_eq!(state.auth.lock().unwrap().phase, AuthPhase::Locked);
    assert!(
        soclens_storage::swarm_repo::list_missions(&state.pool(), "ws_default", "global", 20)
            .await
            .expect("list missions after pre-spawn lock")
            .is_empty(),
        "pre-spawn lock must persist zero swarm missions"
    );

    // (b) Re-unlock and pause deterministically right before the detached post-run chat summary write
    // (after `MissionCompleted` has been emitted): lock must prevent any `SOCLens Swarm` summary message
    // from persisting to `chat_messages`.
    unlock_workspace_inner(&state, Some(pass.to_string()))
        .await
        .expect("re-unlock");
    set_role(&state, CallerRole::Tier2Analyst);
    set_analyst(&state, "tier2.race");
    state
        .update_snapshot(|snap| {
            snap.settings.llm_provider = "openai".into();
            snap.settings.llm_base_url = format!("{}/v1", server.uri());
            snap.settings.llm_model = "gpt-4o".into();
            snap.secrets
                .insert("openai_api_key".into(), fake_key.clone().into());
            snap.effective_secrets
                .insert("openai_api_key".into(), fake_key.clone());
        })
        .unwrap();

    let (post_entered_rx, post_release_tx) = crate::commands::test_support::arm_pause_gate(
        format!("swarm_post_summary:{}", ws.path().display()),
    );
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<SwarmStreamEvent>();
    let launched = start_swarm_mission_with_sub_id_inner(
        &state,
        "ws_default".into(),
        "channel".into(),
        ch.id.clone(),
        None,
        "global".into(),
        "Verify post-mission lock-epoch gate".into(),
        Some(1),
        None,
        Some(ev_tx),
    )
    .await
    .expect("detached start returns immediately");
    assert_eq!(launched.status, "running");

    tokio::time::timeout(Duration::from_secs(10), hit_rx.recv())
        .await
        .expect("LLM hit timeout")
        .expect("LLM hit channel open");

    let mut saw_completed = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), ev_rx.recv()).await {
            if matches!(ev, SwarmStreamEvent::MissionCompleted { .. }) {
                saw_completed = true;
                break;
            }
        }
    }
    assert!(
        saw_completed,
        "expected detached mission to emit MissionCompleted before injecting post-run lock"
    );
    tokio::time::timeout(Duration::from_secs(10), post_entered_rx)
        .await
        .expect("post-summary gate timeout")
        .expect("post-summary gate channel open");

    // Lock the workspace right before `append_chat_message`.
    perform_lock_workspace_sync(&state);
    let _ = post_release_tx.send(());

    let settle = Instant::now() + Duration::from_secs(5);
    while state.swarm_supervisor.is_mission_running(&launched.id) && Instant::now() < settle {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(state.auth.lock().unwrap().phase, AuthPhase::Locked);

    let fresh = StorageEngine::connect_sqlite(&ws.path().join("soclens.db"))
        .await
        .expect("open fresh sqlite");
    let msgs = soclens_storage::channels_repo::list_chat_messages_for_tenant(
        &fresh.pool,
        "channel",
        &ch.id,
        "default",
        "global",
        50,
    )
    .await
    .expect("list chat messages");
    assert!(
        !msgs.iter().any(|m| m.author == "SOCLens Swarm"),
        "zero SOCLens Swarm summary messages may persist after workspace lock"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r10_update_auth_preferences_and_profile_commit_reject_stale_epochs() {
    use crate::commands::auth_preferences::{
        update_auth_preferences_inner, UpdateAuthPreferencesPayload,
    };
    use crate::commands::role_elevation::{
        drop_elevated_role_inner, sync_role_policy_flags_into_rbac_guarded,
    };
    use crate::commands::settings_db::apply_kill_switch_state;
    use crate::commands::settings_store_guard::commit_profile_candidate;
    use crate::commands::webhooks_store::save_notification_rules_inner;
    use soclens_secrets::{OsAuthAvailability, OsAuthError, OsAuthenticator};
    use soclens_storage::role_passwords_repo::upsert_role_policy;

    struct BlockingOsAuth {
        entered: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    }
    impl OsAuthenticator for BlockingOsAuth {
        fn availability(&self) -> OsAuthAvailability {
            StaticOsAuthenticator::always_ok().availability()
        }
        fn verify_local_user(&self, _reason: &str) -> Result<(), OsAuthError> {
            if let Some(tx) = self.entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release.lock().unwrap().take() {
                let _ = rx.blocking_recv();
            }
            Ok(())
        }
    }

    let ws = TestWorkspace::new("r10_v420_release");
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let auth_double = Arc::new(BlockingOsAuth {
        entered: std::sync::Mutex::new(Some(entered_tx)),
        release: std::sync::Mutex::new(Some(release_rx)),
    });
    let state = Arc::new(AppState::new_locked_for_test(ws.path_buf(), auth_double).await);
    {
        let mut auth = state.auth.lock().unwrap();
        auth.phase = AuthPhase::Unlocked;
        auth.unlock_mode = UnlockMode::OsNative;
        auth.touch_activity();
    }
    set_role(&state, CallerRole::Admin);
    set_analyst(&state, "admin.race");
    let stale_epoch = state.current_auth_epoch();

    // HIGH-1: pause update_auth_preferences_inner inside verify_local_user, lock, then resume.
    let st_c = Arc::clone(&state);
    let new_pw = format!("StrongPass-{}", uuid::Uuid::new_v4().simple());
    let pref_task = tokio::spawn(async move {
        update_auth_preferences_inner(
            &st_c,
            UpdateAuthPreferencesPayload {
                unlock_mode: UnlockMode::MasterPassphrase,
                current_passphrase: None,
                new_master_passphrase: Some(new_pw),
            },
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("os auth entered")
        .expect("channel");
    perform_lock_workspace_sync(&state);
    let _ = release_tx.send(());
    let pref_res = pref_task.await.expect("join");
    assert!(
        pref_res.as_ref().is_err_and(|e| e.contains("locked")),
        "expected locked error from update_auth_preferences_inner, got {pref_res:?}"
    );
    assert!(state.vault_master_key.lock().unwrap().is_none());
    assert!(state.auth.lock().unwrap().settings_passphrase.is_none());

    // HIGH-1: resolve_vault_master_key_for_write_at_epoch_async rejects stale epoch without caching.
    let vk_res = state
        .resolve_vault_master_key_for_write_at_epoch_async(
            Some(format!("Vk-{}", uuid::Uuid::new_v4().simple())),
            Some(stale_epoch),
        )
        .await;
    assert!(vk_res.is_err());
    assert!(state.vault_master_key.lock().unwrap().is_none());

    // HIGH-2: save_notification_rules_inner rejects while Locked without mutating snapshot.
    assert!(state.snapshot().unwrap().db_admin_rows.is_empty());
    let locked_rules = save_notification_rules_inner(&state, "default".into(), vec![], false).await;
    assert!(locked_rules.as_ref().is_err_and(|e| e.contains("locked")));
    assert!(state.snapshot().unwrap().db_admin_rows.is_empty());

    // HIGH-2: commit_profile_candidate rejects stale epoch and never resurrects secrets/settings_store.
    let mut candidate = std::collections::HashMap::new();
    candidate.insert(
        "openai_api_key".into(),
        ["sk-", "test", "0123456789abcdef0123"].concat(),
    );
    let commit_res = commit_profile_candidate(
        &state,
        "default",
        candidate,
        &[],
        &[],
        false,
        false,
        false,
        "webhook secrets",
        stale_epoch,
    )
    .await;
    assert!(commit_res.is_err());
    assert!(state.snapshot().unwrap().secrets.is_empty());
    assert!(state
        .settings_store
        .lock()
        .unwrap()
        .profiles
        .values()
        .all(|m| m.is_empty()));

    // MEDIUM-2: guarded policy sync never overwrites scrubbed RBAC flags when should_commit is false.
    let _ = upsert_role_policy(
        &state.pool(),
        "tier2",
        "argon2id-test-placeholder-hash",
        true,
        30,
        "admin.race",
    )
    .await;
    sync_role_policy_flags_into_rbac_guarded(&state.rbac, &state.pool(), || false).await;
    assert!(!state.rbac.lock().unwrap().tier2_password_policy_enabled);

    // MEDIUM-1: drop_elevated_role_inner rejects while locked.
    assert!(drop_elevated_role_inner(&state)
        .await
        .is_err_and(|e| e.contains("locked")));

    // Crates MEDIUM-1 coupled: apply_kill_switch_state rejects stale epoch, and when valid cancels swarm_cancel_tokens.
    assert!(
        apply_kill_switch_state(&state, true, "admin.race", "ipc", Some(stale_epoch))
            .await
            .is_err()
    );
    assert!(!state.kill_switch.is_engaged());

    {
        let mut auth = state.auth.lock().unwrap();
        auth.phase = AuthPhase::Unlocked;
        auth.touch_activity();
    }
    let live_epoch = state.current_auth_epoch();
    // HIGH-2: non-admin analyst rejected by save_notification_rules_inner.
    set_role(&state, CallerRole::Analyst);
    let analyst_rules =
        save_notification_rules_inner(&state, "default".into(), vec![], false).await;
    assert!(analyst_rules
        .as_ref()
        .is_err_and(|e| e.to_ascii_lowercase().contains("permission denied")
            || e.to_ascii_lowercase().contains("admin")));

    set_role(&state, CallerRole::Admin);
    let swarm_tok = tokio_util::sync::CancellationToken::new();
    state
        .swarm_cancel_tokens
        .lock()
        .unwrap()
        .insert("plan_test".into(), swarm_tok.clone());
    apply_kill_switch_state(&state, true, "admin.race", "ipc", Some(live_epoch))
        .await
        .expect("engage kill switch");
    assert!(swarm_tok.is_cancelled());
    assert!(state.kill_switch.is_engaged());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r_wave3_async_epoch_guards_reject_stale_and_locked_settings_without_persisting() {
    use crate::commands::settings_db::{save_settings_inner, SaveSettingsPayload};
    use crate::commands::settings_store::{
        get_structured_settings_inner, save_structured_settings_inner,
    };
    use crate::hydration_commit::{commit_profile_runtime_state, RuntimeCommitInputs};
    use crate::state::{local_preferences_path, read_db_backend_kind};
    use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings, UiBranding};
    use soclens_storage::audit_repo;
    use std::collections::HashMap;

    let pass = "CorrectHorse-BatteryStaple-42!";
    let ws = TestWorkspace::new("r_wave3_async_epoch_guards");
    let state = prepare_passphrase_locked_workspace(&ws, pass).await;
    let initial_settings_bytes = std::fs::read(&state.settings_path).expect("read settings");
    let backend_path = ws.path().join("db_backend.json");
    let prefs_path = local_preferences_path(ws.path());

    // 1. Locked `save_settings_inner` and `save_structured_settings_inner` fail closed immediately.
    let dirty_prefs = AppPreferences {
        timezone: "Europe/London".into(),
        ..Default::default()
    };
    let locked_save = save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: ConnectorSettings::default(),
            policy: AIPolicyConfig::default(),
            preferences: dirty_prefs.clone(),
            branding: UiBranding::default(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .expect_err("locked save_settings_inner must fail");
    assert!(locked_save.contains("locked"), "got: {locked_save}");

    let mut updates = HashMap::new();
    updates.insert("llm_model".into(), "should-not-write".into());
    let locked_struct =
        save_structured_settings_inner(&state, "default".into(), updates, vec![], true)
            .await
            .expect_err("locked save_structured_settings_inner must fail");
    assert!(locked_struct.contains("locked"), "got: {locked_struct}");
    assert_eq!(
        std::fs::read(&state.settings_path).unwrap(),
        initial_settings_bytes
    );
    assert!(!prefs_path.exists());
    assert!(!backend_path.exists());

    // 2. Unlock, lock, and re-unlock; stale epoch must fail even while workspace is unlocked again.
    unlock_workspace_inner(&state, Some(pass.to_string()))
        .await
        .expect("unlock 1");
    let stale_epoch = state.current_auth_epoch();
    let mut pg_profile = HashMap::new();
    pg_profile.insert("db_backend".into(), "sqlite".into());
    pg_profile.insert("llm_model".into(), "stale-model".into());

    perform_lock_workspace_sync(&state);
    unlock_workspace_inner(&state, Some(pass.to_string()))
        .await
        .expect("unlock 2");
    assert_ne!(state.current_auth_epoch(), stale_epoch);

    let mut stale_store = SettingsStore::default();
    stale_store
        .profiles
        .insert("default".into(), pg_profile.clone());
    let stale_err = commit_profile_runtime_state(
        &state,
        RuntimeCommitInputs {
            local_profile: &pg_profile,
            db_rows: &[],
            cleared_keys: &[],
            vault_baseline: None,
            clear_all_pam: false,
            new_store: Some(stale_store.clone()),
            new_encryption_summary: None,
            kv_branding: None,
            kv_policy: None,
            kv_prefs: Some(dirty_prefs.clone()),
            persist_kv: true,
            persist_settings_file: true,
            sync_db_backend: Some((ws.path(), &pg_profile)),
            expected_auth_epoch: Some(stale_epoch),
        },
    )
    .await
    .expect_err("stale epoch commit_profile_runtime_state must fail");
    assert!(stale_err.contains("locked"), "got: {stale_err}");
    assert_eq!(
        std::fs::read(&state.settings_path).unwrap(),
        initial_settings_bytes
    );
    assert!(!backend_path.exists());
    assert!(!prefs_path.exists());
    assert_eq!(
        audit_repo::get_kv_setting(&state.pool(), "app_preferences")
            .await
            .expect("kv read"),
        None
    );

    // 3. Mid-flight lock during `commit_profile_runtime_state` after `persist_kv_snapshot` starts:
    // re-checks right before `save_settings_store_for_state` AND before `sync_db_backend_file_async`
    // must prevent overwriting `settings.json` and creating `db_backend.json`.
    for persist_settings_file in [true, false] {
        let epoch = state.current_auth_epoch();
        let st_hold = Arc::clone(&state);
        let (held_tx, held_rx) = tokio::sync::oneshot::channel();
        let (rel_tx, rel_rx) = tokio::sync::oneshot::channel();
        let holder = std::thread::spawn(move || {
            let _wg = st_hold.storage_cell.write().unwrap();
            let _ = held_tx.send(());
            let _ = rel_rx.blocking_recv();
        });
        held_rx.await.unwrap();

        let st_task = Arc::clone(&state);
        let ws_dir = ws.path_buf();
        let prof_clone = pg_profile.clone();
        let store_clone = stale_store.clone();
        let task = tokio::spawn(async move {
            commit_profile_runtime_state(
                &st_task,
                RuntimeCommitInputs {
                    local_profile: &prof_clone,
                    db_rows: &[],
                    cleared_keys: &[],
                    vault_baseline: None,
                    clear_all_pam: false,
                    new_store: Some(store_clone),
                    new_encryption_summary: None,
                    kv_branding: None,
                    kv_policy: None,
                    kv_prefs: None,
                    persist_kv: true,
                    persist_settings_file,
                    sync_db_backend: Some((ws_dir.as_path(), &prof_clone)),
                    expected_auth_epoch: Some(epoch),
                },
            )
            .await
        });

        let deadline = Instant::now() + Duration::from_secs(10);
        while state.runtime_commit_gate.try_lock().is_ok() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            state.runtime_commit_gate.try_lock().is_err(),
            "commit_profile_runtime_state should hold runtime_commit_gate before lock injection"
        );
        perform_lock_workspace_sync(&state);
        let _ = rel_tx.send(());
        holder.join().unwrap();

        let err = task
            .await
            .expect("join commit task")
            .expect_err("mid-flight lock must abort commit_profile_runtime_state");
        assert!(
            err.contains("workspace locked"),
            "persist_settings_file={persist_settings_file}: got {err}"
        );
        assert_eq!(
            std::fs::read(&state.settings_path).unwrap(),
            initial_settings_bytes
        );
        assert_eq!(read_db_backend_kind(ws.path()), None);
        assert!(!backend_path.exists());

        unlock_workspace_inner(&state, Some(pass.to_string()))
            .await
            .expect("re-unlock");
    }

    // 4. Deterministic post-`refresh_active_db_admin_rows` stepping via `#[cfg(test)]` one-shot
    // pause gates keyed by this test's unique `workspace_dir` (immune to CPU preemption / `sqlx`
    // worker scheduling under heavy CI load, and using zero sleeps).
    use crate::commands::test_support::arm_pause_gate;
    async fn clear_app_kv_rows(ws_path: &std::path::Path) {
        let fresh = StorageEngine::connect_sqlite(&ws_path.join("soclens.db"))
            .await
            .expect("open sqlite");
        if let DbPool::Sqlite(ref sq) = fresh.pool {
            sqlx::query("DELETE FROM app_kv_settings")
                .execute(sq)
                .await
                .expect("clear app_kv_settings");
        }
        fresh.shutdown().await;
    }

    // 4a. `get_structured_settings_inner` on a non-active profile: verify unlocked baseline succeeds,
    // then suspend strictly after swap #1 (`refresh_active_db_admin_rows` done), bump `auth_epoch`
    // (simulating ABA lock + re-unlock while parked before `settings_store.rs:163`), and assert
    // rejection specifically reports `"workspace locked"` (NOT `rbac.rs:408`).
    get_structured_settings_inner(&state, Some("secondary".into()))
        .await
        .expect("unlocked get_structured_settings_inner baseline");
    {
        let (entered_rx, release_tx) =
            arm_pause_gate(format!("vault_baseline:{}", ws.path().display()));
        let st_c = Arc::clone(&state);
        let task = tokio::spawn(async move {
            get_structured_settings_inner(&st_c, Some("secondary".into())).await
        });
        tokio::time::timeout(Duration::from_secs(60), entered_rx)
            .await
            .expect("get_structured_settings_aba entered vault_baseline")
            .expect("pause gate channel");
        state.auth_epoch.fetch_add(2, Ordering::SeqCst);
        let _ = release_tx.send(());
        let aba_err = task
            .await
            .expect("join")
            .expect_err("ABA epoch bump after refresh_active_db_admin_rows must reject");
        assert!(
            aba_err.to_ascii_lowercase().contains("locked"),
            "expected ensure_still_unlocked_at_epoch locked error, got: {aba_err}"
        );
    }

    // 4b. `save_settings_inner` vault path: seed `vault.enc.json`, pause strictly after swap #1
    // (frozen inside `load_encrypted_secrets_async` after `refresh_active_db_admin_rows`), lock the
    // workspace, and assert `ensure_still_unlocked_at_epoch` rejects with `"locked"` without
    // modifying `vault.enc.json`, `settings.json`, `local_preferences.json`, or `app_kv_settings`.
    let vault_path = ws.path().join("vault.enc.json");
    let mut initial_vault = HashMap::new();
    initial_vault.insert("splunk_token".into(), "initial-vault-token".into());
    soclens_secrets::local_vault::save_encrypted_secrets_async(
        vault_path.clone(),
        Zeroizing::new(pass.to_string()),
        "ws_default".to_string(),
        initial_vault,
    )
    .await
    .expect("seed vault.enc.json");
    let initial_vault_bytes = std::fs::read(&vault_path).expect("read vault.enc.json");
    let _ = std::fs::remove_file(&prefs_path);
    clear_app_kv_rows(ws.path()).await;
    {
        let mut next_secrets = HashMap::new();
        next_secrets.insert("splunk_token".into(), "rotated-must-not-persist".into());
        let (entered_rx, release_tx) =
            arm_pause_gate(format!("save_vault:{}", ws.path().display()));
        let st_c = Arc::clone(&state);
        let prefs_c = dirty_prefs.clone();
        let pass_s = pass.to_string();
        let task = tokio::spawn(async move {
            save_settings_inner(
                &st_c,
                SaveSettingsPayload {
                    settings: ConnectorSettings::default(),
                    policy: AIPolicyConfig::default(),
                    preferences: prefs_c,
                    branding: UiBranding::default(),
                    secrets: Some(next_secrets),
                    vault_passphrase: Some(pass_s),
                },
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(60), entered_rx)
            .await
            .expect("save_settings_vault_lock entered save_vault")
            .expect("pause gate channel");
        perform_lock_workspace_sync(&state);
        let _ = release_tx.send(());
        let err = task
            .await
            .expect("join")
            .expect_err("mid-flight lock during vault load must reject before vault write");
        assert!(
            err.to_ascii_lowercase().contains("locked"),
            "save_settings vault path expected locked error (not rbac.rs:408), got: {err}"
        );
    }
    assert_eq!(
        std::fs::read(&vault_path).expect("read vault after"),
        initial_vault_bytes,
        "vault.enc.json must not be overwritten after mid-flight lock"
    );
    assert_eq!(
        std::fs::read(&state.settings_path).unwrap(),
        initial_settings_bytes
    );
    assert!(!prefs_path.exists());
    {
        let fresh = StorageEngine::connect_sqlite(&ws.path().join("soclens.db"))
            .await
            .expect("open sqlite after 4b");
        assert_eq!(
            audit_repo::get_kv_setting(&fresh.pool, "app_preferences")
                .await
                .expect("kv read after 4b"),
            None
        );
        fresh.shutdown().await;
    }

    // 4c. `save_settings_inner` post-`save_local_preferences_async` KV write guard: re-unlock,
    // advance strictly past swap #2 (swap #1 = `refresh_active_db_admin_rows`, swap #2 =
    // `update_snapshot_if_unlocked_at_epoch` right before `save_local_preferences_async`), lock
    // while `save_local_preferences_async` is suspended, and assert `ensure_still_unlocked_at_epoch`
    // rejects with `"locked"` before writing `connector_settings` / `app_preferences` to SQLite KV.
    unlock_workspace_inner(&state, Some(pass.to_string()))
        .await
        .expect("re-unlock for 4c");
    clear_app_kv_rows(ws.path()).await;
    {
        let (entered_rx, release_tx) =
            arm_pause_gate(format!("save_prefs:{}", ws.path().display()));
        let st_c = Arc::clone(&state);
        let prefs_c = dirty_prefs.clone();
        let task = tokio::spawn(async move {
            save_settings_inner(
                &st_c,
                SaveSettingsPayload {
                    settings: ConnectorSettings::default(),
                    policy: AIPolicyConfig::default(),
                    preferences: prefs_c,
                    branding: UiBranding::default(),
                    secrets: None,
                    vault_passphrase: None,
                },
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(60), entered_rx)
            .await
            .expect("save_settings_post_prefs_lock entered save_prefs")
            .expect("pause gate channel");
        perform_lock_workspace_sync(&state);
        let _ = release_tx.send(());
        let err = task
            .await
            .expect("join")
            .expect_err("mid-flight lock during save_local_preferences_async must reject");
        assert!(
            err.to_ascii_lowercase().contains("locked"),
            "save_settings post-prefs expected locked error, got: {err}"
        );
    }
    {
        let fresh = StorageEngine::connect_sqlite(&ws.path().join("soclens.db"))
            .await
            .expect("open sqlite after 4c");
        for key in [
            "connector_settings",
            "app_preferences",
            "ai_policy",
            "ui_branding",
        ] {
            assert_eq!(
                audit_repo::get_kv_setting(&fresh.pool, key)
                    .await
                    .expect("kv read after 4c"),
                None,
                "post-lock save_settings_inner must not write `{key}` KV row"
            );
        }
        fresh.shutdown().await;
    }
}
