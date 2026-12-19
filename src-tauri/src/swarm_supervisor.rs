//! Detached lifecycle supervisor, `Zeroizing` credential lease registry, lock-policy
//! enforcement (`T-05`), and startup orphan recovery for Swarm v2 missions.

use crate::auth_state::{AuthPhase, AuthRuntimeState};
use crate::commands::rbac::redacted_audit_log;
use crate::state::AppState;
use chrono::Utc;
use soclens_ai::orchestrator::{ActiveRunInfo, KillSwitchController};
use soclens_ai::providers::resolve_effective_provider;
use soclens_ai::providers::routing::resolve_routing_config;
use soclens_ai::swarm::{
    resolve_role_model, run_or_resume_swarm_mission, StaticCredentialResolver,
    SwarmExecutionOptions, SwarmRunConfig,
};
use soclens_ai::AiError;
use soclens_core::ioc::extract_iocs;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    ChatMessage, ConnectorSettings, SwarmMission, SwarmRole, SwarmStreamEvent,
    SwarmWorkerAssignment,
};
use soclens_storage::{
    audit_repo, channels_repo, swarm_repo, swarm_v2_repo, DbPool, StorageEngine,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tauri::ipc::Channel;
use tokio::sync::{mpsc, Notify};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

const LOCK_PAUSE_SUMMARY: &str = "Mission paused at checkpoint due to workspace lock.";
const CREDS_PAUSE_SUMMARY: &str = "Mission paused at checkpoint: credentials unavailable.";

struct ActiveMission {
    run_gen: u64,
    cancel_token: CancellationToken,
    resolver: Arc<StaticCredentialResolver>,
    paused_by_lock: Arc<AtomicBool>,
    launched: bool,
}

/// Process-local registry of in-flight detached Swarm v2 missions and their
/// revocable `Zeroizing` credential leases.
#[derive(Clone, Default)]
pub struct SwarmSupervisor {
    inner: Arc<Mutex<HashMap<String, ActiveMission>>>,
    next_gen: Arc<AtomicU64>,
    checkpoint_notify: Arc<Notify>,
}

/// RAII reservation guard returned by [`SwarmSupervisor::reserve_and_register`].
/// Automatically removes the entry from the supervisor, `swarm_cancel_tokens`, and
/// `KillSwitchController` on drop unless promoted via [`SwarmSupervisor::activate_and_spawn`].
pub struct MissionReservation {
    supervisor: SwarmSupervisor,
    mission_id: String,
    run_gen: u64,
    swarm_cancel_tokens: Arc<Mutex<HashMap<String, CancellationToken>>>,
    kill_switch: KillSwitchController,
    registered_in_ks: bool,
    armed: bool,
}

impl MissionReservation {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for MissionReservation {
    fn drop(&mut self) {
        if self.armed {
            let ks = self.registered_in_ks.then_some(&self.kill_switch);
            self.supervisor.unregister_if_gen(
                &self.mission_id,
                self.run_gen,
                &self.swarm_cancel_tokens,
                ks,
            );
        }
    }
}

struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

struct DetachedCleanupGuard {
    supervisor: SwarmSupervisor,
    mission_id: String,
    run_gen: u64,
    resolver: Arc<StaticCredentialResolver>,
    swarm_cancel_tokens: Arc<Mutex<HashMap<String, CancellationToken>>>,
    kill_switch: KillSwitchController,
}

impl Drop for DetachedCleanupGuard {
    fn drop(&mut self) {
        self.resolver.clear();
        self.supervisor.unregister_if_gen(
            &self.mission_id,
            self.run_gen,
            &self.swarm_cancel_tokens,
            Some(&self.kill_switch),
        );
    }
}

/// Parameters required to execute a detached Swarm v2 mission after authorization.
pub struct SpawnMissionParams {
    pub storage: StorageEngine,
    pub cancel_token: CancellationToken,
    pub resolver: Arc<StaticCredentialResolver>,
    pub start_epoch: u64,
    pub cfg: SwarmRunConfig,
    pub options: SwarmExecutionOptions,
    pub precreated_mission: SwarmMission,
    pub event_sink_mirror: Option<mpsc::UnboundedSender<SwarmStreamEvent>>,
    pub actor: String,
    pub audit_action: &'static str,
    pub enabled_integrations_len: usize,
    pub post_summary_on_complete: bool,
}

struct RuntimeHandles {
    kill_switch: KillSwitchController,
    auth: Arc<Mutex<AuthRuntimeState>>,
    auth_epoch: Arc<AtomicU64>,
    swarm_cancel_tokens: Arc<Mutex<HashMap<String, CancellationToken>>>,
    #[cfg(test)]
    workspace_dir: std::path::PathBuf,
}

impl SwarmSupervisor {
    /// Return `true` while `mission_id` is reserved or executing inside this supervisor.
    pub fn is_mission_running(&self, mission_id: &str) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(mission_id)
    }

    /// Return `true` when `mission_id` has no active entry or its credential lease is revoked.
    pub fn is_mission_lease_revoked(&self, mission_id: &str) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(mission_id)
            .is_none_or(|e| e.resolver.is_revoked())
    }

    /// Atomically reserve `mission_id` (rejecting duplicates) and register it in
    /// `KillSwitchController` (`scope_type = "swarm"`) plus `state.swarm_cancel_tokens`
    /// before async setup begins.
    pub fn reserve_and_register(
        &self,
        state: &AppState,
        mission_id: &str,
        scope_id: &str,
        sub_id: &str,
        analyst: &str,
    ) -> Result<(MissionReservation, CancellationToken), String> {
        let placeholder_tok = CancellationToken::new();
        let run_gen = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.contains_key(mission_id) {
                return Err(format!("Swarm mission `{mission_id}` is already running."));
            }
            let gen_id = self.next_gen.fetch_add(1, Ordering::SeqCst) + 1;
            let empty_res = Arc::new(StaticCredentialResolver::default());
            empty_res.clear();
            guard.insert(
                mission_id.to_string(),
                ActiveMission {
                    run_gen: gen_id,
                    cancel_token: placeholder_tok,
                    resolver: empty_res,
                    paused_by_lock: Arc::new(AtomicBool::new(false)),
                    launched: false,
                },
            );
            gen_id
        };
        let mut reservation = MissionReservation {
            supervisor: self.clone(),
            mission_id: mission_id.to_string(),
            run_gen,
            swarm_cancel_tokens: Arc::clone(&state.swarm_cancel_tokens),
            kill_switch: state.kill_switch.clone(),
            registered_in_ks: false,
            armed: true,
        };
        let cancel_token = state
            .kill_switch
            .try_register_run(ActiveRunInfo {
                run_id: mission_id.to_string(),
                scope_type: "swarm".to_string(),
                scope_id: scope_id.to_string(),
                sub_id: sub_id.to_string(),
                analyst: analyst.to_string(),
            })
            .map_err(|_| "Global AI Kill Switch is engaged.".to_string())?;
        reservation.registered_in_ks = true;
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get_mut(mission_id) {
                if entry.run_gen == run_gen {
                    if entry.cancel_token.is_cancelled() {
                        cancel_token.cancel();
                    }
                    entry.cancel_token = cancel_token.clone();
                }
            }
        }
        {
            let mut tokens = state
                .swarm_cancel_tokens
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            tokens.insert(mission_id.to_string(), cancel_token.clone());
        }
        Ok((reservation, cancel_token))
    }

    /// Promote a reserved mission to an active leased detached task. Checks `expected_epoch`
    /// and the kill switch under the supervisor lock so a concurrent workspace lock either
    /// observes `launched == true` or rejects this launch cleanly.
    pub fn activate_and_spawn(
        &self,
        state: &AppState,
        mut reservation: MissionReservation,
        params: SpawnMissionParams,
    ) -> Result<(), String> {
        let run_gen = reservation.run_gen;
        let mission_id = reservation.mission_id.clone();
        let paused_by_lock = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !state.is_unlocked_at_epoch(params.start_epoch) {
                params.resolver.clear();
                return Err("Permission denied: workspace locked during operation.".into());
            }
            if state.kill_switch.is_engaged() {
                params.resolver.clear();
                return Err("Global AI Kill Switch is engaged.".into());
            }
            let Some(entry) = guard.get_mut(&mission_id).filter(|e| e.run_gen == run_gen) else {
                params.resolver.clear();
                return Err("Swarm mission registration was cancelled before launch.".into());
            };
            if entry.cancel_token.is_cancelled() {
                params.resolver.clear();
                return Err("Swarm mission cancelled before launch.".into());
            }
            entry.resolver = Arc::clone(&params.resolver);
            entry.launched = true;
            reservation.disarm();
            Arc::clone(&entry.paused_by_lock)
        };
        let handles = RuntimeHandles {
            kill_switch: state.kill_switch.clone(),
            auth: Arc::clone(&state.auth),
            auth_epoch: Arc::clone(&state.auth_epoch),
            swarm_cancel_tokens: Arc::clone(&state.swarm_cancel_tokens),
            #[cfg(test)]
            workspace_dir: state.workspace_dir.clone(),
        };
        let sup = self.clone();
        tokio::spawn(run_detached_mission(
            sup,
            run_gen,
            paused_by_lock,
            params,
            handles,
        ));
        Ok(())
    }

    /// Immediately cancel a mission, wipe its credential lease, and remove its tracking entries.
    pub fn stop_mission(&self, state: &AppState, mission_id: &str) -> bool {
        let removed = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(mission_id)
        };
        let was_active = if let Some(entry) = removed {
            entry.paused_by_lock.store(false, Ordering::SeqCst);
            entry.resolver.clear();
            entry.cancel_token.cancel();
            true
        } else {
            false
        };
        if let Ok(mut tokens) = state.swarm_cancel_tokens.lock() {
            if let Some(tok) = tokens.remove(mission_id) {
                tok.cancel();
            }
        }
        state.kill_switch.cancel_run(mission_id);
        state.kill_switch.unregister_run(mission_id);
        was_active
    }

    /// Pause and wipe all active credential leases on application exit.
    pub fn shutdown_all_for_exit(&self) {
        let entries: Vec<ActiveMission> = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, v)| v).collect()
        };
        for entry in entries {
            entry.paused_by_lock.store(true, Ordering::SeqCst);
            entry.resolver.clear();
            entry.cancel_token.cancel();
        }
    }

    fn unregister_if_gen(
        &self,
        mission_id: &str,
        run_gen: u64,
        swarm_cancel_tokens: &Arc<Mutex<HashMap<String, CancellationToken>>>,
        kill_switch: Option<&KillSwitchController>,
    ) {
        let removed = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.get(mission_id).is_some_and(|e| e.run_gen == run_gen) {
                guard.remove(mission_id).is_some()
            } else {
                false
            }
        };
        if removed {
            if let Ok(mut tokens) = swarm_cancel_tokens.lock() {
                tokens.remove(mission_id);
            }
            if let Some(ks) = kill_switch {
                ks.unregister_run(mission_id);
            }
            self.checkpoint_notify.notify_waiters();
        }
    }
}

pub(crate) fn should_keep_background_swarm_on_lock(
    allow_bg: bool,
    ks_engaged: bool,
    is_postgres: bool,
) -> bool {
    allow_bg && !ks_engaged && !is_postgres
}

/// Apply the workspace-lock run cancellation and Swarm credential-lease policy (`T-05`).
/// Must be called from `auth.rs` BEFORE `snap.settings` / `snap.policy` is wiped.
pub fn on_workspace_locked(state: &AppState) {
    // Use `try_read()` and fail closed to `true` so locking can never deadlock against a
    // concurrent `storage_cell.write()` waiter (e.g. mid-`swap_storage`).
    let is_postgres = state
        .storage_cell
        .try_read()
        .map(|g| matches!(g.pool, DbPool::Postgres(_)))
        .unwrap_or(true);
    on_workspace_locked_with_backend(state, is_postgres);
}

pub(crate) fn on_workspace_locked_with_backend(state: &AppState, is_postgres: bool) {
    let allow_bg = state
        .snapshot()
        .map(|s| s.policy.allow_background_swarm_while_locked)
        .unwrap_or(false);
    soclens_ai::providers::clear_directline_session_cache();
    let ks_engaged = state.kill_switch.is_engaged();
    if should_keep_background_swarm_on_lock(allow_bg, ks_engaged, is_postgres) {
        let launched_ids: HashSet<String> = {
            let guard = state
                .swarm_supervisor
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut kept = HashSet::new();
            for (id, entry) in guard.iter() {
                if entry.launched {
                    kept.insert(id.clone());
                } else {
                    entry.resolver.clear();
                    entry.cancel_token.cancel();
                }
            }
            kept
        };
        state.kill_switch.cancel_runs_except_scope("swarm");
        let cancelled_unsupervised: Vec<String> = {
            let mut tokens = state
                .swarm_cancel_tokens
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let drop_keys: Vec<String> = tokens
                .keys()
                .filter(|k| !launched_ids.contains(*k))
                .cloned()
                .collect();
            for key in &drop_keys {
                if let Some(tok) = tokens.remove(key) {
                    tok.cancel();
                }
            }
            drop_keys
        };
        for id in cancelled_unsupervised {
            state.kill_switch.cancel_run(&id);
        }
    } else {
        {
            let guard = state
                .swarm_supervisor
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for entry in guard.values() {
                if !ks_engaged {
                    entry.paused_by_lock.store(true, Ordering::SeqCst);
                }
                entry.resolver.clear();
                entry.cancel_token.cancel();
            }
        }
        state.kill_switch.cancel_all_runs();
        if let Ok(mut tokens) = state.swarm_cancel_tokens.lock() {
            for (_, tok) in tokens.drain() {
                tok.cancel();
            }
        }
    }
}

/// Wait (bounded to 3 seconds) for any mission flagged `paused_by_lock` to finish flushing
/// its checkpoint before tearing down or reverting the backing PostgreSQL pool.
pub(crate) async fn await_lock_checkpoints(state: &AppState) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let notified = state.swarm_supervisor.checkpoint_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let has_pending = {
            let guard = state
                .swarm_supervisor
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard
                .values()
                .any(|e| e.paused_by_lock.load(Ordering::SeqCst))
        };
        if !has_pending {
            return;
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            return;
        }
    }
}

/// Startup crash-recovery sweep: transitions orphaned `"running"` missions to
/// `"paused_checkpoint"` ONLY on local SQLite (never on shared PostgreSQL, so a
/// restarting desktop does not pause another online peer's running mission).
pub async fn recover_orphaned_swarm_missions(storage: &StorageEngine) -> Result<u64, String> {
    if !matches!(storage.pool, DbPool::Sqlite(_)) {
        return Ok(0);
    }
    swarm_v2_repo::mark_orphaned_running_missions_paused(&storage.pool)
        .await
        .map_err(|e| redact_secrets(&e.to_string()))
}

/// Build a `Zeroizing`-backed [`StaticCredentialResolver`] holding the real secret values
/// alongside a placeholder `HashMap<String, String>` containing ONLY the keys mapped to
/// `String::new()` (zero plaintext secret values stored in `SwarmRunConfig.secrets`).
pub fn build_credential_lease(
    effective_secrets: &HashMap<String, String>,
) -> (Arc<StaticCredentialResolver>, HashMap<String, String>) {
    let mut lease_map: HashMap<String, Zeroizing<String>> =
        HashMap::with_capacity(effective_secrets.len() + 1);
    for (k, v) in effective_secrets {
        lease_map.insert(k.clone(), Zeroizing::new(v.clone()));
        let lower = k.to_ascii_lowercase();
        if lower != *k && !v.trim().is_empty() {
            lease_map
                .entry(lower)
                .or_insert_with(|| Zeroizing::new(v.clone()));
        }
    }
    lease_map
        .entry("ollama_api_key".to_string())
        .or_insert_with(|| Zeroizing::new(String::new()));
    let placeholders: HashMap<String, String> = lease_map
        .keys()
        .map(|k| (k.clone(), String::new()))
        .collect();
    (
        Arc::new(StaticCredentialResolver::new(lease_map)),
        placeholders,
    )
}

pub(crate) fn zeroize_secret_map(map: &mut HashMap<String, String>) {
    for (_, mut v) in map.drain() {
        v.zeroize();
    }
}

pub(crate) struct ZeroizeMapGuard(pub(crate) HashMap<String, String>);

impl Drop for ZeroizeMapGuard {
    fn drop(&mut self) {
        zeroize_secret_map(&mut self.0);
    }
}

pub(crate) fn resolve_coordinator_model(
    settings: &ConnectorSettings,
    overrides: &[SwarmWorkerAssignment],
) -> String {
    if let Some(m) = overrides
        .iter()
        .find(|w| w.role == SwarmRole::Coordinator)
        .and_then(|w| w.model_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return m.to_string();
    }
    let _ = resolve_effective_provider(settings, None);
    let routing = resolve_routing_config(settings, None);
    let role_model = resolve_role_model(SwarmRole::Coordinator, &routing);
    if !role_model.trim().is_empty() {
        role_model
    } else {
        settings.llm_model.trim().to_string()
    }
}

pub(crate) async fn forward_events_while_unlocked<F>(
    mut rx: mpsc::UnboundedReceiver<SwarmStreamEvent>,
    auth: Arc<Mutex<AuthRuntimeState>>,
    auth_epoch: Arc<AtomicU64>,
    start_epoch: u64,
    mut send_fn: F,
) where
    F: FnMut(SwarmStreamEvent) -> bool,
{
    while let Some(evt) = rx.recv().await {
        if !is_unlocked_at_epoch_arcs(&auth, &auth_epoch, start_epoch) {
            break;
        }
        if !send_fn(evt) {
            break;
        }
    }
}

pub(crate) fn spawn_channel_forwarder(
    on_event: Channel<SwarmStreamEvent>,
    auth: Arc<Mutex<AuthRuntimeState>>,
    auth_epoch: Arc<AtomicU64>,
    start_epoch: u64,
) -> mpsc::UnboundedSender<SwarmStreamEvent> {
    let (tx, rx) = mpsc::unbounded_channel::<SwarmStreamEvent>();
    tokio::spawn(forward_events_while_unlocked(
        rx,
        auth,
        auth_epoch,
        start_epoch,
        move |evt| on_event.send(evt).is_ok(),
    ));
    tx
}

fn is_unlocked_at_epoch_arcs(
    auth: &Arc<Mutex<AuthRuntimeState>>,
    auth_epoch: &Arc<AtomicU64>,
    expected_epoch: u64,
) -> bool {
    auth.lock().is_ok_and(|a| {
        a.phase == AuthPhase::Unlocked && auth_epoch.load(Ordering::SeqCst) == expected_epoch
    })
}

async fn emit_terminal_event(
    storage: &StorageEngine,
    m: &SwarmMission,
    sink: &Option<mpsc::UnboundedSender<SwarmStreamEvent>>,
    evt: SwarmStreamEvent,
) {
    let emitted = swarm_v2_repo::append_sequenced_event(
        &storage.pool,
        &m.id,
        &m.workspace_id,
        &m.tenant_id,
        &evt,
    )
    .await
    .map_or(evt, |s| s.event);
    if let Some(tx) = sink {
        let _ = tx.send(emitted);
    }
}

async fn reset_in_progress_tasks(storage: &StorageEngine, m: &SwarmMission) {
    let Ok(tasks) =
        swarm_v2_repo::list_tasks(&storage.pool, &m.id, &m.workspace_id, &m.tenant_id).await
    else {
        return;
    };
    let now = Utc::now();
    for mut t in tasks.into_iter().filter(|t| t.status == "in_progress") {
        t.status = "pending".into();
        t.assigned_worker_id = None;
        t.updated_at = now;
        let _ = swarm_v2_repo::upsert_task(&storage.pool, &t).await;
    }
}

async fn pause_running_workers(storage: &StorageEngine, m: &SwarmMission) {
    let Ok(workers) = swarm_repo::list_mission_workers(&storage.pool, &m.id, &m.tenant_id).await
    else {
        return;
    };
    let now = Utc::now();
    for mut w in workers
        .into_iter()
        .filter(|w| w.workspace_id == m.workspace_id && w.status == "running")
    {
        w.status = "paused_checkpoint".into();
        w.updated_at = now;
        let _ = swarm_repo::upsert_worker(&storage.pool, &w).await;
    }
}

async fn persist_terminal_status(
    storage: &StorageEngine,
    fallback: &SwarmMission,
    sink: &Option<mpsc::UnboundedSender<SwarmStreamEvent>>,
    status: &str,
    message: &str,
    overwrite_non_running: bool,
) -> String {
    let mut mission = swarm_repo::get_mission(
        &storage.pool,
        &fallback.id,
        &fallback.workspace_id,
        &fallback.tenant_id,
    )
    .await
    .ok()
    .flatten()
    .unwrap_or_else(|| fallback.clone());
    if !overwrite_non_running && mission.status != "running" {
        return mission.status;
    }
    if status == "paused_checkpoint" {
        reset_in_progress_tasks(storage, &mission).await;
        pause_running_workers(storage, &mission).await;
    }
    let now = Utc::now();
    mission.status = status.to_string();
    mission.updated_at = now;
    mission.completed_at = matches!(status, "completed" | "aborted" | "cancelled").then_some(now);
    let _ = swarm_repo::upsert_mission(&storage.pool, &mission).await;
    let evt = if status == "paused_checkpoint" {
        SwarmStreamEvent::MissionCompleted {
            mission_id: mission.id.clone(),
            status: status.to_string(),
            summary: redact_secrets(message),
        }
    } else {
        SwarmStreamEvent::MissionError {
            mission_id: mission.id.clone(),
            error: redact_secrets(message),
        }
    };
    emit_terminal_event(storage, &mission, sink, evt).await;
    mission.status
}

async fn maybe_post_completion_summary(
    storage: &StorageEngine,
    mission: &SwarmMission,
    handles: &RuntimeHandles,
    start_epoch: u64,
) {
    if !matches!(mission.scope_type.as_str(), "channel" | "queue") {
        return;
    }
    if !is_unlocked_at_epoch_arcs(&handles.auth, &handles.auth_epoch, start_epoch) {
        return;
    }
    let Ok(events) =
        swarm_repo::list_board_events(&storage.pool, &mission.id, &mission.tenant_id, 50).await
    else {
        return;
    };
    let mut findings = Vec::new();
    let mut lines = vec![format!(
        "### Swarm Mission `{}` ({}) — `{}`",
        mission.id, mission.status, mission.title
    )];
    for ev in events
        .iter()
        .filter(|e| e.workspace_id == mission.workspace_id)
    {
        let clean = redact_secrets(&ev.content);
        lines.push(format!(
            "- **{}** ({}): {}",
            ev.author, ev.event_kind, clean
        ));
        for ioc in extract_iocs(&clean) {
            let val = redact_secrets(&ioc.value);
            if !val.is_empty() && !findings.contains(&val) {
                findings.push(val);
            }
        }
        for item in &ev.evidence {
            for ent in &item.entities {
                let val = redact_secrets(ent);
                if !val.is_empty() && !findings.contains(&val) {
                    findings.push(val);
                }
            }
        }
    }
    let chat_msg = ChatMessage {
        id: format!("msg_{}", Uuid::new_v4().simple()),
        scope_type: mission.scope_type.clone(),
        scope_id: mission.scope_id.clone(),
        sub_id: mission.sub_id.clone(),
        tenant_id: mission.tenant_id.clone(),
        role: "assistant".into(),
        author: "SOCLens Swarm".into(),
        content: redact_secrets(&lines.join("\n")),
        thinking_steps: vec![],
        tool_calls: vec![],
        matched_findings: findings,
        sigma_card: None,
        learning_proposal: None,
        created_at: Utc::now(),
    };
    #[cfg(test)]
    {
        let key = format!("swarm_post_summary:{}", handles.workspace_dir.display());
        crate::commands::test_support::maybe_hit_pause_gate(&key).await;
    }
    if !is_unlocked_at_epoch_arcs(&handles.auth, &handles.auth_epoch, start_epoch) {
        return;
    }
    if channels_repo::append_chat_message(&storage.pool, &chat_msg)
        .await
        .is_ok()
        && is_unlocked_at_epoch_arcs(&handles.auth, &handles.auth_epoch, start_epoch)
    {
        storage.emit_sync(
            "chat_message_created",
            &mission.scope_type,
            &mission.scope_id,
            &mission.sub_id,
        );
    }
}

async fn run_detached_mission(
    supervisor: SwarmSupervisor,
    run_gen: u64,
    paused_by_lock: Arc<AtomicBool>,
    params: SpawnMissionParams,
    handles: RuntimeHandles,
) {
    let mission_id = params.precreated_mission.id.clone();
    let cleanup = DetachedCleanupGuard {
        supervisor,
        mission_id: mission_id.clone(),
        run_gen,
        resolver: Arc::clone(&params.resolver),
        swarm_cancel_tokens: Arc::clone(&handles.swarm_cancel_tokens),
        kill_switch: handles.kill_switch.clone(),
    };
    let ks_watch = handles.kill_switch.clone();
    let res_watch = Arc::clone(&params.resolver);
    let tok_watch = params.cancel_token.clone();
    let watcher = AbortOnDrop(Some(tokio::spawn(async move {
        ks_watch.wait_engaged().await;
        res_watch.clear();
        tok_watch.cancel();
    })));
    let (run_res, aborted_by_lock) = tokio::select! {
        biased;
        _ = async {
            params.cancel_token.cancelled().await;
            if !paused_by_lock.load(Ordering::SeqCst) || handles.kill_switch.is_engaged() {
                std::future::pending::<()>().await;
            }
        } => (Err(AiError::Cancelled), true),
        r = run_or_resume_swarm_mission(
            &params.storage,
            &handles.kill_switch,
            &params.cancel_token,
            params.cfg,
            params.options,
        ) => (r, false),
    };
    params.resolver.clear();
    drop(watcher);

    let (final_status, err_detail) = if handles.kill_switch.is_engaged() {
        let overwrite = aborted_by_lock
            || matches!(&run_res, Ok(m) if m.status == "paused_checkpoint" || m.status == "running");
        let st = persist_terminal_status(
            &params.storage,
            &params.precreated_mission,
            &params.event_sink_mirror,
            "aborted",
            "Swarm aborted by AI Kill Switch.",
            overwrite,
        )
        .await;
        (st, None)
    } else if aborted_by_lock {
        let st = persist_terminal_status(
            &params.storage,
            &params.precreated_mission,
            &params.event_sink_mirror,
            "paused_checkpoint",
            LOCK_PAUSE_SUMMARY,
            true,
        )
        .await;
        (st, None)
    } else {
        match run_res {
            Ok(mission) => {
                if mission.status == "completed" && params.post_summary_on_complete {
                    maybe_post_completion_summary(
                        &params.storage,
                        &mission,
                        &handles,
                        params.start_epoch,
                    )
                    .await;
                }
                (mission.status, None)
            }
            Err(err) => {
                let (st, msg) = match &err {
                    AiError::CredentialsUnavailable(_) => {
                        ("paused_checkpoint", CREDS_PAUSE_SUMMARY.to_string())
                    }
                    AiError::KillSwitchEngaged => {
                        ("aborted", "Swarm aborted by AI Kill Switch.".to_string())
                    }
                    AiError::Cancelled if paused_by_lock.load(Ordering::SeqCst) => {
                        ("paused_checkpoint", LOCK_PAUSE_SUMMARY.to_string())
                    }
                    AiError::Cancelled => ("cancelled", "Swarm cancelled.".to_string()),
                    other => ("error", redact_secrets(&other.to_string())),
                };
                let overwrite = st == "paused_checkpoint" && paused_by_lock.load(Ordering::SeqCst);
                let final_st = persist_terminal_status(
                    &params.storage,
                    &params.precreated_mission,
                    &params.event_sink_mirror,
                    st,
                    &msg,
                    overwrite,
                )
                .await;
                (final_st, Some(msg))
            }
        }
    };
    params.storage.emit_sync(
        "swarm_mission_updated",
        &params.precreated_mission.scope_type,
        &params.precreated_mission.scope_id,
        &mission_id,
    );
    drop(cleanup);

    if is_unlocked_at_epoch_arcs(&handles.auth, &handles.auth_epoch, params.start_epoch) {
        let audit_status = match final_status.as_str() {
            "cancelled" | "aborted" => "cancelled",
            "error" | "failed" => "failed",
            _ => "ok",
        };
        let detail = match err_detail {
            Some(msg) => format!(
                "Swarm mission '{mission_id}' finished on tenant '{}' (status={final_status}, enabled_integrations={}): {msg}",
                params.precreated_mission.tenant_id, params.enabled_integrations_len
            ),
            None => format!(
                "Swarm mission '{mission_id}' finished on tenant '{}' (status={final_status}, enabled_integrations={})",
                params.precreated_mission.tenant_id, params.enabled_integrations_len
            ),
        };
        let _ = audit_repo::append_audit_log(
            &params.storage.pool,
            &redacted_audit_log(
                &params.actor,
                params.audit_action,
                &mission_id,
                audit_status,
                &detail,
            ),
        )
        .await;
    }
}
