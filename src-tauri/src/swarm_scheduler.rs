//! Lease-locked background scheduler daemon (`30s` poll, `120s` lease) for recurring
//! Swarm cron hunts and time-bounded watch schedules (`T-05`).

use crate::auth_state::AuthPhase;
use crate::commands::rbac::{
    redacted_audit_log, resolve_caller_role, resolve_verified_identity, CallerRole,
};
use crate::commands::swarm_ops::is_delegated_interactive_copilot_provider;
use crate::state::AppState;
use crate::swarm_supervisor::{
    build_credential_lease, resolve_coordinator_model, SpawnMissionParams, ZeroizeMapGuard,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use soclens_ai::swarm::{
    validate_cron_expression, SwarmExecutionOptions, SwarmRunConfig, DEFAULT_MAX_CONCURRENT_WORKERS,
};
use soclens_core::integrations::list_enabled_integration_ids;
use soclens_core::redaction::redact_secrets;
use soclens_core::{ChatToolConfig, SwarmBudgetConfig, SwarmMission, SwarmSchedule};
use soclens_storage::{audit_repo, swarm_repo, swarm_v2_repo, DbPool};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tauri::Manager;
use uuid::Uuid;

pub const SCHEDULER_POLL_INTERVAL_SECS: u64 = 30;
pub const SCHEDULER_LEASE_SECS: i64 = 120;
const MAX_SCHEDULES_PER_SCOPE_TICK: usize = 16;
const DEFAULT_SCHEDULE_SCOPE_ID: &str = "ch_general_hunt";

async fn list_enabled_schedule_scopes(pool: &DbPool, workspace_id: &str) -> Vec<(String, String)> {
    match pool {
        DbPool::Sqlite(sq) => sqlx::query_as::<_, (String, String)>(
            "SELECT DISTINCT workspace_id, tenant_id FROM swarm_schedules WHERE enabled = 1 AND workspace_id = ?1 ORDER BY workspace_id ASC, tenant_id ASC",
        )
        .bind(workspace_id)
        .fetch_all(sq)
        .await
        .unwrap_or_default(),
        DbPool::Postgres(pg) => sqlx::query_as::<_, (String, String)>(
            "SELECT DISTINCT workspace_id, tenant_id FROM swarm_schedules WHERE enabled = 1 AND workspace_id = $1 ORDER BY workspace_id ASC, tenant_id ASC",
        )
        .bind(workspace_id)
        .fetch_all(pg)
        .await
        .unwrap_or_default(),
    }
}

fn check_scheduler_caller(state: &AppState) -> Option<(u64, CallerRole, String)> {
    let start_epoch = {
        let auth = state.auth.lock().ok()?;
        if auth.phase != AuthPhase::Unlocked {
            return None;
        }
        state.current_auth_epoch()
    };
    let role = resolve_caller_role(state).ok()?;
    if role < CallerRole::Tier2Analyst {
        return None;
    }
    let identity = resolve_verified_identity(state).ok()?;
    let caller_id = identity.analyst_id.trim().to_string();
    if caller_id.is_empty() || !state.is_unlocked_at_epoch(start_epoch) {
        return None;
    }
    Some((start_epoch, role, caller_id))
}

fn advance_schedule_window(sched: &mut SwarmSchedule, now: DateTime<Utc>) {
    sched.last_run_at = Some(now);
    if sched.kind.eq_ignore_ascii_case("cron") {
        match validate_cron_expression(&sched.cron_expr, &sched.timezone) {
            Ok(next) => {
                let min_next = now + ChronoDuration::seconds(60);
                sched.next_run_at = Some(if next > now { next } else { min_next });
            }
            Err(_) => {
                sched.enabled = false;
                sched.next_run_at = None;
            }
        }
    } else {
        let interval = if sched.ttl_secs.unwrap_or(300) <= 300 {
            60
        } else {
            300
        };
        let candidate = now + ChronoDuration::seconds(interval);
        if sched
            .expires_at
            .is_some_and(|exp| exp <= now || candidate >= exp)
        {
            sched.enabled = false;
            sched.next_run_at = None;
        } else {
            sched.next_run_at = Some(candidate);
        }
    }
}

/// Execute one lease-locked scheduler sweep across the active workspace's tenants with enabled
/// schedules. Returns the number of due schedules dispatched (never updates `last_activity_at`,
/// so idle auto-lock continues to fire normally).
pub async fn run_scheduler_tick(state: &AppState, lease_owner: &str, now: DateTime<Utc>) -> usize {
    let Some((start_epoch, _, _)) = check_scheduler_caller(state) else {
        return 0;
    };
    if state.kill_switch.is_engaged() {
        return 0;
    }
    let active_ws = match state.storage().list_workspaces().await {
        Ok(ws) => ws
            .into_iter()
            .find(|w| !w.id.trim().is_empty())
            .map(|w| w.id)
            .unwrap_or_else(|| "ws_default".to_string()),
        Err(_) => return 0,
    };
    if !state.is_unlocked_at_epoch(start_epoch) {
        return 0;
    }
    run_scheduler_tick_for_workspace(state, &active_ws, lease_owner, now).await
}

/// Execute one lease-locked scheduler sweep restricted to `workspace_id`, gated on caller RBAC
/// (`>= Tier2Analyst`), verified identity, creator ownership (for non-Admin), explicit `cron`
/// approval, and fresh snapshot/kill-switch/epoch checks prior to each dispatch.
pub async fn run_scheduler_tick_for_workspace(
    state: &AppState,
    workspace_id: &str,
    lease_owner: &str,
    now: DateTime<Utc>,
) -> usize {
    let clean_ws = workspace_id.trim();
    if clean_ws.is_empty() {
        return 0;
    }
    let Some((start_epoch, role, caller_id)) = check_scheduler_caller(state) else {
        return 0;
    };
    if state.kill_switch.is_engaged() {
        return 0;
    }
    let required_creator = (role != CallerRole::Admin).then_some(caller_id.as_str());
    let storage = state.storage();
    let scopes = list_enabled_schedule_scopes(&storage.pool, clean_ws).await;
    if scopes.is_empty() {
        return 0;
    }

    let mut claimed_count = 0usize;
    let mut seen_ids: HashSet<String> = HashSet::new();
    for (scope_ws, tenant_id) in scopes {
        for _ in 0..MAX_SCHEDULES_PER_SCOPE_TICK {
            let Ok(pre_snap) = state.snapshot() else {
                return claimed_count;
            };
            if !state.is_unlocked_at_epoch(start_epoch)
                || state.kill_switch.is_engaged()
                || pre_snap.policy.kill_switch_engaged
            {
                return claimed_count;
            }
            let Ok(Some(mut sched)) = swarm_v2_repo::claim_due_schedule_lease_for_actor(
                &storage.pool,
                &scope_ws,
                &tenant_id,
                lease_owner,
                SCHEDULER_LEASE_SECS,
                required_creator,
                now,
            )
            .await
            else {
                break;
            };
            if !seen_ids.insert(sched.id.clone()) {
                break;
            }
            let schedule_owner = if sched.created_by.trim().is_empty() {
                "unknown".to_string()
            } else {
                sched.created_by.trim().to_string()
            };
            if sched.kind.eq_ignore_ascii_case("cron")
                && sched
                    .approved_by
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
            {
                let prev_last_run = sched.last_run_at;
                advance_schedule_window(&mut sched, now);
                sched.last_run_at = prev_last_run;
                sched.leased_by = None;
                sched.lease_until = None;
                if state.is_unlocked_at_epoch(start_epoch) {
                    let _ = swarm_repo::upsert_schedule(&storage.pool, &sched).await;
                    let _ = audit_repo::append_audit_log(
                        &storage.pool,
                        &redacted_audit_log(
                            &caller_id,
                            "swarm_schedule_dispatch",
                            &sched.id,
                            "denied",
                            &format!(
                                "Denied unapproved cron schedule '{}' (executed_by={}, schedule_owner={})",
                                sched.id, caller_id, schedule_owner
                            ),
                        ),
                    )
                    .await;
                }
                continue;
            }
            advance_schedule_window(&mut sched, now);
            let Ok(snap) = state.snapshot() else {
                return claimed_count;
            };
            if !state.is_unlocked_at_epoch(start_epoch)
                || state.kill_switch.is_engaged()
                || snap.policy.kill_switch_engaged
            {
                return claimed_count;
            }
            let _ = swarm_repo::upsert_schedule(&storage.pool, &sched).await;
            claimed_count += 1;
            if sched.kind.eq_ignore_ascii_case("cron")
                && is_delegated_interactive_copilot_provider(&snap.settings)
            {
                let _ = audit_repo::append_audit_log(
                    &storage.pool,
                    &redacted_audit_log(
                        &caller_id,
                        "swarm_schedule_dispatch",
                        &sched.id,
                        "denied",
                        &format!(
                            "Skipped standing cron dispatch on delegated interactive Microsoft 365 Copilot provider (executed_by={}, schedule_owner={})",
                            caller_id, schedule_owner
                        ),
                    ),
                )
                .await;
                continue;
            }
            let Ok(dispatch_snap) = state.snapshot() else {
                return claimed_count;
            };
            if !state.is_unlocked_at_epoch(start_epoch)
                || state.kill_switch.is_engaged()
                || dispatch_snap.policy.kill_switch_engaged
            {
                return claimed_count;
            }
            dispatch_scheduled_mission(
                state,
                &dispatch_snap,
                &storage,
                &sched,
                &caller_id,
                &schedule_owner,
                start_epoch,
            )
            .await;
        }
    }
    claimed_count
}

async fn dispatch_scheduled_mission(
    state: &AppState,
    snap: &crate::state::RuntimeSnapshot,
    storage: &soclens_storage::StorageEngine,
    sched: &SwarmSchedule,
    executed_by: &str,
    schedule_owner: &str,
    start_epoch: u64,
) {
    let clean_obj = redact_secrets(sched.prompt.trim());
    if clean_obj.is_empty() {
        return;
    }
    let mission_id = format!("swarm_{}", Uuid::new_v4().simple());
    let Ok((reservation, cancel_token)) = state.swarm_supervisor.reserve_and_register(
        state,
        &mission_id,
        DEFAULT_SCHEDULE_SCOPE_ID,
        "default",
        executed_by,
    ) else {
        return;
    };
    let raw_secrets = ZeroizeMapGuard(snap.effective_secrets.clone());
    let enabled_integrations_len =
        list_enabled_integration_ids(&snap.settings, Some(&raw_secrets.0)).len();
    let (resolver, placeholder_secrets) = build_credential_lease(&raw_secrets.0);
    drop(raw_secrets);

    let budget = SwarmBudgetConfig::default().clamped();
    let now = Utc::now();
    let title = format!(
        "Scheduled Swarm: {}",
        clean_obj.chars().take(48).collect::<String>()
    );
    let precreated = SwarmMission {
        id: mission_id.clone(),
        workspace_id: sched.workspace_id.clone(),
        tenant_id: sched.tenant_id.clone(),
        scope_type: "channel".into(),
        scope_id: DEFAULT_SCHEDULE_SCOPE_ID.into(),
        sub_id: "default".into(),
        title: title.clone(),
        objective: clean_obj.clone(),
        status: "running".into(),
        coordinator_model: resolve_coordinator_model(&snap.settings, &[]),
        created_by: redact_secrets(schedule_owner),
        created_at: now,
        updated_at: now,
        completed_at: None,
        budget,
        max_phases: budget.max_phases,
        ..Default::default()
    };
    if !state.is_unlocked_at_epoch(start_epoch)
        || cancel_token.is_cancelled()
        || state.kill_switch.is_engaged()
    {
        resolver.clear();
        return;
    }
    if swarm_repo::upsert_mission(&storage.pool, &precreated)
        .await
        .is_err()
    {
        resolver.clear();
        return;
    }
    let cfg = SwarmRunConfig {
        mission_id: mission_id.clone(),
        workspace_id: precreated.workspace_id.clone(),
        tenant_id: precreated.tenant_id.clone(),
        scope_type: precreated.scope_type.clone(),
        scope_id: precreated.scope_id.clone(),
        sub_id: precreated.sub_id.clone(),
        title,
        objective: clean_obj,
        prior_context: None,
        created_by: precreated.created_by.clone(),
        max_concurrent_workers: DEFAULT_MAX_CONCURRENT_WORKERS,
        settings: snap.settings.clone(),
        secrets: placeholder_secrets,
        policy: snap.policy.clone(),
        effective_cfg: ChatToolConfig {
            disabled_tools: snap.policy.disabled_tools.clone(),
            ..Default::default()
        },
        ..Default::default()
    };
    let options = SwarmExecutionOptions {
        existing_mission_id: None,
        budget: Some(budget),
        credential_resolver: Some(
            Arc::clone(&resolver) as Arc<dyn soclens_ai::swarm::SwarmCredentialResolver>
        ),
        event_sink: None,
        initial_seq_id: Some(0),
        precreated_mission: Some(precreated.clone()),
    };
    let params = SpawnMissionParams {
        storage: storage.clone(),
        cancel_token,
        resolver,
        start_epoch,
        cfg,
        options,
        precreated_mission: precreated.clone(),
        event_sink_mirror: None,
        actor: executed_by.to_string(),
        audit_action: "swarm_schedule_dispatch",
        enabled_integrations_len,
        post_summary_on_complete: false,
    };
    if state
        .swarm_supervisor
        .activate_and_spawn(state, reservation, params)
        .is_err()
    {
        let mut aborted = precreated;
        aborted.status = "cancelled".into();
        aborted.updated_at = Utc::now();
        let _ = swarm_repo::upsert_mission(&storage.pool, &aborted).await;
        return;
    }
    storage.emit_sync(
        "swarm_mission_updated",
        "channel",
        DEFAULT_SCHEDULE_SCOPE_ID,
        &mission_id,
    );
    if state.is_unlocked_at_epoch(start_epoch) {
        let _ = audit_repo::append_audit_log(
            &storage.pool,
            &redacted_audit_log(
                executed_by,
                "swarm_schedule_dispatch",
                &mission_id,
                "ok",
                &format!(
                    "Dispatched {} schedule '{}' on tenant '{}' (executed_by={}, schedule_owner={})",
                    sched.kind, sched.id, sched.tenant_id, executed_by, schedule_owner
                ),
            ),
        )
        .await;
    }
}

/// Long-running `30s` background loop for the Tauri desktop runtime.
pub async fn run_scheduler_daemon(app_handle: tauri::AppHandle) {
    let lease_owner = format!("desktop_{}", Uuid::new_v4().simple());
    let mut ticker = tokio::time::interval(Duration::from_secs(SCHEDULER_POLL_INTERVAL_SECS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        let is_quitting = app_handle
            .try_state::<AtomicBool>()
            .is_some_and(|f| f.load(Ordering::SeqCst));
        if is_quitting {
            break;
        }
        let Some(state) = app_handle.try_state::<AppState>() else {
            break;
        };
        let _ = run_scheduler_tick(&state, &lease_owner, Utc::now()).await;
    }
}
