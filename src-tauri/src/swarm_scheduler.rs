//! Lease-locked background scheduler daemon (`30s` poll, `120s` lease) for recurring
//! Swarm cron hunts and time-bounded watch schedules (`T-05`).

use crate::auth_state::AuthPhase;
use crate::commands::rbac::redacted_audit_log;
use crate::commands::swarm_ops::is_delegated_interactive_copilot_provider;
use crate::state::AppState;
use crate::swarm_supervisor::{
    build_credential_lease, resolve_coordinator_model, zeroize_secret_map, SpawnMissionParams,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use soclens_ai::swarm::{
    validate_cron_expression, SwarmExecutionOptions, SwarmRunConfig, DEFAULT_MAX_CONCURRENT_WORKERS,
};
use soclens_core::integrations::list_enabled_integration_ids;
use soclens_core::redaction::redact_secrets;
use soclens_core::{ChatToolConfig, SwarmBudgetConfig, SwarmMission, SwarmSchedule};
use soclens_storage::{audit_repo, swarm_repo, swarm_v2_repo, DbPool};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tauri::Manager;
use uuid::Uuid;

pub const SCHEDULER_POLL_INTERVAL_SECS: u64 = 30;
pub const SCHEDULER_LEASE_SECS: i64 = 120;
const MAX_SCHEDULES_PER_SCOPE_TICK: usize = 16;
const DEFAULT_SCHEDULE_SCOPE_ID: &str = "ch_general_hunt";

async fn list_enabled_schedule_scopes(pool: &DbPool) -> Vec<(String, String)> {
    match pool {
        DbPool::Sqlite(sq) => sqlx::query_as::<_, (String, String)>(
            "SELECT DISTINCT workspace_id, tenant_id FROM swarm_schedules WHERE enabled = 1 ORDER BY workspace_id ASC, tenant_id ASC",
        )
        .fetch_all(sq)
        .await
        .unwrap_or_default(),
        DbPool::Postgres(pg) => sqlx::query_as::<_, (String, String)>(
            "SELECT DISTINCT workspace_id, tenant_id FROM swarm_schedules WHERE enabled = 1 ORDER BY workspace_id ASC, tenant_id ASC",
        )
        .fetch_all(pg)
        .await
        .unwrap_or_default(),
    }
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

/// Execute one lease-locked scheduler sweep across all workspaces and tenants with enabled
/// schedules. Returns the number of due schedules claimed (never updates `last_activity_at`,
/// so idle auto-lock continues to fire normally).
pub async fn run_scheduler_tick(state: &AppState, lease_owner: &str, now: DateTime<Utc>) -> usize {
    let start_epoch = {
        let Ok(auth) = state.auth.lock() else {
            return 0;
        };
        if auth.phase != AuthPhase::Unlocked {
            return 0;
        }
        state.current_auth_epoch()
    };
    if state.kill_switch.is_engaged() {
        return 0;
    }
    let Ok(snap) = state.snapshot() else {
        return 0;
    };
    if snap.policy.kill_switch_engaged {
        return 0;
    }
    let storage = state.storage();
    let scopes = list_enabled_schedule_scopes(&storage.pool).await;
    if scopes.is_empty() {
        return 0;
    }

    let mut claimed_count = 0usize;
    for (workspace_id, tenant_id) in scopes {
        for _ in 0..MAX_SCHEDULES_PER_SCOPE_TICK {
            if !state.is_unlocked_at_epoch(start_epoch) || state.kill_switch.is_engaged() {
                return claimed_count;
            }
            let Ok(Some(mut sched)) = swarm_v2_repo::claim_due_schedule_lease(
                &storage.pool,
                &workspace_id,
                &tenant_id,
                lease_owner,
                SCHEDULER_LEASE_SECS,
                now,
            )
            .await
            else {
                break;
            };
            claimed_count += 1;
            advance_schedule_window(&mut sched, now);
            if !state.is_unlocked_at_epoch(start_epoch) || state.kill_switch.is_engaged() {
                return claimed_count;
            }
            let _ = swarm_repo::upsert_schedule(&storage.pool, &sched).await;
            let actor = if sched.created_by.trim().is_empty() {
                "scheduler".to_string()
            } else {
                sched.created_by.clone()
            };
            if sched.kind.eq_ignore_ascii_case("cron")
                && is_delegated_interactive_copilot_provider(&snap.settings)
            {
                let _ = audit_repo::append_audit_log(
                    &storage.pool,
                    &redacted_audit_log(
                        &actor,
                        "scheduled_swarm_dispatched",
                        &sched.id,
                        "denied",
                        "Skipped standing cron dispatch on delegated interactive Microsoft 365 Copilot provider",
                    ),
                )
                .await;
                continue;
            }
            dispatch_scheduled_mission(state, &snap, &storage, &sched, &actor, start_epoch).await;
        }
    }
    claimed_count
}

async fn dispatch_scheduled_mission(
    state: &AppState,
    snap: &crate::state::RuntimeSnapshot,
    storage: &soclens_storage::StorageEngine,
    sched: &SwarmSchedule,
    actor: &str,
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
        actor,
    ) else {
        return;
    };
    let mut raw_secrets = snap.effective_secrets.clone();
    let enabled_integrations_len =
        list_enabled_integration_ids(&snap.settings, Some(&raw_secrets)).len();
    let (resolver, placeholder_secrets) = build_credential_lease(&raw_secrets);
    zeroize_secret_map(&mut raw_secrets);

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
        created_by: redact_secrets(actor),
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
        actor: actor.to_string(),
        audit_action: "scheduled_swarm_dispatched",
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
                actor,
                "scheduled_swarm_dispatched",
                &mission_id,
                "ok",
                &format!(
                    "Dispatched {} schedule '{}' on tenant '{}'",
                    sched.kind, sched.id, sched.tenant_id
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
