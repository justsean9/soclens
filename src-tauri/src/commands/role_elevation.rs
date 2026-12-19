//! Session role elevation (Tier-2 / Admin), role password policy management,
//! and optional PostgreSQL session credential swap IPC commands.

use crate::commands::rbac::{
    authorize_analyst_or_admin, caller_role_str, redacted_audit_log, require_admin,
    resolve_base_caller_role, resolve_caller_role, CallerRole, RbacContext,
};
use crate::state::{AppState, RuntimeSnapshot};
use crate::state_persistence::probe_postgres_session_identity_with_tier2;
use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use soclens_secrets::{hash_role_password, verify_role_password};
use soclens_storage::role_passwords_repo::{
    disable_role_policy, get_role_policy, list_role_policies, upsert_role_policy,
    RoleElevationPolicySummary,
};
use soclens_storage::{audit_repo, probe_can_write_admin_settings, DbPool, StorageEngine};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::State;
use zeroize::Zeroizing;

fn lookup_base_dsn_in_snapshot(snap: &RuntimeSnapshot) -> Option<Zeroizing<String>> {
    snap.secrets
        .iter()
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("db_dsn"))
        .map(|(_, v)| v.clone())
        .filter(|v| !v.trim().is_empty())
}

/// Sync `tier2_password_policy_enabled` and `admin_password_policy_enabled` flags from storage
/// into `RbacContext`, committing only when `should_commit()` still holds inside the RBAC lock.
pub(crate) async fn sync_role_policy_flags_into_rbac_guarded(
    rbac_arc: &Arc<Mutex<RbacContext>>,
    pool: &DbPool,
    should_commit: impl Fn() -> bool,
) {
    if !should_commit() {
        return;
    }
    let Ok(policies) = list_role_policies(pool).await else {
        return;
    };
    let tier2_enabled = policies
        .iter()
        .any(|p| p.role_name == "tier2" && p.configured && p.enabled);
    let admin_enabled = policies
        .iter()
        .any(|p| p.role_name == "admin" && p.configured && p.enabled);
    if let Ok(mut rbac) = rbac_arc.lock() {
        if !should_commit() {
            return;
        }
        rbac.tier2_password_policy_enabled = tier2_enabled;
        rbac.admin_password_policy_enabled = admin_enabled;
    }
}

pub(crate) async fn sync_role_policy_flags_for_epoch(
    state: &AppState,
    pool: &DbPool,
    start_epoch: u64,
) {
    sync_role_policy_flags_into_rbac_guarded(&state.rbac, pool, || {
        state.is_unlocked_at_epoch(start_epoch)
    })
    .await;
}

#[cfg(test)]
pub(crate) async fn sync_role_policy_flags_into_rbac(
    rbac_arc: &Arc<Mutex<RbacContext>>,
    pool: &DbPool,
) {
    sync_role_policy_flags_into_rbac_guarded(rbac_arc, pool, || true).await;
}

async fn load_base_pg_dsn(state: &AppState) -> Option<Zeroizing<String>> {
    let mode = state
        .auth
        .lock()
        .map(|a| a.unlock_mode)
        .unwrap_or(crate::auth_state::UnlockMode::MasterPassphrase);
    if let Some(dsn) = state.load_db_dsn_from_keybag_async(mode).await {
        if !dsn.trim().is_empty() {
            return Some(dsn);
        }
    }
    state
        .snapshot()
        .ok()
        .and_then(|snap| lookup_base_dsn_in_snapshot(&snap))
}

/// Clear expired role elevation state and, if an elevated PG session was active,
/// asynchronously revert the storage pool to the base analyst PG connection (or SQLite).
pub(crate) fn clear_expired_elevation_and_revert_pg_if_needed(state: &AppState) {
    let was_elevated_pg = {
        let Ok(mut rbac) = state.rbac.lock() else {
            return;
        };
        let expired = rbac.elevated_role.is_some()
            && rbac
                .elevated_until
                .is_some_and(|until| Instant::now() >= until);
        if !expired {
            return;
        }
        rbac.elevated_role = None;
        rbac.elevated_until = None;
        let was_pg = std::mem::take(&mut rbac.elevated_pg_session);
        if was_pg {
            rbac.db_role_is_admin = false;
            rbac.db_role_is_tier2 = false;
            rbac.can_write_admin_settings = false;
        }
        was_pg
    };

    if !was_elevated_pg || !matches!(state.pool(), DbPool::Postgres(_)) {
        return;
    }

    let start_epoch = state.auth_epoch.load(std::sync::atomic::Ordering::SeqCst);
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let storage_cell = Arc::clone(&state.storage_cell);
        let events_tx = state.events_tx.clone();
        let auth_arc = Arc::clone(&state.auth);
        let epoch_arc = Arc::clone(&state.auth_epoch);
        let rbac_arc = Arc::clone(&state.rbac);
        let runtime_snapshot = Arc::clone(&state.runtime_snapshot);
        let workspace_dir = state.workspace_dir.clone();
        let app_handle = Arc::clone(&state.app_handle);
        let keybag = state.keybag.clone();

        handle.spawn(async move {
            let allow_insecure_certs = runtime_snapshot
                .read()
                .ok()
                .map(|snap| snap.settings.allow_insecure_certs_enabled())
                .unwrap_or(false);
            let mode = auth_arc
                .lock()
                .map(|a| a.unlock_mode)
                .unwrap_or(crate::auth_state::UnlockMode::MasterPassphrase);
            let base_dsn = (mode == crate::auth_state::UnlockMode::OsNative)
                .then(|| {
                    keybag
                        .get(soclens_secrets::keybag::KEY_POSTGRES_DB_DSN)
                        .ok()
                        .flatten()
                })
                .flatten()
                .filter(|d| !d.trim().is_empty() && d.trim() != "********")
                .or_else(|| {
                    runtime_snapshot
                        .read()
                        .ok()
                        .and_then(|snap| lookup_base_dsn_in_snapshot(&snap))
                });
            let next_engine = if let Some(dsn) = base_dsn {
                match StorageEngine::connect_postgres_with_tls_options(
                    &dsn,
                    Some(events_tx.clone()),
                    false,
                    allow_insecure_certs,
                )
                .await
                {
                    Ok(pg) => Some(pg),
                    Err(_) => StorageEngine::connect_sqlite_with_options(
                        &workspace_dir.join("soclens.db"),
                        false,
                    )
                    .await
                    .ok(),
                }
            } else {
                StorageEngine::connect_sqlite_with_options(&workspace_dir.join("soclens.db"), false)
                    .await
                    .ok()
            };

            let Some(mut next) = next_engine else {
                return;
            };
            let is_valid = || {
                epoch_arc.load(std::sync::atomic::Ordering::SeqCst) == start_epoch
                    && auth_arc
                        .lock()
                        .map(|a| a.phase == crate::auth_state::AuthPhase::Unlocked)
                        .unwrap_or(false)
                    && rbac_arc
                        .lock()
                        .map(|r| r.elevated_role.is_none())
                        .unwrap_or(false)
            };
            if !is_valid() {
                next.shutdown().await;
                return;
            }
            next.events_tx = events_tx;
            let next_pool = next.pool.clone();
            let swapped_old = {
                let mut guard = storage_cell.write().unwrap_or_else(|e| e.into_inner());
                if !is_valid() {
                    None
                } else {
                    Some(std::mem::replace(&mut *guard, next.clone()))
                }
            };
            let Some(old) = swapped_old else {
                next.shutdown().await;
                return;
            };
            old.shutdown().await;

            let is_postgres = matches!(next_pool, DbPool::Postgres(_));
            let (db_session_user, db_role_is_admin, db_role_is_tier2, can_write) = if is_postgres {
                let (user, is_adm, is_t2) =
                    probe_postgres_session_identity_with_tier2(&next_pool).await;
                let cw = probe_can_write_admin_settings(&next_pool).await;
                (user, is_adm, is_t2, cw)
            } else {
                (None, false, false, true)
            };

            if epoch_arc.load(std::sync::atomic::Ordering::SeqCst) != start_epoch
                || !auth_arc
                    .lock()
                    .map(|a| a.phase == crate::auth_state::AuthPhase::Unlocked)
                    .unwrap_or(false)
            {
                return;
            }
            if let Ok(mut rbac) = rbac_arc.lock() {
                if rbac.elevated_role.is_some()
                    || epoch_arc.load(std::sync::atomic::Ordering::SeqCst) != start_epoch
                {
                    return;
                }
                rbac.shared_db_mode = is_postgres;
                rbac.db_session_user = db_session_user;
                rbac.db_role_is_admin = db_role_is_admin;
                rbac.db_role_is_tier2 = db_role_is_tier2;
                rbac.can_write_admin_settings = can_write;
                rbac.elevated_role = None;
                rbac.elevated_until = None;
                rbac.elevated_pg_session = false;
            }
            let still_unlocked = || {
                epoch_arc.load(std::sync::atomic::Ordering::SeqCst) == start_epoch
                    && auth_arc
                        .lock()
                        .map(|a| a.phase == crate::auth_state::AuthPhase::Unlocked)
                        .unwrap_or(false)
            };
            sync_role_policy_flags_into_rbac_guarded(&rbac_arc, &next_pool, still_unlocked).await;
            if still_unlocked() {
                if let Ok(guard) = app_handle.lock() {
                    if let Some(handle) = guard.as_ref() {
                        let _ = tauri::Emitter::emit(
                            handle,
                            "auth:state_changed",
                            serde_json::json!({}),
                        );
                    }
                }
            }
        });
    }
}

pub(crate) async fn swap_storage_at_epoch_impl(
    state: &AppState,
    mut next: StorageEngine,
    expected_epoch: u64,
    require_unlocked: bool,
) -> Result<(), String> {
    let is_valid = || {
        if require_unlocked {
            state.is_unlocked_at_epoch(expected_epoch)
        } else {
            state.current_auth_epoch() == expected_epoch
        }
    };
    if !is_valid() {
        next.shutdown().await;
        return Err("Permission denied: workspace lock state changed before storage swap.".into());
    }
    next.events_tx = state.events_tx.clone();
    let swapped_old = {
        let mut guard = state
            .storage_cell
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if !is_valid() {
            None
        } else {
            Some(std::mem::replace(&mut *guard, next.clone()))
        }
    };
    let Some(old) = swapped_old else {
        next.shutdown().await;
        return Err("Permission denied: workspace lock state changed during storage swap.".into());
    };
    old.shutdown().await;

    let is_postgres = matches!(next.pool, DbPool::Postgres(_));
    let (db_session_user, db_role_is_admin, db_role_is_tier2, can_write) = if is_postgres {
        let (user, is_adm, is_t2) = probe_postgres_session_identity_with_tier2(&next.pool).await;
        let cw = probe_can_write_admin_settings(&next.pool).await;
        (user, is_adm, is_t2, cw)
    } else {
        (None, false, false, true)
    };

    {
        let mut rbac = state.rbac.lock().map_err(|e| e.to_string())?;
        if !is_valid() {
            return Err(
                "Permission denied: workspace lock state changed during RBAC probe.".into(),
            );
        }
        rbac.shared_db_mode = is_postgres;
        rbac.db_session_user = db_session_user;
        rbac.db_role_is_admin = db_role_is_admin;
        rbac.db_role_is_tier2 = db_role_is_tier2;
        rbac.can_write_admin_settings = can_write;
        rbac.elevated_role = None;
        rbac.elevated_until = None;
    }
    if !is_valid() {
        return Err("Permission denied: workspace lock state changed after RBAC update.".into());
    }
    sync_role_policy_flags_into_rbac_guarded(&state.rbac, &next.pool, &is_valid).await;
    if !is_valid() {
        return Err("Permission denied: workspace lock state changed before rehydration.".into());
    }
    if let Err(err) = crate::hydration_commit::rehydrate_state_from_storage_with_epoch_impl(
        state,
        &next,
        None,
        true,
        &[],
        require_unlocked.then_some(expected_epoch),
    )
    .await
    {
        if require_unlocked && !state.is_unlocked_at_epoch(expected_epoch) {
            return Err(err);
        }
        eprintln!("[soclens] Snapshot rehydration after storage swap failed: {err}");
    }
    Ok(())
}

pub(crate) fn summarize_rbac_for_auth_status(
    state: &AppState,
) -> Result<
    (
        String,
        crate::commands::auth_preferences::RoleElevationSummary,
    ),
    String,
> {
    let (os_identity, can_write_admin_settings, elevated_until_epoch_ms) = {
        let rbac = state
            .rbac
            .lock()
            .map_err(|_| "RBAC state unavailable.".to_string())?;
        let until_ms = rbac.elevated_until.and_then(|u| {
            let now = Instant::now();
            (u > now).then(|| {
                let rem = u.saturating_duration_since(now);
                (chrono::Utc::now() + chrono::Duration::from_std(rem).unwrap_or_default())
                    .timestamp_millis()
            })
        });
        (
            rbac.os_identity.analyst_id.clone(),
            rbac.can_write_admin_settings,
            until_ms,
        )
    };
    let base_role = crate::commands::rbac::caller_role_str(
        crate::commands::rbac::resolve_base_caller_role(state)
            .unwrap_or(crate::commands::rbac::CallerRole::Analyst),
    )
    .to_string();
    let (_, effective_role) =
        crate::commands::rbac::resolve_caller_rbac_role(state).unwrap_or((false, "analyst".into()));
    Ok((
        os_identity,
        crate::commands::auth_preferences::RoleElevationSummary {
            base_role,
            effective_role,
            elevated_until_epoch_ms,
            can_write_admin_settings,
        },
    ))
}

pub(crate) fn is_lock_revert_epoch_valid(
    auth: &std::sync::Mutex<crate::auth_state::AuthRuntimeState>,
    auth_epoch: &std::sync::atomic::AtomicU64,
    expected_lock_epoch: u64,
) -> bool {
    auth_epoch.load(std::sync::atomic::Ordering::SeqCst) == expected_lock_epoch
        && auth
            .lock()
            .map(|a| a.phase == crate::auth_state::AuthPhase::Locked)
            .unwrap_or(false)
}

async fn revert_pg_to_sqlite_for_lock_arcs(
    storage_cell: Arc<std::sync::RwLock<StorageEngine>>,
    events_tx: tokio::sync::broadcast::Sender<soclens_storage::WorkspaceSyncEvent>,
    auth_arc: Arc<std::sync::Mutex<crate::auth_state::AuthRuntimeState>>,
    epoch_arc: Arc<std::sync::atomic::AtomicU64>,
    rbac_arc: Arc<std::sync::Mutex<crate::commands::rbac::RbacContext>>,
    workspace_dir: std::path::PathBuf,
    lock_epoch: u64,
) {
    let is_pg = storage_cell
        .read()
        .map(|g| matches!(g.pool, DbPool::Postgres(_)))
        .unwrap_or(false);
    if !is_pg || !is_lock_revert_epoch_valid(&auth_arc, &epoch_arc, lock_epoch) {
        return;
    }
    let Ok(mut boot_sqlite) =
        StorageEngine::connect_sqlite_with_options(&workspace_dir.join("soclens.db"), false).await
    else {
        return;
    };
    if !is_lock_revert_epoch_valid(&auth_arc, &epoch_arc, lock_epoch) {
        boot_sqlite.shutdown().await;
        return;
    }
    boot_sqlite.events_tx = events_tx;
    let outcome = {
        let mut guard = storage_cell.write().unwrap_or_else(|e| e.into_inner());
        if !is_lock_revert_epoch_valid(&auth_arc, &epoch_arc, lock_epoch) {
            Err(boot_sqlite)
        } else {
            let old = std::mem::replace(&mut *guard, boot_sqlite);
            if let Ok(mut rbac) = rbac_arc.lock() {
                *rbac = crate::commands::rbac::RbacContext::for_local_sqlite();
            }
            Ok(old)
        }
    };
    match outcome {
        Ok(old_engine) => old_engine.shutdown().await,
        Err(unused_sqlite) => unused_sqlite.shutdown().await,
    }
}

pub(crate) async fn revert_pg_to_sqlite_for_lock(state: &AppState, lock_epoch: u64) {
    revert_pg_to_sqlite_for_lock_arcs(
        Arc::clone(&state.storage_cell),
        state.events_tx.clone(),
        Arc::clone(&state.auth),
        Arc::clone(&state.auth_epoch),
        Arc::clone(&state.rbac),
        state.workspace_dir.clone(),
        lock_epoch,
    )
    .await;
}

pub(crate) fn spawn_lock_sqlite_revert(state: &AppState, lock_epoch: u64) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let storage_cell = Arc::clone(&state.storage_cell);
    let events_tx = state.events_tx.clone();
    let auth_arc = Arc::clone(&state.auth);
    let epoch_arc = Arc::clone(&state.auth_epoch);
    let rbac_arc = Arc::clone(&state.rbac);
    let workspace_dir = state.workspace_dir.clone();
    handle.spawn(async move {
        revert_pg_to_sqlite_for_lock_arcs(
            storage_cell,
            events_tx,
            auth_arc,
            epoch_arc,
            rbac_arc,
            workspace_dir,
            lock_epoch,
        )
        .await;
    });
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleElevationStatusPayload {
    pub base_role: String,
    pub effective_role: String,
    pub elevated_until_epoch_ms: Option<i64>,
    pub can_write_admin_settings: bool,
    pub is_shared_db: bool,
    pub policies: Vec<RoleElevationPolicySummary>,
}

fn normalize_policy_role_name(raw: &str) -> Result<(&'static str, CallerRole), String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tier2" | "tier2_analyst" => Ok(("tier2", CallerRole::Tier2Analyst)),
        "admin" => Ok(("admin", CallerRole::Admin)),
        _ => Err("Invalid target role; expected 'tier2' or 'admin'.".to_string()),
    }
}

pub async fn get_role_elevation_status_inner(
    state: &AppState,
) -> Result<RoleElevationStatusPayload, String> {
    let start_epoch = state.current_auth_epoch();
    let pool = state.pool();
    sync_role_policy_flags_into_rbac_guarded(&state.rbac, &pool, || {
        state.is_unlocked_at_epoch(start_epoch)
    })
    .await;
    let is_shared_db = matches!(pool, DbPool::Postgres(_));
    let (can_write_admin_settings, elevated_until_epoch_ms) = {
        let rbac = state
            .rbac
            .lock()
            .map_err(|_| "RBAC state unavailable.".to_string())?;
        let until_ms = rbac.elevated_until.and_then(|u| {
            let now = Instant::now();
            (u > now).then(|| {
                let rem = u.saturating_duration_since(now);
                (chrono::Utc::now() + chrono::Duration::from_std(rem).unwrap_or_default())
                    .timestamp_millis()
            })
        });
        (rbac.can_write_admin_settings, until_ms)
    };
    let base = resolve_base_caller_role(state).unwrap_or(CallerRole::Analyst);
    let effective = resolve_caller_role(state).unwrap_or(CallerRole::Analyst);
    let policies = list_role_policies(&pool).await.unwrap_or_default();

    Ok(RoleElevationStatusPayload {
        base_role: caller_role_str(base).to_string(),
        effective_role: caller_role_str(effective).to_string(),
        elevated_until_epoch_ms,
        can_write_admin_settings,
        is_shared_db,
        policies,
    })
}

#[tauri::command]
pub async fn get_role_elevation_status(
    state: State<'_, AppState>,
) -> Result<RoleElevationStatusPayload, crate::ipc_error::IpcError> {
    get_role_elevation_status_inner(&state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn configure_role_password_inner(
    state: &AppState,
    role_name: String,
    password: String,
    session_ttl_minutes: Option<i32>,
) -> Result<RoleElevationPolicySummary, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let actor = require_admin(state, "configure_role_password").await?;
    let (clean_role, _) = normalize_policy_role_name(&role_name)?;
    let ttl = session_ttl_minutes.unwrap_or(60).clamp(1, 1440);
    let pw = Zeroizing::new(password);

    let hash = tokio::task::spawn_blocking(move || hash_role_password(pw.as_str()))
        .await
        .map_err(|e| format!("Role password hash task failed: {e}"))?
        .map_err(|e| e.to_string())?;

    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let summary = upsert_role_policy(&state.pool(), clean_role, &hash, true, ttl, &actor)
        .await
        .map_err(|e| e.to_string())?;

    {
        let mut rbac = state
            .rbac
            .lock()
            .map_err(|_| "RBAC state lock poisoned.".to_string())?;
        if !state.is_unlocked_at_epoch(start_epoch) {
            return Err(
                "Permission denied: workspace locked during role password configuration.".into(),
            );
        }
        if clean_role == "tier2" {
            rbac.tier2_password_policy_enabled = true;
        } else if clean_role == "admin" {
            rbac.admin_password_policy_enabled = true;
            if rbac.elevated_role != Some(CallerRole::Admin) {
                rbac.elevated_role = Some(CallerRole::Admin);
                rbac.elevated_until = Some(Instant::now() + Duration::from_secs((ttl as u64) * 60));
            }
        }
    }

    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let _ = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "role_password_configured",
            clean_role,
            "ok",
            &format!("Configured role elevation password for `{clean_role}` (ttl={ttl}m)"),
        ),
    )
    .await;

    if state.is_unlocked_at_epoch(start_epoch) {
        state.emit_auth_state_changed();
    }
    Ok(summary)
}

#[tauri::command]
pub async fn configure_role_password(
    state: State<'_, AppState>,
    role_name: String,
    password: String,
    session_ttl_minutes: Option<i32>,
) -> Result<RoleElevationPolicySummary, crate::ipc_error::IpcError> {
    configure_role_password_inner(&state, role_name, password, session_ttl_minutes)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn disable_role_password_inner(
    state: &AppState,
    role_name: String,
) -> Result<bool, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let actor = require_admin(state, "disable_role_password").await?;
    let (clean_role, _) = normalize_policy_role_name(&role_name)?;

    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let updated = disable_role_policy(&state.pool(), clean_role, &actor)
        .await
        .map_err(|e| e.to_string())?;

    {
        let mut rbac = state
            .rbac
            .lock()
            .map_err(|_| "RBAC state lock poisoned.".to_string())?;
        if !state.is_unlocked_at_epoch(start_epoch) {
            return Err("Permission denied: workspace locked during role password disable.".into());
        }
        if updated {
            if clean_role == "tier2" {
                rbac.tier2_password_policy_enabled = false;
            } else if clean_role == "admin" {
                rbac.admin_password_policy_enabled = false;
            }
        }
    }

    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let _ = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "role_password_disabled",
            clean_role,
            "ok",
            &format!("Disabled role elevation password for `{clean_role}`"),
        ),
    )
    .await;

    if state.is_unlocked_at_epoch(start_epoch) {
        state.emit_auth_state_changed();
    }
    Ok(updated)
}

#[tauri::command]
pub async fn disable_role_password(
    state: State<'_, AppState>,
    role_name: String,
) -> Result<bool, crate::ipc_error::IpcError> {
    disable_role_password_inner(&state, role_name)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn elevate_session_role_inner(
    state: &AppState,
    target_role: String,
    password: String,
    optional_pg_username: Option<String>,
    optional_pg_password: Option<String>,
) -> Result<RoleElevationStatusPayload, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let actor = authorize_analyst_or_admin(state, "elevate_session_role").await?;
    let (clean_role, caller_role) = normalize_policy_role_name(&target_role)?;
    let rate_scope = format!("role:{clean_role}");

    {
        let mut auth = state.auth.lock().map_err(|e| e.to_string())?;
        if let Err(secs) = auth.role_rate_limiter.check(&rate_scope) {
            return Err(format!(
                "Too many failed role elevation attempts. Try again in {secs}s."
            ));
        }
    }

    let policy = get_role_policy(&state.pool(), clean_role)
        .await
        .map_err(|e| e.to_string())?
        .filter(|p| p.enabled && !p.password_hash.trim().is_empty())
        .ok_or_else(|| {
            format!("Role elevation policy for `{clean_role}` is not configured or disabled.")
        })?;

    let pw = Zeroizing::new(password);
    let phc = policy.password_hash.clone();
    let verified = tokio::task::spawn_blocking(move || verify_role_password(pw.as_str(), &phc))
        .await
        .map_err(|e| format!("Role password verification task failed: {e}"))?
        .map_err(|e| redact_secrets(&e.to_string()))?;

    if !verified {
        let mut lockout_secs = None;
        if let Ok(mut auth) = state.auth.lock() {
            lockout_secs = auth.role_rate_limiter.record_failure(&rate_scope);
        }
        let _ = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "role_elevation_failed",
                clean_role,
                "denied",
                &format!("Invalid role elevation password for `{clean_role}`"),
            ),
        )
        .await;
        return Err(match lockout_secs {
            Some(secs) => {
                format!("Permission denied: invalid role password. Locked out for {secs}s.")
            }
            None => "Permission denied: invalid role elevation password.".to_string(),
        });
    }

    if let Ok(mut auth) = state.auth.lock() {
        auth.role_rate_limiter.reset(&rate_scope);
    }

    let mut swapped_pg_session = false;
    if let (Some(pg_user), Some(pg_pass)) = (
        optional_pg_username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        optional_pg_password.as_deref().filter(|s| !s.is_empty()),
    ) {
        if matches!(state.pool(), DbPool::Postgres(_)) {
            let base_dsn = load_base_pg_dsn(state).await.ok_or_else(|| {
                "Base PostgreSQL DSN unavailable in keyring or unlocked vault.".to_string()
            })?;
            let mut parsed =
                url::Url::parse(base_dsn.as_str()).map_err(|e| redact_secrets(&e.to_string()))?;
            parsed
                .set_username(pg_user)
                .map_err(|_| "Invalid PostgreSQL session username.".to_string())?;
            parsed
                .set_password(Some(pg_pass))
                .map_err(|_| "Invalid PostgreSQL session password.".to_string())?;
            let session_dsn = Zeroizing::new(parsed.to_string());
            let allow_insecure_certs = state
                .snapshot()
                .map(|s| s.settings.allow_insecure_certs_enabled())
                .unwrap_or(false);
            let pg_engine = StorageEngine::connect_postgres_with_tls_options(
                &session_dsn,
                Some(state.events_tx.clone()),
                false,
                allow_insecure_certs,
            )
            .await
            .map_err(|e| redact_secrets(&e.to_string()))?;
            state
                .swap_storage_at_epoch(pg_engine, start_epoch, true)
                .await?;
            swapped_pg_session = true;
        }
    }

    let ttl_secs = (policy.session_ttl_minutes.max(1) as u64) * 60;
    {
        let mut rbac = state.rbac.lock().map_err(|e| e.to_string())?;
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
        rbac.elevated_role = Some(caller_role);
        rbac.elevated_until = Some(Instant::now() + Duration::from_secs(ttl_secs));
        if swapped_pg_session {
            rbac.elevated_pg_session = true;
        }
    }

    let _ = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "role_elevated",
            clean_role,
            "ok",
            &format!(
                "Elevated session role to `{clean_role}` for {}m",
                policy.session_ttl_minutes
            ),
        ),
    )
    .await;
    state.emit_auth_state_changed();
    get_role_elevation_status_inner(state).await
}

#[tauri::command]
pub async fn elevate_session_role(
    state: State<'_, AppState>,
    target_role: String,
    password: String,
    optional_pg_username: Option<String>,
    optional_pg_password: Option<String>,
) -> Result<RoleElevationStatusPayload, crate::ipc_error::IpcError> {
    elevate_session_role_inner(
        &state,
        target_role,
        password,
        optional_pg_username,
        optional_pg_password,
    )
    .await
    .map_err(crate::ipc_error::IpcError::from)
}

pub async fn drop_elevated_role_inner(
    state: &AppState,
) -> Result<RoleElevationStatusPayload, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let actor = authorize_analyst_or_admin(state, "drop_elevated_role").await?;
    let was_elevated_pg = {
        let mut rbac = state.rbac.lock().map_err(|e| e.to_string())?;
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
        rbac.elevated_role = None;
        rbac.elevated_until = None;
        let was_pg = std::mem::take(&mut rbac.elevated_pg_session);
        if was_pg {
            rbac.db_role_is_admin = false;
            rbac.db_role_is_tier2 = false;
            rbac.can_write_admin_settings = false;
        }
        was_pg
    };
    if was_elevated_pg && matches!(state.pool(), DbPool::Postgres(_)) {
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
        let base_dsn = load_base_pg_dsn(state).await.ok_or_else(|| {
            "Base PostgreSQL DSN unavailable to revert elevated session.".to_string()
        })?;
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
        let allow_insecure_certs = state
            .snapshot()
            .map(|s| s.settings.allow_insecure_certs_enabled())
            .unwrap_or(false);
        let pg_engine = StorageEngine::connect_postgres_with_tls_options(
            &base_dsn,
            Some(state.events_tx.clone()),
            false,
            allow_insecure_certs,
        )
        .await
        .map_err(|e| redact_secrets(&e.to_string()))?;
        state
            .swap_storage_at_epoch(pg_engine, start_epoch, true)
            .await?;
    }
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let _ = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "role_elevation_dropped",
            "rbac",
            "ok",
            "Dropped elevated session role",
        ),
    )
    .await;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    state.emit_auth_state_changed();
    get_role_elevation_status_inner(state).await
}

#[tauri::command]
pub async fn drop_elevated_role(
    state: State<'_, AppState>,
) -> Result<RoleElevationStatusPayload, crate::ipc_error::IpcError> {
    drop_elevated_role_inner(&state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
