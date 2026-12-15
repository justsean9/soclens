//! Session role elevation (Tier-2 / Admin), role password policy management,
//! and optional PostgreSQL session credential swap IPC commands.

use crate::commands::auth::require_unlocked;
use crate::commands::rbac::{
    authorize_analyst_or_admin, caller_role_str, redacted_audit_log, require_admin,
    resolve_base_caller_role, resolve_caller_role, CallerRole, RbacContext,
};
use crate::state::{load_db_dsn_from_keyring_async, AppState, RuntimeSnapshot};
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
/// into `RbacContext` so shared PostgreSQL sessions enforce step-up elevation on boot and lock.
pub(crate) async fn sync_role_policy_flags_into_rbac(
    rbac_arc: &Arc<Mutex<RbacContext>>,
    pool: &DbPool,
) {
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
        rbac.tier2_password_policy_enabled = tier2_enabled;
        rbac.admin_password_policy_enabled = admin_enabled;
    }
}

async fn load_base_pg_dsn(state: &AppState) -> Option<Zeroizing<String>> {
    if let Some(dsn) = load_db_dsn_from_keyring_async().await {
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

    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let storage_cell = Arc::clone(&state.storage_cell);
        let events_tx = state.events_tx.clone();
        let rbac_arc = Arc::clone(&state.rbac);
        let runtime_snapshot = Arc::clone(&state.runtime_snapshot);
        let workspace_dir = state.workspace_dir.clone();
        let app_handle = Arc::clone(&state.app_handle);

        handle.spawn(async move {
            let allow_insecure_certs = runtime_snapshot
                .read()
                .ok()
                .map(|snap| snap.settings.allow_insecure_certs_enabled())
                .unwrap_or(false);
            let base_dsn = match load_db_dsn_from_keyring_async().await {
                Some(d) if !d.trim().is_empty() => Some(d),
                _ => runtime_snapshot
                    .read()
                    .ok()
                    .and_then(|snap| lookup_base_dsn_in_snapshot(&snap)),
            };
            let next_engine = if let Some(dsn) = base_dsn {
                match StorageEngine::connect_postgres_with_tls_options(
                    &dsn,
                    Some(events_tx),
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

            let Some(next) = next_engine else {
                return;
            };
            let next_pool = next.pool.clone();
            let old = {
                let mut guard = storage_cell.write().unwrap_or_else(|e| e.into_inner());
                std::mem::replace(&mut *guard, next.clone())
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

            if let Ok(mut rbac) = rbac_arc.lock() {
                rbac.shared_db_mode = is_postgres;
                rbac.db_session_user = db_session_user;
                rbac.db_role_is_admin = db_role_is_admin;
                rbac.db_role_is_tier2 = db_role_is_tier2;
                rbac.can_write_admin_settings = can_write;
                rbac.elevated_role = None;
                rbac.elevated_until = None;
                rbac.elevated_pg_session = false;
            }
            sync_role_policy_flags_into_rbac(&rbac_arc, &next_pool).await;
            if let Ok(guard) = app_handle.lock() {
                if let Some(handle) = guard.as_ref() {
                    let _ =
                        tauri::Emitter::emit(handle, "auth:state_changed", serde_json::json!({}));
                }
            }
        });
    }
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
    let pool = state.pool();
    sync_role_policy_flags_into_rbac(&state.rbac, &pool).await;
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
    require_unlocked(state)?;
    let actor = require_admin(state, "configure_role_password").await?;
    let (clean_role, _) = normalize_policy_role_name(&role_name)?;
    let ttl = session_ttl_minutes.unwrap_or(60).clamp(1, 1440);
    let pw = Zeroizing::new(password);

    let hash = tokio::task::spawn_blocking(move || hash_role_password(pw.as_str()))
        .await
        .map_err(|e| format!("Role password hash task failed: {e}"))?
        .map_err(|e| e.to_string())?;

    let summary = upsert_role_policy(&state.pool(), clean_role, &hash, true, ttl, &actor)
        .await
        .map_err(|e| e.to_string())?;

    if let Ok(mut rbac) = state.rbac.lock() {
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

    state.emit_auth_state_changed();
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
    require_unlocked(state)?;
    let actor = require_admin(state, "disable_role_password").await?;
    let (clean_role, _) = normalize_policy_role_name(&role_name)?;

    let updated = disable_role_policy(&state.pool(), clean_role, &actor)
        .await
        .map_err(|e| e.to_string())?;

    if updated {
        if let Ok(mut rbac) = state.rbac.lock() {
            if clean_role == "tier2" {
                rbac.tier2_password_policy_enabled = false;
            } else if clean_role == "admin" {
                rbac.admin_password_policy_enabled = false;
            }
        }
    }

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

    state.emit_auth_state_changed();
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
    require_unlocked(state)?;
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
            state.swap_storage(pg_engine).await;
            swapped_pg_session = true;
        }
    }

    let ttl_secs = (policy.session_ttl_minutes.max(1) as u64) * 60;
    {
        let mut rbac = state.rbac.lock().map_err(|e| e.to_string())?;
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
    require_unlocked(state)?;
    let actor = authorize_analyst_or_admin(state, "drop_elevated_role").await?;
    let was_elevated_pg = {
        let mut rbac = state.rbac.lock().map_err(|e| e.to_string())?;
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
        let base_dsn = load_base_pg_dsn(state).await.ok_or_else(|| {
            "Base PostgreSQL DSN unavailable to revert elevated session.".to_string()
        })?;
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
        state.swap_storage(pg_engine).await;
    }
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
