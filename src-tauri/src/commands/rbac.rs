//! Centralized fail-closed RBAC verification, verified analyst identity resolution,
//! locked-setting protection, and redacted forensic audit log helpers.

use crate::hydration::SECRET_KEY_PAIRS;
use crate::state::AppState;
use chrono::Utc;
use soclens_core::identity::{resolve_analyst_identity, AnalystIdentity};
use soclens_core::redaction::redact_secrets;
use soclens_core::ForensicAuditLog;
use soclens_storage::admin_settings_repo::{
    load_effective_admin_rows_for_policy, AdminControlledSettingRow,
};
use soclens_storage::{audit_repo, DbPool};
use std::collections::HashSet;
use uuid::Uuid;

pub const ADMIN_ANALYSTS_ENV: &str = "SOCLENS_ADMIN_ANALYSTS";
pub const ADMIN_ANALYSTS_SETTING_KEY: &str = "soclens_admin_analysts";

pub use crate::commands::rbac_settings::enforce_save_settings_rbac;
pub use soclens_core::settings_specs::is_privileged_setting_key;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerRole {
    Analyst,
    Admin,
}

#[derive(Debug, Clone)]
pub struct RbacContext {
    /// Immutable OS identity captured once at process startup.
    pub os_identity: AnalystIdentity,
    /// Authenticated PostgreSQL session identity (`SELECT current_user`), when connected.
    pub db_session_user: Option<String>,
    /// True when PostgreSQL confirmed this session holds superuser or `soclens_admin` membership.
    pub db_role_is_admin: bool,
    /// Explicit lowercase admin analyst allowlist loaded from environment configuration.
    pub admin_analysts: HashSet<String>,
    /// True in shared multi-user database mode (always true for PostgreSQL pools).
    pub shared_db_mode: bool,
    /// Test-only role override (compiled only under `#[cfg(test)]`, never exposed via IPC).
    #[cfg(test)]
    pub role_override: Option<CallerRole>,
}

impl RbacContext {
    pub fn from_runtime(
        shared_db_mode: bool,
        db_session_user: Option<String>,
        db_role_is_admin: bool,
    ) -> Self {
        let os_identity = resolve_analyst_identity(None);
        let admin_analysts = std::env::var(ADMIN_ANALYSTS_ENV)
            .map(|raw| parse_admin_analysts_csv(&raw))
            .unwrap_or_default();
        Self {
            os_identity,
            db_session_user: db_session_user
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            db_role_is_admin,
            admin_analysts,
            shared_db_mode,
            #[cfg(test)]
            role_override: None,
        }
    }

    pub fn for_local_sqlite() -> Self {
        Self::from_runtime(false, None, false)
    }
}

pub fn parse_admin_analysts_csv(raw: &str) -> HashSet<String> {
    raw.split([',', ';', '\n'])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "system")
        .collect()
}

/// Resolve the active analyst identity without allowing spoofing in shared database mode.
///
/// - In shared PostgreSQL mode, user-editable `AppPreferences::manual_analyst_id` is ignored;
///   identity comes exclusively from the verified DB session user or immutable OS identity.
/// - In local SQLite mode, `manual_analyst_id` may be used for single-workstation workflows,
///   but reserved `"system"` impersonation is always rejected.
pub fn resolve_verified_identity(state: &AppState) -> Result<AnalystIdentity, String> {
    let rbac = state
        .rbac
        .lock()
        .map_err(|_| "Permission denied: RBAC state unavailable.".to_string())?
        .clone();
    let is_shared = matches!(state.storage.pool, DbPool::Postgres(_)) || rbac.shared_db_mode;

    if is_shared {
        let id = if let Some(db_user) = rbac
            .db_session_user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            AnalystIdentity {
                analyst_id: db_user.to_string(),
                display_name: db_user.to_string(),
                source: "pg_session".to_string(),
            }
        } else {
            AnalystIdentity {
                analyst_id: rbac.os_identity.analyst_id.clone(),
                display_name: rbac.os_identity.display_name.clone(),
                source: "os_verified".to_string(),
            }
        };
        if id.analyst_id.trim().is_empty() || id.analyst_id.trim().eq_ignore_ascii_case("system") {
            return Err("Permission denied: verified analyst identity is invalid.".into());
        }
        return Ok(id);
    }

    let manual = state
        .preferences
        .lock()
        .map_err(|_| "Permission denied: preferences state unavailable.".to_string())?
        .manual_analyst_id
        .clone();
    if let Some(m) = manual.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if m.eq_ignore_ascii_case("system") {
            return Err(
                "Permission denied: reserved identity `system` cannot be impersonated.".into(),
            );
        }
        return Ok(resolve_analyst_identity(Some(m)));
    }
    Ok(rbac.os_identity)
}

/// Fail-closed check verifying whether the current caller holds administrator privilege.
pub fn is_caller_admin(state: &AppState) -> Result<bool, String> {
    let rbac = state
        .rbac
        .lock()
        .map_err(|_| "Permission denied: RBAC state unavailable.".to_string())?
        .clone();

    #[cfg(test)]
    if let Some(override_role) = rbac.role_override {
        return Ok(override_role == CallerRole::Admin);
    }

    let is_shared = matches!(state.storage.pool, DbPool::Postgres(_)) || rbac.shared_db_mode;
    let verified_id = if is_shared {
        let Some(db_user) = rbac
            .db_session_user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(false);
        };
        db_user.to_ascii_lowercase()
    } else {
        rbac.os_identity.analyst_id.trim().to_ascii_lowercase()
    };
    if verified_id.is_empty() || verified_id == "system" {
        return Ok(false);
    }

    let mut allowlist = rbac.admin_analysts;
    {
        let rows = state
            .db_admin_rows
            .lock()
            .map_err(|_| "Permission denied: admin settings state unavailable.".to_string())?;
        for row in rows.iter() {
            if row.locked_for_analysts
                && row
                    .key
                    .trim()
                    .eq_ignore_ascii_case(ADMIN_ANALYSTS_SETTING_KEY)
            {
                allowlist.extend(parse_admin_analysts_csv(&row.value_text));
            }
        }
    }

    if !allowlist.is_empty() {
        return Ok(allowlist.contains(&verified_id) || (is_shared && rbac.db_role_is_admin));
    }

    if is_shared {
        return Ok(rbac.db_role_is_admin);
    }

    // Local SQLite single-user workstation: only the unmodified local OS owner holds admin
    // privilege; switching `manual_analyst_id` to another analyst identity drops admin privilege.
    let manual = state
        .preferences
        .lock()
        .map_err(|_| "Permission denied: preferences state unavailable.".to_string())?
        .manual_analyst_id
        .clone();
    if let Some(m) = manual.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !m.eq_ignore_ascii_case(&rbac.os_identity.analyst_id) {
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn caller_role_label(is_admin: bool) -> &'static str {
    if is_admin {
        "admin"
    } else {
        "analyst"
    }
}

pub fn resolve_caller_rbac_role(state: &AppState) -> Result<(bool, String), String> {
    let is_admin = is_caller_admin(state)?;
    Ok((is_admin, caller_role_label(is_admin).to_string()))
}

/// Reload active-profile admin policy rows fail-closed from storage and synchronize
/// `state.db_admin_rows` so RBAC checks never rely on stale or error-wiped rows.
pub async fn refresh_active_db_admin_rows(
    state: &AppState,
) -> Result<Vec<AdminControlledSettingRow>, String> {
    let active_profile = state
        .settings_store
        .lock()
        .map_err(|_| "Permission denied: settings store unavailable.".to_string())?
        .active_profile
        .clone();
    let admin_key = state.admin_key_clone();
    let db_rows = load_effective_admin_rows_for_policy(
        &state.storage.pool,
        Some(&active_profile),
        admin_key.as_ref(),
    )
    .await
    .map_err(|e| format!("Permission denied: unable to verify admin policy settings ({e})."))?;
    {
        let mut guard = state
            .db_admin_rows
            .lock()
            .map_err(|_| "Permission denied: admin settings state unavailable.".to_string())?;
        *guard = db_rows.clone();
    }
    Ok(db_rows)
}

pub async fn refresh_and_is_caller_admin(state: &AppState) -> Result<bool, String> {
    let _ = refresh_active_db_admin_rows(state).await?;
    is_caller_admin(state)
}

/// Build a redacted `ForensicAuditLog` entry with all sensitive fields scrubbed.
pub fn redacted_audit_log(
    actor: &str,
    action: &str,
    target: &str,
    status: &str,
    detail: &str,
) -> ForensicAuditLog {
    ForensicAuditLog {
        id: format!("aud_{}", Uuid::new_v4().simple()),
        actor: redact_secrets(actor),
        action: action.to_string(),
        target: redact_secrets(target),
        status: status.to_string(),
        detail: redact_secrets(detail),
        created_at: Utc::now(),
    }
}

/// Fail-closed administrator authorization guard for privileged IPC commands.
/// Records a redacted forensic denial entry before returning an error on unauthorized callers.
pub async fn require_admin(state: &AppState, action: &str) -> Result<String, String> {
    let identity = resolve_verified_identity(state)?;
    let _ = refresh_active_db_admin_rows(state).await?;
    let allowed = is_caller_admin(state)?;
    if !allowed {
        let _ = audit_repo::append_audit_log(
            &state.storage.pool,
            &redacted_audit_log(
                &identity.analyst_id,
                action,
                "rbac_guard",
                "denied",
                &format!("Unauthorized non-admin attempt on `{action}`"),
            ),
        )
        .await;
        return Err(format!(
            "Permission denied: administrator role is required for `{action}`."
        ));
    }
    Ok(identity.analyst_id)
}

pub(crate) fn secret_key_aliases(spec_key: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    for &(src, dst) in SECRET_KEY_PAIRS {
        if src.eq_ignore_ascii_case(spec_key) || dst.eq_ignore_ascii_case(spec_key) {
            out.push(src);
            if dst != src {
                out.push(dst);
            }
        }
    }
    if spec_key.eq_ignore_ascii_case("rf_llm_api_key")
        || spec_key.eq_ignore_ascii_case("llm_api_key")
    {
        out.push("rf_llm_api_key");
        out.push("llm_api_key");
    }
    out
}
