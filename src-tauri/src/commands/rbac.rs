//! Centralized fail-closed RBAC verification, verified analyst identity resolution,
//! locked-setting protection, and redacted forensic audit log helpers.

use crate::commands::settings_db::SaveSettingsPayload;
use crate::hydration::SECRET_KEY_PAIRS;
use crate::state::AppState;
use chrono::Utc;
use soclens_core::identity::{resolve_analyst_identity, AnalystIdentity};
use soclens_core::redaction::redact_secrets;
use soclens_core::{ConnectorSettings, ForensicAuditLog};
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use soclens_storage::{audit_repo, DbPool};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use uuid::Uuid;

pub const ADMIN_ANALYSTS_ENV: &str = "SOCLENS_ADMIN_ANALYSTS";
pub const ADMIN_ANALYSTS_SETTING_KEY: &str = "soclens_admin_analysts";

/// Return `true` when `key` governs database connectivity, RBAC allowlists,
/// tenant scoping, or AI learning policy and therefore requires administrator privilege.
pub fn is_privileged_setting_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if lower.starts_with("auto_") && lower.ends_with("_learning_enabled") {
        return true;
    }
    matches!(
        lower.as_str(),
        "db_backend"
            | "db_dsn"
            | "postgres_url"
            | "db_host"
            | "db_port"
            | "db_name"
            | "db_user"
            | "db_password"
            | "splunk_es_tenant_field"
            | "splunk_es_tenant_aliases"
            | "soclens_tenant_field"
            | "soclens_admin_analysts"
            | "learning_mode"
            | "max_tool_steps"
            | "kill_switch_engaged"
            | "ai_kill_switch_active"
            | "disabled_tools"
    )
}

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
    /// Backend-only role override (never exposed via IPC).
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

    if let Some(override_role) = rbac.role_override {
        return Ok(override_role == CallerRole::Admin);
    }

    let is_shared = matches!(state.storage.pool, DbPool::Postgres(_)) || rbac.shared_db_mode;
    let verified_id = rbac
        .db_session_user
        .as_deref()
        .unwrap_or(&rbac.os_identity.analyst_id)
        .trim()
        .to_ascii_lowercase();
    if verified_id.is_empty() || verified_id == "system" {
        return Ok(false);
    }

    let mut allowlist = rbac.admin_analysts;
    if let Ok(rows) = state.db_admin_rows.lock() {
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

async fn deny_save_settings<T>(
    state: &AppState,
    actor: &str,
    target: &str,
    detail: &str,
    err_msg: String,
) -> Result<T, String> {
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(actor, "save_settings", target, "denied", detail),
    )
    .await;
    Err(err_msg)
}

fn custom_field_ci<'a>(fields: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    let target = key.trim();
    fields.get(target).map(|v| v.trim()).or_else(|| {
        fields
            .iter()
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(target))
            .map(|(_, v)| v.trim())
    })
}

fn setting_value_in_connector_settings(settings: &ConnectorSettings, key: &str) -> Option<String> {
    let lower = key.trim().to_ascii_lowercase();
    match lower.as_str() {
        "splunk_host" => Some(settings.splunk_base_url.trim().to_string()),
        "splunk_verify_ssl" => Some(settings.splunk_verify_ssl.to_string()),
        "ca_bundle" => Some(settings.splunk_ca_bundle.trim().to_string()),
        "s1_console_url" => Some(settings.s1_base_url.trim().to_string()),
        "s1_verify_ssl" => Some(settings.s1_verify_ssl.to_string()),
        "rf_base_url" => Some(settings.rf_base_url.trim().to_string()),
        "rf_llm_provider" => Some(settings.llm_provider.trim().to_string()),
        "rf_llm_model" => Some(settings.llm_model.trim().to_string()),
        "rf_llm_base_url" => Some(settings.llm_base_url.trim().to_string()),
        "ms_copilot_auth_mode" => Some(settings.copilot_transport.trim().to_string()),
        "ms_copilot_tenant_id" => Some(settings.copilot_tenant_id.trim().to_string()),
        "ms_copilot_client_id" => Some(settings.copilot_client_id.trim().to_string()),
        "secret_provider" => Some(settings.pam_provider.trim().to_string()),
        "vault_url" | "onepassword_url" | "bitwarden_url" | "tss_url" | "akeyless_url" => {
            Some(settings.pam_url.trim().to_string())
        }
        other => custom_field_ci(&settings.custom_fields, other).map(str::to_string),
    }
}

fn secret_key_aliases(spec_key: &str) -> Vec<&'static str> {
    let key = spec_key.trim();
    let mut out = Vec::new();
    for &(src, dst) in SECRET_KEY_PAIRS {
        if src.eq_ignore_ascii_case(key) || dst.eq_ignore_ascii_case(key) {
            out.push(src);
            if dst != src {
                out.push(dst);
            }
        }
    }
    if key.eq_ignore_ascii_case("rf_llm_api_key") || key.eq_ignore_ascii_case("llm_api_key") {
        out.push("rf_llm_api_key");
        out.push("llm_api_key");
    }
    out
}

fn lock_clone<T: Clone>(m: &Mutex<T>, label: &str) -> Result<T, String> {
    m.lock()
        .map(|g| g.clone())
        .map_err(|_| format!("{label} state unavailable"))
}

fn json_differs<T: serde::Serialize>(a: &T, b: &T) -> Result<bool, String> {
    let va = serde_json::to_value(a).map_err(|e| e.to_string())?;
    let vb = serde_json::to_value(b).map_err(|e| e.to_string())?;
    Ok(va != vb)
}

fn has_non_masked_key_override(map: &HashMap<String, String>, key: &str, aliases: &[&str]) -> bool {
    map.iter().any(|(k, v)| {
        let (k_trim, v_trim) = (k.trim(), v.trim());
        !v_trim.is_empty()
            && v_trim != "********"
            && (k_trim.eq_ignore_ascii_case(key)
                || aliases.iter().any(|a| k_trim.eq_ignore_ascii_case(a)))
    })
}

/// Verify authorization for `save_settings` (policy, branding, privileged keys, locked rows).
/// Returns `(actor, is_admin)`.
pub async fn enforce_save_settings_rbac(
    state: &AppState,
    payload: &SaveSettingsPayload,
    db_rows: &[AdminControlledSettingRow],
) -> Result<(String, bool), String> {
    let identity = resolve_verified_identity(state)?;
    if is_caller_admin(state)? {
        return Ok((identity.analyst_id, true));
    }

    let actor = identity.analyst_id.as_str();
    let priv_err = |k: &str| {
        format!(
            "Permission denied: administrator role is required to modify privileged setting `{k}`."
        )
    };
    let lock_err =
        |k: &str| format!("Permission denied: setting `{k}` is locked by administrator policy.");

    if json_differs(&lock_clone(&state.policy, "Policy")?, &payload.policy)? {
        return deny_save_settings(
            state,
            actor,
            "ai_policy",
            "Non-admin attempted to modify AI policy via save_settings",
            "Permission denied: administrator role is required to modify AI policy settings."
                .into(),
        )
        .await;
    }
    if json_differs(&lock_clone(&state.branding, "Branding")?, &payload.branding)? {
        return deny_save_settings(
            state,
            actor,
            "ui_branding",
            "Non-admin attempted to modify workspace branding via save_settings",
            "Permission denied: administrator role is required to modify workspace branding."
                .into(),
        )
        .await;
    }

    let current_settings = lock_clone(&state.settings, "Settings")?;
    let current_prefs = lock_clone(&state.preferences, "Preferences")?;

    // Check EVERY custom_fields entry so duplicate case variants cannot smuggle privileged mutations.
    for (k, v) in &payload.settings.custom_fields {
        let (key, v_trim) = (k.trim(), v.trim());
        if !is_privileged_setting_key(key) || v_trim == "********" {
            continue;
        }
        if v_trim != custom_field_ci(&current_settings.custom_fields, key).unwrap_or("") {
            let d = format!("Non-admin attempted to modify privileged setting `{key}`");
            return deny_save_settings(state, actor, key, &d, priv_err(key)).await;
        }
    }

    // Reject silent non-admin deletion of existing non-empty privileged custom_fields.
    for (k, cur_v) in &current_settings.custom_fields {
        let (key, cur_trim) = (k.trim(), cur_v.trim());
        if !is_privileged_setting_key(key) || cur_trim.is_empty() {
            continue;
        }
        let retained = payload.settings.custom_fields.iter().any(|(pk, pv)| {
            pk.trim().eq_ignore_ascii_case(key)
                && matches!(pv.trim(), v if v == cur_trim || v == "********")
        });
        if !retained {
            let d = format!("Non-admin attempted to delete privileged setting `{key}`");
            return deny_save_settings(state, actor, key, &d, priv_err(key)).await;
        }
    }

    if let Some(ref incoming_secrets) = payload.secrets {
        for (k, v) in incoming_secrets {
            let (key, v_trim) = (k.trim(), v.trim());
            if !v_trim.is_empty() && v_trim != "********" && is_privileged_setting_key(key) {
                let d = format!("Non-admin attempted to modify privileged secret `{key}`");
                return deny_save_settings(state, actor, key, &d, priv_err(key)).await;
            }
        }
    }

    for row in db_rows.iter().filter(|r| r.locked_for_analysts) {
        let key = row.key.trim();
        if key.is_empty() {
            continue;
        }
        let locked_val = row.value_text.trim();
        let aliases = secret_key_aliases(key);

        if payload
            .secrets
            .as_ref()
            .is_some_and(|s| has_non_masked_key_override(s, key, &aliases))
        {
            let d = format!("Non-admin attempted to overwrite locked secret `{key}`");
            return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
        }
        if row.is_sensitive
            && has_non_masked_key_override(&payload.settings.custom_fields, key, &aliases)
        {
            let d = format!("Non-admin attempted to smuggle locked secret `{key}`");
            return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
        }
        if key.eq_ignore_ascii_case("soclens_timezone")
            && payload.preferences.timezone.trim() != locked_val
            && payload.preferences.timezone.trim() != current_prefs.timezone.trim()
        {
            let d = format!("Non-admin attempted to overwrite locked setting `{key}`");
            return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
        }

        if !row.is_sensitive {
            let cur_val = setting_value_in_connector_settings(&current_settings, key);
            let new_val = setting_value_in_connector_settings(&payload.settings, key);
            let cur_str = cur_val.as_deref().unwrap_or("");
            let new_str = new_val.as_deref().unwrap_or("");
            if new_str != cur_str && new_str != locked_val {
                let d = format!("Non-admin attempted to overwrite locked setting `{key}`");
                return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
            }
            let cur_cf_val = custom_field_ci(&current_settings.custom_fields, key).unwrap_or("");
            let cf_override = payload.settings.custom_fields.iter().any(|(k, v)| {
                k.trim().eq_ignore_ascii_case(key) && {
                    let v_trim = v.trim();
                    v_trim != "********" && v_trim != locked_val && v_trim != cur_cf_val
                }
            });
            if cf_override {
                let d = format!("Non-admin attempted to override locked `{key}` via custom_fields");
                return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
            }
        }
    }

    Ok((identity.analyst_id, false))
}
