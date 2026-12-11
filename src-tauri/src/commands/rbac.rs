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
use std::collections::HashSet;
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
            | "protected_blocklist_cidrs"
            | "protected_email_domains"
            | "max_ip_block_duration_days"
            | "wazuh_allowed_active_response_commands"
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
    let Ok(rows) = state.db_admin_rows.lock() else {
        return Ok(false);
    };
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
    drop(rows);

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

fn setting_value_in_connector_settings(settings: &ConnectorSettings, key: &str) -> Option<String> {
    match key {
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
        other => settings
            .custom_fields
            .iter()
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(other))
            .map(|(_, v)| v.trim().to_string()),
    }
}

fn secret_key_aliases(spec_key: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    for &(src, dst) in SECRET_KEY_PAIRS {
        if src == spec_key || dst == spec_key {
            out.push(src);
            if dst != src {
                out.push(dst);
            }
        }
    }
    if spec_key == "rf_llm_api_key" || spec_key == "llm_api_key" {
        out.push("rf_llm_api_key");
        out.push("llm_api_key");
    }
    out
}

async fn deny_save_setting(
    state: &AppState,
    actor: &str,
    target: &str,
    detail: &str,
    err: String,
) -> String {
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(actor, "save_settings", target, "denied", detail),
    )
    .await;
    err
}

/// Verify authorization for `save_settings`:
/// - Non-admins may never modify `policy` (including kill switch), `branding`, any
///   `is_privileged_setting_key` in `custom_fields`, or any locked `admin_controlled_settings` row.
///
/// Returns `(actor, is_admin)`.
pub async fn enforce_save_settings_rbac(
    state: &AppState,
    payload: &SaveSettingsPayload,
    db_rows: &[AdminControlledSettingRow],
) -> Result<(String, bool), String> {
    let identity = resolve_verified_identity(state)?;
    let actor = identity.analyst_id.clone();
    if is_caller_admin(state)? {
        return Ok((actor, true));
    }

    let current_policy = state
        .policy
        .lock()
        .map_err(|_| "Policy state unavailable".to_string())?
        .clone();
    if serde_json::to_value(&current_policy).map_err(|e| e.to_string())?
        != serde_json::to_value(&payload.policy).map_err(|e| e.to_string())?
    {
        return Err(deny_save_setting(
            state,
            &actor,
            "ai_policy",
            "Non-admin attempted to modify AI policy via save_settings",
            "Permission denied: administrator role is required to modify AI policy settings."
                .into(),
        )
        .await);
    }

    let current_branding = state
        .branding
        .lock()
        .map_err(|_| "Branding state unavailable".to_string())?
        .clone();
    if serde_json::to_value(&current_branding).map_err(|e| e.to_string())?
        != serde_json::to_value(&payload.branding).map_err(|e| e.to_string())?
    {
        return Err(deny_save_setting(
            state,
            &actor,
            "ui_branding",
            "Non-admin attempted to modify workspace branding via save_settings",
            "Permission denied: administrator role is required to modify workspace branding."
                .into(),
        )
        .await);
    }

    let current_settings = state
        .settings
        .lock()
        .map_err(|_| "Settings state unavailable".to_string())?
        .clone();
    let current_prefs = state
        .preferences
        .lock()
        .map_err(|_| "Preferences state unavailable".to_string())?
        .clone();

    // Reject duplicate case-variant keys with conflicting values in incoming custom_fields.
    let mut incoming_cf_canon: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for (k, v) in &payload.settings.custom_fields {
        let kl = k.trim().to_ascii_lowercase();
        if kl.is_empty() {
            continue;
        }
        let vt = v.trim().to_string();
        if let Some(prev) = incoming_cf_canon.get(&kl) {
            if prev != &vt {
                return Err(deny_save_setting(
                    state,
                    &actor,
                    &kl,
                    &format!("Conflicting case-variant custom_fields key `{kl}`"),
                    format!("Validation error: conflicting duplicate setting key `{kl}`."),
                )
                .await);
            }
        } else {
            incoming_cf_canon.insert(kl, vt);
        }
    }

    let priv_keys: HashSet<String> = current_settings
        .custom_fields
        .keys()
        .chain(payload.settings.custom_fields.keys())
        .filter(|k| is_privileged_setting_key(k))
        .map(|k| k.trim().to_ascii_lowercase())
        .collect();
    fn lookup_cf<'a>(
        map: &'a std::collections::HashMap<String, String>,
        lc_key: &str,
    ) -> Option<&'a str> {
        map.iter()
            .find(|(k, _)| k.trim().to_ascii_lowercase() == lc_key)
            .map(|(_, v)| v.trim())
            .filter(|v| !v.is_empty())
    }
    for priv_key in priv_keys {
        if lookup_cf(&current_settings.custom_fields, &priv_key)
            != incoming_cf_canon
                .get(&priv_key)
                .map(String::as_str)
                .filter(|v| !v.is_empty())
        {
            return Err(deny_save_setting(
                state,
                &actor,
                &priv_key,
                &format!("Non-admin attempted to modify privileged setting `{priv_key}`"),
                format!(
                    "Permission denied: administrator role is required to modify `{priv_key}`."
                ),
            )
            .await);
        }
    }

    for row in db_rows.iter().filter(|r| r.locked_for_analysts) {
        let key = row.key.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        let locked_val = row.value_text.trim();
        if let Some(ref incoming_secrets) = payload.secrets {
            let aliases = secret_key_aliases(&key);
            for (k, v) in incoming_secrets {
                let (k_trim, v_trim) = (k.trim(), v.trim());
                if !v_trim.is_empty()
                    && v_trim != "********"
                    && (k_trim.eq_ignore_ascii_case(&key)
                        || aliases.iter().any(|a| k_trim.eq_ignore_ascii_case(a)))
                {
                    return Err(deny_save_setting(
                        state,
                        &actor,
                        &key,
                        &format!("Non-admin attempted to overwrite locked secret `{key}`"),
                        format!(
                            "Permission denied: setting `{key}` is locked by administrator policy."
                        ),
                    )
                    .await);
                }
            }
        }
        if key == "soclens_timezone"
            && payload.preferences.timezone.trim() != locked_val
            && payload.preferences.timezone.trim() != current_prefs.timezone.trim()
        {
            return Err(deny_save_setting(
                state,
                &actor,
                &key,
                &format!("Non-admin attempted to overwrite locked setting `{key}`"),
                format!("Permission denied: setting `{key}` is locked by administrator policy."),
            )
            .await);
        }
        if !row.is_sensitive {
            let cur = setting_value_in_connector_settings(&current_settings, &key);
            let new = setting_value_in_connector_settings(&payload.settings, &key);
            if new.as_deref().unwrap_or("") != cur.as_deref().unwrap_or("")
                && new.as_deref().unwrap_or("") != locked_val
            {
                return Err(deny_save_setting(
                    state,
                    &actor,
                    &key,
                    &format!("Non-admin attempted to overwrite locked setting `{key}`"),
                    format!(
                        "Permission denied: setting `{key}` is locked by administrator policy."
                    ),
                )
                .await);
            }
        }
    }

    Ok((actor, false))
}
