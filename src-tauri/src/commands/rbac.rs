//! Centralized fail-closed RBAC verification, verified analyst identity resolution,
//! locked-setting protection, and redacted forensic audit log helpers.

use crate::hydration::{is_dynamic_secret_key, SECRET_KEY_PAIRS};
use crate::state::AppState;
use chrono::Utc;
use soclens_connectors::webhooks::validate_webhook_targets_json;
use soclens_core::identity::{resolve_analyst_identity, AnalystIdentity};
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::is_secret_setting_key;
use soclens_core::ForensicAuditLog;
use soclens_storage::admin_settings_repo::{
    load_effective_admin_rows_for_policy, AdminControlledSettingRow,
};
use soclens_storage::{audit_repo, DbPool};
use std::collections::HashSet;
use std::time::Instant;
use uuid::Uuid;

pub use crate::commands::rbac_settings::enforce_save_settings_rbac;
pub(crate) use crate::commands::rbac_settings::is_dedicated_struct_or_pref_key;

pub const ADMIN_ANALYSTS_ENV: &str = "SOCLENS_ADMIN_ANALYSTS";
pub const ADMIN_ANALYSTS_SETTING_KEY: &str = "soclens_admin_analysts";
pub const TIER2_ANALYSTS_ENV: &str = "SOCLENS_TIER2_ANALYSTS";
pub const TIER2_ANALYSTS_SETTING_KEY: &str = "soclens_tier2_analysts";

pub use soclens_core::settings_specs::is_privileged_setting_key;

pub(crate) fn is_secret_store_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "db_dsn" | "postgres_url" | "llm_api_key")
        || is_dynamic_secret_key(&lower)
        || is_secret_setting_key(&lower)
        || SECRET_KEY_PAIRS
            .iter()
            .any(|&(s, d)| s.eq_ignore_ascii_case(&lower) || d.eq_ignore_ascii_case(&lower))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CallerRole {
    Analyst,
    Tier2Analyst,
    Admin,
}

#[derive(Debug, Clone)]
pub struct RbacContext {
    pub os_identity: AnalystIdentity,
    pub db_session_user: Option<String>,
    pub db_role_is_admin: bool,
    pub db_role_is_tier2: bool,
    pub admin_analysts: HashSet<String>,
    pub tier2_analysts: HashSet<String>,
    pub shared_db_mode: bool,
    pub elevated_role: Option<CallerRole>,
    pub elevated_until: Option<Instant>,
    pub elevated_pg_session: bool,
    pub can_write_admin_settings: bool,
    pub tier2_password_policy_enabled: bool,
    pub admin_password_policy_enabled: bool,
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
        Self::from_runtime_with_tier2(shared_db_mode, db_session_user, db_role_is_admin, false)
    }

    pub fn from_runtime_with_tier2(
        shared_db_mode: bool,
        db_session_user: Option<String>,
        db_role_is_admin: bool,
        db_role_is_tier2: bool,
    ) -> Self {
        let os_identity = resolve_analyst_identity(None);
        let admin_analysts = std::env::var(ADMIN_ANALYSTS_ENV)
            .map(|raw| parse_admin_analysts_csv(&raw))
            .unwrap_or_default();
        let tier2_analysts = std::env::var(TIER2_ANALYSTS_ENV)
            .map(|raw| parse_admin_analysts_csv(&raw))
            .unwrap_or_default();
        Self {
            os_identity,
            db_session_user: db_session_user
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            db_role_is_admin,
            db_role_is_tier2,
            admin_analysts,
            tier2_analysts,
            shared_db_mode,
            elevated_role: None,
            elevated_until: None,
            elevated_pg_session: false,
            can_write_admin_settings: !shared_db_mode || db_role_is_admin,
            tier2_password_policy_enabled: false,
            admin_password_policy_enabled: false,
            #[cfg(test)]
            role_override: None,
        }
    }

    pub fn for_local_sqlite() -> Self {
        Self::from_runtime(false, None, false)
    }

    pub fn reset_for_workspace_lock(&mut self) {
        self.shared_db_mode = false;
        self.db_session_user = None;
        self.db_role_is_admin = false;
        self.db_role_is_tier2 = false;
        self.can_write_admin_settings = true;
        self.tier2_password_policy_enabled = false;
        self.admin_password_policy_enabled = false;
        self.elevated_role = None;
        self.elevated_until = None;
        self.elevated_pg_session = false;
    }
}

pub fn parse_admin_analysts_csv(raw: &str) -> HashSet<String> {
    raw.split([',', ';', '\n'])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "system")
        .collect()
}

fn is_forbidden_label_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200D}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

pub(crate) fn valid_display_label(raw: Option<&str>) -> Option<String> {
    let trimmed = raw.map(str::trim).filter(|s| !s.is_empty())?;
    if trimmed == "********"
        || trimmed.eq_ignore_ascii_case("system")
        || trimmed.chars().count() > 128
        || trimmed.chars().any(is_forbidden_label_char)
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn resolve_preferred_display_name(
    snap: &crate::state::RuntimeSnapshot,
    fallback: &str,
    include_manual_id: bool,
) -> String {
    let custom_display = snap
        .settings
        .custom_fields
        .iter()
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("display_name"))
        .and_then(|(_, v)| valid_display_label(Some(v.as_str())));
    if let Some(disp) = custom_display {
        return disp;
    }
    if include_manual_id {
        if let Some(manual) = valid_display_label(snap.preferences.manual_analyst_id.as_deref()) {
            return manual;
        }
    }
    fallback.to_string()
}

/// Resolve the active analyst identity without allowing spoofing in shared database mode.
pub fn resolve_verified_identity(state: &AppState) -> Result<AnalystIdentity, String> {
    let rbac = state
        .rbac
        .lock()
        .map_err(|_| "Permission denied: RBAC state unavailable.".to_string())?
        .clone();
    let is_shared = matches!(state.pool(), DbPool::Postgres(_)) || rbac.shared_db_mode;
    let snap = state
        .snapshot()
        .map_err(|_| "Permission denied: preferences state unavailable.".to_string())?;

    if is_shared {
        let mut id = if let Some(db_user) = rbac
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
        id.display_name = resolve_preferred_display_name(&snap, &id.display_name, true);
        return Ok(id);
    }

    let manual = snap.preferences.manual_analyst_id.clone();
    let mut id = if let Some(m) = manual.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if m.eq_ignore_ascii_case("system") {
            return Err(
                "Permission denied: reserved identity `system` cannot be impersonated.".into(),
            );
        }
        resolve_analyst_identity(Some(m))
    } else {
        rbac.os_identity
    };
    id.display_name = resolve_preferred_display_name(&snap, &id.display_name, false);
    Ok(id)
}

/// Resolve the caller's un-elevated base RBAC role (`Analyst < Tier2Analyst < Admin`) fail-closed.
/// When connected to shared PostgreSQL and Tier 2 / Admin role passwords are enabled in
/// `role_elevation_policies`, DB/allowlist privileges are capped down until the analyst
/// unlocks the corresponding role passphrase for this session.
pub fn resolve_base_caller_role(state: &AppState) -> Result<CallerRole, String> {
    let rbac = state
        .rbac
        .lock()
        .map_err(|_| "Permission denied: RBAC state unavailable.".to_string())?
        .clone();

    #[cfg(test)]
    if let Some(override_role) = rbac.role_override {
        return Ok(override_role);
    }

    let is_shared = matches!(state.pool(), DbPool::Postgres(_)) || rbac.shared_db_mode;
    let verified_id = if is_shared {
        let Some(db_user) = rbac
            .db_session_user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(CallerRole::Analyst);
        };
        db_user.to_ascii_lowercase()
    } else {
        rbac.os_identity.analyst_id.trim().to_ascii_lowercase()
    };
    if verified_id.is_empty() || verified_id == "system" {
        return Ok(CallerRole::Analyst);
    }

    let mut admin_allowlist = rbac.admin_analysts;
    let mut tier2_allowlist = rbac.tier2_analysts;
    let snap = state
        .snapshot()
        .map_err(|_| "Permission denied: admin settings state unavailable.".to_string())?;
    for row in snap.db_admin_rows.iter() {
        if !row.locked_for_analysts {
            continue;
        }
        let key_trim = row.key.trim();
        if key_trim.eq_ignore_ascii_case(ADMIN_ANALYSTS_SETTING_KEY) {
            admin_allowlist.extend(parse_admin_analysts_csv(&row.value_text));
        } else if key_trim.eq_ignore_ascii_case(TIER2_ANALYSTS_SETTING_KEY) {
            tier2_allowlist.extend(parse_admin_analysts_csv(&row.value_text));
        }
    }

    let has_tier2_grant = (!tier2_allowlist.is_empty() && tier2_allowlist.contains(&verified_id))
        || (is_shared && rbac.db_role_is_tier2);

    let raw_base = if !admin_allowlist.is_empty() {
        if admin_allowlist.contains(&verified_id) || (is_shared && rbac.db_role_is_admin) {
            CallerRole::Admin
        } else if has_tier2_grant {
            CallerRole::Tier2Analyst
        } else {
            CallerRole::Analyst
        }
    } else if is_shared {
        if rbac.db_role_is_admin {
            CallerRole::Admin
        } else if has_tier2_grant {
            CallerRole::Tier2Analyst
        } else {
            CallerRole::Analyst
        }
    } else {
        let manual = snap.preferences.manual_analyst_id.clone();
        let impersonating = manual
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some_and(|m| !m.eq_ignore_ascii_case(&rbac.os_identity.analyst_id));
        if !impersonating {
            CallerRole::Admin
        } else if has_tier2_grant {
            CallerRole::Tier2Analyst
        } else {
            CallerRole::Analyst
        }
    };

    if is_shared {
        if rbac.admin_password_policy_enabled && raw_base == CallerRole::Admin {
            if !rbac.tier2_password_policy_enabled && has_tier2_grant {
                return Ok(CallerRole::Tier2Analyst);
            }
            return Ok(CallerRole::Analyst);
        }
        if rbac.tier2_password_policy_enabled && raw_base == CallerRole::Tier2Analyst {
            return Ok(CallerRole::Analyst);
        }
    }

    Ok(raw_base)
}

/// Resolve the caller's effective RBAC role (`Analyst < Tier2Analyst < Admin`) fail-closed.
/// Returns `Ok(CallerRole::Analyst)` when membership is absent, and `Err` on corrupted/unavailable RBAC state.
pub fn resolve_caller_role(state: &AppState) -> Result<CallerRole, String> {
    crate::commands::role_elevation::clear_expired_elevation_and_revert_pg_if_needed(state);
    let base = resolve_base_caller_role(state)?;
    let rbac = state
        .rbac
        .lock()
        .map_err(|_| "Permission denied: RBAC state unavailable.".to_string())?;
    let elevated_active = rbac.elevated_role.filter(|_| {
        rbac.elevated_until
            .is_some_and(|until| Instant::now() < until)
    });
    Ok(match elevated_active {
        Some(elevated) => base.max(elevated),
        None => base,
    })
}

/// Fail-closed check verifying whether the current caller holds administrator privilege.
pub fn is_caller_admin(state: &AppState) -> Result<bool, String> {
    Ok(resolve_caller_role(state)? == CallerRole::Admin)
}

pub fn caller_role_str(role: CallerRole) -> &'static str {
    match role {
        CallerRole::Analyst => "analyst",
        CallerRole::Tier2Analyst => "tier2_analyst",
        CallerRole::Admin => "admin",
    }
}

pub fn caller_role_label(is_admin: bool) -> &'static str {
    if is_admin {
        "admin"
    } else {
        "analyst"
    }
}

pub fn resolve_caller_rbac_role(state: &AppState) -> Result<(bool, String), String> {
    let role = resolve_caller_role(state)?;
    Ok((role == CallerRole::Admin, caller_role_str(role).to_string()))
}

/// Reload active-profile admin policy rows fail-closed from storage and synchronize
/// `state.db_admin_rows` so RBAC checks never rely on stale or error-wiped rows.
pub async fn refresh_active_db_admin_rows(
    state: &AppState,
) -> Result<Vec<AdminControlledSettingRow>, String> {
    crate::commands::auth::require_unlocked(state)?;
    let auth_epoch = state.current_auth_epoch();
    let active_profile = {
        let store = state
            .settings_store
            .lock()
            .map_err(|_| "Permission denied: settings store unavailable.".to_string())?;
        if store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            store.active_profile.clone()
        }
    };
    let admin_key = state.admin_key_clone();
    let db_rows = load_effective_admin_rows_for_policy(
        &state.pool(),
        Some(&active_profile),
        admin_key.as_ref(),
    )
    .await
    .map_err(|e| format!("Permission denied: administrator policy state unavailable ({e})."))?;
    state
        .update_snapshot_if_unlocked_at_epoch(Some(auth_epoch), |snap| {
            snap.db_admin_rows = db_rows.clone();
        })
        .map_err(|_| "Permission denied: admin settings state unavailable.".to_string())?;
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
pub async fn require_admin(state: &AppState, action: &str) -> Result<String, String> {
    crate::commands::auth::require_unlocked(state)?;
    let identity = resolve_verified_identity(state)?;
    let _ = refresh_active_db_admin_rows(state).await?;
    if !is_caller_admin(state)? {
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &identity.analyst_id,
                action,
                "rbac_guard",
                "denied",
                &format!("Unauthorized non-admin attempt on `{action}`"),
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Err(format!(
            "Permission denied: administrator role is required for `{action}`."
        ));
    }
    Ok(identity.analyst_id)
}

/// Fail-closed Swarm operator authorization guard (`Tier2Analyst` or `Admin`).
/// Denies `Analyst` (Tier-1) and writes a redacted `ForensicAuditLog` with `status = "denied"`.
pub async fn require_swarm_operator(
    state: &AppState,
    action: &str,
) -> Result<(String, CallerRole), String> {
    crate::commands::auth::require_unlocked(state)?;
    let identity = resolve_verified_identity(state)?;
    let _ = refresh_active_db_admin_rows(state).await?;
    let role = resolve_caller_role(state)?;
    if role < CallerRole::Tier2Analyst {
        let _ = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &identity.analyst_id,
                action,
                "rbac_guard",
                "denied",
                &format!(
                    "Unauthorized Tier-1 analyst attempt on `{action}` (Tier-2 or Admin required)"
                ),
            ),
        )
        .await;
        return Err(format!(
            "Permission denied: Tier-2 analyst or administrator role is required for `{action}`."
        ));
    }
    Ok((identity.analyst_id, role))
}

/// Fail-closed analyst-or-admin authorization guard for read-only analyst tool IPC commands
/// (e.g., Sigma Studio transpilation and read-only live query validation). Rejects unverified
/// identities, reserved `system` impersonation, or corrupted/unavailable RBAC policy state.
pub async fn authorize_analyst_or_admin(state: &AppState, action: &str) -> Result<String, String> {
    crate::commands::auth::require_unlocked(state)?;
    let identity = match resolve_verified_identity(state) {
        Ok(id) => id,
        Err(err) => {
            if let Err(err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log("unknown", action, "rbac_guard", "denied", &err),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return Err(format!("Permission denied: {err}"));
        }
    };
    let clean_actor = identity.analyst_id.trim();
    if clean_actor.is_empty() || clean_actor.eq_ignore_ascii_case("system") {
        let detail = format!("Unverified or reserved identity rejected on `{action}`");
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log("unknown", action, "rbac_guard", "denied", &detail),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Err(format!(
            "Permission denied: verified analyst identity is required for `{action}`."
        ));
    }
    if let Err(err) = refresh_active_db_admin_rows(state).await {
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(clean_actor, action, "rbac_guard", "denied", &err),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Err(err);
    }
    if let Err(err) = resolve_caller_rbac_role(state) {
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(clean_actor, action, "rbac_guard", "denied", &err),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Err(err);
    }
    Ok(identity.analyst_id)
}

pub(crate) fn secret_key_aliases(spec_key: &str) -> Vec<&'static str> {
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
    if key.eq_ignore_ascii_case("db_dsn") || key.eq_ignore_ascii_case("postgres_url") {
        out.push("db_dsn");
        out.push("postgres_url");
    }
    out
}

pub(crate) fn canonical_ai_setting_key(key: &str) -> Option<&'static str> {
    match key.trim().to_ascii_lowercase().as_str() {
        "llm_provider" => Some("rf_llm_provider"),
        "llm_model" => Some("rf_llm_model"),
        "llm_base_url" => Some("rf_llm_base_url"),
        "llm_reasoning_effort" => Some("rf_llm_reasoning_effort"),
        "llm_api_key" => Some("rf_llm_api_key"),
        "copilot_auth_mode" => Some("ms_copilot_auth_mode"),
        "copilot_tenant_id" => Some("ms_copilot_tenant_id"),
        "copilot_client_id" => Some("ms_copilot_client_id"),
        _ => None,
    }
}

pub(crate) fn policy_key_aliases(spec_key: &str) -> Vec<&'static str> {
    let mut out = secret_key_aliases(spec_key);
    let key = spec_key.trim();
    if key.eq_ignore_ascii_case("ca_bundle")
        || key.eq_ignore_ascii_case("splunk_ca_bundle")
        || key.eq_ignore_ascii_case("grafana_ca_bundle")
        || key.eq_ignore_ascii_case("salesforce_ca_bundle")
    {
        out.push("ca_bundle");
        out.push("splunk_ca_bundle");
        out.push("grafana_ca_bundle");
        out.push("salesforce_ca_bundle");
    }
    if key.eq_ignore_ascii_case("ai_task_routing")
        || key.eq_ignore_ascii_case("ai_task_routing_json")
    {
        out.push("ai_task_routing");
        out.push("ai_task_routing_json");
    }
    for (alias, canon) in [
        ("llm_provider", "rf_llm_provider"),
        ("llm_model", "rf_llm_model"),
        ("llm_base_url", "rf_llm_base_url"),
        ("llm_reasoning_effort", "rf_llm_reasoning_effort"),
        ("copilot_auth_mode", "ms_copilot_auth_mode"),
        ("copilot_tenant_id", "ms_copilot_tenant_id"),
        ("copilot_client_id", "ms_copilot_client_id"),
    ] {
        if key.eq_ignore_ascii_case(alias) || key.eq_ignore_ascii_case(canon) {
            out.push(alias);
            out.push(canon);
        }
    }
    out
}

pub(crate) fn negate_tls_bool_str(val: &str) -> &'static str {
    let t = val.trim();
    if t.eq_ignore_ascii_case("true") || t == "1" {
        "false"
    } else {
        "true"
    }
}

/// Extracts `(target_id, secret_suffix)` from canonical `webhook_target_<id>_{url,auth_token,password,signing_secret}` keys.
pub(crate) fn parse_webhook_target_secret_key(key: &str) -> Option<(String, &'static str)> {
    let lower = key.trim().to_ascii_lowercase();
    let rest = lower.strip_prefix("webhook_target_")?;
    for suffix in ["_signing_secret", "_auth_token", "_password", "_url"] {
        if let Some(id) = rest.strip_suffix(suffix) {
            if !id.is_empty() {
                return Some((id.to_string(), suffix));
            }
        }
    }
    None
}

/// Extract lowercase webhook target IDs referenced by valid notification rules in `rules_raw`.
pub(crate) fn rule_referenced_webhook_target_ids(rules_raw: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let trimmed = rules_raw.trim();
    if trimmed.is_empty() || trimmed == "********" {
        return out;
    }
    if let Ok(rules) = soclens_connectors::webhooks::validate_notification_rules_json(trimmed) {
        for r in rules {
            for tid in r.target_ids {
                let clean = tid.trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    out.insert(clean);
                }
            }
        }
    }
    out
}

/// Extract webhook target IDs that have an analyst-locked `webhook_target_<id>_*` row in `db_rows`.
pub(crate) fn locked_webhook_target_ids(db_rows: &[AdminControlledSettingRow]) -> HashSet<String> {
    let mut out = HashSet::new();
    for row in db_rows.iter().filter(|r| r.locked_for_analysts) {
        if let Some((id, _)) = parse_webhook_target_secret_key(&row.key) {
            out.insert(id);
        }
    }
    out
}

/// Returns `true` when modifying or clearing `webhook_target_<id>_*` requires administrator privilege
/// (either the target uses `allow_private_network` / `allow_insecure_http`, is referenced by
/// notification rules / DB-locked webhook rows, or `_url` targets a non-`signed_url` or absent target).
pub(crate) fn webhook_target_secret_requires_admin(
    baseline_wt: &str,
    incoming_wt: &str,
    protected_target_ids: &HashSet<String>,
    key: &str,
) -> bool {
    let Some((id, suffix)) = parse_webhook_target_secret_key(key) else {
        return false;
    };
    if protected_target_ids.contains(&id) {
        return true;
    }
    let baseline = if baseline_wt.trim().is_empty() {
        Vec::new()
    } else {
        validate_webhook_targets_json(baseline_wt).unwrap_or_default()
    };
    let incoming = if incoming_wt.trim().is_empty() {
        Vec::new()
    } else {
        let Ok(parsed) = validate_webhook_targets_json(incoming_wt) else {
            return true;
        };
        parsed
    };
    let base_target = baseline.iter().find(|t| t.id == id);
    let inc_target = incoming.iter().find(|t| t.id == id);
    if base_target.is_some_and(|t| t.allow_private_network || t.allow_insecure_http)
        || inc_target.is_some_and(|t| t.allow_private_network || t.allow_insecure_http)
    {
        return true;
    }
    if suffix == "_url" {
        let is_signed_url_target = matches!(
            inc_target.or(base_target).map(|t| t.auth_mode),
            Some(soclens_connectors::webhooks::WebhookAuthMode::SignedUrl)
        );
        if !is_signed_url_target {
            return true;
        }
    }
    false
}

/// Extract Salesforce instance IDs that have an analyst-locked secret row in `db_rows`.
/// (Re-exported or defined in `salesforce_types` to keep modules modular.)
pub(crate) use crate::commands::salesforce_types::{
    locked_salesforce_instance_ids, salesforce_mutates_locked_instances,
};

/// Returns `Ok(true)` if switching from `baseline_raw` to `incoming_raw` introduces, removes,
/// or modifies any privileged (`allow_private_network` / `allow_insecure_http`) or rule/lock-protected
/// webhook target.
pub(crate) fn webhook_targets_mutates_privileged_opt_in(
    baseline_raw: &str,
    incoming_raw: &str,
    protected_target_ids: &HashSet<String>,
) -> Result<bool, String> {
    let baseline = if baseline_raw.trim().is_empty() {
        Vec::new()
    } else {
        validate_webhook_targets_json(baseline_raw).unwrap_or_default()
    };
    let incoming = if incoming_raw.trim().is_empty() {
        Vec::new()
    } else {
        validate_webhook_targets_json(incoming_raw).map_err(|e| format!("Validation error: {e}"))?
    };
    let is_priv = |t: &soclens_connectors::webhooks::WebhookTargetMeta| {
        t.allow_private_network || t.allow_insecure_http || protected_target_ids.contains(&t.id)
    };
    if incoming
        .iter()
        .any(|t| is_priv(t) && !baseline.iter().any(|b| b == t))
    {
        return Ok(true);
    }
    if baseline
        .iter()
        .any(|b| is_priv(b) && !incoming.iter().any(|t| t == b))
    {
        return Ok(true);
    }
    Ok(false)
}
