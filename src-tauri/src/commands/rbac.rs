//! Centralized fail-closed RBAC verification, verified analyst identity resolution,
//! locked-setting protection, and redacted forensic audit log helpers.

use crate::commands::settings_db::SaveSettingsPayload;
use crate::commands::settings_store_guard::{merge_runtime_baseline, DEDICATED_RUNTIME_KEYS};
use crate::hydration::{is_dynamic_secret_key, SECRET_KEY_PAIRS};
use crate::state::AppState;
use chrono::Utc;
use soclens_connectors::webhooks::validate_webhook_targets_json;
use soclens_core::identity::{resolve_analyst_identity, AnalystIdentity};
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::is_secret_setting_key;
use soclens_core::{ConnectorSettings, ForensicAuditLog};
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use soclens_storage::{audit_repo, DbPool};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use uuid::Uuid;

pub const ADMIN_ANALYSTS_ENV: &str = "SOCLENS_ADMIN_ANALYSTS";
pub const ADMIN_ANALYSTS_SETTING_KEY: &str = "soclens_admin_analysts";

pub(crate) fn is_secret_store_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "db_dsn" | "postgres_url" | "llm_api_key")
        || is_dynamic_secret_key(&lower)
        || is_secret_setting_key(&lower)
        || SECRET_KEY_PAIRS
            .iter()
            .any(|&(s, d)| s.eq_ignore_ascii_case(&lower) || d.eq_ignore_ascii_case(&lower))
}

/// Return `true` when `key` governs database connectivity, RBAC allowlists,
/// tenant scoping, containment guardrails, or AI learning policy and requires admin privilege.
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
            | "webhook_rules_json"
            | "protected_blocklist_cidrs"
            | "protected_email_domains"
            | "max_ip_block_duration_days"
            | "wazuh_allowed_active_response_commands"
            | "notification_routing_rules_json"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerRole {
    Analyst,
    Admin,
}

#[derive(Debug, Clone)]
pub struct RbacContext {
    pub os_identity: AnalystIdentity,
    pub db_session_user: Option<String>,
    pub db_role_is_admin: bool,
    pub admin_analysts: HashSet<String>,
    pub shared_db_mode: bool,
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

/// Refresh `state.db_admin_rows` for the active profile, failing closed on DB/crypto errors.
pub(crate) async fn refresh_active_db_admin_rows(state: &AppState) -> Result<(), String> {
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
    let fresh_rows =
        soclens_storage::admin_settings_repo::load_effective_admin_policy_rows_with_key(
            &state.storage.pool,
            Some(&active_profile),
            admin_key.as_ref(),
        )
        .await
        .map_err(|e| format!("Permission denied: administrator policy state unavailable ({e})."))?;
    if let Ok(mut guard) = state.db_admin_rows.lock() {
        *guard = fresh_rows;
    }
    Ok(())
}

/// Fail-closed administrator authorization guard for privileged IPC commands.
pub async fn require_admin(state: &AppState, action: &str) -> Result<String, String> {
    let identity = resolve_verified_identity(state)?;
    refresh_active_db_admin_rows(state).await?;
    if !is_caller_admin(state)? {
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
    let lower = target.to_ascii_lowercase();
    fields
        .get(&lower)
        .or_else(|| fields.get(target))
        .map(|v| v.trim())
        .or_else(|| {
            fields
                .iter()
                .filter(|(k, _)| k.trim().eq_ignore_ascii_case(target))
                .min_by(|(a, _), (b, _)| a.cmp(b))
                .map(|(_, v)| v.trim())
        })
}

fn dedicated_struct_setting_value(settings: &ConnectorSettings, lower: &str) -> Option<String> {
    match lower {
        "splunk_host" => Some(settings.splunk_base_url.trim().to_string()),
        "splunk_verify_ssl" => Some(settings.splunk_verify_ssl.to_string()),
        "ca_bundle" | "splunk_ca_bundle" => Some(settings.splunk_ca_bundle.trim().to_string()),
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
        _ => None,
    }
}

pub(crate) fn is_dedicated_struct_or_pref_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "soclens_timezone" | "soclens_analyst_id")
        || dedicated_struct_setting_value(&ConnectorSettings::default(), &lower).is_some()
}

fn dedicated_alias_values(
    current: &ConnectorSettings,
    incoming: &ConnectorSettings,
    canonical: &str,
    aliases: &[&str],
) -> Vec<(String, String)> {
    let mut seen = HashSet::new();
    let mut pairs = Vec::new();
    for k in std::iter::once(canonical).chain(aliases.iter().copied()) {
        let kl = k.trim().to_ascii_lowercase();
        if !seen.insert(kl.clone()) {
            continue;
        }
        if let (Some(c), Some(n)) = (
            dedicated_struct_setting_value(current, &kl),
            dedicated_struct_setting_value(incoming, &kl),
        ) {
            pairs.push((c, n));
        }
    }
    pairs
}

fn setting_value_in_connector_settings(settings: &ConnectorSettings, key: &str) -> Option<String> {
    let lower = key.trim().to_ascii_lowercase();
    dedicated_struct_setting_value(settings, &lower)
        .or_else(|| custom_field_ci(&settings.custom_fields, &lower).map(str::to_string))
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
    out
}

fn lock_clone<T: Clone>(m: &Mutex<T>, label: &str) -> Result<T, String> {
    m.lock()
        .map(|g| g.clone())
        .map_err(|_| format!("{label} state unavailable"))
}

fn json_differs<T: serde::Serialize>(a: &T, b: &T) -> Result<bool, String> {
    Ok(serde_json::to_value(a).map_err(|e| e.to_string())?
        != serde_json::to_value(b).map_err(|e| e.to_string())?)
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

/// Verify authorization for `save_settings` (policy, branding, privileged keys, locked rows).
/// Returns `(actor, is_admin)`.
pub async fn enforce_save_settings_rbac(
    state: &AppState,
    payload: &SaveSettingsPayload,
    db_rows: &[AdminControlledSettingRow],
) -> Result<(String, bool), String> {
    let identity = resolve_verified_identity(state)?;
    let actor = identity.analyst_id.as_str();
    let new_manual = payload
        .preferences
        .manual_analyst_id
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    let cf_system = payload.settings.custom_fields.iter().any(|(k, v)| {
        k.trim().eq_ignore_ascii_case("soclens_analyst_id")
            && v.trim().eq_ignore_ascii_case("system")
    });
    if new_manual.eq_ignore_ascii_case("system") || cf_system {
        return deny_save_settings(
            state,
            actor,
            "soclens_analyst_id",
            "Attempted to persist reserved `system` analyst identity",
            "Permission denied: reserved identity `system` cannot be impersonated.".into(),
        )
        .await;
    }
    if is_caller_admin(state)? {
        return Ok((identity.analyst_id, true));
    }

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
    let active_profile_map = {
        let store = lock_clone(&state.settings_store, "Settings store")?;
        let active = if store.active_profile.trim().is_empty() {
            "default"
        } else {
            store.active_profile.as_str()
        };
        store.profiles.get(active).cloned().unwrap_or_default()
    };
    let baseline_cf = merge_runtime_baseline(&active_profile_map, &current_settings);
    let cur_manual = current_prefs
        .manual_analyst_id
        .as_deref()
        .map(str::trim)
        .unwrap_or("");

    let mut locked_keys_lc: HashSet<String> = HashSet::new();
    for row in db_rows.iter().filter(|r| r.locked_for_analysts) {
        let kl = row.key.trim().to_ascii_lowercase();
        if !kl.is_empty() {
            for alias in policy_key_aliases(&kl) {
                locked_keys_lc.insert(alias.to_ascii_lowercase());
            }
            locked_keys_lc.insert(kl);
        }
    }

    // Reject conflicting duplicate case-variant keys deterministically before checking fields.
    let mut cf_sorted: Vec<(&String, &String)> = payload.settings.custom_fields.iter().collect();
    cf_sorted.sort_by_key(|(k, _)| *k);
    let mut seen_cf: HashMap<String, String> = HashMap::with_capacity(cf_sorted.len());
    for (k, v) in cf_sorted {
        let kl = k.trim().to_ascii_lowercase();
        if kl.is_empty() {
            continue;
        }
        let vt = v.trim().to_string();
        if let Some(prev) = seen_cf.get(&kl) {
            if prev != &vt {
                let err = if is_privileged_setting_key(&kl) {
                    format!("Permission denied: conflicting duplicate privileged setting key `{kl}` requires administrator role.")
                } else if locked_keys_lc.contains(&kl) {
                    format!("Permission denied: conflicting duplicate setting `{kl}` is locked by administrator policy.")
                } else {
                    format!("Validation error: conflicting duplicate setting key `{kl}`.")
                };
                return deny_save_settings(
                    state,
                    actor,
                    &kl,
                    &format!("Conflicting case-variant custom_fields key `{kl}`"),
                    err,
                )
                .await;
            }
        } else {
            seen_cf.insert(kl, vt);
        }
    }

    let incoming_wt =
        custom_field_ci(&payload.settings.custom_fields, "webhook_targets_json").unwrap_or("");
    let baseline_wt = custom_field_ci(&baseline_cf, "webhook_targets_json").unwrap_or("");
    let mut protected_target_ids = locked_webhook_target_ids(db_rows);
    for rules_raw in [
        custom_field_ci(&baseline_cf, "webhook_rules_json"),
        custom_field_ci(&payload.settings.custom_fields, "webhook_rules_json"),
    ]
    .into_iter()
    .flatten()
    {
        protected_target_ids.extend(rule_referenced_webhook_target_ids(rules_raw));
    }
    for row in db_rows {
        if row.key.trim().eq_ignore_ascii_case("webhook_rules_json") {
            protected_target_ids.extend(rule_referenced_webhook_target_ids(&row.value_text));
        }
    }

    for (k, v) in &payload.settings.custom_fields {
        let (key, v_trim) = (k.trim(), v.trim());
        if is_privileged_setting_key(key) {
            if v_trim != custom_field_ci(&baseline_cf, key).unwrap_or("") {
                let d = format!("Non-admin attempted to modify privileged setting `{key}`");
                return deny_save_settings(state, actor, key, &d, priv_err(key)).await;
            }
        } else if !v_trim.is_empty()
            && v_trim != "********"
            && webhook_target_secret_requires_admin(
                baseline_wt,
                incoming_wt,
                &protected_target_ids,
                key,
            )
        {
            let d = format!("Non-admin attempted to modify privileged webhook target key `{key}`");
            return deny_save_settings(state, actor, key, &d, priv_err(key)).await;
        }
    }

    for (k, cur_v) in &baseline_cf {
        let (key, cur_trim) = (k.trim(), cur_v.trim());
        if !is_privileged_setting_key(key) || cur_trim.is_empty() || is_secret_store_key(key) {
            continue;
        }
        let in_runtime_cf = custom_field_ci(&current_settings.custom_fields, key).is_some();
        if DEDICATED_RUNTIME_KEYS.contains(&key.to_ascii_lowercase().as_str()) && !in_runtime_cf {
            continue;
        }
        let retained = payload
            .settings
            .custom_fields
            .iter()
            .any(|(pk, pv)| pk.trim().eq_ignore_ascii_case(key) && pv.trim() == cur_trim);
        if !retained {
            let d = format!("Non-admin attempted to delete privileged setting `{key}`");
            return deny_save_settings(state, actor, key, &d, priv_err(key)).await;
        }
    }

    if incoming_wt != baseline_wt || !incoming_wt.is_empty() {
        match webhook_targets_mutates_privileged_opt_in(
            baseline_wt,
            incoming_wt,
            &protected_target_ids,
        ) {
            Ok(true) => {
                return deny_save_settings(
                    state,
                    actor,
                    "webhook_targets_json",
                    "Non-admin attempted to enable or modify allow_private_network/allow_insecure_http in webhook_targets_json",
                    "Permission denied: administrator role is required to enable allow_private_network or allow_insecure_http on webhook targets."
                        .into(),
                )
                .await;
            }
            Err(val_err) => {
                return deny_save_settings(
                    state,
                    actor,
                    "webhook_targets_json",
                    &format!("Non-admin submitted invalid webhook_targets_json: {val_err}"),
                    val_err,
                )
                .await;
            }
            Ok(false) => {}
        }
    }

    let locked_sf_ids = locked_salesforce_instance_ids(db_rows);
    let sensitive_sf_keys = crate::hydration::sensitive_keys_from_db_rows(db_rows);
    let no_sens = HashSet::new();
    let before_sf_eff =
        crate::commands::settings_store_guard::effective_values_for_diff(&baseline_cf, db_rows);
    let after_sf_eff =
        crate::commands::settings_store_guard::effective_values_for_diff(&seen_cf, db_rows);
    if salesforce_mutates_locked_instances(
        &baseline_cf,
        &seen_cf,
        &locked_sf_ids,
        &sensitive_sf_keys,
    ) || salesforce_mutates_locked_instances(
        &before_sf_eff,
        &after_sf_eff,
        &locked_sf_ids,
        &no_sens,
    ) {
        return deny_save_settings(
            state,
            actor,
            "salesforce_instances_json",
            "Non-admin attempted to modify a Salesforce instance with administrator-locked credentials",
            "Permission denied: administrator role is required to modify Salesforce instances with locked credentials."
                .into(),
        )
        .await;
    }

    if let Some(ref incoming_secrets) = payload.secrets {
        for (k, v) in incoming_secrets {
            let (key, v_trim) = (k.trim(), v.trim());
            if !v_trim.is_empty()
                && v_trim != "********"
                && (is_privileged_setting_key(key)
                    || webhook_target_secret_requires_admin(
                        baseline_wt,
                        incoming_wt,
                        &protected_target_ids,
                        key,
                    ))
            {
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
        let canonical = key.to_ascii_lowercase();
        let locked_val = row.value_text.trim();
        let secret_aliases = secret_key_aliases(key);
        let policy_aliases = policy_key_aliases(key);

        if payload
            .secrets
            .as_ref()
            .is_some_and(|s| has_non_masked_key_override(s, key, &secret_aliases))
        {
            let d = format!("Non-admin attempted to overwrite locked secret `{key}`");
            return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
        }
        if key.eq_ignore_ascii_case("soclens_timezone") {
            let tz = payload.preferences.timezone.trim();
            let allowed = if row.is_sensitive {
                tz == "********" || (current_prefs.timezone.trim().is_empty() && tz.is_empty())
            } else {
                tz == locked_val || tz == current_prefs.timezone.trim()
            };
            if !allowed {
                let d = format!("Non-admin attempted to overwrite locked setting `{key}`");
                return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
            }
        }
        if key.eq_ignore_ascii_case("soclens_analyst_id") {
            let allowed = if row.is_sensitive {
                new_manual == "********" || (cur_manual.is_empty() && new_manual.is_empty())
            } else {
                new_manual == locked_val || new_manual == cur_manual
            };
            if !allowed {
                let d = format!("Non-admin attempted to overwrite locked setting `{key}`");
                return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
            }
        }
        if is_secret_store_key(&canonical) {
            if has_non_masked_key_override(&payload.settings.custom_fields, key, &secret_aliases) {
                let d = format!("Non-admin attempted to smuggle locked secret `{key}`");
                return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
            }
            continue;
        }
        let dedicated_pairs = dedicated_alias_values(
            &current_settings,
            &payload.settings,
            &canonical,
            &policy_aliases,
        );
        if row.is_sensitive {
            for (cur_s, new_s) in &dedicated_pairs {
                let allowed = new_s == "********" || (cur_s.is_empty() && new_s.is_empty());
                if !allowed {
                    let d = format!("Non-admin attempted to overwrite locked sensitive `{key}`");
                    return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
                }
            }
            if has_non_masked_key_override(&payload.settings.custom_fields, key, &policy_aliases) {
                let d = format!(
                    "Non-admin attempted to shadow locked sensitive `{key}` via custom_fields"
                );
                return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
            }
            let cur_cf_opt = custom_field_ci(&current_settings.custom_fields, key);
            let new_cf_opt = custom_field_ci(&payload.settings.custom_fields, key);
            // Require `"********"` when sensitive custom field is populated (zero exact-match oracle).
            let is_violation = if cur_cf_opt.is_some_and(|s| !s.is_empty()) {
                new_cf_opt != Some("********")
            } else {
                new_cf_opt.is_some_and(|v| !v.is_empty() && v != "********")
            };
            if is_violation {
                let d = format!(
                        "Non-admin attempted to modify or clear locked sensitive `{key}` via custom_fields"
                    );
                return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
            }
            continue;
        }

        for (cur_s, new_s) in &dedicated_pairs {
            if new_s != cur_s && new_s != locked_val {
                let d = format!("Non-admin attempted to overwrite locked setting `{key}`");
                return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
            }
        }
        let cur_val = setting_value_in_connector_settings(&current_settings, key);
        let new_val = setting_value_in_connector_settings(&payload.settings, key);
        let (cur_str, new_str) = (
            cur_val.as_deref().unwrap_or(""),
            new_val.as_deref().unwrap_or(""),
        );
        if new_str != cur_str && new_str != locked_val {
            let d = format!("Non-admin attempted to overwrite locked setting `{key}`");
            return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
        }
        let cf_override = payload.settings.custom_fields.iter().any(|(k, v)| {
            let kt = k.trim();
            if !(kt.eq_ignore_ascii_case(key)
                || policy_aliases.iter().any(|a| kt.eq_ignore_ascii_case(a)))
            {
                return false;
            }
            let cur_alias_cf = custom_field_ci(&current_settings.custom_fields, kt).unwrap_or("");
            let v_trim = v.trim();
            v_trim != locked_val && v_trim != cur_alias_cf
        });
        if cf_override {
            let d = format!("Non-admin attempted to override locked `{key}` via custom_fields");
            return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
        }
    }

    Ok((identity.analyst_id, false))
}
