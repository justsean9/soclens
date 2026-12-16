use crate::commands::rbac::secret_key_aliases;
use crate::pam_auto::has_pam_ref_prefix;
use crate::state::{apply_profile_to_runtime, AppState};
use crate::state_persistence::lookup_ci;
use soclens_core::settings_specs::{
    sanitize_effective_settings_with_sensitive, SanitizedSettingItem, SETTING_SPECS,
};
use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings};
use soclens_storage::admin_crypto::is_pam_reference;
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use soclens_storage::StorageEngine;
use std::collections::{HashMap, HashSet};

use crate::secret_keys::canonical_secret_spec_key;
/// Canonical mapping between internal `secrets` runtime keys and `SETTING_SPECS` keys.
pub use crate::secret_keys::{summarize_configured_secrets, SECRET_KEY_PAIRS};

fn is_valid_dynamic_slug(slug: &str) -> bool {
    if slug.is_empty() || slug.len() > 32 {
        return false;
    }
    let bytes = slug.as_bytes();
    (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

/// Return `true` when `key` is a dynamic per-target Webhook secret key
/// (`webhook_target_<slug>_{auth_token,password,signing_secret,url}`).
pub fn is_webhook_target_secret_key(key: &str) -> bool {
    let trimmed = key.trim().to_ascii_lowercase();
    let Some(rest) = trimmed.strip_prefix("webhook_target_") else {
        return false;
    };
    let slug = rest
        .strip_suffix("_auth_token")
        .or_else(|| rest.strip_suffix("_password"))
        .or_else(|| rest.strip_suffix("_signing_secret"))
        .or_else(|| rest.strip_suffix("_url"));
    slug.is_some_and(is_valid_dynamic_slug)
}

/// Return `true` when `key` is a dynamic per-target Slack or Teams notification secret key.
pub fn is_notification_target_secret_key(key: &str) -> bool {
    let trimmed = key.trim();
    if let Some(rest) = trimmed.strip_prefix("slack_target_") {
        let slug = rest
            .strip_suffix("_webhook_url")
            .or_else(|| rest.strip_suffix("_bot_token"));
        return slug.is_some_and(is_valid_dynamic_slug);
    }
    if let Some(rest) = trimmed.strip_prefix("teams_target_") {
        let slug = rest
            .strip_suffix("_webhook_url")
            .or_else(|| rest.strip_suffix("_graph_token"));
        return slug.is_some_and(is_valid_dynamic_slug);
    }
    false
}

/// Return `true` when `key` is a dynamic per-instance Grafana secret key
/// (`grafana_instance_<slug>_api_token` or `grafana_instance_<slug>_password`).
pub fn is_grafana_instance_secret_key(key: &str) -> bool {
    let trimmed = key.trim();
    let Some(rest) = trimmed.strip_prefix("grafana_instance_") else {
        return false;
    };
    let slug = rest
        .strip_suffix("_api_token")
        .or_else(|| rest.strip_suffix("_password"));
    slug.is_some_and(is_valid_dynamic_slug)
}

/// Return `true` when `key` is a dynamic per-instance Salesforce secret key
/// (`salesforce_instance_<slug>_(client_secret|password|security_token|refresh_token|access_token)`).
pub fn is_salesforce_instance_secret_key(key: &str) -> bool {
    let trimmed = key.trim();
    let Some(rest) = trimmed.strip_prefix("salesforce_instance_") else {
        return false;
    };
    let slug = rest
        .strip_suffix("_client_secret")
        .or_else(|| rest.strip_suffix("_security_token"))
        .or_else(|| rest.strip_suffix("_refresh_token"))
        .or_else(|| rest.strip_suffix("_access_token"))
        .or_else(|| rest.strip_suffix("_password"));
    slug.is_some_and(is_valid_dynamic_slug)
}

/// Return `true` when `key` is a dynamic per-instance or per-target secret key.
pub fn is_dynamic_secret_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    is_grafana_instance_secret_key(&lower)
        || is_salesforce_instance_secret_key(&lower)
        || is_notification_target_secret_key(&lower)
        || is_webhook_target_secret_key(&lower)
        || soclens_core::multi_instance::parse_integration_instance_secret_key(&lower).is_some()
}

#[derive(Debug, Clone, Default)]
pub struct EffectiveProfileView {
    pub values: HashMap<String, String>,
    pub sources: HashMap<String, String>,
    pub locked_keys: HashSet<String>,
    pub sensitive_keys: HashSet<String>,
    pub db_controlled_keys: HashSet<String>,
    pub updated_by: HashMap<String, String>,
}

/// Merge local profile settings (`settings.json`), DB-controlled admin settings
/// (`public.admin_controlled_settings`), and local vault/PAM secrets without clobbering.
///
/// Precedence:
/// 1. `db_admin` with `locked_for_analysts == true` (always wins over local file/vault)
/// 2. Local `settings_file` non-empty values (override unlocked `db_admin` entries)
/// 3. Unlocked `db_admin` non-empty values
/// 4. Local encrypted `vault` / `pam` secrets for secret keys absent from the above
pub fn build_effective_profile(
    local_profile: &HashMap<String, String>,
    db_admin_rows: &[AdminControlledSettingRow],
    vault_secrets: &HashMap<String, String>,
    existing_secret_sources: &HashMap<String, String>,
) -> EffectiveProfileView {
    let mut view = EffectiveProfileView::default();

    let direct_db_non_empty: HashSet<String> = db_admin_rows
        .iter()
        .filter(|r| !r.value_text.trim().is_empty())
        .map(|r| r.key.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();

    // 1. Seed with unlocked DB admin rows first so local overrides can win on unlocked keys.
    let mut db_seen_exact: HashSet<String> = HashSet::new();
    for row in db_admin_rows {
        let raw_trim = row.key.trim();
        let key = canonical_secret_spec_key(raw_trim);
        if key.is_empty() {
            continue;
        }
        let aliases = crate::commands::rbac::policy_key_aliases(&key);
        view.db_controlled_keys.insert(key.clone());
        for alias in &aliases {
            view.db_controlled_keys.insert(alias.to_ascii_lowercase());
        }
        if row.is_sensitive {
            view.sensitive_keys.insert(key.clone());
            for alias in &aliases {
                view.sensitive_keys.insert(alias.to_ascii_lowercase());
            }
            if is_salesforce_named_subfield_key(&key) {
                view.sensitive_keys
                    .insert("salesforce_instances_json".to_string());
            }
        }
        if row.locked_for_analysts {
            for alias in &aliases {
                view.locked_keys.insert(alias.to_ascii_lowercase());
            }
            view.locked_keys.insert(key.clone());
        }
        if db_seen_exact.contains(&key) && !raw_trim.eq_ignore_ascii_case(&key) {
            continue;
        }
        if raw_trim.eq_ignore_ascii_case(&key) {
            db_seen_exact.insert(key.clone());
        }
        if !row.updated_by.trim().is_empty() {
            let updated_by = row.updated_by.trim().to_string();
            for alias in &aliases {
                view.updated_by
                    .entry(alias.to_ascii_lowercase())
                    .or_insert_with(|| updated_by.clone());
            }
            view.updated_by.insert(key.clone(), updated_by);
        }
        let val = row.value_text.trim();
        if !val.is_empty() {
            let src = if is_pam_reference(val) {
                "pam_ref"
            } else {
                "db_admin"
            };
            view.values.insert(key.clone(), val.to_string());
            view.sources.insert(key.clone(), src.to_string());
            for alias in aliases {
                let alias_lc = alias.to_ascii_lowercase();
                if alias_lc != key && !direct_db_non_empty.contains(&alias_lc) {
                    view.values.insert(alias_lc.clone(), val.to_string());
                    view.sources.insert(alias_lc, src.to_string());
                }
            }
        }
    }

    // 2. Overlay local profile values for keys that are NOT locked by db_admin
    // (including locked rows whose administrator-enforced value is intentionally empty).
    let locked_lc: HashSet<String> = view
        .locked_keys
        .iter()
        .flat_map(|k| {
            let mut ks = vec![k.to_ascii_lowercase()];
            ks.extend(
                crate::commands::rbac::policy_key_aliases(k)
                    .into_iter()
                    .map(str::to_ascii_lowercase),
            );
            ks
        })
        .collect();
    let mut local_entries: Vec<(&String, &String)> = local_profile.iter().collect();
    local_entries.sort_by_key(|(a, _)| *a);
    let direct_local_non_empty: HashSet<String> = local_entries
        .iter()
        .filter(|(_, v)| !v.trim().is_empty())
        .map(|(k, _)| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();
    let mut local_seen_canon: HashSet<String> = HashSet::new();
    for (k, v) in local_entries {
        let trim_k = k.trim();
        let raw_lc = trim_k.to_ascii_lowercase();
        let canon_lc = canonical_secret_spec_key(trim_k);
        let val = v.trim();
        if canon_lc.is_empty()
            || val.is_empty()
            || locked_lc.contains(&canon_lc)
            || locked_lc.contains(&raw_lc)
        {
            continue;
        }
        if local_seen_canon.contains(&canon_lc) && !trim_k.eq_ignore_ascii_case(&canon_lc) {
            continue;
        }
        if trim_k.eq_ignore_ascii_case(&canon_lc) {
            local_seen_canon.insert(canon_lc.clone());
        }
        view.values.insert(canon_lc.clone(), val.to_string());
        let src = if is_pam_reference(val) {
            "pam_ref"
        } else {
            "settings_file"
        };
        view.sources.insert(canon_lc.clone(), src.to_string());
        for alias in crate::commands::rbac::policy_key_aliases(&canon_lc) {
            let alias_lc = alias.to_ascii_lowercase();
            if alias_lc != canon_lc
                && !locked_lc.contains(&alias_lc)
                && !direct_local_non_empty.contains(&alias_lc)
            {
                view.values.insert(alias_lc.clone(), val.to_string());
                view.sources.insert(alias_lc, src.to_string());
            }
        }
    }

    // 3. Re-assert locked db_admin values (including locked empty values) so local files
    // can never clobber or fill administrator-locked org config.
    let mut locked_seen_exact: HashSet<String> = HashSet::new();
    for row in db_admin_rows {
        if !row.locked_for_analysts {
            continue;
        }
        let raw_trim = row.key.trim();
        let key = canonical_secret_spec_key(raw_trim);
        if key.is_empty() {
            continue;
        }
        if locked_seen_exact.contains(&key) && !raw_trim.eq_ignore_ascii_case(&key) {
            continue;
        }
        if raw_trim.eq_ignore_ascii_case(&key) {
            locked_seen_exact.insert(key.clone());
        }
        let aliases = crate::commands::rbac::policy_key_aliases(&key);
        let val = row.value_text.trim();
        if val.is_empty() {
            for alias in aliases {
                let alias_lc = alias.to_ascii_lowercase();
                view.values.remove(&alias_lc);
                view.sources.remove(&alias_lc);
            }
            view.values.remove(&key);
            view.sources.insert(key, "db_admin".to_string());
        } else {
            let src = if is_pam_reference(val) {
                "pam_ref"
            } else {
                "db_admin"
            };
            view.values.insert(key.clone(), val.to_string());
            view.sources.insert(key.clone(), src.to_string());
            for alias in aliases {
                let alias_lc = alias.to_ascii_lowercase();
                if alias_lc != key {
                    view.values.insert(alias_lc.clone(), val.to_string());
                    view.sources.insert(alias_lc, src.to_string());
                }
            }
        }
    }

    // Cross-polarity locking between `allow_insecure_certs` and `verify_ssl`:
    // never copy raw strings verbatim between opposite-polarity keys.
    if view.locked_keys.contains("allow_insecure_certs") {
        view.locked_keys.insert("verify_ssl".to_string());
        if let Some(val) = view.values.get("allow_insecure_certs").cloned() {
            view.values.insert(
                "verify_ssl".to_string(),
                crate::commands::rbac::negate_tls_bool_str(&val).to_string(),
            );
            if let Some(src) = view.sources.get("allow_insecure_certs").cloned() {
                view.sources.insert("verify_ssl".to_string(), src);
            }
            if let Some(upd) = view.updated_by.get("allow_insecure_certs").cloned() {
                view.updated_by.insert("verify_ssl".to_string(), upd);
            }
        } else {
            view.values.remove("verify_ssl");
        }
    } else if view.locked_keys.contains("verify_ssl") {
        view.locked_keys.insert("allow_insecure_certs".to_string());
        if let Some(val) = view.values.get("verify_ssl").cloned() {
            view.values.insert(
                "allow_insecure_certs".to_string(),
                crate::commands::rbac::negate_tls_bool_str(&val).to_string(),
            );
            if let Some(src) = view.sources.get("verify_ssl").cloned() {
                view.sources.insert("allow_insecure_certs".to_string(), src);
            }
            if let Some(upd) = view.updated_by.get("verify_ssl").cloned() {
                view.updated_by
                    .insert("allow_insecure_certs".to_string(), upd);
            }
        } else {
            view.values.remove("allow_insecure_certs");
        }
    }

    // 4. Fill any secret keys present only in local encrypted vault / PAM,
    // respecting administrator-locked keys (even when locked empty).
    for (spec_key, runtime_key) in SECRET_KEY_PAIRS {
        let has_explicit_vault = lookup_ci(existing_secret_sources, spec_key)
            .or_else(|| lookup_ci(existing_secret_sources, runtime_key))
            .is_some_and(|s| s == "vault")
            && view.sources.get(*spec_key).map(String::as_str) != Some("settings_file");
        if locked_lc.contains(&spec_key.to_ascii_lowercase())
            || locked_lc.contains(&runtime_key.to_ascii_lowercase())
            || (view.values.contains_key(*spec_key) && !has_explicit_vault)
        {
            continue;
        }
        let maybe_val = lookup_ci(vault_secrets, spec_key)
            .or_else(|| lookup_ci(vault_secrets, runtime_key))
            .or_else(|| {
                crate::commands::rbac::secret_key_aliases(spec_key)
                    .into_iter()
                    .find_map(|alias| lookup_ci(vault_secrets, alias))
            });
        if let Some(val) = maybe_val {
            view.values.insert((*spec_key).to_string(), val.to_string());
            let src = lookup_ci(existing_secret_sources, spec_key)
                .or_else(|| lookup_ci(existing_secret_sources, runtime_key))
                .or_else(|| {
                    crate::commands::rbac::secret_key_aliases(spec_key)
                        .into_iter()
                        .find_map(|alias| lookup_ci(existing_secret_sources, alias))
                })
                .unwrap_or("vault")
                .to_string();
            view.sources.insert((*spec_key).to_string(), src.clone());
            if runtime_key != spec_key {
                view.values
                    .insert((*runtime_key).to_string(), val.to_string());
                view.sources.insert((*runtime_key).to_string(), src);
            }
        }
    }
    // Also fill dynamic per-instance/target secret keys from vault/PAM, respecting locks.
    for (k, v) in vault_secrets {
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        let has_explicit_vault = lookup_ci(existing_secret_sources, &key)
            .or_else(|| lookup_ci(existing_secret_sources, k.trim()))
            .is_some_and(|s| s == "vault")
            && soclens_core::settings_specs::setting_scope_for_key(&key)
                == soclens_core::settings_specs::SETTING_SCOPE_PERSONAL
            && view.sources.get(&key).map(String::as_str) != Some("settings_file");
        if val.is_empty()
            || !is_dynamic_secret_key(&key)
            || view.locked_keys.contains(&key)
            || (view.values.contains_key(&key) && !has_explicit_vault)
        {
            continue;
        }
        view.values.insert(key.clone(), val.to_string());
        let src = lookup_ci(existing_secret_sources, &key)
            .or_else(|| lookup_ci(existing_secret_sources, k.trim()))
            .unwrap_or("vault")
            .to_string();
        view.sources.insert(key, src);
    }

    view
}

/// Produce sanitized setting items combining `SETTING_SPECS`, `db_admin`, local profile, and vault.
pub fn build_sanitized_settings(
    local_profile: &HashMap<String, String>,
    db_admin_rows: &[AdminControlledSettingRow],
    vault_secrets: &HashMap<String, String>,
    existing_secret_sources: &HashMap<String, String>,
) -> Vec<SanitizedSettingItem> {
    let mut eff = build_effective_profile(
        local_profile,
        db_admin_rows,
        vault_secrets,
        existing_secret_sources,
    );
    let has_routing = eff
        .values
        .get("ai_task_routing")
        .is_some_and(|v| !v.trim().is_empty());
    if !has_routing {
        if let Some(alias_val) = eff
            .values
            .get("ai_task_routing_json")
            .filter(|v| !v.trim().is_empty())
            .cloned()
        {
            eff.values.insert("ai_task_routing".to_string(), alias_val);
            if let Some(src) = eff.sources.get("ai_task_routing_json").cloned() {
                eff.sources
                    .entry("ai_task_routing".to_string())
                    .or_insert(src);
            }
            if eff.locked_keys.contains("ai_task_routing_json") {
                eff.locked_keys.insert("ai_task_routing".to_string());
            }
            if eff.db_controlled_keys.contains("ai_task_routing_json") {
                eff.db_controlled_keys.insert("ai_task_routing".to_string());
            }
            if let Some(upd) = eff.updated_by.get("ai_task_routing_json").cloned() {
                eff.updated_by
                    .entry("ai_task_routing".to_string())
                    .or_insert(upd);
            }
        }
    }
    sanitize_effective_settings_with_sensitive(
        &eff.values,
        &eff.sources,
        &eff.locked_keys,
        &eff.db_controlled_keys,
        &eff.updated_by,
        &eff.sensitive_keys,
    )
}
/// Extract the `secret_sources` map from an `EffectiveProfileView`.
pub fn extract_secret_sources_from_view(view: &EffectiveProfileView) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for spec in SETTING_SPECS {
        if spec.secret {
            let has_val = view
                .values
                .get(spec.key)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false)
                || crate::commands::rbac::secret_key_aliases(spec.key)
                    .into_iter()
                    .any(|alias| {
                        view.values
                            .get(alias)
                            .map(|v| !v.trim().is_empty())
                            .unwrap_or(false)
                    });
            if has_val {
                if let Some(src) = view.sources.get(spec.key).cloned().or_else(|| {
                    crate::commands::rbac::secret_key_aliases(spec.key)
                        .into_iter()
                        .find_map(|alias| view.sources.get(alias).cloned())
                }) {
                    out.insert(spec.key.to_string(), src);
                }
            }
        }
    }
    for extra in ["db_dsn", "llm_api_key"] {
        if view
            .values
            .get(extra)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
        {
            if let Some(src) = view.sources.get(extra) {
                out.entry(extra.to_string()).or_insert_with(|| src.clone());
            }
        }
    }
    for (spec_key, runtime_key) in SECRET_KEY_PAIRS {
        if runtime_key != spec_key {
            if let Some(src) = out.get(*spec_key).cloned() {
                out.entry((*runtime_key).to_string()).or_insert(src);
            }
        }
    }
    for (k, src) in &view.sources {
        if is_dynamic_secret_key(k)
            && view
                .values
                .get(k)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false)
        {
            out.insert(k.clone(), src.clone());
        }
    }
    out
}

/// Ensure configured Splunk ES tenant fields from `admin_controlled_settings` / profile
/// are reflected in `AIPolicyConfig::env_tenant_fields`.
pub fn merge_tenant_fields_into_policy(
    effective_values: &HashMap<String, String>,
    policy: &mut AIPolicyConfig,
) {
    let mut candidates = Vec::new();
    if let Some(primary) = lookup_ci(effective_values, "splunk_es_tenant_field") {
        candidates.push(primary.to_string());
    }
    if let Some(aliases) = lookup_ci(effective_values, "splunk_es_tenant_aliases") {
        for part in aliases.split(',') {
            let p = part.trim();
            if !p.is_empty() {
                candidates.push(p.to_string());
            }
        }
    }
    for field in candidates.into_iter().rev() {
        if !policy
            .env_tenant_fields
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&field))
        {
            policy.env_tenant_fields.insert(0, field);
        }
    }
    policy.normalize_manual_only();
}

pub(crate) fn is_non_vault_secret_source(
    key: &str,
    secret_sources: &HashMap<String, String>,
) -> bool {
    let is_overlay_src =
        |src: &str| matches!(src.trim(), "db_admin" | "settings_file" | "pam" | "pam_ref");
    if lookup_ci(secret_sources, key).is_some_and(is_overlay_src) {
        return true;
    }
    secret_key_aliases(key)
        .into_iter()
        .any(|alias| lookup_ci(secret_sources, alias).is_some_and(is_overlay_src))
}

fn mapped_secret_keys_lc() -> HashSet<String> {
    let mut set = HashSet::new();
    for &(spec_key, runtime_key) in SECRET_KEY_PAIRS {
        set.insert(spec_key.to_ascii_lowercase());
        set.insert(runtime_key.to_ascii_lowercase());
    }
    set.insert("rf_llm_api_key".to_string());
    set.insert("llm_api_key".to_string());
    set
}

/// Apply effective merged settings (`db_admin` + local profile + vault) into runtime state
/// deterministically, rebuilding `secrets` and `secret_sources` so deleted/other-profile secrets
/// are never retained across profile switches or admin deletions.
#[allow(clippy::too_many_arguments)]
pub fn apply_effective_to_runtime_with_vault(
    local_profile: &HashMap<String, String>,
    db_admin_rows: &[AdminControlledSettingRow],
    cleared_keys: &[String],
    vault_baseline: Option<&HashMap<String, String>>,
    settings: &mut ConnectorSettings,
    secrets: &mut HashMap<String, String>,
    secret_sources: &mut HashMap<String, String>,
    prefs: &mut AppPreferences,
    policy: &mut AIPolicyConfig,
) -> EffectiveProfileView {
    let empty_sources = HashMap::new();
    let eff_sources =
        build_effective_profile(local_profile, db_admin_rows, &empty_sources, &empty_sources);

    // Never allow local clear_keys to clear keys (or aliases) currently supplied/locked by db_admin!
    let safe_cleared: Vec<String> = cleared_keys
        .iter()
        .filter(|k| {
            let clean = k.trim();
            let aliases = secret_key_aliases(clean);
            let is_locked_or_present = |candidate: &str| {
                eff_sources
                    .values
                    .keys()
                    .any(|vk| vk.eq_ignore_ascii_case(candidate))
                    || eff_sources
                        .locked_keys
                        .iter()
                        .any(|lk| lk.eq_ignore_ascii_case(candidate))
            };
            !is_locked_or_present(clean) && !aliases.iter().any(|a| is_locked_or_present(a))
        })
        .cloned()
        .collect();
    let mut safe_cleared_lc: HashSet<String> = HashSet::new();
    for k in &safe_cleared {
        let clean = k.trim().to_ascii_lowercase();
        if !clean.is_empty() {
            safe_cleared_lc.insert(clean.clone());
            for alias in secret_key_aliases(&clean) {
                safe_cleared_lc.insert(alias.to_ascii_lowercase());
            }
        }
    }

    let mut preserved_vault: HashMap<String, String> = HashMap::new();
    let mut preserved_vault_sources: HashMap<String, String> = HashMap::new();
    for (k, v) in secrets.iter() {
        let trim_k = k.trim();
        let key_lc = trim_k.to_ascii_lowercase();
        let val = v.trim();
        if key_lc.is_empty()
            || val.is_empty()
            || has_pam_ref_prefix(val)
            || safe_cleared_lc.contains(&key_lc)
            || is_non_vault_secret_source(&key_lc, secret_sources)
        {
            continue;
        }
        if !preserved_vault.contains_key(&key_lc) || trim_k == key_lc.as_str() {
            preserved_vault.insert(key_lc.clone(), val.to_string());
            preserved_vault_sources.insert(key_lc, "vault".to_string());
        }
    }
    if let Some(disk_vault) = vault_baseline {
        for (k, v) in disk_vault {
            let trim_k = k.trim();
            let key_lc = trim_k.to_ascii_lowercase();
            let val = v.trim();
            if key_lc.is_empty()
                || val.is_empty()
                || has_pam_ref_prefix(val)
                || safe_cleared_lc.contains(&key_lc)
            {
                continue;
            }
            if !preserved_vault.contains_key(&key_lc) || trim_k == key_lc.as_str() {
                preserved_vault.insert(key_lc.clone(), val.to_string());
                preserved_vault_sources.insert(key_lc, "vault".to_string());
            }
        }
    }

    let eff = build_effective_profile(
        local_profile,
        db_admin_rows,
        &preserved_vault,
        &preserved_vault_sources,
    );

    let mapped_keys = mapped_secret_keys_lc();
    secrets.clear();
    for (k, v) in &preserved_vault {
        if !mapped_keys.contains(k) && !eff.locked_keys.iter().any(|lk| lk.eq_ignore_ascii_case(k))
        {
            secrets.insert(k.clone(), v.clone());
        }
    }

    apply_profile_to_runtime(&eff.values, &safe_cleared, settings, secrets, prefs);

    // Scrub local vault secrets and stale runtime settings/preferences when an admin-locked
    // key is intentionally empty, undecryptable, or backed by a pam:// reference.
    secret_sources.retain(|k, src| {
        *src == "pam" && !safe_cleared_lc.contains(&k.trim().to_ascii_lowercase())
    });
    for k in secrets.keys() {
        if !mapped_keys.contains(k) && !secret_sources.contains_key(k) {
            secret_sources.insert(k.clone(), "vault".to_string());
        }
    }
    for (k, src) in extract_secret_sources_from_view(&eff) {
        secret_sources.retain(|sk, _| !sk.trim().eq_ignore_ascii_case(&k));
        secret_sources.insert(k, src);
    }

    for locked_key in &eff.locked_keys {
        let val_opt = eff
            .values
            .iter()
            .find(|(vk, _)| vk.eq_ignore_ascii_case(locked_key))
            .map(|(_, v)| v.as_str())
            .or_else(|| {
                secret_key_aliases(locked_key)
                    .into_iter()
                    .find_map(|alias| {
                        eff.values
                            .iter()
                            .find(|(vk, _)| vk.eq_ignore_ascii_case(alias))
                            .map(|(_, v)| v.as_str())
                    })
            });
        let is_pam_ref = val_opt.is_some_and(is_pam_reference);
        if val_opt.is_none() || is_pam_ref {
            secrets.retain(|k, _| !k.trim().eq_ignore_ascii_case(locked_key));
            for alias in secret_key_aliases(locked_key) {
                secrets.retain(|k, _| !k.trim().eq_ignore_ascii_case(alias));
            }
            if val_opt.is_none() {
                secret_sources.retain(|k, _| !k.trim().eq_ignore_ascii_case(locked_key));
                for alias in secret_key_aliases(locked_key) {
                    secret_sources.retain(|k, _| !k.trim().eq_ignore_ascii_case(alias));
                }
                crate::secret_keys::clear_locked_empty_runtime_field(locked_key, settings, prefs);
            }
        }
    }

    merge_tenant_fields_into_policy(&eff.values, policy);
    eff
}

/// Apply effective merged settings (`db_admin` + local profile + vault) into runtime state
/// without clobbering hydrated DB values.
#[allow(clippy::too_many_arguments)]
pub fn apply_effective_to_runtime(
    local_profile: &HashMap<String, String>,
    db_admin_rows: &[AdminControlledSettingRow],
    cleared_keys: &[String],
    settings: &mut ConnectorSettings,
    secrets: &mut HashMap<String, String>,
    secret_sources: &mut HashMap<String, String>,
    prefs: &mut AppPreferences,
    policy: &mut AIPolicyConfig,
) -> EffectiveProfileView {
    apply_effective_to_runtime_with_vault(
        local_profile,
        db_admin_rows,
        cleared_keys,
        None,
        settings,
        secrets,
        secret_sources,
        prefs,
        policy,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn apply_effective_to_runtime_zeroizing(
    local_profile: &HashMap<String, String>,
    db_admin_rows: &[AdminControlledSettingRow],
    cleared_keys: &[String],
    settings: &mut ConnectorSettings,
    secrets: &mut HashMap<String, zeroize::Zeroizing<String>>,
    secret_sources: &mut HashMap<String, String>,
    prefs: &mut AppPreferences,
    policy: &mut AIPolicyConfig,
) -> EffectiveProfileView {
    let mut sec_plain: HashMap<String, String> = secrets
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().to_string()))
        .collect();
    let eff = apply_effective_to_runtime(
        local_profile,
        db_admin_rows,
        cleared_keys,
        settings,
        &mut sec_plain,
        secret_sources,
        prefs,
        policy,
    );
    *secrets = sec_plain
        .into_iter()
        .map(|(k, v)| (k, zeroize::Zeroizing::new(v)))
        .collect();
    eff
}

fn is_salesforce_named_subfield_key(kl: &str) -> bool {
    matches!(
        kl,
        "salesforce_name"
            | "salesforce_api_url"
            | "salesforce_login_url"
            | "salesforce_web_base_url"
            | "salesforce_api_version"
            | "salesforce_auth_mode"
            | "salesforce_client_id"
            | "salesforce_username"
            | "salesforce_enabled"
    )
}

/// Collect lowercase DB-controlled sensitive keys (plus policy aliases) from `db_admin_rows`.
pub fn sensitive_keys_from_db_rows(db_rows: &[AdminControlledSettingRow]) -> HashSet<String> {
    let mut keys = HashSet::new();
    for row in db_rows.iter().filter(|r| r.is_sensitive) {
        let kl = row.key.trim().to_ascii_lowercase();
        if !kl.is_empty() {
            for alias in crate::commands::rbac::policy_key_aliases(&kl) {
                keys.insert(alias.to_ascii_lowercase());
            }
            if is_salesforce_named_subfield_key(&kl) {
                keys.insert("salesforce_instances_json".to_string());
            }
            keys.insert(kl);
        }
    }
    keys
}

/// Mask (`"********"` for IPC bootstrap) or strip (`strip_for_kv = true` for unencrypted KV persistence)
/// all `is_secret_store_key`, dedicated struct shadows, and `is_sensitive` DB-controlled fields.
pub fn redact_connector_settings_with_db_rows(
    settings: &mut ConnectorSettings,
    prefs: Option<&mut AppPreferences>,
    db_rows: &[AdminControlledSettingRow],
    strip_for_kv: bool,
) {
    let sensitive_keys = sensitive_keys_from_db_rows(db_rows);
    settings.custom_fields.retain(|k, _| {
        !crate::commands::rbac::is_secret_store_key(k)
            && (!strip_for_kv || !crate::commands::rbac::is_dedicated_struct_or_pref_key(k))
    });
    if strip_for_kv {
        settings
            .custom_fields
            .retain(|k, _| !sensitive_keys.contains(&k.trim().to_ascii_lowercase()));
    } else {
        for (k, v) in &mut settings.custom_fields {
            if sensitive_keys.contains(&k.trim().to_ascii_lowercase()) && !v.trim().is_empty() {
                *v = "********".to_string();
            }
        }
    }

    let apply_mask = |key: &str, slot: &mut String| {
        if sensitive_keys.contains(key) && !slot.trim().is_empty() {
            if strip_for_kv {
                slot.clear();
            } else {
                *slot = "********".to_string();
            }
        }
    };
    apply_mask("splunk_host", &mut settings.splunk_base_url);
    apply_mask("ca_bundle", &mut settings.splunk_ca_bundle);
    apply_mask("splunk_ca_bundle", &mut settings.splunk_ca_bundle);
    apply_mask("s1_console_url", &mut settings.s1_base_url);
    apply_mask("rf_base_url", &mut settings.rf_base_url);
    apply_mask("rf_llm_provider", &mut settings.llm_provider);
    apply_mask("rf_llm_model", &mut settings.llm_model);
    apply_mask("rf_llm_base_url", &mut settings.llm_base_url);
    apply_mask("ms_copilot_auth_mode", &mut settings.copilot_transport);
    apply_mask("ms_copilot_tenant_id", &mut settings.copilot_tenant_id);
    apply_mask("ms_copilot_client_id", &mut settings.copilot_client_id);
    apply_mask("secret_provider", &mut settings.pam_provider);
    for url_key in [
        "vault_url",
        "onepassword_url",
        "bitwarden_url",
        "tss_url",
        "akeyless_url",
    ] {
        apply_mask(url_key, &mut settings.pam_url);
    }

    if let Some(p) = prefs {
        if sensitive_keys.contains("soclens_timezone") && !p.timezone.trim().is_empty() {
            if strip_for_kv {
                p.timezone = "America/New_York".to_string();
            } else {
                p.timezone = "********".to_string();
            }
        }
        if sensitive_keys.contains("soclens_analyst_id")
            && p.manual_analyst_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
        {
            if strip_for_kv {
                p.manual_analyst_id = None;
            } else {
                p.manual_analyst_id = Some("********".to_string());
            }
        }
    }
}

/// Scrub stale memory-only `pam_secrets` entries whenever DB/effective rows resolve a locked
/// or DB-controlled setting to empty, undecryptable, or a non-`pam://` literal value.
pub fn scrub_stale_pam_secrets_from_effective(
    state: &AppState,
    db_admin_rows: &[AdminControlledSettingRow],
    eff: &EffectiveProfileView,
) {
    for locked_key in &eff.locked_keys {
        if eff.sources.get(locked_key).map(String::as_str) != Some("pam_ref") {
            state.remove_pam_secret_key(locked_key);
        }
    }
    for row in db_admin_rows {
        let key = row.key.trim();
        if !key.is_empty() && !is_pam_reference(row.value_text.trim()) {
            state.remove_pam_secret_key(key);
        }
    }
}

pub(crate) use crate::secret_keys::scrub_pam_maps_for_effective;

/// Re-hydrate all settings, secrets, policies, and branding from storage + local store.
pub async fn rehydrate_state_from_storage(
    state: &AppState,
    storage: &StorageEngine,
    profile_override: Option<&str>,
    reload_local_file: bool,
) -> Result<(), String> {
    crate::hydration_commit::rehydrate_state_from_storage_impl(
        state,
        storage,
        profile_override,
        reload_local_file,
    )
    .await
}

/// Re-hydrate runtime state while passing explicit `cleared_keys` (for admin setting deletion)
/// so removing the last DB-controlled setting still clears stale in-memory values.
pub async fn rehydrate_state_from_storage_with_cleared(
    state: &AppState,
    storage: &StorageEngine,
    profile_override: Option<&str>,
    reload_local_file: bool,
    cleared_keys: &[String],
) -> Result<(), String> {
    crate::hydration_commit::rehydrate_state_from_storage_with_cleared_impl(
        state,
        storage,
        profile_override,
        reload_local_file,
        cleared_keys,
    )
    .await
}
