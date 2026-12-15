//! Admin-authorized synchronization of locked DB-controlled settings and
//! shared-PostgreSQL integration enablement flags from `save_structured_settings`.

use crate::commands::rbac::{policy_key_aliases, require_admin};
use crate::state::AppState;
use soclens_core::integrations::{is_integration_enabled_key, parse_bool_flag};
use soclens_core::settings_specs::{is_allow_insecure_certs_key, is_secret_setting_key};
use soclens_storage::admin_settings_repo::{
    load_effective_admin_rows_for_policy, upsert_admin_controlled_settings_batch_with_key,
    AdminControlledSettingRow, AdminSettingUpsertInput, FORBIDDEN_DB_CONTROLLED_KEYS,
};
use soclens_storage::DbPool;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub(crate) struct PendingDbAdminUpdate {
    pub db_key: String,
    pub value: String,
    pub category: Option<String>,
    pub is_sensitive: Option<bool>,
    pub locked_for_analysts: Option<bool>,
}

fn find_matching_db_row<'a>(
    db_rows: &'a [AdminControlledSettingRow],
    key: &str,
) -> Option<&'a AdminControlledSettingRow> {
    db_rows
        .iter()
        .find(|r| r.key.trim().eq_ignore_ascii_case(key))
        .or_else(|| {
            db_rows.iter().find(|r| {
                policy_key_aliases(&r.key)
                    .iter()
                    .any(|alias| alias.eq_ignore_ascii_case(key))
            })
        })
}

/// Collect DB-controlled admin updates that an authorized administrator submitted via
/// `save_structured_settings`. Empty strings and `"********"` placeholders are skipped so
/// local saves can never clobber or wipe locked DB-controlled settings.
#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_admin_db_updates(
    is_admin: bool,
    is_postgres: bool,
    canon_updates: &HashMap<String, String>,
    canonical_json_updates: &HashMap<String, String>,
    canonical_webhook_targets: Option<&str>,
    canonical_webhook_rules: Option<&str>,
    db_rows: &[AdminControlledSettingRow],
    locked_db_keys: &HashSet<String>,
) -> Result<Vec<PendingDbAdminUpdate>, String> {
    if !is_admin {
        return Ok(Vec::new());
    }

    let mut keys: Vec<&String> = canon_updates.keys().collect();
    keys.sort();

    let mut pending: Vec<PendingDbAdminUpdate> = Vec::new();
    for key in keys {
        let trimmed = canon_updates[key].trim();
        if trimmed.is_empty() || trimmed == "********" {
            continue;
        }
        if FORBIDDEN_DB_CONTROLLED_KEYS.contains(&key.as_str()) {
            continue;
        }

        let effective_val = if let Some(canonical) = canonical_json_updates.get(key) {
            canonical.trim().to_string()
        } else if key == "webhook_targets_json" {
            canonical_webhook_targets
                .unwrap_or(trimmed)
                .trim()
                .to_string()
        } else if key == "webhook_rules_json" {
            canonical_webhook_rules
                .unwrap_or(trimmed)
                .trim()
                .to_string()
        } else {
            trimmed.to_string()
        };
        if effective_val.is_empty() {
            continue;
        }

        let is_verify_ssl = key == "verify_ssl";
        let canonical_key = if is_verify_ssl {
            "allow_insecure_certs"
        } else {
            key.as_str()
        };
        let is_allow_insecure = is_allow_insecure_certs_key(canonical_key);
        let is_enabled_flag = is_integration_enabled_key(canonical_key);
        let canonical_val = if is_enabled_flag || is_allow_insecure {
            match parse_bool_flag(&effective_val) {
                Some(b) => {
                    let effective_b = if is_verify_ssl { !b } else { b };
                    if effective_b { "true" } else { "false" }.to_string()
                }
                None => {
                    return Err(format!(
                        "Validation error: invalid boolean value for setting `{key}`."
                    ));
                }
            }
        } else {
            effective_val
        };

        let matched_row = find_matching_db_row(db_rows, canonical_key);
        let is_locked_row = locked_db_keys.contains(canonical_key)
            || locked_db_keys.contains(key)
            || matched_row.is_some_and(|r| r.locked_for_analysts);

        if !is_locked_row
            && !((is_enabled_flag || is_allow_insecure) && (matched_row.is_some() || is_postgres))
        {
            continue;
        }

        if let Some(row) = matched_row {
            let row_sensitive = row.is_sensitive || is_secret_setting_key(&row.key);
            if !row_sensitive && row.value_text.trim() == canonical_val {
                continue;
            }
            let db_key = row.key.trim().to_ascii_lowercase();
            if pending.iter().any(|p| p.db_key == db_key) {
                continue;
            }
            let category =
                (!row.category.trim().is_empty()).then(|| row.category.trim().to_string());
            pending.push(PendingDbAdminUpdate {
                db_key,
                value: canonical_val,
                category,
                is_sensitive: Some(row.is_sensitive),
                locked_for_analysts: Some(row.locked_for_analysts),
            });
        } else {
            if pending.iter().any(|p| p.db_key == canonical_key) {
                continue;
            }
            pending.push(PendingDbAdminUpdate {
                db_key: canonical_key.to_string(),
                value: canonical_val,
                category: is_allow_insecure.then(|| "network".to_string()),
                is_sensitive: Some(false),
                locked_for_analysts: Some(true),
            });
        }
    }

    Ok(pending)
}

/// Overlay pending DB admin updates onto `candidate` for pre-commit security validation.
pub(crate) fn build_validation_overlay_map(
    candidate: &HashMap<String, String>,
    pending: &[PendingDbAdminUpdate],
) -> HashMap<String, String> {
    let mut overlay = candidate.clone();
    for upd in pending {
        overlay.insert(upd.db_key.clone(), upd.value.clone());
    }
    overlay
}

/// Persist admin-authorized updates into `admin_controlled_settings` and reload effective rows.
pub(crate) async fn apply_admin_db_updates(
    state: &AppState,
    target_profile: &str,
    actor: &str,
    pending: &[PendingDbAdminUpdate],
) -> Result<Vec<AdminControlledSettingRow>, String> {
    if pending.is_empty() {
        let admin_key = state.admin_key_clone();
        return load_effective_admin_rows_for_policy(
            &state.pool(),
            Some(target_profile),
            admin_key.as_ref(),
        )
        .await
        .map_err(|e| format!("Failed to reload admin policy settings: {e}"));
    }

    let _ = require_admin(state, "save_structured_settings").await?;
    let admin_key = state.admin_key_clone();

    let batch: Vec<AdminSettingUpsertInput<'_>> = pending
        .iter()
        .map(|upd| AdminSettingUpsertInput {
            key: &upd.db_key,
            value: &upd.value,
            category: upd.category.as_deref(),
            is_sensitive: upd.is_sensitive,
            locked_for_analysts: upd.locked_for_analysts,
        })
        .collect();
    upsert_admin_controlled_settings_batch_with_key(
        &state.pool(),
        Some(target_profile),
        &batch,
        actor,
        admin_key.as_ref(),
    )
    .await
    .map_err(|e| e.to_string())?;

    load_effective_admin_rows_for_policy(&state.pool(), Some(target_profile), admin_key.as_ref())
        .await
        .map_err(|e| format!("Failed to reload admin policy settings: {e}"))
}

pub(crate) fn is_postgres_pool(pool: &DbPool) -> bool {
    matches!(pool, DbPool::Postgres(_))
}
