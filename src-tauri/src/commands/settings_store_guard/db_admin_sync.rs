//! Admin-authorized synchronization of locked DB-controlled settings and
//! shared-PostgreSQL integration enablement flags from `save_structured_settings`.

use crate::commands::rbac::{canonical_ai_setting_key, policy_key_aliases, require_admin};
use crate::state::AppState;
use soclens_core::integrations::{is_integration_enabled_key, parse_bool_flag};
use soclens_core::settings_specs::{
    is_allow_insecure_certs_key, is_secret_setting_key, setting_category_for_key,
};
use soclens_storage::admin_settings_repo::{
    delete_admin_controlled_setting, load_effective_admin_rows_for_policy,
    upsert_admin_controlled_settings_batch_with_key, AdminControlledSettingRow,
    AdminSettingUpsertInput, FORBIDDEN_DB_CONTROLLED_KEYS,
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
        } else if key == "ai_task_routing_json" {
            "ai_task_routing"
        } else {
            canonical_ai_setting_key(key).unwrap_or(key.as_str())
        };
        let is_allow_insecure = is_allow_insecure_certs_key(canonical_key);
        let is_enabled_flag = is_integration_enabled_key(canonical_key);
        let is_ai_setting = setting_category_for_key(canonical_key) == "ai";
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
            && !(is_ai_setting && is_postgres)
        {
            continue;
        }

        if let Some(row) = matched_row {
            let row_key_lc = row.key.trim().to_ascii_lowercase();
            let row_sensitive = row.is_sensitive
                || is_secret_setting_key(&row.key)
                || is_secret_setting_key(canonical_key);
            if row_key_lc == canonical_key
                && !row_sensitive
                && row.value_text.trim() == canonical_val
            {
                continue;
            }
            let db_key = if is_ai_setting {
                canonical_key.to_string()
            } else {
                row_key_lc
            };
            if pending.iter().any(|p| p.db_key == db_key) {
                continue;
            }
            let category =
                (!row.category.trim().is_empty()).then(|| row.category.trim().to_string());
            pending.push(PendingDbAdminUpdate {
                db_key,
                value: canonical_val,
                category,
                is_sensitive: Some(row_sensitive),
                locked_for_analysts: Some(row.locked_for_analysts),
            });
        } else {
            if pending.iter().any(|p| p.db_key == canonical_key) {
                continue;
            }
            let key_sensitive = is_secret_setting_key(canonical_key);
            let category = if is_allow_insecure {
                Some("network".to_string())
            } else {
                Some(setting_category_for_key(canonical_key).to_string())
            };
            pending.push(PendingDbAdminUpdate {
                db_key: canonical_key.to_string(),
                value: canonical_val,
                category,
                is_sensitive: Some(key_sensitive),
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

/// Collect DB-controlled AI setting keys to delete when an authorized administrator explicitly
/// clears them (or clears a non-secret AI setting, or migrates a compat AI alias to canonical)
/// in PostgreSQL mode.
pub(crate) fn collect_admin_db_deletes(
    is_admin: bool,
    is_postgres: bool,
    canon_updates: &HashMap<String, String>,
    canon_clear: &[String],
    db_rows: &[AdminControlledSettingRow],
) -> Vec<String> {
    if !is_admin || !is_postgres {
        return Vec::new();
    }
    fn canon_ai(k: &str) -> &str {
        if k == "ai_task_routing_json" {
            "ai_task_routing"
        } else {
            canonical_ai_setting_key(k).unwrap_or(k)
        }
    }
    let mut deletes: Vec<String> = Vec::new();
    let mut push_matching_rows = |ckey: &str, only_alias: bool| {
        for row in db_rows {
            let rkey = row.key.trim().to_ascii_lowercase();
            let matches = rkey == ckey
                || policy_key_aliases(ckey)
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(&rkey));
            if matches && (!only_alias || rkey != ckey) && !deletes.contains(&rkey) {
                deletes.push(rkey);
            }
        }
    };
    for key in canon_clear {
        let ckey = canon_ai(key.as_str());
        if setting_category_for_key(ckey) == "ai" {
            push_matching_rows(ckey, false);
        }
    }
    for (key, val) in canon_updates {
        let trimmed = val.trim();
        let ckey = canon_ai(key.as_str());
        if setting_category_for_key(ckey) != "ai" {
            continue;
        }
        if trimmed.is_empty() && !is_secret_setting_key(ckey) {
            push_matching_rows(ckey, false);
        } else if !trimmed.is_empty() && trimmed != "********" {
            push_matching_rows(ckey, true);
        }
    }
    deletes.sort();
    deletes
}

/// Persist admin-authorized updates and deletes into `admin_controlled_settings` and reload effective rows.
pub(crate) async fn apply_admin_db_sync(
    state: &AppState,
    target_profile: &str,
    actor: &str,
    pending: &[PendingDbAdminUpdate],
    pending_deletes: &[String],
) -> Result<Vec<AdminControlledSettingRow>, String> {
    if pending.is_empty() && pending_deletes.is_empty() {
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

    if !pending.is_empty() {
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
    }

    for del_key in pending_deletes {
        delete_admin_controlled_setting(&state.pool(), Some(target_profile), del_key)
            .await
            .map_err(|e| e.to_string())?;
    }

    load_effective_admin_rows_for_policy(&state.pool(), Some(target_profile), admin_key.as_ref())
        .await
        .map_err(|e| format!("Failed to reload admin policy settings: {e}"))
}

pub(crate) fn is_postgres_pool(pool: &DbPool) -> bool {
    matches!(pool, DbPool::Postgres(_))
}
