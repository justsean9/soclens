//! Multi-target Webhook & xMatters settings persistence, sanitized listing,
//! RBAC guards, and admin-only policy-gated notification rule storage.

use crate::commands::get_bootstrap_state_inner;
use crate::commands::rbac::{
    is_caller_admin, is_secret_store_key, locked_webhook_target_ids, redacted_audit_log,
    require_admin, resolve_verified_identity, rule_referenced_webhook_target_ids,
    webhook_target_secret_requires_admin,
};
use crate::commands::settings_store_guard::{
    apply_profile_runtime_and_sync, build_locked_value_map, canonicalize_profile_map,
    effective_values_for_diff, ensure_not_system_identity, load_profile_pair_db_rows,
    map_db_config_changed, map_privileged_differs, merge_runtime_baseline, reject_locked_overrides,
    validate_profile_security_constraints, webhook_mutates_db_locked_targets,
};
use crate::commands::webhooks::{
    WebhookTargetInput, WebhookTargetSecretInput, WebhookTargetSummary,
};
use crate::state::AppState;
use soclens_connectors::webhooks::{
    validate_notification_rules_json, validate_webhook_target_slug, validate_webhook_targets_json,
    validate_webhook_url, webhook_target_auth_secret_key, webhook_target_password_secret_key,
    webhook_target_signing_secret_key, webhook_target_url_secret_key, NotificationRule,
    WebhookAuthMode, WebhookMethod, WebhookTargetKind, WebhookTargetMeta,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::redact_url_userinfo;
use soclens_core::{BootstrapState, ConnectorSettings};
use soclens_secrets::local_vault::{load_encrypted_secrets_async, save_encrypted_secrets_async};
use soclens_secrets::settings_store::save_settings_store_async;
use soclens_storage::audit_repo;
use std::collections::{HashMap, HashSet};
use zeroize::Zeroize;

struct ZeroizeWebhookTargets(Vec<WebhookTargetInput>);

impl Drop for ZeroizeWebhookTargets {
    fn drop(&mut self) {
        for t in &mut self.0 {
            t.url.zeroize();
        }
    }
}

struct ZeroizeWebhookSecretMap(Option<HashMap<String, WebhookTargetSecretInput>>);

impl Drop for ZeroizeWebhookSecretMap {
    fn drop(&mut self) {
        if let Some(ref mut map) = self.0 {
            for sec in map.values_mut() {
                if let Some(ref mut v) = sec.auth_token {
                    v.zeroize();
                }
                if let Some(ref mut v) = sec.password {
                    v.zeroize();
                }
                if let Some(ref mut v) = sec.signing_secret {
                    v.zeroize();
                }
                if let Some(ref mut v) = sec.signed_url {
                    v.zeroize();
                }
            }
        }
    }
}

struct ZeroizeVaultSecretsMap(HashMap<String, String>);

impl Drop for ZeroizeVaultSecretsMap {
    fn drop(&mut self) {
        for v in self.0.values_mut() {
            v.zeroize();
        }
    }
}

fn cf(settings: &ConnectorSettings, key: &str) -> String {
    settings
        .custom_fields
        .get(key)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn sanitize_target_url(raw: &str, auth_mode: WebhookAuthMode) -> String {
    if matches!(auth_mode, WebhookAuthMode::SignedUrl) {
        if raw.trim().is_empty() {
            String::new()
        } else {
            "[REDACTED_SIGNED_URL]".to_string()
        }
    } else {
        redact_secrets(&redact_url_userinfo(raw))
    }
}

fn resolve_secret_source(
    sources: &HashMap<String, String>,
    keys: &[String],
    has_any: bool,
) -> String {
    for k in keys {
        if let Some(src) = sources.get(k) {
            return src.clone();
        }
    }
    if has_any {
        "vault".to_string()
    } else {
        "unset".to_string()
    }
}

pub fn list_webhook_targets_inner(state: &AppState) -> Result<Vec<WebhookTargetSummary>, String> {
    let _ = resolve_verified_identity(state)?;
    let settings = state.snapshot()?.settings.clone();
    if !crate::commands::connectors::connector_not_disabled(&settings, "webhooks_enabled") {
        return Ok(Vec::new());
    }
    let secrets = state.effective_secrets_snapshot()?;
    let secret_sources = state.effective_secret_sources_snapshot()?;
    let raw_json = cf(&settings, "webhook_targets_json");
    let mut out = Vec::new();

    for meta in validate_webhook_targets_json(&raw_json).unwrap_or_default() {
        let auth_key = webhook_target_auth_secret_key(&meta.id);
        let pwd_key = webhook_target_password_secret_key(&meta.id);
        let sig_key = webhook_target_signing_secret_key(&meta.id);
        let url_key = webhook_target_url_secret_key(&meta.id);
        let has_auth_token = secrets.get(&auth_key).is_some_and(|v| !v.trim().is_empty());
        let has_password = secrets.get(&pwd_key).is_some_and(|v| !v.trim().is_empty());
        let has_signing_secret = secrets.get(&sig_key).is_some_and(|v| !v.trim().is_empty());
        let has_vault_url = secrets.get(&url_key).is_some_and(|v| !v.trim().is_empty());
        let display_url = if has_vault_url {
            "[REDACTED_SIGNED_URL]".to_string()
        } else {
            sanitize_target_url(&meta.url, meta.auth_mode)
        };
        let source_keys = vec![auth_key, pwd_key, sig_key, url_key];
        let has_any = has_auth_token || has_password || has_signing_secret || has_vault_url;
        out.push(WebhookTargetSummary {
            id: meta.id,
            name: meta.name,
            kind: meta.kind.as_str().to_string(),
            url: display_url,
            method: meta.method.as_str().to_string(),
            auth_mode: meta.auth_mode.as_str().to_string(),
            auth_header_name: meta.auth_header_name,
            username: meta.username,
            signature_header: meta.signature_header,
            custom_headers: meta.custom_headers,
            payload_template: meta.payload_template,
            default_recipients: meta.default_recipients,
            allow_private_network: meta.allow_private_network,
            allow_insecure_http: meta.allow_insecure_http,
            timeout_secs: meta.timeout_secs,
            max_retries: meta.max_retries,
            enabled: meta.enabled,
            has_auth_token,
            has_password,
            has_signing_secret,
            has_signed_url: has_vault_url,
            secret_source: resolve_secret_source(&secret_sources, &source_keys, has_any),
        });
    }
    Ok(out)
}

pub async fn save_webhook_targets_inner(
    state: &AppState,
    profile: String,
    targets: Vec<WebhookTargetInput>,
    target_secrets: Option<HashMap<String, WebhookTargetSecretInput>>,
    persist_settings_file: bool,
) -> Result<BootstrapState, String> {
    let targets = ZeroizeWebhookTargets(targets);
    let target_secrets = ZeroizeWebhookSecretMap(target_secrets);
    let target_profile = if profile.trim().is_empty() {
        "default".to_string()
    } else {
        profile.trim().to_string()
    };
    let actor = resolve_verified_identity(state)?.analyst_id;
    let (active_profile_name, active_profile_map, existing_profile) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let active_name = if store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            store.active_profile.clone()
        };
        let active_map = canonicalize_profile_map(
            &store
                .profiles
                .get(&store.active_profile)
                .cloned()
                .unwrap_or_default(),
        );
        let existing = canonicalize_profile_map(
            &store
                .profiles
                .get(&target_profile)
                .cloned()
                .unwrap_or_default(),
        );
        (active_name, active_map, existing)
    };
    let runtime_settings = state.snapshot()?.settings.clone();
    let (current_db_rows, db_rows) =
        load_profile_pair_db_rows(state, &active_profile_name, &target_profile).await?;
    let _ = state.update_snapshot(|snap| snap.db_admin_rows = current_db_rows.clone());
    let is_admin = is_caller_admin(state)?;
    let locked_policy = build_locked_value_map(&db_rows);
    let locked_db_keys: HashSet<String> = locked_policy.values.keys().cloned().collect();
    let mut protected_ids = locked_webhook_target_ids(&current_db_rows);
    protected_ids.extend(locked_webhook_target_ids(&db_rows));
    for rules_raw in [
        existing_profile
            .get("webhook_rules_json")
            .map(String::as_str),
        active_profile_map
            .get("webhook_rules_json")
            .map(String::as_str),
        runtime_settings
            .custom_fields
            .get("webhook_rules_json")
            .map(String::as_str),
    ]
    .into_iter()
    .flatten()
    {
        protected_ids.extend(rule_referenced_webhook_target_ids(rules_raw));
    }
    for row in current_db_rows.iter().chain(db_rows.iter()) {
        if row.key.trim().eq_ignore_ascii_case("webhook_rules_json") {
            protected_ids.extend(rule_referenced_webhook_target_ids(&row.value_text));
        }
    }

    let mut metas = Vec::with_capacity(targets.0.len());
    let mut secret_url_updates: HashMap<String, String> = HashMap::new();
    for t in &targets.0 {
        let id_clean =
            validate_webhook_target_slug(&t.id).map_err(|e| format!("Validation error: {e}"))?;
        let kind = WebhookTargetKind::from_str_strict(&t.kind)
            .map_err(|e| format!("Validation error: {e}"))?;
        let method = WebhookMethod::from_str_strict(&t.method)
            .map_err(|e| format!("Validation error: {e}"))?;
        let auth_mode = WebhookAuthMode::from_str_strict(&t.auth_mode)
            .map_err(|e| format!("Validation error: {e}"))?;
        if (t.allow_private_network || t.allow_insecure_http) && !is_admin {
            let msg = "Permission denied: administrator role is required to enable allow_private_network or allow_insecure_http on webhook targets.".to_string();
            if let Err(err) = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(&actor, "save_webhook_targets", &id_clean, "denied", &msg),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return Err(msg);
        }
        let raw_url = t.url.trim();
        let meta_url = if matches!(auth_mode, WebhookAuthMode::SignedUrl) {
            if !raw_url.is_empty() && raw_url != "********" && raw_url != "[REDACTED_SIGNED_URL]" {
                validate_webhook_url(raw_url, t.allow_private_network, t.allow_insecure_http)
                    .map_err(|e| format!("Validation error: {e}"))?;
                secret_url_updates.insert(
                    webhook_target_url_secret_key(&id_clean),
                    raw_url.to_string(),
                );
            }
            String::new()
        } else {
            if !raw_url.is_empty() {
                validate_webhook_url(raw_url, t.allow_private_network, t.allow_insecure_http)
                    .map_err(|e| format!("Validation error: {e}"))?;
            }
            raw_url.to_string()
        };
        metas.push(WebhookTargetMeta {
            id: id_clean,
            name: t.name.trim().to_string(),
            kind,
            url: meta_url,
            method,
            auth_mode,
            auth_header_name: t.auth_header_name.trim().to_string(),
            username: t.username.trim().to_string(),
            signature_header: t.signature_header.trim().to_string(),
            custom_headers: t.custom_headers.clone(),
            payload_template: t.payload_template.clone().filter(|s| !s.trim().is_empty()),
            default_recipients: t.default_recipients.trim().to_string(),
            allow_private_network: t.allow_private_network,
            allow_insecure_http: t.allow_insecure_http,
            timeout_secs: t.timeout_secs,
            max_retries: t.max_retries,
            enabled: t.enabled,
        });
    }

    let serialized = if metas.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&metas).map_err(|e| e.to_string())?
    };
    let validated =
        validate_webhook_targets_json(&serialized).map_err(|e| format!("Validation error: {e}"))?;
    let valid_ids: HashSet<String> = validated.iter().map(|m| m.id.clone()).collect();
    if !is_admin {
        let baseline_raw = existing_profile
            .get("webhook_targets_json")
            .map(String::as_str)
            .unwrap_or("");
        let prev_targets = validate_webhook_targets_json(baseline_raw).unwrap_or_default();
        let is_prot = |m: &WebhookTargetMeta| {
            m.allow_private_network || m.allow_insecure_http || protected_ids.contains(&m.id)
        };
        if prev_targets
            .iter()
            .any(|b| is_prot(b) && !validated.iter().any(|t| t == b))
            || validated
                .iter()
                .any(|t| is_prot(t) && !prev_targets.iter().any(|b| b == t))
        {
            let msg = "Permission denied: administrator role is required to modify or delete privileged or rule-referenced webhook targets.".to_string();
            if let Err(err) = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    &actor,
                    "save_webhook_targets",
                    "webhook_targets_json",
                    "denied",
                    &msg,
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return Err(msg);
        }
    }
    let canonical_json = if validated.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&validated).map_err(|e| e.to_string())?
    };

    let mut updates: HashMap<String, String> = HashMap::new();
    let mut clear_keys: Vec<String> = Vec::new();
    for (k, v) in secret_url_updates {
        updates.insert(k, v);
    }
    if canonical_json.is_empty() {
        clear_keys.push("webhook_targets_json".into());
    } else {
        updates.insert("webhook_targets_json".into(), canonical_json);
        if existing_profile
            .get("webhooks_enabled")
            .is_none_or(|v| v.trim().is_empty())
        {
            updates.insert("webhooks_enabled".into(), "true".into());
        }
    }

    if let Some(prev_raw) = existing_profile.get("webhook_targets_json") {
        for prev in validate_webhook_targets_json(prev_raw).unwrap_or_default() {
            if !valid_ids.contains(&prev.id) {
                clear_keys.push(webhook_target_auth_secret_key(&prev.id));
                clear_keys.push(webhook_target_password_secret_key(&prev.id));
                clear_keys.push(webhook_target_signing_secret_key(&prev.id));
                clear_keys.push(webhook_target_url_secret_key(&prev.id));
            }
        }
    }

    if let Some(ref sec_map) = target_secrets.0 {
        for (raw_id, sec_in) in sec_map {
            let id = validate_webhook_target_slug(raw_id)
                .map_err(|e| format!("Validation error: {e}"))?;
            if !valid_ids.contains(&id) {
                return Err(format!(
                    "Validation error: unknown webhook target ID '{}' in target_secrets.",
                    redact_secrets(&id)
                ));
            }
            let meta = validated.iter().find(|m| m.id == id);
            if !is_admin
                && (meta.is_some_and(|m| m.allow_private_network || m.allow_insecure_http)
                    || protected_ids.contains(&id))
            {
                let msg = "Permission denied: administrator role is required to modify secrets of privileged or rule-referenced webhook targets.".to_string();
                if let Err(err) = audit_repo::append_audit_log(
                    &state.storage.pool,
                    &redacted_audit_log(&actor, "save_webhook_targets", &id, "denied", &msg),
                )
                .await
                {
                    eprintln!("[soclens] Forensic audit write failed: {err}");
                }
                return Err(msg);
            }
            let mut apply_sec = |clear: bool, val: Option<&str>, key: String| {
                if clear {
                    clear_keys.push(key);
                } else if let Some(v) = val
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != "********" && *s != "[REDACTED_SIGNED_URL]")
                {
                    updates.insert(key, v.to_string());
                }
            };
            apply_sec(
                sec_in.clear_auth_token,
                sec_in.auth_token.as_deref(),
                webhook_target_auth_secret_key(&id),
            );
            apply_sec(
                sec_in.clear_password,
                sec_in.password.as_deref(),
                webhook_target_password_secret_key(&id),
            );
            apply_sec(
                sec_in.clear_signing_secret,
                sec_in.signing_secret.as_deref(),
                webhook_target_signing_secret_key(&id),
            );
            if sec_in.clear_signed_url {
                clear_keys.push(webhook_target_url_secret_key(&id));
            } else if let Some(u) = sec_in
                .signed_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "********" && *s != "[REDACTED_SIGNED_URL]")
            {
                if meta.is_some_and(|m| !matches!(m.auth_mode, WebhookAuthMode::SignedUrl)) {
                    return Err(format!(
                        "Validation error: signed_url secret for target '{id}' requires auth_mode 'signed_url'."
                    ));
                }
                let allow_priv = meta.is_some_and(|m| m.allow_private_network);
                let allow_http = meta.is_some_and(|m| m.allow_insecure_http);
                validate_webhook_url(u, allow_priv, allow_http)
                    .map_err(|e| format!("Validation error: {e}"))?;
                updates.insert(webhook_target_url_secret_key(&id), u.to_string());
            }
        }
    }

    if !is_admin {
        reject_locked_overrides(
            state,
            &actor,
            "save_webhook_targets",
            &updates,
            &clear_keys,
            &locked_policy,
        )
        .await?;
    }

    let (candidate, effective_cleared) =
        build_candidate_profile(&existing_profile, &locked_db_keys, &updates, &clear_keys);
    ensure_not_system_identity(state, &actor, "save_webhook_targets", &candidate).await?;
    if !is_admin && target_profile != active_profile_name {
        reject_locked_overrides(
            state,
            &actor,
            "save_webhook_targets",
            &candidate,
            &[],
            &locked_policy,
        )
        .await?;
    }
    validate_profile_security_constraints(&candidate)?;

    let before_baseline = merge_runtime_baseline(&active_profile_map, &runtime_settings);
    let before_effective = effective_values_for_diff(&before_baseline, &current_db_rows);
    let after_effective = effective_values_for_diff(&candidate, &db_rows);
    let baseline_wt = existing_profile
        .get("webhook_targets_json")
        .map(String::as_str)
        .unwrap_or("");
    let incoming_wt = candidate
        .get("webhook_targets_json")
        .map(String::as_str)
        .unwrap_or("");
    let clears_privileged_target_secret = !is_admin
        && effective_cleared.iter().any(|k| {
            webhook_target_secret_requires_admin(baseline_wt, incoming_wt, &protected_ids, k)
        });
    if clears_privileged_target_secret
        || webhook_mutates_db_locked_targets(
            &existing_profile,
            &candidate,
            &current_db_rows,
            &db_rows,
        )
        || webhook_mutates_db_locked_targets(
            &active_profile_map,
            &candidate,
            &current_db_rows,
            &db_rows,
        )
        || map_privileged_differs(&existing_profile, &candidate)
        || map_privileged_differs(&active_profile_map, &candidate)
        || map_privileged_differs(&before_effective, &after_effective)
    {
        let _ = require_admin(state, "save_webhook_targets").await?;
    }
    let db_changed = map_db_config_changed(&active_profile_map, &candidate);

    commit_profile_candidate(
        state,
        &target_profile,
        candidate,
        &db_rows,
        &effective_cleared,
        db_changed,
        target_profile != active_profile_name,
        persist_settings_file,
    )
    .await?;

    if let Err(err) = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "webhook_targets_saved",
            &target_profile,
            "ok",
            &format!(
                "Saved {} webhook target(s) ({} key updates, {} cleared)",
                validated.len(),
                updates.len(),
                effective_cleared.len()
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }

    get_bootstrap_state_inner(state).await
}

pub fn list_notification_rules_inner(state: &AppState) -> Result<Vec<NotificationRule>, String> {
    let _ = resolve_verified_identity(state)?;
    let settings = state.snapshot()?.settings.clone();
    if !crate::commands::connectors::connector_not_disabled(&settings, "webhooks_enabled") {
        return Ok(Vec::new());
    }
    let raw = cf(&settings, "webhook_rules_json");
    Ok(validate_notification_rules_json(&raw).unwrap_or_default())
}

pub async fn save_notification_rules_inner(
    state: &AppState,
    profile: String,
    rules: Vec<NotificationRule>,
    persist_settings_file: bool,
) -> Result<Vec<NotificationRule>, String> {
    let target_profile = if profile.trim().is_empty() {
        "default".to_string()
    } else {
        profile.trim().to_string()
    };
    let (active_profile_name, active_profile_map, existing_profile) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let active_name = if store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            store.active_profile.clone()
        };
        let active_map = canonicalize_profile_map(
            &store
                .profiles
                .get(&store.active_profile)
                .cloned()
                .unwrap_or_default(),
        );
        let existing = canonicalize_profile_map(
            &store
                .profiles
                .get(&target_profile)
                .cloned()
                .unwrap_or_default(),
        );
        (active_name, active_map, existing)
    };
    let (current_db_rows, db_rows) =
        load_profile_pair_db_rows(state, &active_profile_name, &target_profile).await?;
    let _ = state.update_snapshot(|snap| snap.db_admin_rows = current_db_rows.clone());
    let actor = require_admin(state, "save_notification_rules").await?;
    let raw = if rules.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&rules).map_err(|e| e.to_string())?
    };
    let validated =
        validate_notification_rules_json(&raw).map_err(|e| format!("Validation error: {e}"))?;
    let canonical = if validated.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&validated).map_err(|e| e.to_string())?
    };

    let locked_policy = build_locked_value_map(&db_rows);
    let locked_db_keys: HashSet<String> = locked_policy.values.keys().cloned().collect();
    if let Some(locked_val) = locked_policy.values.get("webhook_rules_json") {
        if locked_val.trim() != canonical.trim() {
            let msg = "Permission denied: setting `webhook_rules_json` is locked by administrator policy.".to_string();
            if let Err(err) = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    &actor,
                    "save_notification_rules",
                    "webhook_rules_json",
                    "denied",
                    &msg,
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return Err(msg);
        }
    }
    let mut updates = HashMap::new();
    let mut clear_keys = Vec::new();
    if canonical.is_empty() {
        clear_keys.push("webhook_rules_json".into());
    } else {
        updates.insert("webhook_rules_json".into(), canonical);
    }

    let (candidate, effective_cleared) =
        build_candidate_profile(&existing_profile, &locked_db_keys, &updates, &clear_keys);
    ensure_not_system_identity(state, &actor, "save_notification_rules", &candidate).await?;
    validate_profile_security_constraints(&candidate)?;
    let db_changed = map_db_config_changed(&active_profile_map, &candidate);

    commit_profile_candidate(
        state,
        &target_profile,
        candidate,
        &db_rows,
        &effective_cleared,
        db_changed,
        target_profile != active_profile_name,
        persist_settings_file,
    )
    .await?;

    if let Err(err) = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "notification_rules_saved",
            &target_profile,
            "ok",
            &format!("Saved {} notification routing rule(s)", validated.len()),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }

    Ok(validated)
}

fn build_candidate_profile(
    existing_profile: &HashMap<String, String>,
    locked_db_keys: &HashSet<String>,
    updates: &HashMap<String, String>,
    clear_keys: &[String],
) -> (HashMap<String, String>, Vec<String>) {
    let mut effective_cleared: Vec<String> = clear_keys
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty() && !locked_db_keys.contains(k))
        .collect();
    let mut candidate = existing_profile.clone();
    for k in &effective_cleared {
        candidate.remove(k);
    }
    for (k, v) in updates {
        let key = k.trim().to_ascii_lowercase();
        let trimmed = v.trim();
        if trimmed == "********" || locked_db_keys.contains(&key) {
            continue;
        }
        if trimmed.is_empty() {
            if candidate.remove(&key).is_some() {
                effective_cleared.push(key);
            }
        } else {
            candidate.insert(key, trimmed.to_string());
        }
    }
    (candidate, effective_cleared)
}

#[allow(clippy::too_many_arguments)]
async fn commit_profile_candidate(
    state: &AppState,
    target_profile: &str,
    candidate: HashMap<String, String>,
    db_rows: &[soclens_storage::admin_settings_repo::AdminControlledSettingRow],
    effective_cleared: &[String],
    db_changed: bool,
    clear_pam_first: bool,
    persist_settings_file: bool,
) -> Result<(), String> {
    let next_store = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let mut next_store = store.clone();
        next_store
            .profiles
            .insert(target_profile.to_string(), candidate.clone());
        next_store.active_profile = target_profile.to_string();
        next_store
    };
    let new_summary = if persist_settings_file {
        Some(
            save_settings_store_async(next_store.clone())
                .await
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    {
        let mut store = state.settings_store.lock().map_err(|e| e.to_string())?;
        *store = next_store;
    }
    let active_map = candidate;
    if let Some(summary) = new_summary {
        if let Ok(mut es) = state.encryption_summary.lock() {
            *es = summary;
        }
    }
    for cleared in effective_cleared {
        state.remove_pam_secret_key(cleared);
    }
    let has_cleared_secrets = effective_cleared.iter().any(|k| is_secret_store_key(k));
    let vault_path = state.workspace_dir.join("vault.enc.json");
    if has_cleared_secrets && vault_path.is_file() {
        let pass = state
            .vault_master_key_for_read_async()
            .await
            .ok_or_else(|| {
                "Vault is locked; unlock vault before clearing webhook secrets.".to_string()
            })?;
        let raw_vault = load_encrypted_secrets_async(
            vault_path.clone(),
            pass.clone(),
            "ws_default".to_string(),
        )
        .await
        .map_err(|e| redact_secrets(&format!("Failed to load vault for secret pruning: {e}")))?;
        let mut vault_map = ZeroizeVaultSecretsMap(raw_vault);
        let cleared_lc: HashSet<String> = effective_cleared
            .iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .collect();
        let before_len = vault_map.0.len();
        let mut removed_vals = Vec::new();
        vault_map.0.retain(|k, v| {
            if cleared_lc.contains(&k.trim().to_ascii_lowercase()) {
                removed_vals.push(std::mem::take(v));
                false
            } else {
                true
            }
        });
        for mut rv in removed_vals {
            rv.zeroize();
        }
        if vault_map.0.len() != before_len {
            save_encrypted_secrets_async(
                vault_path,
                pass,
                "ws_default".to_string(),
                vault_map.0.clone(),
            )
            .await
            .map_err(|e| {
                redact_secrets(&format!(
                    "Failed to prune cleared webhook secrets from vault: {e}"
                ))
            })?;
        }
    }
    apply_profile_runtime_and_sync(
        state,
        &active_map,
        db_rows,
        effective_cleared,
        db_changed,
        clear_pam_first,
    )
    .await
}
