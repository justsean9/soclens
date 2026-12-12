use crate::commands::connectors::{
    build_checkpoint_email_connector, build_knowbe4_connector, build_rf_connector,
    build_s1_connector, build_splunk_connector, connector_not_disabled,
    get_or_fetch_es_closing_schema, is_connector_enabled, resolve_connector_http_options,
};
use crate::commands::queue_v2_validate::{has_destructive_confirmation, is_destructive_action};
use crate::commands::rbac::{refresh_and_is_caller_admin, resolve_verified_identity};
use crate::state::AppState;
use chrono::Utc;
use serde_json::Value;
use soclens_ai::learning::strip_speculative_recommendations;
use soclens_ai::prompt_safety::contains_prompt_injection;
use soclens_connectors::recorded_future::is_rf_playbook_alert;
use soclens_connectors::splunk::EsClosingSchema;
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertNote, AlertQueueItem, AlertSource, CustomProviderConfig, ForensicAuditLog,
    SocLearningEntry,
};
use soclens_storage::{admin_settings_repo, audit_repo, knowledge_repo, DbPool};
use uuid::Uuid;

pub(crate) const CUSTOM_PROVIDERS_KV_KEY: &str = "custom_alert_providers";
pub(crate) const MAX_IMPORT_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_CUSTOM_PROVIDERS: usize = 64;
pub(crate) const MAX_BULK_CLOSEOUT_ALERTS: usize = 200;

pub(crate) fn resolve_actor(state: &AppState) -> Result<String, String> {
    let actor = resolve_verified_identity(state)?
        .analyst_id
        .trim()
        .to_string();
    if actor.is_empty() {
        return Err("Permission denied: analyst identity could not be resolved.".into());
    }
    Ok(actor)
}

pub(crate) async fn ensure_custom_providers_unlocked(state: &AppState) -> Result<(), String> {
    let active_profile = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        if store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            store.active_profile.clone()
        }
    };
    let mut locked_by_key = std::collections::HashMap::new();
    let default_items =
        admin_settings_repo::list_admin_controlled_items(&state.storage.pool, Some("default"))
            .await
            .map_err(|e| {
                format!(
                    "Permission denied: unable to verify administrator lock policy: {}",
                    redact_secrets(&e.to_string())
                )
            })?;
    for item in default_items {
        locked_by_key.insert(
            item.key.trim().to_ascii_lowercase(),
            item.locked_for_analysts,
        );
    }
    if active_profile != "default" {
        let prof_items = admin_settings_repo::list_admin_controlled_items(
            &state.storage.pool,
            Some(&active_profile),
        )
        .await
        .map_err(|e| {
            format!(
                "Permission denied: unable to verify administrator lock policy: {}",
                redact_secrets(&e.to_string())
            )
        })?;
        for item in prof_items {
            locked_by_key.insert(
                item.key.trim().to_ascii_lowercase(),
                item.locked_for_analysts,
            );
        }
    }
    if locked_by_key
        .get(CUSTOM_PROVIDERS_KV_KEY)
        .copied()
        .unwrap_or(false)
    {
        return Err(
            "Permission denied: custom alert providers are locked by administrator policy.".into(),
        );
    }
    Ok(())
}

pub(crate) async fn append_audit(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    status: &str,
    detail: &str,
) {
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &ForensicAuditLog {
            id: format!("aud_{}", Uuid::new_v4().simple()),
            actor: redact_secrets(actor),
            action: action.to_string(),
            target: redact_secrets(target),
            status: status.to_string(),
            detail: redact_secrets(detail),
            created_at: Utc::now(),
        },
    )
    .await;
}

pub(crate) async fn load_custom_providers(pool: &DbPool) -> Vec<CustomProviderConfig> {
    let Ok(Some(raw)) = audit_repo::get_kv_setting(pool, CUSTOM_PROVIDERS_KV_KEY).await else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<CustomProviderConfig>>(&raw).unwrap_or_default()
}

pub(crate) async fn save_custom_providers(
    pool: &DbPool,
    items: &[CustomProviderConfig],
) -> Result<(), String> {
    let json = serde_json::to_string(items).map_err(|e| e.to_string())?;
    audit_repo::set_kv_setting(pool, CUSTOM_PROVIDERS_KV_KEY, &json)
        .await
        .map_err(|e| e.to_string())
}

pub(crate) async fn maybe_record_closeout_learning(
    state: &AppState,
    alert: &AlertQueueItem,
    eff_disp: &str,
    clean_comment: &str,
) -> Result<bool, String> {
    let actor = resolve_actor(state)?;
    let factual = redact_secrets(&strip_speculative_recommendations(clean_comment));
    if factual.is_empty() {
        return Ok(false);
    }
    if contains_prompt_injection(&alert.title)
        || contains_prompt_injection(clean_comment)
        || contains_prompt_injection(&factual)
    {
        append_audit(
            state,
            &actor,
            "knowledge_poisoning_blocked",
            &alert.id,
            "blocked",
            "Blocked prompt-injection pattern in alert closeout learning",
        )
        .await;
        return Ok(false);
    }

    let _is_admin = refresh_and_is_caller_admin(state).await?;
    let entry_status = "pending".to_string();

    let tid = alert.tenant_id.trim();
    let is_global = tid.is_empty() || tid.eq_ignore_ascii_case("global");
    let eff_tenant = if is_global {
        "global".to_string()
    } else {
        tid.to_string()
    };
    let eff_cat = if eff_disp.contains("false_positive") || eff_disp == "clean" {
        "fp_baseline".to_string()
    } else {
        "closeout_lesson".to_string()
    };
    let eff_title: String = redact_secrets(&format!(
        "{}: {}",
        alert.source.default_display_label(),
        alert.title.trim()
    ))
    .chars()
    .take(72)
    .collect();
    let eff_lesson: String = factual.chars().take(500).collect();
    let fp = soclens_core::entity_map::compute_learning_fingerprint(
        &eff_tenant,
        &eff_cat,
        &eff_title,
        &eff_lesson,
    );
    let preds = soclens_core::entity_map::extract_predicates_from_text(&format!(
        "{eff_title} {eff_lesson}"
    ));
    let now = Utc::now();
    let mut entry = SocLearningEntry {
        id: format!("lrn_{}", Uuid::new_v4().simple()),
        tenant_id: eff_tenant,
        tenant_field: if is_global {
            String::new()
        } else {
            "tenant".into()
        },
        tenant_scope: if is_global {
            "global".into()
        } else {
            "tenant".into()
        },
        category: eff_cat,
        title: eff_title,
        lesson: eff_lesson,
        status: entry_status.clone(),
        source: "queue_closeout".into(),
        tags: vec![alert.source.as_str().to_string(), eff_disp.to_string()],
        created_at: now,
        updated_at: Some(now),
        fingerprint: fp,
        predicates: preds,
        ..SocLearningEntry::default()
    };
    entry.linked_entities =
        soclens_core::entity_map::extract_entities_from_knowledge(&entry).summary_names;
    knowledge_repo::upsert_learning(&state.storage.pool, &entry)
        .await
        .map_err(|e| e.to_string())?;
    if entry.status.eq_ignore_ascii_case("approved") {
        let _ = soclens_storage::entity_repo::ingest_learning_entities(&state.storage.pool, &entry)
            .await;
    }
    append_audit(
        state,
        &actor,
        "closeout_learning_recorded",
        &entry.id,
        &entry_status,
        &format!(
            "Recorded closeout learning for tenant `{}` (status={entry_status})",
            entry.tenant_id
        ),
    )
    .await;
    state
        .storage
        .emit_sync("knowledge_updated", "knowledge", &entry.id, "default");
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_upstream_writeback(
    state: &AppState,
    alert: &AlertQueueItem,
    action_id: &str,
    status: &str,
    disposition: &str,
    clean_comment: &str,
    extra_params: Option<&Value>,
    self_owner: Option<&str>,
) -> (bool, String) {
    dispatch_upstream_writeback_with_schema(
        state,
        alert,
        action_id,
        status,
        disposition,
        clean_comment,
        extra_params,
        None,
        self_owner,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_upstream_writeback_with_schema(
    state: &AppState,
    alert: &AlertQueueItem,
    action_id: &str,
    status: &str,
    disposition: &str,
    clean_comment: &str,
    extra_params: Option<&Value>,
    es_schema: Option<&EsClosingSchema>,
    self_owner: Option<&str>,
) -> (bool, String) {
    dispatch_upstream_writeback_with_schema_and_transport(
        state,
        alert,
        action_id,
        status,
        disposition,
        clean_comment,
        extra_params,
        es_schema,
        self_owner,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_upstream_writeback_with_schema_and_transport(
    state: &AppState,
    alert: &AlertQueueItem,
    action_id: &str,
    status: &str,
    disposition: &str,
    clean_comment: &str,
    extra_params: Option<&Value>,
    es_schema: Option<&EsClosingSchema>,
    self_owner: Option<&str>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> (bool, String) {
    let Ok(settings) = state.settings.lock().map(|g| g.clone()) else {
        return (false, "Saved locally (settings lock unavailable).".into());
    };
    let Ok(secrets) = state.effective_secrets_snapshot() else {
        return (false, "Saved locally (secrets lock unavailable).".into());
    };
    let wb_err = |lbl: &str, e: soclens_connectors::ConnectorError| {
        (
            false,
            format!(
                "Saved locally; {lbl} writeback failed: {}",
                redact_secrets(&e.to_string())
            ),
        )
    };
    let (ca_bundle, https_proxy) = resolve_connector_http_options(&settings);
    let confirmed = has_destructive_confirmation(extra_params);
    let ext_id = alert.external_id.trim();
    match &alert.source {
        AlertSource::SplunkEs => {
            if !is_connector_enabled("splunk", &settings, &secrets) {
                return (
                    false,
                    "Saved locally (Splunk integration is disabled).".into(),
                );
            }
            let conn = build_splunk_connector(&settings, &secrets);
            if conn.base_url.trim().is_empty() || !conn.has_auth() || ext_id.is_empty() {
                return (false, "Saved locally (Splunk ES not configured).".into());
            }
            let fetched_schema = if es_schema.is_none() {
                get_or_fetch_es_closing_schema(state, &settings, &secrets).await
            } else {
                None
            };
            let eff_schema = es_schema.or(fetched_schema.as_ref());
            let owner = extra_params
                .and_then(|v| v.get("owner"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unassigned"))
                .or_else(|| {
                    self_owner
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unassigned"))
                })
                .or_else(|| {
                    settings
                        .custom_fields
                        .get("splunk_es_user")
                        .map(String::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unassigned"))
                })
                .or_else(|| {
                    conn.username
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unassigned"))
                });
            conn.update_notable_with_http_options(
                ext_id,
                status,
                disposition,
                clean_comment,
                owner,
                eff_schema,
                https_proxy.as_deref(),
            )
            .await
            .map(|()| (true, "Synced closeout to Splunk ES notable.".into()))
            .unwrap_or_else(|e| wb_err("Splunk ES", e))
        }
        AlertSource::SentinelOne => {
            if !is_connector_enabled("sentinelone", &settings, &secrets) {
                return (
                    false,
                    "Saved locally (SentinelOne integration is disabled).".into(),
                );
            }
            let conn = build_s1_connector(&settings, &secrets);
            if conn.base_url.trim().is_empty()
                || conn.api_token.trim().is_empty()
                || ext_id.is_empty()
            {
                return (false, "Saved locally (SentinelOne not configured).".into());
            }
            conn.resolve_threat_with_http_options(
                ext_id,
                disposition,
                status,
                clean_comment,
                ca_bundle.as_deref(),
                https_proxy.as_deref(),
            )
            .await
            .map(|r| (r.synced, r.message))
            .unwrap_or_else(|e| wb_err("SentinelOne", e))
        }
        AlertSource::RecordedFuture => {
            if !is_connector_enabled("recorded_future", &settings, &secrets) {
                return (
                    false,
                    "Saved locally (Recorded Future integration is disabled).".into(),
                );
            }
            let conn = build_rf_connector(&settings, &secrets);
            if conn.api_token.trim().is_empty() || ext_id.is_empty() {
                return (
                    false,
                    "Saved locally (Recorded Future not configured).".into(),
                );
            }
            let is_playbook = is_rf_playbook_alert(&alert.id, ext_id, &alert.raw_json);
            let rf_owner = extra_params
                .and_then(|v| v.get("owner"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unassigned"))
                .or_else(|| {
                    self_owner
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unassigned"))
                });
            conn.update_alert_status_with_owner_and_http_options(
                ext_id,
                is_playbook,
                status,
                clean_comment,
                rf_owner,
                ca_bundle.as_deref(),
                https_proxy.as_deref(),
            )
            .await
            .map(|r| (r.synced, r.message))
            .unwrap_or_else(|e| wb_err("Recorded Future", e))
        }
        AlertSource::CheckpointHarmonyEmail => {
            let conn = build_checkpoint_email_connector(&settings, &secrets);
            if !conn.config.has_credentials()
                || !connector_not_disabled(&settings, "checkpoint_email_enabled")
                || ext_id.is_empty()
            {
                return (
                    false,
                    "Saved locally (Check Point Harmony Email not configured).".into(),
                );
            }
            let eff_action = match action_id.trim().to_ascii_lowercase().as_str() {
                "quarantine" | "decline_restore_request" | "close_malicious_keep_quarantined" => {
                    action_id.trim()
                }
                "restore" if confirmed => "restore",
                "restore" => {
                    return (
                        false,
                        "Saved locally (Check Point restore requires explicit confirmation)."
                            .into(),
                    );
                }
                _ if disposition.eq_ignore_ascii_case("false_positive") => {
                    return (
                        false,
                        "Saved locally (Check Point mailbox restore requires explicit confirmed 'restore' action)."
                            .into(),
                    );
                }
                _ => "close_malicious_keep_quarantined",
            };
            conn.execute_event_action(ext_id, eff_action, clean_comment)
                .await
                .map(|r| (r.synced, r.message))
                .unwrap_or_else(|e| wb_err("Check Point", e))
        }
        AlertSource::KnowBe4Phisher => {
            let conn = build_knowbe4_connector(&settings, &secrets);
            if !conn.config.has_phisher()
                || !connector_not_disabled(&settings, "knowbe4_enabled")
                || ext_id.is_empty()
            {
                return (
                    false,
                    "Saved locally (KnowBe4 PhishER not configured).".into(),
                );
            }
            let run_phishrip = confirmed
                && (action_id.eq_ignore_ascii_case("close_threat_phishrip")
                    || extra_params
                        .and_then(|v| v.get("run_phishrip"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false));
            let phishrip_id = extra_params
                .and_then(|v| v.get("phishrip_action_id"))
                .and_then(Value::as_str);
            conn.closeout_phisher_message(
                ext_id,
                disposition,
                status,
                clean_comment,
                run_phishrip,
                phishrip_id,
            )
            .await
            .map(|r| (r.synced, r.message))
            .unwrap_or_else(|e| wb_err("KnowBe4 PhishER", e))
        }
        AlertSource::Grafana => {
            crate::commands::grafana::dispatch_grafana_writeback(
                state,
                &settings,
                &secrets,
                alert,
                action_id,
                status,
                disposition,
                clean_comment,
                extra_params,
            )
            .await
        }
        AlertSource::Demo => (false, "Saved locally (demo alert).".into()),
        _ => {
            if let Some(res) =
                crate::commands::closeout_top25::dispatch_top25_writeback_with_transport(
                    state,
                    &settings,
                    &secrets,
                    alert,
                    action_id,
                    status,
                    disposition,
                    clean_comment,
                    extra_params,
                    tx_override,
                )
                .await
            {
                return res;
            }
            (
                false,
                format!(
                    "Saved locally ({} has no upstream writeback configured yet).",
                    alert.source_label
                ),
            )
        }
    }
}

pub(crate) fn resolve_bulk_item_fields(
    alert: &AlertQueueItem,
    status: Option<&str>,
    disposition: Option<&str>,
    comment: Option<&str>,
    use_ai: bool,
) -> (String, String, String, String) {
    let pick = |opt: Option<&str>| {
        opt.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let ai = alert.ai_triage.as_ref();
    let eff_action = use_ai
        .then(|| ai.and_then(|t| t.recommended_action_id.clone()))
        .flatten()
        .filter(|s| !s.trim().is_empty() && !is_destructive_action(s, None))
        .unwrap_or_else(|| "bulk_closeout".into());
    let eff_status = pick(status)
        .or_else(|| {
            use_ai
                .then(|| ai.map(|t| t.recommended_status.trim().to_string()))
                .flatten()
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "closed".into());
    let eff_disp = pick(disposition)
        .or_else(|| {
            use_ai
                .then(|| ai.map(|t| t.recommended_disposition.trim().to_string()))
                .flatten()
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "undetermined".into());
    let eff_note = if use_ai {
        ai.map(|t| t.draft_closeout_note.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| pick(comment))
            .unwrap_or_default()
    } else {
        pick(comment).unwrap_or_default()
    };
    (eff_action, eff_status, eff_disp, eff_note)
}

pub(crate) async fn dispatch_fetch_alert_notes(
    state: &AppState,
    alert: &AlertQueueItem,
) -> Option<Vec<AlertNote>> {
    let settings = state.settings.lock().ok()?.clone();
    let secrets = state.effective_secrets_snapshot().ok()?;
    let (ca_bundle, https_proxy) = resolve_connector_http_options(&settings);
    let ext_id = alert.external_id.trim();
    if ext_id.is_empty() {
        return None;
    }
    match &alert.source {
        AlertSource::SplunkEs => {
            if !is_connector_enabled("splunk", &settings, &secrets) {
                return None;
            }
            let conn = build_splunk_connector(&settings, &secrets);
            if conn.base_url.trim().is_empty() || !conn.has_auth() {
                return None;
            }
            conn.list_notes_for_notable_with_http_options(
                ext_id,
                ca_bundle.as_deref(),
                https_proxy.as_deref(),
            )
            .await
            .ok()
        }
        AlertSource::SentinelOne => {
            if !is_connector_enabled("sentinelone", &settings, &secrets) {
                return None;
            }
            let conn = build_s1_connector(&settings, &secrets);
            if conn.base_url.trim().is_empty() || conn.api_token.trim().is_empty() {
                return None;
            }
            conn.list_threat_notes_with_http_options(
                ext_id,
                ca_bundle.as_deref(),
                https_proxy.as_deref(),
            )
            .await
            .ok()
        }
        AlertSource::RecordedFuture => {
            if !is_connector_enabled("recorded_future", &settings, &secrets) {
                return None;
            }
            let conn = build_rf_connector(&settings, &secrets);
            if conn.api_token.trim().is_empty() {
                return None;
            }
            let is_pb = is_rf_playbook_alert(&alert.id, ext_id, &alert.raw_json);
            conn.fetch_alert_notes_with_http_options(
                ext_id,
                is_pb,
                ca_bundle.as_deref(),
                https_proxy.as_deref(),
            )
            .await
            .ok()
        }
        _ => None,
    }
}

pub(crate) async fn dispatch_add_alert_note(
    state: &AppState,
    alert: &AlertQueueItem,
    actor: &str,
    clean_note: &str,
) -> (bool, String, AlertNote) {
    let make_local = |source: &str, kind: &str| AlertNote {
        id: format!("local_note_{}", Uuid::new_v4().simple()),
        text: clean_note.to_string(),
        title: String::new(),
        author: redact_secrets(actor),
        created_at: Utc::now().to_rfc3339(),
        source: source.to_string(),
        kind: kind.to_string(),
    };
    let Ok(settings) = state.settings.lock().map(|g| g.clone()) else {
        return (
            false,
            "Saved note locally (settings lock unavailable).".into(),
            make_local(alert.source.as_str(), "note"),
        );
    };
    let Ok(secrets) = state.effective_secrets_snapshot() else {
        return (
            false,
            "Saved note locally (secrets lock unavailable).".into(),
            make_local(alert.source.as_str(), "note"),
        );
    };
    let (ca_bundle, https_proxy) = resolve_connector_http_options(&settings);
    let ext_id = alert.external_id.trim();
    match &alert.source {
        AlertSource::SplunkEs => {
            if !is_connector_enabled("splunk", &settings, &secrets) {
                return (
                    false,
                    "Saved note locally (Splunk integration is disabled).".into(),
                    make_local("splunk_es", "comment"),
                );
            }
            let conn = build_splunk_connector(&settings, &secrets);
            if conn.base_url.trim().is_empty() || !conn.has_auth() || ext_id.is_empty() {
                return (
                    false,
                    "Saved note locally (Splunk ES not configured).".into(),
                    make_local("splunk_es", "comment"),
                );
            }
            match conn
                .add_note_only_with_http_options(
                    ext_id,
                    clean_note,
                    None,
                    ca_bundle.as_deref(),
                    https_proxy.as_deref(),
                )
                .await
            {
                Ok(mut created) => {
                    if created.author.trim().is_empty() {
                        created.author = redact_secrets(actor);
                    }
                    (true, "Synced note to Splunk ES.".into(), created)
                }
                Err(e) => (
                    false,
                    format!(
                        "Saved note locally; Splunk ES note sync failed: {}",
                        redact_secrets(&e.to_string())
                    ),
                    make_local("splunk_es", "comment"),
                ),
            }
        }
        AlertSource::SentinelOne => {
            if !is_connector_enabled("sentinelone", &settings, &secrets) {
                return (
                    false,
                    "Saved note locally (SentinelOne integration is disabled).".into(),
                    make_local("sentinel_one", "note"),
                );
            }
            let conn = build_s1_connector(&settings, &secrets);
            if conn.base_url.trim().is_empty()
                || conn.api_token.trim().is_empty()
                || ext_id.is_empty()
            {
                return (
                    false,
                    "Saved note locally (SentinelOne not configured).".into(),
                    make_local("sentinel_one", "note"),
                );
            }
            match conn
                .add_threat_note_with_http_options(
                    ext_id,
                    clean_note,
                    ca_bundle.as_deref(),
                    https_proxy.as_deref(),
                )
                .await
            {
                Ok(mut created) => {
                    if created.author.trim().is_empty() {
                        created.author = redact_secrets(actor);
                    }
                    (true, "Synced note to SentinelOne.".into(), created)
                }
                Err(e) => (
                    false,
                    format!(
                        "Saved note locally; SentinelOne note sync failed: {}",
                        redact_secrets(&e.to_string())
                    ),
                    make_local("sentinel_one", "note"),
                ),
            }
        }
        AlertSource::RecordedFuture => {
            if !is_connector_enabled("recorded_future", &settings, &secrets) {
                return (
                    false,
                    "Saved note locally (Recorded Future integration is disabled).".into(),
                    make_local("recorded_future", "review_note"),
                );
            }
            let conn = build_rf_connector(&settings, &secrets);
            if conn.api_token.trim().is_empty() || ext_id.is_empty() {
                return (
                    false,
                    "Saved note locally (Recorded Future not configured).".into(),
                    make_local("recorded_future", "review_note"),
                );
            }
            let is_pb = is_rf_playbook_alert(&alert.id, ext_id, &alert.raw_json);
            let prior_note = alert
                .raw_json
                .pointer("/review/note")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .or_else(|| alert.notes.first().map(|n| n.text.as_str()));
            match conn
                .add_note_only_with_http_options(
                    ext_id,
                    is_pb,
                    clean_note,
                    prior_note,
                    actor,
                    ca_bundle.as_deref(),
                    https_proxy.as_deref(),
                )
                .await
            {
                Ok(mut created) => {
                    if created.author.trim().is_empty() {
                        created.author = redact_secrets(actor);
                    }
                    (true, "Synced note to Recorded Future.".into(), created)
                }
                Err(e) => (
                    false,
                    format!(
                        "Saved note locally; Recorded Future note sync failed: {}",
                        redact_secrets(&e.to_string())
                    ),
                    make_local("recorded_future", "review_note"),
                ),
            }
        }
        _ => (
            false,
            format!("Saved note locally ({}).", alert.source_label),
            make_local(alert.source.as_str(), "note"),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn close_queue_item_internal(
    state: &AppState,
    alert_id: String,
    action_id: Option<String>,
    status: Option<String>,
    disposition: Option<String>,
    comment: String,
    confirmed_source: bool,
) -> Result<soclens_core::CloseoutActionResult, String> {
    let eff_action = action_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("close_true_positive")
        .to_string();
    let eff_status = status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("closed")
        .to_string();
    let eff_disp = disposition
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("true_positive")
        .to_string();
    let extra_params = confirmed_source
        .then(|| serde_json::json!({ "confirmed": true, "confirm_destructive": true }));
    crate::commands::queue_v2::execute_provider_action_inner(
        state,
        alert_id,
        eff_action,
        eff_status,
        eff_disp,
        comment,
        Some(false),
        extra_params,
    )
    .await
}
