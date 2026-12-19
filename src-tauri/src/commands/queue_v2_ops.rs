use crate::commands::connectors::{
    build_checkpoint_email_connector, build_knowbe4_connector, build_rf_connector,
    build_s1_connector, build_splunk_connector, get_or_fetch_es_closing_schema_for_instance,
    resolve_connector_http_options,
};
use crate::commands::personal_token_guard::VerifiedPersonalWritebackAuth;
pub(crate) use crate::commands::platform_notes::{
    dispatch_add_alert_note_with_auth, dispatch_fetch_alert_notes,
};
use crate::commands::queue_v2_validate::{has_destructive_confirmation, is_destructive_action};
use crate::commands::rbac::{refresh_and_is_caller_admin, resolve_verified_identity};
use crate::state::AppState;
use chrono::Utc;
use serde_json::Value;
use soclens_ai::learning::strip_speculative_recommendations;
use soclens_ai::prompt_safety::contains_prompt_injection;
use soclens_connectors::recorded_future::is_rf_playbook_alert;
use soclens_connectors::splunk::{normalize_and_dedupe_notes, EsClosingSchema};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::multi_instance::pick_integration_instance_for_alert;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertNote, AlertQueueItem, AlertSource, CustomProviderConfig, ForensicAuditLog,
    SocLearningEntry,
};
use soclens_storage::{admin_settings_repo, audit_repo, knowledge_repo, queue_repo, DbPool};
use uuid::Uuid;

pub(crate) const CUSTOM_PROVIDERS_KV_KEY: &str = "custom_alert_providers";
pub(crate) const MAX_IMPORT_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_CUSTOM_PROVIDERS: usize = 64;
pub(crate) const MAX_BULK_CLOSEOUT_ALERTS: usize = 200;

pub(crate) fn is_fallback_closed_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "closed"
            | "resolved"
            | "dismissed"
            | "no-action"
            | "mitigated"
            | "quarantined"
            | "remediated"
            | "done"
            | "4"
            | "5"
    )
}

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
        admin_settings_repo::list_admin_controlled_items(&state.pool(), Some("default"))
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
        let prof_items =
            admin_settings_repo::list_admin_controlled_items(&state.pool(), Some(&active_profile))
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
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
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
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
}

pub(crate) async fn append_closeout_comment_note(
    state: &AppState,
    updated: AlertQueueItem,
    clean_comment: &str,
    verified_auth: Option<&VerifiedPersonalWritebackAuth>,
    actor: &str,
) -> AlertQueueItem {
    if clean_comment.is_empty() {
        return updated;
    }
    let note_author = verified_auth
        .and_then(|v| v.verified_splunk_username.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(actor);
    let mut next_notes = updated.notes.clone();
    next_notes.insert(
        0,
        AlertNote {
            id: format!("closeout_note_{}", Uuid::new_v4().simple()),
            text: clean_comment.to_string(),
            title: String::new(),
            author: redact_secrets(note_author),
            created_at: Utc::now().to_rfc3339(),
            source: updated.source.as_str().to_string(),
            kind: "comment".into(),
        },
    );
    let deduped = normalize_and_dedupe_notes(next_notes);
    match queue_repo::replace_alert_notes(&state.pool(), &updated.id, &deduped).await {
        Ok(Some(with_notes)) => with_notes,
        _ => updated,
    }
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
    knowledge_repo::upsert_learning(&state.pool(), &entry)
        .await
        .map_err(|e| e.to_string())?;
    if entry.status.eq_ignore_ascii_case("approved") {
        let _ = soclens_storage::entity_repo::ingest_learning_entities(&state.pool(), &entry).await;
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
        .storage()
        .emit_sync("knowledge_updated", "knowledge", &entry.id, "default");
    Ok(true)
}

#[cfg(test)]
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
    dispatch_upstream_writeback_with_auth(
        state,
        alert,
        action_id,
        status,
        disposition,
        clean_comment,
        extra_params,
        self_owner,
        None,
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_upstream_writeback_with_auth(
    state: &AppState,
    alert: &AlertQueueItem,
    action_id: &str,
    status: &str,
    disposition: &str,
    clean_comment: &str,
    extra_params: Option<&Value>,
    self_owner: Option<&str>,
    verified_auth: Option<&VerifiedPersonalWritebackAuth>,
) -> (bool, String) {
    dispatch_upstream_writeback_with_schema_and_transport_and_auth(
        state,
        alert,
        action_id,
        status,
        disposition,
        clean_comment,
        extra_params,
        None,
        self_owner,
        None,
        verified_auth,
    )
    .await
}

#[cfg(test)]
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
    dispatch_upstream_writeback_with_schema_and_transport_and_auth(
        state,
        alert,
        action_id,
        status,
        disposition,
        clean_comment,
        extra_params,
        es_schema,
        self_owner,
        tx_override,
        None,
    )
    .await
}

pub(crate) enum WritebackOutcome {
    Proceed {
        upstream_synced: bool,
        upstream_message: String,
    },
    ClientRejected {
        message: String,
    },
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_upstream_writeback_with_schema_and_transport_and_auth(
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
    verified_auth: Option<&VerifiedPersonalWritebackAuth>,
) -> (bool, String) {
    match dispatch_upstream_writeback_outcome(
        state,
        alert,
        action_id,
        status,
        disposition,
        clean_comment,
        extra_params,
        es_schema,
        self_owner,
        tx_override,
        verified_auth,
    )
    .await
    {
        WritebackOutcome::Proceed {
            upstream_synced,
            upstream_message,
        } => (upstream_synced, upstream_message),
        WritebackOutcome::ClientRejected { message } => (false, message),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_upstream_writeback_outcome(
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
    verified_auth: Option<&VerifiedPersonalWritebackAuth>,
) -> WritebackOutcome {
    let proceed = |(upstream_synced, upstream_message): (bool, String)| WritebackOutcome::Proceed {
        upstream_synced,
        upstream_message,
    };
    let Ok(settings) = state.snapshot().map(|s| s.settings.clone()) else {
        return proceed((false, "Saved locally (settings lock unavailable).".into()));
    };
    let Ok(secrets) = state.effective_secrets_snapshot() else {
        return proceed((false, "Saved locally (secrets lock unavailable).".into()));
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
    let confirmed = has_destructive_confirmation(extra_params);
    let ext_id = alert.external_id.trim();
    match &alert.source {
        AlertSource::SplunkEs => {
            let inst =
                match pick_integration_instance_for_alert("splunk", &settings, &secrets, alert) {
                    Ok(i) => i,
                    Err(msg) => return proceed((false, format!("Saved locally ({msg})"))),
                };
            let mut conn = build_splunk_connector(&inst.settings, &inst.secrets);
            if verified_auth.is_some() {
                conn.password = None;
            }
            if conn.base_url.trim().is_empty() || !conn.has_auth() || ext_id.is_empty() {
                return proceed((false, "Saved locally (Splunk ES not configured).".into()));
            }
            let (_, inst_px) = resolve_connector_http_options(&inst.settings);
            let fetched_schema = if es_schema.is_none() {
                get_or_fetch_es_closing_schema_for_instance(
                    state,
                    &inst.instance_id,
                    &inst.settings,
                    &inst.secrets,
                )
                .await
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
                    inst.settings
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
            match conn
                .update_notable_with_http_options(
                    ext_id,
                    status,
                    disposition,
                    clean_comment,
                    owner,
                    eff_schema,
                    inst_px.as_deref(),
                )
                .await
            {
                Ok(()) => proceed((true, "Synced closeout to Splunk ES notable.".into())),
                Err(err) if err.is_client_rejection() => WritebackOutcome::ClientRejected {
                    message: format!(
                        "Splunk ES rejected transition/update (local alert unchanged): {}",
                        redact_secrets(&err.to_string())
                    ),
                },
                Err(err) => proceed(wb_err("Splunk ES", err)),
            }
        }
        AlertSource::SentinelOne => {
            let inst = match pick_integration_instance_for_alert(
                "sentinelone",
                &settings,
                &secrets,
                alert,
            ) {
                Ok(i) => i,
                Err(msg) => return proceed((false, format!("Saved locally ({msg})"))),
            };
            let conn = build_s1_connector(&inst.settings, &inst.secrets);
            if conn.base_url.trim().is_empty()
                || conn.api_token.trim().is_empty()
                || ext_id.is_empty()
            {
                return proceed((false, "Saved locally (SentinelOne not configured).".into()));
            }
            let (inst_ca, inst_px) = resolve_connector_http_options(&inst.settings);
            proceed(
                conn.resolve_threat_with_http_options(
                    ext_id,
                    disposition,
                    status,
                    clean_comment,
                    inst_ca.as_deref(),
                    inst_px.as_deref(),
                )
                .await
                .map(|r| (r.synced, r.message))
                .unwrap_or_else(|e| wb_err("SentinelOne", e)),
            )
        }
        AlertSource::RecordedFuture => {
            let inst = match pick_integration_instance_for_alert(
                "recorded_future",
                &settings,
                &secrets,
                alert,
            ) {
                Ok(i) => i,
                Err(msg) => return proceed((false, format!("Saved locally ({msg})"))),
            };
            let conn = build_rf_connector(&inst.settings, &inst.secrets);
            if conn.api_token.trim().is_empty() || ext_id.is_empty() {
                return proceed((
                    false,
                    "Saved locally (Recorded Future not configured).".into(),
                ));
            }
            let (inst_ca, inst_px) = resolve_connector_http_options(&inst.settings);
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
            proceed(
                conn.update_alert_status_with_owner_and_http_options(
                    ext_id,
                    is_playbook,
                    status,
                    clean_comment,
                    rf_owner,
                    inst_ca.as_deref(),
                    inst_px.as_deref(),
                )
                .await
                .map(|r| (r.synced, r.message))
                .unwrap_or_else(|e| wb_err("Recorded Future", e)),
            )
        }
        AlertSource::CheckpointHarmonyEmail => {
            let inst = match pick_integration_instance_for_alert(
                "checkpoint_email",
                &settings,
                &secrets,
                alert,
            ) {
                Ok(i) => i,
                Err(msg) => return proceed((false, format!("Saved locally ({msg})"))),
            };
            let conn = build_checkpoint_email_connector(&inst.settings, &inst.secrets);
            if !conn.config.has_credentials() || ext_id.is_empty() {
                return proceed((
                    false,
                    "Saved locally (Check Point Harmony Email not configured).".into(),
                ));
            }
            let eff_action = match action_id.trim().to_ascii_lowercase().as_str() {
                "quarantine" | "decline_restore_request" | "close_malicious_keep_quarantined" => {
                    action_id.trim()
                }
                "restore" if confirmed => "restore",
                "restore" => {
                    return proceed((
                        false,
                        "Saved locally (Check Point restore requires explicit confirmation)."
                            .into(),
                    ));
                }
                _ if disposition.eq_ignore_ascii_case("false_positive") => {
                    return proceed((
                        false,
                        "Saved locally (Check Point mailbox restore requires explicit confirmed 'restore' action)."
                            .into(),
                    ));
                }
                _ => "close_malicious_keep_quarantined",
            };
            proceed(
                conn.execute_event_action(ext_id, eff_action, clean_comment)
                    .await
                    .map(|r| (r.synced, r.message))
                    .unwrap_or_else(|e| wb_err("Check Point", e)),
            )
        }
        AlertSource::KnowBe4Phisher => {
            let inst =
                match pick_integration_instance_for_alert("knowbe4", &settings, &secrets, alert) {
                    Ok(i) => i,
                    Err(msg) => return proceed((false, format!("Saved locally ({msg})"))),
                };
            let conn = build_knowbe4_connector(&inst.settings, &inst.secrets);
            if !conn.config.has_phisher() || ext_id.is_empty() {
                return proceed((
                    false,
                    "Saved locally (KnowBe4 PhishER not configured).".into(),
                ));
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
            proceed(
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
                .unwrap_or_else(|e| wb_err("KnowBe4 PhishER", e)),
            )
        }
        AlertSource::Grafana => proceed(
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
            .await,
        ),
        AlertSource::Demo => proceed((false, "Saved locally (demo alert).".into())),
        _ => {
            let top25_integ = match &alert.source {
                AlertSource::ServiceNow => Some("servicenow"),
                AlertSource::XMatters => Some("xmatters"),
                AlertSource::Wazuh => Some("wazuh"),
                AlertSource::ElasticSecurity => Some("elastic_security"),
                AlertSource::OpenSearchSiem => Some("opensearch_siem"),
                AlertSource::Misp => Some("misp"),
                AlertSource::OpenCti => Some("opencti"),
                AlertSource::DfirIris => Some("dfir_iris"),
                AlertSource::JiraCloud => Some("jira_cloud"),
                AlertSource::Okta => Some("okta"),
                AlertSource::Cloudflare => Some("cloudflare"),
                AlertSource::GitHubSecurity => Some("github_security"),
                AlertSource::CrowdStrike => Some("crowdstrike"),
                AlertSource::MicrosoftDefenderXdr => Some("ms_defender_xdr"),
                AlertSource::MicrosoftSentinel => Some("ms_sentinel"),
                AlertSource::CortexXdr => Some("cortex_xdr"),
                AlertSource::Wiz => Some("wiz"),
                AlertSource::TenableVm => Some("tenable_vm"),
                AlertSource::ProofpointTap => Some("proofpoint_tap"),
                _ => None,
            };
            let (eff_settings, eff_secrets) = if let Some(integ_id) = top25_integ {
                match pick_integration_instance_for_alert(integ_id, &settings, &secrets, alert) {
                    Ok(inst) => (inst.settings, inst.secrets),
                    Err(msg) => return proceed((false, format!("Saved locally ({msg})"))),
                }
            } else {
                (settings, secrets)
            };
            if let Some(res) =
                crate::commands::closeout_top25::dispatch_top25_writeback_with_transport(
                    state,
                    &eff_settings,
                    &eff_secrets,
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
                return proceed(res);
            }
            proceed((
                false,
                format!(
                    "Saved locally ({} has no upstream writeback configured yet).",
                    alert.source_label
                ),
            ))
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
        .unwrap_or_default();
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

#[cfg(test)]
mod multi_instance_writeback_tests {
    use super::*;
    use crate::commands::test_support::TestWorkspace;
    use soclens_core::multi_instance::resolve_integration_instances;

    #[tokio::test]
    async fn t01_closeout_refuses_disabled_missing_or_ambiguous_instance_without_fallback() {
        let ws = TestWorkspace::new("writeback_t01");
        let state = ws.state().await;
        let base_url = "https://default-should-not-be-called.example.test".to_string();
        state
            .update_snapshot(|snap| {
                snap.settings.s1_base_url = base_url.clone();
                snap.settings.splunk_base_url = base_url.clone();
                snap.settings.rf_base_url = base_url.clone();
                snap.settings.custom_fields.insert(
                    "servicenow_instance_url".into(),
                    base_url.clone(),
                );
                snap.settings.custom_fields.insert(
                    "servicenow_username".into(),
                    "admin".into(),
                );
                snap.settings.custom_fields.insert(
                    "sentinelone_instances_json".into(),
                    r#"[{"id":"s1-mssp","name":"MSSP","enabled":false,"settings":{"s1_console_url":"https://s1-mssp.example.test"}}]"#.into(),
                );
                for (k, v) in [
                    ("s1_token", "tok-s1"),
                    ("splunk_token", "tok-sp"),
                    ("rf_token", "tok-rf"),
                    ("servicenow_password", "tok-snow"),
                ] {
                    snap.secrets.insert(k.into(), zeroize::Zeroizing::new(v.into()));
                }
            })
            .unwrap();

        for (src, inst_id) in [
            (AlertSource::SentinelOne, "s1-mssp"),
            (AlertSource::SplunkEs, "missing-splunk"),
            (AlertSource::RecordedFuture, "missing-rf"),
            (AlertSource::ServiceNow, "missing-snow"),
        ] {
            let alert = AlertQueueItem {
                id: format!("alert_{inst_id}"),
                source: src,
                external_id: "EXT-100".into(),
                instance_id: inst_id.into(),
                ..AlertQueueItem::default()
            };
            let (synced, msg) = dispatch_upstream_writeback(
                &state,
                &alert,
                "close_true_positive",
                "closed",
                "true_positive",
                "Closing",
                None,
                None,
            )
            .await;
            assert!(!synced, "writeback must fail closed for {inst_id}");
            assert!(
                msg.contains("refusing cross-instance writeback"),
                "unexpected message for {inst_id}: {msg}"
            );
        }

        // Ambiguous unscoped alert with no primary and 2 enabled named instances
        state
            .update_snapshot(|snap| {
                snap.settings.s1_base_url.clear();
                snap.secrets.remove("s1_token");
                snap.secrets.remove("s1_api_token");
                snap.settings.custom_fields.insert(
                    "sentinelone_instances_json".into(),
                    r#"[{"id":"prod","name":"Prod","enabled":true,"settings":{"s1_console_url":"https://s1-prod.example.test"}},{"id":"mssp","name":"MSSP","enabled":true,"settings":{"s1_console_url":"https://s1-mssp.example.test"}}]"#.into(),
                );
            })
            .unwrap();
        let unscoped_alert = AlertQueueItem {
            id: "s1_unscoped".into(),
            source: AlertSource::SentinelOne,
            external_id: "EXT-LEG".into(),
            ..AlertQueueItem::default()
        };
        let (synced, msg) = dispatch_upstream_writeback(
            &state,
            &unscoped_alert,
            "close_true_positive",
            "closed",
            "true_positive",
            "Closing",
            None,
            None,
        )
        .await;
        assert!(!synced);
        assert!(
            msg.contains("ambiguous"),
            "expected ambiguity error, got: {msg}"
        );
    }

    #[test]
    fn t02_resolved_instance_strips_other_instance_secrets() {
        let mut settings = soclens_core::ConnectorSettings {
            s1_base_url: "https://s1-primary.example.test".into(),
            ..Default::default()
        };
        settings.custom_fields.insert(
            "sentinelone_instances_json".into(),
            r#"[{"id":"mssp","name":"MSSP","enabled":true,"settings":{"s1_console_url":"https://s1-mssp.example.test"}}]"#.into(),
        );
        let mut secrets = std::collections::HashMap::new();
        secrets.insert("s1_api_token".into(), "primary-secret".into());
        secrets.insert(
            "sentinelone_instance_mssp_s1_api_token".into(),
            "mssp-secret".into(),
        );
        secrets.insert(
            "sentinelone_instance_other_s1_api_token".into(),
            "other-secret".into(),
        );
        let resolved = resolve_integration_instances("sentinelone", &settings, &secrets);
        let primary = resolved
            .iter()
            .find(|r| r.instance_id == "default")
            .unwrap();
        assert_eq!(
            primary.secrets.get("s1_api_token").unwrap(),
            "primary-secret"
        );
        assert!(!primary
            .secrets
            .values()
            .any(|v| v == "mssp-secret" || v == "other-secret"));
        let mssp = resolved.iter().find(|r| r.instance_id == "mssp").unwrap();
        assert_eq!(mssp.secrets.get("s1_api_token").unwrap(), "mssp-secret");
        assert!(!mssp
            .secrets
            .values()
            .any(|v| v == "primary-secret" || v == "other-secret"));
    }
}
