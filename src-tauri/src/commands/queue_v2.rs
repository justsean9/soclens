use crate::commands::connectors_extra::configured_builtin_provider_ids;
use crate::commands::es_workflow::{
    append_closeout_comment_note, apply_es_schema_to_provider_descriptor,
    prepare_and_validate_alert_transition, resolve_es_closing_schema_for_instance,
};
use crate::commands::personal_token_guard::enforce_personal_note_token;
use crate::commands::queue_v2_ops::{
    append_audit, dispatch_add_alert_note_with_auth, dispatch_fetch_alert_notes,
    dispatch_upstream_writeback_outcome, ensure_custom_providers_unlocked,
    maybe_record_closeout_learning, resolve_bulk_item_fields, save_custom_providers,
    WritebackOutcome, MAX_BULK_CLOSEOUT_ALERTS, MAX_CUSTOM_PROVIDERS, MAX_IMPORT_PAYLOAD_BYTES,
};
pub(crate) use crate::commands::queue_v2_ops::{load_custom_providers, resolve_actor};
use crate::commands::queue_v2_validate::{
    has_destructive_confirmation, is_destructive_action, validate_alert_note_text,
    validate_custom_provider_config,
};
pub(crate) use crate::commands::queue_v2_validate::{
    resolve_custom_provider_secret, validate_custom_auth_header, validate_custom_poll_url,
};
use crate::commands::rbac::{redacted_audit_log, require_admin};
use crate::commands::splunk_owner::{resolve_closeout_self_owner, validate_owner_value};
use crate::state::AppState;
use serde_json::Value;
use soclens_ai::triage::{
    refine_closeout_note_with_cancel as ai_refine_closeout_note_with_cancel,
    run_alert_triage_with_cancel as ai_run_alert_triage_with_cancel, TriageLlmConfig,
};
use soclens_connectors::generic_ingest::import_alert_payload as ingest_alert_payload;
use soclens_connectors::provider::{descriptor_from_custom_config, list_all_provider_descriptors};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, CloseoutActionResult, CustomProviderConfig, ProviderDescriptor,
};
use soclens_storage::{audit_repo, knowledge_repo, queue_repo};
use std::collections::HashSet;
use tauri::State;
use uuid::Uuid;

fn triage_context(
    state: &AppState,
) -> Result<(TriageLlmConfig, soclens_core::AIPolicyConfig), String> {
    let settings = state.snapshot()?.settings.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let policy = state.snapshot()?.policy.clone();
    Ok((TriageLlmConfig { settings, secrets }, policy))
}

struct QueueAiRunGuard<'a> {
    ks: &'a soclens_ai::orchestrator::KillSwitchController,
    run_id: String,
}

impl Drop for QueueAiRunGuard<'_> {
    fn drop(&mut self) {
        self.ks.unregister_run(&self.run_id);
    }
}

fn register_queue_ai_run<'a>(
    state: &'a AppState,
    start_epoch: u64,
    actor: &str,
    scope_id: &str,
    sub_id: &str,
) -> Result<(tokio_util::sync::CancellationToken, QueueAiRunGuard<'a>), String> {
    let run_id = format!("triage_{}", Uuid::new_v4().simple());
    let tok = state
        .kill_switch
        .try_register_run(soclens_ai::orchestrator::ActiveRunInfo {
            run_id: run_id.clone(),
            scope_type: "queue".to_string(),
            scope_id: scope_id.to_string(),
            sub_id: sub_id.to_string(),
            analyst: actor.to_string(),
        })
        .map_err(|e| e.to_string())?;
    let guard = QueueAiRunGuard {
        ks: &state.kill_switch,
        run_id,
    };
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    Ok((tok, guard))
}

pub async fn list_alert_providers_inner(
    state: &AppState,
) -> Result<Vec<ProviderDescriptor>, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let settings = state.snapshot()?.settings.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let configured = configured_builtin_provider_ids(&settings, &secrets);
    let custom = load_custom_providers(&state.pool()).await;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let mut providers = list_all_provider_descriptors(&configured, &custom);
    if configured.contains("splunk_es") {
        let schema_res = resolve_es_closing_schema_for_instance(
            state,
            soclens_core::multi_instance::DEFAULT_INSTANCE_ID,
            &settings,
            &secrets,
            Some(start_epoch),
        )
        .await;
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
        if let Ok(Some(schema)) = schema_res {
            if let Some(sp) = providers.iter_mut().find(|p| p.id == "splunk_es") {
                apply_es_schema_to_provider_descriptor(sp, &schema);
            }
        }
    }
    Ok(providers)
}

#[tauri::command]
pub async fn list_alert_providers(
    state: State<'_, AppState>,
) -> Result<Vec<ProviderDescriptor>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    list_alert_providers_inner(&state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn save_custom_provider_inner(
    state: &AppState,
    config: CustomProviderConfig,
) -> Result<ProviderDescriptor, String> {
    let actor = require_admin(state, "save_custom_provider").await?;
    ensure_custom_providers_unlocked(state).await?;
    let clean = validate_custom_provider_config(&config)?;

    let mut providers = load_custom_providers(&state.pool()).await;
    if let Some(existing) = providers.iter_mut().find(|p| p.id == clean.id) {
        *existing = clean.clone();
    } else {
        if providers.len() >= MAX_CUSTOM_PROVIDERS {
            return Err(format!(
                "Validation error: maximum of {MAX_CUSTOM_PROVIDERS} custom providers reached."
            ));
        }
        providers.push(clean.clone());
    }
    save_custom_providers(&state.pool(), &providers).await?;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "custom_provider_saved",
            &clean.id,
            "ok",
            &format!(
                "Saved custom alert provider '{}' (polling={})",
                clean.display_name,
                !clean.poll_url.is_empty()
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    state
        .storage()
        .emit_sync("providers_updated", "providers", &clean.id, "default");
    Ok(descriptor_from_custom_config(&clean))
}

#[tauri::command]
pub async fn save_custom_provider(
    state: State<'_, AppState>,
    config: CustomProviderConfig,
) -> Result<ProviderDescriptor, crate::ipc_error::IpcError> {
    save_custom_provider_inner(&state, config)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn delete_custom_provider_inner(
    state: &AppState,
    provider_id: String,
) -> Result<(), String> {
    let actor = require_admin(state, "delete_custom_provider").await?;
    ensure_custom_providers_unlocked(state).await?;
    let clean_id = provider_id.trim().to_string();
    if clean_id.is_empty() {
        return Err("Validation error: provider_id cannot be empty.".into());
    }
    let mut providers = load_custom_providers(&state.pool()).await;
    let before = providers.len();
    providers.retain(|p| p.id != clean_id);
    if providers.len() == before {
        return Err(format!(
            "Not found: custom alert provider '{clean_id}' does not exist."
        ));
    }
    save_custom_providers(&state.pool(), &providers).await?;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "custom_provider_deleted",
            &clean_id,
            "ok",
            &format!("Deleted custom alert provider '{clean_id}'"),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    state
        .storage()
        .emit_sync("providers_updated", "providers", &clean_id, "default");
    Ok(())
}

#[tauri::command]
pub async fn delete_custom_provider(
    state: State<'_, AppState>,
    provider_id: String,
) -> Result<(), crate::ipc_error::IpcError> {
    delete_custom_provider_inner(&state, provider_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn import_alert_payload_inner(
    state: &AppState,
    payload: String,
    format_hint: Option<String>,
    provider_id: Option<String>,
    tenant_id: Option<String>,
    auto_triage: Option<bool>,
) -> Result<Vec<AlertQueueItem>, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let actor = resolve_actor(state)?;
    if payload.len() > MAX_IMPORT_PAYLOAD_BYTES {
        return Err("Validation error: alert payload exceeds 2 MiB maximum size.".into());
    }
    if payload.trim().is_empty() {
        return Err("Validation error: alert payload cannot be empty.".into());
    }
    let custom = load_custom_providers(&state.pool()).await;
    let parsed = ingest_alert_payload(
        &payload,
        format_hint.as_deref(),
        provider_id.as_deref(),
        tenant_id.as_deref(),
        &custom,
    )
    .map_err(|e| e.to_string())?;

    let do_triage = auto_triage.unwrap_or(false);
    let triage_run = if do_triage && !state.kill_switch.is_engaged() {
        Some(register_queue_ai_run(
            state,
            start_epoch,
            &actor,
            provider_id.as_deref().unwrap_or("import"),
            "batch_triage",
        )?)
    } else {
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
        None
    };

    let mut saved = Vec::with_capacity(parsed.len());
    for item in parsed {
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
        if triage_run
            .as_ref()
            .is_some_and(|(tok, _)| tok.is_cancelled())
        {
            return Err("Permission denied: workspace locked or triage cancelled.".into());
        }
        queue_repo::upsert_queue_item(&state.pool(), &item)
            .await
            .map_err(|e| e.to_string())?;
        if !item.tenant_id.trim().is_empty() && !item.tenant_id.eq_ignore_ascii_case("global") {
            let _ = knowledge_repo::upsert_discovered_tenant(
                &state.pool(),
                &item.tenant_id,
                "tenant",
                item.source.as_str(),
            )
            .await;
        }
        let final_item = if do_triage {
            crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
            let (cfg, pol) = triage_context(state)?;
            let cancel_ref = triage_run.as_ref().map(|(tok, _)| tok);
            match ai_run_alert_triage_with_cancel(
                &state.storage(),
                &cfg,
                &pol,
                &item.id,
                false,
                Some(&state.kill_switch),
                cancel_ref,
            )
            .await
            {
                Ok(triaged) => triaged,
                Err(soclens_ai::AiError::Cancelled) => {
                    return Err("Permission denied: workspace locked or triage cancelled.".into());
                }
                Err(soclens_ai::AiError::KillSwitchEngaged) => {
                    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
                    item
                }
                Err(_) => {
                    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
                    item
                }
            }
        } else {
            item
        };
        saved.push(final_item);
    }

    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    append_audit(
        state,
        &actor,
        "alert_payload_imported",
        provider_id.as_deref().unwrap_or("auto"),
        "ok",
        &format!(
            "Imported {} alert(s) (format={}, auto_triage={do_triage})",
            saved.len(),
            format_hint.as_deref().unwrap_or("auto"),
        ),
    )
    .await;
    state
        .storage()
        .emit_sync("queue_updated", "queue", "ws_default", "default");
    Ok(saved)
}

#[tauri::command]
pub async fn import_alert_payload(
    state: State<'_, AppState>,
    payload: String,
    format_hint: Option<String>,
    provider_id: Option<String>,
    tenant_id: Option<String>,
    auto_triage: Option<bool>,
) -> Result<Vec<AlertQueueItem>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    import_alert_payload_inner(
        &state,
        payload,
        format_hint,
        provider_id,
        tenant_id,
        auto_triage,
    )
    .await
    .map_err(crate::ipc_error::IpcError::from)
}

pub async fn run_alert_ai_triage_inner(
    state: &AppState,
    alert_id: String,
    force: Option<bool>,
) -> Result<AlertQueueItem, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let actor = resolve_actor(state)?;
    if state.kill_switch.is_engaged() {
        return Err("AI Kill Switch is engaged; alert AI triage is disabled.".into());
    }
    let (cancel_tok, _run_guard) =
        register_queue_ai_run(state, start_epoch, &actor, alert_id.trim(), "triage")?;
    let (llm_cfg, policy) = triage_context(state)?;
    let updated = ai_run_alert_triage_with_cancel(
        &state.storage(),
        &llm_cfg,
        &policy,
        alert_id.trim(),
        force.unwrap_or(false),
        Some(&state.kill_switch),
        Some(&cancel_tok),
    )
    .await
    .map_err(|e| redact_secrets(&e.to_string()))?;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    append_audit(
        state,
        &actor,
        "alert_ai_triage",
        &updated.id,
        "ok",
        &format!(
            "force={} verdict={}",
            force.unwrap_or(false),
            updated
                .ai_triage
                .as_ref()
                .map(|t| t.verdict.as_str())
                .unwrap_or("none")
        ),
    )
    .await;
    state
        .storage()
        .emit_sync("queue_updated", "queue", &updated.id, "default");
    Ok(updated)
}

#[tauri::command]
pub async fn run_alert_ai_triage(
    state: State<'_, AppState>,
    alert_id: String,
    force: Option<bool>,
) -> Result<AlertQueueItem, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    run_alert_ai_triage_inner(&state, alert_id, force)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn refine_closeout_note_inner(
    state: &AppState,
    alert_id: String,
    current_note: String,
    style: String,
    disposition: String,
) -> Result<String, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let actor = resolve_actor(state)?;
    if state.kill_switch.is_engaged() {
        return Err("AI Kill Switch is engaged; closeout note refinement is disabled.".into());
    }
    let (cancel_tok, _run_guard) =
        register_queue_ai_run(state, start_epoch, &actor, alert_id.trim(), "refine_note")?;
    let alert = queue_repo::get_queue_item(&state.pool(), alert_id.trim())
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Not found: alert '{}' not found.", alert_id.trim()))?;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let (llm_cfg, policy) = triage_context(state)?;
    let refined = ai_refine_closeout_note_with_cancel(
        &alert,
        &current_note,
        &style,
        &disposition,
        Some(&llm_cfg),
        Some(&policy),
        Some(&state.kill_switch),
        Some(&cancel_tok),
    )
    .await
    .map_err(|e| redact_secrets(&e.to_string()))?;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    Ok(refined)
}

#[tauri::command]
pub async fn refine_closeout_note(
    state: State<'_, AppState>,
    alert_id: String,
    current_note: String,
    style: String,
    disposition: String,
) -> Result<String, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    refine_closeout_note_inner(&state, alert_id, current_note, style, disposition)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_provider_action_inner(
    state: &AppState,
    alert_id: String,
    action_id: String,
    status: String,
    disposition: String,
    comment: String,
    teach_knowledge: Option<bool>,
    extra_params: Option<Value>,
) -> Result<CloseoutActionResult, String> {
    execute_provider_action_with_transport(
        state,
        alert_id,
        action_id,
        status,
        disposition,
        comment,
        teach_knowledge,
        extra_params,
        None,
    )
    .await
}

pub(crate) struct ProviderActionFailure {
    pub(crate) message: String,
    pub(crate) upstream_synced: bool,
    pub(crate) upstream_message: String,
}

impl ProviderActionFailure {
    fn pre_upstream(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            upstream_synced: false,
            upstream_message: String::new(),
        }
    }
}

pub(crate) fn map_bulk_action_failure(
    mut alert: AlertQueueItem,
    err: ProviderActionFailure,
) -> CloseoutActionResult {
    alert.status = "error".into();
    let msg = if err.upstream_synced && !err.upstream_message.trim().is_empty() {
        format!(
            "{} (local DB save failed: {})",
            redact_secrets(&err.upstream_message),
            redact_secrets(&err.message)
        )
    } else {
        redact_secrets(&err.message)
    };
    CloseoutActionResult {
        alert,
        upstream_synced: err.upstream_synced,
        upstream_message: msg,
        learning_created: false,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_provider_action_with_transport(
    state: &AppState,
    alert_id: String,
    action_id: String,
    status: String,
    disposition: String,
    comment: String,
    teach_knowledge: Option<bool>,
    extra_params: Option<Value>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<CloseoutActionResult, String> {
    execute_provider_action_core(
        state,
        alert_id,
        action_id,
        status,
        disposition,
        comment,
        teach_knowledge,
        extra_params,
        tx_override,
    )
    .await
    .map_err(|e| e.message)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_provider_action_core(
    state: &AppState,
    alert_id: String,
    action_id: String,
    status: String,
    disposition: String,
    comment: String,
    teach_knowledge: Option<bool>,
    extra_params: Option<Value>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<CloseoutActionResult, ProviderActionFailure> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)
        .map_err(ProviderActionFailure::pre_upstream)?;
    let actor = resolve_actor(state).map_err(ProviderActionFailure::pre_upstream)?;
    if is_destructive_action(&action_id, extra_params.as_ref())
        && !has_destructive_confirmation(extra_params.as_ref())
    {
        append_audit(
            state,
            &actor,
            "destructive_action_blocked",
            alert_id.trim(),
            "denied",
            &format!(
                "Blocked unconfirmed destructive action '{}'",
                action_id.trim()
            ),
        )
        .await;
        return Err(ProviderActionFailure::pre_upstream(format!(
            "Destructive action '{}' requires explicit confirmation (confirm_destructive=true).",
            action_id.trim()
        )));
    }
    let alert = queue_repo::get_queue_item(&state.pool(), alert_id.trim())
        .await
        .map_err(|e| ProviderActionFailure::pre_upstream(e.to_string()))?
        .ok_or_else(|| {
            ProviderActionFailure::pre_upstream(format!(
                "Not found: alert '{}' not found.",
                alert_id.trim()
            ))
        })?;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)
        .map_err(ProviderActionFailure::pre_upstream)?;

    let clean_comment = redact_secrets(comment.trim());
    let effective_owner = match extra_params
        .as_ref()
        .and_then(|v| v.get("owner"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unassigned"))
    {
        Some(explicit) => {
            validate_owner_value(explicit).map_err(ProviderActionFailure::pre_upstream)?
        }
        None => resolve_closeout_self_owner(state, &alert.source, &actor)
            .map_err(ProviderActionFailure::pre_upstream)?,
    };

    let verified_auth = if !clean_comment.is_empty() {
        let res = enforce_personal_note_token(state, &alert, &actor, "closeout_comment").await;
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)
            .map_err(ProviderActionFailure::pre_upstream)?;
        res.map_err(ProviderActionFailure::pre_upstream)?
    } else {
        None
    };

    let resolved = prepare_and_validate_alert_transition(
        state,
        &actor,
        &alert,
        &status,
        &disposition,
        &clean_comment,
        start_epoch,
    )
    .await
    .map_err(ProviderActionFailure::pre_upstream)?;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)
        .map_err(ProviderActionFailure::pre_upstream)?;

    let check_epoch_post_wb = |synced: bool, msg: &str| {
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch).map_err(
            |message| ProviderActionFailure {
                message,
                upstream_synced: synced,
                upstream_message: msg.to_string(),
            },
        )
    };

    let (upstream_synced, upstream_message) = match dispatch_upstream_writeback_outcome(
        state,
        &alert,
        &action_id,
        &resolved.target_status,
        &resolved.upstream_disposition,
        &clean_comment,
        extra_params.as_ref(),
        resolved.es_schema.as_ref(),
        Some(effective_owner.as_str()),
        tx_override,
        verified_auth.as_ref(),
    )
    .await
    {
        WritebackOutcome::Proceed {
            upstream_synced,
            upstream_message,
        } => {
            check_epoch_post_wb(upstream_synced, &upstream_message)?;
            (upstream_synced, upstream_message)
        }
        WritebackOutcome::ClientRejected { message } => {
            crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)
                .map_err(ProviderActionFailure::pre_upstream)?;
            append_audit(
                state,
                &actor,
                "es_workflow_upstream_rejected",
                &alert.id,
                "rejected",
                &message,
            )
            .await;
            return Err(ProviderActionFailure::pre_upstream(message));
        }
    };

    let mut updated = queue_repo::update_alert_closeout_with_labels(
        &state.pool(),
        &alert.id,
        &resolved.target_status,
        &resolved.status_label,
        &resolved.persisted_disposition,
        &resolved.disposition_label,
        &effective_owner,
        &clean_comment,
        resolved.is_closing.then_some(actor.as_str()),
        Some(resolved.is_closing),
    )
    .await
    .map_err(|e| ProviderActionFailure {
        message: e.to_string(),
        upstream_synced,
        upstream_message: upstream_message.clone(),
    })?
    .unwrap_or(alert);
    check_epoch_post_wb(upstream_synced, &upstream_message)?;

    updated = append_closeout_comment_note(
        state,
        updated,
        &clean_comment,
        verified_auth.as_ref(),
        &actor,
    )
    .await;
    check_epoch_post_wb(upstream_synced, &upstream_message)?;

    let learning_created = if teach_knowledge == Some(true) && !clean_comment.is_empty() {
        let created = maybe_record_closeout_learning(
            state,
            &updated,
            &resolved.persisted_disposition,
            &clean_comment,
        )
        .await
        .map_err(|message| ProviderActionFailure {
            message,
            upstream_synced,
            upstream_message: upstream_message.clone(),
        })?;
        check_epoch_post_wb(upstream_synced, &upstream_message)?;
        created
    } else {
        false
    };

    let inst_audit = soclens_core::multi_instance::alert_instance_id(&updated)
        .unwrap_or_else(|| soclens_core::multi_instance::DEFAULT_INSTANCE_ID.to_string());
    append_audit(
        state,
        &actor,
        "provider_action_executed",
        &updated.id,
        &format!("{}/{}", resolved.target_status, resolved.persisted_disposition),
        &format!(
            "instance_id={inst_audit} action={} upstream_synced={upstream_synced} learning={learning_created} note={clean_comment}",
            action_id.trim()
        ),
    )
    .await;
    check_epoch_post_wb(upstream_synced, &upstream_message)?;
    state
        .storage()
        .emit_sync("queue_updated", "queue", &updated.id, "default");

    Ok(CloseoutActionResult {
        alert: updated,
        upstream_synced,
        upstream_message,
        learning_created,
    })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn execute_provider_action(
    state: State<'_, AppState>,
    alert_id: String,
    action_id: String,
    status: String,
    disposition: String,
    comment: String,
    teach_knowledge: Option<bool>,
    extra_params: Option<Value>,
) -> Result<CloseoutActionResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    execute_provider_action_inner(
        &state,
        alert_id,
        action_id,
        status,
        disposition,
        comment,
        teach_knowledge,
        extra_params,
    )
    .await
    .map_err(crate::ipc_error::IpcError::from)
}

pub async fn bulk_closeout_alerts_inner(
    state: &AppState,
    alert_ids: Vec<String>,
    status: Option<String>,
    disposition: Option<String>,
    comment: Option<String>,
    use_ai_drafts: Option<bool>,
) -> Result<Vec<CloseoutActionResult>, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let actor = resolve_actor(state)?;
    if alert_ids.is_empty() {
        return Err("Validation error: select at least one alert for bulk closeout.".into());
    }
    if alert_ids.len() > MAX_BULK_CLOSEOUT_ALERTS {
        return Err(format!(
            "Validation error: bulk closeout limited to {MAX_BULK_CLOSEOUT_ALERTS} alerts per batch."
        ));
    }
    let use_ai = use_ai_drafts.unwrap_or(false);
    let mut seen = HashSet::new();
    let mut results = Vec::new();
    for raw_id in alert_ids {
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
        let aid = raw_id.trim().to_string();
        if aid.is_empty() || !seen.insert(aid.clone()) {
            continue;
        }
        let Some(alert) = queue_repo::get_queue_item(&state.pool(), &aid)
            .await
            .map_err(|e| e.to_string())?
        else {
            results.push(CloseoutActionResult {
                alert: AlertQueueItem {
                    id: aid.clone(),
                    status: "not_found".into(),
                    ..Default::default()
                },
                upstream_synced: false,
                upstream_message: format!("Not found: Queue alert `{aid}` not found."),
                learning_created: false,
            });
            continue;
        };
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
        let (raw_act, st, dp, note) = resolve_bulk_item_fields(
            &alert,
            status.as_deref(),
            disposition.as_deref(),
            comment.as_deref(),
            use_ai,
        );
        let act = if is_destructive_action(&raw_act, None) {
            "bulk_closeout".to_string()
        } else {
            raw_act
        };
        match execute_provider_action_core(
            state,
            aid.clone(),
            act,
            st,
            dp,
            note,
            Some(false),
            None,
            None,
        )
        .await
        {
            Ok(res) => results.push(res),
            Err(err) => {
                crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
                results.push(map_bulk_action_failure(alert, err));
            }
        }
    }

    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let succeeded = results
        .iter()
        .filter(|r| !matches!(r.alert.status.as_str(), "error" | "not_found"))
        .count();
    let failed = results.len().saturating_sub(succeeded);
    let audit_status = if failed == 0 {
        "ok"
    } else if succeeded > 0 {
        "partial"
    } else {
        "error"
    };

    append_audit(
        state,
        &actor,
        "bulk_alert_closeout",
        "ws_default",
        audit_status,
        &format!(
            "Bulk closeout processed {} alert(s): succeeded={succeeded} failed={failed} (use_ai_drafts={use_ai})",
            results.len()
        ),
    )
    .await;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    state
        .storage()
        .emit_sync("queue_updated", "queue", "ws_default", "default");
    Ok(results)
}

#[tauri::command]
pub async fn bulk_closeout_alerts(
    state: State<'_, AppState>,
    alert_ids: Vec<String>,
    status: Option<String>,
    disposition: Option<String>,
    comment: Option<String>,
    use_ai_drafts: Option<bool>,
) -> Result<Vec<CloseoutActionResult>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    bulk_closeout_alerts_inner(
        &state,
        alert_ids,
        status,
        disposition,
        comment,
        use_ai_drafts,
    )
    .await
    .map_err(crate::ipc_error::IpcError::from)
}

pub async fn find_similar_alerts_inner(
    state: &AppState,
    alert_id: String,
) -> Result<Vec<AlertQueueItem>, String> {
    let _actor = resolve_actor(state)?;
    queue_repo::find_similar_alerts_in_tenant(&state.pool(), alert_id.trim(), 6)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn find_similar_alerts(
    state: State<'_, AppState>,
    alert_id: String,
) -> Result<Vec<AlertQueueItem>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    find_similar_alerts_inner(&state, alert_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn fetch_alert_notes_inner(
    state: &AppState,
    alert_id: String,
) -> Result<AlertQueueItem, String> {
    let _ = resolve_actor(state)?;
    let alert = queue_repo::get_queue_item(&state.pool(), alert_id.trim())
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Not found: alert '{}' not found.", alert_id.trim()))?;

    let Some(live_notes) = dispatch_fetch_alert_notes(state, &alert).await else {
        return Ok(alert);
    };
    let merged = queue_repo::merge_and_save_alert_notes(&state.pool(), &alert.id, &live_notes)
        .await
        .map_err(|e| e.to_string())?;
    let updated = queue_repo::get_queue_item(&state.pool(), &alert.id)
        .await
        .map_err(|e| e.to_string())?
        .unwrap_or_else(|| {
            let mut next = alert;
            next.notes = merged;
            next
        });
    state
        .storage()
        .emit_sync("queue_updated", "queue", &updated.id, "default");
    Ok(updated)
}

#[tauri::command]
pub async fn fetch_alert_notes(
    state: State<'_, AppState>,
    alert_id: String,
) -> Result<AlertQueueItem, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    fetch_alert_notes_inner(&state, alert_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn add_alert_note_inner(
    state: &AppState,
    alert_id: String,
    note: String,
) -> Result<CloseoutActionResult, String> {
    let actor = resolve_actor(state)?;
    let clean_note = validate_alert_note_text(&note)?;
    let alert = queue_repo::get_queue_item(&state.pool(), alert_id.trim())
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Not found: alert '{}' not found.", alert_id.trim()))?;

    let verified_auth =
        enforce_personal_note_token(state, &alert, &actor, "add_alert_note").await?;

    let (upstream_synced, upstream_message, created_note) = dispatch_add_alert_note_with_auth(
        state,
        &alert,
        &actor,
        &clean_note,
        verified_auth.as_ref(),
    )
    .await;

    // Strictly append note to `notes_json` WITHOUT changing status, disposition, or closed_at!
    let merged = queue_repo::merge_and_save_alert_notes(&state.pool(), &alert.id, &[created_note])
        .await
        .map_err(|e| e.to_string())?;
    let updated = queue_repo::get_queue_item(&state.pool(), &alert.id)
        .await
        .map_err(|e| e.to_string())?
        .unwrap_or_else(|| {
            let mut next = alert;
            next.notes = merged;
            next
        });

    let inst_audit = soclens_core::multi_instance::alert_instance_id(&updated)
        .unwrap_or_else(|| soclens_core::multi_instance::DEFAULT_INSTANCE_ID.to_string());
    append_audit(
        state,
        &actor,
        "alert_note_added",
        &updated.id,
        if upstream_synced { "synced" } else { "local" },
        &format!("instance_id={inst_audit} upstream_synced={upstream_synced} note={clean_note}"),
    )
    .await;
    state
        .storage()
        .emit_sync("queue_updated", "queue", &updated.id, "default");

    Ok(CloseoutActionResult {
        alert: updated,
        upstream_synced,
        upstream_message,
        learning_created: false,
    })
}

#[tauri::command]
pub async fn add_alert_note(
    state: State<'_, AppState>,
    alert_id: String,
    note: String,
) -> Result<CloseoutActionResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    add_alert_note_inner(&state, alert_id, note)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
