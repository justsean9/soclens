//! Splunk ES dynamic workflow metadata controller, epoch-safe refresh IPC,
//! provider descriptor enrichment, and fail-closed transition enforcement.

mod enforcement;

pub(crate) use enforcement::prepare_and_validate_alert_transition;
pub use enforcement::{
    commit_es_schema_at_epoch, es_schema_cache_key, get_or_fetch_es_closing_schema,
    get_or_fetch_es_closing_schema_for_instance, get_or_fetch_es_schema_for_alert,
    resolve_es_closing_schema_for_instance, resolve_es_schema_for_alert,
};

use crate::commands::connectors::{build_splunk_connector, resolve_connector_http_options};
use crate::commands::connectors_extra::configured_builtin_provider_ids;
pub(crate) use crate::commands::queue_v2_ops::append_closeout_comment_note;
use crate::commands::queue_v2_ops::load_custom_providers;
pub use crate::commands::splunk_sync::enrich_notable_with_es_schema;
use crate::state::AppState;
use soclens_connectors::provider::list_all_provider_descriptors;
use soclens_connectors::splunk::EsClosingSchema;
use soclens_core::multi_instance::{resolve_integration_instances, DEFAULT_INSTANCE_ID};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    ProviderActionSpec, ProviderDescriptor, ProviderDispositionOption, ProviderOption,
};
use tauri::State;

pub(crate) const EPOCH_CHANGED_ERR: &str =
    "Permission denied: workspace locked or session epoch changed during ES workflow refresh.";

fn es_action(
    id: impl Into<String>,
    label: impl Into<String>,
    kind: &str,
    default_status: String,
    requires_note: bool,
) -> ProviderActionSpec {
    ProviderActionSpec {
        id: id.into(),
        label: label.into(),
        kind: kind.into(),
        risk_level: "safe".into(),
        default_status,
        default_disposition: String::new(),
        requires_note,
        requires_confirmation: false,
        confirmation_hint: String::new(),
    }
}

/// Apply live Splunk ES workflow metadata onto the `splunk_es` `ProviderDescriptor`.
/// Hides disabled/hidden statuses (`Pending`, `Resolved`), populates transition graph,
/// disposition enforcement flags, default disposition, metadata descriptions, and
/// ensures quick-start `In-progress`, `Reopen (In-progress)`, and custom End Status actions.
pub fn apply_es_schema_to_provider_descriptor(
    desc: &mut ProviderDescriptor,
    schema: &EsClosingSchema,
) {
    if !schema.status_entries.is_empty() {
        desc.statuses = schema
            .status_entries
            .iter()
            .map(|s| ProviderOption {
                value: s.value.clone(),
                label: s.label.clone(),
                is_closed: s.is_closed,
                is_custom: s.is_custom,
                is_default: s.is_default,
                description: s.description.clone(),
            })
            .collect();
    } else if !schema.statuses.is_empty() {
        desc.statuses = schema.statuses.clone();
    }

    if !schema.disposition_entries.is_empty() {
        desc.dispositions = schema
            .disposition_entries
            .iter()
            .map(|d| ProviderDispositionOption {
                value: d.value.clone(),
                label: d.label.clone(),
                tone: d.tone.clone(),
                is_default: d.is_default,
                description: d.description.clone(),
            })
            .collect();
    } else if !schema.dispositions.is_empty() {
        desc.dispositions = schema.dispositions.clone();
    }

    desc.workflow_enforced = schema.workflow_enforced();
    desc.allowed_transitions = schema.allowed_transitions_map();
    desc.require_disposition_on_close = schema.comment_policy.require_disposition;
    desc.default_disposition = schema
        .effective_default_disposition()
        .map(|id| {
            schema
                .find_disposition(&id)
                .map(|d| d.value.clone())
                .unwrap_or(id)
        })
        .unwrap_or_default();

    if !schema.status_entries.is_empty() {
        desc.actions.retain(|a| {
            a.default_status.trim().is_empty() || schema.find_status(&a.default_status).is_some()
        });
    }

    if let Some(in_prog) = schema
        .find_status("in_progress")
        .or_else(|| schema.find_status("2"))
    {
        desc.actions.retain(|a| a.id != "mark_in_progress");
        desc.actions.push(es_action(
            "mark_in_progress",
            format!("Start ({})", in_prog.label),
            "triage",
            in_prog.value.clone(),
            false,
        ));

        let can_reopen = !desc.workflow_enforced
            || desc.statuses.iter().filter(|s| s.is_closed).any(|closed| {
                desc.allowed_transitions
                    .get(&closed.value)
                    .is_some_and(|targets| targets.iter().any(|t| t == &in_prog.value))
            });
        if can_reopen && !desc.actions.iter().any(|a| a.id == "reopen_in_progress") {
            desc.actions.push(es_action(
                "reopen_in_progress",
                format!("Reopen ({})", in_prog.label),
                "reopen",
                in_prog.value.clone(),
                false,
            ));
        }
    }

    for st in schema
        .status_entries
        .iter()
        .filter(|s| s.is_closed && s.is_custom)
    {
        let action_id = format!("close_es_status_{}", st.code);
        if !desc.actions.iter().any(|a| a.id == action_id) {
            desc.actions.push(es_action(
                action_id,
                st.label.clone(),
                "closeout",
                st.value.clone(),
                true,
            ));
        }
    }
}

/// On-demand, epoch-safe Splunk ES workflow metadata refresh bypassing TTL cache (Threat T-06).
pub async fn refresh_es_workflow_metadata_inner(
    state: &AppState,
    instance_id: Option<String>,
) -> Result<Vec<ProviderDescriptor>, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;

    let settings = state.snapshot()?.settings.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let requested_id = instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let splunk_instances: Vec<_> = resolve_integration_instances("splunk", &settings, &secrets)
        .into_iter()
        .filter(|inst| inst.enabled)
        .filter(|inst| {
            let conn = build_splunk_connector(&inst.settings, &inst.secrets);
            !conn.base_url.trim().is_empty() && conn.has_auth()
        })
        .collect();

    let targets: Vec<_> = if let Some(ref req) = requested_id {
        let matched: Vec<_> = splunk_instances
            .into_iter()
            .filter(|i| i.instance_id.eq_ignore_ascii_case(req))
            .collect();
        if matched.is_empty() {
            return Err(format!(
                "Not found: Splunk ES instance '{req}' is not configured or enabled."
            ));
        }
        matched
    } else {
        splunk_instances
    };

    let mut primary_schema: Option<EsClosingSchema> = None;
    for inst in &targets {
        if !state.is_unlocked_at_epoch(start_epoch) {
            return Err(EPOCH_CHANGED_ERR.into());
        }
        let splunk = build_splunk_connector(&inst.settings, &inst.secrets);
        let app_key = splunk.app.as_deref().unwrap_or("").trim();
        let cache_key = es_schema_cache_key(&inst.instance_id, &splunk.base_url);
        let (ca_bundle, https_proxy) = resolve_connector_http_options(&inst.settings);

        let fetch_res = splunk
            .fetch_es_closing_schema_with_http_options(ca_bundle.as_deref(), https_proxy.as_deref())
            .await;
        if !state.is_unlocked_at_epoch(start_epoch) {
            return Err(EPOCH_CHANGED_ERR.into());
        }
        let schema = fetch_res.map_err(|e| redact_secrets(&e.to_string()))?;

        if !commit_es_schema_at_epoch(state, &cache_key, app_key, schema.clone(), start_epoch) {
            return Err(EPOCH_CHANGED_ERR.into());
        }
        if primary_schema.is_none()
            || requested_id.is_some()
            || inst.instance_id == DEFAULT_INSTANCE_ID
        {
            primary_schema = Some(schema);
        }
    }

    if !state.is_unlocked_at_epoch(start_epoch) {
        return Err(EPOCH_CHANGED_ERR.into());
    }

    let configured = configured_builtin_provider_ids(&settings, &secrets);
    let custom = load_custom_providers(&state.pool()).await;
    if !state.is_unlocked_at_epoch(start_epoch) {
        return Err(EPOCH_CHANGED_ERR.into());
    }
    let mut providers = list_all_provider_descriptors(&configured, &custom);
    if let Some(ref schema) = primary_schema {
        if let Some(sp) = providers.iter_mut().find(|p| p.id == "splunk_es") {
            apply_es_schema_to_provider_descriptor(sp, schema);
        }
    }
    if !state.is_unlocked_at_epoch(start_epoch) {
        return Err(EPOCH_CHANGED_ERR.into());
    }
    state
        .storage()
        .emit_sync("providers_updated", "providers", "splunk_es", "default");
    Ok(providers)
}

#[tauri::command]
pub async fn refresh_es_workflow_metadata(
    state: State<'_, AppState>,
    instance_id: Option<String>,
) -> Result<Vec<ProviderDescriptor>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    refresh_es_workflow_metadata_inner(&state, instance_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[cfg(test)]
#[path = "es_workflow_tests.rs"]
mod tests;
