//! Splunk ES dynamic workflow metadata controller, epoch-safe refresh IPC,
//! provider descriptor enrichment, and fail-closed transition enforcement.

use crate::commands::connectors::{
    build_splunk_connector, is_connector_enabled, resolve_connector_http_options,
};
use crate::commands::connectors_extra::configured_builtin_provider_ids;
pub(crate) use crate::commands::queue_v2_ops::append_closeout_comment_note;
use crate::commands::queue_v2_ops::{
    append_audit, is_fallback_closed_status, load_custom_providers,
};
pub use crate::commands::splunk_sync::enrich_notable_with_es_schema;
use crate::state::{AppState, CachedEsSchema, ES_SCHEMA_CACHE_TTL_SECS};
use soclens_connectors::provider::list_all_provider_descriptors;
use soclens_connectors::splunk::{validate_transition_and_disposition, EsClosingSchema};
use soclens_core::multi_instance::{
    pick_integration_instance_for_alert, resolve_integration_instances, DEFAULT_INSTANCE_ID,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, ConnectorSettings, ProviderActionSpec, ProviderDescriptor,
    ProviderDispositionOption, ProviderOption,
};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tauri::State;

const EPOCH_CHANGED_ERR: &str =
    "Permission denied: workspace locked or session epoch changed during ES workflow refresh.";

pub(crate) struct ResolvedAlertTransition {
    pub es_schema: Option<EsClosingSchema>,
    pub target_status: String,
    pub status_label: String,
    pub upstream_disposition: String,
    pub persisted_disposition: String,
    pub disposition_label: String,
    pub is_closing: bool,
}

pub fn es_schema_cache_key(instance_id: &str, base_url: &str) -> String {
    let base = base_url.trim().trim_end_matches('/');
    let norm_inst = instance_id.trim().to_ascii_lowercase();
    if norm_inst.is_empty() || norm_inst == DEFAULT_INSTANCE_ID {
        base.to_string()
    } else {
        format!("{norm_inst}::{base}")
    }
}

pub fn commit_es_schema_at_epoch(
    state: &AppState,
    cache_key: &str,
    app: &str,
    schema: EsClosingSchema,
    expected_epoch: u64,
) -> bool {
    let Ok(mut guard) = state.es_schema_cache.lock() else {
        return false;
    };
    if !state.is_unlocked_at_epoch(expected_epoch) {
        return false;
    }
    let key = cache_key.trim().trim_end_matches('/');
    if guard.len() >= 32 {
        guard.retain(|_, v| v.cached_at.elapsed() < Duration::from_secs(ES_SCHEMA_CACHE_TTL_SECS));
        if guard.len() >= 32 {
            guard.clear();
        }
    }
    guard.insert(
        key.to_string(),
        CachedEsSchema {
            app_name: app.to_string(),
            cached_at: Instant::now(),
            schema,
        },
    );
    true
}

pub async fn get_or_fetch_es_closing_schema_for_instance(
    state: &AppState,
    instance_id: &str,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> Option<EsClosingSchema> {
    if !is_connector_enabled("splunk", settings, secrets) {
        return None;
    }
    let splunk = build_splunk_connector(settings, secrets);
    let base = splunk.base_url.trim();
    if base.is_empty() || !splunk.has_auth() {
        return None;
    }
    let app_key = splunk.app.as_deref().unwrap_or("").trim();
    let cache_key = es_schema_cache_key(instance_id, base);
    if let Some(cached) = state.get_cached_es_schema(&cache_key, app_key) {
        return Some(cached);
    }
    let start_epoch = state.current_auth_epoch();
    let (ca_bundle, https_proxy) = resolve_connector_http_options(settings);
    let schema = splunk
        .fetch_es_closing_schema_with_http_options(ca_bundle.as_deref(), https_proxy.as_deref())
        .await
        .ok()?;
    commit_es_schema_at_epoch(state, &cache_key, app_key, schema.clone(), start_epoch)
        .then_some(schema)
}

pub async fn get_or_fetch_es_closing_schema(
    state: &AppState,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> Option<EsClosingSchema> {
    get_or_fetch_es_closing_schema_for_instance(state, DEFAULT_INSTANCE_ID, settings, secrets).await
}

pub async fn get_or_fetch_es_schema_for_alert(
    state: &AppState,
    alert: &AlertQueueItem,
) -> Option<EsClosingSchema> {
    if alert.source != AlertSource::SplunkEs {
        return None;
    }
    let settings = state.snapshot().ok().map(|s| s.settings.clone())?;
    let secrets = state.effective_secrets_snapshot().ok()?;
    let inst = pick_integration_instance_for_alert("splunk", &settings, &secrets, alert).ok()?;
    get_or_fetch_es_closing_schema_for_instance(
        state,
        &inst.instance_id,
        &inst.settings,
        &inst.secrets,
    )
    .await
}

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

async fn audit_es_blocked(state: &AppState, actor: &str, alert_id: &str, detail: &str) {
    append_audit(
        state,
        actor,
        "es_workflow_transition_blocked",
        alert_id,
        "denied",
        detail,
    )
    .await;
}

/// Shared fail-closed pre-flight validation and disposition/label resolver used by both
/// `execute_provider_action_core` and `closeout_alert_inner` (Threat T-04).
pub(crate) async fn prepare_and_validate_alert_transition(
    state: &AppState,
    actor: &str,
    alert: &AlertQueueItem,
    raw_status: &str,
    raw_disposition: &str,
    clean_comment: &str,
) -> Result<ResolvedAlertTransition, String> {
    let eff_status = if raw_status.trim().is_empty() {
        "closed"
    } else {
        raw_status.trim()
    };
    let raw_disp = raw_disposition.trim();

    if alert.source == AlertSource::SplunkEs {
        if let Some(schema) = get_or_fetch_es_schema_for_alert(state, alert).await {
            let validated = match validate_transition_and_disposition(
                &schema,
                None,
                &alert.status,
                eff_status,
                raw_disp,
            ) {
                Ok(v) => v,
                Err(violation) => {
                    let msg = redact_secrets(&violation.to_string());
                    let detail = format!(
                        "from={} target={} disposition={} reason={msg}",
                        alert.status, eff_status, raw_disp
                    );
                    audit_es_blocked(state, actor, &alert.id, &detail).await;
                    return Err(msg);
                }
            };

            if validated.target_is_closed && schema.comment_policy.is_required {
                let min_len = schema.comment_policy.minimum_length;
                let len = clean_comment.trim().chars().count();
                if len == 0 || len < min_len {
                    let msg = format!(
                        "Splunk ES requires a closeout comment (minimum {min_len} characters) when closing to '{}'.",
                        validated.target_label
                    );
                    let detail = format!(
                        "from={} target={} reason={msg}",
                        alert.status, validated.target_value
                    );
                    audit_es_blocked(state, actor, &alert.id, &detail).await;
                    return Err(msg);
                }
            }

            let (upstream_disposition, persisted_disposition, disposition_label) =
                if raw_disp.is_empty() && !validated.target_is_closed {
                    let lbl = if !alert.disposition_label.trim().is_empty() {
                        alert.disposition_label.clone()
                    } else {
                        schema.resolve_disposition(&alert.disposition).0
                    };
                    (String::new(), alert.disposition.clone(), lbl)
                } else if raw_disp.is_empty() {
                    let kept = if alert.disposition.trim().is_empty() {
                        "undetermined".to_string()
                    } else {
                        alert.disposition.clone()
                    };
                    let lbl = schema.resolve_disposition(&kept).0;
                    (String::new(), kept, lbl)
                } else {
                    let val = validated
                        .disposition_value
                        .unwrap_or_else(|| raw_disp.to_string());
                    (
                        val.clone(),
                        val,
                        validated.disposition_label.unwrap_or_default(),
                    )
                };

            return Ok(ResolvedAlertTransition {
                es_schema: Some(schema),
                target_status: validated.target_value,
                status_label: validated.target_label,
                upstream_disposition,
                persisted_disposition,
                disposition_label,
                is_closing: validated.target_is_closed,
            });
        }
    }

    let is_closing = is_fallback_closed_status(eff_status);
    let (upstream_disposition, persisted_disposition, disposition_label) =
        if raw_disp.is_empty() && !is_closing {
            (
                String::new(),
                alert.disposition.clone(),
                alert.disposition_label.clone(),
            )
        } else {
            let disp = if raw_disp.is_empty() {
                "undetermined"
            } else {
                raw_disp
            };
            (disp.to_string(), disp.to_string(), String::new())
        };

    Ok(ResolvedAlertTransition {
        es_schema: None,
        target_status: eff_status.to_string(),
        status_label: String::new(),
        upstream_disposition,
        persisted_disposition,
        disposition_label,
        is_closing,
    })
}

/// On-demand, epoch-safe Splunk ES workflow metadata refresh bypassing TTL cache (Threat T-06).
pub async fn refresh_es_workflow_metadata_inner(
    state: &AppState,
    instance_id: Option<String>,
) -> Result<Vec<ProviderDescriptor>, String> {
    crate::commands::auth::require_unlocked(state)?;
    let start_epoch = state.current_auth_epoch();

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
        let splunk = build_splunk_connector(&inst.settings, &inst.secrets);
        let app_key = splunk.app.as_deref().unwrap_or("").trim();
        let cache_key = es_schema_cache_key(&inst.instance_id, &splunk.base_url);
        let (ca_bundle, https_proxy) = resolve_connector_http_options(&inst.settings);

        let schema = splunk
            .fetch_es_closing_schema_with_http_options(ca_bundle.as_deref(), https_proxy.as_deref())
            .await
            .map_err(|e| redact_secrets(&e.to_string()))?;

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
    let mut providers = list_all_provider_descriptors(&configured, &custom);
    if let Some(ref schema) = primary_schema {
        if let Some(sp) = providers.iter_mut().find(|p| p.id == "splunk_es") {
            apply_es_schema_to_provider_descriptor(sp, schema);
        }
    }
    if state.is_unlocked_at_epoch(start_epoch) {
        state
            .storage()
            .emit_sync("providers_updated", "providers", "splunk_es", "default");
    }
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
