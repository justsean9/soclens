//! Fail-closed Splunk ES schema fetching, epoch-safe cache commits, and shared
//! pre-flight transition/disposition/comment enforcement.

use crate::commands::connectors::{
    build_splunk_connector, is_connector_enabled, resolve_connector_http_options,
};
use crate::commands::es_workflow::EPOCH_CHANGED_ERR;
use crate::commands::queue_v2_ops::{append_audit, is_fallback_closed_status};
use crate::state::{AppState, CachedEsSchema, ES_SCHEMA_CACHE_TTL_SECS};
use soclens_connectors::splunk::{validate_transition_and_disposition, EsClosingSchema};
use soclens_core::multi_instance::{pick_integration_instance_for_alert, DEFAULT_INSTANCE_ID};
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertQueueItem, AlertSource, ConnectorSettings};
use std::collections::HashMap;
use std::time::{Duration, Instant};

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

/// Fail-closed ES workflow schema resolver for a specific Splunk instance.
///
/// Returns `Ok(None)` ONLY when Splunk ES is disabled or unconfigured (missing base URL or auth).
/// Returns `Err(...)` immediately on auth-epoch mismatch, `GuardBlocked` (3xx redirect),
/// HTTP 4xx/5xx, or network/timeout errors so transition enforcement cannot silently bypass policy.
pub async fn resolve_es_closing_schema_for_instance(
    state: &AppState,
    instance_id: &str,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    expected_epoch: Option<u64>,
) -> Result<Option<EsClosingSchema>, String> {
    let start_epoch = match expected_epoch {
        Some(ep) => {
            crate::commands::auth::ensure_still_unlocked_at_epoch(state, ep)?;
            ep
        }
        None => crate::commands::auth::require_unlocked_epoch(state)?,
    };
    if !is_connector_enabled("splunk", settings, secrets) {
        return Ok(None);
    }
    let splunk = build_splunk_connector(settings, secrets);
    let base = splunk.base_url.trim();
    if base.is_empty() || !splunk.has_auth() {
        return Ok(None);
    }
    let app_key = splunk.app.as_deref().unwrap_or("").trim();
    let cache_key = es_schema_cache_key(instance_id, base);
    if let Some(cached) = state.get_cached_es_schema(&cache_key, app_key) {
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
        return Ok(Some(cached));
    }
    let (ca_bundle, https_proxy) = resolve_connector_http_options(settings);
    let fetch_res = splunk
        .fetch_es_closing_schema_with_http_options(ca_bundle.as_deref(), https_proxy.as_deref())
        .await;
    if !state.is_unlocked_at_epoch(start_epoch) {
        return Err(EPOCH_CHANGED_ERR.to_string());
    }
    let schema = fetch_res.map_err(|err| {
        format!(
            "Splunk ES workflow schema could not be verified (fail-closed): {}",
            redact_secrets(&err.to_string())
        )
    })?;
    if !commit_es_schema_at_epoch(state, &cache_key, app_key, schema.clone(), start_epoch) {
        return Err(EPOCH_CHANGED_ERR.to_string());
    }
    Ok(Some(schema))
}

pub async fn get_or_fetch_es_closing_schema_for_instance(
    state: &AppState,
    instance_id: &str,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> Option<EsClosingSchema> {
    resolve_es_closing_schema_for_instance(state, instance_id, settings, secrets, None)
        .await
        .ok()
        .flatten()
}

pub async fn get_or_fetch_es_closing_schema(
    state: &AppState,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> Option<EsClosingSchema> {
    get_or_fetch_es_closing_schema_for_instance(state, DEFAULT_INSTANCE_ID, settings, secrets).await
}

/// Fail-closed ES workflow schema resolver for a specific alert.
///
/// Returns `Ok(None)` ONLY when the alert is not `AlertSource::SplunkEs` or when Splunk ES
/// (or the alert's targeted instance) is disabled or unconfigured.
pub async fn resolve_es_schema_for_alert(
    state: &AppState,
    alert: &AlertQueueItem,
    expected_epoch: Option<u64>,
) -> Result<Option<EsClosingSchema>, String> {
    if alert.source != AlertSource::SplunkEs {
        return Ok(None);
    }
    let start_epoch = match expected_epoch {
        Some(ep) => {
            crate::commands::auth::ensure_still_unlocked_at_epoch(state, ep)?;
            ep
        }
        None => crate::commands::auth::require_unlocked_epoch(state)?,
    };
    let settings = state.snapshot()?.settings.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let Ok(inst) = pick_integration_instance_for_alert("splunk", &settings, &secrets, alert) else {
        return Ok(None);
    };
    if !inst.enabled {
        return Ok(None);
    }
    resolve_es_closing_schema_for_instance(
        state,
        &inst.instance_id,
        &inst.settings,
        &inst.secrets,
        Some(start_epoch),
    )
    .await
}

pub async fn get_or_fetch_es_schema_for_alert(
    state: &AppState,
    alert: &AlertQueueItem,
) -> Result<Option<EsClosingSchema>, String> {
    resolve_es_schema_for_alert(state, alert, None).await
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
    start_epoch: u64,
) -> Result<ResolvedAlertTransition, String> {
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let eff_status = if raw_status.trim().is_empty() {
        "closed"
    } else {
        raw_status.trim()
    };
    let raw_disp = raw_disposition.trim();

    if alert.source == AlertSource::SplunkEs {
        let schema_opt = match resolve_es_schema_for_alert(state, alert, Some(start_epoch)).await {
            Ok(opt) => opt,
            Err(err) => {
                let clean = redact_secrets(&err);
                if state.is_unlocked_at_epoch(start_epoch) {
                    let detail = format!(
                        "from={} target={} disposition={} reason={clean}",
                        alert.status, eff_status, raw_disp
                    );
                    audit_es_blocked(state, actor, &alert.id, &detail).await;
                }
                return Err(clean);
            }
        };
        crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;

        if let Some(schema) = schema_opt {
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
                    if state.is_unlocked_at_epoch(start_epoch) {
                        let detail = format!(
                            "from={} target={} disposition={} reason={msg}",
                            alert.status, eff_status, raw_disp
                        );
                        audit_es_blocked(state, actor, &alert.id, &detail).await;
                    }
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
                    if state.is_unlocked_at_epoch(start_epoch) {
                        let detail = format!(
                            "from={} target={} reason={msg}",
                            alert.status, validated.target_value
                        );
                        audit_es_blocked(state, actor, &alert.id, &detail).await;
                    }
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
