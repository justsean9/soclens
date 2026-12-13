//! Analyst-initiated Grafana Queue writeback dispatcher (annotations & confirmed silences).

use crate::commands::connectors::connector_not_disabled;
use crate::commands::queue_v2_validate::has_destructive_confirmation;
use crate::commands::rbac::{redacted_audit_log, resolve_verified_identity};
use crate::state::AppState;
use serde_json::Value;
use soclens_connectors::grafana::{
    resolve_grafana_instances, GrafanaConfig, GrafanaQueueWriteback,
};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertQueueItem, ConnectorSettings};
use soclens_storage::audit_repo;
use std::collections::HashMap;

pub(crate) fn pick_grafana_instance_for_alert(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    alert: &AlertQueueItem,
) -> Result<GrafanaConfig, String> {
    let instances = resolve_grafana_instances(settings, secrets);
    let hint = alert
        .raw_json
        .get("grafana_instance_id")
        .or_else(|| alert.raw_json.get("instance_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(wanted) = hint {
        return instances
            .into_iter()
            .find(|g| g.instance_id.eq_ignore_ascii_case(wanted) && g.has_credentials())
            .ok_or_else(|| {
                format!(
                    "Grafana instance '{}' is not configured, disabled, or lacks credentials (refusing cross-instance writeback).",
                    redact_secrets(wanted)
                )
            });
    }
    instances
        .into_iter()
        .find(|g| g.has_credentials())
        .ok_or_else(|| "Grafana not configured.".into())
}

fn extract_silence_matchers(
    alert: &AlertQueueItem,
    extra: Option<&Value>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(m_val) = extra.and_then(|v| v.get("matchers")) {
        if let Some(arr) = m_val.as_array() {
            for item in arr {
                if let Some(pair) = item.as_array() {
                    if pair.len() == 2 {
                        if let (Some(k), Some(v)) = (pair[0].as_str(), pair[1].as_str()) {
                            out.push((k.trim().to_string(), v.trim().to_string()));
                        }
                    }
                } else if let Some(obj) = item.as_object() {
                    if let (Some(k), Some(v)) = (
                        obj.get("name").and_then(Value::as_str),
                        obj.get("value").and_then(Value::as_str),
                    ) {
                        out.push((k.trim().to_string(), v.trim().to_string()));
                    }
                }
            }
        } else if let Some(map) = m_val.as_object() {
            for (k, v) in map {
                if let Some(s) = v.as_str() {
                    out.push((k.trim().to_string(), s.trim().to_string()));
                }
            }
        }
    }
    if out.is_empty() {
        if let Some(labels) = alert.raw_json.get("labels").and_then(Value::as_object) {
            for (k, v) in labels {
                if let Some(s) = v.as_str() {
                    let clean_v = s.trim();
                    if !clean_v.is_empty() {
                        out.push((k.trim().to_string(), clean_v.to_string()));
                    }
                }
            }
        }
    }
    if out.is_empty() && !alert.title.trim().is_empty() {
        out.push(("alertname".to_string(), alert.title.trim().to_string()));
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub async fn dispatch_grafana_writeback(
    state: &AppState,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    alert: &AlertQueueItem,
    action_id: &str,
    status: &str,
    disposition: &str,
    clean_comment: &str,
    extra: Option<&Value>,
) -> (bool, String) {
    dispatch_grafana_writeback_with_transport(
        state,
        settings,
        secrets,
        alert,
        action_id,
        status,
        disposition,
        clean_comment,
        extra,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn dispatch_grafana_writeback_with_transport(
    state: &AppState,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    alert: &AlertQueueItem,
    action_id: &str,
    status: &str,
    disposition: &str,
    clean_comment: &str,
    extra: Option<&Value>,
    tx_opt: Option<&dyn HttpJsonTransport>,
) -> (bool, String) {
    let actor = match resolve_verified_identity(state) {
        Ok(id) if !id.analyst_id.trim().is_empty() => id.analyst_id,
        Ok(_) => {
            let msg = "Permission denied: verified analyst identity is empty.";
            if let Err(err) = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    "unknown",
                    "grafana_upstream_writeback",
                    &alert.id,
                    "denied",
                    msg,
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return (false, format!("Saved locally ({msg})"));
        }
        Err(err) => {
            if let Err(err) = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    "unknown",
                    "grafana_upstream_writeback",
                    &alert.id,
                    "denied",
                    &err,
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return (false, format!("Saved locally ({err})"));
        }
    };

    if !connector_not_disabled(settings, "grafana_enabled") {
        return (
            false,
            "Saved locally (Grafana connector is disabled).".into(),
        );
    }
    let cfg = match pick_grafana_instance_for_alert(settings, secrets, alert) {
        Ok(c) => c,
        Err(reason) => {
            if let Err(err) = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    &actor,
                    "grafana_upstream_writeback",
                    &alert.id,
                    "denied",
                    &reason,
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return (false, format!("Saved locally ({reason})"));
        }
    };

    let act_norm = action_id.trim().to_ascii_lowercase();
    let wb = GrafanaQueueWriteback::new(cfg);

    if act_norm == "create_silence" {
        if !has_destructive_confirmation(extra) {
            let msg = "Grafana create_silence requires explicit confirmation.";
            if let Err(err) = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    &actor,
                    "grafana_upstream_writeback",
                    &alert.id,
                    "denied",
                    msg,
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return (false, format!("Saved locally ({msg})"));
        }
        let matchers = extract_silence_matchers(alert, extra);
        let duration_mins = extra
            .and_then(|v| v.get("duration_minutes"))
            .and_then(Value::as_u64)
            .unwrap_or(60);
        let note = if clean_comment.trim().is_empty() {
            "Silenced via SOCLens Queue closeout"
        } else {
            clean_comment.trim()
        };
        let res = match tx_opt {
            Some(tx) => {
                wb.create_silence_with_transport(&matchers, duration_mins, &actor, note, tx)
                    .await
            }
            None => {
                wb.create_silence(&matchers, duration_mins, &actor, note)
                    .await
            }
        };
        return match res {
            Ok(r) => {
                if let Err(err) = audit_repo::append_audit_log(
                    &state.storage.pool,
                    &redacted_audit_log(
                        &actor,
                        "grafana_upstream_writeback",
                        &alert.id,
                        "ok",
                        &format!("action=create_silence: {}", r.message),
                    ),
                )
                .await
                {
                    eprintln!("[soclens] Forensic audit write failed: {err}");
                }
                (r.synced, redact_secrets(&r.message))
            }
            Err(e) => {
                let err_msg = redact_secrets(&e.to_string());
                if let Err(err) = audit_repo::append_audit_log(
                    &state.storage.pool,
                    &redacted_audit_log(
                        &actor,
                        "grafana_upstream_writeback",
                        &alert.id,
                        "error",
                        &format!("action=create_silence failed: {err_msg}"),
                    ),
                )
                .await
                {
                    eprintln!("[soclens] Forensic audit write failed: {err}");
                }
                (
                    false,
                    format!("Saved locally; Grafana writeback failed: {err_msg}"),
                )
            }
        };
    }

    let note = if clean_comment.trim().is_empty() {
        format!("Triage updated ({status} / {disposition}) by {actor}")
    } else {
        clean_comment.trim().to_string()
    };
    let mut tags = vec!["soclens".to_string()];
    for t in [act_norm.as_str(), status.trim(), disposition.trim()] {
        if !t.is_empty() && !tags.iter().any(|x| x == t) {
            tags.push(t.to_string());
        }
    }
    let res = match tx_opt {
        Some(tx) => {
            wb.post_acknowledgement_annotation_with_transport(
                &alert.title,
                &alert.external_id,
                &note,
                &tags,
                tx,
            )
            .await
        }
        None => {
            wb.post_acknowledgement_annotation(&alert.title, &alert.external_id, &note, &tags)
                .await
        }
    };
    match res {
        Ok(r) => {
            if let Err(err) = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    &actor,
                    "grafana_upstream_writeback",
                    &alert.id,
                    "ok",
                    &format!("action={act_norm}: {}", r.message),
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            (r.synced, redact_secrets(&r.message))
        }
        Err(e) => {
            let err_msg = redact_secrets(&e.to_string());
            if let Err(err) = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    &actor,
                    "grafana_upstream_writeback",
                    &alert.id,
                    "error",
                    &format!("action={act_norm} failed: {err_msg}"),
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            (
                false,
                format!("Saved locally; Grafana writeback failed: {err_msg}"),
            )
        }
    }
}
