//! xMatters live on-call roster lookup and on-call paging handlers.

use crate::commands::connectors_extra::connector_not_disabled;
use crate::commands::connectors_top25::build_xmatters_connector;
use crate::commands::rbac::resolve_verified_identity;
use crate::commands::trio_actions::{
    log_trio_audit, resolve_verified_actor, XMattersOnCallResponder, XMattersOnCallResult,
    XMattersPageResult,
};
use crate::state::AppState;
use soclens_connectors::transport::HttpJsonTransport;
use soclens_connectors::xmatters::{
    XMattersCreateIncidentRequest, XMattersFlowTriggerRequest, XMattersOnCallShift,
};
use soclens_core::redaction::redact_secrets;

fn flatten_on_call_shifts(shifts: &[XMattersOnCallShift]) -> Vec<XMattersOnCallResponder> {
    let mut out = Vec::new();
    for sh in shifts {
        let shift_lbl = if !sh.shift_name.trim().is_empty() {
            sh.shift_name.trim()
        } else {
            sh.group_name.trim()
        };
        for (idx, m) in sh.members.iter().enumerate() {
            let full = format!("{} {}", m.first_name.trim(), m.last_name.trim())
                .trim()
                .to_string();
            let name = if full.is_empty() {
                m.target_name.trim().to_string()
            } else {
                full
            };
            let order = if m.position > 0 {
                m.position
            } else {
                (idx + 1) as u32
            };
            out.push(XMattersOnCallResponder {
                name: redact_secrets(&name),
                target_name: redact_secrets(m.target_name.trim()),
                shift: redact_secrets(shift_lbl),
                escalation_order: order,
            });
        }
    }
    out.sort_by_key(|r| r.escalation_order);
    out
}

fn map_priority_to_xm_severity(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "p1" => "CRITICAL",
        "high" | "p2" => "HIGH",
        "low" | "p4" => "LOW",
        "minimal" | "info" | "p5" => "MINIMAL",
        _ => "MEDIUM",
    }
}

pub async fn get_xmatters_on_call_with_transport(
    state: &AppState,
    group: Option<String>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<XMattersOnCallResult, String> {
    let _ = resolve_verified_identity(state)?;
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let conn = build_xmatters_connector(&settings, &secrets);
    let eff_group = group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| conn.config.default_group.trim())
        .to_string();
    if !conn.config.has_credentials() || !connector_not_disabled(&settings, "xmatters_enabled") {
        return Ok(XMattersOnCallResult {
            ok: false,
            group: eff_group,
            responders: Vec::new(),
            message: "xMatters REST connector is not configured or disabled in Settings.".into(),
        });
    }
    let g_arg: Vec<String> = if eff_group.is_empty() {
        Vec::new()
    } else {
        vec![eff_group.clone()]
    };
    let res = match tx_override {
        Some(tx) => conn.list_on_call_with(tx, &g_arg, Some(10)).await,
        None => conn.list_on_call(&g_arg, Some(10)).await,
    };
    match res {
        Ok(shifts) => {
            let resolved_group = if !eff_group.is_empty() {
                eff_group
            } else {
                shifts
                    .first()
                    .map(|s| s.group_name.clone())
                    .unwrap_or_default()
            };
            let responders = flatten_on_call_shifts(&shifts);
            let tail = if resolved_group.is_empty() {
                String::new()
            } else {
                format!(" for {resolved_group}")
            };
            Ok(XMattersOnCallResult {
                ok: true,
                group: redact_secrets(&resolved_group),
                message: redact_secrets(&format!(
                    "Loaded {} active on-call responder(s){tail}.",
                    responders.len()
                )),
                responders,
            })
        }
        Err(e) => Ok(XMattersOnCallResult {
            ok: false,
            group: redact_secrets(&eff_group),
            responders: Vec::new(),
            message: format!(
                "xMatters on-call lookup failed: {}",
                redact_secrets(&e.to_string())
            ),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn page_on_call_xmatters_with_transport(
    state: &AppState,
    alert_id: String,
    target_group: Option<String>,
    summary: String,
    priority: String,
    create_incident: bool,
    confirmed: Option<bool>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<XMattersPageResult, String> {
    let clean_id = alert_id.trim().to_string();
    let actor = resolve_verified_actor(state, "xmatters_on_call_paged", &clean_id).await?;
    if clean_id.is_empty() {
        return Err("Validation error: alert_id cannot be empty.".into());
    }
    let clean_sum = redact_secrets(summary.trim());
    if clean_sum.is_empty() {
        return Err("Validation error: summary cannot be empty.".into());
    }
    if confirmed != Some(true) {
        let msg = "Confirmation required: paging xMatters on-call responders requires explicit confirmation.".to_string();
        log_trio_audit(
            state,
            &actor,
            "xmatters_on_call_paged",
            &clean_id,
            "denied",
            &msg,
        )
        .await;
        return Err(msg);
    }

    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let conn = build_xmatters_connector(&settings, &secrets);
    let has_rest = conn.config.has_credentials();
    let has_flow = !conn.config.flow_trigger_url.trim().is_empty();
    if (!has_rest && !has_flow) || !connector_not_disabled(&settings, "xmatters_enabled") {
        let msg = "xMatters connector is not configured or disabled in Settings.".to_string();
        log_trio_audit(
            state,
            &actor,
            "xmatters_on_call_paged",
            &clean_id,
            "not_configured",
            &msg,
        )
        .await;
        return Ok(XMattersPageResult {
            ok: false,
            id: String::new(),
            status: String::new(),
            message: msg,
            on_call_summary: String::new(),
        });
    }

    let eff_group = target_group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| conn.config.default_group.trim())
        .to_string();
    let xm_sev = map_priority_to_xm_severity(&priority);

    let (oc_sum, resolvers) = if has_rest {
        let g = if eff_group.is_empty() {
            Vec::new()
        } else {
            vec![eff_group.clone()]
        };
        let shifts = match tx_override {
            Some(tx) => conn
                .list_on_call_with(tx, &g, Some(5))
                .await
                .unwrap_or_default(),
            None => conn.list_on_call(&g, Some(5)).await.unwrap_or_default(),
        };
        let resp = flatten_on_call_shifts(&shifts);
        let names: Vec<String> = resp.iter().take(4).map(|r| r.name.clone()).collect();
        let targets: Vec<String> = resp
            .iter()
            .filter(|r| !r.target_name.is_empty())
            .take(5)
            .map(|r| r.target_name.clone())
            .collect();
        let label = if names.is_empty() {
            eff_group.clone()
        } else if eff_group.is_empty() {
            names.join(", ")
        } else {
            format!("{eff_group}: {}", names.join(", "))
        };
        (label, targets)
    } else {
        (eff_group.clone(), Vec::new())
    };

    let page_res: Result<(String, String, String), String> = if !create_incident && has_flow {
        let req = XMattersFlowTriggerRequest {
            summary: clean_sum.clone(),
            description: format!("SOCLens alert {clean_id} paged by {actor}: {clean_sum}"),
            severity: xm_sev.into(),
            recipients: if eff_group.is_empty() {
                resolvers
            } else {
                vec![eff_group.clone()]
            },
            alert_id: Some(clean_id.clone()),
            trigger_url_override: None,
        };
        let res = match tx_override {
            Some(tx) => conn.trigger_flow_alert_with(tx, &req).await,
            None => conn.trigger_flow_alert(&req).await,
        };
        res.map(|t| {
            let id = if t.request_id.is_empty() {
                "flow-accepted".into()
            } else {
                t.request_id
            };
            (
                id.clone(),
                "ACTIVE".into(),
                format!("Triggered xMatters flow alert ({id})."),
            )
        })
        .map_err(|e| redact_secrets(&e.to_string()))
    } else {
        let req = XMattersCreateIncidentRequest {
            summary: clean_sum.clone(),
            description: format!("SOCLens alert {clean_id} paged by {actor}: {clean_sum}"),
            severity: xm_sev.into(),
            resolver_target_names: resolvers,
            ..XMattersCreateIncidentRequest::default()
        };
        let res = match tx_override {
            Some(tx) => conn.create_incident_with(tx, &req).await,
            None => conn.create_incident(&req).await,
        };
        res.map(|inc| {
            let id = if !inc.incident_id.is_empty() {
                inc.incident_id
            } else {
                inc.id
            };
            let st = if inc.status.is_empty() {
                "OPEN".into()
            } else {
                inc.status
            };
            (
                id.clone(),
                st,
                format!("Created xMatters incident {id} ({xm_sev})."),
            )
        })
        .map_err(|e| redact_secrets(&e.to_string()))
    };

    match page_res {
        Ok((id, status, message)) => {
            log_trio_audit(
                state,
                &actor,
                "xmatters_on_call_paged",
                &clean_id,
                "ok",
                &format!(
                    "group={eff_group} id={id} priority={priority} create_incident={create_incident} summary={clean_sum}"
                ),
            )
            .await;
            Ok(XMattersPageResult {
                ok: true,
                id: redact_secrets(&id),
                status,
                message: redact_secrets(&message),
                on_call_summary: redact_secrets(&oc_sum),
            })
        }
        Err(err) => {
            let msg = format!("xMatters page failed: {err}");
            log_trio_audit(
                state,
                &actor,
                "xmatters_on_call_paged",
                &clean_id,
                "error",
                &msg,
            )
            .await;
            Ok(XMattersPageResult {
                ok: false,
                id: String::new(),
                status: String::new(),
                message: msg,
                on_call_summary: redact_secrets(&oc_sum),
            })
        }
    }
}
