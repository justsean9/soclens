//! Open SIEM, CTI/IR, Identity/Edge/AppSec, and Commercial-7 upstream closeout writebacks.

use crate::commands::closeout_containment::execute_provider_containment_with_transport;
use crate::commands::closeout_top25::{
    extra_str, find_agent_id, json_ptr_str, need_confirm, wb_res,
};
use crate::commands::connectors_extra::connector_not_disabled;
use crate::commands::connectors_top25::{
    build_cloudflare_connector, build_cortex_xdr_connector, build_crowdstrike_connector,
    build_dfir_iris_connector, build_elastic_security_connector, build_github_security_connector,
    build_jira_cloud_connector, build_misp_connector, build_ms_defender_xdr_connector,
    build_ms_sentinel_connector, build_okta_connector, build_opencti_connector,
    build_opensearch_siem_connector, build_reqwest_transport, build_wiz_connector,
    dfir_iris_has_creds, elastic_has_auth, misp_has_creds, ms_sentinel_has_arm,
    opensearch_has_creds,
};
use crate::state::AppState;
use serde_json::Value;
use soclens_connectors::misp::{MISP_SIGHTING_FALSE_POSITIVE, MISP_SIGHTING_POSITIVE};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::{AlertQueueItem, AlertSource, ConnectorSettings};
use std::collections::HashMap;

fn local_msg(reason: &str) -> (bool, String) {
    (false, format!("Saved locally ({reason})."))
}

fn not_cfg(lbl: &str) -> (bool, String) {
    local_msg(&format!("{lbl} not configured"))
}

fn parse_github_ext_id(ext_id: &str) -> Option<(&str, u64)> {
    let (kind, num_s) = ext_id.trim().split_once(':')?;
    let num = num_s.trim().parse::<u64>().ok()?;
    (num > 0).then_some((kind.trim(), num))
}

pub(crate) fn map_github_reason(kind: &str, act: &str, disp: &str) -> &'static str {
    match kind {
        "dependabot" => match act {
            "dismiss_tolerable_risk" => "tolerable_risk",
            _ => "inaccurate",
        },
        "code_scanning" => match act {
            "dismiss_tolerable_risk" => "won't fix",
            _ => "false positive",
        },
        _ => match act {
            "resolve_revoked" => "revoked",
            "dismiss_tolerable_risk" => "wont_fix",
            _ if disp == "true_positive" => "revoked",
            _ => "false_positive",
        },
    }
}

fn github_reason_needs_confirm(reason: &str) -> bool {
    matches!(reason, "tolerable_risk" | "won't fix" | "wont_fix")
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_siem_cti_ir(
    s: &ConnectorSettings,
    sec: &HashMap<String, String>,
    alert: &AlertQueueItem,
    act: &str,
    st: &str,
    disp: &str,
    note: &str,
    extra: Option<&Value>,
    confirmed: bool,
) -> (bool, String) {
    let ext = alert.external_id.trim();
    match &alert.source {
        AlertSource::ElasticSecurity => {
            let c = build_elastic_security_connector(s, sec);
            let ok = !c.config.kibana_url.trim().is_empty()
                && elastic_has_auth(&c)
                && connector_not_disabled(s, "elastic_enabled")
                && !ext.is_empty();
            if !ok {
                return not_cfg("Elastic Security Kibana");
            }
            let tgt = match (act, st) {
                ("acknowledge_signal", _) | (_, "acknowledged") => "acknowledged",
                (_, "in_progress" | "in-progress") => "in-progress",
                (_, "open" | "new") => "open",
                _ => "closed",
            };
            let tx = build_reqwest_transport(s, c.config.verify_ssl);
            let opt = (!note.is_empty()).then_some(note);
            let r = c
                .update_alert_status_with_transport(&[ext.into()], tgt, opt, &tx)
                .await;
            wb_res("Elastic Security", r)
        }
        AlertSource::OpenSearchSiem => {
            let c = build_opensearch_siem_connector(s, sec);
            let det = extra_str(extra, "detector_id")
                .or_else(|| json_ptr_str(&alert.raw_json, "/detector_id"))
                .or_else(|| {
                    alert.evidence.as_ref()?.facts.iter().find_map(|f| {
                        (f.label == "Detector ID" && !f.value.trim().is_empty())
                            .then(|| f.value.trim().into())
                    })
                });
            if !opensearch_has_creds(&c)
                || !connector_not_disabled(s, "opensearch_enabled")
                || ext.is_empty()
            {
                not_cfg("OpenSearch Security Analytics")
            } else if let Some(det_id) = det {
                let tx = build_reqwest_transport(s, c.config.verify_ssl);
                let r = c
                    .acknowledge_alerts_with_transport(&det_id, &[ext.into()], &tx)
                    .await;
                wb_res("OpenSearch", r)
            } else {
                local_msg("OpenSearch detector_id missing on alert")
            }
        }
        AlertSource::Misp => {
            let stype = if act == "add_false_positive_sighting" || disp == "false_positive" {
                MISP_SIGHTING_FALSE_POSITIVE
            } else {
                MISP_SIGHTING_POSITIVE
            };
            if stype == MISP_SIGHTING_FALSE_POSITIVE && !confirmed {
                return need_confirm("MISP false-positive sighting");
            }
            let c = build_misp_connector(s, sec);
            if !misp_has_creds(&c) || !connector_not_disabled(s, "misp_enabled") {
                return not_cfg("MISP");
            }
            let target = extra_str(extra, "target")
                .or_else(|| alert.entities.first().cloned())
                .unwrap_or_else(|| ext.into());
            if target.trim().is_empty() {
                return local_msg("MISP sighting target missing");
            }
            let tx = build_reqwest_transport(s, c.config.verify_ssl);
            wb_res(
                "MISP",
                c.add_sighting_with_transport(&target, stype, &tx).await,
            )
        }
        AlertSource::OpenCti => {
            let c = build_opencti_connector(s, sec);
            if !c.config.has_credentials()
                || !connector_not_disabled(s, "opencti_enabled")
                || ext.is_empty()
            {
                return not_cfg("OpenCTI");
            }
            let eff = if act == "close_false_positive" || disp == "false_positive" {
                "close_false_positive"
            } else {
                "close_true_positive"
            };
            let r = c
                .writeback_closeout_with_transport(ext, eff, note, &c.transport())
                .await;
            wb_res("OpenCTI", r)
        }
        AlertSource::DfirIris => {
            let c = build_dfir_iris_connector(s, sec);
            if !dfir_iris_has_creds(&c)
                || !connector_not_disabled(s, "dfir_iris_enabled")
                || ext.is_empty()
            {
                return not_cfg("DFIR-IRIS");
            }
            let tx = build_reqwest_transport(s, c.config.verify_ssl);
            if act == "escalate_to_case" {
                if !confirmed {
                    return need_confirm("DFIR-IRIS case escalation");
                }
                let r = c
                    .escalate_alert_to_case_with_transport(ext, &alert.title, &alert.entities, &tx)
                    .await;
                wb_res("DFIR-IRIS", r)
            } else {
                let st_id = match st {
                    "new" => 2,
                    "in_progress" => 3,
                    "escalated" => 4,
                    _ => 6,
                };
                wb_res(
                    "DFIR-IRIS",
                    c.update_alert_status_with_transport(ext, st_id, note, &tx)
                        .await,
                )
            }
        }
        AlertSource::JiraCloud => {
            let c = build_jira_cloud_connector(s, sec);
            if !c.config.has_credentials()
                || !connector_not_disabled(s, "jira_enabled")
                || ext.is_empty()
            {
                return not_cfg("Jira Cloud");
            }
            if act == "add_comment" {
                let body = if note.is_empty() {
                    "SOCLens triage update"
                } else {
                    note
                };
                wb_res("Jira Cloud", c.add_comment(ext, body).await)
            } else {
                if !note.is_empty() {
                    let _ = c.add_comment(ext, note).await;
                }
                let tgt = extra_str(extra, "transition").unwrap_or_else(|| {
                    if st == "in_progress" {
                        "In Progress"
                    } else {
                        "Done"
                    }
                    .into()
                });
                wb_res("Jira Cloud", c.transition_issue(ext, &tgt).await)
            }
        }
        _ => (false, "Saved locally.".into()),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_okta(
    s: &ConnectorSettings,
    sec: &HashMap<String, String>,
    alert: &AlertQueueItem,
    act: &str,
    disp: &str,
    note: &str,
    extra: Option<&Value>,
    confirmed: bool,
) -> (bool, String) {
    let eff = match act {
        "revoke_sessions" | "suspend_user" | "close_true_positive" | "close_false_positive" => act,
        _ if disp == "false_positive" => "close_false_positive",
        _ => "close_true_positive",
    };
    if matches!(eff, "revoke_sessions" | "suspend_user") && !confirmed {
        return need_confirm(&format!("Okta {eff}"));
    }
    let c = build_okta_connector(s, sec);
    if !c.config.has_credentials() || !connector_not_disabled(s, "okta_enabled") {
        return not_cfg("Okta");
    }
    let uid = extra_str(extra, "user_id")
        .or_else(|| json_ptr_str(&alert.raw_json, "/actor/id"))
        .or_else(|| {
            alert.evidence.as_ref()?.observables.iter().find_map(|o| {
                (o.kind == "user_id" && !o.value.trim().is_empty()).then(|| o.value.clone())
            })
        });
    wb_res(
        "Okta",
        c.writeback_closeout(eff, uid.as_deref(), note).await,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_cloudflare(
    state: &AppState,
    s: &ConnectorSettings,
    sec: &HashMap<String, String>,
    alert: &AlertQueueItem,
    act: &str,
    disp: &str,
    note: &str,
    extra: Option<&Value>,
    confirmed: bool,
    actor: &str,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> (bool, String) {
    let eff = match act {
        "block_ip" | "unblock_ip" | "close_true_positive" | "close_false_positive" => act,
        _ if disp == "false_positive" => "close_false_positive",
        _ => "close_true_positive",
    };
    if matches!(eff, "block_ip" | "unblock_ip") {
        return execute_provider_containment_with_transport(
            state,
            s,
            sec,
            alert,
            eff,
            note,
            extra,
            confirmed,
            actor,
            tx_override,
        )
        .await;
    }
    let c = build_cloudflare_connector(s, sec);
    if !c.config.has_credentials() || !connector_not_disabled(s, "cloudflare_enabled") {
        return not_cfg("Cloudflare");
    }
    wb_res("Cloudflare", c.writeback_closeout(eff, None, note).await)
}

pub(crate) async fn dispatch_github(
    s: &ConnectorSettings,
    sec: &HashMap<String, String>,
    alert: &AlertQueueItem,
    act: &str,
    disp: &str,
    note: &str,
    confirmed: bool,
) -> (bool, String) {
    if act == "dismiss_tolerable_risk" && !confirmed {
        return need_confirm("GitHub risk-acceptance dismissal");
    }
    let Some((kind, num)) = parse_github_ext_id(&alert.external_id) else {
        return local_msg("GitHub alert external_id must be '<kind>:<number>'");
    };
    let reason = map_github_reason(kind, act, disp);
    if github_reason_needs_confirm(reason) && !confirmed {
        return need_confirm("GitHub risk-acceptance dismissal");
    }
    let c = build_github_security_connector(s, sec);
    if !c.config.has_credentials() || !connector_not_disabled(s, "github_enabled") {
        return not_cfg("GitHub Security");
    }
    let r = c.dismiss_alert(kind, num, reason, note).await;
    wb_res("GitHub Security", r)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_commercial(
    state: &AppState,
    s: &ConnectorSettings,
    sec: &HashMap<String, String>,
    alert: &AlertQueueItem,
    act: &str,
    status: &str,
    disposition: &str,
    note: &str,
    extra: Option<&Value>,
    confirmed: bool,
    actor: &str,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> (bool, String) {
    let ext = alert.external_id.trim();
    let opt = (!note.is_empty()).then_some(note);
    match &alert.source {
        AlertSource::CrowdStrike => {
            let c = build_crowdstrike_connector(s, sec);
            if !c.config.has_credentials() || !connector_not_disabled(s, "crowdstrike_enabled") {
                return not_cfg("CrowdStrike");
            }
            if matches!(act, "contain_host" | "lift_containment") {
                if !confirmed {
                    return need_confirm(&format!("CrowdStrike {act}"));
                }
                let Some(did) = find_agent_id(alert, extra, &["device_id"]) else {
                    return local_msg("CrowdStrike device_id missing");
                };
                wb_res(
                    "CrowdStrike",
                    c.host_containment(&did, act == "contain_host").await,
                )
            } else if ext.is_empty() {
                local_msg("CrowdStrike alert ID missing")
            } else {
                wb_res(
                    "CrowdStrike",
                    c.update_alert_status(&[ext.into()], status, opt).await,
                )
            }
        }
        AlertSource::MicrosoftDefenderXdr => {
            if matches!(act, "block_email_sender" | "unblock_email_sender") {
                return execute_provider_containment_with_transport(
                    state,
                    s,
                    sec,
                    alert,
                    act,
                    note,
                    extra,
                    confirmed,
                    actor,
                    tx_override,
                )
                .await;
            }
            let c = build_ms_defender_xdr_connector(s, sec);
            if !c.config.has_credentials() || !connector_not_disabled(s, "ms_defender_enabled") {
                return not_cfg("Microsoft Defender XDR");
            }
            if matches!(act, "isolate_machine" | "unisolate_machine") {
                if !confirmed {
                    return need_confirm(&format!("Defender XDR {act}"));
                }
                let Some(mid) = find_agent_id(alert, extra, &["machine_id"]) else {
                    return local_msg("Defender machine_id missing");
                };
                let why = opt.unwrap_or("SOCLens response action");
                wb_res(
                    "Defender XDR",
                    c.isolate_machine(&mid, act == "isolate_machine", why).await,
                )
            } else if ext.is_empty() {
                local_msg("Defender incident ID missing")
            } else {
                let det = extra_str(extra, "determination");
                let r = c
                    .update_incident(ext, status, Some(disposition), det.as_deref(), opt)
                    .await;
                wb_res("Defender XDR", r)
            }
        }
        AlertSource::MicrosoftSentinel => {
            let c = build_ms_sentinel_connector(s, sec);
            if !ms_sentinel_has_arm(&c)
                || !connector_not_disabled(s, "ms_sentinel_enabled")
                || ext.is_empty()
            {
                return not_cfg("Microsoft Sentinel");
            }
            let rsn = extra_str(extra, "classification_reason");
            let r = c
                .update_incident_closeout(ext, status, Some(disposition), rsn.as_deref(), opt)
                .await;
            wb_res("Microsoft Sentinel", r)
        }
        AlertSource::CortexXdr => {
            let c = build_cortex_xdr_connector(s, sec);
            if !c.config.has_credentials() || !connector_not_disabled(s, "cortex_xdr_enabled") {
                return not_cfg("Cortex XDR");
            }
            if matches!(act, "isolate_endpoint" | "unisolate_endpoint") {
                if !confirmed {
                    return need_confirm(&format!("Cortex XDR {act}"));
                }
                let Some(eid) = find_agent_id(alert, extra, &["endpoint_id"]) else {
                    return local_msg("Cortex endpoint_id missing");
                };
                wb_res(
                    "Cortex XDR",
                    c.isolate_endpoint(&eid, act == "isolate_endpoint").await,
                )
            } else if ext.is_empty() {
                local_msg("Cortex incident_id missing")
            } else {
                let xst = match act {
                    "resolve_false_positive" => "resolved_false_positive",
                    "resolve_threat_handled" => "resolved_threat_handled",
                    _ => status,
                };
                wb_res("Cortex XDR", c.update_incident(ext, xst, opt).await)
            }
        }
        AlertSource::Wiz => {
            let c = build_wiz_connector(s, sec);
            if !c.config.has_credentials()
                || !connector_not_disabled(s, "wiz_enabled")
                || ext.is_empty()
            {
                return not_cfg("Wiz");
            }
            let target = if act == "reject_issue" || status.eq_ignore_ascii_case("rejected") {
                if !confirmed {
                    return need_confirm("Wiz issue rejection");
                }
                "REJECTED"
            } else if act == "mark_in_progress" || status.eq_ignore_ascii_case("in_progress") {
                "IN_PROGRESS"
            } else if status.eq_ignore_ascii_case("resolved") {
                return local_msg("Wiz RESOLVED status is scan-managed");
            } else {
                status
            };
            wb_res("Wiz", c.update_issue(ext, target, opt).await)
        }
        AlertSource::TenableVm => local_msg("Tenable VM findings are scan-verified"),
        AlertSource::ProofpointTap => local_msg("Proofpoint TAP SIEM v2 is read-only"),
        _ => (false, "Saved locally.".into()),
    }
}
