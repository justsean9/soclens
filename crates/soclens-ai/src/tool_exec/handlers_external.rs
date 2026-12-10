use super::handlers_core_extra::s1_empty_out;
use super::helpers::{
    arg_first_str, arg_limit, arg_str, blocked_out, err_out, not_configured_out, ok_out,
    osint_api_keys, secret_str, verify_ssl_flag,
};
use super::{tenant_matches_scope, ToolExecutionOutput};
use crate::orchestrator::ChatTurnParams;
use serde_json::{json, Value};
use soclens_connectors::http_client::validate_external_ioc_target;
use soclens_connectors::osint::lookup_ioc_across_16_feeds_with_http_options;
use soclens_connectors::recorded_future::RecordedFutureConnector;
use soclens_connectors::sentinelone::{
    build_s1_threat_timeline_payload, S1ActivityFilter, S1TenantScope, SentinelOneConnector,
};
use soclens_connectors::splunk::{validate_readonly_spl, SplunkConnector};
use soclens_connectors::transport::{HttpJsonTransport, ReqwestTransport};
use soclens_connectors::ConnectorError;
use soclens_core::ioc::{extract_iocs, refang_text, IocKind};
use soclens_core::{AlertQueueItem, SigmaEmbedCard};
use soclens_sigma::convert_sigma_yaml;

pub(crate) fn connector_http_options(params: &ChatTurnParams) -> (Option<&str>, Option<&str>) {
    let ca_bundle = params
        .settings
        .custom_fields
        .get("ca_bundle")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            (!params.settings.splunk_ca_bundle.trim().is_empty())
                .then_some(params.settings.splunk_ca_bundle.as_str())
        });
    let https_proxy = params
        .settings
        .custom_fields
        .get("https_proxy")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty());
    (ca_bundle, https_proxy)
}

/// Strictly filter threat/alert rows to the active tenant scope (+ `global`).
pub fn filter_threats_for_tenant(
    items: Vec<AlertQueueItem>,
    active_tenant: &str,
) -> Vec<AlertQueueItem> {
    items
        .into_iter()
        .filter(|t| tenant_matches_scope(&t.tenant_id, active_tenant))
        .collect()
}

pub(crate) fn infer_rf_entity_type(indicator: &str, explicit: &str) -> &'static str {
    match explicit.trim().to_ascii_lowercase().as_str() {
        "ip" => "ip",
        "domain" => "domain",
        "hash" => "hash",
        "url" => "url",
        "vulnerability" => "vulnerability",
        _ => {
            if indicator.to_ascii_uppercase().starts_with("CVE-") {
                "vulnerability"
            } else if let Some(ioc) = extract_iocs(indicator).into_iter().next() {
                match ioc.kind {
                    IocKind::Ipv4 => "ip",
                    IocKind::Domain | IocKind::Email => "domain",
                    IocKind::Url => "url",
                    IocKind::Sha256 | IocKind::Sha1 | IocKind::Md5 => "hash",
                    IocKind::Cve => "vulnerability",
                }
            } else if indicator.contains('.')
                && indicator.chars().all(|c| c.is_ascii_digit() || c == '.')
            {
                "ip"
            } else {
                "domain"
            }
        }
    }
}

pub(crate) fn rf_connector(params: &ChatTurnParams) -> Option<RecordedFutureConnector> {
    let base = params.settings.rf_base_url.trim();
    let tok = secret_str(params, &["rf_token", "rf_api_token"]);
    if base.is_empty() || tok.is_empty() {
        return None;
    }
    Some(RecordedFutureConnector {
        base_url: base.to_string(),
        api_token: tok,
        verify_ssl: verify_ssl_flag(params, "rf_verify_ssl"),
    })
}

pub(crate) fn splunk_connector(params: &ChatTurnParams) -> Option<SplunkConnector> {
    let base = params.settings.splunk_base_url.trim();
    let tok = secret_str(params, &["splunk_token"]);
    if base.is_empty() || tok.is_empty() {
        return None;
    }
    Some(SplunkConnector {
        base_url: base.to_string(),
        token: tok,
        username: None,
        password: None,
        app: params.settings.custom_fields.get("splunk_app").cloned(),
        verify_ssl: params.settings.splunk_verify_ssl,
        ca_bundle: (!params.settings.splunk_ca_bundle.trim().is_empty())
            .then(|| params.settings.splunk_ca_bundle.clone()),
    })
}

pub(crate) fn s1_connector(params: &ChatTurnParams) -> Option<SentinelOneConnector> {
    let base = params.settings.s1_base_url.trim();
    let tok = secret_str(params, &["s1_token", "s1_api_token"]);
    if base.is_empty() || tok.is_empty() {
        return None;
    }
    Some(SentinelOneConnector {
        base_url: base.to_string(),
        api_token: tok,
        verify_ssl: params.settings.s1_verify_ssl,
    })
}

pub(crate) fn s1_reqwest_transport(
    params: &ChatTurnParams,
    conn: &SentinelOneConnector,
) -> ReqwestTransport {
    let (ca_bundle, https_proxy) = connector_http_options(params);
    ReqwestTransport {
        verify_ssl: conn.verify_ssl,
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
        timeout_secs: 30,
        allow_loopback_http: true,
    }
}

/// Resolve SentinelOne site IDs for `active_tenant` (fails closed on zero matching sites).
pub(crate) async fn resolve_s1_tenant_site_ids(
    conn: &SentinelOneConnector,
    active_tenant: &str,
    tx: &dyn HttpJsonTransport,
) -> Result<S1TenantScope, ConnectorError> {
    conn.resolve_tenant_site_scope(active_tenant, tx).await
}

pub(crate) fn s1_map_err(summary: &str, err: ConnectorError) -> ToolExecutionOutput {
    match err {
        ConnectorError::GuardBlocked(r) => blocked_out(format!("{summary}: {r}"), r),
        ConnectorError::NotConfigured(d) => not_configured_out("SentinelOne", &d),
        other => err_out(summary, other),
    }
}

pub(crate) async fn execute_external_tool(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
) -> ToolExecutionOutput {
    execute_external_tool_inner(params, tool_name, args, None).await
}

#[allow(dead_code)]
pub(crate) async fn execute_external_tool_with_s1_transport(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
    s1_tx: &dyn HttpJsonTransport,
) -> ToolExecutionOutput {
    execute_external_tool_inner(params, tool_name, args, Some(s1_tx)).await
}

async fn run_s1_threat_timeline(
    params: &ChatTurnParams,
    args: &Value,
    s1_tx_override: Option<&dyn HttpJsonTransport>,
) -> ToolExecutionOutput {
    let tid = arg_first_str(args, &["threat_id", "id"]);
    if tid.chars().any(char::is_control) {
        return blocked_out(
            "Blocked invalid SentinelOne threat_id",
            "control characters rejected",
        );
    }
    let Some(c) = s1_connector(params) else {
        return not_configured_out("SentinelOne", "console URL or token required");
    };
    let default_tx = s1_reqwest_transport(params, &c);
    let tx: &dyn HttpJsonTransport = s1_tx_override.unwrap_or(&default_tx);
    let scope = match resolve_s1_tenant_site_ids(&c, &params.tenant_id, tx).await {
        Ok(s) => s,
        Err(e) => return s1_map_err("SentinelOne failed", e),
    };
    if scope.no_matching_sites {
        return s1_empty_out(
            "Fetched 0 SentinelOne threat timeline event(s)",
            json!({ "count": 0, "threats": [], "activities": [], "notes": [], "timeline": [] }),
        );
    }
    let limit = arg_limit(args, 15);
    let raw_threats = match c
        .fetch_threats_for_sites_with_transport(
            "ws_default",
            limit,
            &scope.site_ids,
            &scope.site_tenant_map,
            tx,
        )
        .await
    {
        Ok(t) => t,
        Err(e) => return s1_map_err("SentinelOne failed", e),
    };
    if !tid.is_empty()
        && raw_threats
            .iter()
            .any(|t| t.external_id == tid && !tenant_matches_scope(&t.tenant_id, &params.tenant_id))
    {
        return blocked_out(
            "Blocked cross-tenant SentinelOne threat timeline access",
            "Requested threat is outside the active tenant scope.",
        );
    }
    let threats: Vec<_> = filter_threats_for_tenant(raw_threats, &params.tenant_id)
        .into_iter()
        .filter(|t| tid.is_empty() || t.external_id == tid)
        .collect();
    let act_filter = S1ActivityFilter {
        threat_ids: if tid.is_empty() {
            Vec::new()
        } else {
            vec![tid.clone()]
        },
        site_ids: scope.site_ids.clone(),
        activity_types: Vec::new(),
        limit: Some(limit),
    };
    let activities = match c.fetch_activities_with_transport(&act_filter, tx).await {
        Ok(a) => scope.filter_activities(&params.tenant_id, a),
        Err(e) => return s1_map_err("SentinelOne threat activities failed", e),
    };
    let notes = if !tid.is_empty() {
        match c.list_threat_notes_with_transport(&tid, tx).await {
            Ok(n) => n,
            Err(e) => return s1_map_err("SentinelOne threat notes failed", e),
        }
    } else {
        Vec::new()
    };
    let payload = build_s1_threat_timeline_payload(&threats, &activities, &notes, &tid);
    ok_out(
        format!(
            "Fetched SentinelOne timeline: {} threat(s), {} activity(ies), {} note(s)",
            threats.len(),
            activities.len(),
            notes.len()
        ),
        payload,
    )
}

fn rf_alerts_out(
    label: &str,
    res: Result<Vec<AlertQueueItem>, ConnectorError>,
) -> ToolExecutionOutput {
    match res {
        Ok(items) => ok_out(
            format!("Fetched {} {label}", items.len()),
            json!({ "count": items.len(), "alerts": items.into_iter().map(|a| json!({ "id": a.external_id, "title": a.title, "severity": a.severity, "status": a.status })).collect::<Vec<_>>() }),
        ),
        Err(e) => err_out(format!("{label} error"), e),
    }
}

fn osint_blocked_out(summary: String, result_json: Value) -> ToolExecutionOutput {
    ToolExecutionOutput {
        summary,
        result_json,
        status: "blocked".into(),
        matched_findings: vec![],
        sigma_card: None,
    }
}

async fn execute_external_tool_inner(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
    s1_tx_override: Option<&dyn HttpJsonTransport>,
) -> ToolExecutionOutput {
    let (ca_bundle, https_proxy) = connector_http_options(params);
    match tool_name {
        "osint_lookup_ioc" | "osint_enrich_target" => {
            let ind = arg_str(args, "indicator");
            let bundle = lookup_ioc_across_16_feeds_with_http_options(
                &ind,
                &osint_api_keys(params),
                ca_bundle,
                https_proxy,
            )
            .await;
            let all_blocked =
                !bundle.feeds.is_empty() && bundle.feeds.iter().all(|f| f.status == "blocked");
            if all_blocked {
                let reason = bundle
                    .feeds
                    .first()
                    .map(|f| f.summary.clone())
                    .unwrap_or_else(|| {
                        "Blocked outbound OSINT lookup for non-public target.".into()
                    });
                return if tool_name == "osint_lookup_ioc" {
                    osint_blocked_out(
                        format!("OSINT lookup blocked: {reason}"),
                        json!({ "error": reason, "indicator": bundle.indicator, "kind": bundle.kind, "feeds": bundle.feeds }),
                    )
                } else {
                    osint_blocked_out(
                        format!("Enrichment blocked: {reason}"),
                        json!({ "error": reason, "osint": bundle, "recorded_future": Value::Null }),
                    )
                };
            }
            if tool_name == "osint_lookup_ioc" {
                let ok_count = bundle.feeds.iter().filter(|f| f.status == "ok").count();
                return ToolExecutionOutput {
                    summary: format!(
                        "Checked 16 OSINT feeds for {} ({ok_count} responded)",
                        bundle.indicator
                    ),
                    result_json: json!({ "indicator": bundle.indicator, "kind": bundle.kind, "feeds": bundle.feeds }),
                    status: "ok".into(),
                    matched_findings: vec![format!("{} ({})", bundle.indicator, bundle.kind)],
                    sigma_card: None,
                };
            }
            let refanged = refang_text(&ind);
            let etype = infer_rf_entity_type(&refanged, "");
            let rf = match (
                validate_external_ioc_target(&refanged, Some(etype)),
                rf_connector(params),
            ) {
                (Ok(()), Some(c)) => c
                    .lookup_entity_with_http_options(etype, &refanged, ca_bundle, https_proxy)
                    .await
                    .ok(),
                _ => None,
            };
            ToolExecutionOutput {
                summary: format!("OSINT + RF enrichment for {}", bundle.indicator),
                result_json: json!({ "osint": bundle, "recorded_future": rf }),
                status: "ok".into(),
                matched_findings: vec![bundle.indicator],
                sigma_card: None,
            }
        }
        "rf_lookup_ioc_or_cve" => {
            let refanged = refang_text(&arg_str(args, "indicator"));
            let etype = infer_rf_entity_type(&refanged, &arg_str(args, "entity_type"));
            if let Err(e) = validate_external_ioc_target(&refanged, Some(etype)) {
                return blocked_out(format!("RF lookup blocked: {e}"), e);
            }
            let Some(c) = rf_connector(params) else {
                return not_configured_out("Recorded Future", "URL or token required");
            };
            match c
                .lookup_entity_with_http_options(etype, &refanged, ca_bundle, https_proxy)
                .await
            {
                Ok(res) => ToolExecutionOutput {
                    summary: format!("RF {etype} lookup for {refanged}: score {}", res.risk_score),
                    result_json: json!(res),
                    status: "ok".into(),
                    matched_findings: vec![format!("{refanged} (RF {})", res.risk_score)],
                    sigma_card: None,
                },
                Err(e) => err_out("RF lookup failed", e),
            }
        }
        "rf_search_alerts" | "rf_search_playbook_alerts" => {
            let Some(c) = rf_connector(params) else {
                return not_configured_out("Recorded Future", "URL or token required");
            };
            let lim = arg_limit(args, 15);
            if tool_name == "rf_search_alerts" {
                rf_alerts_out(
                    "Recorded Future alert(s)",
                    c.fetch_alerts_with_http_options("ws_default", lim, ca_bundle, https_proxy)
                        .await,
                )
            } else {
                rf_alerts_out(
                    "RF playbook alert(s)",
                    c.fetch_playbook_alerts_with_http_options(
                        "ws_default",
                        lim,
                        ca_bundle,
                        https_proxy,
                    )
                    .await,
                )
            }
        }
        "splunk_search" | "splunk_list_indexes" => {
            let Some(c) = splunk_connector(params) else {
                return not_configured_out("Splunk", "URL or token required");
            };
            let app = c.app.clone();
            let (spl, lim, to) = if tool_name == "splunk_list_indexes" {
                (
                    "| eventcount summarize=false index=* | dedup index | table index, count"
                        .into(),
                    100,
                    15,
                )
            } else {
                (arg_str(args, "spl"), 50, 20)
            };
            let earliest = arg_str(args, "earliest");
            let earliest_ref = if earliest.is_empty() || tool_name == "splunk_list_indexes" {
                "-24h"
            } else {
                earliest.as_str()
            };
            match c
                .oneshot_search_with_http_options(
                    &spl,
                    earliest_ref,
                    "now",
                    lim,
                    app.as_deref(),
                    to,
                    https_proxy,
                )
                .await
            {
                Ok(res) if tool_name == "splunk_list_indexes" => ok_out(
                    format!("Listed {} Splunk index(es)", res.results.len()),
                    json!({ "indexes": res.results }),
                ),
                Ok(res) => ok_out(
                    format!("Splunk returned {} row(s)", res.results.len()),
                    json!({ "row_count": res.results.len(), "rows": res.results }),
                ),
                Err(e) => err_out(
                    if tool_name == "splunk_list_indexes" {
                        "Splunk index list failed"
                    } else {
                        "Splunk search failed"
                    },
                    e,
                ),
            }
        }
        "spl_readonly_guard" => {
            let spl = arg_str(args, "spl");
            match validate_readonly_spl(&spl) {
                Ok(safe) => ok_out(
                    "Read-only SPL validated",
                    json!({ "ok": true, "normalized_spl": safe }),
                ),
                Err(e) => blocked_out(format!("SPL blocked: {e}"), e),
            }
        }
        "s1_get_threat_timeline" => run_s1_threat_timeline(params, args, s1_tx_override).await,
        "sigma_convert_rule" => {
            let yaml = arg_str(args, "yaml");
            match convert_sigma_yaml(&yaml, &params.sigma_profile) {
                Ok(mut res) if !res.is_empty() => {
                    let first = res.remove(0);
                    let card = SigmaEmbedCard {
                        title: first.title.clone(),
                        pipeline: params.sigma_profile.pipeline.clone(),
                        spl: first.spl.clone(),
                        cim_tstats: first.cim_tstats.clone(),
                        savedsearch: first.savedsearch_stanza.clone(),
                        s1ql: first.s1ql.clone(),
                    };
                    ToolExecutionOutput {
                        summary: format!("Converted Sigma rule '{}'", first.title),
                        result_json: json!({ "title": first.title, "spl": first.spl, "cim_tstats": first.cim_tstats, "s1ql": first.s1ql }),
                        status: "ok".into(),
                        matched_findings: vec![],
                        sigma_card: Some(card),
                    }
                }
                Ok(_) => err_out(
                    "No Sigma rule documents found",
                    "No Sigma documents in YAML.",
                ),
                Err(e) => err_out("Sigma conversion error", e),
            }
        }
        other => err_out(format!("Unknown tool `{other}`"), "not implemented"),
    }
}
