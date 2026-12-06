use super::helpers::{
    arg_limit, arg_str, blocked_out, err_out, not_configured_out, ok_out, osint_api_keys,
};
use super::{tenant_matches_scope, ToolExecutionOutput};
use crate::orchestrator::ChatTurnParams;
use serde_json::{json, Value};
use soclens_connectors::http_client::validate_external_ioc_target;
use soclens_connectors::osint::lookup_ioc_across_16_feeds_with_http_options;
use soclens_connectors::recorded_future::RecordedFutureConnector;
use soclens_connectors::sentinelone::SentinelOneConnector;
use soclens_connectors::splunk::{validate_readonly_spl, SplunkConnector};
use soclens_core::ioc::{extract_iocs, refang_text, IocKind};
use soclens_core::{AlertQueueItem, SigmaEmbedCard};
use soclens_sigma::convert_sigma_yaml;
use std::collections::HashMap;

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
    let tok = params
        .secrets
        .get("rf_token")
        .or_else(|| params.secrets.get("rf_api_token"))
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if base.is_empty() || tok.is_empty() {
        return None;
    }
    let verify_ssl = params
        .settings
        .custom_fields
        .get("rf_verify_ssl")
        .map(|v| !v.eq_ignore_ascii_case("false") && v != "0")
        .unwrap_or(true);
    Some(RecordedFutureConnector {
        base_url: base.to_string(),
        api_token: tok.to_string(),
        verify_ssl,
    })
}

pub(crate) fn splunk_connector(params: &ChatTurnParams) -> Option<SplunkConnector> {
    let base = params.settings.splunk_base_url.trim();
    let tok = params
        .secrets
        .get("splunk_token")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if base.is_empty() || tok.is_empty() {
        return None;
    }
    Some(SplunkConnector {
        base_url: base.to_string(),
        token: tok.to_string(),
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
    let tok = params
        .secrets
        .get("s1_token")
        .or_else(|| params.secrets.get("s1_api_token"))
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if base.is_empty() || tok.is_empty() {
        return None;
    }
    Some(SentinelOneConnector {
        base_url: base.to_string(),
        api_token: tok.to_string(),
        verify_ssl: params.settings.s1_verify_ssl,
    })
}

pub(crate) async fn execute_external_tool(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
) -> ToolExecutionOutput {
    let (ca_bundle, https_proxy) = connector_http_options(params);
    match tool_name {
        "osint_lookup_ioc" => {
            let ind = arg_str(args, "indicator");
            let osint_keys = osint_api_keys(params);
            let bundle = lookup_ioc_across_16_feeds_with_http_options(
                &ind,
                &osint_keys,
                ca_bundle,
                https_proxy,
            )
            .await;
            if !bundle.feeds.is_empty() && bundle.feeds.iter().all(|f| f.status == "blocked") {
                let reason = bundle
                    .feeds
                    .first()
                    .map(|f| f.summary.clone())
                    .unwrap_or_else(|| {
                        "Blocked outbound OSINT lookup for non-public target.".into()
                    });
                return ToolExecutionOutput {
                    summary: format!("OSINT lookup blocked: {reason}"),
                    result_json: json!({
                        "error": reason,
                        "indicator": bundle.indicator,
                        "kind": bundle.kind,
                        "feeds": bundle.feeds,
                    }),
                    status: "blocked".into(),
                    matched_findings: vec![],
                    sigma_card: None,
                };
            }
            let ok_count = bundle.feeds.iter().filter(|f| f.status == "ok").count();
            ToolExecutionOutput {
                summary: format!(
                    "Checked 16 OSINT feeds for {} ({ok_count} responded)",
                    bundle.indicator
                ),
                result_json: json!({
                    "indicator": bundle.indicator,
                    "kind": bundle.kind,
                    "feeds": bundle.feeds
                }),
                status: "ok".into(),
                matched_findings: vec![format!("{} ({})", bundle.indicator, bundle.kind)],
                sigma_card: None,
            }
        }
        "osint_enrich_target" => {
            let ind = arg_str(args, "indicator");
            let osint_keys = osint_api_keys(params);
            let bundle = lookup_ioc_across_16_feeds_with_http_options(
                &ind,
                &osint_keys,
                ca_bundle,
                https_proxy,
            )
            .await;
            if !bundle.feeds.is_empty() && bundle.feeds.iter().all(|f| f.status == "blocked") {
                let reason = bundle
                    .feeds
                    .first()
                    .map(|f| f.summary.clone())
                    .unwrap_or_else(|| "Blocked outbound enrichment for non-public target.".into());
                return ToolExecutionOutput {
                    summary: format!("Enrichment blocked: {reason}"),
                    result_json: json!({
                        "error": reason,
                        "osint": bundle,
                        "recorded_future": Value::Null,
                    }),
                    status: "blocked".into(),
                    matched_findings: vec![],
                    sigma_card: None,
                };
            }
            let refanged = refang_text(&ind);
            let etype = infer_rf_entity_type(&refanged, "");
            let rf = if validate_external_ioc_target(&refanged, Some(etype)).is_ok() {
                match rf_connector(params) {
                    Some(c) => c
                        .lookup_entity_with_http_options(etype, &refanged, ca_bundle, https_proxy)
                        .await
                        .ok(),
                    None => None,
                }
            } else {
                None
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
            let ind = arg_str(args, "indicator");
            let refanged = refang_text(&ind);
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
        "rf_search_alerts" => {
            let limit = arg_limit(args, 15);
            let Some(c) = rf_connector(params) else {
                return not_configured_out("Recorded Future", "URL or token required");
            };
            match c
                .fetch_alerts_with_http_options("ws_default", limit, ca_bundle, https_proxy)
                .await
            {
                Ok(items) => ok_out(
                    format!("Fetched {} Recorded Future alert(s)", items.len()),
                    json!({ "count": items.len(), "alerts": items.into_iter().map(|a| json!({ "id": a.external_id, "title": a.title, "severity": a.severity, "status": a.status })).collect::<Vec<_>>() }),
                ),
                Err(e) => err_out("RF alerts error", e),
            }
        }
        "rf_search_playbook_alerts" => {
            let limit = arg_limit(args, 15);
            let Some(c) = rf_connector(params) else {
                return not_configured_out("Recorded Future", "URL or token required");
            };
            match c
                .fetch_playbook_alerts_with_http_options(
                    "ws_default",
                    limit,
                    ca_bundle,
                    https_proxy,
                )
                .await
            {
                Ok(items) => ok_out(
                    format!("Fetched {} RF playbook alert(s)", items.len()),
                    json!({ "count": items.len(), "alerts": items.into_iter().map(|a| json!({ "id": a.external_id, "title": a.title, "severity": a.severity, "status": a.status })).collect::<Vec<_>>() }),
                ),
                Err(e) => err_out("RF playbook error", e),
            }
        }
        "splunk_search" => {
            let spl = arg_str(args, "spl");
            let earliest = arg_str(args, "earliest");
            let earliest_ref = if earliest.is_empty() {
                "-24h"
            } else {
                earliest.as_str()
            };
            let Some(c) = splunk_connector(params) else {
                return not_configured_out("Splunk", "URL or token required");
            };
            let app = c.app.clone();
            match c
                .oneshot_search_with_http_options(
                    &spl,
                    earliest_ref,
                    "now",
                    50,
                    app.as_deref(),
                    20,
                    https_proxy,
                )
                .await
            {
                Ok(res) => ok_out(
                    format!("Splunk returned {} row(s)", res.results.len()),
                    json!({ "row_count": res.results.len(), "rows": res.results }),
                ),
                Err(e) => err_out("Splunk search failed", e),
            }
        }
        "splunk_list_indexes" => {
            let Some(c) = splunk_connector(params) else {
                return not_configured_out("Splunk", "URL or token required");
            };
            let app = c.app.clone();
            match c
                .oneshot_search_with_http_options(
                    "| eventcount summarize=false index=* | dedup index | table index, count",
                    "-24h",
                    "now",
                    100,
                    app.as_deref(),
                    15,
                    https_proxy,
                )
                .await
            {
                Ok(res) => ok_out(
                    format!("Listed {} Splunk index(es)", res.results.len()),
                    json!({ "indexes": res.results }),
                ),
                Err(e) => err_out("Splunk index list failed", e),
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
        "s1_get_threat_timeline" => {
            let limit = arg_limit(args, 15);
            let Some(c) = s1_connector(params) else {
                return not_configured_out("SentinelOne", "console URL or token required");
            };
            match c
                .fetch_threats_with_site_map_and_http_options(
                    "ws_default",
                    limit,
                    &HashMap::new(),
                    ca_bundle,
                    https_proxy,
                )
                .await
            {
                Ok(raw_items) => {
                    let items = filter_threats_for_tenant(raw_items, &params.tenant_id);
                    ok_out(
                        format!("Fetched {} SentinelOne threat(s)", items.len()),
                        json!({ "count": items.len(), "threats": items.into_iter().map(|t| json!({ "id": t.external_id, "title": t.title, "severity": t.severity, "tenant_id": t.tenant_id, "entities": t.entities })).collect::<Vec<_>>() }),
                    )
                }
                Err(e) => err_out("SentinelOne failed", e),
            }
        }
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
