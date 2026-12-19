use super::helpers::{
    adaptive_search_config, arg_limit, arg_str, blocked_out, err_out, not_configured_out, ok_out,
    osint_api_keys, secret_str, verify_ssl_flag,
};
use super::{tenant_matches_scope, ToolExecutionOutput};
use crate::orchestrator::ChatTurnParams;
use serde_json::{json, Value};
use soclens_connectors::http_client::validate_external_ioc_target;
use soclens_connectors::osint::{lookup_ioc_across_16_feeds_with_tls_options, OsintLookupBundle};
use soclens_connectors::recorded_future::RecordedFutureConnector;
use soclens_connectors::splunk::{validate_readonly_spl, SplunkConnector};
use soclens_connectors::ConnectorError;
use soclens_core::integrations::is_integration_enabled_for_ai;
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
        verify_ssl: params.settings.effective_verify_ssl(),
        ca_bundle: (!params.settings.splunk_ca_bundle.trim().is_empty())
            .then(|| params.settings.splunk_ca_bundle.clone()),
    })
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
        bisection_window: None,
    }
}

pub(crate) fn format_osint_tool_bundle_json(mut bundle: OsintLookupBundle) -> Value {
    bundle.strip_raw_data();
    serde_json::to_value(bundle).unwrap_or(Value::Null)
}

pub(crate) fn build_osint_lookup_tool_output(mut bundle: OsintLookupBundle) -> ToolExecutionOutput {
    bundle.strip_raw_data();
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
        bisection_window: None,
    }
}

pub(crate) async fn execute_external_tool(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
) -> ToolExecutionOutput {
    let (ca_bundle, https_proxy) = connector_http_options(params);
    match tool_name {
        "osint_lookup_ioc" | "osint_enrich_target" => {
            let ind = arg_str(args, "indicator");
            let bundle = lookup_ioc_across_16_feeds_with_tls_options(
                &ind,
                &osint_api_keys(params),
                params.settings.effective_verify_ssl(),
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
                return build_osint_lookup_tool_output(bundle);
            }
            let indicator = bundle.indicator.clone();
            let osint_json = format_osint_tool_bundle_json(bundle);
            let refanged = refang_text(&ind);
            let etype = infer_rf_entity_type(&refanged, "");
            let rf_enabled = is_integration_enabled_for_ai(
                "recorded_future",
                &params.settings,
                Some(&params.secrets),
                &params.policy,
            );
            let rf = if rf_enabled {
                match (
                    validate_external_ioc_target(&refanged, Some(etype)),
                    rf_connector(params),
                ) {
                    (Ok(()), Some(c)) => c
                        .lookup_entity_with_http_options(etype, &refanged, ca_bundle, https_proxy)
                        .await
                        .ok(),
                    _ => None,
                }
            } else {
                None
            };
            ToolExecutionOutput {
                summary: format!("OSINT + RF enrichment for {indicator}"),
                result_json: json!({ "osint": osint_json, "recorded_future": rf }),
                status: "ok".into(),
                matched_findings: vec![indicator],
                sigma_card: None,
                bisection_window: None,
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
                    bisection_window: None,
                },
                Err(e) => err_out("RF lookup failed", e),
            }
        }
        "rf_search_alerts" | "rf_search_playbook_alerts" => {
            let Some(c) = rf_connector(params) else {
                return not_configured_out("Recorded Future", "URL or token required");
            };
            let lim = arg_limit(args, 15);
            let q = arg_str(args, "query");
            if tool_name == "rf_search_alerts" {
                let res = c
                    .fetch_alerts_with_http_options("ws_default", lim, ca_bundle, https_proxy)
                    .await
                    .map(|items| {
                        super::tenant_filter::filter_rf_alerts_for_tenant(
                            items,
                            &params.tenant_id,
                            &q,
                        )
                    });
                rf_alerts_out("Recorded Future alert(s)", res)
            } else {
                let res = c
                    .fetch_playbook_alerts_with_http_options(
                        "ws_default",
                        lim,
                        ca_bundle,
                        https_proxy,
                    )
                    .await
                    .map(|items| {
                        super::tenant_filter::filter_rf_alerts_for_tenant(
                            items,
                            &params.tenant_id,
                            &q,
                        )
                    });
                rf_alerts_out("RF playbook alert(s)", res)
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
        "splunk_search" => {
            let Some(c) = splunk_connector(params) else {
                return not_configured_out("Splunk", "URL or token required");
            };
            let app = c.app.clone();
            let spl = arg_str(args, "spl");
            let earliest = arg_str(args, "earliest");
            let earliest_ref = if earliest.is_empty() {
                "-24h"
            } else {
                earliest.as_str()
            };
            let adaptive_cfg = adaptive_search_config(params);
            let lim = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|n| {
                    usize::try_from(n)
                        .unwrap_or(usize::MAX)
                        .clamp(1, adaptive_cfg.max_rows_cap.max(1))
                })
                .unwrap_or(50);
            match c
                .oneshot_search_adaptive_with_http_options(
                    &spl,
                    earliest_ref,
                    "now",
                    lim,
                    app.as_deref(),
                    &adaptive_cfg,
                    https_proxy,
                )
                .await
            {
                Ok(outcome) => {
                    let bisection_window = outcome.format_bisection_label();
                    let res = outcome.data;
                    ok_out(
                        format!("Splunk returned {} row(s)", res.results.len()),
                        json!({ "row_count": res.results.len(), "rows": res.results }),
                    )
                    .with_bisection_window(bisection_window)
                }
                Err(e) => err_out("Splunk search failed", e),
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
                        bisection_window: None,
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

#[cfg(test)]
mod tests {
    use super::*;
    use soclens_connectors::osint::{endpoints, lookup_ioc_across_16_feeds_with_transport};
    use soclens_connectors::transport::mock::MockJsonTransport;
    use soclens_connectors::transport::TransportResponse;
    use std::collections::HashMap;

    #[tokio::test]
    async fn osint_llm_tool_serializers_strip_raw_data_before_wrapping() {
        let mock = MockJsonTransport::new();
        mock.set_handler(|req| {
            if req.url.starts_with(endpoints::SHODAN_BASE) {
                return Ok(TransportResponse::new(
                    200,
                    serde_json::json!({
                        "ports": [80, 443],
                        "hostnames": ["edge.example.com"],
                        "vulns": ["CVE-2024-3094"],
                        "tags": ["cloud"],
                        "raw_only_marker": "MUST_BE_STRIPPED_FOR_LLM"
                    })
                    .to_string(),
                ));
            }
            Ok(TransportResponse::new(404, "{}"))
        });

        let bundle =
            lookup_ioc_across_16_feeds_with_transport("1.1.1.1", &HashMap::new(), &mock).await;
        let shodan = bundle
            .feeds
            .iter()
            .find(|f| f.feed == "shodan_internetdb")
            .expect("shodan hit present");
        assert!(
            shodan.raw_data.is_some(),
            "fixture must populate raw_data so stripping is non-tautological"
        );

        let lookup_out = build_osint_lookup_tool_output(bundle.clone());
        let lookup_serialized = serde_json::to_string(&lookup_out.result_json).unwrap();
        assert!(!lookup_serialized.contains("MUST_BE_STRIPPED_FOR_LLM"));
        assert!(!lookup_serialized.contains("\"raw_data\""));
        assert!(lookup_serialized.contains("shodan_internetdb"));

        let unified_val = format_osint_tool_bundle_json(bundle);
        let unified_serialized = serde_json::to_string(&unified_val).unwrap();
        assert!(!unified_serialized.contains("MUST_BE_STRIPPED_FOR_LLM"));
        assert!(!unified_serialized.contains("\"raw_data\""));
        assert!(unified_serialized.contains("shodan_internetdb"));
    }

    #[test]
    fn allow_insecure_certs_governs_ai_connector_verify_ssl() {
        let settings = soclens_core::ConnectorSettings {
            splunk_base_url: "https://splunk.example.org:8089".into(),
            rf_base_url: "https://api.recordedfuture.example".into(),
            ..Default::default()
        };
        let secrets = HashMap::from([
            ("splunk_token".into(), "tok-sp".into()),
            ("rf_token".into(), "tok-rf".into()),
        ]);
        let params = crate::orchestrator::ChatTurnParams {
            scope_type: "channel".into(),
            scope_id: "ch1".into(),
            analyst: "u1".into(),
            prompt: "hi".into(),
            settings,
            secrets,
            ..Default::default()
        };
        assert!(splunk_connector(&params).unwrap().verify_ssl);
        assert!(rf_connector(&params).unwrap().verify_ssl);
        assert!(verify_ssl_flag(&params, "tenable_verify_ssl"));

        let mut insecure_params = params;
        insecure_params.settings.allow_insecure_certs = true;
        assert!(!splunk_connector(&insecure_params).unwrap().verify_ssl);
        assert!(!rf_connector(&insecure_params).unwrap().verify_ssl);
        assert!(!verify_ssl_flag(&insecure_params, "tenable_verify_ssl"));
    }

    #[tokio::test]
    async fn splunk_search_uses_swarm_adaptive_config_and_propagates_bisection_window() {
        use super::super::execute_native_tool;
        use super::super::helpers::adaptive_search_config;
        use crate::orchestrator::KillSwitchController;
        use soclens_connectors::adaptive_search::AdaptiveSearchConfig;
        use soclens_core::ChatToolConfig;
        use soclens_storage::StorageEngine;
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/servicesNS/nobody/search/search/jobs/oneshot"))
            .and(body_string_contains("earliest_time=-7d"))
            .and(body_string_contains("count=400"))
            .respond_with(ResponseTemplate::new(504).set_body_string("Gateway Timeout"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/servicesNS/nobody/search/search/jobs/oneshot"))
            .and(body_string_contains("earliest_time=-24h"))
            .and(body_string_contains("count=400"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{"host": "srv-01.example.com", "msg": "ok"}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/servicesNS/nobody/search/search/jobs/oneshot"))
            .and(body_string_contains("earliest_time=-24h"))
            .and(body_string_contains("count=200"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{"host": "srv-02.example.com", "msg": "ok"}]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let dir = tempfile::TempDir::new().unwrap();
        let storage = StorageEngine::connect_sqlite(&dir.path().join("splunk_adaptive.db"))
            .await
            .unwrap();
        let ks = KillSwitchController::default();
        let tool_cfg = ChatToolConfig::default();

        let mut settings = soclens_core::ConnectorSettings {
            splunk_base_url: server.uri(),
            ..Default::default()
        };
        settings
            .custom_fields
            .insert("splunk_enabled".into(), "true".into());
        settings
            .custom_fields
            .insert("splunk_app".into(), "search".into());
        let token = ["sp-tok-", "swarmadaptive123456"].concat();
        let secrets = HashMap::from([("splunk_token".into(), token)]);

        let swarm_params = ChatTurnParams {
            scope_type: "channel".into(),
            scope_id: "ch_swarm".into(),
            analyst: "analyst".into(),
            tenant_id: "global".into(),
            settings: settings.clone(),
            secrets: secrets.clone(),
            enable_tools: true,
            is_swarm_worker: true,
            ..Default::default()
        };
        assert_eq!(
            adaptive_search_config(&swarm_params),
            AdaptiveSearchConfig::for_swarm()
        );

        let swarm_out = execute_native_tool(
            &storage,
            &ks,
            &swarm_params,
            &tool_cfg,
            "splunk_search",
            &json!({ "spl": "index=main error", "earliest": "-7d", "limit": 400 }),
        )
        .await;
        assert_eq!(swarm_out.status, "ok");
        assert_eq!(swarm_out.bisection_window.as_deref(), Some("7d -> 24h"));
        assert_eq!(swarm_out.result_json["data"]["row_count"], 1);

        let interactive_params = ChatTurnParams {
            is_swarm_worker: false,
            ..swarm_params
        };
        assert_eq!(
            adaptive_search_config(&interactive_params),
            AdaptiveSearchConfig::default()
        );
        let interactive_out = execute_native_tool(
            &storage,
            &ks,
            &interactive_params,
            &tool_cfg,
            "splunk_search",
            &json!({ "spl": "index=main error", "earliest": "-24h", "limit": 400 }),
        )
        .await;
        assert_eq!(interactive_out.status, "ok");
        assert_eq!(interactive_out.bisection_window, None);
        assert_eq!(interactive_out.result_json["data"]["row_count"], 1);
    }
}
