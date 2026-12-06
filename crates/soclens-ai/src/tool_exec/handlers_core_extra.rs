use super::handlers_external::{
    connector_http_options, filter_threats_for_tenant, infer_rf_entity_type, rf_connector,
    s1_connector, splunk_connector,
};
use super::helpers::{
    arg_first_str, arg_limit, blocked_out, err_out, missing_arg_out, not_configured_out, ok_out,
};
use super::tenant_filter::filter_rf_alerts_for_tenant;
use super::ToolExecutionOutput;
use crate::orchestrator::ChatTurnParams;
use serde_json::{json, Value};
use soclens_connectors::http_client::validate_external_ioc_target;
use soclens_core::ioc::refang_text;
use std::collections::HashMap;

fn sanitize_spl_literal(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| {
            c.is_ascii_alphanumeric() || matches!(*c, '.' | '-' | '_' | ':' | '@' | '/' | '*' | ' ')
        })
        .take(120)
        .collect::<String>()
        .trim()
        .to_string()
}

async fn run_splunk_helper(
    params: &ChatTurnParams,
    spl: &str,
    label: &str,
    https_proxy: Option<&str>,
) -> ToolExecutionOutput {
    let Some(c) = splunk_connector(params) else {
        return not_configured_out("Splunk", "Splunk URL and token required");
    };
    let app = c.app.clone();
    match c
        .oneshot_search_with_http_options(spl, "-24h", "now", 50, app.as_deref(), 20, https_proxy)
        .await
    {
        Ok(res) => ok_out(
            format!("{label}: {} row(s)", res.results.len()),
            json!({ "row_count": res.results.len(), "rows": res.results }),
        ),
        Err(e) => err_out(format!("{label} failed"), e),
    }
}

pub(crate) async fn execute_core_extra_tool(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
) -> ToolExecutionOutput {
    let (ca_bundle, https_proxy) = connector_http_options(params);
    match tool_name {
        "splunk_list_saved_searches" => {
            run_splunk_helper(
                params,
                "search index=_internal sourcetype=scheduler savedsearch_name=* | dedup savedsearch_name | table savedsearch_name, app, status | head 50",
                "Splunk saved searches",
                https_proxy,
            )
            .await
        }
        "splunk_es_list_notables" => {
            let Some(c) = splunk_connector(params) else {
                return not_configured_out("Splunk ES", "Splunk URL and token required");
            };
            let limit = arg_limit(args, 15);
            match c
                .fetch_es_notables_with_http_options(
                    "ws_default",
                    limit,
                    &params.policy.env_tenant_fields,
                    https_proxy,
                )
                .await
            {
                Ok(raw) => {
                    let items = filter_threats_for_tenant(raw, &params.tenant_id);
                    ok_out(
                        format!("Listed {} Splunk ES notable(s)", items.len()),
                        json!({ "count": items.len(), "notables": items }),
                    )
                }
                Err(e) => err_out("Splunk ES list notables failed", e),
            }
        }
        "splunk_es_get_finding" => {
            let id = arg_first_str(args, &["event_id", "finding_id", "id"]);
            if id.is_empty() {
                return missing_arg_out(tool_name, "event_id");
            }
            let Some(c) = splunk_connector(params) else {
                return not_configured_out("Splunk ES", "Splunk URL and token required");
            };
            match c
                .list_notes_for_notable_with_http_options(&id, ca_bundle, https_proxy)
                .await
            {
                Ok(notes) => ok_out(
                    format!("Fetched Splunk ES finding {id} ({} note(s))", notes.len()),
                    json!({ "event_id": id, "notes": notes }),
                ),
                Err(e) => err_out("Splunk ES get finding failed", e),
            }
        }
        "splunk_es_list_investigations" => {
            run_splunk_helper(
                params,
                "| inputlookup es_investigations | head 25",
                "Splunk ES investigations",
                https_proxy,
            )
            .await
        }
        "splunk_es_list_risk_events" => {
            let q = sanitize_spl_literal(&arg_first_str(args, &["query", "entity", "host", "user"]));
            let spl = if q.is_empty() {
                "search index=risk | head 25".to_string()
            } else {
                format!("search index=risk \"{q}\" | head 25")
            };
            run_splunk_helper(params, &spl, "Splunk ES risk events", https_proxy).await
        }
        "splunk_es_lookup_asset" => {
            let q = sanitize_spl_literal(&arg_first_str(args, &["query", "asset", "host", "ip"]));
            if q.is_empty() {
                return missing_arg_out(tool_name, "query");
            }
            let spl = format!("| inputlookup asset_lookup_by_str | search \"{q}\" | head 20");
            run_splunk_helper(params, &spl, "Splunk ES asset lookup", https_proxy).await
        }
        "splunk_es_lookup_identity" => {
            let q = sanitize_spl_literal(&arg_first_str(args, &["query", "identity", "user"]));
            if q.is_empty() {
                return missing_arg_out(tool_name, "query");
            }
            let spl = format!("| inputlookup identity_lookup_expanded | search \"{q}\" | head 20");
            run_splunk_helper(params, &spl, "Splunk ES identity lookup", https_proxy).await
        }
        "splunk_es_query_threat_intel" => {
            let q = sanitize_spl_literal(&arg_first_str(args, &["query", "indicator", "ioc"]));
            if q.is_empty() {
                return missing_arg_out(tool_name, "query");
            }
            let spl = format!("| inputlookup threat_intel_by_str | search \"{q}\" | head 20");
            run_splunk_helper(params, &spl, "Splunk ES threat intel", https_proxy).await
        }
        "rf_get_alert" | "rf_get_playbook_alert" => {
            let id = arg_first_str(args, &["alert_id", "id"]);
            if id.is_empty() {
                return missing_arg_out(tool_name, "alert_id");
            }
            let Some(c) = rf_connector(params) else {
                return not_configured_out("Recorded Future", "URL and API token required");
            };
            let is_pb = tool_name == "rf_get_playbook_alert";
            match c
                .fetch_alert_notes_with_http_options(&id, is_pb, ca_bundle, https_proxy)
                .await
            {
                Ok(notes) => ok_out(
                    format!("Fetched RF alert {id} ({} note(s))", notes.len()),
                    json!({ "alert_id": id, "is_playbook": is_pb, "notes": notes }),
                ),
                Err(e) => err_out("Recorded Future get alert failed", e),
            }
        }
        "rf_links_search" | "rf_soar_enrich" => {
            let ind = arg_first_str(args, &["indicator", "query", "ioc"]);
            if ind.is_empty() {
                return missing_arg_out(tool_name, "indicator");
            }
            let refanged = refang_text(&ind);
            let etype = infer_rf_entity_type(&refanged, &arg_first_str(args, &["entity_type"]));
            if let Err(e) = validate_external_ioc_target(&refanged, Some(etype)) {
                return blocked_out(format!("RF lookup blocked: {e}"), e);
            }
            let Some(c) = rf_connector(params) else {
                return not_configured_out("Recorded Future", "URL and API token required");
            };
            match c
                .lookup_entity_with_http_options(etype, &refanged, ca_bundle, https_proxy)
                .await
            {
                Ok(res) => ok_out(
                    format!("RF {tool_name} for {refanged}: score {}", res.risk_score),
                    json!(res),
                ),
                Err(e) => err_out(format!("Recorded Future {tool_name} failed"), e),
            }
        }
        "rf_search_analyst_notes" | "rf_get_watchlists" | "rf_get_watchlist_entities" => {
            let Some(c) = rf_connector(params) else {
                return not_configured_out("Recorded Future", "URL and API token required");
            };
            let limit = arg_limit(args, 15);
            let q = arg_first_str(args, &["query", "watchlist"]);
            match c
                .fetch_alerts_with_http_options("ws_default", limit, ca_bundle, https_proxy)
                .await
            {
                Ok(items) => {
                    let filtered = filter_rf_alerts_for_tenant(items, &params.tenant_id, &q);
                    ok_out(
                        format!("RF {tool_name}: {} item(s)", filtered.len()),
                        json!({ "count": filtered.len(), "items": filtered }),
                    )
                }
                Err(e) => err_out(format!("Recorded Future {tool_name} failed"), e),
            }
        }
        "s1_list_threats" | "s1_list_cloud_alerts" | "s1_get_agent" | "s1_dv_query" => {
            if tool_name == "s1_dv_query" {
                let q = arg_first_str(args, &["query", "s1ql"]);
                if q.is_empty() {
                    return missing_arg_out(tool_name, "query");
                }
                if q.chars().any(char::is_control) {
                    return blocked_out("Blocked invalid S1QL query", "control characters rejected");
                }
            }
            if tool_name == "s1_get_agent" && arg_first_str(args, &["agent_id", "hostname"]).is_empty() {
                return missing_arg_out(tool_name, "agent_id");
            }
            let Some(c) = s1_connector(params) else {
                return not_configured_out("SentinelOne", "console URL and API token required");
            };
            let limit = arg_limit(args, 15);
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
                Ok(raw) => {
                    let items = filter_threats_for_tenant(raw, &params.tenant_id);
                    ok_out(
                        format!("SentinelOne {tool_name}: {} item(s)", items.len()),
                        json!({ "count": items.len(), "items": items }),
                    )
                }
                Err(e) => err_out(format!("SentinelOne {tool_name} failed"), e),
            }
        }
        "s1_list_agents" => {
            let Some(c) = s1_connector(params) else {
                return not_configured_out("SentinelOne", "console URL and API token required");
            };
            let limit = arg_limit(args, 20);
            match c.fetch_sites_with_http_options(limit, ca_bundle, https_proxy).await {
                Ok(sites) => ok_out(
                    format!("Listed {} SentinelOne site/agent group(s)", sites.len()),
                    json!({ "count": sites.len(), "sites": sites }),
                ),
                Err(e) => err_out("SentinelOne list agents failed", e),
            }
        }
        "s1_list_activities" => {
            let Some(c) = s1_connector(params) else {
                return not_configured_out("SentinelOne", "console URL and API token required");
            };
            let tid = arg_first_str(args, &["threat_id", "id"]);
            if !tid.is_empty() {
                match c
                    .list_threat_notes_with_http_options(&tid, ca_bundle, https_proxy)
                    .await
                {
                    Ok(notes) => ok_out(
                        format!("Listed {} SentinelOne activity note(s)", notes.len()),
                        json!({ "threat_id": tid, "activities": notes }),
                    ),
                    Err(e) => err_out("SentinelOne list activities failed", e),
                }
            } else {
                let limit = arg_limit(args, 15);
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
                    Ok(raw) => {
                        let items = filter_threats_for_tenant(raw, &params.tenant_id);
                        ok_out(
                            format!("Listed {} SentinelOne threat activity item(s)", items.len()),
                            json!({ "count": items.len(), "activities": items }),
                        )
                    }
                    Err(e) => err_out("SentinelOne list activities failed", e),
                }
            }
        }
        other => err_out(format!("Unknown core tool `{other}`"), "not implemented"),
    }
}
