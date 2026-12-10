use super::handlers_external::{
    connector_http_options, filter_threats_for_tenant, infer_rf_entity_type,
    resolve_s1_tenant_site_ids, rf_connector, s1_connector, s1_map_err, s1_reqwest_transport,
    splunk_connector,
};
use super::helpers::{
    arg_first_str, arg_limit, arg_opt_str, blocked_out, err_out, missing_arg_out,
    not_configured_out, ok_out,
};
use super::tenant_filter::filter_rf_alerts_for_tenant;
use super::ToolExecutionOutput;
use crate::orchestrator::ChatTurnParams;
use serde_json::{json, Value};
use soclens_connectors::http_client::validate_external_ioc_target;
use soclens_connectors::sentinelone::{
    validate_s1_dv_query, S1ActivityFilter, S1AgentFilter, S1DvOptions,
};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::ioc::refang_text;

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

pub(crate) fn s1_empty_out(summary: &str, result_json: Value) -> ToolExecutionOutput {
    ok_out(summary, result_json)
}

async fn run_s1_core_tool(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
    s1_tx_override: Option<&dyn HttpJsonTransport>,
) -> ToolExecutionOutput {
    let raw_dv_query = if tool_name == "s1_dv_query" {
        let Some(raw) = args
            .get("query")
            .or_else(|| args.get("s1ql"))
            .and_then(Value::as_str)
        else {
            return missing_arg_out(tool_name, "query");
        };
        match validate_s1_dv_query(raw) {
            Ok(q) => Some(q),
            Err(e) => return blocked_out(format!("Blocked invalid S1QL query: {e}"), e),
        }
    } else {
        None
    };

    let agent_needle = if tool_name == "s1_get_agent" {
        let raw = arg_first_str(args, &["agent_id", "hostname", "computer_name", "id"]);
        if raw.is_empty() {
            return missing_arg_out(tool_name, "agent_id");
        }
        if raw.chars().any(char::is_control) {
            return blocked_out(
                "Blocked invalid SentinelOne agent_id",
                "control characters rejected",
            );
        }
        raw
    } else {
        String::new()
    };

    let Some(c) = s1_connector(params) else {
        return not_configured_out("SentinelOne", "console URL and API token required");
    };
    let default_tx = s1_reqwest_transport(params, &c);
    let tx: &dyn HttpJsonTransport = s1_tx_override.unwrap_or(&default_tx);
    let scope = match resolve_s1_tenant_site_ids(&c, &params.tenant_id, tx).await {
        Ok(s) => s,
        Err(e) => return s1_map_err(&format!("SentinelOne {tool_name} failed"), e),
    };

    match tool_name {
        "s1_dv_query" => {
            let clean_q = raw_dv_query.unwrap_or_default();
            if scope.no_matching_sites {
                return s1_empty_out(
                    "SentinelOne DV query returned 0 event(s)",
                    json!({ "query": clean_q, "count": 0, "events": [] }),
                );
            }
            let dv_limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|n| (n as usize).clamp(1, 100))
                .unwrap_or(50);
            let opts = S1DvOptions {
                from_date: arg_opt_str(args, &["from_date", "fromDate"]),
                to_date: arg_opt_str(args, &["to_date", "toDate"]),
                limit: dv_limit,
                site_ids: scope.site_ids.clone(),
                ..S1DvOptions::default()
            };
            match c
                .run_deep_visibility_query_with_transport(&clean_q, &opts, tx)
                .await
            {
                Ok(res) => {
                    let events = scope.filter_dv_events(&params.tenant_id, res.events);
                    ok_out(
                        format!("SentinelOne DV query returned {} event(s)", events.len()),
                        json!({ "query_id": res.query_id, "query": res.query, "status": res.status, "count": events.len(), "events": events }),
                    )
                }
                Err(e) => s1_map_err("SentinelOne s1_dv_query failed", e),
            }
        }
        "s1_list_agents" => {
            if scope.no_matching_sites {
                return s1_empty_out(
                    "Listed 0 SentinelOne agent(s)",
                    json!({ "count": 0, "agents": [] }),
                );
            }
            let q = arg_first_str(
                args,
                &["query", "q", "hostname", "computer_name", "computerName"],
            );
            if q.chars().any(char::is_control) {
                return blocked_out(
                    "Blocked invalid SentinelOne agent query",
                    "control characters rejected",
                );
            }
            let limit = arg_limit(args, 20);
            let filter = S1AgentFilter {
                ids: Vec::new(),
                computer_name_contains: (!q.is_empty()).then_some(q),
                site_ids: scope.site_ids.clone(),
                limit: Some(limit),
            };
            match c.fetch_agents_with_transport(&filter, tx).await {
                Ok(raw) => {
                    let agents = scope.filter_agents(&params.tenant_id, raw);
                    ok_out(
                        format!("Listed {} SentinelOne agent(s)", agents.len()),
                        json!({ "count": agents.len(), "agents": agents }),
                    )
                }
                Err(e) => s1_map_err("SentinelOne list agents failed", e),
            }
        }
        "s1_get_agent" => {
            if scope.no_matching_sites {
                return s1_empty_out(
                    "SentinelOne agent lookup: 0 matching agent(s)",
                    json!({ "count": 0, "agent": Value::Null, "agents": [] }),
                );
            }
            let has_id = args
                .get("agent_id")
                .or_else(|| args.get("id"))
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            let mut raw = if has_id {
                let by_id = S1AgentFilter {
                    ids: vec![agent_needle.clone()],
                    computer_name_contains: None,
                    site_ids: scope.site_ids.clone(),
                    limit: Some(5),
                };
                match c.fetch_agents_with_transport(&by_id, tx).await {
                    Ok(v) => v,
                    Err(e) => return s1_map_err("SentinelOne get agent failed", e),
                }
            } else {
                Vec::new()
            };
            if raw.is_empty() && (!has_id || args.get("hostname").is_none()) {
                let by_name = S1AgentFilter {
                    ids: Vec::new(),
                    computer_name_contains: Some(agent_needle.clone()),
                    site_ids: scope.site_ids.clone(),
                    limit: Some(5),
                };
                match c.fetch_agents_with_transport(&by_name, tx).await {
                    Ok(v) => raw = v,
                    Err(e) => return s1_map_err("SentinelOne get agent failed", e),
                }
            }
            let had_rows = !raw.is_empty();
            let agents = scope.filter_agents(&params.tenant_id, raw);
            if had_rows && agents.is_empty() {
                return blocked_out(
                    "Blocked cross-tenant SentinelOne agent access",
                    "Requested agent is outside the active tenant scope.",
                );
            }
            ok_out(
                format!("Fetched {} SentinelOne agent(s)", agents.len()),
                json!({ "count": agents.len(), "agent": agents.first().cloned(), "agents": agents }),
            )
        }
        "s1_list_activities" => {
            if scope.no_matching_sites {
                return s1_empty_out(
                    "Listed 0 SentinelOne activity item(s)",
                    json!({ "count": 0, "activities": [] }),
                );
            }
            let tid = arg_first_str(args, &["threat_id", "id"]);
            if tid.chars().any(char::is_control) {
                return blocked_out(
                    "Blocked invalid SentinelOne threat_id",
                    "control characters rejected",
                );
            }
            let limit = arg_limit(args, 20);
            let filter = S1ActivityFilter {
                threat_ids: if tid.is_empty() {
                    Vec::new()
                } else {
                    vec![tid.clone()]
                },
                site_ids: scope.site_ids.clone(),
                activity_types: Vec::new(),
                limit: Some(limit),
            };
            match c.fetch_activities_with_transport(&filter, tx).await {
                Ok(raw) => {
                    let activities = scope.filter_activities(&params.tenant_id, raw);
                    ok_out(
                        format!("Listed {} SentinelOne activity item(s)", activities.len()),
                        json!({ "count": activities.len(), "threat_id": (!tid.is_empty()).then_some(tid), "activities": activities }),
                    )
                }
                Err(e) => s1_map_err("SentinelOne list activities failed", e),
            }
        }
        _ => {
            if scope.no_matching_sites {
                return s1_empty_out(
                    &format!("SentinelOne {tool_name}: 0 item(s)"),
                    json!({ "count": 0, "items": [] }),
                );
            }
            let limit = arg_limit(args, 15);
            match c
                .fetch_threats_for_sites_with_transport(
                    "ws_default",
                    limit,
                    &scope.site_ids,
                    &scope.site_tenant_map,
                    tx,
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
                Err(e) => s1_map_err(&format!("SentinelOne {tool_name} failed"), e),
            }
        }
    }
}

pub(crate) async fn execute_core_extra_tool(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
) -> ToolExecutionOutput {
    execute_core_extra_tool_inner(params, tool_name, args, None).await
}

#[allow(dead_code)]
pub(crate) async fn execute_core_extra_tool_with_s1_transport(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
    s1_tx: &dyn HttpJsonTransport,
) -> ToolExecutionOutput {
    execute_core_extra_tool_inner(params, tool_name, args, Some(s1_tx)).await
}

async fn execute_core_extra_tool_inner(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
    s1_tx_override: Option<&dyn HttpJsonTransport>,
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
        "s1_list_threats"
        | "s1_list_cloud_alerts"
        | "s1_get_agent"
        | "s1_dv_query"
        | "s1_list_agents"
        | "s1_list_activities" => run_s1_core_tool(params, tool_name, args, s1_tx_override).await,
        other => err_out(format!("Unknown core tool `{other}`"), "not implemented"),
    }
}

#[cfg(test)]
#[path = "s1_tool_tests.rs"]
mod s1_tool_tests;
