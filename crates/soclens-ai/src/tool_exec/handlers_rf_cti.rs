use super::handlers_external::{connector_http_options, rf_connector};
use super::helpers::{arg_limit, arg_opt_str, arg_str, err_out, not_configured_out, ok_out};
use super::tenant_filter::{
    filter_rf_alerts_for_scope, filter_rf_alerts_for_tenant, ToolTenantScope,
};
use super::ToolExecutionOutput;
use crate::orchestrator::ChatTurnParams;
use serde_json::{json, Map, Value};
use soclens_connectors::recorded_future::format_untrusted_rf_context;
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertQueueItem;

const MAX_REDACT_DEPTH: usize = 32;

fn apply_rf_playbook_tenant_hint(
    mut item: AlertQueueItem,
    tenant_fields: &[String],
) -> AlertQueueItem {
    let cur = item.tenant_id.trim();
    if !cur.is_empty() && !cur.eq_ignore_ascii_case("global") {
        return item;
    }
    if let Some(obj) = item.raw_json.as_object() {
        let mut resolved: Option<String> = None;
        for key in tenant_fields
            .iter()
            .map(|k| k.trim())
            .filter(|k| !k.is_empty())
        {
            for (k, v) in obj {
                if !k.eq_ignore_ascii_case(key) {
                    continue;
                }
                match v {
                    serde_json::Value::Null => continue,
                    serde_json::Value::String(s) => {
                        let val = s.trim();
                        if val.is_empty() || val.eq_ignore_ascii_case("global") {
                            continue;
                        }
                        if let Some(prev) = &resolved {
                            if !prev.eq_ignore_ascii_case(val) {
                                item.tenant_id.clear();
                                return item;
                            }
                        } else {
                            resolved = Some(val.to_string());
                        }
                    }
                    serde_json::Value::Array(arr) => {
                        for elem in arr {
                            match elem {
                                serde_json::Value::Null => continue,
                                serde_json::Value::String(s) => {
                                    let val = s.trim();
                                    if val.is_empty() || val.eq_ignore_ascii_case("global") {
                                        continue;
                                    }
                                    if let Some(prev) = &resolved {
                                        if !prev.eq_ignore_ascii_case(val) {
                                            item.tenant_id.clear();
                                            return item;
                                        }
                                    } else {
                                        resolved = Some(val.to_string());
                                    }
                                }
                                _ => {
                                    item.tenant_id.clear();
                                    return item;
                                }
                            }
                        }
                    }
                    _ => {
                        item.tenant_id.clear();
                        return item;
                    }
                }
            }
        }
        if let Some(tid) = resolved {
            item.tenant_id = tid;
        }
    }
    item
}

fn filter_strict_scoped_rf_alerts(
    items: Vec<AlertQueueItem>,
    active_tenant: &str,
    query: &str,
) -> Vec<AlertQueueItem> {
    let active = active_tenant.trim();
    if active.is_empty() || active.eq_ignore_ascii_case("global") {
        return Vec::new();
    }
    let tagged: Vec<AlertQueueItem> = items
        .into_iter()
        .filter(|a| {
            let t = a.tenant_id.trim();
            !t.is_empty() && !t.eq_ignore_ascii_case("global")
        })
        .collect();
    filter_rf_alerts_for_tenant(tagged, active, query)
}

fn scrub_text(raw: &str, api_token: &str) -> String {
    let tok = api_token.trim();
    let scrubbed = if !tok.is_empty() && raw.contains(tok) {
        raw.replace(tok, "[REDACTED]")
    } else {
        raw.to_string()
    };
    redact_secrets(&scrubbed)
}

fn scrub_and_redact_json(val: Value, api_token: &str, depth: usize) -> Value {
    if depth >= MAX_REDACT_DEPTH {
        return Value::String("[TRUNCATED_DEPTH]".into());
    }
    match val {
        Value::String(s) => Value::String(scrub_text(&s, api_token)),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|v| scrub_and_redact_json(v, api_token, depth + 1))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k, scrub_and_redact_json(v, api_token, depth + 1));
            }
            Value::Object(out)
        }
        other => other,
    }
}

fn build_rf_cti_output(
    tool_name: &str,
    summary: String,
    payload: Value,
    count: usize,
    api_token: &str,
) -> ToolExecutionOutput {
    let clean_summary = scrub_text(&summary, api_token);
    let clean_payload = scrub_and_redact_json(payload, api_token, 0);
    let untrusted_context = format_untrusted_rf_context(tool_name, &clean_payload);
    ok_out(
        clean_summary,
        json!({
            "count": count,
            "items": clean_payload,
            "untrusted_context": untrusted_context,
        }),
    )
}

/// Execute any of the 8 Recorded Future CTI read-only tools with secret redaction,
/// tenant scope enforcement (for playbook alerts), and untrusted-data framing.
pub(crate) async fn execute_rf_cti_tool_with_scope(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
    scope: Option<&ToolTenantScope>,
) -> ToolExecutionOutput {
    let (ca_bundle, https_proxy) = connector_http_options(params);
    let Some(c) = rf_connector(params) else {
        return not_configured_out("Recorded Future", "URL and API token required");
    };
    let tok = c.api_token.clone();
    let lim = arg_limit(args, 15);
    let query_opt = arg_opt_str(args, &["query", "indicator", "name", "domain", "freetext"]);
    let q_ref = query_opt.as_deref();

    match tool_name {
        "rf_search_playbook_alerts" => {
            let q = arg_str(args, "query");
            match c
                .fetch_playbook_alerts_with_http_options("ws_default", lim, ca_bundle, https_proxy)
                .await
            {
                Ok(items) => {
                    let hinted: Vec<AlertQueueItem> = items
                        .into_iter()
                        .map(|a| apply_rf_playbook_tenant_hint(a, &params.policy.env_tenant_fields))
                        .collect();
                    let filtered = match scope {
                        Some(ToolTenantScope::UnscopedHunt) => {
                            filter_rf_alerts_for_scope(hinted, &ToolTenantScope::UnscopedHunt, &q)
                        }
                        Some(ToolTenantScope::Scoped(tid)) => {
                            filter_strict_scoped_rf_alerts(hinted, tid, &q)
                        }
                        None => filter_strict_scoped_rf_alerts(hinted, &params.tenant_id, &q),
                    };
                    let count = filtered.len();
                    let projected: Vec<Value> = filtered
                        .into_iter()
                        .map(|a| {
                            json!({
                                "id": a.external_id,
                                "title": a.title,
                                "severity": a.severity,
                                "status": a.status,
                                "tenant_id": a.tenant_id,
                                "summary": a.summary,
                            })
                        })
                        .collect();
                    build_rf_cti_output(
                        tool_name,
                        format!("Fetched {count} RF playbook alert(s)"),
                        Value::Array(projected),
                        count,
                        &tok,
                    )
                }
                Err(e) => err_out(
                    "Recorded Future playbook alerts search failed",
                    scrub_text(&e.to_string(), &tok),
                ),
            }
        }
        "rf_get_threat_maps" => match c
            .get_threat_maps_with_http_options(ca_bundle, https_proxy)
            .await
        {
            Ok(resp) => {
                let count = resp.items.len();
                let payload = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
                build_rf_cti_output(
                    tool_name,
                    format!("Fetched {count} RF threat map(s)"),
                    payload,
                    count,
                    &tok,
                )
            }
            Err(e) => err_out(
                "Recorded Future threat maps lookup failed",
                scrub_text(&e.to_string(), &tok),
            ),
        },
        "rf_search_vulnerabilities" => match c
            .search_vulnerabilities_with_http_options(q_ref, lim, ca_bundle, https_proxy)
            .await
        {
            Ok(resp) => {
                let count = resp.items.len();
                let payload = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
                build_rf_cti_output(
                    tool_name,
                    format!("Fetched {count} RF vulnerability record(s)"),
                    payload,
                    count,
                    &tok,
                )
            }
            Err(e) => err_out(
                "Recorded Future vulnerability search failed",
                scrub_text(&e.to_string(), &tok),
            ),
        },
        "rf_search_detection_rules" => match c
            .search_detection_rules_with_http_options(q_ref, lim, ca_bundle, https_proxy)
            .await
        {
            Ok(resp) => {
                let count = resp.items.len();
                let payload = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
                build_rf_cti_output(
                    tool_name,
                    format!("Fetched {count} RF detection rule(s)"),
                    payload,
                    count,
                    &tok,
                )
            }
            Err(e) => err_out(
                "Recorded Future detection rules search failed",
                scrub_text(&e.to_string(), &tok),
            ),
        },
        "rf_search_analyst_notes" => match c
            .search_analyst_notes_with_http_options(q_ref, lim, ca_bundle, https_proxy)
            .await
        {
            Ok(resp) => {
                let count = resp.items.len();
                let payload = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
                build_rf_cti_output(
                    tool_name,
                    format!("Fetched {count} RF analyst note(s)"),
                    payload,
                    count,
                    &tok,
                )
            }
            Err(e) => err_out(
                "Recorded Future analyst notes search failed",
                scrub_text(&e.to_string(), &tok),
            ),
        },
        "rf_search_lists" => match c
            .search_lists_with_http_options(q_ref, lim, ca_bundle, https_proxy)
            .await
        {
            Ok(resp) => {
                let count = resp.items.len();
                let payload = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
                build_rf_cti_output(
                    tool_name,
                    format!("Fetched {count} RF list(s)"),
                    payload,
                    count,
                    &tok,
                )
            }
            Err(e) => err_out(
                "Recorded Future lists search failed",
                scrub_text(&e.to_string(), &tok),
            ),
        },
        "rf_search_identity_credentials" => match c
            .search_identity_credentials_with_http_options(q_ref, lim, ca_bundle, https_proxy)
            .await
        {
            Ok(resp) => {
                let count = resp.items.len();
                let payload = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
                build_rf_cti_output(
                    tool_name,
                    format!("Fetched {count} RF exposed credential record(s)"),
                    payload,
                    count,
                    &tok,
                )
            }
            Err(e) => err_out(
                "Recorded Future identity credentials search failed",
                scrub_text(&e.to_string(), &tok),
            ),
        },
        "rf_search_collective_insights" => match c
            .search_collective_insights_with_http_options(q_ref, lim, ca_bundle, https_proxy)
            .await
        {
            Ok(resp) => {
                let count = resp.items.len();
                let payload = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
                build_rf_cti_output(
                    tool_name,
                    format!("Fetched {count} RF collective insight(s)"),
                    payload,
                    count,
                    &tok,
                )
            }
            Err(e) => err_out(
                "Recorded Future collective insights search failed",
                scrub_text(&e.to_string(), &tok),
            ),
        },
        other => err_out(format!("Unknown RF CTI tool `{other}`"), "not implemented"),
    }
}
