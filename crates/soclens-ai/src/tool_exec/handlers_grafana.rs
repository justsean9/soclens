use super::helpers::{
    arg_first_str, arg_limit, arg_opt_str, blocked_out, err_out, missing_arg_out,
    not_configured_out, ok_out, setting_str,
};
use super::tenant_filter::{
    filter_grafana_alerts_for_tenant, filter_grafana_annotations_for_tenant,
    guard_grafana_alert_rule,
};
use super::ToolExecutionOutput;
use crate::orchestrator::ChatTurnParams;
use chrono::Utc;
use serde_json::{json, Value};
use soclens_connectors::grafana::{
    resolve_grafana_instances, validate_readonly_logql, validate_readonly_promql, GrafanaClient,
    GrafanaConfig, LokiQueryRequest, PromQueryRequest,
};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_connectors::ConnectorError;

fn map_connector_err(summary: &str, err: ConnectorError) -> ToolExecutionOutput {
    match err {
        ConnectorError::GuardBlocked(reason) => blocked_out(format!("{summary}: {reason}"), reason),
        ConnectorError::NotConfigured(detail) => not_configured_out("Grafana", &detail),
        other => err_out(summary, other),
    }
}

fn is_grafana_setting_disabled(params: &ChatTurnParams) -> bool {
    let raw = setting_str(params, "grafana_enabled");
    raw.eq_ignore_ascii_case("false") || raw == "0"
}

fn resolve_target_grafana_config(
    params: &ChatTurnParams,
    args: &Value,
) -> Result<GrafanaConfig, Box<ToolExecutionOutput>> {
    if is_grafana_setting_disabled(params) {
        return Err(Box::new(blocked_out(
            "Grafana connector is disabled",
            "Grafana connector is disabled in settings (`grafana_enabled = false`).",
        )));
    }
    let instances = resolve_grafana_instances(&params.settings, &params.secrets);
    if let Some(requested_id) = arg_opt_str(args, &["instance_id", "instance"]) {
        let Some(cfg) = instances
            .into_iter()
            .find(|c| c.instance_id.eq_ignore_ascii_case(&requested_id))
        else {
            return Err(Box::new(blocked_out(
                format!("Grafana instance `{requested_id}` is not configured"),
                format!("Grafana instance `{requested_id}` was not found or is disabled."),
            )));
        };
        if !cfg.has_credentials() {
            return Err(Box::new(not_configured_out(
                "Grafana",
                &format!("credentials required for instance `{requested_id}`"),
            )));
        }
        return Ok(cfg);
    }

    instances
        .into_iter()
        .find(GrafanaConfig::has_credentials)
        .ok_or_else(|| {
            Box::new(not_configured_out(
                "Grafana",
                "base URL and credentials required",
            ))
        })
}

fn arg_opt_i64(args: &Value, key: &str) -> Option<i64> {
    args.get(key).and_then(Value::as_i64)
}

fn arg_opt_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(Value::as_u64)
}

fn arg_bool(args: &Value, key: &str, default: bool) -> bool {
    match args.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.trim().eq_ignore_ascii_case("true") || s.trim() == "1",
        _ => default,
    }
}

fn arg_tags(args: &Value) -> Vec<String> {
    match args.get("tags") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_baseline_offset_secs(args: &Value) -> Result<Option<u64>, Box<ToolExecutionOutput>> {
    if let Some(val) = args.get("baseline_offset_secs") {
        if let Some(n) = val.as_i64() {
            if n < 0 {
                return Err(Box::new(blocked_out(
                    "Invalid baseline_offset_secs",
                    "baseline_offset_secs must be a non-negative integer.",
                )));
            }
            return Ok((n > 0).then_some(n as u64));
        }
    }
    let Some(raw) = arg_opt_str(args, &["compare_baseline"]) else {
        return Ok(None);
    };
    match raw.to_ascii_lowercase().as_str() {
        "24h" | "1d" | "day" => Ok(Some(86_400)),
        "7d" | "1w" | "week" => Ok(Some(604_800)),
        "1h" => Ok(Some(3_600)),
        "12h" => Ok(Some(43_200)),
        _ => Err(Box::new(blocked_out(
            "Invalid compare_baseline window",
            format!(
                "Unsupported compare_baseline `{raw}`; use '24h', '7d', or explicit baseline_offset_secs."
            ),
        ))),
    }
}

pub(crate) async fn execute_grafana_tool(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
) -> ToolExecutionOutput {
    execute_grafana_inner(params, tool_name, args, None).await
}

pub(crate) async fn execute_grafana_tool_with_transport(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
    tx: &dyn HttpJsonTransport,
) -> ToolExecutionOutput {
    execute_grafana_inner(params, tool_name, args, Some(tx)).await
}

async fn execute_grafana_inner(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> ToolExecutionOutput {
    // Validate query guardrails BEFORE resolving config so malicious/unbounded
    // LogQL & PromQL queries fail closed as `status: "blocked"` even offline.
    let validated_query = match tool_name {
        "grafana_loki_query" => {
            let raw = arg_first_str(args, &["query", "logql", "expr"]);
            match validate_readonly_logql(&raw) {
                Ok(q) => Some(q),
                Err(e) => return blocked_out(format!("LogQL blocked: {e}"), e),
            }
        }
        "grafana_promql_query" => {
            let raw = arg_first_str(args, &["query", "promql", "expr"]);
            match validate_readonly_promql(&raw) {
                Ok(q) => Some(q),
                Err(e) => return blocked_out(format!("PromQL blocked: {e}"), e),
            }
        }
        _ => None,
    };

    let baseline_offset_secs = if tool_name == "grafana_promql_query" {
        match parse_baseline_offset_secs(args) {
            Ok(v) => v,
            Err(out) => return *out,
        }
    } else {
        None
    };

    // Check required ID parameters before config lookup for deterministic errors.
    let req_id = match tool_name {
        "grafana_get_alert_rule" => {
            let v = arg_first_str(args, &["uid_or_name", "uid", "rule_uid", "name"]);
            if v.is_empty() {
                return missing_arg_out(tool_name, "uid_or_name");
            }
            v
        }
        "grafana_get_dashboard" => {
            let v = arg_first_str(args, &["uid", "dashboard_uid"]);
            if v.is_empty() {
                return missing_arg_out(tool_name, "uid");
            }
            v
        }
        _ => String::new(),
    };

    let cfg = match resolve_target_grafana_config(params, args) {
        Ok(c) => c,
        Err(out) => return *out,
    };
    let instance_id = cfg.instance_id.clone();
    let client = GrafanaClient::new(cfg);
    let default_tx = client.transport();
    let tx: &dyn HttpJsonTransport = tx_override.unwrap_or(&default_tx);

    match tool_name {
        "grafana_list_alerts" => {
            let limit = arg_limit(args, 25);
            match client.list_alerts_raw_with_transport(limit, tx).await {
                Ok(raw_alerts) => {
                    let serialized: Vec<Value> = raw_alerts
                        .into_iter()
                        .filter_map(|a| serde_json::to_value(a).ok())
                        .collect();
                    let filtered = filter_grafana_alerts_for_tenant(
                        serialized,
                        &params.tenant_id,
                        &params.policy.env_tenant_fields,
                    );
                    ok_out(
                        format!(
                            "Listed {} Grafana alert(s) on `{instance_id}`",
                            filtered.len()
                        ),
                        json!({
                            "instance_id": instance_id,
                            "count": filtered.len(),
                            "alerts": filtered
                        }),
                    )
                }
                Err(e) => map_connector_err("Grafana list alerts failed", e),
            }
        }
        "grafana_get_alert_rule" => match client.get_alert_rule_with_transport(&req_id, tx).await {
            Ok(rule) => guard_grafana_alert_rule(
                rule,
                &req_id,
                &instance_id,
                &params.tenant_id,
                &params.policy.env_tenant_fields,
            ),
            Err(e) => map_connector_err("Grafana get alert rule failed", e),
        },
        "grafana_list_annotations" => {
            let limit = arg_limit(args, 25);
            let tags = arg_tags(args);
            let mut from_ms = arg_opt_i64(args, "from_ms");
            let mut to_ms = arg_opt_i64(args, "to_ms");
            if from_ms.is_none() && to_ms.is_none() {
                if let Some(lookback_min) = arg_opt_i64(args, "lookback_minutes") {
                    let now = Utc::now().timestamp_millis();
                    let clamped_min = lookback_min.clamp(1, 10_080);
                    to_ms = Some(now);
                    from_ms = Some(now - clamped_min * 60_000);
                }
            }
            match client
                .list_annotations_with_transport(from_ms, to_ms, &tags, limit, tx)
                .await
            {
                Ok(raw_annotations) => {
                    let serialized: Vec<Value> = raw_annotations
                        .into_iter()
                        .filter_map(|a| serde_json::to_value(a).ok())
                        .collect();
                    let filtered = filter_grafana_annotations_for_tenant(
                        serialized,
                        &params.tenant_id,
                        &params.policy.env_tenant_fields,
                    );
                    ok_out(
                        format!(
                            "Listed {} Grafana annotation(s) on `{instance_id}`",
                            filtered.len()
                        ),
                        json!({
                            "instance_id": instance_id,
                            "count": filtered.len(),
                            "annotations": filtered
                        }),
                    )
                }
                Err(e) => map_connector_err("Grafana list annotations failed", e),
            }
        }
        "grafana_list_datasources" => match client.list_datasources_with_transport(tx).await {
            Ok(datasources) => ok_out(
                format!(
                    "Listed {} Grafana datasource(s) on `{instance_id}`",
                    datasources.len()
                ),
                json!({
                    "instance_id": instance_id,
                    "count": datasources.len(),
                    "datasources": datasources
                }),
            ),
            Err(e) => map_connector_err("Grafana list datasources failed", e),
        },
        "grafana_search_dashboards" => {
            let query = arg_opt_str(args, &["query", "q"]);
            let tag = arg_opt_str(args, &["tag"]);
            let folder_uid = arg_opt_str(args, &["folder_uid"]);
            let limit = arg_limit(args, 20);
            match client
                .search_dashboards_with_transport(
                    query.as_deref(),
                    tag.as_deref(),
                    folder_uid.as_deref(),
                    limit,
                    tx,
                )
                .await
            {
                Ok(dashboards) => ok_out(
                    format!(
                        "Found {} Grafana dashboard(s) on `{instance_id}`",
                        dashboards.len()
                    ),
                    json!({
                        "instance_id": instance_id,
                        "count": dashboards.len(),
                        "dashboards": dashboards
                    }),
                ),
                Err(e) => map_connector_err("Grafana search dashboards failed", e),
            }
        }
        "grafana_get_dashboard" => match client.get_dashboard_with_transport(&req_id, tx).await {
            Ok(dashboard) => ok_out(
                format!("Fetched Grafana dashboard `{req_id}` on `{instance_id}`"),
                json!({ "instance_id": instance_id, "dashboard": dashboard }),
            ),
            Err(e) => map_connector_err("Grafana get dashboard failed", e),
        },
        "grafana_loki_query" => {
            let req = LokiQueryRequest {
                query: validated_query.unwrap_or_default(),
                datasource_uid: arg_opt_str(args, &["datasource_uid", "uid"]),
                start_secs: arg_opt_i64(args, "start_secs"),
                end_secs: arg_opt_i64(args, "end_secs"),
                lookback_minutes: arg_opt_u64(args, "lookback_minutes"),
                limit: arg_opt_u64(args, "limit").map(|v| v as usize),
                direction: arg_opt_str(args, &["direction"]),
            };
            match client.query_loki_with_transport(&req, tx).await {
                Ok(result) => ok_out(
                    format!("Executed read-only Loki LogQL query on `{instance_id}`"),
                    json!({ "instance_id": instance_id, "result": result }),
                ),
                Err(e) => map_connector_err("Grafana Loki query failed", e),
            }
        }
        "grafana_loki_labels" => {
            let ds_uid = arg_opt_str(args, &["datasource_uid", "uid"]);
            let label_name = arg_opt_str(args, &["label_name", "label"]);
            let start_secs = arg_opt_i64(args, "start_secs");
            let end_secs = arg_opt_i64(args, "end_secs");
            match client
                .loki_labels_with_transport(
                    ds_uid.as_deref(),
                    label_name.as_deref(),
                    start_secs,
                    end_secs,
                    tx,
                )
                .await
            {
                Ok(values) => ok_out(
                    format!(
                        "Fetched {} Loki label entry(ies) on `{instance_id}`",
                        values.len()
                    ),
                    json!({
                        "instance_id": instance_id,
                        "label_name": label_name,
                        "count": values.len(),
                        "values": values
                    }),
                ),
                Err(e) => map_connector_err("Grafana Loki labels failed", e),
            }
        }
        "grafana_promql_query" => {
            let req = PromQueryRequest {
                query: validated_query.unwrap_or_default(),
                datasource_uid: arg_opt_str(args, &["datasource_uid", "uid"]),
                range_query: arg_bool(args, "range_query", false),
                start_secs: arg_opt_i64(args, "start_secs"),
                end_secs: arg_opt_i64(args, "end_secs"),
                lookback_minutes: arg_opt_u64(args, "lookback_minutes"),
                step_secs: arg_opt_u64(args, "step_secs"),
                baseline_offset_secs,
            };
            match client.query_promql_with_transport(&req, tx).await {
                Ok(result) => ok_out(
                    format!("Executed read-only PromQL query on `{instance_id}`"),
                    json!({ "instance_id": instance_id, "result": result }),
                ),
                Err(e) => map_connector_err("Grafana PromQL query failed", e),
            }
        }
        "grafana_promql_labels" => {
            let ds_uid = arg_opt_str(args, &["datasource_uid", "uid"]);
            let label_name = arg_opt_str(args, &["label_name", "label"]);
            let start_secs = arg_opt_i64(args, "start_secs");
            let end_secs = arg_opt_i64(args, "end_secs");
            match client
                .promql_labels_with_transport(
                    ds_uid.as_deref(),
                    label_name.as_deref(),
                    start_secs,
                    end_secs,
                    tx,
                )
                .await
            {
                Ok(values) => ok_out(
                    format!(
                        "Fetched {} PromQL label entry(ies) on `{instance_id}`",
                        values.len()
                    ),
                    json!({
                        "instance_id": instance_id,
                        "label_name": label_name,
                        "count": values.len(),
                        "values": values
                    }),
                ),
                Err(e) => map_connector_err("Grafana PromQL labels failed", e),
            }
        }
        other => err_out(format!("Unknown grafana tool `{other}`"), "not implemented"),
    }
}
