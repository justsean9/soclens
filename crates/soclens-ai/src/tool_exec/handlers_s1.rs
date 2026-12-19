//! Read-only SentinelOne AI tool dispatch (DV queries, agents, activities, and shared tenant context).

use super::handlers_external::connector_http_options;
use super::handlers_s1_threats::{run_s1_list_threats, run_s1_threat_timeline};
use super::helpers::{
    adaptive_search_config, arg_first_str, arg_limit, blocked_out, err_out, missing_arg_out,
    not_configured_out, ok_out, secret_str,
};
use super::ToolExecutionOutput;
use crate::orchestrator::ChatTurnParams;
use serde_json::{json, Value};
use soclens_connectors::sentinelone::{
    validate_s1_dv_date_range, validate_s1_dv_query, S1ActivityFilter, S1AgentFilter, S1DvOptions,
    S1RetryPolicy, S1TenantScope, SentinelOneConnector, MAX_S1_DV_TIMEOUT_MS,
};
use soclens_connectors::transport::{HttpJsonTransport, ReqwestTransport};
use soclens_connectors::ConnectorError;
use std::collections::HashMap;

pub(crate) fn s1_connector(params: &ChatTurnParams) -> Option<SentinelOneConnector> {
    let base = params.settings.s1_base_url.trim();
    let tok = secret_str(params, &["s1_token", "s1_api_token"]);
    if base.is_empty() || tok.is_empty() {
        return None;
    }
    Some(SentinelOneConnector {
        base_url: base.to_string(),
        api_token: tok,
        verify_ssl: params.settings.effective_verify_ssl(),
    })
}

fn s1_reqwest_transport(params: &ChatTurnParams, conn: &SentinelOneConnector) -> ReqwestTransport {
    let (ca_bundle, https_proxy) = connector_http_options(params);
    ReqwestTransport {
        verify_ssl: conn.verify_ssl,
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
        timeout_secs: 30,
        allow_loopback_http: true,
    }
}

pub(crate) fn s1_map_err(summary: &str, err: ConnectorError) -> ToolExecutionOutput {
    match err {
        ConnectorError::GuardBlocked(r) => blocked_out(format!("{summary}: {r}"), r),
        ConnectorError::NotConfigured(d) => not_configured_out("SentinelOne", &d),
        other => err_out(summary, other),
    }
}

pub(crate) async fn resolve_s1_tenant_site_ids_with_map(
    conn: &SentinelOneConnector,
    active_tenant: &str,
    db_site_tenant_map: &HashMap<String, String>,
    tx: &dyn HttpJsonTransport,
) -> Result<S1TenantScope, ConnectorError> {
    conn.resolve_tenant_site_scope_with_map(active_tenant, db_site_tenant_map, tx)
        .await
}

pub(super) struct S1ResolvedContext {
    pub(super) conn: SentinelOneConnector,
    default_tx: ReqwestTransport,
    pub(super) scope: S1TenantScope,
}

impl S1ResolvedContext {
    pub(super) fn tx<'a>(
        &'a self,
        override_tx: Option<&'a dyn HttpJsonTransport>,
    ) -> &'a dyn HttpJsonTransport {
        override_tx.unwrap_or(&self.default_tx)
    }
}

pub(super) async fn resolve_s1_ctx(
    params: &ChatTurnParams,
    db_site_tenant_map: &HashMap<String, String>,
    s1_tx_override: Option<&dyn HttpJsonTransport>,
    err_label: &str,
) -> Result<S1ResolvedContext, Box<ToolExecutionOutput>> {
    let Some(conn) = s1_connector(params) else {
        return Err(Box::new(not_configured_out(
            "SentinelOne",
            "console URL and API token required",
        )));
    };
    let default_tx = s1_reqwest_transport(params, &conn);
    let tx: &dyn HttpJsonTransport = s1_tx_override.unwrap_or(&default_tx);
    let scope =
        resolve_s1_tenant_site_ids_with_map(&conn, &params.tenant_id, db_site_tenant_map, tx)
            .await
            .map_err(|e| Box::new(s1_map_err(err_label, e)))?;
    Ok(S1ResolvedContext {
        conn,
        default_tx,
        scope,
    })
}

pub(crate) async fn execute_s1_tool(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
    db_site_tenant_map: &HashMap<String, String>,
    s1_tx_override: Option<&dyn HttpJsonTransport>,
) -> ToolExecutionOutput {
    match tool_name {
        "s1_get_threat_timeline" => {
            run_s1_threat_timeline(params, args, db_site_tenant_map, s1_tx_override).await
        }
        "s1_dv_query" => run_s1_dv_query(params, args, db_site_tenant_map, s1_tx_override).await,
        "s1_list_agents" => {
            run_s1_list_agents(params, args, db_site_tenant_map, s1_tx_override).await
        }
        "s1_get_agent" => run_s1_get_agent(params, args, db_site_tenant_map, s1_tx_override).await,
        "s1_list_activities" => {
            run_s1_list_activities(params, args, db_site_tenant_map, s1_tx_override).await
        }
        "s1_list_threats" => {
            run_s1_list_threats(params, args, db_site_tenant_map, s1_tx_override, false).await
        }
        "s1_list_cloud_alerts" => {
            run_s1_list_threats(params, args, db_site_tenant_map, s1_tx_override, true).await
        }
        other => err_out(
            format!("Unknown SentinelOne tool `{other}`"),
            "not implemented",
        ),
    }
}

async fn run_s1_dv_query(
    params: &ChatTurnParams,
    args: &Value,
    db_site_tenant_map: &HashMap<String, String>,
    s1_tx_override: Option<&dyn HttpJsonTransport>,
) -> ToolExecutionOutput {
    let Some(raw) = args
        .get("query")
        .or_else(|| args.get("s1ql"))
        .and_then(Value::as_str)
    else {
        return missing_arg_out("s1_dv_query", "query");
    };
    let clean_q = match validate_s1_dv_query(raw) {
        Ok(q) => q,
        Err(e) => return blocked_out(format!("Blocked invalid S1QL query: {e}"), e),
    };
    let raw_from = args
        .get("from_date")
        .or_else(|| args.get("fromDate"))
        .and_then(Value::as_str);
    let raw_to = args
        .get("to_date")
        .or_else(|| args.get("toDate"))
        .and_then(Value::as_str);
    let (norm_from, norm_to) = match validate_s1_dv_date_range(raw_from, raw_to) {
        Ok(pair) => pair,
        Err(e) => return blocked_out(format!("Blocked invalid S1 DV date range: {e}"), e),
    };
    let ctx = match resolve_s1_ctx(
        params,
        db_site_tenant_map,
        s1_tx_override,
        "SentinelOne s1_dv_query failed",
    )
    .await
    {
        Ok(c) => c,
        Err(out) => return *out,
    };
    if ctx.scope.no_matching_sites {
        return ok_out(
            "SentinelOne DV query returned 0 event(s)",
            json!({ "query": clean_q, "count": 0, "events": [] }),
        );
    }
    let dv_limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|n| (n as usize).clamp(1, 100))
        .unwrap_or(50);
    let adaptive_cfg = adaptive_search_config(params);
    let opts = S1DvOptions {
        from_date: Some(norm_from),
        to_date: Some(norm_to),
        limit: dv_limit,
        site_ids: ctx.scope.site_ids.clone(),
        timeout_ms: adaptive_cfg
            .timeout_secs
            .saturating_mul(1_000)
            .clamp(1, MAX_S1_DV_TIMEOUT_MS),
        ..S1DvOptions::default()
    };
    let outcome_res = match s1_tx_override {
        Some(tx) => {
            ctx.conn
                .run_deep_visibility_query_adaptive_with_transport(
                    &clean_q,
                    &opts,
                    &adaptive_cfg,
                    S1RetryPolicy::default(),
                    tx,
                )
                .await
        }
        None => {
            let (ca_bundle, https_proxy) = connector_http_options(params);
            ctx.conn
                .run_deep_visibility_query_adaptive_with_http_options(
                    &clean_q,
                    &opts,
                    &adaptive_cfg,
                    ca_bundle,
                    https_proxy,
                )
                .await
        }
    };
    match outcome_res {
        Ok(outcome) => {
            let bisection_window = outcome.format_bisection_label();
            let res = outcome.data;
            let events = ctx.scope.filter_dv_events(&params.tenant_id, res.events);
            ok_out(
                format!("SentinelOne DV query returned {} event(s)", events.len()),
                json!({ "query_id": res.query_id, "query": res.query, "status": res.status, "count": events.len(), "events": events }),
            )
            .with_bisection_window(bisection_window)
        }
        Err(e) => s1_map_err("SentinelOne s1_dv_query failed", e),
    }
}

async fn run_s1_list_agents(
    params: &ChatTurnParams,
    args: &Value,
    db_site_tenant_map: &HashMap<String, String>,
    s1_tx_override: Option<&dyn HttpJsonTransport>,
) -> ToolExecutionOutput {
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
    let ctx = match resolve_s1_ctx(
        params,
        db_site_tenant_map,
        s1_tx_override,
        "SentinelOne s1_list_agents failed",
    )
    .await
    {
        Ok(c) => c,
        Err(out) => return *out,
    };
    if ctx.scope.no_matching_sites {
        return ok_out(
            "Listed 0 SentinelOne agent(s)",
            json!({ "count": 0, "agents": [] }),
        );
    }
    let filter = S1AgentFilter {
        ids: Vec::new(),
        computer_name_contains: (!q.is_empty()).then_some(q),
        site_ids: ctx.scope.site_ids.clone(),
        limit: Some(arg_limit(args, 20)),
    };
    match ctx
        .conn
        .fetch_agents_with_transport(&filter, ctx.tx(s1_tx_override))
        .await
    {
        Ok(raw) => {
            let agents = ctx.scope.filter_agents(&params.tenant_id, raw);
            ok_out(
                format!("Listed {} SentinelOne agent(s)", agents.len()),
                json!({ "count": agents.len(), "agents": agents }),
            )
        }
        Err(e) => s1_map_err("SentinelOne list agents failed", e),
    }
}

async fn run_s1_get_agent(
    params: &ChatTurnParams,
    args: &Value,
    db_site_tenant_map: &HashMap<String, String>,
    s1_tx_override: Option<&dyn HttpJsonTransport>,
) -> ToolExecutionOutput {
    let agent_needle = arg_first_str(args, &["agent_id", "hostname", "computer_name", "id"]);
    if agent_needle.is_empty() {
        return missing_arg_out("s1_get_agent", "agent_id");
    }
    if agent_needle.chars().any(char::is_control) {
        return blocked_out(
            "Blocked invalid SentinelOne agent_id",
            "control characters rejected",
        );
    }
    let ctx = match resolve_s1_ctx(
        params,
        db_site_tenant_map,
        s1_tx_override,
        "SentinelOne s1_get_agent failed",
    )
    .await
    {
        Ok(c) => c,
        Err(out) => return *out,
    };
    if ctx.scope.no_matching_sites {
        return ok_out(
            "SentinelOne agent lookup: 0 matching agent(s)",
            json!({ "count": 0, "agent": Value::Null, "agents": [] }),
        );
    }
    let tx = ctx.tx(s1_tx_override);
    let has_id = args
        .get("agent_id")
        .or_else(|| args.get("id"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let mut raw = if has_id {
        let by_id = S1AgentFilter {
            ids: vec![agent_needle.clone()],
            computer_name_contains: None,
            site_ids: ctx.scope.site_ids.clone(),
            limit: Some(5),
        };
        match ctx.conn.fetch_agents_with_transport(&by_id, tx).await {
            Ok(v) => v,
            Err(e) => return s1_map_err("SentinelOne get agent failed", e),
        }
    } else {
        Vec::new()
    };
    if raw.is_empty() && (!has_id || args.get("hostname").is_none()) {
        let by_name = S1AgentFilter {
            ids: Vec::new(),
            computer_name_contains: Some(agent_needle),
            site_ids: ctx.scope.site_ids.clone(),
            limit: Some(5),
        };
        match ctx.conn.fetch_agents_with_transport(&by_name, tx).await {
            Ok(v) => raw = v,
            Err(e) => return s1_map_err("SentinelOne get agent failed", e),
        }
    }
    let had_rows = !raw.is_empty();
    let agents = ctx.scope.filter_agents(&params.tenant_id, raw);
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

async fn run_s1_list_activities(
    params: &ChatTurnParams,
    args: &Value,
    db_site_tenant_map: &HashMap<String, String>,
    s1_tx_override: Option<&dyn HttpJsonTransport>,
) -> ToolExecutionOutput {
    let tid = arg_first_str(args, &["threat_id", "id"]);
    if tid.chars().any(char::is_control) {
        return blocked_out(
            "Blocked invalid SentinelOne threat_id",
            "control characters rejected",
        );
    }
    let ctx = match resolve_s1_ctx(
        params,
        db_site_tenant_map,
        s1_tx_override,
        "SentinelOne s1_list_activities failed",
    )
    .await
    {
        Ok(c) => c,
        Err(out) => return *out,
    };
    if ctx.scope.no_matching_sites {
        return ok_out(
            "Listed 0 SentinelOne activity item(s)",
            json!({ "count": 0, "activities": [] }),
        );
    }
    let filter = S1ActivityFilter {
        threat_ids: if tid.is_empty() {
            Vec::new()
        } else {
            vec![tid.clone()]
        },
        site_ids: ctx.scope.site_ids.clone(),
        activity_types: Vec::new(),
        limit: Some(arg_limit(args, 20)),
    };
    match ctx
        .conn
        .fetch_activities_with_transport(&filter, ctx.tx(s1_tx_override))
        .await
    {
        Ok(raw) => {
            let activities = ctx.scope.filter_activities(&params.tenant_id, raw);
            ok_out(
                format!("Listed {} SentinelOne activity item(s)", activities.len()),
                json!({ "count": activities.len(), "threat_id": (!tid.is_empty()).then_some(tid), "activities": activities }),
            )
        }
        Err(e) => s1_map_err("SentinelOne list activities failed", e),
    }
}

#[cfg(test)]
#[path = "s1_tool_tests.rs"]
mod s1_tool_tests;
