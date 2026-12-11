//! SentinelOne threat listing, cloud-alert filtering, and fail-closed threat timeline AI handlers.

use super::handlers_external::filter_threats_for_tenant;
use super::handlers_s1::{resolve_s1_ctx, s1_map_err};
use super::helpers::{arg_first_str, arg_limit, blocked_out, ok_out};
use super::{tenant_matches_scope, ToolExecutionOutput};
use crate::orchestrator::ChatTurnParams;
use serde_json::{json, Value};
use soclens_connectors::sentinelone::{
    build_s1_threat_timeline_payload, is_s1_cloud_alert, S1ActivityFilter,
};
use soclens_connectors::transport::HttpJsonTransport;
use std::collections::HashMap;

pub(super) async fn run_s1_list_threats(
    params: &ChatTurnParams,
    args: &Value,
    db_site_tenant_map: &HashMap<String, String>,
    s1_tx_override: Option<&dyn HttpJsonTransport>,
    cloud_only: bool,
) -> ToolExecutionOutput {
    let tool_label = if cloud_only {
        "s1_list_cloud_alerts"
    } else {
        "s1_list_threats"
    };
    let ctx = match resolve_s1_ctx(
        params,
        db_site_tenant_map,
        s1_tx_override,
        &format!("SentinelOne {tool_label} failed"),
    )
    .await
    {
        Ok(c) => c,
        Err(out) => return *out,
    };
    if ctx.scope.no_matching_sites {
        return ok_out(
            format!("SentinelOne {tool_label}: 0 item(s)"),
            json!({ "count": 0, "items": [] }),
        );
    }
    let limit = arg_limit(args, 15);
    let fetch_limit = if cloud_only {
        limit.saturating_mul(3).clamp(15, 100)
    } else {
        limit
    };
    match ctx
        .conn
        .fetch_threats_for_sites_with_transport(
            "ws_default",
            fetch_limit,
            &ctx.scope.site_ids,
            &ctx.scope.site_tenant_map,
            ctx.tx(s1_tx_override),
        )
        .await
    {
        Ok(raw) => {
            let scoped = filter_threats_for_tenant(raw, &params.tenant_id);
            let items: Vec<_> = if cloud_only {
                scoped
                    .into_iter()
                    .filter(is_s1_cloud_alert)
                    .take(limit)
                    .collect()
            } else {
                scoped.into_iter().take(limit).collect()
            };
            ok_out(
                format!("SentinelOne {tool_label}: {} item(s)", items.len()),
                json!({ "count": items.len(), "items": items }),
            )
        }
        Err(e) => s1_map_err(&format!("SentinelOne {tool_label} failed"), e),
    }
}

pub(super) async fn run_s1_threat_timeline(
    params: &ChatTurnParams,
    args: &Value,
    db_site_tenant_map: &HashMap<String, String>,
    s1_tx_override: Option<&dyn HttpJsonTransport>,
) -> ToolExecutionOutput {
    let tid = arg_first_str(args, &["threat_id", "id"]);
    if tid.chars().any(char::is_control) || tid.contains(',') {
        return blocked_out(
            "Blocked invalid SentinelOne threat_id",
            "invalid characters rejected",
        );
    }
    let ctx = match resolve_s1_ctx(
        params,
        db_site_tenant_map,
        s1_tx_override,
        "SentinelOne failed",
    )
    .await
    {
        Ok(c) => c,
        Err(out) => return *out,
    };
    if ctx.scope.no_matching_sites {
        return ok_out(
            "Fetched 0 SentinelOne threat timeline event(s)",
            json!({ "count": 0, "threats": [], "activities": [], "notes": [], "timeline": [] }),
        );
    }
    let tx = ctx.tx(s1_tx_override);
    let limit = arg_limit(args, 15);
    let threat_ids = if tid.is_empty() {
        Vec::new()
    } else {
        vec![tid.clone()]
    };
    let raw_threats = match ctx
        .conn
        .fetch_threats_filtered_with_transport(
            "ws_default",
            limit,
            &threat_ids,
            &ctx.scope.site_ids,
            &ctx.scope.site_tenant_map,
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
    if !tid.is_empty() && !threats.iter().any(|t| t.external_id == tid) {
        return blocked_out(
            "Blocked SentinelOne threat timeline access",
            "Requested threat was not found within the active tenant scope.",
        );
    }
    let act_filter = S1ActivityFilter {
        threat_ids,
        site_ids: ctx.scope.site_ids.clone(),
        activity_types: Vec::new(),
        limit: Some(limit),
    };
    let activities = match ctx
        .conn
        .fetch_activities_with_transport(&act_filter, tx)
        .await
    {
        Ok(a) => ctx.scope.filter_activities(&params.tenant_id, a),
        Err(e) => return s1_map_err("SentinelOne threat activities failed", e),
    };
    let notes = if !tid.is_empty() {
        match ctx.conn.list_threat_notes_with_transport(&tid, tx).await {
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
