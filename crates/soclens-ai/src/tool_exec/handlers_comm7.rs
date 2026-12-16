use super::handlers_external::connector_http_options;
use super::helpers::{
    arg_first_str, arg_limit, arg_opt_str, arg_u32, blocked_out, err_out, missing_arg_out,
    not_configured_out, ok_out, secret_str, setting_or_default, setting_str, verify_ssl_flag,
};
use super::tenant_filter::{
    filter_crowdstrike_alerts_for_tenant, filter_defender_incidents_for_tenant,
    filter_wiz_issues_for_tenant,
};
use super::ToolExecutionOutput;
use crate::orchestrator::ChatTurnParams;
use serde_json::{json, Value};
use soclens_connectors::cortex_xdr::{CortexXdrConfig, CortexXdrConnector};
use soclens_connectors::crowdstrike::{CrowdStrikeConfig, CrowdStrikeConnector};
use soclens_connectors::ms_defender_xdr::{
    MsDefenderXdrConfig, MsDefenderXdrConnector, DEFAULT_ENTRA_AUTH_BASE_URL,
};
use soclens_connectors::ms_sentinel::{
    validate_readonly_kql, MsSentinelConfig, MsSentinelConnector, DEFAULT_SENTINEL_AUTH_BASE_URL,
};
use soclens_connectors::proofpoint_tap::{ProofpointTapConfig, ProofpointTapConnector};
use soclens_connectors::tenable::{TenableConfig, TenableConnector};
use soclens_connectors::wiz::{WizConfig, WizConnector, DEFAULT_WIZ_AUDIENCE};

fn build_tenable(params: &ChatTurnParams) -> Option<TenableConnector> {
    let access_key = secret_str(params, &["tenable_access_key"]);
    let secret_key = secret_str(params, &["tenable_secret_key"]);
    if access_key.is_empty() || secret_key.is_empty() {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(TenableConnector::new(TenableConfig {
        base_url: setting_or_default(params, "tenable_base_url", "https://cloud.tenable.com"),
        access_key,
        secret_key,
        verify_ssl: verify_ssl_flag(params, "tenable_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

fn build_crowdstrike(params: &ChatTurnParams) -> Option<CrowdStrikeConnector> {
    let client_id = setting_str(params, "crowdstrike_client_id");
    let client_secret = secret_str(params, &["crowdstrike_client_secret"]);
    if client_id.is_empty() || client_secret.is_empty() {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(CrowdStrikeConnector::new(CrowdStrikeConfig {
        base_url: setting_or_default(
            params,
            "crowdstrike_base_url",
            "https://api.crowdstrike.com",
        ),
        client_id,
        client_secret,
        verify_ssl: verify_ssl_flag(params, "crowdstrike_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

fn build_defender(params: &ChatTurnParams) -> Option<MsDefenderXdrConnector> {
    let tenant_id = setting_str(params, "ms_defender_tenant_id");
    let client_id = setting_str(params, "ms_defender_client_id");
    let client_secret = secret_str(params, &["ms_defender_client_secret"]);
    if tenant_id.is_empty() || client_id.is_empty() || client_secret.is_empty() {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(MsDefenderXdrConnector::new(MsDefenderXdrConfig {
        tenant_id,
        client_id,
        client_secret,
        graph_base_url: setting_or_default(
            params,
            "ms_defender_graph_base_url",
            "https://graph.microsoft.com",
        ),
        mde_base_url: setting_or_default(
            params,
            "ms_defender_mde_base_url",
            "https://api.security.microsoft.com",
        ),
        mde_scope: setting_or_default(
            params,
            "ms_defender_mde_scope",
            "https://api.securitycenter.microsoft.com/.default",
        ),
        verify_ssl: verify_ssl_flag(params, "ms_defender_verify_ssl"),
        auth_base_url: DEFAULT_ENTRA_AUTH_BASE_URL.into(),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

fn build_sentinel(params: &ChatTurnParams) -> Option<MsSentinelConnector> {
    let tenant_id = setting_str(params, "ms_sentinel_tenant_id");
    let client_id = setting_str(params, "ms_sentinel_client_id");
    let client_secret = secret_str(params, &["ms_sentinel_client_secret"]);
    let workspace_id = setting_str(params, "ms_sentinel_workspace_id");
    if tenant_id.is_empty()
        || client_id.is_empty()
        || client_secret.is_empty()
        || workspace_id.is_empty()
    {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(MsSentinelConnector::new(MsSentinelConfig {
        tenant_id,
        client_id,
        client_secret,
        subscription_id: setting_str(params, "ms_sentinel_subscription_id"),
        resource_group: setting_str(params, "ms_sentinel_resource_group"),
        workspace_name: setting_str(params, "ms_sentinel_workspace_name"),
        workspace_id,
        arm_base_url: setting_or_default(
            params,
            "ms_sentinel_arm_base_url",
            "https://management.azure.com",
        ),
        logs_base_url: setting_or_default(
            params,
            "ms_sentinel_logs_base_url",
            "https://api.loganalytics.azure.com",
        ),
        verify_ssl: verify_ssl_flag(params, "ms_sentinel_verify_ssl"),
        auth_base_url: DEFAULT_SENTINEL_AUTH_BASE_URL.into(),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

fn build_cortex(params: &ChatTurnParams) -> Option<CortexXdrConnector> {
    let base_url = setting_str(params, "cortex_xdr_base_url");
    let api_key_id = setting_str(params, "cortex_xdr_api_key_id");
    let api_key = secret_str(params, &["cortex_xdr_api_key"]);
    if base_url.is_empty() || api_key_id.is_empty() || api_key.is_empty() {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(CortexXdrConnector::new(CortexXdrConfig {
        base_url,
        api_key_id,
        api_key,
        auth_mode: setting_or_default(params, "cortex_xdr_auth_mode", "advanced"),
        verify_ssl: verify_ssl_flag(params, "cortex_xdr_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

fn build_wiz(params: &ChatTurnParams) -> Option<WizConnector> {
    let api_url = setting_str(params, "wiz_api_url");
    let client_id = setting_str(params, "wiz_client_id");
    let client_secret = secret_str(params, &["wiz_client_secret"]);
    if api_url.is_empty() || client_id.is_empty() || client_secret.is_empty() {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(WizConnector::new(WizConfig {
        auth_url: setting_or_default(
            params,
            "wiz_auth_url",
            "https://auth.app.wiz.io/oauth/token",
        ),
        api_url,
        client_id,
        client_secret,
        verify_ssl: verify_ssl_flag(params, "wiz_verify_ssl"),
        audience: DEFAULT_WIZ_AUDIENCE.into(),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

fn build_proofpoint(params: &ChatTurnParams) -> Option<ProofpointTapConnector> {
    let principal = setting_str(params, "proofpoint_tap_principal");
    let secret = secret_str(params, &["proofpoint_tap_secret"]);
    if principal.is_empty() || secret.is_empty() {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(ProofpointTapConnector::new(ProofpointTapConfig {
        base_url: setting_or_default(
            params,
            "proofpoint_tap_base_url",
            "https://tap-api-v2.proofpoint.com",
        ),
        principal,
        secret,
        verify_ssl: verify_ssl_flag(params, "proofpoint_tap_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

pub(crate) async fn execute_comm7_tool(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
) -> ToolExecutionOutput {
    match tool_name {
        "tenable_list_vulns" => {
            let Some(c) = build_tenable(params) else {
                return not_configured_out("Tenable VM", "access key and secret key required");
            };
            let limit = arg_limit(args, 20);
            match c.list_vulns(limit).await {
                Ok(vulns) => ok_out(
                    format!("Listed {} Tenable vulnerability(ies)", vulns.len()),
                    json!({ "count": vulns.len(), "vulnerabilities": vulns }),
                ),
                Err(e) => err_out("Tenable list vulns failed", e),
            }
        }
        "crowdstrike_search_alerts" => {
            let Some(c) = build_crowdstrike(params) else {
                return not_configured_out("CrowdStrike Falcon", "client ID and secret required");
            };
            let filter = arg_opt_str(args, &["filter", "query", "fql"]);
            let limit = arg_limit(args, 15);
            match c.search_alerts(filter.as_deref(), limit).await {
                Ok(raw) => {
                    let alerts = filter_crowdstrike_alerts_for_tenant(raw, &params.tenant_id);
                    ok_out(
                        format!("Found {} CrowdStrike alert(s)", alerts.len()),
                        json!({ "count": alerts.len(), "alerts": alerts }),
                    )
                }
                Err(e) => err_out("CrowdStrike alert search failed", e),
            }
        }
        "crowdstrike_get_device" => {
            let id = arg_first_str(args, &["device_id", "hostname", "id", "query"]);
            if id.is_empty() {
                return missing_arg_out(tool_name, "device_id");
            }
            let Some(c) = build_crowdstrike(params) else {
                return not_configured_out("CrowdStrike Falcon", "client ID and secret required");
            };
            match c.get_device(&id).await {
                Ok(Some(dev)) => ok_out("Fetched CrowdStrike host device", dev),
                Ok(None) => ok_out(
                    "No matching CrowdStrike device found",
                    json!({ "found": false }),
                ),
                Err(e) => err_out("CrowdStrike get device failed", e),
            }
        }
        "defender_list_incidents" => {
            let Some(c) = build_defender(params) else {
                return not_configured_out(
                    "Microsoft Defender XDR",
                    "tenant ID, client ID, and secret required",
                );
            };
            let limit = arg_limit(args, 15);
            match c.list_incidents(limit).await {
                Ok(raw) => {
                    let incidents = filter_defender_incidents_for_tenant(raw, &params.tenant_id);
                    ok_out(
                        format!("Listed {} Defender XDR incident(s)", incidents.len()),
                        json!({ "count": incidents.len(), "incidents": incidents }),
                    )
                }
                Err(e) => err_out("Defender XDR list incidents failed", e),
            }
        }
        "sentinel_query_kql" => {
            let kql = arg_first_str(args, &["kql", "query"]);
            let safe_kql = match validate_readonly_kql(&kql) {
                Ok(q) => q,
                Err(e) => return blocked_out(format!("KQL blocked: {e}"), e),
            };
            let Some(c) = build_sentinel(params) else {
                return not_configured_out(
                    "Microsoft Sentinel",
                    "tenant ID, client credentials, and workspace ID required",
                );
            };
            let timespan = arg_opt_str(args, &["timespan"]);
            match c.query_kql_readonly(&safe_kql, timespan.as_deref()).await {
                Ok(val) => ok_out("Executed read-only Sentinel KQL query", val),
                Err(e) => err_out("Microsoft Sentinel KQL query failed", e),
            }
        }
        "cortex_list_incidents" => {
            let Some(c) = build_cortex(params) else {
                return not_configured_out(
                    "Cortex XDR",
                    "base URL, API key ID, and API key required",
                );
            };
            let limit = arg_limit(args, 15);
            match c.list_incidents(limit).await {
                Ok(incidents) => ok_out(
                    format!("Listed {} Cortex XDR incident(s)", incidents.len()),
                    json!({ "count": incidents.len(), "incidents": incidents }),
                ),
                Err(e) => err_out("Cortex XDR list incidents failed", e),
            }
        }
        "wiz_search_issues" => {
            let Some(c) = build_wiz(params) else {
                return not_configured_out("Wiz", "API URL, client ID, and client secret required");
            };
            let limit = arg_limit(args, 15);
            match c.search_issues(limit).await {
                Ok(raw) => {
                    let issues = filter_wiz_issues_for_tenant(raw, &params.tenant_id);
                    ok_out(
                        format!("Found {} Wiz cloud issue(s)", issues.len()),
                        json!({ "count": issues.len(), "issues": issues }),
                    )
                }
                Err(e) => err_out("Wiz search issues failed", e),
            }
        }
        "proofpoint_get_siem_events" => {
            let Some(c) = build_proofpoint(params) else {
                return not_configured_out(
                    "Proofpoint TAP",
                    "service principal and secret required",
                );
            };
            let since = arg_u32(args, "since_seconds", 3600, 60, 3600);
            match c.get_siem_events(since).await {
                Ok(val) => ok_out(
                    format!("Fetched Proofpoint TAP SIEM events ({since}s window)"),
                    val,
                ),
                Err(e) => err_out("Proofpoint TAP SIEM fetch failed", e),
            }
        }
        other => err_out(
            format!("Unknown commercial tool `{other}`"),
            "not implemented",
        ),
    }
}
