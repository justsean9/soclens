use super::handlers_external::connector_http_options;
use super::helpers::{
    arg_first_str, arg_limit, arg_opt_str, arg_u32, blocked_out, err_out, missing_arg_out,
    not_configured_out, ok_out, secret_str, setting_or_default, setting_str, verify_ssl_flag,
};
use super::tenant_filter::{
    filter_snow_contacts_for_tenant, filter_snow_incidents_for_tenant, guard_snow_incident_detail,
};
use super::ToolExecutionOutput;
use crate::orchestrator::ChatTurnParams;
use serde_json::{json, Value};
use soclens_connectors::servicenow::{
    validate_servicenow_table, validate_snow_hex_sys_id, ServiceNowAuthMode, ServiceNowConfig,
    ServiceNowConnector,
};
use soclens_connectors::slack::{SlackConfig, SlackConnector};
use soclens_connectors::xmatters::{XMattersAuthMode, XMattersConfig, XMattersConnector};

fn build_servicenow(params: &ChatTurnParams) -> Option<ServiceNowConnector> {
    let enabled = setting_str(params, "servicenow_enabled");
    if enabled.eq_ignore_ascii_case("false") || enabled == "0" {
        return None;
    }
    let instance_url = setting_str(params, "servicenow_instance_url");
    if instance_url.is_empty() {
        return None;
    }
    let auth_mode = ServiceNowAuthMode::from_str_lossy(&setting_or_default(
        params,
        "servicenow_auth_mode",
        "oauth2_client_credentials",
    ));
    let username = setting_str(params, "servicenow_username");
    let password = secret_str(params, &["servicenow_password"]);
    let client_id = setting_str(params, "servicenow_client_id");
    let client_secret = secret_str(params, &["servicenow_client_secret"]);
    let has_auth = match auth_mode {
        ServiceNowAuthMode::Basic => !username.is_empty() && !password.is_empty(),
        ServiceNowAuthMode::OAuth2ClientCredentials => {
            !client_id.is_empty() && !client_secret.is_empty()
        }
        ServiceNowAuthMode::OAuth2Password => {
            !client_id.is_empty()
                && !client_secret.is_empty()
                && !username.is_empty()
                && !password.is_empty()
        }
    };
    if !has_auth {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    let portal_raw = setting_str(params, "servicenow_web_portal_url");
    Some(ServiceNowConnector::new(ServiceNowConfig {
        instance_url,
        web_portal_url: (!portal_raw.is_empty()).then_some(portal_raw),
        auth_mode,
        username,
        password,
        client_id,
        client_secret,
        table: setting_or_default(params, "servicenow_table", "incident"),
        verify_ssl: verify_ssl_flag(params, "servicenow_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
        timeout_secs: 30,
        max_retries: 2,
        retry_base_delay_ms: 250,
    }))
}

fn build_xmatters(params: &ChatTurnParams) -> Option<XMattersConnector> {
    let base_url = setting_str(params, "xmatters_base_url");
    if base_url.is_empty() {
        return None;
    }
    let auth_mode = XMattersAuthMode::from_str_lossy(&setting_or_default(
        params,
        "xmatters_auth_mode",
        "api_key",
    ));
    let api_key = secret_str(params, &["xmatters_api_key"]);
    let api_secret = secret_str(params, &["xmatters_api_secret"]);
    let username = setting_str(params, "xmatters_username");
    let password = secret_str(params, &["xmatters_password"]);
    let client_id = setting_str(params, "xmatters_client_id");
    let has_auth = match auth_mode {
        XMattersAuthMode::ApiKey => !api_key.is_empty() && !api_secret.is_empty(),
        XMattersAuthMode::Basic => !username.is_empty() && !password.is_empty(),
        XMattersAuthMode::OAuth2 => {
            !client_id.is_empty() && !username.is_empty() && !password.is_empty()
        }
    };
    if !has_auth {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(XMattersConnector::new(XMattersConfig {
        base_url,
        auth_mode,
        api_key,
        api_secret,
        username,
        password,
        client_id,
        flow_trigger_url: secret_str(params, &["xmatters_flow_trigger_url"]),
        default_group: setting_str(params, "xmatters_default_group"),
        verify_ssl: verify_ssl_flag(params, "xmatters_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

fn build_slack(params: &ChatTurnParams) -> Option<SlackConnector> {
    let enabled = setting_str(params, "slack_enabled");
    if enabled.eq_ignore_ascii_case("false") || enabled == "0" {
        return None;
    }
    let bot_token = secret_str(params, &["slack_bot_token"]);
    if bot_token.is_empty() {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(SlackConnector::new(SlackConfig {
        api_base_url: setting_or_default(params, "slack_api_base_url", "https://slack.com/api"),
        bot_token,
        webhook_url: secret_str(params, &["slack_webhook_url"]),
        alert_channel_id: setting_str(params, "slack_alert_channel_id"),
        default_escalation_channel_id: setting_str(params, "slack_default_escalation_channel_id"),
        war_room_prefix: setting_or_default(params, "slack_war_room_prefix", "inc-"),
        verify_ssl: verify_ssl_flag(params, "slack_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
        ..SlackConfig::default()
    }))
}

pub(crate) async fn execute_trio_tool(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
) -> ToolExecutionOutput {
    match tool_name {
        "snow_search_incidents" => {
            let Some(c) = build_servicenow(params) else {
                return not_configured_out("ServiceNow", "instance URL and credentials required");
            };
            let q = arg_first_str(args, &["query", "q", "search"]);
            let limit = arg_limit(args, 15);
            match c.search_incidents(&q, limit).await {
                Ok(rows) => {
                    let filtered = filter_snow_incidents_for_tenant(rows, &params.tenant_id);
                    ok_out(
                        format!("Found {} ServiceNow incident(s)", filtered.len()),
                        json!({ "count": filtered.len(), "incidents": filtered }),
                    )
                }
                Err(e) => err_out("ServiceNow search failed", e),
            }
        }
        "snow_get_incident" => {
            let id = arg_first_str(args, &["id", "sys_id", "number", "incident_id"]);
            if id.is_empty() {
                return missing_arg_out(tool_name, "id");
            }
            let Some(c) = build_servicenow(params) else {
                return not_configured_out("ServiceNow", "instance URL and credentials required");
            };
            match c.get_incident(&id).await {
                Ok(detail) => guard_snow_incident_detail(detail, &params.tenant_id),
                Err(e) => err_out("ServiceNow get_incident failed", e),
            }
        }
        "snow_lookup_ci" => {
            let q = arg_first_str(args, &["query", "host", "ip", "name", "ci"]);
            if q.is_empty() {
                return missing_arg_out(tool_name, "query");
            }
            let Some(c) = build_servicenow(params) else {
                return not_configured_out("ServiceNow", "instance URL and credentials required");
            };
            let limit = arg_limit(args, 15);
            match c.lookup_ci(&q, limit).await {
                Ok(cis) => ok_out(
                    format!("Found {} ServiceNow CMDB CI(s)", cis.len()),
                    json!({ "count": cis.len(), "cis": cis }),
                ),
                Err(e) => err_out("ServiceNow CMDB CI lookup failed", e),
            }
        }
        "snow_lookup_user" => {
            let q = arg_first_str(args, &["query", "user", "email", "name"]);
            if q.is_empty() {
                return missing_arg_out(tool_name, "query");
            }
            let Some(c) = build_servicenow(params) else {
                return not_configured_out("ServiceNow", "instance URL and credentials required");
            };
            let limit = arg_limit(args, 15);
            match c.lookup_user(&q, limit).await {
                Ok(res) => ok_out(
                    format!(
                        "Found {} ServiceNow user(s) and {} group(s)",
                        res.users.len(),
                        res.groups.len()
                    ),
                    json!(res),
                ),
                Err(e) => err_out("ServiceNow user lookup failed", e),
            }
        }
        "snow_lookup_contacts" => {
            let acct = match arg_opt_str(args, &["account_sys_id", "account", "company_sys_id"]) {
                Some(raw) => match validate_snow_hex_sys_id(&raw) {
                    Ok(valid) => Some(valid),
                    Err(e) => return blocked_out("Invalid ServiceNow account_sys_id", e),
                },
                None => None,
            };
            let Some(c) = build_servicenow(params) else {
                return not_configured_out("ServiceNow", "instance URL and credentials required");
            };
            let q = arg_first_str(args, &["query", "q", "name", "email", "contact"]);
            let limit = arg_limit(args, 15);
            match c.search_contacts(&q, acct.as_deref(), limit).await {
                Ok(contacts) => {
                    let filtered = filter_snow_contacts_for_tenant(contacts, &params.tenant_id);
                    ok_out(
                        format!("Found {} ServiceNow contact(s)", filtered.len()),
                        json!({ "count": filtered.len(), "contacts": filtered }),
                    )
                }
                Err(e) => err_out("ServiceNow contact lookup failed", e),
            }
        }
        "snow_lookup_products" => {
            let Some(c) = build_servicenow(params) else {
                return not_configured_out("ServiceNow", "instance URL and credentials required");
            };
            let q = arg_first_str(args, &["query", "q", "name", "model"]);
            let limit = arg_limit(args, 15);
            match c.search_products(&q, limit).await {
                Ok(products) => ok_out(
                    format!("Found {} ServiceNow product(s)", products.len()),
                    json!({ "count": products.len(), "products": products }),
                ),
                Err(e) => err_out("ServiceNow product lookup failed", e),
            }
        }
        "snow_list_catalog_items" => {
            let Some(c) = build_servicenow(params) else {
                return not_configured_out("ServiceNow", "instance URL and credentials required");
            };
            let q = arg_first_str(args, &["query", "q", "name"]);
            let limit = arg_limit(args, 15);
            match c.list_catalog_items(&q, limit).await {
                Ok(items) => ok_out(
                    format!("Found {} ServiceNow catalog item(s)", items.len()),
                    json!({ "count": items.len(), "catalog_items": items }),
                ),
                Err(e) => err_out("ServiceNow catalog item listing failed", e),
            }
        }
        "snow_search_cases_ritms" => {
            let valid_table = match arg_opt_str(args, &["table", "record_type"]) {
                Some(raw) => match validate_servicenow_table(&raw) {
                    Ok(t) => t,
                    Err(e) => return blocked_out("Invalid ServiceNow table", e),
                },
                None => "sn_customerservice_case",
            };
            let Some(c) = build_servicenow(params) else {
                return not_configured_out("ServiceNow", "instance URL and credentials required");
            };
            let q = arg_first_str(args, &["query", "q", "search"]);
            let limit = arg_limit(args, 15);
            match c.search_records(Some(valid_table), &q, limit).await {
                Ok(rows) => {
                    let filtered = filter_snow_incidents_for_tenant(rows, &params.tenant_id);
                    ok_out(
                        format!(
                            "Found {} ServiceNow {valid_table} record(s)",
                            filtered.len()
                        ),
                        json!({
                            "table": valid_table,
                            "count": filtered.len(),
                            "records": filtered
                        }),
                    )
                }
                Err(e) => err_out("ServiceNow case/RITM search failed", e),
            }
        }
        "xm_list_on_call" => {
            let Some(c) = build_xmatters(params) else {
                return not_configured_out("xMatters", "base URL and credentials required");
            };
            let raw_groups = arg_first_str(args, &["groups", "group"]);
            let groups: Vec<String> = if raw_groups.is_empty() {
                if c.config.default_group.trim().is_empty() {
                    Vec::new()
                } else {
                    vec![c.config.default_group.clone()]
                }
            } else {
                raw_groups
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            };
            let mps = args
                .get("members_per_shift")
                .map(|_| arg_u32(args, "members_per_shift", 3, 1, 50));
            match c.list_on_call(&groups, mps).await {
                Ok(shifts) => ok_out(
                    format!("Fetched {} xMatters on-call shift(s)", shifts.len()),
                    json!({ "count": shifts.len(), "shifts": shifts }),
                ),
                Err(e) => err_out("xMatters on-call query failed", e),
            }
        }
        "xm_list_incidents" => {
            let Some(c) = build_xmatters(params) else {
                return not_configured_out("xMatters", "base URL and credentials required");
            };
            let status = arg_opt_str(args, &["status"]);
            let limit = arg_limit(args, 15);
            match c.list_incidents(status.as_deref(), limit).await {
                Ok(items) => ok_out(
                    format!("Fetched {} xMatters incident(s)", items.len()),
                    json!({ "count": items.len(), "incidents": items }),
                ),
                Err(e) => err_out("xMatters list incidents failed", e),
            }
        }
        "xm_list_events" => {
            let Some(c) = build_xmatters(params) else {
                return not_configured_out("xMatters", "base URL and credentials required");
            };
            let status = arg_opt_str(args, &["status"]);
            let limit = arg_limit(args, 15);
            match c.list_events(status.as_deref(), limit).await {
                Ok(items) => ok_out(
                    format!("Fetched {} xMatters event(s)", items.len()),
                    json!({ "count": items.len(), "events": items }),
                ),
                Err(e) => err_out("xMatters list events failed", e),
            }
        }
        "xm_search_groups" => {
            let Some(c) = build_xmatters(params) else {
                return not_configured_out("xMatters", "base URL and credentials required");
            };
            let q = arg_first_str(args, &["query", "q", "name"]);
            let limit = arg_limit(args, 15);
            match c.search_groups(&q, limit).await {
                Ok(groups) => ok_out(
                    format!("Found {} xMatters group(s)", groups.len()),
                    json!({ "count": groups.len(), "groups": groups }),
                ),
                Err(e) => err_out("xMatters group search failed", e),
            }
        }
        "xm_search_people" => {
            let Some(c) = build_xmatters(params) else {
                return not_configured_out("xMatters", "base URL and credentials required");
            };
            let q = arg_first_str(args, &["query", "q", "name", "email"]);
            let limit = arg_limit(args, 15);
            match c.search_people(&q, limit).await {
                Ok(people) => ok_out(
                    format!("Found {} xMatters responder(s)", people.len()),
                    json!({ "count": people.len(), "people": people }),
                ),
                Err(e) => err_out("xMatters people search failed", e),
            }
        }
        "slack_list_channels" => {
            let Some(c) = build_slack(params) else {
                return not_configured_out("Slack", "bot token (xoxb-...) required");
            };
            let types = arg_opt_str(args, &["types"]);
            let limit = arg_limit(args, 25);
            match c.list_channels(types.as_deref(), limit).await {
                Ok(channels) => ok_out(
                    format!("Listed {} Slack channel(s)", channels.len()),
                    json!({ "count": channels.len(), "channels": channels }),
                ),
                Err(e) => err_out("Slack list channels failed", e),
            }
        }
        "slack_read_channel_history" => {
            let Some(c) = build_slack(params) else {
                return not_configured_out("Slack", "bot token (xoxb-...) required");
            };
            let ch = arg_first_str(args, &["channel_id", "channel"]);
            let target = if ch.is_empty() {
                c.config.alert_channel_id.clone()
            } else {
                ch
            };
            if target.is_empty() {
                return missing_arg_out(tool_name, "channel_id");
            }
            let limit = arg_limit(args, 20);
            match c.read_channel_history(&target, limit).await {
                Ok(msgs) => ok_out(
                    format!("Read {} Slack message(s) from {target}", msgs.len()),
                    json!({ "channel_id": target, "count": msgs.len(), "messages": msgs }),
                ),
                Err(e) => err_out("Slack read channel history failed", e),
            }
        }
        "slack_read_thread" => {
            let Some(c) = build_slack(params) else {
                return not_configured_out("Slack", "bot token (xoxb-...) required");
            };
            let ch = arg_first_str(args, &["channel_id", "channel"]);
            let target = if ch.is_empty() {
                c.config.alert_channel_id.clone()
            } else {
                ch
            };
            let ts = arg_first_str(args, &["thread_ts", "ts"]);
            if target.is_empty() {
                return missing_arg_out(tool_name, "channel_id");
            }
            if ts.is_empty() {
                return missing_arg_out(tool_name, "thread_ts");
            }
            let limit = arg_limit(args, 25);
            match c.read_thread(&target, &ts, limit).await {
                Ok(msgs) => ok_out(
                    format!("Read {} Slack thread reply(ies)", msgs.len()),
                    json!({ "channel_id": target, "thread_ts": ts, "count": msgs.len(), "messages": msgs }),
                ),
                Err(e) => err_out("Slack read thread failed", e),
            }
        }
        "slack_lookup_user" => {
            let query = arg_first_str(args, &["email_or_id", "user", "email", "query"]);
            if query.is_empty() {
                return missing_arg_out(tool_name, "email_or_id");
            }
            let Some(c) = build_slack(params) else {
                return not_configured_out("Slack", "bot token (xoxb-...) required");
            };
            match c.lookup_user(&query).await {
                Ok(user) => ok_out(format!("Resolved Slack user {}", user.name), json!(user)),
                Err(e) => err_out("Slack lookup user failed", e),
            }
        }
        other => err_out(format!("Unknown trio tool `{other}`"), "not implemented"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soclens_core::{AIPolicyConfig, ConnectorSettings};
    use std::collections::HashMap;

    fn mk_slack_params(enabled: Option<&str>) -> ChatTurnParams {
        let mut settings = ConnectorSettings::default();
        if let Some(v) = enabled {
            settings
                .custom_fields
                .insert("slack_enabled".into(), v.into());
        }
        ChatTurnParams {
            scope_type: "channel".into(),
            scope_id: "ch-1".into(),
            sub_id: "default".into(),
            analyst: "analyst".into(),
            tenant_id: "global".into(),
            prompt: String::new(),
            persona_system_prompt: String::new(),
            settings,
            secrets: HashMap::from([(
                "slack_bot_token".into(),
                format!(
                    "{}-111111111111-222222222222-testtok9999",
                    concat!("xox", "b")
                ),
            )]),
            policy: AIPolicyConfig::default(),
            sigma_profile: Default::default(),
            provider_override: None,
            model_override: None,
            reasoning_effort: None,
            enable_tools: true,
            ..Default::default()
        }
    }

    #[test]
    fn build_slack_fails_closed_when_slack_disabled() {
        assert!(build_slack(&mk_slack_params(Some("false"))).is_none());
        assert!(build_slack(&mk_slack_params(Some("FALSE"))).is_none());
        assert!(build_slack(&mk_slack_params(Some("0"))).is_none());
        assert!(build_slack(&mk_slack_params(Some("true"))).is_some());
        assert!(build_slack(&mk_slack_params(None)).is_some());
    }
}
