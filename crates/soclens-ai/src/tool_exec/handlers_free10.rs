use super::handlers_external::{connector_http_options, filter_threats_for_tenant};
use super::helpers::{
    arg_first_str, arg_limit, arg_opt_str, build_reqwest_transport, err_out, missing_arg_out,
    not_configured_out, ok_out, secret_str, setting_or_default, setting_str, verify_ssl_flag,
};
use super::tenant_filter::filter_iris_cases_for_tenant;
use super::ToolExecutionOutput;
use crate::orchestrator::ChatTurnParams;
use serde_json::{json, Value};
use soclens_connectors::cloudflare::{CloudflareConfig, CloudflareConnector};
use soclens_connectors::dfir_iris::{DfirIrisConfig, DfirIrisConnector};
use soclens_connectors::elastic_security::{ElasticSecurityConfig, ElasticSecurityConnector};
use soclens_connectors::github_security::{GitHubSecurityConfig, GitHubSecurityConnector};
use soclens_connectors::jira::{JiraCloudConfig, JiraCloudConnector};
use soclens_connectors::misp::{MispConfig, MispConnector};
use soclens_connectors::okta::{OktaConfig, OktaConnector};
use soclens_connectors::opencti::{OpenCtiConfig, OpenCtiConnector};
use soclens_connectors::opensearch_siem::{OpenSearchSiemConfig, OpenSearchSiemConnector};
use soclens_connectors::wazuh::{WazuhConfig, WazuhConnector};

fn build_wazuh(params: &ChatTurnParams) -> WazuhConnector {
    let (ca_bundle, https_proxy) = connector_http_options(params);
    WazuhConnector::new(WazuhConfig {
        manager_url: setting_str(params, "wazuh_manager_url"),
        manager_user: setting_str(params, "wazuh_manager_user"),
        manager_password: secret_str(params, &["wazuh_manager_password"]),
        indexer_url: setting_str(params, "wazuh_indexer_url"),
        indexer_user: setting_str(params, "wazuh_indexer_user"),
        indexer_password: secret_str(params, &["wazuh_indexer_password"]),
        verify_ssl: verify_ssl_flag(params, "wazuh_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    })
}

fn build_elastic(params: &ChatTurnParams) -> Option<ElasticSecurityConnector> {
    let es_url = setting_str(params, "elastic_es_url");
    let kibana_url = setting_str(params, "elastic_kibana_url");
    let api_key = secret_str(params, &["elastic_api_key"]);
    let username = setting_str(params, "elastic_username");
    let password = secret_str(params, &["elastic_password"]);
    let has_url = !es_url.is_empty() || !kibana_url.is_empty();
    let has_auth = !api_key.is_empty() || (!username.is_empty() && !password.is_empty());
    if !has_url || !has_auth {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(ElasticSecurityConnector::new(ElasticSecurityConfig {
        es_url,
        kibana_url,
        api_key,
        username,
        password,
        space_id: setting_str(params, "elastic_space_id"),
        verify_ssl: verify_ssl_flag(params, "elastic_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

fn build_opensearch(params: &ChatTurnParams) -> Option<OpenSearchSiemConnector> {
    let url = setting_str(params, "opensearch_url");
    if url.is_empty() {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(OpenSearchSiemConnector::new(OpenSearchSiemConfig {
        url,
        username: setting_str(params, "opensearch_username"),
        password: secret_str(params, &["opensearch_password"]),
        api_token: secret_str(params, &["opensearch_api_token"]),
        verify_ssl: verify_ssl_flag(params, "opensearch_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

fn build_misp(params: &ChatTurnParams) -> Option<MispConnector> {
    let base_url = setting_str(params, "misp_base_url");
    let api_key = secret_str(params, &["misp_api_key"]);
    if base_url.is_empty() || api_key.is_empty() {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(MispConnector::new(MispConfig {
        base_url,
        api_key,
        verify_ssl: verify_ssl_flag(params, "misp_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

fn build_opencti(params: &ChatTurnParams) -> Option<OpenCtiConnector> {
    let base_url = setting_str(params, "opencti_base_url");
    let api_token = secret_str(params, &["opencti_api_token"]);
    if base_url.is_empty() || api_token.is_empty() {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(OpenCtiConnector::new(OpenCtiConfig {
        base_url,
        api_token,
        verify_ssl: verify_ssl_flag(params, "opencti_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

fn build_iris(params: &ChatTurnParams) -> Option<DfirIrisConnector> {
    let base_url = setting_str(params, "dfir_iris_base_url");
    let api_key = secret_str(params, &["dfir_iris_api_key"]);
    if base_url.is_empty() || api_key.is_empty() {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(DfirIrisConnector::new(DfirIrisConfig {
        base_url,
        api_key,
        verify_ssl: verify_ssl_flag(params, "dfir_iris_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

fn build_jira(params: &ChatTurnParams) -> Option<JiraCloudConnector> {
    let base_url = setting_str(params, "jira_base_url");
    let email = setting_str(params, "jira_email");
    let api_token = secret_str(params, &["jira_api_token"]);
    if base_url.is_empty() || email.is_empty() || api_token.is_empty() {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(JiraCloudConnector::new(JiraCloudConfig {
        base_url,
        email,
        api_token,
        project_key: setting_str(params, "jira_project_key"),
        issue_type: setting_or_default(params, "jira_issue_type", "Task"),
        jql_filter: setting_or_default(params, "jira_jql_filter", "ORDER BY updated DESC"),
        verify_ssl: verify_ssl_flag(params, "jira_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

fn build_github(params: &ChatTurnParams) -> Option<GitHubSecurityConnector> {
    let token = secret_str(params, &["github_token"]);
    let owner = setting_str(params, "github_owner");
    let repo = setting_str(params, "github_repo");
    if token.is_empty() || owner.is_empty() || repo.is_empty() {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(GitHubSecurityConnector::new(GitHubSecurityConfig {
        api_base_url: setting_or_default(params, "github_api_base_url", "https://api.github.com"),
        token,
        owner,
        repo,
        verify_ssl: verify_ssl_flag(params, "github_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

fn build_okta(params: &ChatTurnParams) -> Option<OktaConnector> {
    let domain_url = setting_str(params, "okta_domain_url");
    let api_token = secret_str(params, &["okta_api_token"]);
    if domain_url.is_empty() || api_token.is_empty() {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(OktaConnector::new(OktaConfig {
        domain_url,
        api_token,
        verify_ssl: verify_ssl_flag(params, "okta_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

fn build_cloudflare(params: &ChatTurnParams) -> Option<CloudflareConnector> {
    let api_token = secret_str(params, &["cloudflare_api_token"]);
    let zone_id = setting_str(params, "cloudflare_zone_id");
    if api_token.is_empty() || zone_id.is_empty() {
        return None;
    }
    let (ca_bundle, https_proxy) = connector_http_options(params);
    Some(CloudflareConnector::new(CloudflareConfig {
        api_token,
        zone_id,
        account_id: setting_str(params, "cloudflare_account_id"),
        api_base_url: setting_or_default(
            params,
            "cloudflare_api_base_url",
            "https://api.cloudflare.com/client/v4",
        ),
        verify_ssl: verify_ssl_flag(params, "cloudflare_verify_ssl"),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
    }))
}

pub(crate) async fn execute_free10_tool(
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
) -> ToolExecutionOutput {
    match tool_name {
        "wazuh_list_agents" => {
            let c = build_wazuh(params);
            if c.config.manager_url.is_empty()
                || c.config.manager_user.is_empty()
                || c.config.manager_password.is_empty()
            {
                return not_configured_out(
                    "Wazuh Manager",
                    "manager URL, user, and password required",
                );
            }
            let tx = build_reqwest_transport(params, "wazuh_verify_ssl");
            let q = arg_opt_str(args, &["query", "search", "q"]);
            let limit = arg_limit(args, 20);
            match c.list_agents_with_transport(limit, q.as_deref(), &tx).await {
                Ok(agents) => ok_out(
                    format!("Listed {} Wazuh agent(s)", agents.len()),
                    json!({ "count": agents.len(), "agents": agents }),
                ),
                Err(e) => err_out("Wazuh list agents failed", e),
            }
        }
        "wazuh_search_alerts" => {
            let c = build_wazuh(params);
            if c.config.indexer_url.is_empty() {
                return not_configured_out("Wazuh Indexer", "indexer URL required");
            }
            let tx = build_reqwest_transport(params, "wazuh_verify_ssl");
            let q = arg_opt_str(args, &["query", "search", "q"]);
            let limit = arg_limit(args, 15);
            match c
                .search_alerts_with_transport(q.as_deref(), limit, &tx)
                .await
            {
                Ok(raw) => {
                    let items = filter_threats_for_tenant(raw, &params.tenant_id);
                    ok_out(
                        format!("Found {} Wazuh alert(s)", items.len()),
                        json!({ "count": items.len(), "alerts": items }),
                    )
                }
                Err(e) => err_out("Wazuh alert search failed", e),
            }
        }
        "wazuh_search_vulns" => {
            let c = build_wazuh(params);
            if c.config.indexer_url.is_empty() {
                return not_configured_out("Wazuh Indexer", "indexer URL required");
            }
            let tx = build_reqwest_transport(params, "wazuh_verify_ssl");
            let aid = arg_opt_str(args, &["agent_id", "agent"]);
            let limit = arg_limit(args, 20);
            match c
                .search_vulns_with_transport(aid.as_deref(), limit, &tx)
                .await
            {
                Ok(vulns) => ok_out(
                    format!("Found {} Wazuh vulnerability(ies)", vulns.len()),
                    json!({ "count": vulns.len(), "vulnerabilities": vulns }),
                ),
                Err(e) => err_out("Wazuh vulnerability search failed", e),
            }
        }
        "elastic_search_alerts" => {
            let Some(c) = build_elastic(params) else {
                return not_configured_out("Elastic Security", "ES/Kibana URL and auth required");
            };
            let tx = build_reqwest_transport(params, "elastic_verify_ssl");
            let q = arg_opt_str(args, &["query", "search", "q"]);
            let limit = arg_limit(args, 15);
            match c
                .search_alerts_with_transport(q.as_deref(), limit, &tx)
                .await
            {
                Ok(raw) => {
                    let items = filter_threats_for_tenant(raw, &params.tenant_id);
                    ok_out(
                        format!("Found {} Elastic Security alert(s)", items.len()),
                        json!({ "count": items.len(), "alerts": items }),
                    )
                }
                Err(e) => err_out("Elastic Security search failed", e),
            }
        }
        "opensearch_list_findings" => {
            let Some(c) = build_opensearch(params) else {
                return not_configured_out("OpenSearch", "OpenSearch URL required");
            };
            let tx = build_reqwest_transport(params, "opensearch_verify_ssl");
            let limit = arg_limit(args, 15);
            match c.list_findings_with_transport(limit, &tx).await {
                Ok(findings) => ok_out(
                    format!("Listed {} OpenSearch finding(s)", findings.len()),
                    json!({ "count": findings.len(), "findings": findings }),
                ),
                Err(e) => err_out("OpenSearch list findings failed", e),
            }
        }
        "misp_search_attributes" => {
            let val = arg_first_str(args, &["value", "indicator", "query"]);
            if val.is_empty() {
                return missing_arg_out(tool_name, "value");
            }
            let Some(c) = build_misp(params) else {
                return not_configured_out("MISP", "base URL and API key required");
            };
            let tx = build_reqwest_transport(params, "misp_verify_ssl");
            let limit = arg_limit(args, 20);
            match c.search_attributes_with_transport(&val, limit, &tx).await {
                Ok(attrs) => ok_out(
                    format!("Found {} MISP attribute(s)", attrs.len()),
                    json!({ "count": attrs.len(), "attributes": attrs }),
                ),
                Err(e) => err_out("MISP attribute search failed", e),
            }
        }
        "opencti_search_observables" => {
            let q = arg_first_str(args, &["query", "search", "indicator", "value"]);
            if q.is_empty() {
                return missing_arg_out(tool_name, "query");
            }
            let Some(c) = build_opencti(params) else {
                return not_configured_out("OpenCTI", "base URL and API token required");
            };
            let limit = arg_limit(args, 20);
            match c.search_observables(&q, limit).await {
                Ok(val) => ok_out("Queried OpenCTI observables", val),
                Err(e) => err_out("OpenCTI observable search failed", e),
            }
        }
        "iris_search_cases" => {
            let Some(c) = build_iris(params) else {
                return not_configured_out("DFIR-IRIS", "base URL and API key required");
            };
            let tx = build_reqwest_transport(params, "dfir_iris_verify_ssl");
            let limit = arg_limit(args, 20);
            match c.search_cases_with_transport(limit, &tx).await {
                Ok(raw) => {
                    let cases = filter_iris_cases_for_tenant(raw, &params.tenant_id);
                    ok_out(
                        format!("Found {} DFIR-IRIS case(s)", cases.len()),
                        json!({ "count": cases.len(), "cases": cases }),
                    )
                }
                Err(e) => err_out("DFIR-IRIS search cases failed", e),
            }
        }
        "jira_search_issues" => {
            let Some(c) = build_jira(params) else {
                return not_configured_out("Jira Cloud", "base URL, email, and API token required");
            };
            let jql = arg_first_str(args, &["jql", "query"]);
            let eff_jql = if jql.is_empty() {
                c.config.jql_filter.clone()
            } else {
                jql
            };
            let limit = arg_limit(args, 15);
            match c.search_issues(&eff_jql, limit).await {
                Ok(val) => ok_out("Queried Jira Cloud issues", val),
                Err(e) => err_out("Jira Cloud search failed", e),
            }
        }
        "github_list_security_alerts" => {
            let Some(c) = build_github(params) else {
                return not_configured_out("GitHub Security", "token, owner, and repo required");
            };
            let kind = arg_opt_str(args, &["kind", "type"]);
            let limit = arg_limit(args, 15);
            match c.list_security_alerts(kind.as_deref(), limit).await {
                Ok(val) => ok_out("Listed GitHub security alerts", val),
                Err(e) => err_out("GitHub security alerts failed", e),
            }
        }
        "okta_search_logs" => {
            let Some(c) = build_okta(params) else {
                return not_configured_out("Okta", "domain URL and API token required");
            };
            let q = arg_first_str(args, &["query", "filter", "q"]);
            let limit = arg_limit(args, 20);
            match c.search_logs(&q, limit).await {
                Ok(val) => ok_out("Queried Okta System Log", val),
                Err(e) => err_out("Okta log search failed", e),
            }
        }
        "okta_get_user" => {
            let uid = arg_first_str(args, &["user_id", "user", "email", "id"]);
            if uid.is_empty() {
                return missing_arg_out(tool_name, "user_id");
            }
            let Some(c) = build_okta(params) else {
                return not_configured_out("Okta", "domain URL and API token required");
            };
            match c.get_user(&uid).await {
                Ok(val) => ok_out("Fetched Okta user profile", val),
                Err(e) => err_out("Okta get user failed", e),
            }
        }
        "cloudflare_list_security_events" => {
            let Some(c) = build_cloudflare(params) else {
                return not_configured_out("Cloudflare", "API token and zone ID required");
            };
            let limit = arg_limit(args, 20);
            match c.list_security_events(limit).await {
                Ok(val) => ok_out("Queried Cloudflare security events", val),
                Err(e) => err_out("Cloudflare security events failed", e),
            }
        }
        other => err_out(format!("Unknown free10 tool `{other}`"), "not implemented"),
    }
}
