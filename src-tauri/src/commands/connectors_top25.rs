//! Builders and readiness checks for all 20 Top-25 SOC connectors.

pub use crate::commands::connectors_top25_health::{
    append_top25_health_cards, configured_top25_provider_ids,
};
pub use crate::commands::connectors_top25_sync::sync_top25_connectors;

use crate::commands::connectors_extra::{cf_str, resolve_connector_http_options, sec_str};
use soclens_connectors::cloudflare::{CloudflareConfig, CloudflareConnector};
use soclens_connectors::cortex_xdr::{CortexXdrConfig, CortexXdrConnector};
use soclens_connectors::crowdstrike::{CrowdStrikeConfig, CrowdStrikeConnector};
use soclens_connectors::dfir_iris::{DfirIrisConfig, DfirIrisConnector};
use soclens_connectors::elastic_security::{ElasticSecurityConfig, ElasticSecurityConnector};
use soclens_connectors::github_security::{GitHubSecurityConfig, GitHubSecurityConnector};
use soclens_connectors::http_client::is_loopback_host;
use soclens_connectors::jira::{JiraCloudConfig, JiraCloudConnector};
use soclens_connectors::misp::{MispConfig, MispConnector};
use soclens_connectors::ms_defender_xdr::{
    MsDefenderXdrConfig, MsDefenderXdrConnector, DEFAULT_ENTRA_AUTH_BASE_URL,
};
use soclens_connectors::ms_sentinel::{
    MsSentinelConfig, MsSentinelConnector, DEFAULT_SENTINEL_AUTH_BASE_URL,
};
use soclens_connectors::okta::{OktaConfig, OktaConnector};
use soclens_connectors::opencti::{OpenCtiConfig, OpenCtiConnector};
use soclens_connectors::opensearch_siem::{OpenSearchSiemConfig, OpenSearchSiemConnector};
use soclens_connectors::proofpoint_tap::{ProofpointTapConfig, ProofpointTapConnector};
use soclens_connectors::servicenow::{ServiceNowAuthMode, ServiceNowConfig, ServiceNowConnector};
use soclens_connectors::slack::{SlackConfig, SlackConnector, SlackDeliveryMode};
use soclens_connectors::tenable::{TenableConfig, TenableConnector};
use soclens_connectors::transport::ReqwestTransport;
use soclens_connectors::wazuh::{WazuhConfig, WazuhConnector};
use soclens_connectors::wiz::{WizConfig, WizConnector, DEFAULT_WIZ_AUDIENCE};
use soclens_connectors::xmatters::{XMattersAuthMode, XMattersConfig, XMattersConnector};
use soclens_core::ConnectorSettings;
use std::collections::HashMap;
use url::Url;

type Secrets = HashMap<String, String>;

/// Fail-closed TLS verification resolver: ALWAYS defaults to `true` unless `"false"` or `"0"`.
pub fn resolve_verify_ssl(settings: &ConnectorSettings, key: &str) -> bool {
    settings
        .custom_fields
        .get(key)
        .or_else(|| settings.custom_fields.get("verify_ssl"))
        .map(|v| {
            let trimmed = v.trim();
            !trimmed.eq_ignore_ascii_case("false") && trimmed != "0"
        })
        .unwrap_or(true)
}

/// Build a shared `ReqwestTransport` propagating `verify_ssl`, `ca_bundle`, and `https_proxy`.
pub fn build_reqwest_transport(settings: &ConnectorSettings, verify_ssl: bool) -> ReqwestTransport {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(settings);
    ReqwestTransport {
        verify_ssl,
        ca_bundle,
        https_proxy,
        timeout_secs: 25,
        allow_loopback_http: true,
    }
}

fn or_def(val: String, fb: &str) -> String {
    if val.is_empty() {
        fb.to_string()
    } else {
        val
    }
}

pub(crate) fn is_loopback_url(raw: &str) -> bool {
    Url::parse(raw.trim())
        .ok()
        .and_then(|u| u.host_str().map(is_loopback_host))
        .unwrap_or(false)
}

pub fn build_servicenow_connector(s: &ConnectorSettings, sec: &Secrets) -> ServiceNowConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    let portal_raw = cf_str(s, "servicenow_web_portal_url");
    ServiceNowConnector::new(ServiceNowConfig {
        instance_url: cf_str(s, "servicenow_instance_url"),
        web_portal_url: (!portal_raw.is_empty()).then_some(portal_raw),
        auth_mode: ServiceNowAuthMode::from_str_lossy(&cf_str(s, "servicenow_auth_mode")),
        username: cf_str(s, "servicenow_username"),
        password: sec_str(sec, "servicenow_password"),
        client_id: cf_str(s, "servicenow_client_id"),
        client_secret: sec_str(sec, "servicenow_client_secret"),
        table: or_def(cf_str(s, "servicenow_table"), "incident"),
        verify_ssl: resolve_verify_ssl(s, "servicenow_verify_ssl"),
        ca_bundle,
        https_proxy,
        timeout_secs: 30,
        max_retries: 2,
        retry_base_delay_ms: 250,
    })
}

pub fn build_xmatters_connector(s: &ConnectorSettings, sec: &Secrets) -> XMattersConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    XMattersConnector::new(XMattersConfig {
        base_url: cf_str(s, "xmatters_base_url"),
        auth_mode: XMattersAuthMode::from_str_lossy(&cf_str(s, "xmatters_auth_mode")),
        api_key: sec_str(sec, "xmatters_api_key"),
        api_secret: sec_str(sec, "xmatters_api_secret"),
        username: cf_str(s, "xmatters_username"),
        password: sec_str(sec, "xmatters_password"),
        client_id: cf_str(s, "xmatters_client_id"),
        flow_trigger_url: sec_str(sec, "xmatters_flow_trigger_url"),
        default_group: cf_str(s, "xmatters_default_group"),
        verify_ssl: resolve_verify_ssl(s, "xmatters_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_slack_connector(s: &ConnectorSettings, sec: &Secrets) -> SlackConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    SlackConnector::new(SlackConfig {
        api_base_url: or_def(cf_str(s, "slack_api_base_url"), "https://slack.com/api"),
        delivery_mode: SlackDeliveryMode::from_str_lossy(&cf_str(s, "slack_delivery_mode")),
        bot_token: sec_str(sec, "slack_bot_token"),
        webhook_url: sec_str(sec, "slack_webhook_url"),
        alert_channel_id: cf_str(s, "slack_alert_channel_id"),
        default_escalation_channel_id: cf_str(s, "slack_default_escalation_channel_id"),
        war_room_prefix: or_def(cf_str(s, "slack_war_room_prefix"), "inc-"),
        verify_ssl: resolve_verify_ssl(s, "slack_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_wazuh_connector(s: &ConnectorSettings, sec: &Secrets) -> WazuhConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    WazuhConnector::new(WazuhConfig {
        manager_url: cf_str(s, "wazuh_manager_url"),
        manager_user: cf_str(s, "wazuh_manager_user"),
        manager_password: sec_str(sec, "wazuh_manager_password"),
        indexer_url: cf_str(s, "wazuh_indexer_url"),
        indexer_user: cf_str(s, "wazuh_indexer_user"),
        indexer_password: sec_str(sec, "wazuh_indexer_password"),
        verify_ssl: resolve_verify_ssl(s, "wazuh_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_elastic_security_connector(
    s: &ConnectorSettings,
    sec: &Secrets,
) -> ElasticSecurityConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    ElasticSecurityConnector::new(ElasticSecurityConfig {
        es_url: cf_str(s, "elastic_es_url"),
        kibana_url: cf_str(s, "elastic_kibana_url"),
        api_key: sec_str(sec, "elastic_api_key"),
        username: cf_str(s, "elastic_username"),
        password: sec_str(sec, "elastic_password"),
        space_id: cf_str(s, "elastic_space_id"),
        verify_ssl: resolve_verify_ssl(s, "elastic_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_opensearch_siem_connector(
    s: &ConnectorSettings,
    sec: &Secrets,
) -> OpenSearchSiemConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    OpenSearchSiemConnector::new(OpenSearchSiemConfig {
        url: cf_str(s, "opensearch_url"),
        username: cf_str(s, "opensearch_username"),
        password: sec_str(sec, "opensearch_password"),
        api_token: sec_str(sec, "opensearch_api_token"),
        verify_ssl: resolve_verify_ssl(s, "opensearch_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_misp_connector(s: &ConnectorSettings, sec: &Secrets) -> MispConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    MispConnector::new(MispConfig {
        base_url: cf_str(s, "misp_base_url"),
        api_key: sec_str(sec, "misp_api_key"),
        verify_ssl: resolve_verify_ssl(s, "misp_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_opencti_connector(s: &ConnectorSettings, sec: &Secrets) -> OpenCtiConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    OpenCtiConnector::new(OpenCtiConfig {
        base_url: cf_str(s, "opencti_base_url"),
        api_token: sec_str(sec, "opencti_api_token"),
        verify_ssl: resolve_verify_ssl(s, "opencti_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_dfir_iris_connector(s: &ConnectorSettings, sec: &Secrets) -> DfirIrisConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    DfirIrisConnector::new(DfirIrisConfig {
        base_url: cf_str(s, "dfir_iris_base_url"),
        api_key: sec_str(sec, "dfir_iris_api_key"),
        verify_ssl: resolve_verify_ssl(s, "dfir_iris_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_jira_cloud_connector(s: &ConnectorSettings, sec: &Secrets) -> JiraCloudConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    JiraCloudConnector::new(JiraCloudConfig {
        base_url: cf_str(s, "jira_base_url"),
        email: cf_str(s, "jira_email"),
        api_token: sec_str(sec, "jira_api_token"),
        project_key: cf_str(s, "jira_project_key"),
        issue_type: or_def(cf_str(s, "jira_issue_type"), "Task"),
        jql_filter: or_def(
            cf_str(s, "jira_jql_filter"),
            "updated >= -30d ORDER BY updated DESC",
        ),
        verify_ssl: resolve_verify_ssl(s, "jira_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_okta_connector(s: &ConnectorSettings, sec: &Secrets) -> OktaConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    OktaConnector::new(OktaConfig {
        domain_url: cf_str(s, "okta_domain_url"),
        api_token: sec_str(sec, "okta_api_token"),
        verify_ssl: resolve_verify_ssl(s, "okta_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_cloudflare_connector(s: &ConnectorSettings, sec: &Secrets) -> CloudflareConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    CloudflareConnector::new(CloudflareConfig {
        api_token: sec_str(sec, "cloudflare_api_token"),
        zone_id: cf_str(s, "cloudflare_zone_id"),
        account_id: cf_str(s, "cloudflare_account_id"),
        api_base_url: or_def(
            cf_str(s, "cloudflare_api_base_url"),
            "https://api.cloudflare.com/client/v4",
        ),
        verify_ssl: resolve_verify_ssl(s, "cloudflare_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_github_security_connector(
    s: &ConnectorSettings,
    sec: &Secrets,
) -> GitHubSecurityConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    GitHubSecurityConnector::new(GitHubSecurityConfig {
        api_base_url: or_def(cf_str(s, "github_api_base_url"), "https://api.github.com"),
        token: sec_str(sec, "github_token"),
        owner: cf_str(s, "github_owner"),
        repo: cf_str(s, "github_repo"),
        verify_ssl: resolve_verify_ssl(s, "github_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_crowdstrike_connector(s: &ConnectorSettings, sec: &Secrets) -> CrowdStrikeConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    CrowdStrikeConnector::new(CrowdStrikeConfig {
        base_url: or_def(
            cf_str(s, "crowdstrike_base_url"),
            "https://api.crowdstrike.com",
        ),
        client_id: cf_str(s, "crowdstrike_client_id"),
        client_secret: sec_str(sec, "crowdstrike_client_secret"),
        verify_ssl: resolve_verify_ssl(s, "crowdstrike_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_ms_defender_xdr_connector(
    s: &ConnectorSettings,
    sec: &Secrets,
) -> MsDefenderXdrConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    MsDefenderXdrConnector::new(MsDefenderXdrConfig {
        tenant_id: cf_str(s, "ms_defender_tenant_id"),
        client_id: cf_str(s, "ms_defender_client_id"),
        client_secret: sec_str(sec, "ms_defender_client_secret"),
        graph_base_url: cf_str(s, "ms_defender_graph_base_url"),
        mde_base_url: cf_str(s, "ms_defender_mde_base_url"),
        mde_scope: cf_str(s, "ms_defender_mde_scope"),
        auth_base_url: DEFAULT_ENTRA_AUTH_BASE_URL.to_string(),
        verify_ssl: resolve_verify_ssl(s, "ms_defender_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_ms_sentinel_connector(s: &ConnectorSettings, sec: &Secrets) -> MsSentinelConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    MsSentinelConnector::new(MsSentinelConfig {
        tenant_id: cf_str(s, "ms_sentinel_tenant_id"),
        client_id: cf_str(s, "ms_sentinel_client_id"),
        client_secret: sec_str(sec, "ms_sentinel_client_secret"),
        subscription_id: cf_str(s, "ms_sentinel_subscription_id"),
        resource_group: cf_str(s, "ms_sentinel_resource_group"),
        workspace_name: cf_str(s, "ms_sentinel_workspace_name"),
        workspace_id: cf_str(s, "ms_sentinel_workspace_id"),
        arm_base_url: cf_str(s, "ms_sentinel_arm_base_url"),
        logs_base_url: cf_str(s, "ms_sentinel_logs_base_url"),
        auth_base_url: DEFAULT_SENTINEL_AUTH_BASE_URL.to_string(),
        verify_ssl: resolve_verify_ssl(s, "ms_sentinel_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_cortex_xdr_connector(s: &ConnectorSettings, sec: &Secrets) -> CortexXdrConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    CortexXdrConnector::new(CortexXdrConfig {
        base_url: cf_str(s, "cortex_xdr_base_url"),
        api_key_id: cf_str(s, "cortex_xdr_api_key_id"),
        api_key: sec_str(sec, "cortex_xdr_api_key"),
        auth_mode: or_def(cf_str(s, "cortex_xdr_auth_mode"), "advanced"),
        verify_ssl: resolve_verify_ssl(s, "cortex_xdr_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_wiz_connector(s: &ConnectorSettings, sec: &Secrets) -> WizConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    WizConnector::new(WizConfig {
        auth_url: cf_str(s, "wiz_auth_url"),
        api_url: cf_str(s, "wiz_api_url"),
        client_id: cf_str(s, "wiz_client_id"),
        client_secret: sec_str(sec, "wiz_client_secret"),
        audience: DEFAULT_WIZ_AUDIENCE.to_string(),
        verify_ssl: resolve_verify_ssl(s, "wiz_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_tenable_connector(s: &ConnectorSettings, sec: &Secrets) -> TenableConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    TenableConnector::new(TenableConfig {
        base_url: cf_str(s, "tenable_base_url"),
        access_key: sec_str(sec, "tenable_access_key"),
        secret_key: sec_str(sec, "tenable_secret_key"),
        verify_ssl: resolve_verify_ssl(s, "tenable_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub fn build_proofpoint_tap_connector(
    s: &ConnectorSettings,
    sec: &Secrets,
) -> ProofpointTapConnector {
    let (ca_bundle, https_proxy) = resolve_connector_http_options(s);
    ProofpointTapConnector::new(ProofpointTapConfig {
        base_url: cf_str(s, "proofpoint_tap_base_url"),
        principal: cf_str(s, "proofpoint_tap_principal"),
        secret: sec_str(sec, "proofpoint_tap_secret"),
        verify_ssl: resolve_verify_ssl(s, "proofpoint_tap_verify_ssl"),
        ca_bundle,
        https_proxy,
    })
}

pub(crate) fn wazuh_has_manager(c: &WazuhConnector) -> bool {
    !c.config.manager_url.trim().is_empty()
        && !c.config.manager_user.trim().is_empty()
        && !c.config.manager_password.trim().is_empty()
}

pub(crate) fn wazuh_has_indexer(c: &WazuhConnector) -> bool {
    !c.config.indexer_url.trim().is_empty()
        && !c.config.indexer_user.trim().is_empty()
        && !c.config.indexer_password.trim().is_empty()
}

pub(crate) fn elastic_has_auth(c: &ElasticSecurityConnector) -> bool {
    !c.config.api_key.trim().is_empty()
        || (!c.config.username.trim().is_empty() && !c.config.password.trim().is_empty())
}

pub(crate) fn elastic_has_creds(c: &ElasticSecurityConnector) -> bool {
    (!c.config.es_url.trim().is_empty() || !c.config.kibana_url.trim().is_empty())
        && elastic_has_auth(c)
}

pub(crate) fn opensearch_has_creds(c: &OpenSearchSiemConnector) -> bool {
    !c.config.url.trim().is_empty()
        && (!c.config.api_token.trim().is_empty()
            || (!c.config.username.trim().is_empty() && !c.config.password.trim().is_empty())
            || is_loopback_url(&c.config.url))
}

pub(crate) fn misp_has_creds(c: &MispConnector) -> bool {
    !c.config.base_url.trim().is_empty() && !c.config.api_key.trim().is_empty()
}

pub(crate) fn dfir_iris_has_creds(c: &DfirIrisConnector) -> bool {
    !c.config.base_url.trim().is_empty() && !c.config.api_key.trim().is_empty()
}

pub(crate) fn ms_sentinel_has_arm(c: &MsSentinelConnector) -> bool {
    c.config.has_credentials()
        && !c.config.subscription_id.trim().is_empty()
        && !c.config.resource_group.trim().is_empty()
        && !c.config.workspace_name.trim().is_empty()
}
