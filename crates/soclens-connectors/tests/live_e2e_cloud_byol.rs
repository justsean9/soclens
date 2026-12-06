//! Opt-in read-only live E2E smoke tests for all 14 Cloud Free & Commercial BYOL platforms.
//! Credentials come strictly from env vars matching `docs/SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md`;
//! unset tests skip cleanly with an informative `[skip]` message.

use soclens_connectors::cloudflare::{CloudflareConfig, CloudflareConnector};
use soclens_connectors::cortex_xdr::{CortexXdrConfig, CortexXdrConnector};
use soclens_connectors::crowdstrike::{CrowdStrikeConfig, CrowdStrikeConnector};
use soclens_connectors::github_security::{GitHubSecurityConfig, GitHubSecurityConnector};
use soclens_connectors::jira::{JiraCloudConfig, JiraCloudConnector};
use soclens_connectors::ms_defender_xdr::{MsDefenderXdrConfig, MsDefenderXdrConnector};
use soclens_connectors::ms_sentinel::{MsSentinelConfig, MsSentinelConnector};
use soclens_connectors::okta::{OktaConfig, OktaConnector};
use soclens_connectors::proofpoint_tap::{ProofpointTapConfig, ProofpointTapConnector};
use soclens_connectors::servicenow::{ServiceNowAuthMode, ServiceNowConfig, ServiceNowConnector};
use soclens_connectors::slack::{SlackConfig, SlackConnector};
use soclens_connectors::tenable::{TenableConfig, TenableConnector};
use soclens_connectors::wiz::{WizConfig, WizConnector};
use soclens_connectors::xmatters::{XMattersAuthMode, XMattersConfig, XMattersConnector};

fn env_opt(k: &str) -> Option<String> {
    std::env::var(k)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}
fn env_or(k: &str, d: &str) -> String {
    env_opt(k).unwrap_or_else(|| d.to_string())
}
fn env_bool(k: &str, d: bool) -> bool {
    env_opt(k)
        .map(|v| !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "no"))
        .unwrap_or(d)
}

macro_rules! req_env {
    ($test:expr, $key:expr) => {
        match env_opt($key) {
            Some(v) => v,
            None => {
                eprintln!("[skip] {}: set {}", $test, $key);
                return;
            }
        }
    };
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_servicenow_pdi() {
    let instance_url = req_env!("servicenow", "SOCLENS_E2E_SERVICENOW_URL");
    let password = env_or("SOCLENS_E2E_SERVICENOW_PASSWORD", "");
    let client_secret = env_or("SOCLENS_E2E_SERVICENOW_CLIENT_SECRET", "");
    if password.is_empty() && client_secret.is_empty() {
        eprintln!("[skip] servicenow: set PASSWORD or CLIENT_SECRET");
        return;
    }
    let mut cfg = ServiceNowConfig::default();
    cfg.instance_url = instance_url;
    cfg.auth_mode = env_opt("SOCLENS_E2E_SERVICENOW_AUTH_MODE")
        .map(|m| ServiceNowAuthMode::from_str_lossy(&m))
        .unwrap_or(ServiceNowAuthMode::Basic);
    cfg.username = env_or("SOCLENS_E2E_SERVICENOW_USERNAME", "");
    cfg.password = password;
    cfg.client_id = env_or("SOCLENS_E2E_SERVICENOW_CLIENT_ID", "");
    cfg.client_secret = client_secret;
    cfg.table = env_or("SOCLENS_E2E_SERVICENOW_TABLE", "incident");
    cfg.verify_ssl = env_bool("SOCLENS_E2E_SERVICENOW_VERIFY_SSL", true);
    let conn = ServiceNowConnector::new(cfg);
    let st = conn
        .check_connection()
        .await
        .expect("ServiceNow check failed");
    let items = conn
        .fetch_incidents("ws_e2e", 5)
        .await
        .expect("fetch_incidents failed");
    let found = conn
        .search_incidents("", 5)
        .await
        .expect("search_incidents failed");
    eprintln!(
        "[ok] servicenow: {st} (queue={}, search={})",
        items.len(),
        found.len()
    );
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_xmatters_free() {
    let base_url = req_env!("xmatters", "SOCLENS_E2E_XMATTERS_BASE_URL");
    let api_secret = env_or("SOCLENS_E2E_XMATTERS_API_SECRET", "");
    let password = env_or("SOCLENS_E2E_XMATTERS_PASSWORD", "");
    if api_secret.is_empty() && password.is_empty() {
        eprintln!("[skip] xmatters: set API_SECRET or PASSWORD");
        return;
    }
    let grp = env_or("SOCLENS_E2E_XMATTERS_DEFAULT_GROUP", "");
    let mut cfg = XMattersConfig::default();
    cfg.base_url = base_url;
    cfg.auth_mode = env_opt("SOCLENS_E2E_XMATTERS_AUTH_MODE")
        .map(|m| XMattersAuthMode::from_str_lossy(&m))
        .unwrap_or(XMattersAuthMode::ApiKey);
    cfg.api_key = env_or("SOCLENS_E2E_XMATTERS_API_KEY", "");
    cfg.api_secret = api_secret;
    cfg.username = env_or("SOCLENS_E2E_XMATTERS_USERNAME", "");
    cfg.password = password;
    cfg.client_id = env_or("SOCLENS_E2E_XMATTERS_CLIENT_ID", "");
    cfg.default_group = grp.clone();
    cfg.verify_ssl = env_bool("SOCLENS_E2E_XMATTERS_VERIFY_SSL", true);
    let conn = XMattersConnector::new(cfg);
    let st = conn
        .check_connection()
        .await
        .expect("xMatters check failed");
    let incs = conn
        .fetch_incidents("ws_e2e", 5)
        .await
        .expect("fetch_incidents failed");
    let grps = conn
        .search_groups("", 5)
        .await
        .expect("search_groups failed");
    let target: Vec<String> = if !grp.is_empty() {
        vec![grp]
    } else {
        grps.iter().take(1).map(|g| g.target_name.clone()).collect()
    };
    let shifts = if target.is_empty() {
        Vec::new()
    } else {
        conn.list_on_call(&target, Some(3))
            .await
            .expect("list_on_call failed")
    };
    eprintln!(
        "[ok] xmatters: {st} (inc={}, grp={}, shifts={})",
        incs.len(),
        grps.len(),
        shifts.len()
    );
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_slack_free() {
    let bot_token = req_env!("slack", "SOCLENS_E2E_SLACK_BOT_TOKEN");
    let ch = env_or("SOCLENS_E2E_SLACK_ALERT_CHANNEL_ID", "");
    let mut cfg = SlackConfig::default();
    cfg.bot_token = bot_token;
    cfg.alert_channel_id = ch.clone();
    cfg.verify_ssl = env_bool("SOCLENS_E2E_SLACK_VERIFY_SSL", true);
    let conn = SlackConnector::new(cfg);
    let st = conn.check_connection().await.expect("Slack check failed");
    let chans = conn
        .list_channels(Some("public_channel"), 10)
        .await
        .expect("list_channels failed");
    let alerts = if ch.is_empty() {
        Vec::new()
    } else {
        conn.fetch_channel_alerts("ws_e2e", Some(&ch), 5)
            .await
            .expect("fetch_channel_alerts failed")
    };
    eprintln!(
        "[ok] slack: {st} (channels={}, alerts={})",
        chans.len(),
        alerts.len()
    );
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_jira_cloud() {
    let base_url = req_env!("jira", "SOCLENS_E2E_JIRA_BASE_URL");
    let email = req_env!("jira", "SOCLENS_E2E_JIRA_EMAIL");
    let api_token = req_env!("jira", "SOCLENS_E2E_JIRA_API_TOKEN");
    let mut cfg = JiraCloudConfig::default();
    cfg.base_url = base_url;
    cfg.email = email;
    cfg.api_token = api_token;
    cfg.project_key = env_or("SOCLENS_E2E_JIRA_PROJECT_KEY", "");
    let conn = JiraCloudConnector::new(cfg);
    let st = conn.check_connection().await.expect("Jira check failed");
    let issues = conn
        .fetch_issues("ws_e2e", 5)
        .await
        .expect("fetch_issues failed");
    eprintln!("[ok] jira: {st} (issues={})", issues.len());
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_okta_integrator() {
    let domain_url = req_env!("okta", "SOCLENS_E2E_OKTA_DOMAIN_URL");
    let api_token = req_env!("okta", "SOCLENS_E2E_OKTA_API_TOKEN");
    let mut cfg = OktaConfig::default();
    cfg.domain_url = domain_url;
    cfg.api_token = api_token;
    let conn = OktaConnector::new(cfg);
    let st = conn.check_connection().await.expect("Okta check failed");
    let logs = conn
        .fetch_security_logs("ws_e2e", 5)
        .await
        .expect("fetch_security_logs failed");
    eprintln!("[ok] okta: {st} (logs={})", logs.len());
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_cloudflare_free() {
    let api_token = req_env!("cloudflare", "SOCLENS_E2E_CLOUDFLARE_API_TOKEN");
    let zone_id = env_or("SOCLENS_E2E_CLOUDFLARE_ZONE_ID", "");
    let mut cfg = CloudflareConfig::default();
    cfg.api_token = api_token;
    cfg.zone_id = zone_id.clone();
    cfg.account_id = env_or("SOCLENS_E2E_CLOUDFLARE_ACCOUNT_ID", "");
    let conn = CloudflareConnector::new(cfg);
    let st = conn
        .check_connection()
        .await
        .expect("Cloudflare check failed");
    let evs = if zone_id.is_empty() {
        Vec::new()
    } else {
        conn.fetch_security_events("ws_e2e", 5)
            .await
            .unwrap_or_default()
    };
    eprintln!("[ok] cloudflare: {st} (events={})", evs.len());
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_github_security() {
    let token = req_env!("github_security", "SOCLENS_E2E_GITHUB_TOKEN");
    let owner = req_env!("github_security", "SOCLENS_E2E_GITHUB_OWNER");
    let repo = req_env!("github_security", "SOCLENS_E2E_GITHUB_REPO");
    let mut cfg = GitHubSecurityConfig::default();
    cfg.token = token;
    cfg.owner = owner;
    cfg.repo = repo;
    let conn = GitHubSecurityConnector::new(cfg);
    let st = conn
        .check_connection()
        .await
        .expect("GitHub Security check failed");
    let alerts = conn
        .fetch_all_security_alerts("ws_e2e", 5)
        .await
        .expect("fetch_all_security_alerts failed");
    eprintln!("[ok] github_security: {st} (alerts={})", alerts.len());
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_crowdstrike_byol() {
    let client_id = req_env!("crowdstrike", "SOCLENS_E2E_CROWDSTRIKE_CLIENT_ID");
    let client_secret = req_env!("crowdstrike", "SOCLENS_E2E_CROWDSTRIKE_CLIENT_SECRET");
    let mut cfg = CrowdStrikeConfig::default();
    cfg.client_id = client_id;
    cfg.client_secret = client_secret;
    if let Some(u) = env_opt("SOCLENS_E2E_CROWDSTRIKE_BASE_URL") {
        cfg.base_url = u;
    }
    let conn = CrowdStrikeConnector::new(cfg);
    let st = conn
        .check_connection()
        .await
        .expect("CrowdStrike check failed");
    let alerts = conn
        .fetch_alerts("ws_e2e", 5)
        .await
        .expect("fetch_alerts failed");
    eprintln!("[ok] crowdstrike: {st} (alerts={})", alerts.len());
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_ms_defender_xdr_byol() {
    let tenant_id = req_env!("ms_defender_xdr", "SOCLENS_E2E_DEFENDER_TENANT_ID");
    let client_id = req_env!("ms_defender_xdr", "SOCLENS_E2E_DEFENDER_CLIENT_ID");
    let client_secret = req_env!("ms_defender_xdr", "SOCLENS_E2E_DEFENDER_CLIENT_SECRET");
    let mut cfg = MsDefenderXdrConfig::default();
    cfg.tenant_id = tenant_id;
    cfg.client_id = client_id;
    cfg.client_secret = client_secret;
    let conn = MsDefenderXdrConnector::new(cfg);
    let st = conn
        .check_connection()
        .await
        .expect("Defender XDR check failed");
    let incs = conn
        .fetch_incidents("ws_e2e", 5)
        .await
        .expect("fetch_incidents failed");
    eprintln!("[ok] ms_defender_xdr: {st} (incidents={})", incs.len());
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_ms_sentinel_byol() {
    let tenant_id = req_env!("ms_sentinel", "SOCLENS_E2E_SENTINEL_TENANT_ID");
    let client_id = req_env!("ms_sentinel", "SOCLENS_E2E_SENTINEL_CLIENT_ID");
    let client_secret = req_env!("ms_sentinel", "SOCLENS_E2E_SENTINEL_CLIENT_SECRET");
    let subscription_id = req_env!("ms_sentinel", "SOCLENS_E2E_SENTINEL_SUBSCRIPTION_ID");
    let resource_group = req_env!("ms_sentinel", "SOCLENS_E2E_SENTINEL_RESOURCE_GROUP");
    let workspace_name = req_env!("ms_sentinel", "SOCLENS_E2E_SENTINEL_WORKSPACE_NAME");
    let mut cfg = MsSentinelConfig::default();
    cfg.tenant_id = tenant_id;
    cfg.client_id = client_id;
    cfg.client_secret = client_secret;
    cfg.subscription_id = subscription_id;
    cfg.resource_group = resource_group;
    cfg.workspace_name = workspace_name;
    cfg.workspace_id = env_or("SOCLENS_E2E_SENTINEL_WORKSPACE_ID", "");
    let conn = MsSentinelConnector::new(cfg);
    let st = conn
        .check_connection()
        .await
        .expect("Sentinel check failed");
    let incs = conn
        .fetch_incidents("ws_e2e", 5)
        .await
        .expect("fetch_incidents failed");
    eprintln!("[ok] ms_sentinel: {st} (incidents={})", incs.len());
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_cortex_xdr_byol() {
    let base_url = req_env!("cortex_xdr", "SOCLENS_E2E_CORTEX_BASE_URL");
    let api_key_id = req_env!("cortex_xdr", "SOCLENS_E2E_CORTEX_API_KEY_ID");
    let api_key = req_env!("cortex_xdr", "SOCLENS_E2E_CORTEX_API_KEY");
    let mut cfg = CortexXdrConfig::default();
    cfg.base_url = base_url;
    cfg.api_key_id = api_key_id;
    cfg.api_key = api_key;
    cfg.auth_mode = env_or("SOCLENS_E2E_CORTEX_AUTH_MODE", "advanced");
    let conn = CortexXdrConnector::new(cfg);
    let st = conn
        .check_connection()
        .await
        .expect("Cortex XDR check failed");
    let incs = conn
        .fetch_incidents("ws_e2e", 5)
        .await
        .expect("fetch_incidents failed");
    eprintln!("[ok] cortex_xdr: {st} (incidents={})", incs.len());
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_wiz_byol() {
    let api_url = req_env!("wiz", "SOCLENS_E2E_WIZ_API_URL");
    let client_id = req_env!("wiz", "SOCLENS_E2E_WIZ_CLIENT_ID");
    let client_secret = req_env!("wiz", "SOCLENS_E2E_WIZ_CLIENT_SECRET");
    let mut cfg = WizConfig::default();
    cfg.api_url = api_url;
    cfg.client_id = client_id;
    cfg.client_secret = client_secret;
    if let Some(u) = env_opt("SOCLENS_E2E_WIZ_AUTH_URL") {
        cfg.auth_url = u;
    }
    let conn = WizConnector::new(cfg);
    let st = conn.check_connection().await.expect("Wiz check failed");
    let issues = conn
        .fetch_issues("ws_e2e", 5)
        .await
        .expect("fetch_issues failed");
    eprintln!("[ok] wiz: {st} (issues={})", issues.len());
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_tenable_vm_byol() {
    let access_key = req_env!("tenable", "SOCLENS_E2E_TENABLE_ACCESS_KEY");
    let secret_key = req_env!("tenable", "SOCLENS_E2E_TENABLE_SECRET_KEY");
    let mut cfg = TenableConfig::default();
    cfg.access_key = access_key;
    cfg.secret_key = secret_key;
    if let Some(u) = env_opt("SOCLENS_E2E_TENABLE_BASE_URL") {
        cfg.base_url = u;
    }
    let conn = TenableConnector::new(cfg);
    let st = conn.check_connection().await.expect("Tenable check failed");
    let vulns = conn
        .fetch_vulns("ws_e2e", 5)
        .await
        .expect("fetch_vulns failed");
    eprintln!("[ok] tenable: {st} (vulns={})", vulns.len());
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_proofpoint_tap_byol() {
    let principal = req_env!("proofpoint_tap", "SOCLENS_E2E_PROOFPOINT_PRINCIPAL");
    let secret = req_env!("proofpoint_tap", "SOCLENS_E2E_PROOFPOINT_SECRET");
    let mut cfg = ProofpointTapConfig::default();
    cfg.principal = principal;
    cfg.secret = secret;
    if let Some(u) = env_opt("SOCLENS_E2E_PROOFPOINT_BASE_URL") {
        cfg.base_url = u;
    }
    let conn = ProofpointTapConnector::new(cfg);
    let st = conn
        .check_connection()
        .await
        .expect("Proofpoint TAP check failed");
    let alerts = conn
        .fetch_siem_alerts("ws_e2e", 300)
        .await
        .expect("fetch_siem_alerts failed");
    eprintln!("[ok] proofpoint_tap: {st} (alerts={})", alerts.len());
}
