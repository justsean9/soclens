#![allow(dead_code)]

use serde_json::{json, Value};
use soclens_ai::orchestrator::{ChatTurnParams, KillSwitchController};
use soclens_ai::tool_exec::{execute_native_tool, ToolExecutionOutput};
use soclens_core::{AIPolicyConfig, ChatToolConfig, ConnectorSettings};
use soclens_sigma::SigmaConversionProfile;
use soclens_storage::StorageEngine;
use std::collections::HashMap;

pub const UNCONFIGURED_TOOLS: &str = "\
snow_search_incidents snow_get_incident snow_lookup_ci snow_lookup_user \
snow_lookup_contacts snow_lookup_products snow_list_catalog_items snow_search_cases_ritms \
xm_list_on_call xm_list_incidents xm_list_events xm_search_groups xm_search_people \
slack_list_channels slack_read_channel_history slack_read_thread slack_lookup_user \
wazuh_list_agents wazuh_search_alerts wazuh_search_vulns elastic_search_alerts \
opensearch_list_findings misp_search_attributes opencti_search_observables \
iris_search_cases jira_search_issues github_list_security_alerts \
okta_search_logs okta_get_user cloudflare_list_security_events \
tenable_list_vulns crowdstrike_search_alerts crowdstrike_get_device \
defender_list_incidents sentinel_query_kql cortex_list_incidents \
wiz_search_issues proofpoint_get_siem_events \
grafana_list_alerts grafana_get_alert_rule grafana_list_annotations \
grafana_list_datasources grafana_search_dashboards grafana_get_dashboard \
grafana_loki_query grafana_loki_labels grafana_promql_query grafana_promql_labels \
sf_search_cases sf_get_case sf_list_hydrated_users sf_list_hydrated_accounts sf_get_case_comments";

pub fn make_kill_switch(engaged: bool) -> KillSwitchController {
    let ks = KillSwitchController::default();
    ks.set_engaged(engaged);
    ks
}

pub fn base_params(scope_type: &str, scope_id: &str, sub_id: &str) -> ChatTurnParams {
    ChatTurnParams {
        scope_type: scope_type.into(),
        scope_id: scope_id.into(),
        sub_id: sub_id.into(),
        analyst: "analyst.alpha".into(),
        tenant_id: "tenant-alpha".into(),
        prompt: "investigate alert".into(),
        persona_system_prompt: String::new(),
        settings: ConnectorSettings::default(),
        secrets: HashMap::new(),
        policy: AIPolicyConfig::default(),
        sigma_profile: SigmaConversionProfile::default(),
        provider_override: None,
        model_override: None,
        reasoning_effort: None,
        enable_tools: true,
        ..Default::default()
    }
}

pub fn enable_all_integrations(params: &mut ChatTurnParams) {
    for meta in soclens_core::integrations::INTEGRATION_REGISTRY {
        params
            .settings
            .custom_fields
            .insert(meta.enabled_key.into(), "true".into());
    }
}

pub async fn run_tool(
    e: &StorageEngine,
    ks: &KillSwitchController,
    p: &ChatTurnParams,
    c: &ChatToolConfig,
    tool: &str,
    args: Value,
) -> ToolExecutionOutput {
    execute_native_tool(e, ks, p, c, tool, &args).await
}

pub fn safe_offline_args(tool_name: &str) -> Value {
    match tool_name {
        // Use private RFC 1918 IP so OSINT/RF block deterministically offline (zero network egress)
        "osint_lookup_ioc"
        | "osint_enrich_target"
        | "unified_research_target"
        | "rf_lookup_ioc_or_cve"
        | "rf_links_search"
        | "rf_soar_enrich" => json!({ "indicator": "192.168.10.25" }),
        "local_lookup_ioc_sightings" => json!({ "indicator": "198.51.100.10" }),
        "local_search_soc_knowledge" | "local_search_alerts_history" => {
            json!({ "query": "scanner" })
        }
        "spl_readonly_guard" | "splunk_search" => json!({ "spl": "search index=main | head 5" }),
        "sigma_convert_rule" => json!({
            "yaml": "title: Test Rule\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  sel:\n    Image|endswith: '\\\\cmd.exe'\n  condition: sel\n"
        }),
        "splunk_es_get_finding" => json!({ "event_id": "evt-001" }),
        "splunk_es_lookup_asset" | "splunk_es_lookup_identity" | "splunk_es_query_threat_intel" => {
            json!({ "query": "wks-01" })
        }
        "rf_get_alert" | "rf_get_playbook_alert" => json!({ "alert_id": "rf-100" }),
        "s1_dv_query" => json!({ "query": "SrcProcName = 'cmd.exe'" }),
        "s1_get_agent" => json!({ "agent_id": "ag-001" }),
        "snow_get_incident" => json!({ "id": "INC0010001" }),
        "snow_lookup_ci" | "snow_lookup_user" | "opencti_search_observables" => {
            json!({ "query": "host-01.example.com" })
        }
        "slack_read_channel_history" => json!({ "channel_id": "C0123456789" }),
        "slack_read_thread" => {
            json!({ "channel_id": "C0123456789", "thread_ts": "1733500000.000100" })
        }
        "slack_lookup_user" => json!({ "email_or_id": "analyst@example.com" }),
        "misp_search_attributes" => json!({ "value": "198.51.100.7" }),
        "okta_get_user" => json!({ "user_id": "00u123456" }),
        "crowdstrike_get_device" => json!({ "device_id": "aid-001" }),
        "sentinel_query_kql" => json!({ "kql": "SecurityAlert | take 5" }),
        "grafana_get_alert_rule" => json!({ "uid_or_name": "rule-cpu-01" }),
        "grafana_get_dashboard" => json!({ "uid": "dash-soc-01" }),
        "grafana_loki_query" => json!({ "query": "{app=\"api\"} |= \"error\"" }),
        "grafana_promql_query" => json!({ "query": "up{job=\"api\"}" }),
        "sf_get_case" | "sf_get_case_comments" => json!({ "case_id": "5005g00000CASE0001" }),
        _ => json!({}),
    }
}

pub fn json_ids(v: Vec<Value>) -> Vec<String> {
    v.into_iter()
        .filter_map(|x| x.get("id")?.as_str().map(str::to_string))
        .collect()
}
