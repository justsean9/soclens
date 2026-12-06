use crate::orchestrator::{check_tool_allowed, ChatTurnParams};
use serde_json::{json, Value};
use soclens_core::ChatToolConfig;

fn sp(desc: &str) -> Value {
    json!({ "type": "STRING", "description": desc })
}

fn ip(desc: &str) -> Value {
    json!({ "type": "INTEGER", "description": desc })
}

fn d(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    json!({
        "name": name,
        "description": description,
        "parameters": { "type": "OBJECT", "properties": properties, "required": required }
    })
}

/// Build Gemini-compatible `functionDeclarations` for all enabled, allowlisted read-only tools.
pub fn build_native_tool_declarations(
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
) -> Vec<Value> {
    if !params.enable_tools || !effective_cfg.tools_enabled || params.policy.kill_switch_engaged {
        return Vec::new();
    }
    let lim = || json!({ "limit": ip("Max rows (default 15, max 50)") });
    let qlim =
        || json!({ "query": sp("Search filter"), "limit": ip("Max rows (default 15, max 50)") });
    let ind = || json!({ "indicator": sp("IP, domain, URL, file hash, or CVE") });

    let candidates = vec![
        // Local DB & Watchlists/OSINT & Sigma (9)
        d(
            "local_lookup_ioc_sightings",
            "Search local queue alerts for IOC sightings.",
            ind(),
            &["indicator"],
        ),
        d(
            "local_search_alerts_history",
            "Search alerts in the local/shared SOCLens queue.",
            json!({ "query": sp("Keyword, IP, host, or user filter") }),
            &[],
        ),
        d(
            "local_search_soc_knowledge",
            "Search tenant-isolated SOC knowledge entries.",
            json!({ "query": sp("Keyword or indicator") }),
            &["query"],
        ),
        d(
            "osint_enrich_target",
            "Enrich an indicator across 16 passive OSINT feeds and Recorded Future.",
            ind(),
            &["indicator"],
        ),
        d(
            "osint_lookup_ioc",
            "Look up an IP, domain, URL, hash, or CVE across 16 passive OSINT feeds.",
            ind(),
            &["indicator"],
        ),
        d(
            "rf_get_watchlist_entities",
            "List monitored entities inside a Recorded Future watchlist.",
            qlim(),
            &[],
        ),
        d(
            "rf_get_watchlists",
            "List Recorded Future watchlists and monitored alert rules.",
            lim(),
            &[],
        ),
        d(
            "unified_research_target",
            "Correlate an indicator across local queue, SOC knowledge, 16 OSINT feeds, and RF.",
            ind(),
            &["indicator"],
        ),
        d(
            "sigma_convert_rule",
            "Compile Sigma YAML to Splunk SPL, CIM tstats, savedsearches.conf, and S1QL.",
            json!({ "yaml": sp("Sigma YAML rule text") }),
            &["yaml"],
        ),
        // Splunk & Splunk ES (11)
        d(
            "spl_readonly_guard",
            "Validate and normalize a Splunk SPL query against read-only safety rules.",
            json!({ "spl": sp("SPL query") }),
            &["spl"],
        ),
        d(
            "splunk_list_indexes",
            "List available Splunk indexes and event counts.",
            json!({}),
            &[],
        ),
        d(
            "splunk_list_saved_searches",
            "List Splunk scheduled/saved searches (read-only).",
            lim(),
            &[],
        ),
        d(
            "splunk_search",
            "Run a validated read-only Splunk SPL search query.",
            json!({ "spl": sp("Read-only SPL query"), "earliest": sp("Earliest modifier e.g. -24h") }),
            &["spl"],
        ),
        d(
            "splunk_es_get_finding",
            "Fetch Splunk ES notable finding details and notes.",
            json!({ "event_id": sp("Splunk ES notable event_id") }),
            &["event_id"],
        ),
        d(
            "splunk_es_list_investigations",
            "List Splunk ES Mission Control investigations.",
            lim(),
            &[],
        ),
        d(
            "splunk_es_list_notables",
            "List recent Splunk ES notable events.",
            lim(),
            &[],
        ),
        d(
            "splunk_es_list_risk_events",
            "Query Splunk ES Risk-Based Alerting (RBA) risk events.",
            qlim(),
            &[],
        ),
        d(
            "splunk_es_lookup_asset",
            "Look up an asset in Splunk ES asset inventory.",
            qlim(),
            &["query"],
        ),
        d(
            "splunk_es_lookup_identity",
            "Look up a user identity in Splunk ES identity table.",
            qlim(),
            &["query"],
        ),
        d(
            "splunk_es_query_threat_intel",
            "Query Splunk ES threat intelligence collections.",
            qlim(),
            &["query"],
        ),
        // Recorded Future (8)
        d(
            "rf_get_alert",
            "Fetch Recorded Future alert details and review notes.",
            json!({ "alert_id": sp("RF alert ID") }),
            &["alert_id"],
        ),
        d(
            "rf_get_playbook_alert",
            "Fetch Recorded Future playbook alert details and notes.",
            json!({ "alert_id": sp("RF playbook alert ID") }),
            &["alert_id"],
        ),
        d(
            "rf_links_search",
            "Inspect entity relationship links in Recorded Future.",
            ind(),
            &["indicator"],
        ),
        d(
            "rf_lookup_ioc_or_cve",
            "Query Recorded Future risk score and evidence for an IOC or CVE.",
            json!({ "indicator": sp("IOC or CVE"), "entity_type": sp("Optional: ip, domain, hash, url, vulnerability") }),
            &["indicator"],
        ),
        d(
            "rf_search_alerts",
            "Fetch recent Recorded Future alerts.",
            lim(),
            &[],
        ),
        d(
            "rf_search_analyst_notes",
            "Search Recorded Future analyst notes and alert intelligence.",
            qlim(),
            &[],
        ),
        d(
            "rf_search_playbook_alerts",
            "Fetch recent Recorded Future playbook alerts.",
            lim(),
            &[],
        ),
        d(
            "rf_soar_enrich",
            "Run Recorded Future SOAR risk enrichment on an indicator.",
            ind(),
            &["indicator"],
        ),
        // SentinelOne (7)
        d(
            "s1_dv_query",
            "Run a read-only SentinelOne Deep Visibility S1QL query.",
            json!({ "query": sp("Read-only S1QL query"), "limit": ip("Max rows") }),
            &["query"],
        ),
        d(
            "s1_get_agent",
            "Fetch SentinelOne endpoint agent metadata.",
            json!({ "agent_id": sp("Agent ID or hostname") }),
            &["agent_id"],
        ),
        d(
            "s1_get_threat_timeline",
            "Fetch recent SentinelOne threats and detection metadata.",
            lim(),
            &[],
        ),
        d(
            "s1_list_activities",
            "Query SentinelOne threat notes and audit activities.",
            json!({ "threat_id": sp("Optional threat ID"), "limit": ip("Max rows") }),
            &[],
        ),
        d(
            "s1_list_agents",
            "Search SentinelOne sites/agents inventory.",
            qlim(),
            &[],
        ),
        d(
            "s1_list_cloud_alerts",
            "List SentinelOne Cloud Detection & Response alerts.",
            lim(),
            &[],
        ),
        d(
            "s1_list_threats",
            "List tenant-scoped SentinelOne endpoint threats.",
            lim(),
            &[],
        ),
        // ServiceNow (4)
        d(
            "snow_search_incidents",
            "Search ServiceNow ITSM or SecOps SIR incidents.",
            qlim(),
            &[],
        ),
        d(
            "snow_get_incident",
            "Get a ServiceNow incident plus sys_journal_field notes.",
            json!({ "id": sp("Incident sys_id or number (e.g. INC0010001)") }),
            &["id"],
        ),
        d(
            "snow_lookup_ci",
            "Look up ServiceNow CMDB configuration items (cmdb_ci).",
            qlim(),
            &["query"],
        ),
        d(
            "snow_lookup_user",
            "Look up ServiceNow user and assignment group records.",
            qlim(),
            &["query"],
        ),
        // xMatters (5)
        d(
            "xm_list_on_call",
            "List active xMatters on-call shifts and escalation rosters.",
            json!({ "groups": sp("Comma-separated group names/UUIDs"), "members_per_shift": ip("Max members per shift") }),
            &[],
        ),
        d(
            "xm_list_incidents",
            "List xMatters Adaptive Incident Management incidents.",
            json!({ "status": sp("Optional status filter"), "limit": ip("Max rows") }),
            &[],
        ),
        d(
            "xm_list_events",
            "List xMatters alert events (ACTIVE, SUSPENDED, TERMINATED).",
            json!({ "status": sp("Optional status filter"), "limit": ip("Max rows") }),
            &[],
        ),
        d(
            "xm_search_groups",
            "Search xMatters on-call groups.",
            qlim(),
            &[],
        ),
        d(
            "xm_search_people",
            "Search xMatters responders and notification profiles.",
            qlim(),
            &[],
        ),
        // Slack (4)
        d(
            "slack_list_channels",
            "List Slack channels visible to the bot.",
            json!({ "types": sp("Optional channel types"), "limit": ip("Max rows") }),
            &[],
        ),
        d(
            "slack_read_channel_history",
            "Read recent messages from a Slack channel.",
            json!({ "channel_id": sp("Slack channel ID"), "limit": ip("Max messages") }),
            &[],
        ),
        d(
            "slack_read_thread",
            "Read replies in a Slack message thread.",
            json!({ "channel_id": sp("Slack channel ID"), "thread_ts": sp("Parent message timestamp"), "limit": ip("Max replies") }),
            &["thread_ts"],
        ),
        d(
            "slack_lookup_user",
            "Look up a Slack user by ID or email address.",
            json!({ "email_or_id": sp("Slack user ID (U...) or email") }),
            &["email_or_id"],
        ),
        // Open SIEM / XDR (5)
        d(
            "wazuh_list_agents",
            "List enrolled Wazuh endpoint agents.",
            qlim(),
            &[],
        ),
        d(
            "wazuh_search_alerts",
            "Search Wazuh Indexer security alerts (wazuh-alerts-*).",
            qlim(),
            &[],
        ),
        d(
            "wazuh_search_vulns",
            "Search Wazuh 4.8+ Indexer CVE vulnerabilities.",
            json!({ "agent_id": sp("Optional Wazuh agent ID"), "limit": ip("Max rows") }),
            &[],
        ),
        d(
            "elastic_search_alerts",
            "Search Elastic Security detection alerts.",
            qlim(),
            &[],
        ),
        d(
            "opensearch_list_findings",
            "List OpenSearch Security Analytics detector findings.",
            lim(),
            &[],
        ),
        // CTI & IR (5)
        d(
            "misp_search_attributes",
            "Search MISP IOC attributes via restSearch.",
            json!({ "value": sp("IOC value or substring"), "limit": ip("Max rows") }),
            &["value"],
        ),
        d(
            "opencti_search_observables",
            "Search OpenCTI STIX cyber observables via GraphQL.",
            qlim(),
            &["query"],
        ),
        d(
            "iris_search_cases",
            "List DFIR-IRIS investigation cases via API v2.",
            lim(),
            &[],
        ),
        d(
            "jira_search_issues",
            "Search Jira Cloud issues via bounded JQL (/rest/api/3/search/jql).",
            json!({ "jql": sp("Bounded JQL query"), "limit": ip("Max issues") }),
            &[],
        ),
        d(
            "github_list_security_alerts",
            "List GitHub Dependabot, Code Scanning, and Secret Scanning alerts.",
            json!({ "kind": sp("Optional: dependabot, code_scanning, secret_scanning"), "limit": ip("Max alerts") }),
            &[],
        ),
        // Identity, Edge & Vuln Mgmt (4)
        d(
            "okta_search_logs",
            "Search Okta System Log audit events.",
            qlim(),
            &[],
        ),
        d(
            "okta_get_user",
            "Fetch Okta user profile and lifecycle status.",
            json!({ "user_id": sp("Okta user ID or login email") }),
            &["user_id"],
        ),
        d(
            "cloudflare_list_security_events",
            "Query Cloudflare WAF firewallEventsAdaptive via GraphQL.",
            lim(),
            &[],
        ),
        d(
            "tenable_list_vulns",
            "Query Tenable Vulnerability Management workbench findings.",
            lim(),
            &[],
        ),
        // Enterprise XDR, SIEM, CNAPP & Email (7)
        d(
            "crowdstrike_search_alerts",
            "Search CrowdStrike Falcon Alerts API v2 with optional FQL.",
            json!({ "filter": sp("Optional FQL filter"), "limit": ip("Max alerts") }),
            &[],
        ),
        d(
            "crowdstrike_get_device",
            "Inspect CrowdStrike Falcon host inventory and containment status.",
            json!({ "device_id": sp("Falcon AID or hostname") }),
            &["device_id"],
        ),
        d(
            "defender_list_incidents",
            "List Microsoft Defender XDR security incidents via Graph.",
            lim(),
            &[],
        ),
        d(
            "sentinel_query_kql",
            "Run a validated read-only KQL query in Microsoft Sentinel Log Analytics.",
            json!({ "kql": sp("Read-only KQL query"), "timespan": sp("Optional ISO-8601 duration e.g. PT24H") }),
            &["kql"],
        ),
        d(
            "cortex_list_incidents",
            "List Palo Alto Cortex XDR security incidents.",
            lim(),
            &[],
        ),
        d(
            "wiz_search_issues",
            "Query Wiz CNAPP cloud security issues via GraphQL issuesV2.",
            lim(),
            &[],
        ),
        d(
            "proofpoint_get_siem_events",
            "Fetch Proofpoint TAP v2 SIEM email threat and click telemetry.",
            json!({ "since_seconds": ip("Lookback seconds (60..=3600, default 3600)") }),
            &[],
        ),
    ];

    candidates
        .into_iter()
        .filter(|decl| {
            decl.get("name")
                .and_then(|v| v.as_str())
                .map(|name| check_tool_allowed(name, params, effective_cfg).is_ok())
                .unwrap_or(false)
        })
        .collect()
}
