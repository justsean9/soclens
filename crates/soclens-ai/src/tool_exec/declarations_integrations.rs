use super::declarations::{d, ip, sp};
use serde_json::{json, Value};

/// Build Gemini-compatible `functionDeclarations` for the 38 integration read-only tools
/// (ServiceNow 8, xMatters 5, Slack 4, Open SIEM 5, CTI & IR 5, Identity/Edge 4, Enterprise XDR 7).
pub(super) fn integration_tool_declarations() -> Vec<Value> {
    let lim = || json!({ "limit": ip("Max rows (default 15, max 50)") });
    let qlim =
        || json!({ "query": sp("Search filter"), "limit": ip("Max rows (default 15, max 50)") });

    vec![
        // ServiceNow (8)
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
        d(
            "snow_lookup_contacts",
            "Search ServiceNow CSM accounts/contacts (customer_contact & sys_user) scoped to the active tenant.",
            json!({
                "query": sp("Optional name, email, or username filter"),
                "account_sys_id": sp("Optional 32-char hex customer_account/core_company sys_id"),
                "limit": ip("Max rows (default 15, max 50)")
            }),
            &[],
        ),
        d(
            "snow_lookup_products",
            "Search ServiceNow CSM product models (cmdb_model) by name, model number, or manufacturer.",
            qlim(),
            &[],
        ),
        d(
            "snow_list_catalog_items",
            "List active ServiceNow Service Catalog items (sn_sc / sc_cat_item) for RITM workflows.",
            qlim(),
            &[],
        ),
        d(
            "snow_search_cases_ritms",
            "Search ServiceNow CSM Cases, RITMs, Incidents, or SecOps SIRs scoped to the active tenant.",
            json!({
                "table": sp("Target table: sn_customerservice_case (default), sc_req_item, incident, or sn_si_incident"),
                "query": sp("Optional keyword or ticket number filter"),
                "limit": ip("Max rows (default 15, max 50)")
            }),
            &[],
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
    ]
}
