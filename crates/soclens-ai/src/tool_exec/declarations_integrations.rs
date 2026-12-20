use super::declarations::{bp, d, ip, sp};
use serde_json::{json, Value};

/// Build Gemini-compatible `functionDeclarations` for the 48 integration read-only tools
/// (ServiceNow 8, xMatters 5, Slack 4, Open SIEM 5, CTI & IR 5, Identity/Edge 4, Enterprise XDR 7, Grafana 10).
pub(super) fn integration_tool_declarations() -> Vec<Value> {
    let lim = || json!({ "limit": ip("Max rows (default 15, max 50)") });
    let qlim =
        || json!({ "query": sp("Search filter"), "limit": ip("Max rows (default 15, max 50)") });
    let graf_inst = || sp("Optional Grafana instance ID (defaults to primary configured instance)");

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
        // Grafana Alerting, Loki & Prometheus (10)
        d(
            "grafana_list_alerts",
            "List active Grafana Alertmanager alerts scoped to the active tenant (read-only).",
            json!({
                "limit": ip("Max alerts (default 25, max 50)"),
                "instance_id": graf_inst()
            }),
            &[],
        ),
        d(
            "grafana_get_alert_rule",
            "Fetch a Grafana Alerting rule definition, query expressions, and labels by UID or title.",
            json!({
                "uid_or_name": sp("Grafana alert rule UID or exact rule name"),
                "instance_id": graf_inst()
            }),
            &["uid_or_name"],
        ),
        d(
            "grafana_list_annotations",
            "List Grafana annotations within a time range scoped to the active tenant (read-only).",
            json!({
                "from_ms": ip("Optional start timestamp in Unix milliseconds"),
                "to_ms": ip("Optional end timestamp in Unix milliseconds"),
                "lookback_minutes": ip("Optional lookback minutes when from_ms/to_ms omitted (default 60)"),
                "tags": sp("Optional comma-separated annotation tags"),
                "limit": ip("Max annotations (default 25, max 50)"),
                "instance_id": graf_inst()
            }),
            &[],
        ),
        d(
            "grafana_list_datasources",
            "List configured Grafana datasources (Loki, Prometheus, Mimir) and their UIDs.",
            json!({
                "instance_id": graf_inst()
            }),
            &[],
        ),
        d(
            "grafana_search_dashboards",
            "Search Grafana dashboards by title query, tag, or folder UID (read-only).",
            json!({
                "query": sp("Optional dashboard search query"),
                "tag": sp("Optional dashboard tag filter"),
                "folder_uid": sp("Optional folder UID filter"),
                "limit": ip("Max dashboards (default 20, max 50)"),
                "instance_id": graf_inst()
            }),
            &[],
        ),
        d(
            "grafana_get_dashboard",
            "Inspect a Grafana dashboard definition, panels, targets, and template variables by UID.",
            json!({
                "uid": sp("Grafana dashboard UID"),
                "instance_id": graf_inst()
            }),
            &["uid"],
        ),
        d(
            "grafana_loki_query",
            "Run a validated bounded read-only LogQL query via Grafana Loki datasource proxy or direct Loki.",
            json!({
                "query": sp("Bounded read-only LogQL expression with stream selector"),
                "datasource_uid": sp("Optional Loki datasource UID (auto-resolved if omitted)"),
                "lookback_minutes": ip("Optional lookback window in minutes (default 60)"),
                "start_secs": ip("Optional Unix start timestamp in seconds"),
                "end_secs": ip("Optional Unix end timestamp in seconds"),
                "limit": ip("Max log lines (default 100)"),
                "direction": sp("Optional direction: backward (default) or forward"),
                "instance_id": graf_inst()
            }),
            &["query"],
        ),
        d(
            "grafana_loki_labels",
            "List Loki stream label names or label values for schema discovery (read-only).",
            json!({
                "datasource_uid": sp("Optional Loki datasource UID"),
                "label_name": sp("Optional label name to list values for; omit for label names"),
                "start_secs": ip("Optional Unix start timestamp in seconds"),
                "end_secs": ip("Optional Unix end timestamp in seconds"),
                "instance_id": graf_inst()
            }),
            &[],
        ),
        d(
            "grafana_promql_query",
            "Run a validated bounded read-only PromQL instant or range query with optional trailing baseline comparison.",
            json!({
                "query": sp("Bounded read-only PromQL expression"),
                "datasource_uid": sp("Optional Prometheus/Mimir datasource UID (auto-resolved if omitted)"),
                "range_query": bp("True for query_range time-series, false for instant query (default false)"),
                "lookback_minutes": ip("Optional lookback window in minutes for range queries (default 60)"),
                "start_secs": ip("Optional Unix start timestamp in seconds"),
                "end_secs": ip("Optional Unix end timestamp in seconds"),
                "step_secs": ip("Optional range query step interval in seconds"),
                "baseline_offset_secs": ip("Optional trailing baseline offset in seconds (e.g. 86400 or 604800)"),
                "compare_baseline": sp("Optional shorthand baseline window: '24h' or '7d'"),
                "instance_id": graf_inst()
            }),
            &["query"],
        ),
        d(
            "grafana_promql_labels",
            "List Prometheus or Mimir label names or label values for metric discovery (read-only).",
            json!({
                "datasource_uid": sp("Optional Prometheus/Mimir datasource UID"),
                "label_name": sp("Optional label name to list values for; omit for label names"),
                "start_secs": ip("Optional Unix start timestamp in seconds"),
                "end_secs": ip("Optional Unix end timestamp in seconds"),
                "instance_id": graf_inst()
            }),
            &[],
        ),
        d(
            "sf_search_cases",
            "Search Salesforce Service Cloud Cases using bounded read-only SOQL filters.",
            json!({
                "status": sp("Optional Case status filter"),
                "priority": sp("Optional Case priority filter"),
                "owner_id": sp("Optional Salesforce OwnerId (15/18 char ID)"),
                "account_id": sp("Optional Salesforce AccountId (15/18 char ID)"),
                "keyword": sp("Optional subject or case number search term"),
                "limit": ip("Max cases to return (default 25, max 100)"),
                "instance_id": sp("Optional Salesforce instance slug (defaults to primary)")
            }),
            &[],
        ),
        d(
            "sf_get_case",
            "Inspect a single Salesforce Service Cloud Case and its CaseComment history (read-only).",
            json!({
                "case_id": sp("Salesforce Case ID (15 or 18 characters)"),
                "instance_id": sp("Optional Salesforce instance slug (defaults to primary)")
            }),
            &["case_id"],
        ),
        d(
            "sf_list_hydrated_users",
            "List locally hydrated Salesforce Users and escalation Queues (read-only).",
            json!({
                "limit": ip("Max records (default 50, max 200)"),
                "instance_id": sp("Optional Salesforce instance slug (defaults to primary)")
            }),
            &[],
        ),
        d(
            "sf_list_hydrated_accounts",
            "List locally hydrated Salesforce client Accounts and Contacts (read-only).",
            json!({
                "limit": ip("Max records (default 50, max 200)"),
                "instance_id": sp("Optional Salesforce instance slug (defaults to primary)")
            }),
            &[],
        ),
        d(
            "sf_get_case_comments",
            "Read internal and published CaseComment entries for a Salesforce Case (read-only).",
            json!({
                "case_id": sp("Salesforce Case ID (15 or 18 characters)"),
                "limit": ip("Max comments (default 50, max 200)"),
                "instance_id": sp("Optional Salesforce instance slug (defaults to primary)")
            }),
            &["case_id"],
        ),
        // Splunk Telemetry Catalog (1)
        d(
            "local_lookup_splunk_catalog",
            "Look up discovered Splunk indexes, sourcetypes, sources, silent-source flags, and CIM data model mappings.",
            json!({
                "tenant_id": sp("Optional tenant ID (strictly restricted to active tenant in Queue scope)"),
                "search": sp("Optional index/sourcetype/source search filter"),
                "silent_only": bp("If true, return only sources silent for >24h")
            }),
            &[],
        ),
        // Recorded Future CTI Extended (6)
        d(
            "rf_get_threat_maps",
            "Retrieve Recorded Future threat maps and tracked adversary landscape summaries.",
            json!({}),
            &[],
        ),
        d(
            "rf_search_vulnerabilities",
            "Search Recorded Future vulnerability intelligence, CVEs, and risk scores.",
            qlim(),
            &[],
        ),
        d(
            "rf_search_detection_rules",
            "Search Recorded Future Insikt Group detection rules including Sigma YAML definitions.",
            qlim(),
            &[],
        ),
        d(
            "rf_search_lists",
            "Search Recorded Future custom and curated entity lists.",
            qlim(),
            &[],
        ),
        d(
            "rf_search_identity_credentials",
            "Search redacted Recorded Future exposed identity credential metadata by domain.",
            qlim(),
            &[],
        ),
        d(
            "rf_search_collective_insights",
            "Search Recorded Future Collective Insights sighting telemetry.",
            qlim(),
            &[],
        ),
    ]
}

/// Map a Recorded Future AI tool name to its corresponding `RfCapabilitiesReport` probe ID.
pub(super) fn rf_tool_capability_id(tool_name: &str) -> Option<&'static str> {
    match tool_name {
        "rf_search_alerts" | "rf_get_alert" => Some("alerts_v3"),
        "rf_search_playbook_alerts" | "rf_get_playbook_alert" => Some("playbook_alerts"),
        "rf_lookup_ioc_or_cve" | "rf_soar_enrich" => Some("connect_ip_v2"),
        "rf_get_threat_maps" => Some("threat_maps"),
        "rf_search_vulnerabilities" => Some("vulnerabilities_v2"),
        "rf_search_detection_rules" => Some("detection_rules"),
        "rf_search_analyst_notes" => Some("analyst_notes"),
        "rf_search_lists" | "rf_get_watchlists" | "rf_get_watchlist_entities" => Some("lists"),
        "rf_links_search" => Some("links_metadata"),
        "rf_search_identity_credentials" => Some("identity_credentials"),
        "rf_search_collective_insights" => Some("collective_insights"),
        _ => None,
    }
}
