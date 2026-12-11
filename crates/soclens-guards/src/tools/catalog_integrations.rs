use super::ToolDefinition;

/// 48 strictly read-only AI tools covering Top-25 cybersecurity and Grafana observability integrations.
pub(super) const INTEGRATION_READONLY_TOOLS: &[ToolDefinition] = &[
    // ServiceNow (8)
    ToolDefinition {
        name: "snow_search_incidents",
        group: "servicenow",
        label: "ServiceNow Search Incidents",
        description: "Search ServiceNow ITSM (incident) or SecOps SIR (sn_si_incident) tickets via Table API.",
    },
    ToolDefinition {
        name: "snow_get_incident",
        group: "servicenow",
        label: "ServiceNow Get Incident",
        description: "Fetch a single ServiceNow incident record along with sys_journal_field notes history.",
    },
    ToolDefinition {
        name: "snow_lookup_ci",
        group: "servicenow",
        label: "ServiceNow Lookup CMDB CI",
        description: "Query ServiceNow CMDB configuration items (cmdb_ci) by hostname, IP, or FQDN.",
    },
    ToolDefinition {
        name: "snow_lookup_user",
        group: "servicenow",
        label: "ServiceNow Lookup User",
        description: "Look up user profile, department, and group metadata in ServiceNow sys_user.",
    },
    ToolDefinition {
        name: "snow_lookup_contacts",
        group: "servicenow",
        label: "ServiceNow Lookup Contacts & Accounts",
        description: "Search ServiceNow CSM accounts (customer_account/core_company) and contacts (customer_contact/sys_user).",
    },
    ToolDefinition {
        name: "snow_lookup_products",
        group: "servicenow",
        label: "ServiceNow Lookup Products",
        description: "Search ServiceNow CSM product models (cmdb_model) by display name, model number, or manufacturer.",
    },
    ToolDefinition {
        name: "snow_list_catalog_items",
        group: "servicenow",
        label: "ServiceNow List Catalog Items",
        description: "Browse active ServiceNow Service Catalog items (sn_sc / sc_cat_item) and variable definitions.",
    },
    ToolDefinition {
        name: "snow_search_cases_ritms",
        group: "servicenow",
        label: "ServiceNow Search Cases & RITMs",
        description: "Search ServiceNow CSM Cases (sn_customerservice_case) and Requested Items (sc_req_item).",
    },
    // xMatters (5)
    ToolDefinition {
        name: "xm_list_on_call",
        group: "xmatters",
        label: "xMatters List On-Call",
        description: "Retrieve active on-call shifts and escalation rosters via GET /api/xm/1/on-call.",
    },
    ToolDefinition {
        name: "xm_list_incidents",
        group: "xmatters",
        label: "xMatters List Incidents",
        description: "List active and historical xMatters Adaptive Incident Management incidents.",
    },
    ToolDefinition {
        name: "xm_list_events",
        group: "xmatters",
        label: "xMatters List Alert Events",
        description: "List active, suspended, or terminated xMatters alert events via /api/xm/1/events.",
    },
    ToolDefinition {
        name: "xm_search_groups",
        group: "xmatters",
        label: "xMatters Search Groups",
        description: "Search xMatters on-call groups, sites, and member rosters.",
    },
    ToolDefinition {
        name: "xm_search_people",
        group: "xmatters",
        label: "xMatters Search People",
        description: "Look up xMatters responders, web logins, roles, and notification devices.",
    },
    // Slack (4)
    ToolDefinition {
        name: "slack_list_channels",
        group: "slack",
        label: "Slack List Channels",
        description: "List public and private Slack channels accessible to the configured bot token.",
    },
    ToolDefinition {
        name: "slack_read_channel_history",
        group: "slack",
        label: "Slack Read Channel History",
        description: "Read recent messages from a Slack channel via conversations.history (read-only).",
    },
    ToolDefinition {
        name: "slack_read_thread",
        group: "slack",
        label: "Slack Read Thread",
        description: "Read replies in a specific Slack incident thread via conversations.replies.",
    },
    ToolDefinition {
        name: "slack_lookup_user",
        group: "slack",
        label: "Slack Lookup User",
        description: "Resolve a Slack user profile by user ID or email address (users.info / users.lookupByEmail).",
    },
    // Open SIEM / XDR (5)
    ToolDefinition {
        name: "wazuh_list_agents",
        group: "siem_open",
        label: "Wazuh List Agents",
        description: "Query enrolled Wazuh endpoint agents, OS metadata, and health status.",
    },
    ToolDefinition {
        name: "wazuh_search_alerts",
        group: "siem_open",
        label: "Wazuh Search Alerts",
        description: "Search security alerts in the Wazuh Indexer (wazuh-alerts-*) by rule level, agent, or time.",
    },
    ToolDefinition {
        name: "wazuh_search_vulns",
        group: "siem_open",
        label: "Wazuh Search Vulnerabilities",
        description: "Search agent CVE vulnerability states in Wazuh Indexer (wazuh-states-vulnerabilities-*).",
    },
    ToolDefinition {
        name: "elastic_search_alerts",
        group: "siem_open",
        label: "Elastic Security Search Alerts",
        description: "Search Elastic Security detection alerts via Kibana signals/search or Elasticsearch Query DSL.",
    },
    ToolDefinition {
        name: "opensearch_list_findings",
        group: "siem_open",
        label: "OpenSearch List Findings",
        description: "Retrieve OpenSearch Security Analytics detector findings and related log documents.",
    },
    // CTI & Incident Response (5)
    ToolDefinition {
        name: "misp_search_attributes",
        group: "cti_ir",
        label: "MISP Search Attributes",
        description: "Search MISP IOC attributes and correlated events via POST /attributes/restSearch.",
    },
    ToolDefinition {
        name: "opencti_search_observables",
        group: "cti_ir",
        label: "OpenCTI Search Observables",
        description: "Query STIX cyber observables, indicators, and threat actors via OpenCTI 6.x GraphQL.",
    },
    ToolDefinition {
        name: "iris_search_cases",
        group: "cti_ir",
        label: "DFIR-IRIS Search Cases",
        description: "List and search DFIR-IRIS investigation cases, alerts, and case IOCs via API v2.",
    },
    ToolDefinition {
        name: "jira_search_issues",
        group: "cti_ir",
        label: "Jira Search Issues",
        description: "Search Jira Cloud security tickets using bounded JQL via /rest/api/3/search/jql.",
    },
    ToolDefinition {
        name: "github_list_security_alerts",
        group: "cti_ir",
        label: "GitHub List Security Alerts",
        description: "List Dependabot, Code Scanning, and Secret Scanning alerts for a GitHub repository.",
    },
    // Identity, Edge & Vulnerability Management (4)
    ToolDefinition {
        name: "okta_search_logs",
        group: "identity_edge",
        label: "Okta Search System Logs",
        description: "Query Okta System Log authentication, MFA, and lifecycle audit events.",
    },
    ToolDefinition {
        name: "okta_get_user",
        group: "identity_edge",
        label: "Okta Get User",
        description: "Inspect an Okta user profile, lifecycle status, and last sign-in metadata.",
    },
    ToolDefinition {
        name: "cloudflare_list_security_events",
        group: "identity_edge",
        label: "Cloudflare Security Events",
        description: "Query Cloudflare WAF firewallEventsAdaptive security telemetry via GraphQL.",
    },
    ToolDefinition {
        name: "tenable_list_vulns",
        group: "identity_edge",
        label: "Tenable List Vulnerabilities",
        description: "Query Tenable Vulnerability Management workbench vulnerabilities, CVSS, and VPR scores.",
    },
    // Enterprise XDR, SIEM, CNAPP & Email (7)
    ToolDefinition {
        name: "crowdstrike_search_alerts",
        group: "enterprise_xdr_cnapp",
        label: "CrowdStrike Search Alerts",
        description: "Query CrowdStrike Falcon Alerts API v2 using FQL filters and fetch alert details.",
    },
    ToolDefinition {
        name: "crowdstrike_get_device",
        group: "enterprise_xdr_cnapp",
        label: "CrowdStrike Get Device",
        description: "Inspect CrowdStrike Falcon host inventory metadata and containment status.",
    },
    ToolDefinition {
        name: "defender_list_incidents",
        group: "enterprise_xdr_cnapp",
        label: "Defender XDR List Incidents",
        description: "List Microsoft Defender XDR security incidents and alerts via Microsoft Graph.",
    },
    ToolDefinition {
        name: "sentinel_query_kql",
        group: "enterprise_xdr_cnapp",
        label: "Microsoft Sentinel KQL Query",
        description: "Execute a bounded read-only KQL query against the Microsoft Sentinel Log Analytics workspace.",
    },
    ToolDefinition {
        name: "cortex_list_incidents",
        group: "enterprise_xdr_cnapp",
        label: "Cortex XDR List Incidents",
        description: "Query Palo Alto Cortex XDR incidents, multi-event alerts, and endpoint metadata.",
    },
    ToolDefinition {
        name: "wiz_search_issues",
        group: "enterprise_xdr_cnapp",
        label: "Wiz Search Cloud Issues",
        description: "Query Wiz CNAPP issuesV2 and vulnerability findings via GraphQL.",
    },
    ToolDefinition {
        name: "proofpoint_get_siem_events",
        group: "enterprise_xdr_cnapp",
        label: "Proofpoint TAP SIEM Events",
        description: "Query Proofpoint TAP v2 SIEM delivered/blocked email threats and URL click telemetry.",
    },
    // Grafana Alerting, Loki & Prometheus (10)
    ToolDefinition {
        name: "grafana_list_alerts",
        group: "grafana",
        label: "Grafana List Active Alerts",
        description: "List active firing or suppressed Grafana Alertmanager alerts (read-only).",
    },
    ToolDefinition {
        name: "grafana_get_alert_rule",
        group: "grafana",
        label: "Grafana Get Alert Rule",
        description: "Fetch a Grafana Alerting rule definition, expressions, and labels by UID or name.",
    },
    ToolDefinition {
        name: "grafana_list_annotations",
        group: "grafana",
        label: "Grafana List Annotations",
        description: "List Grafana dashboard and deployment annotations within a bounded time range.",
    },
    ToolDefinition {
        name: "grafana_list_datasources",
        group: "grafana",
        label: "Grafana List Datasources",
        description: "List configured Grafana datasources (Loki, Prometheus, Mimir, etc.) and their UIDs.",
    },
    ToolDefinition {
        name: "grafana_search_dashboards",
        group: "grafana",
        label: "Grafana Search Dashboards",
        description: "Search Grafana dashboards by query text, tag, or folder UID (read-only).",
    },
    ToolDefinition {
        name: "grafana_get_dashboard",
        group: "grafana",
        label: "Grafana Get Dashboard",
        description: "Inspect a Grafana dashboard definition, panels, queries, and template variables by UID.",
    },
    ToolDefinition {
        name: "grafana_loki_query",
        group: "grafana",
        label: "Grafana Loki LogQL Query",
        description: "Execute a bounded read-only LogQL query via Grafana datasource proxy or direct Loki.",
    },
    ToolDefinition {
        name: "grafana_loki_labels",
        group: "grafana",
        label: "Grafana Loki Labels",
        description: "List Loki stream label names or label values for schema discovery (read-only).",
    },
    ToolDefinition {
        name: "grafana_promql_query",
        group: "grafana",
        label: "Grafana PromQL Query",
        description: "Execute a bounded read-only instant or range PromQL query with optional baseline comparison.",
    },
    ToolDefinition {
        name: "grafana_promql_labels",
        group: "grafana",
        label: "Grafana PromQL Labels",
        description: "List Prometheus or Mimir label names or label values for metric discovery (read-only).",
    },
    // Salesforce Service Cloud (5)
    ToolDefinition {
        name: "sf_search_cases",
        group: "salesforce",
        label: "Salesforce Search Cases",
        description: "Search Salesforce Service Cloud Cases using bounded read-only SOQL filters.",
    },
    ToolDefinition {
        name: "sf_get_case",
        group: "salesforce",
        label: "Salesforce Get Case",
        description: "Inspect a single Salesforce Service Cloud Case record and its comment history (read-only).",
    },
    ToolDefinition {
        name: "sf_list_hydrated_users",
        group: "salesforce",
        label: "Salesforce List Hydrated Users & Queues",
        description: "List locally hydrated Salesforce Users and escalation Queues (read-only).",
    },
    ToolDefinition {
        name: "sf_list_hydrated_accounts",
        group: "salesforce",
        label: "Salesforce List Hydrated Accounts & Contacts",
        description: "List locally hydrated Salesforce client Accounts and Contacts (read-only).",
    },
    ToolDefinition {
        name: "sf_get_case_comments",
        group: "salesforce",
        label: "Salesforce Get Case Comments",
        description: "Read internal and published CaseComment entries for a Salesforce Case (read-only).",
    },
];
