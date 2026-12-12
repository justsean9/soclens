import type { ToolDefinition } from "../types";

export interface ReadOnlyToolGroup {
  id: string;
  label: string;
  tools: ToolDefinition[];
}

export const INTEGRATION_TOOL_LABELS: Record<string, string> = {
  core: "Core Workspace & Sigma",
  splunk: "Splunk & Splunk ES",
  sentinelone: "SentinelOne EDR",
  recorded_future: "Recorded Future",
  osint: "Passive OSINT Enrichment",
  servicenow: "ServiceNow ITSM / SecOps",
  salesforce: "Salesforce Service Cloud",
  xmatters: "Everbridge xMatters",
  slack: "Slack",
  wazuh: "Wazuh SIEM / XDR",
  elastic_security: "Elastic Security",
  opensearch_siem: "OpenSearch Security Analytics",
  misp: "MISP Threat Sharing",
  opencti: "OpenCTI",
  dfir_iris: "DFIR-IRIS",
  jira_cloud: "Jira Cloud",
  github_security: "GitHub Security (GHAS)",
  okta: "Okta Identity",
  cloudflare: "Cloudflare WAF / Edge",
  tenable_vm: "Tenable Vulnerability Mgmt",
  crowdstrike: "CrowdStrike Falcon",
  ms_defender_xdr: "Microsoft Defender XDR",
  ms_sentinel: "Microsoft Sentinel",
  cortex_xdr: "Palo Alto Cortex XDR",
  wiz: "Wiz CNAPP",
  proofpoint_tap: "Proofpoint TAP",
  grafana: "Grafana (Alerting, Loki & PromQL)",
};

export const READONLY_TOOL_GROUPS: ReadOnlyToolGroup[] = [
  {
    id: "local_db",
    label: "Local Workspace DB",
    tools: [
      { name: "local_lookup_ioc_sightings", group: "local_db", integration: null, label: "Lookup Local IOC Sightings", description: "Search local workspace alert history and entity records for matching IOC sightings." },
      { name: "local_search_alerts_history", group: "local_db", integration: null, label: "Search Local Alerts History", description: "Query historical alerts, dispositions, and assignees in the local workspace queue." },
      { name: "local_search_soc_knowledge", group: "local_db", integration: null, label: "Search SOC Knowledge", description: "Retrieve tenant-isolated SOC knowledge entries, baselined false positives, and runbooks." },
      { name: "local_lookup_entity_graph", group: "local_db", integration: null, label: "Lookup Entity Relationship Graph", description: "Query tenant-isolated SOC entities (hosts, IPs, users, service accounts, processes, tickets, MITRE TTPs) and their semantic relationships." },
      { name: "local_lookup_static_context", group: "local_db", integration: null, label: "Lookup Static SOC Reference", description: "Query curated tenant-isolated static assets, identities, authorized tools, network zones, contacts, and runbooks." },
    ],
  },
  {
    id: "watchlists_osint",
    label: "Watchlists & OSINT",
    tools: [
      { name: "osint_enrich_target", group: "watchlists_osint", integration: "osint", label: "OSINT Enrich Target", description: "Enrich an IP, domain, URL, or file hash across configured passive threat intelligence feeds." },
      { name: "osint_lookup_ioc", group: "watchlists_osint", integration: "osint", label: "OSINT Lookup IOC", description: "Look up an indicator across all 16 passive OSINT feeds with verdict synthesis." },
      { name: "rf_get_watchlist_entities", group: "watchlists_osint", integration: "recorded_future", label: "RF Watchlist Entities", description: "List monitored entities inside a Recorded Future watchlist." },
      { name: "rf_get_watchlists", group: "watchlists_osint", integration: "recorded_future", label: "RF Get Watchlists", description: "List configured Recorded Future watchlists for organizational monitoring." },
      { name: "unified_research_target", group: "watchlists_osint", integration: null, label: "Unified Target Research", description: "Correlate a target indicator across local DB, passive OSINT, and threat intelligence feeds." },
    ],
  },
  {
    id: "sigma_native",
    label: "Sigma Native Compiler",
    tools: [
      { name: "sigma_convert_rule", group: "sigma_native", integration: null, label: "Sigma Convert Rule", description: "Compile Sigma YAML detections to Splunk SPL, CIM tstats, savedsearches.conf, and S1QL." },
    ],
  },
  {
    id: "splunk_search",
    label: "Splunk Core Search",
    tools: [
      { name: "spl_readonly_guard", group: "splunk_search", integration: "splunk", label: "SPL Read-Only Guard", description: "Validate and normalize a Splunk SPL query against strict read-only safety rules." },
      { name: "splunk_list_indexes", group: "splunk_search", integration: "splunk", label: "Splunk List Indexes", description: "Enumerate available Splunk indexes and event counts for hunt scoping." },
      { name: "splunk_list_saved_searches", group: "splunk_search", integration: "splunk", label: "Splunk Saved Searches", description: "List existing Splunk saved searches and correlation searches (read-only)." },
      { name: "splunk_search", group: "splunk_search", integration: "splunk", label: "Splunk Search", description: "Execute a validated read-only Splunk SPL search query." },
    ],
  },
  {
    id: "recorded_future",
    label: "Recorded Future TI",
    tools: [
      { name: "rf_get_alert", group: "recorded_future", integration: "recorded_future", label: "RF Get Alert", description: "Fetch detailed context and triggered rules for a Recorded Future alert." },
      { name: "rf_get_playbook_alert", group: "recorded_future", integration: "recorded_future", label: "RF Get Playbook Alert", description: "Retrieve details and evidence for a Recorded Future playbook alert." },
      { name: "rf_links_search", group: "recorded_future", integration: "recorded_future", label: "RF Links Search", description: "Explore entity relationship links in Recorded Future threat intelligence." },
      { name: "rf_lookup_ioc_or_cve", group: "recorded_future", integration: "recorded_future", label: "RF Lookup IOC or CVE", description: "Query Recorded Future risk score, evidence, and sightings for an IOC or CVE." },
      { name: "rf_search_alerts", group: "recorded_future", integration: "recorded_future", label: "RF Search Alerts", description: "Search Recorded Future alerts by status, rule, or timeframe." },
      { name: "rf_search_analyst_notes", group: "recorded_future", integration: "recorded_future", label: "RF Search Analyst Notes", description: "Search Recorded Future Insikt Group analyst notes and adversary reporting." },
      { name: "rf_search_playbook_alerts", group: "recorded_future", integration: "recorded_future", label: "RF Search Playbook Alerts", description: "Search Recorded Future playbook alerts across brand, domain, and identity categories." },
      { name: "rf_soar_enrich", group: "recorded_future", integration: "recorded_future", label: "RF SOAR Enrich", description: "Run batch risk enrichment via Recorded Future SOAR endpoint." },
    ],
  },
  {
    id: "sentinelone",
    label: "SentinelOne EDR",
    tools: [
      { name: "s1_dv_query", group: "sentinelone", integration: "sentinelone", label: "S1 Deep Visibility Query", description: "Run a read-only SentinelOne Deep Visibility S1QL telemetry query." },
      { name: "s1_get_agent", group: "sentinelone", integration: "sentinelone", label: "S1 Get Agent", description: "Retrieve endpoint agent metadata, OS, network interfaces, and policy status." },
      { name: "s1_get_threat_timeline", group: "sentinelone", integration: "sentinelone", label: "S1 Threat Timeline", description: "Fetch chronological detection and mitigation timeline events for a SentinelOne threat." },
      { name: "s1_list_activities", group: "sentinelone", integration: "sentinelone", label: "S1 List Activities", description: "Query SentinelOne management and threat audit activities." },
      { name: "s1_list_agents", group: "sentinelone", integration: "sentinelone", label: "S1 List Agents", description: "Search SentinelOne endpoint agents by hostname, IP, or group." },
      { name: "s1_list_cloud_alerts", group: "sentinelone", integration: "sentinelone", label: "S1 Cloud Alerts", description: "List SentinelOne Cloud Detection & Response alerts." },
      { name: "s1_list_threats", group: "sentinelone", integration: "sentinelone", label: "S1 List Threats", description: "List SentinelOne endpoint threats with status and classification." },
    ],
  },
  {
    id: "splunk_es",
    label: "Splunk ES / Mission Control",
    tools: [
      { name: "splunk_es_get_finding", group: "splunk_es", integration: "splunk", label: "Splunk ES Get Finding", description: "Fetch full finding details from Splunk Enterprise Security / Mission Control." },
      { name: "splunk_es_list_investigations", group: "splunk_es", integration: "splunk", label: "Splunk ES Investigations", description: "List active and closed Splunk ES Mission Control investigations." },
      { name: "splunk_es_list_notables", group: "splunk_es", integration: "splunk", label: "Splunk ES List Notables", description: "Query Splunk ES notable events by urgency, status, or owner." },
      { name: "splunk_es_list_risk_events", group: "splunk_es", integration: "splunk", label: "Splunk ES Risk Events", description: "Retrieve Risk-Based Alerting (RBA) risk events for a host or user." },
      { name: "splunk_es_lookup_asset", group: "splunk_es", integration: "splunk", label: "Splunk ES Lookup Asset", description: "Look up asset criticality, owner, and category in Splunk ES asset inventory." },
      { name: "splunk_es_lookup_identity", group: "splunk_es", integration: "splunk", label: "Splunk ES Lookup Identity", description: "Look up user identity attributes, privileges, and business unit in Splunk ES." },
      { name: "splunk_es_query_threat_intel", group: "splunk_es", integration: "splunk", label: "Splunk ES Threat Intel", description: "Query Splunk ES threat intelligence collections for matching indicators." },
    ],
  },
  {
    id: "servicenow",
    label: "ServiceNow CSM / RITM / ITSM / SIR",
    tools: [
      { name: "snow_search_incidents", group: "servicenow", integration: "servicenow", label: "ServiceNow Search Incidents", description: "Search ServiceNow ITSM (incident) or SecOps SIR (sn_si_incident) tickets via Table API." },
      { name: "snow_get_incident", group: "servicenow", integration: "servicenow", label: "ServiceNow Get Incident", description: "Fetch a single ServiceNow incident record along with sys_journal_field notes history." },
      { name: "snow_lookup_ci", group: "servicenow", integration: "servicenow", label: "ServiceNow Lookup CMDB CI", description: "Query ServiceNow CMDB configuration items (cmdb_ci) by hostname, IP, or FQDN." },
      { name: "snow_lookup_user", group: "servicenow", integration: "servicenow", label: "ServiceNow Lookup User", description: "Look up user profile, department, and group metadata in ServiceNow sys_user." },
      { name: "snow_lookup_contacts", group: "servicenow", integration: "servicenow", label: "ServiceNow Lookup Contacts", description: "Look up ServiceNow CSM accounts (customer_account / core_company) and contacts (customer_contact)." },
      { name: "snow_lookup_products", group: "servicenow", integration: "servicenow", label: "ServiceNow Lookup Products", description: "Query ServiceNow CMDB product models (cmdb_model) by name, model number, or manufacturer." },
      { name: "snow_list_catalog_items", group: "servicenow", integration: "servicenow", label: "ServiceNow List Catalog Items", description: "List ServiceNow Service Catalog items (sc_cat_item) and variable schemas for RITM workflows." },
      { name: "snow_search_cases_ritms", group: "servicenow", integration: "servicenow", label: "ServiceNow Search Cases & RITMs", description: "Search ServiceNow CSM Cases (sn_customerservice_case) and Requested Items (sc_req_item) via Table API." },
    ],
  },
  {
    id: "xmatters",
    label: "Everbridge xMatters",
    tools: [
      { name: "xm_list_on_call", group: "xmatters", integration: "xmatters", label: "xMatters List On-Call", description: "Retrieve active on-call shifts and escalation rosters via GET /api/xm/1/on-call." },
      { name: "xm_list_incidents", group: "xmatters", integration: "xmatters", label: "xMatters List Incidents", description: "List active and historical xMatters Adaptive Incident Management incidents." },
      { name: "xm_list_events", group: "xmatters", integration: "xmatters", label: "xMatters List Alert Events", description: "List active, suspended, or terminated xMatters alert events via /api/xm/1/events." },
      { name: "xm_search_groups", group: "xmatters", integration: "xmatters", label: "xMatters Search Groups", description: "Search xMatters on-call groups, sites, and member rosters." },
      { name: "xm_search_people", group: "xmatters", integration: "xmatters", label: "xMatters Search People", description: "Look up xMatters responders, web logins, roles, and notification devices." },
    ],
  },
  {
    id: "slack",
    label: "Slack Web API",
    tools: [
      { name: "slack_list_channels", group: "slack", integration: "slack", label: "Slack List Channels", description: "List public and private Slack channels accessible to the configured bot token." },
      { name: "slack_read_channel_history", group: "slack", integration: "slack", label: "Slack Read Channel History", description: "Read recent messages from a Slack channel via conversations.history (read-only)." },
      { name: "slack_read_thread", group: "slack", integration: "slack", label: "Slack Read Thread", description: "Read replies in a specific Slack incident thread via conversations.replies." },
      { name: "slack_lookup_user", group: "slack", integration: "slack", label: "Slack Lookup User", description: "Resolve a Slack user profile by user ID or email address (users.info / users.lookupByEmail)." },
    ],
  },
  {
    id: "siem_open",
    label: "Open SIEM / XDR",
    tools: [
      { name: "wazuh_list_agents", group: "siem_open", integration: "wazuh", label: "Wazuh List Agents", description: "Query enrolled Wazuh endpoint agents, OS metadata, and health status." },
      { name: "wazuh_search_alerts", group: "siem_open", integration: "wazuh", label: "Wazuh Search Alerts", description: "Search security alerts in the Wazuh Indexer (wazuh-alerts-*) by rule level, agent, or time." },
      { name: "wazuh_search_vulns", group: "siem_open", integration: "wazuh", label: "Wazuh Search Vulnerabilities", description: "Search agent CVE vulnerability states in Wazuh Indexer (wazuh-states-vulnerabilities-*)." },
      { name: "elastic_search_alerts", group: "siem_open", integration: "elastic_security", label: "Elastic Security Search Alerts", description: "Search Elastic Security detection alerts via Kibana signals/search or Elasticsearch Query DSL." },
      { name: "opensearch_list_findings", group: "siem_open", integration: "opensearch_siem", label: "OpenSearch List Findings", description: "Retrieve OpenSearch Security Analytics detector findings and related log documents." },
    ],
  },
  {
    id: "cti_ir",
    label: "CTI & Incident Response",
    tools: [
      { name: "misp_search_attributes", group: "cti_ir", integration: "misp", label: "MISP Search Attributes", description: "Search MISP IOC attributes and correlated events via POST /attributes/restSearch." },
      { name: "opencti_search_observables", group: "cti_ir", integration: "opencti", label: "OpenCTI Search Observables", description: "Query STIX cyber observables, indicators, and threat actors via OpenCTI 6.x GraphQL." },
      { name: "iris_search_cases", group: "cti_ir", integration: "dfir_iris", label: "DFIR-IRIS Search Cases", description: "List and search DFIR-IRIS investigation cases, alerts, and case IOCs via API v2." },
      { name: "jira_search_issues", group: "cti_ir", integration: "jira_cloud", label: "Jira Search Issues", description: "Search Jira Cloud security tickets using bounded JQL via /rest/api/3/search/jql." },
      { name: "github_list_security_alerts", group: "cti_ir", integration: "github_security", label: "GitHub List Security Alerts", description: "List Dependabot, Code Scanning, and Secret Scanning alerts for a GitHub repository." },
    ],
  },
  {
    id: "identity_edge",
    label: "Identity, Edge & Vuln Mgmt",
    tools: [
      { name: "okta_search_logs", group: "identity_edge", integration: "okta", label: "Okta Search System Logs", description: "Query Okta System Log authentication, MFA, and lifecycle audit events." },
      { name: "okta_get_user", group: "identity_edge", integration: "okta", label: "Okta Get User", description: "Inspect an Okta user profile, lifecycle status, and last sign-in metadata." },
      { name: "cloudflare_list_security_events", group: "identity_edge", integration: "cloudflare", label: "Cloudflare Security Events", description: "Query Cloudflare WAF firewallEventsAdaptive security telemetry via GraphQL." },
      { name: "tenable_list_vulns", group: "identity_edge", integration: "tenable_vm", label: "Tenable List Vulnerabilities", description: "Query Tenable Vulnerability Management workbench vulnerabilities, CVSS, and VPR scores." },
    ],
  },
  {
    id: "enterprise_xdr_cnapp",
    label: "Enterprise XDR, SIEM & CNAPP",
    tools: [
      { name: "crowdstrike_search_alerts", group: "enterprise_xdr_cnapp", integration: "crowdstrike", label: "CrowdStrike Search Alerts", description: "Query CrowdStrike Falcon Alerts API v2 using FQL filters and fetch alert details." },
      { name: "crowdstrike_get_device", group: "enterprise_xdr_cnapp", integration: "crowdstrike", label: "CrowdStrike Get Device", description: "Inspect CrowdStrike Falcon host inventory metadata and containment status." },
      { name: "defender_list_incidents", group: "enterprise_xdr_cnapp", integration: "ms_defender_xdr", label: "Defender XDR List Incidents", description: "List Microsoft Defender XDR security incidents and alerts via Microsoft Graph." },
      { name: "sentinel_query_kql", group: "enterprise_xdr_cnapp", integration: "ms_sentinel", label: "Microsoft Sentinel KQL Query", description: "Execute a bounded read-only KQL query against the Microsoft Sentinel Log Analytics workspace." },
      { name: "cortex_list_incidents", group: "enterprise_xdr_cnapp", integration: "cortex_xdr", label: "Cortex XDR List Incidents", description: "Query Palo Alto Cortex XDR incidents, multi-event alerts, and endpoint metadata." },
      { name: "wiz_search_issues", group: "enterprise_xdr_cnapp", integration: "wiz", label: "Wiz Search Cloud Issues", description: "Query Wiz CNAPP issuesV2 and vulnerability findings via GraphQL." },
      { name: "proofpoint_get_siem_events", group: "enterprise_xdr_cnapp", integration: "proofpoint_tap", label: "Proofpoint TAP SIEM Events", description: "Query Proofpoint TAP v2 SIEM delivered/blocked email threats and URL click telemetry." },
    ],
  },
  {
    id: "grafana",
    label: "Grafana (Alerting, Loki & PromQL)",
    tools: [
      { name: "grafana_list_alerts", group: "grafana", integration: "grafana", label: "Grafana List Alerts", description: "List active Grafana Unified Alerting firing alerts with tenant scoping." },
      { name: "grafana_get_alert_rule", group: "grafana", integration: "grafana", label: "Grafana Get Alert Rule", description: "Retrieve a Grafana alerting rule definition, conditions, and annotations by UID or name." },
      { name: "grafana_list_annotations", group: "grafana", integration: "grafana", label: "Grafana List Annotations", description: "Query Grafana timeline annotations and deployment markers across dashboards." },
      { name: "grafana_list_datasources", group: "grafana", integration: "grafana", label: "Grafana List Datasources", description: "Enumerate configured Grafana datasources including Loki, Prometheus, and Mimir UIDs." },
      { name: "grafana_search_dashboards", group: "grafana", integration: "grafana", label: "Grafana Search Dashboards", description: "Search Grafana dashboards and folders by title or tag (read-only)." },
      { name: "grafana_get_dashboard", group: "grafana", integration: "grafana", label: "Grafana Get Dashboard", description: "Inspect Grafana dashboard panels, queries, template variables, and Explore deep-links." },
      { name: "grafana_loki_query", group: "grafana", integration: "grafana", label: "Grafana Loki LogQL Query", description: "Execute a bounded read-only LogQL query against a configured Grafana Loki datasource." },
      { name: "grafana_loki_labels", group: "grafana", integration: "grafana", label: "Grafana Loki Labels", description: "List available Loki stream label names or values for bounded log scoping." },
      { name: "grafana_promql_query", group: "grafana", integration: "grafana", label: "Grafana PromQL Query", description: "Execute a bounded read-only PromQL instant or range query with optional baseline comparison." },
      { name: "grafana_promql_labels", group: "grafana", integration: "grafana", label: "Grafana PromQL Labels", description: "List available Prometheus/Mimir metric label names or values for telemetry scoping." },
    ],
  },
  {
    id: "salesforce",
    label: "Salesforce Service Cloud",
    tools: [
      { name: "sf_search_cases", group: "salesforce", integration: "salesforce", label: "Salesforce Search Cases", description: "Search Salesforce Service Cloud Cases using bounded read-only SOQL filters." },
      { name: "sf_get_case", group: "salesforce", integration: "salesforce", label: "Salesforce Get Case", description: "Inspect a single Salesforce Service Cloud Case record and its comment history (read-only)." },
      { name: "sf_list_hydrated_users", group: "salesforce", integration: "salesforce", label: "Salesforce List Hydrated Users & Queues", description: "List locally hydrated Salesforce Users and escalation Queues (read-only)." },
      { name: "sf_list_hydrated_accounts", group: "salesforce", integration: "salesforce", label: "Salesforce List Hydrated Accounts & Contacts", description: "List locally hydrated Salesforce client Accounts and Contacts (read-only)." },
      { name: "sf_get_case_comments", group: "salesforce", integration: "salesforce", label: "Salesforce Get Case Comments", description: "Read internal and published CaseComment entries for a Salesforce Case (read-only)." },
    ],
  },
];

export const FALLBACK_TOOL_CATALOG: ToolDefinition[] = READONLY_TOOL_GROUPS.flatMap(
  (group) => group.tools,
);

export const CORE_BUILTIN_TOOLS: ToolDefinition[] = FALLBACK_TOOL_CATALOG.filter(
  (t) => !t.integration,
);

export const TOOL_GROUP_LABELS: Record<string, string> = Object.fromEntries(
  READONLY_TOOL_GROUPS.map((g) => [g.id, g.label]),
);

const TOOL_INTEGRATION_BY_NAME = new Map<string, string | null>(
  FALLBACK_TOOL_CATALOG.map((t) => [t.name.toLowerCase(), t.integration ?? null]),
);

export function getToolIntegration(tool: ToolDefinition): string | null {
  if (tool.integration !== undefined) {
    return tool.integration ?? null;
  }
  return TOOL_INTEGRATION_BY_NAME.get(tool.name.toLowerCase()) ?? null;
}

export function getToolsForIntegration(
  integrationId: string,
  catalog: ToolDefinition[] = FALLBACK_TOOL_CATALOG,
): ToolDefinition[] {
  const target = integrationId.trim().toLowerCase();
  return catalog.filter((t) => getToolIntegration(t)?.toLowerCase() === target);
}

export function filterToolsByEnabledIntegrations(
  tools: ToolDefinition[],
  enabledIntegrations?: ReadonlySet<string> | readonly string[],
): ToolDefinition[] {
  if (!enabledIntegrations) return tools;
  const enabledSet =
    enabledIntegrations instanceof Set
      ? enabledIntegrations
      : new Set(Array.from(enabledIntegrations, (id) => id.toLowerCase()));
  return tools.filter((tool) => {
    const integ = getToolIntegration(tool);
    return integ === null || enabledSet.has(integ.toLowerCase());
  });
}

export function groupToolsByIntegration(tools: ToolDefinition[]): ReadOnlyToolGroup[] {
  const byBucket = new Map<string, ToolDefinition[]>();
  for (const tool of tools) {
    const bucketId = getToolIntegration(tool) ?? "core";
    const list = byBucket.get(bucketId) ?? [];
    list.push(tool);
    byBucket.set(bucketId, list);
  }

  const ordered: ReadOnlyToolGroup[] = [];
  const coreTools = byBucket.get("core");
  if (coreTools && coreTools.length > 0) {
    ordered.push({ id: "core", label: INTEGRATION_TOOL_LABELS.core, tools: coreTools });
    byBucket.delete("core");
  }
  for (const [id, label] of Object.entries(INTEGRATION_TOOL_LABELS)) {
    if (id === "core") continue;
    const list = byBucket.get(id);
    if (list && list.length > 0) {
      ordered.push({ id, label, tools: list });
      byBucket.delete(id);
    }
  }
  for (const [id, list] of byBucket.entries()) {
    ordered.push({ id, label: TOOL_GROUP_LABELS[id] ?? id, tools: list });
  }
  return ordered;
}
