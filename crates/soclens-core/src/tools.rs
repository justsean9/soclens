use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ToolDefinition {
    pub name: &'static str,
    pub group: &'static str,
    pub label: &'static str,
    pub description: &'static str,
}

/// Canonical 35 allowlisted read-only SOC tools matching `READONLY_TOOL_GROUPS`
/// in `ui/src/views/admin/AiPolicyPanel.tsx`.
pub const READONLY_TOOL_CATALOG: &[ToolDefinition] = &[
    // Local DB (3)
    ToolDefinition {
        name: "local_lookup_ioc_sightings",
        group: "local_db",
        label: "Lookup Local IOC Sightings",
        description: "Search local workspace alert history and entity records for matching IOC sightings.",
    },
    ToolDefinition {
        name: "local_search_alerts_history",
        group: "local_db",
        label: "Search Local Alerts History",
        description: "Query historical alerts, dispositions, and assignees in the local workspace queue.",
    },
    ToolDefinition {
        name: "local_search_soc_knowledge",
        group: "local_db",
        label: "Search SOC Knowledge",
        description: "Retrieve tenant-isolated SOC knowledge entries, baselined false positives, and runbooks.",
    },
    // Watchlists & OSINT (5)
    ToolDefinition {
        name: "osint_enrich_target",
        group: "watchlists_osint",
        label: "OSINT Enrich Target",
        description: "Enrich an IP, domain, URL, or file hash across configured passive threat intelligence feeds.",
    },
    ToolDefinition {
        name: "osint_lookup_ioc",
        group: "watchlists_osint",
        label: "OSINT Lookup IOC",
        description: "Look up an indicator across all 16 passive OSINT feeds with verdict synthesis.",
    },
    ToolDefinition {
        name: "rf_get_watchlist_entities",
        group: "watchlists_osint",
        label: "RF Watchlist Entities",
        description: "List monitored entities inside a Recorded Future watchlist.",
    },
    ToolDefinition {
        name: "rf_get_watchlists",
        group: "watchlists_osint",
        label: "RF Get Watchlists",
        description: "List configured Recorded Future watchlists for organizational monitoring.",
    },
    ToolDefinition {
        name: "unified_research_target",
        group: "watchlists_osint",
        label: "Unified Target Research",
        description: "Correlate a target indicator across local DB, passive OSINT, and threat intelligence feeds.",
    },
    // Sigma Native (1)
    ToolDefinition {
        name: "sigma_convert_rule",
        group: "sigma_native",
        label: "Sigma Convert Rule",
        description: "Compile Sigma YAML detections to Splunk SPL, CIM tstats, savedsearches.conf, and S1QL.",
    },
    // Splunk Search (4)
    ToolDefinition {
        name: "spl_readonly_guard",
        group: "splunk_search",
        label: "SPL Read-Only Guard",
        description: "Validate and normalize a Splunk SPL query against strict read-only safety rules.",
    },
    ToolDefinition {
        name: "splunk_list_indexes",
        group: "splunk_search",
        label: "Splunk List Indexes",
        description: "Enumerate available Splunk indexes and event counts for hunt scoping.",
    },
    ToolDefinition {
        name: "splunk_list_saved_searches",
        group: "splunk_search",
        label: "Splunk Saved Searches",
        description: "List existing Splunk saved searches and correlation searches (read-only).",
    },
    ToolDefinition {
        name: "splunk_search",
        group: "splunk_search",
        label: "Splunk Search",
        description: "Execute a validated read-only Splunk SPL search query.",
    },
    // Recorded Future (8)
    ToolDefinition {
        name: "rf_get_alert",
        group: "recorded_future",
        label: "RF Get Alert",
        description: "Fetch detailed context and triggered rules for a Recorded Future alert.",
    },
    ToolDefinition {
        name: "rf_get_playbook_alert",
        group: "recorded_future",
        label: "RF Get Playbook Alert",
        description: "Retrieve details and evidence for a Recorded Future playbook alert.",
    },
    ToolDefinition {
        name: "rf_links_search",
        group: "recorded_future",
        label: "RF Links Search",
        description: "Explore entity relationship links in Recorded Future threat intelligence.",
    },
    ToolDefinition {
        name: "rf_lookup_ioc_or_cve",
        group: "recorded_future",
        label: "RF Lookup IOC or CVE",
        description: "Query Recorded Future risk score, evidence, and sightings for an IOC or CVE.",
    },
    ToolDefinition {
        name: "rf_search_alerts",
        group: "recorded_future",
        label: "RF Search Alerts",
        description: "Search Recorded Future alerts by status, rule, or timeframe.",
    },
    ToolDefinition {
        name: "rf_search_analyst_notes",
        group: "recorded_future",
        label: "RF Search Analyst Notes",
        description: "Search Recorded Future Insikt Group analyst notes and adversary reporting.",
    },
    ToolDefinition {
        name: "rf_search_playbook_alerts",
        group: "recorded_future",
        label: "RF Search Playbook Alerts",
        description: "Search Recorded Future playbook alerts across brand, domain, and identity categories.",
    },
    ToolDefinition {
        name: "rf_soar_enrich",
        group: "recorded_future",
        label: "RF SOAR Enrich",
        description: "Run batch risk enrichment via Recorded Future SOAR endpoint.",
    },
    // SentinelOne (7)
    ToolDefinition {
        name: "s1_dv_query",
        group: "sentinelone",
        label: "S1 Deep Visibility Query",
        description: "Run a read-only SentinelOne Deep Visibility S1QL telemetry query.",
    },
    ToolDefinition {
        name: "s1_get_agent",
        group: "sentinelone",
        label: "S1 Get Agent",
        description: "Retrieve endpoint agent metadata, OS, network interfaces, and policy status.",
    },
    ToolDefinition {
        name: "s1_get_threat_timeline",
        group: "sentinelone",
        label: "S1 Threat Timeline",
        description: "Fetch chronological detection and mitigation timeline events for a SentinelOne threat.",
    },
    ToolDefinition {
        name: "s1_list_activities",
        group: "sentinelone",
        label: "S1 List Activities",
        description: "Query SentinelOne management and threat audit activities.",
    },
    ToolDefinition {
        name: "s1_list_agents",
        group: "sentinelone",
        label: "S1 List Agents",
        description: "Search SentinelOne endpoint agents by hostname, IP, or group.",
    },
    ToolDefinition {
        name: "s1_list_cloud_alerts",
        group: "sentinelone",
        label: "S1 Cloud Alerts",
        description: "List SentinelOne Cloud Detection & Response alerts.",
    },
    ToolDefinition {
        name: "s1_list_threats",
        group: "sentinelone",
        label: "S1 List Threats",
        description: "List SentinelOne endpoint threats with status and classification.",
    },
    // Splunk ES (7)
    ToolDefinition {
        name: "splunk_es_get_finding",
        group: "splunk_es",
        label: "Splunk ES Get Finding",
        description: "Fetch full finding details from Splunk Enterprise Security / Mission Control.",
    },
    ToolDefinition {
        name: "splunk_es_list_investigations",
        group: "splunk_es",
        label: "Splunk ES Investigations",
        description: "List active and closed Splunk ES Mission Control investigations.",
    },
    ToolDefinition {
        name: "splunk_es_list_notables",
        group: "splunk_es",
        label: "Splunk ES List Notables",
        description: "Query Splunk ES notable events by urgency, status, or owner.",
    },
    ToolDefinition {
        name: "splunk_es_list_risk_events",
        group: "splunk_es",
        label: "Splunk ES Risk Events",
        description: "Retrieve Risk-Based Alerting (RBA) risk events for a host or user.",
    },
    ToolDefinition {
        name: "splunk_es_lookup_asset",
        group: "splunk_es",
        label: "Splunk ES Lookup Asset",
        description: "Look up asset criticality, owner, and category in Splunk ES asset inventory.",
    },
    ToolDefinition {
        name: "splunk_es_lookup_identity",
        group: "splunk_es",
        label: "Splunk ES Lookup Identity",
        description: "Look up user identity attributes, privileges, and business unit in Splunk ES.",
    },
    ToolDefinition {
        name: "splunk_es_query_threat_intel",
        group: "splunk_es",
        label: "Splunk ES Threat Intel",
        description: "Query Splunk ES threat intelligence collections for matching indicators.",
    },
];

pub fn list_readonly_tools() -> &'static [ToolDefinition] {
    READONLY_TOOL_CATALOG
}

pub fn is_known_readonly_tool(name: &str) -> bool {
    let trimmed = name.trim();
    READONLY_TOOL_CATALOG
        .iter()
        .any(|t| t.name.eq_ignore_ascii_case(trimmed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalog_contains_35_unique_tools() {
        assert_eq!(READONLY_TOOL_CATALOG.len(), 35);
        let names: HashSet<&str> = READONLY_TOOL_CATALOG.iter().map(|t| t.name).collect();
        assert_eq!(names.len(), 35);
        assert!(is_known_readonly_tool("sigma_convert_rule"));
        assert!(is_known_readonly_tool("splunk_es_list_notables"));
        assert!(!is_known_readonly_tool("unknown_tool"));
    }
}
