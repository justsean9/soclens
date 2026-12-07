mod catalog_core;
mod catalog_integrations;

use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct ToolDefinition {
    pub name: &'static str,
    pub group: &'static str,
    pub label: &'static str,
    pub description: &'static str,
}

const TOTAL_READONLY_TOOLS: usize = catalog_core::CORE_READONLY_TOOLS.len()
    + catalog_integrations::INTEGRATION_READONLY_TOOLS.len();

const fn build_readonly_tool_catalog() -> [ToolDefinition; TOTAL_READONLY_TOOLS] {
    let mut out = [catalog_core::CORE_READONLY_TOOLS[0]; TOTAL_READONLY_TOOLS];
    let mut i = 0;
    while i < catalog_core::CORE_READONLY_TOOLS.len() {
        out[i] = catalog_core::CORE_READONLY_TOOLS[i];
        i += 1;
    }
    let mut j = 0;
    while j < catalog_integrations::INTEGRATION_READONLY_TOOLS.len() {
        out[i + j] = catalog_integrations::INTEGRATION_READONLY_TOOLS[j];
        j += 1;
    }
    out
}

static READONLY_TOOL_CATALOG_BUF: [ToolDefinition; TOTAL_READONLY_TOOLS] =
    build_readonly_tool_catalog();

/// Canonical 73 allowlisted read-only SOC tools (35 core + 38 Top-25 integration tools)
/// mirrored by `READONLY_TOOL_GROUPS` in `ui/src/views/admin/AiPolicyPanel.tsx`.
pub static READONLY_TOOL_CATALOG: &[ToolDefinition] = &READONLY_TOOL_CATALOG_BUF;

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
    fn catalog_contains_73_unique_readonly_tools() {
        assert_eq!(READONLY_TOOL_CATALOG.len(), 73);
        let names: HashSet<&str> = READONLY_TOOL_CATALOG.iter().map(|t| t.name).collect();
        assert_eq!(names.len(), 73);

        // Existing core tools preserved
        assert!(is_known_readonly_tool("sigma_convert_rule"));
        assert!(is_known_readonly_tool("splunk_es_list_notables"));
        assert!(is_known_readonly_tool("osint_lookup_ioc"));

        // Representative new Top-25 tools present
        for expected in [
            "snow_search_incidents",
            "snow_lookup_contacts",
            "snow_lookup_products",
            "snow_list_catalog_items",
            "snow_search_cases_ritms",
            "xm_list_on_call",
            "slack_read_thread",
            "wazuh_search_vulns",
            "elastic_search_alerts",
            "opensearch_list_findings",
            "misp_search_attributes",
            "opencti_search_observables",
            "iris_search_cases",
            "jira_search_issues",
            "github_list_security_alerts",
            "okta_search_logs",
            "cloudflare_list_security_events",
            "tenable_list_vulns",
            "crowdstrike_search_alerts",
            "defender_list_incidents",
            "sentinel_query_kql",
            "cortex_list_incidents",
            "wiz_search_issues",
            "proofpoint_get_siem_events",
        ] {
            assert!(
                is_known_readonly_tool(expected),
                "expected read-only tool '{expected}'"
            );
        }
        assert!(!is_known_readonly_tool("unknown_tool"));
    }

    #[test]
    fn catalog_rejects_mutating_or_destructive_tool_verbs() {
        let forbidden_tokens = [
            "delete",
            "remove",
            "update",
            "create",
            "isolate",
            "unisolate",
            "contain",
            "suspend",
            "revoke",
            "block",
            "terminate",
            "resolve",
            "close",
            "post",
            "write",
            "drop",
            "quarantine",
            "restore",
        ];
        for tool in READONLY_TOOL_CATALOG {
            let tokens: Vec<&str> = tool.name.split('_').collect();
            for bad in forbidden_tokens {
                assert!(
                    !tokens.contains(&bad),
                    "Read-only tool '{}' contains forbidden mutating token '{bad}'",
                    tool.name
                );
            }
        }
    }
}
