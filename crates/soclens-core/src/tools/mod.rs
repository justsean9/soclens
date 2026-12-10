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

/// Canonical 83 allowlisted read-only SOC tools (35 core + 48 integration tools)
/// mirrored by `READONLY_TOOL_GROUPS` in `ui/src/lib/toolCatalog.ts`.
pub static READONLY_TOOL_CATALOG: &[ToolDefinition] = &READONLY_TOOL_CATALOG_BUF;

/// Mutating Grafana method names strictly forbidden from AI tool execution.
pub const FORBIDDEN_MUTATING_METHOD_NAMES: &[&str] = &[
    "grafana_create_alert_rule",
    "grafana_update_alert_rule",
    "grafana_delete_alert_rule",
    "grafana_create_silence",
    "grafana_delete_silence",
    "grafana_create_dashboard",
    "grafana_update_dashboard",
    "grafana_delete_dashboard",
    "grafana_create_datasource",
    "grafana_update_datasource",
    "grafana_delete_datasource",
    "grafana_create_annotation",
    "grafana_update_annotation",
    "grafana_delete_annotation",
    "grafana_create_api_key",
    "grafana_delete_api_key",
    "grafana_create_service_account",
    "grafana_create_service_account_token",
    "grafana_delete_service_account_token",
    "grafana_acknowledge_alert",
    "send_webhook_notification",
    "dispatch_webhook",
    "trigger_webhook",
    "test_webhook_target",
    "send_xmatters_notification",
    "trigger_xmatters_flow",
    "xmatters_create_incident",
    "xmatters_page_on_call",
    "xmatters_update_incident",
    "xmatters_terminate_event",
];

const GRAFANA_MUTATING_VERB_TOKENS: &[&str] = &[
    "create",
    "update",
    "delete",
    "remove",
    "post",
    "put",
    "patch",
    "write",
    "silence",
    "acknowledge",
    "revoke",
    "upsert",
    "modify",
    "mutate",
    "drop",
    "destroy",
    "set",
    "add",
    "import",
    "provision",
    "rotate",
    "pause",
    "unpause",
    "resolve",
    "close",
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

/// Returns true if `name` is an explicitly forbidden mutating method or any
/// `grafana_*` identifier carrying a mutating verb token.
pub fn is_forbidden_mutating_method(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    if FORBIDDEN_MUTATING_METHOD_NAMES
        .iter()
        .any(|forbidden| forbidden.eq_ignore_ascii_case(trimmed))
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("grafana_") || lower.starts_with("grafana-") {
        return lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .skip(1)
            .any(|tok| GRAFANA_MUTATING_VERB_TOKENS.contains(&tok));
    }
    if lower.starts_with("webhook_")
        || lower.starts_with("webhook-")
        || lower.starts_with("xmatters_")
        || lower.starts_with("xmatters-")
    {
        return lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .skip(1)
            .any(|tok| {
                GRAFANA_MUTATING_VERB_TOKENS.contains(&tok)
                    || matches!(
                        tok,
                        "send" | "dispatch" | "trigger" | "page" | "terminate" | "mitigate"
                    )
            });
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalog_contains_83_unique_readonly_tools() {
        assert_eq!(READONLY_TOOL_CATALOG.len(), 83);
        let names: HashSet<&str> = READONLY_TOOL_CATALOG.iter().map(|t| t.name).collect();
        assert_eq!(names.len(), 83);

        // Existing core tools preserved
        assert!(is_known_readonly_tool("sigma_convert_rule"));
        assert!(is_known_readonly_tool("splunk_es_list_notables"));
        assert!(is_known_readonly_tool("osint_lookup_ioc"));

        // Representative Top-25 + Grafana tools present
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
            "grafana_list_alerts",
            "grafana_get_alert_rule",
            "grafana_list_annotations",
            "grafana_list_datasources",
            "grafana_search_dashboards",
            "grafana_get_dashboard",
            "grafana_loki_query",
            "grafana_loki_labels",
            "grafana_promql_query",
            "grafana_promql_labels",
        ] {
            assert!(
                is_known_readonly_tool(expected),
                "expected read-only tool '{expected}'"
            );
        }
        assert!(!is_known_readonly_tool("unknown_tool"));
    }

    #[test]
    fn zero_overlap_between_readonly_catalog_and_forbidden_mutating_methods() {
        let readonly_names: HashSet<String> = READONLY_TOOL_CATALOG
            .iter()
            .map(|t| t.name.to_ascii_lowercase())
            .collect();

        for tool in READONLY_TOOL_CATALOG {
            assert!(
                !is_forbidden_mutating_method(tool.name),
                "Read-only tool '{}' must not be flagged as forbidden mutating method",
                tool.name
            );
        }

        for forbidden in FORBIDDEN_MUTATING_METHOD_NAMES {
            assert!(
                !readonly_names.contains(&forbidden.to_ascii_lowercase()),
                "Forbidden mutating method '{forbidden}' must never appear in READONLY_TOOL_CATALOG"
            );
            assert!(
                !is_known_readonly_tool(forbidden),
                "Forbidden mutating method '{forbidden}' must not pass is_known_readonly_tool"
            );
            assert!(
                is_forbidden_mutating_method(forbidden),
                "Forbidden mutating method '{forbidden}' must be blocked"
            );
            assert!(
                is_forbidden_mutating_method(&forbidden.to_ascii_uppercase()),
                "Case-insensitive check must block '{}'",
                forbidden.to_ascii_uppercase()
            );
        }

        for adhoc_mutating in [
            "grafana_post_annotation",
            "grafana_put_dashboard",
            "grafana_patch_folder",
            "grafana_write_alert",
            "grafana_remove_user",
            "grafana_revoke_token",
            "grafana_silence_alert",
            "GRAFANA_ACKNOWLEDGE_INCIDENT",
        ] {
            assert!(
                is_forbidden_mutating_method(adhoc_mutating),
                "Ad-hoc Grafana mutating method '{adhoc_mutating}' must be blocked"
            );
        }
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
