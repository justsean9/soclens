//! Standalone read-only SOC MCP server library bindings.
//!
//! All tool discovery and execution is gated fail-closed through
//! `soclens_guards::ReadOnlyToolRegistry` and the deterministic SPL, LogQL,
//! and PromQL query guards.

pub use soclens_guards::{
    validate_instance_slug, validate_loki_window, validate_org_id, validate_prom_range_window,
    validate_readonly_logql, validate_readonly_promql, validate_readonly_spl,
    validate_spl_time_bound, validate_splunk_app, validate_unix_secs, GuardError,
    ReadOnlyToolRegistry, ToolDefinition,
};

/// Default read-only query tools exposed by the standalone `soclens-mcp` server.
pub const DEFAULT_MCP_TOOLS: &[&str] = &[
    "spl_readonly_guard",
    "splunk_search",
    "grafana_loki_query",
    "grafana_loki_labels",
    "grafana_promql_query",
    "grafana_promql_labels",
];

/// Build the default fail-closed `ReadOnlyToolRegistry` for `soclens-mcp`.
pub fn build_default_mcp_registry() -> Result<ReadOnlyToolRegistry, GuardError> {
    ReadOnlyToolRegistry::from_allowed(DEFAULT_MCP_TOOLS.iter().copied())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_mcp_registry_contains_only_allowlisted_readonly_tools() {
        let reg = build_default_mcp_registry().expect("default MCP registry");
        assert_eq!(reg.len(), DEFAULT_MCP_TOOLS.len());
        for name in DEFAULT_MCP_TOOLS {
            assert!(reg.authorize_tool(name).is_ok());
        }
        assert!(reg.authorize_tool("grafana_delete_dashboard").is_err());
        assert!(reg.authorize_tool("unknown_tool").is_err());
    }
}
