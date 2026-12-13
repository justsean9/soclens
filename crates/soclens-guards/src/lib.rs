//! Pure-Rust fail-closed `ReadOnlyToolRegistry` and deterministic query guards
//! for Splunk SPL, Grafana Loki LogQL, and Prometheus/Mimir PromQL.
//!
//! This crate has zero Tauri, GUI, HTTP, or database dependencies so it can be
//! shared as a single source of truth between SOCLens desktop and standalone
//! `soclens-mcp` servers.

pub mod error;
pub mod grafana;
pub mod spl;
pub mod tools;

pub use error::GuardError;
pub use grafana::{
    is_forbidden_invisible_char, validate_instance_slug, validate_loki_window, validate_org_id,
    validate_prom_range_window, validate_readonly_logql, validate_readonly_promql,
    validate_unix_secs, DEFAULT_LOKI_LIMIT, MAX_LOGQL_LEN, MAX_LOKI_LIMIT, MAX_LOKI_RANGE_SECS,
    MAX_PROMQL_LEN, MAX_PROM_POINTS, MAX_PROM_RANGE_SECS, MAX_UNIX_SECS,
};
pub use spl::{
    validate_readonly_spl, validate_spl_time_bound, validate_splunk_app, MAX_SPL_QUERY_BYTES,
};
pub use tools::{
    core_builtin_tools, is_forbidden_mutating_method, is_known_readonly_tool, list_readonly_tools,
    tool_integration, tools_for_integration, ReadOnlyToolRegistry, ToolDefinition,
    FORBIDDEN_MUTATING_METHOD_NAMES, MAX_TOOL_ARGS_BYTES, READONLY_TOOL_CATALOG,
};
