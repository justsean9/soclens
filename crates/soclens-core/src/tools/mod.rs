//! Canonical read-only SOC tool catalog and fail-closed `ReadOnlyToolRegistry`,
//! re-exported from the standalone `soclens-guards` crate (single source of truth).

pub use soclens_guards::tools::{
    core_builtin_tools, is_forbidden_mutating_method, is_known_readonly_tool, list_readonly_tools,
    tool_integration, tools_for_integration, ReadOnlyToolRegistry, ToolDefinition,
    FORBIDDEN_MUTATING_METHOD_NAMES, MAX_TOOL_ARGS_BYTES, READONLY_TOOL_CATALOG,
};
