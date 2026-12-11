//! JSON Schemas (`inputSchema`) for the allowlisted read-only MCP tools.

use serde_json::{json, Value};
use soclens_guards::{
    DEFAULT_LOKI_LIMIT, MAX_LOGQL_LEN, MAX_LOKI_LIMIT, MAX_PROMQL_LEN, MAX_SPL_QUERY_BYTES,
};

/// Return the MCP `inputSchema` JSON Schema for a canonical read-only tool name.
pub fn tool_input_schema(tool_name: &str) -> Value {
    match tool_name {
        "spl_readonly_guard" => json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["query"],
            "properties": {
                "query": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_SPL_QUERY_BYTES,
                    "description": "Splunk SPL query to validate against SOCLens read-only guardrails."
                },
                "earliest_time": {
                    "type": "string",
                    "description": "Optional Splunk earliest_time bound (e.g. '-24h', '-7d@d')."
                },
                "latest_time": {
                    "type": "string",
                    "description": "Optional Splunk latest_time bound (e.g. 'now')."
                },
                "app": {
                    "type": "string",
                    "description": "Optional Splunk app namespace to validate."
                }
            }
        }),
        "splunk_search" => json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["query"],
            "properties": {
                "query": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_SPL_QUERY_BYTES,
                    "description": "Read-only Splunk SPL search query (validated fail-closed before execution)."
                },
                "earliest_time": {
                    "type": "string",
                    "default": "-24h",
                    "description": "Splunk earliest_time bound (max 365 days lookback; '0' / all-time is blocked)."
                },
                "latest_time": {
                    "type": "string",
                    "default": "now",
                    "description": "Splunk latest_time bound (default 'now')."
                },
                "max_count": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 1000,
                    "default": 100,
                    "description": "Maximum number of result rows to return (clamped to server safety cap)."
                },
                "app": {
                    "type": "string",
                    "description": "Optional Splunk app namespace (overrides configured default)."
                }
            }
        }),
        "grafana_loki_query" => json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["query"],
            "properties": {
                "query": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_LOGQL_LEN,
                    "description": "Read-only LogQL query with at least one concrete positive stream selector."
                },
                "start_secs": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional Unix timestamp (seconds) for query range start."
                },
                "end_secs": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional Unix timestamp (seconds) for query range end (defaults to now)."
                },
                "lookback_minutes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 10080,
                    "default": 60,
                    "description": "Lookback window in minutes when start_secs is omitted (max 7 days)."
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_LOKI_LIMIT,
                    "default": DEFAULT_LOKI_LIMIT,
                    "description": "Maximum number of log lines to return (capped at 500)."
                },
                "direction": {
                    "type": "string",
                    "enum": ["backward", "forward"],
                    "default": "backward",
                    "description": "Log scan direction ('backward' or 'forward')."
                }
            }
        }),
        "grafana_loki_labels" => json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "label_name": {
                    "type": "string",
                    "description": "Optional label name; when provided returns values for that label, otherwise lists all labels."
                },
                "start_secs": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional Unix timestamp (seconds) for range start."
                },
                "end_secs": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional Unix timestamp (seconds) for range end."
                }
            }
        }),
        "grafana_promql_query" => json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["query"],
            "properties": {
                "query": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_PROMQL_LEN,
                    "description": "Read-only PromQL expression (validated fail-closed before execution)."
                },
                "range_query": {
                    "type": "boolean",
                    "default": false,
                    "description": "When true runs /api/v1/query_range; otherwise runs instant /api/v1/query."
                },
                "start_secs": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional Unix timestamp (seconds) for range query start."
                },
                "end_secs": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional Unix timestamp (seconds) for evaluation time or range end."
                },
                "lookback_minutes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 43200,
                    "default": 60,
                    "description": "Lookback window in minutes when start_secs is omitted (max 30 days)."
                },
                "step_secs": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Step interval in seconds for range queries (enforced <= 1000 points)."
                }
            }
        }),
        "grafana_promql_labels" => json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "label_name": {
                    "type": "string",
                    "description": "Optional label name; when provided returns values for that label, otherwise lists all labels."
                },
                "start_secs": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional Unix timestamp (seconds) for range start."
                },
                "end_secs": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional Unix timestamp (seconds) for range end."
                }
            }
        }),
        _ => json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {}
        }),
    }
}
