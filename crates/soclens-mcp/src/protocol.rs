//! Strict MCP JSON-RPC 2.0 protocol handler backed by `ReadOnlyToolRegistry`.

use crate::adapters::dispatch_tool;
use crate::config::McpConfig;
use crate::http::{HttpExecutor, ReqwestExecutor};
use crate::redact::{audit_stderr, SecretScrubber};
use crate::schemas::tool_input_schema;
use serde_json::{json, Map, Value};
use soclens_guards::{GuardError, ReadOnlyToolRegistry};
use std::sync::Arc;
use std::time::Instant;

pub const JSONRPC_VERSION: &str = "2.0";
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];
pub const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

pub const ERR_PARSE: i64 = -32700;
pub const ERR_INVALID_REQUEST: i64 = -32600;
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const ERR_INVALID_PARAMS: i64 = -32602;
pub const ERR_INTERNAL: i64 = -32603;

/// Standalone fail-closed MCP server state.
pub struct McpServer {
    registry: ReadOnlyToolRegistry,
    config: McpConfig,
    scrubber: SecretScrubber,
    executor: Arc<dyn HttpExecutor>,
    initialized: bool,
}

impl McpServer {
    /// Build an MCP server with the production `ReqwestExecutor`.
    pub fn new(registry: ReadOnlyToolRegistry, config: McpConfig) -> Self {
        Self::with_executor(registry, config, Arc::new(ReqwestExecutor))
    }

    /// Build an MCP server with a custom `HttpExecutor` (e.g. in-memory mock for unit tests).
    pub fn with_executor(
        registry: ReadOnlyToolRegistry,
        config: McpConfig,
        executor: Arc<dyn HttpExecutor>,
    ) -> Self {
        let scrubber = config.build_scrubber();
        Self {
            registry,
            config,
            scrubber,
            executor,
            initialized: false,
        }
    }

    pub fn registry(&self) -> &ReadOnlyToolRegistry {
        &self.registry
    }

    pub fn config(&self) -> &McpConfig {
        &self.config
    }

    pub fn scrubber(&self) -> &SecretScrubber {
        &self.scrubber
    }

    /// Process one raw JSON-RPC 2.0 frame string. Returns `Some(response)` for requests
    /// and `None` for notifications (which must not emit any stdout frame).
    pub async fn handle_raw_line(&mut self, raw: &str) -> Option<Value> {
        if raw.len() > self.config.limits.max_frame_bytes {
            audit_stderr(
                "frame_rejected",
                json!({"reason": "frame_too_large", "bytes": raw.len()}),
                &self.scrubber,
            );
            return Some(jsonrpc_error(
                Value::Null,
                ERR_INVALID_REQUEST,
                "JSON-RPC frame exceeds maximum allowed size.",
                Some(json!({"code": "frame_too_large"})),
            ));
        }
        let parsed: Value = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(err) => {
                let msg = self.scrubber.scrub(&format!("Parse error: {err}"));
                audit_stderr("parse_error", json!({"message": &msg}), &self.scrubber);
                return Some(jsonrpc_error(Value::Null, ERR_PARSE, &msg, None));
            }
        };
        self.handle_message(parsed).await
    }

    /// Handle a parsed JSON-RPC 2.0 message value.
    pub async fn handle_message(&mut self, msg: Value) -> Option<Value> {
        let Some(obj) = msg.as_object() else {
            return Some(jsonrpc_error(
                Value::Null,
                ERR_INVALID_REQUEST,
                "JSON-RPC message must be a JSON object.",
                None,
            ));
        };

        let id = obj.get("id").cloned();
        let is_notification = id.is_none();
        let response_id = id.unwrap_or(Value::Null);

        if obj.get("jsonrpc").and_then(Value::as_str) != Some(JSONRPC_VERSION) {
            return Some(jsonrpc_error(
                response_id,
                ERR_INVALID_REQUEST,
                "Invalid or missing jsonrpc version (expected '2.0').",
                None,
            ));
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return Some(jsonrpc_error(
                response_id,
                ERR_INVALID_REQUEST,
                "Missing string 'method' field.",
                None,
            ));
        };
        let params = obj.get("params");

        match method {
            "initialize" => {
                let resp = self.handle_initialize(response_id, params);
                if is_notification {
                    None
                } else {
                    Some(resp)
                }
            }
            "notifications/initialized" | "initialized" => {
                self.initialized = true;
                audit_stderr("mcp_initialized", json!({}), &self.scrubber);
                None
            }
            "notifications/cancelled" => {
                audit_stderr("mcp_cancelled", json!({}), &self.scrubber);
                None
            }
            "ping" => {
                if is_notification {
                    None
                } else {
                    Some(jsonrpc_ok(response_id, json!({})))
                }
            }
            "tools/list" => {
                if is_notification {
                    return None;
                }
                Some(self.handle_tools_list(response_id))
            }
            "tools/call" => {
                if is_notification {
                    return None;
                }
                Some(self.handle_tools_call(response_id, params).await)
            }
            other => {
                if is_notification {
                    audit_stderr(
                        "unknown_notification",
                        json!({"method": other}),
                        &self.scrubber,
                    );
                    return None;
                }
                audit_stderr("method_not_found", json!({"method": other}), &self.scrubber);
                Some(jsonrpc_error(
                    response_id,
                    ERR_METHOD_NOT_FOUND,
                    &format!("Method not found: {other}"),
                    None,
                ))
            }
        }
    }

    fn handle_initialize(&mut self, id: Value, params: Option<&Value>) -> Value {
        let requested_version = params
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str);
        let negotiated = match requested_version {
            Some(v) if SUPPORTED_PROTOCOL_VERSIONS.contains(&v) => v,
            _ => DEFAULT_PROTOCOL_VERSION,
        };
        let client_name = params
            .and_then(|p| p.pointer("/clientInfo/name"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        self.initialized = true;
        audit_stderr(
            "mcp_initialize",
            json!({
                "client": client_name,
                "protocol_version": negotiated,
                "tool_count": self.registry.len(),
            }),
            &self.scrubber,
        );
        jsonrpc_ok(
            id,
            json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": "soclens-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        )
    }

    fn handle_tools_list(&self, id: Value) -> Value {
        let tools: Vec<Value> = self
            .registry
            .list_tools()
            .into_iter()
            .map(|def| {
                json!({
                    "name": def.name,
                    "description": def.description,
                    "inputSchema": tool_input_schema(def.name),
                })
            })
            .collect();
        audit_stderr("tools_list", json!({"count": tools.len()}), &self.scrubber);
        jsonrpc_ok(id, json!({"tools": tools}))
    }

    async fn handle_tools_call(&self, id: Value, params: Option<&Value>) -> Value {
        let started = Instant::now();
        let Some(params_obj) = params.and_then(Value::as_object) else {
            return jsonrpc_error(
                id,
                ERR_INVALID_PARAMS,
                "tools/call params must be a JSON object.",
                Some(json!({"code": "invalid_params"})),
            );
        };
        let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
            return jsonrpc_error(
                id,
                ERR_INVALID_PARAMS,
                "tools/call params missing required string 'name'.",
                Some(json!({"code": "invalid_params"})),
            );
        };
        let args_val = params_obj
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| Value::Object(Map::new()));

        // 1. Fail-closed ReadOnlyToolRegistry gate BEFORE touching any adapter or backend.
        let def = match self.registry.validate_call(tool_name, &args_val) {
            Ok(d) => d,
            Err(err) => {
                let code = match &err {
                    GuardError::UnknownTool(_) => "unknown_tool",
                    GuardError::ForbiddenMutatingTool(_) => "forbidden_tool",
                    GuardError::InvalidArguments { .. } => "invalid_arguments",
                    GuardError::QueryBlocked(_) => "query_blocked",
                };
                let msg = self.scrubber.scrub(&err.to_string());
                audit_stderr(
                    "tools_call_denied",
                    json!({
                        "tool": tool_name,
                        "code": code,
                        "elapsed_ms": started.elapsed().as_millis() as u64,
                    }),
                    &self.scrubber,
                );
                return jsonrpc_error(
                    id,
                    ERR_INVALID_PARAMS,
                    &msg,
                    Some(json!({
                        "code": code,
                        "tool": tool_name,
                        "message": msg,
                    })),
                );
            }
        };

        let Some(args_map) = args_val.as_object() else {
            return jsonrpc_error(
                id,
                ERR_INTERNAL,
                "Validated tool arguments were not a JSON object.",
                None,
            );
        };

        // 2. Dispatch through adapter (runs deterministic SPL/LogQL/PromQL guards before HTTP).
        match dispatch_tool(
            def.name,
            args_map,
            &self.config,
            self.executor.as_ref(),
            &self.scrubber,
        )
        .await
        {
            Ok(result_json) => {
                let text = self.serialize_bounded_output(&result_json);
                audit_stderr(
                    "tools_call_ok",
                    json!({
                        "tool": def.name,
                        "output_bytes": text.len(),
                        "elapsed_ms": started.elapsed().as_millis() as u64,
                    }),
                    &self.scrubber,
                );
                jsonrpc_ok(
                    id,
                    json!({
                        "content": [{"type": "text", "text": text}],
                        "isError": false,
                    }),
                )
            }
            Err(err) => {
                let code = err.code();
                let msg = err.redacted_message(&self.scrubber);
                audit_stderr(
                    "tools_call_error",
                    json!({
                        "tool": def.name,
                        "code": code,
                        "elapsed_ms": started.elapsed().as_millis() as u64,
                    }),
                    &self.scrubber,
                );
                let payload = json!({
                    "error": {
                        "code": code,
                        "tool": def.name,
                        "message": msg,
                    }
                })
                .to_string();
                jsonrpc_ok(
                    id,
                    json!({
                        "content": [{"type": "text", "text": payload}],
                        "isError": true,
                    }),
                )
            }
        }
    }

    fn serialize_bounded_output(&self, value: &Value) -> String {
        let raw = self.scrubber.scrub(&value.to_string());
        let cap = self.config.limits.max_response_bytes;
        if raw.len() <= cap {
            return raw;
        }
        let mut cut = cap.saturating_sub(256).min(raw.len());
        while cut > 0 && !raw.is_char_boundary(cut) {
            cut -= 1;
        }
        let preview = &raw[..cut];
        json!({
            "truncated": true,
            "max_response_bytes": cap,
            "original_bytes": raw.len(),
            "preview": preview,
        })
        .to_string()
    }
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": JSONRPC_VERSION,
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut err = json!({
        "code": code,
        "message": message,
    });
    if let Some(d) = data {
        err["data"] = d;
    }
    json!({
        "jsonrpc": JSONRPC_VERSION,
        "id": id,
        "error": err,
    })
}
