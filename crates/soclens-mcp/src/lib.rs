//! Standalone read-only SOC MCP server library.
//!
//! All tool discovery and execution is gated fail-closed through
//! `soclens_guards::ReadOnlyToolRegistry` and the deterministic SPL, LogQL,
//! and PromQL query guards.

pub mod adapters;
pub mod config;
pub mod error;
pub mod http;
pub mod protocol;
pub mod redact;
pub mod schemas;
pub mod stdio;

pub use config::{HttpDatasourceConfig, McpConfig, SafetyLimits, SplunkConfig};
pub use error::McpError;
pub use http::{HttpExecutor, HttpMethod, HttpRequest, HttpResponse, ReqwestExecutor};
pub use protocol::McpServer;
pub use redact::SecretScrubber;
pub use soclens_guards::{
    validate_instance_slug, validate_loki_window, validate_org_id, validate_prom_range_window,
    validate_readonly_logql, validate_readonly_promql, validate_readonly_spl,
    validate_spl_time_bound, validate_splunk_app, validate_unix_secs, GuardError,
    ReadOnlyToolRegistry, ToolDefinition,
};
pub use stdio::{serve_io, serve_stdio};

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
    use crate::http::BoxFuture;
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};
    use zeroize::Zeroizing;

    #[derive(Clone, Default)]
    struct MockExecutor {
        requests: Arc<Mutex<Vec<HttpRequest>>>,
        response_body: String,
        status: u16,
    }

    impl MockExecutor {
        fn ok(body: Value) -> Self {
            Self {
                requests: Arc::new(Mutex::new(Vec::new())),
                response_body: body.to_string(),
                status: 200,
            }
        }

        fn upstream_err(status: u16, detail: &str) -> Self {
            Self {
                requests: Arc::new(Mutex::new(Vec::new())),
                response_body: detail.to_string(),
                status,
            }
        }

        fn call_count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }

        fn last_request(&self) -> Option<HttpRequest> {
            self.requests.lock().unwrap().last().cloned()
        }
    }

    impl HttpExecutor for MockExecutor {
        fn execute<'a>(
            &'a self,
            req: HttpRequest,
            scrubber: &'a SecretScrubber,
        ) -> BoxFuture<'a, Result<HttpResponse, McpError>> {
            let reqs = self.requests.clone();
            let body = self.response_body.clone();
            let status = self.status;
            Box::pin(async move {
                reqs.lock().unwrap().push(req);
                if status >= 400 {
                    return Err(McpError::Upstream {
                        status,
                        detail: scrubber.scrub(&body),
                    });
                }
                Ok(HttpResponse { status, body })
            })
        }
    }

    fn configured_test_config() -> McpConfig {
        McpConfig {
            limits: SafetyLimits::default(),
            splunk: Some(SplunkConfig {
                base_url: "https://splunk.example.com:8089".into(),
                token: Some(Zeroizing::new("splunk-super-secret-token-777".into())),
                username: None,
                password: None,
                app: Some("search".into()),
                verify_ssl: true,
                ca_bundle: None,
                https_proxy: None,
                timeout_secs: 15,
                max_rows: 2,
                max_response_bytes: 65_536,
            }),
            loki: Some(HttpDatasourceConfig {
                base_url: "https://loki.example.com".into(),
                token: Some(Zeroizing::new("loki-bearer-secret-888".into())),
                api_key: None,
                username: None,
                password: None,
                tenant_id: Some("tenant-alpha".into()),
                verify_ssl: true,
                ca_bundle: None,
                https_proxy: None,
                timeout_secs: 15,
                max_rows: 2,
                max_response_bytes: 65_536,
            }),
            prometheus: Some(HttpDatasourceConfig {
                base_url: "https://prom.example.com".into(),
                token: None,
                api_key: Some(Zeroizing::new("prom-api-key-secret-999".into())),
                username: None,
                password: None,
                tenant_id: None,
                verify_ssl: true,
                ca_bundle: None,
                https_proxy: None,
                timeout_secs: 15,
                max_rows: 2,
                max_response_bytes: 65_536,
            }),
        }
    }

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

    #[tokio::test]
    async fn mcp_handshake_and_tools_list_return_strict_schemas() {
        let reg = build_default_mcp_registry().unwrap();
        let mut server = McpServer::with_executor(
            reg,
            McpConfig::default(),
            Arc::new(MockExecutor::ok(json!({}))),
        );

        let init = server
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "clientInfo": {"name": "test"}}
            }))
            .await
            .unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(init["result"]["serverInfo"]["name"], "soclens-mcp");

        // Notification must emit no response
        assert!(server
            .handle_message(json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }))
            .await
            .is_none());

        let list = server
            .handle_message(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
            .await
            .unwrap();
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), DEFAULT_MCP_TOOLS.len());
        for t in tools {
            assert_eq!(t["inputSchema"]["type"], "object");
            assert_eq!(t["inputSchema"]["additionalProperties"], false);
        }
    }

    #[tokio::test]
    async fn blocked_queries_and_unknown_tools_make_zero_http_requests() {
        let mock = Arc::new(MockExecutor::ok(json!({})));
        let mut server = McpServer::with_executor(
            build_default_mcp_registry().unwrap(),
            configured_test_config(),
            mock.clone(),
        );

        // Unknown / mutating tool -> JSON-RPC -32602
        let bad_tool = server
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "grafana_delete_dashboard", "arguments": {}}
            }))
            .await
            .unwrap();
        assert_eq!(bad_tool["error"]["code"], -32602);
        assert_eq!(bad_tool["error"]["data"]["code"], "forbidden_tool");

        // Blocked SPL -> isError: true, query_blocked
        let bad_spl = server
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "splunk_search",
                    "arguments": {"query": "index=main | delete"}
                }
            }))
            .await
            .unwrap();
        assert_eq!(bad_spl["result"]["isError"], true);
        let text = bad_spl["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("query_blocked"));

        // Blocked LogQL (wildcard selector)
        let bad_loki = server
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "grafana_loki_query",
                    "arguments": {"query": r#"{app=~".*"}"#}
                }
            }))
            .await
            .unwrap();
        assert_eq!(bad_loki["result"]["isError"], true);
        assert!(bad_loki["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("query_blocked"));

        // Blocked PromQL (wildcard __name__)
        let bad_prom = server
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "grafana_promql_query",
                    "arguments": {"query": r#"count({__name__=~".+"})"#}
                }
            }))
            .await
            .unwrap();
        assert_eq!(bad_prom["result"]["isError"], true);
        assert!(bad_prom["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("query_blocked"));

        assert_eq!(mock.call_count(), 0);
    }

    #[tokio::test]
    async fn splunk_loki_prom_adapters_execute_and_truncate_safely() {
        let mock_spl = Arc::new(MockExecutor::ok(json!({
            "results": [{"host": "h1"}, {"host": "h2"}, {"host": "h3"}]
        })));
        let mut server = McpServer::with_executor(
            build_default_mcp_registry().unwrap(),
            configured_test_config(),
            mock_spl.clone(),
        );
        let res = server
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "splunk_search",
                    "arguments": {"query": "index=security sourcetype=syslog | head 10"}
                }
            }))
            .await
            .unwrap();
        assert_eq!(res["result"]["isError"], false);
        let payload: Value =
            serde_json::from_str(res["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(payload["row_count"], 2);
        assert_eq!(payload["truncated"], true);
        let req = mock_spl.last_request().unwrap();
        assert_eq!(req.method, HttpMethod::Post);
        assert!(req
            .url
            .ends_with("/servicesNS/nobody/search/search/jobs/oneshot"));

        // Upstream error redacts configured secret
        let mock_err = Arc::new(MockExecutor::upstream_err(
            401,
            "invalid token splunk-super-secret-token-777",
        ));
        let mut err_server = McpServer::with_executor(
            build_default_mcp_registry().unwrap(),
            configured_test_config(),
            mock_err,
        );
        let err_res = err_server
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {
                    "name": "splunk_search",
                    "arguments": {"query": "index=security | head 1"}
                }
            }))
            .await
            .unwrap();
        assert_eq!(err_res["result"]["isError"], true);
        let err_text = err_res["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!err_text.contains("splunk-super-secret-token-777"));
        assert!(err_text.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn stdio_loop_handles_multiple_frames_cleanly() {
        let mut server = McpServer::with_executor(
            build_default_mcp_registry().unwrap(),
            McpConfig::default(),
            Arc::new(MockExecutor::ok(json!({}))),
        );
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"splunk_search\",\"arguments\":{\"query\":\"index=main | head 1\"}}}\n"
        );
        let mut out = Vec::new();
        serve_io(&mut server, input.as_bytes(), &mut out)
            .await
            .unwrap();
        let lines: Vec<&str> = std::str::from_utf8(&out).unwrap().lines().collect();
        assert_eq!(lines.len(), 3);
        let r3: Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(r3["result"]["isError"], true);
        assert!(r3["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("datasource_not_configured"));
    }

    #[tokio::test]
    async fn loki_prometheus_and_local_guard_adapters_work_and_enforce_headers() {
        // 1. Local spl_readonly_guard makes zero HTTP calls
        let mock_zero = Arc::new(MockExecutor::ok(json!({})));
        let mut guard_srv = McpServer::with_executor(
            build_default_mcp_registry().unwrap(),
            McpConfig::default(),
            mock_zero.clone(),
        );
        let guard_ok = guard_srv
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 30,
                "method": "tools/call",
                "params": {
                    "name": "spl_readonly_guard",
                    "arguments": {"query": "index=main | stats count by host", "earliest_time": "-1h"}
                }
            }))
            .await
            .unwrap();
        assert_eq!(guard_ok["result"]["isError"], false);
        assert_eq!(mock_zero.call_count(), 0);

        // 2. Loki query & labels
        let mock_loki = Arc::new(MockExecutor::ok(json!({
            "data": {
                "resultType": "streams",
                "result": [{
                    "stream": {"app": "auth"},
                    "values": [
                        ["1700000000000000000", "login ok"],
                        ["1700000001000000000", "login fail"],
                        ["1700000002000000000", "login retry"]
                    ]
                }]
            }
        })));
        let mut loki_srv = McpServer::with_executor(
            build_default_mcp_registry().unwrap(),
            configured_test_config(),
            mock_loki.clone(),
        );
        let loki_res = loki_srv
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 31,
                "method": "tools/call",
                "params": {
                    "name": "grafana_loki_query",
                    "arguments": {"query": r#"{app="auth"} |= "login""#, "limit": 10}
                }
            }))
            .await
            .unwrap();
        assert_eq!(loki_res["result"]["isError"], false);
        let loki_payload: Value =
            serde_json::from_str(loki_res["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(loki_payload["entry_count"], 2);
        assert_eq!(loki_payload["truncated"], true);
        let lreq = mock_loki.last_request().unwrap();
        assert_eq!(lreq.method, HttpMethod::Get);
        assert!(lreq.url.ends_with("/loki/api/v1/query_range"));
        assert!(lreq
            .headers
            .iter()
            .any(|(k, v)| k == "X-Scope-OrgID" && v == "tenant-alpha"));

        // 3. Prometheus instant & range queries
        let mock_prom = Arc::new(MockExecutor::ok(json!({
            "data": {
                "resultType": "vector",
                "result": [{"metric": {"job": "api"}, "value": [1700000000, "1"]}]
            }
        })));
        let mut prom_srv = McpServer::with_executor(
            build_default_mcp_registry().unwrap(),
            configured_test_config(),
            mock_prom.clone(),
        );
        let prom_res = prom_srv
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 32,
                "method": "tools/call",
                "params": {
                    "name": "grafana_promql_query",
                    "arguments": {"query": r#"up{job="api"}"#}
                }
            }))
            .await
            .unwrap();
        assert_eq!(prom_res["result"]["isError"], false);
        let preq = mock_prom.last_request().unwrap();
        assert_eq!(preq.method, HttpMethod::Get);
        assert!(preq.url.ends_with("/api/v1/query"));
        assert!(preq
            .headers
            .iter()
            .any(|(k, v)| k == "X-API-Key" && v == "prom-api-key-secret-999"));

        // 4. Malformed JSON line -> -32700 Parse error
        let parse_err = prom_srv.handle_raw_line("{not-json").await.unwrap();
        assert_eq!(parse_err["error"]["code"], -32700);
    }

    #[tokio::test]
    async fn bounded_output_respects_cap_with_heavy_json_escaping() {
        let mut cfg = configured_test_config();
        cfg.limits.max_response_bytes = 1024;
        if let Some(sp) = cfg.splunk.as_mut() {
            sp.max_response_bytes = 1024;
        }
        let escape_heavy = r#"\"C:\\win\\sys\\"#.repeat(55);
        let mock_spl = Arc::new(MockExecutor::ok(json!({
            "results": [{"path": escape_heavy}]
        })));
        let mut server =
            McpServer::with_executor(build_default_mcp_registry().unwrap(), cfg, mock_spl);
        let res = server
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 40,
                "method": "tools/call",
                "params": {
                    "name": "splunk_search",
                    "arguments": {"query": "index=security | head 1"}
                }
            }))
            .await
            .unwrap();
        assert_eq!(res["result"]["isError"], false);
        let text = res["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.len() <= 1024, "actual len={}", text.len());
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["truncated"], true);
    }
}
