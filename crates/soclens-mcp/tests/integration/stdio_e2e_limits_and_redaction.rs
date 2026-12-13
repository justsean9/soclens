use super::common;

use common::{parse_tool_payload, McpClientHarness};
use serde_json::{json, Value};
use std::io::Write;
use std::time::Duration;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn e2e_timeout_response_byte_cap_output_truncation_and_redirect_blocking() {
    // 1. Timeout fails closed cleanly.
    let slow_loki = MockServer::start().await;
    Mock::given(any())
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(3))
                .set_body_json(
                    json!({"status": "success", "data": {"resultType": "streams", "result": []}}),
                ),
        )
        .mount(&slow_loki)
        .await;

    // 2. Oversized upstream payload exceeds SOCLENS_MCP_MAX_RESPONSE_BYTES=1024.
    let big_prom = MockServer::start().await;
    let oversized_metric = "m".repeat(4096);
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{"metric": {"job": "api", "blob": oversized_metric}, "value": [1_700_000_000, "1"]}]
            }
        })))
        .mount(&big_prom)
        .await;

    // 3. Splunk payload <= 1024 bytes upstream containing quotes/backslashes that expands
    //    when serialized inside JSON preview -> must still stay <= 1024 bytes on stdout!
    let trunc_splunk = MockServer::start().await;
    let escape_heavy = r#"\"C:\\win\\sys\\"#.repeat(40); // ~944 JSON bytes on HTTP wire (<= 1024)
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{"path": escape_heavy}]
        })))
        .mount(&trunc_splunk)
        .await;

    let loki_url = slow_loki.uri();
    let prom_url = big_prom.uri();
    let splunk_url = trunc_splunk.uri();
    let mut client = McpClientHarness::spawn(
        &[],
        &[
            ("SOCLENS_MCP_TIMEOUT_SECS", "1"),
            ("SOCLENS_MCP_MAX_RESPONSE_BYTES", "1024"),
            ("SOCLENS_LOKI_URL", &loki_url),
            ("SOCLENS_PROMETHEUS_URL", &prom_url),
            ("SOCLENS_SPLUNK_URL", &splunk_url),
            ("SOCLENS_SPLUNK_TOKEN", "mock-splunk-token-01"),
        ],
    )
    .await;
    let _ = client.initialize(1, "2024-11-05").await;

    let timeout_resp = client
        .call_tool(2, "grafana_loki_query", json!({"query": r#"{app="auth"}"#}))
        .await;
    assert_eq!(timeout_resp["result"]["isError"], true);
    let timeout_err = parse_tool_payload(&timeout_resp);
    assert_eq!(timeout_err["error"]["code"], "http_error");

    let byte_cap_resp = client
        .call_tool(
            3,
            "grafana_promql_query",
            json!({"query": r#"up{job="api"}"#}),
        )
        .await;
    assert_eq!(byte_cap_resp["result"]["isError"], true);
    let byte_cap_err = parse_tool_payload(&byte_cap_resp);
    assert_eq!(byte_cap_err["error"]["code"], "http_error");
    assert!(
        byte_cap_err["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("exceeded maximum allowed size"),
        "unexpected byte cap message: {byte_cap_err}"
    );

    let trunc_resp = client
        .call_tool(
            4,
            "splunk_search",
            json!({"query": "index=security | head 1"}),
        )
        .await;
    assert_eq!(trunc_resp["result"]["isError"], false);
    let trunc_text = trunc_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("truncated text");
    assert!(
        trunc_text.len() <= 1024,
        "truncated MCP output exceeded 1024 bytes: actual len={}",
        trunc_text.len()
    );
    let trunc_payload = parse_tool_payload(&trunc_resp);
    assert_eq!(trunc_payload["truncated"], true);
    assert_eq!(trunc_payload["max_response_bytes"], 1024);
    assert!(trunc_payload["original_bytes"].as_u64().unwrap() > 1024);
    assert!(trunc_payload["preview"].is_string());

    let (status, _) = client.shutdown().await;
    assert!(status.success());

    // 4. Per-datasource JSON max_response_bytes (1024) respected when global limit is larger.
    let mut ds_cfg = tempfile::NamedTempFile::new().expect("temp ds config");
    writeln!(
        ds_cfg,
        "{}",
        json!({
            "max_response_bytes": 65_536,
            "splunk": {
                "url": trunc_splunk.uri(),
                "token": "mock-splunk-token-01",
                "max_response_bytes": 1024
            }
        })
    )
    .unwrap();
    let mut ds_client =
        McpClientHarness::spawn(&["--config", ds_cfg.path().to_str().unwrap()], &[]).await;
    let _ = ds_client.initialize(1, "2024-11-05").await;
    let ds_trunc = ds_client
        .call_tool(
            2,
            "splunk_search",
            json!({"query": "index=security | head 1"}),
        )
        .await;
    let ds_text = ds_trunc["result"]["content"][0]["text"].as_str().unwrap();
    assert!(ds_text.len() <= 1024, "ds_text len={}", ds_text.len());
    assert_eq!(parse_tool_payload(&ds_trunc)["truncated"], true);
    let (ds_st, _) = ds_client.shutdown().await;
    assert!(ds_st.success());

    // 5. Large upstream 500 error message is bounded to effective max_response_bytes (1024).
    let err_splunk = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(500).set_body_string("e ".repeat(2048)))
        .expect(1)
        .mount(&err_splunk)
        .await;
    let err_splunk_url = err_splunk.uri();
    let mut err_cap_client = McpClientHarness::spawn(
        &[],
        &[
            ("SOCLENS_MCP_MAX_RESPONSE_BYTES", "1024"),
            ("SOCLENS_SPLUNK_URL", &err_splunk_url),
            ("SOCLENS_SPLUNK_TOKEN", "mock-splunk-token-01"),
        ],
    )
    .await;
    let _ = err_cap_client.initialize(1, "2024-11-05").await;
    let err_cap_resp = err_cap_client
        .call_tool(
            2,
            "splunk_search",
            json!({"query": "index=security | head 1"}),
        )
        .await;
    assert_eq!(err_cap_resp["result"]["isError"], true);
    let err_cap_text = err_cap_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(
        err_cap_text.len() <= 1024,
        "error payload exceeded 1024 bytes: {}",
        err_cap_text.len()
    );
    assert_eq!(
        parse_tool_payload(&err_cap_resp)["error"]["code"],
        "upstream_error"
    );
    let (err_cap_st, _) = err_cap_client.shutdown().await;
    assert!(err_cap_st.success());

    // 6. HTTPS_PROXY respects NO_PROXY=127.0.0.1,localhost for loopback targets.
    let proxy_splunk = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{"host": "loopback-ok.example.com"}]
        })))
        .expect(1)
        .mount(&proxy_splunk)
        .await;
    let proxy_splunk_url = proxy_splunk.uri();
    let mut proxy_bypass_client = McpClientHarness::spawn(
        &[],
        &[
            ("HTTPS_PROXY", "https://192.0.2.1:8443"),
            ("SOCLENS_SPLUNK_URL", &proxy_splunk_url),
            ("SOCLENS_SPLUNK_TOKEN", "mock-splunk-token-01"),
        ],
    )
    .await;
    let _ = proxy_bypass_client.initialize(1, "2024-11-05").await;
    let bypass_resp = proxy_bypass_client
        .call_tool(
            2,
            "splunk_search",
            json!({"query": "index=security | head 1"}),
        )
        .await;
    assert_eq!(bypass_resp["result"]["isError"], false);
    assert_eq!(
        parse_tool_payload(&bypass_resp)["results"][0]["host"],
        "loopback-ok.example.com"
    );
    let (bypass_st, _) = proxy_bypass_client.shutdown().await;
    assert!(bypass_st.success());

    // Negative control: clearing NO_PROXY forces HTTPS_PROXY attempt (fails closed without reaching loopback).
    let no_bypass_mock = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&no_bypass_mock)
        .await;
    let no_bypass_url = no_bypass_mock.uri();
    let mut forced_proxy_client = McpClientHarness::spawn(
        &[],
        &[
            ("NO_PROXY", ""),
            ("no_proxy", ""),
            ("HTTPS_PROXY", "https://192.0.2.1:8443"),
            ("SOCLENS_MCP_TIMEOUT_SECS", "1"),
            ("SOCLENS_SPLUNK_URL", &no_bypass_url),
            ("SOCLENS_SPLUNK_TOKEN", "mock-splunk-token-01"),
        ],
    )
    .await;
    let _ = forced_proxy_client.initialize(1, "2024-11-05").await;
    let forced_resp = forced_proxy_client
        .call_tool(
            2,
            "splunk_search",
            json!({"query": "index=security | head 1"}),
        )
        .await;
    assert_eq!(forced_resp["result"]["isError"], true);
    assert_eq!(
        parse_tool_payload(&forced_resp)["error"]["code"],
        "http_error"
    );
    assert!(no_bypass_mock.received_requests().await.unwrap().is_empty());
    let (forced_st, _) = forced_proxy_client.shutdown().await;
    assert!(forced_st.success());

    // 7. HTTP 3xx redirect must not be followed (redirect target receives 0 requests).
    let redirect_target = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&redirect_target)
        .await;

    let redirect_origin = MockServer::start().await;
    let target_loc = format!("{}/steal", redirect_target.uri());
    Mock::given(any())
        .respond_with(ResponseTemplate::new(302).insert_header("Location", target_loc))
        .expect(1)
        .mount(&redirect_origin)
        .await;

    let origin_url = redirect_origin.uri();
    let mut redir_client = McpClientHarness::spawn(
        &[],
        &[
            ("SOCLENS_SPLUNK_URL", &origin_url),
            ("SOCLENS_SPLUNK_TOKEN", "mock-splunk-token-01"),
        ],
    )
    .await;
    let _ = redir_client.initialize(1, "2024-11-05").await;
    let redir_resp = redir_client
        .call_tool(
            2,
            "splunk_search",
            json!({"query": "index=security | head 1"}),
        )
        .await;
    assert_eq!(redir_resp["result"]["isError"], true);
    let redir_err = parse_tool_payload(&redir_resp);
    assert_eq!(redir_err["error"]["code"], "http_error");
    assert!(redir_err["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("Blocked HTTP redirect (302)"));
    assert!(redirect_target
        .received_requests()
        .await
        .unwrap()
        .is_empty());

    let (redir_status, _) = redir_client.shutdown().await;
    assert!(redir_status.success());
}

#[tokio::test]
async fn e2e_secret_redaction_basic_auth_stderr_and_malformed_jsonrpc_frames() {
    // Non-Bearer-keyword secrets verify SecretScrubber literal registration (not just regex patterns).
    let splunk_user = "svc_soclens";
    let splunk_pass = "mock-basic-pass-4455";
    // base64("svc_soclens:mock-basic-pass-4455") = "c3ZjX3NvY2xlbnM6bW9jay1iYXNpYy1wYXNzLTQ0NTU="
    let splunk_b64 = "c3ZjX3NvY2xlbnM6bW9jay1iYXNpYy1wYXNzLTQ0NTU=";
    let loki_secret = "mock-loki-canary-8899";

    let splunk_mock = MockServer::start().await;
    Mock::given(any())
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_string(format!("auth failed Basic {splunk_b64} pass={splunk_pass}")),
        )
        .expect(1)
        .mount(&splunk_mock)
        .await;

    let loki_mock = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success",
            "data": {
                "resultType": "streams",
                "result": [{
                    "stream": {"app": "auth"},
                    "values": [["1700000001000000000", format!("session_note={loki_secret} status=ok")]]
                }]
            }
        })))
        .expect(1)
        .mount(&loki_mock)
        .await;

    let splunk_url = splunk_mock.uri();
    let loki_url = loki_mock.uri();
    let mut client = McpClientHarness::spawn(
        &[],
        &[
            ("SOCLENS_SPLUNK_URL", &splunk_url),
            ("SOCLENS_SPLUNK_USERNAME", splunk_user),
            ("SOCLENS_SPLUNK_PASSWORD", splunk_pass),
            ("SOCLENS_LOKI_URL", &loki_url),
            ("SOCLENS_LOKI_TOKEN", loki_secret),
        ],
    )
    .await;
    let _ = client.initialize(1, "2024-11-05").await;

    // 1. Upstream HTTP error redacts Basic auth base64 + raw password.
    let spl_err_resp = client
        .call_tool(2, "splunk_search", json!({"query": "index=main | head 1"}))
        .await;
    assert_eq!(spl_err_resp["result"]["isError"], true);
    let spl_err_text = spl_err_resp.to_string();
    assert!(!spl_err_text.contains(splunk_pass));
    assert!(!spl_err_text.contains(splunk_b64));
    assert!(spl_err_text.contains("[REDACTED]"));

    // 2. Loki log line containing raw configured secret (non-Bearer) is scrubbed before stdout.
    let loki_resp = client
        .call_tool(3, "grafana_loki_query", json!({"query": r#"{app="auth"}"#}))
        .await;
    assert_eq!(loki_resp["result"]["isError"], false);
    let loki_text = loki_resp.to_string();
    assert!(!loki_text.contains(loki_secret));
    assert!(loki_text.contains("[REDACTED]"));

    // 3. Unknown method and denied tool carrying registered secrets must scrub BOTH stdout and stderr!
    let secret_tool = client
        .call_tool(48, &format!("evil/{loki_secret}"), json!({}))
        .await;
    assert_eq!(secret_tool["error"]["code"], -32602);
    let denied_tool_field = secret_tool["error"]["data"]["tool"].as_str().unwrap_or("");
    assert!(!denied_tool_field.contains(loki_secret));
    assert!(denied_tool_field.contains("[REDACTED]"));

    let secret_method = client
        .request(json!({
            "jsonrpc": "2.0",
            "id": 49,
            "method": format!("probe/{loki_secret}")
        }))
        .await;
    assert_eq!(secret_method["error"]["code"], -32601);
    let method_err_msg = secret_method["error"]["message"].as_str().unwrap_or("");
    assert!(!method_err_msg.contains(loki_secret));
    assert!(method_err_msg.contains("[REDACTED]"));

    // 4. Malformed JSON, wrong version, oversized frame -> clean errors + recovery.
    client.send_raw("{not-json").await;
    let parse_err = client.read_response().await;
    assert_eq!(parse_err["error"]["code"], -32700);

    let bad_ver = client
        .request(json!({"jsonrpc": "1.0", "id": 50, "method": "ping"}))
        .await;
    assert_eq!(bad_ver["id"], 50);
    assert_eq!(bad_ver["error"]["code"], -32600);

    let oversized_line = "x".repeat(1024 * 1024 + 64);
    client.send_raw(&oversized_line).await;
    let frame_err = client.read_response().await;
    assert_eq!(frame_err["error"]["code"], -32600);
    assert_eq!(frame_err["error"]["data"]["code"], "frame_too_large");

    let ping = client
        .request(json!({"jsonrpc": "2.0", "id": 52, "method": "ping"}))
        .await;
    assert_eq!(ping["id"], 52);
    assert_eq!(ping["result"], json!({}));

    let (status, stderr_text) = client.shutdown().await;
    assert!(status.success());
    assert!(!stderr_text.contains(splunk_pass));
    assert!(!stderr_text.contains(splunk_b64));
    assert!(!stderr_text.contains(loki_secret));

    let mut saw_redacted_method_audit = false;
    for line in stderr_text.lines().filter(|l| !l.trim().is_empty()) {
        let rec: Value =
            serde_json::from_str(line).expect("every stderr audit line must remain valid JSON");
        assert_eq!(rec["component"], "soclens-mcp");
        if rec["event"] == "method_not_found" {
            let logged_method = rec["details"]["method"].as_str().unwrap_or("");
            assert!(!logged_method.contains(loki_secret));
            assert!(logged_method.contains("[REDACTED]"));
            saw_redacted_method_audit = true;
        }
    }
    assert!(
        saw_redacted_method_audit,
        "expected method_not_found audit event proving stderr scrubbing"
    );
}
