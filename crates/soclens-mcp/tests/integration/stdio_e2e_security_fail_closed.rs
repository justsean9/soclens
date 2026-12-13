use super::common;

use common::{parse_tool_payload, run_cli_oneshot, McpClientHarness};
use serde_json::json;
use std::io::Write;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn e2e_blocked_spl_logql_promql_and_forbidden_tools_make_zero_http_requests() {
    let splunk_mock = MockServer::start().await;
    let loki_mock = MockServer::start().await;
    let prom_mock = MockServer::start().await;

    for mock in [&splunk_mock, &loki_mock, &prom_mock] {
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(mock)
            .await;
    }

    let splunk_url = splunk_mock.uri();
    let loki_url = loki_mock.uri();
    let prom_url = prom_mock.uri();
    let mut client = McpClientHarness::spawn(
        &[],
        &[
            ("SOCLENS_SPLUNK_URL", &splunk_url),
            ("SOCLENS_SPLUNK_TOKEN", "mock-splunk-token-01"),
            ("SOCLENS_LOKI_URL", &loki_url),
            ("SOCLENS_LOKI_TOKEN", "mock-loki-token-02"),
            ("SOCLENS_PROMETHEUS_URL", &prom_url),
            ("SOCLENS_PROMETHEUS_API_KEY", "mock-prom-apikey-03"),
        ],
    )
    .await;
    let _ = client.initialize(1, "2024-11-05").await;

    // 1. Mutating and non-allowlisted tools fail closed at JSON-RPC level (-32602).
    for (idx, (tool, expected_code)) in [
        ("grafana_delete_dashboard", "forbidden_tool"),
        ("splunk_delete_index", "forbidden_tool"),
        ("snow_create_incident", "forbidden_tool"),
        ("unknown_tool", "unknown_tool"),
        ("SPLUNK_SEARCH", "unknown_tool"),
        ("../splunk_search", "unknown_tool"),
        ("local_search_soc_knowledge", "unknown_tool"),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = client.call_tool(10 + idx as i64, tool, json!({})).await;
        assert_eq!(resp["error"]["code"], -32602, "tool={tool}");
        assert_eq!(resp["error"]["data"]["code"], expected_code, "tool={tool}");
    }

    // 2. Runtime additionalProperties=false rejects unexpected argument keys.
    let extra_prop = client
        .call_tool(
            25,
            "spl_readonly_guard",
            json!({"query": "index=main | head 1", "unexpected_param": true}),
        )
        .await;
    assert_eq!(extra_prop["error"]["code"], -32602);
    assert_eq!(extra_prop["error"]["data"]["code"], "invalid_arguments");

    // 3. Local spl_readonly_guard rejects mutating SPL cleanly.
    let guard_blocked = client
        .call_tool(
            26,
            "spl_readonly_guard",
            json!({"query": "index=main | delete"}),
        )
        .await;
    assert_eq!(guard_blocked["result"]["isError"], true);
    let guard_err = parse_tool_payload(&guard_blocked);
    assert_eq!(guard_err["error"]["code"], "query_blocked");

    // 4. Blocked SPL queries & unsafe time/app parameters never hit Splunk.
    let blocked_spl_cases = [
        json!({"query": "index=main | delete"}),
        json!({"query": "index=main | outputlookup exfil.csv"}),
        json!({"query": "index=main [| rest /services/authentication/users ]"}),
        json!({"query": "index=main ```harmless``` | sendemail to=soc@example.com"}),
        json!({"query": "index=security | head 5", "earliest_time": "0"}),
        json!({"query": "index=security | head 5", "app": "../admin"}),
    ];
    for (idx, args) in blocked_spl_cases.iter().enumerate() {
        let resp = client
            .call_tool(30 + idx as i64, "splunk_search", args.clone())
            .await;
        assert_eq!(resp["result"]["isError"], true, "args={args}");
        let err = parse_tool_payload(&resp);
        assert_eq!(err["error"]["code"], "query_blocked", "args={args}");
    }

    // 5. Blocked LogQL queries, excessive windows, invalid bounds, and traversal never hit Loki.
    let blocked_loki_cases = [
        (
            "grafana_loki_query",
            json!({"query": r#"{app=~".*"}"#}),
            "query_blocked",
        ),
        (
            "grafana_loki_query",
            json!({"query": "{}"}),
            "query_blocked",
        ),
        (
            "grafana_loki_query",
            json!({"query": r#"{job="auth"} |~ "a{100000}""#}),
            "query_blocked",
        ),
        (
            "grafana_loki_query",
            json!({"query": r#"{app="auth"}"#, "direction": "sideways"}),
            "query_blocked",
        ),
        (
            "grafana_loki_query",
            json!({
                "query": r#"{app="auth"}"#,
                "start_secs": 1_700_000_000,
                "end_secs": 1_702_000_000
            }),
            "query_blocked",
        ),
        (
            "grafana_loki_labels",
            json!({"label_name": "../admin"}),
            "invalid_params",
        ),
        (
            "grafana_loki_labels",
            json!({"start_secs": 0}),
            "query_blocked",
        ),
        (
            "grafana_loki_labels",
            json!({"start_secs": 1}),
            "query_blocked",
        ),
    ];
    for (idx, (tool, args, expected_code)) in blocked_loki_cases.iter().enumerate() {
        let resp = client.call_tool(50 + idx as i64, tool, args.clone()).await;
        assert_eq!(resp["result"]["isError"], true, "tool={tool} args={args}");
        let err = parse_tool_payload(&resp);
        assert_eq!(
            err["error"]["code"], *expected_code,
            "tool={tool} args={args}"
        );
    }

    // 6. Blocked PromQL queries, high-resolution windows, invalid bounds, and traversal never hit Prometheus.
    let blocked_prom_cases = [
        (
            "grafana_promql_query",
            json!({"query": r#"count({__name__=~".+"})"#}),
            "query_blocked",
        ),
        (
            "grafana_promql_query",
            json!({"query": r#"{job=~".*"}"#}),
            "query_blocked",
        ),
        (
            "grafana_promql_query",
            json!({
                "query": r#"up{job="api"}"#,
                "range_query": true,
                "start_secs": 1_700_000_000,
                "end_secs": 1_700_100_000,
                "step_secs": 1
            }),
            "query_blocked",
        ),
        (
            "grafana_promql_labels",
            json!({"label_name": "../secret"}),
            "invalid_params",
        ),
        (
            "grafana_promql_labels",
            json!({"end_secs": 0}),
            "query_blocked",
        ),
        (
            "grafana_promql_labels",
            json!({"start_secs": 1}),
            "query_blocked",
        ),
    ];
    for (idx, (tool, args, expected_code)) in blocked_prom_cases.iter().enumerate() {
        let resp = client.call_tool(70 + idx as i64, tool, args.clone()).await;
        assert_eq!(resp["result"]["isError"], true, "tool={tool} args={args}");
        let err = parse_tool_payload(&resp);
        assert_eq!(
            err["error"]["code"], *expected_code,
            "tool={tool} args={args}"
        );
    }

    assert!(splunk_mock.received_requests().await.unwrap().is_empty());
    assert!(loki_mock.received_requests().await.unwrap().is_empty());
    assert!(prom_mock.received_requests().await.unwrap().is_empty());

    let (status, _) = client.shutdown().await;
    assert!(status.success());
}

#[tokio::test]
async fn e2e_unconfigured_backends_partial_auth_invalid_tls_and_remote_http_fail_closed() {
    // 1. Unconfigured server: all 5 remote tools fail closed; local guard succeeds.
    let mut empty_client = McpClientHarness::spawn(&[], &[]).await;
    let _ = empty_client.initialize(1, "2024-11-05").await;

    for (idx, (tool, args)) in [
        ("splunk_search", json!({"query": "index=main | head 1"})),
        ("grafana_loki_query", json!({"query": r#"{app="auth"}"#})),
        ("grafana_loki_labels", json!({})),
        ("grafana_promql_query", json!({"query": r#"up{job="api"}"#})),
        ("grafana_promql_labels", json!({})),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = empty_client.call_tool(10 + idx as i64, tool, args).await;
        assert_eq!(resp["result"]["isError"], true, "tool={tool}");
        let err = parse_tool_payload(&resp);
        assert_eq!(
            err["error"]["code"], "datasource_not_configured",
            "tool={tool}"
        );
    }

    let local_guard = empty_client
        .call_tool(
            20,
            "spl_readonly_guard",
            json!({"query": "index=main | head 1"}),
        )
        .await;
    assert_eq!(local_guard["result"]["isError"], false);
    let (empty_status, _) = empty_client.shutdown().await;
    assert!(empty_status.success());

    // 2. Splunk URL without auth credentials fails closed before making HTTP calls.
    let no_auth_mock = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&no_auth_mock)
        .await;
    let no_auth_url = no_auth_mock.uri();
    let mut partial_client =
        McpClientHarness::spawn(&[], &[("SOCLENS_SPLUNK_URL", &no_auth_url)]).await;
    let _ = partial_client.initialize(1, "2024-11-05").await;
    let partial_resp = partial_client
        .call_tool(2, "splunk_search", json!({"query": "index=main | head 1"}))
        .await;
    assert_eq!(partial_resp["result"]["isError"], true);
    let partial_err = parse_tool_payload(&partial_resp);
    assert_eq!(partial_err["error"]["code"], "datasource_not_configured");
    assert!(no_auth_mock.received_requests().await.unwrap().is_empty());
    let (partial_status, _) = partial_client.shutdown().await;
    assert!(partial_status.success());

    // 3. Disabling TLS verification fails closed at startup with non-zero exit code.
    for env_pair in [
        ("SOCLENS_MCP_VERIFY_SSL", "false"),
        ("SPLUNK_VERIFY_SSL", "false"),
    ] {
        let out = run_cli_oneshot(
            &[],
            &[
                ("SOCLENS_SPLUNK_URL", "https://splunk.example.com:8089"),
                ("SOCLENS_SPLUNK_TOKEN", "mock-splunk-token-01"),
                env_pair,
            ],
        );
        assert!(
            !out.status.success(),
            "expected startup failure for {env_pair:?}"
        );
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("verify_ssl"));
    }

    // 4. Unknown fields in JSON config fail closed at startup.
    let mut bad_cfg = tempfile::NamedTempFile::new().expect("temp config");
    writeln!(
        bad_cfg,
        r#"{{"splunk":{{"url":"https://splunk.example.com:8089","verifySsl":false}}}}"#
    )
    .unwrap();
    let bad_cfg_out = run_cli_oneshot(&["--config", bad_cfg.path().to_str().unwrap()], &[]);
    assert!(!bad_cfg_out.status.success());
    assert!(String::from_utf8_lossy(&bad_cfg_out.stderr).contains("unknown field"));

    // 5. Remote plaintext http:// and base URLs with query strings fail closed as configuration_error.
    for bad_url in [
        "http://splunk.example.com:8089",
        "https://splunk.example.com:8089?leaked=query",
    ] {
        let mut bad_url_client = McpClientHarness::spawn(
            &[],
            &[
                ("SOCLENS_SPLUNK_URL", bad_url),
                ("SOCLENS_SPLUNK_TOKEN", "mock-splunk-token-01"),
            ],
        )
        .await;
        let _ = bad_url_client.initialize(1, "2024-11-05").await;
        let resp = bad_url_client
            .call_tool(2, "splunk_search", json!({"query": "index=main | head 1"}))
            .await;
        assert_eq!(resp["result"]["isError"], true, "url={bad_url}");
        let err = parse_tool_payload(&resp);
        assert_eq!(err["error"]["code"], "configuration_error", "url={bad_url}");
        let (st, _) = bad_url_client.shutdown().await;
        assert!(st.success());
    }
}
