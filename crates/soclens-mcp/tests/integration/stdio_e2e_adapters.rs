use super::common;

use common::{parse_tool_payload, McpClientHarness};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::Write;
use wiremock::matchers::{body_string_contains, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn e2e_splunk_oneshot_search_local_guard_and_config_override() {
    let splunk_mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/servicesNS/nobody/search/search/jobs/oneshot"))
        .and(header("Authorization", "Bearer mock-splunk-token-01"))
        .and(body_string_contains("output_mode=json"))
        .and(body_string_contains("count=2"))
        .and(body_string_contains("earliest_time=-4h"))
        .and(body_string_contains("latest_time=now"))
        .and(body_string_contains("search="))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [
                {"host": "srv-01.example.com", "count": "12"},
                {"host": "srv-02.example.com", "count": "9"},
                {"host": "srv-03.example.com", "count": "4"},
                {"host": "srv-04.example.com", "count": "1"}
            ]
        })))
        .expect(1)
        .mount(&splunk_mock)
        .await;

    let splunk_url = splunk_mock.uri();
    let mut client = McpClientHarness::spawn(
        &[],
        &[
            ("SOCLENS_SPLUNK_URL", &splunk_url),
            ("SOCLENS_SPLUNK_TOKEN", "mock-splunk-token-01"),
            ("SOCLENS_SPLUNK_APP", "search"),
            ("SOCLENS_MCP_MAX_ROWS", "2"),
        ],
    )
    .await;
    let _ = client.initialize(1, "2024-11-05").await;

    // Local spl_readonly_guard must never contact Splunk.
    let guard_resp = client
        .call_tool(
            2,
            "spl_readonly_guard",
            json!({
                "query": "index=security | stats count by host",
                "earliest_time": "-4h"
            }),
        )
        .await;
    assert_eq!(guard_resp["result"]["isError"], false);
    let guard_payload = parse_tool_payload(&guard_resp);
    assert_eq!(guard_payload["allowed"], true);
    assert_eq!(guard_payload["earliest_time"], "-4h");
    assert!(
        splunk_mock.received_requests().await.unwrap().is_empty(),
        "spl_readonly_guard must make zero HTTP requests"
    );

    // splunk_search executes once and clamps max_count=10 down to SOCLENS_MCP_MAX_ROWS=2.
    let search_resp = client
        .call_tool(
            3,
            "splunk_search",
            json!({
                "query": "index=security | stats count by host",
                "earliest_time": "-4h",
                "max_count": 10
            }),
        )
        .await;
    assert_eq!(search_resp["result"]["isError"], false);
    let payload = parse_tool_payload(&search_resp);
    assert_eq!(payload["earliest_time"], "-4h");
    assert_eq!(payload["latest_time"], "now");
    assert_eq!(payload["row_count"], 2);
    assert_eq!(payload["total_rows"], 4);
    assert_eq!(payload["truncated"], true);
    assert_eq!(payload["results"].as_array().unwrap().len(), 2);
    assert_eq!(payload["results"][0]["host"], "srv-01.example.com");
    assert_eq!(payload["results"][1]["host"], "srv-02.example.com");

    let recorded = splunk_mock.received_requests().await.unwrap();
    assert_eq!(recorded.len(), 1);
    let form: BTreeMap<String, String> = url::form_urlencoded::parse(&recorded[0].body)
        .into_owned()
        .collect();
    assert_eq!(
        form.get("search").map(String::as_str),
        Some("search index=security | stats count by host")
    );
    assert_eq!(form.get("count").map(String::as_str), Some("2"));
    assert_eq!(form.get("output_mode").map(String::as_str), Some("json"));

    let (status, _) = client.shutdown().await;
    assert!(status.success());

    // Verify --config JSON file loading + global env precedence over per-datasource JSON fields.
    let override_mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/servicesNS/nobody/secops/search/jobs/oneshot"))
        .and(header("Authorization", "Bearer mock-splunk-override-tok"))
        .and(body_string_contains("count=2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [
                {"host": "srv-secops-1.example.com"},
                {"host": "srv-secops-2.example.com"},
                {"host": "srv-secops-3.example.com"}
            ]
        })))
        .expect(1)
        .mount(&override_mock)
        .await;

    let mut cfg_file = tempfile::NamedTempFile::new().expect("create temp config file");
    writeln!(
        cfg_file,
        "{}",
        json!({
            "max_rows": 50,
            "splunk": {
                "url": override_mock.uri(),
                "token": "mock-splunk-file-tok",
                "app": "search",
                "max_rows": 500
            }
        })
    )
    .unwrap();
    let cfg_path = cfg_file.path().to_str().unwrap().to_string();

    let mut cfg_client = McpClientHarness::spawn(
        &["--config", &cfg_path],
        &[
            ("SOCLENS_SPLUNK_APP", "secops"),
            ("SOCLENS_SPLUNK_TOKEN", "mock-splunk-override-tok"),
            ("SOCLENS_MCP_MAX_ROWS", "2"),
        ],
    )
    .await;
    let _ = cfg_client.initialize(10, "2024-11-05").await;
    let override_resp = cfg_client
        .call_tool(
            11,
            "splunk_search",
            json!({"query": "index=secops | head 50", "max_count": 50}),
        )
        .await;
    assert_eq!(override_resp["result"]["isError"], false);
    let override_payload = parse_tool_payload(&override_resp);
    assert_eq!(override_payload["row_count"], 2);
    assert_eq!(override_payload["total_rows"], 3);
    assert_eq!(override_payload["truncated"], true);
    assert_eq!(
        override_payload["results"][0]["host"],
        "srv-secops-1.example.com"
    );

    let (cfg_status, _) = cfg_client.shutdown().await;
    assert!(cfg_status.success());
}

#[tokio::test]
async fn e2e_loki_query_and_labels_with_tenant_and_auth() {
    let loki_mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/loki/api/v1/query_range"))
        .and(header("Authorization", "Bearer mock-loki-token-02"))
        .and(header("X-Scope-OrgID", "tenant-soc-a"))
        .and(query_param("query", r#"{app="auth"} |= "login""#))
        .and(query_param("start", "1700000000000000000"))
        .and(query_param("end", "1700003600000000000"))
        .and(query_param("limit", "2"))
        .and(query_param("direction", "forward"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success",
            "data": {
                "resultType": "streams",
                "result": [
                    {
                        "stream": {"app": "auth", "env": "prod"},
                        "values": [
                            ["1700000001000000000", "login accepted user=alice"],
                            ["1700000002000000000", "login denied user=bob"]
                        ]
                    },
                    {
                        "stream": {"app": "auth", "env": "staging"},
                        "values": [
                            ["1700000003000000000", "login retry user=alice"]
                        ]
                    }
                ]
            }
        })))
        .expect(1)
        .mount(&loki_mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/loki/api/v1/labels"))
        .and(header("Authorization", "Bearer mock-loki-token-02"))
        .and(header("X-Scope-OrgID", "tenant-soc-a"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success",
            "data": ["app", "host", "env"]
        })))
        .expect(1)
        .mount(&loki_mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/loki/api/v1/label/app/values"))
        .and(header("Authorization", "Bearer mock-loki-token-02"))
        .and(header("X-Scope-OrgID", "tenant-soc-a"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success",
            "data": ["auth", "gateway"]
        })))
        .expect(1)
        .mount(&loki_mock)
        .await;

    let loki_url = loki_mock.uri();
    let mut client = McpClientHarness::spawn(
        &[],
        &[
            ("SOCLENS_LOKI_URL", &loki_url),
            ("SOCLENS_LOKI_TOKEN", "mock-loki-token-02"),
            ("SOCLENS_LOKI_TENANT_ID", "tenant-soc-a"),
            ("SOCLENS_MCP_MAX_ROWS", "2"),
        ],
    )
    .await;
    let _ = client.initialize(1, "2024-11-05").await;

    let query_resp = client
        .call_tool(
            2,
            "grafana_loki_query",
            json!({
                "query": r#"{app="auth"} |= "login""#,
                "start_secs": 1_700_000_000,
                "end_secs": 1_700_003_600,
                "limit": 25,
                "direction": "forward"
            }),
        )
        .await;
    assert_eq!(query_resp["result"]["isError"], false);
    let q_payload = parse_tool_payload(&query_resp);
    assert_eq!(q_payload["result_type"], "streams");
    assert_eq!(q_payload["entry_count"], 2);
    assert_eq!(q_payload["total_entries"], 3);
    assert_eq!(q_payload["truncated"], true);
    assert_eq!(q_payload["entries"][0]["line"], "login accepted user=alice");
    assert_eq!(q_payload["entries"][1]["line"], "login denied user=bob");

    let labels_resp = client.call_tool(3, "grafana_loki_labels", json!({})).await;
    assert_eq!(labels_resp["result"]["isError"], false);
    let l_payload = parse_tool_payload(&labels_resp);
    assert!(l_payload["label_name"].is_null());
    assert_eq!(l_payload["count"], 2);
    assert_eq!(l_payload["values"], json!(["app", "host"]));

    let values_resp = client
        .call_tool(4, "grafana_loki_labels", json!({"label_name": "app"}))
        .await;
    assert_eq!(values_resp["result"]["isError"], false);
    let v_payload = parse_tool_payload(&values_resp);
    assert_eq!(v_payload["label_name"], "app");
    assert_eq!(v_payload["count"], 2);
    assert_eq!(v_payload["values"], json!(["auth", "gateway"]));

    let (status, _) = client.shutdown().await;
    assert!(status.success());
}

#[tokio::test]
async fn e2e_prometheus_instant_range_and_labels() {
    let prom_mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/query"))
        .and(header("X-API-Key", "mock-prom-apikey-03"))
        .and(query_param("query", r#"up{job="api"}"#))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [
                    {"metric": {"job": "api", "instance": "api-1"}, "value": [1_700_000_000, "1"]},
                    {"metric": {"job": "api", "instance": "api-2"}, "value": [1_700_000_000, "1"]},
                    {"metric": {"job": "api", "instance": "api-3"}, "value": [1_700_000_000, "0"]}
                ]
            }
        })))
        .expect(1)
        .mount(&prom_mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/v1/query_range"))
        .and(header("X-API-Key", "mock-prom-apikey-03"))
        .and(query_param(
            "query",
            r#"rate(http_requests_total{job="api"}[5m])"#,
        ))
        .and(query_param("start", "1700000000"))
        .and(query_param("end", "1700003600"))
        .and(query_param("step", "60"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success",
            "data": {
                "resultType": "matrix",
                "result": [
                    {
                        "metric": {"job": "api"},
                        "values": [[1_700_000_000, "1.5"], [1_700_000_060, "2.0"]]
                    }
                ]
            }
        })))
        .expect(1)
        .mount(&prom_mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/v1/labels"))
        .and(header("X-API-Key", "mock-prom-apikey-03"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success",
            "data": ["job", "instance"]
        })))
        .expect(1)
        .mount(&prom_mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/v1/label/job/values"))
        .and(header("X-API-Key", "mock-prom-apikey-03"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success",
            "data": ["api", "worker"]
        })))
        .expect(1)
        .mount(&prom_mock)
        .await;

    let prom_url = prom_mock.uri();
    let mut client = McpClientHarness::spawn(
        &[],
        &[
            ("SOCLENS_PROMETHEUS_URL", &prom_url),
            ("SOCLENS_PROMETHEUS_API_KEY", "mock-prom-apikey-03"),
            ("SOCLENS_MCP_MAX_ROWS", "2"),
        ],
    )
    .await;
    let _ = client.initialize(1, "2024-11-05").await;

    let instant_resp = client
        .call_tool(
            2,
            "grafana_promql_query",
            json!({"query": r#"up{job="api"}"#}),
        )
        .await;
    assert_eq!(instant_resp["result"]["isError"], false);
    let instant_payload = parse_tool_payload(&instant_resp);
    assert_eq!(instant_payload["range_query"], false);
    assert_eq!(instant_payload["result_type"], "vector");
    assert_eq!(instant_payload["series_count"], 2);
    assert_eq!(instant_payload["total_series"], 3);
    assert_eq!(instant_payload["truncated"], true);

    let range_resp = client
        .call_tool(
            3,
            "grafana_promql_query",
            json!({
                "query": r#"rate(http_requests_total{job="api"}[5m])"#,
                "range_query": true,
                "start_secs": 1_700_000_000,
                "end_secs": 1_700_003_600,
                "step_secs": 60
            }),
        )
        .await;
    assert_eq!(range_resp["result"]["isError"], false);
    let range_payload = parse_tool_payload(&range_resp);
    assert_eq!(range_payload["range_query"], true);
    assert_eq!(range_payload["result_type"], "matrix");
    assert_eq!(range_payload["series_count"], 1);
    assert_eq!(range_payload["total_series"], 1);
    assert_eq!(range_payload["truncated"], false);

    let labels_resp = client
        .call_tool(4, "grafana_promql_labels", json!({}))
        .await;
    assert_eq!(labels_resp["result"]["isError"], false);
    let labels_payload = parse_tool_payload(&labels_resp);
    assert_eq!(labels_payload["count"], 2);
    assert_eq!(labels_payload["values"], json!(["job", "instance"]));

    let values_resp = client
        .call_tool(5, "grafana_promql_labels", json!({"label_name": "job"}))
        .await;
    assert_eq!(values_resp["result"]["isError"], false);
    let values_payload = parse_tool_payload(&values_resp);
    assert_eq!(values_payload["label_name"], "job");
    assert_eq!(values_payload["count"], 2);
    assert_eq!(values_payload["values"], json!(["api", "worker"]));

    let (status, _) = client.shutdown().await;
    assert!(status.success());
}
