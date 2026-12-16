use serde_json::json;
use soclens_connectors::adaptive_search::{run_adaptive_windowed_search, AdaptiveSearchConfig};
use soclens_connectors::http_client::{
    build_http_client_with_bypass_proxy, build_outbound_http_client, HttpClientOptions,
    OutboundHttpClientConfig,
};
use soclens_connectors::sentinelone::{S1DvOptions, S1RetryPolicy, SentinelOneConnector};
use soclens_connectors::splunk::SplunkConnector;
use soclens_connectors::transport::ReqwestTransport;
use soclens_connectors::ConnectorError;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

fn synthetic_token() -> String {
    ["sk-proj-", "adaptivetest987654321abcdef"].concat()
}

#[tokio::test]
async fn wiremock_splunk_timeout_auto_bisects_24h_to_6h_to_1h_and_caps_rows() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/servicesNS/nobody/search/search/jobs/oneshot"))
        .and(body_string_contains("earliest_time=-24h"))
        .respond_with(ResponseTemplate::new(504).set_body_string("Gateway Timeout"))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/servicesNS/nobody/search/search/jobs/oneshot"))
        .and(body_string_contains("earliest_time=-6h"))
        .respond_with(ResponseTemplate::new(408).set_body_string("Request Timeout"))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/servicesNS/nobody/search/search/jobs/oneshot"))
        .and(body_string_contains("earliest_time=-1h"))
        .and(body_string_contains("count=200"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{"_raw": "auth failure", "host": "srv-01"}]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let conn = SplunkConnector {
        base_url: server.uri(),
        token: synthetic_token(),
        app: Some("search".into()),
        verify_ssl: true,
        ..Default::default()
    };
    let cfg = AdaptiveSearchConfig {
        timeout_secs: 2,
        ..Default::default()
    };

    let outcome = conn
        .oneshot_search_adaptive("index=main error", "-24h", "now", 500, &cfg)
        .await
        .expect("adaptive search should succeed on 1h window");

    assert_eq!(outcome.effective_window_secs, 3600);
    assert!(outcome.bisected);
    assert!(outcome.truncated_to_cap);
    assert_eq!(outcome.attempts.len(), 3);
    assert_eq!(outcome.attempts[0].window_secs, 86_400);
    assert!(outcome.attempts[0].timed_out);
    assert_eq!(outcome.attempts[1].window_secs, 21_600);
    assert!(outcome.attempts[1].timed_out);
    assert_eq!(outcome.attempts[2].window_secs, 3_600);
    assert!(outcome.attempts[2].succeeded);
    assert_eq!(outcome.data.results.len(), 1);
}

#[tokio::test]
async fn wiremock_spl_guard_blocks_write_commands_before_bisection() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let conn = SplunkConnector {
        base_url: server.uri(),
        token: synthetic_token(),
        app: Some("search".into()),
        verify_ssl: true,
        ..Default::default()
    };
    let cfg = AdaptiveSearchConfig::default();

    for dangerous in [
        "index=main | delete",
        "index=main | outputlookup evil.csv",
        "index=main | collect index=summary",
    ] {
        let err = conn
            .oneshot_search_adaptive(dangerous, "-24h", "now", 100, &cfg)
            .await
            .expect_err("mutating SPL must be blocked");
        assert!(
            matches!(err, ConnectorError::GuardBlocked(_)),
            "expected GuardBlocked for '{dangerous}', got {err:?}"
        );
    }
}

#[tokio::test]
async fn adaptive_search_returns_partial_coverage_when_all_windows_time_out() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/servicesNS/nobody/search/search/jobs/oneshot"))
        .respond_with(ResponseTemplate::new(504).set_body_string("Splunk job timeout"))
        .mount(&server)
        .await;

    let conn = SplunkConnector {
        base_url: server.uri(),
        token: synthetic_token(),
        app: Some("search".into()),
        verify_ssl: true,
        ..Default::default()
    };
    let cfg = AdaptiveSearchConfig {
        timeout_secs: 2,
        max_retries: 2,
        window_ladder: vec![86_400, 21_600, 3_600],
        max_rows_cap: 200,
    };

    let outcome = conn
        .oneshot_search_adaptive("index=main", "-24h", "now", 50, &cfg)
        .await
        .expect("exhausted timeouts should return clean partial coverage outcome");

    assert_eq!(outcome.effective_window_secs, 3_600);
    assert!(outcome.bisected);
    assert!(!outcome.truncated_to_cap);
    assert_eq!(outcome.attempts.len(), 3);
    assert!(outcome.attempts.iter().all(|a| a.timed_out));
    assert!(outcome.data.results.is_empty());
}

#[tokio::test]
async fn adaptive_search_never_retries_guard_blocked_errors() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = calls.clone();
    let cfg = AdaptiveSearchConfig::default();

    let err = run_adaptive_windowed_search(86_400, 100, &cfg, |_win, _cap| {
        let c = calls_ref.clone();
        async move {
            c.fetch_add(1, Ordering::SeqCst);
            Err::<(), _>(ConnectorError::GuardBlocked("blocked".into()))
        }
    })
    .await
    .expect_err("guard errors must fail closed immediately");

    assert!(matches!(err, ConnectorError::GuardBlocked(_)));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

struct S1DvSequenceResponder {
    init_calls: Arc<AtomicUsize>,
}

impl Respond for S1DvSequenceResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let p = req.url.path();
        if p.ends_with("/dv/init-query") {
            let idx = self.init_calls.fetch_add(1, Ordering::SeqCst) + 1;
            return ResponseTemplate::new(200)
                .set_body_json(json!({ "data": { "queryId": format!("qid-{idx}") } }));
        }
        if p.ends_with("/dv/query-status") {
            let q = req.url.query().unwrap_or("");
            if q.contains("qid-1") {
                return ResponseTemplate::new(200).set_body_json(
                    json!({ "data": { "responseState": "TIMED_OUT", "progressStatus": 40 } }),
                );
            }
            if q.contains("qid-2") {
                return ResponseTemplate::new(408).set_body_string("Query timeout");
            }
            return ResponseTemplate::new(200).set_body_json(
                json!({ "data": { "responseState": "FINISHED", "progressStatus": 100 } }),
            );
        }
        if p.ends_with("/dv/events") {
            return ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"eventType": "PROCESSCREATION", "processName": "cmd.exe"}],
                "pagination": {"nextCursor": null}
            }));
        }
        ResponseTemplate::new(404)
    }
}

#[tokio::test]
async fn wiremock_sentinelone_dv_timeout_auto_bisects_24h_to_6h_to_1h() {
    let server = MockServer::start().await;
    let init_calls = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .respond_with(S1DvSequenceResponder {
            init_calls: init_calls.clone(),
        })
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(S1DvSequenceResponder {
            init_calls: init_calls.clone(),
        })
        .mount(&server)
        .await;

    let conn = SentinelOneConnector {
        base_url: server.uri(),
        api_token: synthetic_token(),
        verify_ssl: true,
    };
    let tx = ReqwestTransport {
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
        timeout_secs: 5,
        allow_loopback_http: true,
    };
    let opts = S1DvOptions {
        from_date: Some("2026-12-01T00:00:00Z".into()),
        to_date: Some("2026-12-02T00:00:00Z".into()),
        limit: 50,
        poll_interval_ms: 1,
        ..Default::default()
    };
    let cfg = AdaptiveSearchConfig::default();
    let policy = S1RetryPolicy {
        max_retries: 0,
        sleep_on_retry: false,
        ..Default::default()
    };

    let outcome = conn
        .run_deep_visibility_query_adaptive_with_transport(
            "EventType = \"Process Creation\"",
            &opts,
            &cfg,
            policy,
            &tx,
        )
        .await
        .expect("S1 DV adaptive search should succeed on 1h window");

    assert_eq!(outcome.effective_window_secs, 3_600);
    assert!(outcome.bisected);
    assert_eq!(outcome.attempts.len(), 3);
    assert_eq!(outcome.data.events.len(), 1);
    assert_eq!(outcome.data.status, "FINISHED");
}

#[tokio::test]
async fn bypass_proxy_enforces_no_proxy_without_disabling_tls_verification() {
    let default_cfg = OutboundHttpClientConfig::default();
    assert!(default_cfg.verify_ssl);
    assert!(!default_cfg.bypass_proxy);

    let opt_in_insecure_cfg = OutboundHttpClientConfig {
        verify_ssl: false,
        bypass_proxy: true,
        ..Default::default()
    };
    assert!(build_outbound_http_client(&opt_in_insecure_cfg).is_ok());

    let opt_in_insecure_opts = HttpClientOptions {
        verify_ssl: false,
        https_proxy: Some("https://proxy.example:8443"),
        ..Default::default()
    };
    assert!(build_http_client_with_bypass_proxy(&opt_in_insecure_opts, true).is_ok());

    let invalid_ca_opts = HttpClientOptions {
        verify_ssl: false,
        ca_bundle_path: Some("/nonexistent/ca-bundle.pem"),
        ..Default::default()
    };
    assert!(build_http_client_with_bypass_proxy(&invalid_ca_opts, true).is_err());

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/direct"))
        .respond_with(ResponseTemplate::new(200).set_body_string("direct-ok"))
        .mount(&server)
        .await;

    // Even with an unreachable proxy configured, bypass_proxy=true routes directly.
    let bypass_cfg = OutboundHttpClientConfig {
        verify_ssl: true,
        bypass_proxy: true,
        https_proxy: Some("https://proxy.example:8443".into()),
        timeout_secs: 5,
        connect_timeout_secs: 2,
        ca_bundle: None,
    };
    let client = build_outbound_http_client(&bypass_cfg).expect("client with bypass_proxy=true");
    let resp = client
        .get(format!("{}/direct", server.uri()))
        .send()
        .await
        .expect("bypass_proxy should reach loopback mock without touching proxy");
    assert_eq!(resp.status().as_u16(), 200);
}
