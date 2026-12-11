use super::*;
use crate::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use crate::transport::{HttpMethod, ReqwestTransport, TransportBody, TransportResponse};
use serde_json::json;

fn splunk_cfg() -> SplunkValidationConfig {
    SplunkValidationConfig {
        base_url: "https://splunk.example.com:8089".into(),
        token: "tok-test-secret".into(),
        username: None,
        password: None,
        verify_ssl: true,
        ca_bundle: None,
    }
}

fn loki_cfg() -> LokiValidationConfig {
    LokiValidationConfig {
        base_url: "http://127.0.0.1:3100".into(),
        bearer_token: None,
        username: None,
        password: None,
        org_id: None,
        verify_ssl: true,
        ca_bundle: None,
        allow_loopback_http: true,
    }
}

fn splunk_req(query: &str) -> SigmaLiveValidationRequest {
    SigmaLiveValidationRequest {
        target: SigmaLiveTarget::Splunk,
        query: query.into(),
        earliest: None,
        latest: None,
    }
}

fn loki_req(
    query: &str,
    earliest: Option<&str>,
    latest: Option<&str>,
) -> SigmaLiveValidationRequest {
    SigmaLiveValidationRequest {
        target: SigmaLiveTarget::Loki,
        query: query.into(),
        earliest: earliest.map(str::to_string),
        latest: latest.map(str::to_string),
    }
}

async fn run_sp(
    m: &MockJsonTransport,
    c: &SplunkValidationConfig,
    q: &str,
) -> SigmaLiveValidationResult {
    validate_splunk_live_with_transport(c, &splunk_req(q), m).await
}

async fn run_lk(
    m: &MockJsonTransport,
    c: &LokiValidationConfig,
    q: &str,
) -> SigmaLiveValidationResult {
    validate_loki_live_with_transport(c, &loki_req(q, None, None), m).await
}

fn post(m: &MockJsonTransport, path: &str, r: MockResponse) {
    m.enqueue(RequestMatcher::new(HttpMethod::Post, path), r);
}

fn get(m: &MockJsonTransport, path: &str, r: MockResponse) {
    m.enqueue(RequestMatcher::new(HttpMethod::Get, path), r);
}

fn sp_ok(m: &MockJsonTransport, path: &str, body: Value) {
    post(m, path, MockResponse::json(200, body));
}

fn sp_resp(m: &MockJsonTransport, path: &str, code: u16, body: impl Into<String>) {
    post(
        m,
        path,
        MockResponse::Response(TransportResponse::new(code, body.into())),
    );
}

fn lk_ok(m: &MockJsonTransport, body: Value) {
    get(m, "/loki/api/v1/query_range", MockResponse::json(200, body));
}

fn lk_resp(m: &MockJsonTransport, code: u16, body: impl Into<String>) {
    let r = TransportResponse::new(code, body.into());
    get(m, "/loki/api/v1/query_range", MockResponse::Response(r));
}

const SP_P: &str = "/services/search/parser";
const SP_O: &str = "/services/search/jobs/oneshot";

fn has_err(r: &SigmaLiveValidationResult, needle: &str) -> bool {
    r.error.as_deref().unwrap_or("").contains(needle)
}

async fn sp_h(c: &SplunkValidationConfig, m: &MockJsonTransport) -> SigmaValidationTargetStatus {
    check_splunk_health_with_transport(c, m).await
}

async fn lk_h(c: &LokiValidationConfig, m: &MockJsonTransport) -> SigmaValidationTargetStatus {
    check_loki_health_with_transport(c, m).await
}

#[test]
fn configs_default_secure_and_redact_debug_output() {
    let sp = SplunkValidationConfig::default();
    assert!(sp.verify_ssl);
    let lk = LokiValidationConfig::default();
    assert!(lk.verify_ssl);
    assert!(!lk.allow_loopback_http);

    let sp_secret = SplunkValidationConfig {
        base_url: "https://admin:demo-pass@splunk.example.com:8089".into(),
        token: "mock-tok-0001".into(),
        username: Some("socadmin".into()),
        password: Some("mock-pass-0001".into()),
        verify_ssl: true,
        ca_bundle: None,
    };
    let sp_dbg = format!("{sp_secret:?}");
    assert!(sp_dbg.contains("[REDACTED]"));
    assert!(!sp_dbg.contains("mock-tok-0001"));
    assert!(!sp_dbg.contains("mock-pass-0001"));
    assert!(!sp_dbg.contains("demo-pass"));

    let lk_secret = LokiValidationConfig {
        base_url: "https://svc:demo-pass@loki.example.com".into(),
        bearer_token: Some("mock-lk-tok-0001".into()),
        username: Some("lokiadm".into()),
        password: Some("mock-lk-pass-0001".into()),
        org_id: Some("42".into()),
        verify_ssl: true,
        ca_bundle: None,
        allow_loopback_http: false,
    };
    let lk_dbg = format!("{lk_secret:?}");
    assert!(lk_dbg.contains("[REDACTED]"));
    assert!(!lk_dbg.contains("mock-lk-tok-0001"));
    assert!(!lk_dbg.contains("mock-lk-pass-0001"));
    assert!(!lk_dbg.contains("demo-pass"));
}

#[tokio::test]
async fn splunk_live_validation_valid_syntax_auth_redirect_timeout_and_bounds() {
    let mock = MockJsonTransport::new();
    sp_ok(&mock, SP_P, json!({"messages": []}));
    let many: Vec<Value> = (0..15)
        .map(|i| json!({"_raw": format!("event-{i} tok-test-secret"), "host": "srv01"}))
        .collect();
    sp_ok(&mock, SP_O, json!({"results": many}));
    let req = SigmaLiveValidationRequest {
        target: SigmaLiveTarget::Splunk,
        query: "index=main EventID=4624".into(),
        earliest: Some("  ".into()),
        latest: Some("".into()),
    };
    let res = validate_splunk_live_with_transport(&splunk_cfg(), &req, &mock).await;
    assert!(res.valid && res.syntax_ok && res.match_count == Some(15));
    assert_eq!(res.sample_events.len(), MAX_SAMPLE_EVENTS);
    assert!(!res.sample_events[0]["_raw"]
        .as_str()
        .unwrap()
        .contains("tok-test-secret"));

    let recs = mock.recorded_requests();
    assert_eq!(recs.len(), 2);
    assert_eq!(
        recs[1].body,
        Some(TransportBody::Form(vec![
            ("search".into(), "search index=main EventID=4624".into()),
            ("earliest_time".into(), DEFAULT_SPLUNK_EARLIEST.into()),
            ("latest_time".into(), DEFAULT_SPLUNK_LATEST.into()),
            ("output_mode".into(), "json".into()),
            ("count".into(), MAX_VALIDATION_RESULTS.to_string()),
            ("max_count".into(), MAX_VALIDATION_RESULTS.to_string()),
            ("max_time".into(), LIVE_VALIDATION_TIMEOUT_SECS.to_string()),
        ]))
    );

    let perr = json!({"messages": [{"type": "ERROR", "text": "Unbalanced quotes"}]});
    post(&mock, SP_P, MockResponse::json(400, perr));
    let bad = run_sp(&mock, &splunk_cfg(), "index=main").await;
    assert!(!bad.valid && !bad.syntax_ok && has_err(&bad, "Unbalanced quotes"));

    for code in [401u16, 403] {
        sp_resp(&mock, SP_P, code, "Unauthorized tok-test-secret");
        let u = run_sp(&mock, &splunk_cfg(), "index=main").await;
        assert!(!u.valid && has_err(&u, "401/403") && !has_err(&u, "tok-test-secret"));
        assert!(!u.diagnostics.join(" ").contains("tok-test-secret"));
    }

    let r302 = MockResponse::Redirect(302, "https://169.254.169.254/latest".into());
    post(&mock, SP_P, r302);
    let redir = run_sp(&mock, &splunk_cfg(), "index=main").await;
    assert!(!redir.valid && !redir.syntax_ok && has_err(&redir, "redirect"));

    mock.inject_fault(MockResponse::Timeout("timed out".into()));
    let timed_out = run_sp(&mock, &splunk_cfg(), "index=main").await;
    assert!(!timed_out.valid && has_err(&timed_out, "Timeout"));
}

#[tokio::test]
async fn loki_live_validation_valid_syntax_auth_timeout_and_bounds() {
    let mock = MockJsonTransport::new();
    let mut cfg = loki_cfg();
    cfg.base_url = "https://loki.example.com".into();
    cfg.bearer_token = Some("loki-secret-token-42".into());
    cfg.org_id = Some("100".into());
    cfg.allow_loopback_http = false;
    lk_ok(
        &mock,
        json!({"status":"success","data":{"resultType":"streams","result":[{"stream":{"job":"syslog"},"values":[["1700000000000000000","accepted login loki-secret-token-42"]]}]}}),
    );
    let req = loki_req(r#"{job="syslog"} |= "accepted""#, Some("-15m"), Some("now"));
    let res = validate_loki_live_with_transport(&cfg, &req, &mock).await;
    assert!(res.valid && res.syntax_ok && res.match_count == Some(1));
    assert_eq!(res.sample_events.len(), 1);
    assert!(!res.sample_events[0]["line"]
        .as_str()
        .unwrap()
        .contains("loki-secret-token-42"));

    lk_resp(&mock, 400, "parse error at line 1");
    let bad = run_lk(&mock, &loki_cfg(), r#"{job="syslog"}"#).await;
    assert!(!bad.valid && !bad.syntax_ok);

    lk_resp(&mock, 403, "Forbidden loki-secret-token-42");
    let unauth = run_lk(&mock, &cfg, r#"{job="syslog"}"#).await;
    assert!(!unauth.valid && has_err(&unauth, "401/403"));
    assert!(!has_err(&unauth, "loki-secret-token-42"));

    mock.inject_fault(MockResponse::Timeout("loki slow".into()));
    let timed_out = run_lk(&mock, &cfg, r#"{job="syslog"}"#).await;
    assert!(!timed_out.valid && has_err(&timed_out, "Timeout"));

    let before = mock.recorded_requests().len();
    for bad_earliest in ["-9999999999999999d", "-10d", "0"] {
        let r = loki_req(r#"{job="syslog"}"#, Some(bad_earliest), Some("now"));
        let ov = validate_loki_live_with_transport(&loki_cfg(), &r, &mock).await;
        assert!(!ov.valid && !ov.syntax_ok, "reject {bad_earliest}");
    }
    assert_eq!(mock.recorded_requests().len(), before);
}

#[tokio::test]
async fn blocks_ssrf_tls_disabled_unhealthy_and_dangerous_queries() {
    let mock = MockJsonTransport::new();

    for bad_url in [
        "http://169.254.169.254:8089",
        "https://169.254.169.254:8089",
        "https://[::169.254.169.254]:8089",
        "https://[64:ff9b::169.254.169.254]:8089",
        "https://[fd00:ec2::254]:8089",
        "https://[fd00:ec2::2]:8089",
        "https://[fe80::1]:8089",
        "https://100.100.100.200:8089",
        "https://168.63.129.16:8089",
        "https://192.0.0.192:8089",
        "https://0251.0376.0251.0376:8089",
        "https://metadata.google.internal",
        "https://@splunk.example.com:8089",
        "https://user:demo-pass@splunk.example.com:8089",
        "https://splunk.example.com:8089#frag",
        "https://splunk.example.com:8089?x=1",
        "http://splunk.example.com:8089",
        "http://127.0.0.1:8089",
    ] {
        let mut cfg = splunk_cfg();
        cfg.base_url = bad_url.into();
        assert!(!run_sp(&mock, &cfg, "index=main").await.valid);
        assert!(!sp_h(&cfg, &mock).await.healthy);
    }

    for bad_loki in [
        "http://127.0.0.1:3100",
        "http://169.254.169.254:3100",
        "https://metadata.google.internal",
        "https://user:demo-pass@loki.example.com",
        "https://loki.example.com#frag",
        "http://loki.example.com:3100",
    ] {
        let mut cfg = LokiValidationConfig::default();
        cfg.base_url = bad_loki.into();
        assert!(!run_lk(&mock, &cfg, r#"{job="syslog"}"#).await.valid);
    }

    for bad_spl in [
        "index=main | outputlookup evil.csv",
        "index=main | ```comment``` delete",
        "index=main\u{200B} | head 1",
        "index=main (index=auth)earliest=0",
        "index=main [search index=auth]earliest=0",
        "index=main \"x\"earliest=0",
    ] {
        assert!(!run_sp(&mock, &splunk_cfg(), bad_spl).await.valid);
    }
    for bad_lql in ["{}", r#"{job=~".*"}"#] {
        assert!(!run_lk(&mock, &loki_cfg(), bad_lql).await.valid);
    }

    let mut no_tls_sp = splunk_cfg();
    no_tls_sp.verify_ssl = false;
    let tls_sp = run_sp(&mock, &no_tls_sp, "index=main").await;
    assert!(has_err(&tls_sp, "ca_bundle") && !sp_h(&no_tls_sp, &mock).await.healthy);

    let mut no_tls_lk = LokiValidationConfig::default();
    no_tls_lk.base_url = "https://loki.example.com".into();
    no_tls_lk.verify_ssl = false;
    let tls_lk = run_lk(&mock, &no_tls_lk, r#"{job="syslog"}"#).await;
    assert!(has_err(&tls_lk, "ca_bundle") && !lk_h(&no_tls_lk, &mock).await.healthy);
    assert!(mock.recorded_requests().is_empty());

    assert!(
        !sp_h(&SplunkValidationConfig::default(), &mock)
            .await
            .configured
    );
    assert!(
        !lk_h(&LokiValidationConfig::default(), &mock)
            .await
            .configured
    );

    let long_ver = format!("9.1-tok-test-secret-{}", "x".repeat(600));
    let info = json!({"entry": [{"content": {"version": long_ver}}]});
    get(
        &mock,
        "/services/server/info",
        MockResponse::json(200, info),
    );
    let sp_ok_h = sp_h(&splunk_cfg(), &mock).await;
    let sp_msg = sp_ok_h.message.as_deref().unwrap_or("");
    assert!(sp_ok_h.healthy && !sp_msg.contains("tok-test-secret") && sp_msg.len() <= 512);

    let bad_h = TransportResponse::new(200, "<html>ok</html>");
    get(
        &mock,
        "/services/server/info",
        MockResponse::Response(bad_h),
    );
    assert!(!sp_h(&splunk_cfg(), &mock).await.healthy);

    let down = TransportResponse::new(503, "down tok-test-secret");
    get(&mock, "/services/server/info", MockResponse::Response(down));
    assert!(!sp_h(&splunk_cfg(), &mock).await.healthy);
    let mut lk_v6 = loki_cfg();
    lk_v6.base_url = "http://[::1]:3100".into();
    let r_ok = TransportResponse::new(200, "ready");
    get(&mock, "/ready", MockResponse::Response(r_ok));
    assert!(lk_h(&lk_v6, &mock).await.healthy);
    let r302 = MockResponse::Redirect(302, "https://other.example.com".into());
    get(&mock, "/ready", r302);
    assert!(!lk_h(&loki_cfg(), &mock).await.healthy);
}

#[tokio::test]
async fn scrubs_errors_basic_auth_loki_ts_and_preserves_oneshot_error() {
    use base64::Engine as _;
    let mock = MockJsonTransport::new();
    let mut basic_sp = SplunkValidationConfig::default();
    basic_sp.base_url = "https://splunk.example.com:8089".into();
    basic_sp.username = Some("soc".into());
    basic_sp.password = Some("mock-basic-pw".into());
    let b64 = base64::engine::general_purpose::STANDARD.encode("soc:mock-basic-pw");
    sp_resp(&mock, SP_P, 500, format!("err {b64} mock-basic-pw"));
    let err_500 = run_sp(&mock, &basic_sp, "index=main").await;
    assert!(!err_500.valid && !has_err(&err_500, &b64) && !has_err(&err_500, "mock-basic-pw"));
    let recs = mock.recorded_requests();
    assert_eq!(
        recs.last().unwrap().header_value("Authorization"),
        Some("[REDACTED]")
    );

    let parser_msgs = vec![json!({"type": "INFO", "text": "ok"}); 20];
    sp_ok(&mock, SP_P, json!({"messages": parser_msgs}));
    let om = json!({"messages": [{"type": "ERROR", "text": "oneshot-boom"}]});
    sp_ok(&mock, SP_O, om);
    let one_err = run_sp(&mock, &splunk_cfg(), "index=main").await;
    assert!(!one_err.valid && one_err.syntax_ok && has_err(&one_err, "oneshot-boom"));
    assert!(one_err
        .diagnostics
        .iter()
        .any(|d| d.contains("oneshot-boom")));

    sp_ok(&mock, SP_P, json!({"messages": []}));
    let err400 = json!({"messages": [{"type": "FATAL", "text": "oneshot-400 tok-test-secret"}]});
    post(&mock, SP_O, MockResponse::json(400, err400));
    let one_400 = run_sp(&mock, &splunk_cfg(), "index=main").await;
    assert!(!one_400.valid && one_400.syntax_ok && has_err(&one_400, "oneshot-400"));
    assert!(!has_err(&one_400, "tok-test-secret"));
    assert!(one_400
        .diagnostics
        .iter()
        .any(|d| d.contains("oneshot-400")));

    sp_ok(&mock, SP_P, json!({"messages": []}));
    let r302 = MockResponse::Redirect(302, "https://other.example.com".into());
    post(&mock, SP_O, r302);
    assert!(!run_sp(&mock, &splunk_cfg(), "index=main").await.valid);

    sp_resp(&mock, SP_P, 200, "<html>not-json</html>");
    let bad_p = run_sp(&mock, &splunk_cfg(), "index=main").await;
    assert!(!bad_p.valid && !bad_p.syntax_ok);

    let mut lk_sec = loki_cfg();
    lk_sec.bearer_token = Some("mock-lk-err-tok".into());
    lk_resp(&mock, 500, "fail mock-lk-err-tok");
    let lk_500 = run_lk(&mock, &lk_sec, r#"{job="s"}"#).await;
    assert!(!lk_500.valid && !has_err(&lk_500, "mock-lk-err-tok"));

    lk_ok(
        &mock,
        json!({"status": "error", "error": "bad expr mock-lk-err-tok"}),
    );
    let je = run_lk(&mock, &lk_sec, r#"{job="s"}"#).await;
    assert!(!je.valid && !je.syntax_ok && !has_err(&je, "mock-lk-err-tok"));
    lk_ok(&mock, json!({"status": "fail"}));
    assert!(!run_lk(&mock, &lk_sec, r#"{job="s"}"#).await.valid);

    let ts_body = json!({"status":"success","data":{"resultType":"streams","result":[{"stream":{},"values":[["ts-mock-lk-err-tok","ok"]]}]}});
    lk_ok(&mock, ts_body);
    let lk_ts = run_lk(&mock, &lk_sec, r#"{job="s"}"#).await;
    let ts_str = lk_ts.sample_events[0]["timestamp"].as_str().unwrap();
    assert!(lk_ts.valid && !ts_str.contains("mock-lk-err-tok"));

    let rt_body =
        json!({"status":"success","data":{"resultType":"matrix-mock-lk-err-tok","result":[]}});
    lk_ok(&mock, rt_body);
    let lk_rt = run_lk(&mock, &lk_sec, r#"{job="s"}"#).await;
    assert!(lk_rt.valid && !lk_rt.diagnostics.join(" ").contains("mock-lk-err-tok"));

    lk_sec.org_id = Some("bad_org".into());
    assert!(!run_lk(&mock, &lk_sec, r#"{job="s"}"#).await.valid);
    lk_sec.org_id = None;
    lk_sec.bearer_token = Some("bad\ntok".into());
    assert!(!run_lk(&mock, &lk_sec, r#"{job="s"}"#).await.valid);
}

#[tokio::test]
#[ignore = "requires live local Loki container on 127.0.0.1:3100"]
async fn live_smoke_loki() {
    let mut cfg = loki_cfg();
    cfg.base_url = std::env::var("LOKI_URL").unwrap_or_else(|_| "http://127.0.0.1:3100".into());
    let tx = ReqwestTransport {
        allow_loopback_http: true,
        ..Default::default()
    };
    let status = check_loki_health_with_transport(&cfg, &tx).await;
    assert!(status.healthy, "Loki not healthy: {:?}", status.message);

    let ok_r = loki_req(r#"{job="soclens-smoke"}"#, Some("-15m"), Some("now"));
    let ok_res = validate_loki_live_with_transport(&cfg, &ok_r, &tx).await;
    assert!(
        ok_res.valid && ok_res.syntax_ok,
        "Loki live failed: {:?}",
        ok_res.error
    );

    let bad_r = loki_req(
        r#"{job="soclens-smoke"} | invalid_stage"#,
        Some("-15m"),
        Some("now"),
    );
    let bad_res = validate_loki_live_with_transport(&cfg, &bad_r, &tx).await;
    assert!(!bad_res.valid && !bad_res.syntax_ok);
}

#[tokio::test]
#[ignore = "requires live local Splunk instance with SPLUNK_URL/SPLUNK_TOKEN/SPLUNK_CA_BUNDLE"]
async fn live_smoke_splunk() {
    let env = |k: &str| std::env::var(k);
    let cfg = SplunkValidationConfig {
        base_url: env("SPLUNK_URL").expect("SPLUNK_URL"),
        token: env("SPLUNK_TOKEN").unwrap_or_default(),
        username: env("SPLUNK_USERNAME").ok(),
        password: env("SPLUNK_PASSWORD").ok(),
        verify_ssl: true,
        ca_bundle: env("SPLUNK_CA_BUNDLE").ok(),
    };
    let tx = ReqwestTransport {
        verify_ssl: true,
        ca_bundle: cfg.ca_bundle.clone(),
        allow_loopback_http: false,
        ..Default::default()
    };
    let status = check_splunk_health_with_transport(&cfg, &tx).await;
    assert!(status.healthy, "Splunk not healthy: {:?}", status.message);

    let req = splunk_req("index=_internal | head 1");
    let res = validate_splunk_live_with_transport(&cfg, &req, &tx).await;
    assert!(
        res.valid && res.syntax_ok,
        "Splunk live failed: {:?}",
        res.error
    );
}
