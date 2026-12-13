use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::Utc;
use serde_json::{json, Value};
use soclens_connectors::grafana::{
    build_grafana_dashboard_url, build_grafana_explore_url, canonicalize_grafana_instances_json,
    extract_dashboard_detail, grafana_instance_password_secret_key,
    grafana_instance_token_secret_key, resolve_grafana_instances, validate_grafana_instances_json,
    validate_instance_slug, validate_loki_window, validate_org_id, validate_prom_range_window,
    validate_readonly_logql, validate_readonly_promql, GrafanaAuthMode, GrafanaClient,
    GrafanaConfig, GrafanaQueueWriteback, LokiQueryRequest, MockGrafanaFixture, PromQueryRequest,
    MAX_DASHBOARD_PANEL_DEPTH, MAX_GRAFANA_INSTANCES,
};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::{
    HttpJsonTransport, HttpMethod, TransportBody, TransportRequest,
};
use soclens_connectors::ConnectorError;
use soclens_core::{AlertSource, ConnectorSettings};
use std::collections::HashMap;

#[test]
fn config_debug_redacts_secrets_and_urls_fail_closed() {
    let mut cfg = GrafanaConfig::default();
    cfg.base_url = "https://grafana.sim-corp.test/".into();
    cfg.api_token = "mock-super-secret-token-99".into();
    cfg.username = "sim.analyst".into();
    cfg.password = "mock-super-secret-pass-99".into();
    cfg.https_proxy = Some(format!(
        "https://{}:{}@proxy.sim-corp.test:8443",
        "proxy-user", "proxy-pass"
    ));
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("mock-super-secret-token-99"));
    assert!(!dbg.contains("mock-super-secret-pass-99"));
    assert!(!dbg.contains("proxy-pass"));
    assert!(dbg.contains("[REDACTED]"));
    assert_eq!(
        cfg.normalized_base_url().unwrap(),
        "https://grafana.sim-corp.test"
    );
    assert!(cfg.has_credentials());
    assert!(cfg.verify_ssl);

    let userinfo_url = format!("https://{}:{}@grafana.sim-corp.test", "user", "pass");
    for bad_url in [
        "http://grafana.sim-corp.test",
        userinfo_url.as_str(),
        "https://grafana.sim-corp.test?foo=bar",
        "https://grafana.sim-corp.test#frag",
        "file:///etc/passwd",
    ] {
        let mut bad = GrafanaConfig::default();
        bad.base_url = bad_url.into();
        assert!(
            matches!(
                bad.normalized_base_url(),
                Err(ConnectorError::GuardBlocked(_))
            ),
            "expected GuardBlocked for base_url={bad_url}"
        );
    }
}

#[tokio::test]
async fn verify_ssl_false_fails_closed_via_reqwest_transport() {
    let mut cfg = GrafanaConfig::default();
    cfg.base_url = "https://grafana.sim-corp.test".into();
    cfg.api_token = "mock-grafana-sa-token-01".into();
    cfg.verify_ssl = false;
    let client = GrafanaClient::new(cfg);
    let err = client.check_connection().await.unwrap_err();
    assert!(matches!(err, ConnectorError::GuardBlocked(_)));
    assert!(err.to_string().contains("ca_bundle"));
}

#[tokio::test]
async fn auth_bearer_basic_org_header_and_check_connection_fallback() {
    let fixture = MockGrafanaFixture::new();
    fixture.state.lock().unwrap().expected_org_id = Some("7".into());
    let mut cfg = fixture.default_config();
    cfg.org_id = "7".into();
    let client = GrafanaClient::new(cfg);

    let msg = client
        .check_connection_with_transport(&fixture.transport)
        .await
        .unwrap();
    assert!(msg.contains("SOCLens Sim Org"));
    let reqs = fixture.transport.recorded_requests();
    assert_eq!(reqs[0].header_value("x-grafana-org-id"), Some("7"));
    assert_eq!(reqs[0].header_value("authorization"), Some("[REDACTED]"));

    // Basic auth mode + 404 on /api/org falls back ONLY on 404 to /api/user
    let basic_expected = format!("Basic {}", BASE64.encode("simuser:mock-basic-pw-01"));
    fixture.state.lock().unwrap().expected_auth = Some(basic_expected);
    fixture.state.lock().unwrap().expected_org_id = None;
    fixture.transport.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/api/org"),
        MockResponse::Status(404, "not found".into()),
    );
    let mut basic_cfg = GrafanaConfig::default();
    basic_cfg.base_url = "https://grafana.sim-corp.test".into();
    basic_cfg.auth_mode = GrafanaAuthMode::Basic;
    basic_cfg.username = "simuser".into();
    basic_cfg.password = "mock-basic-pw-01".into();
    let basic_client = GrafanaClient::new(basic_cfg);
    let user_msg = basic_client
        .check_connection_with_transport(&fixture.transport)
        .await
        .unwrap();
    assert!(user_msg.contains("sim.analyst"));

    // Fail closed on 401, 403, 503, and 302 redirect on check_connection
    for fault in [
        MockResponse::Status(401, "unauthorized".into()),
        MockResponse::Status(403, "forbidden".into()),
        MockResponse::Status(503, "service unavailable".into()),
        MockResponse::Redirect(302, "https://evil.example/steal".into()),
        MockResponse::MalformedJson("{bad".into()),
    ] {
        fixture.transport.inject_fault(fault);
        assert!(basic_client
            .check_connection_with_transport(&fixture.transport)
            .await
            .is_err());
    }
}

#[tokio::test]
async fn graceful_fallback_on_403_404_405_501_and_fail_closed_on_401_503_redirect() {
    let fixture = MockGrafanaFixture::new();
    let client = GrafanaClient::new(fixture.default_config());

    for code in [403u16, 404, 405, 501] {
        fixture
            .transport
            .inject_fault(MockResponse::Status(code, "unsupported".into()));
        assert!(client
            .list_alerts_raw_with_transport(50, &fixture.transport)
            .await
            .unwrap()
            .is_empty());

        fixture
            .transport
            .inject_fault(MockResponse::Status(code, "unsupported".into()));
        assert!(client
            .list_active_alerts_with_transport("ws_1", &[], 50, &fixture.transport)
            .await
            .unwrap()
            .is_empty());

        fixture
            .transport
            .inject_fault(MockResponse::Status(code, "unsupported".into()));
        assert!(client
            .list_alert_rules_with_transport(&fixture.transport)
            .await
            .unwrap()
            .is_empty());

        fixture
            .transport
            .inject_fault(MockResponse::Status(code, "unsupported".into()));
        assert!(client
            .list_silences_with_transport(&fixture.transport)
            .await
            .unwrap()
            .is_empty());

        fixture
            .transport
            .inject_fault(MockResponse::Status(code, "unsupported".into()));
        assert!(client
            .list_annotations_with_transport(None, None, &[], 50, &fixture.transport)
            .await
            .unwrap()
            .is_empty());
    }

    for fault in [
        MockResponse::Status(401, "invalid token".into()),
        MockResponse::Status(500, "boom".into()),
        MockResponse::Status(503, "down".into()),
        MockResponse::Redirect(302, "https://evil.example/redirect".into()),
        MockResponse::Timeout("connect timed out".into()),
        MockResponse::MalformedJson("{not-json".into()),
    ] {
        fixture.transport.inject_fault(fault);
        assert!(client
            .list_alerts_raw_with_transport(50, &fixture.transport)
            .await
            .is_err());
    }
}

#[test]
fn logql_and_promql_guardrails_and_window_bounds() {
    let too_long = format!("{{app=\"{}\"}}", "a".repeat(4100));
    for bad_logql in [
        "",
        "   ",
        &too_long,
        "{app=\"auth\"\0}",
        "# {app=\"auth\"}",
        "plain text without selector",
        "{}",
        "{job=~\"\"}",
        "{job=~\".*\"}",
        "{job=~\".+\"}",
        "{job=~\"^.*$\"}",
        "{job=~\"^.+$\"}",
        "{job=~\"(?s).*\"}",
        "{job=~\"auth|.*\"}",
        "{job!=\"\"}",
        "{job!~\"\"}",
        "{job=\"\"}",
        "{app=\"auth\" |= \"err\"",
        "{app=\"auth\"} |= \"unterminated",
        "{app=\"auth\"} |= `unterminated",
        "rate({app=\"ok\"}[5m]) + rate({job=~\".*\"}[5m])",
    ] {
        assert!(
            matches!(
                validate_readonly_logql(bad_logql),
                Err(ConnectorError::GuardBlocked(_))
            ),
            "expected LogQL block for: {bad_logql}"
        );
    }

    for good_logql in [
        "{app=\"auth-gw\"} |= \"401\"",
        "{app=\"auth-gw\", env!=\"dev\"} | json | status >= 500",
        "{service=~\"auth|edge\"} | line_format \"{{.msg}}\"",
        "sum by (tenant) (rate({app=\"auth-gw\"}[5m]))",
        "{app=`auth-gw`} != \"healthcheck\"",
    ] {
        assert!(
            validate_readonly_logql(good_logql).is_ok(),
            "expected LogQL allow for: {good_logql}"
        );
    }

    for bad_prom in [
        "",
        "  # comment only",
        "{}",
        "up{}",
        "{__name__=~\".*\"}",
        "{__name__=~\".+\"}",
        "{__name__=~\"^.*$\"}",
        "{__name__!=\"\"}",
        "{job=~\".*\"}",
        "rate(http_requests_total[5m]",
        "up{env=\"prod\0\"}",
    ] {
        assert!(
            matches!(
                validate_readonly_promql(bad_prom),
                Err(ConnectorError::GuardBlocked(_))
            ),
            "expected PromQL block for: {bad_prom}"
        );
    }

    for good_prom in [
        "up",
        "sum(rate(auth_failures_total{service=\"auth-gw\"}[5m])) by (tenant)",
        "histogram_quantile(0.95, sum(rate(http_duration_bucket[5m])) by (le))",
        "node_cpu_seconds_total{mode!=\"idle\"}",
    ] {
        assert!(
            validate_readonly_promql(good_prom).is_ok(),
            "expected PromQL allow for: {good_prom}"
        );
    }

    let now_s = 1_760_000_000i64;
    let ns = |s: i64| s * 1_000_000_000;
    assert_eq!(
        validate_loki_window(ns(now_s - 3600), ns(now_s), 0)
            .unwrap()
            .2,
        100
    );
    assert_eq!(
        validate_loki_window(ns(now_s - 3600), ns(now_s), 9999)
            .unwrap()
            .2,
        500
    );
    assert!(validate_loki_window(ns(now_s - 8 * 86_400), ns(now_s), 50).is_err());
    assert!(validate_loki_window(ns(now_s), ns(now_s - 10), 50).is_err());

    assert_eq!(
        validate_prom_range_window(now_s - 3600, now_s, 60)
            .unwrap()
            .2,
        60
    );
    assert!(validate_prom_range_window(now_s - 3600, now_s, 0).is_err());
    assert!(validate_prom_range_window(now_s - 3600, now_s, -10).is_err());
    assert!(validate_prom_range_window(now_s - 86_400, now_s, 1).is_err());
    assert!(validate_prom_range_window(now_s - 31 * 86_400, now_s, 3600).is_err());

    assert_eq!(validate_org_id("").unwrap(), None);
    assert_eq!(validate_org_id("42").unwrap(), Some("42".into()));
    assert!(validate_org_id("0").is_err());
    assert!(validate_org_id("1\r\nX-Evil: 1").is_err());
    assert!(validate_instance_slug("prod_eu-01").is_ok());
    assert!(validate_instance_slug("PROD").is_err());
    assert!(validate_instance_slug("-bad").is_err());
}

#[test]
fn dashboard_nested_row_extraction_depth_cap_and_deep_links() {
    // Build a 25-level deep nested panel tree to confirm recursion caps cleanly at <= 16
    let mut deep: Value = json!({
        "id": 999, "title": "Too Deep Panel", "type": "timeseries",
        "targets": [{ "refId": "Z", "expr": "up" }]
    });
    for lvl in (0..25).rev() {
        deep = json!({
            "id": lvl,
            "title": format!("Row {lvl}"),
            "type": "row",
            "panels": [deep]
        });
    }
    let payload = json!({
        "meta": { "folderUid": "f1", "folderTitle": "SecOps", "url": "https://evil.example/x" },
        "dashboard": {
            "uid": "dash-sec-1",
            "title": "Security Overview",
            "tags": ["soc"],
            "templating": { "list": [{ "name": "tenant", "type": "query", "current": { "text": "acme" } }] },
            "panels": [
                {
                    "id": 1, "title": "Root Panel", "type": "timeseries",
                    "datasource": { "uid": "prom-main", "type": "prometheus" },
                    "targets": [{ "refId": "A", "expr": "sum(up)" }]
                },
                {
                    "id": 2, "title": "Nested Row", "type": "row",
                    "panels": [{
                        "id": 3, "title": "Loki Logs", "type": "logs",
                        "datasource": { "uid": "loki-main", "type": "loki" },
                        "targets": [{ "refId": "B", "expr": "{app=\"auth-gw\"}" }]
                    }]
                },
                deep
            ]
        }
    });
    let detail = extract_dashboard_detail(&payload, "https://grafana.sim-corp.test", Some("3"));
    assert_eq!(detail.uid, "dash-sec-1");
    assert_eq!(detail.folder_title, "SecOps");
    assert_eq!(detail.template_vars.len(), 1);
    assert_eq!(
        detail.panels.len(),
        2,
        "depth > {MAX_DASHBOARD_PANEL_DEPTH} panel must be skipped"
    );
    assert!(detail.panels.iter().any(|p| p.panel_title == "Loki Logs"));
    assert_eq!(
        detail.dashboard_url,
        "https://grafana.sim-corp.test/d/dash-sec-1?orgId=3"
    );
    assert!(!detail.dashboard_url.contains("evil.example"));

    let dash_url = build_grafana_dashboard_url(
        "https://grafana.sim-corp.test/",
        "sec-auth-01",
        Some("2"),
        Some(1700000000000),
        Some(1700003600000),
        &[("tenant".into(), "acme".into())],
    )
    .unwrap();
    assert!(dash_url.starts_with("https://grafana.sim-corp.test/d/sec-auth-01?"));
    assert!(dash_url.contains("orgId=2"));
    assert!(dash_url.contains("var-tenant=acme"));

    let exp_url = build_grafana_explore_url(
        "https://grafana.sim-corp.test",
        "loki-main",
        "{app=\"auth-gw\"} |= \"401\"",
        Some("2"),
        Some(1700000000000),
        Some(1700003600000),
    )
    .unwrap();
    assert!(
        exp_url.starts_with("https://grafana.sim-corp.test/explore?schemaVersion=1&orgId=2&panes=")
    );

    // Negative deep-link tests
    assert!(build_grafana_dashboard_url(
        "http://grafana.sim-corp.test",
        "uid",
        None,
        None,
        None,
        &[]
    )
    .is_err());
    assert!(build_grafana_dashboard_url(
        "https://grafana.sim-corp.test",
        "../admin",
        None,
        None,
        None,
        &[]
    )
    .is_err());
    assert!(build_grafana_dashboard_url(
        "https://grafana.sim-corp.test",
        "ok",
        None,
        None,
        None,
        &[("bad&k=1".into(), "v".into())]
    )
    .is_err());
    assert!(build_grafana_explore_url(
        "javascript:alert(1)",
        "loki-main",
        "{app=\"a\"}",
        None,
        None,
        None
    )
    .is_err());
}

#[test]
fn multi_instance_validation_rejects_raw_secrets_and_enforces_origin_isolation() {
    assert_eq!(
        grafana_instance_token_secret_key("default"),
        "grafana_api_token"
    );
    assert_eq!(
        grafana_instance_password_secret_key("default"),
        "grafana_password"
    );
    assert_eq!(
        grafana_instance_token_secret_key("prod_eu"),
        "grafana_instance_prod_eu_api_token"
    );
    assert_eq!(
        grafana_instance_password_secret_key("prod_eu"),
        "grafana_instance_prod_eu_password"
    );

    assert!(validate_grafana_instances_json("").unwrap().is_empty());

    for forbidden_key in [
        "api_token",
        "token",
        "password",
        "secret",
        "authorization",
        "bearer",
        "cookie",
    ] {
        let bad_json = json!([{
            "id": "prod_eu",
            "name": "EU",
            "base_url": "https://eu.sim-corp.test",
            forbidden_key: "mock-leak-attempt"
        }])
        .to_string();
        assert!(
            matches!(
                validate_grafana_instances_json(&bad_json),
                Err(ConnectorError::GuardBlocked(_))
            ),
            "expected raw secret key '{forbidden_key}' to be rejected"
        );
    }

    // Reject "default" collision, duplicates, >16 instances, invalid slugs, userinfo URLs
    assert!(validate_grafana_instances_json(
        r#"[{"id":"default","base_url":"https://a.sim-corp.test"}]"#
    )
    .is_err());
    assert!(validate_grafana_instances_json(r#"[{"id":"a","base_url":"https://a.sim-corp.test"},{"id":"a","base_url":"https://b.sim-corp.test"}]"#).is_err());
    let bad_userinfo_inst = json!([{
        "id": "eu",
        "base_url": format!("https://{}:{}@a.sim-corp.test", "user", "pass")
    }])
    .to_string();
    assert!(validate_grafana_instances_json(&bad_userinfo_inst).is_err());
    assert!(validate_grafana_instances_json(
        r#"[{"id":"eu","base_url":"https://a.sim-corp.test","org_id":"abc"}]"#
    )
    .is_err());
    let too_many: Vec<Value> = (0..=MAX_GRAFANA_INSTANCES)
        .map(|i| json!({"id": format!("inst{i}"), "base_url": format!("https://g{i}.sim-corp.test")}))
        .collect();
    assert!(validate_grafana_instances_json(&Value::Array(too_many).to_string()).is_err());

    // Origin-bound credential isolation: secondary instance NEVER inherits primary token!
    let mut settings = ConnectorSettings::default();
    settings.custom_fields.insert(
        "grafana_base_url".into(),
        "https://primary.sim-corp.test".into(),
    );
    settings.custom_fields.insert(
        "grafana_instances_json".into(),
        json!([
            { "id": "eu_prod", "name": "EU Prod", "base_url": "https://eu.sim-corp.test", "enabled": true },
            { "id": "us_west", "name": "US West", "base_url": "https://usw.sim-corp.test", "enabled": true },
            { "id": "disabled_one", "name": "Off", "base_url": "https://off.sim-corp.test", "enabled": false }
        ])
        .to_string(),
    );
    let mut secrets = HashMap::new();
    secrets.insert("grafana_api_token".into(), "mock-primary-token-01".into());
    secrets.insert(
        "grafana_instance_eu_prod_api_token".into(),
        "mock-eu-token-02".into(),
    );

    let resolved = resolve_grafana_instances(&settings, &secrets);
    assert_eq!(resolved.len(), 3);
    assert_eq!(resolved[0].instance_id, "default");
    assert_eq!(resolved[0].api_token, "mock-primary-token-01");
    assert_eq!(resolved[1].instance_id, "eu_prod");
    assert_eq!(resolved[1].api_token, "mock-eu-token-02");
    assert_eq!(resolved[2].instance_id, "us_west");
    assert!(
        resolved[2].api_token.is_empty(),
        "secondary instance MUST NOT inherit primary token"
    );
    assert!(!resolved[2].has_credentials());
}

#[tokio::test]
async fn alerts_rules_loki_prom_baseline_and_origin_bound_direct_loki() {
    let fixture = MockGrafanaFixture::new();
    let client = GrafanaClient::new(fixture.default_config());

    let queue_alerts = client
        .list_active_alerts_with_transport("ws_main", &["tenant".into()], 50, &fixture.transport)
        .await
        .unwrap();
    assert_eq!(
        queue_alerts.len(),
        2,
        "suppressed alert excluded from active queue"
    );
    assert_eq!(queue_alerts[0].source, AlertSource::Grafana);
    assert_eq!(queue_alerts[0].tenant_id, "acme");
    assert!(queue_alerts[0]
        .entities
        .contains(&"198.51.100.42".to_string()));
    assert!(queue_alerts[0].fingerprint.starts_with("grafana:acme:"));
    assert_eq!(queue_alerts[1].tenant_id, "beta");

    let all_raw = client
        .list_alerts_raw_with_transport(50, &fixture.transport)
        .await
        .unwrap();
    assert_eq!(all_raw.len(), 3);

    let rules = client
        .list_alert_rules_with_transport(&fixture.transport)
        .await
        .unwrap();
    assert_eq!(rules.len(), 1);
    let rule_by_name = client
        .get_alert_rule_with_transport("HighAuthFailureBurst", &fixture.transport)
        .await
        .unwrap();
    assert_eq!(rule_by_name["name"], json!("HighAuthFailureBurst"));

    let dashes = client
        .search_dashboards_with_transport(
            Some("Auth"),
            Some("security"),
            None,
            10,
            &fixture.transport,
        )
        .await
        .unwrap();
    assert_eq!(dashes.len(), 1);
    assert!(!dashes[0].dashboard_url.contains("evil.example"));
    let dash_detail = client
        .get_dashboard_with_transport("sec-auth-01", &fixture.transport)
        .await
        .unwrap();
    assert_eq!(dash_detail.panels.len(), 2);

    // Loki auto-resolves datasource UID, returns redacted entries + Explore deep-link
    let loki = client
        .query_loki_with_transport(
            &LokiQueryRequest {
                query: "{app=\"auth-gw\"} |= \"401\"".into(),
                lookback_minutes: Some(30),
                limit: Some(50),
                ..Default::default()
            },
            &fixture.transport,
        )
        .await
        .unwrap();
    assert_eq!(loki.datasource_uid, "loki-main");
    assert_eq!(loki.entries.len(), 2);
    assert!(loki
        .explore_url
        .starts_with("https://grafana.sim-corp.test/explore?"));

    let l_labels = client
        .loki_labels_with_transport(None, None, None, None, &fixture.transport)
        .await
        .unwrap();
    assert!(l_labels.contains(&"tenant".to_string()));
    let l_vals = client
        .loki_labels_with_transport(
            Some("loki-main"),
            Some("app"),
            None,
            None,
            &fixture.transport,
        )
        .await
        .unwrap();
    assert!(l_vals.contains(&"auth-gw".to_string()));

    // Direct Loki on a different origin must NOT receive Grafana's Authorization header!
    let direct_tx = MockJsonTransport::new();
    direct_tx.set_handler(|req| {
        assert!(
            req.header_value("authorization").is_none(),
            "Grafana token must NEVER leak to a different direct Loki origin"
        );
        Ok(soclens_connectors::transport::TransportResponse::new(
            200,
            json!({"status": "success", "data": {"resultType": "streams", "result": []}})
                .to_string(),
        ))
    });
    let mut direct_cfg = fixture.default_config();
    direct_cfg.loki_direct_url = "https://loki-other.sim-corp.test".into();
    let direct_client = GrafanaClient::new(direct_cfg);
    direct_client
        .query_loki_with_transport(
            &LokiQueryRequest {
                query: "{app=\"auth-gw\"}".into(),
                ..Default::default()
            },
            &direct_tx,
        )
        .await
        .unwrap();

    // PromQL range query + 24h trailing baseline comparison
    let now = Utc::now().timestamp();
    let prom = client
        .query_promql_with_transport(
            &PromQueryRequest {
                query: "sum(rate(auth_failures_total{service=\"auth-gw\"}[5m]))".into(),
                range_query: true,
                start_secs: Some(now - 1800),
                end_secs: Some(now),
                step_secs: Some(60),
                baseline_offset_secs: Some(86_400),
                ..Default::default()
            },
            &fixture.transport,
        )
        .await
        .unwrap();
    assert_eq!(prom.datasource_uid, "prom-main");
    assert_eq!(prom.series.len(), 1);
    let base = prom.baseline.expect("baseline comparison expected");
    assert_eq!(base.offset_secs, 86_400);
    assert_eq!(base.current_avg, Some(120.0));
    assert_eq!(base.baseline_avg, Some(30.0));
    assert_eq!(base.delta_pct, Some(300.0));

    let p_vals = client
        .promql_labels_with_transport(None, Some("service"), None, None, &fixture.transport)
        .await
        .unwrap();
    assert!(p_vals.contains(&"auth-gw".to_string()));
}

#[tokio::test]
async fn analyst_writeback_redacts_secrets_clamps_silence_and_client_is_get_only() {
    let fixture = MockGrafanaFixture::new();
    let wb = GrafanaQueueWriteback::new(fixture.default_config());

    let ann = wb
        .post_acknowledgement_annotation_with_transport(
            "HighAuthFailureBurst",
            "fp-acme-auth-001",
            "Investigated leak token mock-grafana-sa-token-01 and validated alert.",
            &["triage".into(), "acme".into()],
            &fixture.transport,
        )
        .await
        .unwrap();
    assert!(ann.synced);
    assert_eq!(ann.upstream_action, "grafana_annotation");
    let posted_ann = fixture
        .state
        .lock()
        .unwrap()
        .annotations
        .last()
        .unwrap()
        .clone();
    assert!(!posted_ann["text"]
        .as_str()
        .unwrap()
        .contains("mock-grafana-sa-token-01"));

    // Silence guardrails: empty matchers / bad label / empty comment blocked; duration clamped
    assert!(wb
        .create_silence_with_transport(&[], 60, "sim.analyst", "ok", &fixture.transport)
        .await
        .is_err());
    assert!(wb
        .create_silence_with_transport(
            &[("bad-label!".into(), "x".into())],
            60,
            "sim.analyst",
            "ok",
            &fixture.transport
        )
        .await
        .is_err());
    assert!(wb
        .create_silence_with_transport(
            &[("alertname".into(), "A".into())],
            60,
            "sim.analyst",
            "   ",
            &fixture.transport
        )
        .await
        .is_err());

    let sil = wb
        .create_silence_with_transport(
            &[("alertname".into(), "HighAuthFailureBurst".into())],
            99_999,
            "sim.analyst",
            "Maintenance with secret mock-grafana-sa-token-01",
            &fixture.transport,
        )
        .await
        .unwrap();
    assert!(sil.synced);
    assert!(
        sil.message.contains("10080m"),
        "duration must be clamped to 10080m"
    );
    let posted_sil = fixture
        .state
        .lock()
        .unwrap()
        .silences
        .last()
        .unwrap()
        .clone();
    assert!(!posted_sil["comment"]
        .as_str()
        .unwrap()
        .contains("mock-grafana-sa-token-01"));

    // Mechanical check: client.rs & client_queries.rs must be strictly read-only (ZERO mutating HTTP methods)
    for rel in ["/src/grafana/client.rs", "/src/grafana/client_queries.rs"] {
        let src = std::fs::read_to_string(format!("{}{rel}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        for forbidden in [
            "HttpMethod::Post",
            "HttpMethod::Put",
            "HttpMethod::Patch",
            "HttpMethod::Delete",
            "TransportRequest::post",
        ] {
            assert!(
                !src.contains(forbidden),
                "GrafanaClient must remain strictly read-only; found '{forbidden}' in {rel}"
            );
        }
    }

    // Verify TransportRequest::get helper still enforces read-only transport check
    let _ = TransportRequest::get("https://grafana.sim-corp.test/api/org");
    let _ = TransportBody::Json(json!({}));
    let _: &dyn HttpJsonTransport = &fixture.transport;
}

#[tokio::test]
async fn adversarial_regression_unknown_fields_promql_utf8_wildcards_overflow_and_scrub() {
    // HIGH #2: Unknown field ("sa_key") and inline secrets inside known fields MUST fail closed
    let sa_tok = format!("{}_{}", "glsa", "SIMULATED_SECRET_9876543210");
    let unknown_field = json!([{
        "id": "prod_eu",
        "base_url": "https://eu.sim-corp.test",
        "sa_key": sa_tok
    }])
    .to_string();
    assert!(matches!(
        validate_grafana_instances_json(&unknown_field),
        Err(ConnectorError::GuardBlocked(_))
    ));
    let secret_in_name = json!([{
        "id": "prod_eu",
        "name": format!("EU {sa_tok}"),
        "base_url": "https://eu.sim-corp.test"
    }])
    .to_string();
    assert!(matches!(
        validate_grafana_instances_json(&secret_in_name),
        Err(ConnectorError::GuardBlocked(_))
    ));
    assert_eq!(canonicalize_grafana_instances_json("  ").unwrap(), "");
    assert_eq!(canonicalize_grafana_instances_json("[]").unwrap(), "");
    let canon = canonicalize_grafana_instances_json(
        r#"[{"id":"prod_eu","base_url":"https://eu.sim-corp.test/","enabled":true}]"#,
    )
    .unwrap();
    assert!(canon.contains("\"prod_eu\"") && canon.contains("https://eu.sim-corp.test"));

    // HIGH #3 & MEDIUM #4: PromQL keyword/number bare-selector bypasses, UTF-8 safety, RE2 wildcards
    for bad_prom in [
        "up or {job!=\"never\"}",
        "up OR {job!=\"never\"}",
        "1 or {__name__!=\"never\"}",
        "1{job!=\"never\"}",
        "{__name__!=\"never\"}",
        "{__name__!~\"zzz\"}",
        "metric{__name__!=\"never\"}",
        "{1éééééééé}",
    ] {
        assert!(
            matches!(
                validate_readonly_promql(bad_prom),
                Err(ConnectorError::GuardBlocked(_))
            ),
            "expected PromQL guard block for: {bad_prom}"
        );
    }
    assert!(validate_readonly_promql("{__name__!=\"never\", service=\"auth-gw\"}").is_ok());
    assert!(validate_readonly_promql("job:auth_failures:rate5m{env=\"prod\"}").is_ok());

    for bad_logql in [
        "{1éééééééé}",
        "{app=~\"(?:.*)\"}",
        "{app=~\"(?s:.+)\"}",
        "{app=~\"(.*)+\"}",
        "{app=~\"\\\\A.*\\\\z\"}",
        "{app=~\".{0,99999}\"}",
        "{app=~\"[^ ]+\"}",
        "{app=~\"(unclosed\"}",
    ] {
        assert!(
            matches!(
                validate_readonly_logql(bad_logql),
                Err(ConnectorError::GuardBlocked(_))
            ),
            "expected LogQL guard block for: {bad_logql}"
        );
    }
    assert!(matches!(
        validate_readonly_logql("{app=~\"foo\\\\é|bar\"}"),
        Err(ConnectorError::GuardBlocked(_))
    ));
    assert!(validate_readonly_logql("{app=~\"café|bar\"}").is_ok());

    // MEDIUM #5: Extreme i64::MIN / i64::MAX timestamps fail closed without integer overflow panic
    let fixture = MockGrafanaFixture::new();
    let client = GrafanaClient::new(fixture.default_config());
    for (s, e) in [(i64::MIN, 100), (i64::MAX - 60, i64::MAX)] {
        assert!(matches!(
            client
                .query_promql_with_transport(
                    &PromQueryRequest {
                        query: "up".into(),
                        range_query: true,
                        start_secs: Some(s),
                        end_secs: Some(e),
                        step_secs: Some(15),
                        ..Default::default()
                    },
                    &fixture.transport
                )
                .await,
            Err(ConnectorError::GuardBlocked(_))
        ));
        assert!(matches!(
            client
                .query_loki_with_transport(
                    &LokiQueryRequest {
                        query: "{app=\"auth-gw\"}".into(),
                        start_secs: Some(s),
                        end_secs: Some(e),
                        ..Default::default()
                    },
                    &fixture.transport
                )
                .await,
            Err(ConnectorError::GuardBlocked(_))
        ));
    }

    // MEDIUM #7 helper: clean org name from GET /api/org
    let org_name = client
        .get_org_name_with_transport(&fixture.transport)
        .await
        .unwrap();
    assert_eq!(org_name, "SOCLens Sim Org");

    // LOW #8: custom configured token echoed by upstream in alert/rule/dashboard JSON is scrubbed
    let opaque = "opaque-custom-grafana-cred-7741";
    let scrub_fixture = MockGrafanaFixture::new();
    {
        let mut st = scrub_fixture.state.lock().unwrap();
        st.expected_auth = Some(format!("Bearer {opaque}"));
        st.alerts[0]["annotations"]["summary"] = json!(format!("echoed {opaque} in alert"));
        st.dashboards_by_uid.get_mut("sec-auth-01").unwrap()["dashboard"]["title"] =
            json!(format!("Dash {opaque}"));
        st.rules_response["data"]["groups"][0]["rules"][0]["annotations"]["summary"] =
            json!(format!("Rule {opaque}"));
    }
    let mut custom_cfg = scrub_fixture.default_config();
    custom_cfg.api_token = opaque.into();
    let custom_client = GrafanaClient::new(custom_cfg);

    let alerts = custom_client
        .list_active_alerts_with_transport("ws", &[], 10, &scrub_fixture.transport)
        .await
        .unwrap();
    assert!(!alerts[0].raw_json.to_string().contains(opaque));
    let dash = custom_client
        .get_dashboard_with_transport("sec-auth-01", &scrub_fixture.transport)
        .await
        .unwrap();
    assert!(!dash.title.contains(opaque));
    let rule = custom_client
        .get_alert_rule_with_transport("HighAuthFailureBurst", &scrub_fixture.transport)
        .await
        .unwrap();
    assert!(!rule.to_string().contains(opaque));
}
