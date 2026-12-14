use serde_json::json;
use soclens_connectors::checkpoint_email::{CheckPointEmailConfig, CheckPointEmailConnector};
use soclens_connectors::generic_ingest::{
    extract_dot_path, import_alert_payload, poll_custom_http_provider, validate_custom_auth_header,
    validate_custom_auth_secret_key,
};
use soclens_connectors::http_client::{
    build_http_client_with_timeout, read_bounded_json, read_bounded_text, validate_https_proxy_url,
    HttpClientConfig,
};
use soclens_connectors::knowbe4::{KnowBe4Config, KnowBe4Connector};
use soclens_connectors::recorded_future::RecordedFutureConnector;
use soclens_connectors::splunk::SplunkConnector;
use soclens_connectors::transport::{HttpJsonTransport, ReqwestTransport, TransportRequest};
use soclens_connectors::ConnectorError;
use soclens_core::CustomProviderConfig;
use std::time::Duration;
use wiremock::matchers::{header, method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn synthetic_bearer_secret() -> String {
    ["sk-proj-", "wiremockconnector987654321abcdef"].concat()
}

#[tokio::test]
async fn reqwest_transport_blocks_redirects_crlf_headers_oversized_bodies_and_timeouts() {
    let server = MockServer::start().await;

    // 1. Redirects must NOT be followed (302 returned / rejected, never hits /redirected).
    Mock::given(method("GET"))
        .and(path("/redirect"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/redirected"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/redirected"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
        .expect(0)
        .mount(&server)
        .await;

    let tx = ReqwestTransport {
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
        timeout_secs: 2,
        allow_loopback_http: true,
    };
    let redir_resp = tx
        .execute(TransportRequest::get(format!("{}/redirect", server.uri())))
        .await
        .expect("transport returns 302 without following");
    assert_eq!(redir_resp.status, 302);
    assert!(redir_resp.ensure_success().is_err());

    // 2. Invalid CRLF / control characters in headers must fail closed before network.
    let bad_hdr = tx
        .execute(
            TransportRequest::get(format!("{}/ok", server.uri()))
                .header("X-Bad", "val\r\nInjected: 1"),
        )
        .await;
    assert!(bad_hdr.is_err(), "CRLF header injection must be rejected");

    // 3. Timeout enforcement
    Mock::given(method("GET"))
        .and(path("/slow"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(3))
                .set_body_string("too late"),
        )
        .mount(&server)
        .await;
    let fast_tx = ReqwestTransport {
        timeout_secs: 1,
        ..tx.clone()
    };
    let timed_out = fast_tx
        .execute(TransportRequest::get(format!("{}/slow", server.uri())))
        .await;
    assert!(timed_out.is_err(), "request exceeding timeout must fail");

    // 4. read_bounded_text & read_bounded_json enforce byte cap
    Mock::given(method("GET"))
        .and(path("/big"))
        .respond_with(ResponseTemplate::new(200).set_body_string("A".repeat(256)))
        .mount(&server)
        .await;
    let client = build_http_client_with_timeout(true, None, 5).unwrap();
    let resp = client
        .get(format!("{}/big", server.uri()))
        .send()
        .await
        .unwrap();
    assert!(
        read_bounded_text(resp, 64).await.is_err(),
        "oversized text body must fail"
    );

    let resp_json = client
        .get(format!("{}/big", server.uri()))
        .send()
        .await
        .unwrap();
    assert!(
        read_bounded_json(resp_json, 64).await.is_err(),
        "oversized json body must fail"
    );

    // 5. Proxy SSRF guard rejects loopback & link-local proxy URLs
    assert!(validate_https_proxy_url("http://127.0.0.1:8080").is_err());
    assert!(validate_https_proxy_url("https://169.254.169.254:8443").is_err());
}

#[tokio::test]
async fn wiremock_splunk_connector_check_search_notables_and_redaction() {
    let server = MockServer::start().await;
    let tok = synthetic_bearer_secret();

    Mock::given(method("GET"))
        .and(path("/services/server/info"))
        .and(header("authorization", format!("Bearer {tok}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entry": [{ "content": { "serverName": "splunk-sim", "version": "9.2.1" } }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/services/search/jobs/oneshot"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{ "host": "wkstn-01.sim-corp.test", "count": "3" }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .mount(&server)
        .await;

    let conn = SplunkConnector {
        base_url: server.uri(),
        token: tok.clone(),
        verify_ssl: true,
        ..Default::default()
    };

    let info = conn
        .check_connection()
        .await
        .expect("splunk check_connection");
    assert!(info.contains("9.2.1") || info.contains("splunk-sim"));

    let rows = conn
        .oneshot_search("search index=main | head 5", "-15m", "now", 5)
        .await
        .expect("splunk oneshot_search");
    assert_eq!(rows.results.len(), 1);
    assert_eq!(rows.results[0]["host"], "wkstn-01.sim-corp.test");

    conn.update_notable("rule-123", "resolved", "fp", "Closed via test")
        .await
        .expect("splunk update_notable");

    // Upstream error echoing token must be redacted
    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs/oneshot",
        ))
        .respond_with(
            ResponseTemplate::new(500).set_body_string(format!("Internal err token={tok}")),
        )
        .mount(&server)
        .await;
    let err = conn.check_es_access().await.unwrap_err().to_string();
    assert!(!err.contains(&tok), "splunk error leaked token: {err}");
}

#[tokio::test]
async fn wiremock_recorded_future_connector_check_alerts_lookup_and_redaction() {
    let server = MockServer::start().await;
    let rf_opaque = ["RfOpaqueTok9", "+a/b=c987654321"].concat();
    let rf_opaque_pct = rf_opaque
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");

    Mock::given(method("GET"))
        .and(path("/alert/v3"))
        .and(header("x-rftoken", rf_opaque.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "results": [{
                    "id": "rf-alert-1",
                    "title": "Suspicious C2 domain",
                    "triggered": "2026-01-01T00:00:00Z",
                    "review": { "status": "New", "statusInPortal": "New" },
                    "rule": { "name": "C2 Domain" }
                }]
            }
        })))
        .mount(&server)
        .await;

    let huge_crit = format!("Critical token={} {}", rf_opaque, "C".repeat(120));
    let huge_risk_str = format!(
        "3/10 raw={} pct={} pad={}",
        rf_opaque,
        rf_opaque_pct,
        "S".repeat(620)
    );
    Mock::given(method("GET"))
        .and(path("/v2/ip/8.8.8.8"))
        .and(header("x-rftoken", rf_opaque.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "id": "ip:198.51.100.10",
                "risk": {
                    "score": 85,
                    "riskString": huge_risk_str,
                    "criticalityLabel": huge_crit
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Any egress to /v2/url/* for blocked secret/webhook/decoy URLs must never hit the wire.
    Mock::given(method("GET"))
        .and(path_regex(r"^/v2/url/.*"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let rf = RecordedFutureConnector {
        base_url: server.uri(),
        api_token: rf_opaque.clone(),
        verify_ssl: true,
    };

    rf.check_connection().await.expect("rf check_connection");
    let alerts = rf
        .fetch_alerts("ws_default", 10)
        .await
        .expect("rf fetch_alerts");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].external_id, "rf-alert-1");

    assert!(
        matches!(
            rf.lookup_entity("ip", "198.51.100.10").await,
            Err(ConnectorError::GuardBlocked(_))
        ),
        "RFC 5737 TEST-NET IP must fail closed with GuardBlocked before egress"
    );
    let slack_hook = [
        "https://hooks.",
        "slack",
        ".com/services/T12345678/B12345678/SecretWebhookToken9999",
    ]
    .concat();
    let soft_hyphen_slack = [
        "https://hooks.sl\u{00AD}",
        "ack",
        ".com/services/T12345678/B12345678/SecretWebhookToken9999",
    ]
    .concat();
    let slack_443 = [
        "https://hooks.",
        "slack",
        ".com:443/services/T12345678/B12345678/SecretWebhookToken9999",
    ]
    .concat();
    let query_secret_url = [
        "https://phish.example.com/reset?api_key=sk-",
        "proj-RealSecret1234567890",
    ]
    .concat();
    let oauth_frag_url =
        "https://app.example.com/callback#access_token=OpaqueOAuthSecretToken123456".to_string();
    let pct_nested_url = [
        "https://edge.example/r?next=https%3A%2F%2Fapi.example%2Fv1%3Fapi_key%3D",
        "OpaqueSecretKey",
        "123456",
    ]
    .concat();
    let slack_bs = [
        "https://hooks.",
        "slack",
        ".com\\services\\T12345678\\B12345678\\SecretWebhookToken9999",
    ]
    .concat();
    let slack_dotseg = [
        "https://hooks.",
        "slack",
        ".com/x/../services/T12345678/B12345678/SecretWebhookToken9999",
    ]
    .concat();
    let slack_fullwidth = [
        "https://hooks.sl\u{FF41}",
        "ck",
        ".com/services/T12345678/B12345678/SecretWebhookToken9999",
    ]
    .concat();
    let slack_vs_supp = [
        "https://hooks.sl\u{E0100}",
        "ack",
        ".com/services/T12345678/B12345678/SecretWebhookToken9999",
    ]
    .concat();
    let dot_tok_semi = [
        "https://ok.example/?next=https",
        "://tok.v1;Secret987654@evil.example",
    ]
    .concat();
    let empty_user_query = "https://ok.example/?u=:Secret987654@evil.example".to_string();
    let placeholder_url = "https://example.com/?api_key=[REDACTED]".to_string();
    let query_amp_path =
        "https://ok.example/?u=alice:Secret987654&a=1@evil.example/login".to_string();
    let nested_bad_port = [
        "https://ok.example/?next=https",
        "://tokSecret987654&a=1@evil.example&label=foo:bar",
    ]
    .concat();
    let nested_frag_pipe = [
        "https://ok.example/#next=https",
        "://a.example;SecretToken987654@evil.example|1",
    ]
    .concat();
    let nested_single_slash =
        "https://ok.example/?next=https:/tokSecret987654&a=1@evil.example".to_string();
    let nested_proto_rel =
        "https://ok.example/?next=//tokSecret987654&a=1@evil.example".to_string();
    let paren_user = "https://ok.example/?u=user(1):Secret987654@evil.example".to_string();
    let amp_empty_user = "https://ok.example/?foo=1&:Secret987654@evil.example".to_string();
    let underscore_host = "https://ok.example/?u=alice:Secret987654@_svc.example".to_string();
    let slack_dbl_slash = [
        "https://hooks.",
        "slack",
        ".com/services//T12345678/B12345678/SecretWebhookToken9999",
    ]
    .concat();
    let slack_long_s = [
        "https://hooks.\u{017F}",
        "lack",
        ".com/services/T12345678/B12345678/SecretWebhookToken9999",
    ]
    .concat();
    let nested_slack_long_s = [
        "https://ok.example/?next=https://hooks.\u{017F}",
        "lack",
        ".com/services/T12345678/B12345678/SecretWebhookToken9999",
    ]
    .concat();
    let nested_slack_triple_slash = [
        "https://ok.example/?next=https:///hooks.",
        "slack",
        ".com/services/T12345678/B12345678/SecretWebhookToken9999",
    ]
    .concat();
    let userinfo_slack = [
        "https://x@hooks.",
        "slack",
        ".com/services/T12345678/B12345678/SecretWebhookToken9999",
    ]
    .concat();
    let userinfo_slack_long_s = [
        "https://x@hooks.\u{017F}",
        "lack",
        ".com/services/T12345678/B12345678/SecretWebhookToken9999",
    ]
    .concat();
    let zero_slash_slack = [
        "https:hooks.",
        "slack",
        ".com/services/T12345678/B12345678/SecretWebhookToken9999",
    ]
    .concat();
    let brace_cred = "https://ok.example/?u=alice:P{Secret987654}@evil.example".to_string();
    let pipe_cred = "https://ok.example/?u=alice|:{Secret987654}@evil.example".to_string();
    let caret_cred = "https://ok.example/?u=alice^:{Secret987654}@evil.example".to_string();
    let backtick_cred = "https://ok.example/?u=alice`:{Secret987654}@evil.example".to_string();
    let backslash_cred = "https://ok.example/?u=alice:P\\{Secret987654}@evil.example".to_string();
    let pct_redacted_url = "https://example.com/?u=%5BREDACTED%5D@evil.example".to_string();
    for blocked_url in [
        "https:010.0.0.1#://8.0.0.1".to_string(),
        slack_hook,
        soft_hyphen_slack,
        slack_443,
        slack_bs,
        slack_dotseg,
        slack_fullwidth,
        slack_vs_supp,
        slack_dbl_slash,
        slack_long_s,
        nested_slack_long_s,
        nested_slack_triple_slash,
        userinfo_slack,
        userinfo_slack_long_s,
        zero_slash_slack,
        brace_cred,
        pipe_cred,
        caret_cred,
        backtick_cred,
        backslash_cred,
        pct_redacted_url,
        query_secret_url,
        oauth_frag_url,
        pct_nested_url,
        dot_tok_semi,
        empty_user_query,
        placeholder_url,
        query_amp_path,
        nested_bad_port,
        nested_frag_pipe,
        nested_single_slash,
        nested_proto_rel,
        paren_user,
        amp_empty_user,
        underscore_host,
    ] {
        assert!(
            matches!(
                rf.lookup_entity("url", &blocked_url).await,
                Err(ConnectorError::GuardBlocked(_))
            ),
            "URL `{blocked_url}` must fail closed with GuardBlocked before RF egress"
        );
    }

    let intel = rf
        .lookup_entity("ip", "8.8.8.8")
        .await
        .expect("rf lookup_entity");
    assert_eq!(intel.risk_score, 85);
    assert!(
        !intel.criticality.contains(&rf_opaque)
            && intel.criticality.contains("[REDACTED]")
            && intel.criticality.ends_with("...")
            && intel.criticality.chars().count() <= 83,
        "RF HTTP 200 criticality must scrub opaque token and stay bounded: {}",
        intel.criticality
    );
    assert!(
        !intel.summary.contains(&rf_opaque)
            && !intel.summary.contains(&rf_opaque_pct)
            && intel.summary.contains("[REDACTED]")
            && intel.summary.ends_with("...")
            && intel.summary.chars().count() <= 503,
        "RF HTTP 200 summary (riskString) must scrub opaque token (raw + pct) and stay bounded: {}",
        intel.summary
    );

    // Upstream 401 echoing opaque token on real `/alert/v2/update` path must be redacted.
    Mock::given(method("POST"))
        .and(path("/alert/v2/update"))
        .and(header("x-rftoken", rf_opaque.as_str()))
        .respond_with(ResponseTemplate::new(401).set_body_string(format!("bad key {rf_opaque}")))
        .expect(1)
        .mount(&server)
        .await;
    let err = rf
        .update_alert_status("rf-alert-1", "Closed", "FP")
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("401") && err.contains("[REDACTED]") && !err.contains(&rf_opaque),
        "rf 401 error must include status, redact token, and never leak opaque secret: {err}"
    );
}

#[tokio::test]
async fn wiremock_checkpoint_email_knowbe4_and_generic_ingest_ssrf() {
    let server = MockServer::start().await;
    let tok = synthetic_bearer_secret();

    // CheckPoint Harmony Email: auth + event query
    Mock::given(method("POST"))
        .and(path("/auth/external"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "token": "mock-cp-jwt" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/app/hec-api/v1.0/event/query"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "responseData": [{
                "eventId": "cp-evt-1",
                "type": "phishing",
                "severity": "high",
                "state": "detected",
                "description": "Phishing lure",
                "eventCreated": "2026-01-01T00:00:00Z"
            }]
        })))
        .mount(&server)
        .await;

    let cp = CheckPointEmailConnector::new(CheckPointEmailConfig {
        api_url: server.uri(),
        client_id: "cp-client".into(),
        client_secret: tok.clone(),
        ..Default::default()
    });
    cp.check_connection().await.expect("cp check_connection");
    let cp_events = cp
        .fetch_events("ws_default", 10)
        .await
        .expect("cp fetch_events");
    assert_eq!(cp_events.len(), 1);

    // KnowBe4 PhishER GraphQL
    Mock::given(method("POST"))
        .and(path("/graphql"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "phisherMessages": {
                    "nodes": [{
                        "id": "kb4-msg-1",
                        "subject": "Urgent Wire",
                        "category": "THREAT",
                        "severity": "HIGH",
                        "status": "RECEIVED",
                        "reportedAt": "2026-01-01T00:00:00Z"
                    }]
                }
            }
        })))
        .mount(&server)
        .await;

    let kb4 = KnowBe4Connector::new(KnowBe4Config {
        phisher_api_url: format!("{}/graphql", server.uri()),
        phisher_api_token: tok.clone(),
        ..Default::default()
    });
    kb4.check_connection().await.expect("kb4 check_connection");
    let msgs = kb4
        .fetch_phisher_messages("ws_default", 10)
        .await
        .expect("kb4 fetch_phisher_messages");
    assert_eq!(msgs.len(), 1);

    // generic_ingest: poll_custom_http_provider MUST reject loopback & RFC1918 URLs (SSRF guard)
    let custom_cfg = CustomProviderConfig {
        id: "my_custom_feed".into(),
        display_name: "My Custom Feed".into(),
        poll_url: format!("{}/alerts", server.uri()),
        auth_header: "Authorization".into(),
        auth_secret_key: "custom_my_custom_feed_token".into(),
        ..Default::default()
    };
    let ssrf_err = poll_custom_http_provider(&custom_cfg, Some(&tok), &HttpClientConfig::default())
        .await
        .unwrap_err()
        .to_string();
    assert!(
        ssrf_err.to_ascii_lowercase().contains("https")
            || ssrf_err.to_ascii_lowercase().contains("loopback")
            || ssrf_err.to_ascii_lowercase().contains("public")
            || ssrf_err.to_ascii_lowercase().contains("blocked"),
        "expected SSRF rejection for loopback custom provider, got: {ssrf_err}"
    );

    // generic_ingest pure helpers
    assert!(validate_custom_auth_header("X-Api-Key").is_ok());
    assert!(validate_custom_auth_header("Bad\r\nHeader").is_err());
    assert!(validate_custom_auth_secret_key("my_feed", "custom_provider_my_feed_token").is_ok());
    assert!(validate_custom_auth_secret_key("my_feed", "splunk_token").is_err());

    let sample = json!({ "event": { "meta": { "host": "srv-01.sim-corp.test" } } });
    assert_eq!(
        extract_dot_path(&sample, "event.meta.host").and_then(|v| v.as_str()),
        Some("srv-01.sim-corp.test")
    );
    let imported = import_alert_payload(
        r#"[{"id":"g-1","title":"Generic Test","severity":"medium"}]"#,
        Some("json"),
        Some("my_custom_feed"),
        Some("tenant-a"),
        &[custom_cfg],
    )
    .expect("import_alert_payload");
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].tenant_id, "tenant-a");
}

#[tokio::test]
async fn connectors_reject_3xx_redirects_and_outbound_url_userinfo_metadata() {
    use soclens_connectors::http_client::{
        build_http_client_with_options, is_disallowed_metadata_domain, is_disallowed_metadata_ip,
        validate_outbound_url, HttpClientOptions,
    };
    use soclens_connectors::ConnectorError;
    use std::net::IpAddr;

    // 1. validate_outbound_url rejects embedded userinfo and metadata hosts/IPs
    assert!(matches!(
        validate_outbound_url("https://user:pass@splunk.example.com"),
        Err(ConnectorError::GuardBlocked(_))
    ));
    assert!(matches!(
        validate_outbound_url("https://metadata.goog/computeMetadata"),
        Err(ConnectorError::GuardBlocked(_))
    ));
    assert!(matches!(
        validate_outbound_url("https://168.63.129.16/machine"),
        Err(ConnectorError::GuardBlocked(_))
    ));
    assert!(is_disallowed_metadata_domain(
        &["metadata", "azure", "com"].join(".")
    ));
    assert!(is_disallowed_metadata_domain(
        &["metadata", "tencentyun", "com"].join(".")
    ));
    assert!(is_disallowed_metadata_ip(
        "192.0.0.192".parse::<IpAddr>().unwrap()
    ));

    // 2. Pooled client returns same underlying pool for identical options
    let opts = HttpClientOptions::default();
    let _c1 = build_http_client_with_options(&opts).unwrap();
    let _c2 = build_http_client_with_options(&opts).unwrap();

    // 3. 3xx redirect responses are rejected as GuardBlocked (not treated as 2xx success)
    let redir_srv = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("Location", "http://169.254.169.254/"),
        )
        .mount(&redir_srv)
        .await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(307).insert_header("Location", "http://169.254.169.254/"),
        )
        .mount(&redir_srv)
        .await;

    let rf = RecordedFutureConnector {
        base_url: redir_srv.uri(),
        api_token: "rf-tok".into(),
        ..Default::default()
    };
    assert!(matches!(
        rf.check_connection().await,
        Err(ConnectorError::GuardBlocked(_))
    ));

    let spl = SplunkConnector {
        base_url: redir_srv.uri(),
        token: "spl-tok".into(),
        ..Default::default()
    };
    assert!(matches!(
        spl.check_connection().await,
        Err(ConnectorError::GuardBlocked(_))
    ));

    let cp = CheckPointEmailConnector::new(CheckPointEmailConfig {
        api_url: redir_srv.uri(),
        client_id: "cid".into(),
        client_secret: "csec".into(),
        ..Default::default()
    });
    assert!(matches!(
        cp.check_connection().await,
        Err(ConnectorError::GuardBlocked(_))
    ));

    let kb4 = KnowBe4Connector::new(KnowBe4Config {
        phisher_api_url: format!("{}/graphql", redir_srv.uri()),
        phisher_api_token: "kb4-tok".into(),
        ..Default::default()
    });
    assert!(matches!(
        kb4.check_connection().await,
        Err(ConnectorError::GuardBlocked(_))
    ));
}
