use serde_json::json;
use soclens_connectors::checkpoint_email::parse_checkpoint_event_to_alert;
use soclens_connectors::email_util::{defang_url_for_display, redact_json_value};
use soclens_connectors::eml_parser::{parse_cef_payload, parse_eml_to_alert, strip_html_safely};
use soclens_connectors::generic_ingest::{
    import_alert_payload, poll_custom_http_provider, validate_custom_auth_header,
    validate_custom_auth_secret_key, HttpClientConfig,
};
use soclens_connectors::http_client::{
    build_ssrf_pinned_client, is_public_ip, validate_public_https_url, validate_resolved_addrs,
};
use soclens_connectors::knowbe4::parse_knowbe4_message_to_alert;
use soclens_core::CustomProviderConfig;
use std::net::{IpAddr, SocketAddr};

#[test]
fn ssrf_url_and_ip_validation_blocks_all_non_public_and_trailing_dot_vectors() {
    for blocked_url in [
        "",
        "http://api.acme.example/events",
        "https://user:pass@api.acme.example/events",
        "https://localhost/events",
        "https://localhost./events",
        "https://sub.localhost./events",
        "https://metadata./latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://service.local/api",
        "https://internal-service/events",
        "https://127.0.0.1/events",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/api",
        "https://172.16.0.5/api",
        "https://192.168.1.10/api",
        "https://100.64.0.1/api",
        "https://0.0.0.0/api",
        "https://0.1.2.3/api",
        "https://198.18.0.1/api",
        "https://240.0.0.1/api",
        "https://192.0.2.10/api",
        "https://198.51.100.10/api",
        "https://203.0.113.10/api",
        "https://2130706433/events",
        "https://[::1]/events",
        "https://[::]/events",
        "https://[fc00::1]/events",
        "https://[fe80::1]/events",
        "https://[fec0::1]/events",
        "https://[64:ff9b::169.254.169.254]/events",
        "https://[::ffff:127.0.0.1]/events",
        "https://[::ffff:169.254.169.254]/events",
        "https://[::127.0.0.1]/events",
    ] {
        assert!(
            validate_public_https_url(blocked_url).is_err(),
            "Expected SSRF validation to block '{blocked_url}'"
        );
    }

    assert!(validate_public_https_url("https://api.acme.example/v2/alerts").is_ok());
    assert!(is_public_ip("1.1.1.1".parse::<IpAddr>().unwrap()));
    assert!(is_public_ip(
        "2606:4700:4700::1111".parse::<IpAddr>().unwrap()
    ));

    // DNS pinning guard fails closed on empty, private, or mixed public+private resolutions
    let pub_addr: SocketAddr = "1.1.1.1:443".parse().unwrap();
    let priv_addr: SocketAddr = "169.254.169.254:443".parse().unwrap();
    let loop_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
    assert!(validate_resolved_addrs("api.acme.example", &[]).is_err());
    assert!(validate_resolved_addrs("api.acme.example", &[priv_addr]).is_err());
    assert!(validate_resolved_addrs("api.acme.example", &[pub_addr, loop_addr]).is_err());
    assert_eq!(
        validate_resolved_addrs("api.acme.example", &[pub_addr]).unwrap(),
        vec![pub_addr]
    );
}

#[tokio::test]
async fn poll_custom_http_provider_rejects_ssrf_urls_forbidden_headers_and_unscoped_keys() {
    let http_cfg = HttpClientConfig::default();

    for bad_url in [
        "https://localhost./events",
        "https://169.254.169.254/",
        "https://[::ffff:127.0.0.1]/",
        "http://api.acme.example/events",
    ] {
        assert!(
            build_ssrf_pinned_client(bad_url, &http_cfg).await.is_err(),
            "Expected build_ssrf_pinned_client to reject '{bad_url}'"
        );
        let cfg = CustomProviderConfig {
            id: "acme_feed".into(),
            poll_url: bad_url.into(),
            ..Default::default()
        };
        assert!(
            poll_custom_http_provider(&cfg, None, &http_cfg)
                .await
                .is_err(),
            "Expected poll_custom_http_provider to reject '{bad_url}'"
        );
    }

    for bad_header in [
        "Host",
        "cookie",
        "Content-Length",
        "Transfer-Encoding",
        "Proxy-Authorization",
        "X-Bad\r\nInjected",
    ] {
        assert!(
            validate_custom_auth_header(bad_header).is_err(),
            "Expected forbidden auth_header '{bad_header}' to fail"
        );
        let cfg = CustomProviderConfig {
            id: "acme_feed".into(),
            poll_url: "https://api.acme.example/v1/alerts".into(),
            auth_header: bad_header.into(),
            auth_secret_key: "custom_provider_acme_feed_token".into(),
            ..Default::default()
        };
        let err = poll_custom_http_provider(&cfg, Some("synthetic_tok"), &http_cfg)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("forbidden") || err.contains("valid HTTP header"),
            "Unexpected error for '{bad_header}': {err}"
        );
    }

    // Reject built-in or cross-provider secret keys at connector boundary too
    for bad_key in [
        "splunk_token",
        "s1_token",
        "rf_llm_api_key",
        "custom_provider_other_token",
        "custom_provider_acme_feed_",
    ] {
        assert!(
            validate_custom_auth_secret_key("acme_feed", bad_key).is_err(),
            "Expected unnamespaced secret key '{bad_key}' to be rejected"
        );
    }
    assert!(validate_custom_auth_secret_key("acme_feed", "custom_provider_acme_feed_api").is_ok());
}

#[test]
fn unverified_x_phish_test_header_never_marks_eml_or_knowbe4_as_simulated_phish() {
    let raw_eml = concat!(
        "From: CEO <ceo@lookalike.example>\r\n",
        "To: victim@acme.example\r\n",
        "Subject: Urgent Wire\r\n",
        "X-PHISH-TEST: 1\r\n",
        "Authentication-Results: mx.acme.example; spf=fail; dkim=none; dmarc=fail\r\n\r\n",
        "Click https://evil-phish.example/login immediately."
    );
    let eml_alert = parse_eml_to_alert(raw_eml, None, "ws_default");
    let eml_ev = eml_alert.evidence.as_ref().unwrap();
    let eml_email = eml_ev.email.as_ref().unwrap();
    assert!(!eml_email.is_simulated_phish);
    assert_eq!(eml_alert.severity, "high");
    assert!(eml_ev
        .facts
        .iter()
        .any(|f| f.label == "unverified_phish_test_header"));

    // KnowBe4 payload with attacker-spoofed header & tag, WITHOUT explicit isSimulatedPhish: true
    let kb_spoof = json!({
        "id": "kb-spoof-1",
        "tenantId": "acme-corp",
        "subject": "Reset Password Now",
        "from": "IT <it@phish-spoof.example>",
        "reportedBy": "user@acme.example",
        "severity": "high",
        "headers": [
            { "header": "X-PHISH-TEST", "data": "1" },
            { "header": "Authentication-Results", "data": "spf=fail; dkim=none; dmarc=fail" }
        ],
        "tags": [{ "name": "knowbe4_simulated" }]
    });
    let kb_alert = parse_knowbe4_message_to_alert(&kb_spoof, "ws_default");
    let kb_ev = kb_alert.evidence.as_ref().unwrap();
    assert!(!kb_ev.email.as_ref().unwrap().is_simulated_phish);
    assert_eq!(kb_alert.severity, "high");
    assert!(kb_ev
        .facts
        .iter()
        .any(|f| f.label == "unverified_phish_test_header"));
}

#[test]
fn redacts_folded_eml_headers_url_query_secrets_cef_and_raw_json() {
    let bearer_secret = "folded_secret_token_9876543210abcdef";
    let apikey_secret = "x_api_secret_value_1234567890abcdef";
    let query_secret = "query_access_secret_abcdef1234567890";
    let sk_secret = ["sk-proj-", "abcdefghijklmnopqrstuvwxyz123456"].concat();

    let folded_eml = format!(
        "From: Billing <billing@acme.example>\r\n\
         To: ap@acme.example\r\n\
         Subject: Invoice\r\n\
         Authorization: Bearer\r\n {bearer_secret}\r\n\
         X-Api-Key:\r\n {apikey_secret}\r\n\r\n\
         Please review https://evil-portal.example/doc?access_token={query_secret} and {sk_secret}"
    );
    let eml_alert = parse_eml_to_alert(&folded_eml, None, "ws_default");
    let eml_email = eml_alert.evidence.as_ref().unwrap().email.as_ref().unwrap();

    let hdr_dump = format!("{:?}", eml_email.headers);
    assert!(
        !hdr_dump.contains(bearer_secret),
        "Folded Bearer secret leaked in headers: {hdr_dump}"
    );
    assert!(
        !hdr_dump.contains(apikey_secret),
        "Folded X-Api-Key secret leaked in headers: {hdr_dump}"
    );
    assert!(!eml_email.body_preview.contains(query_secret));
    assert!(!eml_email.body_preview.contains(&sk_secret));
    assert_eq!(eml_email.links.len(), 1);
    assert!(
        !eml_email.links[0].display_url.contains(query_secret),
        "Query token secret leaked in email link display_url: {}",
        eml_email.links[0].display_url
    );
    assert!(eml_email.links[0].display_url.contains("[REDACTED]"));

    // CEF title and extensions redaction
    let cef = format!(
        "CEF:0|Acme|FW|1.0|42|Leak {sk_secret}|8|src=192.0.2.5 msg=Bearer {bearer_secret} x_api_key=https://a.example/x?token={query_secret}"
    );
    let cef_items = parse_cef_payload(&cef, None, "ws_default").unwrap();
    let cef_json = cef_items[0].raw_json.to_string();
    assert!(!cef_items[0].title.contains(&sk_secret));
    assert!(!cef_json.contains(bearer_secret));
    assert!(!cef_json.contains(query_secret));

    // raw_json redaction across Check Point, KnowBe4, and generic_ingest
    let cp = parse_checkpoint_event_to_alert(
        &json!({
            "eventId": "cp-sec-1",
            "entityPayload": {
                "fromEmail": "a@phish.example",
                "subject": format!("Alert {sk_secret}"),
                "client_secret": "very_secret_oauth_value_99999",
                "headers": [["Authorization", format!("Bearer {bearer_secret}")]],
                "links": [{"url": format!("https://phish.example/a?token={query_secret}")}]
            }
        }),
        "ws_default",
    );
    let cp_raw = cp.raw_json.to_string();
    assert!(!cp_raw.contains("very_secret_oauth_value_99999"));
    assert!(!cp_raw.contains(bearer_secret));
    assert!(!cp_raw.contains(query_secret));
    assert!(!cp_raw.contains(&sk_secret));
    assert!(!cp.evidence.unwrap().email.unwrap().links[0]
        .display_url
        .contains(query_secret));

    let kb = parse_knowbe4_message_to_alert(
        &json!({
            "id": "kb-sec-1",
            "from": "a@phish.example",
            "reportedBy": "u@acme.example",
            "subject": "Subj",
            "password": "super_secret_password_12345",
            "headers": [{"header": "X-Api-Key", "data": apikey_secret}]
        }),
        "ws_default",
    );
    let kb_raw = kb.raw_json.to_string();
    assert!(!kb_raw.contains("super_secret_password_12345"));
    assert!(!kb_raw.contains(apikey_secret));

    let generic_payload = json!({
        "id": "g-sec-1",
        "title": format!("Rule {sk_secret}"),
        "summary": format!("Saw Bearer {bearer_secret}"),
        "api_key": "generic_secret_api_key_123456"
    })
    .to_string();
    let gen_items = import_alert_payload(&generic_payload, Some("json"), None, None, &[]).unwrap();
    assert!(!gen_items[0].title.contains(&sk_secret));
    assert!(!gen_items[0]
        .raw_json
        .to_string()
        .contains("generic_secret_api_key_123456"));
    assert!(
        !redact_json_value(&json!({"access_token": "tok_secret_value_123456"}))
            .to_string()
            .contains("tok_secret_value_123456")
    );
}

#[test]
fn html_stripping_and_url_defanging_handle_malformed_and_case_insensitive_inputs() {
    let dirty_html = "<p>Hello</p><script>alert(1)</script ><style>body{color:red}</style\t><script>unclosed_xss()<img src=x onerror=1";
    let stripped = strip_html_safely(dirty_html);
    assert_eq!(stripped, "Hello");
    assert!(!stripped.contains("alert"));
    assert!(!stripped.contains("unclosed_xss"));
    assert!(!stripped.contains("onerror"));

    let entity_smuggle = "&lt;script&gt;alert(1)&lt;/script&gt;";
    let after = strip_html_safely(entity_smuggle);
    assert!(
        !after.contains("<script>"),
        "strip_html_safely must not decode &lt;/&gt; into raw HTML tags: {after}"
    );

    assert_eq!(
        defang_url_for_display("HTTPS://EVIL.EXAMPLE/Auth"),
        "hxxps://EVIL.EXAMPLE/Auth"
    );
    assert_eq!(
        defang_url_for_display("HtTp://evil.example/dl"),
        "hxxp://evil.example/dl"
    );
    assert_eq!(
        defang_url_for_display("javascript:alert(1)"),
        "[blocked-scheme]:alert(1)"
    );
    assert_eq!(
        defang_url_for_display("JaVaScRiPt:alert(1)"),
        "[blocked-scheme]:alert(1)"
    );
    assert_eq!(
        defang_url_for_display("java\tscript:alert(1)"),
        "[blocked-scheme]:alert(1)"
    );
    assert_eq!(
        defang_url_for_display("DATA:text/html,<script>1</script>"),
        "[blocked-scheme]:text/html,<script>1</script>"
    );
    assert_eq!(
        defang_url_for_display("VbScript:msgbox(1)"),
        "[blocked-scheme]:msgbox(1)"
    );
}
