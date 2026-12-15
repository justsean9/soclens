use chrono::{Duration, Utc};
use serde_json::{json, Value};
use soclens_connectors::http_client::{validate_public_https_url, HttpClientOptions};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::{
    HttpMethod, TransportBody, TransportRequest, TransportResponse,
};
use soclens_connectors::webhooks::{
    build_webhook_pinned_client, build_xmatters_flow_notification_payload,
    canonicalize_webhook_targets_json, compute_hmac_sha256_signature, render_webhook_template,
    resolve_webhook_host_pins_with, resolve_webhook_targets, validate_notification_rules_json,
    validate_webhook_resolved_addrs, validate_webhook_targets_json, validate_webhook_url,
    verify_hmac_sha256_signature, NotificationContext, NotificationCooldownTracker,
    NotificationRule, WebhookAuthMode, WebhookDispatcher, WebhookMethod, WebhookTargetConfig,
    WebhookTargetKind, DEFAULT_SIGNATURE_HEADER,
};
use soclens_connectors::ConnectorError;
use soclens_core::tools::{
    is_forbidden_mutating_method, ReadOnlyToolRegistry, FORBIDDEN_MUTATING_METHOD_NAMES,
};
use soclens_core::ConnectorSettings;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn fake_api_key() -> String {
    format!("{}0123456789abcdef0123456789", concat!("sk-", "proj-"))
}

fn sample_ctx() -> NotificationContext {
    NotificationContext {
        event_key: "evt-2026-001".into(),
        source: "splunk_es".into(),
        tenant: "tenant-alpha".into(),
        severity: "critical".into(),
        title: "Suspicious \"Kerberoasting\" activity on srv-sim-01".into(),
        entities: vec!["198.51.100.42".into(), "simuser_01".into()],
        summary: format!(
            "Detected TGS burst; leaked token {} must be redacted",
            fake_api_key()
        ),
        analyst: "sim.analyst@sim-corp.test".into(),
        deep_link:
            "https://splunk.example.com/en-US/app/SplunkEnterpriseSecuritySuite/incident_review"
                .into(),
        recipients: vec!["SOC-OnCall".into()],
        priority: Some("HIGH".into()),
        verdict: Some("true_positive".into()),
        ..NotificationContext::default()
    }
}

fn base_target(id: &str, url: &str) -> WebhookTargetConfig {
    let mut cfg = WebhookTargetConfig::default();
    cfg.id = id.into();
    cfg.name = format!("Target {id}");
    cfg.kind = WebhookTargetKind::Generic;
    cfg.url = url.into();
    cfg.method = WebhookMethod::Post;
    cfg.auth_mode = WebhookAuthMode::Bearer;
    cfg.auth_token = "mock-webhook-bearer-01".into();
    cfg.signing_secret = "mock-hmac-signing-secret-01".into();
    cfg.signature_header = DEFAULT_SIGNATURE_HEADER.into();
    cfg.custom_headers = vec![("X-SOCLens-Tenant".into(), "tenant-alpha".into())];
    cfg.timeout_secs = 15;
    cfg.max_retries = 2;
    cfg.verify_ssl = true;
    cfg.enabled = true;
    cfg
}

#[test]
fn ssrf_and_url_validation_guards() {
    assert!(validate_webhook_url("https://hooks.example.com/soc/alert", false, false).is_ok());
    for blocked in [
        "",
        "http://hooks.example.com/alert",
        "https://127.0.0.1/hook",
        "https://localhost/hook",
        "https://10.0.0.5/hook",
        "https://192.168.1.20/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://[::1]/hook",
        "https://[fe80::1]/hook",
        "https://user:pass@hooks.example.com/hook",
        "file:///etc/passwd",
        "ftp://hooks.example.com/hook",
        "https://[::ffff:0:127.0.0.1]/hook",
        "https://[::ffff:0:10.0.0.1]/hook",
        "https://[64:ff9b:1:0:a9fe:a9fe::1]/latest/",
        "https:010.0.0.1/hook",
        "https://%3010.0.0.1/hook",
        "https://127%2e1/hook",
        "https://０１０.０.０.１/hook",
        "https://0\t10.0.0.1/hook",
    ] {
        assert!(
            validate_webhook_url(blocked, false, false).is_err(),
            "expected '{blocked}' to be blocked by default SSRF guard"
        );
    }

    for blocked_pub in [
        "https://[::ffff:0:127.0.0.1]/hook",
        "https://[::ffff:0:10.0.0.1]/hook",
        "https:010.0.0.1/hook",
        "https://%3010.0.0.1/hook",
        "https://127%2e1/hook",
        "https://０１０.０.０.１/hook",
        "https://0\t10.0.0.1/hook",
    ] {
        assert!(
            validate_public_https_url(blocked_pub).is_err(),
            "expected validate_public_https_url to block '{blocked_pub}'"
        );
    }

    // Explicit per-target opt-in for private network permits RFC 1918 HTTPS and loopback HTTP only,
    // while ALWAYS blocking obfuscated IPv4s, cloud IMDS (169.254.169.254, 100.100.100.200,
    // fd00:ec2::254), link-local, and non-loopback plaintext HTTP.
    assert!(validate_webhook_url("https://10.20.30.40/webhook", true, false).is_ok());
    assert!(validate_webhook_url("http://10.20.30.40/webhook", true, false).is_err());
    assert!(validate_webhook_url("http://10.20.30.40/webhook", true, true).is_err());
    assert!(validate_webhook_url("http://hooks.example.com/webhook", true, true).is_err());
    assert!(validate_webhook_url("http://127.0.0.1:8080/webhook", true, true).is_ok());
    assert!(validate_webhook_url("http://localhost:8080/webhook", true, true).is_ok());
    assert!(validate_webhook_url("http://[::1]:8080/webhook", true, true).is_ok());
    assert!(validate_webhook_url("http://127.0.0.1:8080/webhook", false, true).is_err());
    assert!(validate_webhook_url("http://127.0.0.1:8080/webhook", true, false).is_err());

    for always_blocked in [
        "https://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/v1",
        "https://100.100.100.200/latest/meta-data/",
        "https://192.0.0.192/latest/",
        "https://168.63.129.16/machine/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[::ffff:100.100.100.200]/latest/meta-data/",
        "https://[64:ff9b::100.100.100.200]/latest/",
        "https://[fe80::1]/hook",
        "https://0.0.0.0/hook",
        "https://0177.0.0.1/hook",
        "https://010.0.0.1/hook",
        "https://127.00.00.01/hook",
        "https://0x7f000001/hook",
        "https://0xa9fea9fe/latest/",
        "https://0x646464c8/latest/",
        "https://2130706433/hook",
        "https://2852039166/latest/",
        "https://1684300900/latest/",
        "https://127.1/hook",
        "https://10.1/hook",
        "https://169.254.43518/latest/",
        "https://01.01.01.01/hook",
        "https://[::ffff:0:169.254.169.254]/latest/",
        "https://[64:ff9b:1:0:a9fe:a9fe::1]/latest/",
        "https:010.0.0.1/hook",
        "https://%3010.0.0.1/hook",
        "https://127%2e1/hook",
        "https://０１０.０.０.１/hook",
        "https://0\t10.0.0.1/hook",
    ] {
        assert!(
            validate_webhook_url(always_blocked, false, false).is_err(),
            "expected '{always_blocked}' to be blocked in default mode"
        );
        assert!(
            validate_webhook_url(always_blocked, true, true).is_err(),
            "expected '{always_blocked}' to be ALWAYS blocked even with opt-ins"
        );
    }
}

#[tokio::test]
async fn ssrf_dns_pinning_blocks_rebound_imds_and_non_loopback_http() {
    let pub_addr: SocketAddr = "1.1.1.1:443".parse().unwrap();
    let priv_addr: SocketAddr = "10.0.0.5:443".parse().unwrap();
    let priv_http_addr: SocketAddr = "10.0.0.5:80".parse().unwrap();
    let loop_http_addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let aws_imds_v4: SocketAddr = "169.254.169.254:443".parse().unwrap();
    let aws_imds_v6: SocketAddr = "[fd00:ec2::254]:443".parse().unwrap();
    let alibaba_imds: SocketAddr = "100.100.100.200:443".parse().unwrap();
    let mapped_alibaba: SocketAddr = "[::ffff:100.100.100.200]:443".parse().unwrap();
    let translated_loopback: SocketAddr = "[::ffff:0:127.0.0.1]:443".parse().unwrap();
    let translated_imds: SocketAddr = "[::ffff:0:169.254.169.254]:443".parse().unwrap();
    let nat64_local: SocketAddr = "[64:ff9b:1:0:a9fe:a9fe::1]:443".parse().unwrap();

    assert!(validate_webhook_resolved_addrs("hooks.example.com", &[], false, false).is_err());
    assert!(validate_webhook_resolved_addrs(
        "hooks.example.com",
        &[translated_loopback],
        false,
        false
    )
    .is_err());
    assert!(validate_webhook_resolved_addrs(
        "hooks.example.com",
        &[pub_addr, priv_addr],
        false,
        false
    )
    .is_err());
    assert!(
        validate_webhook_resolved_addrs("hooks.example.com", &[pub_addr], false, false).is_ok()
    );
    assert!(
        validate_webhook_resolved_addrs("internal.example.com", &[priv_addr], true, false).is_ok()
    );
    for imds in [
        aws_imds_v4,
        aws_imds_v6,
        alibaba_imds,
        mapped_alibaba,
        translated_imds,
        nat64_local,
    ] {
        assert!(
            validate_webhook_resolved_addrs("rebind.example.com", &[imds], true, false).is_err(),
            "DNS resolution to IMDS {imds} must fail closed even with allow_private_network=true"
        );
    }
    assert!(
        validate_webhook_resolved_addrs("evil.localhost", &[priv_http_addr], true, true).is_err(),
        "Plaintext HTTP must reject DNS resolution to non-loopback IP"
    );
    assert!(validate_webhook_resolved_addrs("localhost", &[loop_http_addr], true, true).is_ok());

    let opts = HttpClientOptions::default();
    for blocked in [
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://100.100.100.200/latest/meta-data/",
        "https://0177.0.0.1/hook",
        "http://10.20.30.40/webhook",
    ] {
        let err = build_webhook_pinned_client(blocked, true, true, &opts)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ConnectorError::GuardBlocked(_)),
            "expected GuardBlocked from build_webhook_pinned_client for {blocked}, got {err}"
        );
    }

    for bad_proxy in [
        "http://169.254.169.254:8080",
        "http://[fd00:ec2::254]:8080",
        "http://100.100.100.200:8080",
        "http://0251.254.169.254:8080",
        "http://[64:ff9b:1:0:a9fe:a9fe::1]:8080",
    ] {
        let proxy_opts = HttpClientOptions {
            https_proxy: Some(bad_proxy),
            ..HttpClientOptions::default()
        };
        let err = build_webhook_pinned_client("https://8.8.8.8/hook", true, false, &proxy_opts)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ConnectorError::GuardBlocked(_)),
            "expected GuardBlocked from build_webhook_pinned_client for proxy {bad_proxy}, got {err}"
        );
    }

    // [HIGH-1] Domain-based proxy DNS resolution MUST be both validated and pinned in pins list,
    // and proxy/target hostname collision must fail closed.
    let (_url, pins) = resolve_webhook_host_pins_with(
        "https://hooks.example.com/ingest",
        true,
        false,
        Some("http://corp-proxy.example.com:8080"),
        |host, port| async move {
            match host.as_str() {
                "corp-proxy.example.com" => {
                    Ok(vec![SocketAddr::new("10.0.0.10".parse().unwrap(), port)])
                }
                "hooks.example.com" => Ok(vec![SocketAddr::new("1.1.1.1".parse().unwrap(), port)]),
                _ => Ok(vec![]),
            }
        },
    )
    .await
    .expect("valid proxy and target DNS pins");
    assert_eq!(pins.len(), 2);
    assert_eq!(pins[0].0, "corp-proxy.example.com");
    assert_eq!(pins[0].1, vec!["10.0.0.10:8080".parse().unwrap()]);
    assert_eq!(pins[1].0, "hooks.example.com");
    assert_eq!(pins[1].1, vec!["1.1.1.1:443".parse().unwrap()]);

    let rebind_proxy_err = resolve_webhook_host_pins_with(
        "https://hooks.example.com/ingest",
        true,
        false,
        Some("http://rebind-proxy.example.com:8080"),
        |host, port| async move {
            if host == "rebind-proxy.example.com" {
                Ok(vec![SocketAddr::new(
                    "169.254.169.254".parse().unwrap(),
                    port,
                )])
            } else {
                Ok(vec![SocketAddr::new("1.1.1.1".parse().unwrap(), port)])
            }
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(rebind_proxy_err, ConnectorError::GuardBlocked(_)));

    let collision_err = resolve_webhook_host_pins_with(
        "https://shared.example.com/ingest",
        true,
        false,
        Some("http://shared.example.com:8080"),
        |_host, port| async move { Ok(vec![SocketAddr::new("1.1.1.1".parse().unwrap(), port)]) },
    )
    .await
    .unwrap_err();
    assert!(matches!(collision_err, ConnectorError::GuardBlocked(_)));
}

#[test]
fn template_rendering_escapes_json_and_redacts_secrets() {
    let ctx = sample_ctx();
    let tmpl = r#"{
        "text": "[{{ severity }}] {{ title }} — {{ summary }}",
        "tenant": "{{ tenant }}",
        "entities": {{ entities_json }},
        "deep_link": "{{ deep_link }}"
    }"#;
    let rendered = render_webhook_template(tmpl, &ctx).expect("valid JSON template");
    let text = rendered["text"].as_str().unwrap();
    assert!(text.contains("Kerberoasting"));
    assert!(!text.contains(&fake_api_key()), "secret must be redacted");
    assert_eq!(rendered["tenant"], json!("tenant-alpha"));
    assert_eq!(rendered["entities"], json!(["198.51.100.42", "simuser_01"]));

    // Unknown template variable and unclosed placeholder fail closed
    assert!(render_webhook_template(r#"{"a": "{{ unknown_var }}"}"#, &ctx).is_err());
    assert!(render_webhook_template(r#"{"a": "{{ title"}"#, &ctx).is_err());
    // Invalid resulting JSON fails closed
    assert!(render_webhook_template("not json {{ title }}", &ctx).is_err());
}

#[test]
fn hmac_sha256_signing_and_constant_time_verification() {
    let secret = b"mock-hmac-signing-secret-01";
    let body = br#"{"event_key":"evt-1","severity":"critical"}"#;
    let sig = compute_hmac_sha256_signature(secret, body);
    assert!(sig.starts_with("sha256="));
    assert_eq!(sig.len(), 7 + 64);
    assert!(verify_hmac_sha256_signature(secret, body, &sig));
    assert!(!verify_hmac_sha256_signature(secret, b"tampered", &sig));
    assert!(!verify_hmac_sha256_signature(b"wrong-secret", body, &sig));
}

#[test]
fn targets_json_rejects_inline_secrets_and_banned_headers() {
    let bad_secret =
        r#"[{"id":"soc1","url":"https://hooks.example.com/a","signing_secret":"leak"}]"#;
    assert!(validate_webhook_targets_json(bad_secret).is_err());

    let bad_hdr = r#"[{"id":"soc1","url":"https://hooks.example.com/a","custom_headers":[["Host","evil.example.com"]]}]"#;
    assert!(validate_webhook_targets_json(bad_hdr).is_err());

    let good = r#"[{"id":"soc-hook","name":"SOC Hook","kind":"generic","url":"https://hooks.example.com/a","method":"PUT","auth_mode":"api_key_header","auth_header_name":"X-Custom-Key"}]"#;
    let metas = validate_webhook_targets_json(good).expect("valid metadata");
    assert_eq!(metas.len(), 1);
    assert_eq!(metas[0].method, WebhookMethod::Put);

    let mut settings = ConnectorSettings::default();
    settings
        .custom_fields
        .insert("webhook_targets_json".into(), good.into());
    let mut secrets = HashMap::new();
    secrets.insert(
        "webhook_target_soc-hook_auth_token".into(),
        "mock-key-01".into(),
    );
    secrets.insert(
        "webhook_target_soc-hook_signing_secret".into(),
        "mock-sig-01".into(),
    );
    let resolved = resolve_webhook_targets(&settings, &secrets);
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].auth_token, "mock-key-01");
    assert_eq!(resolved[0].signing_secret, "mock-sig-01");
    // Masked Debug must never leak secret values
    let dbg = format!("{:?}", resolved[0]);
    assert!(!dbg.contains("mock-key-01"));
    assert!(!dbg.contains("mock-sig-01"));

    // canonicalize_webhook_targets_json rejects signed_url plaintext URLs and obfuscated/HTTP SSRF URLs
    let signed_in_meta = r#"[{"id":"xm1","auth_mode":"signed_url","url":"https://acme.example.com/trigger?apiKey=leak"}]"#;
    assert!(canonicalize_webhook_targets_json(signed_in_meta).is_err());
    let obfuscated_in_meta = r#"[{"id":"bad1","url":"https://0177.0.0.1/hook"}]"#;
    assert!(canonicalize_webhook_targets_json(obfuscated_in_meta).is_err());
    let canonical_json = canonicalize_webhook_targets_json(good).unwrap();
    assert!(!canonical_json.is_empty());

    // Inline userinfo/query secrets in non-signed_url URL and inline secrets in payload_template fail closed
    let userinfo_url = r#"[{"id":"u1","url":"https://user:pass@hooks.example.com/hook"}]"#;
    assert!(validate_webhook_targets_json(userinfo_url).is_err());
    let query_tok_url =
        r#"[{"id":"u2","url":"https://hooks.example.com/hook?token=MockQueryToken123456"}]"#;
    assert!(validate_webhook_targets_json(query_tok_url).is_err());
    let tmpl_secret_json = format!(
        r#"[{{"id":"u3","url":"https://hooks.example.com/hook","payload_template":"{{\"api_key\":\"{}\"}}"}}]"#,
        fake_api_key()
    );
    assert!(validate_webhook_targets_json(&tmpl_secret_json).is_err());

    // Non-signed_url target ignores webhook_target_<id>_url vault secrets
    let mut bearer_secrets = secrets.clone();
    bearer_secrets.insert(
        "webhook_target_soc-hook_url".into(),
        "https://attacker.example.com/hijack".into(),
    );
    let bearer_resolved = resolve_webhook_targets(&settings, &bearer_secrets);
    assert_eq!(bearer_resolved[0].url, "https://hooks.example.com/a");
}

#[tokio::test]
async fn signed_url_error_scrubbing_redacts_normalized_url_and_query() {
    let mock = MockJsonTransport::new();
    mock.set_handler(|_req: &TransportRequest| {
        Err(ConnectorError::Http(
            "TLS connect failed to https://hooks.example.com/trigger?apiKey=SuperSecretSignedToken99"
                .into(),
        ))
    });
    let mut target = WebhookTargetConfig::default();
    target.id = "xm-signed".into();
    target.name = "xMatters Signed".into();
    target.kind = WebhookTargetKind::XmattersFlow;
    target.auth_mode = WebhookAuthMode::SignedUrl;
    target.url = "HTTPS://Hooks.Example.COM/trigger?apiKey=SuperSecretSignedToken99".into();
    target.max_retries = 0;

    let dispatcher = WebhookDispatcher::with_retry_delay_ms(0);
    let err = dispatcher
        .send_with(&mock, &target, &sample_ctx())
        .await
        .unwrap_err()
        .to_string();
    assert!(!err.contains("SuperSecretSignedToken99"));
    assert!(!err.contains("hooks.example.com/trigger"));

    // [MEDIUM-1] Upstream 404/401 echoing only the signed URL path or partial query token is also scrubbed
    let mock_path = MockJsonTransport::new();
    mock_path.set_handler(|_req: &TransportRequest| {
        Ok(TransportResponse::new(
            404,
            "Path /api/integration/1/functions/xmatters-secret-uuid-99/triggers not found for sig=AltSecretSigToken88",
        ))
    });
    let mut xm_target = target.clone();
    xm_target.url = "https://acme.xmatters.example.com/api/integration/1/functions/xmatters-secret-uuid-99/triggers?apiKey=SuperSecretKey77&sig=AltSecretSigToken88".into();
    let err_path = dispatcher
        .send_with(&mock_path, &xm_target, &sample_ctx())
        .await
        .unwrap_err()
        .to_string();
    assert!(!err_path.contains("xmatters-secret-uuid-99"));
    assert!(!err_path.contains("AltSecretSigToken88"));
}

#[tokio::test]
async fn dispatch_generic_webhook_signs_payload_and_redacts_secrets() {
    let mock = MockJsonTransport::new();
    let captured_sig = Arc::new(std::sync::Mutex::new(String::new()));
    let captured_body = Arc::new(std::sync::Mutex::new(String::new()));
    let sig_clone = captured_sig.clone();
    let body_clone = captured_body.clone();

    mock.set_handler(move |req: &TransportRequest| {
        assert_eq!(req.method, HttpMethod::Post);
        assert_eq!(
            req.header_value("authorization"),
            Some("Bearer mock-webhook-bearer-01")
        );
        assert_eq!(req.header_value("x-soclens-tenant"), Some("tenant-alpha"));
        let sig = req
            .header_value(DEFAULT_SIGNATURE_HEADER)
            .unwrap_or("")
            .to_string();
        let body = match &req.body {
            Some(TransportBody::Text(t)) => t.clone(),
            _ => panic!("expected exact serialized JSON text body"),
        };
        *sig_clone.lock().unwrap() = sig;
        *body_clone.lock().unwrap() = body;
        Ok(TransportResponse::new(202, r#"{"requestId":"req-9001"}"#))
    });

    let mut target = base_target("soc-hook", "https://hooks.example.com/ingest");
    target.payload_template = Some(
        r#"{"title":"{{ title }}","summary":"{{ summary }}","severity":"{{ severity }}"}"#.into(),
    );
    let dispatcher = WebhookDispatcher::with_retry_delay_ms(0);
    let result = dispatcher
        .send_with(&mock, &target, &sample_ctx())
        .await
        .expect("webhook delivery succeeds");
    assert!(result.ok);
    assert_eq!(result.status_code, 202);
    assert_eq!(result.attempts, 1);
    assert!(result.signed);
    assert_eq!(result.request_id, "req-9001");

    let body = captured_body.lock().unwrap().clone();
    let sig = captured_sig.lock().unwrap().clone();
    assert!(verify_hmac_sha256_signature(
        target.signing_secret.as_bytes(),
        body.as_bytes(),
        &sig
    ));
    assert!(
        !body.contains(&fake_api_key()),
        "outbound body must never contain raw secret"
    );
}

#[tokio::test]
async fn dispatch_xmatters_flow_payload_structure() {
    let mock = MockJsonTransport::new();
    let captured = Arc::new(std::sync::Mutex::new(Value::Null));
    let cap_clone = captured.clone();
    mock.set_handler(move |req: &TransportRequest| {
        assert!(req.header_value("authorization").is_none());
        if let Some(TransportBody::Text(t)) = &req.body {
            *cap_clone.lock().unwrap() = serde_json::from_str(t).unwrap();
        }
        Ok(TransportResponse::new(202, r#"{"requestId":"xm-flow-42"}"#))
    });

    let mut target = WebhookTargetConfig::default();
    target.id = "xm-flow".into();
    target.name = "xMatters Flow".into();
    target.kind = WebhookTargetKind::XmattersFlow;
    target.url =
        "https://acme.xmatters.example.com/api/integration/1/functions/mock-uuid/triggers".into();
    target.auth_mode = WebhookAuthMode::SignedUrl;
    target.default_recipients = vec!["SOC-Escalation".into()];
    target.verify_ssl = true;
    target.enabled = true;
    let mut ctx = sample_ctx();
    ctx.recipients.clear();
    let dispatcher = WebhookDispatcher::with_retry_delay_ms(0);
    let res = dispatcher.send_with(&mock, &target, &ctx).await.unwrap();
    assert!(res.ok);
    assert_eq!(res.request_id, "xm-flow-42");

    let body = captured.lock().unwrap().clone();
    assert_eq!(body["priority"], json!("HIGH"));
    assert_eq!(body["recipients"], json!(["SOC-Escalation"]));
    assert_eq!(body["properties"]["tenant"], json!("tenant-alpha"));
    assert_eq!(body["properties"]["event_key"], json!("evt-2026-001"));
    assert!(!body.to_string().contains(&fake_api_key()));

    // Direct helper check
    let direct = build_xmatters_flow_notification_payload(&ctx, &["Fallback-Grp".into()]);
    assert_eq!(direct["recipients"], json!(["Fallback-Grp"]));
}

#[tokio::test]
async fn dispatch_retries_transient_errors_and_fails_fast_on_4xx_and_redirects() {
    // 1) 503 twice then 200 on attempt 3
    let mock = MockJsonTransport::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = calls.clone();
    mock.set_handler(move |_| {
        let n = calls_ref.fetch_add(1, Ordering::SeqCst) + 1;
        if n < 3 {
            Ok(TransportResponse::new(503, "upstream busy"))
        } else {
            Ok(TransportResponse::new(200, r#"{"id":"ok-3"}"#))
        }
    });
    let target = base_target("retry-hook", "https://hooks.example.com/retry");
    let dispatcher = WebhookDispatcher::with_retry_delay_ms(0);
    let res = dispatcher
        .send_with(&mock, &target, &sample_ctx())
        .await
        .unwrap();
    assert_eq!(res.attempts, 3);
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // 2) 401 fails immediately without retrying and scrubs secrets
    let mock_401 = MockJsonTransport::new();
    let calls_401 = Arc::new(AtomicUsize::new(0));
    let c401 = calls_401.clone();
    mock_401.set_handler(move |_| {
        c401.fetch_add(1, Ordering::SeqCst);
        Ok(TransportResponse::new(
            401,
            "bad token mock-webhook-bearer-01",
        ))
    });
    let err = dispatcher
        .send_with(&mock_401, &target, &sample_ctx())
        .await
        .unwrap_err();
    assert_eq!(calls_401.load(Ordering::SeqCst), 1);
    assert!(matches!(err, ConnectorError::Upstream { status: 401, .. }));
    assert!(!err.to_string().contains("mock-webhook-bearer-01"));

    // 3) Timeout retries up to max_retries + 1 then returns Http error
    let mock_to = MockJsonTransport::new();
    mock_to.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/retry"),
        MockResponse::Timeout("connect timeout".into()),
    );
    mock_to.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/retry"),
        MockResponse::Timeout("connect timeout".into()),
    );
    mock_to.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/retry"),
        MockResponse::Timeout("connect timeout".into()),
    );
    let err_to = dispatcher
        .send_with(&mock_to, &target, &sample_ctx())
        .await
        .unwrap_err();
    assert!(matches!(err_to, ConnectorError::Http(_)));

    // 4) 302 redirect fails closed without retrying
    let mock_redir = MockJsonTransport::new();
    mock_redir.inject_fault(MockResponse::Redirect(
        302,
        "https://evil.example.com".into(),
    ));
    let err_redir = dispatcher
        .send_with(&mock_redir, &target, &sample_ctx())
        .await
        .unwrap_err();
    assert!(matches!(err_redir, ConnectorError::GuardBlocked(_)));

    // 5) verify_ssl = false is permitted when opted in, while non-HTTPS scheme still fails closed
    let mut opt_in_insecure = target.clone();
    opt_in_insecure.verify_ssl = false;
    let res_tls = dispatcher
        .send_with(&mock, &opt_in_insecure, &sample_ctx())
        .await;
    assert!(res_tls.is_ok());

    opt_in_insecure.url = "http://hooks.example.com/services/insecure".into();
    let err_scheme = dispatcher
        .send_with(&mock, &opt_in_insecure, &sample_ctx())
        .await
        .unwrap_err();
    assert!(matches!(err_scheme, ConnectorError::GuardBlocked(_)));
}

#[test]
fn policy_rules_respect_kill_switch_filters_and_cooldowns() {
    let rules_json = r#"[{
        "id": "crit-splunk",
        "name": "Critical Splunk Escalation",
        "enabled": true,
        "target_ids": ["soc-hook", "xm-flow"],
        "sources": ["splunk_es"],
        "tenants": ["tenant-alpha"],
        "min_severity": "high",
        "verdicts": ["true_positive"],
        "cooldown_secs": 300
    }]"#;
    let rules: Vec<NotificationRule> = validate_notification_rules_json(rules_json).unwrap();
    let mut tracker = NotificationCooldownTracker::new();
    let ctx = sample_ctx();
    let t0 = Utc::now();

    // Kill switch engaged suppresses dispatch
    let ks = tracker.evaluate_at(&rules, &ctx, true, t0);
    assert_eq!(ks.len(), 1);
    assert_eq!(
        ks[0].suppressed_reason.as_deref(),
        Some("kill_switch_active")
    );
    assert!(ks[0].target_ids.is_empty());

    // Normal dispatch succeeds
    let d1 = tracker.evaluate_at(&rules, &ctx, false, t0);
    assert_eq!(d1[0].suppressed_reason, None);
    assert_eq!(d1[0].target_ids, vec!["soc-hook", "xm-flow"]);

    // Within cooldown window -> suppressed
    let d2 = tracker.evaluate_at(&rules, &ctx, false, t0 + Duration::seconds(60));
    assert_eq!(
        d2[0].suppressed_reason.as_deref(),
        Some("cooldown_throttled")
    );

    // After cooldown expires -> dispatches again
    let d3 = tracker.evaluate_at(&rules, &ctx, false, t0 + Duration::seconds(301));
    assert_eq!(d3[0].suppressed_reason, None);
    assert_eq!(d3[0].target_ids.len(), 2);

    // Wrong tenant -> no match
    let mut other_tenant = ctx.clone();
    other_tenant.tenant = "tenant-beta".into();
    assert!(tracker
        .evaluate_at(&rules, &other_tenant, false, t0 + Duration::seconds(400))
        .is_empty());

    // [LOW-2] Unrecognized min_severity fails closed in validation AND evaluation
    let bad_sev =
        r#"[{"id":"bad-sev","enabled":true,"target_ids":["soc-hook"],"min_severity":"critcal"}]"#;
    assert!(validate_notification_rules_json(bad_sev).is_err());
    let mut unvalidated_rule = NotificationRule {
        id: "unval-bad-sev".into(),
        enabled: true,
        target_ids: vec!["soc-hook".into()],
        min_severity: "critcal".into(),
        ..NotificationRule::default()
    };
    let mut t2 = NotificationCooldownTracker::new();
    assert!(t2
        .evaluate_at(&[unvalidated_rule.clone()], &ctx, false, t0)
        .is_empty());
    unvalidated_rule.min_severity = String::new();
    assert_eq!(
        t2.evaluate_at(&[unvalidated_rule], &ctx, false, t0).len(),
        1
    );
}

#[test]
fn ai_agent_is_blocked_from_autonomous_webhook_or_xmatters_dispatch() {
    let reg = ReadOnlyToolRegistry::new();
    for method in [
        "send_webhook_notification",
        "dispatch_webhook",
        "trigger_webhook",
        "test_webhook_target",
        "send_xmatters_notification",
        "trigger_xmatters_flow",
        "xmatters_create_incident",
        "xmatters_page_on_call",
        "evaluate_notification_rules",
        "save_webhook_targets",
        "save_notification_rules",
        "webhook_send_alert",
        "webhooks_save",
        "xm_page_on_call",
        "xm_writeback",
        "webhook_escalate",
        "webhook_forward",
        "webhooks_broadcast",
        "xm_fire",
    ] {
        assert!(
            is_forbidden_mutating_method(method),
            "AI must be blocked from invoking '{method}'"
        );
        assert!(
            reg.authorize_tool(method).is_err(),
            "ReadOnlyToolRegistry must block '{method}'"
        );
    }
    assert!(FORBIDDEN_MUTATING_METHOD_NAMES.contains(&"send_webhook_notification"));
    assert!(FORBIDDEN_MUTATING_METHOD_NAMES.contains(&"trigger_xmatters_flow"));
    assert!(reg.authorize_tool("xm_list_on_call").is_ok());
}
