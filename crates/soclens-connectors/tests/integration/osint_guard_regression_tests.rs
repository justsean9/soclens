use soclens_connectors::http_client::validate_external_ioc_target;
use soclens_connectors::osint::catalog::redact_json_value;
use soclens_connectors::osint::{
    endpoints, filter_osint_16_feed_secrets, lookup_ioc_across_16_feeds_with_transport,
    redact_indicator_for_display, OsintFeedHit,
};
use soclens_connectors::transport::mock::MockJsonTransport;
use soclens_connectors::transport::TransportResponse;
use std::collections::HashMap;

fn find_hit<'a>(hits: &'a [OsintFeedHit], feed: &str) -> &'a OsintFeedHit {
    hits.iter()
        .find(|h| h.feed == feed)
        .unwrap_or_else(|| panic!("missing feed '{feed}'"))
}

#[tokio::test]
async fn osint_adversarial_regressions_node_budget_header_keys_lowercase_pct_query_secrets_and_dotless_hosts(
) {
    // 1. Sensitive JSON header keys (hyphenated & camelCase) + lowercase %xx & space form-encoded secrets.
    let spaced_secret = "pd secret+key/val=1";
    let pct_upper = "pd%20secret%2Bkey%2Fval%3D1";
    let pct_lower = "pd%20secret%2bkey%2fval%3d1";
    let form_upper = "pd+secret%2Bkey%2Fval%3D1";
    let form_lower = "pd+secret%2bkey%2fval%3d1";
    let payload = serde_json::json!({
        "API-Key": "urlscan-header-secret",
        "Auth-Key": "abusech-header-secret",
        "accessToken": "camel-access-token",
        "clientSecret": "camel-client-secret",
        "passphrase": "vault-passphrase-val",
        "credentials": "nested-creds-val",
        "echo": format!("{spaced_secret} | {pct_upper} | {pct_lower} | {form_upper} | {form_lower}"),
    });
    let redacted = redact_json_value(payload, Some(spaced_secret), 0);
    let obj = redacted.as_object().expect("redacted object");
    for key in [
        "API-Key",
        "Auth-Key",
        "accessToken",
        "clientSecret",
        "passphrase",
        "credentials",
    ] {
        assert_eq!(
            obj.get(key).and_then(|v| v.as_str()),
            Some("[REDACTED]"),
            "sensitive key `{key}` was not redacted"
        );
    }
    let echo = obj.get("echo").and_then(|v| v.as_str()).expect("echo str");
    for (label, variant) in [
        ("spaced", spaced_secret),
        ("pct_upper", pct_upper),
        ("pct_lower", pct_lower),
        ("form_upper", form_upper),
        ("form_lower", form_lower),
    ] {
        assert!(
            !echo.contains(variant),
            "secret encoding variant `{label}` leaked"
        );
    }

    // 2. Global 400-node budget & bounded array truncation (no trailing unbounded "[truncated]" flood).
    fn count_nodes(v: &serde_json::Value) -> usize {
        match v {
            serde_json::Value::Array(arr) => 1 + arr.iter().map(count_nodes).sum::<usize>(),
            serde_json::Value::Object(map) => 1 + map.values().map(count_nodes).sum::<usize>(),
            _ => 1,
        }
    }
    let many_objects: Vec<serde_json::Value> = (0..30)
        .map(|i| {
            let mut m = serde_json::Map::new();
            for j in 0..25 {
                m.insert(format!("f_{i}_{j}"), serde_json::json!(j));
            }
            serde_json::Value::Object(m)
        })
        .collect();
    let bounded_tree = redact_json_value(serde_json::Value::Array(many_objects), None, 0);
    let total = count_nodes(&bounded_tree);
    assert!(
        total <= 410,
        "global node budget must bound total JSON nodes (got {total})"
    );

    // 3. URL IOC query/fragment never leak into hit.external_url,
    //    and Pulsedive error strings are strictly bounded at <= 503 chars.
    let mock = MockJsonTransport::new();
    let huge_pd_err = format!("pd-canary-tok {}", "E".repeat(1500));
    mock.set_handler(move |req| {
        if req.url.starts_with(endpoints::URLSCAN_SEARCH) {
            return Ok(TransportResponse::new(
                200,
                serde_json::json!({ "total": 1, "results": [] }).to_string(),
            ));
        }
        if req.url.starts_with(endpoints::VT_API_BASE) {
            return Ok(TransportResponse::new(
                200,
                serde_json::json!({
                    "data": {
                        "attributes": {
                            "last_analysis_stats": { "malicious": 2, "suspicious": 0, "harmless": 50 }
                        }
                    }
                })
                .to_string(),
            ));
        }
        if req.url.starts_with(endpoints::PULSEDIVE_INDICATOR) {
            return Ok(TransportResponse::new(
                200,
                serde_json::json!({ "error": huge_pd_err }).to_string(),
            ));
        }
        Ok(TransportResponse::new(404, "{}"))
    });
    let keys = HashMap::from([
        ("virustotal_api_key".into(), "vt-key-1".into()),
        ("urlscan_api_key".into(), "us-key-1".into()),
        ("pulsedive_api_key".into(), "pd-canary-tok".into()),
    ]);
    let url_res = lookup_ioc_across_16_feeds_with_transport(
        "https://phish.example.com/reset?session=queryvalue9876543210#fragtoken",
        &keys,
        &mock,
    )
    .await;
    for feed_id in ["urlscan", "virustotal"] {
        let hit = find_hit(&url_res.feeds, feed_id);
        let ext_url = hit
            .external_url
            .as_deref()
            .unwrap_or_else(|| panic!("{feed_id} external_url must be present"));
        assert!(
            !ext_url.contains("queryvalue9876543210") && !ext_url.contains("fragtoken"),
            "{feed_id} leaked URL query/fragment into external_url: {ext_url}"
        );
    }
    let ip_res = lookup_ioc_across_16_feeds_with_transport("1.1.1.1", &keys, &mock).await;
    let pd_hit = find_hit(&ip_res.feeds, "pulsedive");
    assert!(
        pd_hit.summary.chars().count() <= 503,
        "Pulsedive error summary must be length-bounded (got {})",
        pd_hit.summary.chars().count()
    );
    assert!(!pd_hit.summary.contains("pd-canary-tok"));

    // 4. validate_external_ioc_target blocks uppercase/non-HTTP credentialed URLs
    //    (including None kind fallback arm) and single-label dotless internal hostnames.
    let cred_cases = [
        format!("HTTPS://{}:{}@example.com/login", "alice", "tok"),
        format!("HTTPS://{}:{}@1.1.1.1/login", "alice", "tok"),
        format!("ftp://{}:{}@example.com/file", "alice", "tok"),
        format!("https://{}@example.com/login", "onlytok"),
        "https://intranet/admin".to_string(),
        "prod-db-01".to_string(),
    ];
    for c in &cred_cases {
        assert!(
            validate_external_ioc_target(c, None).is_err(),
            "expected None-kind validate_external_ioc_target to block `{c}`"
        );
    }
    let zero_mock = MockJsonTransport::new();
    for c in &cred_cases {
        let res = lookup_ioc_across_16_feeds_with_transport(c, &keys, &zero_mock).await;
        assert!(
            res.feeds.iter().all(|f| f.status == "blocked"),
            "expected all feeds blocked for `{c}`"
        );
    }
    assert!(zero_mock.recorded_requests().is_empty());

    // 5. Adversarial egress-guard & display-redaction regressions (zero egress + zero secret leak).
    let secret_pw = "SuperSecret987654";
    let pair = format!("alice:{secret_pw}");
    let ws_ftp_dom = format!("Alert {}://{pair}@example.com/file", "ftp");
    let ws_ftp_ip = format!("Alert {}://{pair}@1.1.1.1/file", "ftp");
    let defanged_cred = format!("https[:]//{pair}@example.com/login");
    let defanged_hxxps = format!("hxxps[:]//{pair}@example[.]com/login");
    let colon_email = format!("{pair}@example.com");
    let schemeless_ftp = format!("ftp:{pair}@example.com");
    let email_kind_url = format!("{}://{pair}@example.com", "https");

    let ws_mock = MockJsonTransport::new();
    let blocked_secret_vectors = vec![
        ws_ftp_dom,
        ws_ftp_ip,
        defanged_cred,
        defanged_hxxps,
        colon_email.clone(),
        schemeless_ftp.clone(),
        format!("Alert {colon_email}"),
        format!("Alert {schemeless_ftp}"),
        format!("https[://]{pair}@example.com/login"),
        format!("https(://){pair}@example.com/login"),
        format!("://{pair}@example.com/login"),
        format!("{pair}@example.com?next=https://ok.example"),
        format!("https:/{pair}@example.com/login"),
        format!("//{pair}@example.com/login"),
        format!("https(:)//{pair}@example.com/login"),
        format!("https[:]//{pair}(@)example.com/login"),
        format!("foo/{pair}@example.com"),
        format!("https://ok.example/?u={pair}@evil.example"),
        format!("https://ok.example/?u=://{pair}@evil.example"),
        format!("https://ok.example/?next={}://{pair}@evil.example", "https"),
        format!("https://ok.example/?next=https%3A%2F%2Falice%3A{secret_pw}%40evil.example"),
        format!("https://ok.example/{pair}@evil.example"),
        format!("https://phish.example.com/reset?api_key=sk-proj-{secret_pw}"),
        [
            "https://hooks.",
            "slack",
            ".com/services/T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        format!("alice:{secret_pw}@b\u{00FC}cher.example"),
        format!("https:/alice:Pass;{secret_pw}@example.com/login"),
        format!("//alice:Pass&{secret_pw}@example.com/login"),
        format!("https:\u{200B}//{secret_pw}@example.com/login"),
        [
            "https://hooks.sl\u{00AD}",
            "ack",
            ".com/services/T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        format!("https://ok.example/?u=alice:{secret_pw}@\u{00AD}evil.example"),
        [
            "https://hooks.",
            "slack",
            ".com:443/services/T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        [
            "https://hooks.",
            "slack",
            ".com./services/T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        format!("https://app.example.com/callback#access_token={secret_pw}"),
        format!(
            "https://edge.example/r?next=https%3A%2F%2Fapi.example%2Fv1%3Fapi_key%3D{secret_pw}"
        ),
        format!("https://ok.example/?u=alice:Pass&{secret_pw}=@evil.example"),
        format!("https://ok.example/?u=mailto:a!b:{secret_pw}@example.com"),
        format!(
            "https://ok.example/?next={}://tok;{secret_pw}@evil.example/login",
            "https"
        ),
        format!("https://ok.example/?next=https%3A%2F%2Ftok%26{secret_pw}%40evil.example"),
        format!("https://ok.example/?u=alice:{secret_pw}:[REDACTED]@evil.example"),
        format!("alice:{secret_pw}:%2f%2f[REDACTED]@evil.example"),
        format!("https://ok.example/?u=\u{00FC}:{secret_pw}@evil.example"),
        format!("https://ok.example/?u=alice:{secret_pw}@[::ffff:10.0.0.1]"),
        format!("https://ok.example/?u=:{secret_pw}@evil.example"),
        format!("https://ok.example/?u=alice!:{secret_pw}@evil.example"),
        format!("Alert :{secret_pw}@example.com"),
        format!(
            "https://ok.example/?next={}://tok.v1;{secret_pw}@evil.example",
            "https"
        ),
        format!(
            "https://ok.example/?next={}://{secret_pw}&a=1@evil.example/login",
            "https"
        ),
        format!("https://ok.example/?u=alice:{secret_pw}&a=1@evil.example/login"),
        format!("https://ok.example/?u=:{secret_pw}&a=1@evil.example/login"),
        format!("https://ok.example/?u=alice:{secret_pw}&a=1@evil.example:8443/login"),
        format!(
            "https://ok.example/?next={}://tok{secret_pw}&a=1@evil.example&label=foo:bar",
            "https"
        ),
        format!(
            "https://ok.example/#next={}://a.example;{secret_pw}@evil.example|1",
            "https"
        ),
        format!("https://ok.example/?next=https:/tok{secret_pw}&a=1@evil.example"),
        format!("https://ok.example/?next=//tok{secret_pw}&a=1@evil.example"),
        format!("https://ok.example/?u=user(1):{secret_pw}@evil.example"),
        format!("https://ok.example/?u=(alice):{secret_pw}@evil.example"),
        format!("https://ok.example/?foo=1&:{secret_pw}@evil.example"),
        format!("https://ok.example/?u=alice:{secret_pw}@_svc.example"),
        format!("Alert (alice):{secret_pw}@example.com"),
        [
            "https://hooks.",
            "slack",
            ".com\\services\\T12345678\\B12345678\\",
            secret_pw,
        ]
        .concat(),
        [
            "https://hooks.",
            "slack",
            ".com/x/../services/T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        [
            "https://hooks.",
            "slack",
            ".com/services//T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        [
            "https://hooks.",
            "slack",
            ".com/services/T12345678/./B12345678/",
            secret_pw,
        ]
        .concat(),
        [
            "https://hooks.",
            "slack",
            ".com:/services/T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        [
            "https://hooks.",
            "slack",
            ".com/services/T12345678/B12345678%2F",
            secret_pw,
        ]
        .concat(),
        [
            "https://hooks.sl\u{FF41}",
            "ck",
            ".com/services/T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        [
            "https://hooks.sl\u{E0100}",
            "ack",
            ".com/services/T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        [
            "https://hooks.\u{017F}",
            "lack",
            ".com/services/T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        [
            "https://hooks.slac\u{212A}",
            ".com/services/T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        [
            "https://contoso.webhook.o\u{FB03}",
            "ce",
            ".com/webhookb2/",
            secret_pw,
        ]
        .concat(),
        format!("alice%3A{secret_pw}@example.com"),
        format!("Alert\u{00A0}{pair}@example.com"),
        [
            "https://ok.example/?next=https://hooks.\u{017F}",
            "lack",
            ".com/services/T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        [
            "https://ok.example/?next=https:///hooks.",
            "slack",
            ".com/services/T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        [
            "hook=https://hooks.\u{017F}",
            "lack",
            ".com/services/T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        [
            "[link](https://hooks.\u{017F}",
            "lack",
            ".com/services/T12345678/B12345678/",
            secret_pw,
            ")",
        ]
        .concat(),
        [
            "https:hooks.",
            "slack",
            ".com/services/T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        [
            "https://x@hooks.",
            "slack",
            ".com/services/T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        [
            "https://x@hooks.\u{017F}",
            "lack",
            ".com/services/T12345678/B12345678/",
            secret_pw,
        ]
        .concat(),
        format!("https://ok.example/?u=alice:P{{{secret_pw}}}@evil.example"),
        format!("https://ok.example/?next=https:/tok{{{secret_pw}}}@evil.example/login"),
        format!("https://ok.example/?next=//tok{{{secret_pw}}}@evil.example/login"),
        format!("https://ok.example/?u=alice|:{{{secret_pw}}}@evil.example"),
        format!("https://ok.example/?u=alice^:{{{secret_pw}}}@evil.example"),
        format!("https://ok.example/?u=alice`:{{{secret_pw}}}@evil.example"),
        format!("https://ok.example/?u=alice:P\\{{{secret_pw}}}@evil.example"),
    ];
    for (idx, raw) in blocked_secret_vectors.iter().enumerate() {
        let res = lookup_ioc_across_16_feeds_with_transport(raw, &keys, &ws_mock).await;
        assert!(
            res.feeds.iter().all(|f| f.status == "blocked"),
            "expected all feeds blocked with zero egress for blocked_secret_vectors[{idx}]"
        );
        assert!(
            !res.indicator.contains(secret_pw),
            "password leaked in bundle.indicator for blocked_secret_vectors[{idx}]"
        );
        let disp = redact_indicator_for_display(raw);
        assert!(
            !disp.contains(secret_pw),
            "password leaked in redact_indicator_for_display for blocked_secret_vectors[{idx}]"
        );
    }
    assert!(ws_mock.recorded_requests().is_empty());

    // 6. Host/scheme/domain/hash/CVE/placeholder strict validation matrix.
    let fullwidth_meta = format!("metadata.google.{}nternal", '\u{FF49}');
    let fullwidth_local = format!("foo.{}ocal", '\u{FF4C}');
    let idna_octal = format!("010{}0{}0{}1", '\u{3002}', '\u{3002}', '\u{3002}');
    let idna_octal_scheme_decoy = format!("https:{idna_octal}#://8.0.0.1");
    let fullwidth_octal = format!(
        "{}{}{}.{}.{}.{}",
        '\u{FF10}', '\u{FF11}', '\u{FF10}', '\u{FF10}', '\u{FF10}', '\u{FF11}'
    );
    let fullwidth_short = format!("{}.{}", '\u{FF11}', '\u{FF11}');
    for bad in [
        "https://.intranet/admin",
        ".intranet",
        "..prod-db-01",
        "[example.com]",
        "metadata.google.%69nternal",
        "foo.%6cocal",
        "alice@metadata.google.%69nternal",
        fullwidth_meta.as_str(),
        fullwidth_local.as_str(),
        idna_octal.as_str(),
        idna_octal_scheme_decoy.as_str(),
        "https:010.0.0.1#://8.0.0.1",
        "https:/010.0.0.1#://8.0.0.1",
        "https:example%2ecom#://ok.example",
        fullwidth_octal.as_str(),
        fullwidth_short.as_str(),
        "file://example.com/etc/passwd",
        "postgres://example.com/db",
        colon_email.as_str(),
        schemeless_ftp.as_str(),
    ] {
        assert!(
            validate_external_ioc_target(bad, None).is_err(),
            "expected validate_external_ioc_target(None) to block `{bad}`"
        );
    }
    for bad_url in [
        "https:010.0.0.1#://8.0.0.1",
        idna_octal_scheme_decoy.as_str(),
        "https:/010.0.0.1#://8.0.0.1",
        "https:example%2ecom#://ok.example",
    ] {
        assert!(
            validate_external_ioc_target(bad_url, Some("url")).is_err(),
            "expected validate_external_ioc_target(Some(url)) to block `{bad_url}`"
        );
        let blocked_res = lookup_ioc_across_16_feeds_with_transport(bad_url, &keys, &ws_mock).await;
        assert!(
            blocked_res.feeds.iter().all(|f| f.status == "blocked"),
            "expected all 16 feeds blocked for scheme-decoy `{bad_url}`"
        );
    }
    assert!(ws_mock.recorded_requests().is_empty());

    for bad_domain in [
        "1.1.1.1",
        "alice@example.com",
        "https://example.com/p",
        "[example.com]",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "CVE-2024-3094",
    ] {
        assert!(
            validate_external_ioc_target(bad_domain, Some("domain")).is_err(),
            "expected validate_external_ioc_target(Some(domain)) to reject `{bad_domain}`"
        );
    }
    assert!(validate_external_ioc_target("example.com", Some("domain")).is_ok());
    assert!(validate_external_ioc_target(&email_kind_url, Some("email")).is_err());
    assert!(validate_external_ioc_target(&colon_email, Some("email")).is_err());
    assert!(validate_external_ioc_target(
        &format!("alice%3A{secret_pw}@example.com"),
        Some("email")
    )
    .is_err());
    assert!(validate_external_ioc_target("[1.1.1.1]", Some("ip")).is_err());
    assert!(validate_external_ioc_target("[[1.1.1.1]]", Some("ip")).is_err());
    assert!(validate_external_ioc_target("[2001:4860:4860::8888]", Some("ip")).is_ok());

    // Direct mutation-killing tests for case-insensitive `[REDACTED` placeholder blocking.
    for placeholder_url in [
        "https://example.com/?api_key=[REDACTED]",
        "https://example.com/?api_key=[redacted]",
        "https://example.com/callback#access_token=[REDACTED]",
        "https://example.com/?u=%5BREDACTED%5D@evil.example",
    ] {
        assert!(
            validate_external_ioc_target(placeholder_url, Some("url")).is_err(),
            "redacted placeholder URL `{placeholder_url}` must fail closed"
        );
        let res = lookup_ioc_across_16_feeds_with_transport(placeholder_url, &keys, &ws_mock).await;
        assert!(
            res.feeds.iter().all(|f| f.status == "blocked"),
            "all 16 feeds must block redacted placeholder URL `{placeholder_url}`"
        );
    }
    assert!(ws_mock.recorded_requests().is_empty());

    // Explicit hash / cve / vulnerability kinds enforce canonical format.
    for (bad_val, kind) in [
        ("10.0.0.1", "hash"),
        ("10.0.0.1", "sha256"),
        ("prod-db-01", "vulnerability"),
        ("not-a-cve", "cve"),
        ("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "md5"),
    ] {
        assert!(
            validate_external_ioc_target(bad_val, Some(kind)).is_err(),
            "expected validate_external_ioc_target({bad_val}, Some({kind})) to fail closed"
        );
    }
    assert!(validate_external_ioc_target("CVE-2024-3094", Some("vulnerability")).is_ok());
    assert!(validate_external_ioc_target("d41d8cd98f00b204e9800998ecf8427e", Some("md5")).is_ok());
    assert!(validate_external_ioc_target(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        Some("hash"),
    )
    .is_ok());

    // filter_osint_16_feed_secrets excludes RF and non-OSINT secrets.
    let mixed = HashMap::from([
        ("rf_token".into(), "rf-tok".into()),
        ("rf_api_token".into(), "rf-api-tok".into()),
        ("splunk_token".into(), "sp-tok".into()),
        ("VIRUSTOTAL_API_KEY".into(), "vt-tok".into()),
    ]);
    let only_16 = filter_osint_16_feed_secrets(&mixed);
    assert!(!only_16.contains_key("rf_token"));
    assert!(!only_16.contains_key("rf_api_token"));
    assert!(!only_16.contains_key("splunk_token"));
    assert_eq!(
        only_16.get("virustotal_api_key").map(String::as_str),
        Some("vt-tok")
    );
}
