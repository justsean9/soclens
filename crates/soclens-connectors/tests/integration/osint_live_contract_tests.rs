use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::json;
use soclens_connectors::osint::{
    endpoints, lookup_ioc_across_16_feeds_with_transport, OsintFeedHit, ALL_OSINT_FEEDS,
};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse};
use soclens_connectors::transport::{
    HttpMethod, TransportBody, TransportRequest, TransportResponse,
};
use std::collections::HashMap;

fn find_hit<'a>(hits: &'a [OsintFeedHit], feed: &str) -> &'a OsintFeedHit {
    hits.iter()
        .find(|h| h.feed == feed)
        .unwrap_or_else(|| panic!("missing feed '{feed}'"))
}

fn all_mock_keys() -> HashMap<String, String> {
    HashMap::from([
        ("virustotal_api_key".into(), "mock-vt-key-01".into()),
        ("abuseipdb_api_key".into(), "mock-abuseipdb-key-01".into()),
        ("greynoise_api_key".into(), "mock-greynoise-key-01".into()),
        ("urlscan_api_key".into(), "mock-urlscan-key-01".into()),
        ("alienvault_otx_api_key".into(), "mock-otx-key-01".into()),
        ("pulsedive_api_key".into(), "mock-pulsedive-key-01".into()),
        ("abusech_auth_key".into(), "mock-abusech-auth-01".into()),
    ])
}

fn qval<'a>(req: &'a TransportRequest, key: &str) -> Option<&'a str> {
    req.query
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn ok_json(
    val: serde_json::Value,
) -> Result<TransportResponse, soclens_connectors::ConnectorError> {
    Ok(TransportResponse::new(200, val.to_string()))
}

fn build_contract_mock() -> MockJsonTransport {
    let mock = MockJsonTransport::new();
    mock.set_handler(|req| {
        let u = req.url.as_str();
        if u == format!("{}/1.1.1.1", endpoints::SHODAN_BASE) {
            return ok_json(json!({
                "ip": "1.1.1.1",
                "ports": [53, 443],
                "vulns": ["CVE-2024-12345"],
                "hostnames": ["one.example.com"],
                "tags": ["cdn"]
            }));
        }
        if u == endpoints::RIPESTAT_NET_INFO && qval(req, "sourceapp") == Some("soclens") {
            return ok_json(json!({"data": {"prefix": "1.1.1.0/24", "asns": ["13335"]}}));
        }
        if u == endpoints::RIPESTAT_PREFIX_OVERVIEW {
            return ok_json(json!({
                "data": {"announced": true, "asns": [{"asn": 13335, "holder": "SIM-NET"}]}
            }));
        }
        if u == endpoints::EPSS_URL && qval(req, "cve") == Some("CVE-2024-12345") {
            return ok_json(
                json!({"data": [{"cve": "CVE-2024-12345", "epss": "0.84210", "percentile": "0.991"}]}),
            );
        }
        if u == endpoints::NVD_URL && qval(req, "cveId") == Some("CVE-2024-12345") {
            return ok_json(json!({
                "vulnerabilities": [{"cve": {"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}}]
            }));
        }
        if u == endpoints::CISA_KEV_URL {
            return ok_json(json!({
                "vulnerabilities": [{
                    "cveID": "CVE-2024-12345",
                    "vendorProject": "SimVendor",
                    "product": "SimGateway",
                    "vulnerabilityName": "Sim RCE",
                    "dueDate": "2026-04-01",
                    "knownRansomwareCampaignUse": "Known"
                }]
            }));
        }
        if u == endpoints::CRTSH_URL && qval(req, "output") == Some("json") {
            return ok_json(json!([
                {"common_name": "ioc.example.com", "issuer_name": "SimCA", "not_before": "2026-01-01T00:00:00"}
            ]));
        }
        if u == format!("{}/CVE-2024-12345", endpoints::OSV_VULNS_BASE) {
            return ok_json(json!({
                "id": "CVE-2024-12345",
                "summary": "Simulated OSV remote code execution",
                "aliases": ["GHSA-sim-0001"],
                "affected": [{"package": {"ecosystem": "PyPI", "name": "sim-pkg"}}]
            }));
        }
        if u.starts_with(endpoints::VT_API_BASE) {
            if req.header_value("x-apikey") != Some("mock-vt-key-01") {
                return Ok(TransportResponse::new(401, "missing x-apikey"));
            }
            return ok_json(json!({
                "data": {"attributes": {"last_analysis_stats": {"malicious": 4, "suspicious": 1, "harmless": 60}, "reputation": -12}}
            }));
        }
        if u == endpoints::ABUSEIPDB_CHECK {
            if req.header_value("key") != Some("mock-abuseipdb-key-01") {
                return Ok(TransportResponse::new(401, "missing Key"));
            }
            return ok_json(json!({
                "data": {"abuseConfidenceScore": 85, "totalReports": 42, "countryCode": "ZZ", "isp": "SimISP"}
            }));
        }
        if u == format!("{}/1.1.1.1", endpoints::GREYNOISE_COMMUNITY_BASE) {
            if req.header_value("key") != Some("mock-greynoise-key-01") {
                return Ok(TransportResponse::new(401, "missing key"));
            }
            return ok_json(
                json!({"noise": true, "riot": false, "classification": "malicious", "name": "SimScanner"}),
            );
        }
        if u == endpoints::URLSCAN_SEARCH {
            if req.header_value("api-key") != Some("mock-urlscan-key-01") {
                return Ok(TransportResponse::new(401, "missing API-Key"));
            }
            return ok_json(
                json!({"total": 3, "results": [{"page": {"domain": "ioc.example.com"}}]}),
            );
        }
        if u.starts_with(endpoints::OTX_INDICATORS_BASE) {
            if req.header_value("x-otx-api-key") != Some("mock-otx-key-01") {
                return Ok(TransportResponse::new(401, "missing X-OTX-API-KEY"));
            }
            return ok_json(
                json!({"pulse_info": {"count": 6, "pulses": [{"name": "SimCampaign"}]}}),
            );
        }
        if u == endpoints::PULSEDIVE_INDICATOR {
            if qval(req, "key") != Some("mock-pulsedive-key-01") {
                return Ok(TransportResponse::new(401, "missing key"));
            }
            return ok_json(
                json!({"risk": "high", "threats": [{"name": "SimBot"}], "feeds": [{"name": "SimFeed"}]}),
            );
        }
        if u == endpoints::THREATFOX_API {
            if req.header_value("auth-key") != Some("mock-abusech-auth-01") {
                return Ok(TransportResponse::new(401, "missing Auth-Key"));
            }
            return ok_json(
                json!({"query_status": "ok", "data": [{"malware_printable": "SimStealer", "confidence_level": 90}]}),
            );
        }
        if u == endpoints::MALWAREBAZAAR_API {
            if req.header_value("auth-key") != Some("mock-abusech-auth-01") {
                return Ok(TransportResponse::new(401, "missing Auth-Key"));
            }
            return ok_json(
                json!({"query_status": "ok", "data": [{"signature": "SimLoader", "file_name": "drop.bin"}]}),
            );
        }
        if u.starts_with(endpoints::URLHAUS_BASE) {
            if req.header_value("auth-key") != Some("mock-abusech-auth-01") {
                return Ok(TransportResponse::new(401, "missing Auth-Key"));
            }
            return ok_json(
                json!({"query_status": "ok", "url_status": "online", "threat": "malware_download", "url_count": 2}),
            );
        }
        if u == endpoints::FEODO_BLOCKLIST {
            if req.header_value("auth-key") != Some("mock-abusech-auth-01") {
                return Ok(TransportResponse::new(401, "missing Auth-Key"));
            }
            return ok_json(
                json!([{"ip_address": "1.1.1.1", "port": 443, "status": "online", "as_number": 13335, "malware": "SimBotnet"}]),
            );
        }
        Ok(TransportResponse::new(404, "not found"))
    });
    mock
}

#[test]
fn catalog_has_16_feeds_with_osv_dev_replacing_threatminer() {
    assert_eq!(ALL_OSINT_FEEDS.len(), 16);
    assert!(ALL_OSINT_FEEDS.contains(&"osv_dev"));
    assert!(!ALL_OSINT_FEEDS.contains(&"threatminer"));
    for ep in [
        endpoints::SHODAN_BASE,
        endpoints::EPSS_URL,
        endpoints::NVD_URL,
        endpoints::CISA_KEV_URL,
        endpoints::CRTSH_URL,
        endpoints::RIPESTAT_NET_INFO,
        endpoints::OSV_VULNS_BASE,
        endpoints::VT_API_BASE,
        endpoints::ABUSEIPDB_CHECK,
        endpoints::GREYNOISE_COMMUNITY_BASE,
        endpoints::URLSCAN_SEARCH,
        endpoints::OTX_INDICATORS_BASE,
        endpoints::PULSEDIVE_INDICATOR,
        endpoints::THREATFOX_API,
        endpoints::MALWAREBAZAAR_API,
        endpoints::URLHAUS_BASE,
        endpoints::FEODO_BLOCKLIST,
    ] {
        assert!(ep.starts_with("https://"), "expected https endpoint: {ep}");
    }
}

#[tokio::test]
async fn ipv4_enrichment_hits_all_ip_feeds_and_redacts_secrets() {
    let mock = build_contract_mock();
    let keys = all_mock_keys();
    let bundle = lookup_ioc_across_16_feeds_with_transport("1.1.1.1", &keys, &mock).await;
    assert_eq!(bundle.feeds.len(), 16);
    assert_eq!(
        find_hit(&bundle.feeds, "shodan_internetdb").verdict,
        "suspicious"
    );
    assert_eq!(find_hit(&bundle.feeds, "rdap_bgp").status, "ok");
    assert!(find_hit(&bundle.feeds, "rdap_bgp")
        .summary
        .contains("SIM-NET"));
    for mal_feed in [
        "virustotal",
        "abuseipdb",
        "greynoise",
        "alienvault_otx",
        "pulsedive",
        "threatfox",
        "urlhaus",
        "feodo_tracker",
    ] {
        let h = find_hit(&bundle.feeds, mal_feed);
        assert_eq!(h.status, "ok", "{mal_feed}: {}", h.summary);
        assert_eq!(h.verdict, "malicious", "{mal_feed}: {}", h.summary);
    }
    assert_eq!(find_hit(&bundle.feeds, "urlscan").status, "ok");
    assert_eq!(
        find_hit(&bundle.feeds, "malwarebazaar").status,
        "not_applicable"
    );
    assert_eq!(find_hit(&bundle.feeds, "osv_dev").status, "not_applicable");

    let recorded = mock.recorded_requests();
    assert!(recorded
        .iter()
        .any(|r| r.url == endpoints::RIPESTAT_NET_INFO));
    for secret in keys.values() {
        for r in &recorded {
            assert!(!r.url.contains(secret.as_str()));
            assert!(r.headers.iter().all(|(_, v)| !v.contains(secret.as_str())));
            assert!(r.query.iter().all(|(_, v)| !v.contains(secret.as_str())));
        }
        for hit in &bundle.feeds {
            assert!(!hit.summary.contains(secret.as_str()));
        }
    }
}

#[tokio::test]
async fn cve_domain_url_and_hash_cover_all_remaining_feeds() {
    let mock = build_contract_mock();
    let keys = all_mock_keys();

    let cve = lookup_ioc_across_16_feeds_with_transport("CVE-2024-12345", &keys, &mock).await;
    assert_eq!(find_hit(&cve.feeds, "nvd_epss").verdict, "malicious");
    assert!(find_hit(&cve.feeds, "nvd_epss")
        .summary
        .contains("CVSS: 9.8"));
    assert_eq!(find_hit(&cve.feeds, "cisa_kev").verdict, "malicious");
    assert_eq!(find_hit(&cve.feeds, "osv_dev").verdict, "suspicious");
    assert_eq!(find_hit(&cve.feeds, "alienvault_otx").status, "ok");
    assert_eq!(find_hit(&cve.feeds, "virustotal").status, "not_applicable");

    let dom = lookup_ioc_across_16_feeds_with_transport("ioc.example.com", &keys, &mock).await;
    assert_eq!(find_hit(&dom.feeds, "crt_sh").status, "ok");
    assert!(find_hit(&dom.feeds, "crt_sh").summary.contains("SimCA"));
    assert_eq!(find_hit(&dom.feeds, "urlscan").status, "ok");

    let url_ioc = "https://dropper.example.com/payload";
    let expected_vt_id = URL_SAFE_NO_PAD.encode(url_ioc.as_bytes());
    let url_res = lookup_ioc_across_16_feeds_with_transport(url_ioc, &keys, &mock).await;
    assert_eq!(find_hit(&url_res.feeds, "virustotal").verdict, "malicious");
    assert_eq!(find_hit(&url_res.feeds, "urlhaus").verdict, "malicious");
    assert!(mock
        .recorded_requests()
        .iter()
        .any(|r| r.url == format!("{}/urls/{expected_vt_id}", endpoints::VT_API_BASE)));

    let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let hash_res = lookup_ioc_across_16_feeds_with_transport(sha256, &keys, &mock).await;
    assert_eq!(
        find_hit(&hash_res.feeds, "malwarebazaar").verdict,
        "malicious"
    );
    assert_eq!(find_hit(&hash_res.feeds, "threatfox").verdict, "malicious");
    assert_eq!(find_hit(&hash_res.feeds, "urlhaus").verdict, "malicious");
    assert_eq!(find_hit(&hash_res.feeds, "virustotal").verdict, "malicious");
    assert!(mock.recorded_requests().iter().any(|r| {
        r.url == endpoints::MALWAREBAZAAR_API
            && r.method == HttpMethod::Post
            && matches!(r.body, Some(TransportBody::Form(_)))
    }));
}

#[tokio::test]
async fn missing_keys_return_needs_key_for_all_10_keyed_feeds_including_abusech() {
    let mock = build_contract_mock();
    let empty = HashMap::new();
    let ip_res = lookup_ioc_across_16_feeds_with_transport("1.1.1.1", &empty, &mock).await;
    for feed in [
        "virustotal",
        "abuseipdb",
        "greynoise",
        "urlscan",
        "alienvault_otx",
        "pulsedive",
        "threatfox",
        "urlhaus",
        "feodo_tracker",
    ] {
        assert_eq!(find_hit(&ip_res.feeds, feed).status, "needs_key", "{feed}");
    }
    let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let h_res = lookup_ioc_across_16_feeds_with_transport(sha, &empty, &mock).await;
    assert_eq!(find_hit(&h_res.feeds, "malwarebazaar").status, "needs_key");
    for rec in mock.recorded_requests() {
        assert!(
            rec.url.starts_with(endpoints::SHODAN_BASE)
                || rec.url.starts_with(endpoints::RIPESTAT_NET_INFO)
                || rec.url.starts_with(endpoints::RIPESTAT_PREFIX_OVERVIEW),
            "unexpected egress without keys: {}",
            rec.url
        );
    }
}

#[tokio::test]
async fn negative_security_blocks_redirects_scrubs_pulsedive_key_and_handles_faults() {
    let mock = MockJsonTransport::new();
    let keys = all_mock_keys();
    for bad in [
        "10.0.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "203.0.113.5",
        "0x7f000001",
    ] {
        let res = lookup_ioc_across_16_feeds_with_transport(bad, &keys, &mock).await;
        assert!(res.feeds.iter().all(|f| f.status == "blocked"));
    }
    assert!(mock.recorded_requests().is_empty());

    mock.set_handler(|req| {
        let u = req.url.as_str();
        if u.starts_with(endpoints::SHODAN_BASE) {
            return MockResponse::Redirect(302, "https://evil.example.com".into()).into_result();
        }
        if u == endpoints::PULSEDIVE_INDICATOR {
            return MockResponse::NetworkError(format!(
                "request failed for {u}?indicator=1.1.1.1&key=mock-pulsedive-key-01"
            ))
            .into_result();
        }
        if u.starts_with(endpoints::VT_API_BASE) {
            return Ok(TransportResponse::new(429, "rate limited"));
        }
        if u.starts_with(endpoints::GREYNOISE_COMMUNITY_BASE) {
            return Ok(TransportResponse::new(401, "invalid key"));
        }
        if u == endpoints::ABUSEIPDB_CHECK {
            return Ok(TransportResponse::new(200, "{malformed-json"));
        }
        if u == endpoints::FEODO_BLOCKLIST {
            return Ok(TransportResponse::new(200, "[]"));
        }
        Ok(TransportResponse::new(404, "{}"))
    });

    let res = lookup_ioc_across_16_feeds_with_transport("1.1.1.1", &keys, &mock).await;
    assert_eq!(find_hit(&res.feeds, "shodan_internetdb").status, "blocked");
    assert_eq!(find_hit(&res.feeds, "virustotal").status, "rate_limited");
    assert_eq!(find_hit(&res.feeds, "greynoise").status, "auth_error");
    assert_eq!(find_hit(&res.feeds, "abuseipdb").status, "unavailable");
    assert_eq!(find_hit(&res.feeds, "feodo_tracker").status, "ok");
    assert_eq!(find_hit(&res.feeds, "feodo_tracker").verdict, "info");
    let pd = find_hit(&res.feeds, "pulsedive");
    assert_eq!(pd.status, "unavailable");
    assert!(
        !pd.summary.contains("mock-pulsedive-key-01"),
        "Pulsedive key leaked in summary: {}",
        pd.summary
    );
}

#[tokio::test]
async fn catalog_reports_6_zero_key_and_10_keyed_without_secret_leak_and_bounds_arrays() {
    use soclens_connectors::osint::build_osint_feed_catalog;
    let secret_val = "super-secret-vt-token-999";
    let keys = HashMap::from([
        ("virustotal_api_key".into(), secret_val.into()),
        ("pulsedive_api_key".into(), "pd-secret-xyz".into()),
    ]);
    let catalog = build_osint_feed_catalog(true, false, &keys);
    assert!(catalog.osint_enabled);
    assert!(!catalog.recorded_future_enabled);
    let zero_key_ready: Vec<_> = catalog
        .feeds
        .iter()
        .filter(|f| f.tier == "zero_key" && f.enabled && f.configured)
        .collect();
    assert_eq!(zero_key_ready.len(), 6);
    assert!(
        catalog
            .feeds
            .iter()
            .find(|f| f.id == "virustotal")
            .unwrap()
            .configured
    );
    assert!(
        !catalog
            .feeds
            .iter()
            .find(|f| f.id == "abuseipdb")
            .unwrap()
            .configured
    );
    let serialized = serde_json::to_string(&catalog).unwrap();
    assert!(!serialized.contains(secret_val));
    assert!(!serialized.contains("pd-secret-xyz"));

    // Verify structured telemetry & array bounds on oversized upstream payloads
    let mock = MockJsonTransport::new();
    let many_ports: Vec<u64> = (1..=100).collect();
    let many_certs: Vec<serde_json::Value> = (0..60)
        .map(|i| serde_json::json!({ "common_name": format!("sub{i}.example.com"), "issuer_name": "CA", "not_before": "2026-01-01" }))
        .collect();
    mock.set_handler(move |req| {
        let u = req.url.as_str();
        if u.starts_with(endpoints::SHODAN_BASE) {
            return Ok(TransportResponse::new(
                200,
                serde_json::json!({ "ports": many_ports, "vulns": ["CVE-2024-1111"], "hostnames": ["h1.example.com"], "tags": ["cloud"] }).to_string(),
            ));
        }
        if u.starts_with(endpoints::CRTSH_URL) {
            return Ok(TransportResponse::new(200, serde_json::Value::Array(many_certs.clone()).to_string()));
        }
        Ok(TransportResponse::new(404, "{}"))
    });

    let ip_res = lookup_ioc_across_16_feeds_with_transport("1.1.1.1", &keys, &mock).await;
    let shodan = find_hit(&ip_res.feeds, "shodan_internetdb");
    assert_eq!(shodan.display_name, "Shodan InternetDB");
    assert_eq!(shodan.tier, "zero_key");
    assert!(shodan.metrics.iter().any(|m| m.label == "Open Ports"));
    let ext = shodan.external_url.as_deref().unwrap_or("");
    assert!(ext.starts_with("https://") && ext.ends_with("/host/1.1.1.1"));
    let shodan_raw = shodan
        .raw_data
        .as_ref()
        .and_then(|v| v.as_object())
        .expect("shodan raw_data must be an object");
    let ports_arr = shodan_raw
        .get("ports")
        .and_then(|v| v.as_array())
        .expect("shodan raw_data.ports must be an array");
    assert!(ports_arr.len() <= 25, "raw_data array must be bounded");

    let dom_res = lookup_ioc_across_16_feeds_with_transport("example.com", &keys, &mock).await;
    let crt = find_hit(&dom_res.feeds, "crt_sh");
    assert!(crt
        .metrics
        .iter()
        .any(|m| m.label == "CT Certificates" && m.value == "60"));
    let crt_arr = crt
        .raw_data
        .as_ref()
        .and_then(|v| v.as_array())
        .expect("crt_sh raw_data must be an array");
    assert!(crt_arr.len() <= 25, "crt_sh raw_data array must be bounded");
}

#[tokio::test]
async fn osint_security_hardening_redaction_bounds_rf_key_and_url_allowlist() {
    use soclens_connectors::osint::catalog::redact_json_value;
    use soclens_connectors::osint::{
        build_osint_feed_catalog, filter_osint_secrets, validate_osint_external_url,
        ALLOWED_OSINT_PORTAL_HOSTS,
    };

    // 1. filter_osint_secrets drops non-OSINT secrets and preserves canonical RF + OSINT keys case-insensitively.
    let all_secrets = HashMap::from([
        (
            "db_dsn".into(),
            format!("postgres://{}:{}@db.example/soc", "adm", "tok"),
        ),
        ("splunk_token".into(), "splunk-must-not-pass".into()),
        ("openai_api_key".into(), "sk-proj-must-not-pass".into()),
        ("RF_API_TOKEN".into(), "rf-canary-token-777".into()),
        (
            "VIRUSTOTAL_API_KEY".into(),
            "vt-canary+plus/slash=eq".into(),
        ),
    ]);
    let projected = filter_osint_secrets(&all_secrets);
    assert!(!projected.contains_key("db_dsn"));
    assert!(!projected.contains_key("splunk_token"));
    assert!(!projected.contains_key("openai_api_key"));
    let catalog = build_osint_feed_catalog(true, true, &projected);
    let rf_spec = catalog
        .feeds
        .iter()
        .find(|f| f.id == "recorded_future")
        .expect("recorded_future spec must exist");
    assert!(
        rf_spec.configured,
        "rf_api_token must mark recorded_future configured"
    );
    assert_eq!(rf_spec.setting_key.as_deref(), Some("rf_api_token"));
    let vt_spec = catalog
        .feeds
        .iter()
        .find(|f| f.id == "virustotal")
        .expect("virustotal spec must exist");
    assert!(
        vt_spec.configured,
        "case-insensitive virustotal_api_key must configure feed"
    );

    // 2. redact_json_value redacts sensitive JSON key-value pairs, scrubs literal + percent/form-encoded
    //    secrets, and enforces depth, key-count, key-length, string-length, and total-node bounds.
    let canary = "pd+key/with=chars";
    let encoded_canary = "pd%2Bkey%2Fwith%3Dchars";
    let mut secret_map = serde_json::Map::new();
    secret_map.insert(
        "api_key".into(),
        serde_json::json!("opaque-upstream-key-123"),
    );
    secret_map.insert("Authorization".into(), serde_json::json!("Bearer xyz987"));
    secret_map.insert("password".into(), serde_json::json!("hunter2"));
    secret_map.insert("x-api-key".into(), serde_json::json!("header-secret-999"));
    secret_map.insert(
        "echo_raw".into(),
        serde_json::json!(format!("leaked {canary} and {encoded_canary}")),
    );
    secret_map.insert("long_val".into(), serde_json::json!("A".repeat(1200)));
    secret_map.insert(format!("k_{}", "X".repeat(300)), serde_json::json!("ok"));
    let redacted = redact_json_value(serde_json::Value::Object(secret_map), Some(canary), 0);
    let obj = redacted.as_object().expect("redacted root must be object");
    assert_eq!(
        obj.get("api_key").and_then(|v| v.as_str()),
        Some("[REDACTED]")
    );
    assert_eq!(
        obj.get("Authorization").and_then(|v| v.as_str()),
        Some("[REDACTED]")
    );
    assert_eq!(
        obj.get("password").and_then(|v| v.as_str()),
        Some("[REDACTED]")
    );
    assert_eq!(
        obj.get("x-api-key").and_then(|v| v.as_str()),
        Some("[REDACTED]")
    );
    let mut wide_map = serde_json::Map::new();
    for i in 0..80 {
        wide_map.insert(format!("extra_field_{i:02}"), serde_json::json!(i));
    }
    let redacted_wide = redact_json_value(serde_json::Value::Object(wide_map), None, 0);
    assert_eq!(
        redacted_wide
            .as_object()
            .expect("wide root must be object")
            .len(),
        40,
        "object key count must be capped at 40"
    );
    let echo = obj
        .get("echo_raw")
        .and_then(|v| v.as_str())
        .expect("echo_raw present");
    assert!(!echo.contains(canary), "raw canary leaked: {echo}");
    assert!(
        !echo.contains(encoded_canary),
        "encoded canary leaked: {echo}"
    );
    let long_val = obj
        .get("long_val")
        .and_then(|v| v.as_str())
        .expect("long_val present");
    assert!(
        long_val.chars().count() <= 503,
        "long string must be truncated"
    );
    assert!(
        obj.keys().all(|k| k.chars().count() <= 131),
        "object key length must be bounded"
    );

    // Deep nesting truncation
    let mut deep = serde_json::json!("leaf");
    for _ in 0..10 {
        deep = serde_json::json!({ "nested": deep });
    }
    let redacted_deep = redact_json_value(deep, None, 0);
    let deep_str = serde_json::to_string(&redacted_deep).unwrap();
    assert!(
        deep_str.contains("[truncated]"),
        "deep nesting must truncate"
    );

    // 3. Canary secret echoed by upstream keyed feed in summary, metrics, tags, and raw_data is scrubbed.
    let mock = MockJsonTransport::new();
    let vt_canary = "vt-opaque-canary-secret-42";
    let huge_isp = format!("{vt_canary} {}", "Z".repeat(900));
    mock.set_handler(move |req| {
        if req.url.starts_with(endpoints::ABUSEIPDB_CHECK) {
            return Ok(TransportResponse::new(
                200,
                serde_json::json!({
                    "data": {
                        "abuseConfidenceScore": 92,
                        "totalReports": 15,
                        "countryCode": "US",
                        "isp": huge_isp,
                        "domain": format!("{vt_canary}.example.com"),
                        "usageType": format!("tag-{vt_canary}"),
                        "api_key": "nested-secret-should-redact"
                    }
                })
                .to_string(),
            ));
        }
        Ok(TransportResponse::new(404, "{}"))
    });
    let abuse_keys = HashMap::from([("abuseipdb_api_key".into(), vt_canary.into())]);
    let mut bundle = lookup_ioc_across_16_feeds_with_transport("1.1.1.1", &abuse_keys, &mock).await;
    let abuse_hit = find_hit(&bundle.feeds, "abuseipdb");
    assert_eq!(abuse_hit.status, "ok");
    assert!(
        !abuse_hit.summary.contains(vt_canary),
        "canary leaked into hit.summary: {}",
        abuse_hit.summary
    );
    assert!(abuse_hit.summary.chars().count() <= 503);
    let serialized_hit = serde_json::to_string(abuse_hit).unwrap();
    assert!(
        !serialized_hit.contains(vt_canary),
        "canary leaked into hit payload"
    );
    assert!(
        !serialized_hit.contains("nested-secret-should-redact"),
        "nested api_key leaked into raw_data"
    );

    // strip_raw_data clears raw_data for LLM tool contexts
    assert!(abuse_hit.raw_data.is_some());
    bundle.strip_raw_data();
    assert!(bundle.feeds.iter().all(|f| f.raw_data.is_none()));

    // 4. URL IOC with embedded credentials is blocked with zero egress.
    let cred_mock = MockJsonTransport::new();
    let cred_ioc = format!(
        "https://{}:{}@malicious.example.com/payload",
        "alice", "tok"
    );
    let cred_bundle =
        lookup_ioc_across_16_feeds_with_transport(&cred_ioc, &abuse_keys, &cred_mock).await;
    assert!(cred_bundle.feeds.iter().all(|f| f.status == "blocked"));
    assert!(cred_mock.recorded_requests().is_empty());

    // 5. validate_osint_external_url enforces strict HTTPS + 16-host allowlist + no credentials/ports/IPs.
    let host_primary = ALLOWED_OSINT_PORTAL_HOSTS[0];
    let host_vuln = ALLOWED_OSINT_PORTAL_HOSTS[3];
    let valid_primary = format!("https://{host_primary}/host/1.1.1.1");
    let valid_vuln = format!("https://{host_vuln}/vuln/detail/CVE-2024-3094");
    assert!(validate_osint_external_url(&valid_primary).is_ok());
    assert!(validate_osint_external_url(&valid_vuln).is_ok());
    let bad_urls = [
        "javascript:alert(1)".to_string(),
        "data:text/html,<script>alert(1)</script>".to_string(),
        format!("http://{host_primary}/host/1.1.1.1"),
        "https://evil.example.com/phish".to_string(),
        format!("https://{}:{}@{host_primary}/host/1.1.1.1", "u", "p"),
        format!("https://{host_primary}:8443/host/1.1.1.1"),
        "https://127.0.0.1/admin".to_string(),
        format!("https://{host_primary}/host/1.1.1.1\nX-Injected: 1"),
    ];
    for bad in &bad_urls {
        assert!(
            validate_osint_external_url(bad).is_err(),
            "expected validate_osint_external_url to reject `{bad}`"
        );
    }
}

#[tokio::test]
async fn osint_adversarial_regressions_node_budget_header_keys_lowercase_pct_query_secrets_and_dotless_hosts(
) {
    use soclens_connectors::http_client::validate_external_ioc_target;
    use soclens_connectors::osint::catalog::redact_json_value;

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
    for variant in [spaced_secret, pct_upper, pct_lower, form_upper, form_lower] {
        assert!(
            !echo.contains(variant),
            "secret encoding variant `{variant}` leaked: {echo}"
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

    // 3. URL IOC query-string secrets never leak raw or percent-encoded into hit.external_url,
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

    // 4. H-1 & M-5: validate_external_ioc_target blocks uppercase/non-HTTP credentialed URLs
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

    // 5. H-1, H-2, H-3, H-4, M-1, L-2 adversarial bypass regressions:
    //    - whitespace-wrapped non-HTTP credentialed URLs
    //    - defanged [:]// credentialed URLs redacted in indicator
    //    - leading-dot / percent-encoded / fullwidth IDNA internal/metadata hosts
    //    - explicit hash/cve/vulnerability strict format checks
    //    - colon-separated credential email/scheme-less fallbacks
    //    - filter_osint_16_feed_secrets excludes rf_token/rf_api_token
    use soclens_connectors::osint::{filter_osint_16_feed_secrets, redact_indicator_for_display};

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
    let multi_colon_email = format!("Alert {colon_email}");
    let multi_schemeless_ftp = format!("Alert {schemeless_ftp}");
    let bracketed_cred = format!("https[://]{pair}@example.com/login");
    let parens_cred = format!("https(://){pair}@example.com/login");
    let schemeless_sep_cred = format!("://{pair}@example.com/login");
    let query_url_cred = format!("{pair}@example.com?next=https://ok.example");
    let single_slash_cred = format!("https:/{pair}@example.com/login");
    let proto_rel_cred = format!("//{pair}@example.com/login");
    let paren_defang_cred = format!("https(:)//{pair}@example.com/login");
    let paren_at_cred = format!("https[:]//{pair}(@)example.com/login");
    let path_prefixed_cred = format!("foo/{pair}@example.com");
    let query_nested_cred = format!("https://ok.example/?u={pair}@evil.example");
    let query_nested_sep_cred = format!("https://ok.example/?u=://{pair}@evil.example");
    let nested_redirect_cred =
        format!("https://ok.example/?next={}://{pair}@evil.example", "https");
    let pct_nested_redirect_cred =
        format!("https://ok.example/?next=https%3A%2F%2Falice%3A{secret_pw}%40evil.example");
    let path_in_url_cred = format!("https://ok.example/{pair}@evil.example");
    let query_api_key_url = format!("https://phish.example.com/reset?api_key=sk-proj-{secret_pw}");
    let slack_webhook_url = [
        "https://hooks.",
        "slack",
        ".com/services/T12345678/B12345678/",
        secret_pw,
    ]
    .concat();
    let idn_cred = format!("alice:{secret_pw}@b\u{00FC}cher.example");
    let semi_cred = format!("https:/alice:Pass;{secret_pw}@example.com/login");
    let amp_cred = format!("//alice:Pass&{secret_pw}@example.com/login");
    let zwsp_cred = format!("https:\u{200B}//{secret_pw}@example.com/login");
    let soft_hyphen_slack = [
        "https://hooks.sl\u{00AD}",
        "ack",
        ".com/services/T12345678/B12345678/",
        secret_pw,
    ]
    .concat();
    let soft_hyphen_query = format!("https://ok.example/?u=alice:{secret_pw}@\u{00AD}evil.example");
    let slack_443 = [
        "https://hooks.",
        "slack",
        ".com:443/services/T12345678/B12345678/",
        secret_pw,
    ]
    .concat();
    let slack_dot = [
        "https://hooks.",
        "slack",
        ".com./services/T12345678/B12345678/",
        secret_pw,
    ]
    .concat();
    let oauth_frag = format!("https://app.example.com/callback#access_token={secret_pw}");
    let pct_nested_key = format!(
        "https://edge.example/r?next=https%3A%2F%2Fapi.example%2Fv1%3Fapi_key%3D{secret_pw}"
    );
    let amp_eq_query = format!("https://ok.example/?u=alice:Pass&{secret_pw}=@evil.example");
    let mailto_colon_query = format!("https://ok.example/?u=mailto:a!b:{secret_pw}@example.com");
    let bare_tok_semi = format!(
        "https://ok.example/?next={}://tok;{secret_pw}@evil.example/login",
        "https"
    );
    let bare_tok_pct26 =
        format!("https://ok.example/?next=https%3A%2F%2Ftok%26{secret_pw}%40evil.example");
    let spoof_redacted = format!("https://ok.example/?u=alice:{secret_pw}:[REDACTED]@evil.example");
    let non_ascii_user = format!("https://ok.example/?u=\u{00FC}:{secret_pw}@evil.example");
    let ipv4_mapped_v6 = format!("https://ok.example/?u=alice:{secret_pw}@[::ffff:10.0.0.1]");
    let empty_user_query = format!("https://ok.example/?u=:{secret_pw}@evil.example");
    let subdelim_user_query = format!("https://ok.example/?u=alice!:{secret_pw}@evil.example");
    let empty_user_alert = format!("Alert :{secret_pw}@example.com");
    let dot_tok_semi = format!(
        "https://ok.example/?next={}://tok.v1;{secret_pw}@evil.example",
        "https"
    );
    let amp_path_tok = format!(
        "https://ok.example/?next={}://{secret_pw}&a=1@evil.example/login",
        "https"
    );
    let slack_bs = [
        "https://hooks.",
        "slack",
        ".com\\services\\T12345678\\B12345678\\",
        secret_pw,
    ]
    .concat();
    let slack_dotseg = [
        "https://hooks.",
        "slack",
        ".com/x/../services/T12345678/B12345678/",
        secret_pw,
    ]
    .concat();
    let slack_fullwidth = [
        "https://hooks.sl\u{FF41}",
        "ck",
        ".com/services/T12345678/B12345678/",
        secret_pw,
    ]
    .concat();
    let slack_vs_supp = [
        "https://hooks.sl\u{E0100}",
        "ack",
        ".com/services/T12345678/B12345678/",
        secret_pw,
    ]
    .concat();
    let spoof_pct2f_redacted = format!("alice:{secret_pw}:%2f%2f[REDACTED]@evil.example");
    let pct_email_cred = format!("alice%3A{secret_pw}@example.com");
    let nbsp_cred = format!("Alert\u{00A0}{pair}@example.com");
    for raw in [
        &ws_ftp_dom,
        &ws_ftp_ip,
        &defanged_cred,
        &defanged_hxxps,
        &colon_email,
        &schemeless_ftp,
        &multi_colon_email,
        &multi_schemeless_ftp,
        &bracketed_cred,
        &parens_cred,
        &schemeless_sep_cred,
        &query_url_cred,
        &single_slash_cred,
        &proto_rel_cred,
        &paren_defang_cred,
        &paren_at_cred,
        &path_prefixed_cred,
        &query_nested_cred,
        &query_nested_sep_cred,
        &nested_redirect_cred,
        &pct_nested_redirect_cred,
        &path_in_url_cred,
        &query_api_key_url,
        &slack_webhook_url,
        &idn_cred,
        &semi_cred,
        &amp_cred,
        &zwsp_cred,
        &soft_hyphen_slack,
        &soft_hyphen_query,
        &slack_443,
        &slack_dot,
        &oauth_frag,
        &pct_nested_key,
        &amp_eq_query,
        &mailto_colon_query,
        &bare_tok_semi,
        &bare_tok_pct26,
        &spoof_redacted,
        &spoof_pct2f_redacted,
        &non_ascii_user,
        &ipv4_mapped_v6,
        &empty_user_query,
        &subdelim_user_query,
        &empty_user_alert,
        &dot_tok_semi,
        &amp_path_tok,
        &slack_bs,
        &slack_dotseg,
        &slack_fullwidth,
        &slack_vs_supp,
        &pct_email_cred,
        &nbsp_cred,
    ] {
        let res = lookup_ioc_across_16_feeds_with_transport(raw, &keys, &ws_mock).await;
        assert!(
            res.feeds.iter().all(|f| f.status == "blocked"),
            "expected all feeds blocked with zero egress for `{raw}`"
        );
        assert!(
            !res.indicator.contains(secret_pw),
            "password leaked in bundle.indicator for `{raw}`: {}",
            res.indicator
        );
        let disp = redact_indicator_for_display(raw);
        assert!(
            !disp.contains(secret_pw),
            "password leaked in redact_indicator_for_display for `{raw}`: {disp}"
        );
    }
    assert!(ws_mock.recorded_requests().is_empty());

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
    assert!(validate_external_ioc_target(&pct_email_cred, Some("email")).is_err());
    assert!(validate_external_ioc_target("[1.1.1.1]", Some("ip")).is_err());
    assert!(validate_external_ioc_target("[[1.1.1.1]]", Some("ip")).is_err());
    assert!(validate_external_ioc_target("[2001:4860:4860::8888]", Some("ip")).is_ok());

    // M-3: Direct mutation-killing tests for case-insensitive `[REDACTED` placeholder blocking
    // on otherwise-valid public URLs (relies solely on the `[REDACTED` guard).
    for placeholder_url in [
        "https://example.com/?api_key=[REDACTED]",
        "https://example.com/?api_key=[redacted]",
        "https://example.com/callback#access_token=[REDACTED]",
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

    // H-4: Explicit hash / cve / vulnerability kinds enforce canonical format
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

    // L-2: filter_osint_16_feed_secrets excludes RF and non-OSINT secrets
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
