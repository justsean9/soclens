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
    if let Some(serde_json::Value::Object(map)) = &shodan.raw_data {
        let ports_arr = map.get("ports").and_then(|v| v.as_array()).unwrap();
        assert!(ports_arr.len() <= 25, "raw_data array must be bounded");
    }

    let dom_res = lookup_ioc_across_16_feeds_with_transport("example.com", &keys, &mock).await;
    let crt = find_hit(&dom_res.feeds, "crt_sh");
    assert!(crt
        .metrics
        .iter()
        .any(|m| m.label == "CT Certificates" && m.value == "60"));
    if let Some(serde_json::Value::Array(arr)) = &crt.raw_data {
        assert!(arr.len() <= 25);
    }
}
