use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use serde_json::{json, Value};
use soclens_connectors::http_client::MAX_PAYLOAD_BYTES;
use soclens_connectors::provider::builtin_provider_descriptors;
use soclens_connectors::sentinelone::{
    compute_s1_retry_delay_ms, is_s1_status_retryable, parse_s1_agent_package_row,
    parse_s1_retry_after_ms, parse_s1_retry_after_ms_at, parse_s1_threat_notes,
    parse_s1_threat_row, parse_s1_unified_exclusion_row, validate_s1_dv_date_range,
    validate_s1_dv_query, S1ActivityFilter, S1AgentFilter, S1DvOptions, S1RetryPolicy,
    S1TenantScope, SentinelOneConnector, MAX_S1_PAGES, MAX_S1_RETRIES, MAX_S1_RETRY_DELAY_MS,
};
use soclens_connectors::transport::mock::MockJsonTransport;
use soclens_connectors::transport::{HttpMethod, TransportRequest, TransportResponse};
use soclens_connectors::ConnectorError;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const S1_URL: &str = "https://s1.sim-corp.test";
const S1_TOK: &str = "mock-s1-apitoken-alpha-9988";

fn conn() -> SentinelOneConnector {
    SentinelOneConnector {
        base_url: S1_URL.into(),
        api_token: S1_TOK.into(),
        verify_ssl: true,
    }
}

fn qv<'a>(req: &'a TransportRequest, key: &str) -> Option<&'a str> {
    req.query
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn json_resp(status: u16, val: Value) -> TransportResponse {
    let mut r = TransportResponse::new(status, val.to_string());
    r.headers
        .insert("content-type".into(), "application/json".into());
    r
}

#[test]
fn connector_defaults_debug_redaction_and_threat_note_parsing() {
    let def = SentinelOneConnector::default();
    assert!(def.verify_ssl);
    assert!(def.base_url.is_empty());

    let c = conn();
    let dbg = format!("{c:?}");
    assert!(!dbg.contains(S1_TOK));
    assert!(dbg.contains("[REDACTED]"));

    let row = json!({
        "id": "sim-s1-1",
        "agentDetectionInfo": { "siteId": "9900", "siteName": "SIM-SITE-LIVE", "agentIpV4": "192.0.2.42", "agentLastLoggedInUserName": "simuser" },
        "agentRealtimeInfo": { "siteId": "9900", "siteName": "SIM-SITE-LIVE", "agentComputerName": "wks-01" },
        "threatInfo": { "threatName": "Encoded PowerShell Bearer mock_secret_1234567890", "confidenceLevel": "malicious", "incidentStatus": "unresolved", "analystVerdict": "undefined", "classification": "Trojan", "filePath": "C:\\Temp\\bad.exe", "createdAt": "2026-12-06T11:30:00Z" }
    });
    let map = HashMap::from([("9900".into(), "TENANT-99".into())]);
    let item = parse_s1_threat_row(&row, "ws_default", &map);
    assert_eq!(item.id, "s1_sim-s1-1");
    assert_eq!(item.severity, "critical");
    assert_eq!(item.tenant_id, "TENANT-99");
    assert!(!item.title.contains("mock_secret_1234567890"));
    assert!(item.entities.contains(&"wks-01".to_string()));
    assert!(item.entities.contains(&"192.0.2.42".to_string()));

    let s1_desc = builtin_provider_descriptors()
        .into_iter()
        .find(|p| p.id == "sentinel_one")
        .expect("s1 provider");
    assert!(
        !s1_desc
            .actions
            .iter()
            .any(|a| a.id == "resolve_and_isolate"
                || a.label.to_ascii_lowercase().contains("isolate"))
    );

    let notes = parse_s1_threat_notes(&json!({
        "data": [
            { "id": "n-old", "text": "Initial check Bearer secret_token_1234567890ab", "creator": "alice", "createdAt": "2026-12-06T10:00:00Z" },
            { "id": "n-new", "text": "Confirmed false positive", "creatorName": "bob", "createdAt": "2026-12-06T11:00:00Z" }
        ]
    }));
    assert_eq!(notes.len(), 2);
    assert_eq!(notes[0].id, "n-new");
    assert!(!notes[1].text.contains("secret_token_1234567890ab"));
}

#[tokio::test]
async fn verify_ssl_false_preserves_scheme_guard_and_pagination_handles_multipage_limit_and_cycle()
{
    let mut insecure = conn();
    insecure.base_url = "http://s1.sim-corp.test".into();
    insecure.verify_ssl = false;
    let err = insecure.check_connection().await.unwrap_err();
    assert!(matches!(err, ConnectorError::GuardBlocked(_)));

    // 1. Multi-page pagination + truncation to limit
    let mock = MockJsonTransport::new();
    mock.set_handler(|req| match qv(req, "cursor") {
        None => Ok(json_resp(
            200,
            json!({
                "data": [
                    { "id": "ag-1", "computerName": "wks-01.sim-corp.test", "siteId": "s-1", "siteName": "Alpha" },
                    { "id": "ag-2", "computerName": "wks-02.sim-corp.test", "siteId": "s-1", "siteName": "Alpha" }
                ],
                "pagination": { "nextCursor": "cur-2" }
            }),
        )),
        Some("cur-2") => Ok(json_resp(
            200,
            json!({
                "data": [
                    { "id": "ag-3", "computerName": "wks-03.sim-corp.test", "siteId": "s-1", "siteName": "Alpha" },
                    { "id": "ag-4", "computerName": "wks-04.sim-corp.test", "siteId": "s-1", "siteName": "Alpha" }
                ],
                "pagination": { "nextCursor": null }
            }),
        )),
        _ => Err(ConnectorError::Http("unexpected cursor".into())),
    });
    let agents = conn()
        .fetch_agents_with_transport(
            &S1AgentFilter {
                site_ids: vec!["s-1".into()],
                limit: Some(3),
                ..Default::default()
            },
            &mock,
        )
        .await
        .unwrap();
    assert_eq!(agents.len(), 3);
    assert_eq!(agents[2].id, "ag-3");
    assert_eq!(mock.recorded_requests().len(), 2);

    // 2. Max-pages guard stops cleanly at MAX_S1_PAGES (25)
    let max_mock = MockJsonTransport::new();
    let seq = Arc::new(AtomicUsize::new(0));
    let seq_ref = seq.clone();
    max_mock.set_handler(move |_| {
        let n = seq_ref.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(json_resp(
            200,
            json!({
                "data": [{ "id": format!("ag-{n}"), "computerName": format!("host-{n}.sim-corp.test") }],
                "pagination": { "nextCursor": format!("cur-{n}") }
            }),
        ))
    });
    let capped = conn()
        .fetch_agents_with_transport(
            &S1AgentFilter {
                limit: Some(100),
                ..Default::default()
            },
            &max_mock,
        )
        .await
        .unwrap();
    assert_eq!(capped.len(), MAX_S1_PAGES);
    assert_eq!(max_mock.recorded_requests().len(), MAX_S1_PAGES);

    // 3. Cursor-cycle guard fails closed
    let cycle_mock = MockJsonTransport::new();
    cycle_mock.set_handler(|req| {
        let next = match qv(req, "cursor") {
            None => "cur-a",
            Some("cur-a") => "cur-b",
            Some("cur-b") => "cur-a",
            _ => "cur-x",
        };
        Ok(json_resp(
            200,
            json!({
                "data": [{ "id": "ag-loop", "computerName": "loop.sim-corp.test" }],
                "pagination": { "nextCursor": next }
            }),
        ))
    });
    let cyc_err = conn()
        .fetch_agents_with_transport(
            &S1AgentFilter {
                limit: Some(50),
                ..Default::default()
            },
            &cycle_mock,
        )
        .await
        .unwrap_err();
    assert!(matches!(cyc_err, ConnectorError::GuardBlocked(_)));
    assert!(cyc_err.to_string().contains("cycle"));
}

#[tokio::test]
async fn retry_after_backoff_exhaustion_payload_cap_and_token_scrubbing() {
    let hdr_5 = HashMap::from([("Retry-After".into(), "5".into())]);
    assert_eq!(parse_s1_retry_after_ms(&hdr_5), Some(5_000));
    let hdr_big = HashMap::from([("retry-after".into(), "999".into())]);
    assert_eq!(
        parse_s1_retry_after_ms(&hdr_big),
        Some(MAX_S1_RETRY_DELAY_MS)
    );
    let hdr_bad = HashMap::from([("retry-after".into(), "not-int".into())]);
    assert_eq!(parse_s1_retry_after_ms(&hdr_bad), None);
    assert_eq!(
        compute_s1_retry_delay_ms(503, &HashMap::new(), 2, 250, MAX_S1_RETRY_DELAY_MS),
        1_000
    );

    // Retry sequence: 429 (Retry-After: 5) -> 429 (Retry-After: 40 clamped to 10s) -> 503 -> 200
    let mock = MockJsonTransport::new();
    let count = Arc::new(AtomicUsize::new(0));
    let c_ref = count.clone();
    mock.set_handler(move |_| {
        let n = c_ref.fetch_add(1, Ordering::SeqCst);
        match n {
            0 => {
                let mut r = TransportResponse::new(429, "rate limited");
                r.headers.insert("Retry-After".into(), "5".into());
                Ok(r)
            }
            1 => {
                let mut r = TransportResponse::new(429, "still limited");
                r.headers.insert("retry-after".into(), "40".into());
                Ok(r)
            }
            2 => Ok(TransportResponse::new(503, "unavailable")),
            _ => Ok(json_resp(200, json!({ "data": { "version": "24.2" } }))),
        }
    });
    let policy = S1RetryPolicy {
        sleep_on_retry: false,
        ..Default::default()
    };
    let req = TransportRequest::get(format!("{S1_URL}/web/api/v2.1/system/info"));
    let (val, delays) = conn()
        .send_json_with_retry_policy(req.clone(), &mock, policy)
        .await
        .unwrap();
    assert_eq!(val.pointer("/data/version"), Some(&json!("24.2")));
    assert_eq!(count.load(Ordering::SeqCst), 4);
    assert_eq!(delays, vec![5_000, MAX_S1_RETRY_DELAY_MS, 1_000]);

    // Exhaustion after MAX_S1_RETRIES (4 attempts) + token scrubbing
    let exh_mock = MockJsonTransport::new();
    let exh_cnt = Arc::new(AtomicUsize::new(0));
    let e_ref = exh_cnt.clone();
    exh_mock.set_handler(move |_| {
        e_ref.fetch_add(1, Ordering::SeqCst);
        Ok(TransportResponse::new(
            503,
            format!("upstream error leaked {S1_TOK}"),
        ))
    });
    let err = conn()
        .send_json_with_retry_policy(req.clone(), &exh_mock, policy)
        .await
        .unwrap_err();
    assert_eq!(exh_cnt.load(Ordering::SeqCst), MAX_S1_RETRIES + 1);
    assert!(!err.to_string().contains(S1_TOK));
    assert!(err.to_string().contains("[REDACTED]"));

    // Payload cap enforcement (> MAX_PAYLOAD_BYTES)
    let big_mock = MockJsonTransport::new();
    let oversized = "x".repeat(MAX_PAYLOAD_BYTES + 1);
    big_mock.set_handler(move |_| Ok(TransportResponse::new(200, oversized.clone())));
    let cap_err = conn()
        .send_json_with_retry_policy(req, &big_mock, policy)
        .await
        .unwrap_err();
    assert!(matches!(cap_err, ConnectorError::GuardBlocked(_)));
}

#[tokio::test]
async fn deep_visibility_validation_polling_limit_clamp_timeout_and_redaction() {
    for bad in [
        "",
        "   ",
        "SrcProcName = 'cmd.exe'\n",
        "SrcProcName = 'cmd.exe'\r",
        "SrcProcName = 'cmd.exe'\0",
        "SrcProcName\u{200B} = 'cmd.exe'",
        "SrcProcName\u{202E} = 'cmd.exe'",
        &"a".repeat(4097),
    ] {
        assert!(
            matches!(
                validate_s1_dv_query(bad),
                Err(ConnectorError::GuardBlocked(_))
            ),
            "DV query should be blocked: {bad:?}"
        );
    }
    assert!(validate_s1_dv_query(&"a".repeat(4096)).is_ok());

    let mock = MockJsonTransport::new();
    let polls = Arc::new(AtomicUsize::new(0));
    let p_ref = polls.clone();
    mock.set_handler(move |req| {
        if req.method == HttpMethod::Post && req.url.ends_with("/dv/init-query") {
            return Ok(json_resp(200, json!({ "data": { "queryId": "dv-q-01" } })));
        }
        if req.url.ends_with("/dv/query-status") {
            let n = p_ref.fetch_add(1, Ordering::SeqCst);
            let state = if n == 0 { "RUNNING" } else { "FINISHED" };
            return Ok(json_resp(
                200,
                json!({ "data": { "responseState": state, "progressStatus": if n == 0 { 40 } else { 100 } } }),
            ));
        }
        if req.url.ends_with("/dv/events") {
            return Ok(json_resp(
                200,
                json!({
                    "data": [
                        { "processCmd": format!("curl -H 'Authorization: Bearer {S1_TOK}'"), "srcProcName": "curl", "siteId": "site-1" }
                    ],
                    "pagination": { "nextCursor": null }
                }),
            ));
        }
        Err(ConnectorError::Http("unexpected route".into()))
    });
    let res = conn()
        .run_deep_visibility_query_with_transport(
            "SrcProcName = 'curl'",
            &S1DvOptions {
                limit: 500, // clamped to <= 100
                site_ids: vec!["site-1".into()],
                poll_interval_ms: 0,
                ..Default::default()
            },
            &mock,
        )
        .await
        .unwrap();
    assert_eq!(res.query_id, "dv-q-01");
    assert_eq!(res.status, "FINISHED");
    assert_eq!(res.events.len(), 1);
    assert!(!res.events[0].to_string().contains(S1_TOK));
    let events_req = mock
        .recorded_requests()
        .into_iter()
        .find(|r| r.url.ends_with("/dv/events"))
        .expect("dv/events recorded");
    assert_eq!(qv(&events_req, "limit"), Some("100"));

    // Failed DV status + poll exhaustion timeout
    let fail_mock = MockJsonTransport::new();
    fail_mock.set_handler(|req| {
        if req.url.ends_with("/dv/init-query") {
            Ok(json_resp(200, json!({ "data": { "queryId": "dv-bad" } })))
        } else {
            Ok(json_resp(
                200,
                json!({ "data": { "responseState": "CANCELLED" } }),
            ))
        }
    });
    assert!(conn()
        .run_deep_visibility_query_with_transport(
            "SrcProcName = 'cmd.exe'",
            &S1DvOptions {
                poll_interval_ms: 0,
                ..Default::default()
            },
            &fail_mock
        )
        .await
        .is_err());

    let to_mock = MockJsonTransport::new();
    to_mock.set_handler(|req| {
        if req.url.ends_with("/dv/init-query") {
            Ok(json_resp(200, json!({ "data": { "queryId": "dv-slow" } })))
        } else {
            Ok(json_resp(
                200,
                json!({ "data": { "responseState": "RUNNING" } }),
            ))
        }
    });
    let to_err = conn()
        .run_deep_visibility_query_with_transport(
            "SrcProcName = 'cmd.exe'",
            &S1DvOptions {
                max_polls: 2,
                poll_interval_ms: 1,
                timeout_ms: 500,
                ..Default::default()
            },
            &to_mock,
        )
        .await
        .unwrap_err();
    assert!(matches!(to_err, ConnectorError::Http(_)));

    // Malicious queryId path traversal rejected
    let trav_mock = MockJsonTransport::new();
    trav_mock.set_handler(|_| {
        Ok(json_resp(
            200,
            json!({ "data": { "queryId": "../admin?x=1" } }),
        ))
    });
    let trav_err = conn()
        .run_deep_visibility_query_with_transport(
            "SrcProcName = 'cmd.exe'",
            &S1DvOptions::default(),
            &trav_mock,
        )
        .await
        .unwrap_err();
    assert!(matches!(trav_err, ConnectorError::GuardBlocked(_)));
}

#[tokio::test]
async fn agents_activities_packages_and_unified_exclusions_endpoints_verified() {
    let mock = MockJsonTransport::new();
    mock.set_handler(|req| {
        if req.url.ends_with("/web/api/v2.1/agents") {
            return Ok(json_resp(
                200,
                json!({
                    "data": [{
                        "id": "ag-10", "computerName": "srv-sim-01.ad.sim-corp.test",
                        "siteId": "site-a", "siteName": "Alpha", "osName": "Linux",
                        "networkStatus": "connected", "isActive": true, "externalIp": "198.51.100.10",
                        "networkInterfaces": [{ "inet": ["192.0.2.10"] }]
                    }]
                }),
            ));
        }
        if req.url.ends_with("/web/api/v2.1/activities") {
            return Ok(json_resp(
                200,
                json!({
                    "data": [{
                        "id": "act-10", "activityType": 19, "primaryDescription": "Threat mitigated",
                        "threatId": "thr-1", "siteId": "site-a", "createdAt": "2026-12-10T10:00:00Z"
                    }]
                }),
            ));
        }
        if req.url.ends_with("/web/api/v2.1/update/agent/packages") {
            return Ok(json_resp(
                200,
                json!({
                    "data": [{
                        "id": "pkg-1", "fileName": "SentinelAgent_linux_v24.rpm",
                        "version": "24.2.1", "osType": "linux", "status": "ga", "siteId": "site-a", "fileSize": 1024
                    }]
                }),
            ));
        }
        if req.url.ends_with("/web/api/v2.1/unified-exclusions") {
            return Ok(json_resp(
                200,
                json!({
                    "data": [{
                        "id": "exc-1", "type": "path", "value": "/opt/sim-app/*",
                        "osType": "linux", "mode": "suppress", "actions": ["detect", "mitigate"],
                        "scope": { "siteIds": ["site-a"] }
                    }]
                }),
            ));
        }
        Err(ConnectorError::Http(format!("Unexpected endpoint: {}", req.url)))
    });

    let c = conn();
    let agents = c
        .fetch_agents_with_transport(
            &S1AgentFilter {
                computer_name_contains: Some("srv-sim".into()),
                site_ids: vec!["site-a".into()],
                limit: Some(10),
                ..Default::default()
            },
            &mock,
        )
        .await
        .unwrap();
    assert_eq!(agents.len(), 1);
    assert_eq!(agents[0].computer_name, "srv-sim-01.ad.sim-corp.test");
    assert!(agents[0].ip_addresses.contains(&"192.0.2.10".to_string()));

    let acts = c
        .fetch_activities_with_transport(
            &S1ActivityFilter {
                threat_ids: vec!["thr-1".into()],
                site_ids: vec!["site-a".into()],
                limit: Some(10),
                ..Default::default()
            },
            &mock,
        )
        .await
        .unwrap();
    assert_eq!(acts.len(), 1);
    assert_eq!(acts[0].activity_type, 19);

    let pkgs = c
        .fetch_agent_packages_with_transport(&["site-a".into()], 10, &mock)
        .await
        .unwrap();
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0].version, "24.2.1");

    let excls = c
        .fetch_unified_exclusions_with_transport(&["site-a".into()], 10, &mock)
        .await
        .unwrap();
    assert_eq!(excls.len(), 1);
    assert_eq!(excls[0].site_ids, vec!["site-a"]);

    let urls: Vec<String> = mock
        .recorded_requests()
        .into_iter()
        .map(|r| r.url)
        .collect();
    assert!(urls
        .iter()
        .any(|u| u.ends_with("/web/api/v2.1/unified-exclusions")));
    assert!(!urls.iter().any(|u| u.ends_with("/web/api/v2.1/exclusions")));
    for req in mock.recorded_requests() {
        assert_eq!(req.header_value("authorization"), Some("[REDACTED]"));
    }
}

#[tokio::test]
async fn threat_lifecycle_sites_and_connection_with_transport() {
    let mock = MockJsonTransport::new();
    mock.set_handler(|req| {
        if req.url.ends_with("/system/info") {
            return Ok(json_resp(200, json!({ "data": { "version": "24.2.0" } })));
        }
        if req.url.ends_with("/sites") {
            return Ok(json_resp(
                200,
                json!({ "data": { "sites": [{ "id": "s-1", "name": "Alpha", "accountName": "ACME", "tenant_id": "tenant-alpha" }] } }),
            ));
        }
        if req.url.ends_with("/threats") {
            return Ok(json_resp(
                200,
                json!({ "data": [{ "id": "thr-1", "agentRealtimeInfo": { "siteId": "s-1", "siteName": "Alpha", "agentComputerName": "wks-01.sim-corp.test" }, "threatInfo": { "threatName": "Trojan", "confidenceLevel": "malicious" } }] }),
            ));
        }
        if req.method == HttpMethod::Post && (req.url.ends_with("/threats/analyst-verdict") || req.url.ends_with("/threats/incident") || req.url.ends_with("/threats/notes")) {
            return Ok(json_resp(200, json!({ "data": { "affected": 1 } })));
        }
        if req.method == HttpMethod::Get && req.url.ends_with("/threats/thr-1/notes") {
            return Ok(json_resp(200, json!({ "data": [{ "id": "n-1", "text": "Handled", "creator": "alice", "createdAt": "2026-12-10T10:00:00Z" }] })));
        }
        Err(ConnectorError::Http(format!("Unexpected: {}", req.url)))
    });

    let c = conn();
    assert!(c
        .check_connection_with_transport(&mock)
        .await
        .unwrap()
        .contains("24.2.0"));
    let sites = c.fetch_sites_with_transport(50, &mock).await.unwrap();
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].tenant_id, "tenant-alpha");
    let threats = c
        .fetch_threats_with_transport("ws_default", 10, &mock)
        .await
        .unwrap();
    assert_eq!(threats.len(), 1);
    assert_eq!(threats[0].external_id, "thr-1");
    let wb = c
        .resolve_threat_with_transport("thr-1", "true_positive", "resolved", "Closed safely", &mock)
        .await
        .unwrap();
    assert!(wb.synced);
    let added = c
        .add_threat_note_with_transport("thr-1", "Followup Bearer secret_tok_1234567890abcd", &mock)
        .await
        .unwrap();
    assert!(!added.text.contains("secret_tok_1234567890abcd"));
    let notes = c
        .list_threat_notes_with_transport("thr-1", &mock)
        .await
        .unwrap();
    assert_eq!(notes.len(), 1);
}

#[tokio::test]
async fn post_does_not_retry_5xx_and_http_date_retry_after_and_url_query_fragment_blocked() {
    // MEDIUM-5: Non-idempotent POST must NEVER retry on 502/503/504, but MAY retry on 429.
    assert!(!is_s1_status_retryable(HttpMethod::Post, 502));
    assert!(!is_s1_status_retryable(HttpMethod::Post, 503));
    assert!(!is_s1_status_retryable(HttpMethod::Post, 504));
    assert!(is_s1_status_retryable(HttpMethod::Post, 429));
    assert!(is_s1_status_retryable(HttpMethod::Get, 502));
    assert!(is_s1_status_retryable(HttpMethod::Get, 503));
    assert!(is_s1_status_retryable(HttpMethod::Get, 504));

    let policy = S1RetryPolicy {
        sleep_on_retry: false,
        ..Default::default()
    };
    for status in [502u16, 503, 504] {
        let mock = MockJsonTransport::new();
        let hits = Arc::new(AtomicUsize::new(0));
        let h_ref = hits.clone();
        mock.set_handler(move |_| {
            h_ref.fetch_add(1, Ordering::SeqCst);
            Ok(TransportResponse::new(status, "gateway error"))
        });
        let req = TransportRequest::post(format!("{S1_URL}/web/api/v2.1/threats/notes"));
        let err = conn()
            .send_json_with_retry_policy(req, &mock, policy)
            .await
            .unwrap_err();
        assert!(matches!(err, ConnectorError::Upstream { status: s, .. } if s == status));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "POST must not retry on HTTP {status}"
        );
    }

    // POST on 429 retries safely and succeeds
    let rl_mock = MockJsonTransport::new();
    let rl_hits = Arc::new(AtomicUsize::new(0));
    let rl_ref = rl_hits.clone();
    rl_mock.set_handler(move |_| {
        if rl_ref.fetch_add(1, Ordering::SeqCst) == 0 {
            let mut r = TransportResponse::new(429, "rate limited");
            r.headers.insert("Retry-After".into(), "2".into());
            Ok(r)
        } else {
            Ok(json_resp(200, json!({ "data": { "queryId": "dv-ok" } })))
        }
    });
    let (ok_val, delays) = conn()
        .send_json_with_retry_policy(
            TransportRequest::post(format!("{S1_URL}/web/api/v2.1/dv/init-query")),
            &rl_mock,
            policy,
        )
        .await
        .unwrap();
    assert_eq!(ok_val.pointer("/data/queryId"), Some(&json!("dv-ok")));
    assert_eq!(rl_hits.load(Ordering::SeqCst), 2);
    assert_eq!(delays, vec![2_000]);

    // MEDIUM-5: RFC 9110 HTTP-date Retry-After parsing
    let base = Utc.with_ymd_and_hms(2026, 12, 11, 10, 0, 0).unwrap();
    let imf_hdr = HashMap::from([("Retry-After".into(), "Fri, 11 Dec 2026 10:00:06 GMT".into())]);
    assert_eq!(parse_s1_retry_after_ms_at(&imf_hdr, base), Some(6_000));
    let imf_clamped =
        HashMap::from([("retry-after".into(), "Fri, 11 Dec 2026 10:05:00 GMT".into())]);
    assert_eq!(
        parse_s1_retry_after_ms_at(&imf_clamped, base),
        Some(MAX_S1_RETRY_DELAY_MS)
    );
    let rfc850_hdr = HashMap::from([(
        "Retry-After".into(),
        "Friday, 11-Dec-26 10:00:04 GMT".into(),
    )]);
    assert_eq!(parse_s1_retry_after_ms_at(&rfc850_hdr, base), Some(4_000));
    let asctime_hdr = HashMap::from([("Retry-After".into(), "Fri Dec 11 10:00:03 2026".into())]);
    assert_eq!(parse_s1_retry_after_ms_at(&asctime_hdr, base), Some(3_000));
    let past_hdr = HashMap::from([("Retry-After".into(), "Fri, 11 Dec 2026 09:59:50 GMT".into())]);
    assert_eq!(parse_s1_retry_after_ms_at(&past_hdr, base), Some(0));

    // Live Utc::now() + 5s IMF-fixdate header via public parse_s1_retry_after_ms
    let live_target = (Utc::now() + ChronoDuration::seconds(5))
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string();
    let live_ms = parse_s1_retry_after_ms(&HashMap::from([("Retry-After".into(), live_target)]))
        .expect("live HTTP-date must parse");
    assert!(live_ms <= 6_000, "unexpected live HTTP-date ms: {live_ms}");

    // MEDIUM-6: Reject base_url with ?query or #fragment
    let mock = MockJsonTransport::new();
    for bad_url in [
        "https://s1.sim-corp.test?foo=bar",
        "https://s1.sim-corp.test?",
        "https://s1.sim-corp.test#frag",
        "https://s1.sim-corp.test#",
        "https://s1.sim-corp.test/path?x=1#y",
    ] {
        let mut c = conn();
        c.base_url = bad_url.into();
        let err = c.check_connection_with_transport(&mock).await.unwrap_err();
        assert!(
            matches!(err, ConnectorError::GuardBlocked(_)),
            "URL {bad_url} must be blocked, got {err:?}"
        );
    }
    assert!(mock.recorded_requests().is_empty());
}

#[tokio::test]
async fn dv_date_range_validation_enforces_rfc3339_ordering_and_30_day_cap() {
    // Valid explicit range within 30 days
    let ok = validate_s1_dv_date_range(Some("2026-11-15T00:00:00Z"), Some("2026-12-10T00:00:00Z"))
        .unwrap();
    assert_eq!(ok.0, "2026-11-15T00:00:00+00:00");
    assert_eq!(ok.1, "2026-12-10T00:00:00+00:00");

    // Equal timestamps are valid (from_date <= to_date)
    assert!(
        validate_s1_dv_date_range(Some("2026-12-10T00:00:00Z"), Some("2026-12-10T00:00:00Z"),)
            .is_ok()
    );

    // Invalid formats, inverted range, and > 30 day span fail closed
    for (from_d, to_d, label) in [
        (Some("2026-12-10"), None, "missing time/tz"),
        (None, Some("not-a-timestamp"), "garbage to_date"),
        (Some("2026-12-10T00:00:00Z\n"), None, "control char"),
        (
            Some("2026-12-11T00:00:00Z"),
            Some("2026-12-10T00:00:00Z"),
            "inverted range",
        ),
        (
            Some("2026-10-01T00:00:00Z"),
            Some("2026-12-10T00:00:00Z"),
            "oversized 70-day span",
        ),
    ] {
        let err = validate_s1_dv_date_range(from_d, to_d).unwrap_err();
        assert!(
            matches!(err, ConnectorError::GuardBlocked(_)),
            "expected GuardBlocked for {label}, got {err:?}"
        );
    }

    // Also verify run_deep_visibility_query blocks before sending any HTTP request
    let mock = MockJsonTransport::new();
    let err = conn()
        .run_deep_visibility_query_with_transport(
            "SrcProcName = 'cmd.exe'",
            &S1DvOptions {
                from_date: Some("2026-01-01T00:00:00Z".into()),
                to_date: Some("2026-12-01T00:00:00Z".into()),
                ..Default::default()
            },
            &mock,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ConnectorError::GuardBlocked(_)));
    assert!(mock.recorded_requests().is_empty());
}

#[tokio::test]
async fn db_site_mappings_override_upstream_names_and_tenant_id_and_filter_packages_exclusions() {
    // HIGH-5: Real S1 /sites lacks /tenant_id, and spoofed upstream name/tenant_id must NOT override DB map.
    let mock = MockJsonTransport::new();
    mock.set_handler(|req| {
        if req.url.ends_with("/web/api/v2.1/sites") {
            return Ok(json_resp(
                200,
                json!({
                    "data": {
                        "sites": [
                            { "id": "site-100", "name": "Acme US-East", "accountName": "HoldCo" },
                            { "id": "site-200", "name": "tenant-alpha", "accountName": "tenant-alpha", "tenant_id": "tenant-alpha" },
                            { "id": "site-300", "name": "tenant-alpha", "tenant_id": "tenant-alpha" }
                        ]
                    }
                }),
            ));
        }
        Err(ConnectorError::Http(format!("Unexpected: {}", req.url)))
    });

    let db_map = HashMap::from([
        ("site-100".into(), "tenant-alpha".into()),
        ("Acme US-East".into(), "tenant-alpha".into()),
        ("site-200".into(), "tenant-beta".into()),
    ]);

    let scope = conn()
        .resolve_tenant_site_scope_with_map("tenant-alpha", &db_map, &mock)
        .await
        .unwrap();
    assert!(!scope.no_matching_sites);
    assert_eq!(
        scope.site_ids,
        vec!["site-100".to_string()],
        "DB mapping must select site-100 and reject spoofed site-200 and unmapped site-300"
    );

    // MEDIUM-7: filter_agent_packages and filter_unified_exclusions
    let pkgs = vec![
        parse_s1_agent_package_row(
            &json!({ "id": "p-alpha", "siteId": "site-100", "scopeLevel": "site", "version": "24.2" }),
        ),
        parse_s1_agent_package_row(
            &json!({ "id": "p-beta", "siteId": "site-200", "scopeLevel": "site", "version": "24.2", "tenant_id": "tenant-alpha" }),
        ),
        parse_s1_agent_package_row(
            &json!({ "id": "p-global", "scopeLevel": "global", "version": "24.2" }),
        ),
        parse_s1_agent_package_row(
            &json!({ "id": "p-missing-sid", "scopeLevel": "site", "version": "24.2" }),
        ),
    ];
    let kept_pkgs = scope.filter_agent_packages("tenant-alpha", pkgs.clone());
    let pkg_ids: Vec<&str> = kept_pkgs.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(pkg_ids, vec!["p-alpha", "p-global"]);

    let excls = vec![
        parse_s1_unified_exclusion_row(
            &json!({ "id": "e-alpha", "type": "path", "value": "/opt/a", "scope": { "siteIds": ["site-100"] } }),
        ),
        parse_s1_unified_exclusion_row(
            &json!({ "id": "e-beta", "type": "path", "value": "/opt/b", "scope": { "siteIds": ["site-200"] }, "tenant_id": "tenant-alpha" }),
        ),
        parse_s1_unified_exclusion_row(
            &json!({ "id": "e-mixed", "type": "path", "value": "/opt/m", "scope": { "siteIds": ["site-100", "site-200"] } }),
        ),
        parse_s1_unified_exclusion_row(
            &json!({ "id": "e-global", "type": "path", "value": "/opt/g", "scope": { "scopeLevel": "global" } }),
        ),
    ];
    let kept_excls = scope.filter_unified_exclusions("tenant-alpha", excls.clone());
    let excl_ids: Vec<&str> = kept_excls.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(excl_ids, vec!["e-alpha", "e-global"]);

    // Global scope honors DB map: excludes site-100/site-200, keeps global items
    let global_scope = conn()
        .resolve_tenant_site_scope_with_map("global", &db_map, &mock)
        .await
        .unwrap();
    assert_eq!(
        global_scope
            .filter_agent_packages("global", pkgs.clone())
            .into_iter()
            .map(|p| p.id)
            .collect::<Vec<_>>(),
        vec!["p-global".to_string()]
    );
    assert_eq!(
        global_scope
            .filter_unified_exclusions("global", excls.clone())
            .into_iter()
            .map(|e| e.id)
            .collect::<Vec<_>>(),
        vec!["e-global".to_string()]
    );

    // no_matching_sites fails closed for packages and exclusions
    let empty_scope = S1TenantScope {
        no_matching_sites: true,
        ..Default::default()
    };
    assert!(empty_scope
        .filter_agent_packages("tenant-gamma", pkgs)
        .is_empty());
    assert!(empty_scope
        .filter_unified_exclusions("tenant-gamma", excls)
        .is_empty());
}

#[tokio::test]
async fn literal_api_token_scrubbed_across_all_responses_and_pagination_handles_zero_and_empty() {
    // MEDIUM-7: Bare api_token (without "Bearer ") must be scrubbed across ALL S1 response DTOs.
    let mock = MockJsonTransport::new();
    mock.set_handler(|req| {
        if req.url.ends_with("/threats") {
            return Ok(json_resp(
                200,
                json!({ "data": [{ "id": "t-1", "agentRealtimeInfo": { "siteId": "s-1", "siteName": "Alpha", "agentComputerName": format!("host-{S1_TOK}") }, "threatInfo": { "threatName": format!("Threat {S1_TOK}"), "confidenceLevel": "malicious" } }] }),
            ));
        }
        if req.url.ends_with("/agents") {
            return Ok(json_resp(
                200,
                json!({ "data": [{ "id": "a-1", "computerName": format!("wks-{S1_TOK}"), "siteId": "s-1" }] }),
            ));
        }
        if req.url.ends_with("/activities") {
            return Ok(json_resp(
                200,
                json!({ "data": [{ "id": "act-1", "activityType": 19, "primaryDescription": format!("desc {S1_TOK}"), "siteId": "s-1" }] }),
            ));
        }
        if req.url.ends_with("/threats/t-1/notes") {
            return Ok(json_resp(
                200,
                json!({ "data": [{ "id": "n-1", "text": format!("note {S1_TOK}"), "creator": format!("usr-{S1_TOK}"), "createdAt": "2026-12-10T10:00:00Z" }] }),
            ));
        }
        if req.url.ends_with("/update/agent/packages") {
            return Ok(json_resp(
                200,
                json!({ "data": [{ "id": "pkg-1", "fileName": format!("agent-{S1_TOK}.rpm"), "siteId": "s-1" }] }),
            ));
        }
        if req.url.ends_with("/unified-exclusions") {
            return Ok(json_resp(
                200,
                json!({ "data": [{ "id": "exc-1", "type": "path", "value": format!("/opt/{S1_TOK}"), "description": format!("exc {S1_TOK}"), "scope": { "siteIds": ["s-1"] } }] }),
            ));
        }
        if req.method == HttpMethod::Post && req.url.ends_with("/threats/notes") {
            return Ok(json_resp(200, json!({ "data": { "affected": 1 } })));
        }
        Err(ConnectorError::Http(format!("Unexpected: {}", req.url)))
    });

    let c = conn();
    let threats = c
        .fetch_threats_filtered_with_transport(
            "ws_default",
            10,
            &["t-1".into()],
            &["s-1".into()],
            &HashMap::new(),
            &mock,
        )
        .await
        .unwrap();
    assert!(!format!("{threats:?}").contains(S1_TOK));
    let threats_req = mock
        .recorded_requests()
        .into_iter()
        .find(|r| r.url.ends_with("/threats"))
        .unwrap();
    assert_eq!(qv(&threats_req, "ids"), Some("t-1"));
    assert_eq!(qv(&threats_req, "siteIds"), Some("s-1"));

    let agents = c
        .fetch_agents_with_transport(&S1AgentFilter::default(), &mock)
        .await
        .unwrap();
    assert!(!format!("{agents:?}").contains(S1_TOK));

    let acts = c
        .fetch_activities_with_transport(&S1ActivityFilter::default(), &mock)
        .await
        .unwrap();
    assert!(!format!("{acts:?}").contains(S1_TOK));

    let notes = c
        .list_threat_notes_with_transport("t-1", &mock)
        .await
        .unwrap();
    assert!(!format!("{notes:?}").contains(S1_TOK));

    let pkgs = c
        .fetch_agent_packages_with_transport(&["s-1".into()], 10, &mock)
        .await
        .unwrap();
    assert!(!format!("{pkgs:?}").contains(S1_TOK));

    let excls = c
        .fetch_unified_exclusions_with_transport(&["s-1".into()], 10, &mock)
        .await
        .unwrap();
    assert!(!format!("{excls:?}").contains(S1_TOK));

    let added = c
        .add_threat_note_with_transport("t-1", &format!("note leaking {S1_TOK}"), &mock)
        .await
        .unwrap();
    assert!(!added.text.contains(S1_TOK));

    // LOW-5: limit == 0 returns empty vec with 0 requests; empty data:[] short-circuits even when nextCursor is set.
    let zero_mock = MockJsonTransport::new();
    let zero_rows = c
        .fetch_agents_with_transport(
            &S1AgentFilter {
                limit: Some(0),
                ..Default::default()
            },
            &zero_mock,
        )
        .await
        .unwrap();
    assert!(zero_rows.is_empty());
    assert!(zero_mock.recorded_requests().is_empty());

    let empty_cursor_mock = MockJsonTransport::new();
    let empty_hits = Arc::new(AtomicUsize::new(0));
    let ec_ref = empty_hits.clone();
    empty_cursor_mock.set_handler(move |_| {
        let n = ec_ref.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(json_resp(
            200,
            json!({ "data": [], "pagination": { "nextCursor": format!("cur-empty-{n}") } }),
        ))
    });
    let empty_rows = c
        .fetch_agents_with_transport(
            &S1AgentFilter {
                limit: Some(50),
                ..Default::default()
            },
            &empty_cursor_mock,
        )
        .await
        .unwrap();
    assert!(empty_rows.is_empty());
    assert_eq!(
        empty_hits.load(Ordering::SeqCst),
        1,
        "empty data: [] must short-circuit pagination even when nextCursor advances"
    );
}
