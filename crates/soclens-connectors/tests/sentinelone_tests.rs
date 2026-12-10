use serde_json::{json, Value};
use soclens_connectors::http_client::MAX_PAYLOAD_BYTES;
use soclens_connectors::provider::builtin_provider_descriptors;
use soclens_connectors::sentinelone::{
    compute_s1_retry_delay_ms, parse_s1_retry_after_ms, parse_s1_threat_notes, parse_s1_threat_row,
    validate_s1_dv_query, S1ActivityFilter, S1AgentFilter, S1DvOptions, S1RetryPolicy,
    SentinelOneConnector, MAX_S1_PAGES, MAX_S1_RETRIES, MAX_S1_RETRY_DELAY_MS,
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
async fn verify_ssl_false_fails_closed_and_pagination_handles_multipage_limit_and_cycle() {
    let mut insecure = conn();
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
