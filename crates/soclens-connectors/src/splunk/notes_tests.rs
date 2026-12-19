use super::*;
use serde_json::json;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn synthetic_secret() -> String {
    ["sk-proj-", "abcdefghijklmnopqrstuvwxyz1234"].concat()
}

#[test]
fn splunk_ts_to_rfc3339_parses_epoch_ms_sec_float_and_iso8601() {
    // 13-digit epoch milliseconds (number and string) -> year 2026, not out-of-range.
    let ms_num = splunk_ts_to_rfc3339(Some(&json!(1796586334589_i64)));
    assert_eq!(ms_num, "2026-12-06T19:45:34.589+00:00");

    let ms_str = splunk_ts_to_rfc3339(Some(&json!("1796586334589")));
    assert_eq!(ms_str, "2026-12-06T19:45:34.589+00:00");

    // Integer epoch seconds (number and string).
    assert_eq!(
        splunk_ts_to_rfc3339(Some(&json!(1797643932_i64))),
        "2026-12-19T01:32:12+00:00"
    );
    assert_eq!(
        splunk_ts_to_rfc3339(Some(&json!("1797643932"))),
        "2026-12-19T01:32:12+00:00"
    );

    // Fractional float epoch seconds (number and string).
    let float_num = splunk_ts_to_rfc3339(Some(&json!(1796586334.589498_f64)));
    assert_eq!(float_num, "2026-12-06T19:45:34.589498+00:00");

    let float_str = splunk_ts_to_rfc3339(Some(&json!("1796586334.589498")));
    assert_eq!(float_str, "2026-12-06T19:45:34.589498+00:00");

    // ISO-8601 strings (RFC 3339 with offset, Z, and compact +0000 offset).
    assert_eq!(
        splunk_ts_to_rfc3339(Some(&json!("2026-12-19T01:32:12.000+00:00"))),
        "2026-12-19T01:32:12+00:00"
    );
    assert_eq!(
        splunk_ts_to_rfc3339(Some(&json!("2026-12-19T06:32:12+05:00"))),
        "2026-12-19T01:32:12+00:00"
    );
    assert_eq!(
        splunk_ts_to_rfc3339(Some(&json!("2026-12-19T01:32:12.000+0000"))),
        "2026-12-19T01:32:12+00:00"
    );

    // Edge cases: null, zero, negative, and secret-bearing malformed fallback string.
    assert_eq!(splunk_ts_to_rfc3339(None), "");
    assert_eq!(splunk_ts_to_rfc3339(Some(&json!(null))), "");
    assert_eq!(splunk_ts_to_rfc3339(Some(&json!(0))), "");
    assert_eq!(splunk_ts_to_rfc3339(Some(&json!(-10))), "");
    let secret = synthetic_secret();
    let bad = splunk_ts_to_rfc3339(Some(&json!(format!("bad-ts-{secret}"))));
    assert!(!bad.contains(&secret));
}

#[test]
fn parse_mc_note_item_handles_source_types_authors_title_content_and_redaction() {
    for src in [
        Some("Incident"),
        Some("incident"),
        Some("Task"),
        Some("TASK"),
        Some("Finding"),
        Some("finding"),
        Some("Notable"),
        Some("NOTABLE"),
        Some("Investigation"),
        Some("investigation"),
        Some(""),
        None,
    ] {
        let mut item = json!({
            "id": "note-1",
            "title": "Containment",
            "content": "Verified host 192.0.2.15",
            "author": { "realname": "Alice Analyst", "username": "alice" },
            "create_time": 1796586334.589498
        });
        if let Some(st) = src {
            item["source_type"] = json!(st);
        }
        let parsed = parse_mc_note_item(&item)
            .unwrap_or_else(|| panic!("expected source_type {src:?} to parse"));
        assert_eq!(parsed.title, "Containment");
        assert_eq!(parsed.text, "Verified host 192.0.2.15");
        assert!(
            parsed.author.contains("Alice Analyst") && parsed.author.contains("alice"),
            "expected both realname and username in author, got: {}",
            parsed.author
        );
        assert_eq!(parsed.created_at, "2026-12-06T19:45:34.589498+00:00");
    }

    // Disallowed source_type is still filtered out.
    assert!(parse_mc_note_item(&json!({
        "id": "pb-1",
        "source_type": "Playbook",
        "content": "Automated playbook artifact"
    }))
    .is_none());

    // Empty or null realname MUST fall back to author.username instead of blanking author.
    let empty_rn = parse_mc_note_item(&json!({
        "id": "n-empty-rn",
        "source_type": "Finding",
        "content": "Checked endpoint telemetry",
        "author": { "realname": "", "username": "soc_admin" },
        "create_time": null,
        "update_time": 1796586334589_i64
    }))
    .expect("parsed note with empty realname");
    assert_eq!(empty_rn.author, "soc_admin");
    assert_eq!(empty_rn.created_at, "2026-12-06T19:45:34.589+00:00");

    let null_rn = parse_mc_note_item(&json!({
        "id": "n-null-rn",
        "source_type": "Notable",
        "content": "Checked firewall logs",
        "author": { "realname": null, "username": "tier1_analyst" },
        "create_time": 1797643932
    }))
    .expect("parsed note with null realname");
    assert_eq!(null_rn.author, "tier1_analyst");

    // Identical realname and username should not duplicate.
    let same_rn = parse_mc_note_item(&json!({
        "id": "n-same",
        "content": "Same name test",
        "author": { "realname": "Admin", "username": "admin" }
    }))
    .expect("parsed note with identical realname/username");
    assert_eq!(same_rn.author, "Admin");

    // Secrets in title, content, and author are redacted.
    let secret = synthetic_secret();
    let redacted = parse_mc_note_item(&json!({
        "id": "n-sec",
        "source_type": "Investigation",
        "title": format!("Key {secret}"),
        "content": format!("Leak {secret}"),
        "author": { "realname": format!("Alice {secret}"), "username": format!("u-{secret}") }
    }))
    .expect("parsed redacted note");
    assert!(!redacted.title.contains(&secret));
    assert!(!redacted.text.contains(&secret));
    assert!(!redacted.author.contains(&secret));
}

#[tokio::test]
async fn list_notes_passes_explicit_limit_offset_sort_for_standalone_finding_id() {
    let srv = MockServer::start().await;
    let finding_id = "11111111-2222-4333-8444-555555555555@@notable@@time1797643932";
    let encoded_path = "/servicesNS/nobody/missioncontrol/public/v2/investigations/11111111-2222-4333-8444-555555555555%40%40notable%40%40time1797643932/notes";
    let secret = synthetic_secret();

    let items: Vec<Value> = (1..=6)
        .map(|i| {
            json!({
                "id": format!("mc-note-{i}"),
                "source_type": "Finding",
                "title": format!("Step {i}"),
                "content": format!("Investigation step {i} secret={secret}"),
                "author": { "realname": "Alice Analyst", "username": "alice" },
                "create_time": 1796586334589_i64 + (i * 60_000)
            })
        })
        .collect();

    Mock::given(method("GET"))
        .and(path(encoded_path))
        .and(query_param("limit", "50"))
        .and(query_param("offset", "0"))
        .and(query_param("sort", "update_time:1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "items": items })))
        .expect(1)
        .mount(&srv)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/storage/collections/data/mc_notes",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&srv)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/SA-ThreatIntelligence/storage/collections/data/incident_review",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&srv)
        .await;

    let conn = SplunkConnector {
        base_url: srv.uri(),
        token: "tok-splunk-test".into(),
        ..Default::default()
    };
    let notes = conn
        .list_notes_for_notable_with_http_options(finding_id, None, None)
        .await
        .expect("list notes for standalone finding");
    assert_eq!(notes.len(), 6, "must return all 6 notes with limit=50");
    assert!(notes.iter().all(|n| !n.text.contains(&secret)));
    assert!(notes
        .iter()
        .all(|n| n.created_at.starts_with("2026-12-06T")));
    assert!(notes.iter().all(|n| n.author == "Alice Analyst (alice)"));
}

#[tokio::test]
async fn notes_endpoints_reject_3xx_redirects_fail_closed() {
    let srv = MockServer::start().await;
    let finding_id = "22222222-3333-4444-8555-666666666666@@notable@@time1797643932";
    let encoded_path = "/servicesNS/nobody/missioncontrol/public/v2/investigations/22222222-3333-4444-8555-666666666666%40%40notable%40%40time1797643932/notes";

    Mock::given(method("GET"))
        .and(path(encoded_path))
        .respond_with(
            ResponseTemplate::new(302).insert_header("location", "https://redirect.example/leak"),
        )
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path(encoded_path))
        .respond_with(
            ResponseTemplate::new(307).insert_header("location", "https://redirect.example/leak"),
        )
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&srv)
        .await;

    let conn = SplunkConnector {
        base_url: srv.uri(),
        token: "tok-splunk-test".into(),
        ..Default::default()
    };

    let read_err = conn
        .list_notes_for_notable_with_http_options(finding_id, None, None)
        .await
        .expect_err("302 redirect on GET notes must fail closed");
    assert!(
        matches!(read_err, ConnectorError::GuardBlocked(_)),
        "expected GuardBlocked on GET 302, got: {read_err:?}"
    );

    let write_err = conn
        .add_note_only_with_http_options(finding_id, "Analyst finding note", None, None, None)
        .await
        .expect_err("307 redirect on POST notes must fail closed");
    assert!(
        matches!(write_err, ConnectorError::GuardBlocked(_)),
        "expected GuardBlocked on POST 307, got: {write_err:?}"
    );
}

#[tokio::test]
async fn list_notes_empty_mc_v2_items_still_falls_back_to_incident_review_spl() {
    let srv = MockServer::start().await;
    let finding_id = "33333333-4444-4555-8666-777777777777@@notable@@time1797643932";
    let encoded_path = "/servicesNS/nobody/missioncontrol/public/v2/investigations/33333333-4444-4555-8666-777777777777%40%40notable%40%40time1797643932/notes";
    let secret = synthetic_secret();

    Mock::given(method("GET"))
        .and(path(encoded_path))
        .and(query_param("limit", "50"))
        .and(query_param("offset", "0"))
        .and(query_param("sort", "update_time:1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "items": [] })))
        .expect(1)
        .mount(&srv)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/storage/collections/data/mc_notes",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&srv)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/SA-ThreatIntelligence/storage/collections/data/incident_review",
        ))
        .respond_with(ResponseTemplate::new(404))
        .mount(&srv)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/DA-ESS-ThreatIntelligence/storage/collections/data/incident_review",
        ))
        .respond_with(ResponseTemplate::new(404))
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs/oneshot",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{
                "_key": "ir-spl-1",
                "rule_id": finding_id,
                "comment": format!("Classic incident_review comment {secret}"),
                "user": "soc_analyst",
                "time": 1796586334.589498
            }]
        })))
        .expect(1)
        .mount(&srv)
        .await;

    let conn = SplunkConnector {
        base_url: srv.uri(),
        token: "tok-splunk-test".into(),
        ..Default::default()
    };

    let notes = conn
        .list_notes_for_notable_with_http_options(finding_id, None, None)
        .await
        .expect("empty MC v2 items must fall back to incident_review SPL");
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].id, "ir-spl-1");
    assert!(notes[0].text.contains("Classic incident_review comment"));
    assert!(!notes[0].text.contains(&secret));
    assert_eq!(notes[0].created_at, "2026-12-06T19:45:34.589498+00:00");
}

#[tokio::test]
async fn add_note_v2_201_succeeds_and_4xx_validation_fails_closed_without_fallback() {
    let srv = MockServer::start().await;
    let finding_id = "44444444-5555-4666-8777-888888888888@@notable@@time1797643932";
    let encoded_path = "/servicesNS/nobody/missioncontrol/public/v2/investigations/44444444-5555-4666-8777-888888888888%40%40notable%40%40time1797643932/notes";
    let secret = synthetic_secret();

    // 400 MC_01320 validation error MUST fail closed (0 calls to bulk_update or notable_update).
    Mock::given(method("POST"))
        .and(path(encoded_path))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "code": "MC_01320",
            "message": format!("Title is required for note; leaked={secret}")
        })))
        .expect(1)
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{ "id": "should-not-run" }])))
        .expect(0)
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/services/notable_update"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .expect(0)
        .mount(&srv)
        .await;

    let conn = SplunkConnector {
        base_url: srv.uri(),
        token: "tok-splunk-test".into(),
        username: Some("alice".into()),
        ..Default::default()
    };

    let err = conn
        .add_note_only_with_http_options(
            finding_id,
            "Note missing required title",
            None,
            None,
            None,
        )
        .await
        .expect_err("400 MC_01320 must fail closed without falling back");
    match err {
        ConnectorError::Upstream { status, detail } => {
            assert_eq!(status, 400);
            assert!(detail.contains("MC_01320"));
            assert!(
                !detail.contains(&secret),
                "validation error detail must be redacted"
            );
        }
        other => panic!("expected Upstream 400 error, got: {other:?}"),
    }

    // Separate server: 201 Created parses Finding note with float timestamp and author.
    let srv_ok = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(encoded_path))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "mc-created-1",
            "source_type": "Finding",
            "title": "Triage Update",
            "content": format!("Confirmed benign activity {secret}"),
            "author": { "realname": "Alice Analyst", "username": "alice" },
            "create_time": 1796586334.589498
        })))
        .expect(1)
        .mount(&srv_ok)
        .await;

    let conn_ok = SplunkConnector {
        base_url: srv_ok.uri(),
        token: "tok-splunk-test".into(),
        username: Some("alice".into()),
        ..Default::default()
    };
    let created = conn_ok
        .add_note_only_with_http_options(
            finding_id,
            &format!("Confirmed benign activity {secret}"),
            Some("Triage Update"),
            None,
            None,
        )
        .await
        .expect("201 Created must succeed");
    assert_eq!(created.id, "mc-created-1");
    assert_eq!(created.title, "Triage Update");
    assert_eq!(created.author, "Alice Analyst (alice)");
    assert_eq!(created.created_at, "2026-12-06T19:45:34.589498+00:00");
    assert!(!created.text.contains(&secret));

    // Invisible Unicode / BiDi in title must also be blocked fail-closed.
    let bad_title = conn_ok
        .add_note_only_with_http_options(
            finding_id,
            "Clean note text",
            Some("Bad\u{202E}Title"),
            None,
            None,
        )
        .await
        .expect_err("BiDi override in title must be rejected");
    assert!(matches!(bad_title, ConnectorError::GuardBlocked(_)));
}

#[tokio::test]
async fn add_note_allows_fallback_on_405_and_501_for_older_es() {
    for unsupported_status in [405_u16, 501_u16] {
        let srv = MockServer::start().await;
        let finding_id = "55555555-6666-4777-8888-999999999999@@notable@@time1797643932";
        let encoded_path = "/servicesNS/nobody/missioncontrol/public/v2/investigations/55555555-6666-4777-8888-999999999999%40%40notable%40%40time1797643932/notes";

        Mock::given(method("POST"))
            .and(path(encoded_path))
            .respond_with(ResponseTemplate::new(unsupported_status))
            .expect(1)
            .mount(&srv)
            .await;

        Mock::given(method("POST"))
            .and(path(
                "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
            ))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&srv)
            .await;

        Mock::given(method("POST"))
            .and(path("/services/notable_update"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
            .expect(1)
            .mount(&srv)
            .await;

        let conn = SplunkConnector {
            base_url: srv.uri(),
            token: "tok-splunk-test".into(),
            username: Some("alice".into()),
            ..Default::default()
        };
        let note = conn
            .add_note_only_with_http_options(
                finding_id,
                "Classic ES fallback note",
                None,
                None,
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("status {unsupported_status} should fall back: {e:?}"));
        assert_eq!(note.source, "splunk_es");
        assert_eq!(note.text, "Classic ES fallback note");
    }
}

#[tokio::test]
async fn add_note_fails_closed_on_403_and_422_and_bulk_fetch_blocks_redirects() {
    let secret = synthetic_secret();
    for rejected_status in [403_u16, 422_u16] {
        let srv = MockServer::start().await;
        let finding_id = "66666666-7777-4888-8999-aaaaaaaaaaaa@@notable@@time1797643932";
        let encoded_path = "/servicesNS/nobody/missioncontrol/public/v2/investigations/66666666-7777-4888-8999-aaaaaaaaaaaa%40%40notable%40%40time1797643932/notes";

        Mock::given(method("POST"))
            .and(path(encoded_path))
            .respond_with(ResponseTemplate::new(rejected_status).set_body_json(json!({
                "message": format!("Policy rejected comment containing {secret}")
            })))
            .expect(1)
            .mount(&srv)
            .await;

        Mock::given(method("POST"))
            .and(path(
                "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
            ))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&srv)
            .await;

        Mock::given(method("POST"))
            .and(path("/services/notable_update"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&srv)
            .await;

        let conn = SplunkConnector {
            base_url: srv.uri(),
            token: "tok-splunk-test".into(),
            ..Default::default()
        };
        let err = conn
            .add_note_only_with_http_options(finding_id, "Short note", None, None, None)
            .await
            .expect_err("4xx policy rejection must fail closed");
        match err {
            ConnectorError::Upstream { status, detail } => {
                assert_eq!(status, rejected_status);
                assert!(!detail.contains(&secret));
            }
            other => panic!("expected Upstream {rejected_status}, got: {other:?}"),
        }
    }

    // Bulk fetch must also reject 3xx redirects fail-closed.
    let srv_redir = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/storage/collections/data/mc_notes",
        ))
        .respond_with(
            ResponseTemplate::new(301).insert_header("location", "https://redirect.example/mc"),
        )
        .mount(&srv_redir)
        .await;

    let conn_redir = SplunkConnector {
        base_url: srv_redir.uri(),
        token: "tok-splunk-test".into(),
        ..Default::default()
    };
    let bulk_err = conn_redir
        .fetch_notes_bulk_with_http_options(&["evt-1@@notable@@time1797643932".into()], None, None)
        .await
        .expect_err("301 redirect on bulk mc_notes must fail closed");
    assert!(matches!(bulk_err, ConnectorError::GuardBlocked(_)));
}

#[tokio::test]
async fn add_note_bulk_update_http_200_failure_fails_closed_without_notable_update_fallback() {
    let srv = MockServer::start().await;
    let finding_id = "77777777-8888-4999-8aaa-bbbbbbbbbbbb@@notable@@time1797643932";
    let encoded_path = "/servicesNS/nobody/missioncontrol/public/v2/investigations/77777777-8888-4999-8aaa-bbbbbbbbbbbb%40%40notable%40%40time1797643932/notes";

    Mock::given(method("POST"))
        .and(path(encoded_path))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": "Failure",
            "results": [{ "error": "denied" }]
        })))
        .expect(1)
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/services/notable_update"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .expect(0)
        .mount(&srv)
        .await;

    let conn = SplunkConnector {
        base_url: srv.uri(),
        token: "tok-splunk-test".into(),
        username: Some("alice".into()),
        ..Default::default()
    };
    let err = conn
        .add_note_only_with_http_options(finding_id, "Analyst note", None, None, None)
        .await
        .expect_err("HTTP 200 bulk_update Failure must return Err immediately without fallback");
    assert!(matches!(err, ConnectorError::Upstream { status: 400, .. }));
}

#[tokio::test]
async fn add_note_classic_notable_update_rejects_http_200_failure_shapes() {
    let finding_id = "88888888-9999-4aaa-8bbb-cccccccccccc@@notable@@time1797643932";
    let encoded_path = "/servicesNS/nobody/missioncontrol/public/v2/investigations/88888888-9999-4aaa-8bbb-cccccccccccc%40%40notable%40%40time1797643932/notes";

    for body in [
        json!({ "success": "false", "message": "Comment policy violation" }),
        json!({ "error": "Permission denied" }),
        json!({ "message": "Failure" }),
        json!({ "message": "Failed to update notable event" }),
        json!({ "status": "failed" }),
        json!({ "failed_count": 1 }),
        json!({ "errors": { "comment": "minimum length 15" } }),
    ] {
        let srv = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(encoded_path))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&srv)
            .await;
        Mock::given(method("POST"))
            .and(path(
                "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
            ))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&srv)
            .await;
        Mock::given(method("POST"))
            .and(path("/services/notable_update"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body.clone()))
            .expect(1)
            .mount(&srv)
            .await;

        let conn = SplunkConnector {
            base_url: srv.uri(),
            token: "tok-splunk-test".into(),
            username: Some("alice".into()),
            ..Default::default()
        };
        let err = conn
            .add_note_only_with_http_options(finding_id, "Short", None, None, None)
            .await
            .expect_err(&format!(
                "classic /services/notable_update failure body must reject: {body}"
            ));
        assert!(matches!(err, ConnectorError::Upstream { status: 400, .. }));
    }
}

#[tokio::test]
async fn add_note_mc_v2_http_200_failure_body_fails_closed_without_fallback() {
    let srv = MockServer::start().await;
    let finding_id = "99999999-aaaa-4bbb-8ccc-dddddddddddd@@notable@@time1797643932";
    let encoded_path = "/servicesNS/nobody/missioncontrol/public/v2/investigations/99999999-aaaa-4bbb-8ccc-dddddddddddd%40%40notable%40%40time1797643932/notes";
    let secret = synthetic_secret();

    Mock::given(method("POST"))
        .and(path(encoded_path))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": false,
            "message": format!("denied secret={secret}")
        })))
        .expect(1)
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{ "id": "unused" }])))
        .expect(0)
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/services/notable_update"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .expect(0)
        .mount(&srv)
        .await;

    let conn = SplunkConnector {
        base_url: srv.uri(),
        token: "tok-splunk-test".into(),
        username: Some("alice".into()),
        ..Default::default()
    };

    let err = conn
        .add_note_only_with_http_options(finding_id, "Analyst note", None, None, None)
        .await
        .expect_err("MC v2 POST /notes HTTP 200 success=false must fail closed without fallback");
    match err {
        ConnectorError::Upstream { status, detail } => {
            assert_eq!(status, 400);
            assert!(detail.contains("denied"));
            assert!(
                !detail.contains(&secret),
                "HTTP 200 failure detail must be redacted"
            );
        }
        other => panic!("expected Upstream 400 error, got: {other:?}"),
    }
}

#[tokio::test]
async fn add_note_mc_v2_oversized_200_response_returns_guard_blocked() {
    let srv = MockServer::start().await;
    let finding_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee@@notable@@time1797643932";
    let encoded_path = "/servicesNS/nobody/missioncontrol/public/v2/investigations/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee%40%40notable%40%40time1797643932/notes";
    let oversized_body = "x".repeat(MAX_PAYLOAD_BYTES + 1);

    Mock::given(method("POST"))
        .and(path(encoded_path))
        .respond_with(ResponseTemplate::new(200).set_body_string(oversized_body))
        .expect(1)
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/services/notable_update"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&srv)
        .await;

    let conn = SplunkConnector {
        base_url: srv.uri(),
        token: "tok-splunk-test".into(),
        username: Some("alice".into()),
        ..Default::default()
    };

    let err = conn
        .add_note_only_with_http_options(finding_id, "Analyst note", None, None, None)
        .await
        .expect_err("oversized MC v2 POST /notes HTTP 200 body must return GuardBlocked");
    assert!(
        matches!(err, ConnectorError::GuardBlocked(_)),
        "expected GuardBlocked on oversized response body, got: {err:?}"
    );
}
