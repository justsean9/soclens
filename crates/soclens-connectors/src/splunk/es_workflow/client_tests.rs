use super::*;
use crate::splunk::es_workflow::RAW_RULE_TITLE_KEY;
use crate::splunk::{parse_es_notable_row, validate_readonly_spl, SplunkConnector};
use serde_json::json;
use wiremock::matchers::{body_string_contains, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn test_connector(base_url: String) -> SplunkConnector {
    SplunkConnector {
        base_url,
        token: "tok-es-workflow-test".into(),
        verify_ssl: false,
        ..Default::default()
    }
}

#[tokio::test]
async fn prefers_sa_threat_intelligence_before_wildcard_merges_disposition_policy_and_roles() {
    let server = MockServer::start().await;

    // Wildcard -/- returns conflicting/stale entries that re-enable Pending/Resolved; MUST NOT be preferred.
    Mock::given(method("GET"))
        .and(path("/servicesNS/-/-/configs/conf-reviewstatuses"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entry": [
                {"name": "1", "content": {"status_type": "notable", "label": "New", "end": "0"}},
                {"name": "3", "content": {"status_type": "notable", "label": "Pending", "disabled": false}},
                {"name": "4", "content": {"status_type": "notable", "label": "Resolved", "disabled": false, "end": "1"}}
            ]
        })))
        .mount(&server)
        .await;

    // Authoritative SA-ThreatIntelligence endpoint must be queried FIRST.
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses",
        ))
        .and(query_param("output_mode", "json"))
        .and(query_param("count", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entry": [
                {"name": "1", "content": {"status_type": "notable", "label": "New", "default": "1", "end": "0", "rank": "10"}},
                {"name": "2", "content": {"status_type": "notable", "label": "In-progress", "end": "0", "rank": "20"}},
                {"name": "3", "content": {"status_type": "notable", "label": "Pending", "disabled": "1", "hidden": "1", "end": "0"}},
                {"name": "4", "content": {"status_type": "notable", "label": "Resolved", "disabled": "1", "hidden": "1", "end": "1"}},
                {"name": "5", "content": {"status_type": "notable", "label": "Closed", "end": "1", "rank": "50"}},
                {"name": "6", "content": {"status_type": "notable", "label": "Escalated - Malicious", "end": "1", "rank": "60"}},
                {"name": "disposition:1", "content": {"status_type": "disposition", "label": "True Positive - Suspicious Activity"}},
                {"name": "disposition:6", "content": {"status_type": "disposition", "label": "Undetermined", "default": "1"}},
                {
                    "name": "transitioner:ess_analyst",
                    "content": {
                        "disabled": false,
                        "transition_reviewstatus-1_to_2": "enabled",
                        "transition_reviewstatus-2_to_5": "enabled",
                        "transition_reviewstatus-2_to_6": "enabled",
                        "transition_reviewstatus-5_to_2": "enabled",
                        "transition_reviewstatus-6_to_2": "enabled"
                    }
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/SA-ThreatIntelligence/alerts/log_review/disposition",
        ))
        .and(query_param("output_mode", "json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entry": [{
                "name": "disposition",
                "content": { "disabled": false, "is_required": "1" }
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/SA-ThreatIntelligence/alerts/log_review/comment",
        ))
        .and(query_param("output_mode", "json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entry": [{
                "name": "comment",
                "content": { "disabled": false, "is_required": "1", "minimum_length": "15" }
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/services/authentication/current-context"))
        .and(query_param("output_mode", "json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entry": [{
                "content": {
                    "username": "analyst.one",
                    "realname": "Analyst One",
                    "roles": ["ess_analyst", "user"]
                }
            }]
        })))
        .mount(&server)
        .await;

    let conn = test_connector(server.uri());
    let schema = conn
        .fetch_es_closing_schema_with_http_options(None, None)
        .await
        .expect("fetch_es_closing_schema");

    let EsClosingSchema { ref app, .. } = schema;
    assert_eq!(app, "SA-ThreatIntelligence");
    let codes: Vec<&str> = schema
        .status_entries
        .iter()
        .map(|s| s.code.as_str())
        .collect();
    assert_eq!(codes, vec!["1", "2", "5", "6"]);
    assert!(schema.comment_policy.require_disposition);
    assert!(schema.comment_policy.is_required);
    assert_eq!(schema.comment_policy.minimum_length, 15);
    assert_eq!(schema.caller_roles, vec!["ess_analyst", "user"]);
    assert!(schema.workflow_enforced());
    assert!(schema.is_status_closed("6"));
    assert!(!schema.is_status_closed("9"));
    assert_eq!(
        schema.allowed_transitions_map().get("new"),
        Some(&vec!["in_progress".to_string()])
    );
}

#[tokio::test]
async fn rejects_http_302_redirects_across_schema_findings_and_update_endpoints() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses",
        ))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "https://evil.example"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/servicesNS/nobody/missioncontrol/public/v2/findings"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "https://evil.example"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/findings/evt-1%40%40notable%40%401",
        ))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "https://evil.example"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "https://evil.example"))
        .mount(&server)
        .await;

    let conn = test_connector(server.uri());
    let err_schema = conn
        .fetch_es_closing_schema_with_http_options(None, None)
        .await
        .unwrap_err();
    assert!(matches!(err_schema, ConnectorError::GuardBlocked(_)));

    let err_list = conn
        .fetch_es_findings_v2_with_http_options("ws_default", 10, &[], None, None)
        .await
        .unwrap_err();
    assert!(matches!(err_list, ConnectorError::GuardBlocked(_)));

    let err_detail = conn
        .fetch_es_finding_by_id_v2_with_http_options(
            "evt-1@@notable@@1",
            "ws_default",
            &[],
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err_detail, ConnectorError::GuardBlocked(_)));

    let err_update = conn
        .update_notable("evt-1@@notable@@1", "closed", "disposition:1", "closing")
        .await
        .unwrap_err();
    assert!(matches!(err_update, ConnectorError::GuardBlocked(_)));
    assert!(err_update.is_client_rejection());
}

#[tokio::test]
async fn expandtoken_spl_strips_comment_falls_back_on_error_hydrates_and_redacts() {
    let spl = build_es_notables_expandtoken_spl(25);
    assert_eq!(
        spl,
        "`notable` | fields - comment | expandtoken rule_title,rule_description | head 25"
    );

    let server = MockServer::start().await;
    let p1 = "sk-proj-";
    let p2 = "abcdefghijklmnopqrstuvwxyz1234";
    let full_secret = [p1, p2].concat();

    // Upstream expandtoken error (HTTP 400) triggers clean fallback to `notable` | head 25.
    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs/oneshot",
        ))
        .and(body_string_contains("expandtoken"))
        .respond_with(
            ResponseTemplate::new(400).set_body_string("Unknown search command 'expandtoken'"),
        )
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs/oneshot",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{
                "event_id": "evt-expand-1@@notable@@time1797644128",
                "rule_title": "[$org_fi$] Suspicious $process$ on $dest$",
                "rule_description": "User $user$ leaked $p1$$p2$ from $src$",
                "urgency": "high",
                "status": "2",
                "status_label": "In-progress",
                "org_fi": "FI_1042",
                "process": "powershell.exe",
                "user": "alex.rivera",
                "src": "192.0.2.10",
                "dest": "srv-01.example.test",
                "p1": p1,
                "p2": p2,
                "_time": "1797644128.143973"
            }]
        })))
        .mount(&server)
        .await;

    let conn = test_connector(server.uri());
    let items = conn
        .fetch_es_notables_with_http_options("ws_default", 25, &["org_fi".into()], None)
        .await
        .expect("fetch_es_notables fallback should succeed");

    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item.tenant_id, "FI_1042");
    assert_eq!(item.status, "in_progress");
    assert_eq!(
        item.title,
        "[FI_1042] Suspicious powershell.exe on srv-01.example.test"
    );
    assert_eq!(
        item.raw_json
            .get(RAW_RULE_TITLE_KEY)
            .and_then(serde_json::Value::as_str),
        Some("[$org_fi$] Suspicious $process$ on $dest$")
    );
    assert!(item.summary.contains("alex.rivera"));
    assert!(item.summary.contains("192.0.2.10"));
    assert!(!item.summary.contains(&full_secret));
    assert!(item.summary.contains("[REDACTED_API_KEY]"));
    assert_eq!(
        item.evidence
            .as_ref()
            .and_then(|e| e.endpoint.as_ref())
            .map(|ep| ep.process_name.as_str()),
        Some("powershell.exe")
    );

    // When `expandtoken` is allowlisted by `soclens-guards`, confirm wiremock actually received
    // the `fields - comment` + `expandtoken` attempt before falling back.
    if validate_readonly_spl(&spl).is_ok() {
        let received = server.received_requests().await.unwrap_or_default();
        assert!(
            received.len() >= 2,
            "expected expandtoken attempt + fallback request, got {}",
            received.len()
        );
        let first_body = String::from_utf8_lossy(&received[0].body);
        assert!(first_body.contains("expandtoken"));
        assert!(first_body.contains("comment"));
    }
}

#[tokio::test]
async fn findings_v2_validates_encodes_ids_and_normalizes_nested_fields() {
    for bad_id in [
        "",
        "   ",
        ".",
        "..",
        "../admin",
        "a/b",
        "a\\b",
        "id?foo=1",
        "id#frag",
        "id%2e%2e",
        "id with space",
        "id\0nul",
        "id\u{200B}zwsp",
        "id\u{202E}bidi",
    ] {
        assert!(
            validate_es_finding_id(bad_id).is_err(),
            "expected invalid finding id rejected: {bad_id:?}"
        );
    }

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/servicesNS/nobody/missioncontrol/public/v2/findings"))
        .and(query_param("limit", "100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "finding_id": "abc-1@@notable@@time1797643932",
                "rule_title": "[$org_fi$] $result.scenario_title$ using $process$",
                "rule_description": "Observed on $dest$ by $user$",
                "urgency": "high",
                "status": "In-progress",
                "disposition": "disposition:6",
                "create_time": "1797643932000",
                "scenario_title": "Credential Dumping",
                "additional_fields": {
                    "org_fi": "FI_2088",
                    "process": "lsass_dump.exe",
                    "dest": "dc-01.example.test",
                    "user": "svc.audit"
                }
            }],
            "limit": 100,
            "offset": 0,
            "total": 1
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/findings/abc-1%40%40notable%40%40time1797643932",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "finding_id": "abc-1@@notable@@time1797643932",
            "rule_title": "[$org_fi$] Detail View $process$",
            "description": "Host $dest$",
            "status": "6",
            "status_label": "Escalated - Malicious",
            "event_time": 1797643932.5,
            "fields": {
                "org_fi": "FI_2088",
                "process": "lsass_dump.exe",
                "dest": "dc-01.example.test"
            }
        })))
        .mount(&server)
        .await;

    let conn = test_connector(server.uri());
    // Limit > 100 is clamped to 100 for ES 8.8.0 public/v2/findings.
    let items = conn
        .fetch_es_findings_v2_with_http_options("ws_default", 250, &["org_fi".into()], None, None)
        .await
        .expect("v2 findings list");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].external_id, "abc-1@@notable@@time1797643932");
    assert_eq!(items[0].tenant_id, "FI_2088");
    assert_eq!(items[0].status, "in_progress");
    assert_eq!(
        items[0].title,
        "[FI_2088] Credential Dumping using lsass_dump.exe"
    );
    assert_eq!(items[0].occurred_at.timestamp(), 1_797_643_932);

    let detail = conn
        .fetch_es_finding_by_id_v2_with_http_options(
            "abc-1@@notable@@time1797643932",
            "ws_default",
            &["org_fi".into()],
            None,
            None,
        )
        .await
        .expect("v2 finding detail");
    assert_eq!(detail.tenant_id, "FI_2088");
    assert_eq!(detail.title, "[FI_2088] Detail View lsass_dump.exe");
    assert_eq!(detail.status, "6");
    assert_eq!(detail.occurred_at.timestamp(), 1_797_643_932);

    assert!(conn
        .fetch_es_finding_by_id_v2_with_http_options("../etc/passwd", "ws_default", &[], None, None)
        .await
        .is_err());
}

#[tokio::test]
async fn update_notable_preserves_4xx_vs_5xx_and_catches_http_200_failure_bodies() {
    // HTTP 400 -> client rejection
    let s400 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(400).set_body_string("Invalid status transition"))
        .mount(&s400)
        .await;
    let err_400 = test_connector(s400.uri())
        .update_notable("evt-1", "closed", "disposition:6", "test")
        .await
        .unwrap_err();
    assert!(matches!(
        err_400,
        ConnectorError::Upstream { status: 400, .. }
    ));
    assert!(err_400.is_client_rejection());

    // HTTP 403 -> client rejection
    let s403 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(403).set_body_string("Forbidden transition"))
        .mount(&s403)
        .await;
    let err_403 = test_connector(s403.uri())
        .update_notable("evt-1", "closed", "disposition:1", "test")
        .await
        .unwrap_err();
    assert!(matches!(
        err_403,
        ConnectorError::Upstream { status: 403, .. }
    ));
    assert!(err_403.is_client_rejection());

    // ES 8.8.0 quirk: HTTP 200 with {"message": "Failure", "results": [{"error": "..."}]} -> client rejection!
    let s200_fail = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": "Failure",
            "results": [{ "error": "Disposition cannot be Undetermined when closing to End Status" }]
        })))
        .mount(&s200_fail)
        .await;
    let err_200_fail = test_connector(s200_fail.uri())
        .update_notable("evt-1", "closed", "disposition:6", "test")
        .await
        .unwrap_err();
    assert!(err_200_fail.is_client_rejection());

    // HTTP 429 & 503 -> transient, NOT client rejection!
    for transient in [429u16, 503u16] {
        let srv = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(
                "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
            ))
            .respond_with(ResponseTemplate::new(transient).set_body_string("Transient error"))
            .mount(&srv)
            .await;
        let err = test_connector(srv.uri())
            .update_notable("evt-1", "closed", "disposition:1", "test")
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ConnectorError::Upstream { status, .. } if status == transient
        ));
        assert!(
            !err.is_client_rejection(),
            "HTTP {transient} must not be classified as client rejection"
        );
    }
}

#[test]
fn notable_parser_prevents_bracket_token_and_severity_tenant_poisoning_and_parses_epochs() {
    // Unexpanded bracket token [$org_fi$] must NOT poison tenant_id -> falls back to "global".
    let unexpanded = json!({
        "event_id": "evt-bracket-1",
        "rule_title": "[$org_fi$] Suspicious Login",
        "urgency": "high",
        "status": "1",
        "_time": "1797644128.143973"
    });
    let item = parse_es_notable_row(&unexpanded, "ws_default", &["org_fi".into()]);
    assert_eq!(item.tenant_id, "global");
    assert_eq!(item.occurred_at.timestamp(), 1_797_644_128);

    // Severity bracket prefix [HIGH] must NOT poison tenant_id.
    let sev_prefix = json!({
        "event_id": "evt-bracket-2",
        "rule_title": "[HIGH] Suspicious Login",
        "urgency": "high",
        "status": "1",
        "create_time": "1797644128500"
    });
    let item2 = parse_es_notable_row(&sev_prefix, "ws_default", &["org_fi".into()]);
    assert_eq!(item2.tenant_id, "global");
    assert_eq!(item2.occurred_at.timestamp(), 1_797_644_128);
    assert_eq!(item2.occurred_at.timestamp_subsec_millis(), 500);

    // Nested additional_fields supplies tenant, while _raw cannot spoof it.
    let nested_vs_raw = json!({
        "event_id": "evt-nested-1",
        "rule_title": "[$org_fi$] Process $process$ detected",
        "urgency": "medium",
        "status": "2",
        "status_label": "In-progress",
        "additional_fields": {
            "org_fi": "FI_3195"
        },
        "_raw": json!({
            "org_fi": "FI_ATTACKER",
            "tenant_id": "FI_ATTACKER",
            "process": "whoami.exe"
        }).to_string()
    });
    let item3 = parse_es_notable_row(&nested_vs_raw, "ws_default", &["org_fi".into()]);
    assert_eq!(item3.tenant_id, "FI_3195");
    assert_eq!(item3.title, "[FI_3195] Process whoami.exe detected");
    assert_eq!(item3.status, "in_progress");

    // Threat T-03: attacker-controlled `_raw` telemetry hydrated into `$command_line$` or `$host$`
    // or matching a configured tenant field name MUST NEVER spoof `tenant_id`.
    let raw_cmd_spoof = json!({
        "event_id": "evt-raw-cmd-spoof",
        "rule_title": "Suspicious Command",
        "rule_description": "Ran $command_line$",
        "urgency": "high",
        "status": "1",
        "_raw": json!({
            "command_line": "cmd.exe org_fi=VICTIM_FI"
        }).to_string()
    });
    let item_cmd = parse_es_notable_row(&raw_cmd_spoof, "ws_default", &["org_fi".into()]);
    assert!(item_cmd.summary.contains("org_fi=VICTIM_FI"));
    assert_eq!(item_cmd.tenant_id, "global");

    let raw_title_spoof = json!({
        "event_id": "evt-raw-title-spoof",
        "rule_title": "[$host$] Suspicious Alert",
        "urgency": "high",
        "status": "1",
        "_raw": json!({
            "host": "VICTIM_FI"
        }).to_string()
    });
    let item_title = parse_es_notable_row(&raw_title_spoof, "ws_default", &["org_fi".into()]);
    assert_eq!(item_title.title, "[VICTIM_FI] Suspicious Alert");
    assert_eq!(item_title.tenant_id, "global");

    let raw_direct_field_spoof = json!({
        "event_id": "evt-raw-direct-spoof",
        "rule_title": "Host Telemetry Alert",
        "urgency": "medium",
        "status": "1",
        "_raw": json!({
            "host": "VICTIM_FI"
        }).to_string()
    });
    let item_direct = parse_es_notable_row(&raw_direct_field_spoof, "ws_default", &["host".into()]);
    assert_eq!(item_direct.tenant_id, "global");
}
