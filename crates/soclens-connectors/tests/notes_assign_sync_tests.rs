//! Unit, wiremock, and negative security tests for lab notes, users, and owner assignment sync.

use serde_json::json;
use soclens_connectors::dfir_iris::{parse_iris_alert, DfirIrisConfig, DfirIrisConnector};
use soclens_connectors::elastic_security::{
    parse_elastic_signal_hit, ElasticSecurityConfig, ElasticSecurityConnector,
};
use soclens_connectors::grafana::{GrafanaAuthMode, GrafanaConfig, GrafanaQueueWriteback};
use soclens_connectors::misp::{parse_misp_event, MispConfig, MispConnector};
use soclens_connectors::opencti::{
    parse_opencti_incident_to_alert, OpenCtiConfig, OpenCtiConnector,
};
use soclens_connectors::recorded_future::RecordedFutureConnector;
use soclens_connectors::sentinelone::SentinelOneConnector;
use soclens_connectors::splunk::notes::validate_alert_note_text;
use soclens_connectors::splunk::SplunkConnector;
use soclens_connectors::ConnectorError;
use wiremock::matchers::{
    body_partial_json, body_string_contains, header, method, path, query_param,
};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn is_guard(err: ConnectorError) -> bool {
    matches!(err, ConnectorError::GuardBlocked(_))
}

fn synthetic_pat() -> String {
    format!("ghp_{}", "x".repeat(36))
}

#[tokio::test]
async fn splunk_notes_mc_kvstore_fallback_and_owner_security() {
    let srv = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/inv1%40%40notable%40%401/notes",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "id": "n1",
                "content": "MC v2 note",
                "author": "admin",
                "create_time": "2026-12-13T10:00:00Z"
            }]
        })))
        .mount(&srv)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/storage/collections/data/mc_notes",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "_key": "kv1",
                "incident_id": "inv1",
                "content": "KVStore mc_notes entry",
                "author": "analyst1",
                "create_time": "2026-12-13T10:05:00Z"
            },
            {
                "_key": "kv_dup",
                "notable_id": "inv1@@notable@@1",
                "content": "MC v2 note",
                "author": "admin",
                "create_time": "2026-12-13T10:00:00Z"
            }
        ])))
        .mount(&srv)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/SA-ThreatIntelligence/storage/collections/data/incident_review",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "rule_id": "inv1@@notable@@1",
                "comment": "Incident review comment",
                "user": "admin",
                "time": 1797156600
            }
        ])))
        .mount(&srv)
        .await;

    // Primary /notes returns 404 -> falls back to bulk_update without status/disposition/owner.
    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/inv1%40%40notable%40%401/notes",
        ))
        .respond_with(ResponseTemplate::new(404).set_body_string("not an investigation"))
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{ "id": "bu-1" }])))
        .mount(&srv)
        .await;

    let conn = SplunkConnector {
        base_url: srv.uri(),
        token: "tok-splunk-test".into(),
        username: Some("admin".into()),
        ..Default::default()
    };

    let notes = conn
        .list_notes_for_notable_with_http_options("inv1@@notable@@1", None, None)
        .await
        .unwrap();
    assert_eq!(notes.len(), 3);
    assert!(notes.iter().any(|n| n.text == "KVStore mc_notes entry"));

    let pat = synthetic_pat();
    let added = conn
        .add_note_only_with_http_options(
            "inv1@@notable@@1",
            &format!("Finding note {pat}"),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(!added.text.contains(&pat));
    assert!(added.text.contains("Finding note"));

    conn.assign_notable_owner_with_ca_and_proxy("inv1@@notable@@1", "admin", None, None)
        .await
        .unwrap();

    // Negative security checks
    assert!(is_guard(
        conn.add_note_only_with_http_options("inv1@@notable@@1", "   ", None, None, None)
            .await
            .unwrap_err()
    ));
    let huge = "a".repeat(10_001);
    assert!(is_guard(
        conn.add_note_only_with_http_options("inv1@@notable@@1", &huge, None, None, None)
            .await
            .unwrap_err()
    ));
    assert!(is_guard(
        conn.assign_notable_owner_with_ca_and_proxy("inv1@@notable@@1", "unassigned", None, None)
            .await
            .unwrap_err()
    ));
    assert!(is_guard(
        conn.assign_notable_owner_with_ca_and_proxy("inv1@@notable@@1", "bad\r\nuser", None, None)
            .await
            .unwrap_err()
    ));
}

#[tokio::test]
async fn dfir_iris_users_notes_assign_and_security() {
    let srv = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/manage/users/list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [
                { "user_id": 1, "user_uuid": "u-1", "user_name": "Alice", "user_login": "alice", "user_email": "alice@example.com", "user_active": true, "user_is_service_account": false },
                { "user_id": 2, "user_uuid": "u-2", "user_name": "Svc", "user_login": "svc", "user_email": "svc@example.com", "user_active": true, "user_is_service_account": true }
            ]
        })))
        .mount(&srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/alerts/42/comments/list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{ "comment_id": 10, "comment_text": "Investigating host", "comment_date": "2026-12-13T12:00:00Z", "user": { "user_login": "alice" } }]
        })))
        .mount(&srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/alerts/42"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "alert_id": 42, "alert_note": "Initial triage note", "alert_creation_time": "2026-12-13T11:00:00Z" }
        })))
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/alerts/42/comments/add"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "comment_id": 11, "comment_text": "Note with [REDACTED]", "comment_date": "2026-12-13T12:05:00Z", "user": { "user_login": "alice" } }
        })))
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/alerts/update/42"))
        .and(body_partial_json(json!({ "alert_owner_id": 1 })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "data": { "alert_owner_id": 1 } })),
        )
        .mount(&srv)
        .await;

    let mut cfg = DfirIrisConfig::default();
    cfg.base_url = srv.uri();
    cfg.api_key = "iris-secret-key".into();
    let conn = DfirIrisConnector::new(cfg);

    let users = conn.list_users().await.unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].user_login, "alice");

    let notes = conn.list_alert_notes("42").await.unwrap();
    assert_eq!(notes.len(), 2);

    let pat = synthetic_pat();
    let added = conn
        .add_alert_note("42", &format!("Note with iris-secret-key and {pat}"))
        .await
        .unwrap();
    assert!(!added.text.contains("iris-secret-key"));
    assert!(!added.text.contains(&pat));

    let assign = conn.assign_alert_owner("42", "alice").await.unwrap();
    assert!(assign.synced);

    let parsed = parse_iris_alert(
        &json!({
            "alert_id": 42,
            "alert_title": "Suspicious Login",
            "owner": { "user_login": "alice" },
            "alert_note": "Triage note",
            "comments": [{ "comment_id": 10, "comment_text": "Checked IP", "comment_date": "2026-12-13T12:00:00Z", "user": { "user_login": "alice" } }]
        }),
        "ws_1",
    );
    assert_eq!(parsed.assignee, "alice");
    assert_eq!(parsed.notes.len(), 2);

    assert!(is_guard(
        conn.list_alert_notes("../evil").await.unwrap_err()
    ));
    assert!(is_guard(conn.add_alert_note("42", "").await.unwrap_err()));
    assert!(is_guard(
        conn.assign_alert_owner("42", "unassigned")
            .await
            .unwrap_err()
    ));
}

#[tokio::test]
async fn opencti_users_notes_assign_and_incident_parse() {
    let srv = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql"))
        .and(body_string_contains("GetOpenCTIUsers"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "users": { "edges": [{ "node": { "id": "11111111-1111-1111-1111-111111111111", "name": "Analyst Bob", "user_email": "bob@example.com" } }] } }
        })))
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/graphql"))
        .and(body_string_contains("ObjectNotes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "stixCoreObject": { "notes": { "edges": [{ "node": { "id": "note-1", "attribute_abstract": "Summary", "content": "Observed C2 beacon", "created": "2026-12-13T12:00:00Z", "createdBy": { "name": "Analyst Bob" } } }] } } }
        })))
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/graphql"))
        .and(body_string_contains("noteAdd"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "noteAdd": { "id": "note-2", "content": "Blocked IOC", "created": "2026-12-13T12:05:00Z" } }
        })))
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/graphql"))
        .and(body_string_contains("StixRefRelationshipAddInput"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "stixCoreObjectEdit": { "relationAdd": { "id": "rel-1", "relationship_type": "object-assignee" } } }
        })))
        .mount(&srv)
        .await;

    let mut cfg = OpenCtiConfig::default();
    cfg.base_url = srv.uri();
    cfg.api_token = "octi-tok".into();
    let conn = OpenCtiConnector::new(cfg);

    let users = conn.list_users().await.unwrap();
    assert_eq!(users.len(), 1);
    let notes = conn.list_object_notes("inc-1").await.unwrap();
    assert_eq!(notes.len(), 1);
    let added = conn.add_alert_note("inc-1", "Blocked IOC").await.unwrap();
    assert_eq!(added.source, "opencti");
    let assigned = conn
        .assign_object_owner("inc-1", "bob@example.com")
        .await
        .unwrap();
    assert!(assigned.synced);

    let item = parse_opencti_incident_to_alert(
        &json!({
            "id": "inc-1",
            "name": "APT Intrusion",
            "objectAssignee": [{ "id": "u-1", "name": "Analyst Bob" }],
            "notes": { "edges": [{ "node": { "id": "n-1", "content": "Note 1", "created": "2026-12-13T12:00:00Z" } }] }
        }),
        "ws_1",
    );
    assert_eq!(item.assignee, "Analyst Bob");
    assert_eq!(item.notes.len(), 1);

    assert!(is_guard(
        conn.add_alert_note("../bad", "hi").await.unwrap_err()
    ));
    assert!(is_guard(
        conn.assign_object_owner("inc-1", "unassigned")
            .await
            .unwrap_err()
    ));
}

#[tokio::test]
async fn elastic_817_basic_user_cases_notes_assignees_and_security() {
    let srv = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/security/v1/me"))
        .and(header("kbn-xsrf", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "username": "elastic",
            "full_name": "Elastic Admin",
            "email": "elastic@example.com",
            "roles": ["superuser"]
        })))
        .mount(&srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/cases/_find"))
        .and(header("kbn-xsrf", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "cases": [{ "id": "case-99", "tags": ["soclens", "alert:sig-1"] }]
        })))
        .mount(&srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/cases/case-99/comments"))
        .and(header("kbn-xsrf", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "id": "c-1", "comment": "Reviewed signal", "created_at": "2026-12-13T12:00:00Z", "created_by": { "username": "elastic" } }
        ])))
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/cases/case-99/comments"))
        .and(header("kbn-xsrf", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "c-2",
            "comment": "Added via SOCLens",
            "created_at": "2026-12-13T12:05:00Z",
            "created_by": { "username": "elastic" }
        })))
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/detection_engine/signals/assignees"))
        .and(header("kbn-xsrf", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "updated": 1 })))
        .mount(&srv)
        .await;

    let mut cfg = ElasticSecurityConfig::default();
    cfg.kibana_url = srv.uri();
    cfg.username = "elastic".into();
    cfg.password = "pw-secret".into();
    let conn = ElasticSecurityConnector::new(cfg);

    let me = conn.get_current_user().await.unwrap();
    assert_eq!(me.username, "elastic");

    let notes = conn.list_alert_notes("sig-1").await.unwrap();
    assert_eq!(notes.len(), 1);

    let added = conn
        .add_alert_note("sig-1", "Added via SOCLens")
        .await
        .unwrap();
    assert_eq!(added.source, "elastic_security");

    let assigned = conn
        .assign_alert_owner("sig-1", None, "elastic")
        .await
        .unwrap();
    assert!(assigned.synced);

    let hit = json!({
        "_id": "sig-1",
        "_source": {
            "kibana.alert.rule.name": "Test Rule",
            "kibana.alert.workflow_assignee_ids": ["elastic"]
        }
    });
    let item = parse_elastic_signal_hit(&hit, "ws_1", "default");
    assert_eq!(item.assignee, "elastic");

    assert!(is_guard(
        conn.add_alert_note("sig-1", "").await.unwrap_err()
    ));
    assert!(is_guard(
        conn.assign_alert_owner("../bad", None, "elastic")
            .await
            .unwrap_err()
    ));
}

#[tokio::test]
async fn misp_user_notes_assignee_tag_and_event_parse() {
    let srv = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/users/view/me"))
        .and(header("Authorization", "misp-raw-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "User": { "id": "1", "email": "admin@example.com", "org_id": "1" },
            "Role": { "name": "admin" }
        })))
        .mount(&srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/events/view/77"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "Event": {
                "id": "77",
                "Attribute": [{ "id": "a1", "category": "Other", "type": "comment", "value": "IOC confirmed", "timestamp": "1797156000" }],
                "Tag": [{ "name": "soclens:assignee:admin@example.com" }]
            }
        })))
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/attributes/add/77"))
        .and(body_partial_json(json!({ "category": "Other", "type": "comment", "to_ids": false })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "Attribute": { "id": "a2", "type": "comment", "value": "Escalated", "timestamp": "1797156300" }
        })))
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/tags/add"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "Tag": { "id": "10", "name": "soclens:assignee:admin@example.com" }
        })))
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/events/addTag"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "saved": true })))
        .mount(&srv)
        .await;

    let mut cfg = MispConfig::default();
    cfg.base_url = srv.uri();
    cfg.api_key = "misp-raw-key".into();
    let conn = MispConnector::new(cfg);

    let me = conn.get_current_user().await.unwrap();
    assert_eq!(me.email, "admin@example.com");

    let notes = conn.list_event_notes("77").await.unwrap();
    assert_eq!(notes.len(), 1);

    let added = conn.add_event_note("77", "Escalated").await.unwrap();
    assert_eq!(added.text, "Escalated");

    let assign = conn
        .assign_event_owner("77", "admin@example.com")
        .await
        .unwrap();
    assert!(assign.synced);

    let item = parse_misp_event(
        &json!({
            "id": "77",
            "info": "Phishing campaign",
            "Attribute": [{ "id": "a1", "type": "comment", "value": "IOC confirmed", "timestamp": "1797156000" }],
            "Tag": [{ "name": "soclens:assignee:admin@example.com" }]
        }),
        "ws_1",
    );
    assert_eq!(item.assignee, "admin@example.com");
    assert_eq!(item.notes.len(), 1);

    assert!(is_guard(
        conn.add_event_note("../bad", "hi").await.unwrap_err()
    ));
    assert!(is_guard(
        conn.assign_event_owner("77", "unassigned")
            .await
            .unwrap_err()
    ));
}

#[tokio::test]
async fn grafana_alert_notes_wiremock_and_security() {
    let srv = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/annotations"))
        .and(query_param("tags", "soclens"))
        .and(query_param("limit", "100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "id": 67, "text": "Triage started", "time": 1797156000000i64, "tags": ["soclens", "alert:fp-1"], "login": "admin" },
            { "id": 68, "text": "Other alert", "time": 1797156000000i64, "tags": ["soclens", "alert:other"], "login": "admin" }
        ])))
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/annotations"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "id": 69, "message": "Annotation added" })),
        )
        .mount(&srv)
        .await;

    let mut cfg = GrafanaConfig::default();
    cfg.base_url = srv.uri();
    cfg.auth_mode = GrafanaAuthMode::Bearer;
    cfg.api_token = "glsa_test_token".into();
    let wb = GrafanaQueueWriteback::new(cfg);

    let notes = wb.list_alert_notes("fp-1").await.unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].id, "67");

    let added = wb
        .add_alert_note("Heartbeat Alert", "fp-1", "Verified glsa_test_token")
        .await
        .unwrap();
    assert_eq!(added.id, "69");
    assert_eq!(added.source, "grafana");
    assert!(!added.text.contains("glsa_test_token"));

    assert!(is_guard(wb.list_alert_notes("../bad").await.unwrap_err()));
    assert!(is_guard(
        wb.add_alert_note("Title", "fp-1", "").await.unwrap_err()
    ));
}

#[tokio::test]
async fn s1_and_rf_notes_and_assign_wiremock() {
    let srv = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/web/api/v2.1/threats/t-1/notes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{ "id": "n1", "text": "S1 note", "creator": "analyst", "createdAt": "2026-12-13T12:00:00Z" }]
        })))
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/web/api/v2.1/threats/notes"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "data": { "affected": 1 } })),
        )
        .mount(&srv)
        .await;

    let s1 = SentinelOneConnector {
        base_url: srv.uri(),
        api_token: "s1-tok".into(),
        ..Default::default()
    };
    let s1_notes = s1.list_threat_notes("t-1").await.unwrap();
    assert_eq!(s1_notes.len(), 1);
    let s1_added = s1.add_threat_note("t-1", "New S1 note").await.unwrap();
    assert_eq!(s1_added.source, "sentinel_one");

    Mock::given(method("GET"))
        .and(path("/alert/v3/rf-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "id": "rf-1", "review": { "note": "RF classic note", "assignee": "admin" } }
        })))
        .mount(&srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/alert/v2/update"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .mount(&srv)
        .await;

    let rf = RecordedFutureConnector {
        base_url: srv.uri(),
        api_token: "rf-tok".into(),
        ..Default::default()
    };
    let rf_notes = rf
        .fetch_alert_notes_with_http_options("rf-1", false, None, None)
        .await
        .unwrap();
    assert_eq!(rf_notes.len(), 1);
    let rf_assign = rf
        .assign_alert_owner_with_http_options("rf-1", false, "admin", None, None)
        .await
        .unwrap();
    assert!(rf_assign.synced);
}

#[test]
fn validate_alert_note_text_blocks_nul_control_invisible_and_bidi() {
    assert!(is_guard(validate_alert_note_text("").unwrap_err()));
    assert!(is_guard(validate_alert_note_text("hi\0there").unwrap_err()));
    assert!(is_guard(
        validate_alert_note_text("hi\x07there").unwrap_err()
    ));
    assert!(is_guard(
        validate_alert_note_text("hi\u{200B}there").unwrap_err()
    ));
    assert!(is_guard(
        validate_alert_note_text("hi\u{FEFF}there").unwrap_err()
    ));
    assert!(is_guard(
        validate_alert_note_text("hi\u{E0001}there").unwrap_err()
    ));
    assert!(is_guard(
        validate_alert_note_text("hi\u{202E}there").unwrap_err()
    ));
    assert!(is_guard(
        validate_alert_note_text("hi\u{2066}there").unwrap_err()
    ));
    assert!(is_guard(
        validate_alert_note_text(&"a".repeat(10_001)).unwrap_err()
    ));

    let ok = validate_alert_note_text("Line 1\nLine\t2").unwrap();
    assert_eq!(ok, "Line 1\nLine\t2");
}

#[tokio::test]
async fn elastic_add_note_extracts_comment_from_case_comments_collection() {
    let srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/cases/_find"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "cases": [{ "id": "case-99", "tags": ["soclens", "alert:sig-1"] }],
            "total": 1,
            "page": 1,
            "per_page": 50
        })))
        .mount(&srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/cases/case-99/comments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "case-99",
            "title": "SOCLens Alert sig-1",
            "comments": [
                {
                    "id": "c-old",
                    "comment": "Older note",
                    "created_at": "2026-12-13T10:00:00Z",
                    "created_by": { "username": "bob" }
                },
                {
                    "id": "c-new-42",
                    "comment": "Extracted comment",
                    "created_at": "2026-12-13T12:10:00Z",
                    "created_by": { "username": "alice" }
                }
            ]
        })))
        .mount(&srv)
        .await;

    let mut cfg = ElasticSecurityConfig::default();
    cfg.kibana_url = srv.uri();
    cfg.api_key = "ekey".into();
    let conn = ElasticSecurityConnector::new(cfg);

    let added = conn
        .add_alert_note("sig-1", "Extracted comment")
        .await
        .unwrap();
    assert_eq!(added.id, "c-new-42");
    assert_eq!(added.author, "alice");
    assert_eq!(added.created_at, "2026-12-13T12:10:00Z");
}

#[tokio::test]
async fn elastic_find_cases_queries_alert_tag_only_and_paginates() {
    let srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/cases/_find"))
        .and(query_param("tags", "alert:sig-page"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "cases": [{ "id": "case-p1", "tags": ["alert:sig-page"] }],
            "total": 2,
            "page": 1,
            "per_page": 1
        })))
        .mount(&srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/cases/_find"))
        .and(query_param("tags", "alert:sig-page"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "cases": [{ "id": "case-p2", "tags": ["alert:sig-page"] }],
            "total": 2,
            "page": 2,
            "per_page": 1
        })))
        .mount(&srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/cases/case-p1/comments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "id": "c1", "comment": "Note p1", "created_at": "2026-12-13T10:00:00Z" }
        ])))
        .mount(&srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/cases/case-p2/comments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "id": "c2", "comment": "Note p2", "created_at": "2026-12-13T10:01:00Z" }
        ])))
        .mount(&srv)
        .await;

    let mut cfg = ElasticSecurityConfig::default();
    cfg.kibana_url = srv.uri();
    cfg.api_key = "ekey".into();
    let conn = ElasticSecurityConnector::new(cfg);

    let notes = conn.list_alert_notes("sig-page").await.unwrap();
    assert_eq!(notes.len(), 2);
}

#[tokio::test]
async fn elastic_assign_resolves_profile_uid_and_checks_updated_failures() {
    let srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/security/v1/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "username": "alice",
            "profile_uid": "u_profile_alice_1234567890",
            "roles": ["admin"]
        })))
        .mount(&srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/detection_engine/signals/assignees"))
        .and(body_partial_json(json!({
            "ids": ["sig-ok"],
            "assignees": { "add": ["u_profile_alice_1234567890"], "remove": [] }
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "updated": 1,
            "failures": []
        })))
        .mount(&srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/detection_engine/signals/assignees"))
        .and(body_partial_json(json!({ "ids": ["sig-fail"] })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "updated": 0,
            "failures": [{ "id": "sig-fail", "error": "conflict" }]
        })))
        .mount(&srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/detection_engine/signals/assignees"))
        .and(body_partial_json(json!({ "ids": ["sig-zero"] })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "updated": 0,
            "failures": []
        })))
        .mount(&srv)
        .await;

    let mut cfg = ElasticSecurityConfig::default();
    cfg.kibana_url = srv.uri();
    cfg.api_key = "ekey".into();
    let conn = ElasticSecurityConnector::new(cfg);

    let ok = conn
        .assign_alert_owner("sig-ok", None, "alice")
        .await
        .unwrap();
    assert!(ok.synced);

    assert!(conn
        .assign_alert_owner("sig-fail", None, "alice")
        .await
        .is_err());

    let zero = conn
        .assign_alert_owner("sig-zero", None, "alice")
        .await
        .unwrap();
    assert!(!zero.synced);
}

#[tokio::test]
async fn grafana_list_notes_sends_alert_tag_query_param() {
    let srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/annotations"))
        .and(query_param("tags", "soclens"))
        .and(query_param("tags", "alert:fp-99"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "id": 10, "text": "Targeted note", "time": 1797156000000i64, "tags": ["soclens", "alert:fp-99"] }
        ])))
        .mount(&srv)
        .await;

    let mut cfg = GrafanaConfig::default();
    cfg.base_url = srv.uri();
    cfg.auth_mode = GrafanaAuthMode::Bearer;
    cfg.api_token = "glsa_test_token".into();
    let wb = GrafanaQueueWriteback::new(cfg);

    let notes = wb.list_alert_notes("fp-99").await.unwrap();
    assert_eq!(notes.len(), 1);
}

#[tokio::test]
async fn splunk_bulk_update_success_false_fails_closed_and_404_falls_back_to_classic_es() {
    let srv_fail = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/n-1/notes",
        ))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&srv_fail)
        .await;
    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": false,
            "message": "Investigation not found"
        })))
        .expect(1)
        .mount(&srv_fail)
        .await;
    Mock::given(method("POST"))
        .and(path("/services/notable_update"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .expect(0)
        .mount(&srv_fail)
        .await;

    let conn_fail = SplunkConnector {
        base_url: srv_fail.uri(),
        token: "tok".into(),
        ..Default::default()
    };
    let err = conn_fail
        .add_note_only_with_http_options("n-1", "Fallback note", None, None, None)
        .await
        .expect_err(
            "HTTP 200 bulk_update success=false must fail closed without notable_update fallback",
        );
    assert!(matches!(err, ConnectorError::Upstream { status: 400, .. }));

    // Older ES returning 404 on both /notes and /bulk_update still falls back to /services/notable_update.
    let srv_old = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/n-1/notes",
        ))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&srv_old)
        .await;
    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&srv_old)
        .await;
    Mock::given(method("POST"))
        .and(path("/services/notable_update"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .expect(1)
        .mount(&srv_old)
        .await;

    let conn_old = SplunkConnector {
        base_url: srv_old.uri(),
        token: "tok".into(),
        ..Default::default()
    };
    let note = conn_old
        .add_note_only_with_http_options("n-1", "Fallback note", None, None, None)
        .await
        .expect("404 on /notes and /bulk_update should fall back to /services/notable_update");
    assert_eq!(note.source, "splunk_es");
}

#[tokio::test]
async fn splunk_mc_notes_empty_200_does_not_suppress_classic_es_spl_fallback() {
    let srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/n-2/notes",
        ))
        .respond_with(ResponseTemplate::new(404))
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
        .and(path("/servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs/oneshot"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{ "rule_id": "n-2", "comment": "Classic ES SPL note", "user": "admin", "time": 1797156600 }]
        })))
        .mount(&srv)
        .await;

    let conn = SplunkConnector {
        base_url: srv.uri(),
        token: "tok".into(),
        ..Default::default()
    };
    let notes = conn
        .list_notes_for_notable_with_http_options("n-2", None, None)
        .await
        .unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].text, "Classic ES SPL note");
}

#[tokio::test]
async fn opencti_assign_replaces_old_assignee_and_paginates_users() {
    let srv = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/graphql"))
        .and(body_string_contains("GetOpenCTIUsers"))
        .and(body_string_contains("\"after\":null"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "users": {
                    "edges": [{ "node": { "id": "u-1", "name": "First", "user_email": "first@example.com" } }],
                    "pageInfo": { "hasNextPage": true, "endCursor": "cur-1" }
                }
            }
        })))
        .mount(&srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/graphql"))
        .and(body_string_contains("GetOpenCTIUsers"))
        .and(body_string_contains("\"after\":\"cur-1\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "users": {
                    "edges": [{ "node": { "id": "22222222-2222-2222-2222-222222222222", "name": "Deep User", "user_email": "deep@example.com" } }],
                    "pageInfo": { "hasNextPage": false, "endCursor": "cur-2" }
                }
            }
        })))
        .mount(&srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/graphql"))
        .and(body_string_contains("ObjectAssignees"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "stixCoreObject": { "objectAssignee": [{ "id": "old-u-1" }] } }
        })))
        .mount(&srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/graphql"))
        .and(body_string_contains("relationDelete"))
        .and(body_string_contains("old-u-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "stixCoreObjectEdit": { "relationDelete": { "id": "inc-1" } } }
        })))
        .mount(&srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/graphql"))
        .and(body_string_contains("StixRefRelationshipAddInput"))
        .and(body_string_contains("22222222-2222-2222-2222-222222222222"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "stixCoreObjectEdit": { "relationAdd": { "id": "rel-2", "relationship_type": "object-assignee" } } }
        })))
        .mount(&srv)
        .await;

    let mut cfg = OpenCtiConfig::default();
    cfg.base_url = srv.uri();
    cfg.api_token = "octi-tok".into();
    let conn = OpenCtiConnector::new(cfg);

    let res = conn
        .assign_object_owner("inc-1", "deep@example.com")
        .await
        .unwrap();
    assert!(res.synced);
}

#[tokio::test]
async fn misp_assign_replaces_old_assignee_tags_and_checks_saved_false() {
    let srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/events/view/77"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "Event": {
                "id": "77",
                "Tag": [
                    { "name": "soclens:assignee:old@example.com" },
                    { "name": "tlp:amber" }
                ]
            }
        })))
        .mount(&srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/events/removeTag"))
        .and(body_partial_json(
            json!({ "event": "77", "tag": "soclens:assignee:old@example.com" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "saved": true })))
        .mount(&srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/tags/add"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "Tag": { "id": "11" } })))
        .mount(&srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/events/addTag"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "saved": false,
            "errors": "Tag rejected by MISP policy"
        })))
        .mount(&srv)
        .await;

    let mut cfg = MispConfig::default();
    cfg.base_url = srv.uri();
    cfg.api_key = "misp-raw-key".into();
    let conn = MispConnector::new(cfg);

    let err = conn
        .assign_event_owner("77", "new@example.com")
        .await
        .unwrap_err();
    assert!(matches!(err, ConnectorError::Upstream { .. }));
}
