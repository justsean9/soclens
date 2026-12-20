use super::*;

#[test]
fn parses_rf_v3_and_playbook_alerts() {
    let v3 = serde_json::json!({
        "id": "sim-rf-1",
        "title": "Brand Mentions - 4 refs",
        "rule": { "name": "Brand Mentions" },
        "review": { "statusInPortal": "no-action", "priority": "informational", "assignee": "" },
        "log": { "triggered": "2026-12-06T10:00:00Z" }
    });
    let a = parse_rf_v3_alert(&v3, "ws_default");
    assert_eq!(a.id, "rf_sim-rf-1");
    assert_eq!(a.severity, "info");
    assert_eq!(a.status, "no-action");

    let pb = serde_json::json!({
        "playbook_alert_id": "sim-pb-1",
        "category": "cyber_vulnerability",
        "priority": "Moderate",
        "status": "New",
        "title": "CVE-2026-134401",
        "risk_score": 72,
        "panel_status": {
            "entity_name": "CVE-2026-134401",
            "targets": ["brand.example.test"]
        }
    });
    let b = parse_rf_playbook_alert(&pb, "ws_default");
    assert_eq!(b.id, "rf_pb_sim-pb-1");
    assert_eq!(b.severity, "medium");
    assert_eq!(b.entities, vec!["CVE-2026-134401", "brand.example.test"]);
}

#[test]
fn validates_rf_entity_lookup_and_defaults_verify_ssl_true() {
    assert!(RecordedFutureConnector::default().verify_ssl);
    assert!(validate_rf_entity_lookup("../admin", "1.1.1.1").is_err());
    assert!(validate_rf_entity_lookup("ip", "../../secret").is_err());
    assert!(validate_rf_entity_lookup("domain", "evil.example?token=1").is_err());
    let (et, enc) =
        validate_rf_entity_lookup("url", "https://bad.example/path?a=1").expect("url encoded");
    assert_eq!(et, "url");
    assert!(!enc.contains('/'));
    assert!(!enc.contains('?'));
    assert!(validate_rf_entity_lookup("ip", "10.0.0.1").is_err());
    assert!(validate_rf_entity_lookup("ip", "010.0.0.1").is_err());
    assert!(validate_rf_entity_lookup("ip", "127.00.00.01").is_err());
    assert!(validate_rf_entity_lookup("domain", "0x7f000001").is_err());
    assert!(validate_rf_entity_lookup("url", "http://127.0.0.1/admin").is_err());
    assert!(validate_rf_entity_lookup("url", "http://10.0.0.1/internal").is_err());
    assert!(validate_rf_entity_lookup("ip", "1.1.1.1").is_ok());
}

#[tokio::test]
async fn lookup_entity_rejects_private_and_obfuscated_indicators_before_egress() {
    let conn = RecordedFutureConnector {
        base_url: "https://api.recordedfuture.com".into(),
        api_token: "test-rf-token".into(),
        verify_ssl: true,
    };
    for (kind, val) in [
        ("ip", "10.0.0.1"),
        ("ip", "127.0.0.1"),
        ("ip", "169.254.169.254"),
        ("ip", "100.64.0.1"),
        ("ip", "fd00::1"),
        ("ip", "010.0.0.1"),
        ("url", "http://127.0.0.1/admin"),
    ] {
        let err = conn
            .lookup_entity(kind, val)
            .await
            .expect_err("expected private/obfuscated RF lookup blocked");
        assert!(matches!(err, ConnectorError::GuardBlocked(_)));
    }
}

#[test]
fn debug_redacts_api_token() {
    let tok = ["rf_dbg_", "canary_secret_77"].concat();
    let conn = RecordedFutureConnector {
        base_url: "https://api.recordedfuture.com".into(),
        api_token: tok.clone(),
        verify_ssl: true,
    };
    let dbg = format!("{conn:?}");
    assert!(!dbg.contains(&tok));
    assert!(dbg.contains("[REDACTED]"));
}

#[test]
fn rf_classic_v2_payload_playbook_detection_and_notes_sync() {
    assert!(is_rf_playbook_alert(
        "rf_pb_sim-pb-1",
        "sim-pb-1",
        &serde_json::json!({})
    ));
    assert!(is_rf_playbook_alert(
        "rf_x",
        "sim-pb-42",
        &serde_json::json!({})
    ));
    assert!(is_rf_playbook_alert(
        "rf_x",
        "task:1",
        &serde_json::json!({})
    ));
    assert!(is_rf_playbook_alert(
        "rf_x",
        "abc",
        &serde_json::json!({"playbook_alert_id": "p1"})
    ));
    assert!(!is_rf_playbook_alert(
        "rf_sim-rf-1",
        "sim-rf-1",
        &serde_json::json!({})
    ));

    let classic_body = build_rf_classic_update_payload("sim-rf-1", Some("resolved"), Some("Done"));
    assert!(classic_body.is_array());
    assert_eq!(classic_body[0]["id"], "sim-rf-1");
    assert_eq!(classic_body[0]["statusInPortal"], "Resolved");
    assert_eq!(classic_body[0]["note"], "Done");

    let note_only = build_rf_classic_update_payload("sim-rf-1", None, Some("Append note"));
    assert!(note_only[0].get("statusInPortal").is_none());
    assert!(validate_rf_classic_update_response(
        &serde_json::json!({"success":["sim-rf-1"],"error":[]})
    )
    .is_ok());
    assert!(validate_rf_classic_update_response(
        &serde_json::json!({"success":[],"error":["bad id"]})
    )
    .is_err());

    let pb_body = build_rf_playbook_update_payload(Some("in_progress"), Some("Checking"));
    assert_eq!(pb_body["status"], "InProgress");
    assert_eq!(pb_body["log_entry"], "Checking");
    assert!(pb_body.get("category").is_none());
    let pb_note_only = build_rf_playbook_update_payload(None, Some("Note only"));
    assert!(pb_note_only.get("status").is_none() && pb_note_only.get("category").is_none());

    let v3 = serde_json::json!({
        "id": "sim-rf-9",
        "title": "Leak",
        "review": { "statusInPortal": "New", "note": "Prior review note" },
        "log": { "triggered": "2026-12-06T10:00:00Z", "status_change_by": "analyst" }
    });
    let a = parse_rf_v3_alert(&v3, "ws_default");
    assert_eq!(a.notes.len(), 1);
    assert_eq!(a.notes[0].text, "Prior review note");

    let pb_detail = serde_json::json!({
        "panel_log_v2": [
            {"id": "l1", "author_name": "soc-bot", "created": "2026-12-06T12:00:00Z", "log_entry": "Triaged playbook"}
        ]
    });
    let pb_notes = parse_rf_playbook_notes(&pb_detail);
    assert_eq!(pb_notes.len(), 1);
    assert_eq!(pb_notes[0].text, "Triaged playbook");

    let appended = append_rf_classic_note(
        Some("First"),
        "Second Bearer secret_token_1234567890",
        "alice",
    );
    assert!(appended.starts_with("First\n[alice]: Second "));
    assert!(!appended.contains("secret_token_1234567890"));
    let bounded = append_rf_classic_note(Some(&"a".repeat(1995)), "extra text", "bob");
    assert!(bounded.chars().count() <= 2000);

    let assign_classic = build_rf_classic_update_payload_with_assignee(
        "sim-rf-1",
        None,
        None,
        Some("alice@example.com"),
    );
    assert_eq!(assign_classic[0]["id"], "sim-rf-1");
    assert_eq!(assign_classic[0]["assignee"], "alice@example.com");
    assert!(assign_classic[0].get("statusInPortal").is_none());

    let close_classic = build_rf_classic_update_payload_with_assignee(
        "sim-rf-1",
        Some("resolved"),
        Some("Verified"),
        Some("alice@example.com"),
    );
    assert_eq!(close_classic[0]["statusInPortal"], "Resolved");
    assert_eq!(close_classic[0]["assignee"], "alice@example.com");

    let assign_pb =
        build_rf_playbook_update_payload_with_assignee(None, None, Some("alice@example.com"));
    assert_eq!(assign_pb["assignee"], "alice@example.com");
    assert!(assign_pb.get("status").is_none());

    let ignored_unassigned =
        build_rf_playbook_update_payload_with_assignee(Some("closed"), None, Some("unassigned"));
    assert!(ignored_unassigned.get("assignee").is_none());
}

#[test]
fn redacts_secrets_in_rf_classic_and_playbook_alerts() {
    let v3 = serde_json::json!({
        "id": "rf_sec_1",
        "title": "Alert with Bearer rf_canary_secret_9876543210",
        "rule": { "name": "Rule Authorization: Bearer rf_rule_secret_1234567890" },
        "review": { "priority": "High", "statusInPortal": "New" },
        "custom_token": "Bearer rf_raw_secret_5555555555"
    });
    let item1 = parse_rf_v3_alert(&v3, "ws_default");
    assert!(!item1.title.contains("rf_canary_secret_9876543210"));
    assert!(!item1.summary.contains("rf_rule_secret_1234567890"));
    assert!(!item1
        .raw_json
        .to_string()
        .contains("rf_raw_secret_5555555555"));

    let pb = serde_json::json!({
        "playbook_alert_id": "task:rf-sec-2",
        "title": "Playbook Bearer pb_canary_secret_1111111111",
        "category": "domain_abuse",
        "panel_status": { "priority": "High", "status": "New", "risk_score": 88 },
        "extra_auth": "Authorization: Bearer pb_extra_secret_2222222222"
    });
    let item2 = parse_rf_playbook_alert(&pb, "ws_default");
    assert!(!item2.title.contains("pb_canary_secret_1111111111"));
    assert!(!item2
        .raw_json
        .to_string()
        .contains("pb_extra_secret_2222222222"));
}
