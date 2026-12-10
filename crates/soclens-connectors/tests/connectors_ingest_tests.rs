use serde_json::json;
use soclens_connectors::checkpoint_email::{
    map_checkpoint_action, parse_checkpoint_event_to_alert,
};
use soclens_connectors::generic_ingest::{extract_dot_path, import_alert_payload};
use soclens_connectors::knowbe4::{
    map_knowbe4_category, map_knowbe4_status, parse_knowbe4_message_to_alert,
};
use soclens_connectors::provider::{
    builtin_provider_descriptors, compute_alert_fingerprint, descriptor_from_custom_config,
    parse_email_auth_headers,
};
use soclens_core::{AlertSource, CustomProviderConfig, CustomProviderFieldMap};

#[test]
fn builtin_catalog_covers_all_required_providers() {
    let list = builtin_provider_descriptors();
    let ids: Vec<&str> = list.iter().map(|d| d.id.as_str()).collect();
    let uniq: std::collections::HashSet<&str> = ids.iter().copied().collect();
    assert_eq!(ids.len(), 27, "expected 26 built-in SOC providers + demo");
    assert_eq!(uniq.len(), 27, "duplicate built-in provider IDs detected");
    for req in [
        "splunk_es",
        "sentinel_one",
        "recorded_future",
        "checkpoint_harmony_email",
        "knowbe4_phisher",
        "demo",
        "servicenow",
        "xmatters",
        "slack",
        "wazuh",
        "elastic_security",
        "opensearch_siem",
        "misp",
        "opencti",
        "dfir_iris",
        "jira_cloud",
        "okta",
        "cloudflare",
        "github_security",
        "crowdstrike",
        "ms_defender_xdr",
        "ms_sentinel",
        "cortex_xdr",
        "wiz",
        "tenable_vm",
        "proofpoint_tap",
        "grafana",
    ] {
        assert!(ids.contains(&req), "missing builtin provider {req}");
    }
    let cp = list
        .iter()
        .find(|d| d.id == "checkpoint_harmony_email")
        .unwrap();
    assert!(cp
        .actions
        .iter()
        .any(|a| a.id == "restore" && a.requires_confirmation && a.risk_level == "destructive"));
    let kb = list.iter().find(|d| d.id == "knowbe4_phisher").unwrap();
    assert!(kb
        .actions
        .iter()
        .any(|a| a.id == "close_threat_phishrip" && a.requires_confirmation));
    for (pid, act_id) in [
        ("servicenow", "escalate_sir"),
        ("xmatters", "terminate_event"),
        ("slack", "create_war_room"),
        ("wazuh", "active_response_block"),
        ("okta", "suspend_user"),
        ("okta", "revoke_sessions"),
        ("cloudflare", "block_ip"),
        ("crowdstrike", "contain_host"),
        ("ms_defender_xdr", "isolate_machine"),
        ("cortex_xdr", "isolate_endpoint"),
        ("grafana", "create_silence"),
    ] {
        let p = list.iter().find(|d| d.id == pid).unwrap();
        assert!(
            p.actions
                .iter()
                .any(|a| a.id == act_id && a.requires_confirmation),
            "provider '{pid}' action '{act_id}' must require explicit confirmation"
        );
    }
}

#[test]
fn custom_descriptor_fingerprint_and_auth_headers_work() {
    let cfg = CustomProviderConfig {
        id: "Proofpoint TAP".into(),
        display_name: "Proofpoint TAP".into(),
        short_badge: "PP-TAP".into(),
        category: "email_security".into(),
        poll_url: "https://tap.acme.example/v2/siem/all".into(),
        field_map: CustomProviderFieldMap::default(),
        ..Default::default()
    };
    let desc = descriptor_from_custom_config(&cfg);
    assert_eq!(desc.id, "proofpoint_tap");
    assert_eq!(desc.ui_card_type, "email_security");
    assert!(desc.supports_polling);

    let fp1 = compute_alert_fingerprint(
        &AlertSource::CheckpointHarmonyEmail,
        "Acme-Corp",
        &["lookalike.example", "URGENT:  Wire Transfer"],
    );
    let fp2 = compute_alert_fingerprint(
        &AlertSource::CheckpointHarmonyEmail,
        "acme-corp",
        &["lookalike.example", "urgent: wire transfer"],
    );
    assert_eq!(fp1, fp2);
    assert!(fp1.starts_with("checkpoint_harmony_email:acme-corp:"));

    let auth = parse_email_auth_headers(&[(
        "Authentication-Results".into(),
        "mx.acme.example; spf=fail; dkim=none; dmarc=fail action=quarantine".into(),
    )]);
    assert_eq!(
        (auth.spf.as_str(), auth.dkim.as_str(), auth.dmarc.as_str()),
        ("fail", "none", "fail")
    );
    let fb = parse_email_auth_headers(&[
        ("Received-SPF".into(), "pass (mail.acme.example)".into()),
        (
            "DKIM-Signature".into(),
            "v=1; a=rsa-sha256; d=acme.example".into(),
        ),
    ]);
    assert_eq!(
        (fb.spf.as_str(), fb.dkim.as_str(), fb.dmarc.as_str()),
        ("pass", "unknown", "none")
    );
}

#[test]
fn parses_checkpoint_phishing_event_and_validates_actions() {
    let row = json!({
        "eventId": "ev-901",
        "tenantId": "acme-corp",
        "type": "Phishing",
        "severity": "critical",
        "quarantineStatus": "quarantined",
        "detectingEngine": "Harmony Anti-Phishing ML",
        "eventCreated": "2026-12-06T14:00:00Z",
        "entityPayload": {
            "internetMessageId": "<msg-901@lookalike-acme.example>",
            "fromEmail": "billing@lookalike-acme.example",
            "fromName": "Acme Billing",
            "returnPath": "bounce@bulk-mailer.example",
            "replyTo": "wire@external-pay.example",
            "recipients": ["ap-team@acme.example"],
            "subject": "URGENT: Q4 Wire Instructions",
            "headers": [["Authentication-Results", "mx.acme.example; spf=fail; dkim=none; dmarc=fail"]],
            "attachments": [{"filename": "Wire_Q4.html", "contentType": "text/html", "sizeBytes": 42180, "sha256": "a8f3e4b2c1d09876543210fedcba9876543210abcdef1234567890abcdef1234", "verdict": "malicious"}],
            "links": [{"url": "https://login-verify.example/auth", "domainAgeDays": 2, "verdict": "malicious", "detections": "14/90"}],
            "bodyPreview": "Please process updated wire details today."
        }
    });
    let item = parse_checkpoint_event_to_alert(&row, "ws_default");
    assert_eq!(item.id, "cp_email_ev-901");
    assert_eq!(item.source, AlertSource::CheckpointHarmonyEmail);
    assert_eq!(item.tenant_id, "acme-corp");
    assert!(item
        .fingerprint
        .starts_with("checkpoint_harmony_email:acme-corp:"));
    let ev = item.evidence.unwrap();
    let email = ev.email.unwrap();
    assert_eq!(
        (email.auth.spf.as_str(), email.auth.dmarc.as_str()),
        ("fail", "fail")
    );
    assert_eq!(email.quarantine_status, "quarantined");
    assert_eq!(email.attachments.len(), 1);
    assert_eq!(
        email.links[0].display_url,
        "hxxps://login-verify.example/auth"
    );
    assert_eq!(email.links[0].domain_age_days, Some(2));
    assert!(ev
        .observables
        .iter()
        .any(|o| o.kind == "email" && o.role == "sender"));

    assert_eq!(map_checkpoint_action("quarantine").unwrap(), "quarantine");
    assert_eq!(map_checkpoint_action("restore").unwrap(), "restore");
    assert_eq!(
        map_checkpoint_action("decline_restore_request").unwrap(),
        "declineRestoreRequest"
    );
    assert_eq!(
        map_checkpoint_action("close_malicious_keep_quarantined").unwrap(),
        "resolveKeepQuarantined"
    );
    assert!(map_checkpoint_action("unsupported_op").is_err());
}

#[test]
fn parses_knowbe4_pab_phish_and_simulated_phish_header() {
    let phish = json!({
        "id": "kb-555",
        "tenantId": "contoso-prod",
        "subject": "Reset your SSO password immediately",
        "from": "IT Helpdesk <support@sso-verify-contoso.example>",
        "reportedBy": "jane.doe@contoso.example",
        "category": "UNKNOWN",
        "actionStatus": "RECEIVED",
        "severity": "HIGH",
        "reportedAt": "2026-12-06T15:10:00Z",
        "headers": [
            { "header": "Authentication-Results", "data": "mx.contoso.example; spf=fail; dkim=none; dmarc=fail" },
            { "header": "Return-Path", "data": "<bounce@external-relay.example>" }
        ],
        "links": [{ "url": "https://sso-verify-contoso.example/login" }],
        "phishmlReport": { "confidenceThreat": 0.93, "confidenceSpam": 0.05, "confidenceClean": 0.02 }
    });
    let a = parse_knowbe4_message_to_alert(&phish, "ws_default");
    assert_eq!(a.id, "kb4_kb-555");
    assert_eq!(a.source, AlertSource::KnowBe4Phisher);
    assert_eq!(a.severity, "high");
    let email = a.evidence.unwrap().email.unwrap();
    assert!(email.pab_reported && !email.is_simulated_phish);
    assert_eq!(email.auth.spf, "fail");
    assert_eq!(
        email.links[0].display_url,
        "hxxps://sso-verify-contoso.example/login"
    );

    let sim = json!({
        "id": "kb-556",
        "tenantId": "contoso-prod",
        "subject": "Annual HR Benefits Verification",
        "from": "HR Portal <hr@training-sim.example>",
        "reportedBy": "bob@contoso.example",
        "isSimulatedPhish": true,
        "headers": [
            { "header": "X-PHISH-TEST", "data": "KnowBe4-Campaign-2026" },
            { "header": "Authentication-Results", "data": "spf=pass; dkim=pass; dmarc=pass" }
        ],
        "tags": [{ "name": "knowbe4_simulated" }]
    });
    let b = parse_knowbe4_message_to_alert(&sim, "ws_default");
    assert_eq!(b.severity, "info");
    let sim_email = b.evidence.unwrap().email.unwrap();
    assert!(sim_email.is_simulated_phish && sim_email.pab_reported);

    // Spoofed raw X-PHISH-TEST header without server-verified isSimulatedPhish must NOT be trusted.
    let spoofed = json!({
        "id": "kb-557",
        "tenantId": "contoso-prod",
        "subject": "Invoice",
        "from": "attacker@evil.example",
        "reportedBy": "bob@contoso.example",
        "headers": [{ "header": "X-PHISH-TEST", "data": "forged" }]
    });
    let sp = parse_knowbe4_message_to_alert(&spoofed, "ws_default");
    assert!(!sp.evidence.unwrap().email.unwrap().is_simulated_phish);
    assert_eq!(map_knowbe4_category("true_positive"), "THREAT");
    assert_eq!(map_knowbe4_status("closed"), "RESOLVED");
}

#[test]
fn generic_ingest_imports_eml_checkpoint_knowbe4_ocsf_cef_syslog_and_custom_json() {
    let eml = concat!(
        "From: Acme Billing <billing@lookalike.example>\r\n",
        "To: ap-team@acme.example\r\n",
        "Subject: Urgent Wire Update\r\n",
        "Message-ID: <eml-42@lookalike.example>\r\n",
        "Authentication-Results: mx.acme.example; spf=fail; dkim=none; dmarc=fail\r\n",
        "Content-Type: multipart/mixed; boundary=\"B1\"\r\n\r\n",
        "--B1\r\nContent-Type: text/html\r\n\r\n",
        "<html><script>alert(1)</script><body>Click <a href=\"https://evil-login.example/pay\">here</a></body></html>\r\n",
        "--B1\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"Invoice.pdf\"\r\n\r\n%PDF-1.4\r\n--B1--\r\n"
    );
    let eml_items = import_alert_payload(eml, None, None, Some("acme-corp"), &[]).unwrap();
    assert_eq!(eml_items.len(), 1);
    assert_eq!(eml_items[0].tenant_id, "acme-corp");
    let email = eml_items[0]
        .evidence
        .as_ref()
        .unwrap()
        .email
        .as_ref()
        .unwrap();
    assert_eq!(email.attachments[0].filename, "Invoice.pdf");
    assert_eq!(email.links[0].display_url, "hxxps://evil-login.example/pay");
    assert!(!email.body_preview.contains("<script>"));

    let cp_json = r#"{"eventId":"cp1","type":"Phishing","severity":"high","entityPayload":{"fromEmail":"bad@phish.example","subject":"Reset","recipients":["u@acme.example"]}}"#;
    let cp = import_alert_payload(cp_json, None, None, None, &[]).unwrap();
    assert_eq!(cp[0].source, AlertSource::CheckpointHarmonyEmail);

    let kb_json = r#"{"id":"kb1","from":"sim@train.example","reportedBy":"u@acme.example","actionStatus":"RECEIVED","isSimulatedPhish":true,"subject":"Test","headers":[{"header":"X-PHISH-TEST","data":"1"}]}"#;
    let kb = import_alert_payload(kb_json, None, None, None, &[]).unwrap();
    assert_eq!(kb[0].source, AlertSource::KnowBe4Phisher);
    assert!(
        kb[0]
            .evidence
            .as_ref()
            .unwrap()
            .email
            .as_ref()
            .unwrap()
            .is_simulated_phish
    );

    let ocsf = r#"{"class_uid":2004,"severity_id":4,"metadata":{"product":{"name":"GuardDuty"},"tenant_uid":"acme-cloud"},"finding_info":{"uid":"f-99","title":"Unauthorized IAM Access","desc":"Spike"},"observables":[{"type":"IP","value":"203.0.113.55"}]}"#;
    let o = import_alert_payload(ocsf, None, None, None, &[]).unwrap();
    assert_eq!(o[0].severity, "high");
    assert_eq!(o[0].tenant_id, "acme-cloud");
    assert!(o[0].entities.contains(&"203.0.113.55".to_string()));

    let cef = "Dec 06 12:00:00 fw01 CEF:0|AcmeSec|Firewall|1.0|100|C2 Beacon Detected|8|src=10.1.2.3 dst=198.51.100.9 dpt=443 msg=Outbound beacon detected";
    let c = import_alert_payload(cef, None, None, None, &[]).unwrap();
    assert_eq!(c[0].severity, "high");
    assert_eq!(
        c[0].evidence
            .as_ref()
            .unwrap()
            .network
            .as_ref()
            .unwrap()
            .dest_port,
        Some(443)
    );

    let syslog = "<131>Dec 06 12:05:00 gw01 ids: Suspicious outbound connection to 198.51.100.44";
    let sys = import_alert_payload(syslog, Some("syslog"), None, None, &[]).unwrap();
    assert_eq!(sys[0].severity, "high");
    assert!(sys[0].entities.contains(&"198.51.100.44".to_string()));

    let custom_cfg = CustomProviderConfig {
        id: "proofpoint_tap".into(),
        display_name: "Proofpoint TAP".into(),
        category: "email_security".into(),
        items_path: "messagesBlocked".into(),
        field_map: CustomProviderFieldMap {
            external_id: "GUID".into(),
            title: "subject".into(),
            severity: "severity".into(),
            tenant_id: "cluster".into(),
            sender: "sender".into(),
            recipients: "recipient".into(),
            subject: "subject".into(),
            summary: "threatsInfoMap.0.threat".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let pp = r#"{"messagesBlocked":[{"GUID":"g-77","subject":"Wire Request","severity":"critical","cluster":"acme-fin","sender":"bad@tap.example","recipient":["cfo@acme.example"],"threatsInfoMap":[{"threat":"https://mal.example/dl"}]}]}"#;
    assert_eq!(
        extract_dot_path(
            &serde_json::from_str(pp).unwrap(),
            "messagesBlocked.0.threatsInfoMap.0.threat"
        )
        .and_then(|v| v.as_str()),
        Some("https://mal.example/dl")
    );
    let mapped = import_alert_payload(
        pp,
        Some("json"),
        Some("proofpoint_tap"),
        None,
        &[custom_cfg],
    )
    .unwrap();
    assert_eq!(mapped[0].source, AlertSource::ProofpointTap);
    assert_eq!(mapped[0].tenant_id, "acme-fin");
    assert_eq!(mapped[0].summary, "https://mal.example/dl");
}
