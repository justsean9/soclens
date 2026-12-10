use chrono::Utc;
use soclens_core::ioc::{extract_iocs, IocKind};
use soclens_core::settings_specs::{
    is_secret_setting_key, setting_category_for_key, SETTING_CATEGORIES, SETTING_SPECS,
};
use soclens_core::{
    AIPolicyConfig, AiTriageAssessment, AlertQueueItem, AlertSource, CloseoutActionResult,
    CustomProviderConfig, EmailAttachment, EmailAuthResults, EmailEvidence, EmailLink,
    EvidenceFact, NormalizedAlertEvidence, NormalizedObservable, ProviderDescriptor,
    TriageReasoningStep,
};
use std::collections::HashSet;

#[test]
fn alert_source_round_trip_builtin_aliases_and_custom() {
    let cases = [
        (AlertSource::SplunkEs, "splunk_es", "Splunk ES", "siem"),
        (
            AlertSource::SentinelOne,
            "sentinel_one",
            "SentinelOne",
            "edr",
        ),
        (
            AlertSource::RecordedFuture,
            "recorded_future",
            "Recorded Future",
            "threat_intel",
        ),
        (
            AlertSource::CheckpointHarmonyEmail,
            "checkpoint_harmony_email",
            "Check Point Email",
            "email_security",
        ),
        (
            AlertSource::KnowBe4Phisher,
            "knowbe4_phisher",
            "KnowBe4 PhishER",
            "email_security",
        ),
        (AlertSource::Demo, "demo", "Demo", "demo"),
        (AlertSource::ServiceNow, "servicenow", "ServiceNow", "itsm"),
        (
            AlertSource::XMatters,
            "xmatters",
            "xMatters",
            "incident_response",
        ),
        (AlertSource::Slack, "slack", "Slack", "collaboration"),
        (AlertSource::Wazuh, "wazuh", "Wazuh", "siem"),
        (
            AlertSource::ElasticSecurity,
            "elastic_security",
            "Elastic Security",
            "siem",
        ),
        (
            AlertSource::OpenSearchSiem,
            "opensearch_siem",
            "OpenSearch Security Analytics",
            "siem",
        ),
        (AlertSource::Misp, "misp", "MISP", "threat_intel"),
        (AlertSource::OpenCti, "opencti", "OpenCTI", "threat_intel"),
        (
            AlertSource::DfirIris,
            "dfir_iris",
            "DFIR-IRIS",
            "incident_response",
        ),
        (AlertSource::JiraCloud, "jira_cloud", "Jira Cloud", "itsm"),
        (AlertSource::Okta, "okta", "Okta", "identity"),
        (
            AlertSource::Cloudflare,
            "cloudflare",
            "Cloudflare",
            "network_edge",
        ),
        (
            AlertSource::GitHubSecurity,
            "github_security",
            "GitHub Security",
            "appsec",
        ),
        (AlertSource::Grafana, "grafana", "Grafana", "observability"),
        (
            AlertSource::CrowdStrike,
            "crowdstrike",
            "CrowdStrike Falcon",
            "edr",
        ),
        (
            AlertSource::MicrosoftDefenderXdr,
            "ms_defender_xdr",
            "Microsoft Defender XDR",
            "edr",
        ),
        (
            AlertSource::MicrosoftSentinel,
            "ms_sentinel",
            "Microsoft Sentinel",
            "siem",
        ),
        (AlertSource::CortexXdr, "cortex_xdr", "Cortex XDR", "edr"),
        (AlertSource::Wiz, "wiz", "Wiz", "cloud"),
        (
            AlertSource::TenableVm,
            "tenable_vm",
            "Tenable VM",
            "vuln_mgmt",
        ),
        (
            AlertSource::ProofpointTap,
            "proofpoint_tap",
            "Proofpoint TAP",
            "email_security",
        ),
        (
            AlertSource::Custom("acme_email_gw".into()),
            "acme_email_gw",
            "Acme Email Gw",
            "custom",
        ),
    ];

    for (variant, expected_str, expected_label, expected_cat) in cases {
        assert_eq!(variant.as_str(), expected_str);
        assert_eq!(variant.default_display_label(), expected_label);
        assert_eq!(variant.default_category(), expected_cat);

        let serialized = serde_json::to_string(&variant).expect("serialize AlertSource");
        assert_eq!(serialized, format!("\"{expected_str}\""));

        let decoded: AlertSource = serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(decoded, variant);
    }

    // Aliases and lossy normalization never silently collapse to Demo
    assert_eq!(
        AlertSource::from_str_lossy("avanan"),
        AlertSource::CheckpointHarmonyEmail
    );
    assert_eq!(
        AlertSource::from_str_lossy("kb4"),
        AlertSource::KnowBe4Phisher
    );
    assert_eq!(
        AlertSource::from_str_lossy("Proofpoint-TAP"),
        AlertSource::ProofpointTap
    );
    assert_eq!(AlertSource::from_str_lossy("snow"), AlertSource::ServiceNow);
    assert_eq!(AlertSource::from_str_lossy("xm"), AlertSource::XMatters);
    assert_eq!(AlertSource::from_str_lossy("iris"), AlertSource::DfirIris);
    assert_eq!(
        AlertSource::from_str_lossy("mde"),
        AlertSource::MicrosoftDefenderXdr
    );
    assert_eq!(
        AlertSource::from_str_lossy("ghas"),
        AlertSource::GitHubSecurity
    );
    for alias in [
        "grafana",
        "grafana_alerting",
        "grafana_alerts",
        "grafana_loki",
        "grafana_prometheus",
        "grafana_mimir",
        "Grafana-Alerting",
    ] {
        assert_eq!(AlertSource::from_str_lossy(alias), AlertSource::Grafana);
    }
    assert_eq!(
        AlertSource::from_str_lossy("Acme-Email-GW"),
        AlertSource::Custom("acme_email_gw".into())
    );
    assert_eq!(
        AlertSource::from_str_lossy("   "),
        AlertSource::Custom("custom".into())
    );
    assert_eq!(
        AlertSource::from_str_lossy("crowdstrike_falcon"),
        AlertSource::CrowdStrike
    );
    assert_ne!(
        AlertSource::from_str_lossy("crowdstrike_falcon"),
        AlertSource::Demo
    );
}

#[test]
fn alert_queue_item_and_policy_backward_compatible_serde() {
    let legacy_alert = serde_json::json!({
        "id": "alert_legacy_1",
        "workspace_id": "ws_default",
        "source": "splunk_es",
        "external_id": "ES-1001",
        "title": "Legacy Notable",
        "severity": "high",
        "status": "new",
        "disposition": "undetermined",
        "assignee": "",
        "tenant_id": "acme-corp",
        "entities": ["198.51.100.10"],
        "summary": "Legacy alert payload",
        "raw_json": {"host": "wks-01.acme.com"},
        "occurred_at": Utc::now().to_rfc3339(),
        "updated_at": Utc::now().to_rfc3339(),
        "unread": true
    });
    let mut item: AlertQueueItem =
        serde_json::from_value(legacy_alert).expect("deserialize legacy AlertQueueItem");
    assert_eq!(item.source, AlertSource::SplunkEs);
    assert!(item.source_label.is_empty());
    assert!(item.ai_triage.is_none());
    assert!(item.evidence.is_none());
    assert!(item.closed_at.is_none());
    assert!(item.closed_by.is_none());

    item.ensure_defaults();
    assert_eq!(item.source_label, "Splunk ES");
    assert_eq!(item.source_category, "siem");

    let legacy_policy = serde_json::json!({
        "kill_switch_engaged": false,
        "max_tool_steps": 6,
        "learning_mode": "manual",
        "env_tenant_fields": ["tenant"],
        "auto_splunk_learning_enabled": true,
        "auto_s1_learning_enabled": false,
        "auto_rf_learning_enabled": false
    });
    let policy: AIPolicyConfig =
        serde_json::from_value(legacy_policy).expect("deserialize legacy AIPolicyConfig");
    assert!(!policy.auto_checkpoint_email_learning_enabled);
    assert!(!policy.auto_knowbe4_learning_enabled);
    assert!(!policy.auto_servicenow_learning_enabled);
    assert!(!policy.auto_xmatters_learning_enabled);
    assert!(!policy.auto_slack_learning_enabled);
    assert!(policy.grafana_enabled);
    assert!(!policy.auto_grafana_learning_enabled);
}

#[test]
fn contract_schemas_round_trip_cleanly() {
    let triage = AiTriageAssessment {
        status: "ready".into(),
        verdict: "true_positive".into(),
        confidence: 94,
        executive_summary: "Spoofed billing email with credential harvesting link.".into(),
        reasoning_steps: vec![TriageReasoningStep {
            label: "SPF/DKIM/DMARC Check".into(),
            outcome: "fail".into(),
            detail: "SPF fail, DMARC fail (p=reject)".into(),
        }],
        recommended_disposition: "true_positive".into(),
        recommended_status: "closed".into(),
        recommended_action_id: Some("close_malicious_keep_quarantined".into()),
        recommended_actions: vec!["close_malicious_keep_quarantined".into()],
        draft_closeout_note: "Confirmed phishing email from spoofed billing domain.".into(),
        matched_memory_ids: vec!["learn_1".into()],
        similar_alert_ids: vec!["alert_prev_1".into()],
        triaged_at: Some(Utc::now()),
    };

    let evidence = NormalizedAlertEvidence {
        ui_card_type: "email_security".into(),
        email: Some(EmailEvidence {
            message_id: "<msg-1@acme.example>".into(),
            sender_email: "billing@lookalike-acme.example".into(),
            sender_display_name: "Acme Billing".into(),
            sender_domain: "lookalike-acme.example".into(),
            return_path: "bounce@bulk-sender.example".into(),
            reply_to: "paydesk@external-mail.example".into(),
            recipients: vec!["ap-team@acme.example".into()],
            cc: vec![],
            subject: "URGENT: Q4 Wire Instructions".into(),
            auth: EmailAuthResults {
                spf: "fail".into(),
                dkim: "none".into(),
                dmarc: "fail".into(),
            },
            threat_type: "Phishing".into(),
            detecting_engine: "Harmony Anti-Phishing ML".into(),
            quarantine_status: "quarantined".into(),
            pab_reported: false,
            is_simulated_phish: false,
            attachments: vec![EmailAttachment {
                filename: "Wire_Q4.html".into(),
                content_type: "text/html".into(),
                size_bytes: Some(42_180),
                sha256: "a".repeat(64),
                verdict: "malicious".into(),
            }],
            links: vec![EmailLink {
                display_url: "hxxps://login-verify.example/auth".into(),
                final_domain: "login-verify.example".into(),
                domain_age_days: Some(2),
                verdict: "malicious".into(),
                detections: "14/90".into(),
            }],
            headers: vec![("Return-Path".into(), "bounce@bulk-sender.example".into())],
            body_preview: "Please review attached wire instructions.".into(),
        }),
        endpoint: None,
        network: None,
        facts: vec![EvidenceFact {
            label: "Tenant".into(),
            value: "acme-corp".into(),
            group: "overview".into(),
        }],
        observables: vec![NormalizedObservable {
            kind: "email".into(),
            value: "billing@lookalike-acme.example".into(),
            role: "sender".into(),
            reputation: "malicious".into(),
            detail: "Domain age 2d".into(),
        }],
    };

    let alert = AlertQueueItem {
        id: "cp_1".into(),
        source: AlertSource::CheckpointHarmonyEmail,
        external_id: "CP-EVT-42".into(),
        title: "URGENT: Q4 Wire Instructions".into(),
        tenant_id: "acme-corp".into(),
        source_label: "Check Point Email".into(),
        source_category: "email_security".into(),
        ai_triage: Some(triage.clone()),
        evidence: Some(evidence.clone()),
        fingerprint: "checkpoint_harmony_email:acme-corp:wire_q4".into(),
        ..AlertQueueItem::default()
    };

    let result = CloseoutActionResult {
        alert: alert.clone(),
        upstream_synced: true,
        upstream_message: "Quarantine confirmed".into(),
        learning_created: false,
    };
    let encoded = serde_json::to_string(&result).expect("serialize CloseoutActionResult");
    let decoded: CloseoutActionResult = serde_json::from_str(&encoded).expect("deserialize");
    assert_eq!(decoded.alert.ai_triage, Some(triage));
    assert_eq!(decoded.alert.evidence, Some(evidence));
    assert!(decoded.upstream_synced);

    let provider_json = serde_json::json!({
        "id": "checkpoint_harmony_email",
        "display_name": "Check Point Harmony Email",
        "short_badge": "CP-EMAIL",
        "category": "email_security",
        "ui_card_type": "email_security",
        "accent_color": "rose",
        "builtin": true,
        "configured": false,
        "supports_polling": true,
        "supports_writeback": true,
        "statuses": [{ "value": "closed", "label": "Closed / Resolved" }],
        "dispositions": [{ "value": "true_positive", "label": "True Positive", "tone": "danger" }],
        "actions": [{
            "id": "restore",
            "label": "Restore to Mailbox",
            "kind": "closeout",
            "risk_level": "destructive",
            "default_status": "closed",
            "default_disposition": "false_positive",
            "requires_note": true,
            "requires_confirmation": true,
            "confirmation_hint": "Releases email into recipient mailbox."
        }]
    });
    let desc: ProviderDescriptor =
        serde_json::from_value(provider_json).expect("ProviderDescriptor");
    assert_eq!(desc.id, "checkpoint_harmony_email");
    assert!(desc.actions[0].requires_confirmation);

    let custom_cfg_json = serde_json::json!({
        "id": "proofpoint_tap",
        "display_name": "Proofpoint TAP",
        "short_badge": "PP-TAP",
        "category": "email_security",
        "ui_card_type": "email_security",
        "accent_color": "amber",
        "poll_url": "",
        "auth_header": "Authorization",
        "auth_secret_key": "",
        "items_path": "messagesBlocked",
        "field_map": {
            "external_id": "GUID",
            "title": "subject",
            "severity": "severity",
            "tenant_id": "cluster",
            "sender": "sender",
            "recipients": "recipient",
            "subject": "subject",
            "summary": "threatsInfoMap.0.threat"
        },
        "default_disposition": "undetermined"
    });
    let custom_cfg: CustomProviderConfig =
        serde_json::from_value(custom_cfg_json).expect("CustomProviderConfig");
    assert_eq!(custom_cfg.field_map.external_id, "GUID");
}

#[test]
fn settings_specs_include_checkpoint_email_and_knowbe4_without_duplicates() {
    let category_ids: HashSet<&str> = SETTING_CATEGORIES.iter().map(|(id, _)| *id).collect();
    for cat in [
        "checkpoint_email",
        "knowbe4",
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
        "grafana",
        "crowdstrike",
        "ms_defender_xdr",
        "ms_sentinel",
        "cortex_xdr",
        "wiz",
        "tenable_vm",
        "proofpoint_tap",
    ] {
        assert!(category_ids.contains(cat), "Missing category: {cat}");
    }

    let mut seen_keys = HashSet::new();
    for spec in SETTING_SPECS {
        assert!(
            seen_keys.insert(spec.key),
            "Duplicate SETTING_SPEC key detected"
        );
        assert!(
            category_ids.contains(spec.category),
            "Unknown SETTING_SPEC category detected"
        );
    }

    for key in [
        "checkpoint_email_api_url",
        "checkpoint_email_client_id",
        "checkpoint_email_client_secret",
        "checkpoint_email_region",
        "checkpoint_email_enabled",
        "auto_checkpoint_email_learning_enabled",
        "knowbe4_phisher_api_url",
        "knowbe4_phisher_api_token",
        "knowbe4_kmsat_api_url",
        "knowbe4_kmsat_api_token",
        "knowbe4_enabled",
        "auto_knowbe4_learning_enabled",
        "abusech_auth_key",
        "servicenow_instance_url",
        "servicenow_auth_mode",
        "servicenow_table",
        "servicenow_verify_ssl",
        "auto_servicenow_learning_enabled",
        "xmatters_base_url",
        "xmatters_flow_trigger_url",
        "xmatters_verify_ssl",
        "auto_xmatters_learning_enabled",
        "slack_bot_token",
        "slack_webhook_url",
        "slack_war_room_prefix",
        "slack_verify_ssl",
        "auto_slack_learning_enabled",
        "wazuh_manager_url",
        "wazuh_indexer_url",
        "elastic_es_url",
        "elastic_kibana_url",
        "opensearch_url",
        "misp_base_url",
        "opencti_base_url",
        "dfir_iris_base_url",
        "jira_base_url",
        "okta_domain_url",
        "cloudflare_api_token",
        "github_token",
        "grafana_base_url",
        "grafana_auth_mode",
        "grafana_api_token",
        "grafana_username",
        "grafana_password",
        "grafana_org_id",
        "grafana_default_loki_uid",
        "grafana_default_prom_uid",
        "grafana_loki_direct_url",
        "grafana_instances_json",
        "grafana_verify_ssl",
        "grafana_enabled",
        "auto_grafana_learning_enabled",
        "crowdstrike_client_secret",
        "ms_defender_mde_scope",
        "ms_sentinel_workspace_id",
        "cortex_xdr_auth_mode",
        "wiz_auth_url",
        "tenable_access_key",
        "proofpoint_tap_secret",
    ] {
        assert!(seen_keys.contains(key), "Missing SETTING_SPEC key: {key}");
    }

    assert!(is_secret_setting_key("checkpoint_email_client_secret"));
    assert!(is_secret_setting_key("knowbe4_phisher_api_token"));
    assert!(is_secret_setting_key("knowbe4_kmsat_api_token"));
    assert!(is_secret_setting_key("abusech_auth_key"));
    assert!(is_secret_setting_key("xmatters_flow_trigger_url"));
    assert!(is_secret_setting_key("slack_webhook_url"));
    assert!(!is_secret_setting_key("checkpoint_email_client_id"));
    assert!(!is_secret_setting_key("knowbe4_enabled"));
    assert!(!is_secret_setting_key("servicenow_auth_mode"));
    assert!(!is_secret_setting_key("cortex_xdr_api_key_id"));
    assert_eq!(setting_category_for_key("abusech_auth_key"), "osint");
    assert_eq!(
        setting_category_for_key("servicenow_instance_url"),
        "servicenow"
    );
    assert_eq!(
        setting_category_for_key("checkpoint_email_api_url"),
        "checkpoint_email"
    );
    assert_eq!(
        setting_category_for_key("knowbe4_phisher_api_url"),
        "knowbe4"
    );
}

#[test]
fn ioc_email_extraction_ignores_url_userinfo_and_avoids_domain_duplication() {
    let text = "Sender phish@mail-verify.example linked to https://alice@portal.example/login";
    let iocs = extract_iocs(text);
    assert!(iocs
        .iter()
        .any(|i| i.kind == IocKind::Email && i.value == "phish@mail-verify.example"));
    assert!(!iocs
        .iter()
        .any(|i| i.kind == IocKind::Email && i.value == "alice@portal.example"));
    assert!(!iocs
        .iter()
        .any(|i| i.kind == IocKind::Domain && i.value == "mail-verify.example"));
}
