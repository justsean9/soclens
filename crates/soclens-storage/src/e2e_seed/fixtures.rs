//! Pure deterministic synthetic SOCLens demo fixtures for E2E screenshot and walkthrough runs.
//!
//! All timestamps are derived from [`E2E_SEED_EPOCH`] with fixed offsets so repeated runs produce
//! byte-identical records. All domains/IPs strictly follow RFC 2606 and RFC 5737.

use chrono::{DateTime, Duration, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use soclens_core::alert_schema::{
    AiTriageAssessment, AlertNote, EmailAttachment, EmailAuthResults, EmailEvidence, EmailLink,
    EndpointEvidence, EvidenceFact, NetworkEvidence, NormalizedAlertEvidence, NormalizedObservable,
    TriageReasoningStep,
};
use soclens_core::{
    AIPolicyConfig, AlertQueueItem, AlertSource, AlertTriageThread, Channel, ChannelKind,
    ChatGroup, ChatMessage, ChatToolConfig, ConnectorSettings, DiscoveredTenant, ForensicAuditLog,
    LearningProposalCard, ProposedLearningItem, ShareScope, SigmaEmbedCard, SocLearningEntry,
    ToolTrace, UiBranding,
};

pub const E2E_WORKSPACE_ID: &str = "ws_default";
pub const E2E_ADMIN_ANALYST: &str = "carol.admin";
pub const E2E_LEAD_ANALYST: &str = "bob.lead";
pub const E2E_STANDARD_ANALYST: &str = "alice.analyst";
pub const E2E_SEED_EPOCH_RFC3339: &str = "2026-01-15T14:30:00Z";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct E2eRbacRoleSpec {
    pub pg_user: String,
    pub analyst_id: String,
    pub pg_role: String,
    pub is_admin: bool,
}

#[derive(Debug, Clone)]
pub struct E2eAdminSettingSeed {
    pub key: &'static str,
    pub category: &'static str,
    pub value_text: &'static str,
    pub locked_for_analysts: bool,
    pub updated_by: &'static str,
}

pub fn seed_epoch() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 15, 14, 30, 0)
        .single()
        .expect("valid fixed E2E seed epoch")
}

fn at_minus_mins(mins: i64) -> DateTime<Utc> {
    seed_epoch() - Duration::minutes(mins)
}

pub fn rbac_role_specs() -> Vec<E2eRbacRoleSpec> {
    vec![
        E2eRbacRoleSpec {
            pg_user: "carol_admin".into(),
            analyst_id: E2E_ADMIN_ANALYST.into(),
            pg_role: "soclens_admin".into(),
            is_admin: true,
        },
        E2eRbacRoleSpec {
            pg_user: "bob_lead".into(),
            analyst_id: E2E_LEAD_ANALYST.into(),
            pg_role: "soclens_admin".into(),
            is_admin: true,
        },
        E2eRbacRoleSpec {
            pg_user: "alice_analyst".into(),
            analyst_id: E2E_STANDARD_ANALYST.into(),
            pg_role: "soclens_analyst".into(),
            is_admin: false,
        },
    ]
}

pub fn seed_chat_groups() -> Vec<ChatGroup> {
    let base = at_minus_mins(720);
    vec![
        ChatGroup {
            id: "grp_active_incidents".into(),
            workspace_id: E2E_WORKSPACE_ID.into(),
            name: "Active Incidents".into(),
            color: "#ef4444".into(),
            owner: E2E_ADMIN_ANALYST.into(),
            is_shared: true,
            sort_order: 1,
            is_collapsed: false,
            created_at: base,
            updated_at: base,
        },
        ChatGroup {
            id: "grp_threat_hunting".into(),
            workspace_id: E2E_WORKSPACE_ID.into(),
            name: "Threat Hunting".into(),
            color: "#3b82f6".into(),
            owner: E2E_LEAD_ANALYST.into(),
            is_shared: true,
            sort_order: 2,
            is_collapsed: false,
            created_at: base,
            updated_at: base,
        },
        ChatGroup {
            id: "grp_detection_eng".into(),
            workspace_id: E2E_WORKSPACE_ID.into(),
            name: "Detection Engineering".into(),
            color: "#10b981".into(),
            owner: E2E_ADMIN_ANALYST.into(),
            is_shared: true,
            sort_order: 3,
            is_collapsed: false,
            created_at: base,
            updated_at: base,
        },
    ]
}

pub fn seed_channels() -> Vec<Channel> {
    vec![
        Channel {
            id: "ch_ir_bridge".into(),
            workspace_id: E2E_WORKSPACE_ID.into(),
            slug: "ir-bridge-contoso".into(),
            name: "IR Bridge: Contoso Staging".into(),
            kind: ChannelKind::IncidentChannel,
            is_shared: true,
            share_scope: ShareScope::Team,
            shared_with: Vec::new(),
            group_id: Some("grp_active_incidents".into()),
            sort_order: 1,
            is_pinned: true,
            auto_named: false,
            title_locked: true,
            tool_config: ChatToolConfig::default(),
            owner: E2E_ADMIN_ANALYST.into(),
            topic: "Coordinated triage for encoded PowerShell & LSASS access alerts".into(),
            persona_id: Some("balanced_investigator".into()),
            unread_count: 2,
            created_at: at_minus_mins(180),
            updated_at: at_minus_mins(8),
        },
        Channel {
            id: "ch_powershell_hunt".into(),
            workspace_id: E2E_WORKSPACE_ID.into(),
            slug: "powershell-lolbins-hunt".into(),
            name: "PowerShell & LOLBins Hunt".into(),
            kind: ChannelKind::HuntChannel,
            is_shared: true,
            share_scope: ShareScope::Team,
            shared_with: Vec::new(),
            group_id: Some("grp_threat_hunting".into()),
            sort_order: 2,
            is_pinned: false,
            auto_named: false,
            title_locked: true,
            tool_config: ChatToolConfig::default(),
            owner: E2E_LEAD_ANALYST.into(),
            topic: "Hypothesis hunt for Office child processes and rundll32 MiniDump".into(),
            persona_id: Some("deep_threat_hunter".into()),
            unread_count: 0,
            created_at: at_minus_mins(360),
            updated_at: at_minus_mins(25),
        },
        Channel {
            id: "ch_phishing_triage".into(),
            workspace_id: E2E_WORKSPACE_ID.into(),
            slug: "email-phishing-triage".into(),
            name: "Email & Phishing Triage".into(),
            kind: ChannelKind::HuntChannel,
            is_shared: true,
            share_scope: ShareScope::Users,
            shared_with: vec![E2E_STANDARD_ANALYST.into(), E2E_LEAD_ANALYST.into()],
            group_id: Some("grp_threat_hunting".into()),
            sort_order: 3,
            is_pinned: false,
            auto_named: false,
            title_locked: false,
            tool_config: ChatToolConfig::default(),
            owner: E2E_ADMIN_ANALYST.into(),
            topic: "Check Point Harmony Email and KnowBe4 PhishER correlation".into(),
            persona_id: Some("tier1_rapid_triage".into()),
            unread_count: 1,
            created_at: at_minus_mins(420),
            updated_at: at_minus_mins(40),
        },
        Channel {
            id: "ch_sigma_tuning".into(),
            workspace_id: E2E_WORKSPACE_ID.into(),
            slug: "sigma-spl-tuning".into(),
            name: "Sigma & SPL Rule Tuning".into(),
            kind: ChannelKind::HuntChannel,
            is_shared: false,
            share_scope: ShareScope::Private,
            shared_with: Vec::new(),
            group_id: Some("grp_detection_eng".into()),
            sort_order: 4,
            is_pinned: false,
            auto_named: false,
            title_locked: true,
            tool_config: ChatToolConfig::default(),
            owner: E2E_ADMIN_ANALYST.into(),
            topic: "Private admin workspace for Sigma-to-SPL and S1QL validation".into(),
            persona_id: Some("spl_detection_engineer".into()),
            unread_count: 0,
            created_at: at_minus_mins(600),
            updated_at: at_minus_mins(90),
        },
    ]
}

pub fn seed_queue_items() -> Vec<AlertQueueItem> {
    vec![
        AlertQueueItem {
            id: "alert_e2e_001".into(),
            workspace_id: E2E_WORKSPACE_ID.into(),
            source: AlertSource::SentinelOne,
            external_id: "S1-THREAT-9014".into(),
            title: "Suspicious LSASS Memory Access via Comsvcs MiniDump".into(),
            severity: "critical".into(),
            status: "in_progress".into(),
            disposition: "undetermined".into(),
            assignee: E2E_LEAD_ANALYST.into(),
            tenant_id: "fabrikam-eu".into(),
            entities: vec![
                "dc-eu-01.fabrikam.com".into(),
                "198.51.100.14".into(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
            ],
            summary: "rundll32.exe invoked comsvcs.dll MiniDump against lsass.exe on EU domain controller.".into(),
            raw_json: json!({
                "endpoint": "dc-eu-01.fabrikam.com",
                "user": "EU\\svc_backup",
                "cmdline": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 612 dump.bin full",
                "tenant": "fabrikam-eu"
            }),
            occurred_at: at_minus_mins(12),
            updated_at: at_minus_mins(4),
            unread: true,
            source_label: "SentinelOne".into(),
            source_category: "edr".into(),
            ai_triage: Some(AiTriageAssessment {
                status: "ready".into(),
                verdict: "true_positive".into(),
                confidence: 96,
                executive_summary: "Confirmed credential dumping attempt targeting lsass.exe on dc-eu-01.fabrikam.com; host containment recommended.".into(),
                reasoning_steps: vec![
                    TriageReasoningStep {
                        label: "Process Lineage".into(),
                        outcome: "fail".into(),
                        detail: "rundll32.exe invoked comsvcs.dll MiniDump targeting PID 612 (lsass.exe)".into(),
                    },
                    TriageReasoningStep {
                        label: "Tenant SOC Memory".into(),
                        outcome: "info".into(),
                        detail: "No authorized memory dump maintenance window recorded for fabrikam-eu".into(),
                    },
                ],
                recommended_disposition: "true_positive".into(),
                recommended_status: "resolved".into(),
                recommended_action_id: Some("resolve_tp".into()),
                recommended_actions: vec!["isolate_host".into(), "resolve_tp".into()],
                draft_closeout_note: "Confirmed LSASS MiniDump via comsvcs.dll on dc-eu-01.fabrikam.com. Isolated host and escalated to IR bridge.".into(),
                matched_memory_ids: vec!["kn_e2e_001".into()],
                similar_alert_ids: vec!["alert_e2e_002".into()],
                triaged_at: Some(at_minus_mins(6)),
            }),
            evidence: Some(NormalizedAlertEvidence {
                ui_card_type: "endpoint".into(),
                endpoint: Some(EndpointEvidence {
                    hostname: "dc-eu-01.fabrikam.com".into(),
                    agent_id: "s1-agent-eu-001".into(),
                    os_name: "Windows Server 2022".into(),
                    site_name: "Fabrikam-EU-Core".into(),
                    username: "EU\\svc_backup".into(),
                    process_name: "rundll32.exe".into(),
                    parent_process: "cmd.exe".into(),
                    command_line: "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 612 dump.bin full".into(),
                    file_path: "C:\\Windows\\System32\\rundll32.exe".into(),
                    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                    mitigation_status: "mitigated".into(),
                    classification: "Credential Access".into(),
                    network_status: "connected".into(),
                    is_isolated: false,
                    ..EndpointEvidence::default()
                }),
                facts: vec![
                    EvidenceFact { label: "MITRE ATT&CK".into(), value: "T1003.001 OS Credential Dumping: LSASS Memory".into(), group: "detection".into() },
                    EvidenceFact { label: "Tenant".into(), value: "fabrikam-eu".into(), group: "scope".into() },
                ],
                observables: vec![NormalizedObservable {
                    kind: "ip".into(),
                    value: "198.51.100.14".into(),
                    role: "c2_egress".into(),
                    reputation: "malicious".into(),
                    detail: "Flagged in synthetic CTI feed (TEST-NET-2)".into(),
                }],
                ..NormalizedAlertEvidence::default()
            }),
            notes: vec![AlertNote {
                id: "note_e2e_001".into(),
                text: "Escalated to IR Bridge; verifying service account logon history.".into(),
                title: "Initial Triage".into(),
                author: E2E_LEAD_ANALYST.into(),
                created_at: at_minus_mins(5).to_rfc3339(),
                source: "soclens".into(),
                kind: "analyst".into(),
            }],
            fingerprint: "fp_e2e_lsass_minidump_001".into(),
            status_label: "In Progress".into(),
            disposition_label: "Undetermined".into(),
            ..AlertQueueItem::default()
        },
        AlertQueueItem {
            id: "alert_e2e_002".into(),
            workspace_id: E2E_WORKSPACE_ID.into(),
            source: AlertSource::SplunkEs,
            external_id: "ES-NOTABLE-4821".into(),
            title: "Encoded PowerShell Staging from Office Child Process".into(),
            severity: "high".into(),
            status: "new".into(),
            disposition: "undetermined".into(),
            assignee: E2E_STANDARD_ANALYST.into(),
            tenant_id: "contoso-prod".into(),
            entities: vec![
                "win-wks-042.contoso.com".into(),
                "203.0.113.42".into(),
                "hxxps://cdn.bad.example/payload.ps1".into(),
            ],
            summary: "winword.exe spawned powershell.exe -EncodedCommand targeting external staging endpoint.".into(),
            raw_json: json!({
                "host": "win-wks-042.contoso.com",
                "user": "CORP\\jdoe",
                "parent_process": "winword.exe",
                "process": "powershell.exe",
                "dest_ip": "203.0.113.42",
                "tenant": "contoso-prod"
            }),
            occurred_at: at_minus_mins(28),
            updated_at: at_minus_mins(15),
            unread: true,
            source_label: "Splunk ES".into(),
            source_category: "siem".into(),
            evidence: Some(NormalizedAlertEvidence {
                ui_card_type: "network".into(),
                network: Some(NetworkEvidence {
                    src_ip: "10.10.42.18".into(),
                    src_port: Some(52411),
                    src_host: "win-wks-042.contoso.com".into(),
                    dest_ip: "203.0.113.42".into(),
                    dest_port: Some(443),
                    dest_host: "cdn.bad.example".into(),
                    protocol: "HTTPS".into(),
                    direction: "outbound".into(),
                    rule_name: "ES - Encoded PowerShell Office Spawn".into(),
                    search_name: "Endpoint - Encoded PowerShell - Rule".into(),
                    mitre_techniques: vec!["T1059.001".into(), "T1105".into()],
                    event_count: Some(7),
                    bytes_out: Some(18432),
                }),
                ..NormalizedAlertEvidence::default()
            }),
            fingerprint: "fp_e2e_ps_office_002".into(),
            status_label: "New".into(),
            disposition_label: "Undetermined".into(),
            ..AlertQueueItem::default()
        },
        AlertQueueItem {
            id: "alert_e2e_003".into(),
            workspace_id: E2E_WORKSPACE_ID.into(),
            source: AlertSource::CheckpointHarmonyEmail,
            external_id: "CP-HEC-7710".into(),
            title: "Credential Harvesting Phish Impersonating Payroll Portal".into(),
            severity: "high".into(),
            status: "new".into(),
            disposition: "undetermined".into(),
            assignee: E2E_STANDARD_ANALYST.into(),
            tenant_id: "contoso-prod".into(),
            entities: vec![
                "payroll-verify.bad.example".into(),
                "finance-ops@contoso.com".into(),
                "192.0.2.88".into(),
            ],
            summary: "SPF/DMARC failed external message with credential harvesting link quarantined by Harmony Email.".into(),
            raw_json: json!({
                "sender": "hr-notice@payroll-verify.bad.example",
                "recipient": "finance-ops@contoso.com",
                "tenant": "contoso-prod"
            }),
            occurred_at: at_minus_mins(45),
            updated_at: at_minus_mins(32),
            unread: true,
            source_label: "Check Point Harmony Email".into(),
            source_category: "email".into(),
            evidence: Some(NormalizedAlertEvidence {
                ui_card_type: "email_security".into(),
                email: Some(EmailEvidence {
                    message_id: "<demo-msg-7710@payroll-verify.bad.example>".into(),
                    sender_email: "hr-notice@payroll-verify.bad.example".into(),
                    sender_display_name: "Payroll Portal Notice".into(),
                    sender_domain: "payroll-verify.bad.example".into(),
                    return_path: "bounce@payroll-verify.bad.example".into(),
                    recipients: vec!["finance-ops@contoso.com".into()],
                    subject: "Action Required: Verify Direct Deposit Before Friday".into(),
                    auth: EmailAuthResults {
                        spf: "fail".into(),
                        dkim: "none".into(),
                        dmarc: "fail".into(),
                    },
                    threat_type: "Phishing".into(),
                    detecting_engine: "Harmony Anti-Phishing".into(),
                    quarantine_status: "quarantined".into(),
                    attachments: vec![EmailAttachment {
                        filename: "Payroll_Verification.html".into(),
                        content_type: "text/html".into(),
                        size_bytes: Some(4210),
                        sha256: "1111111111111111111111111111111111111111111111111111111111111111".into(),
                        verdict: "malicious".into(),
                    }],
                    links: vec![EmailLink {
                        display_url: "hxxps://payroll-verify.bad.example/login".into(),
                        final_domain: "payroll-verify.bad.example".into(),
                        domain_age_days: Some(2),
                        verdict: "malicious".into(),
                        detections: "14/90".into(),
                    }],
                    body_preview: "Please verify your payroll direct deposit details immediately.".into(),
                    ..EmailEvidence::default()
                }),
                ..NormalizedAlertEvidence::default()
            }),
            fingerprint: "fp_e2e_phish_payroll_003".into(),
            status_label: "New".into(),
            disposition_label: "Undetermined".into(),
            ..AlertQueueItem::default()
        },
        AlertQueueItem {
            id: "alert_e2e_004".into(),
            workspace_id: E2E_WORKSPACE_ID.into(),
            source: AlertSource::RecordedFuture,
            external_id: "RF-ALERT-3309".into(),
            title: "Brand Typosquat Domain Registered with Active MX Records".into(),
            severity: "medium".into(),
            status: "new".into(),
            disposition: "undetermined".into(),
            assignee: String::new(),
            tenant_id: "acme-corp".into(),
            entities: vec!["acme-billing-portal.example.org".into(), "192.0.2.51".into()],
            summary: "Newly registered lookalike domain targeting acme-corp with active mail exchanger.".into(),
            raw_json: json!({"domain": "acme-billing-portal.example.org", "risk_score": 78, "tenant": "acme-corp"}),
            occurred_at: at_minus_mins(75),
            updated_at: at_minus_mins(75),
            unread: true,
            source_label: "Recorded Future".into(),
            source_category: "cti".into(),
            fingerprint: "fp_e2e_rf_typosquat_004".into(),
            status_label: "New".into(),
            disposition_label: "Undetermined".into(),
            ..AlertQueueItem::default()
        },
        AlertQueueItem {
            id: "alert_e2e_005".into(),
            workspace_id: E2E_WORKSPACE_ID.into(),
            source: AlertSource::KnowBe4Phisher,
            external_id: "KB4-PAB-6102".into(),
            title: "User Reported Simulated Phishing Campaign (Q1 Security Drill)".into(),
            severity: "low".into(),
            status: "closed".into(),
            disposition: "clean".into(),
            assignee: E2E_STANDARD_ANALYST.into(),
            tenant_id: "acme-corp".into(),
            entities: vec!["training-drill.example.com".into(), "alice@acme.com".into()],
            summary: "Verified internal KnowBe4 phishing simulation reported via Phish Alert Button.".into(),
            raw_json: json!({"simulated": true, "campaign": "Q1-Drill", "tenant": "acme-corp"}),
            occurred_at: at_minus_mins(130),
            updated_at: at_minus_mins(110),
            unread: false,
            source_label: "KnowBe4 PhishER".into(),
            source_category: "email".into(),
            closeout_note: "Confirmed authorized Q1 KnowBe4 simulation; closed as clean.".into(),
            closed_at: Some(at_minus_mins(110)),
            closed_by: Some(E2E_STANDARD_ANALYST.into()),
            fingerprint: "fp_e2e_kb4_sim_005".into(),
            status_label: "Closed".into(),
            disposition_label: "Clean".into(),
            ..AlertQueueItem::default()
        },
        AlertQueueItem {
            id: "alert_e2e_006".into(),
            workspace_id: E2E_WORKSPACE_ID.into(),
            source: AlertSource::Grafana,
            external_id: "GRAF-ALERT-551".into(),
            title: "Abnormal 401/403 Auth Failure Spike on External API Gateway".into(),
            severity: "medium".into(),
            status: "in_progress".into(),
            disposition: "undetermined".into(),
            assignee: E2E_ADMIN_ANALYST.into(),
            tenant_id: "contoso-prod".into(),
            entities: vec!["api-gw-01.contoso.com".into(), "203.0.113.199".into()],
            summary: "PromQL rule triggered: 401 rate exceeded 150 req/min from TEST-NET-3 source range.".into(),
            raw_json: json!({"datasource": "prometheus", "rate_per_min": 184, "tenant": "contoso-prod"}),
            occurred_at: at_minus_mins(165),
            updated_at: at_minus_mins(140),
            unread: false,
            source_label: "Grafana Alerting".into(),
            source_category: "observability".into(),
            fingerprint: "fp_e2e_grafana_auth_006".into(),
            status_label: "In Progress".into(),
            disposition_label: "Undetermined".into(),
            ..AlertQueueItem::default()
        },
        AlertQueueItem {
            id: "alert_e2e_007".into(),
            workspace_id: E2E_WORKSPACE_ID.into(),
            source: AlertSource::Okta,
            external_id: "OKTA-EVT-8820".into(),
            title: "Impossible Travel Sign-In with MFA Push Fatigue Pattern".into(),
            severity: "high".into(),
            status: "new".into(),
            disposition: "undetermined".into(),
            assignee: String::new(),
            tenant_id: "fabrikam-eu".into(),
            entities: vec!["mchen@fabrikam.com".into(), "198.51.100.77".into()],
            summary: "Six MFA push denials followed by geo-anomalous login attempt within 11 minutes.".into(),
            raw_json: json!({"actor": "mchen@fabrikam.com", "mfa_denials": 6, "tenant": "fabrikam-eu"}),
            occurred_at: at_minus_mins(210),
            updated_at: at_minus_mins(210),
            unread: true,
            source_label: "Okta".into(),
            source_category: "identity".into(),
            fingerprint: "fp_e2e_okta_mfa_007".into(),
            status_label: "New".into(),
            disposition_label: "Undetermined".into(),
            ..AlertQueueItem::default()
        },
        AlertQueueItem {
            id: "alert_e2e_008".into(),
            workspace_id: E2E_WORKSPACE_ID.into(),
            source: AlertSource::Demo,
            external_id: "DEMO-SCAN-1008".into(),
            title: "Scheduled Vulnerability Scanner Sweep on Staging Subnet".into(),
            severity: "low".into(),
            status: "closed".into(),
            disposition: "benign_positive".into(),
            assignee: E2E_LEAD_ANALYST.into(),
            tenant_id: "contoso-prod".into(),
            entities: vec!["scanner-01.contoso.com".into(), "10.10.99.5".into()],
            summary: "Authorized weekly vulnerability scan window matched approved change ticket.".into(),
            raw_json: json!({"scanner": "scanner-01.contoso.com", "tenant": "contoso-prod"}),
            occurred_at: at_minus_mins(300),
            updated_at: at_minus_mins(260),
            unread: false,
            source_label: "Demo".into(),
            source_category: "demo".into(),
            closeout_note: "Matches approved weekly vulnerability scan window (kn_e2e_002).".into(),
            closed_at: Some(at_minus_mins(260)),
            closed_by: Some(E2E_LEAD_ANALYST.into()),
            fingerprint: "fp_e2e_vuln_scan_008".into(),
            status_label: "Closed".into(),
            disposition_label: "Benign Positive".into(),
            ..AlertQueueItem::default()
        },
    ]
}

pub fn seed_alert_threads() -> Vec<AlertTriageThread> {
    vec![
        AlertTriageThread {
            id: "thread_e2e_001".into(),
            alert_id: "alert_e2e_001".into(),
            title: "LSASS MiniDump Containment & Pivot".into(),
            created_by: E2E_LEAD_ANALYST.into(),
            created_at: at_minus_mins(10),
            auto_named: false,
            title_locked: true,
            tool_config: ChatToolConfig::default(),
        },
        AlertTriageThread {
            id: "thread_e2e_002".into(),
            alert_id: "alert_e2e_002".into(),
            title: "Encoded PowerShell Payload Decode".into(),
            created_by: E2E_STANDARD_ANALYST.into(),
            created_at: at_minus_mins(22),
            auto_named: false,
            title_locked: false,
            tool_config: ChatToolConfig::default(),
        },
    ]
}

pub fn seed_chat_messages() -> Vec<ChatMessage> {
    vec![
        ChatMessage {
            id: "msg_e2e_001".into(),
            scope_type: "channel".into(),
            scope_id: "ch_ir_bridge".into(),
            sub_id: "main".into(),
            role: "user".into(),
            author: E2E_ADMIN_ANALYST.into(),
            content: "Correlate dc-eu-01.fabrikam.com and 198.51.100.14 across active alerts and propose a Sigma hunt rule.".into(),
            thinking_steps: Vec::new(),
            tool_calls: Vec::new(),
            matched_findings: Vec::new(),
            sigma_card: None,
            learning_proposal: None,
            created_at: at_minus_mins(10),
        },
        ChatMessage {
            id: "msg_e2e_002".into(),
            scope_type: "channel".into(),
            scope_id: "ch_ir_bridge".into(),
            sub_id: "main".into(),
            role: "assistant".into(),
            author: "Default SOC Investigator".into(),
            content: "### Investigation Summary
- **Primary Alert:** `S1-THREAT-9014` on `dc-eu-01.fabrikam.com` (`fabrikam-eu`) shows `rundll32.exe` invoking `comsvcs.dll, MiniDump` against `lsass.exe`.
- **Network Pivot:** Egress to `198.51.100.14` (TEST-NET-2) is flagged malicious with zero prior benign sightings.
- **Recommendation:** Isolate `dc-eu-01.fabrikam.com`, rotate `EU\\svc_backup` credentials, and deploy the compiled Sigma detection below.".into(),
            thinking_steps: vec![
                "Checked local queue for dc-eu-01.fabrikam.com and 198.51.100.14".into(),
                "Verified tenant-isolated SOC knowledge for fabrikam-eu".into(),
                "Compiled Sigma rule to Splunk SPL, CIM tstats, and S1QL".into(),
            ],
            tool_calls: vec![
                ToolTrace {
                    tool_name: "search_local_queue".into(),
                    summary: "Matched 1 critical alert (alert_e2e_001) for dc-eu-01.fabrikam.com".into(),
                    status: "ok".into(),
                    duration_ms: 14,
                },
                ToolTrace {
                    tool_name: "compile_sigma_rule".into(),
                    summary: "Compiled Comsvcs MiniDump LSASS Access rule across 3 targets".into(),
                    status: "ok".into(),
                    duration_ms: 21,
                },
            ],
            matched_findings: vec!["alert_e2e_001 (critical)".into(), "kn_e2e_001".into()],
            sigma_card: Some(SigmaEmbedCard {
                title: "Comsvcs.dll MiniDump LSASS Credential Access".into(),
                pipeline: "splunk_windows".into(),
                spl: "index=windows Image=*\\rundll32.exe CommandLine=*comsvcs* CommandLine=*MiniDump*".into(),
                cim_tstats: "| tstats count from datamodel=Endpoint.Processes where Processes.process_name=rundll32.exe Processes.process=*MiniDump* by Processes.dest Processes.user".into(),
                savedsearch: "[SOCLens - Comsvcs MiniDump]
search = index=windows Image=*\\rundll32.exe CommandLine=*MiniDump*".into(),
                s1ql: "tgt.process.name = 'rundll32.exe' AND tgt.process.cmdline contains:anycase 'MiniDump'".into(),
            }),
            learning_proposal: Some(LearningProposalCard {
                status: "pending".into(),
                source_summary: "Derived from alert_e2e_001 triage on fabrikam-eu".into(),
                items: vec![ProposedLearningItem {
                    proposal_id: "prop_e2e_001".into(),
                    tenant_id: "fabrikam-eu".into(),
                    tenant_field: "tenant_id".into(),
                    tenant_scope: "tenant".into(),
                    category: "detection".into(),
                    title: "EU Domain Controllers never run interactive comsvcs MiniDump".into(),
                    lesson: "Any rundll32.exe invocation of comsvcs.dll MiniDump on dc-eu-*.fabrikam.com is high-confidence credential dumping.".into(),
                    rationale: "Confirmed during S1-THREAT-9014 triage.".into(),
                    tags: vec!["lsass".into(), "credential-access".into(), "fabrikam-eu".into()],
                    selected: true,
                }],
                committed_ids: Vec::new(),
            }),
            created_at: at_minus_mins(9),
        },
        ChatMessage {
            id: "msg_e2e_003".into(),
            scope_type: "channel".into(),
            scope_id: "ch_powershell_hunt".into(),
            sub_id: "main".into(),
            role: "user".into(),
            author: E2E_LEAD_ANALYST.into(),
            content: "Summarize Office child process PowerShell activity for contoso-prod over the last 24h.".into(),
            thinking_steps: Vec::new(),
            tool_calls: Vec::new(),
            matched_findings: Vec::new(),
            sigma_card: None,
            learning_proposal: None,
            created_at: at_minus_mins(26),
        },
        ChatMessage {
            id: "msg_e2e_004".into(),
            scope_type: "channel".into(),
            scope_id: "ch_powershell_hunt".into(),
            sub_id: "main".into(),
            role: "assistant".into(),
            author: "Deep Threat Hunter".into(),
            content: "One active high-severity notable (`ES-NOTABLE-4821`) on `win-wks-042.contoso.com` spawned encoded PowerShell contacting `203.0.113.42` (`cdn.bad.example`). No lateral movement observed on peer endpoints.".into(),
            thinking_steps: vec!["Queried contoso-prod queue items and entity graph".into()],
            tool_calls: vec![ToolTrace {
                tool_name: "search_local_queue".into(),
                summary: "Returned alert_e2e_002 for tenant contoso-prod".into(),
                status: "ok".into(),
                duration_ms: 11,
            }],
            matched_findings: vec!["alert_e2e_002 (high)".into()],
            sigma_card: None,
            learning_proposal: None,
            created_at: at_minus_mins(25),
        },
        ChatMessage {
            id: "msg_e2e_005".into(),
            scope_type: "queue".into(),
            scope_id: "alert_e2e_001".into(),
            sub_id: "thread_e2e_001".into(),
            role: "user".into(),
            author: E2E_LEAD_ANALYST.into(),
            content: "Draft an executive closeout note and next containment steps for S1-THREAT-9014.".into(),
            thinking_steps: Vec::new(),
            tool_calls: Vec::new(),
            matched_findings: Vec::new(),
            sigma_card: None,
            learning_proposal: None,
            created_at: at_minus_mins(8),
        },
        ChatMessage {
            id: "msg_e2e_006".into(),
            scope_type: "queue".into(),
            scope_id: "alert_e2e_001".into(),
            sub_id: "thread_e2e_001".into(),
            role: "assistant".into(),
            author: "Default SOC Investigator".into(),
            content: "**Draft Closeout Note:** Confirmed true positive credential access (`T1003.001`) on `dc-eu-01.fabrikam.com`. Recommended actions: (1) network-isolate endpoint in SentinelOne, (2) reset `EU\\svc_backup` Kerberos tickets, (3) block `198.51.100.14` at perimeter firewall.".into(),
            thinking_steps: vec!["Synthesized evidence from alert_e2e_001 and tenant fabrikam-eu baseline".into()],
            tool_calls: Vec::new(),
            matched_findings: vec!["alert_e2e_001".into()],
            sigma_card: None,
            learning_proposal: None,
            created_at: at_minus_mins(7),
        },
    ]
}

pub fn seed_discovered_tenants() -> Vec<DiscoveredTenant> {
    vec![
        DiscoveredTenant {
            tenant_id: "contoso-prod".into(),
            tenant_field: "tenant_id".into(),
            source: "splunk_es".into(),
            last_seen_at: at_minus_mins(15),
        },
        DiscoveredTenant {
            tenant_id: "fabrikam-eu".into(),
            tenant_field: "tenant_id".into(),
            source: "sentinel_one".into(),
            last_seen_at: at_minus_mins(4),
        },
        DiscoveredTenant {
            tenant_id: "acme-corp".into(),
            tenant_field: "tenant_id".into(),
            source: "recorded_future".into(),
            last_seen_at: at_minus_mins(75),
        },
    ]
}

pub fn seed_soc_learnings() -> Vec<SocLearningEntry> {
    vec![
        SocLearningEntry {
            id: "kn_e2e_001".into(),
            tenant_id: "fabrikam-eu".into(),
            tenant_field: "tenant_id".into(),
            tenant_scope: "tenant".into(),
            category: "credential_access".into(),
            title: "Domain Controller LSASS Access Policy".into(),
            lesson: "Fabrikam EU domain controllers prohibit ad-hoc MiniDump execution; escalate immediately to Tier-3 IR.".into(),
            status: "approved".into(),
            source: "triage".into(),
            tags: vec!["lsass".into(), "dc".into(), "fabrikam-eu".into()],
            created_at: at_minus_mins(1440),
            ..SocLearningEntry::default()
        },
        SocLearningEntry {
            id: "kn_e2e_002".into(),
            tenant_id: "contoso-prod".into(),
            tenant_field: "tenant_id".into(),
            tenant_scope: "tenant".into(),
            category: "baseline".into(),
            title: "Weekly Vulnerability Scanner Window".into(),
            lesson: "scanner-01.contoso.com (10.10.99.5) runs authorized staging sweeps Thursdays 09:00-11:00 UTC.".into(),
            status: "approved".into(),
            source: "chat".into(),
            tags: vec!["scanner".into(), "benign".into(), "contoso-prod".into()],
            created_at: at_minus_mins(2880),
            ..SocLearningEntry::default()
        },
        SocLearningEntry {
            id: "kn_e2e_003".into(),
            tenant_id: "acme-corp".into(),
            tenant_field: "tenant_id".into(),
            tenant_scope: "tenant".into(),
            category: "phishing".into(),
            title: "KnowBe4 Simulated Phish Domain".into(),
            lesson: "Messages from training-drill.example.com with X-PHISH-TEST header are authorized Acme awareness drills.".into(),
            status: "approved".into(),
            source: "triage".into(),
            tags: vec!["knowbe4".into(), "simulation".into(), "acme-corp".into()],
            created_at: at_minus_mins(4320),
            ..SocLearningEntry::default()
        },
        SocLearningEntry {
            id: "kn_e2e_004".into(),
            tenant_id: "global".into(),
            tenant_field: "".into(),
            tenant_scope: "global".into(),
            category: "playbook".into(),
            title: "RFC 5737 Synthetic E2E Indicator Handling".into(),
            lesson: "Never submit RFC 1918 or loopback addresses to external passive OSINT feeds during triage.".into(),
            status: "approved".into(),
            source: "admin".into(),
            tags: vec!["osint".into(), "privacy".into(), "global".into()],
            created_at: at_minus_mins(5760),
            ..SocLearningEntry::default()
        },
        SocLearningEntry {
            id: "kn_e2e_005".into(),
            tenant_id: "contoso-prod".into(),
            tenant_field: "tenant_id".into(),
            tenant_scope: "tenant".into(),
            category: "observability".into(),
            title: "API Gateway 401 Spike Threshold".into(),
            lesson: "Sustained 401 rates > 150 req/min on api-gw-01.contoso.com correlate with credential stuffing probes.".into(),
            status: "pending".into(),
            source: "chat".into(),
            tags: vec!["grafana".into(), "auth".into(), "contoso-prod".into()],
            created_at: at_minus_mins(135),
            ..SocLearningEntry::default()
        },
    ]
}

pub fn seed_audit_logs() -> Vec<ForensicAuditLog> {
    vec![
        ForensicAuditLog {
            id: "audit_e2e_001".into(),
            actor: E2E_ADMIN_ANALYST.into(),
            action: "admin_settings.upsert".into(),
            target: "soclens_admin_analysts".into(),
            status: "ok".into(),
            detail: "Updated locked admin allowlist for shared PostgreSQL workspace.".into(),
            created_at: at_minus_mins(180),
        },
        ForensicAuditLog {
            id: "audit_e2e_002".into(),
            actor: E2E_ADMIN_ANALYST.into(),
            action: "kill_switch.toggle".into(),
            target: "global_ai_policy".into(),
            status: "ok".into(),
            detail: "Verified AI Kill Switch disengaged for E2E demo baseline.".into(),
            created_at: at_minus_mins(175),
        },
        ForensicAuditLog {
            id: "audit_e2e_003".into(),
            actor: E2E_LEAD_ANALYST.into(),
            action: "alert.closeout".into(),
            target: "alert_e2e_008".into(),
            status: "ok".into(),
            detail: "Closed DEMO-SCAN-1008 as benign_positive (authorized weekly scan).".into(),
            created_at: at_minus_mins(260),
        },
        ForensicAuditLog {
            id: "audit_e2e_004".into(),
            actor: E2E_STANDARD_ANALYST.into(),
            action: "alert.closeout".into(),
            target: "alert_e2e_005".into(),
            status: "ok".into(),
            detail: "Closed KB4-PAB-6102 as clean (KnowBe4 Q1 simulation).".into(),
            created_at: at_minus_mins(110),
        },
        ForensicAuditLog {
            id: "audit_e2e_005".into(),
            actor: E2E_STANDARD_ANALYST.into(),
            action: "admin_settings.upsert".into(),
            target: "soclens_admin_analysts".into(),
            status: "denied".into(),
            detail: "RBAC fail-closed: analyst role cannot modify locked admin settings.".into(),
            created_at: at_minus_mins(95),
        },
        ForensicAuditLog {
            id: "audit_e2e_006".into(),
            actor: E2E_ADMIN_ANALYST.into(),
            action: "knowledge.approve".into(),
            target: "kn_e2e_001".into(),
            status: "ok".into(),
            detail: "Approved tenant-isolated SOC learning for fabrikam-eu.".into(),
            created_at: at_minus_mins(60),
        },
        ForensicAuditLog {
            id: "audit_e2e_007".into(),
            actor: E2E_LEAD_ANALYST.into(),
            action: "channel.share".into(),
            target: "ch_phishing_triage".into(),
            status: "ok".into(),
            detail: "Granted channel access to alice.analyst and bob.lead.".into(),
            created_at: at_minus_mins(40),
        },
        ForensicAuditLog {
            id: "audit_e2e_008".into(),
            actor: E2E_LEAD_ANALYST.into(),
            action: "alert.triage".into(),
            target: "alert_e2e_001".into(),
            status: "ok".into(),
            detail:
                "Generated AI triage assessment (true_positive, 96% confidence) for S1-THREAT-9014."
                    .into(),
            created_at: at_minus_mins(6),
        },
    ]
}

pub fn seed_admin_settings() -> Vec<E2eAdminSettingSeed> {
    vec![
        E2eAdminSettingSeed {
            key: "soclens_admin_analysts",
            category: "rbac",
            value_text: "carol.admin,bob.lead",
            locked_for_analysts: true,
            updated_by: E2E_ADMIN_ANALYST,
        },
        E2eAdminSettingSeed {
            key: "learning_mode",
            category: "ai",
            value_text: "review",
            locked_for_analysts: true,
            updated_by: E2E_ADMIN_ANALYST,
        },
        E2eAdminSettingSeed {
            key: "max_tool_steps",
            category: "ai",
            value_text: "8",
            locked_for_analysts: true,
            updated_by: E2E_ADMIN_ANALYST,
        },
        E2eAdminSettingSeed {
            key: "soclens_timezone",
            category: "workspace",
            value_text: "UTC",
            locked_for_analysts: false,
            updated_by: E2E_ADMIN_ANALYST,
        },
        E2eAdminSettingSeed {
            key: "splunk_es_tenant_field",
            category: "siem",
            value_text: "tenant_id",
            locked_for_analysts: true,
            updated_by: E2E_ADMIN_ANALYST,
        },
    ]
}

pub fn seed_ai_policy() -> AIPolicyConfig {
    AIPolicyConfig {
        kill_switch_engaged: false,
        max_tool_steps: 8,
        learning_mode: "manual".into(),
        ..AIPolicyConfig::default()
    }
}

pub fn seed_branding() -> UiBranding {
    UiBranding {
        app_title: "SOCLens".into(),
        subtitle: "Deterministic E2E Demo Workbench".into(),
        logo_text: "SL".into(),
        accent_color: "#5865f2".into(),
        banner_text: "E2E Synthetic Dataset (soclens-postgres)".into(),
        banner_tone: "info".into(),
    }
}

pub fn seed_connector_settings() -> ConnectorSettings {
    ConnectorSettings {
        splunk_base_url: "https://splunk.example.com:8089".into(),
        splunk_verify_ssl: true,
        s1_base_url: "https://s1.example.com".into(),
        s1_verify_ssl: true,
        rf_base_url: "https://api.recordedfuture.com".into(),
        llm_provider: "ollama".into(),
        llm_base_url: "http://127.0.0.1:11434".into(),
        llm_model: "qwen2.5:14b".into(),
        ..ConnectorSettings::default()
    }
}
