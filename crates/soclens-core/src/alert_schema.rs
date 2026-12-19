use crate::models::AlertQueueItem;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TriageReasoningStep {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub outcome: String,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AiTriageAssessment {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub verdict: String,
    #[serde(default)]
    pub confidence: u8,
    #[serde(default)]
    pub executive_summary: String,
    #[serde(default)]
    pub reasoning_steps: Vec<TriageReasoningStep>,
    #[serde(default)]
    pub recommended_disposition: String,
    #[serde(default)]
    pub recommended_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_action_id: Option<String>,
    #[serde(default)]
    pub recommended_actions: Vec<String>,
    #[serde(default)]
    pub draft_closeout_note: String,
    #[serde(default)]
    pub matched_memory_ids: Vec<String>,
    #[serde(default)]
    pub similar_alert_ids: Vec<String>,
    #[serde(default)]
    pub triaged_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EmailAuthResults {
    #[serde(default)]
    pub spf: String,
    #[serde(default)]
    pub dkim: String,
    #[serde(default)]
    pub dmarc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EmailAttachment {
    #[serde(default)]
    pub filename: String,
    #[serde(default)]
    pub content_type: String,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub verdict: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EmailLink {
    #[serde(default)]
    pub display_url: String,
    #[serde(default)]
    pub final_domain: String,
    #[serde(default)]
    pub domain_age_days: Option<u32>,
    #[serde(default)]
    pub verdict: String,
    #[serde(default)]
    pub detections: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EmailEvidence {
    #[serde(default)]
    pub message_id: String,
    #[serde(default)]
    pub sender_email: String,
    #[serde(default)]
    pub sender_display_name: String,
    #[serde(default)]
    pub sender_domain: String,
    #[serde(default)]
    pub return_path: String,
    #[serde(default)]
    pub reply_to: String,
    #[serde(default)]
    pub recipients: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub auth: EmailAuthResults,
    #[serde(default)]
    pub threat_type: String,
    #[serde(default)]
    pub detecting_engine: String,
    #[serde(default)]
    pub quarantine_status: String,
    #[serde(default)]
    pub pab_reported: bool,
    #[serde(default)]
    pub is_simulated_phish: bool,
    #[serde(default)]
    pub attachments: Vec<EmailAttachment>,
    #[serde(default)]
    pub links: Vec<EmailLink>,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EndpointEvidence {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub os_name: String,
    #[serde(default)]
    pub site_name: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub parent_process: String,
    #[serde(default)]
    pub command_line: String,
    #[serde(default)]
    pub file_path: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub sha1: String,
    #[serde(default)]
    pub mitigation_status: String,
    #[serde(default)]
    pub classification: String,
    #[serde(default)]
    pub network_status: String,
    #[serde(default)]
    pub is_isolated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NetworkEvidence {
    #[serde(default)]
    pub src_ip: String,
    #[serde(default)]
    pub src_port: Option<u16>,
    #[serde(default)]
    pub src_host: String,
    #[serde(default)]
    pub dest_ip: String,
    #[serde(default)]
    pub dest_port: Option<u16>,
    #[serde(default)]
    pub dest_host: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub rule_name: String,
    #[serde(default)]
    pub search_name: String,
    #[serde(default)]
    pub mitre_techniques: Vec<String>,
    #[serde(default)]
    pub event_count: Option<u64>,
    #[serde(default)]
    pub bytes_out: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EvidenceFact {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub group: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NormalizedObservable {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub reputation: String,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NormalizedAlertEvidence {
    #[serde(default)]
    pub ui_card_type: String,
    #[serde(default)]
    pub email: Option<EmailEvidence>,
    #[serde(default)]
    pub endpoint: Option<EndpointEvidence>,
    #[serde(default)]
    pub network: Option<NetworkEvidence>,
    #[serde(default)]
    pub facts: Vec<EvidenceFact>,
    #[serde(default)]
    pub observables: Vec<NormalizedObservable>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AlertNote {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProviderOption {
    pub value: String,
    pub label: String,
    #[serde(default)]
    pub is_closed: bool,
    #[serde(default)]
    pub is_custom: bool,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProviderDispositionOption {
    pub value: String,
    pub label: String,
    #[serde(default)]
    pub tone: String,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProviderActionSpec {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub risk_level: String,
    #[serde(default)]
    pub default_status: String,
    #[serde(default)]
    pub default_disposition: String,
    #[serde(default)]
    pub requires_note: bool,
    #[serde(default)]
    pub requires_confirmation: bool,
    #[serde(default)]
    pub confirmation_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProviderDescriptor {
    pub id: String,
    pub display_name: String,
    pub short_badge: String,
    pub category: String,
    pub ui_card_type: String,
    #[serde(default)]
    pub accent_color: String,
    #[serde(default)]
    pub builtin: bool,
    #[serde(default)]
    pub configured: bool,
    #[serde(default)]
    pub supports_polling: bool,
    #[serde(default)]
    pub supports_writeback: bool,
    #[serde(default)]
    pub statuses: Vec<ProviderOption>,
    #[serde(default)]
    pub dispositions: Vec<ProviderDispositionOption>,
    #[serde(default)]
    pub actions: Vec<ProviderActionSpec>,
    #[serde(default)]
    pub allowed_transitions: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub require_disposition_on_close: bool,
    #[serde(default)]
    pub default_disposition: String,
    #[serde(default)]
    pub workflow_enforced: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CustomProviderFieldMap {
    #[serde(default)]
    pub external_id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub occurred_at: String,
    #[serde(default)]
    pub sender: String,
    #[serde(default)]
    pub recipients: String,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub entities: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CustomProviderConfig {
    pub id: String,
    pub display_name: String,
    #[serde(default)]
    pub short_badge: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub ui_card_type: String,
    #[serde(default)]
    pub accent_color: String,
    #[serde(default)]
    pub poll_url: String,
    #[serde(default)]
    pub auth_header: String,
    #[serde(default)]
    pub auth_secret_key: String,
    #[serde(default)]
    pub items_path: String,
    #[serde(default)]
    pub field_map: CustomProviderFieldMap,
    #[serde(default)]
    pub default_disposition: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloseoutActionResult {
    pub alert: AlertQueueItem,
    pub upstream_synced: bool,
    pub upstream_message: String,
    pub learning_created: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SplunkEsUser {
    pub username: String,
    #[serde(default)]
    pub realname: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub roles: Vec<String>,
}
