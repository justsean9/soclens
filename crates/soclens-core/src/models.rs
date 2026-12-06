use crate::alert_schema::{AiTriageAssessment, AlertNote, NormalizedAlertEvidence};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::HashMap;
use std::fmt;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DbBackendKind {
    Sqlite,
    Postgres,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceProfile {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub backend: DbBackendKind,
    pub postgres_url: Option<String>,
    pub description: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    HuntChannel,
    PersonaDm,
    IncidentChannel,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ShareScope {
    #[default]
    Private,
    Team,
    Users,
}

fn default_true() -> bool {
    true
}

fn default_tool_mode_all() -> String {
    "all".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatToolConfig {
    #[serde(default = "default_true")]
    pub tools_enabled: bool,
    #[serde(default = "default_tool_mode_all")]
    pub mode: String,
    #[serde(default)]
    pub enabled_tools: Vec<String>,
    #[serde(default)]
    pub disabled_tools: Vec<String>,
}

impl Default for ChatToolConfig {
    fn default() -> Self {
        Self {
            tools_enabled: true,
            mode: default_tool_mode_all(),
            enabled_tools: Vec::new(),
            disabled_tools: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatGroup {
    pub id: String,
    pub workspace_id: String,
    pub name: String,
    #[serde(default)]
    pub color: String,
    pub owner: String,
    pub is_shared: bool,
    pub sort_order: i32,
    pub is_collapsed: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Channel {
    pub id: String,
    pub workspace_id: String,
    pub slug: String,
    pub name: String,
    pub kind: ChannelKind,
    pub is_shared: bool,
    #[serde(default)]
    pub share_scope: ShareScope,
    #[serde(default)]
    pub shared_with: Vec<String>,
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default)]
    pub sort_order: i32,
    #[serde(default)]
    pub is_pinned: bool,
    #[serde(default)]
    pub auto_named: bool,
    #[serde(default)]
    pub title_locked: bool,
    #[serde(default)]
    pub tool_config: ChatToolConfig,
    pub owner: String,
    pub topic: String,
    pub persona_id: Option<String>,
    pub unread_count: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolTrace {
    pub tool_name: String,
    pub summary: String,
    pub status: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaEmbedCard {
    pub title: String,
    pub pipeline: String,
    pub spl: String,
    pub cim_tstats: String,
    pub savedsearch: String,
    pub s1ql: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProposedLearningItem {
    pub proposal_id: String,
    pub tenant_id: String,
    pub tenant_field: String,
    pub tenant_scope: String,
    pub category: String,
    pub title: String,
    pub lesson: String,
    #[serde(default)]
    pub rationale: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "default_true")]
    pub selected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LearningProposalCard {
    pub status: String,
    pub source_summary: String,
    pub items: Vec<ProposedLearningItem>,
    #[serde(default)]
    pub committed_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitLearningProposalsResult {
    pub saved_entries: Vec<SocLearningEntry>,
    pub updated_card: LearningProposalCard,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub id: String,
    pub scope_type: String,
    pub scope_id: String,
    pub sub_id: String,
    pub role: String,
    pub author: String,
    pub content: String,
    pub thinking_steps: Vec<String>,
    pub tool_calls: Vec<ToolTrace>,
    pub matched_findings: Vec<String>,
    pub sigma_card: Option<SigmaEmbedCard>,
    #[serde(default)]
    pub learning_proposal: Option<LearningProposalCard>,
    pub created_at: DateTime<Utc>,
}

fn normalize_source_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum AlertSource {
    SplunkEs,
    SentinelOne,
    RecordedFuture,
    CheckpointHarmonyEmail,
    KnowBe4Phisher,
    #[default]
    Demo,
    Custom(String),
}

impl AlertSource {
    pub fn as_str(&self) -> &str {
        match self {
            Self::SplunkEs => "splunk_es",
            Self::SentinelOne => "sentinel_one",
            Self::RecordedFuture => "recorded_future",
            Self::CheckpointHarmonyEmail => "checkpoint_harmony_email",
            Self::KnowBe4Phisher => "knowbe4_phisher",
            Self::Demo => "demo",
            Self::Custom(s) => s.as_str(),
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        let norm = normalize_source_id(s);
        match norm.as_str() {
            "splunk_es" | "splunk" | "es" => Self::SplunkEs,
            "sentinel_one" | "sentinelone" | "s1" => Self::SentinelOne,
            "recorded_future" | "recordedfuture" | "rf" => Self::RecordedFuture,
            "checkpoint_harmony_email" | "checkpoint_email" | "harmony_email" | "avanan" => {
                Self::CheckpointHarmonyEmail
            }
            "knowbe4_phisher" | "knowbe4" | "phisher" | "kb4" => Self::KnowBe4Phisher,
            "demo" => Self::Demo,
            "" => Self::Custom("custom".to_string()),
            _ => Self::Custom(norm),
        }
    }

    pub fn custom(id: impl AsRef<str>) -> Self {
        Self::from_str_lossy(id.as_ref())
    }

    pub fn default_display_label(&self) -> String {
        match self {
            Self::SplunkEs => "Splunk ES".to_string(),
            Self::SentinelOne => "SentinelOne".to_string(),
            Self::RecordedFuture => "Recorded Future".to_string(),
            Self::CheckpointHarmonyEmail => "Check Point Email".to_string(),
            Self::KnowBe4Phisher => "KnowBe4 PhishER".to_string(),
            Self::Demo => "Demo".to_string(),
            Self::Custom(id) => {
                let words: Vec<String> = id
                    .split('_')
                    .filter(|w| !w.is_empty())
                    .map(|w| {
                        let mut chars = w.chars();
                        match chars.next() {
                            Some(first) => {
                                format!("{}{}", first.to_ascii_uppercase(), chars.as_str())
                            }
                            None => String::new(),
                        }
                    })
                    .collect();
                if words.is_empty() {
                    "Custom Source".to_string()
                } else {
                    words.join(" ")
                }
            }
        }
    }

    pub fn default_category(&self) -> &'static str {
        match self {
            Self::SplunkEs => "siem",
            Self::SentinelOne => "edr",
            Self::RecordedFuture => "threat_intel",
            Self::CheckpointHarmonyEmail | Self::KnowBe4Phisher => "email_security",
            Self::Demo => "demo",
            Self::Custom(_) => "custom",
        }
    }
}

impl fmt::Display for AlertSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for AlertSource {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for AlertSource {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::from_str_lossy(&raw))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertQueueItem {
    pub id: String,
    pub workspace_id: String,
    pub source: AlertSource,
    pub external_id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub disposition: String,
    pub assignee: String,
    pub tenant_id: String,
    pub entities: Vec<String>,
    pub summary: String,
    pub raw_json: serde_json::Value,
    pub occurred_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub unread: bool,
    #[serde(default)]
    pub source_label: String,
    #[serde(default)]
    pub source_category: String,
    #[serde(default)]
    pub ai_triage: Option<AiTriageAssessment>,
    #[serde(default)]
    pub evidence: Option<NormalizedAlertEvidence>,
    #[serde(default)]
    pub closeout_note: String,
    #[serde(default)]
    pub closed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub closed_by: Option<String>,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub status_label: String,
    #[serde(default)]
    pub disposition_label: String,
    #[serde(default)]
    pub notes: Vec<AlertNote>,
}

impl Default for AlertQueueItem {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            id: String::new(),
            workspace_id: "ws_default".to_string(),
            source: AlertSource::Demo,
            external_id: String::new(),
            title: String::new(),
            severity: "medium".to_string(),
            status: "new".to_string(),
            disposition: "undetermined".to_string(),
            assignee: String::new(),
            tenant_id: "global".to_string(),
            entities: Vec::new(),
            summary: String::new(),
            raw_json: serde_json::Value::Null,
            occurred_at: now,
            updated_at: now,
            unread: true,
            source_label: String::new(),
            source_category: String::new(),
            ai_triage: None,
            evidence: None,
            closeout_note: String::new(),
            closed_at: None,
            closed_by: None,
            fingerprint: String::new(),
            status_label: String::new(),
            disposition_label: String::new(),
            notes: Vec::new(),
        }
    }
}

impl AlertQueueItem {
    pub fn ensure_defaults(&mut self) {
        if self.source_label.trim().is_empty() {
            self.source_label = self.source.default_display_label();
        }
        if self.source_category.trim().is_empty() {
            self.source_category = self.source.default_category().to_string();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertTriageThread {
    pub id: String,
    pub alert_id: String,
    pub title: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub auto_named: bool,
    #[serde(default)]
    pub title_locked: bool,
    #[serde(default)]
    pub tool_config: ChatToolConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveChatState {
    pub scope_type: String,
    pub scope_id: String,
    pub sub_id: String,
    pub kind: String,
    pub status: String,
    pub analyst: String,
    pub question: String,
    pub thinking: Vec<String>,
    pub content: String,
    pub tool_events: Vec<ToolTrace>,
    #[serde(default)]
    pub run_id: Option<String>,
    pub updated_at: DateTime<Utc>,
}

fn default_max_identical_tool_calls() -> u32 {
    4
}

fn default_max_same_tool_failures() -> u32 {
    3
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AIPolicyConfig {
    pub kill_switch_engaged: bool,
    pub max_tool_steps: u32,
    pub learning_mode: String,
    pub env_tenant_fields: Vec<String>,
    pub auto_splunk_learning_enabled: bool,
    pub auto_s1_learning_enabled: bool,
    pub auto_rf_learning_enabled: bool,
    #[serde(default)]
    pub auto_checkpoint_email_learning_enabled: bool,
    #[serde(default)]
    pub auto_knowbe4_learning_enabled: bool,
    #[serde(default)]
    pub disabled_tools: Vec<String>,
    #[serde(default = "default_max_identical_tool_calls")]
    pub max_identical_tool_calls: u32,
    #[serde(default = "default_max_same_tool_failures")]
    pub max_same_tool_failures: u32,
}

impl Default for AIPolicyConfig {
    fn default() -> Self {
        Self {
            kill_switch_engaged: false,
            max_tool_steps: 6,
            learning_mode: "manual".to_string(),
            env_tenant_fields: vec![
                "tenant".into(),
                "customer".into(),
                "client".into(),
                "org".into(),
                "bunit".into(),
            ],
            auto_splunk_learning_enabled: false,
            auto_s1_learning_enabled: false,
            auto_rf_learning_enabled: false,
            auto_checkpoint_email_learning_enabled: false,
            auto_knowbe4_learning_enabled: false,
            disabled_tools: Vec::new(),
            max_identical_tool_calls: default_max_identical_tool_calls(),
            max_same_tool_failures: default_max_same_tool_failures(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Persona {
    pub id: String,
    pub name: String,
    pub handle: String,
    pub role_title: String,
    pub system_prompt: String,
    pub avatar_badge: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocLearningEntry {
    pub id: String,
    pub tenant_id: String,
    pub tenant_field: String,
    pub tenant_scope: String,
    pub category: String,
    pub title: String,
    pub lesson: String,
    pub status: String,
    pub source: String,
    pub tags: Vec<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForensicAuditLog {
    pub id: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub status: String,
    pub detail: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiBranding {
    pub app_title: String,
    pub subtitle: String,
    pub logo_text: String,
    pub accent_color: String,
    pub banner_text: String,
    pub banner_tone: String,
}

impl Default for UiBranding {
    fn default() -> Self {
        Self {
            app_title: "SOCLens".into(),
            subtitle: "Native Agentic SOC Workbench".into(),
            logo_text: "SL".into(),
            accent_color: "#5865f2".into(),
            banner_text: String::new(),
            banner_tone: "info".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppPreferences {
    pub minimize_to_tray: bool,
    pub quit_on_close: bool,
    pub desktop_notifications: bool,
    pub timezone: String,
    pub manual_analyst_id: Option<String>,
    pub show_thinking: bool,
    pub show_tools: bool,
    pub show_matched_findings: bool,
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            minimize_to_tray: true,
            quit_on_close: false,
            desktop_notifications: true,
            timezone: "America/New_York".into(),
            manual_analyst_id: None,
            show_thinking: true,
            show_tools: true,
            show_matched_findings: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConnectorSettings {
    pub splunk_base_url: String,
    pub splunk_verify_ssl: bool,
    pub splunk_ca_bundle: String,
    pub s1_base_url: String,
    pub s1_verify_ssl: bool,
    pub rf_base_url: String,
    pub llm_provider: String,
    pub llm_base_url: String,
    pub llm_model: String,
    pub copilot_transport: String,
    pub copilot_tenant_id: String,
    pub copilot_client_id: String,
    pub pam_provider: String,
    pub pam_url: String,
    pub pam_mount: String,
    pub custom_fields: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredTenant {
    pub tenant_id: String,
    pub tenant_field: String,
    pub source: String,
    pub last_seen_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminControlledSettingItem {
    pub key: String,
    pub category: String,
    pub value_display: String,
    pub is_sensitive: bool,
    pub locked_for_analysts: bool,
    pub configured: bool,
    pub updated_by: String,
    pub updated_at: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserCredentialSummary {
    pub service: String,
    pub instance_id: String,
    pub username: String,
    pub has_secret: bool,
    pub expires_at: Option<f64>,
    pub updated_at: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorSyncSourceResult {
    pub source: String,
    pub ok: bool,
    pub synced: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorSyncReport {
    pub total_synced: usize,
    pub tenants_discovered: usize,
    pub sources: Vec<ConnectorSyncSourceResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgeDiscoveryReport {
    pub tenants_discovered: usize,
    pub learnings_staged: usize,
    pub sources: Vec<ConnectorSyncSourceResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapState {
    pub workspaces: Vec<WorkspaceProfile>,
    pub active_workspace: WorkspaceProfile,
    pub channels: Vec<Channel>,
    #[serde(default)]
    pub chat_groups: Vec<ChatGroup>,
    pub queue_items: Vec<AlertQueueItem>,
    pub identity: crate::identity::AnalystIdentity,
    pub policy: AIPolicyConfig,
    pub preferences: AppPreferences,
    pub branding: UiBranding,
    pub settings: ConnectorSettings,
    pub active_runs: Vec<serde_json::Value>,
    #[serde(default)]
    pub configured_secrets: Vec<String>,
    #[serde(default)]
    pub secret_sources: HashMap<String, String>,
    #[serde(default)]
    pub db_controlled_count: usize,
    #[serde(default)]
    pub discovered_tenants: Vec<DiscoveredTenant>,
}
