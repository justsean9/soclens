mod alert_source;
pub mod compaction;
mod policy_state;
pub mod swarm;
pub mod swarm_v2;

pub use alert_source::*;
pub use compaction::*;
pub use policy_state::*;
pub use swarm::*;

use crate::alert_schema::{AiTriageAssessment, AlertNote, NormalizedAlertEvidence};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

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

fn default_global_tenant_id() -> String {
    "global".to_string()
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
    #[serde(default = "default_global_tenant_id")]
    pub tenant_id: String,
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
    #[serde(default)]
    pub instance_id: String,
    #[serde(default)]
    pub instance_name: String,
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
            instance_id: String::new(),
            instance_name: String::new(),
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
