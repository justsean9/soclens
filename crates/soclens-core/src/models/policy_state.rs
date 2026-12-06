use super::{AlertQueueItem, Channel, ChatGroup, WorkspaceProfile};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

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
    pub auto_servicenow_learning_enabled: bool,
    #[serde(default)]
    pub auto_xmatters_learning_enabled: bool,
    #[serde(default)]
    pub auto_slack_learning_enabled: bool,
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
            auto_servicenow_learning_enabled: false,
            auto_xmatters_learning_enabled: false,
            auto_slack_learning_enabled: false,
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
