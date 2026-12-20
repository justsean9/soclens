use super::swarm::AiTaskRoutingConfig;
use super::{AlertQueueItem, Channel, ChatGroup, WorkspaceProfile};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

fn default_true() -> bool {
    true
}

fn default_max_identical_tool_calls() -> u32 {
    4
}

fn default_max_same_tool_failures() -> u32 {
    3
}

fn default_caller_role() -> String {
    "analyst".to_string()
}

fn default_manual_learning_mode() -> String {
    "manual".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AIPolicyConfig {
    pub kill_switch_engaged: bool,
    pub max_tool_steps: u32,
    #[serde(default = "default_manual_learning_mode")]
    pub learning_mode: String,
    pub env_tenant_fields: Vec<String>,
    #[serde(default = "default_true")]
    pub grafana_enabled: bool,
    #[serde(default)]
    pub disabled_tools: Vec<String>,
    #[serde(default = "default_max_identical_tool_calls")]
    pub max_identical_tool_calls: u32,
    #[serde(default = "default_max_same_tool_failures")]
    pub max_same_tool_failures: u32,
    #[serde(default = "default_true")]
    pub allow_background_swarm_while_locked: bool,
}

impl AIPolicyConfig {
    /// Enforce manual-only learning governance across all persisted or hydrated policies.
    pub fn normalize_manual_only(&mut self) {
        self.learning_mode = "manual".to_string();
    }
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
            grafana_enabled: true,
            disabled_tools: Vec::new(),
            max_identical_tool_calls: default_max_identical_tool_calls(),
            max_same_tool_failures: default_max_same_tool_failures(),
            allow_background_swarm_while_locked: true,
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

fn default_learning_confidence() -> f64 {
    0.75
}

fn default_seen_count() -> i64 {
    1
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
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default = "default_learning_confidence")]
    pub confidence: f64,
    #[serde(default = "default_seen_count")]
    pub seen_count: i64,
    #[serde(default)]
    pub use_count: i64,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub linked_entities: Vec<String>,
    #[serde(default)]
    pub predicates: Vec<String>,
}

impl Default for SocLearningEntry {
    fn default() -> Self {
        Self {
            id: String::new(),
            tenant_id: "global".to_string(),
            tenant_field: String::new(),
            tenant_scope: "global".to_string(),
            category: "environment_fact".to_string(),
            title: String::new(),
            lesson: String::new(),
            status: "pending".to_string(),
            source: "manual_ui".to_string(),
            tags: Vec::new(),
            created_at: Utc::now(),
            fingerprint: String::new(),
            confidence: default_learning_confidence(),
            seen_count: default_seen_count(),
            use_count: 0,
            pinned: false,
            expires_at: None,
            updated_at: None,
            linked_entities: Vec::new(),
            predicates: Vec::new(),
        }
    }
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorSettings {
    #[serde(default)]
    pub splunk_base_url: String,
    #[serde(default = "default_true")]
    pub splunk_verify_ssl: bool,
    #[serde(default)]
    pub splunk_ca_bundle: String,
    #[serde(default)]
    pub s1_base_url: String,
    #[serde(default = "default_true")]
    pub s1_verify_ssl: bool,
    #[serde(default)]
    pub rf_base_url: String,
    #[serde(default)]
    pub llm_provider: String,
    #[serde(default)]
    pub llm_base_url: String,
    #[serde(default)]
    pub llm_model: String,
    #[serde(default)]
    pub copilot_transport: String,
    #[serde(default)]
    pub copilot_tenant_id: String,
    #[serde(default)]
    pub copilot_client_id: String,
    #[serde(default)]
    pub pam_provider: String,
    #[serde(default)]
    pub pam_url: String,
    #[serde(default)]
    pub pam_mount: String,
    #[serde(default)]
    pub custom_fields: HashMap<String, String>,
    #[serde(default)]
    pub ai_task_routing: AiTaskRoutingConfig,
    #[serde(default)]
    pub llm_bypass_proxy: bool,
    #[serde(default)]
    pub allow_insecure_certs: bool,
}

impl ConnectorSettings {
    /// Returns true if global insecure TLS certificate bypass is enabled via
    /// `allow_insecure_certs` (struct field or `custom_fields`), or via the
    /// fallback `custom_fields["verify_ssl"] == "false" | "0"` key.
    pub fn allow_insecure_certs_enabled(&self) -> bool {
        if self.allow_insecure_certs {
            return true;
        }
        if let Some(raw) = self.custom_fields.get("allow_insecure_certs") {
            let trimmed = raw.trim();
            if trimmed.eq_ignore_ascii_case("true") || trimmed == "1" {
                return true;
            }
            if trimmed.eq_ignore_ascii_case("false") || trimmed == "0" {
                return false;
            }
            if !trimmed.is_empty() {
                return false;
            }
        }
        if let Some(raw) = self.custom_fields.get("verify_ssl") {
            let trimmed = raw.trim();
            return trimmed.eq_ignore_ascii_case("false") || trimmed == "0";
        }
        false
    }

    /// Effective TLS certificate verification setting (true by default).
    pub fn effective_verify_ssl(&self) -> bool {
        !self.allow_insecure_certs_enabled()
    }
}

impl Default for ConnectorSettings {
    fn default() -> Self {
        Self {
            splunk_base_url: String::new(),
            splunk_verify_ssl: true,
            splunk_ca_bundle: String::new(),
            s1_base_url: String::new(),
            s1_verify_ssl: true,
            rf_base_url: String::new(),
            llm_provider: String::new(),
            llm_base_url: String::new(),
            llm_model: String::new(),
            copilot_transport: String::new(),
            copilot_tenant_id: String::new(),
            copilot_client_id: String::new(),
            pam_provider: String::new(),
            pam_url: String::new(),
            pam_mount: String::new(),
            custom_fields: HashMap::new(),
            ai_task_routing: AiTaskRoutingConfig::default(),
            llm_bypass_proxy: false,
            allow_insecure_certs: false,
        }
    }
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
    #[serde(default)]
    pub enabled_integrations: Vec<String>,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default = "default_caller_role")]
    pub caller_role: String,
    #[serde(default)]
    pub read_only_tool_count: usize,
    #[serde(default)]
    pub redactor_active: bool,
}
