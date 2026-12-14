use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, Serializer};
use std::collections::{BTreeMap, HashMap};
use std::fmt;

fn default_true() -> bool {
    true
}

fn default_tenant_global() -> String {
    "global".to_string()
}

fn serialize_sorted_map<S>(map: &HashMap<String, usize>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let ordered: BTreeMap<&String, &usize> = map.iter().collect();
    ordered.serialize(serializer)
}

fn default_model_context_limits() -> HashMap<String, usize> {
    HashMap::new()
}

/// Per-task LLM model routing, context window limits, failover chain, and proxy bypass config.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AiTaskRoutingConfig {
    pub triage_fast_model: String,
    pub chat_tool_model: String,
    pub reasoning_lead_model: String,
    pub learn_model: String,
    pub verifier_report_model: String,
    pub embedding_model: String,
    pub non_tool_models: Vec<String>,
    #[serde(serialize_with = "serialize_sorted_map")]
    pub model_context_limits: HashMap<String, usize>,
    pub failover_chain: Vec<String>,
    #[serde(default = "default_true")]
    pub llm_bypass_proxy: bool,
}

impl Default for AiTaskRoutingConfig {
    fn default() -> Self {
        Self {
            triage_fast_model: String::new(),
            chat_tool_model: String::new(),
            reasoning_lead_model: String::new(),
            learn_model: String::new(),
            verifier_report_model: String::new(),
            embedding_model: String::new(),
            non_tool_models: Vec::new(),
            model_context_limits: default_model_context_limits(),
            failover_chain: Vec::new(),
            llm_bypass_proxy: true,
        }
    }
}

/// Specialized agent role within a SOCLens investigation swarm.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SwarmRole {
    Coordinator,
    SiemHunter,
    EdrForensics,
    TiOsint,
    CloudSaas,
    SigmaEngineer,
    SkepticVerifier,
}

impl SwarmRole {
    /// Canonical snake_case role identifier.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Coordinator => "coordinator",
            Self::SiemHunter => "siem_hunter",
            Self::EdrForensics => "edr_forensics",
            Self::TiOsint => "ti_osint",
            Self::CloudSaas => "cloud_saas",
            Self::SigmaEngineer => "sigma_engineer",
            Self::SkepticVerifier => "skeptic_verifier",
        }
    }

    /// Parse a role string, defaulting to `Coordinator` if unrecognized.
    pub fn from_str_lossy(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "siem_hunter" => Self::SiemHunter,
            "edr_forensics" => Self::EdrForensics,
            "ti_osint" => Self::TiOsint,
            "cloud_saas" => Self::CloudSaas,
            "sigma_engineer" => Self::SigmaEngineer,
            "skeptic_verifier" => Self::SkepticVerifier,
            _ => Self::Coordinator,
        }
    }
}

impl fmt::Display for SwarmRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Top-level multi-agent investigation mission scoped to a workspace and tenant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SwarmMission {
    pub id: String,
    pub workspace_id: String,
    #[serde(default = "default_tenant_global")]
    pub tenant_id: String,
    pub scope_type: String,
    pub scope_id: String,
    #[serde(default)]
    pub sub_id: String,
    pub title: String,
    pub objective: String,
    pub status: String,
    pub coordinator_model: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub completed_at: Option<DateTime<Utc>>,
}

/// Structured evidence item produced by a swarm worker or board post.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SwarmEvidenceItem {
    pub id: String,
    pub source: String,
    pub summary: String,
    #[serde(default)]
    pub entities: Vec<String>,
    #[serde(default)]
    pub confidence: f64,
    pub observed_at: DateTime<Utc>,
}

/// Execution state for an individual swarm worker participating in a mission.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SwarmWorkerState {
    pub id: String,
    pub mission_id: String,
    pub workspace_id: String,
    #[serde(default = "default_tenant_global")]
    pub tenant_id: String,
    pub role: SwarmRole,
    pub name: String,
    #[serde(default)]
    pub provider: Option<String>,
    pub model_id: String,
    pub status: String,
    pub task_summary: String,
    #[serde(default)]
    pub output_summary: String,
    #[serde(default)]
    pub evidence: Vec<SwarmEvidenceItem>,
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub completed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub thinking_text: Option<String>,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub bisection_window: Option<String>,
}

/// Message or finding posted to the shared swarm mission board.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SwarmBoardEvent {
    pub id: String,
    pub mission_id: String,
    pub workspace_id: String,
    #[serde(default = "default_tenant_global")]
    pub tenant_id: String,
    pub author: String,
    #[serde(default)]
    pub role: Option<SwarmRole>,
    pub event_kind: String,
    pub content: String,
    #[serde(default)]
    pub evidence: Vec<SwarmEvidenceItem>,
    pub created_at: DateTime<Utc>,
}

/// Recurring cron or time-bounded watch schedule for autonomous swarm runs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SwarmSchedule {
    pub id: String,
    /// `"watch"` or `"cron"`
    pub kind: String,
    #[serde(default)]
    pub cron_expr: String,
    #[serde(default)]
    pub timezone: String,
    #[serde(default)]
    pub ttl_secs: Option<i64>,
    pub enabled: bool,
    #[serde(default)]
    pub approved_by: Option<String>,
    pub workspace_id: String,
    #[serde(default = "default_tenant_global")]
    pub tenant_id: String,
    pub prompt: String,
    #[serde(default)]
    pub last_run_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub next_run_at: Option<DateTime<Utc>>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

/// Analyst-reviewed escalation request from a Tier-1/automated scope to Tier-2.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SwarmEscalationRequest {
    pub id: String,
    pub workspace_id: String,
    #[serde(default = "default_tenant_global")]
    pub tenant_id: String,
    pub scope_type: String,
    pub scope_id: String,
    pub requested_by: String,
    pub reason: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

/// Single turn in a conversational swarm planning session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SwarmPlanMessage {
    pub role: String,
    pub content: String,
}

/// Per-worker provider, model, enablement, and guidance assignment for a swarm mission.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SwarmWorkerAssignment {
    pub role: SwarmRole,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub model_id: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub task_summary: Option<String>,
    #[serde(default)]
    pub instruction: Option<String>,
}

/// Draft mission plan produced or refined during conversational swarm planning.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SwarmDraftPlan {
    pub objective: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub assistant_reply: String,
    #[serde(default)]
    pub ready_to_launch: bool,
    #[serde(default = "default_true")]
    pub propose_plan: bool,
    #[serde(default)]
    pub coordinator_provider: Option<String>,
    #[serde(default)]
    pub coordinator_model: Option<String>,
    #[serde(default, alias = "workers")]
    pub recommended_workers: Vec<SwarmWorkerAssignment>,
    #[serde(default)]
    pub enabled_integrations: Vec<String>,
}

/// Single chat/reasoning model verified as accessible for Swarm execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessibleSwarmModel {
    pub provider: String,
    pub model_id: String,
    pub label: String,
    /// `"live_probe"` or `"configured_default"`
    pub source: String,
    pub supports_tools: bool,
}

/// Report of all AI models the caller actually has access to for Swarm planning & execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AccessibleSwarmModelsReport {
    pub models: Vec<AccessibleSwarmModel>,
    pub configured_providers: Vec<String>,
    pub probed: bool,
    pub default_provider: String,
    pub default_model: String,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Streaming IPC event emitted over `tauri::ipc::Channel` during swarm execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(
    tag = "event",
    content = "data",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum SwarmStreamEvent {
    MissionStarted {
        mission_id: String,
        title: String,
        coordinator_model: String,
    },
    WorkerSpawned {
        mission_id: String,
        worker_id: String,
        role: SwarmRole,
        name: String,
        #[serde(default)]
        provider: Option<String>,
        model_id: String,
    },
    WorkerProgress {
        mission_id: String,
        worker_id: String,
        status: String,
        summary: String,
        #[serde(default)]
        provider: Option<String>,
        #[serde(default)]
        model_id: Option<String>,
        #[serde(default)]
        thinking_delta: Option<String>,
        #[serde(default)]
        latency_ms: Option<u64>,
    },
    BoardPosted {
        mission_id: String,
        event: SwarmBoardEvent,
    },
    MissionCompleted {
        mission_id: String,
        status: String,
        summary: String,
    },
    MissionError {
        mission_id: String,
        error: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ai_task_routing_defaults_are_provider_agnostic_and_bypass_proxy() {
        let cfg = AiTaskRoutingConfig::default();
        assert!(cfg.llm_bypass_proxy);
        assert!(cfg.model_context_limits.is_empty());

        let from_empty: AiTaskRoutingConfig = serde_json::from_str("{}").expect("default serde");
        assert_eq!(from_empty, cfg);

        let custom: AiTaskRoutingConfig =
            serde_json::from_str(r#"{"model_context_limits":{"model-a":262144,"model-b":131072}}"#)
                .expect("custom limits serde");
        assert_eq!(custom.model_context_limits.get("model-a"), Some(&262_144));
        assert_eq!(custom.model_context_limits.get("model-b"), Some(&131_072));
    }

    #[test]
    fn swarm_role_display_and_stream_event_serialization() {
        assert_eq!(SwarmRole::SkepticVerifier.to_string(), "skeptic_verifier");
        let evt = SwarmStreamEvent::MissionStarted {
            mission_id: "m1".to_string(),
            title: "Hunt".to_string(),
            coordinator_model: "model-a".to_string(),
        };
        let json = serde_json::to_value(&evt).expect("serialize stream event");
        assert_eq!(json["event"], "missionStarted");
        assert_eq!(json["data"]["missionId"], "m1");
        assert_eq!(json["data"]["coordinatorModel"], "model-a");
    }

    #[test]
    fn swarm_planning_types_round_trip_serde() {
        let draft = SwarmDraftPlan {
            objective: "Hunt suspicious Kerberos tickets".into(),
            summary: "Correlate SIEM and EDR telemetry".into(),
            assistant_reply: "Ready when you are.".into(),
            ready_to_launch: false,
            propose_plan: true,
            coordinator_provider: Some("openai".into()),
            coordinator_model: Some("model-a".into()),
            recommended_workers: vec![SwarmWorkerAssignment {
                role: SwarmRole::SiemHunter,
                name: Some("@siem-hunter".into()),
                provider: Some("openai".into()),
                model_id: Some("model-a".into()),
                enabled: true,
                task_summary: Some("Run SPL hunt".into()),
                instruction: Some("Focus on 4769 events".into()),
            }],
            enabled_integrations: vec!["splunk".into()],
        };
        let json = serde_json::to_string(&draft).expect("serialize draft");
        let parsed: SwarmDraftPlan = serde_json::from_str(&json).expect("deserialize draft");
        assert_eq!(parsed, draft);

        // Verify `workers` alias deserialization and `propose_plan` default/override.
        let alias_json =
            r#"{"objective":"Sweep","workers":[{"role":"siem_hunter","enabled":true}]}"#;
        let alias_parsed: SwarmDraftPlan = serde_json::from_str(alias_json).expect("workers alias");
        assert_eq!(alias_parsed.recommended_workers.len(), 1);
        assert!(alias_parsed.propose_plan);

        let no_plan_json = r#"{"objective":"Follow-up","propose_plan":false}"#;
        let no_plan_parsed: SwarmDraftPlan =
            serde_json::from_str(no_plan_json).expect("propose_plan false");
        assert!(!no_plan_parsed.propose_plan);

        let report = AccessibleSwarmModelsReport {
            models: vec![AccessibleSwarmModel {
                provider: "openai".into(),
                model_id: "gemma-4-26B".into(),
                label: "openai / gemma-4-26B".into(),
                source: "live_probe".into(),
                supports_tools: true,
            }],
            configured_providers: vec!["openai".into()],
            probed: true,
            default_provider: "openai".into(),
            default_model: "gemma-4-26B".into(),
            warnings: vec![],
        };
        let rep_json = serde_json::to_string(&report).expect("serialize report");
        let rep_parsed: AccessibleSwarmModelsReport =
            serde_json::from_str(&rep_json).expect("deserialize report");
        assert_eq!(rep_parsed, report);

        let msg = SwarmPlanMessage {
            role: "user".into(),
            content: "go".into(),
        };
        let msg_json = serde_json::to_string(&msg).expect("serialize msg");
        let parsed_msg: SwarmPlanMessage =
            serde_json::from_str(&msg_json).expect("deserialize msg");
        assert_eq!(parsed_msg, msg);
    }
}
