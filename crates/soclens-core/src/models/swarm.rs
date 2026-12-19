pub use super::swarm_v2::*;
use super::swarm_v2::{
    default_empty_json_array_str, default_empty_json_object, default_swarm_max_phases,
    default_worker_phase_index,
};
use super::ToolTrace;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, Serializer};
use std::collections::{BTreeMap, HashMap};
use std::fmt;

fn default_true() -> bool {
    true
}

pub(super) fn default_tenant_global() -> String {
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
    #[serde(default)]
    pub phase_index: usize,
    #[serde(default = "default_swarm_max_phases")]
    pub max_phases: usize,
    #[serde(default)]
    pub budget: SwarmBudgetConfig,
    #[serde(default)]
    pub usage: SwarmUsageStats,
    #[serde(default = "default_empty_json_object")]
    pub seed_context: serde_json::Value,
    #[serde(default)]
    pub final_report_md: String,
    #[serde(default)]
    pub last_seq_id: i64,
}

impl Default for SwarmMission {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            id: String::new(),
            workspace_id: String::new(),
            tenant_id: default_tenant_global(),
            scope_type: String::new(),
            scope_id: String::new(),
            sub_id: String::new(),
            title: String::new(),
            objective: String::new(),
            status: String::new(),
            coordinator_model: String::new(),
            created_by: String::new(),
            created_at: now,
            updated_at: now,
            completed_at: None,
            phase_index: 0,
            max_phases: default_swarm_max_phases(),
            budget: SwarmBudgetConfig::default(),
            usage: SwarmUsageStats::default(),
            seed_context: default_empty_json_object(),
            final_report_md: String::new(),
            last_seq_id: 0,
        }
    }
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
    #[serde(default)]
    pub verdict: Option<SwarmEvidenceVerdict>,
    #[serde(default)]
    pub bisection_window: Option<String>,
    #[serde(default)]
    pub artifact_id: Option<String>,
}

impl Default for SwarmEvidenceItem {
    fn default() -> Self {
        Self {
            id: String::new(),
            source: String::new(),
            summary: String::new(),
            entities: Vec::new(),
            confidence: 0.0,
            observed_at: Utc::now(),
            verdict: None,
            bisection_window: None,
            artifact_id: None,
        }
    }
}

/// Execution state for an individual swarm worker participating in a mission.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SwarmWorkerState {
    pub id: String,
    pub mission_id: String,
    pub workspace_id: String,
    #[serde(default = "default_tenant_global")]
    pub tenant_id: String,
    #[serde(default)]
    pub task_id: String,
    #[serde(default = "default_worker_phase_index")]
    pub phase_index: usize,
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
    #[serde(default)]
    pub tool_traces: Vec<ToolTrace>,
    #[serde(default = "default_empty_json_array_str")]
    pub checkpoint_messages_json: String,
}

impl Default for SwarmWorkerState {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            id: String::new(),
            mission_id: String::new(),
            workspace_id: String::new(),
            tenant_id: default_tenant_global(),
            task_id: String::new(),
            phase_index: default_worker_phase_index(),
            role: SwarmRole::Coordinator,
            name: String::new(),
            provider: None,
            model_id: String::new(),
            status: String::new(),
            task_summary: String::new(),
            output_summary: String::new(),
            evidence: Vec::new(),
            started_at: now,
            updated_at: now,
            completed_at: None,
            thinking_text: None,
            latency_ms: None,
            bisection_window: None,
            tool_traces: Vec::new(),
            checkpoint_messages_json: default_empty_json_array_str(),
        }
    }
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
    #[serde(default)]
    pub leased_by: Option<String>,
    #[serde(default)]
    pub lease_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

impl Default for SwarmSchedule {
    fn default() -> Self {
        Self {
            id: String::new(),
            kind: String::new(),
            cron_expr: String::new(),
            timezone: String::new(),
            ttl_secs: None,
            enabled: false,
            approved_by: None,
            workspace_id: String::new(),
            tenant_id: default_tenant_global(),
            prompt: String::new(),
            last_run_at: None,
            next_run_at: None,
            created_by: String::new(),
            created_at: Utc::now(),
            leased_by: None,
            lease_until: None,
            expires_at: None,
        }
    }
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
    PhaseStarted {
        mission_id: String,
        phase_index: usize,
        max_phases: usize,
        #[serde(default)]
        label: String,
    },
    HypothesisUpdated {
        mission_id: String,
        hypothesis: SwarmHypothesis,
    },
    TaskUpdated {
        mission_id: String,
        task: SwarmTaskNode,
    },
    WorkerToolTrace {
        mission_id: String,
        worker_id: String,
        trace: ToolTrace,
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

    #[test]
    fn swarm_v2_models_round_trip_and_clamp_budgets_safely() {
        use crate::models::{self, AIPolicyConfig, ToolTrace};
        use crate::{
            CoordinatorHypothesisDraft, CoordinatorStepDecision, CoordinatorTaskDraft,
            SwarmArtifactRecord, SwarmBudgetConfig, SwarmEvidenceVerdict, SwarmHypothesis,
            SwarmSequencedEvent, SwarmTaskNode, SwarmUsageStats, MAX_SWARM_ARTIFACT_BYTES,
        };

        assert_eq!(MAX_SWARM_ARTIFACT_BYTES, 262_144);

        let default_budget = SwarmBudgetConfig::default();
        assert_eq!(default_budget.max_phases, 4);
        assert_eq!(default_budget.max_total_tool_calls, 48);
        assert_eq!(default_budget.max_wall_clock_secs, 3_600);
        assert_eq!(default_budget.max_total_tokens, 500_000);
        assert_eq!(
            serde_json::from_str::<SwarmBudgetConfig>("{}").expect("empty budget json"),
            default_budget
        );
        let partial_budget: SwarmBudgetConfig =
            serde_json::from_str(r#"{"max_phases":6}"#).expect("partial budget json");
        assert_eq!(partial_budget.max_phases, 6);
        assert_eq!(partial_budget.max_total_tool_calls, 48);

        assert_eq!(
            SwarmBudgetConfig {
                max_phases: 99,
                max_total_tool_calls: 999,
                max_wall_clock_secs: 999_999,
                max_total_tokens: 99_999_999,
            }
            .clamped(),
            SwarmBudgetConfig {
                max_phases: 12,
                max_total_tool_calls: 120,
                max_wall_clock_secs: 28_800,
                max_total_tokens: 4_000_000,
            }
        );
        assert_eq!(
            SwarmBudgetConfig {
                max_phases: 0,
                max_total_tool_calls: 0,
                max_wall_clock_secs: 0,
                max_total_tokens: 0,
            }
            .clamped(),
            SwarmBudgetConfig {
                max_phases: 1,
                max_total_tool_calls: 1,
                max_wall_clock_secs: 1,
                max_total_tokens: 1,
            }
        );
        let in_range = SwarmBudgetConfig {
            max_phases: 3,
            max_total_tool_calls: 20,
            max_wall_clock_secs: 900,
            max_total_tokens: 120_000,
        };
        assert_eq!(in_range.clamped(), in_range);

        let empty_usage: SwarmUsageStats = serde_json::from_str("{}").expect("empty usage json");
        assert_eq!(empty_usage, SwarmUsageStats::default());
        let usage = SwarmUsageStats {
            phases_completed: 2,
            tool_calls_used: 15,
            estimated_tokens_used: 42_000,
            elapsed_secs: 310,
        };
        assert_eq!(
            serde_json::from_str::<SwarmUsageStats>(
                &serde_json::to_string(&usage).expect("serialize usage")
            )
            .expect("deserialize usage"),
            usage
        );

        for (verdict, wire) in [
            (SwarmEvidenceVerdict::Confirmed, "\"confirmed\""),
            (SwarmEvidenceVerdict::Disputed, "\"disputed\""),
            (SwarmEvidenceVerdict::Inconclusive, "\"inconclusive\""),
        ] {
            assert_eq!(serde_json::to_string(&verdict).expect("ser verdict"), wire);
            assert_eq!(
                serde_json::from_str::<SwarmEvidenceVerdict>(wire).expect("de verdict"),
                verdict
            );
        }
        assert!(serde_json::from_str::<SwarmEvidenceVerdict>("\"maybe\"").is_err());

        let now = Utc::now();
        let hypothesis = SwarmHypothesis {
            id: "hyp_1".into(),
            mission_id: "m_1".into(),
            workspace_id: "ws_1".into(),
            tenant_id: "tenant_a".into(),
            statement: "Suspicious Kerberos ticket request from workstation".into(),
            kind: "attack".into(),
            status: "open".into(),
            confidence: 0.72,
            supporting_evidence_ids: vec!["ev_1".into()],
            refuting_evidence_ids: vec![],
            verifier_note: "Needs counter-query".into(),
            updated_at: now,
        };
        assert_eq!(
            serde_json::from_value::<SwarmHypothesis>(
                serde_json::to_value(&hypothesis).expect("ser hyp")
            )
            .expect("de hyp"),
            hypothesis
        );
        let min_hyp: SwarmHypothesis = serde_json::from_value(serde_json::json!({
            "id": "hyp_2",
            "mission_id": "m_1",
            "workspace_id": "ws_1",
            "statement": "Scheduled service account rotation",
            "kind": "benign_alternative",
            "status": "open",
            "updated_at": now,
        }))
        .expect("min hyp");
        assert_eq!(min_hyp.tenant_id, "global");
        assert!((min_hyp.confidence - 0.5).abs() < f64::EPSILON);
        assert!(min_hyp.supporting_evidence_ids.is_empty());
        assert!(min_hyp.refuting_evidence_ids.is_empty());
        assert!(min_hyp.verifier_note.is_empty());

        let task = SwarmTaskNode {
            id: "task_1".into(),
            mission_id: "m_1".into(),
            workspace_id: "ws_1".into(),
            tenant_id: "tenant_a".into(),
            phase_index: 1,
            role: SwarmRole::SiemHunter,
            worker_name: "@siem-hunter#1".into(),
            title: "Query 4769 events".into(),
            instruction: "Check RC4 TGS requests for host-01.example.com".into(),
            target_entities: vec!["host-01.example.com".into(), "198.51.100.10".into()],
            depends_on: vec!["task_0".into()],
            status: "pending".into(),
            assigned_worker_id: None,
            result_summary: String::new(),
            retry_count: 1,
            created_at: now,
            updated_at: now,
        };
        assert_eq!(
            serde_json::from_value::<SwarmTaskNode>(serde_json::to_value(&task).expect("ser task"))
                .expect("de task"),
            task
        );

        let artifact = SwarmArtifactRecord {
            id: "art_1".into(),
            mission_id: "m_1".into(),
            workspace_id: "ws_1".into(),
            tenant_id: "tenant_a".into(),
            worker_id: "w_1".into(),
            tool_name: "splunk_search".into(),
            summary: "12 matching events".into(),
            redacted_payload: "event=4769 src=198.51.100.10".into(),
            byte_len: 28,
            entities: vec!["198.51.100.10".into()],
            bisection_window: Some("7d -> 24h".into()),
            created_at: now,
        };
        assert_eq!(
            serde_json::from_value::<SwarmArtifactRecord>(
                serde_json::to_value(&artifact).expect("ser artifact")
            )
            .expect("de artifact"),
            artifact
        );

        let trace = ToolTrace {
            tool_name: "splunk_search".into(),
            summary: "ok".into(),
            status: "ok".into(),
            duration_ms: 420,
        };
        let events = [
            (
                "phaseStarted",
                SwarmStreamEvent::PhaseStarted {
                    mission_id: "m_1".into(),
                    phase_index: 1,
                    max_phases: 4,
                    label: "Initial sweep".into(),
                },
            ),
            (
                "hypothesisUpdated",
                SwarmStreamEvent::HypothesisUpdated {
                    mission_id: "m_1".into(),
                    hypothesis: hypothesis.clone(),
                },
            ),
            (
                "taskUpdated",
                SwarmStreamEvent::TaskUpdated {
                    mission_id: "m_1".into(),
                    task: task.clone(),
                },
            ),
            (
                "workerToolTrace",
                SwarmStreamEvent::WorkerToolTrace {
                    mission_id: "m_1".into(),
                    worker_id: "w_1".into(),
                    trace: trace.clone(),
                },
            ),
        ];
        for (idx, (tag, ev)) in events.into_iter().enumerate() {
            let val = serde_json::to_value(&ev).expect("ser stream event");
            assert_eq!(val["event"], tag);
            assert_eq!(val["data"]["missionId"], "m_1");
            let seq = SwarmSequencedEvent {
                mission_id: "m_1".into(),
                seq_id: (idx + 1) as i64,
                event: ev,
                created_at: now,
            };
            assert_eq!(
                serde_json::from_value::<SwarmSequencedEvent>(
                    serde_json::to_value(&seq).expect("ser seq event")
                )
                .expect("de seq event"),
                seq
            );
        }

        let empty_decision: CoordinatorStepDecision =
            serde_json::from_str("{}").expect("empty decision");
        assert!(!empty_decision.should_continue);
        assert!(!empty_decision.converged);
        assert!(empty_decision.hypotheses.is_empty());
        assert!(empty_decision.tasks.is_empty());
        assert!(empty_decision.final_summary.is_none());

        let decision = CoordinatorStepDecision {
            hypotheses: vec![CoordinatorHypothesisDraft {
                id: Some("hyp_1".into()),
                statement: "Kerberoasting".into(),
                kind: "attack".into(),
                status: "open".into(),
                confidence: 0.65,
                supporting_evidence_ids: vec!["ev_1".into()],
                refuting_evidence_ids: vec![],
                verifier_note: String::new(),
            }],
            tasks: vec![CoordinatorTaskDraft {
                id: Some("task_1".into()),
                role: SwarmRole::EdrForensics,
                worker_name: Some("@edr-forensics#1".into()),
                title: "Check process tree".into(),
                instruction: "Inspect parent process on host-01.example.com".into(),
                target_entities: vec!["host-01.example.com".into()],
                depends_on: vec![],
            }],
            should_continue: true,
            converged: false,
            reason: "Open hypotheses remain".into(),
            final_summary: None,
        };
        assert_eq!(
            serde_json::from_value::<CoordinatorStepDecision>(
                serde_json::to_value(&decision).expect("ser decision")
            )
            .expect("de decision"),
            decision
        );

        let v1_evidence: SwarmEvidenceItem = serde_json::from_value(serde_json::json!({
            "id": "ev_v1",
            "source": "splunk",
            "summary": "Matched alert",
            "entities": ["198.51.100.10"],
            "confidence": 0.8,
            "observed_at": now,
        }))
        .expect("v1 evidence");
        assert_eq!(v1_evidence.verdict, None);
        assert_eq!(v1_evidence.bisection_window, None);
        assert_eq!(v1_evidence.artifact_id, None);

        let v1_worker: SwarmWorkerState = serde_json::from_value(serde_json::json!({
            "id": "w_v1",
            "mission_id": "m_1",
            "workspace_id": "ws_1",
            "role": "siem_hunter",
            "name": "@siem-hunter",
            "model_id": "model-a",
            "status": "completed",
            "task_summary": "Hunt",
            "started_at": now,
            "updated_at": now,
        }))
        .expect("v1 worker");
        assert_eq!(v1_worker.task_id, "");
        assert_eq!(v1_worker.phase_index, 1);
        assert_eq!(v1_worker.provider, None);
        assert_eq!(v1_worker.thinking_text, None);
        assert_eq!(v1_worker.latency_ms, None);
        assert_eq!(v1_worker.bisection_window, None);
        assert!(v1_worker.tool_traces.is_empty());
        assert_eq!(v1_worker.checkpoint_messages_json, "[]");

        let v1_mission: SwarmMission = serde_json::from_value(serde_json::json!({
            "id": "m_v1",
            "workspace_id": "ws_1",
            "scope_type": "channel",
            "scope_id": "ch_1",
            "title": "Hunt",
            "objective": "Check alert",
            "status": "running",
            "coordinator_model": "model-a",
            "created_by": "analyst_a",
            "created_at": now,
            "updated_at": now,
        }))
        .expect("v1 mission");
        assert_eq!(v1_mission.phase_index, 0);
        assert_eq!(v1_mission.max_phases, 4);
        assert_eq!(v1_mission.budget, default_budget);
        assert_eq!(v1_mission.usage, SwarmUsageStats::default());
        assert_eq!(v1_mission.seed_context, serde_json::json!({}));
        assert_eq!(v1_mission.final_report_md, "");
        assert_eq!(v1_mission.last_seq_id, 0);

        let v1_schedule: SwarmSchedule = serde_json::from_value(serde_json::json!({
            "id": "sch_v1",
            "kind": "watch",
            "enabled": true,
            "workspace_id": "ws_1",
            "prompt": "Watch host-01.example.com",
            "created_by": "analyst_a",
            "created_at": now,
        }))
        .expect("v1 schedule");
        assert_eq!(v1_schedule.leased_by, None);
        assert_eq!(v1_schedule.lease_until, None);
        assert_eq!(v1_schedule.expires_at, None);

        // Re-exports available via both models::swarm and models::swarm_v2.
        let _: fn() -> models::swarm::SwarmBudgetConfig =
            models::swarm_v2::SwarmBudgetConfig::default;

        assert!(AIPolicyConfig::default().allow_background_swarm_while_locked);
        let v1_policy: AIPolicyConfig = serde_json::from_value(serde_json::json!({
            "kill_switch_engaged": false,
            "max_tool_steps": 6,
            "env_tenant_fields": ["tenant"]
        }))
        .expect("v1 policy");
        assert!(v1_policy.allow_background_swarm_while_locked);
        let locked_policy: AIPolicyConfig = serde_json::from_value(serde_json::json!({
            "kill_switch_engaged": false,
            "max_tool_steps": 6,
            "env_tenant_fields": ["tenant"],
            "allow_background_swarm_while_locked": false
        }))
        .expect("locked policy");
        assert!(!locked_policy.allow_background_swarm_while_locked);
    }
}
