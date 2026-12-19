use super::swarm::{default_tenant_global, SwarmRole, SwarmStreamEvent};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Maximum persisted byte size for a single redacted swarm tool-output artifact (256 KiB).
pub const MAX_SWARM_ARTIFACT_BYTES: usize = 262_144;

/// Default multi-phase swarm budget limits.
pub const DEFAULT_SWARM_MAX_PHASES: usize = 4;
pub const DEFAULT_SWARM_MAX_TOTAL_TOOL_CALLS: usize = 48;
pub const DEFAULT_SWARM_MAX_WALL_CLOCK_SECS: u64 = 3_600;
pub const DEFAULT_SWARM_MAX_TOTAL_TOKENS: usize = 500_000;

/// Hard upper ceilings enforced by [`SwarmBudgetConfig::clamped`].
pub const MAX_SWARM_PHASES: usize = 12;
pub const MAX_SWARM_TOTAL_TOOL_CALLS: usize = 120;
pub const MAX_SWARM_WALL_CLOCK_SECS: u64 = 28_800;
pub const MAX_SWARM_TOTAL_TOKENS: usize = 4_000_000;

fn default_hypothesis_confidence() -> f64 {
    0.5
}

pub(super) fn default_swarm_max_phases() -> usize {
    DEFAULT_SWARM_MAX_PHASES
}

pub(super) fn default_worker_phase_index() -> usize {
    1
}

pub(super) fn default_empty_json_object() -> serde_json::Value {
    serde_json::Value::Object(serde_json::Map::new())
}

pub(super) fn default_empty_json_array_str() -> String {
    "[]".to_string()
}

/// Execution budget bounds for an autonomous multi-phase investigation swarm mission.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SwarmBudgetConfig {
    pub max_phases: usize,
    pub max_total_tool_calls: usize,
    pub max_wall_clock_secs: u64,
    pub max_total_tokens: usize,
}

impl Default for SwarmBudgetConfig {
    fn default() -> Self {
        Self {
            max_phases: DEFAULT_SWARM_MAX_PHASES,
            max_total_tool_calls: DEFAULT_SWARM_MAX_TOTAL_TOOL_CALLS,
            max_wall_clock_secs: DEFAULT_SWARM_MAX_WALL_CLOCK_SECS,
            max_total_tokens: DEFAULT_SWARM_MAX_TOTAL_TOKENS,
        }
    }
}

impl SwarmBudgetConfig {
    /// Clamp each budget field to a safe non-zero minimum (`1`) and its hard upper ceiling
    /// (`12` phases, `120` tool calls, `28_800` seconds, `4_000_000` tokens).
    pub fn clamped(&self) -> Self {
        Self {
            max_phases: self.max_phases.clamp(1, MAX_SWARM_PHASES),
            max_total_tool_calls: self
                .max_total_tool_calls
                .clamp(1, MAX_SWARM_TOTAL_TOOL_CALLS),
            max_wall_clock_secs: self.max_wall_clock_secs.clamp(1, MAX_SWARM_WALL_CLOCK_SECS),
            max_total_tokens: self.max_total_tokens.clamp(1, MAX_SWARM_TOTAL_TOKENS),
        }
    }
}

/// Cumulative runtime resource usage tracked for a swarm mission.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SwarmUsageStats {
    pub phases_completed: usize,
    pub tool_calls_used: usize,
    pub estimated_tokens_used: usize,
    pub elapsed_secs: u64,
}

/// Verification verdict stamped on a swarm evidence item by the skeptic verifier.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SwarmEvidenceVerdict {
    Confirmed,
    Disputed,
    #[default]
    Inconclusive,
}

impl SwarmEvidenceVerdict {
    /// Canonical `snake_case` verdict identifier.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Disputed => "disputed",
            Self::Inconclusive => "inconclusive",
        }
    }
}

impl fmt::Display for SwarmEvidenceVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Competing investigation hypothesis persisted in `swarm_hypotheses`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SwarmHypothesis {
    pub id: String,
    pub mission_id: String,
    pub workspace_id: String,
    #[serde(default = "default_tenant_global")]
    pub tenant_id: String,
    pub statement: String,
    /// `"attack"` or `"benign_alternative"`.
    pub kind: String,
    /// `"open"`, `"confirmed"`, `"refuted"`, or `"inconclusive"`.
    pub status: String,
    #[serde(default = "default_hypothesis_confidence")]
    pub confidence: f64,
    #[serde(default)]
    pub supporting_evidence_ids: Vec<String>,
    #[serde(default)]
    pub refuting_evidence_ids: Vec<String>,
    #[serde(default)]
    pub verifier_note: String,
    pub updated_at: DateTime<Utc>,
}

/// Dependency-tracked task DAG unit persisted in `swarm_tasks`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SwarmTaskNode {
    pub id: String,
    pub mission_id: String,
    pub workspace_id: String,
    #[serde(default = "default_tenant_global")]
    pub tenant_id: String,
    pub phase_index: usize,
    pub role: SwarmRole,
    pub worker_name: String,
    pub title: String,
    pub instruction: String,
    #[serde(default)]
    pub target_entities: Vec<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// `"pending"`, `"blocked"`, `"in_progress"`, `"completed"`, `"failed"`, or `"cancelled"`.
    pub status: String,
    #[serde(default)]
    pub assigned_worker_id: Option<String>,
    #[serde(default)]
    pub result_summary: String,
    #[serde(default)]
    pub retry_count: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Redacted offloaded tool-output blob persisted in `swarm_artifacts` (capped at `256 KiB`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SwarmArtifactRecord {
    pub id: String,
    pub mission_id: String,
    pub workspace_id: String,
    #[serde(default = "default_tenant_global")]
    pub tenant_id: String,
    pub worker_id: String,
    pub tool_name: String,
    pub summary: String,
    pub redacted_payload: String,
    pub byte_len: usize,
    #[serde(default)]
    pub entities: Vec<String>,
    #[serde(default)]
    pub bisection_window: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Cursor-addressable persisted stream event stored in `swarm_stream_log`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SwarmSequencedEvent {
    pub mission_id: String,
    pub seq_id: i64,
    pub event: SwarmStreamEvent,
    pub created_at: DateTime<Utc>,
}

/// Hypothesis upsert proposal emitted by the iterative coordinator LLM decision step.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CoordinatorHypothesisDraft {
    pub id: Option<String>,
    pub statement: String,
    /// `"attack"` or `"benign_alternative"`.
    pub kind: String,
    /// `"open"`, `"confirmed"`, `"refuted"`, or `"inconclusive"`.
    pub status: String,
    pub confidence: f64,
    pub supporting_evidence_ids: Vec<String>,
    pub refuting_evidence_ids: Vec<String>,
    pub verifier_note: String,
}

impl Default for CoordinatorHypothesisDraft {
    fn default() -> Self {
        Self {
            id: None,
            statement: String::new(),
            kind: "attack".to_string(),
            status: "open".to_string(),
            confidence: default_hypothesis_confidence(),
            supporting_evidence_ids: Vec::new(),
            refuting_evidence_ids: Vec::new(),
            verifier_note: String::new(),
        }
    }
}

/// Task node spawn proposal emitted by the iterative coordinator LLM decision step.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CoordinatorTaskDraft {
    pub id: Option<String>,
    pub role: SwarmRole,
    pub worker_name: Option<String>,
    pub title: String,
    pub instruction: String,
    pub target_entities: Vec<String>,
    pub depends_on: Vec<String>,
}

impl Default for CoordinatorTaskDraft {
    fn default() -> Self {
        Self {
            id: None,
            role: SwarmRole::Coordinator,
            worker_name: None,
            title: String::new(),
            instruction: String::new(),
            target_entities: Vec::new(),
            depends_on: Vec::new(),
        }
    }
}

/// Structured output for one iteration of the coordinator loop.
///
/// Defaults fail closed (`should_continue = false`) so empty or incomplete JSON stops cleanly.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CoordinatorStepDecision {
    pub hypotheses: Vec<CoordinatorHypothesisDraft>,
    pub tasks: Vec<CoordinatorTaskDraft>,
    pub should_continue: bool,
    pub converged: bool,
    pub reason: String,
    pub final_summary: Option<String>,
}
