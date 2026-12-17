use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

fn default_ledger_schema_version() -> u32 {
    1
}

fn default_global_tenant() -> String {
    "global".to_string()
}

/// Normalize a tenant identifier, defaulting blank values to `"global"`.
pub fn normalize_chat_tenant_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "global".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Anchored investigation state ledger preserved across context compactions.
///
/// Deterministic extractors populate `exact_iocs`, `entities`, `mitre_ids`, and
/// `tool_verdicts` so forensic indicators are never lost to freeform summarization.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchoredCaseLedger {
    #[serde(default = "default_ledger_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub exact_iocs: Vec<String>,
    #[serde(default)]
    pub entities: Vec<String>,
    #[serde(default)]
    pub mitre_ids: Vec<String>,
    #[serde(default)]
    pub tool_verdicts: Vec<String>,
    #[serde(default)]
    pub open_hypotheses: Vec<String>,
    #[serde(default)]
    pub next_steps: Vec<String>,
    #[serde(default)]
    pub narrative_summary: String,
}

impl Default for AnchoredCaseLedger {
    fn default() -> Self {
        Self {
            schema_version: default_ledger_schema_version(),
            exact_iocs: Vec::new(),
            entities: Vec::new(),
            mitre_ids: Vec::new(),
            tool_verdicts: Vec::new(),
            open_hypotheses: Vec::new(),
            next_steps: Vec::new(),
            narrative_summary: String::new(),
        }
    }
}

/// Persisted watermark checkpoint for anchored multi-turn context compaction.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatContextCheckpoint {
    pub scope_type: String,
    pub scope_id: String,
    pub sub_id: String,
    #[serde(default = "default_global_tenant")]
    pub tenant_id: String,
    pub ledger: AnchoredCaseLedger,
    pub last_compacted_message_id: String,
    pub compacted_through_at: DateTime<Utc>,
    pub compacted_message_count: i64,
    pub estimated_tokens: i64,
    pub updated_at: DateTime<Utc>,
}

/// Summary metrics emitted after an auto or manual context compaction pass.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompactionStats {
    pub compacted_message_count: i64,
    pub retained_message_count: usize,
    pub pinned_iocs_count: usize,
    pub pinned_entities_count: usize,
    pub estimated_tokens_before: usize,
    pub estimated_tokens_after: usize,
    pub triggered_by: String,
}
