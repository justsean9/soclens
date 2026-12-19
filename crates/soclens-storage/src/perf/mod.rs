//! High-performance storage primitives shared across SQLite and PostgreSQL backends.

pub mod batch_ingest;
pub mod fast_queries;
pub mod migrations_perf;
pub mod pg_fast;
pub mod pool_config;
pub mod rusqlite_engine;
pub mod rusqlite_hotpaths;

#[cfg(test)]
mod rusqlite_engine_tests;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use soclens_core::{AiTriageAssessment, AlertNote, AlertSource, ChatMessage};

/// Lightweight queue item projection omitting heavy `raw_json` and `evidence` payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueItemSummary {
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

/// Keyset pagination and projection options for alert queue queries.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QueueListOptions {
    pub limit: Option<usize>,
    pub before_occurred_at: Option<String>,
    pub before_id: Option<String>,
    pub tenant_id: Option<String>,
    pub status: Option<String>,
    pub summary_only: bool,
}

/// Keyset-paginated slice of chat messages ordered oldest-to-newest for display.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessagePage {
    pub messages: Vec<ChatMessage>,
    pub has_more: bool,
    pub oldest_created_at: Option<String>,
    pub oldest_id: Option<String>,
}

/// Summary counts returned by batched alert/entity/suggestion ingestion.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchIngestReport {
    pub alerts_upserted: usize,
    pub entities_upserted: usize,
    pub edges_upserted: usize,
    pub alert_entity_links_upserted: usize,
    pub suggestions_upserted: usize,
    pub suggestions_pruned: usize,
}
