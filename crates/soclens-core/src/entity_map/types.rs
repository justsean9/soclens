use crate::models::SocLearningEntry;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Host,
    Ip,
    User,
    ServiceAccount,
    Process,
    Domain,
    Url,
    Email,
    Hash,
    MitreTechnique,
    ChangeTicket,
    Rule,
    SplunkIndex,
    Cve,
}

impl EntityKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Ip => "ip",
            Self::User => "user",
            Self::ServiceAccount => "service_account",
            Self::Process => "process",
            Self::Domain => "domain",
            Self::Url => "url",
            Self::Email => "email",
            Self::Hash => "hash",
            Self::MitreTechnique => "mitre_technique",
            Self::ChangeTicket => "change_ticket",
            Self::Rule => "rule",
            Self::SplunkIndex => "splunk_index",
            Self::Cve => "cve",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "host" | "hostname" => Self::Host,
            "ip" | "ipv4" | "ipv6" => Self::Ip,
            "user" | "username" | "account" => Self::User,
            "service_account" | "svc" => Self::ServiceAccount,
            "process" | "image" => Self::Process,
            "domain" => Self::Domain,
            "url" => Self::Url,
            "email" => Self::Email,
            "hash" | "sha256" | "sha1" | "md5" => Self::Hash,
            "mitre_technique" | "mitre" | "technique" => Self::MitreTechnique,
            "change_ticket" | "ticket" => Self::ChangeTicket,
            "rule" | "rule_name" => Self::Rule,
            "splunk_index" | "index" => Self::SplunkIndex,
            "cve" => Self::Cve,
            _ => Self::Host,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RelationKind {
    RunsProcess,
    SpawnedProcess,
    AccessedProcess,
    LoggedOnHost,
    ExecutedProcess,
    UsesIp,
    CommunicatesWith,
    ForwardsMailTo,
    AuthorizedBy,
    TriggeredRule,
    MapsToTechnique,
    LogsToIndex,
    DescribedByKnowledge,
    ObservedWith,
}

impl RelationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RunsProcess => "runs_process",
            Self::SpawnedProcess => "spawned_process",
            Self::AccessedProcess => "accessed_process",
            Self::LoggedOnHost => "logged_on_host",
            Self::ExecutedProcess => "executed_process",
            Self::UsesIp => "uses_ip",
            Self::CommunicatesWith => "communicates_with",
            Self::ForwardsMailTo => "forwards_mail_to",
            Self::AuthorizedBy => "authorized_by",
            Self::TriggeredRule => "triggered_rule",
            Self::MapsToTechnique => "maps_to_technique",
            Self::LogsToIndex => "logs_to_index",
            Self::DescribedByKnowledge => "described_by_knowledge",
            Self::ObservedWith => "observed_with",
        }
    }
}

pub(super) fn default_entity_priority() -> String {
    "unknown".to_string()
}

pub(super) fn default_mapping_status() -> String {
    "unmapped".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocEntity {
    pub entity_id: String,
    pub entity_type: EntityKind,
    pub canonical_name: String,
    pub display_name: String,
    pub tenant_id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub attributes: Value,
    pub source: String,
    pub confidence: f64,
    pub sighting_count: i64,
    pub risk_level: String,
    #[serde(default = "default_entity_priority")]
    pub priority: String,
    #[serde(default)]
    pub category_tags: Vec<String>,
    #[serde(default)]
    pub bunit: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default = "default_mapping_status")]
    pub mapping_status: String,
    #[serde(default)]
    pub source_platforms: Vec<String>,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocEntityEdge {
    pub edge_id: String,
    pub src_entity_id: String,
    pub rel_type: String,
    pub dst_entity_id: String,
    pub tenant_id: String,
    pub source: String,
    pub evidence_summary: String,
    pub confidence: f64,
    pub observation_count: i64,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityAlertRef {
    pub id: String,
    pub title: String,
    pub source: String,
    pub severity: String,
    pub status: String,
    pub disposition: String,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityNeighborhood {
    pub entity: SocEntity,
    pub edges: Vec<SocEntityEdge>,
    pub neighbors: Vec<SocEntity>,
    pub linked_learnings: Vec<SocLearningEntry>,
    pub linked_alerts: Vec<EntityAlertRef>,
    #[serde(default)]
    pub linked_static_context: Vec<crate::static_context::StaticContextEntry>,
    #[serde(default)]
    pub open_suggestions: Vec<crate::entity_drift::EntityMappingSuggestion>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KnowledgeConsolidationReport {
    pub noise_pruned: usize,
    pub duplicates_merged: usize,
    pub entities_mapped: usize,
    pub edges_mapped: usize,
    pub remaining_entries: usize,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EntityMapRebuildReport {
    pub alerts_scanned: usize,
    pub learnings_scanned: usize,
    pub entities_upserted: usize,
    pub edges_upserted: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ExtractedEntityGraph {
    pub entities: Vec<SocEntity>,
    pub edges: Vec<SocEntityEdge>,
    pub summary_names: Vec<String>,
}
