use crate::ioc::{extract_iocs, refang_text, IocKind};
use crate::models::{AlertQueueItem, SocLearningEntry};
use crate::redaction::redact_secrets;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::LazyLock;

static MITRE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bT\d{4}(?:\.\d{3})?\b").unwrap());
static TICKET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:CHG\d{4,}|SIR\d{4,}|INC\d{4,}|RITM\d{4,}|SEC-\d{2,})\b").unwrap()
});
static PROC_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[a-z0-9_.-]+\.(?:exe|dll|ps1|bat|cmd|vbs|msi|sys)\b").unwrap()
});
static SVC_ACCT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:svc[-_][a-z0-9._-]+|[a-z0-9._-]+_svc)\b").unwrap());
static TIME_WINDOW_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b\d{2}:\d{2}z?\s*-\s*\d{2}:\d{2}z?\b").unwrap());

const PROCESS_EXTS: &[&str] = &[
    ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".msi", ".sys",
];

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

fn default_entity_priority() -> String {
    "unknown".to_string()
}

fn default_mapping_status() -> String {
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

pub fn normalize_entity_tenant(tenant: &str) -> String {
    let t = tenant.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("global") {
        "global".to_string()
    } else {
        t.to_string()
    }
}

fn sanitize_text(s: &str) -> String {
    redact_secrets(s.trim())
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn make_entity_id(kind: EntityKind, tenant_id: &str, canonical_name: &str) -> String {
    let mut hasher = Sha256::new();
    let t = normalize_entity_tenant(tenant_id).to_ascii_lowercase();
    let name = canonical_name.trim().to_ascii_lowercase();
    hasher.update(kind.as_str().as_bytes());
    hasher.update(b"\x00");
    hasher.update(t.as_bytes());
    hasher.update(b"\x00");
    hasher.update(name.as_bytes());
    let hex = hex::encode(hasher.finalize());
    format!("{}:{}", kind.as_str(), &hex[..24])
}

pub fn make_edge_id(tenant_id: &str, src_id: &str, rel: &str, dst_id: &str) -> String {
    let mut hasher = Sha256::new();
    let input = format!(
        "{}|{}|{}|{}",
        normalize_entity_tenant(tenant_id).to_ascii_lowercase(),
        src_id.to_ascii_lowercase(),
        rel.to_ascii_lowercase(),
        dst_id.to_ascii_lowercase()
    );
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn compute_learning_fingerprint(
    tenant_id: &str,
    category: &str,
    title: &str,
    lesson: &str,
) -> String {
    let norm = |s: &str| {
        s.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase()
    };
    let input = format!(
        "{}|{}|{}|{}",
        normalize_entity_tenant(tenant_id).to_ascii_lowercase(),
        norm(category),
        norm(title),
        norm(lesson)
    );
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn strip_process_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    let base = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    base.trim().to_ascii_lowercase()
}

fn is_process_filename(s: &str) -> bool {
    let low = s.trim().to_ascii_lowercase();
    PROCESS_EXTS.iter().any(|ext| low.ends_with(ext))
}

fn is_service_account_name(s: &str) -> bool {
    let low = s.trim().to_ascii_lowercase();
    low.starts_with("svc-") || low.starts_with("svc_") || low.ends_with("_svc")
}

pub fn classify_entity_value(
    raw: &str,
    hint: Option<&str>,
) -> Option<(EntityKind, String, Option<String>)> {
    let cleaned = sanitize_text(&refang_text(raw));
    if cleaned.is_empty()
        || cleaned.eq_ignore_ascii_case("unknown")
        || cleaned.eq_ignore_ascii_case("unassigned")
    {
        return None;
    }
    if IpAddr::from_str_ok(&cleaned) {
        return Some((EntityKind::Ip, cleaned, None));
    }
    if MITRE_RE.is_match(&cleaned) && cleaned.len() <= 12 {
        return Some((
            EntityKind::MitreTechnique,
            cleaned.to_ascii_uppercase(),
            None,
        ));
    }
    if TICKET_RE.is_match(&cleaned) && cleaned.len() <= 24 {
        return Some((EntityKind::ChangeTicket, cleaned.to_ascii_uppercase(), None));
    }
    if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
        return Some((EntityKind::Url, cleaned, None));
    }
    if is_process_filename(&cleaned) {
        let base = strip_process_path(&cleaned);
        let alias = (base != cleaned.to_ascii_lowercase()).then_some(cleaned);
        return Some((EntityKind::Process, base, alias));
    }
    if let Some(h) = hint {
        match h {
            "service_account" => {
                return Some((
                    EntityKind::ServiceAccount,
                    cleaned.to_ascii_lowercase(),
                    None,
                ));
            }
            "user" => {
                let canonical = cleaned
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(&cleaned)
                    .trim()
                    .to_ascii_lowercase();
                let alias = (canonical != cleaned.to_ascii_lowercase()).then_some(cleaned);
                let kind = if is_service_account_name(&canonical) {
                    EntityKind::ServiceAccount
                } else {
                    EntityKind::User
                };
                return Some((kind, canonical, alias));
            }
            "host" => {
                return Some((EntityKind::Host, cleaned.to_ascii_lowercase(), None));
            }
            "rule" => {
                return Some((EntityKind::Rule, cleaned, None));
            }
            "splunk_index" => {
                return Some((EntityKind::SplunkIndex, cleaned.to_ascii_lowercase(), None));
            }
            _ => {}
        }
    }
    if cleaned.contains('@') && cleaned.contains('.') {
        return Some((EntityKind::Email, cleaned.to_ascii_lowercase(), None));
    }
    if cleaned.contains('\\') {
        let canonical = cleaned
            .rsplit('\\')
            .next()
            .unwrap_or(&cleaned)
            .trim()
            .to_ascii_lowercase();
        let kind = if is_service_account_name(&canonical) {
            EntityKind::ServiceAccount
        } else {
            EntityKind::User
        };
        return Some((kind, canonical, Some(cleaned)));
    }
    if is_service_account_name(&cleaned) {
        return Some((
            EntityKind::ServiceAccount,
            cleaned.to_ascii_lowercase(),
            None,
        ));
    }
    let len = cleaned.len();
    if (len == 32 || len == 40 || len == 64) && cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some((EntityKind::Hash, cleaned.to_ascii_lowercase(), None));
    }
    let low = cleaned.to_ascii_lowercase();
    if low.starts_with("cve-") {
        return Some((EntityKind::Cve, cleaned.to_ascii_uppercase(), None));
    }
    if low.starts_with("ws-")
        || low.starts_with("srv-")
        || low.starts_with("dc-")
        || low.contains("wks")
        || low.starts_with("scanner-")
    {
        return Some((EntityKind::Host, low, None));
    }
    if low.contains('.') {
        return Some((EntityKind::Domain, low, None));
    }
    Some((EntityKind::User, low, None))
}

trait IpAddrExt {
    fn from_str_ok(s: &str) -> bool;
}
impl IpAddrExt for IpAddr {
    fn from_str_ok(s: &str) -> bool {
        s.trim().parse::<IpAddr>().is_ok()
    }
}

struct GraphBuilder {
    tenant_id: String,
    source: String,
    risk_level: String,
    now: DateTime<Utc>,
    entities: BTreeMap<String, SocEntity>,
    edges: BTreeMap<String, SocEntityEdge>,
}

impl GraphBuilder {
    fn new(tenant_id: &str, source: &str, risk_level: &str, now: DateTime<Utc>) -> Self {
        Self {
            tenant_id: normalize_entity_tenant(tenant_id),
            source: source.to_string(),
            risk_level: risk_level.to_string(),
            now,
            entities: BTreeMap::new(),
            edges: BTreeMap::new(),
        }
    }

    fn add_entity(
        &mut self,
        kind: EntityKind,
        canonical: &str,
        display: &str,
        alias: Option<String>,
    ) -> Option<String> {
        let canon = sanitize_text(canonical);
        if canon.is_empty() {
            return None;
        }
        let id = make_entity_id(kind, &self.tenant_id, &canon);
        let disp = sanitize_text(display);
        let entry = self
            .entities
            .entry(id.clone())
            .or_insert_with(|| SocEntity {
                entity_id: id.clone(),
                entity_type: kind,
                canonical_name: canon.clone(),
                display_name: if disp.is_empty() { canon.clone() } else { disp },
                tenant_id: self.tenant_id.clone(),
                aliases: Vec::new(),
                attributes: json!({}),
                source: self.source.clone(),
                confidence: 0.85,
                sighting_count: 1,
                risk_level: self.risk_level.clone(),
                priority: default_entity_priority(),
                category_tags: Vec::new(),
                bunit: String::new(),
                owner: String::new(),
                mapping_status: default_mapping_status(),
                source_platforms: vec![self.source.clone()],
                first_seen_at: self.now,
                last_seen_at: self.now,
            });
        // Add Splunk ES A&I style short nt_host alias for FQDN hosts
        if kind == EntityKind::Host && canon.contains('.') && canon.parse::<IpAddr>().is_err() {
            if let Some(short) = canon.split('.').next() {
                if short.len() >= 2
                    && !short.eq_ignore_ascii_case(&entry.canonical_name)
                    && !entry.aliases.iter().any(|x| x.eq_ignore_ascii_case(short))
                {
                    entry.aliases.push(short.to_ascii_lowercase());
                }
            }
        }
        if let Some(a) = alias {
            let ca = sanitize_text(&a);
            if !ca.is_empty()
                && !ca.eq_ignore_ascii_case(&entry.canonical_name)
                && !entry.aliases.contains(&ca)
            {
                entry.aliases.push(ca);
            }
        }
        Some(id)
    }

    fn add_classified(&mut self, raw: &str, hint: Option<&str>) -> Option<(EntityKind, String)> {
        let (kind, canon, alias) = classify_entity_value(raw, hint)?;
        let id = self.add_entity(kind, &canon, &canon, alias)?;
        Some((kind, id))
    }

    fn add_edge(&mut self, src: &str, rel: RelationKind, dst: &str, evidence: &str) {
        if src == dst {
            return;
        }
        let rel_s = rel.as_str();
        let edge_id = make_edge_id(&self.tenant_id, src, rel_s, dst);
        self.edges
            .entry(edge_id.clone())
            .or_insert_with(|| SocEntityEdge {
                edge_id,
                src_entity_id: src.to_string(),
                rel_type: rel_s.to_string(),
                dst_entity_id: dst.to_string(),
                tenant_id: self.tenant_id.clone(),
                source: self.source.clone(),
                evidence_summary: sanitize_text(evidence).chars().take(240).collect(),
                confidence: 0.85,
                observation_count: 1,
                first_seen_at: self.now,
                last_seen_at: self.now,
            });
    }

    fn finish(self) -> ExtractedEntityGraph {
        let summary_names: Vec<String> = self
            .entities
            .values()
            .map(|e| e.canonical_name.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        ExtractedEntityGraph {
            entities: self.entities.into_values().collect(),
            edges: self.edges.into_values().collect(),
            summary_names,
        }
    }
}

fn risk_from_alert(alert: &AlertQueueItem) -> String {
    let disp = alert.disposition.to_ascii_lowercase();
    if disp.contains("false_positive") || disp == "clean" || disp.contains("benign") {
        return "benign".into();
    }
    if disp.contains("true_positive") || disp == "threat" {
        return "malicious".into();
    }
    match alert.severity.to_ascii_lowercase().as_str() {
        "critical" | "high" => "suspicious".into(),
        _ => "neutral".into(),
    }
}

fn collect_json_str(val: &Value, key: &str) -> Option<String> {
    let obj = val.as_object()?;
    if let Some(v) = obj.get(key) {
        if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(s.to_string());
        }
    }
    for (k, v) in obj {
        if k.eq_ignore_ascii_case(key) {
            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn ingest_json_object_into_graph(
    gb: &mut GraphBuilder,
    obj: &Value,
    context_label: &str,
    fallback_hosts: &[String],
) {
    let mut hosts: Vec<String> = fallback_hosts.to_vec();
    let mut users = Vec::new();
    let mut ips = Vec::new();
    let mut procs = Vec::new();

    for hk in [
        "host",
        "orig_host",
        "dest_host",
        "src_host",
        "dvc",
        "asset",
        "computerName",
        "hostname",
        "agent",
        "device_name",
    ] {
        if let Some(v) = collect_json_str(obj, hk) {
            if let Some((_, id)) = gb.add_classified(&v, Some("host")) {
                hosts.push(id);
            }
        }
    }
    for uk in ["user", "User", "actor", "target_user"] {
        if let Some(v) = collect_json_str(obj, uk) {
            if let Some((_, id)) = gb.add_classified(&v, Some("user")) {
                users.push(id);
            }
        }
    }
    for sk in ["service_account", "svc_account"] {
        if let Some(v) = collect_json_str(obj, sk) {
            if let Some((_, id)) = gb.add_classified(&v, Some("service_account")) {
                users.push(id);
            }
        }
    }
    for ik in ["src", "src_ip", "SourceIp", "dest", "dest_ip"] {
        if let Some(v) = collect_json_str(obj, ik) {
            if IpAddr::from_str_ok(&v) {
                if let Some((_, id)) = gb.add_classified(&v, None) {
                    ips.push(id);
                }
            } else if ik.starts_with("dest") || ik.starts_with("src") {
                if let Some((kind, id)) = gb.add_classified(&v, Some("host")) {
                    if kind == EntityKind::Host {
                        hosts.push(id);
                    }
                }
            }
        }
    }
    let parent_id = ["ParentImage", "parent_process"]
        .iter()
        .find_map(|k| collect_json_str(obj, k))
        .and_then(|v| gb.add_classified(&v, None))
        .map(|(_, id)| id);
    let child_id = ["Image", "process_name", "process", "SourceImage"]
        .iter()
        .find_map(|k| collect_json_str(obj, k))
        .and_then(|v| gb.add_classified(&v, None))
        .map(|(_, id)| id);
    let target_proc_id = collect_json_str(obj, "TargetImage")
        .and_then(|v| gb.add_classified(&v, None))
        .map(|(_, id)| id);

    if let Some(p) = &parent_id {
        procs.push(p.clone());
    }
    if let Some(c) = &child_id {
        procs.push(c.clone());
    }
    if let (Some(p), Some(c)) = (&parent_id, &child_id) {
        gb.add_edge(p, RelationKind::SpawnedProcess, c, context_label);
    }
    if let (Some(src_p), Some(tgt_p)) = (&child_id, &target_proc_id) {
        gb.add_edge(src_p, RelationKind::AccessedProcess, tgt_p, context_label);
    }
    if let Some(cmd) =
        collect_json_str(obj, "CommandLine").or_else(|| collect_json_str(obj, "command_line"))
    {
        for m in PROC_TOKEN_RE.find_iter(&cmd) {
            if let Some((_, id)) = gb.add_classified(m.as_str(), None) {
                procs.push(id);
            }
        }
        for ioc in extract_iocs(&cmd) {
            if let Some((_, id)) = gb.add_classified(&ioc.value, None) {
                if ioc.kind == IocKind::Ipv4 {
                    ips.push(id);
                }
            }
        }
    }
    if let Some(fwd) = collect_json_str(obj, "forward_to") {
        if let Some((_, fid)) = gb.add_classified(&fwd, None) {
            for u in &users {
                gb.add_edge(u, RelationKind::ForwardsMailTo, &fid, context_label);
            }
        }
    }
    if let Some(chg) = collect_json_str(obj, "change_ticket") {
        if let Some((_, tid)) = gb.add_classified(&chg, None) {
            for u in &users {
                gb.add_edge(u, RelationKind::AuthorizedBy, &tid, context_label);
            }
            for h in &hosts {
                gb.add_edge(h, RelationKind::AuthorizedBy, &tid, context_label);
            }
            for ip in &ips {
                gb.add_edge(ip, RelationKind::AuthorizedBy, &tid, context_label);
            }
        }
    }
    if let Some(rule) = collect_json_str(obj, "rule_name") {
        if let Some((_, rid)) = gb.add_classified(&rule, Some("rule")) {
            for h in &hosts {
                gb.add_edge(h, RelationKind::TriggeredRule, &rid, context_label);
            }
        }
    }
    if let Some(idx) = collect_json_str(obj, "index") {
        if let Some((_, idx_id)) = gb.add_classified(&idx, Some("splunk_index")) {
            for h in &hosts {
                gb.add_edge(h, RelationKind::LogsToIndex, &idx_id, context_label);
            }
        }
    }
    for h in &hosts {
        for p in &procs {
            gb.add_edge(h, RelationKind::RunsProcess, p, context_label);
        }
        for u in &users {
            gb.add_edge(u, RelationKind::LoggedOnHost, h, context_label);
        }
        for ip in &ips {
            gb.add_edge(h, RelationKind::UsesIp, ip, context_label);
        }
    }
    for u in &users {
        for p in &procs {
            gb.add_edge(u, RelationKind::ExecutedProcess, p, context_label);
        }
    }
}

pub fn extract_entities_and_edges_from_alert(alert: &AlertQueueItem) -> ExtractedEntityGraph {
    let mut gb = GraphBuilder::new(
        &alert.tenant_id,
        alert.source.as_str(),
        &risk_from_alert(alert),
        alert.occurred_at,
    );
    let ctx = alert.title.as_str();

    for ent in &alert.entities {
        gb.add_classified(ent, None);
    }
    ingest_json_object_into_graph(&mut gb, &alert.raw_json, ctx, &[]);
    if let Some(events) = alert.raw_json.get("events").and_then(Value::as_array) {
        for ev in events {
            let mut ev_hosts = Vec::new();
            for hk in [
                "host",
                "orig_host",
                "dest_host",
                "src_host",
                "dvc",
                "asset",
                "computerName",
                "hostname",
                "agent",
                "device_name",
            ] {
                if let Some(v) = collect_json_str(ev, hk) {
                    if let Some((_, id)) = gb.add_classified(&v, Some("host")) {
                        if !ev_hosts.contains(&id) {
                            ev_hosts.push(id);
                        }
                    }
                }
            }
            ingest_json_object_into_graph(&mut gb, ev, ctx, &[]);
            if let Some(payload) = ev.get("payload") {
                if payload.is_object() {
                    ingest_json_object_into_graph(&mut gb, payload, ctx, &ev_hosts);
                } else if let Some(s) = payload.as_str() {
                    for ioc in extract_iocs(s) {
                        gb.add_classified(&ioc.value, None);
                    }
                    for m in PROC_TOKEN_RE.find_iter(s) {
                        if let Some((_, pid)) = gb.add_classified(m.as_str(), None) {
                            for h in &ev_hosts {
                                gb.add_edge(h, RelationKind::RunsProcess, &pid, ctx);
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(ev) = &alert.evidence {
        if let Some(ep) = &ev.endpoint {
            let h = (!ep.hostname.trim().is_empty())
                .then(|| gb.add_classified(&ep.hostname, Some("host")))
                .flatten()
                .map(|x| x.1);
            let p = (!ep.process_name.trim().is_empty())
                .then(|| gb.add_classified(&ep.process_name, None))
                .flatten()
                .map(|x| x.1);
            let pp = (!ep.parent_process.trim().is_empty())
                .then(|| gb.add_classified(&ep.parent_process, None))
                .flatten()
                .map(|x| x.1);
            let u = (!ep.username.trim().is_empty())
                .then(|| gb.add_classified(&ep.username, Some("user")))
                .flatten()
                .map(|x| x.1);
            if let (Some(hi), Some(pi)) = (&h, &p) {
                gb.add_edge(hi, RelationKind::RunsProcess, pi, ctx);
            }
            if let (Some(ppi), Some(pi)) = (&pp, &p) {
                gb.add_edge(ppi, RelationKind::SpawnedProcess, pi, ctx);
            }
            if let (Some(ui), Some(hi)) = (&u, &h) {
                gb.add_edge(ui, RelationKind::LoggedOnHost, hi, ctx);
            }
        }
        if let Some(net) = &ev.network {
            let s_ip = (!net.src_ip.trim().is_empty())
                .then(|| gb.add_classified(&net.src_ip, None))
                .flatten()
                .map(|x| x.1);
            let d_ip = (!net.dest_ip.trim().is_empty())
                .then(|| gb.add_classified(&net.dest_ip, None))
                .flatten()
                .map(|x| x.1);
            if let (Some(s), Some(d)) = (&s_ip, &d_ip) {
                gb.add_edge(s, RelationKind::CommunicatesWith, d, &net.rule_name);
            }
            for tech in &net.mitre_techniques {
                if let Some((_, tid)) = gb.add_classified(tech, None) {
                    if !net.rule_name.trim().is_empty() {
                        if let Some((_, rid)) = gb.add_classified(&net.rule_name, Some("rule")) {
                            gb.add_edge(&rid, RelationKind::MapsToTechnique, &tid, ctx);
                        }
                    }
                }
            }
        }
    }
    let combined_text = format!("{} {}", alert.title, alert.summary);
    for ioc in extract_iocs(&combined_text) {
        gb.add_classified(&ioc.value, None);
    }
    for m in MITRE_RE.find_iter(&format!("{combined_text} {}", alert.raw_json)) {
        gb.add_classified(m.as_str(), None);
    }
    for m in TICKET_RE.find_iter(&format!("{combined_text} {}", alert.raw_json)) {
        gb.add_classified(m.as_str(), None);
    }
    for m in PROC_TOKEN_RE.find_iter(&combined_text) {
        gb.add_classified(m.as_str(), None);
    }
    for m in SVC_ACCT_RE.find_iter(&combined_text) {
        gb.add_classified(m.as_str(), Some("service_account"));
    }

    gb.finish()
}

pub fn extract_predicates_from_text(text: &str) -> Vec<String> {
    let mut preds = BTreeSet::new();
    for ioc in extract_iocs(text) {
        let key = match ioc.kind {
            IocKind::Ipv4 => "ip",
            IocKind::Domain => "domain",
            IocKind::Email => "email",
            IocKind::Sha256 | IocKind::Sha1 | IocKind::Md5 => "hash",
            IocKind::Url => "url",
            IocKind::Cve => "cve",
        };
        preds.insert(format!("{key}={}", ioc.value.to_ascii_lowercase()));
    }
    for m in PROC_TOKEN_RE.find_iter(text) {
        preds.insert(format!("process={}", m.as_str().to_ascii_lowercase()));
    }
    for m in SVC_ACCT_RE.find_iter(text) {
        preds.insert(format!(
            "service_account={}",
            m.as_str().to_ascii_lowercase()
        ));
    }
    for m in TICKET_RE.find_iter(text) {
        preds.insert(format!("change_ticket={}", m.as_str().to_ascii_lowercase()));
    }
    for m in TIME_WINDOW_RE.find_iter(text) {
        preds.insert(format!(
            "window={}",
            m.as_str().replace(' ', "").to_ascii_lowercase()
        ));
    }
    preds.into_iter().collect()
}

pub fn extract_entities_from_knowledge(entry: &SocLearningEntry) -> ExtractedEntityGraph {
    let risk = if entry.category.contains("false_positive") || entry.category == "benign_tool" {
        "benign"
    } else if entry.category.contains("ttp") || entry.category.contains("incident") {
        "suspicious"
    } else {
        "neutral"
    };
    let mut gb = GraphBuilder::new(&entry.tenant_id, &entry.source, risk, entry.created_at);
    let text = format!("{} {}", entry.title, entry.lesson);
    for ent in &entry.linked_entities {
        gb.add_classified(ent, None);
    }
    for ioc in extract_iocs(&text) {
        gb.add_classified(&ioc.value, None);
    }
    for m in PROC_TOKEN_RE.find_iter(&text) {
        gb.add_classified(m.as_str(), None);
    }
    for m in SVC_ACCT_RE.find_iter(&text) {
        gb.add_classified(m.as_str(), Some("service_account"));
    }
    for m in TICKET_RE.find_iter(&text) {
        gb.add_classified(m.as_str(), None);
    }
    for m in MITRE_RE.find_iter(&text) {
        gb.add_classified(m.as_str(), None);
    }
    gb.finish()
}
