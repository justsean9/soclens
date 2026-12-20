use super::types::{
    default_entity_priority, default_mapping_status, EntityKind, ExtractedEntityGraph,
    RelationKind, SocEntity, SocEntityEdge,
};
use crate::ioc::refang_text;
use crate::redaction::redact_secrets;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::LazyLock;

pub(super) static MITRE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bT\d{4}(?:\.\d{3})?\b").unwrap());
pub(super) static TICKET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:CHG\d{4,}|SIR\d{4,}|INC\d{4,}|RITM\d{4,}|SEC-\d{2,})\b").unwrap()
});
pub(super) static PROC_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[a-z0-9_.-]+\.(?:exe|dll|ps1|bat|cmd|vbs|msi|sys)\b").unwrap()
});
pub(super) static SVC_ACCT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:svc[-_][a-z0-9._-]+|[a-z0-9._-]+_svc)\b").unwrap());
pub(super) static TIME_WINDOW_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b\d{2}:\d{2}z?\s*-\s*\d{2}:\d{2}z?\b").unwrap());

const PROCESS_EXTS: &[&str] = &[
    ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".msi", ".sys",
];

pub const MAX_ENTITY_TENANT_LEN: usize = 128;

/// Require an explicit non-global tenant identifier for entities, edges, IOCs, and telemetry catalogs.
///
/// Rejects empty strings, whitespace-only values, `"global"` (case-insensitive),
/// control/invisible/BiDi characters, and identifiers longer than 128 bytes fail-closed.
pub fn require_explicit_entity_tenant(tenant: &str) -> Result<String, String> {
    if tenant
        .chars()
        .any(|c| c.is_control() || soclens_guards::is_forbidden_invisible_char(c))
    {
        return Err("Entity tenant_id contains forbidden control or invisible characters.".into());
    }
    let t = tenant.trim();
    if t.is_empty() {
        return Err("Entity tenant_id must be explicit and non-empty.".into());
    }
    if t.len() > MAX_ENTITY_TENANT_LEN {
        return Err(format!(
            "Entity tenant_id must not exceed {MAX_ENTITY_TENANT_LEN} bytes."
        ));
    }
    if t.eq_ignore_ascii_case("global") {
        return Err(
            "Entity tenant_id cannot be 'global'; global scope is reserved for soc_static_context and Sigma Studio."
                .into(),
        );
    }
    Ok(t.to_string())
}

fn normalize_learning_tenant(tenant: &str) -> String {
    let t = tenant.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("global") {
        "global".to_string()
    } else {
        t.to_string()
    }
}

pub(super) fn sanitize_text(s: &str) -> String {
    redact_secrets(s.trim())
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn try_make_entity_id(
    kind: EntityKind,
    tenant_id: &str,
    canonical_name: &str,
) -> Result<String, String> {
    let t = require_explicit_entity_tenant(tenant_id)?.to_ascii_lowercase();
    let mut hasher = Sha256::new();
    let name = canonical_name.trim().to_ascii_lowercase();
    hasher.update(kind.as_str().as_bytes());
    hasher.update(b"\x00");
    hasher.update(t.as_bytes());
    hasher.update(b"\x00");
    hasher.update(name.as_bytes());
    let hex = hex::encode(hasher.finalize());
    Ok(format!("{}:{}", kind.as_str(), &hex[..24]))
}

pub fn make_entity_id(kind: EntityKind, tenant_id: &str, canonical_name: &str) -> String {
    try_make_entity_id(kind, tenant_id, canonical_name)
        .expect("explicit non-global tenant_id is required for entity IDs")
}

pub fn try_make_edge_id(
    tenant_id: &str,
    src_id: &str,
    rel: &str,
    dst_id: &str,
) -> Result<String, String> {
    let t = require_explicit_entity_tenant(tenant_id)?.to_ascii_lowercase();
    let mut hasher = Sha256::new();
    let input = format!(
        "{}|{}|{}|{}",
        t,
        src_id.to_ascii_lowercase(),
        rel.to_ascii_lowercase(),
        dst_id.to_ascii_lowercase()
    );
    hasher.update(input.as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

pub fn make_edge_id(tenant_id: &str, src_id: &str, rel: &str, dst_id: &str) -> String {
    try_make_edge_id(tenant_id, src_id, rel, dst_id)
        .expect("explicit non-global tenant_id is required for edge IDs")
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
        normalize_learning_tenant(tenant_id).to_ascii_lowercase(),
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

pub(super) trait IpAddrExt {
    fn from_str_ok(s: &str) -> bool;
}
impl IpAddrExt for IpAddr {
    fn from_str_ok(s: &str) -> bool {
        s.trim().parse::<IpAddr>().is_ok()
    }
}

pub(super) struct GraphBuilder {
    tenant_id: String,
    source: String,
    risk_level: String,
    now: DateTime<Utc>,
    entities: BTreeMap<String, SocEntity>,
    edges: BTreeMap<String, SocEntityEdge>,
}

impl GraphBuilder {
    pub(super) fn try_new(
        tenant_id: &str,
        source: &str,
        risk_level: &str,
        now: DateTime<Utc>,
    ) -> Result<Self, String> {
        Ok(Self {
            tenant_id: require_explicit_entity_tenant(tenant_id)?,
            source: source.to_string(),
            risk_level: risk_level.to_string(),
            now,
            entities: BTreeMap::new(),
            edges: BTreeMap::new(),
        })
    }

    pub(super) fn add_entity(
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

    pub(super) fn add_classified(
        &mut self,
        raw: &str,
        hint: Option<&str>,
    ) -> Option<(EntityKind, String)> {
        let (kind, canon, alias) = classify_entity_value(raw, hint)?;
        let id = self.add_entity(kind, &canon, &canon, alias)?;
        Some((kind, id))
    }

    pub(super) fn add_edge(&mut self, src: &str, rel: RelationKind, dst: &str, evidence: &str) {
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

    pub(super) fn finish(self) -> ExtractedEntityGraph {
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
