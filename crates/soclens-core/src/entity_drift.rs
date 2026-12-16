use crate::entity_map::{EntityKind, RelationKind, SocEntity, SocEntityEdge};
use crate::static_context::{StaticContextEntry, StaticContextKind};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SuggestionKind {
    UnmappedEntity,
    IpHostDrift,
    UnexpectedProcess,
    AliasMergeCandidate,
}

impl SuggestionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnmappedEntity => "unmapped_entity",
            Self::IpHostDrift => "ip_host_drift",
            Self::UnexpectedProcess => "unexpected_process",
            Self::AliasMergeCandidate => "alias_merge_candidate",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityMappingSuggestion {
    pub suggestion_id: String,
    pub tenant_id: String,
    pub entity_id: String,
    pub entity_type: EntityKind,
    pub entity_name: String,
    pub kind: SuggestionKind,
    pub severity: String,
    pub title: String,
    pub reason: String,
    #[serde(default)]
    pub observed_value: String,
    #[serde(default)]
    pub expected_value: String,
    pub recommended_static_kind: StaticContextKind,
    pub recommended_action: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub fn make_suggestion_id(
    tenant_id: &str,
    entity_id: &str,
    kind: SuggestionKind,
    observed_value: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tenant_id.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"\x00");
    hasher.update(entity_id.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"\x00");
    hasher.update(kind.as_str().as_bytes());
    hasher.update(b"\x00");
    hasher.update(observed_value.trim().to_ascii_lowercase().as_bytes());
    let hex = hex::encode(hasher.finalize());
    format!("sug_{}", &hex[..24])
}

fn entity_matches_static<'a>(
    entity: &SocEntity,
    statics: &'a [StaticContextEntry],
) -> Option<&'a StaticContextEntry> {
    let e_tenant = entity.tenant_id.trim();
    let e_canon = entity.canonical_name.trim();
    let e_short = e_canon.split('.').next().unwrap_or(e_canon);

    statics
        .iter()
        .filter(|s| {
            s.tenant_id.eq_ignore_ascii_case(e_tenant) || s.tenant_id.eq_ignore_ascii_case("global")
        })
        .find(|s| {
            if s.key.eq_ignore_ascii_case(e_canon) || s.key.eq_ignore_ascii_case(e_short) {
                return true;
            }
            if s.aliases
                .iter()
                .any(|a| a.eq_ignore_ascii_case(e_canon) || a.eq_ignore_ascii_case(e_short))
            {
                return true;
            }
            if entity.aliases.iter().any(|ea| {
                s.key.eq_ignore_ascii_case(ea)
                    || s.aliases.iter().any(|sa| sa.eq_ignore_ascii_case(ea))
            }) {
                return true;
            }
            if entity.entity_type == EntityKind::Ip
                && s.expected_ips
                    .iter()
                    .any(|ip| ip.eq_ignore_ascii_case(e_canon))
            {
                return true;
            }
            if entity.entity_type == EntityKind::Process
                && (s
                    .expected_processes
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(e_canon))
                    || (s.kind == StaticContextKind::AuthorizedTool
                        && s.key.eq_ignore_ascii_case(e_canon)))
            {
                return true;
            }
            false
        })
}

/// Reconcile observed entities & edges against curated Static Reference Context (Splunk ES A&I style).
/// Updates each entity's `priority`, `category_tags`, `bunit`, `owner`, and `mapping_status`,
/// and emits deterministic drift/unmapped suggestions WITHOUT mutating `soc_learnings` or `soc_static_context`.
pub fn reconcile_entities_and_detect_drift(
    entities: &mut [SocEntity],
    edges: &[SocEntityEdge],
    static_entries: &[StaticContextEntry],
) -> Vec<EntityMappingSuggestion> {
    let now = Utc::now();
    let mut suggestions = Vec::new();

    let entity_lookup: HashMap<String, (EntityKind, String, String)> = entities
        .iter()
        .map(|e| {
            (
                e.entity_id.clone(),
                (e.entity_type, e.canonical_name.clone(), e.tenant_id.clone()),
            )
        })
        .collect();

    for entity in entities.iter_mut() {
        let Some(matched) = entity_matches_static(entity, static_entries) else {
            entity.mapping_status = "unmapped".to_string();
            let high_signal_kind = matches!(
                entity.entity_type,
                EntityKind::Host
                    | EntityKind::Ip
                    | EntityKind::User
                    | EntityKind::ServiceAccount
                    | EntityKind::Process
            );
            if high_signal_kind && entity.sighting_count >= 1 {
                let rec_kind = if entity.entity_type == EntityKind::Process {
                    StaticContextKind::AuthorizedTool
                } else {
                    StaticContextKind::AssetIdentity
                };
                suggestions.push(EntityMappingSuggestion {
                    suggestion_id: make_suggestion_id(
                        &entity.tenant_id,
                        &entity.entity_id,
                        SuggestionKind::UnmappedEntity,
                        &entity.canonical_name,
                    ),
                    tenant_id: entity.tenant_id.clone(),
                    entity_id: entity.entity_id.clone(),
                    entity_type: entity.entity_type,
                    entity_name: entity.display_name.clone(),
                    kind: SuggestionKind::UnmappedEntity,
                    severity: if entity.sighting_count >= 3 {
                        "medium".into()
                    } else {
                        "low".into()
                    },
                    title: format!(
                        "Unmapped {}: {}",
                        entity.entity_type.as_str(),
                        entity.display_name
                    ),
                    reason: format!(
                        "Observed {} time(s) in tenant `{}` with no Static Reference Context record.",
                        entity.sighting_count, entity.tenant_id
                    ),
                    observed_value: entity.canonical_name.clone(),
                    expected_value: String::new(),
                    recommended_static_kind: rec_kind,
                    recommended_action: "Map to Static Context or Teach AI Lesson if authorized.".into(),
                    status: "open".into(),
                    created_at: now,
                    updated_at: now,
                });
            }
            continue;
        };

        // Enrich entity with Splunk ES Asset & Identity metadata
        if !matched.priority.eq_ignore_ascii_case("unknown") && !matched.priority.is_empty() {
            entity.priority = matched.priority.clone();
        }
        if !matched.category_tags.is_empty() {
            let mut tags: BTreeSet<String> = entity.category_tags.iter().cloned().collect();
            tags.extend(matched.category_tags.iter().cloned());
            entity.category_tags = tags.into_iter().collect();
        }
        if !matched.bunit.is_empty() {
            entity.bunit = matched.bunit.clone();
        }
        if !matched.owner.is_empty() {
            entity.owner = matched.owner.clone();
        }

        let mut drifted = false;

        // Check IP-to-Host drift & Unexpected Process drift along outgoing edges
        for edge in edges {
            if edge.src_entity_id != entity.entity_id
                || !edge.tenant_id.eq_ignore_ascii_case(&entity.tenant_id)
            {
                continue;
            }
            let Some((dst_kind, dst_name, _)) = entity_lookup.get(&edge.dst_entity_id) else {
                continue;
            };
            if edge.rel_type == RelationKind::UsesIp.as_str()
                && *dst_kind == EntityKind::Ip
                && !matched.expected_ips.is_empty()
                && !matched
                    .expected_ips
                    .iter()
                    .any(|ip| ip.eq_ignore_ascii_case(dst_name))
            {
                drifted = true;
                suggestions.push(EntityMappingSuggestion {
                    suggestion_id: make_suggestion_id(
                        &entity.tenant_id,
                        &entity.entity_id,
                        SuggestionKind::IpHostDrift,
                        dst_name,
                    ),
                    tenant_id: entity.tenant_id.clone(),
                    entity_id: entity.entity_id.clone(),
                    entity_type: entity.entity_type,
                    entity_name: entity.display_name.clone(),
                    kind: SuggestionKind::IpHostDrift,
                    severity: "high".into(),
                    title: format!("IP Drift on {}: observed {}", entity.display_name, dst_name),
                    reason: format!(
                        "Static Asset `{}` expects IP(s) [{}], but findings observed `{}`.",
                        matched.key,
                        matched.expected_ips.join(", "),
                        dst_name
                    ),
                    observed_value: dst_name.clone(),
                    expected_value: matched.expected_ips.join(", "),
                    recommended_static_kind: StaticContextKind::AssetIdentity,
                    recommended_action:
                        "Verify DHCP/NAT change and update expected_ips, or investigate lateral spoofing."
                            .into(),
                    status: "open".into(),
                    created_at: now,
                    updated_at: now,
                });
            }

            if edge.rel_type == RelationKind::RunsProcess.as_str()
                && *dst_kind == EntityKind::Process
                && !matched.expected_processes.is_empty()
                && !matched
                    .expected_processes
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(dst_name))
            {
                drifted = true;
                suggestions.push(EntityMappingSuggestion {
                    suggestion_id: make_suggestion_id(
                        &entity.tenant_id,
                        &entity.entity_id,
                        SuggestionKind::UnexpectedProcess,
                        dst_name,
                    ),
                    tenant_id: entity.tenant_id.clone(),
                    entity_id: entity.entity_id.clone(),
                    entity_type: entity.entity_type,
                    entity_name: entity.display_name.clone(),
                    kind: SuggestionKind::UnexpectedProcess,
                    severity: "high".into(),
                    title: format!(
                        "Unexpected Process on {}: {}",
                        entity.display_name, dst_name
                    ),
                    reason: format!(
                        "Static Asset `{}` expects processes [{}], but findings observed `{}`.",
                        matched.key,
                        matched.expected_processes.join(", "),
                        dst_name
                    ),
                    observed_value: dst_name.clone(),
                    expected_value: matched.expected_processes.join(", "),
                    recommended_static_kind: StaticContextKind::AssetIdentity,
                    recommended_action:
                        "Confirm if process is authorized maintenance or malicious execution."
                            .into(),
                    status: "open".into(),
                    created_at: now,
                    updated_at: now,
                });
            }
        }

        entity.mapping_status = if drifted {
            "drifted".to_string()
        } else {
            "verified".to_string()
        };
    }

    // Detect alias merge candidates within each tenant (e.g., short hostname `ws-01` & FQDN `ws-01.corp.example`)
    let mut by_stem: HashMap<(String, EntityKind, String), Vec<&SocEntity>> = HashMap::new();
    for e in entities.iter() {
        if !matches!(e.entity_type, EntityKind::Host | EntityKind::User) {
            continue;
        }
        let stem = if e.entity_type == EntityKind::Host {
            e.canonical_name
                .split('.')
                .next()
                .unwrap_or(&e.canonical_name)
                .to_ascii_lowercase()
        } else {
            e.canonical_name
                .split('@')
                .next()
                .unwrap_or(&e.canonical_name)
                .to_ascii_lowercase()
        };
        if stem.len() >= 2 {
            by_stem
                .entry((e.tenant_id.to_ascii_lowercase(), e.entity_type, stem))
                .or_default()
                .push(e);
        }
    }
    for ((_, _, stem), group) in by_stem {
        if group.len() > 1 {
            let primary = group[0];
            let names: Vec<String> = group.iter().map(|g| g.canonical_name.clone()).collect();
            suggestions.push(EntityMappingSuggestion {
                suggestion_id: make_suggestion_id(
                    &primary.tenant_id,
                    &primary.entity_id,
                    SuggestionKind::AliasMergeCandidate,
                    &stem,
                ),
                tenant_id: primary.tenant_id.clone(),
                entity_id: primary.entity_id.clone(),
                entity_type: primary.entity_type,
                entity_name: primary.display_name.clone(),
                kind: SuggestionKind::AliasMergeCandidate,
                severity: "low".into(),
                title: format!("Alias Merge Candidate: {}", names.join(" / ")),
                reason: format!(
                    "Multiple {} entities share stem `{}` in tenant `{}`.",
                    primary.entity_type.as_str(),
                    stem,
                    primary.tenant_id
                ),
                observed_value: names.join(", "),
                expected_value: stem,
                recommended_static_kind: StaticContextKind::AssetIdentity,
                recommended_action:
                    "Map canonical record with aliases in Static Reference Context.".into(),
                status: "open".into(),
                created_at: now,
                updated_at: now,
            });
        }
    }

    suggestions
}
