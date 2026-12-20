//! Dual-backend batched alert ingestion, in-memory entity/edge pre-merge, and
//! transactional entity suggestion upsert/pruning.

use crate::perf::pool_config::begin_immediate_sqlite;
use crate::perf::BatchIngestReport;
use crate::queue_notes_merge::{merge_and_dedupe_notes, parse_notes_json};
use crate::queue_repo::SQLITE_UPSERT_QUEUE_ITEM_SQL;
use crate::{DbPool, StorageError};
use chrono::{DateTime, Utc};
use soclens_core::entity_drift::EntityMappingSuggestion;
use soclens_core::entity_map::{EntityKind, SocEntity, SocEntityEdge};
use soclens_core::{AlertNote, AlertQueueItem};
use sqlx::{Postgres, QueryBuilder, Row, Sqlite, Transaction};
use std::collections::{BTreeSet, HashMap, HashSet};

pub const PG_CHUNK_SIZE: usize = 250;
pub const SQLITE_CHUNK_SIZE: usize = 250;

pub const PG_UPSERT_QUEUE_ITEMS_UNNEST_SQL: &str = concat!(
    "INSERT INTO queue_items (id,workspace_id,source,external_id,title,severity,status,disposition,assignee,tenant_id,entities_json,summary,raw_json,occurred_at,updated_at,unread,source_label,source_category,ai_triage_json,evidence_json,closeout_note,closed_at,closed_by,fingerprint,status_label,disposition_label,notes_json,instance_id,instance_name) SELECT * FROM UNNEST($1::text[],$2::text[],$3::text[],$4::text[],$5::text[],$6::text[],$7::text[],$8::text[],$9::text[],$10::text[],$11::text[],$12::text[],$13::text[],$14::text[],$15::text[],$16::int4[],$17::text[],$18::text[],$19::text[],$20::text[],$21::text[],$22::text[],$23::text[],$24::text[],$25::text[],$26::text[],$27::text[],$28::text[],$29::text[]) ",
    "ON CONFLICT(id) DO UPDATE SET source=EXCLUDED.source,title=EXCLUDED.title,status=CASE WHEN queue_items.closed_at IS NOT NULL AND LOWER(TRIM(EXCLUDED.status)) IN ('new','open','active','acknowledged','unassigned','0','1') THEN queue_items.status ELSE EXCLUDED.status END,disposition=CASE WHEN LOWER(TRIM(EXCLUDED.disposition)) NOT IN ('','undetermined') THEN EXCLUDED.disposition ELSE queue_items.disposition END,assignee=CASE WHEN EXCLUDED.assignee <> '' THEN EXCLUDED.assignee ELSE queue_items.assignee END,",
    "severity=EXCLUDED.severity,entities_json=EXCLUDED.entities_json,summary=EXCLUDED.summary,raw_json=EXCLUDED.raw_json,updated_at=EXCLUDED.updated_at,unread=EXCLUDED.unread,source_label=CASE WHEN EXCLUDED.source_label <> '' THEN EXCLUDED.source_label ELSE queue_items.source_label END,source_category=CASE WHEN EXCLUDED.source_category <> '' THEN EXCLUDED.source_category ELSE queue_items.source_category END,ai_triage_json=CASE WHEN EXCLUDED.ai_triage_json <> '' THEN EXCLUDED.ai_triage_json ELSE queue_items.ai_triage_json END,evidence_json=CASE WHEN EXCLUDED.evidence_json <> '' THEN EXCLUDED.evidence_json ELSE queue_items.evidence_json END,closeout_note=CASE WHEN EXCLUDED.closeout_note <> '' THEN EXCLUDED.closeout_note ELSE queue_items.closeout_note END,closed_at=CASE WHEN EXCLUDED.closed_at IS NULL AND LOWER(TRIM(EXCLUDED.status)) IN ('in_progress','in-progress','in progress','2','reopened') THEN NULL ELSE COALESCE(EXCLUDED.closed_at,queue_items.closed_at) END,closed_by=CASE WHEN EXCLUDED.closed_at IS NULL AND LOWER(TRIM(EXCLUDED.status)) IN ('in_progress','in-progress','in progress','2','reopened') THEN NULL ELSE COALESCE(EXCLUDED.closed_by,queue_items.closed_by) END,fingerprint=CASE WHEN EXCLUDED.fingerprint <> '' THEN EXCLUDED.fingerprint ELSE queue_items.fingerprint END,status_label=CASE WHEN queue_items.closed_at IS NOT NULL AND LOWER(TRIM(EXCLUDED.status)) IN ('new','open','active','acknowledged','unassigned','0','1') THEN queue_items.status_label WHEN EXCLUDED.status_label <> '' THEN EXCLUDED.status_label WHEN LOWER(TRIM(EXCLUDED.status)) = LOWER(TRIM(queue_items.status)) THEN queue_items.status_label ELSE EXCLUDED.status_label END,disposition_label=CASE WHEN LOWER(TRIM(EXCLUDED.disposition)) NOT IN ('','undetermined') AND EXCLUDED.disposition_label <> '' THEN EXCLUDED.disposition_label ELSE queue_items.disposition_label END,notes_json=CASE WHEN EXCLUDED.notes_json <> '' AND EXCLUDED.notes_json <> '[]' THEN EXCLUDED.notes_json ELSE queue_items.notes_json END,instance_id=CASE WHEN EXCLUDED.instance_id <> '' THEN EXCLUDED.instance_id ELSE queue_items.instance_id END,instance_name=CASE WHEN EXCLUDED.instance_name <> '' THEN EXCLUDED.instance_name ELSE queue_items.instance_name END"
);
pub const PG_UPSERT_QUEUE_ITEMS_CLEAR_ASSIGNEE_UNNEST_SQL: &str = concat!(
    "INSERT INTO queue_items (id,workspace_id,source,external_id,title,severity,status,disposition,assignee,tenant_id,entities_json,summary,raw_json,occurred_at,updated_at,unread,source_label,source_category,ai_triage_json,evidence_json,closeout_note,closed_at,closed_by,fingerprint,status_label,disposition_label,notes_json,instance_id,instance_name) SELECT * FROM UNNEST($1::text[],$2::text[],$3::text[],$4::text[],$5::text[],$6::text[],$7::text[],$8::text[],$9::text[],$10::text[],$11::text[],$12::text[],$13::text[],$14::text[],$15::text[],$16::int4[],$17::text[],$18::text[],$19::text[],$20::text[],$21::text[],$22::text[],$23::text[],$24::text[],$25::text[],$26::text[],$27::text[],$28::text[],$29::text[]) ",
    "ON CONFLICT(id) DO UPDATE SET source=EXCLUDED.source,title=EXCLUDED.title,status=CASE WHEN queue_items.closed_at IS NOT NULL AND LOWER(TRIM(EXCLUDED.status)) IN ('new','open','active','acknowledged','unassigned','0','1') THEN queue_items.status ELSE EXCLUDED.status END,disposition=CASE WHEN LOWER(TRIM(EXCLUDED.disposition)) NOT IN ('','undetermined') THEN EXCLUDED.disposition ELSE queue_items.disposition END,assignee=EXCLUDED.assignee,",
    "severity=EXCLUDED.severity,entities_json=EXCLUDED.entities_json,summary=EXCLUDED.summary,raw_json=EXCLUDED.raw_json,updated_at=EXCLUDED.updated_at,unread=EXCLUDED.unread,source_label=CASE WHEN EXCLUDED.source_label <> '' THEN EXCLUDED.source_label ELSE queue_items.source_label END,source_category=CASE WHEN EXCLUDED.source_category <> '' THEN EXCLUDED.source_category ELSE queue_items.source_category END,ai_triage_json=CASE WHEN EXCLUDED.ai_triage_json <> '' THEN EXCLUDED.ai_triage_json ELSE queue_items.ai_triage_json END,evidence_json=CASE WHEN EXCLUDED.evidence_json <> '' THEN EXCLUDED.evidence_json ELSE queue_items.evidence_json END,closeout_note=CASE WHEN EXCLUDED.closeout_note <> '' THEN EXCLUDED.closeout_note ELSE queue_items.closeout_note END,closed_at=CASE WHEN EXCLUDED.closed_at IS NULL AND LOWER(TRIM(EXCLUDED.status)) IN ('in_progress','in-progress','in progress','2','reopened') THEN NULL ELSE COALESCE(EXCLUDED.closed_at,queue_items.closed_at) END,closed_by=CASE WHEN EXCLUDED.closed_at IS NULL AND LOWER(TRIM(EXCLUDED.status)) IN ('in_progress','in-progress','in progress','2','reopened') THEN NULL ELSE COALESCE(EXCLUDED.closed_by,queue_items.closed_by) END,fingerprint=CASE WHEN EXCLUDED.fingerprint <> '' THEN EXCLUDED.fingerprint ELSE queue_items.fingerprint END,status_label=CASE WHEN queue_items.closed_at IS NOT NULL AND LOWER(TRIM(EXCLUDED.status)) IN ('new','open','active','acknowledged','unassigned','0','1') THEN queue_items.status_label WHEN EXCLUDED.status_label <> '' THEN EXCLUDED.status_label WHEN LOWER(TRIM(EXCLUDED.status)) = LOWER(TRIM(queue_items.status)) THEN queue_items.status_label ELSE EXCLUDED.status_label END,disposition_label=CASE WHEN LOWER(TRIM(EXCLUDED.disposition)) NOT IN ('','undetermined') AND EXCLUDED.disposition_label <> '' THEN EXCLUDED.disposition_label ELSE queue_items.disposition_label END,notes_json=CASE WHEN EXCLUDED.notes_json <> '' AND EXCLUDED.notes_json <> '[]' THEN EXCLUDED.notes_json ELSE queue_items.notes_json END,instance_id=CASE WHEN EXCLUDED.instance_id <> '' THEN EXCLUDED.instance_id ELSE queue_items.instance_id END,instance_name=CASE WHEN EXCLUDED.instance_name <> '' THEN EXCLUDED.instance_name ELSE queue_items.instance_name END"
);
pub const PG_UPSERT_ENTITIES_UNNEST_SQL: &str = "INSERT INTO soc_entities (entity_id,entity_type,canonical_name,display_name,tenant_id,aliases_json,attributes_json,source,confidence,sighting_count,risk_level,priority,category_tags_json,bunit,owner,mapping_status,source_platforms_json,first_seen_at,last_seen_at) SELECT * FROM UNNEST($1::text[],$2::text[],$3::text[],$4::text[],$5::text[],$6::text[],$7::text[],$8::text[],$9::float8[],$10::bigint[],$11::text[],$12::text[],$13::text[],$14::text[],$15::text[],$16::text[],$17::text[],$18::text[],$19::text[]) ON CONFLICT(entity_id) DO UPDATE SET aliases_json=EXCLUDED.aliases_json,sighting_count=EXCLUDED.sighting_count,risk_level=EXCLUDED.risk_level,priority=EXCLUDED.priority,category_tags_json=EXCLUDED.category_tags_json,bunit=EXCLUDED.bunit,owner=EXCLUDED.owner,mapping_status=EXCLUDED.mapping_status,source_platforms_json=EXCLUDED.source_platforms_json,first_seen_at=EXCLUDED.first_seen_at,last_seen_at=EXCLUDED.last_seen_at,confidence=GREATEST(soc_entities.confidence,EXCLUDED.confidence)";
pub const PG_UPSERT_EDGES_UNNEST_SQL: &str = "INSERT INTO soc_entity_edges (edge_id,src_entity_id,rel_type,dst_entity_id,tenant_id,source,evidence_summary,confidence,observation_count,first_seen_at,last_seen_at) SELECT * FROM UNNEST($1::text[],$2::text[],$3::text[],$4::text[],$5::text[],$6::text[],$7::text[],$8::float8[],$9::bigint[],$10::text[],$11::text[]) ON CONFLICT(edge_id) DO UPDATE SET observation_count=soc_entity_edges.observation_count+EXCLUDED.observation_count,first_seen_at=CASE WHEN EXCLUDED.first_seen_at < soc_entity_edges.first_seen_at THEN EXCLUDED.first_seen_at ELSE soc_entity_edges.first_seen_at END,last_seen_at=CASE WHEN EXCLUDED.last_seen_at > soc_entity_edges.last_seen_at THEN EXCLUDED.last_seen_at ELSE soc_entity_edges.last_seen_at END,confidence=GREATEST(soc_entity_edges.confidence,EXCLUDED.confidence),evidence_summary=CASE WHEN EXCLUDED.evidence_summary <> '' THEN EXCLUDED.evidence_summary ELSE soc_entity_edges.evidence_summary END";
pub const PG_UPSERT_ALERT_ENTITIES_UNNEST_SQL: &str = "INSERT INTO alert_entities (alert_id,tenant_id,entity_value,entity_lower) SELECT * FROM UNNEST($1::text[],$2::text[],$3::text[],$4::text[]) ON CONFLICT (alert_id,entity_lower) DO NOTHING";
pub const PG_UPSERT_SUGGESTIONS_UNNEST_SQL: &str = "INSERT INTO soc_entity_suggestions (suggestion_id,tenant_id,entity_id,entity_type,entity_name,kind,severity,title,reason,observed_value,expected_value,recommended_static_kind,recommended_action,status,created_at,updated_at) SELECT * FROM UNNEST($1::text[],$2::text[],$3::text[],$4::text[],$5::text[],$6::text[],$7::text[],$8::text[],$9::text[],$10::text[],$11::text[],$12::text[],$13::text[],$14::text[],$15::text[],$16::text[]) ON CONFLICT(suggestion_id) DO UPDATE SET title=EXCLUDED.title,reason=EXCLUDED.reason,severity=EXCLUDED.severity,expected_value=EXCLUDED.expected_value,updated_at=EXCLUDED.updated_at";
pub const PG_SELECT_QUEUE_NOTES_BATCH_SQL: &str =
    "SELECT id, tenant_id, notes_json FROM queue_items WHERE id = ANY($1::text[]) FOR UPDATE";
pub const PG_SELECT_ENTITY_TENANTS_SQL: &str = "SELECT entity_id,entity_type,canonical_name,display_name,tenant_id,aliases_json,attributes_json,source,confidence,sighting_count,risk_level,priority,category_tags_json,bunit,owner,mapping_status,source_platforms_json,first_seen_at,last_seen_at FROM soc_entities WHERE entity_id = ANY($1::text[]) FOR UPDATE";
pub const PG_SELECT_EDGE_TENANTS_SQL: &str =
    "SELECT edge_id, tenant_id FROM soc_entity_edges WHERE edge_id = ANY($1::text[]) FOR UPDATE";
pub const PG_SELECT_SUGGESTION_TENANTS_SQL: &str = "SELECT suggestion_id, tenant_id FROM soc_entity_suggestions WHERE suggestion_id = ANY($1::text[]) FOR UPDATE";
pub const PG_DELETE_ALERT_ENTITIES_BY_ALERT_IDS_SQL: &str =
    "DELETE FROM alert_entities WHERE alert_id = ANY($1::text[])";
pub const PG_DELETE_SUGGESTIONS_BY_IDS_SQL: &str =
    "DELETE FROM soc_entity_suggestions WHERE suggestion_id = ANY($1::text[])";

const SQLITE_UPSERT_ENTITY_SQL: &str = "INSERT INTO soc_entities (entity_id,entity_type,canonical_name,display_name,tenant_id,aliases_json,attributes_json,source,confidence,sighting_count,risk_level,priority,category_tags_json,bunit,owner,mapping_status,source_platforms_json,first_seen_at,last_seen_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19) ON CONFLICT(entity_id) DO UPDATE SET aliases_json=excluded.aliases_json,sighting_count=excluded.sighting_count,risk_level=excluded.risk_level,priority=excluded.priority,category_tags_json=excluded.category_tags_json,bunit=excluded.bunit,owner=excluded.owner,mapping_status=excluded.mapping_status,source_platforms_json=excluded.source_platforms_json,first_seen_at=excluded.first_seen_at,last_seen_at=excluded.last_seen_at,confidence=MAX(soc_entities.confidence,excluded.confidence)";
pub(crate) const SQLITE_UPSERT_EDGE_SQL: &str = "INSERT INTO soc_entity_edges (edge_id,src_entity_id,rel_type,dst_entity_id,tenant_id,source,evidence_summary,confidence,observation_count,first_seen_at,last_seen_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11) ON CONFLICT(edge_id) DO UPDATE SET observation_count=soc_entity_edges.observation_count+excluded.observation_count,first_seen_at=CASE WHEN excluded.first_seen_at < soc_entity_edges.first_seen_at THEN excluded.first_seen_at ELSE soc_entity_edges.first_seen_at END,last_seen_at=CASE WHEN excluded.last_seen_at > soc_entity_edges.last_seen_at THEN excluded.last_seen_at ELSE soc_entity_edges.last_seen_at END,confidence=MAX(soc_entity_edges.confidence,excluded.confidence),evidence_summary=CASE WHEN excluded.evidence_summary <> '' THEN excluded.evidence_summary ELSE soc_entity_edges.evidence_summary END";
const SQLITE_UPSERT_SUGGESTION_SQL: &str = "INSERT INTO soc_entity_suggestions (suggestion_id,tenant_id,entity_id,entity_type,entity_name,kind,severity,title,reason,observed_value,expected_value,recommended_static_kind,recommended_action,status,created_at,updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16) ON CONFLICT(suggestion_id) DO UPDATE SET title=excluded.title,reason=excluded.reason,severity=excluded.severity,expected_value=excluded.expected_value,updated_at=excluded.updated_at";
const SQLITE_SELECT_ENTITIES_PREFIX: &str = "SELECT entity_id,entity_type,canonical_name,display_name,tenant_id,aliases_json,attributes_json,source,confidence,sighting_count,risk_level,priority,category_tags_json,bunit,owner,mapping_status,source_platforms_json,first_seen_at,last_seen_at FROM soc_entities WHERE entity_id IN (";

pub enum StorageTx<'t, 'c> {
    Sqlite(&'t mut Transaction<'c, Sqlite>),
    Postgres(&'t mut Transaction<'c, Postgres>),
}

/// Select the parameterized PostgreSQL `UNNEST` upsert statement matching `clear_empty_assignee`.
pub fn build_pg_upsert_queue_items_sql(clear_empty_assignee: bool) -> &'static str {
    if clear_empty_assignee {
        PG_UPSERT_QUEUE_ITEMS_CLEAR_ASSIGNEE_UNNEST_SQL
    } else {
        PG_UPSERT_QUEUE_ITEMS_UNNEST_SQL
    }
}

pub(crate) fn norm_tenant(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("global") {
        "global".into()
    } else {
        t.to_lowercase()
    }
}
fn check_tid(prev: &str, inc: &str, kind: &str, id: &str) -> Result<(), StorageError> {
    if norm_tenant(prev) != norm_tenant(inc) {
        return Err(StorageError::Validation(format!(
            "Cross-tenant {kind} collision rejected for `{id}`"
        )));
    }
    Ok(())
}
pub(crate) fn check_batch_item_tenants(
    items: &[AlertQueueItem],
) -> Result<HashMap<&str, &str>, StorageError> {
    let mut expected: HashMap<&str, &str> = HashMap::with_capacity(items.len());
    for item in items {
        if let Some(prev) = expected.insert(item.id.as_str(), item.tenant_id.as_str()) {
            check_tid(prev, &item.tenant_id, "queue_items.id", &item.id)?;
        }
    }
    Ok(expected)
}
fn risk_rank(r: &str) -> u8 {
    match r.trim().to_ascii_lowercase().as_str() {
        "malicious" => 4,
        "suspicious" => 3,
        "benign" => 2,
        _ => 1,
    }
}
fn max_conf(a: f64, b: f64) -> f64 {
    match (a.is_finite(), b.is_finite()) {
        (true, true) => a.max(b),
        (true, false) => a,
        (false, true) => b,
        _ => 0.0,
    }
}
fn union_ne(base: Vec<String>, extra: &[String]) -> Vec<String> {
    let mut s: BTreeSet<String> = base.into_iter().filter(|x| !x.trim().is_empty()).collect();
    s.extend(extra.iter().filter(|x| !x.trim().is_empty()).cloned());
    s.into_iter().collect()
}
fn parse_dt(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}
fn opt_s(r: &str) -> String {
    r.to_string()
}

fn merge_entity_pair(mut p: SocEntity, i: &SocEntity) -> Result<SocEntity, StorageError> {
    check_tid(&p.tenant_id, &i.tenant_id, "entity_id", &i.entity_id)?;
    p.aliases = union_ne(p.aliases, &i.aliases);
    p.category_tags = union_ne(p.category_tags, &i.category_tags);
    p.source_platforms = union_ne(p.source_platforms, &i.source_platforms);
    if risk_rank(&i.risk_level) >= risk_rank(&p.risk_level) {
        p.risk_level.clone_from(&i.risk_level);
    }
    p.sighting_count = p
        .sighting_count
        .max(1)
        .saturating_add(i.sighting_count.max(1));
    if !i.priority.is_empty() && !i.priority.eq_ignore_ascii_case("unknown") {
        p.priority.clone_from(&i.priority);
    } else if p.priority.is_empty() {
        p.priority = "unknown".into();
    }
    if !i.bunit.is_empty() {
        p.bunit.clone_from(&i.bunit);
    }
    if !i.owner.is_empty() {
        p.owner.clone_from(&i.owner);
    }
    if !i.mapping_status.is_empty() && !i.mapping_status.eq_ignore_ascii_case("unmapped") {
        p.mapping_status.clone_from(&i.mapping_status);
    } else if p.mapping_status.is_empty() {
        p.mapping_status = "unmapped".into();
    }
    p.confidence = max_conf(p.confidence, i.confidence);
    p.first_seen_at = p.first_seen_at.min(i.first_seen_at);
    p.last_seen_at = p.last_seen_at.max(i.last_seen_at);
    Ok(p)
}

fn norm_entity(mut e: SocEntity) -> SocEntity {
    e.sighting_count = e.sighting_count.max(1);
    e.confidence = if e.confidence.is_finite() {
        e.confidence
    } else {
        0.0
    };
    if e.priority.is_empty() {
        e.priority = "unknown".into();
    }
    if e.mapping_status.is_empty() {
        e.mapping_status = "unmapped".into();
    }
    e.aliases = union_ne(e.aliases, &[]);
    e.category_tags = union_ne(e.category_tags, &[]);
    e.source_platforms = union_ne(e.source_platforms, &[]);
    e
}

/// Deduplicate and merge entities/edges in memory, failing closed on cross-tenant ID collisions.
pub fn pre_merge_entities_and_edges(
    entities: &[SocEntity],
    edges: &[SocEntityEdge],
) -> Result<(Vec<SocEntity>, Vec<SocEntityEdge>), StorageError> {
    let mut e_idx = HashMap::with_capacity(entities.len());
    let mut out_e = Vec::with_capacity(entities.len());
    for e in entities {
        if let Some(&i) = e_idx.get(&e.entity_id) {
            let prev = std::mem::replace(&mut out_e[i], norm_entity(e.clone()));
            out_e[i] = merge_entity_pair(prev, e)?;
        } else {
            e_idx.insert(e.entity_id.clone(), out_e.len());
            out_e.push(norm_entity(e.clone()));
        }
    }
    let mut d_idx: HashMap<String, usize> = HashMap::with_capacity(edges.len());
    let mut out_d: Vec<SocEntityEdge> = Vec::with_capacity(edges.len());
    for d in edges {
        if let Some(&i) = d_idx.get(&d.edge_id) {
            let p = &mut out_d[i];
            check_tid(&p.tenant_id, &d.tenant_id, "edge_id", &d.edge_id)?;
            p.observation_count = p
                .observation_count
                .max(1)
                .saturating_add(d.observation_count.max(1));
            p.confidence = max_conf(p.confidence, d.confidence);
            p.first_seen_at = p.first_seen_at.min(d.first_seen_at);
            p.last_seen_at = p.last_seen_at.max(d.last_seen_at);
            if !d.evidence_summary.is_empty() {
                p.evidence_summary.clone_from(&d.evidence_summary);
            }
        } else {
            let mut n = d.clone();
            n.observation_count = n.observation_count.max(1);
            n.confidence = if n.confidence.is_finite() {
                n.confidence
            } else {
                0.0
            };
            d_idx.insert(n.edge_id.clone(), out_d.len());
            out_d.push(n);
        }
    }
    Ok((out_e, out_d))
}

#[derive(Clone)]
enum Cell {
    Txt(String),
    Opt(Option<String>),
    I32(i32),
    I64(i64),
    F64(f64),
}

#[inline]
fn t(s: impl Into<String>) -> Cell {
    Cell::Txt(s.into())
}

struct PreparedItem {
    id: String,
    clear_asg: bool,
    cols: [Cell; 29],
    links: Vec<[String; 4]>,
}

fn has_empty_elastic_assignees(raw: &serde_json::Value) -> bool {
    raw.pointer("/kibana/alert/workflow_assignee_ids")
        .or_else(|| raw.get("kibana.alert.workflow_assignee_ids"))
        .or_else(|| raw.get("workflow_assignee_ids"))
        .and_then(serde_json::Value::as_array)
        .is_some_and(Vec::is_empty)
}

fn prepare_items(
    items: &[AlertQueueItem],
    nm: &mut HashMap<String, Vec<AlertNote>>,
) -> Result<Vec<PreparedItem>, StorageError> {
    let mut out = Vec::with_capacity(items.len());
    for it in items {
        let notes = if it.notes.is_empty() {
            "[]".into()
        } else {
            let merged =
                merge_and_dedupe_notes(&it.notes, nm.get(&it.id).map_or(&[], Vec::as_slice));
            let json = serde_json::to_string(&merged)?;
            nm.insert(it.id.clone(), merged);
            json
        };
        let ntid = norm_tenant(&it.tenant_id);
        let mut seen = HashSet::with_capacity(it.entities.len());
        let links = it
            .entities
            .iter()
            .filter_map(|raw| {
                let t = raw.trim();
                let l = t.to_lowercase();
                (!t.is_empty() && seen.insert(l.clone()))
                    .then(|| [it.id.clone(), ntid.clone(), t.into(), l])
            })
            .collect();
        let sl = if it.source_label.trim().is_empty() {
            it.source.default_display_label()
        } else {
            it.source_label.trim().into()
        };
        let sc = if it.source_category.trim().is_empty() {
            it.source.default_category()
        } else {
            it.source_category.trim()
        };
        let tri = it
            .ai_triage
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?
            .unwrap_or_default();
        let ev = it
            .evidence
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?
            .unwrap_or_default();
        let cb = it
            .closed_by
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(opt_s);
        let cols = [
            t(&it.id),
            t(&it.workspace_id),
            t(it.source.as_str()),
            t(&it.external_id),
            t(&it.title),
            t(&it.severity),
            t(&it.status),
            t(&it.disposition),
            t(&it.assignee),
            t(&it.tenant_id),
            t(serde_json::to_string(&it.entities)?),
            t(&it.summary),
            t(serde_json::to_string(&it.raw_json)?),
            t(it.occurred_at.to_rfc3339()),
            t(it.updated_at.to_rfc3339()),
            Cell::I32(i32::from(it.unread)),
            t(sl),
            t(sc),
            t(tri),
            t(ev),
            t(&it.closeout_note),
            Cell::Opt(it.closed_at.map(|d| d.to_rfc3339())),
            Cell::Opt(cb),
            t(&it.fingerprint),
            t(&it.status_label),
            t(&it.disposition_label),
            t(notes),
            t(it.instance_id.trim()),
            t(it.instance_name.trim()),
        ];
        out.push(PreparedItem {
            id: it.id.clone(),
            clear_asg: it.assignee.trim().is_empty() && has_empty_elastic_assignees(&it.raw_json),
            cols,
            links,
        });
    }
    Ok(out)
}

fn bind_sqlite_cells<'q>(
    mut q: sqlx::query::Query<'q, Sqlite, sqlx::sqlite::SqliteArguments>,
    cells: &'q [Cell],
) -> sqlx::query::Query<'q, Sqlite, sqlx::sqlite::SqliteArguments> {
    for c in cells {
        q = match c {
            Cell::Txt(v) => q.bind(v),
            Cell::Opt(v) => q.bind(v),
            Cell::I32(v) => q.bind(*v),
            Cell::I64(v) => q.bind(*v),
            Cell::F64(v) => q.bind(*v),
        };
    }
    q
}

async fn exec_pg_matrix(
    tx: &mut Transaction<'_, Postgres>,
    sql: &'static str,
    rows: Vec<Vec<Cell>>,
) -> Result<(), StorageError> {
    let Some(first) = rows.first() else {
        return Ok(());
    };
    macro_rules! bind_col {
        ($q:expr, $i:expr, $var:ident, $e:expr) => {
            $q.bind(
                rows.iter()
                    .map(|r| match &r[$i] {
                        Cell::$var(v) => $e(v),
                        _ => unreachable!(),
                    })
                    .collect::<Vec<_>>(),
            )
        };
    }
    let mut q = sqlx::query(sql);
    for col in 0..first.len() {
        q = match &first[col] {
            Cell::Txt(_) => bind_col!(q, col, Txt, Clone::clone),
            Cell::Opt(_) => bind_col!(q, col, Opt, Clone::clone),
            Cell::I32(_) => bind_col!(q, col, I32, |v: &i32| *v),
            Cell::I64(_) => bind_col!(q, col, I64, |v: &i64| *v),
            Cell::F64(_) => bind_col!(q, col, F64, |v: &f64| *v),
        };
    }
    q.execute(&mut **tx).await?;
    Ok(())
}

fn entity_cells(e: &SocEntity) -> Result<[Cell; 19], StorageError> {
    Ok([
        t(&e.entity_id),
        t(e.entity_type.as_str()),
        t(&e.canonical_name),
        t(&e.display_name),
        t(&e.tenant_id),
        t(serde_json::to_string(&e.aliases)?),
        t(serde_json::to_string(&e.attributes)?),
        t(&e.source),
        Cell::F64(e.confidence),
        Cell::I64(e.sighting_count),
        t(&e.risk_level),
        t(&e.priority),
        t(serde_json::to_string(&e.category_tags)?),
        t(&e.bunit),
        t(&e.owner),
        t(&e.mapping_status),
        t(serde_json::to_string(&e.source_platforms)?),
        t(e.first_seen_at.to_rfc3339()),
        t(e.last_seen_at.to_rfc3339()),
    ])
}

fn edge_cells(e: &SocEntityEdge) -> [Cell; 11] {
    [
        t(&e.edge_id),
        t(&e.src_entity_id),
        t(&e.rel_type),
        t(&e.dst_entity_id),
        t(&e.tenant_id),
        t(&e.source),
        t(&e.evidence_summary),
        Cell::F64(e.confidence),
        Cell::I64(e.observation_count.max(1)),
        t(e.first_seen_at.to_rfc3339()),
        t(e.last_seen_at.to_rfc3339()),
    ]
}

fn suggestion_cells(s: &EntityMappingSuggestion) -> [String; 16] {
    [
        s.suggestion_id.clone(),
        s.tenant_id.clone(),
        s.entity_id.clone(),
        s.entity_type.as_str().into(),
        s.entity_name.clone(),
        s.kind.as_str().into(),
        s.severity.clone(),
        s.title.clone(),
        s.reason.clone(),
        s.observed_value.clone(),
        s.expected_value.clone(),
        s.recommended_static_kind.as_str().into(),
        s.recommended_action.clone(),
        s.status.clone(),
        s.created_at.to_rfc3339(),
        s.updated_at.to_rfc3339(),
    ]
}

fn map_entity_row<R: Row>(r: &R) -> Result<SocEntity, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> f64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let cnt = r
        .try_get::<i64, _>("sighting_count")
        .or_else(|_| r.try_get::<i32, _>("sighting_count").map(i64::from))?;
    Ok(SocEntity {
        entity_id: r.try_get("entity_id")?,
        entity_type: EntityKind::from_str_lossy(&r.try_get::<String, _>("entity_type")?),
        canonical_name: r.try_get("canonical_name")?,
        display_name: r.try_get("display_name")?,
        tenant_id: r.try_get("tenant_id")?,
        aliases: serde_json::from_str(&r.try_get::<String, _>("aliases_json")?).unwrap_or_default(),
        attributes: serde_json::from_str(&r.try_get::<String, _>("attributes_json")?)
            .unwrap_or_else(|_| serde_json::json!({})),
        source: r.try_get("source")?,
        confidence: r.try_get("confidence").unwrap_or(0.85),
        sighting_count: cnt,
        risk_level: r.try_get("risk_level")?,
        priority: r.try_get("priority").unwrap_or_else(|_| "unknown".into()),
        category_tags: serde_json::from_str(
            &r.try_get::<String, _>("category_tags_json")
                .unwrap_or_else(|_| "[]".into()),
        )
        .unwrap_or_default(),
        bunit: r.try_get("bunit").unwrap_or_default(),
        owner: r.try_get("owner").unwrap_or_default(),
        mapping_status: r
            .try_get("mapping_status")
            .unwrap_or_else(|_| "unmapped".into()),
        source_platforms: serde_json::from_str(
            &r.try_get::<String, _>("source_platforms_json")
                .unwrap_or_else(|_| "[]".into()),
        )
        .unwrap_or_default(),
        first_seen_at: parse_dt(&r.try_get::<String, _>("first_seen_at")?),
        last_seen_at: parse_dt(&r.try_get::<String, _>("last_seen_at")?),
    })
}

fn check_tenant_rows<R: Row>(
    rows: &[R],
    id_col: &str,
    kind: &str,
    expected: &HashMap<&str, &str>,
) -> Result<(), StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    for r in rows {
        let (id, tid): (String, String) = (r.try_get(id_col)?, r.try_get("tenant_id")?);
        if let Some(inc) = expected.get(id.as_str()) {
            check_tid(&tid, inc, kind, &id)?;
        }
    }
    Ok(())
}

fn sqlite_in_qb<'a>(prefix: &str, ids: impl IntoIterator<Item = &'a str>) -> QueryBuilder<Sqlite> {
    let mut qb = QueryBuilder::<Sqlite>::new(prefix);
    let mut sep = qb.separated(",");
    for id in ids {
        sep.push_bind(id.to_string());
    }
    sep.push_unseparated(")");
    qb
}

async fn upsert_graph_sqlite(
    tx: &mut Transaction<'_, Sqlite>,
    ents: &[SocEntity],
    edges: &[SocEntityEdge],
) -> Result<(usize, usize), StorageError> {
    let mut existing = HashMap::new();
    for ch in ents.chunks(SQLITE_CHUNK_SIZE) {
        let mut qb = sqlite_in_qb(
            SQLITE_SELECT_ENTITIES_PREFIX,
            ch.iter().map(|e| e.entity_id.as_str()),
        );
        for r in qb.build().fetch_all(&mut **tx).await? {
            let e = map_entity_row(&r)?;
            existing.insert(e.entity_id.clone(), e);
        }
    }
    let resolved = ents
        .iter()
        .map(|e| {
            existing
                .remove(&e.entity_id)
                .map_or_else(|| Ok(e.clone()), |p| merge_entity_pair(p, e))
        })
        .collect::<Result<Vec<_>, _>>()?;
    for e in &resolved {
        bind_sqlite_cells(sqlx::query(SQLITE_UPSERT_ENTITY_SQL), &entity_cells(e)?)
            .execute(&mut **tx)
            .await?;
    }
    for ch in edges.chunks(SQLITE_CHUNK_SIZE) {
        let exp = ch
            .iter()
            .map(|e| (e.edge_id.as_str(), e.tenant_id.as_str()))
            .collect();
        let mut qb = sqlite_in_qb(
            "SELECT edge_id, tenant_id FROM soc_entity_edges WHERE edge_id IN (",
            ch.iter().map(|e| e.edge_id.as_str()),
        );
        let rows = qb.build().fetch_all(&mut **tx).await?;
        check_tenant_rows(&rows, "edge_id", "edge_id", &exp)?;
    }
    for e in edges {
        bind_sqlite_cells(sqlx::query(SQLITE_UPSERT_EDGE_SQL), &edge_cells(e))
            .execute(&mut **tx)
            .await?;
    }
    Ok((resolved.len(), edges.len()))
}

async fn upsert_graph_pg(
    tx: &mut Transaction<'_, Postgres>,
    ents: &[SocEntity],
    edges: &[SocEntityEdge],
) -> Result<(usize, usize), StorageError> {
    let mut existing = HashMap::new();
    for ch in ents.chunks(PG_CHUNK_SIZE) {
        let ids: Vec<String> = ch.iter().map(|e| e.entity_id.clone()).collect();
        for r in sqlx::query(PG_SELECT_ENTITY_TENANTS_SQL)
            .bind(&ids)
            .fetch_all(&mut **tx)
            .await?
        {
            let e = map_entity_row(&r)?;
            existing.insert(e.entity_id.clone(), e);
        }
    }
    let resolved = ents
        .iter()
        .map(|e| {
            existing
                .remove(&e.entity_id)
                .map_or_else(|| Ok(e.clone()), |p| merge_entity_pair(p, e))
        })
        .collect::<Result<Vec<_>, _>>()?;
    for ch in resolved.chunks(PG_CHUNK_SIZE) {
        let rows = ch
            .iter()
            .map(|e| entity_cells(e).map(Vec::from))
            .collect::<Result<Vec<_>, _>>()?;
        exec_pg_matrix(tx, PG_UPSERT_ENTITIES_UNNEST_SQL, rows).await?;
    }
    for ch in edges.chunks(PG_CHUNK_SIZE) {
        let exp = ch
            .iter()
            .map(|e| (e.edge_id.as_str(), e.tenant_id.as_str()))
            .collect();
        let ids: Vec<String> = ch.iter().map(|e| e.edge_id.clone()).collect();
        check_tenant_rows(
            &sqlx::query(PG_SELECT_EDGE_TENANTS_SQL)
                .bind(&ids)
                .fetch_all(&mut **tx)
                .await?,
            "edge_id",
            "edge_id",
            &exp,
        )?;
        let rows = ch.iter().map(|e| Vec::from(edge_cells(e))).collect();
        exec_pg_matrix(tx, PG_UPSERT_EDGES_UNNEST_SQL, rows).await?;
    }
    Ok((resolved.len(), edges.len()))
}

async fn exec_pg_str_matrix(
    tx: &mut Transaction<'_, Postgres>,
    sql: &'static str,
    rows: Vec<Vec<String>>,
) -> Result<(), StorageError> {
    let Some(first) = rows.first() else {
        return Ok(());
    };
    let mut q = sqlx::query(sql);
    for c in 0..first.len() {
        q = q.bind(rows.iter().map(|r| r[c].clone()).collect::<Vec<_>>());
    }
    q.execute(&mut **tx).await?;
    Ok(())
}

async fn exec_pg_queue_group(
    tx: &mut Transaction<'_, Postgres>,
    grp: &[&PreparedItem],
    clear: bool,
) -> Result<(), StorageError> {
    if grp.is_empty() {
        return Ok(());
    }
    let rows = grp.iter().map(|p| p.cols.to_vec()).collect();
    exec_pg_matrix(tx, build_pg_upsert_queue_items_sql(clear), rows).await
}

/// Atomically upsert alerts, normalized `alert_entities` links, and pre-merged entities/edges.
pub async fn upsert_queue_items_and_entities_batch(
    pool: &DbPool,
    items: &[AlertQueueItem],
    entities: &[SocEntity],
    edges: &[SocEntityEdge],
) -> Result<BatchIngestReport, StorageError> {
    if items.is_empty() && entities.is_empty() && edges.is_empty() {
        return Ok(BatchIngestReport::default());
    }
    let (m_ent, m_edge) = pre_merge_entities_and_edges(entities, edges)?;
    let exp_items = check_batch_item_tenants(items)?;
    let all_ids: Vec<&str> = exp_items.keys().copied().collect();
    let note_ids: HashSet<&str> = items
        .iter()
        .filter(|i| !i.notes.is_empty())
        .map(|i| i.id.as_str())
        .collect();
    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = begin_immediate_sqlite(sq).await?;
            let mut nm = HashMap::new();
            for ch in all_ids.chunks(SQLITE_CHUNK_SIZE) {
                let mut qb = sqlite_in_qb(
                    "SELECT id, tenant_id, notes_json FROM queue_items WHERE id IN (",
                    ch.iter().copied(),
                );
                for r in qb.build().fetch_all(&mut *tx).await? {
                    let (id, tid): (String, String) = (r.try_get("id")?, r.try_get("tenant_id")?);
                    if let Some(inc) = exp_items.get(id.as_str()) {
                        check_tid(&tid, inc, "queue_items.id", &id)?;
                    }
                    if note_ids.contains(id.as_str()) {
                        nm.insert(
                            id,
                            parse_notes_json(
                                r.try_get::<Option<String>, _>("notes_json")?.as_deref(),
                            ),
                        );
                    }
                }
            }
            let prep = prepare_items(items, &mut nm)?;
            let mut links_map: HashMap<&str, &[[String; 4]]> = HashMap::with_capacity(prep.len());
            for p in &prep {
                bind_sqlite_cells(sqlx::query(SQLITE_UPSERT_QUEUE_ITEM_SQL), &p.cols)
                    .bind(i32::from(p.clear_asg))
                    .execute(&mut *tx)
                    .await?;
                links_map.insert(&p.id, &p.links);
            }
            let mut links_cnt = 0usize;
            for (aid, links) in links_map {
                sqlx::query("DELETE FROM alert_entities WHERE alert_id = ?1")
                    .bind(aid)
                    .execute(&mut *tx)
                    .await?;
                for l in links {
                    sqlx::query("INSERT OR IGNORE INTO alert_entities (alert_id,tenant_id,entity_value,entity_lower) VALUES (?1,?2,?3,?4)")
                        .bind(&l[0]).bind(&l[1]).bind(&l[2]).bind(&l[3]).execute(&mut *tx).await?;
                    links_cnt += 1;
                }
            }
            let (eu, du) = upsert_graph_sqlite(&mut tx, &m_ent, &m_edge).await?;
            tx.commit().await?;
            Ok(BatchIngestReport {
                alerts_upserted: prep.len(),
                entities_upserted: eu,
                edges_upserted: du,
                alert_entity_links_upserted: links_cnt,
                ..Default::default()
            })
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            let mut nm = HashMap::new();
            for ch in all_ids.chunks(PG_CHUNK_SIZE) {
                let ids: Vec<String> = ch.iter().map(|s| (*s).to_string()).collect();
                for r in sqlx::query(PG_SELECT_QUEUE_NOTES_BATCH_SQL)
                    .bind(&ids)
                    .fetch_all(&mut *tx)
                    .await?
                {
                    let (id, tid): (String, String) = (r.try_get("id")?, r.try_get("tenant_id")?);
                    if let Some(inc) = exp_items.get(id.as_str()) {
                        check_tid(&tid, inc, "queue_items.id", &id)?;
                    }
                    if note_ids.contains(id.as_str()) {
                        nm.insert(
                            id,
                            parse_notes_json(
                                r.try_get::<Option<String>, _>("notes_json")?.as_deref(),
                            ),
                        );
                    }
                }
            }
            let prep = prepare_items(items, &mut nm)?;
            // Partition into unique-ID sub-batches to prevent PG ON CONFLICT 21000 errors.
            let (mut seen, mut norm, mut clr) = (HashSet::new(), Vec::new(), Vec::new());
            for p in &prep {
                if !seen.insert(p.id.as_str()) || norm.len() + clr.len() >= PG_CHUNK_SIZE {
                    exec_pg_queue_group(&mut tx, &norm, false).await?;
                    exec_pg_queue_group(&mut tx, &clr, true).await?;
                    norm.clear();
                    clr.clear();
                    seen.clear();
                    seen.insert(p.id.as_str());
                }
                if p.clear_asg {
                    clr.push(p);
                } else {
                    norm.push(p);
                }
            }
            exec_pg_queue_group(&mut tx, &norm, false).await?;
            exec_pg_queue_group(&mut tx, &clr, true).await?;
            let links_map: HashMap<&str, &[[String; 4]]> = prep
                .iter()
                .map(|p| (p.id.as_str(), p.links.as_slice()))
                .collect();
            let aids: Vec<String> = links_map.keys().map(|s| (*s).to_string()).collect();
            for ch in aids.chunks(PG_CHUNK_SIZE) {
                sqlx::query(PG_DELETE_ALERT_ENTITIES_BY_ALERT_IDS_SQL)
                    .bind(ch)
                    .execute(&mut *tx)
                    .await?;
            }
            let flat: Vec<Vec<String>> = links_map
                .values()
                .flat_map(|v| v.iter().map(|a| a.to_vec()))
                .collect();
            for ch in flat.chunks(PG_CHUNK_SIZE) {
                exec_pg_str_matrix(&mut tx, PG_UPSERT_ALERT_ENTITIES_UNNEST_SQL, ch.to_vec())
                    .await?;
            }
            let (eu, du) = upsert_graph_pg(&mut tx, &m_ent, &m_edge).await?;
            tx.commit().await?;
            Ok(BatchIngestReport {
                alerts_upserted: prep.len(),
                entities_upserted: eu,
                edges_upserted: du,
                alert_entity_links_upserted: flat.len(),
                ..Default::default()
            })
        }
    }
}

fn dedupe_suggestions(
    list: &[EntityMappingSuggestion],
    scope: Option<&str>,
) -> Result<Vec<EntityMappingSuggestion>, StorageError> {
    let sc_norm = scope.map(norm_tenant);
    let mut seen: HashMap<String, String> = HashMap::with_capacity(list.len());
    let mut out = Vec::with_capacity(list.len());
    for s in list {
        if let Some(ref sc) = sc_norm {
            let st = norm_tenant(&s.tenant_id);
            if st != *sc && (sc == "global" || st != "global") {
                return Err(StorageError::Validation(format!(
                    "Cross-tenant suggestion rejected for `{}`",
                    s.suggestion_id
                )));
            }
        }
        if let Some(prev) = seen.get(&s.suggestion_id) {
            check_tid(prev, &s.tenant_id, "suggestion_id", &s.suggestion_id)?;
            continue;
        }
        seen.insert(s.suggestion_id.clone(), s.tenant_id.clone());
        out.push(s.clone());
    }
    Ok(out)
}

fn stale_suggestion_ids<R: Row>(
    rows: Vec<R>,
    scope: Option<&str>,
    keep: &HashSet<&str>,
) -> Result<Vec<String>, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let mut stale = Vec::new();
    for r in rows {
        let (id, tid, st): (String, String, String) = (
            r.try_get("suggestion_id")?,
            r.try_get("tenant_id")?,
            r.try_get("status")?,
        );
        if scope.is_none_or(|sc| norm_tenant(&tid) == sc)
            && matches!(st.trim().to_ascii_lowercase().as_str(), "open" | "pending")
            && !keep.contains(id.as_str())
        {
            stale.push(id);
        }
    }
    Ok(stale)
}

/// Upsert entity suggestions inside an active transaction, preserving non-open statuses
/// (e.g., `accepted`, `dismissed`) and pruning stale `open`/`pending` rows in `tenant_scope`.
pub(crate) async fn upsert_entity_suggestions_tx(
    tx: StorageTx<'_, '_>,
    suggestions: &[EntityMappingSuggestion],
    tenant_scope: Option<&str>,
) -> Result<(usize, usize), StorageError> {
    let deduped = dedupe_suggestions(suggestions, tenant_scope)?;
    let keep: HashSet<&str> = deduped.iter().map(|s| s.suggestion_id.as_str()).collect();
    let sc_norm = tenant_scope.map(norm_tenant);
    let sel_all = "SELECT suggestion_id, tenant_id, status FROM soc_entity_suggestions";
    match tx {
        StorageTx::Sqlite(tx) => {
            for ch in deduped.chunks(SQLITE_CHUNK_SIZE) {
                let exp = ch
                    .iter()
                    .map(|s| (s.suggestion_id.as_str(), s.tenant_id.as_str()))
                    .collect();
                let mut qb = sqlite_in_qb("SELECT suggestion_id, tenant_id FROM soc_entity_suggestions WHERE suggestion_id IN (", ch.iter().map(|s| s.suggestion_id.as_str()));
                let rows = qb.build().fetch_all(&mut **tx).await?;
                check_tenant_rows(&rows, "suggestion_id", "suggestion_id", &exp)?;
            }
            let stale = stale_suggestion_ids(
                sqlx::query(sel_all).fetch_all(&mut **tx).await?,
                sc_norm.as_deref(),
                &keep,
            )?;
            for ch in stale.chunks(SQLITE_CHUNK_SIZE) {
                sqlite_in_qb(
                    "DELETE FROM soc_entity_suggestions WHERE suggestion_id IN (",
                    ch.iter().map(String::as_str),
                )
                .build()
                .execute(&mut **tx)
                .await?;
            }
            for s in &deduped {
                let vals = suggestion_cells(s);
                vals.iter()
                    .fold(sqlx::query(SQLITE_UPSERT_SUGGESTION_SQL), |q, v| q.bind(v))
                    .execute(&mut **tx)
                    .await?;
            }
            Ok((deduped.len(), stale.len()))
        }
        StorageTx::Postgres(tx) => {
            for ch in deduped.chunks(PG_CHUNK_SIZE) {
                let exp = ch
                    .iter()
                    .map(|s| (s.suggestion_id.as_str(), s.tenant_id.as_str()))
                    .collect();
                let ids: Vec<String> = ch.iter().map(|s| s.suggestion_id.clone()).collect();
                check_tenant_rows(
                    &sqlx::query(PG_SELECT_SUGGESTION_TENANTS_SQL)
                        .bind(&ids)
                        .fetch_all(&mut **tx)
                        .await?,
                    "suggestion_id",
                    "suggestion_id",
                    &exp,
                )?;
            }
            let stale = stale_suggestion_ids(
                sqlx::query(sel_all).fetch_all(&mut **tx).await?,
                sc_norm.as_deref(),
                &keep,
            )?;
            for ch in stale.chunks(PG_CHUNK_SIZE) {
                sqlx::query(PG_DELETE_SUGGESTIONS_BY_IDS_SQL)
                    .bind(ch)
                    .execute(&mut **tx)
                    .await?;
            }
            for ch in deduped.chunks(PG_CHUNK_SIZE) {
                exec_pg_str_matrix(
                    tx,
                    PG_UPSERT_SUGGESTIONS_UNNEST_SQL,
                    ch.iter().map(|s| suggestion_cells(s).to_vec()).collect(),
                )
                .await?;
            }
            Ok((deduped.len(), stale.len()))
        }
    }
}

/// Pre-merge duplicate entities/edges in memory, bulk-upsert them, and reconcile suggestions
/// inside a single atomic transaction (`BEGIN IMMEDIATE` on SQLite, `BEGIN` on PostgreSQL).
pub async fn rebuild_entity_map_batched(
    pool: &DbPool,
    entities: &[SocEntity],
    edges: &[SocEntityEdge],
    suggestions: &[EntityMappingSuggestion],
    tenant_scope: Option<&str>,
) -> Result<BatchIngestReport, StorageError> {
    if entities.is_empty() && edges.is_empty() && suggestions.is_empty() {
        return Ok(BatchIngestReport::default());
    }
    let (m_ent, m_edge) = pre_merge_entities_and_edges(entities, edges)?;
    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = begin_immediate_sqlite(sq).await?;
            let (eu, du) = upsert_graph_sqlite(&mut tx, &m_ent, &m_edge).await?;
            let (su, sp) =
                upsert_entity_suggestions_tx(StorageTx::Sqlite(&mut tx), suggestions, tenant_scope)
                    .await?;
            tx.commit().await?;
            Ok(BatchIngestReport {
                entities_upserted: eu,
                edges_upserted: du,
                suggestions_upserted: su,
                suggestions_pruned: sp,
                ..Default::default()
            })
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            let (eu, du) = upsert_graph_pg(&mut tx, &m_ent, &m_edge).await?;
            let (su, sp) = upsert_entity_suggestions_tx(
                StorageTx::Postgres(&mut tx),
                suggestions,
                tenant_scope,
            )
            .await?;
            tx.commit().await?;
            Ok(BatchIngestReport {
                entities_upserted: eu,
                edges_upserted: du,
                suggestions_upserted: su,
                suggestions_pruned: sp,
                ..Default::default()
            })
        }
    }
}

#[cfg(test)]
#[path = "batch_ingest_tests.rs"]
mod tests;
