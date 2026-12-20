//! Tier 3B `rusqlite` zero-dup wide-row hot paths bypassing `sqlx-sqlite`'s
//! global `sqlite3_value_dup` mutex bottleneck.

use crate::embeddings_repo::bytes_to_f32_vec;
use crate::perf::batch_ingest::{
    check_batch_item_tenants, norm_tenant, pre_merge_entities_and_edges, SQLITE_UPSERT_EDGE_SQL,
};
use crate::perf::fast_queries::{clean_entity_needle, like_pattern};
use crate::perf::migrations_perf::sanitize_fts5_match_query;
use crate::perf::rusqlite_engine::SqliteFastEngine;
use crate::perf::{BatchIngestReport, ChatMessagePage, QueueItemSummary, QueueListOptions};
use crate::queue_notes_merge::{merge_and_dedupe_notes, parse_notes_json};
use crate::queue_repo::SQLITE_UPSERT_QUEUE_ITEM_SQL;
use crate::StorageError;
use chrono::{DateTime, Utc};
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Row, Transaction};
use serde::de::DeserializeOwned;
use serde::Serialize;
use soclens_core::entity_map::{EntityKind, SocEntity, SocEntityEdge};
use soclens_core::static_context::{StaticContextEntry, StaticContextKind};
use soclens_core::{
    normalize_chat_tenant_id, AiTriageAssessment, AlertQueueItem, AlertSource, ChatMessage,
    NormalizedAlertEvidence, SocLearningEntry,
};
use std::collections::{BTreeSet, HashMap, HashSet};

const EMBEDDING_BATCH_CHUNK_SIZE: usize = 500;
const MAX_QUERY_LIMIT: usize = 500;
const MAX_QUEUE_LIMIT: usize = 1000;
const MAX_EDGE_LIMIT: usize = 1000;

const QUEUE_SUMMARY_COLS: &str = "id, workspace_id, source, external_id, title, severity, status, disposition, assignee, tenant_id, entities_json, summary, occurred_at, updated_at, unread, source_label, source_category, ai_triage_json, closeout_note, closed_at, closed_by, fingerprint, status_label, disposition_label, notes_json, instance_id, instance_name";
const CHAT_MSG_COLS: &str = "id, scope_type, scope_id, sub_id, tenant_id, role, author, content, thinking_steps_json, tool_calls_json, matched_findings_json, sigma_card_json, learning_proposal_json, created_at";
const ENTITY_COLS: &str = "entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, priority, category_tags_json, bunit, owner, mapping_status, source_platforms_json, first_seen_at, last_seen_at";
const EDGE_COLS: &str = "edge_id, src_entity_id, rel_type, dst_entity_id, tenant_id, source, evidence_summary, confidence, observation_count, first_seen_at, last_seen_at";
const LEARNING_COLS: &str = "id, tenant_id, tenant_field, tenant_scope, category, title, lesson, status, source, tags_json, created_at, fingerprint, confidence, seen_count, use_count, pinned, expires_at, updated_at, linked_entities_json, predicates_json";
const STATIC_CTX_COLS: &str = "id, tenant_id, kind, lookup_key, title, body, priority, category_tags_json, bunit, owner, expected_ips_json, expected_processes_json, aliases_json, predicates_json, source, created_at, updated_at";
const GLOBAL_TENANT_PRED: &str =
    "(TRIM(COALESCE(tenant_id, '')) = '' OR LOWER(TRIM(tenant_id)) = 'global')";

fn sql_err(err: rusqlite::Error) -> StorageError {
    StorageError::Validation(format!("SQLite error: {err}"))
}
fn parse_dt(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}
fn col_dt(r: &Row<'_>, i: usize) -> rusqlite::Result<DateTime<Utc>> {
    Ok(parse_dt(&r.get::<_, String>(i)?))
}
fn col_opt_dt(r: &Row<'_>, i: usize) -> rusqlite::Result<Option<DateTime<Utc>>> {
    let raw: Option<String> = r.get(i)?;
    Ok(raw
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc)))
}
fn col_json<T: DeserializeOwned + Default>(r: &Row<'_>, i: usize) -> rusqlite::Result<T> {
    let raw: String = r.get(i)?;
    Ok((!raw.trim().is_empty())
        .then(|| serde_json::from_str(&raw).ok())
        .flatten()
        .unwrap_or_default())
}
fn opt_json_str<T: DeserializeOwned>(raw: &str) -> Option<T> {
    (!raw.trim().is_empty())
        .then(|| serde_json::from_str(raw.trim()).ok())
        .flatten()
}
fn to_opt_json<T: Serialize>(v: &Option<T>) -> Result<String, StorageError> {
    Ok(v.as_ref()
        .map(serde_json::to_string)
        .transpose()?
        .unwrap_or_default())
}
fn trim_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}
fn is_global(raw: &str) -> bool {
    let t = raw.trim();
    t.is_empty() || t.eq_ignore_ascii_case("global")
}
fn tenant_ok(entry_tid: &str, scope_tid: &str) -> bool {
    is_global(entry_tid)
        || (!is_global(scope_tid) && entry_tid.trim().eq_ignore_ascii_case(scope_tid.trim()))
}
fn push_like_sql(sql: &mut String, binds: &mut Vec<SqlValue>, cols: &[&str], pat: &str) {
    sql.push_str(" AND (");
    for (i, c) in cols.iter().enumerate() {
        if i > 0 {
            sql.push_str(" OR ");
        }
        sql.push_str(&format!("LOWER({c}) LIKE ? ESCAPE '\\'"));
        binds.push(SqlValue::Text(pat.to_string()));
    }
    sql.push(')');
}
fn push_tenant_sql(sql: &mut String, binds: &mut Vec<SqlValue>, tid: &str) {
    if is_global(tid) {
        sql.push_str(GLOBAL_TENANT_PRED);
    } else {
        sql.push_str(&format!(
            "(LOWER(TRIM(tenant_id)) = ? OR {GLOBAL_TENANT_PRED})"
        ));
        binds.push(SqlValue::Text(norm_tenant(tid)));
    }
}
fn build_tenant_sql(
    cols: &str,
    table: &str,
    tid: &str,
    extra: Option<&str>,
    order_by: &str,
    lim: Option<usize>,
) -> (String, Vec<SqlValue>) {
    let mut sql = format!("SELECT {cols} FROM {table} WHERE ");
    let mut binds = Vec::new();
    if let Some(clause) = extra {
        sql.push_str(clause);
        sql.push_str(" AND ");
    }
    push_tenant_sql(&mut sql, &mut binds, tid);
    sql.push_str(" ORDER BY ");
    sql.push_str(order_by);
    if let Some(n) = lim {
        sql.push_str(" LIMIT ?");
        binds.push(SqlValue::Integer(i64::try_from(n).unwrap_or(500)));
    }
    (sql, binds)
}
fn resolve_cursor(
    ts: Option<&str>,
    id: Option<&str>,
    field: &str,
) -> Result<(Option<String>, Option<String>), StorageError> {
    let (t, i) = (trim_opt(ts), trim_opt(id));
    if i.is_some() && t.is_none() {
        return Err(StorageError::Validation(format!(
            "before_id requires {field}"
        )));
    }
    Ok((t, i))
}
fn source_meta(src: AlertSource, label: String, cat: String) -> (String, String) {
    (
        if label.trim().is_empty() {
            src.default_display_label()
        } else {
            label
        },
        if cat.trim().is_empty() {
            src.default_category().into()
        } else {
            cat
        },
    )
}
fn pick_ne(inc: &str, prev: String, skip: Option<&str>) -> String {
    if !inc.is_empty() && skip.is_none_or(|d| !inc.eq_ignore_ascii_case(d)) {
        inc.into()
    } else {
        prev
    }
}

fn decode_queue_summary_row(r: &Row<'_>) -> rusqlite::Result<QueueItemSummary> {
    let source = AlertSource::from_str_lossy(&r.get::<_, String>(2)?);
    let (source_label, source_category) = source_meta(source.clone(), r.get(15)?, r.get(16)?);
    Ok(QueueItemSummary {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        source,
        external_id: r.get(3)?,
        title: r.get(4)?,
        severity: r.get(5)?,
        status: r.get(6)?,
        disposition: r.get(7)?,
        assignee: r.get(8)?,
        tenant_id: r.get(9)?,
        entities: col_json(r, 10)?,
        summary: r.get(11)?,
        occurred_at: col_dt(r, 12)?,
        updated_at: col_dt(r, 13)?,
        unread: r.get::<_, i32>(14)? != 0,
        source_label,
        source_category,
        ai_triage: opt_json_str::<AiTriageAssessment>(&r.get::<_, String>(17)?),
        closeout_note: r.get(18)?,
        closed_at: col_opt_dt(r, 19)?,
        closed_by: r
            .get::<_, Option<String>>(20)?
            .and_then(|s| trim_opt(Some(&s))),
        fingerprint: r.get(21)?,
        status_label: r.get(22)?,
        disposition_label: r.get(23)?,
        notes: col_json(r, 24)?,
        instance_id: r.get(25)?,
        instance_name: r.get(26)?,
    })
}

fn decode_queue_full_row(r: &Row<'_>) -> rusqlite::Result<AlertQueueItem> {
    let s = decode_queue_summary_row(r)?;
    let raw_s: String = r.get(27)?;
    Ok(AlertQueueItem {
        id: s.id,
        workspace_id: s.workspace_id,
        source: s.source,
        external_id: s.external_id,
        title: s.title,
        severity: s.severity,
        status: s.status,
        disposition: s.disposition,
        assignee: s.assignee,
        tenant_id: s.tenant_id,
        entities: s.entities,
        summary: s.summary,
        raw_json: serde_json::from_str(&raw_s).unwrap_or(serde_json::Value::Null),
        occurred_at: s.occurred_at,
        updated_at: s.updated_at,
        unread: s.unread,
        source_label: s.source_label,
        source_category: s.source_category,
        ai_triage: s.ai_triage,
        evidence: opt_json_str::<NormalizedAlertEvidence>(&r.get::<_, String>(28)?),
        closeout_note: s.closeout_note,
        closed_at: s.closed_at,
        closed_by: s.closed_by,
        fingerprint: s.fingerprint,
        status_label: s.status_label,
        disposition_label: s.disposition_label,
        notes: s.notes,
        instance_id: s.instance_id,
        instance_name: s.instance_name,
    })
}

fn decode_chat_message_row(r: &Row<'_>) -> rusqlite::Result<(ChatMessage, String)> {
    let created_raw: String = r.get(13)?;
    let (s_json, p_json): (Option<String>, Option<String>) = (r.get(11)?, r.get(12)?);
    let msg = ChatMessage {
        id: r.get(0)?,
        scope_type: r.get(1)?,
        scope_id: r.get(2)?,
        sub_id: r.get(3)?,
        tenant_id: normalize_chat_tenant_id(&r.get::<_, String>(4)?),
        role: r.get(5)?,
        author: r.get(6)?,
        content: r.get(7)?,
        thinking_steps: col_json(r, 8)?,
        tool_calls: col_json(r, 9)?,
        matched_findings: col_json(r, 10)?,
        sigma_card: s_json.as_deref().and_then(opt_json_str),
        learning_proposal: p_json.as_deref().and_then(opt_json_str),
        created_at: parse_dt(&created_raw),
    };
    Ok((msg, created_raw))
}

fn decode_entity_row(r: &Row<'_>) -> rusqlite::Result<SocEntity> {
    let (attrs_s, priority, status): (String, String, String) = (r.get(6)?, r.get(11)?, r.get(15)?);
    Ok(SocEntity {
        entity_id: r.get(0)?,
        entity_type: EntityKind::from_str_lossy(&r.get::<_, String>(1)?),
        canonical_name: r.get(2)?,
        display_name: r.get(3)?,
        tenant_id: r.get(4)?,
        aliases: col_json(r, 5)?,
        attributes: serde_json::from_str(&attrs_s).unwrap_or_else(|_| serde_json::json!({})),
        source: r.get(7)?,
        confidence: r.get::<_, Option<f64>>(8)?.unwrap_or(0.85),
        sighting_count: r.get(9)?,
        risk_level: r.get(10)?,
        priority: pick_ne(&priority, "unknown".into(), None),
        category_tags: col_json(r, 12)?,
        bunit: r.get(13)?,
        owner: r.get(14)?,
        mapping_status: pick_ne(&status, "unmapped".into(), None),
        source_platforms: col_json(r, 16)?,
        first_seen_at: col_dt(r, 17)?,
        last_seen_at: col_dt(r, 18)?,
    })
}

fn decode_edge_row(r: &Row<'_>) -> rusqlite::Result<SocEntityEdge> {
    Ok(SocEntityEdge {
        edge_id: r.get(0)?,
        src_entity_id: r.get(1)?,
        rel_type: r.get(2)?,
        dst_entity_id: r.get(3)?,
        tenant_id: r.get(4)?,
        source: r.get(5)?,
        evidence_summary: r.get(6)?,
        confidence: r.get::<_, Option<f64>>(7)?.unwrap_or(0.85),
        observation_count: r.get(8)?,
        first_seen_at: col_dt(r, 9)?,
        last_seen_at: col_dt(r, 10)?,
    })
}

fn decode_learning_row(r: &Row<'_>) -> rusqlite::Result<SocLearningEntry> {
    Ok(SocLearningEntry {
        id: r.get(0)?,
        tenant_id: r.get(1)?,
        tenant_field: r.get(2)?,
        tenant_scope: r.get(3)?,
        category: r.get(4)?,
        title: r.get(5)?,
        lesson: r.get(6)?,
        status: r.get(7)?,
        source: r.get(8)?,
        tags: col_json(r, 9)?,
        created_at: col_dt(r, 10)?,
        fingerprint: r.get(11)?,
        confidence: r.get::<_, Option<f64>>(12)?.unwrap_or(0.75),
        seen_count: r.get::<_, Option<i64>>(13)?.unwrap_or(1),
        use_count: r.get::<_, Option<i64>>(14)?.unwrap_or(0),
        pinned: r.get::<_, Option<i64>>(15)?.unwrap_or(0) != 0,
        expires_at: col_opt_dt(r, 16)?,
        updated_at: col_opt_dt(r, 17)?,
        linked_entities: col_json(r, 18)?,
        predicates: col_json(r, 19)?,
    })
}

fn decode_static_context_row(r: &Row<'_>) -> rusqlite::Result<StaticContextEntry> {
    Ok(StaticContextEntry {
        id: r.get(0)?,
        tenant_id: r.get(1)?,
        kind: StaticContextKind::from_str_lossy(&r.get::<_, String>(2)?),
        key: r.get(3)?,
        title: r.get(4)?,
        body: r.get(5)?,
        priority: r.get(6)?,
        category_tags: col_json(r, 7)?,
        bunit: r.get(8)?,
        owner: r.get(9)?,
        expected_ips: col_json(r, 10)?,
        expected_processes: col_json(r, 11)?,
        aliases: col_json(r, 12)?,
        predicates: col_json(r, 13)?,
        source: r.get(14)?,
        created_at: col_dt(r, 15)?,
        updated_at: col_dt(r, 16)?,
    })
}

async fn query_rows<T: Send + 'static>(
    engine: &SqliteFastEngine,
    sql: String,
    binds: Vec<SqlValue>,
    max_n: Option<usize>,
    decode: impl FnMut(&Row<'_>) -> rusqlite::Result<T> + Send + 'static,
    keep: impl Fn(&T) -> bool + Send + 'static,
) -> Result<Vec<T>, StorageError> {
    engine
        .read(move |conn: &Connection| {
            let mut stmt = conn.prepare_cached(&sql).map_err(sql_err)?;
            let iter = stmt
                .query_map(params_from_iter(binds), decode)
                .map_err(sql_err)?;
            let mut out = Vec::new();
            for row in iter {
                let item = row.map_err(sql_err)?;
                if keep(&item) {
                    out.push(item);
                    if max_n.is_some_and(|n| out.len() >= n) {
                        break;
                    }
                }
            }
            Ok(out)
        })
        .await
}

fn build_queue_query(
    cols: &str,
    ws_id: &str,
    opts: &QueueListOptions,
) -> Result<Option<(String, Vec<SqlValue>)>, StorageError> {
    if opts.limit == Some(0) {
        return Ok(None);
    }
    let (before_occ, before_id) = resolve_cursor(
        opts.before_occurred_at.as_deref(),
        opts.before_id.as_deref(),
        "before_occurred_at",
    )?;
    let mut sql = format!("SELECT {cols} FROM queue_items WHERE workspace_id = ?");
    let mut binds = vec![SqlValue::Text(ws_id.to_string())];
    if let Some(tid) = opts.tenant_id.as_deref() {
        sql.push_str(" AND ");
        push_tenant_sql(&mut sql, &mut binds, tid);
    }
    if let Some(st) = opts
        .status
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        sql.push_str(" AND LOWER(TRIM(status)) = ?");
        binds.push(SqlValue::Text(st));
    }
    if let Some(occ) = before_occ {
        if let Some(id) = before_id {
            sql.push_str(" AND (occurred_at < ? OR (occurred_at = ? AND id < ?))");
            binds.extend([
                SqlValue::Text(occ.clone()),
                SqlValue::Text(occ),
                SqlValue::Text(id),
            ]);
        } else {
            sql.push_str(" AND occurred_at < ?");
            binds.push(SqlValue::Text(occ));
        }
    }
    sql.push_str(" ORDER BY occurred_at DESC, id DESC");
    if let Some(n) = opts.limit {
        sql.push_str(" LIMIT ?");
        binds.push(SqlValue::Integer(
            i64::try_from(n.min(MAX_QUEUE_LIMIT)).unwrap_or(1000),
        ));
    }
    Ok(Some((sql, binds)))
}

/// Fast `rusqlite` summary queue query omitting `raw_json` and `evidence_json` in SQL.
pub async fn list_queue_items_fast_summary(
    engine: &SqliteFastEngine,
    workspace_id: &str,
    opts: &QueueListOptions,
) -> Result<Vec<QueueItemSummary>, StorageError> {
    let Some((sql, binds)) = build_queue_query(QUEUE_SUMMARY_COLS, workspace_id, opts)? else {
        return Ok(Vec::new());
    };
    let tg = opts.tenant_id.clone();
    query_rows(
        engine,
        sql,
        binds,
        None,
        decode_queue_summary_row,
        move |r| tg.as_deref().is_none_or(|t| tenant_ok(&r.tenant_id, t)),
    )
    .await
}

/// Fast `rusqlite` full 29-column queue query matching `queue_repo` semantics identically.
pub async fn list_queue_items_fast_full(
    engine: &SqliteFastEngine,
    workspace_id: &str,
    opts: &QueueListOptions,
) -> Result<Vec<AlertQueueItem>, StorageError> {
    let cols = format!("{QUEUE_SUMMARY_COLS}, raw_json, evidence_json");
    let Some((sql, binds)) = build_queue_query(&cols, workspace_id, opts)? else {
        return Ok(Vec::new());
    };
    let tg = opts.tenant_id.clone();
    query_rows(engine, sql, binds, None, decode_queue_full_row, move |r| {
        tg.as_deref().is_none_or(|t| tenant_ok(&r.tenant_id, t))
    })
    .await
}

fn has_empty_elastic_assignees(raw_json: &serde_json::Value) -> bool {
    let arr = raw_json
        .pointer("/kibana/alert/workflow_assignee_ids")
        .or_else(|| raw_json.get("kibana.alert.workflow_assignee_ids"))
        .or_else(|| raw_json.get("workflow_assignee_ids"))
        .and_then(serde_json::Value::as_array);
    matches!(arr, Some(items) if items.is_empty())
}
fn risk_rank(r: &str) -> u8 {
    match r.trim().to_ascii_lowercase().as_str() {
        "malicious" => 4,
        "suspicious" => 3,
        "benign" => 2,
        _ => 1,
    }
}
fn merge_set(prev: Vec<String>, inc: &[String]) -> Vec<String> {
    let mut set: BTreeSet<String> = prev.into_iter().collect();
    set.extend(inc.iter().filter(|v| !v.trim().is_empty()).cloned());
    set.into_iter().collect()
}

fn upsert_queue_item_tx(
    tx: &Transaction<'_>,
    item: &AlertQueueItem,
) -> Result<usize, StorageError> {
    let (label, cat) = source_meta(
        item.source.clone(),
        item.source_label.trim().into(),
        item.source_category.trim().into(),
    );
    let (entities_j, raw_j) = (
        serde_json::to_string(&item.entities)?,
        serde_json::to_string(&item.raw_json)?,
    );
    let (ai_j, ev_j) = (to_opt_json(&item.ai_triage)?, to_opt_json(&item.evidence)?);
    let (closed_at, closed_by) = (
        item.closed_at.map(|d| d.to_rfc3339()),
        trim_opt(item.closed_by.as_deref()),
    );
    let clear_a =
        i32::from(item.assignee.trim().is_empty() && has_empty_elastic_assignees(&item.raw_json));
    let prev: Option<(String, Option<String>)> = tx
        .prepare_cached("SELECT tenant_id, notes_json FROM queue_items WHERE id = ?1")
        .map_err(sql_err)?
        .query_row(params![&item.id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()
        .map_err(sql_err)?;
    if let Some((ref prev_tid, _)) = prev {
        if norm_tenant(prev_tid) != norm_tenant(&item.tenant_id) {
            return Err(StorageError::Validation(format!(
                "Cross-tenant queue_items.id collision rejected for `{}`",
                item.id
            )));
        }
    }
    let notes_j = if item.notes.is_empty() {
        "[]".to_string()
    } else {
        serde_json::to_string(&merge_and_dedupe_notes(
            &item.notes,
            &parse_notes_json(prev.as_ref().and_then(|(_, n)| n.as_deref())),
        ))?
    };
    tx.prepare_cached(SQLITE_UPSERT_QUEUE_ITEM_SQL)
        .map_err(sql_err)?
        .execute(params![
            &item.id,
            &item.workspace_id,
            item.source.as_str(),
            &item.external_id,
            &item.title,
            &item.severity,
            &item.status,
            &item.disposition,
            &item.assignee,
            &item.tenant_id,
            &entities_j,
            &item.summary,
            &raw_j,
            item.occurred_at.to_rfc3339(),
            item.updated_at.to_rfc3339(),
            i32::from(item.unread),
            &label,
            &cat,
            &ai_j,
            &ev_j,
            &item.closeout_note,
            &closed_at,
            &closed_by,
            &item.fingerprint,
            &item.status_label,
            &item.disposition_label,
            &notes_j,
            item.instance_id.trim(),
            item.instance_name.trim(),
            clear_a,
        ])
        .map_err(sql_err)?;
    tx.prepare_cached("DELETE FROM alert_entities WHERE alert_id = ?1")
        .map_err(sql_err)?
        .execute(params![&item.id])
        .map_err(sql_err)?;
    let tenant_lc = norm_tenant(&item.tenant_id);
    let (mut seen, mut links) = (HashSet::with_capacity(item.entities.len()), 0usize);
    let mut ins = tx.prepare_cached("INSERT OR IGNORE INTO alert_entities (alert_id, tenant_id, entity_value, entity_lower) VALUES (?1, ?2, ?3, ?4)").map_err(sql_err)?;
    for raw in &item.entities {
        let (t, lc) = (raw.trim(), raw.trim().to_lowercase());
        if !t.is_empty() && seen.insert(lc.clone()) {
            links += ins
                .execute(params![&item.id, &tenant_lc, t, &lc])
                .map_err(sql_err)?;
        }
    }
    Ok(links)
}

fn upsert_entity_tx(tx: &Transaction<'_>, e: &SocEntity) -> Result<(), StorageError> {
    let sel_sql = format!("SELECT {ENTITY_COLS} FROM soc_entities WHERE entity_id = ?1");
    let prev = tx
        .prepare_cached(&sel_sql)
        .map_err(sql_err)?
        .query_row(params![&e.entity_id], decode_entity_row)
        .optional()
        .map_err(sql_err)?;
    let (aliases, risk, count, prio, cats, bunit, owner, mstatus, plats, first, last) = match prev {
        Some(p) => {
            if norm_tenant(&p.tenant_id) != norm_tenant(&e.tenant_id) {
                return Err(StorageError::Validation(format!(
                    "Cross-tenant entity_id collision rejected for `{}`",
                    e.entity_id
                )));
            }
            let r = if risk_rank(&e.risk_level) >= risk_rank(&p.risk_level) {
                e.risk_level.clone()
            } else {
                p.risk_level
            };
            (
                merge_set(p.aliases, &e.aliases),
                r,
                p.sighting_count.saturating_add(e.sighting_count.max(1)),
                pick_ne(&e.priority, p.priority, Some("unknown")),
                merge_set(p.category_tags, &e.category_tags),
                pick_ne(&e.bunit, p.bunit, None),
                pick_ne(&e.owner, p.owner, None),
                pick_ne(&e.mapping_status, p.mapping_status, Some("unmapped")),
                merge_set(p.source_platforms, &e.source_platforms),
                p.first_seen_at.min(e.first_seen_at),
                p.last_seen_at.max(e.last_seen_at),
            )
        }
        None => (
            e.aliases.clone(),
            e.risk_level.clone(),
            e.sighting_count.max(1),
            pick_ne(&e.priority, "unknown".into(), None),
            e.category_tags.clone(),
            e.bunit.clone(),
            e.owner.clone(),
            pick_ne(&e.mapping_status, "unmapped".into(), None),
            e.source_platforms.clone(),
            e.first_seen_at,
            e.last_seen_at,
        ),
    };
    tx.prepare_cached(
        "INSERT INTO soc_entities (entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, priority, category_tags_json, bunit, owner, mapping_status, source_platforms_json, first_seen_at, last_seen_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
         ON CONFLICT(entity_id) DO UPDATE SET aliases_json=excluded.aliases_json, sighting_count=excluded.sighting_count, risk_level=excluded.risk_level, priority=excluded.priority, category_tags_json=excluded.category_tags_json, bunit=excluded.bunit, owner=excluded.owner, mapping_status=excluded.mapping_status, source_platforms_json=excluded.source_platforms_json, first_seen_at=excluded.first_seen_at, last_seen_at=excluded.last_seen_at, confidence=MAX(soc_entities.confidence, excluded.confidence)",
    ).map_err(sql_err)?.execute(params![
        &e.entity_id, e.entity_type.as_str(), &e.canonical_name, &e.display_name, &e.tenant_id,
        serde_json::to_string(&aliases)?, serde_json::to_string(&e.attributes)?, &e.source, e.confidence,
        count, &risk, &prio, serde_json::to_string(&cats)?, &bunit, &owner, &mstatus,
        serde_json::to_string(&plats)?, first.to_rfc3339(), last.to_rfc3339(),
    ]).map_err(sql_err)?;
    Ok(())
}

fn upsert_edge_tx(tx: &Transaction<'_>, edge: &SocEntityEdge) -> Result<(), StorageError> {
    let prev_tid: Option<String> = tx
        .prepare_cached("SELECT tenant_id FROM soc_entity_edges WHERE edge_id = ?1")
        .map_err(sql_err)?
        .query_row(params![&edge.edge_id], |r| r.get(0))
        .optional()
        .map_err(sql_err)?;
    if let Some(prev) = prev_tid {
        if norm_tenant(&prev) != norm_tenant(&edge.tenant_id) {
            return Err(StorageError::Validation(format!(
                "Cross-tenant edge_id collision rejected for `{}`",
                edge.edge_id
            )));
        }
    }
    tx.prepare_cached(SQLITE_UPSERT_EDGE_SQL)
        .map_err(sql_err)?
        .execute(params![
            &edge.edge_id,
            &edge.src_entity_id,
            &edge.rel_type,
            &edge.dst_entity_id,
            &edge.tenant_id,
            &edge.source,
            &edge.evidence_summary,
            edge.confidence,
            edge.observation_count.max(1),
            edge.first_seen_at.to_rfc3339(),
            edge.last_seen_at.to_rfc3339(),
        ])
        .map_err(sql_err)?;
    Ok(())
}

/// Atomically upsert alerts, `alert_entities`, entities, and edges inside a single
/// `TransactionBehavior::Immediate` transaction; rolls back completely on cross-tenant collisions.
pub async fn upsert_queue_items_and_entities_fast(
    engine: &SqliteFastEngine,
    items: &[AlertQueueItem],
    entities: &[SocEntity],
    edges: &[SocEntityEdge],
) -> Result<BatchIngestReport, StorageError> {
    if items.is_empty() && entities.is_empty() && edges.is_empty() {
        return Ok(BatchIngestReport::default());
    }
    let _ = check_batch_item_tenants(items)?;
    let (entities, edges) = pre_merge_entities_and_edges(entities, edges)?;
    let items = items.to_vec();
    engine
        .write(move |tx: &mut Transaction<'_>| {
            let mut r = BatchIngestReport::default();
            for item in &items {
                r.alert_entity_links_upserted += upsert_queue_item_tx(tx, item)?;
                r.alerts_upserted += 1;
            }
            for ent in &entities {
                upsert_entity_tx(tx, ent)?;
                r.entities_upserted += 1;
            }
            for edge in &edges {
                upsert_edge_tx(tx, edge)?;
                r.edges_upserted += 1;
            }
            Ok(r)
        })
        .await
}

/// Read full or keyset-paged 14-column chat messages ordered oldest-to-newest.
pub async fn list_chat_messages_fast(
    engine: &SqliteFastEngine,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
    before_created_at: Option<&str>,
    before_id: Option<&str>,
    limit: Option<usize>,
) -> Result<ChatMessagePage, StorageError> {
    let (before_ts, before_msg_id) =
        resolve_cursor(before_created_at, before_id, "before_created_at")?;
    if limit == Some(0) {
        return Ok(ChatMessagePage {
            messages: Vec::new(),
            has_more: false,
            oldest_created_at: None,
            oldest_id: None,
        });
    }
    let (st, sid, sub) = (
        scope_type.to_string(),
        scope_id.to_string(),
        sub_id.to_string(),
    );
    engine.read(move |conn: &Connection| {
        let mut sql = format!("SELECT {CHAT_MSG_COLS} FROM chat_messages WHERE scope_type = ? AND scope_id = ? AND sub_id = ?");
        let mut binds = vec![SqlValue::Text(st), SqlValue::Text(sid), SqlValue::Text(sub)];
        let has_cursor = before_ts.is_some();
        if let Some(ts) = before_ts {
            if let Some(id) = before_msg_id {
                sql.push_str(" AND (created_at < ? OR (created_at = ? AND id < ?))");
                binds.extend([SqlValue::Text(ts.clone()), SqlValue::Text(ts), SqlValue::Text(id)]);
            } else {
                sql.push_str(" AND created_at < ?");
                binds.push(SqlValue::Text(ts));
            }
        }
        sql.push_str(if limit.is_some() { " ORDER BY created_at DESC, id DESC LIMIT ?" } else if has_cursor { " ORDER BY created_at ASC, id ASC" } else { " ORDER BY created_at ASC, rowid ASC" });
        if let Some(n) = limit { binds.push(SqlValue::Integer(i64::try_from(n.saturating_add(1)).unwrap_or(i64::MAX))); }
        let mut rows: Vec<(ChatMessage, String)> = conn.prepare_cached(&sql).map_err(sql_err)?
            .query_map(params_from_iter(binds), decode_chat_message_row).map_err(sql_err)?
            .collect::<Result<Vec<_>, _>>().map_err(sql_err)?;
        let has_more = limit.is_some_and(|n| { let ov = rows.len() > n; if ov { rows.truncate(n); } rows.reverse(); ov });
        let (oldest_created_at, oldest_id) = rows.first().map(|(m, ts)| (Some(ts.clone()), Some(m.id.clone()))).unwrap_or((None, None));
        Ok(ChatMessagePage { messages: rows.into_iter().map(|(m, _)| m).collect(), has_more, oldest_created_at, oldest_id })
    }).await
}

/// Check whether a chat scope contains at least one persisted message.
pub async fn has_any_chat_message_fast(
    engine: &SqliteFastEngine,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
) -> Result<bool, StorageError> {
    let (st, sid, sub) = (
        scope_type.to_string(),
        scope_id.to_string(),
        sub_id.to_string(),
    );
    engine.read(move |conn: &Connection| {
        let ex: i64 = conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM chat_messages WHERE scope_type = ?1 AND scope_id = ?2 AND sub_id = ?3)")
            .map_err(sql_err)?.query_row(params![st, sid, sub], |r| r.get(0)).map_err(sql_err)?;
        Ok(ex != 0)
    }).await
}

/// Return the earliest `role = 'user'` message content for a chat scope, if any.
pub async fn get_first_user_message_fast(
    engine: &SqliteFastEngine,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
) -> Result<Option<String>, StorageError> {
    let (st, sid, sub) = (
        scope_type.to_string(),
        scope_id.to_string(),
        sub_id.to_string(),
    );
    engine.read(move |conn: &Connection| {
        conn.prepare_cached("SELECT content FROM chat_messages WHERE scope_type = ?1 AND scope_id = ?2 AND sub_id = ?3 AND LOWER(TRIM(role)) = 'user' ORDER BY created_at ASC, rowid ASC LIMIT 1")
            .map_err(sql_err)?.query_row(params![st, sid, sub], |r| r.get(0)).optional().map_err(sql_err)
    }).await
}

/// List entities strictly scoped to `tenant_id` (`global` sees only `global`/empty).
pub async fn list_entities_fast(
    engine: &SqliteFastEngine,
    tenant_id: &str,
    entity_type: Option<&str>,
    query: Option<&str>,
    limit: usize,
) -> Result<Vec<SocEntity>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let tf = entity_type
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "__all__" && s != "all");
    let pat = like_pattern(query)?;
    let (max_n, tid) = (limit.clamp(1, MAX_QUERY_LIMIT), tenant_id.to_string());
    let mut sql = format!("SELECT {ENTITY_COLS} FROM soc_entities WHERE ");
    let mut binds = Vec::new();
    push_tenant_sql(&mut sql, &mut binds, tenant_id);
    if let Some(t) = tf {
        sql.push_str(" AND LOWER(TRIM(entity_type)) = ?");
        binds.push(SqlValue::Text(t));
    }
    if let Some(p) = pat.as_deref() {
        push_like_sql(
            &mut sql,
            &mut binds,
            &["canonical_name", "display_name", "aliases_json"],
            p,
        );
    }
    sql.push_str(" ORDER BY sighting_count DESC, last_seen_at DESC LIMIT ?");
    binds.push(SqlValue::Integer(i64::try_from(max_n).unwrap_or(500)));
    query_rows(
        engine,
        sql,
        binds,
        Some(max_n),
        decode_entity_row,
        move |e| tenant_ok(&e.tenant_id, &tid),
    )
    .await
}

/// List entity graph edges strictly scoped to `tenant_id`, optionally filtered to `entity_id`.
pub async fn list_edges_fast(
    engine: &SqliteFastEngine,
    tenant_id: &str,
    entity_id: Option<&str>,
    limit: usize,
) -> Result<Vec<SocEntityEdge>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let (max_n, tid, eid) = (
        limit.clamp(1, MAX_EDGE_LIMIT),
        tenant_id.to_string(),
        trim_opt(entity_id),
    );
    let (sql, mut binds) = build_tenant_sql(
        EDGE_COLS,
        "soc_entity_edges",
        tenant_id,
        eid.as_ref()
            .map(|_| "(src_entity_id = ? OR dst_entity_id = ?)"),
        "observation_count DESC, last_seen_at DESC",
        Some(max_n),
    );
    if let Some(id) = eid {
        binds.splice(0..0, [SqlValue::Text(id.clone()), SqlValue::Text(id)]);
    }
    query_rows(engine, sql, binds, Some(max_n), decode_edge_row, move |e| {
        tenant_ok(&e.tenant_id, &tid)
    })
    .await
}

/// Query alert summaries matching `needle` via indexed `alert_entities` unioned with sanitized `queue_items_fts MATCH ?`.
pub async fn query_alerts_for_entity_fts_fast(
    engine: &SqliteFastEngine,
    tenant_id: &str,
    needle: &str,
    limit: usize,
) -> Result<Vec<QueueItemSummary>, StorageError> {
    if needle.contains('\0') {
        return Err(StorageError::Validation(
            "Entity search needle must not contain NUL bytes".into(),
        ));
    }
    let fts_query = sanitize_fts5_match_query(needle)?;
    if limit == 0 {
        return Ok(Vec::new());
    }
    let (max_n, tid, global) = (
        limit.min(MAX_QUERY_LIMIT),
        tenant_id.to_string(),
        is_global(tenant_id),
    );
    let tp = |a: &str| {
        if global {
            format!(
                "(TRIM(COALESCE({a}tenant_id, '')) = '' OR LOWER(TRIM({a}tenant_id)) = 'global')"
            )
        } else {
            format!("(LOWER(TRIM({a}tenant_id)) = ? OR TRIM(COALESCE({a}tenant_id, '')) = '' OR LOWER(TRIM({a}tenant_id)) = 'global')")
        }
    };
    let mut binds = vec![SqlValue::Text(clean_entity_needle(needle).to_lowercase())];
    if !global {
        binds.push(SqlValue::Text(norm_tenant(tenant_id)));
    }
    binds.push(SqlValue::Text(fts_query));
    if !global {
        binds.push(SqlValue::Text(norm_tenant(tenant_id)));
    }
    let mut sql = format!("WITH matched_ids AS (SELECT ae.alert_id AS id FROM alert_entities ae WHERE ae.entity_lower = ? AND {} UNION SELECT qf.id AS id FROM queue_items_fts f JOIN queue_items qf ON qf.rowid = f.rowid WHERE queue_items_fts MATCH ? AND {}) SELECT {QUEUE_SUMMARY_COLS} FROM queue_items WHERE id IN (SELECT id FROM matched_ids) AND ", tp("ae."), tp("qf."));
    push_tenant_sql(&mut sql, &mut binds, tenant_id);
    sql.push_str(" ORDER BY occurred_at DESC, id DESC LIMIT ?");
    binds.push(SqlValue::Integer(i64::try_from(max_n).unwrap_or(500)));
    query_rows(
        engine,
        sql,
        binds,
        Some(max_n),
        decode_queue_summary_row,
        move |r| tenant_ok(&r.tenant_id, &tid),
    )
    .await
}

/// Query approved learnings strictly scoped to `tenant_id`, optionally filtered by substring `query`.
pub async fn query_relevant_learnings_fast(
    engine: &SqliteFastEngine,
    tenant_id: &str,
    query: Option<&str>,
    limit: usize,
) -> Result<Vec<SocLearningEntry>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let pat = like_pattern(query)?;
    let (max_n, tid) = (limit.clamp(1, MAX_QUERY_LIMIT), tenant_id.to_string());
    let mut sql = format!(
        "SELECT {LEARNING_COLS} FROM soc_learnings WHERE LOWER(TRIM(status)) = 'approved' AND "
    );
    let mut binds = Vec::new();
    push_tenant_sql(&mut sql, &mut binds, tenant_id);
    if let Some(p) = pat.as_deref() {
        push_like_sql(
            &mut sql,
            &mut binds,
            &["title", "lesson", "category", "tags_json"],
            p,
        );
    }
    sql.push_str(" ORDER BY pinned DESC, created_at DESC LIMIT ?");
    binds.push(SqlValue::Integer(i64::try_from(max_n).unwrap_or(500)));
    query_rows(
        engine,
        sql,
        binds,
        Some(max_n),
        decode_learning_row,
        move |e| e.status.trim().eq_ignore_ascii_case("approved") && tenant_ok(&e.tenant_id, &tid),
    )
    .await
}

/// List static context entries strictly scoped to `tenant_id`, optionally filtered by `category` (`kind`).
pub async fn list_static_context_fast(
    engine: &SqliteFastEngine,
    tenant_id: &str,
    category: Option<&str>,
    limit: usize,
) -> Result<Vec<StaticContextEntry>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let kf = category
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all" && s != "__all__");
    let (max_n, tid) = (limit.clamp(1, MAX_QUERY_LIMIT), tenant_id.to_string());
    let mut sql = format!("SELECT {STATIC_CTX_COLS} FROM soc_static_context WHERE ");
    let mut binds = Vec::new();
    push_tenant_sql(&mut sql, &mut binds, tenant_id);
    if let Some(k) = kf {
        sql.push_str(" AND LOWER(TRIM(kind)) = ?");
        binds.push(SqlValue::Text(k));
    }
    sql.push_str(" ORDER BY updated_at DESC, title ASC LIMIT ?");
    binds.push(SqlValue::Integer(i64::try_from(max_n).unwrap_or(500)));
    query_rows(
        engine,
        sql,
        binds,
        Some(max_n),
        decode_static_context_row,
        move |e| tenant_ok(&e.tenant_id, &tid),
    )
    .await
}

/// Fetch embedding vectors in chunks of at most 500 `IN (...)` parameters, scoped to `(tenant_id, entity_kind, model_id)`.
pub async fn get_embedding_vectors_batch_fast(
    engine: &SqliteFastEngine,
    tenant_id: &str,
    entity_kind: &str,
    model_id: &str,
    entity_ids: &[String],
) -> Result<HashMap<String, Vec<f32>>, StorageError> {
    if entity_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let mut seen = HashSet::with_capacity(entity_ids.len());
    let unique_ids: Vec<String> = entity_ids
        .iter()
        .filter(|id| seen.insert(id.as_str()))
        .cloned()
        .collect();
    let (tenant_s, kind_s, model_s) = (
        tenant_id.to_string(),
        entity_kind.to_string(),
        model_id.to_string(),
    );
    engine.read(move |conn: &Connection| {
        let mut out = HashMap::with_capacity(unique_ids.len());
        for chunk in unique_ids.chunks(EMBEDDING_BATCH_CHUNK_SIZE) {
            let ph = vec!["?"; chunk.len()].join(", ");
            let sql = format!("SELECT entity_id, vector_bytes FROM embedding_vectors WHERE tenant_id = ? AND entity_kind = ? AND model_id = ? AND entity_id IN ({ph})");
            let mut binds = Vec::with_capacity(chunk.len() + 3);
            binds.extend([SqlValue::Text(tenant_s.clone()), SqlValue::Text(kind_s.clone()), SqlValue::Text(model_s.clone())]);
            binds.extend(chunk.iter().cloned().map(SqlValue::Text));
            let mut stmt = conn.prepare_cached(&sql).map_err(sql_err)?;
            let mut rows = stmt.query(params_from_iter(binds)).map_err(sql_err)?;
            while let Some(row) = rows.next().map_err(sql_err)? {
                out.insert(row.get::<_, String>(0).map_err(sql_err)?, bytes_to_f32_vec(&row.get::<_, Vec<u8>>(1).map_err(sql_err)?));
            }
        }
        Ok(out)
    }).await
}

#[cfg(test)]
#[path = "rusqlite_hotpaths_tests.rs"]
mod tests;
