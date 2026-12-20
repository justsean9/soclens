//! Tier 2C SQL-pushed tenant-scoped reads, queue summary projections, O(1) chat
//! probes, keyset pagination, and batched embedding lookups.

use crate::embeddings_repo::bytes_to_f32_vec;
use crate::perf::migrations_perf::sanitize_fts5_match_query;
use crate::perf::{ChatMessagePage, QueueItemSummary, QueueListOptions};
use crate::{DbPool, StorageError};
use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use soclens_core::entity_map::{EntityKind, SocEntity, SocEntityEdge};
use soclens_core::static_context::{StaticContextEntry, StaticContextKind};
use soclens_core::{
    normalize_chat_tenant_id, AiTriageAssessment, AlertQueueItem, AlertSource, ChatMessage,
    NormalizedAlertEvidence, SocLearningEntry,
};
use sqlx::{Database, Encode, QueryBuilder, Row, Type};
use std::collections::{HashMap, HashSet};

const DEFAULT_QUEUE_LIMIT: usize = 200;
const MAX_QUEUE_LIMIT: usize = 1000;
const MAX_LIST_LIMIT: usize = 500;
const MAX_EDGES_LIMIT: usize = 1000;
const MAX_LIKE_QUERY_BYTES: usize = 512;
const SQLITE_IN_CHUNK_SIZE: usize = 500;

macro_rules! queue_summary_cols { () => { "id, workspace_id, source, external_id, title, severity, status, disposition, assignee, tenant_id, entities_json, summary, occurred_at, updated_at, unread, source_label, source_category, ai_triage_json, closeout_note, closed_at, closed_by, fingerprint, status_label, disposition_label, notes_json, instance_id, instance_name" }; }
macro_rules! queue_full_cols { () => { "id, workspace_id, source, external_id, title, severity, status, disposition, assignee, tenant_id, entities_json, summary, raw_json, occurred_at, updated_at, unread, source_label, source_category, ai_triage_json, evidence_json, closeout_note, closed_at, closed_by, fingerprint, status_label, disposition_label, notes_json, instance_id, instance_name" }; }

/// Queue summary projection columns (strictly omits `raw_json` and `evidence_json`).
pub const QUEUE_SUMMARY_SELECT_COLS: &str = queue_summary_cols!();

/// Full queue item columns (includes `raw_json` and `evidence_json`).
pub const QUEUE_FULL_SELECT_COLS: &str = queue_full_cols!();

/// PostgreSQL `alert_entities` + GIN `tsvector` entity search query for `global` scope.
pub const QUERY_ALERTS_FOR_ENTITY_PG_GLOBAL_SQL: &str = concat!(
    "SELECT ", queue_summary_cols!(),
    " FROM queue_items q WHERE q.id IN (SELECT ae.alert_id FROM alert_entities ae WHERE ae.entity_lower = $1 AND LOWER(TRIM(ae.tenant_id)) IN ('', 'global') UNION SELECT q2.id FROM queue_items q2 WHERE to_tsvector('simple', coalesce(title,'') || ' ' || coalesce(summary,'') || ' ' || coalesce(entities_json,'') || ' ' || coalesce(external_id,'')) @@ plainto_tsquery('simple', $2) AND LOWER(TRIM(q2.tenant_id)) IN ('', 'global')) AND LOWER(TRIM(q.tenant_id)) IN ('', 'global') ORDER BY q.occurred_at DESC, q.id DESC LIMIT $3"
);

/// PostgreSQL `alert_entities` + GIN `tsvector` entity search query for a tenant + `global`.
pub const QUERY_ALERTS_FOR_ENTITY_PG_TENANT_SQL: &str = concat!(
    "SELECT ", queue_summary_cols!(),
    " FROM queue_items q WHERE q.id IN (SELECT ae.alert_id FROM alert_entities ae WHERE ae.entity_lower = $1 AND LOWER(TRIM(ae.tenant_id)) IN ($3, '', 'global') UNION SELECT q2.id FROM queue_items q2 WHERE to_tsvector('simple', coalesce(title,'') || ' ' || coalesce(summary,'') || ' ' || coalesce(entities_json,'') || ' ' || coalesce(external_id,'')) @@ plainto_tsquery('simple', $2) AND LOWER(TRIM(q2.tenant_id)) IN ($3, '', 'global')) AND LOWER(TRIM(q.tenant_id)) IN ($3, '', 'global') ORDER BY q.occurred_at DESC, q.id DESC LIMIT $4"
);

/// PostgreSQL single-roundtrip batched embedding lookup using `= ANY($4)`.
pub const GET_EMBEDDING_VECTORS_BATCH_PG_SQL: &str =
    "SELECT entity_id, vector_bytes FROM embedding_vectors WHERE tenant_id = $1 AND entity_kind = $2 AND model_id = $3 AND entity_id = ANY($4)";

/// Projected result returned by [`list_queue_items_bounded`].
pub enum BoundedQueueItems {
    Summary(Vec<QueueItemSummary>),
    Full(Vec<AlertQueueItem>),
}

macro_rules! fetch_qb {
    ($pool:expr, $mapper:expr, |$db:ident| $build:block) => {
        match $pool {
            DbPool::Sqlite(sq) => {
                type $db = sqlx::Sqlite;
                $build
                    .build()
                    .fetch_all(sq)
                    .await?
                    .iter()
                    .map($mapper)
                    .collect::<Result<Vec<_>, _>>()?
            }
            DbPool::Postgres(pg) => {
                type $db = sqlx::Postgres;
                $build
                    .build()
                    .fetch_all(pg)
                    .await?
                    .iter()
                    .map($mapper)
                    .collect::<Result<Vec<_>, _>>()?
            }
        }
    };
}

fn norm_tid(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        "global".into()
    } else {
        t.to_ascii_lowercase()
    }
}

fn tenant_ok(entry_tid: &str, scope: &str) -> bool {
    let e = norm_tid(entry_tid);
    e == "global" || e == scope
}

pub(crate) fn is_invisible(ch: char) -> bool {
    matches!(ch, '\u{200B}'..='\u{200D}' | '\u{2060}' | '\u{FEFF}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{E0000}'..='\u{E007F}')
}

pub(crate) fn clean_entity_needle(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|ch| !ch.is_control() && !is_invisible(*ch))
        .collect()
}

pub(crate) fn check_entity_needle(needle: &str) -> Result<bool, StorageError> {
    if needle.trim().is_empty() {
        return Ok(false);
    }
    if needle.contains('\0') || needle.len() > 256 || needle.split_whitespace().count() > 8 {
        return Err(StorageError::Validation(
            "Invalid entity search needle".into(),
        ));
    }
    Ok(true)
}

pub(crate) fn is_visible_punctuation_err(needle: &str, msg: &str) -> bool {
    msg.contains("no searchable terms")
        && needle
            .chars()
            .any(|c| !c.is_control() && !is_invisible(c) && !c.is_whitespace())
}

fn parse_dt(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}
fn opt_dt(raw: Option<String>) -> Option<DateTime<Utc>> {
    raw.as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
}
fn json_or<T: DeserializeOwned + Default>(raw: &str) -> T {
    if raw.trim().is_empty() {
        T::default()
    } else {
        serde_json::from_str(raw).unwrap_or_default()
    }
}
fn lim_i64(limit: usize, max: usize) -> i64 {
    i64::try_from(limit.clamp(1, max)).unwrap_or(i64::MAX)
}

fn escape_like(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

pub(crate) fn like_pattern(query: Option<&str>) -> Result<Option<String>, StorageError> {
    let Some(raw) = query else { return Ok(None) };
    if raw.contains('\0') {
        return Err(StorageError::Validation(
            "Search query must not contain NUL bytes".into(),
        ));
    }
    let t = raw.trim();
    if t.is_empty() {
        return Ok(None);
    }
    if t.len() > MAX_LIKE_QUERY_BYTES {
        return Err(StorageError::Validation(format!(
            "Search query exceeds {MAX_LIKE_QUERY_BYTES} bytes"
        )));
    }
    Ok(Some(format!("%{}%", escape_like(&t.to_ascii_lowercase()))))
}

fn check_cursor<'a>(
    ts: Option<&'a str>,
    id: Option<&'a str>,
) -> Result<(Option<&'a str>, Option<&'a str>), StorageError> {
    let (ts, id) = (
        ts.map(str::trim).filter(|s| !s.is_empty()),
        id.map(str::trim).filter(|s| !s.is_empty()),
    );
    if ts.is_none() && id.is_some() {
        return Err(StorageError::Validation(
            "before_id requires a matching timestamp cursor".into(),
        ));
    }
    Ok((ts, id))
}

fn push_tenant_col<DB: Database>(
    qb: &mut QueryBuilder<DB>,
    col: &'static str,
    tid: &str,
    allow_global: bool,
) where
    for<'q> String: Encode<'q, DB> + Type<DB>,
{
    qb.push("LOWER(TRIM(").push(col).push("))");
    if tid == "global" {
        qb.push(" IN ('', 'global')");
    } else if allow_global {
        qb.push(" IN (")
            .push_bind(tid.to_string())
            .push(", '', 'global')");
    } else {
        qb.push(" = ").push_bind(tid.to_string());
    }
}

fn push_tenant<DB: Database>(qb: &mut QueryBuilder<DB>, tid: &str, allow_global: bool)
where
    for<'q> String: Encode<'q, DB> + Type<DB>,
{
    push_tenant_col(qb, "tenant_id", tid, allow_global);
}

fn push_like<DB: Database>(qb: &mut QueryBuilder<DB>, cols: &[&'static str], pat: &str)
where
    for<'q> String: Encode<'q, DB> + Type<DB>,
{
    qb.push(" AND (");
    for (i, col) in cols.iter().enumerate() {
        if i > 0 {
            qb.push(" OR ");
        }
        qb.push("LOWER(")
            .push(*col)
            .push(") LIKE ")
            .push_bind(pat.to_string())
            .push(r" ESCAPE '\'");
    }
    qb.push(")");
}

fn push_keyset<DB: Database>(
    qb: &mut QueryBuilder<DB>,
    col: &'static str,
    ts: Option<&str>,
    id: Option<&str>,
) where
    for<'q> String: Encode<'q, DB> + Type<DB>,
{
    match (ts, id) {
        (Some(t), Some(i)) => {
            qb.push(" AND (")
                .push(col)
                .push(", id) < (")
                .push_bind(t.to_string())
                .push(", ")
                .push_bind(i.to_string())
                .push(")");
        }
        (Some(t), None) => {
            qb.push(" AND ")
                .push(col)
                .push(" < ")
                .push_bind(t.to_string());
        }
        _ => {}
    }
}

fn get_i64<R: Row>(r: &R, col: &str) -> Result<i64, sqlx::Error>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + Type<R::Database>,
{
    r.try_get::<i64, _>(col)
        .or_else(|_| r.try_get::<i32, _>(col).map(i64::from))
}

macro_rules! jopt {
    ($r:expr, $col:expr) => {
        json_or(&$r.try_get::<String, _>($col).unwrap_or_default())
    };
}

macro_rules! map_row_fn {
    ($name:ident -> $ret:ty, |$r:ident| $body:block) => {
        fn $name<R: Row>($r: &R) -> Result<$ret, StorageError>
        where
            for<'a> &'a str: sqlx::ColumnIndex<R>,
            for<'a> String: sqlx::Decode<'a, R::Database> + Type<R::Database>,
            for<'a> Option<String>: sqlx::Decode<'a, R::Database> + Type<R::Database>,
            for<'a> f64: sqlx::Decode<'a, R::Database> + Type<R::Database>,
            for<'a> i64: sqlx::Decode<'a, R::Database> + Type<R::Database>,
            for<'a> i32: sqlx::Decode<'a, R::Database> + Type<R::Database>,
            for<'a> bool: sqlx::Decode<'a, R::Database> + Type<R::Database>,
        $body
    };
}

map_row_fn!(map_queue_summary -> QueueItemSummary, |r| {
    let source = AlertSource::from_str_lossy(&r.try_get::<String, _>("source")?);
    let raw_label: String = r.try_get("source_label").unwrap_or_default();
    let raw_cat: String = r.try_get("source_category").unwrap_or_default();
    let triage_s: String = r.try_get("ai_triage_json").unwrap_or_default();
    Ok(QueueItemSummary {
        id: r.try_get("id")?,
        workspace_id: r.try_get("workspace_id")?,
        source_label: if raw_label.trim().is_empty() { source.default_display_label() } else { raw_label },
        source_category: if raw_cat.trim().is_empty() { source.default_category().to_string() } else { raw_cat },
        source,
        external_id: r.try_get("external_id")?,
        title: r.try_get("title")?,
        severity: r.try_get("severity")?,
        status: r.try_get("status")?,
        disposition: r.try_get("disposition")?,
        assignee: r.try_get("assignee")?,
        tenant_id: r.try_get("tenant_id")?,
        entities: json_or(&r.try_get::<String, _>("entities_json")?),
        summary: r.try_get("summary")?,
        occurred_at: parse_dt(&r.try_get::<String, _>("occurred_at")?),
        updated_at: parse_dt(&r.try_get::<String, _>("updated_at")?),
        unread: r.try_get::<i32, _>("unread")? != 0,
        ai_triage: (!triage_s.trim().is_empty()).then(|| serde_json::from_str::<AiTriageAssessment>(&triage_s).ok()).flatten(),
        closeout_note: r.try_get("closeout_note").unwrap_or_default(),
        closed_at: opt_dt(r.try_get("closed_at").ok().flatten()),
        closed_by: r.try_get::<Option<String>, _>("closed_by").ok().flatten().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        fingerprint: r.try_get("fingerprint").unwrap_or_default(),
        status_label: r.try_get("status_label").unwrap_or_default(),
        disposition_label: r.try_get("disposition_label").unwrap_or_default(),
        notes: jopt!(r, "notes_json"),
        instance_id: r.try_get("instance_id").unwrap_or_default(),
        instance_name: r.try_get("instance_name").unwrap_or_default(),
    })
});

map_row_fn!(map_queue_full -> AlertQueueItem, |r| {
    let s = map_queue_summary(r)?;
    let raw_s: String = r.try_get("raw_json")?;
    let ev_s: String = r.try_get("evidence_json").unwrap_or_default();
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
        evidence: (!ev_s.trim().is_empty()).then(|| serde_json::from_str::<NormalizedAlertEvidence>(&ev_s).ok()).flatten(),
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
});

map_row_fn!(map_learning -> SocLearningEntry, |r| {
    Ok(SocLearningEntry {
        id: r.try_get("id")?,
        tenant_id: r.try_get("tenant_id")?,
        tenant_field: r.try_get("tenant_field")?,
        tenant_scope: r.try_get("tenant_scope")?,
        category: r.try_get("category")?,
        title: r.try_get("title")?,
        lesson: r.try_get("lesson")?,
        status: r.try_get("status")?,
        source: r.try_get("source")?,
        tags: json_or(&r.try_get::<String, _>("tags_json")?),
        created_at: parse_dt(&r.try_get::<String, _>("created_at")?),
        fingerprint: r.try_get("fingerprint").unwrap_or_default(),
        confidence: r.try_get("confidence").unwrap_or(0.75),
        seen_count: get_i64(r, "seen_count").unwrap_or(1),
        use_count: get_i64(r, "use_count").unwrap_or(0),
        pinned: r.try_get::<bool, _>("pinned").or_else(|_| r.try_get::<i64, _>("pinned").map(|n| n != 0)).unwrap_or(false),
        expires_at: opt_dt(r.try_get("expires_at").ok().flatten()),
        updated_at: opt_dt(r.try_get("updated_at").ok().flatten()),
        linked_entities: jopt!(r, "linked_entities_json"),
        predicates: jopt!(r, "predicates_json"),
    })
});

map_row_fn!(map_entity -> SocEntity, |r| {
    Ok(SocEntity {
        entity_id: r.try_get("entity_id")?,
        entity_type: EntityKind::from_str_lossy(&r.try_get::<String, _>("entity_type")?),
        canonical_name: r.try_get("canonical_name")?,
        display_name: r.try_get("display_name")?,
        tenant_id: r.try_get("tenant_id")?,
        aliases: json_or(&r.try_get::<String, _>("aliases_json")?),
        attributes: serde_json::from_str(&r.try_get::<String, _>("attributes_json")?).unwrap_or_else(|_| serde_json::json!({})),
        source: r.try_get("source")?,
        confidence: r.try_get("confidence").unwrap_or(0.85),
        sighting_count: get_i64(r, "sighting_count")?,
        risk_level: r.try_get("risk_level")?,
        priority: r.try_get("priority").unwrap_or_else(|_| "unknown".into()),
        category_tags: jopt!(r, "category_tags_json"),
        bunit: r.try_get("bunit").unwrap_or_default(),
        owner: r.try_get("owner").unwrap_or_default(),
        mapping_status: r.try_get("mapping_status").unwrap_or_else(|_| "unmapped".into()),
        source_platforms: jopt!(r, "source_platforms_json"),
        first_seen_at: parse_dt(&r.try_get::<String, _>("first_seen_at")?),
        last_seen_at: parse_dt(&r.try_get::<String, _>("last_seen_at")?),
    })
});

map_row_fn!(map_edge -> SocEntityEdge, |r| {
    Ok(SocEntityEdge {
        edge_id: r.try_get("edge_id")?,
        src_entity_id: r.try_get("src_entity_id")?,
        rel_type: r.try_get("rel_type")?,
        dst_entity_id: r.try_get("dst_entity_id")?,
        tenant_id: r.try_get("tenant_id")?,
        source: r.try_get("source")?,
        evidence_summary: r.try_get("evidence_summary")?,
        confidence: r.try_get("confidence").unwrap_or(0.85),
        observation_count: get_i64(r, "observation_count")?,
        first_seen_at: parse_dt(&r.try_get::<String, _>("first_seen_at")?),
        last_seen_at: parse_dt(&r.try_get::<String, _>("last_seen_at")?),
    })
});

map_row_fn!(map_static -> StaticContextEntry, |r| {
    Ok(StaticContextEntry {
        id: r.try_get("id")?,
        tenant_id: r.try_get("tenant_id")?,
        kind: StaticContextKind::from_str_lossy(&r.try_get::<String, _>("kind")?),
        key: r.try_get("lookup_key")?,
        title: r.try_get("title")?,
        body: r.try_get("body")?,
        priority: r.try_get("priority")?,
        category_tags: json_or(&r.try_get::<String, _>("category_tags_json")?),
        bunit: r.try_get("bunit")?,
        owner: r.try_get("owner")?,
        expected_ips: json_or(&r.try_get::<String, _>("expected_ips_json")?),
        expected_processes: json_or(&r.try_get::<String, _>("expected_processes_json")?),
        aliases: json_or(&r.try_get::<String, _>("aliases_json")?),
        predicates: json_or(&r.try_get::<String, _>("predicates_json")?),
        source: r.try_get("source")?,
        created_at: parse_dt(&r.try_get::<String, _>("created_at")?),
        updated_at: parse_dt(&r.try_get::<String, _>("updated_at")?),
    })
});

map_row_fn!(map_chat_ts -> (String, ChatMessage), |r| {
    let raw_ts: String = r.try_get("created_at")?;
    let (sigma_s, prop_s): (Option<String>, Option<String>) = (r.try_get("sigma_card_json")?, r.try_get("learning_proposal_json")?);
    let msg = ChatMessage {
        id: r.try_get("id")?,
        scope_type: r.try_get("scope_type")?,
        scope_id: r.try_get("scope_id")?,
        sub_id: r.try_get("sub_id")?,
        tenant_id: normalize_chat_tenant_id(&r.try_get::<String, _>("tenant_id")?),
        role: r.try_get("role")?,
        author: r.try_get("author")?,
        content: r.try_get("content")?,
        thinking_steps: json_or(&r.try_get::<String, _>("thinking_steps_json")?),
        tool_calls: json_or(&r.try_get::<String, _>("tool_calls_json")?),
        matched_findings: json_or(&r.try_get::<String, _>("matched_findings_json")?),
        sigma_card: sigma_s.as_deref().and_then(|s| serde_json::from_str(s).ok()),
        learning_proposal: prop_s.as_deref().and_then(|s| serde_json::from_str(s).ok()),
        created_at: parse_dt(&raw_ts),
    };
    Ok((raw_ts, msg))
});

fn queue_qb<DB: Database>(
    prefix: &'static str,
    ws: &str,
    tid: Option<&str>,
    status: Option<&str>,
    ts: Option<&str>,
    id: Option<&str>,
    lim: i64,
) -> QueryBuilder<DB>
where
    for<'q> String: Encode<'q, DB> + Type<DB>,
    for<'q> i64: Encode<'q, DB> + Type<DB>,
{
    let mut qb = QueryBuilder::<DB>::new(prefix);
    qb.push(" FROM queue_items WHERE workspace_id = ")
        .push_bind(ws.to_string());
    if let Some(t) = tid {
        qb.push(" AND ");
        push_tenant(&mut qb, t, false);
    }
    if let Some(s) = status {
        qb.push(" AND LOWER(TRIM(status)) = ")
            .push_bind(s.to_string());
    }
    push_keyset(&mut qb, "occurred_at", ts, id);
    qb.push(" ORDER BY occurred_at DESC, id DESC LIMIT ")
        .push_bind(lim);
    qb
}

/// Keyset-paginated queue query with optional summary projection omitting `raw_json` and
/// `evidence_json`, strict case-insensitive `tenant_id` filtering, and clamped `LIMIT`.
pub async fn list_queue_items_bounded(
    pool: &DbPool,
    workspace_id: &str,
    opts: &QueueListOptions,
) -> Result<BoundedQueueItems, StorageError> {
    let (ts, id) = check_cursor(
        opts.before_occurred_at.as_deref(),
        opts.before_id.as_deref(),
    )?;
    let tid = opts.tenant_id.as_deref().map(norm_tid);
    let st = opts
        .status
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let lim = lim_i64(opts.limit.unwrap_or(DEFAULT_QUEUE_LIMIT), MAX_QUEUE_LIMIT);
    if opts.summary_only {
        let mut items = fetch_qb!(pool, map_queue_summary, |DB| {
            queue_qb::<DB>(
                concat!("SELECT ", queue_summary_cols!()),
                workspace_id,
                tid.as_deref(),
                st.as_deref(),
                ts,
                id,
                lim,
            )
        });
        if let Some(t) = tid.as_deref() {
            items.retain(|i| norm_tid(&i.tenant_id) == t);
        }
        Ok(BoundedQueueItems::Summary(items))
    } else {
        let mut items = fetch_qb!(pool, map_queue_full, |DB| {
            queue_qb::<DB>(
                concat!("SELECT ", queue_full_cols!()),
                workspace_id,
                tid.as_deref(),
                st.as_deref(),
                ts,
                id,
                lim,
            )
        });
        if let Some(t) = tid.as_deref() {
            items.retain(|i| norm_tid(&i.tenant_id) == t);
        }
        Ok(BoundedQueueItems::Full(items))
    }
}

/// SQL-pushed approved learnings read enforcing `global`-only vs `tenant + global` isolation.
pub async fn query_relevant_learnings_sql(
    pool: &DbPool,
    tenant_id: &str,
    query: Option<&str>,
    limit: usize,
) -> Result<Vec<SocLearningEntry>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let (tid, pat, lim) = (
        norm_tid(tenant_id),
        like_pattern(query)?,
        lim_i64(limit, MAX_LIST_LIMIT),
    );
    let mut rows = fetch_qb!(pool, map_learning, |DB| {
        let mut qb = QueryBuilder::<DB>::new("SELECT id, tenant_id, tenant_field, tenant_scope, category, title, lesson, status, source, tags_json, created_at, fingerprint, confidence, seen_count, use_count, pinned, expires_at, updated_at, linked_entities_json, predicates_json FROM soc_learnings WHERE LOWER(TRIM(status)) = 'approved' AND ");
        push_tenant(&mut qb, &tid, true);
        if let Some(p) = pat.as_deref() {
            push_like(&mut qb, &["title", "lesson", "category", "tags_json"], p);
        }
        qb.push(" ORDER BY pinned DESC, created_at DESC LIMIT ")
            .push_bind(lim);
        qb
    });
    rows.retain(|e| {
        e.status.trim().eq_ignore_ascii_case("approved") && tenant_ok(&e.tenant_id, &tid)
    });
    Ok(rows)
}

/// SQL-pushed entity list read enforcing strict tenant isolation and optional type/LIKE filters.
pub async fn list_entities_sql(
    pool: &DbPool,
    tenant_id: &str,
    entity_type: Option<&str>,
    query: Option<&str>,
    limit: usize,
) -> Result<Vec<SocEntity>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let tid = norm_tid(tenant_id);
    let etype = entity_type
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "__all__" && s != "all");
    let (pat, lim) = (like_pattern(query)?, lim_i64(limit, MAX_LIST_LIMIT));
    let mut rows = fetch_qb!(pool, map_entity, |DB| {
        let mut qb = QueryBuilder::<DB>::new("SELECT entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, priority, category_tags_json, bunit, owner, mapping_status, source_platforms_json, first_seen_at, last_seen_at FROM soc_entities WHERE ");
        push_tenant(&mut qb, &tid, true);
        if let Some(tf) = etype.as_deref() {
            qb.push(" AND LOWER(TRIM(entity_type)) = ")
                .push_bind(tf.to_string());
        }
        if let Some(p) = pat.as_deref() {
            push_like(
                &mut qb,
                &["canonical_name", "display_name", "aliases_json"],
                p,
            );
        }
        qb.push(" ORDER BY sighting_count DESC, last_seen_at DESC LIMIT ")
            .push_bind(lim);
        qb
    });
    rows.retain(|e| tenant_ok(&e.tenant_id, &tid));
    Ok(rows)
}

/// SQL-pushed entity-edge list read enforcing strict tenant isolation and optional endpoint filter.
pub async fn list_edges_sql(
    pool: &DbPool,
    tenant_id: &str,
    entity_id: Option<&str>,
    limit: usize,
) -> Result<Vec<SocEntityEdge>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let (tid, eid, lim) = (
        norm_tid(tenant_id),
        entity_id.map(str::trim).filter(|s| !s.is_empty()),
        lim_i64(limit, MAX_EDGES_LIMIT),
    );
    let mut rows = fetch_qb!(pool, map_edge, |DB| {
        let mut qb = QueryBuilder::<DB>::new("SELECT edge_id, src_entity_id, rel_type, dst_entity_id, tenant_id, source, evidence_summary, confidence, observation_count, first_seen_at, last_seen_at FROM soc_entity_edges WHERE ");
        push_tenant(&mut qb, &tid, true);
        if let Some(id) = eid {
            qb.push(" AND (src_entity_id = ")
                .push_bind(id.to_string())
                .push(" OR dst_entity_id = ")
                .push_bind(id.to_string())
                .push(")");
        }
        qb.push(" ORDER BY observation_count DESC, last_seen_at DESC LIMIT ")
            .push_bind(lim);
        qb
    });
    rows.retain(|e| tenant_ok(&e.tenant_id, &tid));
    Ok(rows)
}

/// SQL-pushed static context list read enforcing strict `global`-only vs `tenant + global` isolation.
pub async fn list_static_context_sql(
    pool: &DbPool,
    tenant_id: &str,
    category: Option<&str>,
    limit: usize,
) -> Result<Vec<StaticContextEntry>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let tid = norm_tid(tenant_id);
    let kind = category
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all" && s != "__all__");
    let lim = lim_i64(limit, MAX_LIST_LIMIT);
    let mut rows = fetch_qb!(pool, map_static, |DB| {
        let mut qb = QueryBuilder::<DB>::new("SELECT id, tenant_id, kind, lookup_key, title, body, priority, category_tags_json, bunit, owner, expected_ips_json, expected_processes_json, aliases_json, predicates_json, source, created_at, updated_at FROM soc_static_context WHERE ");
        push_tenant(&mut qb, &tid, true);
        if let Some(k) = kind.as_deref() {
            qb.push(" AND LOWER(TRIM(kind)) = ")
                .push_bind(k.to_string());
        }
        qb.push(" ORDER BY updated_at DESC, title ASC LIMIT ")
            .push_bind(lim);
        qb
    });
    rows.retain(|e| tenant_ok(&e.tenant_id, &tid));
    Ok(rows)
}

/// Fast entity-to-alert lookup backed by `alert_entities` + SQLite FTS5 (or PostgreSQL GIN
/// `tsvector`), with fail-closed query sanitization and multi-layer tenant isolation.
pub async fn query_alerts_for_entity_fast(
    pool: &DbPool,
    tenant_id: &str,
    entity_needle: &str,
    limit: usize,
) -> Result<Vec<QueueItemSummary>, StorageError> {
    if entity_needle.contains('\0') {
        return Err(StorageError::Validation(
            "Entity search needle must not contain NUL bytes".into(),
        ));
    }
    let trimmed = entity_needle.trim();
    let fts_q = sanitize_fts5_match_query(trimmed)?;
    if limit == 0 {
        return Ok(Vec::new());
    }
    let sanitized_needle = clean_entity_needle(trimmed);
    let entity_lc = sanitized_needle.to_lowercase();
    let (tid, lim) = (norm_tid(tenant_id), lim_i64(limit, MAX_LIST_LIMIT));
    let is_global = tid == "global";
    let mut rows = match pool {
        DbPool::Sqlite(sq) => {
            let mut qb = QueryBuilder::<sqlx::Sqlite>::new(concat!("SELECT ", queue_summary_cols!(), " FROM queue_items q WHERE q.id IN (SELECT ae.alert_id FROM alert_entities ae WHERE ae.entity_lower = "));
            qb.push_bind(entity_lc.clone()).push(" AND ");
            push_tenant_col(&mut qb, "ae.tenant_id", &tid, true);
            qb.push(" UNION SELECT q2.id FROM queue_items_fts f JOIN queue_items q2 ON q2.rowid = f.rowid WHERE queue_items_fts MATCH ").push_bind(fts_q).push(" AND ");
            push_tenant_col(&mut qb, "q2.tenant_id", &tid, true);
            qb.push(") AND ");
            push_tenant_col(&mut qb, "q.tenant_id", &tid, true);
            qb.push(" ORDER BY q.occurred_at DESC, q.id DESC LIMIT ")
                .push_bind(lim);
            qb.build()
                .fetch_all(sq)
                .await?
                .iter()
                .map(map_queue_summary)
                .collect::<Result<Vec<_>, _>>()?
        }
        DbPool::Postgres(pg) => {
            let q = if is_global {
                sqlx::query(QUERY_ALERTS_FOR_ENTITY_PG_GLOBAL_SQL)
                    .bind(&entity_lc)
                    .bind(&sanitized_needle)
                    .bind(lim)
            } else {
                sqlx::query(QUERY_ALERTS_FOR_ENTITY_PG_TENANT_SQL)
                    .bind(&entity_lc)
                    .bind(&sanitized_needle)
                    .bind(&tid)
                    .bind(lim)
            };
            q.fetch_all(pg)
                .await?
                .iter()
                .map(map_queue_summary)
                .collect::<Result<Vec<_>, _>>()?
        }
    };
    rows.retain(|item| tenant_ok(&item.tenant_id, &tid));
    Ok(rows)
}

/// O(1) existence probe for whether a chat scope has at least one persisted message.
pub async fn has_any_chat_message(
    pool: &DbPool,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
) -> Result<bool, StorageError> {
    let rows = fetch_qb!(pool, |_| Ok::<(), StorageError>(()), |DB| {
        let mut qb = QueryBuilder::<DB>::new("SELECT 1 FROM chat_messages WHERE scope_type = ");
        qb.push_bind(scope_type.to_string())
            .push(" AND scope_id = ")
            .push_bind(scope_id.to_string())
            .push(" AND sub_id = ")
            .push_bind(sub_id.to_string())
            .push(" LIMIT 1");
        qb
    });
    Ok(!rows.is_empty())
}

/// O(1) lookup of the earliest `role = 'user'` message content for a chat scope.
pub async fn get_first_user_message_content(
    pool: &DbPool,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
) -> Result<Option<String>, StorageError> {
    let mut rows = fetch_qb!(
        pool,
        |r| r
            .try_get::<String, _>("content")
            .map_err(StorageError::from),
        |DB| {
            let mut qb =
                QueryBuilder::<DB>::new("SELECT content FROM chat_messages WHERE scope_type = ");
            qb.push_bind(scope_type.to_string())
                .push(" AND scope_id = ")
                .push_bind(scope_id.to_string())
                .push(" AND sub_id = ")
                .push_bind(sub_id.to_string())
                .push(" AND role = 'user' ORDER BY created_at ASC, id ASC LIMIT 1");
            qb
        }
    );
    Ok(rows.pop())
}

/// Keyset-paginated slice of chat messages fetched newest-first (`limit + 1` probe) and
/// returned oldest-to-newest for display.
pub async fn list_chat_messages_paged(
    pool: &DbPool,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
    before_created_at: Option<&str>,
    before_id: Option<&str>,
    limit: usize,
) -> Result<ChatMessagePage, StorageError> {
    let (ts, id) = check_cursor(before_created_at, before_id)?;
    if limit == 0 {
        return Ok(ChatMessagePage {
            messages: Vec::new(),
            has_more: false,
            oldest_created_at: None,
            oldest_id: None,
        });
    }
    let eff_limit = limit.clamp(1, MAX_LIST_LIMIT);
    let fetch_limit = i64::try_from(eff_limit.saturating_add(1)).unwrap_or(i64::MAX);
    let mut rows = fetch_qb!(pool, map_chat_ts, |DB| {
        let mut qb = QueryBuilder::<DB>::new("SELECT id, scope_type, scope_id, sub_id, tenant_id, role, author, content, thinking_steps_json, tool_calls_json, matched_findings_json, sigma_card_json, learning_proposal_json, created_at FROM chat_messages WHERE scope_type = ");
        qb.push_bind(scope_type.to_string())
            .push(" AND scope_id = ")
            .push_bind(scope_id.to_string())
            .push(" AND sub_id = ")
            .push_bind(sub_id.to_string());
        push_keyset(&mut qb, "created_at", ts, id);
        qb.push(" ORDER BY created_at DESC, id DESC LIMIT ")
            .push_bind(fetch_limit);
        qb
    });
    let has_more = rows.len() > eff_limit;
    rows.truncate(eff_limit);
    rows.reverse();
    let oldest_created_at = rows.first().map(|(raw_ts, _)| raw_ts.clone());
    let oldest_id = rows.first().map(|(_, m)| m.id.clone());
    Ok(ChatMessagePage {
        messages: rows.into_iter().map(|(_, m)| m).collect(),
        has_more,
        oldest_created_at,
        oldest_id,
    })
}

/// Batched embedding vector lookup scoped strictly to `(tenant_id, entity_kind, model_id)`.
///
/// Short-circuits immediately on empty input, chunks SQLite `IN (...)` queries to stay within
/// bind-parameter limits, and uses a single `= ANY($4)` query on PostgreSQL.
pub async fn get_embedding_vectors_batch(
    pool: &DbPool,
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
    let mut out = HashMap::with_capacity(unique_ids.len());
    match pool {
        DbPool::Sqlite(sq) => {
            for chunk in unique_ids.chunks(SQLITE_IN_CHUNK_SIZE) {
                let mut qb = QueryBuilder::<sqlx::Sqlite>::new(
                    "SELECT entity_id, vector_bytes FROM embedding_vectors WHERE tenant_id = ",
                );
                qb.push_bind(tenant_id.to_string())
                    .push(" AND entity_kind = ")
                    .push_bind(entity_kind.to_string())
                    .push(" AND model_id = ")
                    .push_bind(model_id.to_string())
                    .push(" AND entity_id IN (");
                let mut sep = qb.separated(", ");
                for id in chunk {
                    sep.push_bind(id.as_str());
                }
                sep.push_unseparated(")");
                for r in qb.build().fetch_all(sq).await? {
                    out.insert(
                        r.try_get("entity_id")?,
                        bytes_to_f32_vec(&r.try_get::<Vec<u8>, _>("vector_bytes")?),
                    );
                }
            }
        }
        DbPool::Postgres(pg) => {
            for r in sqlx::query(GET_EMBEDDING_VECTORS_BATCH_PG_SQL)
                .bind(tenant_id)
                .bind(entity_kind)
                .bind(model_id)
                .bind(&unique_ids)
                .fetch_all(pg)
                .await?
            {
                out.insert(
                    r.try_get("entity_id")?,
                    bytes_to_f32_vec(&r.try_get::<Vec<u8>, _>("vector_bytes")?),
                );
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "fast_queries_tests.rs"]
mod tests;
