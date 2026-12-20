use crate::{knowledge_repo, static_context_repo, DbPool, StorageError};
use chrono::{DateTime, Utc};
use soclens_core::entity_drift::reconcile_entities_and_detect_drift;
use soclens_core::entity_map::{
    extract_entities_and_edges_from_alert, extract_entities_from_knowledge,
    extract_predicates_from_text, EntityAlertRef, EntityKind, EntityMapRebuildReport,
    EntityNeighborhood, ExtractedEntityGraph, SocEntity, SocEntityEdge,
};
use soclens_core::{AlertQueueItem, SocLearningEntry};
use sqlx::{QueryBuilder, Row};
use std::collections::{BTreeSet, HashSet};

fn tenant_matches(entry_tid: &str, scope: Option<&str>) -> bool {
    let et = entry_tid.trim();
    match scope.map(str::trim) {
        Some(raw) if raw.is_empty() || raw.eq_ignore_ascii_case("global") => {
            et.is_empty() || et.eq_ignore_ascii_case("global")
        }
        Some(tid) => {
            et.eq_ignore_ascii_case(tid) || et.is_empty() || et.eq_ignore_ascii_case("global")
        }
        None => true,
    }
}

fn risk_rank(r: &str) -> u8 {
    match r.trim().to_ascii_lowercase().as_str() {
        "malicious" => 4,
        "suspicious" => 3,
        "benign" => 2,
        _ => 1,
    }
}

fn merge_risk(old: &str, new: &str) -> String {
    if risk_rank(new) >= risk_rank(old) {
        new.to_string()
    } else {
        old.to_string()
    }
}

fn parse_dt(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn map_entity_row<R: Row>(r: &R) -> Result<SocEntity, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> f64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let etype: String = r.try_get("entity_type")?;
    let aliases_s: String = r.try_get("aliases_json")?;
    let attrs_s: String = r.try_get("attributes_json")?;
    let first_s: String = r.try_get("first_seen_at")?;
    let last_s: String = r.try_get("last_seen_at")?;
    let priority: String = r.try_get("priority").unwrap_or_else(|_| "unknown".into());
    let cats_s: String = r
        .try_get("category_tags_json")
        .unwrap_or_else(|_| "[]".into());
    let bunit: String = r.try_get("bunit").unwrap_or_default();
    let owner: String = r.try_get("owner").unwrap_or_default();
    let mapping_status: String = r
        .try_get("mapping_status")
        .unwrap_or_else(|_| "unmapped".into());
    let platforms_s: String = r
        .try_get("source_platforms_json")
        .unwrap_or_else(|_| "[]".into());
    let sighting_count = r
        .try_get::<i64, _>("sighting_count")
        .or_else(|_| r.try_get::<i32, _>("sighting_count").map(i64::from))?;
    Ok(SocEntity {
        entity_id: r.try_get("entity_id")?,
        entity_type: EntityKind::from_str_lossy(&etype),
        canonical_name: r.try_get("canonical_name")?,
        display_name: r.try_get("display_name")?,
        tenant_id: r.try_get("tenant_id")?,
        aliases: serde_json::from_str(&aliases_s).unwrap_or_default(),
        attributes: serde_json::from_str(&attrs_s).unwrap_or_else(|_| serde_json::json!({})),
        source: r.try_get("source")?,
        confidence: r.try_get("confidence").unwrap_or(0.85),
        sighting_count,
        risk_level: r.try_get("risk_level")?,
        priority,
        category_tags: serde_json::from_str(&cats_s).unwrap_or_default(),
        bunit,
        owner,
        mapping_status,
        source_platforms: serde_json::from_str(&platforms_s).unwrap_or_default(),
        first_seen_at: parse_dt(&first_s),
        last_seen_at: parse_dt(&last_s),
    })
}

fn map_edge_row<R: Row>(r: &R) -> Result<SocEntityEdge, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> f64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let first_s: String = r.try_get("first_seen_at")?;
    let last_s: String = r.try_get("last_seen_at")?;
    let observation_count = r
        .try_get::<i64, _>("observation_count")
        .or_else(|_| r.try_get::<i32, _>("observation_count").map(i64::from))?;
    Ok(SocEntityEdge {
        edge_id: r.try_get("edge_id")?,
        src_entity_id: r.try_get("src_entity_id")?,
        rel_type: r.try_get("rel_type")?,
        dst_entity_id: r.try_get("dst_entity_id")?,
        tenant_id: r.try_get("tenant_id")?,
        source: r.try_get("source")?,
        evidence_summary: r.try_get("evidence_summary")?,
        confidence: r.try_get("confidence").unwrap_or(0.85),
        observation_count,
        first_seen_at: parse_dt(&first_s),
        last_seen_at: parse_dt(&last_s),
    })
}

async fn get_entity_by_id_sqlite(
    conn: &mut sqlx::SqliteConnection,
    entity_id: &str,
) -> Result<Option<SocEntity>, StorageError> {
    sqlx::query(
        "SELECT entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, priority, category_tags_json, bunit, owner, mapping_status, source_platforms_json, first_seen_at, last_seen_at FROM soc_entities WHERE entity_id = ?1",
    )
    .bind(entity_id)
    .fetch_optional(conn)
    .await?
    .as_ref()
    .map(map_entity_row)
    .transpose()
}

async fn get_entity_by_id_pg(
    conn: &mut sqlx::PgConnection,
    entity_id: &str,
) -> Result<Option<SocEntity>, StorageError> {
    sqlx::query(
        "SELECT entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, priority, category_tags_json, bunit, owner, mapping_status, source_platforms_json, first_seen_at, last_seen_at FROM soc_entities WHERE entity_id = $1",
    )
    .bind(entity_id)
    .fetch_optional(conn)
    .await?
    .as_ref()
    .map(map_entity_row)
    .transpose()
}

pub async fn get_entity_by_id(
    pool: &DbPool,
    entity_id: &str,
) -> Result<Option<SocEntity>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let mut conn = sq.acquire().await?;
            get_entity_by_id_sqlite(&mut conn, entity_id).await
        }
        DbPool::Postgres(pg) => {
            let mut conn = pg.acquire().await?;
            get_entity_by_id_pg(&mut conn, entity_id).await
        }
    }
}

struct MergedEntityFields {
    aliases_json: String,
    attrs_json: String,
    cats_json: String,
    plats_json: String,
    merged_risk: String,
    merged_count: i64,
    merged_priority: String,
    merged_bunit: String,
    merged_owner: String,
    merged_status: String,
    first_s: String,
    last_s: String,
    kind_s: String,
}

fn merge_entity_fields(
    existing: Option<SocEntity>,
    entity: &SocEntity,
) -> Result<MergedEntityFields, StorageError> {
    let (
        merged_aliases,
        merged_risk,
        merged_count,
        merged_priority,
        merged_cats,
        merged_bunit,
        merged_owner,
        merged_status,
        merged_platforms,
        first_seen,
        last_seen,
    ) = match existing {
        Some(prev) => {
            if !prev.tenant_id.eq_ignore_ascii_case(&entity.tenant_id) {
                return Err(StorageError::Validation(format!(
                    "Cross-tenant entity_id collision rejected for `{}`",
                    entity.entity_id
                )));
            }
            let mut set: BTreeSet<String> = prev.aliases.into_iter().collect();
            for a in &entity.aliases {
                if !a.trim().is_empty() {
                    set.insert(a.clone());
                }
            }
            let mut cat_set: BTreeSet<String> = prev.category_tags.into_iter().collect();
            for c in &entity.category_tags {
                if !c.trim().is_empty() {
                    cat_set.insert(c.clone());
                }
            }
            let mut plat_set: BTreeSet<String> = prev.source_platforms.into_iter().collect();
            for p in &entity.source_platforms {
                if !p.trim().is_empty() {
                    plat_set.insert(p.clone());
                }
            }
            let prio = if !entity.priority.is_empty()
                && !entity.priority.eq_ignore_ascii_case("unknown")
            {
                entity.priority.clone()
            } else {
                prev.priority
            };
            let bunit = if !entity.bunit.is_empty() {
                entity.bunit.clone()
            } else {
                prev.bunit
            };
            let owner = if !entity.owner.is_empty() {
                entity.owner.clone()
            } else {
                prev.owner
            };
            let mstatus = if !entity.mapping_status.is_empty()
                && !entity.mapping_status.eq_ignore_ascii_case("unmapped")
            {
                entity.mapping_status.clone()
            } else {
                prev.mapping_status
            };
            (
                set.into_iter().collect::<Vec<_>>(),
                merge_risk(&prev.risk_level, &entity.risk_level),
                prev.sighting_count
                    .saturating_add(entity.sighting_count.max(1)),
                prio,
                cat_set.into_iter().collect::<Vec<_>>(),
                bunit,
                owner,
                mstatus,
                plat_set.into_iter().collect::<Vec<_>>(),
                prev.first_seen_at.min(entity.first_seen_at),
                prev.last_seen_at.max(entity.last_seen_at),
            )
        }
        None => (
            entity.aliases.clone(),
            entity.risk_level.clone(),
            entity.sighting_count.max(1),
            if entity.priority.is_empty() {
                "unknown".into()
            } else {
                entity.priority.clone()
            },
            entity.category_tags.clone(),
            entity.bunit.clone(),
            entity.owner.clone(),
            if entity.mapping_status.is_empty() {
                "unmapped".into()
            } else {
                entity.mapping_status.clone()
            },
            entity.source_platforms.clone(),
            entity.first_seen_at,
            entity.last_seen_at,
        ),
    };
    Ok(MergedEntityFields {
        aliases_json: serde_json::to_string(&merged_aliases)?,
        attrs_json: serde_json::to_string(&entity.attributes)?,
        cats_json: serde_json::to_string(&merged_cats)?,
        plats_json: serde_json::to_string(&merged_platforms)?,
        merged_risk,
        merged_count,
        merged_priority,
        merged_bunit,
        merged_owner,
        merged_status,
        first_s: first_seen.to_rfc3339(),
        last_s: last_seen.to_rfc3339(),
        kind_s: entity.entity_type.as_str().to_string(),
    })
}

async fn upsert_entity_sqlite(
    conn: &mut sqlx::SqliteConnection,
    entity: &SocEntity,
) -> Result<(), StorageError> {
    let existing = get_entity_by_id_sqlite(conn, &entity.entity_id).await?;
    let merged = merge_entity_fields(existing, entity)?;
    sqlx::query(
        "INSERT INTO soc_entities (entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, priority, category_tags_json, bunit, owner, mapping_status, source_platforms_json, first_seen_at, last_seen_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
         ON CONFLICT(entity_id) DO UPDATE SET aliases_json=excluded.aliases_json, sighting_count=excluded.sighting_count, risk_level=excluded.risk_level, priority=excluded.priority, category_tags_json=excluded.category_tags_json, bunit=excluded.bunit, owner=excluded.owner, mapping_status=excluded.mapping_status, source_platforms_json=excluded.source_platforms_json, first_seen_at=excluded.first_seen_at, last_seen_at=excluded.last_seen_at, confidence=MAX(soc_entities.confidence, excluded.confidence)",
    )
    .bind(&entity.entity_id)
    .bind(&merged.kind_s)
    .bind(&entity.canonical_name)
    .bind(&entity.display_name)
    .bind(&entity.tenant_id)
    .bind(&merged.aliases_json)
    .bind(&merged.attrs_json)
    .bind(&entity.source)
    .bind(entity.confidence)
    .bind(merged.merged_count)
    .bind(&merged.merged_risk)
    .bind(&merged.merged_priority)
    .bind(&merged.cats_json)
    .bind(&merged.merged_bunit)
    .bind(&merged.merged_owner)
    .bind(&merged.merged_status)
    .bind(&merged.plats_json)
    .bind(&merged.first_s)
    .bind(&merged.last_s)
    .execute(conn)
    .await?;
    Ok(())
}

async fn upsert_entity_pg(
    conn: &mut sqlx::PgConnection,
    entity: &SocEntity,
) -> Result<(), StorageError> {
    let existing = get_entity_by_id_pg(conn, &entity.entity_id).await?;
    let merged = merge_entity_fields(existing, entity)?;
    sqlx::query(
        "INSERT INTO soc_entities (entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, priority, category_tags_json, bunit, owner, mapping_status, source_platforms_json, first_seen_at, last_seen_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
         ON CONFLICT(entity_id) DO UPDATE SET aliases_json=EXCLUDED.aliases_json, sighting_count=EXCLUDED.sighting_count, risk_level=EXCLUDED.risk_level, priority=EXCLUDED.priority, category_tags_json=EXCLUDED.category_tags_json, bunit=EXCLUDED.bunit, owner=EXCLUDED.owner, mapping_status=EXCLUDED.mapping_status, source_platforms_json=EXCLUDED.source_platforms_json, first_seen_at=EXCLUDED.first_seen_at, last_seen_at=EXCLUDED.last_seen_at, confidence=GREATEST(soc_entities.confidence, EXCLUDED.confidence)",
    )
    .bind(&entity.entity_id)
    .bind(&merged.kind_s)
    .bind(&entity.canonical_name)
    .bind(&entity.display_name)
    .bind(&entity.tenant_id)
    .bind(&merged.aliases_json)
    .bind(&merged.attrs_json)
    .bind(&entity.source)
    .bind(entity.confidence)
    .bind(merged.merged_count as i32)
    .bind(&merged.merged_risk)
    .bind(&merged.merged_priority)
    .bind(&merged.cats_json)
    .bind(&merged.merged_bunit)
    .bind(&merged.merged_owner)
    .bind(&merged.merged_status)
    .bind(&merged.plats_json)
    .bind(&merged.first_s)
    .bind(&merged.last_s)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn upsert_entity(pool: &DbPool, entity: &SocEntity) -> Result<(), StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = crate::perf::pool_config::begin_immediate_sqlite(sq).await?;
            upsert_entity_sqlite(&mut tx, entity).await?;
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            upsert_entity_pg(&mut tx, entity).await?;
            tx.commit().await?;
        }
    }
    Ok(())
}

async fn upsert_edge_sqlite(
    conn: &mut sqlx::SqliteConnection,
    edge: &SocEntityEdge,
) -> Result<(), StorageError> {
    let first_s = edge.first_seen_at.to_rfc3339();
    let last_s = edge.last_seen_at.to_rfc3339();
    sqlx::query(
        "INSERT INTO soc_entity_edges (edge_id, src_entity_id, rel_type, dst_entity_id, tenant_id, source, evidence_summary, confidence, observation_count, first_seen_at, last_seen_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(edge_id) DO UPDATE SET observation_count=soc_entity_edges.observation_count+1, last_seen_at=excluded.last_seen_at, evidence_summary=CASE WHEN excluded.evidence_summary <> '' THEN excluded.evidence_summary ELSE soc_entity_edges.evidence_summary END",
    )
    .bind(&edge.edge_id)
    .bind(&edge.src_entity_id)
    .bind(&edge.rel_type)
    .bind(&edge.dst_entity_id)
    .bind(&edge.tenant_id)
    .bind(&edge.source)
    .bind(&edge.evidence_summary)
    .bind(edge.confidence)
    .bind(edge.observation_count.max(1))
    .bind(&first_s)
    .bind(&last_s)
    .execute(conn)
    .await?;
    Ok(())
}

async fn upsert_edge_pg(
    conn: &mut sqlx::PgConnection,
    edge: &SocEntityEdge,
) -> Result<(), StorageError> {
    let first_s = edge.first_seen_at.to_rfc3339();
    let last_s = edge.last_seen_at.to_rfc3339();
    sqlx::query(
        "INSERT INTO soc_entity_edges (edge_id, src_entity_id, rel_type, dst_entity_id, tenant_id, source, evidence_summary, confidence, observation_count, first_seen_at, last_seen_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT(edge_id) DO UPDATE SET observation_count=soc_entity_edges.observation_count+1, last_seen_at=EXCLUDED.last_seen_at, evidence_summary=CASE WHEN EXCLUDED.evidence_summary <> '' THEN EXCLUDED.evidence_summary ELSE soc_entity_edges.evidence_summary END",
    )
    .bind(&edge.edge_id)
    .bind(&edge.src_entity_id)
    .bind(&edge.rel_type)
    .bind(&edge.dst_entity_id)
    .bind(&edge.tenant_id)
    .bind(&edge.source)
    .bind(&edge.evidence_summary)
    .bind(edge.confidence)
    .bind(edge.observation_count.max(1) as i32)
    .bind(&first_s)
    .bind(&last_s)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn upsert_edge(pool: &DbPool, edge: &SocEntityEdge) -> Result<(), StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let mut conn = sq.acquire().await?;
            upsert_edge_sqlite(&mut conn, edge).await
        }
        DbPool::Postgres(pg) => {
            let mut conn = pg.acquire().await?;
            upsert_edge_pg(&mut conn, edge).await
        }
    }
}

pub async fn ingest_extracted_graph(
    pool: &DbPool,
    graph: &ExtractedEntityGraph,
) -> Result<(usize, usize), StorageError> {
    let mut ent_cnt = 0usize;
    let mut edge_cnt = 0usize;
    for ent in &graph.entities {
        upsert_entity(pool, ent).await?;
        ent_cnt += 1;
    }
    for edge in &graph.edges {
        upsert_edge(pool, edge).await?;
        edge_cnt += 1;
    }
    Ok((ent_cnt, edge_cnt))
}

pub async fn ingest_alert_entities(
    pool: &DbPool,
    alert: &AlertQueueItem,
) -> Result<(usize, usize), StorageError> {
    let graph = extract_entities_and_edges_from_alert(alert);
    ingest_extracted_graph(pool, &graph).await
}

pub async fn ingest_learning_entities(
    pool: &DbPool,
    entry: &SocLearningEntry,
) -> Result<(usize, usize), StorageError> {
    let graph = extract_entities_from_knowledge(entry);
    ingest_extracted_graph(pool, &graph).await
}

pub async fn list_entities(
    pool: &DbPool,
    tenant_id: Option<&str>,
    entity_type: Option<&str>,
    query: Option<&str>,
    limit: usize,
) -> Result<Vec<SocEntity>, StorageError> {
    let max_n = limit.clamp(1, 500);
    if let Some(tid) = tenant_id {
        if let DbPool::Sqlite(sq) = pool {
            if let Some(fast) = crate::lookup_fast_engine(sq) {
                return crate::perf::rusqlite_hotpaths::list_entities_fast(
                    &fast,
                    tid,
                    entity_type,
                    query,
                    max_n,
                )
                .await;
            }
            let read_pool = DbPool::Sqlite(crate::lookup_read_pool(sq));
            return crate::perf::fast_queries::list_entities_sql(
                &read_pool,
                tid,
                entity_type,
                query,
                max_n,
            )
            .await;
        }
        return crate::perf::fast_queries::list_entities_sql(pool, tid, entity_type, query, max_n)
            .await;
    }
    let sql = "SELECT entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, priority, category_tags_json, bunit, owner, mapping_status, source_platforms_json, first_seen_at, last_seen_at FROM soc_entities ORDER BY sighting_count DESC, last_seen_at DESC";
    let all = match pool {
        DbPool::Sqlite(sq) => {
            let read_pool = crate::lookup_read_pool(sq);
            sqlx::query(sql)
                .fetch_all(&read_pool)
                .await?
                .iter()
                .map(map_entity_row)
                .collect::<Result<Vec<_>, _>>()?
        }
        DbPool::Postgres(pg) => sqlx::query(sql)
            .fetch_all(pg)
            .await?
            .iter()
            .map(map_entity_row)
            .collect::<Result<Vec<_>, _>>()?,
    };
    let type_filter = entity_type
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "__all__")
        .map(str::to_ascii_lowercase);
    let q_low = query
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    Ok(all
        .into_iter()
        .filter(|e| tenant_matches(&e.tenant_id, tenant_id))
        .filter(|e| {
            type_filter
                .as_deref()
                .is_none_or(|tf| e.entity_type.as_str() == tf)
        })
        .filter(|e| {
            q_low.as_deref().is_none_or(|q| {
                e.canonical_name.to_ascii_lowercase().contains(q)
                    || e.display_name.to_ascii_lowercase().contains(q)
                    || e.aliases.iter().any(|a| a.to_ascii_lowercase().contains(q))
            })
        })
        .take(max_n)
        .collect())
}

pub async fn list_edges_for_tenant(
    pool: &DbPool,
    tenant_id: Option<&str>,
    limit: usize,
) -> Result<Vec<SocEntityEdge>, StorageError> {
    let max_n = limit.clamp(1, 1000);
    if let Some(tid) = tenant_id {
        if let DbPool::Sqlite(sq) = pool {
            if let Some(fast) = crate::lookup_fast_engine(sq) {
                return crate::perf::rusqlite_hotpaths::list_edges_fast(&fast, tid, None, max_n)
                    .await;
            }
            let read_pool = DbPool::Sqlite(crate::lookup_read_pool(sq));
            return crate::perf::fast_queries::list_edges_sql(&read_pool, tid, None, max_n).await;
        }
        return crate::perf::fast_queries::list_edges_sql(pool, tid, None, max_n).await;
    }
    let sql = "SELECT edge_id, src_entity_id, rel_type, dst_entity_id, tenant_id, source, evidence_summary, confidence, observation_count, first_seen_at, last_seen_at FROM soc_entity_edges ORDER BY observation_count DESC, last_seen_at DESC";
    let all = match pool {
        DbPool::Sqlite(sq) => {
            let read_pool = crate::lookup_read_pool(sq);
            sqlx::query(sql)
                .fetch_all(&read_pool)
                .await?
                .iter()
                .map(map_edge_row)
                .collect::<Result<Vec<_>, _>>()?
        }
        DbPool::Postgres(pg) => sqlx::query(sql)
            .fetch_all(pg)
            .await?
            .iter()
            .map(map_edge_row)
            .collect::<Result<Vec<_>, _>>()?,
    };
    Ok(all
        .into_iter()
        .filter(|e| tenant_matches(&e.tenant_id, tenant_id))
        .take(max_n)
        .collect())
}

fn escape_like(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

async fn list_entities_by_ids(
    pool: &DbPool,
    ids: &[String],
) -> Result<Vec<SocEntity>, StorageError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    match pool {
        DbPool::Sqlite(sq) => {
            let mut qb = QueryBuilder::<sqlx::Sqlite>::new(
                "SELECT entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, priority, category_tags_json, bunit, owner, mapping_status, source_platforms_json, first_seen_at, last_seen_at FROM soc_entities WHERE entity_id IN (",
            );
            let mut sep = qb.separated(", ");
            for id in ids {
                sep.push_bind(id);
            }
            sep.push_unseparated(")");
            qb.build()
                .fetch_all(sq)
                .await?
                .iter()
                .map(map_entity_row)
                .collect()
        }
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, priority, category_tags_json, bunit, owner, mapping_status, source_platforms_json, first_seen_at, last_seen_at FROM soc_entities WHERE entity_id = ANY($1)",
        )
        .bind(ids)
        .fetch_all(pg)
        .await?
        .iter()
        .map(map_entity_row)
        .collect(),
    }
}

macro_rules! entity_cols {
    () => {
        "entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, priority, category_tags_json, bunit, owner, mapping_status, source_platforms_json, first_seen_at, last_seen_at"
    };
}
macro_rules! edge_cols {
    () => {
        "edge_id, src_entity_id, rel_type, dst_entity_id, tenant_id, source, evidence_summary, confidence, observation_count, first_seen_at, last_seen_at"
    };
}

async fn list_edges_for_entity(
    pool: &DbPool,
    entity_id: &str,
    eff_scope: &str,
) -> Result<Vec<SocEntityEdge>, StorageError> {
    let scope_clean = eff_scope.trim();
    let is_global = scope_clean.is_empty() || scope_clean.eq_ignore_ascii_case("global");
    let rows = match pool {
        DbPool::Sqlite(sq) => {
            let read_pool = crate::lookup_read_pool(sq);
            let sql: &'static str = if is_global {
                concat!("SELECT ", edge_cols!(), " FROM soc_entity_edges WHERE (src_entity_id = ?1 OR dst_entity_id = ?1) AND (TRIM(tenant_id) = '' OR LOWER(TRIM(tenant_id)) = 'global') ORDER BY observation_count DESC, last_seen_at DESC LIMIT 500")
            } else {
                concat!("SELECT ", edge_cols!(), " FROM soc_entity_edges WHERE (src_entity_id = ?1 OR dst_entity_id = ?1) AND (LOWER(TRIM(tenant_id)) = LOWER(?2) OR TRIM(tenant_id) = '' OR LOWER(TRIM(tenant_id)) = 'global') ORDER BY observation_count DESC, last_seen_at DESC LIMIT 500")
            };
            let q = sqlx::query(sql).bind(entity_id);
            if is_global {
                q.fetch_all(&read_pool).await?
            } else {
                q.bind(scope_clean).fetch_all(&read_pool).await?
            }
            .iter()
            .map(map_edge_row)
            .collect::<Result<Vec<_>, _>>()?
        }
        DbPool::Postgres(pg) => {
            let sql: &'static str = if is_global {
                concat!("SELECT ", edge_cols!(), " FROM soc_entity_edges WHERE (src_entity_id = $1 OR dst_entity_id = $1) AND (TRIM(tenant_id) = '' OR LOWER(TRIM(tenant_id)) = 'global') ORDER BY observation_count DESC, last_seen_at DESC LIMIT 500")
            } else {
                concat!("SELECT ", edge_cols!(), " FROM soc_entity_edges WHERE (src_entity_id = $1 OR dst_entity_id = $1) AND (LOWER(TRIM(tenant_id)) = LOWER($2) OR TRIM(tenant_id) = '' OR LOWER(TRIM(tenant_id)) = 'global') ORDER BY observation_count DESC, last_seen_at DESC LIMIT 500")
            };
            let q = sqlx::query(sql).bind(entity_id);
            if is_global {
                q.fetch_all(pg).await?
            } else {
                q.bind(scope_clean).fetch_all(pg).await?
            }
            .iter()
            .map(map_edge_row)
            .collect::<Result<Vec<_>, _>>()?
        }
    };
    Ok(rows
        .into_iter()
        .filter(|e| tenant_matches(&e.tenant_id, Some(eff_scope)))
        .collect())
}

fn map_alert_ref_row<R: Row>(r: &R) -> Result<EntityAlertRef, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let occurred_s: String = r.try_get("occurred_at")?;
    Ok(EntityAlertRef {
        id: r.try_get("id")?,
        title: r.try_get("title")?,
        source: r.try_get("source")?,
        severity: r.try_get("severity")?,
        status: r.try_get("status")?,
        disposition: r.try_get("disposition")?,
        occurred_at: parse_dt(&occurred_s),
    })
}

async fn query_alerts_for_entity_neighborhood(
    pool: &DbPool,
    eff_scope: &str,
    needle: &str,
) -> Result<Vec<EntityAlertRef>, StorageError> {
    if !crate::perf::fast_queries::check_entity_needle(needle)? {
        return Ok(Vec::new());
    }
    let fast_res = match pool {
        DbPool::Sqlite(sq) => {
            if let Some(fast) = crate::lookup_fast_engine(sq) {
                crate::perf::rusqlite_hotpaths::query_alerts_for_entity_fts_fast(
                    &fast, eff_scope, needle, 20,
                )
                .await
            } else {
                let read_pool = DbPool::Sqlite(crate::lookup_read_pool(sq));
                crate::perf::fast_queries::query_alerts_for_entity_fast(
                    &read_pool, eff_scope, needle, 20,
                )
                .await
            }
        }
        DbPool::Postgres(_) => {
            crate::perf::fast_queries::query_alerts_for_entity_fast(pool, eff_scope, needle, 20)
                .await
        }
    };
    match fast_res {
        Ok(rows) => {
            return Ok(rows
                .into_iter()
                .map(|q| EntityAlertRef {
                    id: q.id,
                    title: q.title,
                    source: q.source.as_str().to_string(),
                    severity: q.severity,
                    status: q.status,
                    disposition: q.disposition,
                    occurred_at: q.occurred_at,
                })
                .collect());
        }
        Err(StorageError::Validation(ref msg))
            if crate::perf::fast_queries::is_visible_punctuation_err(needle, msg) => {}
        Err(err) => return Err(err),
    }

    let pattern = format!("%{}%", escape_like(needle));
    let scope_clean = eff_scope.trim();
    let is_global = scope_clean.is_empty() || scope_clean.eq_ignore_ascii_case("global");
    let rows = match pool {
        DbPool::Sqlite(sq) => {
            let read_pool = crate::lookup_read_pool(sq);
            let sql = if is_global {
                "SELECT id, title, source, severity, status, disposition, occurred_at FROM queue_items WHERE LOWER(TRIM(tenant_id)) IN ('', 'global') AND (LOWER(entities_json) LIKE ?1 ESCAPE '\\' OR LOWER(title) LIKE ?1 ESCAPE '\\' OR LOWER(summary) LIKE ?1 ESCAPE '\\' OR LOWER(raw_json) LIKE ?1 ESCAPE '\\') ORDER BY occurred_at DESC LIMIT 20"
            } else {
                "SELECT id, title, source, severity, status, disposition, occurred_at FROM queue_items WHERE LOWER(TRIM(tenant_id)) IN (LOWER(?2), '', 'global') AND (LOWER(entities_json) LIKE ?1 ESCAPE '\\' OR LOWER(title) LIKE ?1 ESCAPE '\\' OR LOWER(summary) LIKE ?1 ESCAPE '\\' OR LOWER(raw_json) LIKE ?1 ESCAPE '\\') ORDER BY occurred_at DESC LIMIT 20"
            };
            let q = sqlx::query(sql).bind(&pattern);
            if is_global {
                q.fetch_all(&read_pool).await?
            } else {
                q.bind(scope_clean).fetch_all(&read_pool).await?
            }
            .iter()
            .map(map_alert_ref_row)
            .collect::<Result<Vec<_>, _>>()?
        }
        DbPool::Postgres(pg) => {
            let sql = if is_global {
                "SELECT id, title, source, severity, status, disposition, occurred_at FROM queue_items WHERE LOWER(TRIM(tenant_id)) IN ('', 'global') AND (LOWER(entities_json) LIKE $1 ESCAPE '\\' OR LOWER(title) LIKE $1 ESCAPE '\\' OR LOWER(summary) LIKE $1 ESCAPE '\\' OR LOWER(raw_json) LIKE $1 ESCAPE '\\') ORDER BY occurred_at DESC LIMIT 20"
            } else {
                "SELECT id, title, source, severity, status, disposition, occurred_at FROM queue_items WHERE LOWER(TRIM(tenant_id)) IN (LOWER($2), '', 'global') AND (LOWER(entities_json) LIKE $1 ESCAPE '\\' OR LOWER(title) LIKE $1 ESCAPE '\\' OR LOWER(summary) LIKE $1 ESCAPE '\\' OR LOWER(raw_json) LIKE $1 ESCAPE '\\') ORDER BY occurred_at DESC LIMIT 20"
            };
            let q = sqlx::query(sql).bind(&pattern);
            if is_global {
                q.fetch_all(pg).await?
            } else {
                q.bind(scope_clean).fetch_all(pg).await?
            }
            .iter()
            .map(map_alert_ref_row)
            .collect::<Result<Vec<_>, _>>()?
        }
    };
    Ok(rows)
}

pub async fn get_entity_neighborhood(
    pool: &DbPool,
    entity_id: &str,
    tenant_id: Option<&str>,
) -> Result<Option<EntityNeighborhood>, StorageError> {
    let Some(entity) = get_entity_by_id(pool, entity_id).await? else {
        return Ok(None);
    };
    if !tenant_matches(&entity.tenant_id, tenant_id) {
        return Ok(None);
    }
    let eff_scope = tenant_id.unwrap_or(&entity.tenant_id);
    let edges = list_edges_for_entity(pool, &entity.entity_id, eff_scope).await?;
    let mut neighbor_ids = HashSet::new();
    for e in &edges {
        if e.src_entity_id != entity.entity_id {
            neighbor_ids.insert(e.src_entity_id.clone());
        }
        if e.dst_entity_id != entity.entity_id {
            neighbor_ids.insert(e.dst_entity_id.clone());
        }
    }
    let neighbor_id_list: Vec<String> = neighbor_ids.into_iter().collect();
    let neighbors = list_entities_by_ids(pool, &neighbor_id_list)
        .await?
        .into_iter()
        .filter(|n| tenant_matches(&n.tenant_id, Some(eff_scope)))
        .collect();

    let needle = entity.canonical_name.to_ascii_lowercase();
    let now = Utc::now();
    let learnings = knowledge_repo::query_relevant_learnings(pool, Some(eff_scope), None)
        .await?
        .into_iter()
        .filter(|l| {
            l.status.eq_ignore_ascii_case("approved")
                && !l.expires_at.is_some_and(|e| e < now)
                && (l
                    .linked_entities
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(&entity.canonical_name))
                    || l.title.to_ascii_lowercase().contains(&needle)
                    || l.lesson.to_ascii_lowercase().contains(&needle))
        })
        .take(20)
        .collect();

    let alerts = query_alerts_for_entity_neighborhood(pool, eff_scope, &needle).await?;

    let linked_static_context =
        static_context_repo::list_static_context(pool, Some(eff_scope), None, None, 200)
            .await?
            .into_iter()
            .filter(|s| {
                s.key.eq_ignore_ascii_case(&entity.canonical_name)
                    || s.aliases
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(&entity.canonical_name))
                    || entity.aliases.iter().any(|ea| {
                        s.key.eq_ignore_ascii_case(ea)
                            || s.aliases.iter().any(|sa| sa.eq_ignore_ascii_case(ea))
                    })
                    || s.expected_ips
                        .iter()
                        .any(|ip| ip.eq_ignore_ascii_case(&entity.canonical_name))
                    || s.expected_processes
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case(&entity.canonical_name))
            })
            .take(10)
            .collect();

    let open_suggestions =
        static_context_repo::list_entity_suggestions(pool, Some(eff_scope), Some("open"), 50)
            .await?
            .into_iter()
            .filter(|s| s.entity_id == entity.entity_id)
            .collect();

    Ok(Some(EntityNeighborhood {
        entity,
        edges,
        neighbors,
        linked_learnings: learnings,
        linked_alerts: alerts,
        linked_static_context,
        open_suggestions,
    }))
}

pub async fn rebuild_entity_map_from_storage(
    pool: &DbPool,
) -> Result<EntityMapRebuildReport, StorageError> {
    let alerts = crate::queue_repo::list_all_queue_items(pool).await?;
    let learnings = knowledge_repo::list_all_learnings(pool).await?;
    let statics = static_context_repo::list_static_context(pool, None, None, None, 500).await?;

    let mut report = EntityMapRebuildReport {
        alerts_scanned: alerts.len(),
        learnings_scanned: learnings.len(),
        ..Default::default()
    };

    let mut graphs: Vec<ExtractedEntityGraph> = Vec::with_capacity(alerts.len() + learnings.len());
    for alert in &alerts {
        graphs.push(extract_entities_and_edges_from_alert(alert));
    }
    for mut entry in learnings {
        if !entry.status.eq_ignore_ascii_case("approved") {
            continue;
        }
        let graph = extract_entities_from_knowledge(&entry);
        let preds = extract_predicates_from_text(&format!("{} {}", entry.title, entry.lesson));
        let mut changed = false;
        if entry.linked_entities.is_empty() && !graph.summary_names.is_empty() {
            entry.linked_entities = graph.summary_names.clone();
            changed = true;
        }
        if entry.predicates.is_empty() && !preds.is_empty() {
            entry.predicates = preds;
            changed = true;
        }
        if changed {
            knowledge_repo::upsert_learning(pool, &entry).await?;
        }
        graphs.push(graph);
    }

    let mut raw_entities = Vec::new();
    let mut raw_edges = Vec::new();
    for graph in &graphs {
        raw_entities.extend(graph.entities.iter().cloned());
        raw_edges.extend(graph.edges.iter().cloned());
    }
    let (merged_entities, merged_edges) =
        crate::perf::batch_ingest::pre_merge_entities_and_edges(&raw_entities, &raw_edges)?;
    let (ent_cnt, edge_cnt) = (merged_entities.len(), merged_edges.len());

    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = crate::perf::pool_config::begin_immediate_sqlite(sq).await?;
            sqlx::query("DELETE FROM soc_entity_edges")
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM soc_entities")
                .execute(&mut *tx)
                .await?;
            for ent in &merged_entities {
                upsert_entity_sqlite(&mut tx, ent).await?;
            }
            for edge in &merged_edges {
                upsert_edge_sqlite(&mut tx, edge).await?;
            }
            let mut all_entities = sqlx::query(concat!(
                "SELECT ",
                entity_cols!(),
                " FROM soc_entities ORDER BY sighting_count DESC, last_seen_at DESC LIMIT 500"
            ))
            .fetch_all(&mut *tx)
            .await?
            .iter()
            .map(map_entity_row)
            .collect::<Result<Vec<_>, _>>()?;
            let all_edges = sqlx::query(concat!(
                "SELECT ",
                edge_cols!(),
                " FROM soc_entity_edges ORDER BY observation_count DESC, last_seen_at DESC LIMIT 1000"
            ))
            .fetch_all(&mut *tx)
            .await?
            .iter()
            .map(map_edge_row)
            .collect::<Result<Vec<_>, _>>()?;
            let suggestions =
                reconcile_entities_and_detect_drift(&mut all_entities, &all_edges, &statics);
            for ent in &all_entities {
                let cats_json = serde_json::to_string(&ent.category_tags)?;
                sqlx::query(
                    "UPDATE soc_entities SET priority = ?1, category_tags_json = ?2, bunit = ?3, owner = ?4, mapping_status = ?5 WHERE entity_id = ?6",
                )
                .bind(&ent.priority)
                .bind(&cats_json)
                .bind(&ent.bunit)
                .bind(&ent.owner)
                .bind(&ent.mapping_status)
                .bind(&ent.entity_id)
                .execute(&mut *tx)
                .await?;
            }
            crate::perf::batch_ingest::upsert_entity_suggestions_tx(
                crate::perf::batch_ingest::StorageTx::Sqlite(&mut tx),
                &suggestions,
                None,
            )
            .await?;
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            sqlx::query("DELETE FROM soc_entity_edges")
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM soc_entities")
                .execute(&mut *tx)
                .await?;
            for ent in &merged_entities {
                upsert_entity_pg(&mut tx, ent).await?;
            }
            for edge in &merged_edges {
                upsert_edge_pg(&mut tx, edge).await?;
            }
            let mut all_entities = sqlx::query(concat!(
                "SELECT ",
                entity_cols!(),
                " FROM soc_entities ORDER BY sighting_count DESC, last_seen_at DESC LIMIT 500"
            ))
            .fetch_all(&mut *tx)
            .await?
            .iter()
            .map(map_entity_row)
            .collect::<Result<Vec<_>, _>>()?;
            let all_edges = sqlx::query(concat!(
                "SELECT ",
                edge_cols!(),
                " FROM soc_entity_edges ORDER BY observation_count DESC, last_seen_at DESC LIMIT 1000"
            ))
            .fetch_all(&mut *tx)
            .await?
            .iter()
            .map(map_edge_row)
            .collect::<Result<Vec<_>, _>>()?;
            let suggestions =
                reconcile_entities_and_detect_drift(&mut all_entities, &all_edges, &statics);
            for ent in &all_entities {
                let cats_json = serde_json::to_string(&ent.category_tags)?;
                sqlx::query(
                    "UPDATE soc_entities SET priority = $1, category_tags_json = $2, bunit = $3, owner = $4, mapping_status = $5 WHERE entity_id = $6",
                )
                .bind(&ent.priority)
                .bind(&cats_json)
                .bind(&ent.bunit)
                .bind(&ent.owner)
                .bind(&ent.mapping_status)
                .bind(&ent.entity_id)
                .execute(&mut *tx)
                .await?;
            }
            crate::perf::batch_ingest::upsert_entity_suggestions_tx(
                crate::perf::batch_ingest::StorageTx::Postgres(&mut tx),
                &suggestions,
                None,
            )
            .await?;
            tx.commit().await?;
        }
    }
    report.entities_upserted = ent_cnt;
    report.edges_upserted = edge_cnt;

    Ok(report)
}
