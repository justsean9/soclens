use crate::{knowledge_repo, queue_repo, static_context_repo, DbPool, StorageError};
use chrono::{DateTime, Utc};
use soclens_core::entity_drift::reconcile_entities_and_detect_drift;
use soclens_core::entity_map::{
    extract_entities_and_edges_from_alert, extract_entities_from_knowledge,
    extract_predicates_from_text, EntityAlertRef, EntityKind, EntityMapRebuildReport,
    EntityNeighborhood, ExtractedEntityGraph, SocEntity, SocEntityEdge,
};
use soclens_core::{AlertQueueItem, SocLearningEntry};
use sqlx::Row;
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

pub async fn get_entity_by_id(
    pool: &DbPool,
    entity_id: &str,
) -> Result<Option<SocEntity>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "SELECT entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, priority, category_tags_json, bunit, owner, mapping_status, source_platforms_json, first_seen_at, last_seen_at FROM soc_entities WHERE entity_id = ?1",
        )
        .bind(entity_id)
        .fetch_optional(sq)
        .await?
        .as_ref()
        .map(map_entity_row)
        .transpose(),
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, priority, category_tags_json, bunit, owner, mapping_status, source_platforms_json, first_seen_at, last_seen_at FROM soc_entities WHERE entity_id = $1",
        )
        .bind(entity_id)
        .fetch_optional(pg)
        .await?
        .as_ref()
        .map(map_entity_row)
        .transpose(),
    }
}

pub async fn upsert_entity(pool: &DbPool, entity: &SocEntity) -> Result<(), StorageError> {
    let existing = get_entity_by_id(pool, &entity.entity_id).await?;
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
    let aliases_json = serde_json::to_string(&merged_aliases)?;
    let attrs_json = serde_json::to_string(&entity.attributes)?;
    let cats_json = serde_json::to_string(&merged_cats)?;
    let plats_json = serde_json::to_string(&merged_platforms)?;
    let first_s = first_seen.to_rfc3339();
    let last_s = last_seen.to_rfc3339();
    let kind_s = entity.entity_type.as_str();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO soc_entities (entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, priority, category_tags_json, bunit, owner, mapping_status, source_platforms_json, first_seen_at, last_seen_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
                 ON CONFLICT(entity_id) DO UPDATE SET aliases_json=excluded.aliases_json, sighting_count=excluded.sighting_count, risk_level=excluded.risk_level, priority=excluded.priority, category_tags_json=excluded.category_tags_json, bunit=excluded.bunit, owner=excluded.owner, mapping_status=excluded.mapping_status, source_platforms_json=excluded.source_platforms_json, first_seen_at=excluded.first_seen_at, last_seen_at=excluded.last_seen_at, confidence=MAX(soc_entities.confidence, excluded.confidence)",
            )
            .bind(&entity.entity_id)
            .bind(kind_s)
            .bind(&entity.canonical_name)
            .bind(&entity.display_name)
            .bind(&entity.tenant_id)
            .bind(&aliases_json)
            .bind(&attrs_json)
            .bind(&entity.source)
            .bind(entity.confidence)
            .bind(merged_count)
            .bind(&merged_risk)
            .bind(&merged_priority)
            .bind(&cats_json)
            .bind(&merged_bunit)
            .bind(&merged_owner)
            .bind(&merged_status)
            .bind(&plats_json)
            .bind(&first_s)
            .bind(&last_s)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO soc_entities (entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, priority, category_tags_json, bunit, owner, mapping_status, source_platforms_json, first_seen_at, last_seen_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
                 ON CONFLICT(entity_id) DO UPDATE SET aliases_json=EXCLUDED.aliases_json, sighting_count=EXCLUDED.sighting_count, risk_level=EXCLUDED.risk_level, priority=EXCLUDED.priority, category_tags_json=EXCLUDED.category_tags_json, bunit=EXCLUDED.bunit, owner=EXCLUDED.owner, mapping_status=EXCLUDED.mapping_status, source_platforms_json=EXCLUDED.source_platforms_json, first_seen_at=EXCLUDED.first_seen_at, last_seen_at=EXCLUDED.last_seen_at, confidence=GREATEST(soc_entities.confidence, EXCLUDED.confidence)",
            )
            .bind(&entity.entity_id)
            .bind(kind_s)
            .bind(&entity.canonical_name)
            .bind(&entity.display_name)
            .bind(&entity.tenant_id)
            .bind(&aliases_json)
            .bind(&attrs_json)
            .bind(&entity.source)
            .bind(entity.confidence)
            .bind(merged_count as i32)
            .bind(&merged_risk)
            .bind(&merged_priority)
            .bind(&cats_json)
            .bind(&merged_bunit)
            .bind(&merged_owner)
            .bind(&merged_status)
            .bind(&plats_json)
            .bind(&first_s)
            .bind(&last_s)
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}

pub async fn upsert_edge(pool: &DbPool, edge: &SocEntityEdge) -> Result<(), StorageError> {
    let first_s = edge.first_seen_at.to_rfc3339();
    let last_s = edge.last_seen_at.to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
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
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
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
            .execute(pg)
            .await?;
        }
    }
    Ok(())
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
    let sql = "SELECT entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, priority, category_tags_json, bunit, owner, mapping_status, source_platforms_json, first_seen_at, last_seen_at FROM soc_entities ORDER BY sighting_count DESC, last_seen_at DESC";
    let all = match pool {
        DbPool::Sqlite(sq) => sqlx::query(sql)
            .fetch_all(sq)
            .await?
            .iter()
            .map(map_entity_row)
            .collect::<Result<Vec<_>, _>>()?,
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
    let max_n = limit.clamp(1, 500);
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
    let sql = "SELECT edge_id, src_entity_id, rel_type, dst_entity_id, tenant_id, source, evidence_summary, confidence, observation_count, first_seen_at, last_seen_at FROM soc_entity_edges ORDER BY observation_count DESC, last_seen_at DESC";
    let all = match pool {
        DbPool::Sqlite(sq) => sqlx::query(sql)
            .fetch_all(sq)
            .await?
            .iter()
            .map(map_edge_row)
            .collect::<Result<Vec<_>, _>>()?,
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
        .take(limit.clamp(1, 1000))
        .collect())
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
    let edges_all = list_edges_for_tenant(pool, Some(eff_scope), 500).await?;
    let edges: Vec<SocEntityEdge> = edges_all
        .into_iter()
        .filter(|e| e.src_entity_id == entity.entity_id || e.dst_entity_id == entity.entity_id)
        .collect();
    let mut neighbor_ids = HashSet::new();
    for e in &edges {
        if e.src_entity_id != entity.entity_id {
            neighbor_ids.insert(e.src_entity_id.clone());
        }
        if e.dst_entity_id != entity.entity_id {
            neighbor_ids.insert(e.dst_entity_id.clone());
        }
    }
    let mut neighbors = Vec::new();
    for nid in neighbor_ids {
        if let Ok(Some(n)) = get_entity_by_id(pool, &nid).await {
            if tenant_matches(&n.tenant_id, Some(eff_scope)) {
                neighbors.push(n);
            }
        }
    }
    let needle = entity.canonical_name.to_ascii_lowercase();
    let now = Utc::now();
    let learnings = knowledge_repo::query_relevant_learnings(pool, Some(eff_scope), None)
        .await
        .unwrap_or_default()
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

    let alerts = queue_repo::list_all_queue_items(pool)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|a| tenant_matches(&a.tenant_id, Some(eff_scope)))
        .filter(|a| {
            a.entities
                .iter()
                .any(|x| x.to_ascii_lowercase().contains(&needle))
                || a.title.to_ascii_lowercase().contains(&needle)
                || a.summary.to_ascii_lowercase().contains(&needle)
                || a.raw_json
                    .to_string()
                    .to_ascii_lowercase()
                    .contains(&needle)
        })
        .take(20)
        .map(|a| EntityAlertRef {
            id: a.id,
            title: a.title,
            source: a.source.as_str().to_string(),
            severity: a.severity,
            status: a.status,
            disposition: a.disposition,
            occurred_at: a.occurred_at,
        })
        .collect();

    let linked_static_context =
        static_context_repo::list_static_context(pool, Some(eff_scope), None, None, 200)
            .await
            .unwrap_or_default()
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
            .await
            .unwrap_or_default()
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
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("DELETE FROM soc_entity_edges")
                .execute(sq)
                .await?;
            sqlx::query("DELETE FROM soc_entities").execute(sq).await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query("DELETE FROM soc_entity_edges")
                .execute(pg)
                .await?;
            sqlx::query("DELETE FROM soc_entities").execute(pg).await?;
        }
    }

    let alerts = queue_repo::list_all_queue_items(pool)
        .await
        .unwrap_or_default();
    let learnings = knowledge_repo::list_all_learnings(pool)
        .await
        .unwrap_or_default();

    let mut report = EntityMapRebuildReport {
        alerts_scanned: alerts.len(),
        learnings_scanned: learnings.len(),
        ..Default::default()
    };

    for alert in &alerts {
        let (ec, ed) = ingest_alert_entities(pool, alert).await?;
        report.entities_upserted += ec;
        report.edges_upserted += ed;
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
            let _ = knowledge_repo::upsert_learning(pool, &entry).await;
        }
        let (ec, ed) = ingest_extracted_graph(pool, &graph).await?;
        report.entities_upserted += ec;
        report.edges_upserted += ed;
    }

    // Reconcile extracted entities against curated Static Reference Context & emit drift suggestions
    let mut all_entities = list_entities(pool, None, None, None, 500)
        .await
        .unwrap_or_default();
    let all_edges = list_edges_for_tenant(pool, None, 1000)
        .await
        .unwrap_or_default();
    let statics = static_context_repo::list_static_context(pool, None, None, None, 500)
        .await
        .unwrap_or_default();
    let suggestions = reconcile_entities_and_detect_drift(&mut all_entities, &all_edges, &statics);
    for ent in &all_entities {
        let cats_json = serde_json::to_string(&ent.category_tags).unwrap_or_else(|_| "[]".into());
        match pool {
            DbPool::Sqlite(sq) => {
                let _ = sqlx::query(
                    "UPDATE soc_entities SET priority = ?1, category_tags_json = ?2, bunit = ?3, owner = ?4, mapping_status = ?5 WHERE entity_id = ?6",
                )
                .bind(&ent.priority)
                .bind(&cats_json)
                .bind(&ent.bunit)
                .bind(&ent.owner)
                .bind(&ent.mapping_status)
                .bind(&ent.entity_id)
                .execute(sq)
                .await;
            }
            DbPool::Postgres(pg) => {
                let _ = sqlx::query(
                    "UPDATE soc_entities SET priority = $1, category_tags_json = $2, bunit = $3, owner = $4, mapping_status = $5 WHERE entity_id = $6",
                )
                .bind(&ent.priority)
                .bind(&cats_json)
                .bind(&ent.bunit)
                .bind(&ent.owner)
                .bind(&ent.mapping_status)
                .bind(&ent.entity_id)
                .execute(pg)
                .await;
            }
        }
    }
    let _ = static_context_repo::upsert_entity_suggestions(pool, &suggestions).await;

    Ok(report)
}
