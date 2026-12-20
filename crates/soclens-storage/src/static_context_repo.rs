use crate::{DbPool, StorageError};
use chrono::{DateTime, Utc};
use soclens_core::entity_drift::{EntityMappingSuggestion, SuggestionKind};
use soclens_core::entity_map::EntityKind;
use soclens_core::static_context::{normalize_static_entry, StaticContextEntry, StaticContextKind};
use sqlx::Row;
use std::collections::HashSet;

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

fn parse_dt(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn parse_suggestion_kind(raw: &str) -> SuggestionKind {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ip_host_drift" => SuggestionKind::IpHostDrift,
        "unexpected_process" => SuggestionKind::UnexpectedProcess,
        "alias_merge_candidate" => SuggestionKind::AliasMergeCandidate,
        _ => SuggestionKind::UnmappedEntity,
    }
}

fn map_static_row<R: Row>(r: &R) -> Result<StaticContextEntry, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let kind_s: String = r.try_get("kind")?;
    let cats_s: String = r.try_get("category_tags_json")?;
    let ips_s: String = r.try_get("expected_ips_json")?;
    let procs_s: String = r.try_get("expected_processes_json")?;
    let aliases_s: String = r.try_get("aliases_json")?;
    let preds_s: String = r.try_get("predicates_json")?;
    let created_s: String = r.try_get("created_at")?;
    let updated_s: String = r.try_get("updated_at")?;

    Ok(StaticContextEntry {
        id: r.try_get("id")?,
        tenant_id: r.try_get("tenant_id")?,
        kind: StaticContextKind::from_str_lossy(&kind_s),
        key: r.try_get("lookup_key")?,
        title: r.try_get("title")?,
        body: r.try_get("body")?,
        priority: r.try_get("priority")?,
        category_tags: serde_json::from_str(&cats_s).unwrap_or_default(),
        bunit: r.try_get("bunit")?,
        owner: r.try_get("owner")?,
        expected_ips: serde_json::from_str(&ips_s).unwrap_or_default(),
        expected_processes: serde_json::from_str(&procs_s).unwrap_or_default(),
        aliases: serde_json::from_str(&aliases_s).unwrap_or_default(),
        predicates: serde_json::from_str(&preds_s).unwrap_or_default(),
        source: r.try_get("source")?,
        created_at: parse_dt(&created_s),
        updated_at: parse_dt(&updated_s),
    })
}

fn map_suggestion_row<R: Row>(r: &R) -> Result<EntityMappingSuggestion, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let etype: String = r.try_get("entity_type")?;
    let kind_s: String = r.try_get("kind")?;
    let rec_kind: String = r.try_get("recommended_static_kind")?;
    let created_s: String = r.try_get("created_at")?;
    let updated_s: String = r.try_get("updated_at")?;
    Ok(EntityMappingSuggestion {
        suggestion_id: r.try_get("suggestion_id")?,
        tenant_id: r.try_get("tenant_id")?,
        entity_id: r.try_get("entity_id")?,
        entity_type: EntityKind::from_str_lossy(&etype),
        entity_name: r.try_get("entity_name")?,
        kind: parse_suggestion_kind(&kind_s),
        severity: r.try_get("severity")?,
        title: r.try_get("title")?,
        reason: r.try_get("reason")?,
        observed_value: r.try_get("observed_value")?,
        expected_value: r.try_get("expected_value")?,
        recommended_static_kind: StaticContextKind::from_str_lossy(&rec_kind),
        recommended_action: r.try_get("recommended_action")?,
        status: r.try_get("status")?,
        created_at: parse_dt(&created_s),
        updated_at: parse_dt(&updated_s),
    })
}

pub async fn get_static_context_by_id(
    pool: &DbPool,
    id: &str,
) -> Result<Option<StaticContextEntry>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "SELECT id, tenant_id, kind, lookup_key, title, body, priority, category_tags_json, bunit, owner, expected_ips_json, expected_processes_json, aliases_json, predicates_json, source, created_at, updated_at FROM soc_static_context WHERE id = ?1",
        )
        .bind(id)
        .fetch_optional(sq)
        .await?
        .as_ref()
        .map(map_static_row)
        .transpose(),
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT id, tenant_id, kind, lookup_key, title, body, priority, category_tags_json, bunit, owner, expected_ips_json, expected_processes_json, aliases_json, predicates_json, source, created_at, updated_at FROM soc_static_context WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(pg)
        .await?
        .as_ref()
        .map(map_static_row)
        .transpose(),
    }
}

pub async fn upsert_static_context(
    pool: &DbPool,
    entry: &StaticContextEntry,
) -> Result<StaticContextEntry, StorageError> {
    let norm = normalize_static_entry(entry.clone()).map_err(StorageError::Validation)?;
    if let Some(prev) = get_static_context_by_id(pool, &norm.id).await? {
        if !prev.tenant_id.eq_ignore_ascii_case(&norm.tenant_id) {
            return Err(StorageError::Validation(format!(
                "Cross-tenant static_context id collision rejected for `{}`",
                norm.id
            )));
        }
    }
    let cats_json = serde_json::to_string(&norm.category_tags)?;
    let ips_json = serde_json::to_string(&norm.expected_ips)?;
    let procs_json = serde_json::to_string(&norm.expected_processes)?;
    let aliases_json = serde_json::to_string(&norm.aliases)?;
    let preds_json = serde_json::to_string(&norm.predicates)?;
    let created_s = norm.created_at.to_rfc3339();
    let updated_s = Utc::now().to_rfc3339();
    let kind_s = norm.kind.as_str();

    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO soc_static_context (id, tenant_id, kind, lookup_key, title, body, priority, category_tags_json, bunit, owner, expected_ips_json, expected_processes_json, aliases_json, predicates_json, source, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
                 ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, lookup_key=excluded.lookup_key, title=excluded.title, body=excluded.body, priority=excluded.priority, category_tags_json=excluded.category_tags_json, bunit=excluded.bunit, owner=excluded.owner, expected_ips_json=excluded.expected_ips_json, expected_processes_json=excluded.expected_processes_json, aliases_json=excluded.aliases_json, predicates_json=excluded.predicates_json, source=excluded.source, updated_at=excluded.updated_at",
            )
            .bind(&norm.id)
            .bind(&norm.tenant_id)
            .bind(kind_s)
            .bind(&norm.key)
            .bind(&norm.title)
            .bind(&norm.body)
            .bind(&norm.priority)
            .bind(&cats_json)
            .bind(&norm.bunit)
            .bind(&norm.owner)
            .bind(&ips_json)
            .bind(&procs_json)
            .bind(&aliases_json)
            .bind(&preds_json)
            .bind(&norm.source)
            .bind(&created_s)
            .bind(&updated_s)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO soc_static_context (id, tenant_id, kind, lookup_key, title, body, priority, category_tags_json, bunit, owner, expected_ips_json, expected_processes_json, aliases_json, predicates_json, source, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
                 ON CONFLICT(id) DO UPDATE SET kind=EXCLUDED.kind, lookup_key=EXCLUDED.lookup_key, title=EXCLUDED.title, body=EXCLUDED.body, priority=EXCLUDED.priority, category_tags_json=EXCLUDED.category_tags_json, bunit=EXCLUDED.bunit, owner=EXCLUDED.owner, expected_ips_json=EXCLUDED.expected_ips_json, expected_processes_json=EXCLUDED.expected_processes_json, aliases_json=EXCLUDED.aliases_json, predicates_json=EXCLUDED.predicates_json, source=EXCLUDED.source, updated_at=EXCLUDED.updated_at",
            )
            .bind(&norm.id)
            .bind(&norm.tenant_id)
            .bind(kind_s)
            .bind(&norm.key)
            .bind(&norm.title)
            .bind(&norm.body)
            .bind(&norm.priority)
            .bind(&cats_json)
            .bind(&norm.bunit)
            .bind(&norm.owner)
            .bind(&ips_json)
            .bind(&procs_json)
            .bind(&aliases_json)
            .bind(&preds_json)
            .bind(&norm.source)
            .bind(&created_s)
            .bind(&updated_s)
            .execute(pg)
            .await?;
        }
    }
    Ok(norm)
}

pub async fn list_static_context(
    pool: &DbPool,
    tenant_id: Option<&str>,
    kind: Option<&str>,
    query: Option<&str>,
    limit: usize,
) -> Result<Vec<StaticContextEntry>, StorageError> {
    let q_empty = query.is_none_or(|q| q.trim().is_empty());
    if q_empty {
        if let Some(tid) = tenant_id {
            let eff_limit = limit.clamp(1, 500);
            if let DbPool::Sqlite(sq) = pool {
                if let Some(fast) = crate::lookup_fast_engine(sq) {
                    return crate::perf::rusqlite_hotpaths::list_static_context_fast(
                        &fast, tid, kind, eff_limit,
                    )
                    .await;
                }
                let read_pool = DbPool::Sqlite(crate::lookup_read_pool(sq));
                return crate::perf::fast_queries::list_static_context_sql(
                    &read_pool, tid, kind, eff_limit,
                )
                .await;
            }
            return crate::perf::fast_queries::list_static_context_sql(pool, tid, kind, eff_limit)
                .await;
        }
    }
    let sql = "SELECT id, tenant_id, kind, lookup_key, title, body, priority, category_tags_json, bunit, owner, expected_ips_json, expected_processes_json, aliases_json, predicates_json, source, created_at, updated_at FROM soc_static_context ORDER BY updated_at DESC, title ASC";
    let mut rows: Vec<StaticContextEntry> = match pool {
        DbPool::Sqlite(sq) => {
            let read_pool = crate::lookup_read_pool(sq);
            sqlx::query(sql)
                .fetch_all(&read_pool)
                .await?
                .iter()
                .filter_map(|r| map_static_row(r).ok())
                .collect()
        }
        DbPool::Postgres(pg) => sqlx::query(sql)
            .fetch_all(pg)
            .await?
            .iter()
            .filter_map(|r| map_static_row(r).ok())
            .collect(),
    };
    let kind_norm = kind.map(|k| k.trim().to_ascii_lowercase());
    let q_norm = query.map(|q| q.trim().to_ascii_lowercase());
    rows.retain(|e| {
        if !tenant_matches(&e.tenant_id, tenant_id) {
            return false;
        }
        if let Some(ref k) = kind_norm {
            if !k.is_empty() && k != "all" && e.kind.as_str() != k {
                return false;
            }
        }
        if let Some(ref q) = q_norm {
            if !q.is_empty() {
                let hit = e.key.to_ascii_lowercase().contains(q)
                    || e.title.to_ascii_lowercase().contains(q)
                    || e.body.to_ascii_lowercase().contains(q)
                    || e.owner.to_ascii_lowercase().contains(q)
                    || e.bunit.to_ascii_lowercase().contains(q)
                    || e.expected_ips
                        .iter()
                        .any(|ip| ip.to_ascii_lowercase().contains(q))
                    || e.expected_processes
                        .iter()
                        .any(|p| p.to_ascii_lowercase().contains(q))
                    || e.aliases.iter().any(|a| a.to_ascii_lowercase().contains(q));
                if !hit {
                    return false;
                }
            }
        }
        true
    });
    rows.truncate(limit.clamp(1, 500));
    Ok(rows)
}

pub async fn delete_static_context(pool: &DbPool, id: &str) -> Result<bool, StorageError> {
    let aff = match pool {
        DbPool::Sqlite(sq) => sqlx::query("DELETE FROM soc_static_context WHERE id = ?1")
            .bind(id)
            .execute(sq)
            .await?
            .rows_affected(),
        DbPool::Postgres(pg) => sqlx::query("DELETE FROM soc_static_context WHERE id = $1")
            .bind(id)
            .execute(pg)
            .await?
            .rows_affected(),
    };
    Ok(aff > 0)
}

pub async fn upsert_entity_suggestions(
    pool: &DbPool,
    suggestions: &[EntityMappingSuggestion],
) -> Result<(), StorageError> {
    // Preserve dismissed/accepted statuses for known suggestion IDs; delete stale 'open' rows no longer observed.
    let existing = list_entity_suggestions(pool, None, None, 1000)
        .await
        .unwrap_or_default();
    let keep_ids: HashSet<String> = suggestions
        .iter()
        .map(|s| s.suggestion_id.clone())
        .collect();
    for ex in &existing {
        if ex.status == "open" && !keep_ids.contains(&ex.suggestion_id) {
            match pool {
                DbPool::Sqlite(sq) => {
                    let _ =
                        sqlx::query("DELETE FROM soc_entity_suggestions WHERE suggestion_id = ?1")
                            .bind(&ex.suggestion_id)
                            .execute(sq)
                            .await;
                }
                DbPool::Postgres(pg) => {
                    let _ =
                        sqlx::query("DELETE FROM soc_entity_suggestions WHERE suggestion_id = $1")
                            .bind(&ex.suggestion_id)
                            .execute(pg)
                            .await;
                }
            }
        }
    }

    for s in suggestions {
        let created_s = s.created_at.to_rfc3339();
        let updated_s = s.updated_at.to_rfc3339();
        let etype_s = s.entity_type.as_str();
        let kind_s = s.kind.as_str();
        let rec_s = s.recommended_static_kind.as_str();
        match pool {
            DbPool::Sqlite(sq) => {
                sqlx::query(
                    "INSERT INTO soc_entity_suggestions (suggestion_id, tenant_id, entity_id, entity_type, entity_name, kind, severity, title, reason, observed_value, expected_value, recommended_static_kind, recommended_action, status, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
                     ON CONFLICT(suggestion_id) DO UPDATE SET title=excluded.title, reason=excluded.reason, severity=excluded.severity, expected_value=excluded.expected_value, updated_at=excluded.updated_at",
                )
                .bind(&s.suggestion_id)
                .bind(&s.tenant_id)
                .bind(&s.entity_id)
                .bind(etype_s)
                .bind(&s.entity_name)
                .bind(kind_s)
                .bind(&s.severity)
                .bind(&s.title)
                .bind(&s.reason)
                .bind(&s.observed_value)
                .bind(&s.expected_value)
                .bind(rec_s)
                .bind(&s.recommended_action)
                .bind(&s.status)
                .bind(&created_s)
                .bind(&updated_s)
                .execute(sq)
                .await?;
            }
            DbPool::Postgres(pg) => {
                sqlx::query(
                    "INSERT INTO soc_entity_suggestions (suggestion_id, tenant_id, entity_id, entity_type, entity_name, kind, severity, title, reason, observed_value, expected_value, recommended_static_kind, recommended_action, status, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
                     ON CONFLICT(suggestion_id) DO UPDATE SET title=EXCLUDED.title, reason=EXCLUDED.reason, severity=EXCLUDED.severity, expected_value=EXCLUDED.expected_value, updated_at=EXCLUDED.updated_at",
                )
                .bind(&s.suggestion_id)
                .bind(&s.tenant_id)
                .bind(&s.entity_id)
                .bind(etype_s)
                .bind(&s.entity_name)
                .bind(kind_s)
                .bind(&s.severity)
                .bind(&s.title)
                .bind(&s.reason)
                .bind(&s.observed_value)
                .bind(&s.expected_value)
                .bind(rec_s)
                .bind(&s.recommended_action)
                .bind(&s.status)
                .bind(&created_s)
                .bind(&updated_s)
                .execute(pg)
                .await?;
            }
        }
    }
    Ok(())
}

pub async fn list_entity_suggestions(
    pool: &DbPool,
    tenant_id: Option<&str>,
    status: Option<&str>,
    limit: usize,
) -> Result<Vec<EntityMappingSuggestion>, StorageError> {
    let sql = "SELECT suggestion_id, tenant_id, entity_id, entity_type, entity_name, kind, severity, title, reason, observed_value, expected_value, recommended_static_kind, recommended_action, status, created_at, updated_at FROM soc_entity_suggestions ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, updated_at DESC";
    let mut rows: Vec<EntityMappingSuggestion> = match pool {
        DbPool::Sqlite(sq) => sqlx::query(sql)
            .fetch_all(sq)
            .await?
            .iter()
            .filter_map(|r| map_suggestion_row(r).ok())
            .collect(),
        DbPool::Postgres(pg) => sqlx::query(sql)
            .fetch_all(pg)
            .await?
            .iter()
            .filter_map(|r| map_suggestion_row(r).ok())
            .collect(),
    };
    let st_norm = status.map(|s| s.trim().to_ascii_lowercase());
    rows.retain(|s| {
        if !tenant_matches(&s.tenant_id, tenant_id) {
            return false;
        }
        if let Some(ref st) = st_norm {
            if !st.is_empty() && st != "all" && !s.status.eq_ignore_ascii_case(st) {
                return false;
            }
        }
        true
    });
    rows.truncate(limit.clamp(1, 500));
    Ok(rows)
}

pub async fn get_entity_suggestion_by_id(
    pool: &DbPool,
    suggestion_id: &str,
) -> Result<Option<EntityMappingSuggestion>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "SELECT suggestion_id, tenant_id, entity_id, entity_type, entity_name, kind, severity, title, reason, observed_value, expected_value, recommended_static_kind, recommended_action, status, created_at, updated_at FROM soc_entity_suggestions WHERE suggestion_id = ?1",
        )
        .bind(suggestion_id)
        .fetch_optional(sq)
        .await?
        .as_ref()
        .map(map_suggestion_row)
        .transpose(),
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT suggestion_id, tenant_id, entity_id, entity_type, entity_name, kind, severity, title, reason, observed_value, expected_value, recommended_static_kind, recommended_action, status, created_at, updated_at FROM soc_entity_suggestions WHERE suggestion_id = $1",
        )
        .bind(suggestion_id)
        .fetch_optional(pg)
        .await?
        .as_ref()
        .map(map_suggestion_row)
        .transpose(),
    }
}

pub async fn set_entity_suggestion_status(
    pool: &DbPool,
    suggestion_id: &str,
    status: &str,
) -> Result<Option<EntityMappingSuggestion>, StorageError> {
    let now_s = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("UPDATE soc_entity_suggestions SET status = ?1, updated_at = ?2 WHERE suggestion_id = ?3")
                .bind(status)
                .bind(&now_s)
                .bind(suggestion_id)
                .execute(sq)
                .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query("UPDATE soc_entity_suggestions SET status = $1, updated_at = $2 WHERE suggestion_id = $3")
                .bind(status)
                .bind(&now_s)
                .bind(suggestion_id)
                .execute(pg)
                .await?;
        }
    }
    get_entity_suggestion_by_id(pool, suggestion_id).await
}
