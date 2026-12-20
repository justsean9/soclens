use crate::{entity_repo, DbPool, StorageError};
use chrono::{DateTime, Utc};
use soclens_core::entity_map::{
    compute_learning_fingerprint, extract_entities_from_knowledge, extract_predicates_from_text,
    KnowledgeConsolidationReport,
};
use soclens_core::{DiscoveredTenant, LearningProposalCard, SocLearningEntry};
use sqlx::{QueryBuilder, Row};
use std::collections::{BTreeSet, HashMap};

fn normalize_learning_entry(entry: &SocLearningEntry) -> SocLearningEntry {
    let mut normalized = entry.clone();
    if normalized.fingerprint.trim().is_empty() {
        normalized.fingerprint = compute_learning_fingerprint(
            &normalized.tenant_id,
            &normalized.category,
            &normalized.title,
            &normalized.lesson,
        );
    }
    if normalized.linked_entities.is_empty() {
        normalized.linked_entities = extract_entities_from_knowledge(&normalized).summary_names;
    }
    if normalized.predicates.is_empty() {
        normalized.predicates =
            extract_predicates_from_text(&format!("{} {}", normalized.title, normalized.lesson));
    }
    normalized
}

pub async fn update_learning_by_id(
    pool: &DbPool,
    entry: &SocLearningEntry,
) -> Result<(), StorageError> {
    let normalized = normalize_learning_entry(entry);
    write_learning_row(pool, &normalized).await
}

fn merge_dup_learning(
    existing: SocLearningEntry,
    normalized: SocLearningEntry,
    is_approved: bool,
) -> SocLearningEntry {
    let mut tags: BTreeSet<String> = existing.tags.into_iter().collect();
    tags.extend(normalized.tags);
    let mut ents: BTreeSet<String> = existing.linked_entities.into_iter().collect();
    ents.extend(normalized.linked_entities);
    let mut preds: BTreeSet<String> = existing.predicates.into_iter().collect();
    preds.extend(normalized.predicates);

    SocLearningEntry {
        id: existing.id,
        status: if existing.status.eq_ignore_ascii_case("approved") || is_approved {
            "approved".into()
        } else {
            existing.status
        },
        seen_count: existing
            .seen_count
            .saturating_add(normalized.seen_count.max(1)),
        use_count: existing.use_count.max(normalized.use_count),
        confidence: (existing.confidence.max(normalized.confidence) + 0.03).min(0.99),
        pinned: existing.pinned || normalized.pinned,
        expires_at: normalized.expires_at.or(existing.expires_at),
        updated_at: Some(Utc::now()),
        tags: tags.into_iter().collect(),
        linked_entities: ents.into_iter().collect(),
        predicates: preds.into_iter().collect(),
        ..existing
    }
}

pub async fn upsert_learning(pool: &DbPool, entry: &SocLearningEntry) -> Result<(), StorageError> {
    let normalized = normalize_learning_entry(entry);
    let check_dup =
        !normalized.fingerprint.is_empty() && !normalized.status.eq_ignore_ascii_case("rejected");
    let is_approved = normalized.status.eq_ignore_ascii_case("approved");

    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = crate::perf::pool_config::begin_immediate_sqlite(sq).await?;
            let to_write = if check_dup {
                if let Some(existing) = find_learning_by_fingerprint_sqlite(
                    &mut tx,
                    &normalized.tenant_id,
                    &normalized.fingerprint,
                    &normalized.id,
                    is_approved,
                )
                .await?
                {
                    merge_dup_learning(existing, normalized, is_approved)
                } else {
                    normalized
                }
            } else {
                normalized
            };
            write_learning_row_sqlite(&mut tx, &to_write).await?;
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            let to_write = if check_dup {
                if let Some(existing) = find_learning_by_fingerprint_pg(
                    &mut tx,
                    &normalized.tenant_id,
                    &normalized.fingerprint,
                    &normalized.id,
                    is_approved,
                )
                .await?
                {
                    merge_dup_learning(existing, normalized, is_approved)
                } else {
                    normalized
                }
            } else {
                normalized
            };
            write_learning_row_pg(&mut tx, &to_write).await?;
            tx.commit().await?;
        }
    }
    Ok(())
}

async fn find_learning_by_fingerprint_sqlite(
    conn: &mut sqlx::SqliteConnection,
    tenant_id: &str,
    fingerprint: &str,
    exclude_id: &str,
    is_approved: bool,
) -> Result<Option<SocLearningEntry>, StorageError> {
    sqlx::query(
        "SELECT id, tenant_id, tenant_field, tenant_scope, category, title, lesson, status, source, tags_json, created_at, fingerprint, confidence, seen_count, use_count, pinned, expires_at, updated_at, linked_entities_json, predicates_json FROM soc_learnings WHERE LOWER(tenant_id) = LOWER(?1) AND fingerprint = ?2 AND id <> ?3 AND LOWER(status) <> 'rejected' AND (LOWER(status) = 'approved') = ?4 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(tenant_id)
    .bind(fingerprint)
    .bind(exclude_id)
    .bind(is_approved)
    .fetch_optional(conn)
    .await?
    .as_ref()
    .map(map_learning_row)
    .transpose()
}

async fn find_learning_by_fingerprint_pg(
    conn: &mut sqlx::PgConnection,
    tenant_id: &str,
    fingerprint: &str,
    exclude_id: &str,
    is_approved: bool,
) -> Result<Option<SocLearningEntry>, StorageError> {
    sqlx::query(
        "SELECT id, tenant_id, tenant_field, tenant_scope, category, title, lesson, status, source, tags_json, created_at, fingerprint, confidence, seen_count, use_count, pinned, expires_at, updated_at, linked_entities_json, predicates_json FROM soc_learnings WHERE LOWER(tenant_id) = LOWER($1) AND fingerprint = $2 AND id <> $3 AND LOWER(status) <> 'rejected' AND (LOWER(status) = 'approved') = $4 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(tenant_id)
    .bind(fingerprint)
    .bind(exclude_id)
    .bind(is_approved)
    .fetch_optional(conn)
    .await?
    .as_ref()
    .map(map_learning_row)
    .transpose()
}

async fn write_learning_row_sqlite(
    conn: &mut sqlx::SqliteConnection,
    entry: &SocLearningEntry,
) -> Result<(), StorageError> {
    let tags_json = serde_json::to_string(&entry.tags)?;
    let ents_json = serde_json::to_string(&entry.linked_entities)?;
    let preds_json = serde_json::to_string(&entry.predicates)?;
    let created = entry.created_at.to_rfc3339();
    let expires = entry.expires_at.map(|d| d.to_rfc3339());
    let updated = entry.updated_at.map(|d| d.to_rfc3339());
    sqlx::query(
        "INSERT INTO soc_learnings (id, tenant_id, tenant_field, tenant_scope, category, title, lesson, status, source, tags_json, created_at, fingerprint, confidence, seen_count, use_count, pinned, expires_at, updated_at, linked_entities_json, predicates_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
         ON CONFLICT(id) DO UPDATE SET status=excluded.status, category=excluded.category, tenant_field=excluded.tenant_field, tags_json=excluded.tags_json, title=excluded.title, lesson=excluded.lesson, tenant_id=excluded.tenant_id, tenant_scope=excluded.tenant_scope, fingerprint=excluded.fingerprint, confidence=excluded.confidence, seen_count=excluded.seen_count, use_count=excluded.use_count, pinned=excluded.pinned, expires_at=excluded.expires_at, updated_at=excluded.updated_at, linked_entities_json=excluded.linked_entities_json, predicates_json=excluded.predicates_json",
    )
    .bind(&entry.id)
    .bind(&entry.tenant_id)
    .bind(&entry.tenant_field)
    .bind(&entry.tenant_scope)
    .bind(&entry.category)
    .bind(&entry.title)
    .bind(&entry.lesson)
    .bind(&entry.status)
    .bind(&entry.source)
    .bind(&tags_json)
    .bind(&created)
    .bind(&entry.fingerprint)
    .bind(entry.confidence)
    .bind(entry.seen_count)
    .bind(entry.use_count)
    .bind(if entry.pinned { 1i64 } else { 0i64 })
    .bind(&expires)
    .bind(&updated)
    .bind(&ents_json)
    .bind(&preds_json)
    .execute(conn)
    .await?;
    Ok(())
}

async fn write_learning_row_pg(
    conn: &mut sqlx::PgConnection,
    entry: &SocLearningEntry,
) -> Result<(), StorageError> {
    let tags_json = serde_json::to_string(&entry.tags)?;
    let ents_json = serde_json::to_string(&entry.linked_entities)?;
    let preds_json = serde_json::to_string(&entry.predicates)?;
    let created = entry.created_at.to_rfc3339();
    let expires = entry.expires_at.map(|d| d.to_rfc3339());
    let updated = entry.updated_at.map(|d| d.to_rfc3339());
    sqlx::query(
        "INSERT INTO soc_learnings (id, tenant_id, tenant_field, tenant_scope, category, title, lesson, status, source, tags_json, created_at, fingerprint, confidence, seen_count, use_count, pinned, expires_at, updated_at, linked_entities_json, predicates_json)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
         ON CONFLICT(id) DO UPDATE SET status=EXCLUDED.status, category=EXCLUDED.category, tenant_field=EXCLUDED.tenant_field, tags_json=EXCLUDED.tags_json, title=EXCLUDED.title, lesson=EXCLUDED.lesson, tenant_id=EXCLUDED.tenant_id, tenant_scope=EXCLUDED.tenant_scope, fingerprint=EXCLUDED.fingerprint, confidence=EXCLUDED.confidence, seen_count=EXCLUDED.seen_count, use_count=EXCLUDED.use_count, pinned=EXCLUDED.pinned, expires_at=EXCLUDED.expires_at, updated_at=EXCLUDED.updated_at, linked_entities_json=EXCLUDED.linked_entities_json, predicates_json=EXCLUDED.predicates_json",
    )
    .bind(&entry.id)
    .bind(&entry.tenant_id)
    .bind(&entry.tenant_field)
    .bind(&entry.tenant_scope)
    .bind(&entry.category)
    .bind(&entry.title)
    .bind(&entry.lesson)
    .bind(&entry.status)
    .bind(&entry.source)
    .bind(&tags_json)
    .bind(&created)
    .bind(&entry.fingerprint)
    .bind(entry.confidence)
    .bind(entry.seen_count)
    .bind(entry.use_count)
    .bind(entry.pinned)
    .bind(&expires)
    .bind(&updated)
    .bind(&ents_json)
    .bind(&preds_json)
    .execute(conn)
    .await?;
    Ok(())
}

async fn write_learning_row(pool: &DbPool, entry: &SocLearningEntry) -> Result<(), StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let mut conn = sq.acquire().await?;
            write_learning_row_sqlite(&mut conn, entry).await
        }
        DbPool::Postgres(pg) => {
            let mut conn = pg.acquire().await?;
            write_learning_row_pg(&mut conn, entry).await
        }
    }
}

/// Strictly enforce cross-tenant isolation:
/// - `Some("global")` (or `Some("")`) returns ONLY `global` entries (never tenant-specific).
/// - `Some(tenant_id)` returns ONLY entries for that `tenant_id` plus `global` entries.
/// - `None` returns all entries (for admin/knowledge overview).
pub async fn query_relevant_learnings(
    pool: &DbPool,
    tenant_id: Option<&str>,
    status_filter: Option<&str>,
) -> Result<Vec<SocLearningEntry>, StorageError> {
    let scoped = tenant_id.map(str::trim);
    if let (Some(tid), Some(st)) = (scoped, status_filter) {
        if st.eq_ignore_ascii_case("approved") {
            let mut rows = match pool {
                DbPool::Sqlite(sq) => {
                    let read_pool = DbPool::Sqlite(crate::lookup_read_pool(sq));
                    crate::perf::fast_queries::query_relevant_learnings_sql(
                        &read_pool, tid, None, 500,
                    )
                    .await?
                }
                DbPool::Postgres(_) => {
                    crate::perf::fast_queries::query_relevant_learnings_sql(pool, tid, None, 500)
                        .await?
                }
            };
            rows.retain(|e| e.status == st);
            return Ok(rows);
        }
    }
    let all = list_all_learnings(pool).await?;

    Ok(all
        .into_iter()
        .filter(|e| {
            if let Some(st) = status_filter {
                if e.status != st {
                    return false;
                }
            }
            match scoped {
                Some(raw) if raw.is_empty() || raw.eq_ignore_ascii_case("global") => {
                    let entry_tid = e.tenant_id.trim();
                    entry_tid.eq_ignore_ascii_case("global") || entry_tid.is_empty()
                }
                Some(tid) => {
                    let entry_tid = e.tenant_id.trim();
                    entry_tid.eq_ignore_ascii_case(tid)
                        || entry_tid.is_empty()
                        || entry_tid.eq_ignore_ascii_case("global")
                }
                None => true,
            }
        })
        .collect())
}

fn map_learning_row<R: Row>(r: &R) -> Result<SocLearningEntry, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> f64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> bool: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let tags_s: String = r.try_get("tags_json")?;
    let created_s: String = r.try_get("created_at")?;
    let ents_s: String = r
        .try_get("linked_entities_json")
        .unwrap_or_else(|_| "[]".into());
    let preds_s: String = r.try_get("predicates_json").unwrap_or_else(|_| "[]".into());
    let expires_s: Option<String> = r.try_get("expires_at").ok().flatten();
    let updated_s: Option<String> = r.try_get("updated_at").ok().flatten();
    let seen_count = r
        .try_get::<i64, _>("seen_count")
        .or_else(|_| r.try_get::<i32, _>("seen_count").map(i64::from))
        .unwrap_or(1);
    let use_count = r
        .try_get::<i64, _>("use_count")
        .or_else(|_| r.try_get::<i32, _>("use_count").map(i64::from))
        .unwrap_or(0);
    let pinned = r
        .try_get::<bool, _>("pinned")
        .or_else(|_| r.try_get::<i64, _>("pinned").map(|n| n != 0))
        .unwrap_or(false);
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
        tags: serde_json::from_str(&tags_s).unwrap_or_default(),
        created_at: DateTime::parse_from_rfc3339(&created_s)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now()),
        fingerprint: r.try_get("fingerprint").unwrap_or_default(),
        confidence: r.try_get("confidence").unwrap_or(0.75),
        seen_count,
        use_count,
        pinned,
        expires_at: expires_s
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc)),
        updated_at: updated_s
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc)),
        linked_entities: serde_json::from_str(&ents_s).unwrap_or_default(),
        predicates: serde_json::from_str(&preds_s).unwrap_or_default(),
    })
}

pub async fn get_learning_by_id(
    pool: &DbPool,
    id: &str,
) -> Result<Option<SocLearningEntry>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let row = sqlx::query(
                "SELECT id, tenant_id, tenant_field, tenant_scope, category, title, lesson, status, source, tags_json, created_at, fingerprint, confidence, seen_count, use_count, pinned, expires_at, updated_at, linked_entities_json, predicates_json FROM soc_learnings WHERE id = ?1",
            )
            .bind(id)
            .fetch_optional(sq)
            .await?;
            row.as_ref().map(map_learning_row).transpose()
        }
        DbPool::Postgres(pg) => {
            let row = sqlx::query(
                "SELECT id, tenant_id, tenant_field, tenant_scope, category, title, lesson, status, source, tags_json, created_at, fingerprint, confidence, seen_count, use_count, pinned, expires_at, updated_at, linked_entities_json, predicates_json FROM soc_learnings WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(pg)
            .await?;
            row.as_ref().map(map_learning_row).transpose()
        }
    }
}

pub async fn list_all_learnings(pool: &DbPool) -> Result<Vec<SocLearningEntry>, StorageError> {
    let sql = "SELECT id, tenant_id, tenant_field, tenant_scope, category, title, lesson, status, source, tags_json, created_at, fingerprint, confidence, seen_count, use_count, pinned, expires_at, updated_at, linked_entities_json, predicates_json FROM soc_learnings ORDER BY pinned DESC, created_at DESC";
    match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query(sql).fetch_all(sq).await?;
            rows.iter().map(map_learning_row).collect()
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query(sql).fetch_all(pg).await?;
            rows.iter().map(map_learning_row).collect()
        }
    }
}

pub async fn delete_learning(pool: &DbPool, id: &str) -> Result<bool, StorageError> {
    let affected = match pool {
        DbPool::Sqlite(sq) => sqlx::query("DELETE FROM soc_learnings WHERE id = ?1")
            .bind(id)
            .execute(sq)
            .await?
            .rows_affected(),
        DbPool::Postgres(pg) => sqlx::query("DELETE FROM soc_learnings WHERE id = $1")
            .bind(id)
            .execute(pg)
            .await?
            .rows_affected(),
    };
    Ok(affected > 0)
}

pub async fn increment_learning_use_count(
    pool: &DbPool,
    ids: &[String],
) -> Result<(), StorageError> {
    if ids.is_empty() {
        return Ok(());
    }
    match pool {
        DbPool::Sqlite(sq) => {
            let mut qb = QueryBuilder::<sqlx::Sqlite>::new(
                "UPDATE soc_learnings SET use_count = use_count + 1 WHERE id IN (",
            );
            let mut sep = qb.separated(", ");
            for id in ids {
                sep.push_bind(id);
            }
            sep.push_unseparated(")");
            qb.build().execute(sq).await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query("UPDATE soc_learnings SET use_count = use_count + 1 WHERE id = ANY($1)")
                .bind(ids)
                .execute(pg)
                .await?;
        }
    }
    Ok(())
}

pub async fn set_learning_pinned(
    pool: &DbPool,
    id: &str,
    pinned: bool,
) -> Result<(), StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("UPDATE soc_learnings SET pinned = ?1 WHERE id = ?2")
                .bind(if pinned { 1i64 } else { 0i64 })
                .bind(id)
                .execute(sq)
                .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query("UPDATE soc_learnings SET pinned = $1 WHERE id = $2")
                .bind(pinned)
                .bind(id)
                .execute(pg)
                .await?;
        }
    }
    Ok(())
}

pub async fn consolidate_and_prune_noise<F>(
    pool: &DbPool,
    is_noise_fn: F,
) -> Result<KnowledgeConsolidationReport, StorageError>
where
    F: Fn(&SocLearningEntry) -> bool,
{
    let all = list_all_learnings(pool).await?;
    let mut noise_pruned = 0usize;
    let mut duplicates_merged = 0usize;
    let mut kept: HashMap<(String, String, bool), SocLearningEntry> = HashMap::new();

    let mut to_delete: Vec<String> = Vec::new();
    let mut to_write: Vec<SocLearningEntry> = Vec::new();

    for mut entry in all {
        if !entry.status.eq_ignore_ascii_case("approved") && !entry.pinned && is_noise_fn(&entry) {
            to_delete.push(entry.id);
            noise_pruned += 1;
            continue;
        }
        if entry.status.eq_ignore_ascii_case("rejected") {
            continue;
        }
        if entry.fingerprint.trim().is_empty() {
            entry.fingerprint = compute_learning_fingerprint(
                &entry.tenant_id,
                &entry.category,
                &entry.title,
                &entry.lesson,
            );
        }
        if entry.linked_entities.is_empty() {
            entry.linked_entities = extract_entities_from_knowledge(&entry).summary_names;
        }
        if entry.predicates.is_empty() {
            entry.predicates =
                extract_predicates_from_text(&format!("{} {}", entry.title, entry.lesson));
        }
        // Bucket separately by approval state so unreviewed pending entries never merge into or replace approved rules.
        let key = (
            entry.tenant_id.to_ascii_lowercase(),
            entry.fingerprint.clone(),
            entry.status.eq_ignore_ascii_case("approved"),
        );
        if let Some(prev) = kept.get_mut(&key) {
            prev.seen_count = prev.seen_count.saturating_add(entry.seen_count.max(1));
            prev.use_count = prev.use_count.max(entry.use_count);
            prev.pinned = prev.pinned || entry.pinned;
            prev.expires_at = prev.expires_at.or(entry.expires_at);
            let mut tags: BTreeSet<String> = prev.tags.iter().cloned().collect();
            tags.extend(entry.tags.iter().cloned());
            prev.tags = tags.into_iter().collect();
            let mut ents: BTreeSet<String> = prev.linked_entities.iter().cloned().collect();
            ents.extend(entry.linked_entities.iter().cloned());
            prev.linked_entities = ents.into_iter().collect();
            let mut preds: BTreeSet<String> = prev.predicates.iter().cloned().collect();
            preds.extend(entry.predicates.iter().cloned());
            prev.predicates = preds.into_iter().collect();
            prev.updated_at = Some(Utc::now());
            to_delete.push(entry.id);
            duplicates_merged += 1;
        } else {
            kept.insert(key, entry);
        }
    }
    to_write.extend(kept.values().cloned());

    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = crate::perf::pool_config::begin_immediate_sqlite(sq).await?;
            for entry in &to_write {
                write_learning_row_sqlite(&mut tx, entry).await?;
            }
            for id in &to_delete {
                sqlx::query("DELETE FROM soc_learnings WHERE id = ?1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            for entry in &to_write {
                write_learning_row_pg(&mut tx, entry).await?;
            }
            if !to_delete.is_empty() {
                sqlx::query("DELETE FROM soc_learnings WHERE id = ANY($1)")
                    .bind(&to_delete)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
        }
    }

    let rebuild = entity_repo::rebuild_entity_map_from_storage(pool).await?;
    let remaining_entries = kept.len();
    let summary = format!(
        "Pruned {noise_pruned} noisy item(s), merged {duplicates_merged} duplicate(s), mapped {} entities & {} relationships across {remaining_entries} knowledge rules.",
        rebuild.entities_upserted, rebuild.edges_upserted
    );
    Ok(KnowledgeConsolidationReport {
        noise_pruned,
        duplicates_merged,
        entities_mapped: rebuild.entities_upserted,
        edges_mapped: rebuild.edges_upserted,
        remaining_entries,
        summary,
    })
}

pub async fn update_learning_status(
    pool: &DbPool,
    id: &str,
    status: &str,
) -> Result<(), StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("UPDATE soc_learnings SET status = ?1 WHERE id = ?2")
                .bind(status)
                .bind(id)
                .execute(sq)
                .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query("UPDATE soc_learnings SET status = $1 WHERE id = $2")
                .bind(status)
                .bind(id)
                .execute(pg)
                .await?;
        }
    }
    Ok(())
}

pub async fn upsert_discovered_tenant(
    pool: &DbPool,
    tenant_id: &str,
    tenant_field: &str,
    source: &str,
) -> Result<(), StorageError> {
    let now = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO discovered_tenants (tenant_id, tenant_field, source, last_seen_at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(tenant_id) DO UPDATE SET last_seen_at=excluded.last_seen_at",
            )
            .bind(tenant_id)
            .bind(tenant_field)
            .bind(source)
            .bind(&now)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO discovered_tenants (tenant_id, tenant_field, source, last_seen_at) VALUES ($1, $2, $3, $4)
                 ON CONFLICT(tenant_id) DO UPDATE SET last_seen_at=EXCLUDED.last_seen_at",
            )
            .bind(tenant_id)
            .bind(tenant_field)
            .bind(source)
            .bind(&now)
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}

pub async fn list_discovered_tenants(pool: &DbPool) -> Result<Vec<DiscoveredTenant>, StorageError> {
    let sql = "SELECT tenant_id, tenant_field, source, last_seen_at FROM discovered_tenants ORDER BY last_seen_at DESC, tenant_id ASC";
    let map_row = |tenant_id: String, tenant_field: String, source: String, last_seen: String| {
        DiscoveredTenant {
            tenant_id,
            tenant_field,
            source,
            last_seen_at: DateTime::parse_from_rfc3339(&last_seen)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now()),
        }
    };
    match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query(sql).fetch_all(sq).await?;
            rows.iter()
                .map(|r| {
                    Ok(map_row(
                        r.try_get("tenant_id")?,
                        r.try_get("tenant_field")?,
                        r.try_get("source")?,
                        r.try_get("last_seen_at")?,
                    ))
                })
                .collect()
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query(sql).fetch_all(pg).await?;
            rows.iter()
                .map(|r| {
                    Ok(map_row(
                        r.try_get("tenant_id")?,
                        r.try_get("tenant_field")?,
                        r.try_get("source")?,
                        r.try_get("last_seen_at")?,
                    ))
                })
                .collect()
        }
    }
}

fn map_proposal_row<R: Row>(
    r: &R,
) -> Result<(String, String, String, Option<LearningProposalCard>), StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let scope_type: String = r.try_get("scope_type")?;
    let scope_id: String = r.try_get("scope_id")?;
    let sub_id: String = r.try_get("sub_id")?;
    let raw: Option<String> = r.try_get("learning_proposal_json")?;
    let card = raw.as_deref().and_then(|s| serde_json::from_str(s).ok());
    Ok((scope_type, scope_id, sub_id, card))
}

pub async fn get_chat_message_learning_proposal(
    pool: &DbPool,
    message_id: &str,
) -> Result<Option<(String, String, String, Option<LearningProposalCard>)>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "SELECT scope_type, scope_id, sub_id, learning_proposal_json FROM chat_messages WHERE id = ?1",
        )
        .bind(message_id)
        .fetch_optional(sq)
        .await?
        .as_ref()
        .map(map_proposal_row)
        .transpose(),
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT scope_type, scope_id, sub_id, learning_proposal_json FROM chat_messages WHERE id = $1",
        )
        .bind(message_id)
        .fetch_optional(pg)
        .await?
        .as_ref()
        .map(map_proposal_row)
        .transpose(),
    }
}

pub async fn update_chat_message_learning_proposal(
    pool: &DbPool,
    message_id: &str,
    card: &LearningProposalCard,
) -> Result<(), StorageError> {
    let json = serde_json::to_string(card)?;
    let affected = match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("UPDATE chat_messages SET learning_proposal_json = ?1 WHERE id = ?2")
                .bind(&json)
                .bind(message_id)
                .execute(sq)
                .await?
                .rows_affected()
        }
        DbPool::Postgres(pg) => {
            sqlx::query("UPDATE chat_messages SET learning_proposal_json = $1 WHERE id = $2")
                .bind(&json)
                .bind(message_id)
                .execute(pg)
                .await?
                .rows_affected()
        }
    };
    if affected == 0 {
        return Err(StorageError::NotFound(format!(
            "Chat message `{message_id}` not found."
        )));
    }
    Ok(())
}
