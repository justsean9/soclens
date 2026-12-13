use crate::{channels_repo, DbPool, StorageError};
use chrono::{DateTime, Utc};
use soclens_core::{
    AiTriageAssessment, AlertNote, AlertQueueItem, AlertSource, AlertTriageThread, ChatToolConfig,
    NormalizedAlertEvidence,
};
use sqlx::Row;
use std::collections::{HashMap, HashSet};

macro_rules! queue_select_cols {
    () => {
        "id, workspace_id, source, external_id, title, severity, status, disposition, assignee, tenant_id, entities_json, summary, raw_json, occurred_at, updated_at, unread, source_label, source_category, ai_triage_json, evidence_json, closeout_note, closed_at, closed_by, fingerprint, status_label, disposition_label, notes_json"
    };
}

const SIMILAR_TITLE_STOPWORDS: &[&str] = &[
    "the",
    "and",
    "for",
    "from",
    "with",
    "into",
    "that",
    "this",
    "alert",
    "event",
    "detected",
    "suspicious",
    "possible",
];

fn is_closed_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "closed"
            | "resolved"
            | "mitigated"
            | "quarantined"
            | "remediated"
            | "done"
            | "dismissed"
            | "no-action"
            | "4"
            | "5"
            | "9"
    )
}

fn normalized_tenant(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "global".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

fn normalized_title_tokens(title: &str) -> HashSet<String> {
    title
        .split(|c: char| !c.is_ascii_alphanumeric())
        .map(|w| w.to_ascii_lowercase())
        .filter(|w| w.len() >= 3 && !SIMILAR_TITLE_STOPWORDS.contains(&w.as_str()))
        .collect()
}

fn has_explicit_empty_elastic_assignees(raw_json: &serde_json::Value) -> bool {
    let arr = raw_json
        .pointer("/kibana/alert/workflow_assignee_ids")
        .or_else(|| raw_json.get("kibana.alert.workflow_assignee_ids"))
        .or_else(|| raw_json.get("workflow_assignee_ids"))
        .and_then(serde_json::Value::as_array);
    matches!(arr, Some(items) if items.is_empty())
}

pub async fn upsert_queue_item(pool: &DbPool, item: &AlertQueueItem) -> Result<(), StorageError> {
    let clear_empty_assignee =
        item.assignee.trim().is_empty() && has_explicit_empty_elastic_assignees(&item.raw_json);
    upsert_queue_item_with_assignee_clear(pool, item, clear_empty_assignee).await
}

pub async fn upsert_queue_item_with_assignee_clear(
    pool: &DbPool,
    item: &AlertQueueItem,
    clear_empty_assignee: bool,
) -> Result<(), StorageError> {
    let source_str = item.source.as_str();
    let source_label = if item.source_label.trim().is_empty() {
        item.source.default_display_label()
    } else {
        item.source_label.trim().to_string()
    };
    let source_category = if item.source_category.trim().is_empty() {
        item.source.default_category().to_string()
    } else {
        item.source_category.trim().to_string()
    };
    let entities_json = serde_json::to_string(&item.entities)?;
    let raw_json = serde_json::to_string(&item.raw_json)?;
    let ai_triage_json = match &item.ai_triage {
        Some(assessment) => serde_json::to_string(assessment)?,
        None => String::new(),
    };
    let evidence_json = match &item.evidence {
        Some(evidence) => serde_json::to_string(evidence)?,
        None => String::new(),
    };
    let occurred = item.occurred_at.to_rfc3339();
    let updated = item.updated_at.to_rfc3339();
    let closed_at = item.closed_at.map(|d| d.to_rfc3339());
    let closed_by = item
        .closed_by
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let unread_i = i32::from(item.unread);
    let clear_assignee_i = i32::from(clear_empty_assignee);

    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = sq.begin().await?;
            let notes_json = if item.notes.is_empty() {
                "[]".to_string()
            } else {
                crate::queue_notes_merge::merge_existing_notes_json_sqlite(
                    &mut tx,
                    &item.id,
                    &item.notes,
                )
                .await?
                .0
            };
            sqlx::query(
                "INSERT INTO queue_items (id, workspace_id, source, external_id, title, severity, status, disposition, assignee, tenant_id, entities_json, summary, raw_json, occurred_at, updated_at, unread, source_label, source_category, ai_triage_json, evidence_json, closeout_note, closed_at, closed_by, fingerprint, status_label, disposition_label, notes_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)
                 ON CONFLICT(id) DO UPDATE SET
                    source=excluded.source,
                    title=excluded.title,
                    status=CASE
                        WHEN queue_items.closed_at IS NOT NULL
                         AND LOWER(queue_items.status) IN ('closed', 'resolved', 'dismissed')
                         AND LOWER(excluded.status) IN ('new', 'open', 'active', 'acknowledged')
                        THEN queue_items.status
                        ELSE excluded.status
                    END,
                    disposition=CASE
                        WHEN LOWER(excluded.disposition) NOT IN ('', 'undetermined')
                        THEN excluded.disposition
                        ELSE queue_items.disposition
                    END,
                    assignee=CASE WHEN excluded.assignee <> '' OR ?28 = 1 THEN excluded.assignee ELSE queue_items.assignee END,
                    severity=excluded.severity,
                    tenant_id=excluded.tenant_id,
                    entities_json=excluded.entities_json,
                    summary=excluded.summary,
                    raw_json=excluded.raw_json,
                    updated_at=excluded.updated_at,
                    unread=excluded.unread,
                    source_label=CASE WHEN excluded.source_label <> '' THEN excluded.source_label ELSE queue_items.source_label END,
                    source_category=CASE WHEN excluded.source_category <> '' THEN excluded.source_category ELSE queue_items.source_category END,
                    ai_triage_json=CASE WHEN excluded.ai_triage_json <> '' THEN excluded.ai_triage_json ELSE queue_items.ai_triage_json END,
                    evidence_json=CASE WHEN excluded.evidence_json <> '' THEN excluded.evidence_json ELSE queue_items.evidence_json END,
                    closeout_note=CASE WHEN excluded.closeout_note <> '' THEN excluded.closeout_note ELSE queue_items.closeout_note END,
                    closed_at=COALESCE(excluded.closed_at, queue_items.closed_at),
                    closed_by=COALESCE(excluded.closed_by, queue_items.closed_by),
                    fingerprint=CASE WHEN excluded.fingerprint <> '' THEN excluded.fingerprint ELSE queue_items.fingerprint END,
                    status_label=CASE
                        WHEN queue_items.closed_at IS NOT NULL
                         AND LOWER(queue_items.status) IN ('closed', 'resolved', 'dismissed')
                         AND LOWER(excluded.status) IN ('new', 'open', 'active', 'acknowledged')
                        THEN queue_items.status_label
                        ELSE excluded.status_label
                    END,
                    disposition_label=CASE
                        WHEN LOWER(excluded.disposition) NOT IN ('', 'undetermined') AND excluded.disposition_label <> ''
                        THEN excluded.disposition_label
                        ELSE queue_items.disposition_label
                    END,
                    notes_json=CASE WHEN excluded.notes_json <> '' AND excluded.notes_json <> '[]' THEN excluded.notes_json ELSE queue_items.notes_json END",
            )
            .bind(&item.id)
            .bind(&item.workspace_id)
            .bind(source_str)
            .bind(&item.external_id)
            .bind(&item.title)
            .bind(&item.severity)
            .bind(&item.status)
            .bind(&item.disposition)
            .bind(&item.assignee)
            .bind(&item.tenant_id)
            .bind(&entities_json)
            .bind(&item.summary)
            .bind(&raw_json)
            .bind(&occurred)
            .bind(&updated)
            .bind(unread_i)
            .bind(&source_label)
            .bind(&source_category)
            .bind(&ai_triage_json)
            .bind(&evidence_json)
            .bind(&item.closeout_note)
            .bind(&closed_at)
            .bind(&closed_by)
            .bind(&item.fingerprint)
            .bind(&item.status_label)
            .bind(&item.disposition_label)
            .bind(&notes_json)
            .bind(clear_assignee_i)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            let notes_json = if item.notes.is_empty() {
                "[]".to_string()
            } else {
                crate::queue_notes_merge::merge_existing_notes_json_pg(
                    &mut tx,
                    &item.id,
                    &item.notes,
                )
                .await?
                .0
            };
            sqlx::query(
                "INSERT INTO queue_items (id, workspace_id, source, external_id, title, severity, status, disposition, assignee, tenant_id, entities_json, summary, raw_json, occurred_at, updated_at, unread, source_label, source_category, ai_triage_json, evidence_json, closeout_note, closed_at, closed_by, fingerprint, status_label, disposition_label, notes_json)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27)
                 ON CONFLICT(id) DO UPDATE SET
                    source=EXCLUDED.source,
                    title=EXCLUDED.title,
                    status=CASE
                        WHEN queue_items.closed_at IS NOT NULL
                         AND LOWER(queue_items.status) IN ('closed', 'resolved', 'dismissed')
                         AND LOWER(EXCLUDED.status) IN ('new', 'open', 'active', 'acknowledged')
                        THEN queue_items.status
                        ELSE EXCLUDED.status
                    END,
                    disposition=CASE
                        WHEN LOWER(EXCLUDED.disposition) NOT IN ('', 'undetermined')
                        THEN EXCLUDED.disposition
                        ELSE queue_items.disposition
                    END,
                    assignee=CASE WHEN EXCLUDED.assignee <> '' OR $28 THEN EXCLUDED.assignee ELSE queue_items.assignee END,
                    severity=EXCLUDED.severity,
                    tenant_id=EXCLUDED.tenant_id,
                    entities_json=EXCLUDED.entities_json,
                    summary=EXCLUDED.summary,
                    raw_json=EXCLUDED.raw_json,
                    updated_at=EXCLUDED.updated_at,
                    unread=EXCLUDED.unread,
                    source_label=CASE WHEN EXCLUDED.source_label <> '' THEN EXCLUDED.source_label ELSE queue_items.source_label END,
                    source_category=CASE WHEN EXCLUDED.source_category <> '' THEN EXCLUDED.source_category ELSE queue_items.source_category END,
                    ai_triage_json=CASE WHEN EXCLUDED.ai_triage_json <> '' THEN EXCLUDED.ai_triage_json ELSE queue_items.ai_triage_json END,
                    evidence_json=CASE WHEN EXCLUDED.evidence_json <> '' THEN EXCLUDED.evidence_json ELSE queue_items.evidence_json END,
                    closeout_note=CASE WHEN EXCLUDED.closeout_note <> '' THEN EXCLUDED.closeout_note ELSE queue_items.closeout_note END,
                    closed_at=COALESCE(EXCLUDED.closed_at, queue_items.closed_at),
                    closed_by=COALESCE(EXCLUDED.closed_by, queue_items.closed_by),
                    fingerprint=CASE WHEN EXCLUDED.fingerprint <> '' THEN EXCLUDED.fingerprint ELSE queue_items.fingerprint END,
                    status_label=CASE
                        WHEN queue_items.closed_at IS NOT NULL
                         AND LOWER(queue_items.status) IN ('closed', 'resolved', 'dismissed')
                         AND LOWER(EXCLUDED.status) IN ('new', 'open', 'active', 'acknowledged')
                        THEN queue_items.status_label
                        ELSE EXCLUDED.status_label
                    END,
                    disposition_label=CASE
                        WHEN LOWER(EXCLUDED.disposition) NOT IN ('', 'undetermined') AND EXCLUDED.disposition_label <> ''
                        THEN EXCLUDED.disposition_label
                        ELSE queue_items.disposition_label
                    END,
                    notes_json=CASE WHEN EXCLUDED.notes_json <> '' AND EXCLUDED.notes_json <> '[]' THEN EXCLUDED.notes_json ELSE queue_items.notes_json END",
            )
            .bind(&item.id)
            .bind(&item.workspace_id)
            .bind(source_str)
            .bind(&item.external_id)
            .bind(&item.title)
            .bind(&item.severity)
            .bind(&item.status)
            .bind(&item.disposition)
            .bind(&item.assignee)
            .bind(&item.tenant_id)
            .bind(&entities_json)
            .bind(&item.summary)
            .bind(&raw_json)
            .bind(&occurred)
            .bind(&updated)
            .bind(unread_i)
            .bind(&source_label)
            .bind(&source_category)
            .bind(&ai_triage_json)
            .bind(&evidence_json)
            .bind(&item.closeout_note)
            .bind(&closed_at)
            .bind(&closed_by)
            .bind(&item.fingerprint)
            .bind(&item.status_label)
            .bind(&item.disposition_label)
            .bind(&notes_json)
            .bind(clear_empty_assignee)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        }
    }
    Ok(())
}

pub async fn clear_queue_item_assignee(pool: &DbPool, item_id: &str) -> Result<(), StorageError> {
    let now = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("UPDATE queue_items SET assignee = '', updated_at = ?2 WHERE id = ?1")
                .bind(item_id)
                .bind(&now)
                .execute(sq)
                .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query("UPDATE queue_items SET assignee = '', updated_at = $2 WHERE id = $1")
                .bind(item_id)
                .bind(&now)
                .execute(pg)
                .await?;
        }
    }
    Ok(())
}

pub async fn merge_and_save_alert_notes(
    pool: &DbPool,
    item_id: &str,
    incoming: &[soclens_core::AlertNote],
) -> Result<Vec<soclens_core::AlertNote>, StorageError> {
    let now = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = sq.begin().await?;
            let (merged_json, merged) = crate::queue_notes_merge::merge_existing_notes_json_sqlite(
                &mut tx, item_id, incoming,
            )
            .await?;
            let res = sqlx::query(
                "UPDATE queue_items SET notes_json = ?2, updated_at = ?3 WHERE id = ?1",
            )
            .bind(item_id)
            .bind(&merged_json)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
            if res.rows_affected() == 0 {
                return Err(StorageError::NotFound(format!(
                    "Queue item `{item_id}` not found"
                )));
            }
            tx.commit().await?;
            Ok(merged)
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            let (merged_json, merged) =
                crate::queue_notes_merge::merge_existing_notes_json_pg(&mut tx, item_id, incoming)
                    .await?;
            let res = sqlx::query(
                "UPDATE queue_items SET notes_json = $2, updated_at = $3 WHERE id = $1",
            )
            .bind(item_id)
            .bind(&merged_json)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
            if res.rows_affected() == 0 {
                return Err(StorageError::NotFound(format!(
                    "Queue item `{item_id}` not found"
                )));
            }
            tx.commit().await?;
            Ok(merged)
        }
    }
}

fn map_queue_row<R: Row>(r: &R) -> Result<AlertQueueItem, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let src_s: String = r.try_get("source")?;
    let source = AlertSource::from_str_lossy(&src_s);
    let ent_s: String = r.try_get("entities_json")?;
    let raw_s: String = r.try_get("raw_json")?;
    let occ_s: String = r.try_get("occurred_at")?;
    let upd_s: String = r.try_get("updated_at")?;
    let unread_i: i32 = r.try_get("unread")?;

    let raw_label: String = r.try_get("source_label").unwrap_or_default();
    let source_label = if raw_label.trim().is_empty() {
        source.default_display_label()
    } else {
        raw_label
    };
    let raw_category: String = r.try_get("source_category").unwrap_or_default();
    let source_category = if raw_category.trim().is_empty() {
        source.default_category().to_string()
    } else {
        raw_category
    };
    let ai_triage_s: String = r.try_get("ai_triage_json").unwrap_or_default();
    let ai_triage = if ai_triage_s.trim().is_empty() {
        None
    } else {
        serde_json::from_str::<AiTriageAssessment>(&ai_triage_s).ok()
    };
    let evidence_s: String = r.try_get("evidence_json").unwrap_or_default();
    let evidence = if evidence_s.trim().is_empty() {
        None
    } else {
        serde_json::from_str::<NormalizedAlertEvidence>(&evidence_s).ok()
    };
    let closeout_note: String = r.try_get("closeout_note").unwrap_or_default();
    let closed_at = r
        .try_get::<Option<String>, _>("closed_at")
        .ok()
        .flatten()
        .and_then(|s| {
            DateTime::parse_from_rfc3339(&s)
                .ok()
                .map(|d| d.with_timezone(&Utc))
        });
    let closed_by = r
        .try_get::<Option<String>, _>("closed_by")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let fingerprint: String = r.try_get("fingerprint").unwrap_or_default();
    let status_label: String = r.try_get("status_label").unwrap_or_default();
    let disposition_label: String = r.try_get("disposition_label").unwrap_or_default();
    let notes_s: String = r.try_get("notes_json").unwrap_or_default();
    let notes: Vec<AlertNote> = if notes_s.trim().is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(&notes_s).unwrap_or_default()
    };

    Ok(AlertQueueItem {
        id: r.try_get("id")?,
        workspace_id: r.try_get("workspace_id")?,
        source,
        external_id: r.try_get("external_id")?,
        title: r.try_get("title")?,
        severity: r.try_get("severity")?,
        status: r.try_get("status")?,
        disposition: r.try_get("disposition")?,
        assignee: r.try_get("assignee")?,
        tenant_id: r.try_get("tenant_id")?,
        entities: serde_json::from_str(&ent_s).unwrap_or_default(),
        summary: r.try_get("summary")?,
        raw_json: serde_json::from_str(&raw_s).unwrap_or(serde_json::Value::Null),
        occurred_at: DateTime::parse_from_rfc3339(&occ_s)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now()),
        updated_at: DateTime::parse_from_rfc3339(&upd_s)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now()),
        unread: unread_i != 0,
        source_label,
        source_category,
        ai_triage,
        evidence,
        closeout_note,
        closed_at,
        closed_by,
        fingerprint,
        status_label,
        disposition_label,
        notes,
    })
}

pub async fn get_queue_item(
    pool: &DbPool,
    alert_id: &str,
) -> Result<Option<AlertQueueItem>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let row = sqlx::query(concat!(
                "SELECT ",
                queue_select_cols!(),
                " FROM queue_items WHERE id = ?1"
            ))
            .bind(alert_id)
            .fetch_optional(sq)
            .await?;
            row.as_ref().map(map_queue_row).transpose()
        }
        DbPool::Postgres(pg) => {
            let row = sqlx::query(concat!(
                "SELECT ",
                queue_select_cols!(),
                " FROM queue_items WHERE id = $1"
            ))
            .bind(alert_id)
            .fetch_optional(pg)
            .await?;
            row.as_ref().map(map_queue_row).transpose()
        }
    }
}

pub async fn list_queue_items(
    pool: &DbPool,
    workspace_id: &str,
) -> Result<Vec<AlertQueueItem>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query(concat!(
                "SELECT ",
                queue_select_cols!(),
                " FROM queue_items WHERE workspace_id = ?1 ORDER BY occurred_at DESC"
            ))
            .bind(workspace_id)
            .fetch_all(sq)
            .await?;
            rows.iter().map(map_queue_row).collect()
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query(concat!(
                "SELECT ",
                queue_select_cols!(),
                " FROM queue_items WHERE workspace_id = $1 ORDER BY occurred_at DESC"
            ))
            .bind(workspace_id)
            .fetch_all(pg)
            .await?;
            rows.iter().map(map_queue_row).collect()
        }
    }
}

pub async fn list_all_queue_items(pool: &DbPool) -> Result<Vec<AlertQueueItem>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query(concat!(
                "SELECT ",
                queue_select_cols!(),
                " FROM queue_items ORDER BY occurred_at DESC"
            ))
            .fetch_all(sq)
            .await?;
            rows.iter().map(map_queue_row).collect()
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query(concat!(
                "SELECT ",
                queue_select_cols!(),
                " FROM queue_items ORDER BY occurred_at DESC"
            ))
            .fetch_all(pg)
            .await?;
            rows.iter().map(map_queue_row).collect()
        }
    }
}

pub async fn delete_demo_queue_items(
    pool: &DbPool,
    workspace_id: &str,
) -> Result<u64, StorageError> {
    let affected = match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("DELETE FROM queue_items WHERE workspace_id = ?1 AND source = 'demo'")
                .bind(workspace_id)
                .execute(sq)
                .await?
                .rows_affected()
        }
        DbPool::Postgres(pg) => {
            sqlx::query("DELETE FROM queue_items WHERE workspace_id = $1 AND source = 'demo'")
                .bind(workspace_id)
                .execute(pg)
                .await?
                .rows_affected()
        }
    };
    Ok(affected)
}

pub async fn update_alert_ai_triage(
    pool: &DbPool,
    alert_id: &str,
    assessment: &AiTriageAssessment,
) -> Result<Option<AlertQueueItem>, StorageError> {
    let triage_json = serde_json::to_string(assessment)?;
    let now = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "UPDATE queue_items SET ai_triage_json = ?1, updated_at = ?2 WHERE id = ?3",
            )
            .bind(&triage_json)
            .bind(&now)
            .bind(alert_id)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "UPDATE queue_items SET ai_triage_json = $1, updated_at = $2 WHERE id = $3",
            )
            .bind(&triage_json)
            .bind(&now)
            .bind(alert_id)
            .execute(pg)
            .await?;
        }
    }
    get_queue_item(pool, alert_id).await
}

pub async fn update_alert_closeout(
    pool: &DbPool,
    alert_id: &str,
    status: &str,
    disposition: &str,
    assignee: &str,
) -> Result<(), StorageError> {
    update_alert_closeout_with_note(pool, alert_id, status, disposition, assignee, "", None)
        .await?;
    Ok(())
}

pub async fn replace_alert_notes(
    pool: &DbPool,
    alert_id: &str,
    notes: &[AlertNote],
) -> Result<Option<AlertQueueItem>, StorageError> {
    let notes_json = serde_json::to_string(notes)?;
    let now = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("UPDATE queue_items SET notes_json = ?1, updated_at = ?2 WHERE id = ?3")
                .bind(&notes_json)
                .bind(&now)
                .bind(alert_id)
                .execute(sq)
                .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query("UPDATE queue_items SET notes_json = $1, updated_at = $2 WHERE id = $3")
                .bind(&notes_json)
                .bind(&now)
                .bind(alert_id)
                .execute(pg)
                .await?;
        }
    }
    get_queue_item(pool, alert_id).await
}

pub async fn update_alert_closeout_with_note(
    pool: &DbPool,
    alert_id: &str,
    status: &str,
    disposition: &str,
    assignee: &str,
    closeout_note: &str,
    closed_by: Option<&str>,
) -> Result<Option<AlertQueueItem>, StorageError> {
    update_alert_closeout_with_labels(
        pool,
        alert_id,
        status,
        "",
        disposition,
        "",
        assignee,
        closeout_note,
        closed_by,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn update_alert_closeout_with_labels(
    pool: &DbPool,
    alert_id: &str,
    status: &str,
    status_label: &str,
    disposition: &str,
    disposition_label: &str,
    assignee: &str,
    closeout_note: &str,
    closed_by: Option<&str>,
) -> Result<Option<AlertQueueItem>, StorageError> {
    let now = Utc::now().to_rfc3339();
    let clean_note = closeout_note.trim();
    let explicit_actor = closed_by.map(str::trim).filter(|s| !s.is_empty());
    let fallback_actor = (!assignee.trim().is_empty()).then_some(assignee.trim());
    let closing = is_closed_status(status) || explicit_actor.is_some();
    let closed_at_val = if closing { Some(now.clone()) } else { None };
    let closed_by_val = if closing {
        explicit_actor.or(fallback_actor).map(str::to_string)
    } else {
        None
    };

    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "UPDATE queue_items
                 SET status = ?1, status_label = ?2, disposition = ?3, disposition_label = ?4,
                     assignee = ?5, updated_at = ?6, unread = 0,
                     closeout_note = CASE WHEN ?7 <> '' THEN ?7 ELSE closeout_note END,
                     closed_at = ?8, closed_by = ?9
                 WHERE id = ?10",
            )
            .bind(status)
            .bind(status_label.trim())
            .bind(disposition)
            .bind(disposition_label.trim())
            .bind(assignee)
            .bind(&now)
            .bind(clean_note)
            .bind(&closed_at_val)
            .bind(&closed_by_val)
            .bind(alert_id)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "UPDATE queue_items
                 SET status = $1, status_label = $2, disposition = $3, disposition_label = $4,
                     assignee = $5, updated_at = $6, unread = 0,
                     closeout_note = CASE WHEN $7 <> '' THEN $7 ELSE closeout_note END,
                     closed_at = $8, closed_by = $9
                 WHERE id = $10",
            )
            .bind(status)
            .bind(status_label.trim())
            .bind(disposition)
            .bind(disposition_label.trim())
            .bind(assignee)
            .bind(&now)
            .bind(clean_note)
            .bind(&closed_at_val)
            .bind(&closed_by_val)
            .bind(alert_id)
            .execute(pg)
            .await?;
        }
    }
    get_queue_item(pool, alert_id).await
}

pub async fn find_similar_alerts_in_tenant(
    pool: &DbPool,
    alert_id: &str,
    limit: usize,
) -> Result<Vec<AlertQueueItem>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let Some(target) = get_queue_item(pool, alert_id).await? else {
        return Ok(Vec::new());
    };
    let target_tenant = normalized_tenant(&target.tenant_id);
    let candidates: Vec<AlertQueueItem> = match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query(concat!(
                "SELECT ",
                queue_select_cols!(),
                " FROM queue_items
                 WHERE workspace_id = ?1
                   AND id <> ?2
                   AND CASE WHEN TRIM(COALESCE(tenant_id, '')) = '' THEN 'global' ELSE LOWER(TRIM(tenant_id)) END = ?3
                 ORDER BY occurred_at DESC
                 LIMIT 200"
            ))
            .bind(&target.workspace_id)
            .bind(&target.id)
            .bind(&target_tenant)
            .fetch_all(sq)
            .await?;
            rows.iter()
                .map(map_queue_row)
                .collect::<Result<Vec<_>, _>>()?
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query(concat!(
                "SELECT ",
                queue_select_cols!(),
                " FROM queue_items
                 WHERE workspace_id = $1
                   AND id <> $2
                   AND CASE WHEN TRIM(COALESCE(tenant_id, '')) = '' THEN 'global' ELSE LOWER(TRIM(tenant_id)) END = $3
                 ORDER BY occurred_at DESC
                 LIMIT 200"
            ))
            .bind(&target.workspace_id)
            .bind(&target.id)
            .bind(&target_tenant)
            .fetch_all(pg)
            .await?;
            rows.iter()
                .map(map_queue_row)
                .collect::<Result<Vec<_>, _>>()?
        }
    };

    let target_fp = target.fingerprint.trim().to_ascii_lowercase();
    let target_entities: HashSet<String> = target
        .entities
        .iter()
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .collect();
    let target_tokens = normalized_title_tokens(&target.title);

    let mut scored: Vec<(usize, AlertQueueItem)> = candidates
        .into_iter()
        .filter_map(|cand| {
            // Double-check strict cross-tenant isolation in memory too.
            if normalized_tenant(&cand.tenant_id) != target_tenant {
                return None;
            }
            let mut score = 0usize;
            if !target_fp.is_empty() && cand.fingerprint.trim().eq_ignore_ascii_case(&target_fp) {
                score += 100;
            }
            if !target_entities.is_empty() {
                let shared_entities = cand
                    .entities
                    .iter()
                    .map(|e| e.trim().to_ascii_lowercase())
                    .filter(|e| !e.is_empty() && target_entities.contains(e))
                    .collect::<HashSet<_>>()
                    .len();
                score += shared_entities * 30;
            }
            if cand.source == target.source && !target_tokens.is_empty() {
                let cand_tokens = normalized_title_tokens(&cand.title);
                let shared_tokens = target_tokens.intersection(&cand_tokens).count();
                let min_needed = if target_tokens.len() <= 2 { 1 } else { 2 };
                if shared_tokens >= min_needed {
                    score += shared_tokens * 15;
                }
            }
            (score > 0).then_some((score, cand))
        })
        .collect();

    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.occurred_at.cmp(&a.1.occurred_at))
    });
    scored.truncate(limit);
    Ok(scored.into_iter().map(|(_, item)| item).collect())
}

pub async fn ensure_default_triage_thread(
    pool: &DbPool,
    alert_id: &str,
    analyst: &str,
) -> Result<Vec<AlertTriageThread>, StorageError> {
    let existing = list_triage_threads(pool, alert_id).await?;
    if !existing.is_empty() {
        return Ok(existing);
    }
    let thread = AlertTriageThread {
        id: format!("thr_{alert_id}_primary"),
        alert_id: alert_id.to_string(),
        title: "Primary Triage".into(),
        created_by: analyst.to_string(),
        created_at: Utc::now(),
        auto_named: false,
        title_locked: true,
        tool_config: ChatToolConfig::default(),
    };
    let created = thread.created_at.to_rfc3339();
    let auto_named_i = i32::from(thread.auto_named);
    let title_locked_i = i32::from(thread.title_locked);
    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = sq.begin().await?;
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM alert_triage_threads WHERE alert_id = ?1")
                    .bind(alert_id)
                    .fetch_one(&mut *tx)
                    .await?;
            if count == 0 {
                sqlx::query("INSERT INTO alert_triage_threads (id, alert_id, title, created_by, created_at, auto_named, title_locked) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT(id) DO NOTHING")
                    .bind(&thread.id)
                    .bind(&thread.alert_id)
                    .bind(&thread.title)
                    .bind(&thread.created_by)
                    .bind(&created)
                    .bind(auto_named_i)
                    .bind(title_locked_i)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM alert_triage_threads WHERE alert_id = $1")
                    .bind(alert_id)
                    .fetch_one(&mut *tx)
                    .await?;
            if count == 0 {
                sqlx::query("INSERT INTO alert_triage_threads (id, alert_id, title, created_by, created_at, auto_named, title_locked) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT(id) DO NOTHING")
                    .bind(&thread.id)
                    .bind(&thread.alert_id)
                    .bind(&thread.title)
                    .bind(&thread.created_by)
                    .bind(&created)
                    .bind(auto_named_i)
                    .bind(title_locked_i)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
        }
    }
    list_triage_threads(pool, alert_id).await
}

pub async fn create_triage_thread(
    pool: &DbPool,
    thread: &AlertTriageThread,
) -> Result<(), StorageError> {
    let created = thread.created_at.to_rfc3339();
    let auto_named_i = i32::from(thread.auto_named);
    let title_locked_i = i32::from(thread.title_locked);
    let has_custom_cfg = thread.tool_config != ChatToolConfig::default();
    let cfg_json = if has_custom_cfg {
        Some(serde_json::to_string(&thread.tool_config)?)
    } else {
        None
    };
    let now_s = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = sq.begin().await?;
            sqlx::query("INSERT INTO alert_triage_threads (id, alert_id, title, created_by, created_at, auto_named, title_locked) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")
                .bind(&thread.id)
                .bind(&thread.alert_id)
                .bind(&thread.title)
                .bind(&thread.created_by)
                .bind(&created)
                .bind(auto_named_i)
                .bind(title_locked_i)
                .execute(&mut *tx)
                .await?;
            if let Some(ref cfg) = cfg_json {
                sqlx::query(
                    "INSERT INTO chat_tool_configs (scope_type, scope_id, sub_id, config_json, updated_by, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(scope_type, scope_id, sub_id) DO UPDATE SET config_json=excluded.config_json, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
                )
                .bind("queue")
                .bind(&thread.alert_id)
                .bind(&thread.id)
                .bind(cfg)
                .bind(&thread.created_by)
                .bind(&now_s)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            sqlx::query("INSERT INTO alert_triage_threads (id, alert_id, title, created_by, created_at, auto_named, title_locked) VALUES ($1, $2, $3, $4, $5, $6, $7)")
                .bind(&thread.id)
                .bind(&thread.alert_id)
                .bind(&thread.title)
                .bind(&thread.created_by)
                .bind(&created)
                .bind(auto_named_i)
                .bind(title_locked_i)
                .execute(&mut *tx)
                .await?;
            if let Some(ref cfg) = cfg_json {
                sqlx::query(
                    "INSERT INTO chat_tool_configs (scope_type, scope_id, sub_id, config_json, updated_by, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6)
                     ON CONFLICT(scope_type, scope_id, sub_id) DO UPDATE SET config_json=EXCLUDED.config_json, updated_by=EXCLUDED.updated_by, updated_at=EXCLUDED.updated_at",
                )
                .bind("queue")
                .bind(&thread.alert_id)
                .bind(&thread.id)
                .bind(cfg)
                .bind(&thread.created_by)
                .bind(&now_s)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
        }
    }
    Ok(())
}

fn map_thread_row<R: Row>(r: &R) -> Result<AlertTriageThread, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let created_s: String = r.try_get("created_at")?;
    let auto_named_i: i32 = r.try_get("auto_named")?;
    let title_locked_i: i32 = r.try_get("title_locked")?;
    Ok(AlertTriageThread {
        id: r.try_get("id")?,
        alert_id: r.try_get("alert_id")?,
        title: r.try_get("title")?,
        created_by: r.try_get("created_by")?,
        created_at: DateTime::parse_from_rfc3339(&created_s)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now()),
        auto_named: auto_named_i != 0,
        title_locked: title_locked_i != 0,
        tool_config: ChatToolConfig::default(),
    })
}

pub async fn get_triage_thread(
    pool: &DbPool,
    thread_id: &str,
) -> Result<Option<AlertTriageThread>, StorageError> {
    let mut thread = match pool {
        DbPool::Sqlite(sq) => {
            let row = sqlx::query("SELECT id, alert_id, title, created_by, created_at, auto_named, title_locked FROM alert_triage_threads WHERE id = ?1")
                .bind(thread_id)
                .fetch_optional(sq)
                .await?;
            row.as_ref().map(map_thread_row).transpose()?
        }
        DbPool::Postgres(pg) => {
            let row = sqlx::query("SELECT id, alert_id, title, created_by, created_at, auto_named, title_locked FROM alert_triage_threads WHERE id = $1")
                .bind(thread_id)
                .fetch_optional(pg)
                .await?;
            row.as_ref().map(map_thread_row).transpose()?
        }
    };
    if let Some(ref mut t) = thread {
        t.tool_config =
            channels_repo::get_chat_tool_config(pool, "queue", &t.alert_id, &t.id).await?;
    }
    Ok(thread)
}

pub async fn list_triage_threads(
    pool: &DbPool,
    alert_id: &str,
) -> Result<Vec<AlertTriageThread>, StorageError> {
    let mut threads: Vec<AlertTriageThread> = match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query("SELECT id, alert_id, title, created_by, created_at, auto_named, title_locked FROM alert_triage_threads WHERE alert_id = ?1 ORDER BY created_at ASC")
                .bind(alert_id)
                .fetch_all(sq)
                .await?;
            rows.iter()
                .map(map_thread_row)
                .collect::<Result<Vec<_>, _>>()?
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query("SELECT id, alert_id, title, created_by, created_at, auto_named, title_locked FROM alert_triage_threads WHERE alert_id = $1 ORDER BY created_at ASC")
                .bind(alert_id)
                .fetch_all(pg)
                .await?;
            rows.iter()
                .map(map_thread_row)
                .collect::<Result<Vec<_>, _>>()?
        }
    };
    if threads.is_empty() {
        return Ok(threads);
    }

    let mut tools_map: HashMap<String, ChatToolConfig> = HashMap::new();
    match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query(
                "SELECT sub_id, config_json FROM chat_tool_configs WHERE scope_type = 'queue' AND scope_id = ?1",
            )
            .bind(alert_id)
            .fetch_all(sq)
            .await?;
            for r in rows {
                let sid: String = r.try_get("sub_id")?;
                let raw: String = r.try_get("config_json")?;
                if let Ok(cfg) = serde_json::from_str::<ChatToolConfig>(&raw) {
                    tools_map.insert(sid, cfg);
                }
            }
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query(
                "SELECT sub_id, config_json FROM chat_tool_configs WHERE scope_type = 'queue' AND scope_id = $1",
            )
            .bind(alert_id)
            .fetch_all(pg)
            .await?;
            for r in rows {
                let sid: String = r.try_get("sub_id")?;
                let raw: String = r.try_get("config_json")?;
                if let Ok(cfg) = serde_json::from_str::<ChatToolConfig>(&raw) {
                    tools_map.insert(sid, cfg);
                }
            }
        }
    }
    for t in &mut threads {
        if let Some(cfg) = tools_map.remove(&t.id) {
            t.tool_config = cfg;
        }
    }
    Ok(threads)
}

pub async fn rename_triage_thread(
    pool: &DbPool,
    thread_id: &str,
    title: &str,
) -> Result<AlertTriageThread, StorageError> {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return Err(StorageError::Validation(
            "Triage thread title cannot be empty.".into(),
        ));
    }
    let affected = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "UPDATE alert_triage_threads SET title = ?1, auto_named = 0, title_locked = 1 WHERE id = ?2",
        )
        .bind(trimmed)
        .bind(thread_id)
        .execute(sq)
        .await?
        .rows_affected(),
        DbPool::Postgres(pg) => sqlx::query(
            "UPDATE alert_triage_threads SET title = $1, auto_named = 0, title_locked = 1 WHERE id = $2",
        )
        .bind(trimmed)
        .bind(thread_id)
        .execute(pg)
        .await?
        .rows_affected(),
    };
    if affected == 0 {
        return Err(StorageError::NotFound(format!(
            "Triage thread `{thread_id}` not found."
        )));
    }
    get_triage_thread(pool, thread_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Triage thread `{thread_id}` not found.")))
}

pub async fn auto_update_triage_thread_name(
    pool: &DbPool,
    thread_id: &str,
    title: &str,
) -> Result<bool, StorageError> {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let affected = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "UPDATE alert_triage_threads SET title = ?1, auto_named = 1 WHERE id = ?2 AND auto_named = 0 AND title_locked = 0",
        )
        .bind(trimmed)
        .bind(thread_id)
        .execute(sq)
        .await?
        .rows_affected(),
        DbPool::Postgres(pg) => sqlx::query(
            "UPDATE alert_triage_threads SET title = $1, auto_named = 1 WHERE id = $2 AND auto_named = 0 AND title_locked = 0",
        )
        .bind(trimmed)
        .bind(thread_id)
        .execute(pg)
        .await?
        .rows_affected(),
    };
    Ok(affected > 0)
}

pub async fn force_auto_update_triage_thread_name(
    pool: &DbPool,
    thread_id: &str,
    title: &str,
) -> Result<bool, StorageError> {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let affected = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "UPDATE alert_triage_threads SET title = ?1, auto_named = 1, title_locked = 0 WHERE id = ?2",
        )
        .bind(trimmed)
        .bind(thread_id)
        .execute(sq)
        .await?
        .rows_affected(),
        DbPool::Postgres(pg) => sqlx::query(
            "UPDATE alert_triage_threads SET title = $1, auto_named = 1, title_locked = 0 WHERE id = $2",
        )
        .bind(trimmed)
        .bind(thread_id)
        .execute(pg)
        .await?
        .rows_affected(),
    };
    Ok(affected > 0)
}

pub async fn delete_triage_thread(
    pool: &DbPool,
    thread_id: &str,
) -> Result<AlertTriageThread, StorageError> {
    let thread = get_triage_thread(pool, thread_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Triage thread `{thread_id}` not found.")))?;
    if thread.id.ends_with("_primary") {
        return Err(StorageError::Validation(
            "The primary triage thread cannot be deleted.".into(),
        ));
    }
    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = sq.begin().await?;
            for sql in [
                "DELETE FROM chat_messages WHERE scope_type = 'queue' AND scope_id = ?1 AND sub_id = ?2",
                "DELETE FROM chat_live_states WHERE scope_type = 'queue' AND scope_id = ?1 AND sub_id = ?2",
                "DELETE FROM chat_tool_configs WHERE scope_type = 'queue' AND scope_id = ?1 AND sub_id = ?2",
            ] {
                sqlx::query(sql)
                    .bind(&thread.alert_id)
                    .bind(&thread.id)
                    .execute(&mut *tx)
                    .await?;
            }
            sqlx::query("DELETE FROM alert_triage_threads WHERE id = ?1")
                .bind(&thread.id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            for sql in [
                "DELETE FROM chat_messages WHERE scope_type = 'queue' AND scope_id = $1 AND sub_id = $2",
                "DELETE FROM chat_live_states WHERE scope_type = 'queue' AND scope_id = $1 AND sub_id = $2",
                "DELETE FROM chat_tool_configs WHERE scope_type = 'queue' AND scope_id = $1 AND sub_id = $2",
            ] {
                sqlx::query(sql)
                    .bind(&thread.alert_id)
                    .bind(&thread.id)
                    .execute(&mut *tx)
                    .await?;
            }
            sqlx::query("DELETE FROM alert_triage_threads WHERE id = $1")
                .bind(&thread.id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }
    }
    Ok(thread)
}
