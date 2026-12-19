use super::get_queue_item;
use crate::{DbPool, StorageError};
use chrono::Utc;
use soclens_core::AlertQueueItem;

/// SQLite closeout update statement (kept in semantic parity with `POSTGRES_UPDATE_ALERT_CLOSEOUT_SQL`).
pub const SQLITE_UPDATE_ALERT_CLOSEOUT_SQL: &str = "UPDATE queue_items
 SET status = ?1, status_label = ?2, disposition = ?3, disposition_label = ?4,
     assignee = ?5, updated_at = ?6, unread = 0,
     closeout_note = CASE WHEN ?7 <> '' THEN ?7 ELSE closeout_note END,
     closed_at = ?8, closed_by = ?9
 WHERE id = ?10";

/// PostgreSQL closeout update statement (kept in semantic parity with `SQLITE_UPDATE_ALERT_CLOSEOUT_SQL`).
pub const POSTGRES_UPDATE_ALERT_CLOSEOUT_SQL: &str = "UPDATE queue_items
 SET status = $1, status_label = $2, disposition = $3, disposition_label = $4,
     assignee = $5, updated_at = $6, unread = 0,
     closeout_note = CASE WHEN $7 <> '' THEN $7 ELSE closeout_note END,
     closed_at = $8, closed_by = $9
 WHERE id = $10";

/// Fallback closed-status heuristic used ONLY when callers omit an explicit `is_closing` decision.
/// Legacy hardcoded Splunk ES custom code `"9"` is intentionally excluded.
pub(crate) fn is_closed_status(status: &str) -> bool {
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
    )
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
        None,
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
    is_closing: Option<bool>,
) -> Result<Option<AlertQueueItem>, StorageError> {
    let now = Utc::now().to_rfc3339();
    let clean_note = closeout_note.trim();
    let explicit_actor = closed_by.map(str::trim).filter(|s| !s.is_empty());
    let fallback_actor = (!assignee.trim().is_empty()).then_some(assignee.trim());
    let closing = is_closing.unwrap_or_else(|| is_closed_status(status));
    let closed_at_val = if closing { Some(now.clone()) } else { None };
    let closed_by_val = if closing {
        explicit_actor.or(fallback_actor).map(str::to_string)
    } else {
        None
    };

    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(SQLITE_UPDATE_ALERT_CLOSEOUT_SQL)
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
            sqlx::query(POSTGRES_UPDATE_ALERT_CLOSEOUT_SQL)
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
