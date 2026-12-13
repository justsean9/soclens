use std::collections::HashSet;

use soclens_core::redaction::redact_secrets;
use soclens_core::AlertNote;
use sqlx::Row;

use crate::{DbPool, StorageError};

fn canonical_body_for_dedupe(title: &str, text: &str) -> String {
    let body = if !title.trim().is_empty() && !text.trim().is_empty() {
        format!("{}\n{}", title.trim(), text.trim())
    } else if !text.trim().is_empty() {
        text.trim().to_string()
    } else {
        title.trim().to_string()
    };
    body.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

/// Merge incoming and existing alert notes, redacting secrets, deduplicating by
/// non-empty note ID and `(canonical_body, timestamp_minute)`, and sorting newest-first.
pub(crate) fn merge_and_dedupe_notes(
    incoming: &[AlertNote],
    existing: &[AlertNote],
) -> Vec<AlertNote> {
    let mut by_id = HashSet::new();
    let mut by_sig = HashSet::new();
    let mut out = Vec::new();

    for raw in incoming.iter().chain(existing.iter()) {
        let mut note = raw.clone();
        note.title = redact_secrets(note.title.trim());
        note.text = redact_secrets(note.text.trim());
        note.author = redact_secrets(note.author.trim());
        if note.text.is_empty() && !note.title.is_empty() {
            note.text = note.title.clone();
        }
        if note.text.is_empty() {
            continue;
        }
        let id_clean = note.id.trim().to_string();
        if !id_clean.is_empty() && !by_id.insert(id_clean) {
            continue;
        }
        let ts_bucket: String = note.created_at.chars().take(16).collect();
        if !by_sig.insert((
            canonical_body_for_dedupe(&note.title, &note.text),
            ts_bucket,
        )) {
            continue;
        }
        out.push(note);
    }

    out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    out
}

/// Fetch any existing `notes_json` for `item_id` and merge it with `incoming` notes.
/// When `incoming` is empty, returns `"[]"` without querying the database so the
/// SQL `ON CONFLICT` clause preserves existing `queue_items.notes_json` untouched.
pub(crate) async fn merge_existing_notes_json(
    pool: &DbPool,
    item_id: &str,
    incoming: &[AlertNote],
) -> Result<String, StorageError> {
    if incoming.is_empty() {
        return Ok("[]".to_string());
    }

    let existing_raw: Option<String> = match pool {
        DbPool::Sqlite(sq) => sqlx::query("SELECT notes_json FROM queue_items WHERE id = ?1")
            .bind(item_id)
            .fetch_optional(sq)
            .await?
            .and_then(|r| r.try_get::<String, _>("notes_json").ok()),
        DbPool::Postgres(pg) => sqlx::query("SELECT notes_json FROM queue_items WHERE id = $1")
            .bind(item_id)
            .fetch_optional(pg)
            .await?
            .and_then(|r| r.try_get::<String, _>("notes_json").ok()),
    };

    let existing: Vec<AlertNote> = existing_raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "[]")
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();

    let merged = merge_and_dedupe_notes(incoming, &existing);
    Ok(serde_json::to_string(&merged)?)
}
