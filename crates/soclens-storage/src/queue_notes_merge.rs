use std::collections::HashMap;

use chrono::{DateTime, Utc};
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertNote;
use sqlx::Row;

use crate::StorageError;

fn is_synthetic_note_id(id: &str) -> bool {
    let trimmed = id.trim();
    trimmed.is_empty()
        || trimmed.starts_with("local_note_")
        || trimmed.starts_with("closeout_note_")
        || trimmed.starts_with("es_inline_")
}

fn is_es_inline_id(id: &str) -> bool {
    id.trim().starts_with("es_inline_")
}

fn can_merge_by_signature(existing_id: &str, incoming_id: &str) -> bool {
    is_synthetic_note_id(existing_id) || is_synthetic_note_id(incoming_id)
}

fn push_sig_index(
    by_sig: &mut HashMap<(String, String), Vec<usize>>,
    sig: (String, String),
    idx: usize,
) {
    let entry = by_sig.entry(sig).or_default();
    if !entry.contains(&idx) {
        entry.push(idx);
    }
}

fn canonical_body_for_dedupe(title: &str, text: &str) -> String {
    let clean_title = title.trim();
    let mut clean_text = text.trim();
    if !clean_title.is_empty() {
        if let Some(rest) = clean_text.strip_prefix(clean_title) {
            let trimmed_rest = rest.trim_start_matches(['\n', '\r', ' ', ':', '-']);
            if !trimmed_rest.is_empty() {
                clean_text = trimmed_rest;
            }
        }
    }
    clean_text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn timestamp_minute_bucket(ts: &str) -> String {
    let trimmed = ts.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return dt.with_timezone(&Utc).format("%Y-%m-%dT%H:%M").to_string();
    }
    trimmed.chars().take(16).collect()
}

fn note_sort_key(ts: &str) -> i64 {
    let trimmed = ts.trim();
    DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| dt.timestamp_millis())
        .or_else(|_| {
            trimmed.parse::<f64>().map(|ep| {
                if !ep.is_finite() || ep <= 0.0 {
                    0
                } else if ep > 1e14 {
                    (ep / 1_000.0).round() as i64
                } else if ep > 1e11 {
                    ep.round() as i64
                } else {
                    (ep * 1000.0).round() as i64
                }
            })
        })
        .unwrap_or(0)
}

fn metadata_richness(note: &AlertNote) -> u8 {
    u8::from(!note.title.is_empty())
        + u8::from(!note.author.is_empty())
        + u8::from(!note.created_at.is_empty())
        + u8::from(!note.source.is_empty())
        + u8::from(!note.kind.is_empty())
}

fn candidate_outranks(existing: &AlertNote, candidate: &AlertNote) -> bool {
    let existing_remote = !is_synthetic_note_id(&existing.id);
    let candidate_remote = !is_synthetic_note_id(&candidate.id);
    if candidate_remote != existing_remote {
        return candidate_remote;
    }
    if !existing.id.is_empty() && existing.id == candidate.id {
        return false;
    }
    let existing_mc = existing.source.eq_ignore_ascii_case("splunk_mc");
    let candidate_mc = candidate.source.eq_ignore_ascii_case("splunk_mc");
    if candidate_mc != existing_mc {
        return candidate_mc;
    }
    metadata_richness(candidate) > metadata_richness(existing)
}

fn merge_duplicate_note(slot: &mut AlertNote, candidate: AlertNote) {
    let (mut primary, secondary) = if candidate_outranks(slot, &candidate) {
        (candidate, std::mem::take(slot))
    } else {
        (std::mem::take(slot), candidate)
    };
    if primary.title.is_empty() {
        primary.title = secondary.title;
    }
    if primary.author.is_empty() {
        primary.author = secondary.author;
    }
    if primary.created_at.is_empty() {
        primary.created_at = secondary.created_at;
    }
    if primary.source.is_empty() {
        primary.source = secondary.source;
    }
    if primary.kind.is_empty() {
        primary.kind = secondary.kind;
    }
    *slot = primary;
}

/// Merge incoming and existing alert notes, redacting secrets, deduplicating by
/// note ID and — when at least one side has an empty or synthetic local/inline ID —
/// by `(canonical_body, utc_timestamp_minute)` while preserving distinct non-synthetic
/// remote IDs and authoritative remote metadata, and sorting newest-first.
pub(crate) fn merge_and_dedupe_notes(
    incoming: &[AlertNote],
    existing: &[AlertNote],
) -> Vec<AlertNote> {
    let mut by_id: HashMap<String, usize> = HashMap::new();
    let mut by_sig: HashMap<(String, String), Vec<usize>> = HashMap::new();
    let mut out: Vec<AlertNote> = Vec::new();

    for raw in incoming.iter().chain(existing.iter()) {
        let mut note = raw.clone();
        note.id = note.id.trim().to_string();
        note.title = redact_secrets(note.title.trim());
        note.text = redact_secrets(note.text.trim());
        note.author = redact_secrets(note.author.trim());
        note.created_at = note.created_at.trim().to_string();
        note.source = note.source.trim().to_string();
        note.kind = note.kind.trim().to_string();
        if note.text.is_empty() && !note.title.is_empty() {
            note.text = note.title.clone();
        }
        if note.text.is_empty() {
            continue;
        }
        if !note.title.is_empty() {
            if let Some(stripped) = note.text.strip_prefix(&format!("{}\n", note.title)) {
                if !stripped.trim().is_empty() {
                    note.text = stripped.trim().to_string();
                }
            }
        }

        let body_key = canonical_body_for_dedupe(&note.title, &note.text);
        let ts_bucket = timestamp_minute_bucket(&note.created_at);
        let sig = (body_key.clone(), ts_bucket);

        let matched_idx = (!note.id.is_empty())
            .then(|| by_id.get(&note.id).copied())
            .flatten()
            .or_else(|| {
                by_sig.get(&sig).and_then(|indices| {
                    indices
                        .iter()
                        .copied()
                        .find(|&idx| can_merge_by_signature(&out[idx].id, &note.id))
                })
            })
            .or_else(|| {
                out.iter().position(|existing_note| {
                    let existing_body =
                        canonical_body_for_dedupe(&existing_note.title, &existing_note.text);
                    existing_body == body_key
                        && ((is_es_inline_id(&note.id) && !is_synthetic_note_id(&existing_note.id))
                            || (is_es_inline_id(&existing_note.id)
                                && !is_synthetic_note_id(&note.id)))
                })
            });

        if let Some(idx) = matched_idx {
            let incoming_id = note.id.clone();
            merge_duplicate_note(&mut out[idx], note);
            if !incoming_id.is_empty() {
                by_id.insert(incoming_id, idx);
            }
            if !out[idx].id.is_empty() {
                by_id.insert(out[idx].id.clone(), idx);
            }
            push_sig_index(&mut by_sig, sig, idx);
            let merged_sig = (
                canonical_body_for_dedupe(&out[idx].title, &out[idx].text),
                timestamp_minute_bucket(&out[idx].created_at),
            );
            push_sig_index(&mut by_sig, merged_sig, idx);
        } else {
            let idx = out.len();
            if !note.id.is_empty() {
                by_id.insert(note.id.clone(), idx);
            }
            push_sig_index(&mut by_sig, sig, idx);
            out.push(note);
        }
    }

    out.sort_by(|a, b| {
        note_sort_key(&b.created_at)
            .cmp(&note_sort_key(&a.created_at))
            .then_with(|| b.created_at.cmp(&a.created_at))
    });
    out
}

pub(crate) fn parse_notes_json(existing_raw: Option<&str>) -> Vec<AlertNote> {
    existing_raw
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "[]")
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default()
}

pub(crate) async fn merge_existing_notes_json_sqlite(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    item_id: &str,
    incoming: &[AlertNote],
) -> Result<(String, Vec<AlertNote>), StorageError> {
    let existing_raw: Option<String> =
        sqlx::query("SELECT notes_json FROM queue_items WHERE id = ?1")
            .bind(item_id)
            .fetch_optional(&mut **tx)
            .await?
            .and_then(|r| r.try_get::<String, _>("notes_json").ok());
    let existing = parse_notes_json(existing_raw.as_deref());
    let merged = merge_and_dedupe_notes(incoming, &existing);
    Ok((serde_json::to_string(&merged)?, merged))
}

pub(crate) const PG_SELECT_NOTES_SQL: &str =
    "SELECT notes_json FROM queue_items WHERE id = $1 FOR UPDATE";

pub(crate) async fn merge_existing_notes_json_pg(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    item_id: &str,
    incoming: &[AlertNote],
) -> Result<(String, Vec<AlertNote>), StorageError> {
    let existing_raw: Option<String> = sqlx::query(PG_SELECT_NOTES_SQL)
        .bind(item_id)
        .fetch_optional(&mut **tx)
        .await?
        .and_then(|r| r.try_get::<String, _>("notes_json").ok());
    let existing = parse_notes_json(existing_raw.as_deref());
    let merged = merge_and_dedupe_notes(incoming, &existing);
    Ok((serde_json::to_string(&merged)?, merged))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_secret() -> String {
        ["sk-proj-", "abcdefghijklmnopqrstuvwxyz1234"].concat()
    }

    fn note(
        id: &str,
        title: &str,
        text: &str,
        author: &str,
        created_at: &str,
        source: &str,
        kind: &str,
    ) -> AlertNote {
        AlertNote {
            id: id.into(),
            title: title.into(),
            text: text.into(),
            author: author.into(),
            created_at: created_at.into(),
            source: source.into(),
            kind: kind.into(),
        }
    }

    #[test]
    fn dedupes_closeout_note_against_synced_splunk_key_in_both_directions() {
        let local_closeout = note(
            "closeout_note_1111222233334444",
            "",
            "Confirmed benign scanner traffic from 192.0.2.10.",
            "analyst",
            "2026-12-19T10:00:05Z",
            "splunk_es",
            "comment",
        );
        let remote_splunk = note(
            "6763f1a2b3c4d5e6f7a8b9c0",
            "Closeout",
            "Confirmed benign scanner traffic from 192.0.2.10.",
            "Alice Analyst (alice)",
            "2026-12-19T10:00:12Z",
            "splunk_mc",
            "note",
        );

        // Direction 1: remote synced note arrives as incoming while closeout_note_* is existing.
        let merged = merge_and_dedupe_notes(
            std::slice::from_ref(&remote_splunk),
            std::slice::from_ref(&local_closeout),
        );
        assert_eq!(merged.len(), 1, "closeout_note and Splunk _key must dedupe");
        assert_eq!(merged[0].id, "6763f1a2b3c4d5e6f7a8b9c0");
        assert_eq!(merged[0].source, "splunk_mc");
        assert_eq!(merged[0].title, "Closeout");
        assert_eq!(merged[0].author, "Alice Analyst (alice)");

        // Direction 2: closeout_note_* arrives as incoming while remote Splunk _key is existing.
        let merged_rev = merge_and_dedupe_notes(&[local_closeout], &[remote_splunk]);
        assert_eq!(
            merged_rev.len(),
            1,
            "reverse order closeout_note and Splunk _key must dedupe"
        );
        assert_eq!(merged_rev[0].id, "6763f1a2b3c4d5e6f7a8b9c0");
        assert_eq!(merged_rev[0].source, "splunk_mc");
        assert_eq!(merged_rev[0].title, "Closeout");
        assert_eq!(merged_rev[0].author, "Alice Analyst (alice)");
    }

    #[test]
    fn dedupes_local_note_and_es_inline_note_against_synced_splunk_key() {
        let local_note = note(
            "local_note_aaaa1111bbbb2222",
            "",
            "  Escalated   to tier-2 SOC  ",
            "alice",
            "2026-12-19T11:15:02+00:00",
            "splunk_es",
            "note",
        );
        let remote_sparse = note(
            "mc_key_9901",
            "",
            "escalated to tier-2 soc",
            "",
            "2026-12-19T06:15:40-05:00",
            "splunk_mc",
            "note",
        );
        let merged = merge_and_dedupe_notes(&[remote_sparse], &[local_note]);
        assert_eq!(merged.len(), 1, "local_note and Splunk _key must dedupe");
        assert_eq!(merged[0].id, "mc_key_9901");
        assert_eq!(
            merged[0].author, "alice",
            "empty remote author should backfill from local duplicate"
        );
        assert_eq!(merged[0].source, "splunk_mc");

        // es_inline_<ext_id> carries notable _time while synced Splunk comment carries review time.
        let inline_note = note(
            "es_inline_evt-123@@notable@@time1797643932",
            "",
            "Closed after validating authorized change window.",
            "analyst",
            "2026-12-19T01:32:12Z",
            "splunk_es",
            "comment",
        );
        let remote_comment = note(
            "ir_key_4402",
            "",
            "Closed after validating authorized change window.",
            "Bob Reviewer (bob)",
            "2026-12-19T02:05:19Z",
            "splunk_es",
            "comment",
        );
        let merged_inline = merge_and_dedupe_notes(
            std::slice::from_ref(&inline_note),
            std::slice::from_ref(&remote_comment),
        );
        assert_eq!(
            merged_inline.len(),
            1,
            "es_inline note and authoritative Splunk comment must dedupe"
        );
        assert_eq!(merged_inline[0].id, "ir_key_4402");
        assert_eq!(merged_inline[0].author, "Bob Reviewer (bob)");
        assert_eq!(merged_inline[0].created_at, "2026-12-19T02:05:19Z");

        let merged_inline_rev = merge_and_dedupe_notes(&[remote_comment], &[inline_note]);
        assert_eq!(merged_inline_rev.len(), 1);
        assert_eq!(merged_inline_rev[0].id, "ir_key_4402");
    }

    #[test]
    fn preserves_distinct_notes_redacts_secrets_and_sorts_newest_first() {
        let secret = synthetic_secret();
        let older = note(
            "mc_1",
            &format!("Title {secret}"),
            &format!("Title {secret}\nInvestigating host alpha.example with {secret}"),
            &format!("analyst-{secret}"),
            "2026-12-19T09:00:00Z",
            "splunk_mc",
            "note",
        );
        let newer_tz = note(
            "mc_2",
            "",
            "Follow-up verification complete",
            "lead",
            "2026-12-19T05:30:00-05:00", // 10:30:00Z (newer than 09:00:00Z)
            "splunk_mc",
            "note",
        );
        let later_same_text = note(
            "mc_3",
            "",
            "Follow-up verification complete",
            "lead",
            "2026-12-19T12:00:00Z",
            "splunk_mc",
            "note",
        );

        let merged = merge_and_dedupe_notes(&[older, newer_tz], &[later_same_text]);
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].id, "mc_3");
        assert_eq!(merged[1].id, "mc_2");
        assert_eq!(merged[2].id, "mc_1");
        assert!(!merged[2].title.contains(&secret));
        assert!(!merged[2].text.contains(&secret));
        assert!(!merged[2].author.contains(&secret));
        assert!(merged[2].text.contains("[REDACTED_API_KEY]"));
        assert!(!merged[2]
            .text
            .starts_with(&format!("{}\n", merged[2].title)));
    }

    #[test]
    fn preserves_distinct_remote_note_ids_with_identical_text_in_same_minute() {
        let first = note(
            "note-1",
            "",
            "Investigating host",
            "alice",
            "2026-12-19T12:00:10Z",
            "elastic",
            "comment",
        );
        let second = note(
            "note-2",
            "",
            "Investigating host",
            "bob",
            "2026-12-19T12:00:45Z",
            "elastic",
            "comment",
        );
        let synthetic_dup = note(
            "local_note_7788",
            "",
            "Investigating host",
            "alice",
            "2026-12-19T12:00:20Z",
            "elastic",
            "comment",
        );

        let merged = merge_and_dedupe_notes(&[first, second], &[synthetic_dup]);
        assert_eq!(
            merged.len(),
            2,
            "two distinct non-synthetic remote IDs must both be preserved while synthetic duplicate merges"
        );
        assert_eq!(merged[0].id, "note-2");
        assert_eq!(merged[1].id, "note-1");
    }

    #[test]
    fn pg_note_merge_select_acquires_for_update_row_lock() {
        let sql: String = PG_SELECT_NOTES_SQL
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            sql,
            "SELECT notes_json FROM queue_items WHERE id = $1 FOR UPDATE"
        );
    }
}
