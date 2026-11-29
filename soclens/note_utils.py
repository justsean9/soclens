"""Unified platform note normalization, extraction, and summary helpers."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from soclens.timezone import parse_iso_datetime


def _clean_text(value: Any) -> str:
    if value is None or isinstance(value, (bool, dict, list, tuple, set, bytes, bytearray)):
        return ""
    text = str(value).strip()
    if text in {"", "-", "—"}:
        return ""
    return text


def _extract_author_label(raw: Any) -> str:
    if raw is None or isinstance(raw, bool):
        return ""
    if isinstance(raw, Mapping):
        for k in ("display_name", "displayName", "realname", "name", "full_name", "username", "email", "id"):
            val = _clean_text(raw.get(k))
            if val:
                return val
        return ""
    return _clean_text(raw)


def _format_ts(raw: Any) -> str:
    if raw is None or isinstance(raw, bool):
        return ""
    if isinstance(raw, (int, float)):
        try:
            return datetime.fromtimestamp(float(raw), tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OverflowError, OSError, ValueError):
            return ""
    txt = str(raw).strip()
    if not txt:
        return ""
    try:
        epoch = float(txt)
        if epoch > 1_000_000_000:
            return datetime.fromtimestamp(epoch, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        pass
    parsed = parse_iso_datetime(txt)
    if parsed is not None:
        dt, _ = parsed
        return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return txt


def _ts_epoch(ts_str: str) -> float | None:
    if not ts_str:
        return None
    parsed = parse_iso_datetime(ts_str)
    if parsed is not None:
        return parsed[0].astimezone(UTC).timestamp()
    return None


def _extract_playbook_log_note_text(entry: Mapping[str, Any]) -> str:
    for key in ("log_entry", "note", "comment", "message", "text"):
        val = _clean_text(entry.get(key))
        if val:
            return val
    ctx = entry.get("context")
    if isinstance(ctx, Mapping):
        for key in ("log_entry", "note", "comment", "message", "text"):
            val = _clean_text(ctx.get(key))
            if val:
                return val
    changes = entry.get("changes")
    if isinstance(changes, Sequence) and not isinstance(changes, (str, bytes, bytearray)):
        parts: list[str] = []
        for ch in changes:
            if not isinstance(ch, Mapping):
                continue
            for key in ("log_entry", "note", "comment", "message", "text"):
                val = _clean_text(ch.get(key))
                if val:
                    parts.append(val)
        if parts:
            return "; ".join(parts)
    return ""


def normalize_note_entry(
    raw: Any,
    *,
    default_source: str = "",
    default_kind: str = "note",
) -> dict[str, Any] | None:
    """Normalize a string or platform note/comment/log dict into canonical shape."""
    if raw is None:
        return None
    if isinstance(raw, str):
        text = _clean_text(raw)
        if not text:
            return None
        return {
            "id": "",
            "text": text,
            "author": "",
            "created_at": "",
            "title": "",
            "source": default_source,
            "kind": default_kind,
        }
    if not isinstance(raw, Mapping):
        return None

    text = ""
    for key in ("text", "content", "log_entry", "note", "comment", "message", "body"):
        candidate = _clean_text(raw.get(key))
        if candidate:
            text = candidate
            break
    if not text:
        text = _extract_playbook_log_note_text(raw)
    if not text:
        return None

    note_id = _clean_text(raw.get("id") or raw.get("note_id") or raw.get("comment_id") or raw.get("uid"))
    title = _clean_text(raw.get("title") or raw.get("subject"))
    author = ""
    for key in (
        "author",
        "author_name",
        "creatorName",
        "creator_name",
        "creator",
        "user",
        "username",
        "actor_name",
        "owner",
        "created_by",
    ):
        author = _extract_author_label(raw.get(key))
        if author:
            break
    created_at = ""
    for key in (
        "created_at",
        "createdAt",
        "create_time",
        "created",
        "updated_at",
        "updatedAt",
        "update_time",
        "modified",
        "timestamp",
        "time",
        "date",
    ):
        created_at = _format_ts(raw.get(key))
        if created_at:
            break

    src = _clean_text(raw.get("source")) or default_source
    kind = _clean_text(raw.get("kind") or raw.get("type")) or default_kind
    return {
        "id": note_id,
        "text": text,
        "author": author,
        "created_at": created_at,
        "title": title,
        "source": src,
        "kind": kind,
    }


def merge_normalized_notes(
    *collections: Sequence[Any] | Any,
    default_source: str = "",
) -> list[dict[str, Any]]:
    """Flatten, deduplicate, and sort normalized notes newest-first."""
    dedup: dict[str, dict[str, Any]] = {}
    order: list[str] = []

    def _add(item: Any) -> None:
        norm = normalize_note_entry(item, default_source=default_source)
        if norm is None:
            return
        text_key = norm["text"].casefold()
        ts_key = norm["created_at"][:19] if norm["created_at"] else ""
        # Match existing identical text when timestamp or id matches (or one lacks metadata)
        matched_key: str | None = None
        if norm["id"]:
            id_key = f"id:{norm['id']}"
            if id_key in dedup:
                matched_key = id_key
        if matched_key is None:
            sig = f"txt:{text_key}::{ts_key}"
            if sig in dedup:
                matched_key = sig
            elif not ts_key:
                # Merge bare-text duplicates with an existing richer timestamped note of identical text
                for existing_k in order:
                    if dedup[existing_k]["text"].casefold() == text_key:
                        matched_key = existing_k
                        break
            else:
                bare_sig = f"txt:{text_key}::"
                if bare_sig in dedup:
                    matched_key = bare_sig
            key_to_use = matched_key or sig
        else:
            key_to_use = matched_key

        if key_to_use in dedup:
            cur = dedup[key_to_use]
            for fld in ("id", "author", "created_at", "title", "source"):
                if not cur.get(fld) and norm.get(fld):
                    cur[fld] = norm[fld]
            return
        dedup[key_to_use] = norm
        order.append(key_to_use)

    for col in collections:
        if col is None:
            continue
        if isinstance(col, (str, Mapping)):
            _add(col)
        elif isinstance(col, Sequence):
            for entry in col:
                _add(entry)

    items = [dedup[k] for k in order]
    IndexedNote = tuple[int, dict[str, Any]]
    indexed: list[IndexedNote] = list(enumerate(items))

    def _sort_key(pair: IndexedNote) -> tuple[int, float, int]:
        idx, n = pair
        ep = _ts_epoch(str(n.get("created_at") or ""))
        if ep is not None:
            return (0, -ep, idx)
        return (1, 0.0, idx)

    indexed.sort(key=_sort_key)
    return [n for _, n in indexed]


def summarize_notes(
    notes: Sequence[Mapping[str, Any]] | None,
    *,
    max_len: int = 240,
) -> tuple[int, str]:
    """Return ``(count, latest_note_preview)`` for normalized notes."""
    if not notes:
        return 0, ""
    valid = [n for n in notes if isinstance(n, Mapping) and str(n.get("text") or "").strip()]
    if not valid:
        return 0, ""
    first = valid[0]
    text = str(first.get("text") or "").strip()
    author = str(first.get("author") or "").strip()
    preview = f"{author}: {text}" if author else text
    if len(preview) > max_len:
        preview = preview[: max(0, max_len - 3)].rstrip() + "..."
    return len(valid), preview


def extract_item_notes(
    item: Mapping[str, Any],
    *,
    source_kind: str = "",
    cached_detail: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Extract unified platform notes from a normalized/raw alert and optional cached detail."""
    raw = item.get("raw") if isinstance(item.get("raw"), Mapping) else {}
    det = cached_detail if isinstance(cached_detail, Mapping) else {}
    eff_src = source_kind or str(item.get("_source") or "").strip()
    buckets: list[Any] = [item.get("notes"), raw.get("notes"), det.get("notes")]

    if eff_src in ("rf_alert", "classic") or isinstance(item.get("review"), Mapping) or isinstance(raw.get("review"), Mapping):
        review = raw.get("review") if isinstance(raw.get("review"), Mapping) else (item.get("review") if isinstance(item.get("review"), Mapping) else {})
        log_obj = raw.get("log") if isinstance(raw.get("log"), Mapping) else {}
        det_review = det.get("review") if isinstance(det.get("review"), Mapping) else {}
        for rev in (review, det_review):
            note_txt = _clean_text(rev.get("note"))
            if note_txt:
                buckets.append(
                    {
                        "text": note_txt,
                        "author": _extract_author_label(log_obj.get("status_change_by") or rev.get("assignee")),
                        "created_at": _format_ts(log_obj.get("status_date") or item.get("status_date")),
                        "kind": "review_note",
                        "source": "rf_alert",
                    }
                )
        for direct_note in (item.get("note"), det.get("note")):
            txt = _clean_text(direct_note)
            if txt:
                buckets.append({"text": txt, "kind": "review_note", "source": "rf_alert"})
        buckets.append(log_obj.get("notes"))

    if eff_src in ("rf_playbook", "playbook") or "panel_log_v2" in raw or "panel_log_v2" in det or "panel_log" in raw:
        for container in (det, raw, item):
            if not isinstance(container, Mapping):
                continue
            for log_key in ("panel_log_v2", "panel_log"):
                logs = container.get(log_key)
                if not isinstance(logs, Sequence) or isinstance(logs, (str, bytes, bytearray)):
                    continue
                for lg in logs:
                    if not isinstance(lg, Mapping):
                        continue
                    note_txt = _extract_playbook_log_note_text(lg)
                    if not note_txt:
                        continue
                    buckets.append(
                        {
                            "id": _clean_text(lg.get("id")),
                            "text": note_txt,
                            "author": _extract_author_label(lg.get("author_name") or lg.get("actor_name") or lg.get("author")),
                            "created_at": _format_ts(lg.get("created") or lg.get("modified")),
                            "kind": "log_entry",
                            "source": "rf_playbook",
                        }
                    )

    if eff_src in ("s1_threat", "s1_cloud_alert", "sentinelone") or isinstance(item.get("threatInfo"), Mapping):
        tinfo = item.get("threatInfo") if isinstance(item.get("threatInfo"), Mapping) else {}
        rtinfo = raw.get("threatInfo") if isinstance(raw.get("threatInfo"), Mapping) else {}
        buckets.extend([tinfo.get("notes"), rtinfo.get("notes"), det.get("data")])

    if eff_src in ("splunk_es", "") or "finding_id" in item or "event_id" in item or "investigation_guid" in item:
        for container in (item, raw, det):
            if not isinstance(container, Mapping):
                continue
            buckets.append(container.get("items"))
            for ckey in ("comment", "comments", "note"):
                val = container.get(ckey)
                if isinstance(val, Sequence) and not isinstance(val, (str, bytes, bytearray)):
                    buckets.append(val)
                elif isinstance(val, str) and _clean_text(val):
                    buckets.append(
                        {
                            "text": _clean_text(val),
                            "author": _extract_author_label(container.get("reviewer") or container.get("owner")),
                            "created_at": _format_ts(container.get("update_time") or container.get("_time")),
                            "kind": "comment",
                            "source": "splunk_es",
                        }
                    )

    return merge_normalized_notes(*buckets, default_source=eff_src)
