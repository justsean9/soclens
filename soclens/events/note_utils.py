"""Unified platform note normalization, extraction, and summary helpers."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from soclens.platform.timezone import parse_iso_datetime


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


def _extract_author_candidates(raw: Any) -> list[str]:
    """Return ordered unique candidate strings representing an author object or scalar."""
    if raw is None or isinstance(raw, bool):
        return []
    out: list[str] = []
    if isinstance(raw, Mapping):
        for k in (
            "username",
            "user",
            "email",
            "id",
            "uid",
            "creatorId",
            "display_name",
            "displayName",
            "realname",
            "name",
            "full_name",
        ):
            val = _clean_text(raw.get(k))
            if val and val not in out:
                out.append(val)
        return out
    scalar = _clean_text(raw)
    if scalar:
        out.append(scalar)
    return out


def _resolve_author_value(
    resolver: Callable[..., str] | None,
    label: str,
    *,
    raw_author: Any = None,
    aliases: list[str] | None = None,
) -> str:
    """Resolve raw platform author or alias list through an optional SOCLens resolver."""
    if resolver is None:
        return label
    cand_aliases = list(aliases or [])
    if label and label not in cand_aliases:
        cand_aliases.insert(0, label)
    try:
        resolved = resolver(label, raw_author=raw_author, aliases=cand_aliases)
    except TypeError:
        resolved = resolver(label)
    clean_resolved = _clean_text(resolved)
    return clean_resolved or label


def _canonical_note_bodies(title: str, text: str) -> set[str]:
    """Build normalized body variants (matching Splunk title+content concatenation)."""
    t_norm = " ".join((title or "").split()).casefold()
    b_norm = " ".join((text or "").split()).casefold()
    out: set[str] = set()
    if b_norm:
        out.add(b_norm)
    if t_norm and b_norm:
        out.add(f"{t_norm} {b_norm}")
        out.add(f"{t_norm}: {b_norm}")
        out.add(f"{t_norm} - {b_norm}")
    return out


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
    author_resolver: Callable[..., str] | None = None,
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

    note_id = _clean_text(
        raw.get("id") or raw.get("note_id") or raw.get("comment_id") or raw.get("uid") or raw.get("_key")
    )
    title = _clean_text(raw.get("title") or raw.get("subject"))
    author = ""
    raw_author_val: Any = None
    author_aliases: list[str] = []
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
        cand_raw = raw.get(key)
        cand_label = _extract_author_label(cand_raw)
        if cand_label:
            if not author:
                author = cand_label
                raw_author_val = cand_raw
            for alias in _extract_author_candidates(cand_raw):
                if alias not in author_aliases:
                    author_aliases.append(alias)
    for extra_k in ("creatorId", "author_id", "user_id", "username", "author_email", "reviewer"):
        for alias in _extract_author_candidates(raw.get(extra_k)):
            if alias not in author_aliases:
                author_aliases.append(alias)
    if author or author_aliases:
        author = _resolve_author_value(
            author_resolver,
            author,
            raw_author=raw_author_val,
            aliases=author_aliases,
        )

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
    author_resolver: Callable[..., str] | None = None,
) -> list[dict[str, Any]]:
    """Flatten, deduplicate, and sort normalized notes newest-first."""
    dedup: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    bodies_by_slot: dict[str, set[str]] = {}
    ep_by_slot: dict[str, float | None] = {}

    def _compatible_ts(ep_a: float | None, ep_b: float | None) -> bool:
        if ep_a is None or ep_b is None:
            return True
        return abs(ep_a - ep_b) <= 120.0

    def _find_matching_slot(norm: dict[str, Any], norm_bodies: set[str], norm_ep: float | None) -> str | None:
        if norm["id"]:
            id_key = f"id:{norm['id']}"
            if id_key in dedup:
                return id_key
        # Match existing slot by canonical text / Splunk title+content flattening + compatible timestamps
        for existing_k in order:
            cur = dedup[existing_k]
            cur_id = str(cur.get("id") or "")
            # Never merge two distinct non-empty IDs with identical text unless within 2s duplicate window?
            # Different IDs with different times are genuinely separate notes; same ID already matched above.
            if norm["id"] and cur_id and norm["id"] != cur_id:
                continue
            cur_bodies = bodies_by_slot.get(existing_k) or set()
            if not (norm_bodies & cur_bodies):
                continue
            cur_ep = ep_by_slot.get(existing_k)
            is_scalar_mirror = (
                (norm.get("kind") in ("comment", "review_note") and not norm["id"])
                or (cur.get("kind") in ("comment", "review_note") and not cur_id)
            )
            if is_scalar_mirror or _compatible_ts(cur_ep, norm_ep):
                return existing_k
        return None

    def _add(item: Any) -> None:
        norm = normalize_note_entry(
            item,
            default_source=default_source,
            author_resolver=author_resolver,
        )
        if norm is None:
            return
        norm_bodies = _canonical_note_bodies(norm["title"], norm["text"])
        norm_ep = _ts_epoch(norm["created_at"]) if norm["created_at"] else None
        matched_slot = _find_matching_slot(norm, norm_bodies, norm_ep)

        if matched_slot is not None:
            cur = dedup[matched_slot]
            # If the existing entry had no id and the new entry brings a server id, register id alias too
            if not cur.get("id") and norm["id"]:
                cur["id"] = norm["id"]
                id_key = f"id:{norm['id']}"
                if id_key != matched_slot and id_key not in dedup:
                    dedup[id_key] = cur
            # Keep richer structured (title, text) instead of Splunk's flattened "Title\nBody"
            if norm["title"] and not cur.get("title"):
                norm_combined_len = len(norm["text"])
                cur_len = len(cur.get("text") or "")
                cur["title"] = norm["title"]
                if norm_combined_len < cur_len and norm_bodies & (bodies_by_slot.get(matched_slot) or set()):
                    cur["text"] = norm["text"]
            for fld in ("id", "author", "created_at", "title", "source"):
                if not cur.get(fld) and norm.get(fld):
                    cur[fld] = norm[fld]
            # Prefer a canonical non-raw-platform SOCLens author if resolved changed it
            if author_resolver is not None and norm.get("author"):
                cur_auth = str(cur.get("author") or "")
                res_cur = _resolve_author_value(author_resolver, cur_auth)
                if res_cur == cur_auth and norm["author"] != cur_auth:
                    pass
                elif res_cur != cur_auth:
                    cur["author"] = res_cur
            bodies_by_slot[matched_slot] = bodies_by_slot.get(matched_slot, set()) | norm_bodies
            if ep_by_slot.get(matched_slot) is None and norm_ep is not None:
                ep_by_slot[matched_slot] = norm_ep
            return

        text_key = norm["text"].casefold()
        ts_key = norm["created_at"][:19] if norm["created_at"] else ""
        slot_key = f"id:{norm['id']}" if norm["id"] else f"txt:{text_key}::{ts_key}"
        dedup[slot_key] = norm
        bodies_by_slot[slot_key] = set(norm_bodies)
        ep_by_slot[slot_key] = norm_ep
        order.append(slot_key)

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
    author_resolver: Callable[..., str] | None = None,
) -> list[dict[str, Any]]:
    """Extract unified platform notes from a normalized/raw alert and optional cached detail."""
    raw_obj = item.get("raw")
    raw: Mapping[Any, Any] = raw_obj if isinstance(raw_obj, Mapping) else {}
    det: Mapping[Any, Any] = cached_detail if isinstance(cached_detail, Mapping) else {}
    eff_src = source_kind or str(item.get("_source") or "").strip()
    buckets: list[Any] = [item.get("notes"), raw.get("notes"), det.get("notes")]

    raw_item_review = item.get("review")
    raw_review = raw.get("review")
    if eff_src in ("rf_alert", "classic") or isinstance(raw_item_review, Mapping) or isinstance(raw_review, Mapping):
        review: Mapping[Any, Any] = (
            raw_review
            if isinstance(raw_review, Mapping)
            else (raw_item_review if isinstance(raw_item_review, Mapping) else {})
        )
        raw_log = raw.get("log")
        log_obj: Mapping[Any, Any] = raw_log if isinstance(raw_log, Mapping) else {}
        raw_det_review = det.get("review")
        det_review: Mapping[Any, Any] = raw_det_review if isinstance(raw_det_review, Mapping) else {}
        for rev in (review, det_review):
            note_txt = _clean_text(rev.get("note"))
            if note_txt:
                buckets.append(
                    {
                        "text": note_txt,
                        "author": log_obj.get("status_change_by") or rev.get("assignee"),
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
                            "author": lg.get("author_name") or lg.get("actor_name") or lg.get("author"),
                            "created_at": _format_ts(lg.get("created") or lg.get("modified")),
                            "kind": "log_entry",
                            "source": "rf_playbook",
                        }
                    )

    raw_item_ti = item.get("threatInfo")
    if eff_src in ("s1_threat", "s1_cloud_alert", "sentinelone") or isinstance(raw_item_ti, Mapping):
        tinfo: Mapping[Any, Any] = raw_item_ti if isinstance(raw_item_ti, Mapping) else {}
        raw_raw_ti = raw.get("threatInfo")
        rtinfo: Mapping[Any, Any] = raw_raw_ti if isinstance(raw_raw_ti, Mapping) else {}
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
                            "author": container.get("reviewer") or container.get("owner"),
                            "created_at": _format_ts(container.get("update_time") or container.get("_time")),
                            "kind": "comment",
                            "source": "splunk_es",
                        }
                    )

    return merge_normalized_notes(*buckets, default_source=eff_src, author_resolver=author_resolver)
