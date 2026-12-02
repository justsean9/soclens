"""Pure, unit-testable hydration, watermark, and reconciliation helpers."""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from typing import Any

from soclens.events.cache_item_state import (
    build_cached_item_current_state,
    cached_item_id,
    item_state_key,
)
from soclens.events.cache_timeframes import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_S1,
    FAST_POLL_WINDOW_SECONDS,
    entry_covered_seconds,
)
from soclens.events.note_utils import summarize_notes


def compute_incremental_poll_window(
    now: float,
    prev_poll_ts: float,
    *,
    has_warm_cache: bool,
    default_window_seconds: float = FAST_POLL_WINDOW_SECONDS,
    overlap_seconds: float = 90.0,
    max_window_seconds: float = 86400.0,
) -> float:
    """Compute incremental lookback seconds since ``prev_poll_ts`` with overlap & outage recovery."""
    if not has_warm_cache or prev_poll_ts <= 0.0:
        return float(default_window_seconds)
    eff_overlap = float(overlap_seconds)
    raw_env = os.environ.get("SOCLENS_POLL_OVERLAP_SECONDS")
    if raw_env is not None and raw_env.strip():
        try:
            eff_overlap = max(0.0, min(900.0, float(raw_env.strip())))
        except (TypeError, ValueError):
            pass
    elapsed = max(0.0, float(now) - float(prev_poll_ts))
    return min(float(max_window_seconds), max(120.0, elapsed + eff_overlap))


def should_run_full_24h_sweep(
    entry: Any,
    *,
    now: float,
    sweep_interval_seconds: float = 21600.0,
) -> bool:
    """Return True when a full 24h reconciliation sweep is due (cold cache or >= 6h since last sweep)."""
    if entry is None or entry_covered_seconds(entry) < 86400.0:
        return True
    meta = entry.meta if isinstance(getattr(entry, "meta", None), Mapping) else {}
    last_sweep = float(
        meta.get("last_full_24h_sweep_at")
        or meta.get("last_24h_refreshed_at")
        or 0.0
    )
    if last_sweep <= 0.0:
        return True
    return (float(now) - last_sweep) >= float(sweep_interval_seconds)


def select_poll_reconcile_keys(
    entry: Any,
    *,
    fetched_keys: set[str],
    now: float,
    max_open_per_poll: int = 150,
    closed_recheck_ttl_seconds: float = 3600.0,
) -> set[str]:
    """Select cached item keys outside the poll window that actually need state/note reconciliation."""
    if entry is None or not getattr(entry, "items", None):
        return set()
    meta = entry.meta if isinstance(getattr(entry, "meta", None), Mapping) else {}
    raw_states = meta.get("item_states")
    item_states: Mapping[str, Any] = raw_states if isinstance(raw_states, Mapping) else {}

    open_candidates: list[tuple[float, str, str]] = []
    closed_candidates: list[tuple[float, str, str]] = []

    for it in entry.items:
        if not isinstance(it, Mapping):
            continue
        iid = cached_item_id(it)
        if not iid:
            continue
        inst = str(it.get("_instance_id") or "").strip()
        skey = item_state_key(iid, inst)
        if iid in fetched_keys or skey in fetched_keys:
            continue

        st_raw = item_states.get(skey) or item_states.get(iid)
        st: Mapping[str, Any] = (
            st_raw
            if isinstance(st_raw, Mapping)
            else build_cached_item_current_state(it, source=str(getattr(entry, "source", "") or ""))
        )
        is_closed = bool(st.get("is_closed"))
        notes_hydrated = bool(st.get("notes_hydrated"))
        try:
            synced_at = float(st.get("state_synced_at") or 0.0)
        except (TypeError, ValueError):
            synced_at = 0.0

        if not is_closed or not notes_hydrated:
            open_candidates.append((synced_at, skey, iid))
        elif synced_at <= 0.0 or (float(now) - synced_at) >= float(closed_recheck_ttl_seconds):
            closed_candidates.append((synced_at, skey, iid))

    open_candidates.sort(key=lambda row: row[0])
    closed_candidates.sort(key=lambda row: row[0])

    cap = max(1, int(max_open_per_poll))
    selected = open_candidates[:cap]
    remaining = cap - len(selected)
    if remaining > 0 and closed_candidates:
        selected.extend(closed_candidates[: min(remaining, 25)])

    out: set[str] = set()
    for _ts, skey, iid in selected:
        out.add(skey)
        out.add(iid)
    return out


def _es_change_markers(item: Mapping[str, Any]) -> tuple[Any, ...]:
    raw_val = item.get("raw")
    raw_sub: Mapping[str, Any] = raw_val if isinstance(raw_val, Mapping) else {}
    return (
        str(item.get("status") or raw_sub.get("status") or "").strip(),
        str(item.get("owner") or raw_sub.get("owner") or "").strip(),
        str(item.get("disposition") or raw_sub.get("disposition") or "").strip(),
        str(item.get("update_time") or item.get("updated_at") or raw_sub.get("update_time") or "").strip(),
        bool(item.get("has_notes") or raw_sub.get("has_notes")),
        int(item.get("note_count") or raw_sub.get("note_count") or raw_sub.get("count_notes") or 0),
    )


def _s1_change_markers(item: Mapping[str, Any]) -> tuple[Any, ...]:
    ti_val = item.get("threatInfo")
    tinfo: Mapping[str, Any] = ti_val if isinstance(ti_val, Mapping) else {}
    return (
        str(tinfo.get("incidentStatus") or item.get("incidentStatus") or "").strip(),
        str(tinfo.get("analystVerdict") or item.get("analystVerdict") or "").strip(),
        str(tinfo.get("updatedAt") or item.get("updatedAt") or "").strip(),
        bool(item.get("noteExists") or tinfo.get("noteExists")),
    )


def carry_forward_unchanged_item_notes(
    fresh_item: dict[str, Any],
    prev_by_key: Mapping[str, Mapping[str, Any]],
    *,
    source: str,
) -> bool:
    """Copy previously hydrated notes onto ``fresh_item`` if upstream markers are unchanged."""
    if not prev_by_key:
        return False
    iid = cached_item_id(fresh_item)
    if not iid:
        return False
    skey = item_state_key(iid, str(fresh_item.get("_instance_id") or "").strip())
    prev = prev_by_key.get(skey) or prev_by_key.get(iid)
    if prev is None:
        return False
    prev_notes = prev.get("notes")
    if not isinstance(prev_notes, Sequence) or isinstance(prev_notes, (str, bytes, bytearray)):
        return False

    if source == CACHE_SOURCE_ES:
        if _es_change_markers(fresh_item) != _es_change_markers(prev):
            return False
    elif source == CACHE_SOURCE_S1:
        if _s1_change_markers(fresh_item) != _s1_change_markers(prev):
            return False
    else:
        return False

    notes_copy = [dict(n) if isinstance(n, Mapping) else n for n in prev_notes]
    cnt, latest = summarize_notes(notes_copy)
    fresh_item["notes"] = notes_copy
    fresh_item["notes_count"] = cnt
    fresh_item["latest_note"] = latest
    return True
