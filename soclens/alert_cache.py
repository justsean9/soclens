"""Thread-safe local disk & memory cache for preloaded 24-hour SOC alerts."""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from soclens.agent_audit import redact_sensitive_data
from soclens.settings import get_setting_with_source

if TYPE_CHECKING:
    from soclens.storage import StorageManager

logger = logging.getLogger("soclens.alert_cache")

CACHE_SOURCE_RF = "rf_alerts_24h"
CACHE_SOURCE_RF_PLAYBOOK = "rf_playbook_24h"
CACHE_SOURCE_ES = "es_notables_24h"
CACHE_SOURCE_S1 = "s1_threats_24h"

ALL_CACHE_SOURCES: tuple[str, ...] = (
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_ES,
    CACHE_SOURCE_S1,
)

DEFAULT_ALERT_CACHE_REFRESH_SECONDS: int = 300
MIN_ALERT_CACHE_REFRESH_SECONDS: int = 30

MAX_ALERT_CACHE_DAYS: int = 30
MAX_ALERT_CACHE_SECONDS: float = float(MAX_ALERT_CACHE_DAYS * 86400)
FAST_POLL_WINDOW_SECONDS: float = 900.0
MIN_FAST_POLL_SECONDS: int = 15
DEFAULT_FAST_POLL_FALLBACK_SECONDS: int = 60

DEFAULT_SOURCE_REFRESH_SECONDS: dict[str, int] = {
    CACHE_SOURCE_ES: 300,
    CACHE_SOURCE_S1: 300,
    CACHE_SOURCE_RF: 3600,
    CACHE_SOURCE_RF_PLAYBOOK: 3600,
}

DEFAULT_SOURCE_FAST_POLL_SECONDS: dict[str, int] = {
    CACHE_SOURCE_ES: 60,
    CACHE_SOURCE_S1: 60,
    CACHE_SOURCE_RF: 180,
    CACHE_SOURCE_RF_PLAYBOOK: 180,
}

_SOURCE_REFRESH_ALIASES: dict[str, tuple[str, ...]] = {
    CACHE_SOURCE_ES: (CACHE_SOURCE_ES, "splunk_es", "es"),
    CACHE_SOURCE_S1: (CACHE_SOURCE_S1, "sentinelone", "s1"),
    CACHE_SOURCE_RF: (CACHE_SOURCE_RF, "recorded_future", "rf_alerts", "rf"),
    CACHE_SOURCE_RF_PLAYBOOK: (CACHE_SOURCE_RF_PLAYBOOK, "recorded_future", "rf_playbook", "rf"),
}

_RELATIVE_SECONDS_BY_TF: dict[str, float] = {
    "last_5m": 300.0,
    "5m": 300.0,
    "-5m": 300.0,
    "last_15m": 900.0,
    "15m": 900.0,
    "-15m": 900.0,
    "last_1h": 3600.0,
    "1h": 3600.0,
    "-1h": 3600.0,
    "last_4h": 14400.0,
    "4h": 14400.0,
    "-4h": 14400.0,
    "last_24h": 86400.0,
    "24h": 86400.0,
    "-24h": 86400.0,
    "last_48h": 172800.0,
    "48h": 172800.0,
    "-48h": 172800.0,
    "last_7d": 604800.0,
    "7d": 604800.0,
    "-7d": 604800.0,
    "last_14d": 1209600.0,
    "14d": 1209600.0,
    "-14d": 1209600.0,
    "last_30d": 2592000.0,
    "30d": 2592000.0,
    "-30d": 2592000.0,
    "last_60d": 5184000.0,
    "60d": 5184000.0,
    "-60d": 5184000.0,
    "last_90d": 7776000.0,
    "90d": 7776000.0,
    "-90d": 7776000.0,
}

_CANONICAL_TF_THRESHOLDS: tuple[tuple[float, str], ...] = (
    (300.0, "last_5m"),
    (900.0, "last_15m"),
    (3600.0, "last_1h"),
    (14400.0, "last_4h"),
    (86400.0, "last_24h"),
    (172800.0, "last_48h"),
    (604800.0, "last_7d"),
    (1209600.0, "last_14d"),
    (2592000.0, "last_30d"),
)


def _coerce_interval_map(raw_val: Any) -> Mapping[str, Any] | None:
    if isinstance(raw_val, Mapping):
        return raw_val
    if isinstance(raw_val, str) and raw_val.strip():
        try:
            loaded = json.loads(raw_val.strip())
            if isinstance(loaded, Mapping):
                return loaded
        except ValueError:
            return None
    return None


def get_alert_cache_refresh_seconds(default: int = DEFAULT_ALERT_CACHE_REFRESH_SECONDS) -> int:
    """Resolve background alert-cache refresh interval in seconds (0 disables)."""
    raw: Any = os.environ.get("SOCLENS_ALERT_CACHE_REFRESH_SECONDS")
    if raw is None or not str(raw).strip():
        raw, _src = get_setting_with_source("alert_cache_refresh_seconds")
    if raw is None or not str(raw).strip():
        return default
    try:
        val = int(str(raw).strip())
    except (TypeError, ValueError):
        return default
    if val <= 0:
        return 0
    return max(MIN_ALERT_CACHE_REFRESH_SECONDS, val)


def get_source_refresh_seconds(source: str) -> int:
    """Resolve per-source 24h auto-refresh interval in seconds (0 disables)."""
    clean_src = str(source or "").strip()
    aliases = _SOURCE_REFRESH_ALIASES.get(clean_src, (clean_src,))
    for alias in aliases:
        env_key = f"SOCLENS_REFRESH_SECONDS_{alias.upper()}"
        raw: Any = os.environ.get(env_key)
        if raw is not None and str(raw).strip():
            try:
                val = int(str(raw).strip())
                return 0 if val <= 0 else max(MIN_ALERT_CACHE_REFRESH_SECONDS, val)
            except (TypeError, ValueError):
                pass

    raw_cfg, _src = get_setting_with_source("alert_refresh_intervals")
    cfg_map = _coerce_interval_map(raw_cfg)
    if cfg_map is not None:
        for alias in aliases:
            if alias in cfg_map and cfg_map[alias] is not None:
                try:
                    val = int(str(cfg_map[alias]).strip())
                    return 0 if val <= 0 else max(MIN_ALERT_CACHE_REFRESH_SECONDS, val)
                except (TypeError, ValueError):
                    pass

    default_val = DEFAULT_SOURCE_REFRESH_SECONDS.get(clean_src, DEFAULT_ALERT_CACHE_REFRESH_SECONDS)
    # Respect global alert_cache_refresh_seconds if explicitly configured
    global_raw: Any = os.environ.get("SOCLENS_ALERT_CACHE_REFRESH_SECONDS")
    if global_raw is None or not str(global_raw).strip():
        global_raw, _gsrc = get_setting_with_source("alert_cache_refresh_seconds")
    if global_raw is not None and str(global_raw).strip():
        return get_alert_cache_refresh_seconds(default=default_val)
    return default_val


def get_source_fast_poll_seconds(source: str) -> int:
    """Resolve per-source 15-minute new-events fast-poll interval in seconds (0 disables)."""
    clean_src = str(source or "").strip()
    aliases = _SOURCE_REFRESH_ALIASES.get(clean_src, (clean_src,))
    for alias in aliases:
        env_key = f"SOCLENS_FAST_POLL_SECONDS_{alias.upper()}"
        raw: Any = os.environ.get(env_key)
        if raw is not None and str(raw).strip():
            try:
                val = int(str(raw).strip())
                return 0 if val <= 0 else max(MIN_FAST_POLL_SECONDS, val)
            except (TypeError, ValueError):
                pass

    raw_cfg, _src = get_setting_with_source("alert_fast_poll_intervals")
    cfg_map = _coerce_interval_map(raw_cfg)
    if cfg_map is not None:
        for alias in aliases:
            if alias in cfg_map and cfg_map[alias] is not None:
                try:
                    val = int(str(cfg_map[alias]).strip())
                    return 0 if val <= 0 else max(MIN_FAST_POLL_SECONDS, val)
                except (TypeError, ValueError):
                    pass

    global_raw: Any = os.environ.get("SOCLENS_ALERT_FAST_POLL_SECONDS")
    if global_raw is None or not str(global_raw).strip():
        global_raw, _gsrc = get_setting_with_source("alert_fast_poll_seconds")
    if global_raw is not None and str(global_raw).strip():
        try:
            gval = int(str(global_raw).strip())
            return 0 if gval <= 0 else max(MIN_FAST_POLL_SECONDS, gval)
        except (TypeError, ValueError):
            pass

    return DEFAULT_SOURCE_FAST_POLL_SECONDS.get(clean_src, DEFAULT_FAST_POLL_FALLBACK_SECONDS)


def timeframe_window_seconds(timeframe: str | None) -> float | None:
    """Return lookback duration in seconds for relative timeframes, or None if unbounded/custom."""
    key = str(timeframe or "").strip().lower()
    return _RELATIVE_SECONDS_BY_TF.get(key)


def canonical_timeframe_for_seconds(seconds: float) -> str:
    """Map a cached lookback duration (capped at 30d) to a canonical relative timeframe key."""
    capped = max(0.0, min(float(seconds), MAX_ALERT_CACHE_SECONDS))
    for thresh, label in _CANONICAL_TF_THRESHOLDS:
        if capped <= thresh + 1e-6:
            return label
    return "last_30d"


def _alert_item_identity(item: Mapping[str, Any], fallback_idx: int) -> str:
    inst_id = str(item.get("_instance_id") or "").strip()
    prefix = f"{inst_id}::" if inst_id and inst_id != "primary" else ""
    for key in ("id", "event_id", "playbook_alert_id", "rule_id", "_key", "alert_id"):
        val = item.get(key)
        if val is not None and str(val).strip():
            return f"{prefix}{str(val).strip()}"
    return f"{prefix}__idx_{fallback_idx}"


def _parse_epoch_candidate(raw: Any) -> float | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw)
    s = str(raw).strip()
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        pass
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def _alert_item_epoch(item: Mapping[str, Any]) -> float | None:
    for key in ("updatedAt", "updated", "triggered", "createdAt", "created", "_time", "time", "timestamp"):
        ep = _parse_epoch_candidate(item.get(key))
        if ep is not None:
            return ep
    for sub_key, inner_keys in (
        ("threatInfo", ("updatedAt", "createdAt")),
        ("alertInfo", ("createdAt", "reportedAt")),
        ("log", ("triggered", "status_date")),
    ):
        sub = item.get(sub_key)
        if isinstance(sub, Mapping):
            for ik in inner_keys:
                ep = _parse_epoch_candidate(sub.get(ik))
                if ep is not None:
                    return ep
    return None


def filter_items_within_max_age(
    items: Sequence[Mapping[str, Any]],
    *,
    max_age_seconds: float = MAX_ALERT_CACHE_SECONDS,
    now: float | None = None,
) -> list[dict[str, Any]]:
    """Return copies of ``items`` whose timestamp is within ``max_age_seconds`` (or unparsed)."""
    ref_now = time.time() if now is None else float(now)
    cutoff = ref_now - float(max_age_seconds)
    out: list[dict[str, Any]] = []
    for it in items:
        if not isinstance(it, Mapping):
            continue
        ep = _alert_item_epoch(it)
        if ep is not None and ep < cutoff:
            continue
        out.append(dict(it))
    return out


def _comparable_item_signature(item: Mapping[str, Any]) -> str:
    cleaned = {
        str(k): v
        for k, v in item.items()
        if not str(k).startswith("_") or str(k) in ("_instance_id", "_time", "_key")
    }
    return json.dumps(cleaned, sort_keys=True, ensure_ascii=False, default=str)


def compute_delta_changes(
    existing_items: Sequence[Mapping[str, Any]],
    new_items: Sequence[Mapping[str, Any]],
) -> tuple[int, int]:
    """Return ``(new_count, updated_count)`` comparing ``new_items`` against ``existing_items``."""
    existing_sigs: dict[str, str] = {}
    for idx, it in enumerate(existing_items):
        if not isinstance(it, Mapping):
            continue
        ident = _alert_item_identity(it, idx)
        existing_sigs[ident] = _comparable_item_signature(it)

    seen_new: set[str] = set()
    new_count = 0
    updated_count = 0
    for idx, it in enumerate(new_items):
        if not isinstance(it, Mapping):
            continue
        ident = _alert_item_identity(it, idx)
        if ident in seen_new:
            continue
        seen_new.add(ident)
        prev_sig = existing_sigs.get(ident)
        if prev_sig is None:
            new_count += 1
        elif _comparable_item_signature(it) != prev_sig:
            updated_count += 1
    return new_count, updated_count


def merge_delta_items(
    existing_items: Sequence[Mapping[str, Any]],
    new_items: Sequence[Mapping[str, Any]],
    *,
    max_age_seconds: float | None = None,
    now: float | None = None,
) -> list[dict[str, Any]]:
    """Merge delta-fetched alert items into existing cached items without duplicates."""
    ref_now = time.time() if now is None else float(now)
    eff_max_age: float | None = max_age_seconds
    if eff_max_age is not None:
        eff_max_age = min(float(eff_max_age), MAX_ALERT_CACHE_SECONDS)
    cutoff = (ref_now - float(eff_max_age)) if eff_max_age is not None else None
    merged_by_id: dict[str, dict[str, Any]] = {}
    order: list[str] = []

    for idx, it in enumerate(new_items):
        if not isinstance(it, Mapping):
            continue
        d = dict(it)
        if cutoff is not None:
            ep = _alert_item_epoch(d)
            if ep is not None and ep < cutoff:
                continue
        ident = _alert_item_identity(d, idx)
        if ident not in merged_by_id:
            order.append(ident)
        merged_by_id[ident] = d

    for idx, it in enumerate(existing_items):
        if not isinstance(it, Mapping):
            continue
        d = dict(it)
        ident = _alert_item_identity(d, idx + len(new_items))
        if ident in merged_by_id:
            continue
        if cutoff is not None:
            ep = _alert_item_epoch(d)
            if ep is not None and ep < cutoff:
                continue
        order.append(ident)
        merged_by_id[ident] = d

    return [merged_by_id[k] for k in order]


def format_cache_age(fetched_at: float, *, now: float | None = None) -> str:
    """Format a cache entry's age as a compact human-readable label."""
    ref = time.time() if now is None else now
    delta = max(0, int(ref - fetched_at))
    if delta < 45:
        return "just now"
    if delta < 3600:
        return f"{delta // 60}m ago"
    if delta < 86400:
        hours = delta // 3600
        mins = (delta % 3600) // 60
        return f"{hours}h {mins}m ago" if mins else f"{hours}h ago"
    return f"{delta // 86400}d ago"


def _build_item_search_blob(item: Mapping[str, Any]) -> str:
    """Precompute normalized lowercase search text for fast O(N) substring scans."""
    return json.dumps(item, ensure_ascii=False, default=str).lower()


@dataclass
class AlertCacheEntry:
    """In-memory and on-disk snapshot of a preloaded alert queue."""

    source: str
    items: list[dict[str, Any]]
    fetched_at: float
    timeframe: str = "last_24h"
    meta: dict[str, Any] = field(default_factory=dict)
    _precomputed_blobs: tuple[str, ...] | None = field(
        default=None, repr=False, compare=False
    )
    search_blobs: tuple[str, ...] = field(default=(), init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._precomputed_blobs is not None and len(self._precomputed_blobs) == len(self.items):
            self.search_blobs = self._precomputed_blobs
        else:
            self.search_blobs = tuple(_build_item_search_blob(it) for it in self.items)
        self._precomputed_blobs = None

    def filter_items(self, query: str) -> list[dict[str, Any]]:
        """Filter cached items using precomputed lowercase search blobs without per-request JSON dumps."""
        q_low = str(query or "").strip().lower()
        if not q_low:
            return [dict(it) for it in self.items]
        if len(self.search_blobs) != len(self.items):
            self.search_blobs = tuple(_build_item_search_blob(it) for it in self.items)
        return [
            dict(it)
            for it, blob in zip(self.items, self.search_blobs, strict=False)
            if q_low in blob
        ]

    def age_seconds(self, *, now: float | None = None) -> float:
        ref = time.time() if now is None else now
        return max(0.0, ref - self.fetched_at)

    def age_label(self, *, now: float | None = None) -> str:
        return format_cache_age(self.fetched_at, now=now)

    def to_payload(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "timeframe": self.timeframe,
            "fetched_at": self.fetched_at,
            "fetched_at_iso": datetime.fromtimestamp(self.fetched_at, tz=UTC).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "meta": dict(self.meta),
            "items": self.items,
        }

    @classmethod
    def from_payload(cls, raw: Mapping[str, Any], *, fallback_source: str) -> AlertCacheEntry | None:
        raw_items = raw.get("items")
        if not isinstance(raw_items, list):
            return None
        items = [dict(it) for it in raw_items if isinstance(it, Mapping)]
        try:
            fetched_at = float(raw.get("fetched_at") or 0.0)
        except (TypeError, ValueError):
            fetched_at = 0.0
        source = str(raw.get("source") or fallback_source).strip() or fallback_source
        timeframe = str(raw.get("timeframe") or "last_24h").strip() or "last_24h"
        raw_meta = raw.get("meta")
        meta = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}
        return cls(
            source=source,
            items=items,
            fetched_at=fetched_at,
            timeframe=timeframe,
            meta=meta,
        )


def entry_covered_seconds(entry: AlertCacheEntry | None) -> float:
    """Return continuous lookback seconds covered by ``entry`` (capped at 30 days)."""
    if entry is None:
        return 0.0
    raw = entry.meta.get("covered_seconds") if isinstance(entry.meta, Mapping) else None
    if raw is not None and raw != "":
        try:
            val = float(raw)
            if val > 0:
                return min(val, MAX_ALERT_CACHE_SECONDS)
        except (TypeError, ValueError):
            pass
    tf_secs = timeframe_window_seconds(entry.timeframe)
    if tf_secs is not None and tf_secs > 0:
        return min(tf_secs, MAX_ALERT_CACHE_SECONDS)
    return 0.0


def entry_covered_timeframe(entry: AlertCacheEntry | None) -> str:
    """Return canonical timeframe key covered by ``entry``."""
    if entry is None:
        return "last_24h"
    if isinstance(entry.meta, Mapping):
        raw_tf = str(entry.meta.get("covered_timeframe") or "").strip()
        if raw_tf:
            return raw_tf
    secs = entry_covered_seconds(entry)
    if secs > 0:
        return canonical_timeframe_for_seconds(secs)
    return str(entry.timeframe or "last_24h")


def normalize_covered_ranges(
    raw_ranges: Any,
    *,
    min_epoch: float,
    max_epoch: float,
) -> list[list[float]]:
    """Clip, sort, and coalesce cached custom epoch intervals inside ``[min_epoch, max_epoch]``."""
    if not isinstance(raw_ranges, Sequence) or isinstance(raw_ranges, (str, bytes, bytearray)):
        return []
    clipped: list[tuple[float, float]] = []
    for pair in raw_ranges:
        if not isinstance(pair, Sequence) or isinstance(pair, (str, bytes, bytearray)) or len(pair) < 2:
            continue
        try:
            start_ep = max(float(min_epoch), float(pair[0]))
            end_ep = min(float(max_epoch), float(pair[1]))
        except (TypeError, ValueError):
            continue
        if end_ep > start_ep:
            clipped.append((start_ep, end_ep))
    if not clipped:
        return []
    clipped.sort(key=lambda p: (p[0], p[1]))
    merged: list[list[float]] = [[clipped[0][0], clipped[0][1]]]
    for s_ep, e_ep in clipped[1:]:
        if s_ep <= merged[-1][1] + 60.0:
            merged[-1][1] = max(merged[-1][1], e_ep)
        else:
            merged.append([s_ep, e_ep])
    return merged


def merge_covered_range(
    existing_ranges: Any,
    start_epoch: float,
    end_epoch: float,
    *,
    now: float | None = None,
) -> list[list[float]]:
    """Add ``[start_epoch, end_epoch]`` clipped to max 30d cache horizon and coalesce."""
    ref_now = time.time() if now is None else float(now)
    min_ep = ref_now - MAX_ALERT_CACHE_SECONDS
    candidates: list[Any] = list(existing_ranges) if isinstance(existing_ranges, Sequence) else []
    candidates.append([start_epoch, end_epoch])
    return normalize_covered_ranges(candidates, min_epoch=min_ep, max_epoch=ref_now)


CLOSED_ALERT_STATUS_TOKENS: frozenset[str] = frozenset(
    {"resolved", "closed", "dismissed", "done", "4", "5"}
)
IN_PROGRESS_ALERT_STATUS_TOKENS: frozenset[str] = frozenset(
    {"in_progress", "in progress", "pending", "assigned", "2", "3"}
)
_STATUS_LABELS_BY_TOKEN: dict[str, str] = {
    "0": "Unassigned",
    "unassigned": "Unassigned",
    "1": "New",
    "new": "New",
    "2": "In Progress",
    "in_progress": "In Progress",
    "in progress": "In Progress",
    "3": "Pending",
    "pending": "Pending",
    "4": "Resolved",
    "resolved": "Resolved",
    "5": "Closed",
    "closed": "Closed",
    "unresolved": "Unresolved",
    "dismissed": "Dismissed",
    "done": "Done",
}
_EMPTY_STATE_TOKENS: frozenset[str] = frozenset({"", "-", "—", "none", "unassigned"})


def cached_item_id(item: Mapping[str, Any]) -> str:
    """Return canonical native identifier for a cached alert/finding item."""
    for key in ("id", "event_id", "finding_id", "playbook_alert_id", "alert_id"):
        val = str(item.get(key) or "").strip()
        if val:
            return val
    for sub_key, id_key in (("threatInfo", "threatId"), ("alertInfo", "alertId")):
        sub = item.get(sub_key)
        if isinstance(sub, Mapping):
            val = str(sub.get(id_key) or "").strip()
            if val:
                return val
    return ""


def item_state_key(item_id: str, instance_id: str | None = None) -> str:
    """Build instance-aware key for ``meta['item_states']`` lookups."""
    clean_id = str(item_id or "").strip()
    if not clean_id:
        return ""
    clean_inst = str(instance_id or "").strip()
    if clean_inst and clean_inst != "primary":
        return f"{clean_inst}::{clean_id}"
    return clean_id


def classify_alert_lifecycle(
    status: Any = "",
    status_label: Any = "",
) -> tuple[str, str, bool]:
    """Normalize provider status strings into ``(status_label, lifecycle_state, is_closed)``."""
    raw_lbl = str(status_label or "").strip()
    raw_st = str(status or "").strip()
    candidate = raw_lbl or raw_st
    tok_lbl = raw_lbl.lower()
    tok_st = raw_st.lower()

    norm_label = (
        _STATUS_LABELS_BY_TOKEN.get(tok_lbl)
        or _STATUS_LABELS_BY_TOKEN.get(tok_st)
        or candidate
        or "Open"
    )
    if tok_lbl in CLOSED_ALERT_STATUS_TOKENS or tok_st in CLOSED_ALERT_STATUS_TOKENS:
        return norm_label, "closed", True
    if tok_lbl in IN_PROGRESS_ALERT_STATUS_TOKENS or tok_st in IN_PROGRESS_ALERT_STATUS_TOKENS:
        return norm_label, "in_progress", False
    return norm_label, "open", False


def _clean_assignee_token(val: Any) -> str:
    txt = str(val or "").strip()
    if txt.casefold() in _EMPTY_STATE_TOKENS:
        return ""
    return txt


def _infer_cached_source_kind(source: str, item: Mapping[str, Any]) -> str:
    if source == CACHE_SOURCE_ES:
        return "splunk_es"
    if source == CACHE_SOURCE_RF:
        return "rf_alert"
    if source == CACHE_SOURCE_RF_PLAYBOOK:
        return "rf_playbook"
    if source == CACHE_SOURCE_S1:
        if str(item.get("recordType") or "").strip().lower() == "cloud_alert":
            return "s1_cloud_alert"
        if isinstance(item.get("alertInfo"), Mapping) and not isinstance(item.get("threatInfo"), Mapping):
            return "s1_cloud_alert"
        return "s1_threat"
    return str(source or "alert")


def build_cached_item_current_state(
    item: Mapping[str, Any],
    *,
    source: str,
    detail: Mapping[str, Any] | None = None,
    state_synced_at: float | None = None,
    notes_synced_at: float | None = None,
    prev_state: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute canonical current-state snapshot for a cached alert across all platforms."""
    import hashlib

    from soclens.note_utils import extract_item_notes, summarize_notes

    iid = cached_item_id(item)
    inst_id = str(item.get("_instance_id") or "").strip() or "primary"
    source_kind = _infer_cached_source_kind(source, item)
    raw_val = item.get("raw")
    raw_sub: Mapping[str, Any] = raw_val if isinstance(raw_val, Mapping) else {}
    det_map: Mapping[str, Any] = detail if isinstance(detail, Mapping) else {}
    ti_val = item.get("threatInfo")
    r_ti_val = raw_sub.get("threatInfo")
    tinfo: Mapping[str, Any] = (
        ti_val
        if isinstance(ti_val, Mapping)
        else (r_ti_val if isinstance(r_ti_val, Mapping) else {})
    )
    ai_val = item.get("alertInfo")
    r_ai_val = raw_sub.get("alertInfo")
    ainfo: Mapping[str, Any] = (
        ai_val
        if isinstance(ai_val, Mapping)
        else (r_ai_val if isinstance(r_ai_val, Mapping) else {})
    )
    d_rev = det_map.get("review")
    i_rev = item.get("review")
    r_rev = raw_sub.get("review")
    rev: Mapping[str, Any] = (
        d_rev
        if isinstance(d_rev, Mapping)
        else (
            i_rev
            if isinstance(i_rev, Mapping)
            else (r_rev if isinstance(r_rev, Mapping) else {})
        )
    )
    d_ps = det_map.get("panel_status")
    i_ps = item.get("panel_status")
    r_ps = raw_sub.get("panel_status")
    pstat: Mapping[str, Any] = (
        d_ps
        if isinstance(d_ps, Mapping)
        else (
            i_ps
            if isinstance(i_ps, Mapping)
            else (r_ps if isinstance(r_ps, Mapping) else {})
        )
    )

    if source_kind in ("s1_threat", "s1_cloud_alert"):
        raw_status = str(
            tinfo.get("incidentStatus")
            or ainfo.get("incidentStatus")
            or item.get("incidentStatus")
            or item.get("status")
            or raw_sub.get("incidentStatus")
            or raw_sub.get("status")
            or ""
        ).strip()
        raw_status_label = str(item.get("status_label") or raw_status).strip()
        assignee = _clean_assignee_token(
            item.get("assignedTo") or item.get("assignee") or item.get("owner") or raw_sub.get("assignedTo")
        )
        verdict = str(
            tinfo.get("analystVerdict")
            or ainfo.get("analystVerdict")
            or item.get("analystVerdict")
            or item.get("verdict")
            or raw_sub.get("analystVerdict")
            or ""
        ).strip()
        priority = str(item.get("severity") or raw_sub.get("severity") or "").strip()
        mitigation = str(
            tinfo.get("mitigationStatus")
            or item.get("mitigationStatus")
            or raw_sub.get("mitigationStatus")
            or ""
        ).strip()
        updated_at = str(
            tinfo.get("updatedAt")
            or ainfo.get("updatedAt")
            or item.get("updatedAt")
            or tinfo.get("createdAt")
            or ainfo.get("createdAt")
            or ainfo.get("reportedAt")
            or item.get("createdAt")
            or ""
        ).strip()
    elif source_kind == "splunk_es":
        raw_status = str(item.get("status") or raw_sub.get("status") or "").strip()
        raw_status_label = str(
            item.get("status_label") or raw_sub.get("status_label") or raw_status
        ).strip()
        assignee = _clean_assignee_token(
            item.get("owner")
            or item.get("assignee")
            or raw_sub.get("owner")
            or raw_sub.get("assignee")
        )
        verdict = str(
            item.get("disposition_label")
            or item.get("disposition")
            or raw_sub.get("disposition")
            or ""
        ).strip()
        priority = str(
            item.get("urgency")
            or item.get("priority")
            or item.get("severity")
            or raw_sub.get("urgency")
            or ""
        ).strip()
        mitigation = ""
        updated_at = str(
            item.get("update_time")
            or item.get("updated_at")
            or raw_sub.get("update_time")
            or item.get("_time")
            or item.get("time")
            or item.get("timestamp")
            or ""
        ).strip()
    elif source_kind == "rf_alert":
        raw_status = str(
            item.get("status")
            or item.get("review_status")
            or rev.get("statusInPortal")
            or rev.get("status_in_portal")
            or rev.get("status")
            or ""
        ).strip()
        raw_status_label = raw_status
        assignee = _clean_assignee_token(item.get("assignee") or rev.get("assignee"))
        verdict = ""
        priority = str(item.get("priority") or rev.get("priority") or item.get("severity") or "").strip()
        mitigation = ""
        d_log = det_map.get("log")
        det_log: Mapping[str, Any] = d_log if isinstance(d_log, Mapping) else {}
        updated_at = str(
            item.get("status_date")
            or det_log.get("status_date")
            or item.get("triggered")
            or det_log.get("triggered")
            or ""
        ).strip()
    else:  # rf_playbook
        raw_status = str(item.get("status") or pstat.get("status") or raw_sub.get("status") or "").strip()
        raw_status_label = raw_status
        assignee = _clean_assignee_token(
            item.get("assignee")
            or pstat.get("assignee_name")
            or pstat.get("assignee")
            or pstat.get("owner_name")
            or item.get("owner_name")
            or item.get("owner")
        )
        verdict = ""
        priority = str(item.get("priority") or pstat.get("priority") or item.get("severity") or "").strip()
        mitigation = ""
        updated_at = str(
            item.get("updated")
            or pstat.get("updated")
            or item.get("created")
            or raw_sub.get("created")
            or ""
        ).strip()

    norm_status_label, lifecycle_state, is_closed = classify_alert_lifecycle(
        raw_status, raw_status_label
    )
    notes = extract_item_notes(
        item,
        source_kind=source_kind,  # type: ignore[arg-type]
        cached_detail=det_map or None,
    )
    notes_count, latest_note = summarize_notes(notes)
    has_nonempty_notes = bool(notes_count > 0)
    if not has_nonempty_notes and not isinstance(item.get("notes"), list):
        try:
            notes_count = max(notes_count, int(item.get("notes_count") or 0))
            has_nonempty_notes = notes_count > 0
        except (TypeError, ValueError):
            pass
    if not latest_note and not isinstance(item.get("notes"), list):
        latest_note = str(item.get("latest_note") or "").strip()
    try:
        raw_es_note_cnt = int(item.get("note_count") or raw_sub.get("note_count") or 0)
    except (TypeError, ValueError):
        raw_es_note_cnt = 0
    note_exists = bool(
        notes_count > 0
        or item.get("noteExists")
        or tinfo.get("noteExists")
        or item.get("has_notes")
        or raw_sub.get("has_notes")
        or raw_es_note_cnt > 0
    )
    prev_map = prev_state if isinstance(prev_state, Mapping) else {}
    eff_state_synced_at = (
        float(state_synced_at)
        if state_synced_at is not None
        else (float(prev_map["state_synced_at"]) if prev_map.get("state_synced_at") else None)
    )
    eff_notes_synced_at = (
        float(notes_synced_at)
        if notes_synced_at is not None
        else (float(prev_map["notes_synced_at"]) if prev_map.get("notes_synced_at") else None)
    )
    notes_hydrated = bool(
        eff_notes_synced_at is not None
        or prev_map.get("notes_hydrated")
        or (det_map and not det_map.get("_stale"))
        or item.get("_detail_loaded")
        or notes_count > 0
    )

    sig_payload = {
        "source_kind": source_kind,
        "item_id": iid,
        "instance_id": inst_id,
        "status": raw_status,
        "status_label": norm_status_label,
        "is_closed": is_closed,
        "assignee": assignee,
        "verdict": verdict,
        "priority": priority,
        "mitigation_status": mitigation,
        "updated_at": updated_at,
        "notes_count": notes_count,
        "latest_note": latest_note,
        "note_exists": note_exists,
        "notes": [
            (
                str(n.get("id") or ""),
                str(n.get("author") or ""),
                str(n.get("created_at") or ""),
                str(n.get("text") or ""),
            )
            for n in notes
        ],
    }
    signature = hashlib.sha256(
        json.dumps(sig_payload, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    ).hexdigest()[:24]

    out: dict[str, Any] = {
        "item_id": iid,
        "instance_id": inst_id,
        "source": source,
        "source_kind": source_kind,
        "status": raw_status,
        "status_label": norm_status_label,
        "lifecycle_state": lifecycle_state,
        "is_closed": is_closed,
        "assignee": assignee,
        "verdict": verdict,
        "priority": priority,
        "mitigation_status": mitigation,
        "updated_at": updated_at,
        "notes_count": notes_count,
        "latest_note": latest_note,
        "note_exists": note_exists,
        "notes_hydrated": notes_hydrated,
        "signature": signature,
    }
    if eff_state_synced_at is not None:
        out["state_synced_at"] = eff_state_synced_at
    if eff_notes_synced_at is not None:
        out["notes_synced_at"] = eff_notes_synced_at
    return out


def build_source_item_states(
    source: str,
    items: Sequence[Mapping[str, Any]],
    *,
    details: Mapping[str, Any] | None = None,
    prev_states: Mapping[str, Any] | None = None,
    state_synced_at: float | None = None,
    notes_synced_at: float | None = None,
    notes_synced_ids: set[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Build current-state snapshot map for every item in a cached source entry."""
    det_map = details if isinstance(details, Mapping) else {}
    prev_map = prev_states if isinstance(prev_states, Mapping) else {}
    states: dict[str, dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, Mapping):
            continue
        iid = cached_item_id(item)
        if not iid:
            continue
        inst_id = str(item.get("_instance_id") or "").strip() or "primary"
        skey = item_state_key(iid, inst_id)
        item_det = det_map.get(iid)
        prev_st = prev_map.get(skey) or prev_map.get(iid)
        note_ts: float | None = None
        if notes_synced_at is not None and (notes_synced_ids is None or iid in notes_synced_ids or skey in notes_synced_ids):
            note_ts = notes_synced_at
        elif notes_synced_ids is not None and (iid in notes_synced_ids or skey in notes_synced_ids):
            note_ts = state_synced_at if state_synced_at is not None else time.time()
        states[skey] = build_cached_item_current_state(
            item,
            source=source,
            detail=item_det if isinstance(item_det, Mapping) else None,
            state_synced_at=state_synced_at,
            notes_synced_at=note_ts,
            prev_state=prev_st if isinstance(prev_st, Mapping) else None,
        )
    return states


def reconcile_details_with_items(
    details: Mapping[str, Any] | None,
    items: Sequence[Mapping[str, Any]],
    *,
    source: str,
    prev_states: Mapping[str, Any] | None = None,
    authoritative_note_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Ensure cached ``meta['details']`` stays aligned with refreshed item state and notes."""
    out = dict(details) if isinstance(details, Mapping) else {}
    if not out:
        return out
    prev_map = prev_states if isinstance(prev_states, Mapping) else {}
    auth_ids = authoritative_note_ids or set()
    for item in items:
        if not isinstance(item, Mapping):
            continue
        iid = cached_item_id(item)
        if not iid or iid not in out:
            continue
        cur_det = out.get(iid)
        if not isinstance(cur_det, Mapping):
            out.pop(iid, None)
            continue
        skey = item_state_key(iid, str(item.get("_instance_id") or "").strip())
        prev_st = prev_map.get(skey) or prev_map.get(iid)
        is_auth_notes = iid in auth_ids or skey in auth_ids
        if source in (CACHE_SOURCE_S1, CACHE_SOURCE_ES):
            if is_auth_notes:
                det_copy = dict(cur_det)
                det_copy["notes"] = list(item.get("notes") or [])
                det_copy.pop("_stale", None)
                out[iid] = det_copy
                continue
            new_st = build_cached_item_current_state(item, source=source, detail=None)
            prev_note_sig = (
                (
                    prev_st.get("notes_count"),
                    prev_st.get("latest_note"),
                    prev_st.get("note_exists"),
                    prev_st.get("updated_at"),
                )
                if isinstance(prev_st, Mapping)
                else None
            )
            cur_note_sig = (
                new_st.get("notes_count"),
                new_st.get("latest_note"),
                new_st.get("note_exists"),
                new_st.get("updated_at"),
            )
            if prev_note_sig is not None and prev_note_sig != cur_note_sig:
                out.pop(iid, None)
    return out


def is_uncacheable_beyond_30d(
    timeframe: str,
    *,
    date_from: str = "",
    date_to: str = "",
    now: float | None = None,
) -> bool:
    """Return True when the requested timeframe extends beyond the 30-day DB cache cap."""
    key = str(timeframe or "last_24h").strip().lower()
    if key in ("any", "all", "all_time", "0") or key.startswith("older_"):
        return True
    if key == "custom":
        from soclens.filters import compute_timeframe_bounds

        ref_now = time.time() if now is None else float(now)
        start_dt, _end_dt = compute_timeframe_bounds(
            "custom",
            date_from=date_from,
            date_to=date_to,
            now_utc=datetime.fromtimestamp(ref_now, tz=UTC),
        )
        if start_dt is None:
            return True
        return start_dt.timestamp() < (ref_now - MAX_ALERT_CACHE_SECONDS - 60.0)
    secs = timeframe_window_seconds(key)
    if secs is None:
        return True
    return secs > MAX_ALERT_CACHE_SECONDS


def entry_covers_timeframe(
    entry: AlertCacheEntry | None,
    timeframe: str,
    *,
    date_from: str = "",
    date_to: str = "",
    now: float | None = None,
    max_gap_seconds: float = 86400.0,
) -> bool:
    """Return True when ``entry`` already caches the full requested window (<= 30 days)."""
    if entry is None:
        return False
    ref_now = time.time() if now is None else float(now)
    if is_uncacheable_beyond_30d(timeframe, date_from=date_from, date_to=date_to, now=ref_now):
        return False

    key = str(timeframe or "last_24h").strip().lower()
    cov_secs = entry_covered_seconds(entry)
    cov_since_raw = (
        entry.meta.get("covered_since") if isinstance(entry.meta, Mapping) else None
    )
    cov_since: float | None = None
    if cov_since_raw is not None and cov_since_raw != "":
        try:
            cov_since = float(cov_since_raw)
        except (TypeError, ValueError):
            cov_since = None

    if key == "custom":
        from soclens.filters import compute_timeframe_bounds

        start_dt, end_dt = compute_timeframe_bounds(
            "custom",
            date_from=date_from,
            date_to=date_to,
            now_utc=datetime.fromtimestamp(ref_now, tz=UTC),
        )
        if start_dt is None:
            return False
        req_start = start_dt.timestamp()
        req_end = min(ref_now, end_dt.timestamp()) if end_dt is not None else ref_now
        if req_end <= req_start:
            req_end = req_start + 1.0
        if cov_secs > 0 and (entry.fetched_at <= 0 or (ref_now - entry.fetched_at) <= max_gap_seconds):
            eff_since = cov_since if cov_since is not None else (
                (entry.fetched_at - cov_secs) if entry.fetched_at > 0 else (ref_now - cov_secs)
            )
            eff_until = max(ref_now, entry.fetched_at) if entry.fetched_at > 0 else ref_now
            if eff_since <= (req_start + 120.0) and req_end <= (eff_until + 120.0):
                return True
        ranges = normalize_covered_ranges(
            entry.meta.get("covered_ranges") if isinstance(entry.meta, Mapping) else None,
            min_epoch=ref_now - MAX_ALERT_CACHE_SECONDS - 60.0,
            max_epoch=ref_now + 60.0,
        )
        for rs, re in ranges:
            if rs <= (req_start + 60.0) and re >= (req_end - 60.0):
                return True
        return False

    req_secs = timeframe_window_seconds(key)
    if req_secs is None or req_secs > MAX_ALERT_CACHE_SECONDS:
        return False
    if cov_secs <= 0 or (cov_secs + 1e-6) < req_secs:
        return False
    if entry.fetched_at > 0 and (ref_now - entry.fetched_at) > max_gap_seconds:
        return False
    if cov_since is not None and cov_since > (ref_now - req_secs + 120.0):
        return False
    return True


def _atomic_write_text(path: Path, text: str, *, prefix: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=prefix,
        suffix=".tmp",
        dir=str(path.parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _atomic_write_bytes(path: Path, data: bytes, *, prefix: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=prefix,
        suffix=".tmp",
        dir=str(path.parent),
    )
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class AlertCacheStore:
    """Thread-safe local disk + memory cache for last-24h RF, Splunk ES, and S1 alerts."""

    def __init__(
        self,
        cache_dir: Path | str | None = None,
        *,
        load_on_init: bool = True,
        storage: StorageManager | None = None,
    ) -> None:
        # _lock protects only fast O(1) in-memory map/set accesses so UI reads never block on disk I/O.
        self._lock = threading.RLock()
        self._io_lock = threading.Lock()
        self._entries: dict[str, AlertCacheEntry] = {}
        self._images: dict[str, bytes] = {}
        self._prepared_images: dict[str, dict[str, Any]] = {}
        self._unavailable_images: set[str] = set()
        self._cache_dir: Path | None = Path(cache_dir) if cache_dir is not None else None
        self._storage: StorageManager | None = storage
        if load_on_init:
            if self._cache_dir is not None:
                self.load_from_disk()
            if self._storage is not None:
                self._load_from_storage_sources()

    @property
    def cache_dir(self) -> Path | None:
        return self._cache_dir

    @property
    def storage(self) -> StorageManager | None:
        return self._storage

    @staticmethod
    def _storage_scope_key(storage: StorageManager | None) -> tuple[str, str] | None:
        if storage is None:
            return None
        cfg = getattr(storage, "config", None)
        return (
            str(getattr(cfg, "dsn", "") or ""),
            str(getattr(cfg, "profile_name", "default") or "default").strip() or "default",
        )

    def rebind_storage(self, storage: StorageManager | None) -> None:
        """Thread-safely rebind the backing ``StorageManager`` and warm missing snapshots."""
        next_key = self._storage_scope_key(storage)
        with self._io_lock:
            with self._lock:
                prev_key = getattr(self, "_bound_storage_key", self._storage_scope_key(self._storage))
                self._storage = storage
                self._bound_storage_key = next_key
                if storage is not None and prev_key != next_key:
                    self._entries.clear()
                    self._images.clear()
                    self._prepared_images.clear()
                    self._unavailable_images.clear()
        if storage is not None:
            self._load_from_storage_sources()

    def _load_from_storage_sources(
        self,
        sources: Sequence[str] | None = None,
    ) -> list[str]:
        stor = self._storage
        if stor is None:
            return []
        target_sources = tuple(sources) if sources is not None else ALL_CACHE_SOURCES
        list_versions_fn = getattr(stor, "list_alert_snapshot_versions", None)
        get_multi_fn = getattr(stor, "get_alerts_snapshots", None)
        stale_sources: list[str] = list(target_sources)
        if callable(list_versions_fn):
            try:
                versions = list_versions_fn(target_sources)
                if isinstance(versions, Mapping):
                    need_fetch: list[str] = []
                    with self._lock:
                        for src in target_sources:
                            ver = versions.get(src)
                            if not isinstance(ver, Mapping):
                                continue
                            db_fetched = float(ver.get("fetched_at") or 0.0)
                            db_tf = str(ver.get("timeframe") or "last_24h").strip() or "last_24h"
                            existing = self._entries.get(src)
                            if (
                                existing is None
                                or db_fetched > (existing.fetched_at + 1e-6)
                                or (db_tf != existing.timeframe and db_fetched >= existing.fetched_at)
                            ):
                                need_fetch.append(src)
                    stale_sources = need_fetch
                    if not stale_sources:
                        return []
            except Exception as exc:
                logger.debug("Snapshot version check fell back to full read: %s", exc)

        snaps_by_source: dict[str, dict[str, Any]] = {}
        if callable(get_multi_fn):
            try:
                fetched_map = get_multi_fn(stale_sources)
                if isinstance(fetched_map, Mapping):
                    snaps_by_source = {
                        str(k): dict(v)
                        for k, v in fetched_map.items()
                        if isinstance(v, Mapping)
                    }
            except Exception as exc:
                logger.debug("Batch snapshot read fell back to per-source reads: %s", exc)
                snaps_by_source = {}

        loaded: list[str] = []
        for source in stale_sources:
            snap = snaps_by_source.get(source)
            if snap is None and not snaps_by_source:
                try:
                    snap = stor.get_alerts_snapshot(source)
                except Exception as exc:
                    logger.debug("Skipping unreadable storage alert snapshot %s: %s", source, exc)
                    continue
            if not isinstance(snap, Mapping):
                continue
            entry = AlertCacheEntry.from_payload(snap, fallback_source=source)
            if entry is None:
                continue
            updated = False
            with self._lock:
                existing = self._entries.get(source)
                if (
                    existing is None
                    or entry.fetched_at > (existing.fetched_at + 1e-6)
                    or (entry.timeframe != existing.timeframe and entry.fetched_at >= existing.fetched_at)
                    or (entry_covered_seconds(entry) > entry_covered_seconds(existing) and entry.fetched_at >= existing.fetched_at)
                ):
                    self._entries[source] = entry
                    loaded.append(source)
                    updated = True
            if updated:
                path = self._entry_path(entry.source)
                if path is not None:
                    try:
                        safe_payload = redact_sensitive_data(entry.to_payload())
                        serialized = json.dumps(safe_payload, ensure_ascii=False, default=str)
                        with self._io_lock:
                            _atomic_write_text(path, serialized, prefix=f".{entry.source}.")
                    except Exception as exc:
                        logger.debug("Failed to persist hydrated alert cache %s: %s", entry.source, exc)
        return loaded

    def refresh_from_storage(self, sources: Sequence[str] | None = None) -> list[str]:
        """Hydrate newer alert snapshots from the backing ``StorageManager``."""
        return self._load_from_storage_sources(sources)

    def rebind_cache_dir(self, cache_dir: Path | str | None) -> None:
        """Thread-safely rebind cache directory and reset stale in-memory entries."""
        new_dir = Path(cache_dir) if cache_dir is not None else None
        with self._io_lock:
            with self._lock:
                self._cache_dir = new_dir
                self._entries.clear()
                self._images.clear()
                self._prepared_images.clear()
                self._unavailable_images.clear()
        if new_dir is not None and new_dir.is_dir():
            self.load_from_disk_sources()
        if self._storage is not None:
            self._load_from_storage_sources()

    def _entry_path(self, source: str) -> Path | None:
        if self._cache_dir is None:
            return None
        safe_name = "".join(ch if ch.isalnum() or ch in ("_", "-") else "_" for ch in source)
        return self._cache_dir / f"{safe_name}.json"

    def _unavailable_images_path(self) -> Path | None:
        if self._cache_dir is None:
            return None
        return self._cache_dir / "unavailable_images.json"

    def load_from_disk_sources(self) -> list[str]:
        """Warm in-memory entries from disk without holding the memory lock during I/O."""
        if self._cache_dir is None or not self._cache_dir.is_dir():
            return []

        unavail_path = self._unavailable_images_path()
        if unavail_path is not None and unavail_path.is_file():
            try:
                raw_unavail = json.loads(unavail_path.read_text(encoding="utf-8"))
                if isinstance(raw_unavail, list):
                    loaded_unavail = {str(x) for x in raw_unavail if str(x).strip()}
                    if loaded_unavail:
                        with self._lock:
                            self._unavailable_images.update(loaded_unavail)
            except Exception as exc:
                logger.debug("Skipping unreadable unavailable_images cache %s: %s", unavail_path, exc)

        loaded_sources: list[str] = []
        for source in ALL_CACHE_SOURCES:
            path = self._entry_path(source)
            if path is None or not path.is_file():
                continue
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(raw, Mapping):
                    continue
                entry = AlertCacheEntry.from_payload(raw, fallback_source=source)
                if entry is not None:
                    with self._lock:
                        existing = self._entries.get(source)
                        if existing is None or entry.fetched_at > existing.fetched_at:
                            self._entries[source] = entry
                            loaded_sources.append(source)
            except Exception as exc:
                logger.debug("Skipping unreadable alert cache file %s: %s", path, exc)
        return loaded_sources

    def load_from_disk(self) -> int:
        """Warm in-memory entries from any existing local cache files."""
        return len(self.load_from_disk_sources())

    def get(
        self,
        source: str,
        *,
        max_age_seconds: float | None = None,
    ) -> AlertCacheEntry | None:
        """Return a shallow copy of the cached entry for ``source`` if present and fresh."""
        with self._lock:
            entry = self._entries.get(source)
        if entry is None:
            return None
        if max_age_seconds is not None and entry.age_seconds() > max_age_seconds:
            return None
        return AlertCacheEntry(
            source=entry.source,
            items=[dict(it) for it in entry.items],
            fetched_at=entry.fetched_at,
            timeframe=entry.timeframe,
            meta=dict(entry.meta),
            _precomputed_blobs=entry.search_blobs,
        )

    def put(
        self,
        source: str,
        items: Sequence[Mapping[str, Any]],
        *,
        timeframe: str = "last_24h",
        meta: Mapping[str, Any] | None = None,
        fetched_at: float | None = None,
    ) -> AlertCacheEntry:
        """Store ``items`` (capped at 30d max age) in memory and persist to disk/DB."""
        ts = time.time() if fetched_at is None else float(fetched_at)
        bounded_items = filter_items_within_max_age(
            items, max_age_seconds=MAX_ALERT_CACHE_SECONDS, now=ts
        )
        eff_meta: dict[str, Any] = dict(meta) if meta else {}
        if "covered_seconds" in eff_meta and eff_meta["covered_seconds"] is not None:
            try:
                cov = min(float(eff_meta["covered_seconds"]), MAX_ALERT_CACHE_SECONDS)
                if cov > 0:
                    eff_meta["covered_seconds"] = cov
                    eff_meta.setdefault("covered_timeframe", canonical_timeframe_for_seconds(cov))
            except (TypeError, ValueError):
                pass
        else:
            tf_secs = timeframe_window_seconds(timeframe)
            if tf_secs is not None and tf_secs > 0:
                cov = min(tf_secs, MAX_ALERT_CACHE_SECONDS)
                eff_meta["covered_seconds"] = cov
                eff_meta.setdefault("covered_timeframe", canonical_timeframe_for_seconds(cov))
        if "covered_ranges" in eff_meta:
            eff_meta["covered_ranges"] = normalize_covered_ranges(
                eff_meta["covered_ranges"],
                min_epoch=ts - MAX_ALERT_CACHE_SECONDS,
                max_epoch=ts,
            )
        eff_timeframe = str(eff_meta.get("covered_timeframe") or timeframe or "last_24h").strip() or "last_24h"
        eff_tf_secs = timeframe_window_seconds(eff_timeframe)
        if eff_tf_secs is not None and eff_tf_secs > MAX_ALERT_CACHE_SECONDS:
            eff_timeframe = "last_30d"
        entry = AlertCacheEntry(
            source=source,
            items=bounded_items,
            fetched_at=ts,
            timeframe=eff_timeframe,
            meta=eff_meta,
        )
        with self._lock:
            self._entries[source] = entry
        self._persist_entry(entry)
        return entry

    @staticmethod
    def _item_matches_id(item: Mapping[str, Any], clean_id: str) -> bool:
        if any(
            str(item.get(k) or "").strip() == clean_id
            for k in ("id", "event_id", "playbook_alert_id", "alert_id", "finding_id")
        ):
            return True
        for sub_key, nested_id_key in (("alertInfo", "alertId"), ("threatInfo", "threatId")):
            sub = item.get(sub_key)
            if isinstance(sub, Mapping) and str(sub.get(nested_id_key) or "").strip() == clean_id:
                return True
        return False

    @classmethod
    def _matching_item_indices(
        cls,
        items: Sequence[Mapping[str, Any]],
        clean_id: str,
        clean_inst: str,
    ) -> set[int]:
        """Return matching item indices honoring optional ``instance_id`` disambiguation."""
        has_exact = False
        if clean_inst:
            for it in items:
                if not cls._item_matches_id(it, clean_id):
                    continue
                it_inst = str(it.get("_instance_id") or "").strip()
                if it_inst == clean_inst or (clean_inst == "primary" and not it_inst):
                    has_exact = True
                    break
        matched: set[int] = set()
        for idx, it in enumerate(items):
            if not cls._item_matches_id(it, clean_id):
                continue
            if clean_inst:
                it_inst = str(it.get("_instance_id") or "").strip()
                if it_inst:
                    if it_inst != clean_inst:
                        continue
                elif has_exact and clean_inst != "primary":
                    continue
            matched.add(idx)
        return matched

    def _serialize_entry_for_disk(self, updated_entry: AlertCacheEntry) -> tuple[Path | None, dict[str, Any] | None]:
        """Serialize a cache entry payload inside ``_lock`` before disk/DB persistence."""
        path = self._entry_path(updated_entry.source)
        if path is None:
            return None, None
        raw_payload = redact_sensitive_data(updated_entry.to_payload())
        payload = (
            dict(raw_payload)
            if isinstance(raw_payload, Mapping)
            else updated_entry.to_payload()
        )
        return path, payload

    def _write_entry_to_disk_and_storage(
        self,
        updated_entry: AlertCacheEntry,
        *,
        path: Path | None,
        payload: Mapping[str, Any] | None,
    ) -> None:
        """Persist serialized cache entry to disk and SQLite/Postgres storage outside ``_lock``."""
        if path is not None and payload is not None:
            try:
                serialized = json.dumps(payload, ensure_ascii=False, default=str)
                with self._io_lock:
                    _atomic_write_text(path, serialized, prefix=f".{updated_entry.source}.")
            except Exception as exc:
                logger.debug("Failed to persist alert cache %s: %s", updated_entry.source, exc)
        stor = self._storage
        if stor is not None:
            try:
                stor.upsert_alerts_snapshot(
                    updated_entry.source,
                    updated_entry.items,
                    timeframe=updated_entry.timeframe,
                    meta=updated_entry.meta,
                    fetched_at=updated_entry.fetched_at,
                )
            except Exception as exc:
                logger.debug("Failed to persist alert cache %s to storage: %s", updated_entry.source, exc)

    def update_cached_item(
        self,
        source: str,
        item_id: str,
        *,
        item_updates: Mapping[str, Any] | None = None,
        detail: dict[str, Any] | None = None,
        instance_id: str | None = None,
    ) -> bool:
        """Update a single cached item and/or its detail record in memory and on disk."""
        clean_id = str(item_id or "").strip()
        if not clean_id:
            return False
        clean_inst = str(instance_id or "").strip()
        payload: dict[str, Any] | None = None
        path: Path | None = None
        with self._lock:
            entry = self._entries.get(source)
            if entry is None:
                return False
            matched_idxs = self._matching_item_indices(entry.items, clean_id, clean_inst)
            updated_items = [dict(it) for it in entry.items]
            if not matched_idxs and detail is None:
                return False
            for idx in matched_idxs:
                if item_updates:
                    updated_items[idx].update(item_updates)
            updated_meta = dict(entry.meta)
            if detail is not None:
                raw_details = updated_meta.get("details")
                details_map = dict(raw_details) if isinstance(raw_details, Mapping) else {}
                details_map[clean_id] = dict(detail)
                updated_meta["details"] = details_map
            now_ts = time.time()
            raw_states = updated_meta.get("item_states")
            states_map = dict(raw_states) if isinstance(raw_states, Mapping) else {}
            dc_val = updated_meta.get("details")
            details_cur: Mapping[str, Any] = dc_val if isinstance(dc_val, Mapping) else {}
            notes_updated = detail is not None or (
                isinstance(item_updates, Mapping) and "notes" in item_updates
            )
            for idx in matched_idxs:
                it = updated_items[idx]
                it_inst = str(it.get("_instance_id") or "").strip() or "primary"
                skey = item_state_key(cached_item_id(it) or clean_id, it_inst)
                item_det = details_cur.get(clean_id)
                states_map[skey] = build_cached_item_current_state(
                    it,
                    source=source,
                    detail=item_det if isinstance(item_det, Mapping) else None,
                    state_synced_at=now_ts,
                    notes_synced_at=now_ts if notes_updated else None,
                    prev_state=states_map.get(skey) if isinstance(states_map.get(skey), Mapping) else None,
                )
            if states_map:
                updated_meta["item_states"] = states_map
            updated_entry = AlertCacheEntry(
                source=entry.source,
                items=updated_items,
                fetched_at=max(entry.fetched_at, now_ts),
                timeframe=entry.timeframe,
                meta=updated_meta,
            )
            self._entries[source] = updated_entry
            path, payload = self._serialize_entry_for_disk(updated_entry)
        self._write_entry_to_disk_and_storage(updated_entry, path=path, payload=payload)
        return True

    def get_item_current_states(self, source: str) -> dict[str, dict[str, Any]]:
        """Return current normalized states keyed by instance-aware ID for ``source``."""
        with self._lock:
            entry = self._entries.get(source)
            if entry is None:
                return {}
            details = entry.meta.get("details") if isinstance(entry.meta, Mapping) else {}
            prev_states = entry.meta.get("item_states") if isinstance(entry.meta, Mapping) else {}
            return build_source_item_states(
                source,
                entry.items,
                details=details if isinstance(details, Mapping) else None,
                prev_states=prev_states if isinstance(prev_states, Mapping) else None,
            )

    def update_cached_items_batch(
        self,
        source: str,
        updates: Sequence[Mapping[str, Any]],
        *,
        extra_meta: Mapping[str, Any] | None = None,
        touch_fetched_at: bool = True,
    ) -> int:
        """Apply multiple item/detail updates atomically in one persistence cycle."""
        if not updates and not extra_meta:
            return 0
        payload: dict[str, Any] | None = None
        path: Path | None = None
        updated_count = 0
        with self._lock:
            entry = self._entries.get(source)
            if entry is None:
                return 0
            now_ts = time.time()
            updated_items = [dict(it) for it in entry.items]
            updated_meta = dict(entry.meta)
            raw_det_b = updated_meta.get("details")
            details_map: dict[str, Any] = dict(raw_det_b) if isinstance(raw_det_b, Mapping) else {}
            raw_st_b = updated_meta.get("item_states")
            states_map: dict[str, Any] = dict(raw_st_b) if isinstance(raw_st_b, Mapping) else {}
            for upd in updates:
                clean_id = str(upd.get("item_id") or "").strip()
                if not clean_id:
                    continue
                clean_inst = str(upd.get("instance_id") or "").strip()
                item_updates = upd.get("item_updates")
                detail = upd.get("detail")
                clear_detail = bool(upd.get("clear_detail"))
                matched_idxs = self._matching_item_indices(updated_items, clean_id, clean_inst)
                for idx in matched_idxs:
                    copy_it = dict(updated_items[idx])
                    if isinstance(item_updates, Mapping) and item_updates:
                        copy_it.update(item_updates)
                    updated_items[idx] = copy_it
                    it_inst = str(copy_it.get("_instance_id") or "").strip() or "primary"
                    skey = item_state_key(cached_item_id(copy_it) or clean_id, it_inst)
                    if clear_detail:
                        details_map.pop(clean_id, None)
                    elif isinstance(detail, Mapping):
                        details_map[clean_id] = dict(detail)
                    item_det = details_map.get(clean_id)
                    notes_touched = bool(upd.get("notes_synced")) or (
                        isinstance(item_updates, Mapping) and "notes" in item_updates
                    )
                    states_map[skey] = build_cached_item_current_state(
                        copy_it,
                        source=source,
                        detail=item_det if isinstance(item_det, Mapping) else None,
                        state_synced_at=now_ts,
                        notes_synced_at=now_ts if notes_touched else None,
                        prev_state=(
                            states_map.get(skey)
                            if isinstance(states_map.get(skey), Mapping)
                            else None
                        ),
                    )
                if matched_idxs:
                    updated_count += 1
                elif isinstance(detail, Mapping):
                    details_map[clean_id] = dict(detail)
                    updated_count += 1

            if updated_count == 0 and not extra_meta:
                return 0
            if details_map:
                updated_meta["details"] = details_map
            if states_map:
                updated_meta["item_states"] = states_map
            if isinstance(extra_meta, Mapping) and extra_meta:
                for mk, mv in extra_meta.items():
                    if mk in ("details", "item_states"):
                        continue
                    updated_meta[mk] = mv
            updated_entry = AlertCacheEntry(
                source=entry.source,
                items=updated_items,
                fetched_at=max(entry.fetched_at, now_ts) if touch_fetched_at else entry.fetched_at,
                timeframe=entry.timeframe,
                meta=updated_meta,
            )
            self._entries[source] = updated_entry
            path, payload = self._serialize_entry_for_disk(updated_entry)
        self._write_entry_to_disk_and_storage(updated_entry, path=path, payload=payload)
        return updated_count

    def _persist_entry(self, entry: AlertCacheEntry) -> None:
        path = self._entry_path(entry.source)
        if path is not None:
            try:
                safe_payload = redact_sensitive_data(entry.to_payload())
                serialized = json.dumps(safe_payload, ensure_ascii=False, default=str)
                with self._io_lock:
                    _atomic_write_text(path, serialized, prefix=f".{entry.source}.")
            except Exception as exc:
                logger.debug("Failed to persist alert cache %s: %s", entry.source, exc)
        stor = self._storage
        if stor is not None:
            try:
                stor.upsert_alerts_snapshot(
                    entry.source,
                    entry.items,
                    timeframe=entry.timeframe,
                    meta=entry.meta,
                    fetched_at=entry.fetched_at,
                )
            except Exception as exc:
                logger.debug("Failed to persist alert cache %s to storage: %s", entry.source, exc)

    def is_stale(self, source: str, max_age_seconds: float) -> bool:
        """Return True if ``source`` is absent or older than ``max_age_seconds``."""
        with self._lock:
            entry = self._entries.get(source)
        if entry is None:
            return True
        return entry.age_seconds() >= max_age_seconds

    def _image_path(self, image_key: str) -> Path | None:
        if self._cache_dir is None:
            return None
        safe_name = "".join(ch if ch.isalnum() or ch in ("_", "-") else "_" for ch in image_key)
        return self._cache_dir / "images" / f"{safe_name[:120]}.bin"

    def put_image_bytes(self, image_key: str, data: bytes) -> None:
        """Cache raw screenshot bytes in memory and on disk."""
        if not image_key or not data:
            return
        payload = bytes(data)
        with self._lock:
            self._images[image_key] = payload
            was_unavail = image_key in self._unavailable_images
            if was_unavail:
                self._unavailable_images.discard(image_key)
                unavail_snapshot = sorted(self._unavailable_images)
            else:
                unavail_snapshot = None
        path = self._image_path(image_key)
        if path is not None:
            try:
                with self._io_lock:
                    _atomic_write_bytes(path, payload, prefix=".img.")
            except Exception as exc:
                logger.debug("Failed to persist cached image %s: %s", image_key, exc)
        if unavail_snapshot is not None:
            self._persist_unavailable_images(unavail_snapshot)

    def get_image_bytes(self, image_key: str) -> bytes | None:
        """Return cached screenshot bytes from memory or disk if available."""
        if not image_key:
            return None
        with self._lock:
            mem = self._images.get(image_key)
        if mem is not None:
            return mem
        path = self._image_path(image_key)
        if path is not None and path.is_file():
            try:
                data = path.read_bytes()
                if data:
                    with self._lock:
                        self._images.setdefault(image_key, data)
                    return data
            except OSError:
                pass
        return None

    def put_prepared_image(self, image_key: str, prepared: Mapping[str, Any]) -> None:
        """Store pre-decoded/cropped/blurred screenshot data in memory for instant UI hydration."""
        if not image_key or not prepared:
            return
        entry = dict(prepared)
        with self._lock:
            self._prepared_images[image_key] = entry

    def get_prepared_image(self, image_key: str) -> dict[str, Any] | None:
        """Return memory-only prepared screenshot dict (O(1), never touches disk)."""
        if not image_key:
            return None
        with self._lock:
            entry = self._prepared_images.get(image_key)
        return dict(entry) if entry is not None else None

    def _persist_unavailable_images(self, keys: list[str]) -> None:
        path = self._unavailable_images_path()
        if path is None:
            return
        try:
            serialized = json.dumps(keys, ensure_ascii=False)
            with self._io_lock:
                _atomic_write_text(path, serialized, prefix=".unavail_imgs.")
        except Exception as exc:
            logger.debug("Failed to persist unavailable images cache: %s", exc)

    def mark_image_unavailable(self, image_key: str) -> None:
        """Record an image key that returned HTTP 404 so background preload skips retrying it."""
        if not image_key:
            return
        with self._lock:
            if image_key in self._unavailable_images:
                return
            self._unavailable_images.add(image_key)
            snapshot = sorted(self._unavailable_images)
        self._persist_unavailable_images(snapshot)

    def is_image_unavailable(self, image_key: str) -> bool:
        """Return True if ``image_key`` was previously recorded as unavailable (404)."""
        if not image_key:
            return False
        with self._lock:
            return image_key in self._unavailable_images

    def clear(self, source: str | None = None) -> None:
        """Clear one source (or UI alias such as ``splunk_es``, ``s1``, ``rf``) or all sources."""
        resolved_targets: list[str] | None = None
        if source is not None:
            norm = str(source).strip().lower()
            matched = [
                canonical
                for canonical, aliases in _SOURCE_REFRESH_ALIASES.items()
                if norm == canonical.lower() or norm in aliases
            ]
            resolved_targets = matched if matched else [source]
        with self._lock:
            targets = resolved_targets if resolved_targets is not None else list(self._entries.keys())
            for key in targets:
                self._entries.pop(key, None)
            clear_images = source is None or CACHE_SOURCE_RF_PLAYBOOK in targets
            if clear_images:
                self._prepared_images.clear()
                self._images.clear()
                self._unavailable_images.clear()
        with self._io_lock:
            for key in targets:
                path = self._entry_path(key)
                if path is not None and path.is_file():
                    try:
                        path.unlink()
                    except OSError:
                        pass
            if clear_images:
                unavail_path = self._unavailable_images_path()
                if unavail_path is not None and unavail_path.is_file():
                    try:
                        unavail_path.unlink()
                    except OSError:
                        pass
        stor = self._storage
        if stor is not None:
            try:
                if resolved_targets is None:
                    stor.delete_alerts_snapshot(None)
                else:
                    for key in resolved_targets:
                        stor.delete_alerts_snapshot(key)
            except Exception as exc:
                logger.debug("Failed to clear alert snapshot %s from storage: %s", source, exc)
