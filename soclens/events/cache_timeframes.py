"""Alert cache timeframe windows, delta merging, and entry coverage helpers."""

from __future__ import annotations

import logging
import os
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from soclens.core_config.settings import get_setting_with_source
from soclens.platform.perf import fast_json_dumps, fast_json_loads

logger = logging.getLogger("soclens.events")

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
            loaded = fast_json_loads(raw_val.strip())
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
    return fast_json_dumps(cleaned, sort_keys=True)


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
    return fast_json_dumps(item).lower()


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
        from soclens.events.filters import compute_timeframe_bounds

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
        from soclens.events.filters import compute_timeframe_bounds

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
