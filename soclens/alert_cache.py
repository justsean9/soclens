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


@dataclass
class AlertCacheEntry:
    """In-memory and on-disk snapshot of a preloaded alert queue."""

    source: str
    items: list[dict[str, Any]]
    fetched_at: float
    timeframe: str = "last_24h"
    meta: dict[str, Any] = field(default_factory=dict)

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

    def rebind_storage(self, storage: StorageManager | None) -> None:
        """Thread-safely rebind the backing ``StorageManager`` and warm missing snapshots."""
        with self._io_lock:
            with self._lock:
                self._storage = storage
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
            has_exact_inst_match = False
            if clean_inst:
                for it in entry.items:
                    if not self._item_matches_id(it, clean_id):
                        continue
                    it_inst = str(it.get("_instance_id") or "").strip()
                    if it_inst == clean_inst or (clean_inst == "primary" and not it_inst):
                        has_exact_inst_match = True
                        break
            found = False
            updated_items: list[dict[str, Any]] = []
            for it in entry.items:
                id_match = self._item_matches_id(it, clean_id)
                inst_match = True
                if id_match and clean_inst:
                    it_inst = str(it.get("_instance_id") or "").strip()
                    if it_inst:
                        inst_match = it_inst == clean_inst
                    elif has_exact_inst_match and clean_inst != "primary":
                        inst_match = False
                if id_match and inst_match:
                    found = True
                    copy_it = dict(it)
                    if item_updates:
                        copy_it.update(item_updates)
                    updated_items.append(copy_it)
                else:
                    updated_items.append(dict(it))
            if not found and detail is None:
                return False
            updated_meta = dict(entry.meta)
            if detail is not None:
                raw_details = updated_meta.get("details")
                details_map = dict(raw_details) if isinstance(raw_details, Mapping) else {}
                details_map[clean_id] = dict(detail)
                updated_meta["details"] = details_map
            updated_entry = AlertCacheEntry(
                source=entry.source,
                items=updated_items,
                fetched_at=max(entry.fetched_at, time.time()),
                timeframe=entry.timeframe,
                meta=updated_meta,
            )
            self._entries[source] = updated_entry
            path = self._entry_path(source)
            if path is not None:
                raw_payload = redact_sensitive_data(updated_entry.to_payload())
                payload = (
                    dict(raw_payload)
                    if isinstance(raw_payload, Mapping)
                    else updated_entry.to_payload()
                )
        if path is not None and payload is not None:
            try:
                serialized = json.dumps(payload, ensure_ascii=False, default=str)
                with self._io_lock:
                    _atomic_write_text(path, serialized, prefix=f".{source}.")
            except Exception as exc:
                logger.debug("Failed to persist alert cache %s: %s", source, exc)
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
                logger.debug("Failed to persist alert cache %s to storage: %s", source, exc)
        return True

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
