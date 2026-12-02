"""Backwards-compatible facade for local/DB-backed alert cache and item state reconciliation.

Canonical implementation lives in ``soclens.events``.
"""

from __future__ import annotations

from soclens.events import (
    _CANONICAL_TF_THRESHOLDS as _CANONICAL_TF_THRESHOLDS,
)
from soclens.events import (
    _EMPTY_STATE_TOKENS as _EMPTY_STATE_TOKENS,
)
from soclens.events import (
    _RELATIVE_SECONDS_BY_TF as _RELATIVE_SECONDS_BY_TF,
)
from soclens.events import (
    _SOURCE_REFRESH_ALIASES as _SOURCE_REFRESH_ALIASES,
)
from soclens.events import (
    _STATUS_LABELS_BY_TOKEN as _STATUS_LABELS_BY_TOKEN,
)
from soclens.events import (
    ALL_CACHE_SOURCES,
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
    CLOSED_ALERT_STATUS_TOKENS,
    DEFAULT_ALERT_CACHE_REFRESH_SECONDS,
    DEFAULT_FAST_POLL_FALLBACK_SECONDS,
    DEFAULT_SOURCE_FAST_POLL_SECONDS,
    DEFAULT_SOURCE_REFRESH_SECONDS,
    FAST_POLL_WINDOW_SECONDS,
    IN_PROGRESS_ALERT_STATUS_TOKENS,
    MAX_ALERT_CACHE_DAYS,
    MAX_ALERT_CACHE_SECONDS,
    MIN_ALERT_CACHE_REFRESH_SECONDS,
    MIN_FAST_POLL_SECONDS,
    AlertCacheEntry,
    AlertCacheStore,
    build_cached_item_current_state,
    build_source_item_states,
    cached_item_id,
    canonical_timeframe_for_seconds,
    classify_alert_lifecycle,
    compute_delta_changes,
    entry_covered_seconds,
    entry_covered_timeframe,
    entry_covers_timeframe,
    filter_items_within_max_age,
    format_cache_age,
    get_alert_cache_refresh_seconds,
    get_source_fast_poll_seconds,
    get_source_refresh_seconds,
    is_uncacheable_beyond_30d,
    item_state_key,
    merge_covered_range,
    merge_delta_items,
    normalize_covered_ranges,
    reconcile_details_with_items,
    timeframe_window_seconds,
)
from soclens.events import (
    _alert_item_epoch as _alert_item_epoch,
)
from soclens.events import (
    _alert_item_identity as _alert_item_identity,
)
from soclens.events import (
    _atomic_write_bytes as _atomic_write_bytes,
)
from soclens.events import (
    _atomic_write_text as _atomic_write_text,
)
from soclens.events import (
    _build_item_search_blob as _build_item_search_blob,
)
from soclens.events import (
    _clean_assignee_token as _clean_assignee_token,
)
from soclens.events import (
    _coerce_interval_map as _coerce_interval_map,
)
from soclens.events import (
    _comparable_item_signature as _comparable_item_signature,
)
from soclens.events import (
    _infer_cached_source_kind as _infer_cached_source_kind,
)
from soclens.events import (
    _parse_epoch_candidate as _parse_epoch_candidate,
)

__all__ = [
    "ALL_CACHE_SOURCES",
    "AlertCacheEntry",
    "AlertCacheStore",
    "CACHE_SOURCE_ES",
    "CACHE_SOURCE_RF",
    "CACHE_SOURCE_RF_PLAYBOOK",
    "CACHE_SOURCE_S1",
    "CLOSED_ALERT_STATUS_TOKENS",
    "DEFAULT_ALERT_CACHE_REFRESH_SECONDS",
    "DEFAULT_FAST_POLL_FALLBACK_SECONDS",
    "DEFAULT_SOURCE_FAST_POLL_SECONDS",
    "DEFAULT_SOURCE_REFRESH_SECONDS",
    "FAST_POLL_WINDOW_SECONDS",
    "IN_PROGRESS_ALERT_STATUS_TOKENS",
    "MAX_ALERT_CACHE_DAYS",
    "MAX_ALERT_CACHE_SECONDS",
    "MIN_ALERT_CACHE_REFRESH_SECONDS",
    "MIN_FAST_POLL_SECONDS",
    "build_cached_item_current_state",
    "build_source_item_states",
    "cached_item_id",
    "canonical_timeframe_for_seconds",
    "classify_alert_lifecycle",
    "compute_delta_changes",
    "entry_covered_seconds",
    "entry_covered_timeframe",
    "entry_covers_timeframe",
    "filter_items_within_max_age",
    "format_cache_age",
    "get_alert_cache_refresh_seconds",
    "get_source_fast_poll_seconds",
    "get_source_refresh_seconds",
    "is_uncacheable_beyond_30d",
    "item_state_key",
    "merge_covered_range",
    "merge_delta_items",
    "normalize_covered_ranges",
    "reconcile_details_with_items",
    "timeframe_window_seconds",
]
