"""Unified SOC event normalization, AI panel persistence, background triage, and alert cache."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from soclens.events import ai_panel_store as ai_panel_store
    from soclens.events import cache_item_state as cache_item_state
    from soclens.events import cache_store as cache_store
    from soclens.events import cache_timeframes as cache_timeframes
    from soclens.events import filters as filters
    from soclens.events import normalizers as normalizers
    from soclens.events import note_utils as note_utils
    from soclens.events import ocsf as ocsf
    from soclens.events import triage_queue as triage_queue
    from soclens.events.ai_panel_store import (
        _STORE_LOCKS as _STORE_LOCKS,
    )
    from soclens.events.ai_panel_store import (
        _STORE_LOCKS_GUARD as _STORE_LOCKS_GUARD,
    )
    from soclens.events.ai_panel_store import (
        EventAIPanelEntry as EventAIPanelEntry,
    )
    from soclens.events.ai_panel_store import (
        EventAIStore as EventAIStore,
    )
    from soclens.events.ai_panel_store import (
        _atomic_write_text as _atomic_write_text,
    )
    from soclens.events.ai_panel_store import (
        _get_store_lock as _get_store_lock,
    )
    from soclens.events.ai_panel_store import (
        _resolve_store_path as _resolve_store_path,
    )
    from soclens.events.ai_panel_store import (
        _sanitize_list_of_mappings as _sanitize_list_of_mappings,
    )
    from soclens.events.ai_panel_store import (
        _sanitize_thinking_steps as _sanitize_thinking_steps,
    )
    from soclens.events.cache_item_state import (
        _EMPTY_STATE_TOKENS as _EMPTY_STATE_TOKENS,
    )
    from soclens.events.cache_item_state import (
        _STATUS_LABELS_BY_TOKEN as _STATUS_LABELS_BY_TOKEN,
    )
    from soclens.events.cache_item_state import (
        CLOSED_ALERT_STATUS_TOKENS as CLOSED_ALERT_STATUS_TOKENS,
    )
    from soclens.events.cache_item_state import (
        IN_PROGRESS_ALERT_STATUS_TOKENS as IN_PROGRESS_ALERT_STATUS_TOKENS,
    )
    from soclens.events.cache_item_state import (
        _clean_assignee_token as _clean_assignee_token,
    )
    from soclens.events.cache_item_state import (
        _infer_cached_source_kind as _infer_cached_source_kind,
    )
    from soclens.events.cache_item_state import (
        build_cached_item_current_state as build_cached_item_current_state,
    )
    from soclens.events.cache_item_state import (
        build_source_item_states as build_source_item_states,
    )
    from soclens.events.cache_item_state import (
        cached_item_id as cached_item_id,
    )
    from soclens.events.cache_item_state import (
        classify_alert_lifecycle as classify_alert_lifecycle,
    )
    from soclens.events.cache_item_state import (
        item_state_key as item_state_key,
    )
    from soclens.events.cache_item_state import (
        reconcile_details_with_items as reconcile_details_with_items,
    )
    from soclens.events.cache_store import (
        AlertCacheStore as AlertCacheStore,
    )
    from soclens.events.cache_store import (
        _atomic_write_bytes as _atomic_write_bytes,
    )
    from soclens.events.cache_timeframes import (
        _CANONICAL_TF_THRESHOLDS as _CANONICAL_TF_THRESHOLDS,
    )
    from soclens.events.cache_timeframes import (
        _RELATIVE_SECONDS_BY_TF as _RELATIVE_SECONDS_BY_TF,
    )
    from soclens.events.cache_timeframes import (
        _SOURCE_REFRESH_ALIASES as _SOURCE_REFRESH_ALIASES,
    )
    from soclens.events.cache_timeframes import (
        ALL_CACHE_SOURCES as ALL_CACHE_SOURCES,
    )
    from soclens.events.cache_timeframes import (
        CACHE_SOURCE_ES as CACHE_SOURCE_ES,
    )
    from soclens.events.cache_timeframes import (
        CACHE_SOURCE_RF as CACHE_SOURCE_RF,
    )
    from soclens.events.cache_timeframes import (
        CACHE_SOURCE_RF_PLAYBOOK as CACHE_SOURCE_RF_PLAYBOOK,
    )
    from soclens.events.cache_timeframes import (
        CACHE_SOURCE_S1 as CACHE_SOURCE_S1,
    )
    from soclens.events.cache_timeframes import (
        DEFAULT_ALERT_CACHE_REFRESH_SECONDS as DEFAULT_ALERT_CACHE_REFRESH_SECONDS,
    )
    from soclens.events.cache_timeframes import (
        DEFAULT_FAST_POLL_FALLBACK_SECONDS as DEFAULT_FAST_POLL_FALLBACK_SECONDS,
    )
    from soclens.events.cache_timeframes import (
        DEFAULT_SOURCE_FAST_POLL_SECONDS as DEFAULT_SOURCE_FAST_POLL_SECONDS,
    )
    from soclens.events.cache_timeframes import (
        DEFAULT_SOURCE_REFRESH_SECONDS as DEFAULT_SOURCE_REFRESH_SECONDS,
    )
    from soclens.events.cache_timeframes import (
        FAST_POLL_WINDOW_SECONDS as FAST_POLL_WINDOW_SECONDS,
    )
    from soclens.events.cache_timeframes import (
        MAX_ALERT_CACHE_DAYS as MAX_ALERT_CACHE_DAYS,
    )
    from soclens.events.cache_timeframes import (
        MAX_ALERT_CACHE_SECONDS as MAX_ALERT_CACHE_SECONDS,
    )
    from soclens.events.cache_timeframes import (
        MIN_ALERT_CACHE_REFRESH_SECONDS as MIN_ALERT_CACHE_REFRESH_SECONDS,
    )
    from soclens.events.cache_timeframes import (
        MIN_FAST_POLL_SECONDS as MIN_FAST_POLL_SECONDS,
    )
    from soclens.events.cache_timeframes import (
        AlertCacheEntry as AlertCacheEntry,
    )
    from soclens.events.cache_timeframes import (
        _alert_item_epoch as _alert_item_epoch,
    )
    from soclens.events.cache_timeframes import (
        _alert_item_identity as _alert_item_identity,
    )
    from soclens.events.cache_timeframes import (
        _build_item_search_blob as _build_item_search_blob,
    )
    from soclens.events.cache_timeframes import (
        _coerce_interval_map as _coerce_interval_map,
    )
    from soclens.events.cache_timeframes import (
        _comparable_item_signature as _comparable_item_signature,
    )
    from soclens.events.cache_timeframes import (
        _parse_epoch_candidate as _parse_epoch_candidate,
    )
    from soclens.events.cache_timeframes import (
        canonical_timeframe_for_seconds as canonical_timeframe_for_seconds,
    )
    from soclens.events.cache_timeframes import (
        compute_delta_changes as compute_delta_changes,
    )
    from soclens.events.cache_timeframes import (
        entry_covered_seconds as entry_covered_seconds,
    )
    from soclens.events.cache_timeframes import (
        entry_covered_timeframe as entry_covered_timeframe,
    )
    from soclens.events.cache_timeframes import (
        entry_covers_timeframe as entry_covers_timeframe,
    )
    from soclens.events.cache_timeframes import (
        filter_items_within_max_age as filter_items_within_max_age,
    )
    from soclens.events.cache_timeframes import (
        format_cache_age as format_cache_age,
    )
    from soclens.events.cache_timeframes import (
        get_alert_cache_refresh_seconds as get_alert_cache_refresh_seconds,
    )
    from soclens.events.cache_timeframes import (
        get_source_fast_poll_seconds as get_source_fast_poll_seconds,
    )
    from soclens.events.cache_timeframes import (
        get_source_refresh_seconds as get_source_refresh_seconds,
    )
    from soclens.events.cache_timeframes import (
        is_uncacheable_beyond_30d as is_uncacheable_beyond_30d,
    )
    from soclens.events.cache_timeframes import (
        merge_covered_range as merge_covered_range,
    )
    from soclens.events.cache_timeframes import (
        merge_delta_items as merge_delta_items,
    )
    from soclens.events.cache_timeframes import (
        normalize_covered_ranges as normalize_covered_ranges,
    )
    from soclens.events.cache_timeframes import (
        timeframe_window_seconds as timeframe_window_seconds,
    )
    from soclens.events.normalizers import (
        _BINARY_METADATA_KEYS as _BINARY_METADATA_KEYS,
    )
    from soclens.events.normalizers import (
        _MAX_METADATA_LIST_ITEMS as _MAX_METADATA_LIST_ITEMS,
    )
    from soclens.events.normalizers import (
        _MAX_METADATA_STR_LEN as _MAX_METADATA_STR_LEN,
    )
    from soclens.events.normalizers import (
        _S1_MISSING_SENTINELS as _S1_MISSING_SENTINELS,
    )
    from soclens.events.normalizers import (
        _UNTRUSTED_CLOSE_RE as _UNTRUSTED_CLOSE_RE,
    )
    from soclens.events.normalizers import (
        VALID_EVENT_SOURCE_KINDS as VALID_EVENT_SOURCE_KINDS,
    )
    from soclens.events.normalizers import (
        EventSourceKind as EventSourceKind,
    )
    from soclens.events.normalizers import (
        UniqueEvent as UniqueEvent,
    )
    from soclens.events.normalizers import (
        _as_list as _as_list,
    )
    from soclens.events.normalizers import (
        _as_mapping as _as_mapping,
    )
    from soclens.events.normalizers import (
        _bounded_str_list as _bounded_str_list,
    )
    from soclens.events.normalizers import (
        _clean_s1_site_field as _clean_s1_site_field,
    )
    from soclens.events.normalizers import (
        _escape_key_segment as _escape_key_segment,
    )
    from soclens.events.normalizers import (
        _extract_rf_alert as _extract_rf_alert,
    )
    from soclens.events.normalizers import (
        _extract_rf_alert_entities as _extract_rf_alert_entities,
    )
    from soclens.events.normalizers import (
        _extract_rf_playbook as _extract_rf_playbook,
    )
    from soclens.events.normalizers import (
        _extract_s1_cloud_alert as _extract_s1_cloud_alert,
    )
    from soclens.events.normalizers import (
        _extract_s1_site_metadata as _extract_s1_site_metadata,
    )
    from soclens.events.normalizers import (
        _extract_s1_threat as _extract_s1_threat,
    )
    from soclens.events.normalizers import (
        _extract_splunk_es as _extract_splunk_es,
    )
    from soclens.events.normalizers import (
        _first_str as _first_str,
    )
    from soclens.events.normalizers import (
        _normalize_scope as _normalize_scope,
    )
    from soclens.events.normalizers import (
        _redact_text as _redact_text,
    )
    from soclens.events.normalizers import (
        _resolve_splunk_es_scope as _resolve_splunk_es_scope,
    )
    from soclens.events.normalizers import (
        _sanitize_metadata as _sanitize_metadata,
    )
    from soclens.events.normalizers import (
        _sanitize_value as _sanitize_value,
    )
    from soclens.events.normalizers import (
        _utc_now_iso as _utc_now_iso,
    )
    from soclens.events.normalizers import (
        infer_s1_source_kind as infer_s1_source_kind,
    )
    from soclens.events.normalizers import (
        make_event_key as make_event_key,
    )
    from soclens.events.normalizers import (
        normalize_unique_event as normalize_unique_event,
    )
    from soclens.events.triage_queue import (
        CACHE_SOURCE_TO_EVENT_KIND as CACHE_SOURCE_TO_EVENT_KIND,
    )
    from soclens.events.triage_queue import (
        DEFAULT_BACKGROUND_TRIAGE_QUESTION as DEFAULT_BACKGROUND_TRIAGE_QUESTION,
    )
    from soclens.events.triage_queue import (
        BackgroundTriageQueue as BackgroundTriageQueue,
    )
    from soclens.events.triage_queue import (
        normalize_cache_batch as normalize_cache_batch,
    )

_LAZY_SUBMODULES = frozenset(
    {
        "ai_panel_store",
        "cache_item_state",
        "cache_store",
        "cache_timeframes",
        "filters",
        "normalizers",
        "note_utils",
        "ocsf",
        "triage_queue",
    }
)

_EXPORTS: dict[str, str] = {
    "_STORE_LOCKS": "ai_panel_store",
    "_STORE_LOCKS_GUARD": "ai_panel_store",
    "EventAIPanelEntry": "ai_panel_store",
    "EventAIStore": "ai_panel_store",
    "_atomic_write_text": "ai_panel_store",
    "_get_store_lock": "ai_panel_store",
    "_resolve_store_path": "ai_panel_store",
    "_sanitize_list_of_mappings": "ai_panel_store",
    "_sanitize_thinking_steps": "ai_panel_store",
    "_EMPTY_STATE_TOKENS": "cache_item_state",
    "_STATUS_LABELS_BY_TOKEN": "cache_item_state",
    "CLOSED_ALERT_STATUS_TOKENS": "cache_item_state",
    "IN_PROGRESS_ALERT_STATUS_TOKENS": "cache_item_state",
    "_clean_assignee_token": "cache_item_state",
    "_infer_cached_source_kind": "cache_item_state",
    "build_cached_item_current_state": "cache_item_state",
    "build_source_item_states": "cache_item_state",
    "cached_item_id": "cache_item_state",
    "classify_alert_lifecycle": "cache_item_state",
    "item_state_key": "cache_item_state",
    "reconcile_details_with_items": "cache_item_state",
    "AlertCacheStore": "cache_store",
    "_atomic_write_bytes": "cache_store",
    "_CANONICAL_TF_THRESHOLDS": "cache_timeframes",
    "_RELATIVE_SECONDS_BY_TF": "cache_timeframes",
    "_SOURCE_REFRESH_ALIASES": "cache_timeframes",
    "ALL_CACHE_SOURCES": "cache_timeframes",
    "CACHE_SOURCE_ES": "cache_timeframes",
    "CACHE_SOURCE_RF": "cache_timeframes",
    "CACHE_SOURCE_RF_PLAYBOOK": "cache_timeframes",
    "CACHE_SOURCE_S1": "cache_timeframes",
    "DEFAULT_ALERT_CACHE_REFRESH_SECONDS": "cache_timeframes",
    "DEFAULT_FAST_POLL_FALLBACK_SECONDS": "cache_timeframes",
    "DEFAULT_SOURCE_FAST_POLL_SECONDS": "cache_timeframes",
    "DEFAULT_SOURCE_REFRESH_SECONDS": "cache_timeframes",
    "FAST_POLL_WINDOW_SECONDS": "cache_timeframes",
    "MAX_ALERT_CACHE_DAYS": "cache_timeframes",
    "MAX_ALERT_CACHE_SECONDS": "cache_timeframes",
    "MIN_ALERT_CACHE_REFRESH_SECONDS": "cache_timeframes",
    "MIN_FAST_POLL_SECONDS": "cache_timeframes",
    "AlertCacheEntry": "cache_timeframes",
    "_alert_item_epoch": "cache_timeframes",
    "_alert_item_identity": "cache_timeframes",
    "_build_item_search_blob": "cache_timeframes",
    "_coerce_interval_map": "cache_timeframes",
    "_comparable_item_signature": "cache_timeframes",
    "_parse_epoch_candidate": "cache_timeframes",
    "canonical_timeframe_for_seconds": "cache_timeframes",
    "compute_delta_changes": "cache_timeframes",
    "entry_covered_seconds": "cache_timeframes",
    "entry_covered_timeframe": "cache_timeframes",
    "entry_covers_timeframe": "cache_timeframes",
    "filter_items_within_max_age": "cache_timeframes",
    "format_cache_age": "cache_timeframes",
    "get_alert_cache_refresh_seconds": "cache_timeframes",
    "get_source_fast_poll_seconds": "cache_timeframes",
    "get_source_refresh_seconds": "cache_timeframes",
    "is_uncacheable_beyond_30d": "cache_timeframes",
    "merge_covered_range": "cache_timeframes",
    "merge_delta_items": "cache_timeframes",
    "normalize_covered_ranges": "cache_timeframes",
    "timeframe_window_seconds": "cache_timeframes",
    "_BINARY_METADATA_KEYS": "normalizers",
    "_MAX_METADATA_LIST_ITEMS": "normalizers",
    "_MAX_METADATA_STR_LEN": "normalizers",
    "_S1_MISSING_SENTINELS": "normalizers",
    "_UNTRUSTED_CLOSE_RE": "normalizers",
    "VALID_EVENT_SOURCE_KINDS": "normalizers",
    "EventSourceKind": "normalizers",
    "UniqueEvent": "normalizers",
    "_as_list": "normalizers",
    "_as_mapping": "normalizers",
    "_bounded_str_list": "normalizers",
    "_clean_s1_site_field": "normalizers",
    "_escape_key_segment": "normalizers",
    "_extract_rf_alert": "normalizers",
    "_extract_rf_alert_entities": "normalizers",
    "_extract_rf_playbook": "normalizers",
    "_extract_s1_cloud_alert": "normalizers",
    "_extract_s1_site_metadata": "normalizers",
    "_extract_s1_threat": "normalizers",
    "_extract_splunk_es": "normalizers",
    "_first_str": "normalizers",
    "_normalize_scope": "normalizers",
    "_redact_text": "normalizers",
    "_resolve_splunk_es_scope": "normalizers",
    "_sanitize_metadata": "normalizers",
    "_sanitize_value": "normalizers",
    "_utc_now_iso": "normalizers",
    "infer_s1_source_kind": "normalizers",
    "make_event_key": "normalizers",
    "normalize_unique_event": "normalizers",
    "CACHE_SOURCE_TO_EVENT_KIND": "triage_queue",
    "DEFAULT_BACKGROUND_TRIAGE_QUESTION": "triage_queue",
    "BackgroundTriageQueue": "triage_queue",
    "normalize_cache_batch": "triage_queue",
}

__all__ = [*sorted(_LAZY_SUBMODULES), *sorted(_EXPORTS)]


def __getattr__(name: str) -> Any:
    if name in _LAZY_SUBMODULES:
        mod = importlib.import_module(f".{name}", __name__)
        globals()[name] = mod
        return mod
    sub = _EXPORTS.get(name)
    if sub is not None:
        mod = importlib.import_module(f".{sub}", __name__)
        val = getattr(mod, name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return list(__all__)
