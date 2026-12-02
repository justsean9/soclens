"""Backwards-compatible facade for unique event tracking, AI panel store, and triage queue.

Canonical implementation lives in ``soclens.events``.
"""

from __future__ import annotations

from soclens.events import (
    _BINARY_METADATA_KEYS as _BINARY_METADATA_KEYS,
)
from soclens.events import (
    _MAX_METADATA_LIST_ITEMS as _MAX_METADATA_LIST_ITEMS,
)
from soclens.events import (
    _MAX_METADATA_STR_LEN as _MAX_METADATA_STR_LEN,
)
from soclens.events import (
    _S1_MISSING_SENTINELS as _S1_MISSING_SENTINELS,
)
from soclens.events import (
    _STORE_LOCKS as _STORE_LOCKS,
)
from soclens.events import (
    _STORE_LOCKS_GUARD as _STORE_LOCKS_GUARD,
)
from soclens.events import (
    _UNTRUSTED_CLOSE_RE as _UNTRUSTED_CLOSE_RE,
)
from soclens.events import (
    CACHE_SOURCE_TO_EVENT_KIND,
    DEFAULT_BACKGROUND_TRIAGE_QUESTION,
    VALID_EVENT_SOURCE_KINDS,
    BackgroundTriageQueue,
    EventAIPanelEntry,
    EventAIStore,
    EventSourceKind,
    UniqueEvent,
    infer_s1_source_kind,
    make_event_key,
    normalize_cache_batch,
    normalize_unique_event,
)
from soclens.events import (
    InvestigationResult as InvestigationResult,
)
from soclens.events import (
    _as_list as _as_list,
)
from soclens.events import (
    _as_mapping as _as_mapping,
)
from soclens.events import (
    _atomic_write_text as _atomic_write_text,
)
from soclens.events import (
    _bounded_str_list as _bounded_str_list,
)
from soclens.events import (
    _clean_s1_site_field as _clean_s1_site_field,
)
from soclens.events import (
    _escape_key_segment as _escape_key_segment,
)
from soclens.events import (
    _extract_rf_alert as _extract_rf_alert,
)
from soclens.events import (
    _extract_rf_alert_entities as _extract_rf_alert_entities,
)
from soclens.events import (
    _extract_rf_playbook as _extract_rf_playbook,
)
from soclens.events import (
    _extract_s1_cloud_alert as _extract_s1_cloud_alert,
)
from soclens.events import (
    _extract_s1_site_metadata as _extract_s1_site_metadata,
)
from soclens.events import (
    _extract_s1_threat as _extract_s1_threat,
)
from soclens.events import (
    _extract_splunk_es as _extract_splunk_es,
)
from soclens.events import (
    _first_str as _first_str,
)
from soclens.events import (
    _get_store_lock as _get_store_lock,
)
from soclens.events import (
    _normalize_scope as _normalize_scope,
)
from soclens.events import (
    _redact_text as _redact_text,
)
from soclens.events import (
    _resolve_splunk_es_scope as _resolve_splunk_es_scope,
)
from soclens.events import (
    _resolve_store_path as _resolve_store_path,
)
from soclens.events import (
    _sanitize_list_of_mappings as _sanitize_list_of_mappings,
)
from soclens.events import (
    _sanitize_metadata as _sanitize_metadata,
)
from soclens.events import (
    _sanitize_thinking_steps as _sanitize_thinking_steps,
)
from soclens.events import (
    _sanitize_value as _sanitize_value,
)
from soclens.events import (
    _utc_now_iso as _utc_now_iso,
)

__all__ = [
    "BackgroundTriageQueue",
    "CACHE_SOURCE_TO_EVENT_KIND",
    "DEFAULT_BACKGROUND_TRIAGE_QUESTION",
    "EventAIPanelEntry",
    "EventAIStore",
    "EventSourceKind",
    "UniqueEvent",
    "VALID_EVENT_SOURCE_KINDS",
    "infer_s1_source_kind",
    "make_event_key",
    "normalize_cache_batch",
    "normalize_unique_event",
]
