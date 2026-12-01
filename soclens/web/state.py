"""Process-scoped runtime state container for the SOCLens Web backend."""

from __future__ import annotations

import contextlib
import copy
import functools
import hashlib
import inspect
import json
import logging
import math
import os
import re
import socket
import threading
import time
import uuid
import weakref
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from soclens import __version__
from soclens.agent_audit import AuditLogStore
from soclens.agent_learning import SOCLearningManager
from soclens.agent_orchestrator import SocAgentOrchestrator
from soclens.agent_policy import AIPolicyConfig, AIPolicyStore
from soclens.agent_tools import ReadOnlyToolRegistry, build_default_readonly_registry
from soclens.alert_cache import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
    FAST_POLL_WINDOW_SECONDS,
    MAX_ALERT_CACHE_DAYS,
    MAX_ALERT_CACHE_SECONDS,
    AlertCacheStore,
    build_cached_item_current_state,
    build_source_item_states,
    cached_item_id,
    canonical_timeframe_for_seconds,
    compute_delta_changes,
    entry_covered_seconds,
    entry_covered_timeframe,
    entry_covers_timeframe,
    filter_items_within_max_age,
    get_source_fast_poll_seconds,
    get_source_refresh_seconds,
    is_uncacheable_beyond_30d,
    item_state_key,
    merge_covered_range,
    merge_delta_items,
    reconcile_details_with_items,
    timeframe_window_seconds,
)
from soclens.api_access import (
    ApiAccessRegistry,
    credential_fingerprint,
    is_permanent_access_denial,
)
from soclens.client import RecordedFutureClient, RecordedFutureError
from soclens.config import (
    ConfigurationError,
    OSINTConfig,
    SentinelOneConfig,
    SplunkConfig,
    _normalize_llm_provider,
    get_database_config,
    get_local_llm_config,
    get_osint_config,
    get_rf_base_url,
    get_rf_sandbox_token,
    get_rf_token,
    get_rf_token_instances,
    get_rf_verify_ssl,
    get_sentinelone_config,
    get_sentinelone_instances,
    get_splunk_config,
    get_splunk_instances,
    is_global_insecure_ssl,
    normalize_llm_model_name,
    suppress_insecure_ssl_warnings,
)
from soclens.event_tracker import (
    BackgroundTriageQueue,
    EventAIStore,
    InvestigationResult,
    UniqueEvent,
    infer_s1_source_kind,
    normalize_unique_event,
)
from soclens.filters import (
    build_alerts_v3_triggered_param,
    build_playbook_date_range,
    compute_timeframe_bounds,
)
from soclens.llm import LocalLLMClient, discover_available_ai_models
from soclens.logging_bridge import AppLogHandler, AppLogStore, LogEntry
from soclens.mock_api import MockAPIManager
from soclens.note_utils import extract_item_notes, merge_normalized_notes, summarize_notes
from soclens.osint import OSINTClient
from soclens.s1_site_mapper import S1SiteResolver
from soclens.sentinelone import SentinelOneClient
from soclens.settings import (
    LLM_PROVIDER_CHOICES,
    clear_session_overrides,
    clear_unlocked_keys,
    get_effective_setting,
    is_settings_locked,
)
from soclens.splunk import SplunkClient
from soclens.splunk_es import (
    MC_DISPOSITIONS,
    MC_FINDING_STATUSES,
    NOTABLE_STATUS_LABELS,
    NOTABLE_STATUS_MAP,
    SPLUNK_ES_APP,
    SplunkESClient,
    compute_es_earliest_for_items,
    extract_es_finding_rows,
)
from soclens.storage import DatabaseConfig, StorageManager, _sanitize_db_error
from soclens.web.security import (
    WebAuthManager,
    get_request_user_scope,
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.sse import SSEEventBus

logger = logging.getLogger("soclens.web")

_QUEUE_TF_ALIASES: dict[str, str] = {
    "5m": "last_5m",
    "-5m": "last_5m",
    "last_5m": "last_5m",
    "15m": "last_15m",
    "-15m": "last_15m",
    "last_15m": "last_15m",
    "1h": "last_1h",
    "-1h": "last_1h",
    "last_1h": "last_1h",
    "4h": "last_4h",
    "-4h": "last_4h",
    "last_4h": "last_4h",
    "24h": "last_24h",
    "-24h": "last_24h",
    "last_24h": "last_24h",
    "48h": "last_48h",
    "-48h": "last_48h",
    "last_48h": "last_48h",
    "7d": "last_7d",
    "-7d": "last_7d",
    "last_7d": "last_7d",
    "14d": "last_14d",
    "-14d": "last_14d",
    "last_14d": "last_14d",
    "30d": "last_30d",
    "-30d": "last_30d",
    "last_30d": "last_30d",
    "60d": "last_60d",
    "-60d": "last_60d",
    "last_60d": "last_60d",
    "90d": "last_90d",
    "-90d": "last_90d",
    "last_90d": "last_90d",
    "older_7d": "older_7d",
    "older_14d": "older_14d",
    "older_30d": "older_30d",
    "older_60d": "older_60d",
    "older_90d": "older_90d",
    "any": "any",
    "all": "any",
    "all_time": "any",
    "0": "any",
    "custom": "custom",
}

_ES_REL_EARLIEST: dict[str, str] = {
    "last_5m": "-5m",
    "last_15m": "-15m",
    "last_1h": "-1h",
    "last_4h": "-4h",
    "last_24h": "-24h",
    "last_48h": "-48h",
    "last_7d": "-7d",
    "last_14d": "-14d",
    "last_30d": "-30d",
    "last_60d": "-60d",
    "last_90d": "-90d",
    "any": "0",
}


def resolve_queue_timeframe(
    timeframe: str | None = None,
    *,
    date_from: str = "",
    date_to: str = "",
) -> tuple[str, str, str, str]:
    """Normalize Queue timeframe inputs to ``(canon_tf, cache_key, date_from, date_to)``."""
    clean_from = str(date_from or "").strip()
    clean_to = str(date_to or "").strip()
    raw = str(timeframe or "").strip().lower()
    if not raw and (clean_from or clean_to):
        canon_tf = "custom"
    else:
        canon_tf = _QUEUE_TF_ALIASES.get(raw, "last_24h")
    if canon_tf == "custom":
        if not clean_from and not clean_to:
            canon_tf = "last_24h"
        else:
            return canon_tf, f"custom:{clean_from}:{clean_to}", clean_from, clean_to
    return canon_tf, canon_tf, "", ""


def _es_earliest_latest(
    canon_tf: str,
    *,
    date_from: str = "",
    date_to: str = "",
) -> tuple[str, str]:
    """Translate a canonical Queue timeframe into Splunk ES ``(earliest, latest)`` params."""
    rel = _ES_REL_EARLIEST.get(canon_tf)
    if rel is not None:
        return rel, "now"
    start_dt, end_dt = compute_timeframe_bounds(
        canon_tf, date_from=date_from, date_to=date_to
    )
    earliest = str(int(start_dt.timestamp())) if start_dt is not None else "0"
    latest = str(int(end_dt.timestamp())) if end_dt is not None else "now"
    return earliest, latest


def _get_session_override_obj(session_state: Any, key: str) -> Any:
    if session_state is None:
        return None
    if isinstance(session_state, dict):
        return session_state.get(key)
    return getattr(session_state, key, None)


_ES_CLOSING_SCHEMA_TTL_SECONDS = 300.0
_WIRE_PREVIEW_MAX_CHARS = 2000
_PRELOAD_SOURCES_DEFAULT: tuple[str, ...] = (
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_ES,
    CACHE_SOURCE_S1,
)


def _accepts_kwarg(fn: Any, kwarg: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD or param.name == kwarg:
            return True
    return False


def _prebound_wire_value(
    value: Any,
    *,
    max_raw_chars: int = 8192,
    max_depth: int = 4,
    max_items: int = 32,
) -> tuple[Any, bool]:
    budget = [max(256, int(max_raw_chars))]
    truncated = False

    def _walk(node: Any, depth: int) -> Any:
        nonlocal truncated
        if node is None or isinstance(node, (bool, int, float)):
            return node
        if isinstance(node, str):
            cap = max(64, budget[0])
            if len(node) > cap:
                truncated = True
                budget[0] = 0
                return node[:cap]
            budget[0] = max(0, budget[0] - len(node))
            return node
        if isinstance(node, (bytes, bytearray)):
            cap = max(64, budget[0])
            raw_slice = bytes(node[:cap])
            if len(node) > cap:
                truncated = True
                budget[0] = 0
            else:
                budget[0] = max(0, budget[0] - len(raw_slice))
            return raw_slice.decode("utf-8", errors="replace")
        if depth >= max_depth:
            truncated = True
            return "...[truncated]"
        if isinstance(node, Mapping):
            out_dict: dict[str, Any] = {}
            for idx, (raw_k, raw_v) in enumerate(node.items()):
                if idx >= max_items or budget[0] <= 0:
                    truncated = True
                    break
                k_str = str(raw_k)
                if len(k_str) > 256:
                    k_str = k_str[:256]
                    truncated = True
                budget[0] = max(0, budget[0] - len(k_str))
                out_dict[k_str] = _walk(raw_v, depth + 1)
            return out_dict
        if isinstance(node, Sequence) and not isinstance(node, (str, bytes, bytearray)):
            out_list: list[Any] = []
            for idx, item in enumerate(node):
                if idx >= max_items or budget[0] <= 0:
                    truncated = True
                    break
                out_list.append(_walk(item, depth + 1))
            return out_list
        text = str(node)
        cap = max(64, budget[0])
        if len(text) > cap:
            truncated = True
            budget[0] = 0
            return text[:cap]
        budget[0] = max(0, budget[0] - len(text))
        return text

    return _walk(value, 0), truncated


def _bounded_wire_preview(value: Any, max_chars: int = _WIRE_PREVIEW_MAX_CHARS) -> Any:
    if value is None:
        return None
    prebounded, pre_truncated = _prebound_wire_value(
        value, max_raw_chars=max(max_chars * 4, 8192), max_depth=4, max_items=32
    )
    safe = redact_web_payload(prebounded)
    if isinstance(safe, str):
        return (
            safe[:max_chars]
            + ("...[truncated]" if len(safe) > max_chars or pre_truncated else "")
        )
    try:
        dumped = json.dumps(safe, ensure_ascii=False, default=str)
    except Exception:
        dumped = str(safe)
    if len(dumped) > max_chars or pre_truncated:
        return dumped[:max_chars] + "...[truncated]"
    return safe


def _normalize_wire_path(raw_path: Any) -> str:
    text = str(raw_path or "").strip()
    if not text:
        return "/"
    if text.lower().startswith(("http://", "https://")):
        parts = urlsplit(text)
        base = parts.path or "/"
        if parts.query:
            return f"{base}?{parts.query}"
        return base
    return text


def _has_concrete_request(obj: Any) -> bool:
    if obj is None:
        return False
    obj_dict = getattr(obj, "__dict__", None)
    if isinstance(obj_dict, dict) and "_request" in obj_dict:
        return callable(obj_dict["_request"])
    for cls in type(obj).__mro__:
        if "_request" in cls.__dict__:
            return callable(getattr(obj, "_request", None))
    return False


def _detach_runtime_log_handler(
    log_store: AppLogStore,
    attached_logger: logging.Logger,
    log_handler: AppLogHandler,
    *,
    saved_logger_level: int | None = None,
    clear_file_sink: bool = False,
) -> None:
    """Idempotently detach the runtime AppLogHandler and clear its file sink."""
    try:
        if clear_file_sink:
            log_store.set_file_sink(None)
        log_store.set_on_entry(None)
        attached_logger.removeHandler(log_handler)
        log_handler.close()
        if (
            saved_logger_level is not None
            and attached_logger.level == logging.DEBUG
            and not any(isinstance(h, AppLogHandler) for h in attached_logger.handlers)
        ):
            attached_logger.setLevel(saved_logger_level)
    except Exception:
        pass


def _describe_db_target(cfg: DatabaseConfig) -> str:
    """Return a credential-free human summary of the target database."""
    dialect = cfg.effective_dialect()
    if dialect == "sqlite":
        if cfg.sqlite_path is None or str(cfg.sqlite_path) == ":memory:":
            return "sqlite (:memory:)"
        return f"sqlite ({Path(cfg.sqlite_path).name})"
    if cfg.host:
        port_part = f":{cfg.port}" if cfg.port else ""
        db_part = f"/{cfg.database}" if cfg.database else ""
        return f"{dialect} ({cfg.host}{port_part}{db_part})"
    if cfg.dsn:
        try:
            from sqlalchemy.engine import make_url

            parsed = make_url(cfg.dsn)
            host = parsed.host or "localhost"
            port_part = f":{parsed.port}" if parsed.port else ""
            db_part = f"/{parsed.database}" if parsed.database else ""
            return f"{dialect} ({host}{port_part}{db_part})"
        except Exception:
            pass
    return dialect


def _log_source_fetch_start(
    source: str,
    query_tf: str,
    instance_count: int,
    *,
    is_fast_poll: bool,
) -> None:
    log_fn = logger.debug if is_fast_poll else logger.info
    verb = "Fast-polling" if is_fast_poll else "Fetching"
    log_fn("%s %s (%s) from %d configured instance(s)...", verb, source, query_tf, instance_count)


def _release_runtime_resources(
    shutdown_event: threading.Event,
    brand_watch_stop_event: threading.Event,
    sse_bus: SSEEventBus,
    log_store: AppLogStore,
    attached_logger: logging.Logger,
    log_handler: AppLogHandler,
    background_triage_queue: BackgroundTriageQueue,
    auth_manager: WebAuthManager,
    storage: StorageManager,
    *,
    saved_logger_level: int | None = None,
    clear_file_sink: bool = False,
    preload_lock: threading.Lock | None = None,
    preload_threads: dict[str, threading.Thread] | None = None,
    fast_poll_threads: dict[str, threading.Thread] | None = None,
    live_sync_stop_event: threading.Event | None = None,
    mock_api_manager: MockAPIManager | None = None,
) -> None:
    """Idempotently detach logger handlers and dispose runtime resources."""
    shutdown_event.set()
    brand_watch_stop_event.set()
    if live_sync_stop_event is not None:
        live_sync_stop_event.set()
    if mock_api_manager is not None:
        try:
            mock_api_manager.cleanup()
        except Exception:
            pass
    if preload_lock is not None and (preload_threads is not None or fast_poll_threads is not None):
        try:
            threads: list[threading.Thread] = []
            with preload_lock:
                if preload_threads is not None:
                    threads.extend(preload_threads.values())
                    preload_threads.clear()
                if fast_poll_threads is not None:
                    threads.extend(fast_poll_threads.values())
                    fast_poll_threads.clear()
            for th in threads:
                if th.is_alive():
                    th.join(timeout=2.0)
        except Exception:
            pass
    try:
        sse_bus.close_all()
    except Exception:
        pass
    _detach_runtime_log_handler(
        log_store,
        attached_logger,
        log_handler,
        saved_logger_level=saved_logger_level,
        clear_file_sink=clear_file_sink,
    )
    try:
        background_triage_queue.stop(timeout=2.0)
    except Exception:
        pass
    try:
        auth_manager.clear_sessions()
    except Exception:
        pass
    try:
        storage.dispose()
    except Exception:
        pass


def _sync_watch_iteration_sleep(stop_evt: threading.Event, seconds: float) -> bool:
    return stop_evt.wait(timeout=max(0.1, seconds))


def _poll_live_sync_step(
    rt_ref: weakref.ref[WebRuntimeState],
    watch_state: dict[str, Any],
) -> tuple[bool, float]:
    """Execute one DB change-detection iteration without holding a runtime ref across sleeps."""
    rt = rt_ref()
    if rt is None or rt.shutdown_event.is_set() or rt._live_sync_stop_event.is_set():
        return True, 0.0
    if rt.sse_bus.subscriber_count() <= 0 and not rt.headless_backend:
        return True, 0.0
    if rt.storage_error is not None:
        return False, 1.0

    try:
        viewer_id = str(rt.get_analyst_identity().get("analyst_id") or "").strip()
        if viewer_id.lower() != str(watch_state.get("prev_viewer") or "").lower():
            watch_state["prev_snap"] = None
            watch_state["prev_viewer"] = viewer_id
        snap = rt.storage.get_live_sync_watermark(viewer_id=viewer_id)
    except Exception:
        return False, 1.5

    prev_snap = watch_state.get("prev_snap")
    if prev_snap is None:
        watch_state["prev_snap"] = snap
        cur_snaps = snap.get("alert_snapshots", {})
        stale_sources: list[str] = []
        for src, sig in cur_snaps.items():
            sig_tf = str(sig[0] or "last_24h") if isinstance(sig, (list, tuple)) and len(sig) >= 2 else "last_24h"
            sig_fetched = float(sig[1] or 0.0) if isinstance(sig, (list, tuple)) and len(sig) >= 2 else 0.0
            local_entry = rt.alert_cache.get(src)
            if (
                local_entry is None
                or sig_fetched > (local_entry.fetched_at + 1e-6)
                or (sig_tf != local_entry.timeframe and sig_fetched >= local_entry.fetched_at)
            ):
                stale_sources.append(src)
        if stale_sources:
            rt._sync_hydrate_from_storage(stale_sources, emit_sse=True)
        cur_leases = snap.get("sync_leases", {})
        if cur_leases:
            rt.sse_bus.publish(
                "sync_status",
                {"leases": list(cur_leases.values()), "source": "db_sync"},
            )
        live_by_scope: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        for st in snap.get("live_states", {}).values():
            sk = (
                str(st.get("scope_type") or ""),
                str(st.get("scope_id") or ""),
                str(st.get("sub_id") or ""),
            )
            live_by_scope.setdefault(sk, []).append(st)
        for (st_type, st_id, sub_id), states in live_by_scope.items():
            rt.sse_bus.publish(
                "chat_live_state",
                redact_web_payload(
                    {
                        "scope_type": st_type,
                        "scope_id": st_id,
                        "sub_id": sub_id,
                        "states": states,
                        "source": "db_sync",
                    }
                ),
            )
    else:
        prev_threads = prev_snap.get("threads", {})
        cur_threads = snap.get("threads", {})
        for tid, sig in cur_threads.items():
            if prev_threads.get(tid) != sig:
                rt.sse_bus.publish(
                    "freeform_thread_updated",
                    redact_web_payload({"thread_id": tid, "action": "sync", "source": "db_sync"}),
                )
        for tid in prev_threads:
            if tid not in cur_threads:
                rt.sse_bus.publish(
                    "freeform_thread_updated",
                    redact_web_payload({"thread_id": tid, "action": "removed", "source": "db_sync"}),
                )

        prev_qc = prev_snap.get("queue_chats", {})
        cur_qc = snap.get("queue_chats", {})
        changed_ev_chats: set[tuple[str, str]] = set()
        for qkey, sig in cur_qc.items():
            if prev_qc.get(qkey) != sig:
                ev_k = str(sig[0]) if len(sig) >= 2 else ""
                cid = str(sig[1]) if len(sig) >= 4 else str(qkey)
                changed_ev_chats.add((ev_k, cid))
        for qkey, sig in prev_qc.items():
            if qkey not in cur_qc:
                ev_k = str(sig[0]) if len(sig) >= 2 else ""
                cid = str(sig[1]) if len(sig) >= 4 else str(qkey)
                changed_ev_chats.add((ev_k, cid))
        for ev_k, cid in changed_ev_chats:
            rt.sse_bus.publish(
                "queue_chat_updated",
                redact_web_payload({"event_key": ev_k, "chat_id": cid, "action": "sync", "source": "db_sync"}),
            )

        prev_panels = prev_snap.get("panels", {})
        cur_panels = snap.get("panels", {})
        for ev_k, sig in cur_panels.items():
            if prev_panels.get(ev_k) != sig:
                rt.sse_bus.publish(
                    "triage_update",
                    redact_web_payload({"event_key": ev_k, "source": "db_sync"}),
                )

        if prev_snap.get("ui_branding") != snap.get("ui_branding"):
            rt.sse_bus.publish("status", rt.get_status_payload())

        def _is_local_run_state(st: Mapping[str, Any]) -> bool:
            if str(st.get("kind") or "") != "stream":
                return False
            pl = st.get("payload")
            if not isinstance(pl, Mapping):
                return False
            rid = str(pl.get("run_id") or "").strip()
            return bool(rid and rt.is_local_active_run_id(rid))

        prev_live = prev_snap.get("live_states", {})
        cur_live = snap.get("live_states", {})
        dirty_scopes: set[tuple[str, str, str]] = set()
        for lk, st in cur_live.items():
            old = prev_live.get(lk)
            if (
                old is None
                or old.get("updated_at") != st.get("updated_at")
                or old.get("payload") != st.get("payload")
            ):
                if _is_local_run_state(st):
                    continue
                dirty_scopes.add(
                    (
                        str(st.get("scope_type") or ""),
                        str(st.get("scope_id") or ""),
                        str(st.get("sub_id") or ""),
                    )
                )
        for lk, old in prev_live.items():
            if lk not in cur_live:
                if _is_local_run_state(old):
                    continue
                dirty_scopes.add(
                    (
                        str(old.get("scope_type") or ""),
                        str(old.get("scope_id") or ""),
                        str(old.get("sub_id") or ""),
                    )
                )
        if dirty_scopes:
            grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {
                sk: [] for sk in dirty_scopes
            }
            for st in cur_live.values():
                sk = (
                    str(st.get("scope_type") or ""),
                    str(st.get("scope_id") or ""),
                    str(st.get("sub_id") or ""),
                )
                if sk in grouped:
                    grouped[sk].append(st)
            for (st_type, st_id, sub_id), states in grouped.items():
                rt.sse_bus.publish(
                    "chat_live_state",
                    redact_web_payload(
                        {
                            "scope_type": st_type,
                            "scope_id": st_id,
                            "sub_id": sub_id,
                            "states": states,
                            "source": "db_sync",
                        }
                    ),
                )

        prev_snaps = prev_snap.get("alert_snapshots", {})
        cur_snaps = snap.get("alert_snapshots", {})
        changed_snap_sources = [
            src for src, sig in cur_snaps.items() if prev_snaps.get(src) != sig
        ]
        if changed_snap_sources:
            rt._sync_hydrate_from_storage(changed_snap_sources, emit_sse=True)

        prev_leases = prev_snap.get("sync_leases", {})
        cur_leases = snap.get("sync_leases", {})
        if cur_leases != prev_leases:
            rt.sse_bus.publish(
                "sync_status",
                {"leases": list(cur_leases.values()), "source": "db_sync"},
            )

        def _run_sig_key(sig: Any) -> Any:
            if isinstance(sig, (list, tuple)) and len(sig) >= 6:
                return tuple(sig[:6])
            return sig

        prev_runs = prev_snap.get("ai_runs", {})
        cur_runs = snap.get("ai_runs", {})
        changed_runs: list[tuple[str, Any]] = []
        for r_id, r_sig in cur_runs.items():
            is_cancelling = (
                isinstance(r_sig, (list, tuple))
                and len(r_sig) >= 4
                and str(r_sig[3]) == "cancelling"
            )
            if is_cancelling:
                rt.stop_active_ai_run(str(r_id))
            if _run_sig_key(prev_runs.get(r_id)) != _run_sig_key(r_sig):
                if rt.is_local_active_run_id(str(r_id)) and not is_cancelling:
                    continue
                changed_runs.append((r_id, r_sig))
        for r_id, r_sig in prev_runs.items():
            if r_id not in cur_runs:
                changed_runs.append((r_id, r_sig))
        for r_id, r_sig in changed_runs[:20]:
            rt.sse_bus.publish(
                "ai_run_updated",
                redact_web_payload(
                    {
                        "run_id": r_id,
                        "scope_type": str(r_sig[0]) if isinstance(r_sig, (list, tuple)) and len(r_sig) >= 1 else "",
                        "scope_id": str(r_sig[1]) if isinstance(r_sig, (list, tuple)) and len(r_sig) >= 2 else "",
                        "sub_id": str(r_sig[2]) if isinstance(r_sig, (list, tuple)) and len(r_sig) >= 3 else "",
                        "status": str(r_sig[3]) if isinstance(r_sig, (list, tuple)) and len(r_sig) >= 4 else "",
                        "phase": str(r_sig[4]) if isinstance(r_sig, (list, tuple)) and len(r_sig) >= 5 else "",
                        "active_tool": str(r_sig[5]) if isinstance(r_sig, (list, tuple)) and len(r_sig) >= 6 else "",
                        "is_active": (
                            isinstance(r_sig, (list, tuple))
                            and len(r_sig) >= 4
                            and str(r_sig[3]) in ("queued", "running", "cancelling")
                        ),
                        "source": "db_sync",
                    }
                ),
            )

        watch_state["prev_snap"] = snap

    # Periodic peer heartbeat & dual-schedule background auto-refresh (15m fast poll + 24h refresh)
    now_mono = time.monotonic()
    last_hb = float(watch_state.get("last_heartbeat_mono") or 0.0)
    if (now_mono - last_hb) >= 15.0:
        watch_state["last_heartbeat_mono"] = now_mono
        try:
            ident = rt.get_analyst_identity()
            rt.storage.upsert_sync_peer_heartbeat(
                rt._instance_id,
                holder_id=str(ident.get("analyst_id") or "").strip(),
                workstation_id=str(ident.get("workstation_id") or "").strip(),
                ttl_seconds=45.0,
            )
        except Exception:
            pass

    last_sched = float(watch_state.get("last_schedule_mono") or 0.0)
    if (now_mono - last_sched) >= 5.0:
        watch_state["last_schedule_mono"] = now_mono
        peers: list[dict[str, Any]] = []
        try:
            peers = rt.storage.list_active_sync_peers()
        except Exception:
            peers = []
        try:
            rt._maybe_trigger_fast_poll_refresh(snap, peers=peers)
        except Exception:
            pass
        try:
            rt._maybe_trigger_round_robin_refresh(snap, peers=peers)
        except Exception:
            pass

    has_remote_live = any(
        not _is_local_run_state(st) for st in snap.get("live_states", {}).values()
    )
    return False, (0.65 if has_remote_live else 1.0)


_INSTANCE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
_UI_THEME_ID_RE = re.compile(r"^[a-z0-9-]{1,48}$")


def _current_machine_name() -> str:
    try:
        return (socket.gethostname() or "").strip().lower() or "localhost"
    except OSError:
        return "localhost"


def _resolve_or_create_instance_id(workspace_dir: Path) -> str:
    """Return a persistent instance ID for ``(machine, workspace_dir)`` stored near the workspace."""
    cache_dir = workspace_dir / ".soclens_cache"
    id_file = cache_dir / "instance_identity.json"
    machine = _current_machine_name()
    ws_str = str(workspace_dir.resolve())

    if id_file.is_file():
        try:
            raw = json.loads(id_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                saved_id = str(raw.get("instance_id") or "").strip()
                saved_host = str(raw.get("hostname") or "").strip().lower()
                saved_ws = str(raw.get("workspace_dir") or "").strip()
                if (
                    _INSTANCE_ID_RE.fullmatch(saved_id)
                    and saved_host == machine
                    and saved_ws == ws_str
                ):
                    return saved_id
        except (OSError, ValueError):
            pass

    new_id = uuid.uuid4().hex[:12]
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        id_file.write_text(
            json.dumps(
                {
                    "instance_id": new_id,
                    "hostname": machine,
                    "workspace_dir": ws_str,
                    "created_at": time.time(),
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        with contextlib.suppress(OSError):
            os.chmod(id_file, 0o600)
    except OSError:
        pass
    return new_id


def _rehydrate_startup_settings(workspace_dir: Path) -> None:
    """Rehydrate persisted settings from the user store or a local settings.json near workspace_dir."""
    from soclens import settings as settings_mod
    from soclens.config import hydrate_secrets_from_store

    if (
        not os.environ.get("SOCLENS_SETTINGS_FILE")
        and settings_mod._DEFAULT_SETTINGS_PATH_OVERRIDE is None
    ):
        user_path = settings_mod.get_settings_path()
        if not user_path.is_file():
            for candidate in (
                workspace_dir / ".soclens_cache" / "settings.json",
                workspace_dir / "settings.json",
            ):
                if candidate.is_file():
                    os.environ["SOCLENS_SETTINGS_FILE"] = str(candidate)
                    with contextlib.suppress(Exception):
                        settings_mod.invalidate_settings_cache()
                    break

    with contextlib.suppress(Exception):
        hydrate_secrets_from_store()


class WebRuntimeState:
    """Thread-safe runtime container mirroring ``SocLensApp`` backend stores for ASGI."""

    def __init__(
        self,
        *,
        workspace_dir: Path | str | None = None,
        admin_enabled: bool = False,
        headless_backend: bool | None = None,
        bootstrap_token: str | None = None,
        dry_run: bool = False,
        session_state: Any = None,
    ) -> None:
        self.workspace_dir = (
            Path(workspace_dir).expanduser().resolve()
            if workspace_dir is not None
            else Path.cwd().resolve()
        )
        self.admin_enabled = bool(admin_enabled)
        if headless_backend is None:
            env_hl = str(os.environ.get("SOCLENS_HEADLESS_BACKEND") or "").strip().lower()
            self.headless_backend = env_hl in ("1", "true", "yes", "on")
        else:
            self.headless_backend = bool(headless_backend)
        self.onboarding_completed = False
        self.dry_run = bool(dry_run)
        self.session_state = session_state
        self.auth_manager = WebAuthManager(bootstrap_token=bootstrap_token)
        self._instance_id = _resolve_or_create_instance_id(self.workspace_dir)
        _rehydrate_startup_settings(self.workspace_dir)
        self._live_sync_lock = threading.Lock()
        self._live_sync_stop_event = threading.Event()
        self._live_sync_thread: threading.Thread | None = None
        rt_init_ref = weakref.ref(self)

        def _on_sse_subscribe() -> None:
            rt = rt_init_ref()
            if rt is not None:
                rt.ensure_live_sync_started()

        def _on_sse_empty() -> None:
            rt = rt_init_ref()
            if rt is not None:
                rt.stop_live_sync_if_idle(join_timeout=0.15)

        self.sse_bus = SSEEventBus(on_subscribe=_on_sse_subscribe, on_empty=_on_sse_empty)
        self.shutdown_event = threading.Event()
        self.server_ref: Any = None
        self._lock = threading.RLock()
        self._verify_ssl_override: bool | str | None = None
        self._cleaned_up = False
        self._wire_lock = threading.Lock()
        self.http_wire_buffer: deque[dict[str, Any]] = deque(maxlen=500)
        self._ai_models_cache_lock = threading.Lock()
        self._ai_models_cache: dict[str, dict[str, Any]] = {}
        self._preload_lock = threading.Lock()
        self._preload_inflight: set[str] = set()
        self._preload_status: dict[str, str] = {}
        self._preload_errors: dict[str, dict[str, Any]] = {}
        self._preload_threads: dict[str, threading.Thread] = {}
        self._preload_done_events: dict[str, threading.Event] = {}
        self._live_refresh_lock = threading.Lock()
        self._live_refresh_gen: int = 0
        self._live_refresh_state: dict[str, Any] = {
            "active": False,
            "job_id": 0,
            "timeframe": "last_24h",
            "stage": "idle",
            "stage_label": "",
            "total_sources": 0,
            "completed_sources": 0,
            "recent_ready_sources": 0,
            "sources": {},
        }
        self._fast_poll_inflight: set[str] = set()
        self._fast_poll_threads: dict[str, threading.Thread] = {}
        self._fast_poll_backoff: dict[str, tuple[int, float]] = {}
        self._refresh_backoff: dict[str, tuple[int, float]] = {}
        self._notes_hydrate_lock = threading.Lock()
        self._notes_hydrate_inflight: dict[str, threading.Event] = {}
        self._notes_hydrate_last_at: dict[str, float] = {}
        self._notes_sync_backoff_until: dict[str, float] = {}
        self._pb_updated_range_unsupported: set[str] = set()
        self._uncached_live_lock = threading.Lock()
        self._uncached_live_results: dict[tuple[str, str], tuple[float, list[dict[str, Any]], dict[str, Any]]] = {}
        self._es_closing_schema_lock = threading.Lock()
        self._es_closing_schema_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._user_cred_lock = threading.RLock()
        self._active_user_analyst_id: str = ""
        self._active_user_creds: dict[tuple[str, str], dict[str, Any]] = {}
        self._user_pam_creds: dict[tuple[str, str], dict[str, Any]] = {}
        self._user_creds_by_analyst: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
        self._user_pam_creds_by_analyst: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
        self._user_pam_last_error: str = ""
        self._platform_alias_lock = threading.Lock()
        self._learned_platform_aliases: dict[str, str] = {}
        self._recent_note_claims_lock = threading.Lock()
        self._recent_note_claims: dict[str, float] = {}
        self._db_controlled_override_keys: set[str] = set()
        self._brand_watch_lock = threading.Lock()
        self._brand_watch_stop_event = threading.Event()
        self._brand_watch_thread: threading.Thread | None = None
        self._brand_watch_status: dict[str, Any] = {
            "running": False,
            "list_id": "",
            "runs": 0,
            "last_run": None,
            "last_error": None,
        }
        self._env_scan_lock = threading.Lock()
        self._env_scan_inflight = False
        self._env_scan_last_ts = 0.0
        self._copilot_conv_lock = threading.Lock()
        self._copilot_conversations: dict[str, dict[str, str | None]] = {}
        self._active_ai_runs_lock = threading.Lock()
        self._active_ai_runs: dict[str, dict[str, Any]] = {}
        self._async_http_pool: Any = None

        self.rf_client: RecordedFutureClient | None = _get_session_override_obj(
            session_state, "rf_client"
        )
        self.s1_client: SentinelOneClient | None = _get_session_override_obj(
            session_state, "s1_client"
        )
        self.splunk_client: SplunkClient | None = _get_session_override_obj(
            session_state, "splunk_client"
        )
        self.splunk_es_client: SplunkESClient | None = _get_session_override_obj(
            session_state, "splunk_es_client"
        )
        self.osint_client: OSINTClient | None = _get_session_override_obj(
            session_state, "osint_client"
        )
        self.llm_client: LocalLLMClient | None = _get_session_override_obj(
            session_state, "llm_client"
        )
        self._injected_clients: set[str] = {
            slot
            for slot in (
                "rf_client",
                "s1_client",
                "splunk_client",
                "splunk_es_client",
                "osint_client",
                "llm_client",
            )
            if getattr(self, slot) is not None
        }

        init_t0 = time.perf_counter()
        runtime_ref = weakref.ref(self)

        def _on_log_entry_cb(entry: LogEntry) -> None:
            rt = runtime_ref()
            if rt is not None:
                rt._on_log_entry(entry)

        injected_logs = _get_session_override_obj(session_state, "log_store")
        self.log_store = injected_logs if isinstance(injected_logs, AppLogStore) else AppLogStore()
        clear_file_sink = False
        if getattr(self.log_store, "_file_sink_path", None) is None:
            try:
                self.log_store.set_file_sink(self.workspace_dir / "logs" / "soclens_debug.log")
                clear_file_sink = True
            except Exception:
                clear_file_sink = False
        self._clear_file_sink_on_cleanup = clear_file_sink
        self.log_store.set_on_entry(_on_log_entry_cb)
        self._log_handler = AppLogHandler(self.log_store, weak_store=True)
        self._attached_logger = logging.getLogger("soclens")
        self._saved_logger_level: int | None = None
        prev_level = self._attached_logger.level
        if prev_level == logging.NOTSET or prev_level > logging.DEBUG:
            self._saved_logger_level = prev_level
            self._attached_logger.setLevel(logging.DEBUG)
        self._attached_logger.addHandler(self._log_handler)

        try:
            ai_cache_root = self.workspace_dir / ".soclens_cache"
            injected_mock_mgr = _get_session_override_obj(session_state, "mock_api_manager")
            self.mock_api_manager: MockAPIManager = (
                injected_mock_mgr
                if isinstance(injected_mock_mgr, MockAPIManager)
                else MockAPIManager(self.workspace_dir)
            )
            self.storage_error: str | None = None
            injected_storage = _get_session_override_obj(session_state, "storage")
            if isinstance(injected_storage, StorageManager):
                self.storage = injected_storage
                logger.info(
                    "Using injected %s storage backend (profile=%s).",
                    _describe_db_target(self.storage.config),
                    self.storage.config.profile_name,
                )
            else:
                db_cfg: DatabaseConfig | None = None
                try:
                    db_cfg = get_database_config(workspace_dir=self.workspace_dir)
                    logger.info(
                        "Connecting to %s database (profile=%s)...",
                        _describe_db_target(db_cfg),
                        db_cfg.profile_name,
                    )
                    self.storage = StorageManager(db_cfg)
                except Exception as exc:
                    self.storage_error = str(redact_web_payload(_sanitize_db_error(exc)))
                    logger.warning("Database config warning: %s", self.storage_error)
                    self.storage = StorageManager(
                        DatabaseConfig(sqlite_path=ai_cache_root / "soclens.db")
                    )
                else:
                    db_existed_before = (
                        db_cfg.effective_dialect() == "sqlite"
                        and db_cfg.sqlite_path is not None
                        and str(db_cfg.sqlite_path) != ":memory:"
                        and Path(db_cfg.sqlite_path).is_file()
                    )
                    try:
                        self.storage.ensure_schema()
                        if db_cfg.effective_dialect() == "sqlite" and not db_existed_before:
                            logger.info(
                                "Initialized empty %s database schema.",
                                _describe_db_target(db_cfg),
                            )
                        else:
                            logger.info(
                                "Database schema verified (%s).",
                                _describe_db_target(db_cfg),
                            )
                        migrated_any = False
                        legacy_root = self._profile_cache_dir(db_cfg.profile_name)
                        if legacy_root.is_dir():
                            mig_counts = self.storage.migrate_legacy_files(legacy_root)
                            migrated_any = any(v > 0 for v in mig_counts.values())
                            if migrated_any:
                                summary = ", ".join(
                                    f"{k}={v}" for k, v in mig_counts.items() if v > 0
                                )
                                logger.info("Migrated legacy cache records into DB: %s.", summary)
                        if db_existed_before or migrated_any or db_cfg.effective_dialect() != "sqlite":
                            prune_counts = self.storage.prune_expired(
                                retention_days=db_cfg.retention_days,
                                alert_max_days=MAX_ALERT_CACHE_DAYS,
                            )
                            total_pruned = sum(
                                int(v) for v in prune_counts.values() if isinstance(v, int)
                            )
                            if total_pruned > 0:
                                logger.info(
                                    "Pruned %d expired DB record(s) (retention=%dd, alert_max=%dd).",
                                    total_pruned,
                                    db_cfg.retention_days,
                                    MAX_ALERT_CACHE_DAYS,
                                )
                    except Exception as exc:
                        self.storage_error = str(
                            redact_web_payload(_sanitize_db_error(exc, db_cfg))
                        )
                        logger.warning("Storage initialization warning: %s", self.storage_error)

            active_storage: StorageManager | None = (
                None if self.storage_error is not None else self.storage
            )

            prof_cache_root = (
                self.mock_api_manager.mock_dir
                if self.is_mock_db_isolated()
                else self._profile_cache_dir(
                    getattr(getattr(active_storage, "config", None), "profile_name", "default")
                )
            )
            injected_alert_cache = _get_session_override_obj(session_state, "alert_cache")
            if isinstance(injected_alert_cache, AlertCacheStore):
                self.alert_cache = injected_alert_cache
            else:
                cache_dir = (
                    (self.mock_api_manager.mock_dir / "alert_cache")
                    if self.is_mock_db_isolated()
                    else (prof_cache_root / "alerts")
                )
                cache_stor = None if self._is_real_db_blocked_for_ai() else active_storage
                self.alert_cache = AlertCacheStore(
                    cache_dir=cache_dir,
                    load_on_init=False,
                    storage=cache_stor,
                )
                try:
                    disk_sources = self.alert_cache.load_from_disk_sources()
                    if disk_sources:
                        logger.info(
                            "Loaded %d alert source(s) from local disk cache: %s.",
                            len(disk_sources),
                            ", ".join(disk_sources),
                        )
                    else:
                        logger.info("Local alert disk cache is empty.")
                except Exception:
                    pass

            self.api_access = ApiAccessRegistry(state_path=ai_cache_root / "api_access.json")
            self._seed_api_access_from_error_log()
            self.ai_policy_store = AIPolicyStore(
                path=prof_cache_root / "ai_policy.json",
                storage=active_storage,
            )
            self.ai_audit_store = AuditLogStore(
                path=prof_cache_root / "ai_audit.jsonl",
                storage=active_storage,
            )
            self.event_ai_store = EventAIStore(
                path=prof_cache_root / "event_ai_panels.json",
                storage=active_storage,
            )

            def _get_s1_clients_for_resolver() -> list[tuple[str, str, SentinelOneClient]]:
                rt = runtime_ref()
                return rt.get_s1_clients() if rt is not None else []

            def _get_es_clients_for_resolver() -> list[tuple[str, str, SplunkESClient]]:
                rt = runtime_ref()
                return rt.get_splunk_es_clients() if rt is not None else []

            def _is_resolver_isolated() -> bool:
                rt = runtime_ref()
                return bool(rt is not None and rt._is_real_db_blocked_for_ai())

            self.s1_site_resolver = S1SiteResolver(
                storage=active_storage,
                alert_cache=self.alert_cache,
                s1_clients_fn=_get_s1_clients_for_resolver,
                es_clients_fn=_get_es_clients_for_resolver,
                isolation_check_fn=_is_resolver_isolated,
            )

            self._ai_kill_event = threading.Event()
            try:
                initial_policy = self.ai_policy_store.load()
            except Exception as exc:
                self.storage_error = self.storage_error or str(
                    redact_web_payload(_sanitize_db_error(exc, self.storage.config))
                )
                self.ai_policy_store.rebind_storage(None)
                try:
                    initial_policy = self.ai_policy_store.load()
                except Exception:
                    initial_policy = AIPolicyConfig()
            if initial_policy.ai_kill_switch_active:
                if initial_policy.kill_switch_persist_across_restarts:
                    self._ai_kill_event.set()
                else:
                    try:
                        self.ai_policy_store.update(ai_kill_switch_active=False)
                    except Exception:
                        pass

            rehydrated_cnt = self.rehydrate_controlled_settings_from_db()
            logger.info(
                "Loaded AI policy (learning=%s, kill_switch=%s) and %d admin-controlled DB setting(s).",
                initial_policy.learning_mode,
                "active" if self._ai_kill_event.is_set() else "off",
                rehydrated_cnt,
            )
            if (
                injected_mock_mgr is None
                and self.mock_api_manager.auto_start
                and self.is_mock_isolation_active()
            ):
                try:
                    self.mock_api_manager.start_if_configured(storage=active_storage)
                except Exception as exc:
                    logger.warning("Failed to auto-start mock API endpoints: %s", exc)

            def _get_storage() -> StorageManager | None:
                rt = runtime_ref()
                return rt.storage if rt is not None else None

            def _get_learning_manager() -> SOCLearningManager | None:
                rt = runtime_ref()
                return rt.learning_manager if rt is not None else None

            def _get_rf_client() -> RecordedFutureClient | None:
                rt = runtime_ref()
                return rt.get_rf_client() if rt is not None else None

            def _get_s1_client() -> SentinelOneClient | None:
                rt = runtime_ref()
                return rt.get_s1_client() if rt is not None else None

            def _get_splunk_client() -> SplunkClient | None:
                rt = runtime_ref()
                if rt is None:
                    return None
                cli = rt.get_splunk_client()
                if cli is not None and rt.is_mock_isolation_active() and rt.splunk_client is None:
                    if not rt._is_loopback_url(
                        getattr(cli.config, "host", None) or get_splunk_config(required=False).host
                    ):
                        return None
                return cli

            def _get_splunk_es_client() -> SplunkESClient | None:
                rt = runtime_ref()
                if rt is None:
                    return None
                cli = rt.get_splunk_es_client()
                if cli is not None and rt.is_mock_isolation_active() and rt.splunk_es_client is None:
                    es_host = (
                        getattr(cli, "host", None)
                        or getattr(getattr(cli, "config", None), "host", None)
                        or getattr(getattr(getattr(cli, "client", None), "config", None), "host", None)
                        or get_splunk_config(app=SPLUNK_ES_APP, required=False).host
                    )
                    if not rt._is_loopback_url(es_host):
                        return None
                return cli

            def _get_osint_client() -> OSINTClient | None:
                rt = runtime_ref()
                return rt.get_osint_client() if rt is not None else None

            def _get_llm_client() -> LocalLLMClient:
                rt = runtime_ref()
                if rt is not None:
                    return rt.get_llm_client()
                return LocalLLMClient(get_local_llm_config())

            def _on_bg_triage_complete(
                event: UniqueEvent,
                result: InvestigationResult,
            ) -> None:
                rt = runtime_ref()
                if rt is not None:
                    rt._on_background_triage_complete(event, result)

            injected_lm = _get_session_override_obj(session_state, "learning_manager")
            if isinstance(injected_lm, SOCLearningManager):
                self.learning_manager = injected_lm
            else:
                self.learning_manager = SOCLearningManager(
                    storage=_get_storage,
                    workspace_dir=self.workspace_dir,
                    policy_store=self.ai_policy_store,
                    audit_store=self.ai_audit_store,
                )
            if self.storage_error is None:
                try:
                    base_entries = self.learning_manager.load_base_knowledge(self.workspace_dir)
                    if base_entries:
                        logger.info("Loaded %d base knowledge entry(ies).", len(base_entries))
                except Exception:
                    pass

            def _is_ai_mock_isolated() -> bool:
                rt = runtime_ref()
                return bool(rt is not None and rt._is_real_db_blocked_for_ai())

            def _mock_local_alerts(
                query: str, *, source: str | None = None, limit: int = 25
            ) -> list[dict[str, Any]]:
                rt = runtime_ref()
                if rt is None:
                    return []
                return rt.mock_api_manager.lookup_isolated_local_alerts(
                    query, source=source, limit=limit
                )

            def _mock_local_iocs(indicator: str, *, limit: int = 50) -> list[dict[str, Any]]:
                rt = runtime_ref()
                if rt is None:
                    return []
                return rt.mock_api_manager.lookup_isolated_local_iocs(indicator, limit=limit)

            self.ai_tool_registry: ReadOnlyToolRegistry = build_default_readonly_registry(
                rf_client=_get_rf_client,
                s1_client=_get_s1_client,
                splunk_client=_get_splunk_client,
                splunk_es_client=_get_splunk_es_client,
                osint_client=_get_osint_client,
                storage=_get_storage,
                learning_manager=_get_learning_manager,
                is_mock_isolated=_is_ai_mock_isolated,
                mock_local_alerts_fn=_mock_local_alerts,
                mock_local_iocs_fn=_mock_local_iocs,
            )

            injected_orch = _get_session_override_obj(session_state, "ai_orchestrator")
            if isinstance(injected_orch, SocAgentOrchestrator):
                self.ai_orchestrator = injected_orch
            else:
                llm_factory = _get_session_override_obj(session_state, "llm_client_factory")
                self.ai_orchestrator = SocAgentOrchestrator(
                    registry=self.ai_tool_registry,
                    policy_store=self.ai_policy_store,
                    audit_store=self.ai_audit_store,
                    llm_client_factory=llm_factory if callable(llm_factory) else _get_llm_client,
                    storage=_get_storage,
                    learning_manager=_get_learning_manager,
                    local_db_isolated=_is_ai_mock_isolated,
                )

            self.background_triage_queue = BackgroundTriageQueue(
                orchestrator=self.ai_orchestrator,
                policy_store=self.ai_policy_store,
                event_store=self.event_ai_store,
                on_complete=_on_bg_triage_complete,
            )

            self._finalizer = weakref.finalize(
                self,
                _release_runtime_resources,
                self.shutdown_event,
                self._brand_watch_stop_event,
                self.sse_bus,
                self.log_store,
                self._attached_logger,
                self._log_handler,
                self.background_triage_queue,
                self.auth_manager,
                self.storage,
                saved_logger_level=self._saved_logger_level,
                clear_file_sink=self._clear_file_sink_on_cleanup,
                preload_lock=self._preload_lock,
                preload_threads=self._preload_threads,
                fast_poll_threads=self._fast_poll_threads,
                live_sync_stop_event=self._live_sync_stop_event,
                mock_api_manager=self.mock_api_manager,
            )
            logger.info(
                "SOCLens runtime initialized in %.2fs (storage=%s).",
                time.perf_counter() - init_t0,
                "ok" if self.storage_error is None else "degraded",
            )
        except BaseException:
            _detach_runtime_log_handler(
                self.log_store,
                self._attached_logger,
                self._log_handler,
                saved_logger_level=self._saved_logger_level,
                clear_file_sink=self._clear_file_sink_on_cleanup,
            )
            raise

    @staticmethod
    def _is_loopback_url(url: str | None) -> bool:
        raw = str(url or "").strip()
        if not raw:
            return False
        parsed = urlsplit(raw if "://" in raw else f"https://{raw}")
        host = (parsed.hostname or "").strip().lower()
        return host in ("127.0.0.1", "localhost", "::1")

    def is_mock_db_isolated(self) -> bool:
        """Return True when active storage is a dedicated isolated mock DB (SQLite or Postgres)."""
        if self.storage_error is not None:
            return False
        cfg = getattr(self.storage, "config", None)
        if cfg is None:
            return False
        try:
            dialect = cfg.effective_dialect()
            if dialect == "sqlite" and cfg.sqlite_path is not None:
                return Path(cfg.sqlite_path).resolve() == self.mock_api_manager.isolated_db_path.resolve()
            if dialect == "postgres":
                iso_pg = str(getattr(self.mock_api_manager, "isolated_pg_db_name", "") or "").strip()
                if not iso_pg:
                    return False
                db_name = str(cfg.database or "").strip()
                if not db_name and cfg.dsn:
                    from sqlalchemy.engine import make_url

                    db_name = str(make_url(cfg.dsn).database or "").strip()
                return db_name == iso_pg
            return False
        except Exception:
            return False

    def is_mock_isolation_active(self) -> bool:
        """Return True when strict mock isolation mode is active via setting or active mock URLs."""
        flag = str(get_effective_setting("mock_ai_real_data_isolation") or "").strip().lower()
        if flag in ("1", "true", "yes", "on"):
            return True
        if self.is_mock_db_isolated():
            return True
        try:
            rf_url = get_rf_base_url("core")
            if self.mock_api_manager.is_url_targeting_rf_mock(rf_url):
                return True
        except Exception:
            pass
        try:
            s1_url = get_sentinelone_config(required=False).console_url
            if self.mock_api_manager.is_url_targeting_s1_mock(s1_url):
                return True
        except Exception:
            pass
        return False

    def _is_real_db_blocked_for_ai(self) -> bool:
        """Return True when mock isolation is on and active DB could contain real historical data."""
        return self.is_mock_isolation_active() and not self.is_mock_db_isolated()

    @property
    def web_layout_profile(self) -> str:
        """Return the isolated workspace layout profile key for the Web UI."""
        return f"{self.storage.config.profile_name}::web"

    def _resolve_runtime_verify_ssl_override(
        self,
        *,
        force_insecure_only: bool = False,
    ) -> bool | str | None:
        """Return active runtime SSL override, or ``None`` to preserve config precedence."""
        override = self._verify_ssl_override
        if override is not None:
            if force_insecure_only and override is not False:
                return None
            return override
        if is_global_insecure_ssl():
            return False
        return None

    def get_effective_verify_ssl(self) -> bool | str:
        """Return the active SSL verification mode."""
        if self._verify_ssl_override is not None:
            return self._verify_ssl_override
        if is_global_insecure_ssl():
            return False
        if self.rf_client is not None:
            cv = getattr(self.rf_client, "verify_ssl", None)
            if isinstance(cv, (bool, str)):
                return cv
        return get_rf_verify_ssl()

    def set_insecure_ssl(self, insecure: bool) -> bool | str:
        """Toggle session SSL verification mode across all integrations."""
        target: bool | str = False if insecure else True
        with self._lock:
            self._verify_ssl_override = target
            if target is False:
                suppress_insecure_ssl_warnings()

            rf = self.rf_client
            if rf is not None:
                set_fn = getattr(rf, "set_verify_ssl", None)
                if callable(set_fn):
                    set_fn(target)
                elif hasattr(rf, "verify_ssl"):
                    rf.verify_ssl = target
                    rf_sess = getattr(rf, "session", None)
                    if rf_sess is not None and hasattr(rf_sess, "verify"):
                        rf_sess.verify = target

            s1 = self.s1_client
            if s1 is not None:
                if hasattr(s1, "verify_ssl"):
                    s1.verify_ssl = target
                if isinstance(getattr(s1, "config", None), SentinelOneConfig):
                    s1.config = replace(s1.config, verify_ssl=target)
                s1_sess = getattr(s1, "session", None)
                if s1_sess is not None and hasattr(s1_sess, "verify"):
                    s1_sess.verify = target

            for sp in (self.splunk_client, self.splunk_es_client):
                if sp is None:
                    continue
                inner = getattr(sp, "client", None)
                target_sp: Any = inner if inner is not None else sp
                if hasattr(target_sp, "verify_ssl"):
                    target_sp.verify_ssl = target
                sp_cfg = getattr(target_sp, "config", None)
                if isinstance(sp_cfg, SplunkConfig):
                    target_sp.config = replace(sp_cfg, verify_ssl=target)
                sp_sess = getattr(target_sp, "session", None)
                if sp_sess is not None and hasattr(sp_sess, "verify"):
                    sp_sess.verify = target

            osint_cli = self.osint_client
            if osint_cli is not None:
                osint_cfg = getattr(osint_cli, "config", None)
                if isinstance(osint_cfg, OSINTConfig):
                    osint_cli.config = replace(osint_cfg, verify_ssl=target)

            llm = self.llm_client
            if llm is not None:
                llm_set_fn = getattr(llm, "set_verify_ssl", None)
                if callable(llm_set_fn):
                    llm_set_fn(target)

        self.clear_ai_models_cache()
        self.sse_bus.publish("status", self.get_status_payload())
        return target

    def record_http_wire(
        self,
        *,
        service: str,
        method: str,
        path: str,
        status_code: int | None,
        duration_ms: float | None = None,
        request_preview: Any = None,
        response_preview: Any = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        """Append a redacted outbound HTTP wire metadata record to the ring buffer."""
        clean_path = str(redact_web_payload(_normalize_wire_path(path)[:2048]))
        entry: dict[str, Any] = {
            "id": f"wire-{uuid.uuid4().hex[:10]}",
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "stream": "HTTP_WIRE",
            "service": str(service or "http"),
            "method": str(method or "GET").upper(),
            "path": clean_path,
            "status_code": status_code,
            "duration_ms": round(float(duration_ms), 2) if duration_ms is not None else None,
            "request_preview": _bounded_wire_preview(request_preview),
            "response_preview": _bounded_wire_preview(response_preview),
            "error": _bounded_wire_preview(error, 500) if error else "",
        }
        with self._wire_lock:
            self.http_wire_buffer.append(entry)
        return entry

    def get_http_wire_entries(self, limit: int = 500) -> list[dict[str, Any]]:
        """Return a snapshot of recent redacted HTTP wire records."""
        safe_limit = max(1, min(int(limit), 500))
        with self._wire_lock:
            items = list(self.http_wire_buffer)
        return items[-safe_limit:]

    def clear_http_wire(self) -> None:
        """Clear the in-memory HTTP wire ring buffer."""
        with self._wire_lock:
            self.http_wire_buffer.clear()

    def _attach_wire_hook(self, client_obj: Any, *, service: str) -> Any:
        """Attach a weakref-safe HTTP wire recorder to concrete client ``_request``."""
        if client_obj is None:
            return None
        target = client_obj
        if not _has_concrete_request(target):
            inner = getattr(client_obj, "client", None)
            if _has_concrete_request(inner):
                target = inner
            else:
                return client_obj

        orig_fn = getattr(target, "_request", None)
        if not callable(orig_fn) or getattr(orig_fn, "__soclens_wire_wrapped__", False):
            return client_obj

        rt_ref = weakref.ref(self)

        @functools.wraps(orig_fn)
        def _wrapped_request(*args: Any, **kwargs: Any) -> Any:
            t0 = time.perf_counter()
            method = str(args[0] if len(args) >= 1 else kwargs.get("method") or "GET")
            raw_path = (
                args[1]
                if len(args) >= 2
                else (kwargs.get("endpoint") or kwargs.get("url") or kwargs.get("path") or "/")
            )
            req_preview: Any = None
            for key in ("json_data", "json_body", "json", "json_payload", "data", "params"):
                if kwargs.get(key) is not None:
                    req_preview = kwargs[key]
                    break
            if req_preview is None and len(args) >= 3 and args[2] is not None:
                req_preview = args[2]

            try:
                res = orig_fn(*args, **kwargs)
            except Exception as exc:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                rt = rt_ref()
                if rt is not None:
                    try:
                        sc = getattr(exc, "status_code", None)
                        rt.record_http_wire(
                            service=service,
                            method=method,
                            path=str(raw_path),
                            status_code=sc if isinstance(sc, int) else None,
                            duration_ms=elapsed_ms,
                            request_preview=req_preview,
                            response_preview=None,
                            error=str(exc),
                        )
                    except Exception:
                        pass
                raise

            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            rt = rt_ref()
            if rt is not None:
                try:
                    if isinstance(res, dict):
                        sc_val: int | None = 200
                        resp_preview: Any = res
                    elif bool(kwargs.get("stream")):
                        raw_sc = getattr(res, "status_code", None)
                        sc_val = raw_sc if isinstance(raw_sc, int) else None
                        resp_preview = "<streaming response>"
                    else:
                        raw_sc = getattr(res, "status_code", None)
                        sc_val = raw_sc if isinstance(raw_sc, int) else None
                        raw_content = getattr(res, "_content", None)
                        if isinstance(raw_content, (bytes, bytearray)) and len(raw_content) > 16384:
                            resp_preview = bytes(raw_content[:16384]).decode(
                                "utf-8", errors="replace"
                            )
                        else:
                            raw_text = getattr(res, "text", None)
                            resp_preview = raw_text if isinstance(raw_text, str) else None
                    rt.record_http_wire(
                        service=service,
                        method=method,
                        path=str(raw_path),
                        status_code=sc_val,
                        duration_ms=elapsed_ms,
                        request_preview=req_preview,
                        response_preview=resp_preview,
                    )
                except Exception:
                    pass
            return res

        _wrapped_request.__soclens_wire_wrapped__ = True  # type: ignore[attr-defined]
        try:
            setattr(target, "_request", _wrapped_request)
        except Exception:
            pass

        def _reattach(new_client: Any) -> Any:
            rt = rt_ref()
            return rt._attach_wire_hook(new_client, service=service) if rt is not None else new_client

        try:
            setattr(client_obj, "_soclens_wire_attach", _reattach)
        except Exception:
            pass
        return client_obj

    def set_active_user_session(
        self,
        analyst_id: str,
        creds: list[dict[str, Any]] | None = None,
        *,
        pam_creds: list[dict[str, Any]] | None = None,
    ) -> None:
        """Hydrate decrypted personal user credentials in memory for the active analyst session."""
        clean_id = str(analyst_id or "").strip()
        norm_id = clean_id.lower()
        cred_map: dict[tuple[str, str], dict[str, Any]] = {}
        for item in creds or []:
            if not isinstance(item, dict):
                continue
            svc = str(item.get("service") or "").strip().lower()
            inst = str(item.get("instance_id") or "").strip() or "primary"
            if svc:
                cred_map[(svc, inst)] = dict(item)
        with self._user_cred_lock:
            self._active_user_analyst_id = clean_id
            self._active_user_creds = cred_map
            if norm_id:
                self._user_creds_by_analyst[norm_id] = dict(cred_map)
            if pam_creds is not None:
                pam_map: dict[tuple[str, str], dict[str, Any]] = {}
                for item in pam_creds:
                    if not isinstance(item, dict):
                        continue
                    svc = str(item.get("service") or "").strip().lower()
                    inst = str(item.get("instance_id") or "").strip() or "primary"
                    if svc:
                        pam_map[(svc, inst)] = dict(item)
                self._user_pam_creds = pam_map
                if norm_id:
                    self._user_pam_creds_by_analyst[norm_id] = dict(pam_map)
                self._user_pam_last_error = ""
        for svc_name in ("recorded_future", "recorded_future_sandbox", "sentinelone", "splunk", "splunk_es"):
            self.clear_service_denials(svc_name)
        self.reload_clients()

    def clear_active_user_session(self, *, analyst_id: str | None = None) -> None:
        """Purge in-memory decrypted personal & PAM-hydrated user credentials on lock."""
        norm_target = str(analyst_id or "").strip().lower()
        with self._user_cred_lock:
            if norm_target:
                self._user_creds_by_analyst.pop(norm_target, None)
                self._user_pam_creds_by_analyst.pop(norm_target, None)
                if str(self._active_user_analyst_id or "").strip().lower() == norm_target:
                    self._active_user_analyst_id = ""
                    self._active_user_creds.clear()
                    self._user_pam_creds.clear()
                    self._user_pam_last_error = ""
            else:
                self._active_user_analyst_id = ""
                self._active_user_creds.clear()
                self._user_pam_creds.clear()
                self._user_creds_by_analyst.clear()
                self._user_pam_creds_by_analyst.clear()
                self._user_pam_last_error = ""
        self.reload_clients()

    def get_user_pam_status(self) -> dict[str, Any]:
        with self._user_cred_lock:
            return {
                "hydrated": bool(self._user_pam_creds),
                "hydrated_slots": sorted(f"{svc}:{inst}" for svc, inst in self._user_pam_creds),
                "last_error": self._user_pam_last_error,
            }

    def _get_user_cred(
        self,
        service: str,
        instance_id: str = "primary",
        *,
        analyst_id: str | None = None,
    ) -> dict[str, Any] | None:
        svc = str(service or "").strip().lower()
        inst = str(instance_id or "").strip() or "primary"
        req_scope = get_request_user_scope()
        eff_aid = str(analyst_id or "").strip()
        if not eff_aid and req_scope is not None:
            req_uid, req_unlocked = req_scope
            if not req_unlocked:
                return None
            eff_aid = req_uid
        norm_aid = eff_aid.lower()
        with self._user_cred_lock:
            if norm_aid:
                pam_map = self._user_pam_creds_by_analyst.get(norm_aid, {})
                db_map = self._user_creds_by_analyst.get(norm_aid, {})
                if not pam_map and not db_map and str(self._active_user_analyst_id or "").strip().lower() == norm_aid:
                    pam_map = self._user_pam_creds
                    db_map = self._active_user_creds
            else:
                pam_map = self._user_pam_creds
                db_map = self._active_user_creds
            pam_rec = pam_map.get((svc, inst))
            db_rec = db_map.get((svc, inst))
            if pam_rec is not None:
                merged = dict(db_rec or {})
                merged.update(pam_rec)
                if db_rec and isinstance(db_rec.get("secrets"), dict) and isinstance(pam_rec.get("secrets"), dict):
                    s = dict(db_rec["secrets"])
                    s.update(pam_rec["secrets"])
                    merged["secrets"] = s
                return merged
            return dict(db_rec) if db_rec is not None else None

    def _get_user_secret(self, service: str, instance_id: str, secret_key: str) -> str | None:
        rec = self._get_user_cred(service, instance_id)
        if not rec:
            return None
        secrets_dict = rec.get("secrets")
        if not isinstance(secrets_dict, dict):
            return None
        val = str(secrets_dict.get(secret_key) or "").strip()
        return val or None

    @staticmethod
    def _normalize_credential_scope(scope: str | None) -> Literal["global", "personal"]:
        clean = str(scope or "global").strip().lower()
        if clean not in ("global", "personal"):
            raise ValueError(f"Unsupported credential scope: {scope!r}")
        return clean  # type: ignore[return-value]

    def is_user_session_unlocked(self) -> bool:
        """Return True if an individual user session is unlocked in memory."""
        with self._user_cred_lock:
            return bool(self._active_user_analyst_id)

    def get_active_user_analyst_id(self) -> str:
        """Return the analyst ID currently unlocked in runtime memory (empty if locked)."""
        with self._user_cred_lock:
            return str(self._active_user_analyst_id or "").strip()

    def _service_aliases(self, service: str) -> tuple[str, ...]:
        svc = str(service or "").strip().lower()
        if svc in ("splunk", "splunk_es"):
            return ("splunk", "splunk_es")
        return (svc,) if svc else ()

    def _get_splunk_personal_auth(
        self, instance_id: str = "primary"
    ) -> tuple[str | None, str | None, str | None]:
        """Resolve ``(token, username, password)`` for personal Splunk/ES access."""
        for svc in ("splunk", "splunk_es"):
            cred = self._get_user_cred(svc, instance_id)
            tok = (
                self._get_user_secret(svc, instance_id, "token")
                or self._get_user_secret(svc, instance_id, "api_token")
            )
            pwd = self._get_user_secret(svc, instance_id, "password")
            user = (str(cred.get("username") or "").strip() if cred else "") or None
            if tok or (user and pwd):
                return tok, user, pwd
        return None, None, None

    def get_personal_credentials_summary(self) -> dict[str, bool]:
        """Return ``{service: bool}`` indicating which personal clients have active credentials."""
        rf_active = self.rf_client is not None
        if not rf_active:
            primary_rf_url = get_rf_base_url("core")
            if self.mock_api_manager.is_url_targeting_rf_mock(primary_rf_url) or bool(
                self._get_user_secret("recorded_future", "primary", "api_token")
            ):
                rf_active = True
            else:
                for inst in get_rf_token_instances(include_unauthenticated=True):
                    if inst.is_primary:
                        continue
                    if self.mock_api_manager.is_url_targeting_rf_mock(inst.base_url) or bool(
                        self._get_user_secret("recorded_future", inst.instance_id, "api_token")
                    ):
                        rf_active = True
                        break

        s1_active = self.s1_client is not None
        if not s1_active:
            verify_ssl = self._resolve_runtime_verify_ssl_override()
            for s1_inst in get_sentinelone_instances(verify_ssl=verify_ssl, include_unauthenticated=True):
                if self.mock_api_manager.is_url_targeting_s1_mock(s1_inst.config.console_url) or bool(
                    self._get_user_secret("sentinelone", s1_inst.instance_id, "api_token")
                ):
                    s1_active = True
                    break

        es_active = self.splunk_es_client is not None
        if not es_active:
            for sp_inst in get_splunk_instances(include_unauthenticated=True, app=SPLUNK_ES_APP):
                tok, user, pwd = self._get_splunk_personal_auth(sp_inst.instance_id)
                if sp_inst.config.host and (tok or (user and pwd)):
                    es_active = True
                    break

        return {
            "splunk_es": es_active,
            "sentinelone": s1_active,
            "recorded_future": rf_active,
        }

    def describe_missing_personal_credential_payload(
        self,
        service_label: str,
        *,
        service: str | None = None,
        instance_id: str | None = None,
    ) -> dict[str, Any]:
        """Return structured 400 payload and message when a mutating action lacks a personal token."""
        clean_inst = str(instance_id or "").strip()
        inst_hint = f" for instance '{clean_inst}'" if clean_inst and clean_inst != "primary" else ""
        norm_svc = str(service or service_label or "").strip().lower().replace(" ", "_")
        if norm_svc in ("splunk", "splunk_es"):
            canonical_svc = "splunk"
        elif norm_svc in ("s1", "sentinelone"):
            canonical_svc = "sentinelone"
        elif norm_svc in ("rf", "recorded_future"):
            canonical_svc = "recorded_future"
        else:
            canonical_svc = norm_svc

        unlocked = self.is_user_session_unlocked()
        active_uid = self.get_active_user_analyst_id()
        cur_prof = str(getattr(self.storage.config, "profile_name", "default") or "default").strip() or "default"

        if not unlocked:
            has_pw = False
            if self.storage_error is None:
                with contextlib.suppress(Exception):
                    has_pw = self.storage.has_user_profile()
            if has_pw:
                msg = (
                    f"{service_label} actions require an unlocked personal token{inst_hint}: "
                    "unlock your User Profile to activate your saved personal credentials (or configure in User Settings Alt+3)."
                )
            else:
                msg = (
                    f"{service_label} actions require a personal token{inst_hint}: "
                    "unlock your User Profile and configure your personal credential in User Settings (Alt+3)."
                )
            return {
                "ok": False,
                "error": msg,
                "requires_user_unlock": True,
                "requires_personal_credential": True,
                "user_unlocked": False,
                "service": canonical_svc,
                "instance_id": clean_inst or "primary",
                "profile_name": cur_prof,
            }

        extra_hints: list[str] = []
        aliases = self._service_aliases(canonical_svc)
        with self._user_cred_lock:
            configured_insts = sorted(
                {
                    inst_k
                    for (svc_k, inst_k), rec in self._active_user_creds.items()
                    if svc_k in aliases and bool(rec.get("secrets"))
                }
            )
            pam_insts = sorted(
                {
                    inst_k
                    for (svc_k, inst_k), rec in self._user_pam_creds.items()
                    if svc_k in aliases and bool(rec.get("secrets"))
                }
            )
        all_other_insts = sorted(
            i for i in (set(configured_insts) | set(pam_insts)) if i != (clean_inst or "primary")
        )
        if all_other_insts:
            extra_hints.append(f"configured on instance(s): {', '.join(all_other_insts)}")

        if not configured_insts and active_uid and self.storage_error is None:
            with contextlib.suppress(Exception):
                prof_rows = self.storage.list_user_credential_profiles(active_uid)
                other_profs = [
                    str(r["profile_name"])
                    for r in prof_rows
                    if str(r.get("profile_name") or "") != cur_prof
                    and any(s in aliases for s in (r.get("services") or []))
                ]
                if other_profs:
                    extra_hints.append(
                        f"saved under profile(s): {', '.join(other_profs)}; active profile is '{cur_prof}'"
                    )

        hint_suffix = f" ({'; '.join(extra_hints)})" if extra_hints else ""
        return {
            "ok": False,
            "error": (
                f"Personal {service_label} token{inst_hint} is not configured{hint_suffix}: "
                "add your personal API token in User Settings (Alt+3) before taking action."
            ),
            "requires_user_unlock": False,
            "requires_personal_credential": True,
            "user_unlocked": True,
            "service": canonical_svc,
            "instance_id": clean_inst or "primary",
            "profile_name": cur_prof,
        }

    def describe_missing_personal_credential_error(
        self,
        service_label: str,
        *,
        instance_id: str | None = None,
    ) -> str:
        """Return an actionable message when a mutating action lacks a personal token."""
        payload = self.describe_missing_personal_credential_payload(
            service_label, instance_id=instance_id
        )
        return str(payload["error"])

    def _select_instance_client(
        self,
        clients: list[tuple[str, str, Any]],
        *,
        service: str,
        injected_client: Any = None,
        instance_id: str | None = None,
    ) -> Any:
        clean_inst = str(instance_id or "").strip() or None
        if clean_inst is not None:
            if clean_inst.lower() == "primary" and injected_client is not None:
                return self._attach_wire_hook(injected_client, service=service)
            for cid, _lbl, cli in clients:
                if cid == clean_inst:
                    return cli
            low_inst = clean_inst.lower()
            for cid, _lbl, cli in clients:
                if str(cid).strip().lower() == low_inst:
                    return cli
            return None
        if injected_client is not None:
            return self._attach_wire_hook(injected_client, service=service)
        return clients[0][2] if clients else None

    def get_rf_clients(
        self, *, scope: Literal["global", "personal"] = "global"
    ) -> list[tuple[str, str, RecordedFutureClient]]:
        """Return configured Recorded Future clients for ``scope`` (``global`` or ``personal``)."""
        eff_scope = self._normalize_credential_scope(scope)
        clients: list[tuple[str, str, RecordedFutureClient]] = []
        verify_ssl = self.get_effective_verify_ssl()
        mock_isolated = self.is_mock_isolation_active()
        primary_url = get_rf_base_url("core")
        primary_is_mock = self.mock_api_manager.is_url_targeting_rf_mock(primary_url)
        if self.rf_client is not None:
            clients.append(
                ("primary", "Primary RF Token", self._attach_wire_hook(self.rf_client, service="recorded_future"))
            )
        else:
            primary_tok: str | None
            primary_sbx: str | None
            if eff_scope == "personal":
                if primary_is_mock:
                    primary_tok = self.mock_api_manager.rf_config.api_token
                    primary_sbx = primary_tok
                else:
                    primary_tok = self._get_user_secret("recorded_future", "primary", "api_token")
                    primary_sbx = self._get_user_secret("recorded_future", "primary", "sandbox_token")
            else:
                primary_tok = get_rf_token(required=False)
                primary_sbx = (
                    get_rf_sandbox_token(required=False, default_core_token=primary_tok)
                    if primary_tok
                    else None
                )
            if primary_tok and (not mock_isolated or primary_is_mock or self._is_loopback_url(primary_url)):
                try:
                    cli = RecordedFutureClient(
                        api_token=primary_tok,
                        sandbox_token=(primary_sbx or "") if eff_scope == "personal" else primary_sbx,
                        asi_api_key="" if eff_scope == "personal" else None,
                        pfi_token="" if eff_scope == "personal" else None,
                        riskrecon_token="" if eff_scope == "personal" else None,
                        error_log_dir=self.workspace_dir / "logs",
                        verify_ssl=verify_ssl,
                        stop_event=self.shutdown_event,
                    )
                    if primary_is_mock or self._is_loopback_url(primary_url):
                        cli.session.trust_env = False
                    clients.append(
                        ("primary", "Primary RF Token", self._attach_wire_hook(cli, service="recorded_future"))
                    )
                except ConfigurationError:
                    pass
        for inst in get_rf_token_instances(include_unauthenticated=True):
            if inst.is_primary:
                continue
            inst_is_mock = self.mock_api_manager.is_url_targeting_rf_mock(inst.base_url)
            if mock_isolated and not inst_is_mock and not self._is_loopback_url(inst.base_url):
                continue
            eff_inst_tok: str | None
            eff_inst_sbx: str | None
            if eff_scope == "personal":
                if inst_is_mock:
                    eff_inst_tok = self.mock_api_manager.rf_config.api_token
                    eff_inst_sbx = eff_inst_tok
                else:
                    eff_inst_tok = self._get_user_secret("recorded_future", inst.instance_id, "api_token")
                    eff_inst_sbx = self._get_user_secret("recorded_future", inst.instance_id, "sandbox_token")
            else:
                eff_inst_tok = inst.api_token or None
                eff_inst_sbx = None
            if not eff_inst_tok:
                continue
            try:
                client = RecordedFutureClient(
                    api_token=eff_inst_tok,
                    sandbox_token=(eff_inst_sbx or "") if eff_scope == "personal" else eff_inst_sbx,
                    asi_api_key="" if eff_scope == "personal" else None,
                    pfi_token="" if eff_scope == "personal" else None,
                    riskrecon_token="" if eff_scope == "personal" else None,
                    base_url=inst.base_url,
                    error_log_dir=self.workspace_dir / "logs",
                    verify_ssl=verify_ssl,
                    stop_event=self.shutdown_event,
                )
                if inst_is_mock or self._is_loopback_url(inst.base_url):
                    client.session.trust_env = False
                clients.append(
                    (inst.instance_id, inst.label, self._attach_wire_hook(client, service="recorded_future"))
                )
            except ConfigurationError:
                continue
        return clients

    def get_rf_client(
        self,
        *,
        instance_id: str | None = None,
        scope: Literal["global", "personal"] = "global",
    ) -> RecordedFutureClient | None:
        return self._select_instance_client(
            self.get_rf_clients(scope=scope),
            service="recorded_future",
            injected_client=self.rf_client,
            instance_id=instance_id,
        )

    def get_personal_rf_clients(self) -> list[tuple[str, str, RecordedFutureClient]]:
        """Return Recorded Future clients backed strictly by personal tokens (or injected test client)."""
        return self.get_rf_clients(scope="personal")

    def get_personal_rf_client(self, *, instance_id: str | None = None) -> RecordedFutureClient | None:
        """Return a personal-credential Recorded Future client for mutating actions."""
        return self._select_instance_client(
            self.get_personal_rf_clients(),
            service="recorded_future",
            injected_client=self.rf_client,
            instance_id=instance_id,
        )

    def get_rf_research_client(self) -> RecordedFutureClient | None:
        """Return the active tenant's global RF client, or fall back to the 'default' profile's global RF key."""
        cli = self.get_rf_client()
        if cli is not None:
            return cli
        if self.is_mock_isolation_active():
            # Never fall back to the default profile's real RF credentials in mock isolation mode
            return None
        fallback_tok: str | None = None
        try:
            from soclens.settings import get_profile_settings

            def_settings = get_profile_settings(profile="default")
            cand = str(def_settings.get("rf_api_token") or "").strip()
            if cand:
                fallback_tok = cand
        except Exception:
            pass
        if not fallback_tok and self.storage_error is None:
            try:
                db_def = self.storage.get_admin_controlled_setting_map(profile_name="default")
                cand = str(db_def.get("rf_api_token") or "").strip()
                if cand:
                    fallback_tok = cand
            except Exception:
                pass
        if not fallback_tok:
            fallback_tok = str(os.environ.get("RF_API_TOKEN") or "").strip() or None
        if not fallback_tok:
            return None
        try:
            fb_cli = RecordedFutureClient(
                api_token=fallback_tok,
                error_log_dir=self.workspace_dir / "logs",
                verify_ssl=self.get_effective_verify_ssl(),
                stop_event=self.shutdown_event,
            )
            return self._attach_wire_hook(fb_cli, service="recorded_future")
        except ConfigurationError:
            return None

    def require_rf_client(self) -> RecordedFutureClient:
        if self.rf_client is not None:
            return self._attach_wire_hook(self.rf_client, service="recorded_future")
        client = RecordedFutureClient(
            error_log_dir=self.workspace_dir / "logs",
            verify_ssl=self.get_effective_verify_ssl(),
            stop_event=self.shutdown_event,
        )
        return self._attach_wire_hook(client, service="recorded_future")

    def get_service_credential_fp(
        self,
        service: str,
        *,
        scope: Literal["global", "personal"] = "global",
        instance_id: str | None = None,
    ) -> str:
        eff_scope = self._normalize_credential_scope(scope)
        inst = str(instance_id or "").strip() or "primary"
        svc = str(service or "").strip().lower()
        if eff_scope == "personal":
            with self._user_cred_lock:
                uid = self._active_user_analyst_id or "anonymous"
            if svc in ("recorded_future", "recorded_future_sandbox"):
                key_name = "sandbox_token" if svc == "recorded_future_sandbox" else "api_token"
                tok = self._get_user_secret("recorded_future", inst, key_name)
                if not tok and svc == "recorded_future_sandbox":
                    tok = self._get_user_secret("recorded_future", inst, "api_token")
                return credential_fingerprint("personal", uid, svc, inst, tok)
            if svc == "sentinelone":
                tok = self._get_user_secret("sentinelone", inst, "api_token")
                return credential_fingerprint("personal", uid, svc, inst, tok)
            if svc in ("splunk", "splunk_es"):
                cred = self._get_user_cred("splunk", inst)
                p_tok = self._get_user_secret("splunk", inst, "token")
                p_user = str(cred.get("username") or "").strip() if cred else ""
                p_pwd = self._get_user_secret("splunk", inst, "password")
                return credential_fingerprint("personal", uid, svc, inst, p_tok or p_user, p_pwd)
            return credential_fingerprint("personal", uid, svc or "default", inst)

        if svc == "sentinelone":
            if self.s1_client is not None or "s1_client" in self._injected_clients:
                return credential_fingerprint("injected-s1")
            cfg = get_sentinelone_config(required=False)
            return credential_fingerprint(cfg.console_url, cfg.api_token)
        if svc == "recorded_future":
            if self.rf_client is not None or "rf_client" in self._injected_clients:
                tok = getattr(self.rf_client, "api_token", None)
                return credential_fingerprint(tok if isinstance(tok, str) else "injected-rf")
            return credential_fingerprint(get_rf_token(required=False))
        if svc == "recorded_future_sandbox":
            if self.rf_client is not None or "rf_client" in self._injected_clients:
                tok = getattr(self.rf_client, "sandbox_token", None) or getattr(
                    self.rf_client, "api_token", None
                )
                return credential_fingerprint(
                    tok if isinstance(tok, str) else "injected-rf-sandbox"
                )
            core_tok = get_rf_token(required=False)
            return credential_fingerprint(
                get_rf_sandbox_token(required=False, default_core_token=core_tok)
            )
        if svc == "splunk_es":
            if self.splunk_es_client is not None or "splunk_es_client" in self._injected_clients:
                return credential_fingerprint("injected-es")
            es_cfg = get_splunk_config(app=SPLUNK_ES_APP, required=False)
            return credential_fingerprint(es_cfg.host, es_cfg.token or es_cfg.username)
        if svc == "splunk":
            if self.splunk_client is not None or "splunk_client" in self._injected_clients:
                return credential_fingerprint("injected-splunk")
            sp_cfg = get_splunk_config(required=False)
            return credential_fingerprint(sp_cfg.host, sp_cfg.token or sp_cfg.username)
        return credential_fingerprint(svc or "default")

    def record_service_access_denial(
        self,
        service: str,
        exc: Exception,
        *,
        capability: str | None = None,
        scope: Literal["global", "personal"] = "global",
        instance_id: str | None = None,
    ) -> bool:
        raw_sc = getattr(exc, "status_code", None)
        sc: int | None = raw_sc if isinstance(raw_sc, int) else None
        perm_type = str(getattr(exc, "permission_type", "") or "")
        msg = str(redact_web_payload(str(exc)))
        if sc is None:
            m = re.search(r"(?:http\s+|status[=:\s]+)(401|403)\b", msg, re.IGNORECASE)
            if m:
                sc = int(m.group(1))
        if not is_permanent_access_denial(sc, permission_type=perm_type, message=msg):
            return False
        cap = str(capability or service or "api_access").strip()
        fp = self.get_service_credential_fp(service, scope=scope, instance_id=instance_id)
        self.api_access.record_denial(
            cap,
            credential_fp=fp,
            status_code=sc,
            reason=msg,
            permission_type=perm_type,
        )
        return True

    def get_s1_clients(
        self, *, scope: Literal["global", "personal"] = "global"
    ) -> list[tuple[str, str, SentinelOneClient]]:
        """Return configured SentinelOne clients for ``scope`` (``global`` or ``personal``)."""
        eff_scope = self._normalize_credential_scope(scope)
        clients: list[tuple[str, str, SentinelOneClient]] = []
        if self.s1_client is not None:
            clients.append(
                ("primary", "Primary SentinelOne", self._attach_wire_hook(self.s1_client, service="sentinelone"))
            )
        verify_ssl = self._resolve_runtime_verify_ssl_override()
        mock_isolated = self.is_mock_isolation_active()
        for inst in get_sentinelone_instances(verify_ssl=verify_ssl, include_unauthenticated=True):
            if inst.is_primary and self.s1_client is not None:
                continue
            inst_is_mock = self.mock_api_manager.is_url_targeting_s1_mock(inst.config.console_url)
            if mock_isolated and not inst_is_mock and not self._is_loopback_url(inst.config.console_url):
                continue
            if eff_scope == "personal":
                if inst_is_mock:
                    eff_tok = self.mock_api_manager.s1_config.api_token
                else:
                    eff_tok = self._get_user_secret("sentinelone", inst.instance_id, "api_token") or ""
            else:
                eff_tok = inst.config.api_token or ""
            if not eff_tok:
                continue
            eff_cfg = SentinelOneConfig(
                console_url=inst.config.console_url,
                api_token=eff_tok,
                account_id=inst.config.account_id,
                site_id=inst.config.site_id,
                verify_ssl=inst.config.verify_ssl,
                timeout=inst.config.timeout,
            )
            try:
                client = SentinelOneClient(config=eff_cfg, stop_event=self.shutdown_event)
                if inst_is_mock or self._is_loopback_url(inst.config.console_url):
                    client.session.trust_env = False
                clients.append(
                    (inst.instance_id, inst.label, self._attach_wire_hook(client, service="sentinelone"))
                )
            except ConfigurationError:
                continue
        return clients

    def get_s1_client(self, *, instance_id: str | None = None) -> SentinelOneClient | None:
        return self._select_instance_client(
            self.get_s1_clients(),
            service="sentinelone",
            injected_client=self.s1_client,
            instance_id=instance_id,
        )

    def get_personal_s1_clients(self) -> list[tuple[str, str, SentinelOneClient]]:
        """Return SentinelOne clients backed strictly by personal tokens (or injected test client)."""
        return self.get_s1_clients(scope="personal")

    def get_personal_s1_client(self, *, instance_id: str | None = None) -> SentinelOneClient | None:
        """Return a personal-credential SentinelOne client for mutating actions."""
        return self._select_instance_client(
            self.get_personal_s1_clients(),
            service="sentinelone",
            injected_client=self.s1_client,
            instance_id=instance_id,
        )

    def _build_splunk_family_clients(
        self,
        *,
        app_override: str | None,
        service_name: str,
        injected_client: Any,
        client_cls: type[Any],
        default_label: str,
        scope: Literal["global", "personal"],
    ) -> list[tuple[str, str, Any]]:
        eff_scope = self._normalize_credential_scope(scope)
        clients: list[tuple[str, str, Any]] = []
        if injected_client is not None:
            clients.append(
                ("primary", default_label, self._attach_wire_hook(injected_client, service=service_name))
            )
        inst_kw: dict[str, Any] = {"include_unauthenticated": True}
        if app_override is not None:
            inst_kw["app"] = app_override
        verify_override = self._resolve_runtime_verify_ssl_override(force_insecure_only=True)
        if verify_override is not None:
            inst_kw["verify_ssl"] = verify_override
        for inst in get_splunk_instances(**inst_kw):
            if inst.is_primary and injected_client is not None:
                continue
            if eff_scope == "personal":
                eff_tok, eff_user, eff_pwd = self._get_splunk_personal_auth(inst.instance_id)
            else:
                eff_tok = inst.config.token
                eff_user = inst.config.username
                eff_pwd = inst.config.password
            if not inst.config.host or (not eff_tok and not (eff_user and eff_pwd)):
                continue
            try:
                client = client_cls(
                    host=inst.config.host,
                    token=(eff_tok or "") if eff_scope == "personal" else eff_tok,
                    username=(eff_user or "") if eff_scope == "personal" else eff_user,
                    password=(eff_pwd or "") if eff_scope == "personal" else eff_pwd,
                    app=(inst.config.app or app_override) if app_override else inst.config.app,
                    verify_ssl=inst.config.verify_ssl,
                    stop_event=self.shutdown_event,
                )
                clients.append(
                    (inst.instance_id, inst.label, self._attach_wire_hook(client, service=service_name))
                )
            except ConfigurationError:
                continue
        return clients

    def get_splunk_clients(
        self, *, scope: Literal["global", "personal"] = "global"
    ) -> list[tuple[str, str, SplunkClient]]:
        """Return configured Splunk Core clients for ``scope`` (``global`` or ``personal``)."""
        return self._build_splunk_family_clients(
            app_override=None,
            service_name="splunk",
            injected_client=self.splunk_client,
            client_cls=SplunkClient,
            default_label="Primary Splunk",
            scope=scope,
        )

    def get_splunk_client(self, *, instance_id: str | None = None) -> SplunkClient | None:
        return self._select_instance_client(
            self.get_splunk_clients(),
            service="splunk",
            injected_client=self.splunk_client,
            instance_id=instance_id,
        )

    def get_personal_splunk_clients(self) -> list[tuple[str, str, SplunkClient]]:
        """Return Splunk Core clients backed strictly by personal credentials (or injected test client)."""
        return self.get_splunk_clients(scope="personal")

    def get_personal_splunk_client(self, *, instance_id: str | None = None) -> SplunkClient | None:
        """Return a personal-credential Splunk Core client."""
        return self._select_instance_client(
            self.get_personal_splunk_clients(),
            service="splunk",
            injected_client=self.splunk_client,
            instance_id=instance_id,
        )

    def get_splunk_es_clients(
        self, *, scope: Literal["global", "personal"] = "global"
    ) -> list[tuple[str, str, SplunkESClient]]:
        """Return configured Splunk ES clients for ``scope`` (``global`` or ``personal``)."""
        return self._build_splunk_family_clients(
            app_override=SPLUNK_ES_APP,
            service_name="splunk_es",
            injected_client=self.splunk_es_client,
            client_cls=SplunkESClient,
            default_label="Primary Splunk ES",
            scope=scope,
        )

    def get_splunk_es_client(self, *, instance_id: str | None = None) -> SplunkESClient | None:
        return self._select_instance_client(
            self.get_splunk_es_clients(),
            service="splunk_es",
            injected_client=self.splunk_es_client,
            instance_id=instance_id,
        )

    def get_personal_splunk_es_clients(self) -> list[tuple[str, str, SplunkESClient]]:
        """Return Splunk ES clients backed strictly by personal credentials (or injected test client)."""
        return self.get_splunk_es_clients(scope="personal")

    def get_personal_splunk_es_client(self, *, instance_id: str | None = None) -> SplunkESClient | None:
        """Return a personal-credential Splunk ES client for mutating actions."""
        return self._select_instance_client(
            self.get_personal_splunk_es_clients(),
            service="splunk_es",
            injected_client=self.splunk_es_client,
            instance_id=instance_id,
        )

    def get_osint_client(self) -> OSINTClient | None:
        if self.osint_client is not None:
            return self.osint_client
        runtime_verify = self._resolve_runtime_verify_ssl_override()
        if runtime_verify is not None:
            return OSINTClient(config=get_osint_config(verify_ssl=runtime_verify))
        return OSINTClient()

    def get_llm_client(self) -> LocalLLMClient:
        if self.llm_client is not None:
            return self._attach_wire_hook(self.llm_client, service="ai")
        runtime_verify = self._resolve_runtime_verify_ssl_override()
        cfg = get_local_llm_config(verify_ssl=runtime_verify)
        return self._attach_wire_hook(LocalLLMClient(cfg), service="ai")

    def _seed_api_access_from_error_log(self) -> int:
        logs_dir = self.workspace_dir / "logs"
        path = logs_dir / "rf_api_errors.jsonl"
        if not path.is_file():
            fallback = logs_dir / "rf_api_errors.log"
            if fallback.is_file():
                path = fallback
            else:
                return 0
        try:
            seeded = self.api_access.seed_from_error_log(
                path,
                rf_core_fp=self.get_service_credential_fp("recorded_future"),
                rf_sandbox_fp=self.get_service_credential_fp("recorded_future_sandbox"),
                require_credential_fp=True,
            )
        except Exception as exc:
            logger.debug("Unable to seed API access from %s: %s", path, exc)
            return 0
        if seeded:
            logger.info("Seeded %d API access denial(s) from %s.", seeded, path)
        return seeded

    def clear_service_denials(
        self,
        service: str | None = None,
        *,
        status_codes: Iterable[int] | None = None,
    ) -> int:
        """Clear cached ``api_access`` denials and preload errors for ``service`` (or all)."""
        svc = str(service or "").strip().lower()
        rf_caps = {
            "recorded_future",
            "alerts_v3",
            "playbook_alerts",
            "cases",
            "watchlists",
            "collective_insights",
            "risk_history",
            "identity",
            "v2_company",
            "malware_intel",
            "detection_rules",
            "analyst_notes",
            "links",
            "threat_maps",
            "soar_v3",
            "ato",
            "fusion",
            "taxii2",
        }
        snap_caps = set(self.api_access.snapshot().keys())
        if not svc:
            target_caps: set[str] | None = None
            target_sources: tuple[str, ...] = (
                CACHE_SOURCE_RF,
                CACHE_SOURCE_RF_PLAYBOOK,
                CACHE_SOURCE_ES,
                CACHE_SOURCE_S1,
            )
        elif svc == "recorded_future":
            dynamic_rf = {
                c
                for c in snap_caps
                if c != "sandbox_v0"
                and not (
                    c in ("splunk", "splunk_es", "sentinelone", "database", "db", "storage", "ai", "llm")
                    or c.startswith("splunk")
                    or c.startswith("s1_")
                )
            }
            target_caps = rf_caps | dynamic_rf
            target_sources = (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK)
        elif svc == "recorded_future_sandbox":
            target_caps = {"sandbox_v0"}
            target_sources = ()
        elif svc == "splunk_es":
            target_caps = {c for c in snap_caps if c == "splunk_es" or c.startswith("splunk_es_")} | {"splunk_es"}
            target_sources = (CACHE_SOURCE_ES,)
        elif svc == "splunk":
            target_caps = {
                c for c in snap_caps if c == "splunk" or (c.startswith("splunk_") and not c.startswith("splunk_es"))
            } | {"splunk"}
            target_sources = ()
        elif svc == "sentinelone":
            target_caps = {c for c in snap_caps if c == "sentinelone" or c.startswith("s1_")} | {"sentinelone"}
            target_sources = (CACHE_SOURCE_S1,)
        else:
            target_caps = {svc}
            target_sources = ()

        removed = self.api_access.clear_capabilities(target_caps, status_codes=status_codes)
        with self._preload_lock:
            for src in target_sources:
                if status_codes is None:
                    self._preload_errors.pop(src, None)
                else:
                    err_rec = self._preload_errors.get(src)
                    if err_rec and err_rec.get("status_code") in set(status_codes):
                        self._preload_errors.pop(src, None)
        if removed:
            logger.info(
                "Cleared %d cached API denial(s) for service=%s (status_codes=%s).",
                removed,
                svc or "all",
                sorted(status_codes) if status_codes is not None else "all",
            )
        return removed

    def get_cached_ai_models(self, provider: str | None = None) -> list[dict[str, Any]]:
        """Return redacted copies of cached per-provider AI model discovery results."""
        norm_provider: str | None = None
        if provider is not None and str(provider).strip():
            try:
                norm_provider = _normalize_llm_provider(str(provider))
            except ConfigurationError:
                return []
        with self._ai_models_cache_lock:
            if norm_provider is not None:
                entry = self._ai_models_cache.get(norm_provider)
                return [copy.deepcopy(entry)] if isinstance(entry, dict) else []
            ordered: list[dict[str, Any]] = []
            seen: set[str] = set()
            for prov in LLM_PROVIDER_CHOICES:
                if prov in self._ai_models_cache:
                    ordered.append(copy.deepcopy(self._ai_models_cache[prov]))
                    seen.add(prov)
            for prov, entry in self._ai_models_cache.items():
                if prov not in seen:
                    ordered.append(copy.deepcopy(entry))
            return ordered

    def clear_ai_models_cache(self, provider: str | None = None) -> None:
        """Clear cached AI model discovery results (all or a single provider)."""
        if provider is not None and str(provider).strip():
            try:
                norm_provider = _normalize_llm_provider(str(provider))
            except ConfigurationError:
                return
            with self._ai_models_cache_lock:
                self._ai_models_cache.pop(norm_provider, None)
            return
        with self._ai_models_cache_lock:
            self._ai_models_cache.clear()

    def get_copilot_conversation(self, scope_key: str) -> dict[str, str | None]:
        """Return persisted Copilot conversation_id/token/watermark for a chat scope."""
        key = str(scope_key or "").strip()
        if not key:
            return {}
        with self._copilot_conv_lock:
            entry = self._copilot_conversations.get(key)
            return dict(entry) if isinstance(entry, dict) else {}

    def set_copilot_conversation(
        self,
        scope_key: str,
        *,
        conversation_id: str | None = None,
        conversation_token: str | None = None,
        watermark: str | None = None,
    ) -> None:
        """Persist Copilot server-side conversation state for stateful multi-turn chats."""
        key = str(scope_key or "").strip()
        cid = str(conversation_id or "").strip() or None
        tok = str(conversation_token or "").strip() or None
        wm = str(watermark or "").strip() or None
        if not key or (cid is None and tok is None and wm is None):
            return
        with self._copilot_conv_lock:
            prev = self._copilot_conversations.pop(key, {})
            self._copilot_conversations[key] = {
                "conversation_id": cid or prev.get("conversation_id"),
                "conversation_token": tok or prev.get("conversation_token"),
                "watermark": wm or prev.get("watermark"),
            }
            while len(self._copilot_conversations) > 500:
                oldest = next(iter(self._copilot_conversations))
                self._copilot_conversations.pop(oldest, None)

    def clear_copilot_conversations(self, prefix: str | None = None) -> int:
        """Clear cached Copilot conversation handles (all or matching prefix)."""
        with self._copilot_conv_lock:
            if prefix is None:
                count = len(self._copilot_conversations)
                self._copilot_conversations.clear()
                return count
            pfx = str(prefix).strip()
            if not pfx:
                return 0
            keys = [k for k in self._copilot_conversations if k.startswith(pfx)]
            for k in keys:
                self._copilot_conversations.pop(k, None)
            return len(keys)

    def discover_and_cache_ai_models(
        self,
        *,
        provider: str | None = None,
        probe: bool = True,
        discover_fn: Callable[..., Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Return cached or freshly probed AI models per provider."""
        norm_provider: str | None = None
        if provider is not None and str(provider).strip():
            try:
                norm_provider = _normalize_llm_provider(str(provider))
            except ConfigurationError as exc:
                return [
                    {
                        "provider": str(provider).strip().lower(),
                        "ok": False,
                        "models": [],
                        "base_url": "",
                        "error": str(exc),
                        "checked_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                ]
        if not probe:
            return self.get_cached_ai_models(provider=norm_provider)

        probe_fn = discover_fn or discover_available_ai_models
        probe_kwargs: dict[str, Any] = {
            "selected_provider": norm_provider,
            "stop_event": self.shutdown_event,
        }
        if _accepts_kwarg(probe_fn, "providers"):
            probe_kwargs["providers"] = [norm_provider] if norm_provider else None
        runtime_verify = self._resolve_runtime_verify_ssl_override()
        if runtime_verify is not None and _accepts_kwarg(probe_fn, "verify_ssl"):
            probe_kwargs["verify_ssl"] = runtime_verify
        raw_results = probe_fn(**probe_kwargs)
        checked_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        entries: dict[str, dict[str, Any]] = {}
        for item in raw_results or ():
            if isinstance(item, Mapping):
                raw_entry = dict(item)
            else:
                raw_entry = {
                    "provider": getattr(item, "provider", ""),
                    "ok": bool(getattr(item, "ok", False)),
                    "models": list(getattr(item, "models", ()) or ()),
                    "base_url": getattr(item, "base_url", "") or "",
                    "error": getattr(item, "error", None),
                }
            prov_name = str(raw_entry.get("provider") or "").strip().lower()
            if not prov_name:
                continue
            safe_raw = redact_web_payload(
                {
                    "provider": prov_name,
                    "ok": bool(raw_entry.get("ok", False)),
                    "models": [
                        str(m)
                        for m in (raw_entry.get("models") or ())
                        if normalize_llm_model_name(m) is not None
                    ],
                    "base_url": str(raw_entry.get("base_url") or ""),
                    "error": str(raw_entry.get("error")) if raw_entry.get("error") else None,
                    "checked_at": str(raw_entry.get("checked_at") or checked_at),
                }
            )
            clean_entry = dict(safe_raw) if isinstance(safe_raw, dict) else raw_entry
            entries[prov_name] = clean_entry
            if clean_entry.get("ok"):
                logger.info(
                    "Cached AI model discovery %s (%s): %d model(s)",
                    prov_name,
                    clean_entry.get("base_url") or "",
                    len(clean_entry.get("models") or ()),
                )
            else:
                logger.warning(
                    "AI model discovery %s failed: %s",
                    prov_name,
                    clean_entry.get("error") or "unknown error",
                )

        if norm_provider and norm_provider not in entries:
            entries[norm_provider] = {
                "provider": norm_provider,
                "ok": False,
                "models": [],
                "base_url": "",
                "error": f"No probe result returned for {norm_provider}.",
                "checked_at": checked_at,
            }

        with self._ai_models_cache_lock:
            self._ai_models_cache.update(entries)

        return self.get_cached_ai_models(provider=norm_provider)

    def get_source_errors(self) -> dict[str, dict[str, Any]]:
        """Return redacted per-source preload/fetch errors."""
        with self._preload_lock:
            return {k: dict(v) for k, v in self._preload_errors.items()}

    def _record_source_error(
        self,
        source: str,
        message: str,
        *,
        status_code: int | None = None,
        category: str = "api_error",
    ) -> dict[str, Any]:
        safe_msg = str(redact_web_payload(message))
        err_obj: dict[str, Any] = {
            "source": source,
            "message": safe_msg,
            "status_code": status_code,
            "category": category,
            "updated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        with self._preload_lock:
            self._preload_errors[source] = err_obj
        return err_obj

    def _clear_source_error(self, source: str) -> None:
        with self._preload_lock:
            self._preload_errors.pop(source, None)

    @staticmethod
    def _classify_source_exception(exc: Exception) -> tuple[int | None, str]:
        raw_sc = getattr(exc, "status_code", None)
        sc: int | None = raw_sc if isinstance(raw_sc, int) else None
        msg = str(exc)
        if sc is None:
            m = re.search(r"(?:http\s+|status[=:\s]+)(\d{3})\b", msg, re.IGNORECASE)
            if m:
                sc = int(m.group(1))
        if sc in (401, 403):
            return sc, "auth"
        if sc == 429:
            return sc, "rate_limit"
        name_low = type(exc).__name__.lower()
        if "timeout" in name_low:
            return sc, "timeout"
        if "connection" in name_low:
            return sc, "connection"
        if "auth" in name_low:
            return sc, "auth"
        return sc, "api_error"

    def _store_transient_live_items(
        self,
        source: str,
        scope_key: str,
        items: Sequence[Mapping[str, Any]],
        meta: Mapping[str, Any] | None = None,
    ) -> None:
        now = time.time()
        clean_items = [dict(x) for x in items if isinstance(x, Mapping)]
        clean_meta = dict(meta) if isinstance(meta, Mapping) else {}
        with self._uncached_live_lock:
            stale_keys = [
                k for k, (ts, _it, _m) in self._uncached_live_results.items() if (now - ts) > 300.0
            ]
            for sk in stale_keys:
                self._uncached_live_results.pop(sk, None)
            self._uncached_live_results[(source, scope_key)] = (now, clean_items, clean_meta)
            while len(self._uncached_live_results) > 32:
                oldest_k = next(iter(self._uncached_live_results))
                self._uncached_live_results.pop(oldest_k, None)

    def get_transient_live_items(
        self,
        source: str,
        scope_key: str,
        *,
        max_age_seconds: float = 120.0,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]] | None:
        """Return recent uncached live items (e.g., >30d queries) without persisting them to DB."""
        now = time.time()
        with self._uncached_live_lock:
            rec = self._uncached_live_results.get((source, scope_key))
            if rec is None:
                return None
            ts, items, meta = rec
            if (now - ts) > float(max_age_seconds):
                self._uncached_live_results.pop((source, scope_key), None)
                return None
            return [dict(x) for x in items], dict(meta)

    @staticmethod
    def _carry_forward_cached_enrichments(
        prev_items: Sequence[Mapping[str, Any]] | None,
        target_items: list[dict[str, Any]],
        *,
        source: str,
        authoritative_note_ids: set[str] | None = None,
    ) -> None:
        """Preserve previously hydrated notes (and S1 local attribution) across summary polls.

        Items whose notes were authoritatively fetched from the end system
        (``authoritative_note_ids``) replace stale cached notes cleanly so note
        edits and deletions synchronize accurately.
        """
        if not prev_items or not target_items:
            return
        prev_by_key: dict[str, Mapping[str, Any]] = {}
        for pit in prev_items:
            if not isinstance(pit, Mapping):
                continue
            pid = cached_item_id(pit)
            if not pid:
                continue
            skey = item_state_key(pid, str(pit.get("_instance_id") or "").strip())
            prev_by_key[skey] = pit
            prev_by_key.setdefault(pid, pit)
        if not prev_by_key:
            return
        auth_ids = authoritative_note_ids or set()
        for item in target_items:
            iid = cached_item_id(item)
            if not iid:
                continue
            skey = item_state_key(iid, str(item.get("_instance_id") or "").strip())
            prev = prev_by_key.get(skey) or prev_by_key.get(iid)
            if prev is None:
                continue
            cur_notes = item.get("notes")
            if iid in auth_ids or skey in auth_ids:
                cur_norm = merge_normalized_notes(cur_notes or [], [], default_source=source)
                item["notes"] = cur_norm
                cnt, latest = summarize_notes(cur_norm)
                item["notes_count"] = cnt
                item["latest_note"] = latest
            else:
                prev_notes = prev.get("notes")
                if (
                    isinstance(prev_notes, Sequence)
                    and not isinstance(prev_notes, (str, bytes, bytearray))
                    and prev_notes
                ):
                    merged = merge_normalized_notes(cur_notes or [], prev_notes, default_source=source)
                    item["notes"] = merged
                    cnt, latest = summarize_notes(merged)
                    item["notes_count"] = cnt
                    item["latest_note"] = latest
            if source == CACHE_SOURCE_S1:
                if not str(item.get("assignedTo") or "").strip() and str(prev.get("assignedTo") or "").strip():
                    item["assignedTo"] = str(prev.get("assignedTo") or "").strip()
            elif source in (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK):
                if (
                    (iid not in auth_ids and skey not in auth_ids)
                    and not item.get("_detail_loaded")
                    and prev.get("_detail_loaded")
                ):
                    ts_key = "status_date" if source == CACHE_SOURCE_RF else "updated"
                    same_summary = (
                        str(item.get("status") or "").strip() == str(prev.get("status") or "").strip()
                        and (
                            not str(item.get("assignee") or "").strip()
                            or str(item.get("assignee") or "").strip() == str(prev.get("assignee") or "").strip()
                        )
                        and str(item.get("priority") or "").strip() == str(prev.get("priority") or "").strip()
                        and str(item.get(ts_key) or "").strip() == str(prev.get(ts_key) or "").strip()
                    )
                    if same_summary:
                        for det_fk in (
                            "_detail_loaded",
                            "assignee",
                            "owner_name",
                            "raw",
                            "hits",
                            "hits_count",
                            "ai_insights",
                            "screenshot_ids",
                            "image_keys",
                        ):
                            if prev.get(det_fk) not in (None, "", []):
                                item[det_fk] = copy.deepcopy(prev[det_fk])

    def _sync_existing_unique_events_from_items(
        self,
        source: str,
        items: Sequence[Mapping[str, Any]],
        *,
        prev_items: Sequence[Mapping[str, Any]] | None = None,
    ) -> int:
        """Keep existing ``unique_events`` rows synchronized when cached alert state/notes change."""
        if self.storage_error is not None or not items:
            return 0
        prev_sigs: dict[str, str] = {}
        if prev_items:
            for pit in prev_items:
                if not isinstance(pit, Mapping):
                    continue
                pid = cached_item_id(pit)
                if not pid:
                    continue
                pskey = item_state_key(pid, str(pit.get("_instance_id") or "").strip())
                st = build_cached_item_current_state(pit, source=source)
                prev_sigs[pskey] = str(st.get("signature") or "")
                prev_sigs.setdefault(pid, str(st.get("signature") or ""))
        updated = 0
        for item in items:
            if not isinstance(item, Mapping):
                continue
            iid = cached_item_id(item)
            if not iid:
                continue
            skey = item_state_key(iid, str(item.get("_instance_id") or "").strip())
            if prev_items is not None:
                cur_sig = str(build_cached_item_current_state(item, source=source).get("signature") or "")
                old_sig = prev_sigs.get(skey) or prev_sigs.get(iid)
                if old_sig and old_sig == cur_sig:
                    continue
            if source == CACHE_SOURCE_ES:
                sk: Any = "splunk_es"
            elif source == CACHE_SOURCE_RF:
                sk = "rf_alert"
            elif source == CACHE_SOURCE_RF_PLAYBOOK:
                sk = "rf_playbook"
            elif source == CACHE_SOURCE_S1:
                sk = infer_s1_source_kind(item)
            else:
                continue
            try:
                ev = normalize_unique_event(sk, item)
                existing_row = self.storage.get_unique_event(ev.event_key)
                if existing_row is None:
                    continue
                self.storage.upsert_unique_event(ev.to_dict())
                updated += 1
            except Exception as exc:
                logger.debug("UniqueEvent sync skipped for %s/%s: %s", source, iid, exc)
        return updated

    @staticmethod
    def _merge_meta_dicts(
        base_meta: Mapping[str, Any] | None,
        extra_meta: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        merged_meta = dict(base_meta) if isinstance(base_meta, Mapping) else {}
        if extra_meta:
            for mk, mv in extra_meta.items():
                if (
                    mk == "details"
                    and isinstance(mv, Mapping)
                    and isinstance(merged_meta.get("details"), Mapping)
                ):
                    det = dict(merged_meta["details"])
                    det.update(mv)
                    merged_meta["details"] = det
                else:
                    merged_meta[mk] = mv
        return merged_meta

    def _store_merged_snapshot_items(
        self,
        source: str,
        new_items: Sequence[Mapping[str, Any]],
        *,
        canon_tf: str,
        cache_tf: str,
        date_from: str = "",
        date_to: str = "",
        meta: Mapping[str, Any] | None = None,
        delta_base_entry: Any = None,
        poll_kind: str = "full",
        truncated: bool = False,
        skip_if_unchanged: bool = False,
    ) -> tuple[list[dict[str, Any]], str, bool]:
        """Persist alert updates while preserving up to 30d DB cache across narrower refreshes."""
        now = time.time()
        incoming = [dict(x) for x in new_items if isinstance(x, Mapping)]
        clean_meta = dict(meta) if isinstance(meta, Mapping) else {}
        raw_auth_ids = clean_meta.pop("_authoritative_note_ids", None)
        auth_ids_set: set[str] = (
            {str(x).strip() for x in raw_auth_ids if str(x).strip()}
            if isinstance(raw_auth_ids, (list, set, tuple))
            else set()
        )
        meta = clean_meta or None
        beyond_30d = is_uncacheable_beyond_30d(
            canon_tf, date_from=date_from, date_to=date_to, now=now
        )

        if beyond_30d:
            self._store_transient_live_items(source, cache_tf, incoming, meta)
            cacheable = filter_items_within_max_age(
                incoming, max_age_seconds=MAX_ALERT_CACHE_SECONDS, now=now
            )
            req_start, req_end = compute_timeframe_bounds(
                canon_tf,
                date_from=date_from,
                date_to=date_to,
                now_utc=datetime.fromtimestamp(now, tz=UTC),
            )
            if canon_tf.startswith("older_") or (
                req_end is not None and req_end.timestamp() < (now - MAX_ALERT_CACHE_SECONDS)
            ):
                return incoming, cache_tf, False

            prev_entry = delta_base_entry or self.alert_cache.get(source)
            prev_cov_secs = min(MAX_ALERT_CACHE_SECONDS, entry_covered_seconds(prev_entry))
            if prev_entry is None and not cacheable:
                return incoming, cache_tf, False

            can_promote_30d = (
                canon_tf in ("last_60d", "last_90d", "any")
                and not truncated
            ) or (
                canon_tf == "custom"
                and not truncated
                and (req_end is None or req_end.timestamp() >= (now - 3600.0))
            )
            eff_cov_secs = (
                MAX_ALERT_CACHE_SECONDS
                if can_promote_30d
                else min(MAX_ALERT_CACHE_SECONDS, max(prev_cov_secs, 86400.0 if cacheable else 0.0))
            )
            stored_tf = (
                "last_30d"
                if can_promote_30d
                else (
                    entry_covered_timeframe(prev_entry)
                    if prev_entry is not None
                    else canonical_timeframe_for_seconds(eff_cov_secs)
                )
            )
            prev_items = prev_entry.items if prev_entry is not None else []
            keep_secs = max(eff_cov_secs, MAX_ALERT_CACHE_SECONDS if can_promote_30d else 86400.0)
            merged_items = merge_delta_items(
                prev_items, cacheable, max_age_seconds=keep_secs, now=now
            )
            merged_meta = self._merge_meta_dicts(
                prev_entry.meta if prev_entry is not None else None, meta
            )
            merged_meta["max_cache_days"] = MAX_ALERT_CACHE_DAYS
            if eff_cov_secs > 0:
                merged_meta["covered_seconds"] = eff_cov_secs
                merged_meta["covered_timeframe"] = stored_tf
                prev_since = merged_meta.get("covered_since")
                if prev_since is not None and not can_promote_30d:
                    try:
                        merged_meta["covered_since"] = max(
                            float(prev_since), now - MAX_ALERT_CACHE_SECONDS
                        )
                    except (TypeError, ValueError):
                        merged_meta["covered_since"] = now - eff_cov_secs
                else:
                    merged_meta["covered_since"] = now - eff_cov_secs
            merged_meta["last_24h_refreshed_at"] = now
            if can_promote_30d:
                merged_meta["last_full_refresh_at"] = now
            self.alert_cache.put(
                source, merged_items, timeframe=stored_tf, meta=merged_meta, fetched_at=now
            )
            return incoming, stored_tf, True

        req_secs_raw = timeframe_window_seconds(canon_tf)
        req_secs = (
            min(MAX_ALERT_CACHE_SECONDS, float(req_secs_raw))
            if req_secs_raw is not None
            else None
        )
        prev_entry = delta_base_entry or self.alert_cache.get(source)
        prev_cov_secs = min(MAX_ALERT_CACHE_SECONDS, entry_covered_seconds(prev_entry))
        prev_meta = (
            dict(prev_entry.meta)
            if (prev_entry is not None and isinstance(prev_entry.meta, Mapping))
            else {}
        )

        is_partial_merge = (
            poll_kind in ("15m", "delta", "workbench")
            or delta_base_entry is not None
            or (
                canon_tf != "custom"
                and req_secs is not None
                and prev_entry is not None
                and prev_cov_secs > req_secs
            )
            or (
                canon_tf == "custom"
                and prev_entry is not None
                and (prev_cov_secs >= 86400.0 or bool(prev_meta.get("covered_ranges")))
            )
        )

        if is_partial_merge:
            if skip_if_unchanged and prev_entry is not None:
                diff_incoming = [dict(x) for x in incoming]
                if prev_entry.items and diff_incoming:
                    self._carry_forward_cached_enrichments(
                        prev_entry.items,
                        diff_incoming,
                        source=source,
                        authoritative_note_ids=auth_ids_set,
                    )
                new_cnt, upd_cnt = compute_delta_changes(prev_entry.items, diff_incoming)
                if new_cnt == 0 and upd_cnt == 0:
                    existing_tf = entry_covered_timeframe(prev_entry)
                    return [dict(x) for x in prev_entry.items], existing_tf, False

            req_start, req_end = (
                compute_timeframe_bounds(
                    "custom",
                    date_from=date_from,
                    date_to=date_to,
                    now_utc=datetime.fromtimestamp(now, tz=UTC),
                )
                if canon_tf == "custom"
                else (None, None)
            )
            custom_span_secs = (
                max(0.0, now - req_start.timestamp() + 120.0)
                if req_start is not None
                else 0.0
            )
            if prev_entry is not None:
                keep_secs = min(
                    MAX_ALERT_CACHE_SECONDS,
                    max(prev_cov_secs, float(req_secs or FAST_POLL_WINDOW_SECONDS), custom_span_secs),
                )
            elif poll_kind == "15m":
                keep_secs = float(req_secs or FAST_POLL_WINDOW_SECONDS)
            else:
                keep_secs = min(
                    MAX_ALERT_CACHE_SECONDS,
                    max(float(req_secs or 86400.0), custom_span_secs),
                )

            stored_items = merge_delta_items(
                prev_entry.items if prev_entry is not None else [],
                incoming,
                max_age_seconds=keep_secs,
                now=now,
            )
            eff_cov_secs = (
                min(MAX_ALERT_CACHE_SECONDS, max(prev_cov_secs, float(req_secs or 0.0)))
                if canon_tf != "custom"
                else prev_cov_secs
            )
            if eff_cov_secs <= 0 and canon_tf != "custom":
                eff_cov_secs = float(req_secs or FAST_POLL_WINDOW_SECONDS)

            merged_meta = self._merge_meta_dicts(prev_meta, meta)
            merged_meta["max_cache_days"] = MAX_ALERT_CACHE_DAYS
            if canon_tf == "custom" and req_start is not None:
                start_ep = max(now - MAX_ALERT_CACHE_SECONDS, req_start.timestamp())
                end_ep = min(now, req_end.timestamp()) if req_end is not None else now
                seed_ranges = prev_meta.get("covered_ranges")
                if not seed_ranges and prev_cov_secs > 0:
                    prev_anchor = (
                        min(now, prev_entry.fetched_at)
                        if (prev_entry is not None and prev_entry.fetched_at > 0)
                        else now
                    )
                    seed_ranges = [
                        [max(now - MAX_ALERT_CACHE_SECONDS, prev_anchor - prev_cov_secs), prev_anchor]
                    ]
                coalesced = merge_covered_range(seed_ranges, start_ep, end_ep, now=now)
                merged_meta["covered_ranges"] = coalesced
                for rs, re in coalesced:
                    if re >= (now - 600.0):
                        eff_cov_secs = min(
                            MAX_ALERT_CACHE_SECONDS,
                            max(eff_cov_secs, now - rs),
                        )
                        merged_meta["covered_since"] = rs
                        break

            if prev_entry is not None and str(prev_entry.timeframe or "").startswith("custom:") and eff_cov_secs <= 0:
                stored_tf = str(prev_entry.timeframe)
            elif eff_cov_secs > 0:
                stored_tf = canonical_timeframe_for_seconds(eff_cov_secs)
            else:
                stored_tf = cache_tf

            if eff_cov_secs > 0:
                merged_meta["covered_seconds"] = eff_cov_secs
                merged_meta["covered_timeframe"] = stored_tf
                if canon_tf != "custom" or "covered_since" not in merged_meta:
                    prev_since = prev_meta.get("covered_since")
                    if prev_since is not None:
                        try:
                            merged_meta["covered_since"] = max(
                                float(prev_since), now - keep_secs
                            )
                        except (TypeError, ValueError):
                            merged_meta["covered_since"] = now - eff_cov_secs
                    else:
                        merged_meta["covered_since"] = now - eff_cov_secs
            if prev_entry is not None and prev_entry.items:
                self._carry_forward_cached_enrichments(
                    prev_entry.items,
                    stored_items,
                    source=source,
                    authoritative_note_ids=auth_ids_set,
                )

        else:
            eff_cov_secs = float(req_secs or 0.0)
            prev_details_carry: dict[str, Any] = {}
            if isinstance(prev_meta.get("details"), Mapping):
                prev_details_carry = {"details": dict(prev_meta["details"])}
            if canon_tf == "custom":
                req_start, req_end = compute_timeframe_bounds(
                    "custom",
                    date_from=date_from,
                    date_to=date_to,
                    now_utc=datetime.fromtimestamp(now, tz=UTC),
                )
                stored_items = filter_items_within_max_age(
                    incoming, max_age_seconds=MAX_ALERT_CACHE_SECONDS, now=now
                )
                stored_tf = cache_tf
                merged_meta = self._merge_meta_dicts(prev_details_carry or None, meta)
                merged_meta["max_cache_days"] = MAX_ALERT_CACHE_DAYS
                if req_start is not None:
                    start_ep = max(now - MAX_ALERT_CACHE_SECONDS, req_start.timestamp())
                    end_ep = min(now, req_end.timestamp()) if req_end is not None else now
                    merged_meta["covered_ranges"] = merge_covered_range(
                        None, start_ep, end_ep, now=now
                    )
                merged_meta["covered_seconds"] = 0.0
                merged_meta["covered_timeframe"] = cache_tf
            else:
                eff_cov_secs = min(MAX_ALERT_CACHE_SECONDS, eff_cov_secs or 86400.0)
                stored_items = filter_items_within_max_age(
                    incoming, max_age_seconds=eff_cov_secs, now=now
                )
                stored_tf = canonical_timeframe_for_seconds(eff_cov_secs)
                base_meta_full = dict(prev_details_carry)
                if prev_meta.get("last_15m_poll_at"):
                    base_meta_full["last_15m_poll_at"] = prev_meta.get("last_15m_poll_at")
                merged_meta = self._merge_meta_dicts(
                    base_meta_full or None,
                    meta,
                )
                merged_meta["max_cache_days"] = MAX_ALERT_CACHE_DAYS
                merged_meta["covered_seconds"] = eff_cov_secs
                merged_meta["covered_timeframe"] = stored_tf
                merged_meta["covered_since"] = now - eff_cov_secs
            if prev_entry is not None and prev_entry.items:
                self._carry_forward_cached_enrichments(
                    prev_entry.items,
                    stored_items,
                    source=source,
                    authoritative_note_ids=auth_ids_set,
                )

        if isinstance(merged_meta.get("details"), Mapping):
            merged_meta["details"] = reconcile_details_with_items(
                merged_meta.get("details"),
                stored_items,
                source=source,
                prev_states=prev_meta.get("item_states")
                if isinstance(prev_meta.get("item_states"), Mapping)
                else None,
                authoritative_note_ids=auth_ids_set,
            )
        merged_meta["item_states"] = build_source_item_states(
            source,
            stored_items,
            details=merged_meta.get("details")
            if isinstance(merged_meta.get("details"), Mapping)
            else None,
            prev_states=prev_meta.get("item_states")
            if isinstance(prev_meta.get("item_states"), Mapping)
            else None,
            state_synced_at=now,
            notes_synced_at=now if auth_ids_set else None,
            notes_synced_ids=auth_ids_set or None,
        )

        if poll_kind == "15m":
            merged_meta["last_15m_poll_at"] = now
        elif (req_secs is not None and req_secs >= 86400.0) or canon_tf == "last_24h":
            merged_meta["last_24h_refreshed_at"] = now
            if (req_secs is not None and req_secs > 86400.0):
                merged_meta["last_full_refresh_at"] = now
        elif canon_tf == "custom":
            merged_meta["last_full_refresh_at"] = now

        self.alert_cache.put(
            source, stored_items, timeframe=stored_tf, meta=merged_meta, fetched_at=now
        )
        self._sync_existing_unique_events_from_items(
            source,
            stored_items,
            prev_items=prev_entry.items if prev_entry is not None else None,
        )
        return stored_items, stored_tf, True

    def store_workbench_24h_items(
        self,
        source: str,
        items: Sequence[Mapping[str, Any]],
        *,
        meta: Mapping[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Persist fresh 24h workbench items while preserving any wider multi-day DB cache."""
        stored, _tf, _changed = self._store_merged_snapshot_items(
            source,
            items,
            canon_tf="last_24h",
            cache_tf="last_24h",
            meta=meta,
            poll_kind="workbench",
        )
        return stored

    def _fetch_source_items(
        self,
        source: str,
        *,
        limit: int = 100,
        force_refresh: bool = False,
        query_tf: str = "last_24h",
        query_from: str = "",
        query_to: str = "",
        is_fast_poll: bool = False,
    ) -> tuple[str, list[dict[str, Any]], dict[str, Any], bool, Exception | None]:
        """Fetch raw/normalized alerts for ``source`` with pagination support.

        Returns ``(status, items, meta, truncated, last_exc)``.
        """
        req_secs = timeframe_window_seconds(query_tf)
        multi_day = (
            query_tf in ("custom", "any")
            or query_tf.startswith("older_")
            or (req_secs is not None and req_secs > 86400.0)
        )
        want_paginate = is_fast_poll or multi_day
        max_pages = 20 if is_fast_poll else (30 if multi_day else 1)

        if source == CACHE_SOURCE_RF:
            rf_clients = self.get_rf_clients()
            if not rf_clients:
                return "unconfigured", [], {}, False, None
            core_fp = self.get_service_credential_fp("recorded_future")
            denial = None if force_refresh else self.api_access.get_denial("alerts_v3", credential_fp=core_fp)
            if denial is not None and denial.get("status_code") != 401 and len(rf_clients) == 1:
                reason = str(denial.get("reason") or "Recorded Future alerts_v3 access denied")
                sc = denial.get("status_code") if isinstance(denial.get("status_code"), int) else 403
                self._record_source_error(source, reason, status_code=sc, category="denied")
                return "denied", [], {}, False, None
            if denial is not None and denial.get("status_code") == 401:
                logger.info("Re-probing %s live after prior 401 denial (fp=%s).", source, core_fp)
            _log_source_fetch_start(source, query_tf, len(rf_clients), is_fast_poll=is_fast_poll)
            from soclens.rf_formatters import extract_alerts_v3, normalize_alert_v3

            page_limit = (
                min(1000, max(int(limit or 100), 500))
                if want_paginate
                else int(limit or 100)
            )
            all_items: list[dict[str, Any]] = []
            total_v3 = 0
            truncated = False
            last_exc: Exception | None = None
            any_ok = False
            for inst_id, inst_label, rf in rf_clients:
                try:
                    search_v3 = rf.search_alerts_v3
                    accepts_triggered = _accepts_kwarg(search_v3, "triggered")
                    accepts_offset = _accepts_kwarg(search_v3, "offset")
                    triggered = (
                        build_alerts_v3_triggered_param(
                            query_tf, date_from=query_from, date_to=query_to
                        )
                        if accepts_triggered
                        else None
                    )
                    offset = 0
                    inst_items: list[dict[str, Any]] = []
                    seen_ids: set[str] = set()
                    inst_total = 0
                    for page_idx in range(max_pages):
                        if self.shutdown_event.is_set() or self._cleaned_up:
                            return "cancelled", [], {}, truncated, None
                        call_kw: dict[str, Any] = {"limit": page_limit}
                        if triggered:
                            call_kw["triggered"] = triggered
                        if accepts_offset and offset > 0:
                            call_kw["offset"] = offset
                        raw_resp = search_v3(**call_kw)
                        raw_v3, page_total = extract_alerts_v3(raw_resp)
                        if page_total:
                            inst_total = int(page_total)
                        new_added = 0
                        for x in raw_v3:
                            norm = normalize_alert_v3(x)
                            norm["_instance_id"] = inst_id
                            norm["_instance_label"] = inst_label
                            aid = str(norm.get("id") or "")
                            if aid and aid in seen_ids:
                                continue
                            if aid:
                                seen_ids.add(aid)
                            inst_items.append(norm)
                            new_added += 1
                        if (
                            not want_paginate
                            or not accepts_offset
                            or len(raw_v3) < page_limit
                            or new_added == 0
                            or (inst_total > 0 and len(inst_items) >= inst_total)
                        ):
                            break
                        if page_idx + 1 >= max_pages:
                            truncated = True
                            break
                        offset += len(raw_v3)
                    total_v3 += int(inst_total or len(inst_items))
                    all_items.extend(inst_items)
                    any_ok = True
                except Exception as exc:
                    last_exc = exc
                    logger.warning("Alert fetch %s (%s) failed: %s", source, inst_label, exc)
            if not any_ok:
                return "error", [], {}, False, last_exc
            return "ok", all_items, {"total": total_v3}, truncated, None

        if source == CACHE_SOURCE_RF_PLAYBOOK:
            rf_clients = self.get_rf_clients()
            if not rf_clients:
                return "unconfigured", [], {}, False, None
            core_fp = self.get_service_credential_fp("recorded_future")
            denial = None if force_refresh else self.api_access.get_denial("playbook_alerts", credential_fp=core_fp)
            if denial is not None and denial.get("status_code") != 401 and len(rf_clients) == 1:
                reason = str(denial.get("reason") or "Recorded Future playbook_alerts access denied")
                sc = denial.get("status_code") if isinstance(denial.get("status_code"), int) else 403
                self._record_source_error(source, reason, status_code=sc, category="denied")
                return "denied", [], {}, False, None
            if denial is not None and denial.get("status_code") == 401:
                logger.info("Re-probing %s live after prior 401 denial (fp=%s).", source, core_fp)
            if not any(callable(getattr(cli, "search_playbook_alerts", None)) for _, _, cli in rf_clients):
                return "unavailable", [], {}, False, None
            _log_source_fetch_start(source, query_tf, len(rf_clients), is_fast_poll=is_fast_poll)
            from soclens.rf_formatters import (
                extract_playbook_alerts,
                normalize_playbook_alert,
            )

            page_limit = (
                min(500, max(int(limit or 100), 250))
                if want_paginate
                else int(limit or 100)
            )
            all_pb_items: list[dict[str, Any]] = []
            total_pb = 0
            truncated = False
            last_exc = None
            any_ok = False
            for inst_id, inst_label, rf in rf_clients:
                search_pb = getattr(rf, "search_playbook_alerts", None)
                if not callable(search_pb):
                    continue
                inst_key = str(inst_id or inst_label or "default")
                try:
                    accepts_updated = _accepts_kwarg(search_pb, "updated_range")
                    accepts_offset = _accepts_kwarg(search_pb, "offset")
                    pb_range = (
                        build_playbook_date_range(
                            query_tf, date_from=query_from, date_to=query_to
                        )
                        if accepts_updated and inst_key not in self._pb_updated_range_unsupported
                        else None
                    )
                    next_offset: str | None = None
                    pb_seen_offsets: set[str] = set()
                    pb_seen_ids: set[str] = set()
                    pb_inst_items: list[dict[str, Any]] = []
                    inst_total_pb = 0
                    for page_idx in range(max_pages):
                        if self.shutdown_event.is_set() or self._cleaned_up:
                            return "cancelled", [], {}, truncated, None
                        pb_call_kw: dict[str, Any] = {"limit": page_limit}
                        if pb_range:
                            pb_call_kw["updated_range"] = pb_range
                        if accepts_offset and next_offset:
                            pb_call_kw["offset"] = next_offset
                        try:
                            raw_resp = search_pb(**pb_call_kw)
                        except RecordedFutureError as exc:
                            if exc.status_code not in (400, 422) or "updated_range" not in pb_call_kw:
                                raise
                            logger.info(
                                "Alert fetch %s (%s) retrying without updated_range after HTTP %s.",
                                source,
                                inst_label,
                                exc.status_code,
                            )
                            self._pb_updated_range_unsupported.add(inst_key)
                            pb_range = None
                            fallback_kw: dict[str, Any] = {"limit": page_limit}
                            if accepts_offset and next_offset:
                                fallback_kw["offset"] = next_offset
                            raw_resp = search_pb(**fallback_kw)
                        raw_pb, page_total_pb = extract_playbook_alerts(raw_resp)
                        if page_total_pb:
                            inst_total_pb = int(page_total_pb)
                        new_added = 0
                        for x in raw_pb:
                            norm = normalize_playbook_alert(x)
                            norm["_instance_id"] = inst_id
                            norm["_instance_label"] = inst_label
                            aid = str(norm.get("id") or norm.get("playbook_alert_id") or "")
                            if aid and aid in pb_seen_ids:
                                continue
                            if aid:
                                pb_seen_ids.add(aid)
                            pb_inst_items.append(norm)
                            new_added += 1
                        resp_next = (
                            str(raw_resp.get("next_offset") or "")
                            if isinstance(raw_resp, Mapping)
                            else ""
                        )
                        if (
                            not want_paginate
                            or not accepts_offset
                            or not resp_next
                            or resp_next in pb_seen_offsets
                            or new_added == 0
                        ):
                            break
                        if page_idx + 1 >= max_pages:
                            truncated = True
                            break
                        pb_seen_offsets.add(resp_next)
                        next_offset = resp_next
                    total_pb += int(inst_total_pb or len(pb_inst_items))
                    all_pb_items.extend(pb_inst_items)
                    any_ok = True
                except Exception as exc:
                    last_exc = exc
                    logger.warning("Alert fetch %s (%s) failed: %s", source, inst_label, exc)
            if not any_ok:
                return "error", [], {}, False, last_exc
            return "ok", all_pb_items, {"total": total_pb}, truncated, None

        if source == CACHE_SOURCE_ES:
            es_clients = self.get_splunk_es_clients()
            if not es_clients:
                return "unconfigured", [], {}, False, None
            es_fp = self.get_service_credential_fp("splunk_es")
            denial = None if force_refresh else self.api_access.get_denial("splunk_es", credential_fp=es_fp)
            if denial is not None and denial.get("status_code") != 401 and len(es_clients) == 1:
                reason = str(denial.get("reason") or "Splunk ES access denied")
                sc = denial.get("status_code") if isinstance(denial.get("status_code"), int) else 403
                self._record_source_error(source, reason, status_code=sc, category="denied")
                return "denied", [], {}, False, None
            es_earliest, es_latest = _es_earliest_latest(
                query_tf, date_from=query_from, date_to=query_to
            )
            _log_source_fetch_start(source, query_tf, len(es_clients), is_fast_poll=is_fast_poll)
            page_limit = min(100, max(1, int(limit or 100)))
            all_es_items: list[dict[str, Any]] = []
            truncated = False
            last_exc = None
            any_ok = False
            for inst_id, inst_label, es in es_clients:
                try:
                    es_inst_items: list[dict[str, Any]] = []
                    es_seen_ids: set[str] = set()
                    hybrid_fn = getattr(es, "query_findings_hybrid", None)
                    if callable(hybrid_fn):
                        accepts_earliest = _accepts_kwarg(hybrid_fn, "earliest")
                        accepts_latest = _accepts_kwarg(hybrid_fn, "latest")
                        accepts_item_type = _accepts_kwarg(hybrid_fn, "item_type")
                        accepts_offset = _accepts_kwarg(hybrid_fn, "offset")
                        offset = 0
                        for page_idx in range(max_pages):
                            if self.shutdown_event.is_set() or self._cleaned_up:
                                return "cancelled", [], {}, truncated, None
                            es_kw: dict[str, Any] = {"limit": page_limit}
                            if accepts_earliest:
                                es_kw["earliest"] = es_earliest
                            if accepts_latest:
                                es_kw["latest"] = es_latest
                            if accepts_item_type:
                                es_kw["item_type"] = "all"
                            if accepts_offset and offset > 0:
                                es_kw["offset"] = offset
                            hres = hybrid_fn(**es_kw)
                            if isinstance(hres, dict):
                                batch = [
                                    dict(x) for x in (hres.get("items") or []) if isinstance(x, Mapping)
                                ]
                                total_hint = int(hres.get("total") or 0)
                            elif isinstance(hres, list):
                                batch = [dict(x) for x in hres if isinstance(x, Mapping)]
                                total_hint = 0
                            else:
                                batch = []
                                total_hint = 0
                            new_added = 0
                            for item in batch:
                                item["_instance_id"] = inst_id
                                item["_instance_label"] = inst_label
                                eid = str(item.get("id") or item.get("event_id") or "")
                                if eid and eid in es_seen_ids:
                                    continue
                                if eid:
                                    es_seen_ids.add(eid)
                                es_inst_items.append(item)
                                new_added += 1
                            if (
                                not want_paginate
                                or not accepts_offset
                                or len(batch) < page_limit
                                or new_added == 0
                                or (total_hint > 0 and len(es_inst_items) >= total_hint)
                            ):
                                break
                            if page_idx + 1 >= max_pages:
                                truncated = True
                                break
                            offset += len(batch)
                    else:
                        list_fn = es.list_notables
                        es_kw = {"limit": max(int(limit or 100), 1000) if want_paginate else int(limit or 100)}
                        if _accepts_kwarg(list_fn, "earliest"):
                            es_kw["earliest"] = es_earliest
                        if _accepts_kwarg(list_fn, "latest"):
                            es_kw["latest"] = es_latest
                        for item in list_fn(**es_kw):
                            if isinstance(item, Mapping):
                                row = dict(item)
                                row["_instance_id"] = inst_id
                                row["_instance_label"] = inst_label
                                es_inst_items.append(row)
                    list_notes_bulk_fn = (
                        getattr(es, "_list_notes_bulk_detailed", None)
                        or getattr(es, "list_notes_bulk", None)
                    )
                    list_notes_fn = getattr(es, "list_notes_hybrid", None) or getattr(es, "list_notes", None)
                    if callable(list_notes_bulk_fn) or callable(list_notes_fn):
                        notes_targets: list[tuple[dict[str, Any], str]] = []
                        for item in es_inst_items:
                            raw_item_val = item.get("raw")
                            raw_sub: Mapping[Any, Any] = raw_item_val if isinstance(raw_item_val, Mapping) else {}
                            expect_notes = bool(
                                item.get("has_notes")
                                or raw_sub.get("has_notes")
                                or int(item.get("note_count") or raw_sub.get("note_count") or raw_sub.get("count_notes") or 0) > 0
                            )
                            if not expect_notes or item.get("notes"):
                                continue
                            eid = str(item.get("event_id") or item.get("finding_id") or item.get("id") or "").strip()
                            if eid:
                                notes_targets.append((item, eid))
                        if notes_targets:
                            fetched_map: dict[str, list[Any]] = {}
                            if callable(getattr(es, "_list_notes_bulk_detailed", None)):
                                bulk_res, _bulk_meta = es._list_notes_bulk_detailed(
                                    [it_ref for it_ref, _ in notes_targets]
                                )
                                fetched_map = {
                                    k: list(v.get("items") or [])
                                    for k, v in bulk_res.items()
                                    if isinstance(v, Mapping)
                                }
                            elif callable(getattr(es, "list_notes_bulk", None)):
                                bulk_res = es.list_notes_bulk(
                                    [it_ref for it_ref, _ in notes_targets]
                                )
                                fetched_map = {
                                    k: list(v.get("items") or [])
                                    for k, v in bulk_res.items()
                                    if isinstance(v, Mapping)
                                }
                            elif callable(list_notes_fn):
                                def _fetch_es_notes(eid_val: str, fn: Any = list_notes_fn) -> Any:
                                    res = fn(eid_val)
                                    return res.get("items") if isinstance(res, Mapping) else []

                                fetched_map = self._fetch_notes_batch_concurrent(
                                    [eid for _, eid in notes_targets],
                                    _fetch_es_notes,
                                    thread_prefix="soclens-es-fetch-notes",
                                    max_workers=2,
                                )
                            for it_ref, eid_val in notes_targets:
                                if eid_val not in fetched_map:
                                    continue
                                merged = merge_normalized_notes(
                                    it_ref.get("notes") or [],
                                    fetched_map[eid_val],
                                    default_source="splunk_es",
                                )
                                if merged:
                                    it_ref["notes"] = merged
                                    cnt, latest = summarize_notes(merged)
                                    it_ref["notes_count"] = cnt
                                    it_ref["latest_note"] = latest
                    all_es_items.extend(es_inst_items)
                    any_ok = True
                except Exception as exc:
                    last_exc = exc
                    logger.warning("Alert fetch %s (%s) failed: %s", source, inst_label, exc)
            if not any_ok:
                return "error", [], {}, False, last_exc
            return "ok", all_es_items, {"earliest": es_earliest}, truncated, None

        if source == CACHE_SOURCE_S1:
            s1_clients = self.get_s1_clients()
            if not s1_clients:
                return "unconfigured", [], {}, False, None
            s1_fp = self.get_service_credential_fp("sentinelone")
            denial = None if force_refresh else self.api_access.get_denial("sentinelone", credential_fp=s1_fp)
            if denial is not None and denial.get("status_code") != 401 and len(s1_clients) == 1:
                reason = str(denial.get("reason") or "SentinelOne access denied")
                sc = denial.get("status_code") if isinstance(denial.get("status_code"), int) else 403
                self._record_source_error(source, reason, status_code=sc, category="denied")
                return "denied", [], {}, False, None
            _log_source_fetch_start(source, query_tf, len(s1_clients), is_fast_poll=is_fast_poll)
            s1_limit = (
                max(int(limit or 100), 2000 if is_fast_poll else 1000)
                if want_paginate
                else int(limit or 100)
            )
            all_s1_items: list[dict[str, Any]] = []
            truncated = False
            last_exc = None
            any_ok = False
            for inst_id, inst_label, s1 in s1_clients:
                try:
                    s1_fn = s1.list_unified_alerts
                    s1_kw: dict[str, Any] = {"limit": s1_limit}
                    if _accepts_kwarg(s1_fn, "created_after") or _accepts_kwarg(s1_fn, "created_before"):
                        start_dt, end_dt = compute_timeframe_bounds(
                            query_tf, date_from=query_from, date_to=query_to
                        )
                        if start_dt and _accepts_kwarg(s1_fn, "created_after"):
                            s1_kw["created_after"] = start_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                        if end_dt and _accepts_kwarg(s1_fn, "created_before"):
                            s1_kw["created_before"] = end_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                    if want_paginate and _accepts_kwarg(s1_fn, "max_pages"):
                        s1_kw["max_pages"] = max_pages
                    inst_items = [dict(x) for x in s1_fn(**s1_kw) if isinstance(x, Mapping)]
                    if len(inst_items) >= s1_limit:
                        truncated = True
                    for item in inst_items:
                        item["_instance_id"] = inst_id
                        item["_instance_label"] = inst_label
                        all_s1_items.append(item)
                    list_s1_notes = getattr(s1, "list_threat_notes", None)
                    if callable(list_s1_notes):
                        s1_note_targets: list[tuple[dict[str, Any], str]] = []
                        for item in inst_items:
                            if str(item.get("recordType") or "") == "cloud_alert":
                                continue
                            raw_ti_val = item.get("threatInfo")
                            tinfo: Mapping[Any, Any] = raw_ti_val if isinstance(raw_ti_val, Mapping) else {}
                            if not (item.get("noteExists") or tinfo.get("noteExists")):
                                continue
                            tid = str(item.get("id") or "").strip()
                            if tid and not item.get("notes"):
                                s1_note_targets.append((item, tid))
                        if s1_note_targets:
                            def _fetch_s1_notes(tid_val: str, fn: Any = list_s1_notes) -> Any:
                                return fn(tid_val, limit=100, max_pages=3)

                            fetched_s1_map = self._fetch_notes_batch_concurrent(
                                [tid for _, tid in s1_note_targets],
                                _fetch_s1_notes,
                                thread_prefix="soclens-s1-fetch-notes",
                            )
                            for it_ref, tid_val in s1_note_targets:
                                if tid_val not in fetched_s1_map:
                                    continue
                                merged = merge_normalized_notes(
                                    it_ref.get("notes") or [],
                                    fetched_s1_map[tid_val],
                                    default_source="sentinelone",
                                )
                                if merged:
                                    it_ref["notes"] = merged
                                    cnt, latest = summarize_notes(merged)
                                    it_ref["notes_count"] = cnt
                                    it_ref["latest_note"] = latest
                    any_ok = True
                except Exception as exc:
                    last_exc = exc
                    logger.warning("Alert fetch %s (%s) failed: %s", source, inst_label, exc)
            if not any_ok:
                return "error", [], {}, False, last_exc
            return "ok", all_s1_items, {}, truncated, None

        return "unknown_source", [], {}, False, None

    def _preload_single_source(
        self,
        source: str,
        *,
        limit: int = 100,
        force_refresh: bool = False,
        timeframe: str = "last_24h",
        date_from: str = "",
        date_to: str = "",
        delta_only: bool = False,
    ) -> str:
        if self.shutdown_event.is_set() or self._cleaned_up:
            return "cancelled"
        started = time.perf_counter()
        canon_tf, cache_tf, clean_from, clean_to = resolve_queue_timeframe(
            timeframe, date_from=date_from, date_to=date_to
        )
        delta_base_entry: Any = None
        query_tf = canon_tf
        query_from = clean_from
        query_to = clean_to
        if (
            delta_only
            and canon_tf == "last_24h"
            and not clean_from
            and not clean_to
        ):
            cand = self.alert_cache.get(source)
            if (
                cand is not None
                and entry_covered_seconds(cand) >= 86400.0
                and cand.fetched_at > 0
                and (time.time() - cand.fetched_at) < 43200.0
            ):
                delta_base_entry = cand
                delta_since = max(0.0, cand.fetched_at - 60.0)
                query_tf = "custom"
                query_from = datetime.fromtimestamp(delta_since, tz=UTC).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                )
                query_to = ""

        status, fetched_items, fetch_meta, truncated, last_exc = self._fetch_source_items(
            source,
            limit=limit,
            force_refresh=force_refresh,
            query_tf=query_tf,
            query_from=query_from,
            query_to=query_to,
            is_fast_poll=False,
        )
        if self.shutdown_event.is_set() or self._cleaned_up:
            return "cancelled"
        if status != "ok":
            if status in ("unconfigured", "denied", "unavailable", "cancelled", "unknown_source"):
                return status
            assert last_exc is not None
            cap_by_source = {
                CACHE_SOURCE_RF: ("recorded_future", "alerts_v3"),
                CACHE_SOURCE_RF_PLAYBOOK: ("recorded_future", "playbook_alerts"),
                CACHE_SOURCE_ES: ("splunk_es", "splunk_es"),
                CACHE_SOURCE_S1: ("sentinelone", "sentinelone"),
            }
            svc_name, cap_name = cap_by_source.get(source, ("", ""))
            denied = (
                self.record_service_access_denial(svc_name, last_exc, capability=cap_name)
                if svc_name
                else False
            )
            sc, cat = self._classify_source_exception(last_exc)
            err_obj = self._record_source_error(
                source, str(last_exc), status_code=sc, category="denied" if denied else cat
            )
            logger.warning("Alert preload %s failed: %s", source, err_obj["message"])
            return "denied" if denied else "error"

        if source == CACHE_SOURCE_S1:
            try:
                fetched_items = self.s1_site_resolver.resolve_items(
                    fetched_items,
                    allow_live_api=True,
                    include_es_assets=False,
                    persist=True,
                )
            except Exception as exc:
                logger.debug("S1 site resolution during preload skipped: %s", exc)

        stored_items, stored_tf, _written = self._store_merged_snapshot_items(
            source,
            fetched_items,
            canon_tf=canon_tf,
            cache_tf=cache_tf,
            date_from=clean_from,
            date_to=clean_to,
            meta=fetch_meta,
            delta_base_entry=delta_base_entry,
            poll_kind="24h" if (canon_tf == "last_24h" and delta_base_entry is None) else ("delta" if delta_base_entry is not None else "full"),
            truncated=truncated,
            skip_if_unchanged=(delta_base_entry is not None),
        )

        self._clear_source_error(source)
        avail_cap = {
            CACHE_SOURCE_RF: ("recorded_future", "alerts_v3"),
            CACHE_SOURCE_RF_PLAYBOOK: ("recorded_future", "playbook_alerts"),
            CACHE_SOURCE_ES: ("splunk_es", "splunk_es"),
            CACHE_SOURCE_S1: ("sentinelone", "sentinelone"),
        }.get(source)
        if avail_cap is not None:
            cred_fp = self.get_service_credential_fp(avail_cap[0])
            self.api_access.record_available(avail_cap[1], credential_fp=cred_fp)

        entry = self.alert_cache.get(source)
        cov_tf = entry_covered_timeframe(entry) if entry is not None else stored_tf
        cov_secs = entry_covered_seconds(entry) if entry is not None else 0.0
        logger.info(
            "Alert preload %s complete: %d fetched (%d stored) in %.2fs (requested=%s, cached=%s, delta=%s).",
            source,
            len(fetched_items),
            len(stored_items),
            time.perf_counter() - started,
            cache_tf,
            cov_tf,
            delta_base_entry is not None,
        )
        if _written and not self.shutdown_event.is_set():
            self.sse_bus.publish(
                "cache_updated",
                {
                    "source": source,
                    "count": len(stored_items),
                    "timeframe": stored_tf,
                    "covered_timeframe": cov_tf,
                    "covered_seconds": cov_secs,
                    "poll": "24h" if canon_tf == "last_24h" else "full",
                },
            )
        if _written and source == CACHE_SOURCE_ES:
            try:
                refresh_res = self.s1_site_resolver.refresh_cached_s1_items(
                    es_items=stored_items,
                    persist=True,
                )
                if refresh_res.get("cache_updated") and not self.shutdown_event.is_set():
                    self.sse_bus.publish(
                        "cache_updated",
                        {
                            "source": CACHE_SOURCE_S1,
                            "count": int(refresh_res.get("cache_count") or 0),
                            "timeframe": str(refresh_res.get("timeframe") or stored_tf),
                        },
                    )
            except Exception as exc:
                logger.debug("S1 site re-enrichment after ES preload skipped: %s", exc)
        return "done"

    def _run_fast_poll_source(self, source: str) -> str:
        """Poll the last 15 minutes (with gap-recovery lookback) under a distributed lease."""
        if self.shutdown_event.is_set() or self._cleaned_up:
            return "cancelled"
        if self.storage_error is not None:
            return "no_storage"

        lease_key = f"alert_15m_poll:{source}"
        ident = self.get_analyst_identity()
        holder_id = str(ident.get("analyst_id") or "").strip()
        workstation_id = str(ident.get("workstation_id") or "").strip()
        try:
            acquired, lease_info = self.storage.try_acquire_sync_lease(
                lease_key,
                scope="alert_15m_poll",
                source=source,
                timeframe="last_15m",
                holder_id=holder_id,
                workstation_id=workstation_id,
                instance_id=self._instance_id,
                ttl_seconds=45.0,
            )
        except Exception as exc:
            logger.debug("15m fast poll lease check failed for %s: %s", source, exc)
            return "error"

        if not acquired:
            return "locked_by_peer"

        now = time.time()
        entry = self.alert_cache.get(source)
        prev_poll_ts = float((lease_info or {}).get("last_fetched_at") or 0.0)
        if prev_poll_ts <= 0.0 and entry is not None and isinstance(entry.meta, Mapping):
            prev_poll_ts = float(
                entry.meta.get("last_15m_poll_at")
                or entry.meta.get("last_24h_refreshed_at")
                or entry.fetched_at
                or 0.0
            )
        lookback_secs = FAST_POLL_WINDOW_SECONDS
        if prev_poll_ts > 0.0:
            elapsed = max(0.0, now - prev_poll_ts)
            if elapsed > (FAST_POLL_WINDOW_SECONDS - 120.0):
                lookback_secs = min(86400.0, elapsed + 120.0)
        query_from = datetime.fromtimestamp(
            max(0.0, now - lookback_secs), tz=UTC
        ).strftime("%Y-%m-%dT%H:%M:%SZ")

        status = "error"
        poll_ok = False
        err_msg = ""
        try:
            fetch_status, fetched_items, fetch_meta, _truncated, last_exc = self._fetch_source_items(
                source,
                limit=100,
                force_refresh=False,
                query_tf="custom",
                query_from=query_from,
                query_to="",
                is_fast_poll=True,
            )
            if self.shutdown_event.is_set() or self._cleaned_up:
                return "cancelled"
            if fetch_status in ("unconfigured", "denied", "unavailable"):
                status = fetch_status
                err_msg = str((self.get_source_errors().get(source) or {}).get("message") or "")
                return status
            if fetch_status != "ok" or last_exc is not None:
                sc, cat = self._classify_source_exception(last_exc) if last_exc else (None, "error")
                err_obj = self._record_source_error(
                    source,
                    str(last_exc or "15m poll failed"),
                    status_code=sc,
                    category=cat,
                )
                err_msg = str(err_obj.get("message") or "")
                failures, _next_at = self._fast_poll_backoff.get(source, (0, 0.0))
                failures += 1
                interval = max(10, get_source_fast_poll_seconds(source))
                delay = min(
                    900.0,
                    max(float(interval) * (2 ** min(failures, 4)), 30.0 * (2 ** min(failures - 1, 4))),
                )
                self._fast_poll_backoff[source] = (failures, time.time() + delay)
                status = "error"
                return status

            self._fast_poll_backoff.pop(source, None)
            self._clear_source_error(source)
            poll_ok = True

            if source == CACHE_SOURCE_S1 and fetched_items:
                try:
                    fetched_items = self.s1_site_resolver.resolve_items(
                        fetched_items,
                        allow_live_api=False,
                        include_es_assets=False,
                        persist=False,
                    )
                except Exception as exc:
                    logger.debug("S1 site resolution during 15m poll skipped: %s", exc)

            # Hydrate latest cluster snapshot and reconcile cached items outside the 15m poll window
            # so upstream state changes (closures, reassignments, verdicts, notes) sync automatically.
            self._sync_hydrate_from_storage([source], emit_sse=False)
            self._reconcile_cached_items_for_poll(
                source,
                fetched_items=fetched_items,
                fetch_meta=fetch_meta,
            )
            stored_items, stored_tf, changed = self._store_merged_snapshot_items(
                source,
                fetched_items,
                canon_tf="last_15m",
                cache_tf="last_15m",
                meta={**fetch_meta, "last_15m_checked_at": now},
                poll_kind="15m",
                skip_if_unchanged=True,
            )
            if changed:
                cur_entry = self.alert_cache.get(source)
                cov_tf = entry_covered_timeframe(cur_entry) if cur_entry is not None else stored_tf
                cov_secs = entry_covered_seconds(cur_entry) if cur_entry is not None else 0.0
                if not self.shutdown_event.is_set():
                    self.sse_bus.publish(
                        "cache_updated",
                        {
                            "source": source,
                            "count": len(stored_items),
                            "timeframe": stored_tf,
                            "covered_timeframe": cov_tf,
                            "covered_seconds": cov_secs,
                            "poll": "15m",
                        },
                    )
                if source == CACHE_SOURCE_ES:
                    try:
                        self.s1_site_resolver.refresh_cached_s1_items(
                            es_items=stored_items, persist=True
                        )
                    except Exception:
                        pass
            status = "done" if changed else "unchanged"
            return status
        finally:
            try:
                self.storage.release_sync_lease(
                    lease_key,
                    instance_id=self._instance_id,
                    status="error" if (not poll_ok and status == "error") else "idle",
                    last_fetched_at=now if poll_ok else None,
                    error_message=err_msg,
                )
            except Exception as exc:
                logger.debug("Failed to release 15m poll lease %s: %s", lease_key, exc)

    def _spawn_fast_poll_refresh(self, source: str) -> bool:
        """Launch a single-flight daemon thread to run a 15m fast poll for ``source``."""
        if self.shutdown_event.is_set() or self._cleaned_up:
            return False
        rt_ref = weakref.ref(self)
        with self._preload_lock:
            if source in self._fast_poll_inflight or source in self._preload_inflight:
                return False
            self._fast_poll_inflight.add(source)

            def _worker(source_name: str = source) -> None:
                try:
                    rt = rt_ref()
                    if rt is not None and not rt.shutdown_event.is_set():
                        rt._run_fast_poll_source(source_name)
                except Exception as exc:
                    logger.warning("Fast poll thread %s error: %s", source_name, exc)
                finally:
                    rt = rt_ref()
                    if rt is not None:
                        with rt._preload_lock:
                            rt._fast_poll_inflight.discard(source_name)
                            rt._fast_poll_threads.pop(source_name, None)

            th = threading.Thread(
                target=_worker,
                name=f"soclens-fast-poll-{source}",
                daemon=True,
            )
            self._fast_poll_threads[source] = th
            th.start()
        return True

    def _maybe_trigger_fast_poll_refresh(
        self,
        snap: Mapping[str, Any],
        *,
        peers: Sequence[Mapping[str, Any]] | None = None,
    ) -> list[str]:
        """Elect one connected peer via round-robin to poll last 15m events safely."""
        if (
            self.shutdown_event.is_set()
            or self._cleaned_up
            or self.storage_error is not None
            or is_settings_locked()
        ):
            return []
        if _get_session_override_obj(self.session_state, "preload_alerts") is False:
            return []
        if peers is None:
            try:
                peers = self.storage.list_active_sync_peers()
            except Exception:
                return []
        if not peers:
            return []

        now = time.time()
        refresh_leases_map = snap.get("sync_leases") or {}
        fast_leases_map = snap.get("fast_poll_leases")
        if fast_leases_map is None:
            try:
                fast_leases_map = {
                    str(r.get("lease_key") or ""): r
                    for r in self.storage.list_sync_leases(scope="alert_15m_poll")
                }
            except Exception:
                fast_leases_map = {}

        busy_refresh = {
            str(v.get("source") or "")
            for v in refresh_leases_map.values()
            if isinstance(v, Mapping)
        }
        busy_fast = {
            str(v.get("source") or "")
            for v in fast_leases_map.values()
            if isinstance(v, Mapping)
            and str(v.get("status") or "") == "running"
            and float(v.get("expires_at") or 0.0) > now
        }

        triggered: list[str] = []
        for src in _PRELOAD_SOURCES_DEFAULT:
            interval = get_source_fast_poll_seconds(src)
            if interval <= 0:
                continue
            if src in busy_refresh or src in busy_fast:
                continue
            with self._preload_lock:
                if src in self._fast_poll_inflight or src in self._preload_inflight:
                    continue
            _failures, next_allowed = self._fast_poll_backoff.get(src, (0, 0.0))
            if now < next_allowed:
                continue

            lease_row = fast_leases_map.get(f"alert_15m_poll:{src}")
            last_polled = (
                float(lease_row.get("last_fetched_at") or 0.0)
                if isinstance(lease_row, Mapping)
                else 0.0
            )
            entry = self.alert_cache.get(src)
            if entry is not None and isinstance(entry.meta, Mapping):
                last_polled = max(
                    last_polled,
                    float(entry.meta.get("last_15m_poll_at") or 0.0),
                )
            age = now - last_polled
            if age < float(interval):
                continue

            bucket = int(now // max(1, interval))
            src_offset = sum(ord(ch) for ch in src) + 1
            owner_idx = (bucket + src_offset) % len(peers)
            is_owner = str(peers[owner_idx].get("instance_id") or "") == self._instance_id
            grace = max(15, min(60, interval // 2))
            is_fallback = age >= float(interval + grace)
            if not (is_owner or is_fallback):
                continue

            if self._spawn_fast_poll_refresh(src):
                triggered.append(src)
        return triggered

    def _maybe_trigger_round_robin_refresh(
        self,
        snap: Mapping[str, Any],
        *,
        peers: Sequence[Mapping[str, Any]] | None = None,
    ) -> list[str]:
        """Elect one connected peer per source via round-robin to refresh the last 24h."""
        if (
            self.shutdown_event.is_set()
            or self._cleaned_up
            or self.storage_error is not None
            or is_settings_locked()
        ):
            return []
        if _get_session_override_obj(self.session_state, "preload_alerts") is False:
            return []
        if peers is None:
            try:
                peers = self.storage.list_active_sync_peers()
            except Exception:
                return []
        if not peers:
            return []

        now = time.time()
        snaps_map = snap.get("alert_snapshots") or {}
        leases_map = snap.get("sync_leases") or {}
        active_sources = {
            str(v.get("source") or "")
            for v in leases_map.values()
            if isinstance(v, Mapping)
        }
        try:
            refresh_leases = {
                str(r.get("source") or ""): r
                for r in self.storage.list_sync_leases(scope="alert_refresh")
            }
        except Exception:
            refresh_leases = {}
        triggered: list[str] = []

        for src in _PRELOAD_SOURCES_DEFAULT:
            interval = get_source_refresh_seconds(src)
            if interval <= 0:
                continue
            if src in active_sources:
                continue
            with self._preload_lock:
                if src in self._preload_inflight or src in self._fast_poll_inflight:
                    continue
            _failures, next_allowed = self._refresh_backoff.get(src, (0, 0.0))
            if now < next_allowed:
                continue

            sig = snaps_map.get(src)
            snap_ts = (
                float(sig[1] or 0.0)
                if isinstance(sig, (list, tuple)) and len(sig) >= 2
                else 0.0
            )
            lease_row = refresh_leases.get(src)
            lease_ts = (
                float(lease_row.get("last_fetched_at") or 0.0)
                if isinstance(lease_row, Mapping)
                else 0.0
            )
            entry = self.alert_cache.get(src)
            meta = entry.meta if (entry is not None and isinstance(entry.meta, Mapping)) else {}
            meta_24h = float(meta.get("last_24h_refreshed_at") or 0.0)
            meta_15m = float(meta.get("last_15m_poll_at") or 0.0)
            explicit_24h = max(meta_24h, lease_ts)
            if meta_15m > 0.0 and meta_15m >= explicit_24h:
                # Ignore snapshot mtimes written solely by the 15m poll so 24h refresh isn't starved.
                last_fetched = explicit_24h
            else:
                last_fetched = max(explicit_24h, snap_ts)

            age = now - last_fetched
            if age < float(interval):
                continue

            bucket = int(now // max(1, interval))
            src_offset = sum(ord(ch) for ch in src)
            owner_idx = (bucket + src_offset) % len(peers)
            is_owner = str(peers[owner_idx].get("instance_id") or "") == self._instance_id
            is_fallback = age >= float(interval + 30)
            if not (is_owner or is_fallback):
                continue

            if self._spawn_background_refresh(src, delta_only=False):
                triggered.append(src)

        try:
            pol = self.ai_policy_store.load()
            if (
                bool(getattr(pol, "auto_env_discovery_enabled", False))
                or bool(getattr(pol, "auto_splunk_learning_enabled", False))
                or bool(getattr(pol, "auto_s1_learning_enabled", False))
            ):
                self.trigger_background_env_discovery(force=False, cooldown_seconds=21600.0)
        except Exception:
            pass
        return triggered

    def _spawn_background_refresh(self, source: str, *, delta_only: bool = False) -> bool:
        """Launch a single-flight background thread to refresh the last 24h for ``source`` under lease."""
        if self.shutdown_event.is_set() or self._cleaned_up:
            return False
        rt_ref = weakref.ref(self)
        with self._preload_lock:
            if source in self._preload_inflight:
                return False
            self._preload_inflight.add(source)
            self._preload_status[source] = "running"
            done_ev = self._preload_done_events.get(source)
            if done_ev is None:
                done_ev = threading.Event()
                self._preload_done_events[source] = done_ev
            done_ev.clear()

            def _worker(source_name: str = source, ev: threading.Event = done_ev) -> None:
                status = "cancelled"
                try:
                    rt = rt_ref()
                    if rt is not None and not rt.shutdown_event.is_set():
                        status = rt._run_with_distributed_lease(
                            source_name,
                            force_refresh=True,
                            timeframe="last_24h",
                            delta_only=delta_only,
                            wait_timeout=0.0,
                        )
                        if status == "error":
                            failures, _ = rt._refresh_backoff.get(source_name, (0, 0.0))
                            failures += 1
                            interval = max(30, get_source_refresh_seconds(source_name))
                            delay = min(1800.0, float(interval) * (2 ** min(failures - 1, 3)))
                            rt._refresh_backoff[source_name] = (failures, time.time() + delay)
                        elif status in ("done", "cached", "cached_shared"):
                            rt._refresh_backoff.pop(source_name, None)
                except Exception as exc:
                    status = "error"
                    logger.warning("Background refresh thread %s error: %s", source_name, exc)
                finally:
                    rt = rt_ref()
                    if rt is not None:
                        with rt._preload_lock:
                            rt._preload_inflight.discard(source_name)
                            rt._preload_status[source_name] = status
                            rt._preload_threads.pop(source_name, None)
                    ev.set()

            th = threading.Thread(
                target=_worker,
                name=f"soclens-auto-refresh-{source}",
                daemon=True,
            )
            self._preload_threads[source] = th
            th.start()
        return True

    def _sync_hydrate_from_storage(
        self,
        sources: Sequence[str] | None = None,
        *,
        emit_sse: bool = True,
    ) -> list[str]:
        """Hydrate newer or wider alert snapshots from backing DB into ``alert_cache``."""
        if (
            self.storage_error is not None
            or self.shutdown_event.is_set()
            or self._cleaned_up
            or self._is_real_db_blocked_for_ai()
        ):
            return []
        try:
            updated = self.alert_cache.refresh_from_storage(sources)
        except Exception as exc:
            logger.debug("Storage snapshot hydration skipped: %s", exc)
            return []
        if emit_sse and updated and not self.shutdown_event.is_set():
            for src in updated:
                entry = self.alert_cache.get(src)
                if entry is not None:
                    self.sse_bus.publish(
                        "cache_updated",
                        {
                            "source": src,
                            "count": len(entry.items),
                            "timeframe": entry.timeframe,
                            "covered_timeframe": entry_covered_timeframe(entry),
                            "covered_seconds": entry_covered_seconds(entry),
                            "sync": "db_sync",
                        },
                    )
        return updated

    def _run_with_distributed_lease(
        self,
        source: str,
        *,
        limit: int = 100,
        force_refresh: bool = False,
        timeframe: str = "last_24h",
        date_from: str = "",
        date_to: str = "",
        wait_timeout: float = 2.0,
        delta_only: bool = True,
    ) -> str:
        """Coordinate alert refresh across multiple workstations via DB sync leases."""
        if self.shutdown_event.is_set() or self._cleaned_up:
            return "cancelled"
        canon_tf, cache_tf, clean_from, clean_to = resolve_queue_timeframe(
            timeframe, date_from=date_from, date_to=date_to
        )
        if self.storage_error is not None:
            return self._preload_single_source(
                source,
                limit=limit,
                force_refresh=force_refresh,
                timeframe=canon_tf,
                date_from=clean_from,
                date_to=clean_to,
                delta_only=delta_only,
            )

        self._sync_hydrate_from_storage([source], emit_sse=False)
        existing = self.alert_cache.get(source)
        if not force_refresh and entry_covers_timeframe(
            existing, canon_tf, date_from=clean_from, date_to=clean_to
        ):
            return "cached"

        lease_key = f"alert_refresh:{source}"
        if (
            force_refresh
            and existing is not None
            and entry_covers_timeframe(
                existing, canon_tf, date_from=clean_from, date_to=clean_to
            )
            and existing.age_seconds() < 10.0
        ):
            try:
                cur_lease = self.storage.get_sync_lease(lease_key)
            except Exception:
                cur_lease = None
            peer_inst = str((cur_lease or {}).get("instance_id") or "").strip()
            lease_tf = str((cur_lease or {}).get("timeframe") or "").strip()
            lease_cov_secs = timeframe_window_seconds(lease_tf)
            req_cov_secs = timeframe_window_seconds(canon_tf)
            peer_last = float((cur_lease or {}).get("last_fetched_at") or 0.0)
            peer_covered_req = (
                lease_tf == cache_tf
                or (
                    lease_cov_secs is not None
                    and req_cov_secs is not None
                    and lease_cov_secs >= req_cov_secs
                )
            )
            if (
                peer_inst
                and peer_inst != self._instance_id
                and peer_covered_req
                and peer_last > 0.0
                and (time.time() - peer_last) < 10.0
            ):
                logger.info(
                    "Alert refresh %s skipped: peer instance (%s) refreshed %s %.1fs ago.",
                    source,
                    cur_lease.get("holder_id") if cur_lease else peer_inst,
                    lease_tf or cache_tf,
                    time.time() - peer_last,
                )
                return "cached_shared"
        try:
            ident = self.get_analyst_identity()
            holder_id = str(ident.get("analyst_id") or "").strip()
            workstation_id = str(ident.get("workstation_id") or "").strip()
            acquired, lease_info = self.storage.try_acquire_sync_lease(
                lease_key,
                scope="alert_refresh",
                source=source,
                timeframe=cache_tf,
                holder_id=holder_id,
                workstation_id=workstation_id,
                instance_id=self._instance_id,
                ttl_seconds=60.0,
            )
        except Exception as exc:
            logger.debug("Distributed sync lease check failed for %s: %s", source, exc)
            return self._preload_single_source(
                source,
                limit=limit,
                force_refresh=force_refresh,
                timeframe=canon_tf,
                date_from=clean_from,
                date_to=clean_to,
                delta_only=delta_only,
            )

        if not acquired:
            holder = str(lease_info.get("holder_id") or "another analyst")
            logger.info(
                "Alert refresh %s blocked: active sync in progress by %s; hydrating from DB.",
                source,
                holder,
            )
            if not self.shutdown_event.is_set():
                try:
                    self.sse_bus.publish(
                        "sync_status",
                        {
                            "leases": self.storage.list_active_sync_leases(scope="alert_refresh"),
                            "source": "db_sync",
                        },
                    )
                except Exception:
                    pass
            still_running = True
            if wait_timeout > 0.0:
                deadline = time.monotonic() + min(2.5, float(wait_timeout))
                while (
                    time.monotonic() < deadline
                    and not self.shutdown_event.is_set()
                    and not self._cleaned_up
                ):
                    self.shutdown_event.wait(timeout=0.35)
                    try:
                        cur_lease = self.storage.get_sync_lease(lease_key)
                    except Exception:
                        break
                    if (
                        cur_lease is None
                        or cur_lease.get("status") != "running"
                        or float(cur_lease.get("expires_at") or 0.0) <= time.time()
                    ):
                        still_running = False
                        break
            self._sync_hydrate_from_storage([source], emit_sse=not still_running)
            return "locked_by_peer" if still_running else "hydrated_from_peer"

        if not self.shutdown_event.is_set():
            try:
                self.sse_bus.publish(
                    "sync_status",
                    {
                        "leases": self.storage.list_active_sync_leases(scope="alert_refresh"),
                        "source": "local",
                    },
                )
            except Exception:
                pass

        status = "error"
        try:
            status = self._preload_single_source(
                source,
                limit=limit,
                force_refresh=force_refresh,
                timeframe=canon_tf,
                date_from=clean_from,
                date_to=clean_to,
                delta_only=delta_only,
            )
            return status
        finally:
            try:
                fetched_entry = self.alert_cache.get(source)
                err_obj = self.get_source_errors().get(source)
                lease_last_ts = (
                    time.time()
                    if status == "done"
                    else (
                        float((fetched_entry.meta or {}).get("last_24h_refreshed_at") or fetched_entry.fetched_at)
                        if fetched_entry is not None
                        else None
                    )
                )
                self.storage.release_sync_lease(
                    lease_key,
                    instance_id=self._instance_id,
                    status="error" if status in ("error", "denied") else "idle",
                    last_fetched_at=lease_last_ts if status not in ("error", "denied") else None,
                    error_message=str(err_obj.get("message") or "") if err_obj else "",
                )
                if not self.shutdown_event.is_set():
                    self.sse_bus.publish(
                        "sync_status",
                        {
                            "leases": self.storage.list_active_sync_leases(scope="alert_refresh"),
                            "source": "local",
                        },
                    )
            except Exception as exc:
                logger.debug("Failed to release sync lease %s: %s", lease_key, exc)

    def start_alert_preloader(
        self,
        *,
        sources: Sequence[str] | None = None,
        force: bool = False,
    ) -> dict[str, str]:
        """Start background single-flight alert preload threads (safe to call on lifespan startup)."""
        if self.shutdown_event.is_set() or self._cleaned_up:
            return {}
        if is_settings_locked():
            logger.info(
                "Alert preloader skipped: settings file is locked (unlock in Settings UI)."
            )
            return {}
        if not force and _get_session_override_obj(self.session_state, "preload_alerts") is False:
            logger.debug("Alert preloader skipped via session_state.preload_alerts=False.")
            return {}

        if self.headless_backend:
            self.ensure_live_sync_started()

        target_sources = tuple(sources) if sources is not None else _PRELOAD_SOURCES_DEFAULT
        if not force:
            hydrated_sources = self._sync_hydrate_from_storage(target_sources, emit_sse=False)
            if hydrated_sources:
                logger.info(
                    "Hydrated %d alert source(s) from database cache: %s.",
                    len(hydrated_sources),
                    ", ".join(hydrated_sources),
                )
            elif self.storage_error is None:
                logger.info(
                    "Database alert cache is empty; checking %d alert source(s) for startup preload...",
                    len(target_sources),
                )
        started_map: dict[str, str] = {}
        rt_ref = weakref.ref(self)

        with self._preload_lock:
            for src in target_sources:
                if src in self._preload_inflight:
                    started_map[src] = "inflight"
                    continue
                if not force and self.alert_cache.get(src) is not None:
                    started_map[src] = "cached"
                    continue
                self._preload_inflight.add(src)
                self._preload_status[src] = "running"
                done_ev = self._preload_done_events.get(src)
                if done_ev is None:
                    done_ev = threading.Event()
                    self._preload_done_events[src] = done_ev
                done_ev.clear()

                def _worker(source_name: str = src, ev: threading.Event = done_ev) -> None:
                    status = "cancelled"
                    try:
                        rt = rt_ref()
                        if rt is not None and not rt.shutdown_event.is_set():
                            status = rt._run_with_distributed_lease(
                                source_name,
                                force_refresh=force,
                            )
                            if status == "unconfigured":
                                logger.info(
                                    "Startup preload %s skipped: integration credentials not configured.",
                                    source_name,
                                )
                            elif status == "unavailable":
                                logger.info(
                                    "Startup preload %s skipped: source endpoint unavailable.",
                                    source_name,
                                )
                            elif status == "cached":
                                logger.info(
                                    "Startup preload %s satisfied from shared cache.",
                                    source_name,
                                )
                    except Exception as exc:
                        status = "error"
                        logger.warning("Alert preloader thread %s error: %s", source_name, exc)
                    finally:
                        rt = rt_ref()
                        if rt is not None:
                            with rt._preload_lock:
                                rt._preload_inflight.discard(source_name)
                                rt._preload_status[source_name] = status
                                rt._preload_threads.pop(source_name, None)
                        ev.set()

                th = threading.Thread(
                    target=_worker,
                    name=f"soclens-web-preload-{src}",
                    daemon=True,
                )
                self._preload_threads[src] = th
                th.start()
                started_map[src] = "started"

        return started_map

    def wait_for_alert_preload(
        self,
        sources: Sequence[str] | None = None,
        *,
        timeout: float = 2.0,
    ) -> bool:
        """Wait up to ``timeout`` seconds for active preload threads to finish."""
        target_sources = tuple(sources) if sources is not None else _PRELOAD_SOURCES_DEFAULT
        deadline = time.monotonic() + max(0.0, float(timeout))
        all_done = True
        for src in target_sources:
            with self._preload_lock:
                ev = self._preload_done_events.get(src)
                inflight = src in self._preload_inflight
            if ev is None or (not inflight and ev.is_set()):
                continue
            rem = max(0.0, deadline - time.monotonic())
            if not ev.wait(timeout=rem):
                all_done = False
        return all_done

    def ensure_source_loaded(
        self,
        source: str,
        *,
        force_refresh: bool = False,
        limit: int = 100,
        timeframe: str = "last_24h",
        date_from: str = "",
        date_to: str = "",
        timeout: float = 10.0,
    ) -> dict[str, Any] | None:
        """Ensure ``source`` is loaded into ``alert_cache`` (or transient live store if >30d)."""
        canon_tf, cache_tf, clean_from, clean_to = resolve_queue_timeframe(
            timeframe, date_from=date_from, date_to=date_to
        )
        if not force_refresh:
            self._sync_hydrate_from_storage([source], emit_sse=False)
        existing_entry = self.alert_cache.get(source)
        if not force_refresh and entry_covers_timeframe(
            existing_entry, canon_tf, date_from=clean_from, date_to=clean_to
        ):
            return self.get_source_errors().get(source)

        wait_ev: threading.Event | None = None
        claimed = False
        with self._preload_lock:
            if source in self._preload_inflight:
                wait_ev = self._preload_done_events.get(source)
            else:
                self._preload_inflight.add(source)
                self._preload_status[source] = "running"
                wait_ev = self._preload_done_events.get(source)
                if wait_ev is None:
                    wait_ev = threading.Event()
                    self._preload_done_events[source] = wait_ev
                wait_ev.clear()
                claimed = True

        if not claimed:
            if wait_ev is not None:
                wait_ev.wait(timeout=max(0.0, float(timeout)))
            return self.get_source_errors().get(source)

        status = "error"
        try:
            status = self._run_with_distributed_lease(
                source,
                limit=limit,
                force_refresh=force_refresh,
                timeframe=canon_tf,
                date_from=clean_from,
                date_to=clean_to,
                wait_timeout=timeout,
            )
        finally:
            with self._preload_lock:
                self._preload_inflight.discard(source)
                self._preload_status[source] = status
            if wait_ev is not None:
                wait_ev.set()
        return self.get_source_errors().get(source)

    @staticmethod
    def _expand_api_sources_to_cache_keys(sources: Sequence[str] | None = None) -> list[str]:
        if not sources:
            return list(_PRELOAD_SOURCES_DEFAULT)
        mapping = {
            "splunk_es": (CACHE_SOURCE_ES,),
            "splunk": (CACHE_SOURCE_ES,),
            "es": (CACHE_SOURCE_ES,),
            CACHE_SOURCE_ES: (CACHE_SOURCE_ES,),
            "sentinelone": (CACHE_SOURCE_S1,),
            "s1": (CACHE_SOURCE_S1,),
            CACHE_SOURCE_S1: (CACHE_SOURCE_S1,),
            "recorded_future": (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK),
            "rf": (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK),
            "rf_alert": (CACHE_SOURCE_RF,),
            "rf_playbook": (CACHE_SOURCE_RF_PLAYBOOK,),
            CACHE_SOURCE_RF: (CACHE_SOURCE_RF,),
            CACHE_SOURCE_RF_PLAYBOOK: (CACHE_SOURCE_RF_PLAYBOOK,),
        }
        out: list[str] = []
        seen: set[str] = set()
        for raw in sources:
            key = str(raw or "").strip().lower()
            for cache_key in mapping.get(key, ()):
                if cache_key not in seen:
                    seen.add(cache_key)
                    out.append(cache_key)
        return out or list(_PRELOAD_SOURCES_DEFAULT)

    @staticmethod
    def _build_progressive_time_slices(
        canon_tf: str,
        *,
        date_from: str = "",
        date_to: str = "",
        force_refresh: bool = False,
        existing_entry: Any = None,
        now: float | None = None,
    ) -> list[tuple[str, str, str, str, bool]]:
        """Build newest-first, then reverse-chronological older slices for progressive live load.

        Returns tuples ``(stage_label, slice_tf, slice_from, slice_to, delta_only)``.
        """
        ref_now = time.time() if now is None else float(now)
        beyond_30d = is_uncacheable_beyond_30d(
            canon_tf, date_from=date_from, date_to=date_to, now=ref_now
        )
        req_secs = timeframe_window_seconds(canon_tf)

        def _fmt_ep(ep: float) -> str:
            return datetime.fromtimestamp(ep, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

        def _covers_window(win_tf: str, win_from: str = "", win_to: str = "") -> bool:
            if existing_entry is None:
                return False
            return entry_covers_timeframe(
                existing_entry, win_tf, date_from=win_from, date_to=win_to, now=ref_now
            )

        slices: list[tuple[str, str, str, str, bool]] = []

        # Case A: Custom bounded range
        if canon_tf == "custom":
            req_start, req_end = compute_timeframe_bounds(
                "custom",
                date_from=date_from,
                date_to=date_to,
                now_utc=datetime.fromtimestamp(ref_now, tz=UTC),
            )
            if req_start is None:
                return [("custom", "custom", date_from, date_to, False)]
            end_ep = min(ref_now, req_end.timestamp()) if req_end is not None else ref_now
            start_ep = req_start.timestamp()
            span = max(1.0, end_ep - start_ep)
            if span <= 86400.0 * 2.0 or beyond_30d:
                return [("custom", "custom", date_from, date_to, False)]
            # Split wide custom window into newest 24h chunk first, then progressive older steps.
            cur_end = end_ep
            step_secs = [86400.0, 2 * 86400.0, 4 * 86400.0, 7 * 86400.0, 16 * 86400.0]
            for s_secs in step_secs:
                if cur_end <= start_ep + 1.0:
                    break
                cur_start = max(start_ep, cur_end - s_secs)
                sf = _fmt_ep(cur_start)
                st = _fmt_ep(cur_end)
                if force_refresh or not _covers_window("custom", sf, st):
                    lbl = "newest" if cur_end == end_ep else f"backfill {max(1, int(round((end_ep - cur_start) / 86400.0)))}d"
                    slices.append((lbl, "custom", sf, st, False))
                cur_end = cur_start
            if cur_end > start_ep + 1.0:
                sf = _fmt_ep(start_ep)
                st = _fmt_ep(cur_end)
                if force_refresh or not _covers_window("custom", sf, st):
                    slices.append(("backfill range", "custom", sf, st, False))
            return slices

        # Case B: Relative window <= 24h (last_5m .. last_24h)
        if not beyond_30d and req_secs is not None and req_secs <= 86400.0:
            has_recent = (
                existing_entry is not None
                and entry_covered_seconds(existing_entry) >= 86400.0
                and getattr(existing_entry, "fetched_at", 0.0) > 0
                and (ref_now - float(existing_entry.fetched_at)) < 43200.0
            )
            if force_refresh:
                slices.append(
                    ("newest", canon_tf, "", "", bool(has_recent and canon_tf == "last_24h"))
                )
            elif not _covers_window(canon_tf):
                slices.append(("newest", canon_tf, "", "", False))
            return slices

        # Case C: Multi-day (>24h) up to 30d or beyond (>30d / any)
        # Step 1: Always make sure the newest 24h (or delta if fresh) loads FIRST!
        has_24h_fresh = (
            existing_entry is not None
            and entry_covered_seconds(existing_entry) >= 86400.0
            and getattr(existing_entry, "fetched_at", 0.0) > 0
            and (ref_now - float(existing_entry.fetched_at)) < 43200.0
        )
        if force_refresh:
            slices.append(("newest 24h", "last_24h", "", "", bool(has_24h_fresh)))
        elif not _covers_window("last_24h") or (
            existing_entry is not None and existing_entry.age_seconds(now=ref_now) >= 45.0
        ):
            slices.append(("newest 24h", "last_24h", "", "", bool(has_24h_fresh)))

        # Step 2: Walk backward through 30d cacheable milestones (3d, 7d, 14d, 30d)
        target_cache_secs = (
            MAX_ALERT_CACHE_SECONDS
            if beyond_30d or req_secs is None
            else min(MAX_ALERT_CACHE_SECONDS, float(req_secs))
        )
        checkpoints = (86400.0, 3 * 86400.0, 7 * 86400.0, 14 * 86400.0, MAX_ALERT_CACHE_SECONDS)
        prev_offset = 86400.0
        for cp in checkpoints[1:]:
            if prev_offset >= target_cache_secs - 1.0:
                break
            upper_offset = min(target_cache_secs, cp)
            chunk_start_ep = ref_now - upper_offset
            chunk_end_ep = ref_now - prev_offset + 60.0
            sf = _fmt_ep(chunk_start_ep)
            st = _fmt_ep(chunk_end_ep)
            if force_refresh or not _covers_window("custom", sf, st):
                days_lbl = max(1, int(round(upper_offset / 86400.0)))
                slices.append((f"last {days_lbl}d", "custom", sf, st, False))
            prev_offset = upper_offset

        # Step 3: If requested window goes >30d (60d / 90d / any), backfill transient window after 30d cache
        if beyond_30d:
            slices.append((f"{canon_tf}", canon_tf, date_from, date_to, False))

        return slices

    def get_live_refresh_status(self) -> dict[str, Any]:
        """Return a thread-safe snapshot of progressive queue live-refresh state."""
        with self._live_refresh_lock:
            snap = dict(self._live_refresh_state)
            snap["sources"] = {k: dict(v) for k, v in (self._live_refresh_state.get("sources") or {}).items()}
            return snap

    def _publish_live_refresh_progress(self) -> None:
        if self.shutdown_event.is_set() or self._cleaned_up:
            return
        self.sse_bus.publish("live_refresh_progress", self.get_live_refresh_status())

    def start_progressive_queue_refresh(
        self,
        *,
        sources: Sequence[str] | None = None,
        timeframe: str = "last_24h",
        date_from: str = "",
        date_to: str = "",
        force_refresh: bool = False,
        limit: int = 200,
    ) -> dict[str, Any]:
        """Run newest-first, older-later progressive background refresh across queue sources."""
        if self.shutdown_event.is_set() or self._cleaned_up or is_settings_locked():
            return self.get_live_refresh_status()

        canon_tf, cache_tf, clean_from, clean_to = resolve_queue_timeframe(
            timeframe, date_from=date_from, date_to=date_to
        )
        target_cache_keys = self._expand_api_sources_to_cache_keys(sources)
        if not target_cache_keys:
            return self.get_live_refresh_status()

        with self._live_refresh_lock:
            self._live_refresh_gen += 1
            job_id = self._live_refresh_gen
            src_states = {
                ck: {
                    "source": ck,
                    "status": "pending",
                    "stage": "newest",
                    "slices_done": 0,
                    "slices_total": 0,
                    "error": "",
                }
                for ck in target_cache_keys
            }
            self._live_refresh_state = {
                "active": True,
                "job_id": job_id,
                "timeframe": cache_tf,
                "stage": "newest",
                "stage_label": "Loading newest alerts first…",
                "total_sources": len(target_cache_keys),
                "completed_sources": 0,
                "recent_ready_sources": 0,
                "sources": src_states,
            }
        self._publish_live_refresh_progress()
        rt_ref = weakref.ref(self)

        def _is_stale_job(rt: WebRuntimeState) -> bool:
            if rt.shutdown_event.is_set() or rt._cleaned_up:
                return True
            with rt._live_refresh_lock:
                return rt._live_refresh_gen != job_id

        def _run_source_progressive(rt: WebRuntimeState, cache_key: str) -> None:
            try:
                rt._sync_hydrate_from_storage([cache_key], emit_sse=False)
                existing_entry = rt.alert_cache.get(cache_key)
                slices = rt._build_progressive_time_slices(
                    canon_tf,
                    date_from=clean_from,
                    date_to=clean_to,
                    force_refresh=force_refresh,
                    existing_entry=existing_entry,
                )
                with rt._live_refresh_lock:
                    if rt._live_refresh_gen != job_id:
                        return
                    st = rt._live_refresh_state["sources"].setdefault(cache_key, {})
                    st["slices_total"] = len(slices)
                    st["status"] = "running" if slices else "done"
                    if not slices:
                        rt._live_refresh_state["recent_ready_sources"] += 1
                        rt._live_refresh_state["completed_sources"] += 1

                if not slices:
                    rt._publish_live_refresh_progress()
                    return

                rt._publish_live_refresh_progress()
                recent_marked = False
                last_status = ""
                for idx, (lbl, s_tf, s_from, s_to, s_delta) in enumerate(slices):
                    if _is_stale_job(rt):
                        return
                    if (
                        not force_refresh
                        and is_uncacheable_beyond_30d(s_tf, date_from=s_from, date_to=s_to)
                        and rt.get_transient_live_items(cache_key, cache_tf, max_age_seconds=120.0) is not None
                    ):
                        with rt._live_refresh_lock:
                            if rt._live_refresh_gen != job_id:
                                return
                            rt._live_refresh_state["sources"][cache_key]["slices_done"] = idx + 1
                        continue
                    with rt._live_refresh_lock:
                        if rt._live_refresh_gen != job_id:
                            return
                        st = rt._live_refresh_state["sources"][cache_key]
                        st["stage"] = lbl
                        if idx > 0:
                            rt._live_refresh_state["stage"] = "backfill"
                            rt._live_refresh_state["stage_label"] = f"Live loading older alerts ({lbl})…"
                    rt._publish_live_refresh_progress()

                    src_limit = max(limit, 500) if s_tf == "custom" else limit
                    status = rt._run_with_distributed_lease(
                        cache_key,
                        limit=src_limit,
                        force_refresh=True if (force_refresh or s_tf == "custom" or s_delta) else False,
                        timeframe=s_tf,
                        date_from=s_from,
                        date_to=s_to,
                        wait_timeout=2.0,
                        delta_only=s_delta,
                    )
                    with rt._live_refresh_lock:
                        if rt._live_refresh_gen != job_id:
                            return
                        st = rt._live_refresh_state["sources"][cache_key]
                        st["slices_done"] = idx + 1
                        if status in ("error", "denied"):
                            err_obj = rt.get_source_errors().get(cache_key) or {}
                            st["error"] = str(err_obj.get("message") or status)
                        if not recent_marked:
                            recent_marked = True
                            rt._live_refresh_state["recent_ready_sources"] += 1
                    rt._publish_live_refresh_progress()
                    last_status = status
                    if status in ("unconfigured", "denied", "unavailable", "cancelled"):
                        break

                if last_status not in ("unconfigured", "denied", "unavailable", "cancelled") and not rt.shutdown_event.is_set():
                    with contextlib.suppress(Exception):
                        rt.hydrate_queue_notes(
                            sources=[cache_key],
                            sync_state=True,
                            force_all_notes=False,
                            min_interval_seconds=15.0,
                        )

                with rt._live_refresh_lock:
                    if rt._live_refresh_gen != job_id:
                        return
                    st = rt._live_refresh_state["sources"][cache_key]
                    if st.get("status") != "error":
                        st["status"] = "done"
                    rt._live_refresh_state["completed_sources"] += 1
                    if not recent_marked:
                        rt._live_refresh_state["recent_ready_sources"] += 1
                rt._publish_live_refresh_progress()
            except Exception as exc:
                logger.warning("Progressive refresh %s failed: %s", cache_key, exc)
                with rt._live_refresh_lock:
                    if rt._live_refresh_gen == job_id:
                        st = rt._live_refresh_state["sources"].setdefault(cache_key, {})
                        st["status"] = "error"
                        st["error"] = str(exc)
                        rt._live_refresh_state["completed_sources"] += 1
                rt._publish_live_refresh_progress()

        def _coordinator() -> None:
            rt = rt_ref()
            if rt is None or _is_stale_job(rt):
                return
            try:
                with ThreadPoolExecutor(
                    max_workers=min(4, max(1, len(target_cache_keys))),
                    thread_name_prefix="soclens-live-refresh",
                ) as pool:
                    futs = [pool.submit(_run_source_progressive, rt, ck) for ck in target_cache_keys]
                    for fut in futs:
                        with contextlib.suppress(Exception):
                            fut.result()
            finally:
                rt2 = rt_ref()
                if rt2 is not None:
                    with rt2._live_refresh_lock:
                        if rt2._live_refresh_gen == job_id:
                            rt2._live_refresh_state["active"] = False
                            rt2._live_refresh_state["stage"] = "done"
                            rt2._live_refresh_state["stage_label"] = ""
                    rt2._publish_live_refresh_progress()

        threading.Thread(
            target=_coordinator,
            name=f"soclens-live-refresh-coord-{job_id}",
            daemon=True,
        ).start()
        return self.get_live_refresh_status()

    def is_ai_killed(self) -> bool:
        """Return True when the AI kill switch is engaged."""
        if self._ai_kill_event.is_set():
            return True
        try:
            return bool(self.ai_policy_store.load().ai_kill_switch_active)
        except Exception:
            return False

    def set_ai_kill_switch(self, active: bool) -> dict[str, Any]:
        """Engage or resume the AI kill switch and publish SSE policy update."""
        active_bool = bool(active)
        if active_bool:
            self._ai_kill_event.set()
            halted_runs = self.ai_orchestrator.halt_all_active_runs()
            drained = self.background_triage_queue.halt_and_drain()
            env_scan_aborted = bool(self._env_scan_inflight)
        else:
            self._ai_kill_event.clear()
            halted_runs = 0
            drained = 0
            env_scan_aborted = False
        updated = self.ai_policy_store.update(ai_kill_switch_active=active_bool)
        self.sse_bus.publish(
            "ai_policy_updated",
            {"ai_kill_switch_active": updated.ai_kill_switch_active, "learning_mode": updated.learning_mode},
        )
        if env_scan_aborted:
            self.sse_bus.publish(
                "env_discovery_updated",
                {"status": "cancelled", "cancelled": True},
            )
        self.sse_bus.publish("status", self.get_status_payload())
        return {
            "ai_kill_switch_active": updated.ai_kill_switch_active,
            "halted_runs": halted_runs,
            "drained_queue": drained,
            "env_scan_aborted": env_scan_aborted,
        }

    def _profile_cache_dir(self, profile_name: str | None = None) -> Path:
        """Return isolated local cache directory for ``profile_name`` (compatible with ``default``)."""
        raw = (
            profile_name
            if profile_name is not None
            else getattr(getattr(getattr(self, "storage", None), "config", None), "profile_name", "default")
        )
        clean = str(raw or "").strip()[:128] or "default"
        base = self.workspace_dir / ".soclens_cache"
        if clean == "default":
            return base
        safe = re.sub(r"[^a-zA-Z0-9._-]+", "_", clean).strip("._-") or "profile"
        digest = hashlib.sha256(clean.encode("utf-8")).hexdigest()[:8]
        return base / "profiles" / f"{safe}-{digest}"

    def rebind_storage_from_settings(self) -> StorageManager:
        """Reload ``DatabaseConfig`` from active settings and rebind stores."""
        with self._lock:
            prev_cfg = getattr(self.storage, "config", None)
            prev_profile = str(getattr(prev_cfg, "profile_name", "default") or "default").strip() or "default"
            prev_dsn = str(getattr(prev_cfg, "dsn", "") or "")
            db_cfg = get_database_config(workspace_dir=self.workspace_dir)
            next_profile = str(getattr(db_cfg, "profile_name", "default") or "default").strip() or "default"
            profile_changed = prev_profile != next_profile
            dsn_changed = prev_dsn != str(getattr(db_cfg, "dsn", "") or "")
            self.storage.rebind_config(db_cfg)
            try:
                self.storage.ensure_schema()
                self.storage.prune_expired(retention_days=db_cfg.retention_days)
                self.storage_error = None
            except Exception as exc:
                self.storage_error = str(
                    redact_web_payload(_sanitize_db_error(exc, db_cfg))
                )
                self.alert_cache.rebind_storage(None)
                self.ai_policy_store.rebind_storage(None)
                self.ai_audit_store.rebind_storage(None)
                self.event_ai_store.rebind_storage(None)
                self.s1_site_resolver.rebind(storage=None)
                self.sse_bus.publish("status", self.get_status_payload())
                raise
            prof_cache_root = (
                self.mock_api_manager.mock_dir
                if self.is_mock_db_isolated()
                else self._profile_cache_dir(next_profile)
            )
            cache_dir = (
                (self.mock_api_manager.mock_dir / "alert_cache")
                if self.is_mock_db_isolated()
                else (prof_cache_root / "alerts")
            )
            self.ai_policy_store.rebind_path(prof_cache_root / "ai_policy.json")
            self.ai_audit_store.rebind_path(prof_cache_root / "ai_audit.jsonl")
            self.event_ai_store.rebind_path(prof_cache_root / "event_ai_panels.json")
            self.alert_cache.rebind_cache_dir(cache_dir)
            self.alert_cache.rebind_storage(
                None if self._is_real_db_blocked_for_ai() else self.storage
            )
            self.ai_policy_store.rebind_storage(self.storage)
            self.ai_audit_store.rebind_storage(self.storage)
            self.event_ai_store.rebind_storage(self.storage)
            self.s1_site_resolver.rebind(storage=self.storage, alert_cache=self.alert_cache)
            self.s1_site_resolver.invalidate_live_caches()
            if profile_changed or dsn_changed:
                self._es_closing_schema_cache.clear()
                self.clear_ai_models_cache()
                if profile_changed:
                    self._active_user_creds.clear()
                    self._user_creds_by_analyst.clear()
                    self._user_pam_creds.clear()
            try:
                self.learning_manager.load_base_knowledge(self.workspace_dir)
            except Exception:
                pass
            self.rehydrate_controlled_settings_from_db()
            self.sse_bus.publish("status", self.get_status_payload())
            return self.storage

    def rehydrate_controlled_settings_from_db(self) -> int:
        """Hydrate DB-stored admin_controlled_settings into runtime session overrides.

        Preserves any secret-managed settings currently hydrated from a secret
        manager (``is_vault_hydrated_setting``) so DB sync/rebind operations never
        clobber in-memory PAM/Vault credentials with stale DB copies.
        """
        if self.storage_error is not None:
            return 0
        try:
            from soclens.settings import (
                clear_session_overrides,
                is_vault_hydrated_setting,
                set_session_overrides,
            )

            if self._db_controlled_override_keys:
                keys_to_clear = [
                    k
                    for k in sorted(self._db_controlled_override_keys)
                    if not is_vault_hydrated_setting(k)
                ]
                if keys_to_clear:
                    clear_session_overrides(keys_to_clear)
                self._db_controlled_override_keys.clear()
            db_map = self.storage.get_admin_controlled_setting_map(
                profile_name=self.storage.config.profile_name
            )
            filtered_db_map = {
                k: v
                for k, v in db_map.items()
                if not is_vault_hydrated_setting(k)
            }
            if filtered_db_map:
                set_session_overrides(filtered_db_map)
                self._db_controlled_override_keys = set(filtered_db_map.keys())
            if hasattr(self, "background_triage_queue"):
                try:
                    self.reload_clients()
                except Exception:
                    pass
            return len(filtered_db_map)
        except Exception as exc:
            logger.debug("Unable to rehydrate DB controlled settings: %s", exc)
            return 0

    def _on_log_entry(self, entry: LogEntry) -> None:
        if self.shutdown_event.is_set():
            return
        safe_payload = redact_web_payload(
            {
                "timestamp": entry.timestamp,
                "level": entry.level,
                "source": entry.source,
                "logger_name": entry.logger_name,
                "message": entry.message,
                "created_utc": entry.created_utc.isoformat() if entry.created_utc else None,
            }
        )
        self.sse_bus.publish(
            "log",
            dict(safe_payload) if isinstance(safe_payload, dict) else {"message": str(safe_payload)},
        )

    def _on_background_triage_complete(
        self,
        event: UniqueEvent,
        result: InvestigationResult,
    ) -> None:
        if self.shutdown_event.is_set():
            return
        safe_payload = redact_web_payload(
            {
                "event_key": event.event_key,
                "source_kind": event.source_kind,
                "title": event.title,
                "run_id": result.run_id,
                "status": result.status,
                "provider": result.provider,
                "model": result.model,
                "timestamp": result.timestamp,
            }
        )
        self.sse_bus.publish(
            "triage_update",
            dict(safe_payload) if isinstance(safe_payload, dict) else {},
        )

    def _default_es_closing_schema(self) -> dict[str, Any]:
        return {
            "source": "fallback",
            "endpoint": "/servicesNS/-/-/configs/conf-incident_review",
            "statuses": [
                {
                    "code": code,
                    "label": lbl,
                    "description": "",
                    "enabled": True,
                    "is_closed": code in (4, 5),
                    "is_custom": False,
                    "require_owner": False,
                    "require_comment": False,
                }
                for code, lbl in sorted(NOTABLE_STATUS_LABELS.items())
            ],
            "dispositions": [
                {
                    "id": disp_id,
                    "label": disp_label,
                    "description": "",
                    "default": disp_id == "disposition:6",
                }
                for disp_label, disp_id in MC_DISPOSITIONS
            ],
            "mc_finding_statuses": list(MC_FINDING_STATUSES),
            "notable_status_map": dict(NOTABLE_STATUS_MAP),
            "require_comment": False,
            "comment_minimum_length": 0,
        }

    def get_es_closing_schema(
        self,
        *,
        force_refresh: bool = False,
        instance_id: str | None = None,
    ) -> dict[str, Any]:
        """Return Splunk ES closing statuses/dispositions and users cached per instance for 5 minutes."""
        cache_key = str(instance_id or "").strip() or "primary"
        now_mono = time.monotonic()
        with self._es_closing_schema_lock:
            cached = self._es_closing_schema_cache.get(cache_key)
            if not force_refresh and cached is not None:
                cached_ts, cached_val = cached
                if (now_mono - cached_ts) < _ES_CLOSING_SCHEMA_TTL_SECONDS:
                    out = copy.deepcopy(cached_val)
                    out["default_owner"] = self._resolve_es_default_owner(out.get("current_user"))
                    return out

        schema: dict[str, Any] | None = None
        schema_error = ""
        es = (
            self.get_splunk_es_client(instance_id=cache_key)
            if cache_key != "primary"
            else self.get_splunk_es_client()
        )
        all_es_clients = self.get_splunk_es_clients()
        instance_label = next(
            (lbl for cid, lbl, _cli in all_es_clients if cid == cache_key),
            "Primary Splunk ES" if cache_key == "primary" else cache_key,
        )
        available_instances = [
            {"instance_id": cid, "label": lbl}
            for cid, lbl, _cli in all_es_clients
        ]
        if es is None:
            schema_error = (
                f"No global Splunk ES sync client configured for instance '{cache_key}'. "
                "Verify Splunk Host and global token/credentials in Admin Splunk settings."
            )
        elif callable(getattr(es, "get_closing_schema", None)):
            try:
                raw_schema = es.get_closing_schema(force_refresh=force_refresh)
                if isinstance(raw_schema, dict):
                    schema = dict(raw_schema)
            except Exception as exc:
                schema = None
                schema_error = str(redact_web_payload(str(exc)))

        users: list[dict[str, Any]] = []
        current_user = ""
        if es is not None:
            if callable(getattr(es, "list_users", None)):
                try:
                    raw_users = es.list_users(count=200)
                    if isinstance(raw_users, list):
                        for u in raw_users:
                            if isinstance(u, dict) and str(u.get("username") or "").strip():
                                uname = str(u["username"]).strip()
                                rname = str(u.get("realname") or "").strip()
                                uemail = str(u.get("email") or "").strip()
                                users.append(
                                    {
                                        "username": uname,
                                        "realname": rname,
                                        "email": uemail,
                                        "roles": list(u.get("roles") or []),
                                    }
                                )
                        if users:
                            amap = self.build_platform_user_alias_map()
                            for u in users:
                                hit_lbl = self.resolve_soclens_user_label(
                                    u["username"],
                                    aliases=[u["username"], u["realname"], u["email"]],
                                    alias_map=amap,
                                )
                                if hit_lbl and hit_lbl in amap.values():
                                    self.learn_platform_user_aliases(
                                        (u["username"], u["realname"], u["email"]),
                                        soclens_label=hit_lbl,
                                    )
                except Exception:
                    users = []
            if callable(getattr(es, "get_current_user", None)):
                try:
                    current_user = str(es.get_current_user() or "").strip()
                except Exception:
                    current_user = ""

        if schema is None:
            schema = self._default_es_closing_schema()
        if schema_error and not schema.get("error"):
            schema["error"] = schema_error
        schema["instance_id"] = cache_key
        schema["instance_label"] = instance_label
        schema["available_instances"] = available_instances
        schema["users"] = users
        schema["current_user"] = current_user
        schema["default_owner"] = self._resolve_es_default_owner(current_user)

        if schema.get("source") == "live":
            with self._es_closing_schema_lock:
                self._es_closing_schema_cache[cache_key] = (
                    time.monotonic(),
                    copy.deepcopy(schema),
                )
        else:
            with self._es_closing_schema_lock:
                self._es_closing_schema_cache.pop(cache_key, None)
        return copy.deepcopy(schema)

    def _resolve_es_default_owner(self, current_es_user: str | None = None) -> str:
        """Resolve default Splunk ES owner from user profile, setting, or current ES user."""
        profile_es_user = ""
        try:
            active_uid = str(getattr(self, "_active_user_analyst_id", "") or "").strip()
            if active_uid and self.storage_error is None:
                prof = self.storage.get_user_profile(active_uid)
                if prof and str(prof.get("splunk_es_user") or "").strip():
                    profile_es_user = str(prof["splunk_es_user"]).strip()
        except Exception:
            profile_es_user = ""
        if profile_es_user:
            return profile_es_user
        try:
            from soclens.settings import get_effective_setting

            configured = str(get_effective_setting("splunk_es_default_owner") or "").strip()
            if configured:
                return configured
        except Exception:
            pass
        if current_es_user and str(current_es_user).strip():
            return str(current_es_user).strip()
        return "soc_analyst"

    def resolve_personal_es_owner(
        self,
        analyst_id: str | None = None,
        *,
        es: Any = None,
        instance_id: str | None = None,
    ) -> str:
        """Resolve the Splunk ES username for the active analyst (profile -> cred username -> current ES user -> analyst_id)."""
        eff_aid = str(analyst_id or getattr(self, "_active_user_analyst_id", "") or "").strip()
        inst = str(instance_id or "").strip() or "primary"
        if eff_aid and self.storage_error is None:
            try:
                prof = self.storage.get_user_profile(eff_aid)
                if prof and str(prof.get("splunk_es_user") or "").strip():
                    return str(prof["splunk_es_user"]).strip()
            except Exception:
                pass
        for svc in ("splunk_es", "splunk"):
            cred = self._get_user_cred(svc, instance_id=inst)
            if cred is not None:
                uname = str(cred.get("username") or "").strip()
                if uname and uname.lower() not in {"__token__", "token"}:
                    return uname
        if es is not None and callable(getattr(es, "get_current_user", None)):
            try:
                cur_u = str(es.get_current_user() or "").strip()
                if cur_u:
                    return cur_u
            except Exception:
                pass
        return eff_aid or str(self.get_analyst_identity().get("analyst_id") or "soc_analyst")

    def resolve_rf_assignee_for_user(
        self,
        analyst_id: str | None = None,
        *,
        rf_client: Any = None,
        instance_id: str | None = None,
        allow_auto_discover: bool = True,
    ) -> tuple[str, str]:
        """Resolve Recorded Future assignee identifier for an analyst from mapping, profile, or auto-discovery."""
        eff_aid = str(
            analyst_id
            or getattr(self, "_active_user_analyst_id", "")
            or self.get_analyst_identity().get("analyst_id")
            or ""
        ).strip()
        inst = str(instance_id or "").strip() or "primary"
        if not eff_aid:
            return "", ""

        if self.storage_error is None:
            try:
                mapping = self.storage.get_rf_user_mapping(eff_aid, instance_id=inst)
                if mapping:
                    for key in ("rf_user_id", "rf_email", "rf_username", "rf_display_name"):
                        val = str(mapping.get(key) or "").strip()
                        if val:
                            return val, "mapping"
                prof = self.storage.get_user_profile(eff_aid)
                if prof and str(prof.get("rf_user") or "").strip():
                    return str(prof["rf_user"]).strip(), "profile"
            except Exception as exc:
                logger.debug("RF user mapping lookup failed for %s: %s", eff_aid, exc)

        if allow_auto_discover and rf_client is not None:
            try:
                from soclens.rf_user_mapping import match_analyst_to_rf_user

                discover_fn = getattr(rf_client, "discover_rf_users", None)
                rf_users: list[dict[str, str]] = []
                if callable(discover_fn):
                    obs: list[dict[str, Any]] = []
                    for src in (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK):
                        ent = self.alert_cache.get(src)
                        if ent:
                            obs.extend(dict(it) for it in ent.items if isinstance(it, Mapping))
                    rf_users = list(discover_fn(observed_alerts=obs))
                elif callable(getattr(rf_client, "get_playbook_alert_assignees", None)):
                    rf_users = list(rf_client.get_playbook_alert_assignees())
                if rf_users:
                    prof_obj = (
                        self.storage.get_user_profile(eff_aid)
                        if self.storage_error is None
                        else None
                    ) or {
                        "analyst_id": eff_aid,
                        "display_name": str(self.get_analyst_identity().get("display_name") or ""),
                        "splunk_es_user": "",
                        "rf_user": "",
                    }
                    hit = match_analyst_to_rf_user(prof_obj, rf_users)
                    if hit is not None and hit[1] >= 0.85:
                        rf_u, conf, _reason = hit
                        pref = str(
                            rf_u.get("id")
                            or rf_u.get("email")
                            or rf_u.get("username")
                            or rf_u.get("name")
                            or ""
                        ).strip()
                        if pref:
                            soclens_lbl = str(
                                prof_obj.get("display_name") or prof_obj.get("analyst_id") or eff_aid
                            ).strip()
                            if soclens_lbl:
                                self.learn_platform_user_aliases(
                                    (
                                        str(rf_u.get("id") or ""),
                                        str(rf_u.get("username") or ""),
                                        str(rf_u.get("email") or ""),
                                        str(rf_u.get("name") or ""),
                                    ),
                                    soclens_label=soclens_lbl,
                                )
                            if self.storage_error is None:
                                with contextlib.suppress(Exception):
                                    self.storage.upsert_rf_user_mapping(
                                        eff_aid,
                                        instance_id=inst,
                                        rf_user_id=rf_u.get("id", ""),
                                        rf_username=rf_u.get("username", ""),
                                        rf_email=rf_u.get("email", ""),
                                        rf_display_name=rf_u.get("name", ""),
                                        source="auto",
                                        confidence=conf,
                                        locked=False,
                                        respect_locked=True,
                                    )
                            return pref, "auto_discovered"
            except Exception as exc:
                logger.debug("RF user auto-discovery failed for %s: %s", eff_aid, exc)
        return "", ""

    _IGNORED_PLATFORM_AUTHOR_TOKENS: frozenset[str] = frozenset(
        {"", "-", "—", "unassigned", "unknown", "nobody", "system", "none", "null", "n/a", "__token__", "token"}
    )

    @staticmethod
    def _person_lookup_variants(raw_val: str) -> list[str]:
        """Generate strict and normalized human-name variants for unambiguous platform identity matching."""
        clean = str(raw_val or "").strip()
        if not clean:
            return []
        variants: list[str] = [clean.casefold()]
        stripped_paren = re.sub(r"\s*\([^)]*\)\s*$", "", clean).strip()
        if stripped_paren and stripped_paren.casefold() not in variants:
            variants.append(stripped_paren.casefold())
        local_src = stripped_paren or clean
        if "@" in local_src:
            local_part = local_src.split("@", 1)[0].strip()
            if local_part and local_part.casefold() not in variants:
                variants.append(local_part.casefold())
            local_src = local_part
        # Normalize separators ("daniel.brooks" <-> "daniel brooks") without collapsing IDs like uhash:...
        if ":" not in clean and len(local_src) >= 3:
            spaced = re.sub(r"[._-]+", " ", local_src).strip()
            spaced = " ".join(spaced.split())
            if spaced and spaced.casefold() not in variants:
                variants.append(spaced.casefold())
        return variants

    def learn_platform_user_aliases(
        self,
        aliases: Iterable[str],
        *,
        soclens_label: str,
    ) -> None:
        """Cache newly observed platform identifiers (realname, id, email) against a SOCLens label."""
        clean_target = str(soclens_label or "").strip()
        if not clean_target or clean_target.casefold() in self._IGNORED_PLATFORM_AUTHOR_TOKENS:
            return
        with self._platform_alias_lock:
            for item in aliases:
                for var in self._person_lookup_variants(str(item or "")):
                    if var in self._IGNORED_PLATFORM_AUTHOR_TOKENS:
                        continue
                    self._learned_platform_aliases.setdefault(var, clean_target)

    def build_platform_user_alias_map(
        self,
        *,
        analyst_id: str | None = None,
        display_name: str | None = None,
        alias_bundle: Mapping[str, Any] | None = None,
    ) -> dict[str, str]:
        """Build a case-insensitive map from Splunk ES, S1, and RF user identifiers to SOCLens display names."""
        exact_map: dict[str, str] = {}
        fuzzy_owners: dict[str, set[str]] = {}
        label_by_aid: dict[str, str] = {}

        def _register(aid_key: str, label: str, identifiers: Iterable[str], *, allow_fuzzy: bool = True) -> None:
            clean_lbl = str(label or "").strip()
            if not clean_lbl or clean_lbl.casefold() in self._IGNORED_PLATFORM_AUTHOR_TOKENS:
                return
            if aid_key:
                label_by_aid.setdefault(aid_key.casefold(), clean_lbl)
            for raw_ident in identifiers:
                clean_id = str(raw_ident or "").strip()
                low = clean_id.casefold()
                if not clean_id or low in self._IGNORED_PLATFORM_AUTHOR_TOKENS:
                    continue
                exact_map.setdefault(low, clean_lbl)
                if allow_fuzzy:
                    for var in self._person_lookup_variants(clean_id):
                        if var and var not in self._IGNORED_PLATFORM_AUTHOR_TOKENS:
                            fuzzy_owners.setdefault(var, set()).add(clean_lbl)

        if self.storage_error is None:
            prof_name = str(getattr(self.storage.config, "profile_name", "default") or "default").strip() or "default"
            bundle: Mapping[str, Any] | None = alias_bundle
            if bundle is None and callable(getattr(self.storage, "get_queue_alias_bundle", None)):
                with contextlib.suppress(Exception):
                    bundle = self.storage.get_queue_alias_bundle(profile_name=prof_name)
            if isinstance(bundle, Mapping):
                profiles = bundle.get("user_profiles") or ()
                rf_maps = bundle.get("rf_user_mappings") or ()
                cred_unames_rows = bundle.get("user_credential_usernames") or ()
            else:
                profiles = []
                rf_maps = []
                cred_unames_rows = []
                with contextlib.suppress(Exception):
                    profiles = self.storage.list_user_profiles()
                with contextlib.suppress(Exception):
                    rf_maps = self.storage.list_rf_user_mappings()
                with contextlib.suppress(Exception):
                    cred_unames_rows = self.storage.list_user_credential_usernames(profile_name=prof_name)

            for p in profiles:
                aid = str(p.get("analyst_id") or "").strip()
                disp = str(p.get("display_name") or "").strip()
                lbl = disp or aid
                _register(
                    aid,
                    lbl,
                    (
                        aid,
                        disp,
                        str(p.get("splunk_es_user") or "").strip(),
                        str(p.get("rf_user") or "").strip(),
                    ),
                )
            for m in rf_maps:
                aid = str(m.get("analyst_id") or "").strip()
                lbl = label_by_aid.get(aid.casefold()) or aid
                _register(
                    aid,
                    lbl,
                    (
                        str(m.get("rf_user_id") or "").strip(),
                        str(m.get("rf_username") or "").strip(),
                        str(m.get("rf_email") or "").strip(),
                        str(m.get("rf_display_name") or "").strip(),
                    ),
                )
            for row in cred_unames_rows:
                aid = str(row.get("analyst_id") or "").strip()
                lbl = label_by_aid.get(aid.casefold()) or aid
                _register(aid, lbl, (str(row.get("username") or "").strip(),))

        with self._user_cred_lock:
            active_aid = str(analyst_id or self._active_user_analyst_id or "").strip()
            active_disp = str(display_name or "").strip()
            if not active_disp and active_aid:
                active_disp = label_by_aid.get(active_aid.casefold()) or ""
            active_lbl = active_disp or active_aid or label_by_aid.get(active_aid.casefold(), "")
            if active_lbl:
                cred_unames = [
                    str(rec.get("username") or "").strip()
                    for rec in (*self._active_user_creds.values(), *self._user_pam_creds.values())
                    if isinstance(rec, Mapping)
                ]
                _register(active_aid, active_lbl, [active_aid, active_disp, *cred_unames])

        with self._platform_alias_lock:
            for k, v in self._learned_platform_aliases.items():
                exact_map.setdefault(k, v)

        for var, owners in fuzzy_owners.items():
            if len(owners) == 1:
                exact_map.setdefault(var, next(iter(owners)))
        return exact_map

    def resolve_soclens_user_label(
        self,
        raw_author: Any,
        *,
        raw_author_obj: Any = None,
        aliases: Sequence[str] | None = None,
        alias_map: Mapping[str, str] | None = None,
    ) -> str:
        """Map any platform author/username/realname/uhash directly to the SOCLens user name when known."""
        amap = alias_map if alias_map is not None else self.build_platform_user_alias_map()
        candidates: list[str] = []

        def _collect(val: Any) -> None:
            if val is None or isinstance(val, bool):
                return
            if isinstance(val, Mapping):
                for key in (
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
                    sv = str(val.get(key) or "").strip()
                    if sv and sv not in candidates:
                        candidates.append(sv)
                return
            sv = str(val).strip()
            if sv and sv not in candidates:
                candidates.append(sv)

        for item in aliases or ():
            _collect(item)
        _collect(raw_author_obj)
        _collect(raw_author)

        for cand in candidates:
            for var in self._person_lookup_variants(cand):
                mapped = amap.get(var)
                if mapped:
                    if len(candidates) > 1:
                        self.learn_platform_user_aliases(candidates, soclens_label=mapped)
                    return mapped

        if isinstance(raw_author_obj, Mapping):
            for key in ("display_name", "displayName", "realname", "name", "full_name", "username", "email", "id"):
                sv = str(raw_author_obj.get(key) or "").strip()
                if sv:
                    return sv
        clean_raw = str(raw_author or "").strip() if not isinstance(raw_author, Mapping) else ""
        return clean_raw

    def make_note_author_resolver(
        self,
        *,
        analyst_id: str | None = None,
        display_name: str | None = None,
    ) -> Callable[..., str]:
        """Return a fast request/batch-scoped author resolver closure for ``note_utils``."""
        alias_map = self.build_platform_user_alias_map(
            analyst_id=analyst_id,
            display_name=display_name,
        )

        def _resolve(label: str, *, raw_author: Any = None, aliases: list[str] | None = None) -> str:
            return self.resolve_soclens_user_label(
                label,
                raw_author_obj=raw_author,
                aliases=aliases,
                alias_map=alias_map,
            )

        return _resolve

    def claim_recent_note_submission(
        self,
        *,
        source_kind: str,
        native_id: str,
        note_text: str,
        note_title: str = "",
        window_seconds: float = 10.0,
    ) -> bool:
        """Prevent duplicate note POSTs for identical text/title on the same item inside a short guard window."""
        norm_text = " ".join(str(note_text or "").split()).casefold()
        norm_title = " ".join(str(note_title or "").split()).casefold()
        key = f"{str(source_kind or '').strip().lower()}::{str(native_id or '').strip()}::{norm_title}::{norm_text}"
        now = time.monotonic()
        with self._recent_note_claims_lock:
            expired = [k for k, exp in self._recent_note_claims.items() if exp <= now]
            for k in expired:
                self._recent_note_claims.pop(k, None)
            if key in self._recent_note_claims:
                return False
            self._recent_note_claims[key] = now + max(1.0, float(window_seconds))
            return True

    def release_recent_note_submission(
        self,
        *,
        source_kind: str,
        native_id: str,
        note_text: str,
        note_title: str = "",
    ) -> None:
        """Release a note submission claim when the upstream platform call fails before creating the note."""
        norm_text = " ".join(str(note_text or "").split()).casefold()
        norm_title = " ".join(str(note_title or "").split()).casefold()
        key = f"{str(source_kind or '').strip().lower()}::{str(native_id or '').strip()}::{norm_title}::{norm_text}"
        with self._recent_note_claims_lock:
            self._recent_note_claims.pop(key, None)

    def _fetch_notes_batch_concurrent(
        self,
        item_ids: Sequence[str],
        fetch_fn: Callable[[str], Any],
        *,
        thread_prefix: str = "soclens-note-sync",
        max_workers: int = 6,
        status_out: dict[str, Any] | None = None,
    ) -> dict[str, list[Any]]:
        """Fetch raw notes concurrently for ``item_ids`` with auth and 429 abort protection."""
        unique_ids: list[str] = []
        seen: set[str] = set()
        for raw_id in item_ids:
            cid = str(raw_id or "").strip()
            if cid and cid not in seen:
                seen.add(cid)
                unique_ids.append(cid)
        if not unique_ids or self.shutdown_event.is_set() or self._cleaned_up:
            return {}

        abort_event = threading.Event()

        def _worker(cid: str) -> tuple[str, list[Any]] | None:
            if abort_event.is_set() or self.shutdown_event.is_set() or self._cleaned_up:
                return None
            try:
                raw = fetch_fn(cid)
            except Exception as exc:
                sc, _cat = self._classify_source_exception(exc)
                if sc in (401, 403, 429):
                    # Signal peer workers before returning control to the executor queue.
                    abort_event.set()
                raise
            return cid, list(raw) if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes, bytearray)) else []

        def _handle_exc(cid: str, exc: Exception) -> bool:
            sc, _cat = self._classify_source_exception(exc)
            if sc in (401, 403, 429):
                abort_event.set()
                if status_out is not None:
                    if sc == 429:
                        status_out["rate_limited"] = True
                    else:
                        status_out["auth_error"] = True
                if sc == 429:
                    logger.warning(
                        "Note sync (%s) aborted early after HTTP 429 rate limit on %s (%d/%d resolved).",
                        thread_prefix,
                        cid,
                        len(results),
                        len(unique_ids),
                    )
                return True
            logger.debug("Note fetch skipped for %s: %s", cid, exc)
            return False

        results: dict[str, list[Any]] = {}
        workers = max(1, min(max_workers, len(unique_ids)))
        if workers == 1:
            for cid in unique_ids:
                if abort_event.is_set():
                    break
                try:
                    res = _worker(cid)
                    if res is not None:
                        results[res[0]] = res[1]
                except Exception as exc:
                    if _handle_exc(cid, exc):
                        break
            return results

        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix=thread_prefix) as pool:
            futs = {pool.submit(_worker, cid): cid for cid in unique_ids}
            for fut in as_completed(futs):
                cid = futs[fut]
                try:
                    res = fut.result()
                    if res is not None:
                        results[res[0]] = res[1]
                except Exception as exc:
                    if _handle_exc(cid, exc):
                        for pending in futs:
                            pending.cancel()
                        break
        return results

    def _fetch_details_batch_concurrent(
        self,
        targets: Sequence[tuple[str, Any]],
        fetch_fn: Callable[[Any], Any],
        *,
        thread_prefix: str = "soclens-detail-sync",
        max_workers: int = 6,
    ) -> dict[str, dict[str, Any]]:
        """Fetch detail payloads concurrently for keyed items with auth-error abort protection."""
        unique_targets: list[tuple[str, Any]] = []
        seen: set[str] = set()
        for key, arg in targets:
            ck = str(key or "").strip()
            if ck and ck not in seen:
                seen.add(ck)
                unique_targets.append((ck, arg))
        if not unique_targets or self.shutdown_event.is_set() or self._cleaned_up:
            return {}

        def _worker(pair: tuple[str, Any]) -> tuple[str, dict[str, Any]] | None:
            ck, arg = pair
            if self.shutdown_event.is_set() or self._cleaned_up:
                return None
            resp = fetch_fn(arg)
            payload = (
                resp.get("data")
                if isinstance(resp, Mapping) and isinstance(resp.get("data"), Mapping)
                else resp
            )
            if isinstance(payload, Mapping) and payload:
                return ck, dict(payload)
            return None

        results: dict[str, dict[str, Any]] = {}
        workers = max(1, min(max_workers, len(unique_targets)))
        if workers == 1:
            for pair in unique_targets:
                try:
                    res = _worker(pair)
                    if res is not None:
                        results[res[0]] = res[1]
                except Exception as exc:
                    if getattr(exc, "status_code", None) in (401, 403):
                        break
                    logger.debug("Detail fetch skipped for %s: %s", pair[0], exc)
            return results

        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix=thread_prefix) as pool:
            futs = [pool.submit(_worker, pair) for pair in unique_targets]
            for fut in as_completed(futs):
                try:
                    res = fut.result()
                    if res is not None:
                        results[res[0]] = res[1]
                except Exception as exc:
                    if getattr(exc, "status_code", None) in (401, 403):
                        for pending in futs:
                            pending.cancel()
                        break
                    logger.debug("Concurrent detail fetch skipped item: %s", exc)
        return results

    @staticmethod
    def _chunk_ids(ids: Sequence[str], size: int = 50) -> list[list[str]]:
        out: list[list[str]] = []
        seen: set[str] = set()
        deduped: list[str] = []
        for raw_id in ids:
            cid = str(raw_id or "").strip()
            if cid and cid not in seen:
                seen.add(cid)
                deduped.append(cid)
        for i in range(0, len(deduped), max(1, size)):
            out.append(deduped[i : i + max(1, size)])
        return out

    @staticmethod
    def _group_sync_items_by_instance(
        items: Sequence[dict[str, Any]],
    ) -> dict[str, list[dict[str, Any]]]:
        grouped: dict[str, list[dict[str, Any]]] = {}
        for row in items:
            inst = str(row.get("_instance_id") or "primary").strip() or "primary"
            grouped.setdefault(inst, []).append(row)
        return grouped

    @staticmethod
    def _find_working_index(
        item_id: str,
        inst_id: str,
        idx_by_skey: Mapping[str, int],
        idx_by_id: Mapping[str, int],
    ) -> int | None:
        pos = idx_by_skey.get(item_state_key(item_id, inst_id))
        if pos is None:
            pos = idx_by_id.get(item_id)
        return pos

    @staticmethod
    def _merge_refreshed_summary_into_item(
        cur: dict[str, Any],
        fresh: Mapping[str, Any],
        *,
        inst_id: str,
        inst_label: str,
        preserve_assigned_to: bool = False,
    ) -> None:
        prev_assigned = str(cur.get("assignedTo") or "").strip()
        prev_notes = cur.get("notes")
        prev_cnt = cur.get("notes_count")
        prev_latest = cur.get("latest_note")
        cur.update(fresh)
        cur["_instance_id"] = inst_id
        cur["_instance_label"] = inst_label
        fr_val = fresh.get("raw")
        fresh_raw: Mapping[str, Any] = fr_val if isinstance(fr_val, Mapping) else {}
        for sub_k in ("threatInfo", "alertInfo"):
            fr_sub = fresh_raw.get(sub_k)
            if isinstance(fr_sub, Mapping):
                cur[sub_k] = dict(fr_sub)
            elif isinstance(cur.get(sub_k), Mapping):
                sub_copy = dict(cur[sub_k])
                for fk in ("incidentStatus", "analystVerdict", "mitigationStatus", "updatedAt", "noteExists"):
                    if fk in fresh and fresh.get(fk) not in (None, ""):
                        sub_copy[fk] = fresh[fk]
                cur[sub_k] = sub_copy
        if preserve_assigned_to and not str(fresh.get("assignedTo") or "").strip() and prev_assigned:
            cur["assignedTo"] = prev_assigned
        if not fresh.get("notes") and isinstance(prev_notes, list):
            cur["notes"] = prev_notes
            if prev_cnt is not None:
                cur["notes_count"] = prev_cnt
            if prev_latest is not None:
                cur["latest_note"] = prev_latest

    def _sync_s1_state_and_notes_items(
        self,
        working_items: list[dict[str, Any]],
        *,
        idx_by_skey: Mapping[str, int],
        idx_by_id: Mapping[str, int],
        before_sigs: Sequence[str],
        before_hydrated: Sequence[bool],
        sync_state: bool,
        fetch_notes: bool,
        force_all_notes: bool,
        allow_list_fallback: bool,
        author_resolver: Any,
        auth_note_ids: set[str],
        details_updates: dict[str, dict[str, Any]],
    ) -> int:
        client_rows = self.get_s1_clients(scope="global")
        if not client_rows:
            return 0
        s1_clients = {cid: cli for cid, _lbl, cli in client_rows}
        s1_labels = {cid: lbl for cid, lbl, _cli in client_rows}
        default_s1 = next(iter(s1_clients.values()), None)
        checked = 0
        state_refreshed_idxs: set[int] = set()

        for inst_id, inst_rows in self._group_sync_items_by_instance(working_items).items():
            s1_cli = s1_clients.get(inst_id) or default_s1
            if s1_cli is None:
                continue
            inst_lbl = s1_labels.get(inst_id, inst_id)
            if sync_state:
                threat_ids = [
                    cached_item_id(r)
                    for r in inst_rows
                    if str(r.get("recordType") or "") != "cloud_alert" and cached_item_id(r)
                ]
                cloud_ids = [
                    cached_item_id(r)
                    for r in inst_rows
                    if str(r.get("recordType") or "") == "cloud_alert" and cached_item_id(r)
                ]
                list_threats_fn = getattr(s1_cli, "list_threats", None)
                list_cloud_fn = getattr(s1_cli, "list_cloud_alerts", None)
                norm_fn = getattr(s1_cli, "normalize_alert", None)

                def _apply_s1_rows(
                    raw_rows: Sequence[Mapping[str, Any]],
                    skind: str,
                    *,
                    cur_inst_id: str = inst_id,
                    cur_inst_lbl: str = inst_lbl,
                    cur_norm_fn: Any = norm_fn,
                ) -> None:
                    resolved_batch: list[dict[str, Any]] = []
                    for r in raw_rows:
                        norm_r = (
                            cur_norm_fn(dict(r), source_kind=skind)
                            if callable(cur_norm_fn)
                            else dict(r)
                        )
                        norm_r["_instance_id"] = cur_inst_id
                        norm_r["_instance_label"] = cur_inst_lbl
                        resolved_batch.append(norm_r)
                    if resolved_batch:
                        with contextlib.suppress(Exception):
                            resolved_batch = self.s1_site_resolver.resolve_items(
                                resolved_batch,
                                allow_live_api=False,
                                include_es_assets=False,
                                persist=False,
                            )
                    for nr in resolved_batch:
                        pos = self._find_working_index(
                            cached_item_id(nr), cur_inst_id, idx_by_skey, idx_by_id
                        )
                        if pos is None:
                            continue
                        self._merge_refreshed_summary_into_item(
                            working_items[pos],
                            nr,
                            inst_id=cur_inst_id,
                            inst_label=cur_inst_lbl,
                            preserve_assigned_to=True,
                        )
                        state_refreshed_idxs.add(pos)

                used_batch_state = False
                if threat_ids and callable(list_threats_fn) and _accepts_kwarg(list_threats_fn, "ids"):
                    used_batch_state = True
                    for chunk in self._chunk_ids(threat_ids, size=50):
                        checked += len(chunk)
                        with contextlib.suppress(Exception):
                            fetched_threats = list_threats_fn(ids=chunk, limit=max(50, len(chunk)))
                            if isinstance(fetched_threats, Sequence):
                                _apply_s1_rows(fetched_threats, "s1_threat")
                if cloud_ids and callable(list_cloud_fn) and _accepts_kwarg(list_cloud_fn, "ids"):
                    used_batch_state = True
                    for chunk in self._chunk_ids(cloud_ids, size=50):
                        checked += len(chunk)
                        with contextlib.suppress(Exception):
                            fetched_cloud = list_cloud_fn(ids=chunk, limit=max(50, len(chunk)))
                            if isinstance(fetched_cloud, Sequence):
                                _apply_s1_rows(fetched_cloud, "s1_cloud_alert")
                if not used_batch_state and allow_list_fallback:
                    uni_fn = getattr(s1_cli, "list_unified_alerts", None)
                    if callable(uni_fn):
                        with contextlib.suppress(Exception):
                            all_rows = uni_fn(limit=max(200, len(inst_rows)))
                            checked += len(inst_rows)
                            if isinstance(all_rows, Sequence):
                                _apply_s1_rows(
                                    [dict(x) for x in all_rows if isinstance(x, Mapping)],
                                    "s1_threat",
                                )

            list_s1_notes = getattr(s1_cli, "list_threat_notes", None) if fetch_notes else None
            if callable(list_s1_notes):
                note_ids: list[str] = []
                for pos, it in enumerate(working_items):
                    if (str(it.get("_instance_id") or "primary").strip() or "primary") != inst_id:
                        continue
                    if str(it.get("recordType") or "") == "cloud_alert":
                        continue
                    tid = cached_item_id(it)
                    if not tid:
                        continue
                    raw_ti = it.get("threatInfo")
                    tinfo = raw_ti if isinstance(raw_ti, Mapping) else {}
                    note_flagged = bool(it.get("noteExists") or tinfo.get("noteExists"))
                    after_sig = str(
                        build_cached_item_current_state(it, source=CACHE_SOURCE_S1).get("signature") or ""
                    )
                    if (
                        force_all_notes
                        or not before_hydrated[pos]
                        or after_sig != before_sigs[pos]
                        or (pos in state_refreshed_idxs and note_flagged)
                    ):
                        note_ids.append(tid)
                if note_ids:
                    checked += len(note_ids)
                    def _sync_s1_notes(tid_val: str, fn: Any = list_s1_notes) -> Any:
                        return fn(tid_val, limit=100, max_pages=3)

                    raw_notes_map = self._fetch_notes_batch_concurrent(
                        note_ids,
                        _sync_s1_notes,
                        thread_prefix="soclens-s1-sync-notes",
                    )
                    for tid_val, raw_notes in raw_notes_map.items():
                        found_pos = self._find_working_index(tid_val, inst_id, idx_by_skey, idx_by_id)
                        if found_pos is None:
                            continue
                        it = working_items[found_pos]
                        merged_notes = merge_normalized_notes(
                            raw_notes,
                            [],
                            default_source="sentinelone",
                            author_resolver=author_resolver,
                        )
                        cnt, latest = summarize_notes(merged_notes)
                        it["notes"] = merged_notes
                        it["notes_count"] = cnt
                        it["latest_note"] = latest
                        it["noteExists"] = bool(cnt > 0)
                        details_updates[tid_val] = {"notes": merged_notes, "data": list(raw_notes)}
                        auth_note_ids.add(tid_val)
                        auth_note_ids.add(item_state_key(tid_val, inst_id))
        return checked

    def _sync_es_state_and_notes_items(
        self,
        working_items: list[dict[str, Any]],
        *,
        idx_by_skey: Mapping[str, int],
        idx_by_id: Mapping[str, int],
        before_sigs: Sequence[str],
        before_hydrated: Sequence[bool],
        sync_state: bool,
        fetch_notes: bool,
        force_all_notes: bool,
        allow_list_fallback: bool,
        author_resolver: Any,
        auth_note_ids: set[str],
        details_updates: dict[str, dict[str, Any]],
    ) -> int:
        del allow_list_fallback
        client_rows = self.get_splunk_es_clients(scope="global")
        if not client_rows:
            return 0
        es_clients = {cid: cli for cid, _lbl, cli in client_rows}
        es_labels = {cid: lbl for cid, lbl, _cli in client_rows}
        default_es = next(iter(es_clients.values()), None)
        checked = 0
        state_refreshed_idxs: set[int] = set()
        sync_rate_limited = False

        for inst_id, inst_rows in self._group_sync_items_by_instance(working_items).items():
            es_cli = es_clients.get(inst_id) or default_es
            if es_cli is None:
                continue
            inst_lbl = es_labels.get(inst_id, inst_id)
            state_rate_limited = False
            if sync_state:
                finding_ids: list[str] = []
                inv_ids: list[str] = []
                items_by_eid: dict[str, Mapping[str, Any]] = {}
                for r in inst_rows:
                    eid = cached_item_id(r)
                    if not eid:
                        continue
                    items_by_eid.setdefault(eid, r)
                    if (
                        str(r.get("record_type") or "").strip().lower() == "investigation"
                        or bool(r.get("is_investigation"))
                    ):
                        inv_ids.append(eid)
                    else:
                        finding_ids.append(eid)

                def _apply_es_rows(
                    rows_in: Sequence[Mapping[str, Any]],
                    *,
                    cur_inst_id: str = inst_id,
                    cur_inst_lbl: str = inst_lbl,
                ) -> None:
                    for row in rows_in:
                        if not isinstance(row, Mapping):
                            continue
                        eid = cached_item_id(row)
                        if not eid:
                            continue
                        pos = self._find_working_index(eid, cur_inst_id, idx_by_skey, idx_by_id)
                        if pos is None:
                            continue
                        self._merge_refreshed_summary_into_item(
                            working_items[pos],
                            row,
                            inst_id=cur_inst_id,
                            inst_label=cur_inst_lbl,
                        )
                        state_refreshed_idxs.add(pos)

                list_findings_fn = getattr(es_cli, "list_findings", None)
                if (
                    finding_ids
                    and callable(list_findings_fn)
                    and _accepts_kwarg(list_findings_fn, "finding_ids")
                ):
                    for chunk in self._chunk_ids(finding_ids, size=50):
                        checked += len(chunk)
                        chunk_earliest = compute_es_earliest_for_items(
                            [items_by_eid[eid_k] for eid_k in chunk if eid_k in items_by_eid]
                        )
                        try:
                            raw_res = list_findings_fn(
                                finding_ids=chunk,
                                earliest=chunk_earliest,
                                latest="now",
                                limit=max(50, len(chunk)),
                            )
                            rows = extract_es_finding_rows(raw_res)
                            if rows:
                                _apply_es_rows(rows)
                        except Exception as exc:
                            sc, _cat = self._classify_source_exception(exc)
                            if sc == 429:
                                sync_rate_limited = True
                                state_rate_limited = True
                                logger.warning(
                                    "ES finding state sync paused after HTTP 429 (%s): %s",
                                    inst_lbl,
                                    exc,
                                )
                                break
                            if sc in (401, 403):
                                break
                            logger.debug("ES finding state chunk skipped (%s): %s", inst_lbl, exc)

                list_inv_fn = getattr(es_cli, "list_investigations", None)
                if (
                    inv_ids
                    and not state_rate_limited
                    and callable(list_inv_fn)
                    and _accepts_kwarg(list_inv_fn, "ids")
                ):
                    for chunk in self._chunk_ids(inv_ids, size=50):
                        checked += len(chunk)
                        try:
                            raw_inv_res = list_inv_fn(ids=chunk, limit=max(50, len(chunk)))
                            rows = extract_es_finding_rows(raw_inv_res)
                            if rows:
                                _apply_es_rows(rows)
                        except Exception as exc:
                            sc, _cat = self._classify_source_exception(exc)
                            if sc == 429:
                                sync_rate_limited = True
                                state_rate_limited = True
                                logger.warning(
                                    "ES investigation state sync paused after HTTP 429 (%s): %s",
                                    inst_lbl,
                                    exc,
                                )
                                break
                            if sc in (401, 403):
                                break
                            logger.debug("ES investigation state chunk skipped (%s): %s", inst_lbl, exc)

            list_notes_bulk_detailed_fn = (
                getattr(es_cli, "_list_notes_bulk_detailed", None) if fetch_notes else None
            )
            list_notes_bulk_fn = (
                getattr(es_cli, "list_notes_bulk", None) if fetch_notes else None
            )
            list_notes_fn = (
                (getattr(es_cli, "list_notes_hybrid", None) or getattr(es_cli, "list_notes", None))
                if fetch_notes
                else None
            )
            has_bulk_notes = callable(list_notes_bulk_detailed_fn) or callable(list_notes_bulk_fn)
            if (has_bulk_notes or callable(list_notes_fn)) and not (
                state_rate_limited and not has_bulk_notes
            ):
                note_items: list[dict[str, Any]] = []
                note_ids: list[str] = []
                for pos, it in enumerate(working_items):
                    if (str(it.get("_instance_id") or "primary").strip() or "primary") != inst_id:
                        continue
                    eid = cached_item_id(it)
                    if not eid:
                        continue
                    r_val = it.get("raw")
                    raw_sub: Mapping[str, Any] = r_val if isinstance(r_val, Mapping) else {}
                    expect_notes = bool(
                        it.get("has_notes")
                        or raw_sub.get("has_notes")
                        or int(
                            it.get("note_count")
                            or raw_sub.get("note_count")
                            or raw_sub.get("count_notes")
                            or 0
                        )
                        > 0
                    )
                    after_sig = str(
                        build_cached_item_current_state(it, source=CACHE_SOURCE_ES).get("signature")
                        or ""
                    )
                    if (
                        force_all_notes
                        or not before_hydrated[pos]
                        or after_sig != before_sigs[pos]
                        or (pos in state_refreshed_idxs and expect_notes)
                    ):
                        note_items.append(it)
                        note_ids.append(eid)
                if note_ids:
                    checked += len(note_ids)
                    raw_notes_map: dict[str, list[Any]] = {}
                    if callable(list_notes_bulk_detailed_fn):
                        bulk_res, bulk_meta = list_notes_bulk_detailed_fn(note_items)
                        if isinstance(bulk_res, Mapping):
                            raw_notes_map = {
                                str(k): list(v.get("items") or [])
                                for k, v in bulk_res.items()
                                if isinstance(v, Mapping)
                            }
                        if isinstance(bulk_meta, Mapping) and bulk_meta.get("rate_limited"):
                            sync_rate_limited = True
                    elif callable(list_notes_bulk_fn):
                        bulk_res = list_notes_bulk_fn(note_items)
                        if isinstance(bulk_res, Mapping):
                            raw_notes_map = {
                                str(k): list(v.get("items") or [])
                                for k, v in bulk_res.items()
                                if isinstance(v, Mapping)
                            }
                    elif callable(list_notes_fn):
                        batch_status: dict[str, Any] = {}
                        def _sync_es_notes(eid_val: str, fn: Any = list_notes_fn) -> Any:
                            res = fn(eid_val)
                            return res.get("items") if isinstance(res, Mapping) else []

                        raw_notes_map = self._fetch_notes_batch_concurrent(
                            note_ids,
                            _sync_es_notes,
                            thread_prefix="soclens-es-sync-notes",
                            max_workers=2,
                            status_out=batch_status,
                        )
                        if batch_status.get("rate_limited"):
                            sync_rate_limited = True
                    for eid_val, raw_notes in raw_notes_map.items():
                        found_pos = self._find_working_index(eid_val, inst_id, idx_by_skey, idx_by_id)
                        if found_pos is None:
                            continue
                        it = working_items[found_pos]
                        merged_notes = merge_normalized_notes(
                            raw_notes,
                            [],
                            default_source="splunk_es",
                            author_resolver=author_resolver,
                        )
                        cnt, latest = summarize_notes(merged_notes)
                        it["notes"] = merged_notes
                        it["notes_count"] = cnt
                        it["latest_note"] = latest
                        it["has_notes"] = bool(cnt > 0)
                        it["note_count"] = cnt
                        details_updates[eid_val] = {"notes": merged_notes, "items": list(raw_notes)}
                        auth_note_ids.add(eid_val)
                        auth_note_ids.add(item_state_key(eid_val, inst_id))
        if sync_rate_limited:
            with self._notes_hydrate_lock:
                self._notes_sync_backoff_until[CACHE_SOURCE_ES] = max(
                    self._notes_sync_backoff_until.get(CACHE_SOURCE_ES, 0.0),
                    time.time() + 60.0,
                )
        return checked

    def _sync_rf_classic_state_and_notes_items(
        self,
        working_items: list[dict[str, Any]],
        *,
        idx_by_skey: Mapping[str, int],
        idx_by_id: Mapping[str, int],
        before_sigs: Sequence[str],
        before_hydrated: Sequence[bool],
        sync_state: bool,
        fetch_notes: bool,
        force_all_notes: bool,
        allow_list_fallback: bool,
        author_resolver: Any,
        auth_note_ids: set[str],
        details_updates: dict[str, dict[str, Any]],
    ) -> int:
        del before_sigs, before_hydrated, sync_state, fetch_notes, force_all_notes
        from soclens.rf_formatters import extract_alerts_v3, normalize_alert_v3

        client_rows = self.get_rf_clients(scope="global")
        if not client_rows:
            return 0
        rf_clients = {cid: cli for cid, _lbl, cli in client_rows}
        rf_labels = {cid: lbl for cid, lbl, _cli in client_rows}
        default_rf = next(iter(rf_clients.values()), None)
        checked = 0

        for inst_id, inst_rows in self._group_sync_items_by_instance(working_items).items():
            rf_cli = rf_clients.get(inst_id) or default_rf
            if rf_cli is None:
                continue
            inst_lbl = rf_labels.get(inst_id, inst_id)
            get_v3 = getattr(rf_cli, "get_alert_v3", None)
            if callable(get_v3):
                detail_targets = [
                    (cached_item_id(r), cached_item_id(r)) for r in inst_rows if cached_item_id(r)
                ]
                if not detail_targets:
                    continue
                checked += len(detail_targets)
                def _sync_rf_detail(aid_val: str, fn: Any = get_v3) -> Any:
                    return fn(aid_val)

                det_results = self._fetch_details_batch_concurrent(
                    detail_targets,
                    _sync_rf_detail,
                    thread_prefix="soclens-rf-sync",
                )
                for aid_val, det_payload in det_results.items():
                    pos = self._find_working_index(aid_val, inst_id, idx_by_skey, idx_by_id)
                    if pos is None:
                        continue
                    it = working_items[pos]
                    norm_v3 = dict(normalize_alert_v3(dict(det_payload)))
                    it["_instance_id"] = inst_id
                    it["_instance_label"] = inst_lbl
                    for fk in (
                        "status",
                        "review_status",
                        "priority",
                        "hits",
                        "hits_count",
                        "ai_insights",
                        "primary_entity",
                        "rule_name",
                        "org_name",
                        "portal_url",
                        "status_date",
                        "title",
                        "type",
                        "triggered",
                    ):
                        val = norm_v3.get(fk)
                        if val not in ("", None, "-", [], 0):
                            it[fk] = val
                    if "assignee" in norm_v3:
                        it["assignee"] = norm_v3["assignee"]
                    if "note" in norm_v3:
                        it["note"] = norm_v3["note"]
                    if isinstance(norm_v3.get("raw"), Mapping):
                        it["raw"] = dict(norm_v3["raw"])
                    it["_detail_loaded"] = True
                    it.pop("notes", None)
                    it.pop("notes_count", None)
                    it.pop("latest_note", None)
                    merged_notes = extract_item_notes(
                        it,
                        source_kind="rf_alert",
                        cached_detail=det_payload,
                        author_resolver=author_resolver,
                    )
                    cnt, latest = summarize_notes(merged_notes)
                    it["notes"] = merged_notes
                    it["notes_count"] = cnt
                    it["latest_note"] = latest
                    details_updates[aid_val] = dict(det_payload)
                    auth_note_ids.add(aid_val)
                    auth_note_ids.add(item_state_key(aid_val, inst_id))
            elif allow_list_fallback:
                search_v3 = getattr(rf_cli, "search_alerts_v3", None)
                if callable(search_v3):
                    with contextlib.suppress(Exception):
                        raw_resp = search_v3(limit=max(200, len(inst_rows)))
                        raw_v3, _tot = extract_alerts_v3(raw_resp)
                        checked += len(inst_rows)
                        for x in raw_v3:
                            norm_v3 = dict(normalize_alert_v3(x))
                            aid_val = cached_item_id(norm_v3)
                            pos = self._find_working_index(aid_val, inst_id, idx_by_skey, idx_by_id)
                            if pos is None:
                                continue
                            it = working_items[pos]
                            for fk in (
                                "status",
                                "review_status",
                                "priority",
                                "assignee",
                                "note",
                                "status_date",
                                "ai_insights",
                                "raw",
                            ):
                                if fk in norm_v3:
                                    it[fk] = norm_v3[fk]
                            merged_notes = extract_item_notes(
                                it, source_kind="rf_alert", author_resolver=author_resolver
                            )
                            cnt, latest = summarize_notes(merged_notes)
                            it["notes"] = merged_notes
                            it["notes_count"] = cnt
                            it["latest_note"] = latest
                            auth_note_ids.add(aid_val)
                            auth_note_ids.add(item_state_key(aid_val, inst_id))
        return checked

    def _sync_rf_playbook_state_and_notes_items(
        self,
        working_items: list[dict[str, Any]],
        *,
        idx_by_skey: Mapping[str, int],
        idx_by_id: Mapping[str, int],
        before_sigs: Sequence[str],
        before_hydrated: Sequence[bool],
        sync_state: bool,
        fetch_notes: bool,
        force_all_notes: bool,
        allow_list_fallback: bool,
        author_resolver: Any,
        auth_note_ids: set[str],
        details_updates: dict[str, dict[str, Any]],
        det_map: Mapping[str, Any] | None = None,
    ) -> int:
        del before_sigs, sync_state, fetch_notes, allow_list_fallback
        from soclens.rf_formatters import is_playbook_detail_stale, normalize_playbook_alert

        client_rows = self.get_rf_clients(scope="global")
        if not client_rows:
            return 0
        rf_clients = {cid: cli for cid, _lbl, cli in client_rows}
        rf_labels = {cid: lbl for cid, lbl, _cli in client_rows}
        default_rf = next(iter(rf_clients.values()), None)
        det_lookup = det_map if isinstance(det_map, Mapping) else {}
        checked = 0

        for inst_id, _inst_rows in self._group_sync_items_by_instance(working_items).items():
            rf_cli = rf_clients.get(inst_id) or default_rf
            if rf_cli is None:
                continue
            inst_lbl = rf_labels.get(inst_id, inst_id)
            get_pb = getattr(rf_cli, "get_playbook_alert", None)
            get_prev = getattr(rf_cli, "get_playbook_alert_preview", None)
            if not callable(get_pb) and not callable(get_prev):
                continue

            pb_targets: list[tuple[str, tuple[str, str]]] = []
            for pos, it in enumerate(working_items):
                if (str(it.get("_instance_id") or "primary").strip() or "primary") != inst_id:
                    continue
                pid = cached_item_id(it)
                if not pid:
                    continue
                cat = str(it.get("category") or "").strip()
                cached_pb_det = det_lookup.get(pid)
                stale_det = isinstance(cached_pb_det, Mapping) and is_playbook_detail_stale(
                    it, cached_pb_det
                )
                if force_all_notes or not before_hydrated[pos] or pid not in det_lookup or stale_det:
                    pb_targets.append((pid, (cat, pid)))
            if not pb_targets:
                continue

            def _fetch_one_pb(
                cat_pid: tuple[str, str],
                fn_pb: Any = get_pb,
                fn_prev: Any = get_prev,
            ) -> Any:
                cat_hint, pid_val = cat_pid
                resp: Any = None
                if callable(fn_pb) and cat_hint and cat_hint != "-":
                    try:
                        resp = fn_pb(cat_hint, pid_val)
                    except ValueError:
                        resp = None
                    except RecordedFutureError as exc:
                        if exc.status_code != 404:
                            raise
                        resp = None
                if resp is None and callable(fn_prev):
                    resp = fn_prev(pid_val)
                return resp

            checked += len(pb_targets)
            det_results = self._fetch_details_batch_concurrent(
                pb_targets,
                _fetch_one_pb,
                thread_prefix="soclens-rf-pb-sync",
            )
            for pid_val, det_payload in det_results.items():
                found_pos = self._find_working_index(pid_val, inst_id, idx_by_skey, idx_by_id)
                if found_pos is None:
                    continue
                it = working_items[found_pos]
                det_dict = dict(det_payload)
                cat_hint = str(it.get("category") or "").strip()
                if not det_dict.get("category") and cat_hint and cat_hint != "-":
                    det_dict["category"] = cat_hint
                norm_pb = dict(normalize_playbook_alert(det_dict))
                it["_instance_id"] = inst_id
                it["_instance_label"] = inst_lbl
                if norm_pb.get("category") == "-" and cat_hint and cat_hint != "-":
                    norm_pb["category"] = cat_hint
                if (not det_dict.get("title") or norm_pb.get("title") == pid_val) and it.get("title"):
                    norm_pb["title"] = it["title"]
                for fk in (
                    "category",
                    "title",
                    "status",
                    "priority",
                    "updated",
                    "created",
                    "owner_name",
                    "owner",
                    "screenshot_ids",
                    "image_keys",
                ):
                    if fk in norm_pb:
                        val = norm_pb[fk]
                        if val in ("", None, "-", []):
                            continue
                        it[fk] = val
                if "assignee" in norm_pb and (
                    isinstance(det_dict.get("panel_status"), Mapping) or norm_pb.get("assignee") not in ("", None, "-")
                ):
                    it["assignee"] = "" if norm_pb.get("assignee") in ("", None, "-") else norm_pb["assignee"]
                it["raw"] = dict(det_dict)
                it["_detail_loaded"] = True
                it.pop("notes", None)
                it.pop("notes_count", None)
                it.pop("latest_note", None)
                merged_notes = extract_item_notes(
                    it,
                    source_kind="rf_playbook",
                    cached_detail=det_dict,
                    author_resolver=author_resolver,
                )
                cnt, latest = summarize_notes(merged_notes)
                it["notes"] = merged_notes
                it["notes_count"] = cnt
                it["latest_note"] = latest
                details_updates[pid_val] = dict(det_dict)
                auth_note_ids.add(pid_val)
                auth_note_ids.add(item_state_key(pid_val, inst_id))
        return checked

    def _collect_source_state_and_note_updates(
        self,
        source: str,
        items: Sequence[Mapping[str, Any]],
        *,
        existing_details: Mapping[str, Any] | None = None,
        prev_states: Mapping[str, Any] | None = None,
        target_keys: set[str] | None = None,
        sync_state: bool = True,
        fetch_notes: bool = True,
        force_all_notes: bool = True,
        allow_list_fallback: bool = True,
        max_per_source: int | None = None,
        author_resolver: Any = None,
    ) -> dict[str, Any]:
        """Query end systems for live current state and notes across cached items."""
        empty_res = {
            "updates": [],
            "updated_items": [],
            "auth_note_ids": set(),
            "details_updates": {},
            "checked": 0,
            "updated": 0,
        }
        if not items or self.shutdown_event.is_set() or self._cleaned_up:
            return empty_res

        det_map = dict(existing_details) if isinstance(existing_details, Mapping) else {}
        prev_st_map = dict(prev_states) if isinstance(prev_states, Mapping) else {}
        working_items: list[dict[str, Any]] = []
        idx_by_skey: dict[str, int] = {}
        idx_by_id: dict[str, int] = {}
        for raw_it in items:
            copy_it = dict(raw_it)
            iid = cached_item_id(copy_it)
            inst = str(copy_it.get("_instance_id") or "").strip() or "primary"
            skey = item_state_key(iid, inst)
            if target_keys is not None and iid not in target_keys and skey not in target_keys:
                continue
            pos = len(working_items)
            working_items.append(copy_it)
            if skey:
                idx_by_skey[skey] = pos
            if iid and iid not in idx_by_id:
                idx_by_id[iid] = pos

        if max_per_source is not None and max_per_source >= 0 and len(working_items) > max_per_source:
            working_items = working_items[:max_per_source]
            idx_by_skey = {
                item_state_key(cached_item_id(it), str(it.get("_instance_id") or "").strip()): idx
                for idx, it in enumerate(working_items)
                if cached_item_id(it)
            }
            idx_by_id = {cached_item_id(it): idx for idx, it in enumerate(working_items) if cached_item_id(it)}

        if not working_items:
            return empty_res

        before_sigs: list[str] = []
        before_hydrated: list[bool] = []
        for it in working_items:
            iid = cached_item_id(it)
            inst = str(it.get("_instance_id") or "").strip() or "primary"
            skey = item_state_key(iid, inst)
            old_det = det_map.get(iid) if isinstance(det_map.get(iid), Mapping) else None
            old_st = prev_st_map.get(skey) or prev_st_map.get(iid)
            comp_old = build_cached_item_current_state(
                it,
                source=source,
                detail=old_det if (old_det and not it.get("notes")) else None,
                prev_state=old_st if isinstance(old_st, Mapping) else None,
            )
            before_sigs.append(str(comp_old.get("signature") or ""))
            before_hydrated.append(bool(comp_old.get("notes_hydrated")))

        auth_note_ids: set[str] = set()
        details_updates: dict[str, dict[str, Any]] = {}
        eff_resolver = author_resolver if author_resolver is not None else self.make_note_author_resolver()

        sync_kwargs: dict[str, Any] = {
            "idx_by_skey": idx_by_skey,
            "idx_by_id": idx_by_id,
            "before_sigs": before_sigs,
            "before_hydrated": before_hydrated,
            "sync_state": sync_state,
            "fetch_notes": fetch_notes,
            "force_all_notes": force_all_notes,
            "allow_list_fallback": allow_list_fallback,
            "author_resolver": eff_resolver,
            "auth_note_ids": auth_note_ids,
            "details_updates": details_updates,
        }
        handler_by_source = {
            CACHE_SOURCE_S1: self._sync_s1_state_and_notes_items,
            CACHE_SOURCE_ES: self._sync_es_state_and_notes_items,
            CACHE_SOURCE_RF: self._sync_rf_classic_state_and_notes_items,
            CACHE_SOURCE_RF_PLAYBOOK: self._sync_rf_playbook_state_and_notes_items,
        }
        handler = handler_by_source.get(source)
        if handler is None:
            return empty_res
        if source == CACHE_SOURCE_RF_PLAYBOOK:
            sync_kwargs["det_map"] = det_map
        checked = handler(working_items, **sync_kwargs)

        batch_updates: list[dict[str, Any]] = []
        updated_items: list[dict[str, Any]] = []
        semantic_updated = 0
        for pos, it in enumerate(working_items):
            iid = cached_item_id(it)
            if not iid:
                continue
            inst = str(it.get("_instance_id") or "").strip() or "primary"
            skey = item_state_key(iid, inst)
            new_det = details_updates.get(iid) or (
                det_map.get(iid) if isinstance(det_map.get(iid), Mapping) else None
            )
            after_st = build_cached_item_current_state(
                it,
                source=source,
                detail=new_det if (new_det and not it.get("notes") and iid not in auth_note_ids and skey not in auth_note_ids) else None,
            )
            sig_changed = str(after_st.get("signature") or "") != before_sigs[pos]
            notes_just_hydrated = (
                iid in auth_note_ids or skey in auth_note_ids
            ) and not before_hydrated[pos]
            if sig_changed or iid in details_updates or notes_just_hydrated:
                if sig_changed:
                    semantic_updated += 1
                updated_items.append(it)
                upd_entry: dict[str, Any] = {
                    "item_id": iid,
                    "instance_id": inst,
                    "item_updates": dict(it),
                    "notes_synced": (iid in auth_note_ids or skey in auth_note_ids),
                }
                if iid in details_updates:
                    upd_entry["detail"] = details_updates[iid]
                batch_updates.append(upd_entry)

        return {
            "updates": batch_updates,
            "updated_items": updated_items,
            "auth_note_ids": auth_note_ids,
            "details_updates": details_updates,
            "checked": checked,
            "updated": semantic_updated,
        }

    def _reconcile_cached_items_for_poll(
        self,
        source: str,
        *,
        fetched_items: list[dict[str, Any]],
        fetch_meta: dict[str, Any],
    ) -> None:
        """Reconcile existing cached items (including those outside the 15m poll window)."""
        cur_entry = self.alert_cache.get(source)
        if cur_entry is None or not cur_entry.items:
            return
        fetched_keys: set[str] = set()
        for x in fetched_items:
            iid = cached_item_id(x)
            if not iid:
                continue
            inst = str(x.get("_instance_id") or "").strip()
            fetched_keys.add(item_state_key(iid, inst))
            fetched_keys.add(iid)

        missing_keys: set[str] = set()
        for it in cur_entry.items:
            iid = cached_item_id(it)
            if not iid:
                continue
            inst = str(it.get("_instance_id") or "").strip()
            skey = item_state_key(iid, inst)
            if iid not in fetched_keys and skey not in fetched_keys:
                missing_keys.add(skey)
                missing_keys.add(iid)

        existing_details = (
            cur_entry.meta.get("details") if isinstance(cur_entry.meta, Mapping) else None
        )
        prev_states = (
            cur_entry.meta.get("item_states") if isinstance(cur_entry.meta, Mapping) else None
        )

        # For RF Playbook alerts returned by updated_range search, refresh full panel_status + panel_log_v2 notes
        if source == CACHE_SOURCE_RF_PLAYBOOK and fetched_items:
            pb_res = self._collect_source_state_and_note_updates(
                source,
                fetched_items,
                existing_details=existing_details,
                prev_states=prev_states,
                target_keys=None,
                sync_state=True,
                fetch_notes=True,
                force_all_notes=False,
                allow_list_fallback=False,
            )
            if pb_res["updated_items"]:
                by_skey = {
                    item_state_key(cached_item_id(x), str(x.get("_instance_id") or "").strip()): x
                    for x in pb_res["updated_items"]
                }
                for idx, fit in enumerate(fetched_items):
                    fk = item_state_key(cached_item_id(fit), str(fit.get("_instance_id") or "").strip())
                    if fk in by_skey:
                        fetched_items[idx] = dict(by_skey[fk])
            if pb_res["details_updates"]:
                det_out = dict(fetch_meta.get("details") or {}) if isinstance(fetch_meta.get("details"), Mapping) else {}
                det_out.update(pb_res["details_updates"])
                fetch_meta["details"] = det_out
            if pb_res["auth_note_ids"]:
                cur_auth = set(fetch_meta.get("_authoritative_note_ids") or [])
                cur_auth.update(pb_res["auth_note_ids"])
                fetch_meta["_authoritative_note_ids"] = sorted(cur_auth)

        # Flag explicit noteExists=False / has_notes=False clearing on freshly polled S1/ES items
        prev_by_skey: dict[str, Mapping[str, Any]] = {}
        for pit in cur_entry.items:
            pid = cached_item_id(pit)
            if pid:
                prev_by_skey[item_state_key(pid, str(pit.get("_instance_id") or "").strip())] = pit
        for fit in fetched_items:
            fid = cached_item_id(fit)
            if not fid:
                continue
            skey = item_state_key(fid, str(fit.get("_instance_id") or "").strip())
            prev_it = prev_by_skey.get(skey)
            if prev_it is None:
                continue
            try:
                had_notes = int(prev_it.get("notes_count") or 0) > 0 or bool(prev_it.get("notes"))
            except (TypeError, ValueError):
                had_notes = bool(prev_it.get("notes"))
            if not had_notes:
                continue
            if source == CACHE_SOURCE_S1:
                ti_val = fit.get("threatInfo")
                tinfo: Mapping[str, Any] = ti_val if isinstance(ti_val, Mapping) else {}
                if fit.get("noteExists") is False or tinfo.get("noteExists") is False:
                    fit["notes"] = []
                    fit["notes_count"] = 0
                    fit["latest_note"] = ""
                    cur_auth = set(fetch_meta.get("_authoritative_note_ids") or [])
                    cur_auth.add(fid)
                    cur_auth.add(skey)
                    fetch_meta["_authoritative_note_ids"] = sorted(cur_auth)
            elif source == CACHE_SOURCE_ES:
                rs_val = fit.get("raw")
                raw_sub_es: Mapping[str, Any] = rs_val if isinstance(rs_val, Mapping) else {}
                explicit_zero = (fit.get("has_notes") is False or raw_sub_es.get("has_notes") is False) and (
                    fit.get("note_count") in (0, "0") or raw_sub_es.get("note_count") in (0, "0")
                )
                if explicit_zero:
                    fit["notes"] = []
                    fit["notes_count"] = 0
                    fit["latest_note"] = ""
                    cur_auth = set(fetch_meta.get("_authoritative_note_ids") or [])
                    cur_auth.add(fid)
                    cur_auth.add(skey)
                    fetch_meta["_authoritative_note_ids"] = sorted(cur_auth)

        if not missing_keys:
            return
        res = self._collect_source_state_and_note_updates(
            source,
            cur_entry.items,
            existing_details=existing_details,
            prev_states=prev_states,
            target_keys=missing_keys,
            sync_state=True,
            fetch_notes=True,
            force_all_notes=False,
            allow_list_fallback=False,
        )
        if res["updated_items"]:
            fetched_items.extend([dict(x) for x in res["updated_items"]])
        if res["details_updates"]:
            det_out = dict(fetch_meta.get("details") or {}) if isinstance(fetch_meta.get("details"), Mapping) else {}
            det_out.update(res["details_updates"])
            fetch_meta["details"] = det_out
        if res["auth_note_ids"]:
            cur_auth = set(fetch_meta.get("_authoritative_note_ids") or [])
            cur_auth.update(res["auth_note_ids"])
            fetch_meta["_authoritative_note_ids"] = sorted(cur_auth)

    def hydrate_queue_notes(
        self,
        *,
        sources: Sequence[str] | None = None,
        max_per_source: int | None = None,
        sync_state: bool = True,
        force_all_notes: bool = True,
        min_interval_seconds: float = 0.0,
    ) -> dict[str, int]:
        """Synchronize current state and platform notes across ALL cached alerts (open and closed)."""
        allowed = {str(s).strip().lower() for s in (sources or ())} if sources else None
        checked = 0
        updated = 0
        author_resolver = self.make_note_author_resolver()

        def _want(key: str) -> bool:
            if not allowed:
                return True
            aliases = {
                CACHE_SOURCE_ES: {CACHE_SOURCE_ES, "splunk_es", "splunk", "es"},
                CACHE_SOURCE_S1: {CACHE_SOURCE_S1, "sentinelone", "s1"},
                CACHE_SOURCE_RF: {CACHE_SOURCE_RF, "recorded_future", "rf", "rf_alert"},
                CACHE_SOURCE_RF_PLAYBOOK: {
                    CACHE_SOURCE_RF_PLAYBOOK,
                    "recorded_future",
                    "rf",
                    "rf_playbook",
                },
            }.get(key, {key})
            return bool(allowed & aliases)

        target_sources = [
            key
            for key in (
                CACHE_SOURCE_S1,
                CACHE_SOURCE_ES,
                CACHE_SOURCE_RF,
                CACHE_SOURCE_RF_PLAYBOOK,
            )
            if _want(key)
        ]
        if target_sources:
            self._sync_hydrate_from_storage(target_sources, emit_sse=False)

        def _hyd_one(cache_key: str) -> tuple[int, int]:
            wait_ev: threading.Event | None = None
            own_ev: threading.Event | None = None
            now_ts = time.time()
            with self._notes_hydrate_lock:
                if now_ts < self._notes_sync_backoff_until.get(cache_key, 0.0):
                    return 0, 0
                if min_interval_seconds > 0.0:
                    last_ts = self._notes_hydrate_last_at.get(cache_key, 0.0)
                    if last_ts > 0.0 and (now_ts - last_ts) < float(min_interval_seconds):
                        return 0, 0
                existing_ev = self._notes_hydrate_inflight.get(cache_key)
                if existing_ev is not None:
                    wait_ev = existing_ev
                else:
                    own_ev = threading.Event()
                    self._notes_hydrate_inflight[cache_key] = own_ev

            if wait_ev is not None:
                wait_ev.wait(timeout=15.0)
                return 0, 0

            try:
                entry = self.alert_cache.get(cache_key)
                if entry is None or not entry.items:
                    return 0, 0
                existing_details = entry.meta.get("details") if isinstance(entry.meta, Mapping) else None
                prev_states = entry.meta.get("item_states") if isinstance(entry.meta, Mapping) else None
                res = self._collect_source_state_and_note_updates(
                    cache_key,
                    entry.items,
                    existing_details=existing_details,
                    prev_states=prev_states,
                    target_keys=None,
                    sync_state=sync_state,
                    fetch_notes=True,
                    force_all_notes=force_all_notes,
                    allow_list_fallback=True,
                    max_per_source=max_per_source,
                    author_resolver=author_resolver,
                )
                batch_updates = res["updates"]
                semantic_upd = int(res["updated"] or 0)
                if batch_updates:
                    self.alert_cache.update_cached_items_batch(
                        cache_key,
                        batch_updates,
                        touch_fetched_at=semantic_upd > 0,
                    )
                if semantic_upd > 0:
                    latest_entry = self.alert_cache.get(cache_key)
                    self._sync_existing_unique_events_from_items(
                        cache_key,
                        res["updated_items"],
                        prev_items=entry.items,
                    )
                    if latest_entry is not None and not self.shutdown_event.is_set():
                        self.sse_bus.publish(
                            "cache_updated",
                            {
                                "source": cache_key,
                                "count": len(latest_entry.items),
                                "timeframe": latest_entry.timeframe,
                                "covered_timeframe": entry_covered_timeframe(latest_entry),
                                "covered_seconds": entry_covered_seconds(latest_entry),
                                "poll": "sync",
                            },
                        )
                return int(res["checked"] or 0), semantic_upd
            finally:
                with self._notes_hydrate_lock:
                    self._notes_hydrate_last_at[cache_key] = time.time()
                    if self._notes_hydrate_inflight.get(cache_key) is own_ev:
                        self._notes_hydrate_inflight.pop(cache_key, None)
                if own_ev is not None:
                    own_ev.set()

        if len(target_sources) == 1:
            c_cnt, u_cnt = _hyd_one(target_sources[0])
            checked += c_cnt
            updated += u_cnt
        elif target_sources:
            with ThreadPoolExecutor(
                max_workers=len(target_sources),
                thread_name_prefix="soclens-hydrate-notes",
            ) as pool:
                futs = [pool.submit(_hyd_one, ck) for ck in target_sources]
                for fut in as_completed(futs):
                    with contextlib.suppress(Exception):
                        c_cnt, u_cnt = fut.result()
                        checked += c_cnt
                        updated += u_cnt

        return {"checked": checked, "updated": updated}

    def is_brand_watch_running(self) -> bool:
        """Return True if the continuous brand-watch daemon thread is alive."""
        with self._brand_watch_lock:
            thread = self._brand_watch_thread
            return thread is not None and thread.is_alive()

    def get_brand_watch_status(self) -> dict[str, Any]:
        """Return a safe copy of the continuous brand-watch worker status."""
        with self._brand_watch_lock:
            thread = self._brand_watch_thread
            running = thread is not None and thread.is_alive()
            status = dict(self._brand_watch_status)
            status["running"] = running
            raw_iv = status.get("interval_seconds")
            if raw_iv is not None:
                try:
                    if isinstance(raw_iv, bool):
                        raise ValueError("bool")
                    iv = float(raw_iv)
                    if not math.isfinite(iv) or iv <= 0:
                        raise ValueError("non-finite")
                    status["interval_seconds"] = iv
                except (TypeError, ValueError):
                    status["interval_seconds"] = 3600.0
            return status

    def start_brand_watch(
        self,
        list_id: str,
        *,
        domains: list[str] | None = None,
        source_list_id: str | None = None,
        interval_seconds: float = 3600.0,
        dry_run: bool | None = None,
        ignore_hashes_file: Path | None = None,
        extractor_config: Any | None = None,
    ) -> dict[str, Any]:
        """Start the background daemon thread for continuous brand logo monitoring."""
        clean_list_id = str(list_id or "").strip()
        if not clean_list_id:
            raise ValueError("list_id is required to start brand logo watch.")
        if isinstance(interval_seconds, bool):
            raise ValueError("interval_seconds must be a positive finite number.")
        try:
            interval_val = float(interval_seconds)
        except (TypeError, ValueError) as exc:
            raise ValueError("interval_seconds must be a positive finite number.") from exc
        if not math.isfinite(interval_val) or interval_val <= 0:
            raise ValueError("interval_seconds must be a positive finite number.")
        eff_interval = max(10.0, min(interval_val, 86400.0 * 30))

        rf = self.get_rf_client()
        if rf is None:
            raise ValueError("Recorded Future token is not configured.")

        with self._brand_watch_lock:
            if self._brand_watch_thread is not None and self._brand_watch_thread.is_alive():
                st = dict(self._brand_watch_status)
                st["running"] = True
                return {"ok": True, "already_running": True, "status": st}

            self._brand_watch_stop_event.clear()
            stop_ev = self._brand_watch_stop_event
            ws_dir = self.workspace_dir
            eff_dry = self.dry_run if dry_run is None else bool(dry_run)
            self._brand_watch_status = {
                "running": True,
                "list_id": clean_list_id,
                "runs": 0,
                "last_run": None,
                "last_error": None,
                "interval_seconds": eff_interval,
                "dry_run": eff_dry,
            }
            rt_ref = weakref.ref(self)

            def _on_run_complete(summary: dict[str, Any]) -> None:
                rt = rt_ref()
                if rt is None or rt.shutdown_event.is_set():
                    return
                safe_summary = redact_web_payload(summary)
                summary_dict = dict(safe_summary) if isinstance(safe_summary, dict) else {}
                with rt._brand_watch_lock:
                    rt._brand_watch_status["runs"] = int(summary_dict.get("run") or 0)
                    rt._brand_watch_status["last_run"] = summary_dict.get("timestamp")
                    rt._brand_watch_status["last_error"] = summary_dict.get("error")
                rt.sse_bus.publish(
                    "brand_sync_progress",
                    {"event": "run_complete", "list_id": clean_list_id, **summary_dict},
                )

            def _worker() -> None:
                from soclens.logos.brand_sync import run_continuous_brand_sync

                try:
                    run_continuous_brand_sync(
                        rf,
                        clean_list_id,
                        domains=domains,
                        source_list_id=source_list_id,
                        dry_run=eff_dry,
                        output_locations_file=ws_dir / "discovered_images.json",
                        ignore_hashes_file=ignore_hashes_file,
                        interval_seconds=eff_interval,
                        stop_event=stop_ev,
                        workspace_dir=ws_dir,
                        on_run_complete=_on_run_complete,
                        extractor_config=extractor_config,
                    )
                except Exception as exc:
                    rt = rt_ref()
                    if rt is not None:
                        with rt._brand_watch_lock:
                            rt._brand_watch_status["last_error"] = str(redact_web_payload(str(exc)))
                        rt.sse_bus.publish(
                            "brand_sync_progress",
                            {
                                "event": "error",
                                "list_id": clean_list_id,
                                "error": str(redact_web_payload(str(exc))),
                            },
                        )
                finally:
                    rt = rt_ref()
                    if rt is not None:
                        with rt._brand_watch_lock:
                            rt._brand_watch_status["running"] = False
                            rt._brand_watch_thread = None
                        if not rt.shutdown_event.is_set():
                            rt.sse_bus.publish(
                                "brand_sync_progress",
                                {"event": "stopped", "list_id": clean_list_id},
                            )
                            rt.sse_bus.publish("status", rt.get_status_payload())

            thread = threading.Thread(
                target=_worker,
                name="soclens-brand-watch",
                daemon=True,
            )
            self._brand_watch_thread = thread
            thread.start()

        self.sse_bus.publish(
            "brand_sync_progress",
            {"event": "started", "list_id": clean_list_id, "dry_run": eff_dry},
        )
        self.sse_bus.publish("status", self.get_status_payload())
        return {"ok": True, "started": True, "status": self.get_brand_watch_status()}

    def stop_brand_watch(self, *, timeout: float = 2.0) -> dict[str, Any]:
        """Signal the continuous brand-watch daemon thread to stop."""
        with self._brand_watch_lock:
            self._brand_watch_stop_event.set()
            thread = self._brand_watch_thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        with self._brand_watch_lock:
            still_alive = self._brand_watch_thread is not None and self._brand_watch_thread.is_alive()
            self._brand_watch_status["running"] = still_alive
            if not still_alive:
                self._brand_watch_thread = None
        if not self.shutdown_event.is_set():
            self.sse_bus.publish("status", self.get_status_payload())
        return {"ok": True, "stopped": not still_alive, "status": self.get_brand_watch_status()}

    def set_dry_run(self, enabled: bool) -> bool:
        """Update runtime dry-run state and emit status SSE update."""
        with self._lock:
            self.dry_run = bool(enabled)
        self.sse_bus.publish("status", self.get_status_payload())
        return self.dry_run

    def reload_clients(self, *, reset_ssl_override: bool = False) -> dict[str, Any]:
        """Clear non-injected client references and cached schemas after settings/profile changes."""
        with self._lock:
            for slot in (
                "rf_client",
                "s1_client",
                "splunk_client",
                "splunk_es_client",
                "osint_client",
                "llm_client",
            ):
                if slot in self._injected_clients:
                    continue
                existing = getattr(self, slot, None)
                if existing is not None:
                    close_fn = getattr(existing, "close", None)
                    if callable(close_fn):
                        try:
                            close_fn()
                        except Exception:
                            pass
                setattr(self, slot, None)
            if reset_ssl_override:
                self._verify_ssl_override = None
        with self._es_closing_schema_lock:
            self._es_closing_schema_cache.clear()
        self.clear_ai_models_cache()
        self.s1_site_resolver.invalidate_live_caches()
        if not self.shutdown_event.is_set():
            self.sse_bus.publish("status", self.get_status_payload())
        return {"ok": True, "reloaded": True}

    def run_environment_discovery_scan(
        self,
        *,
        earliest: str = "-7d",
        max_indexes: int = 25,
        sample_fields: bool = True,
        actor: str = "env_auto_discovery",
        include_splunk: bool = True,
        include_s1: bool = True,
        include_tickets: bool = True,
    ) -> dict[str, Any]:
        """Run a full read-only Splunk/ES/S1/ticket scan mapping indexes, apps, tenants & FP baselines."""
        if self.is_ai_killed():
            return {"ok": False, "error": "Blocked: AI Kill Switch is engaged."}
        with self._env_scan_lock:
            if self._env_scan_inflight:
                return {"ok": True, "already_running": True, "report": self.learning_manager.get_environment_scan_report()}
            self._env_scan_inflight = True
        try:
            sp_clients = self.get_splunk_clients(scope="global") if include_splunk else []
            es_clients = self.get_splunk_es_clients(scope="global") if include_splunk else []
            s1_clients = self.get_s1_clients(scope="global") if include_s1 else []
            pol = self.ai_policy_store.load()
            tenant_fields = list(getattr(pol, "env_tenant_fields", ()) or ())

            def _optional_llm_factory() -> LocalLLMClient | None:
                if self.is_ai_killed() or self.shutdown_event.is_set():
                    return None
                try:
                    return self.get_llm_client()
                except Exception:
                    return None

            report = self.learning_manager.run_environment_scan(
                splunk_clients=sp_clients,
                splunk_es_clients=es_clients,
                s1_clients=s1_clients,
                llm_client_factory=_optional_llm_factory,
                earliest=earliest,
                max_indexes=max_indexes,
                sample_fields=sample_fields,
                actor=actor,
                tenant_fields=tenant_fields,
                storage=None if self.storage_error else self.storage,
                include_splunk=include_splunk,
                include_s1=include_s1,
                include_tickets=include_tickets,
                cancel_check=lambda: self.is_ai_killed() or self.shutdown_event.is_set(),
            )
            self._env_scan_last_ts = time.time()
            if not self.shutdown_event.is_set():
                self.sse_bus.publish("env_discovery_updated", redact_web_payload(report))
                self.sse_bus.publish("status", self.get_status_payload())
            if report.get("cancelled"):
                return {
                    "ok": False,
                    "cancelled": True,
                    "error": "Aborted: AI Kill Switch engaged.",
                    "report": report,
                }
            return {"ok": True, "report": report}
        finally:
            with self._env_scan_lock:
                self._env_scan_inflight = False

    def trigger_background_env_discovery(
        self,
        *,
        force: bool = False,
        cooldown_seconds: float = 21600.0,
        actor: str = "auto_triage_env_scan",
        include_splunk: bool | None = None,
        include_s1: bool | None = None,
    ) -> bool:
        """Launch a non-blocking single-flight environment scan when enabled and non-killed."""
        if self.shutdown_event.is_set() or self._cleaned_up or self.is_ai_killed():
            return False
        if not force and (time.time() - self._env_scan_last_ts) < cooldown_seconds:
            return False
        pol = self.ai_policy_store.load()
        auto_env = bool(getattr(pol, "auto_env_discovery_enabled", False))
        eff_splunk = (
            bool(include_splunk)
            if include_splunk is not None
            else (bool(getattr(pol, "auto_splunk_learning_enabled", False)) or auto_env)
        )
        eff_s1 = (
            bool(include_s1)
            if include_s1 is not None
            else (bool(getattr(pol, "auto_s1_learning_enabled", False)) or auto_env)
        )
        if not eff_splunk and not eff_s1:
            return False
        has_splunk = bool(
            eff_splunk
            and (
                self.get_splunk_clients(scope="global")
                or self.get_splunk_es_clients(scope="global")
            )
        )
        has_s1 = bool(eff_s1 and self.get_s1_clients(scope="global"))
        if not has_splunk and not has_s1:
            return False
        with self._env_scan_lock:
            if self._env_scan_inflight:
                return False

        rt_ref = weakref.ref(self)

        def _worker() -> None:
            rt = rt_ref()
            if rt is None or rt.shutdown_event.is_set() or rt._cleaned_up:
                return
            try:
                rt.run_environment_discovery_scan(
                    actor=actor,
                    include_splunk=eff_splunk,
                    include_s1=eff_s1,
                )
            except Exception as exc:
                logger.warning("Background environment discovery scan failed: %s", exc)

        t = threading.Thread(target=_worker, name="soclens-env-discovery", daemon=True)
        t.start()
        return True

    def get_status_payload(
        self,
        *,
        request_analyst_id: str | None = None,
        user_unlocked_override: bool | None = None,
    ) -> dict[str, Any]:
        """Return non-sensitive runtime status metadata."""
        total_logs, warn_logs, err_logs = self.log_store.counts()
        try:
            pol = self.ai_policy_store.load()
            learning_mode = getattr(pol, "learning_mode", "manual")
            auto_env_discovery_enabled = bool(getattr(pol, "auto_env_discovery_enabled", False))
            auto_splunk_learning_enabled = bool(getattr(pol, "auto_splunk_learning_enabled", False))
            auto_s1_learning_enabled = bool(getattr(pol, "auto_s1_learning_enabled", False))
            env_tenant_fields = list(getattr(pol, "env_tenant_fields", ()) or ())
        except Exception:
            learning_mode = "manual"
            auto_env_discovery_enabled = False
            auto_splunk_learning_enabled = False
            auto_s1_learning_enabled = False
            env_tenant_fields = []
        from soclens.identity import normalize_analyst_id
        from soclens.storage import normalize_ui_branding
        from soclens.timezone import describe_timezone_for_web

        tz_info = describe_timezone_for_web()
        id_info = self.get_analyst_identity()
        runtime_uid = self.get_active_user_analyst_id()
        runtime_unlocked = bool(runtime_uid)
        eff_req_uid = str(request_analyst_id or "").strip()
        if eff_req_uid and user_unlocked_override is True:
            eff_analyst_id = eff_req_uid
            eff_canonical_id = normalize_analyst_id(eff_req_uid)
            eff_source = "web_session"
        else:
            eff_analyst_id = str(id_info["analyst_id"])
            eff_canonical_id = str(id_info["canonical_id"])
            eff_source = str(id_info["source"])
        lookup_uid = eff_req_uid or runtime_uid or str(id_info.get("analyst_id") or "").strip()
        prof_name = str(getattr(self.storage.config, "profile_name", "default") or "default").strip() or "default"

        pending_knowledge_count = 0
        knowledge_overview: dict[str, Any] = {
            "total_entries": 0,
            "active_entries": 0,
            "pending_entries": 0,
            "tenant_mapped_entries": 0,
            "global_entries": 0,
            "unmapped_entries": 0,
            "mapped_pct": 100.0,
            "discovered_tenants_count": 0,
        }
        branding: dict[str, Any] = normalize_ui_branding(None)
        any_user_pw = False
        known_profiles: list[dict[str, Any]] = []
        user_cred_db_count = 0

        if self.storage_error is None:
            meta_fn = getattr(self.storage, "get_runtime_status_metadata", None)
            meta_snap: dict[str, Any] | None = None
            if callable(meta_fn):
                with contextlib.suppress(Exception):
                    meta_snap = meta_fn(lookup_uid, profile_name=prof_name)
            try:
                all_k = self.learning_manager.list_entries(limit=1000)
                pending_knowledge_count = sum(1 for e in all_k if e.status == "pending")
                active_k = sum(1 for e in all_k if e.status == "active")
                tm_k = sum(1 for e in all_k if e.tenant_scope == "tenant" and e.tenant_id)
                gl_k = sum(1 for e in all_k if e.tenant_scope == "global")
                un_k = max(0, len(all_k) - tm_k - gl_k)
                tot_k = len(all_k)
                mapped_pct = round(((tm_k + gl_k) / tot_k) * 100.0, 1) if tot_k > 0 else 100.0
                if meta_snap is not None:
                    tenants_cnt = int(meta_snap.get("discovered_tenants_count") or 0)
                elif hasattr(self.storage, "list_discovered_tenants"):
                    tenants_cnt = len(self.storage.list_discovered_tenants(limit=500))
                else:
                    tenants_cnt = 0
                knowledge_overview = {
                    "total_entries": tot_k,
                    "active_entries": active_k,
                    "pending_entries": pending_knowledge_count,
                    "tenant_mapped_entries": tm_k,
                    "global_entries": gl_k,
                    "unmapped_entries": un_k,
                    "mapped_pct": mapped_pct,
                    "discovered_tenants_count": tenants_cnt,
                }
            except Exception:
                pending_knowledge_count = 0

            if meta_snap is not None:
                raw_branding = meta_snap.get("branding")
                if isinstance(raw_branding, dict):
                    branding = raw_branding
                any_user_pw = bool(meta_snap.get("any_user_password_configured"))
                known_profiles = list(meta_snap.get("known_user_profiles") or [])
                user_cred_db_count = int(meta_snap.get("user_cred_db_count") or 0)
            else:
                with contextlib.suppress(Exception):
                    branding = self.storage.get_ui_branding()
                with contextlib.suppress(Exception):
                    any_user_pw = self.storage.has_user_profile()
                    known_profiles = [
                        {
                            "analyst_id": str(p.get("analyst_id") or ""),
                            "display_name": str(p.get("display_name") or ""),
                            "password_configured": bool(p.get("password_configured")),
                        }
                        for p in self.storage.list_user_profiles()
                        if p.get("analyst_id")
                    ]
                    if lookup_uid:
                        user_cred_db_count = sum(
                            1
                            for c in self.storage.get_user_credentials(
                                lookup_uid,
                                profile_name=prof_name,
                                dek=None,
                            )
                            if c.get("cred_configured")
                        )
        personal_active = self.get_personal_credentials_summary()
        return {
            "ok": True,
            "admin_enabled": self.admin_enabled,
            "dry_run": self.dry_run,
            "version": __version__,
            "instance_id": self._instance_id,
            "workstation_id": self.storage.config.workstation_id,
            "profile_name": self.storage.config.profile_name,
            "branding": branding,
            "ui_prefs": self.get_local_ui_prefs(),
            "analyst_id": eff_analyst_id,
            "analyst_canonical_id": eff_canonical_id,
            "analyst_source": eff_source,
            "is_windows_ad": bool(id_info["is_windows_ad"]),
            "analyst_auto_id": id_info["auto_detected_id"],
            "analyst_auto_source": id_info["auto_source"],
            "analyst_needs_setup": bool(id_info["needs_manual_config"]),
            "runtime_user_unlocked": runtime_unlocked,
            "runtime_user_analyst_id": runtime_uid,
            "any_user_password_configured": any_user_pw,
            "known_user_profiles": known_profiles,
            "user_cred_db_count": user_cred_db_count,
            "personal_credentials_active": personal_active,
            "web_layout_profile": self.web_layout_profile,
            "dialect": self.storage.dialect,
            "storage_ok": self.storage_error is None,
            "storage_error": self.storage_error,
            "ai_kill_switch_active": self.is_ai_killed(),
            "learning_mode": learning_mode,
            "auto_env_discovery_enabled": auto_env_discovery_enabled,
            "auto_splunk_learning_enabled": auto_splunk_learning_enabled,
            "auto_s1_learning_enabled": auto_s1_learning_enabled,
            "env_tenant_fields": env_tenant_fields,
            "env_scan_running": bool(self._env_scan_inflight),
            "pending_knowledge_count": pending_knowledge_count,
            "knowledge_overview": knowledge_overview,
            "brand_watch_running": self.is_brand_watch_running(),
            "settings_locked": is_settings_locked(),
            "verify_ssl": self.get_effective_verify_ssl(),
            "headless_backend": self.headless_backend,
            "credential_execution_scope": "global_sync_personal_actions",
            "sync_credential_scope": "global",
            "action_credential_scope": "personal",
            "background_triage_pending": self.background_triage_queue.pending_count(),
            "mock_isolation_active": self.is_mock_isolation_active(),
            "mock_api": {
                "rf_running": self.mock_api_manager.rf_server.is_running,
                "s1_running": self.mock_api_manager.s1_server.is_running,
                "rf_base_url": self.mock_api_manager.rf_server.base_url if self.mock_api_manager.rf_server.is_running else "",
                "s1_console_url": self.mock_api_manager.s1_server.base_url if self.mock_api_manager.s1_server.is_running else "",
                "is_db_isolated": self.is_mock_db_isolated(),
            },
            **tz_info,
            "log_counts": {
                "total": total_logs,
                "warning": warn_logs,
                "error": err_logs,
            },
        }

    _CHAT_VISIBILITY_PREF_KEYS: tuple[str, ...] = (
        "chat_show_thinking",
        "chat_show_tools",
        "chat_show_matched_findings",
    )

    @staticmethod
    def _coerce_ui_pref_bool(raw: Any, *, field_name: str, default: bool) -> bool:
        if raw is None:
            return default
        try:
            return parse_strict_bool(raw, field_name=field_name, default=default)
        except ValueError:
            return default

    def get_local_ui_prefs(self) -> dict[str, Any]:
        """Load per-system local UI preferences (theme, nav layout, chat visibility) from workspace_dir."""
        prefs_file = self.workspace_dir / ".soclens_cache" / "ui_prefs.json"
        out: dict[str, Any] = {
            "analyst_theme": "default",
            "nav_layout": "horizontal",
            "nav_vertical_open": False,
            "chat_show_thinking": True,
            "chat_show_tools": True,
            "chat_show_matched_findings": True,
        }
        if not prefs_file.is_file():
            return out
        try:
            raw = json.loads(prefs_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return out
        if not isinstance(raw, dict):
            return out
        theme = str(raw.get("analyst_theme") or "default").strip().lower()
        if _UI_THEME_ID_RE.fullmatch(theme):
            out["analyst_theme"] = theme
        nav = str(raw.get("nav_layout") or "horizontal").strip().lower()
        out["nav_layout"] = "vertical" if nav == "vertical" else "horizontal"
        out["nav_vertical_open"] = self._coerce_ui_pref_bool(
            raw.get("nav_vertical_open"),
            field_name="nav_vertical_open",
            default=False,
        )
        for pref_key in self._CHAT_VISIBILITY_PREF_KEYS:
            if pref_key in raw:
                out[pref_key] = self._coerce_ui_pref_bool(
                    raw.get(pref_key),
                    field_name=pref_key,
                    default=True,
                )
        return out

    def save_local_ui_prefs(self, updates: Mapping[str, Any]) -> dict[str, Any]:
        """Persist per-system local UI preferences to workspace_dir/.soclens_cache/ui_prefs.json."""
        with self._lock:
            cur = self.get_local_ui_prefs()
            if "analyst_theme" in updates and updates.get("analyst_theme") is not None:
                theme = str(updates.get("analyst_theme") or "default").strip().lower()
                if _UI_THEME_ID_RE.fullmatch(theme):
                    cur["analyst_theme"] = theme
            if "nav_layout" in updates and updates.get("nav_layout") is not None:
                nav = str(updates.get("nav_layout") or "horizontal").strip().lower()
                cur["nav_layout"] = "vertical" if nav == "vertical" else "horizontal"
            if "nav_vertical_open" in updates and updates.get("nav_vertical_open") is not None:
                cur["nav_vertical_open"] = self._coerce_ui_pref_bool(
                    updates.get("nav_vertical_open"),
                    field_name="nav_vertical_open",
                    default=bool(cur.get("nav_vertical_open", False)),
                )
            for pref_key in self._CHAT_VISIBILITY_PREF_KEYS:
                if pref_key in updates and updates.get(pref_key) is not None:
                    cur[pref_key] = self._coerce_ui_pref_bool(
                        updates.get(pref_key),
                        field_name=pref_key,
                        default=bool(cur.get(pref_key, True)),
                    )

            cache_dir = self.workspace_dir / ".soclens_cache"
            prefs_file = cache_dir / "ui_prefs.json"
            try:
                cache_dir.mkdir(parents=True, exist_ok=True)
                prefs_file.write_text(json.dumps(cur, indent=2) + "\n", encoding="utf-8")
                with contextlib.suppress(OSError):
                    os.chmod(prefs_file, 0o600)
            except OSError:
                pass
            return cur

    def get_analyst_identity(self) -> dict[str, Any]:
        """Return resolved analyst identity metadata for this runtime instance."""
        from soclens.identity import normalize_analyst_id, resolve_analyst_identity

        resolved = resolve_analyst_identity()
        source = str(resolved.get("source") or "")
        storage_cfg = getattr(getattr(self, "storage", None), "config", None)
        storage_analyst = str(getattr(storage_cfg, "analyst_id", "") or "").strip()
        auto_id = str(resolved.get("auto_detected_id") or "").strip()

        if source in ("session", "settings") or source.startswith("env:"):
            chosen = str(resolved.get("analyst_id") or "").strip()
        elif storage_analyst and storage_analyst != auto_id:
            chosen = storage_analyst
            source = "storage_config"
        else:
            chosen = str(resolved.get("analyst_id") or "").strip()

        if not chosen:
            chosen = str(getattr(storage_cfg, "workstation_id", "") or "analyst").strip()

        out = dict(resolved)
        out["analyst_id"] = chosen
        out["canonical_id"] = normalize_analyst_id(chosen)
        out["source"] = source or "os_user"
        out["needs_manual_config"] = bool(
            not out.get("is_windows_ad")
            and source not in ("session", "settings", "storage_config")
            and not source.startswith("env:")
        )
        return out

    def set_analyst_identity(
        self,
        analyst_id: str | None,
        *,
        persist: bool = True,
        broadcast_status: bool = True,
    ) -> dict[str, Any]:
        """Apply, optionally persist, and broadcast the instance analyst identity."""
        from soclens.settings import save_profile_settings, set_session_overrides

        cleaned = "" if analyst_id is None else str(analyst_id).strip()[:128]
        persisted = False
        if persist and not is_settings_locked():
            try:
                save_profile_settings({"analyst_id": cleaned or None}, replace=False)
                # Clear stale session override so profile change takes effect cleanly
                set_session_overrides({"analyst_id": None}, vault_hydrated=False)
                persisted = True
            except Exception as exc:
                logger.warning("Could not persist analyst identity to settings store: %s", exc)
        if not persisted:
            set_session_overrides({"analyst_id": cleaned or None}, vault_hydrated=False)

        with self._lock:
            storage_cfg = getattr(getattr(self, "storage", None), "config", None)
            if storage_cfg is not None:
                if cleaned:
                    storage_cfg.analyst_id = cleaned
                else:
                    from soclens.identity import detect_system_analyst_identity

                    auto_id, _is_ad, _auto_src = detect_system_analyst_identity()
                    storage_cfg.analyst_id = auto_id

        info = self.get_analyst_identity()
        if not self.shutdown_event.is_set():
            if broadcast_status:
                self.sse_bus.publish("status", self.get_status_payload())
            self.sse_bus.publish("broadcast", {"kind": "identity_updated", **info})
        return {**info, "persisted": persisted}

    def set_display_timezone(self, tz_name: str, *, persist: bool = True) -> dict[str, Any]:
        """Validate, apply, optionally persist, and broadcast the active display timezone."""
        from soclens.settings import save_profile_settings, set_session_overrides
        from soclens.timezone import (
            describe_timezone_for_web,
            resolve_timezone,
            set_active_timezone,
        )

        canonical, _tz = resolve_timezone(tz_name)
        set_active_timezone(canonical)
        persisted = False
        if persist and not is_settings_locked():
            try:
                save_profile_settings({"soclens_timezone": canonical}, replace=False)
                persisted = True
            except Exception as exc:
                logger.warning("Could not persist display timezone to settings store: %s", exc)
        if not persisted:
            set_session_overrides({"soclens_timezone": canonical}, vault_hydrated=False)
        info = describe_timezone_for_web(canonical)
        if not self.shutdown_event.is_set():
            self.sse_bus.publish("status", self.get_status_payload())
        return {**info, "persisted": persisted}

    def stop_live_sync_if_idle(self, *, join_timeout: float = 0.0) -> None:
        """Stop the DB sync watcher when no SSE subscribers remain outside headless mode."""
        if self.headless_backend and not self.shutdown_event.is_set():
            return
        with self._live_sync_lock:
            self._live_sync_stop_event.set()
            th = self._live_sync_thread
        if (
            join_timeout > 0.0
            and th is not None
            and th.is_alive()
            and th is not threading.current_thread()
        ):
            th.join(timeout=join_timeout)

    def ensure_live_sync_started(self) -> None:
        """Start the lightweight DB change watcher while SSE subscribers or headless mode are active."""
        with self._live_sync_lock:
            if self.shutdown_event.is_set() or (
                self.sse_bus.subscriber_count() <= 0 and not self.headless_backend
            ):
                return
            if self._live_sync_thread is not None and self._live_sync_thread.is_alive():
                return
            self._live_sync_stop_event.clear()
            rt_ref = weakref.ref(self)
            stop_evt = self._live_sync_stop_event

            def _worker() -> None:
                watch_state: dict[str, Any] = {"prev_snap": None, "prev_viewer": ""}
                # Brief grace delay avoids unnecessary DB polling on transient SSE health checks
                if _sync_watch_iteration_sleep(stop_evt, 0.05):
                    return
                while not stop_evt.is_set():
                    should_exit, wait_s = _poll_live_sync_step(rt_ref, watch_state)
                    if should_exit:
                        break
                    rt_cur = rt_ref()
                    sync_listener = (
                        rt_cur.storage.get_sync_listener()
                        if (rt_cur is not None and rt_cur.storage_error is None)
                        else None
                    )
                    if sync_listener is not None:
                        if sync_listener.wait_for_change(stop_evt, wait_s):
                            break
                    elif _sync_watch_iteration_sleep(stop_evt, wait_s):
                        break
                rt_done = rt_ref()
                if rt_done is not None:
                    with rt_done._live_sync_lock:
                        if rt_done._live_sync_thread is threading.current_thread():
                            rt_done._live_sync_thread = None

            t = threading.Thread(target=_worker, name="soclens-live-sync", daemon=True)
            self._live_sync_thread = t
            t.start()

    def get_async_http_pool(self) -> Any:
        """Return or lazily initialize the shared ``AsyncHTTPPool`` instance."""
        with self._lock:
            if self._async_http_pool is None:
                from soclens.http_async import AsyncHTTPPool

                self._async_http_pool = AsyncHTTPPool(
                    shutdown_event=self.shutdown_event,
                    wire_logger=lambda item: self._record_http_wire(item) if hasattr(self, "_record_http_wire") else None,
                )
            return self._async_http_pool

    def register_active_ai_run(
        self,
        run_id: str,
        *,
        stop_event: threading.Event,
        done_event: threading.Event,
        scope_type: str,
        scope_id: str,
        sub_id: str = "default",
        actor_id: str = "",
    ) -> dict[str, Any]:
        entry = {
            "run_id": str(run_id),
            "stop_event": stop_event,
            "done_event": done_event,
            "scope_type": str(scope_type or "freeform"),
            "scope_id": str(scope_id or ""),
            "sub_id": str(sub_id or "default") or "default",
            "actor_id": str(actor_id or ""),
        }
        with self._active_ai_runs_lock:
            self._active_ai_runs[str(run_id)] = entry
        return entry

    def unregister_active_ai_run(self, run_id: str) -> None:
        with self._active_ai_runs_lock:
            self._active_ai_runs.pop(str(run_id or ""), None)

    def is_local_active_run_id(self, run_id: str) -> bool:
        """Return True if ``run_id`` is actively tracked in this runtime instance."""
        clean_run = str(run_id or "").strip()
        if not clean_run:
            return False
        with self._active_ai_runs_lock:
            return clean_run in self._active_ai_runs

    def stop_active_ai_run(self, run_id: str) -> bool:
        clean_run = str(run_id or "").strip()
        if not clean_run:
            return False
        stopped = False
        with self._active_ai_runs_lock:
            entry = self._active_ai_runs.get(clean_run)
        if entry is not None:
            ev = entry.get("stop_event")
            if isinstance(ev, threading.Event):
                ev.set()
                stopped = True
        try:
            stop_fn = getattr(self.ai_orchestrator, "stop_run", None)
            if callable(stop_fn) and stop_fn(clean_run):
                stopped = True
        except Exception:
            pass
        return stopped

    def request_shutdown(self) -> None:
        """Signal server shutdown, stop workers, and emit SSE shutdown."""
        if self.shutdown_event.is_set():
            return
        self.shutdown_event.set()
        self._brand_watch_stop_event.set()
        self._live_sync_stop_event.set()
        with self._live_refresh_lock:
            self._live_refresh_gen += 1
            self._live_refresh_state["active"] = False
        with self._active_ai_runs_lock:
            active_run_entries = list(self._active_ai_runs.values())
        for r_entry in active_run_entries:
            ev = r_entry.get("stop_event")
            if isinstance(ev, threading.Event):
                ev.set()
        if self.storage_error is None:
            try:
                self.storage.remove_sync_peer_heartbeat(self._instance_id)
            except Exception:
                pass
        try:
            self.ai_orchestrator.halt_all_active_runs()
        except Exception:
            pass
        try:
            self.background_triage_queue.stop(timeout=2.0)
        except Exception:
            pass
        self.sse_bus.close_all()
        if self.server_ref is not None:
            try:
                self.server_ref.should_exit = True
            except Exception:
                pass
        self.cleanup()

    def cleanup(self) -> None:
        """Release resources, detach handlers, and purge process-memory secrets."""
        with self._lock:
            if self._cleaned_up:
                return
            self._cleaned_up = True
            self.server_ref = None
            self._brand_watch_stop_event.set()
            self._live_sync_stop_event.set()
            with self._active_ai_runs_lock:
                run_entries = list(self._active_ai_runs.values())
                self._active_ai_runs.clear()
            for r_entry in run_entries:
                ev = r_entry.get("stop_event")
                if isinstance(ev, threading.Event):
                    ev.set()
            if self._async_http_pool is not None:
                try:
                    self._async_http_pool.close_sync()
                except Exception:
                    pass
                self._async_http_pool = None
            try:
                self.mock_api_manager.cleanup()
            except Exception:
                pass
            finalizer = getattr(self, "_finalizer", None)
            if finalizer is not None:
                finalizer()
            else:
                _release_runtime_resources(
                    self.shutdown_event,
                    self._brand_watch_stop_event,
                    self.sse_bus,
                    self.log_store,
                    self._attached_logger,
                    self._log_handler,
                    self.background_triage_queue,
                    self.auth_manager,
                    self.storage,
                    saved_logger_level=self._saved_logger_level,
                    clear_file_sink=self._clear_file_sink_on_cleanup,
                    preload_lock=self._preload_lock,
                    preload_threads=self._preload_threads,
                )
            try:
                clear_session_overrides()
                clear_unlocked_keys()
            except Exception:
                pass
