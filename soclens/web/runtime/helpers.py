"""Module-level timeframe, wire-log, live-sync helpers, and typed runtime attributes."""

from __future__ import annotations

import contextlib
import inspect
import json
import logging
import os
import re
import socket
import threading
import time
import uuid
import weakref
from collections import deque
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from soclens.agent.tools import ReadOnlyToolRegistry
from soclens.connectors.osint import OSINTClient
from soclens.connectors.recorded_future import RecordedFutureClient
from soclens.connectors.sentinelone import SentinelOneClient
from soclens.connectors.splunk import SplunkClient
from soclens.connectors.splunk_es import (
    SplunkESClient,
)
from soclens.events import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
    BackgroundTriageQueue,
)
from soclens.events.filters import (
    compute_timeframe_bounds,
)
from soclens.llm_runtime import LocalLLMClient
from soclens.mock_lab import MockAPIManager
from soclens.platform.logging_bridge import AppLogHandler, AppLogStore
from soclens.storage_repos import DatabaseConfig, StorageManager
from soclens.web.security import (
    WebAuthManager,
    redact_web_payload,
)
from soclens.web.sse import SSEEventBus

if TYPE_CHECKING:
    pass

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
    live_sync_lock: threading.Lock | None = None,
    live_sync_threads: list[threading.Thread] | None = None,
    live_sync_stop_event: threading.Event | None = None,
    mock_api_manager: MockAPIManager | None = None,
    audit_store: Any = None,
    resources_released_event: threading.Event | None = None,
) -> None:
    """Idempotently detach logger handlers and dispose runtime resources."""
    try:
        shutdown_event.set()
        brand_watch_stop_event.set()
        if live_sync_stop_event is not None:
            live_sync_stop_event.set()
        if live_sync_lock is not None and live_sync_threads is not None:
            try:
                with live_sync_lock:
                    ls_threads = list(live_sync_threads)
                    live_sync_threads.clear()
                cur_th = threading.current_thread()
                for th in ls_threads:
                    if th.is_alive() and th is not cur_th:
                        th.join(timeout=2.0)
            except Exception:
                pass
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
        if audit_store is not None and callable(getattr(audit_store, "close", None)):
            try:
                audit_store.close()
            except Exception:
                pass
        if callable(getattr(log_store, "close", None)):
            try:
                log_store.close()
            except Exception:
                pass
        try:
            storage.dispose()
        except Exception:
            pass
    finally:
        if resources_released_event is not None:
            resources_released_event.set()


def _sync_watch_iteration_sleep(stop_evt: threading.Event, seconds: float) -> bool:
    return stop_evt.wait(timeout=max(0.1, seconds))


def _poll_live_sync_step(
    rt_ref: weakref.ref[Any],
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

    def _is_local_run_state(st: Mapping[str, Any]) -> bool:
        if str(st.get("kind") or "") != "stream":
            return False
        pl = st.get("payload")
        if not isinstance(pl, Mapping):
            return False
        rid = str(pl.get("run_id") or "").strip()
        return bool(rid and rt.is_local_active_run_id(rid))

    prev_snap = watch_state.get("prev_snap")
    if prev_snap is None:
        watch_state["prev_snap"] = snap
        cur_snaps = snap.get("alert_snapshots", {})
        stale_sources: list[str] = []
        for src, sig in cur_snaps.items():
            sig_tf = str(sig[0] or "last_24h") if isinstance(sig, (list, tuple)) and len(sig) >= 2 else "last_24h"
            sig_fetched = float(sig[1] or 0.0) if isinstance(sig, (list, tuple)) and len(sig) >= 2 else 0.0
            local_entry = rt.alert_cache.peek(src)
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
            if _is_local_run_state(st):
                continue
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
    if rt.shutdown_event.is_set() or rt._live_sync_stop_event.is_set():
        return True, 0.0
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
    from soclens.core_config import settings as settings_mod
    from soclens.core_config.config import hydrate_secrets_from_store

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



class WebRuntimeAttrs:
    """Typed attribute declarations initialized by WebRuntimeState.__init__."""

    _active_ai_runs: dict[str, dict[str, Any]]
    _active_ai_runs_lock: Any
    _active_user_analyst_id: str
    _active_user_creds: dict[tuple[str, str], dict[str, Any]]
    _ai_kill_event: Any
    _ai_models_cache: dict[str, dict[str, Any]]
    _ai_models_cache_lock: Any
    _async_http_pool: Any
    _attached_logger: Any
    _brand_watch_lock: Any
    _brand_watch_status: dict[str, Any]
    _brand_watch_stop_event: Any
    _brand_watch_thread: threading.Thread | None
    _cleaned_up: Any
    _clear_file_sink_on_cleanup: Any
    _copilot_conv_lock: Any
    _copilot_conversations: dict[str, dict[str, str | None]]
    _db_controlled_override_keys: set[str]
    _env_scan_inflight: Any
    _env_scan_last_ts: Any
    _env_scan_lock: Any
    _es_closing_schema_cache: dict[str, tuple[float, dict[str, Any]]]
    _es_closing_schema_lock: Any
    _fast_poll_backoff: dict[str, tuple[int, float]]
    _fast_poll_inflight: set[str]
    _fast_poll_threads: dict[str, threading.Thread]
    _finalizer: Any
    _injected_clients: set[str]
    _instance_id: Any
    _learned_platform_aliases: dict[str, str]
    _live_refresh_gen: int
    _live_refresh_lock: Any
    _live_refresh_state: dict[str, Any]
    _live_sync_lock: Any
    _live_sync_stop_event: Any
    _live_sync_thread: threading.Thread | None
    _live_sync_threads: list[threading.Thread]
    _lock: Any
    _log_handler: Any
    _notes_hydrate_inflight: dict[str, threading.Event]
    _notes_hydrate_last_at: dict[str, float]
    _notes_hydrate_lock: Any
    _notes_sync_backoff_until: dict[str, float]
    _pb_updated_range_unsupported: set[str]
    _platform_alias_lock: Any
    _preload_done_events: dict[str, threading.Event]
    _preload_errors: dict[str, dict[str, Any]]
    _preload_inflight: set[str]
    _preload_lock: Any
    _preload_status: dict[str, str]
    _preload_threads: dict[str, threading.Thread]
    _resources_released: threading.Event
    _recent_note_claims: dict[str, float]
    _recent_note_claims_lock: Any
    _refresh_backoff: dict[str, tuple[int, float]]
    _saved_logger_level: int | None
    _uncached_live_lock: Any
    _uncached_live_results: dict[tuple[str, str], tuple[float, list[dict[str, Any]], dict[str, Any]]]
    _user_cred_lock: Any
    _user_creds_by_analyst: dict[str, dict[tuple[str, str], dict[str, Any]]]
    _user_pam_creds: dict[tuple[str, str], dict[str, Any]]
    _user_pam_creds_by_analyst: dict[str, dict[tuple[str, str], dict[str, Any]]]
    _user_pam_last_error: str
    _verify_ssl_override: bool | str | None
    _wire_lock: Any
    admin_enabled: Any
    ai_audit_store: Any
    ai_orchestrator: Any
    ai_policy_store: Any
    ai_tool_registry: ReadOnlyToolRegistry
    alert_cache: Any
    api_access: Any
    auth_manager: Any
    background_triage_queue: Any
    dry_run: Any
    event_ai_store: Any
    headless_backend: Any
    http_wire_buffer: deque[dict[str, Any]]
    learning_manager: Any
    llm_client: LocalLLMClient | None
    log_store: Any
    mock_api_manager: MockAPIManager
    onboarding_completed: Any
    osint_client: OSINTClient | None
    rf_client: RecordedFutureClient | None
    s1_client: SentinelOneClient | None
    s1_site_resolver: Any
    server_ref: Any
    session_state: Any
    shutdown_event: Any
    splunk_client: SplunkClient | None
    splunk_es_client: SplunkESClient | None
    sse_bus: Any
    storage: Any
    storage_error: str | None
    workspace_dir: Any

    if TYPE_CHECKING:

        def reload_clients(self, *, reset_ssl_override: bool = False) -> dict[str, Any]: ...

        def trigger_background_env_discovery(
            self,
            *,
            force: bool = False,
            cooldown_seconds: float = 21600.0,
            actor: str = "auto_triage_env_scan",
            include_splunk: bool | None = None,
            include_s1: bool | None = None,
        ) -> bool: ...

        def get_status_payload(
            self,
            *,
            request_analyst_id: str | None = None,
            user_unlocked_override: bool | None = None,
        ) -> dict[str, Any]: ...

        def get_analyst_identity(self) -> dict[str, Any]: ...

        def ensure_live_sync_started(self) -> None: ...

        @staticmethod
        def _classify_source_exception(exc: Exception) -> tuple[int | None, str]: ...

        def _sync_existing_unique_events_from_items(
            self,
            source: str,
            items: Sequence[Mapping[str, Any]],
            *,
            prev_items: Sequence[Mapping[str, Any]] | None = None,
        ) -> int: ...

        def _sync_hydrate_from_storage(
            self,
            sources: Sequence[str] | None = None,
            *,
            emit_sse: bool = True,
        ) -> list[str]: ...
