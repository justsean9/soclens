"""AI chat SSE streaming, investigations, policy/kill-switch, audit, and learning routes."""

from __future__ import annotations

import asyncio
import contextvars
import dataclasses
import inspect
import json
import logging
import os
import shutil
import sqlite3
import threading
import time
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from typing import Any
from urllib.parse import parse_qs, urlsplit

import anyio
from sqlalchemy.exc import IntegrityError
from starlette.requests import Request
from starlette.responses import JSONResponse, StreamingResponse
from starlette.routing import Route

from soclens.agent_policy import InvestigationMode
from soclens.agent_tools import READONLY_TOOL_NAMES
from soclens.config import (
    COPILOT_LLM_PROVIDERS,
    DEFAULT_GEMINI_MODEL,
    ConfigurationError,
    _normalize_llm_provider,
    get_local_llm_config,
    normalize_llm_model_name,
)
from soclens.copilot import (
    MICROSOFT_REQUIRED_SCOPES_BY_PROVIDER,
    CopilotTokenResolver,
    clear_microsoft_auth_cache,
    default_oauth_scope_for_resource,
    default_resource_for_provider,
    get_microsoft_auth_manager,
    needs_thinking_step_separator,
)
from soclens.event_tracker import UniqueEvent
from soclens.llm import (
    SOC_PROMPT_TEMPLATES,
    discover_available_ai_models,
    infer_ai_verdict,
    normalize_concise_ticket_note,
)
from soclens.settings import LLM_PROVIDER_CHOICES, MS_COPILOT_AUTH_MODES
from soclens.web.security import (
    StreamingSecretRedactor,
    get_request_user_context,
    is_request_admin,
    is_request_tier2,
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.sse import format_sse
from soclens.web.state import WebRuntimeState

logger = logging.getLogger("soclens.web")


def _parse_learn_tags(raw_tags: Any) -> tuple[str, ...]:
    if raw_tags is None:
        return ()
    if isinstance(raw_tags, str):
        return tuple(t.strip() for t in raw_tags.split(",") if t.strip())
    if isinstance(raw_tags, (list, tuple)):
        cleaned: list[str] = []
        for item in raw_tags:
            if not isinstance(item, str):
                raise ValueError("tags items must be strings.")
            s = item.strip()
            if s:
                cleaned.append(s)
        return tuple(cleaned)
    raise ValueError("tags must be a list of strings or a comma-separated string.")


def _normalize_optional_provider(raw: Any) -> str | None:
    cleaned = normalize_llm_model_name(raw)
    if cleaned is None:
        return None
    try:
        return _normalize_llm_provider(cleaned)
    except ConfigurationError:
        return cleaned


def _normalize_request_model(raw: Any, *, endpoint: str, provider: str | None) -> str | None:
    norm = normalize_llm_model_name(raw)
    if raw is not None and str(raw).strip() and norm is None:
        logger.warning(
            "Normalized sentinel AI model %r to unset on %s (provider=%s).",
            str(raw).strip(),
            endpoint,
            provider or "<default>",
        )
    return norm


def _sentinel_model_fallback_reason(raw: Any, normalized_model: str | None) -> str | None:
    if normalized_model is not None or raw is None:
        return None
    raw_clean = str(raw).strip()
    if not raw_clean:
        return None
    return f"sentinel_model:{raw_clean}"


def _sanitize_thread_dict(thread: Any) -> Any:
    if isinstance(thread, list):
        return [_sanitize_thread_dict(item) for item in thread]
    if not isinstance(thread, dict):
        return thread
    cleaned = dict(thread)
    if normalize_llm_model_name(cleaned.get("model")) is None:
        cleaned["model"] = ""
    if normalize_llm_model_name(cleaned.get("provider")) is None:
        cleaned["provider"] = ""
    return cleaned


def _build_provider_defaults(cfg: Any) -> dict[str, str]:
    defaults: dict[str, str] = {}
    cfg_provider = str(getattr(cfg, "provider", "") or "").strip().lower()
    cfg_model = normalize_llm_model_name(getattr(cfg, "model", None)) or ""
    env_gemini = normalize_llm_model_name(os.environ.get("GEMINI_MODEL")) or DEFAULT_GEMINI_MODEL
    for prov in LLM_PROVIDER_CHOICES:
        if prov == "gemini":
            defaults[prov] = cfg_model if (cfg_provider == "gemini" and cfg_model) else env_gemini
        elif cfg_provider == prov:
            defaults[prov] = cfg_model
        else:
            defaults[prov] = ""
    return defaults


def _accepts_kwarg(fn: Any, kwarg_name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD or param.name == kwarg_name:
            return True
    return False


def _filter_supported_kwargs(fn: Any, **kwargs: Any) -> dict[str, Any]:
    return {k: v for k, v in kwargs.items() if _accepts_kwarg(fn, k)}


def _optional_runtime_llm_factory(runtime: WebRuntimeState) -> Any:
    """Return a best-effort zero-arg LLM client factory from runtime/orchestrator."""
    orch_factory = getattr(getattr(runtime, "ai_orchestrator", None), "_llm_client_factory", None)
    if callable(orch_factory):
        return orch_factory
    getter = getattr(runtime, "get_llm_client", None)
    if callable(getter):
        def _safe_client() -> Any:
            try:
                return getter()
            except Exception:
                return None

        return _safe_client
    return None


def _publish_live_states(
    runtime: Any,
    *,
    scope_type: str,
    scope_id: str,
    sub_id: str = "",
    profile_name: str | None = None,
) -> list[dict[str, Any]]:
    states: list[dict[str, Any]] = []
    eff_prof = (
        str(profile_name or "").strip()
        or str(
            getattr(
                getattr(getattr(runtime, "storage", None), "config", None),
                "profile_name",
                "default",
            )
            or "default"
        ).strip()
        or "default"
    )
    try:
        list_fn = getattr(getattr(runtime, "storage", None), "list_live_chat_states", None)
        if callable(list_fn) and getattr(runtime, "storage_error", None) is None:
            list_kw = _filter_supported_kwargs(list_fn, profile_name=eff_prof)
            states = list(
                list_fn(scope_type=scope_type, scope_id=scope_id, sub_id=sub_id, **list_kw)
            )
    except Exception:
        states = []
    safe_states = list(redact_web_payload(states)) if isinstance(states, list) else []
    safe_event = redact_web_payload(
        {
            "profile_name": eff_prof,
            "scope_type": scope_type,
            "scope_id": scope_id,
            "sub_id": sub_id,
            "states": safe_states,
        }
    )
    runtime.sse_bus.publish(
        "chat_live_state",
        dict(safe_event)
        if isinstance(safe_event, dict)
        else {"profile_name": eff_prof, "scope_type": scope_type, "states": safe_states},
    )
    return safe_states


def _active_analyst(runtime: Any, request: Request | None = None) -> tuple[str, str]:
    sess_uid = ""
    if request is not None:
        try:
            uid_val, _u_ok, _u_dek = get_request_user_context(request)
            sess_uid = str(uid_val or "").strip()
        except Exception:
            sess_uid = ""
    storage_cfg = getattr(getattr(runtime, "storage", None), "config", None)
    ws_id = str(getattr(storage_cfg, "workstation_id", "") or "").strip()
    getter = getattr(runtime, "get_analyst_identity", None)
    if callable(getter):
        try:
            info = getter()
            if isinstance(info, dict):
                return (
                    sess_uid or str(info.get("analyst_id") or "").strip(),
                    str(info.get("workstation_id") or ws_id).strip(),
                )
        except Exception:
            pass
    return (
        sess_uid or str(getattr(storage_cfg, "analyst_id", "") or "").strip(),
        ws_id,
    )


def _extract_chat_tabs_fallback(event_key: str, panels: Sequence[Any]) -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    last_ts: dict[str, str] = {}
    authors: dict[str, str] = {}
    titles: dict[str, str] = {}
    order: list[str] = []
    for p in panels:
        if isinstance(p, dict):
            raw_cid = str(p.get("chat_id") or "").strip()
            ts_str = str(p.get("timestamp") or "")
            author = str(p.get("analyst_id") or "")
            ctitle = str(p.get("chat_title") or "")
        else:
            raw_cid = str(getattr(p, "chat_id", "") or "").strip()
            ts_str = str(getattr(p, "timestamp", "") or "")
            author = str(getattr(p, "analyst_id", "") or "")
            ctitle = str(getattr(p, "chat_title", "") or "")
        cid = raw_cid or "default"
        if cid not in counts:
            order.append(cid)
            counts[cid] = 0
        counts[cid] += 1
        if ts_str > last_ts.get(cid, ""):
            last_ts[cid] = ts_str
        if cid not in authors and author:
            authors[cid] = author
        if cid not in titles and ctitle:
            titles[cid] = ctitle
    out: list[dict[str, Any]] = []
    for cid in order:
        out.append(
            {
                "chat_id": cid,
                "event_key": event_key,
                "title": "Main Triage Chat" if cid == "default" else (titles.get(cid) or f"Chat {cid[:8]}"),
                "created_by": authors.get(cid, ""),
                "created_at": "",
                "updated_at": last_ts.get(cid, ""),
                "panel_count": counts.get(cid, 0),
            }
        )
    if "default" in counts:
        out.sort(key=lambda item: (0 if item["chat_id"] == "default" else 1))
    return out


async def _parse_json_body(request: Request) -> dict[str, Any]:
    raw = await request.body()
    if not raw or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid JSON payload: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("JSON request body must be an object.")
    return parsed


def _entry_to_dict(entry: Any) -> dict[str, Any]:
    if dataclasses.is_dataclass(entry) and not isinstance(entry, type):
        data = dataclasses.asdict(entry)
    elif isinstance(entry, dict):
        data = dict(entry)
    else:
        data = {"value": str(entry)}
    return dict(redact_web_payload(data))


class _LiveAIRunTracker:
    """Shared detached execution tracker for Free-Form Chat and Queue Triage AI runs.

    Keeps AI runs decoupled from browser SSE/HTTP disconnects, maintains persisted
    ``ai_runs`` + ``chat_live_states`` records, emits periodic phase/TTL heartbeats,
    and supports cross-tab / cross-worker cancellation via ``POST /api/ai/runs/{id}/stop``.
    """

    def __init__(
        self,
        runtime: WebRuntimeState,
        *,
        run_id: str,
        scope_type: str,
        scope_id: str,
        live_scope_id: str,
        sub_id: str = "default",
        actor_id: str = "",
        client_id: str = "",
        provider: str = "",
        model: str = "",
        mode: str = "ask_only",
        question: str = "",
        initial_phase: str = "Starting AI run…",
        safe_session_id: str = "chat-1",
    ) -> None:
        self.runtime = runtime
        self.run_id = run_id
        self.scope_type = scope_type
        self.scope_id = scope_id
        self.live_scope_id = live_scope_id
        self.sub_id = sub_id or "default"
        self.actor_id = actor_id
        self.client_id = client_id
        self.provider = provider
        self.model = model
        self.mode = mode
        self.question = question
        self.safe_session_id = safe_session_id
        self.profile_name = (
            str(
                getattr(
                    getattr(getattr(runtime, "storage", None), "config", None),
                    "profile_name",
                    "default",
                )
                or "default"
            ).strip()
            or "default"
        )
        self.stop_event = threading.Event()
        self.done_event = threading.Event()
        self.hb_stop = threading.Event()
        self.lock = threading.Lock()
        self.started_at = time.time()
        self.last_activity_mono = time.monotonic()
        self.last_live_flush_mono = 0.0
        self.last_run_flush_mono = 0.0
        self.base_phase = initial_phase
        self.phase = initial_phase
        self.active_tool = ""
        self.content_parts: list[str] = []
        self.thinking_parts: list[str] = []
        self.tools: list[dict[str, Any]] = []
        self.stream_redactor = StreamingSecretRedactor()
        self.thinking_redactor = StreamingSecretRedactor()
        self._last_raw_thinking = ""
        self._subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[tuple[str, Any] | None]]] = []
        self._hb_thread: threading.Thread | None = None
        self._latest_snapshot: dict[str, Any] | None = None
        self._payload_result: dict[str, Any] | None = None

    def add_subscriber(
        self, loop: asyncio.AbstractEventLoop, queue: asyncio.Queue[tuple[str, Any] | None]
    ) -> None:
        with self.lock:
            self._subscribers.append((loop, queue))

    def remove_subscriber(
        self, loop: asyncio.AbstractEventLoop, queue: asyncio.Queue[tuple[str, Any] | None]
    ) -> None:
        with self.lock:
            self._subscribers = [
                (lp, q) for lp, q in self._subscribers if not (lp is loop and q is queue)
            ]

    def push_sse(self, ev_type: str, data: Any) -> None:
        with self.lock:
            subs = list(self._subscribers)
        for lp, q in subs:
            try:
                if not lp.is_closed():
                    lp.call_soon_threadsafe(q.put_nowait, (ev_type, data))
            except Exception:
                pass

    def close_subscribers(self) -> None:
        with self.lock:
            subs = list(self._subscribers)
        for lp, q in subs:
            try:
                if not lp.is_closed():
                    lp.call_soon_threadsafe(q.put_nowait, None)
            except Exception:
                pass

    def _publish_run_event(self, status: str) -> None:
        try:
            with self.lock:
                snap_phase = self.phase
                snap_tool = self.active_tool
                snap_steps = (1 if self.thinking_parts else 0) + len(self.tools)
            self.runtime.sse_bus.publish(
                "ai_run_updated",
                redact_web_payload(
                    {
                        "run_id": self.run_id,
                        "profile_name": self.profile_name,
                        "scope_type": self.scope_type,
                        "scope_id": self.scope_id,
                        "sub_id": self.sub_id,
                        "actor_id": self.actor_id,
                        "provider": self.provider,
                        "model": self.model,
                        "status": status,
                        "is_active": status in ("queued", "running", "cancelling"),
                        "phase": snap_phase,
                        "active_tool": snap_tool,
                        "step_count": snap_steps,
                        "started_at": self.started_at,
                    }
                ),
            )
        except Exception:
            pass

    def flush_state(
        self,
        *,
        force_live: bool = False,
        force_run: bool = False,
        publish_run_event: bool = False,
        status: str = "running",
    ) -> None:
        now_mono = time.monotonic()
        with self.lock:
            do_live = bool(self.live_scope_id) and (
                force_live or (now_mono - self.last_live_flush_mono) >= 0.25
            )
            do_run = force_run or (now_mono - self.last_run_flush_mono) >= 2.0
            if not do_live and not do_run:
                return
            if do_live:
                self.last_live_flush_mono = now_mono
            if do_run:
                self.last_run_flush_mono = now_mono
            snap_content = "".join(self.content_parts)
            snap_thinking_raw = "".join(self.thinking_parts).strip()
            snap_thinking = [snap_thinking_raw] if snap_thinking_raw else []
            snap_tools = list(self.tools)
            snap_phase = self.phase
            snap_tool = self.active_tool
            snap_prov = self.provider
            snap_mod = self.model

        storage_ok = getattr(self.runtime, "storage_error", None) is None and hasattr(
            self.runtime, "storage"
        )
        if do_run and storage_ok:
            try:
                upsert_run = getattr(self.runtime.storage, "upsert_ai_run", None)
                if callable(upsert_run):
                    prof_kw = _filter_supported_kwargs(upsert_run, profile_name=self.profile_name)
                    row = upsert_run(
                        run_id=self.run_id,
                        scope_type=self.scope_type,
                        scope_id=self.scope_id,
                        sub_id=self.sub_id,
                        actor_id=self.actor_id,
                        client_id=self.client_id,
                        provider=snap_prov,
                        model=snap_mod,
                        mode=self.mode,
                        question=self.question,
                        status=status,
                        phase=snap_phase,
                        active_tool=snap_tool,
                        thinking_steps=snap_thinking,
                        tool_calls=snap_tools,
                        partial_content=snap_content,
                        started_at=self.started_at,
                        **prof_kw,
                    )
                    with self.lock:
                        self._latest_snapshot = row
            except Exception:
                pass
        if do_live and storage_ok:
            try:
                upsert_live = getattr(self.runtime.storage, "upsert_live_chat_state", None)
                if callable(upsert_live):
                    sub_arg = self.sub_id if self.scope_type == "queue" else ""
                    live_kw = _filter_supported_kwargs(upsert_live, profile_name=self.profile_name)
                    upsert_live(
                        scope_type=self.scope_type,
                        scope_id=self.live_scope_id,
                        sub_id=sub_arg,
                        actor_id=self.actor_id,
                        client_id=self.client_id,
                        kind="stream",
                        payload={
                            "run_id": self.run_id,
                            "profile_name": self.profile_name,
                            "question": self.question,
                            "mode": self.mode,
                            "phase": snap_phase,
                            "active_tool": snap_tool,
                            "step_count": len(snap_thinking) + len(snap_tools),
                            "started_at": self.started_at,
                            "content": snap_content,
                            "thinking": snap_thinking,
                            "tools": snap_tools,
                            "tool_calls": snap_tools,
                            "provider": snap_prov,
                            "model": snap_mod,
                            "status": status,
                        },
                        ttl_seconds=180.0,
                        **live_kw,
                    )
                    _publish_live_states(
                        self.runtime,
                        scope_type=self.scope_type,
                        scope_id=self.live_scope_id,
                        sub_id=sub_arg,
                        profile_name=self.profile_name,
                    )
            except Exception:
                pass
        if publish_run_event:
            self._publish_run_event(status)

    def start(self) -> None:
        reg_fn = getattr(self.runtime, "register_active_ai_run", None)
        if callable(reg_fn):
            reg_fn(
                self.run_id,
                stop_event=self.stop_event,
                done_event=self.done_event,
                scope_type=self.scope_type,
                scope_id=self.scope_id,
                sub_id=self.sub_id,
                actor_id=self.actor_id,
            )
        self.flush_state(force_live=True, force_run=True, publish_run_event=True, status="running")

        def _hb_loop() -> None:
            last_hb_emit = time.monotonic()
            last_cancel_check = time.monotonic()
            while not self.hb_stop.wait(0.5):
                if self.done_event.is_set():
                    break
                if self.runtime.shutdown_event.is_set():
                    self.stop_event.set()
                    break
                now_m = time.monotonic()
                if (now_m - last_cancel_check) >= 1.5 and not self.stop_event.is_set():
                    last_cancel_check = now_m
                    try:
                        storage = getattr(self.runtime, "storage", None)
                        if storage is not None and getattr(self.runtime, "storage_error", None) is None:
                            status_fn = getattr(storage, "get_ai_run_status", None)
                            if callable(status_fn):
                                if status_fn(self.run_id) == "cancelling":
                                    self.stop_event.set()
                            else:
                                get_fn = getattr(storage, "get_ai_run", None)
                                if callable(get_fn):
                                    row = get_fn(self.run_id)
                                    if row and str(row.get("status") or "") == "cancelling":
                                        self.stop_event.set()
                    except Exception:
                        pass
                if (now_m - last_hb_emit) >= 6.0 and not self.stop_event.is_set():
                    last_hb_emit = now_m
                    elapsed_s = int(max(0.0, time.time() - self.started_at))
                    with self.lock:
                        idle_s = now_m - self.last_activity_mono
                        base = self.base_phase or "Running AI…"
                        if idle_s >= 5.0:
                            base_clean = base.rstrip("….").strip()
                            self.phase = f"{base_clean} ({elapsed_s}s elapsed)…"
                        cur_phase = self.phase
                        cur_tool = self.active_tool
                    if idle_s >= 5.0:
                        self.push_sse(
                            "phase",
                            {
                                "run_id": self.run_id,
                                "phase": cur_phase,
                                "active_tool": cur_tool,
                                "elapsed_seconds": elapsed_s,
                                "session_id": self.safe_session_id,
                            },
                        )
                        self.flush_state(force_live=True, force_run=True, publish_run_event=True)

        t = threading.Thread(target=_hb_loop, name=f"soclens-ai-hb-{self.run_id[:8]}", daemon=True)
        self._hb_thread = t
        t.start()

    def on_phase(self, text: str) -> None:
        safe_txt = str(redact_web_payload(str(text or ""))).strip()[:250]
        if not safe_txt:
            return
        low_txt = safe_txt.lower()
        reset_stream = (
            "continuing investigation" in low_txt
            or low_txt.startswith("reset_stream:")
        )
        with self.lock:
            changed = safe_txt != self.phase or reset_stream
            self.base_phase = safe_txt
            self.phase = safe_txt
            if reset_stream:
                self.content_parts.clear()
            if "executing read-only tool" not in low_txt:
                self.active_tool = ""
            self.last_activity_mono = time.monotonic()
            cur_tool = self.active_tool
        if changed:
            elapsed_s = int(max(0.0, time.time() - self.started_at))
            phase_payload: dict[str, Any] = {
                "run_id": self.run_id,
                "phase": safe_txt,
                "active_tool": cur_tool,
                "elapsed_seconds": elapsed_s,
                "session_id": self.safe_session_id,
            }
            if reset_stream:
                phase_payload["reset_stream"] = True
            self.push_sse("phase", phase_payload)
            self.flush_state(force_live=True, force_run=True, publish_run_event=True)

    def _emit_token_text(self, safe_tok: str) -> None:
        if not safe_tok:
            return
        with self.lock:
            first_tok = len(self.content_parts) == 0
            self.content_parts.append(safe_tok)
            self.last_activity_mono = time.monotonic()
            if first_tok:
                self.base_phase = "Streaming response…"
                self.phase = "Streaming response…"
                self.active_tool = ""
        payload = {"token": safe_tok, "session_id": self.safe_session_id, "run_id": self.run_id}
        self.push_sse("token", payload)
        self.runtime.sse_bus.publish("ai_token", payload)
        self.flush_state(force_live=first_tok, force_run=first_tok, publish_run_event=first_tok)

    def on_token(self, tok: str) -> None:
        if tok:
            self._emit_token_text(self.stream_redactor.feed(str(tok)))

    def _emit_thinking_text(self, safe_text: str) -> None:
        if not safe_text:
            return
        phase_changed = False
        cur_tool = ""
        with self.lock:
            first_think = len(self.thinking_parts) == 0
            emit_text = safe_text
            if self.thinking_parts and needs_thinking_step_separator(
                self.thinking_parts[-1], safe_text
            ):
                emit_text = "\n" + safe_text
            self.thinking_parts.append(emit_text)
            self.last_activity_mono = time.monotonic()
            low_phase = (self.base_phase or self.phase).lower()
            in_specific_phase = (
                "reasoning" in low_phase
                or "synthesiz" in low_phase
                or "tool" in low_phase
                or "streaming" in low_phase
            )
            if not in_specific_phase:
                self.base_phase = "Reasoning / analyzing evidence…"
                self.phase = "Reasoning / analyzing evidence…"
                phase_changed = True
                cur_tool = self.active_tool
        self.push_sse(
            "thinking",
            {"text": emit_text, "session_id": self.safe_session_id, "run_id": self.run_id},
        )
        if phase_changed:
            elapsed_s = int(max(0.0, time.time() - self.started_at))
            self.push_sse(
                "phase",
                {
                    "run_id": self.run_id,
                    "phase": "Reasoning / analyzing evidence…",
                    "active_tool": cur_tool,
                    "elapsed_seconds": elapsed_s,
                    "session_id": self.safe_session_id,
                },
            )
        self.flush_state(
            force_live=first_think or phase_changed,
            force_run=first_think or phase_changed,
            publish_run_event=phase_changed,
        )

    def on_thinking(self, chunk: str) -> None:
        raw = str(chunk or "")
        if not raw:
            return
        with self.lock:
            need_nl = needs_thinking_step_separator(self._last_raw_thinking, raw)
            self._last_raw_thinking = raw
        fed = ("\n" + raw) if need_nl else raw
        self._emit_thinking_text(self.thinking_redactor.feed(fed))

    def on_tool(self, ev: dict[str, Any]) -> None:
        extra: dict[str, Any] = {"run_id": self.run_id}
        if self.scope_type == "queue":
            extra["event_key"] = self.scope_id
            extra["chat_id"] = self.sub_id
        else:
            extra["session_id"] = self.safe_session_id
        safe_ev = dict(redact_web_payload({**ev, **extra}))
        if self.scope_type == "freeform":
            self.push_sse("tool", safe_ev)
        self.runtime.sse_bus.publish("tool_event", safe_ev)
        t_name = str(
            safe_ev.get("tool_name") or safe_ev.get("name") or safe_ev.get("tool") or "tool"
        ).strip()
        kind = str(safe_ev.get("kind") or "").strip().lower()
        with self.lock:
            self.last_activity_mono = time.monotonic()
            if kind == "tool_start":
                self.active_tool = t_name
                step_num = safe_ev.get("step")
                step_txt = f" (step {step_num})" if step_num else ""
                self.base_phase = f"Executing read-only tool: {t_name}{step_txt}…"
                self.phase = self.base_phase
            else:
                if kind in ("tool_result", "tool_blocked", "tool_error") and self.active_tool == t_name:
                    self.active_tool = ""
                if self.scope_type == "queue":
                    self.tools.append(
                        {
                            "tool": t_name,
                            "status": safe_ev.get("status") or kind or "called",
                            "kind": safe_ev.get("kind") or "",
                            "summary": safe_ev.get("summary") or "",
                        }
                    )
                else:
                    self.tools.append(
                        {
                            "name": t_name,
                            "kind": safe_ev.get("kind") or "",
                            "summary": safe_ev.get("summary") or "",
                        }
                    )
        self.flush_state(force_live=True, force_run=True, publish_run_event=True)

    def flush_redactors(self) -> None:
        self._emit_thinking_text(self.thinking_redactor.flush())
        self._emit_token_text(self.stream_redactor.flush())

    def partial_content_text(self) -> str:
        with self.lock:
            return "".join(self.content_parts)

    def joined_thinking_list(self, fallback_steps: Sequence[str] | None = None) -> list[str]:
        with self.lock:
            joined = "".join(self.thinking_parts).strip()
        if joined:
            return [str(redact_web_payload(joined))]
        if fallback_steps:
            return [str(redact_web_payload(str(s))) for s in fallback_steps if str(s or "").strip()]
        return []

    def clear_live(self) -> None:
        if not self.live_scope_id:
            return
        try:
            clear_fn = getattr(getattr(self.runtime, "storage", None), "clear_live_chat_state", None)
            if callable(clear_fn) and getattr(self.runtime, "storage_error", None) is None:
                sub_arg = self.sub_id if self.scope_type == "queue" else ""
                clear_kw = _filter_supported_kwargs(clear_fn, profile_name=self.profile_name)
                clear_fn(
                    scope_type=self.scope_type,
                    scope_id=self.live_scope_id,
                    sub_id=sub_arg,
                    actor_id=self.actor_id,
                    client_id=self.client_id,
                    **clear_kw,
                )
                _publish_live_states(
                    self.runtime,
                    scope_type=self.scope_type,
                    scope_id=self.live_scope_id,
                    sub_id=sub_arg,
                    profile_name=self.profile_name,
                )
        except Exception:
            pass

    def finish(
        self,
        *,
        status: str,
        final_content: str = "",
        thinking_steps: Sequence[str] | None = None,
        tool_calls: Sequence[Mapping[str, Any]] | None = None,
        provider: str | None = None,
        model: str | None = None,
        error: str = "",
        result_payload: dict[str, Any] | None = None,
    ) -> None:
        self.hb_stop.set()
        final_status = (str(status or "completed").strip().lower() or "completed")
        if self.stop_event.is_set() and final_status not in ("completed", "error"):
            final_status = "cancelled"
        final_phase = (
            "Completed"
            if final_status == "completed"
            else ("Stopped by analyst" if final_status == "cancelled" else "Error")
        )
        with self.lock:
            if provider:
                self.provider = provider
            if model:
                self.model = model
            self.phase = final_phase
            self.active_tool = ""
            if result_payload is not None:
                self._payload_result = result_payload
            snap_tools = list(tool_calls) if tool_calls is not None else list(self.tools)
            snap_thinking = (
                list(thinking_steps)
                if thinking_steps is not None
                else self.joined_thinking_list()
            )
            snap_prov = self.provider
            snap_mod = self.model
        try:
            if getattr(self.runtime, "storage_error", None) is None and hasattr(
                self.runtime, "storage"
            ):
                upsert_run = getattr(self.runtime.storage, "upsert_ai_run", None)
                if callable(upsert_run):
                    self._latest_snapshot = upsert_run(
                        run_id=self.run_id,
                        scope_type=self.scope_type,
                        scope_id=self.scope_id,
                        sub_id=self.sub_id,
                        actor_id=self.actor_id,
                        client_id=self.client_id,
                        provider=snap_prov,
                        model=snap_mod,
                        mode=self.mode,
                        question=self.question,
                        status=final_status,
                        phase=final_phase,
                        active_tool="",
                        thinking_steps=snap_thinking,
                        tool_calls=snap_tools,
                        partial_content=final_content,
                        error=error,
                        started_at=self.started_at,
                        completed_at=time.time(),
                    )
        except Exception:
            pass
        unreg_fn = getattr(self.runtime, "unregister_active_ai_run", None)
        if callable(unreg_fn):
            unreg_fn(self.run_id)
        self._publish_run_event(final_status)
        self.done_event.set()
        self.close_subscribers()

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            if isinstance(self._latest_snapshot, dict):
                return dict(self._latest_snapshot)
            return {
                "run_id": self.run_id,
                "scope_type": self.scope_type,
                "scope_id": self.scope_id,
                "sub_id": self.sub_id,
                "actor_id": self.actor_id,
                "client_id": self.client_id,
                "provider": self.provider,
                "model": self.model,
                "mode": self.mode,
                "question": self.question,
                "status": "running",
                "is_active": True,
                "phase": self.phase,
                "active_tool": self.active_tool,
                "started_at": self.started_at,
                "elapsed_seconds": round(max(0.0, time.time() - self.started_at), 1),
            }


def _start_worker_thread(target: Any, *, name: str) -> None:
    ctx = contextvars.copy_context()
    t = threading.Thread(target=ctx.run, args=(target,), name=name, daemon=True)
    t.start()


async def ai_chat_stream_endpoint(request: Request) -> Any:
    runtime: WebRuntimeState = request.app.state.runtime

    if request.method.upper() != "POST":
        return JSONResponse(
            {"ok": False, "error": "Method not allowed; use POST with X-SOCLens-Token."},
            status_code=405,
        )

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    user_prompt = str(body.get("prompt") or body.get("user_prompt") or "").strip()
    attached_context = str(body.get("attached_context") or "").strip() or None
    attached_title = str(body.get("attached_title") or "").strip() or None
    thread_id = str(body.get("thread_id") or "").strip() or None
    session_id = str(body.get("session_id") or thread_id or "chat-1").strip() or "chat-1"
    provider = _normalize_optional_provider(body.get("provider"))
    raw_model = body.get("model")
    model = _normalize_request_model(
        raw_model,
        endpoint="/api/ai/chat/stream",
        provider=provider,
    )
    sentinel_reason = _sentinel_model_fallback_reason(raw_model, model)
    mode_raw = str(body.get("mode") or "").strip().lower()
    try:
        if "enable_tools" in body and body.get("enable_tools") is not None:
            enable_tools = parse_strict_bool(
                body.get("enable_tools"), field_name="enable_tools", default=True
            )
        else:
            enable_tools = mode_raw != "ask_only"
        confirm_learn = parse_strict_bool(
            body.get("confirm_learn"), field_name="confirm_learn", default=False
        )
        include_short_note = parse_strict_bool(
            body.get("include_short_note"), field_name="include_short_note", default=False
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    history_raw = body.get("history")
    history = [h for h in history_raw if isinstance(h, dict)] if isinstance(history_raw, list) else []

    if not user_prompt and not attached_context:
        return JSONResponse(
            {"ok": False, "error": "Enter a prompt or attach context before sending."},
            status_code=400,
        )

    lower_prompt = user_prompt.lower()
    if lower_prompt == "/learn":
        return JSONResponse(
            {"ok": False, "error": "Usage: /learn <lesson text>"},
            status_code=400,
        )

    if lower_prompt.startswith("/learn") and len(user_prompt) > 6 and user_prompt[6].isspace():
        lesson = user_prompt[6:].strip()
        if not lesson:
            return JSONResponse(
                {"ok": False, "error": "Usage: /learn <lesson text>"},
                status_code=400,
            )
        try:
            learn_tags = _parse_learn_tags(body.get("tags"))
            ai_enrich = parse_strict_bool(body.get("ai_enrich"), field_name="ai_enrich", default=False)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        first_line = lesson.splitlines()[0].strip()[:80] or "Manual SOC Learning"
        explicit_title = str(body.get("title") or "").strip()
        explicit_content = str(body.get("content") or "").strip()
        explicit_category = str(body.get("category") or "").strip()
        disposition = str(body.get("disposition") or "").strip()
        refinement = str(body.get("refinement") or "").strip()
        previous_draft = body.get("previous_draft") if isinstance(body.get("previous_draft"), dict) else None
        analyst_id, _ = _active_analyst(runtime, request)
        actor = analyst_id or "web-analyst"
        llm_factory = _optional_runtime_llm_factory(runtime)
        if thread_id is not None and getattr(runtime, "storage_error", None) is None:
            def _check_learn_thread_access() -> str | None:
                try:
                    get_kw = _filter_supported_kwargs(
                        runtime.storage.get_freeform_thread,
                        viewer_id=analyst_id,
                        enforce_access=True,
                        include_messages=False,
                    )
                    runtime.storage.get_freeform_thread(thread_id, **get_kw)
                    return None
                except PermissionError as exc:
                    return str(exc)

            access_err = await anyio.to_thread.run_sync(_check_learn_thread_access)
            if access_err is not None:
                return JSONResponse({"ok": False, "error": access_err}, status_code=403)

        async def _learn_stream() -> AsyncIterator[str]:
            if confirm_learn:
                try:
                    final_title = explicit_title
                    final_content = explicit_content or lesson
                    final_category = explicit_category or "environment_fact"
                    final_tags = learn_tags
                    if ai_enrich and not final_title:
                        drafted = await anyio.to_thread.run_sync(
                            lambda: runtime.learning_manager.draft_lesson_with_ai(
                                note=final_content,
                                disposition=disposition,
                                context=attached_context or "",
                                category_hint=explicit_category,
                                refinement=refinement,
                                previous_draft=previous_draft,
                                llm_client_factory=llm_factory,
                                provider=provider,
                                model=model,
                            )
                        )
                        draft_obj = drafted.get("draft") or {}
                        final_title = str(draft_obj.get("title") or "").strip() or first_line
                        final_content = str(draft_obj.get("content") or "").strip() or final_content
                        final_category = str(draft_obj.get("category") or final_category)
                        if not final_tags:
                            final_tags = tuple(draft_obj.get("tags") or ())
                    if not final_title:
                        final_title = first_line
                    created = await anyio.to_thread.run_sync(
                        lambda: runtime.learning_manager.submit_manual_learn(
                            title=final_title,
                            content=final_content,
                            category=final_category,  # type: ignore[arg-type]
                            tags=final_tags,
                            actor=actor,
                            llm_client_factory=llm_factory,
                        )
                    )
                    entry_dict = _entry_to_dict(created)
                    saved_ev: dict[str, Any] = {
                        "ok": True,
                        "entry": entry_dict,
                        "session_id": session_id,
                    }
                    done_ev: dict[str, Any] = {
                        "ok": True,
                        "status": "completed",
                        "session_id": session_id,
                        "content": f"Saved learning: {entry_dict.get('title', final_title)}",
                    }
                    if thread_id is not None:
                        saved_ev["thread_id"] = thread_id
                        done_ev["thread_id"] = thread_id
                    yield format_sse("learn_saved", saved_ev)
                    yield format_sse("done", dict(redact_web_payload(done_ev)))
                except (ValueError, TypeError) as exc:
                    yield format_sse("error", {"ok": False, "error": str(redact_web_payload(str(exc)))})
            else:
                try:
                    drafted = await anyio.to_thread.run_sync(
                        lambda: runtime.learning_manager.draft_lesson_with_ai(
                            note=lesson,
                            disposition=disposition,
                            context=attached_context or "",
                            category_hint=explicit_category,
                            refinement=refinement,
                            previous_draft=previous_draft,
                            llm_client_factory=llm_factory,
                            provider=provider,
                            model=model,
                        )
                    )
                    draft_obj = dict(drafted.get("draft") or {})
                    preview_payload: dict[str, Any] = {
                        "title": explicit_title or str(draft_obj.get("title") or first_line),
                        "content": explicit_content or str(draft_obj.get("content") or lesson),
                        "category": explicit_category or str(draft_obj.get("category") or "environment_fact"),
                        "tags": list(learn_tags) if learn_tags else list(draft_obj.get("tags") or []),
                        "disposition": str(draft_obj.get("disposition") or disposition or ""),
                        "note": lesson,
                        "ai_generated": bool(draft_obj.get("ai_generated", False)),
                        "guard": drafted.get("guard") or {},
                        "session_id": session_id,
                    }
                    done_preview_ev: dict[str, Any] = {
                        "ok": True,
                        "status": "learn_preview",
                        "session_id": session_id,
                        "content": f"Ready to teach: {preview_payload['title']}",
                    }
                    if thread_id is not None:
                        preview_payload["thread_id"] = thread_id
                        done_preview_ev["thread_id"] = thread_id
                    yield format_sse(
                        "learn_preview",
                        dict(redact_web_payload(preview_payload)),
                    )
                    yield format_sse(
                        "done",
                        dict(redact_web_payload(done_preview_ev)),
                    )
                except (ValueError, TypeError) as exc:
                    yield format_sse("error", {"ok": False, "error": str(redact_web_payload(str(exc)))})

        return StreamingResponse(
            _learn_stream(),
            status_code=200,
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache, no-store", "X-Accel-Buffering": "no"},
        )

    template_key = str(body.get("template") or "").strip().lower()
    analyst_actions = str(body.get("analyst_actions") or "").strip()
    regenerate_reason = str(body.get("regenerate_reason") or "").strip()
    effective_prompt = user_prompt
    if regenerate_reason:
        logger.info(
            "AI chat/note generation requested with regenerate_reason (template=%s, session=%s).",
            template_key or "freeform",
            session_id,
        )
    extra_analyst_parts: list[str] = []
    if analyst_actions:
        extra_analyst_parts.append(
            "<analyst_actions_reported>\n"
            f"{analyst_actions}\n"
            "</analyst_actions_reported>"
        )
    if regenerate_reason:
        extra_analyst_parts.append(
            "<regenerate_reason>\n"
            f"{regenerate_reason}\n"
            "</regenerate_reason>"
        )
    if extra_analyst_parts:
        extra_block = "\n\n".join(extra_analyst_parts)
        effective_prompt = (
            f"{effective_prompt}\n\n{extra_block}"
            if effective_prompt
            else extra_block
        )
    template_system_prompt: str | None = None
    if template_key and template_key in SOC_PROMPT_TEMPLATES and template_key != "freeform":
        tmpl = SOC_PROMPT_TEMPLATES[template_key]
        if isinstance(tmpl, dict):
            user_prefix = str(tmpl.get("user_prefix") or "")
            if user_prefix:
                effective_prompt = (
                    f"{user_prefix}{effective_prompt}"
                    if effective_prompt
                    else user_prefix.strip()
                )
            sys_override = str(tmpl.get("system_prompt") or "").strip()
            if sys_override:
                template_system_prompt = sys_override

    client_id = str(body.get("client_id") or "").strip()[:64]
    viewer_id, _ = _active_analyst(runtime, request)
    start_profile = (
        str(
            getattr(
                getattr(getattr(runtime, "storage", None), "config", None),
                "profile_name",
                "default",
            )
            or "default"
        ).strip()
        or "default"
    )
    thread_is_shared = False
    if thread_id is not None:
        def _prepare_thread() -> tuple[dict[str, Any] | None, str | None, int]:
            try:
                get_kw = _filter_supported_kwargs(
                    runtime.storage.get_freeform_thread,
                    viewer_id=viewer_id,
                    enforce_access=True,
                )
                thread = runtime.storage.get_freeform_thread(thread_id, **get_kw)
            except PermissionError as exc:
                return None, str(exc), 403
            if thread is None:
                return None, f"Thread not found: {thread_id}", 404
            seeded_history = list(history)
            if not seeded_history:
                for msg in thread.get("messages") or []:
                    if isinstance(msg, dict) and msg.get("role") in ("user", "assistant"):
                        seeded_history.append(
                            {
                                "role": str(msg["role"]),
                                "content": str(msg.get("content") or ""),
                            }
                        )
            append_kw = _filter_supported_kwargs(
                runtime.storage.append_freeform_message,
                author_id=viewer_id,
            )
            prompt_saved = user_prompt or (attached_title or "Attached context")
            runtime.storage.append_freeform_message(
                thread_id,
                role="user",
                content=prompt_saved,
                **append_kw,
            )
            is_shared = bool(thread.get("is_shared"))
            try:
                clear_fn = getattr(runtime.storage, "clear_live_chat_state", None)
                if callable(clear_fn):
                    clear_fn(
                        scope_type="freeform",
                        scope_id=thread_id,
                        actor_id=viewer_id,
                        client_id=client_id,
                        kind="typing",
                    )
            except Exception:
                pass
            runtime.sse_bus.publish(
                "freeform_thread_updated",
                {
                    "thread_id": thread_id,
                    "action": "user_message",
                    "actor_id": viewer_id,
                    "client_id": client_id,
                    "is_shared": is_shared,
                },
            )
            return {"history": seeded_history, "is_shared": is_shared}, None, 200

        prep_res, prep_err, prep_status = await anyio.to_thread.run_sync(_prepare_thread)
        if prep_err is not None:
            return JSONResponse({"ok": False, "error": prep_err}, status_code=prep_status)
        if prep_res is not None:
            history = prep_res["history"]
            thread_is_shared = bool(prep_res.get("is_shared"))

    safe_session_id = str(redact_web_payload(session_id))
    run_id = uuid.uuid4().hex
    tracker = _LiveAIRunTracker(
        runtime,
        run_id=run_id,
        scope_type="freeform",
        scope_id=thread_id or safe_session_id,
        live_scope_id=thread_id or "",
        sub_id="default",
        actor_id=viewer_id,
        client_id=client_id,
        provider=provider or "",
        model=model or "",
        mode="full_investigation" if enable_tools else "ask_only",
        question=user_prompt or (attached_title or ""),
        initial_phase="Starting AI Threat Hunt…",
        safe_session_id=safe_session_id,
    )

    def _run_chat() -> None:
        final_status = "completed"
        final_content = ""
        final_thinking: list[str] = []
        final_tools: list[dict[str, Any]] = []
        resolved_provider = provider or ""
        resolved_model = model or ""
        final_error = ""
        try:
            copilot_scope = f"freeform::{thread_id or safe_session_id}::{provider or 'default'}"
            if bool(body.get("reset_copilot_session")):
                clear_cp = getattr(runtime, "clear_copilot_conversations", None)
                if callable(clear_cp):
                    clear_cp(copilot_scope)
            get_cp = getattr(runtime, "get_copilot_conversation", None)
            saved_cp = get_cp(copilot_scope) if callable(get_cp) else {}
            explicit_cid = str(body.get("conversation_id") or "").strip() or None
            chat_kwargs: dict[str, Any] = {
                "user_prompt": effective_prompt,
                "history": history,
                "attached_context": attached_context,
                "attached_title": attached_title,
                "session_id": session_id,
                "provider": provider,
                "model": model,
                "enable_tools": enable_tools,
                "stop_event": tracker.stop_event,
                "stream_callback": tracker.on_token,
                "tool_event_callback": tracker.on_tool,
            }
            if _accepts_kwarg(runtime.ai_orchestrator.chat, "run_id"):
                chat_kwargs["run_id"] = run_id
            if _accepts_kwarg(runtime.ai_orchestrator.chat, "status_callback"):
                chat_kwargs["status_callback"] = tracker.on_phase
            if _accepts_kwarg(runtime.ai_orchestrator.chat, "system_prompt_override"):
                chat_kwargs["system_prompt_override"] = template_system_prompt
            if _accepts_kwarg(runtime.ai_orchestrator.chat, "thinking_callback"):
                chat_kwargs["thinking_callback"] = tracker.on_thinking
            if sentinel_reason is not None and _accepts_kwarg(
                runtime.ai_orchestrator.chat, "model_fallback_reason"
            ):
                chat_kwargs["model_fallback_reason"] = sentinel_reason
            if _accepts_kwarg(runtime.ai_orchestrator.chat, "conversation_id"):
                cid_val = explicit_cid or saved_cp.get("conversation_id")
                if cid_val:
                    chat_kwargs["conversation_id"] = cid_val
            if _accepts_kwarg(runtime.ai_orchestrator.chat, "conversation_token"):
                ctok_val = saved_cp.get("conversation_token")
                if ctok_val:
                    chat_kwargs["conversation_token"] = ctok_val
            if _accepts_kwarg(runtime.ai_orchestrator.chat, "watermark"):
                wm_val = saved_cp.get("watermark")
                if wm_val:
                    chat_kwargs["watermark"] = wm_val

            res = runtime.ai_orchestrator.chat(**chat_kwargs)
            tracker.flush_redactors()

            if res.status != "error":
                set_cp = getattr(runtime, "set_copilot_conversation", None)
                if callable(set_cp):
                    set_cp(
                        copilot_scope,
                        conversation_id=getattr(res, "conversation_id", None),
                        conversation_token=getattr(res, "conversation_token", None),
                        watermark=getattr(res, "watermark", None),
                    )

            resolved_provider = getattr(res, "provider", None) or provider or ""
            resolved_model = getattr(res, "model", None) or model or ""
            final_status = str(getattr(res, "status", None) or "completed")
            if tracker.stop_event.is_set() and final_status not in ("completed", "error"):
                final_status = "cancelled"
            final_error = str(getattr(res, "error", "") or "")
            if final_status == "error":
                logger.warning(
                    "AI chat stream completed with error (session=%s, provider=%s, model=%s): %s",
                    safe_session_id,
                    resolved_provider or "<default>",
                    resolved_model or "<unset>",
                    redact_web_payload(final_error or "unknown error"),
                )
            else:
                logger.info(
                    "AI chat stream completed (session=%s, provider=%s, model=%s, status=%s).",
                    safe_session_id,
                    resolved_provider or "<default>",
                    resolved_model or "<unset>",
                    final_status,
                )

            done_payload = _entry_to_dict(res)
            done_payload.pop("conversation_token", None)
            done_payload["server_run_id"] = run_id
            done_payload["run_id"] = done_payload.get("run_id") or run_id
            done_payload["ok"] = final_status != "error"
            raw_matched = getattr(res, "matched_findings", None) or []
            matched_findings = list(redact_web_payload(raw_matched)) if isinstance(raw_matched, list) else []
            done_payload["matched_findings"] = matched_findings

            final_thinking = tracker.joined_thinking_list(getattr(res, "thinking_steps", None))
            done_payload["thinking_steps"] = final_thinking
            final_tools = list(getattr(res, "tool_calls", []) or []) or list(tracker.tools)
            done_payload["tool_calls"] = final_tools

            raw_res_content = str(getattr(res, "content", "") or "")
            partial_streamed = tracker.partial_content_text().strip()
            if final_status == "cancelled" and raw_res_content.strip() in (
                "",
                "Investigation cancelled.",
            ):
                if partial_streamed:
                    final_content = (
                        partial_streamed + "\n\n> *[Stopped by analyst — partial progress saved]*"
                    )
                elif final_thinking or final_tools:
                    final_content = "*[Stopped by analyst — partial reasoning/tool progress saved]*"
                else:
                    final_content = "Investigation cancelled."
                done_payload["content"] = final_content
                done_payload["status"] = "cancelled"
            else:
                final_content = raw_res_content

            short_note = ""
            if (
                template_key in ("concise_ticket_note", "draft_closing_note")
                or include_short_note
            ) and bool(final_content):
                short_note = str(
                    redact_web_payload(normalize_concise_ticket_note(final_content))
                )
            done_payload["short_note"] = short_note
            if thread_id is not None:
                done_payload["thread_id"] = thread_id

            should_persist = thread_id is not None and (
                final_status != "error"
                or bool(partial_streamed or final_thinking or final_tools)
            )
            if should_persist and thread_id is not None:
                persist_text = final_content
                if final_status == "error" and not persist_text.strip():
                    persist_text = f"Error: {redact_web_payload(final_error or 'Run failed')} (partial progress preserved)"
                try:
                    append_kw = _filter_supported_kwargs(
                        runtime.storage.append_freeform_message,
                        author_id=viewer_id,
                        profile_name=start_profile,
                    )
                    runtime.storage.append_freeform_message(
                        thread_id,
                        role="assistant",
                        content=persist_text,
                        thinking_steps=final_thinking,
                        tool_calls=final_tools,
                        matched_findings=matched_findings,
                        short_note=short_note,
                        **append_kw,
                    )
                    runtime.sse_bus.publish(
                        "freeform_thread_updated",
                        {
                            "thread_id": thread_id,
                            "profile_name": start_profile,
                            "action": "message",
                            "actor_id": viewer_id,
                            "client_id": client_id,
                            "is_shared": thread_is_shared,
                            "run_id": run_id,
                            "status": final_status,
                        },
                    )
                except Exception as exc:
                    logger.warning(
                        "Failed to persist assistant freeform message to thread %s: %s",
                        thread_id,
                        redact_web_payload(str(exc)),
                    )

            if final_status == "error" and final_error:
                tracker.push_sse(
                    "error",
                    {**done_payload, "ok": False, "error": str(redact_web_payload(final_error))},
                )
            else:
                tracker.push_sse("done", done_payload)
        except Exception as exc:
            final_status = "error"
            final_error = str(exc)
            logger.error(
                "AI chat stream exception (session=%s, provider=%s, model=%s): %s",
                safe_session_id,
                provider or "<default>",
                model or "<unset>",
                redact_web_payload(str(exc)),
                exc_info=True,
            )
            tracker.flush_redactors()
            final_thinking = tracker.joined_thinking_list()
            final_tools = list(tracker.tools)
            final_content = tracker.partial_content_text()
            tracker.push_sse(
                "error",
                {
                    "ok": False,
                    "error": str(redact_web_payload(str(exc))),
                    "session_id": safe_session_id,
                    "run_id": run_id,
                },
            )
        finally:
            tracker.clear_live()
            tracker.finish(
                status=final_status,
                final_content=final_content,
                thinking_steps=final_thinking,
                tool_calls=final_tools,
                provider=resolved_provider,
                model=resolved_model,
                error=final_error,
            )

    async def _chat_event_generator() -> AsyncIterator[str]:
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[tuple[str, Any] | None] = asyncio.Queue()
        tracker.add_subscriber(loop, queue)
        await anyio.to_thread.run_sync(tracker.start)
        _start_worker_thread(_run_chat, name=f"soclens-ff-{run_id[:8]}")
        yield format_sse(
            "run_started",
            {
                "ok": True,
                "run_id": run_id,
                "server_run_id": run_id,
                "thread_id": thread_id,
                "session_id": safe_session_id,
                "phase": tracker.phase,
                "provider": tracker.provider,
                "model": tracker.model,
                "started_at": tracker.started_at,
            },
        )
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                ev_type, ev_data = item
                yield format_sse(ev_type, ev_data)
        finally:
            tracker.remove_subscriber(loop, queue)

    return StreamingResponse(
        _chat_event_generator(),
        status_code=200,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-store",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


async def ai_investigate_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    event_key = str(body.get("event_key") or "").strip()
    event_context = str(body.get("event_context") or "").strip()
    if not event_key:
        event_key = "web_ad_hoc::manual"
    if not event_context and not body.get("question"):
        return JSONResponse(
            {"ok": False, "error": "Provide 'event_context' or 'question' for investigation."},
            status_code=400,
        )

    raw_mode = str(body.get("mode") or "ask_only").strip()
    mode: InvestigationMode = (
        "full_investigation" if raw_mode == "full_investigation" else "ask_only"
    )
    template_key = str(body.get("template") or "").strip().lower()
    template_system_prompt: str | None = None
    question = str(body.get("question") or "").strip()
    if template_key and template_key in SOC_PROMPT_TEMPLATES and template_key != "freeform":
        tmpl = SOC_PROMPT_TEMPLATES[template_key]
        if isinstance(tmpl, dict):
            user_prefix = str(tmpl.get("user_prefix") or "")
            if user_prefix and not question.startswith(user_prefix.strip()):
                question = f"{user_prefix}{question}" if question else user_prefix.strip()
            sys_override = str(tmpl.get("system_prompt") or "").strip()
            if sys_override:
                template_system_prompt = sys_override
    analyst_actions = str(body.get("analyst_actions") or "").strip()
    if analyst_actions:
        question = (
            f"{question}\n\n<analyst_actions_reported>\n{analyst_actions}\n</analyst_actions_reported>"
            if question
            else f"<analyst_actions_reported>\n{analyst_actions}\n</analyst_actions_reported>"
        )
    provider = _normalize_optional_provider(body.get("provider"))
    raw_model = body.get("model")
    model = _normalize_request_model(
        raw_model,
        endpoint="/api/ai/investigate",
        provider=provider,
    )
    sentinel_reason = _sentinel_model_fallback_reason(raw_model, model)
    raw_chat_id = str(body.get("chat_id") or "").strip()[:128]
    effective_chat_id = raw_chat_id or "default"
    raw_chat_title = str(body.get("chat_title") or "").strip()[:160]
    client_id = str(body.get("client_id") or "").strip()[:64]
    analyst_id, _ = _active_analyst(runtime, request)
    start_profile = (
        str(
            getattr(
                getattr(getattr(runtime, "storage", None), "config", None),
                "profile_name",
                "default",
            )
            or "default"
        ).strip()
        or "default"
    )

    lower_question = question.lower()
    if lower_question == "/learn":
        return JSONResponse(
            {"ok": False, "error": "Usage: /learn <what is good/bad or institutional takeaway>"},
            status_code=400,
        )
    if lower_question.startswith("/learn") and len(question) > 6 and question[6].isspace():
        learn_note = question[6:].strip()
        if not learn_note:
            return JSONResponse(
                {"ok": False, "error": "Usage: /learn <what is good/bad or institutional takeaway>"},
                status_code=400,
            )
        try:
            confirm_learn = parse_strict_bool(
                body.get("confirm_learn"), field_name="confirm_learn", default=False
            )
            ai_enrich = parse_strict_bool(
                body.get("ai_enrich"), field_name="ai_enrich", default=False
            )
            learn_tags = _parse_learn_tags(body.get("tags"))
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

        explicit_title = str(body.get("title") or "").strip()
        explicit_content = str(body.get("content") or "").strip()
        explicit_category = str(body.get("category") or "").strip()
        disposition = str(body.get("disposition") or "").strip()
        refinement = str(body.get("refinement") or "").strip()
        previous_draft = body.get("previous_draft") if isinstance(body.get("previous_draft"), dict) else None
        actor = analyst_id or "web-analyst"
        llm_factory = _optional_runtime_llm_factory(runtime)

        def _run_queue_learn() -> tuple[dict[str, Any], int]:
            enriched_context = event_context
            if not runtime._is_real_db_blocked_for_ai():
                try:
                    get_p_kw = _filter_supported_kwargs(
                        runtime.event_ai_store.get_panels, chat_id=effective_chat_id
                    )
                    panels = runtime.event_ai_store.get_panels(event_key, **get_p_kw)
                    if not get_p_kw:
                        panels = [
                            p
                            for p in panels
                            if (str(getattr(p, "chat_id", "") or "").strip() or "default")
                            == effective_chat_id
                        ]
                    valid_panels = [
                        p
                        for p in panels
                        if getattr(p, "status", "") != "error"
                        and str(getattr(p, "answer_markdown", "") or "").strip()
                    ]
                    if valid_panels:
                        latest_ans = str(getattr(valid_panels[-1], "answer_markdown", "") or "").strip()[:1500]
                        enriched_context = (
                            f"{event_context}\n\nLatest Investigation Summary:\n{latest_ans}".strip()
                        )
                except Exception:
                    pass

            if confirm_learn:
                try:
                    final_title = explicit_title
                    final_content = explicit_content or learn_note
                    final_category = explicit_category or "environment_fact"
                    final_tags = learn_tags
                    if ai_enrich and not final_title:
                        drafted = runtime.learning_manager.draft_lesson_with_ai(
                            note=final_content,
                            disposition=disposition,
                            context=enriched_context,
                            category_hint=explicit_category,
                            refinement=refinement,
                            previous_draft=previous_draft,
                            llm_client_factory=llm_factory,
                            provider=provider,
                            model=model,
                        )
                        draft_obj = drafted.get("draft") or {}
                        final_title = str(draft_obj.get("title") or "").strip()
                        final_content = str(draft_obj.get("content") or "").strip() or final_content
                        final_category = str(draft_obj.get("category") or final_category)
                        if not final_tags:
                            final_tags = tuple(draft_obj.get("tags") or ())
                    created = runtime.learning_manager.submit_manual_learn(
                        title=final_title,
                        content=final_content,
                        category=final_category,  # type: ignore[arg-type]
                        tags=final_tags,
                        actor=actor,
                        llm_client_factory=llm_factory,
                    )
                    entry_dict = _entry_to_dict(created)
                    return {
                        "ok": True,
                        "saved_learning": True,
                        "entry": entry_dict,
                        "event_key": event_key,
                        "chat_id": effective_chat_id,
                    }, 200
                except (ValueError, TypeError) as exc:
                    return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

            try:
                drafted = runtime.learning_manager.draft_lesson_with_ai(
                    note=learn_note,
                    disposition=disposition,
                    context=enriched_context,
                    category_hint=explicit_category,
                    refinement=refinement,
                    previous_draft=previous_draft,
                    llm_client_factory=llm_factory,
                    provider=provider,
                    model=model,
                )
            except (ValueError, TypeError) as exc:
                return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
            draft_obj = dict(drafted.get("draft") or {})
            preview = redact_web_payload(
                {
                    "title": explicit_title or str(draft_obj.get("title") or ""),
                    "content": explicit_content or str(draft_obj.get("content") or learn_note),
                    "category": explicit_category or str(draft_obj.get("category") or "environment_fact"),
                    "tags": list(learn_tags) if learn_tags else list(draft_obj.get("tags") or []),
                    "disposition": str(draft_obj.get("disposition") or disposition or ""),
                    "note": learn_note,
                    "ai_generated": bool(draft_obj.get("ai_generated", False)),
                    "guard": drafted.get("guard") or {},
                    "event_key": event_key,
                    "chat_id": effective_chat_id,
                }
            )
            return {
                "ok": True,
                "status": "learn_preview",
                "learn_preview": dict(preview) if isinstance(preview, dict) else preview,
            }, 200

        q_payload, q_status = await anyio.to_thread.run_sync(_run_queue_learn)
        return JSONResponse(q_payload, status_code=q_status)

    detach = parse_strict_bool(body.get("detach") or body.get("async"), default=False)
    enable_live_stream = bool(
        parse_strict_bool(body.get("live_stream"), default=False)
        or parse_strict_bool(body.get("stream"), default=False)
        or client_id
        or detach
    )
    run_id = uuid.uuid4().hex
    tracker = _LiveAIRunTracker(
        runtime,
        run_id=run_id,
        scope_type="queue",
        scope_id=event_key,
        live_scope_id=event_key,
        sub_id=effective_chat_id,
        actor_id=analyst_id,
        client_id=client_id,
        provider=provider or "",
        model=model or "",
        mode=mode,
        question=question,
        initial_phase="Preparing Queue Triage…",
        safe_session_id=f"{event_key}::{effective_chat_id}",
    )

    def _run_inv_worker() -> None:
        final_status = "completed"
        final_content = ""
        final_thinking: list[str] = []
        final_tools: list[dict[str, Any]] = []
        resolved_provider = provider or ""
        resolved_model = model or ""
        final_error = ""
        try:
            resolved_chat_title = raw_chat_title
            if not resolved_chat_title and effective_chat_id != "default":
                try:
                    if getattr(runtime, "storage_error", None) is None and hasattr(runtime, "storage"):
                        for c_row in runtime.storage.list_queue_item_chats(event_key):
                            if str(c_row.get("chat_id") or "") == effective_chat_id:
                                resolved_chat_title = str(c_row.get("title") or "").strip()
                                break
                except Exception:
                    pass
            if not resolved_chat_title:
                resolved_chat_title = (
                    "Main Triage Chat"
                    if effective_chat_id == "default"
                    else f"Chat {effective_chat_id[:8]}"
                )

            prior_history: list[dict[str, str]] = []
            if not runtime._is_real_db_blocked_for_ai():
                try:
                    get_p_kw = _filter_supported_kwargs(
                        runtime.event_ai_store.get_panels, chat_id=effective_chat_id
                    )
                    prior_panels = runtime.event_ai_store.get_panels(event_key, **get_p_kw)
                    if not get_p_kw:
                        prior_panels = [
                            p
                            for p in prior_panels
                            if (str(getattr(p, "chat_id", "") or "").strip() or "default")
                            == effective_chat_id
                        ]
                    for prev_p in prior_panels[-8:]:
                        if getattr(prev_p, "status", "") == "error":
                            continue
                        prev_ans = str(getattr(prev_p, "answer_markdown", "") or "").strip()
                        if not prev_ans:
                            continue
                        prev_q = str(getattr(prev_p, "question", "") or "").strip()
                        if not prev_q:
                            prev_q = f"Run AI triage ({getattr(prev_p, 'mode', 'ask_only')})"
                        prior_history.append({"role": "user", "content": prev_q[:4000]})
                        prior_history.append({"role": "assistant", "content": prev_ans[:6000]})
                except Exception:
                    prior_history = []

            copilot_scope = f"queue::{event_key}::{effective_chat_id}::{provider or 'default'}"
            if bool(body.get("reset_copilot_session")):
                clear_cp = getattr(runtime, "clear_copilot_conversations", None)
                if callable(clear_cp):
                    clear_cp(copilot_scope)
            get_cp = getattr(runtime, "get_copilot_conversation", None)
            saved_cp = get_cp(copilot_scope) if callable(get_cp) else {}
            explicit_cid = str(body.get("conversation_id") or "").strip() or None
            investigate_kwargs: dict[str, Any] = {
                "event_key": event_key,
                "event_context": event_context,
                "mode": mode,
                "question": question,
                "provider": provider,
                "model": model,
                "stop_event": tracker.stop_event,
                "tool_event_callback": tracker.on_tool,
            }
            if _accepts_kwarg(runtime.ai_orchestrator.investigate, "run_id"):
                investigate_kwargs["run_id"] = run_id
            if _accepts_kwarg(runtime.ai_orchestrator.investigate, "status_callback"):
                investigate_kwargs["status_callback"] = tracker.on_phase
            if enable_live_stream and _accepts_kwarg(
                runtime.ai_orchestrator.investigate, "stream_callback"
            ):
                investigate_kwargs["stream_callback"] = tracker.on_token
            if _accepts_kwarg(runtime.ai_orchestrator.investigate, "thinking_callback"):
                investigate_kwargs["thinking_callback"] = tracker.on_thinking
            if prior_history and _accepts_kwarg(runtime.ai_orchestrator.investigate, "history"):
                investigate_kwargs["history"] = prior_history
            if sentinel_reason is not None and _accepts_kwarg(
                runtime.ai_orchestrator.investigate, "model_fallback_reason"
            ):
                investigate_kwargs["model_fallback_reason"] = sentinel_reason
            if template_system_prompt is not None and _accepts_kwarg(
                runtime.ai_orchestrator.investigate, "system_prompt_override"
            ):
                investigate_kwargs["system_prompt_override"] = template_system_prompt
            if _accepts_kwarg(runtime.ai_orchestrator.investigate, "conversation_id"):
                cid_val = explicit_cid or saved_cp.get("conversation_id")
                if cid_val:
                    investigate_kwargs["conversation_id"] = cid_val
            if _accepts_kwarg(runtime.ai_orchestrator.investigate, "conversation_token"):
                ctok_val = saved_cp.get("conversation_token")
                if ctok_val:
                    investigate_kwargs["conversation_token"] = ctok_val
            if _accepts_kwarg(runtime.ai_orchestrator.investigate, "watermark"):
                wm_val = saved_cp.get("watermark")
                if wm_val:
                    investigate_kwargs["watermark"] = wm_val

            try:
                clear_fn = getattr(getattr(runtime, "storage", None), "clear_live_chat_state", None)
                if callable(clear_fn) and getattr(runtime, "storage_error", None) is None:
                    clear_fn(
                        scope_type="queue",
                        scope_id=event_key,
                        sub_id=effective_chat_id,
                        actor_id=analyst_id,
                        client_id=client_id,
                        kind="typing",
                    )
            except Exception:
                pass
            res = runtime.ai_orchestrator.investigate(**investigate_kwargs)
            tracker.flush_redactors()
            if res.status != "error":
                set_cp = getattr(runtime, "set_copilot_conversation", None)
                if callable(set_cp):
                    set_cp(
                        copilot_scope,
                        conversation_id=getattr(res, "conversation_id", None),
                        conversation_token=getattr(res, "conversation_token", None),
                        watermark=getattr(res, "watermark", None),
                    )
            safe_event_key_log = str(redact_web_payload(event_key))
            resolved_provider = getattr(res, "provider", None) or provider or ""
            resolved_model = getattr(res, "model", None) or model or ""
            final_status = str(getattr(res, "status", None) or "completed")
            if tracker.stop_event.is_set() and final_status not in ("completed", "error"):
                final_status = "cancelled"
            final_error = str(getattr(res, "error", "") or "")
            if final_status == "error":
                logger.warning(
                    "AI investigate error (event_key=%s, provider=%s, model=%s): %s",
                    safe_event_key_log,
                    resolved_provider or "<default>",
                    resolved_model or "<unset>",
                    redact_web_payload(final_error or "unknown error"),
                )
            else:
                logger.info(
                    "AI investigate completed (event_key=%s, provider=%s, model=%s, status=%s).",
                    safe_event_key_log,
                    resolved_provider or "<default>",
                    resolved_model or "<unset>",
                    final_status,
                )

            final_thinking = tracker.joined_thinking_list(getattr(res, "thinking_steps", None))
            final_tools = list(getattr(res, "tool_calls", []) or []) or list(tracker.tools)
            raw_ans = str(getattr(res, "answer_markdown", "") or "")
            partial_streamed = tracker.partial_content_text().strip()
            if final_status == "cancelled" and raw_ans.strip() in ("", "Investigation cancelled."):
                if partial_streamed:
                    final_content = (
                        partial_streamed + "\n\n> *[Stopped by analyst — partial progress saved]*"
                    )
                elif final_thinking or final_tools:
                    final_content = "*[Stopped by analyst — partial reasoning/tool progress saved]*"
                else:
                    final_content = "Investigation cancelled."
            else:
                final_content = raw_ans

            if final_thinking and hasattr(res, "thinking_steps"):
                try:
                    res.thinking_steps = final_thinking
                except Exception:
                    pass
            if final_content and final_status == "cancelled" and hasattr(res, "answer_markdown"):
                try:
                    res.answer_markdown = final_content
                    res.status = "cancelled"
                except Exception:
                    pass

            raw_meta = body.get("metadata")
            metadata_dict: dict[str, Any] = dict(raw_meta) if isinstance(raw_meta, dict) else {}
            ev_obj = UniqueEvent(
                event_key=event_key,
                source_kind=str(body.get("source_kind") or "splunk_es"),  # type: ignore[arg-type]
                native_id=str(body.get("native_id") or event_key),
                scope=str(body.get("scope") or "default"),
                title=str(body.get("title") or event_key),
                severity=str(body.get("severity") or ""),
                status=str(body.get("status") or ""),
                timestamp=res.timestamp,
                summary=event_context[:500],
                metadata=metadata_dict,
            )
            should_attach = final_status != "error" or bool(
                partial_streamed or final_thinking or final_tools
            )
            attached_entry = None
            if should_attach:
                try:
                    attach_kw = _filter_supported_kwargs(
                        runtime.event_ai_store.attach_ai_response,
                        chat_id=effective_chat_id,
                        chat_title=resolved_chat_title,
                        analyst_id=analyst_id,
                        profile_name=start_profile,
                    )
                    attached_entry = runtime.event_ai_store.attach_ai_response(
                        ev_obj, res, **attach_kw
                    )
                except Exception as exc:
                    logger.warning(
                        "Failed to attach AI response for %s: %s",
                        safe_event_key_log,
                        redact_web_payload(str(exc)),
                    )

            res_dict = _entry_to_dict(res)
            res_dict.pop("conversation_token", None)
            if attached_entry is not None and getattr(attached_entry, "entry_id", None):
                res_dict["entry_id"] = str(attached_entry.entry_id)
            res_dict["profile_name"] = start_profile
            res_dict["server_run_id"] = run_id
            res_dict["run_id"] = res_dict.get("run_id") or run_id
            res_dict["chat_id"] = effective_chat_id
            res_dict["chat_title"] = resolved_chat_title
            res_dict["analyst_id"] = analyst_id
            if template_key and template_key != "freeform":
                res_dict["template"] = template_key
            res_dict["question"] = str(redact_web_payload(question)) if question else ""
            res_dict["status"] = final_status
            if final_content:
                res_dict["answer_markdown"] = str(redact_web_payload(final_content))
            if final_thinking:
                res_dict["thinking_steps"] = final_thinking
            if final_tools and not res_dict.get("tool_calls"):
                res_dict["tool_calls"] = final_tools
            if final_content:
                res_dict["short_note"] = str(
                    redact_web_payload(normalize_concise_ticket_note(final_content))
                )
                res_dict["ai_verdict"] = infer_ai_verdict(final_content)

            triage_payload = redact_web_payload(
                {
                    "event_key": event_key,
                    "profile_name": start_profile,
                    "chat_id": effective_chat_id,
                    "chat_title": resolved_chat_title,
                    "analyst_id": analyst_id,
                    "entry_id": res_dict.get("entry_id") or "",
                    "run_id": res_dict["run_id"],
                    "server_run_id": run_id,
                    "status": final_status,
                    "mode": res.mode,
                    "provider": res.provider,
                    "model": res.model,
                }
            )
            runtime.sse_bus.publish(
                "triage_update",
                dict(triage_payload) if isinstance(triage_payload, dict) else {},
            )
            tracker._payload_result = {
                "ok": final_status != "error",
                "run_id": run_id,
                "result": res_dict,
            }
        except Exception as exc:
            final_status = "error"
            final_error = str(exc)
            logger.error(
                "AI investigate exception (event_key=%s): %s",
                redact_web_payload(event_key),
                redact_web_payload(str(exc)),
                exc_info=True,
            )
            tracker.flush_redactors()
            final_thinking = tracker.joined_thinking_list()
            final_tools = list(tracker.tools)
            final_content = tracker.partial_content_text()
            tracker._payload_result = {
                "ok": False,
                "run_id": run_id,
                "error": str(redact_web_payload(str(exc))),
            }
        finally:
            tracker.clear_live()
            tracker.finish(
                status=final_status,
                final_content=final_content,
                thinking_steps=final_thinking,
                tool_calls=final_tools,
                provider=resolved_provider,
                model=resolved_model,
                error=final_error,
                result_payload=tracker._payload_result,
            )

    await anyio.to_thread.run_sync(tracker.start)
    _start_worker_thread(_run_inv_worker, name=f"soclens-inv-{run_id[:8]}")
    if detach:
        return JSONResponse(
            {"ok": True, "detached": True, "run_id": run_id, "run": tracker.snapshot()},
            status_code=202,
        )
    await anyio.to_thread.run_sync(tracker.done_event.wait)
    return JSONResponse(
        tracker._payload_result or {"ok": False, "run_id": run_id, "error": "Investigation ended unexpectedly"}
    )


async def ai_panels_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    event_key = str(request.query_params.get("event_key") or "").strip() or None
    chat_id = str(request.query_params.get("chat_id") or "").strip() or None
    investigated_only = str(request.query_params.get("investigated_only") or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )

    def _run() -> dict[str, Any]:
        if event_key:
            all_panels = runtime.event_ai_store.get_panels(event_key)
            if chat_id is not None:
                get_kw = _filter_supported_kwargs(runtime.event_ai_store.get_panels, chat_id=chat_id)
                if get_kw:
                    panels = runtime.event_ai_store.get_panels(event_key, **get_kw)
                else:
                    norm_cid = "default" if chat_id in ("", "default") else chat_id
                    panels = [
                        p
                        for p in all_panels
                        if (str(getattr(p, "chat_id", "") or "").strip() or "default") == norm_cid
                    ]
            else:
                panels = all_panels
            panel_dicts = [_entry_to_dict(p) for p in panels]
            ev = runtime.event_ai_store.get_event(event_key)
            chats: list[dict[str, Any]] = []
            try:
                if getattr(runtime, "storage_error", None) is None and hasattr(runtime, "storage"):
                    chats = list(runtime.storage.list_queue_item_chats(event_key))
            except Exception:
                chats = []
            existing_cids = {str(c.get("chat_id") or "") for c in chats}
            for fallback_chat in _extract_chat_tabs_fallback(event_key, all_panels):
                if fallback_chat["chat_id"] not in existing_cids:
                    if fallback_chat["chat_id"] == "default":
                        chats.insert(0, fallback_chat)
                    else:
                        chats.append(fallback_chat)
            return {
                "ok": True,
                "event_key": event_key,
                "chat_id": chat_id,
                "chats": list(redact_web_payload(chats)),
                "event": _entry_to_dict(ev) if ev is not None else None,
                "panels": panel_dicts,
            }

        events = runtime.event_ai_store.list_events(investigated_only=investigated_only)
        all_panel_dicts: list[dict[str, Any]] = []
        event_rows: list[dict[str, Any]] = []
        for ev in events:
            ev_dict = _entry_to_dict(ev)
            panels = runtime.event_ai_store.get_panels(ev.event_key)
            p_dicts = [_entry_to_dict(p) for p in panels]
            ev_dict["panels"] = p_dicts
            event_rows.append(ev_dict)
            all_panel_dicts.extend(p_dicts)
        return {
            "ok": True,
            "events": event_rows,
            "panels": all_panel_dicts,
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def get_ai_policy_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime

    def _run() -> dict[str, Any]:
        pol = runtime.ai_policy_store.load()
        return {
            "ok": True,
            "policy": _entry_to_dict(pol),
            "readonly_tools": sorted(READONLY_TOOL_NAMES),
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def update_ai_policy_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        allowed_fields = {
            "background_triage_enabled",
            "auto_env_discovery_enabled",
            "auto_splunk_learning_enabled",
            "auto_s1_learning_enabled",
            "env_tenant_fields",
            "cross_search_enabled",
            "splunk_search_enabled",
            "splunk_es_enabled",
            "sentinelone_enabled",
            "recorded_future_enabled",
            "watchlists_osint_enabled",
            "local_db_enabled",
            "disabled_tools",
            "max_tool_steps",
            "max_identical_tool_calls",
            "max_same_tool_failures",
            "ai_kill_switch_active",
            "kill_switch_visible",
            "kill_switch_confirm_engage",
            "kill_switch_confirm_resume",
            "kill_switch_persist_across_restarts",
            "kill_switch_label",
            "kill_switch_hotkey",
            "learning_mode",
        }
        bool_policy_fields = {
            "background_triage_enabled",
            "auto_env_discovery_enabled",
            "auto_splunk_learning_enabled",
            "auto_s1_learning_enabled",
            "cross_search_enabled",
            "splunk_search_enabled",
            "splunk_es_enabled",
            "sentinelone_enabled",
            "recorded_future_enabled",
            "watchlists_osint_enabled",
            "local_db_enabled",
            "ai_kill_switch_active",
            "kill_switch_visible",
            "kill_switch_confirm_engage",
            "kill_switch_confirm_resume",
            "kill_switch_persist_across_restarts",
        }
        updates = {k: v for k, v in body.items() if k in allowed_fields}
        if not updates and "kill_switch" not in body:
            return {"ok": False, "error": "No valid policy fields supplied."}, 400
        if "env_tenant_fields" in updates:
            from soclens.agent_policy import _normalize_env_tenant_fields

            updates["env_tenant_fields"] = _normalize_env_tenant_fields(updates["env_tenant_fields"])
        try:
            for bfield in bool_policy_fields:
                if bfield in updates:
                    updates[bfield] = parse_strict_bool(
                        updates[bfield], field_name=bfield, default=False
                    )
            if "kill_switch" in body and "ai_kill_switch_active" not in updates:
                updates["ai_kill_switch_active"] = parse_strict_bool(
                    body["kill_switch"], field_name="kill_switch", default=False
                )
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}, 400
        prev_policy = runtime.ai_policy_store.load()
        admin_only_learning_fields = (
            "learning_mode",
            "auto_env_discovery_enabled",
            "auto_splunk_learning_enabled",
            "auto_s1_learning_enabled",
            "env_tenant_fields",
        )
        for lk_field in admin_only_learning_fields:
            if lk_field in updates and updates[lk_field] != getattr(prev_policy, lk_field, None):
                if not is_request_admin(request):
                    return {
                        "ok": False,
                        "error": "Admin mode is required to modify self-learning mode, auto-learn, or scan settings.",
                    }, 403
        prev_auto_env = bool(getattr(prev_policy, "auto_env_discovery_enabled", False))
        prev_auto_sp = bool(getattr(prev_policy, "auto_splunk_learning_enabled", False))
        prev_auto_s1 = bool(getattr(prev_policy, "auto_s1_learning_enabled", False))
        if "ai_kill_switch_active" in updates:
            target_ks = bool(updates["ai_kill_switch_active"])
            if not target_ks and not is_request_admin(request):
                return {
                    "ok": False,
                    "error": "Admin mode is required to disengage the AI Kill Switch and resume AI.",
                }, 403
            runtime.set_ai_kill_switch(bool(updates.pop("ai_kill_switch_active")))
        if updates:
            updated = runtime.ai_policy_store.update(**updates)
        else:
            updated = runtime.ai_policy_store.load()
        flipped_env = bool(getattr(updated, "auto_env_discovery_enabled", False)) and not prev_auto_env
        flipped_sp = bool(getattr(updated, "auto_splunk_learning_enabled", False)) and not prev_auto_sp
        flipped_s1 = bool(getattr(updated, "auto_s1_learning_enabled", False)) and not prev_auto_s1
        env_scan_started = False
        if flipped_env or flipped_sp or flipped_s1:
            env_scan_started = bool(
                runtime.trigger_background_env_discovery(force=True, actor="policy_auto_env_discovery")
            )
        runtime.sse_bus.publish(
            "ai_policy_updated",
            {
                "ai_kill_switch_active": updated.ai_kill_switch_active,
                "learning_mode": updated.learning_mode,
                "auto_env_discovery_enabled": updated.auto_env_discovery_enabled,
                "auto_splunk_learning_enabled": updated.auto_splunk_learning_enabled,
                "auto_s1_learning_enabled": updated.auto_s1_learning_enabled,
                "env_tenant_fields": list(updated.env_tenant_fields),
            },
        )
        return {
            "ok": True,
            "policy": _entry_to_dict(updated),
            "env_scan_started": env_scan_started,
            "readonly_tools": sorted(READONLY_TOOL_NAMES),
        }, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)



async def ai_kill_switch_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if "active" in body and body.get("active") is not None:
        try:
            target = parse_strict_bool(body["active"], field_name="active", default=False)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    else:
        target = not runtime.is_ai_killed()

    if not target and not is_request_admin(request):
        return JSONResponse(
            {
                "ok": False,
                "error": "Admin mode is required to disengage the AI Kill Switch and resume AI.",
            },
            status_code=403,
        )

    res = await anyio.to_thread.run_sync(lambda: runtime.set_ai_kill_switch(target))
    return JSONResponse({"ok": True, **res})


async def ai_models_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    probe = str(request.query_params.get("probe") or "").strip().lower() in ("1", "true", "yes")
    selected_provider = _normalize_optional_provider(request.query_params.get("provider"))

    def _run() -> dict[str, Any]:
        try:
            cfg = get_local_llm_config()
            default_provider = cfg.provider
            default_model = (
                normalize_llm_model_name(cfg.model)
                or (DEFAULT_GEMINI_MODEL if cfg.provider == "gemini" else "")
            )
            provider_defaults = _build_provider_defaults(cfg)
        except ConfigurationError as exc:
            logger.warning("Unable to resolve local LLM config in /api/ai/models: %s", exc)
            default_provider = "ollama"
            default_model = ""
            provider_defaults = {prov: (DEFAULT_GEMINI_MODEL if prov == "gemini" else "") for prov in LLM_PROVIDER_CHOICES}

        if probe:
            logger.info("AI model probe requested (provider=%s).", selected_provider or "all")

        raw_discovered = runtime.discover_and_cache_ai_models(
            provider=selected_provider,
            probe=probe,
            discover_fn=discover_available_ai_models,
        )
        discovered = [_entry_to_dict(item) for item in raw_discovered]

        if probe:
            summary_parts: list[str] = []
            for item in discovered:
                prov = str(item.get("provider") or "?")
                cnt = len(item.get("models") or [])
                summary_parts.append(f"{prov}:{cnt}")
                if not item.get("ok") and item.get("error"):
                    logger.warning(
                        "AI model probe provider %s failed: %s",
                        prov,
                        item.get("error"),
                    )
            logger.info(
                "AI model probe finished (provider=%s, results=%s).",
                selected_provider or "all",
                ", ".join(summary_parts) or "none",
            )
        else:
            logger.debug(
                "AI models cache lookup (provider=%s, cached_entries=%d).",
                selected_provider or "all",
                len(discovered),
            )

        return {
            "ok": True,
            "probed": probe,
            "default_provider": default_provider,
            "default_model": default_model,
            "provider_defaults": provider_defaults,
            "providers": list(LLM_PROVIDER_CHOICES),
            "templates": [
                {"id": k, "label": str(v.get("label") or k)}
                for k, v in SOC_PROMPT_TEMPLATES.items()
                if isinstance(v, dict)
            ],
            "discovered": discovered,
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def audit_log_endpoint(request: Request) -> JSONResponse:
    if not is_request_admin(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to view Expanded Logs."},
            status_code=403,
        )
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    event_key = qp.get("event_key") or None
    run_id = qp.get("run_id") or None
    event_type = qp.get("event_type") or None
    blocked_only = str(qp.get("blocked_only") or "").strip().lower() in ("1", "true", "yes")
    try:
        limit = max(1, min(int(qp.get("limit") or 200), 1000))
    except ValueError:
        limit = 200

    out_format = str(qp.get("format") or "json").strip().lower()

    def _run() -> dict[str, Any]:
        entries = runtime.ai_audit_store.query(
            event_key=event_key,
            run_id=run_id,
            event_type=event_type,
            blocked_only=blocked_only,
            limit=limit,
        )
        if out_format == "ocsf":
            return {
                "ok": True,
                "entries": [e.to_ocsf() for e in entries],
            }
        return {
            "ok": True,
            "entries": [_entry_to_dict(e) for e in entries],
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_list_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    status = qp.get("status") or None
    category = qp.get("category") or None
    source = qp.get("source") or None
    tenant_id = qp.get("tenant_id") or None
    tenant_scope = qp.get("tenant_scope") or None
    q = (qp.get("q") or "").strip().lower()
    try:
        limit = max(1, min(int(qp.get("limit") or 200), 1000))
    except ValueError:
        limit = 200

    def _run() -> dict[str, Any]:
        entries = runtime.learning_manager.list_entries(
            status=status,  # type: ignore[arg-type]
            category=category,  # type: ignore[arg-type]
            source=source,  # type: ignore[arg-type]
            tenant_id=tenant_id,
            tenant_scope=tenant_scope,
            limit=limit,
        )
        rows = [_entry_to_dict(e) for e in entries]
        if q:
            rows = [
                r
                for r in rows
                if q in str(r.get("title", "")).lower()
                or q in str(r.get("content", "")).lower()
                or q in " ".join(str(t) for t in (r.get("tags") or [])).lower()
            ]
        return {
            "ok": True,
            "learning_mode": runtime.learning_manager.get_learning_mode(),
            "entries": rows,
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_learn_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    title = str(body.get("title") or "").strip()
    raw_note = str(body.get("note") or "").strip()
    content = str(body.get("content") or body.get("lesson") or raw_note).strip()
    disposition = str(body.get("disposition") or "").strip()
    context_text = str(body.get("context") or "").strip()
    category_hint = str(body.get("category") or "").strip()
    category = category_hint or "environment_fact"
    try:
        ai_enrich = parse_strict_bool(body.get("ai_enrich"), field_name="ai_enrich", default=False)
        tags = _parse_learn_tags(body.get("tags"))
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    if ai_enrich and runtime.is_ai_killed():
        return JSONResponse(
            {"ok": False, "error": "Blocked: AI Kill Switch is engaged."},
            status_code=409,
        )
    provider = _normalize_optional_provider(body.get("provider"))
    model = _normalize_request_model(
        body.get("model"), endpoint="/api/knowledge/learn", provider=provider
    )
    analyst_id, _ = _active_analyst(runtime, request)
    actor = str(body.get("actor") or analyst_id or "web-analyst").strip() or "web-analyst"
    llm_factory = _optional_runtime_llm_factory(runtime)

    def _run() -> tuple[dict[str, Any], int]:
        final_title = title
        final_content = content
        final_category = category
        final_tags = tags
        final_tid = str(body.get("tenant_id") or "").strip()
        final_tfield = str(body.get("tenant_field") or "").strip()
        final_tscope = str(body.get("tenant_scope") or "").strip()
        try:
            if ai_enrich or (not final_title and (disposition or raw_note or context_text)):
                drafted = runtime.learning_manager.draft_lesson_with_ai(
                    note=raw_note or final_content,
                    disposition=disposition,
                    context=context_text,
                    category_hint=category_hint,
                    llm_client_factory=llm_factory,
                    provider=provider,
                    model=model,
                )
                draft_obj = drafted.get("draft") or {}
                if not final_title:
                    final_title = str(draft_obj.get("title") or "").strip()
                if ai_enrich or not body.get("content"):
                    final_content = str(draft_obj.get("content") or "").strip() or final_content
                if not category_hint:
                    final_category = str(draft_obj.get("category") or final_category)
                if not final_tags:
                    final_tags = tuple(draft_obj.get("tags") or ())
                if not final_tid and draft_obj.get("tenant_id"):
                    final_tid = str(draft_obj.get("tenant_id") or "").strip()
                if not final_tfield and draft_obj.get("tenant_field"):
                    final_tfield = str(draft_obj.get("tenant_field") or "").strip()
                if not final_tscope and draft_obj.get("tenant_scope"):
                    final_tscope = str(draft_obj.get("tenant_scope") or "").strip()
            entry = runtime.learning_manager.submit_manual_learn(
                title=final_title,
                content=final_content,
                category=final_category,  # type: ignore[arg-type]
                tags=final_tags,
                tenant_id=final_tid or None,
                tenant_field=final_tfield or None,
                tenant_scope=final_tscope or None,
                actor=actor,
                llm_client_factory=llm_factory,
            )
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}, 400
        return {"ok": True, "entry": _entry_to_dict(entry)}, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)



async def knowledge_scan_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    text = str(body.get("text") or body.get("content") or "")
    res = await anyio.to_thread.run_sync(lambda: runtime.learning_manager.scan_candidate(text))
    return JSONResponse({"ok": True, "guard": _entry_to_dict(res)})


async def knowledge_approve_endpoint(request: Request) -> JSONResponse:
    if not is_request_tier2(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to approve knowledge entries."},
            status_code=403,
        )
    runtime: WebRuntimeState = request.app.state.runtime
    entry_id = str(request.path_params.get("entry_id") or "").strip()
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    actor = str(body.get("actor") or "web-analyst").strip() or "web-analyst"

    def _run() -> tuple[dict[str, Any], int]:
        try:
            entry = runtime.learning_manager.approve_entry(entry_id, actor=actor)
        except KeyError:
            return {"ok": False, "error": f"Learning entry not found: {entry_id}"}, 404
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}, 400
        return {"ok": True, "entry": _entry_to_dict(entry)}, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)



async def knowledge_pin_endpoint(request: Request) -> JSONResponse:
    if not is_request_tier2(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to pin or unpin knowledge entries."},
            status_code=403,
        )
    runtime: WebRuntimeState = request.app.state.runtime
    entry_id = str(request.path_params.get("entry_id") or "").strip()
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    try:
        pinned = parse_strict_bool(body.get("pinned"), field_name="pinned", default=True)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    actor = str(body.get("actor") or "web-analyst").strip() or "web-analyst"

    def _run() -> tuple[dict[str, Any], int]:
        try:
            entry = runtime.learning_manager.pin_entry(entry_id, pinned=pinned, actor=actor)
        except KeyError:
            return {"ok": False, "error": f"Learning entry not found: {entry_id}"}, 404
        return {"ok": True, "entry": _entry_to_dict(entry)}, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)



async def knowledge_rollback_endpoint(request: Request) -> JSONResponse:
    if not is_request_tier2(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to rollback knowledge entries."},
            status_code=403,
        )
    runtime: WebRuntimeState = request.app.state.runtime
    entry_id = str(request.path_params.get("entry_id") or "").strip()
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    actor = str(body.get("actor") or "web-analyst").strip() or "web-analyst"

    def _run() -> tuple[dict[str, Any], int]:
        try:
            entry = runtime.learning_manager.rollback_entry(entry_id, actor=actor)
        except KeyError:
            return {"ok": False, "error": f"Learning entry not found: {entry_id}"}, 404
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}, 400
        return {"ok": True, "entry": _entry_to_dict(entry)}, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)



async def knowledge_edit_endpoint(request: Request) -> JSONResponse:
    if not is_request_tier2(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to edit knowledge entries."},
            status_code=403,
        )
    runtime: WebRuntimeState = request.app.state.runtime
    entry_id = str(request.path_params.get("entry_id") or "").strip()
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    actor = str(body.get("actor") or "web-analyst").strip() or "web-analyst"
    raw_tags = body.get("tags")
    tags = tuple(str(t).strip() for t in raw_tags if str(t).strip()) if isinstance(raw_tags, list) else None

    def _run() -> tuple[dict[str, Any], int]:
        try:
            entry = runtime.learning_manager.edit_entry(
                entry_id,
                title=body.get("title"),
                content=body.get("content"),
                category=body.get("category"),
                tags=tags,
                tenant_id=body.get("tenant_id"),
                tenant_field=body.get("tenant_field"),
                tenant_scope=body.get("tenant_scope"),
                actor=actor,
            )
        except KeyError:
            return {"ok": False, "error": f"Learning entry not found: {entry_id}"}, 404
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}, 400
        return {"ok": True, "entry": _entry_to_dict(entry)}, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)



async def knowledge_delete_endpoint(request: Request) -> JSONResponse:
    if not is_request_tier2(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to delete knowledge entries."},
            status_code=403,
        )
    runtime: WebRuntimeState = request.app.state.runtime
    entry_id = str(request.path_params.get("entry_id") or "").strip()

    def _run() -> tuple[dict[str, Any], int]:
        try:
            deleted = runtime.learning_manager.delete_entry(entry_id, actor="web-analyst")
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}, 400
        if not deleted:
            return {"ok": False, "error": f"Learning entry not found: {entry_id}"}, 404
        return {"ok": True, "deleted": True, "entry_id": entry_id}, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)



async def knowledge_revisions_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    entry_id = str(request.path_params.get("entry_id") or "").strip()

    def _run() -> dict[str, Any]:
        revs = runtime.learning_manager.get_revisions(entry_id)
        return {"ok": True, "entry_id": entry_id, "revisions": redact_web_payload(revs)}

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_reload_base_endpoint(request: Request) -> JSONResponse:
    if not is_request_tier2(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to reload base knowledge."},
            status_code=403,
        )
    runtime: WebRuntimeState = request.app.state.runtime

    def _run() -> dict[str, Any]:
        entries = runtime.learning_manager.load_base_knowledge(runtime.workspace_dir)
        return {"ok": True, "count": len(entries), "entries": [_entry_to_dict(e) for e in entries]}

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def ai_threads_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    viewer_id, owner_ws = _active_analyst(runtime, request)
    active_profile = (
        str(
            getattr(
                getattr(getattr(runtime, "storage", None), "config", None),
                "profile_name",
                "default",
            )
            or "default"
        ).strip()
        or "default"
    )
    if request.method.upper() == "GET":
        qp = request.query_params
        profile_name = str(qp.get("profile_name") or "").strip() or active_profile
        raw_scope = str(qp.get("scope") or "all").strip().lower()
        scope = raw_scope if raw_scope in ("all", "mine", "shared") else "all"
        try:
            limit = max(1, min(int(qp.get("limit") or 200), 500))
        except ValueError:
            limit = 200

        def _list() -> dict[str, Any]:
            list_kw = _filter_supported_kwargs(
                runtime.storage.list_freeform_threads,
                viewer_id=viewer_id,
                scope=scope,
            )
            threads = runtime.storage.list_freeform_threads(
                profile_name=profile_name,
                limit=limit,
                **list_kw,
            )
            share_users: list[dict[str, str]] = []
            try:
                share_fn = getattr(runtime.storage, "list_profile_share_users", None)
                if callable(share_fn):
                    share_users = share_fn(profile_name)
            except Exception:
                share_users = []
            return {
                "ok": True,
                "profile_name": profile_name,
                "analyst_id": viewer_id,
                "scope": scope,
                "share_users": share_users,
                "threads": redact_web_payload(_sanitize_thread_dict(threads)),
            }

        return JSONResponse(await anyio.to_thread.run_sync(_list))

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    title = str(body.get("title") or "New Hunt").strip() or "New Hunt"
    thread_id = str(body.get("thread_id") or "").strip() or None
    profile_name = str(body.get("profile_name") or "").strip() or active_profile
    try:
        pinned = parse_strict_bool(body.get("pinned"), field_name="pinned", default=False)
        is_shared = parse_strict_bool(body.get("is_shared"), field_name="is_shared", default=False)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    raw_shared_with = body.get("shared_with")
    shared_with: list[str] | None = (
        [str(x).strip() for x in raw_shared_with if str(x).strip()]
        if isinstance(raw_shared_with, list)
        else None
    )
    if shared_with:
        is_shared = True
    provider = _normalize_optional_provider(body.get("provider")) or ""
    model = (
        _normalize_request_model(
            body.get("model"),
            endpoint="/api/ai/threads",
            provider=provider or None,
        )
        or ""
    )

    def _create() -> tuple[dict[str, Any], int]:
        if thread_id is not None:
            chk_kw = _filter_supported_kwargs(
                runtime.storage.get_freeform_thread,
                profile_name="*",
            )
            existing = runtime.storage.get_freeform_thread(thread_id[:128], **chk_kw)
            if existing is not None:
                return {"ok": False, "error": f"Thread already exists: {thread_id}"}, 409
        try:
            create_kw = _filter_supported_kwargs(
                runtime.storage.create_freeform_thread,
                owner_id=viewer_id,
                owner_workstation=owner_ws,
                is_shared=is_shared,
                shared_with=shared_with,
            )
            created = runtime.storage.create_freeform_thread(
                thread_id=thread_id,
                title=title,
                profile_name=profile_name,
                pinned=pinned,
                provider=provider,
                model=model,
                **create_kw,
            )
        except (sqlite3.IntegrityError, IntegrityError):
            return {"ok": False, "error": f"Thread already exists: {thread_id}"}, 409
        if is_shared:
            runtime.sse_bus.publish(
                "freeform_thread_updated",
                {"thread_id": created.get("id", ""), "action": "shared", "actor_id": viewer_id},
            )
        return {"ok": True, "thread": redact_web_payload(_sanitize_thread_dict(created))}, 200

    payload, status = await anyio.to_thread.run_sync(_create)
    return JSONResponse(payload, status_code=status)


async def ai_thread_detail_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    thread_id = str(request.path_params.get("thread_id") or "").strip()
    if not thread_id:
        return JSONResponse({"ok": False, "error": "thread_id is required."}, status_code=400)

    viewer_id, _ = _active_analyst(runtime, request)
    method = request.method.upper()
    if method == "GET":
        def _get() -> tuple[dict[str, Any], int]:
            try:
                get_kw = _filter_supported_kwargs(
                    runtime.storage.get_freeform_thread,
                    viewer_id=viewer_id,
                    enforce_access=True,
                )
                thread = runtime.storage.get_freeform_thread(thread_id, **get_kw)
            except PermissionError as exc:
                return {"ok": False, "error": str(exc)}, 403
            if thread is None:
                return {"ok": False, "error": f"Thread not found: {thread_id}"}, 404
            return {"ok": True, "thread": redact_web_payload(_sanitize_thread_dict(thread))}, 200

        payload, status = await anyio.to_thread.run_sync(_get)
        return JSONResponse(payload, status_code=status)

    if method == "DELETE":
        def _del() -> tuple[dict[str, Any], int]:
            try:
                del_kw = _filter_supported_kwargs(
                    runtime.storage.delete_freeform_thread,
                    actor_id=viewer_id,
                    enforce_ownership=True,
                )
                deleted = runtime.storage.delete_freeform_thread(thread_id, **del_kw)
            except PermissionError as exc:
                return {"ok": False, "error": str(exc)}, 403
            if not deleted:
                return {"ok": False, "error": f"Thread not found: {thread_id}"}, 404
            clear_cp = getattr(runtime, "clear_copilot_conversations", None)
            if callable(clear_cp):
                clear_cp(f"freeform::{thread_id}::")
            try:
                list_runs_fn = getattr(runtime.storage, "list_ai_runs", None)
                if callable(list_runs_fn) and getattr(runtime, "storage_error", None) is None:
                    for active_r in list_runs_fn(
                        scope_type="freeform", scope_id=thread_id, active_only=True
                    ):
                        runtime.stop_active_ai_run(str(active_r.get("run_id") or ""))
                del_runs_fn = getattr(runtime.storage, "delete_ai_runs_for_scope", None)
                if callable(del_runs_fn) and getattr(runtime, "storage_error", None) is None:
                    del_runs_fn(scope_type="freeform", scope_id=thread_id)
                clear_fn = getattr(runtime.storage, "clear_live_chat_state", None)
                if callable(clear_fn) and getattr(runtime, "storage_error", None) is None:
                    clear_kw = _filter_supported_kwargs(clear_fn, all_actors=True)
                    if clear_fn(scope_type="freeform", scope_id=thread_id, **clear_kw):
                        _publish_live_states(runtime, scope_type="freeform", scope_id=thread_id)
            except Exception:
                pass
            runtime.sse_bus.publish(
                "freeform_thread_updated",
                {"thread_id": thread_id, "action": "deleted", "actor_id": viewer_id},
            )
            runtime.sse_bus.publish(
                "ai_run_updated",
                {"scope_type": "freeform", "scope_id": thread_id, "action": "deleted"},
            )
            return {"ok": True, "deleted": True, "thread_id": thread_id}, 200

        payload, status = await anyio.to_thread.run_sync(_del)
        return JSONResponse(payload, status_code=status)

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    title = str(body["title"]).strip() if "title" in body and body.get("title") is not None else None
    if "pinned" in body and body.get("pinned") is not None:
        try:
            pinned: bool | None = parse_strict_bool(body["pinned"], field_name="pinned", default=False)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    else:
        pinned = None
    if "is_shared" in body and body.get("is_shared") is not None:
        try:
            is_shared: bool | None = parse_strict_bool(body["is_shared"], field_name="is_shared", default=False)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    else:
        is_shared = None
    shared_with: list[str] | None = None
    if "shared_with" in body and body.get("shared_with") is not None:
        if not isinstance(body.get("shared_with"), list):
            return JSONResponse({"ok": False, "error": "shared_with must be a list of user IDs."}, status_code=400)
        shared_with = [str(x).strip() for x in body["shared_with"] if str(x).strip()]
        if shared_with and is_shared is None:
            is_shared = True
    provider = (
        (_normalize_optional_provider(body.get("provider")) or "")
        if "provider" in body and body.get("provider") is not None
        else None
    )
    model = (
        (
            _normalize_request_model(
                body.get("model"),
                endpoint=f"/api/ai/threads/{thread_id}",
                provider=provider,
            )
            or ""
        )
        if "model" in body and body.get("model") is not None
        else None
    )

    def _patch() -> tuple[dict[str, Any], int]:
        try:
            upd_kw = _filter_supported_kwargs(
                runtime.storage.update_freeform_thread,
                is_shared=is_shared,
                shared_with=shared_with,
                actor_id=viewer_id,
                enforce_ownership=True,
            )
            updated = runtime.storage.update_freeform_thread(
                thread_id,
                title=title,
                pinned=pinned,
                provider=provider,
                model=model,
                **upd_kw,
            )
        except PermissionError as exc:
            return {"ok": False, "error": str(exc)}, 403
        if updated is None:
            return {"ok": False, "error": f"Thread not found: {thread_id}"}, 404
        runtime.sse_bus.publish(
            "freeform_thread_updated",
            {
                "thread_id": thread_id,
                "action": "updated",
                "is_shared": bool(updated.get("is_shared")),
                "owner_id": str(updated.get("owner_id") or ""),
                "actor_id": viewer_id,
            },
        )
        return {"ok": True, "thread": redact_web_payload(_sanitize_thread_dict(updated))}, 200

    payload, status = await anyio.to_thread.run_sync(_patch)
    return JSONResponse(payload, status_code=status)


async def queue_chats_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    if request.method.upper() == "GET":
        event_key = str(request.query_params.get("event_key") or "").strip()
        if not event_key:
            return JSONResponse({"ok": False, "error": "event_key query param is required."}, status_code=400)

        def _list() -> dict[str, Any]:
            chats = runtime.storage.list_queue_item_chats(event_key)
            return {"ok": True, "event_key": event_key, "chats": redact_web_payload(chats)}

        return JSONResponse(await anyio.to_thread.run_sync(_list))

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    event_key = str(body.get("event_key") or "").strip()
    if not event_key:
        return JSONResponse({"ok": False, "error": "event_key is required."}, status_code=400)
    title = str(body.get("title") or "").strip()[:160]
    chat_id = str(body.get("chat_id") or "").strip()[:128] or None
    analyst_id, _ = _active_analyst(runtime, request)

    def _create() -> tuple[dict[str, Any], int]:
        try:
            chat = runtime.storage.create_queue_item_chat(
                event_key,
                chat_id=chat_id,
                title=title,
                created_by=analyst_id,
            )
        except (sqlite3.IntegrityError, IntegrityError):
            return {"ok": False, "error": f"Chat already exists: {chat_id}"}, 409
        chats = runtime.storage.list_queue_item_chats(event_key)
        runtime.sse_bus.publish(
            "queue_chat_updated",
            {
                "action": "created",
                "event_key": event_key,
                "chat": redact_web_payload(chat),
                "analyst_id": analyst_id,
            },
        )
        return {
            "ok": True,
            "event_key": event_key,
            "chat": redact_web_payload(chat),
            "chats": redact_web_payload(chats),
        }, 200

    payload, status = await anyio.to_thread.run_sync(_create)
    return JSONResponse(payload, status_code=status)


async def queue_chat_detail_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    chat_id = str(request.path_params.get("chat_id") or "").strip()
    if not chat_id:
        return JSONResponse({"ok": False, "error": "chat_id is required."}, status_code=400)

    analyst_id, _ = _active_analyst(runtime, request)
    method = request.method.upper()
    if method == "DELETE":
        event_key = str(request.query_params.get("event_key") or "").strip() or None
        if event_key is None:
            try:
                body = await _parse_json_body(request)
                event_key = str(body.get("event_key") or "").strip() or None
            except ValueError:
                pass

        def _delete() -> tuple[dict[str, Any], int]:
            deleted = runtime.storage.delete_queue_item_chat(chat_id, event_key=event_key)
            if not deleted:
                return {"ok": False, "error": f"Queue chat not found: {chat_id}"}, 404
            clear_cp = getattr(runtime, "clear_copilot_conversations", None)
            if callable(clear_cp) and event_key:
                clear_cp(f"queue::{event_key}::{chat_id}::")
            try:
                list_runs_fn = getattr(runtime.storage, "list_ai_runs", None)
                if callable(list_runs_fn) and event_key and getattr(runtime, "storage_error", None) is None:
                    for active_r in list_runs_fn(
                        scope_type="queue", scope_id=event_key, sub_id=chat_id, active_only=True
                    ):
                        runtime.stop_active_ai_run(str(active_r.get("run_id") or ""))
                del_runs_fn = getattr(runtime.storage, "delete_ai_runs_for_scope", None)
                if callable(del_runs_fn) and event_key and getattr(runtime, "storage_error", None) is None:
                    del_runs_fn(scope_type="queue", scope_id=event_key, sub_id=chat_id)
                clear_fn = getattr(runtime.storage, "clear_live_chat_state", None)
                if callable(clear_fn) and event_key and getattr(runtime, "storage_error", None) is None:
                    clear_kw = _filter_supported_kwargs(clear_fn, all_actors=True)
                    if clear_fn(
                        scope_type="queue",
                        scope_id=event_key,
                        sub_id=chat_id,
                        **clear_kw,
                    ):
                        _publish_live_states(
                            runtime, scope_type="queue", scope_id=event_key, sub_id=chat_id
                        )
            except Exception:
                pass
            runtime.sse_bus.publish(
                "queue_chat_updated",
                {
                    "action": "deleted",
                    "chat_id": chat_id,
                    "event_key": event_key or "",
                    "analyst_id": analyst_id,
                },
            )
            if event_key:
                runtime.sse_bus.publish(
                    "ai_run_updated",
                    {"scope_type": "queue", "scope_id": event_key, "sub_id": chat_id, "action": "deleted"},
                )
            return {"ok": True, "deleted": True, "chat_id": chat_id}, 200

        payload, status = await anyio.to_thread.run_sync(_delete)
        return JSONResponse(payload, status_code=status)

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    title = str(body.get("title") or "").strip()[:160]
    event_key_body = str(body.get("event_key") or "").strip()
    if not title:
        return JSONResponse({"ok": False, "error": "title is required."}, status_code=400)

    def _rename() -> tuple[dict[str, Any], int]:
        ren_kw = _filter_supported_kwargs(
            runtime.storage.rename_queue_item_chat,
            event_key=event_key_body or None,
        )
        updated = runtime.storage.rename_queue_item_chat(chat_id, title=title, **ren_kw)
        if updated is None and chat_id == "default" and event_key_body:
            runtime.storage.create_queue_item_chat(
                event_key_body,
                chat_id="default",
                title=title,
                created_by=analyst_id,
            )
            updated = runtime.storage.rename_queue_item_chat(chat_id, title=title, **ren_kw)
        if updated is None:
            return {"ok": False, "error": f"Queue chat not found: {chat_id}"}, 404
        runtime.sse_bus.publish(
            "queue_chat_updated",
            {
                "action": "renamed",
                "event_key": str(updated.get("event_key") or event_key_body),
                "chat": redact_web_payload(updated),
                "analyst_id": analyst_id,
            },
        )
        return {"ok": True, "chat": redact_web_payload(updated)}, 200

    payload, status = await anyio.to_thread.run_sync(_rename)
    return JSONResponse(payload, status_code=status)


async def knowledge_snapshot_preview_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    raw_max = request.query_params.get("max_chars")
    if request.method.upper() == "POST":
        try:
            body = await _parse_json_body(request)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        if body.get("max_chars") is not None:
            raw_max = str(body.get("max_chars"))
    try:
        max_chars = max(200, min(int(raw_max or 2500), 10000))
    except (TypeError, ValueError):
        max_chars = 2500

    is_rebuild = request.method.upper() == "POST"

    def _run() -> dict[str, Any]:
        if is_rebuild:
            runtime.learning_manager.reset_frozen_snapshot()
        snapshot_text = runtime.learning_manager.build_frozen_snapshot(max_chars=max_chars)
        lm = runtime.learning_manager
        lm_lock = getattr(lm, "_lock", None)
        frozen_list: list[Any] = []
        if lm_lock is not None:
            with lm_lock:
                raw_frozen = getattr(lm, "_frozen_entries", None)
                if isinstance(raw_frozen, list):
                    frozen_list = list(raw_frozen)
        if not frozen_list:
            frozen_list = list(lm.list_entries(status="active", limit=200))

        included_ids: list[str] = []
        total_len = 0
        parts_count = 0
        for entry in frozen_list:
            block = f"[{entry.category}:{entry.source}] {entry.title}\n{entry.content}".strip()
            sep_len = 2 if parts_count else 0
            if total_len + sep_len + len(block) <= max_chars:
                included_ids.append(str(entry.id))
                total_len += sep_len + len(block)
                parts_count += 1
            else:
                remaining = max_chars - total_len - sep_len
                if remaining > 12 or parts_count == 0:
                    included_ids.append(str(entry.id))
                break

        return {
            "ok": True,
            "chars_used": len(snapshot_text),
            "max_chars": max_chars,
            "snapshot_text": str(redact_web_payload(snapshot_text)),
            "included_ids": included_ids,
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_simulate_retrieval_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    query = str(body.get("query") or "").strip()
    if not query:
        return JSONResponse({"ok": False, "error": "query is required for retrieval simulation."}, status_code=400)

    try:
        eff_max_chars = max(100, min(int(body.get("max_chars") or 2200), 10000))
    except (TypeError, ValueError):
        eff_max_chars = 2200
    try:
        eff_limit = max(1, min(int(body.get("limit") or 8), 50))
    except (TypeError, ValueError):
        eff_limit = 8
    tenant_id = str(body.get("tenant_id") or "").strip() or None

    def _run() -> dict[str, Any]:
        entries = runtime.learning_manager.match_relevant_entries(
            query,
            max_chars=eff_max_chars,
            limit=eff_limit,
            tenant_id=tenant_id,
        )
        entry_dicts = [_entry_to_dict(e) for e in entries]
        total_chars = sum(len(str(e.title)) + len(str(e.content)) for e in entries)
        return {
            "ok": True,
            "query": str(redact_web_payload(query)),
            "tenant_id": tenant_id or "",
            "max_chars": eff_max_chars,
            "limit": eff_limit,
            "count": len(entry_dicts),
            "total_chars": total_chars,
            "entries": entry_dicts,
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_draft_endpoint(request: Request) -> JSONResponse:
    """AI-first drafting endpoint: turn analyst good/bad/note input into title, category, tags, and body."""
    runtime: WebRuntimeState = request.app.state.runtime
    if runtime.is_ai_killed():
        return JSONResponse(
            {"ok": False, "error": "Blocked: AI Kill Switch is engaged."},
            status_code=409,
        )
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    note = str(body.get("note") or body.get("content") or body.get("lesson") or "").strip()
    disposition = str(body.get("disposition") or "").strip()
    context_text = str(body.get("context") or "").strip()
    category_hint = str(body.get("category_hint") or body.get("category") or "").strip()
    refinement = str(body.get("refinement") or "").strip()
    previous_draft = body.get("previous_draft") if isinstance(body.get("previous_draft"), dict) else None
    provider = _normalize_optional_provider(body.get("provider"))
    model = _normalize_request_model(
        body.get("model"), endpoint="/api/knowledge/draft", provider=provider
    )
    llm_factory = _optional_runtime_llm_factory(runtime)

    def _run() -> tuple[dict[str, Any], int]:
        try:
            result = runtime.learning_manager.draft_lesson_with_ai(
                note=note,
                disposition=disposition,
                context=context_text,
                category_hint=category_hint,
                refinement=refinement,
                previous_draft=previous_draft,
                llm_client_factory=llm_factory,
                provider=provider,
                model=model,
            )
        except ValueError as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        safe_result = redact_web_payload(result)
        if isinstance(safe_result, dict):
            return {"ok": True, **safe_result}, 200
        return {"ok": True, "draft": safe_result}, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)



async def knowledge_discover_env_endpoint(request: Request) -> JSONResponse:
    """Trigger or inspect full Splunk/ES/S1 environment discovery (index->sourcetypes + SOC entities)."""
    runtime: WebRuntimeState = request.app.state.runtime
    if request.method.upper() == "GET":
        def _get() -> dict[str, Any]:
            return {
                "ok": True,
                "env_scan_running": bool(getattr(runtime, "_env_scan_inflight", False)),
                "report": redact_web_payload(runtime.learning_manager.get_environment_scan_report()),
                "indexes": redact_web_payload(runtime.learning_manager.get_index_sourcetype_map()),
            }

        return JSONResponse(await anyio.to_thread.run_sync(_get))

    if not is_request_admin(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to run environment discovery scans."},
            status_code=403,
        )

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    earliest = str(body.get("earliest") or "-7d").strip() or "-7d"
    try:
        max_indexes = max(1, min(int(body.get("max_indexes") or 25), 100))
    except (TypeError, ValueError):
        max_indexes = 25
    try:
        sample_fields = parse_strict_bool(body.get("sample_fields"), field_name="sample_fields", default=True)
        background = parse_strict_bool(body.get("background"), field_name="background", default=False)
        include_splunk = parse_strict_bool(body.get("include_splunk"), field_name="include_splunk", default=True)
        include_s1 = parse_strict_bool(body.get("include_s1"), field_name="include_s1", default=True)
        include_tickets = parse_strict_bool(body.get("include_tickets"), field_name="include_tickets", default=True)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    analyst_id, _ = _active_analyst(runtime, request)
    actor = str(body.get("actor") or analyst_id or "web_env_discovery").strip() or "web_env_discovery"

    def _post() -> tuple[dict[str, Any], int]:
        if background:
            started = runtime.trigger_background_env_discovery(
                force=True,
                actor=actor,
                include_splunk=include_splunk,
                include_s1=include_s1,
            )
            return {
                "ok": True,
                "started": bool(started),
                "env_scan_running": bool(getattr(runtime, "_env_scan_inflight", False) or started),
                "report": redact_web_payload(runtime.learning_manager.get_environment_scan_report()),
            }, 200
        res = runtime.run_environment_discovery_scan(
            earliest=earliest,
            max_indexes=max_indexes,
            sample_fields=sample_fields,
            actor=actor,
            include_splunk=include_splunk,
            include_s1=include_s1,
            include_tickets=include_tickets,
        )
        if not res.get("ok"):
            return dict(redact_web_payload(res)), 409
        safe_res = redact_web_payload(res)
        if isinstance(safe_res, dict):
            safe_res["indexes"] = redact_web_payload(runtime.learning_manager.get_index_sourcetype_map())
            return safe_res, 200
        return {"ok": True, "report": safe_res}, 200

    payload, status = await anyio.to_thread.run_sync(_post)
    return JSONResponse(payload, status_code=status)


async def knowledge_env_map_endpoint(request: Request) -> JSONResponse:
    """Return discovered Splunk index -> sourcetypes/fields mapping and SOC entity profile report."""
    runtime: WebRuntimeState = request.app.state.runtime

    def _run() -> dict[str, Any]:
        return {
            "ok": True,
            "env_scan_running": bool(getattr(runtime, "_env_scan_inflight", False)),
            "indexes": redact_web_payload(runtime.learning_manager.get_index_sourcetype_map()),
            "report": redact_web_payload(runtime.learning_manager.get_environment_scan_report()),
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_cleanup_legacy_endpoint(request: Request) -> JSONResponse:
    """Admin-only cleanup of legacy uninformative takeaway stubs and wildcard index=* fragments."""
    if not is_request_tier2(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to clean up legacy knowledge stubs."},
            status_code=403,
        )
    runtime: WebRuntimeState = request.app.state.runtime
    analyst_id, _ = _active_analyst(runtime, request)

    def _run() -> dict[str, Any]:
        summary = runtime.learning_manager.cleanup_legacy_unhelpful_entries(
            actor=analyst_id or "web-admin"
        )
        return {"ok": True, **dict(redact_web_payload(summary))}

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_tenants_overview_endpoint(request: Request) -> JSONResponse:
    """Return macro and per-tenant knowledge overview across all discovered tenants."""
    runtime: WebRuntimeState = request.app.state.runtime

    def _run() -> dict[str, Any]:
        overview = runtime.learning_manager.get_tenant_knowledge_overview()
        return dict(redact_web_payload(overview))

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_tenants_reconcile_endpoint(request: Request) -> JSONResponse:
    """Map all unmapped/existing knowledge entries back to discovered tenants and strip legacy speculation."""
    if not is_request_admin(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to map/reconcile tenant knowledge."},
            status_code=403,
        )
    runtime: WebRuntimeState = request.app.state.runtime
    if runtime.is_ai_killed():
        return JSONResponse(
            {"ok": False, "error": "Blocked: AI Kill Switch is engaged."},
            status_code=409,
        )
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    try:
        force_recheck = parse_strict_bool(body.get("force_recheck"), field_name="force_recheck", default=False)
        strip_speculation = parse_strict_bool(body.get("strip_speculation"), field_name="strip_speculation", default=True)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    analyst_id, _ = _active_analyst(runtime, request)
    actor = str(body.get("actor") or analyst_id or "tenant_mapper").strip() or "tenant_mapper"

    def _run() -> dict[str, Any]:
        res = runtime.learning_manager.reconcile_tenant_knowledge(
            actor=actor,
            force_recheck=force_recheck,
            strip_speculation=strip_speculation,
        )
        safe = dict(redact_web_payload(res))
        try:
            runtime.sse_bus.publish(
                "env_discovery_updated",
                {"action": "tenant_reconcile", "updated": safe.get("updated", 0)},
            )
        except Exception:
            pass
        return safe

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_reset_endpoint(request: Request) -> JSONResponse:
    """Admin-only full reset of SOC knowledge, revisions, discovered tenants, and in-memory env map."""
    if not is_request_tier2(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to reset all SOC knowledge."},
            status_code=403,
        )
    runtime: WebRuntimeState = request.app.state.runtime
    analyst_id, _ = _active_analyst(runtime, request)

    def _run() -> dict[str, Any]:
        res = runtime.learning_manager.clear_all_knowledge(actor=analyst_id or "web-admin")
        safe = dict(redact_web_payload(res))
        try:
            runtime.sse_bus.publish("env_discovery_updated", {"status": "idle", "reset": True})
            runtime.sse_bus.publish("status", runtime.get_status_payload())
        except Exception:
            pass
        return safe

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_tenant_detail_endpoint(request: Request) -> JSONResponse:
    """Return full discovered profile and all mapped knowledge entries for a single tenant."""
    runtime: WebRuntimeState = request.app.state.runtime
    tenant_id = str(request.path_params.get("tenant_id") or "").strip()
    if not tenant_id:
        return JSONResponse({"ok": False, "error": "tenant_id is required."}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        detail = runtime.learning_manager.get_tenant_detail(tenant_id)
        if detail is None:
            return {"ok": False, "error": f"Tenant not found: {tenant_id}"}, 404
        return dict(redact_web_payload(detail)), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)



async def chat_presence_endpoint(request: Request) -> JSONResponse:
    """Get or update live typing/streaming presence across shared chats."""
    runtime: WebRuntimeState = request.app.state.runtime
    if request.method.upper() == "GET":
        qp = request.query_params
        scope_type = str(qp.get("scope_type") or "").strip().lower() or None
        scope_id = str(qp.get("scope_id") or "").strip() or None
        sub_id = str(qp.get("sub_id") or "").strip() if "sub_id" in qp else None
        viewer_id, _ = _active_analyst(runtime, request)

        def _get() -> tuple[dict[str, Any], int]:
            if scope_type == "freeform" and scope_id:
                try:
                    get_kw = _filter_supported_kwargs(
                        runtime.storage.get_freeform_thread,
                        viewer_id=viewer_id,
                        enforce_access=True,
                        include_messages=False,
                    )
                    t = runtime.storage.get_freeform_thread(scope_id, **get_kw)
                except PermissionError as exc:
                    return {"ok": False, "error": str(exc)}, 403
                if t is None:
                    return {"ok": False, "error": f"Thread not found: {scope_id}"}, 404
            states: list[dict[str, Any]] = []
            try:
                if getattr(runtime, "storage_error", None) is None:
                    states = runtime.storage.list_live_chat_states(
                        scope_type=scope_type, scope_id=scope_id, sub_id=sub_id
                    )
            except Exception:
                states = []
            return {"ok": True, "states": list(redact_web_payload(states))}, 200

        payload, status = await anyio.to_thread.run_sync(_get)
        return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    scope_type = str(body.get("scope_type") or "freeform").strip().lower()
    if scope_type not in ("freeform", "queue"):
        return JSONResponse({"ok": False, "error": "scope_type must be 'freeform' or 'queue'."}, status_code=400)
    scope_id = str(body.get("scope_id") or "").strip()[:255]
    if not scope_id:
        return JSONResponse({"ok": False, "error": "scope_id is required."}, status_code=400)
    sub_id = str(body.get("sub_id") or "").strip()[:128]
    client_id = str(body.get("client_id") or "").strip()[:64]
    raw_kind = str(body.get("kind") or "typing").strip().lower()
    if raw_kind not in ("typing", "stream"):
        return JSONResponse({"ok": False, "error": "kind must be 'typing' or 'stream'."}, status_code=400)
    try:
        typing = parse_strict_bool(body.get("typing"), field_name="typing", default=True)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    actor_id, _ = _active_analyst(runtime, request)

    def _update() -> tuple[dict[str, Any], int]:
        if scope_type == "freeform":
            try:
                get_kw = _filter_supported_kwargs(
                    runtime.storage.get_freeform_thread,
                    viewer_id=actor_id,
                    enforce_access=True,
                    include_messages=False,
                )
                thread = runtime.storage.get_freeform_thread(scope_id, **get_kw)
            except PermissionError as exc:
                return {"ok": False, "error": str(exc)}, 403
            if thread is None:
                return {"ok": False, "error": f"Thread not found: {scope_id}"}, 404

        if getattr(runtime, "storage_error", None) is None:
            if typing:
                if raw_kind == "stream":
                    live_payload: dict[str, Any] = {
                        "question": str(body.get("question") or "").strip()[:4000],
                        "mode": str(body.get("mode") or "full_investigation").strip()[:64],
                        "content": str(body.get("content") or "").strip()[:4000],
                        "tool_calls": [],
                        "status": "running",
                    }
                    ttl = 90.0
                else:
                    live_payload = {"status": "typing"}
                    ttl = 14.0
                runtime.storage.upsert_live_chat_state(
                    scope_type=scope_type,
                    scope_id=scope_id,
                    sub_id=sub_id,
                    actor_id=actor_id,
                    client_id=client_id,
                    kind=raw_kind,
                    payload=live_payload,
                    ttl_seconds=ttl,
                )
            else:
                runtime.storage.clear_live_chat_state(
                    scope_type=scope_type,
                    scope_id=scope_id,
                    sub_id=sub_id,
                    actor_id=actor_id,
                    client_id=client_id,
                    kind=raw_kind,
                )
        states = _publish_live_states(
            runtime, scope_type=scope_type, scope_id=scope_id, sub_id=sub_id
        )
        return {"ok": True, "states": states}, 200

    payload, status = await anyio.to_thread.run_sync(_update)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


def _resolve_ms_auth_context(
    request: Request,
    runtime: WebRuntimeState,
    body: dict[str, Any] | None = None,
    *,
    provider_param: str | None = None,
    account_param: str | None = None,
) -> tuple[dict[str, Any] | None, tuple[dict[str, Any], int] | None]:
    raw_body = body or {}
    raw_prov = str(provider_param or raw_body.get("provider") or "").strip()
    if raw_prov:
        try:
            target_prov = _normalize_llm_provider(raw_prov)
        except ConfigurationError as exc:
            return None, ({"ok": False, "error": str(exc)}, 400)
        if target_prov not in COPILOT_LLM_PROVIDERS:
            return None, (
                {
                    "ok": False,
                    "error": f"Provider '{target_prov}' is not a Microsoft Copilot provider.",
                },
                400,
            )
    else:
        try:
            cur_prov = get_local_llm_config().provider
        except ConfigurationError:
            cur_prov = "copilot_studio"
        target_prov = cur_prov if cur_prov in COPILOT_LLM_PROVIDERS else "copilot_studio"

    override_map = {
        "auth_mode": raw_body.get("auth_mode") or raw_body.get("ms_copilot_auth_mode"),
        "tenant_id": raw_body.get("tenant_id") or raw_body.get("ms_copilot_tenant_id"),
        "client_id": raw_body.get("client_id") or raw_body.get("ms_copilot_client_id"),
        "client_secret": raw_body.get("client_secret") or raw_body.get("ms_copilot_client_secret"),
        "client_cert_path": (
            raw_body.get("client_cert_path") or raw_body.get("ms_copilot_client_cert_path")
        ),
        "oauth_scope": raw_body.get("oauth_scope") or raw_body.get("ms_copilot_oauth_scope"),
        "authority_host": raw_body.get("authority_host") or raw_body.get("ms_copilot_authority_host"),
        "resource": raw_body.get("resource"),
    }
    if str(override_map.get("client_secret") or "").strip() == "********":
        override_map["client_secret"] = None

    has_override = any(v is not None and str(v).strip() != "" for v in override_map.values())
    if has_override and not is_request_admin(request):
        return None, (
            {
                "ok": False,
                "error": "Admin mode is required to override Microsoft Entra ID connection settings.",
            },
            403,
        )

    eff_auth_mode_override = (
        str(override_map["auth_mode"]).strip().lower()
        if override_map["auth_mode"] is not None and str(override_map["auth_mode"]).strip()
        else None
    )
    if eff_auth_mode_override is not None and eff_auth_mode_override not in MS_COPILOT_AUTH_MODES:
        return None, (
            {
                "ok": False,
                "error": f"Unsupported ms_auth_mode '{eff_auth_mode_override}'. Choose from: {', '.join(MS_COPILOT_AUTH_MODES)}",
            },
            400,
        )

    req_account = (
        str(
            account_param
            or raw_body.get("account")
            or raw_body.get("ms_copilot_account")
            or ""
        ).strip()[:256]
        or None
    )

    runtime_verify = runtime._resolve_runtime_verify_ssl_override()
    try:
        cfg = get_local_llm_config(
            provider=target_prov,
            verify_ssl=runtime_verify,
            ms_auth_mode=eff_auth_mode_override,
            ms_tenant_id=(str(override_map["tenant_id"]).strip() if override_map["tenant_id"] else None),
            ms_client_id=(str(override_map["client_id"]).strip() if override_map["client_id"] else None),
            ms_client_secret=(
                str(override_map["client_secret"]).strip() if override_map["client_secret"] else None
            ),
            ms_client_cert_path=(
                str(override_map["client_cert_path"]).strip()
                if override_map["client_cert_path"]
                else None
            ),
            ms_oauth_scope=(
                str(override_map["oauth_scope"]).strip() if override_map["oauth_scope"] else None
            ),
            ms_authority_host=(
                str(override_map["authority_host"]).strip() if override_map["authority_host"] else None
            ),
            ms_account=req_account,
        )
    except ConfigurationError as exc:
        return None, ({"ok": False, "error": str(redact_web_payload(str(exc)))}, 400)

    if override_map["resource"] and str(override_map["resource"]).strip():
        resource = str(override_map["resource"]).strip().rstrip("/")
    else:
        resource = default_resource_for_provider(target_prov, cfg)

    eff_mode = (cfg.ms_auth_mode or "token").strip().lower()
    eff_scope = (
        (cfg.ms_oauth_scope or "").strip()
        or default_oauth_scope_for_resource(resource, auth_mode=eff_mode, provider=target_prov)
    )
    return {
        "provider": target_prov,
        "cfg": cfg,
        "resource": resource,
        "auth_mode": eff_mode,
        "scope": eff_scope,
    }, None


def _ms_auth_status_payload(ctx: dict[str, Any]) -> dict[str, Any]:
    cfg = ctx["cfg"]
    mgr = get_microsoft_auth_manager()
    st = mgr.get_status(
        authority_host=cfg.ms_authority_host,
        tenant_id=cfg.ms_tenant_id,
        client_id=cfg.ms_client_id,
        client_secret=cfg.ms_client_secret,
        client_cert_path=cfg.ms_client_cert_path,
        resource=ctx["resource"],
        scope=ctx["scope"],
        auth_mode=ctx["auth_mode"],
        account=cfg.ms_account,
        provider=ctx["provider"],
    )
    has_bearer = bool((cfg.ms_bearer_token or cfg.api_key or "").strip())
    has_secret = bool((cfg.ms_client_secret or "").strip())
    has_cert = bool((cfg.ms_client_cert_path or "").strip())
    az_available = bool(shutil.which("az"))
    pac_available = bool(shutil.which("pac"))
    mode = ctx["auth_mode"]
    cli_ready = (mode == "az_cli" and az_available) or (mode == "pac_cli" and pac_available)
    signed_in = bool(st.get("signed_in")) or (mode == "token" and has_bearer)
    req_scopes = list(MICROSOFT_REQUIRED_SCOPES_BY_PROVIDER.get(ctx["provider"], ()))
    entra_setup = {
        "provider": ctx["provider"],
        "redirect_uri": "http://localhost",
        "platform_type": "Mobile and desktop applications (Public client/native)",
        "windows_hello_broker": False,
        "required_scopes": req_scopes,
        "resource": ctx["resource"],
    }
    payload = {
        "ok": True,
        "provider": ctx["provider"],
        "auth_mode": st.get("auth_mode") or mode,
        "auth_library": st.get("auth_library") or "msal",
        "msal_version": st.get("msal_version"),
        "persistent_cache": bool(st.get("persistent_cache", True)),
        "allow_broker": False,
        "resource": ctx["resource"],
        "scope": st.get("scope") or ctx["scope"],
        "authority_host": cfg.ms_authority_host,
        "tenant_id": cfg.ms_tenant_id or "",
        "client_id": cfg.ms_client_id or "",
        "has_client_secret": has_secret,
        "has_client_cert": has_cert,
        "has_bearer_token": has_bearer,
        "account": cfg.ms_account or st.get("upn") or "",
        "accounts": st.get("accounts") or [],
        "required_scopes": req_scopes,
        "entra_setup": entra_setup,
        "signed_in": signed_in,
        "upn": st.get("upn"),
        "display_name": st.get("display_name"),
        "expires_at": st.get("expires_at"),
        "expires_in_seconds": st.get("expires_in_seconds", 0),
        "has_refresh_token": bool(st.get("has_refresh_token")),
        "pending_interactive": st.get("pending_interactive"),
        "cli_tools": {"az": az_available, "pac": pac_available},
        "cli_ready": cli_ready,
    }
    redacted = redact_web_payload(payload)
    return dict(redacted) if isinstance(redacted, dict) else payload


async def ai_microsoft_auth_status_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    prov_qp = request.query_params.get("provider")
    acct_qp = request.query_params.get("account")

    def _run() -> tuple[dict[str, Any], int]:
        ctx, err = _resolve_ms_auth_context(
            request,
            runtime,
            provider_param=prov_qp,
            account_param=acct_qp,
        )
        if err is not None or ctx is None:
            return err or ({"ok": False, "error": "Invalid auth context."}, 400)
        return _ms_auth_status_payload(ctx), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def ai_microsoft_auth_interactive_start_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        ctx, err = _resolve_ms_auth_context(request, runtime, body)
        if err is not None or ctx is None:
            return err or ({"ok": False, "error": "Invalid auth context."}, 400)
        cfg = ctx["cfg"]
        mgr = get_microsoft_auth_manager()
        try:
            started = mgr.start_interactive_pkce_flow(
                authority_host=cfg.ms_authority_host,
                tenant_id=cfg.ms_tenant_id,
                client_id=cfg.ms_client_id,
                client_secret=cfg.ms_client_secret,
                client_cert_path=cfg.ms_client_cert_path,
                resource=ctx["resource"],
                scope=ctx["scope"],
                account_hint=cfg.ms_account,
                provider=ctx["provider"],
                verify_ssl=cfg.verify_ssl,
                timeout=max(10.0, float(cfg.timeout)),
                open_browser=False,
                wait=False,
            )
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        out = {
            "ok": True,
            "provider": ctx["provider"],
            "auth_library": "msal",
            "flow_id": started.get("flow_id"),
            "status": started.get("status") or "pending",
            "auth_url": started.get("auth_url"),
            "redirect_uri": started.get("redirect_uri"),
            "expires_in": started.get("expires_in", 300),
            "resource": ctx["resource"],
            "scope": ctx["scope"],
        }
        red = redact_web_payload(out)
        return (dict(red) if isinstance(red, dict) else out), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def ai_microsoft_auth_interactive_poll_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    flow_id = str(request.query_params.get("flow_id") or "").strip()
    if not flow_id:
        return JSONResponse({"ok": False, "error": "flow_id query parameter is required."}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        mgr = get_microsoft_auth_manager()
        polled = mgr.poll_interactive_pkce_flow(flow_id)
        if polled.get("status") == "authenticated":
            runtime.clear_ai_models_cache()
        out = {
            "ok": polled.get("status") not in ("error", "expired", "not_found"),
            **polled,
        }
        red = redact_web_payload(out)
        return (dict(red) if isinstance(red, dict) else out), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def ai_microsoft_auth_interactive_complete_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    flow_id = str(body.get("flow_id") or "").strip()
    raw_code = str(body.get("code") or "").strip()
    redirect_url = str(body.get("redirect_url") or "").strip()
    raw_auth_resp = body.get("auth_response")
    auth_response_map: dict[str, str] | None = (
        {str(k): str(v) for k, v in raw_auth_resp.items() if k is not None and v is not None}
        if isinstance(raw_auth_resp, dict)
        else None
    )
    if not flow_id:
        return JSONResponse({"ok": False, "error": "flow_id is required."}, status_code=400)
    if redirect_url and auth_response_map is None:
        parsed_cb = urlsplit(redirect_url)
        qs_cb = parse_qs(parsed_cb.query)
        extracted = {k: str(vals[0]) for k, vals in qs_cb.items() if vals}
        if extracted:
            auth_response_map = extracted
        if not raw_code:
            raw_code = str(extracted.get("code") or "").strip()
    if not raw_code and not (auth_response_map and ("code" in auth_response_map or "error" in auth_response_map)):
        return JSONResponse(
            {"ok": False, "error": "Provide authorization 'code' or full callback 'redirect_url'."},
            status_code=400,
        )

    def _run() -> tuple[dict[str, Any], int]:
        ctx, err = _resolve_ms_auth_context(request, runtime, body)
        if err is not None:
            return err
        cfg = ctx["cfg"] if ctx is not None else get_local_llm_config()
        mgr = get_microsoft_auth_manager()
        try:
            entry = mgr.complete_interactive_pkce_code(
                flow_id=flow_id,
                code=raw_code or None,
                auth_response=auth_response_map,
                verify_ssl=cfg.verify_ssl,
                timeout=max(10.0, float(cfg.timeout)),
            )
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        runtime.clear_ai_models_cache()
        expires_at = entry.get("expires_at")
        expires_in = entry.get("expires_in_seconds")
        if expires_in is None:
            expires_in = max(0, int(expires_at - time.time())) if isinstance(expires_at, (int, float)) else 0
        out = {
            "ok": True,
            "status": "authenticated",
            "auth_library": "msal",
            "signed_in": True,
            "upn": entry.get("upn"),
            "display_name": entry.get("display_name"),
            "tenant_id": entry.get("tenant_id"),
            "expires_at": expires_at,
            "expires_in_seconds": int(expires_in),
            "resource": entry.get("resource"),
            "scope": entry.get("scope"),
            "accounts": entry.get("accounts") or [],
        }
        red = redact_web_payload(out)
        return (dict(red) if isinstance(red, dict) else out), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def ai_microsoft_auth_device_code_start_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        ctx, err = _resolve_ms_auth_context(request, runtime, body)
        if err is not None or ctx is None:
            return err or ({"ok": False, "error": "Invalid auth context."}, 400)
        cfg = ctx["cfg"]
        mgr = get_microsoft_auth_manager()
        try:
            flow = mgr.start_device_code_flow(
                authority_host=cfg.ms_authority_host,
                tenant_id=cfg.ms_tenant_id,
                client_id=cfg.ms_client_id,
                client_secret=cfg.ms_client_secret,
                client_cert_path=cfg.ms_client_cert_path,
                resource=ctx["resource"],
                scope=ctx["scope"],
                provider=ctx["provider"],
                verify_ssl=cfg.verify_ssl,
                timeout=max(10.0, float(cfg.timeout)),
            )
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        out = {
            "ok": True,
            "provider": ctx["provider"],
            "auth_library": "msal",
            "flow_id": flow.get("flow_id"),
            "user_code": flow.get("user_code"),
            "verification_uri": flow.get("verification_uri"),
            "verification_uri_complete": flow.get("verification_uri_complete"),
            "interval": flow.get("interval", 5),
            "expires_in": flow.get("expires_in", 900),
            "message": flow.get("message", ""),
            "resource": ctx["resource"],
            "scope": ctx["scope"],
        }
        red = redact_web_payload(out)
        return (dict(red) if isinstance(red, dict) else out), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def ai_microsoft_auth_device_code_poll_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    flow_id = str(body.get("flow_id") or "").strip()
    if not flow_id:
        return JSONResponse({"ok": False, "error": "flow_id is required."}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        mgr = get_microsoft_auth_manager()
        try:
            polled = mgr.poll_device_code_flow(flow_id)
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        pstatus = str(polled.get("status") or "")
        if pstatus == "authenticated":
            runtime.clear_ai_models_cache()
        out = {
            "ok": pstatus not in ("error", "expired", "not_found"),
            **polled,
        }
        red = redact_web_payload(out)
        return (dict(red) if isinstance(red, dict) else out), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def ai_microsoft_auth_acquire_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        ctx, err = _resolve_ms_auth_context(request, runtime, body)
        if err is not None or ctx is None:
            return err or ({"ok": False, "error": "Invalid auth context."}, 400)
        cfg = ctx["cfg"]
        resolver = CopilotTokenResolver.from_config(
            cfg,
            resource=ctx["resource"],
            bearer_token=cfg.ms_bearer_token or cfg.api_key,
            provider=ctx["provider"],
        )
        try:
            resolver.get_token(
                force_refresh=bool(parse_strict_bool(body.get("force_refresh")))
                if body.get("force_refresh") is not None
                else False,
                error_cls=RuntimeError,
            )
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        runtime.clear_ai_models_cache()
        status_payload = _ms_auth_status_payload(ctx)
        status_payload["signed_in"] = True
        status_payload["status"] = "authenticated"
        return status_payload, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def ai_microsoft_auth_logout_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    target_account = str(request.query_params.get("account") or "").strip()
    try:
        raw_body = await request.body()
        if raw_body and raw_body.strip():
            parsed = json.loads(raw_body.decode("utf-8"))
            if isinstance(parsed, dict):
                target_account = str(
                    parsed.get("account") or parsed.get("username") or target_account
                ).strip()
    except (ValueError, UnicodeDecodeError):
        pass

    def _run() -> tuple[dict[str, Any], int]:
        mgr = get_microsoft_auth_manager()
        if target_account:
            cleared = mgr.remove_account(target_account)
        else:
            cleared = clear_microsoft_auth_cache()
        clear_cp = getattr(runtime, "clear_copilot_conversations", None)
        if callable(clear_cp):
            clear_cp()
        runtime.clear_ai_models_cache()
        accounts = mgr.list_accounts()
        return {
            "ok": True,
            "cleared": cleared,
            "signed_in": bool(accounts) if target_account else False,
            "accounts": accounts,
        }, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


def _check_run_access_and_title(
    runtime: WebRuntimeState, run: dict[str, Any], viewer_id: str
) -> tuple[bool, str]:
    scope_type = str(run.get("scope_type") or "freeform")
    scope_id = str(run.get("scope_id") or "")
    sub_id = str(run.get("sub_id") or "default") or "default"
    if scope_type == "freeform":
        if scope_id:
            try:
                get_kw = _filter_supported_kwargs(
                    runtime.storage.get_freeform_thread,
                    viewer_id=viewer_id,
                    enforce_access=True,
                    include_messages=False,
                )
                thread = runtime.storage.get_freeform_thread(scope_id, **get_kw)
                if thread is not None:
                    return True, str(thread.get("title") or "AI Threat Hunt")
            except PermissionError:
                return False, ""
            except Exception:
                pass
        owner = str(run.get("actor_id") or "").strip().lower()
        if owner and viewer_id and owner != viewer_id.strip().lower():
            return False, ""
        return True, scope_id or "Free-Form Chat"
    chat_title = "Main Triage Chat" if sub_id == "default" else f"Chat {sub_id[:8]}"
    if scope_id:
        try:
            for c_row in runtime.storage.list_queue_item_chats(scope_id):
                if str(c_row.get("chat_id") or "") == sub_id:
                    chat_title = str(c_row.get("title") or chat_title)
                    break
        except Exception:
            pass
    return True, chat_title


async def ai_runs_list_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    if getattr(runtime, "storage_error", None) is not None:
        return JSONResponse({"ok": False, "error": str(runtime.storage_error)}, status_code=503)

    scope_type = str(request.query_params.get("scope_type") or "").strip().lower() or None
    scope_id = str(request.query_params.get("scope_id") or "").strip() or None
    sub_id = str(request.query_params.get("sub_id") or "").strip() or None
    status_filter = str(request.query_params.get("status") or "").strip().lower() or None
    active_only = str(request.query_params.get("active_only") or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    try:
        recent_s = float(request.query_params.get("include_recent_seconds") or 300.0)
    except ValueError:
        recent_s = 300.0
    try:
        limit = max(1, min(int(request.query_params.get("limit") or 100), 500))
    except ValueError:
        limit = 100
    include_details = str(request.query_params.get("include_details") or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    viewer_id, _ = _active_analyst(runtime, request)

    def _run() -> dict[str, Any]:
        list_kw = _filter_supported_kwargs(
            runtime.storage.list_ai_runs,
            include_details=include_details,
        )
        rows = runtime.storage.list_ai_runs(
            scope_type=scope_type,
            scope_id=scope_id,
            sub_id=sub_id,
            status=status_filter,
            active_only=active_only,
            include_recent_seconds=None if active_only else recent_s,
            limit=limit,
            **list_kw,
        )
        resolve_fn = getattr(runtime.storage, "resolve_ai_run_scopes", None)
        if callable(resolve_fn) and rows:
            scope_res = resolve_fn(rows, viewer_id=viewer_id)
        else:
            scope_res = [_check_run_access_and_title(runtime, row, viewer_id) for row in rows]
        out: list[dict[str, Any]] = []
        active_cnt = 0
        for row, (allowed, title) in zip(rows, scope_res, strict=False):
            if not allowed:
                continue
            item = dict(row)
            item["scope_title"] = title
            if item.get("is_active"):
                active_cnt += 1
            out.append(item)
        safe_runs = redact_web_payload(out)
        return {
            "ok": True,
            "runs": list(safe_runs) if isinstance(safe_runs, list) else [],
            "active_count": active_cnt,
            "server_time": time.time(),
        }

    payload = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, headers={"Cache-Control": "no-store"})


async def ai_run_detail_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    if getattr(runtime, "storage_error", None) is not None:
        return JSONResponse({"ok": False, "error": str(runtime.storage_error)}, status_code=503)
    run_id = str(request.path_params.get("run_id") or "").strip()
    if not run_id:
        return JSONResponse({"ok": False, "error": "run_id is required."}, status_code=400)
    viewer_id, _ = _active_analyst(runtime, request)

    def _run() -> tuple[dict[str, Any], int]:
        row = runtime.storage.get_ai_run(run_id)
        if row is None:
            return {"ok": False, "error": f"AI run not found: {run_id}"}, 404
        allowed, title = _check_run_access_and_title(runtime, row, viewer_id)
        if not allowed:
            return {"ok": False, "error": "Forbidden: private AI run."}, 403
        item = dict(row)
        item["scope_title"] = title
        return {"ok": True, "run": redact_web_payload(item)}, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def ai_run_stop_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    run_id = str(request.path_params.get("run_id") or "").strip()
    if not run_id:
        return JSONResponse({"ok": False, "error": "run_id is required."}, status_code=400)
    viewer_id, _ = _active_analyst(runtime, request)

    def _run() -> tuple[dict[str, Any], int]:
        row = (
            runtime.storage.get_ai_run(run_id)
            if getattr(runtime, "storage_error", None) is None and hasattr(runtime, "storage")
            else None
        )
        if row is not None:
            allowed, title = _check_run_access_and_title(runtime, row, viewer_id)
            if not allowed:
                return {"ok": False, "error": "Forbidden: cannot stop another user's private AI run."}, 403
        else:
            title = ""

        stop_fn = getattr(runtime, "stop_active_ai_run", None)
        stopped_local = bool(callable(stop_fn) and stop_fn(run_id))
        if row is None and not stopped_local:
            return {"ok": False, "error": f"AI run not found: {run_id}"}, 404

        updated_row = row
        if row is not None and str(row.get("status") or "") in ("queued", "running", "cancelling"):
            now = time.time()
            is_stale = (not stopped_local) and (now - float(row.get("updated_at") or 0.0)) > 180.0
            next_status = "cancelled" if is_stale else "cancelling"
            next_phase = "Cleared stale AI run" if is_stale else "Stopping AI run…"
            try:
                updated_row = runtime.storage.upsert_ai_run(
                    run_id=run_id,
                    scope_type=str(row.get("scope_type") or "freeform"),
                    scope_id=str(row.get("scope_id") or ""),
                    sub_id=str(row.get("sub_id") or "default"),
                    status=next_status,
                    phase=next_phase,
                    completed_at=now if is_stale else None,
                )
                if is_stale:
                    clear_fn = getattr(runtime.storage, "clear_live_chat_state", None)
                    if callable(clear_fn):
                        sc_type = str(row.get("scope_type") or "freeform")
                        sc_id = str(row.get("scope_id") or "")
                        sb_id = str(row.get("sub_id") or "") if sc_type == "queue" else ""
                        clear_kw = _filter_supported_kwargs(clear_fn, all_actors=True)
                        if sc_id and clear_fn(scope_type=sc_type, scope_id=sc_id, sub_id=sb_id, **clear_kw):
                            _publish_live_states(runtime, scope_type=sc_type, scope_id=sc_id, sub_id=sb_id)
            except Exception:
                pass
            runtime.sse_bus.publish(
                "ai_run_updated",
                redact_web_payload(
                    {
                        "run_id": run_id,
                        "scope_type": str(row.get("scope_type") or "freeform"),
                        "scope_id": str(row.get("scope_id") or ""),
                        "sub_id": str(row.get("sub_id") or "default"),
                        "status": next_status,
                        "is_active": next_status in ("queued", "running", "cancelling"),
                        "phase": next_phase,
                    }
                ),
            )

        out_row = dict(updated_row) if isinstance(updated_row, dict) else {"run_id": run_id, "status": "cancelling"}
        if title:
            out_row["scope_title"] = title
        return {
            "ok": True,
            "run_id": run_id,
            "stopped_locally": stopped_local,
            "run": redact_web_payload(out_row),
        }, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


AI_ROUTES: list[Route] = [
    Route("/api/ai/microsoft-auth/status", ai_microsoft_auth_status_endpoint, methods=["GET"]),
    Route("/api/ai/microsoft-auth/interactive/start", ai_microsoft_auth_interactive_start_endpoint, methods=["POST"]),
    Route("/api/ai/microsoft-auth/interactive/poll", ai_microsoft_auth_interactive_poll_endpoint, methods=["GET"]),
    Route("/api/ai/microsoft-auth/interactive/complete", ai_microsoft_auth_interactive_complete_endpoint, methods=["POST"]),
    Route("/api/ai/microsoft-auth/device-code/start", ai_microsoft_auth_device_code_start_endpoint, methods=["POST"]),
    Route("/api/ai/microsoft-auth/device-code/poll", ai_microsoft_auth_device_code_poll_endpoint, methods=["POST"]),
    Route("/api/ai/microsoft-auth/acquire", ai_microsoft_auth_acquire_endpoint, methods=["POST"]),
    Route("/api/ai/microsoft-auth/logout", ai_microsoft_auth_logout_endpoint, methods=["POST"]),
    Route("/api/ai/threads", ai_threads_endpoint, methods=["GET", "POST"]),
    Route("/api/ai/threads/{thread_id:str}", ai_thread_detail_endpoint, methods=["GET", "PATCH", "DELETE"]),
    Route("/api/queue/chats", queue_chats_endpoint, methods=["GET", "POST"]),
    Route("/api/queue/chats/{chat_id:str}", queue_chat_detail_endpoint, methods=["PATCH", "DELETE"]),
    Route("/api/chat/presence", chat_presence_endpoint, methods=["GET", "POST"]),
    Route("/api/ai/runs", ai_runs_list_endpoint, methods=["GET"]),
    Route("/api/ai/runs/{run_id:str}/stop", ai_run_stop_endpoint, methods=["POST"]),
    Route("/api/ai/runs/{run_id:str}", ai_run_detail_endpoint, methods=["GET"]),
    Route("/api/ai/chat/stream", ai_chat_stream_endpoint, methods=["POST"]),
    Route("/api/ai/investigate", ai_investigate_endpoint, methods=["POST"]),
    Route("/api/ai/panels", ai_panels_endpoint, methods=["GET"]),
    Route("/api/events/panels", ai_panels_endpoint, methods=["GET"]),
    Route("/api/events", ai_panels_endpoint, methods=["GET"]),
    Route("/api/ai/policy", get_ai_policy_endpoint, methods=["GET"]),
    Route("/api/ai/policy", update_ai_policy_endpoint, methods=["POST", "PATCH"]),
    Route("/api/ai/kill-switch", ai_kill_switch_endpoint, methods=["POST"]),
    Route("/api/ai/models", ai_models_endpoint, methods=["GET"]),
    Route("/api/audit", audit_log_endpoint, methods=["GET"]),
    Route("/api/ai/audit", audit_log_endpoint, methods=["GET"]),
    Route("/api/knowledge", knowledge_list_endpoint, methods=["GET"]),
    Route("/api/learnings", knowledge_list_endpoint, methods=["GET"]),
    Route("/api/knowledge/learn", knowledge_learn_endpoint, methods=["POST"]),
    Route("/api/learnings/learn", knowledge_learn_endpoint, methods=["POST"]),
    Route("/api/knowledge/draft", knowledge_draft_endpoint, methods=["POST"]),
    Route("/api/learnings/draft", knowledge_draft_endpoint, methods=["POST"]),
    Route("/api/knowledge/discover-env", knowledge_discover_env_endpoint, methods=["GET", "POST"]),
    Route("/api/learnings/discover-env", knowledge_discover_env_endpoint, methods=["GET", "POST"]),
    Route("/api/knowledge/env-map", knowledge_env_map_endpoint, methods=["GET"]),
    Route("/api/learnings/env-map", knowledge_env_map_endpoint, methods=["GET"]),
    Route("/api/knowledge/tenants/overview", knowledge_tenants_overview_endpoint, methods=["GET"]),
    Route("/api/learnings/tenants/overview", knowledge_tenants_overview_endpoint, methods=["GET"]),
    Route("/api/knowledge/tenants/reconcile", knowledge_tenants_reconcile_endpoint, methods=["POST"]),
    Route("/api/learnings/tenants/reconcile", knowledge_tenants_reconcile_endpoint, methods=["POST"]),
    Route("/api/knowledge/tenants/{tenant_id:str}", knowledge_tenant_detail_endpoint, methods=["GET"]),
    Route("/api/learnings/tenants/{tenant_id:str}", knowledge_tenant_detail_endpoint, methods=["GET"]),
    Route("/api/knowledge/cleanup-legacy", knowledge_cleanup_legacy_endpoint, methods=["POST"]),
    Route("/api/learnings/cleanup-legacy", knowledge_cleanup_legacy_endpoint, methods=["POST"]),
    Route("/api/knowledge/reset", knowledge_reset_endpoint, methods=["POST"]),
    Route("/api/learnings/reset", knowledge_reset_endpoint, methods=["POST"]),
    Route("/api/knowledge/scan", knowledge_scan_endpoint, methods=["POST"]),
    Route("/api/learnings/scan", knowledge_scan_endpoint, methods=["POST"]),
    Route("/api/knowledge/reload-base", knowledge_reload_base_endpoint, methods=["POST"]),
    Route("/api/learnings/reload-base", knowledge_reload_base_endpoint, methods=["POST"]),
    Route("/api/knowledge/snapshot-preview", knowledge_snapshot_preview_endpoint, methods=["GET", "POST"]),
    Route("/api/learnings/snapshot-preview", knowledge_snapshot_preview_endpoint, methods=["GET", "POST"]),
    Route("/api/knowledge/simulate-retrieval", knowledge_simulate_retrieval_endpoint, methods=["POST"]),
    Route("/api/learnings/simulate-retrieval", knowledge_simulate_retrieval_endpoint, methods=["POST"]),
    Route("/api/knowledge/{entry_id}/approve", knowledge_approve_endpoint, methods=["POST"]),
    Route("/api/learnings/{entry_id}/approve", knowledge_approve_endpoint, methods=["POST"]),
    Route("/api/knowledge/{entry_id}/pin", knowledge_pin_endpoint, methods=["POST"]),
    Route("/api/learnings/{entry_id}/pin", knowledge_pin_endpoint, methods=["POST"]),
    Route("/api/knowledge/{entry_id}/rollback", knowledge_rollback_endpoint, methods=["POST"]),
    Route("/api/learnings/{entry_id}/rollback", knowledge_rollback_endpoint, methods=["POST"]),
    Route("/api/knowledge/{entry_id}/edit", knowledge_edit_endpoint, methods=["POST", "PATCH"]),
    Route("/api/learnings/{entry_id}/edit", knowledge_edit_endpoint, methods=["POST", "PATCH"]),
    Route("/api/knowledge/{entry_id}/revisions", knowledge_revisions_endpoint, methods=["GET"]),
    Route("/api/learnings/{entry_id}/revisions", knowledge_revisions_endpoint, methods=["GET"]),
    Route("/api/knowledge/{entry_id}", knowledge_delete_endpoint, methods=["DELETE"]),
    Route("/api/learnings/{entry_id}", knowledge_delete_endpoint, methods=["DELETE"]),
]
