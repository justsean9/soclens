"""Persistent cross-tab _LiveAIRunTracker and active AI run management endpoints."""

from __future__ import annotations

import asyncio
import contextvars
import threading
import time
from collections.abc import (
    Mapping,
    Sequence,
)
from typing import Any

import anyio
from starlette.requests import Request

from soclens.copilot_runtime import needs_thinking_step_separator
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    StreamingSecretRedactor,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState

from .common import (
    _active_analyst,
    _filter_supported_kwargs,
    _publish_live_states,
)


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
        self.last_live_db_flush_mono = 0.0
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
            do_live_broadcast = bool(self.live_scope_id) and (
                force_live or (now_mono - self.last_live_flush_mono) >= 0.25
            )
            do_live_db = bool(self.live_scope_id) and (
                force_live or (now_mono - self.last_live_db_flush_mono) >= 1.0
            )
            do_run = force_run or (now_mono - self.last_run_flush_mono) >= 2.0
            if not do_live_broadcast and not do_live_db and not do_run:
                return
            if do_live_broadcast:
                self.last_live_flush_mono = now_mono
            if do_live_db:
                self.last_live_db_flush_mono = now_mono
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
        if do_live_db or do_live_broadcast:
            sub_arg = self.sub_id if self.scope_type == "queue" else ""
            live_payload = {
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
            }
            if do_live_db and storage_ok:
                try:
                    upsert_live = getattr(self.runtime.storage, "upsert_live_chat_state", None)
                    if callable(upsert_live):
                        live_kw = _filter_supported_kwargs(upsert_live, profile_name=self.profile_name)
                        upsert_live(
                            scope_type=self.scope_type,
                            scope_id=self.live_scope_id,
                            sub_id=sub_arg,
                            actor_id=self.actor_id,
                            client_id=self.client_id,
                            kind="stream",
                            payload=live_payload,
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
                        do_live_broadcast = False
                except Exception:
                    pass
            if do_live_broadcast:
                try:
                    self.runtime.sse_bus.publish(
                        "chat_live_state",
                        {
                            "profile_name": self.profile_name,
                            "scope_type": self.scope_type,
                            "scope_id": self.live_scope_id,
                            "sub_id": sub_arg,
                            "states": [
                                {
                                    "scope_type": self.scope_type,
                                    "scope_id": self.live_scope_id,
                                    "sub_id": sub_arg,
                                    "actor_id": self.actor_id,
                                    "client_id": self.client_id,
                                    "kind": "stream",
                                    "payload": live_payload,
                                    "updated_at": time.time(),
                                }
                            ],
                        },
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
            return [joined]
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
            eff_status = str((updated_row or {}).get("status") or next_status)
            eff_phase = str((updated_row or {}).get("phase") or next_phase)
            runtime.sse_bus.publish(
                "ai_run_updated",
                redact_web_payload(
                    {
                        "run_id": run_id,
                        "scope_type": str(row.get("scope_type") or "freeform"),
                        "scope_id": str(row.get("scope_id") or ""),
                        "sub_id": str(row.get("sub_id") or "default"),
                        "status": eff_status,
                        "is_active": eff_status in ("queued", "running", "cancelling"),
                        "phase": eff_phase,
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
