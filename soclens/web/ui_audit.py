"""UI and API analyst/admin audit logging middleware and ingestion endpoint."""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs

import anyio
from starlette.requests import Request
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from soclens.agent.audit import (
    UI_AUDIT_EVENT_TYPES,
    AuditEntry,
    AuditEventType,
    redact_sensitive_data,
)
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import WebSession, redact_web_payload

logger = logging.getLogger("soclens.web.ui_audit")

_SKIP_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "/api/audit/ui",
        "/api/status",
        "/api/logs",
        "/api/audit",
        "/api/ai/audit",
        "/api/events/stream",
        "/api/auth/session",
    }
)

_AUDITED_GET_PREFIXES: tuple[str, ...] = (
    "/api/queue/detail",
    "/api/admin/",
)

_AUTH_PATHS: frozenset[str] = frozenset(
    {
        "/api/auth/exchange",
        "/api/settings/unlock",
        "/api/settings/lock",
    }
)

_MAX_BATCH_EVENTS = 50


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_str(val: Any, max_len: int = 256) -> str:
    if val is None:
        return ""
    return str(val).strip()[:max_len]


def _should_audit_api_request(method: str, path: str, query_str: str) -> bool:
    if not path.startswith("/api/"):
        return False
    if path in _SKIP_EXACT_PATHS or path.startswith("/api/alerts/image/"):
        return False
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        return True
    if method == "GET":
        if path == "/api/logs/forensic":
            qs = parse_qs(query_str, keep_blank_values=False)
            fmt = (qs.get("format") or [""])[0].strip().lower()
            return fmt in ("jsonl", "ocsf")
        return any(path.startswith(prefix) for prefix in _AUDITED_GET_PREFIXES)
    return False


def record_ui_audit_entry(
    runtime: Any,
    *,
    event_type: AuditEventType = "ui_action",
    tool_name: str,
    reason: str = "",
    event_key: str = "",
    run_id: str = "",
    mode: str = "analyst",
    allowed: bool | None = True,
    payload: Mapping[str, Any] | None = None,
    provider: str = "web_ui",
    analyst_id: str = "",
) -> AuditEntry | None:
    """Persist a UI/API audit entry to ``runtime.ai_audit_store`` (Postgres/SQLite/JSONL)."""
    audit_store = getattr(runtime, "ai_audit_store", None)
    if audit_store is None:
        return None
    clean_payload = redact_sensitive_data(dict(payload or {}))
    if not isinstance(clean_payload, dict):
        clean_payload = {}
    entry = AuditEntry(
        entry_id=f"ui-{uuid.uuid4().hex[:14]}",
        timestamp=_utc_now_iso(),
        run_id=_safe_str(run_id, 128),
        event_key=_safe_str(event_key, 512),
        provider=_safe_str(provider, 64) or "web_ui",
        mode=_safe_str(mode, 64) or "analyst",
        event_type=event_type,
        tool_name=_safe_str(tool_name, 128),
        allowed=allowed,
        reason=_safe_str(reason, 1000),
        payload=clean_payload,
        analyst_id=_safe_str(analyst_id, 128),
    )
    try:
        return audit_store.append(entry)
    except Exception as exc:
        logger.debug("Failed to persist UI audit entry %s: %s", tool_name, exc)
        return None


class UIAuditMiddleware:
    """Pure ASGI middleware that records mutating and high-value API actions to ``AuditLogStore``."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method") or "GET").upper()
        path = str(scope.get("path") or "/")
        raw_qs = scope.get("query_string") or b""
        query_str = raw_qs.decode("latin-1") if isinstance(raw_qs, (bytes, bytearray)) else str(raw_qs)

        if not _should_audit_api_request(method, path, query_str):
            await self.app(scope, receive, send)
            return

        t0 = time.monotonic()
        status_code = 500

        async def _send_wrapper(message: Message) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status") or 200)
            await send(message)

        try:
            await self.app(scope, receive, _send_wrapper)
        finally:
            duration_ms = round((time.monotonic() - t0) * 1000.0, 2)
            app_obj = scope.get("app")
            runtime = getattr(getattr(app_obj, "state", None), "runtime", None)
            if runtime is not None:
                state_map = scope.get("state")
                web_session = state_map.get("web_session") if isinstance(state_map, Mapping) else None
                session_id = getattr(web_session, "session_id", "") if web_session is not None else ""
                admin_enabled = bool(getattr(runtime, "admin_enabled", False))
                mode = "admin" if (path.startswith("/api/admin") or admin_enabled) else "analyst"
                ev_type: AuditEventType = "auth_event" if path in _AUTH_PATHS else "ui_action"
                qs_parsed = parse_qs(query_str, keep_blank_values=False) if query_str else {}
                event_key = ""
                if "event_key" in qs_parsed and qs_parsed["event_key"]:
                    event_key = str(qs_parsed["event_key"][0])
                allowed = status_code < 400
                reason = f"{method} {path} -> HTTP {status_code} ({duration_ms}ms)"
                payload: dict[str, Any] = {
                    "source": "web_api_middleware",
                    "method": method,
                    "path": path,
                    "query": redact_web_payload(qs_parsed),
                    "status_code": status_code,
                    "duration_ms": duration_ms,
                    "admin_enabled": admin_enabled,
                    "session_id": session_id[:16] if session_id else "",
                }
                try:
                    audit_store = getattr(runtime, "ai_audit_store", None)
                    if audit_store is not None and callable(getattr(audit_store, "enqueue_async", None)):
                        audit_store.enqueue_async(
                            AuditEntry(
                                entry_id=f"ui-{uuid.uuid4().hex[:14]}",
                                timestamp=_utc_now_iso(),
                                run_id="",
                                event_key=_safe_str(event_key, 512),
                                provider="web_api",
                                mode=_safe_str(mode, 64) or "analyst",
                                event_type=ev_type,
                                tool_name=_safe_str(f"{method} {path}", 128),
                                allowed=allowed,
                                reason=_safe_str(reason, 1000),
                                payload=payload,
                                analyst_id="",
                            )
                        )
                    else:
                        await anyio.to_thread.run_sync(
                            lambda: record_ui_audit_entry(
                                runtime,
                                event_type=ev_type,
                                tool_name=f"{method} {path}",
                                reason=reason,
                                event_key=event_key,
                                mode=mode,
                                allowed=allowed,
                                payload=payload,
                                provider="web_api",
                            )
                        )
                except Exception as exc:
                    logger.debug("UI audit middleware background write skipped: %s", exc)


async def ui_audit_ingest_endpoint(request: Request) -> JSONResponse:
    """Ingest granular analyst/admin UI click, navigation, filter, and action telemetry."""
    runtime = request.app.state.runtime
    try:
        raw = await request.body()
        body = json.loads(raw.decode("utf-8")) if raw and raw.strip() else {}
    except (UnicodeDecodeError, ValueError) as exc:
        return JSONResponse({"ok": False, "error": f"Invalid JSON payload: {exc}"}, status_code=400)

    if not isinstance(body, dict):
        return JSONResponse({"ok": False, "error": "JSON body must be an object."}, status_code=400)

    raw_events = body.get("events")
    if isinstance(raw_events, list):
        events_list = [e for e in raw_events[:_MAX_BATCH_EVENTS] if isinstance(e, Mapping)]
    else:
        events_list = [body]

    session: WebSession | None = getattr(request.state, "web_session", None)
    session_id = session.session_id[:16] if session is not None else ""
    admin_enabled = bool(getattr(runtime, "admin_enabled", False))

    def _persist_batch() -> list[str]:
        audit_store = getattr(runtime, "ai_audit_store", None)
        if audit_store is None:
            return []
        entries_to_write: list[AuditEntry] = []
        now_ts = _utc_now_iso()
        for ev in events_list:
            raw_type = _safe_str(ev.get("event_type") or "ui_click", 64).lower()
            ev_type: AuditEventType = (
                raw_type if raw_type in UI_AUDIT_EVENT_TYPES else "ui_click"  # type: ignore[assignment]
            )
            view = _safe_str(ev.get("view") or "", 64)
            section = _safe_str(ev.get("section") or "", 128)
            action = _safe_str(ev.get("action") or raw_type, 128)
            element_id = _safe_str(ev.get("element_id") or "", 128)
            button_text = _safe_str(ev.get("button_text") or "", 160)
            event_key = _safe_str(ev.get("event_key") or "", 512)
            run_id = _safe_str(ev.get("run_id") or "", 128)
            allowed_raw = ev.get("allowed")
            allowed = allowed_raw if isinstance(allowed_raw, bool) else True

            tool_name = _safe_str(
                ev.get("tool_name") or element_id or action or view or ev_type,
                128,
            )
            target_label = button_text or element_id or action
            prefix = f"[{view}] " if view else ""
            reason = _safe_str(
                ev.get("reason") or f"{prefix}{action}: {target_label}".strip(": "),
                1000,
            )

            mode = _safe_str(ev.get("mode") or "", 64) or (
                "admin" if (view == "admin" or admin_enabled) else "analyst"
            )

            raw_details = ev.get("details")
            extra_details: Mapping[Any, Any] = raw_details if isinstance(raw_details, Mapping) else {}
            payload = redact_web_payload(
                {
                    "source": "web_ui_telemetry",
                    "view": view,
                    "section": section,
                    "action": action,
                    "element_id": element_id,
                    "tag": _safe_str(ev.get("tag") or "", 32),
                    "button_text": button_text,
                    "value": ev.get("value"),
                    "dataset": ev.get("dataset") if isinstance(ev.get("dataset"), Mapping) else {},
                    "client_ts": _safe_str(ev.get("client_ts") or "", 64),
                    "session_id": session_id,
                    "admin_enabled": admin_enabled,
                    "details": dict(extra_details),
                }
            )
            clean_payload = redact_sensitive_data(dict(payload) if isinstance(payload, Mapping) else {})
            if not isinstance(clean_payload, dict):
                clean_payload = {}
            entries_to_write.append(
                AuditEntry(
                    entry_id=f"ui-{uuid.uuid4().hex[:14]}",
                    timestamp=now_ts,
                    run_id=run_id,
                    event_key=event_key,
                    provider="web_ui",
                    mode=mode,
                    event_type=ev_type,
                    tool_name=tool_name,
                    allowed=allowed,
                    reason=reason,
                    payload=clean_payload,
                )
            )
        if not entries_to_write:
            return []
        try:
            append_many_fn = getattr(audit_store, "append_many", None)
            if callable(append_many_fn):
                stored_entries = append_many_fn(entries_to_write)
            else:
                stored_entries = [audit_store.append(e) for e in entries_to_write]
            return [e.entry_id for e in stored_entries if e is not None]
        except Exception as exc:
            logger.debug("Failed to persist UI audit batch: %s", exc)
            return []

    recorded_ids = await anyio.to_thread.run_sync(_persist_batch)
    return JSONResponse(
        {"ok": True, "recorded": len(recorded_ids), "entry_ids": recorded_ids},
        headers={"Cache-Control": "no-store"},
    )


UI_AUDIT_ROUTES: list[Route] = [
    Route("/api/audit/ui", ui_audit_ingest_endpoint, methods=["POST"]),
]

__all__ = [
    "UI_AUDIT_ROUTES",
    "UIAuditMiddleware",
    "record_ui_audit_entry",
    "ui_audit_ingest_endpoint",
]
