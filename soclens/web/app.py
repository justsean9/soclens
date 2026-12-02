"""Starlette ASGI application factory for the standalone SOCLens Web UI."""

from __future__ import annotations

import contextlib
import json
import mimetypes
import re
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import anyio
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, Response
from starlette.routing import Route

from soclens import __version__
from soclens.agent.audit import UI_AUDIT_EVENT_TYPES
from soclens.events.ocsf import api_error_to_ocsf, http_wire_to_ocsf, runtime_log_to_ocsf
from soclens.platform.logging_bridge import (
    LOG_LEVEL_OPTIONS,
    LOG_SOURCE_OPTIONS,
    source_matches_filter,
)
from soclens.platform.perf import compile_fast_regex, fast_json_loads
from soclens.web.api_admin import ADMIN_ROUTES
from soclens.web.api_ai import AI_ROUTES
from soclens.web.api_mock import MOCK_ROUTES
from soclens.web.api_settings import SETTINGS_ROUTES
from soclens.web.api_workbenches import WORKBENCH_ROUTES
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.schemas import (
    AlertsQueryRequest,
    AuthExchangeRequest,
    LogsQueryRequest,
    SchemaValidationError,
    WorkspaceLayoutUpdateRequest,
)
from soclens.web.security import (
    SecurityMiddleware,
    WebSession,
    build_session_cookie_header,
    get_request_user_context,
    is_request_admin,
    is_request_tier2,
    redact_web_payload,
)
from soclens.web.sse import create_events_stream_response
from soclens.web.state import WebRuntimeState
from soclens.web.ui_audit import UI_AUDIT_ROUTES, UIAuditMiddleware


def _resolve_static_dir() -> Path:
    local = Path(__file__).resolve().parent / "static"
    if local.is_dir():
        return local
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidate = Path(str(meipass)) / "soclens" / "web" / "static"
        if candidate.is_dir():
            return candidate
    return local


STATIC_DIR = _resolve_static_dir()
_RESOLVED_STATIC_DIR = STATIC_DIR.resolve()
_STATIC_ETAG_CACHE: dict[tuple[str, int, int], str] = {}
_IMAGE_KEY_RE = compile_fast_regex(r"^[A-Za-z0-9.:_-]+$")


async def _parse_json_body(request: Request) -> dict[str, Any]:
    raw = await request.body()
    if not raw or not raw.strip():
        return {}
    try:
        parsed = fast_json_loads(raw)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid JSON payload: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("JSON request body must be an object.")
    return parsed


async def index_endpoint(request: Request) -> Response:
    index_path = (STATIC_DIR / "index.html").resolve()
    if not index_path.is_file():
        return HTMLResponse("<h1>SOCLens Web UI assets missing</h1>", status_code=404)
    return FileResponse(
        index_path,
        media_type="text/html; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )


async def healthz_endpoint(request: Request) -> JSONResponse:
    """Loopback readiness probe for container orchestrators and local process supervisors."""
    runtime: WebRuntimeState = request.app.state.runtime
    shutting_down = runtime.shutdown_event.is_set()
    storage_ok = runtime.storage_error is None
    ready = (not shutting_down) and storage_ok
    from soclens.storage_repos.migrations import SCHEMA_VERSION

    payload: dict[str, Any] = {
        "ok": ready,
        "ready": ready,
        "status": "shutting_down" if shutting_down else ("ready" if storage_ok else "degraded"),
        "storage_ok": storage_ok,
        "storage_dialect": runtime.storage.dialect,
        "schema_version": SCHEMA_VERSION,
        "version": __version__,
    }
    if runtime.storage_error is not None:
        payload["storage_error"] = str(redact_web_payload(str(runtime.storage_error)))
    return JSONResponse(
        payload,
        status_code=200 if ready else 503,
        headers={"Cache-Control": "no-store"},
    )


async def doctor_endpoint(request: Request) -> JSONResponse:
    """Return structured diagnostic report (DB, encryption, providers, cache, runtime)."""
    runtime: WebRuntimeState = request.app.state.runtime
    from soclens.ops.doctor import run_doctor_checks

    report = await anyio.to_thread.run_sync(
        lambda: run_doctor_checks(
            workspace_dir=runtime.workspace_dir,
            storage=runtime.storage if runtime.storage_error is None else None,
            runtime=runtime,
        )
    )
    return JSONResponse(
        dict(redact_web_payload(report)),
        headers={"Cache-Control": "no-store"},
    )


async def integrations_endpoint(request: Request) -> JSONResponse:
    """Return registered SIEM/EDR/TI connectors and AI provider plugins."""
    from soclens.ai_providers import list_ai_providers
    from soclens.integrations import list_connectors

    def _collect() -> dict[str, Any]:
        connectors = [c.metadata_dict() for c in list_connectors()]
        ai_providers = [p.metadata_dict() for p in list_ai_providers()]
        return {
            "ok": True,
            "connectors": connectors,
            "ai_providers": ai_providers,
        }

    data = await anyio.to_thread.run_sync(_collect)
    return JSONResponse(
        dict(redact_web_payload(data)),
        headers={"Cache-Control": "no-store"},
    )


async def integration_action_endpoint(request: Request) -> JSONResponse:
    """Unified action dispatcher for pluggable EDR/SIEM/TI connectors."""
    runtime: WebRuntimeState = request.app.state.runtime
    connector_id = str(request.path_params.get("connector_id") or "").strip().lower()
    from soclens.integrations import get_connector

    connector = get_connector(connector_id)
    if connector is None:
        return JSONResponse(
            {"ok": False, "error": f"Unknown connector '{connector_id}'."},
            status_code=404,
        )
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    action = str(body.get("action") or "").strip().lower()
    native_id = str(body.get("native_id") or "").strip()
    instance_id = str(body.get("instance_id") or "primary").strip() or "primary"
    dry_run = bool(runtime.dry_run or body.get("dry_run", False))

    def _exec() -> tuple[int, dict[str, Any]]:
        try:
            if action == "health_check":
                return 200, {"ok": True, **connector.health_check().to_dict()}
            if action == "fetch_findings":
                tf = str(body.get("timeframe") or "last_24h")
                lim = max(1, min(500, int(body.get("limit") or 100)))
                rows = [f.to_queue_row() for f in connector.fetch_findings(timeframe=tf, limit=lim, instance_id=instance_id)]
                return 200, {"ok": True, "connector_id": connector.connector_id, "items": rows, "count": len(rows)}
            if action == "fetch_detail":
                if not native_id:
                    return 400, {"ok": False, "error": "native_id is required."}
                return 200, {"ok": True, "detail": connector.fetch_finding_detail(native_id, instance_id=instance_id)}
            if action == "add_note":
                note = str(body.get("note") or "").strip()
                if not native_id or not note:
                    return 400, {"ok": False, "error": "native_id and note are required."}
                res = connector.add_note(native_id, note, title=str(body.get("title") or ""), instance_id=instance_id, dry_run=dry_run)
                return 200, {"ok": True, "result": res}
            if action == "assign":
                assignee = str(body.get("assignee") or "").strip()
                if not native_id or not assignee:
                    return 400, {"ok": False, "error": "native_id and assignee are required."}
                res = connector.assign_finding(native_id, assignee, instance_id=instance_id, dry_run=dry_run)
                return 200, {"ok": True, "result": res}
            if action == "close":
                status_val = str(body.get("status") or "").strip()
                if not native_id or not status_val:
                    return 400, {"ok": False, "error": "native_id and status are required."}
                extra = body.get("extra") if isinstance(body.get("extra"), dict) else None
                res = connector.close_finding(
                    native_id,
                    status=status_val,
                    verdict=str(body.get("verdict") or ""),
                    note=str(body.get("note") or ""),
                    extra=extra,
                    instance_id=instance_id,
                    dry_run=dry_run,
                )
                return 200, {"ok": True, "result": res}
            return 400, {"ok": False, "error": f"Unsupported connector action '{action}'."}
        except NotImplementedError as exc:
            return 501, {"ok": False, "error": str(exc)}

    code, resp_obj = await anyio.to_thread.run_sync(_exec)
    return JSONResponse(
        dict(redact_web_payload(resp_obj)),
        status_code=code,
        headers={"Cache-Control": "no-store"},
    )


async def static_file_endpoint(request: Request) -> Response:
    raw_path = str(request.path_params.get("path") or "")
    decoded = unquote(raw_path)
    if (
        not decoded
        or "\x00" in decoded
        or "\\" in decoded
        or decoded.startswith("/")
        or ".." in Path(decoded).parts
    ):
        return JSONResponse({"ok": False, "error": "Invalid static asset path."}, status_code=403)

    static_root = _RESOLVED_STATIC_DIR
    candidate = (static_root / decoded).resolve()
    if not candidate.is_relative_to(static_root):
        return JSONResponse({"ok": False, "error": "Path traversal denied."}, status_code=403)
    if not candidate.is_file():
        return JSONResponse({"ok": False, "error": "Static asset not found."}, status_code=404)

    stat = candidate.stat()
    cache_key = (decoded, stat.st_mtime_ns, stat.st_size)
    etag = _STATIC_ETAG_CACHE.get(cache_key)
    if etag is None:
        etag = f'"{stat.st_mtime_ns:x}-{stat.st_size:x}"'
        if len(_STATIC_ETAG_CACHE) > 512:
            _STATIC_ETAG_CACHE.clear()
        _STATIC_ETAG_CACHE[cache_key] = etag

    if_none_match = request.headers.get("if-none-match")
    if if_none_match:
        candidates = [tag.strip() for tag in if_none_match.split(",")]
        if "*" in candidates or etag in candidates or f"W/{etag}" in candidates:
            return Response(
                status_code=304,
                headers={"ETag": etag, "Cache-Control": "no-cache"},
            )

    media_type, _ = mimetypes.guess_type(str(candidate))
    if candidate.suffix.lower() == ".js":
        media_type = "application/javascript; charset=utf-8"
    elif candidate.suffix.lower() == ".css":
        media_type = "text/css; charset=utf-8"
    elif candidate.suffix.lower() == ".html":
        media_type = "text/html; charset=utf-8"
    elif media_type is None:
        media_type = "application/octet-stream"

    return FileResponse(
        candidate,
        media_type=media_type,
        headers={"ETag": etag, "Cache-Control": "no-cache"},
    )


async def auth_exchange_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    client_host = str(getattr(request.client, "host", None) or "local")
    allowed_rl, retry_after = runtime.auth_manager.rate_limiter.check("auth_exchange", client_host)
    if not allowed_rl:
        wait_int = max(1, int(retry_after + 0.999))
        return JSONResponse(
            {
                "ok": False,
                "error": f"Too many failed token exchange attempts. Retry in {wait_int}s.",
                "retry_after": wait_int,
            },
            status_code=429,
            headers={"Cache-Control": "no-store", "Retry-After": str(wait_int)},
        )
    try:
        body = await _parse_json_body(request)
        req_schema = AuthExchangeRequest.from_payload(body)
    except (ValueError, SchemaValidationError) as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    token = req_schema.token
    session = runtime.auth_manager.exchange_token(token)
    if session is None:
        _fails, lock_s = runtime.auth_manager.rate_limiter.record_failure("auth_exchange", client_host)
        if lock_s > 0:
            wait_int = max(1, int(lock_s + 0.999))
            return JSONResponse(
                {
                    "ok": False,
                    "error": f"Too many failed token exchange attempts. Retry in {wait_int}s.",
                    "retry_after": wait_int,
                },
                status_code=429,
                headers={"Cache-Control": "no-store", "Retry-After": str(wait_int)},
            )
        return JSONResponse(
            {"ok": False, "error": "Invalid or missing bootstrap token."},
            status_code=401,
            headers={"Cache-Control": "no-store"},
        )

    runtime.auth_manager.rate_limiter.record_success("auth_exchange", client_host)
    response = JSONResponse(
        {
            "ok": True,
            "csrf_token": session.csrf_token,
            "admin_enabled": runtime.admin_enabled,
            "version": __version__,
        },
        status_code=200,
        headers={"Cache-Control": "no-store"},
    )
    response.headers.append("Set-Cookie", build_session_cookie_header(session.session_id))
    return response


async def auth_session_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    session: WebSession | None = getattr(request.state, "web_session", None)
    if session is None:
        return JSONResponse({"ok": False, "error": "No active session."}, status_code=401)
    sess_uid, user_unlocked, _dek = get_request_user_context(request)
    return JSONResponse(
        {
            "ok": True,
            "csrf_token": session.csrf_token,
            "admin_enabled": is_request_admin(request),
            "tier2_enabled": is_request_tier2(request),
            "user_unlocked": user_unlocked,
            "user_analyst_id": sess_uid,
            "runtime_user_unlocked": runtime.is_user_session_unlocked(),
            "runtime_user_analyst_id": runtime.get_active_user_analyst_id(),
            "personal_credentials_active": runtime.get_personal_credentials_summary(),
            "cli_admin_flag": runtime.admin_enabled,
            "version": __version__,
        },
        headers={"Cache-Control": "no-store"},
    )


async def status_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    sess_uid, user_unlocked, _dek = get_request_user_context(request)
    payload = await anyio.to_thread.run_sync(
        lambda: runtime.get_status_payload(
            request_analyst_id=sess_uid or None,
            user_unlocked_override=user_unlocked,
        )
    )
    payload["admin_enabled"] = is_request_admin(request)
    payload["tier2_enabled"] = is_request_tier2(request)
    payload["user_unlocked"] = user_unlocked
    payload["user_analyst_id"] = sess_uid
    payload["cli_admin_flag"] = runtime.admin_enabled
    return JSONResponse(payload, headers={"Cache-Control": "no-store"})


async def branding_endpoint(request: Request) -> JSONResponse:
    """Return the active DB-backed interface branding configuration."""
    runtime: WebRuntimeState = request.app.state.runtime

    def _run() -> dict[str, Any]:
        from soclens.storage_repos import normalize_ui_branding

        if runtime.storage_error is not None:
            branding = normalize_ui_branding(None)
        else:
            try:
                branding = runtime.storage.get_ui_branding()
            except Exception:
                branding = normalize_ui_branding(None)
        return {
            "ok": True,
            "branding": branding,
            "profile_name": runtime.storage.config.profile_name,
            "storage_dialect": runtime.storage.dialect,
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run), headers={"Cache-Control": "no-store"})


async def ui_prefs_endpoint(request: Request) -> JSONResponse:
    """Read or update per-system local UI preferences stored in workspace_dir."""
    runtime: WebRuntimeState = request.app.state.runtime
    if request.method.upper() == "GET":
        prefs = await anyio.to_thread.run_sync(runtime.get_local_ui_prefs)
        return JSONResponse(
            {"ok": True, "instance_id": runtime._instance_id, "ui_prefs": prefs},
            headers={"Cache-Control": "no-store"},
        )
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    saved = await anyio.to_thread.run_sync(lambda: runtime.save_local_ui_prefs(body))
    return JSONResponse(
        {"ok": True, "instance_id": runtime._instance_id, "ui_prefs": saved},
        headers={"Cache-Control": "no-store"},
    )


async def shutdown_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    await anyio.to_thread.run_sync(runtime.request_shutdown)
    return JSONResponse(
        {"ok": True, "shutting_down": True},
        status_code=200,
        headers={"Cache-Control": "no-store"},
    )


async def events_stream_endpoint(request: Request) -> Response:
    runtime: WebRuntimeState = request.app.state.runtime
    return create_events_stream_response(request, runtime)


async def alerts_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        aq = AlertsQueryRequest.from_query(request.query_params)
    except SchemaValidationError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    source = aq.source
    q = aq.q

    def _run() -> dict[str, Any]:
        entry = runtime.alert_cache.get(source)
        items: list[dict[str, Any]] = []
        fetched_at: float | None = None
        age_label = "not cached"
        meta: dict[str, Any] = {}
        if entry is not None:
            fetched_at = entry.fetched_at
            age_label = entry.age_label()
            meta = dict(entry.meta)
            items = entry.filter_items(q) if q else [dict(x) for x in entry.items]
        if q and not items:
            items = runtime.storage.search_alerts_history(q, source=source or None, limit=100)
        return dict(
            redact_web_payload(
                {
                    "ok": True,
                    "source": source,
                    "items": items,
                    "count": len(items),
                    "fetched_at": fetched_at,
                    "age_label": age_label,
                    "meta": meta,
                }
            )
        )

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def alert_image_endpoint(request: Request) -> Response:
    runtime: WebRuntimeState = request.app.state.runtime
    image_key = str(request.path_params.get("image_key") or "").strip()
    if (
        not image_key
        or ".." in image_key
        or not _IMAGE_KEY_RE.fullmatch(image_key)
    ):
        return JSONResponse({"ok": False, "error": "Invalid image key."}, status_code=404)

    def _load() -> bytes | None:
        raw = runtime.alert_cache.get_image_bytes(image_key)
        if raw:
            return raw
        safe_key = re.sub(r"[^A-Za-z0-9._-]+", "_", image_key)
        if safe_key != image_key:
            raw = runtime.alert_cache.get_image_bytes(safe_key)
            if raw:
                return raw
        prep = runtime.alert_cache.get_prepared_image(image_key)
        if prep is None and safe_key != image_key:
            prep = runtime.alert_cache.get_prepared_image(safe_key)
        if isinstance(prep, dict):
            b = prep.get("bytes") or prep.get("cropped_png")
            if isinstance(b, (bytes, bytearray)):
                return bytes(b)
        return None

    img_bytes = await anyio.to_thread.run_sync(_load)
    if not img_bytes:
        return JSONResponse({"ok": False, "error": "Alert image not found."}, status_code=404)

    return Response(
        content=img_bytes,
        status_code=200,
        media_type="image/png",
        headers={"Cache-Control": "private, no-store"},
    )


async def logs_endpoint(request: Request) -> JSONResponse:
    if not is_request_admin(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to view Expanded Logs."},
            status_code=403,
        )
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        lq = LogsQueryRequest.from_query(request.query_params, default_limit=500)
    except SchemaValidationError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    source = lq.source
    level = lq.level
    q = lq.q
    out_format = lq.out_format
    limit = lq.limit

    def _run() -> dict[str, Any]:
        entries = runtime.log_store.snapshot()
        matched: list[tuple[int, Any]] = []
        for idx, entry in enumerate(entries):
            if source != "all" and not source_matches_filter(entry.source, source):
                continue
            if level != "ALL" and entry.level != level:
                continue
            hay = entry.search_blob or f"{entry.logger_name.lower()}\n{entry.message.lower()}"
            if q and q not in hay:
                continue
            matched.append((idx, entry))
        total, warnings, errors = runtime.log_store.counts()
        sliced_pairs = matched[-limit:]
        rows: list[dict[str, Any]] = []
        for idx, entry in sliced_pairs:
            ocsf_ev = runtime_log_to_ocsf(entry, idx=idx)
            rows.append(
                {
                    "timestamp": entry.timestamp,
                    "level": entry.level,
                    "source": entry.source,
                    "logger_name": entry.logger_name,
                    "message": entry.message,
                    "created_utc": entry.created_utc.isoformat() if entry.created_utc else None,
                    "ocsf": ocsf_ev,
                }
            )
        if out_format == "ocsf":
            return {
                "ok": True,
                "entries": [r["ocsf"] for r in rows],
                "counts": {"total": total, "warning": warnings, "error": errors},
            }
        return {
            "ok": True,
            "entries": rows,
            "counts": {"total": total, "warning": warnings, "error": errors},
            "sources": [list(opt) for opt in LOG_SOURCE_OPTIONS],
            "levels": [list(opt) for opt in LOG_LEVEL_OPTIONS],
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def logs_clear_endpoint(request: Request) -> JSONResponse:
    if not is_request_admin(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to clear Expanded Logs."},
            status_code=403,
        )
    runtime: WebRuntimeState = request.app.state.runtime

    def _clear_all() -> None:
        runtime.log_store.clear()
        runtime.clear_http_wire()

    await anyio.to_thread.run_sync(_clear_all)
    return JSONResponse({"ok": True})


def _attach_ocsf_fields(record: dict[str, Any], ocsf_ev: dict[str, Any]) -> dict[str, Any]:
    """Attach canonical OCSF v1.3.0 fields onto a forensic record without clobbering UI keys."""
    for key in (
        "time",
        "timezone_offset",
        "category_uid",
        "category_name",
        "class_uid",
        "class_name",
        "activity_id",
        "activity_name",
        "type_uid",
        "type_name",
        "severity_id",
        "severity",
        "status_id",
        "status",
        "metadata",
        "actor",
    ):
        if key in ocsf_ev:
            record[key] = ocsf_ev[key]
    record["ocsf"] = ocsf_ev
    return record


async def forensic_logs_endpoint(request: Request) -> Response:
    if not is_request_admin(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to view Expanded Logs."},
            status_code=403,
        )
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    all_streams = {"AI_AUDIT", "UI_AUDIT", "APP_RUNTIME", "API_ERROR", "HTTP_WIRE"}
    raw_streams = str(qp.get("streams") or "").strip()
    if raw_streams:
        selected_streams = {
            s.strip().upper()
            for s in raw_streams.split(",")
            if s.strip().upper() in all_streams
        }
        if not selected_streams:
            selected_streams = set(all_streams)
    else:
        selected_streams = set(all_streams)

    try:
        lq = LogsQueryRequest.from_query(qp, default_limit=300)
    except SchemaValidationError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    level_filter = lq.level
    service_filter = str(qp.get("service") or "").strip().lower()
    q_filter = lq.q
    blocked_only = lq.blocked_only
    out_format = lq.out_format
    limit = lq.limit

    def _collect() -> dict[str, Any]:
        records: list[dict[str, Any]] = []
        stream_counts: dict[str, int] = {s: 0 for s in sorted(all_streams)}

        if "AI_AUDIT" in selected_streams:
            try:
                audit_entries = runtime.ai_audit_store.query(
                    exclude_event_types=UI_AUDIT_EVENT_TYPES,
                    blocked_only=blocked_only,
                    limit=limit,
                )
            except Exception:
                audit_entries = []
            for idx, entry in enumerate(audit_entries):
                ed = entry.to_dict(include_ocsf=False) if hasattr(entry, "to_dict") else {}
                ocsf_ev = entry.to_ocsf() if hasattr(entry, "to_ocsf") else {}
                allowed = bool(ed.get("allowed", True))
                ev_type = str(ed.get("event_type") or "ai_audit")
                lvl = "WARNING" if not allowed else ("ERROR" if "error" in ev_type.lower() else "INFO")
                records.append(
                    _attach_ocsf_fields(
                        {
                            "id": str(ed.get("entry_id") or ed.get("id") or f"audit-{idx}"),
                            "timestamp": str(ed.get("timestamp") or ""),
                            "stream": "AI_AUDIT",
                            "level": lvl,
                            "event_type": ev_type,
                            "service": str(ed.get("provider") or "ai_orchestrator"),
                            "module": str(ed.get("tool_name") or "ai_orchestrator"),
                            "run_id": str(ed.get("run_id") or ""),
                            "trace_id": str(ed.get("event_key") or ""),
                            "summary": str(ed.get("reason") or ed.get("tool_name") or ev_type),
                            "detail": ed,
                            "http_wire": None,
                            "blocked": not allowed,
                        },
                        ocsf_ev,
                    )
                )

        if "UI_AUDIT" in selected_streams:
            try:
                ui_entries = runtime.ai_audit_store.query(
                    event_types=UI_AUDIT_EVENT_TYPES,
                    blocked_only=blocked_only,
                    limit=limit,
                )
            except Exception:
                ui_entries = []
            for idx, entry in enumerate(ui_entries):
                ed = entry.to_dict(include_ocsf=False) if hasattr(entry, "to_dict") else {}
                ocsf_ev = entry.to_ocsf() if hasattr(entry, "to_ocsf") else {}
                allowed = bool(ed.get("allowed", True))
                ev_type = str(ed.get("event_type") or "ui_action")
                lvl = "WARNING" if not allowed else ("ERROR" if "error" in ev_type.lower() else "AUDIT")
                records.append(
                    _attach_ocsf_fields(
                        {
                            "id": str(ed.get("entry_id") or ed.get("id") or f"ui-{idx}"),
                            "timestamp": str(ed.get("timestamp") or ""),
                            "stream": "UI_AUDIT",
                            "level": lvl,
                            "event_type": ev_type,
                            "service": str(ed.get("provider") or "web_ui"),
                            "module": str(ed.get("tool_name") or "ui"),
                            "run_id": str(ed.get("run_id") or ""),
                            "trace_id": str(ed.get("event_key") or ""),
                            "summary": str(ed.get("reason") or ed.get("tool_name") or ev_type),
                            "detail": ed,
                            "http_wire": None,
                            "blocked": not allowed,
                        },
                        ocsf_ev,
                    )
                )

        if "APP_RUNTIME" in selected_streams:
            for idx, log_entry in enumerate(runtime.log_store.snapshot()):
                ts = log_entry.created_utc.isoformat() if log_entry.created_utc else log_entry.timestamp
                lvl = str(log_entry.level or "INFO").upper()
                ocsf_ev = runtime_log_to_ocsf(log_entry, idx=idx)
                records.append(
                    _attach_ocsf_fields(
                        {
                            "id": f"rt-{idx}-{log_entry.timestamp}",
                            "timestamp": str(ts or ""),
                            "stream": "APP_RUNTIME",
                            "level": lvl,
                            "event_type": "runtime_log",
                            "service": str(log_entry.source or "app"),
                            "module": str(log_entry.logger_name or "soclens"),
                            "run_id": "",
                            "trace_id": "",
                            "summary": str(log_entry.message or ""),
                            "detail": {
                                "timestamp": log_entry.timestamp,
                                "source": log_entry.source,
                                "logger_name": log_entry.logger_name,
                                "message": log_entry.message,
                            },
                            "http_wire": None,
                            "blocked": False,
                        },
                        ocsf_ev,
                    )
                )

        if "API_ERROR" in selected_streams:
            try:
                api_snap = runtime.api_access.snapshot()
            except Exception:
                api_snap = {}
            for cap_key, cap_info in api_snap.items():
                if not isinstance(cap_info, dict):
                    continue
                cap_status = str(cap_info.get("status") or "").lower()
                status_code = cap_info.get("status_code")
                is_denied = cap_status == "denied" or status_code in (401, 403, 429)
                lvl = "ERROR" if status_code in (401, 403) else ("WARNING" if is_denied else "INFO")
                cap_low = str(cap_key or "").strip().lower()
                inferred_svc = "api_access"
                if cap_low == "sentinelone" or cap_low.startswith("s1_"):
                    inferred_svc = "sentinelone"
                elif cap_low == "splunk_es" or cap_low.startswith("splunk_es_"):
                    inferred_svc = "splunk_es"
                elif cap_low == "splunk" or cap_low.startswith("splunk_"):
                    inferred_svc = "splunk"
                elif cap_low in {
                    "recorded_future",
                    "watchlists",
                    "alerts_v3",
                    "playbook_alerts",
                    "cases",
                    "v2_company",
                    "collective_insights",
                    "risk_history",
                    "identity",
                    "malware_intel",
                    "detection_rules",
                    "analyst_notes",
                    "links",
                    "threat_maps",
                    "soar_v3",
                    "ato",
                    "fusion",
                    "taxii2",
                    "riskrecon",
                    "asi",
                    "sandbox_v0",
                    "pfi",
                }:
                    inferred_svc = "recorded_future"
                api_err_rec: dict[str, Any] = {
                    "id": f"cap-{cap_key}",
                    "timestamp": str(cap_info.get("updated_at") or cap_info.get("last_checked") or ""),
                    "stream": "API_ERROR",
                    "level": lvl,
                    "event_type": f"api_access_{cap_status or 'info'}",
                    "service": str(cap_info.get("service") or inferred_svc),
                    "module": str(cap_key),
                    "run_id": "",
                    "trace_id": "",
                    "summary": str(cap_info.get("reason") or cap_info.get("message") or f"{cap_key}: {cap_status}"),
                    "detail": dict(cap_info),
                    "http_wire": None,
                    "blocked": is_denied,
                }
                records.append(_attach_ocsf_fields(api_err_rec, api_error_to_ocsf(api_err_rec)))

            err_log_path = runtime.workspace_dir / "logs" / "rf_api_errors.jsonl"
            if err_log_path.is_file():
                try:
                    lines = err_log_path.read_text(encoding="utf-8").splitlines()[-200:]
                except Exception:
                    lines = []
                for idx, raw_line in enumerate(lines):
                    if not raw_line.strip():
                        continue
                    try:
                        err_obj = json.loads(raw_line)
                    except ValueError:
                        continue
                    if not isinstance(err_obj, dict):
                        continue
                    sc = err_obj.get("status_code")
                    rf_err_rec: dict[str, Any] = {
                        "id": f"rf-err-{idx}",
                        "timestamp": str(err_obj.get("timestamp") or err_obj.get("time") or ""),
                        "stream": "API_ERROR",
                        "level": "ERROR",
                        "event_type": "rf_api_error",
                        "service": "recorded_future",
                        "module": str(err_obj.get("endpoint") or "rf_client"),
                        "run_id": "",
                        "trace_id": str(err_obj.get("trace_id") or ""),
                        "summary": str(err_obj.get("error") or err_obj.get("message") or f"HTTP {sc}"),
                        "detail": err_obj,
                        "http_wire": None,
                        "blocked": sc in (401, 403),
                    }
                    records.append(_attach_ocsf_fields(rf_err_rec, api_error_to_ocsf(rf_err_rec)))

        if "HTTP_WIRE" in selected_streams:
            for item in runtime.get_http_wire_entries(limit=500):
                sc = item.get("status_code")
                err_txt = str(item.get("error") or "")
                is_err = bool(err_txt) or (isinstance(sc, int) and sc >= 400)
                lvl = "ERROR" if is_err else "INFO"
                ocsf_ev = http_wire_to_ocsf(item)
                records.append(
                    _attach_ocsf_fields(
                        {
                            "id": str(item.get("id") or ""),
                            "timestamp": str(item.get("timestamp") or ""),
                            "stream": "HTTP_WIRE",
                            "level": lvl,
                            "event_type": "http_wire",
                            "service": str(item.get("service") or "http"),
                            "module": str(item.get("path") or "/"),
                            "run_id": "",
                            "trace_id": "",
                            "summary": f"{item.get('method', 'GET')} {item.get('path', '/')} -> {sc if sc is not None else 'ERR'}",
                            "detail": item,
                            "http_wire": item,
                            "blocked": sc in (401, 403),
                        },
                        ocsf_ev,
                    )
                )

        filtered: list[dict[str, Any]] = []
        for rec in records:
            if level_filter != "ALL" and str(rec.get("level") or "").upper() != level_filter:
                continue
            if service_filter:
                svc = str(rec.get("service") or "").lower()
                mod = str(rec.get("module") or "").lower()
                if service_filter not in svc and service_filter not in mod:
                    continue
            if blocked_only:
                is_blk = bool(rec.get("blocked")) or str(rec.get("level") or "").upper() in ("ERROR", "CRITICAL")
                if not is_blk:
                    continue
            if q_filter:
                fast_fields = (
                    str(rec.get("summary") or ""),
                    str(rec.get("service") or ""),
                    str(rec.get("module") or ""),
                    str(rec.get("event_type") or ""),
                    str(rec.get("run_id") or ""),
                    str(rec.get("trace_id") or ""),
                )
                if not any(q_filter in f.lower() for f in fast_fields):
                    detail_blob = json.dumps(rec.get("detail"), ensure_ascii=False, default=str).lower()
                    if q_filter not in detail_blob:
                        continue
            st = str(rec.get("stream") or "")
            stream_counts[st] = stream_counts.get(st, 0) + 1
            filtered.append(rec)

        filtered.sort(key=lambda r: str(r.get("timestamp") or ""), reverse=True)
        sliced = filtered[:limit]
        rows_out: list[dict[str, Any]] = []
        for rec in sliced:
            if str(rec.get("stream") or "") == "APP_RUNTIME":
                rows_out.append(rec)
            else:
                red = redact_web_payload(rec)
                rows_out.append(dict(red) if isinstance(red, dict) else rec)
        return {
            "ok": True,
            "entries": rows_out,
            "count": len(rows_out),
            "total": len(filtered),
            "stream_counts": stream_counts,
        }

    result = await anyio.to_thread.run_sync(_collect)
    if out_format in ("jsonl", "ocsf"):
        if out_format == "ocsf":
            export_rows = [r.get("ocsf") or r for r in result["entries"]]
            filename = "soclens-forensic-logs-ocsf.jsonl"
        else:
            export_rows = result["entries"]
            filename = "soclens-forensic-logs.jsonl"
        lines = [json.dumps(r, ensure_ascii=False, default=str) for r in export_rows]
        body_text = ("\n".join(lines) + "\n") if lines else ""
        return Response(
            content=body_text,
            status_code=200,
            media_type="application/x-ndjson",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-store",
            },
        )
    return JSONResponse(result, headers={"Cache-Control": "no-store"})


async def get_workspace_layout_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime

    def _run() -> dict[str, Any]:
        loaded = runtime.storage.load_workspace_layout(profile_name=runtime.web_layout_profile)
        return {"ok": True, **loaded, "profile_name": runtime.web_layout_profile}

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def post_workspace_layout_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
        wl_req = WorkspaceLayoutUpdateRequest.from_payload(body)
    except (ValueError, SchemaValidationError) as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> dict[str, Any]:
        saved = runtime.storage.save_workspace_layout(
            mode=wl_req.mode,
            state=wl_req.state,
            profile_name=runtime.web_layout_profile,
        )
        return {"ok": True, **saved, "profile_name": runtime.web_layout_profile}

    return JSONResponse(await anyio.to_thread.run_sync(_run))


def create_app(
    workspace_dir: Path | str | None = None,
    admin_enabled: bool = False,
    bootstrap_token: str | None = None,
    session_state: Any = None,
    *,
    dry_run: bool = False,
    bound_port: int | None = None,
    headless_backend: bool | None = None,
) -> Starlette:
    """Create and configure the standalone SOCLens Starlette ASGI application."""
    runtime = WebRuntimeState(
        workspace_dir=workspace_dir,
        admin_enabled=admin_enabled,
        headless_backend=headless_backend,
        bootstrap_token=bootstrap_token,
        dry_run=dry_run,
        session_state=session_state,
    )

    @contextlib.asynccontextmanager
    async def _lifespan(app: Starlette) -> AsyncIterator[None]:
        rt_start = getattr(getattr(app, "state", None), "runtime", None)
        if rt_start is not None:
            rt_start.start_alert_preloader()
        try:
            yield
        finally:
            rt = getattr(getattr(app, "state", None), "runtime", None)
            if rt is not None:
                rt.cleanup()

    routes: list[Route] = [
        Route("/", index_endpoint, methods=["GET"]),
        Route("/healthz", healthz_endpoint, methods=["GET"]),
        Route("/api/healthz", healthz_endpoint, methods=["GET"]),
        Route("/api/doctor", doctor_endpoint, methods=["GET"]),
        Route("/api/integrations", integrations_endpoint, methods=["GET"]),
        Route("/api/integrations/{connector_id:str}/action", integration_action_endpoint, methods=["POST"]),
        Route("/static/{path:path}", static_file_endpoint, methods=["GET"]),
        Route("/api/auth/exchange", auth_exchange_endpoint, methods=["POST"]),
        Route("/api/auth/session", auth_session_endpoint, methods=["GET"]),
        Route("/api/status", status_endpoint, methods=["GET"]),
        Route("/api/branding", branding_endpoint, methods=["GET"]),
        Route("/api/ui-prefs", ui_prefs_endpoint, methods=["GET", "POST"]),
        Route("/api/shutdown", shutdown_endpoint, methods=["POST"]),
        Route("/api/events/stream", events_stream_endpoint, methods=["GET"]),
        Route("/api/alerts", alerts_endpoint, methods=["GET"]),
        Route("/api/alerts/image/{image_key:str}", alert_image_endpoint, methods=["GET"]),
        Route("/api/logs", logs_endpoint, methods=["GET"]),
        Route("/api/logs/forensic", forensic_logs_endpoint, methods=["GET"]),
        Route("/api/logs/clear", logs_clear_endpoint, methods=["POST"]),
        Route("/api/workspace/layout", get_workspace_layout_endpoint, methods=["GET"]),
        Route("/api/workspace/layout", post_workspace_layout_endpoint, methods=["POST"]),
        Route("/api/workspace-layout", get_workspace_layout_endpoint, methods=["GET"]),
        Route("/api/workspace-layout", post_workspace_layout_endpoint, methods=["POST"]),
        *SETTINGS_ROUTES,
        *AI_ROUTES,
        *UI_AUDIT_ROUTES,
        *WORKBENCH_ROUTES,
        *ADMIN_ROUTES,
        *MOCK_ROUTES,
    ]

    app = Starlette(
        debug=False,
        routes=routes,
        middleware=[
            Middleware(
                SecurityMiddleware,
                auth_manager=runtime.auth_manager,
                bound_port=bound_port,
            ),
            Middleware(UIAuditMiddleware),
            Middleware(GZipMiddleware, minimum_size=1024, compresslevel=5),
        ],
        lifespan=_lifespan,
    )
    app.state.runtime = runtime
    return app
