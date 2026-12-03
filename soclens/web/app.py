"""FastAPI ASGI application factory for the standalone SOCLens Web UI."""

from __future__ import annotations

import contextlib
import json
import mimetypes
import re
import sys
import weakref
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from fastapi import APIRouter, Body, Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware import Middleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, HTMLResponse, Response

from soclens import __version__
from soclens.events.ocsf import runtime_log_to_ocsf
from soclens.platform.logging_bridge import (
    LOG_LEVEL_OPTIONS,
    LOG_SOURCE_OPTIONS,
    source_matches_filter,
)
from soclens.platform.perf import fast_json_loads
from soclens.web.api_admin import ADMIN_ROUTES
from soclens.web.api_ai import AI_ROUTES
from soclens.web.api_mock import MOCK_ROUTES
from soclens.web.api_settings import SETTINGS_ROUTES
from soclens.web.api_workbenches import WORKBENCH_ROUTES
from soclens.web.deps import (
    PermissionDeniedError,
    get_runtime,
    redacted_json_response,
    require_admin,
)
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.forensic_routes import ALL_FORENSIC_STREAMS, collect_forensic_logs
from soclens.web.schemas import (
    AlertsQueryRequest,
    AuthExchangeRequest,
    IntegrationActionRequest,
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
_IMAGE_KEY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.:_-")

CORE_ROUTER = APIRouter()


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


@CORE_ROUTER.get("/", include_in_schema=False)
async def index_endpoint(request: Request) -> Response:
    index_path = (STATIC_DIR / "index.html").resolve()
    if not index_path.is_file():
        return HTMLResponse("<h1>SOCLens Web UI assets missing</h1>", status_code=404)
    return FileResponse(
        index_path,
        media_type="text/html; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )


@CORE_ROUTER.get("/healthz", tags=["system"])
@CORE_ROUTER.get("/api/healthz", tags=["system"])
def healthz_endpoint(runtime: WebRuntimeState = Depends(get_runtime)) -> JSONResponse:
    """Loopback readiness probe for container orchestrators and local process supervisors."""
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


@CORE_ROUTER.get("/api/doctor", tags=["system"])
def doctor_endpoint(runtime: WebRuntimeState = Depends(get_runtime)) -> JSONResponse:
    """Return structured diagnostic report (DB, encryption, providers, cache, runtime)."""
    from soclens.ops.doctor import run_doctor_checks

    report = run_doctor_checks(
        workspace_dir=runtime.workspace_dir,
        storage=runtime.storage if runtime.storage_error is None else None,
        runtime=runtime,
    )
    return redacted_json_response(report, headers={"Cache-Control": "no-store"})


@CORE_ROUTER.get("/api/integrations", tags=["integrations"])
def integrations_endpoint() -> JSONResponse:
    """Return registered SIEM/EDR/TI connectors and AI provider plugins."""
    from soclens.ai_providers import list_ai_providers
    from soclens.integrations import list_connectors

    data = {
        "ok": True,
        "connectors": [c.metadata_dict() for c in list_connectors()],
        "ai_providers": [p.metadata_dict() for p in list_ai_providers()],
    }
    return redacted_json_response(data, headers={"Cache-Control": "no-store"})


@CORE_ROUTER.post("/api/integrations/{connector_id}/action", tags=["integrations"])
def integration_action_endpoint(
    connector_id: str,
    payload: IntegrationActionRequest = Body(default_factory=IntegrationActionRequest),
    runtime: WebRuntimeState = Depends(get_runtime),
) -> JSONResponse:
    """Unified action dispatcher for pluggable EDR/SIEM/TI connectors."""
    cid = str(connector_id or "").strip().lower()
    from soclens.integrations import get_connector

    connector = get_connector(cid)
    if connector is None:
        return JSONResponse({"ok": False, "error": f"Unknown connector '{cid}'."}, status_code=404)

    body = payload.model_dump()
    action = str(payload.action or "").strip().lower()
    native_id = str(payload.native_id or "").strip()
    instance_id = str(payload.instance_id or "primary").strip() or "primary"
    dry_run = bool(runtime.dry_run or payload.dry_run)

    try:
        if action == "health_check":
            return redacted_json_response({"ok": True, **connector.health_check().to_dict()}, headers={"Cache-Control": "no-store"})
        if action == "fetch_findings":
            tf = str(body.get("timeframe") or "last_24h")
            lim = max(1, min(500, int(body.get("limit") or 100)))
            rows = [f.to_queue_row() for f in connector.fetch_findings(timeframe=tf, limit=lim, instance_id=instance_id)]
            return redacted_json_response(
                {"ok": True, "connector_id": connector.connector_id, "items": rows, "count": len(rows)},
                headers={"Cache-Control": "no-store"},
            )
        if action == "fetch_detail":
            if not native_id:
                return JSONResponse({"ok": False, "error": "native_id is required."}, status_code=400)
            return redacted_json_response(
                {"ok": True, "detail": connector.fetch_finding_detail(native_id, instance_id=instance_id)},
                headers={"Cache-Control": "no-store"},
            )
        if action == "add_note":
            note = str(body.get("note") or "").strip()
            if not native_id or not note:
                return JSONResponse({"ok": False, "error": "native_id and note are required."}, status_code=400)
            res = connector.add_note(native_id, note, title=str(body.get("title") or ""), instance_id=instance_id, dry_run=dry_run)
            return redacted_json_response({"ok": True, "result": res}, headers={"Cache-Control": "no-store"})
        if action == "assign":
            assignee = str(body.get("assignee") or "").strip()
            if not native_id or not assignee:
                return JSONResponse({"ok": False, "error": "native_id and assignee are required."}, status_code=400)
            res = connector.assign_finding(native_id, assignee, instance_id=instance_id, dry_run=dry_run)
            return redacted_json_response({"ok": True, "result": res}, headers={"Cache-Control": "no-store"})
        if action == "close":
            status_val = str(body.get("status") or "").strip()
            if not native_id or not status_val:
                return JSONResponse({"ok": False, "error": "native_id and status are required."}, status_code=400)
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
            return redacted_json_response({"ok": True, "result": res}, headers={"Cache-Control": "no-store"})
        return JSONResponse({"ok": False, "error": f"Unsupported connector action '{action}'."}, status_code=400)
    except NotImplementedError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=501)


@CORE_ROUTER.get("/static/{path:path}", include_in_schema=False)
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
            return Response(status_code=304, headers={"ETag": etag, "Cache-Control": "no-cache"})

    media_type, _ = mimetypes.guess_type(str(candidate))
    if candidate.suffix.lower() == ".js":
        media_type = "application/javascript; charset=utf-8"
    elif candidate.suffix.lower() == ".css":
        media_type = "text/css; charset=utf-8"
    elif candidate.suffix.lower() == ".html":
        media_type = "text/html; charset=utf-8"
    elif media_type is None:
        media_type = "application/octet-stream"

    return FileResponse(candidate, media_type=media_type, headers={"ETag": etag, "Cache-Control": "no-cache"})


@CORE_ROUTER.post("/api/auth/exchange", tags=["auth"])
async def auth_exchange_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    client_host = str(getattr(request.client, "host", None) or "local")
    allowed_rl, retry_after = runtime.auth_manager.rate_limiter.check("auth_exchange", client_host)
    if not allowed_rl:
        wait_int = max(1, int(retry_after + 0.999))
        return JSONResponse(
            {"ok": False, "error": f"Too many failed token exchange attempts. Retry in {wait_int}s.", "retry_after": wait_int},
            status_code=429,
            headers={"Cache-Control": "no-store", "Retry-After": str(wait_int)},
        )
    try:
        body = await _parse_json_body(request)
        req_schema = AuthExchangeRequest.from_payload(body)
    except (ValueError, SchemaValidationError) as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    session = runtime.auth_manager.exchange_token(req_schema.token)
    if session is None:
        _fails, lock_s = runtime.auth_manager.rate_limiter.record_failure("auth_exchange", client_host)
        if lock_s > 0:
            wait_int = max(1, int(lock_s + 0.999))
            return JSONResponse(
                {"ok": False, "error": f"Too many failed token exchange attempts. Retry in {wait_int}s.", "retry_after": wait_int},
                status_code=429,
                headers={"Cache-Control": "no-store", "Retry-After": str(wait_int)},
            )
        return JSONResponse({"ok": False, "error": "Invalid or missing bootstrap token."}, status_code=401, headers={"Cache-Control": "no-store"})

    runtime.auth_manager.rate_limiter.record_success("auth_exchange", client_host)
    response = JSONResponse(
        {"ok": True, "csrf_token": session.csrf_token, "admin_enabled": runtime.admin_enabled, "version": __version__},
        status_code=200,
        headers={"Cache-Control": "no-store"},
    )
    response.headers.append("Set-Cookie", build_session_cookie_header(session.session_id))
    return response


@CORE_ROUTER.get("/api/auth/session", tags=["auth"])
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


@CORE_ROUTER.get("/api/status", tags=["system"])
def status_endpoint(request: Request, runtime: WebRuntimeState = Depends(get_runtime)) -> JSONResponse:
    sess_uid, user_unlocked, _dek = get_request_user_context(request)
    payload = runtime.get_status_payload(
        request_analyst_id=sess_uid or None,
        user_unlocked_override=user_unlocked,
    )
    payload["admin_enabled"] = is_request_admin(request)
    payload["tier2_enabled"] = is_request_tier2(request)
    payload["user_unlocked"] = user_unlocked
    payload["user_analyst_id"] = sess_uid
    payload["cli_admin_flag"] = runtime.admin_enabled
    return JSONResponse(payload, headers={"Cache-Control": "no-store"})


@CORE_ROUTER.get("/api/branding", tags=["system"])
def branding_endpoint(runtime: WebRuntimeState = Depends(get_runtime)) -> JSONResponse:
    """Return the active DB-backed interface branding configuration."""
    from soclens.storage_repos import normalize_ui_branding

    if runtime.storage_error is not None:
        branding = normalize_ui_branding(None)
    else:
        try:
            branding = runtime.storage.get_ui_branding()
        except Exception:
            branding = normalize_ui_branding(None)
    return JSONResponse(
        {
            "ok": True,
            "branding": branding,
            "profile_name": runtime.storage.config.profile_name,
            "storage_dialect": runtime.storage.dialect,
        },
        headers={"Cache-Control": "no-store"},
    )


@CORE_ROUTER.get("/api/ui-prefs", tags=["system"])
def get_ui_prefs_endpoint(runtime: WebRuntimeState = Depends(get_runtime)) -> JSONResponse:
    prefs = runtime.get_local_ui_prefs()
    return JSONResponse({"ok": True, "instance_id": runtime._instance_id, "ui_prefs": prefs}, headers={"Cache-Control": "no-store"})


@CORE_ROUTER.post("/api/ui-prefs", tags=["system"])
async def ui_prefs_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    if request.method.upper() == "GET":
        return get_ui_prefs_endpoint(runtime)
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    saved = runtime.save_local_ui_prefs(body)
    return JSONResponse({"ok": True, "instance_id": runtime._instance_id, "ui_prefs": saved}, headers={"Cache-Control": "no-store"})


@CORE_ROUTER.post("/api/shutdown", tags=["system"])
def shutdown_endpoint(runtime: WebRuntimeState = Depends(get_runtime)) -> JSONResponse:
    runtime.request_shutdown()
    return JSONResponse({"ok": True, "shutting_down": True}, status_code=200, headers={"Cache-Control": "no-store"})


@CORE_ROUTER.get("/api/events/stream", tags=["events"])
async def events_stream_endpoint(request: Request) -> Response:
    runtime: WebRuntimeState = request.app.state.runtime
    return create_events_stream_response(request, runtime)


@CORE_ROUTER.get("/api/alerts", tags=["alerts"])
def alerts_endpoint(request: Request, runtime: WebRuntimeState = Depends(get_runtime)) -> JSONResponse:
    aq = AlertsQueryRequest.from_query(request.query_params)
    source = aq.source
    q = aq.q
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
    return redacted_json_response(
        {"ok": True, "source": source, "items": items, "count": len(items), "fetched_at": fetched_at, "age_label": age_label, "meta": meta}
    )


@CORE_ROUTER.get("/api/alerts/image/{image_key}", tags=["alerts"])
def alert_image_endpoint(image_key: str, runtime: WebRuntimeState = Depends(get_runtime)) -> Response:
    clean_key = str(image_key or "").strip()
    if not clean_key or ".." in clean_key or not all(ch in _IMAGE_KEY_CHARS for ch in clean_key):
        return JSONResponse({"ok": False, "error": "Invalid image key."}, status_code=404)

    img_bytes: bytes | None = runtime.alert_cache.get_image_bytes(clean_key)
    if not img_bytes:
        safe_key = re.sub(r"[^A-Za-z0-9._-]+", "_", clean_key)
        if safe_key != clean_key:
            img_bytes = runtime.alert_cache.get_image_bytes(safe_key)
        if not img_bytes:
            prep = runtime.alert_cache.get_prepared_image(clean_key) or (
                runtime.alert_cache.get_prepared_image(safe_key) if safe_key != clean_key else None
            )
            if isinstance(prep, dict):
                b = prep.get("bytes") or prep.get("cropped_png")
                if isinstance(b, (bytes, bytearray)):
                    img_bytes = bytes(b)
    if not img_bytes:
        return JSONResponse({"ok": False, "error": "Alert image not found."}, status_code=404)

    return Response(content=img_bytes, status_code=200, media_type="image/png", headers={"Cache-Control": "private, no-store"})


@CORE_ROUTER.get("/api/logs", tags=["logs"], dependencies=[Depends(require_admin)])
def logs_endpoint(request: Request, runtime: WebRuntimeState = Depends(get_runtime)) -> JSONResponse:
    lq = LogsQueryRequest.from_query(request.query_params, default_limit=500)
    entries = runtime.log_store.snapshot()
    matched: list[tuple[int, Any]] = []
    for idx, entry in enumerate(entries):
        if lq.source != "all" and not source_matches_filter(entry.source, lq.source):
            continue
        if lq.level != "ALL" and entry.level != lq.level:
            continue
        hay = entry.search_blob or f"{entry.logger_name.lower()}\n{entry.message.lower()}"
        if lq.q and lq.q not in hay:
            continue
        matched.append((idx, entry))
    total, warnings, errors = runtime.log_store.counts()
    rows: list[dict[str, Any]] = []
    for idx, entry in matched[-lq.limit :]:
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
    if lq.out_format == "ocsf":
        return JSONResponse({"ok": True, "entries": [r["ocsf"] for r in rows], "counts": {"total": total, "warning": warnings, "error": errors}})
    return JSONResponse(
        {
            "ok": True,
            "entries": rows,
            "counts": {"total": total, "warning": warnings, "error": errors},
            "sources": [list(opt) for opt in LOG_SOURCE_OPTIONS],
            "levels": [list(opt) for opt in LOG_LEVEL_OPTIONS],
        }
    )


@CORE_ROUTER.post("/api/logs/clear", tags=["logs"], dependencies=[Depends(require_admin)])
def logs_clear_endpoint(runtime: WebRuntimeState = Depends(get_runtime)) -> JSONResponse:
    runtime.log_store.clear()
    runtime.clear_http_wire()
    return JSONResponse({"ok": True})


@CORE_ROUTER.get("/api/logs/forensic", tags=["logs"], dependencies=[Depends(require_admin)])
def forensic_logs_endpoint(request: Request, runtime: WebRuntimeState = Depends(get_runtime)) -> Response:
    qp = request.query_params
    raw_streams = str(qp.get("streams") or "").strip()
    if raw_streams:
        selected_streams = {s.strip().upper() for s in raw_streams.split(",") if s.strip().upper() in ALL_FORENSIC_STREAMS}
        if not selected_streams:
            selected_streams = set(ALL_FORENSIC_STREAMS)
    else:
        selected_streams = set(ALL_FORENSIC_STREAMS)

    lq = LogsQueryRequest.from_query(qp, default_limit=300)
    service_filter = str(qp.get("service") or "").strip().lower()
    result = collect_forensic_logs(
        runtime,
        selected_streams=selected_streams,
        level_filter=lq.level,
        service_filter=service_filter,
        q_filter=lq.q,
        blocked_only=lq.blocked_only,
        limit=lq.limit,
    )
    if lq.out_format in ("jsonl", "ocsf"):
        export_rows = [r.get("ocsf") or r for r in result["entries"]] if lq.out_format == "ocsf" else result["entries"]
        filename = "soclens-forensic-logs-ocsf.jsonl" if lq.out_format == "ocsf" else "soclens-forensic-logs.jsonl"
        lines = [json.dumps(r, ensure_ascii=False, default=str) for r in export_rows]
        body_text = ("\n".join(lines) + "\n") if lines else ""
        return Response(
            content=body_text,
            status_code=200,
            media_type="application/x-ndjson",
            headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"},
        )
    return JSONResponse(result, headers={"Cache-Control": "no-store"})


@CORE_ROUTER.get("/api/workspace/layout", tags=["workspace"])
@CORE_ROUTER.get("/api/workspace-layout", include_in_schema=False)
def get_workspace_layout_endpoint(runtime: WebRuntimeState = Depends(get_runtime)) -> JSONResponse:
    loaded = runtime.storage.load_workspace_layout(profile_name=runtime.web_layout_profile)
    return JSONResponse({"ok": True, **loaded, "profile_name": runtime.web_layout_profile})


@CORE_ROUTER.post("/api/workspace/layout", tags=["workspace"])
@CORE_ROUTER.post("/api/workspace-layout", include_in_schema=False)
def post_workspace_layout_endpoint(
    payload: WorkspaceLayoutUpdateRequest,
    runtime: WebRuntimeState = Depends(get_runtime),
) -> JSONResponse:
    saved = runtime.storage.save_workspace_layout(
        mode=payload.mode,
        state=payload.state,
        profile_name=runtime.web_layout_profile,
    )
    return JSONResponse({"ok": True, **saved, "profile_name": runtime.web_layout_profile})


def create_app(
    workspace_dir: Path | str | None = None,
    admin_enabled: bool = False,
    bootstrap_token: str | None = None,
    session_state: Any = None,
    *,
    dry_run: bool = False,
    bound_port: int | None = None,
    headless_backend: bool | None = None,
) -> FastAPI:
    """Create and configure the standalone SOCLens FastAPI ASGI application."""
    runtime = WebRuntimeState(
        workspace_dir=workspace_dir,
        admin_enabled=admin_enabled,
        headless_backend=headless_backend,
        bootstrap_token=bootstrap_token,
        dry_run=dry_run,
        session_state=session_state,
    )

    @contextlib.asynccontextmanager
    async def _lifespan(app_inst: FastAPI) -> AsyncIterator[None]:
        rt_start = getattr(getattr(app_inst, "state", None), "runtime", None)
        if rt_start is not None:
            rt_start.start_alert_preloader()
        try:
            yield
        finally:
            rt = getattr(getattr(app_inst, "state", None), "runtime", None)
            if rt is not None:
                rt.cleanup()

    app = FastAPI(
        title="SOCLens API",
        version=__version__,
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
        default_response_class=JSONResponse,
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
    app.openapi_url = "/api/openapi.json"
    app_ref = weakref.ref(app)

    @app.get("/api/openapi.json", include_in_schema=False)
    def _openapi_schema_endpoint() -> JSONResponse:
        target = app_ref()
        if target is None:
            return JSONResponse({"ok": False, "error": "Application shutting down."}, status_code=503)
        return JSONResponse(target.openapi())

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(_req: Request, exc: RequestValidationError) -> JSONResponse:
        errs = exc.errors()
        first = errs[0] if errs else {}
        loc = first.get("loc") or ()
        field = str(loc[-1]) if loc else ""
        msg = str(first.get("msg") or "Invalid request payload.")
        if msg.startswith("Value error, "):
            msg = msg[len("Value error, ") :]
        return JSONResponse({"ok": False, "error": msg, "field": field}, status_code=400)

    @app.exception_handler(SchemaValidationError)
    async def _handle_schema_error(_req: Request, exc: SchemaValidationError) -> JSONResponse:
        return JSONResponse({"ok": False, "error": str(exc), "field": exc.field}, status_code=400)

    @app.exception_handler(PermissionDeniedError)
    async def _handle_perm_error(_req: Request, exc: PermissionDeniedError) -> JSONResponse:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=403)

    app.include_router(CORE_ROUTER)
    for route_list in (
        SETTINGS_ROUTES,
        AI_ROUTES,
        UI_AUDIT_ROUTES,
        WORKBENCH_ROUTES,
        ADMIN_ROUTES,
        MOCK_ROUTES,
    ):
        app.router.routes.extend(route_list)

    app.state.runtime = runtime
    return app
