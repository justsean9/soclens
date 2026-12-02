"""Admin Web API routes for DB-derived Mock RF & SentinelOne API endpoints."""

from __future__ import annotations

import json
import logging
from typing import Any

import anyio
from starlette.requests import Request
from starlette.routing import Route

from soclens.core_config.settings import list_profiles
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import is_request_admin, parse_strict_bool, redact_web_payload
from soclens.web.state import WebRuntimeState

logger = logging.getLogger("soclens.web")


def _require_admin(request: Request) -> JSONResponse | None:
    if not is_request_admin(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode (--admin or admin password unlock) is required for Mock API Lab."},
            status_code=403,
        )
    return None


async def _parse_optional_json_body(request: Request) -> dict[str, Any]:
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


def _publish_mock_status(runtime: WebRuntimeState, *, include_settings_event: bool = False) -> None:
    if runtime.shutdown_event.is_set():
        return
    runtime.sse_bus.publish("status", runtime.get_status_payload())
    if include_settings_event:
        runtime.sse_bus.publish(
            "settings_updated",
            {
                "kind": "mock_profile_switched",
                "mock_isolation_active": runtime.is_mock_isolation_active(),
            },
        )


async def mock_api_status_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied

    def _run() -> dict[str, Any]:
        status = runtime.mock_api_manager.get_status(runtime=runtime, include_tokens=True)
        status["available_profiles"] = list_profiles()
        return status

    payload = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload)


async def mock_api_preview_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied
    try:
        limit = int(request.query_params.get("limit") or "15")
    except ValueError:
        limit = 15

    payload = await anyio.to_thread.run_sync(
        lambda: runtime.mock_api_manager.get_preview(limit=limit)
    )
    return JSONResponse(redact_web_payload(payload))


async def mock_api_generate_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied
    try:
        body = await _parse_optional_json_body(request)
        source_profile = body.get("source_profile")
        if source_profile is not None:
            source_profile = str(source_profile).strip()
        shift_ts = (
            parse_strict_bool(body["shift_timestamps_to_now"], field_name="shift_timestamps_to_now")
            if "shift_timestamps_to_now" in body
            else None
        )
        force_open = (
            parse_strict_bool(body["force_open_statuses"], field_name="force_open_statuses")
            if "force_open_statuses" in body
            else None
        )
        inc_baseline = (
            parse_strict_bool(body["include_baseline_if_empty"], field_name="include_baseline_if_empty")
            if "include_baseline_if_empty" in body
            else True
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> dict[str, Any]:
        status = runtime.mock_api_manager.generate_from_db(
            storage=None if runtime.storage_error is not None else runtime.storage,
            source_profile=source_profile,
            shift_timestamps_to_now=shift_ts,
            force_open_statuses=force_open,
            include_baseline_if_empty=inc_baseline,
            new_seed=True,
        )
        status["available_profiles"] = list_profiles()
        _publish_mock_status(runtime)
        return status

    try:
        payload = await anyio.to_thread.run_sync(_run)
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(redact_web_payload(str(exc)))}, status_code=400)
    return JSONResponse(payload)


async def mock_api_config_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied
    try:
        body = await _parse_optional_json_body(request)
        shift_ts = (
            parse_strict_bool(body["shift_timestamps_to_now"], field_name="shift_timestamps_to_now")
            if "shift_timestamps_to_now" in body
            else None
        )
        force_open = (
            parse_strict_bool(body["force_open_statuses"], field_name="force_open_statuses")
            if "force_open_statuses" in body
            else None
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> dict[str, Any]:
        status = runtime.mock_api_manager.configure_endpoints(
            rf=body.get("rf") if isinstance(body.get("rf"), dict) else None,
            s1=body.get("s1") if isinstance(body.get("s1"), dict) else None,
            shift_timestamps_to_now=shift_ts,
            force_open_statuses=force_open,
        )
        status["available_profiles"] = list_profiles()
        _publish_mock_status(runtime)
        return status

    try:
        payload = await anyio.to_thread.run_sync(_run)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    except OSError as exc:
        return JSONResponse({"ok": False, "error": f"Failed binding mock endpoint socket: {exc}"}, status_code=400)
    return JSONResponse(payload)


async def mock_api_start_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied
    try:
        body = await _parse_optional_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    service = str(body.get("service") or "both").strip().lower()
    if service not in ("both", "rf", "s1"):
        return JSONResponse({"ok": False, "error": f"Invalid service: {service!r}"}, status_code=400)

    def _run() -> dict[str, Any]:
        status = runtime.mock_api_manager.start(
            service=service,
            storage=None if runtime.storage_error is not None else runtime.storage,
        )
        status["available_profiles"] = list_profiles()
        _publish_mock_status(runtime)
        return status

    try:
        payload = await anyio.to_thread.run_sync(_run)
    except OSError as exc:
        return JSONResponse({"ok": False, "error": f"Failed starting mock HTTP server: {exc}"}, status_code=400)
    return JSONResponse(payload)


async def mock_api_stop_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied
    try:
        body = await _parse_optional_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    service = str(body.get("service") or "both").strip().lower()
    if service not in ("both", "rf", "s1"):
        return JSONResponse({"ok": False, "error": f"Invalid service: {service!r}"}, status_code=400)

    def _run() -> dict[str, Any]:
        status = runtime.mock_api_manager.stop(service=service)
        status["available_profiles"] = list_profiles()
        _publish_mock_status(runtime)
        return status

    payload = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload)


async def mock_api_inject_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied
    try:
        body = await _parse_optional_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    kind = str(body.get("kind") or "rf_v3").strip().lower()
    title = str(body.get("title") or "").strip() or None
    indicator = str(body.get("indicator") or "").strip() or None
    priority = str(body.get("priority") or "High").strip() or "High"
    hostname = str(body.get("hostname") or "").strip() or None

    def _run() -> dict[str, Any]:
        res = runtime.mock_api_manager.inject_live_event(
            kind=kind,
            title=title,
            indicator=indicator,
            priority=priority,
            hostname=hostname,
        )
        res["status"] = runtime.mock_api_manager.get_status(runtime=runtime, include_tokens=True)
        return res

    try:
        payload = await anyio.to_thread.run_sync(_run)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    return JSONResponse(redact_web_payload(payload))


async def mock_api_apply_profile_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied
    try:
        body = await _parse_optional_json_body(request)
        profile_name = str(body.get("profile_name") or "mock-lab").strip() or "mock-lab"
        isolate_db = (
            parse_strict_bool(body["isolate_db"], field_name="isolate_db")
            if "isolate_db" in body
            else True
        )
        switch_profile = (
            parse_strict_bool(body["switch_profile"], field_name="switch_profile")
            if "switch_profile" in body
            else True
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> dict[str, Any]:
        res = runtime.mock_api_manager.apply_to_profile(
            runtime,
            profile_name=profile_name,
            isolate_db=isolate_db,
            switch_profile=switch_profile,
        )
        res["available_profiles"] = list_profiles()
        _publish_mock_status(runtime, include_settings_event=True)
        return res

    try:
        payload = await anyio.to_thread.run_sync(_run)
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(redact_web_payload(str(exc)))}, status_code=400)
    return JSONResponse(payload)


async def mock_api_restore_profile_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied
    try:
        body = await _parse_optional_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    target_profile = str(body.get("target_profile") or "").strip() or None

    def _run() -> dict[str, Any]:
        res = runtime.mock_api_manager.restore_previous_profile(
            runtime,
            target_profile=target_profile,
        )
        res["available_profiles"] = list_profiles()
        _publish_mock_status(runtime, include_settings_event=True)
        return res

    payload = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload)


MOCK_ROUTES: list[Route] = [
    Route("/api/admin/mock-api/status", mock_api_status_endpoint, methods=["GET"]),
    Route("/api/admin/mock-api/preview", mock_api_preview_endpoint, methods=["GET"]),
    Route("/api/admin/mock-api/generate", mock_api_generate_endpoint, methods=["POST"]),
    Route("/api/admin/mock-api/config", mock_api_config_endpoint, methods=["POST"]),
    Route("/api/admin/mock-api/start", mock_api_start_endpoint, methods=["POST"]),
    Route("/api/admin/mock-api/stop", mock_api_stop_endpoint, methods=["POST"]),
    Route("/api/admin/mock-api/inject", mock_api_inject_endpoint, methods=["POST"]),
    Route("/api/admin/mock-api/apply-profile", mock_api_apply_profile_endpoint, methods=["POST"]),
    Route("/api/admin/mock-api/restore-profile", mock_api_restore_profile_endpoint, methods=["POST"]),
]

__all__ = ["MOCK_ROUTES"]
