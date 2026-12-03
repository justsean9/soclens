"""SOC Personas CRUD and SOUL.md / .hrdr/agents/*.md import/export endpoints."""

from __future__ import annotations

from typing import Any

import anyio
from pydantic import ValidationError
from starlette.requests import Request
from starlette.responses import PlainTextResponse

from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    is_request_admin,
    is_request_tier2,
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState

from .common import _active_analyst, _parse_json_body


def _can_mutate_personas(request: Request) -> bool:
    return bool(is_request_admin(request) or is_request_tier2(request))


async def ai_personas_list_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        enabled_only = parse_strict_bool(
            request.query_params.get("enabled_only"),
            field_name="enabled_only",
            default=False,
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> dict[str, Any]:
        personas = runtime.persona_manager.list_personas(enabled_only=enabled_only)
        default_p = runtime.persona_manager.get_default_persona()
        return {
            "ok": True,
            "default_persona_id": default_p.id,
            "personas": [redact_web_payload(p.model_dump()) for p in personas],
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def ai_persona_detail_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    persona_id = str(request.path_params.get("persona_id") or "").strip()
    method = request.method.upper()

    if method == "GET":
        found = await anyio.to_thread.run_sync(runtime.persona_manager.get_persona, persona_id)
        if found is None:
            return JSONResponse({"ok": False, "error": f"Persona '{persona_id}' not found."}, status_code=404)
        return JSONResponse({"ok": True, "persona": redact_web_payload(found.model_dump())})

    if not _can_mutate_personas(request):
        return JSONResponse(
            {"ok": False, "error": "Admin or Tier-2 unlock required to modify personas."},
            status_code=403,
        )

    if method == "DELETE":
        try:
            deleted = await anyio.to_thread.run_sync(runtime.persona_manager.delete_persona, persona_id)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        if not deleted:
            return JSONResponse({"ok": False, "error": f"Persona '{persona_id}' not found."}, status_code=404)
        runtime.sse_bus.publish("personas_updated", {"persona_id": persona_id, "action": "delete"})
        return JSONResponse({"ok": True, "deleted": True, "persona_id": persona_id})

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    body_dict = dict(body)
    body_dict["id"] = persona_id
    analyst_id, _ = _active_analyst(runtime, request)

    def _update() -> Any:
        return runtime.persona_manager.upsert_persona(body_dict, actor=analyst_id or "admin")

    try:
        saved = await anyio.to_thread.run_sync(_update)
    except (ValueError, ValidationError) as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    runtime.sse_bus.publish("personas_updated", {"persona_id": saved.id, "action": "update"})
    return JSONResponse({"ok": True, "persona": redact_web_payload(saved.model_dump())})


async def ai_persona_create_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    if not _can_mutate_personas(request):
        return JSONResponse(
            {"ok": False, "error": "Admin or Tier-2 unlock required to create personas."},
            status_code=403,
        )
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    analyst_id, _ = _active_analyst(runtime, request)

    def _create() -> Any:
        return runtime.persona_manager.upsert_persona(dict(body), actor=analyst_id or "admin")

    try:
        saved = await anyio.to_thread.run_sync(_create)
    except (ValueError, ValidationError) as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    runtime.sse_bus.publish("personas_updated", {"persona_id": saved.id, "action": "create"})
    return JSONResponse({"ok": True, "persona": redact_web_payload(saved.model_dump())}, status_code=201)


async def ai_persona_reset_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    if not _can_mutate_personas(request):
        return JSONResponse(
            {"ok": False, "error": "Admin or Tier-2 unlock required to reset personas."},
            status_code=403,
        )
    persona_id = str(request.path_params.get("persona_id") or "").strip()
    try:
        saved = await anyio.to_thread.run_sync(runtime.persona_manager.reset_builtin, persona_id)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    runtime.sse_bus.publish("personas_updated", {"persona_id": saved.id, "action": "reset"})
    return JSONResponse({"ok": True, "persona": redact_web_payload(saved.model_dump())})


async def ai_persona_export_endpoint(request: Request) -> Any:
    runtime: WebRuntimeState = request.app.state.runtime
    persona_id = str(request.path_params.get("persona_id") or "").strip()
    try:
        md = await anyio.to_thread.run_sync(runtime.persona_manager.export_markdown, persona_id)
    except KeyError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)
    return PlainTextResponse(
        md,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{persona_id}.md"'},
    )


async def ai_persona_import_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    if not _can_mutate_personas(request):
        return JSONResponse(
            {"ok": False, "error": "Admin or Tier-2 unlock required to import personas."},
            status_code=403,
        )
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    raw_md = str(body.get("markdown") or body.get("content") or "").strip()
    fallback_id = str(body.get("id") or "").strip()
    if not raw_md:
        return JSONResponse({"ok": False, "error": "Markdown content is required."}, status_code=400)

    analyst_id, _ = _active_analyst(runtime, request)

    def _imp() -> Any:
        return runtime.persona_manager.import_markdown(
            raw_md,
            fallback_id=fallback_id,
            actor=analyst_id or "admin",
        )

    try:
        saved = await anyio.to_thread.run_sync(_imp)
    except (ValueError, ValidationError) as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    runtime.sse_bus.publish("personas_updated", {"persona_id": saved.id, "action": "import"})
    return JSONResponse({"ok": True, "persona": redact_web_payload(saved.model_dump())}, status_code=201)
