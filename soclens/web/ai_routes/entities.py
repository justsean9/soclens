"""Entity Graph explorer, shortest attack-path, alias merge, and pin/lock endpoints."""

from __future__ import annotations

from typing import Any

import anyio
from starlette.requests import Request

from soclens.agent.learning.alias_resolver import find_alias_candidates
from soclens.agent.learning.graph_engine import EntityGraphEngine
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    is_request_admin,
    is_request_tier2,
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState

from .common import _parse_json_body


def _can_mutate_entities(request: Request) -> bool:
    return bool(is_request_admin(request) or is_request_tier2(request))


async def knowledge_entities_list_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    entity_type = (qp.get("entity_type") or "").strip() or None
    tenant_id = (qp.get("tenant_id") or "").strip() or None
    query = (qp.get("q") or "").strip() or None
    try:
        limit = max(1, min(int(qp.get("limit") or 200), 2000))
    except ValueError:
        limit = 200

    def _run() -> dict[str, Any]:
        rows = runtime.storage.list_entities(
            entity_type=entity_type,
            tenant_id=tenant_id,
            query=query,
            limit=limit,
        )
        return {"ok": True, "entities": redact_web_payload(rows)}

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_entities_graph_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    query = (qp.get("q") or "").strip()
    tenant_id = (qp.get("tenant_id") or "").strip() or None
    try:
        max_hops = max(1, min(int(qp.get("max_hops") or 2), 4))
    except ValueError:
        max_hops = 2
    as_of_raw = (qp.get("as_of") or "").strip()
    as_of_epoch: float | None = None
    if as_of_raw:
        try:
            as_of_epoch = float(as_of_raw)
        except ValueError:
            as_of_epoch = None

    def _run() -> dict[str, Any]:
        engine = EntityGraphEngine(runtime.storage)
        payload = engine.to_cytoscape_elements(
            query=query,
            tenant_id=tenant_id,
            as_of_epoch=as_of_epoch,
            max_hops=max_hops,
        )
        return {"ok": True, **redact_web_payload(payload)}

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_entities_path_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    src = (qp.get("src") or "").strip()
    dst = (qp.get("dst") or "").strip()
    tenant_id = (qp.get("tenant_id") or "").strip() or None
    if not src or not dst:
        return JSONResponse({"ok": False, "error": "Both src and dst are required."}, status_code=400)
    as_of_raw = (qp.get("as_of") or "").strip()
    as_of_epoch: float | None = None
    if as_of_raw:
        try:
            as_of_epoch = float(as_of_raw)
        except ValueError:
            as_of_epoch = None

    def _run() -> dict[str, Any]:
        engine = EntityGraphEngine(runtime.storage)
        paths = engine.shortest_attack_paths(src, dst, as_of_epoch=as_of_epoch, tenant_id=tenant_id)
        return {"ok": True, "paths": redact_web_payload(paths)}

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_entities_centrality_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    tenant_id = (request.query_params.get("tenant_id") or "").strip() or None

    def _run() -> dict[str, Any]:
        engine = EntityGraphEngine(runtime.storage)
        nodes = engine.high_centrality_nodes(tenant_id=tenant_id, top_n=12)
        return {"ok": True, "nodes": redact_web_payload(nodes)}

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_entities_duplicates_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    tenant_id = (request.query_params.get("tenant_id") or "").strip() or None

    def _run() -> dict[str, Any]:
        entities = runtime.storage.list_entities(tenant_id=tenant_id, limit=500)
        candidates = find_alias_candidates(entities)
        return {"ok": True, "candidates": redact_web_payload(candidates)}

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_entity_pin_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    if not _can_mutate_entities(request):
        return JSONResponse({"ok": False, "error": "Admin or Tier-2 unlock required."}, status_code=403)
    entity_id = str(request.path_params.get("entity_id") or "").strip()
    try:
        body = await _parse_json_body(request)
        locked = parse_strict_bool(body.get("locked"), field_name="locked", default=True)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    updated = await anyio.to_thread.run_sync(runtime.storage.set_entity_locked, entity_id, locked)
    if updated is None:
        return JSONResponse({"ok": False, "error": f"Entity '{entity_id}' not found."}, status_code=404)
    return JSONResponse({"ok": True, "entity": redact_web_payload(updated)})


async def knowledge_entities_merge_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    if not _can_mutate_entities(request):
        return JSONResponse({"ok": False, "error": "Admin or Tier-2 unlock required."}, status_code=403)
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    src_id = str(body.get("source_entity_id") or "").strip()
    dst_id = str(body.get("target_entity_id") or "").strip()
    if not src_id or not dst_id:
        return JSONResponse({"ok": False, "error": "source_entity_id and target_entity_id are required."}, status_code=400)
    merged = await anyio.to_thread.run_sync(runtime.storage.merge_entities, src_id, dst_id)
    if merged is None:
        return JSONResponse({"ok": False, "error": "Source or target entity not found."}, status_code=404)
    return JSONResponse({"ok": True, "entity": redact_web_payload(merged)})
