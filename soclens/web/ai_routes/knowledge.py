"""Per-tenant SOC Knowledge Base CRUD, environment discovery, and tenant mapping endpoints."""

from __future__ import annotations

from typing import Any

import anyio
from starlette.requests import Request

from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    is_request_admin,
    is_request_tier2,
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState

from .common import (
    _active_analyst,
    _entry_to_dict,
    _normalize_optional_provider,
    _normalize_request_model,
    _optional_runtime_llm_factory,
    _parse_json_body,
    _parse_learn_tags,
)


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
