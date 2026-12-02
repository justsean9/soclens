"""Research, Splunk Core SPL, and Splunk Enterprise Security workbench routes."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

import anyio
from starlette.requests import Request

from soclens.agent.tools import validate_readonly_spl
from soclens.connectors.osint import OSINT_SOURCE_CATALOG
from soclens.connectors.splunk.rf_enrichment import SplunkRFEnricher
from soclens.connectors.splunk_es import (
    NOTABLE_STATUS_LABELS,
    SplunkESError,
)
from soclens.events import (
    CACHE_SOURCE_ES,
    entry_covered_seconds,
)
from soclens.events.filters import (
    SPLUNK_ES_PRESETS,
    SPLUNK_TIME_PRESETS,
    timestamp_matches_timeframe,
)
from soclens.intel_engines.research import OSINT_MODULES, RESEARCH_MODULES, research_target
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    is_request_admin,
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState
from soclens.web.workbenches.common import (
    _extract_created_note_id,
    _filter_items,
    _find_cached_item_for_action,
    _learn_note_response_aliases,
    _merge_action_note_into_updates,
    _parse_bounded_int,
    _parse_json_body,
    _publish_queue_cache_update,
    _record_workbench_error,
    _resolve_action_instance_from_cache,
    _resolve_actor_labels,
    _resolve_es_status_workflow,
    _supports_step_through_kwarg,
    logger,
)


async def research_sources_endpoint(request: Request) -> JSONResponse:
    sources = [
        {
            "id": spec.key,
            "label": spec.title,
            "short_name": spec.short_name,
            "category": spec.category,
            "tier": spec.tier,
            "description": spec.description,
        }
        for spec in OSINT_SOURCE_CATALOG
    ]
    return JSONResponse(
        {
            "ok": True,
            "rf_modules": list(RESEARCH_MODULES),
            "osint_modules": list(OSINT_MODULES),
            "osint_sources": sources,
        }
    )


async def research_run_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    target = str(body.get("target") or body.get("query") or "").strip()
    if not target:
        return JSONResponse({"ok": False, "error": "Target indicator or query is required."}, status_code=400)

    try:
        include_rf = parse_strict_bool(body.get("include_rf"), field_name="include_rf", default=True)
        include_osint = parse_strict_bool(
            body.get("include_osint"), field_name="include_osint", default=True
        )
        deep = parse_strict_bool(body.get("deep"), field_name="deep", default=False)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    modules = body.get("modules") if isinstance(body.get("modules"), list) else None
    osint_sources = body.get("osint_sources") if isinstance(body.get("osint_sources"), list) else None
    explicit_type = str(body.get("explicit_type") or "").strip() or None
    links_timeframe = str(body.get("links_timeframe") or "-30d").strip() or "-30d"
    links_scope = str(body.get("links_scope") or "medium").strip() or "medium"
    try:
        limit = max(1, min(int(body.get("limit") or 20), 100))
    except (TypeError, ValueError):
        limit = 20

    def _run() -> tuple[dict[str, Any], int]:
        rf_client = runtime.get_rf_research_client() if include_rf else None
        osint_client = runtime.get_osint_client() if include_osint else None
        try:
            dossier = research_target(
                rf_client,
                target,
                explicit_type=explicit_type,
                modules=modules,
                deep=deep,
                links_scope=links_scope,
                links_timeframe=links_timeframe,
                limit=limit,
                include_rf=include_rf and rf_client is not None,
                include_osint=include_osint,
                osint_sources=osint_sources,
                osint_client=osint_client,
                workspace_dir=runtime.workspace_dir,
                access_registry=runtime.api_access,
            )
            dossier_dict = dossier.to_dict() if hasattr(dossier, "to_dict") else {}
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        return {"ok": True, "dossier": redact_web_payload(dossier_dict)}, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def splunk_search_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    spl = str(body.get("spl") or body.get("query") or "").strip()
    if not spl:
        return JSONResponse({"ok": False, "error": "SPL query is required."}, status_code=400)

    allowed, reason = validate_readonly_spl(spl)
    if not allowed:
        return JSONResponse(
            {"ok": False, "blocked": True, "error": f"Read-only SPL policy blocked query: {reason}"},
            status_code=400,
        )

    earliest = str(body.get("earliest") or "-24h").strip() or "-24h"
    latest = str(body.get("latest") or "now").strip() or "now"
    app = str(body.get("app") or "").strip() or None
    try:
        count = max(1, min(int(body.get("count") or body.get("limit") or 100), 1000))
        offset = max(0, int(body.get("offset") or 0))
    except (TypeError, ValueError):
        count, offset = 100, 0

    def _run() -> tuple[dict[str, Any], int]:
        client = runtime.get_splunk_client()
        if client is None:
            return {"ok": False, "error": "Splunk is not configured."}, 400
        try:
            result = client.run_search(
                spl,
                earliest=earliest,
                latest=latest,
                app=app,
                count=count,
                offset=offset,
            )
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        return {"ok": True, "result": redact_web_payload(result)}, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def splunk_metadata_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    kind = str(request.path_params.get("kind") or "indexes").strip()

    def _run() -> tuple[dict[str, Any], int]:
        client = runtime.get_splunk_client()
        if client is None:
            return {
                "ok": True,
                "configured": False,
                "items": [],
                "time_presets": list(SPLUNK_TIME_PRESETS),
            }, 200
        try:
            if kind == "saved-searches":
                items = client.list_saved_searches()
            else:
                items = client.list_indexes()
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        return {
            "ok": True,
            "configured": True,
            "items": redact_web_payload(items),
            "time_presets": list(SPLUNK_TIME_PRESETS),
        }, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def splunk_es_notables_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    if request.method.upper() == "POST":
        try:
            body = await _parse_json_body(request)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    else:
        qp = request.query_params
        body = {
            "view": qp.get("view") or "notables",
            "earliest": qp.get("earliest") or "-24h",
            "latest": qp.get("latest") or "now",
            "urgency": qp.get("urgency") or None,
            "status": qp.get("status") or None,
            "q": qp.get("q") or "",
            "live": str(qp.get("live") or "").lower() in ("1", "true", "yes"),
        }
        if "limit" in qp:
            body["limit"] = qp.get("limit")

    view = str(body.get("view") or "notables").strip()
    q = str(body.get("q") or "").strip()
    try:
        live = parse_strict_bool(body.get("live"), field_name="live", default=False)
        limit_val = _parse_bounded_int(body.get("limit"), field_name="limit", default=100, min_val=1, max_val=500)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        inst_id = str(body.get("instance_id") or "").strip() or None
        es = runtime.get_splunk_es_client(instance_id=inst_id) if (inst_id and inst_id != "primary") else runtime.get_splunk_es_client()
        if es is None or (not live and view == "notables"):
            if not live:
                runtime._sync_hydrate_from_storage([CACHE_SOURCE_ES], emit_sse=False)
            cached = runtime.alert_cache.get(CACHE_SOURCE_ES)
            if cached is None and not live and view == "notables":
                runtime.wait_for_alert_preload([CACHE_SOURCE_ES], timeout=2.0)
                cached = runtime.alert_cache.get(CACHE_SOURCE_ES)
            if cached is not None and not live:
                cached_items = [dict(x) for x in cached.items]
                if entry_covered_seconds(cached) > 86400.0:
                    cached_items = [
                        x
                        for x in cached_items
                        if not (
                            (x.get("_time") or x.get("time") or x.get("timestamp") or x.get("created"))
                            and not timestamp_matches_timeframe(
                                x.get("_time") or x.get("time") or x.get("timestamp") or x.get("created"),
                                "last_24h",
                            )
                        )
                    ]
                items = _filter_items(cached_items, q)
                logger.info("Splunk ES %s served %d item(s) from cache.", view, len(items))
                return {
                    "ok": True,
                    "source": "cache",
                    "view": view,
                    "items": redact_web_payload(items),
                    "presets": list(SPLUNK_ES_PRESETS),
                    "status_labels": dict(NOTABLE_STATUS_LABELS),
                }, 200
            if es is None:
                return {
                    "ok": True,
                    "source": "unconfigured",
                    "view": view,
                    "items": [],
                    "presets": list(SPLUNK_ES_PRESETS),
                    "status_labels": dict(NOTABLE_STATUS_LABELS),
                }, 200

        try:
            if view == "correlations":
                items = es.list_correlation_searches()
            elif view == "threat_intel":
                collection = str(body.get("collection") or "ip_intel").strip() or "ip_intel"
                items = es.query_threat_intel(collection)
            elif view == "risk":
                items = es.list_risk_events(
                    earliest=str(body.get("earliest") or "-24h"),
                    latest=str(body.get("latest") or "now"),
                )
            elif view == "assets_identities":
                entity = q or str(body.get("entity") or "")
                kind = str(body.get("entity_kind") or "assets")
                if not entity:
                    items = []
                elif kind == "identities":
                    items = es.lookup_identity(entity)
                else:
                    items = es.lookup_asset(entity)
            else:
                earliest = str(body.get("earliest") or "-24h")
                latest = str(body.get("latest") or "now")
                urgency = body.get("urgency") or None
                status_filter = body.get("status") or None
                if hasattr(es, "query_findings_hybrid"):
                    hybrid_res = es.query_findings_hybrid(
                        earliest=earliest,
                        latest=latest,
                        urgency=urgency,
                        status=status_filter,
                        search_text=q or None,
                        limit=limit_val,
                    )
                    if isinstance(hybrid_res, dict):
                        items = [
                            dict(x)
                            for x in (hybrid_res.get("items") or [])
                            if isinstance(x, dict)
                        ]
                    elif isinstance(hybrid_res, list):
                        items = [dict(x) for x in hybrid_res if isinstance(x, dict)]
                    else:
                        items = []
                else:
                    items = es.list_notables(
                        earliest=earliest,
                        latest=latest,
                        urgency=urgency,
                        status=status_filter,
                        search_text=q or None,
                        limit=limit_val,
                    )
                runtime.store_workbench_24h_items(CACHE_SOURCE_ES, items)
                runtime._clear_source_error(CACHE_SOURCE_ES)
        except Exception as exc:
            _record_workbench_error(
                runtime,
                service="splunk_es",
                cache_source=CACHE_SOURCE_ES if view == "notables" else None,
                capability="splunk_es",
                endpoint=f"/api/splunk-es/notables?view={view}",
                method=request.method,
                exc=exc,
            )
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        filtered = _filter_items([dict(x) for x in items], q) if view != "notables" else items
        logger.info("Splunk ES %s loaded %d item(s) (live).", view, len(filtered))
        return {
            "ok": True,
            "source": "live",
            "view": view,
            "items": redact_web_payload(filtered),
            "presets": list(SPLUNK_ES_PRESETS),
            "status_labels": dict(NOTABLE_STATUS_LABELS),
        }, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def splunk_es_closing_schema_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    refresh = str(request.query_params.get("refresh") or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    inst_id = str(request.query_params.get("instance_id") or "").strip() or None
    schema = await anyio.to_thread.run_sync(
        lambda: (
            runtime.get_es_closing_schema(force_refresh=refresh, instance_id=inst_id)
            if inst_id
            else runtime.get_es_closing_schema(force_refresh=refresh)
        )
    )
    return JSONResponse(redact_web_payload({"ok": True, **schema}))


async def splunk_es_action_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    action = str(request.path_params.get("action") or "").strip()
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    try:
        body_dry_run = parse_strict_bool(body.get("dry_run"), field_name="dry_run", default=False)
        double_confirmed = parse_strict_bool(
            body.get("double_confirmed"), field_name="double_confirmed", default=False
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    effective_dry_run = runtime.dry_run or body_dry_run

    if action == "correlation-toggle":
        if not is_request_admin(request):
            return JSONResponse(
                {
                    "ok": False,
                    "error": "Admin mode (--admin) required to toggle correlation searches.",
                },
                status_code=403,
            )
        if not effective_dry_run and not double_confirmed:
            return JSONResponse({"ok": False, "error": "Double confirmation required."}, status_code=400)
        name = str(body.get("name") or "").strip()
        if not name:
            return JSONResponse(
                {"ok": False, "error": "Correlation search name is required."},
                status_code=400,
            )
        try:
            corr_enabled = parse_strict_bool(body.get("enabled", True), field_name="enabled", default=True)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        if effective_dry_run:
            return JSONResponse(
                redact_web_payload(
                    {
                        "ok": True,
                        "dry_run": True,
                        "action": action,
                        "planned_endpoint": f"/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches/{quote(name, safe='')}",
                        "payload": {"disabled": "0" if corr_enabled else "1"},
                    }
                )
            )
    elif action in ("action", "triage"):
        raw_ids = body.get("record_ids")
        if isinstance(raw_ids, list):
            record_ids = [str(rid).strip() for rid in raw_ids if str(rid).strip()]
        else:
            record_ids = []
        if not record_ids:
            fallback_id = str(
                body.get("event_id") or body.get("finding_id") or body.get("id") or ""
            ).strip()
            if fallback_id:
                record_ids = [fallback_id]
        if not record_ids:
            return JSONResponse(
                {"ok": False, "error": "record_ids or event_id is required."},
                status_code=400,
            )
        if not effective_dry_run and not double_confirmed:
            return JSONResponse(
                {"ok": False, "error": "Double confirmation required for Splunk ES triage."},
                status_code=400,
            )

        status_val = body.get("status")
        urgency_val = body.get("urgency")
        owner_val = body.get("owner")
        disposition_val = body.get("disposition")
        comment_val = str(body.get("comment") or body.get("note") or "").strip()
        try:
            create_note_flag = parse_strict_bool(
                body.get("create_investigation_note"),
                field_name="create_investigation_note",
                default=True,
            )
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

        if effective_dry_run:
            inst_id_dry = str(body.get("instance_id") or "").strip() or None
            is_closed, in_prog_label, target_label = _resolve_es_status_workflow(
                runtime,
                instance_id=inst_id_dry,
                status_val=status_val,
            )
            planned_payload: dict[str, Any] = {"record_ids": record_ids}
            if status_val is not None:
                planned_payload["status"] = status_val
            if disposition_val is not None:
                planned_payload["disposition"] = disposition_val
            if urgency_val is not None:
                planned_payload["urgency"] = urgency_val
            if owner_val is not None:
                planned_payload["owner"] = owner_val
            if comment_val:
                planned_payload["comment"] = comment_val
            note_endpoints = (
                [
                    f"/servicesNS/nobody/missioncontrol/public/v2/investigations/{quote(rid, safe='')}/notes"
                    for rid in record_ids
                ]
                if (comment_val and create_note_flag)
                else []
            )
            dry_resp: dict[str, Any] = {
                "ok": True,
                "dry_run": True,
                "action": action,
                "planned_endpoint": "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
                "fallback_endpoint": "/services/notable_update",
                "payload": planned_payload,
                "note_endpoints": note_endpoints,
            }
            if is_closed:
                step1_payload: dict[str, Any] = {
                    "record_ids": record_ids,
                    "status": in_prog_label,
                }
                if owner_val is not None:
                    step1_payload["owner"] = owner_val
                dry_resp["status_workflow"] = [in_prog_label, target_label]
                dry_resp["planned_steps"] = [
                    {
                        "endpoint": dry_resp["planned_endpoint"],
                        "fallback_endpoint": dry_resp["fallback_endpoint"],
                        "payload": step1_payload,
                    },
                    {
                        "endpoint": dry_resp["planned_endpoint"],
                        "fallback_endpoint": dry_resp["fallback_endpoint"],
                        "payload": planned_payload,
                    },
                ]
            return JSONResponse(redact_web_payload(dry_resp))
    elif action == "enrich-rf":
        pass
    else:
        return JSONResponse({"ok": False, "error": f"Unknown Splunk ES action: {action}"}, status_code=404)

    def _run() -> tuple[dict[str, Any], int]:
        raw_ids = body.get("record_ids")
        record_ids = (
            [str(rid).strip() for rid in raw_ids if str(rid).strip()]
            if isinstance(raw_ids, list)
            else []
        )
        if not record_ids:
            fallback_id = str(
                body.get("event_id") or body.get("finding_id") or body.get("id") or ""
            ).strip()
            if fallback_id:
                record_ids = [fallback_id]
        explicit_inst_id = str(body.get("instance_id") or "").strip() or None
        event_key_in = str(body.get("event_key") or "").strip()
        try:
            inst_id, cached_es = (
                _resolve_action_instance_from_cache(
                    runtime,
                    cache_source=CACHE_SOURCE_ES,
                    target_ids=record_ids,
                    event_key=event_key_in,
                    explicit_instance_id=explicit_inst_id,
                )
                if action in ("action", "triage")
                else (explicit_inst_id, runtime.alert_cache.get(CACHE_SOURCE_ES))
            )
        except ValueError as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        if action == "enrich-rf":
            es = None
        else:
            es = runtime.get_personal_splunk_es_client(instance_id=inst_id)
            if es is None:
                return runtime.describe_missing_personal_credential_payload(
                    "Splunk ES", service="splunk", instance_id=inst_id
                ), 400
        try:
            if action in ("action", "triage"):
                assert es is not None
                comment_val = str(body.get("comment") or body.get("note") or "").strip()
                separate_note = bool(
                    comment_val and create_note_flag and callable(getattr(es, "create_note", None))
                )
                inline_comment = None if separate_note else (comment_val or None)
                is_closed_live, _in_prog_lbl, _tgt_lbl = _resolve_es_status_workflow(
                    runtime,
                    instance_id=inst_id,
                    status_val=body.get("status"),
                    es=es,
                )
                if hasattr(es, "triage_findings_hybrid"):
                    hybrid_fn = es.triage_findings_hybrid
                    if _supports_step_through_kwarg(hybrid_fn):
                        res = hybrid_fn(
                            record_ids,
                            status=body.get("status"),
                            urgency=body.get("urgency"),
                            owner=body.get("owner"),
                            disposition=body.get("disposition"),
                            note=inline_comment,
                            step_through_in_progress=True,
                        )
                    else:
                        if is_closed_live:
                            hybrid_fn(
                                record_ids,
                                status="2",
                                owner=body.get("owner"),
                            )
                        res = hybrid_fn(
                            record_ids,
                            status=body.get("status"),
                            urgency=body.get("urgency"),
                            owner=body.get("owner"),
                            disposition=body.get("disposition"),
                            note=inline_comment,
                        )
                else:
                    update_fn = es.update_notable
                    if _supports_step_through_kwarg(update_fn):
                        res = update_fn(
                            record_ids,
                            status=body.get("status"),
                            urgency=body.get("urgency"),
                            owner=body.get("owner"),
                            disposition=body.get("disposition"),
                            comment=inline_comment,
                            step_through_in_progress=True,
                        )
                    else:
                        if is_closed_live:
                            update_fn(
                                record_ids,
                                status="2",
                                owner=body.get("owner"),
                            )
                        res = update_fn(
                            record_ids,
                            status=body.get("status"),
                            urgency=body.get("urgency"),
                            owner=body.get("owner"),
                            comment=inline_comment,
                        )
                aid_es, actor_lbl_es = _resolve_actor_labels(runtime, request)
                es_author_resolver = runtime.make_note_author_resolver(
                    analyst_id=aid_es,
                    display_name=actor_lbl_es,
                )
                notes_created: list[dict[str, Any]] = []
                created_note_ids: dict[str, str] = {}
                triage_used_legacy = isinstance(res, Mapping) and res.get("backend") == "notable_update"
                if separate_note:
                    for rid in record_ids:
                        if not runtime.claim_recent_note_submission(
                            source_kind="splunk_es",
                            native_id=rid,
                            note_text=comment_val,
                        ):
                            notes_created.append(
                                {"record_id": rid, "ok": True, "deduplicated": True}
                            )
                            continue
                        try:
                            if triage_used_legacy and callable(getattr(es, "update_notable", None)):
                                fb_kw: dict[str, Any] = {"comment": comment_val}
                                if _supports_step_through_kwarg(es.update_notable):
                                    fb_kw["step_through_in_progress"] = False
                                note_res = es.update_notable([rid], **fb_kw)
                            else:
                                try:
                                    note_res = es.create_note(rid, content=comment_val)
                                except SplunkESError as note_err:
                                    if note_err.status_code == 404 and callable(getattr(es, "update_notable", None)):
                                        fb_kw = {"comment": comment_val}
                                        if _supports_step_through_kwarg(es.update_notable):
                                            fb_kw["step_through_in_progress"] = False
                                        note_res = es.update_notable([rid], **fb_kw)
                                    else:
                                        raise
                            _learn_note_response_aliases(
                                runtime, note_res, actor_label=actor_lbl_es
                            )
                            nid_created = _extract_created_note_id(note_res)
                            if nid_created:
                                created_note_ids[rid] = nid_created
                            notes_created.append({"record_id": rid, "ok": True, "result": note_res})
                        except Exception as note_exc:
                            runtime.release_recent_note_submission(
                                source_kind="splunk_es",
                                native_id=rid,
                                note_text=comment_val,
                            )
                            notes_created.append(
                                {
                                    "record_id": rid,
                                    "ok": False,
                                    "error": str(redact_web_payload(str(note_exc))),
                                }
                            )
                es_cache_updated = False
                cached_notes_out: list[dict[str, Any]] = []
                cached_notes_cnt = 0
                cached_latest_note = ""
                if cached_es is None:
                    cached_es = runtime.alert_cache.get(CACHE_SOURCE_ES)
                if cached_es is not None:
                    st_val_in = body.get("status")
                    disp_val_in = body.get("disposition")
                    own_val_in = body.get("owner")
                    urg_val_in = body.get("urgency")
                    es_details = (
                        dict(cached_es.meta.get("details") or {})
                        if isinstance(cached_es.meta, Mapping)
                        and isinstance(cached_es.meta.get("details"), Mapping)
                        else {}
                    )
                    for rid in record_ids:
                        upd_es: dict[str, Any] = {}
                        if st_val_in is not None and str(st_val_in).strip() != "":
                            _ic, _ip, tgt_lbl = _resolve_es_status_workflow(
                                runtime, instance_id=inst_id, status_val=st_val_in, es=es
                            )
                            upd_es["status"] = st_val_in
                            if tgt_lbl:
                                upd_es["status_label"] = tgt_lbl
                        if disp_val_in is not None and str(disp_val_in).strip() != "":
                            upd_es["disposition"] = str(disp_val_in).strip()
                        if own_val_in is not None and str(own_val_in).strip() != "":
                            upd_es["owner"] = str(own_val_in).strip()
                        if urg_val_in is not None and str(urg_val_in).strip() != "":
                            upd_es["urgency"] = str(urg_val_in).strip().lower()
                        det_update_es: dict[str, Any] | None = None
                        if comment_val:
                            upd_es["comment"] = comment_val
                            existing_es_item = _find_cached_item_for_action(
                                cached_es, rid, instance_id=inst_id
                            )
                            cached_notes_out, cached_notes_cnt, cached_latest_note = (
                                _merge_action_note_into_updates(
                                    upd_es,
                                    existing_es_item,
                                    note_text=comment_val,
                                    author=actor_lbl_es,
                                    cache_source=CACHE_SOURCE_ES,
                                    source_kind="splunk_es",
                                    note_id=created_note_ids.get(rid, ""),
                                    author_resolver=es_author_resolver,
                                )
                            )
                            existing_es_det = es_details.get(rid)
                            if isinstance(existing_es_det, Mapping):
                                det_copy = dict(existing_es_det)
                                det_copy["notes"] = cached_notes_out
                                det_update_es = det_copy
                            else:
                                det_update_es = {"notes": cached_notes_out}
                        if upd_es and runtime.alert_cache.update_cached_item(
                            CACHE_SOURCE_ES,
                            rid,
                            item_updates=upd_es,
                            detail=det_update_es,
                            instance_id=inst_id,
                        ):
                            es_cache_updated = True
                    if es_cache_updated:
                        _publish_queue_cache_update(runtime, CACHE_SOURCE_ES)
                return {
                    "ok": True,
                    "action": action,
                    "cache_updated": es_cache_updated,
                    "cached_notes": redact_web_payload(cached_notes_out),
                    "cached_notes_count": cached_notes_cnt,
                    "cached_latest_note": redact_web_payload(cached_latest_note),
                    "result": redact_web_payload(res),
                    "notes": redact_web_payload(notes_created),
                }, 200
            if action == "enrich-rf":
                rf = runtime.get_rf_client()
                if rf is None:
                    return {"ok": False, "error": "Recorded Future token is not configured."}, 400
                enricher = SplunkRFEnricher(rf)
                raw_events = body.get("events")
                events: list[dict[str, Any]] = (
                    [e for e in raw_events if isinstance(e, dict)]
                    if isinstance(raw_events, list)
                    else []
                )
                enriched = enricher.enrich_events(events)
                return {"ok": True, "result": redact_web_payload(enriched)}, 200
            if action == "correlation-toggle":
                assert es is not None
                name = str(body.get("name") or "").strip()
                res = es.set_correlation_search_enabled(name, enabled=corr_enabled)
                return {"ok": True, "result": redact_web_payload(res)}, 200
            return {"ok": False, "error": f"Unknown Splunk ES action: {action}"}, 404
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)

