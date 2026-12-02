"""SentinelOne threats, agents, Deep Visibility subviews, case actions, and site mappings."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import anyio
from starlette.requests import Request

from soclens.alert_cache import (
    CACHE_SOURCE_S1,
    entry_covered_seconds,
)
from soclens.config import get_s1_tier_config
from soclens.event_tracker import (
    infer_s1_source_kind,
)
from soclens.filters import (
    S1_PRESETS_BY_VIEW,
    timestamp_matches_timeframe,
)
from soclens.sentinelone import ANALYST_VERDICTS, INCIDENT_STATUSES
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    is_request_admin,
    is_request_tier2,
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState
from soclens.web.workbenches.common import (
    _ALLOWED_S1_VIEWS,
    _FORBIDDEN_S1_ACTION_TOKENS,
    _FORBIDDEN_S1_VIEWS,
    _S1_POLICY_ERROR,
    ALLOWED_S1_CASE_ACTIONS,
    FORBIDDEN_S1_POLICY_ACTIONS,
    _append_s1_incident_status_calls,
    _apply_s1_incident_status,
    _as_map,
    _extract_created_note_id,
    _fetch_s1_live_view_items,
    _filter_items,
    _find_cached_item_for_action,
    _merge_action_note_into_updates,
    _parse_json_body,
    _publish_queue_cache_update,
    _record_workbench_error,
    _resolve_action_instance_from_cache,
    _resolve_actor_labels,
    _resolve_s1_target_clients,
    _verify_s1_mutation_outcome,
    logger,
)


async def s1_threats_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    q = str(qp.get("q") or "").strip()
    live = str(qp.get("live") or "").lower() in ("1", "true", "yes")
    source_kind = str(qp.get("source") or "threats").strip()

    def _run() -> tuple[dict[str, Any], int]:
        inst_id = str(qp.get("instance_id") or "").strip() or None
        s1_clients = _resolve_s1_target_clients(runtime, instance_id=inst_id)
        if not s1_clients or (not live and source_kind == "threats"):
            if not live:
                runtime._sync_hydrate_from_storage([CACHE_SOURCE_S1], emit_sse=False)
            cached = runtime.alert_cache.get(CACHE_SOURCE_S1)
            if cached is None and not live and source_kind == "threats":
                runtime.wait_for_alert_preload([CACHE_SOURCE_S1], timeout=2.0)
                cached = runtime.alert_cache.get(CACHE_SOURCE_S1)
            if cached is not None and not live:
                cached_items = [dict(x) for x in cached.items]
                if inst_id:
                    cached_items = [
                        x
                        for x in cached_items
                        if str(x.get("_instance_id") or "").strip() == inst_id
                        or (inst_id == "primary" and not str(x.get("_instance_id") or "").strip())
                    ]
                if entry_covered_seconds(cached) > 86400.0:
                    sliced_items: list[dict[str, Any]] = []
                    for x in cached_items:
                        ti = _as_map(x.get("threatInfo"))
                        ai = _as_map(x.get("alertInfo"))
                        ts_val = (
                            x.get("createdAt")
                            or ti.get("createdAt")
                            or ai.get("createdAt")
                            or x.get("updatedAt")
                        )
                        if ts_val and not timestamp_matches_timeframe(ts_val, "last_24h"):
                            continue
                        sliced_items.append(x)
                    cached_items = sliced_items
                resolved_cached = runtime.s1_site_resolver.resolve_items(
                    cached_items,
                    allow_live_api=False,
                    persist=False,
                )
                items = _filter_items(resolved_cached, q)
                logger.info("SentinelOne %s served %d item(s) from cache.", source_kind, len(items))
                return {
                    "ok": True,
                    "source": "cache",
                    "items": redact_web_payload(items),
                    "presets": dict(S1_PRESETS_BY_VIEW),
                }, 200
            if not s1_clients:
                return {
                    "ok": True,
                    "source": "unconfigured",
                    "items": [],
                    "presets": dict(S1_PRESETS_BY_VIEW),
                }, 200

        try:
            configured, items, fetch_exc = _fetch_s1_live_view_items(
                runtime,
                view=source_kind,
                query=q,
                limit=100,
                instance_id=inst_id,
            )
            if not configured:
                return {
                    "ok": True,
                    "source": "unconfigured",
                    "items": [],
                    "presets": dict(S1_PRESETS_BY_VIEW),
                }, 200
            if fetch_exc is not None:
                raise fetch_exc
            if source_kind not in ("cloud", "unified"):
                runtime.store_workbench_24h_items(CACHE_SOURCE_S1, items)
                runtime._clear_source_error(CACHE_SOURCE_S1)
        except Exception as exc:
            _record_workbench_error(
                runtime,
                service="sentinelone",
                cache_source=CACHE_SOURCE_S1 if source_kind == "threats" else None,
                capability="sentinelone",
                endpoint=f"/api/sentinelone/threats?source={source_kind}",
                method="GET",
                exc=exc,
            )
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        logger.info("SentinelOne %s loaded %d item(s) (live).", source_kind, len(items))
        return {
            "ok": True,
            "source": "live",
            "items": redact_web_payload(items),
            "presets": dict(S1_PRESETS_BY_VIEW),
        }, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


def _is_forbidden_s1_action(action: str) -> bool:
    low = action.strip().lower().replace("-", "_")
    if action.strip().lower() in FORBIDDEN_S1_POLICY_ACTIONS or low in FORBIDDEN_S1_POLICY_ACTIONS:
        return True
    if low in ALLOWED_S1_CASE_ACTIONS:
        return False
    return any(tok in low for tok in _FORBIDDEN_S1_ACTION_TOKENS)


async def s1_agents_endpoint(request: Request) -> JSONResponse:
    return JSONResponse(
        {
            "ok": False,
            "blocked_by_policy": True,
            "error": _S1_POLICY_ERROR,
        },
        status_code=403,
    )


async def s1_subview_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    view = str(request.path_params.get("view") or "").strip().lower()
    if view in _FORBIDDEN_S1_VIEWS:
        return JSONResponse(
            {
                "ok": False,
                "blocked_by_policy": True,
                "error": _S1_POLICY_ERROR,
            },
            status_code=403,
        )
    if view not in _ALLOWED_S1_VIEWS:
        return JSONResponse({"ok": False, "error": f"Unknown S1 view: {view}"}, status_code=404)

    qp = request.query_params
    q = str(qp.get("q") or "").strip()
    live = str(qp.get("live") or "").lower() in ("1", "true", "yes")
    threat_id = str(qp.get("threat_id") or "").strip()
    inst_id_param = str(qp.get("instance_id") or "").strip() or None
    try:
        limit = max(1, min(int(qp.get("limit") or 100), 500))
    except ValueError:
        limit = 100

    if view == "timeline" and not threat_id:
        return JSONResponse({"ok": False, "error": "threat_id is required for timeline view."}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        if view == "threats" and not live:
            runtime._sync_hydrate_from_storage([CACHE_SOURCE_S1], emit_sse=False)
            cached = runtime.alert_cache.get(CACHE_SOURCE_S1)
            if cached is None:
                runtime.wait_for_alert_preload([CACHE_SOURCE_S1], timeout=2.0)
                cached = runtime.alert_cache.get(CACHE_SOURCE_S1)
            if cached is not None:
                cached_items = [dict(x) for x in cached.items]
                if inst_id_param:
                    cached_items = [
                        x
                        for x in cached_items
                        if str(x.get("_instance_id") or "").strip() == inst_id_param
                        or (
                            inst_id_param == "primary"
                            and not str(x.get("_instance_id") or "").strip()
                        )
                    ]
                resolved_cached = runtime.s1_site_resolver.resolve_items(
                    cached_items,
                    allow_live_api=False,
                    persist=False,
                )
                items = _filter_items(resolved_cached, q)
                return {
                    "ok": True,
                    "source": "cache",
                    "view": view,
                    "items": redact_web_payload(items[:limit]),
                }, 200

        eff_inst_id = inst_id_param
        if view == "timeline" and not eff_inst_id and threat_id:
            try:
                eff_inst_id, _ = _resolve_action_instance_from_cache(
                    runtime,
                    cache_source=CACHE_SOURCE_S1,
                    target_ids=[threat_id],
                    explicit_instance_id=None,
                )
            except ValueError:
                eff_inst_id = None

        try:
            if view in ("unified", "threats", "cloud_alerts"):
                configured, items, fetch_exc = _fetch_s1_live_view_items(
                    runtime,
                    view=view,
                    query=q,
                    limit=limit,
                    instance_id=eff_inst_id,
                )
                if not configured:
                    return {"ok": True, "source": "unconfigured", "view": view, "items": []}, 200
                if fetch_exc is not None:
                    raise fetch_exc
                if view == "threats":
                    runtime.store_workbench_24h_items(CACHE_SOURCE_S1, items)
                    runtime._clear_source_error(CACHE_SOURCE_S1)
            else:
                tl_clients = _resolve_s1_target_clients(runtime, instance_id=eff_inst_id)
                if not tl_clients:
                    return {"ok": True, "source": "unconfigured", "view": view, "items": []}, 200
                items = tl_clients[0][2].get_threat_timeline(threat_id, limit=limit)
        except Exception as exc:
            _record_workbench_error(
                runtime,
                service="sentinelone",
                cache_source=CACHE_SOURCE_S1 if view == "threats" else None,
                capability="sentinelone",
                endpoint=f"/api/sentinelone/{view}",
                method="GET",
                exc=exc,
            )
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        logger.info("SentinelOne subview %s loaded %d item(s) (live).", view, len(items))
        return {"ok": True, "source": "live", "view": view, "items": redact_web_payload(items)}, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def s1_action_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    action = str(body.get("action") or "").strip()
    if not action:
        return JSONResponse({"ok": False, "error": "Missing SentinelOne action."}, status_code=400)

    if _is_forbidden_s1_action(action):
        return JSONResponse(
            {
                "ok": False,
                "blocked_by_policy": True,
                "error": _S1_POLICY_ERROR,
            },
            status_code=403,
        )

    if action not in ALLOWED_S1_CASE_ACTIONS:
        return JSONResponse(
            {"ok": False, "error": f"Unsupported SentinelOne action: {action}"},
            status_code=400,
        )

    raw_ids = body.get("ids")
    target_ids: list[str] = (
        [str(i).strip() for i in raw_ids if str(i).strip()]
        if isinstance(raw_ids, list)
        else []
    )
    if not target_ids:
        single_id = str(body.get("id") or body.get("threat_id") or body.get("alert_id") or "").strip()
        if single_id:
            target_ids = [single_id]
    if not target_ids:
        return JSONResponse(
            {"ok": False, "error": "At least one SentinelOne threat or cloud alert ID is required."},
            status_code=400,
        )

    target_type = str(body.get("target_type") or "threat").strip().lower()
    if action == "close_case" and target_type not in ("threat", "cloud_alert"):
        return JSONResponse(
            {"ok": False, "error": f"Invalid target_type {target_type!r}; expected 'threat' or 'cloud_alert'."},
            status_code=400,
        )

    verdict_raw = body.get("verdict")
    verdict = str(verdict_raw).strip().lower() if verdict_raw is not None and str(verdict_raw).strip() else None
    if action in ("update_threat_verdict", "update_cloud_alert_verdict") and verdict is None:
        verdict = "true_positive"
    if verdict is not None and verdict not in ANALYST_VERDICTS:
        return JSONResponse(
            {"ok": False, "error": f"Invalid SentinelOne analyst verdict: {verdict!r}."},
            status_code=400,
        )

    status_raw = body.get("status")
    inc_status = str(status_raw).strip().lower() if status_raw is not None and str(status_raw).strip() else None
    if action in ("update_threat_status", "update_cloud_alert_status") and inc_status is None:
        inc_status = "in_progress"
    if inc_status is not None and inc_status not in INCIDENT_STATUSES:
        return JSONResponse(
            {"ok": False, "error": f"Invalid SentinelOne incident status: {inc_status!r}."},
            status_code=400,
        )

    note = str(body.get("note") or body.get("text") or "").strip()
    if action == "add_threat_note" and not note:
        return JSONResponse({"ok": False, "error": "note text is required for add_threat_note."}, status_code=400)

    if action == "close_case" and verdict is None and inc_status is None and not note:
        verdict = "true_positive"
        inc_status = "resolved"

    planned_calls: list[dict[str, Any]] = []
    if action == "close_case":
        is_cloud = target_type == "cloud_alert"
        verdict_ep = (
            "/web/api/v2.1/cloud-detection/alerts/analyst-verdict"
            if is_cloud
            else "/web/api/v2.1/threats/analyst-verdict"
        )
        if verdict is not None:
            planned_calls.append(
                {
                    "method": "POST",
                    "endpoint": verdict_ep,
                    "payload": {
                        "filter": {"ids": target_ids},
                        "data": {"analystVerdict": verdict.upper() if is_cloud else verdict},
                    },
                }
            )
        if inc_status is not None:
            _append_s1_incident_status_calls(
                planned_calls,
                is_cloud=is_cloud,
                target_ids=target_ids,
                inc_status=inc_status,
            )
        if not is_cloud and note:
            for tid in target_ids:
                planned_calls.append(
                    {
                        "method": "POST",
                        "endpoint": "/web/api/v2.1/threats/notes",
                        "payload": {"filter": {"threatIds": [tid]}, "data": {"text": note}},
                    }
                )
    elif action == "update_threat_verdict":
        planned_calls.append(
            {
                "method": "POST",
                "endpoint": "/web/api/v2.1/threats/analyst-verdict",
                "payload": {"filter": {"ids": target_ids}, "data": {"analystVerdict": verdict}},
            }
        )
    elif action == "update_threat_status":
        _append_s1_incident_status_calls(
            planned_calls,
            is_cloud=False,
            target_ids=target_ids,
            inc_status=inc_status or "in_progress",
        )
    elif action == "add_threat_note":
        for tid in target_ids:
            planned_calls.append(
                {
                    "method": "POST",
                    "endpoint": "/web/api/v2.1/threats/notes",
                    "payload": {"filter": {"threatIds": [tid]}, "data": {"text": note}},
                }
            )
    elif action == "update_cloud_alert_verdict":
        planned_calls.append(
            {
                "method": "POST",
                "endpoint": "/web/api/v2.1/cloud-detection/alerts/analyst-verdict",
                "payload": {
                    "filter": {"ids": target_ids},
                    "data": {"analystVerdict": (verdict or "true_positive").upper()},
                },
            }
        )
    elif action == "update_cloud_alert_status":
        _append_s1_incident_status_calls(
            planned_calls,
            is_cloud=True,
            target_ids=target_ids,
            inc_status=inc_status or "in_progress",
        )

    if not planned_calls:
        return JSONResponse(
            {
                "ok": False,
                "error": "SentinelOne cloud_alert close_case requires verdict and/or status (cloud alerts do not support standalone notes).",
            },
            status_code=400,
        )

    try:
        body_dry_run = parse_strict_bool(body.get("dry_run"), field_name="dry_run", default=False)
        if "double_confirmed" in body:
            parse_strict_bool(
                body.get("double_confirmed"), field_name="double_confirmed", default=False
            )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    effective_dry_run = runtime.dry_run or body_dry_run
    if effective_dry_run:
        return JSONResponse(
            redact_web_payload(
                {
                    "ok": True,
                    "dry_run": True,
                    "action": action,
                    "target_type": target_type,
                    "planned_calls": planned_calls,
                }
            )
        )

    def _run() -> tuple[dict[str, Any], int]:
        event_key_in = str(body.get("event_key") or "").strip()
        try:
            inst_id, cached_s1 = _resolve_action_instance_from_cache(
                runtime,
                cache_source=CACHE_SOURCE_S1,
                target_ids=target_ids,
                event_key=event_key_in,
                explicit_instance_id=str(body.get("instance_id") or "").strip() or None,
            )
        except ValueError as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        s1 = runtime.get_personal_s1_client(instance_id=inst_id)
        if s1 is None:
            return runtime.describe_missing_personal_credential_payload(
                "SentinelOne", service="sentinelone", instance_id=inst_id
            ), 400
        s1_note_ids: dict[str, str] = {}
        try:
            res: Any
            if action == "close_case":
                case_results: dict[str, Any] = {}
                if target_type == "cloud_alert":
                    if verdict is not None:
                        case_results["verdict"] = s1.update_cloud_alert_verdict(target_ids, verdict)
                    if inc_status is not None:
                        case_results["status"] = _apply_s1_incident_status(
                            s1,
                            is_cloud=True,
                            target_ids=target_ids,
                            inc_status=inc_status,
                        )
                else:
                    if verdict is not None:
                        case_results["verdict"] = s1.update_threat_verdict(target_ids, verdict)
                    if inc_status is not None:
                        case_results["status"] = _apply_s1_incident_status(
                            s1,
                            is_cloud=False,
                            target_ids=target_ids,
                            inc_status=inc_status,
                        )
                    if note:
                        notes_out: list[Any] = []
                        for tid in target_ids:
                            if not runtime.claim_recent_note_submission(
                                source_kind="s1_threat",
                                native_id=tid,
                                note_text=note,
                            ):
                                notes_out.append({"deduplicated": True, "id": tid})
                                continue
                            try:
                                nr = s1.add_threat_note(tid, note)
                                notes_out.append(nr)
                                s1_nid = _extract_created_note_id(nr)
                                if s1_nid:
                                    s1_note_ids[tid] = s1_nid
                            except Exception:
                                runtime.release_recent_note_submission(
                                    source_kind="s1_threat",
                                    native_id=tid,
                                    note_text=note,
                                )
                                raise
                        case_results["notes"] = notes_out
                res = case_results
            elif action == "update_threat_verdict":
                res = s1.update_threat_verdict(target_ids, verdict or "true_positive")
            elif action == "update_threat_status":
                res = _apply_s1_incident_status(
                    s1,
                    is_cloud=False,
                    target_ids=target_ids,
                    inc_status=inc_status or "in_progress",
                )
            elif action == "add_threat_note":
                notes_out = []
                for tid in target_ids:
                    if not runtime.claim_recent_note_submission(
                        source_kind="s1_threat",
                        native_id=tid,
                        note_text=note,
                    ):
                        notes_out.append({"deduplicated": True, "id": tid})
                        continue
                    try:
                        nr = s1.add_threat_note(tid, note)
                        notes_out.append(nr)
                        s1_nid = _extract_created_note_id(nr)
                        if s1_nid:
                            s1_note_ids[tid] = s1_nid
                    except Exception:
                        runtime.release_recent_note_submission(
                            source_kind="s1_threat",
                            native_id=tid,
                            note_text=note,
                        )
                        raise
                res = notes_out
            elif action == "update_cloud_alert_verdict":
                res = s1.update_cloud_alert_verdict(target_ids, verdict or "true_positive")
            else:
                res = _apply_s1_incident_status(
                    s1,
                    is_cloud=True,
                    target_ids=target_ids,
                    inc_status=inc_status or "in_progress",
                )
        except Exception as exc:
            runtime.record_service_access_denial(
                "sentinelone",
                exc,
                capability="sentinelone",
                scope="personal",
                instance_id=inst_id,
            )
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        is_cloud = (action == "close_case" and target_type == "cloud_alert") or action in (
            "update_cloud_alert_verdict",
            "update_cloud_alert_status",
        )
        eff_verdict = (
            verdict
            if verdict is not None
            else ("true_positive" if action in ("update_threat_verdict", "update_cloud_alert_verdict") else None)
        )
        eff_status = (
            inc_status
            if inc_status is not None
            else ("in_progress" if action in ("update_threat_status", "update_cloud_alert_status") else None)
        )
        verify_err = _verify_s1_mutation_outcome(
            s1,
            action=action,
            is_cloud=is_cloud,
            target_ids=target_ids,
            res=res,
            eff_verdict=eff_verdict,
            eff_status=eff_status,
            instance_id=inst_id,
        )
        if verify_err:
            logger.warning("SentinelOne mutation verification failed: %s", verify_err)
            return {"ok": False, "error": str(redact_web_payload(verify_err))}, 400

        cache_updated = False
        s1_cached_notes: list[dict[str, Any]] = []
        s1_cached_cnt = 0
        s1_cached_latest = ""
        if cached_s1 is None:
            cached_s1 = runtime.alert_cache.get(CACHE_SOURCE_S1)
        s1_details = (
            dict(cached_s1.meta.get("details") or {})
            if cached_s1 is not None
            and isinstance(cached_s1.meta, Mapping)
            and isinstance(cached_s1.meta.get("details"), Mapping)
            else {}
        )
        aid_s1, actor_lbl = _resolve_actor_labels(runtime, request)
        s1_author_resolver = runtime.make_note_author_resolver(
            analyst_id=aid_s1,
            display_name=actor_lbl,
        )
        for tid in target_ids:
            item_updates: dict[str, Any] = {}
            if eff_verdict is not None:
                stored_verdict = eff_verdict.upper() if is_cloud else eff_verdict
                item_updates["analystVerdict"] = stored_verdict
                item_updates["verdict"] = eff_verdict
            if eff_status is not None:
                stored_status = eff_status.upper() if is_cloud else eff_status
                item_updates["incidentStatus"] = stored_status
                item_updates["status"] = eff_status
                item_updates["status_label"] = eff_status
            if note and not is_cloud:
                item_updates["latest_note"] = note
            existing_item = _find_cached_item_for_action(
                cached_s1, tid, instance_id=inst_id
            )
            det_update_s1: dict[str, Any] | None = None
            if note and not is_cloud and existing_item is not None:
                s1_cached_notes, s1_cached_cnt, s1_cached_latest = _merge_action_note_into_updates(
                    item_updates,
                    existing_item,
                    note_text=note,
                    author=actor_lbl,
                    cache_source=CACHE_SOURCE_S1,
                    source_kind=infer_s1_source_kind(existing_item),
                    note_id=s1_note_ids.get(tid, ""),
                    author_resolver=s1_author_resolver,
                )
                item_updates["noteExists"] = True
                existing_s1_det = s1_details.get(tid)
                if isinstance(existing_s1_det, Mapping):
                    det_copy = dict(existing_s1_det)
                    det_copy["notes"] = s1_cached_notes
                    det_update_s1 = det_copy
                else:
                    det_update_s1 = {"notes": s1_cached_notes}
            if existing_item is not None and (
                eff_verdict is not None or eff_status is not None
            ):
                sub_key = (
                    "alertInfo"
                    if (is_cloud or isinstance(existing_item.get("alertInfo"), Mapping))
                    else "threatInfo"
                )
                if isinstance(existing_item.get(sub_key), Mapping):
                    sub_copy = dict(existing_item[sub_key])
                    if eff_verdict is not None:
                        sub_copy["analystVerdict"] = (
                            eff_verdict.upper() if is_cloud else eff_verdict
                        )
                    if eff_status is not None:
                        sub_copy["incidentStatus"] = (
                            eff_status.upper() if is_cloud else eff_status
                        )
                    item_updates[sub_key] = sub_copy
                if isinstance(existing_item.get("raw"), Mapping):
                    raw_copy = dict(existing_item["raw"])
                    if eff_verdict is not None:
                        raw_copy["analystVerdict"] = (
                            eff_verdict.upper() if is_cloud else eff_verdict
                        )
                        raw_copy["verdict"] = eff_verdict
                    if eff_status is not None:
                        raw_copy["incidentStatus"] = (
                            eff_status.upper() if is_cloud else eff_status
                        )
                        raw_copy["status"] = eff_status
                    raw_sub = raw_copy.get(sub_key)
                    if isinstance(raw_sub, Mapping):
                        raw_sub_copy = dict(raw_sub)
                        if eff_verdict is not None:
                            raw_sub_copy["analystVerdict"] = (
                                eff_verdict.upper() if is_cloud else eff_verdict
                            )
                        if eff_status is not None:
                            raw_sub_copy["incidentStatus"] = (
                                eff_status.upper() if is_cloud else eff_status
                            )
                        raw_copy[sub_key] = raw_sub_copy
                    item_updates["raw"] = raw_copy
            if item_updates and runtime.alert_cache.update_cached_item(
                CACHE_SOURCE_S1,
                tid,
                item_updates=item_updates,
                detail=det_update_s1,
                instance_id=inst_id,
            ):
                cache_updated = True
        if cache_updated:
            _publish_queue_cache_update(runtime, CACHE_SOURCE_S1)

        return {
            "ok": True,
            "action": action,
            "cache_updated": cache_updated,
            "cached_notes": redact_web_payload(s1_cached_notes),
            "cached_notes_count": s1_cached_cnt,
            "cached_latest_note": redact_web_payload(s1_cached_latest),
            "result": redact_web_payload(res),
        }, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def s1_site_mappings_endpoint(request: Request) -> JSONResponse:
    """List, upsert/pin, or delete SentinelOne site_id -> site_name / tenant_id mappings."""
    runtime: WebRuntimeState = request.app.state.runtime
    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    method = request.method.upper()
    if method in ("POST", "DELETE") and not (
        is_request_admin(request) or is_request_tier2(request)
    ):
        return JSONResponse(
            {
                "ok": False,
                "error": "Tier 2 or Admin access is required to modify SentinelOne site mappings.",
            },
            status_code=403,
        )

    if method == "GET":
        def _get() -> dict[str, Any]:
            mappings = runtime.storage.list_s1_site_mappings()
            unmapped = runtime.s1_site_resolver.collect_unmapped_sites()
            return redact_web_payload(
                {
                    "ok": True,
                    "mappings": mappings,
                    "unmapped_sites": unmapped,
                    "total_mappings": len(mappings),
                    "unmapped_count": len(unmapped),
                }
            )

        return JSONResponse(await anyio.to_thread.run_sync(_get))

    if method == "POST":
        try:
            body = await _parse_json_body(request)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

        site_id = str(body.get("site_id") or "").strip()
        if not site_id:
            return JSONResponse({"ok": False, "error": "site_id is required."}, status_code=400)
        instance_id = str(body.get("instance_id") or "primary").strip() or "primary"
        site_name = str(body.get("site_name") or "").strip()
        tenant_id = str(body.get("tenant_id") or "").strip()
        if site_name and site_name.casefold() == site_id.casefold():
            site_name = ""
        if not site_name and not tenant_id:
            return JSONResponse(
                {"ok": False, "error": "Provide at least site_name or tenant_id."},
                status_code=400,
            )
        account_id = str(body.get("account_id") or "").strip()
        account_name = str(body.get("account_name") or "").strip()
        locked = bool(body.get("locked", True))
        note = str(body.get("note") or "").strip()
        analyst = runtime.get_analyst_identity()
        actor = str(
            analyst.get("analyst_name") or analyst.get("analyst_id") or "web-operator"
        ).strip()

        def _post() -> dict[str, Any]:
            tier_cfg = get_s1_tier_config()
            tier, derived_code, derived_tenant = tier_cfg.classify_site(
                site_name,
                site_id=site_id,
            )
            eff_tenant = tenant_id or str(derived_tenant or "").strip()
            eff_code = str(body.get("site_code") or derived_code or "").strip()
            eff_tier = str(body.get("tier") or tier or "").strip()
            evidence = {
                "summary": note or f"Manually mapped by {actor}",
                "updated_by": actor,
            }
            saved = runtime.storage.upsert_s1_site_mapping(
                site_id=site_id,
                instance_id=instance_id,
                site_name=site_name,
                tenant_id=eff_tenant,
                account_id=account_id,
                account_name=account_name,
                tier=eff_tier,
                site_code=eff_code,
                source="manual_override",
                confidence=1.0,
                locked=locked,
                evidence=evidence,
            )
            runtime.s1_site_resolver.invalidate_live_caches()
            refresh_res = runtime.s1_site_resolver.refresh_cached_s1_items(persist=True)
            if refresh_res.get("cache_updated") and not runtime.shutdown_event.is_set():
                runtime.sse_bus.publish(
                    "cache_updated",
                    {
                        "source": CACHE_SOURCE_S1,
                        "count": int(refresh_res.get("cache_count") or 0),
                        "timeframe": str(refresh_res.get("timeframe") or "last_24h"),
                    },
                )
            mappings = runtime.storage.list_s1_site_mappings()
            unmapped = runtime.s1_site_resolver.collect_unmapped_sites()
            return redact_web_payload(
                {
                    "ok": True,
                    "mapping": saved,
                    "cache_updated": bool(refresh_res.get("cache_updated")),
                    "mappings": mappings,
                    "unmapped_sites": unmapped,
                    "total_mappings": len(mappings),
                    "unmapped_count": len(unmapped),
                }
            )

        return JSONResponse(await anyio.to_thread.run_sync(_post))

    # DELETE
    qp = request.query_params
    site_id = str(qp.get("site_id") or "").strip()
    instance_id = str(qp.get("instance_id") or "primary").strip() or "primary"
    if not site_id:
        try:
            body = await _parse_json_body(request)
        except ValueError:
            body = {}
        site_id = str(body.get("site_id") or "").strip()
        instance_id = str(body.get("instance_id") or instance_id).strip() or "primary"
    if not site_id:
        return JSONResponse({"ok": False, "error": "site_id is required."}, status_code=400)

    def _delete() -> dict[str, Any]:
        deleted = runtime.storage.delete_s1_site_mapping(
            site_id=site_id,
            instance_id=instance_id,
        )
        runtime.s1_site_resolver.invalidate_live_caches()
        mappings = runtime.storage.list_s1_site_mappings()
        unmapped = runtime.s1_site_resolver.collect_unmapped_sites()
        return redact_web_payload(
            {
                "ok": True,
                "deleted": bool(deleted),
                "site_id": site_id,
                "instance_id": instance_id,
                "mappings": mappings,
                "unmapped_sites": unmapped,
                "total_mappings": len(mappings),
                "unmapped_count": len(unmapped),
            }
        )

    return JSONResponse(await anyio.to_thread.run_sync(_delete))


async def s1_site_mappings_automap_endpoint(request: Request) -> JSONResponse:
    """Trigger a cross-source auto-mapping sweep for missing S1 site names & tenants."""
    runtime: WebRuntimeState = request.app.state.runtime
    raw_bytes = await request.body()
    body: dict[str, Any] = {}
    if raw_bytes.strip():
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:
            return JSONResponse({"ok": False, "error": f"Invalid JSON body: {exc}"}, status_code=400)
        if not isinstance(parsed, dict):
            return JSONResponse({"ok": False, "error": "JSON body must be an object."}, status_code=400)
        body = parsed

    try:
        force_refresh = parse_strict_bool(
            body.get("force_live_refresh"),
            field_name="force_live_refresh",
            default=False,
        )
        allow_live = parse_strict_bool(
            body.get("allow_live_api"),
            field_name="allow_live_api",
            default=True,
        )
        include_es_assets = parse_strict_bool(
            body.get("include_es_assets"),
            field_name="include_es_assets",
            default=True,
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> dict[str, Any]:
        result = runtime.s1_site_resolver.run_auto_map_sweep(
            allow_live_api=allow_live,
            include_es_assets=include_es_assets,
            force_live_refresh=force_refresh,
        )
        if result.get("cache_updated") and not runtime.shutdown_event.is_set():
            runtime.sse_bus.publish(
                "cache_updated",
                {
                    "source": CACHE_SOURCE_S1,
                    "count": int(result.get("cache_count") or 0),
                    "timeframe": "last_24h",
                },
            )
        return redact_web_payload(result)

    return JSONResponse(await anyio.to_thread.run_sync(_run))

