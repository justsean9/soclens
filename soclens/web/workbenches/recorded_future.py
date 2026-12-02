"""Recorded Future classic/playbook alert listing, closeout, and IOC lookup routes."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import anyio
from starlette.requests import Request

from soclens.connectors.recorded_future import RecordedFutureClient, RecordedFutureError
from soclens.connectors.recorded_future.formatters import (
    extract_alerts_v3,
    extract_playbook_alerts,
    normalize_alert_v3,
    normalize_playbook_alert,
)
from soclens.core_config.settings import is_settings_locked
from soclens.events import (
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    entry_covered_seconds,
)
from soclens.events.filters import (
    TIMEFRAME_OPTIONS,
    build_alerts_v3_triggered_param,
    build_playbook_date_range,
    timestamp_matches_timeframe,
)
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState
from soclens.web.workbenches.common import (
    _accepts_kwarg,
    _build_cache_status,
    _filter_items,
    _find_cached_item_for_action,
    _merge_action_note_into_updates,
    _parse_json_body,
    _publish_queue_cache_update,
    _record_workbench_error,
    _resolve_action_instance_from_cache,
    _resolve_actor_labels,
    _serialize_rf_presets,
    _supports_step_through_kwarg,
    logger,
)


async def rf_alerts_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    mode = str(qp.get("mode") or "alerts_v3").strip()
    q = str(qp.get("q") or "").strip()
    live = str(qp.get("live") or "").lower() in ("1", "true", "yes")

    def _run() -> tuple[dict[str, Any], int]:
        locked = is_settings_locked()
        if mode == "playbook":
            cache_key = CACHE_SOURCE_RF_PLAYBOOK
            rf = runtime.get_rf_client()
            if not live:
                runtime._sync_hydrate_from_storage([cache_key], emit_sse=False)
                cached = runtime.alert_cache.get(cache_key)
                if cached is None:
                    runtime.wait_for_alert_preload([cache_key], timeout=2.0)
                    cached = runtime.alert_cache.get(cache_key)
                if (
                    cached is None
                    and not locked
                    and rf is not None
                    and cache_key not in runtime.get_source_errors()
                ):
                    runtime.ensure_source_loaded(cache_key, force_refresh=False, limit=100)
                    cached = runtime.alert_cache.get(cache_key)
                all_errs = runtime.get_source_errors()
                pb_errs = {cache_key: all_errs[cache_key]} if cache_key in all_errs else {}
                cache_status = _build_cache_status(
                    runtime,
                    [cache_key],
                    configured_map={cache_key: rf is not None},
                    source_errors=pb_errs,
                    locked=locked,
                )
                if cached is not None:
                    cached_items = [dict(x) for x in cached.items]
                    if entry_covered_seconds(cached) > 86400.0:
                        cached_items = [
                            x
                            for x in cached_items
                            if not (
                                (x.get("updated") or x.get("created"))
                                and not timestamp_matches_timeframe(
                                    x.get("updated") or x.get("created"), "last_24h"
                                )
                            )
                        ]
                    items = _filter_items(cached_items, q)
                    logger.info("RF playbook served %d item(s) from cache.", len(items))
                    return redact_web_payload(
                        {
                            "ok": True,
                            "source": "cache",
                            "mode": mode,
                            "items": items,
                            "image_keys": cached.meta.get("image_keys", {}),
                            "presets": _serialize_rf_presets(),
                            "source_errors": pb_errs,
                            "cache_status": cache_status,
                            "source_counts": {"recorded_future": len(items)},
                        }
                    ), 200
                if cache_key in pb_errs:
                    return redact_web_payload(
                        {
                            "ok": True,
                            "source": "error",
                            "mode": mode,
                            "items": [],
                            "presets": _serialize_rf_presets(),
                            "source_errors": pb_errs,
                            "cache_status": cache_status,
                            "source_counts": {"recorded_future": 0},
                        }
                    ), 200

            if rf is None:
                return redact_web_payload(
                    {
                        "ok": True,
                        "source": "unconfigured",
                        "mode": mode,
                        "items": [],
                        "presets": _serialize_rf_presets(),
                        "source_errors": {},
                        "cache_status": {cache_key: "unconfigured"},
                        "source_counts": {"recorded_future": 0},
                    }
                ), 200
            try:
                pb_kwargs: dict[str, Any] = {"limit": 100}
                if _accepts_kwarg(rf.search_playbook_alerts, "updated_range"):
                    pb_range = build_playbook_date_range("last_24h")
                    if pb_range:
                        pb_kwargs["updated_range"] = pb_range
                try:
                    data = rf.search_playbook_alerts(**pb_kwargs)
                except RecordedFutureError as exc:
                    if exc.status_code not in (400, 422) or "updated_range" not in pb_kwargs:
                        raise
                    logger.info(
                        "RF playbook search retrying without updated_range after HTTP %s.",
                        exc.status_code,
                    )
                    data = rf.search_playbook_alerts(limit=100)
                raw_items, total = extract_playbook_alerts(data)
                items = [normalize_playbook_alert(x) for x in raw_items]
                runtime.store_workbench_24h_items(cache_key, items, meta={"total": total})
                runtime._clear_source_error(cache_key)
                runtime.api_access.record_available(
                    "playbook_alerts",
                    credential_fp=runtime.get_service_credential_fp("recorded_future"),
                )
                filtered = _filter_items(items, q)
                logger.info("RF playbook loaded %d item(s) (live).", len(filtered))
                return redact_web_payload(
                    {
                        "ok": True,
                        "source": "live",
                        "mode": mode,
                        "items": filtered,
                        "presets": _serialize_rf_presets(),
                        "source_errors": {},
                        "cache_status": {cache_key: "cached"},
                        "source_counts": {"recorded_future": len(filtered)},
                    }
                ), 200
            except Exception as exc:
                err_obj = _record_workbench_error(
                    runtime,
                    service="recorded_future",
                    cache_source=cache_key,
                    capability="playbook_alerts",
                    endpoint="/api/rf/alerts?mode=playbook",
                    method="GET",
                    exc=exc,
                    is_rf=True,
                )
                return {
                    "ok": False,
                    "error": str(redact_web_payload(str(exc))),
                    "source_errors": {cache_key: err_obj} if err_obj else {},
                }, 400

        if mode == "cases":
            rf = runtime.get_rf_client()
            if rf is None:
                return {"ok": True, "source": "unconfigured", "mode": mode, "items": []}, 200
            try:
                data = rf.search_cases(limit=50)
                raw_data = data.get("data") if isinstance(data, dict) else None
                items = (
                    [x for x in raw_data if isinstance(x, dict)]
                    if isinstance(raw_data, list)
                    else []
                )
                filtered = _filter_items(items, q)
                logger.info("RF cases loaded %d item(s) (live).", len(filtered))
                return {"ok": True, "source": "live", "mode": mode, "items": redact_web_payload(filtered)}, 200
            except Exception as exc:
                _record_workbench_error(
                    runtime,
                    service="recorded_future",
                    cache_source=None,
                    capability="cases",
                    endpoint="/api/rf/alerts?mode=cases",
                    method="GET",
                    exc=exc,
                    is_rf=True,
                )
                return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        cache_key = CACHE_SOURCE_RF
        rf = runtime.get_rf_client()
        if not live:
            runtime._sync_hydrate_from_storage([cache_key], emit_sse=False)
            cached = runtime.alert_cache.get(cache_key)
            if cached is None:
                runtime.wait_for_alert_preload([cache_key], timeout=2.0)
                cached = runtime.alert_cache.get(cache_key)
            if (
                cached is None
                and not locked
                and rf is not None
                and cache_key not in runtime.get_source_errors()
            ):
                runtime.ensure_source_loaded(cache_key, force_refresh=False, limit=100)
                cached = runtime.alert_cache.get(cache_key)
            all_errs = runtime.get_source_errors()
            rf_errs = {cache_key: all_errs[cache_key]} if cache_key in all_errs else {}
            cache_status = _build_cache_status(
                runtime,
                [cache_key],
                configured_map={cache_key: rf is not None},
                source_errors=rf_errs,
                locked=locked,
            )
            if cached is not None:
                cached_items = [dict(x) for x in cached.items]
                if entry_covered_seconds(cached) > 86400.0:
                    cached_items = [
                        x
                        for x in cached_items
                        if not (
                            (x.get("triggered") or x.get("status_date"))
                            and not timestamp_matches_timeframe(
                                x.get("triggered") or x.get("status_date"), "last_24h"
                            )
                        )
                    ]
                items = _filter_items(cached_items, q)
                logger.info("RF alerts_v3 served %d item(s) from cache.", len(items))
                return redact_web_payload(
                    {
                        "ok": True,
                        "source": "cache",
                        "mode": "alerts_v3",
                        "items": items,
                        "presets": _serialize_rf_presets(),
                        "timeframes": list(TIMEFRAME_OPTIONS),
                        "source_errors": rf_errs,
                        "cache_status": cache_status,
                        "source_counts": {"recorded_future": len(items)},
                    }
                ), 200
            if cache_key in rf_errs:
                return redact_web_payload(
                    {
                        "ok": True,
                        "source": "error",
                        "mode": "alerts_v3",
                        "items": [],
                        "presets": _serialize_rf_presets(),
                        "timeframes": list(TIMEFRAME_OPTIONS),
                        "source_errors": rf_errs,
                        "cache_status": cache_status,
                        "source_counts": {"recorded_future": 0},
                    }
                ), 200

        if rf is None:
            return redact_web_payload(
                {
                    "ok": True,
                    "source": "unconfigured",
                    "mode": "alerts_v3",
                    "items": [],
                    "presets": _serialize_rf_presets(),
                    "timeframes": list(TIMEFRAME_OPTIONS),
                    "source_errors": {},
                    "cache_status": {cache_key: "unconfigured"},
                    "source_counts": {"recorded_future": 0},
                }
            ), 200
        try:
            v3_kwargs: dict[str, Any] = {"limit": 100}
            if _accepts_kwarg(rf.search_alerts_v3, "triggered"):
                triggered = build_alerts_v3_triggered_param("last_24h")
                if triggered:
                    v3_kwargs["triggered"] = triggered
            data = rf.search_alerts_v3(**v3_kwargs)
            raw_items, total = extract_alerts_v3(data)
            items = [normalize_alert_v3(x) for x in raw_items]
            runtime.store_workbench_24h_items(cache_key, items, meta={"total": total})
            runtime._clear_source_error(cache_key)
            runtime.api_access.record_available(
                "alerts_v3",
                credential_fp=runtime.get_service_credential_fp("recorded_future"),
            )
            filtered = _filter_items(items, q)
            logger.info("RF alerts_v3 loaded %d item(s) (live).", len(filtered))
            return redact_web_payload(
                {
                    "ok": True,
                    "source": "live",
                    "mode": "alerts_v3",
                    "items": filtered,
                    "presets": _serialize_rf_presets(),
                    "timeframes": list(TIMEFRAME_OPTIONS),
                    "source_errors": {},
                    "cache_status": {cache_key: "cached"},
                    "source_counts": {"recorded_future": len(filtered)},
                }
            ), 200
        except Exception as exc:
            err_obj = _record_workbench_error(
                runtime,
                service="recorded_future",
                cache_source=cache_key,
                capability="alerts_v3",
                endpoint="/api/rf/alerts?mode=alerts_v3",
                method="GET",
                exc=exc,
                is_rf=True,
            )
            return {
                "ok": False,
                "error": str(redact_web_payload(str(exc))),
                "source_errors": {cache_key: err_obj} if err_obj else {},
            }, 400

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def rf_lookup_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    entity_type = str(body.get("entity_type") or "ip").strip()
    value = str(body.get("value") or "").strip()
    if not value:
        return JSONResponse({"ok": False, "error": "Entity value is required."}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        inst_id = str(body.get("instance_id") or "").strip() or None
        rf = runtime.get_rf_client(instance_id=inst_id) if (inst_id and inst_id != "primary") else runtime.get_rf_client()
        if rf is None:
            return {"ok": False, "error": "Recorded Future is not configured."}, 400
        try:
            res = rf.v2_lookup(entity_type, value)
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        return {"ok": True, "result": redact_web_payload(res)}, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def rf_alerts_close_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    alert_kind = str(body.get("alert_kind") or body.get("kind") or "").strip().lower()
    if alert_kind not in ("playbook", "classic", "case"):
        return JSONResponse(
            {
                "ok": False,
                "error": f"Invalid alert_kind {alert_kind!r}; expected 'playbook', 'classic', or 'case'.",
            },
            status_code=400,
        )

    alert_id = str(body.get("id") or body.get("alert_id") or "").strip()
    if not alert_id:
        return JSONResponse({"ok": False, "error": "Alert or case id is required."}, status_code=400)

    status_val = str(body.get("status")).strip() if body.get("status") is not None and str(body.get("status")).strip() else None
    priority_val = str(body.get("priority")).strip() if body.get("priority") is not None and str(body.get("priority")).strip() else None
    reopen_val = str(body.get("reopen")).strip() if body.get("reopen") is not None and str(body.get("reopen")).strip() else None
    note_val = str(body.get("note") or body.get("comment") or "").strip() or None
    assignee_val = str(body.get("assignee")).strip() if body.get("assignee") is not None and str(body.get("assignee")).strip() else None
    title_val = str(body.get("title")).strip() if body.get("title") is not None and str(body.get("title")).strip() else None
    desc_val = str(body.get("description")).strip() if body.get("description") is not None and str(body.get("description")).strip() else None

    if alert_kind == "playbook":
        planned_endpoint = f"/playbook-alert/common/{quote(alert_id, safe='')}"
        planned_payload: Any = {
            k: v
            for k, v in (
                ("priority", priority_val),
                ("status", status_val),
                ("assignee", assignee_val),
                ("log_entry", note_val),
                ("reopen", reopen_val),
            )
            if v is not None
        }
    elif alert_kind == "classic":
        planned_endpoint = "/alert/v2/update"
        classic_item: dict[str, Any] = {"id": alert_id}
        if status_val is not None:
            classic_item["statusInPortal"] = status_val
        if note_val is not None:
            classic_item["note"] = note_val
        if assignee_val is not None:
            classic_item["assignee"] = assignee_val
        planned_payload = [classic_item]
    else:
        planned_endpoint = "/case/update"
        planned_payload = {
            "id": alert_id,
            **{
                k: v
                for k, v in (
                    ("status", status_val),
                    ("priority", priority_val),
                    ("title", title_val),
                    ("description", desc_val),
                    ("assignee", assignee_val),
                )
                if v is not None
            },
        }

    is_rf_closed = RecordedFutureClient.is_rf_closed_status(alert_kind, status_val)
    rf_in_prog = RecordedFutureClient.rf_in_progress_status(alert_kind)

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
        dry_rf: dict[str, Any] = {
            "ok": True,
            "dry_run": True,
            "alert_kind": alert_kind,
            "id": alert_id,
            "planned_endpoint": planned_endpoint,
            "payload": planned_payload,
        }
        if is_rf_closed:
            if alert_kind == "playbook":
                step1_payload: Any = {"status": rf_in_prog}
                if assignee_val is not None:
                    step1_payload["assignee"] = assignee_val
            elif alert_kind == "classic":
                step1_classic: dict[str, Any] = {"id": alert_id, "statusInPortal": rf_in_prog}
                if assignee_val is not None:
                    step1_classic["assignee"] = assignee_val
                step1_payload = [step1_classic]
            else:
                step1_payload = {"id": alert_id, "status": rf_in_prog}
                if assignee_val is not None:
                    step1_payload["assignee"] = assignee_val
            dry_rf["status_workflow"] = [rf_in_prog, status_val]
            dry_rf["planned_steps"] = [
                {"endpoint": planned_endpoint, "payload": step1_payload},
                {"endpoint": planned_endpoint, "payload": planned_payload},
            ]
        return JSONResponse(redact_web_payload(dry_rf))

    def _run() -> tuple[dict[str, Any], int]:
        rf_cache_key = CACHE_SOURCE_RF_PLAYBOOK if alert_kind == "playbook" else CACHE_SOURCE_RF
        try:
            inst_id, rf_cache_entry = _resolve_action_instance_from_cache(
                runtime,
                cache_source=rf_cache_key,
                target_ids=[alert_id],
                event_key=str(body.get("event_key") or "").strip(),
                explicit_instance_id=str(body.get("instance_id") or "").strip() or None,
            )
        except ValueError as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        rf = runtime.get_personal_rf_client(instance_id=inst_id)
        if rf is None:
            return runtime.describe_missing_personal_credential_payload(
                "Recorded Future", service="recorded_future", instance_id=inst_id
            ), 400
        try:
            cache_updated = False
            rf_cached_notes: list[dict[str, Any]] = []
            rf_cached_cnt = 0
            rf_cached_latest = ""
            aid_rf, actor_lbl_rf = _resolve_actor_labels(runtime, request)
            rf_author_resolver = runtime.make_note_author_resolver(
                analyst_id=aid_rf,
                display_name=actor_lbl_rf,
            )
            if alert_kind == "playbook":
                pb_fn = rf.update_playbook_alert
                if _supports_step_through_kwarg(pb_fn):
                    res = pb_fn(
                        alert_id,
                        priority=priority_val,
                        status=status_val,
                        assignee=assignee_val,
                        log_entry=note_val,
                        reopen=reopen_val,
                        step_through_in_progress=True,
                    )
                else:
                    if is_rf_closed:
                        pb_step1_kw: dict[str, Any] = {"status": rf_in_prog}
                        if assignee_val is not None:
                            pb_step1_kw["assignee"] = assignee_val
                        pb_fn(alert_id, **pb_step1_kw)
                    res = pb_fn(
                        alert_id,
                        priority=priority_val,
                        status=status_val,
                        assignee=assignee_val,
                        log_entry=note_val,
                        reopen=reopen_val,
                    )
                item_updates: dict[str, Any] = {}
                if status_val is not None:
                    item_updates["status"] = status_val
                if priority_val is not None:
                    item_updates["priority"] = priority_val
                if assignee_val is not None:
                    item_updates["assignee"] = assignee_val
                pb_cache = rf_cache_entry or runtime.alert_cache.get(CACHE_SOURCE_RF_PLAYBOOK)
                pb_dets = (
                    pb_cache.meta.get("details")
                    if pb_cache is not None
                    and isinstance(pb_cache.meta, Mapping)
                    and isinstance(pb_cache.meta.get("details"), Mapping)
                    else None
                )
                existing_pb_det = pb_dets.get(alert_id) if isinstance(pb_dets, Mapping) else None
                det_update_pb: dict[str, Any] | None = None
                if note_val is not None:
                    existing_pb = _find_cached_item_for_action(
                        pb_cache, alert_id, instance_id=inst_id
                    )
                    rf_cached_notes, rf_cached_cnt, rf_cached_latest = _merge_action_note_into_updates(
                        item_updates,
                        existing_pb,
                        note_text=note_val,
                        author=actor_lbl_rf,
                        cache_source=CACHE_SOURCE_RF_PLAYBOOK,
                        source_kind="rf_playbook",
                        author_resolver=rf_author_resolver,
                    )
                    if isinstance(existing_pb_det, Mapping):
                        det_copy = dict(existing_pb_det)
                        cur_logs = list(det_copy.get("panel_log_v2") or det_copy.get("panel_log") or [])
                        cur_logs.insert(
                            0,
                            {
                                "author_name": actor_lbl_rf,
                                "created": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "log_entry": note_val,
                            },
                        )
                        det_copy["panel_log_v2"] = cur_logs
                        det_copy["notes"] = rf_cached_notes
                        det_update_pb = det_copy
                    else:
                        det_update_pb = {"notes": rf_cached_notes}
                elif isinstance(existing_pb_det, Mapping) and (
                    status_val is not None or priority_val is not None or assignee_val is not None
                ):
                    det_update_pb = dict(existing_pb_det)
                if isinstance(det_update_pb, Mapping) and (
                    status_val is not None or priority_val is not None or assignee_val is not None
                ):
                    pstat = (
                        dict(det_update_pb.get("panel_status") or {})
                        if isinstance(det_update_pb.get("panel_status"), Mapping)
                        else {}
                    )
                    if status_val is not None:
                        pstat["status"] = status_val
                    if priority_val is not None:
                        pstat["priority"] = priority_val
                    if assignee_val is not None:
                        pstat["assignee_name"] = assignee_val
                        pstat["assignee"] = assignee_val
                    det_update_pb["panel_status"] = pstat
                if item_updates:
                    cache_updated = runtime.alert_cache.update_cached_item(
                        CACHE_SOURCE_RF_PLAYBOOK,
                        alert_id,
                        item_updates=item_updates,
                        detail=det_update_pb,
                        instance_id=inst_id,
                    )
                    if cache_updated:
                        _publish_queue_cache_update(runtime, CACHE_SOURCE_RF_PLAYBOOK)
            elif alert_kind == "classic":
                v2_fn = rf.update_alerts_v2
                if _supports_step_through_kwarg(v2_fn):
                    res = v2_fn(planned_payload, step_through_in_progress=True)
                else:
                    if is_rf_closed:
                        step1_item: dict[str, Any] = {"id": alert_id, "statusInPortal": rf_in_prog}
                        if assignee_val is not None:
                            step1_item["assignee"] = assignee_val
                        v2_fn([step1_item])
                    res = v2_fn(planned_payload)
                item_updates = {}
                if status_val is not None:
                    item_updates["status"] = status_val
                    item_updates["review_status"] = status_val
                if assignee_val is not None:
                    item_updates["assignee"] = assignee_val
                rf_cache = rf_cache_entry or runtime.alert_cache.get(CACHE_SOURCE_RF)
                rf_dets = (
                    rf_cache.meta.get("details")
                    if rf_cache is not None
                    and isinstance(rf_cache.meta, Mapping)
                    and isinstance(rf_cache.meta.get("details"), Mapping)
                    else None
                )
                existing_rf_det = rf_dets.get(alert_id) if isinstance(rf_dets, Mapping) else None
                det_update_rf: dict[str, Any] | None = None
                if note_val is not None:
                    item_updates["note"] = note_val
                    existing_rf = _find_cached_item_for_action(
                        rf_cache, alert_id, instance_id=inst_id
                    )
                    rf_cached_notes, rf_cached_cnt, rf_cached_latest = _merge_action_note_into_updates(
                        item_updates,
                        existing_rf,
                        note_text=note_val,
                        author=actor_lbl_rf,
                        cache_source=CACHE_SOURCE_RF,
                        source_kind="rf_alert",
                        author_resolver=rf_author_resolver,
                    )
                    if isinstance(existing_rf_det, Mapping):
                        det_copy = dict(existing_rf_det)
                        rev = dict(det_copy.get("review") or {}) if isinstance(det_copy.get("review"), Mapping) else {}
                        rev["note"] = note_val
                        det_copy["review"] = rev
                        det_copy["notes"] = rf_cached_notes
                        det_update_rf = det_copy
                    else:
                        det_update_rf = {"notes": rf_cached_notes}
                elif isinstance(existing_rf_det, Mapping) and (
                    status_val is not None or assignee_val is not None
                ):
                    det_update_rf = dict(existing_rf_det)
                if isinstance(det_update_rf, Mapping) and (
                    status_val is not None or assignee_val is not None
                ):
                    rev = (
                        dict(det_update_rf.get("review") or {})
                        if isinstance(det_update_rf.get("review"), Mapping)
                        else {}
                    )
                    if status_val is not None:
                        rev["statusInPortal"] = status_val
                        rev["status_in_portal"] = status_val
                        rev["status"] = status_val
                    if assignee_val is not None:
                        rev["assignee"] = assignee_val
                    det_update_rf["review"] = rev
                if item_updates:
                    cache_updated = runtime.alert_cache.update_cached_item(
                        CACHE_SOURCE_RF,
                        alert_id,
                        item_updates=item_updates,
                        detail=det_update_rf,
                        instance_id=inst_id,
                    )
                    if cache_updated:
                        _publish_queue_cache_update(runtime, CACHE_SOURCE_RF)
            else:
                case_fn = rf.update_case
                if _supports_step_through_kwarg(case_fn):
                    res = case_fn(
                        alert_id,
                        status=status_val,
                        priority=priority_val,
                        title=title_val,
                        description=desc_val,
                        assignee=assignee_val,
                        step_through_in_progress=True,
                    )
                else:
                    if is_rf_closed:
                        case_step1_kw: dict[str, Any] = {"status": rf_in_prog}
                        if assignee_val is not None:
                            case_step1_kw["assignee"] = assignee_val
                        case_fn(alert_id, **case_step1_kw)
                    res = case_fn(
                        alert_id,
                        status=status_val,
                        priority=priority_val,
                        title=title_val,
                        description=desc_val,
                        assignee=assignee_val,
                    )
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        return {
            "ok": True,
            "dry_run": False,
            "alert_kind": alert_kind,
            "id": alert_id,
            "cache_updated": cache_updated,
            "cached_notes": redact_web_payload(rf_cached_notes),
            "cached_notes_count": rf_cached_cnt,
            "cached_latest_note": redact_web_payload(rf_cached_latest),
            "result": redact_web_payload(res),
        }, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)

