"""Unified Queue note creation, self-assignment, note sync, and progressive refresh routes."""

from __future__ import annotations

import contextlib
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import anyio
from starlette.requests import Request

from soclens.connectors.recorded_future import RecordedFutureClient
from soclens.core_config.settings import is_settings_locked
from soclens.events import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_S1,
)
from soclens.events.note_utils import extract_item_notes, merge_normalized_notes, summarize_notes
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState
from soclens.web.ui_audit import record_ui_audit_entry
from soclens.web.workbenches.common import (
    _extract_created_note_id,
    _learn_note_response_aliases,
    _parse_json_body,
    _publish_queue_cache_update,
    _resolve_actor_labels,
    _supports_step_through_kwarg,
)
from soclens.web.workbenches.queue_helpers import (
    _resolve_target_for_queue_mutation,
)


async def queue_note_endpoint(request: Request) -> JSONResponse:
    """Add an analyst note directly to any queue item without changing close state."""
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    clean_note = str(body.get("note") or body.get("text") or body.get("content") or "").strip()
    if not clean_note:
        return JSONResponse({"ok": False, "error": "Note text is required."}, status_code=400)
    note_title = str(body.get("title") or "").strip() or None
    dry_run = parse_strict_bool(body.get("dry_run"), field_name="dry_run", default=False) or runtime.dry_run
    allow_duplicate = parse_strict_bool(body.get("allow_duplicate"), field_name="allow_duplicate", default=False)
    analyst_id, actor_label = _resolve_actor_labels(runtime, request)

    def _run() -> tuple[dict[str, Any], int]:
        eff_c_key, eff_kind, item, eff_nid, raw_inst_id, _cat = _resolve_target_for_queue_mutation(
            runtime, body
        )
        if not eff_kind or not eff_nid:
            return {"ok": False, "error": "Valid queue item ('event_key' or 'source_kind' + 'native_id') is required."}, 400
        inst_id = raw_inst_id or None
        inst_cache = inst_id or "primary"
        event_key = str(body.get("event_key") or f"{eff_kind}::{eff_nid}")

        note_author_resolver = runtime.make_note_author_resolver(
            analyst_id=analyst_id,
            display_name=actor_label,
        )
        existing_notes = extract_item_notes(
            item, source_kind=eff_kind, author_resolver=note_author_resolver
        )
        now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        added_note = {
            "id": "",
            "text": clean_note,
            "author": actor_label,
            "created_at": now_iso,
            "title": note_title or "",
            "source": eff_c_key or eff_kind,
            "kind": "note",
        }
        planned_calls: list[dict[str, Any]] = []
        credential_scope = "personal"
        res_obj: Any = {}
        claimed_dedup = False
        if not dry_run and not allow_duplicate:
            if not runtime.claim_recent_note_submission(
                source_kind=eff_kind,
                native_id=eff_nid,
                note_text=clean_note,
                note_title=note_title or "",
            ):
                cnt_dup, latest_dup = summarize_notes(existing_notes)
                return redact_web_payload(
                    {
                        "ok": True,
                        "dry_run": False,
                        "deduplicated": True,
                        "auth_scope": credential_scope,
                        "event_key": event_key,
                        "source_kind": eff_kind,
                        "native_id": eff_nid,
                        "note": existing_notes[0] if existing_notes else added_note,
                        "notes": existing_notes,
                        "notes_count": cnt_dup,
                        "latest_note": latest_dup,
                        "result": {"deduplicated": True},
                    }
                ), 200
            claimed_dedup = True

        def _release_claim() -> None:
            if claimed_dedup:
                runtime.release_recent_note_submission(
                    source_kind=eff_kind,
                    native_id=eff_nid,
                    note_text=clean_note,
                    note_title=note_title or "",
                )

        if eff_kind == "splunk_es":
            es = runtime.get_personal_splunk_es_client(instance_id=inst_id)
            if es is None:
                _release_claim()
                return runtime.describe_missing_personal_credential_payload(
                    "Splunk ES", service="splunk", instance_id=inst_id
                ), 400
            if dry_run:
                planned_calls.append(
                    {
                        "method": "POST",
                        "endpoint": f"/servicesNS/nobody/missioncontrol/public/v2/investigations/{quote(eff_nid, safe='')}/notes",
                        "payload": {"content": clean_note, **({"title": note_title} if note_title else {})},
                        "fallback_endpoint": "/services/notable_update?output_mode=json",
                    }
                )
                return {
                    "ok": True,
                    "dry_run": True,
                    "auth_scope": "personal",
                    "source_kind": eff_kind,
                    "native_id": eff_nid,
                    "planned_calls": redact_web_payload(planned_calls),
                }, 200
            try:
                add_fn = getattr(es, "add_note_hybrid", None)
                if callable(add_fn):
                    res_obj = add_fn(eff_nid, clean_note, title=note_title)
                elif callable(getattr(es, "create_note", None)):
                    res_obj = es.create_note(eff_nid, clean_note, title=note_title)
                else:
                    res_obj = es.update_notable([eff_nid], comment=clean_note, step_through_in_progress=False)
                _learn_note_response_aliases(runtime, res_obj, actor_label=actor_label)
                nid_created = _extract_created_note_id(res_obj)
                if nid_created:
                    added_note["id"] = nid_created
            except Exception as exc:
                _release_claim()
                runtime.record_service_access_denial(
                    "splunk_es", exc, capability="splunk_es", scope="personal", instance_id=inst_id
                )
                return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        elif eff_kind in ("s1_threat", "s1_cloud_alert"):
            if eff_kind == "s1_cloud_alert":
                _release_claim()
                return {
                    "ok": False,
                    "error": "SentinelOne Cloud/STAR alerts do not support standalone notes via API.",
                }, 400
            s1 = runtime.get_personal_s1_client(instance_id=inst_id)
            if s1 is None:
                _release_claim()
                return runtime.describe_missing_personal_credential_payload(
                    "SentinelOne", service="sentinelone", instance_id=inst_id
                ), 400
            if dry_run:
                planned_calls.append(
                    {
                        "method": "POST",
                        "endpoint": "/web/api/v2.1/threats/notes",
                        "payload": {"filter": {"ids": [eff_nid]}, "data": {"text": clean_note}},
                    }
                )
                return {
                    "ok": True,
                    "dry_run": True,
                    "auth_scope": "personal",
                    "source_kind": eff_kind,
                    "native_id": eff_nid,
                    "planned_calls": redact_web_payload(planned_calls),
                }, 200
            try:
                res_obj = s1.add_threat_note(eff_nid, clean_note)
                _learn_note_response_aliases(runtime, res_obj, actor_label=actor_label)
                s1_nid = _extract_created_note_id(res_obj)
                if s1_nid:
                    added_note["id"] = s1_nid
            except Exception as exc:
                _release_claim()
                runtime.record_service_access_denial(
                    "sentinelone", exc, capability="sentinelone", scope="personal", instance_id=inst_id
                )
                return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        elif eff_kind in ("rf_alert", "rf_playbook"):
            rf = runtime.get_personal_rf_client(instance_id=inst_id)
            if rf is None:
                rf = runtime.get_rf_client(instance_id=inst_id, scope="global")
                credential_scope = "global"
            if rf is None:
                _release_claim()
                return {
                    "ok": False,
                    "error": "No personal or global Recorded Future API token is configured.",
                }, 400
            if eff_kind == "rf_playbook":
                if dry_run:
                    planned_calls.append(
                        {
                            "method": "PUT",
                            "endpoint": f"/playbook-alert/common/{eff_nid}",
                            "payload": {"log_entry": clean_note},
                        }
                    )
                    return {
                        "ok": True,
                        "dry_run": True,
                        "auth_scope": credential_scope,
                        "source_kind": eff_kind,
                        "native_id": eff_nid,
                        "planned_calls": redact_web_payload(planned_calls),
                    }, 200
                try:
                    pb_fn = rf.update_playbook_alert
                    if _supports_step_through_kwarg(pb_fn):
                        res_obj = pb_fn(eff_nid, log_entry=clean_note, step_through_in_progress=False)
                    else:
                        res_obj = pb_fn(eff_nid, log_entry=clean_note)
                except Exception as exc:
                    _release_claim()
                    return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
            else:
                raw_rev = item.get("raw", {}).get("review") if isinstance(item.get("raw"), Mapping) else {}
                prior_note = str(
                    (raw_rev.get("note") if isinstance(raw_rev, Mapping) else "")
                    or item.get("note")
                    or ""
                ).strip()
                replace_note = parse_strict_bool(body.get("replace"), field_name="replace", default=False)
                if prior_note and not replace_note and not prior_note.endswith(clean_note):
                    eff_rf_note = f"{prior_note}\n[{actor_label}]: {clean_note}"[:2000]
                else:
                    eff_rf_note = clean_note
                if dry_run:
                    planned_calls.append(
                        {
                            "method": "POST",
                            "endpoint": "/alert/v2/update",
                            "payload": [{"id": eff_nid, "note": eff_rf_note}],
                        }
                    )
                    return {
                        "ok": True,
                        "dry_run": True,
                        "auth_scope": credential_scope,
                        "source_kind": eff_kind,
                        "native_id": eff_nid,
                        "planned_calls": redact_web_payload(planned_calls),
                    }, 200
                try:
                    v2_fn = rf.update_alerts_v2
                    v2_item = {"id": eff_nid, "note": eff_rf_note}
                    if _supports_step_through_kwarg(v2_fn):
                        res_obj = v2_fn([v2_item], step_through_in_progress=False)
                    else:
                        res_obj = v2_fn([v2_item])
                except Exception as exc:
                    _release_claim()
                    return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        else:
            _release_claim()
            return {"ok": False, "error": f"Unsupported source_kind for queue note: {eff_kind}"}, 400

        merged_notes = merge_normalized_notes(
            [added_note],
            existing_notes,
            default_source=eff_c_key or eff_kind,
            author_resolver=note_author_resolver,
        )
        cnt, latest = summarize_notes(merged_notes)
        if eff_c_key:
            item_updates: dict[str, Any] = {
                "notes": merged_notes,
                "notes_count": cnt,
                "latest_note": latest,
            }
            if eff_kind == "splunk_es":
                item_updates["comment"] = clean_note
            elif eff_kind == "s1_threat":
                item_updates["noteExists"] = True
            elif eff_kind == "rf_alert":
                item_updates["note"] = eff_rf_note if "eff_rf_note" in locals() else clean_note

            det_payload: dict[str, Any] | None = None
            entry = runtime.alert_cache.get(eff_c_key)
            existing_det = (
                entry.meta.get("details", {}).get(eff_nid)
                if entry is not None and isinstance(entry.meta, Mapping) and isinstance(entry.meta.get("details"), Mapping)
                else None
            )
            if isinstance(existing_det, Mapping):
                det_copy = dict(existing_det)
                if eff_kind == "rf_playbook":
                    cur_logs = list(det_copy.get("panel_log_v2") or det_copy.get("panel_log") or [])
                    cur_logs.insert(
                        0,
                        {"author_name": actor_label, "created": now_iso, "log_entry": clean_note},
                    )
                    det_copy["panel_log_v2"] = cur_logs
                elif eff_kind == "rf_alert":
                    rev = dict(det_copy.get("review") or {}) if isinstance(det_copy.get("review"), Mapping) else {}
                    rev["note"] = clean_note
                    det_copy["review"] = rev
                    det_copy["notes"] = merged_notes
                else:
                    det_copy["notes"] = merged_notes
                det_payload = det_copy
            else:
                det_payload = {"notes": merged_notes}

            runtime.alert_cache.update_cached_item(
                eff_c_key,
                eff_nid,
                item_updates=item_updates,
                detail=det_payload,
                instance_id=inst_id,
            )
            _publish_queue_cache_update(runtime, eff_c_key)

        record_ui_audit_entry(
            runtime,
            event_type="ui_action",
            tool_name="queue_note_added",
            reason=f"Added note to {eff_kind}:{eff_nid}",
            event_key=event_key,
            mode="analyst",
            allowed=True,
            analyst_id=analyst_id,
            payload={
                "action": "add_note",
                "target": f"{eff_kind}:{eff_nid}",
                "source_kind": eff_kind,
                "native_id": eff_nid,
                "credential_scope": credential_scope,
                "instance_id": inst_cache,
            },
            provider="queue",
        )

        return redact_web_payload(
            {
                "ok": True,
                "dry_run": False,
                "auth_scope": credential_scope,
                **(
                    {
                        "credential_fallback_reason": (
                            "user_locked"
                            if not runtime.is_user_session_unlocked()
                            else "no_personal_rf_key"
                        )
                    }
                    if credential_scope == "global"
                    else {}
                ),
                "event_key": event_key,
                "source_kind": eff_kind,
                "native_id": eff_nid,
                "note": added_note,
                "notes": merged_notes,
                "notes_count": cnt,
                "latest_note": latest,
                "result": res_obj,
            }
        ), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def queue_assign_self_endpoint(request: Request) -> JSONResponse:
    """Assign a queue alert to the active SOCLens analyst and set it to In Progress."""
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    clean_note = str(body.get("note") or body.get("comment") or "").strip()
    dry_run = parse_strict_bool(body.get("dry_run"), field_name="dry_run", default=False) or runtime.dry_run
    analyst_id, actor_label = _resolve_actor_labels(runtime, request)

    def _run() -> tuple[dict[str, Any], int]:
        eff_c_key, eff_kind, item, eff_nid, raw_inst_id, _cat = _resolve_target_for_queue_mutation(
            runtime, body
        )
        if not eff_kind or not eff_nid:
            return {"ok": False, "error": "Valid queue item ('event_key' or 'source_kind' + 'native_id') is required."}, 400
        inst_id = raw_inst_id or None
        inst_cache = inst_id or "primary"
        event_key = str(body.get("event_key") or f"{eff_kind}::{eff_nid}")

        assign_author_resolver = runtime.make_note_author_resolver(
            analyst_id=analyst_id,
            display_name=actor_label,
        )
        existing_notes = extract_item_notes(
            item, source_kind=eff_kind, author_resolver=assign_author_resolver
        )
        now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        planned_calls: list[dict[str, Any]] = []
        credential_scope = "personal"
        mapping_source = ""
        assigned_to = actor_label
        status_label = "In Progress"
        status_value: Any = "In Progress"
        res_obj: Any = {}
        new_note_entry: dict[str, Any] | None = None

        if eff_kind == "splunk_es":
            es = runtime.get_personal_splunk_es_client(instance_id=inst_id)
            if es is None:
                return runtime.describe_missing_personal_credential_payload(
                    "Splunk ES", service="splunk", instance_id=inst_id
                ), 400
            assigned_to = runtime.resolve_personal_es_owner(
                analyst_id, es=es, instance_id=inst_id
            )
            eff_code = "2"
            eff_lbl = "In Progress"
            if callable(getattr(es, "_resolve_status_label_and_code", None)):
                try:
                    resolved_lbl, resolved_code = es._resolve_status_label_and_code("2")
                    eff_lbl = str(resolved_lbl or "In Progress")
                    eff_code = str(resolved_code or "2")
                except Exception:
                    pass
            status_label = eff_lbl
            status_value = int(eff_code) if eff_code.isdigit() else eff_code
            if dry_run:
                planned_calls.append(
                    {
                        "method": "POST",
                        "endpoint": "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
                        "payload": {
                            "ids": [eff_nid],
                            "status": eff_lbl,
                            "owner": assigned_to,
                            **({"comment": clean_note} if clean_note else {}),
                        },
                    }
                )
                return {
                    "ok": True,
                    "dry_run": True,
                    "auth_scope": "personal",
                    "source_kind": eff_kind,
                    "native_id": eff_nid,
                    "assigned_to": assigned_to,
                    "status_label": status_label,
                    "planned_calls": redact_web_payload(planned_calls),
                }, 200
            try:
                triage_fn = getattr(es, "triage_findings_hybrid", None)
                if callable(triage_fn):
                    kw: dict[str, Any] = {
                        "status": eff_code,
                        "owner": assigned_to,
                        "note": clean_note or None,
                    }
                    if _supports_step_through_kwarg(triage_fn):
                        kw["step_through_in_progress"] = False
                    res_obj = triage_fn([eff_nid], **kw)
                else:
                    upd_fn = es.update_notable
                    kw_nb: dict[str, Any] = {
                        "status": eff_code,
                        "owner": assigned_to,
                        "comment": clean_note or None,
                    }
                    if _supports_step_through_kwarg(upd_fn):
                        kw_nb["step_through_in_progress"] = False
                    res_obj = upd_fn([eff_nid], **kw_nb)
                if clean_note:
                    new_note_entry = {
                        "id": "",
                        "text": clean_note,
                        "author": actor_label,
                        "created_at": now_iso,
                        "title": "",
                        "source": CACHE_SOURCE_ES,
                        "kind": "note",
                    }
            except Exception as exc:
                runtime.record_service_access_denial(
                    "splunk_es", exc, capability="splunk_es", scope="personal", instance_id=inst_id
                )
                return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        elif eff_kind in ("s1_threat", "s1_cloud_alert"):
            s1 = runtime.get_personal_s1_client(instance_id=inst_id)
            if s1 is None:
                return runtime.describe_missing_personal_credential_payload(
                    "SentinelOne", service="sentinelone", instance_id=inst_id
                ), 400
            is_cloud = eff_kind == "s1_cloud_alert"
            status_value = "IN_PROGRESS" if is_cloud else "in_progress"
            status_label = "In Progress"
            s1_note = (
                clean_note
                if clean_note
                else ("" if is_cloud else f"Assigned to {actor_label} (In Progress)")
            )
            if dry_run:
                planned_calls.append(
                    {
                        "method": "POST",
                        "endpoint": "/web/api/v2.1/cloud-detection/alerts/incident"
                        if is_cloud
                        else "/web/api/v2.1/threats/incident",
                        "payload": {
                            "filter": {"ids": [eff_nid]},
                            "data": {"incidentStatus": status_value},
                        },
                    }
                )
                if not is_cloud and s1_note:
                    planned_calls.append(
                        {
                            "method": "POST",
                            "endpoint": "/web/api/v2.1/threats/notes",
                            "payload": {"filter": {"ids": [eff_nid]}, "data": {"text": s1_note}},
                        }
                    )
                return {
                    "ok": True,
                    "dry_run": True,
                    "auth_scope": "personal",
                    "source_kind": eff_kind,
                    "native_id": eff_nid,
                    "assigned_to": assigned_to,
                    "status_label": status_label,
                    "planned_calls": redact_web_payload(planned_calls),
                }, 200
            try:
                fn = (
                    s1.update_cloud_alert_incident_status
                    if is_cloud
                    else s1.update_threat_incident_status
                )
                if _supports_step_through_kwarg(fn):
                    res_inc = fn([eff_nid], "in_progress", step_through_in_progress=False)
                else:
                    res_inc = fn([eff_nid], "in_progress")
                res_obj = {"incident": res_inc}
                if not is_cloud and s1_note and callable(getattr(s1, "add_threat_note", None)):
                    res_note = s1.add_threat_note(eff_nid, s1_note)
                    res_obj["note"] = res_note
                    new_note_entry = {
                        "id": "",
                        "text": s1_note,
                        "author": actor_label,
                        "created_at": now_iso,
                        "title": "",
                        "source": CACHE_SOURCE_S1,
                        "kind": "note",
                    }
            except Exception as exc:
                runtime.record_service_access_denial(
                    "sentinelone", exc, capability="sentinelone", scope="personal", instance_id=inst_id
                )
                return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        elif eff_kind in ("rf_alert", "rf_playbook"):
            rf = runtime.get_personal_rf_client(instance_id=inst_id)
            if rf is not None:
                credential_scope = "personal"
            else:
                rf = runtime.get_rf_client(instance_id=inst_id, scope="global")
                credential_scope = "global"
            if rf is None:
                return {
                    "ok": False,
                    "error": "No personal or global Recorded Future API token is configured.",
                }, 400

            mapped_rf, mapping_source = runtime.resolve_rf_assignee_for_user(
                analyst_id,
                rf_client=rf,
                instance_id=inst_cache,
                allow_auto_discover=True,
            )
            if credential_scope == "global" and not mapped_rf:
                return {
                    "ok": False,
                    "requires_rf_user_mapping": True,
                    "requires_user_unlock": not runtime.is_user_session_unlocked(),
                    "service": "recorded_future",
                    "instance_id": inst_cache,
                    "auth_scope": "global",
                    "analyst_id": analyst_id,
                    "error": (
                        f"No personal Recorded Future API token is configured, and SOCLens analyst "
                        f"'{analyst_id}' is not mapped to a Recorded Future user account for "
                        f"global-token assignment. Map your RF user in User Settings -> Profile & API Keys "
                        f"(or add a personal RF API key)."
                    ),
                }, 400
            rf_assignee = mapped_rf or actor_label
            assigned_to = rf_assignee
            if not mapping_source:
                mapping_source = "personal_identity"

            rf_kind = "classic" if eff_kind == "rf_alert" else "playbook"
            status_value = RecordedFutureClient.rf_in_progress_status(rf_kind)
            status_label = status_value

            if eff_kind == "rf_playbook":
                payload_pb: dict[str, Any] = {
                    "status": status_value,
                    "assignee": rf_assignee,
                    **({"log_entry": clean_note} if clean_note else {}),
                }
                if dry_run:
                    planned_calls.append(
                        {
                            "method": "PUT",
                            "endpoint": f"/playbook-alert/common/{eff_nid}",
                            "payload": payload_pb,
                        }
                    )
                    return {
                        "ok": True,
                        "dry_run": True,
                        "auth_scope": credential_scope,
                        "mapping_source": mapping_source,
                        "source_kind": eff_kind,
                        "native_id": eff_nid,
                        "assigned_to": rf_assignee,
                        "status_label": status_label,
                        "planned_calls": redact_web_payload(planned_calls),
                    }, 200
                try:
                    pb_fn = rf.update_playbook_alert
                    if _supports_step_through_kwarg(pb_fn):
                        res_obj = pb_fn(
                            eff_nid,
                            status=status_value,
                            assignee=rf_assignee,
                            log_entry=clean_note or None,
                            step_through_in_progress=False,
                        )
                    else:
                        res_obj = pb_fn(
                            eff_nid,
                            status=status_value,
                            assignee=rf_assignee,
                            log_entry=clean_note or None,
                        )
                except Exception as exc:
                    return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
            else:
                v2_entry: dict[str, Any] = {
                    "id": eff_nid,
                    "statusInPortal": status_value,
                    "assignee": rf_assignee,
                }
                if clean_note:
                    v2_entry["note"] = clean_note
                if dry_run:
                    planned_calls.append(
                        {
                            "method": "POST",
                            "endpoint": "/alert/v2/update",
                            "payload": [v2_entry],
                        }
                    )
                    return {
                        "ok": True,
                        "dry_run": True,
                        "auth_scope": credential_scope,
                        "mapping_source": mapping_source,
                        "source_kind": eff_kind,
                        "native_id": eff_nid,
                        "assigned_to": rf_assignee,
                        "status_label": status_label,
                        "planned_calls": redact_web_payload(planned_calls),
                    }, 200
                try:
                    v2_fn = rf.update_alerts_v2
                    if _supports_step_through_kwarg(v2_fn):
                        res_obj = v2_fn([v2_entry], step_through_in_progress=False)
                    else:
                        res_obj = v2_fn([v2_entry])
                except Exception as exc:
                    return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

            if clean_note:
                new_note_entry = {
                    "id": "",
                    "text": clean_note,
                    "author": actor_label,
                    "created_at": now_iso,
                    "title": "",
                    "source": eff_c_key or eff_kind,
                    "kind": "note",
                }
        else:
            return {"ok": False, "error": f"Unsupported source_kind for assign-self: {eff_kind}"}, 400

        merged_notes = (
            merge_normalized_notes(
                [new_note_entry],
                existing_notes,
                default_source=eff_c_key or eff_kind,
                author_resolver=assign_author_resolver,
            )
            if new_note_entry is not None
            else existing_notes
        )
        cnt, latest = summarize_notes(merged_notes)

        if eff_c_key:
            item_updates: dict[str, Any] = {
                "notes": merged_notes,
                "notes_count": cnt,
                "latest_note": latest,
            }
            if eff_kind == "splunk_es":
                item_updates["owner"] = assigned_to
                item_updates["status"] = status_value
                item_updates["status_label"] = status_label
                if clean_note:
                    item_updates["comment"] = clean_note
            elif eff_kind in ("s1_threat", "s1_cloud_alert"):
                item_updates["incidentStatus"] = status_value
                item_updates["status_label"] = "In Progress"
                item_updates["assignedTo"] = assigned_to
                if isinstance(item.get("threatInfo"), Mapping):
                    t_copy = dict(item["threatInfo"])
                    t_copy["incidentStatus"] = status_value
                    t_copy["assignedTo"] = assigned_to
                    item_updates["threatInfo"] = t_copy
                if isinstance(item.get("alertInfo"), Mapping):
                    a_copy = dict(item["alertInfo"])
                    a_copy["incidentStatus"] = status_value
                    item_updates["alertInfo"] = a_copy
                if new_note_entry is not None:
                    item_updates["noteExists"] = True
            else:
                item_updates["status"] = status_value
                item_updates["status_label"] = status_label
                item_updates["assignee"] = assigned_to
                if clean_note and eff_kind == "rf_alert":
                    item_updates["note"] = clean_note

            assign_detail: dict[str, Any] | None = None
            ent_cur = runtime.alert_cache.get(eff_c_key)
            cur_det = (
                ent_cur.meta.get("details", {}).get(eff_nid)
                if ent_cur is not None
                and isinstance(ent_cur.meta, Mapping)
                and isinstance(ent_cur.meta.get("details"), Mapping)
                else None
            )
            if new_note_entry is not None:
                if isinstance(cur_det, Mapping):
                    det_copy = dict(cur_det)
                    det_copy["notes"] = merged_notes
                    assign_detail = det_copy
                else:
                    assign_detail = {"notes": merged_notes}
            elif isinstance(cur_det, Mapping):
                assign_detail = dict(cur_det)
            if isinstance(assign_detail, Mapping):
                if eff_kind == "rf_alert":
                    rev = (
                        dict(assign_detail.get("review") or {})
                        if isinstance(assign_detail.get("review"), Mapping)
                        else {}
                    )
                    rev["assignee"] = assigned_to
                    rev["statusInPortal"] = status_label
                    rev["status_in_portal"] = status_label
                    rev["status"] = status_label
                    assign_detail["review"] = rev
                elif eff_kind == "rf_playbook":
                    pstat = (
                        dict(assign_detail.get("panel_status") or {})
                        if isinstance(assign_detail.get("panel_status"), Mapping)
                        else {}
                    )
                    pstat["assignee_name"] = assigned_to
                    pstat["assignee"] = assigned_to
                    pstat["status"] = status_label
                    assign_detail["panel_status"] = pstat

            runtime.alert_cache.update_cached_item(
                eff_c_key,
                eff_nid,
                item_updates=item_updates,
                detail=assign_detail,
                instance_id=inst_cache,
            )
            _publish_queue_cache_update(runtime, eff_c_key)

        record_ui_audit_entry(
            runtime,
            event_type="ui_action",
            tool_name="queue_assign_self",
            reason=f"Assigned {eff_kind}:{eff_nid} to {assigned_to}",
            event_key=event_key,
            mode="analyst",
            allowed=True,
            analyst_id=analyst_id,
            payload={
                "action": "assign_self",
                "target": f"{eff_kind}:{eff_nid}",
                "source_kind": eff_kind,
                "native_id": eff_nid,
                "assigned_to": assigned_to,
                "status": status_label,
                "credential_scope": credential_scope,
                "mapping_source": mapping_source,
                "instance_id": inst_cache,
            },
            provider="queue",
        )

        return redact_web_payload(
            {
                "ok": True,
                "dry_run": False,
                "auth_scope": credential_scope,
                **(
                    {
                        "credential_fallback_reason": (
                            "user_locked"
                            if not runtime.is_user_session_unlocked()
                            else "no_personal_rf_key"
                        )
                    }
                    if credential_scope == "global"
                    else {}
                ),
                "mapping_source": mapping_source,
                "event_key": event_key,
                "source_kind": eff_kind,
                "native_id": eff_nid,
                "assigned_to": assigned_to,
                "assigned_to_display": actor_label,
                "status": status_value,
                "status_label": status_label,
                "notes": merged_notes,
                "notes_count": cnt,
                "latest_note": latest,
                "result": res_obj,
            }
        ), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def queue_hydrate_notes_endpoint(request: Request) -> JSONResponse:
    """Synchronize current state and platform notes across ALL cached queue alerts."""
    runtime: WebRuntimeState = request.app.state.runtime
    if is_settings_locked():
        return JSONResponse({"ok": False, "error": "Settings vault is locked."}, status_code=400)
    body: dict[str, Any] = {}
    with contextlib.suppress(ValueError):
        body = await _parse_json_body(request)
    raw_sources = body.get("sources")
    src_list = [str(s) for s in raw_sources] if isinstance(raw_sources, list) else None
    raw_max = body.get("max_per_source")
    max_per_source: int | None = None
    if raw_max is not None:
        try:
            max_per_source = max(1, int(raw_max))
        except (TypeError, ValueError):
            max_per_source = None
    sync_state = (
        parse_strict_bool(body.get("sync_state"), default=True)
        if "sync_state" in body
        else True
    )
    background = parse_strict_bool(body.get("background"), default=False) if "background" in body else False
    if background and max_per_source is None:
        max_per_source = 150
    force_all_notes = (
        parse_strict_bool(body.get("force_all_notes"), default=not background)
        if "force_all_notes" in body
        else (not background)
    )
    min_interval = 30.0 if background else 0.0

    def _run() -> dict[str, Any]:
        stats = runtime.hydrate_queue_notes(
            sources=src_list,
            max_per_source=max_per_source,
            sync_state=sync_state,
            force_all_notes=force_all_notes,
            min_interval_seconds=min_interval,
        )
        return {"ok": True, **stats}

    payload = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload)


async def queue_live_refresh_endpoint(request: Request) -> JSONResponse:
    """Trigger non-blocking newest-first, older-later progressive background refresh."""
    runtime: WebRuntimeState = request.app.state.runtime
    if request.method.upper() == "GET":
        return JSONResponse({"ok": True, **runtime.get_live_refresh_status()})
    if is_settings_locked():
        return JSONResponse(
            {"ok": False, "error": "Settings vault is locked.", "active": False},
            status_code=400,
        )
    body: dict[str, Any] = {}
    with contextlib.suppress(ValueError):
        body = await _parse_json_body(request)
    raw_sources = body.get("sources")
    src_list = [str(s) for s in raw_sources] if isinstance(raw_sources, list) else None
    raw_tf = str(body.get("timeframe") or "last_24h").strip() or "last_24h"
    raw_from = str(body.get("date_from") or "").strip()
    raw_to = str(body.get("date_to") or "").strip()
    force_refresh = parse_strict_bool(body.get("force_refresh"), default=False)
    try:
        limit = max(1, min(int(body.get("limit") or 200), 500))
    except (TypeError, ValueError):
        limit = 200

    status = runtime.start_progressive_queue_refresh(
        sources=src_list,
        timeframe=raw_tf,
        date_from=raw_from,
        date_to=raw_to,
        force_refresh=force_refresh,
        limit=limit,
    )
    return JSONResponse({"ok": True, **status})

