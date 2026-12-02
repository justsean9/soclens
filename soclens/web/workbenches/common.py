"""Shared helpers and utilities for SOCLens workbench API endpoints."""

from __future__ import annotations

import inspect
import json
import logging
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote

from starlette.requests import Request

from soclens.connectors.recorded_future import RecordedFutureError
from soclens.connectors.splunk_es import (
    NOTABLE_STATUS_LABELS,
)
from soclens.core_config.config import record_api_error
from soclens.events import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
    EventSourceKind,
    entry_covered_seconds,
    entry_covered_timeframe,
    infer_s1_source_kind,
    normalize_unique_event,
)
from soclens.events.filters import (
    BUILTIN_RF_PRESETS,
)
from soclens.events.note_utils import extract_item_notes, merge_normalized_notes, summarize_notes
from soclens.llm_runtime import infer_ai_verdict
from soclens.web.security import (
    get_request_user_context,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState


def _supports_step_through_kwarg(fn: Any) -> bool:
    """Return True if ``fn`` accepts a ``step_through_in_progress`` keyword argument."""
    try:
        return "step_through_in_progress" in inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False


def _resolve_es_status_workflow(
    runtime: WebRuntimeState,
    *,
    instance_id: str | None,
    status_val: Any,
    es: Any = None,
) -> tuple[bool, str, str]:
    """Return ``(is_closed, in_progress_label, target_label)`` for a Splunk ES status."""
    if status_val is None or str(status_val).strip() == "":
        return False, "In Progress", ""
    raw = str(status_val).strip()
    if es is not None and callable(getattr(es, "is_closed_status", None)):
        is_closed = bool(es.is_closed_status(raw))
        resolve_fn = getattr(es, "_resolve_status_label_and_code", None)
        if callable(resolve_fn):
            target_lbl, _ = resolve_fn(raw)
            in_prog_lbl, _ = resolve_fn("2")
            return is_closed, str(in_prog_lbl or "In Progress"), str(target_lbl or raw)

    low = raw.lower()
    norm = re.sub(r"[\s_-]+", "_", low)
    if raw == "2" or norm == "in_progress":
        return False, "In Progress", "In Progress"

    cache_key = str(instance_id or "").strip() or "primary"
    cached_schema: dict[str, Any] | None = None
    with runtime._es_closing_schema_lock:
        cached = runtime._es_closing_schema_cache.get(cache_key)
        if cached is not None:
            cached_schema = cached[1]
    if isinstance(cached_schema, dict):
        for st in cached_schema.get("statuses") or []:
            if not isinstance(st, Mapping):
                continue
            st_code = str(st.get("code") if st.get("code") is not None else "").strip().lower()
            st_label = str(st.get("label") or "").strip()
            if low == st_code or (st_label and low == st_label.lower()):
                return bool(st.get("is_closed")), "In Progress", (st_label or raw)

    builtin_by_norm = {
        "0": ("Unassigned", False),
        "unassigned": ("Unassigned", False),
        "1": ("New", False),
        "new": ("New", False),
        "2": ("In Progress", False),
        "in_progress": ("In Progress", False),
        "3": ("Pending", False),
        "pending": ("Pending", False),
        "4": ("Resolved", True),
        "resolved": ("Resolved", True),
        "5": ("Closed", True),
        "closed": ("Closed", True),
        "dismissed": ("Dismissed", True),
    }
    if norm in builtin_by_norm:
        lbl, closed = builtin_by_norm[norm]
        return closed, "In Progress", lbl
    if raw.isdigit() and int(raw) in NOTABLE_STATUS_LABELS:
        code_i = int(raw)
        return code_i in (4, 5), "In Progress", NOTABLE_STATUS_LABELS[code_i]
    return False, "In Progress", raw


def _append_s1_incident_status_calls(
    planned_calls: list[dict[str, Any]],
    *,
    is_cloud: bool,
    target_ids: list[str],
    inc_status: str,
) -> None:
    """Append S1 incident status call(s), stepping ``in_progress`` before ``resolved``."""
    endpoint = (
        "/web/api/v2.1/cloud-detection/alerts/incident"
        if is_cloud
        else "/web/api/v2.1/threats/incident"
    )
    sequence = ("in_progress", "resolved") if inc_status == "resolved" else (inc_status,)
    for st in sequence:
        planned_calls.append(
            {
                "method": "POST",
                "endpoint": endpoint,
                "payload": {
                    "filter": {"ids": target_ids},
                    "data": {"incidentStatus": st.upper() if is_cloud else st},
                },
            }
        )


def _apply_s1_incident_status(
    s1: Any,
    *,
    is_cloud: bool,
    target_ids: list[str],
    inc_status: str,
) -> Any:
    """Execute S1 incident status update, forcing ``in_progress`` prior to ``resolved``."""
    fn = s1.update_cloud_alert_incident_status if is_cloud else s1.update_threat_incident_status
    if _supports_step_through_kwarg(fn):
        return fn(target_ids, inc_status, step_through_in_progress=True)
    if inc_status == "resolved":
        fn(target_ids, "in_progress")
    return fn(target_ids, inc_status)


def _cached_record_matches_id(item: Mapping[str, Any], clean_id: str) -> bool:
    if any(
        str(item.get(k) or "").strip() == clean_id
        for k in ("id", "event_id", "finding_id", "playbook_alert_id", "alert_id")
    ):
        return True
    for sub_key, nid_key in (("alertInfo", "alertId"), ("threatInfo", "threatId")):
        sub = item.get(sub_key)
        if isinstance(sub, Mapping) and str(sub.get(nid_key) or "").strip() == clean_id:
            return True
    return False


def _find_cached_item_for_action(
    cached_entry: Any,
    target_id: str,
    *,
    instance_id: str | None = None,
) -> dict[str, Any] | None:
    """Find cached alert item matching ``target_id`` and (when present) ``instance_id``."""
    if cached_entry is None or not target_id:
        return None
    clean_id = str(target_id).strip()
    clean_inst = str(instance_id or "").strip()
    untagged_fallback: dict[str, Any] | None = None
    for it in getattr(cached_entry, "items", []) or []:
        if not isinstance(it, Mapping) or not _cached_record_matches_id(it, clean_id):
            continue
        if not clean_inst:
            return dict(it)
        it_inst = str(it.get("_instance_id") or "").strip()
        if it_inst == clean_inst:
            return dict(it)
        if not it_inst:
            if clean_inst == "primary":
                return dict(it)
            if untagged_fallback is None:
                untagged_fallback = dict(it)
    return untagged_fallback


def _resolve_action_instance_from_cache(
    runtime: WebRuntimeState,
    *,
    cache_source: str,
    target_ids: Sequence[str],
    event_key: str = "",
    explicit_instance_id: str | None = None,
) -> tuple[str | None, Any]:
    """Hydrate ``cache_source`` if needed and resolve target ``instance_id`` when omitted."""
    cached = runtime.alert_cache.get(cache_source)
    if cached is None:
        runtime._sync_hydrate_from_storage([cache_source], emit_sse=False)
        cached = runtime.alert_cache.get(cache_source)
    clean_explicit = str(explicit_instance_id or "").strip()
    if clean_explicit:
        return clean_explicit, cached
    clean_ek = str(event_key or "").strip()
    if clean_ek:
        _, _, matched_item, _, matched_entry = _find_queue_item(runtime, event_key=clean_ek)
        if isinstance(matched_item, Mapping):
            ek_inst = str(matched_item.get("_instance_id") or "").strip()
            if ek_inst:
                return ek_inst, matched_entry or cached
    clean_ids = [str(tid).strip() for tid in target_ids if str(tid).strip()]
    if cached is not None and clean_ids:
        found_insts: list[str] = []
        seen_insts: set[str] = set()
        for it in getattr(cached, "items", []) or []:
            if not isinstance(it, Mapping):
                continue
            if not any(_cached_record_matches_id(it, tid) for tid in clean_ids):
                continue
            it_inst = str(it.get("_instance_id") or "").strip()
            if it_inst and it_inst not in seen_insts:
                seen_insts.add(it_inst)
                found_insts.append(it_inst)
        if len(found_insts) > 1:
            raise ValueError(
                "Target IDs span multiple configured instances "
                f"({', '.join(found_insts)}). Submit one instance per request or pass instance_id."
            )
        if len(found_insts) == 1:
            return found_insts[0], cached
    return None, cached


def _extract_s1_affected(res_obj: Any) -> int | None:
    """Extract SentinelOne ``affected`` count from flat or ``data``-wrapped payloads."""
    if not isinstance(res_obj, Mapping):
        return None
    val = res_obj.get("affected")
    if val is None and isinstance(res_obj.get("data"), Mapping):
        val = res_obj["data"].get("affected")
    if isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return int(val)
    if isinstance(val, str) and val.strip().isdigit():
        return int(val.strip())
    return None


def _verify_s1_mutation_outcome(
    s1: Any,
    *,
    action: str,
    is_cloud: bool,
    target_ids: list[str],
    res: Any,
    eff_verdict: str | None,
    eff_status: str | None,
    instance_id: str | None,
) -> str | None:
    """Return an error string if S1 returned ``affected=0`` and the target was not updated."""
    inst_desc = instance_id or getattr(s1, "instance_id", None) or "primary"
    kind_label = "cloud alert" if is_cloud else "threat"
    if action == "add_threat_note":
        if not isinstance(res, list) or not res:
            return None
        note_counts: list[int] = []
        for entry in res:
            if not isinstance(entry, Mapping) or entry.get("deduplicated"):
                continue
            if _extract_created_note_id(entry):
                return None
            cnt = _extract_s1_affected(entry)
            if cnt is not None:
                note_counts.append(cnt)
        if note_counts and all(c == 0 for c in note_counts):
            return (
                f"SentinelOne returned affected=0 adding note to threat ID(s) {', '.join(target_ids[:3])} "
                f"on instance '{inst_desc}': threat was not found on this console or token lacks permission."
            )
        return None

    steps: list[tuple[str, Any]] = []
    if action == "close_case" and isinstance(res, Mapping):
        if "verdict" in res:
            steps.append(("verdict", res.get("verdict")))
        if "status" in res:
            steps.append(("status", res.get("status")))
    else:
        step_lbl = (
            "verdict"
            if action in ("update_threat_verdict", "update_cloud_alert_verdict")
            else "status"
        )
        steps.append((step_lbl, res))

    explicit = [(lbl, cnt) for lbl, obj in steps if (cnt := _extract_s1_affected(obj)) is not None]
    if not explicit or not any(cnt == 0 for _, cnt in explicit):
        return None

    list_fn = getattr(s1, "list_cloud_alerts" if is_cloud else "list_threats", None)
    if callable(list_fn) and _accepts_kwarg(list_fn, "ids"):
        try:
            fetched = list_fn(ids=target_ids, limit=max(len(target_ids), 20))
        except Exception as exc:
            if all(cnt == 0 for _, cnt in explicit):
                return (
                    f"SentinelOne returned affected=0 on instance '{inst_desc}' "
                    f"and readback verification failed: {exc}"
                )
            return None
        by_id: dict[str, Mapping[str, Any]] = {}
        for row in fetched or []:
            if not isinstance(row, Mapping):
                continue
            for tid in target_ids:
                if _cached_record_matches_id(row, tid) and tid not in by_id:
                    by_id[tid] = row
        missing_ids = [tid for tid in target_ids if tid not in by_id]
        if missing_ids:
            return (
                f"SentinelOne returned affected=0 for {kind_label} ID(s) {', '.join(missing_ids[:3])} "
                f"on instance '{inst_desc}': alert was not found on this SentinelOne console "
                f"or your API token lacks scope."
            )
        mismatches: list[str] = []
        sub_key = "alertInfo" if is_cloud else "threatInfo"
        for tid in target_ids:
            row = by_id[tid]
            sub = _as_map(row.get(sub_key))
            raw_inner = _as_map(row.get("raw"))
            raw_sub = _as_map(raw_inner.get(sub_key))
            live_verdict = str(
                sub.get("analystVerdict")
                or row.get("analystVerdict")
                or raw_sub.get("analystVerdict")
                or ""
            ).strip().lower()
            live_status = str(
                sub.get("incidentStatus")
                or row.get("incidentStatus")
                or raw_sub.get("incidentStatus")
                or ""
            ).strip().lower()
            if eff_verdict is not None and live_verdict != eff_verdict.strip().lower():
                mismatches.append(f"{tid} verdict={live_verdict or 'unknown'}")
            if eff_status is not None and live_status != eff_status.strip().lower():
                mismatches.append(f"{tid} status={live_status or 'unknown'}")
        if mismatches:
            return (
                f"SentinelOne returned affected=0 on instance '{inst_desc}'; "
                f"live console state remains {', '.join(mismatches[:2])}."
            )
        return None

    if all(cnt == 0 for _, cnt in explicit):
        return (
            f"SentinelOne returned affected=0 for {kind_label} ID(s) {', '.join(target_ids[:3])} "
            f"on instance '{inst_desc}': no alerts were updated on the SentinelOne console."
        )
    return None


def _resolve_s1_target_clients(
    runtime: WebRuntimeState,
    *,
    instance_id: str | None = None,
) -> list[tuple[str, str, Any]]:
    """Return configured SentinelOne ``(instance_id, label, client)`` tuples for live reads."""
    clean_inst = str(instance_id or "").strip() or None
    entries = (
        list(runtime.get_s1_clients())
        if callable(getattr(runtime, "get_s1_clients", None))
        else []
    )
    if clean_inst:
        selected = runtime.get_s1_client(instance_id=clean_inst)
        if selected is None:
            return []
        for cid, clabel, _cl in entries:
            if cid == clean_inst or (
                clean_inst == "primary" and entries and cid == entries[0][0]
            ):
                return [(cid, clabel, selected)]
        return [
            (
                clean_inst,
                str(getattr(selected, "instance_label", clean_inst) or clean_inst),
                selected,
            )
        ]
    fallback_single = runtime.get_s1_client()
    if len(entries) == 1 and fallback_single is not None and fallback_single is not entries[0][2]:
        return [(entries[0][0], entries[0][1], fallback_single)]
    if entries:
        return entries
    if fallback_single is None:
        return []
    return [("primary", "SentinelOne", fallback_single)]


def _fetch_s1_live_view_items(
    runtime: WebRuntimeState,
    *,
    view: str,
    query: str,
    limit: int,
    instance_id: str | None = None,
) -> tuple[bool, list[dict[str, Any]], Exception | None]:
    """Fetch SentinelOne threats/cloud_alerts/unified items across targeted instances and tag provenance."""
    clients = _resolve_s1_target_clients(runtime, instance_id=instance_id)
    if not clients:
        return False, [], None
    aggregated: list[dict[str, Any]] = []
    any_ok = False
    last_exc: Exception | None = None
    for cid, clabel, s1_client in clients:
        try:
            if view in ("cloud", "cloud_alerts"):
                raw_rows = s1_client.list_cloud_alerts(query=query or None, limit=limit)
            elif view == "unified":
                raw_rows = s1_client.list_unified_alerts(query=query or None, limit=limit)
            else:
                raw_rows = s1_client.list_threats(query=query or None, limit=limit)
            any_ok = True
            for row in raw_rows or []:
                if not isinstance(row, Mapping):
                    continue
                item_copy = dict(row)
                item_copy["_instance_id"] = cid
                item_copy["_instance_label"] = clabel
                aggregated.append(item_copy)
        except Exception as exc:
            last_exc = exc
            logger.warning("SentinelOne %s live fetch (%s) failed: %s", view, clabel, exc)
    if not any_ok:
        return True, [], last_exc
    resolved = runtime.s1_site_resolver.resolve_items(
        aggregated,
        allow_live_api=True,
        persist=True,
    )
    return True, resolved, None


def _extract_created_note_id(res_obj: Any) -> str:
    """Extract a server-assigned note ID from Splunk ES or SentinelOne create-note payloads."""
    if not isinstance(res_obj, Mapping):
        return ""
    for key in ("id", "note_id", "_key"):
        val = str(res_obj.get(key) or "").strip()
        if val:
            return val
    data = res_obj.get("data")
    if isinstance(data, Mapping):
        for key in ("id", "note_id"):
            val = str(data.get(key) or "").strip()
            if val:
                return val
    elif isinstance(data, list) and data and isinstance(data[0], Mapping):
        for key in ("id", "note_id"):
            val = str(data[0].get(key) or "").strip()
            if val:
                return val
    return ""


def _learn_note_response_aliases(
    runtime: WebRuntimeState,
    res_obj: Any,
    *,
    actor_label: str,
) -> None:
    """Record platform author aliases returned immediately on note creation against actor_label."""
    if not actor_label or not isinstance(res_obj, Mapping):
        return
    auth = res_obj.get("author") or res_obj.get("creator")
    aliases: list[str] = []
    if isinstance(auth, Mapping):
        for k in ("username", "realname", "display_name", "displayName", "name", "full_name", "email", "id"):
            sv = str(auth.get(k) or "").strip()
            if sv and sv not in aliases:
                aliases.append(sv)
    elif isinstance(auth, str) and auth.strip():
        aliases.append(auth.strip())
    if aliases:
        runtime.learn_platform_user_aliases(aliases, soclens_label=actor_label)


def _merge_action_note_into_updates(
    item_updates: dict[str, Any],
    existing_item: Mapping[str, Any] | None,
    *,
    note_text: str,
    author: str,
    cache_source: str,
    source_kind: EventSourceKind,
    note_id: str = "",
    note_title: str = "",
    author_resolver: Any = None,
) -> tuple[list[dict[str, Any]], int, str]:
    """Populate normalized ``notes``, ``notes_count``, and ``latest_note`` on cached updates."""
    added = {
        "id": str(note_id or "").strip(),
        "text": note_text,
        "author": author,
        "created_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "title": str(note_title or "").strip(),
        "source": cache_source,
        "kind": "note",
    }
    cur_notes = (
        extract_item_notes(
            existing_item,
            source_kind=source_kind,
            author_resolver=author_resolver,
        )
        if existing_item is not None
        else []
    )
    merged = merge_normalized_notes(
        [added],
        cur_notes,
        default_source=cache_source,
        author_resolver=author_resolver,
    )
    cnt, latest = summarize_notes(merged)
    item_updates["notes"] = merged
    item_updates["notes_count"] = cnt
    item_updates["latest_note"] = latest
    return merged, cnt, latest


logger = logging.getLogger("soclens.web")

_CACHE_SOURCE_TO_GROUP: dict[str, str] = {
    CACHE_SOURCE_ES: "splunk_es",
    CACHE_SOURCE_S1: "sentinelone",
    CACHE_SOURCE_RF: "recorded_future",
    CACHE_SOURCE_RF_PLAYBOOK: "recorded_future",
}


def _accepts_kwarg(fn: Any, kwarg_name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD or param.name == kwarg_name:
            return True
    return False


def _extract_rf_org_name(item: Mapping[str, Any]) -> str | None:
    direct = str(item.get("org_name") or item.get("organisation_name") or "").strip()
    if direct:
        return direct

    candidates: list[Any] = [item.get("owner_organisation_details")]
    panel_status = item.get("panel_status")
    if isinstance(panel_status, Mapping):
        candidates.append(panel_status.get("owner_organisation_details"))
    raw = item.get("raw")
    if isinstance(raw, Mapping):
        candidates.append(raw.get("owner_organisation_details"))
        raw_panel = raw.get("panel_status")
        if isinstance(raw_panel, Mapping):
            candidates.append(raw_panel.get("owner_organisation_details"))

    for org_details in candidates:
        if not isinstance(org_details, Mapping):
            continue
        orgs = org_details.get("organisations")
        if isinstance(orgs, list) and orgs:
            first_org = orgs[0]
            if isinstance(first_org, Mapping):
                name = str(
                    first_org.get("organisation_name")
                    or first_org.get("name")
                    or ""
                ).strip()
                if name:
                    return name
        for key in ("enterprise_name", "organisation_name", "name"):
            val = str(org_details.get(key) or "").strip()
            if val:
                return val
    return None


def _record_workbench_error(
    runtime: WebRuntimeState,
    *,
    service: str,
    cache_source: str | None,
    capability: str,
    endpoint: str,
    method: str,
    exc: Exception,
    is_rf: bool = False,
) -> dict[str, Any] | None:
    denied = runtime.record_service_access_denial(service, exc, capability=capability)
    if is_rf and not isinstance(exc, RecordedFutureError):
        try:
            record_api_error(
                {
                    "source": "web",
                    "service": service,
                    "capability": capability,
                    "method": method,
                    "endpoint": endpoint,
                    "status_code": getattr(exc, "status_code", None),
                    "error": str(redact_web_payload(str(exc))),
                },
                log_dir=runtime.workspace_dir / "logs",
                workspace_dir=runtime.workspace_dir,
            )
        except Exception as log_exc:
            logger.debug("Unable to persist API error log: %s", log_exc)

    sc, cat = runtime._classify_source_exception(exc)
    err_obj: dict[str, Any] | None = None
    if cache_source:
        err_obj = runtime._record_source_error(
            cache_source,
            str(exc),
            status_code=sc,
            category="denied" if denied else cat,
        )
    logger.warning(
        "Workbench %s error (%s %s): %s",
        service,
        method,
        endpoint,
        redact_web_payload(str(exc)),
        exc_info=True,
    )
    return err_obj


def _build_cache_status(
    runtime: WebRuntimeState,
    cache_keys: list[str],
    *,
    configured_map: dict[str, bool],
    source_errors: dict[str, dict[str, Any]],
    locked: bool,
) -> dict[str, str]:
    status_map: dict[str, str] = {}
    with runtime._preload_lock:
        inflight = set(runtime._preload_inflight)
        preload_status = dict(runtime._preload_status)
    for key in cache_keys:
        if key in inflight or preload_status.get(key) == "running":
            status_map[key] = "warming"
        elif key in source_errors:
            cat = str(source_errors[key].get("category") or "error")
            status_map[key] = "denied" if cat == "denied" else "error"
        elif runtime.alert_cache.get(key) is not None:
            status_map[key] = "cached"
        elif not configured_map.get(key, False):
            status_map[key] = "unconfigured"
        elif locked:
            status_map[key] = "locked"
        else:
            status_map[key] = "cold"
    return status_map

ALLOWED_S1_CASE_ACTIONS: frozenset[str] = frozenset(
    {
        "close_case",
        "update_threat_verdict",
        "update_threat_status",
        "add_threat_note",
        "update_cloud_alert_verdict",
        "update_cloud_alert_status",
    }
)
FORBIDDEN_S1_POLICY_ACTIONS: frozenset[str] = frozenset(
    {
        "disconnect",
        "connect",
        "disconnect_agent",
        "connect_agent",
        "initiate_scan",
        "abort_scan",
        "reboot",
        "reboot_agent",
        "uninstall",
        "uninstall_agent",
        "decommission",
        "decommission_agents",
        "kill",
        "quarantine",
        "remediate",
        "rollback",
        "rollback-remediation",
        "un-quarantine",
        "unquarantine",
        "mitigate_threat",
        "remove_macros",
        "restore_macros",
        "create_exclusion",
        "delete_exclusions",
        "add_to_blocklist",
        "remove_from_blocklist",
        "delete_site",
        "expire_site",
        "delete_user",
        "remote_shell",
        "fetch_file",
        "fetch_files",
        "broadcast_message",
        "update_policy",
    }
)
_FORBIDDEN_S1_ACTION_TOKENS: tuple[str, ...] = (
    "agent",
    "scan",
    "mitigate",
    "quarantine",
    "kill",
    "remediate",
    "rollback",
    "exclusion",
    "blocklist",
    "site",
    "user",
    "shell",
    "reboot",
    "uninstall",
    "decommission",
    "disconnect",
    "connect",
)
_FORBIDDEN_S1_VIEWS: frozenset[str] = frozenset(
    {"sites", "exclusions", "blocklist", "users", "agents"}
)
_ALLOWED_S1_VIEWS: frozenset[str] = frozenset(
    {"unified", "threats", "cloud_alerts", "timeline"}
)
_S1_POLICY_ERROR = (
    "SentinelOne agent and endpoint remediation actions are permanently disabled "
    "by SOCLens Case-Only policy."
)


async def _parse_json_body(request: Request) -> dict[str, Any]:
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


def _serialize_rf_presets() -> list[dict[str, Any]]:
    return [
        dict(p) if isinstance(p, Mapping) else p.to_dict()
        for p in BUILTIN_RF_PRESETS
    ]


def _filter_items(items: list[dict[str, Any]], query: str) -> list[dict[str, Any]]:
    q = (query or "").strip().lower()
    if not q:
        return items
    matched: list[dict[str, Any]] = []
    for item in items:
        blob = json.dumps(item, default=str).lower()
        if q in blob:
            matched.append(item)
    return matched

def _parse_bounded_int(raw: Any, *, field_name: str = "limit", default: int = 100, min_val: int = 1, max_val: int = 500) -> int:
    if raw is None or raw == "":
        return default
    if isinstance(raw, (bool, float)):
        raise ValueError(f"{field_name} must be an integer.")
    try:
        parsed = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be an integer.") from exc
    return max(min_val, min(parsed, max_val))

_infer_ai_verdict = infer_ai_verdict


def _plain_detail_str(val: Any, *, max_len: int = 800) -> str:
    """Convert rich objects, mappings, lists, or scalars into a clean plain string."""
    if val is None:
        return ""
    if hasattr(val, "plain"):
        text = str(getattr(val, "plain", "")).strip()
    elif isinstance(val, Mapping):
        parts = []
        for k, v in val.items():
            sv = _plain_detail_str(v, max_len=200)
            if sv and sv != "-":
                parts.append(f"{k}: {sv}")
        text = " | ".join(parts)
    elif isinstance(val, (list, tuple)):
        parts = []
        for item in val[:20]:
            sv = _plain_detail_str(item, max_len=200)
            if sv and sv != "-":
                parts.append(sv)
        if len(val) > 20:
            parts.append(f"+{len(val) - 20} more")
        text = ", ".join(parts)
    else:
        text = str(val).strip()
    if text in ("", "-", "—"):
        return ""
    if len(text) > max_len:
        return text[: max_len - 1] + "…"
    return text


def _kv_section(
    sec_id: str,
    title: str,
    pairs: list[tuple[str, Any]],
) -> dict[str, Any] | None:
    rows: list[dict[str, str]] = []
    seen_labels: set[str] = set()
    for label, raw_val in pairs:
        val_str = _plain_detail_str(raw_val)
        if not val_str:
            continue
        if label in seen_labels:
            continue
        seen_labels.add(label)
        rows.append({"label": label, "value": val_str})
    if not rows:
        return None
    return {"id": sec_id, "title": title, "kind": "kv", "rows": rows}


def _extract_image_keys_for_id(img_map: Any, nid: str) -> list[str]:
    if not isinstance(img_map, Mapping) or not nid:
        return []
    raw_list = img_map.get(nid)
    if not isinstance(raw_list, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for entry in raw_list:
        key = ""
        if isinstance(entry, str):
            key = entry.strip()
        elif isinstance(entry, (list, tuple)) and len(entry) >= 3:
            key = str(entry[2] or "").strip()
        elif isinstance(entry, Mapping):
            key = str(entry.get("image_key") or entry.get("key") or "").strip()
        if key and key not in seen:
            seen.add(key)
            out.append(key)
    return out


def _safe_web_image_key(category: str, alert_id: str, image_id: str) -> str:
    raw = f"{category}__{alert_id}__{image_id}"
    return re.sub(r"[^A-Za-z0-9._-]+", "_", raw)


def _as_map(val: Any) -> dict[str, Any]:
    return dict(val) if isinstance(val, Mapping) else {}


def _iso_epoch(raw: Any) -> float:
    txt = str(raw or "").strip()
    if not txt or txt in ("-", "—"):
        return 0.0
    try:
        return datetime.fromisoformat(txt.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def _cache_source_for_kind(source_kind: str) -> str | None:
    if source_kind == "splunk_es":
        return CACHE_SOURCE_ES
    if source_kind in ("s1_threat", "s1_cloud_alert", "sentinelone"):
        return CACHE_SOURCE_S1
    if source_kind == "rf_alert":
        return CACHE_SOURCE_RF
    if source_kind == "rf_playbook":
        return CACHE_SOURCE_RF_PLAYBOOK
    return None


def _find_queue_item(
    runtime: WebRuntimeState,
    *,
    event_key: str = "",
    source_kind: str = "",
    native_id: str = "",
) -> tuple[str | None, EventSourceKind | None, dict[str, Any] | None, Any, Any]:
    """Locate a normalized/cached queue item across alert_cache entries."""
    search_specs: list[tuple[str, EventSourceKind | None]] = [
        (CACHE_SOURCE_ES, "splunk_es"),
        (CACHE_SOURCE_S1, None),
        (CACHE_SOURCE_RF, "rf_alert"),
        (CACHE_SOURCE_RF_PLAYBOOK, "rf_playbook"),
    ]
    for cache_key, fixed_kind in search_specs:
        entry = runtime.alert_cache.get(cache_key)
        if entry is None:
            continue
        for cand in entry.items:
            if not isinstance(cand, Mapping):
                continue
            cand_kind: EventSourceKind = (
                fixed_kind if fixed_kind is not None else infer_s1_source_kind(cand)
            )
            try:
                ev = normalize_unique_event(cand_kind, cand)
            except Exception:
                continue
            if event_key and (
                ev.event_key == event_key or unquote(ev.event_key) == event_key
            ):
                return cache_key, cand_kind, dict(cand), ev, entry
            if (
                not event_key
                and source_kind == cand_kind
                and native_id
                and ev.native_id == native_id
            ):
                return cache_key, cand_kind, dict(cand), ev, entry
    return None, None, None, None, None


def _resolve_actor_labels(runtime: WebRuntimeState, request: Request) -> tuple[str, str]:
    sess_uid, _u_ok, _u_dek = get_request_user_context(request)
    ident = runtime.get_analyst_identity()
    analyst_id = str(sess_uid or ident.get("analyst_id") or "").strip() or "soc_analyst"
    display_name = ""
    if runtime.storage_error is None:
        try:
            prof = runtime.storage.get_user_profile(analyst_id)
            if prof:
                display_name = str(prof.get("display_name") or "").strip()
        except Exception:
            display_name = ""
    return analyst_id, display_name or analyst_id


def _publish_queue_cache_update(
    runtime: WebRuntimeState,
    cache_key: str | None,
    *,
    poll: str | None = None,
    updated_id: str | None = None,
) -> None:
    if not cache_key or runtime.shutdown_event.is_set():
        return
    ent = runtime.alert_cache.get(cache_key)
    payload: dict[str, Any] = {
        "source": cache_key,
        "count": len(ent.items) if ent is not None else 0,
        "timeframe": ent.timeframe if ent is not None else "last_24h",
    }
    if poll:
        payload["poll"] = poll
    if updated_id:
        payload["updated_id"] = updated_id
        payload["changed_ids"] = [updated_id]
    if ent is not None:
        cov_tf = entry_covered_timeframe(ent)
        cov_secs = entry_covered_seconds(ent)
        if cov_tf:
            payload["covered_timeframe"] = cov_tf
        if cov_secs > 0:
            payload["covered_seconds"] = cov_secs
    runtime.sse_bus.publish("cache_updated", payload)

