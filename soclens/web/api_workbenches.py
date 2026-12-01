"""Analyst workbench API routes (Research, Splunk, Splunk ES, SentinelOne, RF, Local DB)."""

from __future__ import annotations

import contextlib
import inspect
import json
import logging
import re
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, unquote

import anyio
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from soclens.agent_tools import validate_readonly_spl
from soclens.alert_cache import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
    MAX_ALERT_CACHE_DAYS,
    build_cached_item_current_state,
    entry_covered_seconds,
    entry_covered_timeframe,
    entry_covers_timeframe,
    is_uncacheable_beyond_30d,
)
from soclens.client import RecordedFutureClient, RecordedFutureError
from soclens.config import get_s1_tier_config, record_api_error
from soclens.event_tracker import (
    EventSourceKind,
    UniqueEvent,
    infer_s1_source_kind,
    normalize_unique_event,
)
from soclens.filters import (
    BUILTIN_RF_PRESETS,
    S1_PRESETS_BY_VIEW,
    SPLUNK_ES_PRESETS,
    SPLUNK_TIME_PRESETS,
    TIMEFRAME_OPTIONS,
    build_alerts_v3_triggered_param,
    build_playbook_date_range,
    timestamp_matches_timeframe,
)
from soclens.identity import analyst_ids_match
from soclens.llm import infer_ai_verdict, normalize_concise_ticket_note
from soclens.note_utils import extract_item_notes, merge_normalized_notes, summarize_notes
from soclens.osint import OSINT_SOURCE_CATALOG
from soclens.research import OSINT_MODULES, RESEARCH_MODULES, research_target
from soclens.rf_formatters import (
    _build_whois_rows,
    _collect_playbook_dns_rows,
    _format_playbook_log_entry,
    extract_alerts_v3,
    extract_playbook_alerts,
    extract_playbook_screenshots,
    is_alert_v3_detail_stale,
    is_playbook_detail_stale,
    normalize_alert_v3,
    normalize_playbook_alert,
    strip_rf_prefix,
)
from soclens.rf_formatters import (
    format_timestamp as rf_format_timestamp,
)
from soclens.s1_formatters import (
    format_s1_value,
    pretty_s1_label,
    summarize_mitigation_status,
)
from soclens.s1_site_mapper import extract_s1_record_identifiers
from soclens.sentinelone import ANALYST_VERDICTS, INCIDENT_STATUSES
from soclens.settings import is_settings_locked
from soclens.splunk_es import (
    NOTABLE_STATUS_LABELS,
    SplunkESError,
    compute_es_earliest_for_items,
    extract_es_finding_rows,
    extract_finding_tenant,
)
from soclens.splunk_rf_enrichment import SplunkRFEnricher
from soclens.web.security import (
    get_request_user_context,
    is_request_admin,
    is_request_tier2,
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState, resolve_queue_timeframe
from soclens.web.ui_audit import record_ui_audit_entry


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


def _merge_rf_v3_detail_into_item(
    base_item: Mapping[str, Any],
    detail_obj: Mapping[str, Any] | None,
    *,
    prefer_detail: bool = False,
) -> dict[str, Any]:
    merged = dict(base_item)
    if not isinstance(detail_obj, Mapping) or not detail_obj:
        return merged
    norm_det = dict(normalize_alert_v3(dict(detail_obj)))
    base_ts = _iso_epoch(merged.get("status_date") or merged.get("triggered"))
    det_ts = _iso_epoch(norm_det.get("status_date") or norm_det.get("triggered"))
    detail_wins_state = bool(prefer_detail or det_ts > base_ts)
    has_review = isinstance(detail_obj.get("review"), Mapping)

    for field in ("assignee", "status", "review_status", "priority", "note", "status_date"):
        val = norm_det.get(field)
        cur_val = merged.get(field)
        if detail_wins_state:
            if field in ("assignee", "note") and has_review:
                merged[field] = val if val not in (None, "-") else ""
            elif val not in ("", None, "-", [], 0) or not cur_val:
                merged[field] = val
        elif cur_val in ("", None, "-", [], 0) and val not in ("", None, "-", [], 0):
            merged[field] = val

    for field in (
        "hits",
        "hits_count",
        "ai_insights",
        "primary_entity",
        "rule_name",
        "org_name",
        "portal_url",
        "title",
        "type",
        "triggered",
    ):
        val = norm_det.get(field)
        if val not in ("", None, "-", [], 0) or not merged.get(field):
            merged[field] = val

    base_raw = _as_map(merged.get("raw"))
    det_raw = _as_map(norm_det.get("raw")) or dict(detail_obj)
    if detail_wins_state:
        base_raw.update(det_raw)
    else:
        saved_rev = base_raw.get("review")
        saved_log = base_raw.get("log")
        base_raw.update(det_raw)
        if isinstance(saved_rev, Mapping) and base_ts > det_ts:
            base_raw["review"] = dict(saved_rev)
        if isinstance(saved_log, Mapping) and base_ts > det_ts:
            base_raw["log"] = dict(saved_log)
    merged["raw"] = base_raw

    det_notes_arg = detail_obj if detail_wins_state or not isinstance(merged.get("notes"), list) else None
    notes_probe = dict(merged)
    if detail_wins_state and has_review:
        notes_probe.pop("notes", None)
    merged_notes = extract_item_notes(notes_probe, source_kind="rf_alert", cached_detail=det_notes_arg)
    cnt, latest = summarize_notes(merged_notes)
    if merged_notes or (detail_wins_state and has_review):
        merged["notes"] = merged_notes
        merged["notes_count"] = cnt
        merged["latest_note"] = latest
    merged["_detail_loaded"] = True
    return merged


def _merge_rf_playbook_detail_into_item(
    base_item: Mapping[str, Any],
    detail_obj: Mapping[str, Any] | None,
    *,
    prefer_detail: bool = False,
) -> dict[str, Any]:
    merged = dict(base_item)
    if not isinstance(detail_obj, Mapping) or not detail_obj:
        return merged
    norm_det = dict(normalize_playbook_alert(dict(detail_obj)))
    if norm_det.get("category") == "-" and merged.get("category") not in ("", None, "-"):
        norm_det["category"] = merged["category"]
    if not detail_obj.get("title") and merged.get("title"):
        norm_det["title"] = merged["title"]

    base_ts = _iso_epoch(merged.get("updated") or merged.get("created"))
    det_ts = _iso_epoch(norm_det.get("updated") or norm_det.get("created"))
    detail_wins_state = bool(prefer_detail or det_ts > base_ts)
    has_panel_status = isinstance(detail_obj.get("panel_status"), Mapping)

    for state_k in ("status", "priority", "updated", "assignee"):
        det_v = norm_det.get(state_k)
        base_v = merged.get(state_k)
        if detail_wins_state:
            if det_v in ("", None, "-") and not (state_k == "assignee" and has_panel_status):
                if base_v not in ("", None, "-"):
                    norm_det[state_k] = base_v
        elif base_v not in ("", None, "-"):
            norm_det[state_k] = base_v
    if norm_det.get("created") in ("", None, "-") and merged.get("created") not in ("", None, "-"):
        norm_det["created"] = merged["created"]

    base_raw = _as_map(merged.get("raw"))
    det_raw = _as_map(norm_det.get("raw")) or dict(detail_obj)
    if detail_wins_state:
        base_raw.update(det_raw)
    else:
        saved_pstat = base_raw.get("panel_status")
        base_raw.update(det_raw)
        if isinstance(saved_pstat, Mapping) and base_ts > det_ts:
            base_raw["panel_status"] = dict(saved_pstat)
    merged.update(norm_det)
    merged["raw"] = base_raw

    det_notes_arg = (
        detail_obj
        if detail_wins_state or "panel_log_v2" in detail_obj or not isinstance(merged.get("notes"), list)
        else None
    )
    has_auth_logs = isinstance(detail_obj.get("panel_log_v2"), list) or isinstance(detail_obj.get("panel_log"), list)
    notes_probe = dict(merged)
    if detail_wins_state and has_auth_logs:
        notes_probe.pop("notes", None)
    merged_notes = extract_item_notes(notes_probe, source_kind="rf_playbook", cached_detail=det_notes_arg)
    cnt, latest = summarize_notes(merged_notes)
    if merged_notes or (detail_wins_state and has_auth_logs):
        merged["notes"] = merged_notes
        merged["notes_count"] = cnt
        merged["latest_note"] = latest
    merged["_detail_loaded"] = True
    return merged


def _build_queue_summary_fields(
    source_kind: EventSourceKind,
    raw_item: Mapping[str, Any],
    ev_meta: Mapping[str, Any],
    *,
    author_resolver: Any = None,
) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    if source_kind == "rf_alert":
        raw_inner = _as_map(raw_item.get("raw")) or dict(raw_item)
        raw_hits = raw_item.get("hits")
        hits: list[Any] = list(raw_hits) if isinstance(raw_hits, list) else []
        summary = {
            "rule": _plain_detail_str(raw_item.get("rule_name") or ev_meta.get("rule")),
            "type": _plain_detail_str(raw_item.get("type")),
            "assignee": _plain_detail_str(raw_item.get("assignee")) or "Unassigned",
            "hits_count": int(raw_item.get("hits_count") or len(hits) or 0),
            "portal_url": _plain_detail_str(raw_item.get("portal_url")),
            "triggered": _plain_detail_str(raw_item.get("triggered")),
            "ai_insights": _plain_detail_str(raw_item.get("ai_insights"), max_len=240),
            "detail_loaded": bool(raw_item.get("_detail_loaded") or hits or raw_inner.get("enriched_entities")),
        }
    elif source_kind == "rf_playbook":
        raw_inner = _as_map(raw_item.get("raw")) or dict(raw_item)
        ev_sum = _as_map(raw_inner.get("panel_evidence_summary"))
        pstatus = _as_map(raw_inner.get("panel_status"))
        triage = _as_map(raw_inner.get("panel_triage"))
        assess = _as_map(triage.get("assessment"))
        raw_targets = raw_item.get("targets")
        targets: list[Any] = list(raw_targets) if isinstance(raw_targets, list) else []
        summary = {
            "category": _plain_detail_str(raw_item.get("category") or pstatus.get("category")),
            "rule": _plain_detail_str(raw_item.get("rule_name") or raw_item.get("title")),
            "assignee": _plain_detail_str(raw_item.get("assignee")) or "Unassigned",
            "risk_score": raw_item.get("risk_score") if raw_item.get("risk_score") is not None else pstatus.get("risk_score"),
            "targets": [strip_rf_prefix(t) for t in targets[:4] if t],
            "matched_url": _plain_detail_str(ev_sum.get("url")),
            "assessment": _plain_detail_str(assess.get("name")),
            "detail_loaded": bool(
                raw_item.get("_detail_loaded")
                or ev_sum
                or raw_inner.get("panel_evidence_dns")
                or raw_inner.get("panel_evidence_whois")
            ),
        }
    elif source_kind in ("s1_threat", "s1_cloud_alert"):
        tinfo = _as_map(raw_item.get("threatInfo"))
        rinfo = _as_map(raw_item.get("ruleInfo"))
        sproc = _as_map(raw_item.get("sourceProcessInfo"))
        rt = _as_map(raw_item.get("agentRealtimeInfo"))
        det = _as_map(raw_item.get("agentDetectionInfo"))
        mit = summarize_mitigation_status(raw_item, tinfo)
        verdict = raw_item.get("analystVerdict") or tinfo.get("analystVerdict")
        ident = extract_s1_record_identifiers(raw_item)
        site_code_val = _plain_detail_str(raw_item.get("siteCode") or ev_meta.get("site_code"))
        summary = {
            "classification": _plain_detail_str(tinfo.get("classification") or rinfo.get("description")),
            "mitigation_status": _plain_detail_str(mit),
            "analyst_verdict": _plain_detail_str(verdict),
            "file_path": _plain_detail_str(tinfo.get("filePath") or sproc.get("filePath"), max_len=240),
            "sha256": _plain_detail_str(raw_item.get("sha256") or tinfo.get("sha256") or sproc.get("fileHashSha256")),
            "sha1": _plain_detail_str(raw_item.get("sha1") or tinfo.get("sha1") or sproc.get("fileHashSha1")),
            "os_name": _plain_detail_str(rt.get("agentOsName") or det.get("agentOsName")),
            "command_line": _plain_detail_str(tinfo.get("commandLine") or sproc.get("commandline"), max_len=200),
            "site_id": ident.site_id,
            "site_name": ident.site_name,
            "site_code": site_code_val,
            "tenant_id": ident.tenant_id,
            "assigned_to": _plain_detail_str(raw_item.get("assignedTo") or raw_item.get("assignee") or tinfo.get("assignedTo")),
            "detail_loaded": True,
        }
        mapping_meta = raw_item.get("_site_mapping") or ev_meta.get("site_mapping")
        if isinstance(mapping_meta, Mapping):
            summary["site_mapping"] = dict(mapping_meta)
    else:
        raw_inner = _as_map(raw_item.get("raw"))
        summary = {
            "urgency": _plain_detail_str(raw_item.get("urgency") or raw_inner.get("urgency")),
            "disposition": _plain_detail_str(raw_item.get("disposition") or raw_inner.get("disposition")),
            "owner": _plain_detail_str(raw_item.get("owner") or raw_inner.get("owner")),
            "risk_score": raw_item.get("risk_score") if raw_item.get("risk_score") is not None else raw_inner.get("risk_score"),
            "security_domain": _plain_detail_str(raw_item.get("security_domain") or raw_inner.get("security_domain")),
            "rule_description": _plain_detail_str(raw_item.get("rule_description") or raw_inner.get("rule_description"), max_len=240),
            "detail_loaded": True,
        }
    extracted_notes = extract_item_notes(
        raw_item,
        source_kind=source_kind,
        author_resolver=author_resolver,
    )
    notes_cnt, latest_note = summarize_notes(extracted_notes, max_len=200)
    if notes_cnt > 0:
        summary["notes_count"] = notes_cnt
        summary["latest_note"] = latest_note
    if author_resolver is not None:
        for ok in ("owner", "assignee", "assigned_to"):
            val = str(summary.get(ok) or "").strip()
            if val and val.casefold() not in {"unassigned", "-", "—", "none"}:
                resolved = str(author_resolver(val) or "").strip()
                if resolved:
                    summary[ok] = resolved
    return {k: v for k, v in summary.items() if v not in ("", None, [], {})}


def _append_notes_section(
    sections: list[dict[str, Any]],
    notes: list[dict[str, Any]],
    *,
    section_id: str,
    title: str = "Analyst Notes & Comments",
) -> None:
    if not notes:
        return
    rows = [
        [
            _plain_detail_str(n.get("created_at") or "-") or "-",
            _plain_detail_str(n.get("author") or "-") or "-",
            _plain_detail_str(
                (f"[{n['title']}] {n.get('text')}" if n.get("title") else n.get("text")) or "-",
                max_len=500,
            )
            or "-",
        ]
        for n in notes[:30]
    ]
    sections.append(
        {
            "id": section_id,
            "title": f"{title} ({len(notes)})",
            "kind": "table",
            "columns": ["Timestamp", "Author", "Note / Comment"],
            "rows": rows,
            "notes": notes,
        }
    )


def _build_queue_detail_sections(
    source_kind: EventSourceKind,
    item: Mapping[str, Any],
    *,
    image_keys: list[str] | None = None,
    cached_check_fn: Any = None,
    author_resolver: Any = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Build structured detail sections and screenshot descriptors."""
    sections: list[dict[str, Any]] = []
    screenshots_out: list[dict[str, Any]] = []

    def _map_actor(raw_val: Any) -> str:
        text = str(raw_val or "").strip()
        if not text or author_resolver is None:
            return text
        return str(author_resolver(text) or text).strip() or text

    if source_kind == "rf_alert":
        raw_inner = _as_map(item.get("raw"))
        norm = normalize_alert_v3(dict(raw_inner) if raw_inner else dict(item))
        for k in ("id", "title", "status", "priority", "assignee", "note", "rule_name", "type", "triggered", "status_date", "portal_url", "org_name", "primary_entity", "ai_insights"):
            if not norm.get(k) and item.get(k) not in ("", None, "-"):
                norm[k] = item.get(k)
        if not norm.get("hits") and isinstance(item.get("hits"), list):
            norm["hits"] = list(item.get("hits") or [])
        raw_norm_raw = norm.get("raw")
        raw: Mapping[Any, Any] = raw_norm_raw if isinstance(raw_norm_raw, Mapping) else (raw_inner or item)
        log_obj = _as_map(raw.get("log"))
        status_by = _map_actor(log_obj.get("status_change_by"))
        status_upd = " ".join(
            p
            for p in (
                rf_format_timestamp(norm.get("status_date")),
                f"by {status_by}" if status_by else "",
            )
            if p and p != "-"
        )
        ov = _kv_section(
            "rf_v3_overview",
            "Recorded Future Alert v3 Overview",
            [
                ("Alert ID", norm.get("id")),
                ("Title", norm.get("title")),
                ("Status", norm.get("status")),
                ("Priority", norm.get("priority")),
                ("Rule", norm.get("rule_name")),
                ("Type", norm.get("type")),
                ("Assignee", _map_actor(norm.get("assignee")) or "Unassigned"),
                ("Organization", norm.get("org_name")),
                ("Triggered", rf_format_timestamp(norm.get("triggered"))),
                ("Status Updated", status_upd),
                ("Primary Entity", strip_rf_prefix(norm.get("primary_entity") or "")),
                ("Portal URL", norm.get("portal_url")),
                ("Review Note", norm.get("note")),
            ],
        )
        if ov:
            sections.append(ov)
        if norm.get("ai_insights"):
            sections.append(
                {
                    "id": "rf_v3_ai_insights",
                    "title": "Recorded Future AI Insights",
                    "kind": "text",
                    "text": str(norm["ai_insights"]),
                }
            )
        rf3_notes = extract_item_notes(
            item, source_kind="rf_alert", author_resolver=author_resolver
        )
        _append_notes_section(sections, rf3_notes, section_id="rf_v3_notes", title="Recorded Future Notes")
        hits = norm.get("hits") if isinstance(norm.get("hits"), list) else []
        if hits:
            hit_rows: list[list[str]] = []
            for h in hits[:25]:
                if not isinstance(h, Mapping):
                    continue
                doc = _as_map(h.get("document"))
                src = _as_map(doc.get("source"))
                doc_label = str(doc.get("title") or src.get("name") or doc.get("url") or h.get("id") or "-")
                if doc.get("url") and doc.get("title"):
                    doc_label = f"{doc['title']} ({doc['url']})"
                ents: list[str] = []
                for e in h.get("entities") or []:
                    if isinstance(e, Mapping):
                        lbl = strip_rf_prefix(e.get("name") or e.get("id"))
                        if lbl and lbl not in ents:
                            ents.append(lbl)
                hit_rows.append(
                    [
                        _plain_detail_str(doc_label, max_len=140) or "-",
                        ", ".join(ents[:6]) or "-",
                        _plain_detail_str(h.get("fragment"), max_len=280) or "-",
                    ]
                )
            if hit_rows:
                sections.append(
                    {
                        "id": "rf_v3_hits",
                        "title": f"Triggering Hits ({len(hits)})",
                        "kind": "table",
                        "columns": ["Source / Document", "Entities", "Fragment"],
                        "rows": hit_rows,
                    }
                )
        else:
            raw_trig_by = raw.get("triggered_by")
            trig_by = raw_trig_by if isinstance(raw_trig_by, list) else []
            if trig_by:
                refs = [
                    str(t.get("reference_id") or "")
                    for t in trig_by[:12]
                    if isinstance(t, Mapping) and t.get("reference_id")
                ]
                if refs:
                    sections.append(
                        {
                            "id": "rf_v3_refs",
                            "title": "Triggered References",
                            "kind": "text",
                            "text": "References: " + ", ".join(refs),
                        }
                    )
        raw_enriched = raw.get("enriched_entities")
        enriched = raw_enriched if isinstance(raw_enriched, list) else []
        if enriched:
            enr_rows: list[list[str]] = []
            for ent_item in enriched[:15]:
                if not isinstance(ent_item, Mapping):
                    continue
                ent = _as_map(ent_item.get("entity"))
                ent_name = strip_rf_prefix(ent.get("name") or ent.get("id") or "")
                ent_type = str(ent.get("type") or "-")
                ev_list = [e for e in (ent_item.get("evidence") or []) if isinstance(e, Mapping)]
                ent_refs = [r for r in (ent_item.get("references") or []) if isinstance(r, Mapping)]
                parts: list[str] = []
                if ev_list:
                    parts.append(", ".join(str(e.get("rule") or _plain_detail_str(e)) for e in ev_list[:3]))
                if ent_refs:
                    ref_ents: list[str] = []
                    for r in ent_refs[:3]:
                        for re_it in (r.get("entities") or [])[:4]:
                            if isinstance(re_it, Mapping):
                                rn = strip_rf_prefix(re_it.get("name") or re_it.get("id"))
                                if rn and rn not in ref_ents:
                                    ref_ents.append(rn)
                    if ref_ents:
                        parts.append("Related: " + ", ".join(ref_ents[:6]))
                enr_rows.append([ent_name or "Document Entities", ent_type, " | ".join(parts) or "-"])
            if enr_rows:
                sections.append(
                    {
                        "id": "rf_v3_enriched",
                        "title": f"Enriched Entities ({len(enriched)})",
                        "kind": "table",
                        "columns": ["Entity", "Type", "Evidence / References"],
                        "rows": enr_rows,
                    }
                )
        return sections, screenshots_out

    if source_kind == "rf_playbook":
        raw_inner = _as_map(item.get("raw"))
        norm = normalize_playbook_alert(dict(raw_inner) if raw_inner else dict(item))
        for k in ("id", "category", "status", "priority", "title", "rule_name", "assignee", "created", "updated", "risk_score", "entity_name", "targets", "attackers", "actions_taken", "logo_hashes", "logotypes", "screenshot_ids", "screenshots_meta"):
            if (not norm.get(k) or norm.get(k) == "-") and item.get(k) not in ("", None, "-", []):
                norm[k] = item.get(k)
        raw_pb_norm = norm.get("raw")
        raw = raw_pb_norm if isinstance(raw_pb_norm, Mapping) else (raw_inner or item)
        pstatus = _as_map(raw.get("panel_status"))
        ev = _as_map(raw.get("panel_evidence_summary"))
        dns = _as_map(raw.get("panel_evidence_dns"))
        whois = _as_map(raw.get("panel_evidence_whois"))
        triage = _as_map(raw.get("panel_triage"))
        cached_content = _as_map(raw.get("panel_cached_content"))

        ctx_tags = [str(c) for c in (pstatus.get("context_list") or raw.get("context_list") or []) if c]
        ov = _kv_section(
            "rf_pb_overview",
            f"Playbook Alert [{norm.get('category') or '-'}]",
            [
                ("Playbook ID", norm.get("id")),
                ("Category", norm.get("category")),
                ("Status", norm.get("status")),
                ("Priority", norm.get("priority")),
                ("Risk Score", f"{norm['risk_score']}/99" if norm.get("risk_score") is not None else ""),
                ("Rule", norm.get("rule_name")),
                ("Assignee", _map_actor(norm.get("assignee")) or "Unassigned"),
                ("Organization", raw.get("org_name") or item.get("org_name")),
                ("Created", rf_format_timestamp(norm.get("created"))),
                ("Updated", rf_format_timestamp(norm.get("updated"))),
                ("Entity", strip_rf_prefix(norm.get("entity_name") or "")),
                ("Target(s)", [strip_rf_prefix(t) for t in norm.get("targets") or []]),
                ("Attacker(s)", [strip_rf_prefix(a) for a in norm.get("attackers") or []]),
                ("Context Tags", ctx_tags),
                ("Actions Taken", norm.get("actions_taken")),
            ],
        )
        if ov:
            sections.append(ov)

        assessments = [a for a in (ev.get("assessments") or []) if isinstance(a, Mapping)]
        matched_assets = [m for m in (ev.get("matched_assets") or []) if isinstance(m, Mapping)]
        if triage or assessments or matched_assets:
            t_pairs: list[tuple[str, Any]] = []
            t_assess = _as_map(triage.get("assessment"))
            first_a: Mapping[Any, Any] = t_assess or (assessments[0] if assessments else {})
            if first_a:
                aname = str(first_a.get("name") or "").strip()
                acrit = str(first_a.get("criticality") or "").strip()
                t_pairs.append(("Assessment", f"{aname} ({acrit})" if acrit else aname))
            if triage.get("rationale"):
                t_pairs.append(("Rationale", triage.get("rationale")))
            if matched_assets:
                labels = [
                    f"{m.get('type') or 'asset'}: {m.get('name') or m.get('entity_id')}"
                    for m in matched_assets[:8]
                ]
                t_pairs.append(("Matched Assets", ", ".join(labels)))
            tsec = _kv_section("rf_pb_triage", "Triage & Matched Assets", t_pairs)
            if tsec:
                sections.append(tsec)

        ev_pairs: list[tuple[str, Any]] = [
            ("Explanation", ev.get("explanation")),
            ("Cause", ev.get("cause")),
            ("Matched URL", ev.get("url")),
            ("Brands", ev.get("brands")),
            ("Logo Hashes", [strip_rf_prefix(h) for h in norm.get("logo_hashes") or []]),
            ("Logotypes", norm.get("logotypes")),
        ]
        ev_details = _as_map(ev.get("details"))
        for dk, dv in list(ev_details.items())[:8]:
            ev_pairs.append((pretty_s1_label(str(dk)), dv))
        evsec = _kv_section("rf_pb_evidence", "Evidence & Brand Logo Matches", ev_pairs)
        if evsec:
            sections.append(evsec)

        if cached_content:
            cc_body = str(cached_content.get("content") or "").strip()
            cc_preview = (
                f"{cc_body[:1000]}... ({len(cc_body)} chars total; see Raw JSON)"
                if len(cc_body) > 1000
                else cc_body
            )
            csec = _kv_section(
                "rf_pb_cached",
                "Cached Content",
                [
                    ("Title", cached_content.get("title")),
                    ("Source URL", cached_content.get("original_url")),
                    ("Downloaded", rf_format_timestamp(cached_content.get("downloaded"))),
                    ("Content", cc_preview),
                ],
            )
            if csec:
                sections.append(csec)

        dns_rows = _collect_playbook_dns_rows(dict(ev), dict(dns))
        if dns_rows:
            sections.append(
                {
                    "id": "rf_pb_dns",
                    "title": f"DNS & Resolved Infrastructure ({len(dns_rows)})",
                    "kind": "table",
                    "columns": ["Type", "Host / IP", "Risk", "Criticality", "Context"],
                    "rows": [
                        [
                            str(rtype),
                            str(host),
                            f"{r_score}/99" if r_score is not None else "-",
                            str(crit),
                            str(ctx_str),
                        ]
                        for rtype, host, r_score, crit, ctx_str in dns_rows[:25]
                    ],
                }
            )

        whois_body = [dict(w) for w in (whois.get("body") or []) if isinstance(w, Mapping)]
        if whois_body:
            wrows = _build_whois_rows(whois_body)
            wsec = _kv_section("rf_pb_whois", "WHOIS Registration", wrows)
            if wsec:
                sections.append(wsec)

        sc_meta = norm.get("screenshots_meta") or extract_playbook_screenshots(dict(ev))
        pb_cat = str(norm.get("category") or "domain_abuse")
        pb_id = str(norm.get("id") or "")
        provided_keys = list(image_keys or [])
        seen_sc_keys: set[str] = set()
        for sc in sc_meta:
            img_id = str(sc.get("image_id") or "").strip()
            if not img_id:
                continue
            cand_raw = f"{pb_cat}__{pb_id}__{img_id}"
            cand_safe = _safe_web_image_key(pb_cat, pb_id, img_id)
            chosen_key = ""
            for cand in [*provided_keys, cand_raw, cand_safe]:
                if img_id in cand or cand.endswith(img_id) or _safe_web_image_key(pb_cat, pb_id, img_id) == cand:
                    if callable(cached_check_fn) and cached_check_fn(cand):
                        chosen_key = cand
                        break
            if not chosen_key and provided_keys:
                chosen_key = cand_safe if callable(cached_check_fn) and cached_check_fn(cand_safe) else cand_raw
            image_key_val = chosen_key or cand_safe
            entry = {
                "image_id": img_id,
                "image_key": image_key_val,
                "description": str(sc.get("description") or ""),
                "created": rf_format_timestamp(sc.get("created")),
                "availability": str(sc.get("availability") or ""),
                "tag": str(sc.get("tag") or ""),
                "available_in_cache": bool(chosen_key),
                "url": f"/api/alerts/image/{quote(chosen_key, safe='')}" if chosen_key else "",
            }
            seen_sc_keys.add(image_key_val)
            screenshots_out.append(entry)
        for pk in provided_keys:
            if pk not in seen_sc_keys:
                screenshots_out.append(
                    {
                        "image_id": pk,
                        "image_key": pk,
                        "description": "",
                        "created": "",
                        "availability": "",
                        "tag": "",
                        "available_in_cache": True,
                        "url": f"/api/alerts/image/{quote(pk, safe='')}",
                    }
                )
        if screenshots_out:
            sections.append(
                {
                    "id": "rf_pb_screenshots",
                    "title": f"Evidence Screenshots ({len(screenshots_out)})",
                    "kind": "screenshots",
                    "items": screenshots_out,
                }
            )

        pb_notes = extract_item_notes(
            item, source_kind="rf_playbook", author_resolver=author_resolver
        )
        _append_notes_section(sections, pb_notes, section_id="rf_pb_notes", title="Recorded Future Playbook Notes")

        logs_src = raw.get("panel_log_v2") or raw.get("panel_log") or []
        logs = [dict(x) for x in logs_src if isinstance(x, Mapping)]
        if logs:
            pb_rows: list[list[str]] = []
            for lg in logs[:15]:
                row_vals = list(_format_playbook_log_entry(lg))
                if len(row_vals) >= 2 and author_resolver is not None:
                    raw_actor_pb = str(
                        lg.get("author_name") or lg.get("actor_name") or lg.get("author") or ""
                    ).strip()
                    if raw_actor_pb:
                        mapped_actor_pb = _map_actor(raw_actor_pb)
                        if mapped_actor_pb and mapped_actor_pb != raw_actor_pb:
                            row_vals[1] = row_vals[1].replace(raw_actor_pb, mapped_actor_pb, 1)
                pb_rows.append(row_vals)
            sections.append(
                {
                    "id": "rf_pb_activity",
                    "title": f"Activity Log ({len(logs)})",
                    "kind": "table",
                    "columns": ["Timestamp", "Actor / Priority", "Event Summary"],
                    "rows": pb_rows,
                }
            )
        return sections, screenshots_out

    if source_kind in ("s1_threat", "s1_cloud_alert"):
        tinfo = _as_map(item.get("threatInfo"))
        rt = _as_map(item.get("agentRealtimeInfo"))
        det = _as_map(item.get("agentDetectionInfo"))
        ainfo = _as_map(item.get("alertInfo"))
        rinfo = _as_map(item.get("ruleInfo"))
        sproc = _as_map(item.get("sourceProcessInfo"))
        tproc = _as_map(item.get("targetProcessInfo"))
        k8s = _as_map(item.get("kubernetesInfo"))
        container = _as_map(item.get("containerInfo"))
        is_cloud = bool(source_kind == "s1_cloud_alert" or item.get("recordType") == "cloud_alert" or ainfo)

        ident = extract_s1_record_identifiers(item)
        mapping_meta = item.get("_site_mapping") if isinstance(item.get("_site_mapping"), Mapping) else None
        mapping_summary = ""
        if mapping_meta:
            ev_obj = mapping_meta.get("evidence")
            ev_sum = ev_obj.get("summary") if isinstance(ev_obj, Mapping) else ""
            conf_pct = int(round(float(mapping_meta.get("confidence") or 0.0) * 100))
            pin_tag = " [LOCKED]" if mapping_meta.get("locked") else ""
            mapping_summary = f"{mapping_meta.get('source') or 'auto'} ({conf_pct}%){pin_tag}" + (
                f" — {ev_sum}" if ev_sum else ""
            )

        ov = _kv_section(
            "s1_overview",
            "SentinelOne Alert Overview",
            [
                ("Alert ID", item.get("id") or ainfo.get("alertId")),
                ("Threat / Rule", item.get("title") or tinfo.get("threatName") or rinfo.get("name") or ainfo.get("alertName") or item.get("threatName")),
                ("Alert Type", "Cloud / STAR Alert" if is_cloud else "Endpoint Threat"),
                ("Tenant", item.get("tenantName") or item.get("tenantId") or ident.tenant_id),
                ("Site Name", ident.site_name or item.get("siteName") or rt.get("siteName") or det.get("siteName")),
                ("Site ID", ident.site_id or item.get("siteId") or rt.get("siteId") or det.get("siteId")),
                ("Site Code", item.get("siteCode")),
                ("Site Mapping", mapping_summary or None),
                ("Confidence / Severity", item.get("severity") or rinfo.get("severity") or tinfo.get("confidenceLevel") or tinfo.get("severity")),
                ("Analyst Verdict", item.get("analystVerdict") or tinfo.get("analystVerdict") or ainfo.get("analystVerdict")),
                ("Incident Status", item.get("incidentStatus") or tinfo.get("incidentStatus") or ainfo.get("incidentStatus")),
                ("Mitigation Status", summarize_mitigation_status(item, tinfo)),
                ("Classification", tinfo.get("classification") or rinfo.get("description")),
                ("Detection Source", tinfo.get("classificationSource")),
                ("Detection Engines", format_s1_value(tinfo.get("engines") or tinfo.get("detectionEngines"))),
                ("Created", format_s1_value(item.get("createdAt") or tinfo.get("createdAt") or ainfo.get("createdAt"))),
                ("Updated", format_s1_value(item.get("updatedAt") or tinfo.get("updatedAt") or ainfo.get("updatedAt"))),
            ],
        )
        if ov:
            sections.append(ov)

        ep = _kv_section(
            "s1_endpoint_process",
            "Endpoint, Process & Hash Context",
            [
                ("Hostname", item.get("computerName") or rt.get("agentComputerName") or det.get("agentComputerName") or item.get("agentComputerName")),
                ("Operating System", rt.get("agentOsName") or det.get("agentOsName") or rt.get("agentOsType")),
                ("Domain", det.get("agentDomain")),
                ("IP Address", det.get("agentIpV4") or det.get("externalIp") or item.get("lastIpToMgmt")),
                ("Network Status", rt.get("agentNetworkStatus")),
                ("User", det.get("agentLastLoggedInUserName") or tinfo.get("processUser") or sproc.get("user")),
                ("File Path", tinfo.get("filePath") or sproc.get("filePath")),
                ("File Size", tinfo.get("fileSize")),
                ("Process", tinfo.get("originatorProcess") or sproc.get("name")),
                ("Command Line", tinfo.get("commandLine") or sproc.get("commandline") or sproc.get("commandLine") or tproc.get("commandline")),
                ("SHA-1", item.get("sha1") or tinfo.get("sha1") or sproc.get("fileHashSha1")),
                ("SHA-256", item.get("sha256") or tinfo.get("sha256") or sproc.get("fileHashSha256")),
                ("MD5", item.get("md5") or tinfo.get("md5") or sproc.get("fileHashMd5")),
                ("Publisher", tinfo.get("publisherName") or sproc.get("publisherName")),
                ("Storyline ID", tinfo.get("storyline") or sproc.get("storyline")),
            ],
        )
        if ep:
            sections.append(ep)

        mit_list = [m for m in (item.get("mitigationStatus") or []) if isinstance(m, Mapping)]
        if mit_list:
            m_rows: list[list[str]] = []
            for m in mit_list[:15]:
                counters = _as_map(m.get("actionsCounters"))
                c_parts: list[str] = []
                if counters.get("success") is not None and counters.get("total") is not None:
                    c_parts.append(f"{counters['success']}/{counters['total']} succeeded")
                elif counters.get("total") is not None:
                    c_parts.append(f"{counters['total']} total")
                if counters.get("failed"):
                    c_parts.append(f"{counters['failed']} failed")
                m_rows.append(
                    [
                        str(m.get("action") or "-").replace("_", " ").title(),
                        str(m.get("status") or "-"),
                        ", ".join(c_parts) or "-",
                        str(format_s1_value(m.get("lastUpdate") or m.get("mitigationEndedAt") or m.get("mitigationStartedAt")) or "-"),
                    ]
                )
            sections.append(
                {
                    "id": "s1_mitigations",
                    "title": f"Mitigation Actions ({len(mit_list)})",
                    "kind": "table",
                    "columns": ["Action", "Status", "Counters", "Last Updated"],
                    "rows": m_rows,
                }
            )

        inds = item.get("indicators") if isinstance(item.get("indicators"), list) else []
        if inds:
            ind_rows: list[list[str]] = []
            for ind in inds[:15]:
                if isinstance(ind, Mapping):
                    ind_rows.append(
                        [
                            str(ind.get("category") or ind.get("tactics") or "-"),
                            str(ind.get("description") or ind.get("name") or "-"),
                            str(format_s1_value(ind.get("tactics") or ind.get("ids")) or "-"),
                        ]
                    )
                else:
                    ind_rows.append(["-", str(ind), "-"])
            sections.append(
                {
                    "id": "s1_indicators",
                    "title": f"Behavioral Indicators ({len(inds)})",
                    "kind": "table",
                    "columns": ["Category", "Description", "MITRE / Tactics"],
                    "rows": ind_rows,
                }
            )

        cloud_pairs: list[tuple[str, Any]] = []
        for k, v in k8s.items():
            cloud_pairs.append((f"K8s {pretty_s1_label(str(k))}", v))
        for k, v in container.items():
            cloud_pairs.append((f"Container {pretty_s1_label(str(k))}", v))
        csec = _kv_section("s1_cloud", "Cloud / Kubernetes / Container Metadata", cloud_pairs)
        if csec:
            sections.append(csec)
        s1_notes = extract_item_notes(
            item, source_kind=source_kind, author_resolver=author_resolver
        )
        _append_notes_section(sections, s1_notes, section_id="s1_notes", title="SentinelOne Threat Notes")
        return sections, screenshots_out

    # Splunk ES Notable / Finding
    raw_sub = _as_map(item.get("raw"))
    merged_es = {**raw_sub, **item}
    ov = _kv_section(
        "es_overview",
        "Splunk ES Finding Overview",
        [
            ("Tenant", extract_finding_tenant(dict(merged_es)) or merged_es.get("tenant_id") or merged_es.get("tenant")),
            ("Event ID", merged_es.get("event_id") or merged_es.get("id")),
            ("Rule Title", merged_es.get("rule_title")),
            ("Rule Name", merged_es.get("rule_name")),
            ("Title", merged_es.get("title")),
            ("Urgency", merged_es.get("urgency")),
            ("Severity", merged_es.get("severity")),
            ("Status", merged_es.get("status_label") or merged_es.get("status")),
            ("Disposition", merged_es.get("disposition")),
            ("Owner", _map_actor(merged_es.get("owner"))),
            ("Entity", merged_es.get("entity")),
            ("Risk Score", merged_es.get("risk_score")),
            ("Security Domain", merged_es.get("security_domain")),
            ("Time", merged_es.get("_time") or merged_es.get("timestamp")),
            ("Rule Description", merged_es.get("rule_description") or merged_es.get("description")),
        ],
    )
    if ov:
        sections.append(ov)

    sd = _kv_section(
        "es_srcdest",
        "Source, Destination & Entities",
        [
            ("src", merged_es.get("src")),
            ("src_ip", merged_es.get("src_ip")),
            ("src_host", merged_es.get("src_host")),
            ("src_user", merged_es.get("src_user")),
            ("dest", merged_es.get("dest")),
            ("dest_ip", merged_es.get("dest_ip")),
            ("dest_host", merged_es.get("dest_host")),
            ("user", merged_es.get("user")),
            ("host", merged_es.get("host")),
            ("domain", merged_es.get("domain")),
            ("dvc", merged_es.get("dvc")),
            ("risk_object", merged_es.get("risk_object")),
            ("risk_object_type", merged_es.get("risk_object_type")),
        ],
    )
    if sd:
        sections.append(sd)

    raw_rf_obs = merged_es.get("rf_observables")
    rf_obs: list[Any] = list(raw_rf_obs) if isinstance(raw_rf_obs, list) else []
    if rf_obs or merged_es.get("rf_max_risk_score") is not None:
        obs_rows = [
            [
                str(o.get("source_field") or "-"),
                str(o.get("value") or "-"),
                str(o.get("risk_score") if o.get("risk_score") is not None else "-"),
                str(o.get("criticality_label") or "-"),
            ]
            for o in rf_obs[:15]
            if isinstance(o, Mapping)
        ]
        if obs_rows:
            sections.append(
                {
                    "id": "es_rf_enrichment",
                    "title": f"Recorded Future Observable Enrichment (Max Risk: {merged_es.get('rf_max_risk_score', '-')})",
                    "kind": "table",
                    "columns": ["Field", "Value", "Risk Score", "Criticality"],
                    "rows": obs_rows,
                }
            )

    skip_es_keys = {
        "raw", "custom_fields", "selected", "tenant_id", "tenant", "event_id", "id",
        "rule_title", "rule_name", "title", "urgency", "severity", "status_label", "status",
        "disposition", "owner", "entity", "risk_score", "security_domain", "_time", "timestamp",
        "rule_description", "description", "src", "src_ip", "src_host", "src_user",
        "dest", "dest_ip", "dest_host", "user", "host", "domain", "dvc", "risk_object",
        "risk_object_type", "rf_observables", "rf_max_risk_score",
        "notes", "notes_count", "latest_note", "comment", "comments",
    }
    extra_pairs: list[tuple[str, Any]] = []
    for k, v in list(merged_es.items()):
        if k in skip_es_keys or str(k).startswith("_"):
            continue
        if v not in (None, "", [], {}):
            extra_pairs.append((pretty_s1_label(str(k)), v))
            if len(extra_pairs) >= 24:
                break
    exsec = _kv_section("es_extra", "Additional Finding Fields", extra_pairs)
    if exsec:
        sections.append(exsec)

    es_notes = extract_item_notes(
        item, source_kind="splunk_es", author_resolver=author_resolver
    )
    _append_notes_section(sections, es_notes, section_id="es_notes", title="Splunk ES Notes & Comments")

    return sections, screenshots_out


def _parse_queue_sources(raw_sources: str, *, explicit_param: bool = False) -> set[str]:
    cleaned = raw_sources.strip()
    if not cleaned:
        return set() if explicit_param else {"splunk_es", "sentinelone", "recorded_future"}
    if cleaned.lower() in ("none", "off", "empty"):
        return set()
    selected: set[str] = set()
    for token in cleaned.split(","):
        t = token.strip().lower()
        if t in ("splunk_es", "es", "splunk"):
            selected.add("splunk_es")
        elif t in ("sentinelone", "s1", "s1_threat", "s1_cloud_alert"):
            selected.add("sentinelone")
        elif t in ("recorded_future", "rf", "rf_alert", "rf_playbook", "rf_classic"):
            selected.add("recorded_future")
    return selected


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


def _resolve_queue_source_items(
    runtime: WebRuntimeState,
    source_key: str,
    *,
    client_available: bool,
    refresh: bool,
    locked: bool,
    cached_only: bool = False,
    already_loaded: bool = False,
    limit: int,
    canon_tf: str,
    cache_tf: str,
    clean_from: str,
    clean_to: str,
    pre_errors: Mapping[str, Any],
) -> tuple[Any, list[dict[str, Any]], dict[str, Any], bool]:
    """Resolve alerts for ``source_key`` using 30d DB cache coverage and live >30d bypass."""
    cur_entry = runtime.alert_cache.get(source_key)
    beyond_30d = is_uncacheable_beyond_30d(
        canon_tf, date_from=clean_from, date_to=clean_to
    )
    need_tf = bool(
        beyond_30d
        or cur_entry is None
        or not entry_covers_timeframe(
            cur_entry, canon_tf, date_from=clean_from, date_to=clean_to
        )
    )
    if (
        (not cached_only)
        and (not already_loaded)
        and (refresh or need_tf)
        and client_available
        and (refresh or not locked)
    ):
        if refresh or source_key not in pre_errors:
            runtime.ensure_source_loaded(
                source_key,
                force_refresh=bool(refresh),
                limit=limit,
                timeframe=canon_tf,
                date_from=clean_from,
                date_to=clean_to,
            )

    entry = runtime.alert_cache.get(source_key)
    entry_meta = (
        dict(entry.meta)
        if (entry is not None and isinstance(entry.meta, Mapping))
        else {}
    )
    if beyond_30d:
        transient = runtime.get_transient_live_items(source_key, cache_tf)
        if transient is not None:
            raw_items, tr_meta = transient
            for mk, mv in tr_meta.items():
                entry_meta.setdefault(mk, mv)
            return entry, raw_items, entry_meta, canon_tf != "any"

    raw_items = (
        [dict(x) for x in entry.items if isinstance(x, dict)]
        if entry is not None
        else []
    )
    has_ranges = bool(entry_meta.get("covered_ranges"))
    cov_tf = entry_covered_timeframe(entry) if entry is not None else ""
    should_filter = bool(
        canon_tf != "any"
        and entry is not None
        and (has_ranges or (entry.timeframe != cache_tf and cov_tf != cache_tf))
    )
    return entry, raw_items, entry_meta, should_filter


async def queue_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    has_sources_param = "sources" in qp
    selected_sources = _parse_queue_sources(
        str(qp.get("sources") or ""), explicit_param=has_sources_param
    )
    tenant_filter = str(qp.get("tenant") or "").strip().lower()
    severity_filter = str(qp.get("severity") or "").strip().lower()
    status_filter = str(qp.get("status") or "").strip().lower()
    verdict_filter = str(qp.get("verdict") or "").strip().lower()
    q_filter = str(qp.get("q") or "").strip().lower()
    refresh = str(qp.get("refresh") or "").strip().lower() in ("1", "true", "yes")
    cached_only = parse_strict_bool(qp.get("cached_only"), default=False)
    hydrate_notes = parse_strict_bool(qp.get("hydrate_notes"), default=False)
    raw_tf = str(qp.get("timeframe") or "").strip()
    raw_from = str(qp.get("date_from") or "").strip()
    raw_to = str(qp.get("date_to") or "").strip()
    canon_tf, cache_tf, clean_from, clean_to = resolve_queue_timeframe(
        raw_tf or "last_24h", date_from=raw_from, date_to=raw_to
    )
    try:
        limit = max(1, min(int(qp.get("limit") or 200), 500))
    except ValueError:
        limit = 200

    def _run() -> dict[str, Any]:
        sess_uid, _u_ok, _u_dek = get_request_user_context(request)
        ident = runtime.get_analyst_identity()
        q_aid = str(sess_uid or ident.get("analyst_id") or "").strip() or "soc_analyst"
        alias_bundle: dict[str, Any] | None = None
        if runtime.storage_error is None and callable(getattr(runtime.storage, "get_queue_alias_bundle", None)):
            with contextlib.suppress(Exception):
                prof_name = (
                    str(getattr(runtime.storage.config, "profile_name", "default") or "default").strip()
                    or "default"
                )
                alias_bundle = runtime.storage.get_queue_alias_bundle(profile_name=prof_name)
        if alias_bundle is not None:
            q_actor_label = q_aid
            for prof in alias_bundle.get("user_profiles") or ():
                if analyst_ids_match(str(prof.get("analyst_id") or ""), q_aid):
                    disp = str(prof.get("display_name") or "").strip()
                    if disp:
                        q_actor_label = disp
                    break
            q_alias_map = runtime.build_platform_user_alias_map(
                analyst_id=q_aid,
                display_name=q_actor_label,
                alias_bundle=alias_bundle,
            )
        else:
            q_aid, q_actor_label = _resolve_actor_labels(runtime, request)
            q_alias_map = runtime.build_platform_user_alias_map(
                analyst_id=q_aid,
                display_name=q_actor_label,
            )

        def _q_author_resolver(
            label: str,
            *,
            raw_author: Any = None,
            aliases: list[str] | None = None,
        ) -> str:
            return runtime.resolve_soclens_user_label(
                label,
                raw_author_obj=raw_author,
                aliases=aliases,
                alias_map=q_alias_map,
            )

        cache_ages: dict[str, str] = {}
        counts_by_source: dict[str, int] = {
            "splunk_es": 0,
            "sentinelone": 0,
            "recorded_future": 0,
        }
        unified_rows: list[dict[str, Any]] = []
        pending_norm: list[
            tuple[
                UniqueEvent,
                dict[str, Any],
                EventSourceKind,
                str,
                str | None,
                list[str] | None,
                Mapping[str, Any] | None,
            ]
        ] = []

        def _append_normalized(
            raw_item: dict[str, Any],
            source_kind: EventSourceKind,
            source_group: str,
            *,
            tenant_override: str | None = None,
            image_keys: list[str] | None = None,
            cached_detail: Mapping[str, Any] | None = None,
        ) -> None:
            try:
                ev = normalize_unique_event(source_kind, raw_item)
            except Exception as exc:
                logger.debug("Skipping unnormalizable %s item: %s", source_kind, exc)
                return
            pending_norm.append(
                (
                    ev,
                    raw_item,
                    source_kind,
                    source_group,
                    tenant_override,
                    image_keys,
                    cached_detail,
                )
            )

        def _finalize_normalized_rows() -> None:
            if not pending_norm:
                return
            ev_keys = [item[0].event_key for item in pending_norm]
            if callable(getattr(runtime.event_ai_store, "get_panels_map", None)):
                panels_by_key = runtime.event_ai_store.get_panels_map(ev_keys)
            else:
                panels_by_key = {k: runtime.event_ai_store.get_panels(k) for k in set(ev_keys)}
            for (
                ev,
                raw_item,
                source_kind,
                source_group,
                tenant_override,
                image_keys,
                cached_detail,
            ) in pending_norm:
                meta = ev.metadata if isinstance(ev.metadata, dict) else {}
                agent_rt = _as_map(raw_item.get("agentRealtimeInfo"))
                agent_det = _as_map(raw_item.get("agentDetectionInfo"))
                threat_info = _as_map(raw_item.get("threatInfo"))
                cloud_info = _as_map(raw_item.get("cloudAlertInfo"))
                tenant = (
                    tenant_override
                    or str(raw_item.get("tenant") or raw_item.get("tenant_id") or "").strip()
                    or str(meta.get("site_name") or meta.get("site_id") or "").strip()
                    or ev.scope
                    or "default"
                )
                panels = panels_by_key.get(ev.event_key) or []
                short_note = ""
                ai_verdict = str(raw_item.get("ai_verdict") or "").strip().lower() or "untriaged"
                if panels:
                    latest_panel = panels[-1]
                    if latest_panel.answer_markdown:
                        short_note = normalize_concise_ticket_note(latest_panel.answer_markdown)
                        inferred = _infer_ai_verdict(latest_panel.answer_markdown)
                        if inferred != "untriaged":
                            ai_verdict = inferred

                entities: list[str] = []
                seen_ents: set[str] = set()
                for candidate in (
                    raw_item.get("host"),
                    raw_item.get("computerName"),
                    agent_rt.get("agentComputerName"),
                    agent_det.get("agentComputerName"),
                    raw_item.get("src"),
                    raw_item.get("src_ip"),
                    raw_item.get("dest"),
                    raw_item.get("dest_ip"),
                    raw_item.get("user"),
                    meta.get("host"),
                    meta.get("hostname"),
                    meta.get("ip"),
                    meta.get("user"),
                    meta.get("risk_object"),
                ):
                    s_val = str(candidate or "").strip()
                    if s_val and s_val not in ("—", "-") and s_val not in seen_ents:
                        seen_ents.add(s_val)
                        entities.append(s_val)
                raw_ents = raw_item.get("entities")
                if isinstance(raw_ents, list):
                    for e in raw_ents:
                        s_val = (
                            str(e.get("name") or e.get("value") or e.get("id") or "").strip()
                            if isinstance(e, dict)
                            else str(e or "").strip()
                        )
                        if s_val and s_val not in seen_ents:
                            seen_ents.add(s_val)
                            entities.append(s_val)

                severity_val = (
                    str(
                        ev.severity
                        or raw_item.get("urgency")
                        or raw_item.get("severity")
                        or threat_info.get("severity")
                        or cloud_info.get("severity")
                        or "medium"
                    )
                    .strip()
                    .lower()
                    or "medium"
                )
                status_val = (
                    str(
                        ev.status
                        or raw_item.get("status")
                        or threat_info.get("incidentStatus")
                        or cloud_info.get("incidentStatus")
                        or "Open"
                    ).strip()
                    or "Open"
                )
                site_id_val = str(
                    raw_item.get("siteId")
                    or meta.get("site_id")
                    or agent_rt.get("siteId")
                    or agent_det.get("siteId")
                    or ""
                ).strip()
                raw_sname_val = str(
                    raw_item.get("siteName")
                    or meta.get("site_name")
                    or agent_rt.get("siteName")
                    or agent_det.get("siteName")
                    or ""
                ).strip()
                site_name_val = (
                    raw_sname_val
                    if raw_sname_val
                    and (not site_id_val or raw_sname_val.casefold() != site_id_val.casefold())
                    else ""
                )
                site_code_val = str(
                    raw_item.get("siteCode")
                    or meta.get("site_code")
                    or meta.get("siteCode")
                    or site_name_val
                    or tenant
                    or ""
                ).strip()
                raw_site_mapping = raw_item.get("_site_mapping")
                meta_site_mapping = meta.get("site_mapping")
                site_mapping_val = (
                    dict(raw_site_mapping)
                    if isinstance(raw_site_mapping, Mapping)
                    else (
                        dict(meta_site_mapping)
                        if isinstance(meta_site_mapping, Mapping)
                        else None
                    )
                )
                platform_notes = extract_item_notes(
                    raw_item,
                    source_kind=source_kind,
                    cached_detail=cached_detail,
                    author_resolver=_q_author_resolver,
                )
                notes_count, latest_note = summarize_notes(platform_notes)
                summary_fields = _build_queue_summary_fields(
                    source_kind,
                    raw_item,
                    meta,
                    author_resolver=_q_author_resolver,
                )
                if notes_count > 0:
                    summary_fields["notes_count"] = notes_count
                    summary_fields["latest_note"] = latest_note
                raw_assignee = ""
                if source_kind == "splunk_es":
                    raw_assignee = str(
                        raw_item.get("owner") or summary_fields.get("owner") or ""
                    ).strip()
                elif source_kind in ("s1_threat", "s1_cloud_alert"):
                    raw_assignee = str(
                        raw_item.get("assignedTo")
                        or raw_item.get("assignee")
                        or threat_info.get("assignedTo")
                        or summary_fields.get("assigned_to")
                        or ""
                    ).strip()
                else:
                    raw_assignee = str(
                        raw_item.get("assignee") or summary_fields.get("assignee") or ""
                    ).strip()
                if raw_assignee.casefold() in {"unassigned", "-", "—", "none"}:
                    raw_assignee = ""
                assignee_display = (
                    runtime.resolve_soclens_user_label(raw_assignee, alias_map=q_alias_map)
                    if raw_assignee
                    else ""
                )

                unified_rows.append(
                    {
                        "event_key": ev.event_key,
                        "source_kind": ev.source_kind,
                        "source_group": source_group,
                        "native_id": ev.native_id,
                        "scope": ev.scope,
                        "tenant": tenant,
                        "site_id": site_id_val,
                        "site_name": site_name_val,
                        "site_code": site_code_val,
                        "site_mapping": site_mapping_val,
                        "title": ev.title or ev.native_id,
                        "rule": ev.title or raw_item.get("rule_name") or raw_item.get("rule") or ev.native_id,
                        "severity": severity_val,
                        "status": status_val,
                        "status_label": str(raw_item.get("status_label") or status_val or "Open"),
                        "platformStatus": str(raw_item.get("status_label") or status_val or "Open"),
                        "assignee": raw_assignee,
                        "assignee_display": assignee_display,
                        "timestamp": ev.timestamp,
                        "summary": ev.summary,
                        "entities": entities[:8],
                        "ai_verdict": ai_verdict,
                        "verdict": ai_verdict,
                        "short_note": short_note,
                        "notes": platform_notes,
                        "notes_count": notes_count,
                        "latest_note": latest_note,
                        "panel_count": len(panels),
                        "image_keys": list(image_keys or raw_item.get("image_keys") or []),
                        "summary_fields": summary_fields,
                        "detail_loaded": bool(raw_item.get("_detail_loaded")),
                        "instance_id": str(raw_item.get("_instance_id") or "").strip() or None,
                        "instance_label": str(raw_item.get("_instance_label") or "").strip() or None,
                        "metadata": dict(ev.metadata),
                        "raw": dict(raw_item),
                    }
                )

        target_cache_keys: list[str] = []
        if "splunk_es" in selected_sources:
            target_cache_keys.append(CACHE_SOURCE_ES)
        if "sentinelone" in selected_sources:
            target_cache_keys.append(CACHE_SOURCE_S1)
        if "recorded_future" in selected_sources:
            target_cache_keys.extend([CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK])

        if not refresh and target_cache_keys:
            runtime._sync_hydrate_from_storage(target_cache_keys, emit_sse=False)
            if (not cached_only) and any(runtime.alert_cache.get(k) is None for k in target_cache_keys):
                runtime.wait_for_alert_preload(target_cache_keys, timeout=2.0)

        pre_errors = runtime.get_source_errors()
        locked = is_settings_locked()
        configured_map: dict[str, bool] = {}

        beyond_req = is_uncacheable_beyond_30d(canon_tf, date_from=clean_from, date_to=clean_to)

        def _need_client(keys: tuple[str, ...]) -> bool:
            if refresh or hydrate_notes:
                return True
            for ck in keys:
                cur_ent = runtime.alert_cache.get(ck)
                if cur_ent is None:
                    return True
                if not cached_only and (
                    beyond_req or not entry_covers_timeframe(cur_ent, canon_tf, date_from=clean_from, date_to=clean_to)
                ):
                    return True
            return False

        # Resolve upstream clients only when cache miss/expansion/refresh needs live access.
        es_cli = runtime.get_splunk_es_client() if ("splunk_es" in selected_sources and _need_client((CACHE_SOURCE_ES,))) else None
        s1_cli = runtime.get_s1_client() if ("sentinelone" in selected_sources and _need_client((CACHE_SOURCE_S1,))) else None
        rf_cli = (
            runtime.get_rf_client()
            if ("recorded_future" in selected_sources and _need_client((CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK)))
            else None
        )
        client_avail_by_cache = {
            CACHE_SOURCE_ES: (es_cli is not None) if "splunk_es" in selected_sources else False,
            CACHE_SOURCE_S1: (s1_cli is not None) if "sentinelone" in selected_sources else False,
            CACHE_SOURCE_RF: (rf_cli is not None) if "recorded_future" in selected_sources else False,
            CACHE_SOURCE_RF_PLAYBOOK: (rf_cli is not None) if "recorded_future" in selected_sources else False,
        }
        limit_by_cache = {
            CACHE_SOURCE_ES: min(limit, 100),
            CACHE_SOURCE_S1: limit,
            CACHE_SOURCE_RF: min(limit, 100),
            CACHE_SOURCE_RF_PLAYBOOK: min(limit, 100),
        }
        prewarmed_keys: set[str] = set()
        if not cached_only and (refresh or not locked):
            keys_to_warm: list[str] = []
            for ck in target_cache_keys:
                if not client_avail_by_cache.get(ck, False):
                    continue
                if not refresh and ck in pre_errors:
                    continue
                cur_ent = runtime.alert_cache.get(ck)
                if refresh or beyond_req or cur_ent is None or not entry_covers_timeframe(
                    cur_ent, canon_tf, date_from=clean_from, date_to=clean_to
                ):
                    keys_to_warm.append(ck)
            if len(keys_to_warm) > 1:
                with ThreadPoolExecutor(
                    max_workers=len(keys_to_warm),
                    thread_name_prefix="soclens-queue-warm",
                ) as warm_pool:
                    warm_futs = [
                        warm_pool.submit(
                            runtime.ensure_source_loaded,
                            ck,
                            force_refresh=bool(refresh),
                            limit=limit_by_cache.get(ck, limit),
                            timeframe=canon_tf,
                            date_from=clean_from,
                            date_to=clean_to,
                        )
                        for ck in keys_to_warm
                    ]
                    for wf in warm_futs:
                        with contextlib.suppress(Exception):
                            wf.result()
                pre_errors = runtime.get_source_errors()
                prewarmed_keys.update(keys_to_warm)

        # 1. Splunk ES
        if "splunk_es" in selected_sources:
            es = es_cli
            es_limit = limit_by_cache[CACHE_SOURCE_ES]
            configured_map[CACHE_SOURCE_ES] = es is not None
            es_entry, es_items, es_meta, filter_es_ts = _resolve_queue_source_items(
                runtime,
                CACHE_SOURCE_ES,
                client_available=es is not None,
                refresh=refresh,
                locked=locked,
                cached_only=cached_only,
                already_loaded=(CACHE_SOURCE_ES in prewarmed_keys),
                limit=es_limit,
                canon_tf=canon_tf,
                cache_tf=cache_tf,
                clean_from=clean_from,
                clean_to=clean_to,
                pre_errors=pre_errors,
            )
            if hydrate_notes and not locked and es is not None:
                runtime.hydrate_queue_notes(sources=[CACHE_SOURCE_ES])
                es_entry = runtime.alert_cache.get(CACHE_SOURCE_ES) or es_entry
                if es_entry is not None:
                    es_items = [dict(x) for x in es_entry.items]
                    es_meta = dict(es_entry.meta or {})
            es_details = es_meta.get("details", {}) if isinstance(es_meta, Mapping) else {}
            cache_ages[CACHE_SOURCE_ES] = (
                es_entry.age_label() if es_entry is not None else "not cached"
            )
            for item in es_items:
                if filter_es_ts:
                    ts_val = (
                        item.get("_time")
                        or item.get("time")
                        or item.get("timestamp")
                        or item.get("created")
                    )
                    if ts_val and not timestamp_matches_timeframe(
                        ts_val, canon_tf, date_from=clean_from, date_to=clean_to
                    ):
                        continue
                eid = str(item.get("event_id") or item.get("finding_id") or item.get("id") or "").strip()
                es_det = es_details.get(eid) if isinstance(es_details, Mapping) and eid else None
                ten = (
                    extract_finding_tenant(item)
                    or str(item.get("tenant_id") or "").strip()
                    or None
                )
                _append_normalized(
                    item,
                    "splunk_es",
                    "splunk_es",
                    tenant_override=ten,
                    cached_detail=es_det if isinstance(es_det, Mapping) else None,
                )

        unmapped_s1_sites: list[dict[str, Any]] = []

        # 2. SentinelOne (Threats + Cloud Alerts)
        if "sentinelone" in selected_sources:
            s1 = s1_cli
            configured_map[CACHE_SOURCE_S1] = s1 is not None
            s1_entry, s1_items, s1_meta, filter_s1_ts = _resolve_queue_source_items(
                runtime,
                CACHE_SOURCE_S1,
                client_available=s1 is not None,
                refresh=refresh,
                locked=locked,
                cached_only=cached_only,
                already_loaded=(CACHE_SOURCE_S1 in prewarmed_keys),
                limit=limit,
                canon_tf=canon_tf,
                cache_tf=cache_tf,
                clean_from=clean_from,
                clean_to=clean_to,
                pre_errors=pre_errors,
            )
            if hydrate_notes and not locked and s1 is not None:
                runtime.hydrate_queue_notes(sources=[CACHE_SOURCE_S1])
                s1_entry = runtime.alert_cache.get(CACHE_SOURCE_S1) or s1_entry
                if s1_entry is not None:
                    s1_items = [dict(x) for x in s1_entry.items]
                    s1_meta = dict(s1_entry.meta or {})
            s1_details = s1_meta.get("details", {}) if isinstance(s1_meta, Mapping) else {}
            if s1_items:
                try:
                    s1_items = runtime.s1_site_resolver.resolve_items(
                        s1_items,
                        allow_live_api=False,
                        persist=False,
                    )
                except Exception as exc:
                    logger.debug("S1 queue site resolution skipped: %s", exc)
            unmapped_buckets: dict[tuple[str, str], dict[str, Any]] = {}
            cache_ages[CACHE_SOURCE_S1] = (
                s1_entry.age_label() if s1_entry is not None else "not cached"
            )
            for item in s1_items:
                s1_kind = infer_s1_source_kind(item)
                threat_info = _as_map(item.get("threatInfo"))
                ainfo = _as_map(item.get("alertInfo"))
                if filter_s1_ts:
                    ts_val = (
                        item.get("createdAt")
                        or threat_info.get("createdAt")
                        or ainfo.get("createdAt")
                        or ainfo.get("reportedAt")
                        or item.get("updatedAt")
                        or threat_info.get("updatedAt")
                    )
                    if ts_val and not timestamp_matches_timeframe(
                        ts_val, canon_tf, date_from=clean_from, date_to=clean_to
                    ):
                        continue
                s1_ident = extract_s1_record_identifiers(item)
                if s1_ident.site_id and not s1_ident.site_name and not s1_ident.tenant_id:
                    ukey = (s1_ident.instance_id, s1_ident.site_id)
                    ubucket = unmapped_buckets.get(ukey)
                    if ubucket is None:
                        ubucket = {
                            "instance_id": s1_ident.instance_id,
                            "site_id": s1_ident.site_id,
                            "tenant_id": s1_ident.tenant_id,
                            "alert_count": 0,
                        }
                        unmapped_buckets[ukey] = ubucket
                    ubucket["alert_count"] += 1
                ten = (
                    s1_ident.tenant_id
                    or s1_ident.site_name
                    or s1_ident.site_id
                    or s1_ident.account_name
                    or None
                )
                tid = str(item.get("id") or "").strip()
                s1_det = s1_details.get(tid) if isinstance(s1_details, Mapping) and tid else None
                _append_normalized(
                    item,
                    s1_kind,
                    "sentinelone",
                    tenant_override=ten,
                    cached_detail=s1_det if isinstance(s1_det, Mapping) else None,
                )
            unmapped_s1_sites = sorted(
                unmapped_buckets.values(),
                key=lambda x: (-int(x.get("alert_count") or 0), str(x.get("site_id") or "")),
            )

        # 3. Recorded Future (Classic + Playbook)
        if "recorded_future" in selected_sources:
            rf = rf_cli
            rf_limit = limit_by_cache[CACHE_SOURCE_RF]
            for rf_key in (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK):
                configured_map[rf_key] = rf is not None

            rf_entry, rf_items, rf_meta, filter_rf_ts = _resolve_queue_source_items(
                runtime,
                CACHE_SOURCE_RF,
                client_available=rf is not None,
                refresh=refresh,
                locked=locked,
                cached_only=cached_only,
                already_loaded=(CACHE_SOURCE_RF in prewarmed_keys),
                limit=rf_limit,
                canon_tf=canon_tf,
                cache_tf=cache_tf,
                clean_from=clean_from,
                clean_to=clean_to,
                pre_errors=pre_errors,
            )
            if hydrate_notes and not locked and rf is not None:
                runtime.hydrate_queue_notes(sources=[CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK])
                rf_entry = runtime.alert_cache.get(CACHE_SOURCE_RF) or rf_entry
                if rf_entry is not None:
                    rf_items = [dict(x) for x in rf_entry.items]
                    rf_meta = dict(rf_entry.meta or {})
            rf_details = rf_meta.get("details", {}) if isinstance(rf_meta, Mapping) else {}
            cache_ages[CACHE_SOURCE_RF] = (
                rf_entry.age_label() if rf_entry is not None else "not cached"
            )
            for item in rf_items:
                nid = str(item.get("id") or "").strip()
                det = rf_details.get(nid) if isinstance(rf_details, Mapping) and nid else None
                merged_item = _merge_rf_v3_detail_into_item(
                    item, det if isinstance(det, Mapping) else None
                )
                if filter_rf_ts:
                    ts_val = merged_item.get("triggered") or merged_item.get("status_date")
                    if ts_val and not timestamp_matches_timeframe(
                        ts_val, canon_tf, date_from=clean_from, date_to=clean_to
                    ):
                        continue
                ten = _extract_rf_org_name(merged_item)
                _append_normalized(
                    merged_item, "rf_alert", "recorded_future", tenant_override=ten
                )

            pb_entry, pb_items, pb_meta, filter_pb_ts = _resolve_queue_source_items(
                runtime,
                CACHE_SOURCE_RF_PLAYBOOK,
                client_available=rf is not None,
                refresh=refresh,
                locked=locked,
                cached_only=cached_only,
                already_loaded=(CACHE_SOURCE_RF_PLAYBOOK in prewarmed_keys),
                limit=rf_limit,
                canon_tf=canon_tf,
                cache_tf=cache_tf,
                clean_from=clean_from,
                clean_to=clean_to,
                pre_errors=pre_errors,
            )
            if hydrate_notes and not locked and rf is not None:
                pb_entry = runtime.alert_cache.get(CACHE_SOURCE_RF_PLAYBOOK) or pb_entry
                if pb_entry is not None:
                    pb_items = [dict(x) for x in pb_entry.items]
                    pb_meta = dict(pb_entry.meta or {})
            pb_details = pb_meta.get("details", {}) if isinstance(pb_meta, Mapping) else {}
            cache_ages[CACHE_SOURCE_RF_PLAYBOOK] = (
                pb_entry.age_label() if pb_entry is not None else "not cached"
            )
            img_map = pb_meta.get("image_keys", {}) if isinstance(pb_meta, Mapping) else {}
            for item in pb_items:
                nid = str(item.get("id") or item.get("playbook_alert_id") or "").strip()
                det = pb_details.get(nid) if isinstance(pb_details, Mapping) and nid else None
                merged_item = _merge_rf_playbook_detail_into_item(
                    item, det if isinstance(det, Mapping) else None
                )
                if filter_pb_ts:
                    ts_val = merged_item.get("updated") or merged_item.get("created")
                    if ts_val and not timestamp_matches_timeframe(
                        ts_val, canon_tf, date_from=clean_from, date_to=clean_to
                    ):
                        continue
                item_imgs = _extract_image_keys_for_id(img_map, nid)
                ten = _extract_rf_org_name(merged_item)
                _append_normalized(
                    merged_item,
                    "rf_playbook",
                    "recorded_future",
                    tenant_override=ten,
                    image_keys=item_imgs,
                )

        _finalize_normalized_rows()
        filtered: list[dict[str, Any]] = []
        for row in unified_rows:
            if tenant_filter and tenant_filter != "all" and tenant_filter not in str(row["tenant"]).lower():
                continue
            if severity_filter and severity_filter != "all" and severity_filter != str(row["severity"]).lower():
                continue
            if status_filter and status_filter != "all" and status_filter not in str(row["status"]).lower():
                continue
            if verdict_filter and verdict_filter != "all" and verdict_filter != str(row["ai_verdict"]).lower():
                continue
            if q_filter:
                blob = json.dumps(row, default=str).lower()
                if q_filter not in blob:
                    continue
            counts_by_source[row["source_group"]] = counts_by_source.get(row["source_group"], 0) + 1
            filtered.append(row)

        filtered.sort(key=lambda r: str(r.get("timestamp") or ""), reverse=True)
        sliced = filtered[:limit]

        all_errors = runtime.get_source_errors()
        source_errors: dict[str, dict[str, Any]] = {}
        for k in target_cache_keys:
            if k in all_errors:
                err_copy = dict(all_errors[k])
                err_copy["group"] = _CACHE_SOURCE_TO_GROUP.get(k, k)
                source_errors[k] = err_copy

        cache_status = _build_cache_status(
            runtime,
            target_cache_keys,
            configured_map=configured_map,
            source_errors=source_errors,
            locked=locked,
        )
        warnings: list[str] = []
        if locked and any(v == "locked" for v in cache_status.values()):
            warnings.append("Settings vault is locked; unlock in Settings (Alt+3) to fetch live alerts.")
        for err_key, err_val in source_errors.items():
            sc_txt = f"HTTP {err_val['status_code']}: " if err_val.get("status_code") else ""
            warnings.append(f"{err_key}: {sc_txt}{err_val.get('message') or 'fetch failed'}")

        if source_errors:
            logger.warning(
                "Queue loaded %d item(s) with %d source error(s): %s (refresh=%s).",
                len(sliced),
                len(source_errors),
                ", ".join(sorted(source_errors.keys())),
                refresh,
            )
        else:
            logger.info(
                "Queue loaded %d/%d item(s) (counts=%s, refresh=%s).",
                len(sliced),
                len(filtered),
                counts_by_source,
                refresh,
            )

        active_leases: list[dict[str, Any]] = []
        if runtime.storage_error is None:
            try:
                active_leases = runtime.storage.list_active_sync_leases(scope="alert_refresh")
            except Exception:
                active_leases = []

        cache_coverage = {
            k: (
                entry_covered_timeframe(runtime.alert_cache.get(k))
                if runtime.alert_cache.get(k) is not None
                else ""
            )
            for k in target_cache_keys
        }

        return dict(
            redact_web_payload(
                {
                    "ok": True,
                    "items": sliced,
                    "total": len(filtered),
                    "timeframe": canon_tf,
                    "cache_timeframe": cache_tf,
                    "cache_coverage": cache_coverage,
                    "max_cache_days": MAX_ALERT_CACHE_DAYS,
                    "date_from": clean_from,
                    "date_to": clean_to,
                    "selected_sources": sorted(selected_sources),
                    "counts_by_source": counts_by_source,
                    "source_counts": dict(counts_by_source),
                    "cache_ages": cache_ages,
                    "cache_status": cache_status,
                    "source_errors": source_errors,
                    "sync_leases": active_leases,
                    "live_refresh": runtime.get_live_refresh_status(),
                    "warnings": warnings,
                    "unmapped_s1_sites": unmapped_s1_sites,
                }
            )
        )

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def local_iocs_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    ioc = str(qp.get("ioc") or qp.get("q") or "").strip()
    try:
        limit = max(1, min(int(qp.get("limit") or 50), 200))
    except ValueError:
        limit = 50

    def _run() -> dict[str, Any]:
        sightings = (
            runtime.storage.lookup_ioc_sightings(ioc, limit=limit)
            if ioc
            else []
        )
        alerts = (
            runtime.storage.search_alerts_history(ioc, limit=limit)
            if ioc
            else []
        )
        return {
            "ok": True,
            "query": ioc,
            "sightings": redact_web_payload(sightings),
            "alerts_history": redact_web_payload(alerts),
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))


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


async def queue_detail_endpoint(request: Request) -> JSONResponse:
    """Return structured alert details and on-demand RF/S1/ES detail + notes."""
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    event_key = str(qp.get("event_key") or "").strip()
    source_kind_param = str(qp.get("source_kind") or "").strip()
    native_id_param = str(qp.get("native_id") or "").strip()
    refresh = str(qp.get("refresh") or "").strip().lower() in ("1", "true", "yes")
    if not event_key and not (source_kind_param and native_id_param):
        return JSONResponse(
            {"ok": False, "error": "Provide 'event_key' (or 'source_kind' and 'native_id')."},
            status_code=400,
        )

    def _run() -> tuple[dict[str, Any], int]:
        det_aid, det_actor_label = _resolve_actor_labels(runtime, request)
        det_author_resolver = runtime.make_note_author_resolver(
            analyst_id=det_aid,
            display_name=det_actor_label,
        )
        matched_cache_key, matched_kind, matched_item, matched_ev, matched_entry = (
            _find_queue_item(
                runtime,
                event_key=event_key,
                source_kind=source_kind_param,
                native_id=native_id_param,
            )
        )

        eff_event_key = (
            matched_ev.event_key
            if matched_ev is not None
            else (event_key or f"{source_kind_param}::{native_id_param}")
        )

        if matched_item is None or matched_kind is None:
            stored_ev = runtime.event_ai_store.get_event(eff_event_key)
            if stored_ev is None:
                return {"ok": False, "error": f"Finding not found in queue cache: {eff_event_key}"}, 404
            matched_kind = stored_ev.source_kind
            matched_cache_key = _cache_source_for_kind(matched_kind)
            matched_item = {
                "id": stored_ev.native_id,
                "title": stored_ev.title,
                "severity": stored_ev.severity,
                "status": stored_ev.status,
                "timestamp": stored_ev.timestamp,
                "summary": stored_ev.summary,
                **dict(stored_ev.metadata or {}),
            }

        eff_native_id = str(
            (matched_ev.native_id if matched_ev is not None else "")
            or matched_item.get("id")
            or matched_item.get("playbook_alert_id")
            or matched_item.get("event_id")
            or native_id_param
        ).strip()

        detail_source = "summary"
        detail_loaded = False
        fetch_error: str | None = None
        image_keys: list[str] = []

        if matched_entry is not None and isinstance(matched_entry.meta, Mapping):
            img_map = matched_entry.meta.get("image_keys")
            image_keys = _extract_image_keys_for_id(img_map, eff_native_id)
            details_map = matched_entry.meta.get("details")
            cached_det = (
                details_map.get(eff_native_id)
                if isinstance(details_map, Mapping) and eff_native_id
                else None
            )
        else:
            cached_det = None

        if matched_kind == "rf_alert":
            if isinstance(cached_det, Mapping) and cached_det and not refresh and not is_alert_v3_detail_stale(matched_item, cached_det):
                matched_item = _merge_rf_v3_detail_into_item(matched_item, cached_det)
                detail_source = "cache"
                detail_loaded = True
            else:
                _det_inst = str(matched_item.get("_instance_id") or "").strip() or None
                rf = (
                    runtime.get_rf_client(instance_id=_det_inst)
                    if (_det_inst and _det_inst != "primary")
                    else runtime.get_rf_client()
                )
                locked = is_settings_locked()
                core_fp = runtime.get_service_credential_fp("recorded_future")
                denial = None if refresh else runtime.api_access.get_denial("alerts_v3", credential_fp=core_fp)
                if (
                    rf is not None
                    and not locked
                    and denial is None
                    and callable(getattr(rf, "get_alert_v3", None))
                    and eff_native_id
                ):
                    try:
                        prev_snap = [dict(matched_item)]
                        resp = rf.get_alert_v3(eff_native_id)
                        det_payload = resp.get("data") if isinstance(resp, Mapping) and isinstance(resp.get("data"), Mapping) else resp
                        if isinstance(det_payload, Mapping) and det_payload:
                            matched_item = _merge_rf_v3_detail_into_item(
                                matched_item, det_payload, prefer_detail=True
                            )
                            det_notes_rf = extract_item_notes(
                                matched_item,
                                source_kind="rf_alert",
                                cached_detail=det_payload,
                                author_resolver=det_author_resolver,
                            )
                            rf_cnt, rf_latest = summarize_notes(det_notes_rf)
                            matched_item["notes"] = det_notes_rf
                            matched_item["notes_count"] = rf_cnt
                            matched_item["latest_note"] = rf_latest
                            cached_det = dict(det_payload)
                            detail_source = "live"
                            detail_loaded = True
                            norm_v3 = normalize_alert_v3(dict(det_payload))
                            updates: dict[str, Any] = {
                                k: norm_v3[k]
                                for k in (
                                    "status", "review_status", "priority", "hits", "hits_count",
                                    "ai_insights", "primary_entity", "rule_name", "org_name",
                                    "portal_url", "status_date",
                                )
                                if norm_v3.get(k) not in ("", None, "-", [], 0)
                            }
                            if "assignee" in norm_v3:
                                updates["assignee"] = norm_v3["assignee"]
                            if "note" in norm_v3:
                                updates["note"] = norm_v3["note"]
                            updates["notes"] = det_notes_rf
                            updates["notes_count"] = rf_cnt
                            updates["latest_note"] = rf_latest
                            updates["_detail_loaded"] = True
                            if isinstance(norm_v3.get("raw"), Mapping):
                                updates["raw"] = dict(norm_v3["raw"])
                            runtime.alert_cache.update_cached_item(
                                CACHE_SOURCE_RF,
                                eff_native_id,
                                item_updates=updates,
                                detail=dict(det_payload),
                                instance_id=_det_inst,
                            )
                            runtime._sync_existing_unique_events_from_items(
                                CACHE_SOURCE_RF, [matched_item], prev_items=prev_snap
                            )
                            _publish_queue_cache_update(runtime, CACHE_SOURCE_RF)
                            runtime.api_access.record_available("alerts_v3", credential_fp=core_fp)
                    except Exception as exc:
                        fetch_error = str(redact_web_payload(str(exc)))
                        runtime.record_service_access_denial(
                            "recorded_future", exc, capability="alerts_v3"
                        )
                        logger.warning(
                            "Queue detail fetch failed for rf_alert %s: %s",
                            eff_native_id,
                            fetch_error,
                        )
                elif isinstance(cached_det, Mapping) and cached_det:
                    matched_item = _merge_rf_v3_detail_into_item(matched_item, cached_det)
                    detail_source = "cache"
                    detail_loaded = True

        elif matched_kind == "rf_playbook":
            if isinstance(cached_det, Mapping) and cached_det and not refresh and not is_playbook_detail_stale(matched_item, cached_det):
                matched_item = _merge_rf_playbook_detail_into_item(matched_item, cached_det)
                detail_source = "cache"
                detail_loaded = True
            else:
                _det_inst = str(matched_item.get("_instance_id") or "").strip() or None
                rf = (
                    runtime.get_rf_client(instance_id=_det_inst)
                    if (_det_inst and _det_inst != "primary")
                    else runtime.get_rf_client()
                )
                locked = is_settings_locked()
                core_fp = runtime.get_service_credential_fp("recorded_future")
                denial = None if refresh else runtime.api_access.get_denial("playbook_alerts", credential_fp=core_fp)
                if (
                    rf is not None
                    and not locked
                    and denial is None
                    and (callable(getattr(rf, "get_playbook_alert", None)) or callable(getattr(rf, "get_playbook_alert_preview", None)))
                    and eff_native_id
                ):
                    try:
                        prev_snap = [dict(matched_item)]
                        cat_hint = str(matched_item.get("category") or "domain_abuse").strip() or "domain_abuse"
                        pb_resp: Any = None
                        if callable(getattr(rf, "get_playbook_alert", None)) and cat_hint != "-":
                            try:
                                pb_resp = rf.get_playbook_alert(cat_hint, eff_native_id)
                            except ValueError:
                                pb_resp = None
                            except RecordedFutureError as exc:
                                if exc.status_code != 404:
                                    raise
                                pb_resp = None
                        if pb_resp is None and callable(getattr(rf, "get_playbook_alert_preview", None)):
                            pb_resp = rf.get_playbook_alert_preview(eff_native_id)
                        det_payload = pb_resp.get("data") if isinstance(pb_resp, Mapping) and isinstance(pb_resp.get("data"), Mapping) else pb_resp
                        if isinstance(det_payload, Mapping) and det_payload:
                            det_dict = dict(det_payload)
                            if not det_dict.get("category") and cat_hint and cat_hint != "-":
                                det_dict["category"] = cat_hint
                            matched_item = _merge_rf_playbook_detail_into_item(
                                matched_item, det_dict, prefer_detail=True
                            )
                            det_notes_pb = extract_item_notes(
                                matched_item,
                                source_kind="rf_playbook",
                                cached_detail=det_dict,
                                author_resolver=det_author_resolver,
                            )
                            pb_cnt, pb_latest = summarize_notes(det_notes_pb)
                            matched_item["notes"] = det_notes_pb
                            matched_item["notes_count"] = pb_cnt
                            matched_item["latest_note"] = pb_latest
                            cached_det = dict(det_dict)
                            detail_source = "live"
                            detail_loaded = True
                            pb_norm = normalize_playbook_alert(det_dict)
                            pb_updates = {
                                k: v
                                for k, v in pb_norm.items()
                                if v not in ("", None, "-", [], 0) or k == "raw"
                            }
                            if "assignee" in pb_norm and isinstance(det_dict.get("panel_status"), Mapping):
                                pb_updates["assignee"] = "" if pb_norm.get("assignee") in ("", None, "-") else pb_norm["assignee"]
                            pb_updates["notes"] = det_notes_pb
                            pb_updates["notes_count"] = pb_cnt
                            pb_updates["latest_note"] = pb_latest
                            pb_updates["_detail_loaded"] = True
                            runtime.alert_cache.update_cached_item(
                                CACHE_SOURCE_RF_PLAYBOOK,
                                eff_native_id,
                                item_updates=pb_updates,
                                detail=det_dict,
                                instance_id=_det_inst,
                            )
                            runtime._sync_existing_unique_events_from_items(
                                CACHE_SOURCE_RF_PLAYBOOK, [matched_item], prev_items=prev_snap
                            )
                            _publish_queue_cache_update(runtime, CACHE_SOURCE_RF_PLAYBOOK)
                            runtime.api_access.record_available("playbook_alerts", credential_fp=core_fp)

                            eff_cat = str(
                                pb_norm.get("category")
                                if pb_norm.get("category") and pb_norm.get("category") != "-"
                                else (cat_hint if cat_hint != "-" else "domain_abuse")
                            )
                            sc_ids = [str(s) for s in (pb_norm.get("screenshot_ids") or []) if s][:4]
                            if sc_ids and callable(getattr(rf, "get_playbook_alert_image", None)):
                                fetched_keys: list[str] = list(image_keys)
                                for sid in sc_ids:
                                    raw_key = f"{eff_cat}__{eff_native_id}__{sid}"
                                    safe_key = _safe_web_image_key(eff_cat, eff_native_id, sid)
                                    has_bytes = runtime.alert_cache.get_image_bytes(raw_key) or runtime.alert_cache.get_image_bytes(safe_key)
                                    if has_bytes and not refresh:
                                        chosen = safe_key if runtime.alert_cache.get_image_bytes(safe_key) else raw_key
                                        if chosen not in fetched_keys:
                                            fetched_keys.append(chosen)
                                        continue
                                    try:
                                        img_bytes = rf.get_playbook_alert_image(eff_cat, eff_native_id, sid)
                                        if isinstance(img_bytes, (bytes, bytearray)) and len(img_bytes) > 8:
                                            runtime.alert_cache.put_image_bytes(safe_key, bytes(img_bytes))
                                            if safe_key not in fetched_keys:
                                                fetched_keys.append(safe_key)
                                    except Exception as img_exc:
                                        logger.debug(
                                            "Playbook image download skipped for %s/%s: %s",
                                            eff_native_id,
                                            sid,
                                            img_exc,
                                        )
                                image_keys = fetched_keys
                                pb_cur = runtime.alert_cache.get(CACHE_SOURCE_RF_PLAYBOOK)
                                if pb_cur is not None and fetched_keys:
                                    new_meta = dict(pb_cur.meta)
                                    cur_img_map = dict(new_meta.get("image_keys") or {}) if isinstance(new_meta.get("image_keys"), Mapping) else {}
                                    cur_img_map[eff_native_id] = fetched_keys
                                    new_meta["image_keys"] = cur_img_map
                                    runtime.alert_cache.put(
                                        CACHE_SOURCE_RF_PLAYBOOK,
                                        [dict(x) for x in pb_cur.items],
                                        timeframe=pb_cur.timeframe,
                                        meta=new_meta,
                                    )
                    except Exception as exc:
                        fetch_error = str(redact_web_payload(str(exc)))
                        runtime.record_service_access_denial(
                            "recorded_future", exc, capability="playbook_alerts"
                        )
                        logger.warning(
                            "Queue detail fetch failed for rf_playbook %s: %s",
                            eff_native_id,
                            fetch_error,
                        )
                elif isinstance(cached_det, Mapping) and cached_det:
                    matched_item = _merge_rf_playbook_detail_into_item(matched_item, cached_det)
                    detail_source = "cache"
                    detail_loaded = True
        elif matched_kind in ("s1_threat", "s1_cloud_alert"):
            det_notes_len = len(cached_det.get("notes") or []) if isinstance(cached_det, Mapping) and isinstance(cached_det.get("notes"), list) else None
            try:
                item_notes_cnt = int(matched_item.get("notes_count") or 0)
            except (TypeError, ValueError):
                item_notes_cnt = 0
            s1_det_stale = bool(
                isinstance(cached_det, Mapping)
                and (
                    cached_det.get("_stale")
                    or (det_notes_len is not None and item_notes_cnt != det_notes_len)
                )
            )
            if isinstance(cached_det, Mapping) and cached_det and not refresh and not s1_det_stale:
                merged_notes = extract_item_notes(
                    matched_item,
                    source_kind=matched_kind,
                    cached_detail=cached_det,
                    author_resolver=det_author_resolver,
                )
                cnt, latest = summarize_notes(merged_notes)
                matched_item["notes"] = merged_notes
                matched_item["notes_count"] = cnt
                matched_item["latest_note"] = latest
                detail_source = "cache"
                detail_loaded = True
            else:
                _det_inst = str(matched_item.get("_instance_id") or "").strip() or None
                s1 = (
                    runtime.get_s1_client(instance_id=_det_inst)
                    if (_det_inst and _det_inst != "primary")
                    else runtime.get_s1_client()
                )
                locked = is_settings_locked()
                list_s1_notes = (
                    getattr(s1, "list_threat_notes", None)
                    if (s1 is not None and matched_kind == "s1_threat")
                    else None
                )
                if s1 is not None and not locked and eff_native_id:
                    prev_snap = [dict(matched_item)]
                    live_touched = False
                    s1_item_updates: dict[str, Any] = {}
                    # Refresh current threat / cloud-alert state first
                    state_fn = (
                        getattr(s1, "list_cloud_alerts", None)
                        if matched_kind == "s1_cloud_alert"
                        else getattr(s1, "list_threats", None)
                    )
                    if callable(state_fn):
                        try:
                            sig = inspect.signature(state_fn)
                            if "ids" in sig.parameters:
                                live_rows = state_fn(ids=[eff_native_id], limit=5)
                                if isinstance(live_rows, Sequence) and live_rows:
                                    raw_row = dict(live_rows[0])
                                    norm_fn = getattr(s1, "normalize_alert", None)
                                    fresh_s1 = (
                                        norm_fn(raw_row, source_kind=matched_kind)
                                        if callable(norm_fn)
                                        else raw_row
                                    )
                                    prev_assigned = str(matched_item.get("assignedTo") or "").strip()
                                    prev_notes = matched_item.get("notes")
                                    matched_item.update(fresh_s1)
                                    fr_val = fresh_s1.get("raw")
                                    fresh_raw: Mapping[str, Any] = fr_val if isinstance(fr_val, Mapping) else raw_row
                                    for sub_k in ("threatInfo", "alertInfo"):
                                        fr_sub = fresh_raw.get(sub_k)
                                        if isinstance(fr_sub, Mapping):
                                            matched_item[sub_k] = dict(fr_sub)
                                        elif isinstance(matched_item.get(sub_k), Mapping):
                                            sub_copy = dict(matched_item[sub_k])
                                            for fk in ("incidentStatus", "analystVerdict", "mitigationStatus", "updatedAt", "noteExists"):
                                                if fk in fresh_s1 and fresh_s1.get(fk) not in (None, ""):
                                                    sub_copy[fk] = fresh_s1[fk]
                                            matched_item[sub_k] = sub_copy
                                    if _det_inst:
                                        matched_item["_instance_id"] = _det_inst
                                    if not str(fresh_s1.get("assignedTo") or "").strip() and prev_assigned:
                                        matched_item["assignedTo"] = prev_assigned
                                    if not fresh_s1.get("notes") and isinstance(prev_notes, list):
                                        matched_item["notes"] = prev_notes
                                    s1_item_updates.update(matched_item)
                                    live_touched = True
                        except Exception as st_exc:
                            logger.debug("S1 live state lookup skipped for %s: %s", eff_native_id, st_exc)

                    new_det_s1: dict[str, Any] | None = None
                    if callable(list_s1_notes):
                        try:
                            raw_notes = list_s1_notes(eff_native_id, limit=100, max_pages=3)
                            merged_notes = merge_normalized_notes(
                                raw_notes or [],
                                [],
                                default_source="sentinelone",
                                author_resolver=det_author_resolver,
                            )
                            cnt, latest = summarize_notes(merged_notes)
                            matched_item["notes"] = merged_notes
                            matched_item["notes_count"] = cnt
                            matched_item["latest_note"] = latest
                            matched_item["noteExists"] = bool(cnt > 0)
                            s1_item_updates["notes"] = merged_notes
                            s1_item_updates["notes_count"] = cnt
                            s1_item_updates["latest_note"] = latest
                            s1_item_updates["noteExists"] = bool(cnt > 0)
                            new_det_s1 = {"notes": merged_notes, "data": list(raw_notes or [])}
                            cached_det = new_det_s1
                            live_touched = True
                        except Exception as exc:
                            logger.debug("S1 threat notes lookup skipped for %s: %s", eff_native_id, exc)
                    if live_touched:
                        detail_source = "live"
                        detail_loaded = True
                        runtime.alert_cache.update_cached_item(
                            CACHE_SOURCE_S1,
                            eff_native_id,
                            item_updates=s1_item_updates or None,
                            detail=new_det_s1,
                            instance_id=_det_inst,
                        )
                        runtime._sync_existing_unique_events_from_items(
                            CACHE_SOURCE_S1, [matched_item], prev_items=prev_snap
                        )
                        _publish_queue_cache_update(runtime, CACHE_SOURCE_S1)
                    else:
                        detail_source = "cache"
                        detail_loaded = True
                else:
                    detail_source = "cache"
                    detail_loaded = True
        elif matched_kind == "splunk_es":
            det_notes_len = len(cached_det.get("notes") or []) if isinstance(cached_det, Mapping) and isinstance(cached_det.get("notes"), list) else None
            try:
                item_notes_cnt = int(matched_item.get("notes_count") or 0)
            except (TypeError, ValueError):
                item_notes_cnt = 0
            es_det_stale = bool(
                isinstance(cached_det, Mapping)
                and (
                    cached_det.get("_stale")
                    or (det_notes_len is not None and item_notes_cnt != det_notes_len)
                )
            )
            if isinstance(cached_det, Mapping) and cached_det and not refresh and not es_det_stale:
                merged_notes = extract_item_notes(
                    matched_item,
                    source_kind="splunk_es",
                    cached_detail=cached_det,
                    author_resolver=det_author_resolver,
                )
                cnt, latest = summarize_notes(merged_notes)
                matched_item["notes"] = merged_notes
                matched_item["notes_count"] = cnt
                matched_item["latest_note"] = latest
                detail_source = "cache"
                detail_loaded = True
            else:
                _det_inst = str(matched_item.get("_instance_id") or "").strip() or None
                es = (
                    runtime.get_splunk_es_client(instance_id=_det_inst)
                    if (_det_inst and _det_inst != "primary")
                    else runtime.get_splunk_es_client()
                )
                locked = is_settings_locked()
                list_es_notes = (
                    getattr(es, "list_notes_hybrid", None) or getattr(es, "list_notes", None)
                    if es is not None
                    else None
                )
                if es is not None and not locked and eff_native_id:
                    prev_snap = [dict(matched_item)]
                    live_touched = False
                    es_item_updates: dict[str, Any] = {}
                    is_inv = (
                        str(matched_item.get("record_type") or "").strip().lower() == "investigation"
                        or bool(matched_item.get("is_investigation"))
                    )
                    state_fn = (
                        getattr(es, "list_investigations", None)
                        if is_inv
                        else getattr(es, "list_findings", None)
                    )
                    id_param = "ids" if is_inv else "finding_ids"
                    if callable(state_fn):
                        try:
                            sig = inspect.signature(state_fn)
                            if id_param in sig.parameters:
                                kw_es: dict[str, Any] = {id_param: [eff_native_id], "limit": 5}
                                if not is_inv and "earliest" in sig.parameters:
                                    kw_es["earliest"] = compute_es_earliest_for_items([matched_item])
                                if not is_inv and "latest" in sig.parameters:
                                    kw_es["latest"] = "now"
                                live_es = state_fn(**kw_es)
                                live_es_rows = extract_es_finding_rows(live_es)
                                if live_es_rows:
                                    fresh_es = dict(live_es_rows[0])
                                    prev_notes = matched_item.get("notes")
                                    matched_item.update(fresh_es)
                                    if _det_inst:
                                        matched_item["_instance_id"] = _det_inst
                                    if not fresh_es.get("notes") and isinstance(prev_notes, list):
                                        matched_item["notes"] = prev_notes
                                    es_item_updates.update(matched_item)
                                    live_touched = True
                        except Exception as es_st_exc:
                            logger.debug("ES live state lookup skipped for %s: %s", eff_native_id, es_st_exc)

                    new_det_es: dict[str, Any] | None = None
                    if callable(list_es_notes):
                        try:
                            res_notes = list_es_notes(eff_native_id)
                            raw_notes = res_notes.get("items") if isinstance(res_notes, Mapping) else []
                            merged_notes = merge_normalized_notes(
                                raw_notes or [],
                                [],
                                default_source="splunk_es",
                                author_resolver=det_author_resolver,
                            )
                            cnt, latest = summarize_notes(merged_notes)
                            matched_item["notes"] = merged_notes
                            matched_item["notes_count"] = cnt
                            matched_item["latest_note"] = latest
                            matched_item["has_notes"] = bool(cnt > 0)
                            matched_item["note_count"] = cnt
                            es_item_updates["notes"] = merged_notes
                            es_item_updates["notes_count"] = cnt
                            es_item_updates["latest_note"] = latest
                            es_item_updates["has_notes"] = bool(cnt > 0)
                            es_item_updates["note_count"] = cnt
                            new_det_es = {"notes": merged_notes, "items": list(raw_notes or [])}
                            cached_det = new_det_es
                            live_touched = True
                        except Exception as exc:
                            logger.debug("ES notes lookup skipped for %s: %s", eff_native_id, exc)
                    if live_touched:
                        detail_source = "live"
                        detail_loaded = True
                        runtime.alert_cache.update_cached_item(
                            CACHE_SOURCE_ES,
                            eff_native_id,
                            item_updates=es_item_updates or None,
                            detail=new_det_es,
                            instance_id=_det_inst,
                        )
                        runtime._sync_existing_unique_events_from_items(
                            CACHE_SOURCE_ES, [matched_item], prev_items=prev_snap
                        )
                        _publish_queue_cache_update(runtime, CACHE_SOURCE_ES)
                    else:
                        detail_source = "cache"
                        detail_loaded = True
                else:
                    detail_source = "cache"
                    detail_loaded = True
        else:
            detail_source = "cache"
            detail_loaded = True

        def _has_img(key: str) -> bool:
            return bool(
                runtime.alert_cache.get_image_bytes(key)
                or runtime.alert_cache.get_prepared_image(key)
            )

        if matched_kind in ("s1_threat", "s1_cloud_alert"):
            try:
                resolved_list = runtime.s1_site_resolver.resolve_items(
                    [matched_item],
                    allow_live_api=False,
                    persist=False,
                )
                if resolved_list:
                    matched_item = resolved_list[0]
            except Exception as exc:
                logger.debug("S1 detail site enrichment skipped: %s", exc)

        sections, screenshots = _build_queue_detail_sections(
            matched_kind,
            matched_item,
            image_keys=image_keys,
            cached_check_fn=_has_img,
            author_resolver=det_author_resolver,
        )

        panels = runtime.event_ai_store.get_panels(eff_event_key)
        panel_dicts = [p.to_dict() for p in panels]
        chats: list[dict[str, Any]] = []
        try:
            if getattr(runtime, "storage_error", None) is None and callable(
                getattr(runtime.storage, "list_queue_item_chats", None)
            ):
                chats = runtime.storage.list_queue_item_chats(eff_event_key)
        except Exception:
            chats = []
        if not chats and panel_dicts:
            seen_cids: dict[str, dict[str, Any]] = {}
            for p_d in panel_dicts:
                raw_cid = str(p_d.get("chat_id") or "").strip()
                norm_cid = raw_cid or "default"
                entry_chat = seen_cids.get(norm_cid)
                if entry_chat is None:
                    title_str = str(p_d.get("chat_title") or "").strip() or (
                        "Main Triage Chat" if norm_cid == "default" else f"Chat {norm_cid[:8]}"
                    )
                    entry_chat = {
                        "chat_id": norm_cid,
                        "event_key": eff_event_key,
                        "title": title_str,
                        "created_by": str(p_d.get("analyst_id") or ""),
                        "created_at": "",
                        "updated_at": str(p_d.get("timestamp") or ""),
                        "panel_count": 0,
                    }
                    seen_cids[norm_cid] = entry_chat
                entry_chat["panel_count"] = int(entry_chat["panel_count"]) + 1
                if str(p_d.get("timestamp") or "") > str(entry_chat["updated_at"] or ""):
                    entry_chat["updated_at"] = str(p_d.get("timestamp") or "")
            chats = list(seen_cids.values())
        short_note = ""
        ai_verdict = "untriaged"
        if panels and panels[-1].answer_markdown:
            short_note = normalize_concise_ticket_note(panels[-1].answer_markdown)
            inferred = infer_ai_verdict(panels[-1].answer_markdown)
            if inferred != "untriaged":
                ai_verdict = inferred

        det_notes = extract_item_notes(
            matched_item,
            source_kind=matched_kind,
            cached_detail=cached_det if isinstance(cached_det, Mapping) else None,
            author_resolver=det_author_resolver,
        )
        det_notes_count, det_latest_note = summarize_notes(det_notes)
        det_assignee = str(
            matched_item.get("owner")
            or matched_item.get("assignedTo")
            or matched_item.get("assignee")
            or ""
        ).strip()
        if det_assignee.casefold() in {"unassigned", "-", "—", "none"}:
            det_assignee = ""
        det_assignee_display = (
            str(det_author_resolver(det_assignee) or det_assignee).strip()
            if det_assignee
            else ""
        )

        det_state = build_cached_item_current_state(
            matched_item,
            source=matched_cache_key or "",
            detail=cached_det if isinstance(cached_det, Mapping) else None,
        )

        resp_payload = redact_web_payload(
            {
                "ok": True,
                "event_key": eff_event_key,
                "source_kind": matched_kind,
                "cache_source": matched_cache_key,
                "native_id": eff_native_id,
                "detail_source": detail_source,
                "detail_loaded": detail_loaded,
                "fetch_error": fetch_error,
                "status": det_state.get("status", ""),
                "status_label": det_state.get("status_label", ""),
                "is_closed": bool(det_state.get("is_closed")),
                "lifecycle_state": det_state.get("lifecycle_state", "open"),
                "platform_verdict": det_state.get("verdict", ""),
                "priority": det_state.get("priority", ""),
                "updated_at": det_state.get("updated_at", ""),
                "sections": sections,
                "screenshots": screenshots,
                "image_keys": image_keys,
                "panels": panel_dicts,
                "chats": chats,
                "short_note": short_note,
                "ai_verdict": ai_verdict,
                "assignee": det_assignee,
                "assignee_display": det_assignee_display,
                "notes": det_notes,
                "notes_count": det_notes_count,
                "latest_note": det_latest_note,
                "raw": matched_item,
            }
        )
        return dict(resp_payload), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


def _resolve_target_for_queue_mutation(
    runtime: WebRuntimeState,
    body: Mapping[str, Any],
) -> tuple[str | None, EventSourceKind | None, dict[str, Any], str, str, str]:
    """Resolve target queue item, source_kind, cache_source, native_id, category, and instance_id."""
    event_key = str(body.get("event_key") or "").strip()
    source_kind_in = str(body.get("source_kind") or "").strip()
    native_id_in = str(body.get("native_id") or body.get("id") or "").strip()
    hint_cache_key = _cache_source_for_kind(source_kind_in) if source_kind_in else None
    hydrate_sources = (
        [hint_cache_key]
        if hint_cache_key
        else [CACHE_SOURCE_ES, CACHE_SOURCE_S1, CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK]
    )
    missing_sources = [s for s in hydrate_sources if runtime.alert_cache.get(s) is None]
    if missing_sources:
        runtime._sync_hydrate_from_storage(missing_sources, emit_sse=False)
    c_key, f_kind, matched_item, matched_ev, _entry = _find_queue_item(
        runtime,
        event_key=event_key,
        source_kind=source_kind_in,
        native_id=native_id_in,
    )
    eff_kind: EventSourceKind | None = f_kind or (
        source_kind_in
        if source_kind_in in ("splunk_es", "s1_threat", "s1_cloud_alert", "rf_alert", "rf_playbook")
        else None  # type: ignore[assignment]
    )
    item = dict(matched_item) if isinstance(matched_item, Mapping) else {}
    eff_c_key = c_key or (_cache_source_for_kind(str(eff_kind or "")) if eff_kind else None)
    eff_nid = str(
        (matched_ev.native_id if matched_ev is not None else "")
        or item.get("id")
        or item.get("playbook_alert_id")
        or item.get("event_id")
        or native_id_in
    ).strip()
    inst_id = str(body.get("instance_id") or item.get("_instance_id") or "").strip() or None
    return eff_c_key, eff_kind, item, eff_nid, inst_id or "", str(
        body.get("category") or item.get("category") or ""
    ).strip()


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


def _publish_queue_cache_update(runtime: WebRuntimeState, cache_key: str | None) -> None:
    if not cache_key or runtime.shutdown_event.is_set():
        return
    ent = runtime.alert_cache.get(cache_key)
    payload: dict[str, Any] = {
        "source": cache_key,
        "count": len(ent.items) if ent is not None else 0,
        "timeframe": ent.timeframe if ent is not None else "last_24h",
    }
    if ent is not None:
        cov_tf = entry_covered_timeframe(ent)
        cov_secs = entry_covered_seconds(ent)
        if cov_tf:
            payload["covered_timeframe"] = cov_tf
        if cov_secs > 0:
            payload["covered_seconds"] = cov_secs
    runtime.sse_bus.publish("cache_updated", payload)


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


WORKBENCH_ROUTES: list[Route] = [
    Route("/api/queue", queue_endpoint, methods=["GET"]),
    Route("/api/queue/detail", queue_detail_endpoint, methods=["GET"]),
    Route("/api/queue/note", queue_note_endpoint, methods=["POST"]),
    Route("/api/queue/assign-self", queue_assign_self_endpoint, methods=["POST"]),
    Route("/api/queue/notes/sync", queue_hydrate_notes_endpoint, methods=["POST"]),
    Route("/api/queue/live-refresh", queue_live_refresh_endpoint, methods=["GET", "POST"]),
    Route("/api/research/sources", research_sources_endpoint, methods=["GET"]),
    Route("/api/research", research_run_endpoint, methods=["POST"]),
    Route("/api/research/run", research_run_endpoint, methods=["POST"]),
    Route("/api/splunk/search", splunk_search_endpoint, methods=["POST"]),
    Route("/api/splunk/{kind:str}", splunk_metadata_endpoint, methods=["GET"]),
    Route("/api/splunk-es/notables", splunk_es_notables_endpoint, methods=["GET", "POST"]),
    Route("/api/splunk-es/closing-schema", splunk_es_closing_schema_endpoint, methods=["GET"]),
    Route("/api/splunk-es/{action:str}", splunk_es_action_endpoint, methods=["POST"]),
    Route("/api/sentinelone/threats", s1_threats_endpoint, methods=["GET"]),
    Route("/api/sentinelone/agents", s1_agents_endpoint, methods=["GET"]),
    Route("/api/sentinelone/action", s1_action_endpoint, methods=["POST"]),
    Route("/api/sentinelone/site-mappings", s1_site_mappings_endpoint, methods=["GET", "POST", "DELETE"]),
    Route("/api/sentinelone/site-mappings/auto-map", s1_site_mappings_automap_endpoint, methods=["POST"]),
    Route("/api/sentinelone/{view:str}", s1_subview_endpoint, methods=["GET"]),
    Route("/api/rf/alerts", rf_alerts_endpoint, methods=["GET"]),
    Route("/api/rf/alerts/close", rf_alerts_close_endpoint, methods=["POST"]),
    Route("/api/rf/lookup", rf_lookup_endpoint, methods=["POST"]),
    Route("/api/local/iocs", local_iocs_endpoint, methods=["GET"]),
]
