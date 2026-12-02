"""Cached alert item lifecycle classification and current-state reconciliation."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Mapping, Sequence
from typing import Any

from soclens.events.cache_timeframes import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
)

CLOSED_ALERT_STATUS_TOKENS: frozenset[str] = frozenset(
    {"resolved", "closed", "dismissed", "done", "4", "5"}
)
IN_PROGRESS_ALERT_STATUS_TOKENS: frozenset[str] = frozenset(
    {"in_progress", "in progress", "pending", "assigned", "2", "3"}
)
_STATUS_LABELS_BY_TOKEN: dict[str, str] = {
    "0": "Unassigned",
    "unassigned": "Unassigned",
    "1": "New",
    "new": "New",
    "2": "In Progress",
    "in_progress": "In Progress",
    "in progress": "In Progress",
    "3": "Pending",
    "pending": "Pending",
    "4": "Resolved",
    "resolved": "Resolved",
    "5": "Closed",
    "closed": "Closed",
    "unresolved": "Unresolved",
    "dismissed": "Dismissed",
    "done": "Done",
}
_EMPTY_STATE_TOKENS: frozenset[str] = frozenset({"", "-", "—", "none", "unassigned"})


def cached_item_id(item: Mapping[str, Any]) -> str:
    """Return canonical native identifier for a cached alert/finding item."""
    for key in ("id", "event_id", "finding_id", "playbook_alert_id", "alert_id"):
        val = str(item.get(key) or "").strip()
        if val:
            return val
    for sub_key, id_key in (("threatInfo", "threatId"), ("alertInfo", "alertId")):
        sub = item.get(sub_key)
        if isinstance(sub, Mapping):
            val = str(sub.get(id_key) or "").strip()
            if val:
                return val
    return ""


def item_state_key(item_id: str, instance_id: str | None = None) -> str:
    """Build instance-aware key for ``meta['item_states']`` lookups."""
    clean_id = str(item_id or "").strip()
    if not clean_id:
        return ""
    clean_inst = str(instance_id or "").strip()
    if clean_inst and clean_inst != "primary":
        return f"{clean_inst}::{clean_id}"
    return clean_id


def classify_alert_lifecycle(
    status: Any = "",
    status_label: Any = "",
) -> tuple[str, str, bool]:
    """Normalize provider status strings into ``(status_label, lifecycle_state, is_closed)``."""
    raw_lbl = str(status_label or "").strip()
    raw_st = str(status or "").strip()
    candidate = raw_lbl or raw_st
    tok_lbl = raw_lbl.lower()
    tok_st = raw_st.lower()

    norm_label = (
        _STATUS_LABELS_BY_TOKEN.get(tok_lbl)
        or _STATUS_LABELS_BY_TOKEN.get(tok_st)
        or candidate
        or "Open"
    )
    if tok_lbl in CLOSED_ALERT_STATUS_TOKENS or tok_st in CLOSED_ALERT_STATUS_TOKENS:
        return norm_label, "closed", True
    if tok_lbl in IN_PROGRESS_ALERT_STATUS_TOKENS or tok_st in IN_PROGRESS_ALERT_STATUS_TOKENS:
        return norm_label, "in_progress", False
    return norm_label, "open", False


def _clean_assignee_token(val: Any) -> str:
    txt = str(val or "").strip()
    if txt.casefold() in _EMPTY_STATE_TOKENS:
        return ""
    return txt


def _infer_cached_source_kind(source: str, item: Mapping[str, Any]) -> str:
    if source == CACHE_SOURCE_ES:
        return "splunk_es"
    if source == CACHE_SOURCE_RF:
        return "rf_alert"
    if source == CACHE_SOURCE_RF_PLAYBOOK:
        return "rf_playbook"
    if source == CACHE_SOURCE_S1:
        if str(item.get("recordType") or "").strip().lower() == "cloud_alert":
            return "s1_cloud_alert"
        if isinstance(item.get("alertInfo"), Mapping) and not isinstance(item.get("threatInfo"), Mapping):
            return "s1_cloud_alert"
        return "s1_threat"
    return str(source or "alert")


def build_cached_item_current_state(
    item: Mapping[str, Any],
    *,
    source: str,
    detail: Mapping[str, Any] | None = None,
    state_synced_at: float | None = None,
    notes_synced_at: float | None = None,
    prev_state: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute canonical current-state snapshot for a cached alert across all platforms."""

    from soclens.events.note_utils import extract_item_notes, summarize_notes

    iid = cached_item_id(item)
    inst_id = str(item.get("_instance_id") or "").strip() or "primary"
    source_kind = _infer_cached_source_kind(source, item)
    raw_val = item.get("raw")
    raw_sub: Mapping[str, Any] = raw_val if isinstance(raw_val, Mapping) else {}
    det_map: Mapping[str, Any] = detail if isinstance(detail, Mapping) else {}
    ti_val = item.get("threatInfo")
    r_ti_val = raw_sub.get("threatInfo")
    tinfo: Mapping[str, Any] = (
        ti_val
        if isinstance(ti_val, Mapping)
        else (r_ti_val if isinstance(r_ti_val, Mapping) else {})
    )
    ai_val = item.get("alertInfo")
    r_ai_val = raw_sub.get("alertInfo")
    ainfo: Mapping[str, Any] = (
        ai_val
        if isinstance(ai_val, Mapping)
        else (r_ai_val if isinstance(r_ai_val, Mapping) else {})
    )
    d_rev = det_map.get("review")
    i_rev = item.get("review")
    r_rev = raw_sub.get("review")
    rev: Mapping[str, Any] = (
        d_rev
        if isinstance(d_rev, Mapping)
        else (
            i_rev
            if isinstance(i_rev, Mapping)
            else (r_rev if isinstance(r_rev, Mapping) else {})
        )
    )
    d_ps = det_map.get("panel_status")
    i_ps = item.get("panel_status")
    r_ps = raw_sub.get("panel_status")
    pstat: Mapping[str, Any] = (
        d_ps
        if isinstance(d_ps, Mapping)
        else (
            i_ps
            if isinstance(i_ps, Mapping)
            else (r_ps if isinstance(r_ps, Mapping) else {})
        )
    )

    if source_kind in ("s1_threat", "s1_cloud_alert"):
        raw_status = str(
            tinfo.get("incidentStatus")
            or ainfo.get("incidentStatus")
            or item.get("incidentStatus")
            or item.get("status")
            or raw_sub.get("incidentStatus")
            or raw_sub.get("status")
            or ""
        ).strip()
        raw_status_label = str(item.get("status_label") or raw_status).strip()
        assignee = _clean_assignee_token(
            item.get("assignedTo") or item.get("assignee") or item.get("owner") or raw_sub.get("assignedTo")
        )
        verdict = str(
            tinfo.get("analystVerdict")
            or ainfo.get("analystVerdict")
            or item.get("analystVerdict")
            or item.get("verdict")
            or raw_sub.get("analystVerdict")
            or ""
        ).strip()
        priority = str(item.get("severity") or raw_sub.get("severity") or "").strip()
        mitigation = str(
            tinfo.get("mitigationStatus")
            or item.get("mitigationStatus")
            or raw_sub.get("mitigationStatus")
            or ""
        ).strip()
        updated_at = str(
            tinfo.get("updatedAt")
            or ainfo.get("updatedAt")
            or item.get("updatedAt")
            or tinfo.get("createdAt")
            or ainfo.get("createdAt")
            or ainfo.get("reportedAt")
            or item.get("createdAt")
            or ""
        ).strip()
    elif source_kind == "splunk_es":
        raw_status = str(item.get("status") or raw_sub.get("status") or "").strip()
        raw_status_label = str(
            item.get("status_label") or raw_sub.get("status_label") or raw_status
        ).strip()
        assignee = _clean_assignee_token(
            item.get("owner")
            or item.get("assignee")
            or raw_sub.get("owner")
            or raw_sub.get("assignee")
        )
        verdict = str(
            item.get("disposition_label")
            or item.get("disposition")
            or raw_sub.get("disposition")
            or ""
        ).strip()
        priority = str(
            item.get("urgency")
            or item.get("priority")
            or item.get("severity")
            or raw_sub.get("urgency")
            or ""
        ).strip()
        mitigation = ""
        updated_at = str(
            item.get("update_time")
            or item.get("updated_at")
            or raw_sub.get("update_time")
            or item.get("_time")
            or item.get("time")
            or item.get("timestamp")
            or ""
        ).strip()
    elif source_kind == "rf_alert":
        raw_status = str(
            item.get("status")
            or item.get("review_status")
            or rev.get("statusInPortal")
            or rev.get("status_in_portal")
            or rev.get("status")
            or ""
        ).strip()
        raw_status_label = raw_status
        assignee = _clean_assignee_token(item.get("assignee") or rev.get("assignee"))
        verdict = ""
        priority = str(item.get("priority") or rev.get("priority") or item.get("severity") or "").strip()
        mitigation = ""
        d_log = det_map.get("log")
        det_log: Mapping[str, Any] = d_log if isinstance(d_log, Mapping) else {}
        updated_at = str(
            item.get("status_date")
            or det_log.get("status_date")
            or item.get("triggered")
            or det_log.get("triggered")
            or ""
        ).strip()
    else:  # rf_playbook
        raw_status = str(item.get("status") or pstat.get("status") or raw_sub.get("status") or "").strip()
        raw_status_label = raw_status
        assignee = _clean_assignee_token(
            item.get("assignee")
            or pstat.get("assignee_name")
            or pstat.get("assignee")
            or pstat.get("owner_name")
            or item.get("owner_name")
            or item.get("owner")
        )
        verdict = ""
        priority = str(item.get("priority") or pstat.get("priority") or item.get("severity") or "").strip()
        mitigation = ""
        updated_at = str(
            item.get("updated")
            or pstat.get("updated")
            or item.get("created")
            or raw_sub.get("created")
            or ""
        ).strip()

    norm_status_label, lifecycle_state, is_closed = classify_alert_lifecycle(
        raw_status, raw_status_label
    )
    notes = extract_item_notes(
        item,
        source_kind=source_kind,  # type: ignore[arg-type]
        cached_detail=det_map or None,
    )
    notes_count, latest_note = summarize_notes(notes)
    has_nonempty_notes = bool(notes_count > 0)
    if not has_nonempty_notes and not isinstance(item.get("notes"), list):
        try:
            notes_count = max(notes_count, int(item.get("notes_count") or 0))
            has_nonempty_notes = notes_count > 0
        except (TypeError, ValueError):
            pass
    if not latest_note and not isinstance(item.get("notes"), list):
        latest_note = str(item.get("latest_note") or "").strip()
    try:
        raw_es_note_cnt = int(item.get("note_count") or raw_sub.get("note_count") or 0)
    except (TypeError, ValueError):
        raw_es_note_cnt = 0
    note_exists = bool(
        notes_count > 0
        or item.get("noteExists")
        or tinfo.get("noteExists")
        or item.get("has_notes")
        or raw_sub.get("has_notes")
        or raw_es_note_cnt > 0
    )
    prev_map = prev_state if isinstance(prev_state, Mapping) else {}
    eff_state_synced_at = (
        float(state_synced_at)
        if state_synced_at is not None
        else (float(prev_map["state_synced_at"]) if prev_map.get("state_synced_at") else None)
    )
    eff_notes_synced_at = (
        float(notes_synced_at)
        if notes_synced_at is not None
        else (float(prev_map["notes_synced_at"]) if prev_map.get("notes_synced_at") else None)
    )
    notes_hydrated = bool(
        eff_notes_synced_at is not None
        or prev_map.get("notes_hydrated")
        or (det_map and not det_map.get("_stale"))
        or item.get("_detail_loaded")
        or notes_count > 0
    )

    sig_payload = {
        "source_kind": source_kind,
        "item_id": iid,
        "instance_id": inst_id,
        "status": raw_status,
        "status_label": norm_status_label,
        "is_closed": is_closed,
        "assignee": assignee,
        "verdict": verdict,
        "priority": priority,
        "mitigation_status": mitigation,
        "updated_at": updated_at,
        "notes_count": notes_count,
        "latest_note": latest_note,
        "note_exists": note_exists,
        "notes": [
            (
                str(n.get("id") or ""),
                str(n.get("author") or ""),
                str(n.get("created_at") or ""),
                str(n.get("text") or ""),
            )
            for n in notes
        ],
    }
    signature = hashlib.sha256(
        json.dumps(sig_payload, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    ).hexdigest()[:24]

    out: dict[str, Any] = {
        "item_id": iid,
        "instance_id": inst_id,
        "source": source,
        "source_kind": source_kind,
        "status": raw_status,
        "status_label": norm_status_label,
        "lifecycle_state": lifecycle_state,
        "is_closed": is_closed,
        "assignee": assignee,
        "verdict": verdict,
        "priority": priority,
        "mitigation_status": mitigation,
        "updated_at": updated_at,
        "notes_count": notes_count,
        "latest_note": latest_note,
        "note_exists": note_exists,
        "notes_hydrated": notes_hydrated,
        "signature": signature,
    }
    if eff_state_synced_at is not None:
        out["state_synced_at"] = eff_state_synced_at
    if eff_notes_synced_at is not None:
        out["notes_synced_at"] = eff_notes_synced_at
    return out


def build_source_item_states(
    source: str,
    items: Sequence[Mapping[str, Any]],
    *,
    details: Mapping[str, Any] | None = None,
    prev_states: Mapping[str, Any] | None = None,
    state_synced_at: float | None = None,
    notes_synced_at: float | None = None,
    notes_synced_ids: set[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Build current-state snapshot map for every item in a cached source entry."""
    det_map = details if isinstance(details, Mapping) else {}
    prev_map = prev_states if isinstance(prev_states, Mapping) else {}
    states: dict[str, dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, Mapping):
            continue
        iid = cached_item_id(item)
        if not iid:
            continue
        inst_id = str(item.get("_instance_id") or "").strip() or "primary"
        skey = item_state_key(iid, inst_id)
        item_det = det_map.get(iid)
        prev_st = prev_map.get(skey) or prev_map.get(iid)
        note_ts: float | None = None
        if notes_synced_at is not None and (notes_synced_ids is None or iid in notes_synced_ids or skey in notes_synced_ids):
            note_ts = notes_synced_at
        elif notes_synced_ids is not None and (iid in notes_synced_ids or skey in notes_synced_ids):
            note_ts = state_synced_at if state_synced_at is not None else time.time()
        states[skey] = build_cached_item_current_state(
            item,
            source=source,
            detail=item_det if isinstance(item_det, Mapping) else None,
            state_synced_at=state_synced_at,
            notes_synced_at=note_ts,
            prev_state=prev_st if isinstance(prev_st, Mapping) else None,
        )
    return states


def reconcile_details_with_items(
    details: Mapping[str, Any] | None,
    items: Sequence[Mapping[str, Any]],
    *,
    source: str,
    prev_states: Mapping[str, Any] | None = None,
    authoritative_note_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Ensure cached ``meta['details']`` stays aligned with refreshed item state and notes."""
    out = dict(details) if isinstance(details, Mapping) else {}
    if not out:
        return out
    prev_map = prev_states if isinstance(prev_states, Mapping) else {}
    auth_ids = authoritative_note_ids or set()
    for item in items:
        if not isinstance(item, Mapping):
            continue
        iid = cached_item_id(item)
        if not iid or iid not in out:
            continue
        cur_det = out.get(iid)
        if not isinstance(cur_det, Mapping):
            out.pop(iid, None)
            continue
        skey = item_state_key(iid, str(item.get("_instance_id") or "").strip())
        prev_st = prev_map.get(skey) or prev_map.get(iid)
        is_auth_notes = iid in auth_ids or skey in auth_ids
        if source in (CACHE_SOURCE_S1, CACHE_SOURCE_ES):
            if is_auth_notes:
                det_copy = dict(cur_det)
                det_copy["notes"] = list(item.get("notes") or [])
                det_copy.pop("_stale", None)
                out[iid] = det_copy
                continue
            new_st = build_cached_item_current_state(item, source=source, detail=None)
            prev_note_sig = (
                (
                    prev_st.get("notes_count"),
                    prev_st.get("latest_note"),
                    prev_st.get("note_exists"),
                    prev_st.get("updated_at"),
                )
                if isinstance(prev_st, Mapping)
                else None
            )
            cur_note_sig = (
                new_st.get("notes_count"),
                new_st.get("latest_note"),
                new_st.get("note_exists"),
                new_st.get("updated_at"),
            )
            if prev_note_sig is not None and prev_note_sig != cur_note_sig:
                out.pop(iid, None)
    return out
