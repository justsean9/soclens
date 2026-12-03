"""Forensic log aggregation and OCSF v1.3.0 export helpers for SOCLens Web API."""

from __future__ import annotations

import json
from typing import Any

from soclens.agent.audit import UI_AUDIT_EVENT_TYPES
from soclens.events.ocsf import api_error_to_ocsf, http_wire_to_ocsf, runtime_log_to_ocsf
from soclens.web.security import redact_web_payload
from soclens.web.state import WebRuntimeState

ALL_FORENSIC_STREAMS: frozenset[str] = frozenset(
    {"AI_AUDIT", "UI_AUDIT", "APP_RUNTIME", "API_ERROR", "HTTP_WIRE"}
)

_RF_CAP_KEYS: frozenset[str] = frozenset(
    {
        "recorded_future",
        "watchlists",
        "alerts_v3",
        "playbook_alerts",
        "cases",
        "v2_company",
        "collective_insights",
        "risk_history",
        "identity",
        "malware_intel",
        "detection_rules",
        "analyst_notes",
        "links",
        "threat_maps",
        "soar_v3",
        "ato",
        "fusion",
        "taxii2",
        "riskrecon",
        "asi",
        "sandbox_v0",
        "pfi",
    }
)


def attach_ocsf_fields(record: dict[str, Any], ocsf_ev: dict[str, Any]) -> dict[str, Any]:
    """Attach canonical OCSF v1.3.0 fields onto a forensic record without clobbering UI keys."""
    for key in (
        "time",
        "timezone_offset",
        "category_uid",
        "category_name",
        "class_uid",
        "class_name",
        "activity_id",
        "activity_name",
        "type_uid",
        "type_name",
        "severity_id",
        "severity",
        "status_id",
        "status",
        "metadata",
        "actor",
    ):
        if key in ocsf_ev:
            record[key] = ocsf_ev[key]
    record["ocsf"] = ocsf_ev
    return record


def collect_forensic_logs(
    runtime: WebRuntimeState,
    *,
    selected_streams: set[str],
    level_filter: str,
    service_filter: str,
    q_filter: str,
    blocked_only: bool,
    limit: int,
) -> dict[str, Any]:
    """Collect, filter, and redact unified forensic logs across all selected streams."""
    records: list[dict[str, Any]] = []
    stream_counts: dict[str, int] = {s: 0 for s in sorted(ALL_FORENSIC_STREAMS)}

    if "AI_AUDIT" in selected_streams:
        try:
            audit_entries = runtime.ai_audit_store.query(
                exclude_event_types=UI_AUDIT_EVENT_TYPES,
                blocked_only=blocked_only,
                limit=limit,
            )
        except Exception:
            audit_entries = []
        for idx, entry in enumerate(audit_entries):
            ed = entry.to_dict(include_ocsf=False) if hasattr(entry, "to_dict") else {}
            ocsf_ev = entry.to_ocsf() if hasattr(entry, "to_ocsf") else {}
            allowed = bool(ed.get("allowed", True))
            ev_type = str(ed.get("event_type") or "ai_audit")
            lvl = "WARNING" if not allowed else ("ERROR" if "error" in ev_type.lower() else "INFO")
            records.append(
                attach_ocsf_fields(
                    {
                        "id": str(ed.get("entry_id") or ed.get("id") or f"audit-{idx}"),
                        "timestamp": str(ed.get("timestamp") or ""),
                        "stream": "AI_AUDIT",
                        "level": lvl,
                        "event_type": ev_type,
                        "service": str(ed.get("provider") or "ai_orchestrator"),
                        "module": str(ed.get("tool_name") or "ai_orchestrator"),
                        "run_id": str(ed.get("run_id") or ""),
                        "trace_id": str(ed.get("event_key") or ""),
                        "summary": str(ed.get("reason") or ed.get("tool_name") or ev_type),
                        "detail": ed,
                        "http_wire": None,
                        "blocked": not allowed,
                    },
                    ocsf_ev,
                )
            )

    if "UI_AUDIT" in selected_streams:
        try:
            ui_entries = runtime.ai_audit_store.query(
                event_types=UI_AUDIT_EVENT_TYPES,
                blocked_only=blocked_only,
                limit=limit,
            )
        except Exception:
            ui_entries = []
        for idx, entry in enumerate(ui_entries):
            ed = entry.to_dict(include_ocsf=False) if hasattr(entry, "to_dict") else {}
            ocsf_ev = entry.to_ocsf() if hasattr(entry, "to_ocsf") else {}
            allowed = bool(ed.get("allowed", True))
            ev_type = str(ed.get("event_type") or "ui_action")
            lvl = "WARNING" if not allowed else ("ERROR" if "error" in ev_type.lower() else "AUDIT")
            records.append(
                attach_ocsf_fields(
                    {
                        "id": str(ed.get("entry_id") or ed.get("id") or f"ui-{idx}"),
                        "timestamp": str(ed.get("timestamp") or ""),
                        "stream": "UI_AUDIT",
                        "level": lvl,
                        "event_type": ev_type,
                        "service": str(ed.get("provider") or "web_ui"),
                        "module": str(ed.get("tool_name") or "ui"),
                        "run_id": str(ed.get("run_id") or ""),
                        "trace_id": str(ed.get("event_key") or ""),
                        "summary": str(ed.get("reason") or ed.get("tool_name") or ev_type),
                        "detail": ed,
                        "http_wire": None,
                        "blocked": not allowed,
                    },
                    ocsf_ev,
                )
            )

    if "APP_RUNTIME" in selected_streams:
        for idx, log_entry in enumerate(runtime.log_store.snapshot()):
            ts = log_entry.created_utc.isoformat() if log_entry.created_utc else log_entry.timestamp
            lvl = str(log_entry.level or "INFO").upper()
            ocsf_ev = runtime_log_to_ocsf(log_entry, idx=idx)
            records.append(
                attach_ocsf_fields(
                    {
                        "id": f"rt-{idx}-{log_entry.timestamp}",
                        "timestamp": str(ts or ""),
                        "stream": "APP_RUNTIME",
                        "level": lvl,
                        "event_type": "runtime_log",
                        "service": str(log_entry.source or "app"),
                        "module": str(log_entry.logger_name or "soclens"),
                        "run_id": "",
                        "trace_id": "",
                        "summary": str(log_entry.message or ""),
                        "detail": {
                            "timestamp": log_entry.timestamp,
                            "source": log_entry.source,
                            "logger_name": log_entry.logger_name,
                            "message": log_entry.message,
                        },
                        "http_wire": None,
                        "blocked": False,
                    },
                    ocsf_ev,
                )
            )

    if "API_ERROR" in selected_streams:
        try:
            api_snap = runtime.api_access.snapshot()
        except Exception:
            api_snap = {}
        for cap_key, cap_info in api_snap.items():
            if not isinstance(cap_info, dict):
                continue
            cap_status = str(cap_info.get("status") or "").lower()
            status_code = cap_info.get("status_code")
            is_denied = cap_status == "denied" or status_code in (401, 403, 429)
            lvl = "ERROR" if status_code in (401, 403) else ("WARNING" if is_denied else "INFO")
            cap_low = str(cap_key or "").strip().lower()
            inferred_svc = "api_access"
            if cap_low == "sentinelone" or cap_low.startswith("s1_"):
                inferred_svc = "sentinelone"
            elif cap_low == "splunk_es" or cap_low.startswith("splunk_es_"):
                inferred_svc = "splunk_es"
            elif cap_low == "splunk" or cap_low.startswith("splunk_"):
                inferred_svc = "splunk"
            elif cap_low in _RF_CAP_KEYS:
                inferred_svc = "recorded_future"
            api_err_rec: dict[str, Any] = {
                "id": f"cap-{cap_key}",
                "timestamp": str(cap_info.get("updated_at") or cap_info.get("last_checked") or ""),
                "stream": "API_ERROR",
                "level": lvl,
                "event_type": f"api_access_{cap_status or 'info'}",
                "service": str(cap_info.get("service") or inferred_svc),
                "module": str(cap_key),
                "run_id": "",
                "trace_id": "",
                "summary": str(cap_info.get("reason") or cap_info.get("message") or f"{cap_key}: {cap_status}"),
                "detail": dict(cap_info),
                "http_wire": None,
                "blocked": is_denied,
            }
            records.append(attach_ocsf_fields(api_err_rec, api_error_to_ocsf(api_err_rec)))

        err_log_path = runtime.workspace_dir / "logs" / "rf_api_errors.jsonl"
        if err_log_path.is_file():
            try:
                lines = err_log_path.read_text(encoding="utf-8").splitlines()[-200:]
            except Exception:
                lines = []
            for idx, raw_line in enumerate(lines):
                if not raw_line.strip():
                    continue
                try:
                    err_obj = json.loads(raw_line)
                except ValueError:
                    continue
                if not isinstance(err_obj, dict):
                    continue
                sc = err_obj.get("status_code")
                rf_err_rec: dict[str, Any] = {
                    "id": f"rf-err-{idx}",
                    "timestamp": str(err_obj.get("timestamp") or err_obj.get("time") or ""),
                    "stream": "API_ERROR",
                    "level": "ERROR",
                    "event_type": "rf_api_error",
                    "service": "recorded_future",
                    "module": str(err_obj.get("endpoint") or "rf_client"),
                    "run_id": "",
                    "trace_id": str(err_obj.get("trace_id") or ""),
                    "summary": str(err_obj.get("error") or err_obj.get("message") or f"HTTP {sc}"),
                    "detail": err_obj,
                    "http_wire": None,
                    "blocked": sc in (401, 403),
                }
                records.append(attach_ocsf_fields(rf_err_rec, api_error_to_ocsf(rf_err_rec)))

    if "HTTP_WIRE" in selected_streams:
        for item in runtime.get_http_wire_entries(limit=500):
            sc = item.get("status_code")
            err_txt = str(item.get("error") or "")
            is_err = bool(err_txt) or (isinstance(sc, int) and sc >= 400)
            lvl = "ERROR" if is_err else "INFO"
            ocsf_ev = http_wire_to_ocsf(item)
            records.append(
                attach_ocsf_fields(
                    {
                        "id": str(item.get("id") or ""),
                        "timestamp": str(item.get("timestamp") or ""),
                        "stream": "HTTP_WIRE",
                        "level": lvl,
                        "event_type": "http_wire",
                        "service": str(item.get("service") or "http"),
                        "module": str(item.get("path") or "/"),
                        "run_id": "",
                        "trace_id": "",
                        "summary": f"{item.get('method', 'GET')} {item.get('path', '/')} -> {sc if sc is not None else 'ERR'}",
                        "detail": item,
                        "http_wire": item,
                        "blocked": sc in (401, 403),
                    },
                    ocsf_ev,
                )
            )

    filtered: list[dict[str, Any]] = []
    for rec in records:
        if level_filter != "ALL" and str(rec.get("level") or "").upper() != level_filter:
            continue
        if service_filter:
            svc = str(rec.get("service") or "").lower()
            mod = str(rec.get("module") or "").lower()
            if service_filter not in svc and service_filter not in mod:
                continue
        if blocked_only:
            is_blk = bool(rec.get("blocked")) or str(rec.get("level") or "").upper() in ("ERROR", "CRITICAL")
            if not is_blk:
                continue
        if q_filter:
            fast_fields = (
                str(rec.get("summary") or ""),
                str(rec.get("service") or ""),
                str(rec.get("module") or ""),
                str(rec.get("event_type") or ""),
                str(rec.get("run_id") or ""),
                str(rec.get("trace_id") or ""),
            )
            if not any(q_filter in f.lower() for f in fast_fields):
                detail_blob = json.dumps(rec.get("detail"), ensure_ascii=False, default=str).lower()
                if q_filter not in detail_blob:
                    continue
        st = str(rec.get("stream") or "")
        stream_counts[st] = stream_counts.get(st, 0) + 1
        filtered.append(rec)

    filtered.sort(key=lambda r: str(r.get("timestamp") or ""), reverse=True)
    sliced = filtered[:limit]
    rows_out: list[dict[str, Any]] = []
    for rec in sliced:
        if str(rec.get("stream") or "") == "APP_RUNTIME":
            rows_out.append(rec)
        else:
            red = redact_web_payload(rec)
            rows_out.append(dict(red) if isinstance(red, dict) else rec)
    return {
        "ok": True,
        "entries": rows_out,
        "count": len(rows_out),
        "total": len(filtered),
        "stream_counts": stream_counts,
    }


__all__ = ["ALL_FORENSIC_STREAMS", "attach_ocsf_fields", "collect_forensic_logs"]
