"""Open Cybersecurity Schema Framework (OCSF v1.3.0) log normalization helpers."""

from __future__ import annotations

import time as _time
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from soclens import __version__
from soclens.agent.audit import redact_sensitive_data

OCSF_SCHEMA_VERSION = "1.3.0"

OCSF_CATEGORY_NAMES: dict[int, str] = {
    1: "System Activity",
    2: "Findings",
    3: "Identity & Access Management",
    4: "Network Activity",
    6: "Application Activity",
}

OCSF_CLASS_NAMES: dict[int, tuple[int, str]] = {
    3002: (3, "Authentication"),
    6001: (6, "Web Resources Activity"),
    6002: (6, "Application Lifecycle"),
    6003: (6, "API Activity"),
}

OCSF_SEVERITY_LABELS: dict[int, str] = {
    0: "Unknown",
    1: "Informational",
    2: "Low",
    3: "Medium",
    4: "High",
    5: "Critical",
    6: "Fatal",
}

OCSF_STATUS_LABELS: dict[int, str] = {
    0: "Unknown",
    1: "Success",
    2: "Failure",
    99: "Other",
}

_API_ACTIVITY_NAMES: dict[int, str] = {
    0: "Unknown",
    1: "Create",
    2: "Read",
    3: "Update",
    4: "Delete",
    99: "Other",
}

_LIFECYCLE_ACTIVITY_NAMES: dict[int, str] = {
    0: "Unknown",
    1: "Start",
    2: "Stop",
    99: "Other",
}

_AUTH_ACTIVITY_NAMES: dict[int, str] = {
    0: "Unknown",
    1: "Logon",
    2: "Logoff",
    99: "Other",
}


def parse_timestamp_ms(ts: Any, *, fallback_ms: int | None = None) -> int:
    """Parse an ISO-8601 timestamp string or datetime into UTC epoch milliseconds."""
    if isinstance(ts, datetime):
        dt = ts if ts.tzinfo is not None else ts.replace(tzinfo=UTC)
        return int(dt.timestamp() * 1000)
    if isinstance(ts, (int, float)) and not isinstance(ts, bool):
        val = float(ts)
        return int(val * 1000) if val < 1e12 else int(val)
    if isinstance(ts, str):
        raw = ts.strip()
        if raw:
            norm = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
            try:
                dt = datetime.fromisoformat(norm)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=UTC)
                return int(dt.timestamp() * 1000)
            except ValueError:
                pass
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
                try:
                    dt = datetime.strptime(raw[:26], fmt).replace(tzinfo=UTC)
                    return int(dt.timestamp() * 1000)
                except ValueError:
                    continue
    return fallback_ms if fallback_ms is not None else int(_time.time() * 1000)


def _severity_from_level(level: str, *, blocked: bool = False) -> tuple[int, str]:
    if blocked:
        return 4, OCSF_SEVERITY_LABELS[4]
    u = str(level or "INFO").strip().upper()
    if u in ("FATAL",):
        return 6, OCSF_SEVERITY_LABELS[6]
    if u in ("CRITICAL",):
        return 5, OCSF_SEVERITY_LABELS[5]
    if u in ("ERROR", "ERR"):
        return 4, OCSF_SEVERITY_LABELS[4]
    if u in ("WARNING", "WARN"):
        return 3, OCSF_SEVERITY_LABELS[3]
    if u in ("LOW",):
        return 2, OCSF_SEVERITY_LABELS[2]
    return 1, OCSF_SEVERITY_LABELS[1]


def _activity_name_for_class(class_uid: int, activity_id: int) -> str:
    if class_uid == 3002:
        return _AUTH_ACTIVITY_NAMES.get(activity_id, "Other")
    if class_uid == 6002:
        return _LIFECYCLE_ACTIVITY_NAMES.get(activity_id, "Other")
    return _API_ACTIVITY_NAMES.get(activity_id, "Other")


def _infer_api_activity_id(action_hint: str, method: str = "") -> int:
    m = method.strip().upper()
    if m == "DELETE":
        return 4
    if m in ("PUT", "PATCH"):
        return 3
    if m == "POST":
        low = action_hint.lower()
        if any(k in low for k in ("delete", "remove", "clear")):
            return 4
        if any(k in low for k in ("update", "edit", "approve", "pin", "close", "policy", "kill", "lock", "unlock", "rollback")):
            return 3
        if any(k in low for k in ("search", "lookup", "query", "simulate", "preview", "scan", "test", "research", "chat", "investigate")):
            return 2
        return 1
    if m == "GET":
        return 2
    low = action_hint.lower()
    if any(k in low for k in ("delete", "remove", "clear")):
        return 4
    if any(k in low for k in ("policy_change", "update", "edit", "approve", "pin", "close", "rollback")):
        return 3
    if any(k in low for k in ("prompt", "llm_response", "tool_call", "tool_result", "read", "query", "lookup", "search")):
        return 2
    if any(k in low for k in ("create", "learn", "add")):
        return 1
    return 99


def _build_metadata(
    *,
    uid: str,
    feature_name: str,
    original_time: str,
    correlation_uid: str = "",
    logged_time_ms: int | None = None,
    version: str | None = None,
) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "version": OCSF_SCHEMA_VERSION,
        "product": {
            "name": "SOCLens",
            "vendor_name": "SOCLens",
            "version": str(version or __version__),
            "feature": {"name": feature_name},
        },
        "uid": uid,
        "original_time": original_time,
        "logged_time": logged_time_ms if logged_time_ms is not None else int(_time.time() * 1000),
    }
    if correlation_uid:
        meta["correlation_uid"] = correlation_uid
    return meta


def _build_actor(
    *,
    analyst_id: str = "",
    session_uid: str = "",
) -> dict[str, Any]:
    user_uid = analyst_id.strip() or "local-analyst"
    actor: dict[str, Any] = {
        "app_name": "SOCLens",
        "user": {
            "uid": user_uid,
            "name": user_uid,
        },
    }
    if session_uid:
        actor["session"] = {"uid": session_uid}
    return actor


def _build_device(workstation_id: str = "") -> dict[str, Any] | None:
    ws = workstation_id.strip()
    if not ws:
        return None
    return {"uid": ws, "hostname": ws}


def _classify_audit_event(
    event_type: str,
    *,
    tool_name: str = "",
    mode: str = "",
    payload: Mapping[str, Any] | None = None,
) -> tuple[int, int]:
    """Return ``(class_uid, activity_id)`` for an ``AuditEntry``."""
    ev = str(event_type or "").strip().lower()
    p = payload if isinstance(payload, Mapping) else {}
    method = str(p.get("method") or "")

    if ev == "auth_event":
        hint = f"{tool_name} {p.get('action', '')}".lower()
        if "lock" in hint and "unlock" not in hint:
            return 3002, 2  # Authentication: Logoff
        if any(k in hint for k in ("exchange", "login", "unlock", "session")):
            return 3002, 1  # Authentication: Logon
        return 3002, 99

    if ev in ("ui_click", "ui_navigation", "ui_filter", "ui_error"):
        if ev == "ui_navigation":
            return 6001, 2  # Web Resources Activity: Read
        if ev == "ui_filter":
            return 6001, 3  # Web Resources Activity: Update
        return 6001, 99  # Web Resources Activity: Other

    if ev == "ui_action":
        return 6003, _infer_api_activity_id(tool_name or str(p.get("action") or ""), method)

    if ev in ("policy_change",):
        return 6003, 3
    if ev in ("prompt", "llm_response", "tool_call", "tool_result"):
        return 6003, 2
    if ev in ("permission_check", "decision", "blocked_action", "error"):
        return 6003, 99
    return 6003, _infer_api_activity_id(tool_name or ev, method)


def audit_entry_to_ocsf(entry: Any, *, version: str | None = None) -> dict[str, Any]:
    """Convert an ``AuditEntry`` (or dict) into an OCSF v1.3.0 event dictionary."""
    ed = entry.to_dict(include_ocsf=False) if hasattr(entry, "to_dict") else dict(entry)
    entry_id = str(ed.get("entry_id") or "")
    timestamp = str(ed.get("timestamp") or "")
    run_id = str(ed.get("run_id") or "")
    event_key = str(redact_sensitive_data(ed.get("event_key") or ""))
    provider = str(redact_sensitive_data(ed.get("provider") or "soclens"))
    mode = str(ed.get("mode") or "")
    event_type = str(ed.get("event_type") or "ui_action")
    tool_name = str(redact_sensitive_data(ed.get("tool_name") or ""))
    allowed = ed.get("allowed")
    reason = str(redact_sensitive_data(ed.get("reason") or ""))
    raw_payload = ed.get("payload")
    payload: Mapping[Any, Any] = raw_payload if isinstance(raw_payload, Mapping) else {}
    analyst_id = str(redact_sensitive_data(ed.get("analyst_id") or ""))
    workstation_id = str(redact_sensitive_data(ed.get("workstation_id") or ""))

    is_ui = event_type.startswith("ui_") or event_type == "auth_event"
    feature_name = "UI_AUDIT" if is_ui else "AI_AUDIT"

    class_uid, activity_id = _classify_audit_event(
        event_type,
        tool_name=tool_name,
        mode=mode,
        payload=payload,
    )
    category_uid, class_name = OCSF_CLASS_NAMES[class_uid]
    category_name = OCSF_CATEGORY_NAMES[category_uid]
    activity_name = _activity_name_for_class(class_uid, activity_id)
    type_uid = class_uid * 100 + activity_id
    type_name = f"{class_name}: {activity_name}"

    blocked = allowed is False or event_type == "blocked_action"
    if blocked:
        severity_id, severity = 4, OCSF_SEVERITY_LABELS[4]
    elif event_type in ("error", "ui_error"):
        severity_id, severity = 4, OCSF_SEVERITY_LABELS[4]
    elif event_type == "policy_change":
        severity_id, severity = 2, OCSF_SEVERITY_LABELS[2]
    else:
        severity_id, severity = 1, OCSF_SEVERITY_LABELS[1]

    if allowed is False or event_type in ("blocked_action", "error", "ui_error"):
        status_id, status = 2, OCSF_STATUS_LABELS[2]
    elif allowed is True or event_type in (
        "prompt",
        "llm_response",
        "tool_call",
        "tool_result",
        "decision",
        "policy_change",
        "ui_click",
        "ui_navigation",
        "ui_filter",
        "ui_action",
        "auth_event",
    ):
        status_id, status = 1, OCSF_STATUS_LABELS[1]
    else:
        status_id, status = 0, OCSF_STATUS_LABELS[0]

    time_ms = parse_timestamp_ms(timestamp)
    corr_uid = run_id or event_key

    ocsf: dict[str, Any] = {
        "time": time_ms,
        "timezone_offset": 0,
        "category_uid": category_uid,
        "category_name": category_name,
        "class_uid": class_uid,
        "class_name": class_name,
        "activity_id": activity_id,
        "activity_name": activity_name,
        "type_uid": type_uid,
        "type_name": type_name,
        "severity_id": severity_id,
        "severity": severity,
        "status_id": status_id,
        "status": status,
        "status_detail": reason or event_type,
        "message": reason or tool_name or event_type,
        "metadata": _build_metadata(
            uid=entry_id,
            feature_name=feature_name,
            original_time=timestamp,
            correlation_uid=corr_uid,
            logged_time_ms=time_ms,
            version=version,
        ),
        "actor": _build_actor(analyst_id=analyst_id, session_uid=run_id),
    }

    device = _build_device(workstation_id)
    if device is not None:
        ocsf["device"] = device

    if class_uid == 6003:
        api_obj: dict[str, Any] = {
            "operation": tool_name or event_type,
            "service": {"name": provider or "soclens"},
        }
        if run_id:
            api_obj["request"] = {"uid": run_id}
        resp_obj: dict[str, Any] = {}
        if isinstance(payload.get("status_code"), int):
            resp_obj["code"] = int(payload["status_code"])
        if reason:
            resp_obj["message"] = reason
        if resp_obj:
            api_obj["response"] = resp_obj
        ocsf["api"] = api_obj

        if payload.get("method") or payload.get("path"):
            ocsf["http_request"] = {
                "http_method": str(payload.get("method") or "POST"),
                "url": {"path": str(payload.get("path") or "/")},
            }
        if isinstance(payload.get("status_code"), int):
            http_resp: dict[str, Any] = {"code": int(payload["status_code"])}
            if isinstance(payload.get("duration_ms"), (int, float)):
                http_resp["latency"] = int(round(float(payload["duration_ms"])))
            ocsf["http_response"] = http_resp

    elif class_uid == 6001:
        res_item: dict[str, Any] = {
            "name": str(payload.get("element_id") or payload.get("view") or tool_name or event_type),
            "type": event_type,
        }
        if event_key:
            res_item["uid"] = event_key
        if payload.get("view"):
            res_item["url_string"] = f"soclens://ui/{payload['view']}"
        ocsf["web_resources"] = [res_item]

    elif class_uid == 3002:
        ocsf["auth_protocol"] = str(payload.get("auth_protocol") or "Session/CSRF")
        ocsf["is_cleartext"] = False

    unmapped: dict[str, Any] = {
        "event_type": event_type,
        "mode": mode,
        "event_key": event_key,
        "provider": provider,
        "tool_name": tool_name,
        "allowed": allowed,
    }
    if payload:
        unmapped["payload"] = dict(payload)
    ocsf["unmapped"] = redact_sensitive_data(unmapped)
    return ocsf


def runtime_log_to_ocsf(
    entry: Any,
    *,
    idx: int = 0,
    version: str | None = None,
) -> dict[str, Any]:
    """Convert an ``AppLogStore`` ``LogEntry`` into an OCSF v1.3.0 Application Lifecycle event."""
    ts_iso = entry.created_utc.isoformat() if getattr(entry, "created_utc", None) else str(getattr(entry, "timestamp", "") or "")
    lvl = str(getattr(entry, "level", "INFO") or "INFO").upper()
    source = str(getattr(entry, "source", "app") or "app")
    logger_name = str(getattr(entry, "logger_name", "soclens") or "soclens")
    message = str(getattr(entry, "message", "") or "")

    class_uid = 6002
    category_uid, class_name = OCSF_CLASS_NAMES[class_uid]
    category_name = OCSF_CATEGORY_NAMES[category_uid]

    msg_low = message.lower()
    if "started" in msg_low or "startup" in msg_low or "boot" in msg_low:
        activity_id = 1
    elif "shutdown" in msg_low or "stopped" in msg_low or "stopping" in msg_low:
        activity_id = 2
    else:
        activity_id = 99
    activity_name = _activity_name_for_class(class_uid, activity_id)
    type_uid = class_uid * 100 + activity_id

    severity_id, severity = _severity_from_level(lvl)
    status_id = 2 if lvl in ("ERROR", "CRITICAL") else 1
    status = OCSF_STATUS_LABELS[status_id]
    time_ms = parse_timestamp_ms(getattr(entry, "created_utc", None) or ts_iso)
    uid = f"rt-{idx}-{getattr(entry, 'timestamp', '')}"

    raw_ctx = getattr(entry, "context", None)
    ctx_dict = dict(raw_ctx) if isinstance(raw_ctx, dict) else {}
    unmapped_obj: dict[str, Any] = {
        "source": source,
        "logger_name": logger_name,
        "level": lvl,
    }
    if ctx_dict:
        unmapped_obj["context"] = ctx_dict

    return {
        "time": time_ms,
        "timezone_offset": 0,
        "category_uid": category_uid,
        "category_name": category_name,
        "class_uid": class_uid,
        "class_name": class_name,
        "activity_id": activity_id,
        "activity_name": activity_name,
        "type_uid": type_uid,
        "type_name": f"{class_name}: {activity_name}",
        "severity_id": severity_id,
        "severity": severity,
        "status_id": status_id,
        "status": status,
        "message": str(redact_sensitive_data(message)),
        "app": {
            "name": "SOCLens",
            "version": str(version or __version__),
            "module": logger_name,
        },
        "metadata": _build_metadata(
            uid=uid,
            feature_name="APP_RUNTIME",
            original_time=ts_iso,
            logged_time_ms=time_ms,
            version=version,
        ),
        "unmapped": redact_sensitive_data(unmapped_obj),
    }


def api_error_to_ocsf(record: Mapping[str, Any], *, version: str | None = None) -> dict[str, Any]:
    """Convert an ``API_ERROR`` forensic record into an OCSF v1.3.0 API Activity event."""
    rec_id = str(record.get("id") or "")
    timestamp = str(record.get("timestamp") or "")
    lvl = str(record.get("level") or "ERROR").upper()
    event_type = str(record.get("event_type") or "api_error")
    service = str(record.get("service") or "api_access")
    module = str(record.get("module") or "")
    summary = str(record.get("summary") or "")
    raw_detail = record.get("detail")
    detail: Mapping[Any, Any] = raw_detail if isinstance(raw_detail, Mapping) else {}
    blocked = bool(record.get("blocked"))

    class_uid = 6003
    activity_id = _infer_api_activity_id(event_type, str(detail.get("method") or ""))
    category_uid, class_name = OCSF_CLASS_NAMES[class_uid]
    category_name = OCSF_CATEGORY_NAMES[category_uid]
    activity_name = _activity_name_for_class(class_uid, activity_id)
    type_uid = class_uid * 100 + activity_id

    severity_id, severity = _severity_from_level(lvl, blocked=blocked)
    sc = detail.get("status_code")
    is_failure = blocked or lvl in ("ERROR", "CRITICAL", "WARNING") or (isinstance(sc, int) and sc >= 400)
    status_id = 2 if is_failure else 1
    status = OCSF_STATUS_LABELS[status_id]
    time_ms = parse_timestamp_ms(timestamp)

    api_obj: dict[str, Any] = {
        "operation": module or event_type,
        "service": {"name": service},
    }
    resp_obj: dict[str, Any] = {}
    if isinstance(sc, int):
        resp_obj["code"] = sc
    if summary:
        resp_obj["message"] = summary
    if resp_obj:
        api_obj["response"] = resp_obj

    return {
        "time": time_ms,
        "timezone_offset": 0,
        "category_uid": category_uid,
        "category_name": category_name,
        "class_uid": class_uid,
        "class_name": class_name,
        "activity_id": activity_id,
        "activity_name": activity_name,
        "type_uid": type_uid,
        "type_name": f"{class_name}: {activity_name}",
        "severity_id": severity_id,
        "severity": severity,
        "status_id": status_id,
        "status": status,
        "status_detail": summary,
        "message": summary or event_type,
        "api": api_obj,
        "metadata": _build_metadata(
            uid=rec_id,
            feature_name="API_ERROR",
            original_time=timestamp,
            correlation_uid=str(record.get("trace_id") or ""),
            logged_time_ms=time_ms,
            version=version,
        ),
        "unmapped": redact_sensitive_data(dict(detail)),
    }


def http_wire_to_ocsf(item: Mapping[str, Any], *, version: str | None = None) -> dict[str, Any]:
    """Convert an ``HTTP_WIRE`` ring-buffer entry into an OCSF v1.3.0 API Activity event."""
    rec_id = str(item.get("id") or "")
    timestamp = str(item.get("timestamp") or "")
    service = str(item.get("service") or "http")
    method = str(item.get("method") or "GET").upper()
    path = str(item.get("path") or "/")
    sc = item.get("status_code")
    duration_ms = item.get("duration_ms")
    err_txt = str(item.get("error") or "")

    is_err = bool(err_txt) or (isinstance(sc, int) and sc >= 400)
    blocked = sc in (401, 403)
    lvl = "ERROR" if is_err else "INFO"

    class_uid = 6003
    activity_id = _infer_api_activity_id(path, method)
    category_uid, class_name = OCSF_CLASS_NAMES[class_uid]
    category_name = OCSF_CATEGORY_NAMES[category_uid]
    activity_name = _activity_name_for_class(class_uid, activity_id)
    type_uid = class_uid * 100 + activity_id

    severity_id, severity = _severity_from_level(lvl, blocked=blocked)
    status_id = 2 if is_err else 1
    status = OCSF_STATUS_LABELS[status_id]
    time_ms = parse_timestamp_ms(timestamp)
    summary = f"{method} {path} -> {sc if sc is not None else 'ERR'}"

    http_resp: dict[str, Any] = {}
    if isinstance(sc, int):
        http_resp["code"] = sc
    if isinstance(duration_ms, (int, float)):
        http_resp["latency"] = int(round(float(duration_ms)))
    if err_txt:
        http_resp["message"] = err_txt

    api_obj: dict[str, Any] = {
        "operation": f"{method} {path}",
        "service": {"name": service},
    }
    if http_resp:
        api_obj["response"] = http_resp

    return {
        "time": time_ms,
        "timezone_offset": 0,
        "category_uid": category_uid,
        "category_name": category_name,
        "class_uid": class_uid,
        "class_name": class_name,
        "activity_id": activity_id,
        "activity_name": activity_name,
        "type_uid": type_uid,
        "type_name": f"{class_name}: {activity_name}",
        "severity_id": severity_id,
        "severity": severity,
        "status_id": status_id,
        "status": status,
        "status_detail": err_txt or summary,
        "message": summary,
        "api": api_obj,
        "http_request": {
            "http_method": method,
            "url": {"path": path},
        },
        "http_response": http_resp,
        "metadata": _build_metadata(
            uid=rec_id,
            feature_name="HTTP_WIRE",
            original_time=timestamp,
            logged_time_ms=time_ms,
            version=version,
        ),
        "unmapped": redact_sensitive_data(
            {
                "request_preview": item.get("request_preview"),
                "response_preview": item.get("response_preview"),
                "error": err_txt,
            }
        ),
    }


__all__ = [
    "OCSF_CATEGORY_NAMES",
    "OCSF_CLASS_NAMES",
    "OCSF_SCHEMA_VERSION",
    "OCSF_SEVERITY_LABELS",
    "OCSF_STATUS_LABELS",
    "api_error_to_ocsf",
    "audit_entry_to_ocsf",
    "http_wire_to_ocsf",
    "parse_timestamp_ms",
    "runtime_log_to_ocsf",
]
