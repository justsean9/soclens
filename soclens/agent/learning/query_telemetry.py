"""Non-blocking connector query telemetry capture and SPL trait analysis."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from typing import Any

from soclens.agent.audit import redact_sensitive_data
from soclens.knowledge import extract_tenant_info, infer_concrete_index_from_spl

_LEADING_WILDCARD_RE = re.compile(r"(?:^|\s)\*[A-Za-z0-9_.-]+")


def analyze_spl_traits(spl: str) -> dict[str, Any]:
    """Inspect SPL for optimization traits without mutating or executing anything."""
    raw = str(spl or "").strip()
    low = raw.lower()
    inferred_idx = infer_concrete_index_from_spl(raw) or ""
    dm_match = re.search(r"datamodel[:=]([A-Za-z0-9_.-]+)", raw, re.IGNORECASE)
    target_scope = f"index={inferred_idx}" if inferred_idx else (f"datamodel={dm_match.group(1)}" if dm_match else "splunk_general")
    return {
        "uses_tstats": "| tstats" in low or low.lstrip().startswith("tstats "),
        "uses_datamodel": "datamodel" in low,
        "uses_term": "term(" in low,
        "has_leading_wildcard": bool(_LEADING_WILDCARD_RE.search(raw)),
        "has_wildcard_index": "index=*" in low.replace(" ", ""),
        "target_scope": target_scope,
    }


def infer_connector_from_tool(tool_name: str) -> str:
    low = str(tool_name or "").strip().lower()
    if low.startswith("splunk_es_"):
        return "splunk_es"
    if low.startswith("splunk_"):
        return "splunk"
    if low.startswith("s1_"):
        return "sentinelone"
    if low.startswith("rf_"):
        return "recorded_future"
    return ""


def record_tool_query_telemetry(
    storage: Any,
    *,
    run_id: str,
    event_key: str,
    tool_name: str,
    tool_args: Mapping[str, Any] | None,
    tool_output: Any,
    duration_ms: float,
    tenant_fields: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any] | None:
    """Record telemetry for Splunk, ES, SentinelOne, and Recorded Future tool calls."""
    if storage is None or not callable(getattr(storage, "record_query_telemetry", None)):
        return None
    connector = infer_connector_from_tool(tool_name)
    if not connector:
        return None

    args = dict(tool_args or {})
    out = tool_output if isinstance(tool_output, Mapping) else {}
    spl = str(args.get("spl") or "")
    traits = analyze_spl_traits(spl) if spl else {}
    target_scope = str(traits.get("target_scope") or args.get("site_id") or args.get("entity") or connector)

    _tf, tid = extract_tenant_info(
        f"{event_key}\n{spl}\n{args}",
        list(tenant_fields or ("tenant", "customer", "client", "fi", "org", "bunit")),
    )

    stats_raw = out.get("stats")
    stats: Mapping[str, Any] = stats_raw if isinstance(stats_raw, Mapping) else {}
    results = out.get("results") or out.get("notables") or out.get("findings") or out.get("threats") or out.get("agents") or out.get("alerts") or []
    res_cnt = int(out.get("result_count") or out.get("count") or (len(results) if isinstance(results, list) else 0))
    scan_cnt = int(out.get("scan_count") or stats.get("scanCount") or stats.get("scan_count") or 0)
    ev_cnt = int(out.get("event_count") or stats.get("eventCount") or stats.get("event_count") or res_cnt)
    ok = out.get("ok") is not False and str(out.get("status") or "").lower() != "error"
    err_msg = str(out.get("error") or "")
    timed_out = "timed out" in err_msg.lower() or "timeout" in err_msg.lower()
    err_code = "timeout" if timed_out else ("429" if "429" in err_msg else ("error" if not ok else ""))

    strategy = str(out.get("strategy") or args.get("execution_strategy") or ("tstats" if traits.get("uses_tstats") else "monolithic"))
    preview = str(redact_sensitive_data(spl or str(args), preserve_env_var_refs=True))[:1000]
    fp = hashlib.sha256(f"{connector}:{tool_name}:{target_scope}:{preview}".encode()).hexdigest()[:32]

    try:
        return storage.record_query_telemetry(
            {
                "run_id": run_id,
                "event_key": event_key,
                "connector": connector,
                "tool_name": tool_name,
                "target_scope": target_scope,
                "tenant_id": str(tid or ""),
                "query_fingerprint": fp,
                "strategy": strategy,
                "window_seconds": float(out.get("window_seconds") or 0.0),
                "slice_count": int(out.get("slice_count") or 1),
                "slice_seconds": float(out.get("slice_seconds") or args.get("slice_seconds") or 0.0),
                "duration_ms": float(duration_ms),
                "scan_count": scan_cnt,
                "event_count": ev_cnt,
                "result_count": res_cnt,
                "ok": ok,
                "timed_out": timed_out,
                "error_code": err_code,
                "query_preview": preview,
            }
        )
    except Exception:
        return None
