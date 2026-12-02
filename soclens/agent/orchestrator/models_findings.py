"""Result dataclasses and structured security finding extractors for ``SocAgentOrchestrator``."""

from __future__ import annotations

import inspect
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from soclens.agent.audit import redact_sensitive_data
from soclens.agent.policy import InvestigationMode


@dataclass
class InvestigationResult:
    """Structured outcome returned by ``SocAgentOrchestrator.investigate``."""

    run_id: str
    event_key: str
    mode: InvestigationMode
    provider: str
    model: str
    question: str
    answer_markdown: str
    tool_calls: list[dict[str, Any]]
    blocked_actions: list[dict[str, Any]]
    status: Literal["completed", "cancelled", "error"]
    error: str = ""
    timestamp: str = ""
    conversation_id: str | None = None
    conversation_token: str | None = None
    watermark: str | None = None
    matched_findings: list[dict[str, Any]] = field(default_factory=list)
    thinking_steps: list[str] = field(default_factory=list)


@dataclass
class ChatTurnResult:
    """Structured outcome returned by ``SocAgentOrchestrator.chat``."""

    run_id: str
    session_id: str
    provider: str
    model: str
    content: str
    tool_calls: list[dict[str, Any]]
    blocked_actions: list[dict[str, Any]]
    status: Literal["completed", "cancelled", "error"]
    error: str = ""
    timestamp: str = ""
    conversation_id: str | None = None
    conversation_token: str | None = None
    watermark: str | None = None
    done: bool = True
    matched_findings: list[dict[str, Any]] = field(default_factory=list)
    thinking_steps: list[str] = field(default_factory=list)


@dataclass
class _AgentLoopOutcome:
    """Internal shared result produced by ``SocAgentOrchestrator._run_agent_loop``."""

    run_id: str
    provider: str
    model: str
    answer_markdown: str
    tool_calls: list[dict[str, Any]]
    blocked_actions: list[dict[str, Any]]
    status: Literal["completed", "cancelled", "error"]
    error: str = ""
    timestamp: str = ""
    conversation_id: str | None = None
    conversation_token: str | None = None
    watermark: str | None = None
    done: bool = True
    matched_findings: list[dict[str, Any]] = field(default_factory=list)
    thinking_steps: list[str] = field(default_factory=list)


_MAX_MATCHED_FINDINGS: int = 50
_FINDING_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "local_search_alerts_history",
        "splunk_es_list_notables",
        "splunk_es_get_finding",
        "splunk_es_list_investigations",
        "s1_list_threats",
        "s1_list_cloud_alerts",
        "rf_search_alerts",
        "rf_get_alert",
        "rf_search_playbook_alerts",
        "rf_get_playbook_alert",
    }
)


def _callable_accepts_kwarg(fn: Any, kwarg_name: str) -> bool:
    if not callable(fn):
        return False
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == kwarg_name and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def _client_accepts_kwarg(client_obj: Any, kwarg_name: str) -> bool:
    return _callable_accepts_kwarg(getattr(client_obj, "chat", None), kwarg_name)


def _first_non_empty(*vals: Any) -> str:
    for v in vals:
        if v is None or isinstance(v, (bool, dict, list, tuple, set, bytes, bytearray)):
            continue
        s = str(v).strip()
        if s and s != "-":
            return s
    return ""


def _infer_local_source_kind(raw_source: str) -> str:
    low = raw_source.strip().lower()
    if "splunk" in low or "notable" in low or low.startswith("es_"):
        return "splunk_es"
    if "cloud_alert" in low or "cloud" in low:
        return "s1_cloud_alert"
    if low.startswith("s1") or "sentinelone" in low or "threat" in low:
        return "s1_threat"
    if "playbook" in low:
        return "rf_playbook"
    return "rf_alert"


def _as_mapping(value: Any) -> Mapping[Any, Any]:
    return value if isinstance(value, Mapping) else {}


def _extract_matched_findings(tool_name: str, result: Any) -> list[dict[str, Any]]:
    """Extract normalized finding references from read-only tool outputs without circular imports."""
    if tool_name not in _FINDING_TOOL_NAMES or result is None:
        return []

    try:
        from soclens.events import make_event_key
    except Exception:
        def make_event_key(source_kind: str, native_id: str, scope: str = "default") -> str:  # type: ignore[misc]
            return f"{source_kind}::{scope}::{native_id}"

    rows: list[Mapping[str, Any]] = []
    if tool_name == "local_search_alerts_history":
        if isinstance(result, Mapping) and isinstance(result.get("items"), list):
            rows = [r for r in result["items"] if isinstance(r, Mapping)]
        elif isinstance(result, list):
            rows = [r for r in result if isinstance(r, Mapping)]
    elif tool_name in ("splunk_es_list_notables", "splunk_es_get_finding", "splunk_es_list_investigations"):
        if isinstance(result, list):
            rows = [r for r in result if isinstance(r, Mapping)]
        elif isinstance(result, Mapping):
            for key in ("items", "results", "findings", "investigations", "data"):
                val = result.get(key)
                if isinstance(val, list):
                    rows = [r for r in val if isinstance(r, Mapping)]
                    break
            else:
                if any(k in result for k in ("event_id", "finding_id", "investigation_guid", "investigation_id", "id", "rule_title", "title")):
                    rows = [result]
    elif tool_name in ("s1_list_threats", "s1_list_cloud_alerts"):
        if isinstance(result, list):
            rows = [r for r in result if isinstance(r, Mapping)]
        elif isinstance(result, Mapping):
            for key in ("threats", "alerts", "items", "data", "results"):
                val = result.get(key)
                if isinstance(val, list):
                    rows = [r for r in val if isinstance(r, Mapping)]
                    break
    else:
        # Recorded Future alert / playbook alert tools
        if isinstance(result, list):
            rows = [r for r in result if isinstance(r, Mapping)]
        elif isinstance(result, Mapping):
            data_val = result.get("data")
            if isinstance(data_val, Mapping) and isinstance(data_val.get("results"), list):
                rows = [r for r in data_val["results"] if isinstance(r, Mapping)]
            elif isinstance(data_val, list):
                rows = [r for r in data_val if isinstance(r, Mapping)]
            elif isinstance(data_val, Mapping) and any(
                k in data_val for k in ("id", "playbook_alert_id", "title", "panel_status")
            ):
                rows = [data_val]
            elif isinstance(result.get("results"), list):
                rows = [r for r in result["results"] if isinstance(r, Mapping)]
            elif any(k in result for k in ("id", "playbook_alert_id", "title", "panel_status")):
                rows = [result]

    extracted: list[dict[str, Any]] = []
    for row in rows:
        if tool_name == "local_search_alerts_history":
            raw_src = _first_non_empty(row.get("source"), row.get("source_kind"))
            source_kind = _infer_local_source_kind(raw_src)
            source = (
                "splunk_es"
                if source_kind == "splunk_es"
                else "sentinelone"
                if source_kind in ("s1_threat", "s1_cloud_alert")
                else "recorded_future"
            )
            payload = _as_mapping(row.get("payload"))
            native_id = _first_non_empty(
                row.get("alert_id"),
                row.get("native_id"),
                row.get("id"),
                payload.get("event_id"),
                payload.get("finding_id"),
                payload.get("id"),
            )
            title = _first_non_empty(row.get("title"), payload.get("title"), payload.get("rule_title"), native_id)
            severity = _first_non_empty(row.get("severity"), payload.get("urgency"), payload.get("severity"))
            status = _first_non_empty(row.get("status"), payload.get("status_label"), payload.get("status"))
            tenant = _first_non_empty(
                row.get("tenant"),
                row.get("tenant_id"),
                payload.get("tenant_id"),
                payload.get("siteName"),
            )
        elif tool_name in ("splunk_es_list_notables", "splunk_es_get_finding", "splunk_es_list_investigations"):
            source = "splunk_es"
            source_kind = "splunk_es"
            custom_fields = _as_mapping(row.get("custom_fields"))
            native_id = _first_non_empty(
                row.get("event_id"),
                row.get("finding_id"),
                row.get("investigation_guid"),
                row.get("investigation_id"),
                row.get("id"),
            )
            title = _first_non_empty(
                row.get("rule_title"),
                row.get("title"),
                row.get("rule_name"),
                row.get("name"),
                native_id,
            )
            severity = _first_non_empty(row.get("urgency"), row.get("severity"))
            status = _first_non_empty(row.get("status_label"), row.get("status"))
            configured_tenant: str | None = None
            try:
                from soclens.connectors.splunk_es import extract_finding_tenant

                configured_tenant = extract_finding_tenant(row)
            except Exception:
                configured_tenant = None
            tenant = _first_non_empty(
                row.get("tenant_id"),
                row.get("tenant"),
                custom_fields.get("tenant_id"),
                custom_fields.get("tenant"),
                configured_tenant,
            )
        elif tool_name in ("s1_list_threats", "s1_list_cloud_alerts"):
            source = "sentinelone"
            source_kind = "s1_cloud_alert" if tool_name == "s1_list_cloud_alerts" else "s1_threat"
            threat_info = _as_mapping(row.get("threatInfo"))
            alert_info = _as_mapping(row.get("alertInfo"))
            rule_info = _as_mapping(row.get("ruleInfo"))
            agent_rt = _as_mapping(row.get("agentRealtimeInfo"))
            native_id = _first_non_empty(row.get("id"), row.get("threatId"), row.get("alertId"))
            title = _first_non_empty(
                threat_info.get("threatName"),
                alert_info.get("alertName"),
                rule_info.get("name"),
                row.get("threatName"),
                row.get("title"),
                row.get("name"),
                native_id,
            )
            severity = _first_non_empty(
                threat_info.get("confidenceLevel"),
                alert_info.get("severity"),
                rule_info.get("severity"),
                row.get("severity"),
                row.get("confidenceLevel"),
            )
            status = _first_non_empty(
                threat_info.get("incidentStatus"),
                alert_info.get("incidentStatus"),
                row.get("incidentStatus"),
                row.get("status"),
            )
            agent_det = _as_mapping(row.get("agentDetectionInfo"))
            _raw_sid = _first_non_empty(
                row.get("siteId"),
                agent_rt.get("siteId"),
                agent_det.get("siteId"),
            )
            _cand_names = [
                row.get("tenantName"),
                row.get("tenantId"),
                row.get("tenant"),
                row.get("siteName"),
                agent_rt.get("siteName"),
                agent_det.get("siteName"),
            ]
            _real_site = next(
                (
                    str(c).strip()
                    for c in _cand_names
                    if c is not None
                    and str(c).strip()
                    and str(c).strip().casefold() not in {"-", "—", "none", "null", "n/a", "unknown"}
                    and (not _raw_sid or str(c).strip().casefold() != _raw_sid.casefold())
                ),
                "",
            )
            tenant = _real_site or _raw_sid
        else:
            source = "recorded_future"
            source_kind = "rf_playbook" if "playbook" in tool_name else "rf_alert"
            panel_status = _as_mapping(row.get("panel_status"))
            rule_obj = _as_mapping(row.get("rule"))
            alert_rule_obj = _as_mapping(row.get("alert_rule"))
            raw_org_details = row.get("owner_organisation_details")
            if not isinstance(raw_org_details, Mapping):
                raw_org_details = panel_status.get("owner_organisation_details")
            org_details = _as_mapping(raw_org_details)
            raw_orgs = org_details.get("organisations")
            orgs = raw_orgs if isinstance(raw_orgs, list) else []
            first_org = _as_mapping(orgs[0]) if orgs else {}
            native_id = _first_non_empty(row.get("playbook_alert_id"), row.get("id"))
            title = _first_non_empty(
                row.get("title"),
                panel_status.get("case_title"),
                rule_obj.get("name"),
                panel_status.get("case_rule_label"),
                alert_rule_obj.get("name"),
                alert_rule_obj.get("label"),
                native_id,
            )
            severity = _first_non_empty(
                row.get("criticalityLabel"),
                row.get("priority"),
                panel_status.get("priority"),
                row.get("severity"),
            )
            status = _first_non_empty(
                row.get("statusInPortal"),
                panel_status.get("status"),
                row.get("status"),
            )
            tenant = _first_non_empty(
                first_org.get("organisation_name"),
                row.get("organisation_name"),
                row.get("tenant"),
            )

        if not native_id:
            continue

        try:
            ev_key = make_event_key(source_kind, native_id, scope=tenant or "default")  # type: ignore[arg-type]
        except Exception:
            ev_key = f"{source_kind}::{native_id}"

        entry = {
            "source": source,
            "source_kind": source_kind,
            "id": native_id,
            "native_id": native_id,
            "event_key": ev_key,
            "title": title,
            "severity": severity,
            "status": status,
            "tenant": tenant,
            "tool_name": tool_name,
        }
        redacted = redact_sensitive_data(entry)
        if isinstance(redacted, dict):
            extracted.append(redacted)
    return extracted
