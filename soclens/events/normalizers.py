"""Canonical unique event model and multi-source normalizers (RF, S1, Splunk ES)."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal, cast

from soclens.agent.audit import redact_sensitive_data
from soclens.connectors.splunk_es import extract_finding_tenant
from soclens.core_config.config import get_s1_tier_config

logger = logging.getLogger("soclens.events")

_S1_MISSING_SENTINELS: frozenset[str] = frozenset(
    {"", "-", "—", "none", "null", "n/a", "na", "unknown", "undefined"}
)


def _clean_s1_site_field(value: Any) -> str:
    text = _first_str(value)
    if text.casefold() in _S1_MISSING_SENTINELS:
        return ""
    return text


def _extract_s1_site_metadata(
    raw: Mapping[str, Any],
    agent_rt: Mapping[str, Any],
    agent_det: Mapping[str, Any],
) -> dict[str, Any]:
    """Resolve clean S1 site, account, and tenant fields with config fallback."""
    site_id = _clean_s1_site_field(
        _first_str(raw.get("siteId"), raw.get("site_id"), agent_rt.get("siteId"), agent_det.get("siteId"))
    )
    site_name = _clean_s1_site_field(
        _first_str(raw.get("siteName"), raw.get("site_name"), agent_rt.get("siteName"), agent_det.get("siteName"))
    )
    if site_id and site_name and site_name.casefold() == site_id.casefold():
        site_name = ""

    account_id = _clean_s1_site_field(
        _first_str(
            raw.get("accountId"),
            raw.get("account_id"),
            agent_rt.get("accountId"),
            agent_det.get("accountId"),
        )
    )
    raw_tenant = _clean_s1_site_field(_first_str(raw.get("tenantId"), raw.get("tenant_id"), raw.get("tenantName")))
    if raw_tenant and (
        raw_tenant.casefold() == "default"
        or (site_id and raw_tenant.casefold() == site_id.casefold())
    ):
        raw_tenant = ""

    tier, site_code, cfg_tenant = get_s1_tier_config().classify_site(site_name, site_id=site_id or None)
    tenant_id = raw_tenant or _clean_s1_site_field(cfg_tenant)
    if tenant_id and site_id and tenant_id.casefold() == site_id.casefold():
        tenant_id = ""

    eff_tier = _clean_s1_site_field(raw.get("tier")) or tier
    eff_site_code = _clean_s1_site_field(raw.get("siteCode") or raw.get("site_code")) or (site_code or "")
    mapping_meta = raw.get("_site_mapping") or raw.get("siteMapping") or raw.get("site_mapping")

    out: dict[str, Any] = {
        "site_id": site_id,
        "site_name": site_name,
        "account_id": account_id,
        "tenant_id": tenant_id,
        "tier": eff_tier,
    }
    if eff_site_code:
        out["site_code"] = eff_site_code
    if isinstance(mapping_meta, Mapping):
        out["site_mapping"] = dict(mapping_meta)
    return out

EventSourceKind = Literal[
    "rf_alert",
    "rf_playbook",
    "s1_threat",
    "s1_cloud_alert",
    "splunk_es",
]

VALID_EVENT_SOURCE_KINDS: frozenset[str] = frozenset(
    {
        "rf_alert",
        "rf_playbook",
        "s1_threat",
        "s1_cloud_alert",
        "splunk_es",
    }
)

_UNTRUSTED_CLOSE_RE = re.compile(r"</\s*untrusted_event_context(?:\s*/?>)?", re.IGNORECASE)
_BINARY_METADATA_KEYS: frozenset[str] = frozenset({"images", "raw", "binary", "bytes"})
_MAX_METADATA_STR_LEN = 2000
_MAX_METADATA_LIST_ITEMS = 25


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _escape_key_segment(value: str) -> str:
    """Bijectively escape key-delimiter characters so segments never collide across '::'."""
    return value.replace("%", "%25").replace(":", "%3A")


def _normalize_scope(scope: Any) -> str:
    if scope is None or isinstance(scope, bool):
        return "default"
    clean = str(scope).strip()
    if not clean or clean == "-":
        return "default"
    return clean


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _first_str(*values: Any, ignore_dash: bool = True) -> str:
    for val in values:
        if val is None or isinstance(val, (bool, dict, list, tuple, set, bytes, bytearray)):
            continue
        cleaned = str(val).strip()
        if not cleaned:
            continue
        if ignore_dash and cleaned == "-":
            continue
        return cleaned
    return ""


def _bounded_str_list(items: Any, *, limit: int = _MAX_METADATA_LIST_ITEMS) -> list[str]:
    if not isinstance(items, Sequence) or isinstance(items, (str, bytes, bytearray)):
        return []
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        if isinstance(item, Mapping):
            candidate = _first_str(
                item.get("name"),
                item.get("id"),
                item.get("value"),
                item.get("target"),
                item.get("url"),
                item.get("label"),
            )
        else:
            candidate = _first_str(item, ignore_dash=False)
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        result.append(candidate[:500])
        if len(result) >= limit:
            break
    return result


def _sanitize_value(value: Any, *, depth: int = 0) -> Any:
    if depth >= 6:
        return "[truncated]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return None
    if isinstance(value, str):
        cleaned = value.strip()
        if len(cleaned) > _MAX_METADATA_STR_LEN:
            cleaned = cleaned[:_MAX_METADATA_STR_LEN] + "...[truncated]"
        return str(redact_sensitive_data(cleaned))
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k).strip()
            if not key_str or key_str.lower() in _BINARY_METADATA_KEYS:
                continue
            sanitized = _sanitize_value(v, depth=depth + 1)
            if sanitized in (None, "", [], {}):
                continue
            out[key_str] = sanitized
        return redact_sensitive_data(out)
    if isinstance(value, (list, tuple)):
        items: list[Any] = []
        for item in value[:_MAX_METADATA_LIST_ITEMS]:
            sanitized = _sanitize_value(item, depth=depth + 1)
            if sanitized not in (None, "", [], {}):
                items.append(sanitized)
        return items
    return str(redact_sensitive_data(str(value)[:_MAX_METADATA_STR_LEN]))


def _sanitize_metadata(raw_meta: Mapping[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, val in raw_meta.items():
        key_str = str(key).strip()
        if not key_str or key_str.lower() in _BINARY_METADATA_KEYS:
            continue
        sanitized = _sanitize_value(val, depth=0)
        if sanitized in (None, "", [], {}, "-"):
            continue
        cleaned[key_str] = sanitized
    redacted = redact_sensitive_data(cleaned)
    return dict(redacted) if isinstance(redacted, Mapping) else {}


def _redact_text(text: str) -> str:
    if not text:
        return ""
    return str(redact_sensitive_data(text))


def make_event_key(
    source_kind: EventSourceKind,
    native_id: str,
    scope: str = "default",
) -> str:
    """Construct a collision-free canonical key for a SOC event across all streams."""
    if not isinstance(source_kind, str) or source_kind not in VALID_EVENT_SOURCE_KINDS:
        raise ValueError(f"Unsupported event source kind: {source_kind!r}")

    if native_id is None or isinstance(native_id, bool):
        clean_id = ""
    else:
        clean_id = str(native_id).strip()
    if not clean_id:
        raise ValueError("native_id must be a non-empty string")

    clean_scope = _normalize_scope(scope)
    esc_id = _escape_key_segment(clean_id)
    esc_scope = _escape_key_segment(clean_scope)

    if source_kind == "splunk_es":
        return f"splunk_es::{esc_scope}::{esc_id}"
    if clean_scope != "default":
        return f"{source_kind}::{esc_scope}::{esc_id}"
    return f"{source_kind}::{esc_id}"


def infer_s1_source_kind(raw: Mapping[str, Any]) -> EventSourceKind:
    """Infer whether a SentinelOne record is ``s1_cloud_alert`` or ``s1_threat``."""
    if not isinstance(raw, Mapping):
        return "s1_threat"

    explicit_kind = _first_str(raw.get("source_kind"), raw.get("recordType"), ignore_dash=False)
    if explicit_kind in {"s1_cloud_alert", "cloud_alert"}:
        return "s1_cloud_alert"
    if explicit_kind in {"s1_threat", "threat"}:
        return "s1_threat"
    if _first_str(raw.get("mitigationStatus"), ignore_dash=False).lower() == "cloud_alert":
        return "s1_cloud_alert"

    raw_inner = _as_mapping(raw.get("raw"))
    if (
        _as_mapping(raw.get("alertInfo"))
        or _as_mapping(raw.get("ruleInfo"))
        or _as_mapping(raw_inner.get("alertInfo"))
        or _as_mapping(raw_inner.get("ruleInfo"))
    ):
        return "s1_cloud_alert"
    return "s1_threat"


@dataclass(frozen=True)
class UniqueEvent:
    """Canonical representation of a unique SOC alert, threat, or notable event."""

    event_key: str
    source_kind: EventSourceKind
    native_id: str
    scope: str = "default"
    title: str = ""
    severity: str = ""
    status: str = ""
    timestamp: str = ""
    summary: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_llm_context(self, max_chars: int = 16_000) -> str:
        """Serialize event telemetry into bounded, redacted, injection-safe LLM context."""
        if max_chars <= 0:
            return ""

        lines: list[str] = [
            f"Event Key: {self.event_key}",
            f"Source Kind: {self.source_kind}",
            f"Native ID: {self.native_id}",
            f"Scope: {self.scope}",
        ]
        if self.title:
            lines.append(f"Title: {self.title}")
        if self.severity:
            lines.append(f"Severity: {self.severity}")
        if self.status:
            lines.append(f"Status: {self.status}")
        if self.timestamp:
            lines.append(f"Timestamp: {self.timestamp}")
        if self.summary:
            lines.append(f"Summary: {self.summary}")

        safe_meta = _sanitize_metadata(self.metadata)
        if safe_meta:
            lines.append("Metadata:")
            for key, val in safe_meta.items():
                if isinstance(val, (dict, list)):
                    formatted = json.dumps(val, ensure_ascii=False, sort_keys=True)
                else:
                    formatted = str(val)
                lines.append(f"  - {key}: {formatted}")

        combined = _redact_text("\n".join(lines))
        safe_text = _UNTRUSTED_CLOSE_RE.sub("[escaped:/untrusted_event_context]", combined)
        if len(safe_text) <= max_chars:
            return safe_text
        suffix = "\n...[truncated]"
        if max_chars <= len(suffix):
            return safe_text[:max_chars]
        return safe_text[: max_chars - len(suffix)] + suffix

    def to_context_text(self, max_chars: int = 16_000) -> str:
        """Alias for ``to_llm_context``."""
        return self.to_llm_context(max_chars=max_chars)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a redacted JSON-compatible dictionary."""
        return {
            "event_key": self.event_key,
            "source_kind": self.source_kind,
            "native_id": self.native_id,
            "scope": self.scope,
            "title": _redact_text(self.title),
            "severity": _redact_text(self.severity),
            "status": _redact_text(self.status),
            "timestamp": _redact_text(self.timestamp),
            "summary": _redact_text(self.summary),
            "metadata": _sanitize_metadata(self.metadata),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> UniqueEvent | None:
        """Reconstruct a ``UniqueEvent`` from persisted JSON, returning ``None`` if invalid."""
        if not isinstance(raw, Mapping):
            return None

        source_raw = raw.get("source_kind")
        if not isinstance(source_raw, str) or source_raw not in VALID_EVENT_SOURCE_KINDS:
            return None
        source_kind = cast(EventSourceKind, source_raw)

        native_id = _first_str(raw.get("native_id"), ignore_dash=False)
        if not native_id:
            return None

        scope = _normalize_scope(raw.get("scope"))
        raw_key = _first_str(raw.get("event_key"), ignore_dash=False)
        event_key = raw_key or make_event_key(source_kind, native_id, scope=scope)

        raw_meta = raw.get("metadata")
        metadata = _sanitize_metadata(raw_meta) if isinstance(raw_meta, Mapping) else {}

        return cls(
            event_key=event_key,
            source_kind=source_kind,
            native_id=native_id,
            scope=scope,
            title=_redact_text(_first_str(raw.get("title"), ignore_dash=False)),
            severity=_redact_text(_first_str(raw.get("severity"), ignore_dash=False)),
            status=_redact_text(_first_str(raw.get("status"), ignore_dash=False)),
            timestamp=_redact_text(_first_str(raw.get("timestamp"), ignore_dash=False)),
            summary=_redact_text(_first_str(raw.get("summary"), ignore_dash=False)),
            metadata=metadata,
        )


def _extract_rf_alert_entities(raw: Mapping[str, Any], raw_inner: Mapping[str, Any]) -> tuple[str, list[str], int]:
    hits = _as_list(raw.get("hits")) or _as_list(raw_inner.get("hits"))
    primary = _first_str(raw.get("primary_entity"))
    entities: list[str] = []
    seen: set[str] = set()

    def _add_entity(val: Any) -> None:
        label = _first_str(val)
        if label and label not in seen and len(entities) < 15:
            seen.add(label)
            entities.append(label)

    if primary:
        _add_entity(primary)

    for hit in hits:
        hit_map = _as_mapping(hit)
        prim_map = _as_mapping(hit_map.get("primary_entity"))
        prim_val = _first_str(prim_map.get("name"), prim_map.get("id"))
        if prim_val:
            if not primary:
                primary = prim_val
            _add_entity(prim_val)
        for ent in _as_list(hit_map.get("entities")):
            ent_map = _as_mapping(ent)
            _add_entity(_first_str(ent_map.get("name"), ent_map.get("id")))

    for ent in _as_list(raw.get("enriched_entities")) or _as_list(raw_inner.get("enriched_entities")):
        ent_map = _as_mapping(ent)
        inner_ent = _as_mapping(ent_map.get("entity")) or ent_map
        ent_val = _first_str(inner_ent.get("name"), inner_ent.get("id"))
        if ent_val:
            if not primary:
                primary = ent_val
            _add_entity(ent_val)

    hits_count_raw = raw.get("hits_count")
    hits_count = hits_count_raw if isinstance(hits_count_raw, int) else len(hits)
    return primary, entities, hits_count


def _extract_rf_alert(raw: Mapping[str, Any], scope: str) -> UniqueEvent:
    raw_inner = _as_mapping(raw.get("raw"))
    review = _as_mapping(raw.get("review")) or _as_mapping(raw_inner.get("review"))
    rule = (
        _as_mapping(raw.get("rule"))
        or _as_mapping(raw.get("alertRule"))
        or _as_mapping(raw_inner.get("rule"))
        or _as_mapping(raw_inner.get("alertRule"))
    )
    log = _as_mapping(raw.get("log")) or _as_mapping(raw_inner.get("log"))
    url_obj = _as_mapping(raw.get("url")) or _as_mapping(raw_inner.get("url"))
    org_obj = _as_mapping(raw.get("owner_organisation_details")) or _as_mapping(
        raw_inner.get("owner_organisation_details")
    )

    ai_val = raw.get("ai_insights")
    ai_map = _as_mapping(ai_val)
    ai_inner_map = _as_mapping(raw_inner.get("ai_insights"))
    if isinstance(ai_val, str) and ai_val.strip():
        ai_text = ai_val.strip()
    else:
        ai_text = _first_str(
            ai_map.get("text"),
            ai_map.get("comment"),
            ai_inner_map.get("text"),
            ai_inner_map.get("comment"),
        )

    native_id = _first_str(raw.get("id"), raw_inner.get("id"), ignore_dash=False)
    if not native_id:
        raise ValueError("Recorded Future alert payload missing required 'id'")

    eff_scope = _normalize_scope(scope)
    rule_name = _first_str(raw.get("rule_name"), rule.get("name"), rule.get("label"))
    rule_id = _first_str(raw.get("rule_id"), rule.get("id"))
    title = _first_str(raw.get("title"), raw_inner.get("title"), rule_name, native_id)
    severity = _first_str(
        raw.get("priority"),
        review.get("priority"),
        raw.get("severity"),
        raw_inner.get("priority"),
    )
    status = _first_str(
        raw.get("status"),
        review.get("status_in_portal"),
        raw.get("statusInPortal"),
        review.get("status"),
        raw_inner.get("statusInPortal"),
    )
    timestamp = _first_str(
        raw.get("triggered"),
        log.get("triggered"),
        raw.get("status_date"),
        log.get("status_date"),
        raw_inner.get("triggered"),
    )
    assignee = _first_str(raw.get("assignee"), review.get("assignee"))
    if not assignee and isinstance(review.get("assignee"), Mapping):
        assignee = _first_str(
            _as_mapping(review.get("assignee")).get("name"),
            _as_mapping(review.get("assignee")).get("email"),
        )
    note = _first_str(raw.get("note"), review.get("note"), raw_inner.get("note"))
    org_name = _first_str(
        raw.get("org_name"),
        org_obj.get("enterprise_name"),
        raw.get("organisation_name"),
        raw_inner.get("organisation_name"),
    )
    portal_url = _first_str(
        raw.get("portal_url"),
        url_obj.get("portal"),
        raw.get("portalUrl"),
        raw_inner.get("portalUrl"),
    )
    primary_entity, entities, hits_count = _extract_rf_alert_entities(raw, raw_inner)

    summary_parts = [p for p in (ai_text, note) if p]
    if not summary_parts:
        if rule_name:
            summary_parts.append(f"Rule: {rule_name}")
        if primary_entity:
            summary_parts.append(f"Primary Entity: {primary_entity}")
    summary = _redact_text(" | ".join(summary_parts))

    metadata = _sanitize_metadata(
        {
            "type": _first_str(raw.get("type"), raw_inner.get("type")),
            "rule_id": rule_id,
            "rule_name": rule_name,
            "primary_entity": primary_entity,
            "entities": entities,
            "hits_count": hits_count if hits_count > 0 else None,
            "ai_insights": ai_text,
            "assignee": assignee,
            "org_name": org_name,
            "portal_url": portal_url,
            "note": note,
        }
    )

    return UniqueEvent(
        event_key=make_event_key("rf_alert", native_id, scope=eff_scope),
        source_kind="rf_alert",
        native_id=native_id,
        scope=eff_scope,
        title=_redact_text(title),
        severity=_redact_text(severity),
        status=_redact_text(status),
        timestamp=_redact_text(timestamp),
        summary=summary,
        metadata=metadata,
    )


def _extract_rf_playbook(raw: Mapping[str, Any], scope: str) -> UniqueEvent:
    raw_inner = _as_mapping(raw.get("raw"))
    pstatus = _as_mapping(raw.get("panel_status")) or _as_mapping(raw_inner.get("panel_status"))
    ev = _as_mapping(raw.get("panel_evidence_summary")) or _as_mapping(raw_inner.get("panel_evidence_summary"))
    alert_rule = (
        _as_mapping(raw.get("alert_rule"))
        or _as_mapping(pstatus.get("alert_rule"))
        or _as_mapping(raw_inner.get("alert_rule"))
    )

    native_id = _first_str(
        raw.get("playbook_alert_id"),
        raw.get("id"),
        raw_inner.get("playbook_alert_id"),
        raw_inner.get("id"),
        ignore_dash=False,
    )
    if not native_id:
        raise ValueError("Recorded Future Playbook alert payload missing required ID")

    eff_scope = _normalize_scope(scope)
    category = _first_str(raw.get("category"), pstatus.get("category"), raw_inner.get("category"))
    rule_name = _first_str(
        raw.get("rule_name"),
        alert_rule.get("label"),
        alert_rule.get("name"),
        pstatus.get("case_rule_label"),
        raw.get("rule_id"),
    )
    entity_name = _first_str(raw.get("entity_name"), pstatus.get("entity_name"))
    title = _first_str(raw.get("title"), raw_inner.get("title"), entity_name, rule_name, native_id)

    risk_score = raw.get("risk_score") if raw.get("risk_score") is not None else pstatus.get("risk_score")
    if isinstance(risk_score, bool):
        risk_score = None
    severity = _first_str(
        raw.get("priority"),
        pstatus.get("priority"),
        raw.get("severity"),
        f"risk:{risk_score}" if risk_score is not None and str(risk_score).strip() else "",
    )
    status = _first_str(raw.get("status"), pstatus.get("status"), raw_inner.get("status"))
    timestamp = _first_str(
        raw.get("updated"),
        pstatus.get("updated"),
        raw.get("created"),
        pstatus.get("created"),
        raw_inner.get("updated"),
        raw_inner.get("created"),
    )
    assignee = _first_str(raw.get("assignee"), pstatus.get("assignee_name"), pstatus.get("assignee"))
    targets = _bounded_str_list(raw.get("targets") or pstatus.get("targets") or ev.get("targets"))
    attackers = _bounded_str_list(raw.get("attackers") or pstatus.get("attackers"))
    actions_taken = _bounded_str_list(raw.get("actions_taken") or pstatus.get("actions_taken"))
    evidence_urls = _bounded_str_list(ev.get("url") if isinstance(ev.get("url"), list) else [ev.get("url")])
    brands = _bounded_str_list(ev.get("brands"))

    summary_parts: list[str] = []
    if category:
        summary_parts.append(f"Category: {category}")
    if entity_name:
        summary_parts.append(f"Entity: {entity_name}")
    if targets:
        summary_parts.append(f"Targets: {', '.join(targets[:5])}")
    if risk_score is not None and str(risk_score).strip():
        summary_parts.append(f"Risk Score: {risk_score}")
    summary = _redact_text(" | ".join(summary_parts))

    metadata = _sanitize_metadata(
        {
            "category": category,
            "rule_name": rule_name,
            "entity_name": entity_name,
            "risk_score": risk_score,
            "assignee": assignee,
            "targets": targets,
            "attackers": attackers,
            "actions_taken": actions_taken,
            "evidence_urls": evidence_urls,
            "brands": brands,
            "summary_note": _first_str(ev.get("summary"), raw.get("summary")),
        }
    )

    return UniqueEvent(
        event_key=make_event_key("rf_playbook", native_id, scope=eff_scope),
        source_kind="rf_playbook",
        native_id=native_id,
        scope=eff_scope,
        title=_redact_text(title),
        severity=_redact_text(severity),
        status=_redact_text(status),
        timestamp=_redact_text(timestamp),
        summary=summary,
        metadata=metadata,
    )


def _extract_s1_threat(raw: Mapping[str, Any], scope: str) -> UniqueEvent:
    raw_inner = _as_mapping(raw.get("raw"))
    tinfo = _as_mapping(raw.get("threatInfo")) or _as_mapping(raw_inner.get("threatInfo"))
    agent_rt = _as_mapping(raw.get("agentRealtimeInfo")) or _as_mapping(raw_inner.get("agentRealtimeInfo"))
    agent_det = _as_mapping(raw.get("agentDetectionInfo")) or _as_mapping(raw_inner.get("agentDetectionInfo"))
    proc = _as_mapping(raw.get("sourceProcessInfo")) or _as_mapping(raw_inner.get("sourceProcessInfo"))

    native_id = _first_str(raw.get("id"), tinfo.get("threatId"), raw_inner.get("id"), ignore_dash=False)
    if not native_id:
        raise ValueError("SentinelOne threat payload missing required 'id'")

    eff_scope = _normalize_scope(scope)
    title = _first_str(
        raw.get("title"),
        tinfo.get("threatName"),
        raw.get("threatName"),
        raw_inner.get("threatName"),
        native_id,
    )
    severity = _first_str(
        raw.get("severity"),
        raw.get("confidenceLevel"),
        tinfo.get("confidenceLevel"),
        raw_inner.get("severity"),
    )
    status = _first_str(
        raw.get("incidentStatus"),
        tinfo.get("incidentStatus"),
        raw.get("status"),
        raw_inner.get("incidentStatus"),
    )
    timestamp = _first_str(
        raw.get("createdAt"),
        tinfo.get("createdAt"),
        raw.get("updatedAt"),
        tinfo.get("updatedAt"),
        raw_inner.get("createdAt"),
    )
    hostname = _first_str(
        raw.get("computerName"),
        agent_rt.get("agentComputerName"),
        agent_det.get("agentComputerName"),
        raw.get("agentComputerName"),
    )
    classification = _first_str(raw.get("classification"), tinfo.get("classification"))
    file_path = _first_str(raw.get("filePath"), tinfo.get("filePath"), proc.get("filePath"))
    command_line = _first_str(
        raw.get("commandLine"),
        proc.get("commandline"),
        proc.get("commandLine"),
        tinfo.get("originatorProcess"),
    )
    sha1 = _first_str(raw.get("sha1"), tinfo.get("sha1"), proc.get("fileHashSha1"))
    sha256 = _first_str(raw.get("sha256"), tinfo.get("sha256"), proc.get("fileHashSha256"))
    md5 = _first_str(raw.get("md5"), tinfo.get("md5"))
    username = _first_str(
        raw.get("username"),
        proc.get("user"),
        agent_rt.get("agentLastLoggedInUserName"),
        tinfo.get("processUser"),
    )
    _s1_site_meta = _extract_s1_site_metadata(raw, agent_rt, agent_det)

    indicators_raw = _as_list(raw.get("indicators")) or _as_list(raw_inner.get("indicators"))
    indicators: list[str] = []
    for ind in indicators_raw[:10]:
        if isinstance(ind, Mapping):
            label = _first_str(ind.get("description"), ind.get("category"), ind.get("tactics"))
        else:
            label = _first_str(ind)
        if label:
            indicators.append(label[:300])

    summary_parts = []
    if hostname:
        summary_parts.append(f"Host: {hostname}")
    if classification:
        summary_parts.append(f"Classification: {classification}")
    if file_path:
        summary_parts.append(f"File: {file_path}")
    summary = _redact_text(" | ".join(summary_parts))

    metadata = _sanitize_metadata(
        {
            "hostname": hostname,
            "classification": classification,
            "confidence_level": _first_str(raw.get("confidenceLevel"), tinfo.get("confidenceLevel")),
            "analyst_verdict": _first_str(raw.get("analystVerdict"), tinfo.get("analystVerdict")),
            "mitigation_status": _first_str(raw.get("mitigationStatus"), tinfo.get("mitigationStatus")),
            "file_path": file_path,
            "command_line": command_line,
            "sha1": sha1,
            "sha256": sha256,
            "md5": md5,
            "username": username,
            **_s1_site_meta,
            "external_ip": _first_str(agent_det.get("externalIp"), agent_det.get("agentIpV4")),
            "indicators": indicators,
        }
    )

    return UniqueEvent(
        event_key=make_event_key("s1_threat", native_id, scope=eff_scope),
        source_kind="s1_threat",
        native_id=native_id,
        scope=eff_scope,
        title=_redact_text(title),
        severity=_redact_text(severity),
        status=_redact_text(status),
        timestamp=_redact_text(timestamp),
        summary=summary,
        metadata=metadata,
    )


def _extract_s1_cloud_alert(raw: Mapping[str, Any], scope: str) -> UniqueEvent:
    raw_inner = _as_mapping(raw.get("raw"))
    ainfo = _as_mapping(raw.get("alertInfo")) or _as_mapping(raw_inner.get("alertInfo"))
    rinfo = _as_mapping(raw.get("ruleInfo")) or _as_mapping(raw_inner.get("ruleInfo"))
    agent_rt = _as_mapping(raw.get("agentRealtimeInfo")) or _as_mapping(raw_inner.get("agentRealtimeInfo"))
    agent_det = _as_mapping(raw.get("agentDetectionInfo")) or _as_mapping(raw_inner.get("agentDetectionInfo"))
    proc = _as_mapping(raw.get("sourceProcessInfo")) or _as_mapping(raw_inner.get("sourceProcessInfo"))
    k8s = _as_mapping(raw.get("kubernetesInfo")) or _as_mapping(raw_inner.get("kubernetesInfo"))
    container = _as_mapping(raw.get("containerInfo")) or _as_mapping(raw_inner.get("containerInfo"))

    native_id = _first_str(raw.get("id"), ainfo.get("alertId"), raw_inner.get("id"), ignore_dash=False)
    if not native_id:
        raise ValueError("SentinelOne cloud alert payload missing required 'id'")

    eff_scope = _normalize_scope(scope)
    rule_name = _first_str(rinfo.get("name"), raw.get("ruleName"))
    title = _first_str(raw.get("title"), rule_name, ainfo.get("alertName"), raw.get("threatName"), native_id)
    severity = _first_str(raw.get("severity"), rinfo.get("severity"), raw.get("confidenceLevel"))
    status = _first_str(raw.get("incidentStatus"), ainfo.get("incidentStatus"), raw.get("status"))
    timestamp = _first_str(
        raw.get("createdAt"),
        ainfo.get("createdAt"),
        ainfo.get("reportedAt"),
        raw.get("updatedAt"),
    )
    hostname = _first_str(
        raw.get("computerName"),
        agent_det.get("agentComputerName"),
        agent_rt.get("agentComputerName"),
        raw.get("agentComputerName"),
    )
    rule_description = _first_str(rinfo.get("description"), raw.get("description"))

    summary_parts = []
    if hostname:
        summary_parts.append(f"Host: {hostname}")
    if rule_description:
        summary_parts.append(rule_description)
    summary = _redact_text(" | ".join(summary_parts))

    metadata = _sanitize_metadata(
        {
            "rule_name": rule_name,
            "rule_description": rule_description,
            "hostname": hostname,
            "analyst_verdict": _first_str(raw.get("analystVerdict"), ainfo.get("analystVerdict")),
            "file_path": _first_str(raw.get("filePath"), proc.get("filePath")),
            "command_line": _first_str(raw.get("commandLine"), proc.get("commandline"), proc.get("commandLine")),
            "sha1": _first_str(raw.get("sha1"), proc.get("fileHashSha1")),
            "sha256": _first_str(raw.get("sha256"), proc.get("fileHashSha256")),
            "username": _first_str(
                raw.get("username"), proc.get("user"), agent_rt.get("agentLastLoggedInUserName")
            ),
            **_extract_s1_site_metadata(raw, agent_rt, agent_det),
            "kubernetes": k8s if k8s else None,
            "container": container if container else None,
        }
    )

    return UniqueEvent(
        event_key=make_event_key("s1_cloud_alert", native_id, scope=eff_scope),
        source_kind="s1_cloud_alert",
        native_id=native_id,
        scope=eff_scope,
        title=_redact_text(title),
        severity=_redact_text(severity),
        status=_redact_text(status),
        timestamp=_redact_text(timestamp),
        summary=summary,
        metadata=metadata,
    )


def _resolve_splunk_es_scope(
    raw: Mapping[str, Any],
    raw_inner: Mapping[str, Any],
    explicit_scope: str,
) -> str:
    norm_explicit = _normalize_scope(explicit_scope)
    if norm_explicit != "default":
        return norm_explicit

    extracted = extract_finding_tenant(raw)
    norm_extracted = _normalize_scope(extracted)
    if norm_extracted != "default":
        return norm_extracted

    # Handle UI display rows where top-level tenant_id was replaced with "-"
    for key in ("tenant_id", "org_id", "client_code", "customer_id"):
        for container in (raw, _as_mapping(raw.get("custom_fields")), raw_inner):
            for rec_k, rec_v in container.items():
                if isinstance(rec_k, str) and rec_k.casefold() == key:
                    candidate = _normalize_scope(rec_v)
                    if candidate != "default":
                        return candidate

    if raw_inner:
        inner_extracted = _normalize_scope(extract_finding_tenant(raw_inner))
        if inner_extracted != "default":
            return inner_extracted

    return "default"


def _extract_splunk_es(raw: Mapping[str, Any], scope: str) -> UniqueEvent:
    raw_inner = _as_mapping(raw.get("raw"))
    native_id = _first_str(
        raw.get("event_id"),
        raw.get("finding_id"),
        raw.get("investigation_guid"),
        raw.get("investigation_id"),
        raw.get("rule_id"),
        raw.get("id"),
        raw_inner.get("event_id"),
        raw_inner.get("finding_id"),
        raw_inner.get("investigation_guid"),
        raw_inner.get("investigation_id"),
        raw_inner.get("rule_id"),
        raw_inner.get("id"),
        ignore_dash=False,
    )
    if not native_id:
        raise ValueError("Splunk ES payload missing required event/finding/investigation ID")

    eff_scope = _resolve_splunk_es_scope(raw, raw_inner, scope)
    rule_name = _first_str(raw.get("rule_name"), raw.get("search_name"), raw_inner.get("rule_name"))
    title = _first_str(
        raw.get("rule_title"),
        raw.get("title"),
        rule_name,
        raw.get("name"),
        raw_inner.get("rule_title"),
        native_id,
    )
    severity = _first_str(
        raw.get("urgency"),
        raw.get("severity"),
        raw_inner.get("urgency"),
        raw_inner.get("severity"),
    )
    status = _first_str(
        raw.get("status_label"),
        raw.get("status_name"),
        raw.get("status"),
        raw_inner.get("status_label"),
        raw_inner.get("status"),
    )
    timestamp = _first_str(
        raw.get("_time"),
        raw.get("update_time"),
        raw.get("create_time"),
        raw.get("orig_time"),
        raw_inner.get("_time"),
    )
    rule_description = _first_str(
        raw.get("rule_description"),
        raw.get("orig_rule_description"),
        raw.get("description"),
        raw_inner.get("rule_description"),
    )
    risk_object = _first_str(raw.get("risk_object"), raw.get("normalized_risk_object"))
    src = _first_str(raw.get("src"), raw.get("src_ip"))
    dest = _first_str(raw.get("dest"), raw.get("dest_ip"))
    user = _first_str(raw.get("user"), raw.get("src_user"))
    entity = _first_str(raw.get("entity"), risk_object, src, dest, user)

    summary_parts = []
    if rule_description:
        summary_parts.append(rule_description)
    if entity:
        summary_parts.append(f"Entity: {entity}")
    summary = _redact_text(" | ".join(summary_parts))

    custom_fields_raw = raw.get("custom_fields")
    custom_fields = (_sanitize_metadata(custom_fields_raw) if isinstance(custom_fields_raw, Mapping) else None)

    metadata = _sanitize_metadata(
        {
            "tenant_id": eff_scope if eff_scope != "default" else _first_str(raw.get("tenant_id")),
            "rule_name": rule_name,
            "rule_description": rule_description,
            "security_domain": _first_str(raw.get("security_domain"), raw.get("orig_security_domain")),
            "risk_object": risk_object,
            "risk_object_type": _first_str(raw.get("risk_object_type")),
            "risk_score": _first_str(raw.get("risk_score")),
            "src": src,
            "dest": dest,
            "user": user,
            "entity": entity,
            "owner": _first_str(raw.get("owner")),
            "disposition": _first_str(raw.get("disposition_label"), raw.get("disposition")),
            "notable_type": _first_str(raw.get("notable_type")),
            "item_type": _first_str(raw.get("item_type")),
            "orig_sid": _first_str(raw.get("orig_sid")),
            "orig_rid": _first_str(raw.get("orig_rid")),
            "custom_fields": custom_fields,
        }
    )

    return UniqueEvent(
        event_key=make_event_key("splunk_es", native_id, scope=eff_scope),
        source_kind="splunk_es",
        native_id=native_id,
        scope=eff_scope,
        title=_redact_text(title),
        severity=_redact_text(severity),
        status=_redact_text(status),
        timestamp=_redact_text(timestamp),
        summary=summary,
        metadata=metadata,
    )


def normalize_unique_event(
    source_kind: EventSourceKind,
    raw: Mapping[str, Any],
    scope: str = "default",
) -> UniqueEvent:
    """Normalize a raw or pre-normalized SOC event dict into a canonical ``UniqueEvent``."""
    if not isinstance(source_kind, str) or source_kind not in VALID_EVENT_SOURCE_KINDS:
        raise ValueError(f"Unsupported event source kind: {source_kind!r}")
    if not isinstance(raw, Mapping):
        raise TypeError(f"raw event payload must be a Mapping, got {type(raw).__name__}")

    if source_kind == "rf_alert":
        return _extract_rf_alert(raw, scope)
    if source_kind == "rf_playbook":
        return _extract_rf_playbook(raw, scope)
    if source_kind == "s1_threat":
        return _extract_s1_threat(raw, scope)
    if source_kind == "s1_cloud_alert":
        return _extract_s1_cloud_alert(raw, scope)
    return _extract_splunk_es(raw, scope)
