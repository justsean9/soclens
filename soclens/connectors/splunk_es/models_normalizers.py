"""Splunk Enterprise Security (ES) REST API, Mission Control v2, and SPL client."""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Mapping, Sequence
from datetime import UTC
from pathlib import Path
from typing import Any

import requests

from soclens.connectors.splunk import (
    _extract_splunk_message_list,
    _extract_splunk_messages,
    _safe_bool,
)
from soclens.core_config.config import SplunkESTenantConfig, get_splunk_es_tenant_settings
from soclens.core_config.settings import get_effective_setting, save_profile_settings
from soclens.events.note_utils import extract_item_notes, summarize_notes
from soclens.platform.timezone import parse_iso_datetime

logger = logging.getLogger("soclens.connectors.splunk_es")

SPLUNK_ES_APP = "SplunkEnterpriseSecuritySuite"
SPLUNK_TI_APP = "DA-ESS-ThreatIntelligence"
MC_V2_BASE_PATH = "/servicesNS/nobody/missioncontrol/public/v2"

NOTABLE_STATUS_MAP: dict[str, int] = {
    "new": 1,
    "in_progress": 2,
    "pending": 3,
    "resolved": 4,
    "closed": 5,
}

NOTABLE_STATUS_LABELS: dict[int, str] = {
    1: "New",
    2: "In Progress",
    3: "Pending",
    4: "Resolved",
    5: "Closed",
}

NOTABLE_URGENCIES: tuple[str, ...] = (
    "critical",
    "high",
    "medium",
    "low",
    "informational",
)

NOTABLE_DISPOSITIONS: tuple[tuple[str, str], ...] = (
    ("True Positive", "true_positive"),
    ("Benign Positive", "benign_positive"),
    ("False Positive", "false_positive"),
    ("Undetermined", "undetermined"),
)

MC_FINDING_STATUSES: tuple[str, ...] = (
    "New",
    "In Progress",
    "Pending",
    "Resolved",
    "Closed",
    "Unassigned",
)

MC_DISPOSITIONS: tuple[tuple[str, str], ...] = (
    ("Undetermined", "disposition:6"),
    ("True Positive - Suspicious Activity", "disposition:1"),
    ("Benign Positive - Suspicious But Expected", "disposition:2"),
    ("False Positive - Incorrect Analytic Logic", "disposition:3"),
    ("False Positive - Inaccurate Data", "disposition:4"),
    ("Other", "disposition:5"),
    ("Unassigned", "Unassigned"),
)

_LEGACY_TO_MC_DISPOSITION: dict[str, str] = {
    "true_positive": "disposition:1",
    "true positive": "disposition:1",
    "true positive - suspicious activity": "disposition:1",
    "disposition:1": "disposition:1",
    "benign_positive": "disposition:2",
    "benign positive": "disposition:2",
    "benign positive - suspicious but expected": "disposition:2",
    "disposition:2": "disposition:2",
    "false_positive": "disposition:3",
    "false positive": "disposition:3",
    "false positive - incorrect analytic logic": "disposition:3",
    "disposition:3": "disposition:3",
    "false positive - inaccurate data": "disposition:4",
    "disposition:4": "disposition:4",
    "other": "disposition:5",
    "disposition:5": "disposition:5",
    "undetermined": "disposition:6",
    "disposition:6": "disposition:6",
    "unassigned": "Unassigned",
}

_MC_TO_LEGACY_DISPOSITION: dict[str, str] = {
    "disposition:1": "true_positive",
    "true positive - suspicious activity": "true_positive",
    "true_positive": "true_positive",
    "disposition:2": "benign_positive",
    "benign positive - suspicious but expected": "benign_positive",
    "benign_positive": "benign_positive",
    "disposition:3": "false_positive",
    "false positive - incorrect analytic logic": "false_positive",
    "disposition:4": "false_positive",
    "false positive - inaccurate data": "false_positive",
    "false_positive": "false_positive",
    "disposition:5": "undetermined",
    "other": "undetermined",
    "disposition:6": "undetermined",
    "undetermined": "undetermined",
}

_DISPOSITION_LABELS: dict[str, str] = {
    "disposition:1": "True Positive - Suspicious Activity",
    "true_positive": "True Positive - Suspicious Activity",
    "disposition:2": "Benign Positive - Suspicious But Expected",
    "benign_positive": "Benign Positive - Suspicious But Expected",
    "disposition:3": "False Positive - Incorrect Analytic Logic",
    "false_positive": "False Positive - Incorrect Analytic Logic",
    "disposition:4": "False Positive - Inaccurate Data",
    "disposition:5": "Other",
    "disposition:6": "Undetermined",
    "undetermined": "Undetermined",
    "unassigned": "Unassigned",
}

MC_VALID_FINDINGS_QUERY_PARAMS: frozenset[str] = frozenset(
    {
        "finding_ids",
        "urgency",
        "status",
        "owner",
        "disposition",
        "limit",
        "offset",
        "sort",
        "fields",
        "earliest",
        "latest",
        "rule_title",
        "search_format",
        "search_finding_groups",
    }
)

MC_RISK_ENTITY_TYPES: tuple[str, ...] = (
    "user",
    "system",
    "hash_values",
    "host_artifacts",
    "tools",
    "others",
)

THREAT_INTEL_COLLECTIONS: tuple[str, ...] = (
    "ip_intel",
    "domain_intel",
    "file_intel",
    "http_intel",
    "email_intel",
    "user_intel",
    "process_intel",
    "certificate_intel",
)

_STANDARD_INTERNAL_FIELDS: frozenset[str] = frozenset(
    {
        "event_id",
        "finding_id",
        "rule_id",
        "rule_name",
        "rule_title",
        "rule_description",
        "orig_rule_title",
        "orig_rule_description",
        "orig_sid",
        "orig_rid",
        "orig_action_name",
        "orig_queue_id",
        "orig_time",
        "status",
        "status_label",
        "status_name",
        "status_group",
        "status_default",
        "status_description",
        "status_end",
        "disposition",
        "disposition_id",
        "disposition_label",
        "disposition_name",
        "disposition_default",
        "disposition_description",
        "urgency",
        "severity",
        "severities",
        "owner",
        "owner_realname",
        "security_domain",
        "orig_security_domain",
        "risk_score",
        "risk_object",
        "risk_object_type",
        "risk_event_count",
        "notable_type",
        "is_investigation",
        "investigation_guid",
        "investigation_id",
        "investigation_type",
        "sensitivity",
        "suppressed",
        "queue_id",
        "extract_artifacts",
        "update_time",
        "create_time",
        "search_name",
        "source_event_id",
        "source_guid",
        "app_name",
        "agent_response_progress_key",
        "investigation_profiles",
        "eventtype",
        "linecount",
        "punct",
        "splunk_server",
        "splunk_server_group",
        "timestartpos",
        "timeendpos",
        "time",
        "index",
        "host",
        "source",
        "sourcetype",
        "src",
        "src_ip",
        "src_user",
        "dest",
        "dest_ip",
        "user",
        "domain",
        "dvc",
        "count",
        "count_findings",
        "event_names",
        "priority",
        "raw",
        "custom_fields",
        "source_backend",
        "item_type",
        "title",
        "entity",
        "name",
        "description",
    }
)


class SplunkESError(RuntimeError):
    """Raised when a Splunk Enterprise Security REST or SPL operation fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        endpoint: str | None = None,
        messages: list[str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.endpoint = endpoint
        self.messages: list[str] = list(messages or [])


def _escape_spl_string(value: str) -> str:
    """Escape a string value for safe interpolation inside double-quoted SPL literals."""
    cleaned = " ".join(str(value).splitlines()).strip()
    return cleaned.replace("\\", "\\\\").replace('"', '\\"')


def _stringify_field(value: Any) -> str:
    """Normalize scalar or multivalue Splunk result fields to a clean string."""
    if value is None:
        return ""
    if isinstance(value, list):
        return ", ".join(str(item).strip() for item in value if item is not None and str(item).strip())
    return str(value).strip()


def normalize_notable_status(status: int | str) -> int:
    """Normalize a notable status integer or label into its Splunk ES integer status ID."""
    if isinstance(status, bool):
        raise ValueError(f"Invalid notable status: {status!r}")
    if isinstance(status, int):
        if status in NOTABLE_STATUS_LABELS:
            return status
        raise ValueError(
            f"Unsupported notable status code {status}. "
            f"Valid codes: {sorted(NOTABLE_STATUS_LABELS)}."
        )
    raw = str(status).strip()
    if not raw:
        raise ValueError("Notable status cannot be empty.")
    if raw.isdigit():
        code = int(raw)
        if code in NOTABLE_STATUS_LABELS:
            return code
        raise ValueError(
            f"Unsupported notable status code {code}. "
            f"Valid codes: {sorted(NOTABLE_STATUS_LABELS)}."
        )
    key = raw.lower().replace("-", "_").replace(" ", "_")
    if key in NOTABLE_STATUS_MAP:
        return NOTABLE_STATUS_MAP[key]
    raise ValueError(
        f"Unsupported notable status '{status}'. "
        f"Valid values: {', '.join(NOTABLE_STATUS_MAP)}."
    )


def notable_status_label(status: int | str | None, fallback: str = "") -> str:
    """Resolve a human-readable Splunk ES notable status label."""
    if status is None or str(status).strip() == "":
        return fallback
    try:
        code = normalize_notable_status(status)
        return NOTABLE_STATUS_LABELS[code]
    except ValueError:
        return fallback or str(status).strip()


def normalize_mc_disposition(disposition: str | None, *, for_mc_v2: bool = True) -> str | None:
    """Normalize a disposition ID, legacy slug, or human label for MC v2 or ``notable_update``."""
    if disposition is None:
        return None
    raw = str(disposition).strip()
    if not raw:
        return None
    low = raw.lower()
    if for_mc_v2:
        return _LEGACY_TO_MC_DISPOSITION.get(low, raw)
    return _MC_TO_LEGACY_DISPOSITION.get(low, raw)


def disposition_label(disposition: str | None, fallback: str = "") -> str:
    """Resolve a human-readable Splunk ES disposition label."""
    if not disposition or not str(disposition).strip():
        return fallback
    raw = str(disposition).strip()
    return _DISPOSITION_LABELS.get(raw.lower(), fallback or raw)


def extract_finding_tenant(
    record: Mapping[str, Any],
    tenant_cfg: SplunkESTenantConfig | None = None,
) -> str | None:
    """Extract tenant identifier case-insensitively across top-level, raw, custom_fields, fields, and event."""
    if not isinstance(record, Mapping):
        return None
    cfg = tenant_cfg or get_splunk_es_tenant_settings()
    val = cfg.extract_tenant(record)
    if val is not None:
        return val
    for nested_key in ("custom_fields", "raw"):
        nested = record.get(nested_key)
        if isinstance(nested, Mapping):
            val = cfg.extract_tenant(nested)
            if val is not None:
                return val
    return None


def _is_internal_or_standard_es_field(key: str, *, pinned_lower: frozenset[str]) -> bool:
    low = key.casefold()
    if low in pinned_lower:
        return False
    if key.startswith("_") or low.startswith(("date_", "tag::", "drilldown_", "info_", "rf_")):
        return True
    return low in _STANDARD_INTERNAL_FIELDS


def extract_custom_fields(
    record: Mapping[str, Any],
    *,
    pinned_fields: Sequence[str] = (),
    discovered_fields: Sequence[Mapping[str, str]] | Sequence[str] = (),
) -> dict[str, Any]:
    """Extract non-internal custom/org fields from a finding, investigation, or notable row."""
    if not isinstance(record, Mapping):
        return {}

    pinned_canonical: dict[str, str] = {}
    for pinned in pinned_fields:
        clean_p = str(pinned).strip()
        if clean_p and clean_p.casefold() not in pinned_canonical:
            pinned_canonical[clean_p.casefold()] = clean_p
    pinned_lower = frozenset(pinned_canonical.keys())

    discovered_lower: set[str] = set()
    for item in discovered_fields:
        if isinstance(item, Mapping):
            fname = str(item.get("field") or "").strip()
        else:
            fname = str(item).strip()
        if fname:
            discovered_lower.add(fname.casefold())

    out: dict[str, Any] = {}
    seen_lower: set[str] = set()

    explicit_cf = record.get("custom_fields")
    if isinstance(explicit_cf, Mapping):
        for k, v in explicit_cf.items():
            key_str = str(k).strip()
            if not key_str or v is None or v == "":
                continue
            low = key_str.casefold()
            if low in seen_lower:
                continue
            if not _is_internal_or_standard_es_field(key_str, pinned_lower=pinned_lower):
                target_key = pinned_canonical.get(low, key_str)
                out[target_key] = v
                seen_lower.add(low)

    raw_block = record.get("raw")
    containers: list[Mapping[str, Any]] = [record]
    if isinstance(raw_block, Mapping):
        containers.append(raw_block)

    for container in containers:
        for k, v in container.items():
            key_str = str(k).strip()
            if not key_str or v is None or v == "" or v == []:
                continue
            low = key_str.casefold()
            if low in seen_lower:
                continue
            if _is_internal_or_standard_es_field(key_str, pinned_lower=pinned_lower):
                continue
            target_key = pinned_canonical.get(low, key_str)
            out[target_key] = v
            seen_lower.add(low)

    # Ensure explicitly discovered or pinned non-standard keys present in containers are captured
    for low_p, clean_p in pinned_canonical.items():
        if low_p in seen_lower:
            continue
        for container in containers:
            for k, v in container.items():
                if isinstance(k, str) and k.casefold() == low_p and v is not None and v != "":
                    out[clean_p] = v
                    seen_lower.add(low_p)
                    break
            if low_p in seen_lower:
                break

    _ = discovered_lower
    return out


def normalize_finding(
    row: Mapping[str, Any],
    *,
    tenant_cfg: SplunkESTenantConfig | None = None,
    pinned_fields: Sequence[str] | None = None,
    source_backend: str = "mc_v2",
) -> dict[str, Any]:
    """Normalize a Mission Control v2 finding or 7.x notable into a unified dictionary."""
    cfg = tenant_cfg or get_splunk_es_tenant_settings()
    effective_pinned = tuple(pinned_fields) if pinned_fields is not None else cfg.custom_fields

    raw_status = row.get("status")
    status_val: int | str = ""
    if raw_status is not None and str(raw_status).strip() != "":
        try:
            status_val = normalize_notable_status(raw_status)
        except ValueError:
            status_val = _stringify_field(raw_status)

    explicit_label = _stringify_field(row.get("status_label") or row.get("status_name"))
    label = explicit_label or notable_status_label(status_val, fallback="Unknown")
    if status_val == "" and explicit_label:
        try:
            status_val = normalize_notable_status(explicit_label)
        except ValueError:
            status_val = explicit_label

    raw_disp_id = _stringify_field(row.get("disposition"))
    explicit_disp_lbl = _stringify_field(row.get("disposition_label") or row.get("disposition_name"))
    disp_label = explicit_disp_lbl or disposition_label(raw_disp_id, fallback=raw_disp_id)

    rule_name = _stringify_field(row.get("rule_name") or row.get("search_name") or row.get("rule_title"))
    rule_title = _stringify_field(row.get("rule_title") or row.get("rule_name") or row.get("search_name"))
    event_id = _stringify_field(row.get("event_id") or row.get("finding_id") or row.get("rule_id"))

    is_inv = _safe_bool(row.get("is_investigation"), False)
    notable_type = _stringify_field(row.get("notable_type")).lower()
    if is_inv or notable_type == "investigation":
        item_type = "investigation"
    elif notable_type in {"finding_group", "findinggroup", "group"}:
        item_type = "finding_group"
    else:
        item_type = "finding"

    src = _stringify_field(row.get("src") or row.get("src_ip"))
    dest = _stringify_field(row.get("dest") or row.get("dest_ip"))
    user = _stringify_field(row.get("user") or row.get("src_user"))
    risk_object = _stringify_field(row.get("risk_object") or row.get("normalized_risk_object"))
    entity = risk_object or src or dest or user or _stringify_field(row.get("domain"))

    tenant_val = extract_finding_tenant(row, cfg) or ""
    custom_fields = extract_custom_fields(row, pinned_fields=effective_pinned)
    if tenant_val and cfg.tenant_field not in custom_fields:
        custom_fields[cfg.tenant_field] = tenant_val
    row_notes = extract_item_notes(row, source_kind="splunk_es")
    notes_count, latest_note = summarize_notes(row_notes)
    comment_val = _stringify_field(row.get("comment") or row.get("note")) or latest_note

    return {
        "event_id": event_id,
        "finding_id": event_id,
        "rule_name": rule_name,
        "rule_title": rule_title,
        "title": rule_title or rule_name,
        "rule_description": _stringify_field(row.get("rule_description") or row.get("orig_rule_description")),
        "urgency": _stringify_field(row.get("urgency")).lower(),
        "severity": _stringify_field(row.get("severity")).lower(),
        "status": status_val,
        "status_label": label,
        "status_group": _stringify_field(row.get("status_group")),
        "owner": _stringify_field(row.get("owner")) or "unassigned",
        "owner_realname": _stringify_field(row.get("owner_realname")),
        "disposition": disp_label or raw_disp_id,
        "disposition_id": raw_disp_id,
        "disposition_label": disp_label,
        "security_domain": _stringify_field(row.get("security_domain") or row.get("orig_security_domain")),
        "src": src,
        "dest": dest,
        "user": user,
        "risk_score": _stringify_field(row.get("risk_score")),
        "risk_object": risk_object,
        "risk_object_type": _stringify_field(row.get("risk_object_type")),
        "entity": entity,
        "orig_sid": _stringify_field(row.get("orig_sid")),
        "orig_rid": _stringify_field(row.get("orig_rid")),
        "notable_type": notable_type or "notable",
        "is_investigation": is_inv,
        "suppressed": _safe_bool(row.get("suppressed"), False),
        "queue_id": _stringify_field(row.get("queue_id")),
        "item_type": item_type,
        "tenant_id": tenant_val,
        "custom_fields": custom_fields,
        "comment": comment_val,
        "notes": row_notes,
        "notes_count": notes_count,
        "latest_note": latest_note,
        "source_backend": source_backend,
        "_time": _stringify_field(row.get("_time") or row.get("update_time") or row.get("create_time")),
        "raw": dict(row),
    }


def normalize_investigation(
    row: Mapping[str, Any],
    *,
    tenant_cfg: SplunkESTenantConfig | None = None,
    pinned_fields: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Normalize a Mission Control v2 investigation into the unified queue dictionary."""
    cfg = tenant_cfg or get_splunk_es_tenant_settings()
    effective_pinned = tuple(pinned_fields) if pinned_fields is not None else cfg.custom_fields
    inv_id = _stringify_field(row.get("investigation_guid") or row.get("investigation_id") or row.get("id"))
    name = _stringify_field(row.get("name") or row.get("rule_title") or inv_id)
    raw_status = row.get("status")
    status_lbl = _stringify_field(row.get("status_name") or row.get("status_label"))
    if not status_lbl and raw_status is not None:
        status_lbl = notable_status_label(raw_status, fallback=str(raw_status))
    disp_id = _stringify_field(row.get("disposition"))
    disp_lbl = _stringify_field(row.get("disposition_name") or row.get("disposition_label")) or disposition_label(
        disp_id, fallback=disp_id
    )
    risk_obj = _stringify_field(row.get("normalized_risk_object") or row.get("risk_object"))
    tenant_val = extract_finding_tenant(row, cfg) or ""
    custom_fields = extract_custom_fields(row, pinned_fields=effective_pinned)
    if tenant_val and cfg.tenant_field not in custom_fields:
        custom_fields[cfg.tenant_field] = tenant_val
    inv_notes = extract_item_notes(row, source_kind="splunk_es")
    inv_notes_cnt, inv_latest_note = summarize_notes(inv_notes)
    comment_val = _stringify_field(row.get("comment") or row.get("note")) or inv_latest_note

    return {
        "event_id": inv_id,
        "investigation_guid": inv_id,
        "investigation_id": inv_id,
        "name": name,
        "rule_name": name,
        "rule_title": name,
        "title": name,
        "rule_description": _stringify_field(row.get("description")),
        "urgency": _stringify_field(row.get("urgency")).lower(),
        "severity": _stringify_field(row.get("severity")).lower(),
        "status": raw_status if raw_status is not None else status_lbl,
        "status_label": status_lbl or "New",
        "owner": _stringify_field(row.get("owner")) or "unassigned",
        "disposition": disp_lbl or disp_id,
        "disposition_id": disp_id,
        "disposition_label": disp_lbl,
        "sensitivity": _stringify_field(row.get("sensitivity")),
        "investigation_type": _stringify_field(row.get("investigation_type")),
        "count_findings": row.get("count_findings", 0),
        "security_domain": _stringify_field(row.get("security_domain")),
        "src": _stringify_field(row.get("src") or row.get("src_ip")),
        "dest": _stringify_field(row.get("dest") or row.get("dest_ip")),
        "user": _stringify_field(row.get("user")),
        "risk_score": _stringify_field(row.get("risk_score")),
        "risk_object": risk_obj,
        "risk_object_type": _stringify_field(row.get("risk_object_type")),
        "entity": risk_obj,
        "queue_id": _stringify_field(row.get("queue_id")),
        "is_investigation": True,
        "suppressed": False,
        "item_type": "investigation",
        "tenant_id": tenant_val,
        "custom_fields": custom_fields,
        "comment": comment_val,
        "notes": inv_notes,
        "notes_count": inv_notes_cnt,
        "latest_note": inv_latest_note,
        "source_backend": "mc_v2",
        "_time": _stringify_field(row.get("update_time") or row.get("create_time") or row.get("_time")),
        "raw": dict(row),
    }


def _normalize_notable_row(row: dict[str, Any]) -> dict[str, Any]:
    """Normalize a raw `` `notable` `` SPL result row into a consistent dictionary."""
    raw_status = row.get("status")
    status_val: int | str = ""
    if raw_status is not None and str(raw_status).strip() != "":
        try:
            status_val = normalize_notable_status(raw_status)
        except ValueError:
            status_val = _stringify_field(raw_status)

    explicit_label = _stringify_field(row.get("status_label"))
    label = explicit_label or notable_status_label(status_val, fallback="Unknown")
    rule_name = _stringify_field(row.get("rule_name") or row.get("search_name"))
    rule_title = _stringify_field(row.get("rule_title") or rule_name)
    tenant_cfg = get_splunk_es_tenant_settings()
    tenant_val = extract_finding_tenant(row, tenant_cfg) or ""
    custom_fields = extract_custom_fields(row, pinned_fields=tenant_cfg.custom_fields)
    notable_notes = extract_item_notes(row, source_kind="splunk_es")
    notable_notes_cnt, notable_latest_note = summarize_notes(notable_notes)
    comment_val = _stringify_field(row.get("comment") or row.get("note")) or notable_latest_note

    return {
        "event_id": _stringify_field(row.get("event_id") or row.get("rule_id")),
        "rule_name": rule_name,
        "rule_title": rule_title,
        "title": rule_title or rule_name,
        "urgency": _stringify_field(row.get("urgency")).lower(),
        "status": status_val,
        "status_label": label,
        "owner": _stringify_field(row.get("owner")) or "unassigned",
        "disposition": _stringify_field(row.get("disposition_label") or row.get("disposition")),
        "security_domain": _stringify_field(row.get("security_domain")),
        "src": _stringify_field(row.get("src") or row.get("src_ip")),
        "dest": _stringify_field(row.get("dest") or row.get("dest_ip")),
        "user": _stringify_field(row.get("user") or row.get("src_user")),
        "risk_score": _stringify_field(row.get("risk_score")),
        "orig_sid": _stringify_field(row.get("orig_sid")),
        "orig_rid": _stringify_field(row.get("orig_rid")),
        "tenant_id": tenant_val,
        "custom_fields": custom_fields,
        "comment": comment_val,
        "notes": notable_notes,
        "notes_count": notable_notes_cnt,
        "latest_note": notable_latest_note,
        "source_backend": "spl_fallback",
        "_time": _stringify_field(row.get("_time")),
        "raw": dict(row),
    }


def extract_es_finding_rows(result: Any) -> list[dict[str, Any]]:
    """Extract normalized finding/notable rows from a dict or sequence API response."""
    if isinstance(result, Mapping):
        raw_items = result.get("items")
        if isinstance(raw_items, Sequence) and not isinstance(raw_items, (str, bytes, bytearray)):
            return [dict(row) for row in raw_items if isinstance(row, Mapping)]
        return []
    if isinstance(result, Sequence) and not isinstance(result, (str, bytes, bytearray)):
        return [dict(row) for row in result if isinstance(row, Mapping)]
    return []


def compute_es_earliest_for_items(
    items: Sequence[Mapping[str, Any]],
    *,
    default: str = "-30d",
    buffer_seconds: int = 86400,
) -> str:
    """Compute a non-empty Splunk ES ``earliest`` bound covering ``items`` (never ``'0'``)."""
    min_ep: float | None = None
    for item in items:
        if not isinstance(item, Mapping):
            continue
        raw_val = item.get("raw")
        raw_sub: Mapping[str, Any] = raw_val if isinstance(raw_val, Mapping) else {}
        found_item_ep = False
        for container in (item, raw_sub):
            for key in ("_time", "time", "timestamp", "create_time", "created"):
                val = container.get(key)
                if val is None or val == "":
                    continue
                ep: float | None = None
                try:
                    num = float(val)
                    if num > 1_000_000_000:
                        ep = num
                except (TypeError, ValueError):
                    parsed = parse_iso_datetime(str(val).strip())
                    if parsed is not None:
                        ep = parsed[0].astimezone(UTC).timestamp()
                if ep is not None:
                    if min_ep is None or ep < min_ep:
                        min_ep = ep
                    found_item_ep = True
                    break
            if found_item_ep:
                break
    if min_ep is not None:
        return str(max(1, int(min_ep) - max(0, int(buffer_seconds))))
    return default


def extract_es_finding_time(item: Mapping[str, Any] | None) -> str | None:
    """Return a clean epoch string for ``finding_time`` from an ES finding dict, or ``None``."""
    if not isinstance(item, Mapping):
        return None
    raw_val = item.get("raw")
    raw_sub: Mapping[str, Any] = raw_val if isinstance(raw_val, Mapping) else {}
    for container in (item, raw_sub):
        for key in ("_time", "time", "timestamp", "create_time", "created"):
            val = container.get(key)
            if val is None or val == "":
                continue
            try:
                num = float(val)
                if num > 1_000_000_000:
                    return str(int(num))
            except (TypeError, ValueError):
                parsed = parse_iso_datetime(str(val).strip())
                if parsed is not None:
                    ep = parsed[0].astimezone(UTC).timestamp()
                    if ep > 1_000_000_000:
                        return str(int(ep))
    return None


class SplunkESCapabilityCacheMixin:
    """Thread-safe TTL cache for Mission Control v2 / KVStore endpoint availability."""

    def _cap_state(self) -> tuple[dict[str, tuple[bool, float]], threading.Lock]:
        cache = getattr(self, "_cap_cache", None)
        lock = getattr(self, "_cap_lock", None)
        if cache is None or lock is None:
            cache = {}
            lock = threading.Lock()
            self._cap_cache = cache
            self._cap_lock = lock
        return cache, lock

    def _get_cap(self, name: str, ttl_seconds: float = 600.0) -> bool | None:
        cache, lock = self._cap_state()
        with lock:
            rec = cache.get(name)
            if rec is None:
                return None
            supported, ts = rec
            if (time.monotonic() - ts) >= ttl_seconds:
                cache.pop(name, None)
                return None
            return supported

    def _set_cap(self, name: str, supported: bool) -> None:
        cache, lock = self._cap_state()
        with lock:
            cache[name] = (bool(supported), time.monotonic())

    def reset_capability_cache(self) -> None:
        """Clear memoized MC v2 / KVStore endpoint capability flags."""
        cache, lock = self._cap_state()
        with lock:
            cache.clear()


def load_splunk_es_saved_views(
    *,
    settings_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Load custom saved Splunk ES queue views from ``splunk_es_saved_views`` setting."""
    raw = get_effective_setting("splunk_es_saved_views", settings_path=settings_path)
    if not raw or not raw.strip():
        return []
    try:
        loaded: Any = json.loads(raw)
    except ValueError:
        return []

    items: list[dict[str, Any]] = []
    if isinstance(loaded, list):
        for entry in loaded:
            if isinstance(entry, dict) and str(entry.get("id") or entry.get("label") or "").strip():
                items.append(dict(entry))
    elif isinstance(loaded, dict):
        for view_id, entry in loaded.items():
            if isinstance(entry, dict):
                copy_entry = dict(entry)
                copy_entry.setdefault("id", str(view_id))
                items.append(copy_entry)
    return items


def save_splunk_es_saved_view(
    view: Mapping[str, Any],
    *,
    settings_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Persist or update a custom Splunk ES queue view in ``splunk_es_saved_views``."""
    view_id = str(view.get("id") or "").strip()
    label = str(view.get("label") or view_id).strip()
    if not view_id:
        raise ValueError("Saved view 'id' is required.")
    clean_view = dict(view)
    clean_view["id"] = view_id
    clean_view["label"] = label

    existing = load_splunk_es_saved_views(settings_path=settings_path)
    updated = [item for item in existing if str(item.get("id") or "") != view_id]
    updated.append(clean_view)
    serialized = json.dumps(updated, separators=(",", ":"), ensure_ascii=False)
    save_profile_settings({"splunk_es_saved_views": serialized}, settings_path=settings_path)
    return updated


def delete_splunk_es_saved_view(
    view_id: str,
    *,
    settings_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Remove a custom Splunk ES queue view by ID from ``splunk_es_saved_views``."""
    clean_id = str(view_id).strip()
    existing = load_splunk_es_saved_views(settings_path=settings_path)
    updated = [item for item in existing if str(item.get("id") or "") != clean_id]
    serialized = json.dumps(updated, separators=(",", ":"), ensure_ascii=False) if updated else None
    save_profile_settings({"splunk_es_saved_views": serialized}, settings_path=settings_path)
    return updated


def _validate_threat_collection(collection: str) -> str:
    """Validate and return a Splunk ES Threat Intelligence KV Store collection name."""
    clean = str(collection).strip()
    if clean not in THREAT_INTEL_COLLECTIONS:
        raise ValueError(
            f"Unsupported threat intelligence collection '{collection}'. "
            f"Valid collections: {', '.join(THREAT_INTEL_COLLECTIONS)}."
        )
    return clean


def _raise_for_es_response(response: requests.Response, endpoint: str, action: str) -> None:
    """Raise ``SplunkESError`` with parsed Splunk REST or MC v2 error messages on HTTP error."""
    messages: list[str] = []
    err_msg = ""
    try:
        payload = response.json()
        if isinstance(payload, dict):
            messages = _extract_splunk_message_list(payload)
            err_msg = _extract_splunk_messages(payload)
            if not err_msg:
                mc_msg = payload.get("message")
                mc_code = payload.get("code")
                req_id = payload.get("request_id")
                parts = [str(mc_msg)] if mc_msg else []
                if mc_code:
                    parts.append(f"code={mc_code}")
                if req_id:
                    parts.append(f"request_id={req_id}")
                results = payload.get("results")
                if isinstance(results, list) and results:
                    row_errs = [
                        str(r.get("error"))
                        for r in results
                        if isinstance(r, dict) and r.get("error")
                    ]
                    if row_errs:
                        messages.extend(row_errs)
                        parts.append(f"errors={'; '.join(row_errs[:5])}")
                err_msg = " | ".join(parts)
            if not err_msg:
                err_msg = response.text
        else:
            err_msg = response.text
    except ValueError:
        err_msg = response.text
    raise SplunkESError(
        f"Failed to {action} (HTTP {response.status_code}): {err_msg}",
        status_code=response.status_code,
        endpoint=endpoint,
        messages=messages,
    )
