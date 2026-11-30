"""Splunk Enterprise Security (ES) REST API, Mission Control v2, and SPL client."""

from __future__ import annotations

import copy
import json
import logging
import re
import threading
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal, Self
from urllib.parse import quote

import requests

from soclens.config import SplunkESTenantConfig, get_splunk_es_tenant_settings
from soclens.note_utils import extract_item_notes, summarize_notes
from soclens.settings import get_effective_setting, save_profile_settings
from soclens.splunk import (
    SplunkClient,
    _extract_splunk_message_list,
    _extract_splunk_messages,
    _safe_bool,
)
from soclens.timezone import parse_iso_datetime

logger = logging.getLogger("soclens.splunk_es")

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


_CLOSING_SCHEMA_TTL_SECONDS = 300.0
_MAX_BACKFILL_SECONDS = 7 * 86400
_DETECTION_FORBIDDEN_SPL_COMMANDS: frozenset[str] = frozenset(
    {
        "delete",
        "script",
        "runshellscript",
        "run",
        "dump",
        "curl",
        "http",
        "webhook",
        "dbxoutput",
        "sendemail",
        "outputlookup",
        "outputcsv",
        "outputtext",
        "outputtelemetry",
        "crawl",
        "put",
        "post",
        "patch",
        "rest",
    }
)
_DETECTION_COLLECT_COMMANDS: frozenset[str] = frozenset(
    {"collect", "tscollect", "mcollect", "meventcollect"}
)
_BACKFILL_REL_RE = re.compile(
    r"^\s*([+-]?\d+)\s*(s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|wk|wks|week|weeks|mon|month|months|q|qtr|quarter|y|yr|yrs|year|years)\s*(?:@([a-z0-9]+))?\s*$",
    re.IGNORECASE,
)
_BACKFILL_SNAP_RE = re.compile(r"^\s*@([a-z0-9]+)\s*$", re.IGNORECASE)
_BACKFILL_NUM_RE = re.compile(r"^\s*\d+(?:\.\d+)?\s*$")
_DETECTION_FIELD_ALIASES: dict[str, str] = {
    "spl": "search",
    "rba_modifiers": "action.risk.param._risk",
    "annotations": "action.correlationsearch.annotations",
    "drilldown_searches": "action.notable.param.drilldown_searches",
    "earliest_time": "dispatch.earliest_time",
    "latest_time": "dispatch.latest_time",
    "label": "action.correlationsearch.label",
    "version": "action.correlationsearch.version",
    "suppress": "alert.suppress",
    "suppress_fields": "alert.suppress.fields",
    "suppress_period": "alert.suppress.period",
    "rule_title": "action.notable.param.rule_title",
    "rule_description": "action.notable.param.rule_description",
    "severity": "action.notable.param.severity",
    "security_domain": "action.notable.param.security_domain",
    "next_steps": "action.notable.param.next_steps",
    "recommended_actions": "action.notable.param.recommended_actions",
    "drilldown_name": "action.notable.param.drilldown_name",
    "drilldown_search": "action.notable.param.drilldown_search",
    "risk_message": "action.risk.param._risk_message",
    "risk_score": "action.risk.param._risk_score",
}
_DETECTION_JSON_FIELDS: frozenset[str] = frozenset(
    {
        "action.risk.param._risk",
        "action.correlationsearch.annotations",
        "action.notable.param.drilldown_searches",
    }
)
_DETECTION_BOOL_FIELDS: frozenset[str] = frozenset(
    {
        "disabled",
        "is_scheduled",
        "realtime_schedule",
        "alert.suppress",
        "alert.digest_mode",
        "action.correlationsearch.enabled",
        "action.notable",
        "action.risk",
        "action.test_notable",
        "action.test_risk",
    }
)


def _encode_ns_segment(value: str, *, default: str) -> str:
    clean = str(value or "").strip() or default
    return "-" if clean == "-" else quote(clean, safe="")


def _parse_json_field(raw: Any, default: Any) -> Any:
    if raw is None:
        return copy.deepcopy(default)
    if isinstance(raw, (list, dict)):
        return copy.deepcopy(raw)
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return copy.deepcopy(default)
        try:
            parsed = json.loads(stripped)
        except ValueError:
            return copy.deepcopy(default)
        if type(parsed) is type(default):
            return parsed
    return copy.deepcopy(default)


def _validate_detection_spl(spl: str, *, allow_collect: bool = True) -> None:
    """Validate Splunk ES detection SPL without blocking ES macros or ``| collect``."""
    if not isinstance(spl, str):
        raise ValueError("Detection SPL must be a string.")
    if "\x00" in spl:
        raise ValueError("Detection SPL cannot contain null bytes.")
    stripped = spl.strip()
    if not stripped:
        raise ValueError("Detection SPL cannot be empty.")

    n = len(stripped)
    i = 0
    in_quote: str | None = None
    in_macro = False
    in_triple_comment = False
    bracket_depth = 0
    at_cmd_start = True

    while i < n:
        ch = stripped[i]

        if in_triple_comment:
            if stripped.startswith("```", i):
                in_triple_comment = False
                i += 3
                continue
            i += 1
            continue

        if in_macro:
            if ch == "`":
                in_macro = False
                at_cmd_start = False
            i += 1
            continue

        if in_quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue

        if stripped.startswith("```", i):
            in_triple_comment = True
            i += 3
            continue

        if ch == "`":
            in_macro = True
            i += 1
            continue

        if ch in ('"', "'"):
            in_quote = ch
            at_cmd_start = False
            i += 1
            continue

        if ch == ";":
            raise ValueError("Semicolons are not permitted in detection SPL.")

        if ch == "[":
            bracket_depth += 1
            at_cmd_start = True
            i += 1
            continue

        if ch == "]":
            if bracket_depth <= 0:
                raise ValueError("Unbalanced ']' in detection SPL.")
            bracket_depth -= 1
            at_cmd_start = False
            i += 1
            continue

        if ch == "|":
            at_cmd_start = True
            i += 1
            continue

        if ch.isspace():
            i += 1
            continue

        if at_cmd_start:
            j = i
            while j < n and (stripped[j].isalnum() or stripped[j] == "_"):
                j += 1
            token = stripped[i:j]
            # Look ahead past whitespace for '=' (implicit field=value search filter)
            k = j
            while k < n and stripped[k].isspace():
                k += 1
            if token and (k >= n or stripped[k] != "="):
                cmd = token.lower()
                if cmd in _DETECTION_FORBIDDEN_SPL_COMMANDS:
                    raise ValueError(
                        f"Destructive or restricted SPL command '{cmd}' is not permitted in ES detections."
                    )
                if not allow_collect and cmd in _DETECTION_COLLECT_COMMANDS:
                    raise ValueError(f"SPL command '{cmd}' is not permitted here.")
            at_cmd_start = False
            i = j if j > i else i + 1
            continue

        i += 1

    if in_quote is not None:
        raise ValueError("Unclosed string literal in detection SPL.")
    if in_macro:
        raise ValueError("Unclosed macro backtick in detection SPL.")
    if in_triple_comment:
        raise ValueError("Unclosed triple-backtick comment in detection SPL.")
    if bracket_depth != 0:
        raise ValueError("Unbalanced subsearch brackets '[' / ']' in detection SPL.")


def _apply_backfill_snap(dt: datetime, snap_unit: str) -> datetime:
    unit = snap_unit.strip().lower()
    if unit in ("s", "sec", "second"):
        return dt.replace(microsecond=0)
    if unit in ("m", "min", "minute"):
        return dt.replace(second=0, microsecond=0)
    if unit in ("h", "hr", "hour"):
        return dt.replace(minute=0, second=0, microsecond=0)
    if unit in ("d", "day"):
        return dt.replace(hour=0, minute=0, second=0, microsecond=0)
    if unit == "w" or (len(unit) == 2 and unit[0] == "w" and unit[1] in "0123456"):
        target_dow = 0 if unit == "w" else int(unit[1])  # Splunk 0=Sun..6=Sat
        cur_dow = (dt.weekday() + 1) % 7
        delta_days = (cur_dow - target_dow) % 7
        snapped = dt - timedelta(days=delta_days)
        return snapped.replace(hour=0, minute=0, second=0, microsecond=0)
    if unit in ("mon", "month", "q", "qtr", "quarter", "y", "yr", "year"):
        raise ValueError(
            f"Unsupported backfill snap unit '@{unit}': month/quarter/year spans are disallowed."
        )
    raise ValueError(f"Unrecognized Splunk snap unit '@{snap_unit}'.")


def _parse_backfill_time(raw: str, *, now_ref: datetime) -> datetime:
    cleaned = str(raw or "").strip()
    if not cleaned:
        raise ValueError("Backfill time expression cannot be empty.")

    low = cleaned.lower()
    if low == "now":
        return now_ref

    snap_match = _BACKFILL_SNAP_RE.fullmatch(cleaned)
    if snap_match:
        return _apply_backfill_snap(now_ref, snap_match.group(1))

    rel_match = _BACKFILL_REL_RE.fullmatch(cleaned)
    if rel_match:
        amount = int(rel_match.group(1))
        unit_raw = rel_match.group(2).lower()
        snap_raw = rel_match.group(3)

        try:
            if unit_raw in ("s", "sec", "secs", "second", "seconds"):
                delta = timedelta(seconds=amount)
            elif unit_raw in ("m", "min", "mins", "minute", "minutes"):
                delta = timedelta(minutes=amount)
            elif unit_raw in ("h", "hr", "hrs", "hour", "hours"):
                delta = timedelta(hours=amount)
            elif unit_raw in ("d", "day", "days"):
                delta = timedelta(days=amount)
            elif unit_raw in ("w", "wk", "wks", "week", "weeks"):
                delta = timedelta(weeks=amount)
            else:
                raise ValueError(
                    f"Backfill unit '{unit_raw}' is not permitted; maximum backfill window is 7 days."
                )
            dt = now_ref + delta
        except OverflowError as exc:
            raise ValueError(f"Backfill relative time out of range: {raw!r}") from exc
        if snap_raw:
            dt = _apply_backfill_snap(dt, snap_raw)
        return dt

    if _BACKFILL_NUM_RE.fullmatch(cleaned):
        epoch_val = float(cleaned)
        try:
            return datetime.fromtimestamp(epoch_val, tz=UTC)
        except (OverflowError, OSError, ValueError) as exc:
            raise ValueError(f"Backfill time epoch out of range: {raw!r}") from exc

    parsed_iso = parse_iso_datetime(cleaned)
    if parsed_iso is not None:
        dt_iso, _has_time = parsed_iso
        return dt_iso.astimezone(UTC)
    raise ValueError(f"Unparseable Splunk backfill time expression: {raw!r}")


def validate_backfill_window(
    earliest_time: str,
    latest_time: str,
    *,
    now_ref: datetime | None = None,
) -> tuple[datetime, datetime]:
    """Parse and validate a bounded (<= 7 day) ES detection backfill window."""
    ref = now_ref or datetime.now(UTC)
    earliest_dt = _parse_backfill_time(earliest_time, now_ref=ref)
    latest_dt = _parse_backfill_time(latest_time, now_ref=ref)
    if latest_dt <= earliest_dt:
        raise ValueError(
            f"Backfill latest_time ({latest_time!r}) must be strictly after earliest_time ({earliest_time!r})."
        )
    span_seconds = (latest_dt - earliest_dt).total_seconds()
    if span_seconds > _MAX_BACKFILL_SECONDS:
        raise ValueError(
            f"Backfill window ({span_seconds / 86400:.2f} days) exceeds the 7-day maximum."
        )
    return earliest_dt, latest_dt


class SplunkESClient:
    """Splunk Enterprise Security (ES) REST, Mission Control v2, and SPL client."""

    def __init__(
        self,
        *,
        splunk_client: SplunkClient | None = None,
        host: str | None = None,
        token: str | None = None,
        username: str | None = None,
        password: str | None = None,
        app: str | None = SPLUNK_ES_APP,
        verify_ssl: bool | str | None = None,
        session: requests.Session | None = None,
        request_timeout: float = 15.0,
        max_retries: int = 3,
        backoff_base: float = 0.5,
        poll_interval: float = 2.0,
        stop_event: threading.Event | None = None,
        rate_limit_enabled: bool | None = None,
    ) -> None:
        if splunk_client is not None:
            self.client = splunk_client
            self._owns_client = False
            self.app = (app or splunk_client.app or SPLUNK_ES_APP).strip()
            self.stop_event: threading.Event | None = stop_event or getattr(
                splunk_client, "stop_event", None
            )
        else:
            target_app = (app or SPLUNK_ES_APP).strip() or SPLUNK_ES_APP
            self.client = SplunkClient(
                host=host,
                token=token,
                username=username,
                password=password,
                app=target_app,
                verify_ssl=verify_ssl,
                session=session,
                request_timeout=request_timeout,
                max_retries=max_retries,
                backoff_base=backoff_base,
                poll_interval=poll_interval,
                stop_event=stop_event,
                rate_limit_enabled=rate_limit_enabled,
            )
            self._owns_client = True
            self.app = self.client.app
            self.stop_event = getattr(self.client, "stop_event", stop_event)
        self.host = self.client.host
        self._discovered_custom_fields: list[dict[str, str]] | None = None
        self._closing_schema_cache: tuple[float, dict[str, Any]] | None = None

    def close(self) -> None:
        """Close the underlying ``SplunkClient`` if owned by this ES client."""
        if self._owns_client:
            self.client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Notable Events
    # ------------------------------------------------------------------

    def list_notables(
        self,
        *,
        earliest: str = "-24h",
        latest: str = "now",
        urgency: str | None = None,
        status: str | None = None,
        owner: str | None = None,
        rule_name: str | None = None,
        search_text: str | None = None,
        limit: int = 100,
        timeout: int = 120,
    ) -> list[dict[str, Any]]:
        """Query Splunk ES Notable Events using the `` `notable` `` SPL macro."""
        safe_limit = max(1, int(limit))
        clauses: list[str] = ["`notable`"]

        if urgency and urgency.strip():
            clean_urgency = urgency.strip().lower()
            if clean_urgency not in NOTABLE_URGENCIES:
                raise ValueError(
                    f"Unsupported urgency '{urgency}'. "
                    f"Valid urgencies: {', '.join(NOTABLE_URGENCIES)}."
                )
            clauses.append(f'| search urgency="{_escape_spl_string(clean_urgency)}"')

        if status is not None and str(status).strip():
            status_code = normalize_notable_status(status)
            status_lbl = NOTABLE_STATUS_LABELS[status_code]
            clauses.append(
                f'| search (status={status_code} OR status_label="{_escape_spl_string(status_lbl)}")'
            )

        if owner and owner.strip():
            clauses.append(f'| search owner="{_escape_spl_string(owner)}"')

        if rule_name and rule_name.strip():
            clauses.append(f'| search rule_name="*{_escape_spl_string(rule_name)}*"')

        if search_text and search_text.strip():
            clauses.append(f'| search "*{_escape_spl_string(search_text)}*"')

        clauses.append(f"| head {safe_limit}")
        spl = " ".join(clauses)

        res = self.client.run_search(
            spl,
            earliest=earliest,
            latest=latest,
            app=self.app,
            count=safe_limit,
            timeout=timeout,
        )
        if res.get("status") != "success":
            raise SplunkESError(
                str(res.get("error_message") or "Failed to query Splunk ES notable events."),
                messages=list(res.get("messages") or []),
            )
        rows = res.get("results") or []
        return [_normalize_notable_row(row) for row in rows if isinstance(row, dict)]

    def update_notable(
        self,
        event_ids: list[str],
        *,
        status: int | str | None = None,
        urgency: str | None = None,
        owner: str | None = None,
        disposition: str | None = None,
        comment: str | None = None,
        step_through_in_progress: bool = True,
    ) -> dict[str, Any]:
        """Update one or more Splunk ES notable events via ``/services/notable_update``."""
        clean_ids = [str(eid).strip() for eid in event_ids if str(eid).strip()]
        if not clean_ids:
            raise ValueError("At least one notable event_id is required.")

        payload: dict[str, Any] = {"ruleUIDs": clean_ids}
        has_mutation = False

        if status is not None and str(status).strip() != "":
            status_raw = str(status).strip()
            if step_through_in_progress and self.is_closed_status(status_raw):
                self.update_notable(
                    clean_ids,
                    status=2,
                    owner=owner,
                    step_through_in_progress=False,
                )
            try:
                payload["status"] = str(normalize_notable_status(status))
            except ValueError:
                _, resolved_code = self._resolve_status_label_and_code(status)
                if resolved_code.isdigit():
                    payload["status"] = resolved_code
                else:
                    raise
            has_mutation = True

        if urgency is not None and urgency.strip():
            clean_urgency = urgency.strip().lower()
            if clean_urgency not in NOTABLE_URGENCIES:
                raise ValueError(
                    f"Unsupported urgency '{urgency}'. "
                    f"Valid urgencies: {', '.join(NOTABLE_URGENCIES)}."
                )
            payload["urgency"] = clean_urgency
            has_mutation = True

        if owner is not None and owner.strip():
            payload["newOwner"] = owner.strip()
            has_mutation = True

        if disposition is not None and disposition.strip():
            payload["disposition"] = disposition.strip()
            has_mutation = True

        if comment is not None and comment.strip():
            payload["comment"] = comment.strip()
            has_mutation = True

        if not has_mutation:
            raise ValueError(
                "At least one update field (status, urgency, owner, disposition, or comment) "
                "must be provided."
            )

        endpoint = "/services/notable_update?output_mode=json"
        response = self.client._request("POST", endpoint, data=payload)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, "update notable event(s)")

        try:
            body = response.json()
        except ValueError:
            body = {"success": True, "ruleUIDs": clean_ids}
        if not isinstance(body, dict):
            return {"success": True, "ruleUIDs": clean_ids, "response": body}
        return body

    # ------------------------------------------------------------------
    # Correlation Searches
    # ------------------------------------------------------------------

    def list_correlation_searches(
        self,
        search_filter: str | None = None,
        count: int = 200,
    ) -> list[dict[str, Any]]:
        """List Splunk ES correlation searches from saved searches."""
        safe_count = max(0, int(count))
        endpoint = (
            f"/servicesNS/nobody/{SPLUNK_ES_APP}/saved/searches"
            f"?output_mode=json&count={safe_count}"
        )
        response = self.client._request("GET", endpoint)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, "list correlation searches")

        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned when listing correlation searches: {exc}",
                endpoint=endpoint,
            ) from exc

        entries = payload.get("entry", []) if isinstance(payload, dict) else []
        needle = search_filter.strip().lower() if search_filter else ""
        results: list[dict[str, Any]] = []

        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                content = entry.get("content")
                if not isinstance(content, dict):
                    content = {}
                acl = entry.get("acl")
                if not isinstance(acl, dict):
                    acl = {}

                action_notable = _safe_bool(content.get("action.notable"), False)
                action_risk = _safe_bool(content.get("action.risk"), False)
                corr_enabled = _safe_bool(content.get("action.correlationsearch.enabled"), False)
                if not (action_notable or action_risk or corr_enabled):
                    continue

                name = str(entry.get("name") or "")
                label = str(content.get("action.correlationsearch.label") or name)
                description = str(content.get("description") or "")
                search_spl = str(content.get("search") or "")

                if needle and not (
                    needle in name.lower()
                    or needle in label.lower()
                    or needle in description.lower()
                    or needle in search_spl.lower()
                ):
                    continue

                disabled = _safe_bool(content.get("disabled"), False)
                results.append(
                    {
                        "name": name,
                        "label": label,
                        "app": str(acl.get("app") or SPLUNK_ES_APP),
                        "description": description,
                        "search": search_spl,
                        "cron_schedule": str(content.get("cron_schedule") or ""),
                        "disabled": disabled,
                        "enabled": not disabled,
                        "action_notable": action_notable,
                        "action_risk": action_risk,
                        "security_domain": str(
                            content.get("action.notable.param.security_domain") or ""
                        ),
                        "severity": str(content.get("action.notable.param.severity") or ""),
                        "raw": content,
                    }
                )
        return results

    def set_correlation_search_enabled(self, name: str, enabled: bool) -> dict[str, Any]:
        """Enable or disable a Splunk ES correlation search by name."""
        clean_name = str(name).strip()
        if not clean_name:
            raise ValueError("Correlation search name is required.")
        quoted_name = quote(clean_name, safe="")
        endpoint = (
            f"/servicesNS/nobody/{SPLUNK_ES_APP}/saved/searches/{quoted_name}?output_mode=json"
        )
        disabled_val = "0" if enabled else "1"
        response = self.client._request("POST", endpoint, data={"disabled": disabled_val})
        if response.status_code not in (200, 201):
            _raise_for_es_response(
                response,
                endpoint,
                f"{'enable' if enabled else 'disable'} correlation search '{clean_name}'",
            )
        try:
            body = response.json()
        except ValueError:
            body = {}
        return {
            "name": clean_name,
            "enabled": bool(enabled),
            "disabled": not bool(enabled),
            "response": body,
        }

    # ------------------------------------------------------------------
    # ES 8.5–8.8 Detections Workbench (saved/searches + SA-TestModeControl)
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_detection_fields(fields: Mapping[str, Any]) -> dict[str, str]:
        normalized: dict[str, Any] = {}
        for raw_key, raw_val in fields.items():
            key = str(raw_key or "").strip()
            if not key or raw_val is None:
                continue
            target_key = _DETECTION_FIELD_ALIASES.get(key, key)
            normalized[target_key] = raw_val

        if "search" in normalized:
            _validate_detection_spl(str(normalized["search"]), allow_collect=True)

        form_data: dict[str, str] = {}
        for key, val in normalized.items():
            if key in _DETECTION_JSON_FIELDS or isinstance(val, (list, dict)):
                form_data[key] = json.dumps(val, ensure_ascii=False)
            elif key in _DETECTION_BOOL_FIELDS or isinstance(val, bool):
                form_data[key] = "1" if _safe_bool(val, False) else "0"
            else:
                form_data[key] = str(val)
        return form_data

    @staticmethod
    def _detect_action_capabilities(content: Mapping[str, Any]) -> tuple[bool, bool]:
        notable_keys_present = any(
            content.get(k) is not None and str(content.get(k)).strip() != ""
            for k in ("action.notable", "action.test_notable")
        )
        has_notable = _safe_bool(content.get("action.notable"), False) or _safe_bool(
            content.get("action.test_notable"), False
        )
        has_risk = (
            _safe_bool(content.get("action.risk"), False)
            or _safe_bool(content.get("action.test_risk"), False)
            or bool(str(content.get("action.risk.param._risk") or "").strip())
            or bool(str(content.get("action.risk.param._risk_message") or "").strip())
        )
        if not has_notable and not notable_keys_present:
            if str(content.get("action.notable.param.rule_title") or "").strip():
                has_notable = True
        if not has_notable and not has_risk:
            has_notable = True
        return has_notable, has_risk

    def list_es_detections(
        self,
        *,
        app: str = "-",
        owner: str = "-",
        search_filter: str | None = None,
        count: int = 250,
    ) -> list[dict[str, Any]]:
        """List Splunk ES 8.5–8.8 Event-Based and Finding-Based Detections across apps."""
        safe_count = max(0, int(count))
        q_owner = _encode_ns_segment(owner, default="-")
        q_app = _encode_ns_segment(app, default="-")
        endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches?output_mode=json&count={safe_count}"
        response = self.client._request("GET", endpoint)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, "list ES detections")

        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned when listing ES detections: {exc}",
                endpoint=endpoint,
            ) from exc

        entries = payload.get("entry", []) if isinstance(payload, dict) else []
        needle = search_filter.strip().lower() if search_filter else ""
        results: list[dict[str, Any]] = []

        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                content = entry.get("content")
                if not isinstance(content, dict):
                    content = {}
                acl = entry.get("acl")
                if not isinstance(acl, dict):
                    acl = {}

                corr_enabled = _safe_bool(content.get("action.correlationsearch.enabled"), False)
                corr_label = str(content.get("action.correlationsearch.label") or "").strip()
                action_notable = _safe_bool(content.get("action.notable"), False)
                action_risk = _safe_bool(content.get("action.risk"), False)
                action_test_notable = _safe_bool(content.get("action.test_notable"), False)
                action_test_risk = _safe_bool(content.get("action.test_risk"), False)

                if not (
                    corr_enabled
                    or corr_label
                    or action_notable
                    or action_risk
                    or action_test_notable
                    or action_test_risk
                ):
                    continue

                name = str(entry.get("name") or "")
                label = corr_label or name
                det_app = str(acl.get("app") or (app if app != "-" else SPLUNK_ES_APP))
                det_owner = str(acl.get("owner") or (owner if owner != "-" else "nobody"))
                description = str(content.get("description") or "")
                search_spl = str(content.get("search") or "")

                if needle and not (
                    needle in name.lower()
                    or needle in label.lower()
                    or needle in description.lower()
                    or needle in search_spl.lower()
                    or needle in det_app.lower()
                ):
                    continue

                disabled = _safe_bool(content.get("disabled"), False)
                if disabled:
                    operational_mode = "Off"
                elif (action_test_notable or action_test_risk) and not (action_notable or action_risk):
                    operational_mode = "Testing"
                else:
                    operational_mode = "On"

                search_low = search_spl.lower()
                is_fbd = any(
                    tok in search_low
                    for tok in (
                        "index=risk",
                        "index=\"risk\"",
                        "risk.all_risk",
                        "common_fbd_fields",
                        "is_finding_group",
                    )
                )
                detection_type = "FBD" if is_fbd else "EBD"

                rba_modifiers = _parse_json_field(content.get("action.risk.param._risk"), [])
                annotations = _parse_json_field(
                    content.get("action.correlationsearch.annotations"), {}
                )
                drilldown_searches = _parse_json_field(
                    content.get("action.notable.param.drilldown_searches"), []
                )
                version = str(
                    content.get("action.correlationsearch.version")
                    or (annotations.get("version") if isinstance(annotations, dict) else "")
                    or "1.0"
                ).strip()

                results.append(
                    {
                        "id": f"{det_app}/{name}",
                        "name": name,
                        "label": label,
                        "app": det_app,
                        "owner": det_owner,
                        "detection_type": detection_type,
                        "operational_mode": operational_mode,
                        "disabled": disabled,
                        "enabled": not disabled,
                        "is_scheduled": _safe_bool(content.get("is_scheduled"), False),
                        "search": search_spl,
                        "description": description,
                        "cron_schedule": str(content.get("cron_schedule") or ""),
                        "allow_skew": str(content.get("allow_skew") or ""),
                        "earliest_time": str(content.get("dispatch.earliest_time") or ""),
                        "latest_time": str(content.get("dispatch.latest_time") or ""),
                        "throttle": {
                            "suppress": _safe_bool(content.get("alert.suppress"), False),
                            "fields": str(content.get("alert.suppress.fields") or ""),
                            "period": str(content.get("alert.suppress.period") or ""),
                        },
                        "finding_params": {
                            "rule_title": str(content.get("action.notable.param.rule_title") or ""),
                            "rule_description": str(
                                content.get("action.notable.param.rule_description") or ""
                            ),
                            "severity": str(content.get("action.notable.param.severity") or ""),
                            "security_domain": str(
                                content.get("action.notable.param.security_domain") or ""
                            ),
                            "drilldown_name": str(
                                content.get("action.notable.param.drilldown_name") or ""
                            ),
                            "drilldown_search": str(
                                content.get("action.notable.param.drilldown_search") or ""
                            ),
                            "drilldown_searches": drilldown_searches,
                            "next_steps": str(content.get("action.notable.param.next_steps") or ""),
                        },
                        "rba_modifiers": rba_modifiers,
                        "annotations": annotations,
                        "version": version,
                        "action_notable": action_notable,
                        "action_risk": action_risk,
                        "action_test_notable": action_test_notable,
                        "action_test_risk": action_test_risk,
                        "raw": content,
                    }
                )
        return results

    def set_detection_operational_mode(
        self,
        name: str,
        mode: Literal["On", "Testing", "Off"],
        *,
        app: str = SPLUNK_ES_APP,
        owner: str = "nobody",
    ) -> dict[str, Any]:
        """Set a detection's operational mode (``On`` / ``Testing`` / ``Off``) via ``POST``."""
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("Detection name is required.")
        if mode not in ("On", "Testing", "Off"):
            raise ValueError(f"Unsupported operational mode {mode!r}; expected On, Testing, or Off.")
        clean_app = str(app or "").strip()
        clean_owner = str(owner or "").strip()
        if not clean_app or clean_app == "-":
            raise ValueError("A concrete Splunk app name is required for detection mutations.")
        if not clean_owner or clean_owner == "-":
            raise ValueError("A concrete Splunk owner (e.g. 'nobody') is required for detection mutations.")

        q_owner = quote(clean_owner, safe="")
        q_app = quote(clean_app, safe="")
        q_name = quote(clean_name, safe="")
        endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches/{q_name}?output_mode=json"

        get_resp = self.client._request("GET", endpoint)
        if get_resp.status_code != 200:
            _raise_for_es_response(get_resp, endpoint, f"inspect ES detection '{clean_name}'")
        try:
            get_payload = get_resp.json()
        except ValueError:
            get_payload = {}
        entries = get_payload.get("entry") if isinstance(get_payload, dict) else None
        content: Mapping[str, Any] = {}
        if isinstance(entries, list) and entries and isinstance(entries[0], Mapping):
            raw_content = entries[0].get("content")
            if isinstance(raw_content, Mapping):
                content = raw_content

        has_notable, has_risk = self._detect_action_capabilities(content)

        if mode == "Off":
            form_data: dict[str, str] = {"disabled": "1"}
        elif mode == "Testing":
            form_data = {
                "disabled": "0",
                "is_scheduled": "1",
                "action.notable": "0",
                "action.risk": "0",
                "action.test_notable": "1" if has_notable else "0",
                "action.test_risk": "1" if has_risk else "0",
            }
        else:
            form_data = {
                "disabled": "0",
                "is_scheduled": "1",
                "action.notable": "1" if has_notable else "0",
                "action.risk": "1" if has_risk else "0",
                "action.test_notable": "0",
                "action.test_risk": "0",
            }

        post_resp = self.client._request("POST", endpoint, data=form_data)
        if post_resp.status_code not in (200, 201):
            _raise_for_es_response(
                post_resp, endpoint, f"set operational mode '{mode}' on ES detection '{clean_name}'"
            )
        try:
            post_body = post_resp.json()
        except ValueError:
            post_body = {}

        return {
            "name": clean_name,
            "app": clean_app,
            "owner": clean_owner,
            "mode": mode,
            "operational_mode": mode,
            "has_notable": has_notable,
            "has_risk": has_risk,
            "disabled": mode == "Off",
            "enabled": mode != "Off",
            "payload": form_data,
            "response": post_body,
        }

    def update_es_detection(
        self,
        name: str,
        fields: Mapping[str, Any],
        *,
        app: str = SPLUNK_ES_APP,
        owner: str = "nobody",
    ) -> dict[str, Any]:
        """Update an existing Splunk ES detection stanza via ``POST`` (never ``PUT``)."""
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("Detection name is required.")
        if not isinstance(fields, Mapping) or not fields:
            raise ValueError("At least one field update is required.")
        clean_app = str(app or "").strip()
        clean_owner = str(owner or "").strip()
        if not clean_app or clean_app == "-":
            raise ValueError("A concrete Splunk app name is required for detection updates.")
        if not clean_owner or clean_owner == "-":
            raise ValueError("A concrete Splunk owner is required for detection updates.")

        form_data = self._normalize_detection_fields(fields)
        if not form_data:
            raise ValueError("No valid fields provided to update ES detection.")

        q_owner = quote(clean_owner, safe="")
        q_app = quote(clean_app, safe="")
        q_name = quote(clean_name, safe="")
        endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches/{q_name}?output_mode=json"
        response = self.client._request("POST", endpoint, data=form_data)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, f"update ES detection '{clean_name}'")
        try:
            body = response.json()
        except ValueError:
            body = {}
        return {
            "name": clean_name,
            "app": clean_app,
            "owner": clean_owner,
            "updated_fields": sorted(form_data.keys()),
            "payload": form_data,
            "response": body,
        }

    def clone_es_detection_version(
        self,
        name: str,
        new_version_label: str,
        overrides: Mapping[str, Any] | None = None,
        *,
        app: str = SPLUNK_ES_APP,
        owner: str = "nobody",
    ) -> dict[str, Any]:
        """Clone a detection stanza into a versioned ``Testing`` draft via ``POST``."""
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("Source detection name is required.")
        clean_ver = str(new_version_label or "").strip()
        if not clean_ver:
            raise ValueError("new_version_label is required.")
        clean_app = str(app or "").strip()
        clean_owner = str(owner or "").strip()
        if not clean_app or clean_app == "-":
            raise ValueError("A concrete Splunk app name is required for cloning detections.")
        if not clean_owner or clean_owner == "-":
            raise ValueError("A concrete Splunk owner is required for cloning detections.")

        q_owner = quote(clean_owner, safe="")
        q_app = quote(clean_app, safe="")
        q_name = quote(clean_name, safe="")
        get_endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches/{q_name}?output_mode=json"
        get_resp = self.client._request("GET", get_endpoint)
        if get_resp.status_code != 200:
            _raise_for_es_response(get_resp, get_endpoint, f"read source ES detection '{clean_name}'")
        try:
            get_payload = get_resp.json()
        except ValueError:
            get_payload = {}
        entries = get_payload.get("entry") if isinstance(get_payload, dict) else None
        source_content: Mapping[str, Any] = {}
        if isinstance(entries, list) and entries and isinstance(entries[0], Mapping):
            raw_content = entries[0].get("content")
            if isinstance(raw_content, Mapping):
                source_content = raw_content

        copy_keys = (
            "search",
            "description",
            "cron_schedule",
            "allow_skew",
            "schedule_priority",
            "realtime_schedule",
            "dispatch.earliest_time",
            "dispatch.latest_time",
            "alert_type",
            "alert_comparator",
            "alert_threshold",
            "alert_condition",
            "alert.digest_mode",
            "alert.suppress",
            "alert.suppress.fields",
            "alert.suppress.period",
            "action.correlationsearch.enabled",
            "action.correlationsearch.label",
            "action.correlationsearch.annotations",
            "action.notable.param.rule_title",
            "action.notable.param.rule_description",
            "action.notable.param.security_domain",
            "action.notable.param.severity",
            "action.notable.param.drilldown_name",
            "action.notable.param.drilldown_search",
            "action.notable.param.drilldown_searches",
            "action.notable.param.next_steps",
            "action.notable.param.recommended_actions",
            "action.risk.param._risk_message",
            "action.risk.param._risk",
            "action.risk.param._risk_score",
        )
        base_fields: dict[str, Any] = {}
        for k in copy_keys:
            if k in source_content and source_content[k] is not None and str(source_content[k]) != "":
                base_fields[k] = source_content[k]

        override_dict = dict(overrides) if overrides else {}
        custom_clone_name = str(override_dict.pop("name", "") or "").strip()
        clone_name = custom_clone_name or f"{clean_name} - {clean_ver}"

        merged_raw: dict[str, Any] = dict(base_fields)
        merged_raw.update(override_dict)
        form_data = self._normalize_detection_fields(merged_raw)

        # Determine notable vs risk intent from combined source + overrides
        combined_for_intent: dict[str, Any] = dict(source_content)
        combined_for_intent.update(form_data)
        has_notable, has_risk = self._detect_action_capabilities(combined_for_intent)

        # Force SA-TestModeControl Testing mode on cloned version
        form_data["name"] = clone_name
        form_data["disabled"] = "0"
        form_data["is_scheduled"] = "1"
        form_data["action.correlationsearch.enabled"] = "1"
        form_data["action.correlationsearch.version"] = clean_ver
        form_data["action.notable"] = "0"
        form_data["action.risk"] = "0"
        form_data["action.test_notable"] = "1" if has_notable else "0"
        form_data["action.test_risk"] = "1" if has_risk else "0"

        annotations = _parse_json_field(form_data.get("action.correlationsearch.annotations"), {})
        if not isinstance(annotations, dict):
            annotations = {}
        annotations["version"] = clean_ver
        form_data["action.correlationsearch.annotations"] = json.dumps(
            annotations, ensure_ascii=False
        )

        create_endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches?output_mode=json"
        post_resp = self.client._request("POST", create_endpoint, data=form_data)
        if post_resp.status_code not in (200, 201):
            _raise_for_es_response(
                post_resp, create_endpoint, f"clone ES detection '{clean_name}' as '{clone_name}'"
            )
        try:
            post_body = post_resp.json()
        except ValueError:
            post_body = {}
        return {
            "source_name": clean_name,
            "name": clone_name,
            "version": clean_ver,
            "operational_mode": "Testing",
            "app": clean_app,
            "owner": clean_owner,
            "payload": form_data,
            "response": post_body,
        }

    def dispatch_es_detection_backfill(
        self,
        name: str,
        earliest_time: str,
        latest_time: str,
        *,
        app: str = SPLUNK_ES_APP,
        owner: str = "nobody",
        trigger_actions: bool = True,
    ) -> dict[str, Any]:
        """Dispatch a bounded (<= 7 day) historical backfill run for an ES detection via ``POST``."""
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("Detection name is required.")
        clean_app = str(app or "").strip()
        clean_owner = str(owner or "").strip()
        if not clean_app or clean_app == "-":
            raise ValueError("A concrete Splunk app name is required for backfill dispatch.")
        if not clean_owner or clean_owner == "-":
            raise ValueError("A concrete Splunk owner is required for backfill dispatch.")

        earliest_dt, latest_dt = validate_backfill_window(earliest_time, latest_time)

        q_owner = quote(clean_owner, safe="")
        q_app = quote(clean_app, safe="")
        q_name = quote(clean_name, safe="")
        endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches/{q_name}/dispatch?output_mode=json"
        form_data = {
            "dispatch.earliest_time": str(earliest_time).strip(),
            "dispatch.latest_time": str(latest_time).strip(),
            "trigger_actions": "1" if trigger_actions else "0",
            "force_dispatch": "1",
        }
        response = self.client._request("POST", endpoint, data=form_data)
        if response.status_code not in (200, 201):
            _raise_for_es_response(
                response, endpoint, f"dispatch backfill for ES detection '{clean_name}'"
            )
        try:
            body = response.json()
        except ValueError:
            body = {}
        return {
            "name": clean_name,
            "app": clean_app,
            "owner": clean_owner,
            "sid": str(body.get("sid") or "") if isinstance(body, dict) else "",
            "earliest_time": str(earliest_time).strip(),
            "latest_time": str(latest_time).strip(),
            "window_seconds": round((latest_dt - earliest_dt).total_seconds(), 3),
            "trigger_actions": bool(trigger_actions),
            "payload": form_data,
            "response": body,
        }

    # ------------------------------------------------------------------
    # Threat Intelligence KV Store
    # ------------------------------------------------------------------

    def list_threat_collections(self) -> tuple[str, ...]:
        """Return supported Splunk ES Threat Intelligence KV Store collection names."""
        return THREAT_INTEL_COLLECTIONS

    def query_threat_intel(
        self,
        collection: str,
        *,
        query: dict[str, Any] | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Query entries from a Splunk ES Threat Intelligence KV Store collection."""
        clean_col = _validate_threat_collection(collection)
        endpoint = (
            f"/servicesNS/nobody/{SPLUNK_TI_APP}/storage/collections/data/{clean_col}"
        )
        params: dict[str, Any] = {}
        safe_limit = max(0, int(limit))
        if safe_limit > 0:
            params["limit"] = safe_limit
        if query is not None:
            params["query"] = json.dumps(query, ensure_ascii=False)

        response = self.client._request("GET", endpoint, params=params or None)
        if response.status_code != 200:
            _raise_for_es_response(
                response,
                endpoint,
                f"query threat intelligence collection '{clean_col}'",
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned from threat intel collection '{clean_col}': {exc}",
                endpoint=endpoint,
            ) from exc

        if isinstance(payload, list):
            return [row for row in payload if isinstance(row, dict)]
        return []

    def add_threat_intel_entry(
        self,
        collection: str,
        entry: dict[str, Any],
    ) -> dict[str, Any]:
        """Insert a single indicator entry into a Splunk ES Threat Intel KV Store collection."""
        clean_col = _validate_threat_collection(collection)
        if not isinstance(entry, dict) or not entry:
            raise ValueError("Threat intelligence entry must be a non-empty dictionary.")

        endpoint = (
            f"/servicesNS/nobody/{SPLUNK_TI_APP}/storage/collections/data/{clean_col}"
        )
        response = self.client._request("POST", endpoint, json=entry)
        if response.status_code not in (200, 201):
            _raise_for_es_response(
                response,
                endpoint,
                f"add threat intelligence entry to '{clean_col}'",
            )
        try:
            body = response.json()
        except ValueError:
            body = {}
        if isinstance(body, dict):
            return body
        return {"response": body}

    # ------------------------------------------------------------------
    # Assets, Identities & Risk-Based Alerting (RBA)
    # ------------------------------------------------------------------

    def lookup_asset(self, query: str = "", limit: int = 50) -> list[dict[str, Any]]:
        """Search the Splunk ES ``asset_lookup_by_str`` lookup table."""
        safe_limit = max(1, int(limit))
        spl = "| inputlookup asset_lookup_by_str"
        if query and query.strip():
            spl += f' | search "*{_escape_spl_string(query)}*"'
        spl += f" | head {safe_limit}"

        res = self.client.run_search(
            spl,
            earliest="-24h",
            latest="now",
            app=self.app,
            count=safe_limit,
        )
        if res.get("status") != "success":
            raise SplunkESError(
                str(res.get("error_message") or "Failed to lookup Splunk ES assets."),
                messages=list(res.get("messages") or []),
            )
        return [row for row in (res.get("results") or []) if isinstance(row, dict)]

    def lookup_identity(self, query: str = "", limit: int = 50) -> list[dict[str, Any]]:
        """Search the Splunk ES ``identity_lookup_expanded`` lookup table."""
        safe_limit = max(1, int(limit))
        spl = "| inputlookup identity_lookup_expanded"
        if query and query.strip():
            spl += f' | search "*{_escape_spl_string(query)}*"'
        spl += f" | head {safe_limit}"

        res = self.client.run_search(
            spl,
            earliest="-24h",
            latest="now",
            app=self.app,
            count=safe_limit,
        )
        if res.get("status") != "success":
            raise SplunkESError(
                str(res.get("error_message") or "Failed to lookup Splunk ES identities."),
                messages=list(res.get("messages") or []),
            )
        return [row for row in (res.get("results") or []) if isinstance(row, dict)]

    def list_risk_events(
        self,
        *,
        risk_object: str | None = None,
        earliest: str = "-24h",
        latest: str = "now",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Query Splunk ES Risk-Based Alerting (RBA) events from ``index=risk``."""
        safe_limit = max(1, int(limit))
        spl = "search index=risk"
        if risk_object and risk_object.strip():
            spl += f' risk_object="{_escape_spl_string(risk_object)}"'
        spl += f" | head {safe_limit}"

        res = self.client.run_search(
            spl,
            earliest=earliest,
            latest=latest,
            app=self.app,
            count=safe_limit,
        )
        if res.get("status") != "success":
            raise SplunkESError(
                str(res.get("error_message") or "Failed to query Splunk ES risk events."),
                messages=list(res.get("messages") or []),
            )
        return [row for row in (res.get("results") or []) if isinstance(row, dict)]

    # ------------------------------------------------------------------
    # ES 8.6 Mission Control v2 Helpers & Dynamic Custom Fields
    # ------------------------------------------------------------------

    @staticmethod
    def _mc_path(subpath: str) -> str:
        clean = subpath if subpath.startswith("/") else f"/{subpath}"
        return f"{MC_V2_BASE_PATH}{clean}"

    @staticmethod
    def _encode_id(item_id: str) -> str:
        clean = str(item_id or "").strip()
        if not clean:
            raise ValueError("Item ID is required.")
        return quote(clean, safe="")

    @staticmethod
    def _format_additional_fields(
        additional_fields: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None,
    ) -> list[dict[str, str]] | None:
        if additional_fields is None:
            return None
        formatted: list[dict[str, str]] = []
        if isinstance(additional_fields, Mapping):
            for key, value in additional_fields.items():
                k = str(key).strip()
                if k and value is not None:
                    formatted.append({"name": k, "value": str(value)})
        else:
            for item in additional_fields:
                if isinstance(item, Mapping):
                    name = str(item.get("name") or item.get("field") or "").strip()
                    val = item.get("value")
                    if name and val is not None:
                        formatted.append({"name": name, "value": str(val)})
        return formatted or None

    def discover_custom_fields(self, *, force_refresh: bool = False) -> list[dict[str, str]]:
        """Discover registered notable ``event_attributes`` from ES conf REST endpoints.

        Probes ``conf-incident_review/incident_review`` first, falling back on HTTP 404
        to ``conf-log_review/incident_review``. Gracefully returns ``[]`` on 403/404 or
        malformed payloads.
        """
        if not force_refresh and self._discovered_custom_fields is not None:
            return list(self._discovered_custom_fields)

        endpoints = (
            "/servicesNS/-/-/configs/conf-incident_review/incident_review?output_mode=json",
            "/servicesNS/-/-/configs/conf-log_review/incident_review?output_mode=json",
        )
        raw_attrs: Any = None
        for idx, endpoint in enumerate(endpoints):
            try:
                response = self.client._request("GET", endpoint)
            except requests.exceptions.RequestException as exc:
                logger.debug("Custom field discovery failed on %s: %s", endpoint, exc)
                self._discovered_custom_fields = []
                return []

            if response.status_code == 404 and idx == 0:
                continue
            if response.status_code in (403, 404):
                self._discovered_custom_fields = []
                return []
            if response.status_code != 200:
                logger.debug(
                    "Custom field discovery returned HTTP %d on %s",
                    response.status_code,
                    endpoint,
                )
                self._discovered_custom_fields = []
                return []

            try:
                payload = response.json()
            except ValueError:
                self._discovered_custom_fields = []
                return []

            entries = payload.get("entry") if isinstance(payload, dict) else None
            if isinstance(entries, list) and entries and isinstance(entries[0], dict):
                content = entries[0].get("content")
                if isinstance(content, dict) and "event_attributes" in content:
                    raw_attrs = content.get("event_attributes")
                    break

        parsed: list[dict[str, str]] = []
        if isinstance(raw_attrs, str):
            stripped = raw_attrs.strip()
            if stripped:
                try:
                    raw_attrs = json.loads(stripped)
                except ValueError:
                    raw_attrs = None
        if isinstance(raw_attrs, list):
            seen: set[str] = set()
            for entry in raw_attrs:
                if not isinstance(entry, Mapping):
                    continue
                field = str(entry.get("field") or entry.get("name") or "").strip()
                if not field or field in seen:
                    continue
                seen.add(field)
                label = str(entry.get("label") or field).strip() or field
                parsed.append({"field": field, "label": label})

        self._discovered_custom_fields = parsed
        return list(parsed)

    def get_closing_schema(self, *, force_refresh: bool = False) -> dict[str, Any]:
        """Discover Splunk ES closing statuses and dispositions with 5-minute TTL cache.

        Probes ``conf-reviewstatuses`` (canonical ES statuses/dispositions, with
        app-scoped and merged ``/services/configs`` fallbacks when ``-/-/`` returns
        403/404 or empty), ``conf-incident_review``, and ``conf-log_review`` (when
        ``conf-incident_review`` is 404 or empty). Falls back gracefully to built-in
        ``NOTABLE_STATUS_LABELS``, ``MC_FINDING_STATUSES``, and ``MC_DISPOSITIONS``
        on errors without poisoning the 5-minute live cache.
        """
        now_mono = time.monotonic()
        if not force_refresh and self._closing_schema_cache is not None:
            cached_ts, cached_val = self._closing_schema_cache
            if (
                cached_val.get("source") == "live"
                and (now_mono - cached_ts) < _CLOSING_SCHEMA_TTL_SECONDS
            ):
                return copy.deepcopy(cached_val)

        reviewstatuses_ep = "/servicesNS/-/-/configs/conf-reviewstatuses?output_mode=json&count=0"
        incident_review_ep = "/servicesNS/-/-/configs/conf-incident_review?output_mode=json&count=0"
        log_review_ep = "/servicesNS/-/-/configs/conf-log_review?output_mode=json&count=0"
        clean_app = quote(str(self.app or "SplunkEnterpriseSecuritySuite").strip() or "SplunkEnterpriseSecuritySuite", safe="")
        fallback_reviewstatuses_eps: list[str] = []
        for cand_ep in (
            f"/servicesNS/nobody/{clean_app}/configs/conf-reviewstatuses?output_mode=json&count=0",
            "/servicesNS/nobody/SplunkEnterpriseSecuritySuite/configs/conf-reviewstatuses?output_mode=json&count=0",
            "/servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses?output_mode=json&count=0",
            "/servicesNS/nobody/missioncontrol/configs/conf-reviewstatuses?output_mode=json&count=0",
            "/services/configs/conf-reviewstatuses?output_mode=json&count=0",
        ):
            if cand_ep not in fallback_reviewstatuses_eps:
                fallback_reviewstatuses_eps.append(cand_ep)

        tagged_entries: list[tuple[str, int, dict[str, Any]]] = []
        source: Literal["live", "fallback"] = "fallback"
        probed_endpoint = incident_review_ep
        got_reviewstatuses_entries = False
        got_incident_review_entries = False
        incident_review_status: int | None = None
        probe_errors: list[str] = []
        seq = 0

        def _probe_conf_endpoint(ep: str, ep_tag: str) -> tuple[int | None, list[dict[str, Any]]]:
            try:
                response = self.client._request("GET", ep)
            except requests.exceptions.RequestException as exc:
                msg = f"{ep.split('?', 1)[0]}: {exc}"
                logger.debug("Closing schema discovery failed on %s: %s", ep, exc)
                probe_errors.append(msg)
                return None, []
            if response.status_code != 200:
                logger.debug(
                    "Closing schema discovery returned HTTP %d on %s",
                    response.status_code,
                    ep,
                )
                if response.status_code != 404:
                    probe_errors.append(f"{ep.split('?', 1)[0]}: HTTP {response.status_code}")
                return int(response.status_code), []
            try:
                payload = response.json()
            except ValueError:
                probe_errors.append(f"{ep.split('?', 1)[0]}: invalid JSON response")
                return 200, []
            raw_entries = payload.get("entry") if isinstance(payload, dict) else None
            if isinstance(raw_entries, list):
                valid_entries = [e for e in raw_entries if isinstance(e, dict)]
                return 200, valid_entries
            return 200, []

        rs_status, rs_entries = _probe_conf_endpoint(reviewstatuses_ep, "reviewstatuses")
        if rs_status == 200:
            source = "live"
            probed_endpoint = reviewstatuses_ep
            if rs_entries:
                got_reviewstatuses_entries = True
                for e in rs_entries:
                    tagged_entries.append(("reviewstatuses", seq, e))
                    seq += 1

        if not got_reviewstatuses_entries:
            for alt_rs_ep in fallback_reviewstatuses_eps:
                alt_status, alt_entries = _probe_conf_endpoint(alt_rs_ep, "reviewstatuses")
                if alt_status == 200 and alt_entries:
                    source = "live"
                    probed_endpoint = alt_rs_ep
                    got_reviewstatuses_entries = True
                    for e in alt_entries:
                        tagged_entries.append(("reviewstatuses", seq, e))
                        seq += 1
                    break

        ir_status, ir_entries = _probe_conf_endpoint(incident_review_ep, "incident_review")
        incident_review_status = ir_status
        if ir_status == 200:
            source = "live"
            if probed_endpoint == incident_review_ep:
                probed_endpoint = incident_review_ep
            if ir_entries:
                got_incident_review_entries = True
                for e in ir_entries:
                    tagged_entries.append(("incident_review", seq, e))
                    seq += 1

        allow_log_review_fallback = (
            not got_incident_review_entries
            and (incident_review_status in (None, 200, 404) or got_reviewstatuses_entries)
        )
        if allow_log_review_fallback:
            for lr_ep in (
                log_review_ep,
                "/services/configs/conf-log_review?output_mode=json&count=0",
            ):
                lr_status, lr_entries = _probe_conf_endpoint(lr_ep, "log_review")
                if lr_status == 200:
                    source = "live"
                    if lr_entries:
                        for e in lr_entries:
                            tagged_entries.append(("log_review", seq, e))
                            seq += 1
                        if not got_reviewstatuses_entries and probed_endpoint == incident_review_ep:
                            probed_endpoint = lr_ep
                        break
                    if probed_endpoint == incident_review_ep:
                        probed_endpoint = lr_ep
                if lr_ep == log_review_ep and lr_status not in (403, 404):
                    break

        def _entry_precedence(item: tuple[str, int, dict[str, Any]]) -> tuple[int, int, int]:
            ep_tag, idx, entry = item
            ep_rank = 3 if ep_tag == "reviewstatuses" else (2 if ep_tag == "incident_review" else 1)
            acl = entry.get("eai:acl")
            acl_map = acl if isinstance(acl, Mapping) else {}
            content_raw = entry.get("content")
            content_map = content_raw if isinstance(content_raw, Mapping) else {}
            app_name = str(acl_map.get("app") or content_map.get("eai:appName") or "").strip()
            owner_name = str(
                acl_map.get("owner") or content_map.get("eai:userName") or ""
            ).strip().lower()
            sharing = str(acl_map.get("sharing") or "").strip().lower()
            acl_score = 0
            if app_name or owner_name or sharing:
                if app_name and self.app and app_name == self.app:
                    acl_score += 30
                elif app_name in ("SplunkEnterpriseSecuritySuite", "missioncontrol"):
                    acl_score += 25
                elif app_name == "SA-ThreatIntelligence":
                    acl_score += 10
                else:
                    acl_score += 5
                if sharing in ("global", "app"):
                    acl_score += 2
                if owner_name and owner_name != "nobody":
                    acl_score += 1
            return (ep_rank, acl_score, idx)

        tagged_entries.sort(key=_entry_precedence)

        live_statuses: dict[str, dict[str, Any]] = {}
        disabled_status_keys: set[str] = set()
        live_dispositions: dict[str, dict[str, Any]] = {}
        disabled_disp_ids: set[str] = set()
        global_require_comment = False
        global_comment_min_len = 0
        global_require_disposition = False
        builtin_status_codes = {0, *NOTABLE_STATUS_LABELS.keys()}

        for _ep_tag, _idx, entry in tagged_entries:
            stanza = str(entry.get("name") or "").strip()
            content = entry.get("content")
            if not isinstance(content, Mapping):
                content = {}
            low_stanza = stanza.lower()
            raw_status_type = str(content.get("status_type") or "").strip().lower()
            status_types = {
                tok.strip()
                for tok in re.split(r"[,;\s]+", raw_status_type)
                if tok.strip()
            }

            if low_stanza.startswith(
                ("transitioner:", "transitioner=", "investigation:", "investigation=")
            ) or (status_types and status_types <= {"investigation", "transitioner"}):
                continue

            if low_stanza in {"default", "general", "settings"}:
                continue

            is_disp_stanza = (
                low_stanza.startswith(("disposition:", "disposition="))
                or ("disposition" in status_types and low_stanza != "disposition")
            )
            is_notable_status = low_stanza.startswith(("status=", "status:")) or (
                not is_disp_stanza
                and low_stanza not in {"incident_review", "reviewstatuses", "comment", "disposition"}
                and (
                    bool(status_types & {"notable", "finding"})
                    or (not status_types and stanza.isdigit())
                )
            )

            if is_notable_status:
                if low_stanza.startswith(("status=", "status:")):
                    sep = "=" if "=" in stanza else ":"
                    raw_code = stanza.split(sep, 1)[1].strip()
                else:
                    raw_code = str(content.get("status") or stanza).strip()
                if not raw_code:
                    continue
                key = raw_code.lower()
                is_disabled = (
                    _safe_bool(content.get("disabled"), False)
                    or _safe_bool(content.get("hidden"), False)
                    or ("enabled" in content and not _safe_bool(content.get("enabled"), True))
                )
                if is_disabled:
                    disabled_status_keys.add(key)
                    live_statuses.pop(key, None)
                    continue
                disabled_status_keys.discard(key)
                code_val: int | str = int(raw_code) if raw_code.isdigit() else raw_code
                default_lbl = (
                    NOTABLE_STATUS_LABELS.get(
                        code_val, "Unassigned" if code_val == 0 else str(code_val)
                    )
                    if isinstance(code_val, int)
                    else str(code_val)
                )
                label = (
                    str(
                        content.get("label")
                        or content.get("status_name")
                        or content.get("name")
                        or default_lbl
                    ).strip()
                    or default_lbl
                )
                is_closed = (
                    _safe_bool(content.get("end"), False)
                    or _safe_bool(content.get("is_closed"), False)
                    or (isinstance(code_val, int) and code_val in (4, 5))
                    or label.lower() in {"resolved", "closed", "dismissed"}
                )
                live_statuses[key] = {
                    "code": code_val,
                    "label": label,
                    "description": str(content.get("description") or "").strip(),
                    "enabled": True,
                    "default": _safe_bool(content.get("default"), False),
                    "is_closed": is_closed,
                    "is_custom": not (
                        isinstance(code_val, int) and code_val in builtin_status_codes
                    ),
                    "require_owner": _safe_bool(content.get("require_owner"), False),
                    "require_comment": _safe_bool(content.get("require_comment"), False),
                    "status_type": raw_status_type,
                }
            elif is_disp_stanza:
                if low_stanza.startswith("disposition:"):
                    raw_id = stanza
                elif "=" in stanza:
                    raw_id = f"disposition:{stanza.split('=', 1)[1].strip()}"
                else:
                    raw_id = f"disposition:{stanza}"
                disp_key = raw_id.lower()
                is_disabled = (
                    _safe_bool(content.get("disabled"), False)
                    or _safe_bool(content.get("hidden"), False)
                    or ("enabled" in content and not _safe_bool(content.get("enabled"), True))
                )
                if is_disabled:
                    disabled_disp_ids.add(disp_key)
                    live_dispositions.pop(disp_key, None)
                    continue
                disabled_disp_ids.discard(disp_key)
                label = str(
                    content.get("label") or disposition_label(raw_id, fallback=raw_id)
                ).strip()
                live_dispositions[disp_key] = {
                    "id": raw_id,
                    "label": label or raw_id,
                    "description": str(content.get("description") or "").strip(),
                    "default": _safe_bool(content.get("default"), False),
                }
            elif low_stanza in {"incident_review", "reviewstatuses"}:
                if _safe_bool(content.get("require_comment"), False):
                    global_require_comment = True
                raw_min = content.get("comment_minimum_length")
                if raw_min is not None and str(raw_min).strip().isdigit():
                    global_comment_min_len = int(str(raw_min).strip())
                    if global_comment_min_len > 0:
                        global_require_comment = True
            elif low_stanza == "comment":
                if _safe_bool(content.get("is_required"), False) or _safe_bool(
                    content.get("require_comment"), False
                ):
                    global_require_comment = True
                raw_min = content.get("minimum_length") or content.get("comment_minimum_length")
                if raw_min is not None and str(raw_min).strip().isdigit():
                    global_comment_min_len = int(str(raw_min).strip())
            elif low_stanza == "disposition":
                if _safe_bool(content.get("is_required"), False) or _safe_bool(
                    content.get("require_disposition"), False
                ):
                    global_require_disposition = True

        if source == "live" and not tagged_entries and probe_errors:
            source = "fallback"

        statuses_out: list[dict[str, Any]] = []
        seen_status_keys: set[str] = set()
        for code, lbl in sorted(NOTABLE_STATUS_LABELS.items()):
            k = str(code).lower()
            if k in disabled_status_keys:
                continue
            seen_status_keys.add(k)
            if k in live_statuses:
                statuses_out.append(live_statuses[k])
            else:
                statuses_out.append(
                    {
                        "code": code,
                        "label": lbl,
                        "description": "",
                        "enabled": True,
                        "is_closed": code in (4, 5),
                        "is_custom": False,
                        "require_owner": False,
                        "require_comment": False,
                    }
                )
        for k, entry_dict in live_statuses.items():
            if k in disabled_status_keys or k in seen_status_keys:
                continue
            statuses_out.append(entry_dict)
        statuses_out.sort(
            key=lambda st: (
                (0, int(str(st["code"])))
                if st.get("code") is not None and str(st["code"]).isdigit()
                else (1, str(st.get("code") if st.get("code") is not None else ""))
            )
        )

        dispositions_out: list[dict[str, Any]] = []
        seen_disp_ids: set[str] = set()
        for lbl, disp_id in MC_DISPOSITIONS:
            k = disp_id.lower()
            if k in disabled_disp_ids:
                continue
            if k == "unassigned" and "disposition:0" in disabled_disp_ids and k not in live_dispositions:
                continue
            seen_disp_ids.add(k)
            if k in live_dispositions:
                dispositions_out.append(live_dispositions[k])
            else:
                dispositions_out.append(
                    {
                        "id": disp_id,
                        "label": lbl,
                        "description": "",
                        "default": disp_id == "disposition:6",
                    }
                )
        for k, disp_dict in live_dispositions.items():
            if k in disabled_disp_ids or k in seen_disp_ids:
                continue
            dispositions_out.append(disp_dict)

        schema: dict[str, Any] = {
            "source": source,
            "endpoint": probed_endpoint,
            "statuses": statuses_out,
            "dispositions": dispositions_out,
            "mc_finding_statuses": list(MC_FINDING_STATUSES),
            "notable_status_map": dict(NOTABLE_STATUS_MAP),
            "require_comment": global_require_comment,
            "comment_minimum_length": global_comment_min_len,
            "require_disposition": global_require_disposition,
        }
        if probe_errors:
            schema["probe_errors"] = probe_errors
            if source == "fallback":
                schema["error"] = "; ".join(probe_errors[:3])
        if source == "live":
            self._closing_schema_cache = (time.monotonic(), copy.deepcopy(schema))
        else:
            self._closing_schema_cache = None
        return schema

    # ------------------------------------------------------------------
    # ES 8.6 Mission Control v2 Findings, Investigations, Notes & History
    # ------------------------------------------------------------------

    def list_findings(
        self,
        *,
        finding_ids: Sequence[str] | str | None = None,
        urgency: str | None = None,
        status: str | int | None = None,
        owner: str | None = None,
        disposition: str | None = None,
        earliest: str | None = None,
        latest: str | None = None,
        rule_title: str | None = None,
        limit: int = 100,
        offset: int = 0,
        sort: str | None = None,
        fields: Sequence[str] | str | None = None,
        search_format: bool | None = None,
        search_finding_groups: bool | None = None,
        normalize: bool = True,
    ) -> dict[str, Any]:
        """Query Mission Control v2 ``GET /public/v2/findings`` with documented query params only."""
        endpoint = self._mc_path("/findings")
        params: dict[str, Any] = {
            "limit": max(1, int(limit)),
            "offset": max(0, int(offset)),
        }
        if finding_ids is not None:
            params["finding_ids"] = (
                finding_ids if isinstance(finding_ids, str) else ",".join(finding_ids)
            )
        if urgency and str(urgency).strip():
            params["urgency"] = str(urgency).strip().lower()
        if status is not None and str(status).strip():
            params["status"] = str(status).strip()
        if owner and str(owner).strip():
            params["owner"] = str(owner).strip()
        if disposition and str(disposition).strip():
            params["disposition"] = str(disposition).strip()
        if earliest and str(earliest).strip():
            params["earliest"] = str(earliest).strip()
        if latest and str(latest).strip():
            params["latest"] = str(latest).strip()
        if rule_title and str(rule_title).strip():
            params["rule_title"] = str(rule_title).strip()
        if sort and str(sort).strip():
            params["sort"] = str(sort).strip()
        if fields is not None:
            params["fields"] = fields if isinstance(fields, str) else ",".join(fields)
        if search_format is not None:
            params["search_format"] = "true" if search_format else "false"
        if search_finding_groups is not None:
            params["search_finding_groups"] = "true" if search_finding_groups else "false"

        response = self.client._request("GET", endpoint, params=params)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, "list Mission Control v2 findings")

        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned from Mission Control v2 findings: {exc}",
                endpoint=endpoint,
            ) from exc

        raw_items: list[dict[str, Any]] = []
        total = 0
        resp_offset = max(0, int(offset))
        resp_limit = max(1, int(limit))
        if isinstance(payload, dict):
            if isinstance(payload.get("items"), list):
                raw_items = [row for row in payload["items"] if isinstance(row, dict)]
                total = int(payload.get("total", len(raw_items)) or 0)
                resp_offset = int(payload.get("offset", resp_offset) or 0)
                resp_limit = int(payload.get("limit", resp_limit) or resp_limit)
            elif isinstance(payload.get("entry"), list):
                for entry in payload["entry"]:
                    if isinstance(entry, dict) and isinstance(entry.get("content"), dict):
                        raw_items.append(entry["content"])
                total = len(raw_items)
        elif isinstance(payload, list):
            raw_items = [row for row in payload if isinstance(row, dict)]
            total = len(raw_items)

        tenant_cfg = get_splunk_es_tenant_settings()
        items = (
            [
                normalize_finding(
                    row,
                    tenant_cfg=tenant_cfg,
                    pinned_fields=tenant_cfg.custom_fields,
                    source_backend="mc_v2",
                )
                for row in raw_items
            ]
            if normalize
            else raw_items
        )
        return {
            "items": items,
            "offset": resp_offset,
            "limit": resp_limit,
            "total": total,
        }

    def get_finding(
        self,
        finding_id: str,
        *,
        earliest: str | None = None,
        latest: str | None = None,
        fields: Sequence[str] | str | None = None,
        search_format: bool | None = None,
        normalize: bool = True,
    ) -> dict[str, Any]:
        """Fetch a single Mission Control v2 finding by ID (URL-encoding ``@@``)."""
        encoded_id = self._encode_id(finding_id)
        endpoint = self._mc_path(f"/findings/{encoded_id}")
        params: dict[str, Any] = {}
        if earliest and str(earliest).strip():
            params["earliest"] = str(earliest).strip()
        if latest and str(latest).strip():
            params["latest"] = str(latest).strip()
        if fields is not None:
            params["fields"] = fields if isinstance(fields, str) else ",".join(fields)
        if search_format is not None:
            params["search_format"] = "true" if search_format else "false"

        response = self.client._request("GET", endpoint, params=params or None)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, f"get finding '{finding_id}'")

        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned for finding '{finding_id}': {exc}",
                endpoint=endpoint,
            ) from exc

        if not isinstance(payload, dict):
            return {"raw": payload}
        if normalize:
            tenant_cfg = get_splunk_es_tenant_settings()
            return normalize_finding(
                payload,
                tenant_cfg=tenant_cfg,
                pinned_fields=tenant_cfg.custom_fields,
                source_backend="mc_v2",
            )
        return payload

    def create_finding(
        self,
        *,
        rule_title: str,
        security_domain: str = "threat",
        rule_description: str | None = None,
        urgency: str | None = None,
        status: str | int | None = None,
        owner: str | None = None,
        disposition: str | None = None,
        risk_object: str | None = None,
        risk_object_type: str | None = None,
        risk_score: float | int | None = None,
        queue_id: str | None = None,
        source: str | None = None,
        additional_fields: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        """Create a manual finding via ``POST /public/v2/findings``."""
        clean_title = str(rule_title or "").strip()
        if not clean_title:
            raise ValueError("rule_title is required to create a finding.")
        clean_domain = str(security_domain or "threat").strip() or "threat"

        body: dict[str, Any] = {
            "rule_title": clean_title,
            "security_domain": clean_domain,
        }
        if rule_description and str(rule_description).strip():
            body["rule_description"] = str(rule_description).strip()
        if urgency and str(urgency).strip():
            body["urgency"] = str(urgency).strip().lower()
        if status is not None and str(status).strip():
            body["status"] = str(status).strip()
        if owner and str(owner).strip():
            body["owner"] = str(owner).strip()
        if disposition and str(disposition).strip():
            norm_disp = normalize_mc_disposition(disposition, for_mc_v2=True)
            if norm_disp:
                body["disposition"] = norm_disp
        if risk_object and str(risk_object).strip():
            body["risk_object"] = str(risk_object).strip()
        if risk_object_type and str(risk_object_type).strip():
            body["risk_object_type"] = str(risk_object_type).strip()
        if risk_score is not None:
            body["risk_score"] = risk_score
        if queue_id and str(queue_id).strip():
            body["queue_id"] = str(queue_id).strip()
        if source and str(source).strip():
            body["source"] = str(source).strip()

        formatted_fields = self._format_additional_fields(additional_fields)
        if formatted_fields is not None:
            body["additional_fields"] = formatted_fields

        for extra_k, extra_v in extra.items():
            if extra_v is not None:
                body[extra_k] = extra_v

        endpoint = self._mc_path("/findings")
        response = self.client._request("POST", endpoint, json=body)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, "create finding")
        try:
            payload = response.json()
        except ValueError:
            payload = {"finding_id": ""}
        return payload if isinstance(payload, dict) else {"response": payload}

    def bulk_create_findings(self, findings: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        """Bulk-create up to 500 manual findings via ``POST /public/v2/findings/bulk_create``."""
        items = list(findings)
        if not items:
            raise ValueError("At least one finding payload is required for bulk_create.")
        if len(items) > 500:
            raise ValueError("Mission Control v2 bulk_create supports at most 500 findings.")

        payload_list: list[dict[str, Any]] = []
        for item in items:
            entry = dict(item)
            if "additional_fields" in entry:
                formatted = self._format_additional_fields(entry.get("additional_fields"))
                if formatted is not None:
                    entry["additional_fields"] = formatted
                else:
                    entry.pop("additional_fields", None)
            payload_list.append(entry)

        endpoint = self._mc_path("/findings/bulk_create")
        response = self.client._request("POST", endpoint, json=payload_list)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, "bulk-create findings")
        try:
            data = response.json()
        except ValueError:
            data = {"status": "success", "created": len(payload_list), "failed": 0}
        return data if isinstance(data, dict) else {"response": data}

    def list_investigations(
        self,
        *,
        ids: Sequence[str] | str | None = None,
        limit: int = 100,
        offset: int = 0,
        sort: str | None = None,
        disposition: str | None = None,
        status: str | None = None,
        owner: str | None = None,
        urgency: str | None = None,
        sensitivity: str | None = None,
        normalized_risk_object: str | None = None,
        risk_object_type: str | None = None,
        create_time_min: str | None = None,
        create_time_max: str | None = None,
        update_time_min: str | None = None,
        update_time_max: str | None = None,
        normalize: bool = True,
    ) -> list[dict[str, Any]]:
        """List Mission Control v2 investigations, handling bare JSON ``list`` responses."""
        endpoint = self._mc_path("/investigations")
        params: dict[str, Any] = {
            "limit": max(1, int(limit)),
            "offset": max(0, int(offset)),
        }
        if ids is not None:
            params["ids"] = ids if isinstance(ids, str) else ",".join(ids)
        for key, val in (
            ("sort", sort),
            ("disposition", disposition),
            ("status", status),
            ("owner", owner),
            ("urgency", urgency),
            ("sensitivity", sensitivity),
            ("normalized_risk_object", normalized_risk_object),
            ("risk_object_type", risk_object_type),
            ("create_time_min", create_time_min),
            ("create_time_max", create_time_max),
            ("update_time_min", update_time_min),
            ("update_time_max", update_time_max),
        ):
            if val is not None and str(val).strip():
                params[key] = str(val).strip()

        response = self.client._request("GET", endpoint, params=params)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, "list Mission Control v2 investigations")

        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned from investigations endpoint: {exc}",
                endpoint=endpoint,
            ) from exc

        if isinstance(payload, list):
            raw_list = [row for row in payload if isinstance(row, dict)]
        elif isinstance(payload, dict) and isinstance(payload.get("items"), list):
            raw_list = [row for row in payload["items"] if isinstance(row, dict)]
        else:
            raw_list = []

        if not normalize:
            return raw_list
        tenant_cfg = get_splunk_es_tenant_settings()
        return [
            normalize_investigation(
                row,
                tenant_cfg=tenant_cfg,
                pinned_fields=tenant_cfg.custom_fields,
            )
            for row in raw_list
        ]

    def create_investigation(
        self,
        name: str,
        *,
        description: str | None = None,
        investigation_type: str | None = None,
        status: str | None = None,
        disposition: str | None = None,
        owner: str | None = None,
        urgency: str | None = None,
        sensitivity: str | None = None,
        finding_ids: Sequence[str] | None = None,
        finding_times: Sequence[str] | None = None,
        queue_id: str | None = None,
        ensure_enriched: bool | None = None,
    ) -> dict[str, Any]:
        """Create a Mission Control v2 investigation via ``POST /public/v2/investigations``."""
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("Investigation name is required.")
        body: dict[str, Any] = {"name": clean_name}
        for key, val in (
            ("description", description),
            ("investigation_type", investigation_type),
            ("status", status),
            ("owner", owner),
            ("sensitivity", sensitivity),
            ("queue_id", queue_id),
        ):
            if val is not None and str(val).strip():
                body[key] = str(val).strip()
        if urgency and str(urgency).strip():
            body["urgency"] = str(urgency).strip().lower()
        if disposition and str(disposition).strip():
            norm_disp = normalize_mc_disposition(disposition, for_mc_v2=True)
            if norm_disp:
                body["disposition"] = norm_disp
        if finding_ids is not None:
            body["finding_ids"] = [str(fid).strip() for fid in finding_ids if str(fid).strip()]
        if finding_times is not None:
            body["finding_times"] = [str(ft).strip() for ft in finding_times if str(ft).strip()]

        params: dict[str, Any] = {}
        if ensure_enriched is not None:
            params["ensure_enriched"] = "true" if ensure_enriched else "false"

        endpoint = self._mc_path("/investigations")
        response = self.client._request("POST", endpoint, params=params or None, json=body)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, f"create investigation '{clean_name}'")
        try:
            payload = response.json()
        except ValueError:
            payload = {}
        return payload if isinstance(payload, dict) else {"response": payload}

    def update_investigation(
        self,
        investigation_id: str,
        *,
        finding_time: str | None = None,
        name: str | None = None,
        description: str | None = None,
        status: str | None = None,
        owner: str | None = None,
        urgency: str | None = None,
        sensitivity: str | None = None,
        investigation_type: str | None = None,
        queue_id: str | None = None,
        investigation_note: Mapping[str, Any] | str | None = None,
        step_through_in_progress: bool = True,
    ) -> dict[str, Any]:
        """Update an investigation or finding via ``POST /public/v2/investigations/{id}``."""
        encoded_id = self._encode_id(investigation_id)
        endpoint = self._mc_path(f"/investigations/{encoded_id}")
        params: dict[str, Any] = {}
        if finding_time and str(finding_time).strip():
            params["finding_time"] = str(finding_time).strip()

        body: dict[str, Any] = {}
        for key, val in (
            ("name", name),
            ("description", description),
            ("owner", owner),
            ("sensitivity", sensitivity),
            ("investigation_type", investigation_type),
            ("queue_id", queue_id),
        ):
            if val is not None and str(val).strip():
                body[key] = str(val).strip()
        if status is not None and str(status).strip():
            if step_through_in_progress and self.is_closed_status(status):
                in_prog_label, _ = self._resolve_status_label_and_code("2")
                self.update_investigation(
                    investigation_id,
                    finding_time=finding_time,
                    status=in_prog_label,
                    owner=owner,
                    step_through_in_progress=False,
                )
            status_label, _ = self._resolve_status_label_and_code(status)
            body["status"] = status_label
        if urgency and str(urgency).strip():
            body["urgency"] = str(urgency).strip().lower()
        if investigation_note is not None:
            if isinstance(investigation_note, Mapping):
                body["investigation_note"] = dict(investigation_note)
            elif str(investigation_note).strip():
                body["investigation_note"] = {"content": str(investigation_note).strip()}

        if not body:
            raise ValueError("At least one investigation update field is required.")

        response = self.client._request("POST", endpoint, params=params or None, json=body)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, f"update investigation '{investigation_id}'")
        try:
            payload = response.json()
        except ValueError:
            payload = {"investigation_guid": investigation_id}
        return payload if isinstance(payload, dict) else {"response": payload}

    def add_findings_to_investigation(
        self,
        investigation_id: str,
        finding_ids: Sequence[str],
        finding_times: Sequence[str] | None = None,
        *,
        ensure_enriched: bool | None = None,
    ) -> dict[str, Any]:
        """Attach findings to an existing investigation via ``POST /public/v2/investigations/{id}/findings``."""
        clean_fids = [str(fid).strip() for fid in finding_ids if str(fid).strip()]
        if not clean_fids:
            raise ValueError("At least one finding_id is required.")
        clean_times = (
            [str(ft).strip() for ft in finding_times]
            if finding_times is not None
            else [""] * len(clean_fids)
        )
        encoded_id = self._encode_id(investigation_id)
        endpoint = self._mc_path(f"/investigations/{encoded_id}/findings")
        params: dict[str, Any] = {}
        if ensure_enriched is not None:
            params["ensure_enriched"] = "true" if ensure_enriched else "false"
        body: dict[str, Any] = {
            "finding_ids": clean_fids,
            "finding_times": clean_times,
        }
        response = self.client._request("POST", endpoint, params=params or None, json=body)
        if response.status_code not in (200, 201):
            _raise_for_es_response(
                response,
                endpoint,
                f"add findings to investigation '{investigation_id}'",
            )
        try:
            payload = response.json()
        except ValueError:
            payload = {"investigation_guid": investigation_id}
        return payload if isinstance(payload, dict) else {"response": payload}

    def is_in_progress_status(self, status: int | str | None) -> bool:
        """Return True if ``status`` represents Splunk ES 'In Progress' (code 2)."""
        if status is None or str(status).strip() == "":
            return False
        raw = str(status).strip()
        if raw == "2":
            return True
        norm = re.sub(r"[\s_-]+", "_", raw.lower())
        if norm == "in_progress":
            return True
        schema = (
            self._closing_schema_cache[1]
            if self._closing_schema_cache is not None
            else None
        )
        if isinstance(schema, dict):
            low = raw.lower()
            for st in schema.get("statuses") or []:
                if not isinstance(st, Mapping):
                    continue
                st_code = str(st.get("code") if st.get("code") is not None else "").strip()
                st_label = str(st.get("label") or "").strip().lower()
                if st_code == "2" and (low == "2" or (st_label and low == st_label)):
                    return True
        return False

    def is_closed_status(self, status: int | str | None) -> bool:
        """Return True if ``status`` targets a closing/end state in Splunk ES."""
        if status is None or str(status).strip() == "" or self.is_in_progress_status(status):
            return False
        raw = str(status).strip()
        low = raw.lower()
        norm = re.sub(r"[\s_-]+", "_", low)
        schema = (
            self._closing_schema_cache[1]
            if self._closing_schema_cache is not None
            else None
        )
        builtin_known = {
            "0",
            "1",
            "2",
            "3",
            "4",
            "5",
            "unassigned",
            "new",
            "in_progress",
            "pending",
            "resolved",
            "closed",
            "dismissed",
        }
        if schema is None and low not in builtin_known and norm not in builtin_known:
            try:
                schema = self.get_closing_schema()
            except Exception:
                schema = None
        if isinstance(schema, dict):
            for st in schema.get("statuses") or []:
                if not isinstance(st, Mapping):
                    continue
                st_code = str(st.get("code") if st.get("code") is not None else "").strip().lower()
                st_label = str(st.get("label") or "").strip().lower()
                if low == st_code or (st_label and low == st_label):
                    return bool(st.get("is_closed"))
        return low in {"4", "5"} or norm in {"resolved", "closed", "dismissed"}

    def _resolve_status_label_and_code(self, status: int | str) -> tuple[str, str]:
        """Resolve a built-in or discovered ES status code/label to ``(label, code)``."""
        status_str = str(status).strip()
        if status_str == "0" or status_str.lower() == "unassigned":
            return "Unassigned", "0"
        try:
            code = normalize_notable_status(status_str)
            return NOTABLE_STATUS_LABELS[code], str(code)
        except ValueError:
            pass
        schema: dict[str, Any] | None = None
        if self._closing_schema_cache is not None:
            schema = self._closing_schema_cache[1]
        else:
            try:
                schema = self.get_closing_schema()
            except Exception:
                schema = None
        if isinstance(schema, dict):
            low = status_str.lower()
            for st in schema.get("statuses") or []:
                if not isinstance(st, Mapping):
                    continue
                st_code = str(st.get("code") if st.get("code") is not None else "").strip()
                st_label = str(st.get("label") or "").strip()
                if st_code.lower() == low or (st_label and st_label.lower() == low):
                    return (st_label or st_code or status_str), (st_code or status_str)
        return status_str, status_str

    def bulk_update_findings(
        self,
        *,
        record_ids: Sequence[str] | None = None,
        aq_sid: str | None = None,
        earliest: str | None = None,
        latest: str | None = None,
        status: str | int | None = None,
        urgency: str | None = None,
        owner: str | None = None,
        disposition: str | None = None,
        sensitivity: str | None = None,
        queue_id: str | None = None,
        investigation_note: Mapping[str, Any] | str | None = None,
        name: str | None = None,
        description: str | None = None,
        step_through_in_progress: bool = True,
    ) -> list[dict[str, Any]]:
        """Bulk-update findings or investigations via ``POST /public/v2/investigations/bulk_update``."""
        clean_ids = [str(rid).strip() for rid in (record_ids or ()) if str(rid).strip()]
        clean_sid = str(aq_sid or "").strip()
        if bool(clean_ids) == bool(clean_sid):
            raise ValueError("Provide either 'record_ids' or 'aq_sid' (mutually exclusive).")

        body: dict[str, Any] = {}
        if clean_ids:
            body["record_ids"] = clean_ids
        else:
            body["aq_sid"] = clean_sid

        if earliest and str(earliest).strip():
            body["earliest"] = str(earliest).strip()
        if latest and str(latest).strip():
            body["latest"] = str(latest).strip()

        has_mutation = False
        if status is not None and str(status).strip() != "":
            if step_through_in_progress and self.is_closed_status(status):
                in_prog_label, _ = self._resolve_status_label_and_code("2")
                self.bulk_update_findings(
                    record_ids=clean_ids or None,
                    aq_sid=clean_sid or None,
                    earliest=earliest,
                    latest=latest,
                    status=in_prog_label,
                    owner=owner,
                    step_through_in_progress=False,
                )
            status_label, _ = self._resolve_status_label_and_code(status)
            body["status"] = status_label
            has_mutation = True
        if urgency and str(urgency).strip():
            clean_urg = str(urgency).strip().lower()
            if clean_urg not in NOTABLE_URGENCIES:
                raise ValueError(f"Unsupported urgency '{urgency}'.")
            body["urgency"] = clean_urg
            has_mutation = True
        if owner and str(owner).strip():
            body["owner"] = str(owner).strip()
            has_mutation = True
        if disposition and str(disposition).strip():
            norm_disp = normalize_mc_disposition(disposition, for_mc_v2=True)
            if norm_disp:
                body["disposition"] = norm_disp
                has_mutation = True
        for key, val in (
            ("sensitivity", sensitivity),
            ("queue_id", queue_id),
            ("name", name),
            ("description", description),
        ):
            if val is not None and str(val).strip():
                body[key] = str(val).strip()
                has_mutation = True
        if investigation_note is not None:
            if isinstance(investigation_note, Mapping):
                body["investigation_note"] = dict(investigation_note)
                has_mutation = True
            elif str(investigation_note).strip():
                body["investigation_note"] = {"content": str(investigation_note).strip()}
                has_mutation = True

        if not has_mutation:
            raise ValueError("At least one bulk update field or note must be provided.")

        endpoint = self._mc_path("/investigations/bulk_update")
        response = self.client._request("POST", endpoint, json=body)
        if response.status_code not in (200, 201, 202):
            _raise_for_es_response(response, endpoint, "bulk update findings/investigations")
        try:
            payload = response.json()
        except ValueError:
            return [{"id": rid} for rid in clean_ids]
        if isinstance(payload, list):
            return [row for row in payload if isinstance(row, dict)]
        if isinstance(payload, dict) and isinstance(payload.get("results"), list):
            return [row for row in payload["results"] if isinstance(row, dict)]
        return [{"response": payload}]

    def list_notes(
        self,
        record_id: str,
        *,
        finding_time: str | None = None,
        search: str | None = None,
        note_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
        sort: str | None = None,
    ) -> dict[str, Any]:
        """List Markdown notes on a finding or investigation (URL-encoding ``@@``)."""
        encoded_id = self._encode_id(record_id)
        endpoint = self._mc_path(f"/investigations/{encoded_id}/notes")
        params: dict[str, Any] = {
            "limit": max(1, int(limit)),
            "offset": max(0, int(offset)),
        }
        if finding_time and str(finding_time).strip():
            params["finding_time"] = str(finding_time).strip()
        if search and str(search).strip():
            params["search"] = str(search).strip()
        if note_type and str(note_type).strip():
            params["type"] = str(note_type).strip()
        if sort and str(sort).strip():
            params["sort"] = str(sort).strip()

        response = self.client._request("GET", endpoint, params=params)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, f"list notes for '{record_id}'")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(f"Invalid JSON returned for notes: {exc}", endpoint=endpoint) from exc
        if isinstance(payload, dict):
            return {
                "items": [row for row in (payload.get("items") or []) if isinstance(row, dict)],
                "offset": int(payload.get("offset", offset) or 0),
                "limit": int(payload.get("limit", limit) or limit),
                "total": int(payload.get("total", 0) or 0),
                "has_skipped_comments": bool(payload.get("has_skipped_comments", False)),
            }
        return {"items": [], "offset": 0, "limit": limit, "total": 0, "has_skipped_comments": False}

    def create_note(
        self,
        record_id: str,
        content: str,
        *,
        title: str | None = None,
        files: Sequence[Mapping[str, Any]] | None = None,
        finding_time: str | None = None,
    ) -> dict[str, Any]:
        """Create a Markdown note on a finding or investigation."""
        clean_content = str(content or "").strip()
        if not clean_content:
            raise ValueError("Note content is required.")
        encoded_id = self._encode_id(record_id)
        endpoint = self._mc_path(f"/investigations/{encoded_id}/notes")
        params: dict[str, Any] = {}
        if finding_time and str(finding_time).strip():
            params["finding_time"] = str(finding_time).strip()
        body: dict[str, Any] = {"content": clean_content}
        if title and str(title).strip():
            body["title"] = str(title).strip()
        if files:
            body["files"] = [dict(f) for f in files]

        response = self.client._request("POST", endpoint, params=params or None, json=body)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, f"create note on '{record_id}'")
        try:
            payload = response.json()
        except ValueError:
            payload = {"content": clean_content}
        return payload if isinstance(payload, dict) else {"response": payload}

    def list_notes_hybrid(
        self,
        record_id: str,
        *,
        finding_time: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """List notes via MC v2 and fall back to incident_review SPL comments on HTTP 404."""
        clean_id = str(record_id or "").strip()
        if not clean_id:
            return {"items": [], "total": 0, "backend": "none"}
        try:
            res = self.list_notes(clean_id, finding_time=finding_time, limit=limit)
            return {**res, "backend": "mc_v2"}
        except SplunkESError as exc:
            if exc.status_code != 404 and not (exc.status_code is None and "404" in str(exc)):
                raise
        # Legacy Splunk ES 7.x comment history via incident_review macro/lookup
        escaped_id = _escape_spl_string(clean_id)
        spl = (
            f'`incident_review` | search rule_id="{escaped_id}" OR event_id="{escaped_id}" '
            f"| where isnotnull(comment) AND comment!=\"\" "
            f"| head {max(1, int(limit))}"
        )
        items: list[dict[str, Any]] = []
        try:
            res = self.client.run_search(spl, earliest="-30d", latest="now", app=self.app, count=limit)
            if res.get("status") == "success":
                for row in res.get("results") or []:
                    if not isinstance(row, Mapping):
                        continue
                    comment_txt = str(row.get("comment") or "").strip()
                    if not comment_txt:
                        continue
                    items.append(
                        {
                            "id": str(row.get("_cd") or row.get("_time") or ""),
                            "content": comment_txt,
                            "author": str(row.get("reviewer") or row.get("user") or row.get("owner") or "").strip(),
                            "create_time": str(row.get("_time") or row.get("time") or "").strip(),
                        }
                    )
        except Exception as spl_exc:
            logger.debug("Legacy ES incident_review comment fallback failed for %s: %s", clean_id, spl_exc)
        return {"items": items, "total": len(items), "backend": "spl_fallback"}

    def _query_kvstore_collection(
        self,
        *,
        app: str,
        collection: str,
        query: Mapping[str, Any],
        page_size: int = 500,
    ) -> tuple[int, list[dict[str, Any]]]:
        """Query a Splunk KV Store collection with skip/limit pagination."""
        endpoint = (
            f"/servicesNS/nobody/{quote(app, safe='')}"
            f"/storage/collections/data/{quote(collection, safe='')}"
        )
        query_json = json.dumps(query, separators=(",", ":"), ensure_ascii=False)
        rows: list[dict[str, Any]] = []
        skip = 0
        limit_val = max(1, min(1000, int(page_size)))
        while True:
            if self.stop_event is not None and self.stop_event.is_set():
                return 499, rows
            try:
                response = self.client._request(
                    "GET",
                    endpoint,
                    params={"query": query_json, "limit": limit_val, "skip": skip},
                )
            except Exception as exc:
                if self.stop_event is not None and self.stop_event.is_set():
                    return 499, rows
                sc = getattr(exc, "status_code", None)
                if isinstance(sc, int) and sc > 0:
                    return sc, rows
                logger.debug("KVStore %s/%s query failed (%s); using fallback.", app, collection, exc)
                return 0, rows
            if response.status_code != 200:
                return int(response.status_code), rows
            try:
                payload = response.json()
            except ValueError:
                return 200, rows
            if not isinstance(payload, list):
                return 200, rows
            batch = [dict(r) for r in payload if isinstance(r, Mapping)]
            rows.extend(batch)
            if len(payload) < limit_val:
                break
            skip += len(payload)
        return 200, rows

    @staticmethod
    def _extract_bulk_note_targets(
        records: Sequence[str | Mapping[str, Any]],
    ) -> tuple[list[tuple[str, list[str]]], list[str]]:
        simple_targets: list[tuple[str, list[str]]] = []
        complex_ids: list[str] = []
        seen: set[str] = set()
        for rec in records:
            if isinstance(rec, str):
                eid = rec.strip()
                if not eid or eid in seen:
                    continue
                seen.add(eid)
                base_ids = [eid]
                if "@@" in eid:
                    prefix = eid.split("@@", 1)[0].strip()
                    if prefix and prefix not in base_ids:
                        base_ids.append(prefix)
                simple_targets.append((eid, base_ids))
                continue
            if not isinstance(rec, Mapping):
                continue
            eid = str(
                rec.get("event_id")
                or rec.get("finding_id")
                or rec.get("investigation_guid")
                or rec.get("id")
                or ""
            ).strip()
            if not eid or eid in seen:
                continue
            seen.add(eid)
            rec_type = str(rec.get("record_type") or "").strip().lower()
            item_type = str(rec.get("item_type") or "").strip().lower()
            is_complex = (
                bool(rec.get("is_investigation"))
                or rec_type == "investigation"
                or item_type in ("investigation", "finding_group")
            )
            if is_complex:
                complex_ids.append(eid)
                continue
            raw_val = rec.get("raw")
            raw_sub: Mapping[str, Any] = raw_val if isinstance(raw_val, Mapping) else {}
            base_ids = [eid]
            if "@@" in eid:
                prefix = eid.split("@@", 1)[0].strip()
                if prefix and prefix not in base_ids:
                    base_ids.append(prefix)
            for alt_k in ("incident_id", "investigation_guid", "investigation_id"):
                for container in (rec, raw_sub):
                    alt_v = str(container.get(alt_k) or "").strip()
                    if alt_v and alt_v not in base_ids:
                        base_ids.append(alt_v)
            simple_targets.append((eid, base_ids))
        return simple_targets, complex_ids

    @staticmethod
    def _chunk_kv_note_targets(
        targets: Sequence[tuple[str, list[str]]],
        *,
        max_items: int = 35,
        max_query_chars: int = 3200,
    ) -> list[list[tuple[str, list[str]]]]:
        chunks: list[list[tuple[str, list[str]]]] = []
        cur: list[tuple[str, list[str]]] = []
        est_chars = 64
        safe_max = max(1, int(max_items))
        for item in targets:
            eid, base_ids = item
            add_chars = len(eid) + sum(len(b) + 4 for b in base_ids) + 6
            if cur and (len(cur) >= safe_max or (est_chars + add_chars) > max_query_chars):
                chunks.append(cur)
                cur = []
                est_chars = 64
            cur.append(item)
            est_chars += add_chars
        if cur:
            chunks.append(cur)
        return chunks

    def _list_notes_bulk_detailed(
        self,
        records: Sequence[str | Mapping[str, Any]],
        *,
        batch_size: int = 35,
        include_legacy_comments: bool = True,
        fallback_to_per_item: bool = True,
    ) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
        """Fetch notes in bulk via KVStore (``mc_notes`` + ``incident_review``) with safe fallback."""
        meta: dict[str, Any] = {
            "rate_limited": False,
            "auth_error": False,
            "kv_used": False,
            "fallback_count": 0,
        }
        simple_targets, complex_ids = self._extract_bulk_note_targets(records)
        if not simple_targets and not complex_ids:
            return {}, meta

        results: dict[str, dict[str, Any]] = {}
        seen_note_keys: dict[str, set[str]] = {}
        mc_kv_ok = False
        mc_kv_absent = False
        resolved_simple_eids: list[str] = []

        if simple_targets:
            chunks = self._chunk_kv_note_targets(simple_targets, max_items=batch_size)
            for chunk in chunks:
                if self.stop_event is not None and self.stop_event.is_set():
                    break
                chunk_eids = [eid for eid, _ in chunk]
                chunk_base_ids: list[str] = []
                seen_base: set[str] = set()
                eid_set = set(chunk_eids)
                eids_by_incident: dict[str, list[str]] = {}
                for eid, base_ids in chunk:
                    for b in base_ids:
                        eids_by_incident.setdefault(b, []).append(eid)
                        if b not in seen_base:
                            seen_base.add(b)
                            chunk_base_ids.append(b)
                mc_query = {
                    "$or": [
                        {"notable_id": {"$in": chunk_eids}},
                        {"incident_id": {"$in": chunk_base_ids}},
                    ]
                }
                status_code, kv_rows = self._query_kvstore_collection(
                    app="missioncontrol",
                    collection="mc_notes",
                    query=mc_query,
                )
                if status_code == 401:
                    meta["auth_error"] = True
                    break
                if status_code == 429:
                    meta["rate_limited"] = True
                    break
                if status_code == 404:
                    mc_kv_absent = True
                    break
                if status_code != 200:
                    mc_kv_ok = False
                    break

                mc_kv_ok = True
                meta["kv_used"] = True
                for eid in chunk_eids:
                    if eid not in results:
                        results[eid] = {"items": [], "total": 0, "backend": "kv_mc_notes"}
                        seen_note_keys[eid] = set()
                        resolved_simple_eids.append(eid)

                for nrow in kv_rows:
                    src_type = str(nrow.get("source_type") or "").strip()
                    if src_type and src_type not in ("Incident", "Task"):
                        continue
                    nb_id = str(nrow.get("notable_id") or "").strip()
                    inc_id = str(nrow.get("incident_id") or "").strip()
                    matched_eids: list[str] = []
                    if nb_id and nb_id in eid_set:
                        matched_eids.append(nb_id)
                    if inc_id and inc_id in eids_by_incident:
                        for cand in eids_by_incident[inc_id]:
                            if cand not in matched_eids:
                                matched_eids.append(cand)
                    if not matched_eids:
                        continue
                    note_id = str(nrow.get("id") or nrow.get("_key") or "").strip()
                    note_copy = dict(nrow)
                    if note_id and not note_copy.get("id"):
                        note_copy["id"] = note_id
                    for target_eid in matched_eids:
                        dedup_k = note_id or json.dumps(
                            [
                                note_copy.get("title"),
                                note_copy.get("content"),
                                note_copy.get("create_time"),
                            ],
                            sort_keys=True,
                            default=str,
                        )
                        if dedup_k in seen_note_keys[target_eid]:
                            continue
                        seen_note_keys[target_eid].add(dedup_k)
                        results[target_eid]["items"].append(dict(note_copy))

            ir_target_eids = (
                resolved_simple_eids
                if mc_kv_ok
                else ([eid for eid, _ in simple_targets] if mc_kv_absent else [])
            )
            if include_legacy_comments and ir_target_eids and not meta["rate_limited"] and not meta["auth_error"]:
                ir_chunks = self._chunk_kv_note_targets(
                    [(eid, []) for eid in ir_target_eids],
                    max_items=batch_size,
                )
                for ir_chunk in ir_chunks:
                    if self.stop_event is not None and self.stop_event.is_set():
                        break
                    ir_eids = [eid for eid, _ in ir_chunk]
                    ir_eid_set = set(ir_eids)
                    ir_status, ir_rows = self._query_kvstore_collection(
                        app=SPLUNK_TI_APP,
                        collection="incident_review",
                        query={"rule_id": {"$in": ir_eids}},
                    )
                    if ir_status == 429:
                        meta["rate_limited"] = True
                        break
                    if ir_status != 200:
                        break
                    meta["kv_used"] = True
                    if mc_kv_absent:
                        for eid in ir_eids:
                            if eid not in results:
                                results[eid] = {"items": [], "total": 0, "backend": "kv_incident_review"}
                                seen_note_keys[eid] = set()
                    for rrow in ir_rows:
                        comment_txt = str(rrow.get("comment") or "").strip()
                        if not comment_txt:
                            continue
                        rule_id = str(rrow.get("rule_id") or "").strip()
                        if rule_id not in ir_eid_set or rule_id not in results:
                            continue
                        cid = str(rrow.get("_key") or rrow.get("id") or "").strip()
                        user_val = str(rrow.get("user") or rrow.get("reviewer") or "").strip()
                        ts_val = rrow.get("time")
                        dedup_k = f"ir:{cid}" if cid else f"ir:{comment_txt}:{ts_val}"
                        if dedup_k in seen_note_keys[rule_id]:
                            continue
                        seen_note_keys[rule_id].add(dedup_k)
                        results[rule_id]["items"].append(
                            {
                                "id": cid,
                                "title": "ES Comment",
                                "content": comment_txt,
                                "author": {"username": user_val} if user_val else "",
                                "create_time": ts_val,
                                "update_time": ts_val,
                                "read_only": True,
                                "kind": "comment",
                            }
                        )

        if fallback_to_per_item and not meta["rate_limited"] and not meta["auth_error"]:
            unresolved = [eid for eid, _ in simple_targets if eid not in results] + complex_ids
            for eid in unresolved:
                if self.stop_event is not None and self.stop_event.is_set():
                    break
                meta["fallback_count"] += 1
                try:
                    results[eid] = self.list_notes_hybrid(eid)
                except SplunkESError as exc:
                    if exc.status_code in (401, 403):
                        meta["auth_error"] = True
                        break
                    if exc.status_code == 429:
                        meta["rate_limited"] = True
                        logger.warning(
                            "Bulk ES note sync paused after HTTP 429 on %s (%d/%d resolved).",
                            eid,
                            len(results),
                            len(simple_targets) + len(complex_ids),
                        )
                        break
                    logger.debug("Bulk ES note fallback skipped %s: %s", eid, exc)

        for entry in results.values():
            items_list = entry.get("items") or []
            entry["total"] = len(items_list)
        return results, meta

    def list_notes_bulk(
        self,
        records: Sequence[str | Mapping[str, Any]],
        *,
        batch_size: int = 35,
        include_legacy_comments: bool = True,
        fallback_to_per_item: bool = True,
    ) -> dict[str, dict[str, Any]]:
        """List notes for many findings/investigations in bulk using KVStore with safe fallback."""
        results, _meta = self._list_notes_bulk_detailed(
            records,
            batch_size=batch_size,
            include_legacy_comments=include_legacy_comments,
            fallback_to_per_item=fallback_to_per_item,
        )
        return results

    def add_note_hybrid(
        self,
        record_id: str,
        content: str,
        *,
        title: str | None = None,
        finding_time: str | None = None,
    ) -> dict[str, Any]:
        """Add an analyst note via MC v2, falling back to ``update_notable(comment=...)`` on 404."""
        clean_id = str(record_id or "").strip()
        clean_content = str(content or "").strip()
        if not clean_id:
            raise ValueError("record_id is required.")
        if not clean_content:
            raise ValueError("Note content is required.")
        try:
            res = self.create_note(
                clean_id,
                clean_content,
                title=title,
                finding_time=finding_time,
            )
            return {**res, "backend": "mc_v2"}
        except SplunkESError as exc:
            if exc.status_code != 404 and "404" not in str(exc):
                raise
        nb = self.update_notable(
            [clean_id],
            comment=clean_content,
            step_through_in_progress=False,
        )
        return {**(nb if isinstance(nb, dict) else {"response": nb}), "content": clean_content, "backend": "spl_fallback"}

    def update_note(
        self,
        record_id: str,
        note_id: str,
        *,
        title: str | None = None,
        content: str | None = None,
        files: Sequence[Mapping[str, Any]] | None = None,
        finding_time: str | None = None,
    ) -> dict[str, Any]:
        """Update an existing note on a finding or investigation."""
        encoded_id = self._encode_id(record_id)
        encoded_note = self._encode_id(note_id)
        endpoint = self._mc_path(f"/investigations/{encoded_id}/notes/{encoded_note}")
        params: dict[str, Any] = {}
        if finding_time and str(finding_time).strip():
            params["finding_time"] = str(finding_time).strip()
        body: dict[str, Any] = {}
        if title is not None:
            body["title"] = str(title)
        if content is not None:
            body["content"] = str(content)
        if files is not None:
            body["files"] = [dict(f) for f in files]
        if not body:
            raise ValueError("At least one note field must be provided.")

        response = self.client._request("POST", endpoint, params=params or None, json=body)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, f"update note '{note_id}'")
        try:
            payload = response.json()
        except ValueError:
            payload = {"id": note_id}
        return payload if isinstance(payload, dict) else {"response": payload}

    def delete_note(
        self,
        record_id: str,
        note_id: str,
        *,
        finding_time: str | None = None,
    ) -> dict[str, Any]:
        """Delete a note on a finding or investigation."""
        encoded_id = self._encode_id(record_id)
        encoded_note = self._encode_id(note_id)
        endpoint = self._mc_path(f"/investigations/{encoded_id}/notes/{encoded_note}")
        params: dict[str, Any] = {}
        if finding_time and str(finding_time).strip():
            params["finding_time"] = str(finding_time).strip()

        response = self.client._request("DELETE", endpoint, params=params or None)
        if response.status_code not in (200, 204):
            _raise_for_es_response(response, endpoint, f"delete note '{note_id}'")
        return {"deleted": True, "note_id": note_id}

    def get_history(
        self,
        record_id: str,
        *,
        finding_time: str | None = None,
        limit: int = 100,
        offset: int = 0,
        exclude_sources: Sequence[str] | str | None = None,
        include_findings: bool | None = None,
    ) -> dict[str, Any]:
        """Fetch audit history for a finding or investigation (URL-encoding ``@@``)."""
        encoded_id = self._encode_id(record_id)
        endpoint = self._mc_path(f"/investigations/{encoded_id}/history")
        params: dict[str, Any] = {
            "limit": max(1, min(1000, int(limit))),
            "offset": max(0, int(offset)),
        }
        if finding_time and str(finding_time).strip():
            params["finding_time"] = str(finding_time).strip()
        if exclude_sources is not None:
            params["exclude_sources"] = (
                exclude_sources if isinstance(exclude_sources, str) else ",".join(exclude_sources)
            )
        if include_findings is not None:
            params["include_findings"] = "true" if include_findings else "false"

        response = self.client._request("GET", endpoint, params=params)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, f"get history for '{record_id}'")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned for history: {exc}",
                endpoint=endpoint,
            ) from exc
        if isinstance(payload, dict):
            return {
                "items": [row for row in (payload.get("items") or []) if isinstance(row, dict)],
                "offset": int(payload.get("offset", offset) or 0),
                "limit": int(payload.get("limit", limit) or limit),
                "total": int(payload.get("total", 0) or 0),
            }
        return {"items": [], "offset": 0, "limit": limit, "total": 0}

    def list_queues(self) -> dict[str, Any]:
        """List Mission Control v2 queues via ``GET /public/v2/queues``."""
        endpoint = self._mc_path("/queues")
        response = self.client._request("GET", endpoint)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, "list queues")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(f"Invalid JSON returned for queues: {exc}", endpoint=endpoint) from exc
        if isinstance(payload, dict):
            return {
                "queues": [q for q in (payload.get("queues") or []) if isinstance(q, dict)],
                "last_updated_time": payload.get("last_updated_time"),
            }
        return {"queues": [], "last_updated_time": None}

    def get_asset(self, asset_id: str) -> dict[str, Any]:
        """Fetch an asset record via ``GET /public/v2/assets/{id}``."""
        encoded_id = self._encode_id(asset_id)
        endpoint = self._mc_path(f"/assets/{encoded_id}")
        response = self.client._request("GET", endpoint)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, f"get asset '{asset_id}'")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(f"Invalid JSON returned for asset: {exc}", endpoint=endpoint) from exc
        return payload if isinstance(payload, dict) else {"raw": payload}

    def get_identity(self, identity_id: str) -> dict[str, Any]:
        """Fetch an identity record via ``GET /public/v2/identity/{id}``."""
        encoded_id = self._encode_id(identity_id)
        endpoint = self._mc_path(f"/identity/{encoded_id}")
        response = self.client._request("GET", endpoint)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, f"get identity '{identity_id}'")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(f"Invalid JSON returned for identity: {exc}", endpoint=endpoint) from exc
        return payload if isinstance(payload, dict) else {"raw": payload}

    def get_risk_scores(
        self,
        entity: str,
        *,
        entity_type: str | None = None,
        earliest: str | None = None,
        latest: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Query Mission Control v2 risk scores via ``GET /public/v2/risks/risk_scores/{entity}``."""
        encoded_entity = self._encode_id(entity)
        endpoint = self._mc_path(f"/risks/risk_scores/{encoded_entity}")
        params: dict[str, Any] = {
            "limit": max(1, int(limit)),
            "offset": max(0, int(offset)),
        }
        if entity_type and str(entity_type).strip():
            params["entity_type"] = str(entity_type).strip()
        if earliest and str(earliest).strip():
            params["earliest"] = str(earliest).strip()
        if latest and str(latest).strip():
            params["latest"] = str(latest).strip()

        response = self.client._request("GET", endpoint, params=params)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, f"get risk scores for '{entity}'")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned for risk scores: {exc}",
                endpoint=endpoint,
            ) from exc
        if isinstance(payload, list):
            return [row for row in payload if isinstance(row, dict)]
        if isinstance(payload, dict) and isinstance(payload.get("items"), list):
            return [row for row in payload["items"] if isinstance(row, dict)]
        return []

    def update_risk_score(
        self,
        entity: str,
        risk_modifier: float | int,
        *,
        entity_type: str = "system",
    ) -> dict[str, Any]:
        """Modify an entity's risk score via ``POST /public/v2/risks/risk_scores/{entity}``."""
        clean_type = str(entity_type or "system").strip()
        if clean_type not in MC_RISK_ENTITY_TYPES:
            raise ValueError(
                f"Unsupported risk entity_type '{entity_type}'. "
                f"Valid types: {', '.join(MC_RISK_ENTITY_TYPES)}."
            )
        encoded_entity = self._encode_id(entity)
        endpoint = self._mc_path(f"/risks/risk_scores/{encoded_entity}")
        body = {"risk_modifier": risk_modifier, "entity_type": clean_type}
        response = self.client._request("POST", endpoint, json=body)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, f"update risk score for '{entity}'")
        try:
            payload = response.json()
        except ValueError:
            payload = {"message": "Risk score updated"}
        return payload if isinstance(payload, dict) else {"response": payload}

    # ------------------------------------------------------------------
    # Hybrid ES 8.6 MC v2 Primary + 7.x SPL / notable_update Fallback
    # ------------------------------------------------------------------

    @staticmethod
    def _matches_client_filters(
        item: Mapping[str, Any],
        *,
        tenant_id: str | None = None,
        security_domain: str | None = None,
        severity: str | None = None,
        entity: str | None = None,
        src: str | None = None,
        dest: str | None = None,
        user: str | None = None,
        file_hash: str | None = None,
        min_risk_score: float | None = None,
        rule_name: str | None = None,
        search_text: str | None = None,
        custom_filters: Mapping[str, str] | None = None,
    ) -> bool:
        if tenant_id and str(tenant_id).strip():
            needle = str(tenant_id).strip().casefold()
            item_tenant = str(item.get("tenant_id") or "").strip().casefold()
            if needle not in item_tenant:
                return False
        if security_domain and str(security_domain).strip():
            if str(security_domain).strip().casefold() not in str(
                item.get("security_domain") or ""
            ).casefold():
                return False
        if severity and str(severity).strip():
            if str(severity).strip().casefold() != str(item.get("severity") or "").strip().casefold():
                return False
        if entity and str(entity).strip():
            ent_needle = str(entity).strip().casefold()
            candidates = " ".join(
                str(item.get(k) or "")
                for k in ("entity", "risk_object", "src", "dest", "user")
            ).casefold()
            if ent_needle not in candidates:
                return False
        if src and str(src).strip():
            if str(src).strip().casefold() not in str(item.get("src") or "").casefold():
                return False
        if dest and str(dest).strip():
            if str(dest).strip().casefold() not in str(item.get("dest") or "").casefold():
                return False
        if user and str(user).strip():
            if str(user).strip().casefold() not in str(item.get("user") or "").casefold():
                return False
        if file_hash and str(file_hash).strip():
            fh_needle = str(file_hash).strip().casefold()
            raw_val_fh = item.get("raw")
            raw_obj_fh: Mapping[str, Any] = raw_val_fh if isinstance(raw_val_fh, Mapping) else {}
            cf_val_fh = item.get("custom_fields")
            cf_obj_fh: Mapping[str, Any] = cf_val_fh if isinstance(cf_val_fh, Mapping) else {}
            fh_blob = " ".join(
                str(src_map.get(k) or "")
                for src_map in (item, raw_obj_fh, cf_obj_fh)
                for k in ("file_hash", "sha256", "sha1", "md5")
            ).casefold()
            if fh_needle not in fh_blob:
                return False
        if min_risk_score is not None:
            raw_score = item.get("risk_score")
            try:
                score_val = float(raw_score) if raw_score not in (None, "") else -1.0
            except (TypeError, ValueError):
                score_val = -1.0
            if score_val < float(min_risk_score):
                return False
        if rule_name and str(rule_name).strip():
            rn_needle = str(rule_name).strip().casefold()
            title_blob = f"{item.get('rule_title', '')} {item.get('rule_name', '')}".casefold()
            if rn_needle not in title_blob:
                return False
        if custom_filters:
            raw_val_cf = item.get("raw")
            raw_obj_cf: Mapping[str, Any] = raw_val_cf if isinstance(raw_val_cf, Mapping) else {}
            cf_val_cf = item.get("custom_fields")
            cf_obj_cf: Mapping[str, Any] = cf_val_cf if isinstance(cf_val_cf, Mapping) else {}
            for cf_key, cf_val in custom_filters.items():
                target_k = str(cf_key).strip().casefold()
                target_v = str(cf_val).strip().casefold()
                if not target_k or not target_v:
                    continue
                found_val = ""
                for container in (cf_obj_cf, item, raw_obj_cf):
                    for k, v in container.items():
                        if isinstance(k, str) and k.casefold() == target_k and v is not None:
                            found_val = _stringify_field(v).casefold()
                            break
                    if found_val:
                        break
                if target_v not in found_val:
                    return False
        if search_text and str(search_text).strip():
            q = str(search_text).strip().casefold()
            top_blob = " ".join(
                str(v) for k, v in item.items() if k != "raw" and v is not None
            ).casefold()
            if q not in top_blob:
                raw_obj = item.get("raw")
                raw_blob = json.dumps(raw_obj, default=str).casefold() if raw_obj else ""
                if q not in raw_blob:
                    return False
        return True

    def _query_notables_spl_extended(
        self,
        *,
        earliest: str = "-24h",
        latest: str = "now",
        urgency: str | None = None,
        status: str | None = None,
        owner: str | None = None,
        disposition: str | None = None,
        rule_name: str | None = None,
        search_text: str | None = None,
        tenant_id: str | None = None,
        orig_sid: str | None = None,
        raw_query: str | None = None,
        custom_filters: Mapping[str, str] | None = None,
        limit: int = 100,
        timeout: int = 120,
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, int(limit))
        clauses: list[str] = ["`notable`"]

        if urgency and urgency.strip():
            clean_urgency = urgency.strip().lower()
            if clean_urgency not in NOTABLE_URGENCIES:
                raise ValueError(f"Unsupported urgency '{urgency}'.")
            clauses.append(f'| search urgency="{_escape_spl_string(clean_urgency)}"')
        if status is not None and str(status).strip():
            status_code = normalize_notable_status(status)
            status_lbl = NOTABLE_STATUS_LABELS[status_code]
            clauses.append(
                f'| search (status={status_code} OR status_label="{_escape_spl_string(status_lbl)}")'
            )
        if owner and owner.strip():
            clauses.append(f'| search owner="{_escape_spl_string(owner)}"')
        if disposition and disposition.strip():
            legacy_disp = normalize_mc_disposition(disposition, for_mc_v2=False) or disposition.strip()
            disp_lbl = (
                _DISPOSITION_LABELS.get(disposition.strip().lower())
                or disposition_label(legacy_disp, fallback=disposition.strip())
            )
            clauses.append(
                f'| search (disposition="{_escape_spl_string(legacy_disp)}" '
                f'OR disposition_label="*{_escape_spl_string(disp_lbl)}*")'
            )
        if rule_name and rule_name.strip():
            clauses.append(
                f'| search (rule_name="*{_escape_spl_string(rule_name)}*" '
                f'OR rule_title="*{_escape_spl_string(rule_name)}*")'
            )
        if orig_sid and orig_sid.strip():
            clauses.append(f'| search orig_sid="{_escape_spl_string(orig_sid)}"')
        if raw_query and raw_query.strip():
            clauses.append(f'| search _raw="*{_escape_spl_string(raw_query)}*"')
        if tenant_id and tenant_id.strip():
            cfg = get_splunk_es_tenant_settings()
            esc_tenant = _escape_spl_string(tenant_id)
            tenant_or = " OR ".join(f'{k}="{esc_tenant}"' for k in cfg.all_tenant_keys)
            clauses.append(f"| search ({tenant_or})")
        if custom_filters:
            for cf_k, cf_v in custom_filters.items():
                clean_k = "".join(ch for ch in str(cf_k) if ch.isalnum() or ch in ("_", "."))
                if clean_k and str(cf_v).strip():
                    clauses.append(f'| search {clean_k}="*{_escape_spl_string(str(cf_v))}*"')
        if search_text and search_text.strip():
            clauses.append(f'| search "*{_escape_spl_string(search_text)}*"')

        clauses.append(f"| head {safe_limit}")
        spl = " ".join(clauses)
        res = self.client.run_search(
            spl,
            earliest=earliest,
            latest=latest,
            app=self.app,
            count=safe_limit,
            timeout=timeout,
        )
        if res.get("status") != "success":
            raise SplunkESError(
                str(res.get("error_message") or "Failed to query Splunk ES notable events."),
                messages=list(res.get("messages") or []),
            )
        rows = res.get("results") or []
        tenant_cfg = get_splunk_es_tenant_settings()
        return [
            normalize_finding(
                row,
                tenant_cfg=tenant_cfg,
                pinned_fields=tenant_cfg.custom_fields,
                source_backend="spl_fallback",
            )
            for row in rows
            if isinstance(row, dict)
        ]

    def query_findings_hybrid(
        self,
        *,
        earliest: str = "-24h",
        latest: str = "now",
        urgency: str | None = None,
        status: str | None = None,
        owner: str | None = None,
        disposition: str | None = None,
        rule_name: str | None = None,
        search_text: str | None = None,
        tenant_id: str | None = None,
        security_domain: str | None = None,
        severity: str | None = None,
        entity: str | None = None,
        src: str | None = None,
        dest: str | None = None,
        user: str | None = None,
        file_hash: str | None = None,
        min_risk_score: float | None = None,
        orig_sid: str | None = None,
        raw_query: str | None = None,
        custom_filters: Mapping[str, str] | None = None,
        item_type: str = "all",
        limit: int = 100,
        offset: int = 0,
        sort: str | None = None,
        use_spl: bool = False,
        include_investigations: bool = False,
    ) -> dict[str, Any]:
        """Hybrid ES 8.6 MC v2 primary + 7.x SPL `` `notable` `` fallback query coordinator.

        Mission Control v2 ``/findings`` silently ignores unknown query parameters such as
        ``tenant_id``, ``_raw``, ``orig_sid``, or custom fields. This coordinator NEVER passes
        those parameters to MC v2: SPL-only filters (``_raw``, ``orig_sid``) route directly to
        SPL `` `notable` ``, while client-side filters paginate MC v2 pages and filter locally,
        falling back to SPL on HTTP 404.
        """
        safe_limit = max(1, int(limit))
        safe_offset = max(0, int(offset))
        clean_type = str(item_type or "all").strip().lower()

        has_spl_only = bool(
            use_spl
            or (raw_query and raw_query.strip())
            or (orig_sid and orig_sid.strip())
        )
        has_client_filters = any(
            [
                bool(tenant_id and tenant_id.strip()),
                bool(security_domain and security_domain.strip()),
                bool(severity and severity.strip()),
                bool(entity and entity.strip()),
                bool(src and src.strip()),
                bool(dest and dest.strip()),
                bool(user and user.strip()),
                bool(file_hash and file_hash.strip()),
                min_risk_score is not None,
                bool(search_text and search_text.strip()),
                bool(custom_filters),
            ]
        )

        if has_spl_only:
            spl_items = self._query_notables_spl_extended(
                earliest=earliest,
                latest=latest,
                urgency=urgency,
                status=status,
                owner=owner,
                disposition=disposition,
                rule_name=rule_name,
                search_text=search_text,
                tenant_id=tenant_id,
                orig_sid=orig_sid,
                raw_query=raw_query,
                custom_filters=custom_filters,
                limit=safe_limit,
            )
            filtered_spl = [
                it
                for it in spl_items
                if self._matches_client_filters(
                    it,
                    tenant_id=tenant_id,
                    security_domain=security_domain,
                    severity=severity,
                    entity=entity,
                    src=src,
                    dest=dest,
                    user=user,
                    file_hash=file_hash,
                    min_risk_score=min_risk_score,
                    rule_name=rule_name,
                    search_text=search_text,
                    custom_filters=custom_filters,
                )
            ]
            return {
                "items": filtered_spl,
                "offset": 0,
                "limit": safe_limit,
                "total": len(filtered_spl),
                "source_backend": "spl_fallback",
            }

        try:
            collected: list[dict[str, Any]] = []
            total = 0

            if clean_type == "investigations":
                mc_disp = normalize_mc_disposition(disposition, for_mc_v2=True)
                if not has_client_filters:
                    invs = self.list_investigations(
                        limit=safe_limit,
                        offset=safe_offset,
                        sort=sort,
                        disposition=mc_disp,
                        status=status,
                        owner=owner,
                        urgency=urgency,
                    )
                    collected.extend(invs)
                    total = len(invs)
                else:
                    page_size = min(max(safe_limit * 2, 100), 200)
                    cur_offset = 0
                    max_pages = 5
                    for _ in range(max_pages):
                        invs = self.list_investigations(
                            limit=page_size,
                            offset=cur_offset,
                            sort=sort,
                            disposition=mc_disp,
                            status=status,
                            owner=owner,
                            urgency=urgency,
                        )
                        collected.extend(invs)
                        cur_offset += len(invs)
                        if not invs or len(invs) < page_size:
                            break
                    total = len(collected)
            else:
                search_groups: bool | None = None
                if clean_type == "finding_groups":
                    search_groups = True
                elif clean_type == "findings":
                    search_groups = False

                mc_disp = normalize_mc_disposition(disposition, for_mc_v2=True)
                if not has_client_filters:
                    page = self.list_findings(
                        urgency=urgency,
                        status=status,
                        owner=owner,
                        disposition=mc_disp,
                        earliest=earliest,
                        latest=latest,
                        rule_title=rule_name,
                        limit=safe_limit,
                        offset=safe_offset,
                        sort=sort,
                        search_finding_groups=search_groups,
                    )
                    collected.extend(page["items"])
                    total = int(page.get("total", len(collected)))
                else:
                    # Paginate MC v2 pages and filter client-side (MC v2 ignores unknown params)
                    page_size = min(max(safe_limit * 2, 100), 200)
                    cur_offset = 0
                    max_pages = 5
                    for _ in range(max_pages):
                        page = self.list_findings(
                            urgency=urgency,
                            status=status,
                            owner=owner,
                            disposition=mc_disp,
                            earliest=earliest,
                            latest=latest,
                            rule_title=rule_name,
                            limit=page_size,
                            offset=cur_offset,
                            sort=sort,
                            search_finding_groups=search_groups,
                        )
                        page_items = page["items"]
                        collected.extend(page_items)
                        total = int(page.get("total", len(collected)))
                        cur_offset += len(page_items)
                        if not page_items or cur_offset >= total or len(page_items) < page_size:
                            break

                if clean_type == "all" and include_investigations:
                    try:
                        invs = self.list_investigations(
                            limit=50,
                            offset=0,
                            urgency=urgency,
                            status=status,
                            owner=owner,
                        )
                        existing_ids = {str(it.get("event_id") or "") for it in collected}
                        for inv in invs:
                            if str(inv.get("event_id") or "") not in existing_ids:
                                collected.append(inv)
                    except SplunkESError:
                        pass

            if has_client_filters:
                filtered = [
                    it
                    for it in collected
                    if self._matches_client_filters(
                        it,
                        tenant_id=tenant_id,
                        security_domain=security_domain,
                        severity=severity,
                        entity=entity,
                        src=src,
                        dest=dest,
                        user=user,
                        file_hash=file_hash,
                        min_risk_score=min_risk_score,
                        rule_name=rule_name,
                        search_text=search_text,
                        custom_filters=custom_filters,
                    )
                ]
                paged = filtered[safe_offset : safe_offset + safe_limit]
                return {
                    "items": paged,
                    "offset": safe_offset,
                    "limit": safe_limit,
                    "total": len(filtered),
                    "source_backend": "mc_v2",
                }

            return {
                "items": collected[:safe_limit],
                "offset": safe_offset,
                "limit": safe_limit,
                "total": total,
                "source_backend": "mc_v2",
            }
        except SplunkESError as exc:
            if exc.status_code != 404:
                raise
            logger.info("Mission Control v2 endpoint returned 404; falling back to SPL `notable`.")
            spl_items = self._query_notables_spl_extended(
                earliest=earliest,
                latest=latest,
                urgency=urgency,
                status=status,
                owner=owner,
                disposition=disposition,
                rule_name=rule_name,
                search_text=search_text,
                tenant_id=tenant_id,
                custom_filters=custom_filters,
                limit=safe_limit,
            )
            filtered_spl = [
                it
                for it in spl_items
                if self._matches_client_filters(
                    it,
                    tenant_id=tenant_id,
                    security_domain=security_domain,
                    severity=severity,
                    entity=entity,
                    src=src,
                    dest=dest,
                    user=user,
                    file_hash=file_hash,
                    min_risk_score=min_risk_score,
                    rule_name=rule_name,
                    search_text=search_text,
                    custom_filters=custom_filters,
                )
            ]
            return {
                "items": filtered_spl,
                "offset": 0,
                "limit": safe_limit,
                "total": len(filtered_spl),
                "source_backend": "spl_fallback",
            }

    def triage_findings_hybrid(
        self,
        record_ids: Sequence[str],
        *,
        status: int | str | None = None,
        urgency: str | None = None,
        owner: str | None = None,
        disposition: str | None = None,
        sensitivity: str | None = None,
        queue_id: str | None = None,
        note: str | None = None,
        earliest: str | None = None,
        latest: str | None = None,
        step_through_in_progress: bool = True,
    ) -> dict[str, Any]:
        """Triage one or more findings/investigations via MC v2 ``bulk_update`` with 404 fallback."""
        clean_ids = [str(rid).strip() for rid in record_ids if str(rid).strip()]
        if not clean_ids:
            raise ValueError("At least one record ID is required.")
        will_step = (
            bool(step_through_in_progress)
            and status is not None
            and str(status).strip() != ""
            and self.is_closed_status(status)
        )
        target_label = (
            self._resolve_status_label_and_code(status)[0]
            if status is not None and str(status).strip() != ""
            else ""
        )
        workflow = (
            [self._resolve_status_label_and_code("2")[0], target_label]
            if will_step
            else ([target_label] if target_label else [])
        )
        try:
            results = self.bulk_update_findings(
                record_ids=clean_ids,
                earliest=earliest,
                latest=latest,
                status=status,
                urgency=urgency,
                owner=owner,
                disposition=disposition,
                sensitivity=sensitivity,
                queue_id=queue_id,
                investigation_note=note,
                step_through_in_progress=step_through_in_progress,
            )
            out: dict[str, Any] = {"backend": "mc_v2", "results": results, "updated_ids": clean_ids}
            if workflow:
                out["status_workflow"] = workflow
            return out
        except SplunkESError as exc:
            if exc.status_code != 404:
                raise
            legacy_disp = normalize_mc_disposition(disposition, for_mc_v2=False)
            legacy_status = status
            if isinstance(legacy_status, str) and legacy_status.strip().lower() == "unassigned":
                legacy_status = None
            res = self.update_notable(
                clean_ids,
                status=legacy_status,
                urgency=urgency,
                owner=owner,
                disposition=legacy_disp,
                comment=note,
                step_through_in_progress=step_through_in_progress,
            )
            out = {"backend": "notable_update", "result": res, "updated_ids": clean_ids}
            if workflow:
                out["status_workflow"] = workflow
            return out

    # ------------------------------------------------------------------
    # Splunk Users & Adaptive Response (Modular Action Invocations/Dispatch)
    # ------------------------------------------------------------------

    def list_users(self, *, count: int = 200) -> list[dict[str, Any]]:
        """List Splunk users for owner assignment pickers."""
        return self.client.list_users(count=count)

    def get_current_user(self) -> str:
        """Return the current authenticated Splunk username."""
        return self.client.get_current_user()

    def list_modaction_invocations(self, sid: str, rid: str) -> list[dict[str, Any]]:
        """List Adaptive Response modular action invocations for ``(sid, rid)``."""
        clean_sid = str(sid or "").strip()
        clean_rid = str(rid or "").strip()
        if not clean_sid or not clean_rid:
            return []

        endpoint = (
            "/servicesNS/nobody/SA-ThreatIntelligence/alerts/modaction_invocations"
            f"?output_mode=json&sid={quote(clean_sid, safe='')}&rid={quote(clean_rid, safe='')}"
        )
        response = self.client._request("GET", endpoint)
        if response.status_code == 404:
            return []
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, "list Adaptive Response invocations")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned from modaction_invocations: {exc}",
                endpoint=endpoint,
            ) from exc
        responses = payload.get("responses") if isinstance(payload, dict) else None
        if isinstance(responses, list):
            return [row for row in responses if isinstance(row, dict)]
        return []

    def list_adaptive_response_actions(
        self,
        *,
        adhoc_only: bool = True,
        count: int = 100,
    ) -> list[dict[str, Any]]:
        """List available Splunk ES Adaptive Response actions parsing ``param._cam``."""
        safe_count = max(0, int(count))
        endpoint = f"/servicesNS/-/-/alerts/alert_actions?output_mode=json&count={safe_count}"
        response = self.client._request("GET", endpoint)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, "list Adaptive Response actions")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned from alert_actions: {exc}",
                endpoint=endpoint,
            ) from exc

        entries = payload.get("entry") if isinstance(payload, dict) else None
        actions: list[dict[str, Any]] = []
        if not isinstance(entries, list):
            return actions

        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or "").strip()
            content = entry.get("content")
            if not name or not isinstance(content, dict):
                continue

            raw_cam = content.get("param._cam")
            cam: dict[str, Any] = {}
            if isinstance(raw_cam, str) and raw_cam.strip():
                try:
                    loaded_cam = json.loads(raw_cam)
                    if isinstance(loaded_cam, dict):
                        cam = loaded_cam
                except ValueError:
                    cam = {}
            elif isinstance(raw_cam, dict):
                cam = raw_cam

            supports_adhoc = _safe_bool(cam.get("supports_adhoc"), False)
            if adhoc_only and not supports_adhoc:
                continue

            default_params: dict[str, str] = {}
            for k, v in content.items():
                if isinstance(k, str) and k.startswith("param.") and k != "param._cam":
                    param_key = k[len("param.") :]
                    if v is not None:
                        default_params[param_key] = str(v)

            actions.append(
                {
                    "name": name,
                    "label": str(content.get("label") or name).strip(),
                    "description": str(content.get("description") or "").strip(),
                    "supports_adhoc": supports_adhoc,
                    "category": cam.get("category") or [],
                    "task": cam.get("task") or [],
                    "required_params": list(cam.get("required_params") or []),
                    "field_name_params": list(cam.get("field_name_params") or []),
                    "default_params": default_params,
                }
            )
        return actions

    def dispatch_adaptive_response(
        self,
        action_name: str,
        *,
        sid: str,
        rid: str,
        params: Mapping[str, Any] | None = None,
        index: str | None = None,
    ) -> dict[str, Any]:
        """Dispatch an ad-hoc Adaptive Response action via ``POST /services/alerts/modaction_adhoc``."""
        clean_action = str(action_name or "").strip()
        clean_sid = str(sid or "").strip()
        clean_rid = str(rid or "").strip()
        if not clean_action:
            raise ValueError("Adaptive Response action_name is required.")
        if not clean_sid or not clean_rid:
            raise ValueError("Both sid and rid are required for ad-hoc Adaptive Response dispatch.")

        form_data: dict[str, str] = {
            "action_name": clean_action,
            "sid": clean_sid,
            "rid": clean_rid,
        }
        if index and str(index).strip():
            form_data["index"] = str(index).strip()
        if params:
            for k, v in params.items():
                key = str(k).strip()
                if not key or v is None:
                    continue
                if key.startswith("param."):
                    form_data[key] = str(v)
                else:
                    form_data[f"param.{key}"] = str(v)

        endpoint = "/services/alerts/modaction_adhoc?output_mode=json"
        response = self.client._request("POST", endpoint, data=form_data)
        if response.status_code not in (200, 201, 202):
            _raise_for_es_response(
                response,
                endpoint,
                f"dispatch Adaptive Response action '{clean_action}'",
            )
        try:
            body = response.json()
        except ValueError:
            body = {"success": True, "action_name": clean_action, "sid": clean_sid, "rid": clean_rid}
        return body if isinstance(body, dict) else {"response": body}
