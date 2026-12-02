"""SentinelOne Management API v2.1 client for SOC endpoint & threat operations."""

from __future__ import annotations

import logging
import math
import re
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

import requests

from soclens.platform.timezone import parse_iso_datetime

logger = logging.getLogger("soclens.connectors.sentinelone")

API_PREFIX = "/web/api/v2.1"
MAX_PAGE_SIZE: int = 100
SORT_ORDERS: frozenset[str] = frozenset({"asc", "desc"})
_TIMESTAMP_SORT_FIELDS: frozenset[str] = frozenset(
    {
        "createdAt",
        "updatedAt",
        "alertInfoCreatedAt",
        "alertInfoReportedAt",
        "lastActiveDate",
        "registeredAt",
        "dateJoined",
    }
)
_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})
_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")

ANALYST_VERDICTS: frozenset[str] = frozenset(
    {"undefined", "true_positive", "false_positive", "suspicious"}
)
INCIDENT_STATUSES: frozenset[str] = frozenset({"unresolved", "in_progress", "resolved"})
MITIGATION_ACTIONS: frozenset[str] = frozenset(
    {
        "kill",
        "quarantine",
        "remediate",
        "rollback",
        "rollback-remediation",
        "un-quarantine",
        "unquarantine",
        "remove_macros",
        "restore_macros",
    }
)
_MITIGATION_ACTION_ENDPOINT_MAP: dict[str, str] = {
    "rollback": "rollback-remediation",
    "unquarantine": "un-quarantine",
}
EXCLUSION_TYPES: frozenset[str] = frozenset(
    {"path", "white_hash", "certificate", "browser", "file_type"}
)
EXCLUSION_MODES: frozenset[str] = frozenset(
    {
        "suppress",
        "suppress_dynamic_only",
        "suppress_dfi_only",
        "disable_in_process_monitor",
        "disable_in_process_monitor_deep",
        "disable_all_monitors",
        "disable_all_monitors_deep",
        "suppress_app_control",
        "suppress_drift_detection",
    }
)
EXCLUSION_ACTIONS: frozenset[str] = frozenset({"upload", "detect"})
PATH_EXCLUSION_TYPES: frozenset[str] = frozenset({"file", "folder", "subfolders"})
OS_TYPES: frozenset[str] = frozenset({"windows", "macos", "linux", "windows_legacy"})
SITE_TYPES: frozenset[str] = frozenset({"Paid", "Trial"})
SITE_SKUS: frozenset[str] = frozenset({"Core", "Control", "Complete"})
SITE_USAGE_TYPES: frozenset[str] = frozenset({"customer", "mssp", "ir"})
SITE_POLICY_SOURCES: frozenset[str] = frozenset(
    {"inherit_global", "copy_source_site", "custom"}
)
USER_SCOPES: frozenset[str] = frozenset({"tenant", "account", "site"})
CLOUD_ALERT_SEVERITIES: frozenset[str] = frozenset(
    {"Info", "Low", "Medium", "High", "Critical"}
)
CLOUD_ALERT_SCOPES: frozenset[str] = frozenset({"site", "account", "group", "global"})
ALERT_GROUPING_MODES: frozenset[str] = frozenset({"flat", "tier", "site", "tier_hash"})
MAX_EXCLUSION_CLONE_RPS: float = 15.0
EXCLUSION_DESCRIPTION_MAX_LEN: int = 500
_READONLY_SITE_POLICY_KEYS: frozenset[str] = frozenset(
    {
        "createdAt",
        "updatedAt",
        "userId",
        "userFullName",
        "inheritedFrom",
        "fwForNetworkQuarantineEnabled",
    }
)
_MUTATION_FILTER_SCOPE_KEYS: tuple[str, ...] = ("ids", "siteIds", "groupIds", "accountIds")
_FILTER_SCOPED_MUTATION_PATHS: frozenset[str] = frozenset(
    {
        "threats/incident",
        "threats/analyst-verdict",
        "threats/notes",
        "threats/add-to-exclusions",
        "cloud-detection/alerts/incident",
        "cloud-detection/alerts/analyst-verdict",
        "users/delete-users",
        "users/login/send-reset-password-email",
        "service-users/delete-service-users",
    }
)
_FILTER_SCOPED_MUTATION_PREFIXES: tuple[str, ...] = (
    "threats/mitigate/",
    "agents/actions/",
)


class SentinelOneError(RuntimeError):
    """Base error raised for SentinelOne Management API v2.1 failures."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        endpoint: str | None = None,
        errors: list[dict[str, Any]] | None = None,
        reason: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.endpoint = endpoint
        self.errors: list[dict[str, Any]] = list(errors) if errors else []
        self.reason = reason


class SentinelOneAuthError(SentinelOneError):
    """Raised on HTTP 401/403 authentication or authorization failures."""


class SentinelOneRateLimitError(SentinelOneError):
    """Raised on HTTP 429 rate-limit exhaustion."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = 429,
        endpoint: str | None = None,
        errors: list[dict[str, Any]] | None = None,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status_code,
            endpoint=endpoint,
            errors=errors,
            reason="rate_limited",
        )
        self.retry_after = retry_after


def _parse_retry_after(header_value: str | None) -> float | None:
    """Parse numeric or HTTP-date Retry-After header, clamped to [0, 60] seconds."""
    if not header_value:
        return None
    raw = header_value.strip()
    if not raw:
        return None
    try:
        seconds = float(raw)
    except ValueError:
        try:
            dt = parsedate_to_datetime(raw)
        except (TypeError, ValueError, IndexError):
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        seconds = (dt - datetime.now(UTC)).total_seconds()
    if not math.isfinite(seconds):
        return None
    return min(max(seconds, 0.0), 60.0)


def _normalize_id_list(ids: Sequence[str] | str, *, field_name: str = "ids") -> list[str]:
    """Normalize a single ID or sequence of IDs into a deduplicated non-empty list."""
    if isinstance(ids, (bytes, bytearray)):
        raise ValueError(f"Bytes values are not valid for {field_name}.")
    raw_items: list[str]
    if isinstance(ids, str):
        raw_items = [part.strip() for part in ids.split(",")]
    else:
        raw_items = []
        for item in ids:
            if item is None:
                continue
            if isinstance(item, (bytes, bytearray)):
                raise ValueError(f"Bytes values are not valid for {field_name}.")
            raw_items.append(str(item).strip())
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        if item and item not in seen:
            seen.add(item)
            cleaned.append(item)
    if not cleaned:
        raise ValueError(f"At least one non-empty ID is required for {field_name}.")
    return cleaned


def _csv_param(values: Sequence[str] | str | None) -> str | None:
    """Join an optional string or sequence into a comma-separated query parameter."""
    if values is None:
        return None
    if isinstance(values, str):
        cleaned = values.strip()
        return cleaned if cleaned else None
    parts = [str(v).strip() for v in values if str(v).strip()]
    return ",".join(parts) if parts else None


def _extract_error_details(response: requests.Response) -> tuple[str, list[dict[str, Any]]]:
    """Extract SentinelOne v2.1 structured error entries from an HTTP response."""
    try:
        payload = response.json()
    except ValueError:
        text = (response.text or "").strip()
        return text or f"HTTP {response.status_code}", []

    if isinstance(payload, dict):
        raw_errors = payload.get("errors")
        if isinstance(raw_errors, list) and raw_errors:
            parsed: list[dict[str, Any]] = [e for e in raw_errors if isinstance(e, dict)]
            messages: list[str] = []
            for err in parsed:
                title = str(err.get("title") or "").strip()
                detail = str(err.get("detail") or "").strip()
                code = err.get("code")
                parts = [p for p in (title, detail) if p]
                msg = ": ".join(parts) if parts else str(err)
                if code is not None:
                    msg = f"[{code}] {msg}"
                messages.append(msg)
            if messages:
                return "; ".join(messages), parsed
        fallback_msg = payload.get("message") or payload.get("error")
        if fallback_msg:
            return str(fallback_msg), []
    return (response.text or "").strip() or f"HTTP {response.status_code}", []



def _s1_monotonic() -> float:
    mod = sys.modules.get("soclens.connectors.sentinelone")
    fn = getattr(getattr(mod, "time", None), "monotonic", None) if mod is not None else None
    return (fn or time.monotonic)()


class _RatePacer:
    """Thread-safe request-rate pacer honoring ``stop_event`` cancellation."""

    def __init__(
        self,
        requests_per_second: float,
        *,
        stop_event: threading.Event,
    ) -> None:
        rps = float(requests_per_second)
        if not math.isfinite(rps) or rps <= 0:
            raise ValueError("requests_per_second must be a finite positive number.")
        self.requests_per_second = rps
        self.interval: float = 1.0 / self.requests_per_second
        self._stop_event = stop_event
        self._lock = threading.Lock()
        self._next_allowed: float = 0.0

    def acquire(self) -> None:
        """Reserve the next write slot and sleep via ``stop_event.wait`` if needed."""
        if self._stop_event.is_set():
            raise SentinelOneError("SentinelOne request cancelled.", reason="cancelled")
        with self._lock:
            now = _s1_monotonic()
            if self._next_allowed <= 0.0:
                self._next_allowed = now + self.interval
                return
            wait_seconds = self._next_allowed - now
            scheduled = max(now, self._next_allowed)
            self._next_allowed = scheduled + self.interval
        if wait_seconds > 0.0 and self._stop_event.wait(wait_seconds):
            raise SentinelOneError("SentinelOne request cancelled.", reason="cancelled")


def _has_nonempty_id_items(raw: Any) -> bool:
    """Return True if ``raw`` is a collection containing at least one non-empty ID."""
    return isinstance(raw, (list, tuple, set, frozenset)) and any(
        v is not None and str(v).strip() != "" for v in raw
    )


def _assert_safe_mutation_body(
    method: str,
    path: str,
    json_body: Mapping[str, Any] | None,
) -> None:
    """Forbid empty or unscoped mutation filters before sending any write request."""
    upper_method = method.upper()
    if upper_method not in {"POST", "PUT", "DELETE"}:
        return

    raw_path = path.split("?", 1)[0].split("#", 1)[0].strip()
    clean_path = (
        re.sub(r"/+", "/", raw_path)
        .strip("/")
        .lower()
        .removeprefix("web/api/v2.1/")
        .strip("/")
    )
    data = json_body.get("data") if isinstance(json_body, Mapping) else None
    if upper_method == "DELETE" and clean_path in {"exclusions", "restrictions"}:
        has_data_ids = isinstance(data, Mapping) and _has_nonempty_id_items(data.get("ids"))
        if not has_data_ids:
            raise ValueError(
                f"Refusing SentinelOne DELETE /{clean_path} without non-empty data.ids."
            )
    if upper_method == "POST" and clean_path in {"users/reset-2fa", "users/delete-2fa"}:
        has_data_ids = isinstance(data, Mapping) and _has_nonempty_id_items(data.get("ids"))
        if not has_data_ids:
            raise ValueError(
                f"Refusing SentinelOne POST /{clean_path} without non-empty data.ids."
            )

    requires_filter = (
        clean_path in _FILTER_SCOPED_MUTATION_PATHS
        or clean_path.startswith(_FILTER_SCOPED_MUTATION_PREFIXES)
        or (upper_method == "POST" and clean_path == "exclusions")
        or (upper_method in {"POST", "PUT"} and clean_path == "restrictions")
    )
    has_filter_key = isinstance(json_body, Mapping) and "filter" in json_body
    if not (requires_filter or has_filter_key):
        return

    flt = json_body.get("filter") if isinstance(json_body, Mapping) else None
    has_scope_ids = isinstance(flt, Mapping) and any(
        _has_nonempty_id_items(flt.get(key)) for key in _MUTATION_FILTER_SCOPE_KEYS
    )
    if not has_scope_ids:
        raise ValueError(
            "Refusing SentinelOne mutation with empty or unscoped filter; "
            "non-empty ids, siteIds, groupIds, or accountIds are required."
        )


def _format_cloned_description(
    description: str,
    source_label: str,
    *,
    max_len: int = EXCLUSION_DESCRIPTION_MAX_LEN,
) -> str:
    """Append ``[Cloned from <SRC>]`` provenance note, preserving ``<= max_len`` chars."""
    clean_source = source_label.strip() or "source"
    tag = f"[Cloned from {clean_source}]"
    base = description.strip()
    if not base:
        return tag[:max_len]
    if base.endswith(tag):
        if len(base) <= max_len:
            return base
        prefix = base[: -len(tag)].rstrip()
    else:
        prefix = base
    candidate = f"{prefix} {tag}".strip()
    if len(candidate) <= max_len:
        return candidate
    if len(tag) >= max_len:
        return tag[:max_len]
    available = max_len - len(tag) - 1  # space before tag
    if available <= 3:
        return tag[:max_len]
    return f"{prefix[: available - 3].rstrip()}... {tag}"


def _normalize_exclusion_dedup_key(item: Mapping[str, Any]) -> tuple[str, str, str, str]:
    """Compute a normalized deduplication key ``(type, osType, value, mode)``."""
    ex_type = str(item.get("type") or "").strip().lower()
    os_type = str(item.get("osType") or "").strip().lower()
    raw_value = str(item.get("value") or "").strip()
    if ex_type in {"white_hash", "certificate"}:
        norm_value = raw_value.lower()
    elif ex_type == "path":
        normalized_path = (
            raw_value.replace("/", "\\") if os_type in {"windows", "windows_legacy"} else raw_value
        )
        stripped = normalized_path.rstrip("\\/")
        norm_value = (stripped or normalized_path).casefold()
    else:
        norm_value = raw_value.casefold()
    mode = str(item.get("mode") or "").strip().lower()
    return (ex_type, os_type, norm_value, mode)


def _strip_readonly_policy_keys(policy: Mapping[str, Any]) -> dict[str, Any]:
    """Return a mutable copy of a site policy without read-only response audit fields."""
    return {
        str(k): v
        for k, v in policy.items()
        if str(k) not in _READONLY_SITE_POLICY_KEYS
    }


def _sanitize_scope_roles(
    scope_roles: Sequence[Mapping[str, Any]] | None,
    *,
    scope: str,
    target_site_ids: Sequence[str] | str | None = None,
) -> list[dict[str, Any]]:
    """Strip read-only ``name``/``accountName`` fields from ``scopeRoles`` entries."""
    clean_scope = scope.strip().lower()
    target_ids: list[str] = []
    if target_site_ids is not None:
        target_ids = _normalize_id_list(target_site_ids, field_name="target_site_ids")

    sanitized: list[dict[str, Any]] = []
    if not scope_roles:
        return sanitized

    role_templates: list[dict[str, Any]] = []
    for entry in scope_roles:
        if not isinstance(entry, Mapping):
            continue
        item: dict[str, Any] = {}
        role_id = entry.get("roleId") or entry.get("roleID")
        if role_id is not None and str(role_id).strip():
            item["roleId"] = str(role_id).strip()
        elif entry.get("roleName"):
            item["roleName"] = str(entry["roleName"]).strip()
        elif isinstance(entry.get("roles"), Sequence) and not isinstance(
            entry.get("roles"), (str, bytes)
        ):
            item["roles"] = [str(r).strip() for r in entry["roles"] if str(r).strip()]
        if not item:
            continue
        if clean_scope != "tenant" and entry.get("id") is not None and str(entry.get("id")).strip():
            item["id"] = str(entry["id"]).strip()
        role_templates.append(item)

    if target_ids and clean_scope in {"site", "account"}:
        existing_by_id: dict[str, list[dict[str, Any]]] = {}
        for template in role_templates:
            tid = str(template.get("id") or "").strip()
            if tid:
                existing_by_id.setdefault(tid, []).append(template)

        seen_pairs: set[tuple[str, str]] = set()
        for target_id in target_ids:
            matched_templates = existing_by_id.get(target_id)
            templates_for_target = matched_templates if matched_templates else role_templates
            for template in templates_for_target:
                role_marker = str(
                    template.get("roleId") or template.get("roleName") or template.get("roles") or ""
                )
                pair = (target_id, role_marker)
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                scoped_item = dict(template)
                scoped_item["id"] = target_id
                sanitized.append(scoped_item)
        return sanitized

    return role_templates


def _extract_record_timestamp(rec: Mapping[str, Any]) -> Any:
    """Extract the most relevant creation/activity timestamp from any SentinelOne record."""
    raw_tinfo = rec.get("threatInfo")
    tinfo: Mapping[str, Any] = raw_tinfo if isinstance(raw_tinfo, Mapping) else {}
    raw_ainfo = rec.get("alertInfo")
    ainfo: Mapping[str, Any] = raw_ainfo if isinstance(raw_ainfo, Mapping) else {}
    for candidate in (
        rec.get("createdAt"),
        tinfo.get("createdAt"),
        ainfo.get("createdAt"),
        ainfo.get("reportedAt"),
        rec.get("updatedAt"),
        tinfo.get("updatedAt"),
        rec.get("lastActiveDate"),
        rec.get("registeredAt"),
        rec.get("dateJoined"),
    ):
        if candidate is not None and str(candidate).strip():
            return candidate
    return None


def sort_s1_records_newest_first(
    records: Sequence[Mapping[str, Any]],
    *,
    descending: bool = True,
) -> list[dict[str, Any]]:
    """Return copies of SentinelOne records sorted by timestamp (newest-first by default).

    Records without parseable timestamps are placed after timestamped records while
    preserving their relative order.
    """
    copied = [dict(rec) for rec in records]
    if len(copied) <= 1:
        return copied

    def _sort_key(rec: dict[str, Any]) -> tuple[int, float]:
        parsed = parse_iso_datetime(_extract_record_timestamp(rec))
        if parsed is None:
            return (1, 0.0)
        ts = parsed[0].timestamp()
        return (0, -ts if descending else ts)

    copied.sort(key=_sort_key)
    return copied


def _apply_sort_params(
    params: dict[str, Any],
    *,
    sort_by: str | None,
    sort_order: str | None,
) -> tuple[str | None, str]:
    """Validate and apply SentinelOne ``sortBy`` and ``sortOrder`` query parameters."""
    clean_order = (sort_order if sort_order is not None else "desc").strip().lower()
    if clean_order not in SORT_ORDERS:
        raise ValueError(
            f"Invalid sort_order {sort_order!r}. Expected one of: {', '.join(sorted(SORT_ORDERS))}."
        )
    clean_by = sort_by.strip() if isinstance(sort_by, str) and sort_by.strip() else None
    if clean_by is not None:
        params["sortBy"] = clean_by
    params["sortOrder"] = clean_order
    return clean_by, clean_order


def _normalize_agent_tags(tags: Sequence[dict[str, Any] | str]) -> list[dict[str, Any]]:
    """Normalize agent tags from dicts or ``key=value`` strings into SentinelOne tag objects."""
    normalized: list[dict[str, Any]] = []
    for tag in tags:
        if isinstance(tag, dict):
            if tag:
                normalized.append(dict(tag))
        else:
            raw = str(tag).strip()
            if not raw:
                continue
            if "=" in raw:
                key, value = raw.split("=", 1)
                normalized.append({"key": key.strip(), "value": value.strip()})
            else:
                normalized.append({"key": raw, "value": ""})
    if not normalized:
        raise ValueError("At least one tag is required.")
    return normalized
