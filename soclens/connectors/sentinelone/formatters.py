"""Human-readable formatters and normalizers for SentinelOne records and policies."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from soclens.platform.timezone import format_iso_timestamp

_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}")

_KEY_LABEL_OVERRIDES: dict[str, str] = {
    "id": "ID",
    "sha1": "SHA-1",
    "sha256": "SHA-256",
    "md5": "MD5",
    "osType": "OS Type",
    "osName": "Operating System",
    "osRevision": "OS Version",
    "osArch": "Architecture",
    "lastIpToMgmt": "Management IP",
    "externalIp": "External IP",
    "computerName": "Hostname",
    "agentComputerName": "Hostname",
    "agentVersion": "Agent Version",
    "networkStatus": "Network Status",
    "twoFaEnabled": "2FA Enabled",
    "twoFaStatus": "2FA Status",
    "siteId": "Site ID",
    "siteName": "Site Name",
    "accountId": "Account ID",
    "accountName": "Account Name",
    "groupId": "Group ID",
    "groupName": "Group Name",
    "tenantId": "Tenant Code",
    "sku": "SKU",
    "ip": "IP Address",
    "mitreTactics": "MITRE Tactics",
    "mitreTechniques": "MITRE Techniques",
    "threatName": "Threat Name",
    "analystVerdict": "Analyst Verdict",
    "incidentStatus": "Incident Status",
    "mitigationStatus": "Mitigation Status",
    "confidenceLevel": "Confidence",
    "filePath": "File Path",
    "fileSize": "File Size",
    "fileVerificationType": "File Verification",
    "originatorProcess": "Originator Process",
    "processUser": "Process User",
    "storyline": "Storyline ID",
    "createdAt": "Created",
    "updatedAt": "Updated",
    "reportedAt": "Reported",
    "lastActiveDate": "Last Active",
    "registeredAt": "Registered",
    "dateJoined": "Date Joined",
    "lastLogin": "Last Login",
    "expirationDate": "Expiration",
    "predefinedRole": "Predefined Role",
}


def pretty_s1_label(key: str) -> str:
    """Convert a camelCase or snake_case SentinelOne field name into a human-readable label."""
    if key in _KEY_LABEL_OVERRIDES:
        return _KEY_LABEL_OVERRIDES[key]
    spaced = _CAMEL_RE.sub(r"\1 \2", key.replace("_", " "))
    words = spaced.split()
    out: list[str] = []
    for w in words:
        low = w.lower()
        if low in {"id", "ip", "os", "sha1", "sha256", "md5", "url", "dns", "sku", "2fa", "rbac", "api", "edr", "mdr", "mssp"}:
            out.append(low.upper())
        else:
            out.append(w.capitalize())
    return " ".join(out) if out else key


def format_s1_value(value: Any, *, max_items: int = 8) -> str:
    """Format any SentinelOne scalar, timestamp, list, or nested dict without raw JSON."""
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        clean = value.strip()
        if not clean:
            return "-"
        if _ISO_TS_RE.match(clean):
            return format_iso_timestamp(clean)
        return clean
    if isinstance(value, Mapping):
        parts: list[str] = []
        for k, v in value.items():
            if str(k).startswith("_") or v in (None, "", [], {}):
                continue
            rendered = format_s1_value(v, max_items=4)
            if rendered and rendered != "-":
                parts.append(f"{pretty_s1_label(str(k))}: {rendered}")
            if len(parts) >= max_items:
                break
        if not parts:
            return "-"
        suffix = f" (+{len(value) - len(parts)} more)" if len(value) > len(parts) else ""
        return "; ".join(parts) + suffix
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        items: list[str] = []
        for item in value:
            if item in (None, "", [], {}):
                continue
            rendered = format_s1_value(item, max_items=4)
            if rendered and rendered != "-":
                items.append(rendered)
            if len(items) >= max_items:
                break
        if not items:
            return "-"
        suffix = f" (+{len(value) - len(items)} more)" if len(value) > len(items) else ""
        return ", ".join(items) + suffix
    return str(value)


def _as_dict(val: Any) -> dict[str, Any]:
    return dict(val) if isinstance(val, Mapping) else {}


def summarize_mitigation_status(rec: Mapping[str, Any], tinfo: Mapping[str, Any] | None = None) -> str:
    """Return a clean scalar mitigation status string, never a raw Python list repr."""
    ti = tinfo if isinstance(tinfo, Mapping) else _as_dict(rec.get("threatInfo"))
    ti_mit = ti.get("mitigationStatus")
    if isinstance(ti_mit, str) and ti_mit.strip():
        return ti_mit.strip()
    top_mit = rec.get("mitigationStatus")
    if isinstance(top_mit, str) and top_mit.strip():
        return top_mit.strip()
    if isinstance(top_mit, list) and top_mit:
        parts: list[str] = []
        for entry in top_mit[:3]:
            if isinstance(entry, Mapping):
                act = str(entry.get("action") or "").replace("_", " ").strip().title()
                st = str(entry.get("status") or "").replace("_", " ").strip().title()
                if act and st:
                    parts.append(f"{act} ({st})")
                elif act:
                    parts.append(act)
                elif st:
                    parts.append(st)
        if parts:
            suffix = f" +{len(top_mit) - len(parts)}" if len(top_mit) > len(parts) else ""
            return ", ".join(parts) + suffix
    return ""
