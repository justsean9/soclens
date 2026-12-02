"""Unified Recorded Future Core & Sandbox API client."""

from __future__ import annotations

import json
import logging
import math
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from enum import StrEnum
from typing import Any

logger = logging.getLogger("soclens.connectors.recorded_future")

WATCHLIST_DEFAULT_LIMIT = 1000
WATCHLIST_WARNING_THRESHOLD = 900
MAX_ENTITY_TAGS = 9
MAX_SOAR_IOCS = 1000

# Official 57 predefined API tag slugs for ``company`` Watch Lists
# (``lenswebui/api_docs/recorded_future/lists-available-tags.md``).
RF_AVAILABLE_ENTITY_TAGS: tuple[str, ...] = (
    "tier0",
    "tier1",
    "tier2",
    "tier3",
    "critical",
    "high",
    "medium",
    "low",
    "3rd_party",
    "4th_party",
    "availability",
    "business_continuity",
    "c_suite",
    "ceo",
    "cfo",
    "coo",
    "cloud",
    "confidentiality",
    "confidential_data",
    "confirmed",
    "critical_infrastructure",
    "customer_data",
    "cyber_vendor",
    "development",
    "dmz",
    "dora",
    "ecommerce",
    "eol",
    "eos",
    "false_negative",
    "false_positive",
    "financial",
    "finished_goods",
    "gdpr",
    "hipaa",
    "information_and_communication_technology",
    "integrity",
    "internal",
    "internet_facing",
    "iso_27001",
    "m_and_a",
    "monitoring",
    "most_critical_supplier",
    "network_connectivity",
    "no_patch_available",
    "pci_dss",
    "pii",
    "potential",
    "production",
    "protected_health_information",
    "raw_materials",
    "sox",
    "subsidiary",
    "temp_incident",
    "true_negative",
    "true_positive",
    "unpatched",
)
_RF_AVAILABLE_ENTITY_TAGS_SET: frozenset[str] = frozenset(RF_AVAILABLE_ENTITY_TAGS)


class ListType(StrEnum):
    """All 21 Recorded Future Watch List / Entity List types."""

    ENTITY = "entity"
    SOURCE = "source"
    TEXT = "text"
    CUSTOM = "custom"
    IP = "ip"
    DOMAIN = "domain"
    TECH_STACK = "tech_stack"
    INDUSTRY = "industry"
    BRAND = "brand"
    PARTNER = "partner"
    INDUSTRY_PEER = "industry_peer"
    LOCATION = "location"
    SUPPLIER = "supplier"
    VULNERABILITY = "vulnerability"
    COMPANY = "company"
    HASH = "hash"
    OPERATION = "operation"
    ATTACKER = "attacker"
    TARGET = "target"
    METHOD = "method"
    EXECUTIVE = "executive"


LIST_TYPES: tuple[str, ...] = tuple(t.value for t in ListType)

RF_ID_PREFIXES: tuple[str, ...] = (
    "asn:",
    "ext:aws:",
    "bin:",
    "bitcoin:",
    "email:",
    "hash:",
    "idn:",
    "ip:",
    "mitre:",
    "num:",
    "cc:",
    "tel:",
    "v:",
    "url:",
    "uuid:",
    "wmid:",
    "report:",
    "doc:",
    "uhash:",
    "enum:",
    "task:",
)

AUTO_RESOLVED_ENTITY_TYPES: dict[str, str] = {
    "ipaddress": "IpAddress",
    "internetdomainname": "InternetDomainName",
    "hash": "Hash",
    "cybervulnerability": "CyberVulnerability",
}

PLAYBOOK_CATEGORY_PATH_MAP: dict[str, str] = {
    "domain_abuse": "domain_abuse",
    "malicious_sites": "malicious_sites",
    "cyber_vulnerability": "vulnerability",
    "vulnerability": "vulnerability",
    "code_repo_leakage": "code_repo_leakage",
    "third_party_risk": "third_party_risk",
    "identity_novel_exposures": "identity_novel_exposures",
    "geopolitics_facility": "geopolitics_facility",
    "malware_report": "malware_report",
    "bank_checks": "bank_checks",
    "dark_web": "dark_web_brand",
    "dark_web_brand": "dark_web_brand",
    "socmed_impersonation": "social_media_impersonation",
    "social_media_impersonation": "social_media_impersonation",
}

_V2_TYPE_ALIASES: dict[str, str] = {
    "ip": "ip",
    "ipaddress": "ip",
    "domain": "domain",
    "internetdomainname": "domain",
    "hash": "hash",
    "url": "url",
    "vulnerability": "vulnerability",
    "cybervulnerability": "vulnerability",
    "malware": "malware",
    "company": "company",
}

_V2_RISKLIST_TYPES: frozenset[str] = frozenset({"ip", "domain", "hash", "url", "vulnerability"})
_V2_RISKRULES_TYPES: frozenset[str] = frozenset(
    {"ip", "domain", "hash", "url", "vulnerability", "company"}
)
_V2_FIELDS_TYPES: frozenset[str] = frozenset(
    {"ip", "domain", "hash", "url", "vulnerability", "company", "malware"}
)

ENTITY_ID_PREFIXES: dict[str, str] = {
    "ASNumber": "asn:",
    "AWSAccessKey": "ext:aws:",
    "BankIdentificationNumber": "bin:",
    "BitcoinAddress": "bitcoin:",
    "EmailAddress": "email:",
    "Hash": "hash:",
    "InternetDomainName": "idn:",
    "IpAddress": "ip:",
    "MitreAttackIdentifier": "mitre:",
    "NumericIdentifier": "num:",
    "PaymentCardNumber": "cc:",
    "PhoneNumber": "tel:",
    "ProductVersion": "v:",
    "URL": "url:",
    "UUID": "uuid:",
    "WebMoneyID": "wmid:",
}

ANALYST_NOTE_TOPICS: dict[str, str] = {
    "Actor Profile": "TXSFt2",
    "Analyst On Demand Report": "VllhvH",
    "Card Fraud Trends & Updates": "rcSgUb",
    "Carding & Fraud Tutorials": "rcSgUd",
    "Country Risk Update": "pyo2g2",
    "Cyber Threat Analysis": "TXSFt1",
    "Executive Insights": "t38oMj",
    "Flash Report": "TXSFt0",
    "Fraud Source Intelligence": "rcSgUa",
    "Fraud TTP Analysis": "rcSgUc",
    "Geopolitical Flash Event": "h4G-3F",
    "Geopolitical Intelligence Summary": "aUyI9M",
    "Geopolitical Profile": "h4G-3L",
    "Geopolitical Threat Forecast": "h4G-3H",
    "Geopolitical Validated Event": "h4G-3N",
    "Hunting Package": "ZjnoP2",
    "Indicator": "TXSFt4",
    "Informational": "UrMRnT",
    "Insikt Research Lead": "hPX1cE",
    "Magecart E-Skimmer Reports": "rcSgUZ",
    "Malware/Tool Profile": "UX0YIU",
    "Nuclei Template Rule": "2QsLey",
    "Payment Card Breach Alerts": "rcSgUY",
    "Ransomware Actor Profile": "xG68dQ",
    "Ransomware Tool Profile": "xG68dS",
    "Regular Vendor Vulnerability Disclosures": "hYWSFk",
    "Sigma Rule": "g1KBGI",
    "SNORT Rule": "ZjnoP0",
    "Source Profile": "UZmDut",
    "Suricata Rule": "t2frPZ",
    "The Record by Recorded Future": "irEim2",
    "Threat Lead": "TXSFt3",
    "TTP Instance": "aDKkpk",
    "Validated Intelligence Event": "TXSFt5",
    "Vulnerability Intelligence": "wJv-Gk",
    "Weekly Threat Landscape": "VllhvG",
    "YARA Rule": "VTrvnW",
}

_ANALYST_NOTE_TOPICS_LOWER: dict[str, str] = {
    name.lower(): code for name, code in ANALYST_NOTE_TOPICS.items()
}

V2_EXTENSION_CATALOG: dict[str, tuple[str, ...]] = {
    "ip": (
        "CarbonBlack",
        "Censys",
        "GreyNoiseIntelligence",
        "Kaspersky_Threat_Intelligence_Portal",
        "SentinelOne",
        "ThreatConnect",
        "active_ip_geo",
        "active_ip_history",
    ),
    "domain": (
        "CarbonBlack",
        "Kaspersky_Threat_Intelligence_Portal",
        "ThreatConnect",
        "active_bitdefender",
        "active_security_trails",
        "alienvault",
        "cisco_umbrella",
        "domaintools_iris",
    ),
    "hash": (
        "CarbonBlack",
        "ThreatConnect",
        "facebookte",
        "servicenow",
        "Censys",
        "Kaspersky_Threat_Intelligence_Portal",
        "SentinelOne",
        "active_polyswarm",
    ),
    "url": (
        "Kaspersky_Threat_Intelligence_Portal",
        "ThreatConnect",
        "active_bitdefender",
        "facebookte",
        "inquest",
        "mandiant",
        "phishme",
        "report_website",
    ),
    "vulnerability": (
        "EVEClient",
        "reversinglabs",
        "alienvault",
        "shodan",
        "bitsight",
        "xforce",
        "epss",
        "facebookte",
    ),
    "malware": (
        "bitsight",
        "facebookte",
        "hunter_malware",
        "mandiant",
        "reversinglabs",
        "xforce",
    ),
}

MALWARE_INTEL_FIELDS: tuple[str, ...] = (
    "sha256",
    "ip_address",
    "domain",
    "url",
    "command_line",
    "ttp",
    "dst_port",
    "signature",
)

PFI_PIPELINES: dict[str, str] = {
    "cards_full": "/pipeline/cardsFullData",
    "cards_partial": "/pipeline/cardsPartialData",
    "cards_partial_sold": "/pipeline/cardsPartialDataSold",
    "checks": "/pipeline/checks",
    "bank_accounts": "/pipeline/bankAccounts",
    "cpp_merchants": "/pipeline/merchantsCpp",
    "magecart_domain": "/pipeline/merchantsMagecartDomain",
    "magecart_merchant": "/pipeline/merchantsMagecartMerchant",
    "magescanner_scans": "/pipeline/merchantsMagescannerScans",
    "tester_merchant": "/pipeline/merchantsTester",
}

_MALWARE_INTEL_MIN_START_DATE = "2023-11-01"


class RecordedFutureError(Exception):
    """Base exception for Recorded Future API and network failures."""

    def __init__(
        self,
        status_code: int | None,
        message: str,
        trace_id: str | None = None,
        reason: str | None = None,
        payload: Any = None,
        endpoint: str | None = None,
    ) -> None:
        self.status_code = status_code
        self.message = message
        self.trace_id = trace_id
        self.reason = reason
        self.payload = payload
        self.endpoint = endpoint
        prefix = f"[HTTP {status_code}] " if status_code is not None else ""
        suffix = f" (trace_id={trace_id})" if trace_id else ""
        super().__init__(f"{prefix}{message}{suffix}")


class RecordedFutureAuthError(RecordedFutureError):
    """Raised on HTTP 401 or 403 permission/entitlement errors."""

    def __init__(
        self,
        status_code: int | None,
        message: str,
        trace_id: str | None = None,
        permission_type: str = "unauthorized",
        *,
        reason: str | None = None,
        payload: Any = None,
        endpoint: str | None = None,
    ) -> None:
        self.permission_type = permission_type
        super().__init__(
            status_code=status_code,
            message=message,
            trace_id=trace_id,
            reason=reason,
            payload=payload,
            endpoint=endpoint,
        )


class RecordedFutureRateLimitError(RecordedFutureError):
    """Raised when HTTP 429 retries are exhausted."""

    def __init__(
        self,
        status_code: int | None = 429,
        message: str = "Rate limit exceeded",
        trace_id: str | None = None,
        retry_after: float | None = None,
        *,
        reason: str | None = None,
        payload: Any = None,
        endpoint: str | None = None,
    ) -> None:
        self.retry_after = retry_after
        super().__init__(
            status_code=status_code,
            message=message,
            trace_id=trace_id,
            reason=reason,
            payload=payload,
            endpoint=endpoint,
        )


class RecordedFutureAPIError(RecordedFutureError):
    """Raised on non-auth, non-rate-limit HTTP 4xx/5xx or network errors."""

    def __init__(
        self,
        status_code: int | None,
        message: str,
        trace_id: str | None = None,
        reason: str | None = None,
        payload: Any = None,
        *,
        endpoint: str | None = None,
    ) -> None:
        super().__init__(
            status_code=status_code,
            message=message,
            trace_id=trace_id,
            reason=reason,
            payload=payload,
            endpoint=endpoint,
        )


_PROXY_BLOCK_MARKERS: tuple[str, ...] = (
    "<html",
    "<!doctype html",
    "proxysg",
    "blue coat",
    "bluecoat",
    "edge swg",
    "policy_denied",
    "symantec web security",
)

# Trailing alphabetic extension (e.g. ".com", ".exe", ".bat", ".sh") on the final
# URL path segment triggers ProxySG/Edge SWG executable-extension blocks (HTTP 403).
_TRAILING_PATH_EXT_RE = re.compile(r"\.[A-Za-z][A-Za-z0-9-]{0,62}$")


def _append_proxysg_safe_slash(endpoint: str, *, always: bool = False) -> str:
    """Append a trailing ``/`` so ProxySG does not treat ``.com``/``.exe`` as a file download.

    Broadcom/Symantec ProxySG (Edge SWG) evaluates ``url.extension`` on the final
    URL path segment, so paths like ``/v2/domain/example.com`` are blocked with HTTP
    403 as DOS ``.com`` executable downloads. Appending ``/`` makes
    ``url.extension`` empty while remaining valid for Recorded Future REST paths.
    """
    if endpoint.endswith("/"):
        return endpoint
    if always:
        return f"{endpoint}/"
    last_segment = endpoint.rsplit("/", 1)[-1]
    if _TRAILING_PATH_EXT_RE.search(last_segment):
        return f"{endpoint}/"
    return endpoint


def classify_403_permission(
    message: str | None,
    reason: str | None = None,
    payload: Any = None,
) -> str:
    """Classify HTTP 403 errors into RF entitlement, data-group ACL, or proxy-block categories."""
    parts: list[str] = []
    if isinstance(message, str):
        parts.append(message)
    if isinstance(reason, str):
        parts.append(reason)
    if isinstance(payload, (dict, list)):
        try:
            parts.append(json.dumps(payload, default=str))
        except (TypeError, ValueError):
            pass
    combined = " ".join(parts).lower()
    if "missing api privileges" in combined:
        return "missing_api_privileges"
    if "missing data permissions" in combined:
        return "missing_data_permissions"
    if payload is None and any(marker in combined for marker in _PROXY_BLOCK_MARKERS):
        return "proxy_blocked"
    return "unauthorized"


def parse_retry_after(headers: Any) -> float | None:
    """Parse ``Retry-After`` HTTP header (numeric seconds or HTTP-date)."""
    if not isinstance(headers, Mapping):
        return None

    raw_val: Any = None
    for key, value in headers.items():
        if isinstance(key, str) and key.lower() == "retry-after":
            raw_val = value
            break

    if raw_val is None or not isinstance(raw_val, (str, int, float)):
        return None

    text = str(raw_val).strip()
    if not text:
        return None

    try:
        seconds = float(text)
        if not math.isfinite(seconds):
            return None
        return max(0.0, seconds)
    except ValueError:
        pass

    try:
        dt = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    delta = (dt - datetime.now(UTC)).total_seconds()
    return max(0.0, delta)


def _require_non_empty(value: str, field_name: str) -> str:
    """Validate that a required string argument is non-empty after stripping."""
    clean = value.strip() if isinstance(value, str) else ""
    if not clean:
        raise ValueError(f"{field_name} cannot be empty.")
    return clean


def _is_rf_entity_id(entity_type: str, value: str) -> bool:
    """Determine if ``value`` should be sent as ``{"id": ...}`` vs ``{"type", "name"}``."""
    clean = value.strip()
    if not clean:
        return False
    lower = clean.lower()
    if lower.startswith(("http://", "https://")):
        return False
    if lower.startswith(RF_ID_PREFIXES):
        return True
    if entity_type.strip().lower() in AUTO_RESOLVED_ENTITY_TYPES:
        return False
    if len(clean) in (32, 40, 64) and re.fullmatch(r"[0-9a-fA-F]+", clean):
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9]{4,10}", clean)) and any(c.isdigit() for c in clean)
