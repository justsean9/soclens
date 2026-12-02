"""Research module constants, regexes, and dossier dataclasses."""

from __future__ import annotations

import logging
import re
from dataclasses import asdict, dataclass, field
from typing import Any

from soclens.connectors.osint import OSINT_MODULES, OSINT_SOURCE_CATALOG

logger = logging.getLogger("soclens.intel_engines.research")

RESEARCH_MODULES: tuple[str, ...] = (
    "v2_intel",
    "soar",
    "links",
    "analyst_notes",
    "threat_actors",
    "threat_map",
    "detection_rules",
    "malware_intel",
    "risk_history",
    "identity",
    "alerts",
    "playbook_alerts",
    "collective_insights",
    "sandbox",
    "extensions",
    "asi",
    "riskrecon",
)

_DEFAULT_MODULES: tuple[str, ...] = tuple(
    m for m in RESEARCH_MODULES if m != "extensions"
)

ALL_RESEARCH_MODULES: tuple[str, ...] = RESEARCH_MODULES + OSINT_MODULES

_SECTION_TITLES: dict[str, str] = {
    "v2_intel": "Connect v2 Intelligence Card",
    "soar": "SOAR v3 Enrichment",
    "links": "Links Relationship Graph",
    "analyst_notes": "Insikt & Enterprise Analyst Notes",
    "threat_actors": "Threat Actor Profiles",
    "threat_map": "Organizational Threat Map",
    "detection_rules": "Detection Rules (Sigma/YARA/Snort)",
    "malware_intel": "Malware Intelligence Corpus",
    "risk_history": "Risk History Timeline",
    "identity": "Identity & Credential Intelligence",
    "alerts": "Classic Alerts v3",
    "playbook_alerts": "Playbook Alerts",
    "collective_insights": "Collective Insights Telemetry",
    "sandbox": "Recorded Future Sandbox v0",
    "extensions": "Connect v2 3rd-Party Extensions",
    "asi": "Attack Surface Intelligence (ASI)",
    "riskrecon": "RiskRecon Posture & Findings",
    **{spec.key: spec.title for spec in OSINT_SOURCE_CATALOG},
}

_V2_RICH_FIELDS: dict[str, list[str]] = {
    "ip": [
        "entity",
        "risk",
        "riskMapping",
        "timestamps",
        "intelCard",
        "aiInsights",
        "analystNotes",
        "relatedEntities",
        "sightings",
        "counts",
        "metrics",
        "threatLists",
        "location",
        "dnsPortCert",
    ],
    "domain": [
        "entity",
        "risk",
        "riskMapping",
        "timestamps",
        "intelCard",
        "aiInsights",
        "analystNotes",
        "relatedEntities",
        "sightings",
        "counts",
        "metrics",
        "threatLists",
    ],
    "hash": [
        "entity",
        "risk",
        "riskMapping",
        "timestamps",
        "intelCard",
        "aiInsights",
        "analystNotes",
        "relatedEntities",
        "sightings",
        "counts",
        "metrics",
        "threatLists",
        "hashAlgorithm",
        "fileHashes",
    ],
    "url": [
        "entity",
        "risk",
        "riskMapping",
        "timestamps",
        "intelCard",
        "aiInsights",
        "analystNotes",
        "relatedEntities",
        "sightings",
        "counts",
        "metrics",
    ],
    "vulnerability": [
        "entity",
        "risk",
        "riskMapping",
        "timestamps",
        "intelCard",
        "aiInsights",
        "analystNotes",
        "relatedEntities",
        "sightings",
        "counts",
        "metrics",
        "threatLists",
        "commonNames",
        "cvss",
        "cvssv3",
        "cvssRatings",
        "nvdDescription",
        "nvdReferences",
        "lifecycleStage",
        "linkedMalware",
        "cpe",
    ],
    "malware": [
        "entity",
        "timestamps",
        "intelCard",
        "aiInsights",
        "analystNotes",
        "relatedEntities",
        "sightings",
        "counts",
        "metrics",
        "categories",
    ],
    "company": [
        "entity",
        "risk",
        "riskMapping",
        "timestamps",
        "intelCard",
        "aiInsights",
        "analystNotes",
        "relatedEntities",
        "sightings",
        "counts",
        "metrics",
        "threatLists",
        "curated",
    ],
}

_V2_FALLBACK_FIELDS: dict[str, list[str]] = {
    "ip": ["entity", "risk", "timestamps", "intelCard", "threatLists", "counts", "location", "relatedEntities"],
    "domain": ["entity", "risk", "timestamps", "intelCard", "threatLists", "counts", "relatedEntities"],
    "hash": ["entity", "risk", "timestamps", "intelCard", "threatLists", "counts", "hashAlgorithm", "relatedEntities"],
    "url": ["entity", "risk", "timestamps", "intelCard", "counts", "relatedEntities"],
    "vulnerability": ["entity", "risk", "timestamps", "intelCard", "cvss", "nvdDescription", "lifecycleStage", "counts", "relatedEntities"],
    "malware": ["entity", "timestamps", "intelCard", "counts", "relatedEntities", "categories"],
    "company": ["entity", "risk", "timestamps", "intelCard", "counts", "relatedEntities"],
}

_DEFAULT_EXTENSIONS: dict[str, tuple[str, ...]] = {
    "ip": ("GreyNoiseIntelligence", "Censys", "active_ip_geo"),
    "domain": ("active_security_trails", "cisco_umbrella", "domaintools_iris"),
    "hash": ("active_polyswarm", "SentinelOne", "CarbonBlack"),
    "url": ("active_bitdefender", "mandiant", "inquest"),
    "vulnerability": ("epss", "shodan", "reversinglabs"),
    "malware": ("mandiant", "reversinglabs", "hunter_malware"),
}

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)$")
_MITRE_RE = re.compile(r"^(?:T\d{4}(?:\.\d{3})?|TA\d{4})$", re.IGNORECASE)
_ASN_RE = re.compile(r"^AS\d+$", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)

_RF_TYPE_TO_PIVOT_KIND: dict[str, str] = {
    "ipaddress": "ip",
    "internetdomainname": "domain",
    "hash": "hash",
    "url": "url",
    "cybervulnerability": "vulnerability",
    "malware": "malware",
    "company": "company",
    "organization": "actor",
    "threatactor": "actor",
    "emailaddress": "email",
    "mitreattackidentifier": "mitre",
    "asnumber": "asn",
}

_RF_TYPE_TO_V2_TYPE: dict[str, str] = {
    "ipaddress": "ip",
    "internetdomainname": "domain",
    "hash": "hash",
    "url": "url",
    "cybervulnerability": "vulnerability",
    "malware": "malware",
    "company": "company",
}


@dataclass
class ResolvedTarget:
    """Normalized research target across Recorded Future entity representations."""

    raw_query: str
    detected_kind: str
    entity_id: str | None
    canonical_name: str
    rf_type: str | None = None
    v2_type: str | None = None
    v2_lookup_id: str | None = None
    aliases: list[str] = field(default_factory=list)
    candidates: list[dict[str, Any]] = field(default_factory=list)
    extracted_domain: str | None = None


@dataclass
class ResearchPivot:
    """Linked entity discovered during research that can be investigated next."""

    entity_id: str
    name: str
    entity_type: str
    source_section: str
    risk_score: int | None = None
    relationship: str = ""
    pivot_kind: str = "auto"


@dataclass
class ResearchSectionResult:
    """Result envelope for a single Recorded Future or OSINT section in a dossier."""

    key: str
    title: str
    status: str  # ok | empty | not_entitled | not_configured | rate_limited | error | skipped
    status_code: int | None = None
    permission_type: str | None = None
    message: str = ""
    count: int = 0
    elapsed_ms: float = 0.0
    data: Any = None
    pivots: list[ResearchPivot] = field(default_factory=list)
    source_group: str = "rf"  # rf | osint


@dataclass
class ResearchDossier:
    """Complete unified Recorded Future + OSINT threat research dossier for a target."""

    target: ResolvedTarget
    generated_at: str
    risk_score: int | None = None
    risk_string: str = ""
    criticality_label: str = ""
    ai_summary: str = ""
    sections: dict[str, ResearchSectionResult] = field(default_factory=dict)
    pivots: list[ResearchPivot] = field(default_factory=list)
    unified_verdict: dict[str, Any] = field(default_factory=dict)

    @property
    def rf_sections(self) -> dict[str, ResearchSectionResult]:
        """Return only Recorded Future API sections."""
        return {k: v for k, v in self.sections.items() if v.source_group == "rf"}

    @property
    def osint_sections(self) -> dict[str, ResearchSectionResult]:
        """Return only passive OSINT sections."""
        return {k: v for k, v in self.sections.items() if v.source_group == "osint"}

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete dossier into JSON-friendly dictionaries."""
        return asdict(self)
