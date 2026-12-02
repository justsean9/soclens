"""Passive multi-source free OSINT enrichment engine for SOCLens Threat Research.

All default providers are 100% passive (never initiate direct connections to target
hosts or domains), honor SOCLens proxy/SSL/CA settings via ``ConfiguredSession``,
and support cooperative cancellation and per-source timeouts.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger("soclens.connectors.osint")

_USER_AGENT = "SOCLens-OSINT/2.1 (+https://github.com/justsean9/soclens)"

_TWO_LEVEL_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "me.uk",
        "net.uk",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "co.nz",
        "net.nz",
        "org.nz",
        "co.jp",
        "or.jp",
        "ne.jp",
        "go.jp",
        "ac.jp",
        "com.br",
        "net.br",
        "org.br",
        "gov.br",
        "co.in",
        "net.in",
        "org.in",
        "gov.in",
        "co.za",
        "org.za",
        "com.mx",
        "org.mx",
        "com.sg",
        "com.hk",
        "com.tw",
        "com.cn",
        "com.tr",
        "co.kr",
        "co.il",
        "com.ar",
        "com.co",
        "com.pe",
        "com.ua",
        "com.pl",
        "com.es",
        "co.id",
        "com.my",
        "com.ph",
        "com.vn",
        "co.th",
        "com.sa",
        "com.eg",
        "com.ng",
    }
)

_WELL_KNOWN_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPC",
    123: "NTP",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    500: "IKE/VPN",
    587: "Submission",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    1723: "PPTP",
    2049: "NFS",
    2222: "SSH-Alt",
    3306: "MySQL",
    3389: "RDP",
    4443: "HTTPS-Alt",
    5060: "SIP",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM-SSL",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    8888: "HTTP-Alt",
    9000: "Web/Admin",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
    50050: "CobaltStrike?",
}

_DNS_RCODE_NAMES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

_DNS_TYPE_NUM_TO_NAME: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    257: "CAA",
}

_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_ASN_NUM_RE = re.compile(r"^(?:AS)?(\d+)$", re.IGNORECASE)


@dataclass(frozen=True)
class OSINTSourceSpec:
    """Metadata describing a free passive OSINT source."""

    key: str
    short_name: str
    title: str
    category: str
    tier: str  # free_no_key | free_optional_key | free_api_key
    supported_kinds: tuple[str, ...]
    description: str
    setting_key: str | None = None
    signup_url: str = ""
    chains_resolved_ip: bool = False


OSINT_SOURCE_CATALOG: tuple[OSINTSourceSpec, ...] = (
    OSINTSourceSpec(
        key="osint_rdap",
        short_name="RDAP",
        title="WHOIS / RDAP Registration",
        category="WHOIS",
        tier="free_no_key",
        supported_kinds=("domain", "url", "ip", "asn", "email"),
        description="Official IANA RDAP registrar, domain age (NRD alerts), status, abuse contacts & IP netblocks.",
        signup_url="https://about.rdap.org/",
    ),
    OSINTSourceSpec(
        key="osint_dns",
        short_name="DoH",
        title="DNS & Email Auth (DoH)",
        category="DNS",
        tier="free_no_key",
        supported_kinds=("domain", "url", "ip", "email"),
        description="Cloudflare/Google DoH records (A, AAAA, MX, NS, TXT, CNAME, SOA, CAA, PTR), SPF, DMARC & DNSSEC.",
        signup_url="https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/",
    ),
    OSINTSourceSpec(
        key="osint_geoip",
        short_name="GeoIP",
        title="IP Geolocation & ISP (ipwho.is)",
        category="Network",
        tier="free_no_key",
        supported_kinds=("ip", "domain", "url"),
        description="Country, city, timezone, ISP, organization & ASN for IPs and domain hosting IPs.",
        signup_url="https://ipwhois.io/",
        chains_resolved_ip=True,
    ),
    OSINTSourceSpec(
        key="osint_bgp",
        short_name="BGP/ASN",
        title="BGP Routing & ASN (RIPEstat)",
        category="Network",
        tier="free_no_key",
        supported_kinds=("ip", "asn", "domain", "url"),
        description="RIPEstat originating BGP prefix, AS holder, announced prefixes & abuse contacts.",
        signup_url="https://stat.ripe.net/",
        chains_resolved_ip=True,
    ),
    OSINTSourceSpec(
        key="osint_shodan",
        short_name="Shodan",
        title="Shodan InternetDB (Ports & CVEs)",
        category="Network",
        tier="free_no_key",
        supported_kinds=("ip", "domain", "url"),
        description="Free keyless Shodan open ports, services/CPEs, known CVEs, hostnames & infrastructure tags.",
        signup_url="https://internetdb.shodan.io/",
        chains_resolved_ip=True,
    ),
    OSINTSourceSpec(
        key="osint_crtsh",
        short_name="crt.sh",
        title="Certificate Transparency (crt.sh)",
        category="Certificates",
        tier="free_no_key",
        supported_kinds=("domain", "url", "email"),
        description="Passive TLS certificate history, certificate authorities & discovered subdomains/SANs.",
        signup_url="https://crt.sh/",
    ),
    OSINTSourceSpec(
        key="osint_urlscan",
        short_name="URLScan",
        title="URLScan.io Public Web Scans",
        category="Web Intel",
        tier="free_optional_key",
        supported_kinds=("domain", "ip", "url", "hash"),
        description="Historical web scans, phishing/malicious verdicts, page titles, servers & screenshot links.",
        setting_key="osint_urlscan_api_key",
        signup_url="https://urlscan.io/user/signup",
    ),
    OSINTSourceSpec(
        key="osint_dshield",
        short_name="DShield",
        title="SANS ISC / DShield",
        category="Reputation",
        tier="free_no_key",
        supported_kinds=("ip", "domain", "url"),
        description="Global DShield sensor attack counts, distinct targets attacked, threat feeds & first/last seen.",
        signup_url="https://isc.sans.edu/",
        chains_resolved_ip=True,
    ),
    OSINTSourceSpec(
        key="osint_wayback",
        short_name="Wayback",
        title="Wayback Machine Archive",
        category="Web Intel",
        tier="free_no_key",
        supported_kinds=("domain", "url"),
        description="Internet Archive historical snapshots & safe passive archive links without touching live sites.",
        signup_url="https://web.archive.org/",
    ),
    OSINTSourceSpec(
        key="osint_otx",
        short_name="OTX",
        title="AlienVault / LevelBlue OTX",
        category="Reputation",
        tier="free_optional_key",
        supported_kinds=("ip", "domain", "url", "hash", "vulnerability"),
        description="Community threat pulses, adversaries, malware families, ATT&CK IDs & passive DNS.",
        setting_key="osint_otx_api_key",
        signup_url="https://otx.alienvault.com/",
    ),
    OSINTSourceSpec(
        key="osint_greynoise",
        short_name="GreyNoise",
        title="GreyNoise Community",
        category="Reputation",
        tier="free_optional_key",
        supported_kinds=("ip", "domain", "url"),
        description="Internet mass-scanner (Noise) vs benign business service (RIOT) classification.",
        setting_key="osint_greynoise_api_key",
        signup_url="https://viz.greynoise.io/signup",
        chains_resolved_ip=True,
    ),
    OSINTSourceSpec(
        key="osint_hashlookup",
        short_name="NSRL",
        title="CIRCL Hashlookup (NSRL Known-Good)",
        category="File Intel",
        tier="free_no_key",
        supported_kinds=("hash",),
        description="Instant NIST NSRL & OS software known-good file hash verification & trust scoring.",
        signup_url="https://hashlookup.circl.lu/",
    ),
    OSINTSourceSpec(
        key="osint_vuln",
        short_name="CVE/KEV",
        title="MITRE CVE + FIRST EPSS + CISA KEV",
        category="Vulnerability",
        tier="free_no_key",
        supported_kinds=("vulnerability",),
        description="Authoritative CVE 5.x CVSS/CWEs, FIRST exploit prediction (EPSS) & CISA KEV active-exploit status.",
        signup_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    ),
    OSINTSourceSpec(
        key="osint_virustotal",
        short_name="VirusTotal",
        title="VirusTotal v3",
        category="Reputation",
        tier="free_api_key",
        supported_kinds=("ip", "domain", "url", "hash"),
        description="Multi-AV vendor verdicts, reputation, categories, cert SANs & threat classification (free key).",
        setting_key="osint_vt_api_key",
        signup_url="https://www.virustotal.com/gui/join-us",
    ),
    OSINTSourceSpec(
        key="osint_abuseipdb",
        short_name="AbuseIPDB",
        title="AbuseIPDB v2",
        category="Reputation",
        tier="free_api_key",
        supported_kinds=("ip", "domain", "url"),
        description="Crowdsourced IP abuse confidence score (0-100%), report counts, Tor & usage type (free key).",
        setting_key="osint_abuseipdb_api_key",
        signup_url="https://www.abuseipdb.com/register",
        chains_resolved_ip=True,
    ),
    OSINTSourceSpec(
        key="osint_abusech",
        short_name="abuse.ch",
        title="abuse.ch (ThreatFox / URLhaus / MalwareBazaar)",
        category="Reputation",
        tier="free_api_key",
        supported_kinds=("ip", "domain", "url", "hash"),
        description="One free Auth-Key unlocks ThreatFox C2 IOCs, URLhaus malicious URLs & MalwareBazaar hashes.",
        setting_key="osint_abusech_api_key",
        signup_url="https://auth.abuse.ch/",
    ),
)

OSINT_SOURCES_BY_KEY: dict[str, OSINTSourceSpec] = {
    spec.key: spec for spec in OSINT_SOURCE_CATALOG
}
OSINT_MODULES: tuple[str, ...] = tuple(spec.key for spec in OSINT_SOURCE_CATALOG)
OSINT_NO_KEY_MODULES: tuple[str, ...] = tuple(
    spec.key for spec in OSINT_SOURCE_CATALOG if spec.tier in ("free_no_key", "free_optional_key")
)

# Short user-friendly CLI aliases (e.g. --osint-sources dns,whois,vt,shodan)
OSINT_SOURCE_ALIASES: dict[str, str] = {
    "whois": "osint_rdap",
    "rdap": "osint_rdap",
    "dns": "osint_dns",
    "doh": "osint_dns",
    "geoip": "osint_geoip",
    "geo": "osint_geoip",
    "ipwhois": "osint_geoip",
    "bgp": "osint_bgp",
    "asn": "osint_bgp",
    "ripestat": "osint_bgp",
    "shodan": "osint_shodan",
    "internetdb": "osint_shodan",
    "crtsh": "osint_crtsh",
    "crt": "osint_crtsh",
    "certs": "osint_crtsh",
    "urlscan": "osint_urlscan",
    "dshield": "osint_dshield",
    "sans": "osint_dshield",
    "wayback": "osint_wayback",
    "archive": "osint_wayback",
    "otx": "osint_otx",
    "alienvault": "osint_otx",
    "greynoise": "osint_greynoise",
    "gn": "osint_greynoise",
    "hashlookup": "osint_hashlookup",
    "nsrl": "osint_hashlookup",
    "circl": "osint_hashlookup",
    "vuln": "osint_vuln",
    "cve": "osint_vuln",
    "kev": "osint_vuln",
    "epss": "osint_vuln",
    "vt": "osint_virustotal",
    "virustotal": "osint_virustotal",
    "abuseipdb": "osint_abuseipdb",
    "abusech": "osint_abusech",
    "threatfox": "osint_abusech",
    "urlhaus": "osint_abusech",
    "malwarebazaar": "osint_abusech",
}


def resolve_osint_source_key(name: str) -> str | None:
    """Resolve a canonical ``osint_*`` key or friendly alias (e.g. ``vt``, ``whois``)."""
    clean = name.strip().lower()
    if not clean:
        return None
    if clean in OSINT_SOURCES_BY_KEY:
        return clean
    if f"osint_{clean}" in OSINT_SOURCES_BY_KEY:
        return f"osint_{clean}"
    return OSINT_SOURCE_ALIASES.get(clean)


def extract_registrable_domain(domain: str) -> str:
    """Extract the likely registrable apex domain for RDAP/WHOIS fallback."""
    clean = domain.strip().lower().rstrip(".")
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return clean
    last_two = ".".join(parts[-2:])
    if last_two in _TWO_LEVEL_PUBLIC_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def is_public_ip(value: str) -> bool:
    """Return True if ``value`` is a valid globally routable IP address."""
    try:
        ip_obj = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return bool(ip_obj.is_global)


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _parse_iso_datetime(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except ValueError:
        for fmt in ("%Y-%m-%d", "%Y%m%d%H%M%S"):
            try:
                return datetime.strptime(text[: len(fmt.replace("%Y", "2020").replace("%m", "01").replace("%d", "01").replace("%H", "00").replace("%M", "00").replace("%S", "00"))], fmt).replace(tzinfo=UTC)
            except ValueError:
                continue
        return None


def _format_wayback_ts(ts: str) -> str:
    clean = ts.strip()
    if len(clean) >= 14 and clean[:14].isdigit():
        return f"{clean[0:4]}-{clean[4:6]}-{clean[6:8]}T{clean[8:10]}:{clean[10:12]}:{clean[12:14]}Z"
    if len(clean) >= 8 and clean[:8].isdigit():
        return f"{clean[0:4]}-{clean[4:6]}-{clean[6:8]}"
    return clean


def _parse_vcard(vcard_array: Any) -> dict[str, str]:
    """Parse RFC 7095 jCard ``vcardArray`` into flat contact fields."""
    info: dict[str, str] = {}
    if (
        not isinstance(vcard_array, list)
        or len(vcard_array) < 2
        or not isinstance(vcard_array[1], list)
    ):
        return info
    for prop in vcard_array[1]:
        if not isinstance(prop, list) or len(prop) < 4:
            continue
        pname = str(prop[0]).strip().lower()
        val = prop[3]
        if isinstance(val, list):
            flat = ", ".join(str(x).strip() for x in val if x and str(x).strip())
        else:
            flat = str(val).strip() if val is not None else ""
        if not flat:
            continue
        if pname == "fn" and "name" not in info:
            info["name"] = flat
        elif pname == "org" and "org" not in info:
            info["org"] = flat
        elif pname == "email" and "email" not in info:
            info["email"] = flat
        elif pname == "tel" and "phone" not in info:
            info["phone"] = flat.replace("tel:", "")
        elif pname == "adr" and "address" not in info:
            info["address"] = flat
    return info


def _collect_rdap_entities(
    entities: Any,
    out: list[dict[str, Any]],
) -> None:
    if not isinstance(entities, list):
        return
    for ent in entities:
        if not isinstance(ent, dict):
            continue
        roles = [str(r).strip().lower() for r in (ent.get("roles") or []) if r]
        contact = _parse_vcard(ent.get("vcardArray"))
        handle = str(ent.get("handle") or "").strip()
        pub_ids = [
            f"{p.get('type')}: {p.get('identifier')}"
            for p in (ent.get("publicIds") or [])
            if isinstance(p, dict) and p.get("identifier")
        ]
        if roles or contact or handle:
            out.append(
                {
                    "roles": roles,
                    "handle": handle,
                    "name": contact.get("name") or contact.get("org") or handle,
                    "org": contact.get("org") or "",
                    "email": contact.get("email") or "",
                    "phone": contact.get("phone") or "",
                    "public_ids": pub_ids,
                }
            )
        nested = ent.get("entities")
        if isinstance(nested, list) and nested:
            _collect_rdap_entities(nested, out)


@dataclass
class OSINTSectionOutcome:
    """Normalized outcome returned by an individual passive OSINT source lookup."""

    key: str
    title: str
    status: str  # ok | empty | not_configured | rate_limited | error | skipped
    status_code: int | None = None
    message: str = ""
    count: int = 0
    elapsed_ms: float = 0.0
    data: Any = None
    pivots: list[dict[str, Any]] = field(default_factory=list)


def _resolve_is_public_ip(value: str) -> bool:
    """Resolve ``is_public_ip`` dynamically via ``soclens.connectors.osint`` for test monkeypatching."""
    mod = sys.modules.get("soclens.connectors.osint")
    fn = getattr(mod, "is_public_ip", None) if mod is not None else None
    return (fn or is_public_ip)(value)
