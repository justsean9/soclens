"""Deterministic HMAC entity pseudonymizer, synthetic card generator, and timestamp shifters."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import re
import secrets
import struct
import urllib.parse
import zlib
from collections.abc import (
    Mapping,
    Sequence,
)
from dataclasses import dataclass
from datetime import (
    UTC,
    datetime,
    timedelta,
)
from typing import Any

from soclens.connectors.recorded_future import PLAYBOOK_CATEGORY_PATH_MAP

logger = logging.getLogger("soclens.mock_lab")

_ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_WIRE_LOG_ENTRIES: int = 200
_MAX_LATENCY_MS: int = 10000

def _normalize_playbook_category_slug(value: str) -> str:
    """Normalize a Playbook Alert category or URL slug to its canonical route slug."""
    clean = str(value or "").strip().lower()
    return PLAYBOOK_CATEGORY_PATH_MAP.get(clean, clean)


def _apply_scrub_batches(
    text: str,
    batches: Sequence[tuple[re.Pattern[str], Mapping[str, str]]],
    *,
    fallback_token: str | None = None,
) -> str:
    """Replace matched literals across compiled regex batches using lowercase lookup maps."""
    out = text
    for pat, mapping in batches:
        def _replace(m: re.Match[str], _mp: Mapping[str, str] = mapping) -> str:
            return _mp.get(
                m.group(0).lower(),
                fallback_token if fallback_token is not None else m.group(0),
            )

        out = pat.sub(_replace, out)
    return out

_GENERIC_EXCLUSION_WORDS: frozenset[str] = frozenset(
    {
        "none",
        "null",
        "true",
        "false",
        "unknown",
        "undefined",
        "default",
        "system",
        "admin",
        "administrator",
        "root",
        "local",
        "localhost",
        "windows",
        "linux",
        "macos",
        "darwin",
        "high",
        "medium",
        "low",
        "critical",
        "informational",
        "open",
        "closed",
        "new",
        "dismissed",
        "resolved",
        "unresolved",
        "in_progress",
        "suspicious",
        "true_positive",
        "false_positive",
        "malicious",
        "benign",
        "powershell",
        "cmd.exe",
        "explorer.exe",
        "svchost.exe",
        "python",
        "python3",
        "bash",
        "curl",
        "wget",
        "threat",
        "alert",
        "alerts",
        "playbook",
        "sentinelone",
        "recorded future",
        "domain_abuse",
        "cyber_vulnerability",
        "dark_web",
        "code_repo_leakage",
        "identity_novel_exposures",
        "socmed_impersonation",
        "third_party_risk",
        "mitigated",
        "active",
        "blocked",
        "quarantined",
        "killed",
        "primary",
        "global",
        "tenant",
        "site",
        "workstation",
        "laptop",
        "server",
        "desktop",
        "endpoint",
        "user",
        "users",
        "home",
        "temp",
        "appdata",
        "programdata",
        "program files",
        "system32",
        "windows/system32",
    }
)

_SAFE_SYNTHETIC_DOMAINS: tuple[str, ...] = (
    "sim-corp.test",
    "sim-threat.invalid",
    "rf-mock.local",
    "s1-mock.local",
    "example.test",
    "example.invalid",
    "example.com",
    "localhost",
)

_SAFE_SYSTEM_BINARIES: frozenset[str] = frozenset(
    {
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "svchost.exe",
        "explorer.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
        "msiexec.exe",
        "curl.exe",
        "wget.exe",
        "python.exe",
        "python3.exe",
        "conhost.exe",
        "services.exe",
        "lsass.exe",
        "csrss.exe",
        "wininit.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "bash",
        "sh",
        "curl",
        "wget",
        "python3",
    }
)

_NON_DOMAIN_FILE_EXTENSIONS: frozenset[str] = frozenset(
    {
        "exe",
        "dll",
        "sys",
        "ps1",
        "psm1",
        "psd1",
        "bat",
        "cmd",
        "vbs",
        "js",
        "mjs",
        "ts",
        "json",
        "yml",
        "yaml",
        "xml",
        "csv",
        "txt",
        "log",
        "tmp",
        "dat",
        "cfg",
        "ini",
        "conf",
        "lnk",
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "zip",
        "7z",
        "rar",
        "tar",
        "gz",
        "py",
        "pyc",
        "sh",
        "elf",
        "msi",
        "msp",
        "scr",
        "hta",
        "iso",
        "img",
        "dmg",
        "pkg",
        "deb",
        "rpm",
        "so",
        "dylib",
        "bin",
        "pdb",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "ico",
        "html",
        "htm",
        "css",
        "sql",
        "db",
        "sqlite",
    }
)

_CORP_SYNTH_PREFIXES: tuple[str, ...] = (
    "Meridian",
    "Northstar",
    "Harborview",
    "Crestline",
    "Solstice",
    "Silverpine",
    "Bluebridge",
    "Oakridge",
    "Clearwater",
    "Redwood",
    "Ironclad",
    "Summit",
    "Keystone",
    "Cascadia",
    "Brightwater",
    "Windward",
)

_CORP_SYNTH_SUFFIXES: tuple[str, ...] = (
    "Financial",
    "Bancorp",
    "Holdings",
    "Group",
    "Credit",
    "Systems",
    "Trust",
    "Capital",
)

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,15}\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,15}\b")
_HASH_HEX_RE = re.compile(r"\b[0-9a-fA-F]{32}(?:[0-9a-fA-F]{8}(?:[0-9a-fA-F]{24})?)?\b")
_WIN_USER_PATH_RE = re.compile(r"([A-Za-z]:\\+Users\\+)([^\\/\s\"']+)", re.IGNORECASE)
_UNIX_USER_PATH_RE = re.compile(r"(/(?:Users|home)/)([^/\s\"']+)")
_DOMAIN_USER_RE = re.compile(r"\b([A-Za-z0-9_.-]{2,32})\\([A-Za-z0-9_.-]{2,64})\b")
_UNC_PATH_RE = re.compile(r"\\\\([A-Za-z0-9_.-]{2,64})\\([A-Za-z0-9_.$ -]{1,64})")
_ISO_TS_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$"
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _now_iso() -> str:
    return _utc_now().strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _parse_iso_datetime(value: Any) -> datetime | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            if value > 1e9:
                return datetime.fromtimestamp(float(value), tz=UTC)
        except (OSError, OverflowError, ValueError):
            return None
        return None
    raw = str(value or "").strip()
    if not raw or not _ISO_TS_RE.match(raw):
        return None
    norm = raw.replace(" ", "T")
    if norm.endswith("Z"):
        norm = norm[:-1] + "+00:00"
    elif re.search(r"[+-]\d{4}$", norm):
        norm = norm[:-2] + ":" + norm[-2:]
    elif "+" not in norm[10:] and "-" not in norm[10:]:
        norm = norm + "+00:00"
    try:
        parsed = datetime.fromisoformat(norm)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _format_iso_datetime(dt: datetime, *, zulu: bool = True) -> str:
    utc_dt = dt.astimezone(UTC)
    if zulu:
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _make_synthetic_card_png(*, seed_hex: str = "01020304", width: int = 160, height: int = 56) -> bytes:
    """Create a valid, lightweight RGB PNG wireframe card using stdlib zlib/struct only."""
    try:
        r0 = 24 + (int(seed_hex[0:2], 16) % 72)
        g0 = 32 + (int(seed_hex[2:4], 16) % 88)
        b0 = 56 + (int(seed_hex[4:6], 16) % 120)
    except Exception:
        r0, g0, b0 = 28, 48, 86

    bg = bytes((17, 23, 34))
    border = bytes((52, 92, 138))
    accent = bytes((r0, min(230, g0 + 60), min(245, b0 + 70)))
    bar = bytes((min(235, r0 + 90), min(220, g0 + 110), 210))

    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # filter type 0
        for x in range(width):
            if x < 2 or x >= width - 2 or y < 2 or y >= height - 2:
                raw_rows.extend(border)
            elif 6 <= y <= 14 and 8 <= x <= width - 8:
                raw_rows.extend(accent)
            elif (22 <= y <= 26 or 32 <= y <= 36 or 42 <= y <= 46) and 10 <= x <= width - 22:
                if (x + y) % 5 == 0:
                    raw_rows.extend(accent)
                else:
                    raw_rows.extend(bar)
            else:
                raw_rows.extend(bg)

    def _chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", idat)
        + _chunk(b"IEND", b"")
    )


def _is_safe_synthetic_domain(dom: str) -> bool:
    low = dom.strip().lower().rstrip(".")
    return any(low == d or low.endswith("." + d) for d in _SAFE_SYNTHETIC_DOMAINS)


def _is_file_extension_like(dom: str) -> bool:
    parts = dom.strip().lower().rstrip(".").split(".")
    if len(parts) < 2:
        return True
    tld = parts[-1]
    return tld in _NON_DOMAIN_FILE_EXTENSIONS or tld.isdigit()


def _is_safe_synthetic_ip(raw_ip: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return True
    if ip_obj.version == 4:
        octs = [int(x) for x in str(ip_obj).split(".")]
        if (
            ip_obj.is_loopback
            or (octs[0] == 192 and octs[1] == 0 and octs[2] == 2)
            or (octs[0] == 198 and octs[1] == 51 and octs[2] == 100)
            or (octs[0] == 203 and octs[1] == 0 and octs[2] == 113)
            or (octs[0] == 10 and octs[1] == 240)
        ):
            return True
        return False
    return ip_obj.is_loopback or str(ip_obj).lower().startswith("2001:db8:")


def _looks_generic_token(tok: str) -> bool:
    clean = tok.strip().lower()
    if len(clean) < 3:
        return True
    if clean in _GENERIC_EXCLUSION_WORDS:
        return True
    if clean.isdigit() and len(clean) < 5:
        return True
    if clean.startswith("cve-") and re.fullmatch(r"cve-\d{4}-\d{4,7}", clean):
        return True
    if re.fullmatch(r"t\d{4}(?:\.\d{3})?", clean):
        return True
    return False


# ---------------------------------------------------------------------------
# Endpoint & Dataset Configuration Models
# ---------------------------------------------------------------------------


@dataclass
class MockEndpointConfig:
    """Configuration for an individual local fake RF or S1 HTTP API server."""

    enabled: bool = True
    host: str = "127.0.0.1"
    port: int = 0
    api_token: str = ""
    require_auth: bool = True
    latency_ms: int = 0
    page_size_cap: int | None = None

    def normalized(self, *, service: str) -> MockEndpointConfig:
        raw_host = str(self.host or "127.0.0.1").strip() or "127.0.0.1"
        if raw_host not in _ALLOWED_LOOPBACK_HOSTS:
            raise ValueError(
                f"Mock {service} server must bind to a loopback host (127.0.0.1, localhost, or ::1); got {raw_host!r}."
            )
        try:
            port_val = int(self.port)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid mock {service} port: {self.port!r}") from exc
        if port_val < 0 or port_val > 65535:
            raise ValueError(f"Port must be between 0 and 65535 (got {port_val}).")
        try:
            lat_val = int(self.latency_ms)
        except (TypeError, ValueError):
            lat_val = 0
        lat_val = max(0, min(lat_val, _MAX_LATENCY_MS))
        cap_val: int | None = None
        if self.page_size_cap is not None and str(self.page_size_cap).strip() != "":
            try:
                parsed_cap = int(self.page_size_cap)
                if parsed_cap > 0:
                    cap_val = min(parsed_cap, 1000)
            except (TypeError, ValueError):
                cap_val = None
        tok = str(self.api_token or "").strip()
        if not tok:
            prefix = "mock-rf-" if service == "rf" else "mock-s1-"
            tok = prefix + secrets.token_hex(12)
        return MockEndpointConfig(
            enabled=bool(self.enabled),
            host=raw_host,
            port=port_val,
            api_token=tok,
            require_auth=bool(self.require_auth),
            latency_ms=lat_val,
            page_size_cap=cap_val,
        )

    def to_dict(self, *, include_token: bool = True) -> dict[str, Any]:
        has_tok = bool(self.api_token)
        return {
            "enabled": bool(self.enabled),
            "host": self.host,
            "port": int(self.port),
            "api_token": self.api_token if include_token else ("********" if has_tok else ""),
            "token_configured": has_tok,
            "require_auth": bool(self.require_auth),
            "latency_ms": int(self.latency_ms),
            "page_size_cap": self.page_size_cap,
        }

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | None, *, service: str) -> MockEndpointConfig:
        data = raw if isinstance(raw, Mapping) else {}
        return cls(
            enabled=bool(data.get("enabled", True)),
            host=str(data.get("host") or "127.0.0.1"),
            port=int(data.get("port") or 0),
            api_token=str(data.get("api_token") or ""),
            require_auth=bool(data.get("require_auth", True)),
            latency_ms=int(data.get("latency_ms") or 0),
            page_size_cap=data.get("page_size_cap"),
        ).normalized(service=service)


# ---------------------------------------------------------------------------
# Seeded Pseudonymizer & Leak Auditor
# ---------------------------------------------------------------------------


class _EntityPseudonymizer:
    """Deterministic keyed pseudonymizer with strict residual-string scrubber and leak audit."""

    def __init__(self, *, seed: str) -> None:
        self._seed_bytes = (seed or secrets.token_hex(16)).encode("utf-8")
        self._maps: dict[str, dict[str, str]] = {
            "org": {},
            "site": {},
            "tenant": {},
            "site_code": {},
            "host": {},
            "domain": {},
            "ip": {},
            "email": {},
            "user": {},
            "hash": {},
            "url": {},
            "id": {},
            "filename": {},
        }
        self._collected_literals: dict[str, set[str]] = {
            "org": set(),
            "site": set(),
            "tenant": set(),
            "site_code": set(),
            "host": set(),
            "domain": set(),
            "ip": set(),
            "email": set(),
            "user": set(),
            "hash": set(),
            "url": set(),
            "id": set(),
            "filename": set(),
        }
        self._replacement_pairs_cache: list[tuple[str, str]] | None = None
        self._scrub_batches_cache: list[tuple[re.Pattern[str], dict[str, str]]] | None = None
        self._compiled_batch_keys: set[str] = set()
        self._batches_dirty: bool = False
        self._strict_batches_cache: list[tuple[re.Pattern[str], dict[str, str]]] | None = None
        self._site_seq = 0

    def _digest(self, namespace: str, value: str) -> bytes:
        msg = f"{namespace}\0{value.strip().lower()}".encode("utf-8", errors="replace")
        return hmac.new(self._seed_bytes, msg, hashlib.sha256).digest()

    def _hex(self, namespace: str, value: str, length: int = 8) -> str:
        return self._digest(namespace, value).hex()[:length]

    def _invalidate_pairs_cache(self) -> None:
        self._replacement_pairs_cache = None
        self._batches_dirty = True
        self._strict_batches_cache = None

    def register_literal(self, category: str, value: Any) -> None:
        raw = str(value or "").strip()
        if not raw or len(raw) < 3:
            return
        low = raw.lower()
        if low in _GENERIC_EXCLUSION_WORDS:
            return
        if low.startswith(("simuser_", "sim.user.", "sim-rf-", "sim-pb-", "sim-s1-", "sim-ag-", "sim-site-", "sim_tenant_", "simcorp\\")):
            return
        if low in ("simcorp", "ad.sim-corp.test", "sim-corp.test", "sim-threat.invalid"):
            return
        if category == "domain" and (_is_safe_synthetic_domain(raw) or _is_file_extension_like(raw)):
            return
        if category == "ip" and _is_safe_synthetic_ip(raw):
            return
        if category == "url" and any(d in low for d in _SAFE_SYNTHETIC_DOMAINS):
            return
        if category in ("id", "user", "site", "org", "tenant", "site_code") and len(raw) < 4:
            if category != "site_code" or raw.isdigit():
                return
        self._collected_literals.setdefault(category, set()).add(raw)
        self._invalidate_pairs_cache()

    def map_org(self, value: Any) -> str:
        raw = str(value or "").strip()
        if not raw or raw == "-":
            return "SimOrg-Default"
        key = raw.lower()
        cached = self._maps["org"].get(key)
        if cached is not None:
            return cached
        self.register_literal("org", raw)
        d = self._digest("org", raw)
        prefix = _CORP_SYNTH_PREFIXES[d[0] % len(_CORP_SYNTH_PREFIXES)]
        suffix = _CORP_SYNTH_SUFFIXES[d[1] % len(_CORP_SYNTH_SUFFIXES)]
        tag = d[2:4].hex().upper()
        mapped = f"{prefix} {suffix} {tag}"
        self._maps["org"][key] = mapped
        self._invalidate_pairs_cache()
        return mapped

    def map_site(self, value: Any) -> str:
        raw = str(value or "").strip()
        if not raw or raw == "-":
            return "SIM-SITE-0001"
        key = raw.lower()
        cached = self._maps["site"].get(key)
        if cached is not None:
            return cached
        self.register_literal("site", raw)
        h = self._hex("site", raw, 4).upper()
        mapped = f"SIM-SITE-{h}"
        self._maps["site"][key] = mapped
        self._invalidate_pairs_cache()
        return mapped

    def map_tenant(self, value: Any) -> str:
        raw = str(value or "").strip()
        if not raw or raw == "-":
            return ""
        key = raw.lower()
        cached = self._maps["tenant"].get(key)
        if cached is not None:
            return cached
        self.register_literal("tenant", raw)
        h = self._hex("tenant", raw, 4).upper()
        mapped = f"SIM_TENANT_{h}"
        self._maps["tenant"][key] = mapped
        self._invalidate_pairs_cache()
        return mapped

    def map_site_code(self, value: Any) -> str:
        raw = str(value or "").strip()
        if not raw or raw == "-":
            return ""
        key = raw.lower()
        cached = self._maps["site_code"].get(key)
        if cached is not None:
            return cached
        self.register_literal("site_code", raw)
        num = 100 + (int(self._hex("site_code", raw, 4), 16) % 899)
        mapped = f"SIM{num}"
        self._maps["site_code"][key] = mapped
        self._invalidate_pairs_cache()
        return mapped

    def map_host(self, value: Any) -> str:
        raw = str(value or "").strip()
        if not raw or raw == "-":
            return "wkstn-sim-0001.ad.sim-corp.test"
        key = raw.lower()
        cached = self._maps["host"].get(key)
        if cached is not None:
            return cached
        self.register_literal("host", raw)
        if "." in raw:
            short, rest_dom = raw.split(".", 1)
            self.register_literal("host", short)
            self.register_literal("domain", rest_dom)
            role = "srv" if any(k in key for k in ("srv", "dc", "sql", "web", "app", "lin")) else "wkstn"
            h = self._hex("host", short, 6)
            mapped = f"{role}-sim-{h}.ad.sim-corp.test"
            self._maps["host"][key] = mapped
            self._maps["host"].setdefault(short.lower(), f"{role}-sim-{h}")
            self._maps["domain"].setdefault(rest_dom.lower(), "ad.sim-corp.test")
        else:
            role = "srv" if any(k in key for k in ("srv", "dc", "sql", "web", "app", "lin")) else "wkstn"
            h = self._hex("host", raw, 6)
            mapped = f"{role}-sim-{h}"
            self._maps["host"][key] = mapped
        self._invalidate_pairs_cache()
        return mapped

    def map_domain(self, value: Any, *, is_brand: bool = False) -> str:
        raw = str(value or "").strip().lower().rstrip(".")
        if not raw or _is_safe_synthetic_domain(raw) or _is_file_extension_like(raw):
            return raw or "brand-sim.sim-corp.test"
        cached = self._maps["domain"].get(raw)
        if cached is not None:
            return cached
        self.register_literal("domain", raw)
        h = self._hex("domain", raw, 6)
        mapped = f"brand-{h}.sim-corp.test" if is_brand else f"dom-{h}.sim-threat.invalid"
        self._maps["domain"][raw] = mapped
        self._invalidate_pairs_cache()
        return mapped

    def map_ip(self, value: Any) -> str:
        raw = str(value or "").strip()
        if not raw:
            return raw
        try:
            ip_obj = ipaddress.ip_address(raw)
        except ValueError:
            return raw
        if _is_safe_synthetic_ip(raw):
            return str(ip_obj)
        key = str(ip_obj)
        cached = self._maps["ip"].get(key)
        if cached is not None:
            return cached
        self.register_literal("ip", key)
        d = self._digest("ip", key)
        if ip_obj.version == 6:
            groups = [
                f"{((d[i * 2] << 8) | d[i * 2 + 1]):04x}"
                for i in range(4)
            ]
            mapped = "2001:db8::" + ":".join(groups)
        elif ip_obj.is_private:
            b3 = 1 + (d[0] % 250)
            b4 = 10 + (d[1] % 235)
            mapped = f"10.240.{b3}.{b4}"
        else:
            test_nets = ("192.0.2", "198.51.100", "203.0.113")
            net = test_nets[d[0] % len(test_nets)]
            host_octet = 10 + (d[1] % 235)
            mapped = f"{net}.{host_octet}"
        self._maps["ip"][key] = mapped
        self._invalidate_pairs_cache()
        return mapped

    def map_email(self, value: Any) -> str:
        raw = str(value or "").strip()
        if "@" not in raw:
            return raw
        key = raw.lower()
        cached = self._maps["email"].get(key)
        if cached is not None:
            return cached
        self.register_literal("email", raw)
        local_part, dom_part = raw.split("@", 1)
        self.register_literal("user", local_part)
        self.register_literal("domain", dom_part)
        h = self._hex("email", key, 6)
        mapped_dom = self.map_domain(dom_part, is_brand=False)
        if mapped_dom == dom_part:
            mapped_dom = "sim-corp.test"
        mapped = f"sim.user.{h}@{mapped_dom}"
        self._maps["email"][key] = mapped
        self._invalidate_pairs_cache()
        return mapped

    def map_user(self, value: Any) -> str:
        raw = str(value or "").strip()
        if not raw or raw in ("-", "Unassigned", "SYSTEM", "NT AUTHORITY\\SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"):
            return raw or ""
        if "@" in raw:
            return self.map_email(raw)
        key = raw.lower()
        cached = self._maps["user"].get(key)
        if cached is not None:
            return cached
        if "\\" in raw:
            dom_part, user_part = raw.split("\\", 1)
            self.register_literal("user", raw)
            if dom_part.upper() not in ("NT AUTHORITY", "BUILTIN"):
                self.register_literal("user", dom_part)
            self.register_literal("user", user_part)
            h = self._hex("user", user_part, 6)
            mapped = f"SIMCORP\\simuser_{h}"
            self._maps["user"][key] = mapped
            if len(user_part) >= 4:
                self._maps["user"].setdefault(user_part.lower(), f"simuser_{h}")
        else:
            self.register_literal("user", raw)
            h = self._hex("user", raw, 6)
            mapped = f"simuser_{h}"
            self._maps["user"][key] = mapped
        self._invalidate_pairs_cache()
        return mapped

    def map_hash(self, value: Any) -> str:
        raw = str(value or "").strip()
        if not raw:
            return raw
        if not re.fullmatch(r"[0-9a-fA-F]{32,64}", raw):
            return raw
        key = raw.lower()
        cached = self._maps["hash"].get(key)
        if cached is not None:
            return cached
        self.register_literal("hash", raw)
        digest_a = hmac.new(self._seed_bytes, b"hash:" + key.encode("utf-8"), hashlib.sha256).hexdigest()
        digest_b = hmac.new(self._seed_bytes, b"hash2:" + key.encode("utf-8"), hashlib.sha256).hexdigest()
        mapped = (digest_a + digest_b)[: len(raw)]
        self._maps["hash"][key] = mapped
        self._invalidate_pairs_cache()
        return mapped

    def map_url(self, value: Any, *, mapped_alert_id: str | None = None) -> str:
        raw = str(value or "").strip()
        if not raw:
            return raw
        parsed = urllib.parse.urlsplit(raw)
        host = (parsed.hostname or "").lower()
        if not mapped_alert_id and (
            _is_safe_synthetic_domain(host)
            or host in ("rf-mock.local", "s1-mock.local")
            or "/sim/resource/" in parsed.path
            or "/live/alerts/" in parsed.path
        ):
            return raw
        key = raw.lower()
        cached = self._maps["url"].get(key)
        if cached is not None and not mapped_alert_id:
            return cached
        self.register_literal("url", raw)
        if host == "recordedfuture.com" or host.endswith(".recordedfuture.com") or mapped_alert_id:
            aid = mapped_alert_id or self.map_id("sim-rf", parsed.path.rsplit("/", 1)[-1] or raw)
            mapped = f"https://rf-mock.local/live/alerts/{aid}"
        else:
            if host and not _is_safe_synthetic_domain(host):
                try:
                    ipaddress.ip_address(host)
                    mapped_host = self.map_ip(host)
                except ValueError:
                    mapped_host = self.map_domain(host)
            else:
                mapped_host = host or "ioc.sim-threat.invalid"
            h = self._hex("url", raw, 6)
            mapped = f"https://{mapped_host}/sim/resource/{h}"
        if not mapped_alert_id:
            self._maps["url"][key] = mapped
        self._invalidate_pairs_cache()
        return mapped

    def map_filename(self, value: Any) -> str:
        raw = str(value or "").strip()
        if not raw or "." not in raw:
            return raw
        low = raw.lower()
        if low in _SAFE_SYSTEM_BINARIES or low.startswith("sim_sample_"):
            return raw
        cached = self._maps["filename"].get(low)
        if cached is not None:
            return cached
        stem, ext = raw.rsplit(".", 1)
        if not stem or len(stem) < 3 or ext.lower() not in _NON_DOMAIN_FILE_EXTENSIONS:
            return raw
        self.register_literal("filename", raw)
        mapped = f"sim_sample_{self._hex('filename', raw, 6)}.{ext.lower()}"
        self._maps["filename"][low] = mapped
        self._invalidate_pairs_cache()
        return mapped

    def _collect_filepath_filename(self, path_str: Any) -> None:
        raw = str(path_str or "").strip()
        if not raw or ("/" not in raw and "\\" not in raw):
            return
        leaf = raw.replace("\\", "/").rsplit("/", 1)[-1].strip()
        if leaf and "." in leaf:
            self.map_filename(leaf)

    def map_id(self, prefix: str, value: Any, *, numeric: bool = False) -> str:
        raw = str(value or "").strip()
        if not raw:
            return ""
        low_raw = raw.lower()
        if low_raw.startswith(("sim-", "uhash:sim")) or (len(raw) == 18 and raw.startswith("99") and raw.isdigit()):
            return raw
        cache_key = f"{prefix}\0{low_raw}"
        cached = self._maps["id"].get(cache_key)
        if cached is not None:
            return cached
        self.register_literal("id", raw)
        if numeric:
            val_int = int(self._hex("id:" + prefix, raw, 15), 16) % (10**16)
            mapped = f"99{val_int:016d}"
        else:
            mapped = f"{prefix}-{self._hex('id:' + prefix, raw, 10)}"
        self._maps["id"][cache_key] = mapped
        self._invalidate_pairs_cache()
        return mapped

    def map_entity_ref(self, entity_id: Any, entity_name: Any, entity_type: Any) -> tuple[str, str, str]:
        raw_id = str(entity_id or "").strip()
        raw_name = str(entity_name or "").strip()
        raw_type = str(entity_type or "").strip()
        low_type = raw_type.lower()

        if raw_id:
            self.register_literal("id", raw_id)

        if low_type in ("ip", "ipaddress") or _IPV4_RE.fullmatch(raw_name):
            m_name = self.map_ip(raw_name or raw_id.split(":", 1)[-1])
            return f"ip:{m_name}", m_name, raw_type or "IpAddress"

        if low_type in ("domain", "internetdomainname"):
            m_name = self.map_domain(raw_name)
            return f"idn:{m_name}", m_name, raw_type or "InternetDomainName"

        if low_type == "url" or raw_name.lower().startswith(("http://", "https://")):
            m_name = self.map_url(raw_name)
            return f"url:{m_name}", m_name, raw_type or "URL"

        if low_type in ("hash", "filehash") or re.fullmatch(r"[0-9a-fA-F]{32,64}", raw_name):
            m_name = self.map_hash(raw_name or raw_id.split(":", 1)[-1])
            return f"hash:{m_name}", m_name, raw_type or "Hash"

        if low_type in ("email", "emailaddress") or "@" in raw_name:
            m_name = self.map_email(raw_name)
            return f"email:{m_name}", m_name, raw_type or "EmailAddress"

        if low_type in ("cybervulnerability", "vulnerability") and raw_name.upper().startswith("CVE-"):
            return f"cve:{raw_name.upper()}", raw_name.upper(), raw_type or "CyberVulnerability"

        if low_type in ("company", "organization", "organisation"):
            m_name = self.map_org(raw_name)
            return self.map_id("sim-org", raw_id or raw_name), m_name, raw_type or "Company"

        if low_type in ("hostname", "host", "server", "asset", "endpoint"):
            m_name = self.map_host(raw_name)
            return self.map_id("sim-host", raw_id or raw_name), m_name, raw_type or "Hostname"

        # Fallback: preserve Malware / MitreAttack / product taxonomy names after scrubbing
        if low_type in ("malware", "malwarecategory", "attackvector", "mitreattack"):
            clean_name = self.scrub_text(raw_name)
            m_id = self.map_id("sim-tax", raw_id) if raw_id else f"sim-tax:{self._hex('tax', clean_name, 8)}"
            return m_id, clean_name, raw_type

        m_name = self.scrub_text(raw_name) if raw_name else "sim-entity"
        if m_name == raw_name and len(raw_name) >= 4 and not _looks_generic_token(raw_name):
            m_name = self.map_org(raw_name)
        m_id = self.map_id("sim-ent", raw_id or raw_name)
        return m_id, m_name, raw_type or "Entity"

    def _build_replacement_pairs(self) -> list[tuple[str, str]]:
        if self._replacement_pairs_cache is not None:
            return self._replacement_pairs_cache
        pairs: dict[str, str] = {}
        for cat in ("url", "email", "hash", "ip", "domain", "host", "filename", "org", "site", "tenant", "user", "site_code"):
            for orig, rep in self._maps[cat].items():
                if not orig or len(orig) < 4 or _looks_generic_token(orig):
                    continue
                if cat == "url" and orig.lower().startswith(("http://", "https://")):
                    # Pass 2 _URL_RE already replaces full HTTP(S) URLs; host/domain literals remain in "domain".
                    continue
                if cat == "domain" and (_is_safe_synthetic_domain(orig) or _is_file_extension_like(orig)):
                    continue
                pairs[orig] = rep
        # Native IDs (>=5 chars) mapped cleanly
        for cache_key, rep in self._maps["id"].items():
            _, orig = cache_key.split("\0", 1)
            if len(orig) >= 5 and not _looks_generic_token(orig):
                pairs.setdefault(orig, rep)
        sorted_pairs = sorted(pairs.items(), key=lambda kv: len(kv[0]), reverse=True)
        self._replacement_pairs_cache = sorted_pairs
        return sorted_pairs

    @staticmethod
    def _compile_replacement_batches(
        pairs: list[tuple[str, str]],
        *,
        chunk_size: int = 350,
    ) -> list[tuple[re.Pattern[str], dict[str, str]]]:
        if not pairs:
            return []
        batches: list[tuple[re.Pattern[str], dict[str, str]]] = []
        for start in range(0, len(pairs), chunk_size):
            chunk = pairs[start : start + chunk_size]
            mapping: dict[str, str] = {}
            alt_parts: list[str] = []
            for orig, rep in chunk:
                orig_low = orig.lower()
                if orig_low in mapping:
                    continue
                mapping[orig_low] = rep
                if len(orig_low) <= 8 and orig_low.isalnum():
                    alt_parts.append(rf"(?<![A-Za-z0-9_]){re.escape(orig_low)}(?![A-Za-z0-9_])")
                else:
                    alt_parts.append(re.escape(orig_low))
            if alt_parts:
                batches.append((re.compile("|".join(alt_parts), re.IGNORECASE), mapping))
        return batches

    def _get_scrub_batches(self) -> list[tuple[re.Pattern[str], dict[str, str]]]:
        if self._scrub_batches_cache is None:
            pairs = self._build_replacement_pairs()
            self._scrub_batches_cache = self._compile_replacement_batches(pairs)
            self._compiled_batch_keys = {orig.lower() for orig, _ in pairs}
            self._batches_dirty = False
        elif self._batches_dirty:
            pairs = self._build_replacement_pairs()
            delta = [(orig, rep) for orig, rep in pairs if orig.lower() not in self._compiled_batch_keys]
            if delta:
                new_batches = self._compile_replacement_batches(delta)
                self._compiled_batch_keys.update(orig.lower() for orig, _ in delta)
                if len(self._scrub_batches_cache) + len(new_batches) > 24:
                    self._scrub_batches_cache = self._compile_replacement_batches(pairs)
                    self._compiled_batch_keys = {orig.lower() for orig, _ in pairs}
                else:
                    self._scrub_batches_cache = new_batches + self._scrub_batches_cache
            self._batches_dirty = False
        return self._scrub_batches_cache

    def _get_strict_batches(self) -> list[tuple[re.Pattern[str], dict[str, str]]]:
        if self._strict_batches_cache is None:
            strict_map: dict[str, str] = {}
            for cat, vals in self._collected_literals.items():
                tag = f"[SIM-{cat.upper()}]"
                for orig in vals:
                    if len(orig) >= 4 and not _looks_generic_token(orig):
                        strict_map.setdefault(orig, tag)
            strict_pairs = sorted(strict_map.items(), key=lambda kv: len(kv[0]), reverse=True)
            self._strict_batches_cache = self._compile_replacement_batches(strict_pairs)
        return self._strict_batches_cache

    def scrub_text(self, value: Any) -> str:
        raw = str(value or "")
        if not raw:
            return ""
        text = raw

        # Pass 1: Windows/Unix user paths & UNC shares before literal scrub
        text = _WIN_USER_PATH_RE.sub(
            lambda m: f"{m.group(1)}{self.map_user(m.group(2))}",
            text,
        )
        text = _UNIX_USER_PATH_RE.sub(
            lambda m: f"{m.group(1)}{self.map_user(m.group(2))}",
            text,
        )
        text = _UNC_PATH_RE.sub(
            lambda m: f"\\\\{self.map_host(m.group(1))}\\{m.group(2)}",
            text,
        )
        text = _DOMAIN_USER_RE.sub(
            lambda m: (
                m.group(0)
                if m.group(1).upper() in ("NT AUTHORITY", "BUILTIN", "SIMCORP", "LOCAL SERVICE", "NETWORK SERVICE")
                or m.group(2).lower().startswith("simuser_")
                or _is_file_extension_like(m.group(2))
                or (m.start() > 0 and text[m.start() - 1] in (":", "\\"))
                or (m.end() < len(text) and text[m.end()] == "\\")
                else self.map_user(m.group(0))
            ),
            text,
        )

        # Pass 2: URLs, emails, IPs, hashes
        text = _URL_RE.sub(lambda m: self.map_url(m.group(0)), text)
        text = _EMAIL_RE.sub(
            lambda m: m.group(0) if _is_safe_synthetic_domain(m.group(0).split("@", 1)[1]) else self.map_email(m.group(0)),
            text,
        )
        text = _IPV4_RE.sub(lambda m: self.map_ip(m.group(0)), text)
        text = _IPV6_RE.sub(lambda m: self.map_ip(m.group(0)), text)

        def _replace_hash(m: re.Match[str]) -> str:
            h = m.group(0)
            if h.lower() in self._maps["hash"].values():
                return h
            return self.map_hash(h)

        text = _HASH_HEX_RE.sub(_replace_hash, text)

        # Pass 3: Replace known real org/site/tenant/host/domain/user/id strings via cached batches
        text = _apply_scrub_batches(text, self._get_scrub_batches())

        # Pass 4: Catch any leftover external domain literals in free text
        def _replace_residual_domain(m: re.Match[str]) -> str:
            dom = m.group(0)
            low_dom = dom.lower()
            if _is_safe_synthetic_domain(low_dom) or _is_file_extension_like(low_dom):
                return dom
            if low_dom.startswith(("wkstn-sim-", "srv-sim-", "brand-", "dom-")):
                return dom
            return self.map_domain(dom)

        text = _DOMAIN_RE.sub(_replace_residual_domain, text)
        return text

    def pre_collect_from_record(self, node: Any, *, key_hint: str = "", depth: int = 0) -> None:
        """Scan a raw DB record before rewriting so every real identifier is known globally."""
        if depth > 14:
            return
        if isinstance(node, Mapping):
            for k, v in node.items():
                self.pre_collect_from_record(v, key_hint=str(k), depth=depth + 1)
            return
        if isinstance(node, (list, tuple)):
            for item in node:
                self.pre_collect_from_record(item, key_hint=key_hint, depth=depth + 1)
            return
        if not isinstance(node, str):
            return
        val = node.strip()
        if not val:
            return
        hk = key_hint.lower()
        if hk in ("org_name", "organisation_name", "enterprise_name", "accountname", "account_name"):
            self.map_org(val)
        elif hk in ("sitename", "site_name"):
            self.map_site(val)
        elif hk in ("tenantid", "tenant_id"):
            self.map_tenant(val)
        elif hk in ("sitecode", "site_code"):
            self.map_site_code(val)
        elif hk in ("computername", "agentcomputername", "hostname"):
            self.map_host(val)
        elif hk in ("agentdomain",):
            self.register_literal("domain", val)
            self.map_domain(val, is_brand=True)
        elif hk in ("agentlastloggedinusername", "processuser", "username", "owner_name", "assignee_name"):
            self.map_user(val)
        elif hk in ("sha1", "sha256", "md5"):
            self.map_hash(val)
        elif hk in ("filepath", "file_path", "targetprocessimagepath", "processimagepath"):
            self._collect_filepath_filename(val)
        elif hk in ("siteid", "site_id", "accountid", "account_id"):
            self.map_id("99", val, numeric=val.isdigit())
        elif hk in ("agentid", "agent_id", "agentuuid", "groupid", "group_id", "organisation_id", "enterprise_id", "owner_id", "playbook_alert_id", "rule_id"):
            self.map_id("sim-id", val)
        # Always collect inline IPs/emails/hashes/URLs
        for m in _IPV4_RE.findall(val):
            if not _is_safe_synthetic_ip(m):
                self.map_ip(m)
        for m in _EMAIL_RE.findall(val):
            self.map_email(m)
        for m in _HASH_HEX_RE.findall(val):
            self.map_hash(m)
        for m in _URL_RE.findall(val):
            self.map_url(m)

    def verify_clean_bundle(self, bundle_payload: Any) -> dict[str, Any]:
        """Verify NO collected real identifiers or residual non-synthetic patterns appear in bundle."""
        leaf_strings: list[str] = []

        def _collect_leaves(node: Any, *, depth: int = 0) -> None:
            if depth > 20:
                return
            if isinstance(node, Mapping):
                for k, v in node.items():
                    if k == "images_b64":
                        continue
                    _collect_leaves(v, depth=depth + 1)
            elif isinstance(node, (list, tuple)):
                for item in node:
                    _collect_leaves(item, depth=depth + 1)
            elif isinstance(node, str) and node:
                leaf_strings.append(node)

        _collect_leaves(bundle_payload)
        serialized = "\n".join(leaf_strings)
        low_blob = serialized.lower()
        leak_categories: dict[str, int] = {
            cat: 0 for cat in self._collected_literals
        }
        matched_leaks: list[tuple[str, str]] = []
        total_leaks = 0

        for cat, values in self._collected_literals.items():
            for raw in values:
                low = raw.strip().lower()
                if not low or len(low) < 4 or _looks_generic_token(low):
                    continue
                # If a raw string happened to already be synthetic format, skip
                if cat == "ip" and _is_safe_synthetic_ip(low):
                    continue
                if cat == "domain" and (_is_safe_synthetic_domain(low) or _is_file_extension_like(low)):
                    continue
                if low not in low_blob:
                    continue
                if len(low) <= 8 and low.isalnum():
                    matched = bool(
                        re.search(
                            rf"(?<![a-z0-9_]){re.escape(low)}(?![a-z0-9_])",
                            low_blob,
                        )
                    )
                else:
                    matched = True
                if matched:
                    leak_categories[cat] += 1
                    matched_leaks.append((cat, raw.strip()))
                    total_leaks += 1

        # Also check any non-test IPv4 or non-test email leaked verbatim in string leaves
        for m_ip in _IPV4_RE.findall(serialized):
            if not _is_safe_synthetic_ip(m_ip):
                leak_categories["residual_ip"] = leak_categories.get("residual_ip", 0) + 1
                matched_leaks.append(("ip", m_ip))
                total_leaks += 1
        for m_em in _EMAIL_RE.findall(serialized):
            dom_part = m_em.split("@", 1)[1].lower()
            if not _is_safe_synthetic_domain(dom_part):
                leak_categories["residual_email"] = leak_categories.get("residual_email", 0) + 1
                matched_leaks.append(("email", m_em))
                total_leaks += 1

        return {
            "verified_clean": total_leaks == 0,
            "leaks_detected": total_leaks,
            "leak_categories": {k: v for k, v in leak_categories.items() if v > 0},
            "entities_pseudonymized": {
                cat: len(mapping) for cat, mapping in self._maps.items() if mapping
            },
            "_matched_leaks": matched_leaks,
        }


# ---------------------------------------------------------------------------
# Timestamp Shifter
# ---------------------------------------------------------------------------


def _collect_max_datetime(node: Any, *, depth: int = 0) -> datetime | None:
    if depth > 14:
        return None
    best: datetime | None = None
    if isinstance(node, Mapping):
        for v in node.values():
            cand = _collect_max_datetime(v, depth=depth + 1)
            if cand is not None and (best is None or cand > best):
                best = cand
    elif isinstance(node, (list, tuple)):
        for item in node:
            cand = _collect_max_datetime(item, depth=depth + 1)
            if cand is not None and (best is None or cand > best):
                best = cand
    elif isinstance(node, str):
        dt = _parse_iso_datetime(node)
        if dt is not None:
            return dt
    return best


def _shift_timestamps_recursive(node: Any, *, delta: timedelta, now_cap: datetime, depth: int = 0) -> Any:
    if depth > 14:
        return node
    if isinstance(node, Mapping):
        return {
            k: _shift_timestamps_recursive(v, delta=delta, now_cap=now_cap, depth=depth + 1)
            for k, v in node.items()
        }
    if isinstance(node, list):
        return [
            _shift_timestamps_recursive(item, delta=delta, now_cap=now_cap, depth=depth + 1)
            for item in node
        ]
    if isinstance(node, str):
        parsed = _parse_iso_datetime(node)
        if parsed is not None:
            shifted = min(now_cap, parsed + delta)
            return _format_iso_datetime(shifted, zulu=True)
    return node
