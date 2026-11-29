"""Database-driven, sanitized mock Recorded Future & SentinelOne HTTP API servers.

This module provides:
1. ``MockDataSynthesizer``: Reads existing RF/S1 records and site mappings from a
   ``StorageManager`` (or generates a synthetic baseline when empty),
   deterministically pseudonymizes and scrubs every real identifier and text
   payload, optionally shifts timestamps to live UTC windows, cross-builds derived
   RF v2 / SOAR / Links / Notes / Watchlists / Cases and S1 Accounts / Sites /
   Agents / Timelines / Activities / Deep Visibility telemetry, and runs a
   strict leak-verification pass so ZERO real data enters the mock bundle.
2. ``MockRFHTTPServer`` & ``MockS1HTTPServer``: Configurable loopback HTTP servers
   implementing the full REST APIs expected by ``RecordedFutureClient``,
   ``SentinelOneClient``, SOCLens Queue/Workbenches, and AI Threat Hunt / Triage.
3. ``MockAPIManager``: Lifecycle manager attached to ``WebRuntimeState`` (and
   usable standalone from CLI/tests) to configure, start/stop, preview, inject
   live alerts/threats, monitor HTTP requests, and bind isolated test profiles.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import http.server
import ipaddress
import json
import logging
import os
import re
import secrets
import struct
import threading
import time
import urllib.parse
import zlib
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from soclens.alert_cache import (
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
)
from soclens.client import (
    PLAYBOOK_CATEGORY_PATH_MAP,
    RF_AVAILABLE_ENTITY_TAGS,
)
from soclens.rf_formatters import (
    normalize_alert_v3,
    normalize_playbook_alert,
)

logger = logging.getLogger("soclens.mock_api")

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


# ---------------------------------------------------------------------------
# Synthesizer: DB -> Complete Sanitized RF & S1 Dataset Bundle
# ---------------------------------------------------------------------------


def _safe_dict(val: Any) -> dict[str, Any]:
    return dict(val) if isinstance(val, Mapping) else {}


def _safe_list(val: Any) -> list[Any]:
    return list(val) if isinstance(val, list) else []


class MockDataSynthesizer:
    """Reads DB alerts & site mappings and generates a clean, verified fake RF & S1 dataset."""

    def __init__(self, *, seed: str | None = None) -> None:
        self.seed = seed or secrets.token_hex(16)
        self.pseudo = _EntityPseudonymizer(seed=self.seed)

    @classmethod
    def load_raw_source_from_storage(
        cls,
        storage: Any,
        *,
        limit_per_source: int = 250,
    ) -> dict[str, Any]:
        """Read current RF v3, RF Playbook, S1 Threats, S1 Cloud Alerts, and S1 site mappings (read-only)."""
        rf_items: list[dict[str, Any]] = []
        rf_details: dict[str, dict[str, Any]] = {}
        pb_items: list[dict[str, Any]] = []
        pb_details: dict[str, dict[str, Any]] = {}
        s1_items: list[dict[str, Any]] = []
        s1_site_mappings: list[dict[str, Any]] = []

        if storage is None:
            return {
                "rf_alerts": rf_items,
                "rf_details": rf_details,
                "rf_playbook": pb_items,
                "pb_details": pb_details,
                "s1_threats": s1_items,
                "s1_site_mappings": s1_site_mappings,
            }

        # Helper to deduplicate snapshot + historical alerts per source
        def _merge_source(cache_src: str) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
            seen: dict[str, dict[str, Any]] = {}
            details_map: dict[str, dict[str, Any]] = {}
            try:
                snap = storage.get_alerts_snapshot(cache_src)
            except Exception as exc:
                logger.warning("Failed reading alert snapshot for %s: %s", cache_src, exc)
                snap = None
            if isinstance(snap, Mapping):
                meta = snap.get("meta")
                if isinstance(meta, Mapping) and isinstance(meta.get("details"), Mapping):
                    for k, v in meta["details"].items():
                        if isinstance(v, Mapping):
                            details_map[str(k)] = dict(v)
                for row in snap.get("items") or ():
                    if not isinstance(row, Mapping):
                        continue
                    rid = str(
                        row.get("id")
                        or row.get("playbook_alert_id")
                        or row.get("alert_id")
                        or ""
                    ).strip()
                    if rid:
                        seen[rid] = dict(row)
            try:
                hist = storage.list_recent_alerts_history(
                    source=cache_src,
                    limit=max(10, min(limit_per_source, 500)),
                )
            except Exception as exc:
                logger.warning("Failed reading alerts history for %s: %s", cache_src, exc)
                hist = []
            for row in hist:
                if not isinstance(row, Mapping):
                    continue
                rid = str(
                    row.get("id")
                    or row.get("playbook_alert_id")
                    or row.get("alert_id")
                    or ""
                ).strip()
                if rid and rid not in seen:
                    seen[rid] = dict(row)
            return list(seen.values())[:limit_per_source], details_map

        rf_items, rf_details = _merge_source(CACHE_SOURCE_RF)
        pb_items, pb_details = _merge_source(CACHE_SOURCE_RF_PLAYBOOK)
        s1_items, _ = _merge_source(CACHE_SOURCE_S1)
        try:
            s1_site_mappings = [dict(r) for r in (storage.list_s1_site_mappings() or [])]
        except Exception as exc:
            logger.warning("Failed reading s1_site_mappings: %s", exc)
            s1_site_mappings = []

        return {
            "rf_alerts": rf_items,
            "rf_details": rf_details,
            "rf_playbook": pb_items,
            "pb_details": pb_details,
            "s1_threats": s1_items,
            "s1_site_mappings": s1_site_mappings,
        }

    def synthesize_from_raw(
        self,
        raw_source: Mapping[str, Any],
        *,
        shift_timestamps_to_now: bool = True,
        force_open_statuses: bool = False,
        include_baseline_if_empty: bool = True,
    ) -> dict[str, Any]:
        """Transform raw DB records (or fallback baseline) into a clean RF + S1 mock bundle."""
        raw_rf = _safe_list(raw_source.get("rf_alerts"))
        raw_rf_det = _safe_dict(raw_source.get("rf_details"))
        raw_pb = _safe_list(raw_source.get("rf_playbook"))
        raw_pb_det = _safe_dict(raw_source.get("pb_details"))
        raw_s1 = _safe_list(raw_source.get("s1_threats"))
        raw_sites = _safe_list(raw_source.get("s1_site_mappings"))

        used_baseline = False
        if not raw_rf and not raw_pb and not raw_s1:
            if include_baseline_if_empty:
                used_baseline = True
                raw_rf, raw_pb, raw_s1, raw_sites = self._build_baseline_source_records()

        # Pass 1: Collect ALL real entities globally across all tables before synthesizing any output
        for item in raw_rf:
            self.pseudo.pre_collect_from_record(item)
        for item in raw_rf_det.values():
            self.pseudo.pre_collect_from_record(item)
        for item in raw_pb:
            self.pseudo.pre_collect_from_record(item)
        for item in raw_pb_det.values():
            self.pseudo.pre_collect_from_record(item)
        for item in raw_s1:
            self.pseudo.pre_collect_from_record(item)
        for row in raw_sites:
            self.pseudo.pre_collect_from_record(row)

        # Pass 2: Build sanitized RF & S1 records
        alerts_v3: list[dict[str, Any]] = []
        for idx, rec in enumerate(raw_rf, start=1):
            orig_id = str(rec.get("id") or rec.get("alert_id") or f"rf-{idx}")
            merged = dict(rec)
            det = raw_rf_det.get(orig_id)
            if isinstance(det, Mapping):
                merged["raw"] = dict(det)
            alerts_v3.append(
                self._synthesize_rf_v3_alert(merged, force_open=force_open_statuses)
            )

        playbook_alerts: dict[str, dict[str, Any]] = {}
        for idx, rec in enumerate(raw_pb, start=1):
            orig_id = str(rec.get("playbook_alert_id") or rec.get("id") or rec.get("alert_id") or f"pb-{idx}")
            merged = dict(rec)
            det = raw_pb_det.get(orig_id)
            if isinstance(det, Mapping):
                merged["raw"] = dict(det)
            pb_obj = self._synthesize_rf_playbook_alert(merged, force_open=force_open_statuses)
            playbook_alerts[pb_obj["playbook_alert_id"]] = pb_obj

        s1_sites_map: dict[str, dict[str, Any]] = {}
        s1_accounts_map: dict[str, dict[str, Any]] = {}
        for m in raw_sites:
            self._register_sanitized_site_from_mapping(m, s1_sites_map, s1_accounts_map)

        s1_threats: list[dict[str, Any]] = []
        s1_cloud_alerts: list[dict[str, Any]] = []
        for idx, rec in enumerate(raw_s1, start=1):
            rec_type = str(rec.get("recordType") or "").strip().lower()
            raw_inner = _safe_dict(rec.get("raw"))
            if rec_type == "cloud_alert" or "alertInfo" in raw_inner:
                ca_obj = self._synthesize_s1_cloud_alert(
                    rec, s1_sites_map, s1_accounts_map, force_open=force_open_statuses
                )
                s1_cloud_alerts.append(ca_obj)
            else:
                thr_obj = self._synthesize_s1_threat(
                    rec, s1_sites_map, s1_accounts_map, force_open=force_open_statuses
                )
                s1_threats.append(thr_obj)

        # Ensure baseline cloud alert if S1 threats exist without explicit cloud alerts
        if s1_threats and not s1_cloud_alerts:
            s1_cloud_alerts.append(self._derive_cloud_alert_from_threat(s1_threats[0]))

        # Pass 3: Shift timestamps from actual source alerts BEFORE building derived NOW() records
        now = _utc_now()
        if shift_timestamps_to_now:
            alert_payloads = {
                "alerts_v3": alerts_v3,
                "playbook_alerts": playbook_alerts,
                "threats": s1_threats,
                "cloud_alerts": s1_cloud_alerts,
            }
            max_dt = _collect_max_datetime(alert_payloads)
            if max_dt is not None:
                target_latest = now - timedelta(minutes=5)
                delta = target_latest - max_dt
                shifted_payloads = _shift_timestamps_recursive(
                    alert_payloads, delta=delta, now_cap=now
                )
                alerts_v3 = shifted_payloads["alerts_v3"]
                playbook_alerts = shifted_payloads["playbook_alerts"]
                s1_threats = shifted_payloads["threats"]
                s1_cloud_alerts = shifted_payloads["cloud_alerts"]

        # Pass 4: Cross-build derived entities from the live-shifted alerts
        rf_state = self._synthesize_derived_rf_state(
            alerts_v3=alerts_v3,
            playbook_alerts=playbook_alerts,
            s1_threats=s1_threats,
        )
        s1_state = self._synthesize_derived_s1_state(
            s1_threats=s1_threats,
            s1_cloud_alerts=s1_cloud_alerts,
            s1_sites_map=s1_sites_map,
            s1_accounts_map=s1_accounts_map,
            rf_v2_entities=rf_state["v2_entities"],
        )

        # Combine into full state payload
        bundle_data: dict[str, Any] = {
            "rf": rf_state,
            "s1": s1_state,
        }

        # Pass 4: Final recursive scrub pass over non-image payloads so ZERO real substrings remain
        bundle_data = self._final_scrub_payload(bundle_data)

        # Pass 5: Verify zero leaks against all collected real DB entities!
        audit = self.pseudo.verify_clean_bundle(bundle_data)
        flagged_items = list(audit.pop("_matched_leaks", []) or [])
        if not audit["verified_clean"]:
            logger.warning(
                "Mock API leak check flagged %d residual item(s); running extra strict mask pass: %s",
                audit["leaks_detected"],
                audit["leak_categories"],
            )
            strict_batches: list[tuple[re.Pattern[str], dict[str, str]]] | None = None
            if flagged_items:
                strict_map = {
                    raw_val: f"[SIM-{cat.upper()}]"
                    for cat, raw_val in flagged_items
                    if raw_val
                }
                sorted_strict = sorted(strict_map.items(), key=lambda kv: len(kv[0]), reverse=True)
                strict_batches = self.pseudo._compile_replacement_batches(sorted_strict)
            bundle_data = self._final_scrub_payload(
                bundle_data,
                strict=True,
                strict_batches=strict_batches,
            )
            audit = self.pseudo.verify_clean_bundle(bundle_data)
            audit.pop("_matched_leaks", None)

        meta = {
            "source_mode": "baseline_fallback" if used_baseline else "database",
            "synthesized_at": _now_iso(),
            "shift_timestamps_to_now": bool(shift_timestamps_to_now),
            "force_open_statuses": bool(force_open_statuses),
            "source_counts": {
                "rf_alerts": len(raw_rf),
                "rf_playbook": len(raw_pb),
                "s1_threats": len(raw_s1),
                "s1_site_mappings": len(raw_sites),
            },
            "sanitized_counts": {
                "rf_alerts_v3": len(bundle_data["rf"]["alerts_v3"]),
                "rf_playbook_alerts": len(bundle_data["rf"]["playbook_alerts"]),
                "rf_lists": len(bundle_data["rf"]["lists"]),
                "rf_v2_entities": len(bundle_data["rf"]["v2_entities"]),
                "rf_analyst_notes": len(bundle_data["rf"]["analyst_notes"]),
                "rf_links": len(bundle_data["rf"]["links"]),
                "s1_threats": len(bundle_data["s1"]["threats"]),
                "s1_cloud_alerts": len(bundle_data["s1"]["cloud_alerts"]),
                "s1_sites": len(bundle_data["s1"]["sites"]),
                "s1_agents": len(bundle_data["s1"]["agents"]),
                "s1_dv_events": len(bundle_data["s1"]["dv_events"]),
            },
            "audit": audit,
        }
        return {"meta": meta, "rf": bundle_data["rf"], "s1": bundle_data["s1"]}

    def _final_scrub_payload(
        self,
        node: Any,
        *,
        strict: bool = False,
        strict_batches: list[tuple[re.Pattern[str], dict[str, str]]] | None = None,
        depth: int = 0,
    ) -> Any:
        if depth > 18:
            return node
        if isinstance(node, Mapping):
            return {
                k: (
                    v
                    if k == "images_b64"
                    else self._final_scrub_payload(
                        v,
                        strict=strict,
                        strict_batches=strict_batches,
                        depth=depth + 1,
                    )
                )
                for k, v in node.items()
            }
        if isinstance(node, list):
            return [
                self._final_scrub_payload(
                    item,
                    strict=strict,
                    strict_batches=strict_batches,
                    depth=depth + 1,
                )
                for item in node
            ]
        if isinstance(node, str):
            if strict and strict_batches is not None:
                return _apply_scrub_batches(
                    node, strict_batches, fallback_token="[SIM-REDACTED]"
                )
            out = self.pseudo.scrub_text(node)
            if strict:
                # Extra fallback when called directly without precompiled strict_batches
                out = _apply_scrub_batches(
                    out,
                    self.pseudo._get_strict_batches(),
                    fallback_token="[SIM-REDACTED]",
                )
            return out
        return node

    def _synthesize_rf_v3_alert(self, rec: Mapping[str, Any], *, force_open: bool) -> dict[str, Any]:
        raw = _safe_dict(rec.get("raw"))
        orig_id = str(raw.get("id") or rec.get("id") or rec.get("alert_id") or "")
        sim_id = self.pseudo.map_id("sim-rf", orig_id)

        orig_rule = _safe_dict(raw.get("rule"))
        rule_name = self.pseudo.scrub_text(
            orig_rule.get("name") or rec.get("rule_name") or "Simulated Security Alert Rule"
        )
        orig_rule_id = str(orig_rule.get("id") or rec.get("rule_id") or rule_name)
        sim_rule_id = self.pseudo.map_id("sim-rule", orig_rule_id)

        orig_review = _safe_dict(raw.get("review"))
        raw_status = str(
            orig_review.get("status")
            or orig_review.get("statusInPortal")
            or rec.get("status")
            or "New"
        ).strip()
        status = "New" if force_open else (raw_status or "New")
        priority = str(orig_review.get("priority") or rec.get("priority") or "Medium").strip() or "Medium"

        raw_assignee = orig_review.get("assignee") if "assignee" in orig_review else rec.get("assignee")
        if isinstance(raw_assignee, Mapping):
            assignee_str = self.pseudo.map_user(raw_assignee.get("name") or raw_assignee.get("email") or "")
        else:
            assignee_str = self.pseudo.map_user(raw_assignee or "")

        orig_orgs = _safe_list(_safe_dict(raw.get("owner_organisation_details")).get("organisations"))
        if orig_orgs and isinstance(orig_orgs[0], Mapping):
            o0 = orig_orgs[0]
            org_name = self.pseudo.map_org(o0.get("organisation_name") or rec.get("org_name") or "")
            org_id = self.pseudo.map_id("uhash:simorg", o0.get("organisation_id") or org_name)
            ent_name = self.pseudo.map_org(o0.get("enterprise_name") or org_name)
            ent_id = self.pseudo.map_id("uhash:siment", o0.get("enterprise_id") or ent_name)
        else:
            org_name = self.pseudo.map_org(rec.get("org_name") or "SimOrg-Primary")
            org_id = self.pseudo.map_id("uhash:simorg", org_name)
            ent_name = org_name
            ent_id = org_id

        triggered_at = str(
            _safe_dict(raw.get("log")).get("triggered")
            or rec.get("triggered")
            or _now_iso()
        )
        status_date = str(
            _safe_dict(raw.get("log")).get("status_date")
            or rec.get("status_date")
            or triggered_at
        )

        # Sanitize enriched entities & primary entity
        enriched_entities: list[dict[str, Any]] = []
        primary_entity_name = ""
        for ent in _safe_list(raw.get("enriched_entities")):
            if isinstance(ent, Mapping):
                inner = _safe_dict(ent.get("entity"))
                eid, ename, etype = self.pseudo.map_entity_ref(
                    inner.get("id") or ent.get("id"),
                    inner.get("name") or ent.get("name"),
                    inner.get("type") or ent.get("type"),
                )
                if not primary_entity_name:
                    primary_entity_name = ename
                enriched_entities.append(
                    {
                        "entity": {"id": eid, "name": ename, "type": etype},
                        "risk": copy.deepcopy(ent.get("risk")) if isinstance(ent.get("risk"), Mapping) else {"score": 65, "level": 3},
                    }
                )

        if not enriched_entities:
            raw_primary = str(rec.get("primary_entity") or "").strip()
            if raw_primary:
                eid, ename, etype = self.pseudo.map_entity_ref("", raw_primary, "InternetDomainName" if "." in raw_primary else "Entity")
                primary_entity_name = ename
                enriched_entities.append(
                    {
                        "entity": {"id": eid, "name": ename, "type": etype},
                        "risk": {"score": 68, "level": 3},
                    }
                )
            else:
                dom = self.pseudo.map_domain(f"alert-{sim_id}.example")
                primary_entity_name = dom
                enriched_entities.append(
                    {
                        "entity": {"id": f"idn:{dom}", "name": dom, "type": "InternetDomainName"},
                        "risk": {"score": 65, "level": 3},
                    }
                )

        # Sanitize hits using synthetic prose + mapped entities
        hits: list[dict[str, Any]] = []
        raw_hits = _safe_list(raw.get("hits")) or _safe_list(rec.get("hits"))
        if not raw_hits:
            raw_hits = [{"id": f"hit-{sim_id}-1", "document": {}}]
        for h_idx, h in enumerate(raw_hits[:10], start=1):
            h_map = _safe_dict(h)
            doc = _safe_dict(h_map.get("document"))
            sim_hit_id = self.pseudo.map_id("sim-hit", h_map.get("id") or f"{orig_id}-{h_idx}")
            hit_entities: list[dict[str, Any]] = []
            for he in _safe_list(h_map.get("entities")):
                if isinstance(he, Mapping):
                    eid, ename, etype = self.pseudo.map_entity_ref(he.get("id"), he.get("name"), he.get("type"))
                    hit_entities.append({"id": eid, "name": ename, "type": etype})
            if not hit_entities:
                hit_entities = [copy.deepcopy(enriched_entities[0]["entity"])]
            doc_url = self.pseudo.map_url(doc.get("url") or f"https://src-{sim_hit_id}.example/doc")
            hits.append(
                {
                    "id": sim_hit_id,
                    "document": {
                        "title": f"Simulated Intelligence Hit: {rule_name} ({primary_entity_name})",
                        "url": doc_url,
                        "source": {"id": f"sim-src-{h_idx}", "name": "Simulated Open Threat Feed"},
                        "published": triggered_at,
                        "authors": [],
                        "fragment": (
                            f"Simulated alert evidence matching rule '{rule_name}' for synthetic entity "
                            f"{primary_entity_name} impacting {org_name}."
                        ),
                    },
                    "entities": hit_entities,
                }
            )

        clean_title = self.pseudo.scrub_text(raw.get("title") or rec.get("title") or f"{rule_name} - {primary_entity_name}")
        if not clean_title:
            clean_title = f"{rule_name} - {primary_entity_name}"

        portal_url = f"https://rf-mock.local/live/alerts/{sim_id}"
        ai_summary = (
            f"Synthetic RF Alert summary for '{rule_name}' (priority: {priority}, status: {status}). "
            f"Primary indicator: {primary_entity_name}. Organization: {org_name}."
        )
        return {
            "id": sim_id,
            "type": str(raw.get("type") or rec.get("type") or "alert"),
            "title": clean_title,
            "url": {"portal": portal_url, "api": f"/alert/v3/{sim_id}"},
            "rule": {
                "id": sim_rule_id,
                "name": rule_name,
                "use_case_deprecation": {"is_deprecated": False},
            },
            "review": {
                "status": status,
                "statusInPortal": status,
                "priority": priority,
                "assignee": assignee_str,
                "note": f"Simulated alert {sim_id}" if (orig_review.get("note") or rec.get("note")) else "",
            },
            "log": {
                "triggered": triggered_at,
                "status_date": status_date,
                "note_date": status_date if orig_review.get("note") else "",
                "status_change_by": "sim.system",
            },
            "owner_organisation_details": {
                "organisations": [
                    {
                        "organisation_id": org_id,
                        "organisation_name": org_name,
                        "enterprise_id": ent_id,
                        "enterprise_name": ent_name,
                    }
                ]
            },
            "enriched_entities": enriched_entities,
            "hits": hits,
            "triggered_by": [copy.deepcopy(enriched_entities[0]["entity"])],
            "ai_insights": {"text": ai_summary, "status": "ok"},
        }

    def _synthesize_rf_playbook_alert(self, rec: Mapping[str, Any], *, force_open: bool) -> dict[str, Any]:
        raw = _safe_dict(rec.get("raw"))
        pstatus_in = _safe_dict(raw.get("panel_status"))
        pev_in = _safe_dict(raw.get("panel_evidence_summary"))

        orig_id = str(
            raw.get("playbook_alert_id")
            or rec.get("playbook_alert_id")
            or rec.get("id")
            or rec.get("alert_id")
            or ""
        )
        sim_id = self.pseudo.map_id("sim-pb", orig_id)
        category = str(raw.get("category") or rec.get("category") or pstatus_in.get("category") or "domain_abuse").strip()
        if not category or category == "-":
            category = "domain_abuse"

        status = "New" if force_open else str(raw.get("status") or rec.get("status") or pstatus_in.get("status") or "New")
        priority = str(raw.get("priority") or rec.get("priority") or pstatus_in.get("priority") or "High")

        rule_dict = _safe_dict(raw.get("alert_rule") or pstatus_in.get("alert_rule"))
        rule_label = self.pseudo.scrub_text(
            rule_dict.get("label") or rule_dict.get("name") or rec.get("rule_name") or f"Simulated {category.replace('_', ' ').title()}"
        )
        rule_id = self.pseudo.map_id("sim-pbrule", raw.get("rule_id") or rule_dict.get("id") or rule_label)

        raw_org = raw.get("organisation_name") or pstatus_in.get("organisation_name") or rec.get("org_name") or ""
        org_name = self.pseudo.map_org(raw_org or "SimOrg-Primary")
        org_id = self.pseudo.map_id("sim-org", raw.get("organisation_id") or org_name)

        created_at = str(raw.get("created") or pstatus_in.get("created") or rec.get("created") or _now_iso())
        updated_at = str(raw.get("updated") or pstatus_in.get("updated") or rec.get("updated") or created_at)
        risk_score = int(rec.get("risk_score") or pstatus_in.get("risk_score") or 72)

        raw_entity = str(pstatus_in.get("entity_name") or rec.get("entity_name") or rec.get("title") or "").strip()
        if "." in raw_entity and " " not in raw_entity:
            entity_name = self.pseudo.map_domain(raw_entity)
        elif raw_entity.upper().startswith("CVE-"):
            entity_name = raw_entity.upper()
        else:
            entity_name = self.pseudo.scrub_text(raw_entity) or f"sim-entity-{sim_id}.sim-threat.invalid"

        raw_targets = pstatus_in.get("targets") or pev_in.get("targets") or rec.get("targets") or []
        targets: list[str] = []
        for t in _safe_list(raw_targets):
            ts = str(t or "").strip()
            if not ts:
                continue
            targets.append(self.pseudo.map_domain(ts, is_brand=True) if "." in ts and " " not in ts else self.pseudo.scrub_text(ts))
        if not targets:
            targets = [self.pseudo.map_domain(f"{org_name.lower().replace(' ', '')}.com", is_brand=True)]

        raw_attackers = pstatus_in.get("attackers") or rec.get("attackers") or []
        attackers = [self.pseudo.scrub_text(a) for a in _safe_list(raw_attackers) if str(a or "").strip()]

        # Synthetic screenshots & logos (always safe generated PNG cards, zero real image bytes!)
        sc_meta_out: list[dict[str, Any]] = []
        images_b64: dict[str, str] = {}
        raw_screenshots = _safe_list(pev_in.get("screenshots")) or _safe_list(rec.get("screenshot_ids"))
        if not raw_screenshots:
            raw_screenshots = ["shot-1"]
        for s_idx, _sc in enumerate(raw_screenshots[:2], start=1):
            sc_id = f"sim-img-{sim_id[-6:]}-{s_idx}"
            png_bytes = _make_synthetic_card_png(seed_hex=hashlib.sha256(sc_id.encode()).hexdigest()[:8])
            images_b64[sc_id] = base64.b64encode(png_bytes).decode("ascii")
            sc_meta_out.append(
                {
                    "image_id": sc_id,
                    "description": f"Simulated capture {s_idx} for {entity_name}",
                    "created": updated_at,
                    "availability": "available",
                    "tag": "primary_capture",
                }
            )

        raw_assignee = raw.get("assignee") if "assignee" in raw else rec.get("assignee")
        assignee_str = self.pseudo.map_user(raw_assignee or "")

        logo_hash = f"simlogo-{hashlib.sha256(targets[0].encode()).hexdigest()[:16]}"
        clean_title = self.pseudo.scrub_text(raw.get("title") or rec.get("title") or entity_name) or entity_name

        return {
            "playbook_alert_id": sim_id,
            "category": category,
            "priority": priority,
            "status": status,
            "assignee": assignee_str,
            "title": clean_title,
            "created": created_at,
            "updated": updated_at,
            "rule_id": rule_id,
            "organisation_id": org_id,
            "organisation_name": org_name,
            "owner_id": org_id,
            "owner_name": org_name,
            "actions_taken": [],
            "alert_rule": {"id": rule_id, "label": rule_label},
            "panel_status": {
                "entity_name": entity_name,
                "category": category,
                "status": status,
                "priority": priority,
                "risk_score": risk_score,
                "case_rule_label": rule_label,
                "targets": targets,
                "attackers": attackers,
                "actions_taken": [],
                "created": created_at,
                "updated": updated_at,
                "organisation_name": org_name,
                "assignee_name": assignee_str,
            },
            "panel_evidence_summary": {
                "targets": targets,
                "resolved_ips": [self.pseudo.map_ip(f"198.18.{len(playbook_key) if (playbook_key := sim_id) else 1}.{(hash(entity_name) % 200) + 10}")],
                "assets": [
                    {"type": "image_hash", "hash_id": logo_hash},
                    {"type": "logotype", "logotype_id": f"sim-brand-{logo_hash[-8:]}"},
                ],
                "hashes": [logo_hash],
                "screenshots": sc_meta_out,
                "summary": f"Simulated {category} evidence for {entity_name} targeting {targets[0]}.",
            },
            "panel_evidence_dns": {
                "a_records": [self.pseudo.map_ip(f"198.19.0.{(abs(hash(entity_name)) % 200) + 10}")],
                "ns_records": [f"ns1.{targets[0]}"],
                "mx_records": [],
            },
            "panel_evidence_whois": {
                "registrar": "SIMULATED REGISTRAR LLC",
                "created": created_at,
                "registrant_org": "REDACTED FOR PRIVACY",
            },
            "panel_triage": {
                "ai_recommendation": f"Simulated triage note for {category} finding {entity_name}.",
            },
            "images_b64": images_b64,
        }

    def _register_sanitized_site_from_mapping(
        self,
        row: Mapping[str, Any],
        s1_sites_map: dict[str, dict[str, Any]],
        s1_accounts_map: dict[str, dict[str, Any]],
    ) -> None:
        raw_sid = str(row.get("site_id") or "").strip()
        if not raw_sid:
            return
        sim_sid = self.pseudo.map_id("99", raw_sid, numeric=True)
        raw_acc = str(row.get("account_id") or "").strip() or f"acc-{raw_sid}"
        sim_acc = self.pseudo.map_id("98", raw_acc, numeric=True)
        sim_sname = self.pseudo.map_site(row.get("site_name") or raw_sid)
        sim_aname = self.pseudo.map_org(row.get("account_name") or raw_acc)
        sim_tenant = self.pseudo.map_tenant(row.get("tenant_id") or sim_sname)
        sim_code = self.pseudo.map_site_code(row.get("site_code") or sim_sname)
        s1_accounts_map.setdefault(
            sim_acc,
            {
                "id": sim_acc,
                "name": sim_aname,
                "state": "active",
                "accountType": "Paid",
                "totalLicenses": 250,
                "activeLicenses": 140,
                "createdAt": _now_iso(),
            },
        )
        s1_sites_map.setdefault(
            sim_sid,
            {
                "id": sim_sid,
                "name": sim_sname,
                "accountId": sim_acc,
                "accountName": sim_aname,
                "state": "active",
                "siteType": "Paid",
                "sku": "Complete",
                "totalLicenses": 100,
                "activeLicenses": 45,
                "tenant_id": sim_tenant,
                "tier": str(row.get("tier") or "Tier 2"),
                "siteCode": sim_code,
                "createdAt": _now_iso(),
            },
        )

    def _synthesize_s1_threat(
        self,
        rec: Mapping[str, Any],
        s1_sites_map: dict[str, dict[str, Any]],
        s1_accounts_map: dict[str, dict[str, Any]],
        *,
        force_open: bool,
    ) -> dict[str, Any]:
        raw = _safe_dict(rec.get("raw"))
        adi = _safe_dict(raw.get("agentDetectionInfo"))
        ari = _safe_dict(raw.get("agentRealtimeInfo"))
        ti = _safe_dict(raw.get("threatInfo"))

        orig_id = str(raw.get("id") or rec.get("id") or rec.get("alert_id") or "")
        sim_id = self.pseudo.map_id("sim-s1", orig_id)

        raw_sid = str(adi.get("siteId") or ari.get("siteId") or rec.get("siteId") or "1001")
        sim_sid = self.pseudo.map_id("99", raw_sid, numeric=True)
        raw_acc = str(adi.get("accountId") or ari.get("accountId") or rec.get("accountId") or "2001")
        sim_acc = self.pseudo.map_id("98", raw_acc, numeric=True)

        sim_sname = self.pseudo.map_site(adi.get("siteName") or ari.get("siteName") or rec.get("siteName") or raw_sid)
        sim_aname = self.pseudo.map_org(adi.get("accountName") or ari.get("accountName") or rec.get("accountName") or raw_acc)

        if sim_acc not in s1_accounts_map:
            s1_accounts_map[sim_acc] = {
                "id": sim_acc,
                "name": sim_aname,
                "state": "active",
                "accountType": "Paid",
                "totalLicenses": 250,
                "activeLicenses": 120,
                "createdAt": _now_iso(),
            }
        if sim_sid not in s1_sites_map:
            s1_sites_map[sim_sid] = {
                "id": sim_sid,
                "name": sim_sname,
                "accountId": sim_acc,
                "accountName": sim_aname,
                "state": "active",
                "siteType": "Paid",
                "sku": "Complete",
                "totalLicenses": 100,
                "activeLicenses": 32,
                "createdAt": _now_iso(),
            }

        sim_gid = self.pseudo.map_id("97", adi.get("groupId") or ari.get("groupId") or f"grp-{sim_sid}", numeric=True)
        sim_ag_id = self.pseudo.map_id("sim-ag", ari.get("agentId") or rec.get("agentId") or f"{raw_sid}-{rec.get('computerName') or orig_id}")
        sim_host = self.pseudo.map_host(
            ari.get("agentComputerName")
            or adi.get("agentComputerName")
            or rec.get("computerName")
            or f"wkstn-{orig_id[:6]}"
        )
        sim_user = self.pseudo.map_user(
            ti.get("processUser")
            or adi.get("agentLastLoggedInUserName")
            or rec.get("username")
            or "sim.user"
        )
        sim_ip = self.pseudo.map_ip(adi.get("agentIpV4") or "10.10.10.10")
        sim_sha1 = self.pseudo.map_hash(ti.get("sha1") or rec.get("sha1") or hashlib.sha1(orig_id.encode()).hexdigest())
        sim_sha256 = self.pseudo.map_hash(ti.get("sha256") or rec.get("sha256") or hashlib.sha256(orig_id.encode()).hexdigest())
        sim_md5 = self.pseudo.map_hash(ti.get("md5") or hashlib.md5(orig_id.encode()).hexdigest())

        created_at = str(ti.get("createdAt") or rec.get("createdAt") or _now_iso())
        updated_at = str(ti.get("updatedAt") or created_at)
        inc_status = "unresolved" if force_open else str(ti.get("incidentStatus") or rec.get("incidentStatus") or "unresolved")
        verdict = "undefined" if force_open else str(ti.get("analystVerdict") or rec.get("analystVerdict") or "undefined")
        threat_name = self.pseudo.scrub_text(ti.get("threatName") or rec.get("title") or "Simulated Suspicious Execution")
        file_path = self.pseudo.scrub_text(ti.get("filePath") or rec.get("filePath") or "C:\\ProgramData\\SimApp\\payload.exe")
        cmd_line = self.pseudo.scrub_text(ti.get("commandLine") or rec.get("commandLine") or "powershell.exe -NoProfile -ExecutionPolicy Bypass")

        os_type = str(adi.get("agentOsType") or ari.get("agentOsType") or "windows")
        os_name = str(adi.get("agentOsName") or ari.get("agentOsName") or ("Windows 11 Pro" if os_type == "windows" else "Ubuntu Linux"))

        clean_indicators: list[dict[str, Any]] = []
        for ind in _safe_list(raw.get("indicators")):
            if isinstance(ind, Mapping):
                clean_ind: dict[str, Any] = {
                    "category": str(ind.get("category") or "Behavioral"),
                    "description": self.pseudo.scrub_text(ind.get("description") or "Simulated behavioral detection indicator"),
                    "ids": [],
                    "tactics": copy.deepcopy(ind.get("tactics")) if isinstance(ind.get("tactics"), list) else [],
                }
                clean_indicators.append(clean_ind)
        if not clean_indicators:
            clean_indicators.append(
                {
                    "category": "Execution",
                    "description": f"Simulated suspicious execution observed on {sim_host} ({threat_name})",
                    "ids": [101],
                    "tactics": [{"name": "Execution", "source": "MITRE", "techniques": [{"name": "Command and Scripting Interpreter", "link": ""}]}],
                }
            )

        return {
            "id": sim_id,
            "agentDetectionInfo": {
                "accountId": sim_acc,
                "accountName": sim_aname,
                "agentDetectionState": str(adi.get("agentDetectionState") or "protect"),
                "agentDomain": "ad.sim-corp.test",
                "agentIpV4": sim_ip,
                "agentIpV6": self.pseudo.map_ip("fe80::10"),
                "agentLastLoggedInUserName": sim_user,
                "agentMitigationMode": str(adi.get("agentMitigationMode") or "protect"),
                "agentOsName": os_name,
                "agentOsRevision": str(adi.get("agentOsRevision") or "22631"),
                "agentRegisteredAt": created_at,
                "agentUuid": sim_ag_id,
                "agentVersion": str(adi.get("agentVersion") or "24.2.1.410"),
                "groupId": sim_gid,
                "groupName": "Default Group",
                "siteId": sim_sid,
                "siteName": sim_sname,
            },
            "agentRealtimeInfo": {
                "accountId": sim_acc,
                "accountName": sim_aname,
                "agentComputerName": sim_host,
                "agentDecommissionedAt": None,
                "agentDomain": "ad.sim-corp.test",
                "agentId": sim_ag_id,
                "agentInfected": inc_status != "resolved",
                "agentIsActive": True,
                "agentIsDecommissioned": False,
                "agentMachineType": str(ari.get("agentMachineType") or "laptop"),
                "agentMitigationMode": str(ari.get("agentMitigationMode") or "protect"),
                "agentNetworkStatus": "connected",
                "agentOsName": os_name,
                "agentOsType": os_type,
                "agentUuid": sim_ag_id,
                "agentVersion": str(ari.get("agentVersion") or "24.2.1.410"),
                "groupId": sim_gid,
                "groupName": "Default Group",
                "siteId": sim_sid,
                "siteName": sim_sname,
            },
            "threatInfo": {
                "threatId": sim_id,
                "threatName": threat_name,
                "classification": str(ti.get("classification") or "Trojan"),
                "classificationSource": str(ti.get("classificationSource") or "Cloud"),
                "confidenceLevel": str(ti.get("confidenceLevel") or rec.get("confidenceLevel") or "malicious"),
                "severity": str(ti.get("severity") or rec.get("severity") or "high"),
                "incidentStatus": inc_status,
                "incidentStatusDescription": inc_status.replace("_", " ").title(),
                "analystVerdict": verdict,
                "analystVerdictDescription": verdict.replace("_", " ").title(),
                "mitigationStatus": str(ti.get("mitigationStatus") or raw.get("mitigationStatus") or rec.get("mitigationStatus") or "mitigated"),
                "mitigationStatusDescription": "Mitigated",
                "detectionType": str(ti.get("detectionType") or "dynamic"),
                "engines": _safe_list(ti.get("engines")) or ["Behavioral AI"],
                "filePath": file_path,
                "fileExtensionType": str(ti.get("fileExtensionType") or "PE"),
                "fileSize": int(ti.get("fileSize") or 131072),
                "md5": sim_md5,
                "sha1": sim_sha1,
                "sha256": sim_sha256,
                "processUser": sim_user,
                "originatorProcess": str(ti.get("originatorProcess") or "explorer.exe"),
                "commandLine": cmd_line,
                "storyline": self.pseudo.map_id("sim-story", ti.get("storyline") or orig_id),
                "initiatedBy": str(ti.get("initiatedBy") or "agent_policy"),
                "createdAt": created_at,
                "updatedAt": updated_at,
                "reachedEventsLimit": False,
            },
            "mitigationStatus": _safe_list(raw.get("mitigationStatus"))
            or [{"status": "success", "action": "kill", "actionsCounters": {"total": 1, "success": 1}}],
            "indicators": clean_indicators,
            "containerInfo": {"id": None, "name": None},
            "kubernetesInfo": {"cluster": None, "namespace": None},
            "ecsInfo": {"clusterName": None},
            "whiteningOptions": ["hash"],
        }

    def _synthesize_s1_cloud_alert(
        self,
        rec: Mapping[str, Any],
        s1_sites_map: dict[str, dict[str, Any]],
        s1_accounts_map: dict[str, dict[str, Any]],
        *,
        force_open: bool,
    ) -> dict[str, Any]:
        thr = self._synthesize_s1_threat(rec, s1_sites_map, s1_accounts_map, force_open=force_open)
        ti = thr["threatInfo"]
        ari = thr["agentRealtimeInfo"]
        return {
            "id": thr["id"].replace("sim-s1-", "sim-ca-", 1),
            "alertInfo": {
                "alertId": thr["id"].replace("sim-s1-", "sim-ca-", 1),
                "eventType": "STAR Custom Rule",
                "incidentStatus": ti["incidentStatus"],
                "analystVerdict": ti["analystVerdict"],
                "severity": ti["severity"],
                "createdAt": ti["createdAt"],
                "updatedAt": ti["updatedAt"],
                "hitType": "Events",
                "srcProcName": ti.get("originatorProcess") or "powershell.exe",
                "srcProcCmdLine": ti.get("commandLine") or "",
                "srcProcUser": ti.get("processUser") or "sim.user",
                "tiIndicatorValue": ti.get("sha256") or "",
            },
            "ruleInfo": {
                "name": f"STAR: {ti['threatName']}",
                "id": self.pseudo.map_id("sim-star", ti["threatName"]),
                "scopeLevel": "Site",
                "severity": ti["severity"],
            },
            "agentRealtimeInfo": copy.deepcopy(ari),
            "agentDetectionInfo": copy.deepcopy(thr["agentDetectionInfo"]),
        }

    @staticmethod
    def _derive_cloud_alert_from_threat(thr: Mapping[str, Any]) -> dict[str, Any]:
        ti = _safe_dict(thr.get("threatInfo"))
        ari = _safe_dict(thr.get("agentRealtimeInfo"))
        adi = _safe_dict(thr.get("agentDetectionInfo"))
        ca_id = f"sim-ca-{str(thr.get('id') or '001')[-8:]}"
        return {
            "id": ca_id,
            "alertInfo": {
                "alertId": ca_id,
                "eventType": "STAR Custom Rule",
                "incidentStatus": ti.get("incidentStatus", "unresolved"),
                "analystVerdict": ti.get("analystVerdict", "undefined"),
                "severity": ti.get("severity", "high"),
                "createdAt": ti.get("createdAt", _now_iso()),
                "updatedAt": ti.get("updatedAt", _now_iso()),
                "srcProcName": ti.get("originatorProcess", "powershell.exe"),
                "srcProcCmdLine": ti.get("commandLine", ""),
                "srcProcUser": ti.get("processUser", "sim.user"),
            },
            "ruleInfo": {
                "name": f"STAR Correlation: {ti.get('threatName', 'Suspicious Script')}",
                "id": f"sim-star-{ca_id[-6:]}",
                "scopeLevel": "Site",
                "severity": ti.get("severity", "high"),
            },
            "agentRealtimeInfo": copy.deepcopy(ari),
            "agentDetectionInfo": copy.deepcopy(adi),
        }

    def _synthesize_derived_rf_state(
        self,
        *,
        alerts_v3: list[dict[str, Any]],
        playbook_alerts: dict[str, dict[str, Any]],
        s1_threats: list[dict[str, Any]],
    ) -> dict[str, Any]:
        v2_entities: dict[str, dict[str, Any]] = {}
        entity_matches: list[dict[str, Any]] = []
        seen_match_ids: set[str] = set()
        links: list[dict[str, Any]] = []
        analyst_notes: list[dict[str, Any]] = []
        lists: dict[str, dict[str, Any]] = {}

        def _register_v2_entity(
            *,
            etype: str,
            name: str,
            eid: str | None = None,
            score: int = 72,
            rules: Sequence[str] = (),
        ) -> str:
            clean_name = str(name or "").strip()
            if not clean_name:
                return ""
            norm_type = etype.lower()
            if norm_type in ("ipaddress", "ip"):
                norm_type = "ip"
            elif norm_type in ("internetdomainname", "domain"):
                norm_type = "domain"
            elif norm_type in ("filehash", "hash"):
                norm_type = "hash"
            elif norm_type in ("url",):
                norm_type = "url"
            elif norm_type in ("cybervulnerability", "vulnerability"):
                norm_type = "vulnerability"
            elif norm_type in ("company", "organization", "organisation"):
                norm_type = "company"
            else:
                return ""
            key = f"{norm_type}::{clean_name.lower()}"
            canon_id = eid or f"{norm_type}:{clean_name}"
            if key not in v2_entities:
                lvl = 4 if score >= 80 else 3 if score >= 60 else 2 if score >= 35 else 1
                crit_lbl = "Very Malicious" if score >= 85 else "Malicious" if score >= 65 else "Suspicious"
                rule_list = list(rules) or ["Historical Threat Intelligence Sighting"]
                v2_entities[key] = {
                    "key": key,
                    "entity_type": norm_type,
                    "value": clean_name,
                    "record": {
                        "entity": {"id": canon_id, "name": clean_name, "type": etype},
                        "risk": {
                            "score": score,
                            "level": lvl,
                            "riskString": f"{lvl}/5",
                            "criticalityLabel": crit_lbl,
                            "evidenceDetails": [
                                {
                                    "rule": r,
                                    "criticality": lvl,
                                    "evidenceString": f"Observed in simulated dataset: {r} ({clean_name})",
                                    "timestamp": _now_iso(),
                                }
                                for r in rule_list
                            ],
                        },
                        "timestamps": {
                            "firstSeen": _now_iso(),
                            "lastSeen": _now_iso(),
                        },
                    },
                }
            if canon_id not in seen_match_ids:
                seen_match_ids.add(canon_id)
                entity_matches.append({"id": canon_id, "name": clean_name, "type": etype})
            return canon_id

        watchlist_entities: dict[str, dict[str, dict[str, Any]]] = {
            "domain": {},
            "ip": {},
            "hash": {},
            "company": {},
        }

        for al in alerts_v3:
            rname = _safe_dict(al.get("rule")).get("name") or "Simulated Alert Rule"
            ent_ids_in_alert: list[str] = []
            for ee in _safe_list(al.get("enriched_entities")):
                eobj = _safe_dict(_safe_dict(ee).get("entity"))
                risk_score = int(_safe_dict(_safe_dict(ee).get("risk")).get("score") or 70)
                cid = _register_v2_entity(
                    etype=str(eobj.get("type") or "Entity"),
                    name=str(eobj.get("name") or ""),
                    eid=str(eobj.get("id") or ""),
                    score=risk_score,
                    rules=[str(rname)],
                )
                if cid:
                    ent_ids_in_alert.append(cid)
                    if cid.startswith("idn:"):
                        watchlist_entities["domain"][cid] = {"entity": eobj, "context": {"alert": al["id"]}, "added": _now_iso(), "status": "ready"}
                    elif cid.startswith("ip:"):
                        watchlist_entities["ip"][cid] = {"entity": eobj, "context": {"alert": al["id"]}, "added": _now_iso(), "status": "ready"}
                    elif cid.startswith("hash:"):
                        watchlist_entities["hash"][cid] = {"entity": eobj, "context": {"alert": al["id"]}, "added": _now_iso(), "status": "ready"}
                    elif eobj.get("type", "").lower() == "company":
                        watchlist_entities["company"][cid] = {"entity": eobj, "context": {"alert": al["id"]}, "added": _now_iso(), "status": "ready"}
            for i in range(len(ent_ids_in_alert) - 1):
                links.append(
                    {
                        "source": ent_ids_in_alert[i],
                        "target": ent_ids_in_alert[i + 1],
                        "section": "Technical",
                        "event_type": "SameAlertCooccurrence",
                        "rule": rname,
                    }
                )
            if len(analyst_notes) < 25:
                note_id = f"sim-note-rf-{len(analyst_notes) + 1}"
                primary_name = ""
                if _safe_list(al.get("enriched_entities")):
                    primary_name = str(_safe_dict(_safe_dict(al["enriched_entities"][0]).get("entity")).get("name") or "")
                analyst_notes.append(
                    {
                        "id": note_id,
                        "attributes": {
                            "title": f"Simulated Threat Note: {rname} ({primary_name})",
                            "text": (
                                f"Insikt-style simulated assessment of alert {al['id']}: rule '{rname}' "
                                f"triggered on indicator {primary_name}. Priority={_safe_dict(al.get('review')).get('priority')}."
                            ),
                            "published": _safe_dict(al.get("log")).get("triggered") or _now_iso(),
                            "topic": {"id": "sim-topic-1", "name": "Threat Intelligence"},
                            "note_entities": copy.deepcopy(al.get("triggered_by") or []),
                            "labels": [{"id": "sim-lbl-1", "name": "Simulated-Insikt"}],
                        },
                        "source": {"id": "sim-insikt", "name": "Simulated Insikt Group"},
                    }
                )

        for pb in playbook_alerts.values():
            pstatus = _safe_dict(pb.get("panel_status"))
            pev = _safe_dict(pb.get("panel_evidence_summary"))
            ename = str(pstatus.get("entity_name") or "").strip()
            score = int(pstatus.get("risk_score") or 75)
            pb_rule = str(pstatus.get("case_rule_label") or pb.get("category") or "Playbook Finding")
            cid = ""
            if ename.upper().startswith("CVE-"):
                cid = _register_v2_entity(etype="CyberVulnerability", name=ename.upper(), score=score, rules=[pb_rule])
            elif "." in ename and " " not in ename:
                cid = _register_v2_entity(etype="InternetDomainName", name=ename, score=score, rules=[pb_rule])
                if cid:
                    watchlist_entities["domain"][cid] = {"entity": {"id": cid, "name": ename, "type": "InternetDomainName"}, "context": {"playbook": pb["playbook_alert_id"]}, "added": _now_iso(), "status": "ready"}
            for rip in _safe_list(pev.get("resolved_ips")):
                ip_cid = _register_v2_entity(etype="IpAddress", name=str(rip), score=max(55, score - 10), rules=[pb_rule])
                if cid and ip_cid:
                    links.append({"source": cid, "target": ip_cid, "section": "Technical", "event_type": "DnsResolution", "rule": pb_rule})
            if len(analyst_notes) < 35 and ename:
                analyst_notes.append(
                    {
                        "id": f"sim-note-pb-{len(analyst_notes) + 1}",
                        "attributes": {
                            "title": f"Simulated Playbook Report: {pb['category']} - {ename}",
                            "text": f"Synthetic playbook summary for {ename} (category={pb['category']}, risk={score}).",
                            "published": pb.get("updated") or _now_iso(),
                            "topic": {"id": "sim-topic-2", "name": pb["category"]},
                            "note_entities": [{"id": cid or ename, "name": ename, "type": "Entity"}],
                            "labels": [{"id": "sim-lbl-2", "name": pb["category"]}],
                        },
                        "source": {"id": "sim-insikt", "name": "Simulated Playbook Engine"},
                    }
                )

        for thr in s1_threats:
            ti = _safe_dict(thr.get("threatInfo"))
            adi = _safe_dict(thr.get("agentDetectionInfo"))
            sha256_val = str(ti.get("sha256") or "").strip()
            ip_val = str(adi.get("agentIpV4") or "").strip()
            tname = str(ti.get("threatName") or "S1 Threat")
            if sha256_val:
                h_cid = _register_v2_entity(etype="Hash", name=sha256_val, score=84, rules=[f"Endpoint Detection: {tname}"])
                if ip_val:
                    ip_cid = _register_v2_entity(etype="IpAddress", name=ip_val, score=52, rules=["Endpoint Host IP"])
                    if h_cid and ip_cid:
                        links.append({"source": h_cid, "target": ip_cid, "section": "Technical", "event_type": "EndpointHostConnection", "rule": tname})

        # Build watchlists for core list types
        list_specs: tuple[tuple[str, str, str, Any], ...] = (
            ("sim-list-domain", "Simulated Monitored Domains", "domain", watchlist_entities["domain"]),
            ("sim-list-ip", "Simulated Threat IPs", "ip", watchlist_entities["ip"]),
            ("sim-list-hash", "Simulated Threat Hashes", "hash", watchlist_entities["hash"]),
            ("sim-list-company", "Simulated Organizations", "company", watchlist_entities["company"]),
            ("sim-list-brand", "Simulated Brand Hashes", "brand", {}),
        )
        now_s = _now_iso()
        for lid, lname, ltype, ents in list_specs:
            lists[lid] = {
                "info": {
                    "id": lid,
                    "name": lname,
                    "type": ltype,
                    "created": now_s,
                    "updated": now_s,
                    "owner_organisation_details": {"enterprise_id": "sim-ent-root"},
                },
                "entities": ents,
                "tags_by_entity": {},
                "text_entries": [],
            }

        return {
            "alerts_v3": alerts_v3,
            "playbook_alerts": playbook_alerts,
            "v2_entities": v2_entities,
            "entity_matches": entity_matches,
            "links": links,
            "analyst_notes": analyst_notes,
            "lists": lists,
            "cases": {
                "sim-case-001": {
                    "id": "sim-case-001",
                    "title": "Simulated Triage Investigation Case",
                    "name": "Simulated Triage Investigation Case",
                    "status": "Open",
                    "priority": "Medium",
                    "description": "Synthetic case created alongside fake RF API dataset.",
                    "assignee": "",
                    "created": now_s,
                    "updated": now_s,
                    "log": [],
                }
            },
            "detection_rules": [
                {
                    "id": _safe_dict(a.get("rule")).get("id"),
                    "name": _safe_dict(a.get("rule")).get("name"),
                    "type": "sigma",
                    "enabled": True,
                }
                for a in alerts_v3[:20]
            ],
            "soar_triage_contexts": {
                "phishing": {"name": "phishing", "threshold": 60},
                "malware": {"name": "malware", "threshold": 65},
                "c2": {"name": "c2", "threshold": 70},
            },
            "id_counter": 100,
        }

    def _synthesize_derived_s1_state(
        self,
        *,
        s1_threats: list[dict[str, Any]],
        s1_cloud_alerts: list[dict[str, Any]],
        s1_sites_map: dict[str, dict[str, Any]],
        s1_accounts_map: dict[str, dict[str, Any]],
        rf_v2_entities: Mapping[str, Any],
    ) -> dict[str, Any]:
        groups: list[dict[str, Any]] = []
        agents_by_id: dict[str, dict[str, Any]] = {}
        timelines: dict[str, list[dict[str, Any]]] = {}
        activities: list[dict[str, Any]] = []
        dv_events: list[dict[str, Any]] = []

        for site in s1_sites_map.values():
            groups.append(
                {
                    "id": f"97{site['id'][2:]}",
                    "name": "Default Group",
                    "siteId": site["id"],
                    "isDefault": True,
                    "type": "static",
                }
            )

        rf_external_ips = [
            v["value"] for v in rf_v2_entities.values() if isinstance(v, Mapping) and v.get("entity_type") == "ip"
        ]
        rf_external_domains = [
            v["value"] for v in rf_v2_entities.values() if isinstance(v, Mapping) and v.get("entity_type") == "domain"
        ]

        for idx, thr in enumerate(s1_threats):
            ari = _safe_dict(thr.get("agentRealtimeInfo"))
            adi = _safe_dict(thr.get("agentDetectionInfo"))
            ti = _safe_dict(thr.get("threatInfo"))

            tid = str(thr.get("id") or "")
            ag_id = str(ari.get("agentId") or adi.get("agentUuid") or f"sim-ag-{idx}")
            host = str(ari.get("agentComputerName") or "wkstn-sim-001.ad.sim-corp.test")
            sid = str(ari.get("siteId") or adi.get("siteId") or "990000000000000001")
            sname = str(ari.get("siteName") or adi.get("siteName") or "SIM-SITE-0001")
            acc_id = str(ari.get("accountId") or adi.get("accountId") or "980000000000000001")
            created_at = str(ti.get("createdAt") or _now_iso())

            if ag_id not in agents_by_id:
                agents_by_id[ag_id] = {
                    "id": ag_id,
                    "uuid": ag_id,
                    "computerName": host,
                    "domain": adi.get("agentDomain", "ad.sim-corp.test"),
                    "osType": ari.get("agentOsType", "windows"),
                    "osName": ari.get("agentOsName", "Windows 11 Pro"),
                    "siteId": sid,
                    "siteName": sname,
                    "accountId": acc_id,
                    "accountName": ari.get("accountName", "SimOrg"),
                    "groupId": ari.get("groupId", f"97{sid[2:]}"),
                    "groupName": ari.get("groupName", "Default Group"),
                    "lastIpToMgmt": adi.get("agentIpV4", "10.240.1.10"),
                    "externalIp": self.pseudo.map_ip(f"198.51.100.{(idx % 200) + 10}"),
                    "lastLoggedInUserName": adi.get("agentLastLoggedInUserName", "simuser"),
                    "isActive": True,
                    "infected": bool(ari.get("agentInfected", True)),
                    "networkStatus": "connected",
                    "agentVersion": adi.get("agentVersion", "24.2.1.410"),
                    "lastActiveDate": created_at,
                }

            timelines[tid] = [
                {
                    "id": f"sim-tl-{tid[-6:]}-1",
                    "activityType": 4001,
                    "primaryDescription": (
                        f"Threat detected on {host}: {ti.get('threatName')} "
                        f"(SHA256={ti.get('sha256')}, user={ti.get('processUser')})"
                    ),
                    "createdAt": created_at,
                },
                {
                    "id": f"sim-tl-{tid[-6:]}-2",
                    "activityType": 4003,
                    "primaryDescription": f"Mitigation status recorded: {ti.get('mitigationStatus', 'mitigated')}",
                    "createdAt": ti.get("updatedAt") or created_at,
                },
            ]

            if len(activities) < 100:
                activities.append(
                    {
                        "id": f"sim-act-{idx + 1:04d}",
                        "activityType": 4001,
                        "primaryDescription": f"Threat '{ti.get('threatName')}' detected on {host} in {sname}",
                        "agentId": ag_id,
                        "threatId": tid,
                        "siteId": sid,
                        "accountId": acc_id,
                        "createdAt": created_at,
                    }
                )

            if len(dv_events) < 200:
                proc_name = str(ti.get("filePath") or "powershell.exe").replace("\\", "/").rsplit("/", 1)[-1]
                dv_events.append(
                    {
                        "id": f"sim-dv-proc-{idx + 1:04d}",
                        "eventType": "Process Creation",
                        "processName": proc_name,
                        "processCmd": ti.get("commandLine") or proc_name,
                        "processImageSha256": ti.get("sha256") or "",
                        "processImagePath": ti.get("filePath") or "",
                        "processUserName": ti.get("processUser") or "",
                        "srcProcName": ti.get("originatorProcess") or "explorer.exe",
                        "agentName": host,
                        "agentId": ag_id,
                        "siteId": sid,
                        "siteName": sname,
                        "createdAt": created_at,
                    }
                )
                ext_ip = rf_external_ips[idx % len(rf_external_ips)] if rf_external_ips else self.pseudo.map_ip(f"203.0.113.{(idx % 200) + 10}")
                ext_dom = rf_external_domains[idx % len(rf_external_domains)] if rf_external_domains else "beacon.sim-threat.invalid"
                dv_events.append(
                    {
                        "id": f"sim-dv-net-{idx + 1:04d}",
                        "eventType": "IP Connect",
                        "processName": proc_name,
                        "dstIp": ext_ip,
                        "dstPort": 443,
                        "dnsRequest": ext_dom,
                        "agentName": host,
                        "agentId": ag_id,
                        "siteId": sid,
                        "siteName": sname,
                        "createdAt": created_at,
                    }
                )

        return {
            "accounts": list(s1_accounts_map.values()),
            "sites": list(s1_sites_map.values()),
            "groups": groups,
            "agents": list(agents_by_id.values()),
            "threats": s1_threats,
            "cloud_alerts": s1_cloud_alerts,
            "activities": activities,
            "timelines": timelines,
            "notes": {},
            "dv_queries": {},
            "dv_events": dv_events,
            "id_counter": len(s1_threats) + 100,
        }

    @staticmethod
    def _build_baseline_source_records() -> tuple[
        list[dict[str, Any]],
        list[dict[str, Any]],
        list[dict[str, Any]],
        list[dict[str, Any]],
    ]:
        """Fallback baseline dataset used only when the target DB has zero RF and S1 records."""
        now_s = _now_iso()
        earlier_s = _format_iso_datetime(_utc_now() - timedelta(minutes=25))
        rf_alerts = [
            {
                "id": "baseline-rf-1",
                "title": "Suspicious C2 Domain Activity Detected",
                "type": "alert",
                "rule": {"id": "rule-base-1", "name": "C2 Domain Beaconing"},
                "review": {"status": "New", "statusInPortal": "New", "priority": "High", "assignee": ""},
                "log": {"triggered": now_s, "status_date": now_s},
                "enriched_entities": [
                    {"entity": {"id": "idn:c2-alpha.sim-threat.invalid", "name": "c2-alpha.sim-threat.invalid", "type": "InternetDomainName"}, "risk": {"score": 86}},
                    {"entity": {"id": "ip:198.51.100.44", "name": "198.51.100.44", "type": "IpAddress"}, "risk": {"score": 78}},
                ],
            },
            {
                "id": "baseline-rf-2",
                "title": "High-Risk Vulnerability Exposure CVE-2024-3094",
                "type": "alert",
                "rule": {"id": "rule-base-2", "name": "Critical CVE Mentioned on Infrastructure"},
                "review": {"status": "New", "statusInPortal": "New", "priority": "Medium", "assignee": ""},
                "log": {"triggered": earlier_s, "status_date": earlier_s},
                "enriched_entities": [
                    {"entity": {"id": "cve:CVE-2024-3094", "name": "CVE-2024-3094", "type": "CyberVulnerability"}, "risk": {"score": 74}},
                ],
            },
        ]
        rf_pb = [
            {
                "playbook_alert_id": "baseline-pb-1",
                "category": "domain_abuse",
                "priority": "High",
                "status": "New",
                "title": "lookalike-portal.sim-threat.invalid",
                "created": earlier_s,
                "updated": now_s,
                "panel_status": {
                    "entity_name": "lookalike-portal.sim-threat.invalid",
                    "category": "domain_abuse",
                    "status": "New",
                    "priority": "High",
                    "risk_score": 82,
                    "targets": ["brand-main.sim-corp.test"],
                    "case_rule_label": "Brand Typosquat Lookalike",
                },
                "panel_evidence_summary": {"targets": ["brand-main.sim-corp.test"], "resolved_ips": ["203.0.113.77"]},
            }
        ]
        s1_sites = [
            {
                "site_id": "990001001",
                "site_name": "SIM-SITE-ALPHA",
                "account_id": "980001001",
                "account_name": "Meridian Test Corp",
                "tenant_id": "SIM_ALPHA",
                "tier": "Tier 1",
                "site_code": "SIM101",
            }
        ]
        s1_threats = [
            {
                "id": "baseline-s1-1",
                "agentDetectionInfo": {
                    "accountId": "980001001",
                    "accountName": "Meridian Test Corp",
                    "siteId": "990001001",
                    "siteName": "SIM-SITE-ALPHA",
                    "agentIpV4": "10.240.12.25",
                    "agentOsType": "windows",
                    "agentOsName": "Windows 11 Pro",
                    "agentLastLoggedInUserName": "sim.analyst1",
                },
                "agentRealtimeInfo": {
                    "accountId": "980001001",
                    "accountName": "Meridian Test Corp",
                    "siteId": "990001001",
                    "siteName": "SIM-SITE-ALPHA",
                    "agentId": "sim-ag-base-1",
                    "agentComputerName": "wkstn-sim-alpha01.ad.sim-corp.test",
                    "agentOsType": "windows",
                },
                "threatInfo": {
                    "threatId": "baseline-s1-1",
                    "threatName": "Encoded PowerShell Dropper",
                    "classification": "Trojan",
                    "confidenceLevel": "malicious",
                    "severity": "high",
                    "incidentStatus": "unresolved",
                    "analystVerdict": "undefined",
                    "mitigationStatus": "mitigated",
                    "filePath": "C:\\ProgramData\\SimCorp\\Temp\\dropper.exe",
                    "commandLine": "powershell.exe -NoP -W Hidden -Enc SQBFAFgA",
                    "sha1": "1" * 40,
                    "sha256": "2" * 64,
                    "processUser": "SIMCORP\\simuser_base",
                    "originatorProcess": "explorer.exe",
                    "createdAt": now_s,
                    "updatedAt": now_s,
                },
            }
        ]
        return rf_alerts, rf_pb, s1_threats, s1_sites


# ---------------------------------------------------------------------------
# Configurable HTTP Mock Servers (Loopback Only)
# ---------------------------------------------------------------------------


def _rf_error(status: int, message: str, name: str = "Error") -> dict[str, Any]:
    return {"error": {"status": status, "message": message, "name": name}}


def _header_ci(headers: Mapping[str, str], target: str) -> str:
    low = target.lower()
    for k, v in headers.items():
        if str(k).lower() == low:
            return str(v)
    return ""


class _ConfigurableMockHTTPServer:
    """Thread-safe pure-Python loopback HTTP mock server with configurable port/auth/latency."""

    service_name: str = "mock"

    def __init__(self, config: MockEndpointConfig, initial_state: dict[str, Any] | None = None) -> None:
        self._lock = threading.RLock()
        self.config = config.normalized(service=self.service_name)
        self.state: dict[str, Any] = copy.deepcopy(initial_state) if isinstance(initial_state, dict) else {}
        self.requests_log: deque[dict[str, Any]] = deque(maxlen=_MAX_WIRE_LOG_ENTRIES)
        self._httpd: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.host: str = self.config.host
        self.port: int = int(self.config.port)
        self.base_url: str = f"http://{self.host}:{self.port}" if self.port else ""

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._httpd is not None and self._thread is not None and self._thread.is_alive()

    def load_state(self, new_state: dict[str, Any]) -> None:
        with self._lock:
            self.state = copy.deepcopy(new_state)

    def update_config(self, new_config: MockEndpointConfig) -> bool:
        """Update config; returns True if socket restart is required (host/port changed)."""
        norm = new_config.normalized(service=self.service_name)
        with self._lock:
            need_restart = self.is_running and (
                norm.host != self.host
                or (norm.port != 0 and norm.port != self.port)
                or (not norm.enabled)
            )
            self.config = norm
        if need_restart:
            self.stop()
            if norm.enabled:
                self.start()
            return True
        return False

    def get_wire_logs(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self.requests_log)
        eff = max(1, min(int(limit), _MAX_WIRE_LOG_ENTRIES))
        return list(reversed(items[-eff:]))

    def start(self) -> str:
        with self._lock:
            if self.is_running:
                return self.base_url
            owner = self

            class _Handler(http.server.BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                    return

                def _dispatch(self, method: str) -> None:
                    start_ts = time.perf_counter()
                    parsed = urllib.parse.urlsplit(self.path)
                    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                    headers = {k: v for k, v in self.headers.items()}
                    raw_len = self.headers.get("Content-Length")
                    raw_body = b""
                    if raw_len:
                        try:
                            n = int(raw_len)
                            if n > 0:
                                raw_body = self.rfile.read(n)
                        except ValueError:
                            raw_body = b""
                    ctype = _header_ci(headers, "Content-Type").lower()
                    json_body: Any = None
                    form_data: dict[str, list[str]] = {}
                    if raw_body:
                        if "application/x-www-form-urlencoded" in ctype:
                            form_data = urllib.parse.parse_qs(
                                raw_body.decode("utf-8", errors="replace"),
                                keep_blank_values=True,
                            )
                        else:
                            try:
                                json_body = json.loads(raw_body.decode("utf-8"))
                            except ValueError:
                                json_body = None

                    lat_ms = owner.config.latency_ms
                    if lat_ms > 0 and parsed.path != "/_mock/status":
                        time.sleep(lat_ms / 1000.0)

                    with owner._lock:
                        status, payload, resp_headers = owner._handle_request_locked(
                            method=method,
                            path=parsed.path,
                            query=query,
                            headers=headers,
                            json_body=json_body,
                            form_data=form_data,
                        )
                        dur_ms = round((time.perf_counter() - start_ts) * 1000.0, 2)
                        owner.requests_log.append(
                            {
                                "timestamp": _now_iso(),
                                "method": method,
                                "path": parsed.path,
                                "query": parsed.query[:160] if parsed.query else "",
                                "status": int(status),
                                "duration_ms": dur_ms,
                            }
                        )

                    if isinstance(payload, (bytes, bytearray)):
                        body_bytes = bytes(payload)
                        default_ct = "application/octet-stream"
                    elif isinstance(payload, str):
                        body_bytes = payload.encode("utf-8")
                        default_ct = "text/plain; charset=utf-8"
                    else:
                        body_bytes = json.dumps(payload).encode("utf-8")
                        default_ct = "application/json; charset=utf-8"

                    self.send_response(status)
                    final_headers = dict(resp_headers or {})
                    if not any(k.lower() == "content-type" for k in final_headers):
                        final_headers["Content-Type"] = default_ct
                    final_headers["Content-Length"] = str(len(body_bytes))
                    final_headers["Connection"] = "close"
                    for hk, hv in final_headers.items():
                        self.send_header(hk, hv)
                    self.end_headers()
                    if method != "HEAD" and body_bytes:
                        self.wfile.write(body_bytes)

                def do_GET(self) -> None:  # noqa: N802
                    self._dispatch("GET")

                def do_HEAD(self) -> None:  # noqa: N802
                    self._dispatch("HEAD")

                def do_POST(self) -> None:  # noqa: N802
                    self._dispatch("POST")

                def do_PUT(self) -> None:  # noqa: N802
                    self._dispatch("PUT")

                def do_DELETE(self) -> None:  # noqa: N802
                    self._dispatch("DELETE")

            class _ReusableServer(http.server.ThreadingHTTPServer):
                allow_reuse_address = True
                daemon_threads = True

            httpd = _ReusableServer((self.config.host, int(self.config.port)), _Handler)
            self._httpd = httpd
            self.host = str(httpd.server_address[0])
            self.port = int(httpd.server_address[1])
            self.base_url = f"http://{self.host}:{self.port}"
            th = threading.Thread(
                target=httpd.serve_forever,
                kwargs={"poll_interval": 0.25},
                name=f"soclens-mock-{self.service_name}",
                daemon=True,
            )
            self._thread = th
            th.start()
            logger.info("Started %s mock HTTP API at %s", self.service_name, self.base_url)
            return self.base_url

    def stop(self) -> None:
        with self._lock:
            httpd = self._httpd
            th = self._thread
            self._httpd = None
            self._thread = None
            if self.config.port == 0:
                self.port = 0
                self.base_url = ""
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:
                pass
            try:
                httpd.server_close()
            except Exception:
                pass
        if th is not None and th.is_alive():
            th.join(timeout=2.0)

    def _handle_request_locked(
        self,
        *,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        json_body: Any,
        form_data: dict[str, list[str]],
    ) -> tuple[int, Any, dict[str, str]]:
        raise NotImplementedError


class MockRFHTTPServer(_ConfigurableMockHTTPServer):
    """Configurable local Recorded Future REST API mock server."""

    service_name = "rf"

    def _check_auth_locked(self, headers: Mapping[str, str]) -> bool:
        if not self.config.require_auth:
            return True
        expected = self.config.api_token
        rf_tok = _header_ci(headers, "X-RFToken").strip()
        auth = _header_ci(headers, "Authorization").strip()
        apikey = _header_ci(headers, "apikey").strip()
        bearer = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        return expected in (rf_tok, bearer, apikey) and bool(expected)

    def _resolve_playbook_alert(self, cat_path: str, aid: str) -> dict[str, Any] | None:
        pb = (self.state.get("playbook_alerts") or {}).get(aid)
        if pb is None:
            return None
        if _normalize_playbook_category_slug(str(pb.get("category") or "")) != _normalize_playbook_category_slug(cat_path):
            return None
        return pb

    def _handle_request_locked(
        self,
        *,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        json_body: Any,
        form_data: dict[str, list[str]],
    ) -> tuple[int, Any, dict[str, str]]:
        if path == "/_mock/status" and method == "GET":
            return (
                200,
                {
                    "ok": True,
                    "service": "recorded_future",
                    "alerts_v3_count": len(self.state.get("alerts_v3") or []),
                    "playbook_alerts_count": len(self.state.get("playbook_alerts") or {}),
                    "lists_count": len(self.state.get("lists") or {}),
                    "v2_entities_count": len(self.state.get("v2_entities") or {}),
                    "analyst_notes_count": len(self.state.get("analyst_notes") or []),
                    "requests_logged": len(self.requests_log),
                },
                {},
            )

        if not self._check_auth_locked(headers):
            return 401, _rf_error(401, "Invalid or missing Recorded Future mock API token", "Unauthorized"), {}

        # --- Watchlists / Entity Lists ---
        if path == "/list/search" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            filter_type = str(body.get("type") or "").strip().lower()
            filter_name = str(body.get("name") or "").strip().lower()
            limit = max(1, min(int(body.get("limit") or 100), 100))
            if self.config.page_size_cap:
                limit = min(limit, self.config.page_size_cap)
            results: list[dict[str, Any]] = []
            for lobj in (self.state.get("lists") or {}).values():
                info = lobj["info"]
                if filter_type and str(info.get("type") or "").lower() != filter_type:
                    continue
                if filter_name and filter_name not in str(info.get("name") or "").lower():
                    continue
                results.append(copy.deepcopy(info))
            results.sort(key=lambda item: str(item.get("name") or "").lower())
            return 200, results[:limit], {}

        if path == "/list/create" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            name = str(body.get("name") or "").strip()
            ltype = str(body.get("type") or "").strip().lower()
            if not name or not ltype:
                return 400, _rf_error(400, "Missing name or type", "Bad Request"), {}
            self.state["id_counter"] = int(self.state.get("id_counter") or 0) + 1
            lid = f"sim-list-{self.state['id_counter']}"
            now_s = _now_iso()
            info = {"id": lid, "name": name, "type": ltype, "created": now_s, "updated": now_s}
            self.state.setdefault("lists", {})[lid] = {
                "info": info,
                "entities": {},
                "tags_by_entity": {},
                "text_entries": [],
            }
            return 200, copy.deepcopy(info), {}

        if path.startswith("/list/"):
            rest = path[len("/list/") :]
            parts = rest.split("/", 1)
            if len(parts) == 2:
                lid = urllib.parse.unquote(parts[0])
                sub = parts[1]
                list_obj = (self.state.get("lists") or {}).get(lid)
                if list_obj is None:
                    return 404, _rf_error(404, f"List not found: {lid}", "Not Found"), {}
                ltype = list_obj["info"]["type"]
                if sub == "info" and method == "GET":
                    return 200, copy.deepcopy(list_obj["info"]), {}
                if sub == "status" and method == "GET":
                    size = len(list_obj["text_entries"]) if ltype == "text" else len(list_obj["entities"])
                    return 200, {"size": size, "status": "ready"}, {}
                if sub == "entities" and method == "GET":
                    return 200, copy.deepcopy(list(list_obj["entities"].values())), {}
                if sub in ("entitiesWithTags", "entities-with-tags") and method == "GET":
                    out_items: list[dict[str, Any]] = []
                    for eid, entry in list_obj["entities"].items():
                        it = copy.deepcopy(entry)
                        tags = list_obj["tags_by_entity"].get(eid, []) if ltype == "company" else []
                        it["tags"] = [{"id": f"enum:EntityListTag:{t}", "name": t} for t in tags]
                        out_items.append(it)
                    return 200, out_items, {}
                if sub in ("textEntries", "text-entries") and method == "GET":
                    return 200, list(list_obj["text_entries"]), {}
                if sub == "entity/add" and method == "POST":
                    body = json_body if isinstance(json_body, dict) else {}
                    ent = body.get("entity") or {}
                    eid = str(ent.get("id") or ent.get("name") or "").strip()
                    if not eid:
                        return 400, _rf_error(400, "Missing entity id/name", "Bad Request"), {}
                    ctx = body.get("context") if isinstance(body.get("context"), dict) else {}
                    existed = eid in list_obj["entities"]
                    list_obj["entities"][eid] = {
                        "entity": {
                            "id": eid,
                            "name": str(ent.get("name") or eid),
                            "type": str(ent.get("type") or ltype),
                        },
                        "context": copy.deepcopy(ctx),
                        "added": _now_iso(),
                        "status": "ready",
                    }
                    list_obj["info"]["updated"] = _now_iso()
                    return 200, {"result": "updated" if existed else "added"}, {}
                if sub == "entity/remove" and method == "POST":
                    body = json_body if isinstance(json_body, dict) else {}
                    ent = body.get("entity") or {}
                    eid = str(ent.get("id") or ent.get("name") or "").strip()
                    if eid in list_obj["entities"]:
                        del list_obj["entities"][eid]
                        list_obj["info"]["updated"] = _now_iso()
                        return 200, {"result": "removed"}, {}
                    return 200, {"result": "unchanged"}, {}
                if sub == "entity/tags" and method == "POST":
                    body = json_body if isinstance(json_body, dict) else {}
                    ent = body.get("entity") or {}
                    tags = [str(t) for t in (body.get("tags") or []) if str(t) in RF_AVAILABLE_ENTITY_TAGS]
                    eid = str(ent.get("id") or ent.get("name") or "").strip()
                    list_obj["tags_by_entity"][eid] = tags
                    return 200, {"entity_id": eid, "operation": {"status": "tags_updated", "tags_after": tags}}, {}

        # --- Entity Match ---
        if path == "/entity-match/match" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            nq = str(body.get("name") or "").strip().lower()
            types_q = {str(t).lower() for t in (body.get("type") or [])}
            limit = max(1, min(int(body.get("limit") or 10), 100))
            matched = [
                copy.deepcopy(it)
                for it in (self.state.get("entity_matches") or [])
                if (not types_q or str(it.get("type") or "").lower() in types_q)
                and (not nq or nq in str(it.get("name") or "").lower() or nq in str(it.get("id") or "").lower())
            ]
            return 200, matched[:limit], {}

        if path.startswith("/entity-match/entity/") and method == "GET":
            eid = urllib.parse.unquote(path[len("/entity-match/entity/") :].rstrip("/"))
            for it in self.state.get("entity_matches") or []:
                if it.get("id") == eid:
                    return 200, copy.deepcopy(it), {}
            return 404, _rf_error(404, f"Entity {eid} not found", "Not Found"), {}

        # --- Classic Alerts v3 & v2 ---
        if path == "/alert/v3" and method == "GET":
            all_alerts = list(self.state.get("alerts_v3") or [])
            ft = (query.get("freetext") or [""])[0].strip().lower()
            st_filter = {s.strip().lower() for raw_s in query.get("statusInPortal", []) for s in raw_s.split(",") if s.strip()}
            asg_filter = (query.get("assignee") or [""])[0].strip().lower()
            rule_filter = (query.get("alertRule") or [""])[0].strip().lower()
            trig_filter = (query.get("triggered") or [""])[0].strip()

            filtered: list[dict[str, Any]] = []
            for al in all_alerts:
                rev = _safe_dict(al.get("review"))
                rule = _safe_dict(al.get("rule"))
                if st_filter and str(rev.get("statusInPortal") or rev.get("status") or "").lower() not in st_filter:
                    continue
                if asg_filter and asg_filter not in str(rev.get("assignee") or "").lower():
                    continue
                if rule_filter and rule_filter != str(rule.get("id") or "").lower() and rule_filter not in str(rule.get("name") or "").lower():
                    continue
                if ft and ft not in json.dumps(al, ensure_ascii=False).lower():
                    continue
                if trig_filter and not self._matches_triggered_range(_safe_dict(al.get("log")).get("triggered"), trig_filter):
                    continue
                filtered.append(copy.deepcopy(al))

            offset = max(0, int((query.get("from") or ["0"])[0] or 0))
            limit = max(1, min(int((query.get("limit") or ["100"])[0] or 100), 1000))
            if self.config.page_size_cap:
                limit = min(limit, self.config.page_size_cap)
            sliced = filtered[offset : offset + limit]
            return (
                200,
                {
                    "data": {"results": sliced},
                    "counts": {"returned": len(sliced), "total": len(filtered)},
                },
                {},
            )

        if path == "/alert/v3/hits" and method == "GET":
            raw_ids = (query.get("ids") or [""])[0]
            wanted = {x.strip() for x in raw_ids.split(",") if x.strip()}
            hits: list[dict[str, Any]] = []
            for al in self.state.get("alerts_v3") or []:
                for h in _safe_list(al.get("hits")):
                    if isinstance(h, Mapping) and (not wanted or str(h.get("id") or "") in wanted or al["id"] in wanted):
                        h_copy = copy.deepcopy(dict(h))
                        h_copy["alert_id"] = al["id"]
                        hits.append(h_copy)
            return 200, {"data": {"results": hits, "hits": hits}}, {}

        if (path == "/alert/v3/image" or path.startswith("/alert/v3/image/")) and method == "GET":
            if path.startswith("/alert/v3/image/"):
                img_id = urllib.parse.unquote(path[len("/alert/v3/image/") :])
            else:
                img_id = str((query.get("id") or [""])[0]).strip()
            if not img_id:
                return 400, _rf_error(400, "Missing image id", "Bad Request"), {}
            return 200, _make_synthetic_card_png(seed_hex=hashlib.sha256(img_id.encode()).hexdigest()[:8]), {"Content-Type": "image/png"}

        if path.startswith("/alert/v3/") and method == "GET":
            aid = urllib.parse.unquote(path[len("/alert/v3/") :])
            for al in self.state.get("alerts_v3") or []:
                if al["id"] == aid:
                    return 200, {"data": copy.deepcopy(al)}, {}
            return 404, _rf_error(404, f"Alert {aid} not found", "Not Found"), {}

        if path == "/alert/v2/update" and method == "POST":
            if not isinstance(json_body, list):
                return 400, _rf_error(400, "Expected JSON array", "Bad Request"), {}
            success: list[str] = []
            errors: list[dict[str, Any]] = []
            by_id = {a["id"]: a for a in (self.state.get("alerts_v3") or [])}
            for item in json_body:
                if not isinstance(item, dict) or not item.get("id"):
                    errors.append({"error": "Missing alert id"})
                    continue
                aid = str(item["id"])
                target = by_id.get(aid)
                if target is None:
                    errors.append({"id": aid, "error": "Alert not found"})
                    continue
                rev = target.setdefault("review", {})
                if "statusInPortal" in item:
                    rev["statusInPortal"] = item["statusInPortal"]
                    rev["status"] = item["statusInPortal"]
                if "status" in item:
                    rev["status"] = item["status"]
                    rev["statusInPortal"] = item["status"]
                if "assignee" in item:
                    rev["assignee"] = item["assignee"]
                if "note" in item:
                    rev["note"] = item["note"]
                now_upd = _now_iso()
                log_obj = target.setdefault("log", {})
                log_obj["status_date"] = now_upd
                if "note" in item:
                    log_obj["note_date"] = now_upd
                if item.get("assignee") or rev.get("assignee"):
                    log_obj["status_change_by"] = str(item.get("assignee") or rev.get("assignee"))
                success.append(aid)
            return 200, {"success": success, "error": errors}, {}

        # --- Playbook Alerts ---
        if path == "/playbook-alert/search" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            cats = {str(c).strip().lower() for c in (body.get("category") or []) if str(c).strip()}
            statuses = {str(s).strip().lower() for s in (body.get("statuses") or []) if str(s).strip()}
            prios = {str(p).strip().lower() for p in (body.get("priority") or []) if str(p).strip()}
            entity_q = str(body.get("entity") or "").strip().lower()
            upd_range = body.get("updated_range") if isinstance(body.get("updated_range"), Mapping) else None
            cre_range = body.get("created_range") if isinstance(body.get("created_range"), Mapping) else None
            limit = max(1, min(int(body.get("limit") or 100), 1000))
            if self.config.page_size_cap:
                limit = min(limit, self.config.page_size_cap)

            rows: list[dict[str, Any]] = []
            for pb in (self.state.get("playbook_alerts") or {}).values():
                if cats and str(pb.get("category") or "").lower() not in cats:
                    continue
                if statuses and str(pb.get("status") or "").lower() not in statuses:
                    continue
                if prios and str(pb.get("priority") or "").lower() not in prios:
                    continue
                if entity_q and entity_q not in str(pb.get("title") or "").lower() and entity_q not in json.dumps(_safe_dict(pb.get("panel_status"))).lower():
                    continue
                if upd_range and not self._matches_pb_range(pb.get("updated") or pb.get("created"), upd_range):
                    continue
                if cre_range and not self._matches_pb_range(pb.get("created"), cre_range):
                    continue
                rows.append(
                    {
                        "playbook_alert_id": pb["playbook_alert_id"],
                        "category": pb["category"],
                        "priority": pb["priority"],
                        "status": pb["status"],
                        "assignee": pb.get("assignee", ""),
                        "title": pb["title"],
                        "created": pb.get("created"),
                        "updated": pb.get("updated"),
                        "risk_score": _safe_dict(pb.get("panel_status")).get("risk_score", 70),
                        "panel_status": copy.deepcopy(pb.get("panel_status") or {}),
                        "panel_evidence_summary": copy.deepcopy(pb.get("panel_evidence_summary") or {}),
                        "alert_rule": copy.deepcopy(pb.get("alert_rule") or {}),
                        "actions_taken": copy.deepcopy(pb.get("actions_taken") or []),
                        "organisation_id": pb.get("organisation_id", ""),
                        "organisation_name": pb.get("organisation_name", ""),
                    }
                )
            total = len(rows)
            sliced = rows[:limit]
            return (
                200,
                {
                    "data": sliced,
                    "counts": {"returned": len(sliced), "total": total},
                    "status": {"status_code": "Ok", "status_message": "Success"},
                },
                {},
            )

        if path.startswith("/playbook-alert/common/"):
            aid = urllib.parse.unquote(path[len("/playbook-alert/common/") :].rstrip("/"))
            pb = (self.state.get("playbook_alerts") or {}).get(aid)
            if pb is None:
                return 404, _rf_error(404, f"Playbook alert {aid} not found", "Not Found"), {}
            if method == "GET":
                det = {k: v for k, v in pb.items() if k != "images_b64"}
                return 200, {"data": copy.deepcopy(det), "status": {"status_code": "Ok", "status_message": "Success"}}, {}
            if method == "PUT":
                body = json_body if isinstance(json_body, dict) else {}
                if "category" in body:
                    return 400, _rf_error(400, "Unknown field 'category' on common update", "Bad Request"), {}
                for k in ("status", "priority", "assignee", "log_entry", "reopen"):
                    if k in body:
                        pb[k] = body[k]
                if "status" in body:
                    pb.setdefault("panel_status", {})["status"] = body["status"]
                if "priority" in body:
                    pb.setdefault("panel_status", {})["priority"] = body["priority"]
                pb["updated"] = _now_iso()
                pb.setdefault("panel_status", {})["updated"] = pb["updated"]
                if body.get("log_entry"):
                    pb.setdefault("panel_log_v2", []).insert(
                        0,
                        {
                            "id": f"sim-pb-log-{len(pb.get('panel_log_v2') or []) + 1}",
                            "author_name": str(body.get("assignee") or pb.get("assignee") or "Analyst"),
                            "created": pb["updated"],
                            "log_entry": str(body["log_entry"]),
                        },
                    )
                det = {k: v for k, v in pb.items() if k != "images_b64"}
                return 200, {"data": copy.deepcopy(det), "status": {"status_code": "Ok", "status_message": "Success"}}, {}

        if path.startswith("/playbook-alert/"):
            parts = [urllib.parse.unquote(p) for p in path[len("/playbook-alert/") :].strip("/").split("/")]
            if len(parts) == 4 and parts[2] == "image" and method == "GET":
                cat_path, aid, _, img_id = parts
                pb = self._resolve_playbook_alert(cat_path, aid)
                if pb is None:
                    return 404, _rf_error(404, "Playbook alert image not found", "Not Found"), {}
                b64 = _safe_dict(pb.get("images_b64")).get(img_id)
                if b64:
                    return 200, base64.b64decode(b64), {"Content-Type": "image/png"}
                return 200, _make_synthetic_card_png(seed_hex=hashlib.sha256(img_id.encode()).hexdigest()[:8]), {"Content-Type": "image/png"}
            if len(parts) == 2 and method in ("GET", "POST"):
                cat_path, aid = parts
                pb = self._resolve_playbook_alert(cat_path, aid)
                if pb is None:
                    return 404, _rf_error(404, f"Playbook alert {aid} not found", "Not Found"), {}
                det = {k: v for k, v in pb.items() if k != "images_b64"}
                return 200, {"data": copy.deepcopy(det), "status": {"status_code": "Ok", "status_message": "Success"}}, {}

        # --- Connect v2 ---
        if path.startswith("/v2/") and method in ("GET", "HEAD"):
            parts = [urllib.parse.unquote(p) for p in path[len("/v2/") :].rstrip("/").split("/") if p]
            if len(parts) == 2:
                etype, action_or_id = parts
                norm_t = etype.lower()
                if action_or_id == "fields":
                    return 200, {"data": {"fields": ["entity", "risk", "timestamps"]}}, {}
                if action_or_id == "riskrules":
                    return 200, {"data": {"results": [{"name": "simulatedThreatRule", "criticality": 3}]}}, {}
                if action_or_id == "risklist":
                    csv_rows: list[str] = ["Name,Risk,RiskString,EvidenceDetails"]
                    for ent in (self.state.get("v2_entities") or {}).values():
                        if ent.get("entity_type") == norm_t:
                            r = ent["record"]
                            csv_rows.append(f"{ent['value']},{r['risk']['score']},{r['risk']['riskString']},Simulated")
                    return 200, "\n".join(csv_rows).encode("utf-8"), {"Content-Type": "text/csv; charset=utf-8"}
                if action_or_id == "search":
                    q_text = ((query.get("freetext") or [""])[0] or (query.get("name") or [""])[0]).strip().lower()
                    limit = max(1, min(int((query.get("limit") or ["25"])[0] or 25), 100))
                    matches: list[dict[str, Any]] = []
                    for ent in (self.state.get("v2_entities") or {}).values():
                        if ent.get("entity_type") != norm_t:
                            continue
                        if q_text and q_text not in str(ent.get("value") or "").lower() and q_text not in json.dumps(ent.get("record") or {}).lower():
                            continue
                        matches.append(copy.deepcopy(ent["record"]))
                    return 200, {"data": {"results": matches[:limit]}}, {}
                clean_val = action_or_id.split(":", 1)[1] if ":" in action_or_id else action_or_id
                ent_obj = (self.state.get("v2_entities") or {}).get(f"{norm_t}::{clean_val.lower()}")
                if ent_obj is not None:
                    return 200, {"data": copy.deepcopy(ent_obj["record"])}, {}
                return (
                    200,
                    {
                        "data": {
                            "entity": {"id": f"{norm_t}:{clean_val}", "name": clean_val, "type": etype},
                            "risk": {
                                "score": 15,
                                "level": 1,
                                "riskString": "1/5",
                                "criticalityLabel": "Unusual",
                                "evidenceDetails": [],
                            },
                        }
                    },
                    {},
                )
            if len(parts) == 3 and parts[0] == "company" and parts[1] == "by_domain":
                dom = parts[2].lower()
                ent_obj = (self.state.get("v2_entities") or {}).get(f"company::{dom}")
                if ent_obj is not None:
                    return 200, {"data": copy.deepcopy(ent_obj["record"])}, {}
                return 200, {"data": {"entity": {"id": f"sim-comp:{dom}", "name": dom, "type": "Company"}}}, {}

        # --- SOAR v3 ---
        if path == "/soar/v3/enrichment" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            enrichment_results: list[dict[str, Any]] = []
            for ioc_type, values in body.items():
                if not isinstance(values, list):
                    continue
                for val in values:
                    s_val = str(val or "").strip()
                    ent_obj = (self.state.get("v2_entities") or {}).get(f"{ioc_type.lower()}::{s_val.lower()}")
                    if ent_obj:
                        rec_risk = _safe_dict(_safe_dict(ent_obj.get("record")).get("risk"))
                        score = int(rec_risk.get("score") or 65)
                        level = int(rec_risk.get("level") or 3)
                        crit = str(rec_risk.get("criticalityLabel") or "Suspicious")
                        evidence = [e.get("rule", "Simulated Sighting") for e in _safe_list(rec_risk.get("evidenceDetails"))]
                    else:
                        score, level, crit, evidence = 10, 1, "Benign / Unobserved in Mock", []
                    enrichment_results.append(
                        {
                            "entity": {"id": f"{ioc_type}:{s_val}", "name": s_val, "type": ioc_type},
                            "risk": {
                                "score": score,
                                "level": level,
                                "criticalityLabel": crit,
                                "rule": {"evidence": evidence},
                            },
                        }
                    )
            return 200, {"data": {"results": enrichment_results}}, {}

        if path == "/soar/v3/triage/contexts" and method == "GET":
            return 200, {"contexts": copy.deepcopy(list((self.state.get("soar_triage_contexts") or {}).values()))}, {}

        if path.startswith("/soar/v3/triage/contexts/") and method == "POST":
            ctx = urllib.parse.unquote(path[len("/soar/v3/triage/contexts/") :].rstrip("/"))
            ctx_cfg = (self.state.get("soar_triage_contexts") or {}).get(ctx)
            if ctx_cfg is None:
                return 404, _rf_error(404, f"Unknown SOAR triage context: {ctx}", "Not Found"), {}
            body = json_body if isinstance(json_body, dict) else {}
            thresh = int((query.get("threshold") or [str(ctx_cfg.get("threshold", 60))])[0] or 60)
            triage_rows: list[dict[str, Any]] = []
            for ioc_type, values in body.items():
                if not isinstance(values, list):
                    continue
                for val in values:
                    s_val = str(val or "").strip()
                    ent_obj = (self.state.get("v2_entities") or {}).get(f"{ioc_type.lower()}::{s_val.lower()}")
                    score = int(_safe_dict(_safe_dict(_safe_dict(ent_obj).get("record")).get("risk")).get("score") or 10)
                    level = 4 if score >= 80 else 3 if score >= 60 else 1
                    triage_rows.append(
                        {
                            "entity": {"id": f"{ioc_type}:{s_val}", "name": s_val, "type": ioc_type},
                            "verdict": score >= thresh,
                            "score": score,
                            "level": level,
                            "context": ctx,
                        }
                    )
            return 200, {"data": {"context": ctx, "threshold": thresh, "results": triage_rows}}, {}

        # --- Links Graph ---
        if path == "/links/search" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            q_ents = {str(e).strip().lower() for e in (body.get("entities") or []) if str(e).strip()}
            matched_links: list[dict[str, Any]] = []
            for edge in self.state.get("links") or []:
                src = str(edge.get("source") or "").lower()
                tgt = str(edge.get("target") or "").lower()
                if not q_ents or any(q in src or q in tgt for q in q_ents):
                    matched_links.append(copy.deepcopy(edge))
            return 200, {"data": matched_links[:50]}, {}

        if path.startswith("/links/metadata/") and method == "GET":
            return 200, {"data": ["Technical", "Insikt"]}, {}

        # --- Analyst Notes ---
        if path == "/analyst-note/search" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            ent_q = str(body.get("entity") or "").strip().lower()
            title_q = str(body.get("title") or "").strip().lower()
            topic_q = str(body.get("topic") or "").strip().lower()
            limit = max(1, min(int(body.get("limit") or 20), 200))
            matched_notes: list[dict[str, Any]] = []
            for note in self.state.get("analyst_notes") or []:
                attrs = _safe_dict(note.get("attributes"))
                blob = json.dumps(note, ensure_ascii=False).lower()
                if ent_q and ent_q not in blob:
                    continue
                if title_q and title_q not in str(attrs.get("title") or "").lower():
                    continue
                if topic_q and topic_q not in str(_safe_dict(attrs.get("topic")).get("name") or "").lower():
                    continue
                matched_notes.append(copy.deepcopy(note))
            return 200, {"data": matched_notes[:limit]}, {}

        if path.startswith("/analyst-note/") and method == "GET":
            nid = urllib.parse.unquote(path[len("/analyst-note/") :].rstrip("/"))
            for note in self.state.get("analyst_notes") or []:
                if note.get("id") == nid:
                    return 200, {"data": copy.deepcopy(note)}, {}
            return 404, _rf_error(404, f"Analyst note {nid} not found", "Not Found"), {}

        # --- Cases ---
        if path == "/case/search" and method == "POST":
            cases_list = copy.deepcopy(list((self.state.get("cases") or {}).values()))
            return 200, {"data": cases_list, "total_count": len(cases_list), "status": {"status_code": "Ok"}}, {}

        if path == "/case/lookup" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            ids = [str(x) for x in (body.get("ids") or [])]
            found = [copy.deepcopy(self.state["cases"][cid]) for cid in ids if cid in (self.state.get("cases") or {})]
            return 200, {"data": found, "status": {"status_code": "Ok"}}, {}

        if path == "/case/create" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            title = str(body.get("title") or body.get("name") or "").strip() or "Mock Investigation Case"
            self.state["id_counter"] = int(self.state.get("id_counter") or 0) + 1
            cid = f"sim-case-{self.state['id_counter']}"
            cobj = {
                "id": cid,
                "title": title,
                "name": title,
                "status": body.get("status", "Open"),
                "priority": body.get("priority", "Medium"),
                "description": body.get("description", ""),
                "assignee": body.get("assignee", ""),
                "created": _now_iso(),
                "updated": _now_iso(),
            }
            self.state.setdefault("cases", {})[cid] = cobj
            return 200, {"data": copy.deepcopy(cobj), "status": {"status_code": "Ok"}, **copy.deepcopy(cobj)}, {}

        if path == "/case/update" and method in ("PUT", "POST"):
            body = json_body if isinstance(json_body, dict) else {}
            cid = str(body.get("id") or "").strip()
            existing_case = (self.state.get("cases") or {}).get(cid)
            if existing_case is None:
                return 404, _rf_error(404, f"Case {cid} not found", "Not Found"), {}
            for k in ("status", "priority", "title", "name", "description", "assignee"):
                if k in body:
                    existing_case[k] = body[k]
            existing_case["updated"] = _now_iso()
            return 200, {"data": copy.deepcopy(existing_case), "status": {"status_code": "Ok"}, **copy.deepcopy(existing_case)}, {}

        if path == "/detection-rule/search" and method in ("GET", "POST"):
            rules = copy.deepcopy(self.state.get("detection_rules") or [])
            return 200, {"count": len(rules), "total_count": len(rules), "result": rules}, {}

        return 404, _rf_error(404, f"Unknown mock RF endpoint: {method} {path}", "Not Found"), {}

    @staticmethod
    def _matches_triggered_range(ts_val: Any, spec: str) -> bool:
        dt = _parse_iso_datetime(ts_val)
        if dt is None:
            return True
        now = _utc_now()
        clean = spec.strip()
        if clean.startswith("[") and "TO" in clean:
            inner = clean.strip("[]() ")
            lo_s, hi_s = [p.strip() for p in inner.split("TO", 1)]
            lo = _parse_iso_datetime(lo_s) if lo_s not in ("", "*") else None
            hi = _parse_iso_datetime(hi_s) if hi_s not in ("", "*") else None
            if lo and dt < lo:
                return False
            if hi and dt > hi:
                return False
            return True
        m_rel = re.fullmatch(r"-(\d+)([mhd])", clean.lower())
        if m_rel:
            qty = int(m_rel.group(1))
            unit = m_rel.group(2)
            delta = timedelta(minutes=qty) if unit == "m" else timedelta(hours=qty) if unit == "h" else timedelta(days=qty)
            return dt >= (now - delta)
        return True

    @staticmethod
    def _matches_pb_range(ts_val: Any, rng: Mapping[str, Any]) -> bool:
        dt = _parse_iso_datetime(ts_val)
        if dt is None:
            return True
        lo = _parse_iso_datetime(rng.get("from"))
        hi = _parse_iso_datetime(rng.get("until") or rng.get("to"))
        if lo and dt < lo:
            return False
        if hi and dt > hi:
            return False
        return True


class MockS1HTTPServer(_ConfigurableMockHTTPServer):
    """Configurable local SentinelOne Management API v2.1 mock server."""

    service_name = "s1"

    def _check_auth_locked(self, headers: Mapping[str, str]) -> bool:
        if not self.config.require_auth:
            return True
        expected = self.config.api_token
        auth = _header_ci(headers, "Authorization").strip()
        tok = ""
        if auth.lower().startswith("apitoken "):
            tok = auth[9:].strip()
        elif auth.lower().startswith("bearer "):
            tok = auth[7:].strip()
        return bool(expected) and tok == expected

    def _paginate_s1_locked(
        self,
        items: Sequence[dict[str, Any]],
        query: Mapping[str, list[str]],
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        raw_cursor = (query.get("cursor") or [""])[0].strip()
        offset = 0
        if raw_cursor:
            decoded = raw_cursor
            if not raw_cursor.isdigit() and not raw_cursor.startswith("offset:"):
                try:
                    decoded = base64.b64decode(raw_cursor, validate=True).decode("utf-8")
                except Exception:
                    decoded = raw_cursor
            if decoded.startswith("offset:"):
                try:
                    offset = max(0, int(decoded.split(":", 1)[1]))
                except ValueError:
                    offset = 0
            elif decoded.isdigit():
                offset = max(0, int(decoded))

        raw_limit = (query.get("limit") or ["1000"])[0].strip()
        try:
            limit = max(1, min(int(raw_limit), 1000))
        except ValueError:
            limit = 1000
        if self.config.page_size_cap:
            limit = min(limit, self.config.page_size_cap)

        total = len(items)
        sliced = copy.deepcopy(list(items[offset : offset + limit]))
        next_offset = offset + len(sliced)
        next_cursor = None
        if sliced and next_offset < total:
            next_cursor = base64.b64encode(f"offset:{next_offset}".encode("ascii")).decode("ascii")
        return sliced, {"nextCursor": next_cursor, "totalItems": total}

    def _filter_scoped_items(
        self,
        items: Sequence[dict[str, Any]],
        query: Mapping[str, list[str]],
        *,
        is_threat: bool = False,
        is_agent: bool = False,
        is_activity: bool = False,
    ) -> list[dict[str, Any]]:
        ids_q = {x.strip() for raw in query.get("ids", []) for x in raw.split(",") if x.strip()}
        acc_q = {x.strip() for raw in query.get("accountIds", []) for x in raw.split(",") if x.strip()}
        site_q = {x.strip() for raw in query.get("siteIds", []) for x in raw.split(",") if x.strip()}
        q_text = (query.get("query") or [""])[0].strip().lower()
        comp_q = ((query.get("computerNameContains") or [""])[0] or (query.get("computerName__contains") or [""])[0]).strip().lower()
        inc_q = {x.strip().lower() for raw in query.get("incidentStatuses", []) for x in raw.split(",") if x.strip()}
        verd_q = {x.strip().lower() for raw in query.get("analystVerdicts", []) for x in raw.split(",") if x.strip()}
        resolved_q = (query.get("resolved") or [""])[0].strip().lower()
        created_gte = _parse_iso_datetime((query.get("createdAt__gte") or [""])[0])
        created_lte = _parse_iso_datetime((query.get("createdAt__lte") or [""])[0])
        desc_q = (query.get("primaryDescription__contains") or [""])[0].strip().lower()
        threat_ids_q = {x.strip() for raw in query.get("threatIds", []) for x in raw.split(",") if x.strip()}
        agent_ids_q = {x.strip() for raw in query.get("agentIds", []) for x in raw.split(",") if x.strip()}
        is_active_q = (query.get("isActive") or [""])[0].strip().lower()
        infected_q = (query.get("infected") or [""])[0].strip().lower()

        out: list[dict[str, Any]] = []
        for it in items:
            if ids_q and str(it.get("id") or "") not in ids_q:
                continue
            ari = _safe_dict(it.get("agentRealtimeInfo"))
            adi = _safe_dict(it.get("agentDetectionInfo"))
            ti = _safe_dict(it.get("threatInfo") or it.get("alertInfo"))

            item_acc = str(it.get("accountId") or ari.get("accountId") or adi.get("accountId") or "")
            item_site = str(it.get("siteId") or ari.get("siteId") or adi.get("siteId") or "")
            if acc_q and item_acc not in acc_q:
                continue
            if site_q and item_site not in site_q:
                continue
            if comp_q:
                comp_name = str(it.get("computerName") or ari.get("agentComputerName") or adi.get("agentComputerName") or "").lower()
                if comp_q not in comp_name:
                    continue
            if is_threat and inc_q and str(ti.get("incidentStatus") or "").lower() not in inc_q:
                continue
            if is_threat and verd_q and str(ti.get("analystVerdict") or "").lower() not in verd_q:
                continue
            if is_threat and resolved_q in ("true", "false"):
                is_res = str(ti.get("incidentStatus") or "").lower() == "resolved"
                if (resolved_q == "true") != is_res:
                    continue
            if is_agent:
                if is_active_q in ("true", "false") and str(bool(it.get("isActive"))).lower() != is_active_q:
                    continue
                if infected_q in ("true", "false") and str(bool(it.get("infected"))).lower() != infected_q:
                    continue
            if is_activity:
                if desc_q and desc_q not in str(it.get("primaryDescription") or "").lower():
                    continue
                if threat_ids_q and str(it.get("threatId") or "") not in threat_ids_q:
                    continue
                if agent_ids_q and str(it.get("agentId") or "") not in agent_ids_q:
                    continue
            item_created = _parse_iso_datetime(ti.get("createdAt") or it.get("createdAt"))
            if created_gte and item_created and item_created < created_gte:
                continue
            if created_lte and item_created and item_created > created_lte:
                continue
            if q_text and q_text not in json.dumps(it, ensure_ascii=False).lower():
                continue
            out.append(it)
        return out

    def _handle_request_locked(
        self,
        *,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        json_body: Any,
        form_data: dict[str, list[str]],
    ) -> tuple[int, Any, dict[str, str]]:
        if path == "/_mock/status" and method == "GET":
            return (
                200,
                {
                    "ok": True,
                    "service": "sentinelone",
                    "threats_count": len(self.state.get("threats") or []),
                    "cloud_alerts_count": len(self.state.get("cloud_alerts") or []),
                    "sites_count": len(self.state.get("sites") or []),
                    "agents_count": len(self.state.get("agents") or []),
                    "dv_events_count": len(self.state.get("dv_events") or []),
                    "requests_logged": len(self.requests_log),
                },
                {},
            )

        if not self._check_auth_locked(headers):
            return 401, {"errors": [{"code": 401001, "title": "Unauthorized mock S1 token"}]}, {}

        prefix = "/web/api/v2.1/"
        if not path.startswith(prefix):
            return 404, {"errors": [{"code": 404001, "title": f"Unknown path {path}"}]}, {}
        sub = path[len(prefix) :].strip("/")
        body = json_body if isinstance(json_body, dict) else {}

        if sub == "system/info" and method == "GET":
            return 200, {"data": {"release": "24.2-mock", "version": "24.2.1-sim"}, "errors": []}, {}

        if sub == "accounts" and method == "GET":
            filtered = self._filter_scoped_items(self.state.get("accounts") or [], query)
            items, pag = self._paginate_s1_locked(filtered, query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        if sub == "sites" and method == "GET":
            filtered = self._filter_scoped_items(self.state.get("sites") or [], query)
            items, pag = self._paginate_s1_locked(filtered, query)
            return 200, {"data": {"sites": items}, "pagination": pag, "errors": []}, {}

        m_site = re.fullmatch(r"sites/([^/]+)", sub)
        if m_site and method == "GET":
            sid = urllib.parse.unquote(m_site.group(1))
            for s in self.state.get("sites") or []:
                if s.get("id") == sid:
                    return 200, {"data": copy.deepcopy(s), "errors": []}, {}
            return 404, {"errors": [{"code": 404001, "title": f"Site {sid} not found"}]}, {}

        if sub == "groups" and method == "GET":
            filtered = self._filter_scoped_items(self.state.get("groups") or [], query)
            items, pag = self._paginate_s1_locked(filtered, query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        if sub == "threats" and method == "GET":
            filtered = self._filter_scoped_items(self.state.get("threats") or [], query, is_threat=True)
            items, pag = self._paginate_s1_locked(filtered, query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        m_tl = re.fullmatch(r"threats/([^/]+)/timeline", sub)
        if m_tl and method == "GET":
            tid = urllib.parse.unquote(m_tl.group(1))
            items, pag = self._paginate_s1_locked(self.state.get("timelines", {}).get(tid, []), query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        m_notes = re.fullmatch(r"threats/([^/]+)/notes", sub)
        if m_notes and method == "GET":
            tid = urllib.parse.unquote(m_notes.group(1))
            raw_list = list(self.state.get("notes", {}).get(tid, []) or [])
            structured_notes: list[dict[str, Any]] = []
            for idx_n, entry_n in enumerate(raw_list, start=1):
                if isinstance(entry_n, Mapping):
                    structured_notes.append(dict(entry_n))
                elif str(entry_n or "").strip():
                    structured_notes.append(
                        {
                            "id": f"sim-s1-note-{idx_n}",
                            "text": str(entry_n).strip(),
                            "creator": "Simulated Analyst",
                            "creatorId": "sim-s1-analyst",
                            "createdAt": _now_iso(),
                        }
                    )
            items, pag = self._paginate_s1_locked(structured_notes, query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        if sub == "threats/notes" and method == "POST":
            flt = _safe_dict(body.get("filter"))
            ids = {str(x) for x in (flt.get("ids") or flt.get("threatIds") or []) if str(x).strip()}
            text = str(_safe_dict(body.get("data")).get("text") or "").strip()
            affected = 0
            now_s1 = _now_iso()
            for t in self.state.get("threats") or []:
                if t["id"] in ids:
                    affected += 1
                    t.setdefault("threatInfo", {})["noteExists"] = True
                    note_bucket = self.state.setdefault("notes", {}).setdefault(t["id"], [])
                    note_bucket.append(
                        {
                            "id": f"sim-s1-note-{len(note_bucket) + 1}",
                            "text": text,
                            "creator": "Simulated Analyst",
                            "creatorId": "sim-s1-analyst",
                            "createdAt": now_s1,
                        }
                    )
                    self.state.setdefault("timelines", {}).setdefault(t["id"], []).append(
                        {
                            "id": f"sim-tl-note-{len(self.state['timelines'][t['id']]) + 1}",
                            "activityType": 4099,
                            "primaryDescription": text,
                            "createdAt": now_s1,
                        }
                    )
            return 200, {"data": {"affected": affected}, "errors": []}, {}

        if sub == "threats/analyst-verdict" and method == "POST":
            ids = {str(x) for x in (_safe_dict(body.get("filter")).get("ids") or []) if str(x).strip()}
            verdict = str(_safe_dict(body.get("data")).get("analystVerdict") or "").strip()
            affected = 0
            for t in self.state.get("threats") or []:
                if t["id"] in ids:
                    t.setdefault("threatInfo", {})["analystVerdict"] = verdict
                    t["threatInfo"]["updatedAt"] = _now_iso()
                    affected += 1
            return 200, {"data": {"affected": affected}, "errors": []}, {}

        if sub == "threats/incident" and method == "POST":
            ids = {str(x) for x in (_safe_dict(body.get("filter")).get("ids") or []) if str(x).strip()}
            status = str(_safe_dict(body.get("data")).get("incidentStatus") or "").strip()
            affected = 0
            for t in self.state.get("threats") or []:
                if t["id"] in ids:
                    t.setdefault("threatInfo", {})["incidentStatus"] = status
                    t["threatInfo"]["updatedAt"] = _now_iso()
                    t.setdefault("agentRealtimeInfo", {})["agentInfected"] = status != "resolved"
                    affected += 1
            return 200, {"data": {"affected": affected}, "errors": []}, {}

        if sub == "cloud-detection/alerts" and method == "GET":
            filtered = self._filter_scoped_items(self.state.get("cloud_alerts") or [], query, is_threat=True)
            items, pag = self._paginate_s1_locked(filtered, query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        if sub in ("cloud-detection/alerts/analyst-verdict", "cloud-detection/alerts/incident") and method == "POST":
            ids = {str(x) for x in (_safe_dict(body.get("filter")).get("ids") or []) if str(x).strip()}
            d = _safe_dict(body.get("data"))
            affected = 0
            for a in self.state.get("cloud_alerts") or []:
                if a["id"] in ids:
                    ai = a.setdefault("alertInfo", {})
                    if "analystVerdict" in d:
                        ai["analystVerdict"] = d["analystVerdict"]
                    if "incidentStatus" in d:
                        ai["incidentStatus"] = d["incidentStatus"]
                    ai["updatedAt"] = _now_iso()
                    affected += 1
            return 200, {"data": {"affected": affected}, "errors": []}, {}

        if sub == "agents" and method == "GET":
            filtered = self._filter_scoped_items(self.state.get("agents") or [], query, is_agent=True)
            items, pag = self._paginate_s1_locked(filtered, query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        if sub == "agents/count" and method == "GET":
            filtered = self._filter_scoped_items(self.state.get("agents") or [], query, is_agent=True)
            return 200, {"data": {"total": len(filtered)}, "errors": []}, {}

        if sub == "activities" and method == "GET":
            filtered = self._filter_scoped_items(self.state.get("activities") or [], query, is_activity=True)
            items, pag = self._paginate_s1_locked(filtered, query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        if sub == "dv/init-query" and method == "POST":
            qtext = str(body.get("query") or "").strip()
            if not qtext:
                return 400, {"errors": [{"code": 400010, "title": "query is required"}]}, {}
            self.state["id_counter"] = int(self.state.get("id_counter") or 0) + 1
            qid = f"sim-dv-{self.state['id_counter']}"
            matched = self._match_dv_events(qtext)
            self.state.setdefault("dv_queries", {})[qid] = {
                "queryId": qid,
                "query": qtext,
                "responseState": "FINISHED",
                "progressStatus": 100,
                "events": matched,
            }
            return 200, {"data": {"queryId": qid}, "errors": []}, {}

        if sub == "dv/query-status" and method == "GET":
            qid = (query.get("queryId") or [""])[0].strip()
            qobj = (self.state.get("dv_queries") or {}).get(qid)
            if qobj is None:
                return 404, {"errors": [{"code": 404001, "title": f"Unknown DV queryId: {qid}"}]}, {}
            return (
                200,
                {"data": {"queryId": qid, "responseState": qobj["responseState"], "progressStatus": qobj["progressStatus"]}, "errors": []},
                {},
            )

        if sub == "dv/events" and method == "GET":
            qid = (query.get("queryId") or [""])[0].strip()
            qobj = (self.state.get("dv_queries") or {}).get(qid)
            if qobj is None:
                return 404, {"errors": [{"code": 404001, "title": f"Unknown DV queryId: {qid}"}]}, {}
            items, pag = self._paginate_s1_locked(qobj["events"], query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        return 404, {"errors": [{"code": 404001, "title": f"Unknown mock S1 endpoint: {method} {path}"}]}, {}

    def _match_dv_events(self, dv_query: str) -> list[dict[str, Any]]:
        events = self.state.get("dv_events") or []
        tokens = [
            t.strip(" \"'()=").lower()
            for t in re.split(r"[\s|]+|(?:contains|in|=|AND|OR)", dv_query, flags=re.IGNORECASE)
            if len(t.strip(" \"'()=")) >= 3
        ]
        # Remove S1 field identifier prefixes so searches like SrcProcName contains "powershell" match cleanly
        noise = {"srcprocname", "tgtprocname", "eventtype", "agentname", "dstip", "srcproccmdline", "endpointname", "sha256", "dnsrequest"}
        terms = [t for t in tokens if t not in noise]
        if not terms:
            return copy.deepcopy(events[:50])
        matched = [
            copy.deepcopy(ev)
            for ev in events
            if any(term in json.dumps(ev, ensure_ascii=False).lower() for term in terms)
        ]
        return matched[:50]


# ---------------------------------------------------------------------------
# Mock API Lifecycle Manager & Isolation Controller
# ---------------------------------------------------------------------------


class MockAPIManager:
    """Coordinates sanitized dataset synthesis, fake RF/S1 HTTP servers, and profile isolation."""

    def __init__(self, workspace_dir: Path) -> None:
        self._lock = threading.RLock()
        self.workspace_dir = Path(workspace_dir)
        self.mock_dir = self.workspace_dir / ".soclens_cache" / "mock_api"
        self.config_path = self.mock_dir / "config.json"
        self.mock_key_path = self.mock_dir / ".mock_api.key"
        self.bundle_path = self.mock_dir / "bundle.json"
        self.isolated_db_path = self.mock_dir / "mock_soclens.db"

        self.rf_config = MockEndpointConfig(enabled=True, host="127.0.0.1", port=0).normalized(service="rf")
        self.s1_config = MockEndpointConfig(enabled=True, host="127.0.0.1", port=0).normalized(service="s1")
        self.shift_timestamps_to_now: bool = True
        self.force_open_statuses: bool = False
        self.source_mode: str = "active_db"
        self.source_profile: str = ""
        self.previous_profile_name: str = ""
        self.auto_start: bool = False
        self.isolated_pg_db_name: str = ""
        self.seed: str = secrets.token_hex(16)
        self.bundle: dict[str, Any] = {"meta": {}, "rf": {}, "s1": {}}

        self._load_persisted_state()

        self.rf_server = MockRFHTTPServer(self.rf_config, self.bundle.get("rf"))
        self.s1_server = MockS1HTTPServer(self.s1_config, self.bundle.get("s1"))

    def _get_or_create_mock_key_locked(self) -> bytes:
        self.mock_dir.mkdir(parents=True, exist_ok=True)
        if self.mock_key_path.is_file():
            try:
                raw_b64 = self.mock_key_path.read_text(encoding="utf-8").strip()
                key = base64.b64decode(raw_b64.encode("ascii"))
                if len(key) == 32:
                    return key
            except Exception:
                pass
        key = os.urandom(32)
        self.mock_key_path.write_text(base64.b64encode(key).decode("ascii") + "\n", encoding="utf-8")
        if os.name != "nt":
            try:
                os.chmod(self.mock_key_path, 0o600)
            except OSError:
                pass
        return key

    def _decrypt_config_envelope(self, raw_cfg: Mapping[str, Any]) -> Mapping[str, Any] | None:
        if raw_cfg.get("format") != "soclens-mock-config-v1":
            return raw_cfg
        if not self.mock_key_path.is_file():
            return None
        key_b64 = self.mock_key_path.read_text(encoding="utf-8").strip()
        key = base64.b64decode(key_b64.encode("ascii"))
        nonce = base64.b64decode(str(raw_cfg.get("nonce") or "").encode("ascii"))
        ciphertext = base64.b64decode(str(raw_cfg.get("ciphertext") or "").encode("ascii"))
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, b"soclens-mock-config-v1")
        parsed = json.loads(plaintext.decode("utf-8"))
        return parsed if isinstance(parsed, Mapping) else None

    def _load_persisted_state(self) -> None:
        if self.config_path.is_file():
            try:
                raw_outer = json.loads(self.config_path.read_text(encoding="utf-8"))
                raw_cfg = (
                    self._decrypt_config_envelope(raw_outer)
                    if isinstance(raw_outer, Mapping)
                    else None
                )
                if isinstance(raw_cfg, Mapping):
                    self.rf_config = MockEndpointConfig.from_mapping(raw_cfg.get("rf"), service="rf")
                    self.s1_config = MockEndpointConfig.from_mapping(raw_cfg.get("s1"), service="s1")
                    self.shift_timestamps_to_now = bool(raw_cfg.get("shift_timestamps_to_now", True))
                    self.force_open_statuses = bool(raw_cfg.get("force_open_statuses", False))
                    self.source_mode = str(raw_cfg.get("source_mode") or "active_db")
                    self.source_profile = str(raw_cfg.get("source_profile") or "")
                    self.previous_profile_name = str(raw_cfg.get("previous_profile_name") or "")
                    self.auto_start = bool(raw_cfg.get("auto_start", False))
                    self.isolated_pg_db_name = str(raw_cfg.get("isolated_pg_db_name") or "")
                    if str(raw_cfg.get("seed") or "").strip():
                        self.seed = str(raw_cfg["seed"]).strip()
            except Exception as exc:
                logger.warning("Unable to load mock API config cleanly: %s", exc)

        if self.bundle_path.is_file():
            try:
                raw_b = json.loads(self.bundle_path.read_text(encoding="utf-8"))
                if isinstance(raw_b, Mapping) and isinstance(raw_b.get("rf"), Mapping) and isinstance(raw_b.get("s1"), Mapping):
                    self.bundle = {
                        "meta": dict(raw_b.get("meta") or {}),
                        "rf": dict(raw_b["rf"]),
                        "s1": dict(raw_b["s1"]),
                    }
            except Exception as exc:
                logger.warning("Unable to load mock API bundle cleanly: %s", exc)

    def _persist_config_locked(self) -> None:
        self.mock_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "rf": self.rf_config.to_dict(),
            "s1": self.s1_config.to_dict(),
            "shift_timestamps_to_now": self.shift_timestamps_to_now,
            "force_open_statuses": self.force_open_statuses,
            "source_mode": self.source_mode,
            "source_profile": self.source_profile,
            "previous_profile_name": self.previous_profile_name,
            "auto_start": self.auto_start,
            "isolated_pg_db_name": self.isolated_pg_db_name,
            "seed": self.seed,
        }
        key = self._get_or_create_mock_key_locked()
        nonce = os.urandom(12)
        encrypted = AESGCM(key).encrypt(
            nonce,
            json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            b"soclens-mock-config-v1",
        )
        envelope = {
            "format": "soclens-mock-config-v1",
            "cipher": "AES-256-GCM",
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(encrypted).decode("ascii"),
        }
        self.config_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        if os.name != "nt":
            try:
                os.chmod(self.config_path, 0o600)
            except OSError:
                pass

    def _persist_bundle_locked(self) -> None:
        self.mock_dir.mkdir(parents=True, exist_ok=True)
        self.bundle_path.write_text(json.dumps(self.bundle, ensure_ascii=False), encoding="utf-8")

    def ensure_generated(self, storage: Any = None) -> dict[str, Any]:
        with self._lock:
            if not self.bundle.get("meta"):
                return self.generate_from_db(storage=storage)
            return self.get_status()

    def _resolve_source_storage(
        self,
        *,
        active_storage: Any,
        source_profile: str | None = None,
    ) -> tuple[Any, bool]:
        """Return (StorageManager, should_dispose_after_read)."""
        clean_prof = str(source_profile or "").strip()
        if not clean_prof:
            return active_storage, False
        from soclens.settings import get_profile_settings
        from soclens.storage import DatabaseConfig, StorageManager

        prof_vals = get_profile_settings(profile=clean_prof)
        raw_port = str(prof_vals.get("db_port") or "").strip()
        cfg = DatabaseConfig(
            backend=str(prof_vals.get("db_backend") or ""),
            sqlite_path=prof_vals.get("db_sqlite_path") or (self.workspace_dir / ".soclens_cache" / "soclens.db"),
            dsn=prof_vals.get("db_dsn"),
            host=str(prof_vals.get("db_host") or ""),
            port=int(raw_port) if raw_port.isdigit() else None,
            database=str(prof_vals.get("db_name") or ""),
            username=str(prof_vals.get("db_user") or ""),
            password=str(prof_vals.get("db_password") or ""),
            ssl_mode=str(prof_vals.get("db_ssl_mode") or ""),
            ssl_ca=prof_vals.get("db_ssl_ca"),
            ssl_cert=prof_vals.get("db_ssl_cert"),
            ssl_key=prof_vals.get("db_ssl_key"),
            profile_name=clean_prof,
        )
        stor = StorageManager(cfg)
        return stor, True

    def generate_from_db(
        self,
        *,
        storage: Any = None,
        source_profile: str | None = None,
        shift_timestamps_to_now: bool | None = None,
        force_open_statuses: bool | None = None,
        include_baseline_if_empty: bool = True,
        new_seed: bool = True,
    ) -> dict[str, Any]:
        """Read DB data, pseudonymize into a sanitized mock dataset, and hot-reload servers."""
        with self._lock:
            if shift_timestamps_to_now is not None:
                self.shift_timestamps_to_now = bool(shift_timestamps_to_now)
            if force_open_statuses is not None:
                self.force_open_statuses = bool(force_open_statuses)
            if source_profile is not None:
                self.source_profile = str(source_profile).strip()
                self.source_mode = "profile_db" if self.source_profile else "active_db"
            if new_seed or not self.seed:
                self.seed = secrets.token_hex(16)
            eff_shift = self.shift_timestamps_to_now
            eff_open = self.force_open_statuses
            eff_prof = self.source_profile
            eff_seed = self.seed

        src_stor, owns_stor = self._resolve_source_storage(
            active_storage=storage,
            source_profile=eff_prof or None,
        )
        try:
            raw_source = MockDataSynthesizer.load_raw_source_from_storage(src_stor)
        finally:
            if owns_stor and src_stor is not None:
                try:
                    src_stor.dispose()
                except Exception:
                    pass

        synth = MockDataSynthesizer(seed=eff_seed)
        bundle = synth.synthesize_from_raw(
            raw_source,
            shift_timestamps_to_now=eff_shift,
            force_open_statuses=eff_open,
            include_baseline_if_empty=include_baseline_if_empty,
        )

        with self._lock:
            self.bundle = bundle
            self._persist_bundle_locked()
            self._persist_config_locked()
            self.rf_server.load_state(bundle["rf"])
            self.s1_server.load_state(bundle["s1"])
        return self.get_status()

    def configure_endpoints(
        self,
        *,
        rf: Mapping[str, Any] | None = None,
        s1: Mapping[str, Any] | None = None,
        shift_timestamps_to_now: bool | None = None,
        force_open_statuses: bool | None = None,
    ) -> dict[str, Any]:
        """Update endpoint configurations and restart/rebind active servers if needed."""
        with self._lock:
            if isinstance(rf, Mapping):
                merged_rf = {**self.rf_config.to_dict(), **dict(rf)}
                self.rf_config = MockEndpointConfig.from_mapping(merged_rf, service="rf")
                self.rf_server.update_config(self.rf_config)
            if isinstance(s1, Mapping):
                merged_s1 = {**self.s1_config.to_dict(), **dict(s1)}
                self.s1_config = MockEndpointConfig.from_mapping(merged_s1, service="s1")
                self.s1_server.update_config(self.s1_config)
            if shift_timestamps_to_now is not None:
                self.shift_timestamps_to_now = bool(shift_timestamps_to_now)
            if force_open_statuses is not None:
                self.force_open_statuses = bool(force_open_statuses)
            self._persist_config_locked()
        return self.get_status()

    def start(
        self,
        *,
        service: str = "both",
        storage: Any = None,
        include_tokens: bool = True,
    ) -> dict[str, Any]:
        """Start RF and/or S1 mock HTTP server(s)."""
        self.ensure_generated(storage=storage)
        svc = service.strip().lower()
        with self._lock:
            if svc in ("both", "rf") and self.rf_config.enabled:
                self.rf_server.load_state(self.bundle.get("rf") or {})
                self.rf_server.start()
            if svc in ("both", "s1") and self.s1_config.enabled:
                self.s1_server.load_state(self.bundle.get("s1") or {})
                self.s1_server.start()
            self._persist_config_locked()
        return self.get_status(include_tokens=include_tokens)

    def start_if_configured(self, *, service: str = "both", storage: Any = None) -> dict[str, Any] | None:
        """Auto-start configured mock HTTP server(s) when enabled, tolerating external listeners."""
        with self._lock:
            if not self.auto_start:
                return None
        self.ensure_generated(storage=storage)
        svc = service.strip().lower()
        with self._lock:
            for key, enabled, server, cfg in (
                ("rf", svc in ("both", "rf") and self.rf_config.enabled, self.rf_server, self.rf_config),
                ("s1", svc in ("both", "s1") and self.s1_config.enabled, self.s1_server, self.s1_config),
            ):
                if not enabled or server.is_running:
                    continue
                server.load_state(self.bundle.get(key) or {})
                try:
                    server.start()
                except OSError as exc:
                    logger.info(
                        "Mock %s endpoint %s:%d already bound or unavailable (%s); reusing external listener if running.",
                        key.upper(),
                        cfg.host,
                        cfg.port,
                        exc,
                    )
        return self.get_status()

    def stop(self, *, service: str = "both") -> dict[str, Any]:
        svc = service.strip().lower()
        with self._lock:
            if svc in ("both", "rf"):
                self.rf_server.stop()
            if svc in ("both", "s1"):
                self.s1_server.stop()
            self._persist_config_locked()
        return self.get_status()

    def inject_live_event(
        self,
        *,
        kind: str = "rf_v3",
        title: str | None = None,
        indicator: str | None = None,
        priority: str = "High",
        hostname: str | None = None,
    ) -> dict[str, Any]:
        """Inject a brand-new synthetic alert/threat at the current UTC time into running servers."""
        clean_kind = kind.strip().lower()
        now_s = _now_iso()
        suffix = secrets.token_hex(4)

        with self._lock:
            self.ensure_generated()
            if clean_kind in ("rf_v3", "rf", "rf_alert"):
                dom = self._sanitize_test_indicator(indicator, fallback=f"live-{suffix}.sim-threat.invalid")
                al_id = f"sim-rf-live-{suffix}"
                al_title = title.strip() if title and title.strip() else f"Live Synthetic RF Alert ({dom})"
                new_al = {
                    "id": al_id,
                    "type": "alert",
                    "title": al_title,
                    "url": {"portal": f"https://rf-mock.local/live/alerts/{al_id}", "api": f"/alert/v3/{al_id}"},
                    "rule": {"id": "sim-rule-live", "name": "Live Synthetic Detection Rule", "use_case_deprecation": {"is_deprecated": False}},
                    "review": {"status": "New", "statusInPortal": "New", "priority": priority or "High", "assignee": ""},
                    "log": {"triggered": now_s, "status_date": now_s},
                    "owner_organisation_details": {"organisations": [{"organisation_id": "uhash:simorg-live", "organisation_name": "Meridian Live Test Org"}]},
                    "enriched_entities": [{"entity": {"id": f"idn:{dom}", "name": dom, "type": "InternetDomainName"}, "risk": {"score": 88, "level": 4}}],
                    "hits": [{"id": f"sim-hit-{suffix}", "document": {"title": al_title, "url": f"https://{dom}/sim/{suffix}", "published": now_s, "fragment": f"Live injected synthetic indicator {dom}"}, "entities": [{"id": f"idn:{dom}", "name": dom, "type": "InternetDomainName"}]}],
                    "triggered_by": [{"id": f"idn:{dom}", "name": dom, "type": "InternetDomainName"}],
                    "ai_insights": {"text": f"Live injected RF synthetic alert for {dom}.", "status": "ok"},
                }
                for st in (self.bundle.setdefault("rf", {}), self.rf_server.state):
                    st.setdefault("alerts_v3", []).insert(0, copy.deepcopy(new_al))
                    st.setdefault("v2_entities", {})[f"domain::{dom.lower()}"] = {
                        "key": f"domain::{dom.lower()}",
                        "entity_type": "domain",
                        "value": dom,
                        "record": {
                            "entity": {"id": f"idn:{dom}", "name": dom, "type": "InternetDomainName"},
                            "risk": {"score": 88, "level": 4, "riskString": "4/5", "criticalityLabel": "Very Malicious", "evidenceDetails": [{"rule": "Live Synthetic Injection", "criticality": 4, "evidenceString": f"Injected at {now_s}"}]},
                        },
                    }
                    st.setdefault("analyst_notes", []).insert(
                        0,
                        {
                            "id": f"sim-note-live-{suffix}",
                            "attributes": {
                                "title": f"Live Synthetic Threat Brief: {dom}",
                                "text": f"Synthetic live-injected RF note covering indicator {dom} triggered at {now_s}.",
                                "published": now_s,
                                "topic": {"id": "sim-topic-live", "name": "Live Exercise"},
                                "note_entities": [{"id": f"idn:{dom}", "name": dom, "type": "InternetDomainName"}],
                                "labels": [{"id": "sim-lbl-live", "name": "Live-Injected"}],
                            },
                            "source": {"id": "sim-insikt", "name": "Simulated Exercise Feed"},
                        },
                    )
                self._persist_bundle_locked()
                return {"ok": True, "kind": "rf_v3", "id": al_id, "item": new_al}

            if clean_kind in ("rf_playbook", "playbook"):
                pb_id = f"sim-pb-live-{suffix}"
                dom = self._sanitize_test_indicator(indicator, fallback=f"brand-typo-{suffix}.sim-threat.invalid")
                pb_title = title.strip() if title and title.strip() else dom
                png_b64 = base64.b64encode(_make_synthetic_card_png(seed_hex=suffix.ljust(8, "0"))).decode("ascii")
                sc_id = f"sim-img-live-{suffix}"
                new_pb = {
                    "playbook_alert_id": pb_id,
                    "category": "domain_abuse",
                    "priority": priority or "High",
                    "status": "New",
                    "assignee": "",
                    "title": pb_title,
                    "created": now_s,
                    "updated": now_s,
                    "rule_id": "sim-pbrule-live",
                    "organisation_id": "sim-org-live",
                    "organisation_name": "Meridian Live Test Org",
                    "alert_rule": {"id": "sim-pbrule-live", "label": "Live Synthetic Domain Abuse"},
                    "actions_taken": [],
                    "panel_status": {
                        "entity_name": dom,
                        "category": "domain_abuse",
                        "status": "New",
                        "priority": priority or "High",
                        "risk_score": 85,
                        "case_rule_label": "Live Synthetic Domain Abuse",
                        "targets": ["brand-live.sim-corp.test"],
                        "attackers": [],
                        "created": now_s,
                        "updated": now_s,
                    },
                    "panel_evidence_summary": {
                        "targets": ["brand-live.sim-corp.test"],
                        "resolved_ips": ["198.51.100.99"],
                        "screenshots": [{"image_id": sc_id, "description": "Live synthetic capture", "created": now_s, "availability": "available", "tag": "live"}],
                    },
                    "images_b64": {sc_id: png_b64},
                }
                for st in (self.bundle.setdefault("rf", {}), self.rf_server.state):
                    st.setdefault("playbook_alerts", {})[pb_id] = copy.deepcopy(new_pb)
                self._persist_bundle_locked()
                det_view = {k: v for k, v in new_pb.items() if k != "images_b64"}
                return {"ok": True, "kind": "rf_playbook", "id": pb_id, "item": det_view}

            if clean_kind in ("s1_threat", "s1", "sentinelone"):
                thr_id = f"sim-s1-live-{suffix}"
                host = self._sanitize_test_host(hostname, fallback=f"wkstn-live-{suffix}.ad.sim-corp.test")
                ag_id = f"sim-ag-live-{suffix}"
                sha256_val = hashlib.sha256(thr_id.encode()).hexdigest()
                sha1_val = hashlib.sha1(thr_id.encode()).hexdigest()
                thr_title = title.strip() if title and title.strip() else "Live Synthetic Suspicious Binary"
                new_thr = {
                    "id": thr_id,
                    "agentDetectionInfo": {
                        "accountId": "980000000000009999",
                        "accountName": "Meridian Live Test Org",
                        "siteId": "990000000000009999",
                        "siteName": "SIM-SITE-LIVE",
                        "agentDomain": "ad.sim-corp.test",
                        "agentIpV4": "10.240.99.42",
                        "agentLastLoggedInUserName": "simuser_live",
                        "agentOsName": "Windows 11 Pro",
                        "agentUuid": ag_id,
                    },
                    "agentRealtimeInfo": {
                        "accountId": "980000000000009999",
                        "accountName": "Meridian Live Test Org",
                        "siteId": "990000000000009999",
                        "siteName": "SIM-SITE-LIVE",
                        "agentId": ag_id,
                        "agentComputerName": host,
                        "agentInfected": True,
                        "agentIsActive": True,
                        "agentOsType": "windows",
                        "agentOsName": "Windows 11 Pro",
                    },
                    "threatInfo": {
                        "threatId": thr_id,
                        "threatName": thr_title,
                        "classification": "Malware",
                        "confidenceLevel": "malicious",
                        "severity": (priority or "high").lower(),
                        "incidentStatus": "unresolved",
                        "analystVerdict": "undefined",
                        "mitigationStatus": "mitigated",
                        "filePath": "C:\\ProgramData\\SimCorp\\Downloads\\sim_beacon.exe",
                        "commandLine": "powershell.exe -NoProfile -Command Invoke-SimCheck",
                        "sha1": sha1_val,
                        "sha256": sha256_val,
                        "processUser": "SIMCORP\\simuser_live",
                        "originatorProcess": "explorer.exe",
                        "createdAt": now_s,
                        "updatedAt": now_s,
                    },
                    "indicators": [{"category": "Execution", "description": f"Live synthetic S1 indicator on {host}", "ids": [9001]}],
                    "mitigationStatus": [{"status": "success", "action": "kill"}],
                }
                new_agent = {
                    "id": ag_id,
                    "uuid": ag_id,
                    "computerName": host,
                    "osType": "windows",
                    "siteId": "990000000000009999",
                    "siteName": "SIM-SITE-LIVE",
                    "accountId": "980000000000009999",
                    "isActive": True,
                    "infected": True,
                    "networkStatus": "connected",
                    "lastActiveDate": now_s,
                }
                new_dv = {
                    "id": f"sim-dv-live-{suffix}",
                    "eventType": "Process Creation",
                    "processName": "sim_beacon.exe",
                    "processCmd": "powershell.exe -NoProfile -Command Invoke-SimCheck",
                    "processImageSha256": sha256_val,
                    "agentName": host,
                    "siteId": "990000000000009999",
                    "createdAt": now_s,
                }
                for st in (self.bundle.setdefault("s1", {}), self.s1_server.state):
                    st.setdefault("threats", []).insert(0, copy.deepcopy(new_thr))
                    st.setdefault("agents", []).insert(0, copy.deepcopy(new_agent))
                    st.setdefault("dv_events", []).insert(0, copy.deepcopy(new_dv))
                    st.setdefault("timelines", {})[thr_id] = [
                        {"id": f"sim-tl-live-{suffix}", "activityType": 4001, "primaryDescription": f"Live synthetic threat detected on {host}", "createdAt": now_s}
                    ]
                self._persist_bundle_locked()
                return {"ok": True, "kind": "s1_threat", "id": thr_id, "item": new_thr}

        raise ValueError(f"Unsupported mock event kind: {kind!r}")

    @staticmethod
    def _sanitize_test_indicator(raw: str | None, *, fallback: str) -> str:
        val = str(raw or "").strip().lower()
        if not val or " " in val:
            return fallback
        try:
            ipaddress.ip_address(val)
            return val if _is_safe_synthetic_ip(val) else _EntityPseudonymizer(seed=val).map_ip(val)
        except ValueError:
            pass
        if val.endswith((".test", ".invalid", ".local")):
            return val
        return _EntityPseudonymizer(seed=val).map_domain(val)

    @staticmethod
    def _sanitize_test_host(raw: str | None, *, fallback: str) -> str:
        val = str(raw or "").strip().lower()
        if not val or " " in val:
            return fallback
        if val.endswith((".sim-corp.test", ".example.test")):
            return val
        clean = re.sub(r"[^a-z0-9-]", "-", val).strip("-") or "sim-host"
        return f"{clean[:24]}.ad.sim-corp.test"

    def is_url_targeting_rf_mock(self, url: str | None) -> bool:
        clean = str(url or "").strip().rstrip("/").lower()
        if not clean:
            return False
        with self._lock:
            if self.rf_server.is_running:
                port = self.rf_server.port
                base = self.rf_server.base_url.rstrip("/").lower()
            elif self.auto_start and self.rf_config.port > 0:
                port = self.rf_config.port
                base = f"http://{self.rf_config.host}:{port}".lower()
            else:
                return False
            return clean in {
                base,
                f"http://127.0.0.1:{port}",
                f"http://localhost:{port}",
            }

    def is_url_targeting_s1_mock(self, url: str | None) -> bool:
        clean = str(url or "").strip().rstrip("/").lower()
        if not clean:
            return False
        with self._lock:
            if self.s1_server.is_running:
                port = self.s1_server.port
                base = self.s1_server.base_url.rstrip("/").lower()
            elif self.auto_start and self.s1_config.port > 0:
                port = self.s1_config.port
                base = f"http://{self.s1_config.host}:{port}".lower()
            else:
                return False
            return clean in {
                base,
                f"http://127.0.0.1:{port}",
                f"http://localhost:{port}",
            }

    def apply_to_profile(
        self,
        runtime: Any = None,
        *,
        profile_name: str = "mock-lab",
        isolate_db: bool = True,
        postgres_config: Mapping[str, Any] | None = None,
        switch_profile: bool = True,
        start_servers: bool = True,
        auto_start: bool | None = None,
        rf_url_override: str | None = None,
        s1_url_override: str | None = None,
        include_tokens: bool = True,
    ) -> dict[str, Any]:
        """Configure an isolated SOCLens profile pointing RF & S1 at the live fake endpoints."""
        from soclens.settings import (
            get_active_profile_name,
            get_profile_settings,
            save_profile_settings,
            set_active_profile,
            set_session_overrides,
        )

        if start_servers:
            self.start(service="both", storage=getattr(runtime, "storage", None))
        cur_active = get_active_profile_name()
        cur_settings = get_profile_settings(profile=cur_active)
        with self._lock:
            changed_cfg = False
            if cur_active != profile_name:
                self.previous_profile_name = cur_active
                changed_cfg = True
            if auto_start is not None:
                self.auto_start = bool(auto_start)
                changed_cfg = True
            if changed_cfg:
                self._persist_config_locked()

        rf_url = str(rf_url_override or self.rf_server.base_url or f"http://{self.rf_config.host}:{self.rf_config.port}").rstrip("/")
        s1_url = str(s1_url_override or self.s1_server.base_url or f"http://{self.s1_config.host}:{self.s1_config.port}").rstrip("/")
        rf_tok = self.rf_config.api_token
        s1_tok = self.s1_config.api_token

        raw_no_proxy = str(cur_settings.get("no_proxy") or "").strip()
        np_parts = [p.strip() for p in raw_no_proxy.split(",") if p.strip()]
        for host_item in ("127.0.0.1", "localhost", "::1"):
            if host_item not in np_parts:
                np_parts.append(host_item)
        eff_no_proxy = ",".join(np_parts)

        target_values: dict[str, str | None] = {
            "rf_base_url": rf_url,
            "rf_sandbox_base_url": rf_url,
            "rf_asi_base_url": rf_url,
            "rf_pfi_base_url": rf_url,
            "rf_riskrecon_base_url": rf_url,
            "rf_api_token": rf_tok,
            "rf_additional_tokens": "",
            "rf_verify_ssl": "false",
            "s1_console_url": s1_url,
            "s1_api_token": s1_tok,
            "s1_instances": "",
            "s1_verify_ssl": "false",
            "s1_site_tenant_map": "",
            "s1_tier_rules": "",
            # Clear external real SIEM sources on isolated profile
            "splunk_host": "",
            "splunk_token": "",
            "splunk_username": "",
            "splunk_password": "",
            "splunk_instances": "",
            "splunk_es_host": "",
            "splunk_es_token": "",
            "splunk_es_username": "",
            "splunk_es_password": "",
            "splunk_es_instances": "",
            # Enable strict AI real-data isolation & direct localhost bypass
            "mock_ai_real_data_isolation": "true",
            "no_proxy": eff_no_proxy,
        }
        # Preserve only non-data LLM, timezone, proxy bypass so AI search works seamlessly
        for keep_key in (
            "rf_llm_provider",
            "rf_llm_model",
            "rf_llm_base_url",
            "rf_llm_api_key",
            "rf_llm_verify_ssl",
            "rf_llm_timeout",
            "gemini_api_key",
            "soclens_timezone",
            "http_proxy",
            "https_proxy",
        ):
            if cur_settings.get(keep_key) not in (None, ""):
                target_values[keep_key] = cur_settings[keep_key]

        pg_cfg = dict(postgres_config) if isinstance(postgres_config, Mapping) else {}
        pg_db_name = str(pg_cfg.get("database") or pg_cfg.get("db_name") or "").strip()

        if pg_db_name and isolate_db:
            pg_host = str(pg_cfg.get("host") or cur_settings.get("db_host") or "127.0.0.1").strip() or "127.0.0.1"
            pg_port_raw = pg_cfg.get("port") or cur_settings.get("db_port") or 5433
            pg_port = str(int(pg_port_raw))
            pg_user = str(pg_cfg.get("username") or pg_cfg.get("user") or cur_settings.get("db_user") or "soclens").strip() or "soclens"
            pg_pass = str(pg_cfg.get("password") if pg_cfg.get("password") is not None else (cur_settings.get("db_password") or ""))
            pg_ssl = str(pg_cfg.get("ssl_mode") or cur_settings.get("db_ssl_mode") or "disable").strip() or "disable"
            with self._lock:
                self.isolated_pg_db_name = pg_db_name
                self._persist_config_locked()
            target_values.update(
                {
                    "db_backend": "postgres",
                    "db_sqlite_path": "",
                    "db_dsn": "",
                    "db_host": pg_host,
                    "db_port": pg_port,
                    "db_name": pg_db_name,
                    "db_user": pg_user,
                    "db_password": pg_pass,
                    "db_ssl_mode": pg_ssl,
                    "db_ssl_ca": str(pg_cfg.get("ssl_ca") or ""),
                    "db_ssl_cert": str(pg_cfg.get("ssl_cert") or ""),
                    "db_ssl_key": str(pg_cfg.get("ssl_key") or ""),
                }
            )
            pg_session_ovr: dict[str, str] = {
                "db_backend": "postgres",
                "db_host": pg_host,
                "db_port": pg_port,
                "db_name": pg_db_name,
                "db_user": pg_user,
                "db_ssl_mode": pg_ssl,
            }
            if pg_pass:
                pg_session_ovr["db_password"] = pg_pass
            from sqlalchemy.engine import URL as _SAUrl

            pg_session_ovr["db_dsn"] = _SAUrl.create(
                drivername="postgresql+pg8000",
                username=pg_user or None,
                password=pg_pass or None,
                host=pg_host,
                port=int(pg_port),
                database=pg_db_name,
            ).render_as_string(hide_password=False)
        elif isolate_db:
            with self._lock:
                self.isolated_pg_db_name = ""
                self._persist_config_locked()
            self.mock_dir.mkdir(parents=True, exist_ok=True)
            isolated_sqlite_str = str(self.isolated_db_path)
            isolated_dsn_str = f"sqlite:///{self.isolated_db_path.as_posix()}"
            target_values.update(
                {
                    "db_backend": "sqlite",
                    "db_sqlite_path": isolated_sqlite_str,
                    "db_dsn": isolated_dsn_str,
                    "db_host": "",
                    "db_port": "",
                    "db_name": "",
                    "db_user": "",
                    "db_password": "",
                    "db_ssl_mode": "",
                    "db_ssl_ca": "",
                    "db_ssl_cert": "",
                    "db_ssl_key": "",
                }
            )
            pg_session_ovr = {}
        else:
            with self._lock:
                self.isolated_pg_db_name = ""
                self._persist_config_locked()
            for keep_db_key in (
                "db_backend",
                "db_sqlite_path",
                "db_dsn",
                "db_host",
                "db_port",
                "db_name",
                "db_user",
                "db_password",
                "db_ssl_mode",
                "db_ssl_ca",
                "db_ssl_cert",
                "db_ssl_key",
            ):
                if cur_settings.get(keep_db_key) not in (None, ""):
                    target_values[keep_db_key] = cur_settings[keep_db_key]
            pg_session_ovr = {}

        save_profile_settings(target_values, profile=profile_name, replace=True)
        if switch_profile:
            set_active_profile(profile_name)
            if runtime is not None:
                session_ovr: dict[str, str] = {
                    "rf_base_url": rf_url,
                    "rf_api_token": rf_tok,
                    "rf_verify_ssl": "false",
                    "s1_console_url": s1_url,
                    "s1_api_token": s1_tok,
                    "s1_verify_ssl": "false",
                    "mock_ai_real_data_isolation": "true",
                    "no_proxy": eff_no_proxy,
                }
                if pg_session_ovr:
                    session_ovr.update(pg_session_ovr)
                elif isolate_db:
                    session_ovr.update(
                        {
                            "db_backend": "sqlite",
                            "db_sqlite_path": str(self.isolated_db_path),
                            "db_dsn": f"sqlite:///{self.isolated_db_path.as_posix()}",
                        }
                    )
                set_session_overrides(session_ovr)
                if isolate_db:
                    runtime.rebind_storage_from_settings()
                runtime.alert_cache.clear()
                runtime.clear_service_denials()
                runtime.reload_clients()
                runtime.start_alert_preloader(force=True)

        result: dict[str, Any] = {
            "ok": True,
            "profile_name": profile_name,
            "previous_profile_name": self.previous_profile_name,
            "isolated_db": isolate_db,
            "isolated_db_mode": ("postgres" if pg_db_name else ("sqlite" if isolate_db else "shared")),
            "isolated_db_path": str(self.isolated_db_path) if (isolate_db and not pg_db_name) else None,
            "isolated_pg_db_name": pg_db_name or None,
            "auto_start": self.auto_start,
            "rf_base_url": rf_url,
            "s1_console_url": s1_url,
            "rf_token_configured": bool(rf_tok),
            "s1_token_configured": bool(s1_tok),
            "status": self.get_status(runtime=runtime, include_tokens=include_tokens),
        }
        if include_tokens:
            result["rf_api_token"] = rf_tok
            result["s1_api_token"] = s1_tok
        return result

    def restore_previous_profile(self, runtime: Any = None, *, target_profile: str | None = None) -> dict[str, Any]:
        """Switch back from the isolated mock test profile and clear temporary session overrides."""
        from soclens.settings import (
            clear_session_overrides,
            list_profiles,
            set_active_profile,
        )

        with self._lock:
            chosen = str(target_profile or self.previous_profile_name or "default").strip() or "default"
        avail = set(list_profiles())
        if chosen not in avail:
            chosen = "default"

        clear_session_overrides(
            [
                "rf_base_url",
                "rf_api_token",
                "rf_verify_ssl",
                "s1_console_url",
                "s1_api_token",
                "s1_verify_ssl",
                "mock_ai_real_data_isolation",
                "no_proxy",
                "db_backend",
                "db_sqlite_path",
                "db_dsn",
                "db_host",
                "db_port",
                "db_name",
                "db_user",
                "db_password",
                "db_ssl_mode",
            ]
        )
        set_active_profile(chosen)
        if runtime is not None:
            runtime.rebind_storage_from_settings()
            runtime.alert_cache.clear()
            runtime.clear_service_denials()
            runtime.reload_clients()
        return {"ok": True, "profile_name": chosen, "status": self.get_status(runtime=runtime)}

    def lookup_isolated_local_alerts(
        self,
        query: str,
        *,
        source: str | None = None,
        limit: int = 25,
    ) -> list[dict[str, Any]]:
        """Search ONLY sanitized mock dataset items for AI local_search_alerts_history when isolated."""
        clean_q = str(query or "").strip().lower()
        clean_src = str(source or "").strip().lower()
        eff_limit = max(1, min(int(limit), 200))
        results: list[dict[str, Any]] = []

        with self._lock:
            rf_v3 = list(self.bundle.get("rf", {}).get("alerts_v3") or [])
            rf_pb = list((self.bundle.get("rf", {}).get("playbook_alerts") or {}).values())
            s1_thrs = list(self.bundle.get("s1", {}).get("threats") or [])

        def _append_if_match(src_name: str, norm_row: dict[str, Any], raw_obj: Any) -> None:
            if len(results) >= eff_limit:
                return
            if clean_src and clean_src not in src_name.lower():
                return
            if not clean_q or clean_q in json.dumps(raw_obj, ensure_ascii=False).lower():
                results.append(norm_row)

        for al in rf_v3:
            norm = normalize_alert_v3(al)
            norm["source"] = CACHE_SOURCE_RF
            norm["alert_id"] = norm["id"]
            _append_if_match(CACHE_SOURCE_RF, norm, al)

        for pb in rf_pb:
            norm = normalize_playbook_alert(pb)
            norm["source"] = CACHE_SOURCE_RF_PLAYBOOK
            norm["alert_id"] = norm["id"]
            _append_if_match(CACHE_SOURCE_RF_PLAYBOOK, norm, pb)

        for thr in s1_thrs:
            ti = _safe_dict(thr.get("threatInfo"))
            ari = _safe_dict(thr.get("agentRealtimeInfo"))
            norm = {
                "source": CACHE_SOURCE_S1,
                "id": thr.get("id"),
                "alert_id": thr.get("id"),
                "title": ti.get("threatName"),
                "severity": ti.get("severity"),
                "status": ti.get("incidentStatus"),
                "computerName": ari.get("agentComputerName"),
                "siteName": ari.get("siteName"),
                "sha256": ti.get("sha256"),
                "createdAt": ti.get("createdAt"),
            }
            _append_if_match(CACHE_SOURCE_S1, norm, thr)

        return results[:eff_limit]

    def lookup_isolated_local_iocs(self, indicator: str, *, limit: int = 50) -> list[dict[str, Any]]:
        """Search ONLY sanitized mock IOCs for AI local_lookup_ioc_sightings when isolated."""
        clean_ind = str(indicator or "").strip().lower()
        eff_limit = max(1, min(int(limit), 200))
        if not clean_ind:
            return []
        sightings: list[dict[str, Any]] = []
        with self._lock:
            v2_map = dict(self.bundle.get("rf", {}).get("v2_entities") or {})
        for item in v2_map.values():
            val = str(item.get("value") or "").strip()
            if clean_ind in val.lower():
                score = _safe_dict(_safe_dict(item.get("record")).get("risk")).get("score", 60)
                sightings.append(
                    {
                        "indicator": val,
                        "indicator_type": item.get("entity_type", "ioc"),
                        "sighting_count": 1,
                        "source": "mock_sanitized_bundle",
                        "event_key": f"mock::{item.get('entity_type')}::{val}",
                        "risk_score": score,
                    }
                )
                if len(sightings) >= eff_limit:
                    break
        return sightings

    def get_preview(self, *, limit: int = 15) -> dict[str, Any]:
        """Return sanitized sample records plus live HTTP request logs for UI inspection."""
        eff = max(1, min(int(limit), 100))
        with self._lock:
            rf_v3_raw = list(self.rf_server.state.get("alerts_v3") or self.bundle.get("rf", {}).get("alerts_v3") or [])
            pb_raw = list((self.rf_server.state.get("playbook_alerts") or self.bundle.get("rf", {}).get("playbook_alerts") or {}).values())
            s1_raw = list(self.s1_server.state.get("threats") or self.bundle.get("s1", {}).get("threats") or [])
            v2_raw = list((self.rf_server.state.get("v2_entities") or self.bundle.get("rf", {}).get("v2_entities") or {}).values())

            rf_v3_sample = [normalize_alert_v3(copy.deepcopy(dict(a))) for a in rf_v3_raw[:eff] if isinstance(a, Mapping)]
            pb_sample = [normalize_playbook_alert(copy.deepcopy(dict(p))) for p in pb_raw[:eff] if isinstance(p, Mapping)]
            s1_sample = [
                {
                    "id": t.get("id"),
                    "title": _safe_dict(t.get("threatInfo")).get("threatName"),
                    "severity": _safe_dict(t.get("threatInfo")).get("severity"),
                    "incidentStatus": _safe_dict(t.get("threatInfo")).get("incidentStatus"),
                    "analystVerdict": _safe_dict(t.get("threatInfo")).get("analystVerdict"),
                    "computerName": _safe_dict(t.get("agentRealtimeInfo")).get("agentComputerName"),
                    "siteId": _safe_dict(t.get("agentRealtimeInfo")).get("siteId"),
                    "siteName": _safe_dict(t.get("agentRealtimeInfo")).get("siteName"),
                    "sha256": _safe_dict(t.get("threatInfo")).get("sha256"),
                    "createdAt": _safe_dict(t.get("threatInfo")).get("createdAt"),
                }
                for t in s1_raw[:eff]
            ]
            # Strip nested raw objects to keep preview payload snappy
            for it in rf_v3_sample:
                it.pop("raw", None)
            for it in pb_sample:
                it.pop("raw", None)
            return {
                "ok": True,
                "meta": copy.deepcopy(self.bundle.get("meta") or {}),
                "rf_v3": rf_v3_sample,
                "rf_playbook": pb_sample,
                "s1_threats": s1_sample,
                "v2_iocs": [{"type": e.get("entity_type"), "value": e.get("value"), "score": _safe_dict(_safe_dict(e.get("record")).get("risk")).get("score")} for e in v2_raw[:eff]],
                "wire_logs": {
                    "rf": self.rf_server.get_wire_logs(limit=40),
                    "s1": self.s1_server.get_wire_logs(limit=40),
                },
            }

    def get_status(self, *, runtime: Any = None, include_tokens: bool = True) -> dict[str, Any]:
        from soclens.config import get_rf_base_url, get_sentinelone_config
        from soclens.settings import get_active_profile_name, get_effective_setting

        cur_rf_url = get_rf_base_url("core").rstrip("/")
        cur_s1_url = (get_sentinelone_config(required=False).console_url or "").rstrip("/")
        cur_profile = get_active_profile_name()

        with self._lock:
            rf_running = self.rf_server.is_running
            s1_running = self.s1_server.is_running
            rf_base = self.rf_server.base_url if rf_running else ""
            s1_base = self.s1_server.base_url if s1_running else ""
            rf_match = rf_running and self.is_url_targeting_rf_mock(cur_rf_url)
            s1_match = s1_running and self.is_url_targeting_s1_mock(cur_s1_url)
            meta = copy.deepcopy(self.bundle.get("meta") or {})

            rf_cfg = self.rf_config.to_dict(include_token=include_tokens)
            s1_cfg = self.s1_config.to_dict(include_token=include_tokens)

            return {
                "ok": True,
                "rf": {
                    **rf_cfg,
                    "configured_port": rf_cfg["port"],
                    "port": self.rf_server.port if rf_running else rf_cfg["port"],
                    "running": rf_running,
                    "base_url": rf_base,
                    "active_in_soclens": rf_match,
                    "requests_logged": len(self.rf_server.requests_log),
                },
                "s1": {
                    **s1_cfg,
                    "configured_port": s1_cfg["port"],
                    "port": self.s1_server.port if s1_running else s1_cfg["port"],
                    "running": s1_running,
                    "base_url": s1_base,
                    "api_v21_url": f"{s1_base}/web/api/v2.1" if s1_base else "",
                    "active_in_soclens": s1_match,
                    "requests_logged": len(self.s1_server.requests_log),
                },
                "settings": {
                    "shift_timestamps_to_now": self.shift_timestamps_to_now,
                    "force_open_statuses": self.force_open_statuses,
                    "source_mode": self.source_mode,
                    "source_profile": self.source_profile,
                    "previous_profile_name": self.previous_profile_name,
                    "auto_start": self.auto_start,
                    "isolated_pg_db_name": self.isolated_pg_db_name,
                    "isolated_db_path": str(self.isolated_db_path),
                },
                "active_profile": cur_profile,
                "mock_ai_real_data_isolation": (
                    str(get_effective_setting("mock_ai_real_data_isolation") or "").strip().lower()
                    in ("1", "true", "yes", "on")
                    or rf_match
                    or s1_match
                ),
                "is_db_isolated": (
                    runtime is not None
                    and callable(getattr(runtime, "is_mock_db_isolated", None))
                    and bool(runtime.is_mock_db_isolated())
                ),
                "meta": meta,
            }

    def cleanup(self) -> None:
        self.stop(service="both")


__all__ = [
    "MockAPIManager",
    "MockDataSynthesizer",
    "MockEndpointConfig",
    "MockRFHTTPServer",
    "MockS1HTTPServer",
]
