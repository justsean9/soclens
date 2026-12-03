"""OSINT HTTP transport, TTL disk cache, and source availability base class."""

from __future__ import annotations

import concurrent.futures
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import requests

from soclens.connectors.osint.catalog_helpers import (
    _USER_AGENT,
    OSINT_SOURCE_CATALOG,
)
from soclens.core_config.config import (
    ConfiguredSession,
    OSINTConfig,
    get_osint_config,
    suppress_insecure_ssl_warnings,
)
from soclens.platform.perf import TTLDiskCache, fast_json_dumps, fast_json_loads, get_ttl_disk_cache


class OSINTTransportBase:
    """Base transport and caching layer for passive OSINT lookups."""

    DEFAULT_ENDPOINTS: dict[str, str] = {
        "doh_primary": "https://cloudflare-dns.com/dns-query",
        "doh_fallback": "https://dns.google/resolve",
        "rdap": "https://rdap.org",
        "geoip": "https://ipwho.is",
        "ripestat": "https://stat.ripe.net/data",
        "shodan_internetdb": "https://internetdb.shodan.io",
        "crtsh": "https://crt.sh",
        "urlscan": "https://urlscan.io/api/v1",
        "dshield": "https://isc.sans.edu/api",
        "wayback": "https://web.archive.org/cdx/search/cdx",
        "otx": "https://otx.alienvault.com/api/v1",
        "greynoise": "https://api.greynoise.io/v3/community",
        "hashlookup": "https://hashlookup.circl.lu/lookup",
        "cveawg": "https://cveawg.mitre.org/api/cve",
        "epss": "https://api.first.org/data/v1/epss",
        "cisa_kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "virustotal": "https://www.virustotal.com/api/v3",
        "abuseipdb": "https://api.abuseipdb.com/api/v2",
        "threatfox": "https://threatfox-api.abuse.ch/api/v1/",
        "urlhaus": "https://urlhaus-api.abuse.ch/api/v1",
        "malwarebazaar": "https://mb-api.abuse.ch/api/v1/",
    }

    _KEV_LOCK = threading.Lock()
    _KEV_MEMORY_CACHE: tuple[float, dict[str, dict[str, Any]]] | None = None


    def __init__(
        self,
        config: OSINTConfig | None = None,
        *,
        session: requests.Session | None = None,
        endpoints: Mapping[str, str] | None = None,
        workspace_dir: Path | str | None = None,
        stop_event: threading.Event | None = None,
        cache_ttl_seconds: float = 900.0,
    ) -> None:
        self.config: OSINTConfig = config if config is not None else get_osint_config()
        self.endpoints: dict[str, str] = dict(self.DEFAULT_ENDPOINTS)
        if endpoints:
            self.endpoints.update({k: v.rstrip("/") for k, v in endpoints.items()})
        self.workspace_dir: Path | None = (
            Path(workspace_dir).expanduser().resolve() if workspace_dir is not None else None
        )
        self._stop_event = stop_event
        self._cache_ttl_seconds = max(0.0, float(cache_ttl_seconds))
        self._http_cache: TTLDiskCache | None = None
        self._executor_lock = threading.Lock()
        self._executor: concurrent.futures.ThreadPoolExecutor | None = None
        if session is not None:
            self._session = session
        else:
            sess = ConfiguredSession()
            sess.headers.update({"User-Agent": _USER_AGENT, "Accept": "application/json"})
            self._session = sess
            if self.workspace_dir is not None and self._cache_ttl_seconds > 0:
                self._http_cache = get_ttl_disk_cache(
                    self.workspace_dir / ".soclens_cache" / "osint_http_cache",
                    size_limit_bytes=48 * 1024 * 1024,
                )
        if self.config.verify_ssl is False:
            suppress_insecure_ssl_warnings()


    def clear_cache(self) -> None:
        """Clear persistent OSINT HTTP response cache when active."""
        if self._http_cache is not None:
            self._http_cache.clear()


    def _get_executor(self) -> concurrent.futures.ThreadPoolExecutor:
        with self._executor_lock:
            if self._executor is None:
                self._executor = concurrent.futures.ThreadPoolExecutor(
                    max_workers=10,
                    thread_name_prefix="soclens-osint",
                )
            return self._executor


    def close(self) -> None:
        """Release HTTP session and shared OSINT worker pool."""
        with self._executor_lock:
            pool = self._executor
            self._executor = None
        if pool is not None:
            pool.shutdown(wait=False, cancel_futures=True)
        sess_close = getattr(self._session, "close", None)
        if callable(sess_close):
            try:
                sess_close()
            except Exception:
                pass


    @property
    def timeout(self) -> float:
        return self.config.timeout


    def _is_cancelled(self) -> bool:
        return self._stop_event is not None and self._stop_event.is_set()


    def _key_for_source(self, source_key: str) -> str | None:
        key_map: dict[str, str | None] = {
            "osint_virustotal": self.config.vt_api_key,
            "osint_abuseipdb": self.config.abuseipdb_api_key,
            "osint_abusech": self.config.abusech_api_key,
            "osint_otx": self.config.otx_api_key,
            "osint_urlscan": self.config.urlscan_api_key,
            "osint_greynoise": self.config.greynoise_api_key,
        }
        return key_map.get(source_key)


    def source_availability(self) -> list[dict[str, Any]]:
        """Return status summary of all free OSINT sources for UI and CLI inspection."""
        rows: list[dict[str, Any]] = []
        for spec in OSINT_SOURCE_CATALOG:
            api_key = self._key_for_source(spec.key)
            if spec.tier == "free_no_key":
                state = "ready"
                note = "Free (No API key required)"
            elif spec.tier == "free_optional_key":
                state = "key_configured" if api_key else "ready"
                note = (
                    "Free key configured (higher limits)"
                    if api_key
                    else "Free public tier ready (optional free key in Settings)"
                )
            else:
                state = "key_configured" if api_key else "needs_free_key"
                note = (
                    "Free API key configured"
                    if api_key
                    else f"Add free API key in Settings ({spec.signup_url})"
                )
            rows.append(
                {
                    "key": spec.key,
                    "short_name": spec.short_name,
                    "title": spec.title,
                    "category": spec.category,
                    "tier": spec.tier,
                    "state": state,
                    "configured": state in ("ready", "key_configured"),
                    "has_key": bool(api_key),
                    "setting_key": spec.setting_key,
                    "supported_kinds": list(spec.supported_kinds),
                    "description": spec.description,
                    "signup_url": spec.signup_url,
                    "note": note,
                }
            )
        return rows


    def _request_json(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        json_body: Any = None,
        data: Any = None,
        timeout: float | None = None,
        allow_404: bool = False,
    ) -> tuple[int, Any, str | None]:
        """Execute an HTTP request and return ``(status_code, parsed_json_or_None, error_msg)``."""
        if self._is_cancelled():
            return 0, None, "Cancelled"
        cache_key: str | None = None
        if (
            self._http_cache is not None
            and method.upper() == "GET"
            and json_body is None
            and data is None
            and self._cache_ttl_seconds > 0
        ):
            params_sig = fast_json_dumps(dict(params), sort_keys=True) if params else ""
            cache_key = f"GET|{url}|{params_sig}|404={int(allow_404)}"
            cached_entry = self._http_cache.get(cache_key)
            if isinstance(cached_entry, (tuple, list)) and len(cached_entry) == 2:
                return int(cached_entry[0]), cached_entry[1], None
        req_headers = {"User-Agent": _USER_AGENT}
        if headers:
            req_headers.update(headers)
        try:
            resp = self._session.request(
                method,
                url,
                params=params,
                headers=req_headers,
                json=json_body,
                data=data,
                timeout=timeout or self.timeout,
                verify=self.config.verify_ssl,
            )
        except requests.Timeout:
            return 0, None, f"Timed out after {timeout or self.timeout:.1f}s"
        except requests.RequestException as exc:
            return 0, None, str(exc)

        code = int(resp.status_code)
        if code == 404 and allow_404:
            if cache_key is not None and self._http_cache is not None:
                self._http_cache.set(cache_key, (404, None), ttl_seconds=self._cache_ttl_seconds)
            return 404, None, None
        if code == 429:
            retry = resp.headers.get("Retry-After") or resp.headers.get("X-Rate-Limit-Reset-After")
            hint = f" (retry after {retry}s)" if retry else ""
            return 429, None, f"Rate limited (HTTP 429){hint}"
        if code in (401, 403):
            if code == 403:
                ctype = str(resp.headers.get("Content-Type") or "").lower()
                body_lower = (resp.text or "")[:1024].lower()
                if "text/html" in ctype or any(
                    marker in body_lower
                    for marker in ("<html", "<!doctype html", "proxysg", "blue coat", "bluecoat", "policy_denied")
                ):
                    return (
                        403,
                        None,
                        "Blocked by proxy/gateway (HTTP 403) — check proxy URL/extension policy",
                    )
            return code, None, f"Authentication required / denied (HTTP {code})"
        if code >= 400:
            snippet = (resp.text or "").strip().replace("\n", " ")[:160]
            return code, None, f"HTTP {code}: {snippet}" if snippet else f"HTTP {code}"
        try:
            raw_bytes = getattr(resp, "content", None)
            parsed = (
                fast_json_loads(raw_bytes)
                if isinstance(raw_bytes, (bytes, bytearray))
                else resp.json()
            )
            if cache_key is not None and self._http_cache is not None:
                self._http_cache.set(cache_key, (code, parsed), ttl_seconds=self._cache_ttl_seconds)
            return code, parsed, None
        except ValueError:
            return code, None, "Response was not valid JSON"
