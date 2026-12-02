"""Passive, proxy-aware, multi-source free OSINT enrichment engine."""

from __future__ import annotations

import concurrent.futures
import functools
from collections.abc import Callable, Iterable
from typing import Any

from soclens.connectors.osint.catalog_helpers import (
    OSINT_MODULES,
    OSINT_SOURCE_CATALOG,
    OSINT_SOURCES_BY_KEY,
    OSINTSectionOutcome,
    _resolve_is_public_ip,
    resolve_osint_source_key,
)
from soclens.connectors.osint.web_reputation_mixin import OSINTWebReputationMixin


class OSINTClient(OSINTWebReputationMixin):
    """Passive, proxy-aware, multi-source free OSINT lookup client."""

    def enrich_target(
        self,
        target: str,
        kind: str,
        *,
        extracted_domain: str | None = None,
        sources: Iterable[str] | None = None,
    ) -> dict[str, OSINTSectionOutcome]:
        """Run all applicable passive OSINT sources concurrently, chaining domain->IP intel."""
        clean = target.strip()
        if not clean:
            return {}

        if sources is not None:
            selected: set[str] = set()
            for raw_src in sources:
                resolved = resolve_osint_source_key(raw_src)
                if resolved:
                    selected.add(resolved)
        else:
            selected = set(OSINT_MODULES)

        dom_for_lookup = (extracted_domain or (clean if kind == "domain" else "")).strip().lower()
        outcomes: dict[str, OSINTSectionOutcome] = {}

        # Stage 1: Direct queries for this target kind (run DNS early so domains can chain IP intel)
        stage1_tasks: dict[str, Callable[[], OSINTSectionOutcome]] = {}
        ip_chain_sources: list[str] = []

        for spec in OSINT_SOURCE_CATALOG:
            if spec.key not in selected:
                continue
            if kind not in spec.supported_kinds:
                continue
            if spec.chains_resolved_ip and kind in ("domain", "url"):
                ip_chain_sources.append(spec.key)
                continue

            if spec.key == "osint_dns":
                stage1_tasks[spec.key] = lambda: self.lookup_dns(clean, kind)
            elif spec.key == "osint_rdap":
                stage1_tasks[spec.key] = lambda: self.lookup_rdap(clean, kind)
            elif spec.key == "osint_geoip" and kind == "ip":
                stage1_tasks[spec.key] = lambda: self.lookup_geoip(clean)
            elif spec.key == "osint_bgp" and kind in ("ip", "asn"):
                stage1_tasks[spec.key] = lambda: self.lookup_bgp(clean, kind)
            elif spec.key == "osint_shodan" and kind == "ip":
                stage1_tasks[spec.key] = lambda: self.lookup_shodan(clean)
            elif spec.key == "osint_crtsh" and dom_for_lookup:
                stage1_tasks[spec.key] = lambda d=dom_for_lookup: self.lookup_crtsh(d)  # type: ignore[misc]
            elif spec.key == "osint_urlscan":
                stage1_tasks[spec.key] = lambda: self.lookup_urlscan(clean, kind)
            elif spec.key == "osint_dshield" and kind == "ip":
                stage1_tasks[spec.key] = lambda: self.lookup_dshield(clean)
            elif spec.key == "osint_wayback" and kind in ("domain", "url"):
                stage1_tasks[spec.key] = lambda: self.lookup_wayback(clean, kind)
            elif spec.key == "osint_otx":
                stage1_tasks[spec.key] = lambda: self.lookup_otx(clean, kind)
            elif spec.key == "osint_greynoise" and kind == "ip":
                stage1_tasks[spec.key] = lambda: self.lookup_greynoise(clean)
            elif spec.key == "osint_hashlookup" and kind == "hash":
                stage1_tasks[spec.key] = lambda: self.lookup_hashlookup(clean)
            elif spec.key == "osint_vuln" and kind == "vulnerability":
                stage1_tasks[spec.key] = lambda: self.lookup_vuln(clean)
            elif spec.key == "osint_virustotal":
                stage1_tasks[spec.key] = lambda: self.lookup_virustotal(clean, kind)
            elif spec.key == "osint_abuseipdb" and kind == "ip":
                stage1_tasks[spec.key] = lambda: self.lookup_abuseipdb(clean)
            elif spec.key == "osint_abusech":
                stage1_tasks[spec.key] = lambda: self.lookup_abusech(clean, kind)

        def _safe_call(key: str, fn: Callable[[], OSINTSectionOutcome]) -> OSINTSectionOutcome:
            try:
                return fn()
            except Exception as exc:
                spec = OSINT_SOURCES_BY_KEY[key]
                return OSINTSectionOutcome(
                    key=key, title=spec.title, status="error", message=str(exc)
                )

        # If we need IP chaining for a domain/URL, kick off DNS first inside the same executor
        # and immediately launch IP-chained sources once DNS resolves a primary public IP!
        resolved_primary_ip: str | None = None
        pool = self._get_executor()
        if True:
            futs: dict[concurrent.futures.Future[OSINTSectionOutcome], str] = {}
            dns_fut: concurrent.futures.Future[OSINTSectionOutcome] | None = None
            for k, fn in stage1_tasks.items():
                fut = pool.submit(_safe_call, k, fn)
                futs[fut] = k
                if k == "osint_dns":
                    dns_fut = fut

            # Wait for DNS first (fast DoH) if domain/url needs IP-chained enrichment
            if dns_fut is not None and ip_chain_sources and not self._is_cancelled():
                dns_res = dns_fut.result()
                outcomes["osint_dns"] = dns_res
                futs.pop(dns_fut, None)
                if isinstance(dns_res.data, dict):
                    candidates = list(dns_res.data.get("a") or []) + list(dns_res.data.get("aaaa") or [])
                    resolved_primary_ip = next((ip for ip in candidates if _resolve_is_public_ip(ip)), None)
                if resolved_primary_ip:
                    ip_val = resolved_primary_ip
                    src_dom = dom_for_lookup or clean
                    chain_map: dict[str, Callable[[], OSINTSectionOutcome]] = {
                        "osint_geoip": functools.partial(self.lookup_geoip, ip_val, resolved_from=src_dom),
                        "osint_bgp": functools.partial(self.lookup_bgp, ip_val, "ip", resolved_from=src_dom),
                        "osint_shodan": functools.partial(self.lookup_shodan, ip_val, resolved_from=src_dom),
                        "osint_dshield": functools.partial(self.lookup_dshield, ip_val, resolved_from=src_dom),
                        "osint_greynoise": functools.partial(self.lookup_greynoise, ip_val, resolved_from=src_dom),
                        "osint_abuseipdb": functools.partial(self.lookup_abuseipdb, ip_val, resolved_from=src_dom),
                    }
                    for ck in ip_chain_sources:
                        fn_c = chain_map.get(ck)
                        if fn_c is not None:
                            futs[pool.submit(_safe_call, ck, fn_c)] = ck
                else:
                    for ck in ip_chain_sources:
                        sp = OSINT_SOURCES_BY_KEY[ck]
                        outcomes[ck] = OSINTSectionOutcome(
                            key=ck,
                            title=sp.title,
                            status="skipped",
                            message="Domain did not resolve to a public IP.",
                        )

            for fut in concurrent.futures.as_completed(list(futs.keys())):
                k = futs[fut]
                if self._is_cancelled():
                    break
                outcomes[k] = fut.result()

        # Preserve canonical catalog ordering
        ordered: dict[str, OSINTSectionOutcome] = {}
        for spec in OSINT_SOURCE_CATALOG:
            if spec.key in outcomes:
                ordered[spec.key] = outcomes[spec.key]
        return ordered


    def test_connectivity(self) -> dict[str, Any]:
        """Quick read-only connectivity check for keyless OSINT (DoH + Shodan) & key summary."""
        dns_res = self.lookup_dns("1.1.1.1", "ip")
        shodan_res = self.lookup_shodan("1.1.1.1")
        avail = self.source_availability()
        ready_cnt = sum(1 for row in avail if row["configured"])
        key_cnt = sum(1 for row in avail if row["has_key"])
        return {
            "ok": dns_res.status in ("ok", "empty") or shodan_res.status in ("ok", "empty"),
            "doh_status": dns_res.status,
            "shodan_status": shodan_res.status,
            "ready_sources": ready_cnt,
            "total_sources": len(avail),
            "configured_keys": key_cnt,
        }
