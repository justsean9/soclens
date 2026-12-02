"""OSINT Shodan InternetDB, crt.sh, urlscan.io, DShield, Wayback, and AbuseIPDB mixin."""

from __future__ import annotations

import re
import time
from typing import Any
from urllib.parse import quote, urlparse

from soclens.connectors.osint.catalog_helpers import (
    _CVE_RE,
    _WELL_KNOWN_PORTS,
    OSINT_SOURCES_BY_KEY,
    OSINTSectionOutcome,
    _as_dict,
    _format_wayback_ts,
    _resolve_is_public_ip,
)
from soclens.connectors.osint.infra_network_mixin import OSINTInfraNetworkMixin


class OSINTWebReputationMixin(OSINTInfraNetworkMixin):
    """Mixin for Shodan InternetDB, crt.sh, urlscan.io, DShield, Wayback, and AbuseIPDB."""

    def lookup_shodan(
        self,
        ip_value: str,
        *,
        resolved_from: str | None = None,
    ) -> OSINTSectionOutcome:
        """Query Shodan InternetDB for open ports, CPEs, known CVEs, hostnames & tags."""
        started = time.perf_counter()
        spec = OSINT_SOURCES_BY_KEY["osint_shodan"]
        if not _resolve_is_public_ip(ip_value):
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="skipped",
                message="Private / non-routable IP address.",
            )
        ip_clean = ip_value.strip()
        url = f"{self.endpoints['shodan_internetdb']}/{quote(ip_clean, safe='')}"
        code, payload, err = self._request_json("GET", url, allow_404=True)
        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        if code == 404 and err is None:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="empty",
                status_code=404,
                message="No open ports or services indexed in Shodan InternetDB.",
                elapsed_ms=elapsed,
            )
        if err or not isinstance(payload, dict):
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="error",
                status_code=code or None,
                message=err or "Shodan InternetDB lookup failed.",
                elapsed_ms=elapsed,
            )

        ports = sorted(int(p) for p in (payload.get("ports") or []) if isinstance(p, int))
        port_services = [
            {"port": p, "service": _WELL_KNOWN_PORTS.get(p, "Unknown")} for p in ports
        ]
        cpes = [str(c) for c in (payload.get("cpes") or []) if c]
        vulns = [str(v).upper() for v in (payload.get("vulns") or []) if v]
        hostnames = [str(h).lower().rstrip(".") for h in (payload.get("hostnames") or []) if h]
        tags = [str(t) for t in (payload.get("tags") or []) if t]

        pivots: list[dict[str, Any]] = []
        for cve in vulns[:15]:
            if _CVE_RE.match(cve):
                pivots.append(
                    {
                        "entity_id": cve,
                        "name": cve,
                        "entity_type": "CyberVulnerability",
                        "source_section": spec.key,
                        "relationship": f"Shodan Detected CVE on {ip_clean}",
                        "pivot_kind": "vulnerability",
                    }
                )
        for hn in hostnames[:10]:
            if "." in hn:
                pivots.append(
                    {
                        "entity_id": f"idn:{hn}",
                        "name": hn,
                        "entity_type": "InternetDomainName",
                        "source_section": spec.key,
                        "relationship": f"Shodan Hostname on {ip_clean}",
                        "pivot_kind": "domain",
                    }
                )

        data = {
            "ip": ip_clean,
            "resolved_from": resolved_from or "",
            "ports": ports,
            "port_services": port_services,
            "cpes": cpes,
            "vulns": vulns,
            "hostnames": hostnames,
            "tags": tags,
        }
        has_data = bool(ports or cpes or vulns or hostnames or tags)
        bits = [f"{len(ports)} port(s)"]
        if ports:
            bits[-1] += f" ({', '.join(str(p) for p in ports[:6])}{'...' if len(ports) > 6 else ''})"
        if vulns:
            bits.append(f"{len(vulns)} CVE(s)")
        if tags:
            bits.append(f"tags: {', '.join(tags[:4])}")
        return OSINTSectionOutcome(
            key=spec.key,
            title=spec.title,
            status="ok" if has_data else "empty",
            status_code=code,
            message=" | ".join(bits) if has_data else "No Shodan metadata returned.",
            count=max(len(ports), 1 if has_data else 0),
            elapsed_ms=elapsed,
            data=data,
            pivots=pivots,
        )


    def lookup_crtsh(self, domain: str) -> OSINTSectionOutcome:
        """Query crt.sh Certificate Transparency logs for TLS certs & discovered subdomains."""
        started = time.perf_counter()
        spec = OSINT_SOURCES_BY_KEY["osint_crtsh"]
        clean_dom = domain.strip().lower().rstrip(".")
        if not clean_dom or "." not in clean_dom:
            return OSINTSectionOutcome(
                key=spec.key, title=spec.title, status="skipped", message="Invalid domain."
            )
        url = f"{self.endpoints['crtsh']}/"
        code, payload, err = self._request_json(
            "GET",
            url,
            params={"q": clean_dom, "output": "json"},
            timeout=max(self.timeout, 10.0),
        )
        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        if err or not isinstance(payload, list):
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="error",
                status_code=code or None,
                message=err or "crt.sh query failed.",
                elapsed_ms=elapsed,
            )
        if not payload:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="empty",
                status_code=code,
                message=f"No Certificate Transparency logs found for {clean_dom}.",
                elapsed_ms=elapsed,
            )

        subdomains: set[str] = set()
        issuers: set[str] = set()
        timestamps: list[str] = []
        recent_certs: list[dict[str, Any]] = []
        seen_serials: set[str] = set()

        for entry in payload[:500]:
            if not isinstance(entry, dict):
                continue
            issuer_raw = str(entry.get("issuer_name") or "")
            m_org = re.search(r"O=([^,]+)", issuer_raw)
            m_cn = re.search(r"CN=([^,]+)", issuer_raw)
            issuer_clean = (m_org.group(1) if m_org else (m_cn.group(1) if m_cn else issuer_raw)).strip()
            if issuer_clean:
                issuers.add(issuer_clean)
            ts = str(entry.get("entry_timestamp") or entry.get("not_before") or "").strip()
            if ts:
                timestamps.append(ts)
            name_val = str(entry.get("name_value") or entry.get("common_name") or "")
            for line in name_val.splitlines():
                cand = line.strip().lower().lstrip("*.")
                if cand and "." in cand and " " not in cand and "@" not in cand:
                    subdomains.add(cand)
            serial = str(entry.get("serial_number") or entry.get("id") or "")
            if serial not in seen_serials and len(recent_certs) < 15:
                seen_serials.add(serial)
                recent_certs.append(
                    {
                        "id": entry.get("id"),
                        "common_name": str(entry.get("common_name") or ""),
                        "issuer": issuer_clean,
                        "not_before": str(entry.get("not_before") or ""),
                        "not_after": str(entry.get("not_after") or ""),
                        "logged": ts,
                    }
                )

        sorted_subs = sorted(s for s in subdomains if s != clean_dom)
        timestamps.sort()
        pivots: list[dict[str, Any]] = [
            {
                "entity_id": f"idn:{sub}",
                "name": sub,
                "entity_type": "InternetDomainName",
                "source_section": spec.key,
                "relationship": "Certificate Transparency SAN / Subdomain",
                "pivot_kind": "domain",
            }
            for sub in sorted_subs[:15]
        ]

        data = {
            "domain": clean_dom,
            "total_certs": len(payload),
            "unique_subdomains_count": len(sorted_subs),
            "subdomains": sorted_subs[:80],
            "issuers": sorted(issuers)[:15],
            "earliest_cert": timestamps[0] if timestamps else "",
            "latest_cert": timestamps[-1] if timestamps else "",
            "recent_certs": recent_certs,
        }
        return OSINTSectionOutcome(
            key=spec.key,
            title=spec.title,
            status="ok",
            status_code=code,
            message=f"{len(payload)} cert(s) | {len(sorted_subs)} subdomain(s) | {', '.join(sorted(issuers)[:2]) or 'CT logs'}",
            count=len(payload),
            elapsed_ms=elapsed,
            data=data,
            pivots=pivots,
        )


    def lookup_urlscan(self, target: str, kind: str) -> OSINTSectionOutcome:
        """Query URLScan.io public search API for historical web scans & verdicts."""
        started = time.perf_counter()
        spec = OSINT_SOURCES_BY_KEY["osint_urlscan"]
        clean = target.strip()
        if kind == "domain":
            q = f"domain:{clean.lower()}"
        elif kind == "ip":
            if not _resolve_is_public_ip(clean):
                return OSINTSectionOutcome(
                    key=spec.key, title=spec.title, status="skipped", message="Private IP."
                )
            q = f"page.ip:{clean}"
        elif kind == "url":
            host = urlparse(clean).hostname
            q = f"domain:{host.lower()}" if host else f'page.url:"{clean}"'
        elif kind == "hash" and len(clean) == 64:
            q = f"hash:{clean.lower()}"
        else:
            return OSINTSectionOutcome(
                key=spec.key, title=spec.title, status="skipped", message=f"URLScan skipped for {kind}."
            )

        headers: dict[str, str] = {}
        if self.config.urlscan_api_key:
            headers["API-Key"] = self.config.urlscan_api_key

        code, payload, err = self._request_json(
            "GET",
            f"{self.endpoints['urlscan']}/search/",
            params={"q": q, "size": 10},
            headers=headers,
        )
        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        if code == 429:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="rate_limited",
                status_code=429,
                message=err or "URLScan rate limit reached (add free API key in Settings).",
                elapsed_ms=elapsed,
            )
        if err or not isinstance(payload, dict):
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="error",
                status_code=code or None,
                message=err or "URLScan search failed.",
                elapsed_ms=elapsed,
            )

        results = [r for r in (payload.get("results") or []) if isinstance(r, dict)]
        total = int(payload.get("total") or len(results))
        if not results:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="empty",
                status_code=code,
                message="No public URLScan.io captures found.",
                elapsed_ms=elapsed,
            )

        scans: list[dict[str, Any]] = []
        malicious_count = 0
        brands: set[str] = set()
        categories: set[str] = set()
        pivots: list[dict[str, Any]] = []
        seen_pivot_ids: set[str] = set()

        for res in results[:10]:
            task = _as_dict(res.get("task"))
            page = _as_dict(res.get("page"))
            verdicts = _as_dict(res.get("verdicts"))
            overall = _as_dict(verdicts.get("overall"))
            is_mal = bool(overall.get("malicious"))
            if is_mal:
                malicious_count += 1
            for b in overall.get("brands") or []:
                if b:
                    brands.add(str(b))
            for cat in overall.get("categories") or []:
                if cat:
                    categories.add(str(cat))
            scan_id = str(res.get("_id") or task.get("uuid") or "")
            page_ip = str(page.get("ip") or "")
            page_dom = str(page.get("domain") or "").lower()
            scans.append(
                {
                    "id": scan_id,
                    "time": str(task.get("time") or ""),
                    "url": str(page.get("url") or task.get("url") or ""),
                    "domain": page_dom,
                    "ip": page_ip,
                    "asn": str(page.get("asn") or ""),
                    "asnname": str(page.get("asnname") or ""),
                    "country": str(page.get("country") or ""),
                    "status": page.get("status"),
                    "title": str(page.get("title") or ""),
                    "server": str(page.get("server") or ""),
                    "tls_issuer": str(page.get("tlsIssuer") or ""),
                    "malicious": is_mal,
                    "score": overall.get("score"),
                    "report_url": f"https://urlscan.io/result/{scan_id}/" if scan_id else "",
                    "screenshot_url": str(res.get("screenshot") or ""),
                }
            )
            if page_ip and _resolve_is_public_ip(page_ip) and f"ip:{page_ip}" not in seen_pivot_ids:
                seen_pivot_ids.add(f"ip:{page_ip}")
                pivots.append(
                    {
                        "entity_id": f"ip:{page_ip}",
                        "name": page_ip,
                        "entity_type": "IpAddress",
                        "source_section": spec.key,
                        "relationship": "URLScan Hosting IP",
                        "pivot_kind": "ip",
                    }
                )
            if page_dom and "." in page_dom and f"idn:{page_dom}" not in seen_pivot_ids:
                seen_pivot_ids.add(f"idn:{page_dom}")
                pivots.append(
                    {
                        "entity_id": f"idn:{page_dom}",
                        "name": page_dom,
                        "entity_type": "InternetDomainName",
                        "source_section": spec.key,
                        "relationship": "URLScan Captured Domain",
                        "pivot_kind": "domain",
                    }
                )

        data = {
            "query": q,
            "total": total,
            "malicious_count": malicious_count,
            "brands": sorted(brands),
            "categories": sorted(categories),
            "scans": scans,
        }
        mal_str = f" | {malicious_count} MALICIOUS" if malicious_count else ""
        return OSINTSectionOutcome(
            key=spec.key,
            title=spec.title,
            status="ok",
            status_code=code,
            message=f"{total} scan(s){mal_str}",
            count=len(scans),
            elapsed_ms=elapsed,
            data=data,
            pivots=pivots[:10],
        )


    def lookup_dshield(
        self,
        ip_value: str,
        *,
        resolved_from: str | None = None,
    ) -> OSINTSectionOutcome:
        """Query SANS Internet Storm Center / DShield IP sensor reports."""
        started = time.perf_counter()
        spec = OSINT_SOURCES_BY_KEY["osint_dshield"]
        if not _resolve_is_public_ip(ip_value):
            return OSINTSectionOutcome(
                key=spec.key, title=spec.title, status="skipped", message="Private IP."
            )
        ip_clean = ip_value.strip()
        code, payload, err = self._request_json(
            "GET",
            f"{self.endpoints['dshield']}/ip/{quote(ip_clean, safe='')}",
            params={"json": ""},
        )
        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        if err or not isinstance(payload, dict):
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="error",
                status_code=code or None,
                message=err or "SANS DShield lookup failed.",
                elapsed_ms=elapsed,
            )
        ip_obj = _as_dict(payload.get("ip"))
        if not ip_obj:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="empty",
                status_code=code,
                message="No SANS DShield data returned.",
                elapsed_ms=elapsed,
            )

        def _int_or_zero(v: Any) -> int:
            try:
                return int(v) if v not in (None, "") else 0
            except (TypeError, ValueError):
                return 0

        count_reports = _int_or_zero(ip_obj.get("count"))
        attacks = _int_or_zero(ip_obj.get("attacks"))
        feeds_raw = ip_obj.get("threatfeeds")
        feeds: list[str] = []
        if isinstance(feeds_raw, dict):
            feeds = [str(k) for k in feeds_raw.keys()]
        elif isinstance(feeds_raw, list):
            feeds = [str(x) for x in feeds_raw if x]

        data = {
            "ip": ip_clean,
            "resolved_from": resolved_from or "",
            "count": count_reports,
            "attacks": attacks,
            "maxrisk": ip_obj.get("maxrisk"),
            "first_seen": str(ip_obj.get("mindate") or ""),
            "last_seen": str(ip_obj.get("maxdate") or ""),
            "updated": str(ip_obj.get("updated") or ""),
            "as": str(ip_obj.get("as") or "").strip(),
            "asname": str(ip_obj.get("asname") or "").strip(),
            "network": str(ip_obj.get("network") or "").strip(),
            "country": str(ip_obj.get("ascountry") or ip_obj.get("country") or "").strip(),
            "abusecontact": str(ip_obj.get("asabusecontact") or ip_obj.get("abusecontact") or "").strip(),
            "threatfeeds": feeds,
            "comment": str(ip_obj.get("comment") or "").strip(),
        }
        has_activity = bool(count_reports or attacks or feeds)
        if has_activity:
            msg = f"{count_reports} report(s) | {attacks} target(s) attacked"
            if feeds:
                msg += f" | feeds: {', '.join(feeds[:3])}"
        else:
            msg = "No DShield scanner attacks observed"
        return OSINTSectionOutcome(
            key=spec.key,
            title=spec.title,
            status="ok" if has_activity else "empty",
            status_code=code,
            message=msg,
            count=count_reports if has_activity else 0,
            elapsed_ms=elapsed,
            data=data,
        )


    def lookup_wayback(self, target: str, kind: str) -> OSINTSectionOutcome:
        """Query Wayback Machine CDX API for passive historical website snapshots."""
        started = time.perf_counter()
        spec = OSINT_SOURCES_BY_KEY["osint_wayback"]
        if kind not in ("domain", "url"):
            return OSINTSectionOutcome(
                key=spec.key, title=spec.title, status="skipped", message=f"Wayback skipped for {kind}."
            )
        query_url = target.strip()
        code, payload, err = self._request_json(
            "GET",
            self.endpoints["wayback"],
            params={
                "url": query_url,
                "output": "json",
                "fl": "timestamp,original,statuscode,mimetype,length",
                "limit": "-8",
                "fastLatest": "true",
            },
            timeout=max(self.timeout, 10.0),
        )
        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        if err or not isinstance(payload, list):
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="error",
                status_code=code or None,
                message=err or "Wayback CDX query failed.",
                elapsed_ms=elapsed,
            )
        if len(payload) <= 1:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="empty",
                status_code=code,
                message="No Wayback Machine archive snapshots found.",
                elapsed_ms=elapsed,
            )
        header = [str(h) for h in payload[0]] if isinstance(payload[0], list) else []
        snapshots: list[dict[str, Any]] = []
        for row in payload[1:]:
            if not isinstance(row, list):
                continue
            rec = {header[i]: str(row[i]) for i in range(min(len(header), len(row)))}
            raw_ts = rec.get("timestamp", "")
            orig = rec.get("original", query_url)
            snapshots.append(
                {
                    "timestamp": raw_ts,
                    "date": _format_wayback_ts(raw_ts),
                    "original": orig,
                    "statuscode": rec.get("statuscode", "-"),
                    "mimetype": rec.get("mimetype", "-"),
                    "length": rec.get("length", "-"),
                    "archive_url": f"https://web.archive.org/web/{raw_ts}/{orig}" if raw_ts else "",
                }
            )
        snapshots.reverse()  # newest first
        latest = snapshots[0]["date"] if snapshots else ""
        data = {
            "query": query_url,
            "snapshot_count": len(snapshots),
            "latest_capture": latest,
            "snapshots": snapshots,
        }
        return OSINTSectionOutcome(
            key=spec.key,
            title=spec.title,
            status="ok",
            status_code=code,
            message=f"{len(snapshots)} recent snapshot(s) | Latest: {latest[:10]}",
            count=len(snapshots),
            elapsed_ms=elapsed,
            data=data,
        )


    def lookup_abuseipdb(
        self,
        ip_value: str,
        *,
        resolved_from: str | None = None,
    ) -> OSINTSectionOutcome:
        """Query AbuseIPDB v2 for IP abuse confidence score and crowdsourced reports."""
        started = time.perf_counter()
        spec = OSINT_SOURCES_BY_KEY["osint_abuseipdb"]
        if not _resolve_is_public_ip(ip_value):
            return OSINTSectionOutcome(
                key=spec.key, title=spec.title, status="skipped", message="Private IP."
            )
        api_key = self.config.abuseipdb_api_key
        if not api_key:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="not_configured",
                message="Add free AbuseIPDB API key in Settings (abuseipdb.com/register).",
            )
        ip_clean = ip_value.strip()
        code, payload, err = self._request_json(
            "GET",
            f"{self.endpoints['abuseipdb']}/check",
            params={"ipAddress": ip_clean, "maxAgeInDays": 90},
            headers={"Key": api_key, "Accept": "application/json"},
        )
        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        if err or not isinstance(payload, dict):
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="rate_limited" if code == 429 else "error",
                status_code=code or None,
                message=err or "AbuseIPDB lookup failed.",
                elapsed_ms=elapsed,
            )
        d = _as_dict(payload.get("data"))
        score = int(d.get("abuseConfidenceScore") or 0)
        total_reports = int(d.get("totalReports") or 0)
        hostnames = [str(h).lower().rstrip(".") for h in (d.get("hostnames") or []) if h]
        domain = str(d.get("domain") or "").lower().rstrip(".")

        pivots: list[dict[str, Any]] = []
        for hn in hostnames[:6]:
            if "." in hn:
                pivots.append(
                    {
                        "entity_id": f"idn:{hn}",
                        "name": hn,
                        "entity_type": "InternetDomainName",
                        "source_section": spec.key,
                        "relationship": "AbuseIPDB Hostname",
                        "pivot_kind": "domain",
                    }
                )

        data = {
            "ip": ip_clean,
            "resolved_from": resolved_from or "",
            "abuse_confidence_score": score,
            "total_reports": total_reports,
            "distinct_users": int(d.get("numDistinctUsers") or 0),
            "is_whitelisted": bool(d.get("isWhitelisted")),
            "is_tor": bool(d.get("isTor")),
            "country_code": str(d.get("countryCode") or ""),
            "usage_type": str(d.get("usageType") or ""),
            "isp": str(d.get("isp") or ""),
            "domain": domain,
            "hostnames": hostnames,
            "last_reported_at": str(d.get("lastReportedAt") or ""),
        }
        flags = [f"Abuse Score: {score}%", f"{total_reports} report(s)"]
        if data["is_tor"]:
            flags.append("TOR EXIT")
        if data["is_whitelisted"]:
            flags.append("Whitelisted")
        return OSINTSectionOutcome(
            key=spec.key,
            title=spec.title,
            status="ok",
            status_code=code,
            message=" | ".join(flags),
            count=max(1, total_reports),
            elapsed_ms=elapsed,
            data=data,
            pivots=pivots,
        )
