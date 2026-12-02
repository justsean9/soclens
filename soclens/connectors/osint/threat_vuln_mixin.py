"""OSINT OTX, GreyNoise, Hashlookup, CVE/EPSS/KEV, VirusTotal, and abuse.ch mixin."""

from __future__ import annotations

import base64
import concurrent.futures
import ipaddress
import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from soclens.connectors.osint.catalog_helpers import (
    _CVE_RE,
    _HEX_HASH_RE,
    OSINT_SOURCES_BY_KEY,
    OSINTSectionOutcome,
    _as_dict,
    _resolve_is_public_ip,
)
from soclens.connectors.osint.transport_base import OSINTTransportBase
from soclens.core_config.config import get_workspace_dir


class OSINTThreatVulnMixin(OSINTTransportBase):
    """Mixin for OTX, GreyNoise, Hashlookup, CVE/EPSS/KEV, VirusTotal, and abuse.ch."""

    def lookup_otx(self, target: str, kind: str) -> OSINTSectionOutcome:
        """Query AlienVault / LevelBlue OTX for threat pulses & passive DNS."""
        started = time.perf_counter()
        spec = OSINT_SOURCES_BY_KEY["osint_otx"]
        clean = target.strip()

        if kind == "ip":
            if not _resolve_is_public_ip(clean):
                return OSINTSectionOutcome(
                    key=spec.key, title=spec.title, status="skipped", message="Private IP."
                )
            ip_obj = ipaddress.ip_address(clean)
            ind_type = "IPv6" if ip_obj.version == 6 else "IPv4"
            ind_val = clean
        elif kind == "domain":
            ind_type = "domain"
            ind_val = clean.lower()
        elif kind == "url":
            ind_type = "url"
            ind_val = clean
        elif kind == "hash":
            ind_type = "file"
            ind_val = clean.lower()
        elif kind == "vulnerability":
            ind_type = "cve"
            ind_val = clean.upper()
        else:
            return OSINTSectionOutcome(
                key=spec.key, title=spec.title, status="skipped", message=f"OTX skipped for {kind}."
            )

        headers: dict[str, str] = {}
        if self.config.otx_api_key:
            headers["X-OTX-API-KEY"] = self.config.otx_api_key

        base = self.endpoints["otx"]
        gen_url = f"{base}/indicators/{ind_type}/{quote(ind_val, safe='')}/general"
        code, payload, err = self._request_json("GET", gen_url, headers=headers, allow_404=True)
        if code == 404 and err is None:
            elapsed = round((time.perf_counter() - started) * 1000.0, 2)
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="empty",
                status_code=404,
                message="Not found in AlienVault OTX.",
                elapsed_ms=elapsed,
            )
        if code in (401, 403) and not self.config.otx_api_key:
            elapsed = round((time.perf_counter() - started) * 1000.0, 2)
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="not_configured",
                status_code=code,
                message="Add free OTX API key in Settings (otx.alienvault.com) to unlock.",
                elapsed_ms=elapsed,
            )
        if err or not isinstance(payload, dict):
            elapsed = round((time.perf_counter() - started) * 1000.0, 2)
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="rate_limited" if code == 429 else "error",
                status_code=code or None,
                message=err or "OTX lookup failed.",
                elapsed_ms=elapsed,
            )

        # Optional passive DNS for IP/domain
        passive_dns: list[dict[str, Any]] = []
        if kind in ("ip", "domain") and not self._is_cancelled():
            pdns_url = f"{base}/indicators/{ind_type}/{quote(ind_val, safe='')}/passive_dns"
            _pc, pdns_payload, _pe = self._request_json(
                "GET", pdns_url, headers=headers, timeout=min(self.timeout, 5.0), allow_404=True
            )
            if isinstance(pdns_payload, dict):
                for row in (pdns_payload.get("passive_dns") or [])[:20]:
                    if isinstance(row, dict):
                        passive_dns.append(
                            {
                                "hostname": str(row.get("hostname") or ""),
                                "address": str(row.get("address") or ""),
                                "record_type": str(row.get("record_type") or ""),
                                "first": str(row.get("first") or ""),
                                "last": str(row.get("last") or ""),
                            }
                        )

        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        pulse_info = _as_dict(payload.get("pulse_info"))
        pulse_count = int(pulse_info.get("count") or 0)
        raw_pulses = [p for p in (pulse_info.get("pulses") or []) if isinstance(p, dict)]

        pulses: list[dict[str, Any]] = []
        adversaries: set[str] = set()
        malware_families: set[str] = set()
        attack_ids: set[str] = set()
        all_tags: set[str] = set()

        for p in raw_pulses[:15]:
            adv = str(p.get("adversary") or "").strip()
            if adv:
                adversaries.add(adv)
            p_tags = [str(tg) for tg in (p.get("tags") or []) if tg]
            all_tags.update(p_tags[:10])
            for mf in p.get("malware_families") or []:
                if isinstance(mf, dict) and mf.get("display_name"):
                    malware_families.add(str(mf["display_name"]))
                elif isinstance(mf, str) and mf:
                    malware_families.add(mf)
            for aid in p.get("attack_ids") or []:
                if isinstance(aid, dict) and aid.get("id"):
                    attack_ids.add(str(aid["id"]))
                elif isinstance(aid, str) and aid:
                    attack_ids.add(aid)
            pulses.append(
                {
                    "id": str(p.get("id") or ""),
                    "name": str(p.get("name") or "OTX Pulse"),
                    "modified": str(p.get("modified") or p.get("created") or ""),
                    "adversary": adv,
                    "tags": p_tags[:8],
                    "tlp": str(p.get("TLP") or p.get("tlp") or ""),
                }
            )

        validations = [
            f"{v.get('name')}: {v.get('message')}"
            for v in (payload.get("validation") or [])
            if isinstance(v, dict) and v.get("name")
        ]

        pivots: list[dict[str, Any]] = []
        seen_piv: set[str] = set()
        for pd in passive_dns[:10]:
            hn = pd.get("hostname", "").strip().lower().rstrip(".")
            addr = pd.get("address", "").strip()
            if kind == "ip" and hn and "." in hn and f"idn:{hn}" not in seen_piv:
                seen_piv.add(f"idn:{hn}")
                pivots.append(
                    {
                        "entity_id": f"idn:{hn}",
                        "name": hn,
                        "entity_type": "InternetDomainName",
                        "source_section": spec.key,
                        "relationship": "OTX Passive DNS Hostname",
                        "pivot_kind": "domain",
                    }
                )
            elif kind == "domain" and addr and _resolve_is_public_ip(addr) and f"ip:{addr}" not in seen_piv:
                seen_piv.add(f"ip:{addr}")
                pivots.append(
                    {
                        "entity_id": f"ip:{addr}",
                        "name": addr,
                        "entity_type": "IpAddress",
                        "source_section": spec.key,
                        "relationship": "OTX Passive DNS IP",
                        "pivot_kind": "ip",
                    }
                )
        for mitre in sorted(attack_ids)[:6]:
            pivots.append(
                {
                    "entity_id": f"mitre:{mitre.upper()}",
                    "name": mitre.upper(),
                    "entity_type": "MitreAttackIdentifier",
                    "source_section": spec.key,
                    "relationship": "OTX Pulse ATT&CK Technique",
                    "pivot_kind": "mitre",
                }
            )

        data = {
            "indicator": ind_val,
            "indicator_type": ind_type,
            "pulse_count": pulse_count,
            "reputation": payload.get("reputation"),
            "country_name": str(payload.get("country_name") or ""),
            "asn": str(payload.get("asn") or ""),
            "validations": validations,
            "adversaries": sorted(adversaries),
            "malware_families": sorted(malware_families),
            "attack_ids": sorted(attack_ids),
            "tags": sorted(all_tags)[:20],
            "pulses": pulses,
            "passive_dns": passive_dns,
            "gui_url": f"https://otx.alienvault.com/indicator/{ind_type.lower()}/{quote(ind_val, safe='')}",
        }
        has_data = bool(pulse_count or passive_dns or validations)
        msg_bits = [f"{pulse_count} pulse(s)"]
        if malware_families:
            msg_bits.append(f"malware: {', '.join(sorted(malware_families)[:3])}")
        if passive_dns:
            msg_bits.append(f"{len(passive_dns)} passive DNS")
        if validations:
            msg_bits.append("validated/whitelisted")
        return OSINTSectionOutcome(
            key=spec.key,
            title=spec.title,
            status="ok" if has_data else "empty",
            status_code=code,
            message=" | ".join(msg_bits) if has_data else "0 OTX pulses found.",
            count=max(pulse_count, len(passive_dns), 1 if validations else 0),
            elapsed_ms=elapsed,
            data=data,
            pivots=pivots,
        )


    def lookup_greynoise(
        self,
        ip_value: str,
        *,
        resolved_from: str | None = None,
    ) -> OSINTSectionOutcome:
        """Query GreyNoise Community API for Noise (scanner) / RIOT (benign) status."""
        started = time.perf_counter()
        spec = OSINT_SOURCES_BY_KEY["osint_greynoise"]
        if not _resolve_is_public_ip(ip_value):
            return OSINTSectionOutcome(
                key=spec.key, title=spec.title, status="skipped", message="Private IP."
            )
        ip_clean = ip_value.strip()
        headers: dict[str, str] = {"Accept": "application/json"}
        if self.config.greynoise_api_key:
            headers["key"] = self.config.greynoise_api_key

        code, payload, err = self._request_json(
            "GET",
            f"{self.endpoints['greynoise']}/{quote(ip_clean, safe='')}",
            headers=headers,
            allow_404=True,
        )
        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        if code == 404 and err is None:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="empty",
                status_code=404,
                message="IP not observed in GreyNoise Noise or RIOT datasets.",
                elapsed_ms=elapsed,
            )
        if code in (401, 403, 429) and not self.config.greynoise_api_key:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="not_configured" if code in (401, 403) else "rate_limited",
                status_code=code,
                message="Add free GreyNoise Community key in Settings (viz.greynoise.io/signup).",
                elapsed_ms=elapsed,
            )
        if err or not isinstance(payload, dict):
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="rate_limited" if code == 429 else "error",
                status_code=code or None,
                message=err or "GreyNoise lookup failed.",
                elapsed_ms=elapsed,
            )

        noise = bool(payload.get("noise"))
        riot = bool(payload.get("riot"))
        classification = str(payload.get("classification") or "unknown")
        name = str(payload.get("name") or "")
        data = {
            "ip": ip_clean,
            "resolved_from": resolved_from or "",
            "noise": noise,
            "riot": riot,
            "classification": classification,
            "name": name,
            "last_seen": str(payload.get("last_seen") or ""),
            "link": str(payload.get("link") or f"https://viz.greynoise.io/ip/{ip_clean}"),
            "message": str(payload.get("message") or ""),
        }
        flags: list[str] = []
        if riot:
            flags.append(f"RIOT Benign ({name or 'Known Service'})")
        if noise:
            flags.append("Internet Mass Scanner")
        if classification and classification != "unknown":
            flags.append(classification.upper())
        return OSINTSectionOutcome(
            key=spec.key,
            title=spec.title,
            status="ok",
            status_code=code,
            message=" | ".join(flags) or "Observed in GreyNoise",
            count=1,
            elapsed_ms=elapsed,
            data=data,
        )


    def lookup_hashlookup(self, file_hash: str) -> OSINTSectionOutcome:
        """Check file hash against CIRCL Hashlookup (NSRL known-good software database)."""
        started = time.perf_counter()
        spec = OSINT_SOURCES_BY_KEY["osint_hashlookup"]
        clean = file_hash.strip().lower()
        if not _HEX_HASH_RE.match(clean):
            return OSINTSectionOutcome(
                key=spec.key, title=spec.title, status="skipped", message="Not an MD5/SHA1/SHA256 hash."
            )
        algo = {32: "md5", 40: "sha1", 64: "sha256"}[len(clean)]
        code, payload, err = self._request_json(
            "GET",
            f"{self.endpoints['hashlookup']}/{algo}/{clean}",
            allow_404=True,
        )
        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        if code == 404 or (err is None and isinstance(payload, dict) and not payload):
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="empty",
                status_code=code,
                message="Not present in CIRCL/NSRL known-good software catalog.",
                elapsed_ms=elapsed,
            )
        if err or not isinstance(payload, dict):
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="error",
                status_code=code or None,
                message=err or "CIRCL Hashlookup query failed.",
                elapsed_ms=elapsed,
            )

        prod = _as_dict(payload.get("ProductCode"))
        os_info = _as_dict(payload.get("OpSystemCode"))
        trust = payload.get("hashlookup:trust")
        file_name = str(payload.get("FileName") or "")
        product_name = str(prod.get("ProductName") or payload.get("ProductName") or "")
        data = {
            "known_good": True,
            "file_name": file_name,
            "file_size": str(payload.get("FileSize") or ""),
            "product_name": product_name,
            "product_version": str(prod.get("ProductVersion") or ""),
            "os_name": str(os_info.get("OpSystemName") or ""),
            "trust": trust,
            "md5": str(payload.get("MD5") or ""),
            "sha1": str(payload.get("SHA-1") or ""),
            "sha256": str(payload.get("SHA-256") or ""),
            "crc32": str(payload.get("CRC32") or ""),
            "source": str(payload.get("source") or "NSRL"),
        }
        label = product_name or file_name or "Known-good software"
        trust_str = f" (trust {trust}/100)" if trust is not None else ""
        return OSINTSectionOutcome(
            key=spec.key,
            title=spec.title,
            status="ok",
            status_code=code,
            message=f"NSRL Known-Good: {label}{trust_str}",
            count=1,
            elapsed_ms=elapsed,
            data=data,
        )


    def _load_cisa_kev_index(self) -> dict[str, dict[str, Any]]:
        """Load CISA KEV catalog keyed by CVE ID with 24-hour memory & disk cache."""
        now = time.time()
        with self._KEV_LOCK:
            if (
                self._KEV_MEMORY_CACHE is not None
                and (now - self._KEV_MEMORY_CACHE[0]) < 86400
            ):
                return self._KEV_MEMORY_CACHE[1]

        cache_path: Path | None = None
        try:
            ws = self.workspace_dir or get_workspace_dir()
            cache_path = ws / "cache" / "cisa_kev.json"
            if cache_path.is_file() and (now - cache_path.stat().st_mtime) < 86400:
                loaded = json.loads(cache_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and isinstance(loaded.get("vulnerabilities"), list):
                    idx = {
                        str(v.get("cveID", "")).upper(): v
                        for v in loaded["vulnerabilities"]
                        if isinstance(v, dict) and v.get("cveID")
                    }
                    with self._KEV_LOCK:
                        self._KEV_MEMORY_CACHE = (now, idx)
                    return idx
        except Exception:
            pass

        _code, payload, err = self._request_json(
            "GET",
            self.endpoints["cisa_kev"],
            timeout=max(self.timeout, 10.0),
        )
        if err or not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
            return {}
        idx = {
            str(v.get("cveID", "")).upper(): v
            for v in payload["vulnerabilities"]
            if isinstance(v, dict) and v.get("cveID")
        }
        with self._KEV_LOCK:
            self._KEV_MEMORY_CACHE = (now, idx)
        if cache_path is not None:
            try:
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                cache_path.write_text(json.dumps(payload), encoding="utf-8")
            except OSError:
                pass
        return idx


    def lookup_vuln(self, cve_id: str) -> OSINTSectionOutcome:
        """Query MITRE CVE AWG 5.x, FIRST EPSS, and CISA KEV concurrently for a CVE."""
        started = time.perf_counter()
        spec = OSINT_SOURCES_BY_KEY["osint_vuln"]
        cve = cve_id.strip().upper()
        if not _CVE_RE.match(cve):
            return OSINTSectionOutcome(
                key=spec.key, title=spec.title, status="skipped", message="Not a CVE identifier."
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            f_cve = pool.submit(
                self._request_json,
                "GET",
                f"{self.endpoints['cveawg']}/{quote(cve, safe='')}",
                allow_404=True,
            )
            f_epss = pool.submit(
                self._request_json,
                "GET",
                self.endpoints["epss"],
                params={"cve": cve},
            )
            f_kev = pool.submit(self._load_cisa_kev_index)
            c_cve, p_cve, e_cve = f_cve.result()
            _c_ep, p_ep, _e_ep = f_epss.result()
            kev_idx = f_kev.result()

        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        kev_entry = kev_idx.get(cve) if isinstance(kev_idx, dict) else None

        epss_score: float | None = None
        epss_pct: float | None = None
        epss_date = ""
        if isinstance(p_ep, dict):
            ep_rows = p_ep.get("data") or []
            if isinstance(ep_rows, list) and ep_rows and isinstance(ep_rows[0], dict):
                try:
                    epss_score = float(ep_rows[0]["epss"])
                except (KeyError, TypeError, ValueError):
                    pass
                try:
                    epss_pct = float(ep_rows[0]["percentile"])
                except (KeyError, TypeError, ValueError):
                    pass
                epss_date = str(ep_rows[0].get("date") or "")

        cve_meta: dict[str, Any] = {}
        description = ""
        cvss_score: float | None = None
        cvss_severity = ""
        cvss_vector = ""
        cvss_version = ""
        cwes: list[str] = []
        affected: list[dict[str, str]] = []
        references: list[str] = []

        if isinstance(p_cve, dict):
            cve_meta = _as_dict(p_cve.get("cveMetadata"))
            containers = _as_dict(p_cve.get("containers"))
            cna = _as_dict(containers.get("cna"))
            adp_list = [a for a in (containers.get("adp") or []) if isinstance(a, dict)]

            for desc in cna.get("descriptions") or []:
                if isinstance(desc, dict) and desc.get("value"):
                    if str(desc.get("lang") or "").lower().startswith("en") or not description:
                        description = str(desc["value"]).strip()
                        if str(desc.get("lang") or "").lower().startswith("en"):
                            break

            metric_blocks = list(cna.get("metrics") or [])
            for adp in adp_list:
                metric_blocks.extend(adp.get("metrics") or [])
            for m in metric_blocks:
                if not isinstance(m, dict):
                    continue
                for mk in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                    obj = m.get(mk)
                    if isinstance(obj, dict) and obj.get("baseScore") is not None:
                        try:
                            cvss_score = float(obj["baseScore"])
                        except (TypeError, ValueError):
                            pass
                        cvss_severity = str(obj.get("baseSeverity") or "")
                        cvss_vector = str(obj.get("vectorString") or "")
                        cvss_version = str(obj.get("version") or mk)
                        break
                if cvss_score is not None:
                    break

            for pt in cna.get("problemTypes") or []:
                if not isinstance(pt, dict):
                    continue
                for pd in pt.get("descriptions") or []:
                    if isinstance(pd, dict):
                        cwe_val = str(pd.get("cweId") or pd.get("description") or "").strip()
                        if cwe_val and cwe_val not in cwes:
                            cwes.append(cwe_val)

            for aff in (cna.get("affected") or [])[:12]:
                if not isinstance(aff, dict):
                    continue
                versions = [
                    str(v.get("version") or v.get("lessThan") or "")
                    for v in (aff.get("versions") or [])[:4]
                    if isinstance(v, dict)
                ]
                affected.append(
                    {
                        "vendor": str(aff.get("vendor") or "-"),
                        "product": str(aff.get("product") or "-"),
                        "versions": ", ".join(v for v in versions if v) or str(aff.get("defaultStatus") or "-"),
                    }
                )

            for ref in (cna.get("references") or [])[:12]:
                if isinstance(ref, dict) and ref.get("url"):
                    references.append(str(ref["url"]))

        has_any = bool(cve_meta or epss_score is not None or kev_entry)
        if not has_any and e_cve:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="error",
                status_code=c_cve or None,
                message=e_cve,
                elapsed_ms=elapsed,
            )
        if not has_any:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="empty",
                status_code=c_cve or 404,
                message=f"No CVE/EPSS/KEV records found for {cve}.",
                elapsed_ms=elapsed,
            )

        data = {
            "cve_id": cve,
            "state": str(cve_meta.get("state") or ""),
            "assigner": str(cve_meta.get("assignerShortName") or ""),
            "date_published": str(cve_meta.get("datePublished") or ""),
            "date_updated": str(cve_meta.get("dateUpdated") or ""),
            "cvss_score": cvss_score,
            "cvss_severity": cvss_severity,
            "cvss_vector": cvss_vector,
            "cvss_version": cvss_version,
            "cwes": cwes[:8],
            "description": description,
            "affected": affected,
            "references": references,
            "epss_score": epss_score,
            "epss_percentile": epss_pct,
            "epss_date": epss_date,
            "in_kev": kev_entry is not None,
            "kev": kev_entry or {},
        }
        bits: list[str] = []
        if kev_entry is not None:
            ransom = str(kev_entry.get("knownRansomwareCampaignUse") or "")
            bits.append(f"CISA KEV ACTIVE EXPLOIT{f' (Ransomware: {ransom})' if ransom == 'Known' else ''}")
        if cvss_score is not None:
            bits.append(f"CVSS {cvss_score} ({cvss_severity or 'N/A'})")
        if epss_score is not None:
            bits.append(f"EPSS {epss_score * 100:.1f}%")
        return OSINTSectionOutcome(
            key=spec.key,
            title=spec.title,
            status="ok",
            status_code=200,
            message=" | ".join(bits) or f"CVE record retrieved for {cve}.",
            count=1,
            elapsed_ms=elapsed,
            data=data,
        )


    def lookup_virustotal(self, target: str, kind: str) -> OSINTSectionOutcome:
        """Query VirusTotal API v3 for IP, domain, URL, or file hash detections."""
        started = time.perf_counter()
        spec = OSINT_SOURCES_BY_KEY["osint_virustotal"]
        api_key = self.config.vt_api_key
        if not api_key:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="not_configured",
                message="Add free VirusTotal API key in Settings (virustotal.com/gui/join-us).",
            )

        clean = target.strip()
        if kind == "ip":
            if not _resolve_is_public_ip(clean):
                return OSINTSectionOutcome(
                    key=spec.key, title=spec.title, status="skipped", message="Private IP."
                )
            path = f"ip_addresses/{quote(clean, safe='')}"
            gui_url = f"https://www.virustotal.com/gui/ip-address/{quote(clean, safe='')}"
        elif kind == "domain":
            dom = clean.lower()
            path = f"domains/{quote(dom, safe='')}"
            gui_url = f"https://www.virustotal.com/gui/domain/{quote(dom, safe='')}"
        elif kind == "hash":
            h = clean.lower()
            path = f"files/{quote(h, safe='')}"
            gui_url = f"https://www.virustotal.com/gui/file/{quote(h, safe='')}"
        elif kind == "url":
            url_id = base64.urlsafe_b64encode(clean.encode("utf-8")).decode("ascii").rstrip("=")
            path = f"urls/{url_id}"
            gui_url = f"https://www.virustotal.com/gui/url/{url_id}"
        else:
            return OSINTSectionOutcome(
                key=spec.key, title=spec.title, status="skipped", message=f"VirusTotal skipped for {kind}."
            )

        code, payload, err = self._request_json(
            "GET",
            f"{self.endpoints['virustotal']}/{path}",
            headers={"x-apikey": api_key, "Accept": "application/json"},
            allow_404=True,
        )
        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        if code == 404 and err is None:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="empty",
                status_code=404,
                message="No VirusTotal record found for this indicator.",
                elapsed_ms=elapsed,
            )
        if err or not isinstance(payload, dict):
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="rate_limited" if code == 429 else "error",
                status_code=code or None,
                message=err or "VirusTotal lookup failed.",
                elapsed_ms=elapsed,
            )

        data_obj = _as_dict(payload.get("data"))
        attrs = _as_dict(data_obj.get("attributes"))
        stats = _as_dict(attrs.get("last_analysis_stats"))
        mal = int(stats.get("malicious") or 0)
        susp = int(stats.get("suspicious") or 0)
        harm = int(stats.get("harmless") or 0)
        undet = int(stats.get("undetected") or 0)
        timeout_c = int(stats.get("timeout") or 0)
        total_engines = mal + susp + harm + undet + timeout_c

        results_map = _as_dict(attrs.get("last_analysis_results"))
        flagging: list[dict[str, str]] = []
        for eng_name, res_obj in results_map.items():
            if not isinstance(res_obj, dict):
                continue
            cat = str(res_obj.get("category") or "")
            if cat in ("malicious", "suspicious"):
                flagging.append(
                    {
                        "engine": str(eng_name),
                        "category": cat,
                        "result": str(res_obj.get("result") or cat),
                    }
                )
        flagging.sort(key=lambda x: (x["category"] != "malicious", x["engine"].lower()))

        categories_raw = _as_dict(attrs.get("categories"))
        categories = sorted({str(v) for v in categories_raw.values() if v})[:8]

        cert = _as_dict(attrs.get("last_https_certificate"))
        cert_exts = _as_dict(cert.get("extensions"))
        cert_sans = [str(s).lower().lstrip("*.") for s in (cert_exts.get("subject_alternative_name") or []) if s]

        pivots: list[dict[str, Any]] = []
        for san in cert_sans[:8]:
            if "." in san and san != clean.lower():
                pivots.append(
                    {
                        "entity_id": f"idn:{san}",
                        "name": san,
                        "entity_type": "InternetDomainName",
                        "source_section": spec.key,
                        "relationship": "VirusTotal HTTPS Cert SAN",
                        "pivot_kind": "domain",
                    }
                )

        pop_threat = attrs.get("popular_threat_classification")
        threat_label = (
            str(pop_threat.get("suggested_threat_label") or "")
            if isinstance(pop_threat, dict)
            else ""
        )
        creation_ts = attrs.get("creation_date")
        creation_iso = (
            datetime.fromtimestamp(int(creation_ts), tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            if isinstance(creation_ts, (int, float))
            else ""
        )

        data = {
            "indicator": clean,
            "kind": kind,
            "malicious": mal,
            "suspicious": susp,
            "harmless": harm,
            "undetected": undet,
            "total_engines": total_engines,
            "reputation": attrs.get("reputation"),
            "categories": categories,
            "tags": [str(t) for t in (attrs.get("tags") or [])[:12]],
            "registrar": str(attrs.get("registrar") or ""),
            "creation_date": creation_iso,
            "as_owner": str(attrs.get("as_owner") or ""),
            "asn": f"AS{attrs['asn']}" if attrs.get("asn") else "",
            "country": str(attrs.get("country") or ""),
            "network": str(attrs.get("network") or ""),
            "meaningful_name": str(attrs.get("meaningful_name") or ""),
            "type_description": str(attrs.get("type_description") or ""),
            "size": attrs.get("size"),
            "threat_label": threat_label,
            "flagging_vendors": flagging[:25],
            "cert_sans": cert_sans[:15],
            "gui_url": gui_url,
        }
        msg = f"{mal}/{total_engines} malicious"
        if susp:
            msg += f", {susp} suspicious"
        if threat_label:
            msg += f" ({threat_label})"
        return OSINTSectionOutcome(
            key=spec.key,
            title=spec.title,
            status="ok",
            status_code=code,
            message=msg,
            count=max(1, mal + susp),
            elapsed_ms=elapsed,
            data=data,
            pivots=pivots,
        )


    def lookup_abusech(self, target: str, kind: str) -> OSINTSectionOutcome:
        """Query abuse.ch ThreatFox, URLhaus, and MalwareBazaar using one free Auth-Key."""
        started = time.perf_counter()
        spec = OSINT_SOURCES_BY_KEY["osint_abusech"]
        if kind not in ("ip", "domain", "url", "hash"):
            return OSINTSectionOutcome(
                key=spec.key, title=spec.title, status="skipped", message=f"abuse.ch skipped for {kind}."
            )
        if kind == "ip" and not _resolve_is_public_ip(target):
            return OSINTSectionOutcome(
                key=spec.key, title=spec.title, status="skipped", message="Private IP."
            )
        api_key = self.config.abusech_api_key
        if not api_key:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="not_configured",
                message="Add free abuse.ch Auth-Key in Settings (auth.abuse.ch) for ThreatFox/URLhaus/MalwareBazaar.",
            )

        clean = target.strip()
        auth_headers = {"Auth-Key": api_key}

        def _query_threatfox() -> list[dict[str, Any]]:
            body = (
                {"query": "search_hash", "hash": clean.lower()}
                if kind == "hash"
                else {"query": "search_ioc", "search_term": clean}
            )
            _c, p, _e = self._request_json(
                "POST", f"{self.endpoints['threatfox']}/", headers=auth_headers, json_body=body
            )
            if isinstance(p, dict) and p.get("query_status") == "ok" and isinstance(p.get("data"), list):
                return [x for x in p["data"] if isinstance(x, dict)][:15]
            return []

        def _query_urlhaus() -> dict[str, Any]:
            uh_base = self.endpoints["urlhaus"]
            if kind == "url":
                _c, p, _e = self._request_json(
                    "POST", f"{uh_base}/url/", headers=auth_headers, data={"url": clean}
                )
            elif kind in ("domain", "ip"):
                _c, p, _e = self._request_json(
                    "POST", f"{uh_base}/host/", headers=auth_headers, data={"host": clean.lower()}
                )
            elif kind == "hash":
                field_name = "sha256_hash" if len(clean) == 64 else ("md5_hash" if len(clean) == 32 else None)
                if not field_name:
                    return {}
                _c, p, _e = self._request_json(
                    "POST", f"{uh_base}/payload/", headers=auth_headers, data={field_name: clean.lower()}
                )
            else:
                return {}
            if isinstance(p, dict) and p.get("query_status") == "ok":
                return p
            return {}

        def _query_malwarebazaar() -> list[dict[str, Any]]:
            if kind != "hash":
                return []
            _c, p, _e = self._request_json(
                "POST",
                f"{self.endpoints['malwarebazaar']}/",
                headers=auth_headers,
                data={"query": "get_info", "hash": clean.lower()},
            )
            if isinstance(p, dict) and p.get("query_status") == "ok" and isinstance(p.get("data"), list):
                return [x for x in p["data"] if isinstance(x, dict)][:5]
            return []

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            f_tf = pool.submit(_query_threatfox)
            f_uh = pool.submit(_query_urlhaus)
            f_mb = pool.submit(_query_malwarebazaar)
            tf_hits = f_tf.result()
            uh_data = f_uh.result()
            mb_hits = f_mb.result()

        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        uh_urls = [u for u in (uh_data.get("urls") or []) if isinstance(u, dict)] if uh_data else []
        total_hits = len(tf_hits) + len(mb_hits) + (len(uh_urls) if uh_urls else (1 if uh_data else 0))

        pivots: list[dict[str, Any]] = []
        seen_piv: set[str] = set()
        for hit in tf_hits[:6]:
            mal_name = str(hit.get("malware_printable") or hit.get("malware") or "").strip()
            if mal_name and f"mal:{mal_name.lower()}" not in seen_piv:
                seen_piv.add(f"mal:{mal_name.lower()}")
                pivots.append(
                    {
                        "entity_id": f"malware:{mal_name}",
                        "name": mal_name,
                        "entity_type": "Malware",
                        "source_section": spec.key,
                        "relationship": f"ThreatFox ({hit.get('threat_type') or 'IOC'})",
                        "pivot_kind": "malware",
                    }
                )
        for u in uh_urls[:6]:
            u_val = str(u.get("url") or "").strip()
            if u_val and f"url:{u_val}" not in seen_piv:
                seen_piv.add(f"url:{u_val}")
                pivots.append(
                    {
                        "entity_id": f"url:{u_val}",
                        "name": u_val,
                        "entity_type": "URL",
                        "source_section": spec.key,
                        "relationship": f"URLhaus ({u.get('url_status') or 'listed'})",
                        "pivot_kind": "url",
                    }
                )

        if total_hits == 0:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="empty",
                status_code=200,
                message="No matches across ThreatFox, URLhaus, or MalwareBazaar.",
                elapsed_ms=elapsed,
            )

        data = {
            "indicator": clean,
            "kind": kind,
            "threatfox": tf_hits,
            "urlhaus": uh_data,
            "malwarebazaar": mb_hits,
        }
        parts: list[str] = []
        if tf_hits:
            fams = sorted({str(h.get("malware_printable") or h.get("malware") or "IOC") for h in tf_hits})
            parts.append(f"ThreatFox: {len(tf_hits)} ({', '.join(fams[:2])})")
        if uh_data:
            uh_cnt = len(uh_urls) or 1
            parts.append(f"URLhaus: {uh_cnt} hit(s)")
        if mb_hits:
            sig = str(mb_hits[0].get("signature") or "Matched")
            parts.append(f"MalwareBazaar: {sig}")
        return OSINTSectionOutcome(
            key=spec.key,
            title=spec.title,
            status="ok",
            status_code=200,
            message=" | ".join(parts),
            count=total_hits,
            elapsed_ms=elapsed,
            data=data,
            pivots=pivots,
        )
