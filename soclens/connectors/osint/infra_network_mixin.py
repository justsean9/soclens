"""OSINT passive DNS, RDAP, GeoIP, and BGP/ASN lookup mixin."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import re
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlparse

from soclens.connectors.osint.catalog_helpers import (
    _ASN_NUM_RE,
    _DNS_RCODE_NAMES,
    _DNS_TYPE_NUM_TO_NAME,
    OSINT_SOURCES_BY_KEY,
    OSINTSectionOutcome,
    _as_dict,
    _collect_rdap_entities,
    _parse_iso_datetime,
    _resolve_is_public_ip,
    extract_registrable_domain,
)
from soclens.connectors.osint.threat_vuln_mixin import OSINTThreatVulnMixin


class OSINTInfraNetworkMixin(OSINTThreatVulnMixin):
    """Mixin for DNS (DoH), RDAP, GeoIP, and BGP/RIPESTAT lookups."""

    def _doh_query(self, name: str, rtype: str) -> tuple[int | None, dict[str, Any] | None, str | None]:
        """Query Cloudflare DoH JSON with automatic fallback to Google DoH."""
        primary = self.endpoints["doh_primary"]
        code, payload, err = self._request_json(
            "GET",
            primary,
            params={"name": name, "type": rtype},
            headers={"Accept": "application/dns-json"},
            timeout=min(self.timeout, 6.0),
        )
        if err is None and isinstance(payload, dict):
            return code, payload, None

        fallback = self.endpoints["doh_fallback"]
        if fallback and fallback != primary:
            code2, payload2, err2 = self._request_json(
                "GET",
                fallback,
                params={"name": name, "type": rtype},
                headers={"Accept": "application/json"},
                timeout=min(self.timeout, 6.0),
            )
            if err2 is None and isinstance(payload2, dict):
                return code2, payload2, None
            return code2, None, err2 or err
        return code, None, err


    def lookup_dns(self, target: str, kind: str) -> OSINTSectionOutcome:
        """Resolve DNS records, reverse PTR, DNSSEC, and SPF/DMARC email posture via DoH."""
        started = time.perf_counter()
        spec = OSINT_SOURCES_BY_KEY["osint_dns"]
        pivots: list[dict[str, Any]] = []

        if kind == "ip":
            try:
                ip_obj = ipaddress.ip_address(target.strip())
            except ValueError:
                return OSINTSectionOutcome(
                    key=spec.key, title=spec.title, status="skipped", message="Invalid IP address."
                )
            rev_name = ip_obj.reverse_pointer
            code, payload, err = self._doh_query(rev_name, "PTR")
            elapsed = round((time.perf_counter() - started) * 1000.0, 2)
            if err or not isinstance(payload, dict):
                return OSINTSectionOutcome(
                    key=spec.key,
                    title=spec.title,
                    status="error",
                    status_code=code or None,
                    message=err or "Reverse DNS query failed.",
                    elapsed_ms=elapsed,
                )
            rcode_num = int(payload.get("Status", 0))
            rcode = _DNS_RCODE_NAMES.get(rcode_num, str(rcode_num))
            answers = [
                a for a in (payload.get("Answer") or []) if isinstance(a, dict)
            ]
            ptrs: list[str] = []
            records: list[dict[str, Any]] = []
            for ans in answers:
                val = str(ans.get("data") or "").strip().rstrip(".")
                if not val:
                    continue
                ptrs.append(val)
                records.append(
                    {
                        "type": "PTR",
                        "name": str(ans.get("name") or rev_name).rstrip("."),
                        "ttl": ans.get("TTL"),
                        "value": val,
                    }
                )
                if "." in val:
                    pivots.append(
                        {
                            "entity_id": f"idn:{val.lower()}",
                            "name": val.lower(),
                            "entity_type": "InternetDomainName",
                            "source_section": spec.key,
                            "relationship": "Reverse DNS (PTR)",
                            "pivot_kind": "domain",
                        }
                    )
            data = {
                "query": target,
                "reverse_pointer": rev_name,
                "rcode": rcode,
                "dnssec": bool(payload.get("AD")),
                "ptr": ptrs,
                "records": records,
            }
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="ok" if ptrs else "empty",
                status_code=200,
                message=f"PTR: {', '.join(ptrs[:3])}" if ptrs else f"No PTR record ({rcode}).",
                count=len(ptrs),
                elapsed_ms=elapsed,
                data=data,
                pivots=pivots,
            )

        domain = target.strip().lower().rstrip(".")
        if kind == "url":
            host = urlparse(target).hostname
            domain = host.lower().rstrip(".") if host else ""
        elif kind == "email" and "@" in domain:
            domain = domain.split("@", 1)[1].strip()
        if not domain or "." not in domain:
            return OSINTSectionOutcome(
                key=spec.key, title=spec.title, status="skipped", message=f"DNS skipped for {kind}."
            )

        queries: list[tuple[str, str]] = [
            (domain, "A"),
            (domain, "AAAA"),
            (domain, "NS"),
            (domain, "MX"),
            (domain, "TXT"),
            (domain, "CNAME"),
            (domain, "SOA"),
            (domain, "CAA"),
            (f"_dmarc.{domain}", "TXT"),
        ]
        raw_results: dict[tuple[str, str], tuple[int | None, dict[str, Any] | None, str | None]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            fmap = {pool.submit(self._doh_query, qname, qtype): (qname, qtype) for qname, qtype in queries}
            for fut in concurrent.futures.as_completed(fmap):
                raw_results[fmap[fut]] = fut.result()

        records_by_type: dict[str, list[str]] = {}
        flat_records: list[dict[str, Any]] = []
        dmarc_records: list[str] = []
        any_success = False
        rcode_num = 0
        dnssec = False
        first_err: str | None = None

        for (qname, qtype), (_code, payload, err) in raw_results.items():
            if err or not isinstance(payload, dict):
                if first_err is None and err:
                    first_err = err
                continue
            any_success = True
            if qname == domain and qtype == "A":
                rcode_num = int(payload.get("Status", 0))
                dnssec = bool(payload.get("AD"))
            elif payload.get("AD"):
                dnssec = True
            for ans in payload.get("Answer") or []:
                if not isinstance(ans, dict):
                    continue
                ans_type = _DNS_TYPE_NUM_TO_NAME.get(int(ans.get("type", 0)), qtype)
                val = str(ans.get("data") or "").strip()
                if not val:
                    continue
                if qname.startswith("_dmarc."):
                    cleaned_txt = val.strip('"')
                    if cleaned_txt not in dmarc_records:
                        dmarc_records.append(cleaned_txt)
                    flat_records.append(
                        {"type": "DMARC", "name": qname, "ttl": ans.get("TTL"), "value": cleaned_txt}
                    )
                    continue
                cleaned = val.strip('"') if ans_type == "TXT" else val.rstrip(".")
                records_by_type.setdefault(ans_type, [])
                if cleaned not in records_by_type[ans_type]:
                    records_by_type[ans_type].append(cleaned)
                flat_records.append(
                    {
                        "type": ans_type,
                        "name": str(ans.get("name") or qname).rstrip("."),
                        "ttl": ans.get("TTL"),
                        "value": cleaned,
                    }
                )

        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        if not any_success:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="error",
                message=first_err or "DoH DNS resolution failed.",
                elapsed_ms=elapsed,
            )

        a_records = records_by_type.get("A", [])
        aaaa_records = records_by_type.get("AAAA", [])
        ns_records = records_by_type.get("NS", [])
        mx_records = records_by_type.get("MX", [])
        txt_records = records_by_type.get("TXT", [])
        cname_records = records_by_type.get("CNAME", [])

        # Email security analysis (SPF & DMARC)
        spf_record = next((t for t in txt_records if t.lower().startswith("v=spf1")), "")
        if not spf_record:
            spf_status = "Missing"
        elif "-all" in spf_record.lower():
            spf_status = "Strict (-all hardfail)"
        elif "~all" in spf_record.lower():
            spf_status = "Softfail (~all)"
        elif "+all" in spf_record.lower():
            spf_status = "Permissive (+all — weak!)"
        else:
            spf_status = "Present"

        dmarc_record = next((d for d in dmarc_records if "v=dmarc1" in d.lower()), "")
        dmarc_policy = "Missing"
        if dmarc_record:
            m_pol = re.search(r"(?:^|[;\s])p\s*=\s*([a-zA-Z]+)", dmarc_record, re.IGNORECASE)
            dmarc_policy = m_pol.group(1).lower() if m_pol else "present"

        # Extract actionable pivots
        for ip_val in a_records[:6] + aaaa_records[:4]:
            try:
                ipaddress.ip_address(ip_val)
            except ValueError:
                continue
            pivots.append(
                {
                    "entity_id": f"ip:{ip_val}",
                    "name": ip_val,
                    "entity_type": "IpAddress",
                    "source_section": spec.key,
                    "relationship": f"DNS {'AAAA' if ':' in ip_val else 'A'} Record",
                    "pivot_kind": "ip",
                }
            )
        for ns_val in ns_records[:4]:
            clean_ns = ns_val.lower().rstrip(".")
            if "." in clean_ns:
                pivots.append(
                    {
                        "entity_id": f"idn:{clean_ns}",
                        "name": clean_ns,
                        "entity_type": "InternetDomainName",
                        "source_section": spec.key,
                        "relationship": "Authoritative Nameserver (NS)",
                        "pivot_kind": "domain",
                    }
                )
        for mx_val in mx_records[:4]:
            mx_host = mx_val.split()[-1].lower().rstrip(".")
            if "." in mx_host and mx_host != domain:
                pivots.append(
                    {
                        "entity_id": f"idn:{mx_host}",
                        "name": mx_host,
                        "entity_type": "InternetDomainName",
                        "source_section": spec.key,
                        "relationship": "Mail Exchanger (MX)",
                        "pivot_kind": "domain",
                    }
                )
        for cn_val in cname_records[:3]:
            clean_cn = cn_val.lower().rstrip(".")
            if "." in clean_cn and clean_cn != domain:
                pivots.append(
                    {
                        "entity_id": f"idn:{clean_cn}",
                        "name": clean_cn,
                        "entity_type": "InternetDomainName",
                        "source_section": spec.key,
                        "relationship": "CNAME Target",
                        "pivot_kind": "domain",
                    }
                )

        rcode = _DNS_RCODE_NAMES.get(rcode_num, str(rcode_num))
        data = {
            "domain": domain,
            "rcode": rcode,
            "dnssec": dnssec,
            "a": a_records,
            "aaaa": aaaa_records,
            "ns": ns_records,
            "mx": mx_records,
            "txt": txt_records,
            "cname": cname_records,
            "soa": records_by_type.get("SOA", []),
            "caa": records_by_type.get("CAA", []),
            "spf": spf_record,
            "spf_status": spf_status,
            "dmarc": dmarc_record,
            "dmarc_policy": dmarc_policy,
            "records": flat_records,
        }
        total_cnt = len(flat_records)
        summary_bits = []
        if a_records:
            summary_bits.append(f"A: {', '.join(a_records[:2])}")
        if rcode == "NXDOMAIN":
            summary_bits.append("NXDOMAIN")
        summary_bits.append(f"{total_cnt} record(s)")
        return OSINTSectionOutcome(
            key=spec.key,
            title=spec.title,
            status="ok" if (total_cnt > 0 or rcode == "NXDOMAIN") else "empty",
            status_code=200,
            message=" | ".join(summary_bits),
            count=max(total_cnt, 1 if rcode == "NXDOMAIN" else 0),
            elapsed_ms=elapsed,
            data=data,
            pivots=pivots,
        )


    def lookup_rdap(self, target: str, kind: str) -> OSINTSectionOutcome:
        """Query official IANA RDAP for domain, IP netblock, or ASN registration data."""
        started = time.perf_counter()
        spec = OSINT_SOURCES_BY_KEY["osint_rdap"]
        base = self.endpoints["rdap"]
        pivots: list[dict[str, Any]] = []

        if kind == "ip":
            if not _resolve_is_public_ip(target):
                return OSINTSectionOutcome(
                    key=spec.key,
                    title=spec.title,
                    status="skipped",
                    message="Private / non-routable IP address.",
                )
            url = f"{base}/ip/{quote(target.strip(), safe='')}"
            code, payload, err = self._request_json("GET", url, allow_404=True)
            queried = target.strip()
        elif kind == "asn":
            m_asn = _ASN_NUM_RE.match(target.strip())
            if not m_asn:
                return OSINTSectionOutcome(
                    key=spec.key, title=spec.title, status="skipped", message="Invalid ASN."
                )
            asn_num = m_asn.group(1)
            url = f"{base}/autnum/{asn_num}"
            code, payload, err = self._request_json("GET", url, allow_404=True)
            queried = f"AS{asn_num}"
        elif kind in ("domain", "url", "email"):
            dom = target.strip().lower().rstrip(".")
            if kind == "url":
                host = urlparse(target).hostname
                dom = host.lower().rstrip(".") if host else ""
            elif kind == "email" and "@" in dom:
                dom = dom.split("@", 1)[1].strip()
            if not dom or "." not in dom:
                return OSINTSectionOutcome(
                    key=spec.key, title=spec.title, status="skipped", message="No domain to query."
                )
            queried = dom
            code, payload, err = self._request_json(
                "GET", f"{base}/domain/{quote(dom, safe='')}", allow_404=True
            )
            apex = extract_registrable_domain(dom)
            if (code == 404 or not isinstance(payload, dict)) and apex != dom:
                queried = apex
                code, payload, err = self._request_json(
                    "GET", f"{base}/domain/{quote(apex, safe='')}", allow_404=True
                )
        else:
            return OSINTSectionOutcome(
                key=spec.key, title=spec.title, status="skipped", message=f"RDAP skipped for {kind}."
            )

        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        if code == 404 and err is None:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="empty",
                status_code=404,
                message=f"No RDAP registration record found for {queried}.",
                elapsed_ms=elapsed,
            )
        if err or not isinstance(payload, dict):
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="error",
                status_code=code or None,
                message=err or "RDAP lookup failed.",
                elapsed_ms=elapsed,
            )

        events_map: dict[str, str] = {}
        for ev in payload.get("events") or []:
            if isinstance(ev, dict) and ev.get("eventAction") and ev.get("eventDate"):
                action = str(ev["eventAction"]).strip().lower()
                events_map[action] = str(ev["eventDate"]).strip()

        created = events_map.get("registration") or events_map.get("created") or ""
        expires = events_map.get("expiration") or ""
        updated = events_map.get("last changed") or events_map.get("last update of rdap database") or ""

        age_days: int | None = None
        age_flag = ""
        created_dt = _parse_iso_datetime(created)
        if created_dt is not None:
            age_days = max(0, (datetime.now(UTC) - created_dt).days)
            if age_days <= 30:
                age_flag = "newly_registered"
            elif age_days <= 90:
                age_flag = "recent"
            else:
                age_flag = "established"

        contacts: list[dict[str, Any]] = []
        _collect_rdap_entities(payload.get("entities"), contacts)

        registrar = ""
        registrant = ""
        abuse_email = ""
        for ent in contacts:
            roles = set(ent.get("roles") or [])
            if "registrar" in roles and not registrar:
                registrar = str(ent.get("name") or ent.get("org") or ent.get("handle") or "")
            if ("registrant" in roles or "administrative" in roles) and not registrant:
                registrant = str(ent.get("org") or ent.get("name") or "")
            if "abuse" in roles and ent.get("email") and not abuse_email:
                abuse_email = str(ent["email"])
        if not abuse_email:
            for ent in contacts:
                if ent.get("email"):
                    abuse_email = str(ent["email"])
                    break

        nameservers: list[str] = []
        for ns in payload.get("nameservers") or []:
            if isinstance(ns, dict) and ns.get("ldhName"):
                ns_name = str(ns["ldhName"]).strip().lower().rstrip(".")
                if ns_name and ns_name not in nameservers:
                    nameservers.append(ns_name)

        cidrs: list[str] = []
        for cidr_obj in payload.get("cidr0_cidrs") or []:
            if isinstance(cidr_obj, dict):
                v4 = cidr_obj.get("v4prefix")
                v6 = cidr_obj.get("v6prefix")
                length = cidr_obj.get("length")
                if v4 and length is not None:
                    cidrs.append(f"{v4}/{length}")
                elif v6 and length is not None:
                    cidrs.append(f"{v6}/{length}")

        statuses = [str(s) for s in (payload.get("status") or []) if s]
        sec_dns = _as_dict(payload.get("secureDNS"))

        data: dict[str, Any] = {
            "object_class": str(payload.get("objectClassName") or kind),
            "queried": queried,
            "handle": str(payload.get("handle") or ""),
            "name": str(payload.get("ldhName") or payload.get("name") or queried),
            "registrar": registrar,
            "registrant": registrant,
            "abuse_email": abuse_email,
            "created": created,
            "updated": updated,
            "expires": expires,
            "age_days": age_days,
            "age_flag": age_flag,
            "statuses": statuses,
            "nameservers": nameservers,
            "dnssec_signed": sec_dns.get("delegationSigned"),
            "country": str(payload.get("country") or ""),
            "start_address": str(payload.get("startAddress") or ""),
            "end_address": str(payload.get("endAddress") or ""),
            "ip_version": str(payload.get("ipVersion") or ""),
            "network_type": str(payload.get("type") or ""),
            "cidrs": cidrs,
            "contacts": contacts[:10],
        }

        if abuse_email and "@" in abuse_email:
            pivots.append(
                {
                    "entity_id": f"email:{abuse_email.lower()}",
                    "name": abuse_email.lower(),
                    "entity_type": "EmailAddress",
                    "source_section": spec.key,
                    "relationship": "RDAP Abuse Contact",
                    "pivot_kind": "email",
                }
            )
        for ns_val in nameservers[:4]:
            pivots.append(
                {
                    "entity_id": f"idn:{ns_val}",
                    "name": ns_val,
                    "entity_type": "InternetDomainName",
                    "source_section": spec.key,
                    "relationship": "RDAP Nameserver",
                    "pivot_kind": "domain",
                }
            )

        summary_bits: list[str] = []
        if registrar:
            summary_bits.append(registrar)
        elif data["name"] and kind == "ip":
            summary_bits.append(data["name"])
        if age_days is not None and kind in ("domain", "url", "email"):
            nrd_tag = " [NEWLY REGISTERED!]" if age_flag == "newly_registered" else ""
            summary_bits.append(f"Age {age_days}d{nrd_tag}")
        if data["country"]:
            summary_bits.append(data["country"])
        if cidrs:
            summary_bits.append(cidrs[0])

        return OSINTSectionOutcome(
            key=spec.key,
            title=spec.title,
            status="ok",
            status_code=code,
            message=" | ".join(summary_bits) or f"RDAP record retrieved for {queried}.",
            count=1,
            elapsed_ms=elapsed,
            data=data,
            pivots=pivots,
        )


    def lookup_geoip(
        self,
        ip_value: str,
        *,
        resolved_from: str | None = None,
    ) -> OSINTSectionOutcome:
        """Fetch free HTTPS IP geolocation, ISP, org & ASN from ipwho.is."""
        started = time.perf_counter()
        spec = OSINT_SOURCES_BY_KEY["osint_geoip"]
        if not _resolve_is_public_ip(ip_value):
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="skipped",
                message="Private / non-routable IP address.",
            )
        url = f"{self.endpoints['geoip']}/{quote(ip_value.strip(), safe='')}"
        code, payload, err = self._request_json("GET", url)
        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        if err or not isinstance(payload, dict):
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="error",
                status_code=code or None,
                message=err or "GeoIP lookup failed.",
                elapsed_ms=elapsed,
            )
        if payload.get("success") is False:
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="empty",
                status_code=code,
                message=str(payload.get("message") or "GeoIP lookup returned no data."),
                elapsed_ms=elapsed,
            )

        conn = _as_dict(payload.get("connection"))
        tz_obj = _as_dict(payload.get("timezone"))
        asn_num = conn.get("asn")
        asn_str = f"AS{asn_num}" if asn_num else ""

        data = {
            "ip": str(payload.get("ip") or ip_value),
            "resolved_from": resolved_from or "",
            "continent": str(payload.get("continent") or ""),
            "country": str(payload.get("country") or ""),
            "country_code": str(payload.get("country_code") or ""),
            "region": str(payload.get("region") or ""),
            "city": str(payload.get("city") or ""),
            "latitude": payload.get("latitude"),
            "longitude": payload.get("longitude"),
            "timezone": str(tz_obj.get("id") or ""),
            "utc_offset": str(tz_obj.get("utc") or ""),
            "asn": asn_str,
            "org": str(conn.get("org") or ""),
            "isp": str(conn.get("isp") or ""),
            "domain": str(conn.get("domain") or ""),
        }
        pivots: list[dict[str, Any]] = []
        if asn_str:
            pivots.append(
                {
                    "entity_id": f"asn:{asn_str}",
                    "name": asn_str,
                    "entity_type": "ASNumber",
                    "source_section": spec.key,
                    "relationship": f"Hosting ASN ({data['org'] or data['isp'] or 'GeoIP'})",
                    "pivot_kind": "asn",
                }
            )

        loc = ", ".join(p for p in (data["city"], data["region"], data["country_code"] or data["country"]) if p)
        isp = data["org"] or data["isp"]
        msg = " | ".join(p for p in (loc, asn_str, isp) if p)
        return OSINTSectionOutcome(
            key=spec.key,
            title=spec.title,
            status="ok",
            status_code=code,
            message=msg or "GeoIP retrieved.",
            count=1,
            elapsed_ms=elapsed,
            data=data,
            pivots=pivots,
        )


    def lookup_bgp(
        self,
        target: str,
        kind: str,
        *,
        resolved_from: str | None = None,
    ) -> OSINTSectionOutcome:
        """Query RIPEstat official Data API for BGP prefix, ASN holder & abuse contacts."""
        started = time.perf_counter()
        spec = OSINT_SOURCES_BY_KEY["osint_bgp"]
        base = self.endpoints["ripestat"]
        pivots: list[dict[str, Any]] = []

        if kind == "asn":
            m_asn = _ASN_NUM_RE.match(target.strip())
            if not m_asn:
                return OSINTSectionOutcome(
                    key=spec.key, title=spec.title, status="skipped", message="Invalid ASN."
                )
            asn_label = f"AS{m_asn.group(1)}"
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                f_ov = pool.submit(
                    self._request_json,
                    "GET",
                    f"{base}/as-overview/data.json",
                    params={"resource": asn_label},
                )
                f_pf = pool.submit(
                    self._request_json,
                    "GET",
                    f"{base}/announced-prefixes/data.json",
                    params={"resource": asn_label},
                )
                f_ab = pool.submit(
                    self._request_json,
                    "GET",
                    f"{base}/abuse-contact-finder/data.json",
                    params={"resource": asn_label},
                )
                c_ov, p_ov, e_ov = f_ov.result()
                _c_pf, p_pf, _e_pf = f_pf.result()
                _c_ab, p_ab, _e_ab = f_ab.result()

            elapsed = round((time.perf_counter() - started) * 1000.0, 2)
            if e_ov or not isinstance(p_ov, dict):
                return OSINTSectionOutcome(
                    key=spec.key,
                    title=spec.title,
                    status="error",
                    status_code=c_ov or None,
                    message=e_ov or "RIPEstat ASN lookup failed.",
                    elapsed_ms=elapsed,
                )
            ov_data = _as_dict(p_ov.get("data"))
            pf_data = _as_dict(_as_dict(p_pf).get("data"))
            ab_data = _as_dict(_as_dict(p_ab).get("data"))

            raw_prefixes = [
                str(item.get("prefix"))
                for item in (pf_data.get("prefixes") or [])
                if isinstance(item, dict) and item.get("prefix")
            ]
            v4_pf = [p for p in raw_prefixes if ":" not in p]
            v6_pf = [p for p in raw_prefixes if ":" in p]
            abuse = [str(a) for a in (ab_data.get("abuse_contacts") or []) if a]
            holder = str(ov_data.get("holder") or "")
            data: dict[str, Any] = {
                "mode": "asn",
                "asn": asn_label,
                "holder": holder,
                "announced": bool(ov_data.get("announced", True)),
                "block": _as_dict(ov_data.get("block")),
                "prefix_count": len(raw_prefixes),
                "ipv4_count": len(v4_pf),
                "ipv6_count": len(v6_pf),
                "ipv4_prefixes": v4_pf[:25],
                "ipv6_prefixes": v6_pf[:15],
                "abuse_contacts": abuse,
            }
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="ok",
                status_code=c_ov,
                message=f"{asn_label} ({holder or 'Unknown'}) | {len(raw_prefixes)} announced prefix(es)",
                count=max(1, len(raw_prefixes)),
                elapsed_ms=elapsed,
                data=data,
                pivots=pivots,
            )

        # IP mode
        if not _resolve_is_public_ip(target):
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="skipped",
                message="Private / non-routable IP address.",
            )
        ip_clean = target.strip()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_net = pool.submit(
                self._request_json,
                "GET",
                f"{base}/network-info/data.json",
                params={"resource": ip_clean},
            )
            f_ab = pool.submit(
                self._request_json,
                "GET",
                f"{base}/abuse-contact-finder/data.json",
                params={"resource": ip_clean},
            )
            c_net, p_net, e_net = f_net.result()
            _c_ab, p_ab, _e_ab = f_ab.result()

        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        if e_net or not isinstance(p_net, dict):
            return OSINTSectionOutcome(
                key=spec.key,
                title=spec.title,
                status="error",
                status_code=c_net or None,
                message=e_net or "RIPEstat network-info lookup failed.",
                elapsed_ms=elapsed,
            )
        net_data = _as_dict(p_net.get("data"))
        ab_data = _as_dict(_as_dict(p_ab).get("data"))

        raw_asns = [str(a) for a in (net_data.get("asns") or []) if a is not None]
        asns = [a if a.upper().startswith("AS") else f"AS{a}" for a in raw_asns]
        prefix = str(net_data.get("prefix") or "")
        holder = str(net_data.get("holder") or "")
        abuse = [str(a) for a in (ab_data.get("abuse_contacts") or []) if a]
        holder_info = _as_dict(ab_data.get("holder_info"))
        if not holder and holder_info:
            holder = str(holder_info.get("name") or "")

        for asn_str in asns[:3]:
            pivots.append(
                {
                    "entity_id": f"asn:{asn_str}",
                    "name": asn_str,
                    "entity_type": "ASNumber",
                    "source_section": spec.key,
                    "relationship": f"BGP Origin ASN ({prefix or 'RIPEstat'})",
                    "pivot_kind": "asn",
                }
            )
        for ab_email in abuse[:2]:
            if "@" in ab_email:
                pivots.append(
                    {
                        "entity_id": f"email:{ab_email.lower()}",
                        "name": ab_email.lower(),
                        "entity_type": "EmailAddress",
                        "source_section": spec.key,
                        "relationship": "RIPEstat Abuse Contact",
                        "pivot_kind": "email",
                    }
                )

        data = {
            "mode": "ip",
            "ip": ip_clean,
            "resolved_from": resolved_from or "",
            "prefix": prefix,
            "asns": asns,
            "holder": holder,
            "abuse_contacts": abuse,
        }
        has_info = bool(prefix or asns or abuse)
        msg = " | ".join(p for p in (prefix, ", ".join(asns), holder) if p)
        return OSINTSectionOutcome(
            key=spec.key,
            title=spec.title,
            status="ok" if has_info else "empty",
            status_code=c_net,
            message=msg or "No BGP routing announcement found.",
            count=1 if has_info else 0,
            elapsed_ms=elapsed,
            data=data,
            pivots=pivots,
        )
