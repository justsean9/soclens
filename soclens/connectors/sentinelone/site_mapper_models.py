"""Automatic SentinelOne site-to-tenant and missing siteName resolution engine.

SentinelOne Management API v2.1 threat and Cloud/STAR alert payloads can omit
``siteName`` (or echo the raw numeric ``siteId``), leaving analysts with an
opaque numeric ``siteId`` in queues and triage panels.

This module resolves missing ``siteName`` and ``tenant_id`` values safely and
deterministically across multiple read-only data sources (local-first, then
optional live read-only API fallbacks):

1. Manual/locked DB overrides in ``s1_site_mappings`` (highest priority)
2. Explicit ``s1_site_tenant_map`` and ``s1_tier_rules`` settings
3. Learned DB mappings in ``s1_site_mappings``
4. Cross-record SentinelOne self-inference (other S1 alerts/threats/agents/sites
   in the current batch, ``alert_cache``, ``alerts_history``, and ``unique_events``)
5. Cross-source Splunk ES correlation (``site_id`` fields in ES findings,
   unambiguous FQDNs/hostnames, globally routable IPs, and non-generic AD/DNS
   domains in cached/historical ES notables and optional ES asset lookups)
6. Optional read-only live SentinelOne API fallbacks (``list_agents`` /
   ``get_agent``, ``list_sites`` / ``get_site``, ``list_accounts``) with
   per-instance TTL and negative caching on 401/403/404.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from soclens.core_config.config import (
    S1TierConfig,
    SplunkESTenantConfig,
    get_splunk_es_tenant_settings,
)

if TYPE_CHECKING:
    pass

logger = logging.getLogger("soclens.connectors.sentinelone.site_mapper")

_MISSING_SENTINELS: frozenset[str] = frozenset(
    {"", "-", "—", "none", "null", "n/a", "na", "unknown", "undefined"}
)
_GENERIC_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "unknown",
        "default",
        "none",
        "server",
        "workstation",
        "desktop",
        "laptop",
        "admin",
        "test",
        "host",
        "win",
    }
)
_GENERIC_DOMAINS: frozenset[str] = frozenset(
    {
        "local",
        "localdomain",
        "workgroup",
        "lan",
        "home",
        "corp",
        "internal",
        "invalid",
        "localhost",
        "nt authority",
        "builtin",
        "amazonaws.com",
        "compute.internal",
        "azure.com",
        "windows.net",
        "googleusercontent.com",
        "cloudfront.net",
        "msftconnecttest.com",
    }
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")

_SOURCE_PRIORITY: dict[str, int] = {
    "manual_override": 100,
    "settings_map": 95,
    "s1_sites_api": 90,
    "s1_agent_api": 85,
    "s1_alert_self": 80,
    "splunk_es_site_id": 75,
    "splunk_es_asset": 70,
    "splunk_es_host": 65,
    "splunk_es_ip": 55,
    "splunk_es_domain": 50,
    "auto": 40,
}

_API_CACHE_TTL_SECONDS: float = 900.0
_API_NEGATIVE_TTL_SECONDS: float = 900.0
_UNSET: Any = object()


def _clean_str(val: Any) -> str:
    if val is None or isinstance(val, (dict, list, tuple, set)):
        return ""
    text = str(val).strip()
    if text.casefold() in _MISSING_SENTINELS:
        return ""
    return text


def _first_clean(*values: Any) -> str:
    for v in values:
        cleaned = _clean_str(v)
        if cleaned:
            return cleaned
    return ""


def _as_mapping(val: Any) -> Mapping[str, Any]:
    return val if isinstance(val, Mapping) else {}


def _normalize_host_pair(hostname: str) -> tuple[str, str]:
    """Return ``(fqdn_lower, short_host_lower)`` for a hostname, skipping raw IPs."""
    clean = _clean_str(hostname).rstrip(".").lower()
    if not clean or "/" in clean or " " in clean:
        return "", ""
    if _is_ip_literal(clean):
        return "", ""
    short = clean.split(".", 1)[0]
    fqdn = clean if "." in clean else ""
    if short in _GENERIC_HOSTNAMES or len(short) <= 2:
        short = ""
    if fqdn in _GENERIC_HOSTNAMES:
        fqdn = ""
    return fqdn, short


def _is_ip_literal(value: str) -> bool:
    clean = _clean_str(value)
    if not clean:
        return False
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _is_global_ip(value: str) -> bool:
    clean = _clean_str(value)
    if not clean:
        return False
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NETWORK:
        return False
    return bool(ip_obj.is_global)


def _extract_non_generic_domain(raw_domain: str, fqdn: str = "") -> str:
    candidates = [_clean_str(raw_domain).lower()]
    if fqdn and "." in fqdn:
        candidates.append(fqdn.split(".", 1)[1].lower())
    for cand in candidates:
        cand = cand.strip(".")
        if not cand or "." not in cand or cand in _GENERIC_DOMAINS:
            continue
        if _is_ip_literal(cand):
            continue
        parts = cand.split(".")
        if len(parts) < 2 or any(not p for p in parts):
            continue
        return cand
    return ""


def _is_real_site_name(site_name: str, site_id: str) -> bool:
    clean_name = _clean_str(site_name)
    if not clean_name:
        return False
    clean_sid = _clean_str(site_id)
    if clean_sid and clean_name.casefold() == clean_sid.casefold():
        return False
    return True


def _is_real_tenant(tenant: str, site_id: str) -> bool:
    clean_ten = _clean_str(tenant)
    if not clean_ten or clean_ten.casefold() == "default":
        return False
    clean_sid = _clean_str(site_id)
    if clean_sid and clean_ten.casefold() == clean_sid.casefold():
        return False
    return True


@dataclass(frozen=True)
class S1RecordIdentifiers:
    """Extracted SentinelOne site, agent, host, domain, and IP identifiers."""

    instance_id: str = "primary"
    site_id: str = ""
    site_name: str = ""
    tenant_id: str = ""
    account_id: str = ""
    account_name: str = ""
    agent_id: str = ""
    hostname: str = ""
    fqdn: str = ""
    short_host: str = ""
    domain: str = ""
    ips: tuple[str, ...] = ()
    external_id: str = ""


def extract_s1_record_identifiers(record: Mapping[str, Any]) -> S1RecordIdentifiers:
    """Extract normalized SentinelOne site/agent/host identifiers from any S1 payload."""
    raw_inner = _as_mapping(record.get("raw"))
    rt = _as_mapping(record.get("agentRealtimeInfo")) or _as_mapping(raw_inner.get("agentRealtimeInfo"))
    det = _as_mapping(record.get("agentDetectionInfo")) or _as_mapping(raw_inner.get("agentDetectionInfo"))
    tinfo = _as_mapping(record.get("threatInfo")) or _as_mapping(raw_inner.get("threatInfo"))
    ainfo = _as_mapping(record.get("alertInfo")) or _as_mapping(raw_inner.get("alertInfo"))

    is_site_obj = (
        record.get("_s1_kind") == "site"
        or ("siteType" in record and not tinfo and not ainfo and "computerName" not in record)
    )
    is_agent_obj = (
        record.get("_s1_kind") == "agent"
        or ("computerName" in record and not tinfo and not ainfo and "ruleInfo" not in record)
    )

    inst_id = _first_clean(record.get("_instance_id"), raw_inner.get("_instance_id")) or "primary"

    site_id = _first_clean(
        record.get("siteId"),
        record.get("site_id"),
        rt.get("siteId"),
        det.get("siteId"),
        tinfo.get("siteId"),
        ainfo.get("siteId"),
        raw_inner.get("siteId"),
        record.get("id") if is_site_obj else "",
    )
    raw_site_name = _first_clean(
        record.get("siteName"),
        record.get("site_name"),
        rt.get("siteName"),
        det.get("siteName"),
        tinfo.get("siteName"),
        ainfo.get("siteName"),
        raw_inner.get("siteName"),
        record.get("name") if is_site_obj else "",
    )
    site_name = raw_site_name if _is_real_site_name(raw_site_name, site_id) else ""

    raw_tenant = _first_clean(
        record.get("tenantId"),
        record.get("tenant_id"),
        record.get("tenantName"),
        record.get("externalId"),
        raw_inner.get("tenantId"),
        raw_inner.get("tenant_id"),
    )
    tenant_id = raw_tenant if _is_real_tenant(raw_tenant, site_id) else ""

    account_id = _first_clean(
        record.get("accountId"),
        record.get("account_id"),
        rt.get("accountId"),
        det.get("accountId"),
        raw_inner.get("accountId"),
    )
    account_name = _first_clean(
        record.get("accountName"),
        record.get("account_name"),
        rt.get("accountName"),
        det.get("accountName"),
        raw_inner.get("accountName"),
    )
    agent_id = _first_clean(
        record.get("agentId"),
        record.get("agent_id"),
        rt.get("agentId"),
        det.get("agentId"),
        raw_inner.get("agentId"),
        record.get("id") if is_agent_obj else "",
    )
    hostname = _first_clean(
        record.get("computerName"),
        record.get("agentComputerName"),
        record.get("hostname"),
        record.get("host"),
        rt.get("agentComputerName"),
        det.get("agentComputerName"),
        det.get("name"),
        raw_inner.get("computerName"),
        raw_inner.get("agentComputerName"),
    )
    fqdn, short_host = _normalize_host_pair(hostname)
    raw_domain = _first_clean(
        det.get("agentDomain"),
        rt.get("agentDomain"),
        record.get("agentDomain"),
        record.get("domain"),
        raw_inner.get("domain"),
    )
    domain = _extract_non_generic_domain(raw_domain, fqdn=fqdn)

    ip_candidates: list[str] = []
    for raw_ip in (
        det.get("externalIp"),
        rt.get("externalIp"),
        record.get("externalIp"),
        det.get("agentIpV4"),
        rt.get("agentIpV4"),
        record.get("lastIpToMgmt"),
        record.get("external_ip"),
    ):
        cleaned = _clean_str(raw_ip)
        if cleaned and _is_ip_literal(cleaned) and cleaned not in ip_candidates:
            ip_candidates.append(cleaned)
    for iface_owner in (rt, det, record):
        ifaces = iface_owner.get("networkInterfaces")
        if isinstance(ifaces, Sequence) and not isinstance(ifaces, (str, bytes)):
            for nic in ifaces[:6]:
                if not isinstance(nic, Mapping):
                    continue
                for ip_val in nic.get("inet") or ():
                    cleaned = _clean_str(ip_val)
                    if cleaned and _is_ip_literal(cleaned) and cleaned not in ip_candidates:
                        ip_candidates.append(cleaned)

    return S1RecordIdentifiers(
        instance_id=inst_id,
        site_id=site_id,
        site_name=site_name,
        tenant_id=tenant_id,
        account_id=account_id,
        account_name=account_name,
        agent_id=agent_id,
        hostname=hostname,
        fqdn=fqdn,
        short_host=short_host,
        domain=domain,
        ips=tuple(ip_candidates),
        external_id=_clean_str(record.get("externalId")),
    )


def _pick_unambiguous(
    buckets: Mapping[str, list[dict[str, Any]]],
    *,
    key_field: str = "tenant_id",
) -> dict[str, dict[str, Any]]:
    """Keep only keys where every observation agrees on ``key_field``."""
    resolved: dict[str, dict[str, Any]] = {}
    for k, candidates in buckets.items():
        if not k or not candidates:
            continue
        distinct_vals = {
            str(c.get(key_field) or "").strip().casefold()
            for c in candidates
            if str(c.get(key_field) or "").strip()
        }
        if len(distinct_vals) != 1:
            continue
        best = max(candidates, key=lambda c: float(c.get("confidence", 0.0)))
        resolved[k] = best
    return resolved


def build_s1_self_index(
    s1_records: Sequence[Mapping[str, Any]],
    *,
    sites: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, dict[str, dict[str, Any]]]:
    """Build self-inference maps across S1 sites, agents, threats, and cloud alerts."""
    site_by_id: dict[str, dict[str, Any]] = {}
    agent_by_id: dict[str, dict[str, Any]] = {}
    fqdn_buckets: dict[str, list[dict[str, Any]]] = {}
    short_buckets: dict[str, list[dict[str, Any]]] = {}

    if sites:
        for site in sites:
            if not isinstance(site, Mapping):
                continue
            sid = _first_clean(site.get("id"), site.get("siteId"))
            sname = _first_clean(site.get("name"), site.get("siteName"))
            if not sid or not _is_real_site_name(sname, sid):
                continue
            site_by_id[sid] = {
                "site_id": sid,
                "site_name": sname,
                "account_id": _clean_str(site.get("accountId")),
                "account_name": _clean_str(site.get("accountName")),
                "external_id": _clean_str(site.get("externalId")),
                "source": "s1_sites_api",
                "confidence": 0.98,
                "evidence": {"summary": f"SentinelOne /sites API: {sid} -> {sname}"},
            }

    for rec in s1_records:
        if not isinstance(rec, Mapping):
            continue
        is_live_agent = rec.get("_s1_kind") == "agent"
        rec_source = "s1_agent_api" if is_live_agent else "s1_alert_self"
        ident = extract_s1_record_identifiers(rec)
        if ident.site_id and ident.site_name:
            rec_id = _first_clean(rec.get("id"), rec.get("alert_id"), ident.agent_id, ident.hostname)
            prev = site_by_id.get(ident.site_id)
            site_conf = 0.94 if is_live_agent else 0.92
            if prev is None or float(prev.get("confidence", 0.0)) < site_conf:
                site_by_id[ident.site_id] = {
                    "site_id": ident.site_id,
                    "site_name": ident.site_name,
                    "account_id": ident.account_id or (prev.get("account_id", "") if prev else ""),
                    "account_name": ident.account_name or (prev.get("account_name", "") if prev else ""),
                    "external_id": ident.external_id or (prev.get("external_id", "") if prev else ""),
                    "source": rec_source,
                    "confidence": site_conf,
                    "evidence": {
                        "summary": f"Matched S1 record {rec_id or ident.site_id}: {ident.site_id} -> {ident.site_name}",
                        "record_id": rec_id,
                    },
                }
        if ident.agent_id and (ident.site_id or ident.site_name):
            prev_ag = agent_by_id.get(ident.agent_id)
            if prev_ag is None or (ident.site_name and not prev_ag.get("site_name")):
                agent_by_id[ident.agent_id] = {
                    "agent_id": ident.agent_id,
                    "site_id": ident.site_id or (prev_ag.get("site_id", "") if prev_ag else ""),
                    "site_name": ident.site_name or (prev_ag.get("site_name", "") if prev_ag else ""),
                    "account_id": ident.account_id or (prev_ag.get("account_id", "") if prev_ag else ""),
                    "account_name": ident.account_name or (prev_ag.get("account_name", "") if prev_ag else ""),
                    "source": rec_source,
                    "confidence": (0.94 if is_live_agent else 0.92) if ident.site_name else 0.80,
                    "evidence": {
                        "summary": f"Matched S1 agentId {ident.agent_id} -> {ident.site_name or ident.site_id}",
                        "agent_id": ident.agent_id,
                    },
                }
        if ident.site_id and ident.site_name:
            host_entry = {
                "site_id": ident.site_id,
                "site_name": ident.site_name,
                "account_id": ident.account_id,
                "account_name": ident.account_name,
                "source": "s1_alert_self",
                "confidence": 0.88,
                "evidence": {
                    "summary": f"Matched S1 host {ident.hostname} -> {ident.site_name} ({ident.site_id})",
                    "host": ident.hostname,
                },
            }
            if ident.fqdn:
                fqdn_buckets.setdefault(ident.fqdn, []).append(host_entry)
            if ident.short_host:
                short_buckets.setdefault(ident.short_host, []).append(host_entry)

    # Propagate resolved site_name into agent_by_id entries that only had site_id
    for ag_entry in agent_by_id.values():
        if not ag_entry.get("site_name") and ag_entry.get("site_id") in site_by_id:
            s_info = site_by_id[ag_entry["site_id"]]
            ag_entry["site_name"] = s_info["site_name"]
            ag_entry["account_id"] = ag_entry.get("account_id") or s_info.get("account_id", "")
            ag_entry["account_name"] = ag_entry.get("account_name") or s_info.get("account_name", "")

    return {
        "by_site_id": site_by_id,
        "by_agent_id": agent_by_id,
        "by_fqdn": _pick_unambiguous(fqdn_buckets, key_field="site_id"),
        "by_short_host": _pick_unambiguous(short_buckets, key_field="site_id"),
    }


def _collect_es_containers(record: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    containers: list[Mapping[str, Any]] = [record]
    for k in ("custom_fields", "raw", "fields", "event"):
        nested = record.get(k)
        if isinstance(nested, Mapping):
            containers.append(nested)
            if k == "raw":
                for subk in ("custom_fields", "fields", "event"):
                    sub = nested.get(subk)
                    if isinstance(sub, Mapping):
                        containers.append(sub)
    return containers


def _extract_es_field_values(containers: Sequence[Mapping[str, Any]], keys: Sequence[str]) -> list[str]:
    want_low = {k.casefold() for k in keys}
    out: list[str] = []
    seen: set[str] = set()
    for cont in containers:
        for k, v in cont.items():
            if not isinstance(k, str) or k.casefold() not in want_low:
                continue
            vals = v if isinstance(v, Sequence) and not isinstance(v, (str, bytes, bytearray)) else (v,)
            for item in vals:
                cleaned = _clean_str(item)
                if cleaned and cleaned not in seen:
                    seen.add(cleaned)
                    out.append(cleaned)
    return out


def build_es_correlation_index(
    es_records: Sequence[Mapping[str, Any]],
    *,
    tenant_cfg: SplunkESTenantConfig | None = None,
) -> dict[str, dict[str, dict[str, Any]]]:
    """Build unambiguous correlation indexes from Splunk ES findings & assets."""
    cfg = tenant_cfg or get_splunk_es_tenant_settings()
    site_buckets: dict[str, list[dict[str, Any]]] = {}
    fqdn_buckets: dict[str, list[dict[str, Any]]] = {}
    short_buckets: dict[str, list[dict[str, Any]]] = {}
    ip_buckets: dict[str, list[dict[str, Any]]] = {}
    domain_buckets: dict[str, list[dict[str, Any]]] = {}

    for rec in es_records:
        if not isinstance(rec, Mapping):
            continue
        containers = _collect_es_containers(rec)
        tenant = ""
        for cont in containers:
            cand = _clean_str(cfg.extract_tenant(cont))
            if cand and cand.casefold() != "default":
                tenant = cand
                break
        if not tenant:
            for tk in ("tenant_id", "tenant", "bunit", "org_id", "client_code", "customer_id"):
                vals = _extract_es_field_values(containers, (tk,))
                if vals and vals[0].casefold() != "default":
                    tenant = vals[0]
                    break
        if not tenant:
            continue

        finding_id = _first_clean(
            rec.get("event_id"),
            rec.get("finding_id"),
            rec.get("alert_id"),
            rec.get("id"),
        )
        rule_label = _first_clean(rec.get("rule_title"), rec.get("rule_name"), rec.get("title"))

        # 1. Direct S1 site_id / site_name inside Splunk ES custom fields or raw
        es_site_ids = _extract_es_field_values(containers, ("site_id", "siteId", "s1_site_id"))
        es_site_names = _extract_es_field_values(containers, ("site_name", "siteName", "s1_site_name"))
        es_site_name = es_site_names[0] if es_site_names else ""
        for es_sid in es_site_ids:
            site_buckets.setdefault(es_sid, []).append(
                {
                    "tenant_id": tenant,
                    "site_name": es_site_name if _is_real_site_name(es_site_name, es_sid) else "",
                    "source": "splunk_es_site_id",
                    "confidence": 0.92,
                    "evidence": {
                        "summary": (
                            f"Splunk ES finding {finding_id or rule_label or 'notable'} carries "
                            f"site_id={es_sid} -> tenant={tenant}"
                        ),
                        "finding_id": finding_id,
                    },
                }
            )

        # 2. Hosts & FQDNs (and ES asset nt_host / dns)
        is_asset_row = any(k in rec for k in ("nt_host", "dns", "bunit", "asset_id"))
        host_vals = _extract_es_field_values(
            containers,
            (
                "host",
                "dest",
                "dest_host",
                "src",
                "src_host",
                "dvc",
                "computerName",
                "computer_name",
                "agentComputerName",
                "nt_host",
                "dns",
                "orig_host",
            ),
        )
        ro_vals = _extract_es_field_values(containers, ("risk_object", "normalized_risk_object", "entity"))
        ro_type = _first_clean(*_extract_es_field_values(containers, ("risk_object_type",))).lower()
        if not ro_type or ro_type in {"system", "host", "endpoint", "server", "asset", "ip"}:
            host_vals.extend(ro_vals)

        for hv in host_vals:
            if _is_ip_literal(hv):
                if _is_global_ip(hv):
                    ip_buckets.setdefault(hv.lower(), []).append(
                        {
                            "tenant_id": tenant,
                            "source": "splunk_es_asset" if is_asset_row else "splunk_es_ip",
                            "confidence": 0.78 if is_asset_row else 0.72,
                            "evidence": {
                                "summary": f"Matched global IP {hv} in Splunk ES ({finding_id or 'asset'}) -> tenant={tenant}",
                                "ip": hv,
                                "finding_id": finding_id,
                            },
                        }
                    )
                continue
            fqdn, short = _normalize_host_pair(hv)
            if fqdn:
                fqdn_buckets.setdefault(fqdn, []).append(
                    {
                        "tenant_id": tenant,
                        "source": "splunk_es_asset" if is_asset_row else "splunk_es_host",
                        "confidence": 0.90 if is_asset_row else 0.88,
                        "evidence": {
                            "summary": f"Matched FQDN {fqdn} in Splunk ES ({finding_id or rule_label or 'asset'}) -> tenant={tenant}",
                            "host": fqdn,
                            "finding_id": finding_id,
                        },
                    }
                )
                dom = _extract_non_generic_domain("", fqdn=fqdn)
                if dom:
                    domain_buckets.setdefault(dom, []).append(
                        {
                            "tenant_id": tenant,
                            "source": "splunk_es_domain",
                            "confidence": 0.70,
                            "evidence": {
                                "summary": f"Matched domain {dom} from Splunk ES host {fqdn} -> tenant={tenant}",
                                "domain": dom,
                                "finding_id": finding_id,
                            },
                        }
                    )
            if short:
                short_buckets.setdefault(short, []).append(
                    {
                        "tenant_id": tenant,
                        "source": "splunk_es_asset" if is_asset_row else "splunk_es_host",
                        "confidence": 0.84 if is_asset_row else 0.80,
                        "evidence": {
                            "summary": f"Matched host {short} in Splunk ES ({finding_id or rule_label or 'asset'}) -> tenant={tenant}",
                            "host": short,
                            "finding_id": finding_id,
                        },
                    }
                )

        # 3. Dedicated IP & domain fields
        for ip_val in _extract_es_field_values(containers, ("src_ip", "dest_ip", "ip", "external_ip")):
            if _is_global_ip(ip_val):
                ip_buckets.setdefault(ip_val.lower(), []).append(
                    {
                        "tenant_id": tenant,
                        "source": "splunk_es_asset" if is_asset_row else "splunk_es_ip",
                        "confidence": 0.78 if is_asset_row else 0.72,
                        "evidence": {
                            "summary": f"Matched global IP {ip_val} in Splunk ES ({finding_id or 'asset'}) -> tenant={tenant}",
                            "ip": ip_val,
                            "finding_id": finding_id,
                        },
                    }
                )
        for dom_raw in _extract_es_field_values(containers, ("domain", "dns_domain", "nt_domain")):
            dom = _extract_non_generic_domain(dom_raw)
            if dom:
                domain_buckets.setdefault(dom, []).append(
                    {
                        "tenant_id": tenant,
                        "source": "splunk_es_domain",
                        "confidence": 0.70,
                        "evidence": {
                            "summary": f"Matched domain {dom} in Splunk ES ({finding_id or 'asset'}) -> tenant={tenant}",
                            "domain": dom,
                            "finding_id": finding_id,
                        },
                    }
                )

    return {
        "by_site_id": _pick_unambiguous(site_buckets, key_field="tenant_id"),
        "by_fqdn": _pick_unambiguous(fqdn_buckets, key_field="tenant_id"),
        "by_short_host": _pick_unambiguous(short_buckets, key_field="tenant_id"),
        "by_ip": _pick_unambiguous(ip_buckets, key_field="tenant_id"),
        "by_domain": _pick_unambiguous(domain_buckets, key_field="tenant_id"),
    }


def _apply_tier_classification(
    *,
    site_name: str,
    site_id: str,
    tier_cfg: S1TierConfig,
    existing_tenant: str = "",
) -> tuple[str, str | None, str | None]:
    tier, site_code, classified_tenant = tier_cfg.classify_site(
        site_name or "",
        site_id=site_id or None,
    )
    eff_tenant = _clean_str(classified_tenant) or _clean_str(existing_tenant) or None
    return tier, site_code, eff_tenant


def _apply_resolution_to_record(
    record: dict[str, Any],
    *,
    site_id: str,
    site_name: str,
    tenant_id: str,
    account_id: str,
    account_name: str,
    tier: str,
    site_code: str | None,
    mapping_meta: dict[str, Any] | None,
) -> dict[str, Any]:
    """Attach resolved siteName/tenantId/tier/siteCode and provenance onto a record copy."""
    out = dict(record)
    if site_id and not _clean_str(out.get("siteId")):
        out["siteId"] = site_id
    if site_name:
        cur_sname = _clean_str(out.get("siteName"))
        if not cur_sname or not _is_real_site_name(cur_sname, site_id) or (mapping_meta and mapping_meta.get("locked")):
            out["siteName"] = site_name
    if tenant_id:
        out["tenantId"] = tenant_id
        if not _clean_str(out.get("tenantName")) or (mapping_meta and mapping_meta.get("locked")):
            out["tenantName"] = tenant_id
    if tier and not _clean_str(out.get("tier")):
        out["tier"] = tier
    if site_code and not _clean_str(out.get("siteCode")):
        out["siteCode"] = site_code
    if account_id and not _clean_str(out.get("accountId")):
        out["accountId"] = account_id
    if account_name and not _clean_str(out.get("accountName")):
        out["accountName"] = account_name
    if mapping_meta is not None:
        out["_site_mapping"] = dict(mapping_meta)
    return out


