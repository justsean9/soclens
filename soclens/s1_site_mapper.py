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
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from soclens.alert_cache import CACHE_SOURCE_ES, CACHE_SOURCE_S1
from soclens.config import (
    S1TierConfig,
    SplunkESTenantConfig,
    get_s1_tier_config,
    get_splunk_es_tenant_settings,
)

if TYPE_CHECKING:
    from soclens.alert_cache import AlertCacheStore
    from soclens.storage import StorageManager

logger = logging.getLogger("soclens.s1_site_mapper")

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


class S1SiteResolver:
    """Thread-safe coordinator resolving missing S1 site names & tenants across SOC data."""

    def __init__(
        self,
        *,
        storage: StorageManager | None = None,
        alert_cache: AlertCacheStore | None = None,
        s1_clients_fn: Callable[[], list[tuple[str, str, Any]]] | None = None,
        es_clients_fn: Callable[[], list[tuple[str, str, Any]]] | None = None,
        isolation_check_fn: Callable[[], bool] | None = None,
    ) -> None:
        self._storage = storage
        self._alert_cache = alert_cache
        self._s1_clients_fn = s1_clients_fn
        self._es_clients_fn = es_clients_fn
        self._isolation_check_fn = isolation_check_fn
        self._lock = threading.RLock()
        # Cached per-instance live API lookup state with TTL & negative cache
        self._live_sites_by_inst: dict[str, tuple[float, list[dict[str, Any]]]] = {}
        self._sites_blocked_until: dict[str, float] = {}
        self._live_agents_by_key: dict[tuple[str, str], tuple[float, dict[str, Any] | None]] = {}
        self._live_site_by_key: dict[tuple[str, str], tuple[float, dict[str, Any] | None]] = {}
        self._es_asset_by_host: dict[str, tuple[float, list[dict[str, Any]]]] = {}
        self._es_assets_blocked_until: float = 0.0

    def _is_isolated(self) -> bool:
        fn = self._isolation_check_fn
        if not callable(fn):
            return False
        try:
            return bool(fn())
        except Exception:
            return False

    def rebind(
        self,
        *,
        storage: StorageManager | None = _UNSET,
        alert_cache: AlertCacheStore | None = _UNSET,
        isolation_check_fn: Callable[[], bool] | None = _UNSET,  # type: ignore[assignment]
    ) -> None:
        with self._lock:
            if storage is not _UNSET:
                self._storage = storage
            if alert_cache is not _UNSET:
                self._alert_cache = alert_cache
            if isolation_check_fn is not _UNSET:
                self._isolation_check_fn = isolation_check_fn

    def invalidate_live_caches(self) -> None:
        """Clear in-memory live S1/ES lookup caches (e.g. after manual override or credential update)."""
        with self._lock:
            self._live_sites_by_inst.clear()
            self._sites_blocked_until.clear()
            self._live_agents_by_key.clear()
            self._live_site_by_key.clear()
            self._es_asset_by_host.clear()
            self._es_assets_blocked_until = 0.0

    def _load_db_mappings(self) -> tuple[dict[tuple[str, str], dict[str, Any]], dict[str, dict[str, Any]]]:
        if self._is_isolated():
            return {}, {}
        stor = self._storage
        if stor is None:
            return {}, {}
        try:
            rows = stor.list_s1_site_mappings()
        except Exception as exc:
            logger.debug("Unable to read s1_site_mappings from DB: %s", exc)
            return {}, {}
        by_inst_site: dict[tuple[str, str], dict[str, Any]] = {}
        by_site_candidates: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            sid = str(row.get("site_id") or "").strip()
            inst = str(row.get("instance_id") or "primary").strip() or "primary"
            if not sid:
                continue
            by_inst_site[(inst, sid)] = row
            by_site_candidates.setdefault(sid, []).append(row)
        by_site_unique: dict[str, dict[str, Any]] = {}
        for sid, cands in by_site_candidates.items():
            if len(cands) == 1:
                by_site_unique[sid] = cands[0]
            else:
                # Prefer primary if present
                prim = next((c for c in cands if c.get("instance_id") == "primary"), None)
                if prim is not None:
                    by_site_unique[sid] = prim
        return by_inst_site, by_site_unique

    def _gather_cached_and_historical_records(
        self,
        *,
        include_history: bool = True,
    ) -> tuple[list[Mapping[str, Any]], list[Mapping[str, Any]], list[Mapping[str, Any]]]:
        s1_records: list[Mapping[str, Any]] = []
        s1_sites_meta: list[Mapping[str, Any]] = []
        es_records: list[Mapping[str, Any]] = []

        cache = self._alert_cache
        if cache is not None:
            s1_entry = cache.get(CACHE_SOURCE_S1)
            if s1_entry is not None:
                s1_records.extend(s1_entry.items)
                raw_sites = s1_entry.meta.get("sites")
                if isinstance(raw_sites, list):
                    s1_sites_meta.extend(s for s in raw_sites if isinstance(s, Mapping))
            es_entry = cache.get(CACHE_SOURCE_ES)
            if es_entry is not None:
                es_records.extend(es_entry.items)

        stor = self._storage
        if include_history and stor is not None and not self._is_isolated():
            try:
                hist_s1 = stor.list_recent_alerts_history(source=CACHE_SOURCE_S1, limit=400)
                s1_records.extend(hist_s1)
            except Exception as exc:
                logger.debug("Skipping S1 history scan in site mapper: %s", exc)
            try:
                hist_es = stor.list_recent_alerts_history(source=CACHE_SOURCE_ES, limit=400)
                es_records.extend(hist_es)
            except Exception as exc:
                logger.debug("Skipping ES history scan in site mapper: %s", exc)

        return s1_records, s1_sites_meta, es_records

    def _fetch_live_s1_sites(self, instance_id: str, client: Any) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            blocked_until = self._sites_blocked_until.get(instance_id, 0.0)
            if now < blocked_until:
                return []
            cached = self._live_sites_by_inst.get(instance_id)
            if cached is not None and (now - cached[0]) < _API_CACHE_TTL_SECONDS:
                return [dict(s) for s in cached[1]]

        list_fn = getattr(client, "list_sites", None)
        if not callable(list_fn):
            return []
        try:
            sites = [dict(s) for s in (list_fn(limit=100) or []) if isinstance(s, Mapping)]
        except Exception as exc:
            sc = getattr(exc, "status_code", None)
            if sc in (401, 403, 404):
                with self._lock:
                    self._sites_blocked_until[instance_id] = time.time() + _API_NEGATIVE_TTL_SECONDS
            logger.debug("Live S1 list_sites skipped/failed for %s: %s", instance_id, exc)
            return []

        with self._lock:
            self._live_sites_by_inst[instance_id] = (time.time(), sites)
        return [dict(s) for s in sites]

    def _fetch_live_s1_site_by_id(self, instance_id: str, client: Any, site_id: str) -> dict[str, Any] | None:
        key = (instance_id, site_id)
        now = time.time()
        with self._lock:
            if now < self._sites_blocked_until.get(instance_id, 0.0):
                return None
            cached = self._live_site_by_key.get(key)
            if cached is not None and (now - cached[0]) < _API_CACHE_TTL_SECONDS:
                return dict(cached[1]) if cached[1] is not None else None

        get_fn = getattr(client, "get_site", None)
        if not callable(get_fn):
            return None
        try:
            site = get_fn(site_id)
            out = dict(site) if isinstance(site, Mapping) else None
        except Exception as exc:
            sc = getattr(exc, "status_code", None)
            if sc in (401, 403, 404):
                with self._lock:
                    if sc in (401, 403):
                        self._sites_blocked_until[instance_id] = time.time() + _API_NEGATIVE_TTL_SECONDS
                    self._live_site_by_key[key] = (time.time(), None)
            return None
        with self._lock:
            self._live_site_by_key[key] = (time.time(), out)
        return dict(out) if out is not None else None

    def _fetch_live_s1_agent_info(
        self,
        instance_id: str,
        client: Any,
        *,
        agent_id: str = "",
        site_id: str = "",
        hostname: str = "",
    ) -> dict[str, Any] | None:
        lookup_key = agent_id or (f"site:{site_id}" if site_id else f"host:{hostname}")
        if not lookup_key:
            return None
        cache_key = (instance_id, lookup_key)
        now = time.time()
        with self._lock:
            cached = self._live_agents_by_key.get(cache_key)
            if cached is not None and (now - cached[0]) < _API_CACHE_TTL_SECONDS:
                return dict(cached[1]) if cached[1] is not None else None

        result: dict[str, Any] | None = None
        if agent_id and callable(getattr(client, "get_agent", None)):
            try:
                ag = client.get_agent(agent_id)
                if isinstance(ag, Mapping):
                    result = dict(ag)
                    result["_s1_kind"] = "agent"
                    result.setdefault("agentId", agent_id)
            except Exception as exc:
                logger.debug("Live S1 get_agent(%s) failed: %s", agent_id, exc)

        if result is None and callable(getattr(client, "list_agents", None)):
            try:
                if site_id:
                    ags = client.list_agents(site_ids=[site_id], limit=10)
                elif hostname:
                    ags = client.list_agents(computer_name=hostname, limit=10)
                else:
                    ags = []
                for cand in ags or ():
                    if isinstance(cand, Mapping):
                        c_ident = extract_s1_record_identifiers(cand)
                        if c_ident.site_name or c_ident.site_id:
                            result = dict(cand)
                            result["_s1_kind"] = "agent"
                            if agent_id:
                                result.setdefault("agentId", agent_id)
                            break
            except Exception as exc:
                logger.debug("Live S1 list_agents lookup failed (%s): %s", lookup_key, exc)

        with self._lock:
            self._live_agents_by_key[cache_key] = (time.time(), result)
        return dict(result) if result is not None else None

    def _fetch_es_asset_records(self, host_queries: Sequence[str]) -> list[dict[str, Any]]:
        if not host_queries or not callable(self._es_clients_fn):
            return []
        now = time.time()
        with self._lock:
            if now < self._es_assets_blocked_until:
                return []

        es_clients = self._es_clients_fn()
        if not es_clients:
            return []

        collected: list[dict[str, Any]] = []
        for q in list(dict.fromkeys(h.strip() for h in host_queries if h and h.strip()))[:10]:
            q_low = q.lower()
            with self._lock:
                cached = self._es_asset_by_host.get(q_low)
                if cached is not None and (now - cached[0]) < _API_CACHE_TTL_SECONDS:
                    collected.extend(dict(r) for r in cached[1])
                    continue

            q_rows: list[dict[str, Any]] = []
            for _inst_id, _label, es in es_clients:
                lookup_fn = getattr(es, "lookup_asset", None)
                if not callable(lookup_fn):
                    continue
                try:
                    res = lookup_fn(query=q, limit=10)
                    for r in res or ():
                        if isinstance(r, Mapping):
                            q_rows.append(dict(r))
                except Exception as exc:
                    sc = getattr(exc, "status_code", None)
                    if sc in (401, 403, 404):
                        with self._lock:
                            self._es_assets_blocked_until = time.time() + _API_NEGATIVE_TTL_SECONDS
                        return collected
                    logger.debug("Splunk ES lookup_asset(%r) failed: %s", q, exc)
            with self._lock:
                self._es_asset_by_host[q_low] = (time.time(), q_rows)
            collected.extend(q_rows)
        return collected

    def resolve_items(
        self,
        items: Sequence[Mapping[str, Any]],
        *,
        allow_live_api: bool = False,
        include_es_assets: bool = False,
        persist: bool = True,
        sites: Sequence[Mapping[str, Any]] | None = None,
        es_items: Sequence[Mapping[str, Any]] | None = None,
        tier_cfg: S1TierConfig | None = None,
        tenant_cfg: SplunkESTenantConfig | None = None,
    ) -> list[dict[str, Any]]:
        """Enrich S1 records by auto-mapping missing ``siteName`` and ``tenant_id``.

        Never calls upstream S1 or ES APIs unless ``allow_live_api=True`` AND at
        least one record is still missing ``siteName`` or ``tenant_id`` after
        config, DB, S1 self-inference, and local Splunk ES correlation.
        """
        raw_items = [dict(it) for it in items if isinstance(it, Mapping)]
        if not raw_items:
            return []

        isolated = self._is_isolated()
        eff_tier_cfg = S1TierConfig() if isolated else (tier_cfg or get_s1_tier_config())
        eff_tenant_cfg = SplunkESTenantConfig() if isolated else (tenant_cfg or get_splunk_es_tenant_settings())
        eff_persist = bool(persist and not isolated)
        db_by_inst_site, db_by_site = self._load_db_mappings()
        hist_s1, hist_sites_meta, hist_es = self._gather_cached_and_historical_records(
            include_history=False
        )

        combined_s1_records: list[Mapping[str, Any]] = [*raw_items, *hist_s1]
        combined_sites: list[Mapping[str, Any]] = [*(sites or ()), *hist_sites_meta]
        combined_es: list[Mapping[str, Any]] = [*(es_items or ()), *hist_es]

        def _scan_missing(
            s1_pool: Sequence[Mapping[str, Any]],
            site_pool: Sequence[Mapping[str, Any]],
            es_pool: Sequence[Mapping[str, Any]],
        ) -> tuple[list[S1RecordIdentifiers], list[str]]:
            prelim_s1_idx = build_s1_self_index(s1_pool, sites=site_pool)
            prelim_es_idx = build_es_correlation_index(es_pool, tenant_cfg=eff_tenant_cfg)
            miss_s1: list[S1RecordIdentifiers] = []
            miss_hosts: list[str] = []
            for rec in raw_items:
                ident = extract_s1_record_identifiers(rec)
                db_row = (
                    db_by_inst_site.get((ident.instance_id, ident.site_id))
                    or db_by_site.get(ident.site_id)
                )
                has_sname = bool(
                    ident.site_name
                    or (db_row and _is_real_site_name(db_row.get("site_name", ""), ident.site_id))
                    or (ident.site_id and ident.site_id in prelim_s1_idx["by_site_id"])
                    or (
                        ident.agent_id
                        and prelim_s1_idx["by_agent_id"].get(ident.agent_id, {}).get("site_name")
                    )
                    or (
                        ident.site_id
                        and prelim_es_idx["by_site_id"].get(ident.site_id, {}).get("site_name")
                    )
                )
                has_tenant = bool(
                    ident.tenant_id
                    or (db_row and _is_real_tenant(db_row.get("tenant_id", ""), ident.site_id))
                    or (ident.site_id and ident.site_id in prelim_es_idx["by_site_id"])
                    or (ident.fqdn and ident.fqdn in prelim_es_idx["by_fqdn"])
                    or (ident.short_host and ident.short_host in prelim_es_idx["by_short_host"])
                )
                if not has_sname:
                    miss_s1.append(ident)
                if not has_tenant and (ident.fqdn or ident.short_host):
                    miss_hosts.append(ident.fqdn or ident.short_host)
            return miss_s1, miss_hosts

        need_s1_live, need_es_hosts = _scan_missing(
            combined_s1_records, combined_sites, combined_es
        )
        # Only fetch up to 800 historical rows from DB when local cache + DB site mappings leave gaps.
        if (not isolated) and (need_s1_live or need_es_hosts):
            full_s1, full_sites_meta, full_es = self._gather_cached_and_historical_records(
                include_history=True
            )
            combined_s1_records = [*raw_items, *full_s1]
            combined_sites = [*(sites or ()), *full_sites_meta]
            combined_es = [*(es_items or ()), *full_es]
            if allow_live_api:
                need_s1_live, need_es_hosts = _scan_missing(
                    combined_s1_records, combined_sites, combined_es
                )

        # Live API enrichment only if needed
        if allow_live_api:

            if need_s1_live and callable(self._s1_clients_fn):
                s1_clients = dict((cid, cli) for cid, _lbl, cli in self._s1_clients_fn())
                fetched_sites_for_inst: set[str] = set()
                for ident in need_s1_live:
                    cli = s1_clients.get(ident.instance_id) or s1_clients.get("primary")
                    if cli is None and s1_clients:
                        cli = next(iter(s1_clients.values()))
                    if cli is None:
                        continue
                    # 1. Try agent API first (allowed in all S1 policy modes)
                    if ident.agent_id or ident.site_id or ident.hostname:
                        ag = self._fetch_live_s1_agent_info(
                            ident.instance_id,
                            cli,
                            agent_id=ident.agent_id,
                            site_id=ident.site_id,
                            hostname=ident.hostname,
                        )
                        if ag is not None:
                            combined_s1_records.append(ag)
                            ag_ident = extract_s1_record_identifiers(ag)
                            if ag_ident.site_name:
                                continue
                    # 2. Try /sites or /sites/{id} when still missing siteName
                    if ident.instance_id not in fetched_sites_for_inst:
                        fetched_sites_for_inst.add(ident.instance_id)
                        live_sites = self._fetch_live_s1_sites(ident.instance_id, cli)
                        if live_sites:
                            combined_sites.extend(live_sites)
                    if ident.site_id and not any(
                        _first_clean(s.get("id"), s.get("siteId")) == ident.site_id
                        for s in combined_sites
                    ):
                        one_site = self._fetch_live_s1_site_by_id(ident.instance_id, cli, ident.site_id)
                        if one_site is not None:
                            combined_sites.append(one_site)

            if include_es_assets and need_es_hosts:
                asset_rows = self._fetch_es_asset_records(need_es_hosts)
                if asset_rows:
                    combined_es.extend(asset_rows)

        s1_idx = build_s1_self_index(combined_s1_records, sites=combined_sites)
        es_idx = build_es_correlation_index(combined_es, tenant_cfg=eff_tenant_cfg)

        # Pass 1: resolve per-record and propagate unambiguous site_id -> tenant/site_name across batch
        site_propagated_tenant: dict[tuple[str, str], list[dict[str, Any]]] = {}
        site_propagated_name: dict[tuple[str, str], dict[str, Any]] = {}
        per_record_idents = [extract_s1_record_identifiers(rec) for rec in raw_items]

        for ident in per_record_idents:
            eff_sid = ident.site_id
            eff_sname = ident.site_name
            if not eff_sid and ident.agent_id and ident.agent_id in s1_idx["by_agent_id"]:
                eff_sid = s1_idx["by_agent_id"][ident.agent_id].get("site_id", "")
            if not eff_sname and eff_sid and eff_sid in s1_idx["by_site_id"]:
                s_info = s1_idx["by_site_id"][eff_sid]
                eff_sname = s_info.get("site_name", "")
                if eff_sid and eff_sname:
                    site_propagated_name[(ident.instance_id, eff_sid)] = s_info
            if not eff_sname and ident.agent_id and ident.agent_id in s1_idx["by_agent_id"]:
                ag_info = s1_idx["by_agent_id"][ident.agent_id]
                if ag_info.get("site_name"):
                    eff_sname = ag_info["site_name"]
                    if eff_sid:
                        site_propagated_name.setdefault((ident.instance_id, eff_sid), ag_info)

            if eff_sid:
                es_hit = self._match_es_for_ident(ident, eff_sid, es_idx)
                if es_hit is not None:
                    site_propagated_tenant.setdefault((ident.instance_id, eff_sid), []).append(es_hit)

        # Collapse unambiguous site-level ES tenant propagation
        propagated_es_by_site: dict[tuple[str, str], dict[str, Any]] = {}
        for inst_site, hits in site_propagated_tenant.items():
            distinct_tenants = {
                str(h.get("tenant_id") or "").strip().casefold()
                for h in hits
                if str(h.get("tenant_id") or "").strip()
            }
            if len(distinct_tenants) == 1:
                propagated_es_by_site[inst_site] = max(
                    hits, key=lambda h: float(h.get("confidence", 0.0))
                )

        # Pass 2: finalize enriched items & collect DB upserts
        enriched_items: list[dict[str, Any]] = []
        to_persist: dict[tuple[str, str], dict[str, Any]] = {}

        for rec, ident in zip(raw_items, per_record_idents):
            eff_sid = ident.site_id
            eff_sname = ident.site_name
            eff_acc_id = ident.account_id
            eff_acc_name = ident.account_name
            map_source = ""
            map_conf = 0.0
            map_evidence: dict[str, Any] = {}
            is_locked = False
            was_auto_mapped = False

            # Step A: Agent / Host self-inference for missing site_id
            if not eff_sid and ident.agent_id and ident.agent_id in s1_idx["by_agent_id"]:
                ag_info = s1_idx["by_agent_id"][ident.agent_id]
                eff_sid = ag_info.get("site_id", "")
                if ag_info.get("site_name"):
                    eff_sname = eff_sname or ag_info["site_name"]
                    map_source = ag_info.get("source", "s1_alert_self")
                    map_conf = float(ag_info.get("confidence", 0.90))
                    map_evidence = dict(ag_info.get("evidence") or {})
                    was_auto_mapped = True
            if not eff_sid and ident.fqdn and ident.fqdn in s1_idx["by_fqdn"]:
                h_info = s1_idx["by_fqdn"][ident.fqdn]
                eff_sid = h_info.get("site_id", "")
                eff_sname = eff_sname or h_info.get("site_name", "")
                map_source = h_info.get("source", "s1_alert_self")
                map_conf = float(h_info.get("confidence", 0.88))
                map_evidence = dict(h_info.get("evidence") or {})
                was_auto_mapped = True

            # Check DB persisted mapping (manual locked overrides take top priority)
            db_row = (
                db_by_inst_site.get((ident.instance_id, eff_sid))
                or db_by_site.get(eff_sid)
                if eff_sid
                else None
            )

            if db_row and db_row.get("locked"):
                is_locked = True
                if db_row.get("site_name"):
                    eff_sname = str(db_row["site_name"])
                if not eff_acc_id and db_row.get("account_id"):
                    eff_acc_id = str(db_row["account_id"])
                if not eff_acc_name and db_row.get("account_name"):
                    eff_acc_name = str(db_row["account_name"])
                map_source = str(db_row.get("source") or "manual_override")
                map_conf = float(db_row.get("confidence") or 1.0)
                map_evidence = dict(db_row.get("evidence") or {})
                was_auto_mapped = not bool(ident.site_name and ident.tenant_id)
            else:
                # Step B: Resolve missing siteName from S1 self-index, ES site_name, or DB
                if not eff_sname and eff_sid:
                    if eff_sid in s1_idx["by_site_id"]:
                        s_info = s1_idx["by_site_id"][eff_sid]
                        eff_sname = s_info.get("site_name", "")
                        eff_acc_id = eff_acc_id or s_info.get("account_id", "")
                        eff_acc_name = eff_acc_name or s_info.get("account_name", "")
                        map_source = s_info.get("source", "s1_alert_self")
                        map_conf = float(s_info.get("confidence", 0.92))
                        map_evidence = dict(s_info.get("evidence") or {})
                        was_auto_mapped = True
                    elif (ident.instance_id, eff_sid) in site_propagated_name:
                        p_info = site_propagated_name[(ident.instance_id, eff_sid)]
                        eff_sname = p_info.get("site_name", "")
                        eff_acc_id = eff_acc_id or p_info.get("account_id", "")
                        eff_acc_name = eff_acc_name or p_info.get("account_name", "")
                        map_source = p_info.get("source", "s1_alert_self")
                        map_conf = float(p_info.get("confidence", 0.90))
                        map_evidence = dict(p_info.get("evidence") or {})
                        was_auto_mapped = True
                    elif ident.agent_id and ident.agent_id in s1_idx["by_agent_id"]:
                        ag_info = s1_idx["by_agent_id"][ident.agent_id]
                        if ag_info.get("site_name"):
                            eff_sname = ag_info["site_name"]
                            map_source = ag_info.get("source", "s1_agent_api")
                            map_conf = float(ag_info.get("confidence", 0.90))
                            map_evidence = dict(ag_info.get("evidence") or {})
                            was_auto_mapped = True
                    elif eff_sid in es_idx["by_site_id"] and es_idx["by_site_id"][eff_sid].get("site_name"):
                        es_s = es_idx["by_site_id"][eff_sid]
                        eff_sname = str(es_s["site_name"])
                        map_source = str(es_s.get("source") or "splunk_es_site_id")
                        map_conf = float(es_s.get("confidence", 0.90))
                        map_evidence = dict(es_s.get("evidence") or {})
                        was_auto_mapped = True
                    elif db_row and _is_real_site_name(db_row.get("site_name", ""), eff_sid):
                        eff_sname = str(db_row["site_name"])
                        eff_acc_id = eff_acc_id or str(db_row.get("account_id") or "")
                        eff_acc_name = eff_acc_name or str(db_row.get("account_name") or "")
                        map_source = str(db_row.get("source") or "auto")
                        map_conf = float(db_row.get("confidence") or 0.85)
                        map_evidence = dict(db_row.get("evidence") or {})
                        was_auto_mapped = True

            # Step C: Tier classification + s1_site_tenant_map
            tier, site_code, cfg_tenant = _apply_tier_classification(
                site_name=eff_sname,
                site_id=eff_sid,
                tier_cfg=eff_tier_cfg,
                existing_tenant=ident.tenant_id,
            )

            # Check if tenant came from explicit settings map
            in_settings_map = False
            if eff_tier_cfg.site_tenant_map:
                low_keys = {k.casefold() for k in eff_tier_cfg.site_tenant_map}
                for cand in (eff_sname, eff_sid, site_code):
                    if cand and cand.casefold() in low_keys:
                        in_settings_map = True
                        break

            eff_tenant = ""
            if is_locked and db_row and _is_real_tenant(db_row.get("tenant_id", ""), eff_sid):
                eff_tenant = str(db_row["tenant_id"])
            elif in_settings_map and cfg_tenant:
                eff_tenant = cfg_tenant
                if not ident.tenant_id:
                    map_source = map_source or "settings_map"
                    map_conf = max(map_conf, 0.98)
                    map_evidence = map_evidence or {
                        "summary": f"Matched s1_site_tenant_map override -> {eff_tenant}"
                    }
                    was_auto_mapped = was_auto_mapped or not bool(ident.site_name)
            elif cfg_tenant and _is_real_tenant(cfg_tenant, eff_sid):
                eff_tenant = cfg_tenant

            # Step D: If tenant is still missing (or site_name had no code/mapping), correlate via DB + ES
            if not eff_tenant:
                if db_row and _is_real_tenant(db_row.get("tenant_id", ""), eff_sid):
                    eff_tenant = str(db_row["tenant_id"])
                    if not map_source:
                        map_source = str(db_row.get("source") or "auto")
                        map_conf = float(db_row.get("confidence") or 0.80)
                        map_evidence = dict(db_row.get("evidence") or {})
                    was_auto_mapped = True
                else:
                    es_match = self._match_es_for_ident(ident, eff_sid, es_idx)
                    if es_match is None and eff_sid:
                        es_match = propagated_es_by_site.get((ident.instance_id, eff_sid))
                    if es_match is not None and _is_real_tenant(es_match.get("tenant_id", ""), eff_sid):
                        eff_tenant = str(es_match["tenant_id"])
                        if not map_source or _SOURCE_PRIORITY.get(str(es_match.get("source") or ""), 0) >= _SOURCE_PRIORITY.get(map_source, 0):
                            map_source = str(es_match.get("source") or "splunk_es_host")
                            map_conf = max(map_conf, float(es_match.get("confidence") or 0.80))
                            map_evidence = {**map_evidence, **dict(es_match.get("evidence") or {})}
                        elif not map_evidence.get("tenant_evidence"):
                            map_evidence["tenant_evidence"] = dict(es_match.get("evidence") or {})
                        was_auto_mapped = True

            # Record DB persistence when we saw a real site_id with resolved info (or unmapped seen site_id)
            if eff_persist and eff_sid and (eff_sname or eff_tenant) and not (is_locked and db_row):
                persisted_src = map_source or (
                    "s1_sites_api"
                    if eff_sid in s1_idx["by_site_id"] and s1_idx["by_site_id"][eff_sid].get("source") == "s1_sites_api"
                    else ("settings_map" if in_settings_map else "s1_alert_self")
                )
                persisted_conf = map_conf or (0.98 if in_settings_map else (0.92 if eff_sname else 0.75))
                cand_key = (ident.instance_id, eff_sid)
                prev_p = to_persist.get(cand_key)
                if prev_p is None or _SOURCE_PRIORITY.get(persisted_src, 0) >= _SOURCE_PRIORITY.get(str(prev_p.get("source") or ""), 0):
                    to_persist[cand_key] = {
                        "instance_id": ident.instance_id,
                        "site_id": eff_sid,
                        "site_name": eff_sname,
                        "tenant_id": eff_tenant,
                        "account_id": eff_acc_id,
                        "account_name": eff_acc_name,
                        "tier": tier,
                        "site_code": site_code or "",
                        "source": persisted_src,
                        "confidence": persisted_conf,
                        "evidence": map_evidence,
                        "locked": False,
                    }

            mapping_meta: dict[str, Any] | None = None
            if was_auto_mapped or is_locked or map_source:
                mapping_meta = {
                    "auto_mapped": bool(was_auto_mapped),
                    "locked": bool(is_locked),
                    "source": map_source or "s1_alert_self",
                    "confidence": round(float(map_conf or 0.0), 2),
                    "site_id": eff_sid,
                    "site_name": eff_sname,
                    "tenant_id": eff_tenant,
                    "evidence": str(map_evidence.get("summary") or ""),
                }
            elif eff_sid and not eff_sname and not eff_tenant:
                mapping_meta = {
                    "auto_mapped": False,
                    "locked": False,
                    "unmapped": True,
                    "source": "unmapped",
                    "confidence": 0.0,
                    "site_id": eff_sid,
                    "site_name": "",
                    "tenant_id": "",
                    "evidence": f"No siteName or tenant match found yet for siteId {eff_sid}.",
                }

            enriched_items.append(
                _apply_resolution_to_record(
                    rec,
                    site_id=eff_sid,
                    site_name=eff_sname,
                    tenant_id=eff_tenant,
                    account_id=eff_acc_id,
                    account_name=eff_acc_name,
                    tier=tier,
                    site_code=site_code,
                    mapping_meta=mapping_meta,
                )
            )

        if persist and to_persist and self._storage is not None:
            try:
                self._storage.upsert_s1_site_mappings_batch(list(to_persist.values()))
            except Exception as exc:
                logger.debug("Failed to persist learned S1 site mappings: %s", exc)

        return enriched_items

    @staticmethod
    def _match_es_for_ident(
        ident: S1RecordIdentifiers,
        eff_site_id: str,
        es_idx: Mapping[str, Mapping[str, dict[str, Any]]],
    ) -> dict[str, Any] | None:
        if eff_site_id and eff_site_id in es_idx["by_site_id"]:
            return es_idx["by_site_id"][eff_site_id]
        if ident.fqdn and ident.fqdn in es_idx["by_fqdn"]:
            return es_idx["by_fqdn"][ident.fqdn]
        if ident.short_host and ident.short_host in es_idx["by_short_host"]:
            return es_idx["by_short_host"][ident.short_host]
        for ip_val in ident.ips:
            if ip_val.lower() in es_idx["by_ip"]:
                return es_idx["by_ip"][ip_val.lower()]
        if ident.domain and ident.domain in es_idx["by_domain"]:
            return es_idx["by_domain"][ident.domain]
        return None

    def refresh_cached_s1_items(
        self,
        *,
        es_items: Sequence[Mapping[str, Any]] | None = None,
        sites: Sequence[Mapping[str, Any]] | None = None,
        persist: bool = True,
    ) -> dict[str, Any]:
        """Re-resolve cached S1 items against newly available ES/site data without live API calls."""
        cache = self._alert_cache
        if cache is None:
            return {"cache_updated": False, "cache_count": 0, "timeframe": "last_24h"}
        cur_s1 = cache.get(CACHE_SOURCE_S1)
        if cur_s1 is None or not cur_s1.items:
            return {
                "cache_updated": False,
                "cache_count": 0,
                "timeframe": cur_s1.timeframe if cur_s1 is not None else "last_24h",
            }
        site_list = [dict(s) for s in sites[:500]] if sites else None
        enriched_cache = self.resolve_items(
            cur_s1.items,
            allow_live_api=False,
            persist=persist,
            sites=site_list,
            es_items=es_items,
        )
        cache_updated = False
        if enriched_cache != cur_s1.items:
            new_meta = dict(cur_s1.meta)
            if site_list:
                new_meta["sites"] = site_list
            cache.put(
                CACHE_SOURCE_S1,
                enriched_cache,
                timeframe=cur_s1.timeframe,
                meta=new_meta,
                fetched_at=cur_s1.fetched_at,
            )
            cache_updated = True
        return {
            "cache_updated": cache_updated,
            "cache_count": len(enriched_cache),
            "timeframe": cur_s1.timeframe,
        }

    def collect_unmapped_sites(self) -> list[dict[str, Any]]:
        """List any S1 ``site_id``s seen in cache/history that still lack a ``site_name`` or ``tenant_id``."""
        s1_records, s1_sites_meta, _es = self._gather_cached_and_historical_records(
            include_history=True
        )
        enriched = self.resolve_items(
            s1_records,
            allow_live_api=False,
            persist=False,
            sites=s1_sites_meta,
        )
        unmapped_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        for rec in enriched:
            ident = extract_s1_record_identifiers(rec)
            if not ident.site_id:
                continue
            if ident.site_name and ident.tenant_id:
                continue
            if ident.site_name and not ident.tenant_id:
                # Only surface as partially unmapped if site_name has no tenant code
                tier, site_code, ten = get_s1_tier_config().classify_site(
                    ident.site_name, site_id=ident.site_id
                )
                if ten:
                    continue
            key = (ident.instance_id, ident.site_id)
            bucket = unmapped_by_key.get(key)
            if bucket is None:
                bucket = {
                    "instance_id": ident.instance_id,
                    "site_id": ident.site_id,
                    "site_name": ident.site_name,
                    "tenant_id": ident.tenant_id,
                    "account_id": ident.account_id,
                    "account_name": ident.account_name,
                    "sample_hosts": [],
                    "sample_domains": [],
                    "alert_count": 0,
                }
                unmapped_by_key[key] = bucket
            bucket["alert_count"] += 1
            if ident.hostname and ident.hostname not in bucket["sample_hosts"] and len(bucket["sample_hosts"]) < 5:
                bucket["sample_hosts"].append(ident.hostname)
            if ident.domain and ident.domain not in bucket["sample_domains"] and len(bucket["sample_domains"]) < 3:
                bucket["sample_domains"].append(ident.domain)
        return sorted(unmapped_by_key.values(), key=lambda x: (-x["alert_count"], x["site_id"]))

    def run_auto_map_sweep(
        self,
        *,
        allow_live_api: bool = True,
        include_es_assets: bool = True,
        force_live_refresh: bool = False,
    ) -> dict[str, Any]:
        """Run a full cross-source auto-mapping sweep and update cached S1 alerts."""
        if force_live_refresh:
            self.invalidate_live_caches()

        before_mappings = (
            {
                (m["instance_id"], m["site_id"]): m
                for m in self._storage.list_s1_site_mappings()
            }
            if self._storage is not None
            else {}
        )
        s1_records, s1_sites_meta, _es = self._gather_cached_and_historical_records(
            include_history=True
        )

        # Also proactively pull S1 sites/agents if live API enabled
        live_sites_collected: list[dict[str, Any]] = [dict(st) for st in s1_sites_meta]
        if allow_live_api and callable(self._s1_clients_fn):
            for inst_id, _lbl, cli in self._s1_clients_fn():
                fetched = self._fetch_live_s1_sites(inst_id, cli)
                for st in fetched:
                    st_copy = dict(st)
                    st_copy.setdefault("_instance_id", inst_id)
                    live_sites_collected.append(st_copy)

        enriched_all = self.resolve_items(
            [*s1_records, *live_sites_collected],
            allow_live_api=allow_live_api,
            include_es_assets=include_es_assets,
            persist=True,
            sites=live_sites_collected,
        )

        # Update cached S1 alert entry in place so Queue & S1 view reflect mapped sites immediately
        refresh_res = self.refresh_cached_s1_items(
            sites=live_sites_collected,
            persist=True,
        )
        cache_updated = bool(refresh_res.get("cache_updated"))
        cache_count = int(refresh_res.get("cache_count") or 0)

        after_mappings = (
            self._storage.list_s1_site_mappings()
            if self._storage is not None
            else []
        )
        newly_mapped = 0
        updated_mapped = 0
        for row in after_mappings:
            k = (row["instance_id"], row["site_id"])
            prev = before_mappings.get(k)
            if prev is None:
                newly_mapped += 1
            elif (
                prev.get("site_name") != row.get("site_name")
                or prev.get("tenant_id") != row.get("tenant_id")
            ):
                updated_mapped += 1

        unmapped = self.collect_unmapped_sites()
        return {
            "ok": True,
            "scanned_s1_records": len(enriched_all),
            "live_sites_fetched": len(live_sites_collected),
            "newly_mapped_count": newly_mapped,
            "updated_mapping_count": updated_mapped,
            "total_mappings": len(after_mappings),
            "unmapped_count": len(unmapped),
            "cache_updated": cache_updated,
            "cache_count": cache_count,
            "mappings": after_mappings,
            "unmapped_sites": unmapped,
        }


__all__ = [
    "S1RecordIdentifiers",
    "S1SiteResolver",
    "build_es_correlation_index",
    "build_s1_self_index",
    "extract_s1_record_identifiers",
]
