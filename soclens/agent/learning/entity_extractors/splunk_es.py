"""Splunk ES 8.x Asset, Identity, Risk, and Mission Control entity extractor."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from soclens.agent.learning.entity_extractors.common import (
    GraphExtractionBatch,
    is_terminated_date,
    parse_event_epoch,
    split_mv,
)


def _classify_user_type(categories: list[str], username: str) -> str:
    low_cats = {c.lower() for c in categories}
    low_u = username.lower()
    if "service_account" in low_cats or low_u.startswith(("svc_", "svc-")):
        return "service_account"
    if "privileged" in low_cats or "admin" in low_cats or low_u.startswith(("adm_", "da_")):
        return "admin_account"
    return "user"


def _extract_prefixed_asset(
    row: Mapping[str, Any],
    prefix: str,
    batch: GraphExtractionBatch,
    *,
    tfield: str,
    tid: str,
    epoch: float,
    source_tool: str,
) -> str:
    def _g(field: str) -> Any:
        return row.get(f"{prefix}{field}") if prefix else row.get(field)

    zone = str(_g("cim_entity_zone") or row.get("cim_entity_zone") or "").strip()
    nt_hosts = split_mv(_g("nt_host") or _g("host"))
    dns_names = split_mv(_g("dns"))
    ips = split_mv(_g("ip"))
    macs = split_mv(_g("mac"))
    if not (nt_hosts or dns_names or ips):
        return ""

    primary_name = (nt_hosts or dns_names or ips)[0]
    cats = split_mv(_g("category"))
    etype = "network_device" if any(c.lower() in ("router", "firewall", "switch", "vpn", "scanner") for c in cats) else "host"
    if not nt_hosts and not dns_names and ips:
        etype = "ip"

    attrs = {
        "priority": str(_g("priority") or ""),
        "bunit": str(_g("bunit") or ""),
        "categories": cats,
        "pci_domain": str(_g("pci_domain") or ""),
        "is_expected": _g("is_expected"),
        "should_timesync": _g("should_timesync"),
        "should_update": _g("should_update"),
        "requires_av": _g("requires_av"),
        "work_city": str(_g("city") or ""),
        "work_country": str(_g("country") or ""),
    }
    host_eid = batch.add_entity(
        etype,
        primary_name,
        cim_entity_zone=zone,
        tenant_id=tid,
        tenant_field=tfield,
        aliases=[*nt_hosts, *dns_names],
        attributes=attrs,
        source="splunk_es_asset",
        confidence=0.85,
        event_epoch=epoch,
    )
    for ip_val in ips:
        ip_eid = batch.add_entity("ip", ip_val, cim_entity_zone=zone, tenant_id=tid, tenant_field=tfield, source="splunk_es_asset", event_epoch=epoch)
        batch.add_edge(host_eid, "assigned_ip", ip_eid, tenant_id=tid, cim_entity_zone=zone, source_tool=source_tool, event_epoch=epoch)
    for mac_val in macs:
        mac_eid = batch.add_entity("mac", mac_val, cim_entity_zone=zone, tenant_id=tid, tenant_field=tfield, source="splunk_es_asset", event_epoch=epoch)
        batch.add_edge(host_eid, "has_mac", mac_eid, tenant_id=tid, cim_entity_zone=zone, source_tool=source_tool, event_epoch=epoch)
    for owner in split_mv(_g("owner")):
        own_eid = batch.add_entity("user", owner, tenant_id=tid, tenant_field=tfield, source="splunk_es_asset", event_epoch=epoch)
        batch.add_edge(host_eid, "owned_by", own_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
    bunit = str(_g("bunit") or "").strip()
    if bunit:
        bu_eid = batch.add_entity("business_unit", bunit, tenant_id=tid, tenant_field=tfield, source="splunk_es_asset", event_epoch=epoch)
        batch.add_edge(host_eid, "belongs_to_bunit", bu_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
    return host_eid


def _extract_prefixed_identity(
    row: Mapping[str, Any],
    prefix: str,
    batch: GraphExtractionBatch,
    *,
    tfield: str,
    tid: str,
    epoch: float,
    source_tool: str,
) -> str:
    def _g(field: str) -> Any:
        return row.get(f"{prefix}{field}") if prefix else row.get(field)

    identities = split_mv(_g("identity"))
    users = split_mv(_g("user") or _g("user_id") or (row.get("src_user") if prefix == "src_" else None))
    if not users and not identities:
        return ""
    primary = (users or identities)[0]
    cats = split_mv(_g("category"))
    etype = _classify_user_type(cats, primary)
    end_date = str(_g("endDate") or "")
    attrs = {
        "priority": str(_g("priority") or ""),
        "bunit": str(_g("bunit") or ""),
        "categories": cats,
        "watchlist": str(_g("watchlist") or "").lower() in ("true", "1", "yes") or _g("watchlist") is True,
        "start_date": str(_g("startDate") or ""),
        "end_date": end_date,
        "terminated": is_terminated_date(end_date, now_epoch=epoch),
        "work_city": str(_g("work_city") or ""),
        "work_country": str(_g("work_country") or ""),
    }
    first = str(_g("first") or "").strip()
    last = str(_g("last") or "").strip()
    disp = f"{first} {last}".strip() or primary
    user_eid = batch.add_entity(
        etype,
        primary,
        display_name=disp,
        cim_entity_zone=str(_g("cim_entity_zone") or ""),
        tenant_id=tid,
        tenant_field=tfield,
        aliases=identities,
        attributes=attrs,
        source="splunk_es_identity",
        confidence=0.88,
        event_epoch=epoch,
    )
    for email in split_mv(_g("email")):
        em_eid = batch.add_entity("email_address", email, tenant_id=tid, tenant_field=tfield, source="splunk_es_identity", event_epoch=epoch)
        batch.add_edge(user_eid, "has_email", em_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
    for mgr in split_mv(_g("managedBy")):
        mgr_eid = batch.add_entity("user", mgr, tenant_id=tid, tenant_field=tfield, source="splunk_es_identity", event_epoch=epoch)
        batch.add_edge(user_eid, "reports_to", mgr_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
    bunit = str(_g("bunit") or "").strip()
    if bunit:
        bu_eid = batch.add_entity("business_unit", bunit, tenant_id=tid, tenant_field=tfield, source="splunk_es_identity", event_epoch=epoch)
        batch.add_edge(user_eid, "belongs_to_bunit", bu_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
    return user_eid


def extract_splunk_es_entities(
    rows: list[Mapping[str, Any]],
    batch: GraphExtractionBatch,
    *,
    source_tool: str = "splunk_es",
) -> None:
    """Extract Splunk ES Asset, Identity, Risk, and Mission Control observables."""
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        tfield, tid = batch.resolve_row_tenant(row)
        epoch = parse_event_epoch(row)

        for prefix in ("", "src_", "dest_", "dvc_", "orig_host_"):
            _extract_prefixed_asset(row, prefix, batch, tfield=tfield, tid=tid, epoch=epoch, source_tool=source_tool)

        for prefix in ("", "user_", "src_user_"):
            _extract_prefixed_identity(row, prefix, batch, tfield=tfield, tid=tid, epoch=epoch, source_tool=source_tool)

        # ES Risk & Mission Control observables
        risk_obj = str(row.get("normalized_risk_object") or row.get("risk_object") or "").strip()
        if risk_obj:
            rtype_raw = str(row.get("risk_object_type") or "").strip().lower()
            rtype = {"system": "host", "user": "user", "hash_values": "file_hash"}.get(rtype_raw, "host")
            mitre_raw = row.get("annotations.mitre_attack.mitre_technique_id") or row.get("mitre_technique_id")
            risk_eid = batch.add_entity(
                rtype,
                risk_obj,
                tenant_id=tid,
                tenant_field=tfield,
                attributes={
                    "risk_score": float(row["risk_score"]) if row.get("risk_score") is not None else None,
                    "mitre_techniques": split_mv(mitre_raw),
                },
                source="splunk_es_risk",
                confidence=0.85,
                event_epoch=epoch,
            )
            threat_obj = str(row.get("threat_object") or "").strip()
            if threat_obj:
                ttype_raw = str(row.get("threat_object_type") or "").strip().lower()
                ttype = {
                    "process": "process_artifact",
                    "file_hash": "file_hash",
                    "domain": "domain",
                    "ip": "ip",
                    "url": "url",
                    "cve": "cve",
                }.get(ttype_raw, "process_artifact")
                th_eid = batch.add_entity(ttype, threat_obj, tenant_id=tid, tenant_field=tfield, source="splunk_es_risk", event_epoch=epoch)
                batch.add_edge(
                    risk_eid,
                    "associated_threat_object",
                    th_eid,
                    tenant_id=tid,
                    source_tool=source_tool,
                    evidence={"threat_match_field": row.get("threat_match_field", ""), "threat_match_value": row.get("threat_match_value", "")},
                    event_epoch=epoch,
                )
