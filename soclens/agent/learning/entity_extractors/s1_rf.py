"""SentinelOne and Recorded Future cross-platform entity & edge extractor."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from soclens.agent.learning.entity_extractors.common import (
    GraphExtractionBatch,
    parse_event_epoch,
)


def extract_s1_entities(
    rows: list[Mapping[str, Any]],
    batch: GraphExtractionBatch,
    *,
    source_tool: str = "sentinelone",
) -> None:
    """Stitch SentinelOne agents, sites, users, network interfaces, and threat artifacts."""
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        tfield, tid = batch.resolve_row_tenant(row)
        epoch = parse_event_epoch(row)
        site_id = str(row.get("siteId") or "").strip()
        site_name = str(row.get("siteName") or "").strip()
        site_eid = ""
        if site_id or site_name:
            site_eid = batch.add_entity(
                "s1_site",
                site_name or site_id,
                tenant_id=tid,
                tenant_field=tfield,
                aliases=[site_id, site_name],
                source="sentinelone",
                event_epoch=epoch,
            )

        comp = str(row.get("computerName") or "").strip()
        uuid_val = str(row.get("uuid") or row.get("agentId") or "").strip()
        host_eid = ""
        if comp or uuid_val:
            host_eid = batch.add_entity(
                "host",
                comp or uuid_val,
                tenant_id=tid,
                tenant_field=tfield,
                aliases=[comp, uuid_val],
                attributes={"os": str(row.get("osName") or "")},
                source="sentinelone",
                event_epoch=epoch,
            )
            if site_eid:
                batch.add_edge(host_eid, "belongs_to_site", site_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)

        last_user = str(row.get("lastLoggedInUserName") or "").strip()
        if last_user and host_eid:
            u_eid = batch.add_entity("user", last_user, tenant_id=tid, tenant_field=tfield, source="sentinelone", event_epoch=epoch)
            batch.add_edge(u_eid, "logged_into", host_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)

        for iface in row.get("networkInterfaces") or []:
            if not isinstance(iface, Mapping):
                continue
            for ip_v in iface.get("inet") or []:
                if host_eid and ip_v:
                    ip_eid = batch.add_entity("ip", str(ip_v), tenant_id=tid, tenant_field=tfield, source="sentinelone", event_epoch=epoch)
                    batch.add_edge(host_eid, "assigned_ip", ip_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
            mac_v = str(iface.get("physical") or "").strip()
            if host_eid and mac_v:
                mac_eid = batch.add_entity("mac", mac_v, tenant_id=tid, tenant_field=tfield, source="sentinelone", event_epoch=epoch)
                batch.add_edge(host_eid, "has_mac", mac_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)

        sha = str(row.get("sha256") or "").strip()
        proc = str(row.get("processName") or "").strip()
        if sha and host_eid:
            h_eid = batch.add_entity(
                "file_hash",
                sha,
                tenant_id=tid,
                tenant_field=tfield,
                attributes={"signer": str(row.get("signerIdentity") or "")},
                source="sentinelone",
                event_epoch=epoch,
            )
            batch.add_edge(host_eid, "detected_malware", h_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
        if proc and host_eid:
            p_eid = batch.add_entity("process_artifact", proc, tenant_id=tid, tenant_field=tfield, source="sentinelone", event_epoch=epoch)
            batch.add_edge(host_eid, "executed_process", p_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)


def extract_rf_entities(
    rows: list[Mapping[str, Any]],
    batch: GraphExtractionBatch,
    *,
    source_tool: str = "recorded_future",
) -> None:
    """Stitch Recorded Future IOCs, CVEs, and leaked identities onto graph nodes."""
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        tfield, tid = batch.resolve_row_tenant(row)
        epoch = parse_event_epoch(row)
        ent_name = str(row.get("entity") or row.get("name") or row.get("indicator") or "").strip()
        etype_raw = str(row.get("type") or row.get("entity_type") or "").strip().lower()
        risk_val = row.get("risk_score") if row.get("risk_score") is not None else (row.get("risk") or {}).get("score") if isinstance(row.get("risk"), Mapping) else None
        if ent_name:
            etype = {
                "ipaddress": "ip",
                "ip": "ip",
                "internetdomainname": "domain",
                "domain": "domain",
                "hash": "file_hash",
                "vulnerability": "cve",
                "cve": "cve",
                "url": "url",
                "username": "rf_identity",
            }.get(etype_raw, "domain")
            batch.add_entity(
                etype,
                ent_name,
                tenant_id=tid,
                tenant_field=tfield,
                attributes={"risk_score": float(risk_val) if risk_val is not None else None},
                source="recorded_future",
                event_epoch=epoch,
            )
