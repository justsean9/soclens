"""Core Splunk CIM Data Models entity & edge extractor (Auth, Endpoint, Network, DNS, Web, Email, Change, Vuln/Malware)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from soclens.agent.learning.entity_extractors.common import (
    GraphExtractionBatch,
    parse_event_epoch,
    split_mv,
)


def extract_splunk_cim_entities(
    rows: list[Mapping[str, Any]],
    batch: GraphExtractionBatch,
    *,
    source_tool: str = "splunk_search",
) -> None:
    """Extract entities and relationships across all Core Splunk CIM data models."""
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        tfield, tid = batch.resolve_row_tenant(row)
        epoch = parse_event_epoch(row)
        zone = str(row.get("src_zone") or row.get("cim_entity_zone") or "").strip()
        dest_zone = str(row.get("dest_zone") or zone).strip()

        src_key = str(row.get("src_nt_host") or row.get("src_dns") or row.get("src_ip") or row.get("src") or "").strip()
        dest_key = str(row.get("dest_nt_host") or row.get("dest_dns") or row.get("dest_ip") or row.get("dest") or "").strip()
        dvc_key = str(row.get("dvc_nt_host") or row.get("dvc_ip") or row.get("dvc") or "").strip()

        src_eid = batch.add_entity("ip" if src_key == str(row.get("src_ip") or "").strip() else "host", src_key, cim_entity_zone=zone, tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch) if src_key else ""
        dest_eid = batch.add_entity("ip" if dest_key == str(row.get("dest_ip") or "").strip() else "host", dest_key, cim_entity_zone=dest_zone, tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch) if dest_key else ""
        dvc_eid = batch.add_entity("network_device", dvc_key, cim_entity_zone=str(row.get("dvc_zone") or zone), tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch) if dvc_key else ""

        # 1. Authentication CIM
        src_user = str(row.get("src_user") or "").strip()
        user = str(row.get("user") or "").strip()
        src_u_eid = batch.add_entity("user", src_user, tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch) if src_user else ""
        u_eid = batch.add_entity("user", user, tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch) if user else ""
        if src_u_eid and u_eid and src_user.lower() != user.lower():
            batch.add_edge(src_u_eid, "authenticated_as", u_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
        if u_eid and dest_eid and (row.get("authentication_method") or row.get("authentication_service") or row.get("action") in ("success", "failure")):
            batch.add_edge(
                u_eid,
                "logged_into",
                dest_eid,
                tenant_id=tid,
                source_tool=source_tool,
                evidence={"app": row.get("app", ""), "action": row.get("action", ""), "signature_id": row.get("signature_id", "")},
                event_epoch=epoch,
            )

        # 2. Endpoint CIM (masquerading detection via original_file_name != process_name)
        proc_name = str(row.get("process_name") or "").strip()
        orig_fn = str(row.get("original_file_name") or "").strip()
        if proc_name:
            masq = bool(orig_fn and orig_fn.lower() != proc_name.lower())
            proc_eid = batch.add_entity(
                "process_artifact",
                proc_name,
                tenant_id=tid,
                tenant_field=tfield,
                attributes={
                    "original_file_name": orig_fn,
                    "masqueraded": masq,
                    "extra": {
                        k: str(row[k])
                        for k in ("process_guid", "parent_process_guid", "service_name", "registry_path")
                        if row.get(k)
                    },
                },
                source="splunk_cim",
                event_epoch=epoch,
            )
            host_actor = dest_eid or dvc_eid or src_eid
            if host_actor:
                batch.add_edge(host_actor, "executed_process", proc_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
            if u_eid:
                batch.add_edge(u_eid, "executed_process", proc_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
            fhash = str(row.get("process_hash") or row.get("file_hash") or "").strip()
            if fhash:
                h_eid = batch.add_entity("file_hash", fhash, tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch)
                batch.add_edge(proc_eid, "has_hash", h_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
                if row.get("file_name") or row.get("file_path"):
                    batch.add_edge(
                        proc_eid,
                        "wrote_file",
                        h_eid,
                        tenant_id=tid,
                        source_tool=source_tool,
                        evidence={"file_name": row.get("file_name", ""), "file_path": row.get("file_path", "")},
                        event_epoch=epoch,
                    )

        # 3. Network Traffic / NAT / VPN-DHCP Sessions / IDS
        if src_eid and dest_eid and (row.get("dest_port") or row.get("bytes_in") or row.get("transport") or row.get("ids_type")):
            batch.add_edge(
                src_eid,
                "communicated_with",
                dest_eid,
                tenant_id=tid,
                source_tool=source_tool,
                evidence={"dest_port": row.get("dest_port", ""), "transport": row.get("transport", ""), "action": row.get("action", "")},
                event_epoch=epoch,
            )
        src_nat = str(row.get("src_translated_ip") or "").strip()
        if src_eid and src_nat:
            nat_eid = batch.add_entity("ip", src_nat, tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch)
            batch.add_edge(src_eid, "nat_translation_of", nat_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
        dest_nat = str(row.get("dest_translated_ip") or "").strip()
        if dest_eid and dest_nat:
            dnat_eid = batch.add_entity("ip", dest_nat, tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch)
            batch.add_edge(dest_eid, "nat_translation_of", dnat_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
        tags_str = " ".join(split_mv(row.get("tag"))).lower()
        if ("dhcp" in tags_str or "vpn" in tags_str) and src_eid and row.get("src_ip"):
            ip_eid = batch.add_entity("ip", str(row["src_ip"]), cim_entity_zone=zone, tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch)
            batch.add_edge(src_eid, "assigned_ip", ip_eid, tenant_id=tid, cim_entity_zone=zone, source_tool=source_tool, event_epoch=epoch)
        if dvc_eid and (src_eid or dest_eid):
            batch.add_edge(dvc_eid, "observed_on_device", src_eid or dest_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)

        # 4. DNS & Web
        dns_q = str(row.get("query") or "").strip()
        if dns_q:
            q_eid = batch.add_entity("domain", dns_q, tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch)
            if src_eid:
                batch.add_edge(src_eid, "queried_domain", q_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
            for ans in split_mv(row.get("answer")):
                ans_eid = batch.add_entity("ip", ans, tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch)
                batch.add_edge(q_eid, "resolves_to", ans_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
        url_val = str(row.get("url") or row.get("url_domain") or "").strip()
        if url_val:
            url_eid = batch.add_entity("url" if "://" in url_val else "domain", url_val, tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch)
            if u_eid or src_eid:
                batch.add_edge(u_eid or src_eid, "requested_url", url_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)

        # 5. Email, Change, Vulnerabilities, Malware
        recipient = str(row.get("recipient") or "").strip()
        if src_u_eid and recipient:
            rec_eid = batch.add_entity("email_address", recipient, tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch)
            batch.add_edge(src_u_eid, "sent_email_to", rec_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
        obj_id = str(row.get("object_id") or row.get("object") or "").strip()
        if obj_id and (u_eid or src_u_eid) and row.get("change_type"):
            obj_eid = batch.add_entity("host", obj_id, tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch)
            batch.add_edge(u_eid or src_u_eid, "modified_object", obj_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
        for cve in split_mv(row.get("cve")):
            cve_eid = batch.add_entity("cve", cve.upper(), tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch)
            if dest_eid:
                batch.add_edge(dest_eid, "vulnerable_to", cve_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
        if row.get("signature") and row.get("file_hash") and dest_eid:
            mal_eid = batch.add_entity("file_hash", str(row["file_hash"]), tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch)
            batch.add_edge(dest_eid, "detected_malware", mal_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)

        # 6. Provenance (logs_to_index + mapped_to_tenant)
        idx_name = str(row.get("orig_index") or row.get("index") or "").strip()
        if idx_name and idx_name != "*":
            idx_eid = batch.add_entity("splunk_index", idx_name, tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch)
            for actor_eid in (src_eid, dest_eid, u_eid):
                if actor_eid:
                    batch.add_edge(
                        actor_eid,
                        "logs_to_index",
                        idx_eid,
                        tenant_id=tid,
                        source_tool=source_tool,
                        evidence={"sourcetype": str(row.get("orig_sourcetype") or row.get("sourcetype") or "")},
                        event_epoch=epoch,
                    )
        if tid:
            ten_eid = batch.add_entity("tenant", tid, tenant_id=tid, tenant_field=tfield, source="splunk_cim", event_epoch=epoch)
            for actor_eid in (src_eid, dest_eid, u_eid):
                if actor_eid:
                    batch.add_edge(actor_eid, "mapped_to_tenant", ten_eid, tenant_id=tid, source_tool=source_tool, event_epoch=epoch)
