"""Tests for Splunk CIM + ES 8.x + S1/RF Temporal Entity Graph, rustworkx, rapidfuzz, and Cytoscape API."""

from __future__ import annotations

import asyncio
from pathlib import Path

from soclens.agent.learning.alias_resolver import find_alias_candidates
from soclens.agent.learning.entity_extractors import (
    GraphExtractionBatch,
    extract_rf_entities,
    extract_s1_entities,
    extract_splunk_cim_entities,
    extract_splunk_es_entities,
    make_entity_id,
)
from soclens.agent.learning.graph_engine import EntityGraphEngine
from soclens.agent.tools import build_default_readonly_registry
from soclens.storage_repos import DatabaseConfig, StorageManager
from soclens.web import create_app
from soclens.web.security import CSRF_HEADER_NAME
from tests.test_web_server import _call_asgi


def test_cim_es_s1_rf_extraction_zone_scoping_and_temporal_superseding(tmp_path: Path) -> None:
    stor = StorageManager(DatabaseConfig(backend="sqlite", sqlite_path=tmp_path / "graph.db"))
    try:
        stor._ensure_ready()

        # 1. Private RFC 1918 IP scoped by cim_entity_zone so two tenants never collide
        eid_a = make_entity_id("ip", "10.20.4.15", cim_entity_zone="zone-acme", tenant_id="acme")
        eid_b = make_entity_id("ip", "10.20.4.15", cim_entity_zone="zone-beta", tenant_id="beta")
        assert eid_a != eid_b

        batch = GraphExtractionBatch(tenant_fields=["tenant", "customer", "bunit"])
        # Splunk ES Asset + Identity + Risk
        extract_splunk_es_entities(
            [
                {
                    "tenant": "acme",
                    "src_nt_host": "WKSTN-042",
                    "src_ip": "10.20.4.15",
                    "src_mac": "00:11:22:33:44:55",
                    "src_cim_entity_zone": "zone-acme",
                    "src_owner": "CORP\\jsmith",
                    "src_bunit": "finance",
                    "src_priority": "critical",
                    "src_pci_domain": "cardholder",
                    "user": "CORP\\jsmith",
                    "user_identity": "CORP\\jsmith|jsmith@example.internal",
                    "user_email": "jsmith@example.internal",
                    "user_managedBy": "CORP\\mgarcia",
                    "user_watchlist": "true",
                    "user_endDate": "2020-01-01",
                    "risk_object": "WKSTN-042",
                    "risk_object_type": "system",
                    "risk_score": 85.0,
                    "threat_object": "svchost_fake.exe",
                    "threat_object_type": "process",
                    "annotations.mitre_attack.mitre_technique_id": "T1036.005",
                    "_time": 1000.0,
                }
            ],
            batch,
        )
        # Core CIM (Auth, Endpoint masquerade, NAT, DNS, Vuln, Provenance)
        extract_splunk_cim_entities(
            [
                {
                    "tenant": "acme",
                    "src_user": "CORP\\jsmith",
                    "user": "CORP\\adm_jsmith",
                    "dest_nt_host": "DC-01",
                    "dest_ip": "10.20.4.10",
                    "src_ip": "10.20.4.15",
                    "src_translated_ip": "198.51.100.77",
                    "dest_port": "445",
                    "transport": "tcp",
                    "authentication_method": "Kerberos",
                    "process_name": "svchost_fake.exe",
                    "original_file_name": "powershell.exe",
                    "process_hash": "a" * 64,
                    "query": "c2.example.internal",
                    "answer": "198.51.100.88",
                    "cve": "CVE-2024-1234",
                    "orig_index": "sim_edr",
                    "orig_sourcetype": "sysmon",
                    "_time": 1005.0,
                }
            ],
            batch,
        )
        # S1 & RF stitching
        extract_s1_entities(
            [
                {
                    "tenant": "acme",
                    "computerName": "WKSTN-042",
                    "siteName": "Acme-Prod",
                    "lastLoggedInUserName": "CORP\\jsmith",
                    "networkInterfaces": [{"inet": ["10.20.4.15"], "physical": "00:11:22:33:44:55"}],
                    "sha256": "a" * 64,
                }
            ],
            batch,
        )
        extract_rf_entities(
            [{"tenant": "acme", "entity": "198.51.100.88", "type": "IpAddress", "risk_score": 92}],
            batch,
        )
        counts = batch.persist(stor)
        assert counts["entities"] >= 10
        assert counts["edges"] >= 10

        # Verify masquerading & terminated/watchlist flags
        proc = stor.get_entity(make_entity_id("process_artifact", "svchost_fake.exe", tenant_id="acme"))
        assert proc is not None
        assert proc["attributes"]["masqueraded"] is True
        assert proc["attributes"]["original_file_name"] == "powershell.exe"

        user_ent = stor.get_entity(make_entity_id("user", "CORP\\jsmith", tenant_id="acme"))
        assert user_ent is not None
        assert user_ent["attributes"]["watchlist"] is True
        assert user_ent["attributes"]["terminated"] is True

        # Temporal DHCP/assigned_ip superseding: new IP at t=2000 marks old edge valid_until=2000
        wkstn_id = make_entity_id("host", "WKSTN-042", cim_entity_zone="zone-acme", tenant_id="acme")
        new_ip_id = make_entity_id("ip", "10.20.4.99", cim_entity_zone="zone-acme", tenant_id="acme")
        stor.upsert_entity(
            {
                "entity_id": new_ip_id,
                "entity_type": "ip",
                "canonical_name": "10.20.4.99",
                "cim_entity_zone": "zone-acme",
                "tenant_id": "acme",
                "event_epoch": 2000.0,
            }
        )
        stor.upsert_edge(
            {
                "src_entity_id": wkstn_id,
                "rel_type": "assigned_ip",
                "dst_entity_id": new_ip_id,
                "tenant_id": "acme",
                "cim_entity_zone": "zone-acme",
                "event_epoch": 2000.0,
            }
        )
        active_edges = stor.list_entity_edges()
        active_ips = [e["dst_entity_id"] for e in active_edges if e["src_entity_id"] == wkstn_id and e["rel_type"] == "assigned_ip"]
        assert active_ips == [new_ip_id]
        hist_edges = stor.list_entity_edges(as_of_epoch=1500.0)
        hist_ips = [e["dst_entity_id"] for e in hist_edges if e["src_entity_id"] == wkstn_id and e["rel_type"] == "assigned_ip"]
        assert eid_a in hist_ips

        # rustworkx k-hop neighborhood, shortest attack paths, and betweenness centrality
        engine = EntityGraphEngine(stor)
        hood = engine.neighborhood(["WKSTN-042"], max_hops=2, tenant_id="acme")
        assert len(hood["nodes"]) >= 4

        paths = engine.shortest_attack_paths("CORP\\jsmith", "DC-01", tenant_id="acme")
        assert len(paths) >= 1

        central = engine.high_centrality_nodes(tenant_id="acme", top_n=5)
        assert len(central) >= 1

        # rapidfuzz alias resolution (CORP\jsmith <-> CORP\adm_jsmith)
        all_ents = stor.list_entities(tenant_id="acme", limit=200)
        aliases = find_alias_candidates(all_ents, min_score=0.75)
        assert any(c["rel_type"] == "admin_alias_of" for c in aliases)

        # local_lookup_entity_graph tool #33
        reg = build_default_readonly_registry(storage=stor)
        tool = reg.get_tool("local_lookup_entity_graph")
        assert tool is not None
        tool_out = tool.handler({"query": "CORP\\jsmith", "target_query": "DC-01", "max_hops": 3})
        assert tool_out["ok"] is True
        assert len(tool_out["paths"]) >= 1
    finally:
        stor.dispose()


def test_entity_graph_web_api_endpoints(tmp_path: Path) -> None:
    app = create_app(workspace_dir=tmp_path, bootstrap_token="graph-tok-123456", bound_port=8765)
    try:
        app.state.runtime.storage.upsert_entity(
            {
                "entity_id": "host:acme:wkstn-042",
                "entity_type": "host",
                "canonical_name": "WKSTN-042",
                "tenant_id": "acme",
                "attributes": {"priority": "critical"},
            }
        )
        ex = asyncio.run(
            _call_asgi(app, "POST", "/api/auth/exchange", json_body={"token": "graph-tok-123456"})
        )
        csrf = ex.json()["csrf_token"]
        cookie_hdr = ex.set_cookies[0].split(";", 1)[0]
        hdrs = {"Cookie": cookie_hdr, CSRF_HEADER_NAME: csrf}

        g_res = asyncio.run(_call_asgi(app, "GET", "/api/knowledge/entities/graph", headers=hdrs))
        assert g_res.status == 200
        assert g_res.json()["node_count"] == 1

        c_res = asyncio.run(_call_asgi(app, "GET", "/api/knowledge/entities/centrality", headers=hdrs))
        assert c_res.status == 200
        assert len(c_res.json()["nodes"]) == 1
    finally:
        app.state.runtime.cleanup()
