"""Tests for SentinelOne auto-mapping of missing siteName / tenant across SOC sources."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from soclens.agent.orchestrator import _extract_matched_findings
from soclens.agent.tools import build_default_readonly_registry
from soclens.connectors.sentinelone import SentinelOneClient, SentinelOneError
from soclens.connectors.sentinelone.site_mapper import (
    S1SiteResolver,
    build_es_correlation_index,
    build_s1_self_index,
    extract_s1_record_identifiers,
)
from soclens.core_config.config import SentinelOneConfig
from soclens.core_config.settings import (
    clear_session_overrides,
    invalidate_settings_cache,
    set_session_overrides,
)
from soclens.events import CACHE_SOURCE_ES, CACHE_SOURCE_S1, AlertCacheStore, normalize_unique_event
from soclens.storage_repos import DatabaseConfig, StorageManager
from soclens.web import create_app


class _ASGIResponse:
    def __init__(self, status: int, headers: list[tuple[bytes, bytes]], body: bytes) -> None:
        self.status = status
        self.raw_headers = headers
        self.body = body

    @property
    def set_cookies(self) -> list[str]:
        return [
            v.decode("latin-1")
            for k, v in self.raw_headers
            if k.decode("latin-1").lower() == "set-cookie"
        ]

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))


async def _call_asgi(
    app: Any,
    method: str,
    path: str,
    *,
    headers: Mapping[str, str] | None = None,
    json_body: Any = None,
    query_string: str = "",
) -> _ASGIResponse:
    req_headers: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8765")]
    if headers:
        req_headers = [
            (k.lower().encode("latin-1"), v.encode("latin-1"))
            for k, v in headers.items()
        ]
        if not any(k == b"host" for k, _ in req_headers):
            req_headers.insert(0, (b"host", b"127.0.0.1:8765"))
    body_bytes = b""
    if json_body is not None:
        body_bytes = json.dumps(json_body).encode("utf-8")
        req_headers.append((b"content-type", b"application/json"))
        req_headers.append((b"content-length", str(len(body_bytes)).encode("ascii")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query_string.encode("ascii"),
        "root_path": "",
        "headers": req_headers,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8765),
    }
    sent_once = False
    disconnect_waiter = asyncio.Event()

    async def receive() -> dict[str, Any]:
        nonlocal sent_once
        if not sent_once:
            sent_once = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        await disconnect_waiter.wait()
        return {"type": "http.disconnect"}

    status_code = 500
    resp_headers: list[tuple[bytes, bytes]] = []
    chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code, resp_headers
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            resp_headers = list(message.get("headers") or [])
        elif message["type"] == "http.response.body":
            chunks.append(bytes(message.get("body") or b""))

    await app(scope, receive, send)
    return _ASGIResponse(status_code, resp_headers, b"".join(chunks))


def _auth_headers(app: Any, token: str) -> dict[str, str]:
    res = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/auth/exchange",
            json_body={"token": token},
        )
    )
    assert res.status == 200
    data = res.json()
    cookie_pair = res.set_cookies[0].split(";", 1)[0]
    return {
        "Host": "127.0.0.1:8765",
        "Cookie": cookie_pair,
        "X-SOCLens-Token": data["csrf_token"],
    }


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("SOCLENS_HOME", str(ws))
    monkeypatch.setenv("SOCLENS_SETTINGS_FILE", str(tmp_path / "settings.json"))
    for k in (
        "S1_SITE_TENANT_MAP",
        "S1_TIER_RULES",
        "SOCLENS_DB_BACKEND",
        "SOCLENS_DB_DSN",
        "DATABASE_URL",
    ):
        monkeypatch.delenv(k, raising=False)
    clear_session_overrides()
    invalidate_settings_cache()
    yield ws
    clear_session_overrides()
    invalidate_settings_cache()


def _make_storage(ws: Path) -> StorageManager:
    stor = StorageManager(DatabaseConfig(sqlite_path=ws / ".soclens_cache" / "soclens.db"))
    stor.ensure_schema()
    return stor


# ---------------------------------------------------------------------------
# 1. StorageManager s1_site_mappings persistence, ranking & lock guards
# ---------------------------------------------------------------------------


def test_storage_s1_site_mappings_priority_and_lock_protection(isolated_env: Path) -> None:
    stor = _make_storage(isolated_env)
    try:
        # Insert initial weak ES domain mapping
        row1 = stor.upsert_s1_site_mapping(
            site_id="1001",
            site_name="",
            tenant_id="ACME",
            source="splunk_es_domain",
            confidence=0.65,
            evidence={"summary": "domain acme-corp.org"},
        )
        assert row1["site_id"] == "1001"
        assert row1["tenant_id"] == "ACME"
        assert row1["locked"] is False

        # Upgrade via stronger S1 /sites API mapping
        row2 = stor.upsert_s1_site_mapping(
            site_id="1001",
            site_name="Tier1-ACME-HQ",
            tenant_id="ACME",
            tier="tier1",
            site_code="ACME",
            source="s1_sites_api",
            confidence=0.98,
            evidence={"summary": "S1 /sites"},
        )
        assert row2["site_name"] == "Tier1-ACME-HQ"
        assert row2["source"] == "s1_sites_api"

        # Weaker source cannot downgrade site_name/tenant_id
        row3 = stor.upsert_s1_site_mapping(
            site_id="1001",
            site_name="WrongSite",
            tenant_id="WRONG",
            source="splunk_es_ip",
            confidence=0.60,
        )
        assert row3["site_name"] == "Tier1-ACME-HQ"
        assert row3["tenant_id"] == "ACME"
        assert row3["source"] == "s1_sites_api"

        # Pinning locked manual_override prevents automated overwrite
        pinned = stor.upsert_s1_site_mapping(
            site_id="1001",
            site_name="Pinned-ACME-Prod",
            tenant_id="ACME",
            source="manual_override",
            confidence=1.0,
            locked=True,
            evidence={"summary": "Pinned by analyst-alice", "updated_by": "analyst-alice"},
        )
        assert pinned["locked"] is True
        assert pinned["site_name"] == "Pinned-ACME-Prod"

        after_auto = stor.upsert_s1_site_mapping(
            site_id="1001",
            site_name="AutoOverwrite",
            tenant_id="OTHER",
            source="s1_sites_api",
            confidence=0.99,
            locked=False,
        )
        assert after_auto["site_name"] == "Pinned-ACME-Prod"
        assert after_auto["tenant_id"] == "ACME"
        assert after_auto["locked"] is True

        assert stor.delete_s1_site_mapping(site_id="1001") is True
        assert stor.get_s1_site_mapping("1001") is None
    finally:
        stor.dispose()


# ---------------------------------------------------------------------------
# 2. Identifier extraction, SentinelOneClient & event_tracker sanitization
# ---------------------------------------------------------------------------


def test_identifier_extraction_ignores_site_id_echo_and_private_ips() -> None:
    rec = {
        "id": "th-1",
        "siteId": "998877",
        "siteName": "998877",  # S1 echoes siteId instead of siteName
        "accountName": "MSSP-Parent-Account",
        "agentRealtimeInfo": {
            "agentId": "ag-42",
            "agentComputerName": "wks-01.acme-corp.org",
            "siteId": "998877",
            "siteName": "998877",
            "networkInterfaces": [
                {"inet": ["192.168.10.25", "10.0.0.5", "100.64.5.5", "45.33.32.156"]}
            ],
        },
        "agentDetectionInfo": {
            "externalIp": "172.16.0.9",
            "agentDomain": "acme-corp.org",
        },
    }
    ident = extract_s1_record_identifiers(rec)
    assert ident.site_id == "998877"
    assert ident.site_name == ""
    assert ident.tenant_id == ""
    assert ident.agent_id == "ag-42"
    assert ident.fqdn == "wks-01.acme-corp.org"
    assert ident.short_host == "wks-01"
    assert ident.domain == "acme-corp.org"
    assert "45.33.32.156" in ident.ips

    ev = normalize_unique_event("s1_threat", rec)
    assert ev.metadata["site_id"] == "998877"
    assert ev.metadata.get("site_name", "") == ""


def test_s1_client_normalize_and_list_unified_self_inference(isolated_env: Path) -> None:
    set_session_overrides({"s1_site_tenant_map": json.dumps({"998877": "ACME"})})
    cfg = SentinelOneConfig(
        console_url="https://usea1.sentinelone.net",
        api_token="dummy-token",
    )
    client = SentinelOneClient(console_url=cfg.console_url, api_token=cfg.api_token)
    try:
        # Threat lacks siteName (echoes siteId), cloud alert on same siteId has siteName
        threat_raw = {
            "id": "th-10",
            "threatInfo": {"threatName": "Mimikatz", "confidenceLevel": "malicious", "createdAt": "2026-11-28T10:00:00Z"},
            "agentRealtimeInfo": {"siteId": "998877", "siteName": "998877", "agentComputerName": "pc1.acme-corp.org"},
        }
        cloud_raw = {
            "id": "ca-20",
            "alertInfo": {"alertName": "CloudAlert", "createdAt": "2026-11-28T10:05:00Z"},
            "agentDetectionInfo": {"siteId": "998877", "siteName": "Tier1-ACME-Corp", "agentComputerName": "pc2.acme-corp.org"},
        }

        single_norm = client.normalize_alert(
            threat_raw,
            source_kind="threat",
            site_lookup={"998877": {"id": "998877", "name": "Tier1-ACME-Corp", "accountId": "acc-1"}},
        )
        assert single_norm["siteName"] == "Tier1-ACME-Corp"
        assert single_norm["tenantId"] == "ACME"
        assert single_norm["accountId"] == "acc-1"

        client.list_threats = lambda **kw: [threat_raw]  # type: ignore[method-assign]
        client.list_cloud_alerts = lambda **kw: [cloud_raw]  # type: ignore[method-assign]
        unified = client.list_unified_alerts()
        by_id = {x["id"]: x for x in unified}
        assert by_id["th-10"]["siteName"] == "Tier1-ACME-Corp"
        assert by_id["th-10"]["tenantId"] == "ACME"
        assert by_id["ca-20"]["siteName"] == "Tier1-ACME-Corp"
    finally:
        client.close()


# ---------------------------------------------------------------------------
# 3. Cross-source Splunk ES correlation + ambiguity & private-IP guards
# ---------------------------------------------------------------------------


def test_es_correlation_maps_site_and_rejects_ambiguous_or_rfc1918(isolated_env: Path) -> None:
    set_session_overrides({"s1_site_tenant_map": json.dumps({"5501": "ACME"})})
    stor = _make_storage(isolated_env)
    try:
        cache = AlertCacheStore(cache_dir=isolated_env / "alerts", load_on_init=False, storage=stor)
        es_items = [
            {
                "event_id": "es-1",
                "tenant_id": "ACME",
                "dest": "fin-wks-01.acme-corp.org",
                "src_ip": "192.168.1.50",  # private IP - must NOT correlate another tenant
            },
            {
                "event_id": "es-2",
                "tenant_id": "BETA",
                "dest": "shared-jump.shared.local",
                "src_ip": "192.168.1.50",  # colliding private IP across ACME + BETA
            },
            {
                "event_id": "es-3",
                "tenant_id": "GAMMA",
                "dest": "shared-jump.shared.local",  # collides with BETA on hostname
                "dest_ip": "45.33.32.156",  # unique global IP
            },
        ]
        cache.put(CACHE_SOURCE_ES, es_items)

        es_idx = build_es_correlation_index(es_items)
        assert es_idx["by_fqdn"]["fin-wks-01.acme-corp.org"]["tenant_id"] == "ACME"
        assert "shared-jump.shared.local" not in es_idx["by_fqdn"]  # ambiguity rejected!
        assert "192.168.1.50" not in es_idx["by_ip"]  # private IP rejected!
        assert es_idx["by_ip"]["45.33.32.156"]["tenant_id"] == "GAMMA"

        s1_missing_fqdn = {
            "id": "th-es-1",
            "siteId": "5501",
            "siteName": "5501",
            "agentRealtimeInfo": {"agentComputerName": "fin-wks-01.acme-corp.org", "siteId": "5501"},
        }
        # Same private IP 192.168.1.50 MUST NOT match ACME
        s1_priv_ip_only = {
            "id": "th-priv-1",
            "siteId": "9999",
            "agentRealtimeInfo": {"agentComputerName": "host", "siteId": "9999"},
            "agentDetectionInfo": {"externalIp": "192.168.1.50"},
        }
        # Global public IP 45.33.32.156 MUST map to GAMMA
        s1_global_ip = {
            "id": "th-glob-1",
            "siteId": "7707",
            "agentRealtimeInfo": {"agentComputerName": "edge-fw", "siteId": "7707"},
            "agentDetectionInfo": {"externalIp": "45.33.32.156"},
        }

        resolver = S1SiteResolver(storage=stor, alert_cache=cache)
        # Seed a known S1 site entry in DB so tenant ACME -> site_name can also derive if present
        stor.upsert_s1_site_mapping(
            site_id="5501",
            site_name="Tier1-ACME-Main",
            tenant_id="",
            source="s1_alert_self",
            confidence=0.90,
        )
        out = resolver.resolve_items(
            [s1_missing_fqdn, s1_priv_ip_only, s1_global_ip],
            allow_live_api=False,
            persist=True,
        )
        by_id = {x["id"]: x for x in out}
        assert by_id["th-es-1"]["siteName"] == "Tier1-ACME-Main"
        assert by_id["th-es-1"]["tenantId"] == "ACME"

        assert not by_id["th-priv-1"].get("tenantId")

        assert by_id["th-glob-1"]["tenantId"] == "GAMMA"
        persisted_7707 = stor.get_s1_site_mapping("7707")
        assert persisted_7707 is not None
        assert persisted_7707["tenant_id"] == "GAMMA"
        assert persisted_7707["source"] == "splunk_es_ip"

        # Ambiguity in S1 self index: same hostname under 2 distinct site_ids must be ignored
        ambig_idx = build_s1_self_index(
            [
                {"id": "a1", "siteId": "1", "siteName": "SiteA", "agentRealtimeInfo": {"agentComputerName": "clone.org"}},
                {"id": "a2", "siteId": "2", "siteName": "SiteB", "agentRealtimeInfo": {"agentComputerName": "clone.org"}},
            ]
        )
        assert "clone.org" not in ambig_idx["by_fqdn"]
    finally:
        stor.dispose()


# ---------------------------------------------------------------------------
# 4. Live S1 /agents + /sites fallback and negative caching
# ---------------------------------------------------------------------------


def test_live_api_agent_first_and_sites_403_negative_cache(isolated_env: Path) -> None:
    stor = _make_storage(isolated_env)
    calls: dict[str, int] = {"get_agent": 0, "list_agents": 0, "list_sites": 0, "get_site": 0}

    class FakeS1Client:
        def get_agent(self, agent_id: str) -> dict[str, Any] | None:
            calls["get_agent"] += 1
            if agent_id == "ag-ok":
                return {"id": "ag-ok", "siteId": "111", "siteName": "Tier1-Resolved-From-Agent", "accountId": "acc-ok"}
            return None

        def list_agents(self, **kwargs: Any) -> list[dict[str, Any]]:
            calls["list_agents"] += 1
            return []

        def list_sites(self, **kwargs: Any) -> list[dict[str, Any]]:
            calls["list_sites"] += 1
            raise SentinelOneError("Forbidden", status_code=403)

        def get_site(self, site_id: str) -> dict[str, Any]:
            calls["get_site"] += 1
            raise SentinelOneError("Forbidden", status_code=403)

    try:
        resolver = S1SiteResolver(
            storage=stor,
            s1_clients_fn=lambda: [("primary", "Primary", FakeS1Client())],
        )
        # Item 1 resolves via /agents alone -> ZERO /sites calls!
        item_agent = {
            "id": "th-ag",
            "siteId": "111",
            "agentRealtimeInfo": {"agentId": "ag-ok", "siteId": "111"},
        }
        out1 = resolver.resolve_items([item_agent], allow_live_api=True, persist=True)
        assert out1[0]["siteName"] == "Tier1-Resolved-From-Agent"
        assert calls["get_agent"] == 1
        assert calls["list_sites"] == 0

        # Item 2 fails /agents and hits /sites 403 -> negatively cached!
        item_403 = {
            "id": "th-403",
            "siteId": "222",
            "agentRealtimeInfo": {"agentId": "ag-missing", "siteId": "222"},
        }
        resolver.resolve_items([item_403], allow_live_api=True, persist=True)
        assert calls["list_sites"] == 1
        assert calls["get_site"] == 0  # already blocked by 403 on list_sites!

        # Subsequent call within TTL MUST NOT hammer /sites again
        resolver.resolve_items([item_403], allow_live_api=True, persist=True)
        assert calls["list_sites"] == 1

        # After invalidation, /sites can be probed again
        resolver.invalidate_live_caches()
        resolver.resolve_items([item_403], allow_live_api=True, persist=True)
        assert calls["list_sites"] == 2
    finally:
        stor.dispose()


# ---------------------------------------------------------------------------
# 5. Agent Tools & Orchestrator Integration
# ---------------------------------------------------------------------------


def test_agent_tools_and_orchestrator_use_learned_s1_mappings(isolated_env: Path) -> None:
    stor = _make_storage(isolated_env)
    try:
        stor.upsert_s1_site_mapping(
            site_id="3030",
            site_name="Tier1-Delta-Bank",
            tenant_id="DELTA",
            source="manual_override",
            confidence=1.0,
            locked=True,
        )

        class StubS1:
            def list_threats(self, **kw: Any) -> list[dict[str, Any]]:
                return [
                    {
                        "id": "th-agent-1",
                        "siteId": "3030",
                        "siteName": "3030",
                        "agentRealtimeInfo": {"siteId": "3030", "agentComputerName": "dc01.delta"},
                        "threatInfo": {"threatName": "LSASS", "confidenceLevel": "malicious"},
                    }
                ]

            def get_agent(self, agent_id: str) -> dict[str, Any]:
                return {"id": agent_id, "siteId": "3030", "computerName": "dc01.delta"}

        reg = build_default_readonly_registry(s1_client=StubS1(), storage=stor)
        th_tool = reg.get_tool("s1_list_threats")
        assert th_tool is not None
        th_out = th_tool.handler({"limit": 10})
        assert th_out[0]["siteName"] == "Tier1-Delta-Bank"
        assert th_out[0]["tenantId"] == "DELTA"

        ag_tool = reg.get_tool("s1_get_agent")
        assert ag_tool is not None
        ag_out = ag_tool.handler({"agent_id": "ag-30"})
        assert ag_out["siteName"] == "Tier1-Delta-Bank"
        assert ag_out["tenantId"] == "DELTA"

        findings = _extract_matched_findings(
            "s1_list_threats",
            [
                {
                    "id": "th-agent-1",
                    "tenantName": "DELTA",
                    "siteName": "Tier1-Delta-Bank",
                    "agentRealtimeInfo": {"siteId": "3030", "agentComputerName": "dc01.delta"},
                    "threatInfo": {"threatName": "LSASS", "confidenceLevel": "malicious"},
                }
            ],
        )
        assert findings[0]["tenant"] == "DELTA"
    finally:
        stor.dispose()


# ---------------------------------------------------------------------------
# 6. Web API, Preload ES-to-S1 Enrichment, AccountName Bugfix & RBAC
# ---------------------------------------------------------------------------


def test_web_queue_detail_and_site_mapping_endpoints(isolated_env: Path) -> None:
    app = create_app(workspace_dir=isolated_env, bootstrap_token="map-tok-123")
    try:
        runtime = app.state.runtime
        hdrs = _auth_headers(app, "map-tok-123")

        # Seed S1 cache where:
        # 1) Threat A has MSSP accountName shadowing siteName in legacy code -> must prefer agentRealtimeInfo.siteName
        # 2) Threat B has ONLY siteId="8801" (no siteName!) on host app01.omega-sec.org
        # 3) Threat C has siteId="8802" on unknown host (stays unmapped until auto-map/manual pin)
        s1_seed = [
            {
                "id": "th-mssp",
                "recordType": "threat",
                "accountName": "MSSP-Global",
                "agentRealtimeInfo": {
                    "siteId": "8800",
                    "siteName": "Tier1-CustomerA",
                    "agentComputerName": "ws01.customera.org",
                },
                "threatInfo": {"threatName": "AlertA", "confidenceLevel": "high", "createdAt": "2026-11-28T11:00:00Z"},
            },
            {
                "id": "th-es-corr",
                "recordType": "threat",
                "siteId": "8801",
                "siteName": "8801",
                "agentRealtimeInfo": {
                    "siteId": "8801",
                    "siteName": "8801",
                    "agentComputerName": "app01.omega-sec.org",
                },
                "threatInfo": {"threatName": "AlertB", "confidenceLevel": "high", "createdAt": "2026-11-28T11:05:00Z"},
            },
            {
                "id": "th-unmapped",
                "recordType": "threat",
                "siteId": "8802",
                "agentRealtimeInfo": {
                    "siteId": "8802",
                    "agentComputerName": "mystery-box",
                },
                "threatInfo": {"threatName": "AlertC", "confidenceLevel": "medium", "createdAt": "2026-11-28T11:10:00Z"},
            },
        ]
        runtime.alert_cache.put(CACHE_SOURCE_S1, s1_seed, timeframe="last_24h")

        # Seed ES finding correlating app01.omega-sec.org -> tenant OMEGA
        es_seed = [
            {
                "event_id": "es-omega-1",
                "tenant_id": "OMEGA",
                "rule_name": "Brute Force",
                "dest": "app01.omega-sec.org",
                "urgency": "high",
                "_time": "2026-11-28T11:02:00Z",
            }
        ]
        runtime.alert_cache.put(CACHE_SOURCE_ES, es_seed, timeframe="last_24h")

        # Re-enrich cached S1 after ES arrives (mirrors _preload_single_source ES hook)
        ref = runtime.s1_site_resolver.refresh_cached_s1_items(es_items=es_seed, persist=True)
        assert ref["cache_updated"] is True

        # Check /api/queue reflects accountName priority fix + ES correlation + unmapped_s1_sites
        q_res = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue",
                query_string="sources=sentinelone&timeframe=24h",
                headers=hdrs,
            )
        )
        assert q_res.status == 200
        q_data = q_res.json()
        assert q_data["ok"] is True
        rows_by_nid = {r["native_id"]: r for r in q_data["items"]}
        assert rows_by_nid["th-mssp"]["tenant"] == "Tier1-CustomerA"
        assert rows_by_nid["th-mssp"]["tenant"] != "MSSP-Global"
        assert rows_by_nid["th-es-corr"]["tenant"] == "OMEGA"
        assert rows_by_nid["th-es-corr"]["site_mapping"]["source"] == "splunk_es_host"
        assert len(q_data["unmapped_s1_sites"]) == 1
        assert q_data["unmapped_s1_sites"][0]["site_id"] == "8802"

        # Check /api/queue/detail includes Tenant, Site Name, Site ID, Site Mapping
        det_res = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue/detail",
                query_string=f"event_key={rows_by_nid['th-es-corr']['event_key']}",
                headers=hdrs,
            )
        )
        assert det_res.status == 200
        det_data = det_res.json()
        ov_sec = next(s for s in det_data["sections"] if s.get("id") == "s1_overview")
        kv = {r["label"]: r["value"] for r in ov_sec["rows"]}
        assert kv["Tenant"] == "OMEGA"
        assert kv["Site ID"] == "8801"
        assert "splunk_es_host" in kv["Site Mapping"]

        # GET /api/sentinelone/site-mappings succeeds for Tier 1 analyst
        get_map = asyncio.run(
            _call_asgi(app, "GET", "/api/sentinelone/site-mappings", headers=hdrs)
        )
        assert get_map.status == 200
        gm_json = get_map.json()
        assert gm_json["ok"] is True
        assert any(m["site_id"] == "8801" for m in gm_json["mappings"])
        assert any(u["site_id"] == "8802" for u in gm_json["unmapped_sites"])

        # POST /api/sentinelone/site-mappings rejected (403) before Tier2/Admin unlock
        deny_post = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/sentinelone/site-mappings",
                headers=hdrs,
                json_body={"site_id": "8802", "site_name": "Tier2-Zeta-Sec", "tenant_id": "ZETA"},
            )
        )
        assert deny_post.status == 403

        deny_del = asyncio.run(
            _call_asgi(
                app,
                "DELETE",
                "/api/sentinelone/site-mappings",
                query_string="site_id=8801",
                headers=hdrs,
            )
        )
        assert deny_del.status == 403

        # Unlock Tier 2 on active session -> POST succeeds and updates queue immediately
        sess = runtime.auth_manager.get_session_from_cookie_header(hdrs["Cookie"])
        assert sess is not None
        assert runtime.auth_manager.set_session_tier2_unlocked(sess.session_id, True) is True

        ok_post = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/sentinelone/site-mappings",
                headers=hdrs,
                json_body={
                    "site_id": "8802",
                    "site_name": "Tier2-Zeta-Sec",
                    "tenant_id": "ZETA",
                    "note": "Verified in CRM",
                },
            )
        )
        assert ok_post.status == 200
        ok_post_json = ok_post.json()
        assert ok_post_json["mapping"]["locked"] is True
        assert ok_post_json["mapping"]["tenant_id"] == "ZETA"

        # Queue now shows ZETA and zero unmapped S1 sites
        q2 = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue",
                query_string="sources=sentinelone&timeframe=24h",
                headers=hdrs,
            )
        ).json()
        rows2 = {r["native_id"]: r for r in q2["items"]}
        assert rows2["th-unmapped"]["tenant"] == "ZETA"
        assert rows2["th-unmapped"]["site_name"] == "Tier2-Zeta-Sec"
        assert q2["unmapped_s1_sites"] == []

        # POST /api/sentinelone/site-mappings/auto-map returns sweep report
        sweep_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/sentinelone/site-mappings/auto-map",
                headers=hdrs,
                json_body={"allow_live_api": False},
            )
        )
        assert sweep_res.status == 200
        sweep_json = sweep_res.json()
        assert sweep_json["ok"] is True
        assert sweep_json["total_mappings"] >= 2

        # DELETE removes manual override cleanly
        del_res = asyncio.run(
            _call_asgi(
                app,
                "DELETE",
                "/api/sentinelone/site-mappings",
                query_string="site_id=8802",
                headers=hdrs,
            )
        )
        assert del_res.status == 200
        assert del_res.json()["deleted"] is True
    finally:
        app.state.runtime.cleanup()
