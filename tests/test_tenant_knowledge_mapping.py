"""Tests for per-tenant knowledge mapping, pure factual synthesis, non-alert review staging, and cross-tenant isolation."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from soclens.agent.audit import AuditLogStore
from soclens.agent.learning import SOCLearningManager
from soclens.agent.policy import AIPolicyConfig, AIPolicyStore
from soclens.knowledge import (
    resolve_tenant_binding,
    strip_speculative_recommendations,
    synthesize_chat_turn_lesson,
    synthesize_takeaway_lesson,
)
from soclens.storage_repos import DatabaseConfig, StorageManager
from soclens.web import create_app


async def _call_asgi(
    app: Any,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: Any = None,
) -> tuple[int, dict[str, Any]]:
    req_headers: list[tuple[bytes, bytes]] = []
    has_host = False
    for k, v in (headers or {}).items():
        if k.lower() == "host":
            has_host = True
        req_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    if not has_host:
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
        "query_string": b"",
        "root_path": "",
        "headers": req_headers,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8765),
    }
    sent = False
    status_code = 500
    raw_headers: list[tuple[bytes, bytes]] = []
    chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(msg: dict[str, Any]) -> None:
        nonlocal status_code, raw_headers
        if msg["type"] == "http.response.start":
            status_code = int(msg["status"])
            raw_headers = list(msg.get("headers") or [])
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    raw_body = b"".join(chunks).decode("utf-8")
    return status_code, (json.loads(raw_body) if raw_body else {}), raw_headers


def _auth_headers(app: Any, token: str) -> dict[str, str]:
    st, data, resp_headers = asyncio.run(
        _call_asgi(app, "POST", "/api/auth/exchange", json_body={"token": token})
    )
    assert st == 200 and data.get("ok") is True
    cookies = [
        v.decode("latin-1").split(";", 1)[0]
        for k, v in resp_headers
        if k.decode("latin-1").lower() == "set-cookie"
    ]
    return {
        "Host": "127.0.0.1:8765",
        "Origin": "http://127.0.0.1:8765",
        "Cookie": cookies[0],
        "X-SOCLens-Token": str(data["csrf_token"]),
    }


def _make_learning_manager(tmp_path: Path) -> tuple[StorageManager, AIPolicyStore, SOCLearningManager]:
    stor = StorageManager(DatabaseConfig(sqlite_path=tmp_path / "soclens.db"))
    stor.ensure_schema()
    policy_store = AIPolicyStore(tmp_path / "ai_policy.json")
    policy_store.save(
        AIPolicyConfig(
            learning_mode="auto",
            env_tenant_fields=("tenant", "customer", "client", "cust_id"),
        )
    )
    audit = AuditLogStore(storage=stor)
    lm = SOCLearningManager(
        storage=stor,
        policy_store=policy_store,
        audit_store=audit,
        workspace_dir=tmp_path,
    )
    return stor, policy_store, lm


def test_strip_speculative_recommendations_and_pure_factual_synthesis() -> None:
    raw = (
        "External IP addresses 185.220.101.19 and 203.0.113.45 demonstrated port fanout activity "
        "targeting perimeter gateways in index=1042_firewall daily across 00:00-23:00.\n"
        "Verification Check: Cross-reference external source IPs against approved external penetration testing "
        "authorization documentation. If unapproved, verify perimeter block action in firewall telemetry and check "
        "destination host logs for potential ingress attempts."
    )
    cleaned = strip_speculative_recommendations(raw)
    assert "185.220.101.19" in cleaned
    assert "index=1042_firewall" in cleaned
    assert "Verification Check" not in cleaned
    assert "If unapproved" not in cleaned

    # Playbooks keep explicit analyst steps when preserve_playbook=True
    assert "Verification Check" in strip_speculative_recommendations(raw, preserve_playbook=True)

    # Chat turn deterministic fallback should not inject "verify scope/tenant conditions"
    chat_lesson = synthesize_chat_turn_lesson(
        user_prompt="Remember that svc_backup runs Veeam backups on tenant=acme nightly at 02:00 UTC.",
        answer_markdown="Noted.",
        tenant_fields=["tenant"],
    )
    assert chat_lesson is not None
    assert "verify scope/tenant conditions" not in chat_lesson["content"].lower()
    assert chat_lesson["tenant_id"] == "acme"

    # Takeaway synthesis strips speculative verification blocks
    takeaway = synthesize_takeaway_lesson(
        event_key="splunk_es:evt1",
        answer_markdown=(
            "Host srv-app-01 for client=1042 runs Nessus vulnerability scans every Friday at 03:00 UTC. "
            "If unapproved, verify change ticket and block source."
        ),
        event_context="client=1042",
    )
    assert takeaway is not None
    assert "If unapproved" not in takeaway["content"]


def test_discovered_tenants_crud_and_entity_resolution(tmp_path: Path) -> None:
    stor, _pol, lm = _make_learning_manager(tmp_path)
    stor.upsert_discovered_tenant(
        tenant_id="1042",
        display_name="Client 1042",
        tenant_field="cust_id",
        aliases=["acme-fin"],
        indexes=["1042_firewall", "1042_windows"],
        hosts=["fw-edge-1042.local"],
        sources=["splunk:1042_firewall"],
    )
    stor.upsert_discovered_tenant(
        tenant_id="1042",
        indexes=["1042_linux"],
        s1_sites=["Site-1042"],
    )
    ten = stor.get_discovered_tenant("1042")
    assert ten is not None
    assert set(ten["indexes"]) == {"1042_firewall", "1042_windows", "1042_linux"}
    assert "Site-1042" in ten["s1_sites"]

    # Entity resolution via index prefix & alias
    known = stor.list_discovered_tenants()
    tid, _tf, scope = resolve_tenant_binding(
        text="External IPs 203.0.113.45 seen in index=1042_firewall daily 00:00-23:00.",
        known_tenants=known,
    )
    assert tid == "1042"
    assert scope == "tenant"

    # Manual learn auto-resolves tenant from text & persists tenant columns
    entry = lm.submit_manual_learn(
        title="Perimeter Port Fanout",
        content="External IP 203.0.113.45 seen scanning index=1042_firewall daily.",
        category="environment_fact",
        tags=["firewall", "fanout"],
    )
    assert entry.tenant_id == "1042"
    assert entry.tenant_scope == "tenant"


def test_non_alert_observation_staged_pending_for_analyst_review(tmp_path: Path) -> None:
    stor, _pol, lm = _make_learning_manager(tmp_path)

    class _FakeSplunk:
        def discover_index_sourcetype_map(self, **_kw: Any) -> dict[str, Any]:
            return {
                "indexes": [{"name": "1042_firewall", "total_event_count": 500, "datatype": "event"}],
                "index_sourcetype_map": {
                    "1042_firewall": [{"sourcetype": "pan:traffic", "count": 500, "fields": ["src", "dest_port", "cust_id"]}]
                },
                "errors": [],
            }

        def run_search(self, spl: str, **_kw: Any) -> dict[str, Any]:
            if 'by "cust_id"' in spl:
                return {"status": "success", "results": [{"cust_id": "1042", "sourcetypes": ["pan:traffic"]}]}
            if "dports >= 15" in spl:
                return {
                    "status": "success",
                    "results": [
                        {
                            "src": "203.0.113.88",
                            "dports": 45,
                            "dhosts": 12,
                            "cust_id": "1042",
                            "days": ["monday"],
                            "hours": ["03"],
                        }
                    ],
                }
            return {"status": "success", "results": []}

    report = lm.run_environment_scan(
        splunk_clients=[("sp1", "Primary Splunk", _FakeSplunk())],
        learning_mode="auto",
        include_s1=False,
        include_tickets=False,
        storage=stor,
    )
    assert report["indexes_discovered"] == 1
    entries = lm.list_entries(tenant_id="1042")
    scanner_entries = [e for e in entries if "203.0.113.88" in e.content]
    assert scanner_entries, "Expected scanner observation bound to tenant 1042"
    obs = scanner_entries[0]
    # Even in learning_mode='auto', non-alert observations must be staged as pending for analyst review
    assert obs.status == "pending"
    assert "non_alert_observation" in obs.tags
    assert "needs_review" in obs.tags
    assert "Verification Check" not in obs.content
    assert "If unapproved" not in obs.content


def test_reconcile_tenant_knowledge_and_cross_tenant_isolation(tmp_path: Path) -> None:
    stor, _pol, lm = _make_learning_manager(tmp_path)
    stor.upsert_discovered_tenant(
        tenant_id="tenant_a",
        display_name="Tenant Alpha",
        tenant_field="tenant",
        indexes=["alpha_fw"],
    )
    stor.upsert_discovered_tenant(
        tenant_id="tenant_b",
        display_name="Tenant Beta",
        tenant_field="tenant",
        indexes=["beta_fw"],
    )

    # Insert an unmapped entry mentioning alpha_fw and legacy speculation
    stor.upsert_learning(
        fingerprint="unmapped_alpha_fw",
        category="environment_fact",
        title="Alpha Firewall Scanner",
        content=(
            "IP 198.51.100.10 was observed in index=alpha_fw running Nessus scans. "
            "Verification Check: Cross-reference against approved schedule."
        ),
        source="passive_discovery",
        status="active",
        tenant_id="",
        tenant_scope="unmapped",
        tags=["nessus", "scanner"],
    )
    # Insert a global playbook
    stor.upsert_learning(
        fingerprint="global_pb_1",
        category="playbook",
        title="Global Phishing Triage",
        content="Check SPF/DKIM/DMARC headers and sender domain age for Nessus or email alerts.",
        source="base_seed",
        status="active",
        tenant_id="",
        tenant_scope="global",
        tags=["playbook", "nessus"],
    )
    # Insert a Tenant B entry with matching keyword
    lm.submit_manual_learn(
        title="Tenant Beta Nessus Scanner",
        content="IP 198.51.100.99 is the authorized Nessus scanner for tenant=tenant_b.",
        category="benign_tool",
        tenant_id="tenant_b",
        tags=["nessus", "tenant_b"],
    )

    rec = lm.reconcile_tenant_knowledge()
    assert rec["ok"] is True
    assert rec["updated"] >= 1
    assert rec["mapped_to_tenant"] >= 2

    reconciled_alpha = stor.get_learning_by_fingerprint("unmapped_alpha_fw")
    assert reconciled_alpha is not None
    assert reconciled_alpha["tenant_id"] == "tenant_a"
    assert reconciled_alpha["tenant_scope"] == "tenant"
    assert "Verification Check" not in reconciled_alpha["content"]

    # Strict cross-tenant isolation: querying for tenant_a returns tenant_a + global, NEVER tenant_b
    hits_a = lm.match_relevant_entries("Nessus scanner", tenant_id="tenant_a", limit=10)
    hit_titles_a = {e.title for e in hits_a}
    assert "Alpha Firewall Scanner" in hit_titles_a
    assert "Global Phishing Triage" in hit_titles_a
    assert "Tenant Beta Nessus Scanner" not in hit_titles_a

    # Frozen snapshot without tenant_id excludes unpinned tenant-specific entries
    snap_global = lm.build_frozen_snapshot(max_chars=2500)
    assert "Global Phishing Triage" in snap_global
    assert "Tenant Beta Nessus Scanner" not in snap_global

    # Frozen snapshot scoped to tenant_a includes tenant_a + global, excludes tenant_b
    snap_a = lm.build_frozen_snapshot(max_chars=2500, tenant_id="tenant_a")
    assert "Alpha Firewall Scanner" in snap_a
    assert "Tenant Beta Nessus Scanner" not in snap_a


def test_web_api_tenant_knowledge_overview_reconcile_and_detail(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("SOCLENS_CONFIG_DIR", str(tmp_path / "cfg"))
    app = create_app(
        workspace_dir=tmp_path,
        admin_enabled=True,
        bootstrap_token="tok-tenant-test",
    )
    runtime = app.state.runtime

    # Seed tenant + entries
    runtime.storage.upsert_discovered_tenant(
        tenant_id="1042",
        display_name="Client 1042",
        tenant_field="cust_id",
        indexes=["1042_fw"],
    )
    runtime.storage.upsert_learning(
        fingerprint="unm_1042",
        category="environment_fact",
        title="1042 Edge Gateway",
        content="Gateway 198.51.100.5 observed in index=1042_fw. Verification Check: Verify gateway.",
        source="passive_discovery",
        status="active",
        tenant_id="",
        tenant_scope="unmapped",
    )

    headers = _auth_headers(app, "tok-tenant-test")
    ov_status, ov_data, _ = asyncio.run(_call_asgi(app, "GET", "/api/knowledge/tenants/overview", headers=headers))
    assert ov_status == 200
    assert ov_data["ok"] is True
    assert ov_data["summary"]["discovered_tenants_count"] >= 1
    assert ov_data["summary"]["unmapped_entries"] >= 1

    rec_status, rec_data, _ = asyncio.run(_call_asgi(app, "POST", "/api/knowledge/tenants/reconcile", headers=headers, json_body={}))
    assert rec_status == 200
    assert rec_data["ok"] is True
    assert rec_data["mapped_to_tenant"] >= 1

    det_status, det_data, _ = asyncio.run(_call_asgi(app, "GET", "/api/knowledge/tenants/1042", headers=headers))
    assert det_status == 200
    assert det_data["ok"] is True
    assert det_data["tenant"]["tenant_id"] == "1042"
    assert det_data["count"] >= 1
    assert "Verification Check" not in det_data["entries"][0]["content"]

    st_status, st_data, _ = asyncio.run(_call_asgi(app, "GET", "/api/status", headers=headers))
    assert st_status == 200
    assert "knowledge_overview" in st_data
    assert st_data["knowledge_overview"]["discovered_tenants_count"] >= 1


def test_ai_kill_switch_aborts_inflight_env_scan_and_reset_all_knowledge(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("SOCLENS_CONFIG_DIR", str(tmp_path / "cfg"))
    stor, _pol, lm = _make_learning_manager(tmp_path)

    # 1. Cooperative cancel_check immediately aborts SplunkEnvironmentScanner.scan()
    killed = {"flag": False}

    class _SlowSplunk:
        def discover_index_sourcetype_map(self, **_kw: Any) -> dict[str, Any]:
            killed["flag"] = True  # Engage kill switch mid-scan
            return {
                "indexes": [{"name": "1042_firewall", "total_event_count": 100, "datatype": "event"}],
                "index_sourcetype_map": {
                    "1042_firewall": [{"sourcetype": "pan:traffic", "count": 100, "fields": ["src", "cust_id"]}]
                },
                "errors": [],
            }

        def run_search(self, _spl: str, **_kw: Any) -> dict[str, Any]:
            raise AssertionError("run_search should not execute after cancel_check becomes True")

    report = lm.run_environment_scan(
        splunk_clients=[("sp1", "Primary Splunk", _SlowSplunk())],
        include_s1=False,
        include_tickets=False,
        storage=stor,
        cancel_check=lambda: killed["flag"],
    )
    assert report.get("cancelled") is True
    assert report.get("status") == "cancelled"
    assert lm.list_entries(limit=50) == []

    # 2. Web API: kill switch blocks /api/knowledge/draft with 409, and /api/knowledge/reset wipes DB + env map
    app = create_app(
        workspace_dir=tmp_path / "web",
        admin_enabled=True,
        bootstrap_token="tok-ks-reset",
    )
    runtime = app.state.runtime
    runtime.storage.upsert_discovered_tenant(tenant_id="1042", display_name="Client 1042", tenant_field="cust_id")
    runtime.learning_manager.submit_manual_learn(
        title="1042 Baseline",
        content="Host fw-1042 observed on cust_id=1042.",
        tenant_id="1042",
    )
    headers = _auth_headers(app, "tok-ks-reset")

    runtime.set_ai_kill_switch(True)
    draft_st, draft_body, _ = asyncio.run(
        _call_asgi(app, "POST", "/api/knowledge/draft", headers=headers, json_body={"note": "test"})
    )
    assert draft_st == 409
    assert draft_body["ok"] is False

    reset_st, reset_body, _ = asyncio.run(
        _call_asgi(app, "POST", "/api/knowledge/reset", headers=headers, json_body={})
    )
    assert reset_st == 200
    assert reset_body["ok"] is True
    assert reset_body["cleared"]["soc_learnings"] >= 1
    assert reset_body["cleared"]["discovered_tenants"] >= 1

    # Overview remains completely empty after reset (no auto-repopulation)
    ov_st, ov_body, _ = asyncio.run(_call_asgi(app, "GET", "/api/knowledge/tenants/overview", headers=headers))
    assert ov_st == 200
    assert ov_body["summary"]["total_entries"] == 0
    assert ov_body["summary"]["discovered_tenants_count"] == 0


def test_learning_mode_autolearn_and_scan_locked_behind_admin(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("SOCLENS_CONFIG_DIR", str(tmp_path / "cfg"))
    app = create_app(
        workspace_dir=tmp_path / "non_admin_web",
        admin_enabled=False,
        bootstrap_token="tok-non-admin",
    )
    headers = _auth_headers(app, "tok-non-admin")

    # Changing learning_mode, auto-learn toggles, or env_tenant_fields requires Admin mode
    for payload in (
        {"learning_mode": "auto"},
        {"auto_splunk_learning_enabled": True},
        {"auto_s1_learning_enabled": True},
        {"auto_env_discovery_enabled": True},
        {"env_tenant_fields": ["custom_fi"]},
    ):
        st, body, _ = asyncio.run(_call_asgi(app, "POST", "/api/ai/policy", headers=headers, json_body=payload))
        assert st == 403, f"Expected 403 for {payload}, got {st}: {body}"

    # POST /api/knowledge/discover-env and /reconcile require Admin mode, while GET remains readable
    get_st, _get_body, _ = asyncio.run(_call_asgi(app, "GET", "/api/knowledge/discover-env", headers=headers))
    assert get_st == 200
    post_scan_st, _, _ = asyncio.run(_call_asgi(app, "POST", "/api/knowledge/discover-env", headers=headers, json_body={}))
    assert post_scan_st == 403
    rec_st, _, _ = asyncio.run(_call_asgi(app, "POST", "/api/knowledge/tenants/reconcile", headers=headers, json_body={}))
    assert rec_st == 403
