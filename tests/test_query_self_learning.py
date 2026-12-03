"""Tests for Slice D: Windowed Slicer, Query Telemetry, Dual-Path Query Curator (incl. Copilot), & Routes."""

from __future__ import annotations

import json
from typing import Any

from starlette.testclient import TestClient

from soclens.agent.learning.manager import SOCLearningManager
from soclens.agent.learning.query_curator import (
    QueryCurator,
    spawn_ephemeral_reflection_client,
)
from soclens.agent.learning.query_telemetry import record_tool_query_telemetry
from soclens.agent.tools.builtin_local_db import register_local_db_tools
from soclens.agent.tools.registry import ReadOnlyToolRegistry
from soclens.connectors.splunk.windowed_slicer import run_windowed_splunk_search
from soclens.storage_repos import DatabaseConfig, StorageManager
from soclens.web import create_app
from soclens.web.security import CSRF_HEADER_NAME


class _FakeSplunkClient:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.cancelled: list[str] = []

    def run_search(
        self,
        spl: str,
        *,
        earliest: str = "-24h",
        latest: str = "now",
        count: int = 100,
        **_kwargs: Any,
    ) -> dict[str, Any]:
        self.calls.append(
            {"spl": spl, "earliest": earliest, "latest": latest, "count": count}
        )
        return {
            "status": "success",
            "sid": f"sid-{len(self.calls)}",
            "results": [{"_raw": f"event from {earliest}", "host": "web-01"}],
            "scan_count": 10,
            "event_count": 1,
        }

    def cancel_search_job(self, sid: str) -> None:
        self.cancelled.append(sid)


class _FakeCopilotClient:
    def __init__(self, conversation_id: str = "conv-analyst-active") -> None:
        self.provider = "copilot_studio"
        self.is_copilot_provider = True
        self.conversation_id = conversation_id
        self.prompts_received: list[str] = []
        self.closed = False

    def clone_ephemeral(self) -> _FakeCopilotClient:
        return _FakeCopilotClient(conversation_id="")

    def chat(self, messages: list[dict[str, Any]], **_kwargs: Any) -> dict[str, Any]:
        self.prompts_received.append(str(messages[-1].get("content") or ""))
        payload = {
            "connector": "splunk",
            "target_scope": "index=wineventlog",
            "title": "Use tstats on Authentication datamodel",
            "before_query": "index=wineventlog EventCode=4625 | stats count by src_ip",
            "after_query": "| tstats summariesonly=t count from datamodel=Authentication where Authentication.action=failure by Authentication.src",
            "rationale": "Avoids raw event scan timeouts over 24h windows.",
            "recommended_slice_seconds": 3600,
        }
        return {"content": json.dumps(payload)}

    def close(self) -> None:
        self.closed = True


def test_windowed_splunk_slicer_and_kill_switch() -> None:
    client = _FakeSplunkClient()
    res = run_windowed_splunk_search(
        client,
        "index=main | head 10",
        earliest="-1h",
        latest="now",
        count=50,
        slice_seconds=1800,
        max_slices=10,
        max_concurrency=2,
    )
    assert res["ok"] is True
    assert res["slice_count"] == 2
    assert len(res["results"]) == 2

    # Stop on first results
    client2 = _FakeSplunkClient()
    res2 = run_windowed_splunk_search(
        client2,
        "index=main | head 10",
        earliest="-2h",
        latest="now",
        count=50,
        slice_seconds=1800,
        max_slices=10,
        max_concurrency=1,
        stop_on_first_results=1,
    )
    assert len(client2.calls) == 1
    assert len(res2["results"]) == 1

    # Kill switch aborts immediately
    client3 = _FakeSplunkClient()
    res3 = run_windowed_splunk_search(
        client3,
        "index=main",
        earliest="-1h",
        latest="now",
        slice_seconds=1800,
        is_killed_fn=lambda: True,
    )
    assert res3["ok"] is False
    assert "kill" in str(res3.get("error") or "").lower() or "cancel" in str(res3.get("error") or "").lower()


def test_in_loop_propose_strategy_and_ephemeral_copilot_curator(tmp_path: Any) -> None:
    db_path = tmp_path / "query_learn.db"
    stor = StorageManager(DatabaseConfig(backend="sqlite", sqlite_path=db_path))
    stor._ensure_ready()
    try:
        lm = SOCLearningManager(stor)
        # 1. Telemetry recording & scorecard
        record_tool_query_telemetry(
            stor,
            run_id="run-1",
            event_key="evt-1",
            tool_name="splunk_search",
            tool_args={"spl": "index=wineventlog tenant=acme_fin EventCode=4625 | stats count by src_ip"},
            tool_output={"status": "error", "error": "Search timeout after 60s"},
            duration_ms=60000.0,
            tenant_fields=["tenant"],
        )
        sc = stor.get_query_scorecard(tenant_id="acme_fin")
        assert sc["total_executions"] == 1
        assert sc["scorecards"][0]["connector"] == "splunk"
        assert sc["scorecards"][0]["timeout_pct"] == 100.0

        # 2. In-loop tool local_propose_query_strategy
        reg = ReadOnlyToolRegistry()
        register_local_db_tools(
            reg,
            get_storage=lambda: stor,
            get_learning_manager=lambda: lm,
        )
        prop_spec = reg.get_tool("local_propose_query_strategy")
        assert prop_spec is not None
        prop = prop_spec.handler(
            {
                "connector": "splunk",
                "target_scope": "splunk:WinEventLog:Security",
                "title": "Narrow earliest window to 4h",
                "before_query": "index=wineventlog EventCode=4625",
                "after_query": "index=wineventlog EventCode=4625 earliest=-4h | stats count by src_ip",
                "rationale": "Avoid 24h timeout.",
                "recommended_slice_seconds": 3600,
                "tenant_id": "acme_fin",
            }
        )
        assert prop["ok"] is True
        assert prop["status"] == "pending"

        # Verify locked strategies cannot be overwritten by AI
        stor.upsert_learning(
            entry_id=prop["entry"]["id"],
            fingerprint=prop["entry"]["fingerprint"],
            category="query_strategy",
            title=prop["entry"]["title"],
            content=prop["entry"]["content"],
            locked=True,
        )
        blocked_prop = prop_spec.handler(
            {
                "connector": "splunk",
                "target_scope": "splunk:WinEventLog:Security",
                "title": "Attempted overwrite",
                "before_query": "index=wineventlog EventCode=4625",
                "after_query": "index=wineventlog EventCode=4625 earliest=-1h",
                "rationale": "Should be blocked by lock.",
            }
        )
        assert blocked_prop["ok"] is False
        assert blocked_prop["blocked"] is True

        # 3. Ephemeral Copilot Direct Line Curator (must NOT mutate active conversation)
        active_cp = _FakeCopilotClient(conversation_id="conv-analyst-active")
        eph, owns = spawn_ephemeral_reflection_client(active_cp)
        assert owns is True
        assert eph is not active_cp
        assert eph.conversation_id == ""

        curator = QueryCurator(stor, learning_manager=lm)
        cur_res = curator.curate_from_telemetry(
            llm_client=active_cp,
            learning_mode="auto",
            tenant_id="acme_fin",
        )
        assert len(cur_res) == 1
        assert cur_res[0]["category"] == "query_strategy"
        assert cur_res[0]["title"] == "Use tstats on Authentication datamodel"
        assert active_cp.prompts_received == []
    finally:
        stor.dispose()


def test_query_optimization_routes_and_sandbox_security(tmp_path: Any) -> None:
    app = create_app(workspace_dir=tmp_path, bootstrap_token="qopt-tok-123456", bound_port=8765)
    try:
        with TestClient(app, base_url="http://127.0.0.1:8765") as client:
            ex = client.post("/api/auth/exchange", json={"token": "qopt-tok-123456"})
            assert ex.status_code == 200
            csrf = ex.json()["csrf_token"]
            hdrs = {
                "Origin": "http://127.0.0.1:8765",
                CSRF_HEADER_NAME: csrf,
            }
            # Scorecard & telemetry GETs
            r_sc = client.get("/api/knowledge/query-scorecard")
            assert r_sc.status_code == 200
            assert r_sc.json()["ok"] is True

            r_tel = client.get("/api/knowledge/query-telemetry")
            assert r_tel.status_code == 200
            assert r_tel.json()["ok"] is True

            # Benchmark sandbox rejects mutating SPL commands
            r_bad_spl = client.post(
                "/api/knowledge/query-benchmark",
                json={"spl": "index=main | delete"},
                headers=hdrs,
            )
            assert r_bad_spl.status_code == 400
            assert "read-only" in r_bad_spl.json()["error"].lower()

            # Optimize requires Admin or Tier-2
            r_opt_denied = client.post(
                "/api/knowledge/query-optimize",
                json={},
                headers=hdrs,
            )
            assert r_opt_denied.status_code == 403

            # Lock strategy requires Admin or Tier-2
            r_lock_denied = client.post(
                "/api/knowledge/query-strategies/missing-id/lock",
                json={"locked": True},
                headers=hdrs,
            )
            assert r_lock_denied.status_code == 403
    finally:
        app.state.runtime.cleanup()
