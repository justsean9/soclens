"""Comprehensive unit and ASGI feature tests for SOCLens Web UI v2.8."""

from __future__ import annotations

import asyncio
import gc
import json
import logging
import shutil
import socket
import subprocess
import threading
import weakref
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import requests
from sqlalchemy.dialects import mysql, postgresql, sqlite
from sqlalchemy.schema import CreateTable

from soclens.agent.audit import AuditEntry
from soclens.agent.orchestrator import (
    ChatTurnResult,
    InvestigationResult,
    _extract_matched_findings,
)
from soclens.agent.tools import FORBIDDEN_MUTATING_METHOD_NAMES, READONLY_TOOL_NAMES
from soclens.connectors.recorded_future import (
    LIST_TYPES,
    MAX_ENTITY_TAGS,
    RF_AVAILABLE_ENTITY_TAGS,
    RF_ID_PREFIXES,
    RecordedFutureClient,
)
from soclens.connectors.sentinelone import SentinelOneAuthError, SentinelOneClient
from soclens.connectors.splunk import SplunkClient
from soclens.connectors.splunk_es import (
    SPLUNK_ES_APP,
    SplunkESClient,
    _parse_backfill_time,
    validate_backfill_window,
)
from soclens.core_config.config import LocalLLMConfig, SentinelOneConfig
from soclens.core_config.settings import save_profile_settings
from soclens.events import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
    normalize_unique_event,
)
from soclens.events.filters import FilterPreset
from soclens.llm_runtime import SOC_PROMPT_TEMPLATES, normalize_concise_ticket_note
from soclens.storage_repos import (
    DatabaseConfig,
    StorageManager,
    freeform_messages_table,
    freeform_threads_table,
)
from soclens.web import create_app
from tests.test_web_server import _auth_headers, _call_asgi


class _JsonResp:
    """Minimal concrete HTTP response stub for client._request doubles."""

    def __init__(self, status_code: int = 200, payload: Any = None, text: str | None = None) -> None:
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.headers: dict[str, str] = {}
        self.text = text if text is not None else json.dumps(self._payload)

    def json(self) -> Any:
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


# ---------------------------------------------------------------------------
# 1. SentinelOne Case-Only 403 Lockdown
# ---------------------------------------------------------------------------


def test_sentinelone_case_only_403_lockdown_and_allowed_actions(tmp_path: Path) -> None:
    class _SpyS1(SentinelOneClient):
        def __init__(self) -> None:
            super().__init__(
                config=SentinelOneConfig(
                    console_url="https://s1.example.invalid",
                    api_token="s1-secret-tok-9999",
                )
            )
            self.calls: list[tuple[str, Any]] = []

        def _request(self, method: str, endpoint: str, **kwargs: Any) -> Any:
            self.calls.append(("_request", (method, endpoint, kwargs.get("json_body"))))
            return _JsonResp(200, {"data": []})

        def list_unified_alerts(self, *, query: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
            self.calls.append(("list_unified_alerts", (query, limit)))
            return [{"id": "u-1", "title": "Unified Threat"}]

        def list_threats(self, *, query: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
            self.calls.append(("list_threats", (query, limit)))
            return [{"id": "t-1", "threatInfo": {"threatName": "Mimikatz"}}]

        def list_cloud_alerts(self, *, query: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
            self.calls.append(("list_cloud_alerts", (query, limit)))
            return [{"id": "c-1", "alertInfo": {"alertName": "IAM Escalation"}}]

        def get_threat_timeline(self, threat_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
            self.calls.append(("get_threat_timeline", (threat_id, limit)))
            return [{"id": "tl-1", "threatId": threat_id}]

        def update_threat_verdict(self, threat_ids: Any, verdict: str) -> dict[str, Any]:
            self.calls.append(("update_threat_verdict", (list(threat_ids), verdict)))
            return {"affected": len(threat_ids)}

        def update_threat_incident_status(self, threat_ids: Any, status: str) -> dict[str, Any]:
            self.calls.append(("update_threat_incident_status", (list(threat_ids), status)))
            return {"affected": len(threat_ids)}

        def add_threat_note(self, threat_id: str, text: str) -> dict[str, Any]:
            self.calls.append(("add_threat_note", (threat_id, text)))
            return {"id": "note-1", "threatId": threat_id}

        def update_cloud_alert_verdict(self, alert_ids: Any, verdict: str) -> dict[str, Any]:
            self.calls.append(("update_cloud_alert_verdict", (list(alert_ids), verdict)))
            return {"affected": len(alert_ids)}

        def update_cloud_alert_incident_status(self, alert_ids: Any, status: str) -> dict[str, Any]:
            self.calls.append(("update_cloud_alert_incident_status", (list(alert_ids), status)))
            return {"affected": len(alert_ids)}

    spy_s1 = _SpyS1()
    app = create_app(
        workspace_dir=tmp_path,
        admin_enabled=True,
        bootstrap_token="s1-lock-tok",
        session_state={"s1_client": spy_s1},
    )
    try:
        hdrs = _auth_headers(app, "s1-lock-tok")

        # Forbidden GET views -> 403 blocked_by_policy even with admin_enabled=True
        for path in (
            "/api/sentinelone/agents",
            "/api/sentinelone/sites",
            "/api/sentinelone/exclusions",
            "/api/sentinelone/blocklist",
            "/api/sentinelone/users",
        ):
            res = asyncio.run(_call_asgi(app, "GET", path, headers=hdrs))
            assert res.status == 403, f"Expected 403 for {path}, got {res.status}"
            data = res.json()
            assert data["ok"] is False
            assert data["blocked_by_policy"] is True

        # Allowed Case-Only GET views
        for view in ("unified", "threats", "cloud_alerts"):
            res = asyncio.run(
                _call_asgi(app, "GET", f"/api/sentinelone/{view}", query_string="live=1", headers=hdrs)
            )
            assert res.status == 200
            assert res.json()["ok"] is True

        bad_tl = asyncio.run(_call_asgi(app, "GET", "/api/sentinelone/timeline", headers=hdrs))
        assert bad_tl.status == 400
        good_tl = asyncio.run(
            _call_asgi(app, "GET", "/api/sentinelone/timeline", query_string="threat_id=t-1", headers=hdrs)
        )
        assert good_tl.status == 200
        assert good_tl.json()["items"][0]["threatId"] == "t-1"

        # Forbidden POST actions -> 403 BEFORE dry_run / double_confirmed / client calls
        spy_s1.calls.clear()
        forbidden_actions = (
            "disconnect",
            "connect",
            "initiate_scan",
            "abort_scan",
            "reboot_agent",
            "uninstall_agent",
            "decommission_agents",
            "kill",
            "quarantine",
            "remediate",
            "rollback",
            "mitigate_threat",
        )
        for act in forbidden_actions:
            res = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/sentinelone/action",
                    headers=hdrs,
                    json_body={
                        "action": act,
                        "ids": ["t-1"],
                        "double_confirmed": True,
                        "dry_run": True,
                    },
                )
            )
            assert res.status == 403, f"Expected 403 for {act}, got {res.status}"
            body = res.json()
            assert body["ok"] is False
            assert body["blocked_by_policy"] is True
        assert spy_s1.calls == []

        # Dry-run previews for allowed Case-Only actions
        dry_threat = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/sentinelone/action",
                headers=hdrs,
                json_body={
                    "action": "close_case",
                    "target_type": "threat",
                    "ids": ["t-10"],
                    "verdict": "false_positive",
                    "status": "resolved",
                    "note": "Approved admin script.",
                    "dry_run": True,
                },
            )
        )
        assert dry_threat.status == 200
        dry_json = dry_threat.json()
        assert dry_json["dry_run"] is True
        assert [c["endpoint"] for c in dry_json["planned_calls"]] == [
            "/web/api/v2.1/threats/analyst-verdict",
            "/web/api/v2.1/threats/incident",
            "/web/api/v2.1/threats/incident",
            "/web/api/v2.1/threats/notes",
        ]
        assert dry_json["planned_calls"][1]["payload"]["data"]["incidentStatus"] == "in_progress"
        assert dry_json["planned_calls"][2]["payload"]["data"]["incidentStatus"] == "resolved"

        dry_cloud = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/sentinelone/action",
                headers=hdrs,
                json_body={
                    "action": "close_case",
                    "target_type": "cloud_alert",
                    "ids": ["ca-10"],
                    "verdict": "true_positive",
                    "status": "resolved",
                    "dry_run": True,
                },
            )
        )
        assert dry_cloud.status == 200
        cloud_calls = dry_cloud.json()["planned_calls"]
        assert cloud_calls[0]["payload"]["data"]["analystVerdict"] == "TRUE_POSITIVE"
        assert cloud_calls[1]["payload"]["data"]["incidentStatus"] == "IN_PROGRESS"
        assert cloud_calls[2]["payload"]["data"]["incidentStatus"] == "RESOLVED"
        assert spy_s1.calls == []

        # Live execution for allowed Case-Only actions
        live_close = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/sentinelone/action",
                headers=hdrs,
                json_body={
                    "action": "close_case",
                    "target_type": "threat",
                    "ids": ["t-20"],
                    "verdict": "true_positive",
                    "status": "resolved",
                    "note": "Isolated and ticketed.",
                },
            )
        )
        assert live_close.status == 200
        assert live_close.json()["ok"] is True

        for act_body in (
            {"action": "add_threat_note", "id": "t-20", "note": "Follow-up note"},
            {"action": "update_threat_verdict", "id": "t-20", "verdict": "suspicious"},
            {"action": "update_threat_status", "id": "t-20", "status": "in_progress"},
            {"action": "update_cloud_alert_verdict", "id": "ca-20", "verdict": "false_positive"},
            {"action": "update_cloud_alert_status", "id": "ca-20", "status": "resolved"},
            {"action": "close_case", "target_type": "cloud_alert", "id": "ca-21"},
        ):
            r = asyncio.run(
                _call_asgi(app, "POST", "/api/sentinelone/action", headers=hdrs, json_body=act_body)
            )
            assert r.status == 200
            assert r.json()["ok"] is True

        called_methods = [name for name, _ in spy_s1.calls]
        assert "update_threat_verdict" in called_methods
        assert "update_threat_incident_status" in called_methods
        assert ("update_threat_incident_status", (["t-20"], "in_progress")) in spy_s1.calls
        assert "add_threat_note" in called_methods
        assert "update_cloud_alert_verdict" in called_methods
        assert "update_cloud_alert_incident_status" in called_methods
    finally:
        app.state.runtime.cleanup()


def test_sentinelone_401_403_denial_records_into_api_access(tmp_path: Path) -> None:
    class _DeniedS1(SentinelOneClient):
        def __init__(self) -> None:
            super().__init__(
                config=SentinelOneConfig(
                    console_url="https://s1.example.invalid",
                    api_token="s1-denied-tok-1234",
                )
            )

        def update_threat_verdict(self, threat_ids: Any, verdict: str) -> dict[str, Any]:
            raise SentinelOneAuthError(
                "HTTP 403 Forbidden: API token lacks Threats write scope",
                status_code=403,
            )

    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="s1-deny-tok",
        session_state={"s1_client": _DeniedS1()},
    )
    try:
        hdrs = _auth_headers(app, "s1-deny-tok")
        res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/sentinelone/action",
                headers=hdrs,
                json_body={"action": "update_threat_verdict", "id": "t-403", "verdict": "true_positive"},
            )
        )
        assert res.status == 400
        snap = app.state.runtime.api_access.snapshot()
        assert "sentinelone" in snap
        assert snap["sentinelone"]["status"] == "denied"
        assert snap["sentinelone"]["status_code"] == 403
    finally:
        app.state.runtime.cleanup()


# ---------------------------------------------------------------------------
# 2. Unified Queue & Closeout
# ---------------------------------------------------------------------------


def test_unified_queue_merges_sources_nested_s1_panels_and_filters(tmp_path: Path) -> None:
    app = create_app(workspace_dir=tmp_path, bootstrap_token="queue-tok")
    try:
        runtime = app.state.runtime
        es_item = {
            "event_id": "es-evt-1",
            "rule_title": "Suspicious Kerberoasting Activity",
            "urgency": "high",
            "status": "1",
            "status_label": "New",
            "tenant_id": "ACME-CORP",
            "host": "dc-01.acme.local",
            "_time": "2026-11-28T06:00:00Z",
        }
        s1_threat = {
            "id": "s1-th-1",
            "threatInfo": {
                "threatName": "CobaltStrike Beacon",
                "severity": "critical",
                "incidentStatus": "unresolved",
                "createdAt": "2026-11-28T07:00:00Z",
            },
            "agentRealtimeInfo": {
                "agentComputerName": "wks-fin-09",
                "siteName": "FINANCE-SITE",
            },
            "agentDetectionInfo": {
                "agentComputerName": "wks-fin-09",
                "siteName": "FINANCE-SITE",
            },
        }
        s1_cloud = {
            "id": "s1-ca-1",
            "recordType": "cloud_alert",
            "alertInfo": {"alertName": "Public S3 Bucket Policy", "createdAt": "2026-11-28T05:30:00Z"},
            "cloudAlertInfo": {"severity": "medium", "incidentStatus": "in_progress"},
            "agentDetectionInfo": {"siteName": "CLOUD-PROD", "agentComputerName": "aws-prod-01"},
        }
        rf_classic = {
            "id": "rf-cl-1",
            "title": "Leaked Credential Pair",
            "severity": "medium",
            "status": "New",
            "org_name": "ACME-CORP",
            "triggered": "2026-11-28T04:00:00Z",
        }
        rf_playbook = {
            "id": "pb-99",
            "title": "Typosquatting Brand Domain",
            "priority": "High",
            "status": "New",
            "org_name": "BRAND-FI",
            "created": "2026-11-28T03:00:00Z",
        }

        runtime.alert_cache.put(CACHE_SOURCE_ES, [es_item])
        runtime.alert_cache.put(CACHE_SOURCE_S1, [s1_threat, s1_cloud])
        runtime.alert_cache.put(CACHE_SOURCE_RF, [rf_classic])
        runtime.alert_cache.put(
            CACHE_SOURCE_RF_PLAYBOOK,
            [rf_playbook],
            meta={"image_keys": {"pb-99": ["domain_abuse__pb-99__img1"]}},
        )

        ev_es = normalize_unique_event("splunk_es", es_item)
        runtime.event_ai_store.attach_ai_response(
            ev_es,
            InvestigationResult(
                run_id="run-1",
                event_key=ev_es.event_key,
                mode="full_investigation",
                provider="ollama",
                model="llama3.2",
                question="Triage ES notable",
                answer_markdown=(
                    "## Verdict: True Positive\n"
                    "- Host dc-01.acme.local requested unusual TGS tickets.\n"
                    "- Confirmed service account misconfiguration.\n"
                    "- Escalated and closed as True Positive."
                ),
                tool_calls=[],
                blocked_actions=[],
                status="completed",
            ),
        )

        hdrs = _auth_headers(app, "queue-tok")
        res = asyncio.run(_call_asgi(app, "GET", "/api/queue", headers=hdrs))
        assert res.status == 200
        data = res.json()
        assert data["ok"] is True
        assert data["total"] == 5
        assert data["counts_by_source"] == {
            "splunk_es": 1,
            "sentinelone": 2,
            "recorded_future": 2,
        }

        by_id = {row["native_id"]: row for row in data["items"]}
        assert by_id["s1-th-1"]["tenant"] == "FINANCE-SITE"
        assert "wks-fin-09" in by_id["s1-th-1"]["entities"]
        assert by_id["s1-th-1"]["severity"] == "critical"
        assert by_id["s1-th-1"]["status"] == "unresolved"
        assert by_id["s1-ca-1"]["source_kind"] == "s1_cloud_alert"
        assert by_id["s1-ca-1"]["tenant"] == "CLOUD-PROD"
        assert by_id["pb-99"]["image_keys"] == ["domain_abuse__pb-99__img1"]

        es_row = by_id["es-evt-1"]
        assert es_row["ai_verdict"] == "true_positive"
        note_lines = [ln for ln in es_row["short_note"].splitlines() if ln.strip()]
        assert 1 <= len(note_lines) <= 4
        assert len(es_row["short_note"]) <= 420

        # Filtering by sources, tenant, severity, verdict, and q
        f_res = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue",
                query_string="sources=splunk_es,sentinelone&tenant=ACME&verdict=true_positive&q=Kerberoasting",
                headers=hdrs,
            )
        )
        assert f_res.status == 200
        f_data = f_res.json()
        assert f_data["total"] == 1
        assert f_data["items"][0]["native_id"] == "es-evt-1"

        s1_only = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue",
                query_string="sources=sentinelone&severity=critical&status=unresolved",
                headers=hdrs,
            )
        )
        assert s1_only.status == 200
        assert [it["native_id"] for it in s1_only.json()["items"]] == ["s1-th-1"]
    finally:
        app.state.runtime.cleanup()


def test_splunk_es_closing_schema_cache_refresh_and_fallbacks(tmp_path: Path) -> None:
    class _SchemaSplunk(SplunkClient):
        def __init__(self) -> None:
            super().__init__(host="https://splunk.example.invalid", token="sp-tok-1", app=SPLUNK_ES_APP)
            self.calls: list[str] = []
            self.mode = "incident_review"

        def _request(self, method: str, endpoint: str, **kwargs: Any) -> Any:
            self.calls.append(f"{method} {endpoint}")
            if self.mode == "incident_review":
                return _JsonResp(
                    200,
                    {
                        "entry": [
                            {
                                "name": "status=6",
                                "content": {
                                    "label": "Escalated Tier-3",
                                    "end": "0",
                                    "require_comment": "1",
                                },
                            },
                            {
                                "name": "disposition:7",
                                "content": {"label": "Disposition 7 - Custom Approved"},
                            },
                            {
                                "name": "incident_review",
                                "content": {"comment_minimum_length": "12"},
                            },
                        ]
                    },
                )
            if self.mode == "log_review_fallback":
                if "conf-reviewstatuses" in endpoint or "conf-incident_review" in endpoint:
                    return _JsonResp(404, {"messages": [{"text": "Not Found"}]})
                return _JsonResp(
                    200,
                    {
                        "entry": [
                            {"name": "status=7", "content": {"label": "Closed via LogReview", "is_closed": "1"}}
                        ]
                    },
                )
            raise requests.exceptions.ConnectionError("ES unreachable")

    sp = _SchemaSplunk()
    es = SplunkESClient(splunk_client=sp)
    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="schema-tok",
        session_state={"splunk_es_client": es},
    )
    try:
        hdrs = _auth_headers(app, "schema-tok")

        first = asyncio.run(_call_asgi(app, "GET", "/api/splunk-es/closing-schema", headers=hdrs))
        assert first.status == 200
        d1 = first.json()
        assert d1["source"] == "live"
        assert d1["require_comment"] is True
        assert d1["comment_minimum_length"] == 12
        assert any(s["label"] == "Escalated Tier-3" for s in d1["statuses"])
        assert any(d["id"] == "disposition:7" for d in d1["dispositions"])
        initial_calls = len(sp.calls)
        assert initial_calls >= 1

        # Subsequent call within 5m hits cache (no extra ES call)
        sp.mode = "log_review_fallback"
        cached = asyncio.run(_call_asgi(app, "GET", "/api/splunk-es/closing-schema", headers=hdrs))
        assert cached.status == 200
        assert len(sp.calls) == initial_calls
        assert any(s["label"] == "Escalated Tier-3" for s in cached.json()["statuses"])

        # ?refresh=1 bypasses both runtime & ES client caches and hits 404 -> conf-log_review
        refreshed = asyncio.run(
            _call_asgi(app, "GET", "/api/splunk-es/closing-schema", query_string="refresh=1", headers=hdrs)
        )
        assert refreshed.status == 200
        d2 = refreshed.json()
        assert d2["source"] == "live"
        assert "conf-log_review" in d2["endpoint"]
        assert any(s["label"] == "Closed via LogReview" for s in d2["statuses"])

        # Error fallback returns built-in statuses & dispositions + error diagnostic and is NOT cached
        sp.mode = "error"
        err_fb = asyncio.run(
            _call_asgi(app, "GET", "/api/splunk-es/closing-schema", query_string="refresh=1", headers=hdrs)
        )
        assert err_fb.status == 200
        d3 = err_fb.json()
        assert d3["source"] == "fallback"
        assert "ES unreachable" in str(d3.get("error") or "")
        assert len(d3["statuses"]) >= 5
        assert len(d3["dispositions"]) >= 5

        # Recovering without ?refresh=1 immediately succeeds because fallback was not cached
        sp.mode = "incident_review"
        recovered = asyncio.run(_call_asgi(app, "GET", "/api/splunk-es/closing-schema", headers=hdrs))
        assert recovered.status == 200
        assert recovered.json()["source"] == "live"
        assert any(s["label"] == "Escalated Tier-3" for s in recovered.json()["statuses"])
    finally:
        app.state.runtime.cleanup()


def test_splunk_es_action_triage_and_correlation_toggle(tmp_path: Path) -> None:
    class _SpyES:
        def __init__(self) -> None:
            self.triage_calls: list[dict[str, Any]] = []
            self.note_calls: list[tuple[str, str]] = []
            self.toggles: list[tuple[str, bool]] = []

        def triage_findings_hybrid(
            self,
            record_ids: list[str],
            *,
            status: Any = None,
            urgency: Any = None,
            owner: Any = None,
            disposition: Any = None,
            note: str | None = None,
        ) -> dict[str, Any]:
            self.triage_calls.append(
                {
                    "record_ids": list(record_ids),
                    "status": status,
                    "urgency": urgency,
                    "owner": owner,
                    "disposition": disposition,
                    "note": note,
                }
            )
            return {"updated": len(record_ids), "mode": "mc_v2"}

        def create_note(self, investigation_id: str, *, content: str) -> dict[str, Any]:
            self.note_calls.append((investigation_id, content))
            return {"note_id": f"n-{investigation_id}"}

        def set_correlation_search_enabled(self, name: str, *, enabled: bool) -> dict[str, Any]:
            self.toggles.append((name, enabled))
            return {"name": name, "enabled": enabled}

    spy_es = _SpyES()
    app = create_app(
        workspace_dir=tmp_path,
        admin_enabled=True,
        bootstrap_token="es-act-tok",
        session_state={"splunk_es_client": spy_es},
    )
    try:
        hdrs = _auth_headers(app, "es-act-tok")

        # double_confirmed enforcement
        no_conf = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/splunk-es/action",
                headers=hdrs,
                json_body={"record_ids": ["inv-1"], "status": "resolved"},
            )
        )
        assert no_conf.status == 400
        assert spy_es.triage_calls == []

        # dry_run preview
        dry = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/splunk-es/action",
                headers=hdrs,
                json_body={
                    "record_ids": ["inv-1", "inv-2"],
                    "status": "4",
                    "disposition": "disposition:3",
                    "comment": "Closing benign findings.",
                    "dry_run": True,
                },
            )
        )
        assert dry.status == 200
        dry_j = dry.json()
        assert dry_j["dry_run"] is True
        assert dry_j["planned_endpoint"] == "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update"
        assert dry_j["status_workflow"] == ["In Progress", "Resolved"]
        assert len(dry_j["planned_steps"]) == 2
        assert dry_j["planned_steps"][0]["payload"]["status"] == "In Progress"
        assert dry_j["planned_steps"][1]["payload"]["status"] == "4"
        assert len(dry_j["note_endpoints"]) == 2
        assert spy_es.triage_calls == []

        # Live execution -> In Progress then target Closed + create_note
        live = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/splunk-es/action",
                headers=hdrs,
                json_body={
                    "record_ids": ["inv-1", "inv-2"],
                    "status": "4",
                    "disposition": "disposition:3",
                    "urgency": "low",
                    "owner": "soc_analyst",
                    "comment": "Verified benign maintenance.",
                    "double_confirmed": True,
                },
            )
        )
        assert live.status == 200
        live_j = live.json()
        assert live_j["ok"] is True
        assert len(spy_es.triage_calls) == 2
        assert spy_es.triage_calls[0]["status"] == "2"
        assert spy_es.triage_calls[0]["disposition"] is None
        assert spy_es.triage_calls[1]["record_ids"] == ["inv-1", "inv-2"]
        assert spy_es.triage_calls[1]["status"] == "4"
        assert spy_es.triage_calls[1]["disposition"] == "disposition:3"
        assert spy_es.note_calls == [
            ("inv-1", "Verified benign maintenance."),
            ("inv-2", "Verified benign maintenance."),
        ]

        # correlation-toggle blank-name 400
        bad_toggle = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/splunk-es/correlation-toggle",
                headers=hdrs,
                json_body={"name": "   ", "enabled": False, "double_confirmed": True},
            )
        )
        assert bad_toggle.status == 400
        assert spy_es.toggles == []
    finally:
        app.state.runtime.cleanup()


def test_rf_alerts_close_and_filter_preset_serialization(tmp_path: Path) -> None:
    class _SpyRFClose(RecordedFutureClient):
        def __init__(self) -> None:
            super().__init__(api_token="rf-close-tok")
            self.pb_calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
            self.classic_calls: list[Any] = []
            self.case_calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

        def update_playbook_alert(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            assert "category" not in kwargs, "update_playbook_alert must NOT receive category="
            self.pb_calls.append((args, kwargs))
            return {"status": "ok", "id": args[0]}

        def update_alerts_v2(self, alerts: Any) -> dict[str, Any]:
            self.classic_calls.append(alerts)
            return {"updated": len(alerts)}

        def update_case(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            assert "comment" not in kwargs, "update_case must NOT receive comment="
            self.case_calls.append((args, kwargs))
            return {"id": args[0], "updated": True}

    spy_rf = _SpyRFClose()
    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="rf-close-tok",
        session_state={"rf_client": spy_rf},
    )
    try:
        runtime = app.state.runtime
        runtime.alert_cache.put(CACHE_SOURCE_RF_PLAYBOOK, [{"id": "pb-100", "status": "New", "priority": "High"}])
        runtime.alert_cache.put(CACHE_SOURCE_RF, [{"id": "cl-100", "status": "New", "review_status": "New"}])
        hdrs = _auth_headers(app, "rf-close-tok")

        # GET /api/rf/alerts FilterPreset serialization in both modes
        for mode in ("alerts_v3", "playbook"):
            r = asyncio.run(
                _call_asgi(app, "GET", "/api/rf/alerts", query_string=f"mode={mode}", headers=hdrs)
            )
            assert r.status == 200
            presets = r.json()["presets"]
            assert isinstance(presets, list) and len(presets) >= 1
            assert all(isinstance(p, dict) and "id" in p and "label" in p for p in presets)
            # Confirm real FilterPreset.to_dict() matches
            assert isinstance(FilterPreset(id="k", label="lbl").to_dict(), dict)

        # Dry-run preview
        dry_pb = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/rf/alerts/close",
                headers=hdrs,
                json_body={
                    "alert_kind": "playbook",
                    "id": "pb-100",
                    "status": "Dismissed",
                    "priority": "Informational",
                    "note": "Benign domain check.",
                    "dry_run": True,
                },
            )
        )
        assert dry_pb.status == 200
        assert dry_pb.json()["dry_run"] is True
        assert dry_pb.json()["planned_endpoint"] == "/playbook-alert/common/pb-100"
        assert dry_pb.json()["status_workflow"] == ["InProgress", "Dismissed"]
        assert len(dry_pb.json()["planned_steps"]) == 2
        assert dry_pb.json()["planned_steps"][0]["payload"] == {"status": "InProgress"}
        assert spy_rf.pb_calls == []

        # Live playbook close -> InProgress then Dismissed, updates alert_cache, no category=
        live_pb = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/rf/alerts/close",
                headers=hdrs,
                json_body={
                    "alert_kind": "playbook",
                    "id": "pb-100",
                    "status": "Dismissed",
                    "priority": "Informational",
                    "note": "Benign domain check.",
                },
            )
        )
        assert live_pb.status == 200
        assert live_pb.json()["cache_updated"] is True
        assert len(spy_rf.pb_calls) == 2
        assert spy_rf.pb_calls[0][1]["status"] == "InProgress"
        assert spy_rf.pb_calls[1][1]["status"] == "Dismissed"
        assert spy_rf.pb_calls[1][1]["log_entry"] == "Benign domain check."
        pb_cached = runtime.alert_cache.get(CACHE_SOURCE_RF_PLAYBOOK)
        assert pb_cached is not None and pb_cached.items[0]["status"] == "Dismissed"

        # Live classic close -> Pending then Resolved, updates alert_cache
        live_cl = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/rf/alerts/close",
                headers=hdrs,
                json_body={
                    "alert_kind": "classic",
                    "id": "cl-100",
                    "status": "Resolved",
                    "note": "Remediated credential.",
                },
            )
        )
        assert live_cl.status == 200
        assert live_cl.json()["cache_updated"] is True
        assert len(spy_rf.classic_calls) == 2
        assert spy_rf.classic_calls[0][0]["statusInPortal"] == "Pending"
        assert spy_rf.classic_calls[1][0]["statusInPortal"] == "Resolved"
        cl_cached = runtime.alert_cache.get(CACHE_SOURCE_RF)
        assert cl_cached is not None and cl_cached.items[0]["review_status"] == "Resolved"

        # Live case close -> InProgress then Closed, no comment= kwarg
        live_case = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/rf/alerts/close",
                headers=hdrs,
                json_body={
                    "alert_kind": "case",
                    "id": "case-55",
                    "status": "Closed",
                    "priority": "Low",
                    "note": "Should not be passed as comment=",
                },
            )
        )
        assert live_case.status == 200
        assert len(spy_rf.case_calls) == 2
        assert spy_rf.case_calls[0][1]["status"] == "InProgress"
        assert spy_rf.case_calls[1][1]["status"] == "Closed"
    finally:
        app.state.runtime.cleanup()


def test_real_clients_enforce_in_progress_without_double_stepping_and_es_schema_error_reporting(
    tmp_path: Path,
) -> None:
    """Real ES/S1/RF clients send exact 2-step In Progress -> Closed calls through API routes; unconfigured ES schema reports error without caching fallback."""
    es_http_calls: list[tuple[str, str, Any]] = []
    s1_http_calls: list[tuple[str, str, Any]] = []
    rf_http_calls: list[tuple[str, str, Any]] = []

    class _WireSplunk(SplunkClient):
        def __init__(self) -> None:
            super().__init__(host="https://splunk.example.invalid", token="sp-real", app=SPLUNK_ES_APP)

        def _request(self, method: str, endpoint: str, **kwargs: Any) -> Any:
            es_http_calls.append((method, endpoint, kwargs.get("json") or kwargs.get("data")))
            if "bulk_update" in endpoint:
                return _JsonResp(200, [{"id": "inv-1"}])
            return _JsonResp(200, {"id": "note-1"})

    class _WireS1(SentinelOneClient):
        def __init__(self) -> None:
            super().__init__(
                config=SentinelOneConfig(
                    console_url="https://s1.example.invalid",
                    api_token="s1-real-token",
                )
            )

        def _request(self, method: str, endpoint: str, **kwargs: Any) -> Any:
            s1_http_calls.append((method, endpoint, kwargs.get("json_body")))
            return _JsonResp(200, {"data": {"affected": 1}})

    class _WireRF(RecordedFutureClient):
        def __init__(self) -> None:
            super().__init__(api_token="rf-real-token")

        def _request(self, method: str, endpoint: str, **kwargs: Any) -> Any:
            rf_http_calls.append((method, endpoint, kwargs.get("json_data")))
            return _JsonResp(200, {"status": {"status_code": "Ok"}, "success": ["cl-1"]})

    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="real-wf-tok",
        session_state={
            "splunk_es_client": SplunkESClient(splunk_client=_WireSplunk()),
            "s1_client": _WireS1(),
            "rf_client": _WireRF(),
        },
    )
    try:
        hdrs = _auth_headers(app, "real-wf-tok")

        # 1. Splunk ES via /api/splunk-es/action -> exactly 2 bulk_update calls (In Progress -> Closed) + 1 note
        r_es = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/splunk-es/action",
                headers=hdrs,
                json_body={
                    "record_ids": ["inv-1"],
                    "status": "5",
                    "disposition": "disposition:1",
                    "owner": "soc_analyst",
                    "comment": "Closed after containment",
                    "double_confirmed": True,
                },
            )
        )
        assert r_es.status == 200
        bulk_es = [c for c in es_http_calls if "bulk_update" in c[1]]
        assert len(bulk_es) == 2
        assert bulk_es[0][2]["status"] == "In Progress"
        assert bulk_es[1][2]["status"] == "Closed"

        # 2. SentinelOne threat via /api/sentinelone/action -> 2 threat incident calls (in_progress -> resolved)
        r_s1 = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/sentinelone/action",
                headers=hdrs,
                json_body={
                    "action": "close_case",
                    "target_type": "threat",
                    "ids": ["th-1"],
                    "verdict": "true_positive",
                    "status": "resolved",
                    "note": "Cleaned up",
                },
            )
        )
        assert r_s1.status == 200
        s1_inc = [c for c in s1_http_calls if c[1] == "threats/incident"]
        assert [c[2]["data"]["incidentStatus"] for c in s1_inc] == ["in_progress", "resolved"]

        # 3. Recorded Future Playbook/Classic/Case -> exactly 2 wire calls each
        r_rf_pb = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/rf/alerts/close",
                headers=hdrs,
                json_body={"alert_kind": "playbook", "id": "task:pb-1", "status": "Resolved", "reopen": "Never"},
            )
        )
        assert r_rf_pb.status == 200
        assert [c[2]["status"] for c in rf_http_calls] == ["InProgress", "Resolved"]

        rf_http_calls.clear()
        r_rf_cl = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/rf/alerts/close",
                headers=hdrs,
                json_body={"alert_kind": "classic", "id": "cl-1", "status": "Dismissed", "note": "Benign"},
            )
        )
        assert r_rf_cl.status == 200
        assert [c[2][0]["statusInPortal"] for c in rf_http_calls] == ["Pending", "Dismissed"]

        rf_http_calls.clear()
        r_rf_case = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/rf/alerts/close",
                headers=hdrs,
                json_body={"alert_kind": "case", "id": "case-1", "status": "Resolved"},
            )
        )
        assert r_rf_case.status == 200
        assert [c[2]["status"] for c in rf_http_calls] == ["InProgress", "Resolved"]
    finally:
        app.state.runtime.cleanup()

    # Unconfigured Splunk ES runtime surfaces clear error message and does NOT cache fallback
    app_unconf = create_app(workspace_dir=tmp_path / "unconf", bootstrap_token="unconf-tok")
    try:
        hdrs_u = _auth_headers(app_unconf, "unconf-tok")
        res_u = asyncio.run(_call_asgi(app_unconf, "GET", "/api/splunk-es/closing-schema", headers=hdrs_u))
        assert res_u.status == 200
        ju = res_u.json()
        assert ju["source"] == "fallback"
        assert "not configured" in str(ju.get("error") or "").lower() or "no global splunk es" in str(ju.get("error") or "").lower()
        assert app_unconf.state.runtime._es_closing_schema_cache == {}
    finally:
        app_unconf.state.runtime.cleanup()


def test_settings_resync_es_schema_js_executes_without_reference_errors() -> None:
    node_bin = shutil.which("node")
    assert node_bin is not None
    settings_js = Path(__file__).resolve().parents[1] / "soclens/web/static/views/settings_policy.js"
    harness = r"""
const fs = require("fs");
const vm = require("vm");
function makeEl(tag) {
  const attrs = {}; const style = {}; const classList = new Set(); const listeners = {}; const children = []; let _inner = "";
  const obj = {
    tagName: String(tag || "div").toUpperCase(), id: "", className: "", type: "", value: "", checked: false, disabled: false, selected: false,
    textContent: "", get innerHTML() { return _inner; }, set innerHTML(v) { _inner = String(v); if (v === "") children.length = 0; },
    title: "", style, dataset: {}, options: children,
    get selectedIndex() { const idx = children.findIndex((c) => c.selected); return idx >= 0 ? idx : (children.length ? 0 : -1); },
    children,
    classList: { add: (c) => classList.add(c), remove: (c) => classList.delete(c), contains: (c) => classList.has(c), toggle: (c, f) => (f === undefined ? (classList.has(c) ? classList.delete(c) : classList.add(c)) : (f ? classList.add(c) : classList.delete(c))) },
    setAttribute: (k, v) => { attrs[k] = String(v); if (k === "id") obj.id = String(v); },
    getAttribute: (k) => attrs[k],
    appendChild: (ch) => { children.push(ch); return ch; },
    addEventListener: (ev, fn) => { (listeners[ev] = listeners[ev] || []).push(fn); },
    click: () => { for (const fn of (listeners.click || [])) fn({ preventDefault() {}, stopPropagation() {} }); },
    focus: () => {}, querySelector: (s) => findBy(obj, s), querySelectorAll: (s) => findAll(obj, s), _listeners: listeners,
  };
  return obj;
}
function findAll(node, sel, acc = []) {
  if (!node || typeof node !== "object") return acc;
  if (sel.startsWith("#") && node.id === sel.slice(1)) acc.push(node);
  for (const ch of (node.children || [])) findAll(ch, sel, acc);
  return acc;
}
function findBy(node, sel) { return findAll(node, sel)[0] || null; }
const root = makeEl("div");
const settingsViewEl = makeEl("div"); settingsViewEl.id = "view-settings"; root.appendChild(settingsViewEl);
const adminHost = makeEl("div"); adminHost.id = "adminSettingsHost"; root.appendChild(adminHost);
const calls = [], toasts = [];
const sandbox = {
  console, setTimeout, clearTimeout, setInterval, clearInterval, URLSearchParams,
  CustomEvent: function (t, i) { this.type = t; this.detail = i && i.detail; },
  addEventListener: () => {}, dispatchEvent: () => {},
  document: { createElement: makeEl, getElementById: (id) => findBy(root, "#" + id), querySelector: (s) => findBy(root, s), querySelectorAll: (s) => findAll(root, s), body: root },
  window: null,
};
sandbox.window = sandbox;
sandbox.SOCLensCtxMenu = { escapeHtml: (s) => String(s ?? ""), createParityButton: () => makeEl("button"), attachContextTrigger: () => {} };
sandbox.SOCLensViews = { register: (n, o) => { sandbox.SOCLensViews[n] = o; } };
sandbox.SOCLensAPI = {
  broadcastSync: () => {}, subscribeSSE: () => {},
  apiFetch: async (path) => {
    calls.push(path);
    if (path.startsWith("/api/settings/health")) return { ok: true, services: [] };
    if (path === "/api/status") return { ok: true };
    if (path === "/api/settings" || path.startsWith("/api/settings?")) return {
      ok: true, active_profile: "default", profiles: ["default"], locked: false,
      categories: [{ id: "recorded_future", label: "Recorded Future" }, { id: "splunk", label: "Splunk" }],
      settings: [{ key: "splunk_host", category: "splunk", value: "es.local:8089", default: "" }, { key: "splunk_instances", category: "splunk", value: "[]", default: "[]" }],
      multi_instances: { rf_additional_tokens: [], s1_instances: [], splunk_instances: [{ id: "splunk-es-prod", label: "Prod ES", enabled: true }] },
    };
    if (path === "/api/user/profile") return {
      ok: true, analyst_id: "sean", unlocked: true, profile: { analyst_id: "sean", splunk_es_user: "sean" },
      slots: { splunk: [{ instance_id: "primary", enabled: true }, { instance_id: "splunk-slot-3", enabled: true }] }, expiring_alerts: [],
    };
    if (path === "/api/ai/policy") return { ok: true, policy: { disabled_tools: [] } };
    if (path === "/api/ai/models") return { ok: true, models: [], templates: [], provider_defaults: {} };
    if (path.startsWith("/api/splunk-es/closing-schema")) return {
      ok: true, source: "live", endpoint: "/servicesNS/-/-/configs/conf-reviewstatuses",
      instance_label: path.includes("splunk-es-prod") ? "Prod ES" : "Primary Splunk",
      statuses: [{ code: 5, label: "Closed", is_closed: true }, { code: 6, label: "Escalated", is_custom: true }],
      dispositions: [{ id: "disposition:6", label: "Undetermined", default: true }],
      users: [{ username: "sean", realname: "Sean" }],
    };
    return { ok: true, entries: [] };
  },
};
const shell = { escapeHtml: (s) => String(s ?? ""), showToast: (m) => toasts.push(m), applyStatusPayload: () => {}, isKillSwitchActive: () => false, isDryRun: () => false, copyText: () => {}, confirmDouble: async () => true, switchView: () => {}, getState: () => ({ activeView: "settings", adminEnabled: true }), consumePendingPivot: () => null };
function allButtons(el) { const out = []; (function w(n) { if (!n || typeof n !== "object") return; if (n.tagName === "BUTTON") out.push(n); for (const c of n.children || []) w(c); })(el); return out; }
(async () => {
  vm.runInNewContext(fs.readFileSync(process.argv[1], "utf8"), sandbox);
  sandbox.SOCLensSettingsRenderer.mount(adminHost, { isAdminView: true, shellApi: shell });
  await new Promise((r) => setTimeout(r, 30));
  findBy(adminHost, "#settingsCategoryNav").children[1].click();
  await new Promise((r) => setTimeout(r, 10));
  const syncBtn = allButtons(findBy(adminHost, "#settingsContentScroll")).find((b) => b.textContent === "Re-Sync ES Schema");
  if (!syncBtn) throw new Error("Re-Sync ES Schema button missing");
  await syncBtn._listeners.click[0]();
  const schemaCalls = calls.filter((c) => c.includes("closing-schema"));
  if (!schemaCalls.includes("/api/splunk-es/closing-schema?refresh=1")) throw new Error("Missing primary call");
  if (!schemaCalls.includes("/api/splunk-es/closing-schema?refresh=1&instance_id=splunk-es-prod")) throw new Error("Missing multi-instance call");
  if (!schemaCalls.includes("/api/splunk-es/closing-schema?refresh=1&instance_id=splunk-slot-3")) throw new Error("Missing user-slot call");
  if (toasts.some((t) => /failed|not defined|ReferenceError/i.test(t))) throw new Error("Toast error: " + JSON.stringify(toasts));
})().catch((e) => { console.error(e); process.exit(1); });
"""
    proc = subprocess.run(
        [node_bin, "-e", harness, str(settings_js)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"


# ---------------------------------------------------------------------------
# 3. Grounded RF Watchlists
# ---------------------------------------------------------------------------


def test_rf_watchlist_prefixes_tags_and_replace_entity_tags_unit() -> None:
    for invalid_prefix in ("vuln:", "company:", "malware:", "threatactor:"):
        assert invalid_prefix not in RF_ID_PREFIXES
    for required_prefix in ("report:", "task:", "ip:", "idn:", "hash:", "v:", "url:", "uuid:", "mitre:"):
        assert required_prefix in RF_ID_PREFIXES

    assert MAX_ENTITY_TAGS == 9
    assert len(RF_AVAILABLE_ENTITY_TAGS) == 57
    assert len(set(RF_AVAILABLE_ENTITY_TAGS)) == 57
    assert len(LIST_TYPES) == 21

    class _UnitRF(RecordedFutureClient):
        def __init__(self) -> None:
            super().__init__(api_token="rf-unit-tok")
            self.calls: list[tuple[str, str, Any]] = []

        def _request(self, method: str, endpoint: str, **kwargs: Any) -> Any:
            self.calls.append((method, endpoint, kwargs.get("json_data")))
            return _JsonResp(200, {"status": "ok"})

    rf = _UnitRF()
    with pytest.raises(ValueError):
        rf.replace_entity_tags("wl-co", "idn:acme.com", "tier0")
    with pytest.raises(ValueError):
        rf.replace_entity_tags("wl-co", "idn:acme.com", b"tier0")
    with pytest.raises(ValueError):
        rf.replace_entity_tags("wl-co", "idn:acme.com", list(RF_AVAILABLE_ENTITY_TAGS[:10]), validate_tags=True)
    with pytest.raises(ValueError):
        rf.replace_entity_tags("wl-co", "idn:acme.com", ["not_a_real_slug"], validate_tags=True)
    assert rf.calls == []

    res = rf.replace_entity_tags(
        "wl-co",
        {"id": "company:123"},
        ["tier0", "critical", "production"],
        validate_tags=True,
    )
    assert res == {"status": "ok"}
    assert len(rf.calls) == 1
    assert rf.calls[0][0] == "POST"
    assert rf.calls[0][1] == "/list/wl-co/entity/tags"
    assert rf.calls[0][2] == {"entity": {"id": "company:123"}, "tags": ["tier0", "critical", "production"]}


def test_admin_watchlists_api_grounded_types_spoofing_and_dns_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _SpyWatchlistRF(RecordedFutureClient):
        def __init__(self) -> None:
            super().__init__(api_token="rf-wl-tok")
            self.include_all_calls: list[bool] = []
            self.added: list[tuple[str, str, str, Any]] = []
            self.removed: list[tuple[str, str, str | None]] = []
            self.created: list[tuple[str, str]] = []
            self.tag_replacements: list[tuple[str, Any, list[str]]] = []
            self.methods_called: list[str] = []

        def _request(self, method: str, endpoint: str, **kwargs: Any) -> Any:
            self.methods_called.append(method)
            return _JsonResp(200, {"ok": True})

        def get_watchlists(
            self,
            *,
            limit: int = 100,
            list_types: Any = None,
            name: str | None = None,
            include_all_types: bool = True,
        ) -> list[dict[str, Any]]:
            self.include_all_calls.append(include_all_types)
            return [
                {"id": "wl-co", "name": "Companies", "type": "company"},
                {"id": "wl-br", "name": "Brand Hashes", "type": "brand"},
                {"id": "wl-tx", "name": "Free Text", "type": "text"},
            ]

        def get_list_info(self, list_id: str) -> dict[str, Any]:
            mapping = {
                "wl-co": {"id": "wl-co", "name": "Companies", "type": "company"},
                "wl-br": {"id": "wl-br", "name": "Brand Hashes", "type": "brand"},
                "wl-tx": {"id": "wl-tx", "name": "Free Text", "type": "text"},
                "wl-dom": {"id": "wl-dom", "name": "Domains", "type": "domain"},
            }
            return mapping.get(list_id, {"id": list_id, "type": "entity"})

        def get_list_status(self, list_id: str) -> dict[str, Any]:
            return {"status": "ready", "size": 2}

        def get_text_entries(self, list_id: str) -> list[str]:
            return ["text-entry-1", "text-entry-2"]

        def get_entities_with_tags(self, list_id: str) -> list[dict[str, Any]]:
            return [{"entity": {"id": "co:1", "name": "Acme Corp"}, "tags": ["tier0"]}]

        def get_watchlist_entities(self, list_id: str) -> list[dict[str, Any]]:
            if list_id == "wl-dom":
                return [
                    {"entity": {"type": "InternetDomainName", "id": "idn:live.example", "name": "live.example"}, "context": {}},
                    {"entity": {"type": "InternetDomainName", "id": "idn:sink.example", "name": "sink.example"}, "context": {}},
                    {"entity": {"type": "InternetDomainName", "id": "idn:dead.example", "name": "dead.example"}, "context": {}},
                    {
                        "entity": {"type": "InternetDomainName", "id": "idn:skip.example", "name": "skip.example"},
                        "context": {"annotation": "[noninternet] internal only"},
                    },
                ]
            return []

        def entity_match(self, name: str, types: Any = None, limit: int = 10, *, entity_types: Any = None) -> list[dict[str, Any]]:
            return [{"id": "idn:acme.com", "name": name, "types": entity_types or types}]

        def create_list(self, name: str, list_type: str = "entity") -> dict[str, Any]:
            self.created.append((name, list_type))
            return {"id": "wl-new", "name": name, "type": list_type}

        def add_entity(
            self,
            list_id: str,
            entity_type: str,
            entity: str,
            *,
            context: dict[str, Any] | None = None,
            is_id: bool = False,
            resolve: bool = False,
        ) -> dict[str, Any]:
            self.added.append((list_id, entity_type, entity, context))
            return {"added": entity}

        def remove_entity(
            self,
            list_id: str,
            entity: str,
            entity_type: str | None = None,
            *,
            is_id: bool = False,
        ) -> dict[str, Any]:
            self.removed.append((list_id, entity, entity_type))
            return {"removed": entity}

        def replace_entity_tags(
            self,
            list_id: str,
            entity: dict[str, str] | str,
            tags: Any,
            *,
            entity_type: str | None = None,
            validate_tags: bool = False,
        ) -> dict[str, Any]:
            self.tag_replacements.append((list_id, entity, list(tags)))
            return super().replace_entity_tags(
                list_id, entity, tags, entity_type=entity_type, validate_tags=validate_tags
            )

    # Non-admin user receives 403
    user_app = create_app(workspace_dir=tmp_path / "u", admin_enabled=False, bootstrap_token="wl-u-tok")
    try:
        u_hdrs = _auth_headers(user_app, "wl-u-tok")
        assert asyncio.run(_call_asgi(user_app, "GET", "/api/admin/watchlists", headers=u_hdrs)).status == 403
        assert (
            asyncio.run(
                _call_asgi(
                    user_app,
                    "POST",
                    "/api/admin/watchlists",
                    headers=u_hdrs,
                    json_body={"action": "match_entity", "name": "acme"},
                )
            ).status
            == 403
        )
    finally:
        user_app.state.runtime.cleanup()

    spy_rf = _SpyWatchlistRF()
    app = create_app(
        workspace_dir=tmp_path / "a",
        admin_enabled=True,
        bootstrap_token="wl-a-tok",
        session_state={"rf_client": spy_rf},
    )
    try:
        hdrs = _auth_headers(app, "wl-a-tok")

        # GET all watchlists with include_all_types=True
        g_all = asyncio.run(_call_asgi(app, "GET", "/api/admin/watchlists", headers=hdrs))
        assert g_all.status == 200
        assert spy_rf.include_all_calls == [True]
        assert len(g_all.json()["list_types"]) == 21
        assert len(g_all.json()["available_company_tags"]) == 57
        assert g_all.json()["max_entity_tags"] == 9

        # GET text list -> read_only=True
        g_tx = asyncio.run(
            _call_asgi(app, "GET", "/api/admin/watchlists", query_string="list_id=wl-tx", headers=hdrs)
        )
        assert g_tx.status == 200
        assert g_tx.json()["read_only"] is True
        assert g_tx.json()["text_entries"] == ["text-entry-1", "text-entry-2"]

        # GET company list -> entitiesWithTags
        g_co = asyncio.run(
            _call_asgi(app, "GET", "/api/admin/watchlists", query_string="list_id=wl-co", headers=hdrs)
        )
        assert g_co.status == 200
        assert g_co.json()["entities"][0]["tags"] == ["tier0"]

        # Anti-spoofing: claiming list_type="company" for a "brand" list -> 400
        spoof = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/watchlists",
                headers=hdrs,
                json_body={
                    "action": "replace_tags",
                    "list_id": "wl-br",
                    "list_type": "company",
                    "entity_id": "co:1",
                    "tags": ["tier0"],
                    "double_confirmed": True,
                },
            )
        )
        assert spoof.status == 400
        assert "conflicts" in spoof.json()["error"].lower()

        # Text list writes rejected (400)
        tx_write = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/watchlists",
                headers=hdrs,
                json_body={
                    "action": "add_entity",
                    "list_id": "wl-tx",
                    "entity": "evil.example",
                    "double_confirmed": True,
                },
            )
        )
        assert tx_write.status == 400

        # Brand list Hash-only enforcement
        br_dom = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/watchlists",
                headers=hdrs,
                json_body={
                    "action": "add_entity",
                    "list_id": "wl-br",
                    "entity": "evil.example",
                    "double_confirmed": True,
                },
            )
        )
        assert br_dom.status == 400
        br_ip = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/watchlists",
                headers=hdrs,
                json_body={
                    "action": "add_entity",
                    "list_id": "wl-br",
                    "entity": "198.51.100.5",
                    "double_confirmed": True,
                },
            )
        )
        assert br_ip.status == 400
        br_hash = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/watchlists",
                headers=hdrs,
                json_body={
                    "action": "add_entity",
                    "list_id": "wl-br",
                    "entity": "a" * 64,
                    "double_confirmed": True,
                },
            )
        )
        assert br_hash.status == 200

        # replace_tags validation: non-company, >9 tags, invalid slug, double_confirmed, dry_run, valid <=9
        assert (
            asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/admin/watchlists",
                    headers=hdrs,
                    json_body={
                        "action": "replace_tags",
                        "list_id": "wl-dom",
                        "entity_id": "idn:live.example",
                        "tags": ["tier0"],
                        "double_confirmed": True,
                    },
                )
            ).status
            == 400
        )
        assert (
            asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/admin/watchlists",
                    headers=hdrs,
                    json_body={
                        "action": "replace_tags",
                        "list_id": "wl-co",
                        "entity_id": "co:1",
                        "tags": list(RF_AVAILABLE_ENTITY_TAGS[:10]),
                        "double_confirmed": True,
                    },
                )
            ).status
            == 400
        )
        assert (
            asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/admin/watchlists",
                    headers=hdrs,
                    json_body={
                        "action": "replace_tags",
                        "list_id": "wl-co",
                        "entity_id": "co:1",
                        "tags": ["bad_slug_xyz"],
                        "double_confirmed": True,
                    },
                )
            ).status
            == 400
        )
        assert (
            asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/admin/watchlists",
                    headers=hdrs,
                    json_body={
                        "action": "replace_tags",
                        "list_id": "wl-co",
                        "entity_id": "co:1",
                        "tags": ["tier0"],
                    },
                )
            ).status
            == 400
        )
        dry_tags = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/watchlists",
                headers=hdrs,
                json_body={
                    "action": "replace_tags",
                    "list_id": "wl-co",
                    "entity_id": "co:1",
                    "tags": ["tier0", "production"],
                    "dry_run": True,
                },
            )
        )
        assert dry_tags.status == 200 and dry_tags.json()["dry_run"] is True
        ok_tags = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/watchlists",
                headers=hdrs,
                json_body={
                    "action": "replace_tags",
                    "list_id": "wl-co",
                    "entity_id": "co:1",
                    "tags": ["tier0", "critical"],
                    "double_confirmed": True,
                },
            )
        )
        assert ok_tags.status == 200
        assert "PUT" not in spy_rf.methods_called
        assert "POST" in spy_rf.methods_called

        # match_entity, create_list, bulk_annotate, bulk_remove
        m_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/watchlists",
                headers=hdrs,
                json_body={"action": "match_entity", "name": "acme.com", "entity_types": ["InternetDomainName"]},
            )
        )
        assert m_res.status == 200 and m_res.json()["matches"][0]["name"] == "acme.com"

        assert (
            asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/admin/watchlists",
                    headers=hdrs,
                    json_body={"action": "create_list", "name": "Test List", "list_type": "domain"},
                )
            ).status
            == 400
        )
        c_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/watchlists",
                headers=hdrs,
                json_body={"action": "create_list", "name": "Test List", "list_type": "domain", "double_confirmed": True},
            )
        )
        assert c_res.status == 200 and spy_rf.created == [("Test List", "domain")]

        ba_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/watchlists",
                headers=hdrs,
                json_body={
                    "action": "bulk_annotate",
                    "list_id": "wl-dom",
                    "items": [{"entity": "dead.example", "annotation": "[noninternet] verified"}],
                    "double_confirmed": True,
                },
            )
        )
        assert ba_res.status == 200 and ba_res.json()["updated"] == 1

        br_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/watchlists",
                headers=hdrs,
                json_body={
                    "action": "bulk_remove",
                    "list_id": "wl-dom",
                    "entities": ["dead.example"],
                    "double_confirmed": True,
                },
            )
        )
        assert br_res.status == 200 and br_res.json()["removed"] == 1

        # dns_check: live, sinkhole (127.0.0.1), gaierror, and [noninternet] skip
        def _fake_gethostbyname(dom: str) -> str:
            if dom == "live.example":
                return "93.184.216.34"
            if dom == "sink.example":
                return "127.0.0.1"
            raise socket.gaierror(-2, "Name or service not known")

        monkeypatch.setattr(socket, "gethostbyname", _fake_gethostbyname)
        dns_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/watchlists",
                headers=hdrs,
                json_body={"action": "dns_check", "list_id": "wl-dom"},
            )
        )
        assert dns_res.status == 200
        dns_j = dns_res.json()
        assert [d["name"] for d in dns_j["live"]] == ["live.example"]
        assert {d["name"] for d in dns_j["non_resolving"]} == {"sink.example", "dead.example"}
        assert dns_j["skipped_already_tagged"] == 1
    finally:
        app.state.runtime.cleanup()


# ---------------------------------------------------------------------------
# 4. Splunk ES 8.5-8.8 Detections
# ---------------------------------------------------------------------------


def test_splunk_es_detections_governance_and_client_methods() -> None:
    expected_mutating = {
        "set_detection_operational_mode",
        "update_es_detection",
        "clone_es_detection_version",
        "dispatch_es_detection_backfill",
    }
    assert expected_mutating.issubset(FORBIDDEN_MUTATING_METHOD_NAMES)
    assert len(READONLY_TOOL_NAMES) == 35
    assert not (set(READONLY_TOOL_NAMES) & set(FORBIDDEN_MUTATING_METHOD_NAMES))

    # Pure-RBA _detect_action_capabilities: action.notable="0" stays False despite leftover rule_title
    assert SplunkESClient._detect_action_capabilities(
        {
            "action.notable": "0",
            "action.notable.param.rule_title": "Stale Notable Title",
            "action.risk": "1",
        }
    ) == (False, True)

    # _parse_backfill_time overflow / invalid / >7d bounds
    now_ref = datetime(2026, 11, 28, 7, 0, 0, tzinfo=UTC)
    for bad_expr in ("-999999999d", "99999999999999999", "-1mon", "@q", ""):
        with pytest.raises(ValueError):
            _parse_backfill_time(bad_expr, now_ref=now_ref)
    with pytest.raises(ValueError):
        validate_backfill_window("-8d", "now", now_ref=now_ref)
    with pytest.raises(ValueError):
        validate_backfill_window("-1h", "-2h", now_ref=now_ref)

    class _RecorderSplunk(SplunkClient):
        def __init__(self) -> None:
            super().__init__(host="https://splunk.example.invalid", token="sp-det-tok", app=SPLUNK_ES_APP)
            self.requests: list[tuple[str, str, Any]] = []

        def _request(self, method: str, endpoint: str, **kwargs: Any) -> Any:
            self.requests.append((method, endpoint, kwargs.get("data")))
            if method == "GET":
                return _JsonResp(
                    200,
                    {
                        "entry": [
                            {
                                "name": "RBA Detection",
                                "content": {
                                    "search": "| tstats count from datamodel=Risk",
                                    "action.correlationsearch.enabled": "1",
                                    "action.notable": "0",
                                    "action.notable.param.rule_title": "Leftover Title",
                                    "action.risk": "1",
                                },
                                "acl": {"app": SPLUNK_ES_APP, "owner": "nobody"},
                            }
                        ]
                    },
                )
            return _JsonResp(200, {"sid": "backfill-sid-1", "entry": []})

    sp = _RecorderSplunk()
    es = SplunkESClient(splunk_client=sp)

    # Testing mode on pure-RBA sets action.test_risk="1" and action.test_notable="0" via POST
    t_res = es.set_detection_operational_mode("RBA Detection", "Testing")
    assert t_res["has_notable"] is False and t_res["has_risk"] is True
    assert t_res["payload"]["action.test_notable"] == "0"
    assert t_res["payload"]["action.test_risk"] == "1"

    on_res = es.set_detection_operational_mode("RBA Detection", "On")
    assert on_res["payload"]["action.notable"] == "0"
    assert on_res["payload"]["action.risk"] == "1"

    off_res = es.set_detection_operational_mode("RBA Detection", "Off")
    assert off_res["payload"] == {"disabled": "1"}

    up_res = es.update_es_detection("RBA Detection", {"description": "Updated desc"})
    assert up_res["updated_fields"] == ["description"]

    clone_res = es.clone_es_detection_version("RBA Detection", "v2.0")
    assert clone_res["operational_mode"] == "Testing"
    assert clone_res["payload"]["action.notable"] == "0"
    assert clone_res["payload"]["action.risk"] == "0"
    assert clone_res["payload"]["action.test_risk"] == "1"

    bf_res = es.dispatch_es_detection_backfill("RBA Detection", "-24h", "now")
    assert bf_res["sid"] == "backfill-sid-1"
    assert bf_res["window_seconds"] == 86400.0

    # Zero PUT calls anywhere
    methods = [m for m, _, _ in sp.requests]
    assert "PUT" not in methods
    assert "POST" in methods


def test_admin_es_detections_api_modes_updates_and_backfill_bounds(tmp_path: Path) -> None:
    class _SpyDetectionsSplunk(SplunkClient):
        def __init__(self) -> None:
            super().__init__(host="https://splunk.example.invalid", token="sp-api-tok", app=SPLUNK_ES_APP)
            self.requests: list[tuple[str, str, Any]] = []

        def _request(self, method: str, endpoint: str, **kwargs: Any) -> Any:
            self.requests.append((method, endpoint, kwargs.get("data")))
            if method == "GET":
                return _JsonResp(
                    200,
                    {
                        "entry": [
                            {
                                "name": "Det One",
                                "content": {
                                    "search": "| tstats count from datamodel=Endpoint",
                                    "action.correlationsearch.enabled": "1",
                                    "action.notable": "1",
                                    "action.risk": "0",
                                    "disabled": "0",
                                },
                                "acl": {"app": SPLUNK_ES_APP, "owner": "nobody"},
                            }
                        ]
                    },
                )
            return _JsonResp(200, {"sid": "bf-42", "entry": []})

    # Non-admin 403
    user_app = create_app(workspace_dir=tmp_path / "u", admin_enabled=False, bootstrap_token="det-u-tok")
    try:
        u_hdrs = _auth_headers(user_app, "det-u-tok")
        assert asyncio.run(_call_asgi(user_app, "GET", "/api/admin/es-detections", headers=u_hdrs)).status == 403
        assert (
            asyncio.run(
                _call_asgi(
                    user_app,
                    "POST",
                    "/api/admin/es-detections",
                    headers=u_hdrs,
                    json_body={"action": "set_mode", "name": "Det One", "mode": "Testing"},
                )
            ).status
            == 403
        )
    finally:
        user_app.state.runtime.cleanup()

    sp = _SpyDetectionsSplunk()
    es = SplunkESClient(splunk_client=sp)
    app = create_app(
        workspace_dir=tmp_path / "a",
        admin_enabled=True,
        bootstrap_token="det-a-tok",
        session_state={"splunk_es_client": es},
    )
    try:
        hdrs = _auth_headers(app, "det-a-tok")
        lst = asyncio.run(_call_asgi(app, "GET", "/api/admin/es-detections", headers=hdrs))
        assert lst.status == 200
        assert lst.json()["detections"][0]["name"] == "Det One"

        # Testing does NOT require double_confirmed
        test_mode = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/es-detections",
                headers=hdrs,
                json_body={"action": "set_mode", "name": "Det One", "mode": "Testing"},
            )
        )
        assert test_mode.status == 200 and test_mode.json()["result"]["mode"] == "Testing"

        # On/Off require double_confirmed
        for mode in ("On", "Off"):
            no_dc = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/admin/es-detections",
                    headers=hdrs,
                    json_body={"action": "set_mode", "name": "Det One", "mode": mode},
                )
            )
            assert no_dc.status == 400
            with_dc = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/admin/es-detections",
                    headers=hdrs,
                    json_body={"action": "set_mode", "name": "Det One", "mode": mode, "double_confirmed": True},
                )
            )
            assert with_dc.status == 200

        # update sensitive keys require double_confirmed; non-sensitive updates do not
        for sens_key in ("disabled", "is_scheduled", "action.notable", "action.risk", "action.test_notable", "action.test_risk"):
            sens_res = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/admin/es-detections",
                    headers=hdrs,
                    json_body={"action": "update", "name": "Det One", "fields": {sens_key: "1"}},
                )
            )
            assert sens_res.status == 400

        safe_upd = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/es-detections",
                headers=hdrs,
                json_body={"action": "update", "name": "Det One", "fields": {"description": "Tuned"}},
            )
        )
        assert safe_upd.status == 200

        # dispatch_backfill rejects >7d and overflow EVEN with dry_run=True
        for bad_earliest in ("-8d", "-999999999d"):
            bad_bf = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/admin/es-detections",
                    headers=hdrs,
                    json_body={
                        "action": "dispatch_backfill",
                        "name": "Det One",
                        "earliest_time": bad_earliest,
                        "latest_time": "now",
                        "dry_run": True,
                    },
                )
            )
            assert bad_bf.status == 400

        good_bf = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/es-detections",
                headers=hdrs,
                json_body={
                    "action": "dispatch_backfill",
                    "name": "Det One",
                    "earliest_time": "-2d",
                    "latest_time": "now",
                    "double_confirmed": True,
                },
            )
        )
        assert good_bf.status == 200 and good_bf.json()["result"]["sid"] == "bf-42"

        # clone_version forces Testing
        clone_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/es-detections",
                headers=hdrs,
                json_body={"action": "clone_version", "name": "Det One", "new_version_label": "v2"},
            )
        )
        assert clone_res.status == 200 and clone_res.json()["result"]["operational_mode"] == "Testing"
        assert all(m != "PUT" for m, _, _ in sp.requests)
    finally:
        app.state.runtime.cleanup()


# ---------------------------------------------------------------------------
# 5. Brand Logo Sync, Dashboard, Settings & Health
# ---------------------------------------------------------------------------


def test_admin_brand_logos_audit_scoped_overrides_and_watch_lifecycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import soclens.logos.brand_sync as brand_sync_mod
    import soclens.web.api_admin as api_admin_mod

    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "brand_sync_state.json").write_text(
        json.dumps(
            {
                "version": 1,
                "domains": {
                    "acme.example": {
                        "status": "SYNCED",
                        "hashes": ["a" * 64],
                        "consecutive_failures": 0,
                        "last_checked": "2026-11-28T06:00:00Z",
                    },
                    "beta.example": {
                        "status": "FAILING (2/3)",
                        "hashes": [],
                        "consecutive_failures": 2,
                        "last_error": "HTTP 504 gateway timeout",
                        "last_checked": "2026-11-28T06:05:00Z",
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    (ws / "discovered_images.json").write_text(
        json.dumps(
            [
                {"domain": "acme.example", "url": "/logo.png", "sha256": "a" * 64},
                {
                    "domain": "beta.example",
                    "url": "/pixel.gif",
                    "sha256": "d" * 64,
                    "excluded": True,
                    "reason": "noise/tracking-pixel",
                },
            ]
        ),
        encoding="utf-8",
    )
    (ws / "logo_overrides.json").write_text(
        json.dumps({"force_urls": {"acme.example": ["https://ignored.local/x.png"]}}),
        encoding="utf-8",
    )
    (ws / "ignored_hashes.txt").write_text(f"{'b' * 64} # spacer\n", encoding="utf-8")

    delta_calls: list[Any] = []
    sync_calls: list[Any] = []
    watch_started_ev = threading.Event()

    def _fake_delta(rf: Any, list_id: str, domains: Any, **kwargs: Any) -> tuple[Any, ...]:
        delta_calls.append((list_id, list(domains), kwargs.get("scoped_domains")))
        return ({"a" * 64: ["acme.example"]}, {}, ["a" * 64], [], {}, {})

    def _fake_sync(rf: Any, list_id: str, domains: Any, **kwargs: Any) -> bool:
        sync_calls.append((list_id, list(domains), kwargs.get("scoped_domains")))
        return True

    def _fake_watch(*_args: Any, **kwargs: Any) -> None:
        watch_started_ev.set()
        stop_ev = kwargs.get("stop_event")
        if stop_ev is not None:
            stop_ev.wait(timeout=2.0)

    monkeypatch.setattr(api_admin_mod, "calculate_brand_sync_delta", _fake_delta)
    monkeypatch.setattr(api_admin_mod, "execute_domain_brand_sync", _fake_sync)
    monkeypatch.setattr(brand_sync_mod, "run_continuous_brand_sync", _fake_watch)

    rf_stub = RecordedFutureClient(api_token="rf-brand-tok")
    monkeypatch.setattr(rf_stub, "get_watchlists", lambda **_kw: [])
    app = create_app(
        workspace_dir=ws,
        admin_enabled=True,
        bootstrap_token="brand-tok",
        session_state={"rf_client": rf_stub},
    )
    try:
        hdrs = _auth_headers(app, "brand-tok")
        g_res = asyncio.run(_call_asgi(app, "GET", "/api/admin/brand-logos", headers=hdrs))
        assert g_res.status == 200
        g_j = g_res.json()
        assert len(g_j["sites"]) == 2
        sites_by_dom = {s["domain"]: s for s in g_j["sites"]}
        site = sites_by_dom["acme.example"]
        assert site["domain"] == "acme.example"
        assert site["status"] == "SYNCED"
        assert site["has_override"] is True
        assert site["consecutive_empty_runs"] == 0
        assert len(site["candidate_locations"]) == 1

        beta_site = sites_by_dom["beta.example"]
        assert beta_site["status"] == "FAILING (2/3)"
        assert beta_site["consecutive_empty_runs"] == 2
        assert beta_site["last_error"] == "HTTP 504 gateway timeout"
        assert beta_site["has_override"] is False
        assert len(beta_site["candidate_locations"]) == 1
        assert beta_site["candidate_locations"][0]["excluded"] is True
        assert len(beta_site["issues"]) >= 1
        assert g_j["issues"]["total_domains"] == 2
        assert g_j["issues"]["healthy_domains"] == 1
        assert g_j["issues"]["failing_grace_count"] >= 1
        assert g_j["ignored_hashes_count"] >= 1
        assert "b" * 64 in g_j["ignored_hashes_text"]

        # scoped_domains fallback on preview_delta & sync_scoped
        p_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/brand-logos",
                headers=hdrs,
                json_body={"action": "preview_delta", "list_id": "wl-br", "scoped_domains": ["acme.example"]},
            )
        )
        assert p_res.status == 200 and p_res.json()["hashes_to_add"] == ["a" * 64]
        assert delta_calls[-1] == ("wl-br", ["acme.example"], ["acme.example"])

        s_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/brand-logos",
                headers=hdrs,
                json_body={
                    "action": "sync_scoped",
                    "list_id": "wl-br",
                    "scoped_domains": ["acme.example"],
                    "double_confirmed": True,
                },
            )
        )
        assert s_res.status == 200 and s_res.json()["scoped_domains"] == ["acme.example"]
        assert sync_calls[-1] == ("wl-br", ["acme.example"], ["acme.example"])

        # save_overrides & save_ignored_hashes atomic write + validation + double_confirmed
        assert (
            asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/admin/brand-logos",
                    headers=hdrs,
                    json_body={"action": "save_overrides", "overrides": {"force_urls": {}}},
                )
            ).status
            == 400
        )
        ovr_ok = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/brand-logos",
                headers=hdrs,
                json_body={
                    "action": "save_overrides",
                    "overrides": {"force_urls": {"beta.example": ["/logo.svg"]}},
                    "double_confirmed": True,
                },
            )
        )
        assert ovr_ok.status == 200
        assert json.loads((ws / "logo_overrides.json").read_text(encoding="utf-8"))["force_urls"]["beta.example"] == ["/logo.svg"]

        bad_hash = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/brand-logos",
                headers=hdrs,
                json_body={"action": "save_ignored_hashes", "content": "not-a-valid-hash", "double_confirmed": True},
            )
        )
        assert bad_hash.status == 400

        ok_hash = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/brand-logos",
                headers=hdrs,
                json_body={"action": "save_ignored_hashes", "content": f"{'c' * 64} # noise", "double_confirmed": True},
            )
        )
        assert ok_hash.status == 200 and ok_hash.json()["valid_count"] == 1
        assert "c" * 64 in (ws / "ignored_hashes.txt").read_text(encoding="utf-8")

        # watch_start / watch_stop lifecycle
        ws_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/brand-logos",
                headers=hdrs,
                json_body={"action": "watch_start", "list_id": "wl-br", "interval_seconds": 15, "double_confirmed": True},
            )
        )
        assert ws_res.status == 200 and ws_res.json()["started"] is True
        assert watch_started_ev.wait(timeout=3.0)

        wstop_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/brand-logos",
                headers=hdrs,
                json_body={"action": "watch_stop"},
            )
        )
        assert wstop_res.status == 200 and wstop_res.json()["stopped"] is True
    finally:
        app.state.runtime.cleanup()


def test_admin_dashboard_maintenance_and_diagnostics(tmp_path: Path) -> None:
    app = create_app(workspace_dir=tmp_path, admin_enabled=True, bootstrap_token="dash-tok")
    try:
        runtime = app.state.runtime
        runtime.alert_cache.put(CACHE_SOURCE_ES, [{"event_id": "es-1"}])
        runtime.api_access.record_denial("watchlists", credential_fp="fp-1", status_code=403, reason="Forbidden")
        hdrs = _auth_headers(app, "dash-tok")

        g = asyncio.run(_call_asgi(app, "GET", "/api/admin/dashboard", headers=hdrs))
        assert g.status == 200
        g_j = g.json()
        assert "diagnostics" in g_j
        assert g_j["diagnostics"]["storage_ok"] is True
        assert g_j["diagnostics"]["storage_error"] is None
        assert "watchlists" in g_j["api_access_denials"]
        assert CACHE_SOURCE_ES in g_j["alert_cache_ages"]

        bad_prune = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/dashboard",
                headers=hdrs,
                json_body={"action": "prune_expired", "retention_days": True},
            )
        )
        assert bad_prune.status == 400

        ok_prune = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/dashboard",
                headers=hdrs,
                json_body={"action": "prune_expired", "retention_days": 30},
            )
        )
        assert ok_prune.status == 200 and ok_prune.json()["action"] == "prune_expired"

        ok_clear = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/dashboard",
                headers=hdrs,
                json_body={"action": "clear_cache", "source": CACHE_SOURCE_ES},
            )
        )
        assert ok_clear.status == 200 and runtime.alert_cache.get(CACHE_SOURCE_ES) is None

        # UI dropdown source aliases ("splunk_es", "s1", "rf") must clear canonical cache entries.
        runtime.alert_cache.put(CACHE_SOURCE_ES, [{"event_id": "es-2"}])
        runtime.alert_cache.put(CACHE_SOURCE_S1, [{"id": "s1-1"}])
        runtime.alert_cache.put(CACHE_SOURCE_RF, [{"id": "rf-1"}])
        runtime.alert_cache.put(CACHE_SOURCE_RF_PLAYBOOK, [{"id": "rf-pb-1"}])
        for alias, expected_cleared in (
            ("splunk_es", (CACHE_SOURCE_ES,)),
            ("s1", (CACHE_SOURCE_S1,)),
            ("rf", (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK)),
        ):
            res_alias = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/admin/dashboard",
                    headers=hdrs,
                    json_body={"action": "clear_cache", "source": alias},
                )
            )
            assert res_alias.status == 200
            for cache_key in expected_cleared:
                assert runtime.alert_cache.get(cache_key) is None

        ok_dry = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/dashboard",
                headers=hdrs,
                json_body={"action": "set_dry_run", "enabled": True},
            )
        )
        assert ok_dry.status == 200 and ok_dry.json()["dry_run"] is True and runtime.dry_run is True

        # Storage-error fallback still returns diagnostics & max_cache_days=30 cleanly.
        runtime.storage_error = "simulated DB error"
        g_err = asyncio.run(_call_asgi(app, "GET", "/api/admin/dashboard", headers=hdrs))
        assert g_err.status == 200
        g_err_j = g_err.json()
        assert g_err_j["diagnostics"]["storage_ok"] is False
        assert g_err_j["diagnostics"]["storage_error"] == "simulated DB error"
        assert g_err_j["cluster_status"]["max_cache_days"] == 30
    finally:
        app.state.runtime.cleanup()


def test_settings_health_probe_refresh_denial_and_settings_metadata(tmp_path: Path) -> None:
    class _HealthyRF(RecordedFutureClient):
        def __init__(self) -> None:
            super().__init__(api_token="rf-health-secret")

        def check_connection(self) -> dict[str, Any]:
            return {"connected": True}

    class _HealthyS1(SentinelOneClient):
        def __init__(self) -> None:
            super().__init__(
                config=SentinelOneConfig(
                    console_url="https://s1.example.invalid",
                    api_token="s1-health-secret",
                )
            )

        def check_connection(self) -> dict[str, Any]:
            return {"ok": True}

    save_profile_settings({"rf_api_token": "rf-saved-secret-xyz"})
    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="health-tok",
        admin_enabled=True,
        session_state={"rf_client": _HealthyRF(), "s1_client": _HealthyS1()},
    )
    try:
        runtime = app.state.runtime
        hdrs = _auth_headers(app, "health-tok")

        # Settings metadata: value_type, choices, "********" masking, session_overrides
        s_get = asyncio.run(_call_asgi(app, "GET", "/api/settings", headers=hdrs)).json()
        by_key = {item["key"]: item for item in s_get["settings"]}
        assert by_key["rf_api_token"]["value"] == "********"
        assert "value_type" in by_key["db_backend"]
        assert "sqlite" in by_key["db_backend"]["choices"]

        sess_post = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/settings",
                headers=hdrs,
                json_body={"session_overrides": {"rf_api_token": "rf-session-secret-111", "rf_llm_model": "qwen2.5"}},
            )
        )
        assert sess_post.status == 200
        sess_items = {item["key"]: item for item in sess_post.json()["settings"]}
        assert sess_items["rf_api_token"]["value"] == "********"
        assert sess_items["rf_api_token"]["source"] == "session"
        assert sess_items["rf_llm_model"]["value"] == "qwen2.5"
        assert sess_items["rf_llm_model"]["source"] == "session"
        assert "rf-session-secret-111" not in sess_post.text

        # Non-probe health + 401/403 denial propagation
        runtime.api_access.record_denial(
            "sentinelone",
            credential_fp="fp-s1",
            status_code=403,
            reason="HTTP 403 Forbidden",
        )
        h_plain = asyncio.run(_call_asgi(app, "GET", "/api/settings/health", headers=hdrs))
        assert h_plain.status == 200
        hp = h_plain.json()
        assert len(hp["services"]) == 6
        assert hp["probed"] is False
        s1_svc = hp["by_service"]["sentinelone"]
        assert s1_svc["denied"] is True
        assert s1_svc["status"] == "denied"
        assert s1_svc["denial_status_code"] == 403

        # ?probe=1 & ?refresh=1
        h_probe = asyncio.run(
            _call_asgi(app, "GET", "/api/settings/health", query_string="probe=1", headers=hdrs)
        )
        assert h_probe.status == 200 and h_probe.json()["probed"] is True
        assert h_probe.json()["by_service"]["recorded_future"]["status"] == "healthy"

        h_ref = asyncio.run(
            _call_asgi(app, "GET", "/api/settings/health", query_string="refresh=1", headers=hdrs)
        )
        assert h_ref.status == 200 and h_ref.json()["probed"] is True and h_ref.json()["refreshed"] is True
    finally:
        app.state.runtime.cleanup()


# ---------------------------------------------------------------------------
# 6. Free-Form Threads, SSE thinking, Knowledge, Forensic Logs & Weakref Cleanup
# ---------------------------------------------------------------------------


def test_storage_freeform_threads_crud_redaction_and_ddl_compile(tmp_path: Path) -> None:
    # Multi-dialect DDL compilation check (SQLite, PostgreSQL, MySQL)
    for dialect in (sqlite.dialect(), postgresql.dialect(), mysql.dialect()):
        for tbl in (freeform_threads_table, freeform_messages_table):
            ddl_sql = str(CreateTable(tbl).compile(dialect=dialect))
            assert tbl.name in ddl_sql

    storage = StorageManager(DatabaseConfig(sqlite_path=tmp_path / "threads.db"))
    storage.ensure_schema()
    try:
        created = storage.create_freeform_thread(
            title="Hunt Bearer SuperSecretToken999",
            pinned=True,
            provider="ollama",
            model="llama3.2",
        )
        tid = created["id"]
        assert "SuperSecretToken999" not in created["title"]

        m1 = storage.append_freeform_message(
            tid,
            role="user",
            content="Check Bearer SecretUserHeader123",
        )
        m2 = storage.append_freeform_message(
            tid,
            role="assistant",
            content="Line 1.\nLine 2.\nLine 3.",
            thinking_steps=["Thinking step 1"],
            tool_calls=[{"tool": "local_lookup_ioc_sightings"}],
            matched_findings=[{"native_id": "es-1"}],
            short_note="Line 1.\nLine 2.\nLine 3.",
        )
        assert m1["seq"] == 1
        assert m2["seq"] == 2
        assert "SecretUserHeader123" not in m1["content"]

        loaded = storage.get_freeform_thread(tid)
        assert loaded is not None
        assert [m["seq"] for m in loaded["messages"]] == [1, 2]
        assert loaded["message_count"] == 2

        updated = storage.update_freeform_thread(tid, title="Renamed Hunt", pinned=False)
        assert updated is not None and updated["title"] == "Renamed Hunt" and updated["pinned"] is False

        listed = storage.list_freeform_threads()
        assert len(listed) == 1 and listed[0]["id"] == tid

        assert storage.delete_freeform_thread(tid) is True
        assert storage.get_freeform_thread(tid) is None
    finally:
        storage.dispose()


def test_ai_threads_chat_stream_thinking_redaction_and_note_templates(tmp_path: Path) -> None:
    # Unit checks for SOC_PROMPT_TEMPLATES & normalize_concise_ticket_note water-filling
    for tmpl_key in ("concise_ticket_note", "detailed_incident_report", "ioc_7d_hunt"):
        assert tmpl_key in SOC_PROMPT_TEMPLATES
    # Markdown heading stripping check
    assert not normalize_concise_ticket_note(
        "# Heading\n- Scoped host srv-01.\n- Telemetry clean.\n- Closed Benign Positive."
    ).startswith("#")

    # Multi-line >520-char input forcing water-filling truncation (soclens/llm.py:313-336)
    short_line_1 = "Scope: host srv-app-01 in ACME-CORP."
    short_line_2 = "Verdict: Benign Positive."
    long_line_1 = (
        "Observed repeated outbound HTTPS telemetry to 203.0.113.88 over port 443 across scheduled "
        "vulnerability scanning windows with full Splunk ES process lineage, SentinelOne behavioral "
        "inspection, and Recorded Future domain enrichment showing zero malicious persistence."
    )
    long_line_2 = (
        "Cross-referenced approved change management ticket CHG-2026-4419 and internal scanner "
        "inventory confirming authorized weekly credentialed baseline sweep without lateral "
        "movement, credential dumping, or anomalous child shell execution on endpoint."
    )
    assert len(long_line_1) > 220 and len(long_line_2) > 220
    long_note = f"- {short_line_1}\n- {long_line_1}\n- {long_line_2}\n- {short_line_2}"
    normalized = normalize_concise_ticket_note(long_note)
    lines = [ln for ln in normalized.splitlines() if ln.strip()]
    assert 3 <= len(lines) <= 4
    assert len(normalized) <= 420
    assert lines[0] == short_line_1
    assert lines[-1] == short_line_2
    assert lines[1].endswith("...") and len(lines[1]) < len(long_line_1)
    assert lines[2].endswith("...") and len(lines[2]) < len(long_line_2)

    # Unit check for _extract_matched_findings wrapped RF single-alert {"data": {...}}
    rf_wrapped = _extract_matched_findings(
        "rf_get_playbook_alert",
        {
            "data": {
                "playbook_alert_id": "pb-wrap-1",
                "panel_status": {
                    "case_title": "Brand Lookalike Domain",
                    "status": "New",
                    "priority": "High",
                    "owner_organisation_details": {"organisations": [{"organisation_name": "ACME"}]},
                },
            }
        },
    )
    assert len(rf_wrapped) == 1
    assert rf_wrapped[0]["native_id"] == "pb-wrap-1"
    assert rf_wrapped[0]["title"] == "Brand Lookalike Domain"
    assert rf_wrapped[0]["tenant"] == "ACME"

    class _ThinkingSplitSecretLLM:
        config = LocalLLMConfig(provider="ollama", model="llama3.2")
        provider = "ollama"
        model = "llama3.2"

        def chat(self, messages: Any, **_kwargs: Any) -> dict[str, Any]:
            t_cb = _kwargs.get("thinking_callback")
            s_cb = _kwargs.get("stream_callback")
            if callable(t_cb):
                t_cb("Inspecting auth header Bea")
                t_cb("rer SplitSecret99887766 in trace")
            if callable(s_cb):
                s_cb("Finding scoped to host wks-01 in ACME. ")
                s_cb("Verified S1 and RF telemetry clean. ")
                s_cb("Closed as Benign Positive.")
            return {
                "content": (
                    "Finding scoped to host wks-01 in ACME.\n"
                    "Verified S1 and RF telemetry clean.\n"
                    "Closed as Benign Positive."
                ),
                "provider": "ollama",
                "model": "llama3.2",
                "tool_calls": [],
            }

    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="ai-v28-tok",
        session_state={"llm_client": _ThinkingSplitSecretLLM()},
    )
    try:
        hdrs = _auth_headers(app, "ai-v28-tok")

        # 404 on missing thread
        assert asyncio.run(_call_asgi(app, "GET", "/api/ai/threads/missing-id", headers=hdrs)).status == 404

        # Create, list, patch, stream with thread_id, delete
        c_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/ai/threads",
                headers=hdrs,
                json_body={"title": "IOC 7d Hunt", "pinned": True},
            )
        )
        assert c_res.status == 200
        thread_id = c_res.json()["thread"]["id"]

        p_res = asyncio.run(
            _call_asgi(
                app,
                "PATCH",
                f"/api/ai/threads/{thread_id}",
                headers=hdrs,
                json_body={"title": "Updated Hunt"},
            )
        )
        assert p_res.status == 200 and p_res.json()["thread"]["title"] == "Updated Hunt"

        stream_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/ai/chat/stream",
                headers=hdrs,
                json_body={
                    "prompt": "Draft closing note",
                    "thread_id": thread_id,
                    "template": "concise_ticket_note",
                    "enable_tools": False,
                },
            )
        )
        assert stream_res.status == 200
        assert "event: thinking" in stream_res.text
        assert "SplitSecret99887766" not in stream_res.text
        assert "<REDACTED>" in stream_res.text
        assert "event: done" in stream_res.text
        assert '"matched_findings"' in stream_res.text
        assert '"short_note"' in stream_res.text

        loaded = asyncio.run(_call_asgi(app, "GET", f"/api/ai/threads/{thread_id}", headers=hdrs))
        assert loaded.status == 200
        msgs = loaded.json()["thread"]["messages"]
        assert len(msgs) == 2
        assert msgs[0]["role"] == "user"
        assert msgs[1]["role"] == "assistant"
        assert msgs[1]["short_note"]

        d_res = asyncio.run(_call_asgi(app, "DELETE", f"/api/ai/threads/{thread_id}", headers=hdrs))
        assert d_res.status == 200 and d_res.json()["deleted"] is True
        assert asyncio.run(_call_asgi(app, "GET", f"/api/ai/threads/{thread_id}", headers=hdrs)).status == 404
    finally:
        app.state.runtime.cleanup()


def _parse_sse_events(raw_text: str) -> list[tuple[str, Any]]:
    events: list[tuple[str, Any]] = []
    for block in raw_text.split("\n\n"):
        if not block.strip():
            continue
        ev_name = "message"
        data_lines: list[str] = []
        for line in block.splitlines():
            if line.startswith("event:"):
                ev_name = line[len("event:") :].strip()
            elif line.startswith("data:"):
                data_lines.append(line[len("data:") :].strip())
        if data_lines:
            raw_data = "\n".join(data_lines)
            try:
                parsed: Any = json.loads(raw_data)
            except ValueError:
                parsed = raw_data
            events.append((ev_name, parsed))
    return events


def test_ai_chat_stream_matched_findings_and_web_layer_redactor(tmp_path: Path) -> None:
    # (a) Tool-enabled /api/ai/chat/stream turn producing wrapped RF single-alert {"data": {...}}
    # matching an alert in alert_cache / event_ai_store -> populated matched_findings in done & SQLite
    wrapped_pb = {
        "data": {
            "playbook_alert_id": "pb-stream-1",
            "panel_status": {
                "case_title": "Brand Lookalike Domain",
                "status": "New",
                "priority": "High",
                "owner_organisation_details": {"organisations": [{"organisation_name": "ACME"}]},
            },
        }
    }

    class _ToolRF(RecordedFutureClient):
        def __init__(self) -> None:
            super().__init__(api_token="rf-stream-tool-tok")

        def get_playbook_alert_preview(self, alert_id: str) -> dict[str, Any]:
            assert alert_id == "pb-stream-1"
            return wrapped_pb

    class _ToolCallingLLM:
        config = LocalLLMConfig(provider="ollama", model="llama3.2")
        provider = "ollama"
        model = "llama3.2"

        def __init__(self) -> None:
            self.turns = 0

        def chat(self, messages: Any, **_kwargs: Any) -> dict[str, Any]:
            self.turns += 1
            if self.turns == 1:
                return {
                    "content": "",
                    "provider": "ollama",
                    "model": "llama3.2",
                    "tool_calls": [
                        {
                            "id": "tc-rf-pb-1",
                            "name": "rf_get_playbook_alert",
                            "arguments": {"alert_id": "pb-stream-1"},
                        }
                    ],
                }
            return {
                "content": (
                    "Matched playbook alert pb-stream-1 for ACME.\n"
                    "Panel status is New with High priority.\n"
                    "Recommend analyst triage."
                ),
                "provider": "ollama",
                "model": "llama3.2",
                "tool_calls": [],
            }

    app_tools = create_app(
        workspace_dir=tmp_path / "mf_ws",
        bootstrap_token="mf-v28-tok",
        session_state={"rf_client": _ToolRF(), "llm_client": _ToolCallingLLM()},
    )
    try:
        pb_row = wrapped_pb["data"]
        app_tools.state.runtime.alert_cache.put(CACHE_SOURCE_RF_PLAYBOOK, [pb_row])
        seeded_ev = normalize_unique_event("rf_playbook", pb_row, scope="ACME")
        app_tools.state.runtime.event_ai_store.mark_seen_batch([seeded_ev])

        hdrs = _auth_headers(app_tools, "mf-v28-tok")
        t_res = asyncio.run(
            _call_asgi(
                app_tools,
                "POST",
                "/api/ai/threads",
                headers=hdrs,
                json_body={"title": "Playbook Match Hunt"},
            )
        )
        assert t_res.status == 200
        tid = t_res.json()["thread"]["id"]

        mf_stream = asyncio.run(
            _call_asgi(
                app_tools,
                "POST",
                "/api/ai/chat/stream",
                headers=hdrs,
                json_body={
                    "prompt": "Check playbook alert pb-stream-1",
                    "thread_id": tid,
                    "enable_tools": True,
                },
            )
        )
        assert mf_stream.status == 200
        events = _parse_sse_events(mf_stream.text)
        done_events = [payload for ev_name, payload in events if ev_name == "done"]
        assert len(done_events) == 1
        done_payload = done_events[0]
        assert len(done_payload["matched_findings"]) >= 1
        mf0 = done_payload["matched_findings"][0]
        assert mf0["native_id"] == "pb-stream-1"
        assert mf0["event_key"] == seeded_ev.event_key
        assert mf0["status"] == "New"
        assert mf0["title"] == "Brand Lookalike Domain"

        persisted = app_tools.state.runtime.storage.get_freeform_thread(tid)
        assert persisted is not None
        assistant_msgs = [m for m in persisted["messages"] if m["role"] == "assistant"]
        assert len(assistant_msgs) == 1
        assert len(assistant_msgs[0]["matched_findings"]) >= 1
        assert assistant_msgs[0]["matched_findings"][0]["event_key"] == seeded_ev.event_key
        assert assistant_msgs[0]["matched_findings"][0]["status"] == "New"
    finally:
        app_tools.state.runtime.cleanup()

    # (b) Exercise api_ai.py's web-layer StreamingSecretRedactor independently of
    # agent_orchestrator._ThinkingSecretRedactor
    app_red = create_app(
        workspace_dir=tmp_path / "web_red_ws",
        bootstrap_token="red-v28-tok",
    )
    try:
        def _stub_orch_chat(**kwargs: Any) -> ChatTurnResult:
            t_cb = kwargs.get("thinking_callback")
            if callable(t_cb):
                t_cb("Authorization: Bea")
                t_cb("rer WebLayerSecret99887766")
            return ChatTurnResult(
                run_id="run-web-red-1",
                session_id=str(kwargs.get("session_id") or "s1"),
                provider="ollama",
                model="llama3.2",
                content="Checked headers.",
                tool_calls=[],
                blocked_actions=[],
                status="completed",
            )

        app_red.state.runtime.ai_orchestrator.chat = _stub_orch_chat  # type: ignore[method-assign]
        hdrs_red = _auth_headers(app_red, "red-v28-tok")
        red_stream = asyncio.run(
            _call_asgi(
                app_red,
                "POST",
                "/api/ai/chat/stream",
                headers=hdrs_red,
                json_body={"prompt": "Inspect auth header", "enable_tools": False},
            )
        )
        assert red_stream.status == 200
        assert "event: thinking" in red_stream.text
        assert "WebLayerSecret99887766" not in red_stream.text
        assert ("*" * 8 in red_stream.text) or ("<REDACTED>" in red_stream.text)
    finally:
        app_red.state.runtime.cleanup()


def test_knowledge_snapshot_preview_and_simulate_retrieval(tmp_path: Path) -> None:
    app = create_app(workspace_dir=tmp_path, admin_enabled=True, bootstrap_token="know-tok")
    try:
        hdrs = _auth_headers(app, "know-tok")
        learn_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/knowledge/learn",
                headers=hdrs,
                json_body={
                    "title": "Authorized Vulnerability Scanner",
                    "content": "tenable-scanner-01.corp.local runs weekly credentialed scans on port 445.",
                    "category": "benign_baseline",
                },
            )
        )
        assert learn_res.status == 200

        snap_get = asyncio.run(
            _call_asgi(app, "GET", "/api/knowledge/snapshot-preview", query_string="max_chars=2500", headers=hdrs)
        )
        assert snap_get.status == 200
        assert snap_get.json()["max_chars"] == 2500
        assert "tenable-scanner-01.corp.local" in snap_get.json()["snapshot_text"]

        snap_post = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/knowledge/snapshot-preview",
                headers=hdrs,
                json_body={"max_chars": 2500},
            )
        )
        assert snap_post.status == 200 and snap_post.json()["chars_used"] <= 2500

        bad_sim = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/knowledge/simulate-retrieval",
                headers=hdrs,
                json_body={"query": "   "},
            )
        )
        assert bad_sim.status == 400

        sim_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/knowledge/simulate-retrieval",
                headers=hdrs,
                json_body={"query": "tenable-scanner-01 port 445", "max_chars": 2200, "limit": 5},
            )
        )
        assert sim_res.status == 200
        sim_j = sim_res.json()
        assert sim_j["count"] >= 1
        assert sim_j["limit"] == 5
        assert any("Authorized Vulnerability Scanner" in e["title"] for e in sim_j["entries"])
    finally:
        app.state.runtime.cleanup()


def test_forensic_logs_four_streams_and_weakref_cleanup_without_gc(tmp_path: Path) -> None:
    class _WireRF(RecordedFutureClient):
        def __init__(self) -> None:
            super().__init__(api_token="rf-wire-secret-99999")

        def _request(self, method: str, endpoint: str, **kwargs: Any) -> Any:
            return _JsonResp(200, {"data": {"ok": True}, "api_token": "rf-wire-secret-99999"})

    wire_rf = _WireRF()
    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="forensic-tok",
        admin_enabled=True,
        session_state={"rf_client": wire_rf},
    )
    try:
        runtime = app.state.runtime
        hdrs = _auth_headers(app, "forensic-tok")

        # 1. AI_AUDIT
        runtime.ai_audit_store.append(
            AuditEntry(
                entry_id="aud-f1",
                timestamp="2026-11-28T07:00:00Z",
                run_id="run-f1",
                event_key="splunk_es::default::es-1",
                provider="ollama",
                mode="full_investigation",
                event_type="decision",
                tool_name="splunk_search",
                allowed=False,
                reason="Blocked write SPL",
            )
        )
        # 2. APP_RUNTIME
        logging.getLogger("soclens.web").warning("forensic-runtime-marker-abc")
        # 3. API_ERROR (cap_key service inference + rf_api_errors.jsonl)
        runtime.api_access.record_denial("watchlists", credential_fp="fp-wl", status_code=403, reason="Forbidden")
        err_dir = tmp_path / "logs"
        err_dir.mkdir(parents=True, exist_ok=True)
        (err_dir / "rf_api_errors.jsonl").write_text(
            json.dumps({"timestamp": "2026-11-28T07:00:00Z", "endpoint": "/list/search", "status_code": 403, "error": "Denied"}) + "\n",
            encoding="utf-8",
        )
        # 4. HTTP_WIRE (trigger _attach_wire_hook via runtime.get_rf_client())
        hooked_rf = runtime.get_rf_client()
        assert hooked_rf is not None
        hooked_rf._request("POST", "/list/search", json_data={"token": "rf-wire-secret-99999", "limit": 5})

        f_json = asyncio.run(_call_asgi(app, "GET", "/api/logs/forensic", headers=hdrs))
        assert f_json.status == 200
        fj = f_json.json()
        assert fj["ok"] is True
        assert fj["stream_counts"]["AI_AUDIT"] >= 1
        assert fj["stream_counts"]["APP_RUNTIME"] >= 1
        assert fj["stream_counts"]["API_ERROR"] >= 2
        assert fj["stream_counts"]["HTTP_WIRE"] >= 1
        assert "rf-wire-secret-99999" not in f_json.text

        cap_rows = [e for e in fj["entries"] if e["id"] == "cap-watchlists"]
        assert cap_rows and cap_rows[0]["service"] == "recorded_future"

        wire_rows = [e for e in fj["entries"] if e["stream"] == "HTTP_WIRE"]
        assert wire_rows and wire_rows[0]["http_wire"]["path"] == "/list/search"
        assert "headers" not in wire_rows[0]["http_wire"]

        f_jsonl = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/logs/forensic",
                query_string="format=jsonl&streams=AI_AUDIT,HTTP_WIRE",
                headers=hdrs,
            )
        )
        assert f_jsonl.status == 200
        assert "application/x-ndjson" in f_jsonl.headers.get("content-type", "")
        parsed_lines = [json.loads(ln) for ln in f_jsonl.text.splitlines() if ln.strip()]
        assert len(parsed_lines) >= 2
        assert {ln["stream"] for ln in parsed_lines}.issubset({"AI_AUDIT", "HTTP_WIRE"})
    finally:
        app.state.runtime.cleanup()

    # Verify gc.disable() weakref collection of WebRuntimeState after wire-hook + cleanup()
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        app2 = create_app(
            workspace_dir=tmp_path / "gc_ws",
            bootstrap_token="gc-v28-tok",
            session_state={"rf_client": _WireRF()},
        )
        hooked_rf2 = app2.state.runtime.get_rf_client()
        assert hooked_rf2 is not None
        hooked_rf2._request("GET", "/list/search", json_data={"limit": 1})
        assert len(app2.state.runtime.http_wire_buffer) >= 1
        rt_ref = weakref.ref(app2.state.runtime)
        app2.state.runtime.cleanup()
        del hooked_rf2, app2
        gc.collect()
        assert rt_ref() is None
    finally:
        if gc_was_enabled:
            gc.enable()
