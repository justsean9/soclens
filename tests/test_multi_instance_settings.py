"""Tests for multi-instance RF tokens, S1 instances, Splunk instances, and queue sync."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from soclens.core_config.config import (
    get_rf_token_instances,
    get_sentinelone_instances,
    get_splunk_instances,
)
from soclens.core_config.settings import (
    set_session_overrides,
    validate_settings_values,
)
from soclens.events import CACHE_SOURCE_S1
from soclens.web import create_app
from tests.test_web_server import _auth_headers, _call_asgi


def _make_app(tmp_path: Path):
    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="test-token",
        admin_enabled=True,
        session_state={"preload_alerts": False},
    )
    auth_headers = _auth_headers(app, "test-token")
    return app, app.state.runtime, auth_headers


def _req(app, auth_headers, method: str, path: str, *, json_body=None, query_string: str = ""):
    return asyncio.run(
        _call_asgi(
            app,
            method,
            path,
            headers=auth_headers,
            json_body=json_body,
            query_string=query_string,
        )
    )


def test_config_multi_instance_getters() -> None:
    overrides = {
        "rf_api_token": "rf-primary-tok",
        "rf_additional_tokens": json.dumps(
            [
                {
                    "id": "rf-org2",
                    "label": "Org 2 RF",
                    "api_token": "rf-tok-2",
                    "base_url": "https://api.recordedfuture.com",
                    "enabled": True,
                },
                {
                    "id": "rf-disabled",
                    "label": "Disabled RF",
                    "api_token": "rf-tok-3",
                    "enabled": False,
                },
            ]
        ),
        "s1_console_url": "https://s1-primary.example.net",
        "s1_api_token": "s1-primary-tok",
        "s1_instances": json.dumps(
            [
                {
                    "id": "s1-eu",
                    "label": "EU Console",
                    "console_url": "s1-eu.example.net",
                    "api_token": "s1-eu-tok",
                    "enabled": True,
                }
            ]
        ),
        "splunk_host": "https://splunk1.example.com:8089",
        "splunk_token": "sp-tok-1",
        "splunk_instances": json.dumps(
            [
                {
                    "id": "splunk-eu",
                    "label": "EU Splunk",
                    "host": "splunk2.example.com:8089",
                    "token": "sp-tok-2",
                    "enabled": True,
                }
            ]
        ),
    }
    try:
        set_session_overrides(overrides)
        rf_insts = get_rf_token_instances()
        assert [i.instance_id for i in rf_insts] == ["primary", "rf-org2"]
        assert len(get_rf_token_instances(include_disabled=True)) == 3

        s1_insts = get_sentinelone_instances()
        assert [i.instance_id for i in s1_insts] == ["primary", "s1-eu"]
        assert s1_insts[1].config.console_url == "https://s1-eu.example.net"

        sp_insts = get_splunk_instances()
        assert [i.instance_id for i in sp_insts] == ["primary", "splunk-eu"]
        assert sp_insts[1].config.host == "https://splunk2.example.com:8089"
    finally:
        set_session_overrides({k: None for k in overrides})


def test_validate_multi_instance_settings() -> None:
    errs = validate_settings_values({"rf_additional_tokens": "not-json"})
    assert len(errs) == 1
    errs2 = validate_settings_values({"s1_instances": json.dumps([{"timeout": "-5"}])})
    assert len(errs2) == 1
    ok_errs = validate_settings_values(
        {
            "rf_additional_tokens": json.dumps(
                [{"id": "rf-2", "label": "Org2", "api_token": "tok", "base_url": "https://api.recordedfuture.com"}]
            ),
            "s1_instances": json.dumps(
                [{"id": "s1-2", "label": "S1-2", "console_url": "https://s1.example.com", "api_token": "tok", "timeout": "30"}]
            ),
            "splunk_instances": json.dumps(
                [{"id": "sp-2", "label": "SP-2", "host": "https://sp.example.com:8089", "token": "tok"}]
            ),
        }
    )
    assert ok_errs == []


def test_settings_api_sanitizes_and_preserves_multi_instance_secrets(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("soclens.core_config.settings._DEFAULT_SETTINGS_PATH_OVERRIDE", tmp_path / "settings.json")
    app, runtime, auth_headers = _make_app(tmp_path)
    try:
        save_res = _req(
            app,
            auth_headers,
            "POST",
            "/api/settings",
            json_body={
                "settings": {
                    "rf_additional_tokens": json.dumps(
                        [
                            {
                                "id": "rf-2",
                                "label": "Secondary RF",
                                "api_token": "super-secret-rf-token-2",
                                "base_url": "https://api.recordedfuture.com",
                                "enabled": True,
                            }
                        ]
                    ),
                    "s1_instances": json.dumps(
                        [
                            {
                                "id": "s1-2",
                                "label": "Secondary S1",
                                "console_url": "https://s1-2.example.net",
                                "api_token": "super-secret-s1-token-2",
                                "enabled": True,
                            }
                        ]
                    ),
                    "splunk_instances": json.dumps(
                        [
                            {
                                "id": "splunk-2",
                                "label": "Secondary Splunk",
                                "host": "https://splunk2.example.com:8089",
                                "token": "super-secret-splunk-token-2",
                                "enabled": True,
                            }
                        ]
                    ),
                }
            },
        )
        assert save_res.status == 200
        body = save_res.json()
        raw_text = json.dumps(body)
        assert "super-secret-rf-token-2" not in raw_text
        assert "super-secret-s1-token-2" not in raw_text
        assert "super-secret-splunk-token-2" not in raw_text

        mi = body["multi_instances"]
        assert mi["rf_additional_tokens"][0]["cred_configured"] is True
        assert mi["s1_instances"][0]["cred_configured"] is True
        assert mi["splunk_instances"][0]["cred_configured"] is True

        # Update label with masked/empty secret -> existing secret must be preserved
        upd_res = _req(
            app,
            auth_headers,
            "POST",
            "/api/settings",
            json_body={
                "settings": {
                    "rf_additional_tokens": json.dumps(
                        [
                            {
                                "id": "rf-2",
                                "label": "Renamed RF 2",
                                "api_token": "********",
                                "base_url": "https://api.recordedfuture.com",
                                "enabled": True,
                            }
                        ]
                    )
                }
            },
        )
        assert upd_res.status == 200
        rf_insts = get_rf_token_instances()
        assert any(i.instance_id == "rf-2" and i.api_token == "super-secret-rf-token-2" for i in rf_insts)
    finally:
        runtime.cleanup()


def test_multi_instance_queue_sync_and_detail_routing(tmp_path: Path) -> None:
    class FakeRF:
        def __init__(self, inst: str) -> None:
            self.inst = inst

        def search_alerts_v3(self, limit: int = 100, **_kw):
            return {
                "data": [
                    {
                        "id": "shared-alert-id",
                        "title": f"RF Alert from {self.inst}",
                        "risk": {"score": 80},
                        "status": "New",
                        "triggered": (datetime.now(UTC) - timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                ],
                "counts": {"total": 1},
            }

        def search_playbook_alerts(self, limit: int = 100, **_kw):
            return {"data": [], "counts": {"total": 0}}

        def get_alert_v3(self, alert_id: str):
            return {
                "data": {
                    "id": alert_id,
                    "title": f"RF Detail from {self.inst}",
                    "status": "New",
                    "triggered": (datetime.now(UTC) - timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
            }

    class FakeS1:
        def __init__(self, inst: str) -> None:
            self.inst = inst

        def list_unified_alerts(self, limit: int = 100, **_kw):
            return [
                {
                    "id": f"s1-threat-{self.inst}",
                    "threatInfo": {
                        "threatName": f"S1 Threat {self.inst}",
                        "severity": "high",
                        "incidentStatus": "unresolved",
                        "createdAt": (datetime.now(UTC) - timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    },
                }
            ]

    class FakeES:
        def __init__(self, inst: str) -> None:
            self.inst = inst

        def query_findings_hybrid(self, limit: int = 100, **_kw):
            return {
                "items": [
                    {
                        "event_id": f"es-notable-{self.inst}",
                        "rule_name": f"ES Notable {self.inst}",
                        "urgency": "high",
                        "status_label": "New",
                        "_time": (datetime.now(UTC) - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                ]
            }

    app, runtime, auth_headers = _make_app(tmp_path)
    try:
        rf_clients = [("primary", "Primary RF", FakeRF("primary")), ("rf-2", "RF Org 2", FakeRF("rf-2"))]
        s1_clients = [("primary", "Primary S1", FakeS1("primary")), ("s1-2", "S1 Console 2", FakeS1("s1-2"))]
        es_clients = [("primary", "Primary ES", FakeES("primary")), ("splunk-2", "Splunk ES 2", FakeES("splunk-2"))]

        with (
            patch.object(runtime, "get_rf_clients", return_value=rf_clients),
            patch.object(runtime, "get_s1_clients", return_value=s1_clients),
            patch.object(runtime, "get_splunk_es_clients", return_value=es_clients),
            patch.object(
                runtime,
                "get_rf_client",
                side_effect=lambda instance_id=None: dict((cid, cli) for cid, _, cli in rf_clients).get(
                    instance_id or "primary"
                ),
            ),
            patch.object(runtime, "get_s1_client", return_value=s1_clients[0][2]),
            patch.object(runtime, "get_splunk_es_client", return_value=es_clients[0][2]),
        ):
            res = _req(
                app,
                auth_headers,
                "GET",
                "/api/queue",
                query_string="refresh=1&sources=recorded_future,sentinelone,splunk_es",
            )
            assert res.status == 200
            data = res.json()
            assert data["ok"] is True
            titles = {item["title"] for item in data["items"]}
            assert "RF Alert from primary" in titles
            assert "RF Alert from rf-2" in titles
            assert "S1 Threat primary" in titles
            assert "S1 Threat s1-2" in titles
            assert "ES Notable primary" in titles
            assert "ES Notable splunk-2" in titles
    finally:
        runtime.cleanup()


def test_per_instance_splunk_es_closing_schema(tmp_path: Path) -> None:
    class FakeES:
        def __init__(self, label: str) -> None:
            self.label = label

        def get_closing_schema(self, *, force_refresh: bool = False):
            return {
                "source": "live",
                "statuses": [{"value": "5", "label": f"Closed ({self.label})"}],
                "dispositions": [{"value": "disposition:1", "label": f"TP ({self.label})"}],
                "default_owner": "soc_analyst",
            }

    app, runtime, auth_headers = _make_app(tmp_path)
    try:
        es_map = {
            "primary": FakeES("primary"),
            "splunk-2": FakeES("splunk-2"),
        }
        with patch.object(
            runtime,
            "get_splunk_es_client",
            side_effect=lambda instance_id=None: es_map.get(instance_id or "primary"),
        ):
            r1 = _req(app, auth_headers, "GET", "/api/splunk-es/closing-schema")
            assert r1.status == 200
            d1 = r1.json()
            assert d1["instance_id"] == "primary"
            assert d1["statuses"][0]["label"] == "Closed (primary)"

            r2 = _req(app, auth_headers, "GET", "/api/splunk-es/closing-schema", query_string="instance_id=splunk-2")
            assert r2.status == 200
            d2 = r2.json()
            assert d2["instance_id"] == "splunk-2"
            assert d2["statuses"][0]["label"] == "Closed (splunk-2)"
    finally:
        runtime.cleanup()


def _make_stateful_s1_console(inst_id: str, cloud_alerts: list[dict[str, Any]], threats: list[dict[str, Any]]):
    """Build a realistic stateful S1 console stub returning affected=0 for unknown IDs."""

    class _StatefulS1:
        def __init__(self) -> None:
            self.instance_id = inst_id
            self.cloud_alerts = [dict(a) for a in cloud_alerts]
            self.threats = [dict(t) for t in threats]
            self.calls: list[tuple[str, Any]] = []

        def list_cloud_alerts(self, *, query: str | None = None, ids: Any = None, limit: int = 100, **_kw):
            self.calls.append(("list_cloud_alerts", {"query": query, "ids": list(ids) if ids else None}))
            rows = self.cloud_alerts
            if ids is not None:
                want = {str(x) for x in ids}
                rows = [r for r in rows if str(r.get("id") or "") in want]
            return [json.loads(json.dumps(r)) for r in rows[:limit]]

        def list_threats(self, *, query: str | None = None, ids: Any = None, limit: int = 100, **_kw):
            self.calls.append(("list_threats", {"query": query, "ids": list(ids) if ids else None}))
            rows = self.threats
            if ids is not None:
                want = {str(x) for x in ids}
                rows = [r for r in rows if str(r.get("id") or "") in want]
            return [json.loads(json.dumps(r)) for r in rows[:limit]]

        def list_unified_alerts(self, *, limit: int = 100, **_kw):
            out = []
            for r in self.threats:
                cp = json.loads(json.dumps(r))
                cp.setdefault("recordType", "threat")
                cp.setdefault("raw", json.loads(json.dumps(r)))
                out.append(cp)
            for a in self.cloud_alerts:
                cp = json.loads(json.dumps(a))
                cp["recordType"] = "cloud_alert"
                cp["raw"] = json.loads(json.dumps(a))
                out.append(cp)
            return out[:limit]

        def update_cloud_alert_verdict(self, alert_ids: Any, verdict: str) -> dict[str, Any]:
            ids_set = {str(x) for x in alert_ids}
            self.calls.append(("update_cloud_alert_verdict", (sorted(ids_set), verdict)))
            affected = 0
            for a in self.cloud_alerts:
                if str(a.get("id") or "") in ids_set:
                    ai = a.setdefault("alertInfo", {})
                    target_v = verdict.upper()
                    if ai.get("analystVerdict") != target_v:
                        ai["analystVerdict"] = target_v
                        a["analystVerdict"] = target_v
                        affected += 1
            return {"data": {"affected": affected}, "errors": []}

        def update_cloud_alert_incident_status(
            self, alert_ids: Any, status: str, *, step_through_in_progress: bool = True
        ) -> dict[str, Any]:
            ids_set = {str(x) for x in alert_ids}
            self.calls.append(
                (
                    "update_cloud_alert_incident_status",
                    (sorted(ids_set), status, step_through_in_progress),
                )
            )
            seq = ["in_progress", "resolved"] if (step_through_in_progress and status == "resolved") else [status]
            affected = 0
            for st in seq:
                affected = 0
                target_st = st.upper()
                for a in self.cloud_alerts:
                    if str(a.get("id") or "") in ids_set:
                        ai = a.setdefault("alertInfo", {})
                        if ai.get("incidentStatus") != target_st:
                            ai["incidentStatus"] = target_st
                            a["incidentStatus"] = target_st
                            affected += 1
            return {"data": {"affected": affected}, "errors": []}

        def update_threat_verdict(self, threat_ids: Any, verdict: str) -> dict[str, Any]:
            ids_set = {str(x) for x in threat_ids}
            self.calls.append(("update_threat_verdict", (sorted(ids_set), verdict)))
            affected = 0
            for t in self.threats:
                if str(t.get("id") or "") in ids_set:
                    ti = t.setdefault("threatInfo", {})
                    if ti.get("analystVerdict") != verdict:
                        ti["analystVerdict"] = verdict
                        t["analystVerdict"] = verdict
                        affected += 1
            return {"data": {"affected": affected}, "errors": []}

        def update_threat_incident_status(
            self, threat_ids: Any, status: str, *, step_through_in_progress: bool = True
        ) -> dict[str, Any]:
            ids_set = {str(x) for x in threat_ids}
            self.calls.append(
                ("update_threat_incident_status", (sorted(ids_set), status, step_through_in_progress))
            )
            seq = ["in_progress", "resolved"] if (step_through_in_progress and status == "resolved") else [status]
            affected = 0
            for st in seq:
                affected = 0
                for t in self.threats:
                    if str(t.get("id") or "") in ids_set:
                        ti = t.setdefault("threatInfo", {})
                        if ti.get("incidentStatus") != st:
                            ti["incidentStatus"] = st
                            t["incidentStatus"] = st
                            affected += 1
            return {"data": {"affected": affected}, "errors": []}

    return _StatefulS1()


def test_multi_instance_s1_cloud_alert_closeout_routes_and_syncs_cache(tmp_path: Path) -> None:
    """Custom S1 cloud alerts on secondary instances route accurately, sync cache/queue, and aggregate live views."""
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    now_iso_2 = (datetime.now(UTC) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    s1_primary = _make_stateful_s1_console(
        "primary",
        cloud_alerts=[
            {
                "id": "cld-pri-1",
                "alertInfo": {
                    "alertId": "cld-pri-1",
                    "alertName": "Primary Cloud Detection",
                    "incidentStatus": "UNRESOLVED",
                    "analystVerdict": "UNDEFINED",
                    "createdAt": now_iso_2,
                },
                "ruleInfo": {"name": "Primary Custom Rule", "severity": "medium"},
            }
        ],
        threats=[],
    )
    s1_secondary = _make_stateful_s1_console(
        "s1-2",
        cloud_alerts=[
            {
                "id": "cld-sec-1",
                "alertInfo": {
                    "alertId": "cld-sec-1",
                    "alertName": "Secondary STAR Custom Alert 1",
                    "incidentStatus": "UNRESOLVED",
                    "analystVerdict": "UNDEFINED",
                    "createdAt": now_iso,
                },
                "ruleInfo": {"name": "Secondary Custom Rule", "severity": "high"},
            },
            {
                "id": "cld-sec-2",
                "alertInfo": {
                    "alertId": "cld-sec-2",
                    "alertName": "Secondary STAR Custom Alert 2",
                    "incidentStatus": "UNRESOLVED",
                    "analystVerdict": "UNDEFINED",
                    "createdAt": now_iso_2,
                },
                "ruleInfo": {"name": "Secondary Custom Rule 2", "severity": "high"},
            },
        ],
        threats=[],
    )

    s1_map = {"primary": s1_primary, "s1-2": s1_secondary}
    s1_entries = [("primary", "Primary S1", s1_primary), ("s1-2", "Secondary S1", s1_secondary)]

    app, runtime, auth_headers = _make_app(tmp_path)
    try:
        with (
            patch.object(runtime, "get_s1_clients", return_value=s1_entries),
            patch.object(
                runtime,
                "get_s1_client",
                side_effect=lambda instance_id=None: s1_map.get(instance_id or "primary"),
            ),
            patch.object(
                runtime,
                "get_personal_s1_client",
                side_effect=lambda instance_id=None: s1_map.get(instance_id or "primary"),
            ),
        ):
            # 1. Queue refresh populates both instances with _instance_id & _instance_label
            q_res = _req(app, auth_headers, "GET", "/api/queue", query_string="refresh=1&sources=sentinelone")
            assert q_res.status == 200
            rows = {r["native_id"]: r for r in q_res.json()["items"]}
            assert rows["cld-sec-1"]["instance_id"] == "s1-2"
            assert rows["cld-sec-1"]["source_kind"] == "s1_cloud_alert"
            assert rows["cld-sec-1"]["status"] == "UNRESOLVED"

            # 2. Close cld-sec-1 WITHOUT explicit instance_id -> auto-resolved from alert_cache to s1-2
            c1 = _req(
                app,
                auth_headers,
                "POST",
                "/api/sentinelone/action",
                json_body={
                    "action": "close_case",
                    "target_type": "cloud_alert",
                    "ids": ["cld-sec-1"],
                    "verdict": "true_positive",
                    "status": "resolved",
                    "note": "Closed custom alert without explicit instance_id",
                    "double_confirmed": True,
                },
            )
            assert c1.status == 200, f"Expected 200, got {c1.status}: {c1.json()}"
            assert c1.json()["ok"] is True
            assert c1.json()["cache_updated"] is True
            # Primary console MUST NOT have been called for cld-sec-1
            assert not any("verdict" in c[0] or "status" in c[0] for c in s1_primary.calls)
            assert s1_secondary.cloud_alerts[0]["alertInfo"]["incidentStatus"] == "RESOLVED"
            assert s1_secondary.cloud_alerts[0]["alertInfo"]["analystVerdict"] == "TRUE_POSITIVE"

            # Verify nested raw.alertInfo inside alert_cache was updated too
            cached_s1 = runtime.alert_cache.get(CACHE_SOURCE_S1)
            assert cached_s1 is not None
            sec_cached = next(it for it in cached_s1.items if it.get("id") == "cld-sec-1")
            assert sec_cached["incidentStatus"] == "RESOLVED"
            assert sec_cached["alertInfo"]["incidentStatus"] == "RESOLVED"
            assert sec_cached["raw"]["alertInfo"]["incidentStatus"] == "RESOLVED"

            # Cached queue GET reflects RESOLVED immediately
            q_after = _req(app, auth_headers, "GET", "/api/queue", query_string="cached_only=1&sources=sentinelone")
            assert q_after.status == 200
            rows_after = {r["native_id"]: r for r in q_after.json()["items"]}
            assert rows_after["cld-sec-1"]["status"] == "RESOLVED"
            assert rows_after["cld-sec-2"]["status"] == "UNRESOLVED"

            # 3. Close cld-sec-2 WITH explicit instance_id="s1-2"
            c2 = _req(
                app,
                auth_headers,
                "POST",
                "/api/sentinelone/action",
                json_body={
                    "action": "close_case",
                    "target_type": "cloud_alert",
                    "ids": ["cld-sec-2"],
                    "verdict": "false_positive",
                    "status": "resolved",
                    "instance_id": "s1-2",
                    "double_confirmed": True,
                },
            )
            assert c2.status == 200
            assert s1_secondary.cloud_alerts[1]["alertInfo"]["incidentStatus"] == "RESOLVED"
            assert s1_secondary.cloud_alerts[1]["alertInfo"]["analystVerdict"] == "FALSE_POSITIVE"

            # 4. Live S1 workbench cloud view aggregates BOTH instances & tags provenance
            live_cloud = _req(
                app,
                auth_headers,
                "GET",
                "/api/sentinelone/threats",
                query_string="source=cloud&live=1",
            )
            assert live_cloud.status == 200
            live_rows = {it["id"]: it for it in live_cloud.json()["items"]}
            assert live_rows["cld-pri-1"]["_instance_id"] == "primary"
            assert live_rows["cld-sec-1"]["_instance_id"] == "s1-2"
            assert live_rows["cld-sec-1"]["_instance_label"] == "Secondary S1"
    finally:
        runtime.cleanup()


def test_s1_action_fails_loudly_when_affected_zero_on_wrong_instance_or_unmodified(tmp_path: Path) -> None:
    """Prevent silent false-success when S1 returns HTTP 200 with affected=0."""
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    s1_primary = _make_stateful_s1_console("primary", cloud_alerts=[], threats=[])
    s1_secondary = _make_stateful_s1_console(
        "s1-2",
        cloud_alerts=[
            {
                "id": "cld-sec-99",
                "alertInfo": {
                    "alertId": "cld-sec-99",
                    "alertName": "Custom Rule Only On Secondary",
                    "incidentStatus": "UNRESOLVED",
                    "analystVerdict": "UNDEFINED",
                    "createdAt": now_iso,
                },
                "ruleInfo": {"name": "Custom Rule Only On Secondary", "severity": "high"},
            }
        ],
        threats=[],
    )

    s1_map = {"primary": s1_primary, "s1-2": s1_secondary}
    s1_entries = [("primary", "Primary S1", s1_primary), ("s1-2", "Secondary S1", s1_secondary)]

    app, runtime, auth_headers = _make_app(tmp_path)
    try:
        with (
            patch.object(runtime, "get_s1_clients", return_value=s1_entries),
            patch.object(
                runtime,
                "get_personal_s1_client",
                side_effect=lambda instance_id=None: s1_map.get(instance_id or "primary"),
            ),
        ):
            # Seed cache so we verify failed wrong-instance call does NOT mutate local cache
            q_res = _req(app, auth_headers, "GET", "/api/queue", query_string="refresh=1&sources=sentinelone")
            assert q_res.status == 200

            # Force wrong instance "primary" -> primary returns affected=0 & alert isn't on primary
            bad = _req(
                app,
                auth_headers,
                "POST",
                "/api/sentinelone/action",
                json_body={
                    "action": "close_case",
                    "target_type": "cloud_alert",
                    "ids": ["cld-sec-99"],
                    "verdict": "true_positive",
                    "status": "resolved",
                    "instance_id": "primary",
                    "double_confirmed": True,
                },
            )
            assert bad.status == 400
            bad_json = bad.json()
            assert bad_json["ok"] is False
            assert "affected=0" in bad_json["error"]
            assert "not found" in bad_json["error"].lower()

            # Cache and secondary console must STILL show UNRESOLVED
            assert s1_secondary.cloud_alerts[0]["alertInfo"]["incidentStatus"] == "UNRESOLVED"
            cached_s1 = runtime.alert_cache.get(CACHE_SOURCE_S1)
            assert cached_s1 is not None
            sec_cached = next(it for it in cached_s1.items if it.get("id") == "cld-sec-99")
            assert sec_cached["alertInfo"]["incidentStatus"] == "UNRESOLVED"

            # Close on right instance -> succeeds; then idempotent re-close when affected=0
            # MUST still succeed because readback confirms RESOLVED + TRUE_POSITIVE on s1-2
            ok_first = _req(
                app,
                auth_headers,
                "POST",
                "/api/sentinelone/action",
                json_body={
                    "action": "close_case",
                    "target_type": "cloud_alert",
                    "ids": ["cld-sec-99"],
                    "verdict": "true_positive",
                    "status": "resolved",
                    "instance_id": "s1-2",
                    "double_confirmed": True,
                },
            )
            assert ok_first.status == 200
            assert ok_first.json()["ok"] is True

            ok_reclose = _req(
                app,
                auth_headers,
                "POST",
                "/api/sentinelone/action",
                json_body={
                    "action": "close_case",
                    "target_type": "cloud_alert",
                    "ids": ["cld-sec-99"],
                    "verdict": "true_positive",
                    "status": "resolved",
                    "instance_id": "s1-2",
                    "double_confirmed": True,
                },
            )
            assert ok_reclose.status == 200
            assert ok_reclose.json()["ok"] is True

            # Minimal client without ids= readback returning affected=0 must also fail 400
            class _ZeroNoReadback:
                def update_cloud_alert_verdict(self, alert_ids: Any, verdict: str):
                    return {"data": {"affected": 0}, "errors": []}

                def update_cloud_alert_incident_status(self, alert_ids: Any, status: str, **_kw):
                    return {"data": {"affected": 0}, "errors": []}

            with patch.object(runtime, "get_personal_s1_client", return_value=_ZeroNoReadback()):
                zero_fail = _req(
                    app,
                    auth_headers,
                    "POST",
                    "/api/sentinelone/action",
                    json_body={
                        "action": "close_case",
                        "target_type": "cloud_alert",
                        "ids": ["cld-zero-no-readback"],
                        "verdict": "true_positive",
                        "status": "resolved",
                        "instance_id": "s1-2",
                        "double_confirmed": True,
                    },
                )
                assert zero_fail.status == 400
                assert zero_fail.json()["ok"] is False
                assert "affected=0" in zero_fail.json()["error"]
    finally:
        runtime.cleanup()


def test_queue_closeout_js_preserves_instance_id_and_routes_s1_cloud_alerts() -> None:
    """Execute queue_closeout.js in Node VM to verify instance_id preservation & per-instance S1 closeout."""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node binary unavailable for queue_closeout.js VM check")

    queue_js = Path(__file__).resolve().parent.parent / "soclens" / "web" / "static" / "views" / "queue_closeout.js"
    node_script = """
const fs = require("fs");
const vm = require("vm");
const queueJsPath = process.argv[1];
const code = fs.readFileSync(queueJsPath, "utf8");

function makeClassList(node) {
  const set = new Set();
  return {
    add: (...cls) => { for (const c of cls) if (c) set.add(c); node.className = Array.from(set).join(" "); },
    remove: (...cls) => { for (const c of cls) set.delete(c); node.className = Array.from(set).join(" "); },
    toggle: (c, force) => {
      const has = set.has(c);
      const want = force === undefined ? !has : Boolean(force);
      if (want) set.add(c); else set.delete(c);
      node.className = Array.from(set).join(" ");
      return want;
    },
    contains: (c) => set.has(c),
  };
}

function makeNode(tag, id) {
  const listeners = new Map();
  let _id = id || "";
  const node = {
    tagName: String(tag || "div").toUpperCase(),
    className: "",
    type: "",
    textContent: "",
    _innerHTML: "",
    value: "",
    checked: false,
    disabled: false,
    selectedIndex: 0,
    options: [{ text: "Resolved", value: "resolved" }],
    dataset: {},
    style: {},
    children: [],
    parentNode: null,
    addEventListener: (ev, fn) => {
      if (!listeners.has(ev)) listeners.set(ev, []);
      listeners.get(ev).push(fn);
    },
    dispatchEvent: async (evObj) => {
      const name = typeof evObj === "string" ? evObj : evObj.type;
      const e = typeof evObj === "string" ? { type: name, preventDefault: () => {}, stopPropagation: () => {} } : evObj;
      if (!e.target) e.target = node;
      for (const fn of (listeners.get(name) || [])) {
        await fn(e);
      }
    },
    click: () => node.dispatchEvent("click"),
    focus: () => {},
    scrollIntoView: () => {},
    setAttribute: (k, v) => { if (k === "id") node.id = String(v); },
    getAttribute: () => null,
    appendChild: (ch) => {
      if (ch) {
        ch.parentNode = node;
        node.children.push(ch);
        if (ch.id) elements[ch.id] = ch;
      }
      return ch;
    },
    insertBefore: (ch) => node.appendChild(ch),
    removeChild: (ch) => { node.children = node.children.filter((x) => x !== ch); },
    querySelectorAll: () => [],
    querySelector: () => null,
    contains: () => false,
    closest: () => null,
  };
  Object.defineProperty(node, "id", {
    get: () => _id,
    set: (v) => {
      _id = String(v || "");
      if (_id) elements[_id] = node;
    },
  });
  node.classList = makeClassList(node);
  Object.defineProperty(node, "lastChild", {
    get: () => (node.children.length ? node.children[node.children.length - 1] : null),
  });
  Object.defineProperty(node, "innerHTML", {
    get: () => node._innerHTML,
    set: (v) => { node._innerHTML = String(v || ""); if (node._innerHTML === "") node.children = []; },
  });
  return node;
}

function walkNodes(root, acc = []) {
  if (!root || typeof root !== "object") return acc;
  acc.push(root);
  for (const ch of (root.children || [])) walkNodes(ch, acc);
  return acc;
}

const elements = {};
function getEl(id) {
  if (!elements[id]) elements[id] = makeNode("div", id);
  return elements[id];
}
getEl("qTenant").value = "ALL";
getEl("qSeverity").value = "ALL";
getEl("qStateFilter").value = "ALL";
getEl("qVerdict").value = "ALL";
getEl("s1CloseStatus").value = "resolved";
getEl("s1CloseVerdict").value = "true_positive";
getEl("cmTicketNote").value = "Closed multi-instance custom alert";
getEl("cmProposeLearning").checked = false;

const rawQueueRows = [
  {
    event_key: "s1_cloud_alert::tenant-b::cld-sec-100",
    native_id: "cld-sec-100",
    source: "S1",
    source_kind: "s1_cloud_alert",
    instance_id: "s1-sec",
    instance_label: "Secondary S1",
    tenant: "tenant-b",
    title: "Custom Rule On Secondary Console",
    severity: "high",
    status: "UNRESOLVED",
    timestamp: "2026-11-30T12:00:00Z",
    raw: {
      id: "cld-sec-100",
      recordType: "cloud_alert",
      _instance_id: "s1-sec",
      _instance_label: "Secondary S1",
      alertInfo: { alertId: "cld-sec-100", incidentStatus: "UNRESOLVED", analystVerdict: "UNDEFINED" },
      ruleInfo: { name: "Custom Rule On Secondary Console" },
    },
  },
  {
    event_key: "s1_cloud_alert::tenant-a::cld-pri-100",
    native_id: "cld-pri-100",
    source: "S1",
    source_kind: "s1_cloud_alert",
    instance_id: "primary",
    instance_label: "Primary S1",
    tenant: "tenant-a",
    title: "Custom Rule On Primary Console",
    severity: "medium",
    status: "UNRESOLVED",
    timestamp: "2026-11-30T11:50:00Z",
    raw: {
      id: "cld-pri-100",
      recordType: "cloud_alert",
      _instance_id: "primary",
      _instance_label: "Primary S1",
      alertInfo: { alertId: "cld-pri-100", incidentStatus: "UNRESOLVED", analystVerdict: "UNDEFINED" },
      ruleInfo: { name: "Custom Rule On Primary Console" },
    },
  },
];

let registeredView = null;
let capturedItems = [];
const apiCalls = [];
const toasts = [];
let failNextClose = false;

const apiObj = {
  generateId: (p) => (p || "id") + "-1",
  formatTs: (s) => String(s || ""),
  apiFetch: async (path, opts) => {
    const body = opts && opts.body ? JSON.parse(JSON.stringify(opts.body)) : null;
    apiCalls.push({ method: (opts && opts.method) || "GET", path, body });
    if (String(path).startsWith("/api/queue/panels")) return { ok: true, panels: [], events: [] };
    if (String(path).startsWith("/api/queue/chats")) return { ok: true, chats: [{ chat_id: "default", title: "Main", panel_count: 0 }] };
    if (String(path).startsWith("/api/queue/detail")) return { ok: true, detail: { summary: [], notes: [] } };
    if (String(path).startsWith("/api/queue")) return { ok: true, items: rawQueueRows, source_errors: {}, cache_ages: {}, counts_by_source: {} };
    if (path === "/api/sentinelone/action") {
      if (failNextClose) {
        const err = new Error("SentinelOne returned affected=0 for cloud alert ID(s) cld-pri-100");
        err.status = 400;
        throw err;
      }
      return { ok: true, action: body.action, cache_updated: true };
    }
    return { ok: true };
  },
};

const shellObj = {
  getState: () => ({ activeView: "queue-chat", timezone: "UTC", dryRun: false, settings: {} }),
  isDryRun: () => false,
  isKillSwitchActive: () => false,
  showToast: (msg) => { toasts.push(String(msg || "")); },
  setQueueItems: (items) => { capturedItems = items.slice(); },
  findQueueItem: (id) => capturedItems.find((x) => x.id === id || x.event_key === id || x.native_id === id) || null,
  getAnalystIdentity: () => ({ analyst_id: "alice", display_name: "Alice" }),
  getChatVisibilityPrefs: () => ({ showThinking: true, showTools: true, showMatchedFindings: true }),
  setChatVisibilityPrefs: () => {},
  consumePendingPivot: () => null,
  copyText: async () => true,
  countLines: (s) => String(s || "").split(/\\r?\\n/).length,
  escapeHtml: (s) => String(s || ""),
  formatTimeOnly: (s) => String(s || ""),
  formatTimestamp: (s) => String(s || ""),
  getTabClientId: () => "tab-1",
  promptUserUnlock: () => {},
  registerCloseModalHandler: () => {},
  renderSafeMarkdown: (s) => String(s || ""),
  switchView: () => {},
};

const viewsObj = {
  register: (_name, viewDef) => { registeredView = viewDef; },
};

const ctx = {
  console,
  setTimeout,
  clearTimeout,
  URLSearchParams,
  URL,
  encodeURIComponent,
  decodeURIComponent,
  window: {
    addEventListener: () => {},
    location: { search: "" },
    SOCLensViews: viewsObj,
    SOCLensAPI: apiObj,
    SOCLensCtxMenu: null,
    SOCLensShell: shellObj,
  },
  document: {
    getElementById: getEl,
    createElement: (tag) => makeNode(tag, ""),
    createTextNode: (t) => { const n = makeNode("#text", ""); n.textContent = String(t || ""); return n; },
    querySelectorAll: () => [],
    addEventListener: () => {},
    activeElement: null,
  },
  localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  SOCLensAPI: apiObj,
  SOCLensShell: shellObj,
  SOCLensViews: viewsObj,
};
ctx.window.document = ctx.document;
ctx.globalThis = ctx;
vm.runInNewContext(fs.readFileSync(require("path").join(require("path").dirname(queueJsPath), "queue", "models_and_normalizers.js"), "utf8"), ctx);
vm.runInNewContext(code, ctx);

(async () => {
  await registeredView.init(shellObj);
  await new Promise((r) => setTimeout(r, 30));

  const secItem = capturedItems.find((x) => x.native_id === "cld-sec-100");
  if (!secItem) throw new Error("Missing secondary S1 cloud alert after loadQueue");
  if (secItem.instance_id !== "s1-sec") throw new Error("normalizeQueueItem dropped instance_id: " + secItem.instance_id);
  if (secItem.instance_label !== "Secondary S1") throw new Error("normalizeQueueItem dropped instance_label: " + secItem.instance_label);
  if (secItem.source_kind !== "s1_cloud_alert") throw new Error("Wrong source_kind: " + secItem.source_kind);

  // 1. Click row Close button for secondary custom alert and submit modal
  const tbodyNodes = walkNodes(getEl("queueTableBody"));
  const closeBtns = tbodyNodes.filter((n) => n.tagName === "BUTTON" && n.textContent === "Close");
  if (closeBtns.length < 2) throw new Error("Expected 2 row Close buttons, got " + closeBtns.length);
  await closeBtns[0].click();
  await new Promise((r) => setTimeout(r, 15));

  getEl("s1CloseStatus").value = "resolved";
  getEl("s1CloseVerdict").value = "true_positive";
  getEl("cmTicketNote").value = "Closing secondary custom alert";
  await getEl("cmSubmitBtn").click();
  await new Promise((r) => setTimeout(r, 20));

  const firstCloseCall = apiCalls.find((c) => c.path === "/api/sentinelone/action");
  if (!firstCloseCall || !firstCloseCall.body) throw new Error("No /api/sentinelone/action POST sent");
  if (firstCloseCall.body.target_type !== "cloud_alert") throw new Error("Expected target_type=cloud_alert, got " + firstCloseCall.body.target_type);
  if (firstCloseCall.body.instance_id !== "s1-sec") throw new Error("Expected instance_id=s1-sec, got " + firstCloseCall.body.instance_id);
  if (secItem.lifecycle !== "CLOSED") throw new Error("Expected secItem.lifecycle=CLOSED after 200 close");

  // 2. Bulk select BOTH items across different S1 instances and verify per-instance batching
  apiCalls.length = 0;
  const checkboxes = tbodyNodes.filter((n) => n.tagName === "INPUT" && n.type === "checkbox");
  if (checkboxes.length < 2) throw new Error("Expected 2 row checkboxes");
  for (const cb of checkboxes.slice(0, 2)) {
    cb.checked = true;
    await cb.dispatchEvent("change");
  }
  await getEl("bulkCloseBtn").click();
  await new Promise((r) => setTimeout(r, 15));
  getEl("s1CloseStatus").value = "resolved";
  getEl("s1CloseVerdict").value = "true_positive";
  await getEl("cmSubmitBtn").click();
  await new Promise((r) => setTimeout(r, 20));

  const batchCalls = apiCalls.filter((c) => c.path === "/api/sentinelone/action");
  if (batchCalls.length !== 2) throw new Error("Expected 2 per-instance S1 batch calls, got " + batchCalls.length);
  const insts = batchCalls.map((c) => c.body.instance_id).sort();
  if (insts.join(",") !== "primary,s1-sec") throw new Error("Unexpected batched instances: " + insts.join(","));

  // 3. When backend returns 400 (e.g. affected=0), item MUST stay OPEN and show Closeout failed toast
  const priItem = capturedItems.find((x) => x.native_id === "cld-pri-100");
  priItem.lifecycle = "OPEN";
  failNextClose = true;
  await closeBtns[1].click();
  await new Promise((r) => setTimeout(r, 15));
  await getEl("cmSubmitBtn").click();
  await new Promise((r) => setTimeout(r, 20));
  if (priItem.lifecycle !== "OPEN") throw new Error("Failed closeout should keep item OPEN, got " + priItem.lifecycle);
  if (!toasts.some((t) => t.startsWith("Closeout failed:"))) throw new Error("Missing Closeout failed toast: " + JSON.stringify(toasts));
})().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
"""
    proc = subprocess.run(
        [node_bin, "-e", node_script, str(queue_js)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"queue_closeout.js VM check failed: {proc.stderr or proc.stdout}"

