"""Tests for multi-instance RF tokens, S1 instances, Splunk instances, and queue sync."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import patch

from soclens.config import (
    get_rf_token_instances,
    get_sentinelone_instances,
    get_splunk_instances,
)
from soclens.settings import (
    set_session_overrides,
    validate_settings_values,
)
from soclens.web import create_app
from tests.test_web_server import _auth_headers, _call_asgi


def _make_app(tmp_path: Path):
    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="test-token",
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
    monkeypatch.setattr("soclens.settings._DEFAULT_SETTINGS_PATH_OVERRIDE", tmp_path / "settings.json")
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
                        "triggered": "2026-11-28T18:00:00Z",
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
                    "triggered": "2026-11-28T18:00:00Z",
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
                        "createdAt": "2026-11-28T18:05:00Z",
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
                        "_time": "2026-11-28T18:10:00Z",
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
