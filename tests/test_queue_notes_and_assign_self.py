"""Comprehensive tests for unified queue notes, direct note creation, assign-to-self, and RF user mappings."""

from __future__ import annotations

import asyncio
import copy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from soclens.connectors.recorded_future import RecordedFutureClient
from soclens.connectors.recorded_future.user_mapping import (
    auto_map_rf_users,
    match_analyst_to_rf_user,
)
from soclens.connectors.sentinelone import SentinelOneClient
from soclens.connectors.splunk import SplunkClient
from soclens.connectors.splunk_es import SplunkESClient, SplunkESError
from soclens.core_config.config import SentinelOneConfig
from soclens.events import CACHE_SOURCE_S1
from soclens.storage_repos import DatabaseConfig, StorageManager
from soclens.web import create_app
from tests.test_web_server import _auth_headers, _call_asgi


def _make_resp(status_code: int, payload: Any) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = payload
    resp.text = ""
    return resp


def _setup_user_and_unlock(
    app: Any,
    bootstrap_token: str,
    *,
    analyst_id: str,
    password: str = "Sup3rS3curePass!",
    display_name: str = "",
    splunk_es_user: str = "",
    rf_user: str = "",
) -> dict[str, str]:
    """Create/unlock an individual analyst profile in an isolated session and return headers."""
    sess_hdrs = _auth_headers(app, bootstrap_token)
    r = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/user/auth/setup",
            headers=sess_hdrs,
            json_body={"analyst_id": analyst_id, "password": password},
        )
    )
    assert r.status == 200, r.text
    if r.set_cookies:
        cookie = r.set_cookies[0].split(";", 1)[0]
        user_hdrs = {**sess_hdrs, "Cookie": cookie}
    else:
        user_hdrs = dict(sess_hdrs)

    prof_body: dict[str, Any] = {"analyst_id": analyst_id}
    if display_name:
        prof_body["display_name"] = display_name
    if splunk_es_user:
        prof_body["splunk_es_user"] = splunk_es_user
    if rf_user:
        prof_body["rf_user"] = rf_user
    rp = asyncio.run(
        _call_asgi(app, "POST", "/api/user/profile", headers=user_hdrs, json_body=prof_body)
    )
    assert rp.status == 200, rp.text
    return user_hdrs


def _save_personal_cred(
    app: Any,
    user_hdrs: dict[str, str],
    *,
    service: str,
    secret: str,
    username: str = "",
    instance_id: str = "primary",
) -> None:
    secret_field = "token" if service == "splunk" else "api_token"
    res = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/user/credentials",
            headers=user_hdrs,
            json_body={
                "service": service,
                "instance_id": instance_id,
                "username": username,
                secret_field: secret,
            },
        )
    )
    assert res.status == 200, res.text


# ---------------------------------------------------------------------------
# 1. Client unit coverage (S1 list_threat_notes, RF assignees, ES notes hybrid)
# ---------------------------------------------------------------------------


def test_s1_list_threat_notes_and_normalize_alert_notes() -> None:
    sess = MagicMock()
    sess.request.return_value = _make_resp(
        200,
        {
            "data": [
                {
                    "id": "n-1",
                    "text": "Checked parent process tree",
                    "creatorName": "Alice",
                    "createdAt": "2026-11-28T10:00:00Z",
                }
            ],
            "pagination": {"nextCursor": None},
            "errors": [],
        },
    )
    s1 = SentinelOneClient(
        config=SentinelOneConfig(console_url="https://s1.example.invalid", api_token="s1-tok"),
        session=sess,
    )
    notes = s1.list_threat_notes("thr/123")
    assert len(notes) == 1
    assert notes[0]["text"] == "Checked parent process tree"
    assert "/threats/thr%2F123/notes" in sess.request.call_args.kwargs["url"]

    with pytest.raises(ValueError, match="non-empty"):
        s1.list_threat_notes("   ")

    norm = s1.normalize_alert(
        {
            "id": "thr-1",
            "threatInfo": {
                "threatName": "Mimikatz",
                "incidentStatus": "unresolved",
                "noteExists": True,
                "createdAt": "2026-11-28T09:00:00Z",
            },
            "notes": [
                {"id": "n-inline", "text": "Inline S1 note", "creatorName": "Bob", "createdAt": "2026-11-28T09:30:00Z"}
            ],
        }
    )
    assert norm["noteExists"] is True
    assert norm["notes_count"] == 1
    assert norm["notes"][0]["text"] == "Inline S1 note"
    assert norm["latest_note"] == "Bob: Inline S1 note"


def test_rf_get_playbook_alert_assignees_and_discover_users() -> None:
    sess = MagicMock()
    sess.request.return_value = _make_resp(
        200,
        {
            "status": {"status_code": "Ok"},
            "data": [
                {"id": "uhash:alice", "name": "Alice Analyst", "email": "alice@soc.example"},
                {"id": "uhash:bob", "name": "Bob Analyst", "email": "bob@soc.example"},
            ],
        },
    )
    rf = RecordedFutureClient(api_token="rf-tok", session=sess)
    pb_users = rf.get_playbook_alert_assignees()
    assert [u["id"] for u in pb_users] == ["uhash:alice", "uhash:bob"]
    assert pb_users[0]["username"] == "alice"

    discovered = rf.discover_rf_users(
        observed_alerts=[
            {
                "id": "rf-1",
                "assignee": {"id": "uhash:carol", "name": "Carol Tier2", "email": "carol@soc.example"},
            }
        ]
    )
    ids = {u["id"] for u in discovered}
    assert {"uhash:alice", "uhash:bob", "uhash:carol"}.issubset(ids)


def test_es_notes_normalization_and_hybrid_404_fallback() -> None:
    sp = MagicMock(spec=SplunkClient)
    sp.app = "SplunkEnterpriseSecuritySuite"
    sp.host = "https://es.example.invalid:8089"
    # First call (create_note MC v2) -> 404, second call (update_notable fallback) -> 200
    sp._request.side_effect = [
        _make_resp(404, {"message": "MC v2 disabled"}),
        _make_resp(200, {"success": True, "ruleUIDs": ["ev-legacy-1"]}),
    ]
    es = SplunkESClient(splunk_client=sp)
    res_add = es.add_note_hybrid("ev-legacy-1", "Legacy notable note")
    assert res_add["backend"] == "spl_fallback"
    assert sp._request.call_args_list[1].args[1].startswith("/services/notable_update")
    assert sp._request.call_args_list[1].kwargs["data"]["comment"] == "Legacy notable note"

    # Non-404 error still raises SplunkESError
    sp._request.side_effect = [_make_resp(500, {"message": "Server boom"})]
    with pytest.raises(SplunkESError):
        es.add_note_hybrid("ev-legacy-1", "Should fail")

    # list_notes_hybrid 404 -> incident_review SPL search fallback
    sp._request.side_effect = [_make_resp(404, {"message": "Not found"})]
    sp.run_search.return_value = {
        "status": "success",
        "results": [
            {
                "_cd": "1:2",
                "comment": "Reviewed in legacy ES",
                "reviewer": "jdoe",
                "_time": "2026-11-28T08:00:00Z",
            }
        ],
    }
    res_list = es.list_notes_hybrid("ev-legacy-1")
    assert res_list["backend"] == "spl_fallback"
    assert res_list["items"][0]["content"] == "Reviewed in legacy ES"


# ---------------------------------------------------------------------------
# 2. Storage & API RF User-to-Analyst Mapping Tests
# ---------------------------------------------------------------------------


def test_storage_and_auto_map_rf_user_mappings(tmp_path: Path) -> None:
    sm = StorageManager(DatabaseConfig(backend="sqlite", sqlite_path=str(tmp_path / "map.db")))
    sm.ensure_schema()

    sm.create_or_update_user_profile("alice", display_name="Alice Smith", rf_user="uhash:alice")
    sm.create_or_update_user_profile("bob", display_name="Robert Jones")

    assert sm.resolve_rf_user_for_analyst("alice") == "uhash:alice"

    m = sm.upsert_rf_user_mapping(
        "bob",
        instance_id="primary",
        rf_user_id="uhash:bob",
        rf_email="bob@soc.example",
        rf_display_name="Bob Jones",
        source="manual",
        confidence=1.0,
        locked=True,
    )
    assert m["locked"] is True
    assert sm.resolve_rf_user_for_analyst("bob") == "uhash:bob"
    assert sm.resolve_rf_user_for_analyst("bob", instance_id="rf-secondary") == "uhash:bob"
    assert sm.get_user_profile("bob")["rf_user"] == "uhash:bob"

    # Respect locked mapping when auto-mapping attempts overwrite
    res_locked = sm.upsert_rf_user_mapping(
        "bob",
        instance_id="primary",
        rf_user_id="uhash:wrong-bob",
        source="auto",
        confidence=0.8,
        locked=False,
        respect_locked=True,
    )
    assert res_locked["rf_user_id"] == "uhash:bob"

    # Match logic check
    hit = match_analyst_to_rf_user(
        {"analyst_id": "carol", "display_name": "Carol King", "splunk_es_user": "cking"},
        [{"id": "uhash:carol", "name": "Carol King", "email": "carol@corp.com", "username": "carol"}],
    )
    assert hit is not None
    assert hit[0]["id"] == "uhash:carol"
    assert hit[1] >= 0.9

    assert sm.delete_rf_user_mapping("bob", instance_id="primary") is True
    assert sm.resolve_rf_user_for_analyst("bob") == ""


def test_rf_user_mapping_endpoints_discover_auto_map_and_rbac(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SOCLENS_WORKSPACE_DIR", str(tmp_path / "ws"))

    class _FakeGlobalRF(RecordedFutureClient):
        def __init__(self) -> None:
            super().__init__(api_token="global-rf-tok")

        def get_playbook_alert_assignees(self) -> list[dict[str, str]]:
            return [
                {
                    "id": "uhash:alice-rf",
                    "name": "Alice Tester",
                    "username": "alice",
                    "email": "alice@corp.local",
                },
                {
                    "id": "uhash:bob-rf",
                    "name": "Bob Tester",
                    "username": "bob",
                    "email": "bob@corp.local",
                },
            ]

    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="map-tok",
        session_state={"rf_client": _FakeGlobalRF()},
    )
    alice_hdrs = _setup_user_and_unlock(
        app, "map-tok", analyst_id="alice", display_name="Alice Tester"
    )

    # Auto-map own user (non-admin allowed for self)
    r_auto = asyncio.run(
        _call_asgi(app, "POST", "/api/rf/user-mappings/auto-map", headers=alice_hdrs, json_body={})
    )
    assert r_auto.status == 200, r_auto.text
    auto_json = r_auto.json()
    assert auto_json["matched_count"] >= 1
    assert any(m["analyst_id"] == "alice" and m["rf_user_id"] == "uhash:alice-rf" for m in auto_json["mappings"])

    # Discover endpoint returns portal users
    r_disc = asyncio.run(
        _call_asgi(app, "GET", "/api/rf/user-mappings", query_string="discover=1", headers=alice_hdrs)
    )
    assert r_disc.status == 200
    assert len(r_disc.json()["discovered_users"]) == 2

    # Non-admin cannot map another analyst
    r_forbidden = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/rf/user-mappings",
            headers=alice_hdrs,
            json_body={"analyst_id": "bob", "rf_user_id": "uhash:bob-rf"},
        )
    )
    assert r_forbidden.status == 403

    # Self-update via /api/user/profile persists RF user mapping cleanly
    r_prof = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/user/profile",
            headers=alice_hdrs,
            json_body={"analyst_id": "alice", "rf_user": "uhash:alice-override"},
        )
    )
    assert r_prof.status == 200
    assert r_prof.json()["profile"]["rf_user"] == "uhash:alice-override"
    assert r_prof.json()["rf_user_mapping"]["rf_user_id"] == "uhash:alice-override"

    # auto-map with respect_locked=True does NOT clobber manual profile override
    auto_map_rf_users(app.state.runtime, analyst_id="alice", respect_locked=True)
    assert app.state.runtime.storage.resolve_rf_user_for_analyst("alice") == "uhash:alice-override"


# ---------------------------------------------------------------------------
# 3. Unified Queue Notes + Direct Note + Assign to Self + Token Policy E2E
# ---------------------------------------------------------------------------


def test_queue_includes_notes_direct_notes_and_assign_self_strict_token_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify:
    - Queue & Queue Detail include notes for ES, S1, RF Classic, and RF Playbook.
    - Re-poll preserves hydrated notes & S1 attribution.
    - Add Note works directly across sources without closing; respects --dry-run and token rules.
    - Assign to Self sets assignee + In Progress:
      * S1: MUST use personal S1 token (global forbidden even when configured)
      * ES: MUST use personal ES token (global forbidden even when configured)
      * RF: uses personal RF token if set; otherwise falls back to global RF token + RF user mapping
            (and rejects cleanly with 400 requires_rf_user_mapping if unmapped on global fallback).
    """
    monkeypatch.setenv("SOCLENS_WORKSPACE_DIR", str(tmp_path / "ws"))

    calls_es: list[tuple[str, str, dict[str, Any]]] = []
    calls_s1: list[tuple[str, str, dict[str, Any]]] = []
    calls_rf: list[tuple[str, str, dict[str, Any]]] = []
    pb_server_state: dict[str, Any] = {
        "status": "New",
        "assignee": "",
        "logs": [
            {
                "id": "pb-log-1",
                "author_name": "RF Analyst",
                "created": (datetime.now(UTC) - timedelta(minutes=14)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "log_entry": "Playbook domain verified malicious",
            }
        ],
    }

    class _SyncES:
        def __init__(self, tok: str = "global-es-tok", user: str = "svc_es") -> None:
            self.tok = tok
            self.user = user

        def query_findings_hybrid(self, **_kw: Any) -> dict[str, Any]:
            return {
                "items": [
                    {
                        "event_id": "es-note-1",
                        "finding_id": "es-note-1",
                        "rule_title": "Suspicious Kerberoasting",
                        "urgency": "high",
                        "status": 1,
                        "status_label": "New",
                        "owner": "unassigned",
                        "comment": "Initial ES notable comment",
                        "notes": [
                            {
                                "id": "es-n1",
                                "content": "Initial ES notable comment",
                                "author": "siem_bot",
                                "create_time": "2026-11-28T09:00:00Z",
                            }
                        ],
                        "notes_count": 1,
                        "latest_note": "siem_bot: Initial ES notable comment",
                        "_time": (datetime.now(UTC) - timedelta(minutes=25)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "source_backend": "mc_v2",
                    }
                ],
                "total": 1,
            }

        def list_notes_hybrid(self, record_id: str) -> dict[str, Any]:
            calls_es.append(("list_notes_hybrid", self.tok, {"record_id": record_id}))
            return {
                "items": [
                    {
                        "id": "es-n1",
                        "content": "Initial ES notable comment",
                        "author": "siem_bot",
                        "create_time": "2026-11-28T09:00:00Z",
                    },
                    {
                        "id": "es-n2",
                        "content": "Live ES MC v2 note",
                        "author": "tier1_op",
                        "create_time": "2026-11-28T10:00:00Z",
                    },
                ],
                "total": 2,
                "backend": "mc_v2",
            }

        def add_note_hybrid(self, record_id: str, content: str, *, title: str | None = None) -> dict[str, Any]:
            calls_es.append(("add_note_hybrid", self.tok, {"record_id": record_id, "content": content, "title": title}))
            return {"id": "es-added-1", "content": content, "backend": "mc_v2"}

        def triage_findings_hybrid(
            self,
            finding_ids: list[str],
            *,
            status: Any = None,
            owner: str | None = None,
            note: str | None = None,
            step_through_in_progress: bool = True,
        ) -> dict[str, Any]:
            calls_es.append(
                (
                    "triage_findings_hybrid",
                    self.tok,
                    {
                        "finding_ids": list(finding_ids),
                        "status": status,
                        "owner": owner,
                        "note": note,
                        "step_through_in_progress": step_through_in_progress,
                    },
                )
            )
            return {"ok": True}

        def get_current_user(self) -> str:
            return self.user

        def _resolve_status_label_and_code(self, status_val: Any) -> tuple[str, str]:
            return ("In Progress", "2")

    class _SyncS1:
        def __init__(self, tok: str = "global-s1-tok") -> None:
            self.tok = tok

        def list_unified_alerts(self, **_kw: Any) -> list[dict[str, Any]]:
            return [
                {
                    "id": "s1-thr-1",
                    "recordType": "threat",
                    "title": "Credential Dump Tool",
                    "severity": "critical",
                    "incidentStatus": "unresolved",
                    "analystVerdict": "undefined",
                    "computerName": "WIN-WS01",
                    "noteExists": True,
                    "createdAt": (datetime.now(UTC) - timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "threatInfo": {
                        "threatName": "Credential Dump Tool",
                        "incidentStatus": "unresolved",
                        "noteExists": True,
                    },
                },
                {
                    "id": "s1-cld-1",
                    "recordType": "cloud_alert",
                    "title": "Cloud Alert No Notes",
                    "severity": "medium",
                    "incidentStatus": "UNRESOLVED",
                    "analystVerdict": "UNDEFINED",
                    "computerName": "k8s-node-1",
                    "createdAt": "2026-11-28T09:15:00Z",
                    "alertInfo": {"incidentStatus": "UNRESOLVED", "alertName": "Cloud Alert No Notes"},
                },
            ]

        def list_threat_notes(self, threat_id: str, **_kw: Any) -> list[dict[str, Any]]:
            calls_s1.append(("list_threat_notes", self.tok, {"threat_id": threat_id}))
            return [
                {
                    "id": "s1-n1",
                    "text": "Existing S1 threat note",
                    "creatorName": "S1 Analyst",
                    "createdAt": "2026-11-28T09:12:00Z",
                }
            ]

        def add_threat_note(self, threat_id: str, text: str) -> dict[str, Any]:
            calls_s1.append(("add_threat_note", self.tok, {"threat_id": threat_id, "text": text}))
            return {"data": {"affected": 1}}

        def update_threat_incident_status(
            self, ids: list[str], incident_status: str, *, step_through_in_progress: bool = True
        ) -> dict[str, Any]:
            calls_s1.append(
                (
                    "update_threat_incident_status",
                    self.tok,
                    {"ids": list(ids), "incidentStatus": incident_status, "step": step_through_in_progress},
                )
            )
            return {"data": {"affected": len(ids)}}

        def update_cloud_alert_incident_status(
            self, ids: list[str], incident_status: str, *, step_through_in_progress: bool = True
        ) -> dict[str, Any]:
            calls_s1.append(
                (
                    "update_cloud_alert_incident_status",
                    self.tok,
                    {"ids": list(ids), "incidentStatus": incident_status, "step": step_through_in_progress},
                )
            )
            return {"data": {"affected": len(ids)}}

    class _SyncRF:
        def __init__(self, tok: str = "global-rf-tok") -> None:
            self.api_token = tok

        def search_alerts_v3(self, **_kw: Any) -> dict[str, Any]:
            return {
                "data": [
                    {
                        "id": "rf-cl-1",
                        "title": "Leaked Creds Classic Alert",
                        "type": "TYPOSQUATTING",
                        "review": {"status_in_portal": "New", "priority": "High", "note": "RF classic triage note"},
                        "log": {
                            "triggered": (datetime.now(UTC) - timedelta(minutes=18)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "status_date": (datetime.now(UTC) - timedelta(minutes=17)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        },
                    }
                ],
                "counts": {"returned": 1, "total": 1},
            }

        def get_alert_v3(self, alert_id: str) -> dict[str, Any]:
            return {
                "data": {
                    "id": alert_id,
                    "title": "Leaked Creds Classic Alert",
                    "review": {"status_in_portal": "New", "priority": "High", "note": "RF classic triage note"},
                    "log": {"triggered": "2026-11-28T09:20:00Z", "status_date": "2026-11-28T09:21:00Z"},
                }
            }

        def search_playbook_alerts(self, **_kw: Any) -> dict[str, Any]:
            return {
                "data": [
                    {
                        "playbook_alert_id": "task:pb-1",
                        "category": "domain_abuse",
                        "status": "New",
                        "priority": "High",
                        "title": "Lookalike domain",
                        "created": (datetime.now(UTC) - timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "updated": (datetime.now(UTC) - timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                ],
                "counts": {"returned": 1, "total": 1},
            }

        def get_playbook_alert(self, category: str, alert_id: str) -> dict[str, Any]:
            calls_rf.append(("get_playbook_alert", self.api_token, {"category": category, "id": alert_id}))
            pstat: dict[str, Any] = {
                "status": pb_server_state["status"],
                "priority": "High",
                "entity_name": "evil-login.com",
            }
            if pb_server_state["assignee"]:
                pstat["assignee_name"] = pb_server_state["assignee"]
            return {
                "data": {
                    "playbook_alert_id": alert_id,
                    "category": category,
                    "panel_status": pstat,
                    "panel_log_v2": list(pb_server_state["logs"]),
                }
            }

        def get_playbook_alert_assignees(self) -> list[dict[str, str]]:
            calls_rf.append(("get_playbook_alert_assignees", self.api_token, {}))
            return [
                {"id": "uhash:rf-alice", "name": "Alice Tester", "username": "alice", "email": "alice@soc.example"}
            ]

        def discover_rf_users(self, **_kw: Any) -> list[dict[str, str]]:
            return self.get_playbook_alert_assignees()

        def update_alerts_v2(self, updates: list[dict[str, Any]], *, step_through_in_progress: bool = True) -> dict[str, Any]:
            calls_rf.append(
                (
                    "update_alerts_v2",
                    self.api_token,
                    {"updates": copy.deepcopy(updates), "step": step_through_in_progress},
                )
            )
            return {"success": [u["id"] for u in updates], "error": []}

        def update_playbook_alert(
            self,
            alert_id: str,
            *,
            status: str | None = None,
            assignee: str | None = None,
            log_entry: str | None = None,
            step_through_in_progress: bool = True,
        ) -> dict[str, Any]:
            calls_rf.append(
                (
                    "update_playbook_alert",
                    self.api_token,
                    {
                        "id": alert_id,
                        "status": status,
                        "assignee": assignee,
                        "log_entry": log_entry,
                        "step": step_through_in_progress,
                    },
                )
            )
            if status:
                pb_server_state["status"] = status
            if assignee:
                pb_server_state["assignee"] = assignee
            if log_entry:
                pb_server_state["logs"].append(
                    {
                        "id": f"pb-log-{len(pb_server_state['logs']) + 1}",
                        "author_name": "Alice Tester",
                        "created": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "log_entry": log_entry,
                    }
                )
            return {"status": {"status_code": "Ok"}, "data": {"id": alert_id}}

    # Do NOT inject session_state clients so personal vs global credential isolation runs for real!
    monkeypatch.setattr(
        "soclens.web.state.SentinelOneClient",
        lambda *, config, **_kw: _SyncS1(tok=str(config.api_token)),
    )
    monkeypatch.setattr(
        "soclens.web.state.RecordedFutureClient",
        lambda *, api_token, **_kw: _SyncRF(tok=str(api_token)),
    )
    monkeypatch.setattr(
        "soclens.web.state.SplunkESClient",
        lambda *, token=None, username=None, **_kw: _SyncES(
            tok=str(token or "missing"), user=str(username or "es_personal_user")
        ),
    )

    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="q-notes-tok",
    )
    runtime = app.state.runtime

    # Configure global settings on runtime as fallback sources
    from soclens.core_config.settings import save_profile_settings

    save_profile_settings(
        {
            "rf_api_token": "global-rf-tok",
            "s1_console_url": "https://s1.example.invalid",
            "s1_api_token": "global-s1-tok",
            "splunk_host": "https://es.example.invalid:8089",
            "splunk_token": "global-es-tok",
        }
    )

    # Set up an analyst WITHOUT any personal credentials and WITHOUT RF mapping first ("unmapped_user")
    unmapped_hdrs = _setup_user_and_unlock(
        app, "q-notes-tok", analyst_id="unmapped_user", display_name="Unmapped Analyst"
    )

    # 3A. Queue refresh + hydrate_notes includes notes from ALL 4 sources
    rq = asyncio.run(
        _call_asgi(
            app,
            "GET",
            "/api/queue",
            query_string="refresh=1&hydrate_notes=1&timeframe=any",
            headers=unmapped_hdrs,
        )
    )
    assert rq.status == 200, rq.text
    q_items = rq.json()["items"]
    by_nid = {it["native_id"]: it for it in q_items}

    assert by_nid["es-note-1"]["notes_count"] >= 2
    assert "Live ES MC v2 note" in by_nid["es-note-1"]["latest_note"]
    assert by_nid["s1-thr-1"]["notes_count"] >= 1
    assert "Existing S1 threat note" in by_nid["s1-thr-1"]["latest_note"]
    assert by_nid["rf-cl-1"]["notes_count"] == 1
    assert "RF classic triage note" in by_nid["rf-cl-1"]["latest_note"]
    assert by_nid["task:pb-1"]["notes_count"] == 1
    assert "Playbook domain verified malicious" in by_nid["task:pb-1"]["latest_note"]

    # Queue search by note text matches across sources
    rq_search = asyncio.run(
        _call_asgi(
            app,
            "GET",
            "/api/queue",
            query_string="q=Playbook%20domain%20verified",
            headers=unmapped_hdrs,
        )
    )
    assert [it["native_id"] for it in rq_search.json()["items"]] == ["task:pb-1"]

    # Queue Detail returns normalized notes list + sections
    rd_s1 = asyncio.run(
        _call_asgi(
            app,
            "GET",
            "/api/queue/detail",
            query_string="source_kind=s1_threat&native_id=s1-thr-1&refresh=1",
            headers=unmapped_hdrs,
        )
    )
    assert rd_s1.status == 200
    assert rd_s1.json()["notes"][0]["text"] == "Existing S1 threat note"
    assert any(s["id"] == "s1_notes" for s in rd_s1.json()["sections"])

    # 3B. Without personal credentials:
    # - S1 & ES assign-self and add-note MUST FAIL (400) and never use global tokens
    r_es_fail = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/assign-self",
            headers=unmapped_hdrs,
            json_body={"source_kind": "splunk_es", "native_id": "es-note-1"},
        )
    )
    assert r_es_fail.status == 400
    assert "personal" in r_es_fail.json()["error"].lower()

    r_s1_fail = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/assign-self",
            headers=unmapped_hdrs,
            json_body={"source_kind": "s1_threat", "native_id": "s1-thr-1"},
        )
    )
    assert r_s1_fail.status == 400
    assert "personal" in r_s1_fail.json()["error"].lower()

    r_s1_note_fail = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/note",
            headers=unmapped_hdrs,
            json_body={"source_kind": "s1_threat", "native_id": "s1-thr-1", "note": "Blocked"},
        )
    )
    assert r_s1_note_fail.status == 400

    # - RF assign-self WITHOUT personal RF token AND WITHOUT RF user mapping fails with 400 requires_rf_user_mapping
    calls_rf.clear()
    r_rf_unmapped = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/assign-self",
            headers=unmapped_hdrs,
            json_body={"source_kind": "rf_playbook", "native_id": "task:pb-1"},
        )
    )
    assert r_rf_unmapped.status == 400
    assert r_rf_unmapped.json()["requires_rf_user_mapping"] is True
    assert not any(c[0] == "update_playbook_alert" for c in calls_rf)

    # 3C. Now create/unlock "alice" WITH:
    #   - Personal S1 + ES creds (no personal RF key yet!)
    #   - RF user mapping (auto or manual -> uhash:rf-alice)
    alice_hdrs = _setup_user_and_unlock(
        app,
        "q-notes-tok",
        analyst_id="alice",
        display_name="Alice Tester",
        splunk_es_user="alice_es",
    )
    _save_personal_cred(app, alice_hdrs, service="sentinelone", secret="personal-s1-alice")
    _save_personal_cred(app, alice_hdrs, service="splunk", secret="personal-es-alice", username="alice_es")

    # Test dry-run before live mutation across S1, ES, and RF
    calls_es.clear()
    calls_s1.clear()
    calls_rf.clear()
    r_dry_es = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/note",
            headers=alice_hdrs,
            json_body={"source_kind": "splunk_es", "native_id": "es-note-1", "note": "Dry ES note", "dry_run": True},
        )
    )
    assert r_dry_es.status == 200 and r_dry_es.json()["dry_run"] is True
    assert calls_es == []

    r_dry_rf_note = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/note",
            headers=alice_hdrs,
            json_body={"source_kind": "rf_playbook", "native_id": "task:pb-1", "note": "Dry PB note", "dry_run": True},
        )
    )
    assert r_dry_rf_note.status == 200
    assert r_dry_rf_note.json()["dry_run"] is True
    assert r_dry_rf_note.json()["auth_scope"] == "global"

    r_dry_rf_asg = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/assign-self",
            headers=alice_hdrs,
            json_body={"source_kind": "rf_playbook", "native_id": "task:pb-1", "dry_run": True},
        )
    )
    assert r_dry_rf_asg.status == 200
    assert r_dry_rf_asg.json()["dry_run"] is True
    assert r_dry_rf_asg.json()["auth_scope"] == "global"
    assert r_dry_rf_asg.json()["assigned_to"] == "uhash:rf-alice"
    assert not any(c[0] == "update_playbook_alert" for c in calls_rf)

    # 3D. Live Assign-to-Self on RF Playbook WITHOUT personal RF token -> uses GLOBAL RF token + mapped uhash:rf-alice + sets InProgress
    calls_rf.clear()
    r_rf_pb_asg = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/assign-self",
            headers=alice_hdrs,
            json_body={"source_kind": "rf_playbook", "native_id": "task:pb-1"},
        )
    )
    assert r_rf_pb_asg.status == 200, r_rf_pb_asg.text
    pb_body = r_rf_pb_asg.json()
    assert pb_body["auth_scope"] == "global"
    assert pb_body["assigned_to"] == "uhash:rf-alice"
    assert pb_body["status_label"] == "InProgress"
    pb_upd_calls = [c for c in calls_rf if c[0] == "update_playbook_alert"]
    assert len(pb_upd_calls) == 1
    assert pb_upd_calls[0][1] == "global-rf-tok"
    assert pb_upd_calls[0][2]["status"] == "InProgress"
    assert pb_upd_calls[0][2]["assignee"] == "uhash:rf-alice"

    # Now add PERSONAL RF token for Alice -> RF Classic assign-self & add-note MUST prefer personal-rf-alice!
    _save_personal_cred(app, alice_hdrs, service="recorded_future", secret="personal-rf-alice")
    calls_rf.clear()
    r_rf_cl_asg = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/assign-self",
            headers=alice_hdrs,
            json_body={"source_kind": "rf_alert", "native_id": "rf-cl-1"},
        )
    )
    assert r_rf_cl_asg.status == 200, r_rf_cl_asg.text
    cl_body = r_rf_cl_asg.json()
    assert cl_body["auth_scope"] == "personal"
    assert cl_body["status_label"] == "Pending"
    assert cl_body["assigned_to"] == "uhash:rf-alice"
    cl_upd_calls = [c for c in calls_rf if c[0] == "update_alerts_v2"]
    assert cl_upd_calls[0][1] == "personal-rf-alice"
    assert cl_upd_calls[0][2]["updates"][0]["statusInPortal"] == "Pending"
    assert cl_upd_calls[0][2]["updates"][0]["assignee"] == "uhash:rf-alice"

    # Direct Add Note on RF Playbook uses personal token now
    calls_rf.clear()
    r_rf_note = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/note",
            headers=alice_hdrs,
            json_body={"source_kind": "rf_playbook", "native_id": "task:pb-1", "note": "Direct PB note"},
        )
    )
    assert r_rf_note.status == 200
    assert r_rf_note.json()["auth_scope"] == "personal"
    assert any(c[0] == "update_playbook_alert" and c[1] == "personal-rf-alice" and c[2]["log_entry"] == "Direct PB note" for c in calls_rf)

    # Direct Add Note on RF Classic appends to prior note rather than overwriting it
    calls_rf.clear()
    r_rf_cl_note = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/note",
            headers=alice_hdrs,
            json_body={"source_kind": "rf_alert", "native_id": "rf-cl-1", "note": "Follow-up classic note"},
        )
    )
    assert r_rf_cl_note.status == 200
    cl_note_upd = [c for c in calls_rf if c[0] == "update_alerts_v2"][0]
    assert "RF classic triage note" in cl_note_upd[2]["updates"][0]["note"]
    assert "Follow-up classic note" in cl_note_upd[2]["updates"][0]["note"]

    # Manual notes sync endpoint works cleanly
    r_sync_notes = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/notes/sync",
            headers=alice_hdrs,
            json_body={"sources": ["splunk_es", "sentinelone", "recorded_future"]},
        )
    )
    assert r_sync_notes.status == 200
    assert r_sync_notes.json()["ok"] is True

    # 3E. Live Assign-to-Self & Direct Note on Splunk ES strictly use PERSONAL ES token
    calls_es.clear()
    r_es_asg = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/assign-self",
            headers=alice_hdrs,
            json_body={"source_kind": "splunk_es", "native_id": "es-note-1"},
        )
    )
    assert r_es_asg.status == 200, r_es_asg.text
    assert r_es_asg.json()["auth_scope"] == "personal"
    assert r_es_asg.json()["assigned_to"] == "alice_es"
    assert r_es_asg.json()["status_label"] == "In Progress"
    assert calls_es[0][0] == "triage_findings_hybrid"
    assert calls_es[0][1] == "personal-es-alice"
    assert calls_es[0][2]["owner"] == "alice_es"
    assert calls_es[0][2]["status"] == "2"

    r_es_note = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/note",
            headers=alice_hdrs,
            json_body={"source_kind": "splunk_es", "native_id": "es-note-1", "note": "Direct ES note"},
        )
    )
    assert r_es_note.status == 200
    assert calls_es[1][0] == "add_note_hybrid" and calls_es[1][1] == "personal-es-alice"

    # 3F. Live Assign-to-Self & Direct Note on SentinelOne strictly use PERSONAL S1 token
    calls_s1.clear()
    r_s1_asg = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/assign-self",
            headers=alice_hdrs,
            json_body={"source_kind": "s1_threat", "native_id": "s1-thr-1"},
        )
    )
    assert r_s1_asg.status == 200, r_s1_asg.text
    assert r_s1_asg.json()["auth_scope"] == "personal"
    assert r_s1_asg.json()["status_label"] == "In Progress"
    assert calls_s1[0][0] == "update_threat_incident_status" and calls_s1[0][1] == "personal-s1-alice"
    assert calls_s1[0][2]["incidentStatus"] == "in_progress"
    assert calls_s1[1][0] == "add_threat_note" and calls_s1[1][1] == "personal-s1-alice"
    assert "Alice Tester" in calls_s1[1][2]["text"]

    # Cloud alert rejects direct note with 400 cleanly, while assign-self updates IN_PROGRESS
    r_cld_note = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/note",
            headers=alice_hdrs,
            json_body={"source_kind": "s1_cloud_alert", "native_id": "s1-cld-1", "note": "Unsupported"},
        )
    )
    assert r_cld_note.status == 400

    r_cld_asg = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/queue/assign-self",
            headers=alice_hdrs,
            json_body={"source_kind": "s1_cloud_alert", "native_id": "s1-cld-1"},
        )
    )
    assert r_cld_asg.status == 200
    assert any(c[0] == "update_cloud_alert_incident_status" and c[1] == "personal-s1-alice" for c in calls_s1)

    # 3G. Verify immediate cache updates without extra upstream refresh (last_24h covered by last_30d cache)
    q_after = asyncio.run(
        _call_asgi(app, "GET", "/api/queue", query_string="timeframe=last_24h", headers=alice_hdrs)
    ).json()
    by_nid_after = {it["native_id"]: it for it in q_after["items"]}
    assert by_nid_after["es-note-1"]["assignee"] == "alice_es"
    assert by_nid_after["es-note-1"]["platformStatus"] == "In Progress"
    assert any(n["text"] == "Direct ES note" for n in by_nid_after["es-note-1"]["notes"])

    assert by_nid_after["s1-thr-1"]["assignee"] == "Alice Tester"
    assert by_nid_after["s1-thr-1"]["status"] == "in_progress"
    assert any("Alice Tester" in n["text"] for n in by_nid_after["s1-thr-1"]["notes"])

    assert by_nid_after["task:pb-1"]["assignee"] == "uhash:rf-alice"
    assert by_nid_after["task:pb-1"]["status"] == "InProgress"
    assert any(n["text"] == "Direct PB note" for n in by_nid_after["task:pb-1"]["notes"])

    # Simulate partial delta re-poll where list_unified_alerts returns without note texts/assignee; verify preservation
    runtime._store_merged_snapshot_items(
        CACHE_SOURCE_S1,
        [
            {
                "id": "s1-thr-1",
                "recordType": "threat",
                "title": "Credential Dump Tool",
                "severity": "critical",
                "incidentStatus": "in_progress",
                "noteExists": True,
                "createdAt": "2026-11-28T09:10:00Z",
            }
        ],
        canon_tf="last_24h",
        cache_tf="last_24h",
        poll_kind="24h",
    )
    s1_ent_repolled = runtime.alert_cache.get(CACHE_SOURCE_S1)
    assert s1_ent_repolled is not None
    thr_after_poll = s1_ent_repolled.items[0]
    assert thr_after_poll["notes_count"] >= 2
    assert thr_after_poll["assignedTo"] == "Alice Tester"

    # 3H. Verify queue note & assign-self actions persist structured UI audit entries
    ui_audits = runtime.ai_audit_store.query(event_type="ui_action", limit=200)
    note_audits = [e for e in ui_audits if e.tool_name == "queue_note_added"]
    assign_audits = [e for e in ui_audits if e.tool_name == "queue_assign_self"]
    assert any(
        e.provider == "queue"
        and e.analyst_id == "alice"
        and e.payload.get("action") == "add_note"
        and e.payload.get("native_id") == "es-note-1"
        for e in note_audits
    )
    assert any(
        e.provider == "queue"
        and e.analyst_id == "alice"
        and e.payload.get("action") == "assign_self"
        and e.payload.get("native_id") == "es-note-1"
        for e in assign_audits
    )
