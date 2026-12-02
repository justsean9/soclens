"""Regression tests for personal key unlock lifecycle, Queue Assign/Notes/Closing, and UI contracts."""

from __future__ import annotations

import asyncio
import copy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from tests.test_web_v28_features import _auth_headers, _call_asgi


def test_restart_lockout_cross_host_unlock_and_personal_actions_e2e(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Verify full lifecycle across simulated app restart and second workstation DB attach:
    1. Personal keys saved on host-a are encrypted in shared DB.
    2. After restart (or from host-b with different OS user), session starts locked:
       - /api/status surfaces runtime_user_unlocked=False, any_user_password_configured=True,
         and known_user_profiles for quick unlock.
       - ES & S1 assign-self, direct add-note, and closing notes return 400 with requires_user_unlock=True.
       - RF assign-self & add-note fall back to global RF with credential_fallback_reason='user_locked',
         while RF close rejects with requires_user_unlock=True.
    3. Unlocking via /api/user/auth/unlock rehydrates ES, S1, and RF personal tokens into runtime:
       - ES assign-self, direct note, and closing note strictly use personal ES token.
       - S1 threat & cloud_alert assign-self, threat note, and closing note strictly use personal S1 token.
       - RF classic & playbook assign-self, direct note, and close strictly use personal RF token (no global fallback).
       - Closing notes update alert_cache normalized notes lists across ES, S1, and RF.
    """
    from soclens.core_config import settings as settings_mod
    from soclens.core_config.crypto import clear_unlocked_keys
    from soclens.core_config.settings import clear_session_overrides
    from soclens.web.app import create_app

    ws_a = tmp_path / "host_a"
    ws_b = tmp_path / "host_b"
    ws_a.mkdir(parents=True, exist_ok=True)
    ws_b.mkdir(parents=True, exist_ok=True)
    shared_db = (tmp_path / "shared_soclens.db").resolve()
    settings_path_a = tmp_path / "cfg_a" / "settings.json"
    settings_path_b = tmp_path / "cfg_b" / "settings.json"

    monkeypatch.setenv("SOCLENS_ENCRYPTION_MODE", "os_keystore")
    monkeypatch.setenv("SOCLENS_SECRET_STORE", "none")

    token_log: list[tuple[str, str, str]] = []

    class _FakeES:
        def __init__(self, tok: str = "", user: str = "", password: str = "") -> None:
            self.tok = tok
            self.user = user
            self.password = password

        def query_findings_hybrid(self, **_kw: Any) -> dict[str, Any]:
            return {
                "items": [
                    {
                        "event_id": "es-case-1",
                        "finding_id": "es-case-1",
                        "rule_title": "Suspicious PowerShell",
                        "urgency": "high",
                        "status": 1,
                        "status_label": "New",
                        "owner": "unassigned",
                        "notes": [],
                        "_time": "2026-11-29T01:00:00Z",
                    }
                ],
                "total": 1,
            }

        def list_notes_hybrid(self, record_id: str) -> dict[str, Any]:
            return {"items": [], "total": 0}

        def add_note_hybrid(self, record_id: str, content: str, *, title: str | None = None) -> dict[str, Any]:
            token_log.append(("es", "add_note", self.tok or f"{self.user}:{self.password}"))
            return {"id": "es-n-1", "content": content}

        def create_note(self, record_id: str, content: str, *, title: str | None = None) -> dict[str, Any]:
            token_log.append(("es", "create_note", self.tok or f"{self.user}:{self.password}"))
            return {"id": "es-cn-1", "content": content}

        def triage_findings_hybrid(
            self,
            finding_ids: list[str],
            *,
            status: Any = None,
            owner: str | None = None,
            note: str | None = None,
            step_through_in_progress: bool = True,
            **_kw: Any,
        ) -> dict[str, Any]:
            token_log.append(("es", "triage", self.tok or f"{self.user}:{self.password}"))
            return {"ok": True, "ids": list(finding_ids), "owner": owner, "status": status}

        def get_current_user(self) -> str:
            return self.user or "es_personal"

        def _resolve_status_label_and_code(self, status_val: Any) -> tuple[str, str]:
            return ("Resolved" if str(status_val) in ("4", "Resolved", "Closed", "5") else "In Progress", str(status_val))

        def is_closed_status(self, status: Any) -> bool:
            return str(status).strip().lower() in ("4", "5", "resolved", "closed")

        def get_closing_schema(self, *, force_refresh: bool = False) -> dict[str, Any]:
            return {"statuses": [{"code": "2", "label": "In Progress", "is_closed": False}, {"code": "4", "label": "Resolved", "is_closed": True}], "dispositions": []}

    class _FakeS1:
        def __init__(self, tok: str) -> None:
            self.tok = tok
            self.session = type("_Sess", (), {"trust_env": True})()

        def list_unified_alerts(self, **_kw: Any) -> list[dict[str, Any]]:
            return [
                {
                    "id": "s1-t-1",
                    "recordType": "threat",
                    "threatName": "Malicious Script",
                    "incidentStatus": "unresolved",
                    "analystVerdict": "undefined",
                    "computerName": "ws-01",
                    "createdAt": "2026-11-29T01:10:00Z",
                    "threatInfo": {
                        "threatId": "s1-t-1",
                        "threatName": "Malicious Script",
                        "incidentStatus": "unresolved",
                        "analystVerdict": "undefined",
                        "createdAt": "2026-11-29T01:10:00Z",
                    },
                    "agentRealtimeInfo": {"agentComputerName": "ws-01"},
                },
                {
                    "id": "s1-ca-1",
                    "recordType": "cloud_alert",
                    "title": "Cloud STAR Case",
                    "severity": "high",
                    "incidentStatus": "UNRESOLVED",
                    "analystVerdict": "UNDEFINED",
                    "computerName": "node-02",
                    "createdAt": "2026-11-29T01:12:00Z",
                    "alertInfo": {"incidentStatus": "UNRESOLVED", "alertName": "Cloud STAR Case"},
                },
            ]

        def list_threat_notes(self, _tid: str, **_kw: Any) -> list[dict[str, Any]]:
            return []

        def add_threat_note(self, tid: str, text: str) -> dict[str, Any]:
            token_log.append(("s1", "add_note", self.tok))
            return {"id": "s1-n-1", "text": text}

        def update_threat_verdict(self, tids: Any, verdict: str) -> dict[str, Any]:
            token_log.append(("s1", "verdict", self.tok))
            return {"affected": len(tids)}

        def update_threat_incident_status(
            self, tids: Any, inc_status: str, *, step_through_in_progress: bool = True
        ) -> dict[str, Any]:
            token_log.append(("s1", f"status:{inc_status}", self.tok))
            return {"affected": len(tids)}

        def update_cloud_alert_incident_status(
            self, tids: Any, inc_status: str, *, step_through_in_progress: bool = True
        ) -> dict[str, Any]:
            token_log.append(("s1", f"cloud_status:{inc_status}", self.tok))
            return {"affected": len(tids)}

    class _FakeRF:
        def __init__(self, tok: str) -> None:
            self.api_token = tok
            self.sandbox_token = tok
            self.session = type("_Sess", (), {"trust_env": True})()

        def search_alerts_v3(self, **_kw: Any) -> dict[str, Any]:
            return {
                "data": [
                    {
                        "id": "rf-a-1",
                        "title": "Credential Leak",
                        "type": "TYPOSQUATTING",
                        "review": {"status_in_portal": "New", "priority": "High"},
                        "log": {"triggered": "2026-11-29T01:20:00Z", "status_date": "2026-11-29T01:21:00Z"},
                    }
                ],
                "counts": {"returned": 1, "total": 1},
            }

        def search_playbook_alerts(self, **_kw: Any) -> dict[str, Any]:
            return {
                "data": [
                    {
                        "playbook_alert_id": "rf-pb-1",
                        "category": "domain_abuse",
                        "status": "New",
                        "priority": "High",
                        "title": "Lookalike Domain",
                        "created": "2026-11-29T01:25:00Z",
                    }
                ],
                "counts": {"returned": 1, "total": 1},
            }

        def get_playbook_alert_assignees(self) -> list[dict[str, str]]:
            return [
                {
                    "id": "uhash:rf-analyst-a",
                    "name": "Analyst A",
                    "username": "analyst.a",
                    "email": "analyst.a@example.invalid",
                }
            ]

        def discover_rf_users(self, **_kw: Any) -> list[dict[str, str]]:
            return self.get_playbook_alert_assignees()

        def update_alerts_v2(
            self, updates: list[dict[str, Any]], *, step_through_in_progress: bool = True
        ) -> dict[str, Any]:
            token_log.append(("rf", "update_v2", self.api_token))
            return {"success": [u["id"] for u in copy.deepcopy(updates)], "error": []}

        def update_playbook_alert(self, alert_id: str, **_kw: Any) -> dict[str, Any]:
            token_log.append(("rf", "update_playbook", self.api_token))
            return {"status": {"status_code": "Ok"}, "data": {"id": alert_id}}

    monkeypatch.setattr(
        "soclens.web.state.SentinelOneClient",
        lambda *, config, **_kw: _FakeS1(tok=str(config.api_token)),
    )
    monkeypatch.setattr(
        "soclens.web.state.RecordedFutureClient",
        lambda *, api_token, **_kw: _FakeRF(tok=str(api_token)),
    )
    monkeypatch.setattr(
        "soclens.web.state.SplunkESClient",
        lambda *, token=None, username=None, password=None, **_kw: _FakeES(
            tok=str(token or ""), user=str(username or ""), password=str(password or "")
        ),
    )

    def _configure_host_settings(cfg_path: Path, *, local_os_user: str) -> None:
        clear_session_overrides()
        clear_unlocked_keys()
        monkeypatch.setattr(settings_mod, "_DEFAULT_SETTINGS_PATH_OVERRIDE", cfg_path)
        monkeypatch.setenv("SOCLENS_SETTINGS_FILE", str(cfg_path))
        monkeypatch.setenv("USERNAME", local_os_user)
        monkeypatch.setenv("USER", local_os_user)
        settings_mod.save_profile_settings(
            {
                "db_backend": "sqlite",
                "db_sqlite_path": str(shared_db),
                "rf_api_token": "tok-global-rf-shared",
                "s1_console_url": "https://s1.example.invalid",
                "s1_api_token": "tok-global-s1-shared",
                "splunk_host": "https://es.example.invalid:8089",
                "splunk_token": "tok-global-es-shared",
            },
            profile="default",
            settings_path=cfg_path,
        )

    # Phase 1: Host A saves profile & personal keys in shared DB
    _configure_host_settings(settings_path_a, local_os_user="analyst_a")
    app1 = create_app(workspace_dir=ws_a, bootstrap_token="tok-a")
    try:
        hdrs1 = _auth_headers(app1, "tok-a")
        ob = asyncio.run(
            _call_asgi(
                app1,
                "POST",
                "/api/onboarding/setup-user",
                headers=hdrs1,
                json_body={
                    "analyst_id": "analyst_a",
                    "password": "StrongUserPass!2026",
                    "confirm_password": "StrongUserPass!2026",
                    "display_name": "Analyst A",
                    "splunk_es_user": "analyst_a_es",
                },
            )
        )
        assert ob.status == 200
        for cred_body in (
            {"service": "splunk", "instance_id": "primary", "username": "analyst_a_es", "token": "tok-personal-es-a"},
            {"service": "sentinelone", "instance_id": "primary", "api_token": "tok-personal-s1-a"},
            {"service": "recorded_future", "instance_id": "primary", "api_token": "tok-personal-rf-a"},
        ):
            sv = asyncio.run(
                _call_asgi(
                    app1,
                    "POST",
                    "/api/user/credentials",
                    headers=hdrs1,
                    json_body=cred_body,
                )
            )
            assert sv.status == 200
        # Add RF mapping as well
        mp = asyncio.run(
            _call_asgi(
                app1,
                "POST",
                "/api/rf/user-mappings",
                headers=hdrs1,
                json_body={"analyst_id": "analyst_a", "rf_user_id": "uhash:rf-analyst-a"},
            )
        )
        assert mp.status == 200
    finally:
        app1.state.runtime.cleanup()

    # Phase 2: App restarts / Host B attaches with a DIFFERENT default OS user
    _configure_host_settings(settings_path_b, local_os_user="other_workstation_user")
    app2 = create_app(workspace_dir=ws_b, bootstrap_token="tok-b")
    try:
        hdrs2 = _auth_headers(app2, "tok-b")

        # Load queue (uses global sync keys)
        q_res = asyncio.run(
            _call_asgi(
                app2,
                "GET",
                "/api/queue",
                query_string="refresh=1&timeframe=7d",
                headers=hdrs2,
            )
        )
        assert q_res.status == 200
        q_items = q_res.json()["items"]
        assert len(q_items) == 5
        ek_by_id = {str(it["native_id"]): str(it["event_key"]) for it in q_items}
        es_key = ek_by_id["es-case-1"]
        s1_t_key = ek_by_id["s1-t-1"]
        s1_c_key = ek_by_id["s1-ca-1"]
        rf_a_key = ek_by_id["rf-a-1"]
        rf_pb_key = ek_by_id["rf-pb-1"]

        # Status clearly exposes locked state + DB profile options + 0 active personal keys
        st_locked = asyncio.run(_call_asgi(app2, "GET", "/api/status", headers=hdrs2)).json()
        assert st_locked["user_unlocked"] is False
        assert st_locked["runtime_user_unlocked"] is False
        assert st_locked["any_user_password_configured"] is True
        assert any(p["analyst_id"] == "analyst_a" for p in st_locked["known_user_profiles"])
        assert st_locked["personal_credentials_active"] == {
            "splunk_es": False,
            "sentinelone": False,
            "recorded_future": False,
        }

        # While locked: ES assign-self, direct note, and closing note all fail with requires_user_unlock=True
        for path, body in (
            ("/api/queue/assign-self", {"event_key": es_key}),
            ("/api/queue/note", {"event_key": es_key, "note": "Investigating"}),
            (
                "/api/splunk-es/action",
                {"event_id": "es-case-1", "status": "4", "comment": "Closing note", "double_confirmed": True},
            ),
            ("/api/queue/assign-self", {"event_key": s1_t_key}),
            ("/api/queue/assign-self", {"event_key": s1_c_key}),
            ("/api/queue/note", {"event_key": s1_t_key, "note": "S1 direct note"}),
            (
                "/api/sentinelone/action",
                {"action": "close_case", "id": "s1-t-1", "target_type": "threat", "verdict": "true_positive", "status": "resolved", "note": "S1 closing note", "double_confirmed": True},
            ),
            (
                "/api/rf/alerts/close",
                {"alert_kind": "classic", "id": "rf-a-1", "status": "Dismissed", "note": "RF closing note", "double_confirmed": True},
            ),
        ):
            rej = asyncio.run(_call_asgi(app2, "POST", path, headers=hdrs2, json_body=body))
            assert rej.status == 400, (path, rej.text)
            rj = rej.json()
            assert rj["requires_user_unlock"] is True, (path, rj)
            assert rj["requires_personal_credential"] is True, (path, rj)

        # While locked: RF assign-self falls back to Global RF with explicit fallback reason
        token_log.clear()
        rf_fb = asyncio.run(
            _call_asgi(
                app2,
                "POST",
                "/api/queue/note",
                headers=hdrs2,
                json_body={"event_key": rf_a_key, "note": "Fallback RF note"},
            )
        )
        assert rf_fb.status == 200
        assert rf_fb.json()["auth_scope"] == "global"
        assert rf_fb.json()["credential_fallback_reason"] == "user_locked"
        assert token_log[-1] == ("rf", "update_v2", "tok-global-rf-shared")

        # Now user unlocks profile from DB (using quick-selected DB analyst_id)
        unlock_res = asyncio.run(
            _call_asgi(
                app2,
                "POST",
                "/api/user/auth/unlock",
                headers=hdrs2,
                json_body={"analyst_id": "analyst_a", "password": "StrongUserPass!2026"},
            )
        )
        assert unlock_res.status == 200
        uj = unlock_res.json()
        assert uj["user_unlocked"] is True
        assert uj["runtime_user_unlocked"] is True
        assert uj["personal_credentials_active"] == {
            "splunk_es": True,
            "sentinelone": True,
            "recorded_future": True,
        }

        # Verify ALL actions now work cleanly with PERSONAL tokens (no global fallback!)
        token_log.clear()
        es_assign = asyncio.run(
            _call_asgi(
                app2,
                "POST",
                "/api/queue/assign-self",
                headers=hdrs2,
                json_body={"event_key": es_key, "instance_id": "PRIMARY"},
            )
        )
        assert es_assign.status == 200
        assert es_assign.json()["auth_scope"] == "personal"

        es_note = asyncio.run(
            _call_asgi(
                app2,
                "POST",
                "/api/queue/note",
                headers=hdrs2,
                json_body={"event_key": es_key, "note": "Personal ES note"},
            )
        )
        assert es_note.status == 200
        assert es_note.json()["auth_scope"] == "personal"

        es_close = asyncio.run(
            _call_asgi(
                app2,
                "POST",
                "/api/splunk-es/action",
                headers=hdrs2,
                json_body={"event_id": "es-case-1", "status": "4", "comment": "ES closing note", "double_confirmed": True},
            )
        )
        assert es_close.status == 200
        assert es_close.json()["cache_updated"] is True

        s1_assign = asyncio.run(
            _call_asgi(
                app2,
                "POST",
                "/api/queue/assign-self",
                headers=hdrs2,
                json_body={"event_key": s1_t_key},
            )
        )
        assert s1_assign.status == 200
        assert s1_assign.json()["auth_scope"] == "personal"

        s1_cloud_assign = asyncio.run(
            _call_asgi(
                app2,
                "POST",
                "/api/queue/assign-self",
                headers=hdrs2,
                json_body={"event_key": s1_c_key},
            )
        )
        assert s1_cloud_assign.status == 200
        assert s1_cloud_assign.json()["auth_scope"] == "personal"

        s1_note = asyncio.run(
            _call_asgi(
                app2,
                "POST",
                "/api/queue/note",
                headers=hdrs2,
                json_body={"event_key": s1_t_key, "note": "Personal S1 note"},
            )
        )
        assert s1_note.status == 200
        assert s1_note.json()["auth_scope"] == "personal"

        s1_close = asyncio.run(
            _call_asgi(
                app2,
                "POST",
                "/api/sentinelone/action",
                headers=hdrs2,
                json_body={
                    "action": "close_case",
                    "id": "s1-t-1",
                    "target_type": "threat",
                    "verdict": "true_positive",
                    "status": "resolved",
                    "note": "Personal S1 closing note",
                    "double_confirmed": True,
                },
            )
        )
        assert s1_close.status == 200
        assert s1_close.json()["cache_updated"] is True

        rf_assign = asyncio.run(
            _call_asgi(
                app2,
                "POST",
                "/api/queue/assign-self",
                headers=hdrs2,
                json_body={"event_key": rf_pb_key},
            )
        )
        assert rf_assign.status == 200
        assert rf_assign.json()["auth_scope"] == "personal"
        assert "credential_fallback_reason" not in rf_assign.json()

        rf_close = asyncio.run(
            _call_asgi(
                app2,
                "POST",
                "/api/rf/alerts/close",
                headers=hdrs2,
                json_body={
                    "alert_kind": "classic",
                    "id": "rf-a-1",
                    "status": "Dismissed",
                    "note": "Personal RF closing note",
                    "double_confirmed": True,
                },
            )
        )
        assert rf_close.status == 200
        assert rf_close.json()["cache_updated"] is True

        # Verify cached closing notes were persisted cleanly in queue cache across ES, S1, and RF
        q_after = asyncio.run(
            _call_asgi(
                app2,
                "GET",
                "/api/queue",
                query_string="refresh=0&timeframe=7d&include_closed=1",
                headers=hdrs2,
            )
        ).json()
        after_by_id = {str(it["native_id"]): it for it in q_after["items"]}
        assert any(
            "ES closing note" in str(n.get("text") or "")
            for n in (after_by_id["es-case-1"].get("notes") or [])
        )
        assert any(
            "Personal S1 closing note" in str(n.get("text") or "")
            for n in (after_by_id["s1-t-1"].get("notes") or [])
        )
        assert any(
            "Personal RF closing note" in str(n.get("text") or "")
            for n in (after_by_id["rf-a-1"].get("notes") or [])
        )

        # Every executed token must be the analyst's PERSONAL key — never global!
        for svc, _op, tok in token_log:
            assert "personal" in tok, (svc, _op, tok)
            assert "global" not in tok, (svc, _op, tok)
    finally:
        app2.state.runtime.cleanup()


def test_settings_unlock_rebind_and_splunk_password_fallback(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Verify unlocking settings rehydrates active user creds, and Splunk Basic Auth / splunk_es service key work."""
    from soclens.core_config import settings as settings_mod
    from soclens.core_config.crypto import clear_unlocked_keys
    from soclens.core_config.settings import clear_session_overrides
    from soclens.web.app import create_app

    cfg_path = tmp_path / "settings.json"
    clear_session_overrides()
    clear_unlocked_keys()
    monkeypatch.setattr(settings_mod, "_DEFAULT_SETTINGS_PATH_OVERRIDE", cfg_path)
    monkeypatch.setenv("SOCLENS_SETTINGS_FILE", str(cfg_path))
    settings_mod.save_profile_settings(
        {
            "db_backend": "sqlite",
            "db_sqlite_path": str((tmp_path / "db.sqlite").resolve()),
            "splunk_host": "https://es.example.invalid:8089",
            "splunk_token": "tok-global-es",
        },
        profile="default",
        settings_path=cfg_path,
    )

    app = create_app(workspace_dir=tmp_path / "ws", bootstrap_token="tok-rebind", admin_enabled=True)
    try:
        hdrs = _auth_headers(app, "tok-rebind")
        ob = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/onboarding/setup-user",
                headers=hdrs,
                json_body={"analyst_id": "basic_user", "password": "LongUserPassword!99"},
            )
        )
        assert ob.status == 200

        # Store personal Splunk credential using username + password (not Bearer token)
        sv = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/user/credentials",
                headers=hdrs,
                json_body={
                    "service": "splunk",
                    "instance_id": "primary",
                    "username": "es_alice",
                    "password": "SplunkPersonalPass!1",
                },
            )
        )
        assert sv.status == 200

        # Calling /api/settings/unlock triggers rebind_storage_from_settings + reload_clients;
        # active user personal creds must remain hydrated cleanly!
        unl = asyncio.run(
            _call_asgi(app, "POST", "/api/settings/unlock", headers=hdrs, json_body={})
        )
        assert unl.status == 200

        es_cli = app.state.runtime.get_personal_splunk_es_client(instance_id="PRIMARY")
        assert es_cli is not None
        assert es_cli.client.username == "es_alice"
        assert es_cli.client.password == "SplunkPersonalPass!1"
        assert es_cli.client.token is None

        # Switching to another profile pointing at the same shared DB preserves isolation
        # while reporting other_profiles_with_credentials
        settings_mod.save_profile_settings(
            {
                "db_backend": "sqlite",
                "db_sqlite_path": str((tmp_path / "db.sqlite").resolve()),
                "splunk_host": "https://es.example.invalid:8089",
                "splunk_token": "tok-global-es",
            },
            profile="other_env",
            settings_path=cfg_path,
        )
        act = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/settings/profiles/activate",
                headers=hdrs,
                json_body={"profile": "other_env", "create": False},
            )
        )
        assert act.status == 200
        prof_other = asyncio.run(
            _call_asgi(app, "GET", "/api/user/profile", headers=hdrs)
        ).json()
        assert any(
            p.get("profile_name") == "default"
            for p in prof_other["other_profiles_with_credentials"]
        )
        missing_payload = app.state.runtime.describe_missing_personal_credential_payload(
            "Splunk ES", service="splunk"
        )
        assert missing_payload["requires_user_unlock"] is False
        assert "saved under profile(s): default" in missing_payload["error"]
    finally:
        app.state.runtime.cleanup()


def test_user_unlock_topbar_and_queue_ui_contracts() -> None:
    """Verify UI wires topbar User Key badge, Quick Unlock Modal, Queue auto-retry, and honest Settings badges."""
    repo_root = Path(__file__).resolve().parents[1]
    static_dir = repo_root / "soclens" / "web" / "static"
    html_src = (static_dir / "index.html").read_text(encoding="utf-8")
    css_src = (static_dir / "styles.css").read_text(encoding="utf-8")
    app_js = (static_dir / "app.js").read_text(encoding="utf-8")
    q_js = (static_dir / "views" / "queue_closeout.js").read_text(encoding="utf-8")
    s_js = (static_dir / "views" / "settings_policy.js").read_text(encoding="utf-8")

    for frag in (
        'id="topbarUserKeyBtn"',
        'id="topbarUserKeyText"',
        'id="userUnlockBackdrop"',
        'id="userUnlockAnalystInp"',
        'id="userUnlockPassInp"',
        'id="userUnlockSubmitBtn"',
    ):
        assert frag in html_src, frag

    for css_tok in (".topbar-userkey-btn", ".topbar-userkey-btn.unlocked", ".user-unlock-modal"):
        assert css_tok in css_src, css_tok

    onboarding_js = (static_dir / "shell" / "onboarding_wizard.js").read_text(encoding="utf-8")
    assert "promptUserUnlock" in app_js
    assert "renderTopbarUserKeyPill" in app_js
    assert 'placeholder = "Password (opt. if no token)"' in (app_js + onboarding_js)

    assert "_handlePersonalCredError" in q_js
    assert "promptUserUnlock" in q_js
    assert 'res.credential_fallback_reason === "user_locked"' in q_js
    assert "closingInFlight" in q_js
    assert "assignee_display" in q_js
    assert "cached_notes" in q_js

    assert "SAVED IN DB (LOCKED — UNLOCK ABOVE)" in s_js
    assert "PERSONAL KEY ACTIVE" in s_js
    assert "other_profiles_with_credentials" in s_js
    assert "knownProfiles" in s_js


def test_es_close_single_note_no_double_add_and_rapid_dedup_validation(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Validate Splunk ES closing note never creates 2 notes in MC v2, falls back cleanly on 404, and deduplicates rapid reposts."""
    from soclens.connectors.splunk_es import SplunkESError
    from soclens.core_config import settings as settings_mod
    from soclens.core_config.crypto import clear_unlocked_keys
    from soclens.core_config.settings import clear_session_overrides
    from soclens.web.app import create_app

    cfg_path = tmp_path / "settings.json"
    clear_session_overrides()
    clear_unlocked_keys()
    monkeypatch.setattr(settings_mod, "_DEFAULT_SETTINGS_PATH_OVERRIDE", cfg_path)
    monkeypatch.setenv("SOCLENS_SETTINGS_FILE", str(cfg_path))
    settings_mod.save_profile_settings(
        {
            "db_backend": "sqlite",
            "db_sqlite_path": str((tmp_path / "es_single_note.db").resolve()),
            "splunk_host": "https://es.example.invalid:8089",
            "splunk_token": "tok-global-es",
        },
        profile="default",
        settings_path=cfg_path,
    )

    server_notes: dict[str, list[dict[str, Any]]] = {"es-fnd-1": []}
    bulk_calls: list[dict[str, Any]] = []
    legacy_notable_calls: list[dict[str, Any]] = []
    mc_v2_available = {"enabled": True}
    note_counter = {"seq": 0}

    class _RealisticMCv2ES:
        def __init__(self, **_kw: Any) -> None:
            pass

        def query_findings_hybrid(self, **_kw: Any) -> dict[str, Any]:
            return {
                "items": [
                    {
                        "event_id": "es-fnd-1",
                        "finding_id": "es-fnd-1",
                        "rule_title": "Encoded PowerShell",
                        "urgency": "high",
                        "status": 1,
                        "status_label": "New",
                        "owner": "unassigned",
                        "notes": [],
                        "_time": (datetime.now(UTC) - timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                ],
                "total": 1,
            }

        def list_users(self, **_kw: Any) -> list[dict[str, Any]]:
            return [{"username": "jdoe_es", "realname": "Jordan Doe (Tier 3)", "email": "jdoe@example.invalid"}]

        def get_current_user(self) -> str:
            return "jdoe_es"

        def list_notes_hybrid(self, record_id: str) -> dict[str, Any]:
            return {"items": list(server_notes.get(record_id, [])), "total": len(server_notes.get(record_id, []))}

        def triage_findings_hybrid(
            self,
            record_ids: list[str],
            *,
            status: str | int | None = None,
            urgency: str | None = None,
            owner: str | None = None,
            disposition: str | None = None,
            note: str | None = None,
            step_through_in_progress: bool = True,
        ) -> dict[str, Any]:
            if not mc_v2_available["enabled"]:
                self.update_notable(
                    record_ids,
                    status=status,
                    urgency=urgency,
                    owner=owner,
                    disposition=disposition,
                    comment=note,
                    step_through_in_progress=step_through_in_progress,
                )
                return {"backend": "notable_update", "updated_ids": list(record_ids)}
            # Simulate REAL Splunk ES MC v2 behavior: if bulk_update receives investigation_note,
            # it creates a note on the server in addition to updating status/owner.
            bulk_calls.append(
                {
                    "record_ids": list(record_ids),
                    "status": status,
                    "owner": owner,
                    "disposition": disposition,
                    "investigation_note": note,
                    "step": step_through_in_progress,
                }
            )
            if note and str(note).strip():
                for rid in record_ids:
                    note_counter["seq"] += 1
                    server_notes.setdefault(rid, []).append(
                        {
                            "id": f"mc-bulk-{note_counter['seq']}",
                            "content": str(note).strip(),
                            "author": {"username": "jdoe_es", "realname": "Jordan Doe (Tier 3)"},
                            "create_time": (datetime.now(UTC) - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        }
                    )
            return {"backend": "mc_v2", "updated_ids": list(record_ids)}

        def create_note(
            self, record_id: str, content: str, *, title: str | None = None
        ) -> dict[str, Any]:
            if not mc_v2_available["enabled"]:
                raise SplunkESError("MC v2 notes disabled", status_code=404)
            note_counter["seq"] += 1
            nid = f"mc-note-{note_counter['seq']}"
            rec = {
                "id": nid,
                "title": "",
                "content": f"{title}\n{content}" if title else content,
                "author": {"username": "jdoe_es", "realname": "Jordan Doe (Tier 3)"},
                "create_time": (datetime.now(UTC) - timedelta(seconds=3)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            server_notes.setdefault(record_id, []).append(rec)
            return copy.deepcopy(rec)

        def update_notable(
            self,
            record_ids: list[str],
            *,
            comment: str | None = None,
            **_kw: Any,
        ) -> dict[str, Any]:
            legacy_notable_calls.append({"record_ids": list(record_ids), "comment": comment})
            if comment and str(comment).strip():
                note_counter["seq"] += 1
                for rid in record_ids:
                    server_notes.setdefault(rid, []).append(
                        {
                            "id": f"spl-comment-{note_counter['seq']}",
                            "content": str(comment).strip(),
                            "reviewer": "jdoe_es",
                            "create_time": "2026-11-29T04:12:00Z",
                        }
                    )
            return {"success": True}

    monkeypatch.setattr("soclens.web.state.SplunkESClient", lambda **_kw: _RealisticMCv2ES())

    app = create_app(workspace_dir=tmp_path / "ws", bootstrap_token="tok-dedup", admin_enabled=True)
    try:
        hdrs = _auth_headers(app, "tok-dedup")
        assert (
            asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/onboarding/setup-user",
                    headers=hdrs,
                    json_body={
                        "analyst_id": "sean_t",
                        "display_name": "Sean",
                        "splunk_es_user": "jdoe_es",
                        "password": "LongUserPassword!99",
                    },
                )
            ).status
            == 200
        )
        assert (
            asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/user/credentials",
                    headers=hdrs,
                    json_body={
                        "service": "splunk",
                        "instance_id": "primary",
                        "username": "jdoe_es",
                        "token": "tok-personal-es-jdoe",
                    },
                )
            ).status
            == 200
        )
        assert (
            asyncio.run(
                _call_asgi(app, "GET", "/api/queue", query_string="refresh=1", headers=hdrs)
            ).status
            == 200
        )

        # 1. Close case with closing note under MC v2 -> EXACTLY ONE note created on Splunk ES!
        close_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/splunk-es/action",
                headers=hdrs,
                json_body={
                    "record_ids": ["es-fnd-1"],
                    "status": "5",
                    "disposition": "disposition:1",
                    "owner": "jdoe_es",
                    "comment": "Verified encoded PS benign admin activity.",
                    "create_investigation_note": True,
                    "double_confirmed": True,
                },
            )
        )
        assert close_res.status == 200, close_res.text
        cj = close_res.json()
        assert len(bulk_calls) == 1
        assert bulk_calls[0]["investigation_note"] is None
        assert len(server_notes["es-fnd-1"]) == 1
        assert cj["cached_notes_count"] == 1
        assert cj["cached_notes"][0]["author"] == "Sean"

        # Rapid duplicate close with exact same note within dedup window does not add a 2nd note!
        close_dup = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/splunk-es/action",
                headers=hdrs,
                json_body={
                    "record_ids": ["es-fnd-1"],
                    "status": "5",
                    "disposition": "disposition:1",
                    "owner": "jdoe_es",
                    "comment": "Verified encoded PS benign admin activity.",
                    "create_investigation_note": True,
                    "double_confirmed": True,
                },
            )
        )
        assert close_dup.status == 200
        assert close_dup.json()["notes"][0].get("deduplicated") is True
        assert len(server_notes["es-fnd-1"]) == 1

        # 2. Direct note repost within dedup window is deduplicated, and Splunk title+content maps to 1 Sean note
        n1 = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/queue/note",
                headers=hdrs,
                json_body={"source_kind": "splunk_es", "native_id": "es-fnd-1", "title": "Test", "note": "test"},
            )
        )
        assert n1.status == 200
        assert len(server_notes["es-fnd-1"]) == 2
        n2 = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/queue/note",
                headers=hdrs,
                json_body={"source_kind": "splunk_es", "native_id": "es-fnd-1", "title": "Test", "note": "test"},
            )
        )
        assert n2.status == 200
        assert n2.json().get("deduplicated") is True
        assert len(server_notes["es-fnd-1"]) == 2

        # Refresh queue detail -> Splunk returned title-concatenated "Test\ntest" with same id & realname "Jordan Doe (Tier 3)";
        # SOCLens merges by ID into 1 note, preserves Title="Test", text="test", and maps author="Sean"!
        det = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue/detail",
                query_string="source_kind=splunk_es&native_id=es-fnd-1&refresh=1",
                headers=hdrs,
            )
        )
        assert det.status == 200
        dj = det.json()
        assert dj["notes_count"] == 2
        assert all(n["author"] == "Sean" for n in dj["notes"])
        test_notes = [n for n in dj["notes"] if n["id"].startswith("mc-note-")]
        assert len(test_notes) == 2
        titled = [n for n in dj["notes"] if n.get("title") == "Test"]
        assert len(titled) == 1
        assert titled[0]["text"] == "test"

        # 3. Legacy ES 7.x fallback (MC v2 404) attaches comment ONCE via update_notable fallback
        mc_v2_available["enabled"] = False
        legacy_notable_calls.clear()
        res_leg = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/splunk-es/action",
                headers=hdrs,
                json_body={
                    "record_ids": ["es-fnd-1"],
                    "status": "4",
                    "owner": "jdoe_es",
                    "comment": "Legacy fallback single comment",
                    "create_investigation_note": True,
                    "double_confirmed": True,
                },
            )
        )
        assert res_leg.status == 200
        comment_calls = [c for c in legacy_notable_calls if c.get("comment")]
        assert len(comment_calls) == 1
        assert comment_calls[0]["comment"] == "Legacy fallback single comment"
    finally:
        app.state.runtime.cleanup()


def test_direct_soclens_name_mapping_across_es_s1_rf_and_mock_notes(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Verify Splunk ES, S1, and RF platform notes/assignees map directly to SOCLens display_name ('Sean') and mock S1/RF preserve notes."""
    from soclens.core_config import settings as settings_mod
    from soclens.core_config.crypto import clear_unlocked_keys
    from soclens.core_config.settings import clear_session_overrides
    from soclens.events.note_utils import merge_normalized_notes
    from soclens.mock_lab import MockAPIManager
    from soclens.web.app import create_app

    cfg_path = tmp_path / "settings.json"
    clear_session_overrides()
    clear_unlocked_keys()
    monkeypatch.setattr(settings_mod, "_DEFAULT_SETTINGS_PATH_OVERRIDE", cfg_path)
    monkeypatch.setenv("SOCLENS_SETTINGS_FILE", str(cfg_path))
    settings_mod.save_profile_settings(
        {
            "db_backend": "sqlite",
            "db_sqlite_path": str((tmp_path / "name_map.db").resolve()),
            "rf_api_token": "tok-global-rf",
            "s1_console_url": "https://s1.example.invalid",
            "s1_api_token": "tok-global-s1",
            "splunk_host": "https://es.example.invalid:8089",
            "splunk_token": "tok-global-es",
        },
        profile="default",
        settings_path=cfg_path,
    )

    class _FakeS1Names:
        def list_unified_alerts(self, **_kw: Any) -> list[dict[str, Any]]:
            return [
                {
                    "id": "s1-t-map",
                    "recordType": "threat",
                    "assignedTo": "daniel.brooks",
                    "threatInfo": {
                        "threatName": "Encoded PS",
                        "incidentStatus": "in_progress",
                        "createdAt": "2026-11-29T02:00:00Z",
                    },
                    "agentRealtimeInfo": {"agentComputerName": "ws-1", "siteId": "site-1", "siteName": "Site 1"},
                }
            ]

        def list_threat_notes(self, threat_id: str, **_kw: Any) -> list[dict[str, Any]]:
            return [
                {
                    "id": "s1-note-1",
                    "text": "S1 remote platform note",
                    "creator": "Daniel Brooks",
                    "creatorId": "daniel.brooks",
                    "createdAt": "2026-11-29T02:05:00Z",
                }
            ]

    class _FakeRFNames:
        def search_alerts_v3(self, **_kw: Any) -> list[dict[str, Any]]:
            return [
                {
                    "id": "rf-a-map",
                    "title": "Lookalike Domain",
                    "rule": {"name": "Brand Rule"},
                    "review": {
                        "statusInPortal": "Pending",
                        "assignee": "uhash:rf-daniel",
                        "note": "Classic RF platform note",
                    },
                    "log": {
                        "triggered": "2026-11-29T02:00:00Z",
                        "status_date": "2026-11-29T02:06:00Z",
                        "status_change_by": "uhash:rf-daniel",
                    },
                }
            ]

        def search_playbook_alerts(self, **_kw: Any) -> dict[str, Any]:
            return {
                "data": [
                    {
                        "playbook_alert_id": "rf-pb-map",
                        "category": "domain_abuse",
                        "status": "InProgress",
                        "priority": "High",
                        "assignee": "uhash:rf-daniel",
                        "title": "Brand Impersonation",
                        "created": "2026-11-29T02:00:00Z",
                    }
                ],
                "counts": {"returned": 1, "total": 1},
            }

        def get_playbook_alert(self, category: str, alert_id: str) -> dict[str, Any]:
            return {
                "data": {
                    "playbook_alert_id": alert_id,
                    "category": category,
                    "status": "InProgress",
                    "assignee": "uhash:rf-daniel",
                    "panel_log_v2": [
                        {
                            "id": "pb-log-1",
                            "author_name": "Daniel Brooks (RF)",
                            "created": "2026-11-29T02:07:00Z",
                            "log_entry": "Playbook RF platform note",
                        }
                    ],
                }
            }

        def get_alert_v3(self, alert_id: str) -> dict[str, Any]:
            return {"data": self.search_alerts_v3()[0]}

    class _FakeESNames:
        def query_findings_hybrid(self, **_kw: Any) -> dict[str, Any]:
            return {
                "items": [
                    {
                        "event_id": "es-map-1",
                        "finding_id": "es-map-1",
                        "rule_title": "Test Finding",
                        "urgency": "high",
                        "status": 2,
                        "status_label": "In Progress",
                        "owner": "daniel.brooks",
                        "notes": [],
                        "_time": "2026-11-29T02:00:00Z",
                    }
                ],
                "total": 1,
            }

        def list_notes_hybrid(self, record_id: str) -> dict[str, Any]:
            return {
                "items": [
                    {
                        "id": "es-remote-1",
                        "title": "",
                        "content": "ES remote platform note",
                        "author": {"username": "daniel.brooks", "realname": "Daniel Brooks (Tier 3)"},
                        "create_time": "2026-11-29T02:08:00Z",
                    }
                ],
                "total": 1,
            }

    monkeypatch.setattr("soclens.web.state.SentinelOneClient", lambda **_kw: _FakeS1Names())
    monkeypatch.setattr("soclens.web.state.RecordedFutureClient", lambda **_kw: _FakeRFNames())
    monkeypatch.setattr("soclens.web.state.SplunkESClient", lambda **_kw: _FakeESNames())

    app = create_app(workspace_dir=tmp_path / "ws_names", bootstrap_token="tok-names", admin_enabled=True)
    try:
        hdrs = _auth_headers(app, "tok-names")
        assert (
            asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/onboarding/setup-user",
                    headers=hdrs,
                    json_body={
                        "analyst_id": "sean",
                        "display_name": "Sean",
                        "splunk_es_user": "daniel.brooks",
                        "password": "LongUserPassword!99",
                    },
                )
            ).status
            == 200
        )
        assert (
            asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/rf/user-mappings",
                    headers=hdrs,
                    json_body={
                        "analyst_id": "sean",
                        "rf_user_id": "uhash:rf-daniel",
                        "rf_username": "daniel.brooks",
                        "rf_display_name": "Daniel Brooks (RF)",
                        "rf_email": "daniel.brooks@example.invalid",
                    },
                )
            ).status
            == 200
        )

        # Hydrate queue & details -> ALL three platforms map Daniel Brooks / uhash:rf-daniel directly to "Sean"
        assert (
            asyncio.run(
                _call_asgi(
                    app,
                    "GET",
                    "/api/queue",
                    query_string="refresh=1&hydrate_notes=1&timeframe=any",
                    headers=hdrs,
                )
            ).status
            == 200
        )
        for src_kind, nid in (
            ("splunk_es", "es-map-1"),
            ("s1_threat", "s1-t-map"),
            ("rf_alert", "rf-a-map"),
            ("rf_playbook", "rf-pb-map"),
        ):
            det = asyncio.run(
                _call_asgi(
                    app,
                    "GET",
                    "/api/queue/detail",
                    query_string=f"source_kind={src_kind}&native_id={nid}&refresh=1",
                    headers=hdrs,
                )
            )
            assert det.status == 200, (src_kind, det.text)
            dj = det.json()
            assert dj["assignee_display"] == "Sean", (src_kind, dj)
            assert len(dj["notes"]) >= 1, (src_kind, dj)
            assert all(n["author"] == "Sean" for n in dj["notes"]), (src_kind, dj["notes"])

        # Learned alias also maps bare string "Daniel Brooks (Tier 3)" on stale cached notes directly to "Sean"
        resolver = app.state.runtime.make_note_author_resolver(analyst_id="sean", display_name="Sean")
        re_merged = merge_normalized_notes(
            [{"id": "stale-1", "author": "Daniel Brooks (Tier 3)", "text": "Old cached note"}],
            author_resolver=resolver,
        )
        assert re_merged[0]["author"] == "Sean"
    finally:
        app.state.runtime.cleanup()

    # Verify MockAPIManager S1 GET threats/<id>/notes & RF playbook log_entry roundtrip
    mgr = MockAPIManager(tmp_path / "mock_lab")
    mgr.configure_endpoints(
        rf={"api_token": "mock-rf-test", "require_auth": True},
        s1={"api_token": "mock-s1-test", "require_auth": True},
    )
    mgr.ensure_generated()
    s1_srv = mgr.s1_server
    rf_srv = mgr.rf_server
    tid = s1_srv.state["threats"][0]["id"]
    s1_hdrs = {"Authorization": f"ApiToken {mgr.s1_config.api_token}"}
    st_post, _, _ = s1_srv._handle_request_locked(
        method="POST",
        path="/web/api/v2.1/threats/notes",
        query={},
        headers=s1_hdrs,
        json_body={"filter": {"ids": [tid]}, "data": {"text": "Mock S1 roundtrip note"}},
        form_data={},
    )
    assert st_post == 200
    st_get, body_get, _ = s1_srv._handle_request_locked(
        method="GET",
        path=f"/web/api/v2.1/threats/{tid}/notes",
        query={},
        headers=s1_hdrs,
        json_body=None,
        form_data={},
    )
    assert st_get == 200
    assert any(n["text"] == "Mock S1 roundtrip note" and n.get("creator") for n in body_get["data"])

    pbid = next(iter(rf_srv.state["playbook_alerts"]))
    rf_hdrs = {"X-RFToken": mgr.rf_config.api_token}
    st_pb, pb_resp, _ = rf_srv._handle_request_locked(
        method="PUT",
        path=f"/playbook-alert/common/{pbid}",
        query={},
        headers=rf_hdrs,
        json_body={"assignee": "Sean", "log_entry": "Mock RF PB closing note", "status": "Dismissed"},
        form_data={},
    )
    assert st_pb == 200
    assert any(
        lg.get("log_entry") == "Mock RF PB closing note" and lg.get("author_name") == "Sean"
        for lg in pb_resp["data"].get("panel_log_v2") or []
    )
