"""Tests for Splunk ES status/disposition/user hydration, user passwords, multi-instance userland credentials, and RF key precedence."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from soclens.connectors.recorded_future import RecordedFutureClient
from soclens.connectors.splunk_es import SplunkESClient
from soclens.core_config.settings import save_profile_settings
from soclens.web import create_app
from tests.test_web_server import _auth_headers, _call_asgi


def _make_app(tmp_path: Path):
    app = create_app(workspace_dir=tmp_path, admin_enabled=False, dry_run=True)
    runtime = app.state.runtime
    headers = _auth_headers(app, runtime.auth_manager.bootstrap_token)
    return app, runtime, headers


def _req(app, headers: dict[str, str], method: str, path: str, *, json_body: Any = None):
    clean_path, _, qs = path.partition("?")
    return asyncio.run(
        _call_asgi(app, method, clean_path, headers=headers, json_body=json_body, query_string=qs)
    )


def _mock_response(status_code: int, payload: Any = None, text: str = "") -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = {}
    if payload is not None:
        resp.json.return_value = payload
        resp.text = json.dumps(payload)
    else:
        resp.text = text
        resp.json.side_effect = ValueError("no json")
    return resp


def test_splunk_es_hydrates_reviewstatuses_dispositions_and_users(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("soclens.core_config.settings._DEFAULT_SETTINGS_PATH_OVERRIDE", tmp_path / "settings.json")
    mock_splunk = MagicMock()
    mock_splunk.verify_ssl = False

    def _fake_request(method: str, endpoint: str, **_kw):
        if "conf-reviewstatuses" in endpoint:
            return _mock_response(
                200,
                {
                    "entry": [
                        {"name": "status=1", "content": {"label": "New", "description": "Fresh notable"}},
                        {"name": "status=9", "content": {"label": "Escalated Tier 2", "description": "Custom ES status", "end": "0"}},
                        {"name": "status=3", "content": {"label": "Pending", "hidden": "1"}},
                        {"name": "disposition:1", "content": {"label": "True Positive - Confirmed"}},
                        {"name": "disposition:9", "content": {"label": "Custom Contained", "default": "1"}},
                    ]
                },
            )
        if "conf-incident_review" in endpoint:
            return _mock_response(
                200,
                {"entry": [{"name": "incident_review", "content": {"require_comment": "1", "comment_minimum_length": "10"}}]},
            )
        return _mock_response(404)

    mock_splunk._request.side_effect = _fake_request
    mock_splunk.list_users.return_value = [
        {"username": "jdoe", "realname": "Jane Doe", "email": "jdoe@example.com", "roles": ["ess_analyst"]},
        {"username": "admin", "realname": "Administrator", "email": "", "roles": ["admin"]},
    ]
    mock_splunk.get_current_user.return_value = "jdoe"

    es = SplunkESClient(splunk_client=mock_splunk)
    schema = es.get_closing_schema(force_refresh=True)
    assert schema["source"] == "live"
    assert schema["require_comment"] is True
    assert schema["comment_minimum_length"] == 10
    status_labels = {str(s["code"]): s["label"] for s in schema["statuses"]}
    assert status_labels["9"] == "Escalated Tier 2"
    assert "3" not in status_labels  # hidden=1 excluded
    disp_labels = {d["id"]: d["label"] for d in schema["dispositions"]}
    assert disp_labels["disposition:1"] == "True Positive - Confirmed"
    assert disp_labels["disposition:9"] == "Custom Contained"

    app, runtime, auth_headers = _make_app(tmp_path)
    try:
        runtime.splunk_es_client = es
        runtime._injected_clients.add("splunk_es_client")
        save_profile_settings({"splunk_es_default_owner": "jdoe"})
        res = _req(app, auth_headers, "GET", "/api/splunk-es/closing-schema?refresh=1")
        assert res.status == 200
        body = res.json()
        assert body["default_owner"] == "jdoe"
        assert len(body["users"]) == 2
        assert body["users"][0]["username"] == "jdoe"
    finally:
        from soclens.platform.timezone import reset_active_timezone

        reset_active_timezone()
        runtime.cleanup()


def test_splunk_es_hydrates_bare_numeric_reviewstatuses_and_log_review_fallback() -> None:
    """Validate real Splunk ES 8.x conf-reviewstatuses (bare '0'..'6' + status_type='notable') & empty conf-incident_review."""
    mock_splunk = MagicMock()
    mock_splunk.verify_ssl = False
    posted_bulk: list[dict[str, Any]] = []

    def _fake_request(method: str, endpoint: str, **kw):
        if method == "GET" and "conf-reviewstatuses" in endpoint:
            return _mock_response(
                200,
                {
                    "entry": [
                        {"name": "0", "content": {"label": "Unassigned", "status_type": "notable", "hidden": "0", "end": "0"}},
                        {"name": "1", "content": {"label": "New", "status_type": "notable", "hidden": "0", "end": "0"}},
                        {"name": "5", "content": {"label": "Closed", "status_type": "notable", "hidden": "0", "end": "1"}},
                        {"name": "6", "content": {"label": "Escalated To Client", "status_type": "notable", "hidden": "0", "end": "1"}},
                        {"name": "disposition:0", "content": {"label": "Unassigned", "status_type": "disposition", "hidden": "1"}},
                        {"name": "disposition:7", "content": {"label": "Testing Cache", "status_type": "disposition", "hidden": "0"}},
                        {"name": "investigation:1", "content": {"label": "New", "status_type": "investigation", "hidden": "0"}},
                        {"name": "transitioner:_spl_role_for_sidecar_edge", "content": {"label": "", "status_type": "notable"}},
                    ]
                },
            )
        if method == "GET" and "conf-incident_review" in endpoint:
            return _mock_response(200, {"entry": []})
        if method == "GET" and "conf-log_review" in endpoint:
            return _mock_response(
                200,
                {
                    "entry": [
                        {"name": "comment", "content": {"is_required": "0", "minimum_length": "20"}},
                        {"name": "disposition", "content": {"is_required": "0"}},
                    ]
                },
            )
        if method == "POST" and "bulk_update" in endpoint:
            posted_bulk.append(dict(kw.get("json") or {}))
            return _mock_response(200, [{"id": "inv-1"}])
        return _mock_response(404)

    mock_splunk._request.side_effect = _fake_request
    es = SplunkESClient(splunk_client=mock_splunk)
    schema = es.get_closing_schema(force_refresh=True)
    assert schema["source"] == "live"
    assert schema["require_comment"] is False
    assert schema["comment_minimum_length"] == 20
    codes = [st["code"] for st in schema["statuses"]]
    assert codes[0] == 0
    assert 6 in codes
    assert all(not str(c).startswith(("transitioner:", "investigation:")) for c in codes)
    custom = next(st for st in schema["statuses"] if st["code"] == 6)
    assert custom["label"] == "Escalated To Client"
    assert custom["is_custom"] is True
    assert custom["is_closed"] is True
    unassigned = next(st for st in schema["statuses"] if st["code"] == 0)
    assert unassigned["is_custom"] is False

    es.bulk_update_findings(record_ids=["inv-1"], status="6")
    assert posted_bulk[-1]["status"] == "Escalated To Client"


def test_rf_personal_over_global_key_precedence() -> None:
    calls: list[tuple[str, str]] = []
    mock_session = MagicMock()
    mock_session.verify = True

    def _fake_session_request(**kwargs):
        url = str(kwargs["url"])
        headers = kwargs["headers"]
        tok = headers.get("X-RFToken") or headers.get("Authorization") or ""
        calls.append((url, tok))
        if "/playbook-alert/" in url and tok == "personal-rf-key":
            return _mock_response(403, {"error": {"message": "Playbook alerts not licensed for this token"}})
        return _mock_response(200, {"data": {"ok": True}})

    mock_session.request.side_effect = _fake_session_request

    client = RecordedFutureClient(
        api_token="personal-rf-key",
        fallback_api_token="global-rf-key",
        session=mock_session,
        retry_backoff=0.0,
    )

    # Alert API works with personal key
    r1 = client._request("GET", "/alert/search", retries=1)
    assert r1.status_code == 200
    assert calls[-1][1] == "personal-rf-key"

    # Playbook alert API denied for personal -> falls back to global key
    r2 = client._request("POST", "/playbook-alert/search", json_data={}, retries=1)
    assert r2.status_code == 200
    assert calls[-2][1] == "personal-rf-key"
    assert calls[-1][1] == "global-rf-key"

    # Second Playbook alert call skips personal key directly and uses global key
    calls.clear()
    r3 = client._request("GET", "/playbook-alert/pa-123", retries=1)
    assert r3.status_code == 200
    assert len(calls) == 1
    assert calls[0][1] == "global-rf-key"

    # Alert API still uses personal key
    calls.clear()
    r4 = client._request("GET", "/alert/abc", retries=1)
    assert r4.status_code == 200
    assert calls[0][1] == "personal-rf-key"


def test_user_password_multi_instance_credentials_and_expiry(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("soclens.core_config.settings._DEFAULT_SETTINGS_PATH_OVERRIDE", tmp_path / "settings.json")
    # Configure 1 primary + 2 additional S1 instances (3 spots) without global tokens
    save_profile_settings(
        {
            "s1_console_url": "https://s1-primary.example.net",
            "s1_instances": json.dumps(
                [
                    {"id": "s1-2", "label": "S1 EMEA", "console_url": "https://s1-emea.example.net", "enabled": True},
                    {"id": "s1-3", "label": "S1 APAC", "console_url": "https://s1-apac.example.net", "enabled": True},
                ]
            ),
            "rf_api_token": "global-rf-master-key",
        }
    )

    app, runtime, auth_headers = _make_app(tmp_path)
    try:
        # 1. Onboarding user setup creates individual user password & unlocks session
        ob_res = _req(
            app,
            auth_headers,
            "POST",
            "/api/onboarding/setup-user",
            json_body={
                "analyst_id": "alice",
                "display_name": "Alice Analyst",
                "splunk_es_user": "alice_es",
                "password": "AliceStrongUserPass!2026",
                "confirm_password": "AliceStrongUserPass!2026",
            },
        )
        assert ob_res.status == 200
        assert ob_res.json()["user_unlocked"] is True

        # 2. Save personal credentials for S1 (all 3 spots) and RF (with soon-expiring date)
        soon_date = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 3 * 86400))
        for inst_id, tok in (("primary", "s1-p-1"), ("s1-2", "s1-p-2"), ("s1-3", "s1-p-3")):
            c_res = _req(
                app,
                auth_headers,
                "POST",
                "/api/user/credentials",
                json_body={
                    "service": "sentinelone",
                    "instance_id": inst_id,
                    "api_token": tok,
                    "expires_at": soon_date,
                },
            )
            assert c_res.status == 200

        rf_res = _req(
            app,
            auth_headers,
            "POST",
            "/api/user/credentials",
            json_body={
                "service": "recorded_future",
                "instance_id": "primary",
                "api_token": "alice-personal-rf-key",
                "expires_at": soon_date,
            },
        )
        assert rf_res.status == 200
        rf_body = rf_res.json()
        assert len(rf_body["slots"]["sentinelone"]) == 3
        assert len(rf_body["expiring_alerts"]) == 4
        assert all(a["expiry_status"] == "expiring_soon" for a in rf_body["expiring_alerts"])

        # Personal action clients hydrate all 3 S1 instances + RF with Personal key ONLY,
        # while sync/read clients stay isolated to Global settings ONLY.
        assert len(runtime.get_personal_s1_clients()) == 3
        assert len(runtime.get_s1_clients()) == 0
        rf_personal = runtime.get_personal_rf_client()
        assert rf_personal is not None
        assert rf_personal.api_token == "alice-personal-rf-key"
        assert rf_personal.fallback_api_token is None
        rf_global = runtime.get_rf_client()
        assert rf_global is not None
        assert rf_global.api_token == "global-rf-master-key"

        # 3. Lock user -> clears in-memory personal secrets; global sync RF remains unaffected
        lock_res = _req(app, auth_headers, "POST", "/api/user/auth/lock", json_body={})
        assert lock_res.status == 200
        assert lock_res.json()["user_unlocked"] is False
        assert len(runtime.get_personal_s1_clients()) == 0
        assert runtime.get_personal_rf_client() is None
        assert runtime.get_rf_client() is not None
        assert runtime.get_rf_client().api_token == "global-rf-master-key"

        # Cannot save credentials while locked
        denied_res = _req(
            app,
            auth_headers,
            "POST",
            "/api/user/credentials",
            json_body={"service": "sentinelone", "instance_id": "primary", "api_token": "x"},
        )
        assert denied_res.status == 403

        # 4. Wrong password rejected
        bad_unlock = _req(
            app,
            auth_headers,
            "POST",
            "/api/user/auth/unlock",
            json_body={"analyst_id": "alice", "password": "wrong-password"},
        )
        assert bad_unlock.status == 401

        # 5. Unlock with correct password -> rehydrates encrypted personal credentials from DB
        good_unlock = _req(
            app,
            auth_headers,
            "POST",
            "/api/user/auth/unlock",
            json_body={"analyst_id": "alice", "password": "AliceStrongUserPass!2026"},
        )
        assert good_unlock.status == 200
        assert good_unlock.json()["user_unlocked"] is True
        assert len(runtime.get_personal_s1_clients()) == 3
        rf_cli2 = runtime.get_personal_rf_client()
        assert rf_cli2 is not None
        assert rf_cli2.api_token == "alice-personal-rf-key"
    finally:
        from soclens.platform.timezone import reset_active_timezone

        reset_active_timezone()
        runtime.cleanup()


def test_profile_rbac_per_tenant_credentials_and_global_rf_research_fallback(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr("soclens.core_config.settings._DEFAULT_SETTINGS_PATH_OVERRIDE", tmp_path / "settings.json")
    # Global RF key on 'default' profile
    save_profile_settings({"rf_api_token": "global-default-rf-key"}, profile="default")

    # Standard user app (non-admin)
    app, runtime, auth_headers = _make_app(tmp_path)
    try:
        # 1. Standard user cannot create, clear, or delete profiles
        r_create = _req(
            app,
            auth_headers,
            "POST",
            "/api/settings/profiles/activate",
            json_body={"profile": "tenant-1", "create": True},
        )
        assert r_create.status == 403

        r_del = _req(
            app, auth_headers, "POST", "/api/settings/profiles/delete", json_body={"profile": "default"}
        )
        assert r_del.status == 403

        r_clr = _req(
            app, auth_headers, "POST", "/api/settings/profiles/clear", json_body={"profile": "default"}
        )
        assert r_clr.status == 403

        # Tier 2 user also cannot create/delete/clear profiles
        runtime.storage.set_tier2_password("Tier2SharedPassword-2026!")
        t2_res = _req(
            app,
            auth_headers,
            "POST",
            "/api/admin/auth/unlock-tier2",
            json_body={"password": "Tier2SharedPassword-2026!"},
        )
        assert t2_res.status == 200
        r_t2_create = _req(
            app,
            auth_headers,
            "POST",
            "/api/settings/profiles/activate",
            json_body={"profile": "tenant-1", "create": True},
        )
        assert r_t2_create.status == 403

        # 2. Admin creates tenant-1 (S1 only), tenant-2 (S1 + Splunk), tenant-3 (Splunk + RF + S1)
        runtime.admin_enabled = True
        for prof_name, prof_settings in (
            ("tenant-1", {"s1_console_url": "https://t1-s1.example.net"}),
            ("tenant-2", {"s1_console_url": "https://t2-s1.example.net", "splunk_host": "https://t2-sp.example.net:8089"}),
            ("tenant-3", {"s1_console_url": "https://t3-s1.example.net", "splunk_host": "https://t3-sp.example.net:8089", "rf_api_token": "t3-rf-key"}),
        ):
            cr = _req(
                app,
                auth_headers,
                "POST",
                "/api/settings/profiles/activate",
                json_body={"profile": prof_name, "create": True},
            )
            assert cr.status == 200
            sv = _req(app, auth_headers, "POST", "/api/settings", json_body={"settings": prof_settings})
            assert sv.status == 200

        # Drop back to standard user
        runtime.admin_enabled = False
        _req(app, auth_headers, "POST", "/api/admin/auth/lock-tier2", json_body={})

        # Standard user sets up user password and selects tenant-1
        ob = _req(
            app,
            auth_headers,
            "POST",
            "/api/onboarding/setup-user",
            json_body={
                "analyst_id": "bob",
                "password": "BobStrongUserPass!2026",
                "confirm_password": "BobStrongUserPass!2026",
            },
        )
        assert ob.status == 200

        sw1 = _req(
            app,
            auth_headers,
            "POST",
            "/api/settings/profiles/activate",
            json_body={"profile": "tenant-1", "create": False},
        )
        assert sw1.status == 200
        assert sw1.json()["active_profile"] == "tenant-1"

        # Save Bob's personal S1 key for tenant-1
        c1 = _req(
            app,
            auth_headers,
            "POST",
            "/api/user/credentials",
            json_body={"service": "sentinelone", "instance_id": "primary", "api_token": "bob-t1-s1-tok"},
        )
        assert c1.status == 200
        assert len(runtime.get_personal_s1_clients()) == 1
        assert len(runtime.get_s1_clients()) == 0
        # tenant-1 has NO personal or tenant RF key; read-only research uses 'default' global RF key even in web mode
        assert runtime.get_rf_client() is None
        assert runtime.get_personal_rf_client() is None
        research_rf = runtime.get_rf_research_client()
        assert research_rf is not None
        assert research_rf.api_token == "global-default-rf-key"

        # Switch to tenant-2: tenant-1's S1 personal token does not bleed into tenant-2
        sw2 = _req(
            app,
            auth_headers,
            "POST",
            "/api/settings/profiles/activate",
            json_body={"profile": "tenant-2", "create": False},
        )
        assert sw2.status == 200
        assert len(runtime.get_personal_s1_clients()) == 0
    finally:
        from soclens.platform.timezone import reset_active_timezone

        reset_active_timezone()
        runtime.cleanup()


def test_ai_threat_hunt_user_targeted_sharing(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("soclens.core_config.settings._DEFAULT_SETTINGS_PATH_OVERRIDE", tmp_path / "settings.json")
    app, runtime, auth_headers = _make_app(tmp_path)
    try:
        # Register 3 users in the profile
        for uid, disp in (("alice", "Alice"), ("bob", "Bob"), ("charlie", "Charlie")):
            runtime.storage.create_or_update_user_profile(
                uid, password=f"{uid}-StrongPass-2026!", display_name=disp
            )

        runtime.set_analyst_identity("alice", persist=True)
        c_res = _req(
            app,
            auth_headers,
            "POST",
            "/api/ai/threads",
            json_body={"title": "Targeted Hunt", "shared_with": ["bob"]},
        )
        assert c_res.status == 200
        tid = c_res.json()["thread"]["id"]
        assert c_res.json()["thread"]["is_shared"] is True
        assert c_res.json()["thread"]["shared_with"] == ["bob"]

        # Alice sees share_users and her thread
        l_alice = _req(app, auth_headers, "GET", "/api/ai/threads?scope=all")
        assert l_alice.status == 200
        share_ids = {u["analyst_id"] for u in l_alice.json()["share_users"]}
        assert {"alice", "bob", "charlie"}.issubset(share_ids)
        assert any(t["id"] == tid for t in l_alice.json()["threads"])

        # Bob (targeted) can list and read it
        runtime.set_analyst_identity("bob", persist=True)
        l_bob = _req(app, auth_headers, "GET", "/api/ai/threads?scope=all")
        assert any(t["id"] == tid for t in l_bob.json()["threads"])
        g_bob = _req(app, auth_headers, "GET", f"/api/ai/threads/{tid}")
        assert g_bob.status == 200

        # Charlie (not in shared_with) cannot list or read it
        runtime.set_analyst_identity("charlie", persist=True)
        l_charlie = _req(app, auth_headers, "GET", "/api/ai/threads?scope=all")
        assert not any(t["id"] == tid for t in l_charlie.json()["threads"])
        g_charlie = _req(app, auth_headers, "GET", f"/api/ai/threads/{tid}")
        assert g_charlie.status == 403

        # Alice expands sharing to everyone in profile
        runtime.set_analyst_identity("alice", persist=True)
        u_all = _req(
            app,
            auth_headers,
            "PATCH",
            f"/api/ai/threads/{tid}",
            json_body={"is_shared": True, "shared_with": []},
        )
        assert u_all.status == 200
        assert u_all.json()["thread"]["shared_with"] == []

        runtime.set_analyst_identity("charlie", persist=True)
        assert _req(app, auth_headers, "GET", f"/api/ai/threads/{tid}").status == 200
    finally:
        from soclens.platform.timezone import reset_active_timezone

        reset_active_timezone()
        runtime.cleanup()


def test_user_settings_scope_isolation_headless_tag_and_full_onboarding(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr("soclens.core_config.settings._DEFAULT_SETTINGS_PATH_OVERRIDE", tmp_path / "settings.json")
    save_profile_settings(
        {
            "s1_console_url": "https://s1.example.net",
            "s1_api_token": "global-s1-headless-only",
            "splunk_host": "https://splunk.example.net:8089",
            "splunk_token": "global-splunk-headless-only",
            "rf_api_token": "global-rf-headless-only",
        },
        profile="default",
    )
    app = create_app(workspace_dir=tmp_path, admin_enabled=True, dry_run=True)
    runtime = app.state.runtime
    auth_headers = _auth_headers(app, runtime.auth_manager.bootstrap_token)
    try:
        # 1. Even in Admin mode, ?scope=user filters out global/admin categories
        user_view = _req(app, auth_headers, "GET", "/api/settings?scope=user")
        assert user_view.status == 200
        uv_cats = {c["id"] for c in user_view.json()["categories"]}
        assert "recorded_future" not in uv_cats
        assert "sentinelone" not in uv_cats
        assert "splunk" not in uv_cats

        # Admin scope shows global settings tagged with global_sync_only=True (and headless_only=False)
        admin_view = _req(app, auth_headers, "GET", "/api/settings?scope=admin")
        assert admin_view.status == 200
        by_key = {s["key"]: s for s in admin_view.json()["settings"]}
        assert by_key["rf_api_token"]["global_sync_only"] is True
        assert by_key["s1_api_token"]["global_sync_only"] is True
        assert by_key["splunk_token"]["global_sync_only"] is True
        assert by_key["rf_api_token"]["headless_only"] is False
        assert by_key["s1_api_token"]["headless_only"] is False
        assert by_key["splunk_token"]["headless_only"] is False

        # 2. Global tokens power live sync/read clients in standard mode (headless_backend=False),
        # while personal action clients NEVER fall back to global tokens!
        assert runtime.headless_backend is False
        assert len(runtime.get_s1_clients()) == 1
        assert len(runtime.get_splunk_clients()) == 1
        assert len(runtime.get_rf_clients()) == 1
        assert runtime.get_personal_s1_clients() == []
        assert runtime.get_personal_splunk_clients() == []
        assert runtime.get_personal_rf_clients() == []

        # 3. Full new-user onboarding sets all user options
        ob = _req(
            app,
            auth_headers,
            "POST",
            "/api/onboarding/setup-user",
            json_body={
                "analyst_id": "dana",
                "display_name": "Dana SOC",
                "splunk_es_user": "dana_es",
                "token_expiry_warn_days": 7,
                "soclens_timezone": "America/New_York",
                "active_profile": "default",
                "password": "DanaStrongPassword!2026",
                "confirm_password": "DanaStrongPassword!2026",
            },
        )
        assert ob.status == 200
        prof = runtime.storage.get_user_profile("dana")
        assert prof is not None
        assert prof["display_name"] == "Dana SOC"
        assert prof["splunk_es_user"] == "dana_es"
        assert prof["token_expiry_warn_days"] == 7
    finally:
        from soclens.platform.timezone import reset_active_timezone

        reset_active_timezone()
        runtime.cleanup()


def test_user_secret_management_pam_auth_hydration_and_manual_lock(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr("soclens.core_config.settings._DEFAULT_SETTINGS_PATH_OVERRIDE", tmp_path / "settings.json")
    save_profile_settings(
        {
            "s1_console_url": "https://s1.example.net",
            "splunk_host": "https://splunk.example.net:8089",
            "secret_provider": "secret_server",
            "tss_base_url": "https://pam.example.net/SecretServer",
            "tss_auth_mode": "password",
            "user_secret_map": json.dumps(
                {
                    "sentinelone:primary": "secret_server:1001:api_token",
                    "splunk:primary:token": "secret_server:1002:token",
                }
            ),
        },
        profile="default",
    )

    app, runtime, auth_headers = _make_app(tmp_path)
    try:
        ob = _req(
            app,
            auth_headers,
            "POST",
            "/api/onboarding/setup-user",
            json_body={
                "analyst_id": "eve",
                "password": "EveStrongPassword!2026",
                "confirm_password": "EveStrongPassword!2026",
            },
        )
        assert ob.status == 200

        # 1. GET /api/user/profile exposes Secret Server password auth fields & marks slots pam_managed
        prof_res = _req(app, auth_headers, "GET", "/api/user/profile")
        assert prof_res.status == 200
        ss = prof_res.json()["secret_store"]
        assert ss["enabled"] is True
        assert ss["provider"] == "secret_server"
        assert ss["auth_mode"] == "password"
        field_keys = [f["key"] for f in ss["required_fields"]]
        assert field_keys == ["tss_username", "tss_password", "tss_domain"]
        assert prof_res.json()["slots"]["sentinelone"][0]["pam_managed"] is True
        assert prof_res.json()["slots"]["splunk"][0]["pam_managed"] is True

        # 2. Manual entry on PAM-managed slots is strictly forbidden (403)
        man_s1 = _req(
            app,
            auth_headers,
            "POST",
            "/api/user/credentials",
            json_body={"service": "sentinelone", "instance_id": "primary", "api_token": "manual-nope"},
        )
        assert man_s1.status == 403
        assert "secret management" in man_s1.json()["error"].lower()

        man_del = _req(
            app,
            auth_headers,
            "DELETE",
            "/api/user/credentials?service=splunk&instance_id=primary",
        )
        assert man_del.status == 403

        # 3. User authenticates to Secret Server and hydrates personal keys into memory
        fake_provider = MagicMock()
        fake_provider.__enter__.return_value = fake_provider
        fake_provider.__exit__.return_value = False
        fake_provider.resolve_mapped_settings.return_value = {
            "sentinelone:primary:api_token": "pam-s1-secret-token",
            "splunk:primary:token": "pam-splunk-secret-token",
        }
        monkeypatch.setattr(
            "soclens.secret_stores.build_secret_store_provider",
            lambda cfg, stop_event=None: fake_provider,
        )

        hyd_res = _req(
            app,
            auth_headers,
            "POST",
            "/api/user/hydrate-secrets",
            json_body={"tss_username": "eve.ad", "tss_password": "EvePamPassword!"},
        )
        assert hyd_res.status == 200
        hyd_body = hyd_res.json()
        assert hyd_body["secret_store"]["hydrated"] is True
        assert sorted(hyd_body["hydrated_slots"]) == ["sentinelone:primary", "splunk:primary"]
        assert len(runtime.get_personal_s1_clients()) == 1
        assert len(runtime.get_personal_splunk_clients()) == 1
        assert runtime.get_s1_clients() == []
        assert runtime.get_splunk_clients() == []
    finally:
        from soclens.platform.timezone import reset_active_timezone

        reset_active_timezone()
        runtime.cleanup()


def test_cluster_sync_and_queue_refresh_use_global_while_actions_use_personal(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify cluster sync, queue refresh, detail hydration, and ES schema always use global tokens,
    while mutating actions strictly require and send unlocked personal tokens (never falling back to global)."""
    monkeypatch.setattr("soclens.core_config.settings._DEFAULT_SETTINGS_PATH_OVERRIDE", tmp_path / "settings.json")
    save_profile_settings(
        {
            "s1_console_url": "https://s1.example.net",
            "s1_api_token": "global-s1-sync-tok",
            "splunk_host": "https://splunk.example.net:8089",
            "splunk_token": "global-es-sync-tok",
            "rf_api_token": "global-rf-sync-tok",
        },
        profile="default",
    )

    from soclens.connectors.sentinelone import SentinelOneClient
    from soclens.connectors.splunk import SplunkClient
    from soclens.events import (
        CACHE_SOURCE_ES,
        CACHE_SOURCE_RF,
        CACHE_SOURCE_RF_PLAYBOOK,
        CACHE_SOURCE_S1,
    )

    recorded_rf_tokens: list[tuple[str, str, str]] = []
    recorded_s1_tokens: list[tuple[str, str]] = []
    recorded_es_tokens: list[tuple[str, str, str]] = []

    def _fake_rf_request(self, method: str, endpoint: str, **kwargs):
        tok = self.api_token
        recorded_rf_tokens.append((method, endpoint, tok))
        if endpoint in ("/alert/v3", "/alert/search"):
            return _mock_response(
                200,
                {
                    "data": {
                        "results": [
                            {
                                "id": "rf-cl-1",
                                "title": "Global RF Alert",
                                "log": {"triggered": "2026-11-28T20:00:00Z", "status_date": "2026-11-28T20:00:00Z"},
                                "ai_insights": {"comment": None},
                                "review": {"status": "Unassigned", "statusInPortal": "New"},
                                "rule": {"name": "Domain Rule"},
                            }
                        ]
                    }
                },
            )
        if endpoint in ("/alert/v3/rf-cl-1", "/v3/alerts/rf-cl-1"):
            return _mock_response(
                200,
                {
                    "data": {
                        "id": "rf-cl-1",
                        "title": "Global RF Alert",
                        "log": {"triggered": "2026-11-28T20:00:00Z", "status_date": "2026-11-28T20:00:00Z"},
                        "review": {"status": "Unassigned", "statusInPortal": "New", "note": ""},
                        "rule": {"name": "Domain Rule"},
                        "hits": [],
                    }
                },
            )
        if endpoint == "/playbook-alert/search":
            return _mock_response(
                200,
                {
                    "data": [
                        {
                            "playbook_alert_id": "pb-1",
                            "category": "domain_abuse",
                            "title": "Global PB Alert",
                            "created": "2026-11-28T20:00:00Z",
                            "status": "New",
                        }
                    ]
                },
            )
        if endpoint.endswith("/info"):
            return _mock_response(200, {"id": "wl-1", "type": "entity"})
        return _mock_response(200, {"result": "ok", "status": "ok"})

    def _fake_s1_list(self, **_kwargs):
        recorded_s1_tokens.append(("list_unified_alerts", self.config.api_token))
        if self.config.api_token != "global-s1-sync-tok":
            raise AssertionError(f"Expected global S1 token for list, got {self.config.api_token!r}")
        return [
            {
                "id": "s1-t-1",
                "threatInfo": {
                    "threatId": "s1-t-1",
                    "threatName": "Global S1 Threat",
                    "createdAt": "2026-11-28T20:00:00Z",
                    "incidentStatus": "unresolved",
                    "analystVerdict": "undefined",
                },
            }
        ]

    def _fake_s1_verdict(self, threat_ids, verdict):
        recorded_s1_tokens.append(("update_threat_verdict", self.config.api_token))
        if self.config.api_token == "s1-denied-personal-tok":
            from soclens.connectors.sentinelone import SentinelOneError

            raise SentinelOneError("HTTP 403 Forbidden for personal S1 token", status_code=403)
        return {"affected": len(threat_ids), "verdict": verdict}

    def _fake_s1_status(self, threat_ids, status):
        recorded_s1_tokens.append(("update_threat_incident_status", self.config.api_token))
        return {"affected": len(threat_ids), "status": status}

    def _fake_s1_note(self, threat_id, text):
        recorded_s1_tokens.append(("add_threat_note", self.config.api_token))
        return {"id": threat_id, "text": text}

    def _fake_splunk_request(self, method: str, endpoint: str, **kwargs):
        tok = self.token or ""
        recorded_es_tokens.append((method, endpoint, tok))
        if "conf-reviewstatuses" in endpoint or "conf-incident_review" in endpoint:
            return _mock_response(200, {"entry": []})
        if "/services/search/v2/jobs" in endpoint or "/servicesNS/" in endpoint and "authentication/users" in endpoint:
            return _mock_response(200, {"entry": [], "results": []})
        if "authentication/current-context" in endpoint:
            return _mock_response(200, {"entry": [{"content": {"username": "sync_svc"}}]})
        if "notable" in endpoint or "investigations" in endpoint or "notes" in endpoint or "saved/searches" in endpoint:
            return _mock_response(200, {"success": True, "message": "updated"})
        return _mock_response(200, {"entry": [], "results": []})

    monkeypatch.setattr(RecordedFutureClient, "_request", _fake_rf_request)
    monkeypatch.setattr(SentinelOneClient, "list_sites", lambda self, **_kw: [])
    monkeypatch.setattr(SentinelOneClient, "list_unified_alerts", _fake_s1_list)
    monkeypatch.setattr(SentinelOneClient, "update_threat_verdict", _fake_s1_verdict)
    monkeypatch.setattr(SentinelOneClient, "update_threat_incident_status", _fake_s1_status)
    monkeypatch.setattr(SentinelOneClient, "add_threat_note", _fake_s1_note)
    monkeypatch.setattr(SplunkClient, "_request", _fake_splunk_request)
    monkeypatch.setattr(
        "soclens.connectors.splunk_es.SplunkESClient.query_findings_hybrid",
        lambda self, **_kw: (
            recorded_es_tokens.append(("GET", "/notables", self.client.token or ""))
            or {
                "items": [
                    {
                        "event_id": "es-notable-1",
                        "rule_name": "Global ES Notable",
                        "_time": "2026-11-28T20:00:00Z",
                        "urgency": "high",
                        "status_label": "New",
                    }
                ]
            }
        ),
    )

    app = create_app(workspace_dir=tmp_path, admin_enabled=True, dry_run=False)
    runtime = app.state.runtime
    auth_headers = _auth_headers(app, runtime.auth_manager.bootstrap_token)
    try:
        # 1. Even with NO unlocked user / no personal tokens, cluster sync + Refresh Queue work via global tokens!
        assert runtime.headless_backend is False
        assert runtime._preload_single_source(CACHE_SOURCE_ES, force_refresh=True, limit=10) == "done"
        assert runtime._preload_single_source(CACHE_SOURCE_S1, force_refresh=True, limit=10) == "done"
        assert runtime._preload_single_source(CACHE_SOURCE_RF, force_refresh=True, limit=10) == "done"
        assert runtime._preload_single_source(CACHE_SOURCE_RF_PLAYBOOK, force_refresh=True, limit=10) == "done"

        # Action endpoints MUST reject (no global fallback) when no personal tokens are unlocked
        for method, path, payload in (
            ("POST", "/api/splunk-es/action", {"record_ids": ["es-notable-1"], "status": "4", "double_confirmed": True}),
            ("POST", "/api/sentinelone/action", {"action": "close_case", "ids": ["s1-t-1"], "verdict": "false_positive", "status": "resolved", "note": "n", "double_confirmed": True}),
            ("POST", "/api/rf/alerts/close", {"alert_kind": "classic", "id": "rf-cl-1", "status": "Resolved", "note": "n"}),
            ("POST", "/api/admin/watchlists", {"action": "add_entity", "list_id": "wl-1", "entity": "evil.example", "double_confirmed": True}),
            ("POST", "/api/admin/es-detections", {"action": "set_mode", "name": "Test Rule", "mode": "Off", "double_confirmed": True}),
        ):
            rej = _req(app, auth_headers, method, path, json_body=payload)
            assert rej.status == 400, (path, rej.text)
            assert "personal" in rej.json()["error"].lower(), (path, rej.json())

        # 2. Onboard & save DISTINCT personal tokens for Alice
        ob = _req(
            app, auth_headers, "POST", "/api/onboarding/setup-user",
            json_body={
                "analyst_id": "alice",
                "display_name": "Alice",
                "password": "AliceStrongUserPass!2026",
                "confirm_password": "AliceStrongUserPass!2026",
            },
        )
        assert ob.status == 200
        for svc, payload in (
            ("sentinelone", {"service": "sentinelone", "instance_id": "primary", "api_token": "personal-s1-act-tok"}),
            ("recorded_future", {"service": "recorded_future", "instance_id": "primary", "api_token": "personal-rf-act-tok"}),
            ("splunk", {"service": "splunk", "instance_id": "primary", "token": "personal-es-act-tok"}),
        ):
            sv = _req(app, auth_headers, "POST", "/api/user/credentials", json_body=payload)
            assert sv.status == 200, svc

        # 3. With personal tokens UNLOCKED, live cluster sync + Refresh Queue + detail + schema STILL use GLOBAL tokens ONLY!
        recorded_rf_tokens.clear()
        recorded_s1_tokens.clear()
        recorded_es_tokens.clear()

        q_refresh = _req(app, auth_headers, "GET", "/api/queue?refresh=1&timeframe=any")
        assert q_refresh.status == 200
        assert any(r["native_id"] == "s1-t-1" for r in q_refresh.json()["items"])

        det_rf = _req(app, auth_headers, "GET", "/api/queue/detail?source_kind=rf_alert&native_id=rf-cl-1&refresh=1")
        assert det_rf.status == 200

        es_schema = _req(app, auth_headers, "GET", "/api/splunk-es/closing-schema?refresh=1")
        assert es_schema.status == 200

        assert recorded_s1_tokens and all(tok == "global-s1-sync-tok" for _op, tok in recorded_s1_tokens)
        assert recorded_rf_tokens and all(tok == "global-rf-sync-tok" for _m, _ep, tok in recorded_rf_tokens)
        assert recorded_es_tokens and all(tok == "global-es-sync-tok" for _m, _ep, tok in recorded_es_tokens)

        # 4. Mutating action endpoints strictly use Alice's PERSONAL tokens (never global!)
        recorded_rf_tokens.clear()
        recorded_s1_tokens.clear()
        recorded_es_tokens.clear()

        es_act = _req(
            app, auth_headers, "POST", "/api/splunk-es/action",
            json_body={
                "record_ids": ["es-notable-1"],
                "status": "4",
                "comment": "Closed by analyst",
                "double_confirmed": True,
            },
        )
        assert es_act.status == 200
        assert recorded_es_tokens and all(tok == "personal-es-act-tok" for _m, _ep, tok in recorded_es_tokens)

        s1_act = _req(
            app, auth_headers, "POST", "/api/sentinelone/action",
            json_body={
                "action": "close_case",
                "ids": ["s1-t-1"],
                "verdict": "false_positive",
                "status": "resolved",
                "note": "Closed via personal key",
                "double_confirmed": True,
            },
        )
        assert s1_act.status == 200
        assert recorded_s1_tokens and all(tok == "personal-s1-act-tok" for _op, tok in recorded_s1_tokens)

        rf_act = _req(
            app, auth_headers, "POST", "/api/rf/alerts/close",
            json_body={
                "alert_kind": "classic",
                "id": "rf-cl-1",
                "status": "Resolved",
                "note": "Closed via personal RF key",
            },
        )
        assert rf_act.status == 200
        assert recorded_rf_tokens and all(tok == "personal-rf-act-tok" for _m, _ep, tok in recorded_rf_tokens)

        wl_mut = _req(
            app, auth_headers, "POST", "/api/admin/watchlists",
            json_body={"action": "add_entity", "list_id": "wl-1", "entity": "evil.example", "double_confirmed": True},
        )
        assert wl_mut.status == 200
        assert recorded_rf_tokens[-1][2] == "personal-rf-act-tok"

        # 5. A 403 denial on a personal action token does NOT poison global cluster sync!
        assert _req(
            app, auth_headers, "POST", "/api/user/credentials",
            json_body={"service": "sentinelone", "instance_id": "primary", "api_token": "s1-denied-personal-tok"},
        ).status == 200
        denied_act = _req(
            app, auth_headers, "POST", "/api/sentinelone/action",
            json_body={
                "action": "update_threat_verdict",
                "ids": ["s1-t-1"],
                "verdict": "true_positive",
                "double_confirmed": True,
            },
        )
        assert denied_act.status == 400
        assert runtime.api_access.get_denial("sentinelone", credential_fp=runtime.get_service_credential_fp("sentinelone")) is None
        recorded_s1_tokens.clear()
        assert runtime._preload_single_source(CACHE_SOURCE_S1, force_refresh=True, limit=10) == "done"
        assert recorded_s1_tokens and all(tok == "global-s1-sync-tok" for _op, tok in recorded_s1_tokens)
    finally:
        from soclens.platform.timezone import reset_active_timezone

        reset_active_timezone()
        runtime.cleanup()
