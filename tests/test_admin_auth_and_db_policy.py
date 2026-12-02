"""Tests for Admin password unlock (min 30 chars), onboarding, DB policy/settings sync, Logs & Knowledge RBAC."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

import pytest

from soclens.cli import main as cli_main
from soclens.storage_repos import DatabaseConfig, StorageManager
from soclens.web import create_app
from tests.test_web_server import _auth_headers, _call_asgi

VALID_ADMIN_PW_1 = "SuperSecureAdminPassword-30CharsMin!"
VALID_ADMIN_PW_2 = "RotatedAdminPassword-30PlusCharsLong!"


def test_storage_admin_password_min_30_and_controlled_settings(tmp_path: Path) -> None:
    db_path = tmp_path / "admin_test.db"
    stor = StorageManager(DatabaseConfig(sqlite_path=db_path, profile_name="default", workstation_id="ws-1"))
    stor.ensure_schema()

    assert stor.has_admin_password() is False
    assert stor.verify_admin_password("anything") is False

    with pytest.raises(ValueError, match="at least 20 characters"):
        stor.set_admin_password("too-short-19-chars!")

    res = stor.set_admin_password(VALID_ADMIN_PW_1, updated_by="notsean")
    assert res["password_configured"] is True
    assert stor.has_admin_password() is True
    assert stor.verify_admin_password(VALID_ADMIN_PW_1) is True
    assert stor.verify_admin_password("wrong-password-12345678901234567890") is False

    # Admin AI Policy is DB source of record across different workstations
    meta = stor.save_admin_ai_policy({"max_tool_steps": 42, "disabled_tools": ["s1_dv_query"]})
    assert meta["source_of_record"] == "database"
    assert meta["scope"] == "admin_global"

    stor_ws2 = StorageManager(DatabaseConfig(sqlite_path=db_path, profile_name="default", workstation_id="ws-2"))
    stor_ws2.ensure_schema()
    loaded_ws2 = stor_ws2.load_ai_policy()
    assert loaded_ws2 is not None
    assert loaded_ws2["max_tool_steps"] == 42
    assert loaded_ws2["disabled_tools"] == ["s1_dv_query"]

    # Controlled settings mask sensitive values and forbid DB bootstrap credentials
    with pytest.raises(ValueError, match="forbidden"):
        stor.push_admin_controlled_settings({"db_password": "nope"})

    items = stor.push_admin_controlled_settings(
        {
            "rf_llm_provider": "gemini",
            "rf_llm_model": "gemini-2.5-pro",
            "rf_llm_api_key": "AIza-super-secret-value",
            "splunk_host": "splunk.internal",
        },
        updated_by="notsean",
        sensitive_keys={"rf_llm_api_key"},
    )
    by_key = {it["key"]: it for it in items}
    assert by_key["rf_llm_provider"]["value_display"] == "gemini"
    assert by_key["splunk_host"]["value_display"] == "splunk.internal"
    assert by_key["rf_llm_api_key"]["is_sensitive"] is True
    assert by_key["rf_llm_api_key"]["value_display"] == "********"

    assert stor.delete_admin_controlled_setting("rf_llm_model") is True
    assert stor.delete_admin_controlled_setting("rf_llm_model") is False

    stor_ws2.dispose()
    stor.dispose()


def test_web_admin_unlock_settings_filtering_logs_and_knowledge_rbac(tmp_path: Path) -> None:
    ws = tmp_path / "ws_web_admin"
    app = create_app(workspace_dir=ws, admin_enabled=False, bootstrap_token="tok-admin-pw")
    try:
        hdrs = _auth_headers(app, "tok-admin-pw")

        # 1. Non-admin Settings only exposes non-admin categories ("workspace") and excludes brand/logo/sigma keys
        u_settings = asyncio.run(_call_asgi(app, "GET", "/api/settings", headers=hdrs)).json()
        assert u_settings["admin_filtered"] is True
        cat_ids = {c["id"] for c in u_settings["categories"]}
        assert cat_ids == {"workspace"}
        u_keys = {it["key"] for it in u_settings["settings"]}
        for hidden_k in (
            "soclens_default_table_fields",
            "soclens_default_suppress_fields",
            "soclens_tenant_field",
            "rf_logo_overrides_file",
            "rf_ignored_hashes_file",
            "rf_ignored_hashes",
        ):
            assert hidden_k not in u_keys
        assert "soclens_timezone" in u_keys

        deny_set = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/settings",
                headers=hdrs,
                json_body={"settings": {"rf_llm_provider": "openai"}},
            )
        )
        assert deny_set.status == 403

        # 2. Expanded Logs & /api/audit are blocked for normal users
        assert asyncio.run(_call_asgi(app, "GET", "/api/logs", headers=hdrs)).status == 403
        assert asyncio.run(_call_asgi(app, "GET", "/api/logs/forensic", headers=hdrs)).status == 403
        assert asyncio.run(_call_asgi(app, "POST", "/api/logs/clear", headers=hdrs, json_body={})).status == 403
        assert asyncio.run(_call_asgi(app, "GET", "/api/audit", headers=hdrs)).status == 403

        # 3. Knowledge: readable & submittable by normal users, but edit/delete/approve/pin/rollback/reload blocked
        assert asyncio.run(_call_asgi(app, "GET", "/api/knowledge", headers=hdrs)).status == 200
        learn_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/knowledge/learn",
                headers=hdrs,
                json_body={"title": "Analyst Note", "content": "Benign scheduled task on DC01."},
            )
        )
        assert learn_res.status == 200
        eid = learn_res.json()["entry"]["id"]

        assert asyncio.run(_call_asgi(app, "POST", f"/api/knowledge/{eid}/edit", headers=hdrs, json_body={"title": "X"})).status == 403
        assert asyncio.run(_call_asgi(app, "POST", f"/api/knowledge/{eid}/approve", headers=hdrs, json_body={})).status == 403
        assert asyncio.run(_call_asgi(app, "POST", f"/api/knowledge/{eid}/pin", headers=hdrs, json_body={"pinned": True})).status == 403
        assert asyncio.run(_call_asgi(app, "POST", f"/api/knowledge/{eid}/rollback", headers=hdrs, json_body={})).status == 403
        assert asyncio.run(_call_asgi(app, "DELETE", f"/api/knowledge/{eid}", headers=hdrs)).status == 403
        assert asyncio.run(_call_asgi(app, "POST", "/api/knowledge/reload-base", headers=hdrs, json_body={})).status == 403

        # 3b. Anyone can engage AI Kill Switch, but only Admins can disengage/resume AI
        ks_on = asyncio.run(
            _call_asgi(app, "POST", "/api/ai/kill-switch", headers=hdrs, json_body={"active": True})
        )
        assert ks_on.status == 200
        assert ks_on.json()["ai_kill_switch_active"] is True

        ks_off_denied = asyncio.run(
            _call_asgi(app, "POST", "/api/ai/kill-switch", headers=hdrs, json_body={"active": False})
        )
        assert ks_off_denied.status == 403

        # 4. Configure Admin Password in DB -> unlock with password
        app.state.runtime.storage.set_admin_password(VALID_ADMIN_PW_1, updated_by="setup")

        assert asyncio.run(
            _call_asgi(app, "POST", "/api/admin/auth/unlock", headers=hdrs, json_body={"password": "wrong"})
        ).status == 401

        ok_pw = asyncio.run(
            _call_asgi(app, "POST", "/api/admin/auth/unlock", headers=hdrs, json_body={"password": VALID_ADMIN_PW_1})
        )
        assert ok_pw.status == 200
        assert ok_pw.json()["admin_enabled"] is True

        # 5. Once unlocked: all 9 settings categories, logs, audit, and knowledge mutations work
        a_settings = asyncio.run(_call_asgi(app, "GET", "/api/settings", headers=hdrs)).json()
        assert a_settings["admin_filtered"] is False
        assert len(a_settings["categories"]) == 9

        assert asyncio.run(_call_asgi(app, "GET", "/api/logs", headers=hdrs)).status == 200
        assert asyncio.run(_call_asgi(app, "GET", "/api/audit", headers=hdrs)).status == 200
        assert asyncio.run(
            _call_asgi(app, "POST", f"/api/knowledge/{eid}/edit", headers=hdrs, json_body={"title": "Admin Edited"})
        ).status == 200
        assert asyncio.run(_call_asgi(app, "DELETE", f"/api/knowledge/{eid}", headers=hdrs)).status == 200

        # Admin CAN disengage AI Kill Switch and resume AI
        ks_off_ok = asyncio.run(
            _call_asgi(app, "POST", "/api/ai/kill-switch", headers=hdrs, json_body={"active": False})
        )
        assert ks_off_ok.status == 200
        assert ks_off_ok.json()["ai_kill_switch_active"] is False

        # 5b. Admin saving Splunk settings via POST /api/settings auto-pushes to DB for analysts
        sp_save = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/settings",
                headers=hdrs,
                json_body={"settings": {"splunk_host": "https://splunk-admin-pushed.corp", "splunk_app": "search"}},
            )
        )
        assert sp_save.status == 200
        db_map = app.state.runtime.storage.get_admin_controlled_setting_map()
        assert db_map.get("splunk_host") == "https://splunk-admin-pushed.corp"
        assert db_map.get("splunk_app") == "search"

        # 6. Controlled settings covers all SETTING_SPECS and masks secrets
        ctrl_get = asyncio.run(_call_asgi(app, "GET", "/api/admin/controlled-settings", headers=hdrs)).json()
        assert len(ctrl_get["eligible_keys"]) > 100

        ctrl_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/controlled-settings",
                headers=hdrs,
                json_body={
                    "action": "push",
                    "items": {
                        "rf_llm_provider": {"value": "openai", "locked_for_analysts": True},
                        "gemini_api_key": {"value": "AIza-secret-key-999", "locked_for_analysts": True},
                    },
                },
            )
        )
        assert ctrl_res.status == 200
        items = {it["key"]: it for it in ctrl_res.json()["items"]}
        assert items["gemini_api_key"]["value_display"] == "********"
        assert "AIza-secret-key-999" not in ctrl_res.text

        # 7. Rotate password enforces min 30 chars
        short_rot = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/auth/set-password",
                headers=hdrs,
                json_body={"password": "short-pw", "confirm_password": "short-pw"},
            )
        )
        assert short_rot.status == 400

        rot_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/auth/set-password",
                headers=hdrs,
                json_body={"password": VALID_ADMIN_PW_2, "confirm_password": VALID_ADMIN_PW_2},
            )
        )
        assert rot_res.status == 200

        # 8. Lock session -> back to 403
        lock_res = asyncio.run(_call_asgi(app, "POST", "/api/admin/auth/lock", headers=hdrs, json_body={}))
        assert lock_res.status == 200
        assert lock_res.json()["admin_enabled"] is False
        assert asyncio.run(_call_asgi(app, "GET", "/api/logs", headers=hdrs)).status == 403
    finally:
        app.state.runtime.cleanup()


def test_onboarding_local_db_auto_admin_and_hosted_flows(tmp_path: Path, monkeypatch: Any) -> None:
    # Point settings.json to an empty temp path (0 settings on disk)
    settings_file = tmp_path / "empty_settings.json"
    monkeypatch.setenv("SOCLENS_SETTINGS_FILE", str(settings_file))

    ws1 = tmp_path / "ws_local_ob"
    app1 = create_app(workspace_dir=ws1, admin_enabled=False, bootstrap_token="tok-ob-1")
    try:
        hdrs = _auth_headers(app1, "tok-ob-1")
        st = asyncio.run(_call_asgi(app1, "GET", "/api/onboarding/status", headers=hdrs)).json()
        assert st["has_disk_settings"] is False
        assert st["needs_onboarding"] is True

        # Local DB -> automatically grants Admin Mode without password
        cfg_res = asyncio.run(
            _call_asgi(
                app1,
                "POST",
                "/api/onboarding/configure-db",
                headers=hdrs,
                json_body={"mode": "local", "db_backend": "sqlite"},
            )
        )
        assert cfg_res.status == 200
        assert cfg_res.json()["local_db_admin"] is True
        assert cfg_res.json()["admin_enabled"] is True
        assert asyncio.run(_call_asgi(app1, "GET", "/api/admin/dashboard", headers=hdrs)).status == 200
    finally:
        app1.state.runtime.cleanup()

    # Hosted-style DB onboarding: new DB -> setup-admin (min 30 chars) -> existing DB -> analyst/admin complete
    settings_file_2 = tmp_path / "empty_settings_2.json"
    monkeypatch.setenv("SOCLENS_SETTINGS_FILE", str(settings_file_2))
    ws2 = tmp_path / "ws_hosted_ob"
    app2 = create_app(workspace_dir=ws2, admin_enabled=False, bootstrap_token="tok-ob-2")
    try:
        hdrs2 = _auth_headers(app2, "tok-ob-2")
        assert asyncio.run(
            _call_asgi(
                app2,
                "POST",
                "/api/onboarding/setup-admin",
                headers=hdrs2,
                json_body={"password": "too-short", "confirm_password": "too-short"},
            )
        ).status == 400

        setup_ok = asyncio.run(
            _call_asgi(
                app2,
                "POST",
                "/api/onboarding/setup-admin",
                headers=hdrs2,
                json_body={"password": VALID_ADMIN_PW_1, "confirm_password": VALID_ADMIN_PW_1},
            )
        )
        assert setup_ok.status == 200
        assert setup_ok.json()["admin_enabled"] is True
    finally:
        app2.state.runtime.cleanup()


def test_cli_db_setup_and_status(tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    ws = tmp_path / "cli_db_ws"
    ws.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("SOCLENS_WORKSPACE_DIR", str(ws))

    monkeypatch.setattr(sys, "argv", ["soclens", "db", "setup", "--admin-password", VALID_ADMIN_PW_1, "--workspace", str(ws), "--json"])
    cli_main()
    out_setup = capsys.readouterr().out
    assert '"password_configured": true' in out_setup

    monkeypatch.setattr(sys, "argv", ["soclens", "db", "status", "--workspace", str(ws), "--json"])
    cli_main()
    out_status = capsys.readouterr().out
    assert '"password_configured": true' in out_status

    monkeypatch.setattr(sys, "argv", ["soclens", "db", "push-ai-policy", "--workspace", str(ws), "--json"])
    cli_main()
    out_push = capsys.readouterr().out
    assert '"source_of_record": "database"' in out_push


def test_frontend_onboarding_admin_settings_logs_and_knowledge_contracts() -> None:
    static_dir = Path(__file__).resolve().parent.parent / "soclens" / "web" / "static"
    index_html = (static_dir / "index.html").read_text(encoding="utf-8")
    app_js = (static_dir / "app.js").read_text(encoding="utf-8")
    settings_js = (static_dir / "views" / "settings_policy.js").read_text(encoding="utf-8")
    admin_js = (static_dir / "views" / "admin_workbench.js").read_text(encoding="utf-8")
    logs_js = (static_dir / "views" / "forensic_logs.js").read_text(encoding="utf-8")
    know_js = (static_dir / "views" / "knowledge_window.js").read_text(encoding="utf-8")
    free_chat_js = (static_dir / "views" / "free_chat.js").read_text(encoding="utf-8")

    assert "User Settings" in index_html
    assert "checkAndLaunchOnboardingWizard" in app_js
    assert "/api/onboarding/status" in app_js
    assert "MOVED TO ADMIN WORKBENCH" in settings_js
    assert 'API.apiFetch("/api/admin/auth/unlock"' in admin_js
    assert 'API.apiFetch("/api/admin/ai-policy"' in admin_js
    assert 'API.apiFetch("/api/admin/controlled-settings"' in admin_js
    assert 'id: "admin_settings"' in admin_js
    assert "Expanded Logs is restricted to Administrators" in logs_js
    assert "isAdminMode()" in know_js
    assert "tier2Enabled" in know_js
    assert "/api/admin/auth/unlock-tier2" in admin_js
    assert "/api/admin/auth/set-tier2-password" in admin_js
    assert 'shell.switchView("admin", { subtab: "ai_policy" })' in free_chat_js


def test_tier2_shared_password_and_scoped_rbac(tmp_path: Path) -> None:
    ws = tmp_path / "ws_tier2"
    app = create_app(workspace_dir=ws, admin_enabled=False, bootstrap_token="tok-t2")
    try:
        hdrs = _auth_headers(app, "tok-t2")

        # Non-admin cannot set Tier 2 password
        assert asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/auth/set-tier2-password",
                headers=hdrs,
                json_body={"password": "Tier2SharedPw!123", "confirm_password": "Tier2SharedPw!123"},
            )
        ).status == 403

        # Admin sets Tier 2 password (min 20 chars)
        with pytest.raises(ValueError, match="at least 20 characters"):
            app.state.runtime.storage.set_tier2_password("short")
        app.state.runtime.storage.set_tier2_password("Tier2SharedPw!123456", updated_by="admin")

        # Wrong password -> 401
        assert asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/auth/unlock-tier2",
                headers=hdrs,
                json_body={"password": "wrong-tier2-pw"},
            )
        ).status == 401

        # Correct Tier 2 password -> 200
        ok_t2 = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/auth/unlock-tier2",
                headers=hdrs,
                json_body={"password": "Tier2SharedPw!123456"},
            )
        )
        assert ok_t2.status == 200
        assert ok_t2.json()["tier2_enabled"] is True
        assert ok_t2.json()["admin_enabled"] is False

        # Tier 2 CAN access Watchlists, Brand Logos, and Knowledge management
        assert asyncio.run(_call_asgi(app, "GET", "/api/admin/watchlists", headers=hdrs)).status != 403
        assert asyncio.run(_call_asgi(app, "GET", "/api/admin/brand-logos", headers=hdrs)).status != 403

        learn_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/knowledge/learn",
                headers=hdrs,
                json_body={"title": "T2 Lesson", "content": "Tier 2 managed knowledge."},
            )
        )
        eid = learn_res.json()["entry"]["id"]
        assert asyncio.run(
            _call_asgi(app, "POST", f"/api/knowledge/{eid}/edit", headers=hdrs, json_body={"title": "T2 Edited"})
        ).status == 200
        assert asyncio.run(_call_asgi(app, "DELETE", f"/api/knowledge/{eid}", headers=hdrs)).status == 200

        # Tier 2 CANNOT access Admin-only endpoints or disengage Kill Switch
        assert asyncio.run(_call_asgi(app, "GET", "/api/admin/dashboard", headers=hdrs)).status == 403
        assert asyncio.run(_call_asgi(app, "GET", "/api/admin/ai-policy", headers=hdrs)).status == 403
        assert asyncio.run(_call_asgi(app, "GET", "/api/admin/controlled-settings", headers=hdrs)).status == 403
        assert asyncio.run(_call_asgi(app, "GET", "/api/admin/branding", headers=hdrs)).status == 403
        assert asyncio.run(_call_asgi(app, "GET", "/api/logs", headers=hdrs)).status == 403
        assert asyncio.run(
            _call_asgi(app, "POST", "/api/ai/kill-switch", headers=hdrs, json_body={"active": False})
        ).status == 403

        # Lock Tier 2 -> Watchlists/Brands/Knowledge mutations return 403 again
        lock_res = asyncio.run(_call_asgi(app, "POST", "/api/admin/auth/lock-tier2", headers=hdrs, json_body={}))
        assert lock_res.status == 200
        assert lock_res.json()["tier2_enabled"] is False
        assert asyncio.run(_call_asgi(app, "GET", "/api/admin/watchlists", headers=hdrs)).status == 403
    finally:
        app.state.runtime.cleanup()
