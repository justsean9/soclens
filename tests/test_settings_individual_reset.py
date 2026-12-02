"""Regression tests for individual settings, secret, multi-instance, CLI, and UI reset."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

import soclens.core_config.settings as settings_mod
from soclens.cli import main as cli_main
from soclens.core_config.settings import (
    clear_session_overrides,
    get_effective_setting,
    get_profile_settings,
    is_vault_hydrated_setting,
    parse_vault_secret_map,
    save_profile_settings,
    set_session_overrides,
)
from soclens.platform.timezone import get_active_timezone, reset_active_timezone
from soclens.web import create_app
from tests.test_web_server import _auth_headers, _call_asgi

STATIC_DIR = Path(__file__).resolve().parent.parent / "soclens" / "web" / "static"


def _req(app: Any, headers: dict[str, str], method: str, path: str, *, json_body: Any = None):
    clean_path, _, qs = path.partition("?")
    return asyncio.run(
        _call_asgi(app, method, clean_path, headers=headers, json_body=json_body, query_string=qs)
    )


def test_reset_single_setting_keys_defaults_session_vault_and_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """POST /api/settings/reset clears individual keys, session/PAM overrides, and honors ENV precedence."""
    clear_session_overrides()
    reset_active_timezone()
    cfg_path = tmp_path / "settings.json"
    monkeypatch.setattr(settings_mod, "_DEFAULT_SETTINGS_PATH_OVERRIDE", cfg_path)
    ws = tmp_path / "ws"
    ws.mkdir()

    save_profile_settings(
        {
            "rf_api_token": "test-rf-secret-1",
            "gemini_api_key": "test-gem-secret-1",
            "osint_vt_api_key": "test-vt-secret-1",
            "rf_base_url": "https://rf.custom.invalid",
            "soclens_timezone": "UTC",
            "secret_provider": "hashicorp_vault",
            "vault_secret_map": json.dumps({"s1_api_token": "hashicorp_vault:soclens/s1:api_token"}),
        }
    )
    set_session_overrides({"s1_api_token": "hydrated-s1-secret"}, vault_hydrated=True)

    app = create_app(workspace_dir=ws, admin_enabled=True, dry_run=True)
    runtime = app.state.runtime
    hdrs = _auth_headers(app, runtime.auth_manager.bootstrap_token)
    try:
        # 1. Reset single OSINT secret key
        r_vt = _req(app, hdrs, "POST", "/api/settings/reset", json_body={"keys": ["osint_vt_api_key"]})
        assert r_vt.status == 200
        body_vt = r_vt.json()
        assert body_vt["reset_keys"] == ["osint_vt_api_key"]
        assert get_effective_setting("osint_vt_api_key") is None
        assert get_effective_setting("rf_api_token") == "test-rf-secret-1"
        assert get_effective_setting("gemini_api_key") == "test-gem-secret-1"

        # 2. Reset non-secret setting with default value ('rf_base_url')
        r_url = _req(app, hdrs, "POST", "/api/settings/reset", json_body={"key": "rf_base_url"})
        assert r_url.status == 200
        assert "rf_base_url" in r_url.json()["reset_keys"]
        assert "rf_base_url" not in get_profile_settings()
        assert get_effective_setting("rf_base_url") is None
        assert get_effective_setting("rf_base_url", include_default=True) == "https://api.recordedfuture.com"
        assert get_effective_setting("rf_api_token") == "test-rf-secret-1"

        # 3. Reset vault-hydrated key (preserve mapping by default, then unmap_vault=True)
        assert is_vault_hydrated_setting("s1_api_token") is True
        r_s1 = _req(app, hdrs, "POST", "/api/settings/reset", json_body={"keys": ["s1_api_token"]})
        assert r_s1.status == 200
        assert is_vault_hydrated_setting("s1_api_token") is False
        assert get_effective_setting("s1_api_token") is None
        assert "s1_api_token" in parse_vault_secret_map(get_effective_setting("vault_secret_map") or "")

        set_session_overrides({"s1_api_token": "hydrated-s1-secret-2"}, vault_hydrated=True)
        r_s1_unmap = _req(
            app,
            hdrs,
            "POST",
            "/api/settings/reset",
            json_body={"keys": ["s1_api_token"], "unmap_vault": True},
        )
        assert r_s1_unmap.status == 200
        assert is_vault_hydrated_setting("s1_api_token") is False
        assert "s1_api_token" not in parse_vault_secret_map(get_effective_setting("vault_secret_map") or "")

        # 4. Resetting soclens_timezone clears saved tz and resets runtime clock
        runtime.storage  # ensure initialized
        r_tz = _req(app, hdrs, "POST", "/api/settings/reset", json_body={"keys": ["soclens_timezone"]})
        assert r_tz.status == 200
        assert "soclens_timezone" not in get_profile_settings()
        assert get_active_timezone() == "America/New_York"

        # 5. ENV override remains active when saved profile override is cleared
        monkeypatch.setenv("RF_BASE_URL", "https://rf.env.invalid")
        save_profile_settings({"rf_base_url": "https://rf.override.invalid"})
        r_env = _req(app, hdrs, "POST", "/api/settings/reset", json_body={"keys": ["rf_base_url"]})
        assert r_env.status == 200
        assert "rf_base_url" in r_env.json()["env_overridden_keys"]
        assert get_effective_setting("rf_base_url") == "https://rf.env.invalid"

        # Resetting when governed solely by ENV is idempotent and keeps ENV active
        r_env_again = _req(app, hdrs, "POST", "/api/settings/reset", json_body={"keys": ["rf_base_url"]})
        assert r_env_again.status == 200
        assert "rf_base_url" in r_env_again.json()["env_overridden_keys"]
        assert "ENV override remains active" in r_env_again.json()["message"]
        assert get_effective_setting("rf_base_url") == "https://rf.env.invalid"
    finally:
        clear_session_overrides()
        reset_active_timezone()
        runtime.cleanup()


def test_reset_category_rbac_db_lock_and_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Category resets, DB admin-controlled cleanup, RBAC 403/400 validation all work strictly."""
    clear_session_overrides()
    reset_active_timezone()
    cfg_path = tmp_path / "settings.json"
    monkeypatch.setattr(settings_mod, "_DEFAULT_SETTINGS_PATH_OVERRIDE", cfg_path)
    ws = tmp_path / "ws"
    ws.mkdir()

    save_profile_settings(
        {
            "rf_api_token": "test-rf-keep",
            "osint_enabled": "false",
            "osint_timeout": "25",
            "osint_vt_api_key": "test-vt-secret",
            "osint_otx_api_key": "test-otx-secret",
            "soclens_timezone": "UTC",
        }
    )

    admin_app = create_app(workspace_dir=ws, admin_enabled=True, dry_run=True)
    admin_rt = admin_app.state.runtime
    admin_hdrs = _auth_headers(admin_app, admin_rt.auth_manager.bootstrap_token)
    try:
        admin_rt.storage.push_admin_controlled_settings(
            {"osint_vt_api_key": "db-vt-secret", "soclens_timezone": "Europe/London"},
            updated_by="admin",
        )

        r_cat = _req(admin_app, admin_hdrs, "POST", "/api/settings/reset", json_body={"category": "osint"})
        assert r_cat.status == 200
        res_cat = r_cat.json()
        assert set(res_cat["reset_keys"]) >= {"osint_enabled", "osint_timeout", "osint_vt_api_key", "osint_otx_api_key"}
        assert get_effective_setting("osint_vt_api_key") is None
        assert get_effective_setting("osint_otx_api_key") is None
        assert get_effective_setting("osint_timeout") is None
        assert get_effective_setting("osint_timeout", include_default=True) == "8.0"
        assert "osint_vt_api_key" not in admin_rt.storage.get_admin_controlled_setting_map()
        # Unrelated categories untouched
        assert get_effective_setting("rf_api_token") == "test-rf-keep"
        assert "soclens_timezone" in admin_rt.storage.get_admin_controlled_setting_map()

        # Unknown category / unknown key / missing action validation
        assert _req(admin_app, admin_hdrs, "POST", "/api/settings/reset", json_body={"category": "nope"}).status == 400
        assert _req(admin_app, admin_hdrs, "POST", "/api/settings/reset", json_body={"keys": ["unknown_k"]}).status == 400
        assert _req(admin_app, admin_hdrs, "POST", "/api/settings/reset", json_body={}).status == 400
    finally:
        admin_rt.cleanup()

    # Non-admin enforcement
    user_app = create_app(workspace_dir=ws, admin_enabled=False, dry_run=True)
    user_rt = user_app.state.runtime
    user_hdrs = _auth_headers(user_app, user_rt.auth_manager.bootstrap_token)
    try:
        assert _req(user_app, user_hdrs, "POST", "/api/settings/reset", json_body={"keys": ["rf_api_token"]}).status == 403
        assert _req(user_app, user_hdrs, "POST", "/api/settings/reset", json_body={"category": "recorded_future"}).status == 403
        # soclens_timezone is currently DB-controlled -> 403 for non-admin
        assert _req(user_app, user_hdrs, "POST", "/api/settings/reset", json_body={"keys": ["soclens_timezone"]}).status == 403

        # Unlock soclens_timezone in DB -> non-admin can reset own non-admin setting
        user_rt.storage.delete_admin_controlled_setting("soclens_timezone")
        r_user_tz = _req(user_app, user_hdrs, "POST", "/api/settings/reset", json_body={"keys": ["soclens_timezone"]})
        assert r_user_tz.status == 200
        assert "soclens_timezone" not in get_profile_settings()

        # Locked settings store rejects reset with 400
        with patch("soclens.web.api_settings.is_settings_locked", return_value=True):
            assert _req(user_app, user_hdrs, "POST", "/api/settings/reset", json_body={"keys": ["soclens_timezone"]}).status == 400
    finally:
        clear_session_overrides()
        reset_active_timezone()
        user_rt.cleanup()


def test_reset_multi_instance_individual_fields_and_clear_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Individual multi-instance fields (token, password, verify_ssl, timeout) reset cleanly without removing slots."""
    clear_session_overrides()
    cfg_path = tmp_path / "settings.json"
    monkeypatch.setattr(settings_mod, "_DEFAULT_SETTINGS_PATH_OVERRIDE", cfg_path)
    ws = tmp_path / "ws"
    ws.mkdir()

    save_profile_settings(
        {
            "splunk_instances": json.dumps(
                [
                    {
                        "id": "sp-1",
                        "label": "Splunk Prod",
                        "host": "splunk1.invalid:8089",
                        "token": "sp1-tok",
                        "username": "svc_sp1",
                        "password": "sp1-pw-value",
                        "app": "search",
                        "verify_ssl": "true",
                        "enabled": True,
                    },
                    {
                        "id": "sp-2",
                        "label": "Splunk Dev",
                        "host": "splunk2.invalid:8089",
                        "token": "sp2-tok",
                        "enabled": True,
                    },
                ]
            ),
            "s1_instances": json.dumps(
                [
                    {
                        "id": "s1-2",
                        "label": "S1 EMEA",
                        "console_url": "s1-emea.invalid",
                        "api_token": "s1-tok-val",
                        "account_id": "acc-1",
                        "verify_ssl": "false",
                        "timeout": "60.0",
                        "enabled": True,
                    }
                ]
            ),
        }
    )

    app = create_app(workspace_dir=ws, admin_enabled=True, dry_run=True)
    runtime = app.state.runtime
    hdrs = _auth_headers(app, runtime.auth_manager.bootstrap_token)
    try:
        # 1. Reset ONLY password on sp-1
        r1 = _req(
            app,
            hdrs,
            "POST",
            "/api/settings/reset",
            json_body={"multi_instance": {"key": "splunk_instances", "instance_id": "sp-1", "fields": ["password"]}},
        )
        assert r1.status == 200
        sp_raw = json.loads(get_profile_settings()["splunk_instances"])
        sp1 = next(x for x in sp_raw if x["id"] == "sp-1")
        sp2 = next(x for x in sp_raw if x["id"] == "sp-2")
        assert "password" not in sp1
        assert sp1["token"] == "sp1-tok"
        assert sp1["username"] == "svc_sp1"
        assert sp1["host"] == "splunk1.invalid:8089"
        assert sp2["token"] == "sp2-tok"

        # 2. Reset multiple fields on s1-2 (api_token, verify_ssl, timeout)
        r2 = _req(
            app,
            hdrs,
            "POST",
            "/api/settings/reset",
            json_body={
                "multi_instance": {
                    "key": "s1_instances",
                    "instance_id": "s1-2",
                    "fields": ["api_token", "verify_ssl", "timeout"],
                }
            },
        )
        assert r2.status == 200
        s1_raw = json.loads(get_profile_settings()["s1_instances"])
        assert len(s1_raw) == 1
        assert "api_token" not in s1_raw[0]
        assert "verify_ssl" not in s1_raw[0]
        assert s1_raw[0]["timeout"] == "30.0"
        assert s1_raw[0]["console_url"] == "s1-emea.invalid"
        assert s1_raw[0]["account_id"] == "acc-1"

        # 3. POST /api/settings explicit clear_token flag preserves username/host
        r3 = _req(
            app,
            hdrs,
            "POST",
            "/api/settings",
            json_body={
                "settings": {
                    "splunk_instances": json.dumps(
                        [
                            {
                                "id": "sp-1",
                                "label": "Splunk Prod",
                                "host": "splunk1.invalid:8089",
                                "username": "svc_sp1",
                                "clear_token": True,
                                "enabled": True,
                            },
                            sp2,
                        ]
                    )
                }
            },
        )
        assert r3.status == 200
        sp_after = json.loads(get_profile_settings()["splunk_instances"])
        sp1_after = next(x for x in sp_after if x["id"] == "sp-1")
        assert "token" not in sp1_after
        assert sp1_after["username"] == "svc_sp1"

        # Unknown instance / invalid field -> 404 / 400
        assert (
            _req(
                app,
                hdrs,
                "POST",
                "/api/settings/reset",
                json_body={"multi_instance": {"key": "s1_instances", "instance_id": "missing", "fields": ["api_token"]}},
            ).status
            == 404
        )
        assert (
            _req(
                app,
                hdrs,
                "POST",
                "/api/settings/reset",
                json_body={"multi_instance": {"key": "s1_instances", "instance_id": "s1-2", "fields": ["bad_field"]}},
            ).status
            == 400
        )
    finally:
        clear_session_overrides()
        runtime.cleanup()


def test_personal_credentials_individual_field_reset_and_pam_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Personal credential slots allow clearing individual secret/meta fields while preserving siblings and PAM lock."""
    clear_session_overrides()
    cfg_path = tmp_path / "settings.json"
    monkeypatch.setattr(settings_mod, "_DEFAULT_SETTINGS_PATH_OVERRIDE", cfg_path)
    ws = tmp_path / "ws"
    ws.mkdir()

    save_profile_settings({"splunk_host": "splunk.invalid:8089"})
    app = create_app(workspace_dir=ws, admin_enabled=False, dry_run=True)
    runtime = app.state.runtime
    hdrs = _auth_headers(app, runtime.auth_manager.bootstrap_token)
    try:
        ob = _req(
            app,
            hdrs,
            "POST",
            "/api/onboarding/setup-user",
            json_body={
                "analyst_id": "bob",
                "display_name": "Bob Analyst",
                "password": "BobStrongUserPass!2026",
                "confirm_password": "BobStrongUserPass!2026",
            },
        )
        assert ob.status == 200

        save_cred = _req(
            app,
            hdrs,
            "POST",
            "/api/user/credentials",
            json_body={
                "service": "splunk",
                "instance_id": "primary",
                "username": "bob_splunk",
                "password": "bob-pw-value",
                "token": "bob-bearer-value",
                "expires_at": "2030-01-15",
            },
        )
        assert save_cred.status == 200
        slot = save_cred.json()["slots"]["splunk"][0]
        assert "secrets" not in slot["credential"]
        assert slot["credential"]["password_configured"] is True
        assert slot["credential"]["token_configured"] is True
        assert slot["credential"]["username"] == "bob_splunk"
        assert slot["credential"]["expires_at_iso"] == "2030-01-15"

        # 1. Clear ONLY password via DELETE ?field=password
        d_pw = _req(app, hdrs, "DELETE", "/api/user/credentials?service=splunk&instance_id=primary&field=password")
        assert d_pw.status == 200
        slot_after_pw = d_pw.json()["slots"]["splunk"][0]
        assert slot_after_pw["credential"]["password_configured"] is False
        assert slot_after_pw["credential"]["token_configured"] is True
        assert slot_after_pw["credential"]["username"] == "bob_splunk"
        assert slot_after_pw["credential"]["expires_at_iso"] == "2030-01-15"

        # 2. Clear expires_at via POST clear_fields
        c_exp = _req(
            app,
            hdrs,
            "POST",
            "/api/user/credentials",
            json_body={"service": "splunk", "instance_id": "primary", "clear_fields": ["expires_at"]},
        )
        assert c_exp.status == 200
        assert not c_exp.json()["slots"]["splunk"][0]["credential"].get("expires_at_iso")
        assert c_exp.json()["slots"]["splunk"][0]["credential"]["token_configured"] is True

        # 3. Clear remaining token & username -> row removed completely
        d_tok = _req(app, hdrs, "DELETE", "/api/user/credentials?service=splunk&instance_id=primary&field=token")
        assert d_tok.status == 200
        assert d_tok.json()["slots"]["splunk"][0]["credential"]["token_configured"] is False
        assert d_tok.json()["slots"]["splunk"][0]["credential"]["username"] == "bob_splunk"

        d_usr = _req(app, hdrs, "DELETE", "/api/user/credentials?service=splunk&instance_id=primary&field=username")
        assert d_usr.status == 200
        assert d_usr.json()["slots"]["splunk"][0]["credential"] is None
        assert runtime.storage.get_user_credentials("bob") == []

        # 4. Invalid field returns 400
        assert (
            _req(app, hdrs, "DELETE", "/api/user/credentials?service=splunk&instance_id=primary&field=bad").status == 400
        )

        # 5. PAM-managed slot blocks individual field delete with 403
        save_profile_settings(
            {
                "secret_provider": "hashicorp_vault",
                "user_secret_map": json.dumps({"splunk:primary": "hashicorp_vault:soclens/u/bob/splunk"}),
            }
        )
        assert (
            _req(app, hdrs, "DELETE", "/api/user/credentials?service=splunk&instance_id=primary&field=token").status
            == 403
        )
    finally:
        clear_session_overrides()
        runtime.cleanup()


def test_cli_settings_reset_individual_key_and_category(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI `soclens settings reset --key ...` and `--category ...` support granular resets."""
    clear_session_overrides()
    cfg_path = tmp_path / "settings.json"
    monkeypatch.setattr(settings_mod, "_DEFAULT_SETTINGS_PATH_OVERRIDE", cfg_path)

    save_profile_settings(
        {
            "rf_api_token": "cli-rf-token",
            "rf_base_url": "https://rf.cli.invalid",
            "osint_vt_api_key": "cli-vt-token",
            "osint_otx_api_key": "cli-otx-token",
        }
    )

    def _run_cli(argv: list[str]) -> str:
        monkeypatch.setattr(sys, "argv", ["soclens", *argv])
        cli_main()
        return capsys.readouterr().out

    # Dry-run does not modify settings.json
    dry_out = json.loads(_run_cli(["settings", "reset", "--key", "osint_vt_api_key", "--dry-run", "--json"]))
    assert dry_out["dry_run"] is True
    assert "osint_vt_api_key" in get_profile_settings()

    # Reset single key
    key_out = json.loads(_run_cli(["settings", "reset", "--key", "osint_vt_api_key", "--yes", "--json"]))
    assert key_out["reset"] is True
    assert key_out["keys"] == ["osint_vt_api_key"]
    assert "osint_vt_api_key" not in get_profile_settings()
    assert get_effective_setting("osint_otx_api_key") == "cli-otx-token"
    assert get_effective_setting("rf_api_token") == "cli-rf-token"

    # Reset entire recorded_future category
    cat_out = json.loads(_run_cli(["settings", "reset", "--category", "recorded_future", "--yes", "--json"]))
    assert cat_out["reset"] is True
    assert cat_out["category"] == "recorded_future"
    assert "rf_api_token" in cat_out["keys"]
    assert "rf_api_token" not in get_profile_settings()
    assert "rf_base_url" not in get_profile_settings()
    assert get_effective_setting("osint_otx_api_key") == "cli-otx-token"

    # Unknown key / category error cleanly
    with pytest.raises(SystemExit) as exc_key:
        _run_cli(["settings", "reset", "--key", "not_a_real_key", "--yes"])
    assert exc_key.value.code == 1
    capsys.readouterr()
    with pytest.raises(SystemExit) as exc_cat:
        _run_cli(["settings", "reset", "--category", "not_a_real_cat", "--yes"])
    assert exc_cat.value.code == 1
    capsys.readouterr()


def test_ui_individual_reset_buttons_and_flows_in_node_dom() -> None:
    """Exercise per-field, per-section, per-category, multi-instance, PAM, and personal reset buttons in Node DOM."""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("Node.js not available for DOM tests")

    settings_js = STATIC_DIR / "views" / "settings_policy.js"
    harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function makeClassList(onUpdate) {
  const set = new Set();
  return {
    add: (...cls) => { cls.forEach((c) => { if (c) set.add(c); }); onUpdate(Array.from(set).join(" ")); },
    remove: (...cls) => { cls.forEach((c) => set.delete(c)); onUpdate(Array.from(set).join(" ")); },
    contains: (c) => set.has(c),
    toggle: (c, force) => {
      if (force === undefined ? set.has(c) : !force) set.delete(c);
      else set.add(c);
      onUpdate(Array.from(set).join(" "));
    },
    _syncFromStr: (str) => {
      set.clear();
      String(str || "").split(/\s+/).filter(Boolean).forEach((c) => set.add(c));
    },
  };
}

function makeEl(tag) {
  const listeners = {};
  const attrs = {};
  const children = [];
  const style = {};
  let _inner = "";
  let _className = "";
  let _value = "";
  let _selected = false;
  let _text = "";
  const obj = {
    tagName: String(tag || "div").toUpperCase(),
    id: "",
    type: "",
    checked: false,
    disabled: false,
    title: "",
    scrollTop: 0,
    style,
    dataset: {},
    children,
    options: children,
  };
  Object.defineProperty(obj, "textContent", {
    get: () => _text || children.map((c) => c.textContent || "").join(""),
    set: (v) => { _text = String(v == null ? "" : v); },
  });
  const classList = makeClassList((str) => { _className = str; });
  Object.defineProperty(obj, "className", {
    get: () => _className,
    set: (v) => { _className = String(v || ""); classList._syncFromStr(_className); },
  });
  obj.classList = classList;
  Object.defineProperty(obj, "innerHTML", {
    get: () => _inner,
    set: (v) => { _inner = String(v || ""); if (_inner === "") children.length = 0; },
  });
  Object.defineProperty(obj, "selected", {
    get: () => _selected,
    set: (v) => { _selected = Boolean(v); },
  });
  Object.defineProperty(obj, "value", {
    get: () => {
      if (obj.tagName === "SELECT" && _value === "" && children.length) {
        const selOpt = children.find((c) => c.selected) || children[0];
        return selOpt ? String(selOpt.value || "") : "";
      }
      return _value;
    },
    set: (v) => {
      _value = String(v == null ? "" : v);
      if (obj.tagName === "SELECT") {
        children.forEach((c) => { c.selected = (String(c.value || "") === _value); });
      }
    },
  });
  obj.setAttribute = (k, v) => {
    attrs[k] = String(v);
    if (k === "id") obj.id = String(v);
    if (k === "value") obj.value = String(v);
    if (k === "type") obj.type = String(v);
    if (k.startsWith("data-")) {
      const camel = k.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
      obj.dataset[camel] = String(v);
    }
  };
  obj.getAttribute = (k) => attrs[k];
  obj.appendChild = (ch) => { children.push(ch); return ch; };
  obj.addEventListener = (ev, fn) => { (listeners[ev] = listeners[ev] || []).push(fn); };
  obj.trigger = (ev, payload) => {
    for (const fn of (listeners[ev] || [])) fn(Object.assign({ preventDefault() {}, stopPropagation() {} }, payload || {}));
  };
  obj.click = () => { if (!obj.disabled) obj.trigger("click"); };
  obj.focus = () => {};
  obj.querySelector = (s) => findBy(obj, s);
  obj.querySelectorAll = (s) => findAll(obj, s);
  return obj;
}

function matchesSelector(node, sel) {
  if (!node || typeof node !== "object") return false;
  const mAttr = /^\[([^=\]]+)="([^"]*)"\]$/.exec(sel);
  if (mAttr) {
    return node.getAttribute && node.getAttribute(mAttr[1]) === mAttr[2];
  }
  if (sel.startsWith("#")) return node.id === sel.slice(1);
  if (sel.startsWith(".")) return node.classList && node.classList.contains(sel.slice(1));
  return String(node.tagName || "").toLowerCase() === sel.toLowerCase();
}
function findAll(node, sel, acc = []) {
  if (!node || typeof node !== "object") return acc;
  if (matchesSelector(node, sel)) acc.push(node);
  for (const ch of (node.children || [])) findAll(ch, sel, acc);
  return acc;
}
function findBy(node, sel) { return findAll(node, sel)[0] || null; }

const root = makeEl("div");
const settingsView = makeEl("div"); settingsView.id = "view-settings"; root.appendChild(settingsView);
const apiCalls = [];
const confirmCalls = [];

function buildSettingsSnapshot() {
  return {
    ok: true,
    active_profile: "default",
    profiles: ["default"],
    categories: [
      { id: "recorded_future", label: "Recorded Future" },
      { id: "splunk", label: "Splunk" },
      { id: "sentinelone", label: "SentinelOne" },
      { id: "secret_manager", label: "Secret Management" },
      { id: "osint", label: "OSINT Feeds" },
    ],
    multi_instances: {
      rf_additional_tokens: [
        { id: "rf-2", label: "RF Secondary", base_url: "https://rf2.invalid", enabled: true, cred_configured: true },
      ],
      s1_instances: [],
      splunk_instances: [],
    },
    settings: [
      { key: "analyst_id", category: "database", label: "Analyst ID", value: "alice", default: "analyst", source: "settings" },
      { key: "rf_api_token", category: "recorded_future", label: "RF API Token", secret: true, configured: true, source: "settings" },
      { key: "rf_base_url", category: "recorded_future", label: "RF Base URL", value: "https://rf.custom.invalid", default: "https://api.recordedfuture.com", source: "settings" },
      { key: "splunk_host", category: "splunk", label: "Splunk Host", value: "splunk.invalid:8089", default: "", source: "settings" },
      { key: "s1_api_token", category: "sentinelone", label: "S1 Token", secret: true, configured: true, vault_hydrated: true, source: "session" },
      { key: "secret_provider", category: "secret_manager", label: "Provider", value: "hashicorp_vault", default: "none", source: "settings", choices: ["none", "hashicorp_vault"] },
      { key: "vault_addr", category: "secret_manager", label: "Vault Address", value: "https://vault.invalid:8200", default: "", source: "settings" },
      { key: "vault_auth_mode", category: "secret_manager", label: "Vault Auth Mode", value: "token", default: "token", source: "default", choices: ["token", "approle"] },
      { key: "vault_token", category: "secret_manager", label: "Vault Token", secret: true, configured: true, source: "settings" },
      { key: "osint_vt_api_key", category: "osint", label: "VirusTotal API Key", secret: true, configured: true, source: "settings" },
      { key: "osint_otx_api_key", category: "osint", label: "OTX API Key", secret: true, configured: false, source: "unset" },
    ],
  };
}

let stateSnapshot = buildSettingsSnapshot();
let stateUserProfile = {
  ok: true,
  analyst_id: "alice",
  profile_name: "default",
  user_unlocked: true,
  runtime_user_unlocked: true,
  password_configured: true,
  profile: {
    analyst_id: "alice",
    display_name: "Alice Analyst",
    splunk_es_user: "alice_es",
    rf_user: "uhash:alice",
    token_expiry_warn_days: 21,
  },
  slots: {
    splunk: [
      {
        instance_id: "primary",
        label: "Primary Splunk",
        url: "splunk.invalid:8089",
        pam_managed: false,
        credential: {
          username: "alice_splunk",
          cred_configured: true,
          password_configured: true,
          token_configured: true,
          expires_at_iso: "2030-01-15",
        },
      },
    ],
    sentinelone: [],
    recorded_future: [],
  },
};

const sandbox = {
  console, setTimeout, clearTimeout, setInterval, clearInterval, URLSearchParams,
  CustomEvent: function (t, i) { this.type = t; this.detail = i && i.detail; },
  addEventListener: () => {}, dispatchEvent: () => {},
  document: {
    createElement: makeEl,
    getElementById: (id) => findBy(root, "#" + id),
    querySelector: (s) => findBy(root, s),
    querySelectorAll: (s) => findAll(root, s),
    body: root,
  },
  window: null,
};
sandbox.window = sandbox;
sandbox.SOCLensCtxMenu = { escapeHtml: (s) => String(s ?? ""), createParityButton: () => makeEl("button"), attachContextTrigger: () => {} };
sandbox.SOCLensViews = { register: (n, o) => { sandbox.SOCLensViews[n] = o; } };
sandbox.SOCLensAPI = {
  broadcastSync: () => {}, subscribeSSE: () => {},
  apiFetch: async (path, opts) => {
    apiCalls.push({ path, method: (opts && opts.method) || "GET", body: opts && opts.body });
    if (path.startsWith("/api/settings/reset")) return Object.assign({}, stateSnapshot, { ok: true, reset_keys: (opts.body && opts.body.keys) || ["osint_vt_api_key"], message: "Reset ok" });
    if (path.startsWith("/api/settings/secrets/status")) {
      return {
        ok: true,
        provider: "hashicorp_vault",
        configured_auth: true,
        provider_fields: [
          { key: "vault_addr", label: "Vault Address", kind: "url", value: "https://vault.invalid:8200", secret: false },
          { key: "vault_token", label: "Vault Token", kind: "secret", configured: true, secret: true },
        ],
        admin_targets: [
          { key: "rf_api_token", label: "RF API Token", vault_hydrated: false, mapped: false, configured: true, source: "settings" },
          { key: "s1_api_token", label: "S1 Token", vault_hydrated: true, mapped: true, configured: true, mapped_ref: "hashicorp_vault:soclens/s1:api_token", mapped_summary: "soclens/s1:api_token" },
        ],
        vault_secret_map: { s1_api_token: "hashicorp_vault:soclens/s1:api_token" },
      };
    }
    if (path.startsWith("/api/settings/secrets/catalog")) return { ok: true, items: [], target_fields: [] };
    if (path.startsWith("/api/settings/health")) return { ok: true, services: [] };
    if (path.startsWith("/api/settings")) return stateSnapshot;
    if (path.startsWith("/api/user/credentials")) return stateUserProfile;
    if (path === "/api/user/profile") return stateUserProfile;
    if (path === "/api/ai/policy") return { ok: true, policy: { disabled_tools: [] }, tools: [] };
    if (path === "/api/ai/models") return { ok: true, discovered: [], default_provider: "ollama" };
    if (path.startsWith("/api/knowledge")) return { ok: true, items: [] };
    if (path === "/api/admin/controlled-settings") return { ok: true, items: [] };
    return { ok: true };
  },
};

vm.runInNewContext(fs.readFileSync(require("path").join(require("path").dirname("__SETTINGS_JS__"), "settings", "schemas_and_helpers.js"), "utf8"), sandbox);
vm.runInNewContext(fs.readFileSync("__SETTINGS_JS__", "utf8"), sandbox);

const shellStub = {
  getState: () => ({ adminEnabled: true, tier2Enabled: true, activeView: "settings", status: {} }),
  showToast: () => {},
  confirmDouble: async (t, d) => { confirmCalls.push({ t, d }); return true; },
  applyTheme: () => {},
  setStatus: () => {},
};

async function run() {
  sandbox.SOCLensViews.settings.init(shellStub);
  await new Promise((r) => setTimeout(r, 30));

  // Switch to OSINT category
  const navButtons = findAll(root, ".s-cat-btn");
  const osintNav = navButtons.find((b) => b.textContent.includes("OSINT"));
  assert(osintNav, "OSINT nav item exists");
  osintNav.click();
  await new Promise((r) => setTimeout(r, 15));

  // Verify category reset button visible on OSINT
  const catBtn = findBy(root, "#btnResetSettingsCategory");
  assert(catBtn && !catBtn.classList.contains("sl-hidden") && !catBtn.disabled, "Category reset button active");

  // Unset key OTX should be disabled; set key VT should be enabled and trigger reset
  const vtReset = findBy(root, '[data-reset-key="osint_vt_api_key"]');
  const otxReset = findBy(root, '[data-reset-key="osint_otx_api_key"]');
  assert(vtReset && !vtReset.disabled, "osint_vt_api_key Reset enabled");
  assert(otxReset && otxReset.disabled, "osint_otx_api_key Reset disabled when unset");
  vtReset.click();
  await new Promise((r) => setTimeout(r, 20));
  assert(apiCalls.some((c) => c.path === "/api/settings/reset" && JSON.stringify(c.body.keys) === JSON.stringify(["osint_vt_api_key"])));

  // Click category header Reset button on OSINT
  catBtn.click();
  await new Promise((r) => setTimeout(r, 20));
  assert(apiCalls.some((c) => c.path === "/api/settings/reset" && c.body.category === "osint"));

  // Click section footer Reset button inside OSINT keys dropdown
  const secBtns = findAll(root, ".settings-dropdown-footer")
    .flatMap((f) => findAll(f, "button"))
    .filter((b) => !b.disabled);
  assert(secBtns.length >= 1, "Collapsible section footer reset button enabled");
  secBtns[0].click();
  await new Promise((r) => setTimeout(r, 20));
  assert(apiCalls.some((c) => c.path === "/api/settings/reset" && Array.isArray(c.body.keys) && c.body.keys.includes("osint_vt_api_key")));

  // Switch to Recorded Future & click multi-instance Clear Token
  const rfNav = findAll(root, ".s-cat-btn").find((b) => b.textContent.includes("Recorded Future"));
  rfNav.click();
  await new Promise((r) => setTimeout(r, 15));
  const miTokBtn = findAll(root, '[data-reset-field="api_token"]').find((b) => !b.disabled);
  assert(miTokBtn, "Multi-instance RF token clear button present & enabled");
  miTokBtn.click();
  await new Promise((r) => setTimeout(r, 20));
  assert(apiCalls.some((c) => c.path === "/api/settings/reset" && c.body.multi_instance && c.body.multi_instance.instance_id === "rf-2"));

  // Switch to Secret Management & click quick vault_token Clear + posture s1_api_token Clear
  const smNav = findAll(root, ".s-cat-btn").find((b) => b.textContent.includes("Secret Management"));
  smNav.click();
  await new Promise((r) => setTimeout(r, 15));
  const vaultTokBtn = findAll(root, '[data-reset-key="vault_token"]').find((b) => !b.disabled);
  assert(vaultTokBtn, "vault_token quick Reset present & enabled");
  vaultTokBtn.click();
  await new Promise((r) => setTimeout(r, 20));
  assert(apiCalls.some((c) => c.path === "/api/settings/reset" && c.body.keys && c.body.keys.includes("vault_token")));

  const s1PostureClear = findAll(root, '[data-reset-key="s1_api_token"]').find((b) => !b.disabled);
  assert(s1PostureClear, "Posture chip s1_api_token Reset present & enabled");
  s1PostureClear.click();
  await new Promise((r) => setTimeout(r, 20));
  assert(apiCalls.some((c) => c.path === "/api/settings/reset" && c.body.keys && c.body.keys.includes("s1_api_token")));

  // Filter search view shows row-level Reset buttons
  const searchInp = findBy(root, "#settingsSearch");
  assert(searchInp, "Search filter input exists");
  searchInp.value = "rf_api_token";
  searchInp.trigger("input");
  await new Promise((r) => setTimeout(r, 15));
  const rowResetBtn = findAll(root, '[data-reset-key="rf_api_token"]').find((b) => !b.disabled);
  assert(rowResetBtn, "Filtered row rf_api_token Clear Key button present & enabled");
  rowResetBtn.click();
  await new Promise((r) => setTimeout(r, 20));
  assert(apiCalls.some((c) => c.path === "/api/settings/reset" && JSON.stringify(c.body.keys) === JSON.stringify(["rf_api_token"])));
  searchInp.value = "";
  searchInp.trigger("input");
  await new Promise((r) => setTimeout(r, 15));

  // Switch to User Profile & Personal API Credentials
  const userNav = findAll(root, ".s-cat-btn").find((b) => b.textContent.includes("User Profile"));
  userNav.click();
  await new Promise((r) => setTimeout(r, 15));
  assert(findBy(root, "#btnResetSettingsCategory").classList.contains("sl-hidden"), "Category reset hidden on user_credentials");

  const dispReset = findBy(root, '[data-reset-field="display_name"]');
  assert(dispReset && !dispReset.disabled, "Profile display_name reset enabled");
  dispReset.click();
  await new Promise((r) => setTimeout(r, 20));
  assert(apiCalls.some((c) => c.path === "/api/user/profile" && c.method === "POST" && c.body.display_name === ""));

  const pwClearBtn = findAll(root, '[data-reset-field="password"]').find((b) => !b.disabled);
  assert(pwClearBtn, "Personal Splunk password clear button enabled");
  pwClearBtn.click();
  await new Promise((r) => setTimeout(r, 20));
  assert(apiCalls.some((c) => c.path === "/api/user/credentials?service=splunk&instance_id=primary&field=password" && c.method === "DELETE"));

  // Check Reset Profile Fields button on User Profile
  const resetProfBtn = findAll(root, "button").find((b) => b.textContent === "Reset Profile Fields");
  assert(resetProfBtn && !resetProfBtn.disabled, "Reset Profile Fields enabled when custom fields set");
  resetProfBtn.click();
  await new Promise((r) => setTimeout(r, 20));
  assert(apiCalls.some((c) => c.path === "/api/user/profile" && c.method === "POST" && c.body.token_expiry_warn_days === 14));
}

run().catch((e) => { console.error(e); process.exit(1); });
""".replace("__SETTINGS_JS__", str(settings_js))

    proc = subprocess.run([node_bin, "-e", harness], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"Node DOM test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
