"""End-to-end tests for Admin and User Secrets Management dropdowns, catalog discovery, mapping, and rehydration."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from soclens.core_config.settings import (
    clear_session_overrides,
    get_effective_setting,
    get_profile_settings,
    is_vault_hydrated_setting,
    parse_vault_secret_map,
    save_profile_settings,
)
from soclens.secret_stores.base import SecretCatalogEntry
from soclens.web import create_app


class _ASGIResult:
    def __init__(self, status: int, headers: list[tuple[bytes, bytes]], body: bytes) -> None:
        self.status = status
        self.raw_headers = headers
        self.body = body
        self.text = body.decode("utf-8", errors="replace")

    @property
    def set_cookies(self) -> list[str]:
        return [
            v.decode("latin-1")
            for k, v in self.raw_headers
            if k.decode("latin-1").lower() == "set-cookie"
        ]

    def json(self) -> Any:
        return json.loads(self.text)


async def _call_asgi(
    app: Any,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: Any = None,
    query_string: str = "",
) -> _ASGIResult:
    req_headers: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8765")]
    if headers:
        for k, v in headers.items():
            req_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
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
        "query_string": query_string.encode("ascii"),
        "root_path": "",
        "headers": req_headers,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8765),
    }
    sent_once = False
    done_ev = asyncio.Event()

    async def receive() -> dict[str, Any]:
        nonlocal sent_once
        if not sent_once:
            sent_once = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        await done_ev.wait()
        return {"type": "http.disconnect"}

    status_code = 500
    resp_headers: list[tuple[bytes, bytes]] = []
    chunks: list[bytes] = []

    async def send(msg: dict[str, Any]) -> None:
        nonlocal status_code, resp_headers
        if msg["type"] == "http.response.start":
            status_code = int(msg["status"])
            resp_headers = list(msg.get("headers") or [])
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))
            if not msg.get("more_body", False):
                done_ev.set()

    await app(scope, receive, send)
    return _ASGIResult(status_code, resp_headers, b"".join(chunks))


def _auth_headers(app: Any, token: str) -> dict[str, str]:
    res = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/auth/exchange",
            json_body={"token": token},
        )
    )
    assert res.status == 200
    payload = res.json()
    cookie_pair = ""
    for raw_c in res.set_cookies:
        cookie_pair = raw_c.split(";", 1)[0]
        if cookie_pair:
            break
    hdrs = {"X-SOCLens-Token": payload["csrf_token"]}
    if cookie_pair:
        hdrs["Cookie"] = cookie_pair
    return hdrs


class _FakeSecretProvider:
    """In-memory mock SecretStoreProvider tracking config, catalog calls, and secret resolution."""

    def __init__(self, cfg: Any, *, catalog: list[SecretCatalogEntry], fields_by_item: dict[str, list[SecretCatalogEntry]], values: dict[str, str]) -> None:
        self.cfg = cfg
        self._catalog = catalog
        self._fields_by_item = fields_by_item
        self._values = values
        self.resolve_calls = 0

    def __enter__(self) -> _FakeSecretProvider:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    def test_connection(self) -> dict[str, Any]:
        prov = self.cfg.provider
        if prov == "hashicorp_vault" and self.cfg.vault_token != "good-vault-key":
            raise RuntimeError("Vault authentication failed: invalid vault token")
        if prov == "secret_server" and self.cfg.tss_password != "good-tss-pw":
            raise RuntimeError("Secret Server login failed: invalid credentials")
        return {"ok": True, "provider": prov, "sealed": False}

    def list_secrets(self, query: str = "", *, limit: int = 100) -> list[SecretCatalogEntry]:
        q = query.strip().lower()
        out = [
            e
            for e in self._catalog
            if not q or q in e.display_label.lower() or q in e.item_id.lower() or q in e.field_key.lower()
        ]
        return out[:limit]

    def list_secret_fields(self, ref_or_id: str) -> list[SecretCatalogEntry]:
        item_id = ref_or_id.split(":")[1] if ref_or_id.count(":") >= 2 else ref_or_id
        return list(self._fields_by_item.get(item_id, []))

    def resolve_mapped_settings(self, mapping: dict[str, str]) -> dict[str, str]:
        self.resolve_calls += 1
        return {k: self._values[ref] for k, ref in mapping.items() if ref in self._values}


def test_admin_secrets_catalog_map_and_rehydrate_preserved_across_db_sync(tmp_path: Path) -> None:
    """Admin can test unsaved key, browse catalog/fields, map backend tokens, and DB rehydrate never clobbers vault tokens."""
    clear_session_overrides()
    ws = tmp_path / "ws"
    ws.mkdir()

    catalog_entries = [
        SecretCatalogEntry(
            ref="hashicorp_vault:soclens/rf:api_token",
            display_label="soclens/rf :: api_token",
            provider="hashicorp_vault",
            item_id="soclens/rf",
            field_key="api_token",
            item_title="soclens/rf",
            path="soclens/rf",
            is_secret=True,
        ),
        SecretCatalogEntry(
            ref="hashicorp_vault:soclens/s1:",
            display_label="soclens/s1 (expand fields)",
            provider="hashicorp_vault",
            item_id="soclens/s1",
            field_key="",
            item_title="soclens/s1",
            path="soclens/s1",
            is_secret=True,
        ),
        SecretCatalogEntry(
            ref="hashicorp_vault:soclens/splunk:bearer",
            display_label="soclens/splunk :: bearer",
            provider="hashicorp_vault",
            item_id="soclens/splunk",
            field_key="bearer",
            item_title="soclens/splunk",
            path="soclens/splunk",
            is_secret=True,
        ),
    ]
    fields_by_item = {
        "soclens/rf": [catalog_entries[0]],
        "soclens/s1": [
            SecretCatalogEntry(
                ref="hashicorp_vault:soclens/s1:api_token",
                display_label="api_token",
                provider="hashicorp_vault",
                item_id="soclens/s1",
                field_key="api_token",
                item_title="soclens/s1",
                path="soclens/s1",
                is_secret=True,
            )
        ],
        "soclens/splunk": [catalog_entries[2]],
    }
    secret_values = {
        "hashicorp_vault:soclens/rf:api_token": "vault-rf-tok-live-9911",
        "hashicorp_vault:soclens/s1:api_token": "vault-s1-tok-live-8822",
        "hashicorp_vault:soclens/splunk:bearer": "vault-sp-tok-live-7733",
    }
    seen_providers: list[_FakeSecretProvider] = []

    def _build_prov(cfg: Any, **_kwargs: Any) -> _FakeSecretProvider:
        inst = _FakeSecretProvider(
            cfg,
            catalog=catalog_entries,
            fields_by_item=fields_by_item,
            values=secret_values,
        )
        seen_providers.append(inst)
        return inst

    app = create_app(workspace_dir=ws, admin_enabled=True, dry_run=True, bootstrap_token="tok-sec-adm")
    try:
        hdrs = _auth_headers(app, "tok-sec-adm")
        runtime = app.state.runtime

        # Seed stale DB-controlled backend tokens (simulating prior DB push)
        runtime.storage.push_admin_controlled_settings(
            {
                "rf_api_token": {"value": "stale-db-rf-token", "category": "recorded_future", "locked_for_analysts": True},
                "s1_api_token": {"value": "stale-db-s1-token", "category": "sentinelone", "locked_for_analysts": True},
                "splunk_token": {"value": "stale-db-sp-token", "category": "splunk", "locked_for_analysts": True},
            },
            updated_by="admin",
            sensitive_keys=("rf_api_token", "s1_api_token", "splunk_token"),
        )
        assert runtime.rehydrate_controlled_settings_from_db() == 3
        assert get_effective_setting("rf_api_token") == "stale-db-rf-token"

        with patch("soclens.secret_stores.build_secret_store_provider", side_effect=_build_prov):
            # 1. Test connection using UNSAVED transient provider + URL + key in request body
            test_res = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/settings/secrets/test",
                    headers=hdrs,
                    json_body={
                        "secret_provider": "hashicorp_vault",
                        "vault_addr": "https://vault.test.internal:8200",
                        "vault_token": "good-vault-key",
                    },
                )
            )
            assert test_res.status == 200
            assert test_res.json()["ok"] is True
            assert "good-vault-key" not in test_res.text

            # 2. Catalog + field discovery NEVER resolves plaintext secrets
            cat_res = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/settings/secrets/catalog",
                    headers=hdrs,
                    json_body={
                        "secret_provider": "hashicorp_vault",
                        "vault_addr": "https://vault.test.internal:8200",
                        "vault_token": "good-vault-key",
                        "query": "soclens",
                    },
                )
            )
            assert cat_res.status == 200
            cat_body = cat_res.json()
            assert cat_body["count"] == 3
            for raw_secret in secret_values.values():
                assert raw_secret not in cat_res.text
            assert all(p.resolve_calls == 0 for p in seen_providers)

            fields_res = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/settings/secrets/fields",
                    headers=hdrs,
                    json_body={
                        "item_id": "soclens/s1",
                        "secret_provider": "hashicorp_vault",
                        "vault_addr": "https://vault.test.internal:8200",
                        "vault_token": "good-vault-key",
                    },
                )
            )
            assert fields_res.status == 200
            assert fields_res.json()["fields"][0]["ref"] == "hashicorp_vault:soclens/s1:api_token"
            assert "vault-s1-tok-live-8822" not in fields_res.text

            # 3. Map backend service tokens & hydrate immediately (saving provider/key too)
            map_res = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/settings/secrets/map",
                    headers=hdrs,
                    json_body={
                        "action": "map",
                        "target_type": "admin",
                        "mappings": {
                            "rf_api_token": "hashicorp_vault:soclens/rf:api_token",
                            "s1_api_token": "hashicorp_vault:soclens/s1:api_token",
                            "splunk_token": "hashicorp_vault:soclens/splunk:bearer",
                        },
                        "hydrate_now": True,
                        "save_store_config": True,
                        "secret_store": {
                            "secret_provider": "hashicorp_vault",
                            "vault_addr": "https://vault.test.internal:8200",
                            "vault_token": "good-vault-key",
                        },
                    },
                )
            )
            assert map_res.status == 200
            map_body = map_res.json()
            assert sorted(map_body["hydrated_keys"]) == ["rf_api_token", "s1_api_token", "splunk_token"]
            for raw_secret in secret_values.values():
                assert raw_secret not in map_res.text
            assert "good-vault-key" not in map_res.text

        # Vault-hydrated tokens are live in memory AND marked vault_hydrated=True (never on disk in plaintext)
        assert get_effective_setting("rf_api_token") == "vault-rf-tok-live-9911"
        assert get_effective_setting("s1_api_token") == "vault-s1-tok-live-8822"
        assert get_effective_setting("splunk_token") == "vault-sp-tok-live-7733"
        assert is_vault_hydrated_setting("rf_api_token") is True
        assert is_vault_hydrated_setting("s1_api_token") is True
        assert is_vault_hydrated_setting("splunk_token") is True
        saved_disk = get_profile_settings()
        assert "rf_api_token" not in saved_disk
        assert parse_vault_secret_map(saved_disk.get("vault_secret_map")) == {
            "rf_api_token": "hashicorp_vault:soclens/rf:api_token",
            "s1_api_token": "hashicorp_vault:soclens/s1:api_token",
            "splunk_token": "hashicorp_vault:soclens/splunk:bearer",
        }

        # 4. DB controlled rehydrate & saving unrelated settings NEVER overwrite vault-hydrated backend tokens!
        rehyd_db = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/controlled-settings",
                headers=hdrs,
                json_body={"action": "rehydrate"},
            )
        )
        assert rehyd_db.status == 200
        save_other = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/settings",
                headers=hdrs,
                json_body={"settings": {"soclens_timezone": "UTC"}},
            )
        )
        assert save_other.status == 200
        assert get_effective_setting("rf_api_token") == "vault-rf-tok-live-9911"
        assert get_effective_setting("s1_api_token") == "vault-s1-tok-live-8822"
        assert get_effective_setting("splunk_token") == "vault-sp-tok-live-7733"
        assert is_vault_hydrated_setting("rf_api_token") is True

        # 5. Status & /api/settings expose safe non-secret state cleanly
        st_res = asyncio.run(_call_asgi(app, "GET", "/api/settings/secrets/status", headers=hdrs))
        assert st_res.status == 200
        st_body = st_res.json()
        assert st_body["enabled"] is True
        assert sorted(st_body["hydrated_admin_keys"]) == ["rf_api_token", "s1_api_token", "splunk_token"]
        by_tgt = {t["key"]: t for t in st_body["admin_targets"]}
        assert by_tgt["rf_api_token"]["mapped"] is True
        assert by_tgt["rf_api_token"]["vault_hydrated"] is True
        assert "soclens/rf" not in st_res.text

        # 6. Unmap removes key cleanly from vault_secret_map
        unmap_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/settings/secrets/map",
                headers=hdrs,
                json_body={"action": "unmap", "target_type": "admin", "target_key": "splunk_token"},
            )
        )
        assert unmap_res.status == 200
        unmap_by_tgt = {t["key"]: t for t in unmap_res.json()["admin_targets"]}
        assert unmap_by_tgt["splunk_token"]["mapped"] is False
    finally:
        clear_session_overrides()
        app.state.runtime.cleanup()


def test_user_settings_secrets_catalog_and_personal_hydration_with_rbac(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Non-admin users can browse allowed PAM catalog/fields & hydrate personal slots, but cannot modify admin store or tokens."""
    clear_session_overrides()
    ws = tmp_path / "ws"
    ws.mkdir()

    # Configure profile Secret Server + RF sandbox mapping (using canonical rf_sandbox_token!)
    save_profile_settings(
        {
            "secret_provider": "secret_server",
            "tss_base_url": "https://tss.corp.internal/SecretServer",
            "tss_auth_mode": "password",
            "vault_secret_map": json.dumps({"rf_sandbox_token": "secret_server:102:sandbox_tok"}),
        }
    )

    catalog = [
        SecretCatalogEntry(
            ref="secret_server:101:api_token",
            display_label="S1 Analyst Token :: api_token",
            provider="secret_server",
            item_id="101",
            field_key="api_token",
            item_title="S1 Analyst Token",
            path="SOC/S1",
            is_secret=True,
        )
    ]
    fields = {"101": [catalog[0]]}
    values = {
        "secret_server:101:api_token": "user-s1-pam-tok-1234",
        "secret_server:102:sandbox_tok": "user-rf-sbx-pam-tok-5678",
    }

    def _build_prov(cfg: Any, **_kwargs: Any) -> _FakeSecretProvider:
        return _FakeSecretProvider(cfg, catalog=catalog, fields_by_item=fields, values=values)

    app = create_app(workspace_dir=ws, admin_enabled=False, dry_run=True, bootstrap_token="tok-sec-user")
    try:
        hdrs = _auth_headers(app, "tok-sec-user")

        # Non-admin blocked from overriding provider/URL or saving maps or setting secret_store in global hydrate
        assert (
            asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/settings/secrets/test",
                    headers=hdrs,
                    json_body={"secret_provider": "hashicorp_vault", "tss_base_url": "https://evil.internal"},
                )
            ).status
            == 403
        )
        assert (
            asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/settings/secrets/map",
                    headers=hdrs,
                    json_body={"action": "map", "target_type": "admin", "target_key": "rf_api_token", "secret_ref": "secret_server:101:api_token"},
                )
            ).status
            == 403
        )
        assert (
            asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/settings/hydrate-secrets",
                    headers=hdrs,
                    json_body={"secret_store": {"vault_token": "hijack"}},
                )
            ).status
            == 403
        )

        # Hydrate-secrets with no mapped keys returns 200 + actionable warning when ENV overrides all or none mapped
        monkeypatch.setenv("RF_SANDBOX_TOKEN", "env-sbx-override")
        empty_hyd = asyncio.run(
            _call_asgi(app, "POST", "/api/settings/hydrate-secrets", headers=hdrs, json_body={})
        )
        assert empty_hyd.status == 200
        assert empty_hyd.json()["count"] == 0
        assert "environment variables" in empty_hyd.json()["warning"]
        monkeypatch.delenv("RF_SANDBOX_TOKEN", raising=False)

        with patch("soclens.secret_stores.build_secret_store_provider", side_effect=_build_prov):
            # Non-admin CAN supply personal PAM creds to test & browse catalog dropdowns
            cat_res = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/settings/secrets/catalog",
                    headers=hdrs,
                    json_body={"tss_username": "alice", "tss_password": "good-tss-pw"},
                )
            )
            assert cat_res.status == 200
            assert cat_res.json()["entries"][0]["ref"] == "secret_server:101:api_token"
            assert "good-tss-pw" not in cat_res.text

            # User hydrates personal slots using session_slot_refs dropdown pick + profile vault_secret_map (rf_sandbox_token)
            user_hyd = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/user/hydrate-secrets",
                    headers=hdrs,
                    json_body={
                        "tss_username": "alice",
                        "tss_password": "good-tss-pw",
                        "session_slot_refs": {"sentinelone:primary:api_token": "secret_server:101:api_token"},
                    },
                )
            )
            assert user_hyd.status == 200
            uh_body = user_hyd.json()
            assert sorted(uh_body["hydrated_slots"]) == ["recorded_future:primary", "sentinelone:primary"]
            assert app.state.runtime._get_user_secret("sentinelone", "primary", "api_token") == "user-s1-pam-tok-1234"
            assert app.state.runtime._get_user_secret("recorded_future", "primary", "sandbox_token") == "user-rf-sbx-pam-tok-5678"
            assert "user-s1-pam-tok-1234" not in user_hyd.text
    finally:
        clear_session_overrides()
        app.state.runtime.cleanup()


def test_web_ui_secrets_dropdowns_admin_and_user_settings_dom() -> None:
    """Verify JS dropdowns, Admin double-mount prevention, Secret Catalog mapping & User Settings PAM work in Node DOM."""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("Node.js not available for interactive DOM tests")

    static_dir = Path(__file__).resolve().parent.parent / "soclens" / "web" / "static"
    settings_js = static_dir / "views" / "settings_policy.js"
    admin_js = static_dir / "views" / "admin_workbench.js"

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
  };
  obj.getAttribute = (k) => attrs[k];
  obj.appendChild = (ch) => { children.push(ch); return ch; };
  obj.addEventListener = (ev, fn) => { (listeners[ev] = listeners[ev] || []).push(fn); };
  obj.trigger = (ev, payload) => {
    for (const fn of (listeners[ev] || [])) fn(Object.assign({ preventDefault() {}, stopPropagation() {} }, payload || {}));
  };
  obj.click = () => obj.trigger("click");
  obj.focus = () => {};
  obj.querySelector = (s) => findBy(obj, s);
  obj.querySelectorAll = (s) => findAll(obj, s);
  return obj;
}

function matchesSelector(node, sel) {
  if (!node || typeof node !== "object") return false;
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
const adminView = makeEl("div"); adminView.id = "view-admin"; root.appendChild(adminView);
const adminSubtabsBar = makeEl("div"); adminSubtabsBar.id = "adminSubtabsBar"; adminView.appendChild(adminSubtabsBar);
const adminBody = makeEl("div"); adminBody.id = "adminBodyContainer"; adminView.appendChild(adminBody);
const adminBanner = makeEl("div"); adminBanner.id = "adminModeBanner"; adminView.appendChild(adminBanner);
const adminBadge = makeEl("span"); adminBadge.id = "adminModeBadge"; adminView.appendChild(adminBadge);

let mockAdminEnabled = true;
let mockActiveView = "admin";
let mockProvider = "none";
let mockHydratedKeys = [];
const apiCalls = [];
const toasts = [];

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
    apiCalls.push({ path, opts: opts || {} });
    const body = (opts && opts.body) || {};
    if (path.startsWith("/api/settings/health")) return { ok: true, services: [] };
    if (path === "/api/status") return { ok: true };
    if (path === "/api/admin/controlled-settings") {
      if (body.action === "rehydrate") return { ok: true, rehydrated_count: 2, items: [] };
      return { ok: true, items: [] };
    }
    if (path === "/api/settings/secrets/status") {
      return {
        ok: true, is_admin: mockAdminEnabled, user_unlocked: true, enabled: mockProvider !== "none",
        provider: mockProvider, auth_mode: "token", url: mockProvider === "none" ? "" : "https://vault.test",
        required_fields: [{ key: "vault_token", label: "Vault Token", type: "password", configured: true }],
        admin_targets: [
          { key: "rf_api_token", label: "RF API Token", category: "recorded_future", mapped: mockHydratedKeys.includes("rf_api_token"), vault_hydrated: mockHydratedKeys.includes("rf_api_token"), configured: mockHydratedKeys.includes("rf_api_token"), source: mockHydratedKeys.includes("rf_api_token") ? "session" : "unset" },
          { key: "s1_api_token", label: "S1 API Token", category: "sentinelone", mapped: false, vault_hydrated: false, configured: false, source: "unset" },
        ],
        user_slots: [
          { slot_key: "sentinelone:primary", service: "sentinelone", instance_id: "primary", label: "Primary SentinelOne", available_fields: ["api_token"], managed: false, fields: [], hydrated: false },
        ],
        hydrated_admin_keys: mockHydratedKeys, hydrated_user_slots: [],
      };
    }
    if (path === "/api/settings/secrets/test") return { ok: true, provider: body.secret_provider || mockProvider || "hashicorp_vault", auth_mode: "token" };
    if (path === "/api/settings/secrets/catalog") {
      return {
        ok: true, provider: "hashicorp_vault", count: 2,
        entries: [],
        items: [
          { item_id: "soclens/rf", item_title: "soclens/rf", path: "soclens/rf", fields: [{ ref: "hashicorp_vault:soclens/rf:token", field_key: "token", display_label: "token", is_secret: true }] },
          { item_id: "soclens/stub", item_title: "soclens/stub", path: "soclens/stub", fields: [] },
        ],
      };
    }
    if (path === "/api/settings/secrets/fields") {
      return { ok: true, item_id: body.item_id, fields: [{ ref: "hashicorp_vault:soclens/stub:api_key", field_key: "api_key", display_label: "api_key", is_secret: true }] };
    }
    if (path === "/api/settings/secrets/map") {
      mockProvider = (body.secret_store && body.secret_store.secret_provider) || "hashicorp_vault";
      mockHydratedKeys = ["rf_api_token"];
      return {
        ok: true, is_admin: true, enabled: true, provider: mockProvider,
        hydrated_keys: ["rf_api_token"], count: 1,
        message: "Mapped and hydrated 1 admin secret(s).",
        admin_targets: [{ key: "rf_api_token", label: "RF API Token", mapped: true, vault_hydrated: true, configured: true, source: "session" }],
        user_slots: [], hydrated_admin_keys: ["rf_api_token"], hydrated_user_slots: [],
      };
    }
    if (path === "/api/user/hydrate-secrets") {
      return {
        ok: true, user_unlocked: true, hydrated_slots: ["sentinelone:primary"],
        message: "Hydrated 1 credential slot(s).",
        secret_store: { enabled: true, provider: "hashicorp_vault", auth_mode: "token", hydrated: true, hydrated_slots: ["sentinelone:primary"], required_fields: [{ key: "vault_token", label: "Vault Token", type: "password" }] },
        slots: { sentinelone: [], splunk: [], recorded_future: [] },
      };
    }
    if (path === "/api/settings" || path.startsWith("/api/settings?")) {
      const isUserScope = path.includes("scope=user");
      return {
        ok: true, active_profile: "default", profiles: ["default"], locked: false,
        categories: isUserScope
          ? [{ id: "workspace", label: "Workspace & Tool Defaults" }]
          : [{ id: "recorded_future", label: "Recorded Future API" }, { id: "secret_manager", label: "Secret Manager (PAM / Vault)" }],
        settings: isUserScope ? [] : [
          { key: "secret_provider", category: "secret_manager", label: "Secret Manager Provider", value: mockProvider, default: "none", choices: ["none", "secret_server", "hashicorp_vault", "onepassword_connect", "bitwarden", "akeyless"], secret: false, configured: false, source: "default" },
          { key: "vault_addr", category: "secret_manager", label: "Vault Address", value: "", default: "", choices: [], secret: false, configured: false, source: "unset" },
          { key: "vault_auth_mode", category: "secret_manager", label: "Vault Auth Mode", value: "token", default: "token", choices: ["token", "approle"], secret: false, configured: true, source: "default" },
          { key: "vault_token", category: "secret_manager", label: "Vault Token", value: "", default: "", choices: [], secret: true, configured: false, source: "unset" },
          { key: "vault_secret_map", category: "secret_manager", label: "Vault Secret Map", value: "", default: "", choices: [], secret: true, configured: false, source: "unset" },
          { key: "user_secret_map", category: "secret_manager", label: "User Secret Map", value: "", default: "", choices: [], secret: false, configured: false, source: "unset" },
        ],
        multi_instances: {},
      };
    }
    if (path === "/api/user/profile") {
      return {
        ok: true, analyst_id: "analyst_1", unlocked: true, user_unlocked: true,
        profile: {},
        secret_store: {
          enabled: !mockAdminEnabled || mockProvider !== "none",
          provider: "hashicorp_vault",
          auth_mode: "token",
          url: "https://vault.test",
          required_fields: [{ key: "vault_token", label: "Vault Token", type: "password" }],
          managed_slots: {},
          hydrated: false,
          hydrated_slots: [],
        },
        slots: {
          sentinelone: [{ instance_id: "primary", label: "Primary SentinelOne", url: "https://s1.test" }],
          splunk: [],
          recorded_future: [],
        },
        expiring_alerts: [],
      };
    }
    if (path === "/api/ai/policy") return { ok: true, policy: { disabled_tools: [] } };
    if (path === "/api/ai/models") return { ok: true, models: [], templates: [], provider_defaults: {} };
    return { ok: true };
  },
};
const shell = {
  escapeHtml: (s) => String(s ?? ""),
  showToast: (m) => toasts.push(String(m)),
  applyStatusPayload: () => {},
  isKillSwitchActive: () => false,
  isDryRun: () => false,
  isAdminEnabled: () => mockAdminEnabled,
  isTier2Enabled: () => mockAdminEnabled,
  copyText: () => {},
  confirmDouble: async () => true,
  switchView: () => {},
  getState: () => ({ activeView: mockActiveView, adminEnabled: mockAdminEnabled, tier2Enabled: mockAdminEnabled }),
  consumePendingPivot: () => null,
};

(async () => {
  for (const fileArg of process.argv.slice(2)) {
    vm.runInNewContext(fs.readFileSync(fileArg, "utf8"), sandbox);
  }
  const flush = () => new Promise((r) => setTimeout(r, 25));

  // 1. Mount Admin Settings & ensure refreshing admin settings does NOT double-mount (wipe) DOM
  let mountCount = 0;
  const origMount = sandbox.SOCLensSettingsRenderer.mount;
  sandbox.SOCLensSettingsRenderer.mount = function () {
    mountCount += 1;
    return origMount.apply(this, arguments);
  };
  sandbox.SOCLensViews.admin.init(shell);
  sandbox.SOCLensViews.admin.onShow({ subtab: "admin_settings" });
  await flush();
  const activeAdminBody = () => findBy(root, "#adminBodyContainer");
  assert.ok(activeAdminBody().querySelector(".settings-shell"), "Admin settings shell must be mounted inside #adminBodyContainer");
  assert.ok(sandbox.SOCLensSettingsRenderer.isMounted(activeAdminBody()), "isMounted should report true");
  assert.strictEqual(mountCount, 1, "Initial show should mount settings renderer once");
  await sandbox.SOCLensViews.admin.onRefresh();
  await flush();
  assert.strictEqual(mountCount, 1, "Refresh must not re-call SOCLensSettingsRenderer.mount or wipe adminBodyContainer");

  // 2. Navigate to Secret Manager category & test <select>, collapsible dropdowns, catalog & field dropdowns
  const smNav = findAll(activeAdminBody(), "button").find((b) => String(b.textContent).includes("Secret Manager"));
  assert.ok(smNav, "Secret Manager category button must exist");
  smNav.click();
  await flush();

  const provSel = findBy(activeAdminBody(), "#settingSelect_secret_provider");
  assert.ok(provSel, "secret_provider select must render");
  provSel.value = "hashicorp_vault";
  provSel.trigger("change");
  await flush();

  // Vault collapsible section should expand automatically and header toggle should open/close .settings-dropdown-body
  const dropdowns = findAll(activeAdminBody(), ".settings-dropdown");
  assert.ok(dropdowns.length >= 2, "Collapsible provider dropdowns must render");
  const vaultDrop = dropdowns.find((d) => findAll(d, "span").some((sp) => String(sp.textContent).includes("HashiCorp Vault")));
  assert.ok(vaultDrop, "Vault dropdown wrapper must exist");
  const vaultBody = findBy(vaultDrop, ".settings-dropdown-body");
  assert.ok(!vaultBody.classList.contains("sl-hidden"), "Selected Vault provider dropdown must expand automatically");
  findBy(vaultDrop, ".settings-dropdown-header").click();
  assert.ok(vaultBody.classList.contains("sl-hidden"), "Clicking dropdown header must collapse body");
  findBy(vaultDrop, ".settings-dropdown-header").click();
  assert.ok(!vaultBody.classList.contains("sl-hidden"), "Clicking dropdown header again must re-expand body");

  // Type Vault token into rendered password field and click Test Connection + Load Secrets Catalog
  const vaultTokInp = findBy(activeAdminBody(), "#settingInput_vault_token");
  assert.ok(vaultTokInp, "Vault token password input must exist inside expanded HashiCorp Vault dropdown");
  vaultTokInp.value = "good-vault-key";
  vaultTokInp.trigger("input");

  findBy(activeAdminBody(), "#btnTestSecretStore").click();
  await flush();
  assert.ok(apiCalls.some((c) => c.path === "/api/settings/secrets/test" && c.opts.body.vault_token === "good-vault-key"), "Test Connection must include unsaved vault_token");

  findBy(activeAdminBody(), "#btnLoadSecretsCatalog").click();
  await flush();
  const itemSel = findBy(activeAdminBody(), "#secretsItemSelect");
  const fldSel = findBy(activeAdminBody(), "#secretsFieldSelect");
  assert.strictEqual(itemSel.children.length, 2, "Item dropdown populated");
  assert.strictEqual(fldSel.value, "hashicorp_vault:soclens/rf:token", "Field dropdown pre-selected first field");

  // Selecting stub item triggers /api/settings/secrets/fields dynamically!
  itemSel.value = "soclens/stub";
  itemSel.trigger("change");
  await flush();
  assert.strictEqual(findBy(activeAdminBody(), "#secretsFieldSelect").value, "hashicorp_vault:soclens/stub:api_key", "Dynamic fields fetch updates field dropdown");

  // Switch back to soclens/rf and map & rehydrate rf_api_token
  findBy(activeAdminBody(), "#secretsItemSelect").value = "soclens/rf";
  findBy(activeAdminBody(), "#secretsItemSelect").trigger("change");
  await flush();
  findBy(activeAdminBody(), "#secretsTargetKeySelect").value = "rf_api_token";
  findBy(activeAdminBody(), "#secretsTargetKeySelect").trigger("change");
  findBy(activeAdminBody(), "#btnMapAndHydrateSecret").click();
  await flush();
  assert.ok(apiCalls.some((c) => c.path === "/api/settings/secrets/map" && c.opts.body.target_key === "rf_api_token"), "Admin Map & Rehydrate called cleanly");

  // 3. Switch to User Settings (Alt+3) WITH Admin active -> quick provider dropdown & admin token mapping work
  mockActiveView = "settings";
  mockProvider = "none";
  sandbox.SOCLensViews.settings.init(shell);
  sandbox.SOCLensViews.settings.onShow({ category: "user_credentials" });
  await flush();
  const uProvSel = findBy(settingsView, "#secretsQuickProviderSelect");
  assert.ok(uProvSel, "User Settings Admin view exposes Quick Provider dropdown");
  uProvSel.value = "bitwarden";
  uProvSel.trigger("change");
  await flush();
  assert.ok(findBy(settingsView, "#secretsAuthInput_bw_master_password"), "Changing Quick Provider renders Bitwarden key input immediately");

  // 4. Non-Admin User Settings -> topbar Hydrate PAM + personal catalog dropdowns call /api/user/hydrate-secrets
  mockAdminEnabled = false;
  mockProvider = "hashicorp_vault";
  apiCalls.length = 0;
  sandbox.SOCLensViews.settings.onShow({ category: "user_credentials" });
  await flush();
  assert.ok(!findBy(settingsView, "#secretsQuickProviderSelect"), "Non-admin user cannot see admin provider editor");
  findBy(settingsView, "#secretsAuthInput_vault_token").value = "user-vault-tok";
  findBy(settingsView, "#secretsAuthInput_vault_token").trigger("input");
  findBy(settingsView, "#btnLoadSecretsCatalog").click();
  await flush();
  assert.strictEqual(findBy(settingsView, "#secretsFieldSelect").value, "hashicorp_vault:soclens/rf:token");
  findBy(settingsView, "#btnMapAndHydrateSecret").click();
  await flush();
  const uHydCall = apiCalls.find((c) => c.path === "/api/user/hydrate-secrets");
  assert.ok(uHydCall && uHydCall.opts.body.session_slot_refs, "Non-admin map/hydrate invokes /api/user/hydrate-secrets with selected session_slot_refs");

  // Topbar Hydrate PAM / Vault button in non-admin User Settings should also route to /api/user/hydrate-secrets cleanly
  apiCalls.length = 0;
  const topHydBtn = findAll(settingsView, "button").find((b) => String(b.textContent).trim() === "Hydrate PAM / Vault");
  assert.ok(topHydBtn, "Topbar Hydrate PAM / Vault button must exist");
  topHydBtn.click();
  await flush();
  assert.ok(apiCalls.some((c) => c.path === "/api/user/hydrate-secrets"), "Topbar Hydrate button routes non-admin User Settings to personal PAM hydration");
})().catch((err) => { console.error(err); process.exit(1); });
"""

    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf:
        tf.write(harness)
        tf_path = Path(tf.name)
    try:
        proc = subprocess.run(
            [
                node_bin,
                str(tf_path),
                str(settings_js.parent / "settings" / "schemas_and_helpers.js"),
                str(settings_js),
                str(admin_js.parent / "admin" / "helpers.js"),
                str(admin_js),
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, f"Node DOM test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    finally:
        tf_path.unlink(missing_ok=True)
