"""Launcher fallback, static offline asset, and path-traversal tests for SOCLens Web."""

from __future__ import annotations

import asyncio
import logging
import re
from pathlib import Path
from typing import Any

import pytest

import soclens.web.launcher as launcher_mod
from soclens.web import create_app, launch_app_window, run_web_server
from tests.test_web_server import _call_asgi

STATIC_DIR = Path(__file__).resolve().parent.parent / "soclens" / "web" / "static"


def test_launch_app_window_prefers_edge_then_chrome_then_browser(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[Any] = []

    class _FakeProc:
        pass

    monkeypatch.setattr(
        launcher_mod.shutil,
        "which",
        lambda name: "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"
        if name == "msedge.exe"
        else None,
    )
    monkeypatch.setattr(
        launcher_mod.subprocess,
        "Popen",
        lambda cmd, **_kw: calls.append(("popen", cmd)) or _FakeProc(),
    )
    monkeypatch.setattr(
        launcher_mod.webbrowser,
        "open",
        lambda url: calls.append(("webbrowser", url)) or True,
    )

    url = "http://127.0.0.1:8765/#token=abc"
    assert launch_app_window(url) is True
    assert calls[0][0] == "popen"
    assert f"--app={url}" in calls[0][1]

    # Fallback to Chrome when Edge missing
    calls.clear()
    monkeypatch.setattr(
        launcher_mod.shutil,
        "which",
        lambda name: "/usr/bin/google-chrome" if name == "google-chrome" else None,
    )
    monkeypatch.setattr(launcher_mod, "_find_edge_executable", lambda: None)
    assert launch_app_window(url) is True
    assert calls[0][0] == "popen"
    assert calls[0][1][0] == "/usr/bin/google-chrome"
    assert f"--app={url}" in calls[0][1]

    # Fallback to webbrowser.open if Popen raises OSError
    calls.clear()

    def _raise_oserror(*_args: Any, **_kw: Any) -> Any:
        raise OSError("spawn blocked")

    monkeypatch.setattr(launcher_mod.subprocess, "Popen", _raise_oserror)
    assert launch_app_window(url) is True
    assert calls == [("webbrowser", url)]


def test_run_web_server_validates_port_and_host() -> None:
    from soclens.web.launcher import _validate_loopback_host

    assert _validate_loopback_host(" 127.0.0.1 ") == "127.0.0.1"
    assert _validate_loopback_host("localhost") == "localhost"
    with pytest.raises(ValueError):
        _validate_loopback_host("0.0.0.0")

    for bad_port in (-1, 65536, True):
        with pytest.raises(ValueError):
            run_web_server(port=bad_port, open_browser=False)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        run_web_server(port=0, host="0.0.0.0", open_browser=False)


def test_static_assets_are_100_percent_offline_and_secret_free(tmp_path: Path) -> None:
    expected_static_files = (
        "index.html",
        "styles.css",
        "api.js",
        "context_menu.js",
        "app.js",
        "views/free_chat.js",
        "views/queue_closeout.js",
        "views/settings_policy.js",
        "views/admin_workbench.js",
        "views/forensic_logs.js",
        "views/knowledge_window.js",
    )
    for rel_path in expected_static_files:
        assert (STATIC_DIR / rel_path).is_file(), f"Missing static asset: {rel_path}"

    assert (STATIC_DIR / "tiling.js").exists() is False
    assert (STATIC_DIR / "tiles.js").exists() is False
    assert (STATIC_DIR / ".gitkeep").exists() is False

    external_url_re = re.compile(r"(?:https?|wss?)://", re.IGNORECASE)
    storage_secret_re = re.compile(
        r"(?:localStorage|sessionStorage)\.setItem\([^)]*(?:token|secret|password|api_key|vault)",
        re.IGNORECASE,
    )
    inline_handler_re = re.compile(
        r"""(?:<[^>]*\bon(?:click|contextmenu|change|input|keydown)\s*=|\bon(?:click|contextmenu|change|input|keydown)=(?!=))""",
        re.IGNORECASE,
    )
    v1_tiling_re = re.compile(r"\b(?:tiling|tile_tree|split_pane)\b", re.IGNORECASE)

    w3c_ns_re = re.compile(
        r"https?://www\.w3\.org/(?:2000/svg|1999/xhtml|1999/xlink|2000/xmlns/?|1998/Math/MathML)",
        re.IGNORECASE,
    )
    js_block_comment_re = re.compile(r"/\*[\s\S]*?\*/")
    js_line_comment_re = re.compile(r"(^|[^\S\r\n])//[^\r\n]*", re.MULTILINE)
    vendor_network_re = re.compile(r"\b(?:fetch\s*\(|XMLHttpRequest|WebSocket)\b")

    combined_js = ""
    combined_css = ""
    index_html = ""
    vendor_dir = STATIC_DIR / "vendor"
    for file_path in sorted(STATIC_DIR.rglob("*")):
        if not file_path.is_file():
            continue
        text = file_path.read_text(encoding="utf-8")
        is_vendor = vendor_dir in file_path.parents
        if is_vendor:
            if file_path.name in {"VENDOR_MANIFEST.json", "THIRD_PARTY_LICENSES.md"}:
                assert not storage_secret_re.search(text), f"Secret stored in web storage in {file_path}"
                continue
            stripped = js_block_comment_re.sub(" ", text)
            stripped = js_line_comment_re.sub(" ", stripped)
            stripped = w3c_ns_re.sub("", stripped)
            assert not re.search(r"(?:https?|wss?)://[A-Za-z0-9]", stripped, re.IGNORECASE), (
                f"Non-W3C external URL found in vendor {file_path}"
            )
            assert not vendor_network_re.search(stripped), f"Runtime network call found in vendor {file_path}"
            assert not storage_secret_re.search(text), f"Secret stored in web storage in {file_path}"
            continue
        assert not external_url_re.search(text), f"External URL found in {file_path}"
        assert not storage_secret_re.search(text), f"Secret stored in web storage in {file_path}"
        assert not inline_handler_re.search(text), f"Inline event handler found in {file_path}"
        assert not v1_tiling_re.search(text), f"Legacy v1 tiling reference found in {file_path}"
        if file_path.suffix == ".js":
            combined_js += "\n" + text
        elif file_path.suffix == ".css":
            combined_css += "\n" + text
        elif file_path.name == "index.html":
            index_html = text

    # Required UX features, offline plumbing & v2.8 DOM/JS markers
    assert "blur(14px)" in combined_css
    assert "BroadcastChannel" in combined_js
    assert "soclens-workspace-sync" in combined_js
    assert "EventSource" in combined_js
    assert "/api/events/stream" in combined_js

    for dom_marker in (
        'id="sl-topbar"',
        'id="slMainNav"',
        'id="navMenuToggleBtn"',
        'id="navOrientationToggleBtn"',
        'id="navVerticalCloseBtn"',
        'id="killSwitchBtn"',
        'id="closeModalBackdrop"',
        'id="slConfirmBackdrop"',
        'id="wlCtxMenu"',
        'id="view-free-chat"',
        'id="view-queue-chat"',
        'id="view-settings"',
        'id="view-admin"',
        'id="view-logs"',
        'id="view-knowledge"',
        "Alt+1",
        "Alt+2",
        "Alt+3",
        "Alt+4",
        "Alt+5",
        "Alt+6",
    ):
        assert dom_marker in index_html, f"Missing v2.8 DOM marker: {dom_marker}"
    assert "tiling.js" not in index_html
    assert "tiles.js" not in index_html

    for js_marker in (
        "SOCLensAPI",
        "generateId",
        "SOCLensCtxMenu",
        "SOCLensViews",
        "SOCLensShell",
        "refreshCurrentView",
        "setNavLayout",
        "toggleVerticalNav",
        "escapeHtml",
        "ev.altKey",
        '"Escape"',
    ):
        assert js_marker in combined_js, f"Missing v2.8 JS marker: {js_marker}"

    assert 'id="topbarRefreshBtn"' in (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    assert ".topbar-refresh-btn" in combined_css
    assert not re.search(r"\bMath\.random\s*\(", combined_js), "Insecure Math.random() found in static JS"

    assert ".app-shell.nav-vertical" in combined_css

    for view_file in (
        "free_chat.js",
        "queue_closeout.js",
        "settings_policy.js",
        "admin_workbench.js",
        "forensic_logs.js",
        "knowledge_window.js",
    ):
        view_text = (STATIC_DIR / "views" / view_file).read_text(encoding="utf-8")
        assert "onRefresh:" in view_text, f"Missing onRefresh handler in {view_file}"

    for view_id in (
        "free-chat",
        "queue-chat",
        "settings",
        "admin",
        "logs",
        "knowledge",
    ):
        assert re.search(
            rf'Views\.register\(\s*["\']{re.escape(view_id)}["\']',
            combined_js,
        ), f"Missing Views.register({view_id!r})"

    # Static path traversal protection
    app = create_app(workspace_dir=tmp_path, bootstrap_token="static-tok")
    try:
        for bad_path in (
            "/static/../../settings.json",
            "/static/%2e%2e/app.py",
            "/static/..\\app.py",
        ):
            res = asyncio.run(_call_asgi(app, "GET", bad_path))
            assert res.status in (403, 404)
    finally:
        app.state.runtime.cleanup()


def test_run_web_server_empty_db_logs_startup_and_prints_url_without_token_in_debug_log(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    import threading
    import time

    from soclens.core_config.settings import clear_session_overrides, invalidate_settings_cache

    monkeypatch.setenv("SOCLENS_SETTINGS_FILE", str(tmp_path / "settings.json"))
    for key in (
        "RF_API_TOKEN",
        "SOCLENS_RF_TOKEN",
        "SPLUNK_HOST",
        "SPLUNK_TOKEN",
        "S1_CONSOLE_URL",
        "S1_API_TOKEN",
        "SOCLENS_DB_BACKEND",
        "SOCLENS_DB_DSN",
        "DATABASE_URL",
    ):
        monkeypatch.delenv(key, raising=False)
    clear_session_overrides()
    invalidate_settings_cache()

    monkeypatch.setattr(launcher_mod, "_find_edge_executable", lambda: None)
    monkeypatch.setattr(launcher_mod, "_find_chrome_executable", lambda: None)
    monkeypatch.setattr(launcher_mod.webbrowser, "open", lambda _url: False)

    ready_ev = threading.Event()
    ready_info: dict[str, Any] = {}
    caplog.set_level(logging.INFO, logger="soclens")

    def _on_ready(port: int, url: str, runtime: Any) -> None:
        ready_info["port"] = port
        ready_info["url"] = url
        ready_info["runtime"] = runtime
        runtime.wait_for_alert_preload(timeout=2.0)
        ready_ev.set()

    server_thread = threading.Thread(
        target=run_web_server,
        kwargs={
            "port": 0,
            "open_browser": True,
            "workspace_dir": tmp_path,
            "bootstrap_token": "empty-db-startup-tok-999",
            "on_ready": _on_ready,
        },
        daemon=True,
    )
    server_thread.start()
    try:
        assert ready_ev.wait(timeout=8.0)
        runtime = ready_info["runtime"]
        # Wait briefly for launcher thread to invoke launch_app_window and print fallback URL
        deadline = time.monotonic() + 2.0
        err_out = ""
        while time.monotonic() < deadline:
            err_out += capsys.readouterr().err
            if "Open SOCLens Web UI in your browser:" in err_out:
                break
            time.sleep(0.02)
        runtime.request_shutdown()
    finally:
        server_thread.join(timeout=5.0)

    err_out += capsys.readouterr().err
    assert f"http://127.0.0.1:{ready_info['port']}/#token=empty-db-startup-tok-999" in err_out

    log_messages = [rec.getMessage() for rec in caplog.records if rec.name.startswith("soclens")]
    joined_logs = "\n".join(log_messages)
    assert "Starting SOCLens Web UI" in joined_logs
    assert "Connecting to sqlite (soclens.db) database" in joined_logs
    assert "Initialized empty sqlite (soclens.db) database schema." in joined_logs
    assert "Local alert disk cache is empty." in joined_logs
    assert "Database alert cache is empty; checking 4 alert source(s) for startup preload..." in joined_logs
    assert f"SOCLens Web UI is listening at http://127.0.0.1:{ready_info['port']}" in joined_logs
    assert "Could not automatically launch a browser window" in joined_logs
    assert "Startup preload rf_alerts_24h skipped: integration credentials not configured." in joined_logs
    assert "SOCLens Web UI stopped." in joined_logs
    assert "empty-db-startup-tok-999" not in joined_logs

    debug_log_path = tmp_path / "logs" / "soclens_debug.log"
    assert debug_log_path.is_file()
    debug_text = debug_log_path.read_text(encoding="utf-8")
    assert "Initialized empty sqlite (soclens.db) database schema." in debug_text
    assert "empty-db-startup-tok-999" not in debug_text


def test_responsive_1080p_scaling_css_and_settings_mount_parity() -> None:
    """Issue #30 regression: collapsible dropdowns do not collapse in flex scroll, and User<->Admin settings sync."""
    import shutil
    import subprocess

    css_text = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    for expected in (
        ".settings-dropdown {",
        "flex: 0 0 auto;",
        ".settings-content-scroll > * {",
        "flex-shrink: 0;",
        ".admin-body.admin-body-settings",
        "@media (max-width: 1980px)",
        "@media (max-width: 1620px)",
        "@media (max-height: 820px)",
    ):
        assert expected in css_text, f"Missing responsive/scaling CSS rule: {expected}"

    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("Node.js not available for static JS state-sync verification")

    settings_js = STATIC_DIR / "views" / "settings_policy.js"
    harness = r"""
const fs = require("fs");
const vm = require("vm");
function makeEl(tag) {
  const listeners = {}, attrs = {}, classSet = new Set(), children = [], style = {};
  let _inner = "";
  const obj = {
    tagName: String(tag || "div").toUpperCase(), id: "", className: "", type: "", value: "", checked: false,
    disabled: false, selected: false, textContent: "",
    get innerHTML() { return _inner; }, set innerHTML(v) { _inner = String(v); if (v === "") children.length = 0; },
    title: "", style, dataset: {}, options: children, children,
    classList: {
      add: (c) => classSet.add(c),
      remove: (c) => classSet.delete(c),
      contains: (c) => classSet.has(c),
      toggle: (c, f) => (f === undefined ? (classSet.has(c) ? classSet.delete(c) : classSet.add(c)) : (f ? classSet.add(c) : classSet.delete(c))),
    },
    setAttribute: (k, v) => { attrs[k] = String(v); if (k === "id") obj.id = String(v); },
    getAttribute: (k) => attrs[k],
    appendChild: (ch) => { children.push(ch); return ch; },
    addEventListener: (ev, fn) => { (listeners[ev] = listeners[ev] || []).push(fn); },
    click: () => { for (const fn of (listeners.click || [])) fn({ preventDefault() {}, stopPropagation() {} }); },
    querySelector: (s) => findBy(obj, s),
    querySelectorAll: (s) => findAll(obj, s),
  };
  return obj;
}
function findAll(node, sel, acc = []) {
  if (!node || typeof node !== "object") return acc;
  if (sel.startsWith("#") && node.id === sel.slice(1)) acc.push(node);
  else if (sel.startsWith(".") && String(node.className || "").split(/\s+/).includes(sel.slice(1))) acc.push(node);
  for (const ch of (node.children || [])) findAll(ch, sel, acc);
  return acc;
}
function findBy(node, sel) { return findAll(node, sel)[0] || null; }
const root = makeEl("div");
const settingsView = makeEl("div"); settingsView.id = "view-settings"; root.appendChild(settingsView);
const adminBody = makeEl("div"); adminBody.id = "adminBodyContainer"; root.appendChild(adminBody);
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
    if (path.startsWith("/api/settings/health")) return { ok: true, services: [] };
    if (path === "/api/status") return { ok: true };
    if (path === "/api/settings" || path.startsWith("/api/settings?")) return {
      ok: true, active_profile: "default", profiles: ["default"], locked: false,
      categories: [{ id: "recorded_future", label: "Recorded Future" }, { id: "ai", label: "AI & LLM" }],
      settings: [], multi_instances: {},
    };
    if (path === "/api/user/profile") return { ok: true, analyst_id: "analyst_1", unlocked: true, profile: {}, slots: {}, expiring_alerts: [] };
    if (path === "/api/ai/policy") return { ok: true, policy: { disabled_tools: [] } };
    if (path === "/api/ai/models") return { ok: true, models: [], templates: [], provider_defaults: {} };
    return { ok: true };
  },
};
const shell = { escapeHtml: (s) => String(s ?? ""), showToast: () => {}, applyStatusPayload: () => {}, isKillSwitchActive: () => false, isDryRun: () => false, copyText: () => {}, confirmDouble: async () => true, switchView: () => {}, getState: () => ({ activeView: "settings", adminEnabled: true }), consumePendingPivot: () => null };
(async () => {
  vm.runInNewContext(fs.readFileSync(process.argv[1], "utf8"), sandbox);
  sandbox.SOCLensViews.settings.init(shell);
  sandbox.SOCLensViews.settings.onShow({});
  await new Promise((r) => setTimeout(r, 40));
  sandbox.SOCLensSettingsRenderer.mount(adminBody, { isAdminView: true, shellApi: shell });
  await new Promise((r) => setTimeout(r, 40));
  if (!adminBody.classList.contains("admin-body-settings")) throw new Error("Missing admin-body-settings class on Admin mount");
  if (settingsView.children.length !== 0) throw new Error("User view-settings should be cleared when mounted in Admin");
  const activeBtns = findAll(adminBody, ".s-cat-btn").filter((b) => String(b.className).includes("active"));
  if (activeBtns.length !== 1) throw new Error("Expected exactly 1 active admin category button, got " + activeBtns.length);
  sandbox.SOCLensViews.settings.onShow({});
  await new Promise((r) => setTimeout(r, 40));
  if (adminBody.classList.contains("admin-body-settings")) throw new Error("admin-body-settings should be removed when returning to User Settings");
  if (findAll(root, "#settingsContentScroll").length !== 1) throw new Error("Expected single #settingsContentScroll in DOM");
})().catch((e) => { console.error(e); process.exit(1); });
"""
    proc = subprocess.run([node_bin, "-e", harness, str(settings_js)], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"


def test_static_css_brace_balance_and_core_layout_selectors() -> None:
    """Verify styles.css and all modular CSS files have balanced braces and core layout selectors."""
    static_dir = Path(__file__).resolve().parent.parent / "soclens" / "web" / "static"
    css_files = [static_dir / "styles.css", *sorted((static_dir / "styles").glob("*.css"))]
    for css_file in css_files:
        text = css_file.read_text(encoding="utf-8")
        depth = 0
        for line_no, line in enumerate(text.splitlines(), 1):
            for ch in line:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    assert depth >= 0, f"{css_file.name}:{line_no} has unmatched closing brace"
        assert depth == 0, f"{css_file.name} has unclosed CSS brace(s): depth={depth}"

    main_css = (static_dir / "styles.css").read_text(encoding="utf-8")
    for required_sel in (
        ".app-shell",
        ".freeform-layout",
        ".workspace-split",
        ".pane-details",
        ".admin-shell",
        ".settings-shell",
    ):
        assert required_sel in main_css, f"styles.css is missing core layout selector {required_sel}"
