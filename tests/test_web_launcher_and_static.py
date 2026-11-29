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

    combined_js = ""
    combined_css = ""
    index_html = ""
    for file_path in sorted(STATIC_DIR.rglob("*")):
        if not file_path.is_file():
            continue
        text = file_path.read_text(encoding="utf-8")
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

    from soclens.settings import clear_session_overrides, invalidate_settings_cache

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
