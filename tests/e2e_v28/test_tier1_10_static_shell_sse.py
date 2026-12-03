"""Tier 1 E2E tests for Area 10: Static Shell, Offline Invariants, Layouts & SSE Bus."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from tests.e2e_v28.conftest import V28ClientBundle
from tests.e2e_v28.mocks import parse_sse_events

pytestmark = [pytest.mark.e2e, pytest.mark.tier1]

_STATIC_DIR = Path(__file__).resolve().parent.parent.parent / "soclens" / "web" / "static"
_EXTERNAL_URL_RE = re.compile(r"(?:https?|wss?)://", re.IGNORECASE)
_STORAGE_SECRET_RE = re.compile(
    r"(?:localStorage|sessionStorage)\.setItem\([^)]*(?:token|secret|password|api_key|vault)",
    re.IGNORECASE,
)


@pytest.mark.feature("F2", "F24")
def test_index_html_shell_topbar_views_and_modals(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Verify GET / serves the v2.8 shell with topbar, 6 views, modals, and v2.8 scripts."""
    resp = authed_v28_client.client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers.get("content-type", "")
    assert resp.headers.get("cache-control") == "no-store"

    html = resp.text
    view_loader_js = (
        Path(__file__).resolve().parents[2]
        / "soclens"
        / "web"
        / "static"
        / "shell"
        / "view_loader.js"
    ).read_text(encoding="utf-8")
    for marker in (
        'id="sl-topbar"',
        'id="killSwitchBtn"',
        'id="view-free-chat"',
        'id="view-queue-chat"',
        'id="view-settings"',
        'id="view-admin"',
        'id="view-logs"',
        'id="view-knowledge"',
        'id="closeModalBackdrop"',
        'id="slConfirmBackdrop"',
        'id="wlCtxMenu"',
        'src="/static/api.js"',
        'src="/static/context_menu.js"',
        'src="/static/app.js"',
    ):
        assert marker in html
    for view_script in (
        "/static/views/free_chat.js",
        "/static/views/queue_closeout.js",
        "/static/views/settings_policy.js",
        "/static/views/admin_workbench.js",
        "/static/views/forensic_logs.js",
        "/static/views/knowledge_window.js",
    ):
        assert view_script in html or view_script in view_loader_js

    topbar_right_match = re.search(
        r'<div\s+class="topbar-right"[^>]*>(.*?)</div>\s*</header>',
        html,
        flags=re.DOTALL,
    )
    assert topbar_right_match is not None
    assert "killSwitchBtn" in topbar_right_match.group(1)

    assert "tiling.js" not in html
    assert "tiles.js" not in html


@pytest.mark.feature("F25")
def test_static_assets_offline_zero_external_urls_and_blur14(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Verify all static assets are served offline with zero external URLs or storage secrets."""
    assert not (_STATIC_DIR / "tiling.js").exists()
    assert not (_STATIC_DIR / "tiles.js").exists()
    assert authed_v28_client.client.get("/static/tiling.js").status_code == 404

    files = sorted(p for p in _STATIC_DIR.rglob("*") if p.is_file())
    assert files
    contents: dict[str, str] = {}
    for file_path in files:
        rel = file_path.relative_to(_STATIC_DIR).as_posix()
        resp = authed_v28_client.client.get(f"/static/{rel}")
        assert resp.status_code == 200
        ctype = resp.headers.get("content-type", "")
        if file_path.suffix == ".css":
            assert "text/css" in ctype
        elif file_path.suffix == ".js":
            assert "javascript" in ctype
        text = resp.text
        if not rel.startswith("vendor/"):
            assert not _EXTERNAL_URL_RE.search(text), f"External URL found in {rel}"
        assert not _STORAGE_SECRET_RE.search(text), f"Web storage secret found in {rel}"
        contents[rel] = text

    assert "blur(14px)" in contents["styles.css"]
    assert 'BroadcastChannel("soclens-workspace-sync")' in contents["api.js"]
    assert "EventSource" in contents["api.js"]
    assert "SOCLensAPI" in contents["api.js"]
    assert "SOCLensCtxMenu" in contents["context_menu.js"]


@pytest.mark.feature("F25")
def test_all_static_js_pass_node_syntax_check() -> None:
    """Verify all 9 v2.8 JS files under soclens/web/static/ pass `node --check`."""
    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required for static JS syntax checks"

    js_files = sorted(_STATIC_DIR.rglob("*.js"))
    assert len(js_files) >= 10
    for js_file in js_files:
        proc = subprocess.run(
            [node_bin, "--check", str(js_file)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"node --check failed for {js_file}: {proc.stderr}"
        assert proc.stderr == ""


@pytest.mark.feature("F2")
def test_api_status_and_sse_events_stream_bus(
    authed_v28_client: V28ClientBundle,
    authed_admin_client: V28ClientBundle,
) -> None:
    """Verify /api/status flags and /api/events/stream?once=1 SSE frame format."""
    std_status = authed_v28_client.client.get("/api/status")
    assert std_status.status_code == 200
    std_body = std_status.json()
    assert std_body["admin_enabled"] is False
    assert std_body["dry_run"] is False
    assert std_body["storage_ok"] is True
    assert std_body["ai_kill_switch_active"] is False
    assert std_body["web_layout_profile"].endswith("::web")

    adm_status = authed_admin_client.client.get("/api/status")
    assert adm_status.status_code == 200
    assert adm_status.json()["admin_enabled"] is True

    with authed_v28_client.client.stream("GET", "/api/events/stream?once=1") as stream_resp:
        assert stream_resp.status_code == 200
        assert "text/event-stream" in stream_resp.headers.get("content-type", "")
        raw_sse = stream_resp.read().decode("utf-8")

    events = parse_sse_events(raw_sse)
    assert len(events) >= 1
    assert events[0]["event"] == "status"
    assert events[0]["json"]["web_layout_profile"] == std_body["web_layout_profile"]


@pytest.mark.feature("F2")
def test_workspace_layout_web_isolation_from_default(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Verify Web UI workspace layout uses ::web profile and never overwrites default layout."""
    authed_v28_client.runtime.storage.save_workspace_layout(
        mode="tabbed",
        state={"default": True},
    )

    post_resp = authed_v28_client.client.post(
        "/api/workspace/layout",
        json={"mode": "tiling", "state": {"activeView": "queue-chat"}},
        headers=authed_v28_client.headers,
    )
    assert post_resp.status_code == 200
    assert post_resp.json()["profile_name"].endswith("::web")

    get_resp = authed_v28_client.client.get("/api/workspace/layout")
    assert get_resp.status_code == 200
    get_body = get_resp.json()
    assert get_body["mode"] == "tiling"
    assert get_body["state"] == {"activeView": "queue-chat"}

    default_layout = authed_v28_client.runtime.storage.load_workspace_layout()
    assert default_layout["mode"] == "tabbed"
    assert default_layout["state"] == {"default": True}


@pytest.mark.feature("F25", "F2")
def test_static_path_traversal_and_auth_gates(
    authed_v28_client: V28ClientBundle,
    make_v28_client: Any,
) -> None:
    """Verify static traversal blocks and 401 auth gates for protected API routes."""
    for bad_path in (
        "/static/../../settings.json",
        "/static/%2e%2e/app.py",
        "/static/..%5capp.py",
    ):
        resp = authed_v28_client.client.get(bad_path)
        assert resp.status_code in (403, 404)

    unauthed, _app, _tok = make_v28_client()
    assert unauthed.get("/api/status").status_code == 401
    assert unauthed.get("/api/events/stream?once=1").status_code == 401
    assert unauthed.get("/api/workspace/layout").status_code == 401
    assert unauthed.get("/").status_code == 200
    assert unauthed.get("/static/app.js").status_code == 200
