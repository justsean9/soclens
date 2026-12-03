"""Tier 2 static offline, topbar DOM, JS syntax, and path-traversal invariant tests."""

from __future__ import annotations

import re
import subprocess
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest

from tests.e2e_v28.conftest import V28ClientBundle

pytestmark = [pytest.mark.e2e, pytest.mark.tier2]

STATIC_DIR = Path(__file__).resolve().parent.parent.parent / "soclens" / "web" / "static"

_EXTERNAL_URL_RE = re.compile(r"(?:https?|wss?)://", re.IGNORECASE)
_STORAGE_SECRET_RE = re.compile(
    r"(?:localStorage|sessionStorage)\.setItem\([^)]*(?:token|secret|password|api_key|vault)",
    re.IGNORECASE,
)


_VOID_HTML_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)


class _TopbarRightParser(HTMLParser):
    """Extract ``#killSwitchBtn`` and any sibling elements inside ``.topbar-right``."""

    def __init__(self) -> None:
        super().__init__()
        self._topbar_depth = 0
        self._kill_switch_depth = 0
        self.in_topbar_right = False
        self.kill_switch_buttons: list[dict[str, Any]] = []
        self.extra_elements: list[dict[str, Any]] = []
        self.topbar_right_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_low = tag.lower()
        is_void = tag_low in _VOID_HTML_TAGS
        attr_map = {k: (v or "") for k, v in attrs}
        classes = set(attr_map.get("class", "").split())

        if not self.in_topbar_right and "topbar-right" in classes:
            self.in_topbar_right = True
            self.topbar_right_count += 1
            self._topbar_depth = 1
            self._kill_switch_depth = 0
            return

        if not self.in_topbar_right:
            return

        if not is_void:
            self._topbar_depth += 1

        if self._kill_switch_depth > 0:
            if not is_void:
                self._kill_switch_depth += 1
            return

        elem = {
            "tag": tag_low,
            "id": attr_map.get("id", ""),
            "class": attr_map.get("class", ""),
            "text": "",
        }
        if tag_low == "button" and elem["id"] == "killSwitchBtn":
            self.kill_switch_buttons.append(elem)
            if not is_void:
                self._kill_switch_depth = 1
        else:
            self.extra_elements.append(elem)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in _VOID_HTML_TAGS:
            return
        if self.in_topbar_right:
            if self._kill_switch_depth > 0:
                self._kill_switch_depth -= 1
            self._topbar_depth -= 1
            if self._topbar_depth <= 0:
                self.in_topbar_right = False
                self._topbar_depth = 0
                self._kill_switch_depth = 0

    def handle_data(self, data: str) -> None:
        stripped = data.strip()
        if not self.in_topbar_right or not stripped:
            return
        if self._kill_switch_depth > 0 and self.kill_switch_buttons:
            self.kill_switch_buttons[-1]["text"] += stripped
        elif self.extra_elements:
            self.extra_elements[-1]["text"] += stripped


@pytest.mark.feature("F25")
def test_static_assets_contain_zero_external_urls() -> None:
    """Every file under soclens/web/static/ contains zero literal http(s):// or ws(s):// URLs."""
    files = sorted(p for p in STATIC_DIR.rglob("*") if p.is_file())
    assert files, f"No static files found under {STATIC_DIR}"

    for file_path in files:
        if "vendor" in file_path.relative_to(STATIC_DIR).parts:
            continue
        text = file_path.read_text(encoding="utf-8")
        match = _EXTERNAL_URL_RE.search(text)
        assert match is None, f"External URL {match.group(0)!r} found in {file_path}"


@pytest.mark.feature("F25")
def test_static_assets_never_write_tokens_or_secrets_to_web_storage() -> None:
    """Every file under soclens/web/static/ avoids localStorage/sessionStorage secret writes."""
    files = sorted(p for p in STATIC_DIR.rglob("*") if p.is_file())
    assert files

    for file_path in files:
        if "vendor" in file_path.relative_to(STATIC_DIR).parts:
            continue
        text = file_path.read_text(encoding="utf-8")
        assert not _STORAGE_SECRET_RE.search(text), f"Secret stored in web storage in {file_path}"
        if file_path.name not in ("app.js", "models_and_normalizers.js", "triage_chat_dock.js"):
            assert "localStorage.setItem" not in text, f"Unexpected localStorage.setItem in {file_path}"
            assert "sessionStorage.setItem" not in text, f"Unexpected sessionStorage.setItem in {file_path}"


@pytest.mark.feature("F2")
@pytest.mark.feature("F24")
@pytest.mark.feature("F25")
def test_v28_static_layout_removes_v1_tiling_and_preserves_css_and_api_plumbing() -> None:
    """Verify v1 tiling assets & soc_cases are absent while blur(14px), BroadcastChannel, EventSource remain."""
    assert not (STATIC_DIR / "tiling.js").exists()
    assert not (STATIC_DIR / "tiles.js").exists()

    for file_path in sorted(p for p in STATIC_DIR.rglob("*") if p.is_file()):
        assert "tiling.js" not in file_path.name
        assert "tiles.js" not in file_path.name
        text = file_path.read_text(encoding="utf-8")
        assert "soc_cases" not in text, f"Deprecated v1 soc_cases reference found in {file_path}"

    styles_css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    assert "blur(14px)" in styles_css

    api_js = (STATIC_DIR / "api.js").read_text(encoding="utf-8")
    assert "BroadcastChannel" in api_js
    assert "EventSource" in api_js

    context_js = (STATIC_DIR / "context_menu.js").read_text(encoding="utf-8")
    assert "contextmenu" in context_js
    assert "escapeHtml" in context_js

    app_js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    assert "Escape" in app_js


@pytest.mark.feature("F2")
def test_topbar_right_contains_only_kill_switch_button() -> None:
    """index.html .topbar-right contains ONLY #killSwitchBtn (no profile/lock/tiling pills)."""
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    parser = _TopbarRightParser()
    parser.feed(index_html)
    parser.close()

    assert parser.topbar_right_count == 1
    assert len(parser.kill_switch_buttons) == 1, (
        f"Expected exactly 1 #killSwitchBtn in .topbar-right, got {parser.kill_switch_buttons!r}"
    )
    allowed_topbar_prefixes = (
        "topbarActiveAi",
        "topbarUserKey",
        "topbarAnalyst",
        "analystPop",
        "topbarClock",
        "topbarTz",
        "tzPop",
        "topbarCmdPaletteBtn",
        "topbarShortcutsBtn",
        "topbarRefresh",
    )
    unexpected_right = [
        el
        for el in parser.extra_elements
        if el.get("id") and not any(str(el["id"]).startswith(p) for p in allowed_topbar_prefixes)
    ]
    assert not unexpected_right, (
        f"Expected no unapproved controls outside #killSwitchBtn in .topbar-right, got {unexpected_right!r}"
    )
    only_btn = parser.kill_switch_buttons[0]
    assert only_btn["tag"] == "button"
    assert only_btn["id"] == "killSwitchBtn"


@pytest.mark.feature("F25")
def test_static_endpoint_rejects_path_traversal_vectors(
    authed_v28_client: V28ClientBundle,
) -> None:
    """GET /static/* rejects directory traversal and backslash escape paths with 403/404."""
    client = authed_v28_client.client

    for bad_path in (
        "/static/..",
        "/static/%2e%2e/app.py",
        "/static/..\\app.py",
        "/static/../../settings.json",
    ):
        res = client.get(bad_path)
        assert res.status_code in (403, 404), f"GET {bad_path} returned {res.status_code}"


@pytest.mark.feature("F25")
def test_all_static_js_files_pass_node_syntax_check() -> None:
    """Every .js file under soclens/web/static/ passes `node --check` cleanly."""
    js_files = sorted(STATIC_DIR.rglob("*.js"))
    assert len(js_files) >= 9, f"Expected >= 9 JS modules in v2.8 static dir, got {len(js_files)}"

    for js_file in js_files:
        proc = subprocess.run(
            ["node", "--check", str(js_file)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"node --check failed for {js_file}: {proc.stderr}"
