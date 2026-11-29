"""Tier 2 boundary and rejection E2E tests for Admin, Brand Logos, Sigma, and Splunk Bundle."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from tests.e2e_v28.conftest import V28ClientBundle
from tests.e2e_v28.mocks import MockRFHTTPServer

pytestmark = [pytest.mark.e2e, pytest.mark.tier2]

_MINIMAL_VALID_SIGMA_YAML = """\
title: Test Suspicious PowerShell Encoded Command
id: 11111111-2222-3333-4444-555555555555
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: '-EncodedCommand'
  condition: selection
level: medium
"""


class _Failing503Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        body = b"Service Unavailable"
        self.send_response(503)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


def _extract_removed_hashes(items: list[Any]) -> set[str]:
    out: set[str] = set()
    for item in items:
        if isinstance(item, str):
            val = item.strip().lower()
            out.add(val.removeprefix("hash:"))
        elif isinstance(item, dict):
            raw = str(item.get("name") or item.get("id") or "").strip().lower()
            if raw:
                out.add(raw.removeprefix("hash:"))
    return out


@pytest.mark.feature("F16")
def test_all_admin_endpoints_return_403_when_admin_disabled(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Every /api/admin/* endpoint rejects GET and POST with 403 when admin_enabled=False."""
    client = authed_v28_client.client
    headers = authed_v28_client.headers
    admin_paths = (
        "/api/admin/dashboard",
        "/api/admin/watchlists",
        "/api/admin/brand-logos",
        "/api/admin/sigma",
        "/api/admin/splunk-bundle",
        "/api/admin/es-detections",
    )

    for path in admin_paths:
        get_res = client.get(path)
        assert get_res.status_code == 403, f"GET {path} returned {get_res.status_code}"
        assert get_res.json()["ok"] is False

        post_res = client.post(path, json={"action": "probe"}, headers=headers)
        assert post_res.status_code == 403, f"POST {path} returned {post_res.status_code}"
        assert post_res.json()["ok"] is False


@pytest.mark.feature("F20")
def test_splunk_bundle_rejects_path_traversal_and_missing_double_confirm(
    authed_admin_client: V28ClientBundle,
) -> None:
    """POST /api/admin/splunk-bundle rejects path escapes outside workspace and unconfirmed builds."""
    client = authed_admin_client.client
    headers = authed_admin_client.headers

    for bad_conf_path in ("../outside.conf", "../../etc/passwd", "/tmp/evil.conf"):
        res = client.post(
            "/api/admin/splunk-bundle",
            json={"action": "validate", "conf_path": bad_conf_path, "dry_run": True},
            headers=headers,
        )
        assert res.status_code == 400, f"Expected 400 for conf_path={bad_conf_path!r}, got {res.status_code}"
        body = res.json()
        assert body["ok"] is False
        assert "workspace" in body["error"].lower()

    unconfirmed_build = client.post(
        "/api/admin/splunk-bundle",
        json={"action": "build", "double_confirmed": False},
        headers=headers,
    )
    assert unconfirmed_build.status_code == 400
    assert unconfirmed_build.json()["ok"] is False


@pytest.mark.feature("F18")
def test_sigma_convert_rejects_empty_invalid_yaml_non_sigma_and_unknown_pipeline(
    authed_admin_client: V28ClientBundle,
) -> None:
    """POST /api/admin/sigma rejects empty, malformed YAML, non-Sigma YAML, and unknown pipelines."""
    client = authed_admin_client.client
    headers = authed_admin_client.headers

    for bad_payload in (
        {"action": "convert", "rule": ""},
        {"action": "convert", "rule": "   \n  "},
        {"action": "convert", "rule": ":::\n\t[invalid"},
        {"action": "convert", "rule": "title: Not Sigma\nfoo: bar\n"},
        {"action": "convert", "rule": _MINIMAL_VALID_SIGMA_YAML, "pipeline": "nonexistent_pipeline"},
        {"action": "export", "rules": [], "double_confirmed": False},
        {"action": "unknown_sigma_op"},
    ):
        res = client.post("/api/admin/sigma", json=bad_payload, headers=headers)
        assert res.status_code == 400, f"Expected 400 for {bad_payload!r}, got {res.status_code}"
        assert res.json()["ok"] is False


@pytest.mark.feature("F19")
def test_brand_logos_rejects_malformed_overrides_json_and_invalid_sha256_lines(
    authed_admin_client: V28ClientBundle,
) -> None:
    """POST /api/admin/brand-logos rejects malformed overrides JSON and invalid SHA256 lines."""
    client = authed_admin_client.client
    headers = authed_admin_client.headers

    bad_override_payloads = (
        {"action": "save_overrides", "overrides": "{bad-json", "double_confirmed": True},
        {"action": "save_overrides", "overrides": '["not-an-object"]', "double_confirmed": True},
        {"action": "save_overrides", "overrides": 12345, "double_confirmed": True},
        {"action": "save_overrides", "content": "{bad-json", "double_confirmed": True},
    )
    for bad_payload in bad_override_payloads:
        res = client.post(
            "/api/admin/brand-logos",
            json=bad_payload,
            headers=headers,
        )
        assert res.status_code == 400, f"Expected 400 for {bad_payload!r}, got {res.status_code}"
        body = res.json()
        assert body["ok"] is False
        assert body.get("action") != "validate"
        err_low = str(body.get("error") or "").lower()
        assert "double confirmation" not in err_low, f"Confirmation gate masked validation: {body!r}"
        assert any(tok in err_low for tok in ("json", "object", "override")), (
            f"Unexpected error for save_overrides: {body!r}"
        )

    for bad_ignored in ("not-a-valid-sha256\n", "deadbeef\n# comment\n", "z" * 64):
        res = client.post(
            "/api/admin/brand-logos",
            json={"action": "save_ignored_hashes", "content": bad_ignored, "double_confirmed": True},
            headers=headers,
        )
        assert res.status_code == 400, f"Expected 400 for content={bad_ignored!r}, got {res.status_code}"
        body = res.json()
        assert body["ok"] is False
        assert body.get("action") != "validate"
        err_low = str(body.get("error") or "").lower()
        assert "double confirmation" not in err_low, f"Confirmation gate masked validation: {body!r}"
        assert any(tok in err_low for tok in ("hash", "sha", "invalid", "hex")), (
            f"Unexpected error for save_ignored_hashes: {body!r}"
        )

    unconfirmed_sync = client.post(
        "/api/admin/brand-logos",
        json={
            "action": "sync",
            "list_id": "report:wl-brand-1",
            "domains": ["example.test"],
            "double_confirmed": False,
        },
        headers=headers,
    )
    assert unconfirmed_sync.status_code == 400
    assert unconfirmed_sync.json()["ok"] is False


@pytest.mark.feature("F19")
def test_brand_logos_3_strike_empty_scrape_grace_boundary(
    authed_admin_client: V28ClientBundle,
    v28_workspace: Path,
    mock_rf_http: MockRFHTTPServer,
) -> None:
    """3-strike grace protects stale automated hashes on strikes 1-2 and removes on strike 3."""
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Failing503Handler)
    port = int(httpd.server_address[1])
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()

    failing_domain = f"127.0.0.1:{port}"
    stale_hash = "b" * 64
    mock_rf_http.state["lists"]["report:wl-brand-1"]["entities"][f"hash:{stale_hash}"] = {
        "entity": {"id": f"hash:{stale_hash}", "name": stale_hash, "type": "Hash"},
        "context": {
            "source": "automated-watchlist-manager",
            "domain": failing_domain,
            "domains": [failing_domain],
            "annotation": f"Automated sync: Brand image for {failing_domain}",
        },
        "added": "2026-11-28T00:00:00Z",
        "status": "ready",
    }

    state_path = v28_workspace / "brand_sync_state.json"

    def _write_state(consecutive_failures: int) -> None:
        state_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "list_id": "report:wl-brand-1",
                    "updated_at": "2026-11-28T00:00:00Z",
                    "runs_completed": max(1, consecutive_failures),
                    "domains": {
                        failing_domain: {
                            "last_attempt": "2026-11-28T00:00:00Z",
                            "last_success": "2026-11-27T00:00:00Z",
                            "consecutive_failures": consecutive_failures,
                            "hashes": [stale_hash],
                            "last_error": "HTTP 503" if consecutive_failures > 0 else None,
                        }
                    },
                }
            ),
            encoding="utf-8",
        )

    client = authed_admin_client.client
    headers = authed_admin_client.headers
    try:
        # Strike 1 (prev=0 -> next=1 < 3): grace-protected, NOT removed
        _write_state(0)
        p1 = client.post(
            "/api/admin/brand-logos",
            json={
                "action": "preview_delta",
                "list_id": "report:wl-brand-1",
                "domains": [failing_domain],
                "dry_run": True,
            },
            headers=headers,
        )
        assert p1.status_code == 200
        b1 = p1.json()
        assert b1["ok"] is True
        assert "hashes_to_remove" in b1 or "to_remove" in b1
        removed_1 = _extract_removed_hashes(b1.get("hashes_to_remove", b1.get("to_remove", [])))
        assert stale_hash not in removed_1

        # Strike 2 (prev=1 -> next=2 < 3): state reports FAILING (1/3), still grace-protected
        _write_state(1)
        g2 = client.get("/api/admin/brand-logos")
        assert g2.status_code == 200
        g2_text = g2.text
        assert "FAILING (1/3)" in g2_text
        p2 = client.post(
            "/api/admin/brand-logos",
            json={
                "action": "preview_delta",
                "list_id": "report:wl-brand-1",
                "domains": [failing_domain],
                "dry_run": True,
            },
            headers=headers,
        )
        assert p2.status_code == 200
        b2 = p2.json()
        assert b2["ok"] is True
        removed_2 = _extract_removed_hashes(b2.get("hashes_to_remove", b2.get("to_remove", [])))
        assert stale_hash not in removed_2

        # Strike 3 (prev=2 -> next=3 >= 3): grace exhausted -> stale hash marked for removal
        _write_state(2)
        p3 = client.post(
            "/api/admin/brand-logos",
            json={
                "action": "preview_delta",
                "list_id": "report:wl-brand-1",
                "domains": [failing_domain],
                "dry_run": True,
            },
            headers=headers,
        )
        assert p3.status_code == 200
        b3 = p3.json()
        assert b3["ok"] is True
        removed_3 = _extract_removed_hashes(b3.get("hashes_to_remove", b3.get("to_remove", [])))
        assert stale_hash in removed_3

        # After 3 recorded failures, GET /api/admin/brand-logos reports GRACE EXCEEDED
        _write_state(3)
        g3 = client.get("/api/admin/brand-logos")
        assert g3.status_code == 200
        assert "GRACE EXCEEDED" in g3.text
    finally:
        httpd.shutdown()
        srv_thread.join(timeout=2.0)
        httpd.server_close()


@pytest.mark.feature("F16")
def test_admin_dashboard_rejects_unknown_action_and_invalid_json(
    authed_admin_client: V28ClientBundle,
) -> None:
    """POST /api/admin/dashboard rejects unknown actions, unconfirmed SSL toggle, and bad JSON."""
    client = authed_admin_client.client
    headers = authed_admin_client.headers

    unk = client.post(
        "/api/admin/dashboard",
        json={"action": "unknown_maintenance_op"},
        headers=headers,
    )
    assert unk.status_code == 400
    assert unk.json()["ok"] is False

    ssl_no_confirm = client.post(
        "/api/admin/dashboard",
        json={"action": "toggle_ssl", "insecure": True, "double_confirmed": False},
        headers=headers,
    )
    assert ssl_no_confirm.status_code == 400
    assert ssl_no_confirm.json()["ok"] is False

    bad_json = client.post(
        "/api/admin/dashboard",
        data="{bad-json",
        headers={**headers, "Content-Type": "application/json"},
    )
    assert bad_json.status_code == 400
    assert bad_json.json()["ok"] is False
