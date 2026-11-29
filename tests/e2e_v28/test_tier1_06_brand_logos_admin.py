"""Tier 1 E2E tests for Area 6: Brand Logo Sync, Admin Diagnostics, Sigma, and Bundle."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tests.e2e_v28.conftest import V28ClientBundle

pytestmark = [pytest.mark.e2e, pytest.mark.tier1]

_SIGMA_POWERSHELL_YAML = """\
title: Test Encoded PowerShell Execution
id: 11111111-2222-3333-4444-555555555555
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains: '-enc'
  condition: selection
level: high
"""


@pytest.mark.feature("F16")
def test_admin_dashboard_diagnostics_and_maintenance(
    authed_admin_client: V28ClientBundle,
    authed_v28_client: V28ClientBundle,
) -> None:
    """Verify --admin gate, diagnostics payload, and POST maintenance actions."""
    denied = authed_v28_client.client.get("/api/admin/dashboard")
    assert denied.status_code == 403

    dash = authed_admin_client.client.get("/api/admin/dashboard")
    assert dash.status_code == 200
    body = dash.json()
    assert body["ok"] is True
    diag = body["diagnostics"]
    assert diag["storage_dialect"] == "sqlite"
    assert diag["rf_configured"] is True
    assert diag["splunk_configured"] is True
    assert diag["sentinelone_configured"] is True

    authed_admin_client.runtime.alert_cache.put("rf_alerts_24h", [{"id": "a1", "title": "Seed"}])
    assert authed_admin_client.runtime.alert_cache.get("rf_alerts_24h") is not None

    prune_resp = authed_admin_client.client.post(
        "/api/admin/dashboard",
        json={"action": "prune_expired"},
        headers=authed_admin_client.headers,
    )
    assert prune_resp.status_code == 200
    assert prune_resp.json()["ok"] is True

    clear_resp = authed_admin_client.client.post(
        "/api/admin/dashboard",
        json={"action": "clear_cache"},
        headers=authed_admin_client.headers,
    )
    assert clear_resp.status_code == 200
    assert clear_resp.json()["ok"] is True
    assert authed_admin_client.runtime.alert_cache.get("rf_alerts_24h") is None

    dry_resp = authed_admin_client.client.post(
        "/api/admin/dashboard",
        json={"action": "set_dry_run", "dry_run": True},
        headers=authed_admin_client.headers,
    )
    assert dry_resp.status_code == 200
    assert dry_resp.json()["ok"] is True

    status_resp = authed_admin_client.client.get("/api/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["dry_run"] is True


@pytest.mark.feature("F19")
def test_brand_logos_get_state_and_s1_s8_discovered_images_audit(
    authed_admin_client: V28ClientBundle,
    v28_workspace: Path,
) -> None:
    """Verify GET /api/admin/brand-logos loads state, S1-S8 audit candidates, and grace counts."""
    hash_a = "1" * 64
    state_payload = {
        "version": 1,
        "list_id": "report:wl-brand-1",
        "updated_at": "2026-11-28T05:00:00Z",
        "runs_completed": 3,
        "domains": {
            "bank-a.example.test": {
                "hashes": [hash_a],
                "consecutive_failures": 0,
                "last_attempt": "2026-11-28T05:00:00Z",
                "last_success": "2026-11-28T05:00:00Z",
                "last_error": None,
            },
            "bank-b.example.test": {
                "hashes": [],
                "consecutive_failures": 2,
                "last_attempt": "2026-11-28T05:00:00Z",
                "last_success": None,
                "last_error": "Bot wall challenge",
            },
        },
    }
    (v28_workspace / "brand_sync_state.json").write_text(
        json.dumps(state_payload),
        encoding="utf-8",
    )

    discovered_payload = [
        {
            "domain": "bank-a.example.test",
            "url": "https://bank-a.example.test/logo.png",
            "source": "S1 schema.org JSON-LD logo",
            "status": "included",
            "sha256": hash_a,
        },
        {
            "domain": "bank-a.example.test",
            "url": "https://bank-a.example.test/fdic-badge.png",
            "source": "S5 img logo candidate",
            "status": "excluded",
            "exclusion_reason": "Regulatory/FDIC badge",
        },
    ]
    (v28_workspace / "discovered_images.json").write_text(
        json.dumps(discovered_payload),
        encoding="utf-8",
    )
    logos_cache_dir = v28_workspace / ".soclens_cache" / "logos"
    logos_cache_dir.mkdir(parents=True, exist_ok=True)
    (logos_cache_dir / "discovered_images.json").write_text(
        json.dumps(discovered_payload),
        encoding="utf-8",
    )

    resp = authed_admin_client.client.get("/api/admin/brand-logos")
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert "bank-a.example.test" in body["state"]["domains"]
    assert "bank-b.example.test" in body["state"]["domains"]
    assert body["issues"]["failing_grace_count"] >= 1
    assert body["continuous_watch_running"] is False

    serialized = resp.text
    assert "S1 schema.org JSON-LD logo" in serialized
    assert "Regulatory/FDIC badge" in serialized


@pytest.mark.feature("F19")
def test_brand_logos_preview_delta_and_scoped_sync_wire(
    authed_admin_client: V28ClientBundle,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify preview_delta makes zero RF writes and sync_scoped only adds scoped domain hashes."""
    new_sha = "b" * 64

    def _fake_hasher(
        domain: str,
        idx: int = 1,
        total: int = 1,
        *,
        ignored_hashes: Any = None,
        config: Any = None,
    ) -> tuple[list[dict[str, str]], int, str | None, list[str], list[dict[str, Any]]]:
        return (
            [
                {
                    "md5": "b" * 32,
                    "sha1": "b" * 40,
                    "sha256": new_sha,
                    "image_url": f"https://{domain}/brand.png",
                }
            ],
            1,
            None,
            [],
            [
                {
                    "domain": domain,
                    "url": f"https://{domain}/brand.png",
                    "source": "S1 schema.org JSON-LD logo",
                    "status": "included",
                    "sha256": new_sha,
                }
            ],
        )

    monkeypatch.setattr("soclens.logos.brand_sync.get_domain_image_hash", _fake_hasher)

    preview_resp = authed_admin_client.client.post(
        "/api/admin/brand-logos",
        json={
            "action": "preview_delta",
            "list_id": "report:wl-brand-1",
            "domains": ["scoped.example.test"],
        },
        headers=authed_admin_client.headers,
    )
    assert preview_resp.status_code == 200
    preview_body = preview_resp.json()
    assert preview_body["ok"] is True
    assert new_sha in preview_body["hashes_to_add"]
    assert (
        authed_admin_client.mocks["rf"].requests_for(
            "/list/report:wl-brand-1/entity/add", method="POST"
        )
        == []
    )

    sync_resp = authed_admin_client.client.post(
        "/api/admin/brand-logos",
        json={
            "action": "sync_scoped",
            "list_id": "report:wl-brand-1",
            "scoped_domains": ["scoped.example.test"],
            "double_confirmed": True,
        },
        headers=authed_admin_client.headers,
    )
    assert sync_resp.status_code == 200
    assert sync_resp.json()["ok"] is True

    add_reqs = authed_admin_client.mocks["rf"].requests_for(
        "/list/report:wl-brand-1/entity/add",
        method="POST",
    )
    assert add_reqs
    assert any(
        isinstance(req.get("json"), dict)
        and req["json"].get("entity", {}).get("name") == new_sha
        and req["json"].get("entity", {}).get("type") == "Hash"
        for req in add_reqs
    )
    remove_reqs = authed_admin_client.mocks["rf"].requests_for(
        "/list/report:wl-brand-1/entity/remove",
        method="POST",
    )
    assert remove_reqs == []


@pytest.mark.feature("F19")
def test_brand_logos_overrides_ignored_hashes_and_watch_sse(
    authed_admin_client: V28ClientBundle,
    v28_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify save_overrides, save_ignored_hashes, and watch_start/watch_stop lifecycle."""
    pinned_hash = "c" * 64
    ignored_hash = "d" * 64

    ov_resp = authed_admin_client.client.post(
        "/api/admin/brand-logos",
        json={
            "action": "save_overrides",
            "overrides": {"bank.example.test": {"pinned_sha256": pinned_hash}},
            "double_confirmed": True,
        },
        headers=authed_admin_client.headers,
    )
    assert ov_resp.status_code == 200
    assert ov_resp.json()["ok"] is True
    ov_candidates = [
        v28_workspace / "logo_overrides.json",
        v28_workspace / ".soclens_cache" / "logos" / "logo_overrides.json",
    ]
    assert any(p.is_file() and pinned_hash in p.read_text(encoding="utf-8") for p in ov_candidates)

    ign_resp = authed_admin_client.client.post(
        "/api/admin/brand-logos",
        json={
            "action": "save_ignored_hashes",
            "hashes": ["# shared CDN", ignored_hash],
            "double_confirmed": True,
        },
        headers=authed_admin_client.headers,
    )
    assert ign_resp.status_code == 200
    assert ign_resp.json()["ok"] is True
    ign_candidates = [
        v28_workspace / "ignored_hashes.txt",
        v28_workspace / ".soclens_cache" / "logos" / "ignored_hashes.txt",
    ]
    assert any(p.is_file() and ignored_hash in p.read_text(encoding="utf-8") for p in ign_candidates)

    persisted_resp = authed_admin_client.client.get("/api/admin/brand-logos")
    assert persisted_resp.status_code == 200
    persisted_body = persisted_resp.json()
    assert persisted_body["ok"] is True
    assert persisted_body["overrides"]["bank.example.test"]["pinned_sha256"] == pinned_hash
    assert ignored_hash in persisted_body["ignored_hashes_text"]
    assert persisted_body["ignored_hashes_count"] >= 1

    def _fake_hasher(
        domain: str,
        idx: int = 1,
        total: int = 1,
        *,
        ignored_hashes: Any = None,
        config: Any = None,
    ) -> tuple[list[dict[str, str]], int, str | None, list[str], list[dict[str, Any]]]:
        return (
            [
                {
                    "md5": "e" * 32,
                    "sha1": "e" * 40,
                    "sha256": "e" * 64,
                    "image_url": f"https://{domain}/logo.png",
                }
            ],
            1,
            None,
            [],
            [],
        )

    monkeypatch.setattr("soclens.logos.brand_sync.get_domain_image_hash", _fake_hasher)

    start_resp = authed_admin_client.client.post(
        "/api/admin/brand-logos",
        json={
            "action": "watch_start",
            "list_id": "report:wl-brand-1",
            "domains": ["bank.example.test"],
            "interval_seconds": 0.1,
            "double_confirmed": True,
        },
        headers=authed_admin_client.headers,
    )
    try:
        assert start_resp.status_code == 200
        assert start_resp.json()["ok"] is True
        state_running = authed_admin_client.client.get("/api/admin/brand-logos")
        assert state_running.status_code == 200
        assert state_running.json()["continuous_watch_running"] is True
    finally:
        stop_resp = authed_admin_client.client.post(
            "/api/admin/brand-logos",
            json={"action": "watch_stop"},
            headers=authed_admin_client.headers,
        )
    assert stop_resp.status_code == 200
    assert stop_resp.json()["ok"] is True
    state_stopped = authed_admin_client.client.get("/api/admin/brand-logos")
    assert state_stopped.status_code == 200
    assert state_stopped.json()["continuous_watch_running"] is False


@pytest.mark.feature("F18")
def test_admin_sigma_list_convert_and_export_splunk_conf(
    authed_admin_client: V28ClientBundle,
    v28_workspace: Path,
) -> None:
    """Verify GET /api/admin/sigma, convert action, and double-confirmed Splunk conf export."""
    list_resp = authed_admin_client.client.get("/api/admin/sigma?refresh=1")
    assert list_resp.status_code == 200
    list_body = list_resp.json()
    assert list_body["ok"] is True
    assert isinstance(list_body["rules"], list)
    assert "splunk_windows" in list_body["pipelines"]

    conv_resp = authed_admin_client.client.post(
        "/api/admin/sigma",
        json={
            "action": "convert",
            "pipeline": "splunk_windows",
            "rule": _SIGMA_POWERSHELL_YAML,
        },
        headers=authed_admin_client.headers,
    )
    assert conv_resp.status_code == 200
    conv_body = conv_resp.json()
    assert conv_body["ok"] is True
    assert conv_body["converted"]["queries"]
    assert "powershell" in conv_body["converted"]["queries"][0].lower()

    exp_resp = authed_admin_client.client.post(
        "/api/admin/sigma",
        json={
            "action": "export",
            "double_confirmed": True,
            "output_path": "v28_smoke.conf",
            "rules": [{"file_name": "test_enc_ps.yml", "content": _SIGMA_POWERSHELL_YAML}],
        },
        headers=authed_admin_client.headers,
    )
    assert exp_resp.status_code == 200
    exp_body = exp_resp.json()
    assert exp_body["ok"] is True
    assert exp_body["result"]["converted_count"] >= 1
    files_written = exp_body["result"]["files_written"]
    assert files_written
    written_path = Path(files_written[0])
    assert written_path.is_file()
    assert written_path.is_relative_to((v28_workspace / "reports").resolve())


@pytest.mark.feature("F20")
def test_admin_splunk_bundle_validate_dry_run_and_live_mock(
    authed_admin_client: V28ClientBundle,
    v28_workspace: Path,
) -> None:
    """Verify /api/admin/splunk-bundle GET metadata, dry_run validate, and live mock search."""
    conf_file = v28_workspace / "savedsearches.conf"
    conf_file.write_text(
        "[V28 Smoke Notable]\n"
        "search = index=notable | head 5\n"
        "description = Smoke test\n",
        encoding="utf-8",
    )

    get_resp = authed_admin_client.client.get("/api/admin/splunk-bundle")
    assert get_resp.status_code == 200
    get_body = get_resp.json()
    assert get_body["ok"] is True
    assert "current" in get_body["platforms"]

    dry_resp = authed_admin_client.client.post(
        "/api/admin/splunk-bundle",
        json={"action": "validate", "conf_path": "savedsearches.conf", "dry_run": True},
        headers=authed_admin_client.headers,
    )
    assert dry_resp.status_code == 200
    dry_body = dry_resp.json()
    assert dry_body["ok"] is True
    assert dry_body["dry_run"] is True
    assert len(dry_body["searches"]) == 1
    assert dry_body["searches"][0]["stanza"] == "V28 Smoke Notable"

    live_resp = authed_admin_client.client.post(
        "/api/admin/splunk-bundle",
        json={"action": "validate", "conf_path": "savedsearches.conf", "dry_run": False},
        headers=authed_admin_client.headers,
    )
    assert live_resp.status_code == 200
    live_body = live_resp.json()
    assert live_body["ok"] is True
    assert live_body["results"][0]["status"] == "success"
    job_reqs = authed_admin_client.mocks["splunk"].requests_for(
        "/servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs",
        method="POST",
    )
    assert len(job_reqs) >= 1
