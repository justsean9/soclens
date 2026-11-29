"""Tier 1 E2E tests for zero-env per-user Settings CLI configuration."""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.e2e.conftest import MockRFServer, MockSplunkServer


def _scrub_rf_splunk_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in list(os.environ):
        if key == "SOCLENS_SETTINGS_FILE" or key == "SOCLENS_HOME":
            continue
        if key.startswith(("RF_", "SPLUNK_")) or key in (
            "RECORDED_FUTURE_API_KEY",
            "RECORDED_FUTURE_SANDBOX_TOKEN",
        ):
            monkeypatch.delenv(key, raising=False)

@pytest.mark.e2e
@pytest.mark.tier1
def test_e2e_cli_zero_env_configured_via_settings(
    e2e_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
    run_cli: Callable[..., subprocess.CompletedProcess[str]],
) -> None:
    rf_server = MockRFServer()
    splunk_server = MockSplunkServer()
    try:
        _scrub_rf_splunk_env(monkeypatch)

        # Confirm zero-env watchlist query fails cleanly before configuring settings
        fail_proc = run_cli(["watchlist", "list"])
        assert fail_proc.returncode != 0

        # Configure RF & Splunk entirely via `soclens settings set`
        for key, val in (
            ("rf_api_token", "test-rf-token"),
            ("rf_base_url", rf_server.base_url),
            ("splunk_host", splunk_server.base_url),
            ("splunk_token", "test-splunk-token"),
            ("splunk_app", "SplunkEnterpriseSecuritySuite"),
        ):
            set_proc = run_cli(["settings", "set", key, val, "--json"])
            assert set_proc.returncode == 0, set_proc.stderr

        wl_proc = run_cli(["--json", "watchlist", "list"])
        assert wl_proc.returncode == 0, f"stdout={wl_proc.stdout}\nstderr={wl_proc.stderr}"
        lists_payload = json.loads(wl_proc.stdout)
        assert isinstance(lists_payload, list) and len(lists_payload) >= 1

        conf_path = e2e_workspace / "savedsearches.conf"
        conf_path.write_text(
            '[RF Test Rule]\nsearch = index=main | head 1\ndispatch.earliest_time = -15m\n',
            encoding="utf-8",
        )
        val_proc = run_cli(["validate", "--input", str(conf_path), "--json"])
        assert val_proc.returncode == 0, f"stdout={val_proc.stdout}\nstderr={val_proc.stderr}"
    finally:
        rf_server.close()
        splunk_server.close()

