"""Tier 4 real-world SOC analyst & admin end-to-end scenario tests for SOCLens v2.1."""

from __future__ import annotations

import json
import os
import stat
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from tests.e2e import v21_mocks
from tests.e2e.v21_mocks import (
    MockBitwardenServer,
    MockOnePasswordConnectServer,
    MockSentinelOneServer,
)

if TYPE_CHECKING:
    pass

v21_workspace = v21_mocks.v21_workspace
mock_secret_server = v21_mocks.mock_secret_server
mock_vault_server = v21_mocks.mock_vault_server
mock_op_connect_server = v21_mocks.mock_op_connect_server
mock_bitwarden_server = v21_mocks.mock_bitwarden_server
mock_splunk_es_server = v21_mocks.mock_splunk_es_server
mock_s1_server = v21_mocks.mock_s1_server
mock_llm_server = v21_mocks.mock_llm_server

pytestmark = [pytest.mark.e2e, pytest.mark.tier4]

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"

def _settings_path() -> Path:
    return Path(os.environ["SOCLENS_SETTINGS_FILE"])

def _load_fixture_json(filename: str) -> dict[str, Any]:
    return json.loads((FIXTURES_DIR / filename).read_text(encoding="utf-8"))

def _assert_settings_0600_and_secret_free(forbidden_tokens: list[str]) -> None:
    path = _settings_path()
    assert path.is_file(), f"Expected settings.json at {path}"
    if os.name == "posix":
        mode = stat.S_IMODE(path.stat().st_mode)
        assert mode == 0o600, f"Expected 0600 permissions on {path}, got {oct(mode)}"
    raw = path.read_text(encoding="utf-8")
    for token in forbidden_tokens:
        assert token not in raw, f"Pulled service secret {token!r} leaked into settings.json"

def _select_table_row_containing(
    table: Any,
    rows: list[dict[str, Any]],
    needle: str,
) -> int:
    for idx, row in enumerate(rows):
        if needle in json.dumps(row, default=str):
            table.move_cursor(row=idx)
            return idx
    raise AssertionError(f"Could not find row matching {needle!r} in {len(rows)} rows")

# ==============================================================================
# Scenario 1: Vault-Hydrated Analyst Morning Shift
# ==============================================================================

# ==============================================================================
# Scenario 3: ES 7.x Legacy Fallback & Custom Tenant Rollup Workflow
# ==============================================================================

# ==============================================================================
# Scenario 4: S1 MDR Tenant Onboarding, Policy Copy & Exclusion Cloning
# ==============================================================================

# ==============================================================================
# Scenario 5: Multi-Tenant S1 Alert Grouping & Decommission Guardrail
# ==============================================================================

# ==============================================================================
# Scenario 6: Cross-Workbench Incident Pivot & Safe F8 orig_sid Drilldown
# ==============================================================================

# ==============================================================================
# Scenario 7: 1Password / Bitwarden Multi-Store Failover & --no-secret-store CLI
# ==============================================================================

@pytest.mark.e2e
@pytest.mark.tier4
@pytest.mark.feature("V21-F3")
@pytest.mark.feature("V21-F4")
@pytest.mark.feature("V21-F5")
@pytest.mark.feature("V21-F12")
def test_t4_v21_07_multi_store_failover_and_no_secret_store_emergency_cli(
    mock_op_connect_server: MockOnePasswordConnectServer,
    mock_bitwarden_server: MockBitwardenServer,
    mock_s1_server: MockSentinelOneServer,
    run_cli: Callable[..., subprocess.CompletedProcess[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from soclens.core_config.settings import save_profile_settings, serialize_vault_secret_map

    fixtures = _load_fixture_json("v21_secret_stores.json")
    op_map = fixtures["onepassword_connect"]["recommended_map"]
    bw_map = fixtures["bitwarden"]["recommended_map"]

    save_profile_settings(
        {
            "secret_provider": "onepassword_connect",
            "op_connect_url": mock_op_connect_server.base_url,
            "op_connect_token": "e2e-op-connect-token-001",
            "vault_secret_map": serialize_vault_secret_map(
                {"s1_api_token": op_map["s1_api_token"]}
            ),
            "s1_console_url": mock_s1_server.base_url,
            "s1_verify_ssl": "false",
        }
    )
    save_profile_settings(
        {
            "secret_provider": "bitwarden",
            "bw_serve_url": mock_bitwarden_server.base_url,
            "vault_secret_map": serialize_vault_secret_map(
                {"s1_api_token": bw_map["s1_api_token"]}
            ),
            "s1_console_url": mock_s1_server.base_url,
            "s1_verify_ssl": "false",
        },
        profile="bw-backup",
    )

    monkeypatch.delenv("S1_API_TOKEN", raising=False)
    monkeypatch.delenv("SENTINELONE_API_TOKEN", raising=False)
    mock_s1_server.valid_tokens.add("e2e-op-s1-api-token")
    mock_s1_server.valid_tokens.add("e2e-bw-s1-api-token")

    op_pull = run_cli(["secrets", "pull", "--json"])
    assert op_pull.returncode == 0, op_pull.stderr + op_pull.stdout
    op_status = run_cli(["s1", "status", "--json"])
    assert op_status.returncode == 0, op_status.stderr + op_status.stdout

    mock_op_connect_server.set_fault("/v1/vaults", 503)
    op_test_fail = run_cli(["secrets", "test", "--json"])
    assert op_test_fail.returncode != 0

    mock_op_connect_server.requests_log.clear()
    emergency = run_cli(
        ["--no-secret-store", "s1", "agents", "--json"],
        env={"S1_API_TOKEN": "test-s1-token"},
    )
    assert emergency.returncode == 0, emergency.stderr + emergency.stdout
    assert mock_op_connect_server.requests_log == []

    bw_pull = run_cli(
        ["secrets", "pull", "--json"],
        env={"SOCLENS_PROFILE": "bw-backup"},
    )
    assert bw_pull.returncode == 0, bw_pull.stderr + bw_pull.stdout
    bw_status = run_cli(
        ["s1", "status", "--json"],
        env={"SOCLENS_PROFILE": "bw-backup"},
    )
    assert bw_status.returncode == 0, bw_status.stderr + bw_status.stdout

    _assert_settings_0600_and_secret_free(["e2e-op-s1-api-token", "e2e-bw-s1-api-token"])

# ==============================================================================
# Scenario 8: Responsive 80x24 Cross-Workbench, RF Preservation & Shutdown
# ==============================================================================

