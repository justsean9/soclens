"""Tier 3 pairwise cross-feature E2E combination tests for SOCLens v2.1."""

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
    MockHashiCorpVaultServer,
    MockLocalLLMServer,
    MockOnePasswordConnectServer,
    MockSecretServer,
    MockSentinelOneServer,
    MockSplunkESServer,
)

if TYPE_CHECKING:
    from tests.e2e.conftest import MockRFServer

v21_workspace = v21_mocks.v21_workspace
mock_secret_server = v21_mocks.mock_secret_server
mock_vault_server = v21_mocks.mock_vault_server
mock_op_connect_server = v21_mocks.mock_op_connect_server
mock_bitwarden_server = v21_mocks.mock_bitwarden_server
mock_splunk_es_server = v21_mocks.mock_splunk_es_server
mock_s1_server = v21_mocks.mock_s1_server
mock_llm_server = v21_mocks.mock_llm_server

pytestmark = [pytest.mark.e2e, pytest.mark.tier3]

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
# T3-01 .. T3-05: Secret Stores, Memory Hydration, Env Precedence & S1 Guardrails
# ==============================================================================

@pytest.mark.e2e
@pytest.mark.tier3
@pytest.mark.feature("V21-F2")
@pytest.mark.feature("V21-F4")
@pytest.mark.feature("V21-F7")
@pytest.mark.feature("V21-F10")
@pytest.mark.feature("V21-F14")
def test_t3_v21_01_vault_hydrated_tokens_power_es_s1_llm_zero_disk_and_env_precedence(
    mock_vault_server: MockHashiCorpVaultServer,
    mock_splunk_es_server: MockSplunkESServer,
    mock_s1_server: MockSentinelOneServer,
    mock_llm_server: MockLocalLLMServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from soclens.connectors.sentinelone import SentinelOneClient
    from soclens.connectors.splunk_es import SplunkESClient
    from soclens.core_config.config import (
        get_local_llm_config,
        get_sentinelone_config,
        get_splunk_config,
        hydrate_secrets_from_store,
    )
    from soclens.core_config.settings import (
        clear_session_overrides,
        mask_secret,
        save_profile_settings,
        serialize_vault_secret_map,
    )
    from soclens.llm_runtime import LocalLLMClient

    fixtures = _load_fixture_json("v21_secret_stores.json")
    rec_map = fixtures["hashicorp_vault"]["recommended_map"]

    save_profile_settings(
        {
            "secret_provider": "hashicorp_vault",
            "vault_addr": mock_vault_server.base_url,
            "vault_auth_mode": "token",
            "vault_kv_mount": "secret",
            "vault_secret_map": serialize_vault_secret_map(rec_map),
            "splunk_host": mock_splunk_es_server.base_url,
            "splunk_verify_ssl": "false",
            "s1_console_url": mock_s1_server.base_url,
            "s1_verify_ssl": "false",
        }
    )

    monkeypatch.delenv("SPLUNK_TOKEN", raising=False)
    monkeypatch.delenv("S1_API_TOKEN", raising=False)
    monkeypatch.delenv("SENTINELONE_API_TOKEN", raising=False)
    monkeypatch.delenv("RF_LLM_API_KEY", raising=False)
    monkeypatch.setenv("RF_LLM_PROVIDER", "openai")
    monkeypatch.setenv("RF_LLM_BASE_URL", mock_llm_server.openai_base_url)
    monkeypatch.setenv("RF_LLM_MODEL", "qwen2.5-coder:7b")

    hydrated = hydrate_secrets_from_store(force=True)
    assert hydrated["splunk_token"] == mask_secret("e2e-vault-splunk-token")
    assert hydrated["s1_api_token"] == mask_secret("e2e-vault-s1-api-token")
    assert hydrated["rf_llm_api_key"] == mask_secret("e2e-vault-llm-api-key")

    assert get_splunk_config().token == "e2e-vault-splunk-token"
    assert get_sentinelone_config().api_token == "e2e-vault-s1-api-token"
    assert get_local_llm_config().api_key == "e2e-vault-llm-api-key"

    mock_splunk_es_server.valid_tokens.add("e2e-vault-splunk-token")
    mock_s1_server.valid_tokens.add("e2e-vault-s1-api-token")
    mock_llm_server.set_required_api_key("e2e-vault-llm-api-key")

    with SplunkESClient(
        host=mock_splunk_es_server.base_url,
        token=get_splunk_config().token,
        verify_ssl=False,
    ) as es:
        res = es.query_findings_hybrid(limit=10)
        assert res["source_backend"] == "mc_v2"
        assert len(res["items"]) >= 5

    s1_cfg = get_sentinelone_config()
    with SentinelOneClient(config=s1_cfg) as s1:
        threats = s1.list_threats(limit=10)
        assert len(threats) >= 1

    llm_cfg = get_local_llm_config()
    with LocalLLMClient(config=llm_cfg) as llm:
        reply = llm.chat(
            [{"role": "user", "content": "Summarize [ES + Tenant 1001] findings"}],
        )
        assert reply["content"].strip()

    assert any(
        r["headers"].get("Authorization") == "Bearer e2e-vault-splunk-token"
        for r in mock_splunk_es_server.requests_log
    )
    assert any(
        r["headers"].get("Authorization") == "ApiToken e2e-vault-s1-api-token"
        for r in mock_s1_server.requests_log
    )
    assert any(
        r["headers"].get("Authorization") == "Bearer e2e-vault-llm-api-key"
        for r in mock_llm_server.requests_log
        if r["path"].startswith("/v1/")
    )

    _assert_settings_0600_and_secret_free(
        [
            "e2e-vault-splunk-token",
            "e2e-vault-s1-api-token",
            "e2e-vault-llm-api-key",
            "e2e-vault-rf-api-token",
        ]
    )

    clear_session_overrides()
    monkeypatch.setenv("RF_LLM_API_KEY", "env-override-key")
    hydrated_with_env = hydrate_secrets_from_store(force=True, overwrite_existing=False)
    assert "rf_llm_api_key" not in hydrated_with_env
    assert hydrated_with_env["splunk_token"] == mask_secret("e2e-vault-splunk-token")
    assert get_local_llm_config().api_key == "env-override-key"

@pytest.mark.e2e
@pytest.mark.tier3
@pytest.mark.feature("V21-F1")
@pytest.mark.feature("V21-F3")
@pytest.mark.feature("V21-F4")
@pytest.mark.feature("V21-F8")
def test_t3_v21_02_secret_server_and_1p_mixed_hydration_with_rf_enrichment(
    mock_secret_server: MockSecretServer,
    mock_op_connect_server: MockOnePasswordConnectServer,
    mock_splunk_es_server: MockSplunkESServer,
    mock_rf_server: MockRFServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from soclens.connectors.recorded_future import RecordedFutureClient
    from soclens.connectors.splunk.rf_enrichment import (
        SplunkRFEnricher,
        write_enrichment_to_notable,
    )
    from soclens.connectors.splunk_es import SplunkESClient
    from soclens.core_config.config import (
        get_local_llm_config,
        get_rf_token,
        get_sentinelone_config,
        get_splunk_config,
        hydrate_secrets_from_store,
    )
    from soclens.core_config.settings import (
        clear_session_overrides,
        mask_secret,
        save_profile_settings,
        serialize_vault_secret_map,
    )

    fixtures = _load_fixture_json("v21_secret_stores.json")
    tss_map = fixtures["secret_server"]["recommended_map"]
    op_map = fixtures["onepassword_connect"]["recommended_map"]

    save_profile_settings(
        {
            "secret_provider": "secret_server",
            "tss_base_url": mock_secret_server.base_url,
            "tss_auth_mode": "password",
            "tss_username": "e2e-tss-user",
            "tss_password": "e2e-tss-password",
            "vault_secret_map": serialize_vault_secret_map(
                {
                    "rf_api_token": tss_map["rf_api_token"],
                    "splunk_token": tss_map["splunk_token"],
                }
            ),
            "splunk_host": mock_splunk_es_server.base_url,
            "splunk_verify_ssl": "false",
        }
    )

    monkeypatch.delenv("RF_API_TOKEN", raising=False)
    monkeypatch.delenv("RECORDED_FUTURE_API_KEY", raising=False)
    monkeypatch.delenv("SPLUNK_TOKEN", raising=False)
    monkeypatch.delenv("S1_API_TOKEN", raising=False)
    monkeypatch.delenv("RF_LLM_API_KEY", raising=False)

    mock_rf_server.valid_rf_tokens.add("e2e-tss-rf-api-token")
    mock_splunk_es_server.valid_tokens.add("e2e-tss-splunk-token")

    hydrated_tss = hydrate_secrets_from_store(force=True)
    assert hydrated_tss["rf_api_token"] == mask_secret("e2e-tss-rf-api-token")
    assert hydrated_tss["splunk_token"] == mask_secret("e2e-tss-splunk-token")
    assert get_rf_token() == "e2e-tss-rf-api-token"

    rf_client = RecordedFutureClient(
        api_token=get_rf_token(),
        base_url=mock_rf_server.base_url,
    )
    enricher = SplunkRFEnricher(rf_client)
    with SplunkESClient(
        host=mock_splunk_es_server.base_url,
        token=get_splunk_config().token,
        verify_ssl=False,
    ) as es:
        finding = es.get_finding("fnd-1001-b@@notable@@1002")
        enriched = enricher.enrich_events([finding])[0]
        assert enriched["rf_observables"], "Expected RF observables on enriched finding"
        write_enrichment_to_notable(
            es,
            str(enriched["event_id"]),
            enriched,
            use_mc_v2=True,
            finding_time=str(enriched.get("_time") or "") or None,
        )

    assert any(
        r["headers"].get("X-RFToken") == "e2e-tss-rf-api-token"
        for r in mock_rf_server.requests_log
    )
    assert any(
        r["method"] == "POST" and "/notes" in r["path"]
        for r in mock_splunk_es_server.requests_log
    )

    save_profile_settings(
        {
            "secret_provider": "onepassword_connect",
            "op_connect_url": mock_op_connect_server.base_url,
            "op_connect_token": "e2e-op-connect-token-001",
            "vault_secret_map": serialize_vault_secret_map(
                {
                    "s1_api_token": op_map["s1_api_token"],
                    "rf_llm_api_key": op_map["rf_llm_api_key"],
                }
            ),
        },
    )
    hydrated_op = hydrate_secrets_from_store(force=True, overwrite_existing=True)
    assert hydrated_op["s1_api_token"] == mask_secret("e2e-op-s1-api-token")
    assert hydrated_op["rf_llm_api_key"] == mask_secret("e2e-op-llm-api-key")
    assert get_sentinelone_config(required=False).api_token == "e2e-op-s1-api-token"
    assert get_local_llm_config().api_key == "e2e-op-llm-api-key"
    assert get_rf_token(required=False) == "e2e-tss-rf-api-token"

    clear_session_overrides()
    hydrated_op_clean = hydrate_secrets_from_store(force=True)
    assert hydrated_op_clean["s1_api_token"] == mask_secret("e2e-op-s1-api-token")
    assert get_rf_token(required=False) is None

    _assert_settings_0600_and_secret_free(
        [
            "e2e-tss-rf-api-token",
            "e2e-tss-splunk-token",
            "e2e-op-s1-api-token",
            "e2e-op-llm-api-key",
        ]
    )

@pytest.mark.e2e
@pytest.mark.tier3
@pytest.mark.feature("V21-F3")
@pytest.mark.feature("V21-F4")
@pytest.mark.feature("V21-F5")
def test_t3_v21_03_bitwarden_unlock_sync_cli_pull_and_no_secret_store_flag(
    mock_bitwarden_server: MockBitwardenServer,
    mock_s1_server: MockSentinelOneServer,
    run_cli: Callable[..., subprocess.CompletedProcess[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from soclens.core_config.config import get_secret_store_config
    from soclens.core_config.settings import (
        save_profile_settings,
        serialize_vault_secret_map,
    )
    from soclens.secret_stores.bitwarden import BitwardenProvider

    fixtures = _load_fixture_json("v21_secret_stores.json")
    bw_map = fixtures["bitwarden"]["recommended_map"]

    mock_bitwarden_server.set_lock_status("locked")
    save_profile_settings(
        {
            "secret_provider": "bitwarden",
            "bw_serve_url": mock_bitwarden_server.base_url,
            "bw_master_password": "e2e-bw-master-password",
            "vault_secret_map": serialize_vault_secret_map(bw_map),
            "s1_console_url": mock_s1_server.base_url,
            "s1_verify_ssl": "false",
        }
    )

    monkeypatch.delenv("S1_API_TOKEN", raising=False)
    monkeypatch.delenv("SENTINELONE_API_TOKEN", raising=False)

    pull_proc = run_cli(["secrets", "pull", "--json"])
    assert pull_proc.returncode == 0, pull_proc.stderr + pull_proc.stdout
    pull_data = json.loads(pull_proc.stdout)
    assert "e2e-bw-s1-api-token" not in pull_proc.stdout
    assert "e2e-bw-splunk-token" not in pull_proc.stdout
    assert any(r["path"] == "/unlock" for r in mock_bitwarden_server.requests_log)
    assert any(
        r["path"].startswith("/object/item/")
        for r in mock_bitwarden_server.requests_log
    )
    assert pull_data

    bw_provider = BitwardenProvider(get_secret_store_config())
    try:
        sync_res = bw_provider.sync()
    finally:
        bw_provider.close()
    assert sync_res["ok"] is True
    assert any(r["path"] == "/sync" for r in mock_bitwarden_server.requests_log)

    _assert_settings_0600_and_secret_free(
        ["e2e-bw-s1-api-token", "e2e-bw-splunk-token", "e2e-bw-rf-api-token"]
    )

    mock_bitwarden_server.reset()
    no_store_proc = run_cli(["--no-secret-store", "s1", "status", "--json"])
    assert no_store_proc.returncode != 0
    assert not mock_bitwarden_server.requests_log

@pytest.mark.e2e
@pytest.mark.tier3
@pytest.mark.feature("V21-F11")
@pytest.mark.feature("V21-F12")
def test_t3_v21_05_s1_cli_admin_gating_dry_run_vs_execute_exclusion_clone(
    mock_s1_server: MockSentinelOneServer,
    run_cli: Callable[..., subprocess.CompletedProcess[str]],
) -> None:
    no_admin = run_cli(
        ["s1", "exclusions", "clone", "--from-site", "100101", "--to-site", "100102", "--json"]
    )
    assert no_admin.returncode != 0
    assert not any(
        r["method"] == "POST" and r["path"] == "/web/api/v2.1/exclusions"
        for r in mock_s1_server.requests_log
    )

    no_yes = run_cli(
        [
            "--admin",
            "s1",
            "exclusions",
            "clone",
            "--from-site",
            "100101",
            "--to-site",
            "100102",
            "--json",
        ]
    )
    assert no_yes.returncode != 0
    assert "approval" in (no_yes.stdout + no_yes.stderr).lower() or "yes" in (
        no_yes.stdout + no_yes.stderr
    ).lower()
    assert not any(
        r["method"] == "POST" and r["path"] == "/web/api/v2.1/exclusions"
        for r in mock_s1_server.requests_log
    )

    dry_proc = run_cli(
        [
            "--admin",
            "s1",
            "exclusions",
            "clone",
            "--dry-run",
            "--from-site",
            "100101",
            "--to-site",
            "100102",
            "--json",
        ]
    )
    assert dry_proc.returncode == 0, dry_proc.stderr + dry_proc.stdout
    dry_data = json.loads(dry_proc.stdout)
    counts = dry_data.get("counts", dry_data)
    assert counts["will_create"] == 2
    assert counts["skipped_duplicate"] == 1
    assert counts["inherited_from_account"] == 1
    assert not any(
        r["method"] == "POST" and r["path"] == "/web/api/v2.1/exclusions"
        for r in mock_s1_server.requests_log
    )

    exec_proc = run_cli(
        [
            "--admin",
            "s1",
            "exclusions",
            "clone",
            "--yes",
            "--from-site",
            "100101",
            "--to-site",
            "100102",
            "--json",
        ]
    )
    assert exec_proc.returncode == 0, exec_proc.stderr + exec_proc.stdout
    exec_posts = [
        r
        for r in mock_s1_server.requests_log
        if r["method"] == "POST" and r["path"] == "/web/api/v2.1/exclusions"
    ]
    assert len(exec_posts) == 2
    for req in exec_posts:
        desc = str((req["json_body"] or {}).get("data", {}).get("description") or "")
        assert "[Cloned from " in desc
        assert len(desc) <= 500

# ==============================================================================
# T3-06 .. T3-10: Splunk ES Hybrid, Pivot Bus & SettingsPane Dynamic Swap
# ==============================================================================

@pytest.mark.e2e
@pytest.mark.tier3
@pytest.mark.feature("V21-F6")
@pytest.mark.feature("V21-F7")
def test_t3_v21_07_es_mc_v2_vs_7x_spl_fallback_on_404_and_spl_only_filters(
    mock_splunk_es_server: MockSplunkESServer,
) -> None:
    from soclens.connectors.splunk_es import SplunkESClient

    with SplunkESClient(
        host=mock_splunk_es_server.base_url,
        token="test-splunk-token",
        verify_ssl=False,
    ) as es:
        res_tenant = es.query_findings_hybrid(tenant_id="1001")
        assert res_tenant["source_backend"] == "mc_v2"
        assert res_tenant["items"]
        assert all(str(item.get("tenant_id")) == "1001" for item in res_tenant["items"])
        mc_gets = [
            r
            for r in mock_splunk_es_server.requests_log
            if r["method"] == "GET" and r["path"].endswith("/public/v2/findings")
        ]
        assert mc_gets
        assert all("tenant_id" not in req["query"] for req in mc_gets)

        mock_splunk_es_server.requests_log.clear()
        res_spl_only = es.query_findings_hybrid(
            raw_query="mimikatz_marker_raw",
            orig_sid="1700000100.77",
        )
        assert res_spl_only["source_backend"] == "spl_fallback"
        assert [it["event_id"] for it in res_spl_only["items"]] == ["fnd-raw-only"]
        assert any(
            r["method"] == "POST"
            and r["path"].endswith("/search/jobs")
            and "`notable`" in " ".join(r["form"].get("search", []))
            for r in mock_splunk_es_server.requests_log
        )

        mock_splunk_es_server.set_mc_v2_enabled(False)
        mock_splunk_es_server.requests_log.clear()
        res_404 = es.query_findings_hybrid(tenant_id="1002")
        assert res_404["source_backend"] == "spl_fallback"
        assert [it["event_id"] for it in res_404["items"]] == ["fnd-1002-org"]

        triage_404 = es.triage_findings_hybrid(
            ["fnd-1002-org"],
            status="Resolved",
            owner="soc_analyst",
            note="7.x notable_update fallback",
        )
        assert triage_404["backend"] == "notable_update"
        assert any(
            r["method"] == "POST" and r["path"] == "/services/notable_update"
            for r in mock_splunk_es_server.requests_log
        )

# ==============================================================================
# T3-11 .. T3-15: S1 Tier Isolation, Delete Gate, ES Custom Fields, AR, 80x24
# ==============================================================================

# ==============================================================================
# T3-16 .. T3-20: S1 80x24 + Cloud/STAR, 429/Guardrails, ES Bulk, CLI, Pivots
# ==============================================================================

@pytest.mark.e2e
@pytest.mark.tier3
@pytest.mark.feature("V21-F9")
@pytest.mark.feature("V21-F12")
def test_t3_v21_17_s1_429_backoff_cursor_pagination_and_empty_filter_guard(
    mock_s1_server: MockSentinelOneServer,
) -> None:
    from soclens.connectors.sentinelone import SentinelOneClient

    mock_s1_server.set_enforce_limit_max_100(True)
    mock_s1_server.queue_fault(
        "/web/api/v2.1/sites",
        429,
        headers={"Retry-After": "0.02"},
        method="GET",
        count=1,
    )
    mock_s1_server.queue_fault(
        "/web/api/v2.1/exclusions",
        429,
        headers={"Retry-After": "0.02"},
        method="GET",
        count=1,
    )

    mock_s1_server.seed_bulk_exclusions("100101", 105)
    with SentinelOneClient(
        console_url=mock_s1_server.base_url,
        api_token="test-s1-token",
        verify_ssl=False,
        max_retries=3,
        backoff_base=0.01,
    ) as client:
        sites = client.list_sites(limit=100)
        assert len(sites) >= 5
        exclusions = client.list_exclusions(site_ids=["100101"], limit=150)
        assert len(exclusions) >= 105

        excl_gets = [
            r
            for r in mock_s1_server.requests_log
            if r["method"] == "GET" and r["path"].endswith("/exclusions")
        ]
        assert len(excl_gets) >= 2
        assert any("cursor" in r["query"] for r in excl_gets)

        for req in mock_s1_server.requests_log:
            if req["method"] == "GET" and "limit" in req["query"]:
                assert int(req["query"]["limit"][0]) <= 100

        mock_s1_server.requests_log.clear()
        with pytest.raises(ValueError):
            client.delete_exclusions([])
        with pytest.raises(ValueError):
            client.update_threat_verdict([], "true_positive")
        with pytest.raises(ValueError):
            client.disconnect_agent([])
        assert mock_s1_server.requests_log == []

@pytest.mark.e2e
@pytest.mark.tier3
@pytest.mark.feature("V21-F2")
@pytest.mark.feature("V21-F5")
@pytest.mark.feature("V21-F6")
@pytest.mark.feature("V21-F8")
def test_t3_v21_19_cli_secrets_crud_map_unmap_masked_fields_and_es_tenant_cli(
    mock_vault_server: MockHashiCorpVaultServer,
    mock_splunk_es_server: MockSplunkESServer,
    run_cli: Callable[..., subprocess.CompletedProcess[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from soclens.core_config.settings import save_profile_settings

    save_profile_settings(
        {
            "secret_provider": "hashicorp_vault",
            "vault_addr": mock_vault_server.base_url,
            "vault_auth_mode": "token",
            "vault_kv_mount": "secret",
            "splunk_host": mock_splunk_es_server.base_url,
            "splunk_verify_ssl": "false",
        }
    )

    test_proc = run_cli(["secrets", "test", "--json"])
    assert test_proc.returncode == 0, test_proc.stderr + test_proc.stdout

    list_proc = run_cli(["secrets", "list", "--search", "splunk", "--json"])
    assert list_proc.returncode == 0, list_proc.stderr + list_proc.stdout
    assert "soclens/splunk" in list_proc.stdout

    fields_masked = run_cli(["secrets", "fields", "soclens/splunk", "--json"])
    assert fields_masked.returncode == 0, fields_masked.stderr + fields_masked.stdout
    assert "e2e-vault-splunk-token" not in fields_masked.stdout

    fields_reveal = run_cli(["secrets", "fields", "soclens/splunk", "--reveal", "--json"])
    assert fields_reveal.returncode == 0, fields_reveal.stderr + fields_reveal.stdout
    assert "e2e-vault-splunk-token" in fields_reveal.stdout

    map_proc = run_cli(
        ["secrets", "map", "splunk_token", "hashicorp_vault:soclens/splunk:token", "--json"]
    )
    assert map_proc.returncode == 0, map_proc.stderr + map_proc.stdout

    invalid_map = run_cli(
        ["secrets", "map", "not_a_real_key", "hashicorp_vault:soclens/splunk:token", "--json"]
    )
    assert invalid_map.returncode != 0

    mock_splunk_es_server.valid_tokens.add("e2e-vault-splunk-token")
    monkeypatch.delenv("SPLUNK_TOKEN", raising=False)
    es_proc = run_cli(["splunk", "es", "notables", "--tenant", "1001", "--format", "json"])
    assert es_proc.returncode == 0, es_proc.stderr + es_proc.stdout
    payload = json.loads(es_proc.stdout)
    rows = (
        payload
        if isinstance(payload, list)
        else (payload.get("notables") or payload.get("items") or [])
    )
    assert rows
    assert all(str(row.get("tenant_id")) == "1001" for row in rows)

    unmap_proc = run_cli(["secrets", "unmap", "splunk_token", "--json"])
    assert unmap_proc.returncode == 0, unmap_proc.stderr + unmap_proc.stdout

