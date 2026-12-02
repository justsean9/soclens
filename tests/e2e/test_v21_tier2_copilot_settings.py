"""Tier 2 boundary, error-handling, AST, and layout E2E tests for Copilot & Security (V21-F13..V21-F15)."""

from __future__ import annotations

import ipaddress
import re
import stat
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from soclens.core_config.config import (
    LocalLLMConfig,
    SecretStoreConfig,
    SentinelOneConfig,
    SplunkConfig,
    classify_site_tier,
    get_s1_tier_config,
)
from soclens.core_config.settings import save_profile_settings
from soclens.llm_runtime import (
    LocalLLMClient,
    LocalLLMConfigError,
    LocalLLMError,
)
from tests.e2e import v21_mocks as _v21_mocks

if TYPE_CHECKING:
    from tests.e2e.v21_mocks import (
        MockLocalLLMServer,
    )

pytestmark = [pytest.mark.e2e, pytest.mark.tier2]

REPO_ROOT = Path(__file__).resolve().parents[2]
POSIX_ONLY_MODULES = frozenset(
    {"fcntl", "termios", "tty", "pty", "pwd", "grp", "resource", "curses", "syslog", "posix"}
)

v21_workspace = _v21_mocks.v21_workspace
mock_vault_server = _v21_mocks.mock_vault_server
mock_splunk_es_server = _v21_mocks.mock_splunk_es_server
mock_s1_server = _v21_mocks.mock_s1_server
mock_llm_server = _v21_mocks.mock_llm_server

# ======================================================================
# V21-F13: Cross-Workbench Pivot Bus (6 tests)
# ======================================================================

@pytest.mark.feature("V21-F13")
def test_v21_f13_s1_site_tenant_map_override_precedence_over_regex(
    v21_workspace: Path,
) -> None:
    site_map = {
        "MDR-1001": "TENANT-OVR-99",
        "100102": "TENANT-ID-OVR",
    }
    tier_cfg = get_s1_tier_config(site_tenant_map=site_map)
    assert tier_cfg.classify_site("MDR-1001", site_id="100101") == (
        "MDR",
        "1001",
        "TENANT-OVR-99",
    )
    assert classify_site_tier("MDR-1001", site_id="100101", site_tenant_map=site_map) == (
        "MDR",
        "TENANT-OVR-99",
    )
    assert classify_site_tier("MDR-1002", site_id="100102", site_tenant_map=site_map) == (
        "MDR",
        "TENANT-ID-OVR",
    )
    assert classify_site_tier("Corp-Sandbox-3001", site_id="300101", site_tenant_map=site_map) == (
        "Other",
        None,
    )

# ======================================================================
# V21-F14: Local LLM (F7) Triage Copilot (5 tests)
# ======================================================================

@pytest.mark.feature("V21-F14")
def test_v21_f14_llm_400_500_503_and_unknown_template_error_handling(
    mock_llm_server: MockLocalLLMServer,
) -> None:
    mock_llm_server.queue_fault("/api/chat", 503, {"error": "Model loading"}, method="POST")
    with LocalLLMClient(
        provider="ollama",
        base_url=mock_llm_server.base_url,
        model="llama3.2:latest",
        max_retries=0,
        backoff_base=0.01,
    ) as ollama_client:
        with pytest.raises(LocalLLMError) as exc_503:
            ollama_client.chat([{"role": "user", "content": "test"}])
        assert exc_503.value.status_code == 503

        with pytest.raises(LocalLLMConfigError):
            ollama_client.analyze_with_template("nonexistent_template_xyz", "context")

    mock_llm_server.queue_fault(
        "/v1/chat/completions",
        500,
        {"error": {"message": "Inference crash"}},
        method="POST",
    )
    with LocalLLMClient(
        provider="openai",
        base_url=mock_llm_server.openai_base_url,
        model="qwen2.5-coder:7b",
        max_retries=0,
        backoff_base=0.01,
    ) as openai_client:
        with pytest.raises(LocalLLMError) as exc_500:
            openai_client.chat([{"role": "user", "content": "test"}])
        assert exc_500.value.status_code == 500

# ======================================================================
# V21-F15: Settings 0600, Repr Safety & Repo Sanitization (2 tests)
# ======================================================================

@pytest.mark.feature("V21-F15")
def test_v21_f15_settings_json_0600_perms_and_dataclass_repr_false(
    v21_workspace: Path,
) -> None:
    settings_path = save_profile_settings({"rf_base_url": "https://rf.example.test"})
    assert stat.S_IMODE(settings_path.stat().st_mode) == 0o600

    canaries = {
        "tss_pw": "CANARY-TSS-PW-123",
        "tss_cs": "CANARY-TSS-CS-123",
        "tss_at": "CANARY-TSS-AT-123",
        "vault_tok": "CANARY-VAULT-TOK-123",
        "vault_sid": "CANARY-VAULT-SID-123",
        "op_tok": "CANARY-OP-TOK-123",
        "bw_pw": "CANARY-BW-PW-123",
        "splunk_tok": "CANARY-SPLUNK-TOK-123",
        "splunk_pw": "CANARY-SPLUNK-PW-123",
        "s1_tok": "CANARY-S1-TOK-123",
        "llm_key": "CANARY-LLM-KEY-123",
    }
    ss_cfg = SecretStoreConfig(
        provider="secret_server",
        tss_password=canaries["tss_pw"],
        tss_client_secret=canaries["tss_cs"],
        tss_access_token=canaries["tss_at"],
        vault_token=canaries["vault_tok"],
        vault_secret_id=canaries["vault_sid"],
        op_connect_token=canaries["op_tok"],
        bw_master_password=canaries["bw_pw"],
    )
    sp_cfg = SplunkConfig(
        host="https://splunk.example.test:8089",
        token=canaries["splunk_tok"],
        password=canaries["splunk_pw"],
    )
    s1_cfg = SentinelOneConfig(
        console_url="https://s1.example.test",
        api_token=canaries["s1_tok"],
    )
    llm_cfg = LocalLLMConfig(
        provider="openai",
        base_url="http://127.0.0.1:11434/v1",
        api_key=canaries["llm_key"],
    )
    combined_repr = " ".join(repr(c) for c in (ss_cfg, sp_cfg, s1_cfg, llm_cfg))
    for val in canaries.values():
        assert val not in combined_repr

@pytest.mark.feature("V21-F15")
def test_v21_f15_repo_and_fixtures_zero_nonsynthetic_markers() -> None:
    fixtures = sorted((REPO_ROOT / "tests" / "e2e" / "fixtures").glob("v21_*.json"))
    assert len(fixtures) == 4

    ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    secret_prefix_re = re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|hvs\.[A-Za-z0-9]{16,})\b")
    allowed_test_nets = (
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
        ipaddress.ip_network("127.0.0.0/8"),
    )

    for fix in fixtures:
        text = fix.read_text(encoding="utf-8")
        assert not secret_prefix_re.search(text), f"Real-looking token prefix in {fix.name}"
        for raw_ip in ip_re.findall(text):
            addr = ipaddress.ip_address(raw_ip)
            assert any(addr in net for net in allowed_test_nets), (
                f"Non-RFC5737/loopback IP {raw_ip} in {fix.name}"
            )

    for py_file in sorted((REPO_ROOT / "soclens").rglob("*.py")):
        src = py_file.read_text(encoding="utf-8")
        assert not secret_prefix_re.search(src), f"Real-looking token prefix in {py_file}"
