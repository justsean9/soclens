"""Tier 1 E2E happy-path tests for SOCLens v2.1 LLM Copilot & Security Invariants (V21-F13..V21-F15)."""

from __future__ import annotations

import os
import stat
import tomllib
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

import tests.e2e.v21_mocks as _v21
from soclens.core_config.config import (
    LocalLLMConfig,
    SecretStoreConfig,
    SentinelOneConfig,
    SplunkConfig,
    classify_site_tier,
)
from soclens.core_config.settings import set_session_overrides
from soclens.llm_runtime import LocalLLMClient

if TYPE_CHECKING:
    from tests.e2e.v21_mocks import (
        MockLocalLLMServer,
    )

v21_workspace = _v21.v21_workspace
mock_splunk_es_server = _v21.mock_splunk_es_server
mock_s1_server = _v21.mock_s1_server
mock_llm_server = _v21.mock_llm_server

pytestmark = [pytest.mark.e2e, pytest.mark.tier1]

_REPO_ROOT = Path(__file__).resolve().parents[2]
_POSIX_ONLY_MODULES = frozenset(
    {
        "fcntl",
        "grp",
        "pty",
        "pwd",
        "resource",
        "syslog",
        "termios",
        "tty",
    }
)

# ==============================================================================
# V21-F13: Cross-Workbench Pivot Bus
# ==============================================================================

@pytest.mark.feature("V21-F13")
def test_v21_f13_s1_site_tenant_extraction_regex_and_override_map(
    v21_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert classify_site_tier("MDR-1001") == ("MDR", "1001")
    assert classify_site_tier("mssp_2001") == ("MSSP", "2001")
    assert classify_site_tier("Corp-Sandbox-3001") == ("Other", None)

    monkeypatch.setenv(
        "S1_SITE_TENANT_MAP",
        '{"Corp-Sandbox-3001":"3001","100102":"override-1002"}',
    )
    assert classify_site_tier("Corp-Sandbox-3001") == ("Other", "3001")
    assert classify_site_tier("MDR-1002", site_id="100102") == ("MDR", "override-1002")

# ==============================================================================
# V21-F14: Local LLM (F7) Triage Copilot
# ==============================================================================

@pytest.mark.feature("V21-F14")
def test_v21_f14_ollama_models_and_chat_nonstream_and_stream(
    mock_llm_server: MockLocalLLMServer,
) -> None:
    with LocalLLMClient(
        provider="ollama",
        base_url=mock_llm_server.ollama_base_url,
        model="llama3.2:latest",
    ) as client:
        models = client.list_models()
        assert models == ["llama3.2:latest", "qwen2.5-coder:7b"]

        non_stream = client.chat([{"role": "user", "content": "Summarize incident"}])
        assert non_stream["done"] is True
        assert "Attack chain summary:" in non_stream["content"]

        chunks: list[str] = []
        streamed = client.chat(
            [{"role": "user", "content": "Summarize incident"}],
            stream_callback=chunks.append,
        )
        assert streamed["done"] is True
        assert len(chunks) == 3
        assert "Attack chain summary:" in "".join(chunks)

@pytest.mark.feature("V21-F14")
def test_v21_f14_openai_compatible_with_rf_llm_api_key_auth(
    v21_workspace: Path,
    mock_llm_server: MockLocalLLMServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_llm_server.set_required_api_key("e2e-llm-api-key-001")
    monkeypatch.setenv("RF_LLM_PROVIDER", "openai")
    monkeypatch.setenv("RF_LLM_BASE_URL", mock_llm_server.openai_base_url)
    monkeypatch.setenv("RF_LLM_MODEL", "qwen2.5-coder:7b")
    set_session_overrides({"rf_llm_api_key": "e2e-llm-api-key-001"})

    with LocalLLMClient() as client:
        models = client.list_models()
        assert models == ["qwen2.5-coder:7b", "llama3.2:latest"]

        chunks: list[str] = []
        res = client.chat(
            [{"role": "user", "content": "[ES + Tenant 1001]"}],
            stream_callback=chunks.append,
        )
        assert "Closing Note:" in res["content"]

    assert any(
        r["headers"].get("Authorization") == "Bearer e2e-llm-api-key-001"
        or r["headers"].get("authorization") == "Bearer e2e-llm-api-key-001"
        for r in mock_llm_server.requests_log
    )

# ==============================================================================
# V21-F15: 0600 Profile Permissions & Secret Sanitization Invariants
# ==============================================================================

@pytest.mark.feature("V21-F15")
def test_v21_f15_settings_profile_0600_permissions_and_secret_repr_safety(
    v21_workspace: Path,
) -> None:
    from soclens.core_config.settings import save_profile_settings

    save_profile_settings({"splunk_app": "ES"})
    raw_path = os.environ.get("SOCLENS_SETTINGS_FILE")
    settings_path = Path(raw_path) if raw_path else (v21_workspace / "settings.json")
    assert settings_path.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(settings_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(settings_path.parent.stat().st_mode) in (0o700, 0o755, 0o775)

    sec_cfg = SecretStoreConfig(
        provider="secret_server",
        tss_password="secret-tss-pw",
        tss_client_secret="secret-tss-cs",
        tss_access_token="secret-tss-at",
        vault_token="secret-vault-tok",
        vault_secret_id="secret-vault-sid",
        op_connect_token="secret-op-tok",
        bw_master_password="secret-bw-mp",
    )
    llm_cfg = LocalLLMConfig(api_key="secret-llm-key")
    spl_cfg = SplunkConfig(host="https://splunk.example.test:8089", token="secret-spl-tok", password="secret-spl-pw")
    s1_cfg = SentinelOneConfig(console_url="https://s1.example.test", api_token="secret-s1-tok")

    for obj, secrets in (
        (
            sec_cfg,
            (
                "secret-tss-pw",
                "secret-tss-cs",
                "secret-tss-at",
                "secret-vault-tok",
                "secret-vault-sid",
                "secret-op-tok",
                "secret-bw-mp",
            ),
        ),
        (llm_cfg, ("secret-llm-key",)),
        (spl_cfg, ("secret-spl-tok", "secret-spl-pw")),
        (s1_cfg, ("secret-s1-tok",)),
    ):
        rendered = repr(obj)
        for s in secrets:
            assert s not in rendered

@pytest.mark.feature("V21-F15")
def test_v21_f15_public_repo_sanitization_and_zero_new_runtime_deps() -> None:
    pyproject = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    deps = " ".join(pyproject["project"]["dependencies"]).lower()
    for forbidden_sdk in (
        "python-tss-sdk",
        "hvac",
        "onepasswordconnectsdk",
        "bitwarden",
    ):
        assert forbidden_sdk not in deps

    scan_paths = [_REPO_ROOT / "tests" / "e2e" / "v21_mocks.py"] + sorted(
        (_REPO_ROOT / "tests" / "e2e" / "fixtures").glob("v21_*.json")
    )
    for path in scan_paths:
        text = path.read_text(encoding="utf-8")
        if path.name == "v21_mocks.py":
            text = text.split("def _assert_synthetic_payload", 1)[0]
        lowered = text.lower()
        for domain in ("recordedfuture.com", "sentinelone.net", "splunkcloud.com"):
            assert domain not in lowered, f"{path} contains forbidden domain {domain}"
        for prefix in ("sk-", "ghp_", "AKIA", "BEGIN RSA PRIVATE KEY"):
            assert prefix not in text, f"{path} contains forbidden secret prefix {prefix}"

