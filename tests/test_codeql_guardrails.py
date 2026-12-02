"""Regression guardrails for CodeQL SARIF gating and fixed security alert patterns."""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_codeql_sarif  # noqa: E402


def _make_sarif(results: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "rules": [
                            {
                                "id": "py/clear-text-logging-sensitive-data",
                                "defaultConfiguration": {"level": "error"},
                            }
                        ],
                    }
                },
                "results": results,
            }
        ],
    }


def test_check_codeql_sarif_passes_with_zero_findings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sarif_file = tmp_path / "upload.sarif"
    sarif_file.write_text(json.dumps(_make_sarif([])), encoding="utf-8")
    summary_file = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))

    rc = check_codeql_sarif.main(["--label", "python", str(sarif_file)])
    assert rc == 0
    summary = summary_file.read_text(encoding="utf-8")
    assert "PASS" in summary
    assert "`0`" in summary


def test_check_codeql_sarif_fails_on_active_finding(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sarif_file = tmp_path / "upload.sarif"
    finding = {
        "ruleId": "py/clear-text-logging-sensitive-data",
        "message": {"text": "This expression logs sensitive data as clear text."},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "soclens/example.py"},
                    "region": {"startLine": 42},
                }
            }
        ],
    }
    sarif_file.write_text(json.dumps(_make_sarif([finding])), encoding="utf-8")

    rc = check_codeql_sarif.main(["--label", "python", str(sarif_file)])
    assert rc == 1
    captured = capsys.readouterr()
    assert "py/clear-text-logging-sensitive-data" in captured.err
    assert "soclens/example.py:42" in captured.err


def test_check_codeql_sarif_ignores_accepted_suppressions_and_scans_dirs(tmp_path: Path) -> None:
    sub = tmp_path / "codeql-sarif-python"
    sub.mkdir()
    suppressed = {
        "ruleId": "py/example",
        "message": {"text": "suppressed"},
        "suppressions": [{"kind": "inSource", "status": "accepted"}],
    }
    (sub / "upload.sarif").write_text(json.dumps(_make_sarif([suppressed])), encoding="utf-8")

    assert check_codeql_sarif.main([str(tmp_path)]) == 0


def test_check_codeql_sarif_fails_on_missing_or_invalid_sarif(tmp_path: Path) -> None:
    assert check_codeql_sarif.main([str(tmp_path / "does-not-exist.sarif")]) == 2
    bad = tmp_path / "bad.sarif"
    bad.write_text('{"version": "2.1.0"}', encoding="utf-8")
    assert check_codeql_sarif.main([str(bad)]) == 2


def test_codeql_workflow_enforces_zero_alert_gate_and_pre_push_hook() -> None:
    workflow_text = (REPO_ROOT / ".github" / "workflows" / "codeql.yml").read_text(encoding="utf-8")
    assert 'branches: ["main", "dev"]' in workflow_text
    assert workflow_text.count("scripts/check_codeql_sarif.py") >= 2
    assert "needs.analyze-language.result" in workflow_text

    pre_push_text = (REPO_ROOT / ".githooks" / "pre-push").read_text(encoding="utf-8")
    assert "scripts/check_leaks.py" in pre_push_text
    assert "refs/heads/main" in pre_push_text
    assert "tests/test_codeql_guardrails.py" in pre_push_text


def test_cred_digest_uses_pbkdf2_kdf_instead_of_fast_unkeyed_hash() -> None:
    from soclens.web.runtime.clients_mixin import RuntimeClientsMixin

    d1 = RuntimeClientsMixin._cred_digest("tok-a", "user-1", "pass-1")
    d2 = RuntimeClientsMixin._cred_digest("tok-a", "user-1", "pass-1")
    d3 = RuntimeClientsMixin._cred_digest("tok-b", "user-1", "pass-1")
    assert len(d1) == 16
    assert d1 == d2
    assert d1 != d3

    src = (REPO_ROOT / "soclens" / "web" / "runtime" / "clients_mixin.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    kdf_fn = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "_derive_pool_cred_digest"
    )
    fn_src = ast.get_source_segment(src, kdf_fn) or ""
    assert "hashlib.pbkdf2_hmac(" in fn_src
    assert "hashlib.sha256(" not in fn_src
    assert "hmac.digest(" not in fn_src


def test_cli_and_settings_helpers_avoid_codeql_cleartext_logging_regressions() -> None:
    from soclens.copilot_runtime import default_oauth_scope_for_resource, default_scope_for_resource
    from soclens.core_config.settings import (
        mask_secret,
        parse_vault_ref_map,
        parse_vault_secret_map,
        redact_display_value,
    )

    assert redact_display_value("supersecrettoken") == mask_secret("supersecrettoken")
    assert parse_vault_ref_map('{"rf_api_token":"vault:a:b"}') == parse_vault_secret_map(
        '{"rf_api_token":"vault:a:b"}'
    )
    assert default_scope_for_resource(
        "https://graph.microsoft.com", auth_mode="entra_interactive", provider="m365_copilot"
    ) == default_oauth_scope_for_resource(
        "https://graph.microsoft.com", auth_mode="entra_interactive", provider="m365_copilot"
    )

    vp_src = (REPO_ROOT / "soclens" / "core_config" / "settings" / "validators_parsers.py").read_text(
        encoding="utf-8"
    )
    vp_tree = ast.parse(vp_src)
    fmt_fn = next(
        n for n in ast.walk(vp_tree) if isinstance(n, ast.FunctionDef) and n.name == "format_setting_display"
    )
    fmt_src = ast.get_source_segment(vp_src, fmt_fn) or ""
    assert "redact_display_value(" in fmt_src
    assert "mask_secret(" not in fmt_src

    cli_sec_src = (REPO_ROOT / "soclens" / "cli_commands" / "settings_secrets_db.py").read_text(
        encoding="utf-8"
    )
    assert "mask_secret(" not in cli_sec_src
    assert "parse_vault_secret_map(" not in cli_sec_src
    assert "args.secret_id" not in cli_sec_src
    assert '"secret": spec.secret' not in cli_sec_src

    cli_llm_src = (REPO_ROOT / "soclens" / "cli_commands" / "llm_splunk.py").read_text(encoding="utf-8")
    assert "default_oauth_scope_for_resource" not in cli_llm_src
    assert "cfg.ms_oauth_scope" not in cli_llm_src
