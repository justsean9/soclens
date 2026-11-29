"""Offline unit tests for scripts/update_security_badges.py."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "update_security_badges.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("soclens_update_security_badges", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_generate_badges_clean_zero_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_module()

    def fake_api(endpoint: str) -> list[dict[str, Any]]:
        if "code-scanning/alerts" in endpoint:
            return [
                {"state": "fixed", "tool": {"name": "CodeQL"}, "rule": {"security_severity_level": "high"}},
                {"state": "dismissed", "tool": {"name": "CodeQL"}, "rule": {"severity": "warning"}},
                {"state": "open", "tool": {"name": "Scorecard"}, "rule": {"severity": "warning"}},
            ]
        if "code-scanning/analyses" in endpoint:
            return [
                {"tool": {"name": "CodeQL"}, "category": "/language:swift", "created_at": "2026-11-29T05:03:41Z"},
                {"tool": {"name": "CodeQL"}, "category": "/language:python", "created_at": "2026-11-29T04:55:05Z"},
                {"tool": {"name": "CodeQL"}, "category": "/language:actions", "created_at": "2026-11-29T04:53:20Z"},
                {"tool": {"name": "Scorecard"}, "category": "Scorecard", "created_at": "2026-11-29T05:05:00Z"},
            ]
        if "dependabot/alerts" in endpoint:
            return [
                {"state": "fixed", "security_advisory": {"severity": "high"}},
            ]
        if "/pulls?" in endpoint:
            return [
                {"user": {"login": "contributor"}},
            ]
        raise AssertionError(f"Unexpected endpoint: {endpoint}")

    monkeypatch.setattr(mod, "_gh_api_paginated", fake_api)

    out_dir = tmp_path / "badges"
    mod.generate_badges("org/repo", out_dir)

    codeql_alerts = json.loads((out_dir / "codeql-alerts.json").read_text(encoding="utf-8"))
    assert codeql_alerts["label"] == "CodeQL Alerts"
    assert codeql_alerts["message"] == "0 open"
    assert codeql_alerts["color"] == "brightgreen"

    coverage = json.loads((out_dir / "codeql-coverage.json").read_text(encoding="utf-8"))
    assert coverage["message"] == "Python · Swift · Actions"
    assert coverage["color"] == "blue"

    dep_alerts = json.loads((out_dir / "dependabot-alerts.json").read_text(encoding="utf-8"))
    assert dep_alerts["message"] == "0 open"
    assert dep_alerts["color"] == "brightgreen"
    assert dep_alerts["namedLogo"] == "dependabot"

    dep_updates = json.loads((out_dir / "dependabot-updates.json").read_text(encoding="utf-8"))
    assert dep_updates["message"] == "up to date"
    assert dep_updates["color"] == "brightgreen"

    readme = (out_dir / "README.md").read_text(encoding="utf-8")
    assert "`0 open`" in readme
    assert "`1`" in readme
    assert "2026-11-29T05:03:41Z" in readme


def test_generate_badges_reports_open_alerts_and_prs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_module()

    def fake_api(endpoint: str) -> list[dict[str, Any]]:
        if "code-scanning/alerts" in endpoint:
            return [
                {"state": "open", "tool": {"name": "CodeQL"}, "rule": {"security_severity_level": "high"}},
                {"state": "open", "tool": {"name": "CodeQL"}, "rule": {"security_severity_level": "medium"}},
            ]
        if "code-scanning/analyses" in endpoint:
            return []
        if "dependabot/alerts" in endpoint:
            return [
                {"state": "open", "security_advisory": {"severity": "critical"}},
            ]
        if "/pulls?" in endpoint:
            return [
                {"user": {"login": "dependabot[bot]"}},
                {"user": {"login": "dependabot[bot]"}},
            ]
        raise AssertionError(f"Unexpected endpoint: {endpoint}")

    monkeypatch.setattr(mod, "_gh_api_paginated", fake_api)

    out_dir = tmp_path / "badges"
    mod.generate_badges("org/repo", out_dir)

    codeql_alerts = json.loads((out_dir / "codeql-alerts.json").read_text(encoding="utf-8"))
    assert codeql_alerts["message"] == "2 open (1 high)"
    assert codeql_alerts["color"] == "red"

    dep_alerts = json.loads((out_dir / "dependabot-alerts.json").read_text(encoding="utf-8"))
    assert dep_alerts["message"] == "1 open (1 critical)"
    assert dep_alerts["color"] == "critical"

    dep_updates = json.loads((out_dir / "dependabot-updates.json").read_text(encoding="utf-8"))
    assert dep_updates["message"] == "2 open PRs"
    assert dep_updates["color"] == "blue"


def test_generate_badges_rejects_invalid_repo(tmp_path: Path) -> None:
    mod = _load_module()
    with pytest.raises(ValueError, match="Invalid GitHub repository slug"):
        mod.generate_badges("not a repo/slug!", tmp_path)
