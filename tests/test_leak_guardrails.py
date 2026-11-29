"""Tests for the repository anti-leak guardrail scanner (scripts/check_leaks.py)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCANNER_PATH = REPO_ROOT / "scripts" / "check_leaks.py"


def _load_scanner():
    spec = importlib.util.spec_from_file_location("soclens_check_leaks", SCANNER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_repository_has_no_leak_guard_violations() -> None:
    """The entire tracked repository must pass scripts/check_leaks.py with zero findings."""
    scanner = _load_scanner()
    findings = scanner.scan_repository(REPO_ROOT, staged_only=False)
    assert findings == [], f"Leak guard violations found: {findings}"


def test_leak_guard_blocks_real_domains_and_emails_in_tests() -> None:
    """Non-RFC-2606 domains in test URLs or emails must be rejected."""
    scanner = _load_scanner()

    url_findings = scanner.scan_text(
        "tests/test_sample.py",
        'url = "https://realclientwealth.com/wp-content/uploads/logo.png"\n',
    )
    assert any(f.kind == "non_rfc2606_test_domain" for f in url_findings)

    email_findings = scanner.scan_text(
        "tests/test_sample.py",
        'assignee = "analyst@realclientbank.org"\n',
    )
    assert any(f.kind == "non_rfc2606_test_email" for f in email_findings)

    # RFC 2606 reserved domains must pass cleanly
    safe_findings = scanner.scan_text(
        "tests/test_sample.py",
        (
            'url1 = "https://bank.example/logo.png"\n'
            'url2 = "https://portal.example.test/login"\n'
            'email = "soc@org.example"\n'
            'host = "https://internal.corp.local/api"\n'
        ),
    )
    assert safe_findings == []


def test_leak_guard_blocks_secrets_forbidden_files_and_denylist() -> None:
    """Live secrets, sensitive filenames, and local denylist matches must be rejected."""
    scanner = _load_scanner()

    fake_gh_pat = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
    secret_findings = scanner.scan_text("soclens/module.py", f'TOKEN = "{fake_gh_pat}"\n')
    assert any(f.kind == "potential_secret" for f in secret_findings)

    pem_findings = scanner.scan_text(
        "soclens/module.py",
        "-----BEGIN " + "PRIVATE KEY-----\n",
    )
    assert any(f.kind == "potential_secret" for f in pem_findings)

    file_findings = scanner.scan_text("brands.csv", "domain\n")
    assert any(f.kind == "forbidden_file" for f in file_findings)

    deny_findings = scanner.scan_text(
        "soclens/notes.py",
        'note = "mentions privateclientdomain"\n',
        denylist=["privateclientdomain"],
    )
    assert any(f.kind == "denylist_match" for f in deny_findings)

    home_findings = scanner.scan_text(
        "docs/ARCH.md",
        "Checked local folder `/home/ubuntu/.hermes/hermes-agent` and `/Users/alice/dev`.\n",
    )
    assert len([f for f in home_findings if f.kind == "local_home_path"]) == 2

    safe_home_findings = scanner.scan_text(
        "tests/test_sample.py",
        'p = r"C:\\Users\\jdoe\\AppData\\Local\\Temp\\x.exe"\n',
    )
    assert safe_home_findings == []

    fake_gl_pat = "glpat-" + "AbCdEfGhIjKlMnOpQrSt"
    gl_findings = scanner.scan_text("soclens/cfg.py", f'GITLAB_TOKEN = "{fake_gl_pat}"\n')
    assert any(f.kind == "potential_secret" for f in gl_findings)

    fake_slack = "https://hooks.slack.com/services/" + "T0123456/B0123456/AbCdEfGhIjKlMnOpQr"
    slack_findings = scanner.scan_text("soclens/cfg.py", f'HOOK = "{fake_slack}"\n')
    assert any(f.kind == "potential_secret" for f in slack_findings)


def test_leak_guard_scans_git_diff_range(tmp_path: Path) -> None:
    """scan_git_diff catches secrets introduced in commit diffs."""
    import subprocess

    scanner = _load_scanner()
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["git", "config", "user.email", "ci@org.example"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "CI"], cwd=tmp_path, check=True)
    f = tmp_path / "app.py"
    f.write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_path, check=True, stdout=subprocess.DEVNULL)

    fake_key = "ghp_" + "X9y8Z7w6V5u4T3s2R1q0P9o8N7m6L5k4"
    f.write_text(f'TOKEN = "{fake_key}"\n', encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-m", "add secret"], cwd=tmp_path, check=True, stdout=subprocess.DEVNULL)

    findings = scanner.scan_git_diff(tmp_path, "HEAD~1..HEAD")
    assert any(item.kind == "potential_secret" and item.path == "app.py" for item in findings)


def test_leak_guard_loads_global_and_repo_denylist_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """load_local_denylist merges env var, repo file, and ~/.config/soclens/leak_denylist.txt."""
    scanner = _load_scanner()
    fake_home = tmp_path / "home"
    global_file = fake_home / ".config" / "soclens" / "leak_denylist.txt"
    global_file.parent.mkdir(parents=True)
    global_file.write_text("# private terms\nGlobalSecretTerm\n", encoding="utf-8")

    fake_repo = tmp_path / "repo"
    fake_repo.mkdir()
    (fake_repo / ".soclens_leak_denylist.txt").write_text("RepoSecretTerm\n", encoding="utf-8")

    monkeypatch.setenv("SOCLENS_LEAK_DENYLIST", "EnvSecretTerm")
    monkeypatch.delenv("SOCLENS_LEAK_DENYLIST_FILE", raising=False)
    monkeypatch.setattr(Path, "home", lambda: fake_home)

    terms = scanner.load_local_denylist(fake_repo)
    assert terms == ["envsecretterm", "globalsecretterm", "reposecretterm"]

    override_file = tmp_path / "custom_deny.txt"
    override_file.write_text("OverrideTerm\n", encoding="utf-8")
    monkeypatch.setenv("SOCLENS_LEAK_DENYLIST_FILE", str(override_file))
    override_terms = scanner.load_local_denylist(fake_repo)
    assert "overrideterm" in override_terms
    assert "globalsecretterm" not in override_terms


