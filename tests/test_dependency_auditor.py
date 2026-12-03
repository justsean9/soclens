"""Unit tests for scripts/audit_dependencies.py and v3.3 supply-chain CI configuration."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from scripts import audit_dependencies as ad

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_offline_audit_passes_on_repository() -> None:
    report = ad.run_audit(online=False)
    assert report.ok, f"Expected 0 errors, got: {report.errors}"
    assert ad.main(["--offline"]) == 0


def test_unused_direct_dependency_fails_unless_allowlisted(tmp_path: Path) -> None:
    src = tmp_path / "pkg"
    src.mkdir()
    (src / "mod.py").write_text("import requests\n", encoding="utf-8")

    report = ad.AuditReport()
    pyproject = {
        "project": {"dependencies": ["requests>=2.31.0", "unusedpkg>=1.0"]},
        "tool": {"soclens": {"dependency_audit": {"runtime_plugin_allowlist": []}}},
    }
    ad.audit_direct_dependencies(pyproject, src, report)
    assert any("unusedpkg" in err for err in report.errors)

    report_ok = ad.AuditReport()
    pyproject["tool"]["soclens"]["dependency_audit"]["runtime_plugin_allowlist"] = ["unusedpkg"]
    ad.audit_direct_dependencies(pyproject, src, report_ok)
    assert report_ok.ok


def test_uv_lock_orphan_detection(tmp_path: Path) -> None:
    lock = tmp_path / "uv.lock"
    lock.write_text(
        """
version = 1

[[package]]
name = "soclens"
version = "3.3.0"
dependencies = [{ name = "requests" }]

[[package]]
name = "requests"
version = "2.32.0"

[[package]]
name = "orphan-pkg"
version = "0.1.0"
""",
        encoding="utf-8",
    )
    report = ad.AuditReport()
    versions = ad.audit_uv_lock_orphans(lock, report)
    assert versions["requests"] == "2.32.0"
    assert any("orphan-pkg" in err for err in report.errors)


def test_vendor_manifest_integrity_checks(tmp_path: Path) -> None:
    vdir = tmp_path / "vendor"
    (vdir / "lib").mkdir(parents=True)
    js_file = vdir / "lib" / "app.js"
    js_bytes = b"console.log('ok');\n"
    js_file.write_bytes(js_bytes)
    sha = hashlib.sha256(js_bytes).hexdigest()

    manifest_path = vdir / "VENDOR_MANIFEST.json"
    now = datetime(2026, 12, 3, tzinfo=UTC)

    def _write_manifest(pkg_overrides: dict[str, Any] | None = None, file_overrides: dict[str, Any] | None = None) -> None:
        pkg = {
            "name": "lib",
            "npm_package": "lib",
            "version": "1.0.0",
            "release_date": "2026-10-01",
            "license": "MIT",
            "files": [{"path": "lib/app.js", "sha256": sha, "size": len(js_bytes), **(file_overrides or {})}],
        }
        if pkg_overrides:
            pkg.update(pkg_overrides)
        manifest_path.write_text(json.dumps({"schema_version": 1, "packages": [pkg]}), encoding="utf-8")

    pyproject: dict[str, Any] = {
        "tool": {"soclens": {"dependency_audit": {"allowed_licenses": ["MIT"], "stale_allowlist": []}}}
    }

    # 1. Valid
    _write_manifest()
    rep = ad.AuditReport()
    ad.audit_vendor_manifest(vdir, manifest_path, pyproject, rep, now=now)
    assert rep.ok

    # 2. SHA mismatch
    _write_manifest(file_overrides={"sha256": "0" * 64})
    rep = ad.AuditReport()
    ad.audit_vendor_manifest(vdir, manifest_path, pyproject, rep, now=now)
    assert any("SHA-256 mismatch" in e for e in rep.errors)

    # 3. Missing file on disk
    _write_manifest(file_overrides={"path": "lib/missing.js"})
    rep = ad.AuditReport()
    ad.audit_vendor_manifest(vdir, manifest_path, pyproject, rep, now=now)
    assert any("missing on disk" in e for e in rep.errors)

    # 4. Disallowed license
    _write_manifest(pkg_overrides={"license": "GPL-3.0"})
    rep = ad.AuditReport()
    ad.audit_vendor_manifest(vdir, manifest_path, pyproject, rep, now=now)
    assert any("disallowed license" in e for e in rep.errors)

    # 5. Stale release_date + stale_allowlist exemption
    _write_manifest(pkg_overrides={"release_date": "2020-01-01"})
    rep = ad.AuditReport()
    ad.audit_vendor_manifest(vdir, manifest_path, pyproject, rep, now=now)
    assert any("2020-01-01" in e for e in rep.errors)

    pyproject["tool"]["soclens"]["dependency_audit"]["stale_allowlist"] = ["lib"]
    rep_exempt = ad.AuditReport()
    ad.audit_vendor_manifest(vdir, manifest_path, pyproject, rep_exempt, now=now)
    assert rep_exempt.ok

    # 6. Untracked file on disk
    _write_manifest()
    (vdir / "lib" / "extra.js").write_text("// extra", encoding="utf-8")
    rep = ad.AuditReport()
    ad.audit_vendor_manifest(vdir, manifest_path, pyproject, rep, now=now)
    assert any("Untracked vendor file" in e for e in rep.errors)


def test_online_registry_checks_and_step_summary(tmp_path: Path) -> None:
    now = datetime(2026, 12, 3, tzinfo=UTC)
    old_ts = (now - timedelta(days=900)).isoformat()
    fresh_ts = (now - timedelta(days=10)).isoformat()

    responses: dict[str, dict[str, Any]] = {
        "/pypi/yankedpkg/json": {
            "info": {"version": "1.0.0", "yanked": True},
            "releases": {"1.0.0": [{"yanked": True, "upload_time_iso_8601": fresh_ts}]},
        },
        "/pypi/pep792pkg/json": {
            "info": {"version": "2.0.0", "yanked": False, "project_status": {"status": "archived"}},
            "releases": {"2.0.0": [{"yanked": False, "upload_time_iso_8601": fresh_ts}]},
        },
        "/pypi/stalepkg/json": {
            "info": {"version": "0.5.0", "yanked": False},
            "releases": {"0.5.0": [{"yanked": False, "upload_time_iso_8601": old_ts}]},
        },
        "/v3/systems/pypi/packages/stalepkg/versions/0.5.0": {
            "relatedProjects": [{"relationType": "SOURCE_REPO", "projectKey": {"id": "repo/org/stalepkg"}}],
        },
        "/v3/projects/repo%2Forg%2Fstalepkg": {
            "archived": True,
            "scorecard": {"checks": [{"name": "Maintained", "score": 0}]},
        },
        "/old-ui": {
            "dist-tags": {"latest": "2.1.0"},
            "versions": {"1.0.0": {"deprecated": "Use @new/ui instead"}},
            "time": {"modified": fresh_ts},
        },
        "/v3/systems/npm/packages/old-ui/versions/1.0.0": {
            "relatedProjects": [{"relationType": "SOURCE_REPO", "projectKey": {"id": "repo/org/old-ui"}}],
        },
        "/v3/projects/repo%2Forg%2Fold-ui": {
            "archived": False,
            "scorecard": {"checks": [{"name": "Maintained", "score": 8}]},
        },
    }

    def fake_fetcher(url: str) -> dict[str, Any]:
        for suffix, payload in responses.items():
            if url.endswith(suffix):
                return payload
        return {}

    report = ad.AuditReport()
    pyproject: dict[str, Any] = {"tool": {"soclens": {"dependency_audit": {"stale_allowlist": []}}}}
    ad.audit_online_registries(
        ["yankedpkg", "pep792pkg", "stalepkg"],
        {"yankedpkg": "1.0.0", "pep792pkg": "2.0.0", "stalepkg": "0.5.0"},
        [{"name": "old-ui", "npm_package": "old-ui", "version": "1.0.0"}],
        pyproject,
        report,
        fetcher=fake_fetcher,
        now=now,
    )

    err_blob = "\n".join(report.errors)
    assert "yankedpkg" in err_blob and "yanked" in err_blob
    assert "pep792pkg" in err_blob and "PEP 792" in err_blob
    assert "stalepkg" in err_blob and "900d" in err_blob
    assert "stalepkg" in err_blob and "archived on deps.dev" in err_blob
    assert "old-ui@1.0.0" in err_blob and "deprecated" in err_blob

    summary_file = tmp_path / "summary.md"
    ad.write_step_summary(report, str(summary_file))
    summary_text = summary_file.read_text(encoding="utf-8")
    assert "0/10" in summary_text
    assert "8/10" in summary_text
    assert "`2.1.0`" in summary_text


def test_ci_workflows_and_dependabot_yaml_valid() -> None:
    dep_health_path = REPO_ROOT / ".github" / "workflows" / "dependency-health.yml"
    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    dependabot_path = REPO_ROOT / ".github" / "dependabot.yml"

    dep_health = yaml.safe_load(dep_health_path.read_text(encoding="utf-8"))
    ci = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
    dependabot = yaml.safe_load(dependabot_path.read_text(encoding="utf-8"))

    # Verify SHA-pinning on every `uses:` in dependency-health.yml
    uses_refs: list[str] = []
    for job in dep_health["jobs"].values():
        if "uses" in job:
            uses_refs.append(job["uses"])
        for step in job.get("steps", []):
            if "uses" in step:
                uses_refs.append(step["uses"])
    assert uses_refs, "Expected SHA-pinned actions in dependency-health.yml"
    for ref in uses_refs:
        assert re.search(r"@[0-9a-f]{40}$", ref), f"Action not SHA-pinned: {ref}"

    ci_steps = ci["jobs"]["lint-type-test"]["steps"]
    assert any("audit_dependencies.py --offline" in str(s.get("run", "")) for s in ci_steps)

    uv_update = next(u for u in dependabot["updates"] if u["package-ecosystem"] == "uv")
    assert uv_update["cooldown"]["default-days"] == 3
    assert uv_update["cooldown"]["semver-major-days"] == 7
