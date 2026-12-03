#!/usr/bin/env python3
"""Stdlib-only dependency health, lockfile reachability, and vendor integrity auditor."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import sys
import tomllib
import urllib.parse
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"
UV_LOCK_PATH = REPO_ROOT / "uv.lock"
VENDOR_DIR = REPO_ROOT / "soclens" / "web" / "static" / "vendor"
VENDOR_MANIFEST_PATH = VENDOR_DIR / "VENDOR_MANIFEST.json"
STALE_MAX_DAYS = 730

DIST_TO_IMPORT_MAP: dict[str, set[str]] = {
    "argon2-cffi": {"argon2"},
    "beautifulsoup4": {"bs4"},
    "diskcache-community": {"diskcache_community"},
    "google-re2": {"re2"},
    "ioc-fanger": {"ioc_fanger"},
    "pillow": {"PIL"},
    "pymysql": {"pymysql"},
    "pysigma": {"sigma"},
    "python-dateutil": {"dateutil"},
    "python-frontmatter": {"frontmatter"},
    "pyyaml": {"yaml"},
    "rich-argparse": {"rich_argparse"},
    "sqlalchemy": {"sqlalchemy"},
    "sqlite-vec": {"sqlite_vec"},
    "toon-format": {"toon_format"},
}
_REQ_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")


def _norm_dist(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).strip().lower()


def _parse_req_name(spec: str) -> str:
    m = _REQ_NAME_RE.match(spec.strip())
    return _norm_dist(m.group(1)) if m else _norm_dist(spec)


@dataclass
class AuditReport:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    summary_rows: list[tuple[str, str, str, str, str, str, str]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


def collect_imported_modules(src_root: Path) -> set[str]:
    """Walk Python files under `src_root` and return all top-level imported module names."""
    imported: set[str] = set()
    for py_file in sorted(src_root.rglob("*.py")):
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
    return imported


def audit_direct_dependencies(pyproject: dict[str, Any], src_root: Path, report: AuditReport) -> list[str]:
    """Verify every direct `[project.dependencies]` entry is imported or allowlisted."""
    deps_raw = pyproject.get("project", {}).get("dependencies", [])
    audit_cfg = pyproject.get("tool", {}).get("soclens", {}).get("dependency_audit", {})
    allowlist = {_norm_dist(x) for x in audit_cfg.get("runtime_plugin_allowlist", [])}
    imported_lower = {m.lower() for m in collect_imported_modules(src_root)}
    direct_dists: list[str] = []

    for spec in deps_raw:
        dist = _parse_req_name(spec)
        direct_dists.append(dist)
        if dist in allowlist:
            continue
        candidates = {c.lower() for c in DIST_TO_IMPORT_MAP.get(dist, {dist.replace("-", "_")})}
        if not (candidates & imported_lower):
            report.errors.append(
                f"Unused direct dependency in pyproject.toml: '{dist}' (expected import {sorted(candidates)})"
            )
    return direct_dists


def audit_uv_lock_orphans(uv_lock_path: Path, report: AuditReport) -> dict[str, str]:
    """Verify every `[[package]]` in `uv.lock` is reachable from `soclens`."""
    if not uv_lock_path.exists():
        report.errors.append(f"Missing lockfile: {uv_lock_path}")
        return {}

    lock_data = tomllib.loads(uv_lock_path.read_text(encoding="utf-8"))
    graph: dict[str, set[str]] = {}
    versions: dict[str, str] = {}
    for pkg in lock_data.get("package", []):
        name = _norm_dist(pkg.get("name", ""))
        if not name:
            continue
        versions[name] = str(pkg.get("version", ""))
        edges = {_norm_dist(d.get("name", "")) for d in pkg.get("dependencies", [])}
        for key in ("optional-dependencies", "dev-dependencies"):
            for group_deps in pkg.get(key, {}).values():
                edges.update(_norm_dist(d.get("name", "")) for d in group_deps)
        graph.setdefault(name, set()).update(edges - {""})

    if "soclens" not in graph:
        report.errors.append("Root package 'soclens' not found in uv.lock")
        return versions

    visited: set[str] = set()
    queue: deque[str] = deque(["soclens"])
    while queue:
        cur = queue.popleft()
        if cur not in visited:
            visited.add(cur)
            queue.extend(graph.get(cur, ()) - visited)

    for orphan in sorted(set(graph) - visited):
        report.errors.append(f"Orphan package in uv.lock unreachable from soclens: '{orphan}'")
    return versions


def _license_allowed(license_expr: str, allowed: set[str]) -> bool:
    if not license_expr.strip():
        return False
    parts = [p.strip() for p in re.split(r"\s+(?:OR|AND)\s+", license_expr)]
    return any(p in allowed for p in parts) if "OR" in license_expr else all(p in allowed for p in parts)


def audit_vendor_manifest(
    vendor_dir: Path,
    manifest_path: Path,
    pyproject: dict[str, Any],
    report: AuditReport,
    *,
    max_age_days: int = STALE_MAX_DAYS,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Check bijective vendor files, SHA-256 hashes, file sizes, licenses, and release age."""
    if not manifest_path.exists():
        report.errors.append(f"Missing vendor manifest: {manifest_path}")
        return []

    audit_cfg = pyproject.get("tool", {}).get("soclens", {}).get("dependency_audit", {})
    allowed_licenses = set(audit_cfg.get("allowed_licenses", []))
    stale_allowlist = {_norm_dist(x) for x in audit_cfg.get("stale_allowlist", [])}
    packages = json.loads(manifest_path.read_text(encoding="utf-8")).get("packages", [])
    manifest_files: set[Path] = set()
    ref_now = now or datetime.now(UTC)

    for pkg in packages:
        name, lic = str(pkg.get("name", "<unknown>")), str(pkg.get("license", ""))
        if allowed_licenses and not _license_allowed(lic, allowed_licenses):
            report.errors.append(f"Vendor package '{name}' has disallowed license '{lic}'")
        rel_date_str = str(pkg.get("release_date", ""))
        if rel_date_str:
            try:
                rel_dt = datetime.strptime(rel_date_str, "%Y-%m-%d").replace(tzinfo=UTC)
                age_days = (ref_now - rel_dt).days
                if age_days > max_age_days and _norm_dist(name) not in stale_allowlist:
                    report.errors.append(f"Vendor package '{name}' release_date {rel_date_str} is {age_days}d old (> {max_age_days}d)")
            except ValueError:
                report.errors.append(f"Vendor package '{name}' invalid release_date '{rel_date_str}'")

        for fentry in pkg.get("files", []):
            rel = str(fentry.get("path", ""))
            fpath = (vendor_dir / rel).resolve()
            manifest_files.add(fpath)
            if not fpath.is_file():
                report.errors.append(f"Vendor manifest file missing on disk: {rel}")
                continue
            data = fpath.read_bytes()
            actual_sha = hashlib.sha256(data).hexdigest()
            if actual_sha != str(fentry.get("sha256", "")):
                report.errors.append(f"Vendor SHA-256 mismatch for {rel}: expected {fentry.get('sha256')}, got {actual_sha}")
            if isinstance(fentry.get("size"), int) and len(data) != fentry["size"]:
                report.errors.append(f"Vendor size mismatch for {rel}: expected {fentry['size']}, got {len(data)}")

    ignored = {"VENDOR_MANIFEST.json", "THIRD_PARTY_LICENSES.md"}
    disk_files = {p.resolve() for p in vendor_dir.rglob("*") if p.is_file() and p.name not in ignored}
    for extra in sorted(disk_files - manifest_files):
        report.errors.append(f"Untracked vendor file not in VENDOR_MANIFEST.json: {extra.relative_to(vendor_dir)}")
    return packages


def _fetch_json(url: str, timeout: float = 10.0) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": "soclens-dependency-auditor/3.3"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return json.loads(resp.read().decode("utf-8"))


def _parse_iso_dt(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None
    except ValueError:
        return None


def _query_deps_dev(system: str, pkg_name: str, version: str, fetcher: Any) -> tuple[bool, str]:
    """Return `(is_archived, scorecard_maintained_str)` from deps.dev v3."""
    enc_pkg = urllib.parse.quote(pkg_name, safe="")
    enc_ver = urllib.parse.quote(version, safe="") if version else ""
    url = f"https://api.deps.dev/v3/systems/{system}/packages/{enc_pkg}" + (f"/versions/{enc_ver}" if enc_ver else "")
    related = fetcher(url).get("relatedProjects", [])
    proj_id = next((str(r.get("projectKey", {}).get("id", "")) for r in related if r.get("relationType") == "SOURCE_REPO"), "")
    if not proj_id:
        return False, "-"
    proj = fetcher(f"https://api.deps.dev/v3/projects/{urllib.parse.quote(proj_id, safe='')}")
    maintained = next((f"{c.get('score', '-')}/10" for c in proj.get("scorecard", {}).get("checks", []) if c.get("name") == "Maintained"), "-")
    return bool(proj.get("archived", False)), maintained


def audit_online_registries(
    direct_dists: list[str],
    lock_versions: dict[str, str],
    vendor_packages: list[dict[str, Any]],
    pyproject: dict[str, Any],
    report: AuditReport,
    *,
    fail_on_archived: bool = True,
    max_age_days: int = STALE_MAX_DAYS,
    fetcher: Any = _fetch_json,
    now: datetime | None = None,
) -> None:
    """Check PyPI, npm, and deps.dev v3 for yanked, deprecated, archived, or stale packages."""
    audit_cfg = pyproject.get("tool", {}).get("soclens", {}).get("dependency_audit", {})
    stale_allowlist = {_norm_dist(x) for x in audit_cfg.get("stale_allowlist", [])}
    ref_now = now or datetime.now(UTC)

    for dist in direct_dists:
        ver = lock_versions.get(dist, "")
        latest_ver, age_str, maintained, status = ver, "unknown", "-", "ok"
        try:
            pypi = fetcher(f"https://pypi.org/pypi/{urllib.parse.quote(dist)}/json")
            info = pypi.get("info", {})
            latest_ver = str(info.get("version", ver))
            pep792 = str(
                (info.get("project_status") or info.get("projectStatus") or {}).get("status", "")
            ).lower()
            if pep792 in {"archived", "deprecated", "quarantined"} and dist not in stale_allowlist:
                report.errors.append(f"PyPI package '{dist}' has PEP 792 status '{pep792}'")
                status = pep792
            if info.get("yanked") or (
                ver and (rels := pypi.get("releases", {}).get(ver, [])) and all(f.get("yanked") for f in rels)
            ):
                report.errors.append(f"PyPI package '{dist}' ({ver or latest_ver}) is yanked")
                status = "yanked"
            latest_files = pypi.get("releases", {}).get(latest_ver, [])
            dt = _parse_iso_dt(str(latest_files[-1].get("upload_time_iso_8601", "")) if latest_files else "")
            if dt is not None:
                age_days = (ref_now - dt).days
                age_str = f"{age_days}d"
                if age_days > max_age_days and dist not in stale_allowlist:
                    report.errors.append(f"PyPI package '{dist}' last released {age_days}d ago (> {max_age_days}d)")
                    status = "stale"
        except Exception as exc:  # noqa: BLE001
            report.warnings.append(f"Online PyPI check failed for '{dist}': {exc}")

        try:
            archived, maintained = _query_deps_dev("pypi", dist, ver or latest_ver, fetcher)
            if archived and fail_on_archived and dist not in stale_allowlist:
                report.errors.append(f"Source repository for PyPI package '{dist}' is archived on deps.dev")
                status = "archived"
        except Exception:  # noqa: BLE001
            pass
        report.summary_rows.append(("pypi", dist, ver or latest_ver, latest_ver, age_str, maintained, status))

    for pkg in vendor_packages:
        npm_name, ver = str(pkg.get("npm_package", "")), str(pkg.get("version", ""))
        if not npm_name:
            continue
        latest_ver, age_str, maintained, status = ver, "unknown", "-", "ok"
        try:
            npm = fetcher(f"https://registry.npmjs.org/{urllib.parse.quote(npm_name, safe='@/')}")
            latest_ver = str(npm.get("dist-tags", {}).get("latest", ver))
            ver_meta = npm.get("versions", {}).get(ver, {})
            if npm.get("deprecated") or ver_meta.get("deprecated"):
                msg = ver_meta.get("deprecated") or npm.get("deprecated")
                report.errors.append(f"npm package '{npm_name}@{ver}' is deprecated: {msg}")
                status = "deprecated"
            dt = _parse_iso_dt(str(npm.get("time", {}).get("modified", "")))
            if dt is not None:
                age_days = (ref_now - dt).days
                age_str = f"{age_days}d"
                if age_days > max_age_days and _norm_dist(npm_name) not in stale_allowlist:
                    report.errors.append(f"npm package '{npm_name}' last modified {age_days}d ago (> {max_age_days}d)")
                    status = "stale"
        except Exception as exc:  # noqa: BLE001
            report.warnings.append(f"Online npm check failed for '{npm_name}': {exc}")

        try:
            archived, maintained = _query_deps_dev("npm", npm_name, ver, fetcher)
            if archived and fail_on_archived and _norm_dist(npm_name) not in stale_allowlist:
                report.errors.append(f"Source repository for npm package '{npm_name}' is archived on deps.dev")
                status = "archived"
        except Exception:  # noqa: BLE001
            pass
        report.summary_rows.append(("npm", npm_name, ver, latest_ver, age_str, maintained, status))


def write_step_summary(report: AuditReport, summary_path: str | None = None) -> None:
    """Write a Markdown dependency health summary to `$GITHUB_STEP_SUMMARY` when configured."""
    target = summary_path if summary_path is not None else os.environ.get("GITHUB_STEP_SUMMARY", "")
    if not target:
        return
    lines = ["## SOCLens Dependency Health Audit", "", f"- Errors: **{len(report.errors)}**", f"- Warnings: **{len(report.warnings)}**", ""]
    if report.summary_rows:
        lines.extend([
            "| Ecosystem | Package | Pinned | Latest | Age | Scorecard Maintained | Status |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ])
        for eco, pkg, ver, latest, age, maint, status in report.summary_rows:
            lines.append(f"| {eco} | `{pkg}` | `{ver}` | `{latest}` | {age} | {maint} | {status} |")
        lines.append("")
    if report.errors:
        lines.extend(["### Errors", *(f"- {err}" for err in report.errors), ""])
    Path(target).write_text("\n".join(lines), encoding="utf-8")


def run_audit(*, online: bool = False, fail_on_archived: bool = True, max_age_days: int = STALE_MAX_DAYS) -> AuditReport:
    report = AuditReport()
    pyproject = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    direct_dists = audit_direct_dependencies(pyproject, REPO_ROOT / "soclens", report)
    lock_versions = audit_uv_lock_orphans(UV_LOCK_PATH, report)
    vendor_packages = audit_vendor_manifest(VENDOR_DIR, VENDOR_MANIFEST_PATH, pyproject, report, max_age_days=max_age_days)
    if online:
        audit_online_registries(direct_dists, lock_versions, vendor_packages, pyproject, report, fail_on_archived=fail_on_archived, max_age_days=max_age_days)
    write_step_summary(report)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SOCLens dependency health & manifest auditor")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--offline", action="store_true", help="Run offline AST, lockfile, and vendor SHA checks")
    mode.add_argument("--online", action="store_true", help="Run offline checks plus PyPI/npm/deps.dev checks")
    parser.add_argument("--fail-on-archived", action="store_true", default=True, help="Fail if upstream repo is archived")
    parser.add_argument("--max-release-age-days", "--max-direct-stale-days", dest="max_age_days", type=int, default=STALE_MAX_DAYS)
    args = parser.parse_args(argv)

    report = run_audit(online=bool(args.online), fail_on_archived=bool(args.fail_on_archived), max_age_days=args.max_age_days)
    for w in report.warnings:
        print(f"WARN: {w}", file=sys.stderr)
    for e in report.errors:
        print(f"ERROR: {e}", file=sys.stderr)
    if report.ok:
        print(f"DEPENDENCY AUDIT OK ({'online' if args.online else 'offline'}): 0 errors, {len(report.warnings)} warnings.")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
