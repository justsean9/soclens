#!/usr/bin/env python3
"""Linux Rust, UI, and Tauri v2 build runner for justcatchy (stdlib-only)."""

from __future__ import annotations

import argparse
import io
import json
import math
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, TextIO

try:
    from . import contract, worker_common
except ImportError:  # pragma: no cover - direct CLI invocation
    _THIS_DIR = str(Path(__file__).resolve().parent)
    if _THIS_DIR not in sys.path:
        sys.path.insert(0, _THIS_DIR)
    import contract  # type: ignore[no-redef]
    import worker_common  # type: ignore[no-redef]

LINUX_BUNDLES = frozenset({"appimage", "deb"})
LINUX_REQUIRED_PKG_CONFIG = (
    "webkit2gtk-4.1",
    "javascriptcoregtk-4.1",
    "gtk+-3.0",
    "libsoup-3.0",
    "librsvg-2.0",
    "openssl",
    "dbus-1",
)
DEFAULT_WORK_ROOT = Path.home() / ".cache" / "soclens-peer-builds"


def _pkg_config_exists(lib: str) -> bool:
    if shutil.which("pkg-config") is None:
        return False
    proc = subprocess.run(["pkg-config", "--exists", lib], capture_output=True, text=True, timeout=10.0, check=False)
    return proc.returncode == 0


def check_linux_prereqs(
    mode: str,
    requested_bundles: Sequence[str],
    *,
    worktree_dir: Path | None = None,
) -> tuple[list[str], list[str], list[str]]:
    """Check Linux toolchain, WebKitGTK 4.1 libraries, and requested bundle tools."""
    missing: list[str] = []
    warnings: list[str] = []
    for tool in ("git", "rustc", "cargo", "node", "pkg-config"):
        if shutil.which(tool) is None:
            missing.append(tool)
    if shutil.which("npm") is None and shutil.which("pnpm") is None:
        missing.append("npm_or_pnpm")
    for lib in LINUX_REQUIRED_PKG_CONFIG:
        if not _pkg_config_exists(lib):
            missing.append(lib)
    if not (_pkg_config_exists("ayatana-appindicator3-0.1") or _pkg_config_exists("appindicator3-0.1")):
        missing.append("appindicator3")

    available_bundles: list[str] = []
    if shutil.which("dpkg-deb") is not None:
        available_bundles.append("deb")
    if shutil.which("patchelf") is not None:
        available_bundles.append("appimage")

    if mode == "full":
        if "appimage" in requested_bundles and "appimage" not in available_bundles:
            missing.append("patchelf")
        if "deb" in requested_bundles and "deb" not in available_bundles:
            missing.append("dpkg-deb")
        if not requested_bundles and not available_bundles:
            warnings.append("Neither patchelf nor dpkg-deb installed; will run `tauri build --no-bundle`")
        if worktree_dir is not None and resolve_tauri_cmd(worktree_dir) is None:
            missing.append("tauri_cli")
    return missing, available_bundles, warnings


def resolve_tauri_cmd(worktree_dir: Path) -> list[str] | None:
    """Locate the Tauri v2 CLI executable using explicit argv (no shell)."""
    local_bin = worktree_dir / "ui" / "node_modules" / ".bin" / "tauri"
    if local_bin.is_file() and os.access(local_bin, os.X_OK):
        return [str(local_bin)]
    if shutil.which("cargo-tauri") is not None:
        return ["cargo", "tauri"]
    if shutil.which("tauri") is not None:
        return ["tauri"]
    return None


def _build_plan(mode: str, requested_bundles: Sequence[str], available_bundles: Sequence[str]) -> list[dict[str, Any]]:
    effective_bundles = list(requested_bundles) if requested_bundles else list(available_bundles)
    tauri_status = "planned" if mode == "full" else "skipped"
    return [
        {"name": "prereq_check", "status": "planned", "duration_s": 0.0},
        {"name": "git_sync", "status": "planned", "duration_s": 0.0},
        {"name": "ui_verify", "status": "planned", "duration_s": 0.0},
        {"name": "rust_verify", "status": "planned", "duration_s": 0.0},
        {"name": "tauri_bundle", "status": tauri_status, "duration_s": 0.0, "bundles": effective_bundles},
    ]


def collect_linux_artifacts(
    *,
    cargo_target_dir: Path,
    artifacts_dir: Path,
    bundles: Sequence[str],
    no_bundle: bool,
) -> list[dict[str, Any]]:
    """Collect produced Linux Tauri bundle or binary artifacts and write SHA256SUMS.txt."""
    found: list[tuple[str, Path]] = []
    bundle_root = cargo_target_dir / "release" / "bundle"
    if "deb" in bundles:
        deb_dir = bundle_root / "deb"
        if deb_dir.is_dir():
            found.extend(("deb", p) for p in sorted(deb_dir.glob("*.deb")) if p.is_file())
    if "appimage" in bundles:
        app_dir = bundle_root / "appimage"
        if app_dir.is_dir():
            found.extend(("appimage", p) for p in sorted(app_dir.glob("*.AppImage")) if p.is_file())
    if no_bundle or not found:
        for bin_name in ("soclens-app", "soclens"):
            candidate = cargo_target_dir / "release" / bin_name
            if candidate.is_file():
                found.append(("binary", candidate))
                break

    records: list[dict[str, Any]] = []
    checksum_lines: list[str] = []
    for kind, src in found:
        copied = worker_common.copy_artifact_0644(src, artifacts_dir)
        digest = worker_common.sha256_file(copied)
        records.append({
            "bundle": kind,
            "filename": copied.name,
            "sha256": digest,
            "bytes": copied.stat().st_size,
            "relpath": f"artifacts/{copied.name}",
        })
        checksum_lines.append(f"{digest}  {copied.name}")
    if checksum_lines:
        worker_common.write_text_0600_atomic(artifacts_dir / "SHA256SUMS.txt", "\n".join(checksum_lines) + "\n")
    return records


def _run_ui_verify(worktree_dir: Path, log_fh: TextIO, timeout_s: float) -> tuple[contract.ExitCode, dict[str, int], str | None]:
    ui_dir = worktree_dir / "ui"
    if not (ui_dir / "package.json").is_file():
        return contract.ExitCode.OK, {"passed": 0, "failed": 0, "skipped": 0}, None
    if not (ui_dir / "node_modules").is_dir():
        rc, _, _ = worker_common.run_logged_cmd(
            ["npm", "--prefix", "ui", "ci", "--no-audit", "--no-fund"],
            cwd=worktree_dir,
            log_fh=log_fh,
            timeout_s=timeout_s,
        )
        if rc != 0:
            return contract.ExitCode.BUILD_FAILED, {"passed": 0, "failed": 0, "skipped": 0}, "npm --prefix ui ci failed"
    rc, _, _ = worker_common.run_logged_cmd(
        ["npm", "--prefix", "ui", "run", "typecheck"], cwd=worktree_dir, log_fh=log_fh, timeout_s=timeout_s
    )
    if rc != 0:
        return contract.ExitCode.BUILD_FAILED, {"passed": 0, "failed": 0, "skipped": 0}, "UI typecheck failed"
    rc, test_out, _ = worker_common.run_logged_cmd(
        ["npm", "--prefix", "ui", "test", "--", "--testTimeout=15000"], cwd=worktree_dir, log_fh=log_fh, timeout_s=timeout_s
    )
    ui_counts = worker_common.parse_vitest_counts(test_out)
    if rc != 0:
        return contract.ExitCode.TEST_FAILED, ui_counts, "UI test suite failed"
    rc, _, _ = worker_common.run_logged_cmd(
        ["npm", "--prefix", "ui", "run", "build"], cwd=worktree_dir, log_fh=log_fh, timeout_s=timeout_s
    )
    if rc != 0:
        return contract.ExitCode.BUILD_FAILED, ui_counts, "UI production build failed"
    return contract.ExitCode.OK, ui_counts, None


def _run_rust_verify(
    worktree_dir: Path, log_fh: TextIO, env: dict[str, str], timeout_s: float
) -> tuple[contract.ExitCode, dict[str, int], str | None]:
    empty = {"passed": 0, "failed": 0, "ignored": 0, "filtered_out": 0, "suites": 0}
    rc, _, _ = worker_common.run_logged_cmd(
        ["cargo", "check", "--workspace", "--all-targets"], cwd=worktree_dir, log_fh=log_fh, env=env, timeout_s=timeout_s
    )
    if rc != 0:
        return contract.ExitCode.BUILD_FAILED, empty, "cargo check --workspace --all-targets failed"
    rc, test_out, _ = worker_common.run_logged_cmd(
        ["cargo", "test", "--workspace"], cwd=worktree_dir, log_fh=log_fh, env=env, timeout_s=timeout_s
    )
    counts = worker_common.parse_cargo_test_counts(test_out)
    if rc != 0:
        return contract.ExitCode.TEST_FAILED, counts, "cargo test --workspace failed"
    rc, arch_out, _ = worker_common.run_logged_cmd(
        ["cargo", "test", "-p", "soclens-arch-tests"], cwd=worktree_dir, log_fh=log_fh, env=env, timeout_s=timeout_s
    )
    arch_counts = worker_common.parse_cargo_test_counts(arch_out)
    counts["arch_passed"] = arch_counts["passed"]
    counts["arch_failed"] = arch_counts["failed"]
    if rc != 0:
        return contract.ExitCode.TEST_FAILED, counts, "cargo test -p soclens-arch-tests failed"
    return contract.ExitCode.OK, counts, None


def _run_tauri_bundle(
    *,
    worktree_dir: Path,
    cargo_target_dir: Path,
    artifacts_dir: Path,
    requested_bundles: Sequence[str],
    available_bundles: Sequence[str],
    log_fh: TextIO,
    env: dict[str, str],
    timeout_s: float,
) -> tuple[contract.ExitCode, list[dict[str, Any]], str | None]:
    tauri_cmd = resolve_tauri_cmd(worktree_dir)
    if tauri_cmd is None:
        return contract.ExitCode.PREREQ_MISSING, [], "Tauri CLI not found after UI setup"
    effective_bundles = list(requested_bundles) if requested_bundles else list(available_bundles)
    no_bundle = not effective_bundles
    override_cfg = json.dumps({"build": {"beforeBuildCommand": ""}})
    cmd = [*tauri_cmd, "build", "--config", override_cfg]
    cmd.extend(["--no-bundle"] if no_bundle else ["--bundles", ",".join(effective_bundles)])
    rc, _, _ = worker_common.run_logged_cmd(cmd, cwd=worktree_dir, log_fh=log_fh, env=env, timeout_s=timeout_s)
    if rc != 0:
        return contract.ExitCode.BUILD_FAILED, [], "Linux Tauri GUI build failed"
    artifacts = collect_linux_artifacts(
        cargo_target_dir=cargo_target_dir,
        artifacts_dir=artifacts_dir,
        bundles=effective_bundles,
        no_bundle=no_bundle,
    )
    if not artifacts:
        return contract.ExitCode.BUILD_FAILED, [], "Tauri build completed but produced zero Linux artifacts"
    return contract.ExitCode.OK, artifacts, None


def execute_linux_run(
    *,
    run_id: str,
    peer: str,
    mode: str,
    git_ref: str,
    git_commit: str | None,
    repo_dir: Path | None,
    repo_url: str | None,
    requested_bundles: Sequence[str],
    output_dir: Path,
    work_root: Path,
    cargo_target_dir: Path | None,
    unsigned: bool,
    keep_worktree: bool,
    step_timeout_s: float,
) -> dict[str, Any]:
    """Execute the Linux build/test workflow and write redacted outputs."""
    started = time.monotonic()
    worker_common.ensure_dir_0700(output_dir)
    logs_dir = worker_common.ensure_dir_0700(output_dir / "logs")
    artifacts_dir = worker_common.ensure_dir_0700(output_dir / "artifacts")
    log_path = logs_dir / "worker.log"
    result_path = output_dir / "worker-result.json"

    steps: list[dict[str, Any]] = []
    warnings: list[str] = []
    errors: list[str] = []
    artifacts: list[dict[str, Any]] = []
    tests_summary: dict[str, Any] = {
        "rust": {"passed": 0, "failed": 0, "ignored": 0, "filtered_out": 0, "suites": 0},
        "ui": {"passed": 0, "failed": 0, "skipped": 0},
    }
    resolved_commit: str | None = git_commit
    exit_code = contract.ExitCode.OK
    log_buf = io.StringIO()

    def _finalize() -> dict[str, Any]:
        payload = contract.redact_value({
            "schema": "peer_worker_result",
            "schema_version": contract.SCHEMA_VERSION,
            "run_id": run_id,
            "role": "linux",
            "peer": peer,
            "mode": mode,
            "git_ref": git_ref,
            "git_commit": resolved_commit,
            "exit_code": int(exit_code),
            "status": "ok" if exit_code == contract.ExitCode.OK else exit_code.name.lower(),
            "unsigned": bool(unsigned),
            "duration_s": round(time.monotonic() - started, 2),
            "steps": steps,
            "tests": tests_summary,
            "artifacts": artifacts,
            "warnings": warnings,
            "errors": errors,
            "log_relpath": "logs/worker.log",
        })
        worker_common.write_text_0600_atomic(log_path, contract.redact_text(log_buf.getvalue()))
        worker_common.write_json_0600_atomic(result_path, payload)
        return payload

    t0 = time.monotonic()
    missing_prereqs, available_bundles, prereq_warnings = check_linux_prereqs(mode, requested_bundles)
    warnings.extend(prereq_warnings)

    if mode == "dry-run":
        if missing_prereqs:
            warnings.append(f"Dry-run observed missing host prerequisites: {', '.join(missing_prereqs)}")
        steps.extend(_build_plan(mode, requested_bundles, available_bundles))
        log_buf.write(f"[dry-run] run_id={run_id} peer={peer} git_ref={git_ref} bundles={list(requested_bundles)}\n")
        log_buf.write(f"[dry-run] available_bundles={available_bundles} missing_prereqs={missing_prereqs}\n")
        return _finalize()

    if missing_prereqs:
        steps.append({"name": "prereq_check", "status": "failed", "duration_s": round(time.monotonic() - t0, 2)})
        errors.append(f"Missing required Linux prerequisites: {', '.join(missing_prereqs)}")
        exit_code = contract.ExitCode.PREREQ_MISSING
        return _finalize()
    steps.append({"name": "prereq_check", "status": "ok", "duration_s": round(time.monotonic() - t0, 2)})

    run_work_dir = worker_common.ensure_dir_0700(work_root / run_id)
    worktree_dir = run_work_dir / "worktree"
    effective_target_dir = worker_common.ensure_dir_0700(cargo_target_dir or (work_root / "_cargo-target"))
    build_env = {**os.environ, "CARGO_TARGET_DIR": str(effective_target_dir), "CI": "true"}

    t_sync = time.monotonic()
    head_sha, sync_err, cleanup_fn = worker_common.sync_isolated_worktree(
        repo_dir=repo_dir,
        repo_url=repo_url,
        git_ref=git_ref,
        git_commit=git_commit,
        worktree_dir=worktree_dir,
        log_fh=log_buf,
        timeout_s=min(300.0, step_timeout_s),
    )
    try:
        if sync_err is not None or head_sha is None:
            steps.append({"name": "git_sync", "status": "failed", "duration_s": round(time.monotonic() - t_sync, 2)})
            errors.append(sync_err or "git_sync failed")
            exit_code = contract.ExitCode.GIT_SYNC_FAILED
            return _finalize()
        resolved_commit = head_sha
        steps.append({"name": "git_sync", "status": "ok", "duration_s": round(time.monotonic() - t_sync, 2)})

        t_ui = time.monotonic()
        ui_code, ui_counts, ui_err = _run_ui_verify(worktree_dir, log_buf, step_timeout_s)
        tests_summary["ui"] = ui_counts
        steps.append({"name": "ui_verify", "status": "ok" if ui_code == contract.ExitCode.OK else "failed", "duration_s": round(time.monotonic() - t_ui, 2)})
        if ui_code != contract.ExitCode.OK:
            errors.append(ui_err or "ui_verify failed")
            exit_code = ui_code
            return _finalize()

        t_rust = time.monotonic()
        rust_code, rust_counts, rust_err = _run_rust_verify(worktree_dir, log_buf, build_env, step_timeout_s)
        tests_summary["rust"] = rust_counts
        steps.append({"name": "rust_verify", "status": "ok" if rust_code == contract.ExitCode.OK else "failed", "duration_s": round(time.monotonic() - t_rust, 2)})
        if rust_code != contract.ExitCode.OK:
            errors.append(rust_err or "rust_verify failed")
            exit_code = rust_code
            return _finalize()

        if mode == "fast-check":
            steps.append({"name": "tauri_bundle", "status": "skipped", "duration_s": 0.0})
            return _finalize()

        t_tauri = time.monotonic()
        tauri_code, built_artifacts, tauri_err = _run_tauri_bundle(
            worktree_dir=worktree_dir,
            cargo_target_dir=effective_target_dir,
            artifacts_dir=artifacts_dir,
            requested_bundles=requested_bundles,
            available_bundles=available_bundles,
            log_fh=log_buf,
            env=build_env,
            timeout_s=step_timeout_s,
        )
        artifacts.extend(built_artifacts)
        steps.append({"name": "tauri_bundle", "status": "ok" if tauri_code == contract.ExitCode.OK else "failed", "duration_s": round(time.monotonic() - t_tauri, 2)})
        if tauri_code != contract.ExitCode.OK:
            errors.append(tauri_err or "tauri_bundle failed")
            exit_code = tauri_code
        return _finalize()
    finally:
        if not keep_worktree:
            cleanup_fn()


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SOCLens Linux Rust/Tauri worker build runner (justcatchy).")
    parser.add_argument("--run-id", required=True, help="Validated unique run identifier.")
    parser.add_argument("--repo-url", default=None, help="Git remote URL (https://, ssh://, or git@host:org/repo).")
    parser.add_argument("--repo-dir", default=None, help="Local git repository root to branch an isolated detached worktree from.")
    parser.add_argument("--git-ref", required=True, help="Target git branch, tag, or commit ref.")
    parser.add_argument("--git-commit", default=None, help="Optional 7-40 hex SHA verified after checkout.")
    parser.add_argument("--mode", required=True, choices=("full", "fast-check", "dry-run"), help="Execution mode.")
    parser.add_argument("--bundles", default="", help="Optional CSV subset of Linux bundles: deb,appimage.")
    parser.add_argument("--output-dir", required=True, help="Writable directory for worker-result.json, logs, and artifacts.")
    parser.add_argument("--unsigned", action="store_true", help="Accepted for worker CLI uniformity (no-op on Linux).")
    parser.add_argument("--json", action="store_true", help="Emit framed canonical peer_worker_result JSON to stdout.")
    parser.add_argument("--peer", default="justcatchy", help="Logical peer name recorded in result metadata.")
    parser.add_argument("--work-root", default=str(DEFAULT_WORK_ROOT), help="Isolated cache directory for temporary worktrees.")
    parser.add_argument("--cargo-target-dir", default=None, help="Optional isolated CARGO_TARGET_DIR outside the git tree.")
    parser.add_argument("--keep-worktree", action="store_true", help="Retain temporary detached worktree for debugging.")
    parser.add_argument("--step-timeout", type=float, default=1800.0, help="Per-command timeout in seconds.")
    return parser.parse_args(argv)


def format_human_summary(result: dict[str, Any]) -> str:
    lines = [
        f"SOCLens Linux Worker ({result['peer']}) mode={result['mode']} status={result['status']} (exit={result['exit_code']}) duration={result['duration_s']}s",
        f"  ref={result['git_ref']} commit={result.get('git_commit') or 'n/a'} artifacts={len(result.get('artifacts') or [])}",
    ]
    for step in result.get("steps") or []:
        lines.append(f"  - {step['name']}: {step['status']} ({step.get('duration_s', 0.0)}s)")
    for err in result.get("errors") or []:
        lines.append(f"  ERROR: {err}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        run_id = contract.validate_run_id(args.run_id)
        peer = contract.validate_peer_name(args.peer)
        git_ref = contract.validate_git_ref(args.git_ref)
        git_commit = contract.validate_git_commit(args.git_commit) if args.git_commit else None
        repo_url = worker_common.validate_repo_url(args.repo_url) if args.repo_url else None
        repo_dir = worker_common.validate_safe_path(args.repo_dir, "repo_dir") if args.repo_dir else None
        output_dir = worker_common.validate_safe_path(args.output_dir, "output_dir")
        work_root = worker_common.validate_safe_path(args.work_root, "work_root")
        cargo_target_dir = worker_common.validate_safe_path(args.cargo_target_dir, "cargo_target_dir") if args.cargo_target_dir else None
        bundles = contract.validate_bundles(args.bundles)
        invalid_linux = [b for b in bundles if b not in LINUX_BUNDLES]
        if invalid_linux:
            raise ValueError(f"Unsupported Linux bundle target(s): {', '.join(invalid_linux)}")
        if not (math.isfinite(args.step_timeout) and args.step_timeout > 0):
            raise ValueError("--step-timeout must be a positive finite number")
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else int(contract.ExitCode.USAGE_ERROR)
    except ValueError as exc:
        print(f"Usage error: {contract.redact_text(str(exc))}", file=sys.stderr)
        return int(contract.ExitCode.USAGE_ERROR)

    try:
        result = execute_linux_run(
            run_id=run_id,
            peer=peer,
            mode=args.mode,
            git_ref=git_ref,
            git_commit=git_commit,
            repo_dir=repo_dir,
            repo_url=repo_url,
            requested_bundles=bundles,
            output_dir=output_dir,
            work_root=work_root,
            cargo_target_dir=cargo_target_dir,
            unsigned=bool(args.unsigned),
            keep_worktree=bool(args.keep_worktree),
            step_timeout_s=float(args.step_timeout),
        )
    except (OSError, ValueError) as exc:
        print(f"Output/runtime error: {contract.redact_text(str(exc))}", file=sys.stderr)
        return int(contract.ExitCode.USAGE_ERROR)

    print(contract.format_framed_json(result) if args.json else format_human_summary(result))
    return int(result["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
