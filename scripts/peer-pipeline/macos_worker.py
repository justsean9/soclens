#!/usr/bin/env python3
"""SOCLens macOS ARM64 Tauri build, signing, and Apple-platform test worker."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

try:
    from . import contract
except ImportError:  # pragma: no cover - direct CLI invocation
    _THIS_DIR = str(Path(__file__).resolve().parent)
    if _THIS_DIR not in sys.path:
        sys.path.insert(0, _THIS_DIR)
    import contract  # type: ignore[no-redef]

MACOS_TARGET = "aarch64-apple-darwin"
MACOS_VALID_BUNDLES = frozenset({"app", "dmg"})
VALID_MODES = frozenset({"full", "fast-check", "dry-run"})
_GIT_SSH_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[A-Za-z0-9._/-]+(?:\.git)?$")
_CARGO_TEST_SUMMARY_RE = re.compile(r"test result:\s+(\w+)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored")
_IDENTITY_COUNT_RE = re.compile(r"(\d+)\s+valid identities found")
_SENSITIVE_SIGNING_ENV_VARS = (
    "APPLE_SIGNING_IDENTITY", "APPLE_CERTIFICATE", "APPLE_CERTIFICATE_PASSWORD",
    "APPLE_ID", "APPLE_PASSWORD", "APPLE_TEAM_ID", "APPLE_API_KEY",
    "APPLE_API_ISSUER", "APPLE_API_KEY_PATH", "APPLE_KEYCHAIN_PATH",
    "KEYCHAIN_PASSWORD", "CSC_LINK", "CSC_KEY_PASSWORD",
)


def validate_repo_url(url: str) -> str:
    """Validate remote git URL (https://, ssh://, or git@host:path) with zero embedded secrets."""
    raw = (url or "").strip()
    if not raw or raw.startswith("-") or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        raise ValueError(f"Invalid repo URL: {url!r}")
    if _GIT_SSH_RE.fullmatch(raw):
        return raw
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in {"https", "ssh"} or not parsed.hostname:
        raise ValueError("repo-url must use https://, ssh://, or git@host:path")
    if parsed.password is not None or (parsed.scheme == "https" and parsed.username is not None):
        raise ValueError("repo-url must not embed plaintext credentials")
    if parsed.params or parsed.query or parsed.fragment:
        raise ValueError("repo-url must not contain query, params, or fragment")
    return raw


def validate_macos_bundles(raw: str | Sequence[str], mode: str) -> list[str]:
    """Validate bundle targets and ensure only macOS bundles (app, dmg) are requested."""
    bundles = contract.validate_bundles(raw)
    if not bundles:
        return ["app", "dmg"] if mode == "full" else []
    bad = [b for b in bundles if b not in MACOS_VALID_BUNDLES]
    if bad:
        raise ValueError(f"Unsupported macOS bundle target(s): {', '.join(bad)}")
    return bundles


def _ensure_dir_0700(path: Path) -> Path:
    if path.is_symlink():
        raise ValueError(f"Refusing symlink directory: {path.name}")
    path.mkdir(parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise ValueError(f"Invalid directory path: {path.name}")
    os.chmod(path, 0o700)
    return path


def _write_text_0600(path: Path, text: str) -> None:
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError(f"Refusing symlink output destination: {path.name}")
    _ensure_dir_0700(path.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        if path.is_symlink():
            raise ValueError(f"Refusing symlink output destination: {path.name}")
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


def _write_json_0600(path: Path, payload: Mapping[str, Any]) -> None:
    _write_text_0600(path, json.dumps(contract.redact_value(dict(payload)), indent=2, sort_keys=True) + "\n")


def _sha256_path(path: Path) -> tuple[str, int]:
    """Compute deterministic SHA-256 and byte size for a file or .app bundle directory."""
    h = hashlib.sha256()
    total_bytes = 0
    if path.is_file():
        with path.open("rb") as fh:
            while chunk := fh.read(65536):
                h.update(chunk)
                total_bytes += len(chunk)
        return h.hexdigest(), total_bytes
    for child in sorted(p for p in path.rglob("*") if p.is_file() and not p.is_symlink()):
        rel = child.relative_to(path).as_posix().encode("utf-8")
        h.update(rel + b"\x00")
        with child.open("rb") as fh:
            while chunk := fh.read(65536):
                h.update(chunk)
                total_bytes += len(chunk)
    return h.hexdigest(), total_bytes


def parse_cargo_test_counts(output: str) -> dict[str, int]:
    """Aggregate passed/failed/ignored counts from cargo test output."""
    passed = failed = ignored = suites = 0
    for m in _CARGO_TEST_SUMMARY_RE.finditer(output or ""):
        suites += 1
        passed += int(m.group(2))
        failed += int(m.group(3))
        ignored += int(m.group(4))
    return {"suites": suites, "passed": passed, "failed": failed, "ignored": ignored}


def build_sanitized_env(*, unsigned: bool, base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Prepare child environment; strip Apple signing secrets when running unsigned."""
    env = dict(os.environ if base_env is None else base_env)
    env.setdefault("CI", "true")
    if unsigned:
        for var in _SENSITIVE_SIGNING_ENV_VARS:
            env.pop(var, None)
    return env


def _run_cmd(
    argv: Sequence[str], *, cwd: Path | None = None, env: Mapping[str, str] | None = None,
    timeout_s: float = 1800.0, logs: list[str] | None = None,
) -> tuple[int, str, str, float]:
    started = time.monotonic()
    try:
        proc = subprocess.run(
            list(argv), cwd=str(cwd) if cwd else None, env=dict(env) if env is not None else None,
            text=True, capture_output=True, timeout=timeout_s, check=False,
        )
        code, out, err = int(proc.returncode), proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired as exc:
        code, out, err = int(contract.ExitCode.TIMEOUT), str(exc.stdout or ""), f"Command timed out after {timeout_s:.1f}s"
    except OSError as exc:
        code, out, err = 127, "", str(exc)
    dur = round(time.monotonic() - started, 2)
    if logs is not None:
        cmd_str = contract.redact_text(" ".join(str(a) for a in argv))
        logs.append(f"$ {cmd_str}  [exit={code}, {dur:.2f}s]")
        if out.strip():
            logs.append(contract.redact_text(out.strip()))
        if err.strip():
            logs.append(contract.redact_text(err.strip()))
    return code, out, err, dur


def check_macos_prereqs(
    *, bundles: Sequence[str], unsigned: bool, mode: str, env: Mapping[str, str],
    logs: list[str], platform_name: str | None = None,
) -> dict[str, Any]:
    """Verify macOS ARM64 toolchain and local keychain signing readiness."""
    plat = sys.platform if platform_name is None else platform_name
    if plat != "darwin":
        return {
            "exit_code": int(contract.ExitCode.PREREQ_MISSING), "missing_required": ["macos_host"],
            "warnings": [], "errors": [f"macOS worker requires darwin host (detected {plat!r})"],
            "signing": {"mode": "unsigned" if unsigned else "signed", "keychain_unlocked": False, "identity_count": 0, "verified": False},
        }

    missing: list[str] = []
    for tool in ("git", "rustc", "cargo", "rustup", "node", "codesign", "security"):
        if shutil.which(tool) is None:
            missing.append(tool)
    if shutil.which("npm") is None and shutil.which("pnpm") is None:
        missing.append("npm_or_pnpm")
    if "dmg" in bundles and shutil.which("hdiutil") is None:
        missing.append("hdiutil")

    xc_code, _, _, _ = _run_cmd(["xcode-select", "-p"], timeout_s=15.0, env=env, logs=logs)
    if xc_code != 0:
        missing.append("xcode_clt")
    rt_code, rt_out, _, _ = _run_cmd(["rustup", "target", "list", "--installed"], timeout_s=15.0, env=env, logs=logs)
    if rt_code != 0 or MACOS_TARGET not in rt_out.splitlines():
        missing.append("rust_target_aarch64_apple_darwin")

    keychain_args = ["security", "show-keychain-info"]
    if kc_path := (env.get("APPLE_KEYCHAIN_PATH") or "").strip():
        keychain_args.append(kc_path)
    kc_code, _, _, _ = _run_cmd(keychain_args, timeout_s=15.0, env=env, logs=logs)
    keychain_unlocked = kc_code == 0

    id_code, id_out, _, _ = _run_cmd(["security", "find-identity", "-v", "-p", "codesigning"], timeout_s=15.0, env=env, logs=None)
    m = _IDENTITY_COUNT_RE.search(id_out) if id_code == 0 else None
    identity_count = int(m.group(1)) if m else 0
    logs.append(f"$ security find-identity -v -p codesigning  [exit={id_code}, identities={identity_count}]")

    signing_issues = ([] if keychain_unlocked else ["keychain_locked"]) + ([] if identity_count > 0 else ["codesign_identity_missing"])
    signing_info = {
        "mode": "unsigned" if unsigned else "signed",
        "keychain_unlocked": keychain_unlocked,
        "identity_count": identity_count,
        "identity_env_present": bool((env.get("APPLE_SIGNING_IDENTITY") or "").strip()),
        "issues": signing_issues,
        "verified": False,
    }
    warnings: list[str] = []
    errors: list[str] = []
    if missing:
        errors.append(f"Missing required macOS prerequisites: {', '.join(missing)}")
        return {"exit_code": int(contract.ExitCode.PREREQ_MISSING), "missing_required": missing, "warnings": warnings, "errors": errors, "signing": signing_info}
    if mode == "full" and signing_issues:
        if unsigned:
            warnings.append(f"macOS signing prerequisites not met ({', '.join(signing_issues)}); continuing unsigned via --unsigned")
        else:
            errors.append(f"macOS signing prerequisites not met ({', '.join(signing_issues)}); unlock keychain/install Developer ID or pass --unsigned")
            return {"exit_code": int(contract.ExitCode.SIGNING_PREREQ_MISSING), "missing_required": [], "warnings": warnings, "errors": errors, "signing": signing_info}
    return {"exit_code": int(contract.ExitCode.OK), "missing_required": [], "warnings": warnings, "errors": errors, "signing": signing_info}


def sync_git_worktree(
    *, run_id: str, git_ref: str, git_commit: str | None, repo_url: str | None,
    repo_dir: Path | None, env: Mapping[str, str], logs: list[str], cache_root: Path | None = None,
) -> tuple[int, Path | None, str | None, bool, str | None]:
    """Sync exact git_ref/git_commit into an isolated 0700 worktree directory."""
    base_cache = (Path.home() / ".cache" / "soclens-peer-builds") if cache_root is None else cache_root
    run_root = _ensure_dir_0700(base_cache / run_id)
    worktree = run_root / "worktree"
    if worktree.is_symlink():
        worktree.unlink()
    elif worktree.exists():
        shutil.rmtree(worktree)

    used_git_worktree = False
    if repo_dir is not None and (repo_dir / ".git").exists():
        if repo_url:
            fc, _, fe, _ = _run_cmd(["git", "-C", str(repo_dir), "fetch", "--no-tags", repo_url, git_ref], env=env, logs=logs)
            if fc != 0:
                return int(contract.ExitCode.GIT_SYNC_FAILED), None, None, False, f"git fetch failed: {contract.redact_text(fe.strip())}"
            target_ref = "FETCH_HEAD"
        else:
            target_ref = git_ref
        wc, _, we, _ = _run_cmd(["git", "-C", str(repo_dir), "worktree", "add", "--detach", str(worktree), target_ref], env=env, logs=logs)
        if wc != 0:
            return int(contract.ExitCode.GIT_SYNC_FAILED), None, None, False, f"git worktree add failed: {contract.redact_text(we.strip())}"
        used_git_worktree = True
    elif repo_url:
        _ensure_dir_0700(worktree)
        for argv in (
            ["git", "-C", str(worktree), "init", "--quiet"],
            ["git", "-C", str(worktree), "fetch", "--depth", "1", repo_url, git_ref],
            ["git", "-C", str(worktree), "checkout", "--detach", "FETCH_HEAD"],
        ):
            rc, _, re_err, _ = _run_cmd(argv, env=env, logs=logs)
            if rc != 0:
                return int(contract.ExitCode.GIT_SYNC_FAILED), worktree, None, False, f"git sync failed: {contract.redact_text(re_err.strip())}"
    else:
        return int(contract.ExitCode.GIT_SYNC_FAILED), None, None, False, "Either --repo-dir (existing git repo) or --repo-url must be provided"

    hc, h_out, h_err, _ = _run_cmd(["git", "-C", str(worktree), "rev-parse", "HEAD"], env=env, logs=logs)
    if hc != 0 or not h_out.strip():
        return int(contract.ExitCode.GIT_SYNC_FAILED), worktree, None, used_git_worktree, f"git rev-parse HEAD failed: {contract.redact_text(h_err.strip())}"
    resolved = h_out.strip().lower()
    if git_commit and not resolved.startswith(git_commit.lower()):
        return (
            int(contract.ExitCode.GIT_SYNC_FAILED), worktree, resolved, used_git_worktree,
            f"Checked-out commit {resolved} does not match expected --git-commit {git_commit}",
        )
    return int(contract.ExitCode.OK), worktree, resolved, used_git_worktree, None


def _cleanup_worktree(worktree: Path | None, repo_dir: Path | None, used_git_worktree: bool, env: Mapping[str, str], logs: list[str]) -> None:
    if worktree is None or not worktree.exists():
        return
    if used_git_worktree and repo_dir is not None:
        _run_cmd(["git", "-C", str(repo_dir), "worktree", "remove", "--force", str(worktree)], env=env, logs=logs)
    if worktree.exists():
        with contextlib.suppress(OSError):
            shutil.rmtree(worktree)


def _collect_and_verify_artifacts(
    *, worktree: Path, output_dir: Path, bundles: Sequence[str], unsigned: bool,
    notarize: bool, env: Mapping[str, str], logs: list[str],
) -> tuple[int, list[dict[str, Any]], dict[str, Any], list[str], list[str]]:
    bundle_root = worktree / "target" / MACOS_TARGET / "release" / "bundle"
    art_dir = _ensure_dir_0700(output_dir / "artifacts")
    artifacts: list[dict[str, Any]] = []
    warnings: list[str] = []
    errors: list[str] = []
    checksum_lines: list[str] = []
    verified_targets: list[str] = []

    candidates: list[tuple[str, Path]] = []
    if "app" in bundles and (bundle_root / "macos").is_dir():
        candidates.extend(("app", p) for p in sorted((bundle_root / "macos").glob("*.app")))
    if "dmg" in bundles and (bundle_root / "dmg").is_dir():
        candidates.extend(("dmg", p) for p in sorted((bundle_root / "dmg").glob("*.dmg")))

    if not candidates:
        errors.append(f"No ARM64 Tauri artifacts found under target/{MACOS_TARGET}/release/bundle for bundles={list(bundles)}")
        return int(contract.ExitCode.BUILD_FAILED), artifacts, {"verified": False, "targets": []}, warnings, errors

    for kind, src in candidates:
        dst = art_dir / src.name
        if dst.exists():
            shutil.rmtree(dst) if dst.is_dir() else dst.unlink()
        if src.is_dir():
            shutil.copytree(src, dst, symlinks=True)
        else:
            shutil.copy2(src, dst)
            os.chmod(dst, 0o600)
        digest, nbytes = _sha256_path(dst)
        artifacts.append({"bundle": kind, "filename": dst.name, "relpath": f"artifacts/{dst.name}", "sha256": digest, "bytes": nbytes})
        checksum_lines.append(f"{digest}  {dst.name}")

    _write_text_0600(art_dir / "SHA256SUMS.txt", "\n".join(checksum_lines) + "\n")

    if unsigned:
        warnings.append("Skipped codesign --verify because --unsigned was specified")
        return int(contract.ExitCode.OK), artifacts, {"mode": "unsigned", "verified": False, "targets": []}, warnings, errors

    for kind, src in candidates:
        dst = art_dir / src.name
        argv = ["codesign", "--verify", "--deep", "--strict", "--verbose=2", str(dst)] if kind == "app" else ["codesign", "--verify", "--verbose=2", str(dst)]
        cc, _, ce, _ = _run_cmd(argv, timeout_s=120.0, env=env, logs=logs)
        if cc != 0:
            errors.append(f"codesign --verify failed for {dst.name}: {contract.redact_text(ce.strip())}")
            return int(contract.ExitCode.SIGNING_VERIFY_FAILED), artifacts, {"mode": "signed", "verified": False, "targets": verified_targets}, warnings, errors
        if notarize:
            sc, _, se, _ = _run_cmd(["xcrun", "stapler", "validate", str(dst)], timeout_s=120.0, env=env, logs=logs)
            if sc != 0:
                errors.append(f"xcrun stapler validate failed for {dst.name}: {contract.redact_text(se.strip())}")
                return int(contract.ExitCode.SIGNING_VERIFY_FAILED), artifacts, {"mode": "signed", "verified": False, "targets": verified_targets}, warnings, errors
        verified_targets.append(dst.name)

    return int(contract.ExitCode.OK), artifacts, {"mode": "signed", "verified": True, "notarized_checked": bool(notarize), "targets": verified_targets}, warnings, errors


def _resolve_tauri_cmd(worktree: Path, env: Mapping[str, str], bundles: Sequence[str]) -> list[str]:
    bundle_csv = ",".join(bundles)
    if shutil.which("cargo-tauri") or shutil.which("tauri"):
        return ["cargo", "tauri", "build", "--target", MACOS_TARGET, "--bundles", bundle_csv]
    local_bin = worktree / "ui" / "node_modules" / ".bin" / "tauri"
    if local_bin.exists():
        return [str(local_bin), "build", "--target", MACOS_TARGET, "--bundles", bundle_csv]
    return ["npm", "--prefix", "ui", "exec", "--", "tauri", "build", "--target", MACOS_TARGET, "--bundles", bundle_csv]


def run_macos_worker(
    *, run_id: str, git_ref: str, mode: str, output_dir: Path, bundles: Sequence[str],
    repo_url: str | None = None, repo_dir: Path | None = None, git_commit: str | None = None,
    unsigned: bool = False, notarize: bool = False, peer: str = "macbook", keep_worktree: bool = False,
    base_env: Mapping[str, str] | None = None, platform_name: str | None = None, cache_root: Path | None = None,
) -> dict[str, Any]:
    """Execute the macOS ARM64 Tauri build, test, and signing pipeline."""
    started = time.monotonic()
    logs: list[str] = []
    steps: list[dict[str, Any]] = []
    warnings: list[str] = []
    errors: list[str] = []
    artifacts: list[dict[str, Any]] = []
    test_summary: dict[str, Any] = {"rust": {"suites": 0, "passed": 0, "failed": 0, "ignored": 0}, "ui_passed": None}
    signing_meta: dict[str, Any] = {"mode": "unsigned" if unsigned else "signed", "verified": False}
    resolved_commit = git_commit or ""
    exit_code = int(contract.ExitCode.OK)

    out_dir = _ensure_dir_0700(output_dir)
    _ensure_dir_0700(out_dir / "logs")
    env = build_sanitized_env(unsigned=unsigned, base_env=base_env)

    def _finalize(code: int) -> dict[str, Any]:
        _write_text_0600(out_dir / "logs" / "worker.log", "\n".join(logs) + ("\n" if logs else ""))
        status = "ok" if code == 0 else contract.ExitCode(code).name.lower()
        res = contract.redact_value({
            "schema": "peer_worker_result",
            "schema_version": contract.SCHEMA_VERSION,
            "run_id": run_id,
            "role": "macos",
            "peer": peer,
            "mode": mode,
            "target": MACOS_TARGET,
            "git_ref": git_ref,
            "git_commit": resolved_commit,
            "exit_code": int(code),
            "status": status,
            "unsigned": bool(unsigned),
            "duration_s": round(time.monotonic() - started, 2),
            "steps": steps,
            "tests": test_summary,
            "signing": signing_meta,
            "artifacts": artifacts,
            "warnings": warnings,
            "errors": errors,
            "log_relpath": "logs/worker.log",
        })
        _write_json_0600(out_dir / "worker-result.json", res)
        return res

    if mode == "dry-run":
        planned = ["prereq_check", "git_sync", "ui_verify", "rust_verify"]
        if bundles:
            planned.extend(["tauri_bundle", "signing_verify"])
        steps.extend({"name": name, "status": "skipped", "duration_s": 0.0} for name in planned)
        warnings.append("dry-run mode: validated arguments and contract only; no build/signing commands executed")
        logs.append(f"dry-run validated: run_id={run_id} ref={git_ref} target={MACOS_TARGET} unsigned={unsigned}")
        return _finalize(int(contract.ExitCode.OK))

    t0 = time.monotonic()
    prereq = check_macos_prereqs(bundles=bundles, unsigned=unsigned, mode=mode, env=env, logs=logs, platform_name=platform_name)
    signing_meta.update(prereq["signing"])
    warnings.extend(prereq["warnings"])
    errors.extend(prereq["errors"])
    steps.append({"name": "prereq_check", "status": "ok" if prereq["exit_code"] == 0 else "failed", "duration_s": round(time.monotonic() - t0, 2)})
    if prereq["exit_code"] != 0:
        return _finalize(prereq["exit_code"])

    worktree: Path | None = None
    used_git_worktree = False
    try:
        t0 = time.monotonic()
        sc, worktree, commit_sha, used_git_worktree, s_err = sync_git_worktree(
            run_id=run_id, git_ref=git_ref, git_commit=git_commit, repo_url=repo_url,
            repo_dir=repo_dir, env=env, logs=logs, cache_root=cache_root,
        )
        if commit_sha:
            resolved_commit = commit_sha
        steps.append({"name": "git_sync", "status": "ok" if sc == 0 else "failed", "duration_s": round(time.monotonic() - t0, 2)})
        if sc != 0 or worktree is None:
            errors.append(s_err or "git_sync failed")
            return _finalize(sc or int(contract.ExitCode.GIT_SYNC_FAILED))

        # UI verification
        t0 = time.monotonic()
        ui_failed_code = 0
        if not (worktree / "ui" / "node_modules").is_dir():
            c, _, _, _ = _run_cmd(["npm", "--prefix", "ui", "ci"], cwd=worktree, env=env, logs=logs)
            if c != 0:
                ui_failed_code = int(contract.ExitCode.BUILD_FAILED)
        if ui_failed_code == 0:
            for ui_cmd, fail_code in (
                (["npm", "--prefix", "ui", "run", "typecheck"], contract.ExitCode.BUILD_FAILED),
                (["npm", "--prefix", "ui", "test"], contract.ExitCode.TEST_FAILED),
                *(([(["npm", "--prefix", "ui", "run", "build"], contract.ExitCode.BUILD_FAILED)]) if mode == "full" else []),
            ):
                c, _, _, _ = _run_cmd(ui_cmd, cwd=worktree, env=env, logs=logs)
                if c != 0:
                    ui_failed_code = int(fail_code)
                    errors.append(f"UI step failed: {' '.join(ui_cmd)}")
                    break
        test_summary["ui_passed"] = ui_failed_code == 0
        steps.append({"name": "ui_verify", "status": "ok" if ui_failed_code == 0 else "failed", "duration_s": round(time.monotonic() - t0, 2)})
        if ui_failed_code != 0:
            return _finalize(ui_failed_code)

        # Apple-platform Rust verification & tests
        t0 = time.monotonic()
        rust_out_all: list[str] = []
        rust_failed_code = 0
        rust_cmds: list[tuple[list[str], contract.ExitCode]] = [
            (["cargo", "check", "--workspace", "--all-targets", "--target", MACOS_TARGET], contract.ExitCode.BUILD_FAILED),
            (["cargo", "test", "--workspace", "--target", MACOS_TARGET], contract.ExitCode.TEST_FAILED),
            (["cargo", "test", "-p", "soclens-arch-tests", "--target", MACOS_TARGET], contract.ExitCode.TEST_FAILED),
            (["cargo", "run", "-p", "soclens-cli", "--target", MACOS_TARGET, "--", "leak-check"], contract.ExitCode.TEST_FAILED),
        ]
        for r_cmd, fail_code in rust_cmds:
            c, r_out, _, _ = _run_cmd(r_cmd, cwd=worktree, env=env, logs=logs)
            rust_out_all.append(r_out)
            if c != 0:
                rust_failed_code = int(fail_code)
                errors.append(f"Rust step failed: {' '.join(r_cmd)}")
                break
        test_summary["rust"] = parse_cargo_test_counts("\n".join(rust_out_all))
        steps.append({"name": "rust_verify", "status": "ok" if rust_failed_code == 0 else "failed", "duration_s": round(time.monotonic() - t0, 2)})
        if rust_failed_code != 0:
            return _finalize(rust_failed_code)

        if mode == "fast-check" or not bundles:
            steps.append({"name": "tauri_bundle", "status": "skipped", "duration_s": 0.0})
            steps.append({"name": "signing_verify", "status": "skipped", "duration_s": 0.0})
            return _finalize(int(contract.ExitCode.OK))

        # Tauri ARM64 bundle build
        t0 = time.monotonic()
        tauri_cmd = _resolve_tauri_cmd(worktree, env, bundles)
        tc, _, _, _ = _run_cmd(tauri_cmd, cwd=worktree, env=env, timeout_s=3600.0, logs=logs)
        steps.append({"name": "tauri_bundle", "status": "ok" if tc == 0 else "failed", "duration_s": round(time.monotonic() - t0, 2)})
        if tc != 0:
            errors.append("Tauri ARM64 bundle build failed")
            return _finalize(int(contract.ExitCode.BUILD_FAILED))

        # Artifact collection + codesign --verify
        t0 = time.monotonic()
        vc, artifacts, sign_res, v_warn, v_err = _collect_and_verify_artifacts(
            worktree=worktree, output_dir=out_dir, bundles=bundles, unsigned=unsigned,
            notarize=notarize, env=env, logs=logs,
        )
        signing_meta.update(sign_res)
        warnings.extend(v_warn)
        errors.extend(v_err)
        step_status = "skipped" if (vc == 0 and unsigned) else ("ok" if vc == 0 else "failed")
        steps.append({"name": "signing_verify", "status": step_status, "duration_s": round(time.monotonic() - t0, 2)})
        exit_code = vc
    finally:
        if not keep_worktree:
            _cleanup_worktree(worktree, repo_dir, used_git_worktree, env, logs)

    return _finalize(exit_code)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="SOCLens macOS ARM64 Tauri build, signing, and Apple test worker.")
    p.add_argument("--run-id", required=True, help="Validated pipeline run identifier")
    p.add_argument("--repo-url", help="Remote git URL (https://, ssh://, or git@host:path; no credentials)")
    p.add_argument("--repo-dir", help="Local git repository path to create an isolated worktree from")
    p.add_argument("--git-ref", required=True, help="Git ref (branch, tag, or commit) to build")
    p.add_argument("--git-commit", help="Optional 7-40 hex SHA to verify after checkout")
    p.add_argument("--mode", required=True, choices=sorted(VALID_MODES), help="Execution mode")
    p.add_argument("--bundles", default="", help="Optional CSV subset of app,dmg")
    p.add_argument("--output-dir", required=True, help="Output directory for worker-result.json, logs, and artifacts")
    p.add_argument("--unsigned", action="store_true", help="Allow unsigned macOS smoke build (downgrades signing blockers to warning)")
    p.add_argument("--notarize", action="store_true", help="Validate notarization staple via xcrun stapler validate")
    p.add_argument("--peer", default="macbook", help="Peer name recorded in worker result (default: macbook)")
    p.add_argument("--keep-worktree", action="store_true", help="Retain temporary detached worktree after run")
    p.add_argument("--json", action="store_true", help="Emit canonical peer_worker_result JSON to stdout")
    p.add_argument("--framed", action="store_true", help="Wrap stdout JSON in PEER_PIPELINE_JSON markers")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        run_id = contract.validate_run_id(args.run_id)
        git_ref = contract.validate_git_ref(args.git_ref)
        git_commit = contract.validate_git_commit(args.git_commit) if args.git_commit else None
        repo_url = validate_repo_url(args.repo_url) if args.repo_url else None
        peer = contract.validate_peer_name(args.peer)
        bundles = validate_macos_bundles(args.bundles, args.mode)
        repo_dir = Path(args.repo_dir).expanduser() if args.repo_dir else None
        output_dir = Path(args.output_dir).expanduser()
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else int(contract.ExitCode.USAGE_ERROR)
    except ValueError as exc:
        print(f"Usage error: {contract.redact_text(str(exc))}", file=sys.stderr)
        return int(contract.ExitCode.USAGE_ERROR)

    try:
        result = run_macos_worker(
            run_id=run_id, git_ref=git_ref, mode=args.mode, output_dir=output_dir, bundles=bundles,
            repo_url=repo_url, repo_dir=repo_dir, git_commit=git_commit, unsigned=args.unsigned,
            notarize=args.notarize, peer=peer, keep_worktree=args.keep_worktree,
        )
    except (OSError, ValueError) as exc:
        print(f"Worker error: {contract.redact_text(str(exc))}", file=sys.stderr)
        return int(contract.ExitCode.USAGE_ERROR)

    if args.framed:
        print(contract.format_framed_json(result))
    elif args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"macbook ({result['mode']}) -> {result['status']} (exit={result['exit_code']}, artifacts={len(result['artifacts'])})")
    return int(result["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
