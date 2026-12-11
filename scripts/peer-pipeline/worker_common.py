"""Shared stdlib helpers for SOCLens peer build worker runners."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import urllib.parse
import uuid
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, TextIO

try:
    from . import contract
except ImportError:  # pragma: no cover - direct CLI invocation
    import contract  # type: ignore[no-redef]

_SCP_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[A-Za-z0-9._/-]+$")
_CARGO_RESULT_RE = re.compile(
    r"test result:\s+(?:ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;\s+(\d+)\s+measured;\s+(\d+)\s+filtered out"
)
_VITEST_LINE_RE = re.compile(r"(?m)^\s*Tests\s+(.+)$")
_VITEST_COUNT_RE = re.compile(r"(\d+)\s+(passed|failed|skipped|todo)")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _has_ctrl(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def validate_repo_url(url: str) -> str:
    """Validate an https://, ssh://, or git@host:path repository URL with no embedded password."""
    if not isinstance(url, str) or not url or url.startswith("-") or _has_ctrl(url) or any(ch.isspace() for ch in url):
        raise ValueError(f"Invalid repo URL: {url!r}")
    if url.startswith(("https://", "ssh://")):
        parsed = urllib.parse.urlparse(url)
        if not parsed.hostname or parsed.password is not None or parsed.query or parsed.fragment:
            raise ValueError("Repo URL must have a valid host and no embedded password, query, or fragment")
        if parsed.scheme == "https" and parsed.username is not None:
            raise ValueError("HTTPS repo URL must not embed credentials")
        return url
    if _SCP_REPO_RE.fullmatch(url) and ".." not in url:
        return url
    raise ValueError("Repo URL must use https://, ssh://, or git@host:org/repo syntax")


def validate_safe_path(raw: str, label: str) -> Path:
    """Validate a filesystem path argument without control characters or leading dash."""
    if not isinstance(raw, str) or not raw.strip() or raw.startswith("-") or _has_ctrl(raw):
        raise ValueError(f"Invalid {label}: {raw!r}")
    return Path(raw).expanduser()


def ensure_dir_0700(path: Path) -> Path:
    """Create directory tree with 0700 permissions on leaf, rejecting symlink target."""
    if path.is_symlink():
        raise ValueError(f"Refusing symlink directory: {contract.redact_text(str(path))}")
    path.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o700)
    return path


def write_text_0600_atomic(path: Path, text: str) -> None:
    """Atomically write redacted text with 0600 permissions, refusing symlink targets."""
    ensure_dir_0700(path.parent)
    if path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {contract.redact_text(str(path))}")
    tmp = path.parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
        os.replace(tmp, path)
    except Exception:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def write_json_0600_atomic(path: Path, payload: Mapping[str, Any]) -> None:
    """Write canonical redacted JSON atomically with 0600 permissions."""
    redacted = contract.redact_value(dict(payload))
    write_text_0600_atomic(path, json.dumps(redacted, indent=2, sort_keys=True) + "\n")


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file in bounded chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def copy_artifact_0644(src: Path, dest_dir: Path) -> Path:
    """Copy a built artifact into dest_dir without following symlinks on destination."""
    ensure_dir_0700(dest_dir)
    dest = dest_dir / src.name
    if dest.is_symlink():
        raise ValueError(f"Refusing symlink artifact destination: {dest.name}")
    tmp = dest_dir / f".{src.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        shutil.copyfile(src, tmp)
        with contextlib.suppress(OSError):
            os.chmod(tmp, 0o644 if not os.access(src, os.X_OK) else 0o755)
        os.replace(tmp, dest)
    except Exception:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    return dest


def run_logged_cmd(
    argv: Sequence[str],
    *,
    cwd: Path | None,
    log_fh: TextIO,
    env: Mapping[str, str] | None = None,
    timeout_s: float | None = None,
) -> tuple[int, str, float]:
    """Run a subprocess with shell=False and append redacted output to log_fh."""
    cmd_list = [str(part) for part in argv]
    redacted_cmd = contract.redact_text(" ".join(cmd_list))
    log_fh.write(f"\n$ {redacted_cmd}\n")
    log_fh.flush()
    started = time.monotonic()
    try:
        proc = subprocess.run(
            cmd_list,
            cwd=str(cwd) if cwd is not None else None,
            env=dict(env) if env is not None else None,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout_s,
            check=False,
        )
        output = contract.redact_text(proc.stdout or "")
        rc = int(proc.returncode)
    except subprocess.TimeoutExpired as exc:
        raw = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else str(exc.stdout or "")
        output = contract.redact_text(raw + f"\n[TIMEOUT] Command exceeded {timeout_s}s limit\n")
        rc = 124
    except OSError as exc:
        output = contract.redact_text(f"[OSERROR] {exc}\n")
        rc = 127
    duration_s = round(time.monotonic() - started, 2)
    log_fh.write(output)
    if output and not output.endswith("\n"):
        log_fh.write("\n")
    log_fh.write(f"[exit={rc} duration={duration_s:.2f}s]\n")
    log_fh.flush()
    return rc, output, duration_s


def parse_cargo_test_counts(output: str) -> dict[str, int]:
    """Aggregate passed/failed/ignored counts from `cargo test` stdout."""
    cleaned = _ANSI_RE.sub("", output)
    passed = failed = ignored = filtered_out = suites = 0
    for match in _CARGO_RESULT_RE.finditer(cleaned):
        passed += int(match.group(1))
        failed += int(match.group(2))
        ignored += int(match.group(3))
        filtered_out += int(match.group(5))
        suites += 1
    return {"passed": passed, "failed": failed, "ignored": ignored, "filtered_out": filtered_out, "suites": suites}


def parse_vitest_counts(output: str) -> dict[str, int]:
    """Parse Vitest test summary counts from `npm --prefix ui test` output."""
    cleaned = _ANSI_RE.sub("", output)
    counts = {"passed": 0, "failed": 0, "skipped": 0}
    matches = _VITEST_LINE_RE.findall(cleaned)
    if not matches:
        return counts
    summary = matches[-1]
    for num_str, kind in _VITEST_COUNT_RE.findall(summary):
        if kind in counts:
            counts[kind] += int(num_str)
        elif kind == "todo":
            counts["skipped"] += int(num_str)
    return counts


def _resolve_local_git_ref(repo_dir: Path, git_ref: str, log_fh: TextIO, timeout_s: float) -> str | None:
    candidates = [git_ref, f"refs/heads/{git_ref}", f"refs/tags/{git_ref}", f"refs/remotes/origin/{git_ref}"]
    for cand in candidates:
        rc, out, _ = run_logged_cmd(
            ["git", "-C", str(repo_dir), "rev-parse", "--verify", "--quiet", f"{cand}^{{commit}}"],
            cwd=None,
            log_fh=log_fh,
            timeout_s=min(30.0, timeout_s),
        )
        sha = out.strip().splitlines()[-1].strip() if out.strip() else ""
        if rc == 0 and re.fullmatch(r"[0-9a-fA-F]{40}", sha):
            return sha.lower()
    return None


def sync_isolated_worktree(
    *,
    repo_dir: Path | None,
    repo_url: str | None,
    git_ref: str,
    git_commit: str | None,
    worktree_dir: Path,
    log_fh: TextIO,
    timeout_s: float = 300.0,
) -> tuple[str | None, str | None, Callable[[], None]]:
    """Create a clean detached worktree or clone without mutating any source working tree."""
    if worktree_dir.exists() or worktree_dir.is_symlink():
        shutil.rmtree(worktree_dir, ignore_errors=True)
    ensure_dir_0700(worktree_dir.parent)

    cleanup_repo: Path | None = None

    def _cleanup() -> None:
        if cleanup_repo is not None:
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                subprocess.run(
                    ["git", "-C", str(cleanup_repo), "worktree", "remove", "--force", str(worktree_dir)],
                    capture_output=True,
                    text=True,
                    timeout=30.0,
                    check=False,
                )
                subprocess.run(
                    ["git", "-C", str(cleanup_repo), "worktree", "prune"],
                    capture_output=True,
                    text=True,
                    timeout=30.0,
                    check=False,
                )
        shutil.rmtree(worktree_dir, ignore_errors=True)

    if repo_dir is not None:
        if not repo_dir.exists():
            return None, f"repo_dir does not exist: {contract.redact_text(str(repo_dir))}", _cleanup
        rc, _, _ = run_logged_cmd(["git", "-C", str(repo_dir), "rev-parse", "--git-dir"], cwd=None, log_fh=log_fh, timeout_s=30.0)
        if rc != 0:
            return None, "repo_dir is not a valid git repository", _cleanup
        resolved_sha = _resolve_local_git_ref(repo_dir, git_ref, log_fh, timeout_s)
        if resolved_sha is None:
            return None, f"Unable to resolve git ref '{git_ref}' in repo_dir", _cleanup
        rc, _, _ = run_logged_cmd(
            ["git", "-C", str(repo_dir), "worktree", "add", "--detach", str(worktree_dir), resolved_sha],
            cwd=None,
            log_fh=log_fh,
            timeout_s=timeout_s,
        )
        if rc != 0:
            return None, f"git worktree add failed for ref '{git_ref}'", _cleanup
        cleanup_repo = repo_dir
    elif repo_url is not None:
        rc, _, _ = run_logged_cmd(
            ["git", "clone", "--no-checkout", repo_url, str(worktree_dir)],
            cwd=None,
            log_fh=log_fh,
            timeout_s=timeout_s,
        )
        if rc != 0:
            return None, f"git clone failed for {contract.redact_text(repo_url)}", _cleanup
        rc, _, _ = run_logged_cmd(
            ["git", "-C", str(worktree_dir), "fetch", "--depth", "1", "origin", git_ref],
            cwd=None,
            log_fh=log_fh,
            timeout_s=timeout_s,
        )
        if rc == 0:
            rc, _, _ = run_logged_cmd(
                ["git", "-C", str(worktree_dir), "checkout", "--detach", "FETCH_HEAD"],
                cwd=None,
                log_fh=log_fh,
                timeout_s=timeout_s,
            )
        else:
            rc, _, _ = run_logged_cmd(
                ["git", "-C", str(worktree_dir), "checkout", "--detach", git_ref],
                cwd=None,
                log_fh=log_fh,
                timeout_s=timeout_s,
            )
        if rc != 0:
            return None, f"git checkout failed for ref '{git_ref}'", _cleanup
    else:
        return None, "Either --repo-dir or --repo-url must be provided", _cleanup

    rc, head_out, _ = run_logged_cmd(["git", "-C", str(worktree_dir), "rev-parse", "HEAD"], cwd=None, log_fh=log_fh, timeout_s=30.0)
    head_sha = head_out.strip().splitlines()[-1].strip().lower() if head_out.strip() else ""
    if rc != 0 or not re.fullmatch(r"[0-9a-f]{40}", head_sha):
        return None, "Unable to determine checked-out HEAD commit SHA", _cleanup
    if git_commit and not head_sha.startswith(git_commit.lower()):
        return head_sha, f"Checked-out commit {head_sha} does not match requested --git-commit {git_commit}", _cleanup
    return head_sha, None, _cleanup
