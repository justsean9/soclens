"""Shared stdlib helpers for SOCLens peer build worker runners."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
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

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
    r"(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*$"
)
_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_URL_PATH_RE = re.compile(r"^[A-Za-z0-9._/~-]+$")
_SAFE_PATH_RE = re.compile(r"^(?:~|[A-Za-z0-9/_.])[A-Za-z0-9/_.-]{0,511}$")
_CARGO_RESULT_RE = re.compile(
    r"test result:\s+(?:ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;\s+(\d+)\s+measured(?:;\s+(\d+)\s+filtered out)?"
)
_VITEST_LINE_RE = re.compile(r"(?m)^\s*Tests\s+(.+)$")
_VITEST_COUNT_RE = re.compile(r"(\d+)\s+(passed|failed|skipped|todo)")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

SENSITIVE_SIGNING_ENV_VARS: tuple[str, ...] = (
    "APPLE_SIGNING_IDENTITY", "APPLE_CERTIFICATE", "APPLE_CERTIFICATE_PASSWORD",
    "APPLE_ID", "APPLE_PASSWORD", "APPLE_TEAM_ID", "APPLE_API_KEY",
    "APPLE_API_ISSUER", "APPLE_API_KEY_PATH", "APPLE_KEYCHAIN_PATH",
    "KEYCHAIN_PASSWORD", "CSC_LINK", "CSC_KEY_PASSWORD",
)
_STRIP_ENV_EXACT = frozenset({
    "API_SERVER_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY",
    "GOOGLE_API_KEY", "OPENROUTER_API_KEY", "NOUS_API_KEY", "GITHUB_TOKEN",
    "GH_TOKEN", "NPM_TOKEN", "CARGO_REGISTRY_TOKEN", "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN", *SENSITIVE_SIGNING_ENV_VARS,
})
_STRIP_ENV_RE = re.compile(r"^(?:HERMES_PEER_[A-Z0-9_]+_KEY|APPLE_[A-Z0-9_]+|CSC_[A-Z0-9_]+)$")


def _has_ctrl(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in "\u0085\u2028\u2029" for ch in text)


def default_repo_dir() -> Path | None:
    """Return the repository root containing this script if it is a git checkout."""
    candidate = Path(__file__).resolve().parents[2]
    return candidate if (candidate / ".git").exists() else None


def validate_repo_url(url: str) -> str:
    """Validate an https://, ssh://, or git@host:path repository URL with strict RFC 1123 host & safe path."""
    if not isinstance(url, str) or not url or url.startswith("-") or _has_ctrl(url) or any(ch.isspace() for ch in url):
        raise ValueError(f"Invalid repo URL: {url!r}")
    if url.startswith(("https://", "ssh://")):
        parsed = urllib.parse.urlparse(url)
        if not parsed.hostname or not _HOST_RE.fullmatch(parsed.hostname):
            raise ValueError("Repo URL hostname is invalid")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("Repo URL port is invalid") from exc
        if port is not None and not (1 <= port <= 65535):
            raise ValueError("Repo URL port is out of range")
        if parsed.password is not None or parsed.params or parsed.query or parsed.fragment:
            raise ValueError("Repo URL must not embed password, params, query, or fragment")
        if parsed.scheme == "https" and parsed.username is not None:
            raise ValueError("HTTPS repo URL must not embed credentials")
        if parsed.username is not None and not _USER_RE.fullmatch(parsed.username):
            raise ValueError("Repo URL username is invalid")
        expected_hostport = f"{parsed.hostname}:{port}" if port is not None else parsed.hostname
        netloc_user, sep, netloc_hostport = parsed.netloc.rpartition("@")
        if (
            sep != ("@" if parsed.username is not None else "")
            or netloc_user != (parsed.username or "")
            or netloc_hostport.lower() != expected_hostport
        ):
            raise ValueError("Repo URL netloc is invalid")
        path = parsed.path or ""
        if not path.startswith("/") or not _URL_PATH_RE.fullmatch(path) or ".." in path.split("/"):
            raise ValueError("Repo URL path contains invalid characters or traversal")
        return url
    if "@" in url and ":" in url and "://" not in url:
        user, rest = url.split("@", 1)
        if ":" in rest:
            host, path = rest.split(":", 1)
            if (
                _USER_RE.fullmatch(user)
                and _HOST_RE.fullmatch(host)
                and path
                and not path.startswith("-")
                and _URL_PATH_RE.fullmatch(path)
                and ".." not in path.split("/")
            ):
                return url
    raise ValueError("Repo URL must use https://, ssh://, or git@host:org/repo syntax")


def validate_safe_path_str(raw: str, label: str) -> str:
    """Validate a strict path allowlist (no whitespace, quotes, metacharacters, '..' segments, or leading '-')."""
    if not isinstance(raw, str) or not raw or raw.startswith("-") or _has_ctrl(raw) or not _SAFE_PATH_RE.fullmatch(raw):
        raise ValueError(f"Invalid {label}: {raw!r}")
    if "~" in raw[1:]:
        raise ValueError(f"Invalid {label}: {raw!r}")
    if raw.startswith("~") and len(raw) > 1 and raw[1] != "/":
        raise ValueError(f"Invalid {label}: {raw!r}")
    if ".." in raw.split("/"):
        raise ValueError(f"Path traversal rejected in {label}: {raw!r}")
    return raw


def validate_safe_path(raw: str, label: str) -> Path:
    """Validate a filesystem path argument strictly and expand leading '~'."""
    return Path(validate_safe_path_str(raw, label)).expanduser()


def build_worker_env(
    *, base_env: Mapping[str, str] | None = None, include_signing: bool = False, extra: Mapping[str, str] | None = None
) -> dict[str, str]:
    """Build a sanitized child process environment stripping peer/LLM/signing secrets."""
    source = os.environ if base_env is None else base_env
    env: dict[str, str] = {}
    for k, v in source.items():
        if k in _STRIP_ENV_EXACT or _STRIP_ENV_RE.fullmatch(k):
            continue
        env[k] = v
    if include_signing:
        for var in SENSITIVE_SIGNING_ENV_VARS:
            if var in source:
                env[var] = source[var]
    env.setdefault("CI", "true")
    if extra:
        env.update(extra)
    return env


def resolve_node_pkg_manager(env: Mapping[str, str] | None = None) -> str | None:
    """Resolve available Node package manager ('npm' preferred, fallback 'pnpm')."""
    path_env = env.get("PATH") if env is not None else None
    if shutil.which("npm", path=path_env) is not None:
        return "npm"
    if shutil.which("pnpm", path=path_env) is not None:
        return "pnpm"
    return None


_UI_ACTIONS: dict[str, dict[str, list[str]]] = {
    "npm": {
        "ci": ["npm", "--prefix", "ui", "ci", "--no-audit", "--no-fund"],
        "typecheck": ["npm", "--prefix", "ui", "run", "typecheck"],
        "test": ["npm", "--prefix", "ui", "test", "--", "--testTimeout=15000"],
        "build": ["npm", "--prefix", "ui", "run", "build"],
    },
    "pnpm": {
        "ci": ["pnpm", "--dir", "ui", "install", "--frozen-lockfile"],
        "typecheck": ["pnpm", "--dir", "ui", "run", "typecheck"],
        "test": ["pnpm", "--dir", "ui", "test", "--", "--testTimeout=15000"],
        "build": ["pnpm", "--dir", "ui", "run", "build"],
    },
}


def node_ui_cmd(pkg_mgr: str, action: str) -> list[str]:
    """Build argv for ui install/typecheck/test/build using npm or pnpm."""
    table = _UI_ACTIONS.get("pnpm" if pkg_mgr == "pnpm" else "npm", _UI_ACTIONS["npm"])
    if action not in table:
        raise ValueError(f"Unsupported UI action: {action!r}")
    return list(table[action])


def resolve_tauri_cmd(worktree_dir: Path, *, env: Mapping[str, str] | None = None) -> list[str] | None:
    """Locate the Tauri v2 CLI executable using explicit argv (no shell)."""
    local_bin = worktree_dir / "ui" / "node_modules" / ".bin" / "tauri"
    if local_bin.is_file() and os.access(local_bin, os.X_OK):
        return [str(local_bin)]
    path_env = env.get("PATH") if env is not None else None
    if shutil.which("cargo-tauri", path=path_env) is not None:
        return ["cargo", "tauri"]
    if shutil.which("tauri", path=path_env) is not None:
        return ["tauri"]
    return None


def _is_trusted_root_dir_symlink(cur: Path, st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) and st.st_uid == 0 and os.path.isdir(cur)


def _check_no_user_symlinks(path: Path) -> None:
    """Reject symlink target or any non-root/non-dir symlink ancestor component."""
    abs_path = Path(os.path.abspath(str(path)))
    cur = Path(abs_path.anchor) if abs_path.anchor else Path(".")
    parts = abs_path.parts[1:] if abs_path.anchor else abs_path.parts
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            break
        if stat.S_ISLNK(st.st_mode):
            if idx < len(parts) - 1 and _is_trusted_root_dir_symlink(cur, st):
                continue
            raise ValueError(f"Refusing symlink path component: {contract.redact_text(str(cur))}")


def ensure_dir_0700(path: Path) -> Path:
    """Create directory tree with 0700 permissions on every newly created parent and leaf, rejecting untrusted symlinks."""
    _check_no_user_symlinks(path)
    abs_path = Path(os.path.abspath(str(path)))
    cur = Path(abs_path.anchor) if abs_path.anchor else Path(".")
    parts = abs_path.parts[1:] if abs_path.anchor else abs_path.parts
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            os.mkdir(cur, 0o700)
            os.chmod(cur, 0o700)
            continue
        if stat.S_ISLNK(st.st_mode):
            if idx < len(parts) - 1 and _is_trusted_root_dir_symlink(cur, st):
                continue
            raise ValueError(f"Refusing symlink directory: {contract.redact_text(str(cur))}")
    st = os.lstat(abs_path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"Invalid directory path: {contract.redact_text(str(abs_path))}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise ValueError(f"Refusing directory not owned by current user: {contract.redact_text(str(abs_path))}")
    os.chmod(abs_path, 0o700)
    return path


def write_text_0600_atomic(path: Path, text: str) -> None:
    """Atomically write redacted text with 0600 permissions, refusing symlink targets or ancestors."""
    _check_no_user_symlinks(path)
    ensure_dir_0700(path.parent)
    if path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {contract.redact_text(str(path))}")
    tmp = path.parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        if path.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink: {contract.redact_text(str(path))}")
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


def _assert_contained_non_symlink(src: Path, allowed_root: Path | None) -> None:
    if src.is_symlink():
        raise ValueError(f"Refusing symlink artifact source: {src.name}")
    if allowed_root is not None:
        real_src = src.resolve(strict=True)
        real_root = allowed_root.resolve(strict=True)
        if not real_src.is_relative_to(real_root):
            raise ValueError(f"Refusing artifact escaping build root: {src.name}")


def copy_artifact_0600(src: Path, dest_dir: Path, *, allowed_root: Path | None = None) -> Path:
    """Copy a built artifact file into dest_dir with 0600/0700 mode, rejecting symlinks and root escapes."""
    _assert_contained_non_symlink(src, allowed_root)
    if not src.is_file():
        raise ValueError(f"Artifact source is not a regular file: {src.name}")
    ensure_dir_0700(dest_dir)
    dest = dest_dir / src.name
    if dest.is_symlink():
        raise ValueError(f"Refusing symlink artifact destination: {dest.name}")
    tmp = dest_dir / f".{src.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    mode = 0o700 if os.access(src, os.X_OK) else 0o600
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as out_fh, src.open("rb") as in_fh:
            shutil.copyfileobj(in_fh, out_fh, length=1024 * 1024)
            out_fh.flush()
        os.chmod(tmp, mode)
        if dest.is_symlink():
            raise ValueError(f"Refusing symlink artifact destination: {dest.name}")
        os.replace(tmp, dest)
    except Exception:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    return dest


# Backwards-compatible alias for existing callers/tests.
copy_artifact_0644 = copy_artifact_0600


def copy_artifact_tree_0700(src: Path, dest_dir: Path, *, allowed_root: Path | None = None) -> Path:
    """Copy a .app bundle directory rejecting symlinks and root escapes, enforcing 0700/0600 modes."""
    _assert_contained_non_symlink(src, allowed_root)
    if not src.is_dir():
        raise ValueError(f"Artifact bundle source is not a directory: {src.name}")
    ensure_dir_0700(dest_dir)
    dest = dest_dir / src.name
    if dest.is_symlink():
        raise ValueError(f"Refusing symlink artifact destination: {dest.name}")
    if dest.exists():
        shutil.rmtree(dest)
    ensure_dir_0700(dest)
    for root_str, dirnames, filenames in os.walk(src, followlinks=False):
        cur_root = Path(root_str)
        rel_dir = cur_root.relative_to(src)
        for dname in dirnames:
            d_src = cur_root / dname
            _assert_contained_non_symlink(d_src, allowed_root)
            ensure_dir_0700(dest / rel_dir / dname)
        for fname in filenames:
            f_src = cur_root / fname
            _assert_contained_non_symlink(f_src, allowed_root)
            copy_artifact_0600(f_src, dest / rel_dir, allowed_root=allowed_root)
    return dest


def run_logged_cmd(
    argv: Sequence[str], *, cwd: Path | None, log_fh: TextIO,
    env: Mapping[str, str] | None = None, timeout_s: float | None = None,
) -> tuple[int, str, float]:
    """Run a subprocess with shell=False and append redacted output to log_fh."""
    cmd_list = [str(part) for part in argv]
    log_fh.write(f"\n$ {contract.redact_text(' '.join(cmd_list))}\n")
    log_fh.flush()
    started = time.monotonic()
    try:
        proc = subprocess.run(
            cmd_list, cwd=str(cwd) if cwd is not None else None, env=dict(env) if env is not None else None,
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout_s, check=False,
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
        if match.group(5):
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


def _resolve_local_git_ref(repo_dir: Path, git_ref: str, log_fh: TextIO, timeout_s: float, env: Mapping[str, str] | None = None) -> str | None:
    # Prefer remote-tracking origin/<ref> before local branch refs/heads/<ref> to avoid stale local branches.
    candidates = [f"refs/remotes/origin/{git_ref}", f"refs/tags/{git_ref}", f"refs/heads/{git_ref}", git_ref]
    for cand in candidates:
        rc, out, _ = run_logged_cmd(
            ["git", "-C", str(repo_dir), "rev-parse", "--verify", "--quiet", f"{cand}^{{commit}}"],
            cwd=None, log_fh=log_fh, env=env, timeout_s=min(30.0, timeout_s),
        )
        sha = out.strip().splitlines()[-1].strip() if out.strip() else ""
        if rc == 0 and re.fullmatch(r"[0-9a-fA-F]{40}", sha):
            return sha.lower()
    return None


def _remove_path_safe(target: Path) -> None:
    if target.is_symlink():
        target.unlink()
    elif target.exists():
        shutil.rmtree(target, ignore_errors=True)


def sync_isolated_worktree(
    *, repo_dir: Path | None, repo_url: str | None, git_ref: str, git_commit: str | None,
    worktree_dir: Path, log_fh: TextIO, env: Mapping[str, str] | None = None, timeout_s: float = 300.0,
) -> tuple[str | None, str | None, Callable[[], None]]:
    """Create a clean detached worktree or clone without mutating any source working tree."""
    _remove_path_safe(worktree_dir)
    ensure_dir_0700(worktree_dir.parent)

    effective_repo_dir = repo_dir if (repo_dir is not None or repo_url is not None) else default_repo_dir()
    cleanup_repo: Path | None = None

    def _cleanup() -> None:
        if cleanup_repo is not None:
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                subprocess.run(
                    ["git", "-C", str(cleanup_repo), "worktree", "remove", "--force", str(worktree_dir)],
                    capture_output=True, text=True, timeout=30.0, check=False,
                )
                subprocess.run(
                    ["git", "-C", str(cleanup_repo), "worktree", "prune"],
                    capture_output=True, text=True, timeout=30.0, check=False,
                )
        _remove_path_safe(worktree_dir)

    if effective_repo_dir is not None:
        if not effective_repo_dir.exists():
            return None, f"repo_dir does not exist: {contract.redact_text(str(effective_repo_dir))}", _cleanup
        rc, _, _ = run_logged_cmd(["git", "-C", str(effective_repo_dir), "rev-parse", "--git-dir"], cwd=None, log_fh=log_fh, env=env, timeout_s=30.0)
        if rc != 0:
            return None, "repo_dir is not a valid git repository", _cleanup
        resolved_sha: str | None = None
        fetch_target: str | None = repo_url
        if fetch_target is None:
            r_rc, _, _ = run_logged_cmd(
                ["git", "-C", str(effective_repo_dir), "remote", "get-url", "origin"],
                cwd=None, log_fh=log_fh, env=env, timeout_s=15.0,
            )
            if r_rc == 0:
                fetch_target = "origin"
        if fetch_target is not None:
            f_rc, _, _ = run_logged_cmd(
                ["git", "-C", str(effective_repo_dir), "fetch", "--no-tags", fetch_target, git_ref],
                cwd=None, log_fh=log_fh, env=env, timeout_s=timeout_s,
            )
            if f_rc == 124:
                return None, "git fetch timed out", _cleanup
            if f_rc == 0:
                rc_fh, fh_out, _ = run_logged_cmd(
                    ["git", "-C", str(effective_repo_dir), "rev-parse", "--verify", "--quiet", "FETCH_HEAD^{commit}"],
                    cwd=None, log_fh=log_fh, env=env, timeout_s=30.0,
                )
                sha = fh_out.strip().splitlines()[-1].strip() if fh_out.strip() else ""
                if rc_fh == 0 and re.fullmatch(r"[0-9a-fA-F]{40}", sha):
                    resolved_sha = sha.lower()
            elif repo_url is not None:
                return None, f"git fetch failed for {contract.redact_text(repo_url)}", _cleanup
            elif not git_commit:
                return None, f"git fetch failed for {fetch_target} ref '{git_ref}'", _cleanup
        if resolved_sha is None:
            resolved_sha = _resolve_local_git_ref(effective_repo_dir, git_ref, log_fh, timeout_s, env=env)
        if resolved_sha is None:
            return None, f"Unable to resolve git ref '{git_ref}' in repo_dir", _cleanup
        cleanup_repo = effective_repo_dir
        rc, _, _ = run_logged_cmd(
            ["git", "-C", str(effective_repo_dir), "worktree", "add", "--detach", str(worktree_dir), resolved_sha],
            cwd=None, log_fh=log_fh, env=env, timeout_s=timeout_s,
        )
        if rc != 0:
            return None, f"git worktree add failed for ref '{git_ref}'", _cleanup
    elif repo_url is not None:
        rc, _, _ = run_logged_cmd(["git", "clone", "--no-checkout", repo_url, str(worktree_dir)], cwd=None, log_fh=log_fh, env=env, timeout_s=timeout_s)
        if rc != 0:
            return None, f"git clone failed for {contract.redact_text(repo_url)}", _cleanup
        f_rc, _, _ = run_logged_cmd(["git", "-C", str(worktree_dir), "fetch", "--depth", "1", "origin", git_ref], cwd=None, log_fh=log_fh, env=env, timeout_s=timeout_s)
        if f_rc == 124:
            return None, "git fetch timed out", _cleanup
        if f_rc != 0 and not git_commit:
            return None, f"git fetch failed for {contract.redact_text(repo_url)}", _cleanup
        co_ref = "FETCH_HEAD" if f_rc == 0 else git_ref
        rc, _, _ = run_logged_cmd(["git", "-C", str(worktree_dir), "checkout", "--detach", co_ref], cwd=None, log_fh=log_fh, env=env, timeout_s=timeout_s)
        if rc != 0:
            return None, f"git checkout failed for ref '{git_ref}'", _cleanup
    else:
        return None, "Either --repo-dir or --repo-url must be provided", _cleanup

    rc, head_out, _ = run_logged_cmd(["git", "-C", str(worktree_dir), "rev-parse", "HEAD"], cwd=None, log_fh=log_fh, env=env, timeout_s=30.0)
    head_sha = head_out.strip().splitlines()[-1].strip().lower() if head_out.strip() else ""
    if rc != 0 or not re.fullmatch(r"[0-9a-f]{40}", head_sha):
        return None, "Unable to determine checked-out HEAD commit SHA", _cleanup
    if git_commit and not head_sha.startswith(git_commit.lower()):
        return head_sha, f"Checked-out commit {head_sha} does not match requested --git-commit {git_commit}", _cleanup
    return head_sha, None, _cleanup
