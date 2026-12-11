#!/usr/bin/env python3
"""Remote dispatcher for running linux_runner.py on justcatchy via `hermes peer run`."""

from __future__ import annotations

import argparse
import json
import math
import shlex
import sys
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

try:
    from . import contract, linux_runner, peer_client, worker_common
except ImportError:  # pragma: no cover - direct CLI invocation
    _THIS_DIR = str(Path(__file__).resolve().parent)
    if _THIS_DIR not in sys.path:
        sys.path.insert(0, _THIS_DIR)
    import contract  # type: ignore[no-redef]
    import linux_runner  # type: ignore[no-redef]
    import peer_client  # type: ignore[no-redef]
    import worker_common  # type: ignore[no-redef]


def build_linux_worker_argv(
    *,
    run_id: str,
    peer: str,
    mode: str,
    git_ref: str,
    output_dir: str,
    git_commit: str | None = None,
    repo_dir: str | None = None,
    repo_url: str | None = None,
    bundles: Sequence[str] = (),
    unsigned: bool = False,
) -> list[str]:
    """Construct a strictly validated argv list for scripts/peer-pipeline/linux_runner.py."""
    valid_run_id = contract.validate_run_id(run_id)
    valid_peer = contract.validate_peer_name(peer)
    valid_ref = contract.validate_git_ref(git_ref)
    valid_bundles = contract.validate_bundles(bundles)
    invalid_linux = [b for b in valid_bundles if b not in linux_runner.LINUX_BUNDLES]
    if invalid_linux:
        raise ValueError(f"Unsupported Linux bundle target(s): {', '.join(invalid_linux)}")
    if mode not in {"full", "fast-check", "dry-run"}:
        raise ValueError(f"Unsupported mode: {mode!r}")
    safe_out = worker_common.validate_safe_path_str(output_dir, "output_dir")
    argv = [
        "python3", "-B", "scripts/peer-pipeline/linux_runner.py",
        "--run-id", valid_run_id, "--peer", valid_peer, "--mode", mode,
        "--git-ref", valid_ref, "--output-dir", safe_out, "--json",
    ]
    if git_commit:
        argv.extend(["--git-commit", contract.validate_git_commit(git_commit)])
    if repo_dir:
        argv.extend(["--repo-dir", worker_common.validate_safe_path_str(repo_dir, "repo_dir")])
    if repo_url:
        argv.extend(["--repo-url", worker_common.validate_repo_url(repo_url)])
    if valid_bundles:
        argv.extend(["--bundles", ",".join(valid_bundles)])
    if unsigned:
        argv.append("--unsigned")
    return argv


def build_linux_worker_prompt(worker_argv: Sequence[str], *, remote_repo_hint: str = "~/dev/soclens") -> str:
    """Build a No-Approval-Stall prompt for `hermes peer run` using validated, shlex-quoted argv."""
    safe_hint = worker_common.validate_safe_path_str(remote_repo_hint, "remote_repo_hint")
    quoted_cmd = " ".join(shlex.quote(arg) for arg in worker_argv)
    quoted_repo = shlex.quote(safe_hint)
    return (
        "Execute the checked-in SOCLens Linux build runner on this host.\n"
        "RULES:\n"
        "- Change to the SOCLens repository checkout directory (default " + quoted_repo + ") and run ONLY the exact command below.\n"
        "- NEVER use `python3 -c`, `sh -c`, inline scripts, heredocs, or extra package installs.\n"
        "- NEVER print secrets, API keys, tokens, or raw local home paths.\n"
        "- Preserve and return ONLY the exact framed JSON output between the sentinel lines.\n"
        f"COMMAND: {quoted_cmd}\n"
        f"Return ONLY the JSON object wrapped between {contract.JSON_BEGIN_MARKER} and {contract.JSON_END_MARKER}."
    )


def _error_result(
    *, run_id: str, peer: str, mode: str, git_ref: str, git_commit: str | None,
    exit_code: contract.ExitCode, error: str, remote_run_id: str | None = None, duration_s: float = 0.0,
) -> dict[str, Any]:
    return contract.redact_value({
        "schema": "peer_worker_result", "schema_version": contract.SCHEMA_VERSION,
        "run_id": run_id, "role": "linux", "peer": peer, "mode": mode,
        "git_ref": git_ref, "git_commit": git_commit, "exit_code": int(exit_code),
        "status": exit_code.name.lower(), "unsigned": False, "duration_s": round(duration_s, 2),
        "steps": [], "tests": {"rust": {"passed": 0, "failed": 0, "ignored": 0}, "ui": {"passed": 0, "failed": 0, "skipped": 0}},
        "artifacts": [], "warnings": [], "errors": [error], "log_relpath": "logs/worker.log",
        "remote_run_id": remote_run_id,
    })


def dispatch_linux_worker(
    *,
    peer: str,
    run_id: str,
    mode: str,
    git_ref: str,
    remote_output_dir: str,
    hermes_home: Path,
    git_commit: str | None = None,
    repo_dir: str | None = None,
    repo_url: str | None = None,
    bundles: Sequence[str] = (),
    unsigned: bool = False,
    http_timeout_s: float = 8.0,
    timeout_s: float = 1800.0,
    dry_run_dispatch: bool = False,
    skip_http_probe: bool = False,
    cancel_event: threading.Event | None = None,
    on_run_started: Callable[[str, str], None] | None = None,
) -> dict[str, Any]:
    """Dispatch linux_runner.py on the target Linux peer via `hermes peer run`."""
    started = time.monotonic()
    worker_argv = build_linux_worker_argv(
        run_id=run_id, peer=peer, mode=mode, git_ref=git_ref, output_dir=remote_output_dir,
        git_commit=git_commit, repo_dir=repo_dir, repo_url=repo_url, bundles=bundles, unsigned=unsigned,
    )
    prompt = build_linux_worker_prompt(worker_argv, remote_repo_hint=repo_dir or "~/dev/soclens")
    if dry_run_dispatch:
        return contract.redact_value({
            "schema": "peer_worker_result", "schema_version": contract.SCHEMA_VERSION,
            "run_id": run_id, "role": "linux", "peer": peer, "mode": mode,
            "git_ref": git_ref, "git_commit": git_commit, "exit_code": 0, "status": "ok",
            "unsigned": bool(unsigned), "duration_s": 0.0,
            "steps": [{"name": "remote_dispatch", "status": "planned", "duration_s": 0.0}],
            "artifacts": [], "warnings": ["dry-run-dispatch: skipped remote hermes peer run invocation"],
            "errors": [], "log_relpath": "logs/worker.log", "dispatch_argv": worker_argv,
        })

    resolved_home = contract.resolve_hermes_home(hermes_home)
    peers = contract.load_bot_peers(resolved_home)
    peer_cfg = peers.get(peer)
    api_key = contract.load_peer_key(peer, resolved_home)
    if not peer_cfg or not peer_cfg.get("url") or not api_key:
        return _error_result(
            run_id=run_id, peer=peer, mode=mode, git_ref=git_ref, git_commit=git_commit,
            exit_code=contract.ExitCode.PEER_UNCONFIGURED,
            error=f"Peer '{peer}' is not configured or {contract.peer_key_env_name(peer)} is missing",
            duration_s=time.monotonic() - started,
        )

    if not skip_http_probe:
        probe = peer_client.probe_peer_http(peer, peer_cfg["url"], api_key, timeout_s=http_timeout_s, role="linux")
        if probe["exit_code"] != 0:
            return _error_result(
                run_id=run_id, peer=peer, mode=mode, git_ref=git_ref, git_commit=git_commit,
                exit_code=contract.ExitCode(probe["exit_code"]), error=str(probe.get("diagnostic") or "HTTP probe failed"),
                duration_s=time.monotonic() - started,
            )

    remaining_timeout = timeout_s - (time.monotonic() - started)
    if remaining_timeout <= 0:
        return _error_result(
            run_id=run_id, peer=peer, mode=mode, git_ref=git_ref, git_commit=git_commit,
            exit_code=contract.ExitCode.TIMEOUT, error="Remote Linux timeout exhausted before dispatch",
            duration_s=time.monotonic() - started,
        )

    idempotency_key = contract.safe_idempotency_key("linux", run_id)
    run_res = peer_client.run_peer_prompt(
        peer, prompt, hermes_home=resolved_home, idempotency_key=idempotency_key,
        timeout_s=remaining_timeout, cancel_event=cancel_event, on_run_started=on_run_started,
    )
    remote_rid = run_res.get("run_id")
    if run_res.get("timed_out"):
        return _error_result(
            run_id=run_id, peer=peer, mode=mode, git_ref=git_ref, git_commit=git_commit,
            exit_code=contract.ExitCode.TIMEOUT, error=str(run_res.get("error") or "Remote Linux run timed out"),
            remote_run_id=remote_rid, duration_s=time.monotonic() - started,
        )
    if run_res.get("auth_error"):
        return _error_result(
            run_id=run_id, peer=peer, mode=mode, git_ref=git_ref, git_commit=git_commit,
            exit_code=contract.ExitCode.PEER_AUTH_PENDING, error=str(run_res.get("error") or "Remote peer authentication pending"),
            remote_run_id=remote_rid, duration_s=time.monotonic() - started,
        )
    if not run_res.get("ok"):
        return _error_result(
            run_id=run_id, peer=peer, mode=mode, git_ref=git_ref, git_commit=git_commit,
            exit_code=contract.ExitCode.PEER_EXEC_BLOCKED, error=str(run_res.get("error") or "Remote peer run failed"),
            remote_run_id=remote_rid, duration_s=time.monotonic() - started,
        )
    try:
        parsed = contract.extract_framed_json(str(run_res.get("output") or ""))
        validated = contract.validate_worker_result(parsed, expected_run_id=run_id, expected_role="linux")
    except ValueError as exc:
        return _error_result(
            run_id=run_id, peer=peer, mode=mode, git_ref=git_ref, git_commit=git_commit,
            exit_code=contract.ExitCode.PEER_EXEC_BLOCKED, error=f"Invalid worker JSON output: {exc}",
            remote_run_id=remote_rid, duration_s=time.monotonic() - started,
        )
    validated["remote_run_id"] = remote_rid
    return validated


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Dispatch SOCLens Linux worker runner to justcatchy via hermes peer run.")
    parser.add_argument("--peer", default="justcatchy")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--repo-url", default=None)
    parser.add_argument("--repo-dir", default=None)
    parser.add_argument("--git-ref", required=True)
    parser.add_argument("--git-commit", default=None)
    parser.add_argument("--mode", required=True, choices=("full", "fast-check", "dry-run"))
    parser.add_argument("--bundles", default="")
    parser.add_argument("--remote-output-dir", default=None)
    parser.add_argument("--hermes-home", default=None)
    parser.add_argument("--http-timeout", type=float, default=8.0)
    parser.add_argument("--timeout", type=float, default=1800.0)
    parser.add_argument("--output", default=None)
    parser.add_argument("--dry-run-dispatch", action="store_true")
    parser.add_argument("--json", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        peer = contract.validate_peer_name(args.peer)
        run_id = contract.validate_run_id(args.run_id)
        git_ref = contract.validate_git_ref(args.git_ref)
        git_commit = contract.validate_git_commit(args.git_commit) if args.git_commit else None
        bundles = contract.validate_bundles(args.bundles)
        if not (math.isfinite(args.timeout) and args.timeout > 0 and math.isfinite(args.http_timeout) and args.http_timeout > 0):
            raise ValueError("--timeout and --http-timeout must be positive finite numbers")
        remote_out = args.remote_output_dir or f"~/.cache/soclens-peer-builds/{run_id}/out"
        hermes_home = contract.resolve_hermes_home(worker_common.validate_safe_path(args.hermes_home, "hermes_home") if args.hermes_home else None)
        out_path = worker_common.validate_safe_path(args.output, "output") if args.output else None
        result = dispatch_linux_worker(
            peer=peer, run_id=run_id, mode=args.mode, git_ref=git_ref, remote_output_dir=remote_out,
            hermes_home=hermes_home, git_commit=git_commit, repo_dir=args.repo_dir, repo_url=args.repo_url,
            bundles=bundles, http_timeout_s=float(args.http_timeout), timeout_s=float(args.timeout),
            dry_run_dispatch=bool(args.dry_run_dispatch),
        )
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else int(contract.ExitCode.USAGE_ERROR)
    except (ValueError, OSError) as exc:
        print(f"Usage error: {contract.redact_text(str(exc))}", file=sys.stderr)
        return int(contract.ExitCode.USAGE_ERROR)

    if out_path is not None:
        try:
            worker_common.write_json_0600_atomic(out_path, result)
        except (OSError, ValueError) as exc:
            print(f"Output write error: {contract.redact_text(str(exc))}", file=sys.stderr)
            return int(contract.ExitCode.USAGE_ERROR)
    print(json.dumps(result, indent=2, sort_keys=True) if args.json else linux_runner.format_human_summary(result))
    return int(result["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
