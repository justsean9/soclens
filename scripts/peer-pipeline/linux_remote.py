#!/usr/bin/env python3
"""Remote dispatcher for running linux_runner.py on justcatchy via `hermes peer run`."""

from __future__ import annotations

import argparse
import json
import math
import shlex
import sys
from collections.abc import Sequence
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
    worker_common.validate_safe_path(output_dir, "output_dir")
    argv = [
        "python3",
        "scripts/peer-pipeline/linux_runner.py",
        "--run-id",
        valid_run_id,
        "--peer",
        valid_peer,
        "--mode",
        mode,
        "--git-ref",
        valid_ref,
        "--output-dir",
        output_dir,
        "--json",
    ]
    if git_commit:
        argv.extend(["--git-commit", contract.validate_git_commit(git_commit)])
    if repo_dir:
        worker_common.validate_safe_path(repo_dir, "repo_dir")
        argv.extend(["--repo-dir", repo_dir])
    if repo_url:
        argv.extend(["--repo-url", worker_common.validate_repo_url(repo_url)])
    if valid_bundles:
        argv.extend(["--bundles", ",".join(valid_bundles)])
    if unsigned:
        argv.append("--unsigned")
    return argv


def build_linux_worker_prompt(worker_argv: Sequence[str], *, remote_repo_hint: str = "~/dev/soclens") -> str:
    """Build a No-Approval-Stall prompt for `hermes peer run` using shlex-quoted argv."""
    quoted_cmd = " ".join(shlex.quote(arg) for arg in worker_argv)
    quoted_repo = shlex.quote(remote_repo_hint)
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
    *, run_id: str, peer: str, mode: str, git_ref: str, git_commit: str | None, exit_code: contract.ExitCode, error: str
) -> dict[str, Any]:
    return contract.redact_value({
        "schema": "peer_worker_result",
        "schema_version": contract.SCHEMA_VERSION,
        "run_id": run_id,
        "role": "linux",
        "peer": peer,
        "mode": mode,
        "git_ref": git_ref,
        "git_commit": git_commit,
        "exit_code": int(exit_code),
        "status": exit_code.name.lower(),
        "unsigned": False,
        "duration_s": 0.0,
        "steps": [],
        "tests": {"rust": {"passed": 0, "failed": 0, "ignored": 0}, "ui": {"passed": 0, "failed": 0, "skipped": 0}},
        "artifacts": [],
        "warnings": [],
        "errors": [error],
        "log_relpath": "logs/worker.log",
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
    timeout_s: float = 1800.0,
    dry_run_dispatch: bool = False,
) -> dict[str, Any]:
    """Dispatch linux_runner.py on the target Linux peer via `hermes peer run`."""
    worker_argv = build_linux_worker_argv(
        run_id=run_id,
        peer=peer,
        mode=mode,
        git_ref=git_ref,
        output_dir=remote_output_dir,
        git_commit=git_commit,
        repo_dir=repo_dir,
        repo_url=repo_url,
        bundles=bundles,
        unsigned=unsigned,
    )
    prompt = build_linux_worker_prompt(worker_argv, remote_repo_hint=repo_dir or "~/dev/soclens")
    if dry_run_dispatch:
        return contract.redact_value({
            "schema": "peer_worker_result",
            "schema_version": contract.SCHEMA_VERSION,
            "run_id": run_id,
            "role": "linux",
            "peer": peer,
            "mode": mode,
            "git_ref": git_ref,
            "git_commit": git_commit,
            "exit_code": 0,
            "status": "ok",
            "unsigned": bool(unsigned),
            "duration_s": 0.0,
            "steps": [{"name": "remote_dispatch", "status": "planned", "duration_s": 0.0}],
            "artifacts": [],
            "warnings": ["dry-run-dispatch: skipped remote hermes peer run invocation"],
            "errors": [],
            "log_relpath": "logs/worker.log",
            "dispatch_argv": worker_argv,
        })

    idempotency_key = contract.validate_run_id(f"linux-{run_id}"[:128])
    run_res = peer_client.run_peer_prompt(
        peer,
        prompt,
        hermes_home=hermes_home,
        idempotency_key=idempotency_key,
        timeout_s=timeout_s,
    )
    if run_res.get("timed_out"):
        return _error_result(
            run_id=run_id, peer=peer, mode=mode, git_ref=git_ref, git_commit=git_commit,
            exit_code=contract.ExitCode.TIMEOUT, error=str(run_res.get("error") or "Remote Linux run timed out"),
        )
    if run_res.get("auth_error"):
        return _error_result(
            run_id=run_id, peer=peer, mode=mode, git_ref=git_ref, git_commit=git_commit,
            exit_code=contract.ExitCode.PEER_AUTH_PENDING, error=str(run_res.get("error") or "Remote peer authentication pending"),
        )
    if not run_res.get("ok"):
        return _error_result(
            run_id=run_id, peer=peer, mode=mode, git_ref=git_ref, git_commit=git_commit,
            exit_code=contract.ExitCode.PEER_EXEC_BLOCKED, error=str(run_res.get("error") or "Remote peer run failed"),
        )
    try:
        parsed = contract.extract_framed_json(str(run_res.get("output") or ""))
    except ValueError as exc:
        return _error_result(
            run_id=run_id, peer=peer, mode=mode, git_ref=git_ref, git_commit=git_commit,
            exit_code=contract.ExitCode.PEER_EXEC_BLOCKED, error=f"Invalid worker JSON output: {exc}",
        )
    if parsed.get("schema") != "peer_worker_result" or not isinstance(parsed.get("exit_code"), int):
        return _error_result(
            run_id=run_id, peer=peer, mode=mode, git_ref=git_ref, git_commit=git_commit,
            exit_code=contract.ExitCode.PEER_EXEC_BLOCKED, error="Remote reply did not conform to peer_worker_result schema",
        )
    parsed["remote_run_id"] = run_res.get("run_id")
    return contract.redact_value(parsed)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Dispatch SOCLens Linux worker runner to justcatchy via hermes peer run.")
    parser.add_argument("--peer", default="justcatchy", help="Linux peer name (default: justcatchy).")
    parser.add_argument("--run-id", required=True, help="Validated unique run identifier.")
    parser.add_argument("--repo-url", default=None, help="Optional remote git URL passed to worker.")
    parser.add_argument("--repo-dir", default=None, help="Optional remote repo checkout path on peer.")
    parser.add_argument("--git-ref", required=True, help="Target git branch, tag, or commit ref.")
    parser.add_argument("--git-commit", default=None, help="Optional 7-40 hex SHA verified after checkout.")
    parser.add_argument("--mode", required=True, choices=("full", "fast-check", "dry-run"), help="Worker execution mode.")
    parser.add_argument("--bundles", default="", help="Optional CSV subset of Linux bundles: deb,appimage.")
    parser.add_argument("--remote-output-dir", default=None, help="Output dir on remote worker (default: ~/.cache/soclens-peer-builds/<run-id>/out).")
    parser.add_argument("--hermes-home", default=None, help="Explicit HERMES_HOME directory.")
    parser.add_argument("--timeout", type=float, default=1800.0, help="Remote peer run timeout in seconds.")
    parser.add_argument("--output", default=None, help="Optional local path to write redacted worker JSON (0600).")
    parser.add_argument("--dry-run-dispatch", action="store_true", help="Validate and build dispatch plan without invoking hermes peer run.")
    parser.add_argument("--json", action="store_true", help="Emit canonical JSON result to stdout.")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        peer = contract.validate_peer_name(args.peer)
        run_id = contract.validate_run_id(args.run_id)
        git_ref = contract.validate_git_ref(args.git_ref)
        git_commit = contract.validate_git_commit(args.git_commit) if args.git_commit else None
        bundles = contract.validate_bundles(args.bundles)
        if not (math.isfinite(args.timeout) and args.timeout > 0):
            raise ValueError("--timeout must be a positive finite number")
        remote_out = args.remote_output_dir or f"~/.cache/soclens-peer-builds/{run_id}/out"
        hermes_home = contract.resolve_hermes_home(args.hermes_home)
        result = dispatch_linux_worker(
            peer=peer,
            run_id=run_id,
            mode=args.mode,
            git_ref=git_ref,
            remote_output_dir=remote_out,
            hermes_home=hermes_home,
            git_commit=git_commit,
            repo_dir=args.repo_dir,
            repo_url=args.repo_url,
            bundles=bundles,
            timeout_s=float(args.timeout),
            dry_run_dispatch=bool(args.dry_run_dispatch),
        )
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else int(contract.ExitCode.USAGE_ERROR)
    except (ValueError, OSError) as exc:
        print(f"Usage error: {contract.redact_text(str(exc))}", file=sys.stderr)
        return int(contract.ExitCode.USAGE_ERROR)

    if args.output:
        try:
            worker_common.write_json_0600_atomic(Path(args.output).expanduser(), result)
        except (OSError, ValueError) as exc:
            print(f"Output write error: {contract.redact_text(str(exc))}", file=sys.stderr)
            return int(contract.ExitCode.USAGE_ERROR)
    print(json.dumps(result, indent=2, sort_keys=True) if args.json else linux_runner.format_human_summary(result))
    return int(result["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
