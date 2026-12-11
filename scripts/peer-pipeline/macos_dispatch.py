#!/usr/bin/env python3
"""Safe justdocker -> macbook dispatcher for SOCLens macOS ARM64 worker via hermes peer run."""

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
    from . import contract, macos_worker, peer_client, worker_common
except ImportError:  # pragma: no cover - direct CLI invocation
    _THIS_DIR = str(Path(__file__).resolve().parent)
    if _THIS_DIR not in sys.path:
        sys.path.insert(0, _THIS_DIR)
    import contract  # type: ignore[no-redef]
    import macos_worker  # type: ignore[no-redef]
    import peer_client  # type: ignore[no-redef]
    import worker_common  # type: ignore[no-redef]


def build_macos_worker_argv(
    *, run_id: str, git_ref: str, mode: str, bundles: Sequence[str],
    repo_url: str | None = None, repo_dir: str | None = None, git_commit: str | None = None,
    output_dir: str | None = None, unsigned: bool = False, notarize: bool = False, peer: str = "macbook",
) -> list[str]:
    """Construct validated, shell-safe argv list for macos_worker.py on macbook."""
    valid_run = contract.validate_run_id(run_id)
    valid_ref = contract.validate_git_ref(git_ref)
    valid_peer = contract.validate_peer_name(peer)
    if mode not in macos_worker.VALID_MODES:
        raise ValueError(f"Unsupported mode: {mode!r}")
    valid_bundles = macos_worker.validate_macos_bundles(list(bundles), mode)
    out_path = worker_common.validate_safe_path_str(output_dir or f"~/.cache/soclens-peer-builds/{valid_run}/out", "remote output-dir")

    argv = [
        "python3", "-B", "scripts/peer-pipeline/macos_worker.py",
        "--run-id", valid_run, "--git-ref", valid_ref, "--mode", mode,
        "--output-dir", out_path, "--peer", valid_peer, "--framed",
    ]
    if repo_url:
        argv.extend(["--repo-url", worker_common.validate_repo_url(repo_url)])
    if repo_dir:
        argv.extend(["--repo-dir", worker_common.validate_safe_path_str(repo_dir, "remote repo-dir")])
    if git_commit:
        argv.extend(["--git-commit", contract.validate_git_commit(git_commit)])
    if valid_bundles:
        argv.extend(["--bundles", ",".join(valid_bundles)])
    if unsigned:
        argv.append("--unsigned")
    if notarize:
        argv.append("--notarize")
    return argv


def build_macos_worker_prompt(argv: Sequence[str]) -> str:
    """Build a No-Approval-Stall remote prompt invoking the checked-in macOS worker script."""
    quoted_cmd = " ".join(shlex.quote(tok) for tok in argv)
    return (
        "Execute the checked-in SOCLens macOS ARM64 worker script directly and return ONLY its framed JSON output.\n"
        "RULES:\n"
        "- Run ONLY this exact command from the SOCLens repo checkout (no inline python3 -c, sh -c, or heredocs):\n"
        f"  {quoted_cmd}\n"
        "- NEVER print signing certificates, keychain passphrases, Apple passwords, API keys, or local home paths.\n"
        f"- Return ONLY the JSON block between {contract.JSON_BEGIN_MARKER} and {contract.JSON_END_MARKER}."
    )


def _error_result(
    run_id: str, peer: str, mode: str, git_ref: str, unsigned: bool,
    code: contract.ExitCode, msg: str, started: float, *, remote_run_id: str | None = None,
) -> dict[str, Any]:
    return contract.redact_value({
        "schema": "peer_worker_result", "schema_version": contract.SCHEMA_VERSION, "run_id": run_id,
        "role": "macos", "peer": peer, "mode": mode, "target": macos_worker.MACOS_TARGET,
        "git_ref": git_ref, "git_commit": "", "exit_code": int(code), "status": code.name.lower(),
        "unsigned": bool(unsigned), "duration_s": round(time.monotonic() - started, 2),
        "steps": [], "artifacts": [], "warnings": [], "errors": [msg], "log_relpath": "",
        "remote_run_id": remote_run_id,
    })


def dispatch_macos_worker(
    *, run_id: str, git_ref: str, mode: str, bundles: Sequence[str] = (),
    peer: str = "macbook", hermes_home: Path | None = None, repo_url: str | None = None,
    repo_dir: str | None = None, git_commit: str | None = None, remote_output_dir: str | None = None,
    unsigned: bool = False, notarize: bool = False, timeout_s: float = 8.0,
    exec_timeout_s: float = 1800.0, dry_run: bool = False,
    skip_http_probe: bool = False,
    cancel_event: threading.Event | None = None,
    on_run_started: Callable[[str, str], None] | None = None,
) -> dict[str, Any]:
    """Dispatch macos_worker.py on macbook via hermes peer run with auth/reachability gating."""
    started = time.monotonic()
    argv = build_macos_worker_argv(
        run_id=run_id, git_ref=git_ref, mode=mode, bundles=bundles, repo_url=repo_url,
        repo_dir=repo_dir, git_commit=git_commit, output_dir=remote_output_dir,
        unsigned=unsigned, notarize=notarize, peer=peer,
    )
    prompt = build_macos_worker_prompt(argv)
    resolved_home = contract.resolve_hermes_home(hermes_home)
    peers = contract.load_bot_peers(resolved_home)
    peer_cfg = peers.get(peer)
    api_key = contract.load_peer_key(peer, resolved_home)
    if not peer_cfg or not peer_cfg.get("url") or not api_key:
        return _error_result(
            run_id, peer, mode, git_ref, unsigned, contract.ExitCode.PEER_UNCONFIGURED,
            f"Peer '{peer}' is not configured or {contract.peer_key_env_name(peer)} is missing", started,
        )
    if dry_run:
        return contract.redact_value({
            "schema": "peer_worker_result", "schema_version": contract.SCHEMA_VERSION, "run_id": run_id,
            "role": "macos", "peer": peer, "mode": "dry-run", "target": macos_worker.MACOS_TARGET,
            "git_ref": git_ref, "git_commit": git_commit or "", "exit_code": 0, "status": "ok",
            "unsigned": bool(unsigned), "duration_s": round(time.monotonic() - started, 2),
            "steps": [{"name": "dispatch_dry_run", "status": "ok", "duration_s": 0.0}],
            "remote_command": " ".join(shlex.quote(tok) for tok in argv),
            "artifacts": [], "warnings": ["dry-run mode: no remote hermes peer run submitted"], "errors": [], "log_relpath": "",
        })

    if not skip_http_probe:
        probe = peer_client.probe_peer_http(peer, peer_cfg["url"], api_key, timeout_s=timeout_s, role="macos")
        if probe["exit_code"] != 0:
            return _error_result(run_id, peer, mode, git_ref, unsigned, contract.ExitCode(probe["exit_code"]), probe["diagnostic"], started)

    remaining_timeout = exec_timeout_s - (time.monotonic() - started)
    if remaining_timeout <= 0:
        return _error_result(run_id, peer, mode, git_ref, unsigned, contract.ExitCode.TIMEOUT, "macOS peer timeout exhausted before dispatch", started)

    idempotency_key = contract.safe_idempotency_key("macos", run_id)
    run = peer_client.run_peer_prompt(
        peer, prompt, hermes_home=resolved_home, idempotency_key=idempotency_key,
        timeout_s=remaining_timeout, cancel_event=cancel_event, on_run_started=on_run_started,
    )
    remote_rid = run.get("run_id")
    if run["auth_error"]:
        return _error_result(
            run_id, peer, mode, git_ref, unsigned, contract.ExitCode.PEER_AUTH_PENDING,
            run["error"] or "MacBook LLM provider authentication pending (complete Google AI Ultra sign-in on macbook)",
            started, remote_run_id=remote_rid,
        )
    if run["timed_out"]:
        return _error_result(run_id, peer, mode, git_ref, unsigned, contract.ExitCode.TIMEOUT, run["error"] or "macOS peer run timed out", started, remote_run_id=remote_rid)
    if not run["ok"]:
        return _error_result(run_id, peer, mode, git_ref, unsigned, contract.ExitCode.PEER_EXEC_BLOCKED, run["error"] or f"Peer run ended with status={run['status']}", started, remote_run_id=remote_rid)

    try:
        parsed = contract.extract_framed_json(run["output"])
        validated = contract.validate_worker_result(parsed, expected_run_id=run_id, expected_role="macos")
    except ValueError as exc:
        return _error_result(run_id, peer, mode, git_ref, unsigned, contract.ExitCode.PEER_EXEC_BLOCKED, f"Invalid worker JSON output: {exc}", started, remote_run_id=remote_rid)
    validated["remote_run_id"] = remote_rid
    return validated


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Dispatch SOCLens macOS ARM64 worker on macbook via hermes peer run.")
    p.add_argument("--run-id", required=True)
    p.add_argument("--git-ref", required=True)
    p.add_argument("--git-commit")
    p.add_argument("--repo-url")
    p.add_argument("--repo-dir")
    p.add_argument("--remote-output-dir")
    p.add_argument("--mode", default="full", choices=sorted(macos_worker.VALID_MODES))
    p.add_argument("--bundles", default="")
    p.add_argument("--peer", default="macbook")
    p.add_argument("--hermes-home")
    p.add_argument("--unsigned", action="store_true")
    p.add_argument("--notarize", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--exec-timeout", type=float, default=1800.0)
    p.add_argument("--output", help="Optional local file path to write redacted worker-result JSON (0600)")
    p.add_argument("--json", action="store_true")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        if not (math.isfinite(args.timeout) and args.timeout > 0 and math.isfinite(args.exec_timeout) and args.exec_timeout > 0):
            raise ValueError("--timeout and --exec-timeout must be positive finite numbers")
        bundles = macos_worker.validate_macos_bundles(args.bundles, args.mode)
        hermes_home = worker_common.validate_safe_path(args.hermes_home, "hermes_home") if args.hermes_home else None
        out_path = worker_common.validate_safe_path(args.output, "output") if args.output else None
        res = dispatch_macos_worker(
            run_id=args.run_id, git_ref=args.git_ref, mode=args.mode, bundles=bundles, peer=args.peer,
            hermes_home=hermes_home, repo_url=args.repo_url, repo_dir=args.repo_dir, git_commit=args.git_commit,
            remote_output_dir=args.remote_output_dir, unsigned=args.unsigned, notarize=args.notarize,
            timeout_s=args.timeout, exec_timeout_s=args.exec_timeout, dry_run=args.dry_run,
        )
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else int(contract.ExitCode.USAGE_ERROR)
    except ValueError as exc:
        print(f"Usage error: {contract.redact_text(str(exc))}", file=sys.stderr)
        return int(contract.ExitCode.USAGE_ERROR)

    if out_path is not None:
        try:
            worker_common.write_json_0600_atomic(out_path, res)
        except (OSError, ValueError) as exc:
            print(f"Output write error: {contract.redact_text(str(exc))}", file=sys.stderr)
            return int(contract.ExitCode.USAGE_ERROR)
    print(json.dumps(res, indent=2, sort_keys=True) if args.json else f"{res['peer']} -> {res['status']} (exit={res['exit_code']})")
    return int(res["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
