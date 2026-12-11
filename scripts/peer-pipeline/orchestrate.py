#!/usr/bin/env python3
"""Central justdocker orchestrator for parallel Linux/macOS builds via `hermes peer run`."""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import json
import math
import os
import subprocess
import sys
import time
import uuid
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

try:
    from . import (
        contract,
        linux_remote,
        linux_runner,
        macos_dispatch,
        macos_worker,
        preflight,
        worker_common,
    )
except ImportError:  # pragma: no cover - direct CLI invocation
    _THIS_DIR = str(Path(__file__).resolve().parent)
    if _THIS_DIR not in sys.path:
        sys.path.insert(0, _THIS_DIR)
    import contract  # type: ignore[no-redef]
    import linux_remote  # type: ignore[no-redef]
    import linux_runner  # type: ignore[no-redef]
    import macos_dispatch  # type: ignore[no-redef]
    import macos_worker  # type: ignore[no-redef]
    import preflight  # type: ignore[no-redef]
    import worker_common  # type: ignore[no-redef]

DEFAULT_RUNS_DIR = "~/.cache/soclens-peer-pipeline/runs"
VALID_ONLY = ("all", "linux", "macos")
VALID_MODES = ("full", "fast-check", "dry-run")


def generate_run_id() -> str:
    """Generate a validated UTC timestamped run identifier."""
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    return contract.validate_run_id(f"{stamp}-{uuid.uuid4().hex[:8]}")


def aggregate_pipeline_exit_code(
    worker_codes: Iterable[int | contract.ExitCode], *, pipeline_timed_out: bool = False
) -> contract.ExitCode:
    """Aggregate parallel worker exit codes per PEER_BUILD_PIPELINE_CONTRACT section 5."""
    if pipeline_timed_out:
        return contract.ExitCode.TIMEOUT
    parsed = [contract.ExitCode(int(code)) for code in worker_codes]
    if not parsed or all(code == contract.ExitCode.OK for code in parsed):
        return contract.ExitCode.OK
    if any(code == contract.ExitCode.OK for code in parsed):
        return contract.ExitCode.PARTIAL_FAILURE
    unique_failures = set(parsed)
    return next(iter(unique_failures)) if len(unique_failures) == 1 else contract.ExitCode.PARTIAL_FAILURE


def stop_remote_run(peer: str, remote_run_id: str, *, hermes_home: Path, timeout_s: float = 10.0) -> bool:
    """Best-effort `hermes peer stop <peer> <run_id> --json` to prevent orphaned remote runs."""
    valid_peer = contract.validate_peer_name(peer)
    valid_remote_id = contract.validate_run_id(remote_run_id)
    child_env = {**os.environ, "HERMES_HOME": str(Path(hermes_home))}
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        proc = subprocess.run(
            ["hermes", "peer", "stop", valid_peer, valid_remote_id, "--json"],
            text=True, capture_output=True, timeout=timeout_s, env=child_env, check=False,
        )
        return proc.returncode == 0
    return False


def _display_path(path: Path) -> str:
    text, home = str(path), str(Path.home())
    if text == home:
        return "~"
    return "~" + text[len(home):] if text.startswith(home + os.sep) else contract.redact_text(text)


def _check_pos_finite(value: float, label: str) -> float:
    val = float(value)
    if not (math.isfinite(val) and val > 0):
        raise ValueError(f"{label} must be a positive finite number")
    return val


def _validate_role_bundles(raw: str | Sequence[str], allowed: frozenset[str], role: str) -> list[str]:
    bundles = contract.validate_bundles(raw)
    invalid = [b for b in bundles if b not in allowed]
    if invalid:
        raise ValueError(f"Unsupported {role} bundle target(s): {', '.join(invalid)}")
    return bundles


def _synthetic_worker_result(
    *, role: str, peer: str, run_id: str, mode: str, git_ref: str, git_commit: str | None,
    exit_code: contract.ExitCode, error: str, duration_s: float = 0.0, unsigned: bool = False,
) -> dict[str, Any]:
    return contract.redact_value({
        "schema": "peer_worker_result",
        "schema_version": contract.SCHEMA_VERSION,
        "run_id": run_id,
        "role": role,
        "peer": peer,
        "mode": mode,
        "git_ref": git_ref,
        "git_commit": git_commit or "",
        "exit_code": int(exit_code),
        "status": exit_code.name.lower(),
        "unsigned": bool(unsigned),
        "duration_s": round(duration_s, 2),
        "steps": [],
        "artifacts": [],
        "warnings": [],
        "errors": [error],
        "log_relpath": "",
    })


def _render_node_log(
    *, role: str, peer: str, run_id: str, preflight_node: Mapping[str, Any] | None,
    worker_result: Mapping[str, Any], remote_output_dir: str,
) -> str:
    lines = [
        f"=== SOCLens Peer Pipeline Node Log ({role} / {peer}) ===",
        f"run_id: {run_id}",
        f"timestamp_utc: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
    ]
    if preflight_node is not None:
        lines.append(
            f"[preflight] status={preflight_node.get('status')} exit={preflight_node.get('exit_code')} "
            f"diagnostic={preflight_node.get('diagnostic', '')}"
        )
        for step in preflight_node.get("remediation") or []:
            lines.append(f"[preflight:remediation] {step}")
    lines.append(
        f"[worker] status={worker_result.get('status')} exit={worker_result.get('exit_code')} "
        f"duration_s={worker_result.get('duration_s', 0.0)}"
    )
    if remote_run_id := worker_result.get("remote_run_id"):
        lines.append(f"[worker] remote_run_id={remote_run_id}")
    if dispatch_argv := worker_result.get("dispatch_argv"):
        lines.append(f"[worker:dry-run] argv={' '.join(str(a) for a in dispatch_argv)}")
    if remote_cmd := worker_result.get("remote_command"):
        lines.append(f"[worker:dry-run] command={remote_cmd}")
    for step in worker_result.get("steps") or []:
        if isinstance(step, Mapping):
            lines.append(f"[step] {step.get('name', '?')}: {step.get('status', '?')} ({step.get('duration_s', 0.0)}s)")
    for art in worker_result.get("artifacts") or []:
        if isinstance(art, Mapping):
            lines.append(
                f"[artifact] bundle={art.get('bundle', '?')} file={art.get('filename', '?')} "
                f"bytes={art.get('bytes', 0)} sha256={art.get('sha256', '')}"
            )
    for warn in worker_result.get("warnings") or []:
        lines.append(f"[warn] {warn}")
    for err in worker_result.get("errors") or []:
        lines.append(f"[error] {err}")
    remote_log = str(worker_result.get("log_relpath") or "logs/worker.log")
    lines.append(f"[remote_log_hint] {peer}:{remote_output_dir}/{remote_log}")
    return contract.redact_text("\n".join(lines) + "\n")


def _run_preflight_stage(
    *, targets: Sequence[tuple[str, str]], hermes_home: Path, peers: dict[str, dict[str, str]],
    timeout_s: float, preflight_timeout_s: float, dry_run: bool, skip_remote_exec: bool,
    allow_unsigned: bool, require_bundles: Sequence[str], run_dir: Path,
) -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(targets))) as pool:
        future_map = {
            pool.submit(
                preflight.audit_node,
                role=role,
                peer_name=peer,
                hermes_home=hermes_home,
                peers=peers,
                timeout_s=timeout_s,
                exec_timeout_s=preflight_timeout_s,
                dry_run=dry_run,
                skip_remote_exec=skip_remote_exec,
                allow_unsigned=allow_unsigned,
                require_bundles=list(require_bundles),
            ): (role, peer)
            for role, peer in targets
        }
        for fut in concurrent.futures.as_completed(future_map):
            role, peer = future_map[fut]
            try:
                nodes[role] = fut.result()
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:  # pragma: no cover
                nodes[role] = contract.redact_value({
                    "role": role, "peer": peer, "status": "exec_blocked",
                    "exit_code": int(contract.ExitCode.PEER_EXEC_BLOCKED),
                    "diagnostic": f"Preflight raised unexpected error: {exc}",
                    "missing_required": [], "missing_optional": [], "warnings": [], "remediation": [],
                })
    ordered_nodes = {role: nodes[role] for role, _ in targets}
    overall = contract.aggregate_preflight_exit_code(n["exit_code"] for n in ordered_nodes.values())
    report = contract.redact_value({
        "schema": "peer_preflight_report",
        "schema_version": contract.SCHEMA_VERSION,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mode": "dry-run" if dry_run else ("http-only" if skip_remote_exec else "full"),
        "hermes_home": _display_path(hermes_home),
        "exit_code": int(overall),
        "status": "ok" if overall == contract.ExitCode.OK else overall.name.lower(),
        "nodes": ordered_nodes,
    })
    worker_common.write_json_0600_atomic(run_dir / "preflight.json", report)
    return report


def _dispatch_one_role(
    *, role: str, peer: str, run_id: str, mode: str, git_ref: str, git_commit: str | None,
    repo_url: str | None, linux_repo_dir: str | None, macos_repo_dir: str | None,
    linux_bundles: Sequence[str], macos_bundles: Sequence[str], allow_unsigned: bool, notarize: bool,
    remote_output_dir: str, hermes_home: Path, http_timeout_s: float, peer_timeout_s: float, dry_run: bool,
) -> dict[str, Any]:
    if role == "linux":
        return linux_remote.dispatch_linux_worker(
            peer=peer, run_id=run_id, mode=mode, git_ref=git_ref, remote_output_dir=remote_output_dir,
            hermes_home=hermes_home, git_commit=git_commit, repo_dir=linux_repo_dir, repo_url=repo_url,
            bundles=linux_bundles, unsigned=allow_unsigned, timeout_s=peer_timeout_s, dry_run_dispatch=dry_run,
        )
    return macos_dispatch.dispatch_macos_worker(
        run_id=run_id, git_ref=git_ref, mode=mode, bundles=macos_bundles, peer=peer,
        hermes_home=hermes_home, repo_url=repo_url, repo_dir=macos_repo_dir, git_commit=git_commit,
        remote_output_dir=remote_output_dir, unsigned=allow_unsigned, notarize=notarize,
        timeout_s=http_timeout_s, exec_timeout_s=peer_timeout_s, dry_run=dry_run,
    )


def run_pipeline(
    *, only: str = "all", linux_peer: str = "justcatchy", macos_peer: str = "macbook",
    git_ref: str = "dev", git_commit: str | None = None, repo_url: str | None = None,
    linux_repo_dir: str | None = None, macos_repo_dir: str | None = None,
    mode: str = "full", linux_bundles: Sequence[str] = (), macos_bundles: Sequence[str] = (),
    allow_unsigned: bool = False, notarize: bool = False, run_id: str | None = None,
    hermes_home: Path | None = None, runs_dir: Path | None = None,
    http_timeout_s: float = 8.0, preflight_timeout_s: float = 60.0,
    peer_timeout_s: float = 1800.0, pipeline_timeout_s: float = 2400.0,
    skip_preflight: bool = False, skip_preflight_remote_exec: bool = False,
    continue_on_preflight_partial: bool = False, dry_run: bool = False,
) -> dict[str, Any]:
    """Run preflight, fan out parallel Linux/macOS workers, and write consolidated report."""
    if only not in VALID_ONLY:
        raise ValueError(f"Unsupported --only target: {only!r}")
    if mode not in VALID_MODES:
        raise ValueError(f"Unsupported --mode: {mode!r}")
    valid_linux_peer = contract.validate_peer_name(linux_peer)
    valid_macos_peer = contract.validate_peer_name(macos_peer)
    valid_ref = contract.validate_git_ref(git_ref)
    valid_commit = contract.validate_git_commit(git_commit) if git_commit else None
    valid_run_id = contract.validate_run_id(run_id) if run_id else generate_run_id()
    valid_repo_url = worker_common.validate_repo_url(repo_url) if repo_url else None
    if linux_repo_dir:
        worker_common.validate_safe_path(linux_repo_dir, "linux_repo_dir")
    if macos_repo_dir:
        worker_common.validate_safe_path(macos_repo_dir, "macos_repo_dir")
    valid_linux_bundles = _validate_role_bundles(linux_bundles, linux_runner.LINUX_BUNDLES, "Linux")
    valid_macos_bundles = _validate_role_bundles(macos_bundles, macos_worker.MACOS_VALID_BUNDLES, "macOS")
    http_t = _check_pos_finite(http_timeout_s, "timeout")
    pre_t = _check_pos_finite(preflight_timeout_s, "preflight_timeout")
    peer_t = _check_pos_finite(peer_timeout_s, "peer_timeout")
    pipe_t = _check_pos_finite(pipeline_timeout_s, "pipeline_timeout")

    resolved_home = contract.resolve_hermes_home(hermes_home)
    peers = contract.load_bot_peers(resolved_home)
    base_runs = Path(runs_dir).expanduser() if runs_dir is not None else Path(DEFAULT_RUNS_DIR).expanduser()
    run_dir = worker_common.ensure_dir_0700(base_runs / valid_run_id)
    workers_dir = worker_common.ensure_dir_0700(run_dir / "workers")
    logs_dir = worker_common.ensure_dir_0700(run_dir / "logs")
    remote_output_dir = f"~/.cache/soclens-peer-builds/{valid_run_id}/out"

    targets: list[tuple[str, str]] = (
        [("linux", valid_linux_peer), ("macos", valid_macos_peer)] if only == "all"
        else ([("linux", valid_linux_peer)] if only == "linux" else [("macos", valid_macos_peer)])
    )
    started = time.monotonic()
    deadline = started + pipe_t
    effective_mode = "dry-run" if dry_run else mode

    preflight_report: dict[str, Any] | None = None
    if not skip_preflight:
        req_bundles = [*valid_linux_bundles, *valid_macos_bundles]
        preflight_report = _run_preflight_stage(
            targets=targets, hermes_home=resolved_home, peers=peers, timeout_s=http_t,
            preflight_timeout_s=pre_t, dry_run=dry_run, skip_remote_exec=skip_preflight_remote_exec,
            allow_unsigned=allow_unsigned, require_bundles=req_bundles, run_dir=run_dir,
        )

    worker_results: dict[str, dict[str, Any]] = {}
    dispatch_targets: list[tuple[str, str]] = []
    if preflight_report is not None and int(preflight_report["exit_code"]) != 0:
        if continue_on_preflight_partial:
            for role, peer in targets:
                node = preflight_report["nodes"][role]
                if int(node["exit_code"]) == 0:
                    dispatch_targets.append((role, peer))
                else:
                    worker_results[role] = _synthetic_worker_result(
                        role=role, peer=peer, run_id=valid_run_id, mode=effective_mode, git_ref=valid_ref,
                        git_commit=valid_commit, exit_code=contract.ExitCode(int(node["exit_code"])),
                        error=f"Skipped due to preflight failure: {node.get('diagnostic', '')}", unsigned=allow_unsigned,
                    )
        else:
            for role, peer in targets:
                node = preflight_report["nodes"][role]
                code = contract.ExitCode(int(node["exit_code"]))
                msg = (
                    f"Preflight failed: {node.get('diagnostic', '')}" if code != contract.ExitCode.OK
                    else "Not dispatched because sibling peer failed preflight"
                )
                worker_results[role] = _synthetic_worker_result(
                    role=role, peer=peer, run_id=valid_run_id, mode=effective_mode, git_ref=valid_ref,
                    git_commit=valid_commit, exit_code=code, error=msg, unsigned=allow_unsigned,
                )
    else:
        dispatch_targets = list(targets)

    pipeline_timed_out = False
    if dispatch_targets:
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=len(dispatch_targets))
        future_map: dict[concurrent.futures.Future[dict[str, Any]], tuple[str, str, float]] = {}
        try:
            remaining_for_workers = max(1.0, deadline - time.monotonic())
            effective_peer_timeout = min(peer_t, remaining_for_workers)
            for role, peer in dispatch_targets:
                fut = executor.submit(
                    _dispatch_one_role,
                    role=role, peer=peer, run_id=valid_run_id, mode=effective_mode, git_ref=valid_ref,
                    git_commit=valid_commit, repo_url=valid_repo_url, linux_repo_dir=linux_repo_dir,
                    macos_repo_dir=macos_repo_dir, linux_bundles=valid_linux_bundles,
                    macos_bundles=valid_macos_bundles, allow_unsigned=allow_unsigned, notarize=notarize,
                    remote_output_dir=remote_output_dir, hermes_home=resolved_home,
                    http_timeout_s=http_t, peer_timeout_s=effective_peer_timeout, dry_run=dry_run,
                )
                future_map[fut] = (role, peer, time.monotonic())
            wait_budget = max(0.0, deadline - time.monotonic())
            done, not_done = concurrent.futures.wait(future_map, timeout=wait_budget)
            for fut in done:
                role, peer, w_start = future_map[fut]
                try:
                    worker_results[role] = fut.result()
                except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                    worker_results[role] = _synthetic_worker_result(
                        role=role, peer=peer, run_id=valid_run_id, mode=effective_mode, git_ref=valid_ref,
                        git_commit=valid_commit, exit_code=contract.ExitCode.PEER_EXEC_BLOCKED,
                        error=f"Dispatcher raised error: {exc}", duration_s=time.monotonic() - w_start,
                        unsigned=allow_unsigned,
                    )
            if not_done:
                pipeline_timed_out = True
                for fut in not_done:
                    role, peer, w_start = future_map[fut]
                    fut.cancel()
                    worker_results[role] = _synthetic_worker_result(
                        role=role, peer=peer, run_id=valid_run_id, mode=effective_mode, git_ref=valid_ref,
                        git_commit=valid_commit, exit_code=contract.ExitCode.TIMEOUT,
                        error=f"Pipeline wall-clock timeout ({pipe_t:.1f}s) exceeded while waiting on '{peer}'",
                        duration_s=time.monotonic() - w_start, unsigned=allow_unsigned,
                    )
        finally:
            executor.shutdown(wait=not pipeline_timed_out, cancel_futures=True)

    workers_summary: dict[str, dict[str, Any]] = {}
    top_warnings: list[str] = []
    top_errors: list[str] = []
    for role, peer in targets:
        w_res = worker_results[role]
        result_path = workers_dir / f"{role}-result.json"
        log_path = logs_dir / f"{role}.log"
        worker_common.write_json_0600_atomic(result_path, w_res)
        pre_node = (preflight_report or {}).get("nodes", {}).get(role)
        log_text = _render_node_log(
            role=role, peer=peer, run_id=valid_run_id, preflight_node=pre_node,
            worker_result=w_res, remote_output_dir=remote_output_dir,
        )
        worker_common.write_text_0600_atomic(log_path, log_text)
        artifacts = list(w_res.get("artifacts") or [])
        errors = list(w_res.get("errors") or [])
        warnings = list(w_res.get("warnings") or [])
        for warn in warnings:
            top_warnings.append(f"[{role}/{peer}] {warn}")
        for err in errors:
            top_errors.append(f"[{role}/{peer}] {err}")
        workers_summary[role] = {
            "peer": peer,
            "exit_code": int(w_res.get("exit_code", contract.ExitCode.PEER_EXEC_BLOCKED)),
            "status": str(w_res.get("status", "failed")),
            "duration_s": float(w_res.get("duration_s", 0.0)),
            "steps": list(w_res.get("steps") or []),
            "artifacts": artifacts,
            "artifact_count": len(artifacts),
            "warnings": warnings,
            "errors": errors,
            "remote_run_id": w_res.get("remote_run_id"),
            "remote_log_relpath": str(w_res.get("log_relpath") or "logs/worker.log"),
            "local_result_path": _display_path(result_path),
            "local_log_path": _display_path(log_path),
        }

    if not dispatch_targets and preflight_report is not None:
        overall = contract.ExitCode(int(preflight_report["exit_code"]))
    else:
        overall = aggregate_pipeline_exit_code(
            (w["exit_code"] for w in workers_summary.values()), pipeline_timed_out=pipeline_timed_out
        )

    report_path = run_dir / "pipeline-report.json"
    report = contract.redact_value({
        "schema": "peer_pipeline_report",
        "schema_version": contract.SCHEMA_VERSION,
        "run_id": valid_run_id,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "git_ref": valid_ref,
        "git_commit": valid_commit or "",
        "mode": effective_mode,
        "only": only,
        "dry_run": bool(dry_run),
        "duration_s": round(time.monotonic() - started, 2),
        "exit_code": int(overall),
        "status": "ok" if overall == contract.ExitCode.OK else overall.name.lower(),
        "run_dir": _display_path(run_dir),
        "report_path": _display_path(report_path),
        "preflight": {
            "skipped": bool(skip_preflight),
            "exit_code": 0 if preflight_report is None else int(preflight_report["exit_code"]),
            "status": "skipped" if preflight_report is None else str(preflight_report["status"]),
            "report_path": None if preflight_report is None else _display_path(run_dir / "preflight.json"),
        },
        "workers": workers_summary,
        "warnings": top_warnings,
        "errors": top_errors,
    })
    worker_common.write_json_0600_atomic(report_path, report)
    return report


def format_human_summary(report: Mapping[str, Any]) -> str:
    """Format a concise operator summary with failure attribution and log pointers."""
    lines = [
        f"SOCLens Peer Build Pipeline (v{report['schema_version']}, run_id={report['run_id']})",
        (f"mode={report['mode']} only={report['only']} git_ref={report['git_ref']} "
         f"status={report['status']} exit={report['exit_code']} duration={report['duration_s']}s"),
        f"preflight: status={report['preflight']['status']} exit={report['preflight']['exit_code']}",
        f"{'ROLE':<7} {'PEER':<14} {'STATUS':<22} {'EXIT':<5} {'DUR(s)':<8} {'ARTS':<5} LOG",
        "-" * 86,
    ]
    failed_roles: list[tuple[str, Mapping[str, Any]]] = []
    for role, w in report.get("workers", {}).items():
        lines.append(
            f"{role:<7} {w['peer']:<14} {w['status']:<22} {w['exit_code']:<5} "
            f"{w['duration_s']:<8.2f} {w['artifact_count']:<5} {w['local_log_path']}"
        )
        if int(w["exit_code"]) != 0:
            failed_roles.append((role, w))
    lines.append(f"Report: {report['report_path']}")
    if report["preflight"].get("report_path"):
        lines.append(f"Preflight: {report['preflight']['report_path']}")
    if failed_roles:
        lines.append("")
        lines.append("Failure Attribution & Log Pointers:")
        for role, w in failed_roles:
            reason = "; ".join(w.get("errors") or [w.get("status", "failed")])
            lines.append(f"  - [{role}/{w['peer']}] exit={w['exit_code']} {reason}")
            lines.append(f"    local_log: {w['local_log_path']} | result: {w['local_result_path']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Orchestrate parallel Linux/macOS SOCLens builds via hermes peer run.")
    p.add_argument("--only", choices=VALID_ONLY, default="all", help="Target peer subset (default: all).")
    p.add_argument("--linux-peer", default=os.environ.get("PEER_PIPELINE_LINUX_PEER", "justcatchy"))
    p.add_argument("--macos-peer", default=os.environ.get("PEER_PIPELINE_MACOS_PEER", "macbook"))
    p.add_argument("--git-ref", default="dev", help="Git branch, tag, or commit ref to build (default: dev).")
    p.add_argument("--git-commit", default=None, help="Optional 7-40 hex SHA verified by workers after checkout.")
    p.add_argument("--repo-url", default=None, help="Optional remote git URL passed to workers.")
    p.add_argument("--linux-repo-dir", default=None, help="Optional repo checkout path on Linux peer.")
    p.add_argument("--macos-repo-dir", default=None, help="Optional repo checkout path on macOS peer.")
    p.add_argument("--mode", choices=VALID_MODES, default="full", help="Worker execution mode (default: full).")
    p.add_argument("--linux-bundles", default="", help="Optional CSV subset of Linux bundles (deb,appimage).")
    p.add_argument("--macos-bundles", default="", help="Optional CSV subset of macOS bundles (app,dmg).")
    p.add_argument("--allow-unsigned", action="store_true", help="Allow unsigned macOS smoke build/preflight.")
    p.add_argument("--notarize", action="store_true", help="Enable macOS notarization on macbook.")
    p.add_argument("--run-id", default=None, help="Optional validated run id (auto-generated if omitted).")
    p.add_argument("--hermes-home", default=None, help="Explicit HERMES_HOME directory.")
    p.add_argument("--runs-dir", default=DEFAULT_RUNS_DIR, help="Local runs root dir (default: ~/.cache/soclens-peer-pipeline/runs).")
    p.add_argument("--timeout", type=float, default=8.0, help="HTTP probe timeout seconds (default: 8).")
    p.add_argument("--preflight-timeout", type=float, default=60.0, help="Per-peer preflight remote timeout seconds.")
    p.add_argument("--peer-timeout", type=float, default=1800.0, help="Per-peer build/test timeout seconds.")
    p.add_argument("--pipeline-timeout", type=float, default=2400.0, help="Overall wall-clock pipeline timeout seconds.")
    p.add_argument("--skip-preflight", action="store_true", help="Skip preflight checks before dispatch.")
    p.add_argument("--skip-preflight-remote-exec", action="store_true", help="Run HTTP-only preflight checks.")
    p.add_argument("--continue-on-preflight-partial", action="store_true", help="Dispatch healthy peers even if another peer fails preflight.")
    p.add_argument("--dry-run", action="store_true", help="Validate config and emit dry-run pipeline report without remote execution.")
    p.add_argument("--output", default=None, help="Optional extra path to write redacted pipeline-report.json (0600).")
    p.add_argument("--json", action="store_true", help="Emit canonical JSON report to stdout.")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        report = run_pipeline(
            only=args.only,
            linux_peer=args.linux_peer,
            macos_peer=args.macos_peer,
            git_ref=args.git_ref,
            git_commit=args.git_commit,
            repo_url=args.repo_url,
            linux_repo_dir=args.linux_repo_dir,
            macos_repo_dir=args.macos_repo_dir,
            mode=args.mode,
            linux_bundles=args.linux_bundles,
            macos_bundles=args.macos_bundles,
            allow_unsigned=bool(args.allow_unsigned),
            notarize=bool(args.notarize),
            run_id=args.run_id,
            hermes_home=Path(args.hermes_home).expanduser() if args.hermes_home else None,
            runs_dir=Path(args.runs_dir).expanduser(),
            http_timeout_s=args.timeout,
            preflight_timeout_s=args.preflight_timeout,
            peer_timeout_s=args.peer_timeout,
            pipeline_timeout_s=args.pipeline_timeout,
            skip_preflight=bool(args.skip_preflight),
            skip_preflight_remote_exec=bool(args.skip_preflight_remote_exec),
            continue_on_preflight_partial=bool(args.continue_on_preflight_partial),
            dry_run=bool(args.dry_run),
        )
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else int(contract.ExitCode.USAGE_ERROR)
    except (ValueError, OSError) as exc:
        print(f"Usage error: {contract.redact_text(str(exc))}", file=sys.stderr)
        return int(contract.ExitCode.USAGE_ERROR)

    if args.output:
        try:
            worker_common.write_json_0600_atomic(Path(args.output).expanduser(), report)
        except (OSError, ValueError) as exc:
            print(f"Output write error: {contract.redact_text(str(exc))}", file=sys.stderr)
            return int(contract.ExitCode.USAGE_ERROR)
    print(json.dumps(report, indent=2, sort_keys=True) if args.json else format_human_summary(report))
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
