#!/usr/bin/env python3
"""Central justdocker orchestrator for parallel Linux/macOS builds via `hermes peer run`."""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import json
import math
import os
import signal
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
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
_VALID_CODES = frozenset(int(c) for c in contract.ExitCode)


def generate_run_id() -> str:
    """Generate a validated UTC timestamped run identifier."""
    return contract.validate_run_id(f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{uuid.uuid4().hex[:8]}")


def aggregate_pipeline_exit_code(
    worker_codes: Iterable[int | contract.ExitCode], *, pipeline_timed_out: bool = False
) -> contract.ExitCode:
    """Aggregate parallel worker exit codes per PEER_BUILD_PIPELINE_CONTRACT section 5."""
    if pipeline_timed_out:
        return contract.ExitCode.TIMEOUT
    parsed: list[contract.ExitCode] = []
    for code in worker_codes:
        if isinstance(code, bool) or not isinstance(code, int) or int(code) not in _VALID_CODES:
            parsed.append(contract.ExitCode.PEER_EXEC_BLOCKED)
        else:
            parsed.append(contract.ExitCode(int(code)))
    if not parsed or all(c == contract.ExitCode.OK for c in parsed):
        return contract.ExitCode.OK
    if any(c == contract.ExitCode.OK for c in parsed):
        return contract.ExitCode.PARTIAL_FAILURE
    unique = set(parsed)
    return next(iter(unique)) if len(unique) == 1 else contract.ExitCode.PARTIAL_FAILURE


def stop_remote_run(peer: str, remote_run_id: str, *, hermes_home: Path, timeout_s: float = 10.0) -> bool:
    """Best-effort `hermes peer stop <peer> <run_id> --json` to prevent orphaned remote runs."""
    valid_peer = contract.validate_peer_name(peer)
    valid_remote_id = contract.validate_run_id(remote_run_id)
    child_env = {**os.environ, "HERMES_HOME": str(Path(hermes_home))}
    if key := contract.load_peer_key(valid_peer, Path(hermes_home)):
        child_env[contract.peer_key_env_name(valid_peer)] = key
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        proc = subprocess.run(
            ["hermes", "peer", "stop", valid_peer, valid_remote_id, "--json"],
            text=True, capture_output=True, timeout=timeout_s, env=child_env, check=False,
        )
        return proc.returncode == 0
    return False


def _display_path(path: Path) -> str:
    text, home = str(path), str(Path.home())
    return "~" if text == home else ("~" + text[len(home):] if text.startswith(home + os.sep) else contract.redact_text(text))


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
    exit_code: contract.ExitCode, error: str | None = None, warning: str | None = None,
    status: str | None = None, duration_s: float = 0.0, unsigned: bool = False,
) -> dict[str, Any]:
    return contract.redact_value({
        "schema": "peer_worker_result", "schema_version": contract.SCHEMA_VERSION,
        "run_id": run_id, "role": role, "peer": peer, "mode": mode,
        "git_ref": git_ref, "git_commit": git_commit or "", "exit_code": int(exit_code),
        "status": status or ("ok" if exit_code == contract.ExitCode.OK else exit_code.name.lower()),
        "unsigned": bool(unsigned), "duration_s": round(duration_s, 2),
        "steps": [], "artifacts": [],
        "warnings": [warning] if warning else [], "errors": [error] if error else [], "log_relpath": "",
    })


def _render_node_log(
    *, role: str, peer: str, run_id: str, preflight_node: Mapping[str, Any] | None,
    worker_result: Mapping[str, Any], remote_output_dir: str,
) -> str:
    lines = [
        f"=== SOCLens Peer Pipeline Node Log ({role} / {peer}) ===",
        f"run_id: {run_id}", f"timestamp_utc: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
    ]
    if preflight_node is not None:
        lines.append(f"[preflight] status={preflight_node.get('status')} exit={preflight_node.get('exit_code')} diagnostic={preflight_node.get('diagnostic', '')}")
        lines.extend(f"[preflight:remediation] {step}" for step in preflight_node.get("remediation") or [])
    lines.append(f"[worker] status={worker_result.get('status')} exit={worker_result.get('exit_code')} duration_s={worker_result.get('duration_s', 0.0)}")
    if remote_run_id := worker_result.get("remote_run_id"):
        lines.append(f"[worker] remote_run_id={remote_run_id}")
    if dispatch_argv := worker_result.get("dispatch_argv"):
        lines.append(f"[worker:dry-run] argv={' '.join(str(a) for a in dispatch_argv)}")
    if remote_cmd := worker_result.get("remote_command"):
        lines.append(f"[worker:dry-run] command={remote_cmd}")
    lines.extend(f"[step] {s.get('name', '?')}: {s.get('status', '?')} ({s.get('duration_s', 0.0)}s)" for s in worker_result.get("steps") or [] if isinstance(s, Mapping))
    lines.extend(f"[artifact] bundle={a.get('bundle', '?')} file={a.get('filename', '?')} bytes={a.get('bytes', 0)} sha256={a.get('sha256', '')}" for a in worker_result.get("artifacts") or [] if isinstance(a, Mapping))
    lines.extend(f"[warn] {w}" for w in worker_result.get("warnings") or [])
    lines.extend(f"[error] {e}" for e in worker_result.get("errors") or [])
    remote_log = str(worker_result.get("log_relpath") or "logs/worker.log")
    lines.append(f"[remote_log_hint] {peer}:{remote_output_dir}/{remote_log}")
    return contract.redact_text("\n".join(lines) + "\n")


def _pf_err_node(role: str, peer: str, status: str, code: contract.ExitCode, diag: str) -> dict[str, Any]:
    return contract.redact_value({"role": role, "peer": peer, "status": status, "exit_code": int(code), "diagnostic": diag, "missing_required": [], "missing_optional": [], "warnings": [], "remediation": []})


def _run_preflight_stage(
    *, only: str, targets: Sequence[tuple[str, str]], hermes_home: Path, peers: dict[str, dict[str, str]],
    timeout_s: float, preflight_timeout_s: float, deadline: float, dry_run: bool, skip_remote_exec: bool,
    allow_unsigned: bool, role_bundles: Mapping[str, list[str]], run_dir: Path,
    cancel_event: threading.Event, on_run_started: Callable[[str, str], None],
) -> dict[str, Any]:
    nodes, timed_out = {}, False
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(targets)))
    try:
        eff_exec_t = max(0.1, min(preflight_timeout_s, max(0.0, deadline - time.monotonic())))
        future_map = {
            pool.submit(
                preflight.audit_node, role=role, peer_name=peer, hermes_home=hermes_home, peers=peers,
                timeout_s=min(timeout_s, eff_exec_t), exec_timeout_s=eff_exec_t, dry_run=dry_run,
                skip_remote_exec=skip_remote_exec, allow_unsigned=allow_unsigned,
                require_bundles=list(role_bundles.get(role, [])), cancel_event=cancel_event, on_run_started=on_run_started,
            ): (role, peer) for role, peer in targets
        }
        done, not_done = concurrent.futures.wait(future_map, timeout=max(0.0, deadline - time.monotonic()))
        for fut in done:
            role, peer = future_map[fut]
            try:
                nodes[role] = fut.result()
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:  # pragma: no cover
                nodes[role] = _pf_err_node(role, peer, "exec_blocked", contract.ExitCode.PEER_EXEC_BLOCKED, f"Preflight raised unexpected error: {exc}")
        if not_done:
            timed_out = True
            cancel_event.set()
            for fut in not_done:
                role, peer = future_map[fut]
                fut.cancel()
                nodes[role] = _pf_err_node(role, peer, "timeout", contract.ExitCode.TIMEOUT, f"Preflight exceeded pipeline deadline on '{peer}'")
    finally:
        pool.shutdown(wait=not timed_out, cancel_futures=True)

    ordered_nodes = {role: nodes[role] for role, _ in targets}
    overall = contract.ExitCode.TIMEOUT if timed_out else contract.aggregate_preflight_exit_code(n["exit_code"] for n in ordered_nodes.values())
    merged_bundles = list(dict.fromkeys(b for role, _ in targets for b in role_bundles.get(role, [])))
    report = contract.redact_value({
        "schema": "peer_preflight_report", "schema_version": contract.SCHEMA_VERSION,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mode": "dry-run" if dry_run else ("http-only" if skip_remote_exec else "full"),
        "hermes_home": _display_path(hermes_home), "only": only,
        "allow_unsigned": bool(allow_unsigned), "require_bundles": merged_bundles,
        "exit_code": int(overall), "status": "ok" if overall == contract.ExitCode.OK else overall.name.lower(),
        "nodes": ordered_nodes,
    })
    worker_common.write_json_0600_atomic(run_dir / "preflight.json", report)
    return report


def _dispatch_one_role(
    *, role: str, peer: str, run_id: str, mode: str, git_ref: str, git_commit: str | None, repo_url: str | None,
    linux_repo_dir: str | None, macos_repo_dir: str | None, linux_bundles: Sequence[str], macos_bundles: Sequence[str],
    allow_unsigned: bool, notarize: bool, remote_output_dir: str, hermes_home: Path, http_timeout_s: float,
    peer_timeout_s: float, dry_run: bool, skip_http_probe: bool, cancel_event: threading.Event, on_run_started: Callable[[str, str], None],
) -> dict[str, Any]:
    if role == "linux":
        return linux_remote.dispatch_linux_worker(
            peer=peer, run_id=run_id, mode=mode, git_ref=git_ref, remote_output_dir=remote_output_dir, hermes_home=hermes_home,
            git_commit=git_commit, repo_dir=linux_repo_dir, repo_url=repo_url, bundles=linux_bundles, unsigned=allow_unsigned,
            http_timeout_s=http_timeout_s, timeout_s=peer_timeout_s, dry_run_dispatch=dry_run, skip_http_probe=skip_http_probe,
            cancel_event=cancel_event, on_run_started=on_run_started,
        )
    return macos_dispatch.dispatch_macos_worker(
        run_id=run_id, git_ref=git_ref, mode=mode, bundles=macos_bundles, peer=peer, hermes_home=hermes_home,
        repo_url=repo_url, repo_dir=macos_repo_dir, git_commit=git_commit, remote_output_dir=remote_output_dir,
        unsigned=allow_unsigned, notarize=notarize, timeout_s=http_timeout_s, exec_timeout_s=peer_timeout_s,
        dry_run=dry_run, skip_http_probe=skip_http_probe, cancel_event=cancel_event, on_run_started=on_run_started,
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
        worker_common.validate_safe_path_str(linux_repo_dir, "linux_repo_dir")
    if macos_repo_dir:
        worker_common.validate_safe_path_str(macos_repo_dir, "macos_repo_dir")
    valid_linux_bundles = _validate_role_bundles(linux_bundles, linux_runner.LINUX_BUNDLES, "Linux")
    valid_macos_bundles = _validate_role_bundles(macos_bundles, macos_worker.MACOS_VALID_BUNDLES, "macOS")
    http_t, pre_t = _check_pos_finite(http_timeout_s, "timeout"), _check_pos_finite(preflight_timeout_s, "preflight_timeout")
    peer_t, pipe_t = _check_pos_finite(peer_timeout_s, "peer_timeout"), _check_pos_finite(pipeline_timeout_s, "pipeline_timeout")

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
    cancel_event = threading.Event()
    active_lock = threading.Lock()
    active_runs: set[tuple[str, str]] = set()

    def _syn(role: str, peer: str, code: contract.ExitCode, *, err: str | None = None, warn: str | None = None, status: str | None = None, dur: float = 0.0) -> dict[str, Any]:
        return _synthetic_worker_result(role=role, peer=peer, run_id=valid_run_id, mode=effective_mode, git_ref=valid_ref, git_commit=valid_commit, exit_code=code, error=err, warning=warn, status=status, duration_s=dur, unsigned=allow_unsigned)

    def _on_run_started(peer_name: str, remote_id: str) -> None:
        with active_lock:
            active_runs.add((peer_name, remote_id))
        if cancel_event.is_set():
            stop_remote_run(peer_name, remote_id, hermes_home=resolved_home)

    def _cancel_active_runs() -> None:
        cancel_event.set()
        with active_lock:
            to_stop = list(active_runs)
        for p_name, r_id in to_stop:
            stop_remote_run(p_name, r_id, hermes_home=resolved_home)

    prev_sigint = signal.getsignal(signal.SIGINT) if threading.current_thread() is threading.main_thread() else None
    if prev_sigint is not None:
        def _handle_sig(_signum: int, _frame: Any) -> None:
            _cancel_active_runs()
            raise KeyboardInterrupt
        signal.signal(signal.SIGINT, _handle_sig)

    preflight_report, worker_results, dispatch_targets, pipeline_timed_out = None, {}, [], False
    try:
        if not skip_preflight:
            role_bundles = {"linux": list(valid_linux_bundles), "macos": list(valid_macos_bundles) if valid_macos_bundles else (["app", "dmg"] if effective_mode == "full" else [])}
            preflight_report = _run_preflight_stage(
                only=only, targets=targets, hermes_home=resolved_home, peers=peers, timeout_s=http_t,
                preflight_timeout_s=pre_t, deadline=deadline, dry_run=dry_run, skip_remote_exec=skip_preflight_remote_exec,
                allow_unsigned=allow_unsigned, role_bundles=role_bundles, run_dir=run_dir, cancel_event=cancel_event, on_run_started=_on_run_started,
            )
            if preflight_report["exit_code"] == int(contract.ExitCode.TIMEOUT):
                _cancel_active_runs()

        if time.monotonic() >= deadline:
            pipeline_timed_out = True
            _cancel_active_runs()
            worker_results.update({r: _syn(r, p, contract.ExitCode.TIMEOUT, err=f"Pipeline wall-clock timeout ({pipe_t:.1f}s) exceeded before worker dispatch") for r, p in targets})
        elif preflight_report is not None and int(preflight_report["exit_code"]) != 0:
            for role, peer in targets:
                node = preflight_report["nodes"][role]
                code = contract.ExitCode(int(node["exit_code"]))
                if continue_on_preflight_partial and code == contract.ExitCode.OK:
                    dispatch_targets.append((role, peer))
                elif code == contract.ExitCode.OK:
                    worker_results[role] = _syn(role, peer, contract.ExitCode.OK, status="skipped", warn="Not dispatched because sibling peer failed preflight")
                else:
                    worker_results[role] = _syn(role, peer, code, err=f"Preflight failed: {node.get('diagnostic', '')}")
        else:
            dispatch_targets = list(targets)

        if dispatch_targets:
            executor = concurrent.futures.ThreadPoolExecutor(max_workers=len(dispatch_targets))
            future_map: dict[concurrent.futures.Future[dict[str, Any]], tuple[str, str, float]] = {}
            try:
                rem_w = deadline - time.monotonic()
                if rem_w <= 0:
                    pipeline_timed_out = True
                    _cancel_active_runs()
                    worker_results.update({r: _syn(r, p, contract.ExitCode.TIMEOUT, err=f"Pipeline wall-clock timeout ({pipe_t:.1f}s) exceeded before dispatch") for r, p in dispatch_targets})
                else:
                    eff_peer_t = min(peer_t, rem_w)
                    for role, peer in dispatch_targets:
                        fut = executor.submit(
                            _dispatch_one_role, role=role, peer=peer, run_id=valid_run_id, mode=effective_mode,
                            git_ref=valid_ref, git_commit=valid_commit, repo_url=valid_repo_url,
                            linux_repo_dir=linux_repo_dir, macos_repo_dir=macos_repo_dir,
                            linux_bundles=valid_linux_bundles, macos_bundles=valid_macos_bundles,
                            allow_unsigned=allow_unsigned, notarize=notarize, remote_output_dir=remote_output_dir,
                            hermes_home=resolved_home, http_timeout_s=http_t, peer_timeout_s=eff_peer_t,
                            dry_run=dry_run, skip_http_probe=not skip_preflight, cancel_event=cancel_event, on_run_started=_on_run_started,
                        )
                        future_map[fut] = (role, peer, time.monotonic())
                    done, not_done = concurrent.futures.wait(future_map, timeout=max(0.0, deadline - time.monotonic()))
                    for fut in done:
                        role, peer, w_start = future_map[fut]
                        try:
                            worker_results[role] = contract.validate_worker_result(fut.result(), expected_run_id=valid_run_id, expected_role=role)
                        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                            worker_results[role] = _syn(role, peer, contract.ExitCode.PEER_EXEC_BLOCKED, err=f"Dispatcher/worker result error: {exc}", dur=time.monotonic() - w_start)
                    if not_done:
                        pipeline_timed_out = True
                        _cancel_active_runs()
                        for fut in not_done:
                            role, peer, w_start = future_map[fut]
                            fut.cancel()
                            worker_results[role] = _syn(role, peer, contract.ExitCode.TIMEOUT, err=f"Pipeline wall-clock timeout ({pipe_t:.1f}s) exceeded while waiting on '{peer}'", dur=time.monotonic() - w_start)
            finally:
                executor.shutdown(wait=not pipeline_timed_out, cancel_futures=True)
    except KeyboardInterrupt:
        _cancel_active_runs()
        raise
    finally:
        if prev_sigint is not None:
            signal.signal(signal.SIGINT, prev_sigint)

    workers_summary: dict[str, dict[str, Any]] = {}
    top_warnings, top_errors = [], []
    for role, peer in targets:
        w_res, result_path, log_path = worker_results[role], workers_dir / f"{role}-result.json", logs_dir / f"{role}.log"
        worker_common.write_json_0600_atomic(result_path, w_res)
        worker_common.write_text_0600_atomic(log_path, _render_node_log(role=role, peer=peer, run_id=valid_run_id, preflight_node=(preflight_report or {}).get("nodes", {}).get(role), worker_result=w_res, remote_output_dir=remote_output_dir))
        arts, errs, warns = list(w_res.get("artifacts") or []), list(w_res.get("errors") or []), list(w_res.get("warnings") or [])
        top_warnings.extend(f"[{role}/{peer}] {w}" for w in warns)
        top_errors.extend(f"[{role}/{peer}] {e}" for e in errs)
        workers_summary[role] = {
            "peer": peer, "exit_code": int(w_res.get("exit_code", contract.ExitCode.PEER_EXEC_BLOCKED)), "status": str(w_res.get("status", "failed")),
            "duration_s": float(w_res.get("duration_s", 0.0)), "steps": list(w_res.get("steps") or []), "artifacts": arts, "artifact_count": len(arts),
            "warnings": warns, "errors": errs, "remote_run_id": w_res.get("remote_run_id"), "remote_log_relpath": str(w_res.get("log_relpath") or "logs/worker.log"),
            "local_result_path": _display_path(result_path), "local_log_path": _display_path(log_path),
        }

    if pipeline_timed_out:
        overall = contract.ExitCode.TIMEOUT
    elif not dispatch_targets and preflight_report is not None:
        overall = contract.ExitCode(int(preflight_report["exit_code"]))
    else:
        overall = aggregate_pipeline_exit_code((w["exit_code"] for w in workers_summary.values()), pipeline_timed_out=pipeline_timed_out)

    report_path = run_dir / "pipeline-report.json"
    report = contract.redact_value({
        "schema": "peer_pipeline_report", "schema_version": contract.SCHEMA_VERSION, "run_id": valid_run_id,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "git_ref": valid_ref, "git_commit": valid_commit or "",
        "mode": effective_mode, "only": only, "dry_run": bool(dry_run), "duration_s": round(time.monotonic() - started, 2),
        "exit_code": int(overall), "status": "ok" if overall == contract.ExitCode.OK else overall.name.lower(),
        "run_dir": _display_path(run_dir), "report_path": _display_path(report_path),
        "preflight": {"skipped": bool(skip_preflight), "exit_code": 0 if preflight_report is None else int(preflight_report["exit_code"]), "status": "skipped" if preflight_report is None else str(preflight_report["status"]), "report_path": None if preflight_report is None else _display_path(run_dir / "preflight.json")},
        "workers": workers_summary, "warnings": top_warnings, "errors": top_errors,
    })
    worker_common.write_json_0600_atomic(report_path, report)
    return report


def format_human_summary(report: Mapping[str, Any]) -> str:
    """Format a concise operator summary with failure attribution and log pointers."""
    lines = [
        f"SOCLens Peer Build Pipeline (v{report['schema_version']}, run_id={report['run_id']})",
        f"mode={report['mode']} only={report['only']} git_ref={report['git_ref']} status={report['status']} exit={report['exit_code']} duration={report['duration_s']}s",
        f"preflight: status={report['preflight']['status']} exit={report['preflight']['exit_code']}",
        f"{'ROLE':<7} {'PEER':<14} {'STATUS':<22} {'EXIT':<5} {'DUR(s)':<8} {'ARTS':<5} LOG",
        "-" * 86,
    ]
    failed_roles: list[tuple[str, Mapping[str, Any]]] = []
    for role, w in report.get("workers", {}).items():
        lines.append(f"{role:<7} {w['peer']:<14} {w['status']:<22} {w['exit_code']:<5} {w['duration_s']:<8.2f} {w['artifact_count']:<5} {w['local_log_path']}")
        if int(w["exit_code"]) != 0:
            failed_roles.append((role, w))
    lines.append(f"Report: {report['report_path']}")
    if report["preflight"].get("report_path"):
        lines.append(f"Preflight: {report['preflight']['report_path']}")
    if failed_roles:
        lines.extend(["", "Failure Attribution & Log Pointers:"])
        for role, w in failed_roles:
            reason = "; ".join(w.get("errors") or [w.get("status", "failed")])
            lines.append(f"  - [{role}/{w['peer']}] exit={w['exit_code']} {reason}")
            lines.append(f"    local_log: {w['local_log_path']} | result: {w['local_result_path']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Orchestrate parallel Linux/macOS SOCLens builds via hermes peer run.")
    p.add_argument("--only", choices=VALID_ONLY, default="all")
    p.add_argument("--mode", choices=VALID_MODES, default="full")
    for flag, default in (
        ("--linux-peer", os.environ.get("PEER_PIPELINE_LINUX_PEER", "justcatchy")),
        ("--macos-peer", os.environ.get("PEER_PIPELINE_MACOS_PEER", "macbook")),
        ("--git-ref", "dev"), ("--git-commit", None), ("--repo-url", None),
        ("--linux-repo-dir", None), ("--macos-repo-dir", None),
        ("--linux-bundles", ""), ("--macos-bundles", ""), ("--run-id", None),
        ("--hermes-home", None), ("--runs-dir", DEFAULT_RUNS_DIR), ("--output", None),
    ):
        p.add_argument(flag, default=default)
    for flag, default in (("--timeout", 8.0), ("--preflight-timeout", 60.0), ("--peer-timeout", 1800.0), ("--pipeline-timeout", 2400.0)):
        p.add_argument(flag, type=float, default=default)
    for flag in ("--allow-unsigned", "--notarize", "--skip-preflight", "--skip-preflight-remote-exec", "--continue-on-preflight-partial", "--dry-run", "--json"):
        p.add_argument(flag, action="store_true")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        hhome = worker_common.validate_safe_path(args.hermes_home, "hermes_home") if args.hermes_home else None
        runs_d = worker_common.validate_safe_path(args.runs_dir, "runs_dir")
        out_p = worker_common.validate_safe_path(args.output, "output") if args.output else None
        report = run_pipeline(
            only=args.only, linux_peer=args.linux_peer, macos_peer=args.macos_peer, git_ref=args.git_ref, git_commit=args.git_commit,
            repo_url=args.repo_url, linux_repo_dir=args.linux_repo_dir, macos_repo_dir=args.macos_repo_dir, mode=args.mode,
            linux_bundles=args.linux_bundles, macos_bundles=args.macos_bundles, allow_unsigned=bool(args.allow_unsigned),
            notarize=bool(args.notarize), run_id=args.run_id, hermes_home=hhome, runs_dir=runs_d, http_timeout_s=args.timeout,
            preflight_timeout_s=args.preflight_timeout, peer_timeout_s=args.peer_timeout, pipeline_timeout_s=args.pipeline_timeout,
            skip_preflight=bool(args.skip_preflight), skip_preflight_remote_exec=bool(args.skip_preflight_remote_exec),
            continue_on_preflight_partial=bool(args.continue_on_preflight_partial), dry_run=bool(args.dry_run),
        )
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else int(contract.ExitCode.USAGE_ERROR)
    except (ValueError, OSError) as exc:
        print(f"Usage error: {contract.redact_text(str(exc))}", file=sys.stderr)
        return int(contract.ExitCode.USAGE_ERROR)

    if out_p is not None:
        try:
            worker_common.write_json_0600_atomic(out_p, report)
        except (OSError, ValueError) as exc:
            print(f"Output write error: {contract.redact_text(str(exc))}", file=sys.stderr)
            return int(contract.ExitCode.USAGE_ERROR)
    print(json.dumps(report, indent=2, sort_keys=True) if args.json else format_human_summary(report))
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
