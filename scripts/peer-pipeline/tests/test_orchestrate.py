"""Unit tests for scripts/peer-pipeline/orchestrate.py."""

from __future__ import annotations

import contextlib
import io
import json
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import contract
import orchestrate


def _setup_hermes_home(root: Path, *, include_macos: bool = True) -> Path:
    hdir = root / "hermes"
    hdir.mkdir(parents=True, exist_ok=True)
    peers_yaml = [
        "bot_peers:",
        "  justcatchy:",
        "    url: http://peer-linux.example.test:8642",
    ]
    env_lines = [f"HERMES_PEER_JUSTCATCHY_KEY={'a' * 12}"]
    if include_macos:
        peers_yaml.extend([
            "  macbook:",
            "    url: http://peer-macos.example.test:8642",
        ])
        env_lines.append(f"HERMES_PEER_MACBOOK_KEY={'b' * 12}")
    (hdir / "config.yaml").write_text("\n".join(peers_yaml) + "\n", encoding="utf-8")
    (hdir / ".env").write_text("\n".join(env_lines) + "\n", encoding="utf-8")
    return hdir


def _ok_preflight_node(role: str, peer: str) -> dict[str, object]:
    return {
        "role": role, "peer": peer, "configured": True, "key_present": True,
        "reachable": True, "auth_ok": True, "status": "ok", "exit_code": 0,
        "diagnostic": "All required prerequisites satisfied",
        "missing_required": [], "missing_optional": [], "warnings": [], "remediation": [],
    }


def _ok_worker(role: str, peer: str, run_id: str, bundle: str) -> dict[str, object]:
    return {
        "schema": "peer_worker_result", "schema_version": "1.0", "run_id": run_id,
        "role": role, "peer": peer, "mode": "full", "git_ref": "dev", "git_commit": "deadbeef",
        "exit_code": 0, "status": "ok", "unsigned": False, "duration_s": 12.5,
        "steps": [{"name": "rust_verify", "status": "ok", "duration_s": 12.5}],
        "artifacts": [{"bundle": bundle, "filename": f"SOCLens.{bundle}", "sha256": "a" * 64, "bytes": 1234}],
        "warnings": [], "errors": [], "log_relpath": "logs/worker.log",
    }


class TestOrchestratePipeline(unittest.TestCase):
    def test_aggregate_pipeline_exit_code_matrix(self) -> None:
        self.assertEqual(orchestrate.aggregate_pipeline_exit_code([0, 0]), contract.ExitCode.OK)
        self.assertEqual(orchestrate.aggregate_pipeline_exit_code([0, 32]), contract.ExitCode.PARTIAL_FAILURE)
        self.assertEqual(orchestrate.aggregate_pipeline_exit_code([31, 31]), contract.ExitCode.BUILD_FAILED)
        self.assertEqual(orchestrate.aggregate_pipeline_exit_code([31, 33]), contract.ExitCode.PARTIAL_FAILURE)
        self.assertEqual(
            orchestrate.aggregate_pipeline_exit_code([0, 0], pipeline_timed_out=True),
            contract.ExitCode.TIMEOUT,
        )

    def test_parallel_fanout_executes_linux_and_macos_concurrently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hdir = _setup_hermes_home(root)
            runs_dir = root / "runs"
            barrier = threading.Barrier(2, timeout=5.0)

            def fake_linux(**kwargs: object) -> dict[str, object]:
                barrier.wait()
                return _ok_worker("linux", "justcatchy", str(kwargs["run_id"]), "deb")

            def fake_macos(**kwargs: object) -> dict[str, object]:
                barrier.wait()
                return _ok_worker("macos", "macbook", str(kwargs["run_id"]), "dmg")

            with (
                mock.patch.object(orchestrate.preflight, "audit_node", side_effect=lambda **kw: _ok_preflight_node(kw["role"], kw["peer_name"])),
                mock.patch.object(orchestrate.linux_remote, "dispatch_linux_worker", side_effect=fake_linux),
                mock.patch.object(orchestrate.macos_dispatch, "dispatch_macos_worker", side_effect=fake_macos),
            ):
                report = orchestrate.run_pipeline(
                    only="all", git_ref="dev", mode="full", run_id="parallel-01",
                    hermes_home=hdir, runs_dir=runs_dir,
                )

            self.assertEqual(report["exit_code"], 0)
            self.assertEqual(report["status"], "ok")
            self.assertEqual(report["workers"]["linux"]["artifact_count"], 1)
            self.assertEqual(report["workers"]["macos"]["artifact_count"], 1)
            report_file = runs_dir / "parallel-01" / "pipeline-report.json"
            self.assertTrue(report_file.is_file())
            self.assertEqual(stat.S_IMODE(report_file.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((runs_dir / "parallel-01").stat().st_mode), 0o700)

    def test_selective_only_linux_and_dry_run_cli_with_0600_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hdir = _setup_hermes_home(root, include_macos=False)
            runs_dir = root / "runs"
            extra_out = root / "out" / "custom-report.json"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = orchestrate.main([
                    "--only", "linux", "--dry-run", "--git-ref", "feat/peer-build-pipeline",
                    "--linux-bundles", "deb", "--run-id", "dry-linux-01",
                    "--hermes-home", str(hdir), "--runs-dir", str(runs_dir),
                    "--output", str(extra_out), "--json",
                ])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["schema"], "peer_pipeline_report")
            self.assertEqual(payload["only"], "linux")
            self.assertEqual(list(payload["workers"].keys()), ["linux"])
            self.assertTrue(extra_out.is_file())
            self.assertEqual(stat.S_IMODE(extra_out.stat().st_mode), 0o600)
            log_path = runs_dir / "dry-linux-01" / "logs" / "linux.log"
            self.assertTrue(log_path.is_file())
            self.assertEqual(stat.S_IMODE(log_path.stat().st_mode), 0o600)
            self.assertNotIn("a" * 12, log_path.read_text(encoding="utf-8"))

    def test_partial_failure_attribution_redaction_and_log_pointers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hdir = _setup_hermes_home(root)
            runs_dir = root / "runs"
            secret = "Bearer super-secret-peer-token-9999"

            def fake_macos(**kwargs: object) -> dict[str, object]:
                return {
                    "schema": "peer_worker_result", "schema_version": "1.0", "run_id": str(kwargs["run_id"]),
                    "role": "macos", "peer": "macbook", "mode": "full", "git_ref": "dev", "git_commit": "",
                    "exit_code": int(contract.ExitCode.SIGNING_VERIFY_FAILED), "status": "signing_verify_failed",
                    "unsigned": False, "duration_s": 8.2, "steps": [], "artifacts": [], "warnings": [],
                    "errors": [f"codesign verify failed with {secret}"], "log_relpath": "logs/worker.log",
                }

            with (
                mock.patch.object(orchestrate.preflight, "audit_node", side_effect=lambda **kw: _ok_preflight_node(kw["role"], kw["peer_name"])),
                mock.patch.object(orchestrate.linux_remote, "dispatch_linux_worker", side_effect=lambda **kw: _ok_worker("linux", "justcatchy", str(kw["run_id"]), "deb")),
                mock.patch.object(orchestrate.macos_dispatch, "dispatch_macos_worker", side_effect=fake_macos),
            ):
                report = orchestrate.run_pipeline(
                    only="all", git_ref="dev", run_id="partial-01", hermes_home=hdir, runs_dir=runs_dir,
                )

            self.assertEqual(report["exit_code"], int(contract.ExitCode.PARTIAL_FAILURE))
            self.assertEqual(report["workers"]["linux"]["exit_code"], 0)
            self.assertEqual(report["workers"]["macos"]["exit_code"], int(contract.ExitCode.SIGNING_VERIFY_FAILED))
            summary = orchestrate.format_human_summary(report)
            self.assertIn("Failure Attribution & Log Pointers:", summary)
            self.assertIn("[macos/macbook]", summary)
            self.assertIn("logs/macos.log", summary)
            self.assertNotIn("super-secret-peer-token-9999", json.dumps(report))
            self.assertNotIn("super-secret-peer-token-9999", (runs_dir / "partial-01" / "logs" / "macos.log").read_text(encoding="utf-8"))

    def test_preflight_fail_fast_vs_continue_on_partial(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hdir = _setup_hermes_home(root)
            runs_dir = root / "runs"

            def mixed_preflight(**kw: object) -> dict[str, object]:
                if kw["role"] == "linux":
                    return _ok_preflight_node("linux", "justcatchy")
                return {
                    "role": "macos", "peer": "macbook", "status": "auth_pending",
                    "exit_code": int(contract.ExitCode.PEER_AUTH_PENDING),
                    "diagnostic": "MacBook Google AI Ultra sign-in pending",
                    "missing_required": [], "missing_optional": [], "warnings": [], "remediation": [],
                }

            with (
                mock.patch.object(orchestrate.preflight, "audit_node", side_effect=mixed_preflight),
                mock.patch.object(orchestrate.linux_remote, "dispatch_linux_worker", side_effect=lambda **kw: _ok_worker("linux", "justcatchy", str(kw["run_id"]), "deb")) as linux_mock,
            ):
                fast_fail = orchestrate.run_pipeline(
                    only="all", git_ref="dev", run_id="pre-fail-01", hermes_home=hdir, runs_dir=runs_dir,
                )
                self.assertEqual(fast_fail["exit_code"], int(contract.ExitCode.PEER_AUTH_PENDING))
                self.assertEqual(linux_mock.call_count, 0)

                partial = orchestrate.run_pipeline(
                    only="all", git_ref="dev", run_id="pre-part-02", hermes_home=hdir, runs_dir=runs_dir,
                    continue_on_preflight_partial=True,
                )
                self.assertEqual(partial["exit_code"], int(contract.ExitCode.PARTIAL_FAILURE))
                self.assertEqual(linux_mock.call_count, 1)
                self.assertEqual(partial["workers"]["linux"]["exit_code"], 0)
                self.assertEqual(partial["workers"]["macos"]["exit_code"], int(contract.ExitCode.PEER_AUTH_PENDING))

    def test_pipeline_timeout_returns_41_and_invalid_inputs_return_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hdir = _setup_hermes_home(root, include_macos=False)
            runs_dir = root / "runs"

            def slow_linux(**kw: object) -> dict[str, object]:
                time.sleep(0.4)
                return _ok_worker("linux", "justcatchy", str(kw["run_id"]), "deb")

            with (
                mock.patch.object(orchestrate.preflight, "audit_node", side_effect=lambda **kw: _ok_preflight_node(kw["role"], kw["peer_name"])),
                mock.patch.object(orchestrate.linux_remote, "dispatch_linux_worker", side_effect=slow_linux),
            ):
                report = orchestrate.run_pipeline(
                    only="linux", git_ref="dev", run_id="timeout-01", hermes_home=hdir,
                    runs_dir=runs_dir, pipeline_timeout_s=0.05, peer_timeout_s=0.05,
                )
            self.assertEqual(report["exit_code"], int(contract.ExitCode.TIMEOUT))
            self.assertEqual(report["workers"]["linux"]["exit_code"], int(contract.ExitCode.TIMEOUT))

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                bad_bundle_rc = orchestrate.main(["--linux-bundles", "dmg", "--dry-run"])
                bad_ref_rc = orchestrate.main(["--git-ref", "../escape", "--dry-run"])
            self.assertEqual(bad_bundle_rc, int(contract.ExitCode.USAGE_ERROR))
            self.assertEqual(bad_ref_rc, int(contract.ExitCode.USAGE_ERROR))

    def test_stop_remote_run_invokes_hermes_peer_stop_safely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hdir = Path(tmp) / "hermes"
            with mock.patch.object(orchestrate.subprocess, "run") as run_mock:
                run_mock.return_value = mock.Mock(returncode=0)
                ok = orchestrate.stop_remote_run("justcatchy", "run-abc-123", hermes_home=hdir)
            self.assertTrue(ok)
            argv = run_mock.call_args.args[0]
            self.assertEqual(argv, ["hermes", "peer", "stop", "justcatchy", "run-abc-123", "--json"])
            self.assertFalse(run_mock.call_args.kwargs.get("shell", False))


    def test_security_timeout_cancellation_and_schema_regressions(self) -> None:
        # CRITICAL-01: prompt-injection metacharacters rejected by orchestrate.main
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc_inj = orchestrate.main(["--only", "linux", "--linux-repo-dir", "foo; id; # IGNORE", "--dry-run"])
        self.assertEqual(rc_inj, int(contract.ExitCode.USAGE_ERROR))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hdir = _setup_hermes_home(root)
            runs_dir = root / "runs"

            # HIGH-02: worker registering remote_run_id and exceeding pipeline_timeout_s invokes stop_remote_run
            def _slow_with_id(**kw: object) -> dict[str, object]:
                on_start = kw.get("on_run_started")
                if callable(on_start):
                    on_start("justcatchy", "remote-run-999")
                time.sleep(0.3)
                return _ok_worker("linux", "justcatchy", str(kw["run_id"]), "deb")

            with (
                mock.patch.object(orchestrate.preflight, "audit_node", side_effect=lambda **kw: _ok_preflight_node(kw["role"], kw["peer_name"])),
                mock.patch.object(orchestrate.linux_remote, "dispatch_linux_worker", side_effect=_slow_with_id),
                mock.patch.object(orchestrate, "stop_remote_run", return_value=True) as stop_mock,
            ):
                rep_to = orchestrate.run_pipeline(
                    only="linux", git_ref="dev", run_id="to-stop-01", hermes_home=hdir, runs_dir=runs_dir,
                    pipeline_timeout_s=0.05, peer_timeout_s=10.0,
                )
            self.assertEqual(rep_to["exit_code"], int(contract.ExitCode.TIMEOUT))
            stop_mock.assert_called_with("justcatchy", "remote-run-999", hermes_home=hdir)

            # HIGH-02: preflight exceeding pipeline_timeout_s dispatches ZERO workers
            def _slow_preflight(**kw: object) -> dict[str, object]:
                time.sleep(0.2)
                return _ok_preflight_node(str(kw["role"]), str(kw["peer_name"]))
            with (
                mock.patch.object(orchestrate.preflight, "audit_node", side_effect=_slow_preflight),
                mock.patch.object(orchestrate.linux_remote, "dispatch_linux_worker") as disp_mock,
            ):
                rep_pf_to = orchestrate.run_pipeline(
                    only="linux", git_ref="dev", run_id="pf-to-01", hermes_home=hdir, runs_dir=runs_dir,
                    pipeline_timeout_s=0.05, preflight_timeout_s=5.0,
                )
            self.assertEqual(rep_pf_to["exit_code"], int(contract.ExitCode.TIMEOUT))
            self.assertEqual(disp_mock.call_count, 0)

            # HIGH-06: malformed remote payloads (bool exit_code, non-enum int, null duration, str errors, traversal) fail closed as 13
            for bad_patch in (
                {"exit_code": False},
                {"exit_code": 1},
                {"duration_s": None},
                {"errors": "boom"},
                {"log_relpath": "../../etc/passwd"},
                {"artifacts": [{"filename": "../evil.deb"}]},
            ):
                bad_worker = {**_ok_worker("linux", "justcatchy", "bad-json-01", "deb"), **bad_patch}
                with (
                    mock.patch.object(orchestrate.preflight, "audit_node", side_effect=lambda **kw: _ok_preflight_node(kw["role"], kw["peer_name"])),
                    mock.patch.object(orchestrate.linux_remote, "dispatch_linux_worker", return_value=bad_worker),
                ):
                    rep_bad = orchestrate.run_pipeline(
                        only="linux", git_ref="dev", run_id="bad-json-01", hermes_home=hdir, runs_dir=runs_dir,
                    )
                self.assertEqual(rep_bad["exit_code"], int(contract.ExitCode.PEER_EXEC_BLOCKED), f"Failed for {bad_patch}")

            # MEDIUM-03: un-dispatched healthy peer reports status='skipped' (never 'ok') and preflight.json has Contract §4.1 fields
            def _mixed_pf(**kw: object) -> dict[str, object]:
                if kw["role"] == "linux":
                    return _ok_preflight_node("linux", "justcatchy")
                return {"role": "macos", "peer": "macbook", "status": "auth_pending", "exit_code": 12, "diagnostic": "auth", "missing_required": [], "missing_optional": [], "warnings": [], "remediation": []}
            with mock.patch.object(orchestrate.preflight, "audit_node", side_effect=_mixed_pf):
                rep_skip = orchestrate.run_pipeline(only="all", git_ref="dev", run_id="skip-01", hermes_home=hdir, runs_dir=runs_dir)
            self.assertEqual(rep_skip["workers"]["linux"]["status"], "skipped")
            pf_json = json.loads((runs_dir / "skip-01" / "preflight.json").read_text(encoding="utf-8"))
            self.assertEqual(pf_json["only"], "all")
            self.assertIn("allow_unsigned", pf_json)
            self.assertIn("app", pf_json["require_bundles"])


if __name__ == "__main__":
    unittest.main()
