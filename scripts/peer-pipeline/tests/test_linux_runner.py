"""Stdlib unittest suite for SOCLens Linux worker runner and remote dispatcher."""

from __future__ import annotations

import io
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_PIPELINE_DIR = Path(__file__).resolve().parent.parent
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(_PIPELINE_DIR))

import contract
import linux_remote
import linux_runner
import worker_common


def _init_temp_git_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    for argv in (
        ["git", "init", "-b", "main"],
        ["git", "config", "user.email", "ci@example.test"],
        ["git", "config", "user.name", "CI Test"],
        ["git", "config", "commit.gpgsign", "false"],
    ):
        subprocess.run(argv, cwd=str(repo_dir), check=True, capture_output=True, text=True)
    (repo_dir / "README.md").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo_dir), check=True, capture_output=True)
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(repo_dir), check=True, capture_output=True, text=True).stdout.strip()
    return sha.lower()


class TestWorkerCommon(unittest.TestCase):
    def test_validate_repo_url_accepts_safe_and_rejects_secrets_or_flags(self) -> None:
        self.assertEqual(worker_common.validate_repo_url("https://github.com/example/soclens.git"), "https://github.com/example/soclens.git")
        self.assertEqual(worker_common.validate_repo_url("git@github.com:example/soclens.git"), "git@github.com:example/soclens.git")
        self.assertEqual(worker_common.validate_repo_url("ssh://git@git.example.test/org/soclens.git"), "ssh://git@git.example.test/org/soclens.git")
        for bad in (
            "",
            "--upload-pack=id",
            "https://user:" + "pass" + "@github.com/example/repo.git",
            "https://" + "token" + "@github.com/example/repo.git",
            "http://insecure.example.test/repo.git",
            "git@github.com:org/repo.git;id",
            "https://github.com/org/repo.git\nfoo",
        ):
            with self.assertRaises(ValueError):
                worker_common.validate_repo_url(bad)

    def test_cargo_and_vitest_count_parsers(self) -> None:
        cargo_out = (
            "test result: ok. 12 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n"
            "test result: FAILED. 3 passed; 2 failed; 0 ignored; 0 measured; 4 filtered out\n"
        )
        self.assertEqual(
            worker_common.parse_cargo_test_counts(cargo_out),
            {"passed": 15, "failed": 2, "ignored": 1, "filtered_out": 4, "suites": 2},
        )
        vitest_out = "\x1b[32m Tests  2 failed | 41 passed | 1 skipped (44)\x1b[0m\n"
        self.assertEqual(worker_common.parse_vitest_counts(vitest_out), {"passed": 41, "failed": 2, "skipped": 1})

    def test_sync_isolated_worktree_leaves_source_clean_and_verifies_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo_dir = base / "src-repo"
            head_sha = _init_temp_git_repo(repo_dir)
            wt_dir = base / "work" / "run1" / "worktree"
            log_buf = io.StringIO()

            sha, err, cleanup = worker_common.sync_isolated_worktree(
                repo_dir=repo_dir, repo_url=None, git_ref="main", git_commit=head_sha[:12], worktree_dir=wt_dir, log_fh=log_buf
            )
            try:
                self.assertIsNone(err)
                self.assertEqual(sha, head_sha)
                self.assertTrue((wt_dir / "README.md").is_file())
                (wt_dir / "dirty.tmp").write_text("temp", encoding="utf-8")
            finally:
                cleanup()

            self.assertFalse(wt_dir.exists())
            status = subprocess.run(["git", "status", "--porcelain"], cwd=str(repo_dir), check=True, capture_output=True, text=True).stdout
            self.assertEqual(status, "")

            bad_sha, mismatch_err, cleanup2 = worker_common.sync_isolated_worktree(
                repo_dir=repo_dir, repo_url=None, git_ref="main", git_commit="0000000", worktree_dir=wt_dir, log_fh=log_buf
            )
            cleanup2()
            self.assertEqual(bad_sha, head_sha)
            self.assertIsNotNone(mismatch_err)


class TestLinuxRunner(unittest.TestCase):
    def test_cli_rejects_invalid_inputs_and_non_linux_bundles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = str(Path(tmp) / "out")
            rc = linux_runner.main(["--run-id", "r1", "--git-ref", "main", "--mode", "dry-run", "--bundles", "dmg", "--output-dir", out])
            self.assertEqual(rc, int(contract.ExitCode.USAGE_ERROR))
            rc2 = linux_runner.main(["--run-id", "../bad", "--git-ref", "main", "--mode", "dry-run", "--output-dir", out])
            self.assertEqual(rc2, int(contract.ExitCode.USAGE_ERROR))

    def test_dry_run_emits_framed_json_with_0600_files_and_rejects_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            stdout_buf = io.StringIO()
            with mock.patch("sys.stdout", stdout_buf):
                rc = linux_runner.main([
                    "--run-id", "run-dry-01", "--git-ref", "feat/peer-build-pipeline",
                    "--mode", "dry-run", "--output-dir", str(out_dir), "--json",
                ])
            self.assertEqual(rc, 0)
            parsed = contract.extract_framed_json(stdout_buf.getvalue())
            self.assertEqual(parsed["schema"], "peer_worker_result")
            self.assertEqual(parsed["role"], "linux")
            self.assertEqual(parsed["exit_code"], 0)
            result_file = out_dir / "worker-result.json"
            log_file = out_dir / "logs" / "worker.log"
            self.assertTrue(result_file.is_file() and log_file.is_file())
            self.assertEqual(stat.S_IMODE(result_file.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(log_file.stat().st_mode), 0o600)

            # Symlink target must be rejected
            sym_out = Path(tmp) / "sym-out"
            sym_out.symlink_to(out_dir)
            rc_sym = linux_runner.main([
                "--run-id", "run-dry-02", "--git-ref", "main", "--mode", "dry-run", "--output-dir", str(sym_out),
            ])
            self.assertEqual(rc_sym, int(contract.ExitCode.USAGE_ERROR))

    def test_exit_code_propagation_for_prereq_test_and_full_success(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo_dir = base / "repo"
            head_sha = _init_temp_git_repo(repo_dir)
            target_dir = base / "target"
            out_dir = base / "out-prereq"

            # 1) Missing prereqs -> PREREQ_MISSING (20)
            with mock.patch.object(linux_runner, "check_linux_prereqs", return_value=(["webkit2gtk-4.1"], [], [])):
                res = linux_runner.execute_linux_run(
                    run_id="r-prereq", peer="justcatchy", mode="fast-check", git_ref="main", git_commit=None,
                    repo_dir=repo_dir, repo_url=None, requested_bundles=(), output_dir=out_dir,
                    work_root=base / "work", cargo_target_dir=target_dir, unsigned=False, keep_worktree=False, step_timeout_s=30.0,
                )
            self.assertEqual(res["exit_code"], int(contract.ExitCode.PREREQ_MISSING))

            # 2) Rust test failure -> TEST_FAILED (32)
            out_fail = base / "out-test-fail"
            with (
                mock.patch.object(linux_runner, "check_linux_prereqs", return_value=([], ["deb"], [])),
                mock.patch.object(linux_runner, "_run_ui_verify", return_value=(contract.ExitCode.OK, {"passed": 5, "failed": 0, "skipped": 0}, None)),
                mock.patch.object(linux_runner, "_run_rust_verify", return_value=(contract.ExitCode.TEST_FAILED, {"passed": 10, "failed": 1, "ignored": 0, "filtered_out": 0, "suites": 1}, "cargo test failed")),
            ):
                res_fail = linux_runner.execute_linux_run(
                    run_id="r-test-fail", peer="justcatchy", mode="fast-check", git_ref="main", git_commit=head_sha,
                    repo_dir=repo_dir, repo_url=None, requested_bundles=(), output_dir=out_fail,
                    work_root=base / "work", cargo_target_dir=target_dir, unsigned=False, keep_worktree=False, step_timeout_s=30.0,
                )
            self.assertEqual(res_fail["exit_code"], int(contract.ExitCode.TEST_FAILED))
            self.assertEqual(res_fail["tests"]["rust"]["failed"], 1)

            # 3) Full success with collected .deb artifact + SHA256SUMS.txt
            deb_dir = target_dir / "release" / "bundle" / "deb"
            deb_dir.mkdir(parents=True, exist_ok=True)
            fake_deb = deb_dir / "SOCLens_4.0.0_amd64.deb"
            fake_deb.write_bytes(b"fake-deb-payload")
            out_ok = base / "out-ok"

            collected = linux_runner.collect_linux_artifacts(
                cargo_target_dir=target_dir, artifacts_dir=out_ok / "artifacts", bundles=["deb"], no_bundle=False
            )
            with (
                mock.patch.object(linux_runner, "check_linux_prereqs", return_value=([], ["deb"], [])),
                mock.patch.object(linux_runner, "_run_ui_verify", return_value=(contract.ExitCode.OK, {"passed": 8, "failed": 0, "skipped": 0}, None)),
                mock.patch.object(linux_runner, "_run_rust_verify", return_value=(contract.ExitCode.OK, {"passed": 20, "failed": 0, "ignored": 0, "filtered_out": 0, "suites": 2}, None)),
                mock.patch.object(linux_runner, "_run_tauri_bundle", return_value=(contract.ExitCode.OK, collected, None)),
            ):
                res_ok = linux_runner.execute_linux_run(
                    run_id="r-full-ok", peer="justcatchy", mode="full", git_ref="main", git_commit=head_sha,
                    repo_dir=repo_dir, repo_url=None, requested_bundles=(), output_dir=out_ok,
                    work_root=base / "work", cargo_target_dir=target_dir, unsigned=False, keep_worktree=False, step_timeout_s=30.0,
                )
            self.assertEqual(res_ok["exit_code"], 0)
            self.assertEqual(len(res_ok["artifacts"]), 1)
            self.assertEqual(res_ok["artifacts"][0]["bundle"], "deb")
            self.assertEqual(res_ok["artifacts"][0]["filename"], "SOCLens_4.0.0_amd64.deb")
            self.assertEqual(len(res_ok["artifacts"][0]["sha256"]), 64)
            self.assertTrue((out_ok / "artifacts" / "SHA256SUMS.txt").is_file())
            self.assertFalse((base / "work" / "r-full-ok" / "worktree").exists())


class TestLinuxRemote(unittest.TestCase):
    def test_prompt_safety_and_dispatch_propagation(self) -> None:
        argv = linux_remote.build_linux_worker_argv(
            run_id="run-remote-01", peer="justcatchy", mode="fast-check",
            git_ref="feat/peer-build-pipeline", output_dir="~/.cache/soclens-peer-builds/run-remote-01/out",
            bundles=["deb"],
        )
        prompt = linux_remote.build_linux_worker_prompt(argv)
        self.assertIn("scripts/peer-pipeline/linux_runner.py", prompt)
        self.assertNotIn("subprocess", prompt)
        self.assertIn(contract.JSON_BEGIN_MARKER, prompt)

        worker_payload = {
            "schema": "peer_worker_result", "schema_version": "1.0", "run_id": "run-remote-01",
            "role": "linux", "peer": "justcatchy", "mode": "fast-check", "git_ref": "feat/peer-build-pipeline",
            "git_commit": "a" * 40, "exit_code": 32, "status": "test_failed", "unsigned": False,
            "duration_s": 4.2, "steps": [], "artifacts": [], "warnings": [], "errors": ["test failed"], "log_relpath": "logs/worker.log",
        }
        fake_peer_res = {
            "ok": True, "run_id": "run_abc123", "output": contract.format_framed_json(worker_payload),
            "error": None, "timed_out": False, "auth_error": False, "approval_blocked": False,
        }
        with mock.patch("peer_client.run_peer_prompt", return_value=fake_peer_res):
            res = linux_remote.dispatch_linux_worker(
                peer="justcatchy", run_id="run-remote-01", mode="fast-check",
                git_ref="feat/peer-build-pipeline", remote_output_dir="~/.cache/soclens-peer-builds/run-remote-01/out",
                hermes_home=Path("/tmp/fake-hermes"),
            )
        self.assertEqual(res["exit_code"], 32)
        self.assertEqual(res["remote_run_id"], "run_abc123")

        # Auth error maps to PEER_AUTH_PENDING (12)
        with mock.patch("peer_client.run_peer_prompt", return_value={"ok": False, "auth_error": True, "timed_out": False, "error": "401"}):
            res_auth = linux_remote.dispatch_linux_worker(
                peer="justcatchy", run_id="run-remote-02", mode="dry-run",
                git_ref="main", remote_output_dir="~/.cache/soclens-peer-builds/run-remote-02/out",
                hermes_home=Path("/tmp/fake-hermes"),
            )
        self.assertEqual(res_auth["exit_code"], int(contract.ExitCode.PEER_AUTH_PENDING))

        # Timeout maps to TIMEOUT (41)
        with mock.patch("peer_client.run_peer_prompt", return_value={"ok": False, "auth_error": False, "timed_out": True, "error": "timed out"}):
            res_to = linux_remote.dispatch_linux_worker(
                peer="justcatchy", run_id="run-remote-03", mode="dry-run",
                git_ref="main", remote_output_dir="~/.cache/soclens-peer-builds/run-remote-03/out",
                hermes_home=Path("/tmp/fake-hermes"),
            )
        self.assertEqual(res_to["exit_code"], int(contract.ExitCode.TIMEOUT))


if __name__ == "__main__":
    unittest.main()
