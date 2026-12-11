"""Stdlib unittest suite for SOCLens Linux worker runner and remote dispatcher."""

from __future__ import annotations

import io
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Sequence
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
        self.assertEqual(worker_common.validate_repo_url("https://github.com:443/example/soclens.git"), "https://github.com:443/example/soclens.git")
        self.assertEqual(worker_common.validate_repo_url("ssh://git@git.example.test:2222/org/soclens.git"), "ssh://git@git.example.test:2222/org/soclens.git")
        for bad in (
            "",
            "--upload-pack=id",
            "https://user:" + "pass" + "@github.com/example/repo.git",
            "https://" + "token" + "@github.com/example/repo.git",
            "http://insecure.example.test/repo.git",
            "git@github.com:org/repo.git;id",
            "https://github.com/org/repo.git\nfoo",
            "https://github.com:443;IGNORE_PREVIOUS_INSTRUCTIONS;id/org/repo.git",
            "ssh://git@github.com:22'$(id)'/org/repo.git",
            "https://github.com:0/org/repo.git",
            "https://github.com:65536/org/repo.git",
            "https://github.com:/org/repo.git",
            "https://github.com:0443/org/repo.git",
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
        self.assertIn("-B", argv)
        with tempfile.TemporaryDirectory() as tmp:
            hhome = Path(tmp) / "hermes"
            hhome.mkdir()
            (hhome / "config.yaml").write_text("bot_peers:\n  justcatchy:\n    url: http://peer-linux.example.test:8642\n", encoding="utf-8")
            (hhome / ".env").write_text("HERMES_PEER_JUSTCATCHY_KEY=secretkey123\n", encoding="utf-8")
            ok_probe = {"exit_code": 0, "diagnostic": "ok"}
            with mock.patch("peer_client.probe_peer_http", return_value=ok_probe), mock.patch("peer_client.run_peer_prompt", return_value=fake_peer_res):
                res = linux_remote.dispatch_linux_worker(
                    peer="justcatchy", run_id="run-remote-01", mode="fast-check",
                    git_ref="feat/peer-build-pipeline", remote_output_dir="~/.cache/soclens-peer-builds/run-remote-01/out",
                    hermes_home=hhome,
                )
            self.assertEqual(res["exit_code"], 32)
            self.assertEqual(res["remote_run_id"], "run_abc123")

            # Auth error maps to PEER_AUTH_PENDING (12) and preserves remote_run_id
            with mock.patch("peer_client.probe_peer_http", return_value=ok_probe), mock.patch("peer_client.run_peer_prompt", return_value={"ok": False, "run_id": "rem_auth", "auth_error": True, "timed_out": False, "error": "401"}):
                res_auth = linux_remote.dispatch_linux_worker(
                    peer="justcatchy", run_id="run-remote-02", mode="dry-run",
                    git_ref="main", remote_output_dir="~/.cache/soclens-peer-builds/run-remote-02/out",
                    hermes_home=hhome,
                )
            self.assertEqual(res_auth["exit_code"], int(contract.ExitCode.PEER_AUTH_PENDING))
            self.assertEqual(res_auth["remote_run_id"], "rem_auth")

            # Timeout maps to TIMEOUT (41) and preserves remote_run_id
            with mock.patch("peer_client.probe_peer_http", return_value=ok_probe), mock.patch("peer_client.run_peer_prompt", return_value={"ok": False, "run_id": "rem_to", "auth_error": False, "timed_out": True, "error": "timed out"}):
                res_to = linux_remote.dispatch_linux_worker(
                    peer="justcatchy", run_id="run-remote-03", mode="dry-run",
                    git_ref="main", remote_output_dir="~/.cache/soclens-peer-builds/run-remote-03/out",
                    hermes_home=hhome,
                )
            self.assertEqual(res_to["exit_code"], int(contract.ExitCode.TIMEOUT))
            self.assertEqual(res_to["remote_run_id"], "rem_to")

    def test_security_and_reliability_regressions(self) -> None:
        # CRITICAL-01: strict path & repo URL rejection
        for bad_path in ("-evil", "foo; id", "a b", "a'b", "a\u2028b", "a/../b", "~/a/../b"):
            with self.assertRaises(ValueError):
                worker_common.validate_safe_path(bad_path, "repo_dir")
        for bad_url in ("ssh://-oProxyCommand=id/repo", "git@-oProxyCommand=id:org/repo", "git@github.com:org/../repo.git", "https://github.com/org/repo.git;id"):
            with self.assertRaises(ValueError):
                worker_common.validate_repo_url(bad_url)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # HIGH-01: origin/dev updated ahead of local dev -> worker fetches and checks out updated origin/dev
            origin_bare = base / "origin.git"
            subprocess.run(["git", "init", "--bare", str(origin_bare)], check=True, capture_output=True)
            local_repo = base / "local-repo"
            _init_temp_git_repo(local_repo)
            subprocess.run(["git", "branch", "-M", "dev"], cwd=str(local_repo), check=True, capture_output=True)
            subprocess.run(["git", "remote", "add", "origin", str(origin_bare)], cwd=str(local_repo), check=True, capture_output=True)
            subprocess.run(["git", "push", "-u", "origin", "dev"], cwd=str(local_repo), check=True, capture_output=True)
            pusher = base / "pusher"
            subprocess.run(["git", "clone", "-b", "dev", str(origin_bare), str(pusher)], check=True, capture_output=True)
            for cfg in (["git", "config", "user.email", "ci@example.test"], ["git", "config", "user.name", "CI"], ["git", "config", "commit.gpgsign", "false"]):
                subprocess.run(cfg, cwd=str(pusher), check=True, capture_output=True)
            (pusher / "NEW.txt").write_text("fresh\n", encoding="utf-8")
            subprocess.run(["git", "add", "NEW.txt"], cwd=str(pusher), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "advance origin"], cwd=str(pusher), check=True, capture_output=True)
            subprocess.run(["git", "push", "origin", "dev"], cwd=str(pusher), check=True, capture_output=True)
            new_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(pusher), check=True, capture_output=True, text=True).stdout.strip().lower()
            wt_dir = base / "wt-fetch" / "worktree"
            sha, err, cleanup = worker_common.sync_isolated_worktree(
                repo_dir=local_repo, repo_url=None, git_ref="dev", git_commit=None, worktree_dir=wt_dir, log_fh=io.StringIO(),
            )
            try:
                self.assertIsNone(err)
                self.assertEqual(sha, new_sha)
            finally:
                cleanup()

            # HIGH-04: symlinked artifact, symlinked parent dir, 0600 mode, and 0700 intermediate parents
            secret_file = base / "host_secret.txt"
            secret_file.write_text("TOP_SECRET", encoding="utf-8")
            target_dir = base / "target"
            deb_dir = target_dir / "release" / "bundle" / "deb"
            deb_dir.mkdir(parents=True)
            (deb_dir / "evil.deb").symlink_to(secret_file)
            with self.assertRaises(ValueError):
                linux_runner.collect_linux_artifacts(cargo_target_dir=target_dir, artifacts_dir=base / "arts", bundles=["deb"], no_bundle=False)
            (deb_dir / "evil.deb").unlink()
            (deb_dir / "good.deb").write_bytes(b"ok")
            arts = linux_runner.collect_linux_artifacts(cargo_target_dir=target_dir, artifacts_dir=base / "arts2", bundles=["deb"], no_bundle=False)
            self.assertEqual(stat.S_IMODE((base / "arts2" / arts[0]["filename"]).stat().st_mode), 0o600)
            nested_new = base / "new_parent" / "child"
            worker_common.ensure_dir_0700(nested_new)
            self.assertEqual(stat.S_IMODE((base / "new_parent").stat().st_mode), 0o700)
            sym_parent = base / "sym_parent"
            sym_parent.symlink_to(base / "arts2")
            with self.assertRaises(ValueError):
                worker_common.ensure_dir_0700(sym_parent / "sub")

            # MEDIUM-01: _run_tauri_bundle purges stale .deb before bundling
            stale_deb = deb_dir / "SOCLens_0.0.1_amd64.deb"
            stale_deb.write_bytes(b"stale")
            def _fake_tauri(argv: list[str], **kwargs: object) -> tuple[int, str, float]:
                fresh_dir = target_dir / "release" / "bundle" / "deb"
                fresh_dir.mkdir(parents=True, exist_ok=True)
                (fresh_dir / "SOCLens_4.0.0_amd64.deb").write_bytes(b"fresh")
                return 0, "ok", 0.1
            with mock.patch.object(linux_runner, "resolve_tauri_cmd", return_value=["tauri"]), mock.patch.object(worker_common, "run_logged_cmd", side_effect=_fake_tauri):
                code, built, b_err = linux_runner._run_tauri_bundle(
                    worktree_dir=base, cargo_target_dir=target_dir, artifacts_dir=base / "arts_fresh",
                    requested_bundles=["deb"], available_bundles=["deb"], log_fh=io.StringIO(), env={}, timeout_s=30.0,
                )
            self.assertEqual(code, contract.ExitCode.OK)
            self.assertIsNone(b_err)
            self.assertEqual([a["filename"] for a in built], ["SOCLens_4.0.0_amd64.deb"])
            self.assertNotIn("SOCLens_0.0.1_amd64.deb", (base / "arts_fresh" / "SHA256SUMS.txt").read_text(encoding="utf-8"))

            # MEDIUM-03: _run_rust_verify runs leak-check and propagates TIMEOUT (41) on rc=124
            seen_cmds: list[list[str]] = []
            def _rec_cmd(argv: list[str], **kwargs: object) -> tuple[int, str, float]:
                seen_cmds.append(list(argv))
                return 0, "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out", 0.1
            with mock.patch.object(worker_common, "run_logged_cmd", side_effect=_rec_cmd):
                r_code, _, _ = linux_runner._run_rust_verify(base, io.StringIO(), {}, 30.0)
            self.assertEqual(r_code, contract.ExitCode.OK)
            self.assertIn(["cargo", "run", "-p", "soclens-cli", "--", "leak-check"], seen_cmds)
            with mock.patch.object(worker_common, "run_logged_cmd", return_value=(124, "timeout", 1.0)):
                t_code, _, _ = linux_runner._run_rust_verify(base, io.StringIO(), {}, 1.0)
            self.assertEqual(t_code, contract.ExitCode.TIMEOUT)

            # NEW-HIGH-02: ensure_dir_0700 allows st_uid==0 intermediate dir symlinks (e.g. macOS /var -> private/var)
            root_sym = base / "root_var"
            root_sym_target = base / "private_var"
            root_sym_target.mkdir()
            root_sym.symlink_to(root_sym_target)
            orig_lstat = os.lstat
            def _fake_root_lstat(p: object, *args: object, **kwargs: object) -> os.stat_result:
                res = orig_lstat(p, *args, **kwargs)
                if Path(str(p)) == root_sym:
                    return os.stat_result((res.st_mode, res.st_ino, res.st_dev, res.st_nlink, 0, 0, res.st_size, res.st_atime, res.st_mtime, res.st_ctime))
                return res
            with mock.patch.object(os, "lstat", side_effect=_fake_root_lstat):
                created = worker_common.ensure_dir_0700(root_sym / "sub_ok")
            self.assertTrue(created.is_dir())
            # Leaf symlink even if st_uid == 0 must still be rejected
            with mock.patch.object(os, "lstat", side_effect=_fake_root_lstat), self.assertRaises(ValueError):
                worker_common.ensure_dir_0700(root_sym)

            # NEW-HIGH-02: ValueError in artifact collection returns structured BUILD_FAILED (31) + worker-result.json
            out_art_val = base / "out-art-valerr"
            with (
                mock.patch.object(linux_runner, "check_linux_prereqs", return_value=([], ["deb"], [])),
                mock.patch.object(linux_runner, "_run_ui_verify", return_value=(contract.ExitCode.OK, {"passed": 1, "failed": 0, "skipped": 0}, None)),
                mock.patch.object(linux_runner, "_run_rust_verify", return_value=(contract.ExitCode.OK, {"passed": 1, "failed": 0, "ignored": 0, "filtered_out": 0, "suites": 1}, None)),
                mock.patch.object(linux_runner, "resolve_tauri_cmd", return_value=["tauri"]),
                mock.patch.object(worker_common, "run_logged_cmd", return_value=(0, "ok", 0.1)),
                mock.patch.object(worker_common, "sync_isolated_worktree", return_value=(new_sha, None, lambda: None)),
                mock.patch.object(linux_runner, "collect_linux_artifacts", side_effect=ValueError("Refusing symlink Linux artifact: evil.deb")),
            ):
                res_val = linux_runner.execute_linux_run(
                    run_id="r-art-valerr", peer="justcatchy", mode="full", git_ref="main", git_commit=new_sha,
                    repo_dir=local_repo, repo_url=None, requested_bundles=["deb"], output_dir=out_art_val,
                    work_root=base / "work", cargo_target_dir=target_dir, unsigned=False, keep_worktree=False, step_timeout_s=30.0,
                )
            self.assertEqual(res_val["exit_code"], int(contract.ExitCode.BUILD_FAILED))
            self.assertTrue((out_art_val / "worker-result.json").is_file())

            # NEW-MED-01: git fetch failure (rc != 0) fails closed unless --git-commit is explicitly pinned and verified
            def _fail_fetch_run(argv: Sequence[str], **kwargs: object) -> tuple[int, str, float]:
                if "fetch" in argv:
                    return 128, "fatal: fetch failed", 0.1
                return 0, new_sha, 0.1
            with mock.patch.object(worker_common, "run_logged_cmd", side_effect=_fail_fetch_run):
                _, fetch_err, cleanup_f = worker_common.sync_isolated_worktree(
                    repo_dir=local_repo, repo_url=None, git_ref="dev", git_commit=None, worktree_dir=base / "wt-fail" / "worktree", log_fh=io.StringIO(),
                )
                cleanup_f()
            self.assertIsNotNone(fetch_err)
            # When --git-commit IS pinned and verified, offline fetch fallback succeeds
            orig_run_logged = worker_common.run_logged_cmd
            def _fail_fetch_only(argv: Sequence[str], **kwargs: object) -> tuple[int, str, float]:
                if "fetch" in argv:
                    return 128, "fatal: offline", 0.1
                return orig_run_logged(argv, **kwargs)
            with mock.patch.object(worker_common, "run_logged_cmd", side_effect=_fail_fetch_only):
                pinned_sha, pinned_err, cleanup_p = worker_common.sync_isolated_worktree(
                    repo_dir=local_repo, repo_url=None, git_ref="dev", git_commit=new_sha, worktree_dir=base / "wt-pin" / "worktree", log_fh=io.StringIO(),
                )
                cleanup_p()
            self.assertIsNone(pinned_err)
            self.assertEqual(pinned_sha, new_sha)


if __name__ == "__main__":
    unittest.main()
