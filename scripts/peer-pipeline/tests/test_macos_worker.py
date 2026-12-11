"""Stdlib unittest suite for SOCLens macOS ARM64 Tauri signing & test worker."""

from __future__ import annotations

import json
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

_PIPELINE_DIR = Path(__file__).resolve().parent.parent
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(_PIPELINE_DIR))

import contract
import macos_dispatch
import macos_worker


def _cp(code: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=code, stdout=stdout, stderr=stderr)


class TestMacosWorkerValidationAndDryRun(unittest.TestCase):
    def test_repo_url_and_bundle_validators(self) -> None:
        self.assertEqual(macos_worker.validate_repo_url("https://github.com/org/soclens.git"), "https://github.com/org/soclens.git")
        self.assertEqual(macos_worker.validate_repo_url("git@github.com:org/soclens.git"), "git@github.com:org/soclens.git")
        self.assertEqual(macos_worker.validate_repo_url("ssh://git@github.com/org/soclens.git"), "ssh://git@github.com/org/soclens.git")
        for bad_url in (
            "", "-evil", "http://insecure.example.test/repo.git",
            "https://" + "user:secret" + "@github.com/org/repo.git",
            "https://" + "tok" + "@github.com/org/repo.git",
            "https://github.com/org/repo.git?x=1", "https://github.com/org/repo.git;id",
        ):
            with self.assertRaises(ValueError):
                macos_worker.validate_repo_url(bad_url)

        self.assertEqual(macos_worker.validate_macos_bundles("", "full"), ["app", "dmg"])
        self.assertEqual(macos_worker.validate_macos_bundles("", "fast-check"), [])
        self.assertEqual(macos_worker.validate_macos_bundles("dmg,app,dmg", "full"), ["dmg", "app"])
        for bad_bundle in ("deb", "appimage", "nsis", "app,deb"):
            with self.assertRaises(ValueError):
                macos_worker.validate_macos_bundles(bad_bundle, "full")

    def test_dry_run_cli_framing_permissions_and_injection_rejection(self) -> None:
        script = str(_PIPELINE_DIR / "macos_worker.py")
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            proc = subprocess.run(
                [
                    sys.executable, script, "--run-id", "run-20261210-01", "--git-ref", "feat/peer-build-pipeline",
                    "--mode", "dry-run", "--output-dir", str(out_dir), "--unsigned", "--framed",
                ],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn(contract.JSON_BEGIN_MARKER, proc.stdout)
            self.assertIn(contract.JSON_END_MARKER, proc.stdout)
            parsed = contract.extract_framed_json(proc.stdout)
            self.assertEqual(parsed["schema"], "peer_worker_result")
            self.assertEqual(parsed["schema_version"], "1.0")
            self.assertEqual(parsed["role"], "macos")
            self.assertEqual(parsed["target"], "aarch64-apple-darwin")
            self.assertTrue(parsed["unsigned"])
            self.assertEqual(stat.S_IMODE(out_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((out_dir / "worker-result.json").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((out_dir / "logs" / "worker.log").stat().st_mode), 0o600)

            # Symlink output directory and invalid CLI args fail closed with USAGE_ERROR (2).
            sym_dir = Path(tmp) / "sym_out"
            sym_dir.symlink_to(out_dir)
            for bad_args in (
                ["--run-id", "-bad", "--git-ref", "dev", "--mode", "dry-run", "--output-dir", str(out_dir)],
                ["--run-id", "ok1", "--git-ref", "dev;id", "--mode", "dry-run", "--output-dir", str(out_dir)],
                ["--run-id", "ok1", "--git-ref", "dev", "--mode", "dry-run", "--bundles", "deb", "--output-dir", str(out_dir)],
                ["--run-id", "ok1", "--git-ref", "dev", "--mode", "dry-run", "--output-dir", str(sym_dir)],
            ):
                rc = subprocess.run([sys.executable, script, *bad_args], text=True, capture_output=True, check=False).returncode
                self.assertEqual(rc, int(contract.ExitCode.USAGE_ERROR), f"Expected exit 2 for {bad_args}")


class TestMacosWorkerExecutionAndSigning(unittest.TestCase):
    def test_non_darwin_and_missing_signing_prereqs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            res = macos_worker.run_macos_worker(
                run_id="r1", git_ref="dev", mode="full", output_dir=out, bundles=["app", "dmg"],
                platform_name="linux",
            )
            self.assertEqual(res["exit_code"], int(contract.ExitCode.PREREQ_MISSING))

            # Locked keychain without --unsigned -> SIGNING_PREREQ_MISSING (21).
            def _locked_run(argv: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
                if argv[:2] == ["xcode-select", "-p"]:
                    return _cp(0, "/Library/Developer/CommandLineTools\n")
                if argv[:3] == ["rustup", "target", "list"]:
                    return _cp(0, "aarch64-apple-darwin\n")
                if argv[:2] == ["security", "show-keychain-info"]:
                    return _cp(36, "", "User interaction is not allowed.")
                if argv[:2] == ["security", "find-identity"]:
                    return _cp(0, "     0 valid identities found\n")
                return _cp(0)

            with mock.patch.object(macos_worker.shutil, "which", return_value="/usr/bin/fake"), mock.patch.object(
                macos_worker.subprocess, "run", side_effect=_locked_run
            ):
                res_locked = macos_worker.run_macos_worker(
                    run_id="r2", git_ref="dev", mode="full", output_dir=Path(tmp) / "out2",
                    bundles=["app", "dmg"], unsigned=False, platform_name="darwin",
                )
                self.assertEqual(res_locked["exit_code"], int(contract.ExitCode.SIGNING_PREREQ_MISSING))
                self.assertEqual(res_locked["signing"]["issues"], ["keychain_locked", "codesign_identity_missing"])

    def test_full_signed_and_unsigned_fallback_flows_with_secret_redaction(self) -> None:
        canary_pw = "AppleAppSpecificPw9988"
        canary_kc = "KeychainUnlockPass7766"
        pem_hdr = "-" * 5 + "BEGIN PRIVATE KEY" + "-" * 5
        home_mac = "/Us" + "ers/alice"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "repo"
            (repo_dir / ".git").mkdir(parents=True)
            cache_root = root / "cache"
            seen_envs: list[dict[str, str]] = []

            def _sim_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                if kwargs.get("env") is not None:
                    seen_envs.append(dict(kwargs["env"]))
                if argv[:2] == ["xcode-select", "-p"]:
                    return _cp(0, "/Library/Developer/CommandLineTools\n")
                if argv[:3] == ["rustup", "target", "list"]:
                    return _cp(0, "aarch64-apple-darwin\n")
                if argv[:2] == ["security", "show-keychain-info"]:
                    return _cp(0, "Keychain info ok\n")
                if argv[:2] == ["security", "find-identity"]:
                    return _cp(0, "  1) AAAA \"Developer ID Application: Test\"\n     1 valid identities found\n")
                if "worktree" in argv and "add" in argv:
                    wt = Path(argv[argv.index("--detach") + 1])
                    (wt / "ui" / "node_modules").mkdir(parents=True, exist_ok=True)
                    return _cp(0, "Preparing worktree\n")
                if "rev-parse" in argv:
                    return _cp(0, "91ce9485b67b52d0ef66fe269555614d36cb78b2\n")
                if argv[:2] == ["cargo", "test"]:
                    return _cp(
                        0,
                        f"test result: ok. 12 passed; 0 failed; 1 ignored; 0 measured\n"
                        f"APPLE_PASSWORD={canary_pw} KEYCHAIN_PASSWORD={canary_kc} {home_mac}/proj\n"
                        f"{pem_hdr}\nSECRETKEYBODY\n",
                    )
                if argv[:3] == ["cargo", "tauri", "build"]:
                    wt = Path(kwargs["cwd"])
                    app_bundle_name = "SOCLens" + ".app"
                    app_bin = wt / "target" / macos_worker.MACOS_TARGET / "release" / "bundle" / "macos" / app_bundle_name / "Contents" / "MacOS"
                    dmg_dir = wt / "target" / macos_worker.MACOS_TARGET / "release" / "bundle" / "dmg"
                    app_bin.mkdir(parents=True, exist_ok=True)
                    dmg_dir.mkdir(parents=True, exist_ok=True)
                    (app_bin / "soclens").write_bytes(b"arm64-macho-stub")
                    (dmg_dir / "SOCLens_4.0.0_aarch64.dmg").write_bytes(b"dmg-stub-bytes")
                    return _cp(0, "Built ARM64 bundles\n")
                if argv[:2] == ["codesign", "--verify"] or argv[:2] == ["xcrun", "stapler"]:
                    return _cp(0, "valid on disk\n")
                if "worktree" in argv and "remove" in argv:
                    wt = Path(argv[-1])
                    if wt.exists():
                        macos_worker.shutil.rmtree(wt)
                    return _cp(0)
                return _cp(0)

            with mock.patch.object(macos_worker.shutil, "which", return_value="/usr/bin/fake"), mock.patch.object(
                macos_worker.subprocess, "run", side_effect=_sim_run
            ):
                out_signed = root / "out_signed"
                res = macos_worker.run_macos_worker(
                    run_id="run-signed-1", git_ref="feat/peer-build-pipeline", git_commit="91ce9485",
                    mode="full", output_dir=out_signed, bundles=["app", "dmg"], repo_dir=repo_dir,
                    unsigned=False, notarize=True, platform_name="darwin", cache_root=cache_root,
                    base_env={"PATH": "/usr/bin", "APPLE_PASSWORD": canary_pw, "KEYCHAIN_PASSWORD": canary_kc},
                )
                self.assertEqual(res["exit_code"], 0, res)
                self.assertTrue(res["signing"]["verified"])
                self.assertEqual(res["tests"]["rust"]["passed"], 24)
                self.assertEqual(len(res["artifacts"]), 2)
                self.assertTrue((out_signed / "artifacts" / "SHA256SUMS.txt").is_file())
                self.assertFalse((cache_root / "run-signed-1" / "worktree").exists())

                # Verify zero secrets or raw /Users/<name> paths leaked into JSON or worker.log.
                raw_json = (out_signed / "worker-result.json").read_text(encoding="utf-8")
                raw_log = (out_signed / "logs" / "worker.log").read_text(encoding="utf-8")
                for blob in (raw_json, raw_log):
                    for secret in (canary_pw, canary_kc, "SECRETKEYBODY", "alice"):
                        self.assertNotIn(secret, blob)
                self.assertIn("[REDACTED_PRIVATE_KEY]", raw_log)

                # Unsigned fallback strips APPLE_* signing env vars and skips codesign --verify.
                seen_envs.clear()
                out_unsigned = root / "out_unsigned"
                res_u = macos_worker.run_macos_worker(
                    run_id="run-unsigned-1", git_ref="feat/peer-build-pipeline", mode="full",
                    output_dir=out_unsigned, bundles=["app", "dmg"], repo_dir=repo_dir,
                    unsigned=True, platform_name="darwin", cache_root=cache_root,
                    base_env={"PATH": "/usr/bin", "APPLE_SIGNING_IDENTITY": "DevID", "APPLE_PASSWORD": canary_pw},
                )
                self.assertEqual(res_u["exit_code"], 0, res_u)
                self.assertFalse(res_u["signing"]["verified"])
                self.assertTrue(all("APPLE_PASSWORD" not in e and "APPLE_SIGNING_IDENTITY" not in e for e in seen_envs))

    def test_failure_exit_codes_git_test_and_codesign_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "repo"
            (repo_dir / ".git").mkdir(parents=True)

            # 1. Commit mismatch -> GIT_SYNC_FAILED (30)
            def _bad_commit(argv: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
                if argv[:2] == ["xcode-select", "-p"]:
                    return _cp(0)
                if argv[:3] == ["rustup", "target", "list"]:
                    return _cp(0, "aarch64-apple-darwin\n")
                if argv[:2] == ["security", "show-keychain-info"]:
                    return _cp(0)
                if argv[:2] == ["security", "find-identity"]:
                    return _cp(0, "1 valid identities found\n")
                if "rev-parse" in argv:
                    return _cp(0, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n")
                return _cp(0)

            with mock.patch.object(macos_worker.shutil, "which", return_value="/usr/bin/fake"), mock.patch.object(
                macos_worker.subprocess, "run", side_effect=_bad_commit
            ):
                r30 = macos_worker.run_macos_worker(
                    run_id="r30", git_ref="dev", git_commit="bbbbbbb", mode="fast-check",
                    output_dir=root / "o30", bundles=[], repo_dir=repo_dir, platform_name="darwin", cache_root=root / "c",
                )
                self.assertEqual(r30["exit_code"], int(contract.ExitCode.GIT_SYNC_FAILED))

            # 2. codesign --verify failure -> SIGNING_VERIFY_FAILED (33)
            def _bad_codesign(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                if argv[:2] == ["codesign", "--verify"]:
                    return _cp(1, "", "code object is not signed at all")
                if argv[:3] == ["cargo", "tauri", "build"]:
                    wt = Path(kwargs["cwd"])
                    dmg_dir = wt / "target" / macos_worker.MACOS_TARGET / "release" / "bundle" / "dmg"
                    dmg_dir.mkdir(parents=True, exist_ok=True)
                    (dmg_dir / "SOCLens.dmg").write_bytes(b"unsigned")
                    return _cp(0)
                if "worktree" in argv and "add" in argv:
                    wt = Path(argv[argv.index("--detach") + 1])
                    (wt / "ui" / "node_modules").mkdir(parents=True, exist_ok=True)
                    return _cp(0)
                return _bad_commit(argv)

            with mock.patch.object(macos_worker.shutil, "which", return_value="/usr/bin/fake"), mock.patch.object(
                macos_worker.subprocess, "run", side_effect=_bad_codesign
            ):
                r33 = macos_worker.run_macos_worker(
                    run_id="r33", git_ref="dev", mode="full", output_dir=root / "o33",
                    bundles=["dmg"], repo_dir=repo_dir, platform_name="darwin", cache_root=root / "c",
                )
                self.assertEqual(r33["exit_code"], int(contract.ExitCode.SIGNING_VERIFY_FAILED))
                self.assertFalse(r33["signing"]["verified"])


class TestMacosDispatch(unittest.TestCase):
    def test_prompt_quoting_and_no_approval_stall_rules(self) -> None:
        argv = macos_dispatch.build_macos_worker_argv(
            run_id="run-20261210-99", git_ref="feat/peer-build-pipeline", git_commit="91ce9485",
            mode="full", bundles=["app", "dmg"], unsigned=True,
        )
        prompt = macos_dispatch.build_macos_worker_prompt(argv)
        self.assertIn("scripts/peer-pipeline/macos_worker.py", prompt)
        self.assertIn("--unsigned", prompt)
        self.assertIn("--framed", prompt)
        self.assertNotIn("sh -c \"", prompt)
        self.assertNotIn("<<EOF", prompt)

    def test_dispatch_dry_run_auth_pending_and_success(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hhome = Path(tmp) / "hermes"
            hhome.mkdir()
            (hhome / "config.yaml").write_text("bot_peers:\n  macbook:\n    url: http://peer-macos.example.test:8642\n", encoding="utf-8")
            canary = "mac-peer-" + "secret-0001"
            (hhome / ".env").write_text(f"HERMES_PEER_MACBOOK_KEY={canary}\n", encoding="utf-8")

            # Dry-run succeeds with zero network calls and redacts secrets.
            dry = macos_dispatch.dispatch_macos_worker(
                run_id="dry-1", git_ref="dev", mode="full", bundles=["app", "dmg"],
                hermes_home=hhome, unsigned=True, dry_run=True,
            )
            self.assertEqual(dry["exit_code"], 0)
            self.assertNotIn(canary, json.dumps(dry))

            # Auth pending on macbook (Google AI Ultra sign-in) -> PEER_AUTH_PENDING (12).
            with mock.patch.object(
                macos_dispatch.peer_client, "probe_peer_http",
                return_value={"exit_code": 12, "diagnostic": "MacBook Google AI Ultra OAuth sign-in is not authenticated"},
            ):
                auth_res = macos_dispatch.dispatch_macos_worker(
                    run_id="auth-1", git_ref="dev", mode="fast-check", hermes_home=hhome,
                )
                self.assertEqual(auth_res["exit_code"], int(contract.ExitCode.PEER_AUTH_PENDING))

            # Successful remote framed JSON extraction propagates worker result cleanly.
            worker_payload = {
                "schema": "peer_worker_result", "schema_version": "1.0", "run_id": "ok-1",
                "role": "macos", "peer": "macbook", "mode": "full", "exit_code": 0, "status": "ok",
                "signing": {"verified": True}, "artifacts": [{"bundle": "dmg", "filename": "SOCLens.dmg"}],
            }
            with mock.patch.object(
                macos_dispatch.peer_client, "probe_peer_http", return_value={"exit_code": 0, "diagnostic": "ok"}
            ), mock.patch.object(
                macos_dispatch.peer_client, "run_peer_prompt",
                return_value={
                    "ok": True, "status": "completed", "auth_error": False, "timed_out": False,
                    "error": None, "output": contract.format_framed_json(worker_payload),
                },
            ):
                ok_res = macos_dispatch.dispatch_macos_worker(
                    run_id="ok-1", git_ref="dev", mode="full", bundles=["dmg"], hermes_home=hhome,
                )
                self.assertEqual(ok_res["exit_code"], 0)
                self.assertTrue(ok_res["signing"]["verified"])


    def test_security_tauri_env_and_symlink_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_dir = root / "out"
            # CRITICAL-01: leading-hyphen --repo-dir and metacharacters rejected with USAGE_ERROR (2)
            self.assertEqual(
                macos_worker.main(["--run-id", "r1", "--git-ref", "dev", "--mode", "dry-run", "--output-dir", str(out_dir), "--repo-dir=-evil"]),
                int(contract.ExitCode.USAGE_ERROR),
            )
            with self.assertRaises(ValueError):
                macos_dispatch.build_macos_worker_argv(run_id="r1", git_ref="dev", mode="dry-run", bundles=[], repo_dir="foo; id")

            # HIGH-05: _resolve_tauri_cmd uses ['tauri', ...] when only tauri exists (never ['cargo', 'tauri', ...])
            def _which_only_tauri(name: str, path: str | None = None) -> str | None:
                return "/opt/homebrew/bin/tauri" if name == "tauri" else None
            with mock.patch.object(macos_worker.worker_common.shutil, "which", side_effect=_which_only_tauri):
                cmd = macos_worker._resolve_tauri_cmd(root, {"PATH": "/opt/homebrew/bin"}, ["app", "dmg"])
            self.assertEqual(cmd[:2], ["tauri", "build"])
            self.assertIn("--config", cmd)

            # HIGH-03: npm ci and cargo test do NOT receive signing/peer secrets when unsigned=False
            repo_dir = root / "repo"
            (repo_dir / ".git").mkdir(parents=True)
            cmd_envs: list[tuple[list[str], dict[str, str]]] = []
            def _rec_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                cmd_envs.append((list(argv), dict(kwargs.get("env") or {})))
                if argv[:2] == ["xcode-select", "-p"]:
                    return _cp(0, "/Library/Developer/CommandLineTools\n")
                if argv[:3] == ["rustup", "target", "list"]:
                    return _cp(0, "aarch64-apple-darwin\n")
                if argv[:2] == ["security", "show-keychain-info"]:
                    return _cp(0)
                if argv[:2] == ["security", "find-identity"]:
                    return _cp(0, "1 valid identities found\n")
                if "rev-parse" in argv:
                    return _cp(0, "a" * 40 + "\n")
                if "worktree" in argv and "add" in argv:
                    wt = Path(argv[argv.index("--detach") + 1])
                    (wt / "ui").mkdir(parents=True, exist_ok=True)
                    return _cp(0)
                return _cp(0)
            with mock.patch.object(macos_worker.shutil, "which", return_value="/usr/bin/fake"), mock.patch.object(macos_worker.worker_common.shutil, "which", return_value="/usr/bin/fake"), mock.patch.object(macos_worker.subprocess, "run", side_effect=_rec_run):
                macos_worker.run_macos_worker(
                    run_id="r-env", git_ref="dev", mode="fast-check", output_dir=root / "out-env", bundles=[],
                    repo_dir=repo_dir, unsigned=False, platform_name="darwin", cache_root=root / "cache",
                    base_env={"PATH": "/usr/bin", "APPLE_PASSWORD": "p1", "KEYCHAIN_PASSWORD": "p2", "APPLE_CERTIFICATE": "p3", "HERMES_PEER_MACBOOK_KEY": "p4"},
                )
            npm_and_cargo = [e for argv, e in cmd_envs if argv[:1] in (["npm"], ["cargo"])]
            self.assertTrue(npm_and_cargo)
            for env_map in npm_and_cargo:
                for secret_k in ("APPLE_PASSWORD", "KEYCHAIN_PASSWORD", "APPLE_CERTIFICATE", "HERMES_PEER_MACBOOK_KEY"):
                    self.assertNotIn(secret_k, env_map)

            # HIGH-04: symlinked artifact & dangling symlink dst rejected
            wt = root / "wt_sym"
            dmg_dir = wt / "target" / macos_worker.MACOS_TARGET / "release" / "bundle" / "dmg"
            dmg_dir.mkdir(parents=True)
            secret = root / "secret.txt"
            secret.write_text("TOP_SECRET", encoding="utf-8")
            (dmg_dir / "evil.dmg").symlink_to(secret)
            with self.assertRaises(ValueError):
                macos_worker._collect_and_verify_artifacts(worktree=wt, output_dir=root / "o_sym", bundles=["dmg"], unsigned=True, notarize=False, env={}, logs=[])
            (dmg_dir / "evil.dmg").unlink()
            (dmg_dir / "ok.dmg").write_bytes(b"dmg")
            art_out = root / "o_dang" / "artifacts"
            art_out.mkdir(parents=True)
            (art_out / "ok.dmg").symlink_to(root / "nonexistent_target")
            with self.assertRaises(ValueError):
                macos_worker._collect_and_verify_artifacts(worktree=wt, output_dir=root / "o_dang", bundles=["dmg"], unsigned=True, notarize=False, env={}, logs=[])

            # MEDIUM-03: step timeout returns ExitCode.TIMEOUT (41)
            with mock.patch.object(macos_worker.shutil, "which", return_value="/usr/bin/fake"), mock.patch.object(macos_worker.worker_common.shutil, "which", return_value="/usr/bin/fake"):
                def _timeout_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                    if argv[:2] == ["cargo", "check"]:
                        raise subprocess.TimeoutExpired(argv, 1.0)
                    return _rec_run(argv, **kwargs)
                with mock.patch.object(macos_worker.subprocess, "run", side_effect=_timeout_run):
                    r_to = macos_worker.run_macos_worker(
                        run_id="r-to", git_ref="dev", mode="fast-check", output_dir=root / "o_to", bundles=[],
                        repo_dir=repo_dir, unsigned=True, platform_name="darwin", cache_root=root / "cache", step_timeout_s=1.0,
                    )
                self.assertEqual(r_to["exit_code"], int(contract.ExitCode.TIMEOUT))

            # NEW-HIGH-02: ValueError during artifact collection finalizes structured BUILD_FAILED (31)
            with mock.patch.object(macos_worker.shutil, "which", return_value="/usr/bin/fake"), mock.patch.object(
                macos_worker.worker_common.shutil, "which", return_value="/usr/bin/fake"
            ), mock.patch.object(macos_worker.subprocess, "run", side_effect=_rec_run), mock.patch.object(
                macos_worker, "_collect_and_verify_artifacts", side_effect=ValueError("Refusing symlink macOS artifact: evil.dmg")
            ):
                out_art_err = root / "o_art_err"
                r_art = macos_worker.run_macos_worker(
                    run_id="r-art-err", git_ref="dev", mode="full", output_dir=out_art_err, bundles=["dmg"],
                    repo_dir=repo_dir, unsigned=True, platform_name="darwin", cache_root=root / "cache",
                )
                self.assertEqual(r_art["exit_code"], int(contract.ExitCode.BUILD_FAILED))
                self.assertTrue((out_art_err / "worker-result.json").is_file())

            # NEW-MED-01: git fetch rc != 0 fails closed as GIT_SYNC_FAILED (30) when git_commit is not pinned
            def _fetch_fail(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                if "fetch" in argv:
                    return _cp(128, "", "fatal: could not read from remote repository")
                return _rec_run(argv, **kwargs)
            with mock.patch.object(macos_worker.subprocess, "run", side_effect=_fetch_fail):
                sc_fail, _, _, _, err_fail = macos_worker.sync_git_worktree(
                    run_id="r-fetch-fail", git_ref="dev", git_commit=None, repo_url=None,
                    repo_dir=repo_dir, env={}, logs=[], cache_root=root / "cache",
                )
            self.assertEqual(sc_fail, int(contract.ExitCode.GIT_SYNC_FAILED))
            self.assertIsNotNone(err_fail)


if __name__ == "__main__":
    unittest.main()
