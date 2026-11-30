"""Tests for compiled device app entrypoints, desktop lifecycle, icons, and release packaging."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import yaml

import soclens.app_entry as app_entry
import soclens.web.app as web_app
import soclens.web.launcher as launcher_mod

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_script(name: str, mod_name: str) -> Any:
    script_path = REPO_ROOT / "scripts" / name
    spec = importlib.util.spec_from_file_location(mod_name, script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestAppEntrypointAndDesktopRouting:
    def test_filter_macos_psn_and_should_launch_desktop_web(self) -> None:
        assert app_entry.filter_macos_psn_args(["-psn_0_12345", "--admin"]) == ["--admin"]
        assert app_entry.should_launch_desktop_web([]) is True
        assert app_entry.should_launch_desktop_web(["-psn_0_98765"]) is True
        assert app_entry.should_launch_desktop_web(["--admin", "--port", "8765", "--dry-run"]) is True
        assert app_entry.should_launch_desktop_web(["--no-browser", "--workspace", "/tmp/ws"]) is True

        for cli_argv in (
            ["--help"],
            ["-h"],
            ["--version"],
            ["-V"],
            ["web"],
            ["rf", "alerts"],
            ["sigma", "--help"],
            ["--json", "s1", "status"],
        ):
            assert app_entry.should_launch_desktop_web(cli_argv) is False

    def test_get_desktop_workspace_dir_cross_platform(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        explicit = tmp_path / "explicit_ws"
        assert app_entry.get_desktop_workspace_dir(explicit) == explicit.resolve()

        env_ws = tmp_path / "env_ws"
        monkeypatch.setenv("SOCLENS_HOME", str(env_ws))
        assert app_entry.get_desktop_workspace_dir() == env_ws.resolve()

        monkeypatch.delenv("SOCLENS_HOME", raising=False)
        monkeypatch.setattr("soclens.config.get_effective_setting", lambda _k: None)

        monkeypatch.setattr(app_entry.sys, "platform", "win32")
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "LocalAppData"))
        assert app_entry.get_desktop_workspace_dir() == (
            tmp_path / "LocalAppData" / "soclens" / "workspace"
        ).resolve()

        monkeypatch.setattr(app_entry.sys, "platform", "darwin")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "MacHome"))
        assert app_entry.get_desktop_workspace_dir() == (
            tmp_path / "MacHome" / "Library" / "Application Support" / "soclens" / "workspace"
        ).resolve()

        monkeypatch.setattr(app_entry.sys, "platform", "linux")
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))
        assert app_entry.get_desktop_workspace_dir() == (
            tmp_path / "xdg_data" / "soclens" / "workspace"
        ).resolve()

    def test_ensure_stdio_streams_handles_none_and_rotates_log(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        log_file = tmp_path / "logs" / "desktop_app.log"
        log_file.parent.mkdir(parents=True)
        log_file.write_bytes(b"X" * (app_entry._MAX_APP_LOG_BYTES + 128))

        monkeypatch.setattr(app_entry.sys, "stdin", None)
        monkeypatch.setattr(app_entry.sys, "stdout", None)
        monkeypatch.setattr(app_entry.sys, "stderr", None)

        chosen = app_entry.ensure_stdio_streams(log_path=log_file)
        try:
            assert chosen == log_file
            assert app_entry.sys.stdin is not None
            assert app_entry.sys.stdout is not None
            assert app_entry.sys.stderr is not None
            assert log_file.with_suffix(".log.1").is_file()
            print("desktop stream check", file=app_entry.sys.stderr, flush=True)
            assert "desktop stream check" in log_file.read_text(encoding="utf-8")
        finally:
            for stream in (app_entry.sys.stdin, app_entry.sys.stdout, app_entry.sys.stderr):
                if stream is not None:
                    stream.close()

    def test_desktop_main_launches_web_and_respects_reopen_and_cli_alias(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        captured: dict[str, Any] = {}
        monkeypatch.setenv("SOCLENS_HOME", str(tmp_path))
        monkeypatch.setattr(app_entry.sys, "argv", ["SOCLens"])
        monkeypatch.setattr("soclens.web.launcher.try_reopen_existing_desktop_session", lambda _p: False)
        monkeypatch.setattr(
            "soclens.web.run_web_server",
            lambda **kw: captured.update(kw) or 8765,
        )

        rc = app_entry.desktop_main(["-psn_0_42", "--dry-run"])
        assert rc == 0
        assert captured["open_browser"] is True
        assert captured["auto_exit_on_idle"] is True
        assert captured["dry_run"] is True
        assert captured["workspace_dir"] == tmp_path.resolve()
        assert captured["desktop_session_file"] == (
            tmp_path.resolve() / ".soclens_cache" / "desktop_session.json"
        )

        # Duplicate launch signals existing instance and exits 0 without starting server
        captured.clear()
        monkeypatch.setattr("soclens.web.launcher.try_reopen_existing_desktop_session", lambda _p: True)
        assert app_entry.desktop_main([]) == 0
        assert captured == {}

        # Lowercase CLI alias routes straight to cli_main
        cli_calls: list[list[str]] = []
        monkeypatch.setattr(app_entry.sys, "argv", ["/opt/SOCLens/soclens"])
        monkeypatch.setattr(app_entry, "cli_main", lambda args: cli_calls.append(list(args)) or 0)
        assert app_entry.desktop_main(["--version"]) == 0
        assert cli_calls == [["--version"]]

    def test_static_dir_meipass_fallback_and_frozen_validate_cmd(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        fake_meipass = tmp_path / "meipass"
        static_dir = fake_meipass / "soclens" / "web" / "static"
        static_dir.mkdir(parents=True)
        (static_dir / "index.html").write_text("<html></html>", encoding="utf-8")

        monkeypatch.setattr(web_app, "__file__", str(tmp_path / "missing_pkg" / "web" / "app.py"))
        monkeypatch.setattr(web_app.sys, "_MEIPASS", str(fake_meipass), raising=False)
        assert web_app._resolve_static_dir() == static_dir

        from soclens import cli

        popen_cmds: list[list[str]] = []

        class _FakeProc:
            pid = 43210

        monkeypatch.setattr(cli.sys, "frozen", True, raising=False)
        monkeypatch.setattr(cli.sys, "executable", "/opt/SOCLens/SOCLens")
        monkeypatch.setattr(
            cli.subprocess,
            "Popen",
            lambda cmd, **_kw: popen_cmds.append(list(cmd)) or _FakeProc(),
        )
        parser = cli.build_parser()
        args = parser.parse_args(
            ["validate", "--input", "x.conf", "--background", "--log-file", str(tmp_path / "val.log")]
        )
        rc = cli._handle_validate(
            args,
            ["validate", "--input", "x.conf", "--background", "--log-file", str(tmp_path / "val.log")],
            global_dry_run=False,
            use_json=False,
        )
        assert rc == 0
        assert popen_cmds == [
            ["/opt/SOCLens/SOCLens", "validate", "--input", "x.conf", "--log-file", str(tmp_path / "val.log")]
        ]


class TestDesktopLauncherLifecycle:
    def test_macos_edge_and_chrome_app_discovery(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        app_bin = tmp_path / "Applications" / "Microsoft Edge.app" / "Contents" / "MacOS" / "Microsoft Edge"
        app_bin.parent.mkdir(parents=True)
        app_bin.write_text("#!/bin/sh\n", encoding="utf-8")

        monkeypatch.setattr(launcher_mod.shutil, "which", lambda _name: None)
        monkeypatch.setattr(launcher_mod.sys, "platform", "darwin")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        assert launcher_mod._find_edge_executable() == str(app_bin)

    def test_desktop_session_reopen_and_idle_auto_shutdown(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        session_file = tmp_path / ".soclens_cache" / "desktop_session.json"
        reopened_urls: list[str] = []
        ready_state: dict[str, Any] = {}
        server_error: list[BaseException] = []

        # Mock launch_app_window to record initial + reopened launches
        monkeypatch.setattr(
            launcher_mod,
            "launch_app_window",
            lambda url: reopened_urls.append(url) or True,
        )

        # Patch SIGUSR1 listener onto a non-main thread? Note main thread check in launcher
        # only registers SIGUSR1 on main thread, so test run_web_server on main thread via a
        # driver worker thread!
        def _on_ready(port: int, launch_url: str, runtime: Any) -> None:
            ready_state["port"] = port
            ready_state["launch_url"] = launch_url
            ready_state["runtime"] = runtime

        def _driver() -> None:
            deadline = time.monotonic() + 10.0
            while "port" not in ready_state and time.monotonic() < deadline:
                time.sleep(0.02)
            assert "port" in ready_state
            port = int(ready_state["port"])
            runtime = ready_state["runtime"]

            # Session file must exist without secrets/tokens
            assert session_file.is_file()
            sess_data = json.loads(session_file.read_text(encoding="utf-8"))
            assert sess_data["pid"] == os.getpid()
            assert sess_data["port"] == port
            assert "token" not in sess_data

            # Simulate reopen signal (POSIX SIGUSR1 via os.kill with patched pid check)
            if hasattr(signal, "SIGUSR1"):
                os.kill(os.getpid(), signal.SIGUSR1)
                t_end = time.monotonic() + 3.0
                while len(reopened_urls) < 2 and time.monotonic() < t_end:
                    time.sleep(0.02)
                assert len(reopened_urls) >= 2

            # Exchange token, connect SSE briefly, disconnect -> idle shutdown should fire!
            token = ready_state["launch_url"].split("#token=", 1)[1]
            ex_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/auth/exchange",
                data=json.dumps({"token": token}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(ex_req, timeout=5) as ex_resp:
                cookie = ex_resp.headers.get("Set-Cookie", "").split(";", 1)[0]

            # Hold SSE open for first full frame then close it
            sse_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/events/stream",
                headers={"Cookie": cookie},
            )
            with urllib.request.urlopen(sse_req, timeout=5) as sse_resp:
                while sse_resp.readline().strip():
                    pass
                time.sleep(0.05)

            # Wait for idle auto-exit (idle_shutdown_seconds=0.35)
            wait_end = time.monotonic() + 5.0
            while not runtime.shutdown_event.is_set() and time.monotonic() < wait_end:
                time.sleep(0.02)
            assert runtime.shutdown_event.is_set()

        driver_thread = threading.Thread(target=_driver, daemon=True)
        driver_thread.start()

        try:
            launcher_mod.run_web_server(
                port=0,
                open_browser=True,
                workspace_dir=tmp_path,
                dry_run=True,
                on_ready=_on_ready,
                desktop_session_file=session_file,
                auto_exit_on_idle=True,
                idle_shutdown_seconds=0.35,
            )
        except BaseException as exc:  # pragma: no cover
            server_error.append(exc)
        finally:
            driver_thread.join(timeout=5)

        assert not server_error
        assert not session_file.exists()

    def test_try_reopen_cleans_stale_session_file(self, tmp_path: Path) -> None:
        session_file = tmp_path / "desktop_session.json"
        # Unused port and dead/impossible PID
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            unused_port = sock.getsockname()[1]
        session_file.write_text(
            json.dumps({"pid": 999999, "port": unused_port}), encoding="utf-8"
        )
        assert launcher_mod.try_reopen_existing_desktop_session(session_file) is False
        assert not session_file.exists()


class TestAppIconsAndDeviceAppPackager:
    def test_pure_stdlib_icons_and_windows_version_resource(self, tmp_path: Path) -> None:
        icons = _load_script("app_icons.py", "soclens_test_app_icons")

        png_path = icons.write_png(tmp_path / "soclens.png", size=64)
        png_bytes = png_path.read_bytes()
        assert png_bytes.startswith(b"\x89PNG\r\n\x1a\n")
        w, h = struct.unpack(">II", png_bytes[16:24])
        assert (w, h) == (64, 64)

        ico_path = icons.write_ico(tmp_path / "SOCLens.ico", sizes=(16, 32, 256))
        ico_bytes = ico_path.read_bytes()
        reserved, ico_type, count = struct.unpack("<HHH", ico_bytes[:6])
        assert (reserved, ico_type, count) == (0, 1, 3)
        for idx in range(count):
            entry_off = 6 + idx * 16
            _w, _h, _cc, _res, _pl, _bpp, size, img_off = struct.unpack(
                "<BBBBHHII", ico_bytes[entry_off : entry_off + 16]
            )
            assert ico_bytes[img_off : img_off + 8] == b"\x89PNG\r\n\x1a\n"
            assert size > 32

        icns_path = icons.write_icns(tmp_path / "SOCLens.icns")
        icns_bytes = icns_path.read_bytes()
        assert icns_bytes[:4] == b"icns"
        assert struct.unpack(">I", icns_bytes[4:8])[0] == len(icns_bytes)

        svg_path = icons.write_svg(tmp_path / "soclens.svg")
        svg_text = svg_path.read_text(encoding="utf-8")
        assert "#1f6feb" in svg_text and "#39c5cf" in svg_text

        ver_path = icons.write_windows_version_file(
            tmp_path / "version.txt",
            version="3.0.0",
            internal_name="SOCLens",
            original_filename="SOCLens.exe",
            description="SOCLens Desktop Workbench",
        )
        ver_text = ver_path.read_text(encoding="utf-8")
        ast.parse(ver_text)
        assert "(3, 0, 0, 0)" in ver_text
        assert "SOCLens.exe" in ver_text
        assert "AGPL-3.0-only" in ver_text

    def test_build_device_apps_specs_and_cross_platform_verification(self, tmp_path: Path) -> None:
        mod = _load_script("build_device_apps.py", "soclens_test_build_device_apps")

        assert mod.app_archive_filename("3.0.0", "win_amd64") == "soclens-v3.0.0-app-win_amd64.zip"
        assert mod.app_archive_filename("3.0.0", "linux_x86_64") == "soclens-v3.0.0-app-linux_x86_64"
        assert mod.app_archive_filename("3.0.0", "macosx_arm64") == "soclens-v3.0.0-app-macosx_arm64.dmg"
        assert (
            mod.app_archive_filename("3.0.0", "macosx_arm64", macos_format="zip")
            == "soclens-v3.0.0-app-macosx_arm64.zip"
        )

        win_readme = mod._format_desktop_readme(version="3.0.0", target_platform="win_amd64")
        assert "Expand-Archive .\\soclens-v3.0.0-app-win_amd64.zip" in win_readme
        assert ".\\SOCLens\\SOCLens.exe" in win_readme

        # Spec generation parses cleanly as Python across all 3 platforms (--onedir for Win/macOS, --onefile for Linux)
        for plat in ("win_amd64", "linux_x86_64", "macosx_arm64"):
            spec_text = mod._generate_spec_content(
                repo_root=REPO_ROOT,
                stage_dir=tmp_path,
                target_platform=plat,
                version="3.0.0",
                ico_path=tmp_path / "app.ico",
                icns_path=tmp_path / "app.icns",
                win_gui_ver_path=tmp_path / "gui.txt",
                linux_webview_path=tmp_path / "soclens-webview",
                png_path=tmp_path / "soclens.png",
            )
            ast.parse(spec_text)
            assert "NOTICE" in spec_text
            if plat == "win_amd64":
                assert "name='SOCLens'" in spec_text
                assert "console=False" in spec_text
                assert "exclude_binaries=True" in spec_text
                assert "COLLECT(" in spec_text
                assert "upx=False" in spec_text
                assert "runtime_tmpdir" not in spec_text
                assert "icon=" in spec_text
                assert "version=" in spec_text
            elif plat == "linux_x86_64":
                assert "name='SOCLens'" in spec_text
                assert "console=True" in spec_text
                assert "COLLECT(" not in spec_text
                assert "soclens-webview" in spec_text
            elif plat == "macosx_arm64":
                assert "BUNDLE(" in spec_text
                assert "SOCLens.app" in spec_text
                assert "target_arch='arm64'" in spec_text

        # Synthetic Windows --onedir ZIP packaging + verification + bad header / external-URL / forbidden / traversal checks
        win_dist = tmp_path / "win_dist" / "SOCLens"
        internal_dir = win_dist / "_internal"
        (internal_dir / "soclens" / "web" / "static").mkdir(parents=True)
        (win_dist / "SOCLens.exe").write_bytes(b"MZ-stub-pyinstaller-onedir")
        (internal_dir / "LICENSE").write_text("AGPL-3.0-only\n", encoding="utf-8")
        (internal_dir / "NOTICE").write_text("Required Notice\n", encoding="utf-8")
        (internal_dir / "soclens" / "web" / "static" / "index.html").write_text(
            "<html><body>SOCLens</body></html>", encoding="utf-8"
        )

        win_zip = tmp_path / "soclens-v3.0.0-app-win_amd64.zip"
        mod._build_windows_zip(win_dist, win_zip, readme_text=win_readme)
        with zipfile.ZipFile(win_zip, "r") as zf:
            members = set(zf.namelist())
        assert "README.txt" in members
        assert "SOCLens/SOCLens.exe" in members
        assert "SOCLens/_internal/soclens/web/static/index.html" in members

        win_info = mod.verify_device_app(
            archive_path=win_zip,
            target_platform="win_amd64",
            expected_version="3.0.0",
            run_smoke=False,
        )
        assert win_info["target_platform"] == "win_amd64"
        assert win_info["filename"] == "soclens-v3.0.0-app-win_amd64.zip"

        bad_url_zip = tmp_path / "bad_url_win.zip"
        with zipfile.ZipFile(bad_url_zip, "w") as zf:
            zf.writestr("SOCLens/SOCLens.exe", b"MZ-stub")
            zf.writestr("SOCLens/_internal/LICENSE", "AGPL-3.0-only")
            zf.writestr("SOCLens/_internal/NOTICE", "Notice")
            zf.writestr("SOCLens/_internal/soclens/web/static/index.html", "<html>SOCLens</html>")
            zf.writestr(
                "SOCLens/_internal/soclens/web/static/bad.js",
                "fetch('https://cdn.example/app.js');\n",
            )
        with pytest.raises(RuntimeError, match="External URL"):
            mod.verify_device_app(
                archive_path=bad_url_zip,
                target_platform="win_amd64",
                expected_version="3.0.0",
                run_smoke=False,
            )

        bad_secret_zip = tmp_path / "bad_secret_win.zip"
        with zipfile.ZipFile(bad_secret_zip, "w") as zf:
            zf.writestr("SOCLens/SOCLens.exe", b"MZ-stub")
            zf.writestr("SOCLens/_internal/LICENSE", "AGPL-3.0-only")
            zf.writestr("SOCLens/_internal/NOTICE", "Notice")
            zf.writestr("SOCLens/_internal/soclens/web/static/index.html", "<html>SOCLens</html>")
            zf.writestr("SOCLens/_internal/settings.json", "{}")
        with pytest.raises(RuntimeError, match="Forbidden file"):
            mod.verify_device_app(
                archive_path=bad_secret_zip,
                target_platform="win_amd64",
                expected_version="3.0.0",
                run_smoke=False,
            )

        not_mz_zip = tmp_path / "not_pe_win.zip"
        with zipfile.ZipFile(not_mz_zip, "w") as zf:
            zf.writestr("SOCLens/SOCLens.exe", b"NOTPE")
            zf.writestr("SOCLens/_internal/LICENSE", "AGPL-3.0-only")
            zf.writestr("SOCLens/_internal/NOTICE", "Notice")
            zf.writestr("SOCLens/_internal/soclens/web/static/index.html", "<html>SOCLens</html>")
        with pytest.raises(RuntimeError, match="MZ header"):
            mod.verify_device_app(
                archive_path=not_mz_zip,
                target_platform="win_amd64",
                expected_version="3.0.0",
                run_smoke=False,
            )

        not_zip = tmp_path / "not_zip.zip"
        not_zip.write_bytes(b"NOTAZIP")
        with pytest.raises(RuntimeError, match="not a valid Windows portable ZIP"):
            mod.verify_device_app(
                archive_path=not_zip,
                target_platform="win_amd64",
                expected_version="3.0.0",
                run_smoke=False,
            )

        traversal_zip = tmp_path / "traversal_win.zip"
        with zipfile.ZipFile(traversal_zip, "w") as zf:
            zf.writestr("../evil.txt", "bad")
        with pytest.raises(RuntimeError, match="Unsafe ZIP path"):
            mod.verify_device_app(
                archive_path=traversal_zip,
                target_platform="win_amd64",
                expected_version="3.0.0",
                run_smoke=False,
            )

        # Synthetic Linux single-file executable verification (requires +x + bundled webview/icon)
        good_entries = {
            "LICENSE": b"AGPL-3.0-only",
            "NOTICE": b"Required Notice",
            "soclens/web/static/index.html": b"<html><body>SOCLens</body></html>",
        }
        lin_bin = tmp_path / "soclens-v3.0.0-app-linux_x86_64"
        lin_bin.write_bytes(b"\x7fELF-stub")
        lin_bin.chmod(0o755)
        lin_entries = {
            **good_entries,
            "soclens-webview": b"\x7fELF-wv",
            "soclens.png": b"\x89PNG",
        }
        with patch.object(mod, "detect_host_target", return_value="win_amd64"):
            with patch.object(
                mod,
                "_read_onefile_entries",
                return_value=(list(lin_entries), lambda name: lin_entries[name]),
            ):
                lin_info = mod.verify_device_app(
                    archive_path=lin_bin,
                    target_platform="linux_x86_64",
                    expected_version="3.0.0",
                    run_smoke=False,
                )
                assert lin_info["target_platform"] == "linux_x86_64"

            with patch.object(
                mod,
                "_read_onefile_entries",
                return_value=(list(good_entries), lambda name: good_entries[name]),
            ):
                with pytest.raises(RuntimeError, match="soclens-webview"):
                    mod.verify_device_app(
                        archive_path=lin_bin,
                        target_platform="linux_x86_64",
                        expected_version="3.0.0",
                        run_smoke=False,
                    )

    def test_release_workflow_and_finalize_release_include_compiled_apps(
        self, tmp_path: Path
    ) -> None:
        release_yml = yaml.safe_load(
            (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        )
        jobs = release_yml["jobs"]
        assert "build-offline-bundles" in jobs
        assert "build-device-apps" in jobs
        assert "sign-windows-app" in jobs
        assert "publish-container" in jobs
        assert "publish-release" in jobs

        # Verify every action/reusable workflow in release.yml is pinned to a full 40-char commit SHA
        sha_pin_re = re.compile(r"@[0-9a-f]{40}$")
        for job_name, job_cfg in jobs.items():
            if "uses" in job_cfg:
                assert sha_pin_re.search(str(job_cfg["uses"])), f"Unpinned job uses in {job_name}"
            for step in job_cfg.get("steps", []):
                if "uses" in step:
                    assert sha_pin_re.search(str(step["uses"])), (
                        f"Unpinned step uses in {job_name}: {step['uses']}"
                    )

        matrix_entries = jobs["build-device-apps"]["strategy"]["matrix"]["include"]
        assert {(item["target"], item["os"]) for item in matrix_entries} == {
            ("linux_x86_64", "ubuntu-latest"),
            ("win_amd64", "windows-latest"),
        }
        assert all(item["os"] != "macos-latest" for item in matrix_entries)
        upload_step = next(
            step
            for step in jobs["build-device-apps"]["steps"]
            if "Upload compiled app artifact" in str(step.get("name") or "")
        )
        assert upload_step["with"]["path"].endswith("app-${{ matrix.target }}*")
        assert "app-win_amd64-unsigned" in str(upload_step["with"]["name"])
        assert "SIGNPATH_ORGANIZATION_ID" not in str(upload_step["with"]["name"])

        sign_job = jobs["sign-windows-app"]
        assert sign_job["needs"] == ["prepare", "build-device-apps"]
        assert "if" not in sign_job
        assert sign_job["runs-on"] == "windows-latest"
        assert sign_job["permissions"]["actions"] == "read"
        assert any(
            "SIGNPATH_ORGANIZATION_ID" in str(step.get("run") or "")
            and "SIGNPATH_API_TOKEN" in str(step.get("run") or "")
            for step in sign_job["steps"]
        )
        signpath_step = next(
            step
            for step in sign_job["steps"]
            if str(step.get("uses") or "").startswith("SignPath/github-action-submit-signing-request@")
        )
        assert signpath_step["with"]["api-token"] == "${{ secrets.SIGNPATH_API_TOKEN }}"
        assert signpath_step["with"]["organization-id"] == "${{ vars.SIGNPATH_ORGANIZATION_ID }}"
        assert (
            signpath_step["with"]["artifact-configuration-slug"]
            == "${{ vars.SIGNPATH_ARTIFACT_CONFIG_SLUG }}"
        )
        assert signpath_step["with"]["wait-for-completion"] is True
        assert "output-artifact-directory" in signpath_step["with"]
        assert any(
            "Get-AuthenticodeSignature" in str(step.get("run") or "")
            for step in sign_job["steps"]
        )
        signed_upload_step = next(
            step
            for step in sign_job["steps"]
            if "Upload signed Windows app artifact" in str(step.get("name") or "")
        )
        assert signed_upload_step["with"]["name"] == "app-win_amd64"
        assert signed_upload_step["with"]["path"].endswith("app-win_amd64.zip")

        container_job = jobs["publish-container"]
        assert container_job["permissions"]["packages"] == "write"
        assert container_job["permissions"]["id-token"] == "write"
        assert container_job["permissions"]["attestations"] == "write"
        assert any(
            str(step.get("uses") or "").startswith("docker/build-push-action@")
            for step in container_job["steps"]
        )
        assert any(
            "cosign sign --yes" in str(step.get("run") or "")
            for step in container_job["steps"]
        )
        assert any(
            str(step.get("uses") or "").startswith("actions/attest-build-provenance@")
            and bool((step.get("with") or {}).get("push-to-registry"))
            for step in container_job["steps"]
        )
        assert "publish-container" in jobs["publish-release"]["needs"]
        assert "sign-windows-app" in jobs["publish-release"]["needs"]
        assert "if" not in jobs["publish-release"]
        assert "slsa-provenance" in jobs
        slsa_job = jobs["slsa-provenance"]
        assert slsa_job["needs"] == ["prepare", "publish-release"]
        slsa_if = str(slsa_job.get("if") or "")
        assert "needs.prepare.result == 'success'" in slsa_if
        assert "needs.publish-release.result == 'success'" in slsa_if
        assert "!cancelled()" in slsa_if
        assert str(slsa_job.get("uses") or "").startswith(
            "slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@"
        )
        assert slsa_job["with"]["compile-generator"] is True
        assert slsa_job["with"]["upload-assets"] is True
        assert str(slsa_job["with"]["provenance-name"]).endswith(".intoto.jsonl")

        cosign_step = next(
            step
            for step in jobs["publish-release"]["steps"]
            if "Sign release artifacts with Cosign" in str(step.get("name") or "")
        )
        cosign_run = str(cosign_step.get("run") or "")
        assert "app-win_amd64.zip" in cosign_run
        assert "app-win_amd64.exe" not in cosign_run
        assert "app-linux_x86_64" in cosign_run
        assert "app-macosx_arm64.dmg" not in cosign_run

        attest_step = next(
            step
            for step in jobs["publish-release"]["steps"]
            if "Attest SLSA build provenance" in str(step.get("name") or "")
        )
        attest_subjects = str(attest_step["with"]["subject-path"])
        assert "app-win_amd64.zip" in attest_subjects
        assert "app-win_amd64.exe" not in attest_subjects
        assert "app-linux_x86_64" in attest_subjects
        assert "app-macosx_arm64.dmg" not in attest_subjects

        publish_step = next(
            step
            for step in jobs["publish-release"]["steps"]
            if "Publish GitHub Release" in str(step.get("name") or "")
        )
        assert "app-macosx_arm64.dmg" not in str(publish_step.get("run") or "")

        subjects_step = next(
            step
            for step in jobs["publish-release"]["steps"]
            if "Compute base64 subjects" in str(step.get("name") or "")
        )
        assert "app-macosx_arm64.dmg" not in str(subjects_step.get("run") or "")

        release_step = next(
            step
            for step in jobs["publish-release"]["steps"]
            if "Publish GitHub Release" in str(step.get("name") or "")
        )
        assert "app-win_amd64.zip" in str(release_step.get("run") or "")
        subjects_step = next(
            step
            for step in jobs["publish-release"]["steps"]
            if "Compute base64 subjects" in str(step.get("name") or "")
        )
        assert "app-win_amd64.zip" in str(subjects_step.get("run") or "")

        security_md = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
        assert "Windows Code Signing Policy" in security_md
        assert "Free code signing provided by" in security_md
        assert "SignPath Foundation" in security_md
        assert "SIGNPATH_API_TOKEN" in security_md
        assert "SIGNPATH_ORGANIZATION_ID" in security_md

        publish_steps = jobs["publish-release"]["steps"]
        install_idx = next(
            idx
            for idx, step in enumerate(publish_steps)
            if "find-links wheelhouse" in str(step.get("run") or "")
        )
        finalize_idx = next(
            idx
            for idx, step in enumerate(publish_steps)
            if "--finalize-release" in str(step.get("run") or "")
        )
        assert install_idx < finalize_idx

        rel_mod = _load_script("build_release_bundles.py", "soclens_test_build_release_bundles")
        wh_dir = tmp_path / "bundles" / "v1.0.0"
        wh_dir.mkdir(parents=True)

        # Create synthetic workspace with minimal required members for offline bundles + apps
        ws = tmp_path / "ws"
        (ws / "soclens" / "web" / "static").mkdir(parents=True)
        (ws / "scripts").mkdir(parents=True)
        (ws / "docs").mkdir(parents=True)
        (ws / "pyproject.toml").write_text(
            '[project]\nname = "soclens"\nversion = "1.0.0"\ndependencies = ["requests>=2.31.0"]\n',
            encoding="utf-8",
        )
        (ws / "requirements.txt").write_text("requests>=2.31.0\n", encoding="utf-8")
        (ws / "README.md").write_text("# SOCLens\n", encoding="utf-8")
        (ws / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8")
        (ws / "soclens" / "__init__.py").write_text('__version__ = "1.0.0"\n', encoding="utf-8")
        (ws / "soclens" / "__main__.py").write_text("from soclens.cli import main\n", encoding="utf-8")
        (ws / "soclens" / "research.py").write_text("X = 1\n", encoding="utf-8")
        (ws / "soclens" / "logging_bridge.py").write_text("X = 1\n", encoding="utf-8")
        (ws / "soclens" / "web" / "__init__.py").write_text("X = 1\n", encoding="utf-8")
        (ws / "soclens" / "web" / "app.py").write_text("X = 1\n", encoding="utf-8")
        (ws / "soclens" / "web" / "static" / "index.html").write_text(
            "<html><body>SOCLens</body></html>", encoding="utf-8"
        )
        sh = ws / "install_offline.sh"
        sh.write_bytes(b"#!/usr/bin/env bash\necho ok\n")
        sh.chmod(0o755)
        (ws / "install_offline.ps1").write_text("# Install-WindowsPowerShellShims\n", encoding="utf-8")
        (ws / "soclens.ps1").write_text("& python -m soclens.cli @args\n", encoding="utf-8")

        wh = ws / "wheelhouse"
        wh.mkdir()

        def _mk_whl(fname: str) -> tuple[str, int]:
            p = wh / fname
            with zipfile.ZipFile(p, "w") as zf:
                zf.writestr("dummy.txt", fname)
            data = p.read_bytes()
            return rel_mod.sha256_file(p), len(data)

        req_whl = "requests-2.34.2-py3-none-any.whl"
        set_whl = "setuptools-84.2.1-py3-none-any.whl"
        r_sha, r_sz = _mk_whl(req_whl)
        s_sha, s_sz = _mk_whl(set_whl)
        (ws / "uv.lock").write_text(
            "version = 1\n\n"
            "[[package]]\nname = \"soclens\"\nversion = \"1.0.0\"\n"
            "dependencies = [{ name = \"requests\" }]\n\n"
            "[[package]]\nname = \"requests\"\nversion = \"2.34.2\"\n"
            f"wheels = [{{ url = \"https://example.invalid/{req_whl}\", hash = \"sha256:{r_sha}\", size = {r_sz} }}]\n",
            encoding="utf-8",
        )
        (wh / "requirements.txt").write_text("requests==2.34.2\n", encoding="utf-8")
        (wh / "WHEELHOUSE_MANIFEST.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "package_name": "soclens",
                    "python_versions": ["3.12"],
                    "target_platforms": ["win_amd64", "linux_x86_64", "macosx_arm64"],
                    "build_packages": [{"name": "setuptools", "version": "84.2.1"}],
                    "wheel_count": 2,
                    "total_bytes": r_sz + s_sz,
                    "wheels": [
                        {
                            "filename": req_whl,
                            "package": "requests",
                            "version": "2.34.2",
                            "role": "runtime",
                            "sha256": r_sha,
                            "size": r_sz,
                        },
                        {
                            "filename": set_whl,
                            "package": "setuptools",
                            "version": "84.2.1",
                            "role": "build",
                            "sha256": s_sha,
                            "size": s_sz,
                        },
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        rel_mod.build_release_bundles(repo_root=ws, output_dir=wh_dir, from_git=False)

        # Missing compiled apps fails when require_apps=True
        with pytest.raises(FileNotFoundError, match="missing for targets"):
            rel_mod.verify_release_bundles(repo_root=ws, output_dir=wh_dir, require_apps=True)

        # Add synthetic compiled app deliverables for CI targets (win_amd64 + linux_x86_64)
        win_app_zip = wh_dir / "soclens-v1.0.0-app-win_amd64.zip"
        with zipfile.ZipFile(win_app_zip, "w") as zf:
            zf.writestr("SOCLens/SOCLens.exe", b"MZ-stub")
            zf.writestr("README.txt", "SOCLens v1.0.0")
        lin_app = wh_dir / "soclens-v1.0.0-app-linux_x86_64"
        lin_app.write_bytes(b"\x7fELF-stub")
        lin_app.chmod(0o755)

        summary = rel_mod.finalize_release_directory(repo_root=ws, output_dir=wh_dir)
        assert len(summary["offline"]) == 4
        assert len(summary["apps"]) == 2

        rel_mod.verify_release_bundles(repo_root=ws, output_dir=wh_dir, require_apps=True)
        sums_text = (wh_dir / "SHA256SUMS.txt").read_text(encoding="utf-8")
        assert "soclens-v1.0.0-app-win_amd64.zip" in sums_text
        assert "soclens-v1.0.0-app-linux_x86_64" in sums_text
        assert "soclens-v1.0.0-app-macosx_arm64.dmg" not in sums_text

        readme_text = (wh_dir / "README.md").read_text(encoding="utf-8")
        assert "Compiled Standalone Device Apps" in readme_text
        assert "soclens-v1.0.0-app-win_amd64.zip" in readme_text
        assert ".\\soclens-app\\SOCLens\\SOCLens.exe" in readme_text
        assert "soclens-v1.0.0-app-linux_x86_64" in readme_text
        assert "soclens-v1.0.0-offline-macosx_arm64.zip" in readme_text
        assert "soclens-v1.0.0-app-macosx_arm64.dmg" not in readme_text
        assert "ghcr.io/justsean9/soclens:v1.0.0" in readme_text

        # Optional local macOS DMG is still discovered and checksummed when present
        (wh_dir / "soclens-v1.0.0-app-macosx_arm64.dmg").write_bytes(b"dmg-stub")
        summary_with_mac = rel_mod.finalize_release_directory(repo_root=ws, output_dir=wh_dir)
        assert len(summary_with_mac["apps"]) == 3
        rel_mod.verify_release_bundles(repo_root=ws, output_dir=wh_dir, require_apps=True)
        assert "SOCLens.app" in (wh_dir / "README.md").read_text(encoding="utf-8")


def test_clean_subprocess_env_restores_frozen_library_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Frozen builds must strip PyInstaller library overrides before spawning host binaries."""
    from soclens.config import get_clean_subprocess_env

    sample = {
        "PATH": "/usr/bin",
        "LD_LIBRARY_PATH": "/tmp/app/_internal",
        "DYLD_LIBRARY_PATH": "/tmp/app/_internal",
        "DYLD_FRAMEWORK_PATH": "/tmp/app/_internal",
    }

    monkeypatch.setattr(sys, "frozen", False, raising=False)
    unfrozen = get_clean_subprocess_env(sample)
    assert unfrozen["LD_LIBRARY_PATH"] == "/tmp/app/_internal"

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    stripped = get_clean_subprocess_env(sample)
    assert "LD_LIBRARY_PATH" not in stripped
    assert "DYLD_LIBRARY_PATH" not in stripped
    assert "DYLD_FRAMEWORK_PATH" not in stripped
    assert stripped["PATH"] == "/usr/bin"

    restored = get_clean_subprocess_env(
        {
            **sample,
            "LD_LIBRARY_PATH_ORIG": "/usr/local/lib",
            "DYLD_LIBRARY_PATH_ORIG": "",
        }
    )
    assert restored["LD_LIBRARY_PATH"] == "/usr/local/lib"
    assert "DYLD_LIBRARY_PATH" not in restored


def test_launch_app_window_frozen_cleans_env_and_handles_early_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """launch_app_window cleans LD_LIBRARY_PATH and falls through if a browser wrapper crashes."""
    import soclens.web.launcher as launcher_mod

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setenv("LD_LIBRARY_PATH", "/tmp/bundle/_internal")
    monkeypatch.delenv("LD_LIBRARY_PATH_ORIG", raising=False)

    monkeypatch.setattr(launcher_mod, "_find_edge_executable", lambda: "/usr/bin/edge-bad")
    monkeypatch.setattr(launcher_mod, "_find_chrome_executable", lambda: "/usr/bin/google-chrome")
    monkeypatch.setattr(launcher_mod.time, "sleep", lambda _s: None)

    recorded: list[tuple[list[str], dict[str, str]]] = []

    class _ExitedProc:
        def __init__(self, rc: int | None) -> None:
            self._rc = rc

        def poll(self) -> int | None:
            return self._rc

    def _fake_popen(cmd: list[str], **kwargs: object) -> _ExitedProc:
        raw_env = kwargs.get("env")
        env = {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, Mapping) else {}
        recorded.append((list(cmd), env))
        if "edge-bad" in cmd[0]:
            return _ExitedProc(127)
        return _ExitedProc(None)

    monkeypatch.setattr(launcher_mod.subprocess, "Popen", _fake_popen)

    ok = launcher_mod.launch_app_window("http://127.0.0.1:8765/#token=test")
    assert ok is True
    assert [entry[0][0] for entry in recorded] == ["/usr/bin/edge-bad", "/usr/bin/google-chrome"]
    assert "LD_LIBRARY_PATH" not in recorded[1][1]
    assert os.environ["LD_LIBRARY_PATH"] == "/tmp/bundle/_internal"

    # When both Edge and Chrome fail, frozen fallback cleans env for xdg-open / webbrowser.open
    opened: list[tuple[str, str | None]] = []
    monkeypatch.setattr(launcher_mod, "_find_edge_executable", lambda: None)
    monkeypatch.setattr(launcher_mod, "_find_chrome_executable", lambda: None)
    monkeypatch.setattr(launcher_mod.shutil, "which", lambda _name: None)

    def _fake_webbrowser_open(url: str) -> bool:
        opened.append((url, os.environ.get("LD_LIBRARY_PATH")))
        return True

    monkeypatch.setattr(launcher_mod.webbrowser, "open", _fake_webbrowser_open)

    assert launcher_mod.launch_app_window("http://127.0.0.1:8765/#token=test2") is True
    assert opened == [("http://127.0.0.1:8765/#token=test2", None)]
    assert os.environ["LD_LIBRARY_PATH"] == "/tmp/bundle/_internal"


def test_macos_dmg_attach_prefers_diskutil_and_falls_back_to_hdiutil(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """macOS DMG verifier uses diskutil image attach on macOS 27+ and falls back to hdiutil."""
    mod = _load_script("build_device_apps.py", "build_device_apps_dmg_test")
    dmg = tmp_path / "SOCLens.dmg"
    dmg.write_bytes(b"dmg")
    mnt = tmp_path / "mnt"
    mnt.mkdir()

    monkeypatch.setattr(mod.shutil, "which", lambda name: f"/usr/bin/{name}")

    calls: list[list[str]] = []

    def _fake_diskutil_ok(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        if cmd[:3] == ["/usr/bin/diskutil", "image", "attach"]:
            return subprocess.CompletedProcess(
                cmd, 0, stdout="Attached disk image as disk7 (/dev/disk7s1).\n", stderr=""
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(mod.subprocess, "run", _fake_diskutil_ok)
    backend, target = mod._attach_macos_dmg(dmg, mnt)
    assert (backend, target) == ("diskutil", "/dev/disk7")
    mod._detach_macos_dmg(backend, target, mnt)
    assert calls[-1] == ["/usr/bin/diskutil", "eject", "/dev/disk7"]

    calls.clear()

    def _fake_diskutil_unsupported(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        if cmd[:3] == ["/usr/bin/diskutil", "image", "attach"]:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Unrecognized verb image")
        return subprocess.CompletedProcess(cmd, 0, stdout="/dev/disk5\n", stderr="")

    monkeypatch.setattr(mod.subprocess, "run", _fake_diskutil_unsupported)
    backend2, target2 = mod._attach_macos_dmg(dmg, mnt)
    assert (backend2, target2) == ("hdiutil", str(mnt))
    mod._detach_macos_dmg(backend2, target2, mnt)
    assert calls[-1] == ["/usr/bin/hdiutil", "detach", str(mnt)]


def test_linux_native_webview_compiles_and_runs_help(tmp_path: Path) -> None:
    """Native GTK3/WebKitGTK dlopen launcher compiles cleanly on Linux hosts."""
    if not sys.platform.startswith("linux"):
        pytest.skip("Linux-only native webview helper compilation test")

    mod = _load_script("build_device_apps.py", "build_device_apps_wv_test")
    out_bin = tmp_path / "soclens-webview"
    built = mod._compile_linux_webview(REPO_ROOT, out_bin)
    assert built == out_bin and out_bin.is_file()

    help_res = subprocess.run(
        [str(out_bin), "--help"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert help_res.returncode == 0
    assert "soclens-webview" in help_res.stdout


def test_launch_app_window_prefers_native_webview_then_falls_back(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """launch_app_window passes URL over stdin to native webview and falls back on EX_CONFIG."""
    import io

    wv_bin = tmp_path / "soclens-webview"
    wv_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setenv("SOCLENS_WEBVIEW_BIN", str(wv_bin))
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setenv("LD_LIBRARY_PATH", "/tmp/bundle/_internal")
    monkeypatch.delenv("LD_LIBRARY_PATH_ORIG", raising=False)
    monkeypatch.setattr(launcher_mod.time, "sleep", lambda _s: None)

    url = "http://127.0.0.1:8765/#token=secret-tok"
    popen_calls: list[tuple[list[str], dict[str, str], bytes]] = []

    class _CaptureBytesIO(io.BytesIO):
        def __init__(self) -> None:
            super().__init__()
            self.written = b""

        def close(self) -> None:
            self.written = self.getvalue()
            super().close()

    class _NativeProc:
        def __init__(self, rc: int | None) -> None:
            self._rc = rc
            self.pid = 99999
            self.stdin = _CaptureBytesIO()

        def poll(self) -> int | None:
            return self._rc

        def terminate(self) -> None:
            pass

    def _fake_popen_native(cmd: list[str], **kwargs: object) -> _NativeProc:
        raw_env = kwargs.get("env")
        env = {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, Mapping) else {}
        proc = _NativeProc(None if "soclens-webview" in cmd[0] else None)
        popen_calls.append((list(cmd), env, b""))
        return proc

    monkeypatch.setattr(launcher_mod.subprocess, "Popen", _fake_popen_native)
    try:
        assert launcher_mod.launch_app_window(url) is True
        claimed = launcher_mod._claim_active_native_webview()
        assert claimed is not None
        assert claimed.stdin.written == f"{url}\n".encode()
        assert popen_calls[0][0][0] == str(wv_bin)
        assert url not in popen_calls[0][0]
        assert "LD_LIBRARY_PATH" not in popen_calls[0][1]
    finally:
        launcher_mod._claim_active_native_webview()

    # When native webview exits 78 (no GTK/WebKit), falls back to Chrome --app --class=SOCLens
    popen_calls.clear()
    monkeypatch.setattr(launcher_mod, "_find_edge_executable", lambda: None)
    monkeypatch.setattr(launcher_mod, "_find_chrome_executable", lambda: "/usr/bin/google-chrome")

    def _fake_popen_fallback(cmd: list[str], **kwargs: object) -> _NativeProc:
        raw_env = kwargs.get("env")
        env = {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, Mapping) else {}
        rc = 78 if "soclens-webview" in cmd[0] else None
        popen_calls.append((list(cmd), env, b""))
        return _NativeProc(rc)

    monkeypatch.setattr(launcher_mod.subprocess, "Popen", _fake_popen_fallback)
    assert launcher_mod.launch_app_window(url) is True
    assert launcher_mod._claim_active_native_webview() is None
    assert popen_calls[1][0][0] == "/usr/bin/google-chrome"
    assert f"--app={url}" in popen_calls[1][0]
    assert "--class=SOCLens" in popen_calls[1][0]


def test_desktop_main_url_stdout_mode(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """desktop_main --desktop-url-stdout runs server headless and emits URL JSON on ready."""
    called: dict[str, Any] = {}

    def _fake_run_web_server(**kwargs: Any) -> int:
        called.update(kwargs)
        cb = kwargs.get("on_ready")
        assert callable(cb)
        cb(43210, "http://127.0.0.1:43210/#token=xyz", object())
        return 43210

    monkeypatch.setattr("soclens.web.run_web_server", _fake_run_web_server)
    monkeypatch.setattr("soclens.web.launcher.try_reopen_existing_desktop_session", lambda _p: False)

    rc = app_entry.desktop_main(
        ["--desktop-url-stdout", "--workspace", str(tmp_path), "--port", "0", "--no-secret-store"]
    )
    assert rc == 0
    assert called["open_browser"] is False
    assert called["auto_exit_on_idle"] is False
    payload = json.loads(capsys.readouterr().out.strip())
    assert payload == {"url": "http://127.0.0.1:43210/#token=xyz", "port": 43210}


def test_codeql_workflow_covers_c_manual_build_and_disables_swift() -> None:
    """Verify CodeQL workflow disables autobuild for C, omits Swift/macOS runner, and uploads SARIFs together."""
    codeql_yml = yaml.safe_load(
        (REPO_ROOT / ".github" / "workflows" / "codeql.yml").read_text(encoding="utf-8")
    )
    matrix_job = codeql_yml["jobs"]["analyze-language"]
    entries = matrix_job["strategy"]["matrix"]["include"]
    by_lang = {item["language"]: item for item in entries}
    assert by_lang["python"]["build-mode"] == "none"
    assert by_lang["javascript-typescript"]["build-mode"] == "none"
    assert by_lang["actions"]["build-mode"] == "none"
    assert by_lang["c-cpp"]["build-mode"] == "manual"
    assert "swift" not in by_lang
    assert all(item["os"] != "macos-latest" for item in entries)
    analyze_step = next(
        step for step in matrix_job["steps"] if str(step.get("uses", "")).startswith("github/codeql-action/analyze@")
    )
    assert analyze_step["with"]["upload"] == "never"
    upload_job = codeql_yml["jobs"]["analyze"]
    assert upload_job["needs"] == "analyze-language"
    assert any(
        str(step.get("uses", "")).startswith("github/codeql-action/upload-sarif@")
        for step in upload_job["steps"]
    )


def test_meipass_onefile_webview_lookup_and_dockerfile(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Onefile _MEIPASS lookup finds bundled webview/icon, and Dockerfile defaults to headless scanner."""
    fake_meipass = tmp_path / "_MEI999"
    fake_meipass.mkdir()
    wv_name = "soclens-webview.exe" if sys.platform == "win32" else "soclens-webview"
    (fake_meipass / wv_name).write_text("stub", encoding="utf-8")
    (fake_meipass / "soclens.png").write_bytes(b"\x89PNG")

    monkeypatch.delenv("SOCLENS_WEBVIEW_BIN", raising=False)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "app"), raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(fake_meipass), raising=False)

    assert launcher_mod._find_native_webview_executable() == str(fake_meipass / wv_name)
    assert launcher_mod._find_native_app_icon() == str(fake_meipass / "soclens.png")
    assert "mock-api" in app_entry.CLI_SUBCOMMANDS

    dockerfile_text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "@sha256:" in dockerfile_text
    assert "AGPL-3.0-only" in dockerfile_text
    assert "--no-index --find-links=/tmp/wheelhouse" in dockerfile_text
    assert "--require-hashes" in dockerfile_text
    assert "--no-deps" in dockerfile_text
    assert "--headless-backend" in dockerfile_text
    assert "HEALTHCHECK" in dockerfile_text
    assert "USER 10001:10001" in dockerfile_text

    dockerignore_lines = {
        line.strip()
        for line in (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    assert "tests" not in dockerignore_lines
    assert "tests/" not in dockerignore_lines
