"""Compiled desktop app & standalone CLI entrypoint for SOCLens."""

from __future__ import annotations

import argparse
import ctypes
import json
import logging
import multiprocessing
import os
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from soclens import __version__

logger = logging.getLogger("soclens.app_entry")

CLI_SUBCOMMANDS: frozenset[str] = frozenset(
    {
        "watchlist",
        "rf",
        "research",
        "sigma",
        "validate",
        "splunk",
        "bundle",
        "web",
        "s1",
        "llm",
        "settings",
        "secrets",
        "db",
        "mock-api",
    }
)

_MAX_APP_LOG_BYTES = 5 * 1024 * 1024


def filter_macos_psn_args(argv: Sequence[str]) -> list[str]:
    """Strip macOS LaunchServices ``-psn_*`` arguments passed on Finder launches."""
    return [arg for arg in argv if not str(arg).startswith("-psn_")]


def get_desktop_workspace_dir(explicit: Path | str | None = None) -> Path:
    """Resolve a writable workspace directory for double-clicked desktop launches.

    Precedence:
    1. Explicit ``--workspace`` path argument
    2. ``SOCLENS_HOME`` environment variable or saved ``soclens_home`` setting
    3. Platform-standard per-user writable data directory:
       - Windows: ``%LOCALAPPDATA%\\soclens\\workspace``
       - macOS: ``~/Library/Application Support/soclens/workspace``
       - Linux/POSIX: ``$XDG_DATA_HOME/soclens/workspace``
         (fallback ``~/.local/share/soclens/workspace``)
    """
    if explicit is not None:
        raw = str(explicit).strip()
        if raw:
            return Path(raw).expanduser().resolve()

    from soclens.core_config.config import get_effective_setting

    configured = get_effective_setting("soclens_home")
    if configured:
        return Path(configured).expanduser().resolve()

    if sys.platform == "win32":
        local_app = (os.environ.get("LOCALAPPDATA") or "").strip()
        base = (
            Path(local_app).expanduser()
            if local_app
            else (Path.home() / "AppData" / "Local")
        )
        return (base / "soclens" / "workspace").resolve()

    if sys.platform == "darwin":
        return (Path.home() / "Library" / "Application Support" / "soclens" / "workspace").resolve()

    xdg_data = (os.environ.get("XDG_DATA_HOME") or "").strip()
    base = Path(xdg_data).expanduser() if xdg_data else (Path.home() / ".local" / "share")
    return (base / "soclens" / "workspace").resolve()


def ensure_stdio_streams(log_path: Path | None = None) -> Path | None:
    """Ensure ``sys.stdin``, ``sys.stdout``, and ``sys.stderr`` are non-``None``.

    PyInstaller Windows ``--windowed`` executables set standard streams to
    ``None``, which causes ``uvicorn``, ``logging.StreamHandler``, and
    ``sys.stdin.isatty()`` checks to fail unless redirected safely.
    """
    if sys.stdin is None:
        try:
            sys.stdin = open(os.devnull, encoding="utf-8")
        except OSError:
            pass

    if sys.stdout is not None and sys.stderr is not None:
        return None

    chosen_log: Path | None = None
    stream_handle: Any = None
    if log_path is not None:
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            if log_path.is_file() and log_path.stat().st_size > _MAX_APP_LOG_BYTES:
                backup = log_path.with_suffix(".log.1")
                if backup.exists():
                    backup.unlink(missing_ok=True)
                log_path.replace(backup)
            stream_handle = log_path.open("a", encoding="utf-8", buffering=1)
            chosen_log = log_path
        except OSError:
            stream_handle = None

    if stream_handle is None:
        try:
            stream_handle = open(os.devnull, "w", encoding="utf-8")
        except OSError:
            return None

    if sys.stdout is None:
        sys.stdout = stream_handle
    if sys.stderr is None:
        sys.stderr = stream_handle
    return chosen_log


def should_launch_desktop_web(argv: Sequence[str]) -> bool:
    """Return ``True`` when ``SOCLens`` was launched without a CLI subcommand/help."""
    tokens = filter_macos_psn_args(argv)
    if not tokens:
        return True

    for tok in tokens:
        if tok in ("-h", "--help", "-V", "--version"):
            return False
        if not tok.startswith("-") and tok in CLI_SUBCOMMANDS:
            return False
    return True


def _build_desktop_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="SOCLens",
        description="Launch the SOCLens desktop Web UI.",
        add_help=False,
    )
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--no-browser", action="store_true", default=False)
    parser.add_argument("--admin", action="store_true", default=None)
    parser.add_argument("--workspace", default=None)
    parser.add_argument("--dry-run", "-d", action="store_true", default=False)
    parser.add_argument(
        "--headless",
        "--headless-backend",
        dest="headless_backend",
        action="store_true",
        default=False,
    )
    parser.add_argument("--timezone", "--tz", default=None)
    parser.add_argument("-k", "--insecure", "--no-verify-ssl", dest="insecure", action="store_true", default=False)
    parser.add_argument("--ca-bundle", dest="ca_bundle", default=None)
    parser.add_argument("--no-secret-store", dest="no_secret_store", action="store_true", default=False)
    parser.add_argument(
        "--desktop-url-stdout",
        dest="desktop_url_stdout",
        action="store_true",
        default=False,
        help=argparse.SUPPRESS,
    )
    return parser


def _notify_fatal_error(title: str, message: str, *, log_path: Path | None = None) -> None:
    """Best-effort native error alert for windowed desktop launches."""
    full_msg = message.strip()
    if log_path is not None:
        full_msg = f"{full_msg}\n\nLog file: {log_path}"

    try:
        if sys.stderr is not None:
            print(f"[-] {title}: {full_msg}", file=sys.stderr)
    except Exception:
        pass

    if os.name == "nt" or sys.platform == "win32":
        try:
            user32 = getattr(ctypes, "windll", None)
            if user32 is not None and hasattr(user32, "user32"):
                user32.user32.MessageBoxW(0, full_msg, title, 0x10)
                return
        except Exception:
            pass
    elif sys.platform == "darwin":
        try:
            from soclens.core_config.config import get_clean_subprocess_env

            escaped_title = title.replace("\\", "\\\\").replace('"', '\\"')
            escaped_msg = full_msg.replace("\\", "\\\\").replace('"', '\\"')
            subprocess.run(
                [
                    "osascript",
                    "-e",
                    f'display alert "{escaped_title}" message "{escaped_msg}" as critical',
                ],
                env=get_clean_subprocess_env(),
                capture_output=True,
                timeout=10,
                check=False,
            )
            return
        except Exception:
            pass


def _attach_parent_console_for_cli() -> None:
    """Best-effort attach to parent console when a GUI-subsystem EXE handles CLI commands."""
    if os.name != "nt" and sys.platform != "win32":
        return
    if sys.stdout is not None and sys.stderr is not None:
        return
    windll = getattr(ctypes, "windll", None)
    kernel32 = getattr(windll, "kernel32", None) if windll is not None else None
    if kernel32 is None:
        return
    # ATTACH_PARENT_PROCESS = 0xFFFFFFFF
    try:
        if not kernel32.AttachConsole(0xFFFFFFFF):
            return
    except Exception:
        return
    for stream_name, device, mode in (
        ("stdout", "CONOUT$", "w"),
        ("stderr", "CONOUT$", "w"),
        ("stdin", "CONIN$", "r"),
    ):
        if getattr(sys, stream_name, None) is None:
            try:
                setattr(sys, stream_name, open(device, mode, encoding="utf-8"))
            except OSError:
                pass


def cli_main(argv: Sequence[str] | None = None) -> int:
    """Run the full SOCLens CLI using ``argv`` (or ``sys.argv[1:]``)."""
    multiprocessing.freeze_support()
    _attach_parent_console_for_cli()
    ensure_stdio_streams()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    cleaned = filter_macos_psn_args(raw_argv)
    orig_argv = list(sys.argv)
    try:
        sys.argv = [orig_argv[0] if orig_argv else "soclens", *cleaned]
        from soclens.cli import main as soclens_cli_main

        soclens_cli_main()
        return 0
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else (0 if code is None else 1)
    finally:
        sys.argv = orig_argv


def desktop_main(argv: Sequence[str] | None = None) -> int:
    """Entrypoint for compiled SOCLens desktop executables across Windows, Linux, and macOS."""
    multiprocessing.freeze_support()

    invoked_stem = Path(sys.argv[0]).stem.lower() if sys.argv and sys.argv[0] else ""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    cleaned = filter_macos_psn_args(raw_argv)

    # Lowercase CLI alias (`soclens` symlink or `soclens-cli.exe`) always acts as standard CLI.
    if os.environ.get("SOCLENS_CLI_MODE") == "1" or (
        invoked_stem in ("soclens-cli", "soclens") and Path(sys.argv[0]).name != "SOCLens"
    ):
        return cli_main(cleaned)

    if not should_launch_desktop_web(cleaned):
        return cli_main(cleaned)

    parser = _build_desktop_parser()
    args, unknown = parser.parse_known_args(cleaned)
    if unknown:
        return cli_main(cleaned)

    log_path: Path | None = None
    prev_insecure_env = os.environ.get("SOCLENS_INSECURE_SSL")
    prev_ca_bundle_env = os.environ.get("RF_CA_BUNDLE")
    applied_insecure_env = False
    applied_ca_bundle_env = False
    try:
        from soclens.core_config.config import (
            ConfigurationError,
            configure_logging,
            ensure_utf8_console,
            get_database_config,
            suppress_insecure_ssl_warnings,
        )
        from soclens.core_config.crypto import SettingsLockedError
        from soclens.core_config.settings import is_settings_locked, unlock_settings
        from soclens.web import run_web_server
        from soclens.web.launcher import try_reopen_existing_desktop_session

        if args.insecure and args.ca_bundle:
            raise ConfigurationError("Cannot specify both --insecure and --ca-bundle.")

        if args.timezone:
            from soclens.platform.timezone import set_active_timezone

            set_active_timezone(args.timezone)

        workspace_dir = get_desktop_workspace_dir(args.workspace)
        workspace_dir.mkdir(parents=True, exist_ok=True)
        log_path = workspace_dir / "logs" / "desktop_app.log"
        ensure_stdio_streams(log_path=log_path)
        ensure_utf8_console()
        configure_logging(enable_console=True, log_file=log_path, workspace_dir=workspace_dir)

        if args.insecure:
            os.environ["SOCLENS_INSECURE_SSL"] = "1"
            applied_insecure_env = True
            suppress_insecure_ssl_warnings()
        elif args.ca_bundle and str(args.ca_bundle).strip():
            os.environ["RF_CA_BUNDLE"] = str(args.ca_bundle).strip()
            applied_ca_bundle_env = True

        if is_settings_locked():
            try:
                unlock_settings()
            except SettingsLockedError:
                pass

        if not args.no_secret_store:
            try:
                from soclens.cli import _maybe_hydrate_startup_secrets

                _maybe_hydrate_startup_secrets(args)
            except Exception as exc:
                logger.warning("Startup secret hydration skipped: %s", exc)

        desktop_url_stdout = bool(args.desktop_url_stdout)
        open_browser = (not bool(args.no_browser)) and not desktop_url_stdout
        desktop_session_file = (workspace_dir / ".soclens_cache" / "desktop_session.json").resolve()
        if (open_browser or desktop_url_stdout) and try_reopen_existing_desktop_session(desktop_session_file):
            if desktop_url_stdout:
                print(json.dumps({"reopened": True}), flush=True)
            return 0

        if args.admin is None:
            try:
                db_cfg = get_database_config(workspace_dir=workspace_dir)
                auto_admin = db_cfg.backend == "sqlite"
            except Exception:
                auto_admin = False
        else:
            auto_admin = bool(args.admin)

        ready_callback = (
            (lambda port, url, _rt: print(json.dumps({"url": url, "port": port}), flush=True))
            if desktop_url_stdout
            else None
        )
        run_web_server(
            port=int(args.port),
            open_browser=open_browser,
            admin=auto_admin,
            headless_backend=True if args.headless_backend else None,
            workspace_dir=workspace_dir,
            dry_run=bool(args.dry_run),
            on_ready=ready_callback,
            desktop_session_file=desktop_session_file,
            auto_exit_on_idle=open_browser,
        )
        return 0
    except Exception as exc:
        logger.exception("SOCLens desktop launch failed (v%s)", __version__)
        _notify_fatal_error(
            f"SOCLens v{__version__} Failed to Launch",
            str(exc) or type(exc).__name__,
            log_path=log_path,
        )
        return 1
    finally:
        if applied_insecure_env:
            if prev_insecure_env is None:
                os.environ.pop("SOCLENS_INSECURE_SSL", None)
            else:
                os.environ["SOCLENS_INSECURE_SSL"] = prev_insecure_env
        if applied_ca_bundle_env:
            if prev_ca_bundle_env is None:
                os.environ.pop("RF_CA_BUNDLE", None)
            else:
                os.environ["RF_CA_BUNDLE"] = prev_ca_bundle_env


if __name__ == "__main__":
    raise SystemExit(desktop_main())
