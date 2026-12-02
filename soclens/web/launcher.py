"""Frameless Edge/Chrome --app launcher and pure-Python Uvicorn localhost runner."""

from __future__ import annotations

import contextlib
import ctypes
import json
import logging
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import uvicorn
import uvicorn.lifespan.on as _uvicorn_lifespan_on  # noqa: F401
import uvicorn.loops.asyncio as _uvicorn_loops_asyncio  # noqa: F401
import uvicorn.protocols.http.h11_impl as _uvicorn_h11_impl  # noqa: F401

from soclens import __version__
from soclens.core_config.config import get_clean_subprocess_env
from soclens.web.app import create_app
from soclens.web.state import WebRuntimeState

logger = logging.getLogger("soclens.web.launcher")
_FROZEN_ENV_LOCK = threading.Lock()
_FROZEN_LIB_ENV_VARS: tuple[str, ...] = (
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
)

EDGE_EXECUTABLES: tuple[str, ...] = (
    "msedge.exe",
    "msedge",
    "microsoft-edge",
    "microsoft-edge-stable",
)

CHROME_EXECUTABLES: tuple[str, ...] = (
    "chrome.exe",
    "google-chrome",
    "chrome",
    "chromium",
    "chromium-browser",
)


def _find_edge_executable() -> str | None:
    for name in EDGE_EXECUTABLES:
        found = shutil.which(name)
        if found:
            return found

    if sys.platform == "darwin":
        mac_roots = (Path("/Applications"), Path.home() / "Applications")
        for root in mac_roots:
            candidate = root / "Microsoft Edge.app" / "Contents" / "MacOS" / "Microsoft Edge"
            if candidate.is_file():
                return str(candidate)

    env_roots = (
        os.environ.get("ProgramFiles(x86)"),
        os.environ.get("ProgramFiles"),
        os.environ.get("LocalAppData"),
    )
    for env_root in env_roots:
        if not env_root:
            continue
        candidate = Path(env_root) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
        if candidate.is_file():
            return str(candidate)
    return None


def _find_chrome_executable() -> str | None:
    for name in CHROME_EXECUTABLES:
        found = shutil.which(name)
        if found:
            return found

    if sys.platform == "darwin":
        mac_roots = (Path("/Applications"), Path.home() / "Applications")
        mac_apps = (
            ("Google Chrome.app", "Google Chrome"),
            ("Chromium.app", "Chromium"),
        )
        for root in mac_roots:
            for app_dir, bin_name in mac_apps:
                candidate = root / app_dir / "Contents" / "MacOS" / bin_name
                if candidate.is_file():
                    return str(candidate)

    env_roots = (
        os.environ.get("ProgramFiles"),
        os.environ.get("ProgramFiles(x86)"),
        os.environ.get("LocalAppData"),
    )
    for env_root in env_roots:
        if not env_root:
            continue
        candidate = Path(env_root) / "Google" / "Chrome" / "Application" / "chrome.exe"
        if candidate.is_file():
            return str(candidate)
    return None


@contextlib.contextmanager
def _restored_frozen_library_env() -> Iterator[None]:
    """Temporarily restore library path env vars when stdlib ``webbrowser`` runs from a frozen app."""
    if not getattr(sys, "frozen", False):
        yield
        return

    with _FROZEN_ENV_LOCK:
        saved: dict[str, str | None] = {var: os.environ.get(var) for var in _FROZEN_LIB_ENV_VARS}
        clean_env = get_clean_subprocess_env(os.environ)
        for var in _FROZEN_LIB_ENV_VARS:
            if var in clean_env:
                os.environ[var] = clean_env[var]
            else:
                os.environ.pop(var, None)
        try:
            yield
        finally:
            for var, orig in saved.items():
                if orig is None:
                    os.environ.pop(var, None)
                else:
                    os.environ[var] = orig


_LAST_NATIVE_WEBVIEW_LOCK = threading.Lock()
_LAST_NATIVE_WEBVIEW_PROC: list[Any] = [None]


def _find_native_webview_executable() -> str | None:
    """Locate bundled native desktop webview helper binary when running a compiled app."""
    override = (os.environ.get("SOCLENS_WEBVIEW_BIN") or "").strip()
    if override:
        override_path = Path(override).expanduser()
        if override_path.is_file():
            return str(override_path)

    exe_dir = Path(sys.executable).resolve().parent
    search_dirs = [exe_dir, exe_dir / "_internal"]
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        search_dirs.append(Path(meipass))
    bin_name = "soclens-webview.exe" if (os.name == "nt" or sys.platform == "win32") else "soclens-webview"
    for base_dir in search_dirs:
        candidate = base_dir / bin_name
        if candidate.is_file():
            return str(candidate)
    return None


def _find_native_app_icon() -> str | None:
    """Locate bundled ``soclens.png`` icon alongside compiled desktop binaries."""
    exe_dir = Path(sys.executable).resolve().parent
    search_dirs = [exe_dir, exe_dir / "_internal"]
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        search_dirs.append(Path(meipass))
    for base_dir in search_dirs:
        candidate = base_dir / "soclens.png"
        if candidate.is_file():
            return str(candidate)
    return None


def _claim_active_native_webview() -> Any | None:
    """Return and clear the most recently spawned native webview process handle."""
    with _LAST_NATIVE_WEBVIEW_LOCK:
        proc = _LAST_NATIVE_WEBVIEW_PROC[0]
        _LAST_NATIVE_WEBVIEW_PROC[0] = None
        return proc


def _poll_process_started_cleanly(proc: Any, label: str, *, wait_seconds: float) -> bool:
    """Return False only if ``proc`` exposes ``poll()`` and exits non-zero during startup."""
    poll_fn = getattr(proc, "poll", None)
    if not callable(poll_fn):
        return True
    deadline = time.monotonic() + wait_seconds
    while True:
        rc = poll_fn()
        if rc is not None:
            if isinstance(rc, int) and not isinstance(rc, bool) and rc != 0:
                logger.warning("%s exited prematurely with code %s", label, rc)
                return False
            return True
        if time.monotonic() >= deadline:
            break
        time.sleep(0.05)
    return True


def _spawn_native_webview(url: str) -> Any | None:
    """Launch ``soclens-webview`` (GTK3/WebKitGTK) passing ``url`` over stdin."""
    webview_exe = _find_native_webview_executable()
    if not webview_exe:
        return None

    cmd = [webview_exe, "--title", "SOCLens"]
    icon_path = _find_native_app_icon()
    if icon_path:
        cmd.extend(["--icon", icon_path])

    try:
        proc = subprocess.Popen(
            cmd,
            env=get_clean_subprocess_env(),
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        logger.warning("Failed to launch native webview %s: %s", webview_exe, exc)
        return None

    try:
        if proc.stdin is not None:
            proc.stdin.write(f"{url}\n".encode())
            proc.stdin.flush()
            proc.stdin.close()
    except OSError as exc:
        logger.warning("Failed to deliver URL to native webview %s: %s", webview_exe, exc)

    if not _poll_process_started_cleanly(proc, webview_exe, wait_seconds=0.35):
        return None

    poll_fn = getattr(proc, "poll", None)
    if callable(poll_fn) and poll_fn() is not None:
        return None
    return proc


def _spawn_browser_process(cmd: list[str]) -> bool:
    """Spawn a detached host browser/opener without inheriting PyInstaller library overrides."""
    try:
        proc = subprocess.Popen(
            cmd,
            env=get_clean_subprocess_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        logger.warning("Failed to launch browser %s: %s", cmd[0], exc)
        return False

    return _poll_process_started_cleanly(proc, cmd[0], wait_seconds=0.25)


def launch_app_window(url: str) -> bool:
    """Launch ``url`` in a native OS WebView when available, or isolated Edge/Chrome/browser."""
    native_proc = _spawn_native_webview(url)
    if native_proc is not None:
        with _LAST_NATIVE_WEBVIEW_LOCK:
            _LAST_NATIVE_WEBVIEW_PROC[0] = native_proc
        return True

    app_flags = ("--class=SOCLens", "--no-first-run", "--no-default-browser-check")
    edge_exe = _find_edge_executable()
    if edge_exe and _spawn_browser_process([edge_exe, f"--app={url}", *app_flags]):
        return True

    chrome_exe = _find_chrome_executable()
    if chrome_exe and _spawn_browser_process([chrome_exe, f"--app={url}", *app_flags]):
        return True

    if getattr(sys, "frozen", False):
        if sys.platform.startswith("linux"):
            xdg_open = shutil.which("xdg-open")
            if xdg_open and _spawn_browser_process([xdg_open, url]):
                return True
        elif sys.platform == "darwin":
            open_bin = Path("/usr/bin/open")
            open_exe = str(open_bin) if open_bin.is_file() else shutil.which("open")
            if open_exe and _spawn_browser_process([open_exe, url]):
                return True

    with _restored_frozen_library_env():
        opened = bool(webbrowser.open(url))
    if opened:
        logger.info("Opened SOCLens Web UI in default browser.")
    else:
        logger.warning(
            "Could not automatically launch a browser window (headless session or no runnable browser found)."
        )
    return opened


def _validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError(f"Port must be an integer between 0 and 65535 (got {port!r}).")
    if port < 0 or port > 65535:
        raise ValueError(f"Port must be between 0 and 65535 (got {port}).")
    return port


def _validate_loopback_host(host: str) -> str:
    clean = (host or "127.0.0.1").strip()
    if clean == "127.0.0.1":
        return "127.0.0.1"
    if clean == "localhost":
        return "localhost"
    raise ValueError(f"Refusing to bind non-loopback host {clean!r}; only 127.0.0.1 is allowed.")


def _desktop_reopen_event_name(pid: int) -> str:
    return f"Local\\SOCLensReopen_{pid}"


def _is_pid_running(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt" or sys.platform == "win32":
        try:
            windll = getattr(ctypes, "windll", None)
            if windll is None or not hasattr(windll, "kernel32"):
                return False
            # PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            handle = windll.kernel32.OpenProcess(0x1000, False, int(pid))
            if not handle:
                return False
            try:
                exit_code = ctypes.c_ulong(0)
                ok = windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
                # STILL_ACTIVE = 259
                return bool(ok and exit_code.value == 259)
            finally:
                windll.kernel32.CloseHandle(handle)
        except Exception:
            return False

    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _is_local_port_open(port: int, host: str = "127.0.0.1") -> bool:
    if port <= 0 or port > 65535:
        return False
    safe_host = _validate_loopback_host(host)
    try:
        with socket.create_connection((safe_host, port), timeout=0.5):
            return True
    except OSError:
        return False


def _write_desktop_session(session_file: Path, *, port: int) -> None:
    session_file.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(
        {
            "pid": os.getpid(),
            "port": int(port),
            "started_at": time.time(),
        }
    )
    tmp_path = session_file.with_suffix(".tmp")
    tmp_path.write_text(payload, encoding="utf-8")
    if os.name != "nt":
        with contextlib.suppress(OSError):
            tmp_path.chmod(0o600)
    tmp_path.replace(session_file)
    if os.name != "nt":
        with contextlib.suppress(OSError):
            session_file.chmod(0o600)


def _remove_desktop_session(session_file: Path) -> None:
    try:
        if not session_file.is_file():
            return
        raw = json.loads(session_file.read_text(encoding="utf-8"))
        if isinstance(raw, dict) and int(raw.get("pid") or 0) == os.getpid():
            session_file.unlink(missing_ok=True)
    except Exception:
        with contextlib.suppress(OSError):
            session_file.unlink(missing_ok=True)


def try_reopen_existing_desktop_session(session_file: Path, *, host: str = "127.0.0.1") -> bool:
    """Signal an already-running local desktop instance to re-open its UI window.

    Never reads or writes authentication tokens to disk; signaling wakes the
    existing process via ``SIGUSR1`` (POSIX) or a session-local Win32 Event.
    """
    if not session_file.is_file():
        return False
    try:
        data = json.loads(session_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict):
        return False

    try:
        pid = int(data.get("pid") or 0)
        port = int(data.get("port") or 0)
    except (TypeError, ValueError):
        return False

    if pid <= 0 or pid == os.getpid() or not _is_pid_running(pid) or not _is_local_port_open(port, host):
        with contextlib.suppress(OSError):
            session_file.unlink(missing_ok=True)
        return False

    if os.name == "nt" or sys.platform == "win32":
        try:
            windll = getattr(ctypes, "windll", None)
            if windll is None or not hasattr(windll, "kernel32"):
                return False
            # EVENT_MODIFY_STATE = 0x0002
            handle = windll.kernel32.OpenEventW(0x0002, False, _desktop_reopen_event_name(pid))
            if not handle:
                return False
            try:
                return bool(windll.kernel32.SetEvent(handle))
            finally:
                windll.kernel32.CloseHandle(handle)
        except Exception:
            return False

    usr1 = getattr(signal, "SIGUSR1", None)
    if usr1 is None:
        return False
    try:
        os.kill(pid, usr1)
        return True
    except OSError:
        return False


def run_web_server(
    *,
    port: int = 0,
    open_browser: bool = True,
    admin: bool = False,
    headless_backend: bool | None = None,
    workspace_dir: Path | str | None = None,
    bootstrap_token: str | None = None,
    dry_run: bool = False,
    session_state: Any = None,
    host: str = "127.0.0.1",
    on_ready: Any = None,
    desktop_session_file: Path | None = None,
    auto_exit_on_idle: bool = False,
    idle_shutdown_seconds: float = 20.0,
) -> int:
    """Run the standalone SOCLens Web ASGI server on loopback until Ctrl+C or shutdown."""
    validated_port = _validate_port(port)
    validated_host = _validate_loopback_host(host)
    token = (bootstrap_token or "").strip() or secrets.token_urlsafe(32)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((validated_host, validated_port))
        sock.listen(128)
        sock.setblocking(False)
        actual_port = int(sock.getsockname()[1])
    except Exception:
        sock.close()
        raise

    logger.info(
        "Starting SOCLens Web UI v%s on http://%s:%d (admin=%s, headless=%s)...",
        __version__,
        validated_host,
        actual_port,
        bool(admin),
        bool(headless_backend),
    )

    app = create_app(
        workspace_dir=workspace_dir,
        admin_enabled=admin,
        headless_backend=headless_backend,
        bootstrap_token=token,
        session_state=session_state,
        dry_run=dry_run,
        bound_port=actual_port,
    )
    runtime: WebRuntimeState = app.state.runtime

    config = uvicorn.Config(
        app,
        host=validated_host,
        port=actual_port,
        ws="none",
        loop="asyncio",
        http="h11",
        lifespan="on",
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(config)
    runtime.server_ref = server

    base_url = f"http://{validated_host}:{actual_port}"
    launch_url = f"{base_url}/#token={token}"
    stop_watchers = threading.Event()
    reopen_event = threading.Event()
    active_native_proc: list[Any] = [None]
    prev_sigusr1: Any = None
    installed_sigusr1 = False
    win_event_handle: Any = None

    if desktop_session_file is not None:
        if os.name == "nt" or sys.platform == "win32":
            with contextlib.suppress(Exception):
                windll = getattr(ctypes, "windll", None)
                if windll is not None and hasattr(windll, "kernel32"):
                    win_event_handle = windll.kernel32.CreateEventW(
                        None,
                        False,
                        False,
                        _desktop_reopen_event_name(os.getpid()),
                    )
        else:
            usr1 = getattr(signal, "SIGUSR1", None)
            if usr1 is not None and threading.current_thread() is threading.main_thread():
                with contextlib.suppress(Exception):
                    prev_sigusr1 = signal.getsignal(usr1)

                    def _on_reopen_signal(_signum: int, _frame: Any) -> None:
                        reopen_event.set()

                    signal.signal(usr1, _on_reopen_signal)
                    installed_sigusr1 = True

    def _post_start_notifier() -> None:
        warn_deadline = time.monotonic() + 10.0
        warned = False
        hard_deadline = time.monotonic() + 60.0
        while not server.started and not server.should_exit and time.monotonic() < hard_deadline:
            if not warned and time.monotonic() >= warn_deadline:
                warned = True
                logger.warning("SOCLens Web UI is still starting up (waiting for server ready)...")
            time.sleep(0.01)
        if server.should_exit or not server.started:
            return
        logger.info("SOCLens Web UI is listening at %s (Ctrl+C to stop).", base_url)
        if desktop_session_file is not None:
            with contextlib.suppress(OSError):
                _write_desktop_session(desktop_session_file, port=actual_port)
        if callable(on_ready):
            try:
                on_ready(actual_port, launch_url, runtime)
            except Exception:
                pass
        launched = launch_app_window(launch_url) if open_browser else False
        if launched:
            claimed = _claim_active_native_webview()
            if claimed is not None:
                active_native_proc[0] = claimed
        if (not open_browser or not launched) and sys.stderr is not None:
            with contextlib.suppress(OSError):
                sys.stderr.write(f"Open SOCLens Web UI in your browser: {launch_url}\n")
                sys.stderr.flush()

    def _desktop_lifecycle_loop() -> None:
        poll_interval = max(0.05, min(0.5, float(idle_shutdown_seconds) / 4.0))

        while not stop_watchers.is_set() and not runtime.shutdown_event.is_set() and not server.should_exit:
            if win_event_handle:
                with contextlib.suppress(Exception):
                    windll = getattr(ctypes, "windll", None)
                    if windll is not None and hasattr(windll, "kernel32"):
                        # WAIT_OBJECT_0 = 0
                        wait_ms = int(poll_interval * 1000)
                        if windll.kernel32.WaitForSingleObject(win_event_handle, wait_ms) == 0:
                            reopen_event.set()
            else:
                stop_watchers.wait(timeout=poll_interval)

            if stop_watchers.is_set() or runtime.shutdown_event.is_set() or server.should_exit:
                break

            native_proc = active_native_proc[0]
            if native_proc is not None:
                poll_fn = getattr(native_proc, "poll", None)
                if callable(poll_fn) and poll_fn() is not None:
                    logger.info("Native desktop window closed; stopping local server.")
                    runtime.request_shutdown()
                    break

            if reopen_event.is_set():
                reopen_event.clear()
                usr1 = getattr(signal, "SIGUSR1", None)
                if (
                    native_proc is not None
                    and usr1 is not None
                    and callable(getattr(native_proc, "poll", None))
                    and native_proc.poll() is None
                ):
                    with contextlib.suppress(OSError):
                        os.kill(native_proc.pid, usr1)
                else:
                    with contextlib.suppress(Exception):
                        if launch_app_window(launch_url):
                            claimed = _claim_active_native_webview()
                            if claimed is not None:
                                active_native_proc[0] = claimed

            if auto_exit_on_idle:
                idle_elapsed = runtime.sse_bus.idle_since_last_disconnect()
                if idle_elapsed is not None and idle_elapsed >= float(idle_shutdown_seconds):
                    runtime.request_shutdown()
                    break

    if open_browser or callable(on_ready) or desktop_session_file is not None:
        notifier = threading.Thread(
            target=_post_start_notifier,
            name="soclens-web-launcher",
            daemon=True,
        )
        notifier.start()

    if desktop_session_file is not None or auto_exit_on_idle:
        lifecycle = threading.Thread(
            target=_desktop_lifecycle_loop,
            name="soclens-desktop-lifecycle",
            daemon=True,
        )
        lifecycle.start()

    try:
        server.run(sockets=[sock])
    except KeyboardInterrupt:
        logger.info("Shutdown requested (Ctrl+C); stopping SOCLens Web UI...")
        runtime.request_shutdown()
    finally:
        stop_watchers.set()
        native_proc = active_native_proc[0]
        if native_proc is not None and callable(getattr(native_proc, "poll", None)):
            if native_proc.poll() is None:
                with contextlib.suppress(OSError):
                    native_proc.terminate()
        if desktop_session_file is not None:
            _remove_desktop_session(desktop_session_file)
        if installed_sigusr1:
            usr1 = getattr(signal, "SIGUSR1", None)
            if usr1 is not None and threading.current_thread() is threading.main_thread():
                with contextlib.suppress(Exception):
                    signal.signal(usr1, prev_sigusr1)
        if win_event_handle:
            with contextlib.suppress(Exception):
                windll = getattr(ctypes, "windll", None)
                if windll is not None and hasattr(windll, "kernel32"):
                    windll.kernel32.CloseHandle(win_event_handle)
        try:
            sock.close()
        except OSError:
            pass
        runtime.cleanup()
        logger.info("SOCLens Web UI stopped.")

    return actual_port
