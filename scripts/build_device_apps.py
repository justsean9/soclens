#!/usr/bin/env python3
"""Build and verify compiled standalone desktop/CLI app archives for SOCLens."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import platform
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

APP_TARGETS: dict[str, dict[str, str]] = {
    "win_amd64": {
        "description": "Windows x64 Portable App (ZIP with SOCLens.exe)",
        "archive_ext": ".zip",
    },
    "linux_x86_64": {
        "description": "Linux x64 Portable App (Single Executable Binary)",
        "archive_ext": "",
    },
    "macosx_arm64": {
        "description": "macOS Apple Silicon Portable App (`SOCLens.app` `.dmg`)",
        "archive_ext": ".dmg",
    },
}

FORBIDDEN_ARCHIVE_FILENAMES: frozenset[str] = frozenset(
    {
        "apikey.key",
        ".settings.key",
        ".soclens_settings.key",
        "settings.json",
        ".soclens_settings.json",
        ".soclens_tui_settings.json",
        ".env",
        "brands.csv",
        "watchlist.csv",
    }
)

FORBIDDEN_ARCHIVE_SUFFIXES: tuple[str, ...] = (
    ".key",
    ".db",
    ".db-wal",
    ".db-shm",
    ".sqlite",
    ".sqlite3",
    ".log",
)

_EXTERNAL_URL_RE = re.compile(r"(?:https?|wss?)://[^\s\"'<>]+", re.IGNORECASE)


def _load_app_icons_module() -> Any:
    icons_path = Path(__file__).resolve().parent / "app_icons.py"
    spec = importlib.util.spec_from_file_location("soclens_app_icons", icons_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load icon helper from {icons_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def read_package_version(repo_root: Path) -> str:
    """Read ``[project].version`` from ``pyproject.toml``."""
    pyproject = repo_root / "pyproject.toml"
    if not pyproject.is_file():
        raise FileNotFoundError(f"pyproject.toml not found at {pyproject}")
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    ver = str(data.get("project", {}).get("version") or "").strip()
    if not ver:
        raise ValueError(f"Missing [project].version in {pyproject}")
    return ver


def detect_host_target() -> str:
    """Detect the canonical SOCLens device target matching the current host."""
    mach = platform.machine().lower().strip()
    if sys.platform == "win32":
        if mach in ("amd64", "x86_64", "x64"):
            return "win_amd64"
        raise RuntimeError(f"Unsupported Windows architecture for compiled app: {mach!r}")
    if sys.platform.startswith("linux"):
        if mach in ("x86_64", "amd64"):
            return "linux_x86_64"
        raise RuntimeError(f"Unsupported Linux architecture for compiled app: {mach!r}")
    if sys.platform == "darwin":
        if mach in ("arm64", "aarch64"):
            return "macosx_arm64"
        raise RuntimeError(f"Unsupported macOS architecture for compiled app: {mach!r}")
    raise RuntimeError(f"Unsupported host platform for compiled app: {sys.platform!r} ({mach!r})")


def app_archive_filename(
    version: str,
    target_platform: str,
    *,
    macos_format: str = "dmg",
) -> str:
    """Return canonical compiled app archive filename for ``version`` and ``target_platform``."""
    clean_ver = version.lstrip("v").strip()
    if target_platform not in APP_TARGETS:
        raise ValueError(
            f"Unsupported compiled app target {target_platform!r}; expected one of {sorted(APP_TARGETS)}"
        )
    if target_platform == "macosx_arm64":
        fmt = macos_format.lower().strip()
        if fmt not in ("dmg", "zip"):
            raise ValueError(f"Unsupported macOS archive format {macos_format!r} (use 'dmg' or 'zip')")
        ext = f".{fmt}"
    else:
        ext = APP_TARGETS[target_platform]["archive_ext"]
    return f"soclens-v{clean_ver}-app-{target_platform}{ext}"


def sha256_file(path: Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest for ``path``."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_pyinstaller_python(python_exe: str | None = None) -> str:
    candidates: list[str] = []
    if python_exe and python_exe.strip():
        candidates.append(python_exe.strip())
    else:
        candidates.append(sys.executable)

    for cand in candidates:
        res = subprocess.run(
            [cand, "-c", "import PyInstaller, soclens; print(PyInstaller.__version__)"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0:
            return cand

    raise RuntimeError(
        "PyInstaller and soclens must be installed in the build Python environment "
        "(e.g. `pip install -e '.[packaging]'` or `uv sync --extra packaging`)."
    )


def _format_desktop_readme(*, version: str, target_platform: str) -> str:
    tag = f"v{version}"
    win_name = app_archive_filename(version, "win_amd64")
    linux_name = app_archive_filename(version, "linux_x86_64")
    if target_platform == "win_amd64":
        return (
            f"SOCLens {tag} — Windows x64 Portable App\n"
            "=========================================\n\n"
            "Zero Python installation required. Extract the portable folder and run.\n\n"
            "Extract & Launch Desktop Web UI:\n"
            f"  Expand-Archive .\\{win_name} -DestinationPath .\\soclens-app\n"
            "  Double-click .\\soclens-app\\SOCLens\\SOCLens.exe (or run .\\SOCLens\\SOCLens.exe)\n"
            "  (Default workspace: %LOCALAPPDATA%\\soclens\\workspace)\n\n"
            "Run CLI Commands (PowerShell / CMD):\n"
            "  .\\SOCLens\\SOCLens.exe --help\n"
            "  .\\SOCLens\\SOCLens.exe web --admin\n"
            "  .\\SOCLens\\SOCLens.exe rf alerts --limit 20\n"
        )
    if target_platform == "linux_x86_64":
        return (
            f"SOCLens {tag} — Linux x64 Portable App\n"
            "=======================================\n\n"
            "Zero Python installation required. Single standalone executable.\n\n"
            "Launch Desktop Web UI:\n"
            f"  chmod +x {linux_name}\n"
            f"  ./{linux_name}\n"
            "  (Default workspace: ~/.local/share/soclens/workspace)\n\n"
            "Run CLI Commands:\n"
            f"  ./{linux_name} --help\n"
            f"  ./{linux_name} web --admin\n"
            f"  ./{linux_name} rf alerts --limit 20\n"
        )
    return (
        f"SOCLens {tag} — macOS Apple Silicon Standalone App\n"
        "===================================================\n\n"
        "Zero Python installation required.\n\n"
        "Install & Launch Desktop Web UI:\n"
        "  1. Drag SOCLens.app to Applications.\n"
        "  2. Double-click SOCLens.app.\n"
        "     (If Gatekeeper warns on first open: Right-click SOCLens.app -> Open,\n"
        "      or run: xattr -dr com.apple.quarantine /Applications/SOCLens.app)\n"
        "  (Default workspace: ~/Library/Application Support/soclens/workspace)\n\n"
        "Run CLI Commands from Terminal:\n"
        "  /Applications/SOCLens.app/Contents/Resources/bin/soclens --help\n"
        "  /Applications/SOCLens.app/Contents/MacOS/SOCLens rf alerts --limit 20\n"
    )


def _generate_spec_content(
    *,
    repo_root: Path,
    stage_dir: Path,
    target_platform: str,
    version: str,
    ico_path: Path,
    icns_path: Path,
    win_gui_ver_path: Path,
    win_cli_ver_path: Path | None = None,
    linux_webview_path: Path | None = None,
    windows_webview_path: Path | None = None,
    png_path: Path | None = None,
) -> str:
    desktop_entry = (stage_dir / "entry_desktop.py").as_posix()
    repo_posix = repo_root.as_posix()
    ico_posix = ico_path.as_posix()
    icns_posix = icns_path.as_posix()
    gui_ver_posix = win_gui_ver_path.as_posix()
    clean_ver = version.lstrip("v").strip()
    del win_cli_ver_path  # Kept optional for backwards signature compatibility

    extra_binaries_lines = ""
    extra_datas_lines = ""
    if target_platform == "linux_x86_64":
        if linux_webview_path is not None:
            extra_binaries_lines += f"binaries.append(({linux_webview_path.as_posix()!r}, '.'))\n"
        if png_path is not None:
            extra_datas_lines += f"datas.append(({png_path.as_posix()!r}, '.'))\n"
    elif target_platform == "win_amd64":
        if windows_webview_path is not None:
            extra_binaries_lines += f"binaries.append(({windows_webview_path.as_posix()!r}, '.'))\n"
        if png_path is not None:
            extra_datas_lines += f"datas.append(({png_path.as_posix()!r}, '.'))\n"

    common_preamble = f"""# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import (
    collect_all,
    collect_data_files,
    collect_submodules,
    copy_metadata,
)

datas = [
    ({(repo_posix + '/LICENSE')!r}, '.'),
    ({(repo_posix + '/NOTICE')!r}, '.'),
    ({(repo_posix + '/docs')!r}, 'docs'),
    ({(repo_posix + '/soclens/web/static')!r}, 'soclens/web/static'),
]
binaries = []
hiddenimports = [
    'soclens',
    'soclens.app_entry',
    'soclens.cli',
    'soclens.web',
    'soclens.web.app',
    'soclens.web.launcher',
    'soclens.web.state',
    'soclens.web.security',
    'soclens.web.sse',
    'soclens.web.ui_audit',
    'soclens.web.api_admin',
    'soclens.web.api_ai',
    'soclens.web.api_settings',
    'soclens.web.api_workbenches',
    'uvicorn.logging',
    'uvicorn.loops.auto',
    'uvicorn.loops.asyncio',
    'uvicorn.protocols.http.auto',
    'uvicorn.protocols.http.h11_impl',
    'uvicorn.protocols.websockets.auto',
    'uvicorn.lifespan.on',
    'anyio._backends._asyncio',
    'sqlalchemy.dialects.sqlite',
    'sqlalchemy.dialects.postgresql',
    'sqlalchemy.dialects.postgresql.psycopg',
    'sqlalchemy.dialects.mysql',
    'sqlalchemy.dialects.mysql.pymysql',
    'sqlalchemy.sql.default_comparator',
    'psycopg',
    'psycopg_binary',
    'psycopg_pool',
    'alembic',
    'fastapi',
    'pymysql',
    'yaml',
    '_yaml',
    're2',
    're2._re2',
    'jq',
    'cffi',
    '_cffi_backend',
    'zoneinfo',
]

hiddenimports += collect_submodules('soclens')

for pkg in ('sigma', 'cryptography', 're2', 'jq'):
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hiddenimports += h

for data_pkg in ('tzdata', 'certifi'):
    datas += collect_data_files(data_pkg)

for sub_pkg in (
    'cffi',
    'sqlalchemy',
    'psycopg',
    'psycopg_binary',
    'psycopg_pool',
    'alembic',
    'pymysql',
    'uvicorn',
    'fastapi',
    'anyio',
    'httpx',
    'httpcore',
    'diskcache',
    'dateutil',
):
    hiddenimports += collect_submodules(sub_pkg)

for meta_pkg in ('soclens', 'pysigma', 'pysigma-backend-splunk', 'sqlalchemy', 'httpx'):
    datas += copy_metadata(meta_pkg)

excludes = ['pytest', '_pytest', 'mypy', 'ruff', 'tkinter', '_tkinter']
{extra_binaries_lines}{extra_datas_lines}"""

    if target_platform == "win_amd64":
        return (
            common_preamble
            + f"""
a = Analysis(
    [{desktop_entry!r}],
    pathex=[{repo_posix!r}],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={{}},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='SOCLens',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    icon={ico_posix!r},
    version={gui_ver_posix!r},
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name='SOCLens',
)
"""
        )

    if target_platform == "macosx_arm64":
        return (
            common_preamble
            + f"""
a = Analysis(
    [{desktop_entry!r}],
    pathex=[{repo_posix!r}],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={{}},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='SOCLens',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    target_arch='arm64',
    icon={icns_posix!r},
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name='SOCLens',
)
app = BUNDLE(
    coll,
    name='SOCLens.app',
    icon={icns_posix!r},
    bundle_identifier='com.justsean9.soclens',
    version={clean_ver!r},
    info_plist={{
        'CFBundleName': 'SOCLens',
        'CFBundleDisplayName': 'SOCLens',
        'CFBundleShortVersionString': {clean_ver!r},
        'CFBundleVersion': {clean_ver!r},
        'LSMinimumSystemVersion': '13.0',
        'NSHighResolutionCapable': True,
        'NSAppTransportSecurity': {{'NSAllowsLocalNetworking': True}},
    }},
)
"""
        )

    # Linux x86_64
    return (
        common_preamble
        + f"""
a = Analysis(
    [{desktop_entry!r}],
    pathex=[{repo_posix!r}],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={{}},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='SOCLens',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
)
"""
    )


def _compile_windows_webview(repo_root: Path, output_exe: Path) -> Path | None:
    """Compile the native Windows app-window helper via built-in .NET Framework csc.exe."""
    src = repo_root / "scripts" / "native" / "windows_webview.cs"
    if not src.is_file():
        return None
    windir = Path(os.environ.get("SystemRoot") or r"C:\Windows")
    candidates = [
        windir / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe",
        windir / "Microsoft.NET" / "Framework" / "v4.0.30319" / "csc.exe",
    ]
    csc_bin: str | None = None
    for cand in candidates:
        if cand.is_file():
            csc_bin = str(cand)
            break
    if csc_bin is None:
        csc_bin = shutil.which("csc.exe") or shutil.which("csc")
    if not csc_bin:
        return None
    output_exe.parent.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        [
            csc_bin,
            "/nologo",
            "/optimize+",
            "/target:winexe",
            f"/out:{output_exe}",
            str(src),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()
        raise RuntimeError(f"Failed to compile Windows native webview helper: {detail}")
    return output_exe


def _compile_linux_webview(repo_root: Path, output_bin: Path) -> Path:
    """Compile the native Linux GTK3/WebKitGTK dlopen window launcher."""
    src = repo_root / "scripts" / "native" / "linux_webview.c"
    if not src.is_file():
        raise FileNotFoundError(f"Missing Linux webview source: {src}")
    cc = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
    if not cc:
        raise RuntimeError("A C compiler (gcc or clang) is required to build soclens-webview.")

    output_bin.parent.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        [cc, "-O2", "-Wall", "-Wextra", str(src), "-o", str(output_bin), "-ldl"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()
        raise RuntimeError(f"Failed to compile Linux native webview helper: {detail}")
    output_bin.chmod(0o755)
    return output_bin


def _compile_macos_webview(repo_root: Path, output_bin: Path) -> Path:
    """Compile the native macOS Cocoa + WKWebView launcher."""
    src = repo_root / "scripts" / "native" / "macos_webview.swift"
    if not src.is_file():
        raise FileNotFoundError(f"Missing macOS webview source: {src}")

    swiftc = shutil.which("swiftc")
    cmd_prefix = [swiftc] if swiftc else ["xcrun", "swiftc"]
    arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x86_64"
    output_bin.parent.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        [
            *cmd_prefix,
            "-O",
            "-target",
            f"{arch}-apple-macos12.0",
            str(src),
            "-framework",
            "Cocoa",
            "-framework",
            "WebKit",
            "-o",
            str(output_bin),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()
        raise RuntimeError(f"Failed to compile macOS native webview launcher: {detail}")
    output_bin.chmod(0o755)
    return output_bin


def _package_macos_app(
    app_bundle: Path,
    archive_path: Path,
    *,
    repo_root: Path,
    readme_text: str,
    macos_format: str,
) -> None:
    archive_path.parent.mkdir(parents=True, exist_ok=True)

    macos_dir = app_bundle / "Contents" / "MacOS"
    main_bin = macos_dir / "SOCLens"
    backend_bin = macos_dir / "SOCLensBackend"
    if not main_bin.is_file():
        raise RuntimeError(f"Missing PyInstaller macOS binary at {main_bin}")
    if backend_bin.exists():
        backend_bin.unlink()
    main_bin.rename(backend_bin)
    backend_bin.chmod(0o755)
    _compile_macos_webview(repo_root, main_bin)

    # Provide a non-symlink CLI launcher wrapper inside Contents/Resources/bin/soclens
    # so ad-hoc codesign on Contents/MacOS remains strictly compliant, while resolving
    # symlinks when linked into /usr/local/bin or ~/.local/bin.
    cli_wrapper = app_bundle / "Contents" / "Resources" / "bin" / "soclens"
    cli_wrapper.parent.mkdir(parents=True, exist_ok=True)
    cli_wrapper.write_text(
        "#!/bin/sh\n"
        'SELF="$0"\n'
        'while [ -L "$SELF" ]; do\n'
        '  DIR="$(cd "$(dirname "$SELF")" && pwd)"\n'
        '  TARGET="$(readlink "$SELF")"\n'
        '  case "$TARGET" in\n'
        '    /*) SELF="$TARGET" ;;\n'
        '    *) SELF="$DIR/$TARGET" ;;\n'
        "  esac\n"
        "done\n"
        'APP_MACOS="$(cd "$(dirname "$SELF")/../../MacOS" && pwd)"\n'
        'export SOCLENS_CLI_MODE=1\n'
        'if [ "$#" -eq 0 ]; then\n'
        '  exec "${APP_MACOS}/SOCLensBackend" --help\n'
        "fi\n"
        'exec "${APP_MACOS}/SOCLensBackend" "$@"\n',
        encoding="utf-8",
    )
    cli_wrapper.chmod(0o755)

    for sub_bin in (backend_bin, main_bin):
        subprocess.run(
            ["codesign", "--force", "--sign", "-", str(sub_bin)],
            capture_output=True,
            text=True,
            check=False,
        )

    sign_res = subprocess.run(
        ["codesign", "--force", "--deep", "--sign", "-", str(app_bundle)],
        capture_output=True,
        text=True,
        check=False,
    )
    if sign_res.returncode != 0:
        detail = (sign_res.stderr or sign_res.stdout or "").strip()
        raise RuntimeError(f"macOS codesign failed: {detail}")

    verify_res = subprocess.run(
        ["codesign", "--verify", "--deep", "--strict", str(app_bundle)],
        capture_output=True,
        text=True,
        check=False,
    )
    if verify_res.returncode != 0:
        detail = (verify_res.stderr or verify_res.stdout or "").strip()
        raise RuntimeError(f"macOS codesign verification failed: {detail}")

    if macos_format == "zip":
        zip_res = subprocess.run(
            ["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(app_bundle), str(archive_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if zip_res.returncode != 0:
            detail = (zip_res.stderr or zip_res.stdout or "").strip()
            raise RuntimeError(f"macOS ditto zip failed: {detail}")
        return

    with tempfile.TemporaryDirectory() as dmg_tmp:
        dmg_stage = Path(dmg_tmp) / "dmg_root"
        dmg_stage.mkdir(parents=True, exist_ok=True)
        staged_app = dmg_stage / "SOCLens.app"
        shutil.copytree(app_bundle, staged_app, symlinks=True)
        (dmg_stage / "Applications").symlink_to("/Applications")
        (dmg_stage / "README.txt").write_text(readme_text, encoding="utf-8")

        dmg_res = subprocess.run(
            [
                "hdiutil",
                "create",
                "-volname",
                app_bundle.stem,
                "-srcfolder",
                str(dmg_stage),
                "-ov",
                "-format",
                "UDZO",
                str(archive_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if dmg_res.returncode != 0:
            detail = (dmg_res.stderr or dmg_res.stdout or "").strip()
            raise RuntimeError(f"hdiutil DMG creation failed: {detail}")


def _build_windows_zip(app_dir: Path, archive_path: Path, *, readme_text: str) -> None:
    """Package PyInstaller Windows ``--onedir`` output into a deterministic portable ZIP."""
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    fixed_dt = (2026, 1, 1, 0, 0, 0)
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        readme_info = zipfile.ZipInfo("README.txt", date_time=fixed_dt)
        readme_info.external_attr = 0o644 << 16
        zf.writestr(readme_info, readme_text.encode("utf-8"))

        for file_path in sorted(app_dir.rglob("*")):
            if not file_path.is_file() or file_path.is_symlink():
                continue
            rel = (Path("SOCLens") / file_path.relative_to(app_dir)).as_posix()
            info = zipfile.ZipInfo(rel, date_time=fixed_dt)
            mode = 0o755 if file_path.suffix.lower() in (".exe", ".dll", ".pyd") else 0o644
            info.external_attr = mode << 16
            zf.writestr(info, file_path.read_bytes())


def build_device_app(
    *,
    repo_root: Path,
    output_dir: Path | None = None,
    version: str | None = None,
    target_platform: str | None = None,
    python_exe: str | None = None,
    macos_format: str = "dmg",
) -> dict[str, Any]:
    """Compile the standalone native app for the active device and archive it."""
    resolved_root = repo_root.expanduser().resolve()
    clean_ver = (version or read_package_version(resolved_root)).lstrip("v").strip()
    host_target = detect_host_target()
    target = (target_platform or host_target).strip()
    if target not in APP_TARGETS:
        raise ValueError(f"Unsupported target platform {target!r}; expected {sorted(APP_TARGETS)}")
    if target != host_target:
        raise RuntimeError(
            f"Cannot build compiled app for '{target}' on host '{host_target}': "
            "native binaries must be compiled on the matching OS/architecture."
        )

    py_bin = _resolve_pyinstaller_python(python_exe)
    icons = _load_app_icons_module()

    dest_dir = (
        output_dir.expanduser().resolve()
        if output_dir is not None
        else (resolved_root / "bundles" / f"v{clean_ver}").resolve()
    )
    dest_dir.mkdir(parents=True, exist_ok=True)
    archive_name = app_archive_filename(clean_ver, target, macos_format=macos_format)
    archive_path = dest_dir / archive_name

    with tempfile.TemporaryDirectory() as tmp_str:
        stage_dir = Path(tmp_str)
        work_dir = stage_dir / "work"
        dist_dir = stage_dir / "dist"
        assets_dir = stage_dir / "assets"
        assets_dir.mkdir(parents=True, exist_ok=True)

        (stage_dir / "entry_desktop.py").write_text(
            "from soclens.app_entry import desktop_main\n"
            "if __name__ == '__main__':\n"
            "    raise SystemExit(desktop_main())\n",
            encoding="utf-8",
        )
        ico_path = icons.write_ico(assets_dir / "SOCLens.ico")
        icns_path = icons.write_icns(assets_dir / "SOCLens.icns")
        png_path = icons.write_png(assets_dir / "soclens.png", size=256)
        linux_webview_path: Path | None = None
        windows_webview_path: Path | None = None
        if target == "linux_x86_64":
            linux_webview_path = _compile_linux_webview(resolved_root, assets_dir / "soclens-webview")
        elif target == "win_amd64":
            windows_webview_path = _compile_windows_webview(resolved_root, assets_dir / "soclens-webview.exe")
        win_gui_ver = icons.write_windows_version_file(
            assets_dir / "version_gui.txt",
            version=clean_ver,
            internal_name="SOCLens",
            original_filename="SOCLens.exe",
            description="SOCLens Desktop & CLI Portable Workbench",
        )

        spec_path = stage_dir / "soclens_app.spec"
        spec_path.write_text(
            _generate_spec_content(
                repo_root=resolved_root,
                stage_dir=stage_dir,
                target_platform=target,
                version=clean_ver,
                ico_path=ico_path,
                icns_path=icns_path,
                win_gui_ver_path=win_gui_ver,
                linux_webview_path=linux_webview_path,
                windows_webview_path=windows_webview_path,
                png_path=png_path,
            ),
            encoding="utf-8",
        )

        res = subprocess.run(
            [
                py_bin,
                "-m",
                "PyInstaller",
                "--noconfirm",
                "--clean",
                "--distpath",
                str(dist_dir),
                "--workpath",
                str(work_dir),
                str(spec_path),
            ],
            cwd=str(resolved_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            detail = (res.stderr or res.stdout or "").strip()
            raise RuntimeError(f"PyInstaller build failed (exit {res.returncode}):\n{detail}")

        readme_text = _format_desktop_readme(version=clean_ver, target_platform=target)
        if target == "win_amd64":
            app_dir = dist_dir / "SOCLens"
            main_exe = app_dir / "SOCLens.exe"
            if not main_exe.is_file():
                raise RuntimeError(f"Windows compiled executable missing at {main_exe}")
            _build_windows_zip(app_dir, archive_path, readme_text=readme_text)
        elif target == "linux_x86_64":
            main_bin = dist_dir / "SOCLens"
            if not main_bin.is_file():
                raise RuntimeError(f"Linux compiled binary missing at {main_bin}")
            archive_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(main_bin, archive_path)
            archive_path.chmod(0o755)
        else:
            app_bundle = dist_dir / "SOCLens.app"
            if not app_bundle.is_dir():
                raise RuntimeError(f"macOS bundle missing at {app_bundle}")
            _package_macos_app(
                app_bundle,
                archive_path,
                repo_root=resolved_root,
                readme_text=readme_text,
                macos_format=macos_format,
            )

    return {
        "filename": archive_name,
        "path": str(archive_path),
        "target_platform": target,
        "description": APP_TARGETS[target]["description"],
        "size_bytes": archive_path.stat().st_size,
        "sha256": sha256_file(archive_path),
    }


def _find_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _run_binary_smoke_tests(cli_exe: Path, *, expected_version: str) -> None:
    if not cli_exe.is_file():
        raise RuntimeError(f"Compiled CLI binary not found for smoke test: {cli_exe}")

    with tempfile.TemporaryDirectory() as tmp_str:
        tmp_ws = Path(tmp_str) / "ws"
        tmp_ws.mkdir(parents=True, exist_ok=True)
        env = {
            **os.environ,
            "SOCLENS_HOME": str(tmp_ws),
            "SOCLENS_SETTINGS_FILE": str(tmp_ws / "settings.json"),
        }

        ver_proc = subprocess.run(
            [str(cli_exe), "--version"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if ver_proc.returncode != 0 or expected_version not in ver_proc.stdout:
            raise RuntimeError(
                f"Compiled --version failed (rc={ver_proc.returncode}): "
                f"stdout={ver_proc.stdout!r} stderr={ver_proc.stderr!r}"
            )

        help_proc = subprocess.run(
            [str(cli_exe), "--help"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if help_proc.returncode != 0 or "usage:" not in help_proc.stdout.lower():
            raise RuntimeError(
                f"Compiled --help failed (rc={help_proc.returncode}): stderr={help_proc.stderr!r}"
            )

        tz_proc = subprocess.run(
            [str(cli_exe), "--timezone", "America/New_York", "--version"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if tz_proc.returncode != 0:
            raise RuntimeError(f"Compiled tzdata timezone check failed: {tz_proc.stderr!r}")

        rule_path = Path(tmp_str) / "test_rule.yml"
        rule_path.write_text(
            "title: Compiled App Smoke Test Rule\n"
            "id: 11111111-1111-1111-1111-111111111111\n"
            "status: experimental\n"
            "logsource:\n"
            "  product: windows\n"
            "  service: security\n"
            "detection:\n"
            "  selection:\n"
            "    EventID: 4688\n"
            "  condition: selection\n",
            encoding="utf-8",
        )
        sigma_proc = subprocess.run(
            [str(cli_exe), "sigma", "--convert-file", str(rule_path), "--json"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if sigma_proc.returncode != 0 or "4688" not in sigma_proc.stdout:
            raise RuntimeError(
                f"Compiled Sigma conversion failed (rc={sigma_proc.returncode}): "
                f"stdout={sigma_proc.stdout!r} stderr={sigma_proc.stderr!r}"
            )

        port = _find_free_loopback_port()
        web_proc = subprocess.Popen(
            [
                str(cli_exe),
                "web",
                "--port",
                str(port),
                "--no-browser",
                "--workspace",
                str(tmp_ws),
                "--dry-run",
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 20.0
            html_body = ""
            while time.monotonic() < deadline:
                if web_proc.poll() is not None:
                    out, err = web_proc.communicate(timeout=5)
                    raise RuntimeError(
                        f"Compiled web server exited prematurely (rc={web_proc.returncode}): "
                        f"stdout={out!r} stderr={err!r}"
                    )
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2) as resp:
                        if resp.status == 200:
                            html_body = resp.read().decode("utf-8", errors="replace")
                            break
                except Exception:
                    time.sleep(0.2)

            if "SOCLens" not in html_body:
                raise RuntimeError("Compiled web server did not serve index.html containing 'SOCLens'")

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/static/styles.css", timeout=5) as css_resp:
                if css_resp.status != 200:
                    raise RuntimeError(f"Unexpected static CSS status: {css_resp.status}")

            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=5)
                raise RuntimeError("Expected 401 on unauthenticated /api/status")
            except urllib.error.HTTPError as http_err:
                if http_err.code != 401:
                    raise RuntimeError(f"Expected 401 on /api/status, got {http_err.code}") from http_err

            if not (tmp_ws / ".soclens_cache" / "soclens.db").is_file():
                raise RuntimeError("Compiled web server failed to initialize SQLite database")
        finally:
            if sys.platform == "win32":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(web_proc.pid)],
                    capture_output=True,
                    check=False,
                )
            else:
                web_proc.terminate()
            try:
                web_proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                web_proc.kill()
                web_proc.wait(timeout=5)


def _check_static_asset_text(rel_posix: str, text: str, *, context: str) -> None:
    if "/web/static/" not in f"/{rel_posix}" or Path(rel_posix).suffix.lower() not in (
        ".html",
        ".css",
        ".js",
    ):
        return
    for match in _EXTERNAL_URL_RE.findall(text):
        if not match.lower().startswith(
            ("http://127.0.0.1", "http://localhost", "https://127.0.0.1", "https://localhost")
        ):
            raise RuntimeError(
                f"External URL '{match}' found inside packaged static asset '{rel_posix}' ({context})"
            )


def _check_forbidden_relpath(rel_posix: str, *, context: str) -> None:
    path_obj = Path(rel_posix)
    if path_obj.name.lower() in FORBIDDEN_ARCHIVE_FILENAMES:
        raise RuntimeError(f"Forbidden file '{rel_posix}' in {context}")
    if path_obj.suffix.lower() in FORBIDDEN_ARCHIVE_SUFFIXES:
        raise RuntimeError(f"Forbidden suffix '{rel_posix}' in {context}")


def _check_extracted_app_tree(root_dir: Path) -> None:
    """Validate that no secrets, DBs, or external CDN URLs exist inside the app bundle."""
    for item in root_dir.rglob("*"):
        if not item.is_file() or item.is_symlink():
            continue
        rel_posix = item.relative_to(root_dir).as_posix()
        _check_forbidden_relpath(rel_posix, context="compiled app")
        if "/web/static/" in f"/{rel_posix}" and item.suffix.lower() in (".html", ".css", ".js"):
            _check_static_asset_text(
                rel_posix,
                item.read_text(encoding="utf-8"),
                context="compiled app",
            )


def _read_onefile_entries(exe_path: Path) -> tuple[list[str], Callable[[str], bytes]] | None:
    """Read PyInstaller ``--onefile`` CArchive TOC names + extractor when PyInstaller is installed."""
    try:
        from PyInstaller.archive.readers import CArchiveReader
    except ImportError:
        return None
    reader = CArchiveReader(str(exe_path))
    return (list(reader.toc.keys()), reader.extract)


def _validate_onefile_entries(
    raw_names: list[str],
    extract_fn: Callable[[str], bytes],
    *,
    label: str,
    required_extras: tuple[str, ...] = (),
) -> None:
    norm_to_raw: dict[str, str] = {}
    for raw_name in raw_names:
        norm = str(raw_name).replace("\\", "/").lstrip("./")
        norm_to_raw[norm] = raw_name
        _check_forbidden_relpath(norm, context=label)
        if "/web/static/" in f"/{norm}" and Path(norm).suffix.lower() in (".html", ".css", ".js"):
            payload = extract_fn(raw_name).decode("utf-8", errors="replace")
            _check_static_asset_text(norm, payload, context=label)

    for required in ("LICENSE", "NOTICE", "soclens/web/static/index.html", *required_extras):
        if required not in norm_to_raw:
            raise RuntimeError(f"{label} missing required packaged member: {required}")


def _check_onefile_archive(exe_path: Path, *, required_extras: tuple[str, ...] = ()) -> None:
    entries = _read_onefile_entries(exe_path)
    if entries is None:
        return
    raw_names, extract_fn = entries
    _validate_onefile_entries(
        raw_names,
        extract_fn,
        label=exe_path.name,
        required_extras=required_extras,
    )


def _attach_macos_dmg(dmg_path: Path, mount_dir: Path) -> tuple[str, str]:
    """Mount a macOS ``.dmg`` using ``diskutil image attach`` (macOS 27+) or ``hdiutil attach``."""
    diskutil_bin = shutil.which("diskutil")
    diskutil_err = "diskutil not found"
    if diskutil_bin:
        attach = subprocess.run(
            [
                diskutil_bin,
                "image",
                "attach",
                "--mountPoint",
                str(mount_dir),
                "--mountOptions",
                "nobrowse",
                "--readOnly",
                str(dmg_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if attach.returncode == 0:
            combined = f"{attach.stdout or ''}\n{attach.stderr or ''}"
            disk_match = re.search(r"(?:/dev/)?(disk\d+)", combined)
            if disk_match:
                return ("diskutil", f"/dev/{disk_match.group(1)}")
            info = subprocess.run(
                [diskutil_bin, "info", str(mount_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            part_match = re.search(r"Part of Whole:\s*(disk\d+)", info.stdout or "")
            if part_match:
                return ("diskutil", f"/dev/{part_match.group(1)}")
            return ("diskutil", str(mount_dir))
        diskutil_err = (attach.stderr or attach.stdout or f"exit {attach.returncode}").strip()

    hdiutil_bin = shutil.which("hdiutil") or "hdiutil"
    hdi_attach = subprocess.run(
        [
            hdiutil_bin,
            "attach",
            str(dmg_path),
            "-mountpoint",
            str(mount_dir),
            "-nobrowse",
            "-readonly",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if hdi_attach.returncode == 0:
        return ("hdiutil", str(mount_dir))

    hdiutil_err = (hdi_attach.stderr or hdi_attach.stdout or f"exit {hdi_attach.returncode}").strip()
    raise RuntimeError(
        f"Failed to mount DMG {dmg_path.name}: diskutil={diskutil_err}; hdiutil={hdiutil_err}"
    )


def _detach_macos_dmg(backend: str, detach_target: str, mount_dir: Path) -> None:
    """Unmount/eject a previously mounted macOS ``.dmg`` image."""
    if backend == "diskutil":
        diskutil_bin = shutil.which("diskutil") or "diskutil"
        res = subprocess.run(
            [diskutil_bin, "eject", detach_target],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            subprocess.run([diskutil_bin, "unmount", str(mount_dir)], check=False)
            if detach_target != str(mount_dir):
                subprocess.run([diskutil_bin, "eject", detach_target], check=False)
        return

    hdiutil_bin = shutil.which("hdiutil") or "hdiutil"
    subprocess.run([hdiutil_bin, "detach", str(mount_dir)], check=False)


def verify_device_app(
    *,
    archive_path: Path,
    target_platform: str | None = None,
    expected_version: str | None = None,
    run_smoke: bool = True,
) -> dict[str, Any]:
    """Verify compiled device app archive structure, safety invariants, and runtime smoke tests."""
    resolved = archive_path.expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Compiled app archive not found: {resolved}")

    target = (target_platform or detect_host_target()).strip()
    clean_ver = (expected_version or read_package_version(REPO_ROOT)).lstrip("v").strip()

    with tempfile.TemporaryDirectory() as extract_tmp:
        extract_root = Path(extract_tmp)
        if target == "win_amd64":
            try:
                with zipfile.ZipFile(resolved, "r") as zf:
                    bad_member = zf.testzip()
                    if bad_member is not None:
                        raise RuntimeError(f"Corrupt ZIP entry '{bad_member}' in {resolved.name}")
                    for member in zf.namelist():
                        norm_member = member.replace("\\", "/")
                        if norm_member.startswith("/") or ".." in Path(norm_member).parts or ":" in norm_member:
                            raise RuntimeError(f"Unsafe ZIP path '{member}' in {resolved.name}")
                    zf.extractall(extract_root)
            except zipfile.BadZipFile as exc:
                raise RuntimeError(f"{resolved.name} is not a valid Windows portable ZIP archive: {exc}") from exc

            app_root = extract_root / "SOCLens"
            main_exe = app_root / "SOCLens.exe"
            if not app_root.is_dir() or not main_exe.is_file():
                raise RuntimeError(f"{resolved.name} is missing required SOCLens/SOCLens.exe")
            with main_exe.open("rb") as fh:
                magic = fh.read(2)
            if magic != b"MZ":
                raise RuntimeError(
                    f"{resolved.name} SOCLens/SOCLens.exe is not a valid Windows PE executable (MZ header missing)"
                )
            for required in ("LICENSE", "NOTICE", "soclens/web/static/index.html"):
                if not any((base / required).is_file() for base in (app_root, app_root / "_internal")):
                    raise RuntimeError(f"{resolved.name} missing required packaged member: {required}")
            _check_extracted_app_tree(extract_root)
            if run_smoke and detect_host_target() == "win_amd64":
                _run_binary_smoke_tests(main_exe, expected_version=clean_ver)
        elif target == "linux_x86_64":
            if not (resolved.stat().st_mode & stat.S_IXUSR):
                raise RuntimeError(f"{resolved.name} is missing POSIX executable permission")
            _check_onefile_archive(
                resolved,
                required_extras=("soclens-webview", "soclens.png"),
            )
            if run_smoke and detect_host_target() == "linux_x86_64":
                _run_binary_smoke_tests(resolved, expected_version=clean_ver)
        elif target == "macosx_arm64":
            if resolved.suffix.lower() == ".zip":
                subprocess.run(
                    ["ditto", "-x", "-k", str(resolved), str(extract_root)],
                    check=True,
                )
                app_bundle = extract_root / "SOCLens.app"
                _verify_macos_bundle(app_bundle, clean_ver=clean_ver, run_smoke=run_smoke)
            else:
                mount_dir = extract_root / "mnt"
                mount_dir.mkdir(parents=True, exist_ok=True)
                backend, detach_target = _attach_macos_dmg(resolved, mount_dir)
                try:
                    app_bundle = mount_dir / "SOCLens.app"
                    _verify_macos_bundle(app_bundle, clean_ver=clean_ver, run_smoke=run_smoke)
                finally:
                    _detach_macos_dmg(backend, detach_target, mount_dir)
        else:
            raise ValueError(f"Unsupported target platform: {target!r}")

    return {
        "filename": resolved.name,
        "target_platform": target,
        "size_bytes": resolved.stat().st_size,
        "sha256": sha256_file(resolved),
    }


def _verify_macos_bundle(app_bundle: Path, *, clean_ver: str, run_smoke: bool) -> None:
    if not app_bundle.is_dir():
        raise RuntimeError(f"SOCLens.app missing in macOS package ({app_bundle})")
    main_bin = app_bundle / "Contents" / "MacOS" / "SOCLens"
    backend_bin = app_bundle / "Contents" / "MacOS" / "SOCLensBackend"
    info_plist = app_bundle / "Contents" / "Info.plist"
    cli_wrapper = app_bundle / "Contents" / "Resources" / "bin" / "soclens"
    if (
        not main_bin.is_file()
        or not backend_bin.is_file()
        or not info_plist.is_file()
        or not cli_wrapper.is_file()
    ):
        raise RuntimeError("SOCLens.app is missing required Mach-O binary, Info.plist, or CLI wrapper")
    _check_extracted_app_tree(app_bundle)
    if run_smoke and detect_host_target() == "macosx_arm64":
        sign_check = subprocess.run(
            ["codesign", "--verify", "--deep", "--strict", str(app_bundle)],
            capture_output=True,
            text=True,
            check=False,
        )
        if sign_check.returncode != 0:
            raise RuntimeError(f"codesign verification failed: {sign_check.stderr}")
        ver_check = subprocess.run(
            [str(main_bin), "--version"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if ver_check.returncode != 0 or clean_ver not in ver_check.stdout:
            raise RuntimeError(
                f"SOCLens native launcher CLI passthrough failed: {ver_check.stderr!r}"
            )
        _run_binary_smoke_tests(cli_wrapper, expected_version=clean_ver)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build and verify compiled standalone desktop/CLI app archives for SOCLens."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root directory (default: repo root)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Output bundle directory (default: <repo-root>/bundles/v<version>)",
    )
    parser.add_argument(
        "--version",
        type=str,
        default=None,
        help="Override release version (default: [project].version from pyproject.toml)",
    )
    parser.add_argument(
        "--target",
        type=str,
        default=None,
        choices=sorted(APP_TARGETS),
        help="Target device platform (default: auto-detect host platform)",
    )
    parser.add_argument(
        "--python",
        type=str,
        default=None,
        help="Python interpreter path containing PyInstaller and soclens",
    )
    parser.add_argument(
        "--macos-format",
        type=str,
        default="dmg",
        choices=("dmg", "zip"),
        help="macOS distribution archive format (default: dmg)",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify an existing compiled app archive and run smoke tests",
    )
    parser.add_argument(
        "--skip-smoke",
        action="store_true",
        help="Skip live binary smoke tests during verification",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    repo_root = args.repo_root.expanduser().resolve()

    try:
        clean_ver = (args.version or read_package_version(repo_root)).lstrip("v").strip()
        target = (args.target or detect_host_target()).strip()
        dest_dir = (
            args.output_dir.expanduser().resolve()
            if args.output_dir is not None
            else (repo_root / "bundles" / f"v{clean_ver}").resolve()
        )

        if args.verify:
            archive_path = dest_dir / app_archive_filename(
                clean_ver, target, macos_format=args.macos_format
            )
            verified = verify_device_app(
                archive_path=archive_path,
                target_platform=target,
                expected_version=clean_ver,
                run_smoke=not args.skip_smoke,
            )
            size_mb = verified["size_bytes"] / (1024 * 1024)
            print(
                f"[+] Verified compiled app {verified['filename']} "
                f"({size_mb:.2f} MB, sha256={verified['sha256'][:12]}...)"
            )
            return 0

        built = build_device_app(
            repo_root=repo_root,
            output_dir=dest_dir,
            version=clean_ver,
            target_platform=target,
            python_exe=args.python,
            macos_format=args.macos_format,
        )
        verify_device_app(
            archive_path=Path(built["path"]),
            target_platform=target,
            expected_version=clean_ver,
            run_smoke=not args.skip_smoke,
        )
        size_mb = built["size_bytes"] / (1024 * 1024)
        print(
            f"[+] Built & verified compiled app {built['filename']} "
            f"({size_mb:.2f} MB, sha256={built['sha256'][:12]}...)"
        )
        return 0
    except Exception as exc:
        print(f"[-] Compiled app build error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
