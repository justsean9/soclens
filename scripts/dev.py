#!/usr/bin/env python3
"""Unified cross-platform developer workflow runner for SOCLens.

Usage:
    python scripts/dev.py check       # Run leaks, JS syntax, wheelhouse manifest, ruff, mypy, and pytest
    python scripts/dev.py lint        # Run ruff check
    python scripts/dev.py typecheck   # Run mypy soclens
    python scripts/dev.py leaks       # Run repository sensitive-string & git history audit
    python scripts/dev.py js          # Syntax-check all Web UI static JS modules via node --check
    python scripts/dev.py wheelhouse  # Verify wheelhouse manifest & hashes against uv.lock
    python scripts/dev.py doctor      # Run soclens doctor self-diagnostics
    python scripts/dev.py test        # Run pytest (parallel via pytest-xdist when available)
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run(cmd: list[str], *, label: str) -> int:
    print(f"\n==> [{label}] {' '.join(cmd)}", flush=True)
    proc = subprocess.run(cmd, cwd=str(REPO_ROOT), check=False)
    if proc.returncode != 0:
        print(f"[-] FAILED ({proc.returncode}): {label}", file=sys.stderr, flush=True)
    return proc.returncode


def check_js() -> int:
    node_bin = shutil.which("node")
    if not node_bin:
        for candidate in ("/opt/homebrew/bin/node", "/usr/local/bin/node"):
            if Path(candidate).is_file():
                node_bin = candidate
                break
    if not node_bin:
        print("[!] 'node' binary not found in PATH; skipping node --check.", file=sys.stderr)
        return 0
    static_dir = REPO_ROOT / "soclens" / "web" / "static"
    js_files = sorted(static_dir.rglob("*.js"))
    print(f"\n==> [js] Checking {len(js_files)} JavaScript files with node --check", flush=True)
    for js_file in js_files:
        proc = subprocess.run([node_bin, "--check", str(js_file)], cwd=str(REPO_ROOT), check=False)
        if proc.returncode != 0:
            print(f"[-] Syntax error in {js_file.relative_to(REPO_ROOT)}", file=sys.stderr)
            return proc.returncode
    print(f"[+] All {len(js_files)} JS files passed syntax verification.")
    return 0


def run_pytest(extra_args: list[str]) -> int:
    py = sys.executable
    has_xdist = (
        subprocess.run([py, "-c", "import xdist"], cwd=str(REPO_ROOT), capture_output=True, check=False).returncode
        == 0
    )
    cmd = [py, "-m", "pytest"]
    if has_xdist and not any(a.startswith("-n") for a in extra_args):
        cmd.extend(["-n", "auto"])
    elif not has_xdist and not any(a.startswith("-n") for a in extra_args):
        print(
            "[!] pytest-xdist not installed; running sequentially. "
            "Run 'uv sync --dev' (or 'uv sync --all-extras') for CI-parity parallel testing.",
            file=sys.stderr,
            flush=True,
        )
    cmd.extend(extra_args)
    return _run(cmd, label="pytest")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SOCLens developer task runner.")
    parser.add_argument(
        "task",
        choices=("check", "lint", "format", "typecheck", "leaks", "js", "wheelhouse", "doctor", "test"),
        help="Workflow task to execute",
    )
    parser.add_argument("extra", nargs=argparse.REMAINDER, help="Extra arguments forwarded to underlying tool")
    args = parser.parse_args(argv)
    py = sys.executable
    extra = [a for a in args.extra if a != "--"]

    if args.task == "leaks":
        return _run([py, "scripts/check_leaks.py", *extra], label="leaks")
    if args.task == "js":
        return check_js()
    if args.task == "wheelhouse":
        return _run([py, "scripts/build_wheelhouse.py", "--verify", "--manifest-only", *extra], label="wheelhouse")
    if args.task == "lint":
        return _run([py, "-m", "ruff", "check", "soclens", "tests", "scripts", *extra], label="ruff")
    if args.task == "format":
        return _run([py, "-m", "ruff", "format", "--check", "soclens", "tests", "scripts", *extra], label="ruff-format")
    if args.task == "typecheck":
        return _run([py, "-m", "mypy", "soclens", *extra], label="mypy")
    if args.task == "doctor":
        return _run([py, "-m", "soclens.cli", "doctor", *extra], label="doctor")
    if args.task == "test":
        return run_pytest(extra or ["-q"])

    # Full pre-PR verification pipeline ("check")
    steps = (
        lambda: _run([py, "scripts/check_leaks.py"], label="leaks"),
        check_js,
        lambda: _run([py, "scripts/build_wheelhouse.py", "--verify", "--manifest-only"], label="wheelhouse"),
        lambda: _run([py, "-m", "ruff", "check", "soclens", "tests", "scripts"], label="ruff"),
        lambda: _run([py, "-m", "mypy", "soclens"], label="mypy"),
        lambda: run_pytest(extra or ["-q"]),
    )
    for step in steps:
        rc = step()
        if rc != 0:
            return rc
    print("\n[+] All SOCLens quality, security, type, and test checks passed!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
