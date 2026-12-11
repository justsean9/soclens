#!/usr/bin/env python3
"""SOCLens cross-machine peer build preflight verifier (stdlib-only)."""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
import uuid
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

try:
    from . import contract, peer_client
except ImportError:  # pragma: no cover - direct CLI invocation
    _THIS_DIR = str(Path(__file__).resolve().parent)
    if _THIS_DIR not in sys.path:
        sys.path.insert(0, _THIS_DIR)
    import contract  # type: ignore[no-redef]
    import peer_client  # type: ignore[no-redef]

LINUX_REQUIRED_PKG_CONFIG = (
    "webkit2gtk-4.1", "javascriptcoregtk-4.1", "gtk+-3.0", "libsoup-3.0", "librsvg-2.0", "openssl", "dbus-1",
)
LINUX_OPTIONAL_TOOLS = ("patchelf", "dpkg_deb", "pnpm", "rustfmt", "clippy", "cargo_audit", "cargo_deny", "gitleaks", "gh_auth")
MACOS_OPTIONAL_TOOLS = ("pnpm", "rustfmt", "clippy", "cargo_audit", "cargo_deny", "gitleaks", "gh_auth", "hdiutil")

_COMMON_HINTS: dict[str, str] = {
    "git": "Install git via your OS package manager.",
    "rustc": "Install Rust stable via rustup (https://rustup.rs).",
    "cargo": "Install Rust/Cargo stable via rustup (https://rustup.rs).",
    "node": "Install Node.js 22 LTS.",
    "npm_or_pnpm": "Install npm (bundled with Node.js) or pnpm.",
    "tauri_cli": "Install `@tauri-apps/cli` (`npm --prefix ui ci`) or `cargo install tauri-cli`.",
    "pnpm": "Optional: install pnpm if preferred over npm.",
    "rustfmt": "Optional: run `rustup component add rustfmt`.",
    "clippy": "Optional: run `rustup component add clippy`.",
    "cargo_audit": "Optional: install `cargo-audit` for Rust advisory scans.",
    "cargo_deny": "Optional: install `cargo-deny` for dependency policy checks.",
    "gitleaks": "Optional: install `gitleaks` for local secret scanning.",
    "gh_auth": "Optional: run `gh auth login` if reading or publishing GitHub metadata.",
}
_LINUX_HINTS: dict[str, str] = {
    **_COMMON_HINTS,
    "pkg_config": "Install pkg-config (`pkgconf` or `pkg-config`).",
    "webkit2gtk-4.1": "Install WebKitGTK 4.1 dev headers (`libwebkit2gtk-4.1-dev` / `webkit2gtk-4.1`).",
    "javascriptcoregtk-4.1": "Install JavaScriptCoreGTK 4.1 dev headers (`libjavascriptcoregtk-4.1-dev`).",
    "gtk+-3.0": "Install GTK 3 dev headers (`libgtk-3-dev` / `gtk3`).",
    "libsoup-3.0": "Install libsoup 3 dev headers (`libsoup-3.0-dev` / `libsoup3`).",
    "librsvg-2.0": "Install librsvg dev headers (`librsvg2-dev` / `librsvg`).",
    "openssl": "Install OpenSSL dev headers (`libssl-dev` / `openssl`).",
    "dbus-1": "Install D-Bus dev headers (`libdbus-1-dev` / `dbus`).",
    "appindicator3": "Install `libayatana-appindicator3-dev` (or `libappindicator-gtk3`).",
    "patchelf": "Install `patchelf` (required for Linux AppImage bundles).",
    "dpkg_deb": "Install `dpkg` (`dpkg-deb`, required for Linux .deb bundles).",
}
_MACOS_HINTS: dict[str, str] = {
    **_COMMON_HINTS,
    "xcode_clt": "Install Xcode Command Line Tools: `xcode-select --install`.",
    "rust_target_aarch64_apple_darwin": "Run `rustup target add aarch64-apple-darwin`.",
    "codesign": "Install Apple Xcode Command Line Tools providing `/usr/bin/codesign`.",
    "security": "Verify macOS `/usr/bin/security` utility is available.",
    "hdiutil": "Verify macOS `/usr/bin/hdiutil` is available for DMG packaging.",
    "keychain_locked": "Unlock the macOS signing keychain (`security unlock-keychain`) or pass `--allow-unsigned`.",
    "codesign_identity_missing": "Install a valid codesigning identity (`security find-identity -v -p codesigning`) or pass `--allow-unsigned`.",
}


def _lookup_raw(data: dict[str, Any], key: str) -> Any:
    if key in data:
        return data[key]
    for section in ("tools", "pkg_config", "signing", "rust_targets"):
        nested = data.get(section)
        if isinstance(nested, dict) and key in nested:
            return nested[key]
    return None


def _flag(data: dict[str, Any], key: str) -> bool:
    val = _lookup_raw(data, key)
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return math.isfinite(val) and val > 0
    if isinstance(val, str):
        return val.strip().lower() in {"1", "true", "yes", "ok", "present", "installed", "available", "unlocked"}
    return False


def _int_val(data: dict[str, Any], key: str) -> int:
    val = _lookup_raw(data, key)
    if isinstance(val, bool):
        return 0
    if isinstance(val, int):
        return val
    return int(val.strip()) if isinstance(val, str) and val.strip().isdigit() else 0


def evaluate_linux_toolchains(data: dict[str, Any], require_bundles: Iterable[str] = ()) -> dict[str, Any]:
    """Evaluate Linux build/test/Tauri toolchain probe results into exit code 0 or 20."""
    bundles = set(contract.validate_bundles(require_bundles))
    checks: dict[str, bool] = {
        "git": _flag(data, "git"), "rustc": _flag(data, "rustc"), "cargo": _flag(data, "cargo"),
        "node": _flag(data, "node"), "npm_or_pnpm": _flag(data, "npm") or _flag(data, "pnpm"),
        "pkg_config": _flag(data, "pkg_config"),
        "appindicator3": _flag(data, "ayatana-appindicator3-0.1") or _flag(data, "appindicator3-0.1"),
        "tauri_cli": _flag(data, "cargo_tauri") or _flag(data, "tauri_cli") or _flag(data, "ui_tauri_cli"),
        **{lib: _flag(data, lib) for lib in LINUX_REQUIRED_PKG_CONFIG},
        **{opt: _flag(data, opt) for opt in LINUX_OPTIONAL_TOOLS},
    }
    required = ["git", "rustc", "cargo", "node", "npm_or_pnpm", "pkg_config", *LINUX_REQUIRED_PKG_CONFIG, "appindicator3", "tauri_cli"]
    if "appimage" in bundles:
        required.append("patchelf")
    if "deb" in bundles:
        required.append("dpkg_deb")

    missing_required = [name for name in required if not checks.get(name, False)]
    missing_optional = [name for name in LINUX_OPTIONAL_TOOLS if name not in required and not checks.get(name, False)]
    remediation = [_LINUX_HINTS[name] for name in missing_required + missing_optional if name in _LINUX_HINTS]
    exit_code = int(contract.ExitCode.PREREQ_MISSING if missing_required else contract.ExitCode.OK)
    return {
        "exit_code": exit_code, "ok": exit_code == 0, "missing_required": missing_required,
        "missing_optional": missing_optional, "warnings": [], "remediation": remediation, "checks": checks,
    }


def evaluate_macos_toolchains(
    data: dict[str, Any], allow_unsigned: bool = False, require_bundles: Iterable[str] = ()
) -> dict[str, Any]:
    """Evaluate macOS ARM64 Tauri + signing probe results into exit code 0, 20, or 21."""
    bundles = set(contract.validate_bundles(require_bundles))
    checks: dict[str, bool] = {
        "xcode_clt": _flag(data, "xcode_clt"), "git": _flag(data, "git"), "rustc": _flag(data, "rustc"),
        "cargo": _flag(data, "cargo"), "rust_target_aarch64_apple_darwin": _flag(data, "rust_target_aarch64_apple_darwin"),
        "node": _flag(data, "node"), "npm_or_pnpm": _flag(data, "npm") or _flag(data, "pnpm"),
        "tauri_cli": _flag(data, "cargo_tauri") or _flag(data, "tauri_cli") or _flag(data, "ui_tauri_cli"),
        "codesign": _flag(data, "codesign"), "security": _flag(data, "security"),
        **{opt: _flag(data, opt) for opt in MACOS_OPTIONAL_TOOLS},
    }
    required = ["xcode_clt", "git", "rustc", "cargo", "rust_target_aarch64_apple_darwin", "node", "npm_or_pnpm", "tauri_cli", "codesign", "security"]
    if "dmg" in bundles:
        required.append("hdiutil")

    missing_required = [name for name in required if not checks.get(name, False)]
    missing_optional = [name for name in MACOS_OPTIONAL_TOOLS if name not in required and not checks.get(name, False)]
    keychain_unlocked, identity_count = _flag(data, "keychain_unlocked"), max(0, _int_val(data, "codesign_identity_count"))
    signing_issues = ([] if keychain_unlocked else ["keychain_locked"]) + ([] if identity_count > 0 else ["codesign_identity_missing"])

    warnings: list[str] = []
    remediation = [_MACOS_HINTS[name] for name in missing_required if name in _MACOS_HINTS]
    if signing_issues:
        remediation.extend(_MACOS_HINTS[issue] for issue in signing_issues)
        if allow_unsigned:
            warnings.append(f"macOS signing prerequisites not met ({', '.join(signing_issues)}); downgraded by --allow-unsigned")
    remediation.extend(_MACOS_HINTS[name] for name in missing_optional if name in _MACOS_HINTS)

    if missing_required:
        exit_code = int(contract.ExitCode.PREREQ_MISSING)
    elif signing_issues and not allow_unsigned:
        exit_code = int(contract.ExitCode.SIGNING_PREREQ_MISSING)
    else:
        exit_code = int(contract.ExitCode.OK)

    return {
        "exit_code": exit_code, "ok": exit_code == 0, "missing_required": missing_required,
        "missing_optional": missing_optional, "warnings": warnings, "remediation": remediation, "checks": checks,
        "signing": {
            "keychain_unlocked": keychain_unlocked, "codesign_identity_count": identity_count,
            "issues": signing_issues, "allow_unsigned": bool(allow_unsigned),
        },
    }


def build_linux_audit_prompt() -> str:
    """Build a read-only Linux audit prompt that avoids Hermes approval stalls."""
    return (
        "Run a strictly READ-ONLY toolchain audit on this Linux host for SOCLens.\n"
        "RULES:\n"
        "- Execute ONLY simple direct read-only shell commands (`command -v`, `pkg-config --exists`, `cargo fmt --version`, `cargo clippy --version`, `gh auth status`, and check repo `ui/package.json` or `ui/node_modules/.bin/tauri` for `@tauri-apps/cli`).\n"
        "- NEVER use `python3 -c`, `subprocess`, `sh -c`, inline scripts, package installs, or file writes.\n"
        "- NEVER output secrets, tokens, environment variable values, or full local home directory paths.\n"
        "Return ONLY a JSON object wrapped between these exact markers:\n"
        f"{contract.JSON_BEGIN_MARKER}\n"
        '{"os":"linux","arch":"x86_64","git":true,"rustc":true,"cargo":true,"node":true,"npm":true,"pnpm":false,'
        '"pkg_config":true,"webkit2gtk-4.1":true,"javascriptcoregtk-4.1":true,"gtk+-3.0":true,"libsoup-3.0":true,'
        '"librsvg-2.0":true,"openssl":true,"dbus-1":true,"ayatana-appindicator3-0.1":true,"appindicator3-0.1":false,'
        '"cargo_tauri":false,"tauri_cli":false,"ui_tauri_cli":true,"patchelf":true,"dpkg_deb":true,'
        '"rustfmt":true,"clippy":true,"cargo_audit":false,"cargo_deny":false,"gitleaks":false,"gh_auth":false}\n'
        f"{contract.JSON_END_MARKER}"
    )


def build_macos_audit_prompt() -> str:
    """Build a read-only macOS audit prompt that avoids Hermes approval stalls."""
    return (
        "Run a strictly READ-ONLY toolchain and signing readiness audit on this macOS host for SOCLens.\n"
        "RULES:\n"
        "- Execute ONLY simple direct read-only shell commands (`xcode-select -p`, `command -v`, `rustup target list --installed`, "
        "`rustup component list --installed`, `security show-keychain-info`, `security find-identity -v -p codesigning`, `gh auth status`).\n"
        "- NEVER use `python3 -c`, `subprocess`, `sh -c`, inline scripts, package installs, or file writes.\n"
        "- NEVER include certificate names, SHA hashes, private keys, tokens, or local home paths; report ONLY booleans and integer `codesign_identity_count`.\n"
        "Return ONLY a JSON object wrapped between these exact markers:\n"
        f"{contract.JSON_BEGIN_MARKER}\n"
        '{"os":"macos","arch":"arm64","xcode_clt":true,"git":true,"rustc":true,"cargo":true,'
        '"rust_target_aarch64_apple_darwin":true,"node":true,"npm":true,"pnpm":false,"cargo_tauri":false,'
        '"tauri_cli":false,"ui_tauri_cli":true,"codesign":true,"security":true,"hdiutil":true,'
        '"keychain_unlocked":true,"codesign_identity_count":1,"rustfmt":true,"clippy":true,'
        '"cargo_audit":false,"cargo_deny":false,"gitleaks":false,"gh_auth":false}\n'
        f"{contract.JSON_END_MARKER}"
    )


def _display_hermes_home(path: Path) -> str:
    text, home = str(path), str(Path.home())
    if text == home:
        return "~"
    return "~" + text[len(home):] if text.startswith(home + os.sep) else contract.redact_text(text)


def _fail_node(node: dict[str, Any], status: str, exit_code: int, diagnostic: str, remediation: list[str]) -> dict[str, Any]:
    node.update(status=status, exit_code=int(exit_code), diagnostic=diagnostic, remediation=remediation)
    return contract.redact_value(node)


def audit_node(
    *, role: str, peer_name: str, hermes_home: Path, peers: dict[str, dict[str, str]],
    timeout_s: float, exec_timeout_s: float, dry_run: bool, skip_remote_exec: bool,
    allow_unsigned: bool, require_bundles: list[str], env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run staged preflight checks for one peer node (config -> HTTP -> remote exec)."""
    entry = peers.get(peer_name) if isinstance(peers.get(peer_name), dict) else None
    base_url = str((entry or {}).get("url") or "").strip()
    api_key = contract.load_peer_key(peer_name, hermes_home, env=env)
    key_env = contract.peer_key_env_name(peer_name)
    node: dict[str, Any] = {
        "role": role, "peer": peer_name, "configured": bool(base_url), "key_env": key_env,
        "key_present": bool(api_key), "reachable": None, "auth_ok": None, "status": "ok",
        "exit_code": int(contract.ExitCode.OK), "diagnostic": "",
        "missing_required": [], "missing_optional": [], "warnings": [], "remediation": [],
    }
    if not base_url or not api_key:
        missing = ([] if base_url else ["peer_url"]) + ([] if api_key else [key_env])
        return _fail_node(
            node, "unconfigured", int(contract.ExitCode.PEER_UNCONFIGURED),
            f"Peer '{peer_name}' missing local configuration: {', '.join(missing)}",
            [f"Register peer with `hermes peer add {peer_name} --url http://<peer-host>:8642 --key <API_SERVER_KEY>`."],
        )
    if dry_run:
        node["diagnostic"] = "Dry-run local peer config and API key presence OK (network skipped)"
        return contract.redact_value(node)

    http_res = peer_client.probe_peer_http(peer_name, base_url, api_key, timeout_s, role=role)
    http_code = int(http_res.get("exit_code", contract.ExitCode.PEER_UNREACHABLE))
    node.update(http_probe=http_res, reachable=bool(http_res.get("reachable")), auth_ok=(http_code == 0))
    if http_code != 0:
        diag = str(http_res.get("diagnostic") or "HTTP probe failed")
        rem = (
            [diag]
            if http_code == int(contract.ExitCode.PEER_AUTH_PENDING)
            else [
                f"Verify Hermes gateway is reachable on peer '{peer_name}'"
                + (" (wake macOS host if asleep and ensure Google AI Ultra sign-in is complete)." if role == "macos" else ".")
            ]
        )
        return _fail_node(node, str(http_res.get("status") or "error"), http_code, diag, rem)
    if skip_remote_exec:
        node["diagnostic"] = "HTTP health, capabilities, and provider auth OK (--skip-remote-exec)"
        return contract.redact_value(node)

    prompt = build_linux_audit_prompt() if role == "linux" else build_macos_audit_prompt()
    exec_res = peer_client.run_peer_prompt(
        peer_name, prompt, hermes_home=hermes_home, idempotency_key=f"preflight-{role}-{uuid.uuid4().hex[:12]}", timeout_s=exec_timeout_s
    )
    node["remote_exec"] = {k: v for k, v in exec_res.items() if k != "output"}
    if exec_res.get("auth_error"):
        node["auth_ok"] = False
        err_detail = str(exec_res.get("error") or f"Peer '{peer_name}' auth failed during run")
        rem = [
            f"Complete Google AI Ultra / Antigravity sign-in on peer '{peer_name}' ({err_detail})."
            if (role == "macos" or peer_name == "macbook")
            else f"Re-authenticate peer '{peer_name}' API key or remote LLM provider ({err_detail})."
        ]
        return _fail_node(node, "auth_pending", int(contract.ExitCode.PEER_AUTH_PENDING), err_detail, rem)
    if not exec_res.get("ok"):
        reason = "stalled awaiting interactive approval" if exec_res.get("approval_blocked") else (
            "timed out (stop attempted)" if exec_res.get("timed_out") else str(exec_res.get("error") or "remote run failed")
        )
        return _fail_node(
            node, "exec_blocked", int(contract.ExitCode.PEER_EXEC_BLOCKED),
            f"Remote audit on '{peer_name}' {reason}",
            [f"Ensure non-interactive read-only execution is allowed on peer '{peer_name}' without exec_ask stalls."],
        )
    try:
        parsed = contract.extract_framed_json(str(exec_res.get("output") or ""))
    except ValueError as exc:
        return _fail_node(
            node, "exec_blocked", int(contract.ExitCode.PEER_EXEC_BLOCKED),
            f"Remote audit on '{peer_name}' returned unparseable JSON: {exc}",
            [f"Verify peer '{peer_name}' returned JSON framed with {contract.JSON_BEGIN_MARKER}."],
        )

    eval_res = (
        evaluate_linux_toolchains(parsed, require_bundles)
        if role == "linux"
        else evaluate_macos_toolchains(parsed, allow_unsigned, require_bundles)
    )
    code = int(eval_res["exit_code"])
    status = "ok" if code == 0 else ("signing_prereq_missing" if code == int(contract.ExitCode.SIGNING_PREREQ_MISSING) else "prereq_missing")
    issues = eval_res["missing_required"] or eval_res.get("signing", {}).get("issues", [])
    node.update(
        toolchains=eval_res, missing_required=eval_res["missing_required"], missing_optional=eval_res["missing_optional"],
        warnings=eval_res["warnings"], remediation=eval_res["remediation"], exit_code=code, status=status,
        diagnostic="All required prerequisites satisfied" if code == 0 else f"Missing prerequisites on '{peer_name}': {', '.join(issues)}",
    )
    return contract.redact_value(node)


def _write_report_0600(dest: Path, payload: dict[str, Any]) -> None:
    if dest.is_symlink():
        raise ValueError(f"Refusing to write output to symlink: {dest}")
    parent_existed = dest.parent.exists()
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not parent_existed:
        os.chmod(dest.parent, 0o700)
    tmp_path = dest.parent / f".{dest.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, dest)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def format_human_summary(report: dict[str, Any]) -> str:
    """Format a concise per-node status table and remediation guidance."""
    lines = [
        f"SOCLens Peer Preflight (v{report['schema_version']}, mode={report['mode']}, exit={report['exit_code']})",
        f"HERMES_HOME: {report['hermes_home']}",
        f"{'ROLE':<7} {'PEER':<14} {'STATUS':<22} {'EXIT':<5} {'REACH':<6} {'AUTH':<5} MISSING",
        "-" * 78,
    ]
    remediations: list[tuple[str, str]] = []
    for role, node in report.get("nodes", {}).items():
        reach = "-" if node.get("reachable") is None else ("yes" if node["reachable"] else "no")
        auth = "-" if node.get("auth_ok") is None else ("ok" if node["auth_ok"] else "no")
        missing = ", ".join(node.get("missing_required") or []) or "-"
        lines.append(f"{role:<7} {node['peer']:<14} {node['status']:<22} {node['exit_code']:<5} {reach:<6} {auth:<5} {missing}")
        lines.extend(f"  WARN [{node['peer']}]: {warn}" for warn in node.get("warnings") or [])
        remediations.extend((node["peer"], step) for step in node.get("remediation") or [])
    if remediations:
        lines.extend(["", "Remediation:", *(f"  - [{peer}] {step}" for peer, step in remediations)])
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SOCLens cross-machine peer build preflight check.")
    parser.add_argument("--only", choices=("all", "linux", "macos"), default="all")
    parser.add_argument("--linux-peer", default=os.environ.get("PEER_PIPELINE_LINUX_PEER", "justcatchy"))
    parser.add_argument("--macos-peer", default=os.environ.get("PEER_PIPELINE_MACOS_PEER", "macbook"))
    parser.add_argument("--hermes-home", default=None)
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--exec-timeout", type=float, default=60.0)
    parser.add_argument("--skip-remote-exec", action="store_true")
    parser.add_argument("--allow-unsigned", action="store_true")
    parser.add_argument("--require-bundles", default="")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--output", default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        linux_peer, macos_peer = contract.validate_peer_name(args.linux_peer), contract.validate_peer_name(args.macos_peer)
        require_bundles = contract.validate_bundles(args.require_bundles)
        if not (math.isfinite(args.timeout) and args.timeout > 0 and math.isfinite(args.exec_timeout) and args.exec_timeout > 0):
            raise ValueError("--timeout and --exec-timeout must be positive finite numbers")
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else int(contract.ExitCode.USAGE_ERROR)
    except ValueError as exc:
        print(f"Usage error: {contract.redact_text(str(exc))}", file=sys.stderr)
        return int(contract.ExitCode.USAGE_ERROR)

    try:
        hermes_home = contract.resolve_hermes_home(args.hermes_home)
        peers = contract.load_bot_peers(hermes_home)
    except (ValueError, OSError) as exc:
        print(f"Config error: {contract.redact_text(str(exc))}", file=sys.stderr)
        return int(contract.ExitCode.PEER_UNCONFIGURED)

    targets = [("linux", linux_peer), ("macos", macos_peer)] if args.only == "all" else (
        [("linux", linux_peer)] if args.only == "linux" else [("macos", macos_peer)]
    )
    nodes = {
        role: audit_node(
            role=role, peer_name=peer, hermes_home=hermes_home, peers=peers, timeout_s=args.timeout,
            exec_timeout_s=args.exec_timeout, dry_run=args.dry_run, skip_remote_exec=args.skip_remote_exec,
            allow_unsigned=args.allow_unsigned, require_bundles=require_bundles,
        )
        for role, peer in targets
    }
    overall = contract.aggregate_preflight_exit_code(n["exit_code"] for n in nodes.values())
    report = contract.redact_value({
        "schema": "peer_preflight_report",
        "schema_version": contract.SCHEMA_VERSION,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mode": "dry-run" if args.dry_run else ("http-only" if args.skip_remote_exec else "full"),
        "hermes_home": _display_hermes_home(hermes_home),
        "only": args.only,
        "allow_unsigned": bool(args.allow_unsigned),
        "require_bundles": require_bundles,
        "exit_code": int(overall),
        "status": "ok" if overall == contract.ExitCode.OK else overall.name.lower(),
        "nodes": nodes,
    })
    if args.output:
        try:
            _write_report_0600(Path(args.output).expanduser(), report)
        except (OSError, ValueError) as exc:
            print(f"Output write error: {contract.redact_text(str(exc))}", file=sys.stderr)
            return int(contract.ExitCode.USAGE_ERROR)
    print(json.dumps(report, indent=2, sort_keys=True) if args.json else format_human_summary(report))
    return int(overall)


if __name__ == "__main__":
    raise SystemExit(main())
