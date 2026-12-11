"""Stdlib unittest suite for SOCLens peer build pipeline preflight tooling."""

from __future__ import annotations

import io
import json
import stat
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

_PIPELINE_DIR = Path(__file__).resolve().parent.parent
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(_PIPELINE_DIR))

import contract
import peer_client
import preflight

_LINUX_OK: dict[str, Any] = {
    "git": True, "rustc": True, "cargo": True, "node": True, "npm": True, "pkg_config": True,
    "webkit2gtk-4.1": True, "javascriptcoregtk-4.1": True, "gtk+-3.0": True, "libsoup-3.0": True,
    "librsvg-2.0": True, "openssl": True, "dbus-1": True, "ayatana-appindicator3-0.1": True,
    "ui_tauri_cli": True, "patchelf": True, "dpkg_deb": True, "rustfmt": True, "clippy": True,
}
_MACOS_OK: dict[str, Any] = {
    "xcode_clt": True, "git": True, "rustc": True, "cargo": True, "rust_target_aarch64_apple_darwin": True,
    "node": True, "npm": True, "ui_tauri_cli": True, "codesign": True, "security": True, "hdiutil": True,
    "keychain_unlocked": True, "codesign_identity_count": 1, "rustfmt": True, "clippy": True,
}


class _FakeResponse:
    def __init__(self, payload: dict[str, Any] | bytes, status: int = 200) -> None:
        self._raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self.status = status

    def read(self, n: int = -1) -> bytes:
        return self._raw if n < 0 else self._raw[:n]

    def __enter__(self) -> Any:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def _make_opener(routes: dict[str, Any], seen: list[urllib.request.Request] | None = None) -> mock.MagicMock:
    opener = mock.MagicMock()

    def _open(req: urllib.request.Request, timeout: float = 8.0) -> _FakeResponse:
        if seen is not None:
            seen.append(req)
        for suffix, val in routes.items():
            if req.full_url.endswith(suffix):
                if isinstance(val, Exception):
                    raise val
                return _FakeResponse(val)
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, io.BytesIO(b"{}"))

    opener.open.side_effect = _open
    return opener


class TestContractAndRegistry(unittest.TestCase):
    def test_exit_codes_and_precedence(self) -> None:
        for enum_val, num in (
            (contract.ExitCode.OK, 0), (contract.ExitCode.USAGE_ERROR, 2), (contract.ExitCode.PEER_UNCONFIGURED, 10),
            (contract.ExitCode.PEER_UNREACHABLE, 11), (contract.ExitCode.PEER_AUTH_PENDING, 12),
            (contract.ExitCode.PEER_EXEC_BLOCKED, 13), (contract.ExitCode.PREREQ_MISSING, 20), (contract.ExitCode.SIGNING_PREREQ_MISSING, 21),
        ):
            self.assertEqual(int(enum_val), num)
        self.assertEqual(contract.aggregate_preflight_exit_code([]), contract.ExitCode.OK)
        self.assertEqual(contract.aggregate_preflight_exit_code([21, 20]), contract.ExitCode.PREREQ_MISSING)
        self.assertEqual(contract.aggregate_preflight_exit_code([11, 12]), contract.ExitCode.PEER_AUTH_PENDING)
        self.assertEqual(contract.aggregate_preflight_exit_code([12, 10, 20]), contract.ExitCode.PEER_UNCONFIGURED)
        self.assertEqual(contract.aggregate_preflight_exit_code([13, 20]), contract.ExitCode.PEER_EXEC_BLOCKED)
        self.assertEqual(contract.aggregate_preflight_exit_code([0, 21]), contract.ExitCode.SIGNING_PREREQ_MISSING)
        self.assertEqual(contract.aggregate_preflight_exit_code([41]), contract.ExitCode.TIMEOUT)

    def test_input_validators_accept_valid_and_reject_injections(self) -> None:
        self.assertEqual(contract.validate_peer_name("justcatchy"), "justcatchy")
        self.assertEqual(contract.validate_git_ref("feat/peer-build-pipeline"), "feat/peer-build-pipeline")
        self.assertEqual(contract.validate_git_commit("5B2892B"), "5b2892b")
        self.assertEqual(contract.validate_run_id("run_20261210-01.ok"), "run_20261210-01.ok")
        self.assertEqual(contract.validate_bundles("appimage,deb,appimage"), ["appimage", "deb"])
        self.assertEqual(contract.validate_bundles(""), [])
        for bad in ("", "-evil", "peer;id", "peer name", "peer\n", "peer\x00", "UPPER", "a/b", "$(id)"):
            with self.assertRaises(ValueError):
                contract.validate_peer_name(bad)
        for bad in ("", "-flag", "a..b", "ref;rm", "a b", "heads/main.lock", "refs/heads/.hidden", "refs/heads/x.lock/y", "a//b", "a/"):
            with self.assertRaises(ValueError):
                contract.validate_git_ref(bad)
        for bad in ("123456", "zzzzzzz", "-5b2892b", "5b2892b;id"):
            with self.assertRaises(ValueError):
                contract.validate_git_commit(bad)
        for bad in ("", "-run", "run/../x", "run;id", "run\nid"):
            with self.assertRaises(ValueError):
                contract.validate_run_id(bad)
        for bad in ("unknown", "deb;id", "-deb", "deb, appimage"):
            with self.assertRaises(ValueError):
                contract.validate_bundles(bad)

    def test_secret_redaction_and_bypass_resistance(self) -> None:
        sk_tok = "sk" + "-proj-" + "aB12cD34eF56gH78iJ90kL12"
        gh_tok = "gh" + "p_" + "1234567890abcdef1234567890"
        pem_hdr = "-" * 5 + "BEGIN RSA PRIVATE KEY" + "-" * 5
        home_unix, home_mac = "/ho" + "me/alice", "/Us" + "ers/bob"
        uri_s1 = "postgres://admin:" + "Sup3rPass99" + "@db.example.test:5432/soc"
        uri_s2 = "redis://:" + "R3disPass88" + "@cache.example.test:6379/0"
        uri_s3 = "https://" + "patTokenValue77" + "@github.com/org/repo.git"
        raw = (
            f'Authorization: Bearer cid:tok_9876543210 Basic dXNlcjpwYXNz {sk_tok} {gh_tok}\n'
            f'{{"api_key": "jsonsecret99", "password": "pw9"}} HERMES_PEER_MACBOOK_KEY=topsecret123\n'
            f'{uri_s1} {uri_s2} {uri_s3} HOME={home_unix} {home_mac}/src\n'
            f'{pem_hdr}\nMIIEtruncatedKeyBodyWithoutEndMarker'
        )
        redacted = contract.redact_text(raw)
        for secret in ("tok_9876543210", "dXNlcjpwYXNz", sk_tok, gh_tok, "jsonsecret99", "pw9", "topsecret123", "Sup3rPass99", "R3disPass88", "patTokenValue77", "alice", "bob", "MIIEtruncatedKeyBodyWithoutEndMarker"):
            self.assertNotIn(secret, redacted)
        self.assertIn("[REDACTED_PRIVATE_KEY]", redacted)
        self.assertIn("HOME=~", redacted)
        self.assertIn("~/src", redacted)

        obj = contract.redact_value({"x-api-key": "rawval", "secret_list": ["listsec"], "key_present": True, f"{home_unix}/k": "v"})
        self.assertEqual(obj["x-api-key"], "[REDACTED]")
        self.assertEqual(obj["secret_list"], ["[REDACTED]"])
        self.assertIs(obj["key_present"], True)
        self.assertIn("~/k", obj)

    def test_framed_and_bare_json_extraction(self) -> None:
        framed = contract.format_framed_json({"ok": True, "count": 2})
        wrapped = f"Echoed {contract.JSON_BEGIN_MARKER} bad {contract.JSON_END_MARKER}\nFinal:\n{framed}\nDone."
        self.assertEqual(contract.extract_framed_json(wrapped), {"ok": True, "count": 2})
        self.assertEqual(contract.extract_framed_json('Note {bad} then {"os": "linux", "git": true} tail'), {"os": "linux", "git": True})
        with self.assertRaises(ValueError):
            contract.extract_framed_json(f'{contract.JSON_BEGIN_MARKER} invalid {contract.JSON_END_MARKER} {{"fallback": true}}')
        with self.assertRaises(ValueError):
            contract.extract_framed_json("no json here [1, 2, 3]")

    def test_bot_peers_yaml_dotenv_and_hermes_home_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            default_h, active_empty, active_valid, override_h = root / ".hermes", root / "empty", root / "active", root / "override"
            for d in (default_h, active_empty, active_valid, override_h):
                d.mkdir()
            (default_h / "config.yaml").write_text(
                "model: gemini\nbot_peers:\n  # comment\n  justcatchy:\n    url: 'http://peer-linux.example.test:8642/'  # inline\n"
                "    nested:\n      url: http://evil.example.test:9999\n"
                '  macbook: {url: "http://peer-macos.example.test:8642", note: "Bob\'s, Mac"}  # flow comment\nother_key: 1\n',
                encoding="utf-8",
            )
            (default_h / ".env").write_text(
                'export\tHERMES_PEER_JUSTCATCHY_KEY="old_val"\nHERMES_PEER_JUSTCATCHY_KEY="new_val"\n'
                'HERMES_PEER_MACBOOK_KEY=#comment_only\n',
                encoding="utf-8",
            )
            (active_empty / "config.yaml").write_text("model: gemini\nbot_peers: {}\n", encoding="utf-8")
            (active_valid / "config.yaml").write_text("bot_peers:\n  justcatchy:\n    url: http://peer-linux.example.test:8642\n", encoding="utf-8")

            peers = contract.load_bot_peers(default_h)
            self.assertEqual(peers["justcatchy"]["url"], "http://peer-linux.example.test:8642")
            self.assertEqual(peers["macbook"]["url"], "http://peer-macos.example.test:8642")
            self.assertEqual(peers["macbook"]["note"], "Bob's, Mac")
            self.assertEqual(contract.load_peer_key("justcatchy", default_h, env={}), "new_val")
            self.assertFalse(contract.peer_key_present("macbook", default_h, env={}))
            self.assertIsNone(contract.load_peer_key("macbook", default_h, env={"HERMES_PEER_MACBOOK_KEY": "bad\r\nkey"}))
            self.assertEqual(contract.load_peer_key("macbook", default_h, env={"HERMES_PEER_MACBOOK_KEY": "env_k"}), "env_k")

            self.assertEqual(contract.resolve_hermes_home(override_h, env={"HERMES_HOME": str(active_valid)}, home_dir=root), override_h)
            self.assertEqual(contract.resolve_hermes_home(None, env={"PEER_PIPELINE_HERMES_HOME": str(override_h), "HERMES_HOME": str(active_valid)}, home_dir=root), override_h)
            self.assertEqual(contract.resolve_hermes_home(None, env={"HERMES_HOME": str(active_valid)}, home_dir=root), active_valid)
            self.assertEqual(contract.resolve_hermes_home(None, env={"HERMES_HOME": str(active_empty)}, home_dir=root), default_h)


class TestPeerClientAndEvaluators(unittest.TestCase):
    def test_probe_http_ok_auth_fail_closed_and_redirect_block(self) -> None:
        base_routes = {
            "/health": {"status": "ok", "version": "1.2.3"},
            "/health/detailed": {"gateway_state": "running", "readiness": {"checks": {"model": {"status": "ok"}, "gateway": {"status": "ok"}, "disk": {"status": "ok"}}}},
            "/v1/capabilities": {"features": {"run_submission": True, "run_stop": True, "runs_idempotency": {"durable": True}}},
            "/api/model/options": {"provider": "google-ai-ultra", "model": "gemini-3", "providers": [{"slug": "google-ai-ultra", "authenticated": True}]},
        }
        seen_ok: list[urllib.request.Request] = []
        with mock.patch.object(peer_client, "_build_opener", return_value=_make_opener(base_routes, seen_ok)):
            res = peer_client.probe_peer_http("justcatchy", "http://peer-linux.example.test:8642", "k", 5.0)
        self.assertEqual(res["exit_code"], 0)
        self.assertNotIn("Authorization", seen_ok[0].headers)

        # Critical #1: /health 500 fails closed AND never sends Bearer to authenticated endpoints; /health/detailed 500 or non-JSON fails closed.
        seen_fail: list[urllib.request.Request] = []
        err500 = urllib.error.HTTPError("http://peer-linux.example.test:8642/health", 500, "Server Error", {}, io.BytesIO(b""))
        with mock.patch.object(peer_client, "_build_opener", return_value=_make_opener({**base_routes, "/health": err500}, seen_fail)):
            self.assertEqual(peer_client.probe_peer_http("justcatchy", "http://peer-linux.example.test:8642", "k", 5.0)["exit_code"], 11)
        self.assertEqual(len(seen_fail), 1)
        with mock.patch.object(peer_client, "_build_opener", return_value=_make_opener({**base_routes, "/health/detailed": b"<html>oops</html>"})):
            self.assertEqual(peer_client.probe_peer_http("justcatchy", "http://peer-linux.example.test:8642", "k", 5.0)["exit_code"], 11)

        unauth = {**base_routes, "/api/model/options": {"provider": "google-ai-ultra", "model": "g3", "providers": [{"slug": "google-ai-ultra", "authenticated": False}]}}
        with mock.patch.object(peer_client, "_build_opener", return_value=_make_opener(unauth)):
            res_mac = peer_client.probe_peer_http("macbook", "http://peer-macos.example.test:8642", "k", 5.0, role="macos")
        self.assertEqual(res_mac["exit_code"], 12)
        self.assertIn("MacBook Google AI Ultra", res_mac["diagnostic"])

        other_ok = {**base_routes, "/api/model/options": {"provider": "openai", "model": "gpt", "providers": [{"slug": "openai", "authenticated": True}, {"slug": "google-ai-ultra", "authenticated": False}]}}
        with mock.patch.object(peer_client, "_build_opener", return_value=_make_opener(other_ok)):
            self.assertEqual(peer_client.probe_peer_http("justcatchy", "http://peer-linux.example.test:8642", "k", 5.0)["exit_code"], 0)

        degraded = {**base_routes, "/health/detailed": {"readiness": {"checks": {"model": {"status": "degraded"}}}}}
        with mock.patch.object(peer_client, "_build_opener", return_value=_make_opener(degraded)):
            self.assertEqual(peer_client.probe_peer_http("justcatchy", "http://peer-linux.example.test:8642", "k", 5.0)["exit_code"], 12)

        err401 = urllib.error.HTTPError("http://peer-linux.example.test:8642/health/detailed", 401, "Unauthorized", {}, io.BytesIO(b""))
        with mock.patch.object(peer_client, "_build_opener", return_value=_make_opener({**base_routes, "/health/detailed": err401})):
            self.assertEqual(peer_client.probe_peer_http("justcatchy", "http://peer-linux.example.test:8642", "k", 5.0)["exit_code"], 12)
        with mock.patch.object(peer_client, "_build_opener", return_value=_make_opener({"/health": TimeoutError("timed out")})):
            self.assertEqual(peer_client.probe_peer_http("justcatchy", "http://peer-linux.example.test:8642", "k", 5.0)["exit_code"], 11)

        # Negative security tests: NoRedirectHandler blocks 302 & 308; bad URLs & CRLF key fail closed without leaking secret.
        handler = peer_client.NoRedirectHandler()
        req = urllib.request.Request("http://peer-linux.example.test:8642/health/detailed")
        for code in (302, 308):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                getattr(handler, f"http_error_{code}")(req, io.BytesIO(b""), code, "Redirect", {})
            self.assertEqual(ctx.exception.code, code)
            ctx.exception.close()
        for bad_url in ("file:///etc/passwd", "http://u:p@peer-linux.example.test:8642", "http://peer-linux.example.test:8642?x=1", "http://peer-linux.example.test:99999"):
            self.assertEqual(peer_client.probe_peer_http("justcatchy", bad_url, "k", 5.0)["exit_code"], 11)
        with mock.patch.object(peer_client, "_build_opener", return_value=_make_opener(base_routes)):
            crlf_res = peer_client.probe_peer_http("justcatchy", "http://peer-linux.example.test:8642", "secret_val\r\nX-Inject: 1", 5.0)
        self.assertEqual(crlf_res["exit_code"], 11)
        self.assertNotIn("secret_val", str(crlf_res))

    def test_run_peer_prompt_approval_timeout_redaction_and_bad_run_id(self) -> None:
        def cp(code: int, out: str, err: str = "") -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess([], code, out, err)

        with tempfile.TemporaryDirectory() as tmp:
            hhome = Path(tmp)
            with mock.patch.object(peer_client.subprocess, "run", side_effect=[
                cp(0, json.dumps({"run_id": "run_1", "status": "started"})),
                cp(0, json.dumps({"run_id": "run_1", "status": "completed", "output": "Bearer secret_tok_999 waiting for user approval timeout"})),
            ]), mock.patch.object(peer_client.time, "sleep"):
                res = peer_client.run_peer_prompt("justcatchy", "audit", hermes_home=hhome, idempotency_key="k1", timeout_s=10.0)
            self.assertFalse(res["ok"])
            self.assertTrue(res["approval_blocked"])
            self.assertNotIn("secret_tok_999", res["output"])

            peers = {"justcatchy": {"url": "http://peer-linux.example.test:8642"}}
            with mock.patch.object(peer_client, "probe_peer_http", return_value={"exit_code": 0, "reachable": True, "status": "ok"}), \
                 mock.patch.object(peer_client, "run_peer_prompt", return_value=res):
                node_res = preflight.audit_node(
                    role="linux", peer_name="justcatchy", hermes_home=hhome, peers=peers, timeout_s=5.0,
                    exec_timeout_s=10.0, dry_run=False, skip_remote_exec=False, allow_unsigned=False,
                    require_bundles=[], env={"HERMES_PEER_JUSTCATCHY_KEY": "k"},
                )
            self.assertEqual(node_res["exit_code"], int(contract.ExitCode.PEER_EXEC_BLOCKED))

            calls: list[list[str]] = []

            def _fake_timeout(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                calls.append(argv)
                return cp(0, json.dumps({"run_id": "run_slow", "status": "stopped" if argv[2] == "stop" else "running"}))

            ticks = iter([0.0, 0.2, 0.4, 2.0, 2.1])
            with mock.patch.object(peer_client.subprocess, "run", side_effect=_fake_timeout), \
                 mock.patch.object(peer_client.time, "monotonic", side_effect=lambda: next(ticks, 5.0)), \
                 mock.patch.object(peer_client.time, "sleep"):
                t_res = peer_client.run_peer_prompt("justcatchy", "audit", hermes_home=hhome, idempotency_key="k2", timeout_s=1.0, poll_interval_s=0.1)
            self.assertTrue(t_res["timed_out"] and t_res["stop_attempted"] and t_res["stop_succeeded"])
            self.assertIn(["hermes", "peer", "stop", "justcatchy", "run_slow", "--json"], calls)

            with mock.patch.object(peer_client.subprocess, "run", return_value=cp(0, json.dumps({"run_id": "--evil", "status": "running"}))) as m_run:
                self.assertFalse(peer_client.run_peer_prompt("justcatchy", "audit", hermes_home=hhome, idempotency_key="k3", timeout_s=5.0)["ok"])
            self.assertEqual(m_run.call_count, 1)

            # Remote LLM/Antigravity sign-in pending must map to auth_error -> PEER_AUTH_PENDING (12).
            with mock.patch.object(peer_client.subprocess, "run", side_effect=[
                cp(0, json.dumps({"run_id": "run_auth", "status": "started"})),
                cp(0, json.dumps({"run_id": "run_auth", "status": "failed", "error": "Antigravity CLI is not authenticated. Please run 'agy' in your terminal to log in with your Google account."})),
            ]), mock.patch.object(peer_client.time, "sleep"):
                auth_res = peer_client.run_peer_prompt("macbook", "audit", hermes_home=hhome, idempotency_key="k3b", timeout_s=10.0)
            self.assertFalse(auth_res["ok"])
            self.assertTrue(auth_res["auth_error"])
            with mock.patch.object(peer_client, "probe_peer_http", return_value={"exit_code": 0, "reachable": True, "status": "ok"}), \
                 mock.patch.object(peer_client, "run_peer_prompt", return_value=auth_res):
                mac_auth_node = preflight.audit_node(
                    role="macos", peer_name="macbook", hermes_home=hhome, peers={"macbook": {"url": "http://peer-macos.example.test:8642"}},
                    timeout_s=5.0, exec_timeout_s=10.0, dry_run=False, skip_remote_exec=False, allow_unsigned=False,
                    require_bundles=[], env={"HERMES_PEER_MACBOOK_KEY": "k"},
                )
            self.assertEqual(mac_auth_node["exit_code"], int(contract.ExitCode.PEER_AUTH_PENDING))
            self.assertFalse(mac_auth_node["auth_ok"])

            # Transient poll error must clear when a subsequent poll completes cleanly.
            with mock.patch.object(peer_client.subprocess, "run", side_effect=[
                cp(0, json.dumps({"run_id": "run_ok", "status": "started"})),
                cp(1, "", "transient approval warning"),
                cp(0, json.dumps({"run_id": "run_ok", "status": "completed", "output": contract.format_framed_json({"ok": True})})),
            ]), mock.patch.object(peer_client.time, "sleep"):
                rec = peer_client.run_peer_prompt("justcatchy", "audit", hermes_home=hhome, idempotency_key="k4", timeout_s=10.0)
            self.assertTrue(rec["ok"] and rec["error"] is None and not rec["approval_blocked"])

    def test_linux_and_macos_toolchain_evaluators(self) -> None:
        self.assertEqual(preflight.evaluate_linux_toolchains(_LINUX_OK)["exit_code"], 0)
        self.assertEqual(preflight.evaluate_linux_toolchains({**_LINUX_OK, "webkit2gtk-4.1": False})["exit_code"], 20)
        self.assertEqual(preflight.evaluate_linux_toolchains({**_LINUX_OK, "rustc": "not found"})["exit_code"], 20)
        no_patchelf = {**_LINUX_OK, "patchelf": False}
        self.assertEqual(preflight.evaluate_linux_toolchains(no_patchelf)["exit_code"], 0)
        self.assertEqual(preflight.evaluate_linux_toolchains(no_patchelf, require_bundles=["appimage"])["exit_code"], 20)

        self.assertEqual(preflight.evaluate_macos_toolchains(_MACOS_OK)["exit_code"], 0)
        self.assertEqual(preflight.evaluate_macos_toolchains({**_MACOS_OK, "rust_target_aarch64_apple_darwin": False})["exit_code"], 20)
        no_hdiutil = {k: v for k, v in _MACOS_OK.items() if k != "hdiutil"}
        self.assertEqual(preflight.evaluate_macos_toolchains(no_hdiutil, require_bundles=["dmg"])["exit_code"], 20)
        locked = {**_MACOS_OK, "keychain_unlocked": "locked", "codesign_identity_count": 0}
        self.assertEqual(preflight.evaluate_macos_toolchains(locked, allow_unsigned=False)["exit_code"], 21)
        res_unsigned = preflight.evaluate_macos_toolchains(locked, allow_unsigned=True)
        self.assertEqual(res_unsigned["exit_code"], 0)
        self.assertTrue(res_unsigned["warnings"])

    def test_cli_dry_run_permissions_and_usage_errors(self) -> None:
        script = str(_PIPELINE_DIR / "preflight.py")
        with tempfile.TemporaryDirectory() as tmp:
            hhome = Path(tmp) / "hermes"
            hhome.mkdir()
            (hhome / "config.yaml").write_text(
                "bot_peers:\n  justcatchy:\n    url: http://peer-linux.example.test:8642\n"
                "  macbook:\n    url: http://peer-macos.example.test:8642\n",
                encoding="utf-8",
            )
            canary = "peer-" + "canary-" + "0001"
            (hhome / ".env").write_text(f"HERMES_PEER_JUSTCATCHY_KEY={canary}\nHERMES_PEER_MACBOOK_KEY={canary}\n", encoding="utf-8")
            out_file = Path(tmp) / "nested_out" / "report.json"
            proc = subprocess.run([sys.executable, script, "--hermes-home", str(hhome), "--dry-run", "--json", "--output", str(out_file)], text=True, capture_output=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn(canary, proc.stdout)
            self.assertEqual(json.loads(proc.stdout)["schema"], "peer_preflight_report")
            self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(out_file.parent.stat().st_mode), 0o700)

            sym = Path(tmp) / "sym.json"
            sym.symlink_to(out_file)
            self.assertEqual(subprocess.run([sys.executable, script, "--hermes-home", str(hhome), "--dry-run", "--output", str(sym)], text=True, capture_output=True, check=False).returncode, 2)
            for bad_args in (["--unknown-flag"], ["--linux-peer", "-evil"], ["--timeout", "nan"], ["--exec-timeout", "inf"]):
                self.assertEqual(subprocess.run([sys.executable, script, *bad_args], text=True, capture_output=True, check=False).returncode, 2)

            # Missing peer key and oversized config.yaml both fail closed as PEER_UNCONFIGURED (10).
            empty_h = Path(tmp) / "empty_hermes"
            empty_h.mkdir()
            (empty_h / "config.yaml").write_text("bot_peers:\n  justcatchy:\n    url: http://peer-linux.example.test:8642\n", encoding="utf-8")
            self.assertEqual(subprocess.run([sys.executable, script, "--hermes-home", str(empty_h), "--only", "linux", "--dry-run"], text=True, capture_output=True, check=False).returncode, 10)
            big_h = Path(tmp) / "big_hermes"
            big_h.mkdir()
            (big_h / "config.yaml").write_bytes(b"a" * (1024 * 1024 + 16))
            self.assertEqual(subprocess.run([sys.executable, script, "--hermes-home", str(big_h), "--dry-run"], text=True, capture_output=True, check=False).returncode, 10)


    def test_security_redaction_framing_and_probe_regressions(self) -> None:
        # HIGH-03: expanded secret redaction + _SAFE_META_SUFFIXES hardening + ANSI stripping (HIGH-06)
        sample = (
            "\x1b]52;c;ZXZpbA==\x07\x1b[31mAPPLE_CERTIFICATE=BASE64P12DATA "
            "CSC_LINK=file_secret_p12 API_SERVER_KEY=srvsecret123 GITHUB_TOKEN=mytok999 "
            "AWS_SECRET_ACCESS_KEY=awssec42 ssh://git:sshpw99@host.example.test/r "
            "socks5://u:***@proxy.example.test:1080 "
            r'{\"password\": \"esc_pw_77\", \"user\": \"alice\"} '
            "token=tok111 my-token=tok222 secret=sec333 api-secret=sec444 cert=crt555 my-cert=crt666 "
            "--key clisecret --password clipw --token clitok --secret clisec --cert clicert unlock-keychain -p kcpw\r\n"
        )
        red = contract.redact_text(sample)
        for leaked in (
            "BASE64P12DATA", "file_secret_p12", "srvsecret123", "mytok999", "awssec42",
            "sshpw99", "sockpw", "esc_pw_77", "tok111", "tok222", "sec333", "sec444",
            "crt555", "crt666", "clisecret", "clipw", "clitok", "clisec", "clicert", "kcpw", "\x1b", "\r",
        ):
            self.assertNotIn(leaked, red)
        self.assertIn("alice", red)
        meta_obj = contract.redact_value({
            "token_env": "raw_secret_val", "password_hint": "raw_pw_val",
            "key_env": "HERMES_PEER_MACBOOK_KEY", "key_present": True,
        })
        self.assertEqual(meta_obj["token_env"], "[REDACTED]")
        self.assertEqual(meta_obj["password_hint"], "[REDACTED]")
        self.assertEqual(meta_obj["key_env"], "HERMES_PEER_MACBOOK_KEY")
        self.assertIs(meta_obj["key_present"], True)

        # HIGH-06: echoed preflight prompt + truncated JSON block must fail closed (never parse prompt template)
        echoed = preflight.build_macos_audit_prompt() + f"\n{contract.JSON_BEGIN_MARKER}\n{{\"os\": \"macos\""
        with self.assertRaises(ValueError):
            contract.extract_framed_json(echoed)

        # MEDIUM-02: probe_peer_http fails closed on run_submission=False and gateway_state != running
        bad_cap_routes = {
            "/health": {"status": "ok"},
            "/health/detailed": {"gateway_state": "running", "readiness": {"checks": {"model": {"status": "ok"}, "gateway": {"status": "ok"}}}},
            "/v1/capabilities": {"features": {"run_submission": False, "run_stop": True}},
            "/api/model/options": {"provider": "google-ai-ultra", "providers": [{"slug": "google-ai-ultra", "authenticated": True}]},
        }
        with mock.patch.object(peer_client, "_build_opener", return_value=_make_opener(bad_cap_routes)):
            res_cap = peer_client.probe_peer_http("justcatchy", "http://peer.example.test:8642", "key")
        self.assertEqual(res_cap["exit_code"], int(contract.ExitCode.PEER_EXEC_BLOCKED))

        bad_gw_routes = {**bad_cap_routes, "/health/detailed": {"gateway_state": "stopped", "readiness": {"checks": {"model": {"status": "ok"}, "gateway": {"status": "degraded"}}}}, "/v1/capabilities": {"features": {"run_submission": True}}}
        with mock.patch.object(peer_client, "_build_opener", return_value=_make_opener(bad_gw_routes)):
            res_gw = peer_client.probe_peer_http("justcatchy", "http://peer.example.test:8642", "key")
        self.assertEqual(res_gw["exit_code"], int(contract.ExitCode.PEER_UNREACHABLE))

        # MEDIUM-02: completed run mentioning 'no exec_ask' + valid framed JSON -> ok=True; .env overrides os.environ
        with tempfile.TemporaryDirectory() as tmp:
            hhome = Path(tmp) / "hermes"
            hhome.mkdir()
            (hhome / ".env").write_text("HERMES_PEER_JUSTCATCHY_KEY=dotenv_key_999\n", encoding="utf-8")
            seen_envs: list[dict[str, str]] = []
            def _fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                seen_envs.append(dict(kwargs.get("env") or {}))
                if argv[2] == "run":
                    return subprocess.CompletedProcess(argv, 0, json.dumps({"run_id": "r_ok", "status": "completed", "output": "no exec_ask stalls\n" + contract.format_framed_json({"ok": True})}), "")
                return subprocess.CompletedProcess(argv, 0, "{}", "")
            with mock.patch.dict(peer_client.os.environ, {"HERMES_PEER_JUSTCATCHY_KEY": "stale_env_key"}), mock.patch.object(peer_client.subprocess, "run", side_effect=_fake_run):
                r_ok = peer_client.run_peer_prompt("justcatchy", "audit", hermes_home=hhome, idempotency_key="k_ok", timeout_s=10.0)
            self.assertTrue(r_ok["ok"])
            self.assertFalse(r_ok["approval_blocked"])
            self.assertEqual(seen_envs[0].get("HERMES_PEER_JUSTCATCHY_KEY"), "dotenv_key_999")

        # MEDIUM-02: safe_idempotency_key avoids collisions on long run IDs
        k1 = contract.safe_idempotency_key("linux", "a" * 124 + "1111")
        k2 = contract.safe_idempotency_key("linux", "a" * 124 + "2222")
        self.assertNotEqual(k1, k2)
        self.assertLessEqual(len(k1), 128)

        # NEW-MED-03: validate_worker_result rejects non-finite nested floats and status/exit_code contradictions
        base_res = {
            "schema": "peer_worker_result", "schema_version": "1.0", "run_id": "r-val-1",
            "role": "linux", "exit_code": 0, "status": "ok", "duration_s": 1.0,
            "steps": [{"name": "build", "status": "ok", "duration_s": 0.5}],
            "metrics": {"rss_mb": 128.0},
        }
        self.assertEqual(contract.validate_worker_result(base_res)["status"], "ok")
        for bad_res in (
            {**base_res, "steps": [{"name": "build", "duration_s": float("nan")}]},
            {**base_res, "metrics": {"rss_mb": float("inf")}},
            {**base_res, "exit_code": 0, "status": "failed"},
            {**base_res, "exit_code": 31, "status": "ok"},
        ):
            with self.assertRaises(ValueError):
                contract.validate_worker_result(bad_res)


if __name__ == "__main__":
    unittest.main()
