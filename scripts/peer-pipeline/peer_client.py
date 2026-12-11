"""Hardened stdlib HTTP probe and `hermes peer run` runner for peer pipeline."""

from __future__ import annotations

import contextlib
import http.client
import json
import math
import os
import re
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

try:
    from . import contract
except ImportError:  # pragma: no cover - direct script execution
    import contract  # type: ignore[no-redef]

MAX_HTTP_BODY_BYTES = 2 * 1024 * 1024
TERMINAL_RUN_STATUSES = frozenset({"completed", "failed", "stopped", "cancelled", "error"})
_APPROVAL_BLOCKED_RE = re.compile(
    r"(?i)(?:waiting\s+for\s+(?:user\s+)?approval|approval\s+(?:timeout|timed\s*out|required|denied|rejected|blocked)|"
    r"requires?\s+(?:user\s+)?approval|exec_ask|blocked\s+on\s+approval)"
)
_AUTH_ERROR_RE = re.compile(
    r"(?i)(?:\b(?:http\s*40[13]|unauthorized|forbidden|invalid\s+api\s+key|not\s+authenticated|unauthenticated|"
    r"sign\s+in\s+again|session\s+expired|re-?authenticate)\b|antigravity\s+cli\s+is\s+not\s+authenticated|"
    r"please\s+run\s+'?agy'?\b.*\blog\s+in\b|google\s+ai\s+ultra.*(?:rejected|sign[- ]?in|expired)|hermes\s+auth\s+add)"
)


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP 3xx redirects so Bearer credentials never cross origins."""

    def http_error_302(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any) -> Any:
        raise urllib.error.HTTPError(req.full_url, code, f"HTTP redirect blocked ({code})", headers, fp)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(req.full_url, code, f"HTTP redirect blocked ({code})", headers, fp)


def _check_pos_finite(value: float, label: str) -> float:
    val = float(value)
    if not math.isfinite(val) or val <= 0:
        raise ValueError(f"{label} must be a positive finite number")
    return val


def _validate_base_url(base_url: str) -> str:
    raw = (base_url or "").strip()
    if not raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        raise ValueError("Peer base URL must not contain whitespace or control characters")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Peer base URL must use http:// or https:// with a valid host")
    if parsed.username is not None or parsed.password is not None or parsed.params or parsed.query or parsed.fragment:
        raise ValueError("Peer base URL must not embed credentials, params, query, or fragment")
    port = parsed.port
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Peer base URL port out of range")
    return raw.rstrip("/")


def _build_opener() -> urllib.request.OpenerDirector:
    tls_ctx = ssl.create_default_context()
    tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return urllib.request.build_opener(NoRedirectHandler(), urllib.request.HTTPSHandler(context=tls_ctx))


def _http_get_json(
    url: str, *, api_key: str | None, timeout_s: float, opener: urllib.request.OpenerDirector
) -> tuple[int, dict[str, Any] | None, str | None]:
    headers = {"Accept": "application/json", "User-Agent": "soclens-peer-preflight/1.0"}
    if api_key is not None:
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in api_key):
            return 0, None, "Invalid Bearer API key format"
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status, raw = int(getattr(resp, "status", 200)), resp.read(MAX_HTTP_BODY_BYTES + 1)
            if len(raw) > MAX_HTTP_BODY_BYTES:
                return status, None, "Response exceeded maximum allowed size"
    except urllib.error.HTTPError as exc:
        if exc.fp is not None:
            with contextlib.suppress(OSError):
                exc.fp.close()
        return int(exc.code), None, contract.redact_text(f"HTTP {exc.code}: {exc.reason}")
    except ValueError:
        return 0, None, "HTTP request rejected due to invalid request or header format"
    except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as exc:
        return 0, None, contract.redact_text(str(exc))
    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return status, None, "Response was not valid JSON"
    return (status, parsed, None) if isinstance(parsed, dict) else (status, None, "Response JSON was not an object")


def _extract_provider_auth(options: dict[str, Any]) -> tuple[str, str, bool | None, bool | None]:
    provider, model = str(options.get("provider") or "").strip(), str(options.get("model") or "").strip()
    google_ultra_auth: bool | None = None
    active_auth: bool | None = None
    for entry in options.get("providers") or []:
        if not isinstance(entry, dict):
            continue
        slug = str(entry.get("slug") or entry.get("id") or entry.get("name") or "").strip().lower()
        auth = entry.get("authenticated")
        if isinstance(auth, bool):
            google_ultra_auth = auth if slug == "google-ai-ultra" else google_ultra_auth
            active_auth = auth if provider and slug == provider.lower() else active_auth
    return provider, model, google_ultra_auth, active_auth


def _probe_fail(peer: str, reachable: bool, status: str, exit_code: contract.ExitCode, diagnostic: str, endpoints: dict[str, Any]) -> dict[str, Any]:
    return contract.redact_value({"peer": peer, "reachable": reachable, "status": status, "exit_code": int(exit_code), "diagnostic": diagnostic, "endpoints": endpoints})


def probe_peer_http(peer_name: str, base_url: str, api_key: str, timeout_s: float = 8.0, *, role: str = "") -> dict[str, Any]:
    """Probe Hermes peer health, readiness, capabilities, and LLM provider auth."""
    valid_peer, timeout_val = contract.validate_peer_name(peer_name), _check_pos_finite(timeout_s, "timeout_s")
    try:
        base = _validate_base_url(base_url)
    except ValueError as exc:
        return _probe_fail(valid_peer, False, "unreachable", contract.ExitCode.PEER_UNREACHABLE, str(exc), {})

    opener, endpoints = _build_opener(), {}
    h_code, h_body, h_err = _http_get_json(f"{base}/health", api_key=None, timeout_s=timeout_val, opener=opener)
    endpoints["health"] = {"http_status": h_code, "ok": h_code == 200 and h_body is not None, "error": h_err}
    if h_code in (401, 403):
        return _probe_fail(valid_peer, True, "auth_pending", contract.ExitCode.PEER_AUTH_PENDING, f"Peer '{valid_peer}' rejected /health (HTTP {h_code})", endpoints)
    if h_code != 200 or h_body is None:
        return _probe_fail(valid_peer, False, "unreachable", contract.ExitCode.PEER_UNREACHABLE, h_err or f"Peer '{valid_peer}' failed /health (HTTP {h_code})", endpoints)

    probes = {
        "health_detailed": _http_get_json(f"{base}/health/detailed", api_key=api_key, timeout_s=timeout_val, opener=opener),
        "capabilities": _http_get_json(f"{base}/v1/capabilities", api_key=api_key, timeout_s=timeout_val, opener=opener),
        "model_options": _http_get_json(f"{base}/api/model/options", api_key=api_key, timeout_s=timeout_val, opener=opener),
    }
    for key, (code, body, err) in probes.items():
        endpoints[key] = {"http_status": code, "ok": code == 200 and body is not None, "error": err}

    if any(code in (401, 403) for code, _, _ in probes.values()):
        return _probe_fail(valid_peer, True, "auth_pending", contract.ExitCode.PEER_AUTH_PENDING, f"Peer '{valid_peer}' rejected Bearer key (HTTP 401/403); verify {contract.peer_key_env_name(valid_peer)}", endpoints)
    if any(code != 200 or body is None for code, body, _ in probes.values()):
        err_msg = next((err or f"HTTP {code}" for code, body, err in probes.values() if code != 200 or body is None), f"Peer '{valid_peer}' probe failed")
        return _probe_fail(valid_peer, False, "unreachable", contract.ExitCode.PEER_UNREACHABLE, err_msg, endpoints)

    d_body, c_body, m_body = probes["health_detailed"][1] or {}, probes["capabilities"][1] or {}, probes["model_options"][1] or {}
    checks = d_body.get("readiness", {}).get("checks", {}) if isinstance(d_body.get("readiness"), dict) else {}
    model_status = checks.get("model", {}).get("status") if isinstance(checks.get("model"), dict) else None
    gw_status = checks.get("gateway", {}).get("status") if isinstance(checks.get("gateway"), dict) else None
    disk_chk = checks.get("disk") if isinstance(checks.get("disk"), dict) else {}
    features = c_body.get("features") if isinstance(c_body.get("features"), dict) else {}
    idemp = features.get("runs_idempotency") if isinstance(features.get("runs_idempotency"), dict) else {}
    provider, model, google_ultra_auth, active_auth = _extract_provider_auth(m_body)

    auth_reasons: list[str] = []
    if model_status is not None and model_status != "ok":
        auth_reasons.append(f"readiness.checks.model.status is {model_status!r} (expected 'ok')")
    if active_auth is False:
        auth_reasons.append(f"active provider {provider!r} is not authenticated")
    if google_ultra_auth is False and active_auth is not True:
        auth_reasons.append(
            "MacBook Google AI Ultra OAuth sign-in is not authenticated (sign in on macbook Hermes)"
            if (role == "macos" or valid_peer == "macbook")
            else "google-ai-ultra provider is not authenticated"
        )

    is_auth_pending = bool(auth_reasons)
    return contract.redact_value({
        "peer": valid_peer, "reachable": True, "status": "auth_pending" if is_auth_pending else "ok",
        "exit_code": int(contract.ExitCode.PEER_AUTH_PENDING if is_auth_pending else contract.ExitCode.OK),
        "diagnostic": "; ".join(auth_reasons) if auth_reasons else "Peer HTTP health, capabilities, and provider auth OK",
        "version": (d_body or h_body).get("version"), "gateway_state": d_body.get("gateway_state"),
        "readiness": {"model_status": model_status, "gateway_status": gw_status, "disk": disk_chk},
        "capabilities": {"run_submission": bool(features.get("run_submission")), "runs_idempotency_durable": bool(idemp.get("durable")), "run_stop": bool(features.get("run_stop"))},
        "model_options": {"provider": provider or None, "model": model or None, "google_ai_ultra_authenticated": google_ultra_auth, "active_provider_authenticated": active_auth},
        "endpoints": endpoints,
    })


def _parse_json_obj(raw: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None
    except ValueError:
        return None


def _is_approval_blocked(*texts: str | None) -> bool:
    return any(bool(t and _APPROVAL_BLOCKED_RE.search(t)) for t in texts)


def _run_res(
    peer: str, key: str, started: float, *, ok: bool, status: str, run_id: str | None = None,
    output: str = "", error: str | None = None, approval_blocked: bool = False,
    auth_error: bool = False, timed_out: bool = False, stop_attempted: bool = False, stop_succeeded: bool | None = None,
) -> dict[str, Any]:
    return {
        "ok": ok, "peer": peer, "run_id": run_id, "idempotency_key": key, "status": status,
        "output": contract.redact_text(output), "error": contract.redact_text(error) if error else None,
        "approval_blocked": approval_blocked, "auth_error": auth_error, "timed_out": timed_out,
        "stop_attempted": stop_attempted, "stop_succeeded": stop_succeeded, "duration_s": round(time.monotonic() - started, 2),
    }


def run_peer_prompt(
    peer_name: str, prompt: str, *, hermes_home: Path, idempotency_key: str,
    timeout_s: float = 60.0, poll_interval_s: float = 2.0,
) -> dict[str, Any]:
    """Execute a remote prompt via `hermes peer run`, poll status, and stop on timeout."""
    valid_peer, valid_key = contract.validate_peer_name(peer_name), contract.validate_run_id(idempotency_key)
    timeout_val, poll_val = _check_pos_finite(timeout_s, "timeout_s"), _check_pos_finite(poll_interval_s, "poll_interval_s")
    child_env = {**os.environ, "HERMES_HOME": str(Path(hermes_home))}
    started = time.monotonic()
    deadline = started + timeout_val

    try:
        start_proc = subprocess.run(
            ["hermes", "peer", "run", valid_peer, "--json", "--idempotency-key", valid_key],
            input=prompt, text=True, capture_output=True, timeout=min(30.0, timeout_val), env=child_env, check=False,
        )
    except subprocess.TimeoutExpired:
        return _run_res(valid_peer, valid_key, started, ok=False, status="timeout", error="Timed out submitting `hermes peer run`", timed_out=True)
    except OSError as exc:
        return _run_res(valid_peer, valid_key, started, ok=False, status="exec_blocked", error=f"Unable to run hermes CLI: {exc}")

    start_obj = _parse_json_obj(start_proc.stdout) or {}
    raw_run_id = str(start_obj.get("run_id") or "").strip()
    if start_proc.returncode != 0 or not raw_run_id:
        err = (start_proc.stderr or start_proc.stdout or "hermes peer run failed").strip()
        return _run_res(valid_peer, valid_key, started, ok=False, status="failed", error=err, approval_blocked=_is_approval_blocked(err), auth_error=bool(_AUTH_ERROR_RE.search(err)))
    try:
        run_id = contract.validate_run_id(raw_run_id)
    except ValueError:
        return _run_res(valid_peer, valid_key, started, ok=False, status="failed", error="Peer returned invalid run_id")

    status, output, error = str(start_obj.get("status") or "started").strip().lower(), str(start_obj.get("output") or ""), str(start_obj.get("error") or "")

    while status not in TERMINAL_RUN_STATUSES:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            stop_ok = False
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                stop_ok = subprocess.run(["hermes", "peer", "stop", valid_peer, run_id, "--json"], text=True, capture_output=True, timeout=10.0, env=child_env, check=False).returncode == 0
            return _run_res(
                valid_peer, valid_key, started, ok=False, status="timeout", run_id=run_id, output=output,
                error=f"Peer run {run_id} timed out after {timeout_val:.1f}s (stop attempted)",
                approval_blocked=_is_approval_blocked(output, error), timed_out=True, stop_attempted=True, stop_succeeded=stop_ok,
            )

        time.sleep(min(poll_val, remaining))
        if (poll_left := deadline - time.monotonic()) <= 0:
            continue
        try:
            poll_proc = subprocess.run(["hermes", "peer", "status", valid_peer, run_id, "--json"], text=True, capture_output=True, timeout=min(15.0, poll_left), env=child_env, check=False)
        except subprocess.TimeoutExpired:
            continue
        except OSError as exc:
            error, status = str(exc), "failed"
            break

        poll_obj = _parse_json_obj(poll_proc.stdout)
        if poll_proc.returncode != 0 or poll_obj is None:
            err_msg = (poll_proc.stderr or poll_proc.stdout or "Failed to poll peer run status").strip()
            if _AUTH_ERROR_RE.search(err_msg):
                return _run_res(valid_peer, valid_key, started, ok=False, status="failed", run_id=run_id, error=err_msg, auth_error=True)
            error = err_msg
            continue
        status = str(poll_obj.get("status") or status).strip().lower()
        if poll_obj.get("output") is not None:
            output = str(poll_obj.get("output") or "")
        error = str(poll_obj.get("error") or "")

    approval_blocked = _is_approval_blocked(output, error)
    auth_error = bool(_AUTH_ERROR_RE.search(error) or (status != "completed" and _AUTH_ERROR_RE.search(output)))
    return _run_res(
        valid_peer, valid_key, started, ok=(status == "completed" and not approval_blocked),
        status=status, run_id=run_id, output=output, error=error or None,
        approval_blocked=approval_blocked, auth_error=auth_error,
    )
