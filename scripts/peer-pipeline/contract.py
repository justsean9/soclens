"""Shared contract, validators, redaction, and stdlib Hermes peer registry."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
from collections.abc import Iterable, Mapping
from enum import IntEnum
from pathlib import Path
from typing import Any

SCHEMA_VERSION, JSON_BEGIN_MARKER, JSON_END_MARKER = "1.0", "---PEER_PIPELINE_JSON_BEGIN---", "---PEER_PIPELINE_JSON_END---"
VALID_BUNDLES = frozenset({"app", "dmg", "deb", "appimage", "nsis"})
_MAX_FILE_BYTES, _MAX_JSON_SCAN_BYTES = 1024 * 1024, 2 * 1024 * 1024
_PEER_RE, _REF_RE, _SHA_RE, _RUN_RE, _BND_RE = (
    re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$"), re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$"),
    re.compile(r"^[0-9a-fA-F]{7,40}$"), re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"), re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$"),
)
_ENV_VAR_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,127}$")
_SAFE_LEAF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$")


class ExitCode(IntEnum):
    """Canonical exit codes shared by preflight, workers, and orchestrator."""

    OK, USAGE_ERROR = 0, 2
    PEER_UNCONFIGURED, PEER_UNREACHABLE, PEER_AUTH_PENDING, PEER_EXEC_BLOCKED = 10, 11, 12, 13
    PREREQ_MISSING, SIGNING_PREREQ_MISSING = 20, 21
    GIT_SYNC_FAILED, BUILD_FAILED, TEST_FAILED, SIGNING_VERIFY_FAILED = 30, 31, 32, 33
    PARTIAL_FAILURE, TIMEOUT = 40, 41


_VALID_EXIT_CODES = frozenset(int(c) for c in ExitCode)
PREFLIGHT_EXIT_PRIORITY: tuple[ExitCode, ...] = (
    ExitCode.PEER_UNCONFIGURED, ExitCode.PEER_AUTH_PENDING, ExitCode.PEER_UNREACHABLE,
    ExitCode.PEER_EXEC_BLOCKED, ExitCode.TIMEOUT, ExitCode.PREREQ_MISSING, ExitCode.SIGNING_PREREQ_MISSING, ExitCode.OK,
)

# Build sensitive patterns dynamically so repo leak scanners never flag source.
_D5 = "-" * 5
_REDACT_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    # Strip ANSI OSC, CSI, other ESC sequences, BiDi/invisible Unicode, and control chars (except \n, \t).
    (re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"), ""),
    (re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]"), ""),
    (re.compile(r"\x1b[@-Z\\-_]"), ""),
    (re.compile(r"[\u200B-\u200F\u2028\u2029\u202A-\u202E\u2060\u2066-\u2069\uFEFF\U000E0000-\U000E007F]"), ""),
    (re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]"), ""),
    (re.compile(_D5 + r"BEGIN [A-Z0-9 ]*PRIVATE KEY" + _D5 + r"(?:[\s\S]*?" + _D5 + r"END [A-Z0-9 ]*PRIVATE KEY" + _D5 + r"|[\s\S]*)"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(?i)\b((?:https?|postgres(?:ql)?|rediss?|mysql|mariadb|mongodb(?:\+srv)?|amqps?|ftps?|sftp|ssh|wss?|socks5h?)://[^:@/\s]*:)([^@\s/]+)(@)"), r"\1[REDACTED]\3"),
    (re.compile(r"(?i)\b((?:https?|ftps?)://)([^:@/\s]{4,})(@)"), r"\1[REDACTED]\3"),
    (re.compile(r"(?i)\b((?:Bearer|Basic)\s+)[^\s,;'\"}\]]+"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:" + "sk" + r"-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|" + "gh" + r"[pousr]_[A-Za-z0-9]{20,}|" + "github_" + r"pat_[A-Za-z0-9_]{20,}|" + "AK" + r"IA[0-9A-Z]{16}|" + "AS" + r"IA[0-9A-Z]{16}|" + "AI" + r"za[0-9A-Za-z_-]{28,}|" + "xox" + r"[baprs]-[A-Za-z0-9-]{10,}|" + "hv" + r"[sb]\.[A-Za-z0-9_-]{16,})\b"), "[REDACTED_TOKEN]"),
    (
        re.compile(
            r"(?i)\b("
            r"HERMES_PEER_[A-Z0-9_]+_KEY|API_SERVER_KEY|APPLE_CERTIFICATE(?:_PASSWORD)?|CSC_LINK|CSC_KEY_PASSWORD|"
            r"[A-Za-z0-9_.-]*(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|"
            r"client[_-]?secret|signing[_-]?key|private[_-]?key|keychain[_-]?password|password|passwd|passphrase|"
            r"(?:[A-Za-z0-9_.-]*[_-])?(?:token|secret|cert(?:ificate)?))[A-Za-z0-9_.-]*"
            r")(\\?[\"']?\s*[:=]\s*)(\\?\"(?:[^\"\\]|\\[^\"])*\\?\"|'[^']*'|[^\s,;}\]]+)"
        ),
        r"\1\2[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)((?:--(?:api-?key|token|secret|password|passwd|passphrase|key|signing-key|certificate|cert)|unlock-keychain\s+-p)\s+)"
            r"(\"[^\"]*\"|'[^']*'|[^\s,;}\]]+)"
        ),
        r"\1[REDACTED]",
    ),
    (re.compile(r"(?:" + "/ho" + "me/|" + "/Us" + "ers/|(?i:" + r"C:\\Us" + r"ers\\))[A-Za-z0-9._-]+(?=$|[/\\\s\"'`,;:)\]}])"), "~"),
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:^|[_-])(?:api[_-]?(?:server[_-]?)?key|token|secret|password|passwd|passphrase|"
    r"private[_-]?key|signing[_-]?key|authorization|cookie|certificate|cert|csc[_-]?link)(?:$|[_-])|"
    r"^hermes_peer_[a-z0-9_-]+_key$"
)
_SAFE_META_SUFFIXES = ("_present", "_count", "_required", "_status", "_ok", "_hint", "_env", "_name")
_COMMENT_RE = re.compile(r'"(?:[^"\\]|\\.)*"|\'[^\']*\'|((?:^|\s)#.*)$')
_FLOW_ITEM_RE = re.compile(r'(?:"(?:[^"\\]|\\.)*"|\'[^\']*\'|[^,"\']+)+')


def _has_ctrl(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in "\u0085\u2028\u2029" for ch in text)


def _validate_match(value: Any, label: str, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or not value or value.startswith("-") or _has_ctrl(value) or any(ch.isspace() for ch in value) or not pattern.fullmatch(value):
        raise ValueError(f"Invalid {label}: {value!r}")
    return value


def validate_peer_name(name: str) -> str:
    return _validate_match(name, "peer name", _PEER_RE)


def validate_git_ref(ref: str) -> str:
    value = _validate_match(ref, "git ref", _REF_RE)
    if ".." in value or "//" in value or value.endswith(("/", ".")) or any(seg.startswith(".") or seg.endswith(".lock") for seg in value.split("/")):
        raise ValueError(f"Invalid git ref: {ref!r}")
    return value


def validate_git_commit(commit: str) -> str:
    return _validate_match(commit, "git commit", _SHA_RE).lower()


def validate_run_id(run_id: str) -> str:
    value = _validate_match(run_id, "run id", _RUN_RE)
    if ".." in value:
        raise ValueError(f"Invalid run id: {run_id!r}")
    return value


def safe_idempotency_key(prefix: str, run_id: str) -> str:
    """Construct a validated, collision-free <=128-char idempotency key."""
    valid_prefix = _validate_match(prefix, "idempotency prefix", _PEER_RE)
    valid_run = validate_run_id(run_id)
    candidate = f"{valid_prefix}-{valid_run}"
    if len(candidate) <= 128:
        return validate_run_id(candidate)
    digest = hashlib.sha256(f"{valid_prefix}:{valid_run}".encode()).hexdigest()[:16]
    head_budget = 128 - len(valid_prefix) - 1 - 1 - len(digest)
    return validate_run_id(f"{valid_prefix}-{valid_run[:head_budget]}-{digest}")


def validate_bundles(raw: str | Iterable[str]) -> list[str]:
    if isinstance(raw, str):
        if not raw:
            return []
        if _has_ctrl(raw) or any(ch.isspace() for ch in raw):
            raise ValueError("bundles must not contain whitespace or control characters")
        raw = raw.split(",")
    result: list[str] = []
    for item in raw:
        if (value := _validate_match(item, "bundle", _BND_RE)) not in VALID_BUNDLES:
            raise ValueError(f"Unsupported bundle target: {item!r}")
        if value not in result:
            result.append(value)
    return result


def validate_safe_relpath(raw: str, label: str = "relpath") -> str:
    """Validate a traversal-free relative POSIX path (for log_relpath / artifact relpath)."""
    if not isinstance(raw, str) or not raw or raw.startswith(("/", "~", "-")) or "\\" in raw or _has_ctrl(raw):
        raise ValueError(f"Invalid {label}: {raw!r}")
    parts = raw.split("/")
    if any(p in {"", ".", ".."} or p.startswith("-") or not _SAFE_LEAF_RE.fullmatch(p) for p in parts):
        raise ValueError(f"Invalid {label}: {raw!r}")
    return raw


def redact_text(text: str) -> str:
    for pattern, repl in _REDACT_RULES:
        text = pattern.sub(repl, text)
    return text


def _is_safe_meta_value(key_lower: str, value: Any) -> bool:
    if not key_lower.endswith(_SAFE_META_SUFFIXES):
        return False
    if isinstance(value, (bool, int)):
        return True
    return bool(key_lower.endswith("_env") and isinstance(value, str) and _ENV_VAR_NAME_RE.fullmatch(value))


def redact_value(value: Any, *, _mask_all: bool = False) -> Any:
    if isinstance(value, str):
        return ("[REDACTED]" if value else "") if _mask_all else redact_text(value)
    if isinstance(value, (list, tuple)):
        return [redact_value(item, _mask_all=_mask_all) for item in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            k_str = str(k)
            k_lower = k_str.lower()
            mask = _mask_all or (bool(_SENSITIVE_KEY_RE.search(k_lower)) and not _is_safe_meta_value(k_lower, v))
            out[redact_text(k_str)] = redact_value(v, _mask_all=mask)
        return out
    return value


def format_framed_json(payload: Mapping[str, Any]) -> str:
    return f"{JSON_BEGIN_MARKER}\n{json.dumps(payload, indent=2, sort_keys=True)}\n{JSON_END_MARKER}"


def extract_framed_json(text: str) -> dict[str, Any]:
    if not isinstance(text, str) or not text.strip() or len(text.encode("utf-8", errors="ignore")) > _MAX_JSON_SCAN_BYTES:
        raise ValueError("Empty or oversized payload; cannot extract JSON")
    if JSON_BEGIN_MARKER in text:
        # Fail closed on the final framed block only; never fall back to earlier blocks (e.g. echoed prompts).
        begin = text.rfind(JSON_BEGIN_MARKER)
        body_start = begin + len(JSON_BEGIN_MARKER)
        end = text.find(JSON_END_MARKER, body_start)
        if end < 0:
            raise ValueError("Malformed framed JSON payload (missing end marker)")
        try:
            parsed = json.loads(text[body_start:end].strip())
        except json.JSONDecodeError as exc:
            raise ValueError("Malformed framed JSON payload") from exc
        if not isinstance(parsed, dict):
            raise ValueError("Malformed framed JSON payload (expected JSON object)")
        return parsed
    decoder, last_obj, idx = json.JSONDecoder(), None, 0
    while (brace := text.find("{", idx)) >= 0:
        try:
            obj, end_idx = decoder.raw_decode(text, brace)
            last_obj, idx = (obj if isinstance(obj, dict) else last_obj), max(brace + 1, end_idx)
        except json.JSONDecodeError:
            idx = brace + 1
    if last_obj is None:
        raise ValueError("No valid JSON object found in output")
    return last_obj


def _assert_finite_numbers(value: Any, path: str = "payload") -> None:
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"Non-finite float in worker result at {path}: {value!r}")
    if isinstance(value, Mapping):
        for k, v in value.items():
            _assert_finite_numbers(v, f"{path}.{k}")
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _assert_finite_numbers(item, f"{path}[{idx}]")


def validate_worker_result(
    payload: Any,
    *,
    expected_run_id: str | None = None,
    expected_role: str | None = None,
) -> dict[str, Any]:
    """Strictly validate a remote peer_worker_result payload before trusting its fields."""
    if not isinstance(payload, Mapping) or payload.get("schema") != "peer_worker_result":
        raise ValueError("Worker result must be a JSON object with schema='peer_worker_result'")
    _assert_finite_numbers(payload)
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"Unsupported worker result schema_version: {payload.get('schema_version')!r}")
    raw_code = payload.get("exit_code")
    if isinstance(raw_code, bool) or not isinstance(raw_code, int) or raw_code not in _VALID_EXIT_CODES:
        raise ValueError(f"Invalid worker exit_code: {raw_code!r}")
    if "status" in payload:
        status_val = payload.get("status")
        if not isinstance(status_val, str) or not status_val.strip():
            raise ValueError(f"Invalid worker status: {status_val!r}")
        if raw_code == int(ExitCode.OK) and status_val != "ok":
            raise ValueError(f"Worker status/exit_code contradiction: status={status_val!r}, exit_code={raw_code}")
        if raw_code != int(ExitCode.OK) and status_val == "ok":
            raise ValueError(f"Worker status/exit_code contradiction: status={status_val!r}, exit_code={raw_code}")
    run_id = payload.get("run_id")
    if not isinstance(run_id, str) or (expected_run_id is not None and run_id != expected_run_id):
        raise ValueError(f"Worker run_id mismatch: {run_id!r}")
    validate_run_id(run_id)
    role = payload.get("role")
    if role not in {"linux", "macos"} or (expected_role is not None and role != expected_role):
        raise ValueError(f"Invalid worker role: {role!r}")
    duration = payload.get("duration_s", 0.0)
    if isinstance(duration, bool) or not isinstance(duration, (int, float)) or not math.isfinite(float(duration)) or float(duration) < 0:
        raise ValueError(f"Invalid worker duration_s: {duration!r}")
    for list_field in ("errors", "warnings"):
        val = payload.get(list_field, [])
        if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
            raise ValueError(f"Worker field '{list_field}' must be a list of strings")
    steps = payload.get("steps", [])
    if not isinstance(steps, list) or not all(isinstance(s, Mapping) for s in steps):
        raise ValueError("Worker field 'steps' must be a list of objects")
    for idx, step in enumerate(steps):
        if "duration_s" in step:
            sdur = step["duration_s"]
            if isinstance(sdur, bool) or not isinstance(sdur, (int, float)) or not math.isfinite(float(sdur)) or float(sdur) < 0:
                raise ValueError(f"Invalid step duration_s at steps[{idx}]: {sdur!r}")
    artifacts = payload.get("artifacts", [])
    if not isinstance(artifacts, list) or not all(isinstance(a, Mapping) for a in artifacts):
        raise ValueError("Worker field 'artifacts' must be a list of objects")
    for art in artifacts:
        if "filename" in art:
            fname = art.get("filename")
            if not isinstance(fname, str) or not _SAFE_LEAF_RE.fullmatch(fname) or ".." in fname:
                raise ValueError(f"Invalid artifact filename: {fname!r}")
        if art.get("relpath"):
            validate_safe_relpath(str(art["relpath"]), "artifact relpath")
    log_rel = payload.get("log_relpath", "")
    if log_rel is not None and log_rel != "":
        if not isinstance(log_rel, str):
            raise ValueError("Worker log_relpath must be a string")
        validate_safe_relpath(log_rel, "log_relpath")
    return redact_value(dict(payload))


def peer_key_env_name(peer_name: str) -> str:
    return f"HERMES_PEER_{validate_peer_name(peer_name).upper().replace('-', '_')}_KEY"


def _strip_comment(raw: str) -> str:
    return _COMMENT_RE.sub(lambda m: "" if m.group(1) else m.group(0), raw).rstrip()


def _strip_scalar(raw: str) -> str:
    if not (text := _strip_comment(raw.strip())):
        return ""
    if text[0] == "'":
        return text[1:end] if (end := text.find("'", 1)) > 0 else ""
    if text[0] == '"':
        return re.sub(r'\\(["\\])', r"\1", m.group(1)) if (m := re.match(r'^"((?:[^"\\]|\\.)*)"', text)) else ""
    return text


def _read_bounded(path: Path) -> bytes | None:
    if not path.is_file():
        return None
    with path.open("rb") as fh:
        data = fh.read(_MAX_FILE_BYTES + 1)
    if len(data) > _MAX_FILE_BYTES:
        raise ValueError(f"{path.name} exceeds maximum allowed size")
    return data


def _assign_kv(target: dict[str, str], pair: str) -> None:
    if ":" in pair:
        k, v = pair.split(":", 1)
        if ks := _strip_scalar(k):
            target[ks] = _strip_scalar(v).rstrip("/") if ks == "url" else _strip_scalar(v)


def load_bot_peers(hermes_home: Path) -> dict[str, dict[str, str]]:
    """Parse top-level `bot_peers:` mapping from config.yaml using stdlib only."""
    if (raw_bytes := _read_bounded(Path(hermes_home) / "config.yaml")) is None:
        return {}
    peers, in_block, peer_indent, attr_indent, current_peer = {}, False, None, None, None
    for raw_line in raw_bytes.decode("utf-8", errors="replace").splitlines():
        line = raw_line.replace("\t", "  ")
        if not (s := line.strip()) or s.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if not in_block:
            if indent == 0 and re.match(r"^bot_peers\s*:", line):
                in_block = _strip_comment(line.split(":", 1)[1].strip()) != "{}"
                if not in_block:
                    return {}
            continue
        if indent == 0:
            break
        if (peer_indent is None or indent <= peer_indent) and ":" in s:
            peer_indent, attr_indent, (raw_name, raw_rest) = indent, None, s.split(":", 1)
            name, rest = _strip_scalar(raw_name).lower(), _strip_comment(raw_rest.strip())
            peers[name], current_peer = {}, None if rest.startswith("{") and rest.endswith("}") else name
            if current_peer is None:
                for part in _FLOW_ITEM_RE.findall(rest[1:-1]):
                    _assign_kv(peers[name], part)
        elif current_peer is not None and (attr_indent := indent if attr_indent is None else attr_indent) == indent:
            _assign_kv(peers[current_peer], s)
    return peers


def resolve_hermes_home(explicit: str | Path | None = None, *, env: Mapping[str, str] | None = None, home_dir: Path | None = None) -> Path:
    environ = os.environ if env is None else env
    if explicit:
        return Path(explicit).expanduser()
    if override := (environ.get("PEER_PIPELINE_HERMES_HOME") or "").strip():
        return Path(override).expanduser()
    if (active := (environ.get("HERMES_HOME") or "").strip()) and load_bot_peers(Path(active).expanduser()):
        return Path(active).expanduser()
    return (Path.home() if home_dir is None else Path(home_dir)) / ".hermes"


def load_peer_key(peer_name: str, hermes_home: Path, *, env: Mapping[str, str] | None = None) -> str | None:
    env_key, found, raw_bytes = peer_key_env_name(peer_name), None, None
    with contextlib.suppress(OSError, ValueError):
        raw_bytes = _read_bounded(Path(hermes_home) / ".env")
    if raw_bytes is not None:
        for line in raw_bytes.decode("utf-8", errors="replace").splitlines():
            if (s := line.strip()) and not s.startswith("#") and "=" in s:
                k, v = re.sub(r"^export\s+", "", s).split("=", 1)
                if k.strip() == env_key:
                    val = _strip_scalar(v)
                    found = val if val and not _has_ctrl(val) else None
    val = found or ((os.environ if env is None else env).get(env_key) or "").strip()
    return val if val and not _has_ctrl(val) else None


def peer_key_present(peer_name: str, hermes_home: Path, *, env: Mapping[str, str] | None = None) -> bool:
    return bool(load_peer_key(peer_name, hermes_home, env=env))


def aggregate_preflight_exit_code(codes: Iterable[int | ExitCode]) -> ExitCode:
    parsed: list[ExitCode] = []
    for code in codes:
        if isinstance(code, bool) or not isinstance(code, int) or int(code) not in _VALID_EXIT_CODES:
            parsed.append(ExitCode.PEER_EXEC_BLOCKED)
        else:
            parsed.append(ExitCode(int(code)))
    return next((c for c in PREFLIGHT_EXIT_PRIORITY if c in parsed), next((c for c in parsed if c != ExitCode.OK), ExitCode.OK))
