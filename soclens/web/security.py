"""Pure-ASGI security middleware, localhost auth handshake, and secret scrubbing."""

from __future__ import annotations

import contextlib
import contextvars
import json
import re
import secrets
import threading
import time
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import urlparse

from starlette.types import ASGIApp, Receive, Scope, Send

from soclens.agent_audit import _redact_recursive
from soclens.settings import (
    COPILOT_SECRET_MANAGED_SETTING_KEYS,
    DB_SECRET_MANAGED_SETTING_KEYS,
    SECRET_MANAGED_SETTING_KEYS,
    SETTING_SPECS_BY_KEY,
    is_vault_hydrated_setting,
)

SESSION_COOKIE_NAME = "soclens_session"
CSRF_HEADER_NAME = "x-soclens-token"
AUTH_EXCHANGE_PATH = "/api/auth/exchange"
STATE_CHANGING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
ALLOWED_SEC_FETCH_SITES: frozenset[str] = frozenset({"same-origin", "none"})
ALLOWED_LOCAL_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

_EXPLICIT_WEB_SECRET_KEYS: frozenset[str] = frozenset(
    {
        *SECRET_MANAGED_SETTING_KEYS,
        *DB_SECRET_MANAGED_SETTING_KEYS,
        *COPILOT_SECRET_MANAGED_SETTING_KEYS,
        "vault_secret_map",
    }
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|_)(?:secret|token|password|passphrase|api_key|dsn)(?:$|_)",
    re.IGNORECASE,
)
_URL_CREDENTIALS_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/@\s]+:[^/@\s]*@")
_VAULT_REF_RE = re.compile(r"vault://[^\s\"']+", re.IGNORECASE)
_HOST_IPV6_RE = re.compile(r"^\[::1\](?::(\d{1,5}))?$")
_HOST_NAME_RE = re.compile(r"^(127\.0\.0\.1|localhost)(?::(\d{1,5}))?$", re.IGNORECASE)


def parse_strict_bool(
    raw: Any,
    *,
    field_name: str = "enabled",
    default: bool = False,
) -> bool:
    """Strictly parse a boolean payload flag, rejecting ambiguous strings or types."""
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, int):
        if raw == 1:
            return True
        if raw == 0:
            return False
        raise ValueError(f"{field_name} must be a boolean.")
    if isinstance(raw, str):
        norm = raw.strip().lower()
        if norm in ("true", "1", "yes", "on"):
            return True
        if norm in ("false", "0", "no", "off"):
            return False
        raise ValueError(f"{field_name} must be a boolean (got {raw!r}).")
    raise ValueError(f"{field_name} must be a boolean.")


@dataclass(slots=True)
class WebSession:
    """In-memory authenticated localhost browser session."""

    session_id: str
    csrf_token: str
    created_at: float = field(default_factory=time.time)
    admin_unlocked: bool = False
    tier2_unlocked: bool = False
    user_analyst_id: str = ""
    user_unlocked: bool = False
    user_dek: bytes | None = None


class WebAuthManager:
    """Manages per-launch bootstrap token exchange and HttpOnly session cookies."""

    def __init__(self, bootstrap_token: str | None = None) -> None:
        cleaned = (bootstrap_token or "").strip()
        if cleaned:
            self._bootstrap_token = cleaned
        else:
            self._bootstrap_token = secrets.token_urlsafe(32)
        self._lock = threading.RLock()
        self._sessions: dict[str, WebSession] = {}

    @property
    def bootstrap_token(self) -> str:
        """Return the active per-launch bootstrap token."""
        return self._bootstrap_token

    def exchange_token(self, provided_token: str) -> WebSession | None:
        """Validate ``provided_token`` in constant time and mint a new session."""
        candidate = (provided_token or "").strip()
        if not candidate:
            return None
        if not secrets.compare_digest(candidate, self._bootstrap_token):
            return None
        session = WebSession(
            session_id=secrets.token_urlsafe(32),
            csrf_token=secrets.token_urlsafe(32),
        )
        with self._lock:
            self._sessions[session.session_id] = session
        return session

    def get_session(self, session_id: str | None) -> WebSession | None:
        """Look up an active session by cookie value using constant-time scan."""
        if not session_id:
            return None
        with self._lock:
            matched: WebSession | None = None
            for sid, sess in self._sessions.items():
                if secrets.compare_digest(session_id, sid):
                    matched = sess
            return matched

    def set_session_admin_unlocked(self, session_id: str | None, unlocked: bool) -> bool:
        """Update ``admin_unlocked`` for an active session."""
        sess = self.get_session(session_id)
        if sess is None:
            return False
        with self._lock:
            sess.admin_unlocked = bool(unlocked)
        return True

    def set_session_tier2_unlocked(self, session_id: str | None, unlocked: bool) -> bool:
        """Update ``tier2_unlocked`` for an active session."""
        sess = self.get_session(session_id)
        if sess is None:
            return False
        with self._lock:
            sess.tier2_unlocked = bool(unlocked)
        return True

    def set_session_user_unlocked(
        self,
        session_id: str | None,
        *,
        analyst_id: str = "",
        dek: bytes | None = None,
        unlocked: bool = True,
    ) -> bool:
        """Update per-user unlock state and in-memory DEK for an active session."""
        sess = self.get_session(session_id)
        if sess is None:
            return False
        with self._lock:
            sess.user_unlocked = bool(unlocked)
            sess.user_analyst_id = str(analyst_id or "").strip() if unlocked else ""
            sess.user_dek = dek if unlocked else None
        return True

    def get_session_from_cookie_header(self, cookie_header: str | None) -> WebSession | None:
        """Extract and verify ``soclens_session`` from a raw ``Cookie`` header."""
        if not cookie_header:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header)
        except Exception:
            return None
        morsel = cookie.get(SESSION_COOKIE_NAME)
        if morsel is None:
            return None
        return self.get_session(morsel.value)

    def clear_sessions(self) -> None:
        """Invalidate all in-memory sessions."""
        with self._lock:
            self._sessions.clear()


def is_request_admin(request: Any) -> bool:
    """Return ``True`` if the server has ``--admin`` or the session unlocked Admin Mode."""
    app = getattr(request, "app", None)
    state = getattr(app, "state", None) if app is not None else None
    runtime = getattr(state, "runtime", None) if state is not None else None
    if runtime is not None and bool(getattr(runtime, "admin_enabled", False)):
        return True
    req_state = getattr(request, "state", None)
    session = getattr(req_state, "web_session", None) if req_state is not None else None
    return bool(session is not None and getattr(session, "admin_unlocked", False))


def is_request_tier2(request: Any) -> bool:
    """Return ``True`` if the session has Admin Mode or Tier 2 Mode unlocked."""
    if is_request_admin(request):
        return True
    req_state = getattr(request, "state", None)
    session = getattr(req_state, "web_session", None) if req_state is not None else None
    return bool(session is not None and getattr(session, "tier2_unlocked", False))


_REQUEST_USER_SCOPE: contextvars.ContextVar[tuple[str, bool] | None] = contextvars.ContextVar(
    "soclens_request_user_scope", default=None
)
_REQUEST_USER_SESSION: contextvars.ContextVar[WebSession | None] = contextvars.ContextVar(
    "soclens_request_user_session", default=None
)


def get_request_user_scope() -> tuple[str, bool] | None:
    """Return ``(analyst_id, user_unlocked)`` for the current request context, or ``None``."""
    sess = _REQUEST_USER_SESSION.get(None)
    if sess is not None:
        return (
            str(getattr(sess, "user_analyst_id", "") or "").strip(),
            bool(getattr(sess, "user_unlocked", False)),
        )
    return _REQUEST_USER_SCOPE.get(None)


def set_request_user_scope(
    analyst_id: str, user_unlocked: bool
) -> contextvars.Token[tuple[str, bool] | None]:
    """Bind request-scoped user identity/unlock state cleanly for async & thread pools."""
    clean_uid = str(analyst_id or "").strip()
    return _REQUEST_USER_SCOPE.set((clean_uid, bool(user_unlocked)))


def set_request_user_session(
    session: WebSession | None,
) -> contextvars.Token[WebSession | None]:
    """Bind live ``WebSession`` reference for the active request & child threads."""
    return _REQUEST_USER_SESSION.set(session)


def reset_request_user_scope(token: Any) -> None:
    """Restore previous request user scope or session token."""
    if token is None:
        return
    with contextlib.suppress(Exception):
        if getattr(token, "var", None) is _REQUEST_USER_SESSION:
            _REQUEST_USER_SESSION.reset(token)
        else:
            _REQUEST_USER_SCOPE.reset(token)


def get_request_user_context(request: Any) -> tuple[str, bool, bytes | None]:
    """Return ``(analyst_id, user_unlocked, user_dek)`` from the active session."""
    req_state = getattr(request, "state", None)
    session = getattr(req_state, "web_session", None) if req_state is not None else None
    if session is None:
        return "", False, None
    return (
        str(getattr(session, "user_analyst_id", "") or "").strip(),
        bool(getattr(session, "user_unlocked", False)),
        getattr(session, "user_dek", None),
    )


def build_session_cookie_header(session_id: str) -> str:
    """Format a strict localhost ``Set-Cookie`` header."""
    return f"{SESSION_COOKIE_NAME}={session_id}; HttpOnly; SameSite=Strict; Path=/"


def parse_validated_local_host(
    raw_host: str | None,
    *,
    bound_port: int | None = None,
) -> tuple[bool, int, str]:
    """Validate an HTTP ``Host`` header against loopback-only targets.

    Returns ``(ok, status_code, reason)``.
    """
    if raw_host is None:
        return False, 400, "Missing Host header."
    host = raw_host.strip()
    if not host:
        return False, 400, "Empty Host header."
    if any(ch in host for ch in ("/", "\\", "@", " ", "\t", "\r", "\n", "?", "#")):
        return False, 403, "Malformed Host header."

    port_str: str | None = None
    ipv6_match = _HOST_IPV6_RE.match(host)
    if ipv6_match is not None:
        port_str = ipv6_match.group(1)
    else:
        name_match = _HOST_NAME_RE.match(host)
        if name_match is None:
            return False, 403, f"Rejected non-local Host header: {host!r}"
        port_str = name_match.group(2)

    if port_str is not None:
        try:
            port_num = int(port_str)
        except ValueError:
            return False, 400, "Invalid port in Host header."
        if port_num < 1 or port_num > 65535:
            return False, 400, "Out-of-range port in Host header."
        if bound_port is not None and port_num != bound_port:
            return False, 403, f"Host port {port_num} does not match bound port {bound_port}."
    elif bound_port is not None and bound_port != 80:
        return False, 403, f"Host header missing port; expected bound port {bound_port}."

    return True, 200, "ok"


def validate_origin_header(
    raw_origin: str | None,
    *,
    bound_port: int | None = None,
) -> tuple[bool, str]:
    """Validate an HTTP ``Origin`` header when present."""
    if raw_origin is None:
        return True, "ok"
    origin = raw_origin.strip()
    if not origin or origin.lower() == "null":
        return False, "Rejected null or empty Origin header."
    parsed = urlparse(origin)
    if parsed.scheme.lower() != "http":
        return False, f"Rejected non-http Origin scheme: {parsed.scheme!r}"
    if parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return False, "Rejected malformed Origin header."
    hostname = (parsed.hostname or "").lower()
    if hostname not in ALLOWED_LOCAL_HOSTS:
        return False, f"Rejected non-local Origin host: {hostname!r}"
    try:
        origin_port = parsed.port
    except ValueError:
        return False, "Invalid port in Origin header."
    if bound_port is not None:
        effective_origin_port = origin_port if origin_port is not None else 80
        if effective_origin_port != bound_port:
            return False, f"Origin port {effective_origin_port} does not match bound port {bound_port}."
    return True, "ok"


def validate_sec_fetch_site(raw_value: str | None) -> tuple[bool, str]:
    """Validate ``Sec-Fetch-Site`` when present."""
    if raw_value is None:
        return True, "ok"
    val = raw_value.strip().lower()
    if val in ALLOWED_SEC_FETCH_SITES:
        return True, "ok"
    return False, f"Rejected Sec-Fetch-Site: {val!r}"


def is_sensitive_setting_key(key: str) -> bool:
    """Return True if ``key`` must be completely masked/omitted in web responses."""
    clean = str(key or "").strip()
    if not clean:
        return False
    if clean in _EXPLICIT_WEB_SECRET_KEYS:
        return True
    spec = SETTING_SPECS_BY_KEY.get(clean)
    if spec is not None and (spec.secret or spec.mask_url_credentials):
        return True
    return bool(_SENSITIVE_KEY_RE.search(clean))


def _contains_sensitive_url_or_vault(value: str | None) -> bool:
    if not value:
        return False
    if _VAULT_REF_RE.search(value):
        return True
    if _URL_CREDENTIALS_RE.search(value):
        return True
    return False


def mask_web_setting_value(key: str, raw_value: str | None) -> str:
    """Return ``'********'`` when a sensitive setting is configured, else ``''``."""
    cleaned = str(raw_value).strip() if raw_value is not None else ""
    if not cleaned:
        return ""
    if is_sensitive_setting_key(key) or _contains_sensitive_url_or_vault(cleaned):
        return "********"
    return cleaned


def sanitize_settings_items_for_web(
    items: Iterable[Mapping[str, Any]],
    *,
    raw_lookup: Mapping[str, tuple[str | None, bool]] | None = None,
) -> list[dict[str, Any]]:
    """Sanitize ``describe_all_settings()`` entries so zero secrets or Vault refs leak."""
    sanitized: list[dict[str, Any]] = []
    for item in items:
        key = str(item.get("key") or "").strip()
        spec = SETTING_SPECS_BY_KEY.get(key)
        is_secret = bool(item.get("secret")) or is_sensitive_setting_key(key)
        has_saved = bool(item.get("has_saved"))

        raw_val: str | None = None
        if raw_lookup is not None and key in raw_lookup:
            raw_val, has_saved = raw_lookup[key]
        else:
            v = item.get("value")
            raw_val = str(v) if v is not None else None

        raw_saved = item.get("saved_value")
        saved_present = has_saved or bool(str(raw_saved or "").strip())

        if is_secret or _contains_sensitive_url_or_vault(raw_val) or _contains_sensitive_url_or_vault(
            str(raw_saved or "")
        ):
            configured = bool(str(raw_val or "").strip()) or saved_present
            display_val = "********" if str(raw_val or "").strip() else ""
            saved_display = "********" if saved_present else ""
        else:
            configured = bool(str(raw_val or "").strip())
            display_val = str(raw_val or "")
            saved_display = str(raw_saved or "")

        safe_default = item.get("default")
        if is_secret or _contains_sensitive_url_or_vault(str(safe_default or "")):
            safe_default = None

        sanitized.append(
            {
                "key": key,
                "category": str(item.get("category") or (spec.category if spec else "")),
                "label": str(item.get("label") or (spec.label if spec else key)),
                "env_vars": list(item.get("env_vars") or (spec.env_vars if spec else ())),
                "secret": is_secret,
                "value": display_val,
                "saved_value": saved_display,
                "has_saved": saved_present,
                "configured": configured,
                "vault_hydrated": is_vault_hydrated_setting(key),
                "env_override": item.get("env_override"),
                "source": str(item.get("source") or "unset"),
                "default": safe_default,
                "description": str(item.get("description") or ""),
                "value_type": str(item.get("value_type") or (spec.value_type if spec else "str")),
                "choices": list(item.get("choices") or (spec.choices if spec else ())),
            }
        )
    return sanitized


_COOKIE_KEY_EXACT: frozenset[str] = frozenset({"cookie", "set-cookie", "set_cookie"})
_COOKIE_QUOTED_FIELD_RE = re.compile(
    r"(?i)(?<!\\)(\\*+)([\"'])((?:set[-_])?cookie)\1\2\s*:\s*(\\*+)([\"'])"
)
_COOKIE_QUOTED_ASSIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])((?:set[-_])?cookie)\s*[:=]\s*([\"'])"
)
_COOKIE_HEADER_LINE_RE = re.compile(
    r"(?im)(?<![A-Za-z0-9_-])((?:set[-_])?cookie[ \t]*[:=][ \t]*)(?![ \t]*[\"'])(?![ \t]*<REDACTED>)([^\r\n]+)"
)


def _find_simple_closing_quote(text: str, start: int, quote_char: str, bs_count: int) -> int | None:
    n = len(text)
    pos = start
    escaped_prefix = "\\" * bs_count
    while pos < n:
        idx = text.find(quote_char, pos)
        if idx == -1:
            return None
        if bs_count > 0:
            if idx >= bs_count and text[idx - bs_count : idx] == escaped_prefix:
                # Ensure not preceded by extra backslash
                if idx == bs_count or text[idx - bs_count - 1] != "\\":
                    return idx - bs_count
            pos = idx + 1
        else:
            # Count preceding backslashes
            backslashes = 0
            k = idx - 1
            while k >= start and text[k] == "\\":
                backslashes += 1
                k -= 1
            if backslashes % 2 == 0:
                return idx
            pos = idx + 1
    return None


def _mask_cookie_headers_in_text(text: str) -> str:
    if "cookie" not in text.lower():
        return text

    out = text
    # 1. Quoted dict/JSON field: "Cookie": "...", 'Set-Cookie': '...', \"Cookie\": \"...\"
    parts: list[str] = []
    last = 0
    for m in _COOKIE_QUOTED_FIELD_RE.finditer(out):
        if m.start() < last:
            continue
        val_bs = m.group(4)
        val_q = m.group(5)
        val_start = m.end()
        close_idx = _find_simple_closing_quote(out, val_start, val_q, len(val_bs))
        if close_idx is None:
            continue
        inner = out[val_start:close_idx]
        if inner and inner != "<REDACTED>":
            parts.append(out[last:val_start])
            parts.append("<REDACTED>")
            last = close_idx
    if parts:
        parts.append(out[last:])
        out = "".join(parts)

    # 2. Quoted assignment: Cookie="...", Set-Cookie='...'
    parts2: list[str] = []
    last2 = 0
    for m in _COOKIE_QUOTED_ASSIGN_RE.finditer(out):
        if m.start() < last2:
            continue
        val_q = m.group(2)
        val_start = m.end()
        close_idx = _find_simple_closing_quote(out, val_start, val_q, 0)
        if close_idx is None:
            continue
        inner = out[val_start:close_idx]
        if inner and inner != "<REDACTED>":
            parts2.append(out[last2:val_start])
            parts2.append("<REDACTED>")
            last2 = close_idx
    if parts2:
        parts2.append(out[last2:])
        out = "".join(parts2)

    # 3. Unquoted HTTP header line: Cookie: ... / Set-Cookie: ...
    if _COOKIE_HEADER_LINE_RE.search(out):
        out = _COOKIE_HEADER_LINE_RE.sub(r"\1<REDACTED>", out)
    return out


def _mask_vault_ref(text: str) -> str:
    if "://" in text and "vault://" in text.lower():
        text = _VAULT_REF_RE.sub("********", text)
    return _mask_cookie_headers_in_text(text)


def _redact_cookie_mapping_keys(obj: Any, *, _depth: int = 0) -> Any:
    if _depth >= 64:
        return obj
    if isinstance(obj, dict):
        changed = False
        out: dict[str, Any] = {}
        for k, v in obj.items():
            key_low = str(k).strip().lower()
            if key_low in _COOKIE_KEY_EXACT:
                if isinstance(v, str):
                    if v and v != "<REDACTED>":
                        out[k] = "<REDACTED>"
                        changed = True
                    else:
                        out[k] = v
                elif isinstance(v, (bytes, bytearray)):
                    out[k] = "<REDACTED>" if v else v
                    if v:
                        changed = True
                elif isinstance(v, list):
                    out[k] = [
                        "<REDACTED>"
                        if (isinstance(item, str) and item and item != "<REDACTED>")
                        else _redact_cookie_mapping_keys(item, _depth=_depth + 1)
                        for item in v
                    ]
                    changed = True
                elif isinstance(v, dict):
                    out[k] = _redact_cookie_mapping_keys(v, _depth=_depth + 1)
                    changed = True
                else:
                    out[k] = v
            else:
                nv = _redact_cookie_mapping_keys(v, _depth=_depth + 1)
                if nv is not v:
                    changed = True
                out[k] = nv
        return out if changed else obj
    if isinstance(obj, list):
        new_list = [_redact_cookie_mapping_keys(item, _depth=_depth + 1) for item in obj]
        return new_list if any(a is not b for a, b in zip(new_list, obj, strict=False)) else obj
    if isinstance(obj, tuple):
        new_tuple = tuple(_redact_cookie_mapping_keys(item, _depth=_depth + 1) for item in obj)
        return new_tuple if any(a is not b for a, b in zip(new_tuple, obj, strict=False)) else obj
    return obj


def redact_web_payload(value: Any) -> Any:
    """Recursively redact sensitive tokens/credentials/Vault refs/Cookies from JSON payloads."""
    redacted = _redact_recursive(value, _depth=0, _post_str=_mask_vault_ref)
    if isinstance(redacted, (dict, list, tuple)):
        return _redact_cookie_mapping_keys(redacted)
    return redacted


class StreamingSecretRedactor:
    """Incremental string redactor that catches secrets split across streamed chunks."""

    _MAX_HOLD_CHARS = 4096
    _MAX_PEM_HOLD_CHARS = 16384
    _AUTH_HEADER_LINE_RE = re.compile(
        r"(?i)(?:^|[\s,;\"'(\[{])(?:(?:proxy[-_])?authorization[ \t]*:|(?:set[-_])?cookie[ \t]*[:=])"
    )
    _AUTH_SCHEME_TAIL_RE = re.compile(
        r"(?i)(?:^|[\s,;\"'(\[{])(?:authorization|proxy[-_]authorization|"
        r"cookie|set[-_]?cookie|bearer|apitoken|basic|"
        r"splunk|token|jwt|oauth|negotiate|ntlm|ssws|bot|dpop|apikey|digest|"
        r"aws4-hmac-sha256|aws4-ecdsa-p256-sha256|hmac|hoba|mutual|"
        r"scram-sha-256|scram-sha-1|signature|hawk|vapid)\s*[:=]?\s*$"
    )
    _ASSIGNMENT_TAIL_RE = re.compile(
        r"(?:[A-Za-z0-9_-]{1,64}|[\"'][A-Za-z0-9_-]{1,64}[\"'])\s*[:=]\s*[\"']?\s*$"
    )
    _QUOTED_ASSIGN_OPEN_RE = re.compile(
        r"(?:[A-Za-z0-9_-]{1,64}|[\"'][A-Za-z0-9_-]{1,64}[\"'])\s*[:=]\s*([\"'])"
    )
    _QUOTED_AUTH_OPEN_RE = re.compile(
        r"(?i)(?:^|[\s,;:=\"'(\[{])((?:bearer|apitoken|splunk|token|jwt|oauth|basic|"
        r"negotiate|ntlm|ssws|bot|dpop|apikey|digest|"
        r"aws4-hmac-sha256|aws4-ecdsa-p256-sha256|hmac|hoba|mutual|"
        r"scram-sha-256|scram-sha-1|signature|hawk|vapid)\s+([\"']))"
    )

    def __init__(self) -> None:
        self._buf = ""

    @staticmethod
    def _build_nfkd_shadow(buf: str) -> tuple[str, list[tuple[int, int]]]:
        """Build an NFKD (Cf/Mn/TAG-stripped) shadow string and source spans into ``buf``."""
        shadow_chars: list[str] = []
        orig_spans: list[tuple[int, int]] = []
        for idx, ch in enumerate(buf):
            cp = ord(ch)
            if unicodedata.category(ch) in ("Cf", "Mn") or (0xE0000 <= cp <= 0xE007F):
                continue
            for sub in unicodedata.normalize("NFKD", ch):
                sub_cp = ord(sub)
                if unicodedata.category(sub) in ("Cf", "Mn") or (0xE0000 <= sub_cp <= 0xE007F):
                    continue
                shadow_chars.append(sub)
                orig_spans.append((idx, idx + 1))
        return "".join(shadow_chars), orig_spans

    @staticmethod
    def _has_unclosed_pem(shadow: str) -> int | None:
        """Return start index in ``shadow`` of an unclosed PEM block, or ``None``."""
        if "-----" not in shadow:
            return None
        last_begin = shadow.rfind("-----BEGIN")
        if last_begin == -1:
            return None
        after_end = shadow.find("-----END", last_begin + 10)
        if after_end == -1:
            return last_begin
        end_close = shadow.find("-----", after_end + 8)
        if (
            end_close == -1
            or (end_close + 5) >= len(shadow)
            or not shadow[end_close + 5].isspace()
        ):
            return last_begin
        return None

    @classmethod
    def _iter_quoted_opens(cls, line: str) -> list[tuple[int, str, int]]:
        """Return sorted ``(hold_start, quote_char, scan_from)`` tuples for ``line``."""
        opens: list[tuple[int, str, int]] = []
        for m in cls._QUOTED_ASSIGN_OPEN_RE.finditer(line):
            opens.append((m.start(), m.group(1), m.end()))
        for m in cls._QUOTED_AUTH_OPEN_RE.finditer(line):
            opens.append((m.start(1), m.group(2), m.end()))
        opens.sort(key=lambda item: item[0])
        return opens

    def _safe_split_index(self, buf: str) -> int:
        if buf.isascii():
            shadow = buf
            orig_spans: list[tuple[int, int]] | None = None
        else:
            shadow, orig_spans = self._build_nfkd_shadow(buf)
            if not shadow:
                if len(buf) > self._MAX_HOLD_CHARS:
                    return len(buf) - 512
                return 0

        def _to_buf_idx(shadow_idx: int) -> int:
            if orig_spans is None:
                return shadow_idx
            if shadow_idx <= 0:
                return 0
            if shadow_idx >= len(orig_spans):
                return orig_spans[-1][1]
            return orig_spans[shadow_idx][0]

        pem_shadow_start = self._has_unclosed_pem(shadow)
        if pem_shadow_start is not None:
            pem_buf_start = _to_buf_idx(pem_shadow_start)
            if (len(buf) - pem_buf_start) <= self._MAX_PEM_HOLD_CHARS:
                return pem_buf_start

        last_ws = -1
        for i in range(len(shadow) - 1, -1, -1):
            if shadow[i].isspace():
                last_ws = i
                break

        if last_ws == -1:
            if len(buf) > self._MAX_HOLD_CHARS:
                return len(buf) - 512
            return 0

        safe_shadow_end = last_ws + 1
        line_start = shadow.rfind("\n", 0, safe_shadow_end) + 1
        current_line = shadow[line_start:safe_shadow_end]

        # Hold unclosed auth headers on the current line until newline or cap.
        if self._AUTH_HEADER_LINE_RE.search(current_line):
            line_buf_start = _to_buf_idx(line_start)
            if (len(buf) - line_buf_start) <= self._MAX_HOLD_CHARS:
                return line_buf_start

        # Hold unclosed quoted assignments or quoted auth schemes on the current line.
        covered_until = 0
        for q_start, q_ch, scan_from in self._iter_quoted_opens(current_line):
            if q_start < covered_until:
                continue
            pos = scan_from
            closed = False
            while pos < len(current_line):
                ch = current_line[pos]
                if ch == "\\":
                    pos += 2
                    continue
                if ch == q_ch:
                    closed = True
                    break
                pos += 1
            if closed:
                covered_until = pos + 1
                continue
            hold_shadow_idx = line_start + q_start
            hold_buf_idx = _to_buf_idx(hold_shadow_idx)
            if (len(buf) - hold_buf_idx) <= self._MAX_HOLD_CHARS:
                safe_shadow_end = min(safe_shadow_end, hold_shadow_idx)
            break

        prefix_shadow = shadow[:safe_shadow_end]
        if (m_auth := self._AUTH_SCHEME_TAIL_RE.search(prefix_shadow)) is not None:
            hold_from = m_auth.start()
            if hold_from < safe_shadow_end and prefix_shadow[hold_from].isspace():
                hold_from += 1
            hold_buf_from = _to_buf_idx(hold_from)
            if (len(buf) - hold_buf_from) <= self._MAX_HOLD_CHARS:
                safe_shadow_end = min(safe_shadow_end, hold_from)

        prefix_shadow = shadow[:safe_shadow_end]
        if (m_assign := self._ASSIGNMENT_TAIL_RE.search(prefix_shadow)) is not None:
            hold_from = m_assign.start()
            hold_buf_from = _to_buf_idx(hold_from)
            if (len(buf) - hold_buf_from) <= self._MAX_HOLD_CHARS:
                safe_shadow_end = min(safe_shadow_end, hold_from)

        safe_end = _to_buf_idx(safe_shadow_end)
        if len(buf) - safe_end > self._MAX_HOLD_CHARS:
            safe_end = len(buf) - 512
        return safe_end

    def feed(self, chunk: str) -> str:
        """Accept a streamed chunk and return the safely redacted prefix ready to emit."""
        if not chunk:
            return ""
        buf = self._buf + chunk
        split_idx = self._safe_split_index(buf)
        if split_idx <= 0:
            self._buf = buf
            return ""
        ready = buf[:split_idx]
        self._buf = buf[split_idx:]
        return str(redact_web_payload(ready))

    def flush(self) -> str:
        """Redact and emit any buffered trailing text at end-of-stream or error."""
        if not self._buf:
            return ""
        tail = self._buf
        self._buf = ""
        return str(redact_web_payload(tail))


async def _send_json_error(send: Send, status_code: int, message: str) -> None:
    payload = json.dumps({"ok": False, "error": message}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json; charset=utf-8"),
                (b"content-length", str(len(payload)).encode("ascii")),
                (b"cache-control", b"no-store"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": payload, "more_body": False})


class SecurityMiddleware:
    """Pure ASGI security middleware blocking DNS rebinding, cross-origin access, and CSRF.

    Implemented directly over ASGI rather than Starlette's ``BaseHTTPMiddleware`` so
    ``StreamingResponse`` SSE frames are never buffered or delayed.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        auth_manager: WebAuthManager,
        bound_port: int | None = None,
    ) -> None:
        self.app = app
        self.auth_manager = auth_manager
        self.bound_port = bound_port

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers_raw: list[tuple[bytes, bytes]] = list(scope.get("headers") or [])
        host_values = [v.decode("latin-1") for k, v in headers_raw if k.lower() == b"host"]
        if len(host_values) > 1:
            await _send_json_error(send, 400, "Multiple Host headers are not permitted.")
            return
        raw_host = host_values[0] if host_values else None
        host_ok, host_status, host_msg = parse_validated_local_host(
            raw_host,
            bound_port=self.bound_port,
        )
        if not host_ok:
            await _send_json_error(send, host_status, host_msg)
            return

        header_map: dict[bytes, str] = {}
        for k, v in headers_raw:
            lk = k.lower()
            if lk not in header_map:
                header_map[lk] = v.decode("latin-1")

        origin_ok, origin_msg = validate_origin_header(
            header_map.get(b"origin"),
            bound_port=self.bound_port,
        )
        if not origin_ok:
            await _send_json_error(send, 403, origin_msg)
            return

        sfs_ok, sfs_msg = validate_sec_fetch_site(header_map.get(b"sec-fetch-site"))
        if not sfs_ok:
            await _send_json_error(send, 403, sfs_msg)
            return

        path = str(scope.get("path") or "/")
        method = str(scope.get("method") or "GET").upper()

        if path.startswith("/api/"):
            if path == AUTH_EXCHANGE_PATH and method == "POST":
                await self.app(scope, receive, send)
                return

            session = self.auth_manager.get_session_from_cookie_header(header_map.get(b"cookie"))
            if session is None:
                await _send_json_error(send, 401, "Missing or invalid SOCLens session cookie.")
                return

            if method in STATE_CHANGING_METHODS:
                csrf_hdr = (header_map.get(CSRF_HEADER_NAME.encode("ascii")) or "").strip()
                if not csrf_hdr or not secrets.compare_digest(csrf_hdr, session.csrf_token):
                    await _send_json_error(send, 403, "Missing or invalid X-SOCLens-Token CSRF header.")
                    return

            state = scope.setdefault("state", {})
            if isinstance(state, dict):
                state["web_session"] = session
            scope_tok = set_request_user_session(session)
            try:
                await self.app(scope, receive, send)
            finally:
                reset_request_user_scope(scope_tok)
            return

        await self.app(scope, receive, send)
