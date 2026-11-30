"""Secret-redacted, thread-safe persistent JSONL audit log for agentic SOC runs."""

from __future__ import annotations

import bisect
import difflib
import json
import logging
import re
import string
import threading
import unicodedata
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from soclens.config import get_workspace_dir

if TYPE_CHECKING:
    from soclens.storage import StorageManager

logger = logging.getLogger(__name__)

AuditEventType = Literal[
    "prompt",
    "llm_response",
    "tool_call",
    "permission_check",
    "tool_result",
    "decision",
    "blocked_action",
    "policy_change",
    "error",
    "ui_click",
    "ui_navigation",
    "ui_filter",
    "ui_action",
    "ui_error",
    "auth_event",
]

UI_AUDIT_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "ui_click",
        "ui_navigation",
        "ui_filter",
        "ui_action",
        "ui_error",
        "auth_event",
    }
)

VALID_AUDIT_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "prompt",
        "llm_response",
        "tool_call",
        "permission_check",
        "tool_result",
        "decision",
        "blocked_action",
        "policy_change",
        "error",
        *UI_AUDIT_EVENT_TYPES,
    }
)

_MAX_REDACT_DEPTH: int = 64

_NON_SECRET_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "max_tokens",
        "token_count",
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "tokens_used",
        "ms_auth_mode",
        "auth_mode",
        "auth_method",
        "token_type",
        "other_profiles_with_credentials",
        "personal_credentials_active",
        "requires_personal_credential",
        "credential_fallback_reason",
        "credential_scope",
        "credential_execution_scope",
        "sync_credential_scope",
        "action_credential_scope",
        "user_cred_db_count",
        "any_user_password_configured",
        "password_configured",
    }
)

_SENSITIVE_KEY_EXACT: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "proxy_authorization",
        "x-api-key",
        "x_api_key",
        "x-goog-api-key",
        "x_goog_api_key",
        "x-rftoken",
        "x_rftoken",
        "api_key",
        "apikey",
        "api-key",
        "api_token",
        "apitoken",
        "access_token",
        "refresh_token",
        "id_token",
        "auth",
        "auth_key",
        "auth-key",
        "auth_token",
        "bearer_token",
        "bearer",
        "token",
        "secret",
        "secret_key",
        "client_secret",
        "directline_secret",
        "password",
        "passwd",
        "passphrase",
        "private_key",
        "credential",
        "credentials",
        "rf_llm_api_key",
        "gemini_api_key",
        "google_api_key",
        "rf_api_token",
        "s1_api_token",
        "splunk_token",
        "splunk_password",
        "ms_bearer_token",
        "ms_copilot_bearer_token",
        "ms_copilot_client_secret",
        "ms_client_secret",
        "ms_directline_secret",
        "ms_copilot_directline_secret",
        "code_verifier",
        "device_code",
        "sig",
        "session_token",
        "db_dsn",
        "db-dsn",
        "db_password",
        "db-password",
        "vault_ref",
        "vault-ref",
        "vault_secret_id",
        "vault-secret-id",
        "vault_role_id",
        "vault-role-id",
        "vault_token",
        "vault-token",
    }
)

_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|[_-])("
    r"api[-_]?key|apikey|api[-_]?token|access[-_]?token|refresh[-_]?token|"
    r"id[-_]?token|auth[-_]?token|bearer[-_]?token|session[-_]?token|"
    r"client[-_]?secret|directline[-_]?secret|private[-_]?key|"
    r"password|passwd|passphrase|secret|credential|credentials|rftoken|"
    r"authorization|db[-_]?dsn|vault[-_]?ref|vault[-_]?secret[-_]?id|vault[-_]?role[-_]?id"
    r")(?:$|[_-])",
    re.IGNORECASE,
)

_URL_QUERY_EXTRA_KEYS: frozenset[str] = frozenset({"auth", "jwt", "signature"})

_AUTH_HEADER_KEYS: frozenset[str] = frozenset(
    {"authorization", "proxy-authorization", "proxy_authorization"}
)

_AUTH_SINGLE_TOKEN_SCHEMES = (
    r"Bearer|ApiToken|Basic|Splunk|Token|JWT|OAuth|Negotiate|NTLM|SSWS|Bot|DPoP|ApiKey"
)
_AUTH_SINGLE_TOKEN_SCHEME_SET: frozenset[str] = frozenset(
    {
        "bearer",
        "apitoken",
        "basic",
        "splunk",
        "token",
        "apikey",
        "jwt",
        "oauth",
        "negotiate",
        "ntlm",
        "ssws",
        "bot",
        "dpop",
    }
)
_AUTH_MULTIPARAM_SCHEMES = (
    r"Digest|AWS4-HMAC-SHA256|AWS4-ECDSA-P256-SHA256|HMAC|HOBA|Mutual|"
    r"SCRAM-SHA-256|SCRAM-SHA-1|Signature|Hawk|VAPID"
)
_NON_AUTH_LOG_KEYS: frozenset[str] = frozenset(
    {
        "host",
        "hostname",
        "ip",
        "src",
        "dst",
        "src_ip",
        "dst_ip",
        "port",
        "method",
        "path",
        "url",
        "status",
        "status_code",
        "env",
        "region",
        "cluster",
        "zone",
        "tenant",
        "provider",
        "mode",
        "msg",
        "message",
        "event",
        "event_key",
        "run_id",
        "user_agent",
        "ua",
        "time",
        "timestamp",
        "ts_iso",
        "level",
        "severity",
        "source",
        "index",
        "sourcetype",
        "page",
        "limit",
        "offset",
        "service",
        "component",
        "logger",
        "trace_id",
        "span_id",
        "request_id",
        "req_id",
        "corr_id",
        "correlation_id",
    }
)

_NON_AUTH_SPACE_LOG_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "ts",
        "headers",
        "uri",
        "app",
        "expires_in",
        "date",
        "namespace",
        "pod",
        "node",
        "datacenter",
        "dc",
        "az",
        "account",
        "account_id",
        "project",
        "project_id",
        "org",
        "org_id",
        "session_id",
        "client_id",
    }
)

_MULTIPARAM_SPACE_OPTIONAL_AUTH_KEYS: frozenset[str] = frozenset(
    {"id", "ts", "headers", "uri", "app", "expires_in"}
)

_UNAMBIGUOUS_HTTP_AUTH_PARAM_KEYS: frozenset[str] = frozenset(
    {
        "realm",
        "nonce",
        "qop",
        "nc",
        "cnonce",
        "response",
        "opaque",
        "algorithm",
        "keyid",
        "signature",
        "mac",
        "signedheaders",
    }
)

_HTTP_AUTH_PARAM_KEYS: frozenset[str] = frozenset(
    {
        "realm",
        "nonce",
        "qop",
        "nc",
        "cnonce",
        "response",
        "opaque",
        "algorithm",
        "keyid",
        "signature",
        "mac",
        "key",
        "token",
        "auth",
        "credential",
        "signedheaders",
        "api_key",
        "apikey",
        "secret",
    }
)

# 1. URL userinfo: https://user:pass@host, postgresql+pg8000://user:pass@host, mysql+pymysql://...
_URL_USERINFO_RE = re.compile(
    r"(https?|wss?|ftp|"
    r"postgresql(?:\+[a-z0-9_]+)?|postgres(?:\+[a-z0-9_]+)?|"
    r"mysql(?:\+[a-z0-9_]+)?|mariadb(?:\+[a-z0-9_]+)?|"
    r"mssql(?:\+[a-z0-9_]+)?|oracle(?:\+[a-z0-9_]+)?|sqlite(?:\+[a-z0-9_]+)?)"
    r"://([^/\s:@\"']++):([^/\s@\"']++)@",
    re.IGNORECASE,
)

# 2. Header / key-value assignments (key-first O(N) scan; value matched only for sensitive keys).
_HEADER_KEY_SEP_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(-*+)([A-Za-z0-9_][A-Za-z0-9_-]*+)[ \t]*+([:=])[ \t]*+"
)
_REDACTED_PLACEHOLDERS: frozenset[str] = frozenset(
    {"<REDACTED>", "<REDACTED_JWT>", "<REDACTED_MAX_DEPTH>"}
)
_REDACTED_PLACEHOLDER_PAT = r"<REDACTED(?:_JWT|_MAX_DEPTH)?>"
_REDACTED_PLACEHOLDER_RE = re.compile(_REDACTED_PLACEHOLDER_PAT)


def _is_redacted_placeholder(val: str) -> bool:
    return val in _REDACTED_PLACEHOLDERS


_ENV_VAR_REF_RE = re.compile(
    r"^(?:\$[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|\$\{[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\}|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)$"
)
_ENV_VAR_BRACED_AT_START_RE = re.compile(
    r"\$\{[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\}(?=[\])](?:$|\s|[,;\"'})\]&<]))"
)
_AUTH_SCHEME_ENV_VAR_REF_RE = re.compile(
    r"^(?i:"
    + _AUTH_SINGLE_TOKEN_SCHEMES
    + r")[ \t]+(?:\$[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|\$\{[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\})$"
)


def _is_env_var_reference(
    val: str,
    *,
    allow_trailing_dot: bool = False,
    allow_auth_scheme: bool = False,
) -> bool:
    if not val:
        return False
    if allow_trailing_dot and val.startswith("$") and val.endswith("."):
        return bool(_ENV_VAR_REF_RE.fullmatch(val[:-1]))
    if _ENV_VAR_REF_RE.fullmatch(val):
        return True
    if allow_auth_scheme and _AUTH_SCHEME_ENV_VAR_REF_RE.fullmatch(val):
        return True
    return False


_QUOTED_START_RE = re.compile(r"(\\*+)([\"'])")
_AUTH_MULTI_SCHEME_RE = re.compile(r"(?i)(" + _AUTH_MULTIPARAM_SCHEMES + r")([ \t]++)")
_AUTH_SINGLE_SCHEME_RE = re.compile(r"(?i)(" + _AUTH_SINGLE_TOKEN_SCHEMES + r")([ \t]++)")
_AUTH_UNKNOWN_SCHEME_RE = re.compile(
    r"(?!sk-|AIza|gh[pousr]_|github_pat_|AKIA|xox[baprs]-|eyJ|<REDACTED)"
    r"([A-Za-z][A-Za-z0-9-]*+[ \t]++)"
)
_BS_RUN_RE = re.compile(r"\\++")
_CLOSING_TAG_RE = re.compile(r"</[A-Za-z][A-Za-z0-9:-]{0,31}>")
_KV_STOP_SCAN_RE = re.compile(r"[&\s,;\"'<>{}\])\\]")
_KV_NEXT_KEY_RE = re.compile(
    rf"(?:[A-Za-z0-9_][A-Za-z0-9_-]*+|{_REDACTED_PLACEHOLDER_PAT})="
)
_KV_SEMI_STOP_RE = re.compile(
    rf"[ \t\r\n}}\]]|$|(?:[A-Za-z0-9_][A-Za-z0-9_-]*+|{_REDACTED_PLACEHOLDER_PAT})="
)
_COMMA_SEP_RE = re.compile(r"[ \t]*+,[ \t]*+")
_AUTH_KV_QUOTED_RE = re.compile(r"([A-Za-z0-9_-]++[ \t]*+=[ \t]*+)(\\*+)([\"'])")
_AUTH_KV_PREFIX_RE = re.compile(r"([A-Za-z0-9_-]++)[ \t]*+([=:])")
_AUTH_MORE_PARAMS_KV_RE = re.compile(r"[ \t]*+,[ \t]*+([A-Za-z0-9_-]++)[ \t]*+=")
_AUTH_REDACTED_KV_RE = re.compile(rf"[A-Za-z0-9_-]++={_REDACTED_PLACEHOLDER_PAT}")
_QUOTE_SPECIAL_RE = re.compile(r"[\n\"'\\]")
_QUOTE_NO_NL_RE = re.compile(r"[\"'\\]")

# 3. Standalone Bearer / ApiToken schemes.
_BEARER_HINT_RE = re.compile(r"(?i)bearer|apitoken")
_BEARER_SCHEME_START_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?:(token_type)[ \t]*+[:=][ \t]*+)?(Bearer|ApiToken)[ \t]++"
)
_BEARER_PLAIN_RUN_RE = re.compile(r"[A-Za-z0-9._~+/=$-]++")
_KV_SEP_AHEAD_RE = re.compile(r"[ \t]*+[=:]")
_SPACE_EQ_RE = re.compile(r"[ \t]*+=[ \t]*+")
_IDENT_FULL_RE = re.compile(r"[A-Za-z0-9_-]++")

# 4. JWTs (header.payload.signature or header.payload).
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{6,}+\.[A-Za-z0-9_-]{6,}+(?:\.[A-Za-z0-9_=-]{4,}+)?\b"
)

# 5. URL query parameters carrying credentials/signatures (key-first O(N) scan).
_URL_QUERY_KEY_RE = re.compile(
    r"([?&;])([A-Za-z0-9_][A-Za-z0-9_-]*+)=",
    re.IGNORECASE,
)
_URL_QUERY_SCAN_RE = re.compile(r"[?&#;\s\"'<>{}\]),]")

# 6. Quoted JSON/Python-repr/escaped-JSON secret fields (start anchor; closing quote scanned).
_QUOTED_FIELD_START_RE = re.compile(
    r"(?i)(?<!\\)(\\*+)([\"'])([A-Za-z0-9_-]++)\1\2\s*+:\s*+(\\*+)([\"'])"
)

# 7. Unquoted key="quoted value" / key='quoted value' / key: "quoted value" assignments.
_QUOTED_ASSIGNMENT_START_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(-*+)([A-Za-z0-9_][A-Za-z0-9_-]*+)\s*+([:=])\s*+(\\*+)([\"'])"
)

# 8. Well-known vendor secret prefixes, Vault URIs, and Vault service tokens.
_VENDOR_PREFIX_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{10,}+|AIza[A-Za-z0-9_-]{20,}+|gh[pousr]_[A-Za-z0-9]{10,}+|"
    r"github_pat_[A-Za-z0-9_]{10,}+|"
    r"(?-i:glpat-[A-Za-z0-9_-]{16,}+)|"
    r"AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{10,}+)\b"
)
_VAULT_URI_RE = re.compile(r"vault://[^\s\"'<>]+", re.IGNORECASE)
_VAULT_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_-])hvs\.[A-Za-z0-9_.-]{10,}")


@lru_cache(maxsize=1024)
def _is_sensitive_key(key: str) -> bool:
    low = key.strip().lower()
    if not low or low in _NON_SECRET_METADATA_KEYS:
        return False
    if low in _SENSITIVE_KEY_EXACT:
        return True
    if low.endswith(("_token", "-token")):
        return True
    return bool(_SENSITIVE_KEY_RE.search(low))


def _is_sensitive_url_param(key: str) -> bool:
    low = key.strip().lower()
    if not low or low in _NON_SECRET_METADATA_KEYS:
        return False
    return _is_sensitive_key(low) or low in _URL_QUERY_EXTRA_KEYS


def _closing_quote_step(backslash_count: int) -> int:
    if (backslash_count & (backslash_count + 1)) == 0:
        return 2 * (backslash_count + 1)
    if backslash_count % 2 == 0:
        return 2
    return 0


def _is_valid_json_after_comma(text: str, comma_pos: int) -> bool:
    n = len(text)
    k = comma_pos + 1
    while k < n and text[k] in (" ", "\t", "\r", "\n"):
        k += 1
    if k >= n:
        return True
    ch = text[k]
    if ch in ('"', "'", "\\", "{", "[", "}", "]"):
        return True
    end = -1
    if ch == "-" or ("0" <= ch <= "9"):
        j = k + 1
        while j < n and ("0" <= text[j] <= "9" or text[j] in (".", "-", "+", "e", "E")):
            j += 1
        if j > k + 1 or ch != "-":
            end = j
    elif text.startswith("true", k):
        end = k + 4
    elif text.startswith("false", k):
        end = k + 5
    elif text.startswith("null", k):
        end = k + 4
    if end == -1:
        return False
    while end < n and text[end] in (" ", "\t", "\r", "\n"):
        end += 1
    return end >= n or text[end] in (",", "]", "}")


def _bs2_gt2_matches(text: str, quote_pos: int, *, json_field: bool) -> bool:
    n = len(text)
    after_pos = quote_pos + 1
    if json_field:
        k = after_pos
        while k < n and text[k] in (" ", "\t"):
            k += 1
        if k >= n:
            return True
        if text[k] in "}]\r\n":
            return True
        if text[k] == ",":
            return _is_valid_json_after_comma(text, k)
        return False
    return after_pos >= n or text[after_pos] in " \t\r\n,};])"


def _is_json_val_opener(text: str, quote_start: int) -> bool:
    j = quote_start - 1
    while j >= 0 and text[j] in (" ", "\t", "\r", "\n"):
        j -= 1
    if j < 0:
        return False
    ch = text[j]
    if ch == "[":
        return True
    if ch == ":":
        j -= 1
        while j >= 0 and text[j] in (" ", "\t", "\r", "\n"):
            j -= 1
        return j >= 0 and text[j] in ('"', "'")
    if ch == ",":
        j -= 1
        while j >= 0 and text[j] in (" ", "\t", "\r", "\n"):
            j -= 1
        if j < 0:
            return False
        prev = text[j]
        if prev in ('"', "'", "]", "}"):
            return True
        tok_start: int | None = None
        if "0" <= prev <= "9":
            k = j - 1
            while k >= 0 and (
                "0" <= text[k] <= "9" or text[k] in (".", "-", "+", "e", "E")
            ):
                k -= 1
            if k < 0 or not (text[k].isalnum() or text[k] == "_"):
                tok_start = k
        elif prev == "e":
            if j >= 3 and text[j - 3 : j + 1] == "true" and (
                j == 3 or not (text[j - 4].isalnum() or text[j - 4] == "_")
            ):
                tok_start = j - 4
            elif j >= 4 and text[j - 4 : j + 1] == "false" and (
                j == 4 or not (text[j - 5].isalnum() or text[j - 5] == "_")
            ):
                tok_start = j - 5
        elif prev == "l" and j >= 3 and text[j - 3 : j + 1] == "null" and (
            j == 3 or not (text[j - 4].isalnum() or text[j - 4] == "_")
        ):
            tok_start = j - 4
        if tok_start is None:
            return False
        while tok_start >= 0 and text[tok_start] in (" ", "\t", "\r", "\n"):
            tok_start -= 1
        return tok_start >= 0 and text[tok_start] in (":", "[", ",")
    return False


def _is_valid_multiline_close(
    text: str,
    cand_idx: int,
    close_after: int,
    line_start: int,
    *,
    json_field: bool,
) -> bool:
    n = len(text)
    j = cand_idx - 1
    while j >= line_start and text[j] in (" ", "\t"):
        j -= 1
    if j >= line_start and text[j] in ("=", ":"):
        return False

    if json_field:
        k = close_after
        while k < n and text[k] in (" ", "\t"):
            k += 1
        return k >= n or text[k] in ",}]\r\n"

    return close_after >= n or text[close_after] in " \t\r\n,;})]"


def _build_pem_end_index(text: str) -> tuple[dict[str, list[int]], list[int]]:
    end_index: dict[str, list[int]] = {}
    pos = 0
    while (end_idx := text.find("-----END ", pos)) != -1:
        label_start = end_idx + 9
        header_end = text.find("-----", label_start)
        if header_end == -1:
            break
        label = text[label_start:header_end]
        if "\n" in label or "\r" in label:
            pos = end_idx + 9
            continue
        end_index.setdefault(label, []).append(end_idx)
        pos = header_end + 5

    begin_positions: list[int] = []
    if end_index:
        pos = 0
        while (begin_idx := text.find("-----BEGIN ", pos)) != -1:
            begin_positions.append(begin_idx)
            pos = begin_idx + 11
    return end_index, begin_positions


def _extract_pem_header(
    text: str, start: int, first_nl: int, n: int
) -> tuple[bool, str | None, int]:
    line1 = text[start:first_nl]
    begin_rel = line1.find("-----BEGIN ")
    if begin_rel != -1:
        begin_abs = start + begin_rel
    elif not line1.strip(" \t\r"):
        j = first_nl + 1
        while j < n and text[j] in (" ", "\t", "\r", "\n"):
            j += 1
        if text.startswith("-----BEGIN ", j):
            begin_abs = j
        else:
            return False, None, start
    else:
        return False, None, start

    label_start = begin_abs + 11
    header_end = text.find("-----", label_start)
    if (
        header_end == -1
        or "\n" in text[label_start:header_end]
        or "\r" in text[label_start:header_end]
    ):
        return True, None, label_start
    return True, text[label_start:header_end], header_end + 5


def _find_closing_quote_ex(
    text: str,
    start: int,
    backslash_count: int,
    quote_char: str,
    *,
    json_field: bool,
    pem_index: tuple[dict[str, list[int]], list[int]] | None = None,
    max_end: int | None = None,
) -> tuple[int | None, int]:
    """Return ``(close_idx, unclosed_end)`` for a quoted value starting at ``start``."""
    n = len(text)
    scan_end = n if max_end is None else min(n, max_end)
    if start >= scan_end:
        return None, scan_end
    step = _closing_quote_step(backslash_count)
    fast_i = start
    first_nl: int | None = None
    if backslash_count == 0:
        while fast_i < scan_end:
            q_pos = text.find(quote_char, fast_i, scan_end)
            bs_limit = q_pos if q_pos != -1 else scan_end
            bs_pos = text.find("\\", fast_i, bs_limit)
            seg_end = bs_pos if bs_pos != -1 else bs_limit
            nl_pos = text.find("\n", fast_i, seg_end)
            if nl_pos != -1:
                first_nl = nl_pos
                break
            if bs_pos != -1:
                if bs_pos + 1 >= scan_end:
                    return None, scan_end
                if text[bs_pos + 1] == "\n":
                    first_nl = bs_pos + 1
                    break
                fast_i = bs_pos + 2
                continue
            if q_pos != -1:
                return q_pos, q_pos
            return None, scan_end
        else:
            return None, scan_end
    else:
        while fast_i < scan_end:
            bs_pos = text.find("\\", fast_i, scan_end)
            seg_end = bs_pos if bs_pos != -1 else scan_end
            nl_pos = text.find("\n", fast_i, seg_end)
            if nl_pos != -1:
                first_nl = nl_pos
                break
            if bs_pos == -1:
                return None, scan_end
            bs = 1
            while bs_pos + bs < n and text[bs_pos + bs] == "\\":
                bs += 1
            if bs_pos + bs < n and text[bs_pos + bs] == quote_char:
                is_match = False
                if step and bs >= backslash_count and (bs - backslash_count) % step == 0:
                    if backslash_count == 2 and bs > 2 and (bs - 2) % 4 == 0:
                        is_match = _bs2_gt2_matches(text, bs_pos + bs, json_field=json_field)
                    else:
                        is_match = True
                elif not step and bs == backslash_count:
                    is_match = True
                if is_match:
                    cand_idx = bs_pos + bs - backslash_count
                    if cand_idx >= scan_end:
                        return None, scan_end
                    return cand_idx, cand_idx
                fast_i = bs_pos + bs + 1
                continue
            fast_i = bs_pos + bs
        else:
            return None, scan_end

    line1_end = scan_end if first_nl is None else first_nl

    is_pem = False
    end_marker = -1
    if first_nl is not None:
        is_pem, pem_label, search_from = _extract_pem_header(text, start, first_nl, n)
        if not is_pem and _is_redacted_placeholder(text[start:first_nl].rstrip("\r")):
            return None, first_nl
        if is_pem and pem_label is not None:
            if pem_index is not None:
                end_map, begin_positions = pem_index
                positions = end_map.get(pem_label)
                if positions:
                    pos_i = bisect.bisect_left(positions, search_from)
                    if pos_i < len(positions):
                        cand_end = positions[pos_i]
                        b_i = bisect.bisect_left(begin_positions, search_from)
                        if b_i < len(begin_positions) and begin_positions[b_i] < cand_end:
                            end_marker = -1
                        else:
                            end_marker = cand_end
            else:
                cand_end = text.find(f"-----END {pem_label}-----", search_from)
                if cand_end != -1:
                    next_begin = text.find("-----BEGIN ", search_from, cand_end)
                    end_marker = -1 if next_begin != -1 else cand_end

    i = start
    line_start = start
    limit = line1_end
    in_multiline = False

    while True:
        while i < limit:
            if backslash_count == 0:
                q_pos = text.find(quote_char, i, limit)
                bs_limit = q_pos if q_pos != -1 else limit
                bs_pos = text.find("\\", i, bs_limit)
                if q_pos == -1 and bs_pos == -1:
                    i = limit
                    break
                if bs_pos != -1:
                    if bs_pos + 1 >= scan_end:
                        i = scan_end
                        break
                    if not in_multiline and bs_pos + 1 == line1_end:
                        i = bs_pos + 2
                        break
                    i = bs_pos + 2
                    continue
                cand_idx = q_pos
                if in_multiline:
                    nl_before = text.rfind("\n", line_start, cand_idx)
                    if nl_before != -1:
                        line_start = nl_before + 1
                close_after = cand_idx + 1
                if in_multiline:
                    if is_pem:
                        if end_marker != -1:
                            if cand_idx >= end_marker:
                                return cand_idx, cand_idx
                            i = cand_idx + 1
                            continue
                        if not _is_valid_multiline_close(
                            text, cand_idx, close_after, line_start, json_field=json_field
                        ):
                            unclosed = (
                                max(start, line_start - 1) if line_start > start else first_nl
                            )
                            return None, unclosed if unclosed is not None else scan_end
                        return cand_idx, cand_idx
                    if _is_valid_multiline_close(
                        text, cand_idx, close_after, line_start, json_field=json_field
                    ):
                        return cand_idx, cand_idx
                    return None, first_nl if first_nl is not None else scan_end
                return cand_idx, cand_idx

            bs_pos = text.find("\\", i, limit)
            if bs_pos == -1:
                i = limit
                break
            if in_multiline:
                nl_before = text.rfind("\n", line_start, bs_pos)
                if nl_before != -1:
                    line_start = nl_before + 1
            i = bs_pos
            bs = 0
            while i + bs < n and text[i + bs] == "\\":
                bs += 1
            if i + bs < n and text[i + bs] == quote_char:
                is_match = False
                if step and bs >= backslash_count and (bs - backslash_count) % step == 0:
                    if backslash_count == 2 and bs > 2 and (bs - 2) % 4 == 0:
                        is_match = _bs2_gt2_matches(text, i + bs, json_field=json_field)
                    else:
                        is_match = True
                elif not step and bs == backslash_count:
                    is_match = True

                if is_match:
                    cand_idx = i + bs - backslash_count
                    if cand_idx >= scan_end:
                        return None, first_nl if (first_nl is not None and not is_pem) else scan_end
                    close_after = i + bs + 1
                    if in_multiline:
                        if is_pem:
                            if end_marker != -1:
                                if cand_idx >= end_marker:
                                    return cand_idx, cand_idx
                                i += bs + 1
                                continue
                            if not _is_valid_multiline_close(
                                text, cand_idx, close_after, line_start, json_field=json_field
                            ):
                                unclosed = (
                                    max(start, line_start - 1)
                                    if line_start > start
                                    else first_nl
                                )
                                return None, unclosed if unclosed is not None else scan_end
                            return cand_idx, cand_idx
                        if _is_valid_multiline_close(
                            text, cand_idx, close_after, line_start, json_field=json_field
                        ):
                            return cand_idx, cand_idx
                        return None, first_nl if first_nl is not None else scan_end
                    return cand_idx, cand_idx
                i += bs + 1
                continue
            i += bs
            continue

        if in_multiline or first_nl is None:
            break
        in_multiline = True
        if i <= first_nl:
            i = first_nl + 1
        line_start = first_nl + 1
        limit = scan_end

    if first_nl is None or is_pem:
        return None, scan_end
    return None, first_nl


def _find_closing_quote(
    text: str, start: int, backslash_count: int, quote_char: str
) -> int | None:
    """Return the index where the matching closing quote delimiter begins, or ``None``."""
    close_idx, _ = _find_closing_quote_ex(
        text, start, backslash_count, quote_char, json_field=False
    )
    return close_idx


_ASCII_KEY_CHARS: frozenset[str] = frozenset(string.ascii_letters + string.digits + "_-")


def _find_prev_colon_key_start(text: str, colon_idx: int, min_pos: int) -> int | None:
    j = colon_idx - 1
    while j >= min_pos and text[j].isspace():
        j -= 1
    if j < min_pos:
        return None
    q_ch = text[j]
    if q_ch not in ('"', "'"):
        return None
    k = j - 1
    bs_end = k
    while k >= min_pos and text[k] == "\\":
        k -= 1
    close_bs = bs_end - k
    key_end = k
    while k >= min_pos and text[k] in _ASCII_KEY_CHARS:
        k -= 1
    if k == key_end or k < min_pos or text[k] != q_ch:
        return None
    k -= 1
    open_bs_end = k
    while k >= min_pos and text[k] == "\\":
        k -= 1
    if (open_bs_end - k) != close_bs:
        return None
    return k + 1


def _next_kv_sep(
    text: str,
    start: int,
    end: int | None = None,
    *,
    has_colon: bool = True,
    has_eq: bool = True,
) -> int:
    stop = len(text) if end is None else end
    if not has_colon:
        return text.find("=", start, stop) if has_eq else -1
    c_idx = text.find(":", start, stop)
    if not has_eq:
        return c_idx
    if c_idx == -1:
        return text.find("=", start, stop)
    e_idx = text.find("=", start, c_idx)
    return e_idx if e_idx != -1 else c_idx


def _advance_in_ranges(
    scan_pos: int, ranges: list[tuple[int, int]] | None, range_idx: int
) -> tuple[int, int]:
    if ranges is None:
        return scan_pos, range_idx
    n_ranges = len(ranges)
    while range_idx < n_ranges and scan_pos >= ranges[range_idx][1]:
        range_idx += 1
    if range_idx >= n_ranges:
        return -1, range_idx
    if scan_pos < ranges[range_idx][0]:
        scan_pos = ranges[range_idx][0]
    return scan_pos, range_idx


def _shift_ranges(
    ranges: list[tuple[int, int]] | None,
    edits: list[tuple[int, int, int]],
    new_len: int,
) -> list[tuple[int, int]] | None:
    if ranges is None or not edits:
        return ranges
    out: list[tuple[int, int]] = []
    delta = 0
    ei = 0
    ne = len(edits)
    for rs, re_ in ranges:
        while ei < ne and edits[ei][1] <= rs:
            es, ee, rlen = edits[ei]
            delta += rlen - (ee - es)
            ei += 1
        if ei < ne and edits[ei][0] < rs:
            es, ee, rlen = edits[ei]
            new_rs = es + delta + rlen
            if ee >= re_:
                continue
            cur_delta = delta + rlen - (ee - es)
            j = ei + 1
        else:
            new_rs = rs + delta
            cur_delta = delta
            j = ei
        while j < ne and edits[j][0] < re_:
            es, ee, rlen = edits[j]
            if ee > re_:
                new_re = es + cur_delta + rlen
                if new_rs > new_re:
                    new_rs = new_re
                break
            cur_delta += rlen - (ee - es)
            j += 1
        else:
            new_re = re_ + cur_delta
        new_rs = max(0, min(new_len, new_rs))
        new_re = max(new_rs, min(new_len, new_re))
        if out and new_rs <= out[-1][1]:
            if new_re > out[-1][1]:
                out[-1] = (out[-1][0], new_re)
        elif new_rs < new_re:
            out.append((new_rs, new_re))
    return out


def _find_prev_unquoted_key_start(
    text: str, sep_idx: int, min_pos: int, *, ws_chars: str | None
) -> int | None:
    j = sep_idx - 1
    if ws_chars is None:
        while j >= min_pos and text[j].isspace():
            j -= 1
    else:
        while j >= min_pos and text[j] in ws_chars:
            j -= 1
    if j < min_pos:
        return None
    if text[j] not in _ASCII_KEY_CHARS:
        return None
    k = j - 1
    while k >= min_pos and text[k] in _ASCII_KEY_CHARS:
        k -= 1
    return k + 1


def _redact_quoted_fields(
    text: str,
    *,
    preserve_env_var_refs: bool = False,
    _scan_ranges: list[tuple[int, int]] | None = None,
    _edits_out: list[tuple[int, int, int]] | None = None,
) -> str:
    parts: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    range_idx = 0
    pem_index: tuple[dict[str, list[int]], list[int]] | None = None
    while scan_pos < n:
        if _scan_ranges is not None:
            scan_pos, range_idx = _advance_in_ranges(scan_pos, _scan_ranges, range_idx)
            if scan_pos == -1:
                break
            range_end = _scan_ranges[range_idx][1]
        else:
            range_end = n
        if n > 4096:
            colon_idx = text.find(":", scan_pos, range_end)
            if colon_idx == -1:
                scan_pos = range_end
                continue
            cand_start = _find_prev_colon_key_start(text, colon_idx, scan_pos)
            if cand_start is None:
                scan_pos = colon_idx + 1
                continue
            match = _QUOTED_FIELD_START_RE.match(text, cand_start)
            if match is None:
                scan_pos = colon_idx + 1
                continue
        else:
            match = _QUOTED_FIELD_START_RE.search(text, scan_pos, range_end)
            if match is None:
                scan_pos = range_end
                continue
        key = match.group(3)
        if not _is_sensitive_key(key):
            scan_pos = match.end()
            continue

        if pem_index is None:
            pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])

        q2_backslashes = match.group(4)
        q2_char = match.group(5)
        close_idx, unclosed_end = _find_closing_quote_ex(
            text,
            match.end(),
            len(q2_backslashes),
            q2_char,
            json_field=True,
            pem_index=pem_index,
        )
        q1 = f"{match.group(1)}{match.group(2)}"
        q2 = f"{q2_backslashes}{q2_char}"

        if close_idx is None:
            end_idx = max(match.end(), unclosed_end)
            if (
                end_idx > match.end()
                and end_idx < n
                and text[end_idx] == "\n"
                and text[end_idx - 1] == "\r"
            ):
                end_idx -= 1
            val = text[match.end() : end_idx]
            if (
                not val
                or _is_redacted_placeholder(val)
                or (preserve_env_var_refs and _is_env_var_reference(val, allow_auth_scheme=True))
            ):
                scan_pos = end_idx
                continue
            repl = f"{q1}{key}{q1}: {q2}<REDACTED>"
            parts.append(text[pos : match.start()])
            parts.append(repl)
            if _edits_out is not None:
                _edits_out.append((match.start(), end_idx, len(repl)))
            pos = end_idx
            scan_pos = end_idx
            continue

        close_end = close_idx + len(q2_backslashes) + 1
        val = text[match.end() : close_idx]
        if (
            not val
            or _is_redacted_placeholder(val)
            or (preserve_env_var_refs and _is_env_var_reference(val, allow_auth_scheme=True))
        ):
            scan_pos = close_end
            continue

        repl = f"{q1}{key}{q1}: {q2}<REDACTED>{q2}"
        parts.append(text[pos : match.start()])
        parts.append(repl)
        if _edits_out is not None:
            _edits_out.append((match.start(), close_end, len(repl)))
        pos = close_end
        scan_pos = close_end

    if pos == 0:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _redact_quoted_assignments(
    text: str,
    *,
    preserve_env_var_refs: bool = False,
    _scan_ranges: list[tuple[int, int]] | None = None,
    _edits_out: list[tuple[int, int, int]] | None = None,
) -> str:
    parts: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    range_idx = 0
    if _scan_ranges is not None:
        has_colon = any(text.find(":", rs, re_) != -1 for rs, re_ in _scan_ranges)
        has_eq = any(text.find("=", rs, re_) != -1 for rs, re_ in _scan_ranges)
    else:
        has_colon = ":" in text if n > 4096 else True
        has_eq = "=" in text if n > 4096 else True
    pem_index: tuple[dict[str, list[int]], list[int]] | None = None
    while scan_pos < n:
        if _scan_ranges is not None:
            scan_pos, range_idx = _advance_in_ranges(scan_pos, _scan_ranges, range_idx)
            if scan_pos == -1:
                break
            range_end = _scan_ranges[range_idx][1]
        else:
            range_end = n
        if n > 4096:
            sep_idx = _next_kv_sep(
                text, scan_pos, range_end, has_colon=has_colon, has_eq=has_eq
            )
            if sep_idx == -1:
                scan_pos = range_end
                continue
            cand_start = _find_prev_unquoted_key_start(
                text, sep_idx, scan_pos, ws_chars=None
            )
            if cand_start is None:
                scan_pos = sep_idx + 1
                continue
            match = _QUOTED_ASSIGNMENT_START_RE.match(text, cand_start)
            if match is None:
                scan_pos = sep_idx + 1
                continue
        else:
            match = _QUOTED_ASSIGNMENT_START_RE.search(text, scan_pos, range_end)
            if match is None:
                scan_pos = range_end
                continue
        cli_prefix = match.group(1)
        key = match.group(2)
        if not _is_sensitive_key(key):
            scan_pos = match.end()
            continue

        if pem_index is None:
            pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])

        sep = match.group(3)
        sep_out = ": " if sep == ":" else "="
        q_backslashes = match.group(4)
        q_char = match.group(5)
        q = f"{q_backslashes}{q_char}"
        close_idx, unclosed_end = _find_closing_quote_ex(
            text,
            match.end(),
            len(q_backslashes),
            q_char,
            json_field=False,
            pem_index=pem_index,
        )

        if close_idx is None:
            end_idx = max(match.end(), unclosed_end)
            if (
                end_idx > match.end()
                and end_idx < n
                and text[end_idx] == "\n"
                and text[end_idx - 1] == "\r"
            ):
                end_idx -= 1
            val = text[match.end() : end_idx]
            if (
                not val
                or _is_redacted_placeholder(val)
                or (preserve_env_var_refs and _is_env_var_reference(val, allow_auth_scheme=True))
            ):
                scan_pos = end_idx
                continue
            repl = f"{cli_prefix}{key}{sep_out}{q}<REDACTED>"
            parts.append(text[pos : match.start()])
            parts.append(repl)
            if _edits_out is not None:
                _edits_out.append((match.start(), end_idx, len(repl)))
            pos = end_idx
            scan_pos = end_idx
            continue

        close_end = close_idx + len(q_backslashes) + 1
        val = text[match.end() : close_idx]
        if (
            not val
            or _is_redacted_placeholder(val)
            or (preserve_env_var_refs and _is_env_var_reference(val, allow_auth_scheme=True))
        ):
            scan_pos = close_end
            continue

        repl = f"{cli_prefix}{key}{sep_out}{q}<REDACTED>{q}"
        parts.append(text[pos : match.start()])
        parts.append(repl)
        if _edits_out is not None:
            _edits_out.append((match.start(), close_end, len(repl)))
        pos = close_end
        scan_pos = close_end

    if pos == 0:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _redact_pem_blocks(text: str) -> str:
    if "-----BEGIN " not in text:
        return text
    parts: list[str] = []
    pos = 0
    n = len(text)
    while (begin_idx := text.find("-----BEGIN ", pos)) != -1:
        header_end = text.find("-----", begin_idx + 11)
        if header_end == -1 or "\n" in text[begin_idx + 11 : header_end]:
            parts.append(text[pos : begin_idx + 11])
            pos = begin_idx + 11
            continue
        label = text[begin_idx + 11 : header_end]
        if "PRIVATE KEY" not in label.upper():
            parts.append(text[pos : header_end + 5])
            pos = header_end + 5
            continue
        end_marker = f"-----END {label}-----"
        end_idx = text.find(end_marker, header_end + 5)
        close_pos = end_idx + len(end_marker) if end_idx != -1 else n
        parts.append(text[pos:begin_idx])
        parts.append("<REDACTED>")
        pos = close_pos
    if pos == 0:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _scan_url_query_value_end(text: str, start: int) -> int | None:
    """Monotonic O(N) scan for an unquoted URL query value ending."""
    n = len(text)
    cur = start
    angle_depth = 0
    brace_depth = 0
    while cur < n:
        m = _URL_QUERY_SCAN_RE.search(text, cur)
        if m is None:
            end = n
            break
        pos_ch = m.start()
        ch = text[pos_ch]
        if ch == "\\":
            bs_m = _BS_RUN_RE.match(text, pos_ch)
            bs_end = bs_m.end() if bs_m is not None else pos_ch + 1
            if bs_end < n and text[bs_end] in ('"', "'"):
                end = pos_ch
                break
            cur = bs_end
            continue
        if ch == "{":
            if (pos_ch > start and text[pos_ch - 1] == "$") or brace_depth > 0:
                brace_depth += 1
            cur = pos_ch + 1
            continue
        if ch == "}":
            if brace_depth > 0:
                brace_depth -= 1
                cur = pos_ch + 1
                continue
            end = pos_ch
            break
        if ch == "<":
            ph_m = _REDACTED_PLACEHOLDER_RE.match(text, pos_ch)
            if ph_m is not None:
                cur = ph_m.end()
                continue
            if _CLOSING_TAG_RE.match(text, pos_ch) is not None:
                end = pos_ch
                break
            angle_depth += 1
            cur = pos_ch + 1
            continue
        if ch == ">":
            if angle_depth > 0:
                angle_depth -= 1
                cur = pos_ch + 1
                continue
            end = pos_ch
            break
        end = pos_ch
        break
    else:
        end = n
    return end if end > start else None


def _scan_kv_value_end(text: str, start: int, *, multi_param: bool = False) -> int | None:
    """Monotonic O(N) scan for an unquoted header/KV value ending."""
    n = len(text)
    cur = start
    angle_depth = 0
    brace_depth = 0
    while cur < n:
        m = _KV_STOP_SCAN_RE.search(text, cur)
        if m is None:
            end = n
            break
        pos_ch = m.start()
        ch = text[pos_ch]
        if ch == "&":
            if _KV_NEXT_KEY_RE.match(text, pos_ch + 1) is not None:
                end = pos_ch
                break
            cur = pos_ch + 1
            continue
        if ch == ";":
            if not multi_param or _KV_SEMI_STOP_RE.match(text, pos_ch + 1) is not None:
                end = pos_ch
                break
            cur = pos_ch + 1
            continue
        if ch == "\\":
            bs_m = _BS_RUN_RE.match(text, pos_ch)
            bs_end = bs_m.end() if bs_m is not None else pos_ch + 1
            if bs_end < n and text[bs_end] in ('"', "'"):
                end = pos_ch
                break
            cur = bs_end
            continue
        if ch == "{":
            if (pos_ch > start and text[pos_ch - 1] == "$") or brace_depth > 0:
                brace_depth += 1
            cur = pos_ch + 1
            continue
        if ch == "}":
            if brace_depth > 0:
                brace_depth -= 1
                cur = pos_ch + 1
                continue
            end = pos_ch
            break
        if ch == "<":
            ph_m = _REDACTED_PLACEHOLDER_RE.match(text, pos_ch)
            if ph_m is not None:
                cur = ph_m.end()
                continue
            if _CLOSING_TAG_RE.match(text, pos_ch) is not None:
                end = pos_ch
                break
            angle_depth += 1
            cur = pos_ch + 1
            continue
        if ch == ">":
            if angle_depth > 0:
                angle_depth -= 1
                cur = pos_ch + 1
                continue
            if pos_ch + 1 >= n or text[pos_ch + 1] in " \t\r\n,;\"'})]&<":
                end = pos_ch
                break
            cur = pos_ch + 1
            continue
        if ch in ("]", ")"):
            if (
                pos_ch - start <= 20
                and _is_redacted_placeholder(text[start:pos_ch])
                and (pos_ch + 1 >= n or text[pos_ch + 1] in " \t\r\n,;\"'})]&<")
            ):
                end = pos_ch
                break
            cur = pos_ch + 1
            continue
        end = pos_ch
        break
    else:
        end = n
    return end if end > start else None


def _redact_url_query_secrets(
    text: str,
    *,
    preserve_env_var_refs: bool = False,
    _scan_ranges: list[tuple[int, int]] | None = None,
    _edits_out: list[tuple[int, int, int]] | None = None,
) -> str:
    parts: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    range_idx = 0
    pem_index: tuple[dict[str, list[int]], list[int]] | None = None
    quote_tracker: _LineQuoteTracker | None = None
    while scan_pos < n:
        if _scan_ranges is not None:
            scan_pos, range_idx = _advance_in_ranges(scan_pos, _scan_ranges, range_idx)
            if scan_pos == -1:
                break
            range_end = _scan_ranges[range_idx][1]
        else:
            range_end = n
        match = _URL_QUERY_KEY_RE.search(text, scan_pos, range_end)
        if match is None:
            scan_pos = range_end
            continue
        param = match.group(2)
        if not _is_sensitive_url_param(param):
            parts.append(text[pos : match.end()])
            pos = scan_pos = match.end()
            continue
        val_start = match.end()
        if (q_m := _QUOTED_START_RE.match(text, val_start)) is not None:
            if quote_tracker is None:
                quote_tracker = _LineQuoteTracker(text)
            q_snap = quote_tracker.snapshot()
            quote_tracker.advance_to(match.start())
            encl = quote_tracker.innermost_open_ex()
            q_bs = q_m.group(1)
            q_ch = q_m.group(2)
            quote_tracker.advance_to(q_m.start())
            if quote_tracker.is_closing_quote(len(q_bs), q_ch, q_m.start()):
                parts.append(text[pos:val_start])
                pos = scan_pos = val_start
                continue
            if pem_index is None:
                pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
            q = f"{q_bs}{q_ch}"
            close_idx, unclosed_end = _find_closing_quote_ex(
                text, q_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
            )
            if close_idx is None:
                end_idx = max(q_m.end(), unclosed_end)
                encl_end, pem_index = _resolve_encl_end(
                    text, val_start, end_idx, encl, pem_index
                )
                if encl_end < end_idx:
                    end_idx = encl_end
                    quote_tracker.restore(q_snap)
                    quote_tracker.advance_to(end_idx)
                if (
                    end_idx > q_m.end()
                    and end_idx < n
                    and text[end_idx] == "\n"
                    and text[end_idx - 1] == "\r"
                ):
                    end_idx -= 1
                val = text[q_m.end() : end_idx]
                if (
                    not val
                    or _is_redacted_placeholder(val)
                    or (preserve_env_var_refs and _is_env_var_reference(val))
                ):
                    parts.append(text[pos:end_idx])
                    pos = scan_pos = end_idx
                    continue
                repl = f"{match.group(1)}{param}={q}<REDACTED>"
                parts.append(text[pos : match.start()])
                parts.append(repl)
                if _edits_out is not None:
                    _edits_out.append((match.start(), end_idx, len(repl)))
                pos = scan_pos = end_idx
                continue
            close_end = close_idx + len(q_bs) + 1
            encl_end, pem_index = _resolve_encl_end(
                text, val_start, close_end, encl, pem_index
            )
            if encl_end < close_end:
                end_idx = encl_end
                if (
                    end_idx > q_m.end()
                    and end_idx < n
                    and text[end_idx] == "\n"
                    and text[end_idx - 1] == "\r"
                ):
                    end_idx -= 1
                quote_tracker.restore(q_snap)
                quote_tracker.advance_to(end_idx)
                val = text[q_m.end() : end_idx]
                if (
                    not val
                    or _is_redacted_placeholder(val)
                    or (preserve_env_var_refs and _is_env_var_reference(val))
                ):
                    parts.append(text[pos:end_idx])
                    pos = scan_pos = end_idx
                    continue
                repl = f"{match.group(1)}{param}={q}<REDACTED>"
                parts.append(text[pos : match.start()])
                parts.append(repl)
                if _edits_out is not None:
                    _edits_out.append((match.start(), end_idx, len(repl)))
                pos = scan_pos = end_idx
                continue
            val = text[q_m.end() : close_idx]
            if (
                not val
                or _is_redacted_placeholder(val)
                or (preserve_env_var_refs and _is_env_var_reference(val))
            ):
                parts.append(text[pos:close_end])
                pos = scan_pos = close_end
                continue
            repl = f"{match.group(1)}{param}={q}<REDACTED>{q}"
            parts.append(text[pos : match.start()])
            parts.append(repl)
            if _edits_out is not None:
                _edits_out.append((match.start(), close_end, len(repl)))
            pos = scan_pos = close_end
            continue

        val_end = _scan_url_query_value_end(text, val_start)
        if val_end is None:
            parts.append(text[pos:val_start])
            pos = scan_pos = val_start
            continue
        val = text[val_start:val_end]
        if _is_redacted_placeholder(val) or (
            preserve_env_var_refs and _is_env_var_reference(val, allow_trailing_dot=True)
        ):
            parts.append(text[pos:val_end])
            pos = scan_pos = val_end
            continue
        repl = f"{match.group(1)}{param}=<REDACTED>"
        parts.append(text[pos : match.start()])
        parts.append(repl)
        if _edits_out is not None:
            _edits_out.append((match.start(), val_end, len(repl)))
        pos = scan_pos = val_end
    if pos == 0:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _quote_matches(s_bs: int, bs: int) -> bool:
    if bs < s_bs:
        return False
    step = _closing_quote_step(s_bs)
    if step == 0:
        return bs == s_bs
    return (bs - s_bs) % step == 0


class _LineQuoteTracker:
    """Monotonic O(N) per-line quote-parity tracker for distinguishing closing quotes."""

    __slots__ = ("_text", "_n", "_cursor", "_stack")

    def __init__(self, text: str) -> None:
        self._text = text
        self._n = len(text)
        self._cursor = 0
        self._stack: list[tuple[str, int, bool]] = []

    def snapshot(self) -> tuple[int, list[tuple[str, int, bool]]]:
        return (self._cursor, self._stack.copy())

    def restore(self, snap: tuple[int, list[tuple[str, int, bool]]]) -> None:
        self._cursor, saved_stack = snap
        self._stack = saved_stack.copy()

    def _toggle(self, ch: str, bs: int, quote_pos: int) -> None:
        stack = self._stack
        for idx in range(len(stack) - 1, -1, -1):
            s_ch, s_bs, s_json = stack[idx]
            if s_ch == ch and _quote_matches(s_bs, bs):
                if s_bs == 2 and bs > 2 and (bs - 2) % 4 == 0:
                    if not _bs2_gt2_matches(self._text, quote_pos, json_field=s_json):
                        return
                del stack[idx:]
                return
        if (
            bs == 0
            and ch == "'"
            and quote_pos > 0
            and quote_pos + 1 < self._n
            and self._text[quote_pos - 1].isalnum()
            and self._text[quote_pos + 1].isalnum()
        ):
            return
        is_json = bs == 2 and _is_json_val_opener(self._text, quote_pos - bs)
        stack.append((ch, bs, is_json))

    def advance_to(self, target: int) -> None:
        text = self._text
        n = min(target, self._n)
        i = self._cursor
        stack = self._stack
        search_with_nl = _QUOTE_SPECIAL_RE.search
        search_no_nl = _QUOTE_NO_NL_RE.search
        while i < n:
            m = search_with_nl(text, i, n) if stack else search_no_nl(text, i, n)
            if m is None:
                i = n
                break
            pos = m.start()
            ch = text[pos]
            if ch == "\n":
                stack.clear()
                i = pos + 1
                continue
            if ch == "\\":
                bs = 1
                while pos + bs < self._n and text[pos + bs] == "\\":
                    bs += 1
                if pos + bs >= n:
                    i = self._n if pos + bs >= self._n else pos
                    break
                nxt = text[pos + bs]
                if nxt in ("'", '"'):
                    self._toggle(nxt, bs, pos + bs)
                    i = pos + bs + 1
                    continue
                i = pos + bs
                continue
            self._toggle(ch, 0, pos)
            i = pos + 1
        self._cursor = i

    def is_closing_quote(self, bs: int, ch: str, _quote_start: int | None = None) -> bool:
        quote_pos = (_quote_start + bs) if _quote_start is not None else -1
        for s_ch, s_bs, s_json in reversed(self._stack):
            if s_ch == ch and _quote_matches(s_bs, bs):
                if s_bs == 2 and bs > 2 and (bs - 2) % 4 == 0 and quote_pos >= 0:
                    return _bs2_gt2_matches(self._text, quote_pos, json_field=s_json)
                return True
        return False

    def innermost_open(self) -> tuple[str, int] | None:
        if not self._stack:
            return None
        ch, bs, _ = self._stack[-1]
        return (ch, bs)

    def innermost_open_ex(self) -> tuple[str, int, bool] | None:
        if not self._stack:
            return None
        return self._stack[-1]


@lru_cache(maxsize=1024)
def _is_non_auth_separator_key(key_low: str) -> bool:
    return (
        key_low in _NON_AUTH_LOG_KEYS
        or key_low in _NON_SECRET_METADATA_KEYS
        or _is_sensitive_key(key_low)
    )


@lru_cache(maxsize=1024)
def _is_non_auth_space_separator_key(key_low: str) -> bool:
    return _is_non_auth_separator_key(key_low) or key_low in _NON_AUTH_SPACE_LOG_KEYS


@lru_cache(maxsize=1024)
def _is_auth_param_key(key_low: str) -> bool:
    if (
        key_low in _NON_AUTH_LOG_KEYS
        or key_low in _NON_SECRET_METADATA_KEYS
        or _is_sensitive_key(key_low)
    ):
        return False
    if key_low in _HTTP_AUTH_PARAM_KEYS:
        return True
    if key_low.startswith(("auth_", "auth-")):
        return True
    return key_low.endswith(
        (
            "_sig",
            "-sig",
            "_mac",
            "-mac",
            "_key",
            "-key",
            "_auth",
            "-auth",
            "_nonce",
            "-nonce",
            "_signature",
            "-signature",
        )
    )


def _has_comma_auth_param(
    text: str,
    first_kv_key: str,
    after_kv: int,
    *,
    quote_tracker: _LineQuoteTracker,
    pem_index: tuple[dict[str, list[int]], list[int]],
    allow_oauth_params: bool = False,
) -> bool:
    n = len(text)
    has_auth_param = _is_auth_param_key(first_kv_key) or (
        allow_oauth_params and first_kv_key.startswith("oauth_")
    )
    cur = after_kv
    snap = quote_tracker.snapshot()
    try:
        for step_idx in range(32):
            while cur < n and text[cur] in (" ", "\t"):
                cur += 1
            if cur >= n or text[cur] in "\r\n}];":
                return False
            q_chk = _QUOTED_START_RE.match(text, cur)
            if q_chk is not None:
                q_bs = q_chk.group(1)
                q_ch = q_chk.group(2)
                quote_tracker.advance_to(q_chk.start())
                if quote_tracker.is_closing_quote(len(q_bs), q_ch, q_chk.start()):
                    return False
                close_idx, _ = _find_closing_quote_ex(
                    text, q_chk.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
                )
                if close_idx is None:
                    return False
                val_end = close_idx + len(q_bs) + 1
            else:
                sv_end = _scan_kv_value_end(text, cur, multi_param=True)
                if sv_end is None:
                    return False
                val_end = sv_end
            if step_idx > 0 and has_auth_param:
                return True
            more_m = _AUTH_MORE_PARAMS_KV_RE.match(text, val_end)
            if more_m is None:
                if (comma_m := _COMMA_SEP_RE.match(text, val_end)) is not None:
                    cur = comma_m.end()
                    continue
                return step_idx > 0 and has_auth_param
            next_k = more_m.group(1).lower()
            is_oauth_k = allow_oauth_params and next_k.startswith("oauth_")
            if _is_sensitive_key(next_k) and not is_oauth_k and not has_auth_param:
                return False
            if is_oauth_k or _is_auth_param_key(next_k):
                has_auth_param = True
            cur = more_m.end()
        return has_auth_param
    finally:
        quote_tracker.restore(snap)


def _has_space_auth_params(
    text: str,
    first_kv_key: str,
    after_kv: int,
    *,
    quote_tracker: _LineQuoteTracker,
    pem_index: tuple[dict[str, list[int]], list[int]],
) -> bool:
    if _is_non_auth_space_separator_key(first_kv_key):
        return False
    n = len(text)
    snap = quote_tracker.snapshot()
    try:
        while after_kv < n and text[after_kv] in (" ", "\t"):
            after_kv += 1
        if after_kv >= n or text[after_kv] in "\r\n}];":
            return False
        q_chk = _QUOTED_START_RE.match(text, after_kv)
        if q_chk is not None:
            q_bs = q_chk.group(1)
            q_ch = q_chk.group(2)
            quote_tracker.advance_to(q_chk.start())
            if quote_tracker.is_closing_quote(len(q_bs), q_ch, q_chk.start()):
                return False
            close_idx, _ = _find_closing_quote_ex(
                text, q_chk.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
            )
            if close_idx is None:
                return False
            val_end = close_idx + len(q_bs) + 1
        else:
            sv_end = _scan_kv_value_end(text, after_kv, multi_param=False)
            if sv_end is None:
                return False
            val_end = sv_end

        cur = val_end
        ws_start = cur
        while cur < n and text[cur] in (" ", "\t"):
            cur += 1
        if cur == ws_start or cur >= n or text[cur] in "\r\n}];,":
            return False
        kv2 = _AUTH_KV_PREFIX_RE.match(text, cur)
        if kv2 is None or kv2.group(2) == ":":
            return False
        next_k = kv2.group(1).lower()
        if _is_non_auth_space_separator_key(next_k) or _is_sensitive_key(next_k):
            return False
        return True
    finally:
        quote_tracker.restore(snap)


def _has_multiparam_space_auth_ahead(
    text: str,
    after_kv: int,
    *,
    quote_tracker: _LineQuoteTracker | None,
    pem_index: tuple[dict[str, list[int]], list[int]] | None,
) -> int | None:
    n = len(text)
    cur = after_kv
    snap = quote_tracker.snapshot() if quote_tracker is not None else None
    try:
        for _ in range(32):
            while cur < n and text[cur] in (" ", "\t"):
                cur += 1
            if cur >= n or text[cur] in "\r\n}];":
                return None
            q_chk = _QUOTED_START_RE.match(text, cur)
            if q_chk is not None:
                q_bs = q_chk.group(1)
                q_ch = q_chk.group(2)
                if quote_tracker is not None:
                    quote_tracker.advance_to(q_chk.start())
                    if quote_tracker.is_closing_quote(len(q_bs), q_ch, q_chk.start()):
                        return None
                if pem_index is None:
                    pem_index = (
                        _build_pem_end_index(text) if "-----END " in text else ({}, [])
                    )
                close_idx, _ = _find_closing_quote_ex(
                    text, q_chk.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
                )
                if close_idx is None:
                    return None
                val_end = close_idx + len(q_bs) + 1
            else:
                mv_end = _scan_kv_value_end(text, cur, multi_param=True)
                if mv_end is None:
                    return None
                val_end = mv_end

            cur = val_end
            ws_start = cur
            while cur < n and text[cur] in (" ", "\t"):
                cur += 1
            if cur >= n or text[cur] in "\r\n}];":
                return None
            has_comma = False
            if text[cur] == ",":
                has_comma = True
                cur += 1
                while cur < n and text[cur] in (" ", "\t"):
                    cur += 1
                if cur >= n or text[cur] in "\r\n}];":
                    return None
            elif cur == ws_start:
                return None

            next_kv = _AUTH_KV_PREFIX_RE.match(text, cur)
            if next_kv is None or next_kv.group(2) == ":":
                return None
            next_k = next_kv.group(1).lower()
            if next_k in _UNAMBIGUOUS_HTTP_AUTH_PARAM_KEYS:
                return next_kv.start()
            if next_k in _NON_SECRET_METADATA_KEYS or _is_sensitive_key(next_k):
                return None
            if not has_comma:
                if next_k in _NON_AUTH_LOG_KEYS:
                    return None
                if (
                    next_k in _NON_AUTH_SPACE_LOG_KEYS
                    and next_k not in _MULTIPARAM_SPACE_OPTIONAL_AUTH_KEYS
                ):
                    return None
            cur = next_kv.end()
        return None
    finally:
        if quote_tracker is not None and snap is not None:
            quote_tracker.restore(snap)


def _scan_auth_more_params_end(
    text: str,
    first_end: int,
    *,
    allow_unquoted_space_token: bool,
    pem_index: tuple[dict[str, list[int]], list[int]] | None,
    quote_tracker: _LineQuoteTracker | None = None,
    multi_param: bool = False,
) -> int | None:
    n = len(text)
    last_end = first_end
    cur = first_end
    found_more = False
    confirmed_until = -1

    while cur < n:
        iter_snap = quote_tracker.snapshot() if quote_tracker is not None else None
        ws_start = cur
        while cur < n and text[cur] in (" ", "\t"):
            cur += 1
        if cur >= n or text[cur] in "\r\n}];":
            break

        has_comma = False
        if text[cur] == ",":
            has_comma = True
            cur += 1
            while cur < n and text[cur] in (" ", "\t"):
                cur += 1
            if cur >= n or text[cur] in "\r\n}];":
                break
        elif cur == ws_start:
            break

        kv_m = _AUTH_KV_PREFIX_RE.match(text, cur)
        if kv_m is not None:
            kv_key = kv_m.group(1).lower()
            kv_sep = kv_m.group(2)
            if kv_sep == ":":
                break
            if not has_comma and _is_non_auth_space_separator_key(kv_key):
                if not (multi_param and kv_key in _MULTIPARAM_SPACE_OPTIONAL_AUTH_KEYS):
                    break
                if cur >= confirmed_until:
                    conf_pos = _has_multiparam_space_auth_ahead(
                        text,
                        kv_m.end(),
                        quote_tracker=quote_tracker,
                        pem_index=pem_index,
                    )
                    if conf_pos is None:
                        break
                    confirmed_until = conf_pos
            if not multi_param and has_comma and kv_key in _NON_AUTH_LOG_KEYS:
                break
            after_kv = kv_m.end()
            while after_kv < n and text[after_kv] in (" ", "\t"):
                after_kv += 1
            if after_kv >= n or text[after_kv] in "\r\n}];":
                last_end = after_kv
                found_more = True
                cur = after_kv
                continue
            q_m = _QUOTED_START_RE.match(text, after_kv)
            if q_m is not None:
                q_bs = q_m.group(1)
                q_ch = q_m.group(2)
                is_close = False
                if quote_tracker is not None:
                    quote_tracker.advance_to(q_m.start())
                    is_close = quote_tracker.is_closing_quote(len(q_bs), q_ch, q_m.start())
                if not is_close:
                    if pem_index is None:
                        pem_index = (
                            _build_pem_end_index(text) if "-----END " in text else ({}, [])
                        )
                    close_idx, unclosed_end = _find_closing_quote_ex(
                        text, q_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
                    )
                    param_end = (
                        close_idx + len(q_bs) + 1
                        if close_idx is not None
                        else max(q_m.end(), unclosed_end)
                    )
                else:
                    if quote_tracker is not None and iter_snap is not None:
                        quote_tracker.restore(iter_snap)
                    break
            else:
                sv_end = _scan_kv_value_end(text, after_kv, multi_param=multi_param)
                param_end = sv_end if sv_end is not None else after_kv
            last_end = param_end
            found_more = True
            cur = param_end
            continue

        if not has_comma and not allow_unquoted_space_token:
            break

        q_m = _QUOTED_START_RE.match(text, cur)
        if q_m is not None:
            q_bs = q_m.group(1)
            q_ch = q_m.group(2)
            if quote_tracker is not None:
                quote_tracker.advance_to(q_m.start())
                if quote_tracker.is_closing_quote(len(q_bs), q_ch, q_m.start()):
                    if iter_snap is not None:
                        quote_tracker.restore(iter_snap)
                    break
            if pem_index is None:
                pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
            close_idx, unclosed_end = _find_closing_quote_ex(
                text, q_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
            )
            param_end = (
                close_idx + len(q_bs) + 1
                if close_idx is not None
                else max(q_m.end(), unclosed_end)
            )
            last_end = param_end
            found_more = True
            cur = param_end
            continue

        sv_end = _scan_kv_value_end(text, cur, multi_param=multi_param)
        if sv_end is None:
            break
        last_end = sv_end
        found_more = True
        cur = sv_end

    return last_end if found_more else None


def _resolve_encl_end(
    text: str,
    start: int,
    end_pos: int,
    encl: tuple[str, int, bool] | None,
    pem_index: tuple[dict[str, list[int]], list[int]] | None,
) -> tuple[int, tuple[dict[str, list[int]], list[int]] | None]:
    if encl is not None and end_pos > start:
        encl_ch, encl_bs, encl_is_json = encl
        if pem_index is None:
            pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
        encl_close_idx, _ = _find_closing_quote_ex(
            text,
            start,
            encl_bs,
            encl_ch,
            json_field=encl_is_json,
            pem_index=pem_index,
            max_end=end_pos,
        )
        if encl_close_idx is not None and encl_close_idx < end_pos:
            return encl_close_idx, pem_index
    return end_pos, pem_index


def _redact_header_kvs(
    text: str,
    *,
    preserve_env_var_refs: bool = False,
    _scan_ranges: list[tuple[int, int]] | None = None,
    _edits_out: list[tuple[int, int, int]] | None = None,
) -> str:
    parts: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    range_idx = 0
    if _scan_ranges is not None:
        has_colon = any(text.find(":", rs, re_) != -1 for rs, re_ in _scan_ranges)
        has_eq = any(text.find("=", rs, re_) != -1 for rs, re_ in _scan_ranges)
    else:
        has_colon = ":" in text if n > 4096 else True
        has_eq = "=" in text if n > 4096 else True
    pem_index: tuple[dict[str, list[int]], list[int]] | None = None
    quote_tracker: _LineQuoteTracker | None = None
    while scan_pos < n:
        if _scan_ranges is not None:
            scan_pos, range_idx = _advance_in_ranges(scan_pos, _scan_ranges, range_idx)
            if scan_pos == -1:
                break
        if n > 4096:
            match = None
            while scan_pos < n:
                if _scan_ranges is not None:
                    scan_pos, range_idx = _advance_in_ranges(scan_pos, _scan_ranges, range_idx)
                    if scan_pos == -1:
                        scan_pos = n
                        break
                    range_end = _scan_ranges[range_idx][1]
                else:
                    range_end = n
                sep_idx = _next_kv_sep(
                    text, scan_pos, range_end, has_colon=has_colon, has_eq=has_eq
                )
                if sep_idx == -1:
                    scan_pos = range_end
                    continue
                cand_start = _find_prev_unquoted_key_start(text, sep_idx, scan_pos, ws_chars=" \t")
                if cand_start is None:
                    scan_pos = sep_idx + 1
                    continue
                match = _HEADER_KEY_SEP_RE.match(text, cand_start)
                if match is not None:
                    break
                scan_pos = sep_idx + 1
            if match is None:
                break
        else:
            range_end = _scan_ranges[range_idx][1] if _scan_ranges is not None else n
            match = _HEADER_KEY_SEP_RE.search(text, scan_pos, range_end)
            if match is None:
                scan_pos = range_end
                continue
        cli_prefix = match.group(1)
        key = match.group(2)
        if not _is_sensitive_key(key):
            scan_pos = match.end()
            continue

        val_start = match.end()
        if val_start >= n or text[val_start] in "\r\n":
            scan_pos = val_start
            continue

        q_m = _QUOTED_START_RE.match(text, val_start)
        if q_m is not None:
            q_bs = q_m.group(1)
            q_ch = q_m.group(2)
            if quote_tracker is None:
                quote_tracker = _LineQuoteTracker(text)
            quote_tracker.advance_to(q_m.start())
            if quote_tracker.is_closing_quote(len(q_bs), q_ch, q_m.start()):
                scan_pos = val_start
                continue
            if pem_index is None:
                pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
            close_idx, unclosed_end = _find_closing_quote_ex(
                text, q_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
            )
            skip_end = (
                close_idx + len(q_bs) + 1 if close_idx is not None else max(q_m.end(), unclosed_end)
            )
            scan_pos = skip_end
            continue

        sep = match.group(3)
        sep_out = ": " if sep == ":" else "="
        key_low = key.strip().lower()

        multi_m = _AUTH_MULTI_SCHEME_RE.match(text, val_start)
        if multi_m is not None:
            scheme_text = multi_m.group(0)
            after_scheme = multi_m.end()
            if after_scheme >= n or text[after_scheme] in "\r\n":
                scan_pos = after_scheme
                continue
            if quote_tracker is None:
                quote_tracker = _LineQuoteTracker(text)
            quote_tracker.advance_to(match.start())
            encl = quote_tracker.innermost_open_ex()
            multi_snap = quote_tracker.snapshot()
            skip_multi = False
            q_m = _QUOTED_START_RE.match(text, after_scheme)
            if q_m is not None:
                quote_tracker.advance_to(q_m.start())
                if quote_tracker.is_closing_quote(len(q_m.group(1)), q_m.group(2), q_m.start()):
                    if key_low in _AUTH_HEADER_KEYS:
                        parts.append(text[pos:after_scheme])
                        pos = scan_pos = after_scheme
                        continue
                    quote_tracker.restore(multi_snap)
                    skip_multi = True
            if not skip_multi and key_low not in _AUTH_HEADER_KEYS:
                if (kv_p := _AUTH_KV_PREFIX_RE.match(text, after_scheme)) is not None:
                    kv_key = kv_p.group(1).lower()
                    if kv_p.group(2) == ":":
                        quote_tracker.restore(multi_snap)
                        skip_multi = True
                    elif (
                        kv_key not in _HTTP_AUTH_PARAM_KEYS
                        and _is_non_auth_space_separator_key(kv_key)
                    ):
                        if pem_index is None:
                            pem_index = (
                                _build_pem_end_index(text) if "-----END " in text else ({}, [])
                            )
                        if not _has_comma_auth_param(
                            text,
                            kv_key,
                            kv_p.end(),
                            quote_tracker=quote_tracker,
                            pem_index=pem_index,
                        ):
                            quote_tracker.restore(multi_snap)
                            skip_multi = True
            if not skip_multi:
                if q_m is not None:
                    if pem_index is None:
                        pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
                    q_bs = q_m.group(1)
                    q_ch = q_m.group(2)
                    q = f"{q_bs}{q_ch}"
                    close_idx, unclosed_end = _find_closing_quote_ex(
                        text, q_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
                    )
                    if close_idx is not None:
                        close_end = close_idx + len(q_bs) + 1
                        more_end = _scan_auth_more_params_end(
                            text,
                            close_end,
                            allow_unquoted_space_token=True,
                            pem_index=pem_index,
                            quote_tracker=quote_tracker,
                            multi_param=True,
                        )
                        if more_end is None:
                            encl_end, pem_index = _resolve_encl_end(
                                text, after_scheme, close_end, encl, pem_index
                            )
                            if encl_end < close_end:
                                end_pos = encl_end
                                if (
                                    end_pos > q_m.end()
                                    and end_pos < n
                                    and text[end_pos] == "\n"
                                    and text[end_pos - 1] == "\r"
                                ):
                                    end_pos -= 1
                                quote_tracker.restore(multi_snap)
                                quote_tracker.advance_to(end_pos)
                                val = text[q_m.end() : end_pos]
                                if not val or _is_redacted_placeholder(val):
                                    parts.append(text[pos:end_pos])
                                    pos = scan_pos = end_pos
                                    continue
                                repl = f"{cli_prefix}{key}{sep_out}{scheme_text}{q}<REDACTED>"
                                parts.append(text[pos : match.start()])
                                parts.append(repl)
                                if _edits_out is not None:
                                    _edits_out.append((match.start(), end_pos, len(repl)))
                                pos = scan_pos = end_pos
                                continue
                            val = text[q_m.end() : close_idx]
                            if not val or _is_redacted_placeholder(val):
                                parts.append(text[pos:close_end])
                                pos = scan_pos = close_end
                                continue
                            repl = f"{cli_prefix}{key}{sep_out}{scheme_text}{q}<REDACTED>{q}"
                            parts.append(text[pos : match.start()])
                            parts.append(repl)
                            if _edits_out is not None:
                                _edits_out.append((match.start(), close_end, len(repl)))
                            pos = scan_pos = close_end
                            continue
                        end_pos = more_end
                    else:
                        end_pos = max(q_m.end(), unclosed_end)
                else:
                    first_end: int
                    if (
                        kv_p := _AUTH_KV_PREFIX_RE.match(text, after_scheme)
                    ) is not None and kv_p.group(2) == "=":
                        after_kv = kv_p.end()
                        while after_kv < n and text[after_kv] in (" ", "\t"):
                            after_kv += 1
                        if after_kv >= n or text[after_kv] in "\r\n}];":
                            first_end = after_kv
                        elif (q_kv := _QUOTED_START_RE.match(text, after_kv)) is not None:
                            quote_tracker.advance_to(q_kv.start())
                            if quote_tracker.is_closing_quote(
                                len(q_kv.group(1)), q_kv.group(2), q_kv.start()
                            ):
                                quote_tracker.restore(multi_snap)
                                first_end = after_scheme
                            else:
                                if pem_index is None:
                                    pem_index = (
                                        _build_pem_end_index(text)
                                        if "-----END " in text
                                        else ({}, [])
                                    )
                                c_idx, u_end = _find_closing_quote_ex(
                                    text,
                                    q_kv.end(),
                                    len(q_kv.group(1)),
                                    q_kv.group(2),
                                    json_field=False,
                                    pem_index=pem_index,
                                )
                                first_end = (
                                    c_idx + len(q_kv.group(1)) + 1
                                    if c_idx is not None
                                    else max(q_kv.end(), u_end)
                                )
                        else:
                            mv_end = _scan_kv_value_end(text, after_kv, multi_param=True)
                            first_end = mv_end if mv_end is not None else after_kv
                    else:
                        mv_end = _scan_kv_value_end(text, after_scheme, multi_param=True)
                        first_end = mv_end if mv_end is not None else after_scheme

                    if first_end <= after_scheme:
                        end_pos = after_scheme
                    else:
                        more_end = _scan_auth_more_params_end(
                            text,
                            first_end,
                            allow_unquoted_space_token=True,
                            pem_index=pem_index,
                            quote_tracker=quote_tracker,
                            multi_param=True,
                        )
                        end_pos = more_end if more_end is not None else first_end

                encl_end, pem_index = _resolve_encl_end(
                    text, after_scheme, end_pos, encl, pem_index
                )
                if encl_end < end_pos:
                    end_pos = encl_end
                    quote_tracker.restore(multi_snap)
                    quote_tracker.advance_to(end_pos)
                if (
                    end_pos > after_scheme
                    and end_pos < n
                    and text[end_pos] == "\n"
                    and text[end_pos - 1] == "\r"
                ):
                    end_pos -= 1
                if end_pos <= after_scheme:
                    quote_tracker.restore(multi_snap)
                    quote_tracker.advance_to(after_scheme)
                    parts.append(text[pos:after_scheme])
                    pos = scan_pos = after_scheme
                    continue
                if _REDACTED_PLACEHOLDER_RE.fullmatch(text[after_scheme:end_pos]) is not None:
                    parts.append(text[pos:end_pos])
                    pos = scan_pos = end_pos
                    continue
                repl = f"{cli_prefix}{key}{sep_out}{scheme_text}<REDACTED>"
                parts.append(text[pos : match.start()])
                parts.append(repl)
                if _edits_out is not None:
                    _edits_out.append((match.start(), end_pos, len(repl)))
                pos = scan_pos = end_pos
                continue

        is_oauth_comma_multiparam = False
        single_m = _AUTH_SINGLE_SCHEME_RE.match(text, val_start)
        if single_m is not None:
            after_s = single_m.end()
            if (kv_p := _AUTH_KV_PREFIX_RE.match(text, after_s)) is not None:
                kv_key = kv_p.group(1).lower()
                kv_sep = kv_p.group(2)
                if kv_sep == ":" or kv_key in _NON_AUTH_LOG_KEYS or (
                    (sep == "=" or key_low not in _AUTH_HEADER_KEYS)
                    and _is_non_auth_space_separator_key(kv_key)
                ):
                    if kv_sep != ":" and single_m.group(1).strip().lower() == "oauth":
                        if quote_tracker is None:
                            quote_tracker = _LineQuoteTracker(text)
                        quote_tracker.advance_to(match.start())
                        if pem_index is None:
                            pem_index = (
                                _build_pem_end_index(text) if "-----END " in text else ({}, [])
                            )
                        if _has_comma_auth_param(
                            text,
                            kv_key,
                            kv_p.end(),
                            quote_tracker=quote_tracker,
                            pem_index=pem_index,
                            allow_oauth_params=True,
                        ):
                            is_oauth_comma_multiparam = True
                        else:
                            single_m = None
                    else:
                        single_m = None

        is_unknown_comma_multiparam = False
        unknown_m = (
            _AUTH_UNKNOWN_SCHEME_RE.match(text, val_start)
            if (single_m is None and sep == ":" and key_low in _AUTH_HEADER_KEYS)
            else None
        )
        if unknown_m is not None:
            after_unk = unknown_m.end()
            if after_unk >= n or text[after_unk] in "\r\n,}]":
                unknown_m = None
            else:
                if quote_tracker is None:
                    quote_tracker = _LineQuoteTracker(text)
                quote_tracker.advance_to(match.start())
                unk_snap = quote_tracker.snapshot()
                if (q_chk := _QUOTED_START_RE.match(text, after_unk)) is not None:
                    quote_tracker.advance_to(q_chk.start())
                    is_unk_close = quote_tracker.is_closing_quote(
                        len(q_chk.group(1)), q_chk.group(2), q_chk.start()
                    )
                    quote_tracker.restore(unk_snap)
                    if is_unk_close:
                        unknown_m = None
                elif (kv_p := _AUTH_KV_PREFIX_RE.match(text, after_unk)) is not None:
                    kv_key = kv_p.group(1).lower()
                    if kv_p.group(2) == ":" or _is_sensitive_key(kv_key):
                        unknown_m = None
                    elif kv_key not in _HTTP_AUTH_PARAM_KEYS:
                        if pem_index is None:
                            pem_index = (
                                _build_pem_end_index(text) if "-----END " in text else ({}, [])
                            )
                        if _has_comma_auth_param(
                            text,
                            kv_key,
                            kv_p.end(),
                            quote_tracker=quote_tracker,
                            pem_index=pem_index,
                        ):
                            is_unknown_comma_multiparam = True
                        elif not _has_space_auth_params(
                            text,
                            kv_key,
                            kv_p.end(),
                            quote_tracker=quote_tracker,
                            pem_index=pem_index,
                        ):
                            unknown_m = None
                    else:
                        if pem_index is None:
                            pem_index = (
                                _build_pem_end_index(text) if "-----END " in text else ({}, [])
                            )
                        if _has_comma_auth_param(
                            text,
                            kv_key,
                            kv_p.end(),
                            quote_tracker=quote_tracker,
                            pem_index=pem_index,
                        ):
                            is_unknown_comma_multiparam = True

        is_unknown_scheme = single_m is None and unknown_m is not None
        scheme_m = single_m if single_m is not None else unknown_m
        if scheme_m is not None and (
            key_low in _AUTH_HEADER_KEYS
            or scheme_m.group(1).strip().lower() in _AUTH_SINGLE_TOKEN_SCHEME_SET
        ):
            scheme_low = scheme_m.group(1).strip().lower()
            scheme_text = scheme_m.group(0)
            after_scheme = scheme_m.end()
            if after_scheme >= n or text[after_scheme] in "\r\n":
                parts.append(text[pos:after_scheme])
                pos = scan_pos = after_scheme
                continue
            if quote_tracker is None:
                quote_tracker = _LineQuoteTracker(text)
            quote_tracker.advance_to(match.start())
            scheme_encl = quote_tracker.innermost_open_ex()
            scheme_snap = quote_tracker.snapshot()
            is_multi_scheme = (
                is_unknown_comma_multiparam
                or is_oauth_comma_multiparam
                or scheme_low == "oauth"
            )
            if (q_m := _QUOTED_START_RE.match(text, after_scheme)) is not None:
                q_bs = q_m.group(1)
                q_ch = q_m.group(2)
                quote_tracker.advance_to(q_m.start())
                if quote_tracker.is_closing_quote(len(q_bs), q_ch, q_m.start()):
                    parts.append(text[pos:after_scheme])
                    pos = scan_pos = after_scheme
                    continue
                if pem_index is None:
                    pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
                q = f"{q_bs}{q_ch}"
                close_idx, unclosed_end = _find_closing_quote_ex(
                    text, q_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
                )
                if close_idx is None:
                    end_idx = max(q_m.end(), unclosed_end)
                    encl_end, pem_index = _resolve_encl_end(
                        text, after_scheme, end_idx, scheme_encl, pem_index
                    )
                    if encl_end < end_idx:
                        end_idx = encl_end
                        quote_tracker.restore(scheme_snap)
                        quote_tracker.advance_to(end_idx)
                    if (
                        end_idx > q_m.end()
                        and end_idx < n
                        and text[end_idx] == "\n"
                        and text[end_idx - 1] == "\r"
                    ):
                        end_idx -= 1
                    val = text[q_m.end() : end_idx]
                    if not val or _is_redacted_placeholder(val):
                        parts.append(text[pos:end_idx])
                        pos = scan_pos = end_idx
                        continue
                    repl = f"{cli_prefix}{key}{sep_out}{scheme_text}{q}<REDACTED>"
                    parts.append(text[pos : match.start()])
                    parts.append(repl)
                    if _edits_out is not None:
                        _edits_out.append((match.start(), end_idx, len(repl)))
                    pos = scan_pos = end_idx
                    continue
                close_end = close_idx + len(q_bs) + 1
                if (key_low in _AUTH_HEADER_KEYS and sep == ":") or (
                    scheme_low == "oauth"
                    and _AUTH_MORE_PARAMS_KV_RE.match(text, close_end) is not None
                ):
                    more_end = _scan_auth_more_params_end(
                        text,
                        close_end,
                        allow_unquoted_space_token=is_unknown_scheme,
                        pem_index=pem_index,
                        quote_tracker=quote_tracker,
                        multi_param=is_multi_scheme,
                    )
                    if more_end is not None:
                        end_pos = more_end
                        encl_end, pem_index = _resolve_encl_end(
                            text, after_scheme, end_pos, scheme_encl, pem_index
                        )
                        if encl_end < end_pos:
                            end_pos = encl_end
                            quote_tracker.restore(scheme_snap)
                            quote_tracker.advance_to(end_pos)
                        if (
                            end_pos > after_scheme
                            and end_pos < n
                            and text[end_pos] == "\n"
                            and text[end_pos - 1] == "\r"
                        ):
                            end_pos -= 1
                        if end_pos <= after_scheme:
                            quote_tracker.restore(scheme_snap)
                            quote_tracker.advance_to(after_scheme)
                            parts.append(text[pos:after_scheme])
                            pos = scan_pos = after_scheme
                            continue
                        repl = f"{cli_prefix}{key}{sep_out}{scheme_text}<REDACTED>"
                        parts.append(text[pos : match.start()])
                        parts.append(repl)
                        if _edits_out is not None:
                            _edits_out.append((match.start(), end_pos, len(repl)))
                        pos = scan_pos = end_pos
                        continue
                encl_end, pem_index = _resolve_encl_end(
                    text, after_scheme, close_end, scheme_encl, pem_index
                )
                if encl_end < close_end:
                    end_idx = encl_end
                    if (
                        end_idx > q_m.end()
                        and end_idx < n
                        and text[end_idx] == "\n"
                        and text[end_idx - 1] == "\r"
                    ):
                        end_idx -= 1
                    quote_tracker.restore(scheme_snap)
                    quote_tracker.advance_to(end_idx)
                    val = text[q_m.end() : end_idx]
                    if not val or _is_redacted_placeholder(val):
                        parts.append(text[pos:end_idx])
                        pos = scan_pos = end_idx
                        continue
                    repl = f"{cli_prefix}{key}{sep_out}{scheme_text}{q}<REDACTED>"
                    parts.append(text[pos : match.start()])
                    parts.append(repl)
                    if _edits_out is not None:
                        _edits_out.append((match.start(), end_idx, len(repl)))
                    pos = scan_pos = end_idx
                    continue
                val = text[q_m.end() : close_idx]
                if not val or _is_redacted_placeholder(val):
                    parts.append(text[pos:close_end])
                    pos = scan_pos = close_end
                    continue
                repl = f"{cli_prefix}{key}{sep_out}{scheme_text}{q}<REDACTED>{q}"
                parts.append(text[pos : match.start()])
                parts.append(repl)
                if _edits_out is not None:
                    _edits_out.append((match.start(), close_end, len(repl)))
                pos = scan_pos = close_end
                continue

            if (kv_m := _AUTH_KV_QUOTED_RE.match(text, after_scheme)) is not None:
                kv_prefix = kv_m.group(1)
                q_bs = kv_m.group(2)
                q_ch = kv_m.group(3)
                quote_tracker.advance_to(kv_m.start(2))
                if quote_tracker.is_closing_quote(len(q_bs), q_ch, kv_m.start(2)):
                    parts.append(text[pos : kv_m.start(2)])
                    pos = scan_pos = kv_m.start(2)
                    continue
                if pem_index is None:
                    pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
                q = f"{q_bs}{q_ch}"
                close_idx, unclosed_end = _find_closing_quote_ex(
                    text, kv_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
                )
                if close_idx is None:
                    end_idx = max(kv_m.end(), unclosed_end)
                    encl_end, pem_index = _resolve_encl_end(
                        text, after_scheme, end_idx, scheme_encl, pem_index
                    )
                    if encl_end < end_idx:
                        end_idx = encl_end
                        quote_tracker.restore(scheme_snap)
                        quote_tracker.advance_to(end_idx)
                    if (
                        end_idx > kv_m.end()
                        and end_idx < n
                        and text[end_idx] == "\n"
                        and text[end_idx - 1] == "\r"
                    ):
                        end_idx -= 1
                    val = text[kv_m.end() : end_idx]
                    if not val or _is_redacted_placeholder(val):
                        parts.append(text[pos:end_idx])
                        pos = scan_pos = end_idx
                        continue
                    repl = f"{cli_prefix}{key}{sep_out}{scheme_text}{kv_prefix}{q}<REDACTED>"
                    parts.append(text[pos : match.start()])
                    parts.append(repl)
                    if _edits_out is not None:
                        _edits_out.append((match.start(), end_idx, len(repl)))
                    pos = scan_pos = end_idx
                    continue
                close_end = close_idx + len(q_bs) + 1
                if (key_low in _AUTH_HEADER_KEYS and sep == ":") or (
                    scheme_low == "oauth"
                    and _AUTH_MORE_PARAMS_KV_RE.match(text, close_end) is not None
                ):
                    more_end = _scan_auth_more_params_end(
                        text,
                        close_end,
                        allow_unquoted_space_token=is_unknown_scheme,
                        pem_index=pem_index,
                        quote_tracker=quote_tracker,
                        multi_param=is_multi_scheme,
                    )
                    if more_end is not None:
                        end_pos = more_end
                        encl_end, pem_index = _resolve_encl_end(
                            text, after_scheme, end_pos, scheme_encl, pem_index
                        )
                        if encl_end < end_pos:
                            end_pos = encl_end
                            quote_tracker.restore(scheme_snap)
                            quote_tracker.advance_to(end_pos)
                        if (
                            end_pos > after_scheme
                            and end_pos < n
                            and text[end_pos] == "\n"
                            and text[end_pos - 1] == "\r"
                        ):
                            end_pos -= 1
                        if end_pos <= after_scheme:
                            quote_tracker.restore(scheme_snap)
                            quote_tracker.advance_to(after_scheme)
                            parts.append(text[pos:after_scheme])
                            pos = scan_pos = after_scheme
                            continue
                        repl = f"{cli_prefix}{key}{sep_out}{scheme_text}<REDACTED>"
                        parts.append(text[pos : match.start()])
                        parts.append(repl)
                        if _edits_out is not None:
                            _edits_out.append((match.start(), end_pos, len(repl)))
                        pos = scan_pos = end_pos
                        continue
                encl_end, pem_index = _resolve_encl_end(
                    text, after_scheme, close_end, scheme_encl, pem_index
                )
                if encl_end < close_end:
                    end_idx = encl_end
                    if (
                        end_idx > kv_m.end()
                        and end_idx < n
                        and text[end_idx] == "\n"
                        and text[end_idx - 1] == "\r"
                    ):
                        end_idx -= 1
                    quote_tracker.restore(scheme_snap)
                    quote_tracker.advance_to(end_idx)
                    val = text[kv_m.end() : end_idx]
                    if not val or _is_redacted_placeholder(val):
                        parts.append(text[pos:end_idx])
                        pos = scan_pos = end_idx
                        continue
                    repl = f"{cli_prefix}{key}{sep_out}{scheme_text}{kv_prefix}{q}<REDACTED>"
                    parts.append(text[pos : match.start()])
                    parts.append(repl)
                    if _edits_out is not None:
                        _edits_out.append((match.start(), end_idx, len(repl)))
                    pos = scan_pos = end_idx
                    continue
                val = text[kv_m.end() : close_idx]
                if not val or _is_redacted_placeholder(val):
                    parts.append(text[pos:close_end])
                    pos = scan_pos = close_end
                    continue
                repl = f"{cli_prefix}{key}{sep_out}{scheme_text}{kv_prefix}{q}<REDACTED>{q}"
                parts.append(text[pos : match.start()])
                parts.append(repl)
                if _edits_out is not None:
                    _edits_out.append((match.start(), close_end, len(repl)))
                pos = scan_pos = close_end
                continue

            if preserve_env_var_refs and (
                braced_m := _ENV_VAR_BRACED_AT_START_RE.match(text, after_scheme)
            ) is not None:
                parts.append(text[pos : braced_m.end()])
                pos = scan_pos = braced_m.end()
                continue
            sv_end = _scan_kv_value_end(text, after_scheme, multi_param=False)
            if sv_end is None:
                parts.append(text[pos:after_scheme])
                pos = scan_pos = after_scheme
                continue
            if (key_low in _AUTH_HEADER_KEYS and sep == ":") or (
                scheme_low == "oauth"
                and _AUTH_MORE_PARAMS_KV_RE.match(text, sv_end) is not None
            ):
                if pem_index is None:
                    pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
                more_end = _scan_auth_more_params_end(
                    text,
                    sv_end,
                    allow_unquoted_space_token=is_unknown_scheme,
                    pem_index=pem_index,
                    quote_tracker=quote_tracker,
                    multi_param=is_multi_scheme,
                )
                if more_end is not None:
                    end_pos = more_end
                    encl_end, pem_index = _resolve_encl_end(
                        text, after_scheme, end_pos, scheme_encl, pem_index
                    )
                    if encl_end < end_pos:
                        end_pos = encl_end
                        quote_tracker.restore(scheme_snap)
                        quote_tracker.advance_to(end_pos)
                    if (
                        end_pos > after_scheme
                        and end_pos < n
                        and text[end_pos] == "\n"
                        and text[end_pos - 1] == "\r"
                    ):
                        end_pos -= 1
                    if end_pos <= after_scheme:
                        quote_tracker.restore(scheme_snap)
                        quote_tracker.advance_to(after_scheme)
                        parts.append(text[pos:after_scheme])
                        pos = scan_pos = after_scheme
                        continue
                    if _is_redacted_placeholder(text[after_scheme:end_pos]):
                        parts.append(text[pos:end_pos])
                        pos = scan_pos = end_pos
                        continue
                    repl = f"{cli_prefix}{key}{sep_out}{scheme_text}<REDACTED>"
                    parts.append(text[pos : match.start()])
                    parts.append(repl)
                    if _edits_out is not None:
                        _edits_out.append((match.start(), end_pos, len(repl)))
                    pos = scan_pos = end_pos
                    continue
            sv_val = text[after_scheme:sv_end]
            if (
                _is_redacted_placeholder(sv_val)
                or _AUTH_REDACTED_KV_RE.fullmatch(sv_val) is not None
                or (preserve_env_var_refs and _is_env_var_reference(sv_val, allow_trailing_dot=True))
            ):
                parts.append(text[pos:sv_end])
                pos = scan_pos = sv_end
                continue
            repl = f"{cli_prefix}{key}{sep_out}{scheme_text}<REDACTED>"
            parts.append(text[pos : match.start()])
            parts.append(repl)
            if _edits_out is not None:
                _edits_out.append((match.start(), sv_end, len(repl)))
            pos = scan_pos = sv_end
            continue

        if preserve_env_var_refs and (
            braced_m := _ENV_VAR_BRACED_AT_START_RE.match(text, val_start)
        ) is not None:
            parts.append(text[pos : braced_m.end()])
            pos = scan_pos = braced_m.end()
            continue

        sv_end = _scan_kv_value_end(text, val_start, multi_param=False)
        if sv_end is None:
            parts.append(text[pos:val_start])
            pos = scan_pos = val_start
            continue
        sv_raw = text[val_start:sv_end]
        if _is_redacted_placeholder(sv_raw) or (
            preserve_env_var_refs and _is_env_var_reference(sv_raw, allow_trailing_dot=True)
        ):
            parts.append(text[pos:sv_end])
            pos = scan_pos = sv_end
            continue
        repl = f"{cli_prefix}{key}{sep_out}<REDACTED>"
        parts.append(text[pos : match.start()])
        parts.append(repl)
        if _edits_out is not None:
            _edits_out.append((match.start(), sv_end, len(repl)))
        pos = scan_pos = sv_end

    if pos == 0:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _scan_bearer_unquoted_end(text: str, start: int) -> int | None:
    """Monotonic O(N) scan for an unquoted Bearer/ApiToken value ending."""
    n = len(text)
    cur = start
    brace_depth = 0
    while cur < n:
        m = _BEARER_PLAIN_RUN_RE.match(text, cur)
        if m is not None:
            cur = m.end()
            continue
        ch = text[cur]
        if ch == "<":
            ph_m = _REDACTED_PLACEHOLDER_RE.match(text, cur)
            if ph_m is not None:
                cur = ph_m.end()
                continue
            break
        if ch == "{":
            if (cur > start and text[cur - 1] == "$") or brace_depth > 0:
                brace_depth += 1
                cur += 1
                continue
            break
        if ch == "}":
            if brace_depth > 0:
                brace_depth -= 1
                cur += 1
                continue
            break
        break
    return cur if cur > start else None


def _redact_bearer_schemes(
    text: str,
    *,
    preserve_env_var_refs: bool = False,
    _scan_ranges: list[tuple[int, int]] | None = None,
) -> str:
    parts: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    range_idx = 0
    pem_index: tuple[dict[str, list[int]], list[int]] | None = None
    quote_tracker: _LineQuoteTracker | None = None
    while scan_pos < n:
        if _scan_ranges is not None:
            scan_pos, range_idx = _advance_in_ranges(scan_pos, _scan_ranges, range_idx)
            if scan_pos == -1:
                break
            range_end = _scan_ranges[range_idx][1]
        else:
            range_end = n
        match = _BEARER_SCHEME_START_RE.search(text, scan_pos, range_end)
        if match is None:
            scan_pos = range_end
            continue
        if match.group(1) is not None:
            parts.append(text[pos : match.end()])
            pos = scan_pos = match.end()
            continue
        val_start = match.end()
        if val_start >= n or text[val_start] in "\r\n":
            parts.append(text[pos:val_start])
            pos = scan_pos = val_start
            continue
        q_m = _QUOTED_START_RE.match(text, val_start)
        if q_m is not None:
            q_bs = q_m.group(1)
            q_ch = q_m.group(2)
            if quote_tracker is None:
                quote_tracker = _LineQuoteTracker(text)
            quote_tracker.advance_to(q_m.start())
            if quote_tracker.is_closing_quote(len(q_bs), q_ch, q_m.start()):
                parts.append(text[pos:val_start])
                pos = scan_pos = val_start
                continue
            q = f"{q_bs}{q_ch}"
            if pem_index is None:
                pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
            close_idx, unclosed_end = _find_closing_quote_ex(
                text, q_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
            )
            if close_idx is None:
                end_idx = max(q_m.end(), unclosed_end)
                if (
                    end_idx > q_m.end()
                    and end_idx < n
                    and text[end_idx] == "\n"
                    and text[end_idx - 1] == "\r"
                ):
                    end_idx -= 1
                val = text[q_m.end() : end_idx]
                if (
                    not val
                    or _is_redacted_placeholder(val)
                    or (preserve_env_var_refs and _is_env_var_reference(val))
                ):
                    parts.append(text[pos:end_idx])
                    pos = scan_pos = end_idx
                    continue
                parts.append(text[pos : match.start()])
                parts.append(f"{match.group(2)} {q}<REDACTED>")
                pos = scan_pos = end_idx
                continue
            close_end = close_idx + len(q_bs) + 1
            val = text[q_m.end() : close_idx]
            if (
                not val
                or _is_redacted_placeholder(val)
                or (preserve_env_var_refs and _is_env_var_reference(val))
            ):
                parts.append(text[pos:close_end])
                pos = scan_pos = close_end
                continue
            parts.append(text[pos : match.start()])
            parts.append(f"{match.group(2)} {q}<REDACTED>{q}")
            pos = scan_pos = close_end
            continue

        if (kv_m := _AUTH_KV_QUOTED_RE.match(text, val_start)) is not None:
            if quote_tracker is None:
                quote_tracker = _LineQuoteTracker(text)
            kv_snap = quote_tracker.snapshot()
            quote_tracker.advance_to(match.start())
            encl = quote_tracker.innermost_open_ex()
            kv_prefix = kv_m.group(1)
            q_bs = kv_m.group(2)
            q_ch = kv_m.group(3)
            quote_tracker.advance_to(kv_m.start(2))
            if quote_tracker.is_closing_quote(len(q_bs), q_ch, kv_m.start(2)):
                quote_tracker.restore(kv_snap)
            else:
                if pem_index is None:
                    pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
                q = f"{q_bs}{q_ch}"
                kv_key = kv_prefix.split("=", 1)[0].strip().lower()
                is_non_secret_kv = kv_key in _NON_SECRET_METADATA_KEYS or (
                    not _is_sensitive_key(kv_key)
                    and (kv_key in _NON_AUTH_LOG_KEYS or kv_key in _NON_AUTH_SPACE_LOG_KEYS)
                )
                close_idx, unclosed_end = _find_closing_quote_ex(
                    text, kv_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
                )
                if close_idx is None:
                    end_idx = max(kv_m.end(), unclosed_end)
                    encl_end, pem_index = _resolve_encl_end(
                        text, val_start, end_idx, encl, pem_index
                    )
                    if encl_end < end_idx:
                        end_idx = encl_end
                        quote_tracker.restore(kv_snap)
                        quote_tracker.advance_to(end_idx)
                    if (
                        end_idx > kv_m.end()
                        and end_idx < n
                        and text[end_idx] == "\n"
                        and text[end_idx - 1] == "\r"
                    ):
                        end_idx -= 1
                    val = text[kv_m.end() : end_idx]
                    if (
                        is_non_secret_kv
                        or not val
                        or _is_redacted_placeholder(val)
                        or (preserve_env_var_refs and _is_env_var_reference(val))
                    ):
                        parts.append(text[pos:end_idx])
                        pos = scan_pos = end_idx
                        continue
                    parts.append(text[pos : match.start()])
                    parts.append(f"{match.group(2)} {kv_prefix}{q}<REDACTED>")
                    pos = scan_pos = end_idx
                    continue
                close_end = close_idx + len(q_bs) + 1
                encl_end, pem_index = _resolve_encl_end(
                    text, val_start, close_end, encl, pem_index
                )
                if encl_end < close_end:
                    end_idx = encl_end
                    if (
                        end_idx > kv_m.end()
                        and end_idx < n
                        and text[end_idx] == "\n"
                        and text[end_idx - 1] == "\r"
                    ):
                        end_idx -= 1
                    quote_tracker.restore(kv_snap)
                    quote_tracker.advance_to(end_idx)
                    val = text[kv_m.end() : end_idx]
                    if (
                        is_non_secret_kv
                        or not val
                        or _is_redacted_placeholder(val)
                        or (preserve_env_var_refs and _is_env_var_reference(val))
                    ):
                        parts.append(text[pos:end_idx])
                        pos = scan_pos = end_idx
                        continue
                    parts.append(text[pos : match.start()])
                    parts.append(f"{match.group(2)} {kv_prefix}{q}<REDACTED>")
                    pos = scan_pos = end_idx
                    continue
                val = text[kv_m.end() : close_idx]
                if (
                    is_non_secret_kv
                    or not val
                    or _is_redacted_placeholder(val)
                    or (preserve_env_var_refs and _is_env_var_reference(val))
                ):
                    parts.append(text[pos:close_end])
                    pos = scan_pos = close_end
                    continue
                parts.append(text[pos : match.start()])
                parts.append(f"{match.group(2)} {kv_prefix}{q}<REDACTED>{q}")
                pos = scan_pos = close_end
                continue

        val_end = _scan_bearer_unquoted_end(text, val_start)
        if val_end is None:
            parts.append(text[pos:val_start])
            pos = scan_pos = val_start
            continue
        val = text[val_start:val_end]
        if _is_redacted_placeholder(val) or (
            preserve_env_var_refs and _is_env_var_reference(val, allow_trailing_dot=True)
        ):
            parts.append(text[pos:val_end])
            pos = scan_pos = val_end
            continue
        if (
            val.lower() in _NON_SECRET_METADATA_KEYS
            and _KV_SEP_AHEAD_RE.match(text, val_end) is not None
        ):
            parts.append(text[pos:val_end])
            pos = scan_pos = val_end
            continue
        if (
            _IDENT_FULL_RE.fullmatch(val) is not None
            and (sp_eq := _SPACE_EQ_RE.match(text, val_end)) is not None
        ):
            val_low = val.lower()
            if val_low in _NON_AUTH_LOG_KEYS or val_low in _NON_AUTH_SPACE_LOG_KEYS:
                parts.append(text[pos:val_end])
                pos = scan_pos = val_end
                continue
            rhs_end = _scan_bearer_unquoted_end(text, sp_eq.end())
            if rhs_end is not None:
                rhs = text[sp_eq.end() : rhs_end]
                if _is_redacted_placeholder(rhs):
                    parts.append(text[pos:rhs_end])
                    pos = scan_pos = rhs_end
                    continue
                rhs_has_ph = (
                    "<REDACTED" in rhs and _REDACTED_PLACEHOLDER_RE.search(rhs) is not None
                )
                if rhs_has_ph or len(rhs) >= 6 or len(val) >= 6:
                    parts.append(text[pos : match.start()])
                    parts.append(f"{match.group(2)} <REDACTED>")
                    pos = scan_pos = rhs_end
                    continue
                parts.append(text[pos:rhs_end])
                pos = scan_pos = rhs_end
                continue
        if (kv_p := _AUTH_KV_PREFIX_RE.match(val)) is not None and kv_p.group(2) == "=":
            k_low = kv_p.group(1).lower()
            if k_low in _NON_SECRET_METADATA_KEYS or (
                not _is_sensitive_key(k_low)
                and (k_low in _NON_AUTH_LOG_KEYS or k_low in _NON_AUTH_SPACE_LOG_KEYS)
            ):
                parts.append(text[pos:val_end])
                pos = scan_pos = val_end
                continue
            if _AUTH_REDACTED_KV_RE.fullmatch(val) is not None:
                parts.append(text[pos:val_end])
                pos = scan_pos = val_end
                continue
        has_placeholder = "<REDACTED" in val and _REDACTED_PLACEHOLDER_RE.search(val) is not None
        if has_placeholder or len(val) >= 6:
            parts.append(text[pos : match.start()])
            parts.append(f"{match.group(2)} <REDACTED>")
            pos = scan_pos = val_end
            continue
        parts.append(text[pos:val_end])
        pos = scan_pos = val_end
    if pos == 0:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _tokenize_for_redaction_diff(text: str) -> tuple[list[str], list[tuple[int, int]]]:
    tokens: list[str] = []
    spans: list[tuple[int, int]] = []
    pos = 0
    for m in _REDACTED_PLACEHOLDER_RE.finditer(text):
        for i in range(pos, m.start()):
            tokens.append(text[i])
            spans.append((i, i + 1))
        tokens.append(m.group(0))
        spans.append((m.start(), m.end()))
        pos = m.end()
    for i in range(pos, len(text)):
        tokens.append(text[i])
        spans.append((i, i + 1))
    return tokens, spans


_NON_ASCII_RUN_RE = re.compile(r"[^\x00-\x7f]+")
_POSSIBLE_OBF_UNICODE_RE = re.compile(
    r"[^\x00-\x7f\u00c0-\u0131\u0134-\u013e\u0141-\u0148\u014a-\u017e"
    r"\u0400-\u0482\u2013-\u2015\u2600-\u27bf\u3041-\u3096\u30a1-\u30ff\u4e00-\u9fff"
    r"\uac00-\ud7af\U0001f300-\U0001faff]"
)

_SENSITIVE_ROOTS_BYTES: tuple[bytes, ...] = (
    b"auth",
    b"api",
    b"tok",
    b"sec",
    b"pass",
    b"bear",
    b"priv",
    b"cred",
    b"sig",
    b"dsn",
    b"vault",
    b"jwt",
    b"key",
)


_CROSS_BOUNDARY_KV_RE = re.compile(
    r"[A-Za-z0-9_\u00c0-\u017e-]*+(?:\\*+[\"'])?+[ \t\r\n]*+[:=]"
)
_CROSS_BOUNDARY_USERINFO_RE = re.compile(r"[^/\s\"'@<>]*+@")


def _find_triggered_slices(
    text: str,
) -> tuple[list[tuple[int, int]], bool, bool, bool]:
    n = len(text)
    slice_size = 65536
    step = 61440
    has_sep_global = False
    has_at_global = False
    any_bearer = False
    any_lit = False
    kv_slices: list[tuple[int, int]] = []
    uri_slices: list[tuple[int, int]] = []
    other_slices: list[tuple[int, int]] = []

    for start in range(0, n, step):
        end = min(n, start + slice_size)
        chunk = text[start:end]
        if chunk.isascii():
            al = chunk.encode("ascii").lower()
        else:
            al = unicodedata.normalize("NFKD", chunk).encode("ascii", "ignore").lower()

        if not has_sep_global and (b":" in al or b"=" in al):
            has_sep_global = True
        if not has_at_global and b"@" in al:
            has_at_global = True

        has_p = b"p" in al
        has_k = b"k" in al
        has_s = b"s" in al
        has_v = b"v" in al
        has_b = b"b" in al
        has_root = (
            (b"u" in al and b"auth" in al)
            or (has_p and ((b"a" in al and b"api" in al) or (has_s and b"pass" in al) or (has_v and b"priv" in al)))
            or (has_k and (b"tok" in al or b"key" in al))
            or (has_b and b"bear" in al)
            or (has_v and b"vault" in al)
            or (has_s and ((b"c" in al and b"sec" in al) or (b"g" in al and b"sig" in al) or (b"d" in al and b"dsn" in al)))
            or (b"r" in al and b"d" in al and b"cred" in al)
            or (b"j" in al and b"jwt" in al)
        )
        if has_root:
            kv_slices.append((start, end))

        has_uri_sep = b"://" in al
        if has_uri_sep:
            uri_slices.append((start, end))

        slice_bearer = (has_b and b"bearer" in al) or (has_p and has_k and b"apitoken" in al)
        if slice_bearer:
            any_bearer = True

        has_dash = b"-" in al
        has_under = b"_" in al
        slice_lit = (
            (
                has_dash
                and (
                    (has_k and b"sk-" in al)
                    or (has_p and b"glpat-" in al)
                    or (b"x" in al and b"xox" in al)
                    or b"-----begin" in al
                )
            )
            or (
                has_under
                and (
                    (
                        b"gh" in al
                        and (
                            b"ghp_" in al
                            or b"gho_" in al
                            or b"ghu_" in al
                            or b"ghs_" in al
                            or b"ghr_" in al
                        )
                    )
                    or (has_p and b"g" in al and b"github_pat_" in al)
                )
            )
            or (b"y" in al and b"eyj" in al)
            or (b"z" in al and b"aiza" in al)
            or (has_k and b"akia" in al)
            or (has_v and b"." in al and b"hvs." in al)
            or (has_uri_sep and has_v and b"vault://" in al)
        )
        if slice_lit:
            any_lit = True

        if slice_bearer or slice_lit:
            other_slices.append((start, end))

        if end >= n:
            break

    any_kv = (has_sep_global and bool(kv_slices)) or (has_at_global and bool(uri_slices))
    active: list[tuple[int, int]] = []
    if other_slices:
        active.extend(other_slices)
    if has_sep_global and kv_slices:
        active.extend(kv_slices)
    if has_at_global and uri_slices:
        active.extend(uri_slices)

    if not active:
        return [], False, False, False

    if len(active) > 1:
        active.sort()
    merged: list[tuple[int, int]] = []
    for rs, re_ in active:
        if merged and rs <= merged[-1][1]:
            if re_ > merged[-1][1]:
                merged[-1] = (merged[-1][0], re_)
        else:
            merged.append((rs, re_))
    if merged and (has_sep_global or (has_at_global and uri_slices)):
        lim_max = 65536
        extended = False
        for idx, (rs, re_) in enumerate(merged):
            if re_ >= n:
                continue
            new_re = re_
            lim = min(n, re_ + lim_max)
            if has_sep_global:
                kv_m = _CROSS_BOUNDARY_KV_RE.match(text, re_, lim)
                if kv_m is not None:
                    new_re = max(new_re, min(n, kv_m.end() + 256))
            if has_at_global and uri_slices:
                u_m = _CROSS_BOUNDARY_USERINFO_RE.match(text, re_, lim)
                if u_m is not None:
                    new_re = max(new_re, min(n, u_m.end() + 256))
            if new_re > re_:
                merged[idx] = (rs, new_re)
                extended = True
        if extended and len(merged) > 1:
            remerged: list[tuple[int, int]] = []
            for rs, re_ in merged:
                if remerged and rs <= remerged[-1][1]:
                    if re_ > remerged[-1][1]:
                        remerged[-1] = (remerged[-1][0], re_)
                else:
                    remerged.append((rs, re_))
            merged = remerged
    return merged, any_kv, any_bearer, any_lit


_HAS_LATIN_ACCENT_RE = re.compile(r"[\u00c0-\u017e]")
_LATIN_KV_HINT_RE = re.compile(
    r"[\u00c0-\u017e][A-Za-z0-9_+\-\u00c0-\u017e]{0,128}+(?:\\*+[\"'])?+[ \t\r\n]*+[=:]"
)
_LATIN_PEM_HINT_RE = re.compile(r"-----[^\r\n\u00c0-\u017e]{0,64}+[\u00c0-\u017e]")

_LA_A_UP = r"[A\u00c0-\u00c5\u0100\u0102\u0104]"
_LA_A_LO = r"[a\u00e0-\u00e5\u0101\u0103\u0105]"
_LA_A = r"[Aa\u00c0-\u00c5\u00e0-\u00e5\u0100-\u0105]"
_LA_C = r"[Cc\u00c7\u00e7\u0106-\u010d]"
_LA_D = r"[Dd\u010e-\u0111]"
_LA_E = r"[Ee\u00c8-\u00cb\u00e8-\u00eb\u0112-\u011b]"
_LA_E_LO = r"[e\u00e8-\u00eb\u0113\u0115\u0117\u0119\u011b]"
_LA_G = r"[Gg\u011c-\u0123]"
_LA_G_LO = r"[g\u011d\u011f\u0121\u0123]"
_LA_H_LO = r"[h\u0125]"
_LA_I_UP = r"[I\u00cc-\u00cf\u0128\u012a\u012c\u012e\u0130]"
_LA_I_LO = r"[i\u00ec-\u00ef\u0129\u012b\u012d\u012f]"
_LA_I = r"[Ii\u00cc-\u00cf\u00ec-\u00ef\u0128-\u0130]"
_LA_K_UP = r"[K\u0136]"
_LA_K_LO = r"[k\u0137]"
_LA_K = r"[Kk\u0136\u0137]"
_LA_L_LO = r"[l\u013a\u013c\u013e\u0140]"
_LA_O_LO = r"[o\u00f2-\u00f6\u014d\u014f\u0151]"
_LA_O = r"[Oo\u00d2-\u00d6\u00f2-\u00f6\u014c-\u0151]"
_LA_R_LO = r"[r\u0155\u0157\u0159]"
_LA_R = r"[Rr\u0154-\u0159]"
_LA_S_LO = r"[s\u015b\u015d\u015f\u0161]"
_LA_S = r"[Ss\u015a-\u0161]"
_LA_T_LO = r"[t\u0163\u0165]"
_LA_T = r"[Tt\u0162-\u0165]"
_LA_U_LO = r"[u\u00f9-\u00fc\u0169\u016b\u016d\u016f\u0171\u0173]"
_LA_U = r"[Uu\u00d9-\u00dc\u00f9-\u00fc\u0168-\u0173]"
_LA_Z_LO = r"[z\u017a\u017c\u017e]"

_LATIN_SK_HINT_RE = re.compile(rf"{_LA_S_LO}{_LA_K_LO}-")
_LATIN_GLPAT_HINT_RE = re.compile(rf"{_LA_G_LO}{_LA_L_LO}p{_LA_A_LO}{_LA_T_LO}-")
_LATIN_XOX_HINT_RE = re.compile(rf"x{_LA_O_LO}x(?:{_LA_A_LO}|[bp]|{_LA_R_LO}|{_LA_S_LO})-")
_LATIN_GH_UNDER_HINT_RE = re.compile(
    rf"{_LA_G_LO}{_LA_H_LO}(?:p|{_LA_O_LO}|{_LA_U_LO}|{_LA_S_LO}|{_LA_R_LO})_"
)
_LATIN_GITHUB_PAT_HINT_RE = re.compile(
    rf"{_LA_G_LO}{_LA_I_LO}{_LA_T_LO}{_LA_H_LO}{_LA_U_LO}b_p{_LA_A_LO}{_LA_T_LO}_"
)
_LATIN_HVS_HINT_RE = re.compile(rf"{_LA_H_LO}v{_LA_S_LO}\.")
_LATIN_JWT_HINT_RE = re.compile(r"[J\u0134][A-Za-z0-9_\-\u00c0-\u017e]{6,}+\.")
_LATIN_BEARER_HINT_RE = re.compile(rf"[Bb]{_LA_E}{_LA_A}{_LA_R}{_LA_E}{_LA_R}[ \t]")
_LA_E_LO_CHARS = frozenset("e\u00e8\u00e9\u00ea\u00eb\u0113\u0115\u0117\u0119\u011b")
_LA_Y_LO_CHARS = frozenset("y\u00fd\u00ff\u0177")
_LA_A_CHARS = frozenset("Aa\u00c0\u00c1\u00c2\u00c3\u00c4\u00c5\u00e0\u00e1\u00e2\u00e3\u00e4\u00e5\u0100\u0101\u0102\u0103\u0104\u0105")
_LA_A_UP_CHARS = frozenset("A\u00c0\u00c1\u00c2\u00c3\u00c4\u00c5\u0100\u0102\u0104")
_LA_I_UP_CHARS = frozenset("I\u00cc\u00cd\u00ce\u00cf\u0128\u012a\u012c\u012e\u0130")
_LATIN_APITOKEN_HINT_RE = re.compile(rf"[Pp]{_LA_I}{_LA_T}{_LA_O}{_LA_K}{_LA_E}[Nn\u00d1\u00f1\u0143-\u0149][ \t]")
_LATIN_AKIA_HINT_RE = re.compile(rf"{_LA_K_UP}{_LA_I_UP}{_LA_A_UP}")
_LATIN_AIZA_HINT_RE = re.compile(rf"{_LA_Z_LO}{_LA_A_LO}")
_LATIN_AUTH_HDR_HINT_RE = re.compile(
    r"(?i:(?:proxy[-_])?authorization)[ \t]*:[ \t]*[^\r\n\u00c0-\u017e]{0,64}[\u00c0-\u017e]"
)
_LATIN_VAULT_URI_HINT_RE = re.compile(r"(?i)vault://[^\s\"'<>]{1,512}")

_LATIN_KV_ROOT_RES: tuple[re.Pattern[str], ...] = (
    re.compile(rf"{_LA_S}{_LA_S}"),
    re.compile(rf"{_LA_C}{_LA_R}"),
    re.compile(rf"{_LA_K}{_LA_E}"),
    re.compile(rf"{_LA_A}{_LA_U}"),
    re.compile(rf"{_LA_E}{_LA_A}"),
    re.compile(rf"[Pp]{_LA_I}"),
    re.compile(rf"{_LA_I}{_LA_G}"),
    re.compile(rf"{_LA_D}{_LA_S}"),
    re.compile(r"[Jj\u0134\u0135][Ww\u0174\u0175]"),
    re.compile(rf"[Pp]{_LA_R}"),
    re.compile(rf"{_LA_R}[Ff]{_LA_T}"),
)


def _has_latin_accent(text: str) -> bool:
    for ch in text:
        if 0x00C0 <= ord(ch) <= 0x017E:
            return True
    return False


def _is_latin_token_boundary(text: str, start: int) -> bool:
    if start <= 0:
        return True
    prev = text[start - 1]
    return prev not in _ASCII_KEY_CHARS and not (0x00C0 <= ord(prev) <= 0x017E)


def _scan_latin_token_tail(
    text: str,
    start: int,
    *,
    allow_dot: bool = False,
    allow_eq: bool = False,
    max_len: int = 256,
) -> int:
    lim = min(len(text), start + max_len)
    cur = start
    while cur < lim:
        ch = text[cur]
        if (
            ch in _ASCII_KEY_CHARS
            or (0x00C0 <= ord(ch) <= 0x017E)
            or (allow_dot and ch == ".")
            or (allow_eq and ch == "=")
        ):
            cur += 1
        else:
            break
    return cur


@lru_cache(maxsize=4096)
def _is_latin_sensitive_key(raw_key: str) -> bool:
    folded = unicodedata.normalize("NFKD", raw_key).encode("ascii", "ignore").decode("ascii")
    return _is_sensitive_url_param(folded)


def _extract_latin_kv_span(
    text: str, sep_idx: int, min_floor: int = 0
) -> tuple[int, int, str, bool]:
    j = sep_idx - 1
    floor = max(min_floor, sep_idx - 128)
    while j >= floor and text[j] in " \t\r\n":
        j -= 1
    if j >= floor and text[j] in ('"', "'"):
        j -= 1
        while j >= floor and text[j] == "\\":
            j -= 1
    key_end = j + 1
    k = j
    found_latin = False
    while k >= floor:
        ch = text[k]
        oc = ord(ch)
        if 0x00C0 <= oc <= 0x017E:
            found_latin = True
        elif ch not in _ASCII_KEY_CHARS and ch != "+":
            break
        k -= 1
    return k + 1, key_end, text[k + 1 : key_end], found_latin


def _find_latin_accent_secret_hints(
    text: str,
    *,
    first_only: bool = False,
    _ranges: list[tuple[int, int]] | None = None,
) -> list[tuple[int, int]]:
    if _HAS_LATIN_ACCENT_RE.search(text) is None:
        return []
    n = len(text)
    if _ranges is not None:
        scan_ranges = _ranges
    elif n > 4096:
        scan_ranges, _, _, _ = _find_triggered_slices(text)
    else:
        scan_ranges = [(0, n)]
    if not scan_ranges:
        return []

    hits: list[tuple[int, int]] = []
    for rs, re_ in scan_ranges:
        has_c = text.find(":", rs, re_) != -1
        has_e = text.find("=", rs, re_) != -1
        if has_c or has_e:
            pos = rs
            seps_checked = 0
            latin_seps = 0
            while pos < re_ and seps_checked < 256:
                if has_c and has_e:
                    c_idx = text.find(":", pos, re_)
                    e_idx = text.find("=", pos, re_)
                    if c_idx == -1:
                        sep_idx = e_idx
                    elif e_idx == -1:
                        sep_idx = c_idx
                    else:
                        sep_idx = c_idx if c_idx < e_idx else e_idx
                elif has_c:
                    sep_idx = text.find(":", pos, re_)
                else:
                    sep_idx = text.find("=", pos, re_)
                if sep_idx == -1:
                    pos = re_
                    break
                seps_checked += 1
                key_start, key_end, raw_key, found_latin = _extract_latin_kv_span(
                    text, sep_idx
                )
                if found_latin:
                    latin_seps += 1
                    is_uri_sep = (
                        text[sep_idx] == ":" and text.startswith("://", sep_idx)
                    )
                    if is_uri_sep or (key_end > key_start and _is_latin_sensitive_key(raw_key)):
                        hits.append((key_start, sep_idx + 1))
                        if first_only:
                            return hits
                pos = sep_idx + 1

            if pos < re_:
                scan_from = max(rs, pos - 128)
                if latin_seps < 16:
                    for m in _LATIN_KV_HINT_RE.finditer(text, scan_from, re_):
                        sep_idx = m.end() - 1
                        key_start, key_end, raw_key, _ = _extract_latin_kv_span(
                            text, sep_idx
                        )
                        is_uri_sep = (
                            text[sep_idx] == ":" and text.startswith("://", sep_idx)
                        )
                        if is_uri_sep or (
                            key_end > key_start and _is_latin_sensitive_key(raw_key)
                        ):
                            hits.append((key_start, sep_idx + 1))
                            if first_only:
                                return hits
                else:
                    seen_seps: set[int] = set()
                    for root_re in _LATIN_KV_ROOT_RES:
                        for rm in root_re.finditer(text, scan_from, re_):
                            cur_k = rm.end()
                            k_lim = min(re_, cur_k + 128)
                            while cur_k < k_lim:
                                ch = text[cur_k]
                                if ch in _ASCII_KEY_CHARS or ch == "+" or (0x00C0 <= ord(ch) <= 0x017E):
                                    cur_k += 1
                                else:
                                    break
                            while cur_k < k_lim and text[cur_k] == "\\":
                                cur_k += 1
                            if cur_k < k_lim and text[cur_k] in ('"', "'"):
                                cur_k += 1
                            while cur_k < k_lim and text[cur_k] in " \t\r\n":
                                cur_k += 1
                            if cur_k >= re_ or text[cur_k] not in (":", "="):
                                continue
                            if cur_k in seen_seps:
                                continue
                            key_start, key_end, raw_key, found_latin = _extract_latin_kv_span(
                                text, cur_k
                            )
                            if found_latin and key_end > key_start and _is_latin_sensitive_key(raw_key):
                                seen_seps.add(cur_k)
                                hits.append((key_start, cur_k + 1))
                                if first_only:
                                    return hits
                    if text.find("://", scan_from, re_) != -1:
                        u_pos = scan_from
                        while (u_idx := text.find("://", u_pos, re_)) != -1:
                            if u_idx not in seen_seps:
                                key_start, _ke, _rk, found_latin = _extract_latin_kv_span(
                                    text, u_idx
                                )
                                if found_latin:
                                    seen_seps.add(u_idx)
                                    hits.append((key_start, u_idx + 1))
                                    if first_only:
                                        return hits
                            u_pos = u_idx + 3

        if text.find("-----", rs, re_) != -1:
            for m in _LATIN_PEM_HINT_RE.finditer(text, rs, re_):
                hits.append((m.start(), m.end()))
                if first_only:
                    return hits

        if text.find("-", rs, re_) != -1:
            if text.find("k-", rs, re_) != -1 or text.find("\u0137-", rs, re_) != -1:
                for m in _LATIN_SK_HINT_RE.finditer(text, rs, re_):
                    if _has_latin_accent(m.group(0)) and _is_latin_token_boundary(text, m.start()):
                        hits.append((m.start(), m.end()))
                        if first_only:
                            return hits
                pos = rs
                while (idx := text.find("sk-", pos, re_)) != -1:
                    if _is_latin_token_boundary(text, idx):
                        tok_end = _scan_latin_token_tail(text, idx + 3, max_len=256)
                        if (
                            tok_end - idx >= 13
                            and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                        ):
                            hits.append((idx, tok_end))
                            if first_only:
                                return hits
                        pos = max(idx + 3, tok_end)
                    else:
                        pos = idx + 3
            if text.find("p", rs, re_) != -1:
                for m in _LATIN_GLPAT_HINT_RE.finditer(text, rs, re_):
                    if _has_latin_accent(m.group(0)) and _is_latin_token_boundary(text, m.start()):
                        hits.append((m.start(), m.end()))
                        if first_only:
                            return hits
                pos = rs
                while (idx := text.find("glpat-", pos, re_)) != -1:
                    if _is_latin_token_boundary(text, idx):
                        tok_end = _scan_latin_token_tail(text, idx + 6, max_len=256)
                        if (
                            tok_end - idx >= 22
                            and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                        ):
                            hits.append((idx, tok_end))
                            if first_only:
                                return hits
                        pos = max(idx + 6, tok_end)
                    else:
                        pos = idx + 6
            if text.find("x", rs, re_) != -1:
                for m in _LATIN_XOX_HINT_RE.finditer(text, rs, re_):
                    if _has_latin_accent(m.group(0)) and _is_latin_token_boundary(text, m.start()):
                        hits.append((m.start(), m.end()))
                        if first_only:
                            return hits
                pos = rs
                while (idx := text.find("xox", pos, re_)) != -1:
                    if (
                        idx + 4 < n
                        and text[idx + 3] in "baprs"
                        and text[idx + 4] == "-"
                        and _is_latin_token_boundary(text, idx)
                    ):
                        tok_end = _scan_latin_token_tail(text, idx + 5, max_len=256)
                        if (
                            tok_end - idx >= 15
                            and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                        ):
                            hits.append((idx, tok_end))
                            if first_only:
                                return hits
                        pos = max(idx + 5, tok_end)
                    else:
                        pos = idx + 3

        if text.find("_", rs, re_) != -1:
            if text.find("h", rs, re_) != -1 or text.find("\u0125", rs, re_) != -1:
                for m in _LATIN_GH_UNDER_HINT_RE.finditer(text, rs, re_):
                    if _has_latin_accent(m.group(0)) and _is_latin_token_boundary(text, m.start()):
                        hits.append((m.start(), m.end()))
                        if first_only:
                            return hits
            if text.find("b_p", rs, re_) != -1:
                for m in _LATIN_GITHUB_PAT_HINT_RE.finditer(text, rs, re_):
                    if _has_latin_accent(m.group(0)) and _is_latin_token_boundary(text, m.start()):
                        hits.append((m.start(), m.end()))
                        if first_only:
                            return hits
                if text.find("github_pat_", rs, re_) != -1:
                    pos = rs
                    while (idx := text.find("github_pat_", pos, re_)) != -1:
                        if _is_latin_token_boundary(text, idx):
                            tok_end = _scan_latin_token_tail(text, idx + 11, max_len=256)
                            if (
                                tok_end - idx >= 21
                                and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                            ):
                                hits.append((idx, tok_end))
                                if first_only:
                                    return hits
                            pos = max(idx + 11, tok_end)
                        else:
                            pos = idx + 11
            if text.find("gh", rs, re_) != -1:
                for prefix in ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"):
                    if text.find(prefix, rs, re_) != -1:
                        plen = len(prefix)
                        pos = rs
                        while (idx := text.find(prefix, pos, re_)) != -1:
                            if _is_latin_token_boundary(text, idx):
                                tok_end = _scan_latin_token_tail(text, idx + plen, max_len=256)
                                if (
                                    tok_end - idx >= plen + 10
                                    and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                                ):
                                    hits.append((idx, tok_end))
                                    if first_only:
                                        return hits
                                pos = max(idx + plen, tok_end)
                            else:
                                pos = idx + plen

        if text.find(".", rs, re_) != -1:
            if text.find("v", rs, re_) != -1:
                for m in _LATIN_HVS_HINT_RE.finditer(text, rs, re_):
                    if _has_latin_accent(m.group(0)) and _is_latin_token_boundary(text, m.start()):
                        hits.append((m.start(), m.end()))
                        if first_only:
                            return hits
                if text.find("hvs.", rs, re_) != -1:
                    pos = rs
                    while (idx := text.find("hvs.", pos, re_)) != -1:
                        if _is_latin_token_boundary(text, idx):
                            tok_end = _scan_latin_token_tail(
                                text, idx + 4, allow_dot=True, max_len=256
                            )
                            if (
                                tok_end - idx >= 14
                                and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                            ):
                                hits.append((idx, tok_end))
                                if first_only:
                                    return hits
                            pos = max(idx + 4, tok_end)
                        else:
                            pos = idx + 4
            if text.find("J", rs, re_) != -1 or text.find("\u0134", rs, re_) != -1:
                for m in _LATIN_JWT_HINT_RE.finditer(text, rs, re_):
                    s_idx = m.start() - 2
                    if (
                        s_idx >= 0
                        and text[s_idx] in _LA_E_LO_CHARS
                        and text[s_idx + 1] in _LA_Y_LO_CHARS
                        and _has_latin_accent(text[s_idx : m.end()])
                        and _is_latin_token_boundary(text, s_idx)
                    ):
                        hits.append((s_idx, m.end()))
                        if first_only:
                            return hits
                if text.find("eyJ", rs, re_) != -1:
                    pos = rs
                    while (idx := text.find("eyJ", pos, re_)) != -1:
                        if _is_latin_token_boundary(text, idx):
                            tok_end = _scan_latin_token_tail(
                                text, idx + 3, allow_dot=True, allow_eq=True, max_len=4096
                            )
                            if (
                                tok_end - idx >= 16
                                and text.find(".", idx, tok_end) != -1
                                and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                            ):
                                hits.append((idx, tok_end))
                                if first_only:
                                    return hits
                            pos = max(idx + 3, tok_end)
                        else:
                            pos = idx + 3

        if text.find("b", rs, re_) != -1 or text.find("B", rs, re_) != -1:
            for m in _LATIN_BEARER_HINT_RE.finditer(text, rs, re_):
                if _has_latin_accent(m.group(0)) and _is_latin_token_boundary(text, m.start()):
                    hits.append((m.start(), m.end()))
                    if first_only:
                        return hits

        if (
            (text.find("p", rs, re_) != -1 or text.find("P", rs, re_) != -1)
            and (
                text.find("k", rs, re_) != -1
                or text.find("K", rs, re_) != -1
                or text.find("\u0136", rs, re_) != -1
                or text.find("\u0137", rs, re_) != -1
            )
        ):
            for m in _LATIN_APITOKEN_HINT_RE.finditer(text, rs, re_):
                s_idx = m.start() - 1
                if (
                    s_idx >= 0
                    and text[s_idx] in _LA_A_CHARS
                    and _has_latin_accent(text[s_idx : m.end()])
                    and _is_latin_token_boundary(text, s_idx)
                ):
                    hits.append((s_idx, m.end()))
                    if first_only:
                        return hits

        if text.find("K", rs, re_) != -1 or text.find("\u0136", rs, re_) != -1:
            for m in _LATIN_AKIA_HINT_RE.finditer(text, rs, re_):
                s_idx = m.start() - 1
                if (
                    s_idx >= 0
                    and text[s_idx] in _LA_A_UP_CHARS
                    and _has_latin_accent(text[s_idx : m.end()])
                    and _is_latin_token_boundary(text, s_idx)
                ):
                    hits.append((s_idx, m.end()))
                    if first_only:
                        return hits

        if (
            text.find("z", rs, re_) != -1
            or text.find("\u017a", rs, re_) != -1
            or text.find("\u017c", rs, re_) != -1
            or text.find("\u017e", rs, re_) != -1
        ):
            for m in _LATIN_AIZA_HINT_RE.finditer(text, rs, re_):
                s_idx = m.start() - 2
                if (
                    s_idx >= 0
                    and text[s_idx] in _LA_A_UP_CHARS
                    and text[s_idx + 1] in _LA_I_UP_CHARS
                    and _has_latin_accent(text[s_idx : m.end()])
                    and _is_latin_token_boundary(text, s_idx)
                ):
                    hits.append((s_idx, m.end()))
                    if first_only:
                        return hits

        if text.find("AIza", rs, re_) != -1:
            pos = rs
            while (idx := text.find("AIza", pos, re_)) != -1:
                if _is_latin_token_boundary(text, idx):
                    tok_end = _scan_latin_token_tail(text, idx + 4, max_len=256)
                    if (
                        tok_end - idx >= 24
                        and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                    ):
                        hits.append((idx, tok_end))
                        if first_only:
                            return hits
                    pos = max(idx + 4, tok_end)
                else:
                    pos = idx + 4

        if text.find("AKIA", rs, re_) != -1:
            pos = rs
            while (idx := text.find("AKIA", pos, re_)) != -1:
                if _is_latin_token_boundary(text, idx):
                    tok_end = _scan_latin_token_tail(text, idx + 4, max_len=64)
                    if (
                        tok_end - idx >= 20
                        and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                    ):
                        hits.append((idx, tok_end))
                        if first_only:
                            return hits
                    pos = max(idx + 4, tok_end)
                else:
                    pos = idx + 4

        if text.find("://", rs, re_) != -1 and (
            text.find("v", rs, re_) != -1 or text.find("V", rs, re_) != -1
        ):
            for m in _LATIN_VAULT_URI_HINT_RE.finditer(text, rs, re_):
                if _HAS_LATIN_ACCENT_RE.search(text, m.start(), m.end()) is not None:
                    hits.append((m.start(), m.end()))
                    if first_only:
                        return hits

        if has_c and (
            text.find("au", rs, re_) != -1
            or text.find("AU", rs, re_) != -1
            or text.find("Au", rs, re_) != -1
            or text.find("aU", rs, re_) != -1
        ):
            for m in _LATIN_AUTH_HDR_HINT_RE.finditer(text, rs, re_):
                hits.append((m.start(), m.end()))
                if first_only:
                    return hits

    return hits


def _is_obf_invisible_or_mark(ch: str) -> bool:
    cp = ord(ch)
    return unicodedata.category(ch) in ("Cf", "Mn") or (0xE0000 <= cp <= 0xE007F)


@lru_cache(maxsize=4096)
def _is_obfuscating_unicode_char(ch: str, *, include_latin_nfc: bool = False) -> bool:
    cp = ord(ch)
    if cp < 128:
        return False
    if _is_obf_invisible_or_mark(ch) or (0x1E00 <= cp <= 0x1EFF):
        return True
    form: Literal["NFKD", "NFKC"] = "NFKD" if include_latin_nfc else "NFKC"
    norm = unicodedata.normalize(form, ch)
    if norm != ch:
        for sub_ch in norm:
            sub_cp = ord(sub_ch)
            if sub_cp < 128 or _is_obf_invisible_or_mark(sub_ch):
                return True
    return False


def _has_obfuscating_unicode(text: str) -> bool:
    if len(text) <= 4096:
        for run in _NON_ASCII_RUN_RE.findall(text):
            for ch in run:
                if _is_obfuscating_unicode_char(ch, include_latin_nfc=True):
                    return True
        return False
    seen: set[str] = set()
    for m in _POSSIBLE_OBF_UNICODE_RE.finditer(text):
        ch = m.group(0)
        if ch in seen:
            continue
        if _is_obfuscating_unicode_char(ch):
            return True
        seen.add(ch)
    return bool(_find_latin_accent_secret_hints(text, first_only=True))


def _next_obf_window_split(
    text: str, cur: int, end: int, *, max_slice: int = 8192
) -> int:
    if end - cur <= max_slice:
        return end
    target = cur + max_slice
    # Avoid splitting inside an unclosed PEM block up to 16384 chars
    pem_begin = text.rfind("-----BEGIN ", cur, target)
    if pem_begin != -1 and text.find("-----END ", pem_begin, target) == -1:
        pem_end = text.find("-----END ", target, min(end, pem_begin + 16384))
        if pem_end != -1:
            line_end = text.find("\n", pem_end)
            return (line_end + 1) if line_end != -1 else min(end, pem_begin + 16384)

    search_floor = max(cur + 1, target - 1024)
    # 1. Prefer line breaks (not before combining marks)
    nl_pos = target
    while True:
        nl_idx = text.rfind("\n", search_floor, nl_pos)
        if nl_idx == -1:
            break
        nxt = nl_idx + 1
        if nxt > cur and (nxt >= end or not _is_obf_invisible_or_mark(text[nxt])):
            return nxt
        nl_pos = nl_idx

    # 2. Structural delimiters (avoiding mid-word/combining boundaries)
    for boundary in ("}", "]", ";", ","):
        b_pos = target
        while True:
            b_idx = text.rfind(boundary, search_floor, b_pos)
            if b_idx == -1:
                break
            nxt = b_idx + 1
            if nxt > cur and (
                nxt >= end
                or (
                    text[nxt] not in _ASCII_KEY_CHARS
                    and not _is_obf_invisible_or_mark(text[nxt])
                )
            ):
                return nxt
            b_pos = b_idx

    # 3. Whitespace only when not immediately following ':' or '='
    for boundary in (" ", "\t"):
        b_pos = target
        while True:
            b_idx = text.rfind(boundary, search_floor, b_pos)
            if b_idx == -1:
                break
            nxt = b_idx + 1
            prev_ch = text[b_idx - 1] if b_idx > cur else ""
            if (
                nxt > cur
                and prev_ch not in (":", "=")
                and (nxt >= end or not _is_obf_invisible_or_mark(text[nxt]))
            ):
                return nxt
            b_pos = b_idx

    # 4. Fallback: walk backwards out of ASCII key run or combining marks
    split_at = target
    while split_at > search_floor and (
        _is_obf_invisible_or_mark(text[split_at])
        or (text[split_at - 1] in _ASCII_KEY_CHARS and text[split_at] in _ASCII_KEY_CHARS)
    ):
        split_at -= 1
    if split_at <= cur:
        return target
    return split_at


def _split_large_obfuscated_window(
    text: str, start: int, end: int, *, max_slice: int = 8192
) -> list[tuple[int, int]]:
    if end - start <= max_slice:
        return [(start, end)]
    slices: list[tuple[int, int]] = []
    cur = start
    while cur < end:
        nxt = _next_obf_window_split(text, cur, end, max_slice=max_slice)
        if nxt <= cur:
            nxt = min(end, cur + max_slice)
        slices.append((cur, nxt))
        cur = nxt
    return slices


def _find_subseq(
    seq: list[str], pat: list[str], start: int, end: int
) -> int:
    m = len(pat)
    if m == 0:
        return start
    first = pat[0]
    limit = end - m + 1
    i = start
    while i < limit:
        if seq[i] == first and seq[i : i + m] == pat:
            return i
        i += 1
    return -1


def _emit_gap_opcodes(
    s_mid: list[str],
    r_mid: list[str],
    s_a: int,
    s_b: int,
    r_a: int,
    r_b: int,
    out: list[tuple[str, int, int, int, int]],
) -> None:
    while s_a < s_b and r_a < r_b and s_mid[s_a] == r_mid[r_a]:
        s_a += 1
        r_a += 1
    while s_a < s_b and r_a < r_b and s_mid[s_b - 1] == r_mid[r_b - 1]:
        s_b -= 1
        r_b -= 1
    if s_a == s_b and r_a == r_b:
        return
    if (s_b - s_a) <= 512 and (r_b - r_a) <= 512:
        matcher = difflib.SequenceMatcher(
            None, s_mid[s_a:s_b], r_mid[r_a:r_b], autojunk=False
        )
        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag != "equal":
                out.append((tag, s_a + i1, s_a + i2, r_a + j1, r_a + j2))
        return
    if (r_b - r_a) == 1 and r_mid[r_a] in _REDACTED_PLACEHOLDERS:
        out.append(("replace", s_a, s_b, r_a, r_b))
        return

    si = s_a
    ri = r_a
    while si < s_b and ri < r_b:
        if s_mid[si] == r_mid[ri]:
            si += 1
            ri += 1
            continue
        # Find next literal run of >= 8 non-placeholder tokens in r_mid[ri:r_b]
        lit_start = -1
        lit_end = -1
        cur_r = ri
        while cur_r < r_b:
            if r_mid[cur_r] in _REDACTED_PLACEHOLDERS:
                cur_r += 1
                continue
            run_start = cur_r
            while cur_r < r_b and r_mid[cur_r] not in _REDACTED_PLACEHOLDERS:
                cur_r += 1
            if cur_r - run_start >= 8:
                lit_start = run_start
                lit_end = min(cur_r, run_start + 16)
                break
        if lit_start == -1:
            break
        found = _find_subseq(s_mid, r_mid[lit_start:lit_end], si, s_b)
        if found == -1:
            # Advance past this literal block and keep searching
            ri = lit_end
            continue
        if (found - si) <= 512 and (lit_start - ri) <= 512:
            matcher = difflib.SequenceMatcher(
                None, s_mid[si:found], r_mid[ri:lit_start], autojunk=False
            )
            for tag, i1, i2, j1, j2 in matcher.get_opcodes():
                if tag != "equal":
                    out.append((tag, si + i1, si + i2, ri + j1, ri + j2))
        else:
            out.append(("replace", si, found, ri, lit_start))
        si = found + (lit_end - lit_start)
        ri = lit_end

    if si < s_b or ri < r_b:
        if (s_b - si) <= 512 and (r_b - ri) <= 512:
            matcher = difflib.SequenceMatcher(
                None, s_mid[si:s_b], r_mid[ri:r_b], autojunk=False
            )
            for tag, i1, i2, j1, j2 in matcher.get_opcodes():
                if tag != "equal":
                    out.append((tag, si + i1, si + i2, ri + j1, ri + j2))
        else:
            out.append(("replace", si, s_b, ri, r_b))


def _bounded_diff_opcodes(
    s_mid: list[str], r_mid: list[str]
) -> Sequence[tuple[str, int, int, int, int]]:
    if len(s_mid) <= 512 and len(r_mid) <= 512:
        return difflib.SequenceMatcher(None, s_mid, r_mid, autojunk=False).get_opcodes()

    anchor_len = 16
    s_counts: dict[tuple[str, ...], int] = {}
    s_pos: dict[tuple[str, ...], int] = {}
    for idx in range(0, max(0, len(s_mid) - anchor_len + 1), 8):
        key = tuple(s_mid[idx : idx + anchor_len])
        if any(tok in _REDACTED_PLACEHOLDERS for tok in key):
            continue
        cnt = s_counts.get(key, 0) + 1
        s_counts[key] = cnt
        if cnt == 1:
            s_pos[key] = idx

    r_counts: dict[tuple[str, ...], int] = {}
    r_pos: dict[tuple[str, ...], int] = {}
    for idx in range(0, max(0, len(r_mid) - anchor_len + 1)):
        key = tuple(r_mid[idx : idx + anchor_len])
        if key not in s_pos or s_counts.get(key, 0) != 1:
            continue
        cnt = r_counts.get(key, 0) + 1
        r_counts[key] = cnt
        if cnt == 1:
            r_pos[key] = idx

    anchors: list[tuple[int, int]] = []
    last_s = -1
    last_r = -1
    for key, r_idx in sorted(r_pos.items(), key=lambda item: item[1]):
        if r_counts.get(key, 0) != 1:
            continue
        s_idx = s_pos[key]
        if s_idx > last_s and r_idx > last_r:
            anchors.append((s_idx, r_idx))
            last_s = s_idx + anchor_len - 1
            last_r = r_idx + anchor_len - 1

    out: list[tuple[str, int, int, int, int]] = []
    prev_s = 0
    prev_r = 0
    for s_idx, r_idx in anchors:
        _emit_gap_opcodes(s_mid, r_mid, prev_s, s_idx, prev_r, r_idx, out)
        prev_s = s_idx + anchor_len
        prev_r = r_idx + anchor_len
    _emit_gap_opcodes(s_mid, r_mid, prev_s, len(s_mid), prev_r, len(r_mid), out)
    return out


def _compute_unicode_obfuscated_replacements(
    text: str, *, preserve_env_var_refs: bool = False
) -> list[tuple[int, int, str]]:
    shadow_parts: list[str] = []
    last = 0
    for m in _NON_ASCII_RUN_RE.finditer(text):
        if m.start() > last:
            shadow_parts.append(text[last : m.start()])
        for ch in m.group(0):
            if _is_obf_invisible_or_mark(ch):
                continue
            decomposed = unicodedata.normalize("NFKD", ch)
            for sub_ch in decomposed:
                if _is_obf_invisible_or_mark(sub_ch):
                    continue
                shadow_parts.append(sub_ch)
        last = m.end()
    if last < len(text):
        shadow_parts.append(text[last:])

    shadow = "".join(shadow_parts)
    if not shadow:
        return []

    redacted_shadow = _redact_string_ascii(
        shadow, preserve_env_var_refs=preserve_env_var_refs
    )
    if redacted_shadow == shadow:
        return []

    orig_spans: list[tuple[int, int]] = []
    last = 0
    for m in _NON_ASCII_RUN_RE.finditer(text):
        for idx in range(last, m.start()):
            orig_spans.append((idx, idx + 1))
        for offset, ch in enumerate(m.group(0)):
            idx = m.start() + offset
            if _is_obf_invisible_or_mark(ch):
                continue
            decomposed = unicodedata.normalize("NFKD", ch)
            for sub_ch in decomposed:
                if _is_obf_invisible_or_mark(sub_ch):
                    continue
                orig_spans.append((idx, idx + 1))
        last = m.end()
    for idx in range(last, len(text)):
        orig_spans.append((idx, idx + 1))

    shadow_tokens, shadow_tok_spans = _tokenize_for_redaction_diff(shadow)
    redacted_tokens, _ = _tokenize_for_redaction_diff(redacted_shadow)

    prefix = 0
    limit = min(len(shadow_tokens), len(redacted_tokens))
    while prefix < limit and shadow_tokens[prefix] == redacted_tokens[prefix]:
        prefix += 1
    suffix = 0
    while (
        suffix < (limit - prefix)
        and shadow_tokens[len(shadow_tokens) - 1 - suffix]
        == redacted_tokens[len(redacted_tokens) - 1 - suffix]
    ):
        suffix += 1

    s_mid = shadow_tokens[prefix : len(shadow_tokens) - suffix]
    r_mid = redacted_tokens[prefix : len(redacted_tokens) - suffix]
    opcodes = _bounded_diff_opcodes(s_mid, r_mid)

    replacements: list[tuple[int, int, str]] = []
    for tag, i1_rel, i2_rel, j1_rel, j2_rel in opcodes:
        if tag == "equal":
            continue
        i1 = prefix + i1_rel
        i2 = prefix + i2_rel
        j1 = prefix + j1_rel
        j2 = prefix + j2_rel
        repl_text = "".join(redacted_tokens[j1:j2])
        if tag == "insert":
            ins_pos = (
                orig_spans[shadow_tok_spans[i1][0]][0]
                if i1 < len(shadow_tok_spans)
                else len(text)
            )
            replacements.append((ins_pos, ins_pos, repl_text))
            continue
        s_start = shadow_tok_spans[i1][0]
        s_end = shadow_tok_spans[i2 - 1][1]
        r_start = orig_spans[s_start][0]
        r_end = orig_spans[s_end - 1][1]
        next_orig_start = orig_spans[s_end][0] if s_end < len(orig_spans) else len(text)
        while r_end < next_orig_start and _is_obf_invisible_or_mark(text[r_end]):
            r_end += 1
        replacements.append((r_start, r_end, repl_text))

    replacements.sort(key=lambda item: (item[0], item[1]))
    return replacements


def _apply_replacements(text: str, replacements: list[tuple[int, int, str]]) -> str:
    if not replacements:
        return text
    out_parts: list[str] = []
    cursor = 0
    for r_start, r_end, repl in replacements:
        if r_start < cursor:
            continue
        if r_start > cursor:
            out_parts.append(text[cursor:r_start])
        out_parts.append(repl)
        cursor = r_end
    if cursor < len(text):
        out_parts.append(text[cursor:])
    return "".join(out_parts)


def _redact_unicode_obfuscated_chunk(
    text: str, *, preserve_env_var_refs: bool = False
) -> str:
    replacements = _compute_unicode_obfuscated_replacements(
        text, preserve_env_var_refs=preserve_env_var_refs
    )
    return _apply_replacements(text, replacements)


def _redact_unicode_obfuscated_tokens(
    text: str,
    *,
    preserve_env_var_refs: bool = False,
    _ranges: list[tuple[int, int]] | None = None,
    _edits_out: list[tuple[int, int, int]] | None = None,
) -> str:
    """Scrub fullwidth/NFKD-equivalent and invisible/combining-split secret tokens."""
    if not text or text.isascii():
        return text

    n = len(text)
    if n <= 4096:
        if not _has_obfuscating_unicode(text):
            return text
        return _redact_unicode_obfuscated_chunk(
            text, preserve_env_var_refs=preserve_env_var_refs
        )

    scan_ranges = _ranges if _ranges is not None else [(0, n)]
    hit_spans: list[tuple[int, int]] = []
    non_obf_seen: set[str] = set()
    for rs, re_ in scan_ranges:
        for m in _POSSIBLE_OBF_UNICODE_RE.finditer(text, rs, re_):
            ch = m.group(0)
            if ch in non_obf_seen:
                continue
            if not _is_obfuscating_unicode_char(ch):
                non_obf_seen.add(ch)
                continue
            hit_spans.append((m.start(), m.end()))

    latin_hits = _find_latin_accent_secret_hints(
        text, first_only=False, _ranges=scan_ranges
    )
    if latin_hits:
        hit_spans.extend(latin_hits)
    if not hit_spans:
        return text
    if latin_hits and len(hit_spans) > 1:
        hit_spans.sort()

    windows: list[tuple[int, int]] = []
    for h_start, h_end in hit_spans:
        if windows and h_start <= windows[-1][1] and h_end + 4096 <= windows[-1][1]:
            continue
        w_start = max(0, h_start - 2048)
        walk_floor = max(0, w_start - 128)
        while (
            w_start > walk_floor
            and text[w_start - 1] in _ASCII_KEY_CHARS
            and text[w_start] in _ASCII_KEY_CHARS
        ):
            w_start -= 1
        mark_floor = max(0, w_start - 128)
        while w_start > mark_floor and _is_obf_invisible_or_mark(text[w_start]):
            w_start -= 1
        w_end = min(n, h_end + 4096)
        dash_idx = text.find("-----", w_start, w_end)
        if dash_idx != -1:
            w_end = min(n, max(w_end, dash_idx + 16384))
        if windows and w_start <= windows[-1][1]:
            windows[-1] = (windows[-1][0], max(windows[-1][1], w_end))
        else:
            windows.append((w_start, w_end))

    if not windows:
        return text

    out_parts: list[str] = []
    cursor = 0
    changed = False
    max_slice = 8192
    lookahead = 1024
    max_expand = 65536
    win_idx = 0
    while win_idx < len(windows):
        w_start, w_end = windows[win_idx]
        win_idx += 1
        if w_start < cursor:
            w_start = cursor
        if w_start >= w_end:
            continue
        if w_start > cursor:
            out_parts.append(text[cursor:w_start])
            cursor = w_start
        cur = w_start
        while cur < w_end:
            if w_end - cur <= max_slice + lookahead:
                cut = w_end
                probe_end = w_end
            else:
                cut = _next_obf_window_split(text, cur, w_end, max_slice=max_slice)
                probe_end = w_end if cut >= w_end else min(w_end, cut + lookahead)

            probe_chunk = text[cur:probe_end]
            repls = _compute_unicode_obfuscated_replacements(
                probe_chunk, preserve_env_var_refs=preserve_env_var_refs
            )

            while probe_end < n and (probe_end - cur) < max_expand and repls:
                _last_r_start, last_r_end, _ = repls[-1]
                need_window_extend = (probe_end >= w_end) and (
                    last_r_end >= len(probe_chunk) - 64
                )
                need_slice_extend = False
                if not need_window_extend and probe_end < w_end:
                    rel_cut = cut - cur
                    safe_m = len(probe_chunk) - 64
                    prev_end = 0
                    for rs, re_, _ in repls:
                        if re_ <= rel_cut:
                            prev_end = max(prev_end, re_)
                            continue
                        if rs <= rel_cut + 256 and re_ > safe_m:
                            if prev_end == 0 and rs <= 512:
                                need_slice_extend = True
                        break
                need_multiline_extend = False
                if not (need_window_extend or need_slice_extend):
                    rel_limit = len(probe_chunk) if probe_end >= w_end else (cut - cur + 256)
                    p_len = len(probe_chunk)
                    tail_end = min(n, cur + max_expand)
                    for rs, re_, repl in repls:
                        if rs > rel_limit:
                            break
                        if (
                            re_ < p_len
                            and probe_chunk[re_] in ("\n", "\r")
                            and repl.endswith("<REDACTED>")
                            and (
                                (
                                    rs > 0
                                    and probe_chunk[rs - 1] in ('"', "'")
                                    and probe_chunk[rs - 1] in text[probe_end:tail_end]
                                )
                                or ('"<REDACTED>' in repl and '"' in text[probe_end:tail_end])
                                or ("'<REDACTED>" in repl and "'" in text[probe_end:tail_end])
                            )
                        ):
                            need_multiline_extend = True
                            break
                if not (need_window_extend or need_slice_extend or need_multiline_extend):
                    break
                new_probe_end = min(n, cur + max_expand, probe_end + 8192)
                if new_probe_end <= probe_end:
                    break
                probe_end = new_probe_end
                if probe_end > w_end:
                    w_end = probe_end
                    while win_idx < len(windows) and windows[win_idx][0] <= w_end:
                        w_end = max(w_end, windows[win_idx][1])
                        win_idx += 1
                probe_chunk = text[cur:probe_end]
                repls = _compute_unicode_obfuscated_replacements(
                    probe_chunk, preserve_env_var_refs=preserve_env_var_refs
                )
                if probe_end >= w_end:
                    cut = w_end

            if cut >= w_end:
                if repls:
                    redacted_chunk = _apply_replacements(probe_chunk, repls)
                    if redacted_chunk != probe_chunk:
                        changed = True
                        if _edits_out is not None:
                            local_cur = 0
                            for r_start, r_end, repl in repls:
                                if r_start < local_cur:
                                    continue
                                if probe_chunk[r_start:r_end] != repl:
                                    _edits_out.append((cur + r_start, cur + r_end, len(repl)))
                                local_cur = r_end
                    out_parts.append(redacted_chunk)
                else:
                    out_parts.append(probe_chunk)
                cur = w_end
                cursor = w_end
                break

            rel_cut = cut - cur
            commit_rel = rel_cut
            if repls:
                safe_margin = len(probe_chunk) - 64 if probe_end < w_end else len(probe_chunk)
                last_committed_end = 0
                for r_start, r_end, _repl in repls:
                    if r_end <= commit_rel:
                        last_committed_end = max(last_committed_end, r_end)
                        continue
                    if r_start <= commit_rel + 256:
                        if r_end <= safe_margin:
                            commit_rel = r_end
                            if (
                                commit_rel < safe_margin
                                and r_start > 0
                                and probe_chunk[r_start - 1] in ('"', "'")
                                and probe_chunk[commit_rel] == probe_chunk[r_start - 1]
                            ):
                                commit_rel += 1
                            last_committed_end = max(last_committed_end, commit_rel)
                        else:
                            if 0 < last_committed_end < r_start:
                                commit_rel = last_committed_end
                            elif r_start > 512:
                                back = r_start - 256
                                while back > 1 and (
                                    _is_obf_invisible_or_mark(probe_chunk[back])
                                    or (
                                        probe_chunk[back - 1] in _ASCII_KEY_CHARS
                                        and probe_chunk[back] in _ASCII_KEY_CHARS
                                    )
                                ):
                                    back -= 1
                                commit_rel = max(1, min(commit_rel, back))
                            else:
                                commit_rel = len(probe_chunk)
                            break
                    else:
                        break
                committed_repls = [r for r in repls if r[1] <= commit_rel]
                head_orig = probe_chunk[:commit_rel]
                head_redacted = _apply_replacements(head_orig, committed_repls)
                if head_redacted != head_orig:
                    changed = True
                    if _edits_out is not None:
                        local_cur = 0
                        for r_start, r_end, repl in committed_repls:
                            if r_start < local_cur:
                                continue
                            if head_orig[r_start:r_end] != repl:
                                _edits_out.append((cur + r_start, cur + r_end, len(repl)))
                            local_cur = r_end
                out_parts.append(head_redacted)
            else:
                out_parts.append(probe_chunk[:commit_rel])
            cur += commit_rel
            cursor = cur

    if not changed:
        return text
    if cursor < n:
        out_parts.append(text[cursor:])
    return "".join(out_parts)


_BEARER_EXACT_RE = re.compile(r"[Bb][Ee][Aa][Rr][Ee][Rr][ \t]")
_APITOKEN_EXACT_RE = re.compile(r"[Aa][Pp][Ii][Tt][Oo][Kk][Ee][Nn][ \t]")


def _redact_string_ascii(
    text: str,
    *,
    preserve_env_var_refs: bool = False,
    _ranges: list[tuple[int, int]] | None = None,
    _any_kv: bool = True,
    _any_bearer: bool = True,
    _any_lit: bool = True,
) -> str:
    if not text:
        return text
    out = text
    kv_ranges = _ranges if (_ranges is not None and len(out) > 4096) else None
    if kv_ranges is not None:
        has_colon = any(out.find(":", rs, re_) != -1 for rs, re_ in kv_ranges)
        has_eq = any(out.find("=", rs, re_) != -1 for rs, re_ in kv_ranges)
        has_uri = has_colon and any(out.find("://", rs, re_) != -1 for rs, re_ in kv_ranges)
    else:
        has_colon = ":" in out
        has_eq = "=" in out
        has_uri = has_colon and ("://" in out)
    if has_uri and "@" in out:
        prev = out
        out = _URL_USERINFO_RE.sub(r"\1://\2:<REDACTED>@", out)
        if out is not prev:
            if kv_ranges is not None and len(out) > 4096:
                kv_ranges, _any_kv, _any_bearer, _any_lit = _find_triggered_slices(out)
                if not kv_ranges:
                    return out
                has_colon = any(out.find(":", rs, re_) != -1 for rs, re_ in kv_ranges)
                has_eq = any(out.find("=", rs, re_) != -1 for rs, re_ in kv_ranges)
                has_uri = has_colon and any(out.find("://", rs, re_) != -1 for rs, re_ in kv_ranges)
            elif len(out) <= 4096:
                kv_ranges = None
                has_colon = ":" in out
                has_eq = "=" in out
                has_uri = has_colon and ("://" in out)
                _any_kv = _any_bearer = _any_lit = True

    if (_any_kv or len(out) <= 4096) and (has_colon or has_eq):
        if kv_ranges is not None and len(out) > 4096:
            has_q = any(
                out.find('"', rs, re_) != -1 or out.find("'", rs, re_) != -1
                for rs, re_ in kv_ranges
            )
        else:
            has_q = '"' in out or "'" in out
        if has_colon and has_q:
            edits: list[tuple[int, int, int]] = []
            prev = out
            out = _redact_quoted_fields(
                out,
                preserve_env_var_refs=preserve_env_var_refs,
                _scan_ranges=kv_ranges if len(out) > 4096 else None,
                _edits_out=edits if (kv_ranges is not None and len(out) > 4096) else None,
            )
            if out is not prev:
                if len(out) <= 4096:
                    kv_ranges = None
                    has_colon = ":" in out
                    has_eq = "=" in out
                    has_uri = has_colon and ("://" in out)
                    _any_kv = _any_bearer = _any_lit = True
                elif kv_ranges is not None and edits:
                    kv_ranges = _shift_ranges(kv_ranges, edits, len(out))
        if (has_eq or has_colon) and has_q:
            edits = []
            prev = out
            out = _redact_quoted_assignments(
                out,
                preserve_env_var_refs=preserve_env_var_refs,
                _scan_ranges=kv_ranges if len(out) > 4096 else None,
                _edits_out=edits if (kv_ranges is not None and len(out) > 4096) else None,
            )
            if out is not prev:
                if len(out) <= 4096:
                    kv_ranges = None
                    has_colon = ":" in out
                    has_eq = "=" in out
                    has_uri = has_colon and ("://" in out)
                    _any_kv = _any_bearer = _any_lit = True
                elif kv_ranges is not None and edits:
                    kv_ranges = _shift_ranges(kv_ranges, edits, len(out))

    if (_any_lit or len(out) <= 4096) and (
        "-----BEGIN " in out
        if (kv_ranges is None or len(out) <= 4096)
        else any(out.find("-----BEGIN ", rs, re_) != -1 for rs, re_ in kv_ranges)
    ):
        prev = out
        out = _redact_pem_blocks(out)
        if out is not prev:
            if kv_ranges is not None and len(out) > 4096:
                kv_ranges, _any_kv, _any_bearer, _any_lit = _find_triggered_slices(out)
                if not kv_ranges:
                    return out
                has_colon = any(out.find(":", rs, re_) != -1 for rs, re_ in kv_ranges)
                has_eq = any(out.find("=", rs, re_) != -1 for rs, re_ in kv_ranges)
                has_uri = has_colon and any(out.find("://", rs, re_) != -1 for rs, re_ in kv_ranges)
            elif len(out) <= 4096:
                kv_ranges = None
                has_colon = ":" in out
                has_eq = "=" in out
                has_uri = has_colon and ("://" in out)
                _any_kv = _any_bearer = _any_lit = True

    if (_any_kv or len(out) <= 4096) and has_eq:
        if kv_ranges is not None and len(out) > 4096:
            has_qsep = any(
                out.find("?", rs, re_) != -1
                or out.find("&", rs, re_) != -1
                or out.find(";", rs, re_) != -1
                for rs, re_ in kv_ranges
            )
        else:
            has_qsep = "?" in out or "&" in out or ";" in out
        if has_qsep:
            edits = []
            prev = out
            out = _redact_url_query_secrets(
                out,
                preserve_env_var_refs=preserve_env_var_refs,
                _scan_ranges=kv_ranges if len(out) > 4096 else None,
                _edits_out=edits if (kv_ranges is not None and len(out) > 4096) else None,
            )
            if out is not prev:
                if len(out) <= 4096:
                    kv_ranges = None
                    has_colon = ":" in out
                    has_eq = "=" in out
                    has_uri = has_colon and ("://" in out)
                    _any_kv = _any_bearer = _any_lit = True
                elif kv_ranges is not None and edits:
                    kv_ranges = _shift_ranges(kv_ranges, edits, len(out))

    if (_any_kv or len(out) <= 4096) and (has_colon or has_eq):
        edits = []
        prev = out
        out = _redact_header_kvs(
            out,
            preserve_env_var_refs=preserve_env_var_refs,
            _scan_ranges=kv_ranges if len(out) > 4096 else None,
            _edits_out=edits if (kv_ranges is not None and len(out) > 4096) else None,
        )
        if out is not prev:
            if len(out) <= 4096:
                kv_ranges = None
                has_colon = ":" in out
                has_eq = "=" in out
                has_uri = has_colon and ("://" in out)
                _any_kv = _any_bearer = _any_lit = True
            elif kv_ranges is not None and edits:
                kv_ranges = _shift_ranges(kv_ranges, edits, len(out))

    if _any_bearer or len(out) <= 4096:
        if len(out) <= 4096:
            if " " in out or "\t" in out:
                low = out.lower()
                if "bearer" in low or "apitoken" in low:
                    out = _redact_bearer_schemes(out, preserve_env_var_refs=preserve_env_var_refs)
        else:
            b_ranges = kv_ranges if kv_ranges is not None else [(0, len(out))]
            has_bearer_hit = any(
                (out.find(" ", rs, re_) != -1 or out.find("\t", rs, re_) != -1)
                and (
                    _BEARER_EXACT_RE.search(out, rs, re_) is not None
                    or _APITOKEN_EXACT_RE.search(out, rs, re_) is not None
                )
                for rs, re_ in b_ranges
            )
            if has_bearer_hit:
                out = _redact_bearer_schemes(
                    out,
                    preserve_env_var_refs=preserve_env_var_refs,
                    _scan_ranges=kv_ranges,
                )

    if _any_lit or len(out) <= 4096:
        if kv_ranges is not None and len(out) > 4096:
            has_jwt = any(out.find("eyJ", rs, re_) != -1 for rs, re_ in kv_ranges)
            has_vendor = any(
                out.find("sk-", rs, re_) != -1
                or out.find("AIza", rs, re_) != -1
                or out.find("gh", rs, re_) != -1
                or out.find("github_pat_", rs, re_) != -1
                or out.find("glpat-", rs, re_) != -1
                or out.find("AKIA", rs, re_) != -1
                or out.find("xox", rs, re_) != -1
                for rs, re_ in kv_ranges
            )
            has_hvs = any(out.find("hvs.", rs, re_) != -1 for rs, re_ in kv_ranges)
        else:
            has_jwt = "eyJ" in out
            has_vendor = (
                "sk-" in out
                or "AIza" in out
                or "gh" in out
                or "github_pat_" in out
                or "glpat-" in out
                or "AKIA" in out
                or "xox" in out
            )
            has_hvs = "hvs." in out
        if has_jwt:
            out = _JWT_RE.sub("<REDACTED_JWT>", out)
        if has_vendor:
            out = _VENDOR_PREFIX_RE.sub("<REDACTED>", out)
    else:
        has_hvs = False
    if has_uri:
        out = _VAULT_URI_RE.sub("<REDACTED>", out)
    if has_hvs:
        out = _VAULT_TOKEN_RE.sub("<REDACTED>", out)
    return out


def _redact_string(text: str, *, preserve_env_var_refs: bool = False) -> str:
    if not text:
        return text
    if len(text) <= 4096:
        if not text.isascii():
            text = _redact_unicode_obfuscated_tokens(
                text, preserve_env_var_refs=preserve_env_var_refs
            )
        return _redact_string_ascii(text, preserve_env_var_refs=preserve_env_var_refs)

    ranges, any_kv, any_bearer, any_lit = _find_triggered_slices(text)
    if not ranges:
        return text

    out = text
    if not out.isascii():
        stage1_edits: list[tuple[int, int, int]] = []
        out = _redact_unicode_obfuscated_tokens(
            out,
            preserve_env_var_refs=preserve_env_var_refs,
            _ranges=ranges,
            _edits_out=stage1_edits,
        )
        if out is not text:
            if len(out) <= 4096:
                return _redact_string_ascii(
                    out, preserve_env_var_refs=preserve_env_var_refs
                )
            if stage1_edits:
                shifted_ranges = _shift_ranges(ranges, stage1_edits, len(out))
                if shifted_ranges is not None:
                    ranges = shifted_ranges
            if not ranges:
                return out

    return _redact_string_ascii(
        out,
        preserve_env_var_refs=preserve_env_var_refs,
        _ranges=ranges,
        _any_kv=any_kv,
        _any_bearer=any_bearer,
        _any_lit=any_lit,
    )


def _redact_recursive(
    value: Any,
    *,
    _depth: int = 0,
    preserve_env_var_refs: bool = False,
    _post_str: Callable[[str], str] | None = None,
) -> Any:
    if _depth >= _MAX_REDACT_DEPTH:
        return "<REDACTED_MAX_DEPTH>"

    t = type(value)
    if value is None or t is bool or t is int or t is float:
        return value

    if t is str:
        out = _redact_string(value, preserve_env_var_refs=preserve_env_var_refs)
        return _post_str(out) if _post_str is not None else out

    if t is dict or (
        not isinstance(value, (list, tuple, set, bytes, bytearray, str, int, float, bool))
        and isinstance(value, Mapping)
    ):
        redacted: dict[str, Any] = {}
        next_depth = _depth + 1
        for raw_k, raw_v in value.items():
            key_str = raw_k if type(raw_k) is str else str(raw_k)
            if _is_sensitive_key(key_str):
                vt = type(raw_v)
                if raw_v is None or vt is bool:
                    redacted[key_str] = raw_v
                elif vt is str and not raw_v:
                    redacted[key_str] = raw_v
                elif (
                    preserve_env_var_refs
                    and vt is str
                    and _is_env_var_reference(raw_v, allow_auth_scheme=True)
                ):
                    redacted[key_str] = _post_str(raw_v) if _post_str is not None else raw_v
                elif vt is dict or (
                    not isinstance(raw_v, (str, list, tuple, set, bytes, bytearray, int, float, bool))
                    and isinstance(raw_v, Mapping)
                ):
                    redacted[key_str] = _redact_recursive(
                        raw_v,
                        _depth=next_depth,
                        preserve_env_var_refs=preserve_env_var_refs,
                        _post_str=_post_str,
                    )
                else:
                    redacted[key_str] = "<REDACTED>"
            else:
                vt = type(raw_v)
                if raw_v is None or vt is bool or vt is int or vt is float:
                    redacted[key_str] = raw_v if next_depth < _MAX_REDACT_DEPTH else "<REDACTED_MAX_DEPTH>"
                elif vt is str and next_depth < _MAX_REDACT_DEPTH:
                    out = _redact_string(raw_v, preserve_env_var_refs=preserve_env_var_refs)
                    redacted[key_str] = _post_str(out) if _post_str is not None else out
                else:
                    redacted[key_str] = _redact_recursive(
                        raw_v,
                        _depth=next_depth,
                        preserve_env_var_refs=preserve_env_var_refs,
                        _post_str=_post_str,
                    )
        return redacted

    if isinstance(value, list):
        next_depth = _depth + 1
        if next_depth >= _MAX_REDACT_DEPTH:
            return ["<REDACTED_MAX_DEPTH>" for _ in value]
        return [
            item
            if (item is None or type(item) in (bool, int, float))
            else (
                (_post_str(s) if _post_str is not None else s)
                if (
                    type(item) is str
                    and (s := _redact_string(item, preserve_env_var_refs=preserve_env_var_refs))
                    is not None
                )
                else _redact_recursive(
                    item,
                    _depth=next_depth,
                    preserve_env_var_refs=preserve_env_var_refs,
                    _post_str=_post_str,
                )
            )
            for item in value
        ]

    if isinstance(value, str):
        out = _redact_string(value, preserve_env_var_refs=preserve_env_var_refs)
        return _post_str(out) if _post_str is not None else out

    if isinstance(value, (bool, int, float)):
        return value

    if isinstance(value, tuple):
        return tuple(
            _redact_recursive(
                item,
                _depth=_depth + 1,
                preserve_env_var_refs=preserve_env_var_refs,
                _post_str=_post_str,
            )
            for item in value
        )

    if isinstance(value, set):
        return [
            _redact_recursive(
                item,
                _depth=_depth + 1,
                preserve_env_var_refs=preserve_env_var_refs,
                _post_str=_post_str,
            )
            for item in sorted(value, key=str)
        ]

    out = _redact_string(str(value), preserve_env_var_refs=preserve_env_var_refs)
    return _post_str(out) if _post_str is not None else out


def redact_sensitive_data(value: Any, *, preserve_env_var_refs: bool = False) -> Any:
    """Recursively redact Bearer tokens, API keys, secrets, JWTs, and passwords."""
    return _redact_recursive(value, _depth=0, preserve_env_var_refs=preserve_env_var_refs)


@dataclass(frozen=True)
class AuditEntry:
    """Structured immutable record in the persistent SOC agent audit log."""

    entry_id: str
    timestamp: str
    run_id: str
    event_key: str
    provider: str
    mode: str
    event_type: AuditEventType
    tool_name: str = ""
    allowed: bool | None = None
    reason: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    analyst_id: str = ""
    workstation_id: str = ""

    def to_ocsf(self, *, version: str | None = None) -> dict[str, Any]:
        """Convert this audit entry into an OCSF v1.3.0 compliant event dictionary."""
        from soclens.ocsf import audit_entry_to_ocsf

        return audit_entry_to_ocsf(self, version=version)

    def to_dict(self, *, include_ocsf: bool = True) -> dict[str, Any]:
        """Convert entry into a JSON-serializable dictionary."""
        out: dict[str, Any] = {
            "entry_id": self.entry_id,
            "timestamp": self.timestamp,
            "run_id": self.run_id,
            "event_key": self.event_key,
            "provider": self.provider,
            "mode": self.mode,
            "event_type": self.event_type,
            "tool_name": self.tool_name,
            "allowed": self.allowed,
            "reason": self.reason,
            "payload": dict(self.payload),
            "analyst_id": self.analyst_id,
            "workstation_id": self.workstation_id,
        }
        if include_ocsf:
            out["ocsf"] = self.to_ocsf()
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> AuditEntry | None:
        """Reconstruct an ``AuditEntry`` from parsed JSON, returning ``None`` if invalid."""
        event_type_raw = raw.get("event_type")
        if not isinstance(event_type_raw, str) or event_type_raw not in VALID_AUDIT_EVENT_TYPES:
            return None
        event_type: AuditEventType = event_type_raw  # type: ignore[assignment]

        entry_id = raw.get("entry_id")
        timestamp = raw.get("timestamp")
        if not isinstance(entry_id, str) or not isinstance(timestamp, str):
            return None

        allowed_raw = raw.get("allowed")
        allowed: bool | None = allowed_raw if isinstance(allowed_raw, bool) else None

        payload_raw = raw.get("payload")
        payload: dict[str, Any] = (
            dict(payload_raw) if isinstance(payload_raw, Mapping) else {}
        )

        return cls(
            entry_id=entry_id,
            timestamp=timestamp,
            run_id=str(raw.get("run_id") or ""),
            event_key=str(raw.get("event_key") or ""),
            provider=str(raw.get("provider") or ""),
            mode=str(raw.get("mode") or ""),
            event_type=event_type,
            tool_name=str(raw.get("tool_name") or ""),
            allowed=allowed,
            reason=str(raw.get("reason") or ""),
            payload=payload,
            analyst_id=str(raw.get("analyst_id") or ""),
            workstation_id=str(raw.get("workstation_id") or ""),
        )


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class AuditLogStore:
    """Thread-safe, secret-redacting audit log store (DB-backed or JSONL)."""

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        storage: StorageManager | None = None,
        full_llm_log_path: Path | str | None = None,
    ) -> None:
        self._has_explicit_path = path is not None
        if path is not None:
            self._path = Path(path).expanduser()
        else:
            self._path = get_workspace_dir() / ".soclens_cache" / "ai_audit.jsonl"
        self._full_llm_path = (
            Path(full_llm_log_path).expanduser()
            if full_llm_log_path is not None
            else self._derive_full_llm_path(self._path)
        )
        self._storage: StorageManager | None = storage
        self._lock = threading.RLock()

    @staticmethod
    def _derive_full_llm_path(audit_path: Path) -> Path:
        if audit_path.parent.name == ".soclens_cache":
            return audit_path.parent.parent / "logs" / "llm_full_audit.jsonl"
        return audit_path.with_name("llm_full_audit.jsonl")

    @property
    def path(self) -> Path:
        return self._path

    @property
    def full_llm_path(self) -> Path:
        return self._full_llm_path

    @property
    def storage(self) -> StorageManager | None:
        return self._storage

    def rebind_storage(self, storage: StorageManager | None) -> None:
        """Thread-safely rebind the backing ``StorageManager``."""
        with self._lock:
            self._storage = storage

    def rebind_path(self, path: Path | str) -> None:
        """Thread-safely rebind this audit store to a new JSONL file path."""
        new_path = Path(path).expanduser()
        with self._lock:
            self._path = new_path
            self._full_llm_path = self._derive_full_llm_path(new_path)
            self._has_explicit_path = True

    def _sanitize_entry(self, entry: AuditEntry) -> AuditEntry:
        entry_id = entry.entry_id.strip() if isinstance(entry.entry_id, str) else ""
        if not entry_id:
            entry_id = uuid.uuid4().hex[:16]

        timestamp = entry.timestamp.strip() if isinstance(entry.timestamp, str) else ""
        if not timestamp:
            timestamp = _utc_now_iso()

        raw_payload = dict(entry.payload) if isinstance(entry.payload, Mapping) else {}
        redacted_payload_obj = redact_sensitive_data(raw_payload)
        redacted_payload: dict[str, Any] = (
            dict(redacted_payload_obj) if isinstance(redacted_payload_obj, Mapping) else {}
        )

        stor = self._storage
        raw_analyst = entry.analyst_id or (stor.config.analyst_id if stor is not None else "")
        raw_ws = entry.workstation_id or (stor.config.workstation_id if stor is not None else "")

        return AuditEntry(
            entry_id=entry_id,
            timestamp=timestamp,
            run_id=str(entry.run_id or ""),
            event_key=str(redact_sensitive_data(entry.event_key or "")),
            provider=str(redact_sensitive_data(entry.provider or "")),
            mode=str(entry.mode or ""),
            event_type=entry.event_type,
            tool_name=str(redact_sensitive_data(entry.tool_name or "")),
            allowed=entry.allowed,
            reason=str(redact_sensitive_data(entry.reason or "")),
            payload=redacted_payload,
            analyst_id=str(redact_sensitive_data(raw_analyst or "")),
            workstation_id=str(redact_sensitive_data(raw_ws or "")),
        )

    def _write_entries_jsonl(self, entries: tuple[AuditEntry, ...] | list[AuditEntry]) -> None:
        if not entries:
            return
        payload = "".join(
            json.dumps(e.to_dict(), ensure_ascii=False, default=str) + "\n" for e in entries
        )
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()

    def append(self, entry: AuditEntry) -> AuditEntry:
        """Redact sensitive values in ``entry`` and persist to storage and/or JSONL."""
        sanitized = self._sanitize_entry(entry)
        stor = self._storage
        if stor is not None:
            sanitized = stor.append_audit_entry(sanitized)
            if not self._has_explicit_path:
                return sanitized

        self._write_entries_jsonl([sanitized])
        return sanitized

    def append_many(self, entries: tuple[AuditEntry, ...] | list[AuditEntry]) -> list[AuditEntry]:
        """Redact sensitive values in ``entries`` and persist in a single batch."""
        if not entries:
            return []
        sanitized_list = [self._sanitize_entry(e) for e in entries]
        stor = self._storage
        if stor is not None:
            batch_fn = getattr(stor, "append_audit_entries", None)
            if callable(batch_fn):
                sanitized_list = list(batch_fn(sanitized_list))
            else:
                sanitized_list = [stor.append_audit_entry(e) for e in sanitized_list]
            if not self._has_explicit_path:
                return sanitized_list

        self._write_entries_jsonl(sanitized_list)
        return sanitized_list

    def count(self, *, limit: int = 500) -> int:
        """Return bounded count of stored audit entries."""
        if limit <= 0:
            return 0
        stor = self._storage
        if stor is not None:
            cnt_fn = getattr(stor, "count_audit_entries", None)
            if callable(cnt_fn):
                return int(cnt_fn(limit=limit))
        return len(self.query(limit=limit))

    def append_full_llm(self, entry: AuditEntry) -> AuditEntry:
        """Redact sensitive values and write an uncapped OCSF LLM audit entry to local disk."""
        entry_id = entry.entry_id.strip() if isinstance(entry.entry_id, str) else ""
        if not entry_id:
            entry_id = uuid.uuid4().hex[:16]

        timestamp = entry.timestamp.strip() if isinstance(entry.timestamp, str) else ""
        if not timestamp:
            timestamp = _utc_now_iso()

        raw_payload = dict(entry.payload) if isinstance(entry.payload, Mapping) else {}
        redacted_payload_obj = redact_sensitive_data(raw_payload)
        redacted_payload: dict[str, Any] = (
            dict(redacted_payload_obj) if isinstance(redacted_payload_obj, Mapping) else {}
        )

        stor = self._storage
        raw_analyst = entry.analyst_id or (stor.config.analyst_id if stor is not None else "")
        raw_ws = entry.workstation_id or (stor.config.workstation_id if stor is not None else "")

        sanitized = AuditEntry(
            entry_id=entry_id,
            timestamp=timestamp,
            run_id=str(entry.run_id or ""),
            event_key=str(redact_sensitive_data(entry.event_key or "")),
            provider=str(redact_sensitive_data(entry.provider or "")),
            mode=str(entry.mode or ""),
            event_type=entry.event_type,
            tool_name=str(redact_sensitive_data(entry.tool_name or "")),
            allowed=entry.allowed,
            reason=str(redact_sensitive_data(entry.reason or "")),
            payload=redacted_payload,
            analyst_id=str(redact_sensitive_data(raw_analyst or "")),
            workstation_id=str(redact_sensitive_data(raw_ws or "")),
        )

        line = json.dumps(sanitized.to_dict(include_ocsf=True), ensure_ascii=False, default=str) + "\n"
        with self._lock:
            self._full_llm_path.parent.mkdir(parents=True, exist_ok=True)
            with self._full_llm_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
        return sanitized

    def query(
        self,
        *,
        event_key: str | None = None,
        run_id: str | None = None,
        event_type: str | None = None,
        event_types: tuple[str, ...] | list[str] | set[str] | frozenset[str] | None = None,
        exclude_event_types: tuple[str, ...] | list[str] | set[str] | frozenset[str] | None = None,
        blocked_only: bool = False,
        limit: int = 500,
    ) -> list[AuditEntry]:
        """Query persisted audit log entries with optional filters."""
        if limit <= 0:
            return []
        stor = self._storage
        if stor is not None:
            return stor.query_audit_entries(
                event_key=event_key,
                run_id=run_id,
                event_type=event_type,
                event_types=event_types,
                exclude_event_types=exclude_event_types,
                blocked_only=blocked_only,
                limit=limit,
            )

        with self._lock:
            if not self._path.is_file():
                return []
            try:
                lines = self._path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError as exc:
                logger.warning("Failed to read AI audit log %s: %s", self._path, exc)
                return []

        ev_include = set(event_types) if event_types is not None else None
        ev_exclude = set(exclude_event_types) if exclude_event_types is not None else None
        matched: list[AuditEntry] = []
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                raw = json.loads(stripped)
            except ValueError:
                logger.warning("Skipping corrupt JSONL line %d in %s.", idx, self._path)
                continue
            if not isinstance(raw, Mapping):
                continue
            entry = AuditEntry.from_dict(raw)
            if entry is None:
                continue
            if event_key is not None and entry.event_key != event_key:
                continue
            if run_id is not None and entry.run_id != run_id:
                continue
            if event_type is not None and entry.event_type != event_type:
                continue
            if ev_include is not None and entry.event_type not in ev_include:
                continue
            if ev_exclude is not None and entry.event_type in ev_exclude:
                continue
            if blocked_only and not (
                entry.event_type == "blocked_action" or entry.allowed is False
            ):
                continue
            matched.append(entry)

        return matched[-limit:]


__all__ = [
    "AuditEntry",
    "AuditEventType",
    "AuditLogStore",
    "UI_AUDIT_EVENT_TYPES",
    "VALID_AUDIT_EVENT_TYPES",
    "redact_sensitive_data",
]
