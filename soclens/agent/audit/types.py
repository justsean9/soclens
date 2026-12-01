"""Audit event constants, secret key patterns, and sensitivity predicates."""

from __future__ import annotations

import logging
import re
from functools import lru_cache
from typing import Literal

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
