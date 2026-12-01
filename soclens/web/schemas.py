"""Typed request validation schemas for SOCLens Web API endpoints.

Provides strict stdlib ``@dataclass`` validators without introducing heavy
external schema runtime dependencies, catching malformed types, out-of-range
limits, and unexpected shapes with deterministic HTTP 400 error messages.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from soclens.web.security import parse_strict_bool


class SchemaValidationError(ValueError):
    """Raised when an incoming API request payload fails typed schema validation."""

    def __init__(self, message: str, *, field: str = "") -> None:
        super().__init__(message)
        self.field = field


def _require_mapping(raw: Any) -> Mapping[str, Any]:
    if not isinstance(raw, Mapping):
        raise SchemaValidationError("JSON request body must be an object.")
    return raw


def _opt_str(
    data: Mapping[str, Any],
    key: str,
    *,
    default: str = "",
    max_len: int = 4096,
    strip: bool = True,
) -> str:
    val = data.get(key)
    if val is None:
        return default
    if isinstance(val, (dict, list, tuple, set)):
        raise SchemaValidationError(f"Field '{key}' must be a string.", field=key)
    txt = str(val)
    if strip:
        txt = txt.strip()
    if len(txt) > max_len:
        raise SchemaValidationError(
            f"Field '{key}' exceeds maximum length ({max_len}).",
            field=key,
        )
    return txt


def _req_str(
    data: Mapping[str, Any],
    key: str,
    *,
    max_len: int = 4096,
    strip: bool = True,
    label: str | None = None,
) -> str:
    val = _opt_str(data, key, default="", max_len=max_len, strip=strip)
    if not val:
        raise SchemaValidationError(f"{label or key} is required.", field=key)
    return val


def _opt_int(
    data: Mapping[str, Any],
    key: str,
    *,
    default: int,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    raw = data.get(key)
    if raw is None or raw == "":
        return default
    if isinstance(raw, bool):
        raise SchemaValidationError(f"Field '{key}' must be an integer.", field=key)
    try:
        num = int(raw)
    except (TypeError, ValueError) as exc:
        raise SchemaValidationError(f"Field '{key}' must be an integer.", field=key) from exc
    if min_val is not None and num < min_val:
        num = min_val
    if max_val is not None and num > max_val:
        num = max_val
    return num


@dataclass(frozen=True, slots=True)
class AuthExchangeRequest:
    """Typed schema for ``POST /api/auth/exchange``."""

    token: str

    @classmethod
    def from_payload(cls, raw: Any) -> AuthExchangeRequest:
        data = _require_mapping(raw)
        tok = _opt_str(data, "token", max_len=512, strip=True)
        return cls(token=tok)


@dataclass(frozen=True, slots=True)
class PasswordUnlockRequest:
    """Typed schema for Admin / Tier 2 unlock requests."""

    password: str

    @classmethod
    def from_payload(cls, raw: Any, *, label: str = "Password") -> PasswordUnlockRequest:
        data = _require_mapping(raw)
        pw = _req_str(data, "password", max_len=1024, strip=False, label=label)
        return cls(password=pw)


@dataclass(frozen=True, slots=True)
class UserUnlockRequest:
    """Typed schema for ``POST /api/user/auth/unlock``."""

    analyst_id: str
    password: str

    @classmethod
    def from_payload(cls, raw: Any, *, fallback_analyst_id: str = "") -> UserUnlockRequest:
        data = _require_mapping(raw)
        aid = _opt_str(data, "analyst_id", default=fallback_analyst_id, max_len=128, strip=True)
        pw = _opt_str(data, "password", default="", max_len=1024, strip=False)
        if not aid or not pw:
            raise SchemaValidationError("analyst_id and password are required.", field="analyst_id")
        return cls(analyst_id=aid, password=pw)


@dataclass(frozen=True, slots=True)
class WorkspaceLayoutUpdateRequest:
    """Typed schema for ``POST /api/workspace/layout``."""

    mode: str
    state: dict[str, Any]

    @classmethod
    def from_payload(cls, raw: Any) -> WorkspaceLayoutUpdateRequest:
        data = _require_mapping(raw)
        mode = _opt_str(data, "mode", default="tabbed", max_len=32, strip=True).lower() or "tabbed"
        if mode not in {"tabbed", "tiling"}:
            raise SchemaValidationError("Field 'mode' must be 'tabbed' or 'tiling'.", field="mode")
        raw_state = data.get("state")
        if raw_state is None:
            state_dict: dict[str, Any] = {}
        elif isinstance(raw_state, Mapping):
            state_dict = dict(raw_state)
        else:
            raise SchemaValidationError("Field 'state' must be a JSON object.", field="state")
        return cls(mode=mode, state=state_dict)


@dataclass(frozen=True, slots=True)
class AlertsQueryRequest:
    """Typed query schema for ``GET /api/alerts``."""

    source: str
    q: str

    @classmethod
    def from_query(cls, qp: Mapping[str, Any]) -> AlertsQueryRequest:
        source = _opt_str(qp, "source", default="rf_alerts_24h", max_len=64, strip=True) or "rf_alerts_24h"
        q = _opt_str(qp, "q", default="", max_len=512, strip=True)
        return cls(source=source, q=q)


@dataclass(frozen=True, slots=True)
class LogsQueryRequest:
    """Typed query schema for ``GET /api/logs`` and ``GET /api/logs/forensic``."""

    source: str
    level: str
    q: str
    out_format: str
    limit: int
    blocked_only: bool

    @classmethod
    def from_query(cls, qp: Mapping[str, Any], *, default_limit: int = 500) -> LogsQueryRequest:
        source = _opt_str(qp, "source", default="all", max_len=64, strip=True) or "all"
        level = (_opt_str(qp, "level", default="ALL", max_len=32, strip=True) or "ALL").upper()
        q = _opt_str(qp, "q", default="", max_len=512, strip=True).lower()
        out_format = (_opt_str(qp, "format", default="json", max_len=16, strip=True) or "json").lower()
        if out_format not in {"json", "jsonl", "ocsf"}:
            raise SchemaValidationError(
                "Query parameter 'format' must be 'json', 'jsonl', or 'ocsf'.",
                field="format",
            )
        try:
            limit = _opt_int(qp, "limit", default=default_limit, min_val=1, max_val=2000)
        except SchemaValidationError:
            limit = default_limit
        try:
            blocked_only = parse_strict_bool(qp.get("blocked_only"), field_name="blocked_only", default=False)
        except ValueError:
            blocked_only = False
        return cls(
            source=source,
            level=level,
            q=q,
            out_format=out_format,
            limit=limit,
            blocked_only=blocked_only,
        )


__all__ = [
    "AlertsQueryRequest",
    "AuthExchangeRequest",
    "LogsQueryRequest",
    "PasswordUnlockRequest",
    "SchemaValidationError",
    "UserUnlockRequest",
    "WorkspaceLayoutUpdateRequest",
]
