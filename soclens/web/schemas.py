"""Pydantic v2 request validation schemas for SOCLens Web API endpoints.

Replaces hand-rolled stdlib ``@dataclass`` validators with ``pydantic.BaseModel``
while preserving ``SchemaValidationError`` and ``.from_payload()`` / ``.from_query()``
compatibility shims with deterministic HTTP 400 error contracts.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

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


def _raise_schema_error(exc: ValidationError) -> None:
    errs = exc.errors()
    if errs:
        err = errs[0]
        loc = err.get("loc") or ()
        field = str(loc[-1]) if loc else ""
        msg = str(err.get("msg") or "Invalid request payload.")
    else:
        field = ""
        msg = "Invalid request payload."
    if msg.startswith("Value error, "):
        msg = msg[len("Value error, ") :]
    raise SchemaValidationError(msg, field=field) from exc


def _coerce_str(val: Any, *, field_name: str, max_len: int, strip: bool) -> str:
    if val is None:
        return ""
    if isinstance(val, (dict, list, tuple, set)):
        raise ValueError(f"Field '{field_name}' must be a string.")
    txt = str(val)
    if strip:
        txt = txt.strip()
    if len(txt) > max_len:
        raise ValueError(f"Field '{field_name}' exceeds maximum length ({max_len}).")
    return txt


class AuthExchangeRequest(BaseModel):
    """Typed schema for ``POST /api/auth/exchange``."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    token: str = ""

    @field_validator("token", mode="before")
    @classmethod
    def _check_token(cls, v: Any) -> str:
        return _coerce_str(v, field_name="token", max_len=512, strip=True)

    @classmethod
    def from_payload(cls, raw: Any) -> AuthExchangeRequest:
        data = _require_mapping(raw)
        try:
            return cls.model_validate(dict(data))
        except ValidationError as exc:
            _raise_schema_error(exc)
        raise AssertionError("unreachable")


class PasswordUnlockRequest(BaseModel):
    """Typed schema for Admin / Tier 2 unlock requests (preserves password whitespace)."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=False)

    password: str

    @field_validator("password", mode="before")
    @classmethod
    def _check_password(cls, v: Any) -> str:
        txt = _coerce_str(v, field_name="password", max_len=1024, strip=False)
        if not txt:
            raise ValueError("Password is required.")
        return txt

    @classmethod
    def from_payload(cls, raw: Any, *, label: str = "Password") -> PasswordUnlockRequest:
        data = _require_mapping(raw)
        try:
            return cls.model_validate(dict(data))
        except ValidationError as exc:
            errs = exc.errors()
            msg = str(errs[0].get("msg") or f"{label} is required.") if errs else f"{label} is required."
            if msg == "Value error, Password is required." or msg == "Field required":
                raise SchemaValidationError(f"{label} is required.", field="password") from exc
            _raise_schema_error(exc)
        raise AssertionError("unreachable")


class UserUnlockRequest(BaseModel):
    """Typed schema for ``POST /api/user/auth/unlock``."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=False)

    analyst_id: str
    password: str

    @field_validator("analyst_id", mode="before")
    @classmethod
    def _check_analyst_id(cls, v: Any) -> str:
        return _coerce_str(v, field_name="analyst_id", max_len=128, strip=True)

    @field_validator("password", mode="before")
    @classmethod
    def _check_password(cls, v: Any) -> str:
        return _coerce_str(v, field_name="password", max_len=1024, strip=False)

    @classmethod
    def from_payload(cls, raw: Any, *, fallback_analyst_id: str = "") -> UserUnlockRequest:
        data = dict(_require_mapping(raw))
        if not data.get("analyst_id") and fallback_analyst_id:
            data["analyst_id"] = fallback_analyst_id
        try:
            obj = cls.model_validate(data)
        except ValidationError as exc:
            _raise_schema_error(exc)
            raise AssertionError("unreachable")
        if not obj.analyst_id or not obj.password:
            raise SchemaValidationError("analyst_id and password are required.", field="analyst_id")
        return obj


class WorkspaceLayoutUpdateRequest(BaseModel):
    """Typed schema for ``POST /api/workspace/layout``."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    mode: Literal["tabbed", "tiling"] = "tabbed"
    state: dict[str, Any] = Field(default_factory=dict)

    @field_validator("mode", mode="before")
    @classmethod
    def _check_mode(cls, v: Any) -> str:
        txt = _coerce_str(v, field_name="mode", max_len=32, strip=True).lower() or "tabbed"
        if txt not in {"tabbed", "tiling"}:
            raise ValueError("Field 'mode' must be 'tabbed' or 'tiling'.")
        return txt

    @field_validator("state", mode="before")
    @classmethod
    def _check_state(cls, v: Any) -> dict[str, Any]:
        if v is None:
            return {}
        if isinstance(v, Mapping):
            return dict(v)
        raise ValueError("Field 'state' must be a JSON object.")

    @classmethod
    def from_payload(cls, raw: Any) -> WorkspaceLayoutUpdateRequest:
        data = _require_mapping(raw)
        try:
            return cls.model_validate(dict(data))
        except ValidationError as exc:
            _raise_schema_error(exc)
        raise AssertionError("unreachable")


class IntegrationActionRequest(BaseModel):
    """Typed schema for ``POST /api/integrations/{connector_id}/action``."""

    model_config = ConfigDict(extra="allow", str_strip_whitespace=True)

    action: str = ""
    native_id: str = ""
    instance_id: str = "primary"
    dry_run: bool = False


class UiPrefsUpdateRequest(BaseModel):
    """Typed schema for ``POST /api/ui-prefs``."""

    model_config = ConfigDict(extra="allow", str_strip_whitespace=False)


class AlertsQueryRequest(BaseModel):
    """Typed query schema for ``GET /api/alerts``."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    source: str = "rf_alerts_24h"
    q: str = ""

    @field_validator("source", mode="before")
    @classmethod
    def _check_source(cls, v: Any) -> str:
        return _coerce_str(v, field_name="source", max_len=64, strip=True) or "rf_alerts_24h"

    @field_validator("q", mode="before")
    @classmethod
    def _check_q(cls, v: Any) -> str:
        return _coerce_str(v, field_name="q", max_len=512, strip=True)

    @classmethod
    def from_query(cls, qp: Mapping[str, Any]) -> AlertsQueryRequest:
        try:
            return cls.model_validate(dict(qp))
        except ValidationError as exc:
            _raise_schema_error(exc)
        raise AssertionError("unreachable")


class LogsQueryRequest(BaseModel):
    """Typed query schema for ``GET /api/logs`` and ``GET /api/logs/forensic``."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    source: str = "all"
    level: str = "ALL"
    q: str = ""
    out_format: Literal["json", "jsonl", "ocsf"] = "json"
    limit: int = 500
    blocked_only: bool = False

    @classmethod
    def from_query(cls, qp: Mapping[str, Any], *, default_limit: int = 500) -> LogsQueryRequest:
        source = _coerce_str(qp.get("source"), field_name="source", max_len=64, strip=True) or "all"
        level = (_coerce_str(qp.get("level"), field_name="level", max_len=32, strip=True) or "ALL").upper()
        q = _coerce_str(qp.get("q"), field_name="q", max_len=512, strip=True).lower()
        out_format = (_coerce_str(qp.get("format"), field_name="format", max_len=16, strip=True) or "json").lower()
        if out_format not in {"json", "jsonl", "ocsf"}:
            raise SchemaValidationError(
                "Query parameter 'format' must be 'json', 'jsonl', or 'ocsf'.",
                field="format",
            )
        raw_lim = qp.get("limit")
        if raw_lim is None or raw_lim == "" or isinstance(raw_lim, bool):
            limit = default_limit
        else:
            try:
                limit = max(1, min(2000, int(raw_lim)))
            except (TypeError, ValueError):
                limit = default_limit
        try:
            blocked_only = parse_strict_bool(qp.get("blocked_only"), field_name="blocked_only", default=False)
        except ValueError:
            blocked_only = False
        try:
            return cls(
                source=source,
                level=level,
                q=q,
                out_format=out_format,  # type: ignore[arg-type]
                limit=limit,
                blocked_only=blocked_only,
            )
        except ValidationError as exc:
            _raise_schema_error(exc)
        raise AssertionError("unreachable")


__all__ = [
    "AlertsQueryRequest",
    "AuthExchangeRequest",
    "IntegrationActionRequest",
    "LogsQueryRequest",
    "PasswordUnlockRequest",
    "SchemaValidationError",
    "UiPrefsUpdateRequest",
    "UserUnlockRequest",
    "WorkspaceLayoutUpdateRequest",
]
