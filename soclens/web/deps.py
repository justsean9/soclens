"""FastAPI dependency helpers for runtime access, RBAC, and redacted JSON responses."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from fastapi import Request

from soclens.web.fast_json import FastJSONResponse
from soclens.web.security import is_request_admin, is_request_tier2, redact_web_payload
from soclens.web.state import WebRuntimeState


class PermissionDeniedError(Exception):
    """Raised by FastAPI route dependencies when Admin or Tier 2 privileges are required."""


def get_runtime(request: Request) -> WebRuntimeState:
    """Return the active ``WebRuntimeState`` attached to ``app.state``."""
    return request.app.state.runtime  # type: ignore[no-any-return]


def require_admin(request: Request) -> None:
    """FastAPI dependency enforcing Admin mode for privileged routes."""
    if not is_request_admin(request):
        raise PermissionDeniedError("Admin mode is required for this endpoint.")


def require_tier2(request: Request) -> None:
    """FastAPI dependency enforcing Tier 2 mode for destructive/write admin routes."""
    if not is_request_tier2(request):
        raise PermissionDeniedError("Tier 2 authorization is required for this endpoint.")


def redacted_json_response(
    payload: Any,
    *,
    status_code: int = 200,
    headers: Mapping[str, str] | None = None,
) -> FastJSONResponse:
    """Serialize ``payload`` after recursive secret redaction."""
    safe = redact_web_payload(payload)
    body = dict(safe) if isinstance(safe, Mapping) else safe
    return FastJSONResponse(body, status_code=status_code, headers=dict(headers) if headers else None)


__all__ = [
    "PermissionDeniedError",
    "get_runtime",
    "redacted_json_response",
    "require_admin",
    "require_tier2",
]
