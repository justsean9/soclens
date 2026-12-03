"""Shared Microsoft Copilot constants, scope mappings, JWT helpers, and HTTP error formatting."""

from __future__ import annotations

import logging
import re
import sys
import time
from typing import Any
from urllib.parse import urlparse

import jwt
import requests

from soclens.core_config.config import (
    DEFAULT_M365_COPILOT_GRAPH_URL,
    LocalLLMConfig,
    build_copilot_d2e_url,
)

logger = logging.getLogger("soclens.copilot_runtime")

_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})
_USER_AGENT = "SOCLens/3.0"
_JWT_EXTRACT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
MICROSOFT_AUTH_REQUIRED_TAG = "[MICROSOFT_AUTH_REQUIRED]"
_RESERVED_OIDC_SCOPES: frozenset[str] = frozenset({"openid", "profile", "offline_access"})

MICROSOFT_REQUIRED_SCOPES_BY_PROVIDER: dict[str, tuple[str, ...]] = {
    "m365_copilot": (
        "Sites.Read.All",
        "Mail.Read",
        "People.Read.All",
        "OnlineMeetingTranscript.Read.All",
        "Chat.Read",
        "ChannelMessage.Read.All",
        "ExternalItem.Read.All",
        "User.Read",
    ),
    "security_copilot": (
        "SecurityCopilotWorkspaces.ReadWrite.All",
        "User.Read",
    ),
    "copilot_studio": ("CopilotStudio.Copilots.Invoke",),
    "copilot_directline": ("CopilotStudio.Copilots.Invoke",),
}


def _inspect_jwt_claims(token: str) -> dict[str, Any]:
    raw = (token or "").strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    if raw.count(".") != 2:
        return {}
    try:
        claims = jwt.decode(
            raw,
            options={"verify_signature": False, "verify_aud": False, "verify_exp": False},
        )
    except Exception:
        return {}
    return claims if isinstance(claims, dict) else {}


def inspect_jwt_expiry(token: str) -> dict[str, Any]:
    """Decode a JWT payload (without signature verification) to inspect expiry and claims.

    Returns ``{"is_jwt": bool, "expired": bool, "expires_at": float | None, "upn": str | None}``.
    Never raises on opaque or non-JWT tokens.
    """
    claims = _inspect_jwt_claims(token)
    if not claims:
        return {"is_jwt": False, "expired": False, "expires_at": None, "upn": None}
    exp = claims.get("exp")
    expires_at: float | None = None
    expired = False
    if isinstance(exp, (int, float)):
        expires_at = float(exp)
        expired = time.time() >= (expires_at - 15.0)
    upn = claims.get("upn") or claims.get("preferred_username") or claims.get("unique_name")
    return {
        "is_jwt": True,
        "expired": expired,
        "expires_at": expires_at,
        "upn": str(upn) if upn else None,
    }


def _extract_http_error(response: requests.Response) -> str:
    try:
        payload = response.json()
    except ValueError:
        text = (response.text or "").strip()
        return text[:400] if text else f"HTTP {response.status_code}"
    if isinstance(payload, dict):
        err = payload.get("error")
        if isinstance(err, dict):
            code = err.get("code")
            msg = err.get("message") or err.get("detail")
            if code and msg:
                return f"{code}: {msg}"
            if msg:
                return str(msg)
        elif isinstance(err, str) and err.strip():
            return err.strip()
        msg = payload.get("message") or payload.get("detail")
        if msg:
            return str(msg)
    return f"HTTP {response.status_code}"


def _graph_resource_from_url(graph_base_url: str) -> str:
    parsed = urlparse(graph_base_url)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return "https://graph.microsoft.com"


def _powerplatform_resource_from_url(d2e_url: str) -> str:
    host = (urlparse(d2e_url).netloc or "").lower()
    if host.endswith(".api.powerplatform.microsoft.us"):
        return "https://api.powerplatform.microsoft.us"
    if host.endswith(".api.high.powerplatform.microsoft.us"):
        return "https://api.high.powerplatform.microsoft.us"
    if host.endswith(".api.appsplatform.us"):
        return "https://api.appsplatform.us"
    if host.endswith(".api.powerplatform.partner.microsoftonline.cn"):
        return "https://api.powerplatform.partner.microsoftonline.cn"
    return "https://api.powerplatform.com"


def default_resource_for_provider(provider: str, cfg: LocalLLMConfig | None = None) -> str:
    """Resolve the default Microsoft Entra ID resource/audience URL for ``provider``."""
    prov = (provider or "copilot_studio").strip().lower()
    if prov in ("m365_copilot", "security_copilot"):
        graph_url = (
            getattr(cfg, "ms_graph_base_url", None)
            or (getattr(cfg, "base_url", None) if prov == "m365_copilot" else None)
            or DEFAULT_M365_COPILOT_GRAPH_URL
        )
        return _graph_resource_from_url(graph_url)

    d2e_url = (
        getattr(cfg, "copilot_d2e_url", None)
        or getattr(cfg, "base_url", None)
        or (
            build_copilot_d2e_url(
                getattr(cfg, "ms_environment_id", "") or "",
                getattr(cfg, "ms_agent_schema", "") or "",
                authority_host=getattr(cfg, "ms_authority_host", None),
            )
            if getattr(cfg, "ms_environment_id", None)
            else ""
        )
    )
    if d2e_url and ("powerplatform" in d2e_url.lower() or "appsplatform" in d2e_url.lower()):
        return _powerplatform_resource_from_url(d2e_url)
    auth_host = str(getattr(cfg, "ms_authority_host", "") or "").lower()
    if "microsoftonline.us" in auth_host:
        return "https://api.powerplatform.microsoft.us"
    if "chinacloudapi.cn" in auth_host or "partner.microsoftonline.cn" in auth_host:
        return "https://api.powerplatform.partner.microsoftonline.cn"
    return "https://api.powerplatform.com"


def default_scope_for_resource(
    resource: str,
    *,
    auth_mode: str = "entra_interactive",
    provider: str | None = None,
) -> str:
    """Return the default Microsoft Entra ID scope string for ``resource``."""
    res = (resource or "https://graph.microsoft.com").strip().rstrip("/")
    mode = (auth_mode or "").strip().lower()
    prov = (provider or "").strip().lower()
    if mode == "entra_client_credentials":
        if res.startswith("api://") and res.count("/") > 2:
            base_res = "api://" + res[6:].split("/", 1)[0]
            return f"{base_res}/.default"
        return f"{res}/.default"
    if prov == "m365_copilot":
        return " ".join(f"{res}/{perm}" for perm in MICROSOFT_REQUIRED_SCOPES_BY_PROVIDER["m365_copilot"])
    if prov == "security_copilot":
        return " ".join(
            f"{res}/{perm}" for perm in MICROSOFT_REQUIRED_SCOPES_BY_PROVIDER["security_copilot"]
        )
    if "powerplatform" in res.lower() or "appsplatform" in res.lower() or prov in (
        "copilot_studio",
        "copilot_directline",
    ):
        if res.startswith("api://") and res.count("/") > 2:
            return res
        return f"{res}/CopilotStudio.Copilots.Invoke"
    if res.startswith("api://") and res.count("/") > 2:
        return res
    return f"{res}/.default"


def default_oauth_scope_for_resource(
    resource: str,
    *,
    auth_mode: str = "entra_interactive",
    provider: str | None = None,
) -> str:
    """Return the default Microsoft Entra ID OAuth 2.0 scope string for ``resource``."""
    return default_scope_for_resource(resource, auth_mode=auth_mode, provider=provider)


def _normalize_msal_scopes(scope_str: str) -> list[str]:
    """Split a space/comma-separated scope string and strip MSAL-reserved OIDC scopes."""
    parts = [p.strip() for p in re.split(r"[\s,]+", scope_str or "") if p.strip()]
    out: list[str] = []
    seen: set[str] = set()
    for p in parts:
        if p.lower() in _RESERVED_OIDC_SCOPES:
            continue
        key = p.lower()
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def _short_graph_scopes(scopes: list[str], resource: str) -> list[str]:
    """Strip ``https://graph.microsoft.com/`` prefix for MSAL cache fallback matching."""
    prefix = resource.rstrip("/") + "/"
    short: list[str] = []
    for s in scopes:
        if s.lower().startswith(prefix.lower()):
            rem = s[len(prefix) :]
            if rem and rem != ".default":
                short.append(rem)
                continue
        short.append(s)
    return short


def _resolve_copilot_attr(name: str, default: Any) -> Any:
    """Resolve monkeypatchable attributes from ``soclens.copilot_runtime`` when loaded."""
    facade = sys.modules.get("soclens.copilot_runtime")
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default
