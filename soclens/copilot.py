"""Microsoft Copilot (M365 Chat, Copilot Studio Direct/D2E, Direct Line, Security Copilot) transports.

All transports operate synchronously over ``requests.Session`` / ``ConfiguredSession``
with zero extra runtime dependencies so air-gapped ``wheelhouse/`` builds remain small
and reliable. Authentication supports both zero-App-Reg token paths and full Microsoft
Entra ID OAuth 2.0 flows:

- ``m365_copilot``: Microsoft Graph ``/beta/copilot/conversations``.
- ``copilot_studio``: Copilot Studio Direct-to-Engine (D2E) POST + SSE (supports ``Authenticate with Microsoft``).
- ``copilot_directline``: Copilot Studio Direct Line v3 with optional Entra ID OAuthCard SSO.
- ``security_copilot``: Microsoft Graph ``/beta/security/securityCopilot/workspaces``.
"""

from __future__ import annotations

import base64
import hashlib
import html as html_lib
import json
import logging
import re
import secrets
import subprocess
import threading
import time
import webbrowser
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlsplit, urlunsplit

import requests

from soclens.config import (
    DEFAULT_COPILOT_DIRECTLINE_URL,
    DEFAULT_M365_COPILOT_GRAPH_URL,
    DEFAULT_MS_AUTHORITY_HOST,
    ConfiguredSession,
    LocalLLMConfig,
    build_copilot_d2e_url,
    get_clean_subprocess_env,
    is_copilot_d2e_url,
)

__all__ = [
    "CopilotDirectLineTransport",
    "CopilotStudioD2ETransport",
    "CopilotTokenResolver",
    "M365CopilotTransport",
    "MicrosoftAuthManager",
    "SecurityCopilotTransport",
    "build_copilot_d2e_url",
    "clear_microsoft_auth_cache",
    "default_oauth_scope_for_resource",
    "extract_activity_text",
    "extract_m365_reply_text",
    "extract_oauth_card",
    "get_microsoft_auth_manager",
    "inspect_jwt_expiry",
    "is_copilot_d2e_url",
]

logger = logging.getLogger("soclens.copilot")

_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})
_USER_AGENT = "SOCLens/3.0"
_JWT_EXTRACT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
MICROSOFT_AUTH_REQUIRED_TAG = "[MICROSOFT_AUTH_REQUIRED]"


def _inspect_jwt_claims(token: str) -> dict[str, Any]:
    raw = (token or "").strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    parts = raw.split(".")
    if len(parts) != 3:
        return {}
    payload_b64 = parts[1]
    pad = "=" * (-len(payload_b64) % 4)
    try:
        decoded = base64.urlsafe_b64decode(payload_b64 + pad)
        claims = json.loads(decoded.decode("utf-8", errors="replace"))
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


def default_oauth_scope_for_resource(
    resource: str,
    *,
    auth_mode: str = "entra_interactive",
) -> str:
    """Return the default Microsoft Entra ID OAuth 2.0 scope string for ``resource``."""
    res = (resource or "https://graph.microsoft.com").strip().rstrip("/")
    mode = (auth_mode or "").strip().lower()
    if mode == "entra_client_credentials":
        if res.startswith("api://") and res.count("/") > 2:
            base_res = "api://" + res[6:].split("/", 1)[0]
            return f"{base_res}/.default"
        return f"{res}/.default"
    if "powerplatform" in res.lower() or "appsplatform" in res.lower():
        return f"{res}/CopilotStudio.Copilots.Invoke offline_access openid profile"
    if res.startswith("api://") and res.count("/") > 2:
        return f"{res} offline_access openid profile"
    return f"{res}/.default offline_access openid profile"


def extract_oauth_card(activity: Mapping[str, Any]) -> dict[str, Any] | None:
    """Extract normalized Bot Framework OAuthCard fields from an activity, if present."""
    attachments = activity.get("attachments")
    if not isinstance(attachments, list):
        return None
    for att in attachments:
        if not isinstance(att, Mapping):
            continue
        ctype = str(att.get("contentType") or "").strip().lower()
        if ctype != "application/vnd.microsoft.card.oauth":
            continue
        content = att.get("content")
        if not isinstance(content, Mapping):
            continue
        raw_ex = content.get("tokenExchangeResource")
        ex_map = raw_ex if isinstance(raw_ex, Mapping) else {}
        raw_post = content.get("tokenPostResource")
        post_map = raw_post if isinstance(raw_post, Mapping) else {}
        signin_url = ""
        buttons = content.get("buttons")
        if isinstance(buttons, list):
            for btn in buttons:
                if not isinstance(btn, Mapping):
                    continue
                btype = str(btn.get("type") or "").strip().lower()
                bval = str(btn.get("value") or "").strip()
                if bval and btype in ("signin", "openurl", ""):
                    signin_url = bval
                    break
        return {
            "connection_name": str(content.get("connectionName") or "").strip(),
            "text": str(content.get("text") or "").strip(),
            "token_exchange_id": str(ex_map.get("id") or "").strip(),
            "token_exchange_uri": str(ex_map.get("uri") or "").strip(),
            "token_exchange_provider_id": str(ex_map.get("providerId") or "").strip(),
            "sas_url": str(post_map.get("sasUrl") or "").strip(),
            "signin_url": signin_url,
        }
    return None


def _extract_adaptive_card_text(card: Mapping[str, Any]) -> list[str]:
    """Recursively collect readable text from an Adaptive Card body."""
    lines: list[str] = []

    def _walk(node: Any) -> None:
        if isinstance(node, Mapping):
            text = node.get("text")
            if isinstance(text, str) and text.strip():
                lines.append(text.strip())
            title = node.get("title")
            if isinstance(title, str) and title.strip() and node.get("type") != "Action.OpenUrl":
                lines.append(title.strip())
            facts = node.get("facts")
            if isinstance(facts, list):
                for fact in facts:
                    if isinstance(fact, Mapping):
                        ft = str(fact.get("title") or "").strip()
                        fv = str(fact.get("value") or "").strip()
                        if ft and fv:
                            lines.append(f"- **{ft}**: {fv}")
                        elif fv:
                            lines.append(f"- {fv}")
            for key in ("body", "items", "columns"):
                children = node.get(key)
                if isinstance(children, list):
                    for child in children:
                        _walk(child)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(card)
    return lines


def extract_activity_text(activity: Mapping[str, Any]) -> str:
    """Render a Bot Framework / Copilot Studio activity (text + Adaptive Cards + citations)."""
    parts: list[str] = []
    text = activity.get("text")
    if isinstance(text, str) and text.strip():
        parts.append(text.strip())

    attachments = activity.get("attachments")
    if isinstance(attachments, list):
        for att in attachments:
            if not isinstance(att, Mapping):
                continue
            ctype = str(att.get("contentType") or "").lower()
            if ctype == "application/vnd.microsoft.card.oauth":
                continue
            content = att.get("content")
            if ("adaptive" in ctype or (isinstance(content, Mapping) and str(content.get("type") or "").lower() == "adaptivecard")) and isinstance(content, Mapping):
                card_lines = _extract_adaptive_card_text(content)
                if card_lines:
                    parts.append("\n".join(card_lines))
            elif isinstance(content, Mapping):
                for key in ("title", "subtitle", "text"):
                    val = content.get(key)
                    if isinstance(val, str) and val.strip():
                        parts.append(val.strip())

    entities = activity.get("entities")
    citations: list[str] = []
    if isinstance(entities, list):
        for ent in entities:
            if not isinstance(ent, Mapping):
                continue
            url = ent.get("url") or ent.get("@id")
            name = ent.get("name") or ent.get("title")
            if isinstance(url, str) and url.startswith(("http://", "https://")):
                label = str(name).strip() if name else url
                citations.append(f"- [{label}]({url})")
    if citations:
        parts.append("\nSources:\n" + "\n".join(dict.fromkeys(citations)))

    return "\n\n".join(p for p in parts if p).strip()


def extract_m365_reply_text(payload: Mapping[str, Any]) -> str:
    """Extract assistant response text and citations from an M365 Copilot Chat API response."""
    # Direct message response or conversation object with messages[]
    text_candidates: list[str] = []
    citations: list[str] = []

    def _collect_attributions(obj: Mapping[str, Any]) -> None:
        attrs = obj.get("attributions")
        if isinstance(attrs, list):
            for attr in attrs:
                if not isinstance(attr, Mapping):
                    continue
                url = attr.get("seeMoreWebUrl") or attr.get("url")
                title = (
                    (attr.get("providerDisplayName") or "")
                    if not attr.get("title")
                    else attr.get("title")
                )
                if isinstance(url, str) and url.startswith(("http://", "https://")):
                    label = str(title).strip() or url
                    citations.append(f"- [{label}]({url})")

    messages = payload.get("messages")
    if isinstance(messages, list) and messages:
        # Grab the latest non-user / response message
        for msg in reversed(messages):
            if not isinstance(msg, Mapping):
                continue
            odata_type = str(msg.get("@odata.type") or "").lower()
            author = str(msg.get("author") or msg.get("role") or "").lower()
            if "requestmessage" in odata_type or author == "user":
                continue
            msg_text = msg.get("text") or msg.get("content")
            if isinstance(msg_text, str) and msg_text.strip():
                text_candidates.append(msg_text.strip())
                _collect_attributions(msg)
                break
    else:
        for key in ("text", "content"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                text_candidates.append(val.strip())
                break
        if not text_candidates and isinstance(payload.get("message"), Mapping):
            inner = payload["message"]
            val = inner.get("text") or inner.get("content")
            if isinstance(val, str) and val.strip():
                text_candidates.append(val.strip())
            _collect_attributions(inner)
        _collect_attributions(payload)

    body = "\n\n".join(text_candidates).strip()
    if citations:
        deduped = "\n".join(dict.fromkeys(citations))
        body = f"{body}\n\nSources:\n{deduped}".strip()
    return body


@dataclass
class _CachedMicrosoftToken:
    access_token: str
    expires_at: float
    auth_mode: str
    resource: str
    scope: str
    refresh_token: str | None = None
    upn: str | None = None
    display_name: str | None = None
    tenant_id: str | None = None
    acquired_at: float = 0.0


@dataclass
class _PendingDeviceCodeFlow:
    flow_id: str
    cache_key: tuple[str, ...]
    authority_host: str
    tenant_id: str
    client_id: str
    client_secret: str | None
    resource: str
    scope: str
    device_code: str
    user_code: str
    verification_uri: str
    verification_uri_complete: str | None
    interval: float
    expires_at: float
    verify_ssl: bool | str = True
    message: str = ""


@dataclass
class _PendingInteractiveFlow:
    flow_id: str
    cache_key: tuple[str, ...]
    authority_host: str
    tenant_id: str
    client_id: str
    client_secret: str | None
    resource: str
    scope: str
    redirect_uri: str
    code_verifier: str
    state: str
    expires_at: float
    status: str = "pending"
    error: str | None = None
    done_event: threading.Event | None = None
    server: HTTPServer | None = None


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def _secret_fingerprint(secret: str | None) -> str:
    cleaned = (secret or "").strip()
    if not cleaned:
        return ""
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:16]


class MicrosoftAuthManager:
    """Thread-safe in-memory Microsoft Entra ID OAuth 2.0 token manager.

    Supports Authorization Code + PKCE (interactive browser), Device Code Flow,
    Client Credentials (S2S), refresh-token renewal, and safe status inspection
    with zero plaintext token persistence on disk.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._tokens: dict[tuple[str, ...], _CachedMicrosoftToken] = {}
        self._device_flows: dict[str, _PendingDeviceCodeFlow] = {}
        self._interactive_flows: dict[str, _PendingInteractiveFlow] = {}

    @staticmethod
    def build_cache_key(
        *,
        authority_host: str,
        tenant_id: str,
        client_id: str,
        client_secret: str | None,
        resource: str,
        scope: str,
        auth_mode: str,
        user_scope: str = "",
    ) -> tuple[str, ...]:
        eff_tenant = (tenant_id or "organizations").strip().lower() or "organizations"
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/").lower()
        return (
            eff_host,
            eff_tenant,
            (client_id or "").strip(),
            _secret_fingerprint(client_secret),
            (resource or "").strip().rstrip("/").lower(),
            (scope or "").strip(),
            (auth_mode or "").strip().lower(),
            (user_scope or "").strip().lower(),
        )

    @staticmethod
    def _post_oauth_form(
        url: str,
        form: dict[str, str],
        *,
        session: requests.Session | None = None,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
    ) -> tuple[int, dict[str, Any]]:
        owns_session = session is None
        sess = session if session is not None else ConfiguredSession()
        try:
            resp = sess.request(
                method="POST",
                url=url,
                data=form,
                headers={
                    "Accept": "application/json",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "User-Agent": _USER_AGENT,
                },
                timeout=timeout,
                verify=verify_ssl,
            )
            try:
                payload = resp.json()
            except ValueError:
                payload = {"error": "invalid_json", "error_description": (resp.text or "")[:300]}
            finally:
                status = int(resp.status_code)
                resp.close()
            if not isinstance(payload, dict):
                payload = {"error": "unexpected_response", "error_description": str(payload)[:300]}
            return status, payload
        finally:
            if owns_session:
                sess.close()

    @staticmethod
    def _oauth_error_message(payload: Mapping[str, Any], status: int, *, action: str) -> str:
        err_code = str(payload.get("error") or "").strip()
        desc = str(payload.get("error_description") or payload.get("message") or "").strip()
        first_line = desc.splitlines()[0] if desc else ""
        if err_code and first_line:
            return f"Microsoft Entra ID {action} failed ({err_code}, HTTP {status}): {first_line[:350]}"
        if first_line:
            return f"Microsoft Entra ID {action} failed (HTTP {status}): {first_line[:350]}"
        return f"Microsoft Entra ID {action} failed (HTTP {status})."

    def _store_token_locked(
        self,
        key: tuple[str, ...],
        payload: Mapping[str, Any],
        *,
        auth_mode: str,
        resource: str,
        scope: str,
        fallback_refresh: str | None = None,
        fallback_tenant: str | None = None,
    ) -> _CachedMicrosoftToken:
        raw_tok = str(payload.get("access_token") or "").strip()
        if not raw_tok:
            raise RuntimeError("Microsoft Entra ID token response did not contain an access_token.")
        now = time.time()
        expires_in_raw = payload.get("expires_in")
        expires_at = now + 3600.0
        if isinstance(expires_in_raw, (int, float, str)):
            try:
                expires_at = now + max(30.0, float(expires_in_raw))
            except ValueError:
                pass
        claims = _inspect_jwt_claims(raw_tok)
        if isinstance(claims.get("exp"), (int, float)):
            expires_at = float(claims["exp"])
        upn = claims.get("upn") or claims.get("preferred_username") or claims.get("unique_name")
        display_name = claims.get("name")
        tid = claims.get("tid") or fallback_tenant
        raw_rt = str(payload.get("refresh_token") or "").strip() or fallback_refresh
        entry = _CachedMicrosoftToken(
            access_token=raw_tok,
            expires_at=expires_at,
            auth_mode=auth_mode,
            resource=resource,
            scope=str(payload.get("scope") or scope or ""),
            refresh_token=raw_rt,
            upn=str(upn) if upn else None,
            display_name=str(display_name) if display_name else None,
            tenant_id=str(tid) if tid else None,
            acquired_at=now,
        )
        self._tokens[key] = entry
        return entry

    def _find_matching_entry_locked(
        self,
        key: tuple[str, ...],
        *,
        authority_host: str,
        tenant_id: str,
        client_id: str,
        resource: str,
        user_scope: str,
    ) -> tuple[tuple[str, ...], _CachedMicrosoftToken] | None:
        if key in self._tokens:
            return key, self._tokens[key]
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/").lower()
        eff_tenant = (tenant_id or "organizations").strip().lower() or "organizations"
        eff_client = (client_id or "").strip()
        eff_res = (resource or "").strip().rstrip("/").lower()
        eff_user = (user_scope or "").strip().lower()
        for k, entry in self._tokens.items():
            if len(k) < 8:
                continue
            if k[0] == eff_host and k[1] == eff_tenant and k[2] == eff_client and k[7] == eff_user:
                if k[4] == eff_res or (entry.refresh_token and eff_client):
                    return k, entry
        return None

    def get_token(
        self,
        *,
        auth_mode: str,
        authority_host: str,
        tenant_id: str,
        client_id: str,
        client_secret: str | None,
        resource: str,
        scope: str,
        user_scope: str = "",
        session: requests.Session | None = None,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
        error_cls: Callable[[str], Exception] = RuntimeError,
    ) -> str:
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/")
        eff_tenant = (tenant_id or "organizations").strip() or "organizations"
        eff_client = (client_id or "").strip()
        eff_scope = (scope or default_oauth_scope_for_resource(resource, auth_mode=auth_mode)).strip()
        if not eff_client:
            raise error_cls(
                f"Microsoft Auth Mode '{auth_mode}' requires MS Entra ID App (Client) ID "
                "(SOCLENS_MS_COPILOT_CLIENT_ID). Configure Client ID & Tenant ID in Settings -> AI & LLM."
            )
        if auth_mode == "entra_client_credentials" and not (client_secret or "").strip():
            raise error_cls(
                "MS Entra ID Client Secret (SOCLENS_MS_COPILOT_CLIENT_SECRET) is required for "
                "'entra_client_credentials'. Use 'entra_interactive' or 'entra_device_code' for "
                "public-client user sign-in without a secret."
            )

        key = self.build_cache_key(
            authority_host=eff_host,
            tenant_id=eff_tenant,
            client_id=eff_client,
            client_secret=client_secret,
            resource=resource,
            scope=eff_scope,
            auth_mode=auth_mode,
            user_scope=user_scope,
        )

        with self._lock:
            now = time.time()
            matched = self._find_matching_entry_locked(
                key,
                authority_host=eff_host,
                tenant_id=eff_tenant,
                client_id=eff_client,
                resource=resource,
                user_scope=user_scope,
            )
            if matched is not None:
                matched_key, entry = matched
                if matched_key == key and now < (entry.expires_at - 60.0):
                    return entry.access_token
                if entry.refresh_token:
                    refreshed = self._refresh_token_locked(
                        target_key=key,
                        refresh_token=entry.refresh_token,
                        authority_host=eff_host,
                        tenant_id=eff_tenant,
                        client_id=eff_client,
                        client_secret=client_secret,
                        resource=resource,
                        scope=eff_scope,
                        auth_mode=auth_mode,
                        session=session,
                        verify_ssl=verify_ssl,
                        timeout=timeout,
                    )
                    if refreshed is not None:
                        return refreshed.access_token

            if auth_mode == "entra_client_credentials":
                token_url = f"{eff_host}/{eff_tenant}/oauth2/v2.0/token"
                form = {
                    "grant_type": "client_credentials",
                    "client_id": eff_client,
                    "client_secret": (client_secret or "").strip(),
                    "scope": eff_scope,
                }
                try:
                    status, payload = self._post_oauth_form(
                        token_url,
                        form,
                        session=session,
                        verify_ssl=verify_ssl,
                        timeout=timeout,
                    )
                except requests.RequestException as exc:
                    raise error_cls(f"Failed contacting Microsoft Entra ID at {token_url}: {exc}") from exc
                if status >= 400 or "access_token" not in payload:
                    raise error_cls(self._oauth_error_message(payload, status, action="client_credentials"))
                stored = self._store_token_locked(
                    key,
                    payload,
                    auth_mode=auth_mode,
                    resource=resource,
                    scope=eff_scope,
                    fallback_tenant=eff_tenant,
                )
                return stored.access_token

        raise error_cls(
            f"{MICROSOFT_AUTH_REQUIRED_TAG} Microsoft sign-in required ({auth_mode}) for {resource}. "
            "Click 'Sign in with Microsoft' in Settings -> AI & LLM (or chat auth banner), or run "
            "`soclens llm auth login`."
        )

    def _refresh_token_locked(
        self,
        *,
        target_key: tuple[str, ...],
        refresh_token: str,
        authority_host: str,
        tenant_id: str,
        client_id: str,
        client_secret: str | None,
        resource: str,
        scope: str,
        auth_mode: str,
        session: requests.Session | None,
        verify_ssl: bool | str,
        timeout: float,
    ) -> _CachedMicrosoftToken | None:
        token_url = f"{authority_host.rstrip('/')}/{tenant_id}/oauth2/v2.0/token"
        form: dict[str, str] = {
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": refresh_token,
            "scope": scope,
        }
        if client_secret and client_secret.strip():
            form["client_secret"] = client_secret.strip()
        try:
            status, payload = self._post_oauth_form(
                token_url,
                form,
                session=session,
                verify_ssl=verify_ssl,
                timeout=timeout,
            )
        except requests.RequestException:
            return None
        if status >= 400 or "access_token" not in payload:
            return None
        return self._store_token_locked(
            target_key,
            payload,
            auth_mode=auth_mode,
            resource=resource,
            scope=scope,
            fallback_refresh=refresh_token,
            fallback_tenant=tenant_id,
        )

    def start_device_code_flow(
        self,
        *,
        authority_host: str,
        tenant_id: str,
        client_id: str,
        client_secret: str | None,
        resource: str,
        scope: str,
        user_scope: str = "",
        session: requests.Session | None = None,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/")
        eff_tenant = (tenant_id or "organizations").strip() or "organizations"
        eff_client = (client_id or "").strip()
        if not eff_client:
            raise RuntimeError("MS Entra ID App (Client) ID is required for Device Code sign-in.")
        eff_scope = (scope or default_oauth_scope_for_resource(resource, auth_mode="entra_device_code")).strip()
        dc_url = f"{eff_host}/{eff_tenant}/oauth2/v2.0/devicecode"
        status, payload = self._post_oauth_form(
            dc_url,
            {"client_id": eff_client, "scope": eff_scope},
            session=session,
            verify_ssl=verify_ssl,
            timeout=timeout,
        )
        if status >= 400 or not payload.get("device_code") or not payload.get("user_code"):
            raise RuntimeError(self._oauth_error_message(payload, status, action="device_code"))

        now = time.time()
        expires_in = float(payload.get("expires_in") or 900)
        interval = max(1.0, float(payload.get("interval") or 5))
        flow_id = secrets.token_urlsafe(16)
        key = self.build_cache_key(
            authority_host=eff_host,
            tenant_id=eff_tenant,
            client_id=eff_client,
            client_secret=client_secret,
            resource=resource,
            scope=eff_scope,
            auth_mode="entra_device_code",
            user_scope=user_scope,
        )
        flow = _PendingDeviceCodeFlow(
            flow_id=flow_id,
            cache_key=key,
            authority_host=eff_host,
            tenant_id=eff_tenant,
            client_id=eff_client,
            client_secret=client_secret,
            resource=resource.rstrip("/"),
            scope=eff_scope,
            device_code=str(payload["device_code"]),
            user_code=str(payload["user_code"]),
            verification_uri=str(payload.get("verification_uri") or "https://microsoft.com/devicelogin"),
            verification_uri_complete=(
                str(payload["verification_uri_complete"])
                if payload.get("verification_uri_complete")
                else None
            ),
            interval=interval,
            expires_at=now + expires_in,
            verify_ssl=verify_ssl,
            message=str(payload.get("message") or ""),
        )
        with self._lock:
            self._device_flows[flow_id] = flow
        return {
            "flow_id": flow_id,
            "user_code": flow.user_code,
            "verification_uri": flow.verification_uri,
            "verification_uri_complete": flow.verification_uri_complete,
            "interval": flow.interval,
            "expires_in": int(expires_in),
            "message": flow.message,
        }

    def poll_device_code_flow(
        self,
        flow_id: str,
        *,
        session: requests.Session | None = None,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        with self._lock:
            flow = self._device_flows.get(flow_id)
        if flow is None:
            return {"status": "not_found", "error": "Device code login session expired or not found."}
        if time.time() >= flow.expires_at:
            with self._lock:
                self._device_flows.pop(flow_id, None)
            return {"status": "expired", "error": "Device code expired before sign-in completed."}

        token_url = f"{flow.authority_host}/{flow.tenant_id}/oauth2/v2.0/token"
        form: dict[str, str] = {
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": flow.client_id,
            "device_code": flow.device_code,
        }
        if flow.client_secret and flow.client_secret.strip():
            form["client_secret"] = flow.client_secret.strip()
        status, payload = self._post_oauth_form(
            token_url,
            form,
            session=session,
            verify_ssl=flow.verify_ssl,
            timeout=timeout,
        )
        if status == 200 and payload.get("access_token"):
            with self._lock:
                entry = self._store_token_locked(
                    flow.cache_key,
                    payload,
                    auth_mode="entra_device_code",
                    resource=flow.resource,
                    scope=flow.scope,
                    fallback_tenant=flow.tenant_id,
                )
                self._device_flows.pop(flow_id, None)
            return {
                "status": "authenticated",
                "upn": entry.upn,
                "display_name": entry.display_name,
                "tenant_id": entry.tenant_id,
                "expires_at": entry.expires_at,
                "resource": entry.resource,
                "scope": entry.scope,
            }
        err_code = str(payload.get("error") or "").strip().lower()
        if err_code == "authorization_pending":
            return {"status": "pending", "interval": flow.interval}
        if err_code == "slow_down":
            with self._lock:
                if flow_id in self._device_flows:
                    self._device_flows[flow_id].interval = min(15.0, flow.interval + 5.0)
                    next_int = self._device_flows[flow_id].interval
                else:
                    next_int = flow.interval + 5.0
            return {"status": "pending", "interval": next_int}
        with self._lock:
            self._device_flows.pop(flow_id, None)
        return {
            "status": "error",
            "error": self._oauth_error_message(payload, status, action="device_code_token"),
        }

    def start_interactive_pkce_flow(
        self,
        *,
        authority_host: str,
        tenant_id: str,
        client_id: str,
        client_secret: str | None,
        resource: str,
        scope: str,
        user_scope: str = "",
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
        open_browser: bool = False,
        wait: bool = False,
        wait_timeout: float = 300.0,
        redirect_uri_override: str | None = None,
    ) -> dict[str, Any]:
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/")
        eff_tenant = (tenant_id or "organizations").strip() or "organizations"
        eff_client = (client_id or "").strip()
        if not eff_client:
            raise RuntimeError("MS Entra ID App (Client) ID is required for Interactive Browser PKCE sign-in.")
        eff_scope = (scope or default_oauth_scope_for_resource(resource, auth_mode="entra_interactive")).strip()

        verifier, challenge = _pkce_pair()
        state = secrets.token_urlsafe(24)
        flow_id = secrets.token_urlsafe(16)
        done_event = threading.Event()
        cache_key = self.build_cache_key(
            authority_host=eff_host,
            tenant_id=eff_tenant,
            client_id=eff_client,
            client_secret=client_secret,
            resource=resource,
            scope=eff_scope,
            auth_mode="entra_interactive",
            user_scope=user_scope,
        )

        manager_ref = self
        server: HTTPServer | None = None
        if redirect_uri_override:
            redirect_uri = redirect_uri_override
        else:
            class _PKCECallbackHandler(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                    return

                def do_GET(self) -> None:  # noqa: N802
                    parsed = urlparse(self.path)
                    if parsed.path not in ("/callback", "/"):
                        self.send_response(404)
                        self.end_headers()
                        return
                    qs = parse_qs(parsed.query)
                    cb_state = (qs.get("state") or [""])[0]
                    cb_code = (qs.get("code") or [""])[0]
                    cb_err = (qs.get("error") or [""])[0]
                    cb_desc = (qs.get("error_description") or [""])[0]

                    ok_html = False
                    status_msg = ""
                    if not cb_state or not secrets.compare_digest(cb_state, state):
                        status_msg = "State mismatch in Microsoft OAuth callback."
                        manager_ref._finish_interactive_flow(flow_id, error=status_msg)
                    elif cb_err:
                        status_msg = f"Microsoft sign-in failed ({cb_err}): {cb_desc[:260]}"
                        manager_ref._finish_interactive_flow(flow_id, error=status_msg)
                    elif not cb_code:
                        status_msg = "Authorization code missing from Microsoft OAuth callback."
                        manager_ref._finish_interactive_flow(flow_id, error=status_msg)
                    else:
                        try:
                            entry = manager_ref.complete_interactive_pkce_code(
                                flow_id=flow_id,
                                code=cb_code,
                                verify_ssl=verify_ssl,
                                timeout=timeout,
                            )
                            ok_html = True
                            who = entry.upn or entry.display_name or "Microsoft account"
                            status_msg = f"Signed in as {who}. You may close this window and return to SOCLens."
                        except Exception as exc:
                            status_msg = str(exc)

                    safe_msg = html_lib.escape(status_msg)
                    title = "SOCLens Microsoft Auth Complete" if ok_html else "SOCLens Microsoft Auth Error"
                    auto_close = "<script>if(window.opener){setTimeout(function(){window.close();},900);}</script>" if ok_html else ""
                    body_bytes = (
                        f"<!doctype html><html><head><meta charset='utf-8'><title>{title}</title>"
                        "<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;"
                        "display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;}"
                        ".card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:24px;"
                        "max-width:480px;line-height:1.5;}</style></head><body>"
                        f"<div class='card'><h3>{title}</h3><p>{safe_msg}</p></div>{auto_close}</body></html>"
                    ).encode()
                    self.send_response(200 if ok_html else 400)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body_bytes)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(body_bytes)

            server = HTTPServer(("127.0.0.1", 0), _PKCECallbackHandler)
            server.timeout = 1.0
            port = int(server.server_address[1])
            redirect_uri = f"http://localhost:{port}/callback"

        flow = _PendingInteractiveFlow(
            flow_id=flow_id,
            cache_key=cache_key,
            authority_host=eff_host,
            tenant_id=eff_tenant,
            client_id=eff_client,
            client_secret=client_secret,
            resource=resource.rstrip("/"),
            scope=eff_scope,
            redirect_uri=redirect_uri,
            code_verifier=verifier,
            state=state,
            expires_at=time.time() + max(30.0, float(wait_timeout)),
            done_event=done_event,
            server=server,
        )
        with self._lock:
            self._interactive_flows[flow_id] = flow

        if server is not None:
            def _serve_once() -> None:
                try:
                    deadline = flow.expires_at
                    while not done_event.is_set() and time.time() < deadline:
                        server.handle_request()
                    if not done_event.is_set():
                        manager_ref._finish_interactive_flow(
                            flow_id,
                            error="Timed out waiting for Microsoft browser sign-in.",
                        )
                except Exception as exc:
                    if not done_event.is_set():
                        manager_ref._finish_interactive_flow(flow_id, error=str(exc))
                finally:
                    try:
                        server.server_close()
                    except Exception:
                        pass

            t = threading.Thread(
                target=_serve_once,
                name=f"soclens-ms-pkce-{flow_id[:8]}",
                daemon=True,
            )
            t.start()

        auth_params = {
            "client_id": eff_client,
            "response_type": "code",
            "redirect_uri": redirect_uri,
            "response_mode": "query",
            "scope": eff_scope,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
        auth_url = f"{eff_host}/{eff_tenant}/oauth2/v2.0/authorize?{urlencode(auth_params)}"

        if open_browser:
            try:
                webbrowser.open(auth_url)
            except Exception:
                pass

        if wait:
            done_event.wait(timeout=max(5.0, float(wait_timeout)))
            with self._lock:
                final_flow = self._interactive_flows.get(flow_id)
                err = final_flow.error if final_flow else None
                entry = self._tokens.get(cache_key)
                self._interactive_flows.pop(flow_id, None)
            if err:
                raise RuntimeError(err)
            if entry is None:
                raise RuntimeError("Timed out waiting for Microsoft Interactive PKCE sign-in.")
            return {
                "flow_id": flow_id,
                "status": "authenticated",
                "upn": entry.upn,
                "display_name": entry.display_name,
                "tenant_id": entry.tenant_id,
                "expires_at": entry.expires_at,
                "resource": entry.resource,
                "scope": entry.scope,
            }

        return {
            "flow_id": flow_id,
            "status": "pending",
            "auth_url": auth_url,
            "redirect_uri": redirect_uri,
            "expires_in": int(wait_timeout),
        }

    def _finish_interactive_flow(self, flow_id: str, *, error: str | None = None) -> None:
        with self._lock:
            flow = self._interactive_flows.get(flow_id)
            if flow is None:
                return
            flow.status = "error" if error else "authenticated"
            flow.error = error
            if flow.done_event is not None:
                flow.done_event.set()

    def complete_interactive_pkce_code(
        self,
        *,
        flow_id: str,
        code: str,
        session: requests.Session | None = None,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
    ) -> _CachedMicrosoftToken:
        with self._lock:
            flow = self._interactive_flows.get(flow_id)
        if flow is None:
            raise RuntimeError("Microsoft interactive sign-in session not found or expired.")
        token_url = f"{flow.authority_host}/{flow.tenant_id}/oauth2/v2.0/token"
        form: dict[str, str] = {
            "grant_type": "authorization_code",
            "client_id": flow.client_id,
            "code": code,
            "redirect_uri": flow.redirect_uri,
            "code_verifier": flow.code_verifier,
            "scope": flow.scope,
        }
        if flow.client_secret and flow.client_secret.strip():
            form["client_secret"] = flow.client_secret.strip()
        status, payload = self._post_oauth_form(
            token_url,
            form,
            session=session,
            verify_ssl=verify_ssl,
            timeout=timeout,
        )
        if status >= 400 or "access_token" not in payload:
            msg = self._oauth_error_message(payload, status, action="authorization_code")
            self._finish_interactive_flow(flow_id, error=msg)
            raise RuntimeError(msg)
        with self._lock:
            entry = self._store_token_locked(
                flow.cache_key,
                payload,
                auth_mode="entra_interactive",
                resource=flow.resource,
                scope=flow.scope,
                fallback_tenant=flow.tenant_id,
            )
            flow.status = "authenticated"
            flow.error = None
            if flow.done_event is not None:
                flow.done_event.set()
        return entry

    def poll_interactive_pkce_flow(self, flow_id: str) -> dict[str, Any]:
        """Return current status of an interactive PKCE flow without blocking."""
        with self._lock:
            now = time.time()
            flow = self._interactive_flows.get(flow_id)
            if flow is None:
                return {
                    "status": "not_found",
                    "error": "Interactive sign-in session expired or not found.",
                }
            if flow.status == "pending" and now >= flow.expires_at:
                self._interactive_flows.pop(flow_id, None)
                if flow.server is not None:
                    try:
                        flow.server.server_close()
                    except Exception:
                        pass
                return {
                    "status": "expired",
                    "error": "Interactive sign-in timed out before completion.",
                }
            res: dict[str, Any] = {
                "flow_id": flow_id,
                "status": flow.status,
                "error": flow.error,
                "expires_in": max(0, int(flow.expires_at - now)),
            }
            if flow.status == "authenticated":
                entry = self._tokens.get(flow.cache_key)
                if entry is not None:
                    res.update(
                        {
                            "upn": entry.upn,
                            "display_name": entry.display_name,
                            "tenant_id": entry.tenant_id,
                            "expires_at": entry.expires_at,
                            "expires_in_seconds": max(0, int(entry.expires_at - now)),
                            "resource": entry.resource,
                            "scope": entry.scope,
                        }
                    )
            return res

    def get_status(
        self,
        *,
        authority_host: str = DEFAULT_MS_AUTHORITY_HOST,
        tenant_id: str = "",
        client_id: str = "",
        client_secret: str | None = None,
        resource: str = "https://api.powerplatform.com",
        scope: str = "",
        auth_mode: str = "token",
        user_scope: str = "",
    ) -> dict[str, Any]:
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/")
        eff_tenant = (tenant_id or "organizations").strip() or "organizations"
        eff_client = (client_id or "").strip()
        eff_scope = (scope or default_oauth_scope_for_resource(resource, auth_mode=auth_mode)).strip()
        key = self.build_cache_key(
            authority_host=eff_host,
            tenant_id=eff_tenant,
            client_id=eff_client,
            client_secret=client_secret,
            resource=resource,
            scope=eff_scope,
            auth_mode=auth_mode,
            user_scope=user_scope,
        )
        with self._lock:
            now = time.time()
            matched = self._find_matching_entry_locked(
                key,
                authority_host=eff_host,
                tenant_id=eff_tenant,
                client_id=eff_client,
                resource=resource,
                user_scope=user_scope,
            )
            if matched is None and not eff_client:
                # Fallback to most recent user-scoped token if client_id wasn't echoed
                for k, ent in reversed(list(self._tokens.items())):
                    if len(k) >= 8 and k[7] == (user_scope or "").strip().lower():
                        matched = (k, ent)
                        break

            pending_interactive = [
                {
                    "flow_id": f.flow_id,
                    "status": f.status,
                    "error": f.error,
                    "expires_in": max(0, int(f.expires_at - now)),
                }
                for f in self._interactive_flows.values()
                if f.cache_key[7] == (user_scope or "").strip().lower()
                and f.expires_at > now
            ]

            if matched is None:
                return {
                    "signed_in": False,
                    "auth_mode": auth_mode,
                    "resource": resource,
                    "upn": None,
                    "display_name": None,
                    "tenant_id": eff_tenant if eff_tenant != "organizations" else None,
                    "expires_at": None,
                    "expires_in_seconds": 0,
                    "has_refresh_token": False,
                    "pending_interactive": pending_interactive[-1] if pending_interactive else None,
                }
            _, entry = matched
            rem = max(0, int(entry.expires_at - now))
            valid_or_refreshable = rem > 60 or bool(entry.refresh_token)
            return {
                "signed_in": valid_or_refreshable,
                "auth_mode": entry.auth_mode,
                "resource": entry.resource,
                "scope": entry.scope,
                "upn": entry.upn,
                "display_name": entry.display_name,
                "tenant_id": entry.tenant_id,
                "expires_at": entry.expires_at,
                "expires_in_seconds": rem,
                "has_refresh_token": bool(entry.refresh_token),
                "pending_interactive": pending_interactive[-1] if pending_interactive else None,
            }

    def clear_cache(self, *, user_scope: str | None = None) -> int:
        with self._lock:
            if user_scope is None:
                cnt = len(self._tokens)
                self._tokens.clear()
                self._device_flows.clear()
                for flow in self._interactive_flows.values():
                    if flow.done_event is not None:
                        flow.done_event.set()
                    if flow.server is not None:
                        try:
                            flow.server.server_close()
                        except Exception:
                            pass
                self._interactive_flows.clear()
                return cnt
            norm_user = user_scope.strip().lower()
            drop_keys = [k for k in self._tokens if len(k) >= 8 and k[7] == norm_user]
            for k in drop_keys:
                self._tokens.pop(k, None)
            for fid in [fid for fid, f in self._device_flows.items() if f.cache_key[7] == norm_user]:
                self._device_flows.pop(fid, None)
            for fid in [fid for fid, f in self._interactive_flows.items() if f.cache_key[7] == norm_user]:
                fl = self._interactive_flows.pop(fid, None)
                if fl and fl.done_event is not None:
                    fl.done_event.set()
                if fl and fl.server is not None:
                    try:
                        fl.server.server_close()
                    except Exception:
                        pass
            return len(drop_keys)


_MS_AUTH_MANAGER = MicrosoftAuthManager()


def get_microsoft_auth_manager() -> MicrosoftAuthManager:
    """Return the process-wide thread-safe ``MicrosoftAuthManager`` singleton."""
    return _MS_AUTH_MANAGER


def clear_microsoft_auth_cache(*, user_scope: str | None = None) -> int:
    """Clear cached in-memory Microsoft Entra ID OAuth tokens."""
    return _MS_AUTH_MANAGER.clear_cache(user_scope=user_scope)


class CopilotTokenResolver:
    """Resolves Microsoft Bearer tokens via static token, Azure/Power Platform CLI, or Entra ID OAuth 2.0."""

    def __init__(
        self,
        *,
        auth_mode: str = "token",
        bearer_token: str | None = None,
        resource: str = "https://graph.microsoft.com",
        tenant_id: str = "",
        client_id: str = "",
        client_secret: str | None = None,
        oauth_scope: str | None = None,
        authority_host: str = DEFAULT_MS_AUTHORITY_HOST,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
        session: requests.Session | None = None,
        user_scope: str = "",
        auth_manager: MicrosoftAuthManager | None = None,
    ) -> None:
        self.auth_mode = (auth_mode or "token").strip().lower()
        self._static_token = self._clean_token(bearer_token)
        self.resource = resource.rstrip("/")
        self.tenant_id = (tenant_id or "").strip()
        self.client_id = (client_id or "").strip()
        self.client_secret = (client_secret or "").strip() or None
        self.oauth_scope = (oauth_scope or "").strip() or None
        self.authority_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/")
        self.verify_ssl = verify_ssl
        self.timeout = float(timeout)
        self.session = session
        self.user_scope = (user_scope or "").strip()
        self._auth_manager = auth_manager or _MS_AUTH_MANAGER
        self._cached_token: str | None = None
        self._cached_expires_at: float = 0.0
        self._lock = threading.Lock()

    @classmethod
    def from_config(
        cls,
        config: LocalLLMConfig,
        *,
        resource: str,
        bearer_token: str | None = None,
        session: requests.Session | None = None,
        user_scope: str = "",
        auth_manager: MicrosoftAuthManager | None = None,
    ) -> CopilotTokenResolver:
        eff_token = bearer_token if bearer_token is not None else (config.ms_bearer_token or config.api_key)
        return cls(
            auth_mode=config.ms_auth_mode,
            bearer_token=eff_token,
            resource=resource,
            tenant_id=config.ms_tenant_id,
            client_id=config.ms_client_id,
            client_secret=config.ms_client_secret,
            oauth_scope=config.ms_oauth_scope,
            authority_host=config.ms_authority_host,
            verify_ssl=config.verify_ssl,
            timeout=config.timeout,
            session=session,
            user_scope=user_scope,
            auth_manager=auth_manager,
        )

    def is_auth_configured(self) -> bool:
        """Return True if an auth method beyond an empty static token is configured."""
        return self.auth_mode != "token" or bool(self._static_token)

    def can_supply_microsoft_token(self) -> bool:
        """Return True if this resolver can produce a Microsoft Entra ID / Graph / Power Platform token."""
        if self.auth_mode in ("az_cli", "pac_cli", "entra_interactive", "entra_device_code", "entra_client_credentials"):
            return True
        return bool(self._static_token)

    @staticmethod
    def _clean_token(raw: str | None) -> str | None:
        if not raw:
            return None
        cleaned = raw.strip()
        if cleaned.lower().startswith("bearer "):
            cleaned = cleaned[7:].strip()
        return cleaned or None

    def resolved_scope(self, scope_override: str | None = None) -> str:
        if scope_override and scope_override.strip():
            raw = scope_override.strip()
            if self.auth_mode in ("entra_interactive", "entra_device_code") and "offline_access" not in raw:
                return f"{raw} offline_access openid profile"
            if self.auth_mode == "entra_client_credentials" and not raw.endswith("/.default"):
                if raw.startswith(("http://", "https://", "api://")):
                    base = raw if raw.count("/") <= 2 else raw.rsplit("/", 1)[0]
                    return f"{base.rstrip('/')}/.default"
            return raw
        if self.oauth_scope:
            raw_cfg = self.oauth_scope
            if self.auth_mode in ("entra_interactive", "entra_device_code") and "offline_access" not in raw_cfg:
                return f"{raw_cfg} offline_access openid profile"
            return raw_cfg
        return default_oauth_scope_for_resource(self.resource, auth_mode=self.auth_mode)

    def get_token(
        self,
        *,
        error_cls: Callable[[str], Exception] = RuntimeError,
        scope_override: str | None = None,
        resource_override: str | None = None,
    ) -> str:
        """Return a valid Bearer token or raise ``error_cls`` with actionable guidance."""
        target_resource = (resource_override or self.resource).rstrip("/")
        if self.auth_mode == "az_cli":
            return self._get_az_cli_token(
                error_cls=error_cls,
                resource_override=target_resource,
                scope_override=scope_override,
            )
        if self.auth_mode == "pac_cli":
            return self._get_pac_cli_token(error_cls=error_cls)
        if self.auth_mode in ("entra_interactive", "entra_device_code", "entra_client_credentials"):
            return self._auth_manager.get_token(
                auth_mode=self.auth_mode,
                authority_host=self.authority_host,
                tenant_id=self.tenant_id,
                client_id=self.client_id,
                client_secret=self.client_secret,
                resource=target_resource,
                scope=self.resolved_scope(scope_override),
                user_scope=self.user_scope,
                session=self.session,
                verify_ssl=self.verify_ssl,
                timeout=self.timeout,
                error_cls=error_cls,
            )

        if not self._static_token:
            raise error_cls(
                f"No Microsoft Bearer token configured for {target_resource}. Configure Microsoft Auth Mode "
                "('entra_interactive', 'entra_device_code', 'entra_client_credentials', 'az_cli', or 'pac_cli') "
                "or paste a Bearer token in Settings. See docs/MICROSOFT_COPILOT_GUIDE.md."
            )
        info = inspect_jwt_expiry(self._static_token)
        if info["expired"] and info["expires_at"] is not None:
            mins = max(1, int((time.time() - info["expires_at"]) // 60))
            raise error_cls(
                f"Microsoft Bearer token expired ~{mins}m ago. Refresh it or switch MS Copilot Auth Mode "
                "to 'entra_interactive', 'entra_device_code', 'entra_client_credentials', or 'az_cli'."
            )
        return self._static_token

    def get_signed_in_upn(self) -> str | None:
        if self.auth_mode in ("entra_interactive", "entra_device_code", "entra_client_credentials"):
            st = self._auth_manager.get_status(
                authority_host=self.authority_host,
                tenant_id=self.tenant_id,
                client_id=self.client_id,
                client_secret=self.client_secret,
                resource=self.resource,
                scope=self.resolved_scope(),
                auth_mode=self.auth_mode,
                user_scope=self.user_scope,
            )
            return str(st["upn"]) if st.get("upn") else None
        if self._static_token:
            return inspect_jwt_expiry(self._static_token).get("upn")
        if self._cached_token:
            return inspect_jwt_expiry(self._cached_token).get("upn")
        return None

    def _get_az_cli_token(
        self,
        *,
        error_cls: Callable[[str], Exception] = RuntimeError,
        resource_override: str | None = None,
        scope_override: str | None = None,
    ) -> str:
        target_resource = (resource_override or self.resource).rstrip("/")
        use_scope = bool(scope_override and " " not in scope_override.strip() and scope_override.strip() != target_resource)
        cache_tag = scope_override.strip() if use_scope and scope_override else target_resource
        with self._lock:
            now = time.time()
            if (
                self._cached_token
                and now < (self._cached_expires_at - 60.0)
                and getattr(self, "_cached_tag", target_resource) == cache_tag
            ):
                return self._cached_token

            if use_scope and scope_override:
                cmd = [
                    "az",
                    "account",
                    "get-access-token",
                    "--scope",
                    scope_override.strip(),
                    "--output",
                    "json",
                ]
            else:
                cmd = [
                    "az",
                    "account",
                    "get-access-token",
                    "--resource",
                    target_resource,
                    "--output",
                    "json",
                ]
            try:
                proc = subprocess.run(
                    cmd,
                    env=get_clean_subprocess_env(),
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
            except FileNotFoundError as exc:
                raise error_cls(
                    "Azure CLI ('az') was not found on PATH. Install Azure CLI and run "
                    "`az login`, or switch MS Copilot Auth Mode to 'entra_interactive', 'entra_device_code', or 'token'."
                ) from exc
            except subprocess.TimeoutExpired as exc:
                raise error_cls("Timed out invoking `az account get-access-token`.") from exc

            if proc.returncode != 0:
                stderr = (proc.stderr or proc.stdout or "").strip()
                extra = ""
                if "AADSTS65002" in stderr or "InsufficientDelegatedPermissions" in stderr:
                    extra = (
                        " (Azure CLI lacks CopilotStudio.Copilots.Invoke pre-authorization in this tenant — "
                        "switch MS Copilot Auth Mode to 'entra_interactive', 'entra_device_code', or 'pac_cli'.)"
                    )
                raise error_cls(
                    f"`az account get-access-token` failed (exit {proc.returncode}): "
                    f"{stderr[:300] or 'Run `az login` first.'}{extra}"
                )

            try:
                data = json.loads(proc.stdout)
            except ValueError as exc:
                raise error_cls(f"Invalid JSON from `az account get-access-token`: {exc}") from exc

            token = self._clean_token(data.get("accessToken") if isinstance(data, dict) else None)
            if not token:
                raise error_cls("`az account get-access-token` did not return an accessToken.")

            expires_at = now + 3000.0
            if isinstance(data, dict):
                if isinstance(data.get("expires_on"), (int, float)):
                    expires_at = float(data["expires_on"])
                else:
                    jwt_info = inspect_jwt_expiry(token)
                    if jwt_info["expires_at"] is not None:
                        expires_at = float(jwt_info["expires_at"])

            self._cached_token = token
            self._cached_expires_at = expires_at
            self._cached_tag = cache_tag
            return token

    def _get_pac_cli_token(self, *, error_cls: Callable[[str], Exception] = RuntimeError) -> str:
        with self._lock:
            now = time.time()
            if self._cached_token and now < (self._cached_expires_at - 60.0):
                return self._cached_token

            try:
                proc = subprocess.run(
                    ["pac", "auth", "token"],
                    env=get_clean_subprocess_env(),
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
            except FileNotFoundError as exc:
                raise error_cls(
                    "Power Platform CLI ('pac') was not found on PATH. Install `pac`, run `pac auth create`, "
                    "or switch MS Copilot Auth Mode to 'entra_interactive' / 'entra_device_code'."
                ) from exc
            except subprocess.TimeoutExpired as exc:
                raise error_cls("Timed out invoking `pac auth token`.") from exc

            combined_out = f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()
            if proc.returncode != 0:
                raise error_cls(
                    f"`pac auth token` failed (exit {proc.returncode}): "
                    f"{combined_out[:300] or 'Run `pac auth create` first.'}"
                )

            match = _JWT_EXTRACT_RE.search(proc.stdout or "") or _JWT_EXTRACT_RE.search(combined_out)
            token = self._clean_token(match.group(0) if match else None)
            if not token:
                raise error_cls(
                    "`pac auth token` did not output a valid JWT access token. Run `pac auth create` first."
                )

            jwt_info = inspect_jwt_expiry(token)
            expires_at = (
                float(jwt_info["expires_at"])
                if jwt_info["expires_at"] is not None
                else (now + 3000.0)
            )
            self._cached_token = token
            self._cached_expires_at = expires_at
            return token


class _BaseCopilotTransport:
    """Shared HTTP request, retry, and cancellation helpers for Copilot transports."""

    provider_name: str = "m365_copilot"

    def __init__(
        self,
        config: LocalLLMConfig,
        session: requests.Session,
        *,
        stop_event: threading.Event,
        max_retries: int = 2,
        backoff_base: float = 0.5,
        error_factory: Callable[..., Exception],
        connection_error_factory: Callable[..., Exception],
    ) -> None:
        self.config = config
        self.session = session
        self._stop_event = stop_event
        self.max_retries = max(0, int(max_retries))
        self.backoff_base = max(0.0, float(backoff_base))
        self._make_error = error_factory
        self._make_conn_error = connection_error_factory
        self.conversation_id: str | None = None

    def _acquire_token_for_oauth_card(
        self,
        token_resolver: CopilotTokenResolver,
        card: Mapping[str, Any],
        endpoint: str,
    ) -> str:
        conn_name = str(card.get("connection_name") or "default").strip() or "default"
        ex_uri = str(card.get("token_exchange_uri") or "").strip()
        signin_url = str(card.get("signin_url") or "").strip()
        if not token_resolver.can_supply_microsoft_token():
            url_hint = f" Sign-in URL: {signin_url}" if signin_url else ""
            raise self._make_error(
                f"{MICROSOFT_AUTH_REQUIRED_TAG} Copilot Studio requested Microsoft user authentication "
                f"(OAuth connection '{conn_name}'). Configure MS Copilot Auth Mode "
                "('entra_interactive', 'entra_device_code', 'entra_client_credentials', 'az_cli', or 'pac_cli') "
                "in Settings -> AI & LLM, or switch provider to 'copilot_studio' (Direct-to-Engine)."
                f"{url_hint}",
                provider=self.provider_name,
                endpoint=endpoint,
            )
        scope_override = (self.config.ms_oauth_scope or "").strip() or ex_uri or None
        return token_resolver.get_token(
            scope_override=scope_override,
            error_cls=lambda msg: self._make_error(
                msg, provider=self.provider_name, endpoint=endpoint
            ),
        )

    def _post_oauth_sas_token(self, sas_url: str, ms_token: str) -> None:
        resp = self._request(
            "POST",
            sas_url,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": _USER_AGENT,
            },
            json_payload={"token": ms_token},
        )
        resp.close()

    @staticmethod
    def _is_integrated_auth_channel_error(text: str) -> bool:
        low = (text or "").lower()
        return (
            "integrated authentication is not supported" in low
            or "integratedauthenticationnotsupported" in low
        )

    def _integrated_auth_error(self, detail: str, endpoint: str) -> Exception:
        return self._make_error(
            f"Copilot Studio reported: {detail.strip()} — "
            "Bot Framework Direct Line does not support 'Authenticate with Microsoft' directly. "
            "Either switch SOCLens provider to 'copilot_studio' (Direct-to-Engine, which natively "
            "supports 'Authenticate with Microsoft') OR set Copilot Studio Security -> Authentication "
            "to 'Authenticate manually' (Microsoft Entra ID v2 with SSO).",
            provider=self.provider_name,
            endpoint=endpoint,
        )

    def reset_conversation(self) -> None:
        self.conversation_id = None

    def _check_cancelled(self, endpoint: str) -> None:
        if self._stop_event.is_set():
            raise self._make_error(
                f"{self.provider_name} request cancelled.",
                provider=self.provider_name,
                endpoint=endpoint,
            )

    def _wait_or_cancel(self, seconds: float, endpoint: str) -> None:
        if seconds <= 0:
            self._check_cancelled(endpoint)
            return
        if self._stop_event.wait(seconds):
            raise self._make_error(
                f"{self.provider_name} request cancelled.",
                provider=self.provider_name,
                endpoint=endpoint,
            )

    def _request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        json_payload: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
        stream: bool = False,
        timeout: float | None = None,
    ) -> requests.Response:
        eff_timeout = self.config.timeout if timeout is None else timeout
        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            self._check_cancelled(url)
            try:
                response = self.session.request(
                    method=method,
                    url=url,
                    headers=headers,
                    json=json_payload,
                    params=params,
                    timeout=eff_timeout,
                    verify=self.config.verify_ssl,
                    stream=stream,
                )
            except (requests.ConnectionError, requests.Timeout) as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    self._wait_or_cancel(self.backoff_base * (2**attempt), url)
                    continue
                raise self._make_conn_error(
                    f"Failed to connect to {self.provider_name} at {url}: {exc}",
                    provider=self.provider_name,
                    endpoint=url,
                ) from exc
            except requests.RequestException as exc:
                raise self._make_error(
                    f"{self.provider_name} HTTP error ({url}): {exc}",
                    provider=self.provider_name,
                    endpoint=url,
                ) from exc

            if response.status_code in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                response.close()
                self._wait_or_cancel(self.backoff_base * (2**attempt), url)
                continue

            if response.status_code >= 400:
                detail = _extract_http_error(response)
                status = response.status_code
                response.close()
                hint = ""
                if status == 401:
                    hint = " (Token expired or invalid — refresh your Copilot token.)"
                elif status == 403:
                    hint = (
                        " (Access denied — check your M365 Copilot license / Graph consent "
                        "or Security Copilot RBAC role.)"
                    )
                raise self._make_error(
                    f"{self.provider_name} HTTP {status}: {detail}{hint}",
                    status_code=status,
                    provider=self.provider_name,
                    endpoint=url,
                )
            return response

        raise self._make_conn_error(
            f"Failed to connect to {self.provider_name} at {url}: {last_exc}",
            provider=self.provider_name,
            endpoint=url,
        )


class M365CopilotTransport(_BaseCopilotTransport):
    """Enterprise Microsoft 365 Copilot Chat API transport (Microsoft Graph Beta)."""

    provider_name = "m365_copilot"

    def __init__(
        self,
        config: LocalLLMConfig,
        session: requests.Session,
        *,
        stop_event: threading.Event,
        max_retries: int = 2,
        backoff_base: float = 0.5,
        error_factory: Callable[..., Exception],
        connection_error_factory: Callable[..., Exception],
        token_resolver: CopilotTokenResolver | None = None,
    ) -> None:
        super().__init__(
            config,
            session,
            stop_event=stop_event,
            max_retries=max_retries,
            backoff_base=backoff_base,
            error_factory=error_factory,
            connection_error_factory=connection_error_factory,
        )
        base = (config.base_url or config.ms_graph_base_url or DEFAULT_M365_COPILOT_GRAPH_URL).rstrip("/")
        self.graph_base_url = base
        token = config.ms_bearer_token or config.api_key
        self.token_resolver = token_resolver or CopilotTokenResolver.from_config(
            config,
            resource=_graph_resource_from_url(base),
            bearer_token=token,
            session=session,
        )

    def _headers(self, *, accept: str = "application/json") -> dict[str, str]:
        token = self.token_resolver.get_token(
            error_cls=lambda msg: self._make_error(
                msg, provider=self.provider_name, endpoint=self.graph_base_url
            )
        )
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": accept,
            "User-Agent": _USER_AGENT,
        }

    def check_connection(self) -> dict[str, Any]:
        """Validate Graph token and probe ``/me`` (gracefully handles minimal token scopes)."""
        try:
            headers = self._headers()
            url = f"{self.graph_base_url}/me"
            resp = self._request("GET", url, headers=headers, timeout=min(20.0, self.config.timeout))
            try:
                data = resp.json()
            except ValueError:
                data = {}
            finally:
                resp.close()
            upn = ""
            if isinstance(data, dict):
                upn = str(data.get("userPrincipalName") or data.get("displayName") or "")
            label = f"M365 Copilot ({upn})" if upn else "M365 Copilot Chat"
            return {
                "ok": True,
                "provider": self.provider_name,
                "base_url": self.graph_base_url,
                "models": [label],
                "error": None,
            }
        except Exception as exc:
            return {
                "ok": False,
                "provider": self.provider_name,
                "base_url": self.graph_base_url,
                "models": [],
                "error": str(exc),
            }

    def start_conversation(self) -> str:
        url = f"{self.graph_base_url}/copilot/conversations"
        resp = self._request("POST", url, headers=self._headers(), json_payload={})
        try:
            data = resp.json()
        except ValueError as exc:
            raise self._make_error(
                f"Invalid JSON starting M365 Copilot conversation: {exc}",
                status_code=resp.status_code,
                provider=self.provider_name,
                endpoint=url,
            ) from exc
        finally:
            resp.close()
        conv_id = str(data.get("id") or "").strip() if isinstance(data, dict) else ""
        if not conv_id:
            raise self._make_error(
                "M365 Copilot API did not return a conversation id.",
                provider=self.provider_name,
                endpoint=url,
            )
        self.conversation_id = conv_id
        return conv_id

    def send_turn(
        self,
        text: str,
        *,
        conversation_id: str | None = None,
        stream_callback: Callable[[str], None] | None = None,
        model_label: str = "M365 Copilot Chat",
    ) -> dict[str, Any]:
        conv_id = (conversation_id or self.conversation_id or "").strip()
        if not conv_id:
            conv_id = self.start_conversation()
        else:
            self.conversation_id = conv_id

        tz_name = time.tzname[0] if time.tzname else "UTC"
        payload: dict[str, Any] = {
            "message": {"text": text},
            "locationHint": {"timeZone": tz_name},
            "contextualResources": {
                "webContext": {"isWebEnabled": bool(self.config.ms_web_grounding)}
            },
        }

        if stream_callback is not None:
            url = f"{self.graph_base_url}/copilot/conversations/{conv_id}/chatOverStream"
            resp = self._request(
                "POST",
                url,
                headers=self._headers(accept="text/event-stream"),
                json_payload=payload,
                stream=True,
            )
            try:
                return self._consume_sse(
                    resp,
                    conv_id=conv_id,
                    url=url,
                    stream_callback=stream_callback,
                    model_label=model_label,
                )
            finally:
                resp.close()

        url = f"{self.graph_base_url}/copilot/conversations/{conv_id}/chat"
        resp = self._request("POST", url, headers=self._headers(), json_payload=payload)
        try:
            data = resp.json()
        except ValueError as exc:
            raise self._make_error(
                f"Invalid JSON from M365 Copilot chat endpoint: {exc}",
                status_code=resp.status_code,
                provider=self.provider_name,
                endpoint=url,
            ) from exc
        finally:
            resp.close()

        content = extract_m365_reply_text(data) if isinstance(data, dict) else ""
        return {
            "content": content,
            "model": model_label,
            "provider": self.provider_name,
            "conversation_id": conv_id,
            "done": True,
            "raw": data,
        }

    def _consume_sse(
        self,
        response: requests.Response,
        *,
        conv_id: str,
        url: str,
        stream_callback: Callable[[str], None],
        model_label: str,
    ) -> dict[str, Any]:
        last_full_text = ""
        chunks: list[str] = []
        raw_events: list[dict[str, Any]] = []
        done = True

        for raw_line in response.iter_lines(decode_unicode=True):
            if self._stop_event.is_set():
                done = False
                break
            if raw_line is None:
                continue
            line = (
                raw_line.decode("utf-8", errors="replace")
                if isinstance(raw_line, bytes)
                else raw_line
            )
            stripped = line.strip()
            if not stripped or stripped.startswith(":") or stripped.startswith("event:"):
                continue
            data_str = stripped[5:].strip() if stripped.startswith("data:") else stripped
            if data_str == "[DONE]":
                break
            try:
                event = json.loads(data_str)
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            raw_events.append(event)
            full = extract_m365_reply_text(event)
            if full:
                if full.startswith(last_full_text):
                    delta = full[len(last_full_text) :]
                    last_full_text = full
                else:
                    delta = full
                    last_full_text = last_full_text + delta
                if delta:
                    chunks.append(delta)
                    stream_callback(delta)

        final_content = last_full_text or "".join(chunks)
        return {
            "content": final_content,
            "model": model_label,
            "provider": self.provider_name,
            "conversation_id": conv_id,
            "done": done,
            "raw": raw_events,
        }


class CopilotDirectLineTransport(_BaseCopilotTransport):
    """Copilot Studio Direct Line v3 / Token Endpoint transport with optional Microsoft Entra SSO."""

    provider_name = "copilot_directline"

    def __init__(
        self,
        config: LocalLLMConfig,
        session: requests.Session,
        *,
        stop_event: threading.Event,
        max_retries: int = 2,
        backoff_base: float = 0.5,
        error_factory: Callable[..., Exception],
        connection_error_factory: Callable[..., Exception],
        poll_interval: float = 1.2,
        conversation_token: str | None = None,
        watermark: str | None = None,
        token_resolver: CopilotTokenResolver | None = None,
    ) -> None:
        super().__init__(
            config,
            session,
            stop_event=stop_event,
            max_retries=max_retries,
            backoff_base=backoff_base,
            error_factory=error_factory,
            connection_error_factory=connection_error_factory,
        )
        self.directline_base_url = (
            config.ms_directline_url or DEFAULT_COPILOT_DIRECTLINE_URL
        ).rstrip("/")
        # Allow passing Token Endpoint directly via base_url if it looks like a powerplatform token endpoint
        base_override = (config.base_url or "").strip()
        self.token_endpoint = (config.ms_token_endpoint or "").strip()
        if (
            not self.token_endpoint
            and base_override
            and base_override.rstrip("/") != self.directline_base_url
            and ("powerplatform" in base_override.lower() or "directline/token" in base_override.lower())
        ):
            self.token_endpoint = base_override
        self.directline_secret = (config.ms_directline_secret or "").strip()
        if not self.directline_secret and config.api_key and not config.ms_bearer_token:
            # Backward compatibility: api_key may carry a Direct Line secret when no MS bearer token is set
            if config.ms_auth_mode == "token":
                self.directline_secret = config.api_key.strip()
        self.poll_interval = max(0.1, float(poll_interval))
        self._dl_token: str | None = (conversation_token or "").strip() or None
        self._watermark: str | None = (watermark or "").strip() or None
        self.token_resolver = token_resolver or CopilotTokenResolver.from_config(
            config,
            resource="https://graph.microsoft.com",
            bearer_token=config.ms_bearer_token,
            session=session,
        )
        self._user_name = "SOCLens Analyst"
        self._bind_dl_user = bool(
            (config.ms_directline_user_id or "").strip()
            or self.token_resolver.can_supply_microsoft_token()
        )
        self._user_id = self._resolve_user_id(config.ms_directline_user_id)
        self._pending_oauth_cards: list[dict[str, Any]] = []

    def _resolve_user_id(self, configured_id: str | None) -> str:
        raw = (configured_id or "").strip()
        if raw:
            return raw if raw.startswith("dl_") else f"dl_{raw}"
        if self.token_resolver.can_supply_microsoft_token():
            upn = self.token_resolver.get_signed_in_upn()
            if upn:
                safe = re.sub(r"[^A-Za-z0-9._-]", "_", upn)[:48]
                if safe:
                    return f"dl_{safe}"
            return "dl_soclens-analyst"
        return "soclens-analyst"

    def reset_conversation(self) -> None:
        super().reset_conversation()
        self._dl_token = None
        self._watermark = None
        self._pending_oauth_cards.clear()

    def _refresh_directline_token(self) -> str | None:
        if not self._dl_token:
            return None
        if self.directline_secret and self._dl_token == self.directline_secret:
            return self._dl_token
        url = f"{self.directline_base_url}/tokens/refresh"
        try:
            resp = self._request(
                "POST",
                url,
                headers={
                    "Authorization": f"Bearer {self._dl_token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": _USER_AGENT,
                },
            )
            try:
                data = resp.json()
            except ValueError:
                data = {}
            finally:
                resp.close()
            tok = str(data.get("token") or "").strip() if isinstance(data, dict) else ""
            if tok:
                self._dl_token = tok
                return tok
        except Exception:
            if self.directline_secret:
                self._dl_token = self.directline_secret
                return self._dl_token
        return None

    def _acquire_directline_token(self) -> str:
        if self._dl_token:
            return self._dl_token
        if self.token_endpoint:
            headers = {"Accept": "application/json", "User-Agent": _USER_AGENT}
            try:
                resp = self._request("GET", self.token_endpoint, headers=headers)
            except Exception as exc:
                status_code = getattr(exc, "status_code", None)
                if status_code in (401, 403) and self.token_resolver.can_supply_microsoft_token():
                    ms_tok = self.token_resolver.get_token(
                        error_cls=lambda msg: self._make_error(
                            msg, provider=self.provider_name, endpoint=self.token_endpoint
                        )
                    )
                    headers["Authorization"] = f"Bearer {ms_tok}"
                    resp = self._request("GET", self.token_endpoint, headers=headers)
                else:
                    raise
            try:
                data = resp.json()
            except ValueError as exc:
                raise self._make_error(
                    f"Invalid JSON from Copilot Studio Token Endpoint: {exc}",
                    provider=self.provider_name,
                    endpoint=self.token_endpoint,
                ) from exc
            finally:
                resp.close()
            tok = str(data.get("token") or "").strip() if isinstance(data, dict) else ""
            if not tok:
                raise self._make_error(
                    "Copilot Studio Token Endpoint did not return a 'token' field.",
                    provider=self.provider_name,
                    endpoint=self.token_endpoint,
                )
            self._dl_token = tok
            return tok

        if self.directline_secret:
            url = f"{self.directline_base_url}/tokens/generate"
            if self._bind_dl_user:
                self._user_id = self._resolve_user_id(self.config.ms_directline_user_id)
            req_kwargs: dict[str, Any] = {}
            if self._bind_dl_user:
                req_kwargs["json_payload"] = {
                    "user": {"id": self._user_id, "name": self._user_name}
                }
            resp = self._request(
                "POST",
                url,
                headers={
                    "Authorization": f"Bearer {self.directline_secret}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": _USER_AGENT,
                },
                **req_kwargs,
            )
            try:
                data = resp.json()
            except ValueError as exc:
                raise self._make_error(
                    f"Invalid JSON from Direct Line tokens/generate: {exc}",
                    provider=self.provider_name,
                    endpoint=url,
                ) from exc
            finally:
                resp.close()
            tok = str(data.get("token") or "").strip() if isinstance(data, dict) else ""
            if not tok:
                raise self._make_error(
                    "Direct Line tokens/generate did not return a 'token' field.",
                    provider=self.provider_name,
                    endpoint=url,
                )
            self._dl_token = tok
            return tok

        raise self._make_error(
            "Copilot Studio Direct Line requires either a Token Endpoint URL "
            "(SOCLENS_MS_COPILOT_TOKEN_ENDPOINT) or a Direct Line Secret "
            "(SOCLENS_MS_COPILOT_DIRECTLINE_SECRET).",
            provider=self.provider_name,
            endpoint=self.directline_base_url,
        )

    def check_connection(self) -> dict[str, Any]:
        try:
            self._dl_token = None
            self._acquire_directline_token()
            if self.token_resolver.can_supply_microsoft_token():
                self.token_resolver.get_token(
                    error_cls=lambda msg: self._make_error(
                        msg,
                        provider=self.provider_name,
                        endpoint=self.token_endpoint or self.directline_base_url,
                    )
                )
            return {
                "ok": True,
                "provider": self.provider_name,
                "base_url": self.token_endpoint or self.directline_base_url,
                "models": ["Copilot Studio Agent"],
                "error": None,
            }
        except Exception as exc:
            return {
                "ok": False,
                "provider": self.provider_name,
                "base_url": self.token_endpoint or self.directline_base_url,
                "models": [],
                "error": str(exc),
            }

    def _scan_initial_activities(self, data: Mapping[str, Any]) -> None:
        if data.get("watermark"):
            self._watermark = str(data["watermark"])
        acts = data.get("activities")
        if not isinstance(acts, list):
            return
        for act in acts:
            if not isinstance(act, Mapping):
                continue
            card = extract_oauth_card(act)
            if card is not None:
                self._pending_oauth_cards.append(card)

    def _handle_oauth_card(
        self,
        card: Mapping[str, Any],
        *,
        conv_id: str,
        dl_token: str,
        handled_cards: set[tuple[str, str]],
    ) -> bool:
        card_key = (
            str(card.get("connection_name") or ""),
            str(card.get("token_exchange_id") or card.get("sas_url") or ""),
        )
        if card_key in handled_cards:
            return False
        handled_cards.add(card_key)

        send_url = f"{self.directline_base_url}/conversations/{conv_id}/activities"
        ms_token = self._acquire_token_for_oauth_card(self.token_resolver, card, send_url)
        conn_name = str(card.get("connection_name") or "").strip()
        ex_id = str(card.get("token_exchange_id") or "").strip()
        ex_uri = str(card.get("token_exchange_uri") or "").strip()
        sas_url = str(card.get("sas_url") or "").strip()
        signin_url = str(card.get("signin_url") or "").strip()

        if ex_id or ex_uri:
            invoke_payload = {
                "type": "invoke",
                "name": "signin/tokenExchange",
                "value": {
                    "id": ex_id,
                    "connectionName": conn_name,
                    "token": ms_token,
                },
                "from": {"id": self._user_id, "name": self._user_name},
            }
            try:
                inv_resp = self._request(
                    "POST",
                    send_url,
                    headers={
                        "Authorization": f"Bearer {dl_token}",
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                        "User-Agent": _USER_AGENT,
                    },
                    json_payload=invoke_payload,
                )
                inv_resp.close()
                return True
            except Exception as exc:
                if sas_url:
                    self._post_oauth_sas_token(sas_url, ms_token)
                    return True
                url_hint = f" Interactive sign-in URL: {signin_url}" if signin_url else ""
                raise self._make_error(
                    f"Direct Line Entra ID tokenExchange failed for connection '{conn_name}': {exc}.{url_hint}",
                    provider=self.provider_name,
                    endpoint=send_url,
                ) from exc

        if sas_url:
            self._post_oauth_sas_token(sas_url, ms_token)
            return True

        url_hint = f" Sign-in URL: {signin_url}" if signin_url else ""
        raise self._make_error(
            f"Copilot Studio Direct Line OAuthCard for '{conn_name}' did not include tokenExchangeResource "
            f"or tokenPostResource.sasUrl.{url_hint}",
            provider=self.provider_name,
            endpoint=send_url,
        )

    def start_conversation(self) -> str:
        token = self._acquire_directline_token()
        url = f"{self.directline_base_url}/conversations"
        resp = self._request(
            "POST",
            url,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": _USER_AGENT,
            },
        )
        try:
            data = resp.json()
        except ValueError as exc:
            raise self._make_error(
                f"Invalid JSON starting Direct Line conversation: {exc}",
                provider=self.provider_name,
                endpoint=url,
            ) from exc
        finally:
            resp.close()

        conv_id = str(data.get("conversationId") or "").strip() if isinstance(data, dict) else ""
        if not conv_id:
            raise self._make_error(
                "Direct Line did not return a conversationId.",
                provider=self.provider_name,
                endpoint=url,
            )
        if isinstance(data, dict) and data.get("token"):
            self._dl_token = str(data["token"]).strip()
        self.conversation_id = conv_id
        self._watermark = None
        self._pending_oauth_cards.clear()

        # Drain any initial greeting so watermark advances past it (while capturing any OAuthCard)
        try:
            init_resp = self._request(
                "GET",
                f"{self.directline_base_url}/conversations/{conv_id}/activities",
                headers={"Authorization": f"Bearer {self._dl_token}", "Accept": "application/json"},
                timeout=min(10.0, self.config.timeout),
            )
            try:
                init_data = init_resp.json()
                if isinstance(init_data, dict):
                    self._scan_initial_activities(init_data)
            except ValueError:
                pass
            finally:
                init_resp.close()
        except Exception:
            pass
        return conv_id

    def send_turn(
        self,
        text: str,
        *,
        conversation_id: str | None = None,
        stream_callback: Callable[[str], None] | None = None,
        model_label: str = "Copilot Studio Agent",
    ) -> dict[str, Any]:
        conv_id = (conversation_id or self.conversation_id or "").strip()
        if not conv_id:
            conv_id = self.start_conversation()
            token = self._acquire_directline_token()
        else:
            self.conversation_id = conv_id
            if self._dl_token:
                token = self._dl_token
            elif self.directline_secret:
                # Direct Line secret is valid for any existing conversation owned by this bot,
                # whereas /tokens/generate creates a token bound to a *new* conversation.
                token = self.directline_secret
                self._dl_token = token
            else:
                # Token Endpoint cannot re-attach to an old conversation without its token;
                # start a fresh conversation cleanly.
                conv_id = self.start_conversation()
                token = self._acquire_directline_token()

            # Sync watermark before sending when resuming an existing conversation without watermark
            if self._watermark is None:
                try:
                    sync_resp = self._request(
                        "GET",
                        f"{self.directline_base_url}/conversations/{conv_id}/activities",
                        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                        timeout=min(10.0, self.config.timeout),
                    )
                    try:
                        sync_data = sync_resp.json()
                        if isinstance(sync_data, dict):
                            self._scan_initial_activities(sync_data)
                    except ValueError:
                        pass
                    finally:
                        sync_resp.close()
                except Exception:
                    pass

        handled_cards: set[tuple[str, str]] = set()
        if self._pending_oauth_cards:
            pending = list(self._pending_oauth_cards)
            self._pending_oauth_cards.clear()
            for card in pending:
                self._handle_oauth_card(
                    card,
                    conv_id=conv_id,
                    dl_token=token,
                    handled_cards=handled_cards,
                )

        send_url = f"{self.directline_base_url}/conversations/{conv_id}/activities"
        post_body = {
            "type": "message",
            "from": {"id": self._user_id, "name": self._user_name},
            "text": text,
        }
        try:
            send_resp = self._request(
                "POST",
                send_url,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": _USER_AGENT,
                },
                json_payload=post_body,
            )
            send_resp.close()
        except Exception as exc:
            if getattr(exc, "status_code", None) == 401:
                refreshed = self._refresh_directline_token()
                if refreshed:
                    token = refreshed
                    send_resp = self._request(
                        "POST",
                        send_url,
                        headers={
                            "Authorization": f"Bearer {token}",
                            "Content-Type": "application/json",
                            "Accept": "application/json",
                            "User-Agent": _USER_AGENT,
                        },
                        json_payload=post_body,
                    )
                    send_resp.close()
                else:
                    raise
            else:
                raise

        deadline = time.monotonic() + max(5.0, float(self.config.timeout))
        replies: list[str] = []
        raw_activities: list[dict[str, Any]] = []

        while time.monotonic() < deadline:
            self._check_cancelled(send_url)
            params = {"watermark": self._watermark} if self._watermark else None
            poll_resp = self._request(
                "GET",
                send_url,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/json",
                    "User-Agent": _USER_AGENT,
                },
                params=params,
            )
            try:
                poll_data = poll_resp.json()
            except ValueError:
                poll_data = {}
            finally:
                poll_resp.close()

            if isinstance(poll_data, dict):
                if poll_data.get("watermark"):
                    self._watermark = str(poll_data["watermark"])
                activities = poll_data.get("activities")
                if isinstance(activities, list):
                    for act in activities:
                        if not isinstance(act, dict):
                            continue
                        sender = act.get("from")
                        sender_id = str(sender.get("id") or "") if isinstance(sender, dict) else ""
                        sender_role = str(sender.get("role") or "").lower() if isinstance(sender, dict) else ""
                        if sender_id in (self._user_id, "soclens-analyst") or sender_role == "user":
                            continue
                        act_type = str(act.get("type") or "").lower()
                        if act_type != "message":
                            continue
                        card = extract_oauth_card(act)
                        if card is not None:
                            self._handle_oauth_card(
                                card,
                                conv_id=conv_id,
                                dl_token=token,
                                handled_cards=handled_cards,
                            )
                            continue
                        rendered = extract_activity_text(act)
                        if rendered:
                            if self._is_integrated_auth_channel_error(rendered):
                                raise self._integrated_auth_error(rendered, send_url)
                            replies.append(rendered)
                            raw_activities.append(act)
                            if stream_callback is not None:
                                stream_callback(rendered)

            if replies:
                break
            self._wait_or_cancel(self.poll_interval, send_url)

        if not replies:
            raise self._make_conn_error(
                f"Timed out waiting for Copilot Studio Direct Line reply after {self.config.timeout:.0f}s.",
                provider=self.provider_name,
                endpoint=send_url,
            )

        return {
            "content": "\n\n".join(replies),
            "model": model_label,
            "provider": self.provider_name,
            "conversation_id": conv_id,
            "conversation_token": self._dl_token,
            "watermark": self._watermark,
            "done": True,
            "raw": raw_activities,
        }


class CopilotStudioD2ETransport(_BaseCopilotTransport):
    """Copilot Studio Direct-to-Engine (D2E) POST + SSE transport.

    Supports connection strings from Copilot Studio -> Channels -> Native/Mobile App
    or Power Platform Environment ID + Agent Schema Name, e.g.::

        https://<env>.environment.api.powerplatform.com/copilotstudio/
        dataverse-backed/authenticated/bots/<schema>/conversations?api-version=2022-03-01-preview
    """

    provider_name = "copilot_studio"

    def __init__(
        self,
        config: LocalLLMConfig,
        session: requests.Session,
        *,
        stop_event: threading.Event,
        max_retries: int = 2,
        backoff_base: float = 0.5,
        error_factory: Callable[..., Exception],
        connection_error_factory: Callable[..., Exception],
        token_resolver: CopilotTokenResolver | None = None,
        d2e_url: str | None = None,
    ) -> None:
        super().__init__(
            config,
            session,
            stop_event=stop_event,
            max_retries=max_retries,
            backoff_base=backoff_base,
            error_factory=error_factory,
            connection_error_factory=connection_error_factory,
        )
        built_url = ""
        if not d2e_url and not config.ms_d2e_url and not is_copilot_d2e_url(config.base_url):
            if config.ms_environment_id and config.ms_agent_schema:
                try:
                    built_url = build_copilot_d2e_url(
                        config.ms_environment_id,
                        config.ms_agent_schema,
                        authority_host=config.ms_authority_host,
                    )
                except Exception:
                    built_url = ""
        candidate_url = (
            (d2e_url or "").strip()
            or (config.ms_d2e_url or "").strip()
            or (config.base_url if is_copilot_d2e_url(config.base_url) else "")
            or (
                config.ms_token_endpoint
                if config.ms_token_endpoint and is_copilot_d2e_url(config.ms_token_endpoint)
                else ""
            )
            or built_url
        ).strip()
        self.raw_d2e_url = candidate_url
        self._start_url, self._turn_url_prefix, self._query = self._normalize_d2e_url(candidate_url)
        low_start = self._start_url.lower()
        self._requires_auth = ("/authenticated/" in low_start) or (
            bool(self._start_url) and "/unauthenticated/" not in low_start
        )
        resource = _powerplatform_resource_from_url(self._start_url)
        token = config.ms_bearer_token or config.api_key
        self.token_resolver = token_resolver or CopilotTokenResolver.from_config(
            config,
            resource=resource,
            bearer_token=token,
            session=session,
        )

    @staticmethod
    def _normalize_d2e_url(raw_url: str) -> tuple[str, str, str]:
        if not raw_url:
            return "", "", ""
        parts = urlsplit(raw_url.strip())
        path = parts.path.rstrip("/")
        if not path.lower().endswith("/conversations"):
            path = f"{path}/conversations"
        query = parts.query or "api-version=2022-03-01-preview"
        start_url = urlunsplit((parts.scheme, parts.netloc, path, query, ""))
        turn_prefix = urlunsplit((parts.scheme, parts.netloc, path, "", ""))
        return start_url, turn_prefix, query

    def _turn_url(self, conv_id: str) -> str:
        return f"{self._turn_url_prefix}/{conv_id}?{self._query}"

    def _headers(self, *, accept: str = "text/event-stream") -> dict[str, str]:
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": accept,
            "Accept-Language": "en-US",
            "User-Agent": _USER_AGENT,
        }
        if self._requires_auth or self.token_resolver.is_auth_configured():
            token = self.token_resolver.get_token(
                error_cls=lambda msg: self._make_error(
                    msg, provider=self.provider_name, endpoint=self._start_url
                )
            )
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _ensure_url(self) -> None:
        if not self._start_url:
            if self.config.ms_environment_id and self.config.ms_agent_schema:
                build_copilot_d2e_url(
                    self.config.ms_environment_id,
                    self.config.ms_agent_schema,
                    authority_host=self.config.ms_authority_host,
                )
            raise self._make_error(
                "No Copilot Studio Direct (D2E) URL configured. Paste your Copilot Studio Connection String "
                "(https://<env>.environment.api.powerplatform.com/copilotstudio/.../conversations?api-version=...) "
                "or set Environment ID + Agent Schema Name in Settings -> AI & LLM.",
                provider=self.provider_name,
            )

    def _parse_sse_or_json(
        self,
        response: requests.Response,
        *,
        stream_callback: Callable[[str], None] | None = None,
        thinking_callback: Callable[[str], None] | None = None,
    ) -> tuple[str | None, list[str], list[dict[str, Any]], bool, list[dict[str, Any]]]:
        """Parse D2E SSE or JSON response, returning ``(conv_id, messages, raw_events, done, oauth_cards)``."""
        conv_id: str | None = None
        for hdr_key, hdr_val in response.headers.items():
            if hdr_key.lower() == "x-ms-conversationid" and str(hdr_val).strip():
                conv_id = str(hdr_val).strip()
                break

        raw_events: list[dict[str, Any]] = []
        final_messages: list[str] = []
        streamed_chunks: list[str] = []
        informative_notes: list[str] = []
        oauth_cards: list[dict[str, Any]] = []
        done = True

        ctype = str(response.headers.get("Content-Type") or "").lower()
        if "application/json" in ctype:
            try:
                data = response.json()
            except ValueError:
                data = {}
            if isinstance(data, dict):
                raw_events.append(data)
                conv_id = conv_id or self._extract_conv_id(data)
                if isinstance(data.get("error"), Mapping):
                    err_obj = data["error"]
                    msg = str(err_obj.get("message") or err_obj.get("code") or "Copilot Studio error")
                    raise self._make_error(msg, provider=self.provider_name, endpoint=self._start_url)
                act = data.get("activity") if isinstance(data.get("activity"), Mapping) else data
                if isinstance(act, Mapping) and str(act.get("type") or "").lower() == "message":
                    card = extract_oauth_card(act)
                    if card is not None:
                        oauth_cards.append(card)
                    else:
                        rendered = extract_activity_text(act)
                        if rendered:
                            final_messages.append(rendered)
                            if stream_callback is not None:
                                stream_callback(rendered)
            return conv_id, final_messages, raw_events, done, oauth_cards

        for raw_line in response.iter_lines(decode_unicode=True):
            if self._stop_event.is_set():
                done = False
                break
            if raw_line is None:
                continue
            line = (
                raw_line.decode("utf-8", errors="replace")
                if isinstance(raw_line, bytes)
                else raw_line
            )
            stripped = line.strip()
            if not stripped or stripped.startswith(":") or stripped.startswith("event:") or stripped.startswith("id:"):
                continue
            data_str = stripped[5:].strip() if stripped.startswith("data:") else stripped
            if data_str in ("[DONE]", "end"):
                break
            try:
                event = json.loads(data_str)
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            raw_events.append(event)
            if not conv_id:
                conv_id = self._extract_conv_id(event)

            if isinstance(event.get("error"), Mapping):
                err_obj = event["error"]
                msg = str(err_obj.get("message") or err_obj.get("code") or "Copilot Studio SSE error")
                raise self._make_error(msg, provider=self.provider_name, endpoint=self._start_url)

            act = event.get("activity") if isinstance(event.get("activity"), dict) else event
            if not isinstance(act, dict):
                continue
            act_type = str(act.get("type") or "").lower()
            if act_type == "endofconversation":
                break
            if act_type == "error":
                err_text = str(act.get("text") or act.get("message") or "Copilot Studio activity error")
                raise self._make_error(err_text, provider=self.provider_name, endpoint=self._start_url)
            if act_type == "typing":
                raw_cd = act.get("channelData")
                cd: dict[str, Any] = raw_cd if isinstance(raw_cd, dict) else {}
                st_type = str(cd.get("streamType") or "").lower()
                typing_txt = extract_activity_text(act)
                if st_type == "informative" and typing_txt:
                    informative_notes.append(typing_txt)
                    if thinking_callback is not None:
                        thinking_callback(typing_txt)
                continue
            if act_type != "message":
                continue
            sender = act.get("from")
            if isinstance(sender, dict) and str(sender.get("role") or "").lower() == "user":
                continue

            card = extract_oauth_card(act)
            if card is not None:
                oauth_cards.append(card)
                continue

            raw_channel_data = act.get("channelData")
            channel_data: dict[str, Any] = raw_channel_data if isinstance(raw_channel_data, dict) else {}
            stream_type = str(channel_data.get("streamType") or "").lower()
            rendered = extract_activity_text(act)
            if not rendered:
                continue
            if stream_type == "informative":
                informative_notes.append(rendered)
                if thinking_callback is not None:
                    thinking_callback(rendered)
            elif stream_type == "streaming":
                streamed_chunks.append(rendered)
                if stream_callback is not None:
                    stream_callback(rendered)
            else:
                final_messages.append(rendered)
                if stream_callback is not None and not streamed_chunks:
                    stream_callback(rendered)

        messages = (
            final_messages
            if final_messages
            else (["".join(streamed_chunks)] if streamed_chunks else informative_notes)
        )
        return conv_id, messages, raw_events, done, oauth_cards

    @staticmethod
    def _extract_conv_id(obj: Mapping[str, Any]) -> str | None:
        for key in ("conversationId", "conversation_id"):
            val = obj.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        conv = obj.get("conversation")
        if isinstance(conv, Mapping):
            cid = conv.get("id")
            if isinstance(cid, str) and cid.strip():
                return cid.strip()
        act = obj.get("activity")
        if isinstance(act, Mapping):
            inner_conv = act.get("conversation")
            if isinstance(inner_conv, Mapping):
                cid = inner_conv.get("id")
                if isinstance(cid, str) and cid.strip():
                    return cid.strip()
        return None

    def check_connection(self) -> dict[str, Any]:
        """Verify URL and start a lightweight D2E conversation to confirm auth & routing."""
        try:
            self._ensure_url()
            conv_id = self.start_conversation()
            return {
                "ok": True,
                "provider": self.provider_name,
                "base_url": self._start_url,
                "models": ["Copilot Studio Agent"],
                "conversation_id": conv_id,
                "error": None,
            }
        except Exception as exc:
            return {
                "ok": False,
                "provider": self.provider_name,
                "base_url": self._start_url or self.raw_d2e_url,
                "models": [],
                "error": str(exc),
            }

    def start_conversation(self) -> str:
        self._ensure_url()
        resp = self._request(
            "POST",
            self._start_url,
            headers=self._headers(accept="text/event-stream"),
            json_payload={"emitStartConversationEvent": True},
            stream=True,
        )
        try:
            conv_id, _msgs, _raw, _done, _cards = self._parse_sse_or_json(resp)
        finally:
            resp.close()

        if not conv_id:
            raise self._make_error(
                "Copilot Studio Direct-to-Engine did not return a conversation ID "
                "(expected x-ms-conversationid header or conversation.id in SSE payload).",
                provider=self.provider_name,
                endpoint=self._start_url,
            )
        self.conversation_id = conv_id
        return conv_id

    def _submit_d2e_oauth_card(
        self,
        card: Mapping[str, Any],
        *,
        conv_id: str,
        stream_callback: Callable[[str], None] | None,
        thinking_callback: Callable[[str], None] | None,
    ) -> tuple[str | None, list[str], list[dict[str, Any]], bool]:
        url = self._turn_url(conv_id)
        ms_token = self._acquire_token_for_oauth_card(self.token_resolver, card, url)
        conn_name = str(card.get("connection_name") or "").strip()
        ex_id = str(card.get("token_exchange_id") or "").strip()
        ex_uri = str(card.get("token_exchange_uri") or "").strip()
        sas_url = str(card.get("sas_url") or "").strip()
        signin_url = str(card.get("signin_url") or "").strip()

        if ex_id or ex_uri:
            payload = {
                "activity": {
                    "type": "invoke",
                    "name": "signin/tokenExchange",
                    "value": {
                        "id": ex_id,
                        "connectionName": conn_name,
                        "token": ms_token,
                    },
                    "channelData": {"locale": "en-US"},
                }
            }
            resp = self._request(
                "POST",
                url,
                headers=self._headers(accept="text/event-stream"),
                json_payload=payload,
                stream=True,
            )
            try:
                parsed_cid, msgs, raw_evs, is_done, _next_cards = self._parse_sse_or_json(
                    resp,
                    stream_callback=stream_callback,
                    thinking_callback=thinking_callback,
                )
            finally:
                resp.close()
            return parsed_cid, msgs, raw_evs, is_done

        if sas_url:
            self._post_oauth_sas_token(sas_url, ms_token)
            return conv_id, [], [], True

        url_hint = f" Sign-in URL: {signin_url}" if signin_url else ""
        raise self._make_error(
            f"Copilot Studio D2E OAuthCard for '{conn_name}' did not include tokenExchangeResource or sasUrl.{url_hint}",
            provider=self.provider_name,
            endpoint=url,
        )

    def send_turn(
        self,
        text: str,
        *,
        conversation_id: str | None = None,
        stream_callback: Callable[[str], None] | None = None,
        thinking_callback: Callable[[str], None] | None = None,
        model_label: str = "Copilot Studio Agent",
    ) -> dict[str, Any]:
        self._ensure_url()
        conv_id = (conversation_id or self.conversation_id or "").strip()
        if not conv_id:
            conv_id = self.start_conversation()
        else:
            self.conversation_id = conv_id

        url = self._turn_url(conv_id)
        payload = {
            "activity": {
                "type": "message",
                "text": text,
                "channelData": {"locale": "en-US"},
            }
        }
        resp = self._request(
            "POST",
            url,
            headers=self._headers(accept="text/event-stream"),
            json_payload=payload,
            stream=True,
        )
        try:
            parsed_conv_id, messages, raw_events, done, oauth_cards = self._parse_sse_or_json(
                resp,
                stream_callback=stream_callback,
                thinking_callback=thinking_callback,
            )
        finally:
            resp.close()

        if parsed_conv_id:
            conv_id = parsed_conv_id
            self.conversation_id = conv_id

        if oauth_cards and not messages:
            for card in oauth_cards[:1]:
                o_cid, o_msgs, o_raw, o_done = self._submit_d2e_oauth_card(
                    card,
                    conv_id=conv_id,
                    stream_callback=stream_callback,
                    thinking_callback=thinking_callback,
                )
                if o_cid:
                    conv_id = o_cid
                    self.conversation_id = conv_id
                messages.extend(o_msgs)
                raw_events.extend(o_raw)
                done = o_done

        return {
            "content": "\n\n".join(m for m in messages if m).strip(),
            "model": model_label,
            "provider": self.provider_name,
            "conversation_id": conv_id,
            "done": done,
            "raw": raw_events,
        }



class SecurityCopilotTransport(_BaseCopilotTransport):
    """Microsoft Security Copilot Graph Beta transport (workspaces/sessions/prompts/evaluations)."""

    provider_name = "security_copilot"

    def __init__(
        self,
        config: LocalLLMConfig,
        session: requests.Session,
        *,
        stop_event: threading.Event,
        max_retries: int = 2,
        backoff_base: float = 0.5,
        error_factory: Callable[..., Exception],
        connection_error_factory: Callable[..., Exception],
        token_resolver: CopilotTokenResolver | None = None,
    ) -> None:
        super().__init__(
            config,
            session,
            stop_event=stop_event,
            max_retries=max_retries,
            backoff_base=backoff_base,
            error_factory=error_factory,
            connection_error_factory=connection_error_factory,
        )
        base = (config.base_url or config.ms_graph_base_url or DEFAULT_M365_COPILOT_GRAPH_URL).rstrip("/")
        self.graph_base_url = base
        self.workspace_id = (config.ms_security_workspace or "default").strip() or "default"
        self.poll_interval = max(0.1, float(config.ms_security_poll_interval))
        token = config.ms_bearer_token or config.api_key
        self.token_resolver = token_resolver or CopilotTokenResolver.from_config(
            config,
            resource=_graph_resource_from_url(base),
            bearer_token=token,
            session=session,
        )

    def _headers(self) -> dict[str, str]:
        token = self.token_resolver.get_token(
            error_cls=lambda msg: self._make_error(
                msg, provider=self.provider_name, endpoint=self.graph_base_url
            )
        )
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": _USER_AGENT,
        }

    def _workspace_url(self) -> str:
        return f"{self.graph_base_url}/security/securityCopilot/workspaces/{self.workspace_id}"

    def check_connection(self) -> dict[str, Any]:
        """Probe the configured Security Copilot workspace."""
        url = self._workspace_url()
        try:
            resp = self._request("GET", url, headers=self._headers(), timeout=min(20.0, self.config.timeout))
            try:
                data = resp.json()
            except ValueError:
                data = {}
            finally:
                resp.close()
            ws_name = str(data.get("displayName") or self.workspace_id) if isinstance(data, dict) else self.workspace_id
            return {
                "ok": True,
                "provider": self.provider_name,
                "base_url": url,
                "models": [f"Security Copilot ({ws_name})"],
                "error": None,
            }
        except Exception as exc:
            return {
                "ok": False,
                "provider": self.provider_name,
                "base_url": url,
                "models": [],
                "error": str(exc),
            }

    def create_session(self, display_name: str | None = None) -> str:
        url = f"{self._workspace_url()}/sessions"
        title = display_name or f"SOCLens Investigation {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}"
        resp = self._request(
            "POST",
            url,
            headers=self._headers(),
            json_payload={"displayName": title},
        )
        try:
            data = resp.json()
        except ValueError as exc:
            raise self._make_error(
                f"Invalid JSON creating Security Copilot session: {exc}",
                provider=self.provider_name,
                endpoint=url,
            ) from exc
        finally:
            resp.close()
        session_id = str(data.get("id") or "").strip() if isinstance(data, dict) else ""
        if not session_id:
            raise self._make_error(
                "Security Copilot API did not return a session id.",
                provider=self.provider_name,
                endpoint=url,
            )
        self.conversation_id = session_id
        return session_id

    def send_turn(
        self,
        text: str,
        *,
        conversation_id: str | None = None,
        stream_callback: Callable[[str], None] | None = None,
        model_label: str = "Security Copilot",
    ) -> dict[str, Any]:
        session_id = (conversation_id or self.conversation_id or "").strip()
        if not session_id:
            session_id = self.create_session()
        else:
            self.conversation_id = session_id

        # 1. Create prompt
        prompts_url = f"{self._workspace_url()}/sessions/{session_id}/prompts"
        p_resp = self._request(
            "POST",
            prompts_url,
            headers=self._headers(),
            json_payload={"content": text, "type": "prompt"},
        )
        try:
            p_data = p_resp.json()
        except ValueError as exc:
            raise self._make_error(
                f"Invalid JSON creating Security Copilot prompt: {exc}",
                provider=self.provider_name,
                endpoint=prompts_url,
            ) from exc
        finally:
            p_resp.close()

        prompt_id = str(p_data.get("id") or "").strip() if isinstance(p_data, dict) else ""
        if not prompt_id:
            raise self._make_error(
                "Security Copilot API did not return a prompt id.",
                provider=self.provider_name,
                endpoint=prompts_url,
            )

        # 2. Trigger evaluation
        evals_url = f"{prompts_url}/{prompt_id}/evaluations"
        e_resp = self._request("POST", evals_url, headers=self._headers(), json_payload={})
        try:
            e_data = e_resp.json()
        except ValueError as exc:
            raise self._make_error(
                f"Invalid JSON triggering Security Copilot evaluation: {exc}",
                provider=self.provider_name,
                endpoint=evals_url,
            ) from exc
        finally:
            e_resp.close()

        eval_id = str(e_data.get("id") or "").strip() if isinstance(e_data, dict) else ""
        if not eval_id:
            raise self._make_error(
                "Security Copilot API did not return an evaluation id.",
                provider=self.provider_name,
                endpoint=evals_url,
            )

        # 3. Poll evaluation until completed/failed/cancelled
        poll_url = f"{evals_url}/{eval_id}"
        deadline = time.monotonic() + max(10.0, float(self.config.timeout))
        last_data: dict[str, Any] = e_data if isinstance(e_data, dict) else {}

        while time.monotonic() < deadline:
            self._check_cancelled(poll_url)
            state = str(last_data.get("state") or "").strip().lower()
            if state in ("completed", "succeeded"):
                result_obj = last_data.get("result")
                content = ""
                if isinstance(result_obj, Mapping):
                    content = str(result_obj.get("content") or result_obj.get("text") or "").strip()
                elif isinstance(last_data.get("content"), str):
                    content = last_data["content"].strip()
                if content and stream_callback is not None:
                    stream_callback(content)
                return {
                    "content": content,
                    "model": model_label,
                    "provider": self.provider_name,
                    "conversation_id": session_id,
                    "done": True,
                    "raw": last_data,
                }
            if state in ("failed", "cancelled", "canceled"):
                err_detail = str(last_data.get("error") or last_data.get("state") or state)
                raise self._make_error(
                    f"Security Copilot evaluation {state}: {err_detail}",
                    provider=self.provider_name,
                    endpoint=poll_url,
                )

            self._wait_or_cancel(self.poll_interval, poll_url)
            g_resp = self._request("GET", poll_url, headers=self._headers())
            try:
                polled = g_resp.json()
                if isinstance(polled, dict):
                    last_data = polled
            except ValueError:
                pass
            finally:
                g_resp.close()

        raise self._make_conn_error(
            f"Timed out waiting for Security Copilot evaluation after {self.config.timeout:.0f}s.",
            provider=self.provider_name,
            endpoint=poll_url,
        )
