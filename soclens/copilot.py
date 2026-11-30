"""Microsoft Copilot (M365 Chat, Copilot Studio Direct/D2E, Direct Line, Security Copilot) transports.

All API transports operate synchronously over ``requests.Session`` / ``ConfiguredSession``
while Microsoft Entra ID OAuth 2.0 authentication is powered by Microsoft's official
``msal`` (MSAL Python) library with AES-256-GCM encrypted persistent token caching:

- ``m365_copilot``: Microsoft Graph ``/beta/copilot/conversations`` (delegated Entra user login).
- ``copilot_studio``: Copilot Studio Direct-to-Engine (D2E) POST + SSE (supports ``Authenticate with Microsoft``).
- ``copilot_directline``: Copilot Studio Direct Line v3 with optional Entra ID OAuthCard SSO.
- ``security_copilot``: Microsoft Graph ``/beta/security/securityCopilot/workspaces``.
"""

from __future__ import annotations

import hashlib
import html as html_lib
import json
import logging
import os
import re
import secrets
import subprocess
import tempfile
import threading
import time
import warnings
import webbrowser
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse, urlsplit, urlunsplit

import jwt
import msal  # type: ignore[import-untyped]
import requests
import urllib3
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from soclens.config import (
    DEFAULT_COPILOT_DIRECTLINE_URL,
    DEFAULT_M365_COPILOT_GRAPH_URL,
    DEFAULT_MS_AUTHORITY_HOST,
    ConfiguredSession,
    LocalLLMConfig,
    build_copilot_d2e_url,
    cancellable_http_call,
    get_clean_subprocess_env,
    is_copilot_d2e_url,
    iter_cancellable_lines,
)
from soclens.settings import get_settings_path
from soclens.settings_crypto import (
    SettingsLockedError,
    decrypt_settings_envelope,
    encrypt_settings_payload,
)
from soclens.timezone import get_active_timezone

__all__ = [
    "MICROSOFT_AUTH_REQUIRED_TAG",
    "MICROSOFT_REQUIRED_SCOPES_BY_PROVIDER",
    "CopilotDirectLineTransport",
    "CopilotStudioD2ETransport",
    "CopilotTokenResolver",
    "M365CopilotTransport",
    "MicrosoftAuthManager",
    "SecurityCopilotTransport",
    "build_copilot_d2e_url",
    "clear_microsoft_auth_cache",
    "default_oauth_scope_for_resource",
    "default_resource_for_provider",
    "extract_activity_text",
    "extract_m365_reply_text",
    "extract_oauth_card",
    "get_microsoft_auth_manager",
    "inspect_jwt_expiry",
    "is_copilot_d2e_url",
    "is_transitional_copilot_text",
]

logger = logging.getLogger("soclens.copilot")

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


def default_oauth_scope_for_resource(
    resource: str,
    *,
    auth_mode: str = "entra_interactive",
    provider: str | None = None,
) -> str:
    """Return the default Microsoft Entra ID OAuth 2.0 scope string for ``resource``."""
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


_CP_THINK_BLOCK_RE = re.compile(r"<think(?:\s+[^>]*)?>.*?</think>", re.IGNORECASE | re.DOTALL)
_CP_THINK_UNCLOSED_RE = re.compile(r"<think(?:\s+[^>]*)?>.*", re.IGNORECASE | re.DOTALL)
_CP_TRANSITIONAL_START_RE = re.compile(
    r"^\s*(?:"
    r"now\s+(?:the\s+|for\s+|let(?:'s|\s+me)\s+|i(?:'ll|\s+will)\s+|we(?:'ll|\s+will)\s+|"
    r"checking\b|searching\b|querying\b|looking\b|pulling\b|fetching\b|running\b|reviewing\b|inspecting\b|extracting\b|"
    r"to\s+(?:check|search|query|inspect|pull|fetch)\b)"
    r"|next(?:\s*,|\s+let(?:'s|\s+me)|\s+i(?:'ll|\s+will)|\s+checking|\s+searching|\s+querying)"
    r"|moving\s+on\s+to\b"
    r"|let(?:'s|\s+me)\s+(?:now\s+)?(?:search|query|check|inspect|look\s+up|pull|fetch|verify|corroborate|extract|review)\b"
    r"|i(?:'ll|'m\s+going\s+to|\s+will)\s+(?:now\s+)?(?:search|query|check|inspect|look\s+up|pull|fetch|extract)\b"
    r"|(?:searching|querying|checking|fetching|pulling|extracting)\s+(?:the\s+|for\s+)?"
    r"(?:splunk|notables?|risk\s+events?|sentinelone|s1|recorded\s+future|rf|logs?|alerts?|events?|extraction|iocs?|hosts?|endpoints?)\b"
    r")",
    re.IGNORECASE,
)
_CP_RECOMMENDATION_HDR_RE = re.compile(
    r"\b(?:recommended\s+next\s+steps|next\s+steps\s+for|remediation\s+steps)\b",
    re.IGNORECASE,
)


def needs_thinking_step_separator(prev: str, nxt: str) -> bool:
    """Return True when two discrete reasoning chunks need a newline boundary."""
    if (
        not prev
        or not nxt
        or prev.endswith(("\n", " ", "\t"))
        or nxt.startswith(("\n", " ", "\t"))
    ):
        return False
    if nxt.lstrip().startswith(("Step ", "Copilot ", "Reasoning:", "[")):
        return True
    prev_s = prev.strip()
    if len(prev_s) >= 8 and prev_s[-1] in ".!?…)]":
        return True
    nxt_s = nxt.strip()
    return bool(len(nxt_s) >= 14 and nxt_s[0].isupper() and prev[-1].islower())


def _split_think_tags(text: str) -> tuple[str, str]:
    """Split ``<think>...</think>`` sections from ``text`` into ``(visible, thinking)``."""
    if not text or "<think" not in text.lower():
        return text, ""
    thoughts: list[str] = []

    def _collect(match: re.Match[str]) -> str:
        inner = match.group(0)
        start_gt = inner.find(">")
        end_lt = inner.lower().rfind("</think>")
        if start_gt != -1 and end_lt > start_gt:
            body = inner[start_gt + 1 : end_lt].strip()
            if body:
                thoughts.append(body)
        return ""

    visible = _CP_THINK_BLOCK_RE.sub(_collect, text)
    if "<think" in visible.lower():
        m_unclosed = _CP_THINK_UNCLOSED_RE.search(visible)
        if m_unclosed is not None:
            raw_tail = m_unclosed.group(0)
            gt_idx = raw_tail.find(">")
            if gt_idx != -1:
                body = raw_tail[gt_idx + 1 :].strip()
                if body:
                    thoughts.append(body)
            visible = visible[: m_unclosed.start()]

    if thoughts:
        visible = visible.lstrip("\r\n")
    return visible.strip(), "\n".join(thoughts).strip()


class _StreamThinkSplitter:
    """Streaming filter separating ``<think>...</think>`` chunks cleanly without leaking to content."""

    _OPEN_TAG = "<think>"
    _CLOSE_TAG = "</think>"

    def __init__(self) -> None:
        self._in_think = False
        self._buf = ""

    def feed(self, chunk: str) -> tuple[str, str]:
        if not chunk:
            return "", ""
        if not self._in_think and not self._buf and "<" not in chunk:
            return chunk, ""
        vis_parts: list[str] = []
        think_parts: list[str] = []
        data = self._buf + chunk
        self._buf = ""
        i = 0
        n = len(data)
        while i < n:
            target = self._CLOSE_TAG if self._in_think else self._OPEN_TAG
            lt_idx = data.find("<", i)
            if lt_idx == -1:
                seg = data[i:]
                (think_parts if self._in_think else vis_parts).append(seg)
                break
            if lt_idx > i:
                seg = data[i:lt_idx]
                (think_parts if self._in_think else vis_parts).append(seg)
            rem = data[lt_idx:]
            rem_low = rem.lower()
            if rem_low.startswith(target):
                self._in_think = not self._in_think
                i = lt_idx + len(target)
                continue
            if len(rem) < len(target) and target.startswith(rem_low):
                self._buf = rem
                break
            (think_parts if self._in_think else vis_parts).append("<")
            i = lt_idx + 1
        return "".join(vis_parts), "".join(think_parts)

    def flush(self) -> tuple[str, str]:
        if not self._buf:
            return "", ""
        rem = self._buf
        self._buf = ""
        return ("", rem) if self._in_think else (rem, "")


def _extract_activity_stream_meta(activity: Mapping[str, Any]) -> tuple[str, str, int | None]:
    """Extract normalized ``(stream_type, stream_id, stream_sequence)`` from channelData or streaminfo entity."""
    raw_cd = activity.get("channelData")
    cd: Mapping[str, Any] = raw_cd if isinstance(raw_cd, Mapping) else {}
    stream_type = str(cd.get("streamType") or "").strip().lower()
    stream_id = str(cd.get("streamId") or "").strip()
    raw_seq = cd.get("streamSequence")

    entities = activity.get("entities")
    if isinstance(entities, list):
        for ent in entities:
            if not isinstance(ent, Mapping):
                continue
            if str(ent.get("type") or "").strip().lower() != "streaminfo":
                continue
            if not stream_type:
                stream_type = str(ent.get("streamType") or "").strip().lower()
            if not stream_id:
                stream_id = str(ent.get("streamId") or "").strip()
            if raw_seq is None:
                raw_seq = ent.get("streamSequence")

    seq_num: int | None = None
    if raw_seq is not None:
        try:
            seq_num = int(raw_seq)
        except (TypeError, ValueError):
            seq_num = None
    return stream_type, stream_id, seq_num


def _extract_trace_thinking_text(activity: Mapping[str, Any]) -> tuple[str, str]:
    """Extract readable thinking label and DynamicPlan state (``in_progress``/``finished``/``''``)."""
    act_name = str(activity.get("name") or "").strip()
    low_name = act_name.lower()
    plan_state = ""
    if low_name in (
        "dynamicplanreceived",
        "dynamicplansteptriggered",
        "dynamicplanstepbindupdate",
    ):
        plan_state = "in_progress"
    elif low_name in ("dynamicplanstepfinished", "dynamicplanfinished"):
        plan_state = "finished"

    val = activity.get("value")
    detail = ""
    if isinstance(val, Mapping):
        thought = str(val.get("thought") or "").strip()
        task_id = str(val.get("taskDialogId") or val.get("stepId") or "").strip()
        steps = val.get("steps")
        if thought:
            detail = thought
        elif task_id:
            detail = f"{act_name or 'Step'}: {task_id}"
        elif isinstance(steps, list) and steps:
            step_names = [
                str(s.get("taskDialogId") or s.get("name") or s)
                if isinstance(s, Mapping)
                else str(s)
                for s in steps[:5]
            ]
            clean_steps = [s.strip() for s in step_names if s and s.strip()]
            if clean_steps:
                detail = "Copilot Plan: " + " -> ".join(clean_steps)

    label = (
        detail
        or str(activity.get("label") or "").strip()
        or act_name
        or extract_activity_text(activity)
    )
    return label.strip(), plan_state


def is_transitional_copilot_text(text: str) -> bool:
    """Return True when a short Copilot message is clearly mid-step narration rather than a finished answer."""
    stripped = (text or "").strip()
    if not stripped or len(stripped) > 450:
        return False
    low = stripped.lower()
    if "<tool_call" in low or '"arguments"' in low:
        return False
    if _CP_RECOMMENDATION_HDR_RE.search(stripped):
        return False
    first_line = stripped.splitlines()[0].strip()
    if _CP_TRANSITIONAL_START_RE.search(first_line):
        return True
    last_line = stripped.splitlines()[-1].strip()
    if last_line != first_line and _CP_TRANSITIONAL_START_RE.search(last_line):
        return True
    if len(stripped) <= 200 and stripped.endswith(("...", "…", ":")):
        return True
    return False


_is_transitional_copilot_text = is_transitional_copilot_text


class _MsalHttpResponse:
    """Minimal response wrapper satisfying MSAL's ``HttpClient`` protocol."""

    def __init__(self, status_code: int, text: str, headers: dict[str, str]) -> None:
        self.status_code = status_code
        self.text = text
        self.headers = headers

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"Microsoft Entra HTTP {self.status_code}: {self.text[:300]}")


class _MsalHttpClient:
    """Bridges MSAL HTTP calls onto SOCLens's ``requests.Session`` / ``ConfiguredSession``."""

    def __init__(
        self,
        *,
        session: requests.Session | None = None,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
    ) -> None:
        self._session = session
        self._verify_ssl = verify_ssl
        self._timeout = max(5.0, float(timeout))

    def _send(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        data: Any = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> _MsalHttpResponse:
        eff_timeout = float(timeout) if isinstance(timeout, (int, float)) else self._timeout
        req_headers = {"User-Agent": _USER_AGENT, **dict(headers or {})}
        if self._session is not None:
            resp = self._session.request(
                method=method,
                url=url,
                params=params,
                data=data,
                headers=req_headers,
                verify=self._verify_ssl,
                timeout=eff_timeout,
            )
            try:
                return _MsalHttpResponse(int(resp.status_code), resp.text or "", dict(resp.headers))
            finally:
                resp.close()

        with ConfiguredSession() as owned:
            resp = owned.request(
                method=method,
                url=url,
                params=params,
                data=data,
                headers=req_headers,
                verify=self._verify_ssl,
                timeout=eff_timeout,
            )
            try:
                return _MsalHttpResponse(int(resp.status_code), resp.text or "", dict(resp.headers))
            finally:
                resp.close()

    def get(
        self,
        url: str,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        **kwargs: Any,
    ) -> _MsalHttpResponse:
        return self._send(
            "GET",
            url,
            params=params,
            headers=headers,
            timeout=kwargs.get("timeout"),
        )

    def post(
        self,
        url: str,
        params: Mapping[str, Any] | None = None,
        data: Any = None,
        headers: Mapping[str, str] | None = None,
        **kwargs: Any,
    ) -> _MsalHttpResponse:
        return self._send(
            "POST",
            url,
            params=params,
            data=data,
            headers=headers,
            timeout=kwargs.get("timeout"),
        )


def _load_client_cert_credential(cert_path: str) -> dict[str, Any]:
    """Load an X.509 PEM certificate + private key for MSAL ConfidentialClientApplication."""
    resolved = Path(cert_path).expanduser()
    if not resolved.is_file():
        raise RuntimeError(f"Entra client certificate file not found: {resolved}")
    raw_bytes = resolved.read_bytes()
    if len(raw_bytes) > 262_144:
        raise RuntimeError(f"Entra client certificate file exceeds 256 KB limit: {resolved}")
    pem_text = raw_bytes.decode("utf-8", errors="strict")
    try:
        cert = x509.load_pem_x509_certificate(raw_bytes)
        serialization.load_pem_private_key(raw_bytes, password=None)
    except Exception as exc:
        raise RuntimeError(
            f"Invalid unencrypted PEM certificate/private key at {resolved}: {exc}"
        ) from exc
    sha256_hex = cert.fingerprint(hashes.SHA256()).hex().upper()
    return {
        "private_key": pem_text,
        "thumbprint": sha256_hex,
        "public_certificate": pem_text,
    }


def _secret_fingerprint(secret: str | None) -> str:
    cleaned = (secret or "").strip()
    if not cleaned:
        return ""
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:16]


@dataclass
class _PendingDeviceCodeFlow:
    flow_id: str
    authority_url: str
    tenant_id: str
    client_id: str
    client_secret: str | None
    client_cert_path: str | None
    resource: str
    scopes: tuple[str, ...]
    user_scope: str
    msal_flow: dict[str, Any]
    verify_ssl: bool | str = True
    timeout: float = 30.0
    expires_at: float = 0.0


@dataclass
class _PendingInteractiveFlow:
    flow_id: str
    authority_url: str
    tenant_id: str
    client_id: str
    client_secret: str | None
    client_cert_path: str | None
    resource: str
    scopes: tuple[str, ...]
    user_scope: str
    msal_flow: dict[str, Any]
    redirect_uri: str
    expires_at: float
    verify_ssl: bool | str = True
    timeout: float = 30.0
    status: str = "pending"
    error: str | None = None
    upn: str | None = None
    display_name: str | None = None
    done_event: threading.Event | None = None
    server: HTTPServer | None = None


class MicrosoftAuthManager:
    """Thread-safe Microsoft Entra ID OAuth 2.0 manager powered by MSAL Python.

    Uses ``msal.PublicClientApplication`` and ``msal.ConfidentialClientApplication``
    (explicitly disabling Windows Hello / WAM OS brokers via ``allow_broker=False``)
    with AES-256-GCM encrypted ``SerializableTokenCache`` persistence via
    ``soclens.settings_crypto``.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._token_cache: msal.SerializableTokenCache = msal.SerializableTokenCache()
        self._loaded_settings_path: Path | None = None
        self._app_cache: dict[tuple[Any, ...], msal.ClientApplication] = {}
        self._client_credential_tokens_meta: dict[tuple[str, ...], dict[str, Any]] = {}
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
        client_cert_path: str | None = None,
    ) -> tuple[str, ...]:
        eff_tenant = (tenant_id or "organizations").strip().lower() or "organizations"
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/").lower()
        cred_tag = _secret_fingerprint(client_secret) or _secret_fingerprint(client_cert_path)
        return (
            eff_host,
            eff_tenant,
            (client_id or "").strip(),
            cred_tag,
            (resource or "").strip().rstrip("/").lower(),
            (scope or "").strip(),
            (auth_mode or "").strip().lower(),
            (user_scope or "").strip().lower(),
        )

    @staticmethod
    def _msal_error_message(payload: Mapping[str, Any], *, action: str) -> str:
        err_code = str(payload.get("error") or "").strip()
        desc = str(payload.get("error_description") or payload.get("message") or "").strip()
        first_line = desc.splitlines()[0] if desc else ""
        if err_code and first_line:
            return f"Microsoft Entra ID {action} failed ({err_code}): {first_line[:350]}"
        if first_line:
            return f"Microsoft Entra ID {action} failed: {first_line[:350]}"
        if err_code:
            return f"Microsoft Entra ID {action} failed ({err_code})."
        return f"Microsoft Entra ID {action} failed."

    @staticmethod
    def _cache_paths() -> tuple[Path, Path]:
        settings_file = get_settings_path()
        cache_file = settings_file.parent / "msal_token_cache.enc"
        return settings_file, cache_file

    def _ensure_cache_loaded_locked(self) -> None:
        settings_file, cache_file = self._cache_paths()
        if self._loaded_settings_path != settings_file:
            self._token_cache = msal.SerializableTokenCache()
            self._app_cache.clear()
            self._client_credential_tokens_meta.clear()
            self._loaded_settings_path = settings_file
            if cache_file.is_file():
                try:
                    raw_env = json.loads(cache_file.read_text(encoding="utf-8"))
                    dec = decrypt_settings_envelope(
                        raw_env,
                        settings_path=settings_file,
                        allow_env_passphrase=True,
                    )
                    serialized = dec.get("msal_cache") if isinstance(dec, Mapping) else None
                    if isinstance(serialized, str) and serialized.strip():
                        self._token_cache.deserialize(serialized)
                except SettingsLockedError:
                    pass
                except Exception as exc:
                    logger.debug("Skipping unreadable encrypted MSAL token cache %s: %s", cache_file, exc)

    def _persist_cache_locked(self) -> None:
        if not self._token_cache.has_state_changed:
            return
        settings_file, cache_file = self._cache_paths()
        try:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            serialized = self._token_cache.serialize()
            envelope = encrypt_settings_payload(
                {"msal_cache": serialized},
                settings_path=settings_file,
            )
            payload_txt = json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            fd, tmp_name = tempfile.mkstemp(prefix=".msal_cache_", dir=str(cache_file.parent))
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(payload_txt)
                os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, cache_file)
            finally:
                if tmp_path.exists():
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass
        except SettingsLockedError:
            pass
        except Exception as exc:
            logger.debug("Unable to persist encrypted MSAL token cache %s: %s", cache_file, exc)

    def _build_msal_app_locked(
        self,
        *,
        authority_host: str,
        tenant_id: str,
        client_id: str,
        client_secret: str | None = None,
        client_cert_path: str | None = None,
        require_confidential: bool = False,
        allow_confidential: bool = True,
        session: requests.Session | None = None,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
    ) -> msal.ClientApplication:
        self._ensure_cache_loaded_locked()
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/")
        eff_tenant = (tenant_id or "organizations").strip() or "organizations"
        authority_url = f"{eff_host}/{eff_tenant}"
        eff_secret = (client_secret or "").strip() or None
        eff_cert = (client_cert_path or "").strip() or None

        credential: Any = None
        if allow_confidential and (eff_cert or eff_secret):
            credential = _load_client_cert_credential(eff_cert) if eff_cert else eff_secret

        if require_confidential and credential is None:
            raise RuntimeError(
                "MS Entra ID Client Secret or PEM Client Certificate is required for "
                "'entra_client_credentials'."
            )

        use_confidential = credential is not None
        cred_fp = _secret_fingerprint(eff_cert or eff_secret) if use_confidential else ""
        cache_key = (
            use_confidential,
            authority_url.lower(),
            client_id.strip(),
            cred_fp,
            str(verify_ssl),
        )
        if session is None and cache_key in self._app_cache:
            return self._app_cache[cache_key]

        http_client = _MsalHttpClient(
            session=session,
            verify_ssl=verify_ssl,
            timeout=timeout,
        )
        common_kw: dict[str, Any] = {
            "client_id": client_id.strip(),
            "authority": authority_url,
            "validate_authority": False,
            "instance_discovery": False,
            "allow_broker": False,
            "token_cache": self._token_cache,
            "http_client": http_client,
        }
        app: msal.ClientApplication
        if use_confidential:
            app = msal.ConfidentialClientApplication(client_credential=credential, **common_kw)
        else:
            app = msal.PublicClientApplication(**common_kw)
        if session is None:
            self._app_cache[cache_key] = app
        return app

    @staticmethod
    def _extract_account_identity(result: Mapping[str, Any]) -> tuple[str | None, str | None, str | None]:
        claims = result.get("id_token_claims")
        if not isinstance(claims, Mapping):
            tok = str(result.get("access_token") or "")
            claims = _inspect_jwt_claims(tok) if tok else {}
        upn = claims.get("upn") or claims.get("preferred_username") or claims.get("unique_name")
        name = claims.get("name")
        tid = claims.get("tid")
        return (
            str(upn).strip() if upn else None,
            str(name).strip() if name else None,
            str(tid).strip() if tid else None,
        )

    def _select_account_locked(
        self,
        app: msal.ClientApplication,
        *,
        preferred_account: str | None = None,
        authority_host: str = DEFAULT_MS_AUTHORITY_HOST,
        tenant_id: str = "",
    ) -> dict[str, Any] | None:
        accounts = app.get_accounts()
        if not accounts:
            return None
        if preferred_account and preferred_account.strip():
            needle = preferred_account.strip().lower()
            for acc in accounts:
                if str(acc.get("username") or "").strip().lower() == needle:
                    return dict(acc)
            for acc in accounts:
                if needle in str(acc.get("username") or "").strip().lower():
                    return dict(acc)
        eff_host = (urlsplit(authority_host or DEFAULT_MS_AUTHORITY_HOST).hostname or "").lower()
        eff_tid = (tenant_id or "").strip().lower()
        for acc in accounts:
            env = str(acc.get("environment") or "").lower()
            realm = str(acc.get("realm") or "").lower()
            if eff_host and env and eff_host != env:
                continue
            if eff_tid and eff_tid not in ("organizations", "common", "consumers") and realm and realm != eff_tid:
                continue
            return dict(acc)
        return dict(accounts[-1])

    def _resolve_msal_scopes(
        self,
        *,
        resource: str,
        scope: str,
        auth_mode: str,
        provider: str | None = None,
    ) -> list[str]:
        raw_scope = (scope or "").strip() or default_oauth_scope_for_resource(
            resource, auth_mode=auth_mode, provider=provider
        )
        scopes_out = _normalize_msal_scopes(raw_scope) or _normalize_msal_scopes(
            default_oauth_scope_for_resource(resource, auth_mode=auth_mode, provider=provider)
        )
        if (
            auth_mode != "entra_client_credentials"
            and resource.strip().rstrip("/").lower() == "https://graph.microsoft.com"
        ):
            return _short_graph_scopes(scopes_out, resource)
        return scopes_out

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
        client_cert_path: str | None = None,
        account: str | None = None,
        provider: str | None = None,
        force_refresh: bool = False,
        session: requests.Session | None = None,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
        error_cls: Callable[[str], Exception] = RuntimeError,
    ) -> str:
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/")
        eff_tenant = (tenant_id or "organizations").strip() or "organizations"
        eff_client = (client_id or "").strip()
        if not eff_client:
            raise error_cls(
                f"Microsoft Auth Mode '{auth_mode}' requires MS Entra ID App (Client) ID "
                "(SOCLENS_MS_COPILOT_CLIENT_ID). Configure Client ID & Tenant ID in Settings -> AI & LLM."
            )
        if auth_mode == "entra_client_credentials" and not (
            (client_secret or "").strip() or (client_cert_path or "").strip()
        ):
            raise error_cls(
                "MS Entra ID Client Secret (SOCLENS_MS_COPILOT_CLIENT_SECRET) or Client Cert PEM Path "
                "(SOCLENS_MS_COPILOT_CLIENT_CERT_PATH) is required for 'entra_client_credentials'. "
                "Use 'entra_interactive' or 'entra_device_code' for user sign-in without credentials."
            )

        msal_scopes = self._resolve_msal_scopes(
            resource=resource,
            scope=scope,
            auth_mode=auth_mode,
            provider=provider,
        )

        with self._lock:
            try:
                if auth_mode == "entra_client_credentials":
                    app = self._build_msal_app_locked(
                        authority_host=eff_host,
                        tenant_id=eff_tenant,
                        client_id=eff_client,
                        client_secret=client_secret,
                        client_cert_path=client_cert_path,
                        require_confidential=True,
                        allow_confidential=True,
                        session=session,
                        verify_ssl=verify_ssl,
                        timeout=timeout,
                    )
                    res = app.acquire_token_for_client(scopes=msal_scopes)
                    if not isinstance(res, dict) or "access_token" not in res:
                        msg = self._msal_error_message(
                            res if isinstance(res, Mapping) else {},
                            action="client_credentials",
                        )
                        raise error_cls(msg)
                    tok = str(res["access_token"])
                    self._persist_cache_locked()
                    key = self.build_cache_key(
                        authority_host=eff_host,
                        tenant_id=eff_tenant,
                        client_id=eff_client,
                        client_secret=client_secret,
                        client_cert_path=client_cert_path,
                        resource=resource,
                        scope=" ".join(msal_scopes),
                        auth_mode=auth_mode,
                        user_scope=user_scope,
                    )
                    jwt_info = inspect_jwt_expiry(tok)
                    self._client_credential_tokens_meta[key] = {
                        "expires_at": float(jwt_info["expires_at"])
                        if jwt_info["expires_at"] is not None
                        else (time.time() + float(res.get("expires_in") or 3600)),
                        "upn": jwt_info.get("upn"),
                        "tenant_id": eff_tenant,
                    }
                    return tok

                app = self._build_msal_app_locked(
                    authority_host=eff_host,
                    tenant_id=eff_tenant,
                    client_id=eff_client,
                    client_secret=client_secret,
                    client_cert_path=client_cert_path,
                    require_confidential=False,
                    allow_confidential=(auth_mode != "entra_device_code"),
                    session=session,
                    verify_ssl=verify_ssl,
                    timeout=timeout,
                )
            except Exception as exc:
                if isinstance(exc, RuntimeError) and error_cls is not RuntimeError:
                    raise error_cls(str(exc)) from exc
                if isinstance(exc, Exception) and not isinstance(exc, error_cls if isinstance(error_cls, type) else Exception):
                    raise error_cls(f"Microsoft Entra initialization failed: {exc}") from exc
                raise

            acc = self._select_account_locked(
                app,
                preferred_account=account,
                authority_host=eff_host,
                tenant_id=eff_tenant,
            )
            if acc is not None:
                res = app.acquire_token_silent(
                    msal_scopes,
                    account=acc,
                    force_refresh=force_refresh,
                )
                if not res and "graph.microsoft" in resource.lower():
                    short_scopes = _short_graph_scopes(msal_scopes, resource)
                    if short_scopes != msal_scopes:
                        res = app.acquire_token_silent(
                            short_scopes,
                            account=acc,
                            force_refresh=force_refresh,
                        )
                if isinstance(res, dict) and res.get("access_token"):
                    self._persist_cache_locked()
                    return str(res["access_token"])
                if isinstance(res, dict) and res.get("error"):
                    err_msg = self._msal_error_message(res, action="silent_refresh")
                    raise error_cls(
                        f"{MICROSOFT_AUTH_REQUIRED_TAG} {err_msg} Sign in again with Microsoft Entra ID."
                    )

        raise error_cls(
            f"{MICROSOFT_AUTH_REQUIRED_TAG} No active Microsoft Entra ID session for client '{eff_client}'. "
            "Sign in with Microsoft in Settings -> AI & LLM (or click 'Sign in with Microsoft' in chat, "
            "or run `soclens llm auth login`)."
        )

    def start_device_code_flow(
        self,
        *,
        authority_host: str,
        tenant_id: str,
        client_id: str,
        client_secret: str | None = None,
        client_cert_path: str | None = None,
        resource: str = "https://graph.microsoft.com",
        scope: str = "",
        user_scope: str = "",
        provider: str | None = None,
        session: requests.Session | None = None,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/")
        eff_tenant = (tenant_id or "organizations").strip() or "organizations"
        eff_client = (client_id or "").strip()
        if not eff_client:
            raise RuntimeError("MS Entra ID App (Client) ID is required for Device Code sign-in.")
        msal_scopes = self._resolve_msal_scopes(
            resource=resource,
            scope=scope,
            auth_mode="entra_device_code",
            provider=provider,
        )
        with self._lock:
            app = self._build_msal_app_locked(
                authority_host=eff_host,
                tenant_id=eff_tenant,
                client_id=eff_client,
                client_secret=None,
                client_cert_path=None,
                require_confidential=False,
                allow_confidential=False,
                session=session,
                verify_ssl=verify_ssl,
                timeout=timeout,
            )
            msal_flow = app.initiate_device_flow(scopes=msal_scopes)
        if not isinstance(msal_flow, dict) or "user_code" not in msal_flow:
            msg = self._msal_error_message(
                msal_flow if isinstance(msal_flow, Mapping) else {},
                action="device_code",
            )
            raise RuntimeError(msg)
        flow_id = secrets.token_urlsafe(16)
        expires_in = float(msal_flow.get("expires_in") or 900)
        expires_at = float(msal_flow.get("expires_at") or (time.time() + expires_in))
        flow_obj = _PendingDeviceCodeFlow(
            flow_id=flow_id,
            authority_url=f"{eff_host}/{eff_tenant}",
            tenant_id=eff_tenant,
            client_id=eff_client,
            client_secret=client_secret,
            client_cert_path=client_cert_path,
            resource=resource,
            scopes=tuple(msal_scopes),
            user_scope=user_scope,
            msal_flow=msal_flow,
            verify_ssl=verify_ssl,
            timeout=timeout,
            expires_at=expires_at,
        )
        with self._lock:
            self._device_flows[flow_id] = flow_obj
        return {
            "flow_id": flow_id,
            "user_code": str(msal_flow["user_code"]),
            "verification_uri": str(msal_flow.get("verification_uri") or ""),
            "verification_uri_complete": msal_flow.get("verification_uri_complete"),
            "interval": float(msal_flow.get("interval") or 5.0),
            "expires_in": int(expires_in),
            "message": str(msal_flow.get("message") or ""),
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

        with self._lock:
            eff_host, _, _ = flow.authority_url.rpartition("/")
            app = self._build_msal_app_locked(
                authority_host=eff_host or DEFAULT_MS_AUTHORITY_HOST,
                tenant_id=flow.tenant_id,
                client_id=flow.client_id,
                client_secret=None,
                client_cert_path=None,
                require_confidential=False,
                allow_confidential=False,
                session=session,
                verify_ssl=flow.verify_ssl,
                timeout=timeout,
            )
            res = app.acquire_token_by_device_flow(
                flow.msal_flow,
                exit_condition=lambda _f: True,
            )

        if isinstance(res, dict) and res.get("access_token"):
            with self._lock:
                self._persist_cache_locked()
                self._device_flows.pop(flow_id, None)
            upn, display_name, tid = self._extract_account_identity(res)
            exp_ts = time.time() + float(res.get("expires_in") or 3600)
            jwt_info = inspect_jwt_expiry(str(res["access_token"]))
            if jwt_info["expires_at"] is not None:
                exp_ts = float(jwt_info["expires_at"])
            return {
                "status": "authenticated",
                "upn": upn,
                "display_name": display_name,
                "tenant_id": tid or flow.tenant_id,
                "expires_at": exp_ts,
                "expires_in_seconds": max(0, int(exp_ts - time.time())),
                "resource": flow.resource,
                "scope": " ".join(flow.scopes),
            }

        err_code = str((res or {}).get("error") or "").strip().lower() if isinstance(res, dict) else ""
        if err_code in ("authorization_pending", "slow_down"):
            return {
                "status": "pending",
                "interval": float(flow.msal_flow.get("interval") or 5.0),
            }
        if err_code == "expired_token":
            with self._lock:
                self._device_flows.pop(flow_id, None)
            return {"status": "expired", "error": "Device code expired before sign-in completed."}

        with self._lock:
            self._device_flows.pop(flow_id, None)
        return {
            "status": "error",
            "error": self._msal_error_message(
                res if isinstance(res, Mapping) else {},
                action="device_code_token",
            ),
        }

    def start_interactive_pkce_flow(
        self,
        *,
        authority_host: str,
        tenant_id: str,
        client_id: str,
        client_secret: str | None = None,
        client_cert_path: str | None = None,
        resource: str = "https://graph.microsoft.com",
        scope: str = "",
        user_scope: str = "",
        account_hint: str | None = None,
        provider: str | None = None,
        session: requests.Session | None = None,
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
        msal_scopes = self._resolve_msal_scopes(
            resource=resource,
            scope=scope,
            auth_mode="entra_interactive",
            provider=provider,
        )

        flow_id = secrets.token_urlsafe(16)
        done_event = threading.Event()
        manager_ref = self
        server: HTTPServer | None = None

        class _PKCECallbackHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _process_params(self, raw_params: dict[str, str]) -> None:
                err_param = str(raw_params.get("error") or "").strip()
                err_desc = str(raw_params.get("error_description") or "").strip()
                if err_param:
                    msg = f"Microsoft sign-in failed ({err_param}): {err_desc or err_param}"
                    manager_ref._finish_interactive_flow(flow_id, error=msg)
                    self._send_html(False, msg)
                    return
                if not raw_params.get("code"):
                    msg = "Missing authorization code in Microsoft callback."
                    manager_ref._finish_interactive_flow(flow_id, error=msg)
                    self._send_html(False, msg)
                    return
                try:
                    info = manager_ref.complete_interactive_pkce_code(
                        flow_id=flow_id,
                        auth_response=raw_params,
                        session=session,
                        verify_ssl=verify_ssl,
                        timeout=timeout,
                    )
                    who = info.get("upn") or "your Microsoft account"
                    self._send_html(
                        True,
                        f"Signed in as {who}. You may close this window and return to SOCLens.",
                    )
                except Exception as exc:
                    err_str = str(exc)
                    manager_ref._finish_interactive_flow(flow_id, error=err_str)
                    self._send_html(False, err_str)

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlsplit(self.path)
                if parsed.path not in ("/callback", "/"):
                    self.send_response(404)
                    self.end_headers()
                    return
                qs = parse_qs(parsed.query)
                flat = {k: str(v[0]) for k, v in qs.items() if v}
                self._process_params(flat)

            def do_POST(self) -> None:  # noqa: N802
                parsed = urlsplit(self.path)
                if parsed.path not in ("/callback", "/"):
                    self.send_response(404)
                    self.end_headers()
                    return
                try:
                    length = max(0, min(int(self.headers.get("Content-Length") or 0), 65536))
                except ValueError:
                    length = 0
                raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
                qs = parse_qs(raw_body)
                flat = {k: str(v[0]) for k, v in qs.items() if v}
                self._process_params(flat)

            def _send_html(self, ok_html: bool, status_msg: str) -> None:
                safe_msg = html_lib.escape(status_msg)
                title = "SOCLens Microsoft Auth Complete" if ok_html else "SOCLens Microsoft Auth Error"
                auto_close = (
                    "<script>if(window.opener){setTimeout(function(){window.close();},900);}</script>"
                    if ok_html
                    else ""
                )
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

        if redirect_uri_override:
            redirect_uri = redirect_uri_override
        else:
            server = HTTPServer(("127.0.0.1", 0), _PKCECallbackHandler)
            server.timeout = 1.0
            port = int(server.server_address[1])
            redirect_uri = f"http://localhost:{port}/callback"

        with self._lock:
            app = self._build_msal_app_locked(
                authority_host=eff_host,
                tenant_id=eff_tenant,
                client_id=eff_client,
                client_secret=client_secret,
                client_cert_path=client_cert_path,
                require_confidential=False,
                allow_confidential=True,
                session=session,
                verify_ssl=verify_ssl,
                timeout=timeout,
            )
            with warnings.catch_warnings():
                warnings.filterwarnings("ignore", message=".*form_post.*")
                msal_flow = app.initiate_auth_code_flow(
                    scopes=msal_scopes,
                    redirect_uri=redirect_uri,
                    login_hint=(account_hint or "").strip() or None,
                    response_mode="query",
                )

        if not isinstance(msal_flow, dict) or not msal_flow.get("auth_uri"):
            if server is not None:
                try:
                    server.server_close()
                except Exception:
                    pass
            raise RuntimeError(
                self._msal_error_message(
                    msal_flow if isinstance(msal_flow, Mapping) else {},
                    action="auth_code_init",
                )
            )

        now = time.time()
        expires_at = now + max(30.0, float(wait_timeout))
        pending = _PendingInteractiveFlow(
            flow_id=flow_id,
            authority_url=f"{eff_host}/{eff_tenant}",
            tenant_id=eff_tenant,
            client_id=eff_client,
            client_secret=client_secret,
            client_cert_path=client_cert_path,
            resource=resource,
            scopes=tuple(msal_scopes),
            user_scope=user_scope,
            msal_flow=msal_flow,
            redirect_uri=redirect_uri,
            expires_at=expires_at,
            verify_ssl=verify_ssl,
            timeout=timeout,
            done_event=done_event,
            server=server,
        )
        with self._lock:
            self._interactive_flows[flow_id] = pending

        if server is not None:
            def _serve_loop() -> None:
                try:
                    while not done_event.is_set() and time.time() < expires_at:
                        server.handle_request()
                except Exception:
                    pass
                finally:
                    try:
                        server.server_close()
                    except Exception:
                        pass

            threading.Thread(
                target=_serve_loop,
                daemon=True,
                name=f"soclens-msal-cb-{flow_id[:8]}",
            ).start()

        auth_url = str(msal_flow["auth_uri"])
        if open_browser:
            try:
                webbrowser.open(auth_url)
            except Exception as exc:
                logger.warning("Failed to open default browser for Entra PKCE sign-in: %s", exc)

        if wait:
            done_event.wait(timeout=max(5.0, float(wait_timeout)))
            polled = self.poll_interactive_pkce_flow(flow_id)
            if polled.get("status") == "error":
                raise RuntimeError(str(polled.get("error") or "Interactive MSAL sign-in failed."))
            if polled.get("status") != "authenticated":
                raise RuntimeError("Timed out waiting for Microsoft Interactive PKCE sign-in.")
            return polled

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
        code: str | None = None,
        auth_response: Mapping[str, str] | None = None,
        session: requests.Session | None = None,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        with self._lock:
            flow = self._interactive_flows.get(flow_id)
        if flow is None:
            raise RuntimeError("Microsoft interactive sign-in session not found or expired.")

        eff_response: dict[str, str] = dict(auth_response) if auth_response else {}
        if code and not eff_response.get("code"):
            eff_response["code"] = code
        if "state" not in eff_response and flow.msal_flow.get("state"):
            eff_response["state"] = str(flow.msal_flow["state"])

        with self._lock:
            eff_host, _, _ = flow.authority_url.rpartition("/")
            app = self._build_msal_app_locked(
                authority_host=eff_host or DEFAULT_MS_AUTHORITY_HOST,
                tenant_id=flow.tenant_id,
                client_id=flow.client_id,
                client_secret=flow.client_secret,
                client_cert_path=flow.client_cert_path,
                require_confidential=False,
                allow_confidential=True,
                session=session,
                verify_ssl=verify_ssl,
                timeout=timeout,
            )
            try:
                res = app.acquire_token_by_auth_code_flow(
                    flow.msal_flow,
                    auth_response=eff_response,
                )
            except Exception as exc:
                self._finish_interactive_flow(flow_id, error=str(exc))
                raise RuntimeError(str(exc)) from exc

            if not isinstance(res, dict) or "access_token" not in res:
                msg = self._msal_error_message(
                    res if isinstance(res, Mapping) else {},
                    action="authorization_code",
                )
                self._finish_interactive_flow(flow_id, error=msg)
                raise RuntimeError(msg)

            self._persist_cache_locked()
            upn, display_name, tid = self._extract_account_identity(res)
            exp_ts = time.time() + float(res.get("expires_in") or 3600)
            jwt_info = inspect_jwt_expiry(str(res["access_token"]))
            if jwt_info["expires_at"] is not None:
                exp_ts = float(jwt_info["expires_at"])

            flow.status = "authenticated"
            flow.error = None
            flow.upn = upn
            flow.display_name = display_name
            if flow.done_event is not None:
                flow.done_event.set()
            return {
                "status": "authenticated",
                "upn": upn,
                "display_name": display_name,
                "tenant_id": tid or flow.tenant_id,
                "expires_at": exp_ts,
                "expires_in_seconds": max(0, int(exp_ts - time.time())),
                "resource": flow.resource,
                "scope": " ".join(flow.scopes),
            }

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
                st = self.get_status(
                    authority_host=flow.authority_url.rpartition("/")[0],
                    tenant_id=flow.tenant_id,
                    client_id=flow.client_id,
                    client_secret=flow.client_secret,
                    client_cert_path=flow.client_cert_path,
                    resource=flow.resource,
                    scope=" ".join(flow.scopes),
                    auth_mode="entra_interactive",
                    account=flow.upn,
                )
                res.update(
                    {
                        "upn": flow.upn or st.get("upn"),
                        "display_name": flow.display_name or st.get("display_name"),
                        "tenant_id": st.get("tenant_id") or flow.tenant_id,
                        "expires_at": st.get("expires_at"),
                        "expires_in_seconds": st.get("expires_in_seconds", 0),
                        "resource": flow.resource,
                        "scope": " ".join(flow.scopes),
                    }
                )
            return res

    def list_accounts(
        self,
        *,
        client_id: str = "",
        authority_host: str = DEFAULT_MS_AUTHORITY_HOST,
    ) -> list[dict[str, str]]:
        """List Microsoft Entra accounts currently cached in MSAL's encrypted cache."""
        with self._lock:
            self._ensure_cache_loaded_locked()
            raw_accounts = list(
                self._token_cache.search(msal.TokenCache.CredentialType.ACCOUNT)
            )
            eff_host = (urlsplit(authority_host or DEFAULT_MS_AUTHORITY_HOST).hostname or "").lower()
            out: list[dict[str, str]] = []
            seen: set[str] = set()
            for acc in raw_accounts:
                if not isinstance(acc, Mapping):
                    continue
                env = str(acc.get("environment") or "").lower()
                if eff_host and env and eff_host != env:
                    continue
                uname = str(acc.get("username") or "").strip()
                hid = str(acc.get("home_account_id") or "").strip()
                dedupe_key = uname.lower() or hid
                if not dedupe_key or dedupe_key in seen:
                    continue
                seen.add(dedupe_key)
                out.append(
                    {
                        "username": uname,
                        "display_name": str(acc.get("name") or "").strip(),
                        "home_account_id": hid,
                        "local_account_id": str(acc.get("local_account_id") or "").strip(),
                        "tenant_id": str(acc.get("realm") or "").strip(),
                        "environment": str(acc.get("environment") or "").strip(),
                    }
                )
            _ = client_id
            return out

    def remove_account(self, username: str) -> int:
        """Remove cached tokens for a single Entra UPN and update encrypted cache."""
        needle = (username or "").strip().lower()
        if not needle:
            return 0
        with self._lock:
            self._ensure_cache_loaded_locked()
            raw_accounts = list(
                self._token_cache.search(msal.TokenCache.CredentialType.ACCOUNT)
            )
            removed = 0
            for acc in raw_accounts:
                if isinstance(acc, Mapping) and str(acc.get("username") or "").strip().lower() == needle:
                    self._token_cache.remove_account(dict(acc))
                    removed += 1
            if removed:
                self._persist_cache_locked()
            return removed

    def get_status(
        self,
        *,
        authority_host: str = DEFAULT_MS_AUTHORITY_HOST,
        tenant_id: str = "",
        client_id: str = "",
        client_secret: str | None = None,
        client_cert_path: str | None = None,
        resource: str = "https://graph.microsoft.com",
        scope: str = "",
        auth_mode: str = "token",
        user_scope: str = "",
        account: str | None = None,
        provider: str | None = None,
    ) -> dict[str, Any]:
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/")
        eff_tenant = (tenant_id or "organizations").strip() or "organizations"
        eff_client = (client_id or "").strip()
        msal_scopes = self._resolve_msal_scopes(
            resource=resource,
            scope=scope,
            auth_mode=auth_mode,
            provider=provider,
        )

        with self._lock:
            self._ensure_cache_loaded_locked()
            now = time.time()
            accounts = self.list_accounts(client_id=eff_client, authority_host=eff_host)
            _, cache_file = self._cache_paths()

            pending_interactive = [
                {
                    "flow_id": f.flow_id,
                    "status": f.status,
                    "error": f.error,
                    "expires_in": max(0, int(f.expires_at - now)),
                }
                for f in self._interactive_flows.values()
                if f.user_scope.lower() == (user_scope or "").strip().lower() and f.expires_at > now
            ]

            access_tokens = list(
                self._token_cache.search(
                    msal.TokenCache.CredentialType.ACCESS_TOKEN,
                    query={"client_id": eff_client} if eff_client else None,
                )
            )
            refresh_tokens = list(
                self._token_cache.search(
                    msal.TokenCache.CredentialType.REFRESH_TOKEN,
                    query={"client_id": eff_client} if eff_client else None,
                )
            )

            best_at: Mapping[str, Any] | None = None
            best_exp = 0.0
            pref_acc = (account or "").strip().lower()
            matching_account: dict[str, str] | None = None
            for acc in accounts:
                if pref_acc and acc["username"].lower() == pref_acc:
                    matching_account = acc
                    break
            if matching_account is None and accounts:
                matching_account = accounts[-1]

            wanted_hids = {matching_account["home_account_id"]} if matching_account else set()
            scope_tokens = {s.lower().rsplit("/", 1)[-1] for s in msal_scopes}

            for at in access_tokens:
                if not isinstance(at, Mapping):
                    continue
                if wanted_hids and str(at.get("home_account_id") or "") not in wanted_hids:
                    if auth_mode != "entra_client_credentials":
                        continue
                at_target = {t.lower().rsplit("/", 1)[-1] for t in str(at.get("target") or "").split()}
                if scope_tokens and at_target and not (scope_tokens & at_target) and ".default" not in at_target:
                    continue
                try:
                    exp_val = float(at.get("expires_on") or 0)
                except (TypeError, ValueError):
                    exp_val = 0.0
                if exp_val >= best_exp:
                    best_exp = exp_val
                    best_at = at

            has_rt = False
            for rt in refresh_tokens:
                if isinstance(rt, Mapping):
                    if not wanted_hids or str(rt.get("home_account_id") or "") in wanted_hids:
                        has_rt = True
                        break

            rem = max(0, int(best_exp - now)) if best_exp > 0 else 0
            signed_in = (rem > 60) or (has_rt and auth_mode in ("entra_interactive", "entra_device_code"))

            cc_meta: dict[str, Any] | None = None
            if auth_mode == "entra_client_credentials":
                cc_key = self.build_cache_key(
                    authority_host=eff_host,
                    tenant_id=eff_tenant,
                    client_id=eff_client,
                    client_secret=client_secret,
                    client_cert_path=client_cert_path,
                    resource=resource,
                    scope=" ".join(msal_scopes),
                    auth_mode=auth_mode,
                    user_scope=user_scope,
                )
                cc_meta = self._client_credential_tokens_meta.get(cc_key)
                if not signed_in and cc_meta and float(cc_meta.get("expires_at") or 0) > (now + 60.0):
                    signed_in = True
                    best_exp = float(cc_meta["expires_at"])
                    rem = max(0, int(best_exp - now))

            best_at_upn: str | None = None
            if isinstance(best_at, Mapping) and best_at.get("secret"):
                raw_upn = inspect_jwt_expiry(str(best_at.get("secret") or "")).get("upn")
                best_at_upn = str(raw_upn) if raw_upn else None

            upn = (
                matching_account["username"]
                if matching_account and matching_account["username"]
                else ((cc_meta.get("upn") if cc_meta else None) or best_at_upn)
            )
            display_name = (
                matching_account["display_name"]
                if matching_account and matching_account["display_name"]
                else None
            )
            resolved_tid = (
                (best_at.get("realm") if isinstance(best_at, Mapping) else None)
                or (matching_account["tenant_id"] if matching_account else None)
                or (eff_tenant if eff_tenant != "organizations" else None)
            )
            return {
                "signed_in": bool(signed_in),
                "auth_mode": auth_mode,
                "auth_library": "msal",
                "msal_version": msal.__version__,
                "persistent_cache": True,
                "persistent_cache_exists": cache_file.is_file(),
                "resource": resource,
                "scope": " ".join(msal_scopes),
                "upn": upn,
                "display_name": display_name,
                "tenant_id": str(resolved_tid) if resolved_tid else None,
                "expires_at": best_exp if best_exp > 0 else None,
                "expires_in_seconds": rem,
                "has_refresh_token": bool(has_rt),
                "accounts": accounts,
                "pending_interactive": pending_interactive[-1] if pending_interactive else None,
            }

    def clear_cache(self, *, user_scope: str | None = None) -> int:
        with self._lock:
            _ = user_scope
            self._ensure_cache_loaded_locked()
            cnt = len(list(self._token_cache.search(msal.TokenCache.CredentialType.ACCESS_TOKEN)))
            cnt += len(self._client_credential_tokens_meta)
            self._token_cache = msal.SerializableTokenCache()
            self._app_cache.clear()
            self._client_credential_tokens_meta.clear()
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
            _, cache_file = self._cache_paths()
            if cache_file.is_file():
                try:
                    cache_file.unlink()
                except OSError:
                    pass
            return cnt


_MS_AUTH_MANAGER = MicrosoftAuthManager()


def get_microsoft_auth_manager() -> MicrosoftAuthManager:
    """Return the process-wide thread-safe ``MicrosoftAuthManager`` singleton."""
    return _MS_AUTH_MANAGER


def clear_microsoft_auth_cache(*, user_scope: str | None = None) -> int:
    """Clear cached in-memory and encrypted-disk Microsoft Entra ID OAuth tokens."""
    return _MS_AUTH_MANAGER.clear_cache(user_scope=user_scope)


class CopilotTokenResolver:
    """Resolves Microsoft Bearer tokens via static token, Azure/Power Platform CLI, or MSAL Entra ID."""

    def __init__(
        self,
        *,
        auth_mode: str = "token",
        bearer_token: str | None = None,
        resource: str = "https://graph.microsoft.com",
        tenant_id: str = "",
        client_id: str = "",
        client_secret: str | None = None,
        client_cert_path: str | None = None,
        account: str | None = None,
        provider: str | None = None,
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
        self.client_cert_path = (client_cert_path or "").strip() or None
        self.account = (account or "").strip() or None
        self.provider = (provider or "").strip().lower() or None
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
        provider: str | None = None,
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
            client_cert_path=config.ms_client_cert_path,
            account=config.ms_account,
            provider=provider or config.provider,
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
        if self.auth_mode in (
            "az_cli",
            "pac_cli",
            "entra_interactive",
            "entra_device_code",
            "entra_client_credentials",
        ):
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
            if self.auth_mode == "entra_client_credentials" and not raw.endswith("/.default"):
                if raw.startswith(("http://", "https://", "api://")):
                    base = raw if raw.count("/") <= 2 else raw.rsplit("/", 1)[0]
                    return f"{base.rstrip('/')}/.default"
            return raw
        if self.oauth_scope:
            return self.oauth_scope
        return default_oauth_scope_for_resource(
            self.resource,
            auth_mode=self.auth_mode,
            provider=self.provider,
        )

    def get_token(
        self,
        *,
        error_cls: Callable[[str], Exception] = RuntimeError,
        scope_override: str | None = None,
        resource_override: str | None = None,
        force_refresh: bool = False,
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
                client_cert_path=self.client_cert_path,
                account=self.account,
                provider=self.provider,
                resource=target_resource,
                scope=self.resolved_scope(scope_override),
                user_scope=self.user_scope,
                force_refresh=force_refresh,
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
                client_cert_path=self.client_cert_path,
                resource=self.resource,
                scope=self.resolved_scope(),
                auth_mode=self.auth_mode,
                user_scope=self.user_scope,
                account=self.account,
                provider=self.provider,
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

    @staticmethod
    def _emit_callback(cb: Callable[[str], None] | None, text: str) -> None:
        if cb is None or not text:
            return
        try:
            cb(str(text))
        except Exception:
            pass

    def _emit_delta_with_think_filter(
        self,
        chunk: str,
        *,
        splitter: _StreamThinkSplitter,
        stream_callback: Callable[[str], None] | None,
        thinking_callback: Callable[[str], None] | None,
        seen_thinking: set[str] | None = None,
        thinking_acc: list[str] | None = None,
    ) -> str:
        vis, think = splitter.feed(chunk)
        if think:
            if seen_thinking is not None:
                t_clean = think.strip()
                if t_clean and t_clean not in seen_thinking:
                    seen_thinking.add(t_clean)
            if thinking_acc is not None:
                thinking_acc.append(think)
            self._emit_callback(thinking_callback, think)
        if vis and stream_callback is not None:
            self._emit_callback(stream_callback, vis)
        return vis

    def _flush_think_filter(
        self,
        *,
        splitter: _StreamThinkSplitter,
        stream_callback: Callable[[str], None] | None,
        thinking_callback: Callable[[str], None] | None,
        thinking_acc: list[str] | None = None,
    ) -> str:
        vis, think = splitter.flush()
        if think:
            if thinking_acc is not None:
                thinking_acc.append(think)
            self._emit_callback(thinking_callback, think)
        if vis and stream_callback is not None:
            self._emit_callback(stream_callback, vis)
        return vis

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
                with cancellable_http_call(self._stop_event):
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
            except (requests.ConnectionError, requests.Timeout, OSError) as exc:
                self._check_cancelled(url)
                last_exc = exc
                if attempt < self.max_retries:
                    self._wait_or_cancel(self.backoff_base * (2**attempt), url)
                    continue
                raise self._make_conn_error(
                    f"Failed to connect to {self.provider_name} at {url}: {exc}",
                    provider=self.provider_name,
                    endpoint=url,
                ) from exc
            except (requests.RequestException, urllib3.exceptions.HTTPError) as exc:
                self._check_cancelled(url)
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
                try:
                    with cancellable_http_call(self._stop_event, response=response):
                        detail = _extract_http_error(response)
                except Exception:
                    self._check_cancelled(url)
                    detail = f"HTTP {response.status_code}"
                status = response.status_code
                response.close()
                self._check_cancelled(url)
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

    def _request_with_token_retry(
        self,
        method: str,
        url: str,
        *,
        headers_fn: Callable[[bool], dict[str, str]],
        token_resolver: CopilotTokenResolver,
        auth_active: bool = True,
        json_payload: dict[str, Any] | None = None,
        stream: bool = False,
        timeout: float | None = None,
    ) -> requests.Response:
        """Issue request and retry once with ``force_refresh=True`` on HTTP 401 for Entra MSAL modes."""
        self._check_cancelled(url)
        try:
            with cancellable_http_call(self._stop_event):
                req_headers = headers_fn(False)
            self._check_cancelled(url)
            return self._request(
                method,
                url,
                headers=req_headers,
                json_payload=json_payload,
                stream=stream,
                timeout=timeout,
            )
        except Exception as exc:
            self._check_cancelled(url)
            if (
                auth_active
                and getattr(exc, "status_code", None) == 401
                and token_resolver.auth_mode
                in ("entra_interactive", "entra_device_code", "entra_client_credentials")
            ):
                with cancellable_http_call(self._stop_event):
                    retry_headers = headers_fn(True)
                self._check_cancelled(url)
                return self._request(
                    method,
                    url,
                    headers=retry_headers,
                    json_payload=json_payload,
                    stream=stream,
                    timeout=timeout,
                )
            raise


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
            provider="m365_copilot",
        )

    def _headers(
        self,
        *,
        accept: str = "application/json",
        force_refresh: bool = False,
    ) -> dict[str, str]:
        if self.token_resolver.auth_mode == "entra_client_credentials":
            raise self._make_error(
                "Microsoft 365 Copilot Chat API requires delegated Microsoft Entra user sign-in "
                "(app-only 'entra_client_credentials' is not supported by Graph /copilot/conversations). "
                "Switch MS Copilot Auth Mode to 'entra_interactive' or 'entra_device_code' and sign in.",
                provider=self.provider_name,
                endpoint=self.graph_base_url,
            )
        token = self.token_resolver.get_token(
            force_refresh=force_refresh,
            error_cls=lambda msg: self._make_error(
                msg, provider=self.provider_name, endpoint=self.graph_base_url
            ),
        )
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": accept,
            "User-Agent": _USER_AGENT,
        }

    def _request_with_msal_retry(
        self,
        method: str,
        url: str,
        *,
        accept: str = "application/json",
        json_payload: dict[str, Any] | None = None,
        stream: bool = False,
        timeout: float | None = None,
    ) -> requests.Response:
        return self._request_with_token_retry(
            method,
            url,
            headers_fn=lambda force_refresh: self._headers(
                accept=accept, force_refresh=force_refresh
            ),
            token_resolver=self.token_resolver,
            json_payload=json_payload,
            stream=stream,
            timeout=timeout,
        )

    def check_connection(self) -> dict[str, Any]:
        """Validate Graph token and probe ``/me`` (gracefully handles minimal token scopes)."""
        try:
            url = f"{self.graph_base_url}/me"
            resp = self._request_with_msal_retry(
                "GET", url, timeout=min(20.0, self.config.timeout)
            )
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
        resp = self._request_with_msal_retry("POST", url, json_payload={})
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
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
        model_label: str = "M365 Copilot Chat",
    ) -> dict[str, Any]:
        self._emit_callback(
            status_callback, "Authenticating & connecting to Microsoft 365 Copilot…"
        )
        conv_id = (conversation_id or self.conversation_id or "").strip()
        if not conv_id:
            self._emit_callback(status_callback, "Starting Microsoft 365 Copilot conversation…")
            conv_id = self.start_conversation()
        else:
            self.conversation_id = conv_id

        tz_name = get_active_timezone() or "UTC"
        payload: dict[str, Any] = {
            "message": {"text": text},
            "locationHint": {"timeZone": tz_name},
            "contextualResources": {
                "webContext": {"isWebEnabled": bool(self.config.ms_web_grounding)}
            },
        }

        if stream_callback is not None:
            self._emit_callback(status_callback, "Streaming Microsoft 365 Copilot response…")
            url = f"{self.graph_base_url}/copilot/conversations/{conv_id}/chatOverStream"
            resp = self._request_with_msal_retry(
                "POST",
                url,
                accept="text/event-stream",
                json_payload=payload,
                stream=True,
            )
            try:
                out = self._consume_sse(
                    resp,
                    conv_id=conv_id,
                    url=url,
                    stream_callback=stream_callback,
                    thinking_callback=thinking_callback,
                    status_callback=status_callback,
                    model_label=model_label,
                )
                self._check_cancelled(url)
                return out
            finally:
                resp.close()

        self._emit_callback(status_callback, "Waiting on Microsoft 365 Copilot response…")
        url = f"{self.graph_base_url}/copilot/conversations/{conv_id}/chat"
        resp = self._request_with_msal_retry("POST", url, json_payload=payload)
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

        content_raw = extract_m365_reply_text(data) if isinstance(data, dict) else ""
        content, think_txt = _split_think_tags(content_raw)
        if think_txt:
            self._emit_callback(thinking_callback, think_txt)
        thinking_only = bool(think_txt and not content.strip())
        transitional_only = bool(content.strip() and is_transitional_copilot_text(content))
        out: dict[str, Any] = {
            "content": content,
            "model": model_label,
            "provider": self.provider_name,
            "conversation_id": conv_id,
            "done": not (thinking_only or transitional_only),
            "raw": data,
        }
        if think_txt:
            out["thinking"] = think_txt
        if thinking_only:
            out["thinking_only"] = True
        if transitional_only:
            out["transitional_only"] = True
        return out

    def _consume_sse(
        self,
        response: requests.Response,
        *,
        conv_id: str,
        url: str,
        stream_callback: Callable[[str], None],
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
        model_label: str,
    ) -> dict[str, Any]:
        last_full_text = ""
        vis_chunks: list[str] = []
        think_chunks: list[str] = []
        seen_hints: set[str] = set()
        raw_events: list[dict[str, Any]] = []
        done = True
        start_ts = time.monotonic()
        last_hb = start_ts
        think_splitter = _StreamThinkSplitter()
        sse_event_name = ""

        for raw_line in iter_cancellable_lines(response, self._stop_event):
            if self._stop_event.is_set():
                done = False
                break
            now_mono = time.monotonic()
            if not vis_chunks and (now_mono - last_hb) >= 4.0:
                last_hb = now_mono
                self._emit_callback(
                    status_callback,
                    f"Waiting on Microsoft 365 Copilot stream ({int(now_mono - start_ts)}s elapsed)…",
                )
            if raw_line is None:
                continue
            line = (
                raw_line.decode("utf-8", errors="replace")
                if isinstance(raw_line, bytes)
                else raw_line
            )
            stripped = line.strip()
            if not stripped:
                sse_event_name = ""
                continue
            if stripped.startswith(":"):
                continue
            if stripped.startswith("event:"):
                sse_event_name = stripped[6:].strip().lower()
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
            ev_type = str(event.get("type") or sse_event_name or "").strip().lower()
            if ev_type == "typing":
                self._emit_callback(status_callback, "Microsoft 365 Copilot is formulating response…")
                hint_txt = str(event.get("text") or "").strip()
                if hint_txt and hint_txt not in seen_hints:
                    seen_hints.add(hint_txt)
                    think_chunks.append(hint_txt)
                    self._emit_callback(thinking_callback, hint_txt)
                continue
            if ev_type in ("trace", "event"):
                trace_lbl, _ = _extract_trace_thinking_text(event)
                if trace_lbl and trace_lbl not in seen_hints:
                    seen_hints.add(trace_lbl)
                    think_chunks.append(trace_lbl)
                    self._emit_callback(thinking_callback, trace_lbl)
                    self._emit_callback(status_callback, f"M365 Copilot: {trace_lbl[:160]}")
                continue
            stream_type, _, _ = _extract_activity_stream_meta(event)
            full = extract_m365_reply_text(event)
            if stream_type == "informative":
                if full and full not in seen_hints:
                    seen_hints.add(full)
                    think_chunks.append(full)
                    self._emit_callback(thinking_callback, full)
                    self._emit_callback(status_callback, full[:180])
                continue
            if full:
                if full.startswith(last_full_text):
                    delta = full[len(last_full_text) :]
                    last_full_text = full
                else:
                    delta = full
                    last_full_text = last_full_text + delta
                if delta:
                    vis_delta = self._emit_delta_with_think_filter(
                        delta,
                        splitter=think_splitter,
                        stream_callback=stream_callback,
                        thinking_callback=thinking_callback,
                        thinking_acc=think_chunks,
                    )
                    if vis_delta:
                        vis_chunks.append(vis_delta)

        if self._stop_event.is_set():
            done = False
        flushed_vis = self._flush_think_filter(
            splitter=think_splitter,
            stream_callback=stream_callback,
            thinking_callback=thinking_callback,
            thinking_acc=think_chunks,
        )
        if flushed_vis:
            vis_chunks.append(flushed_vis)

        visible_full, extra_think = _split_think_tags(last_full_text)
        final_content = visible_full or "".join(vis_chunks)
        if extra_think and extra_think not in "\n".join(think_chunks):
            think_chunks.append(extra_think)
        combined_think = "\n".join(t.strip() for t in think_chunks if t and t.strip()).strip()
        thinking_only = bool(combined_think and not final_content.strip())
        transitional_only = bool(final_content.strip() and is_transitional_copilot_text(final_content))
        out: dict[str, Any] = {
            "content": final_content,
            "model": model_label,
            "provider": self.provider_name,
            "conversation_id": conv_id,
            "done": False if (thinking_only or transitional_only) else done,
            "raw": raw_events,
        }
        if combined_think:
            out["thinking"] = combined_think
        if thinking_only:
            out["thinking_only"] = True
        if transitional_only:
            out["transitional_only"] = True
        return out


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
            provider="copilot_directline",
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
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
        model_label: str = "Copilot Studio Agent",
    ) -> dict[str, Any]:
        conv_id = (conversation_id or self.conversation_id or "").strip()
        if not conv_id:
            self._emit_callback(status_callback, "Starting Copilot Studio Direct Line conversation…")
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
                self._emit_callback(status_callback, "Starting Copilot Studio Direct Line conversation…")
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

        self._emit_callback(status_callback, "Sending turn to Copilot Studio Direct Line…")
        deadline = time.monotonic() + max(5.0, float(self.config.timeout))
        start_ts = time.monotonic()
        last_heartbeat = 0.0
        poll_count = 0
        seen_typing_texts: set[str] = set()
        seen_trace_labels: set[str] = set()
        informative_notes: list[str] = []
        replies: list[str] = []
        buffered_replies: list[str] = []
        raw_activities: list[dict[str, Any]] = []
        stream_text_by_id: dict[str, str] = {}
        stream_splitters: dict[str, _StreamThinkSplitter] = {}
        stream_vis_emitted: dict[str, str] = {}
        active_stream_ids: set[str] = set()
        plan_in_progress = False
        saw_end_of_conv = False
        saw_thinking_only = False
        transitional_only = False
        settle_deadline: float | None = None

        def _collect_streamed_replies() -> list[str]:
            for sid, spl in stream_splitters.items():
                rem_v = self._flush_think_filter(
                    splitter=spl,
                    stream_callback=stream_callback,
                    thinking_callback=thinking_callback,
                    thinking_acc=informative_notes,
                )
                if rem_v:
                    stream_vis_emitted[sid] = stream_vis_emitted.get(sid, "") + rem_v
            return [v.strip() for v in stream_vis_emitted.values() if v and v.strip()]

        def _flush_buffered_replies() -> None:
            nonlocal transitional_only
            if not buffered_replies:
                return
            if all(_is_transitional_copilot_text(r) for r in buffered_replies):
                for r_txt in buffered_replies:
                    if r_txt not in seen_typing_texts:
                        seen_typing_texts.add(r_txt)
                        informative_notes.append(r_txt)
                        self._emit_callback(thinking_callback, r_txt)
                transitional_only = True
            else:
                replies.extend(buffered_replies)
                if stream_callback is not None:
                    for r_txt in replies:
                        self._emit_callback(stream_callback, r_txt)

        while time.monotonic() < deadline:
            self._check_cancelled(send_url)
            poll_count += 1
            now_mono = time.monotonic()
            if poll_count == 1 or (now_mono - last_heartbeat) >= 4.0:
                last_heartbeat = now_mono
                self._emit_callback(
                    status_callback,
                    f"Waiting on Copilot Direct Line response ({int(max(0.0, now_mono - start_ts))}s elapsed, poll #{poll_count})…",
                )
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

            batch_msg_candidates: list[tuple[str, str]] = []  # (vis_text, stream_id_if_final)
            batch_saw_ignoring_input = False
            batch_saw_work = False
            last_work_idx = -1
            last_msg_idx = -1
            acts_len = 0

            if isinstance(poll_data, dict):
                if poll_data.get("watermark"):
                    self._watermark = str(poll_data["watermark"])
                activities = poll_data.get("activities")
                if isinstance(activities, list):
                    acts_len = len(activities)
                    for idx, act in enumerate(activities):
                        if not isinstance(act, dict):
                            continue
                        sender = act.get("from")
                        sender_id = str(sender.get("id") or "") if isinstance(sender, dict) else ""
                        sender_role = str(sender.get("role") or "").lower() if isinstance(sender, dict) else ""
                        if sender_id in (self._user_id, "soclens-analyst") or sender_role == "user":
                            continue
                        act_type = str(act.get("type") or "").lower()
                        if act_type == "endofconversation":
                            saw_end_of_conv = True
                            plan_in_progress = False
                            active_stream_ids.clear()
                            continue
                        if act_type == "typing":
                            st_type, st_id, _ = _extract_activity_stream_meta(act)
                            typing_txt = extract_activity_text(act)
                            elapsed_s = int(max(0.0, time.monotonic() - start_ts))
                            batch_saw_work = True
                            last_work_idx = idx
                            if st_type == "streaming" and typing_txt:
                                sid = st_id or "_default"
                                prev_s = stream_text_by_id.get(sid, "")
                                if typing_txt.startswith(prev_s):
                                    delta = typing_txt[len(prev_s) :]
                                    stream_text_by_id[sid] = typing_txt
                                else:
                                    delta = typing_txt
                                    stream_text_by_id[sid] = prev_s + delta
                                active_stream_ids.add(sid)
                                if delta:
                                    spl = stream_splitters.setdefault(sid, _StreamThinkSplitter())
                                    vis_d = self._emit_delta_with_think_filter(
                                        delta,
                                        splitter=spl,
                                        stream_callback=stream_callback,
                                        thinking_callback=thinking_callback,
                                        seen_thinking=seen_typing_texts,
                                        thinking_acc=informative_notes,
                                    )
                                    if vis_d:
                                        stream_vis_emitted[sid] = stream_vis_emitted.get(sid, "") + vis_d
                                continue
                            if typing_txt:
                                if typing_txt not in seen_typing_texts:
                                    seen_typing_texts.add(typing_txt)
                                    informative_notes.append(typing_txt)
                                    self._emit_callback(thinking_callback, typing_txt)
                                self._emit_callback(status_callback, typing_txt[:180])
                                saw_thinking_only = True
                            else:
                                self._emit_callback(
                                    status_callback,
                                    f"Copilot Studio agent is typing/working ({elapsed_s}s elapsed)…",
                                )
                            continue
                        if act_type in ("trace", "event"):
                            trace_lbl, plan_state = _extract_trace_thinking_text(act)
                            if plan_state == "in_progress":
                                plan_in_progress = True
                                batch_saw_work = True
                                last_work_idx = idx
                            elif plan_state == "finished":
                                plan_in_progress = False
                            if trace_lbl and trace_lbl not in seen_trace_labels:
                                seen_trace_labels.add(trace_lbl)
                                informative_notes.append(trace_lbl)
                                self._emit_callback(thinking_callback, trace_lbl)
                                self._emit_callback(status_callback, f"Copilot activity: {trace_lbl[:160]}")
                                saw_thinking_only = True
                            continue
                        if act_type != "message":
                            continue
                        oauth_card = extract_oauth_card(act)
                        if oauth_card is not None:
                            batch_saw_work = True
                            last_work_idx = idx
                            self._emit_callback(
                                status_callback, "Handling Copilot OAuth SSO authentication card…"
                            )
                            self._handle_oauth_card(
                                oauth_card,
                                conv_id=conv_id,
                                dl_token=token,
                                handled_cards=handled_cards,
                            )
                            continue
                        stream_type, stream_id, _ = _extract_activity_stream_meta(act)
                        input_hint = str(act.get("inputHint") or "").strip().lower()
                        rendered = extract_activity_text(act)
                        if not rendered:
                            continue
                        if stream_type == "informative":
                            batch_saw_work = True
                            last_work_idx = idx
                            if rendered not in seen_typing_texts:
                                seen_typing_texts.add(rendered)
                                informative_notes.append(rendered)
                                self._emit_callback(thinking_callback, rendered)
                            self._emit_callback(status_callback, rendered[:180])
                            saw_thinking_only = True
                            continue
                        if stream_type == "streaming":
                            batch_saw_work = True
                            last_work_idx = idx
                            sid = stream_id or "_default"
                            prev_s = stream_text_by_id.get(sid, "")
                            if rendered.startswith(prev_s):
                                delta = rendered[len(prev_s) :]
                                stream_text_by_id[sid] = rendered
                            else:
                                delta = rendered
                                stream_text_by_id[sid] = prev_s + delta
                            active_stream_ids.add(sid)
                            if delta:
                                spl = stream_splitters.setdefault(sid, _StreamThinkSplitter())
                                vis_d = self._emit_delta_with_think_filter(
                                    delta,
                                    splitter=spl,
                                    stream_callback=stream_callback,
                                    thinking_callback=thinking_callback,
                                    seen_thinking=seen_typing_texts,
                                    thinking_acc=informative_notes,
                                )
                                if vis_d:
                                    stream_vis_emitted[sid] = stream_vis_emitted.get(sid, "") + vis_d
                            continue

                        vis_txt, think_txt = _split_think_tags(rendered)
                        if think_txt:
                            if think_txt not in seen_typing_texts:
                                seen_typing_texts.add(think_txt)
                                informative_notes.append(think_txt)
                                self._emit_callback(thinking_callback, think_txt)
                            saw_thinking_only = True
                        if not vis_txt:
                            batch_saw_work = True
                            last_work_idx = idx
                            continue
                        if self._is_integrated_auth_channel_error(vis_txt):
                            raise self._integrated_auth_error(vis_txt, send_url)

                        last_msg_idx = idx
                        raw_activities.append(act)
                        final_sid = ""
                        if stream_type == "final":
                            final_sid = stream_id or "_default"
                            active_stream_ids.discard(final_sid)
                            plan_in_progress = False
                        if input_hint == "ignoringinput":
                            batch_saw_ignoring_input = True
                            buffered_replies.append(vis_txt)
                            if vis_txt not in seen_typing_texts:
                                seen_typing_texts.add(vis_txt)
                                informative_notes.append(vis_txt)
                                self._emit_callback(thinking_callback, vis_txt)
                            self._emit_callback(status_callback, vis_txt[:180])
                        else:
                            batch_msg_candidates.append((vis_txt, final_sid))

            # Decide whether to finalize this turn or continue polling for remaining steps
            now_after = time.monotonic()
            still_streaming = bool(active_stream_ids)
            if batch_msg_candidates:
                has_trailing_work = (
                    (last_work_idx > last_msg_idx)
                    or still_streaming
                    or plan_in_progress
                    or batch_saw_ignoring_input
                )
                only_transitional = (
                    len(batch_msg_candidates) == 1
                    and _is_transitional_copilot_text(batch_msg_candidates[0][0])
                )
                if saw_end_of_conv or (not has_trailing_work and not only_transitional):
                    # Earlier buffered intermediate bubbles become thinking notes now that final answer arrived.
                    for prev_buf in buffered_replies:
                        if prev_buf not in seen_typing_texts:
                            seen_typing_texts.add(prev_buf)
                            informative_notes.append(prev_buf)
                            self._emit_callback(thinking_callback, prev_buf)
                    buffered_replies.clear()
                    for vis_txt, final_sid in batch_msg_candidates:
                        replies.append(vis_txt)
                        if stream_callback is not None:
                            already = stream_vis_emitted.get(final_sid, "") if final_sid else ""
                            if already:
                                final_spl = stream_splitters.get(final_sid)
                                if final_spl is not None:
                                    rem_vis = self._flush_think_filter(
                                        splitter=final_spl,
                                        stream_callback=stream_callback,
                                        thinking_callback=thinking_callback,
                                        thinking_acc=informative_notes,
                                    )
                                    if rem_vis:
                                        already += rem_vis
                                if vis_txt.startswith(already):
                                    suffix = vis_txt[len(already) :]
                                    if suffix:
                                        self._emit_callback(stream_callback, suffix)
                                elif vis_txt != already:
                                    self._emit_callback(stream_callback, vis_txt)
                            else:
                                self._emit_callback(stream_callback, vis_txt)
                    break

                # Hold transitional / mid-plan message and allow Copilot to deliver subsequent steps
                for vis_txt, _ in batch_msg_candidates:
                    buffered_replies.append(vis_txt)
                    self._emit_callback(status_callback, vis_txt[:180])
                if not still_streaming:
                    settle_deadline = min(
                        deadline,
                        now_after + min(2.5, max(0.3, float(self.poll_interval) * 3)),
                    )
            else:
                if saw_end_of_conv:
                    streamed_vals = _collect_streamed_replies()
                    if streamed_vals:
                        replies.extend(streamed_vals)
                        break
                    if buffered_replies:
                        _flush_buffered_replies()
                        break
                elif buffered_replies:
                    if batch_saw_work or still_streaming:
                        if not still_streaming:
                            settle_deadline = min(
                                deadline,
                                now_after + min(2.5, max(0.3, float(self.poll_interval) * 3)),
                            )
                    elif acts_len == 0 and settle_deadline is not None and now_after >= settle_deadline:
                        _flush_buffered_replies()
                        break

            self._wait_or_cancel(self.poll_interval, send_url)

        if not replies and not transitional_only:
            streamed_vals = _collect_streamed_replies()
            if streamed_vals:
                replies.extend(streamed_vals)
            elif buffered_replies:
                _flush_buffered_replies()

        if not replies and not transitional_only:
            if saw_thinking_only:
                raise self._make_conn_error(
                    "Copilot Studio Direct Line emitted thinking/progress updates without returning a final reply before timeout.",
                    provider=self.provider_name,
                    endpoint=send_url,
                )
            raise self._make_conn_error(
                f"Timed out waiting for Copilot Studio Direct Line reply after {self.config.timeout:.0f}s.",
                provider=self.provider_name,
                endpoint=send_url,
            )

        out: dict[str, Any] = {
            "content": "\n\n".join(replies),
            "model": model_label,
            "provider": self.provider_name,
            "conversation_id": conv_id,
            "conversation_token": self._dl_token,
            "watermark": self._watermark,
            "done": not transitional_only,
            "raw": raw_activities,
        }
        if informative_notes:
            out["thinking"] = "\n".join(n.strip() for n in informative_notes if n and n.strip())
        if transitional_only:
            out["transitional_only"] = True
            if not out["content"] and informative_notes:
                out["thinking_only"] = True
        return out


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
            provider="copilot_studio",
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

    def _headers(
        self,
        *,
        accept: str = "text/event-stream",
        force_refresh: bool = False,
    ) -> dict[str, str]:
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": accept,
            "Accept-Language": "en-US",
            "User-Agent": _USER_AGENT,
        }
        if self._requires_auth or self.token_resolver.is_auth_configured():
            token = self.token_resolver.get_token(
                force_refresh=force_refresh,
                error_cls=lambda msg: self._make_error(
                    msg, provider=self.provider_name, endpoint=self._start_url
                ),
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
        status_callback: Callable[[str], None] | None = None,
    ) -> tuple[str | None, list[str], list[dict[str, Any]], bool, list[dict[str, Any]], list[str]]:
        """Parse D2E SSE or JSON response, returning ``(conv_id, messages, raw_events, done, oauth_cards, thinking_notes)``."""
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
        start_ts = time.monotonic()
        last_hb = start_ts
        seen_typing_texts: set[str] = set()
        think_splitter = _StreamThinkSplitter()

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
                        st_type, _, _ = _extract_activity_stream_meta(act)
                        rendered = extract_activity_text(act)
                        if rendered:
                            if st_type == "informative":
                                informative_notes.append(rendered)
                                self._emit_callback(thinking_callback, rendered)
                                done = False
                            else:
                                vis_txt, th_txt = _split_think_tags(rendered)
                                if th_txt:
                                    informative_notes.append(th_txt)
                                    self._emit_callback(thinking_callback, th_txt)
                                if vis_txt:
                                    final_messages.append(vis_txt)
                                    if stream_callback is not None:
                                        stream_callback(vis_txt)
                                elif th_txt:
                                    done = False
            return conv_id, final_messages, raw_events, done, oauth_cards, informative_notes

        for raw_line in iter_cancellable_lines(response, self._stop_event):
            if self._stop_event.is_set():
                done = False
                break
            now_mono = time.monotonic()
            if not streamed_chunks and not final_messages and (now_mono - last_hb) >= 4.0:
                last_hb = now_mono
                self._emit_callback(
                    status_callback,
                    f"Waiting on Copilot Studio agent stream ({int(max(0.0, now_mono - start_ts))}s elapsed)…",
                )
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
                st_type, _, _ = _extract_activity_stream_meta(act)
                typing_txt = extract_activity_text(act)
                if st_type == "streaming" and typing_txt:
                    vis_d = self._emit_delta_with_think_filter(
                        typing_txt,
                        splitter=think_splitter,
                        stream_callback=stream_callback,
                        thinking_callback=thinking_callback,
                        seen_thinking=seen_typing_texts,
                        thinking_acc=informative_notes,
                    )
                    if vis_d:
                        streamed_chunks.append(vis_d)
                elif typing_txt and (st_type == "informative" or typing_txt not in seen_typing_texts):
                    if typing_txt not in seen_typing_texts:
                        seen_typing_texts.add(typing_txt)
                        informative_notes.append(typing_txt)
                        self._emit_callback(thinking_callback, typing_txt)
                    self._emit_callback(status_callback, typing_txt[:180])
                elif not typing_txt:
                    self._emit_callback(
                        status_callback,
                        f"Copilot Studio agent is typing/working ({int(max(0.0, time.monotonic() - start_ts))}s elapsed)…",
                    )
                continue
            if act_type in ("trace", "event"):
                trace_lbl, _ = _extract_trace_thinking_text(act)
                if trace_lbl and trace_lbl not in seen_typing_texts:
                    seen_typing_texts.add(trace_lbl)
                    informative_notes.append(trace_lbl)
                    self._emit_callback(thinking_callback, trace_lbl)
                    self._emit_callback(status_callback, f"Copilot Studio: {trace_lbl[:160]}")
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

            stream_type, _, _ = _extract_activity_stream_meta(act)
            input_hint = str(act.get("inputHint") or "").strip().lower()
            rendered = extract_activity_text(act)
            if not rendered:
                continue
            if stream_type == "informative" or input_hint == "ignoringinput":
                if rendered not in seen_typing_texts:
                    seen_typing_texts.add(rendered)
                    informative_notes.append(rendered)
                    self._emit_callback(thinking_callback, rendered)
                self._emit_callback(status_callback, rendered[:180])
            elif stream_type == "streaming":
                vis_d = self._emit_delta_with_think_filter(
                    rendered,
                    splitter=think_splitter,
                    stream_callback=stream_callback,
                    thinking_callback=thinking_callback,
                    seen_thinking=seen_typing_texts,
                    thinking_acc=informative_notes,
                )
                if vis_d:
                    streamed_chunks.append(vis_d)
            else:
                vis_txt, th_txt = _split_think_tags(rendered)
                if th_txt and th_txt not in seen_typing_texts:
                    seen_typing_texts.add(th_txt)
                    informative_notes.append(th_txt)
                    self._emit_callback(thinking_callback, th_txt)
                if vis_txt:
                    final_messages.append(vis_txt)
                    if stream_callback is not None and not streamed_chunks:
                        stream_callback(vis_txt)

        if self._stop_event.is_set():
            done = False
        flushed_vis = self._flush_think_filter(
            splitter=think_splitter,
            stream_callback=stream_callback if not final_messages else None,
            thinking_callback=thinking_callback,
            thinking_acc=informative_notes,
        )
        if flushed_vis:
            streamed_chunks.append(flushed_vis)

        messages = (
            final_messages
            if final_messages
            else (["".join(streamed_chunks)] if streamed_chunks else [])
        )
        if not messages and informative_notes:
            done = False
        return conv_id, messages, raw_events, done, oauth_cards, informative_notes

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
        resp = self._request_with_token_retry(
            "POST",
            self._start_url,
            headers_fn=lambda fr: self._headers(accept="text/event-stream", force_refresh=fr),
            token_resolver=self.token_resolver,
            auth_active=bool(self._requires_auth or self.token_resolver.is_auth_configured()),
            json_payload={"emitStartConversationEvent": True},
            stream=True,
        )
        try:
            conv_id, _msgs, _raw, _done, _cards, _notes = self._parse_sse_or_json(resp)
        finally:
            resp.close()

        self._check_cancelled(self._start_url)
        if not conv_id:
            raise self._make_error(
                "Copilot Studio Direct-to-Engine did not return a conversation ID "
                "(expected x-ms-conversationid header or conversation.id in SSE payload).",
                provider=self.provider_name,
                endpoint=self._start_url,
            )
        self.conversation_id = conv_id
        return conv_id

    def _dispatch_d2e_card_reply(
        self,
        card: Mapping[str, Any],
        *,
        conv_id: str,
        stream_callback: Callable[[str], None] | None,
        thinking_callback: Callable[[str], None] | None,
        status_callback: Callable[[str], None] | None = None,
    ) -> tuple[str | None, list[str], list[dict[str, Any]], bool, list[str]]:
        url = self._turn_url(conv_id)
        self._check_cancelled(url)
        self._emit_callback(status_callback, "Authenticating Copilot Studio OAuth SSO card…")
        with cancellable_http_call(self._stop_event):
            ms_token = self._acquire_token_for_oauth_card(self.token_resolver, card, url)
        self._check_cancelled(url)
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
            resp = self._request_with_token_retry(
                "POST",
                url,
                headers_fn=lambda fr: self._headers(accept="text/event-stream", force_refresh=fr),
                token_resolver=self.token_resolver,
                auth_active=bool(self._requires_auth or self.token_resolver.is_auth_configured()),
                json_payload=payload,
                stream=True,
            )
            try:
                parsed_cid, msgs, raw_evs, is_done, _next_cards, notes = self._parse_sse_or_json(
                    resp,
                    stream_callback=stream_callback,
                    thinking_callback=thinking_callback,
                    status_callback=status_callback,
                )
            finally:
                resp.close()
            return parsed_cid, msgs, raw_evs, is_done, notes

        if sas_url:
            self._post_oauth_sas_token(sas_url, ms_token)
            return conv_id, [], [], True, []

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
        status_callback: Callable[[str], None] | None = None,
        model_label: str = "Copilot Studio Agent",
    ) -> dict[str, Any]:
        self._ensure_url()
        auth_active = bool(self._requires_auth or self.token_resolver.is_auth_configured())
        if auth_active:
            self._emit_callback(
                status_callback, "Authenticating with Microsoft Entra ID for Copilot Studio…"
            )
        conv_id = (conversation_id or self.conversation_id or "").strip()
        if not conv_id:
            self._emit_callback(status_callback, "Starting Copilot Studio D2E conversation…")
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
        self._emit_callback(status_callback, "Waiting on Copilot Studio D2E agent response…")
        resp = self._request_with_token_retry(
            "POST",
            url,
            headers_fn=lambda fr: self._headers(accept="text/event-stream", force_refresh=fr),
            token_resolver=self.token_resolver,
            auth_active=auth_active,
            json_payload=payload,
            stream=True,
        )
        try:
            parsed_conv_id, messages, raw_events, done, pending_cards, notes = self._parse_sse_or_json(
                resp,
                stream_callback=stream_callback,
                thinking_callback=thinking_callback,
                status_callback=status_callback,
            )
        finally:
            resp.close()

        self._check_cancelled(url)

        if parsed_conv_id:
            conv_id = parsed_conv_id
            self.conversation_id = conv_id

        if pending_cards and not messages:
            for card in pending_cards[:1]:
                self._check_cancelled(url)
                reply_cid, reply_msgs, reply_raw, reply_done, card_notes = self._dispatch_d2e_card_reply(
                    card,
                    conv_id=conv_id,
                    stream_callback=stream_callback,
                    thinking_callback=thinking_callback,
                    status_callback=status_callback,
                )
                self._check_cancelled(url)
                if reply_cid:
                    conv_id = reply_cid
                    self.conversation_id = conv_id
                messages.extend(reply_msgs)
                raw_events.extend(reply_raw)
                notes.extend(card_notes)
                done = reply_done

        joined_content = "\n\n".join(m for m in messages if m).strip()
        thinking_text = "\n".join(n.strip() for n in notes if n and n.strip()).strip()
        thinking_only = bool(thinking_text and not joined_content)
        transitional_only = bool(joined_content and _is_transitional_copilot_text(joined_content))
        out: dict[str, Any] = {
            "content": joined_content,
            "model": model_label,
            "provider": self.provider_name,
            "conversation_id": conv_id,
            "done": False if (thinking_only or transitional_only) else done,
            "raw": raw_events,
        }
        if thinking_text:
            out["thinking"] = thinking_text
        if thinking_only:
            out["thinking_only"] = True
        if transitional_only:
            out["transitional_only"] = True
        return out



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
            provider="security_copilot",
        )

    def _headers(self, *, force_refresh: bool = False) -> dict[str, str]:
        token = self.token_resolver.get_token(
            force_refresh=force_refresh,
            error_cls=lambda msg: self._make_error(
                msg, provider=self.provider_name, endpoint=self.graph_base_url
            ),
        )
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": _USER_AGENT,
        }

    def _workspace_url(self) -> str:
        return f"{self.graph_base_url}/security/securityCopilot/workspaces/{self.workspace_id}"

    def _request_msal(
        self,
        method: str,
        url: str,
        *,
        json_payload: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> requests.Response:
        return self._request_with_token_retry(
            method,
            url,
            headers_fn=lambda fr: self._headers(force_refresh=fr),
            token_resolver=self.token_resolver,
            json_payload=json_payload,
            timeout=timeout,
        )

    def check_connection(self) -> dict[str, Any]:
        """Probe the configured Security Copilot workspace."""
        url = self._workspace_url()
        try:
            resp = self._request_msal("GET", url, timeout=min(20.0, self.config.timeout))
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
        resp = self._request_msal(
            "POST",
            url,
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
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
        model_label: str = "Security Copilot",
    ) -> dict[str, Any]:
        self._emit_callback(
            status_callback, "Authenticating with Microsoft Entra ID for Security Copilot…"
        )
        session_id = (conversation_id or self.conversation_id or "").strip()
        if not session_id:
            self._emit_callback(status_callback, "Creating Security Copilot session…")
            session_id = self.create_session()
        else:
            self.conversation_id = session_id

        # 1. Create prompt
        self._emit_callback(status_callback, "Submitting Security Copilot prompt…")
        prompts_url = f"{self._workspace_url()}/sessions/{session_id}/prompts"
        p_resp = self._request_msal(
            "POST",
            prompts_url,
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
        self._emit_callback(status_callback, "Triggering Security Copilot evaluation…")
        evals_url = f"{prompts_url}/{prompt_id}/evaluations"
        e_resp = self._request_msal("POST", evals_url, json_payload={})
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
        start_ts = time.monotonic()
        deadline = start_ts + max(10.0, float(self.config.timeout))
        last_data: dict[str, Any] = e_data if isinstance(e_data, dict) else {}
        last_state = ""
        last_hb = 0.0
        seen_progress: set[str] = set()

        while time.monotonic() < deadline:
            self._check_cancelled(poll_url)
            state = str(last_data.get("state") or "").strip().lower()
            prog_msg = str(
                last_data.get("statusMessage") or last_data.get("progressMessage") or ""
            ).strip()
            if prog_msg and prog_msg not in seen_progress:
                seen_progress.add(prog_msg)
                self._emit_callback(thinking_callback, prog_msg)
            now_mono = time.monotonic()
            if state != last_state or (now_mono - last_hb) >= 4.0:
                last_state = state
                last_hb = now_mono
                elapsed_s = int(max(0.0, now_mono - start_ts))
                self._emit_callback(
                    status_callback,
                    f"Polling Security Copilot evaluation (state: {state or 'queued'}, {elapsed_s}s elapsed)…",
                )
            if state in ("completed", "succeeded"):
                result_obj = last_data.get("result")
                raw_content = ""
                if isinstance(result_obj, Mapping):
                    raw_content = str(result_obj.get("content") or result_obj.get("text") or "").strip()
                elif isinstance(last_data.get("content"), str):
                    raw_content = last_data["content"].strip()
                content, extra_think = _split_think_tags(raw_content)
                if extra_think and extra_think not in seen_progress:
                    seen_progress.add(extra_think)
                    self._emit_callback(thinking_callback, extra_think)
                if content and stream_callback is not None:
                    stream_callback(content)
                combined_think = "\n".join(
                    p.strip() for p in ([*seen_progress]) if p and p.strip()
                ).strip()
                thinking_only = bool(combined_think and not content)
                transitional_only = bool(content and _is_transitional_copilot_text(content))
                out: dict[str, Any] = {
                    "content": content,
                    "model": model_label,
                    "provider": self.provider_name,
                    "conversation_id": session_id,
                    "done": not (thinking_only or transitional_only),
                    "raw": last_data,
                }
                if combined_think:
                    out["thinking"] = combined_think
                if thinking_only:
                    out["thinking_only"] = True
                if transitional_only:
                    out["transitional_only"] = True
                return out
            if state in ("failed", "cancelled", "canceled"):
                err_detail = str(last_data.get("error") or last_data.get("state") or state)
                raise self._make_error(
                    f"Security Copilot evaluation {state}: {err_detail}",
                    provider=self.provider_name,
                    endpoint=poll_url,
                )

            self._wait_or_cancel(self.poll_interval, poll_url)
            g_resp = self._request_msal("GET", poll_url)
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
