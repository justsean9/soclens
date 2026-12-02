"""Shared AI route request/model normalizers, live state publishers, and JSON helpers."""

from __future__ import annotations

import dataclasses
import functools
import inspect
import json
import logging
import os
from collections.abc import Sequence
from typing import Any

from starlette.requests import Request

from soclens.core_config.config import (
    DEFAULT_GEMINI_MODEL,
    ConfigurationError,
    _normalize_llm_provider,
    normalize_llm_model_name,
)
from soclens.core_config.settings import LLM_PROVIDER_CHOICES
from soclens.web.security import (
    get_request_user_context,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState

logger = logging.getLogger("soclens.web")


def _parse_learn_tags(raw_tags: Any) -> tuple[str, ...]:
    if raw_tags is None:
        return ()
    if isinstance(raw_tags, str):
        return tuple(t.strip() for t in raw_tags.split(",") if t.strip())
    if isinstance(raw_tags, (list, tuple)):
        cleaned: list[str] = []
        for item in raw_tags:
            if not isinstance(item, str):
                raise ValueError("tags items must be strings.")
            s = item.strip()
            if s:
                cleaned.append(s)
        return tuple(cleaned)
    raise ValueError("tags must be a list of strings or a comma-separated string.")


def _normalize_optional_provider(raw: Any) -> str | None:
    cleaned = normalize_llm_model_name(raw)
    if cleaned is None:
        return None
    try:
        return _normalize_llm_provider(cleaned)
    except ConfigurationError:
        return cleaned


def _normalize_request_model(raw: Any, *, endpoint: str, provider: str | None) -> str | None:
    norm = normalize_llm_model_name(raw)
    if raw is not None and str(raw).strip() and norm is None:
        logger.warning(
            "Normalized sentinel AI model %r to unset on %s (provider=%s).",
            str(raw).strip(),
            endpoint,
            provider or "<default>",
        )
    return norm


def _sentinel_model_fallback_reason(raw: Any, normalized_model: str | None) -> str | None:
    if normalized_model is not None or raw is None:
        return None
    raw_clean = str(raw).strip()
    if not raw_clean:
        return None
    return f"sentinel_model:{raw_clean}"


def _sanitize_thread_dict(thread: Any) -> Any:
    if isinstance(thread, list):
        return [_sanitize_thread_dict(item) for item in thread]
    if not isinstance(thread, dict):
        return thread
    cleaned = dict(thread)
    if normalize_llm_model_name(cleaned.get("model")) is None:
        cleaned["model"] = ""
    if normalize_llm_model_name(cleaned.get("provider")) is None:
        cleaned["provider"] = ""
    return cleaned


def _build_provider_defaults(cfg: Any) -> dict[str, str]:
    defaults: dict[str, str] = {}
    cfg_provider = str(getattr(cfg, "provider", "") or "").strip().lower()
    cfg_model = normalize_llm_model_name(getattr(cfg, "model", None)) or ""
    env_gemini = normalize_llm_model_name(os.environ.get("GEMINI_MODEL")) or DEFAULT_GEMINI_MODEL
    for prov in LLM_PROVIDER_CHOICES:
        if prov == "gemini":
            defaults[prov] = cfg_model if (cfg_provider == "gemini" and cfg_model) else env_gemini
        elif cfg_provider == prov:
            defaults[prov] = cfg_model
        else:
            defaults[prov] = ""
    return defaults


@functools.lru_cache(maxsize=64)
def _cached_signature_params(fn: Any) -> tuple[bool, frozenset[str]]:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False, frozenset()
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
    return has_var_kw, frozenset(sig.parameters.keys())


def _accepts_kwarg(fn: Any, kwarg_name: str) -> bool:
    try:
        has_var_kw, names = _cached_signature_params(fn)
    except TypeError:
        try:
            sig = inspect.signature(fn)
        except (TypeError, ValueError):
            return False
        return any(
            p.kind == inspect.Parameter.VAR_KEYWORD or p.name == kwarg_name
            for p in sig.parameters.values()
        )
    return has_var_kw or kwarg_name in names


def _filter_supported_kwargs(fn: Any, **kwargs: Any) -> dict[str, Any]:
    return {k: v for k, v in kwargs.items() if _accepts_kwarg(fn, k)}


def _optional_runtime_llm_factory(runtime: WebRuntimeState) -> Any:
    """Return a best-effort zero-arg LLM client factory from runtime/orchestrator."""
    orch_factory = getattr(getattr(runtime, "ai_orchestrator", None), "_llm_client_factory", None)
    if callable(orch_factory):
        return orch_factory
    getter = getattr(runtime, "get_llm_client", None)
    if callable(getter):
        def _safe_client() -> Any:
            try:
                return getter()
            except Exception:
                return None

        return _safe_client
    return None


def _publish_live_states(
    runtime: Any,
    *,
    scope_type: str,
    scope_id: str,
    sub_id: str = "",
    profile_name: str | None = None,
) -> list[dict[str, Any]]:
    states: list[dict[str, Any]] = []
    eff_prof = (
        str(profile_name or "").strip()
        or str(
            getattr(
                getattr(getattr(runtime, "storage", None), "config", None),
                "profile_name",
                "default",
            )
            or "default"
        ).strip()
        or "default"
    )
    try:
        list_fn = getattr(getattr(runtime, "storage", None), "list_live_chat_states", None)
        if callable(list_fn) and getattr(runtime, "storage_error", None) is None:
            list_kw = _filter_supported_kwargs(list_fn, profile_name=eff_prof)
            states = list(
                list_fn(scope_type=scope_type, scope_id=scope_id, sub_id=sub_id, **list_kw)
            )
    except Exception:
        states = []
    safe_states = list(redact_web_payload(states)) if isinstance(states, list) else []
    safe_event = redact_web_payload(
        {
            "profile_name": eff_prof,
            "scope_type": scope_type,
            "scope_id": scope_id,
            "sub_id": sub_id,
            "states": safe_states,
        }
    )
    runtime.sse_bus.publish(
        "chat_live_state",
        dict(safe_event)
        if isinstance(safe_event, dict)
        else {"profile_name": eff_prof, "scope_type": scope_type, "states": safe_states},
    )
    return safe_states


def _active_analyst(runtime: Any, request: Request | None = None) -> tuple[str, str]:
    sess_uid = ""
    if request is not None:
        try:
            uid_val, _u_ok, _u_dek = get_request_user_context(request)
            sess_uid = str(uid_val or "").strip()
        except Exception:
            sess_uid = ""
    storage_cfg = getattr(getattr(runtime, "storage", None), "config", None)
    ws_id = str(getattr(storage_cfg, "workstation_id", "") or "").strip()
    getter = getattr(runtime, "get_analyst_identity", None)
    if callable(getter):
        try:
            info = getter()
            if isinstance(info, dict):
                return (
                    sess_uid or str(info.get("analyst_id") or "").strip(),
                    str(info.get("workstation_id") or ws_id).strip(),
                )
        except Exception:
            pass
    return (
        sess_uid or str(getattr(storage_cfg, "analyst_id", "") or "").strip(),
        ws_id,
    )


def _extract_chat_tabs_fallback(event_key: str, panels: Sequence[Any]) -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    last_ts: dict[str, str] = {}
    authors: dict[str, str] = {}
    titles: dict[str, str] = {}
    order: list[str] = []
    for p in panels:
        if isinstance(p, dict):
            raw_cid = str(p.get("chat_id") or "").strip()
            ts_str = str(p.get("timestamp") or "")
            author = str(p.get("analyst_id") or "")
            ctitle = str(p.get("chat_title") or "")
        else:
            raw_cid = str(getattr(p, "chat_id", "") or "").strip()
            ts_str = str(getattr(p, "timestamp", "") or "")
            author = str(getattr(p, "analyst_id", "") or "")
            ctitle = str(getattr(p, "chat_title", "") or "")
        cid = raw_cid or "default"
        if cid not in counts:
            order.append(cid)
            counts[cid] = 0
        counts[cid] += 1
        if ts_str > last_ts.get(cid, ""):
            last_ts[cid] = ts_str
        if cid not in authors and author:
            authors[cid] = author
        if cid not in titles and ctitle:
            titles[cid] = ctitle
    out: list[dict[str, Any]] = []
    for cid in order:
        out.append(
            {
                "chat_id": cid,
                "event_key": event_key,
                "title": "Main Triage Chat" if cid == "default" else (titles.get(cid) or f"Chat {cid[:8]}"),
                "created_by": authors.get(cid, ""),
                "created_at": "",
                "updated_at": last_ts.get(cid, ""),
                "panel_count": counts.get(cid, 0),
            }
        )
    if "default" in counts:
        out.sort(key=lambda item: (0 if item["chat_id"] == "default" else 1))
    return out


async def _parse_json_body(request: Request) -> dict[str, Any]:
    raw = await request.body()
    if not raw or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid JSON payload: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("JSON request body must be an object.")
    return parsed


def _entry_to_dict(entry: Any) -> dict[str, Any]:
    if dataclasses.is_dataclass(entry) and not isinstance(entry, type):
        data = dataclasses.asdict(entry)
    elif isinstance(entry, dict):
        data = dict(entry)
    else:
        data = {"value": str(entry)}
    return dict(redact_web_payload(data))
