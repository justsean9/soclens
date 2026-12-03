"""AI policy configuration, Global AI Kill Switch, model discovery, and audit log endpoints."""

from __future__ import annotations

import sys
from typing import Any

import anyio
from starlette.requests import Request

from soclens.agent.tools import READONLY_TOOL_NAMES
from soclens.core_config.config import (
    DEFAULT_GEMINI_MODEL,
    ConfigurationError,
    get_local_llm_config,
    normalize_llm_model_name,
)
from soclens.core_config.settings import LLM_PROVIDER_CHOICES
from soclens.llm_runtime import (
    SOC_PROMPT_TEMPLATES,
    discover_available_ai_models,
)
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    is_request_admin,
    parse_strict_bool,
)
from soclens.web.state import WebRuntimeState

from .common import (
    _build_provider_defaults,
    _entry_to_dict,
    _normalize_optional_provider,
    _parse_json_body,
    logger,
)


def _mp_resolve(attr: str, default: object) -> Any:
    mod = sys.modules.get('soclens.web.api_ai')
    if mod is not None and hasattr(mod, attr):
        return getattr(mod, attr)
    return default


async def get_ai_policy_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime

    def _run() -> dict[str, Any]:
        pol = runtime.ai_policy_store.load()
        return {
            "ok": True,
            "policy": _entry_to_dict(pol),
            "readonly_tools": sorted(READONLY_TOOL_NAMES),
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def update_ai_policy_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        allowed_fields = {
            "background_triage_enabled",
            "auto_env_discovery_enabled",
            "auto_splunk_learning_enabled",
            "auto_s1_learning_enabled",
            "auto_query_optimization_enabled",
            "env_tenant_fields",
            "cross_search_enabled",
            "splunk_search_enabled",
            "splunk_es_enabled",
            "sentinelone_enabled",
            "recorded_future_enabled",
            "watchlists_osint_enabled",
            "local_db_enabled",
            "disabled_tools",
            "max_tool_steps",
            "max_identical_tool_calls",
            "max_same_tool_failures",
            "ai_kill_switch_active",
            "kill_switch_visible",
            "kill_switch_confirm_engage",
            "kill_switch_confirm_resume",
            "kill_switch_persist_across_restarts",
            "kill_switch_label",
            "kill_switch_hotkey",
            "learning_mode",
        }
        bool_policy_fields = {
            "background_triage_enabled",
            "auto_env_discovery_enabled",
            "auto_splunk_learning_enabled",
            "auto_s1_learning_enabled",
            "auto_query_optimization_enabled",
            "cross_search_enabled",
            "splunk_search_enabled",
            "splunk_es_enabled",
            "sentinelone_enabled",
            "recorded_future_enabled",
            "watchlists_osint_enabled",
            "local_db_enabled",
            "ai_kill_switch_active",
            "kill_switch_visible",
            "kill_switch_confirm_engage",
            "kill_switch_confirm_resume",
            "kill_switch_persist_across_restarts",
        }
        updates = {k: v for k, v in body.items() if k in allowed_fields}
        if not updates and "kill_switch" not in body:
            return {"ok": False, "error": "No valid policy fields supplied."}, 400
        if "env_tenant_fields" in updates:
            from soclens.agent.policy import _normalize_env_tenant_fields

            updates["env_tenant_fields"] = _normalize_env_tenant_fields(updates["env_tenant_fields"])
        try:
            for bfield in bool_policy_fields:
                if bfield in updates:
                    updates[bfield] = parse_strict_bool(
                        updates[bfield], field_name=bfield, default=False
                    )
            if "kill_switch" in body and "ai_kill_switch_active" not in updates:
                updates["ai_kill_switch_active"] = parse_strict_bool(
                    body["kill_switch"], field_name="kill_switch", default=False
                )
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}, 400
        prev_policy = runtime.ai_policy_store.load()
        admin_only_learning_fields = (
            "learning_mode",
            "auto_env_discovery_enabled",
            "auto_splunk_learning_enabled",
            "auto_s1_learning_enabled",
            "auto_query_optimization_enabled",
            "env_tenant_fields",
        )
        for lk_field in admin_only_learning_fields:
            if lk_field in updates and updates[lk_field] != getattr(prev_policy, lk_field, None):
                if not is_request_admin(request):
                    return {
                        "ok": False,
                        "error": "Admin mode is required to modify self-learning mode, auto-learn, or scan settings.",
                    }, 403
        prev_auto_env = bool(getattr(prev_policy, "auto_env_discovery_enabled", False))
        prev_auto_sp = bool(getattr(prev_policy, "auto_splunk_learning_enabled", False))
        prev_auto_s1 = bool(getattr(prev_policy, "auto_s1_learning_enabled", False))
        if "ai_kill_switch_active" in updates:
            target_ks = bool(updates["ai_kill_switch_active"])
            if not target_ks and not is_request_admin(request):
                return {
                    "ok": False,
                    "error": "Admin mode is required to disengage the AI Kill Switch and resume AI.",
                }, 403
            runtime.set_ai_kill_switch(bool(updates.pop("ai_kill_switch_active")))
        if updates:
            updated = runtime.ai_policy_store.update(**updates)
        else:
            updated = runtime.ai_policy_store.load()
        flipped_env = bool(getattr(updated, "auto_env_discovery_enabled", False)) and not prev_auto_env
        flipped_sp = bool(getattr(updated, "auto_splunk_learning_enabled", False)) and not prev_auto_sp
        flipped_s1 = bool(getattr(updated, "auto_s1_learning_enabled", False)) and not prev_auto_s1
        env_scan_started = False
        if flipped_env or flipped_sp or flipped_s1:
            env_scan_started = bool(
                runtime.trigger_background_env_discovery(force=True, actor="policy_auto_env_discovery")
            )
        runtime.sse_bus.publish(
            "ai_policy_updated",
            {
                "ai_kill_switch_active": updated.ai_kill_switch_active,
                "learning_mode": updated.learning_mode,
                "auto_env_discovery_enabled": updated.auto_env_discovery_enabled,
                "auto_splunk_learning_enabled": updated.auto_splunk_learning_enabled,
                "auto_s1_learning_enabled": updated.auto_s1_learning_enabled,
                "env_tenant_fields": list(updated.env_tenant_fields),
            },
        )
        return {
            "ok": True,
            "policy": _entry_to_dict(updated),
            "env_scan_started": env_scan_started,
            "readonly_tools": sorted(READONLY_TOOL_NAMES),
        }, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)



async def ai_kill_switch_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if "active" in body and body.get("active") is not None:
        try:
            target = parse_strict_bool(body["active"], field_name="active", default=False)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    else:
        target = not runtime.is_ai_killed()

    if not target and not is_request_admin(request):
        return JSONResponse(
            {
                "ok": False,
                "error": "Admin mode is required to disengage the AI Kill Switch and resume AI.",
            },
            status_code=403,
        )

    res = await anyio.to_thread.run_sync(lambda: runtime.set_ai_kill_switch(target))
    return JSONResponse({"ok": True, **res})


async def ai_models_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    probe = str(request.query_params.get("probe") or "").strip().lower() in ("1", "true", "yes")
    selected_provider = _normalize_optional_provider(request.query_params.get("provider"))

    def _run() -> dict[str, Any]:
        try:
            cfg = get_local_llm_config()
            default_provider = cfg.provider
            default_model = (
                normalize_llm_model_name(cfg.model)
                or (DEFAULT_GEMINI_MODEL if cfg.provider == "gemini" else "")
            )
            provider_defaults = _build_provider_defaults(cfg)
        except ConfigurationError as exc:
            logger.warning("Unable to resolve local LLM config in /api/ai/models: %s", exc)
            default_provider = "ollama"
            default_model = ""
            provider_defaults = {prov: (DEFAULT_GEMINI_MODEL if prov == "gemini" else "") for prov in LLM_PROVIDER_CHOICES}

        if probe:
            logger.info("AI model probe requested (provider=%s).", selected_provider or "all")

        raw_discovered = runtime.discover_and_cache_ai_models(
            provider=selected_provider,
            probe=probe,
            discover_fn=_mp_resolve('discover_available_ai_models', discover_available_ai_models),
        )
        discovered = [_entry_to_dict(item) for item in raw_discovered]

        if probe:
            summary_parts: list[str] = []
            for item in discovered:
                prov = str(item.get("provider") or "?")
                cnt = len(item.get("models") or [])
                summary_parts.append(f"{prov}:{cnt}")
                if not item.get("ok") and item.get("error"):
                    logger.warning(
                        "AI model probe provider %s failed: %s",
                        prov,
                        item.get("error"),
                    )
            logger.info(
                "AI model probe finished (provider=%s, results=%s).",
                selected_provider or "all",
                ", ".join(summary_parts) or "none",
            )
        else:
            logger.debug(
                "AI models cache lookup (provider=%s, cached_entries=%d).",
                selected_provider or "all",
                len(discovered),
            )

        return {
            "ok": True,
            "probed": probe,
            "default_provider": default_provider,
            "default_model": default_model,
            "provider_defaults": provider_defaults,
            "providers": list(LLM_PROVIDER_CHOICES),
            "templates": [
                {"id": k, "label": str(v.get("label") or k)}
                for k, v in SOC_PROMPT_TEMPLATES.items()
                if isinstance(v, dict)
            ],
            "discovered": discovered,
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def audit_log_endpoint(request: Request) -> JSONResponse:
    if not is_request_admin(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to view Expanded Logs."},
            status_code=403,
        )
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    event_key = qp.get("event_key") or None
    run_id = qp.get("run_id") or None
    event_type = qp.get("event_type") or None
    blocked_only = str(qp.get("blocked_only") or "").strip().lower() in ("1", "true", "yes")
    try:
        limit = max(1, min(int(qp.get("limit") or 200), 1000))
    except ValueError:
        limit = 200

    out_format = str(qp.get("format") or "json").strip().lower()

    def _run() -> dict[str, Any]:
        entries = runtime.ai_audit_store.query(
            event_key=event_key,
            run_id=run_id,
            event_type=event_type,
            blocked_only=blocked_only,
            limit=limit,
        )
        if out_format == "ocsf":
            return {
                "ok": True,
                "entries": [e.to_ocsf() for e in entries],
            }
        return {
            "ok": True,
            "entries": [_entry_to_dict(e) for e in entries],
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))
