"""Admin/Tier-2 gate authentication, controlled AI policy/settings, and first-run onboarding endpoints."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

import anyio
from starlette.requests import Request

from soclens.agent.tools import READONLY_TOOL_NAMES
from soclens.core_config.settings import (
    SETTING_SPECS,
    SETTING_SPECS_BY_KEY,
    get_profile_settings,
    get_settings_storage_info,
)
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    is_request_admin,
    is_request_tier2,
    parse_strict_bool,
)
from soclens.web.state import WebRuntimeState

from .common import (
    _parse_json_body,
    _require_admin,
)


async def admin_auth_status_endpoint(request: Request) -> JSONResponse:
    """Return Admin unlock status and whether a DB Admin password is configured."""
    runtime: WebRuntimeState = request.app.state.runtime

    def _run() -> dict[str, Any]:
        pw_configured = False
        tier2_pw_configured = False
        if runtime.storage_error is None:
            try:
                pw_configured = runtime.storage.has_admin_password()
                tier2_pw_configured = runtime.storage.has_tier2_password()
            except Exception:
                pw_configured = False
                tier2_pw_configured = False
        return {
            "ok": True,
            "admin_enabled": is_request_admin(request),
            "tier2_enabled": is_request_tier2(request),
            "cli_admin_flag": bool(runtime.admin_enabled),
            "password_configured": pw_configured,
            "tier2_password_configured": tier2_pw_configured,
            "storage_ok": runtime.storage_error is None,
            "storage_dialect": runtime.storage.dialect,
        }

    return JSONResponse(
        await anyio.to_thread.run_sync(_run),
        headers={"Cache-Control": "no-store"},
    )


async def admin_auth_unlock_endpoint(request: Request) -> JSONResponse:
    """Verify the DB-stored Admin password and unlock Admin Mode for the current session."""
    runtime: WebRuntimeState = request.app.state.runtime
    session = getattr(request.state, "web_session", None)
    rl_key = getattr(session, "session_id", None) or "local"
    allowed_rl, retry_after = runtime.auth_manager.rate_limiter.check("admin_unlock", rl_key)
    if not allowed_rl:
        wait_int = max(1, int(retry_after + 0.999))
        return JSONResponse(
            {"ok": False, "error": f"Too many failed Admin unlock attempts. Retry in {wait_int}s.", "retry_after": wait_int},
            status_code=429,
            headers={"Cache-Control": "no-store", "Retry-After": str(wait_int)},
        )
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    password = str(body.get("password") or "")
    if not password:
        return JSONResponse({"ok": False, "error": "Admin password is required."}, status_code=400)

    def _verify() -> tuple[bool, bool]:
        has_pw = runtime.storage.has_admin_password()
        if not has_pw:
            return False, False
        return True, runtime.storage.verify_admin_password(password)

    has_pw, ok = await anyio.to_thread.run_sync(_verify)
    if not has_pw:
        return JSONResponse(
            {
                "ok": False,
                "error": "No Admin password is configured in the database. Run 'soclens db setup' or 'soclens db set-admin-password' first.",
            },
            status_code=403,
        )
    if not ok:
        _fails, lock_s = runtime.auth_manager.rate_limiter.record_failure("admin_unlock", rl_key)
        if lock_s > 0:
            wait_int = max(1, int(lock_s + 0.999))
            return JSONResponse(
                {"ok": False, "error": f"Too many failed Admin unlock attempts. Retry in {wait_int}s.", "retry_after": wait_int},
                status_code=429,
                headers={"Cache-Control": "no-store", "Retry-After": str(wait_int)},
            )
        return JSONResponse(
            {"ok": False, "error": "Invalid Admin password."},
            status_code=401,
            headers={"Cache-Control": "no-store"},
        )

    runtime.auth_manager.rate_limiter.record_success("admin_unlock", rl_key)
    if session is not None:
        runtime.auth_manager.set_session_admin_unlocked(session.session_id, True)
    return JSONResponse(
        {
            "ok": True,
            "admin_enabled": is_request_admin(request),
            "cli_admin_flag": bool(runtime.admin_enabled),
        },
        headers={"Cache-Control": "no-store"},
    )


async def admin_auth_lock_endpoint(request: Request) -> JSONResponse:
    """Lock session-level Admin Mode (no-op if launched with --admin)."""
    runtime: WebRuntimeState = request.app.state.runtime
    session = getattr(request.state, "web_session", None)
    if session is not None:
        runtime.auth_manager.set_session_admin_unlocked(session.session_id, False)
    return JSONResponse(
        {
            "ok": True,
            "admin_enabled": is_request_admin(request),
            "cli_admin_flag": bool(runtime.admin_enabled),
        },
        headers={"Cache-Control": "no-store"},
    )


async def admin_auth_set_password_endpoint(request: Request) -> JSONResponse:
    """Set or rotate the DB-backed Admin password (requires active Admin Mode)."""
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    password = str(body.get("password") or "")
    confirm = body.get("confirm_password")
    if confirm is not None and password != str(confirm):
        return JSONResponse({"ok": False, "error": "Passwords do not match."}, status_code=400)
    if len(password.strip()) < runtime.storage.MIN_ADMIN_PASSWORD_LENGTH:
        return JSONResponse(
            {"ok": False, "error": f"Admin password must be at least {runtime.storage.MIN_ADMIN_PASSWORD_LENGTH} characters."},
            status_code=400,
        )

    def _set() -> dict[str, Any]:
        actor = str(runtime.get_analyst_identity().get("analyst_id") or "")
        return runtime.storage.set_admin_password(password, updated_by=actor)

    res = await anyio.to_thread.run_sync(_set)
    return JSONResponse({"ok": True, **res}, headers={"Cache-Control": "no-store"})


async def admin_auth_unlock_tier2_endpoint(request: Request) -> JSONResponse:
    """Verify the DB-stored Tier 2 shared password and unlock Tier 2 Mode for the current session."""
    runtime: WebRuntimeState = request.app.state.runtime
    session = getattr(request.state, "web_session", None)
    rl_key = getattr(session, "session_id", None) or "local"
    allowed_rl, retry_after = runtime.auth_manager.rate_limiter.check("tier2_unlock", rl_key)
    if not allowed_rl:
        wait_int = max(1, int(retry_after + 0.999))
        return JSONResponse(
            {"ok": False, "error": f"Too many failed Tier 2 unlock attempts. Retry in {wait_int}s.", "retry_after": wait_int},
            status_code=429,
            headers={"Cache-Control": "no-store", "Retry-After": str(wait_int)},
        )
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    password = str(body.get("password") or "")
    if not password:
        return JSONResponse({"ok": False, "error": "Tier 2 password is required."}, status_code=400)

    def _verify() -> tuple[bool, bool]:
        has_pw = runtime.storage.has_tier2_password()
        if not has_pw:
            return False, False
        return True, runtime.storage.verify_tier2_password(password)

    has_pw, ok = await anyio.to_thread.run_sync(_verify)
    if not has_pw:
        return JSONResponse(
            {
                "ok": False,
                "error": "No Tier 2 password is configured in the database. An Admin must set one first.",
            },
            status_code=403,
        )
    if not ok:
        _fails, lock_s = runtime.auth_manager.rate_limiter.record_failure("tier2_unlock", rl_key)
        if lock_s > 0:
            wait_int = max(1, int(lock_s + 0.999))
            return JSONResponse(
                {"ok": False, "error": f"Too many failed Tier 2 unlock attempts. Retry in {wait_int}s.", "retry_after": wait_int},
                status_code=429,
                headers={"Cache-Control": "no-store", "Retry-After": str(wait_int)},
            )
        return JSONResponse(
            {"ok": False, "error": "Invalid Tier 2 password."},
            status_code=401,
            headers={"Cache-Control": "no-store"},
        )

    runtime.auth_manager.rate_limiter.record_success("tier2_unlock", rl_key)
    if session is not None:
        runtime.auth_manager.set_session_tier2_unlocked(session.session_id, True)
    return JSONResponse(
        {
            "ok": True,
            "admin_enabled": is_request_admin(request),
            "tier2_enabled": is_request_tier2(request),
        },
        headers={"Cache-Control": "no-store"},
    )


async def admin_auth_lock_tier2_endpoint(request: Request) -> JSONResponse:
    """Lock session-level Tier 2 Mode."""
    runtime: WebRuntimeState = request.app.state.runtime
    session = getattr(request.state, "web_session", None)
    if session is not None:
        runtime.auth_manager.set_session_tier2_unlocked(session.session_id, False)
    return JSONResponse(
        {
            "ok": True,
            "admin_enabled": is_request_admin(request),
            "tier2_enabled": is_request_tier2(request),
        },
        headers={"Cache-Control": "no-store"},
    )


async def admin_auth_set_tier2_password_endpoint(request: Request) -> JSONResponse:
    """Set or rotate the DB-backed Tier 2 shared password (requires active Admin Mode)."""
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    password = str(body.get("password") or "")
    confirm = body.get("confirm_password")
    if confirm is not None and password != str(confirm):
        return JSONResponse({"ok": False, "error": "Passwords do not match."}, status_code=400)
    if len(password.strip()) < runtime.storage.MIN_TIER2_PASSWORD_LENGTH:
        return JSONResponse(
            {
                "ok": False,
                "error": f"Tier 2 password must be at least {runtime.storage.MIN_TIER2_PASSWORD_LENGTH} characters.",
            },
            status_code=400,
        )

    def _set() -> dict[str, Any]:
        actor = str(runtime.get_analyst_identity().get("analyst_id") or "")
        return runtime.storage.set_tier2_password(password, updated_by=actor)

    res = await anyio.to_thread.run_sync(_set)
    return JSONResponse(
        {"ok": True, "tier2_password_configured": True, **res},
        headers={"Cache-Control": "no-store"},
    )


_AI_POLICY_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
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
)
_AI_POLICY_BOOL_FIELDS: frozenset[str] = frozenset(
    {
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
)


async def admin_ai_policy_endpoint(request: Request) -> JSONResponse:
    """Admin-only AI Policy & 32-Tool allowlist backed by the DB as source of record."""
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied

    if request.method.upper() == "GET":
        def _get() -> dict[str, Any]:
            pol = runtime.ai_policy_store.load()
            meta = (
                runtime.storage.load_ai_policy_meta()
                if runtime.storage_error is None
                else {"exists": False, "source_of_record": "local_fallback", "updated_at": 0.0}
            )
            return {
                "ok": True,
                "policy": asdict(pol),
                "readonly_tools": sorted(READONLY_TOOL_NAMES),
                "meta": meta,
                "storage_dialect": runtime.storage.dialect,
                "profile_name": runtime.storage.config.profile_name,
            }

        return JSONResponse(await anyio.to_thread.run_sync(_get))

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    def _post() -> tuple[dict[str, Any], int]:
        from soclens.agent.policy import AIPolicyConfig, _normalize_env_tenant_fields

        updates = {k: v for k, v in body.items() if k in _AI_POLICY_ALLOWED_FIELDS}
        action = str(body.get("action") or "save").strip().lower()
        if not updates and action != "push":
            return {"ok": False, "error": "No valid policy fields supplied."}, 400
        if "env_tenant_fields" in updates:
            updates["env_tenant_fields"] = _normalize_env_tenant_fields(updates["env_tenant_fields"])
        try:
            for bfield in _AI_POLICY_BOOL_FIELDS:
                if bfield in updates:
                    updates[bfield] = parse_strict_bool(
                        updates[bfield], field_name=bfield, default=False
                    )
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}, 400

        if "ai_kill_switch_active" in updates:
            runtime.set_ai_kill_switch(bool(updates.pop("ai_kill_switch_active")))

        current = runtime.ai_policy_store.load()
        prev_auto_env = bool(getattr(current, "auto_env_discovery_enabled", False))
        prev_auto_sp = bool(getattr(current, "auto_splunk_learning_enabled", False))
        prev_auto_s1 = bool(getattr(current, "auto_s1_learning_enabled", False))
        merged = asdict(current)
        merged.update(updates)
        normalized = AIPolicyConfig.from_dict(merged)
        meta = runtime.storage.save_admin_ai_policy(normalized.to_dict())
        runtime.ai_policy_store.save(normalized)
        flipped_env = bool(getattr(normalized, "auto_env_discovery_enabled", False)) and not prev_auto_env
        flipped_sp = bool(getattr(normalized, "auto_splunk_learning_enabled", False)) and not prev_auto_sp
        flipped_s1 = bool(getattr(normalized, "auto_s1_learning_enabled", False)) and not prev_auto_s1
        env_scan_started = False
        if flipped_env or flipped_sp or flipped_s1:
            env_scan_started = bool(
                runtime.trigger_background_env_discovery(force=True, actor="policy_auto_env_discovery")
            )
        runtime.sse_bus.publish(
            "ai_policy_updated",
            {
                "ai_kill_switch_active": normalized.ai_kill_switch_active,
                "learning_mode": normalized.learning_mode,
                "auto_env_discovery_enabled": normalized.auto_env_discovery_enabled,
                "auto_splunk_learning_enabled": normalized.auto_splunk_learning_enabled,
                "auto_s1_learning_enabled": normalized.auto_s1_learning_enabled,
                "env_tenant_fields": list(normalized.env_tenant_fields),
                "source_of_record": "database",
            },
        )
        return {
            "ok": True,
            "policy": asdict(normalized),
            "env_scan_started": env_scan_started,
            "readonly_tools": sorted(READONLY_TOOL_NAMES),
            "meta": meta,
            "storage_dialect": runtime.storage.dialect,
            "profile_name": runtime.storage.config.profile_name,
        }, 200

    payload, status = await anyio.to_thread.run_sync(_post)
    return JSONResponse(payload, status_code=status)


_CONTROLLED_AI_SETTING_KEYS: tuple[str, ...] = (
    "rf_llm_provider",
    "rf_llm_model",
    "rf_llm_base_url",
    "rf_llm_api_key",
    "gemini_api_key",
    "rf_llm_timeout_seconds",
    "rf_llm_max_tokens",
    "rf_llm_temperature",
    "rf_llm_verify_ssl",
    "llm_visible_providers",
    "ms_copilot_auth_mode",
    "ms_copilot_tenant_id",
    "ms_copilot_client_id",
    "ms_copilot_client_secret",
    "ms_copilot_client_cert_path",
    "ms_copilot_account",
    "ms_copilot_oauth_scope",
    "ms_copilot_authority_host",
    "ms_copilot_bearer_token",
    "ms_copilot_graph_base_url",
    "ms_copilot_web_grounding",
    "ms_copilot_d2e_url",
    "ms_copilot_environment_id",
    "ms_copilot_agent_schema",
    "ms_copilot_directline_url",
    "ms_copilot_token_endpoint",
    "ms_copilot_directline_secret",
    "ms_copilot_directline_user_id",
    "ms_copilot_agents_json",
    "ms_security_copilot_workspace",
    "ms_security_copilot_poll_interval",
    "ms_security_copilot_endpoint",
)


async def admin_controlled_settings_endpoint(request: Request) -> JSONResponse:
    """Manage sensitive/AI Control settings pushed to the DB controlled store (--admin)."""
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    if request.method.upper() == "GET":
        def _get() -> dict[str, Any]:
            items = runtime.storage.get_admin_controlled_settings(include_secrets=False)
            forbidden = runtime.storage._FORBIDDEN_DB_CONTROLLED_KEYS
            eligible = []
            for spec in SETTING_SPECS:
                if spec.key in forbidden:
                    continue
                eligible.append(
                    {
                        "key": spec.key,
                        "label": spec.label,
                        "category": spec.category,
                        "is_secret": bool(spec.secret),
                        "value_type": spec.value_type,
                        "choices": list(spec.choices),
                    }
                )
            return {
                "ok": True,
                "items": items,
                "eligible_ai_keys": eligible,
                "eligible_keys": eligible,
                "storage_dialect": runtime.storage.dialect,
                "profile_name": runtime.storage.config.profile_name,
            }

        return JSONResponse(await anyio.to_thread.run_sync(_get))

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    action = str(body.get("action") or "push").strip().lower()

    if action == "rehydrate":
        def _rehydrate() -> dict[str, Any]:
            count = runtime.rehydrate_controlled_settings_from_db()
            items = runtime.storage.get_admin_controlled_settings(include_secrets=False)
            return {"ok": True, "rehydrated_count": count, "items": items}

        return JSONResponse(await anyio.to_thread.run_sync(_rehydrate))

    if action == "delete":
        key = str(body.get("key") or "").strip()
        if not key:
            return JSONResponse({"ok": False, "error": "Setting key is required."}, status_code=400)

        def _del() -> dict[str, Any]:
            deleted = runtime.storage.delete_admin_controlled_setting(key)
            items = runtime.storage.get_admin_controlled_settings(include_secrets=False)
            return {"ok": True, "deleted": deleted, "items": items}

        return JSONResponse(await anyio.to_thread.run_sync(_del))

    if action in ("push_from_local", "push_all_local"):
        def _push_local() -> tuple[dict[str, Any], int]:
            actor = str(runtime.get_analyst_identity().get("analyst_id") or "")
            prof_name = runtime.storage.config.profile_name
            prof_data = get_profile_settings(prof_name)
            if not isinstance(prof_data, dict):
                prof_data = {}
            forbidden = runtime.storage._FORBIDDEN_DB_CONTROLLED_KEYS
            to_push: dict[str, Any] = {}
            sens_keys: list[str] = []
            scope_keys = (
                [s.key for s in SETTING_SPECS if s.key not in forbidden]
                if action == "push_all_local"
                else list(_CONTROLLED_AI_SETTING_KEYS)
            )
            for key in scope_keys:
                if key in prof_data and prof_data[key] not in (None, ""):
                    spec = SETTING_SPECS_BY_KEY.get(key)
                    to_push[key] = {
                        "value": prof_data[key],
                        "category": spec.category if spec else "ai_control",
                        "locked_for_analysts": True,
                    }
                    if spec and spec.secret:
                        sens_keys.append(key)
            if not to_push:
                return {
                    "ok": False,
                    "error": "No configured local settings found in the active profile.",
                }, 400
            items = runtime.storage.push_admin_controlled_settings(
                to_push,
                updated_by=actor,
                category="admin_controlled",
                locked_for_analysts=True,
                sensitive_keys=sens_keys,
            )
            rehydrated = runtime.rehydrate_controlled_settings_from_db()
            return {"ok": True, "pushed_count": len(to_push), "rehydrated_count": rehydrated, "items": items}, 200

        payload, status = await anyio.to_thread.run_sync(_push_local)
        return JSONResponse(payload, status_code=status)

    if action == "push":
        raw_items = body.get("items")
        if not isinstance(raw_items, dict) or not raw_items:
            return JSONResponse(
                {"ok": False, "error": "items object with one or more settings is required."},
                status_code=400,
            )
        sens_keys = [
            spec.key for spec in SETTING_SPECS if spec.secret
        ]

        def _push() -> tuple[dict[str, Any], int]:
            actor = str(runtime.get_analyst_identity().get("analyst_id") or "")
            try:
                items = runtime.storage.push_admin_controlled_settings(
                    raw_items,
                    updated_by=actor,
                    category=str(body.get("category") or "admin_controlled"),
                    locked_for_analysts=bool(body.get("locked_for_analysts", True)),
                    sensitive_keys=sens_keys,
                )
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}, 400
            rehydrated = runtime.rehydrate_controlled_settings_from_db()
            return {"ok": True, "rehydrated_count": rehydrated, "items": items}, 200

        payload, status = await anyio.to_thread.run_sync(_push)
        return JSONResponse(payload, status_code=status)

    return JSONResponse({"ok": False, "error": f"Unsupported action: {action}"}, status_code=400)


async def onboarding_status_endpoint(request: Request) -> JSONResponse:
    """Return initial onboarding status (0 settings on disk, DB setup, Admin password state)."""
    runtime: WebRuntimeState = request.app.state.runtime

    def _run() -> dict[str, Any]:
        storage_info = get_settings_storage_info()
        prof_name = runtime.storage.config.profile_name
        prof_settings = get_profile_settings(prof_name)
        has_disk_settings = bool(storage_info.get("exists")) and len(prof_settings) > 0
        pw_configured = False
        user_pw_configured = False
        ctrl_count = 0
        profiles: list[str] = ["default"]
        if runtime.storage_error is None:
            try:
                pw_configured = runtime.storage.has_admin_password()
                user_pw_configured = runtime.storage.has_user_profile()
                ctrl_count = len(runtime.storage.get_admin_controlled_settings(include_secrets=False))
                profiles = sorted(set(profiles) | set(runtime.storage.list_controlled_profiles()))
            except Exception:
                pass
        needs_onboarding = (not has_disk_settings) and (not runtime.onboarding_completed)
        return {
            "ok": True,
            "needs_onboarding": needs_onboarding,
            "has_disk_settings": has_disk_settings,
            "onboarding_completed": bool(runtime.onboarding_completed),
            "storage_ok": runtime.storage_error is None,
            "storage_error": runtime.storage_error,
            "storage_dialect": runtime.storage.dialect,
            "profile_name": prof_name,
            "profiles": profiles,
            "db_password_configured": pw_configured,
            "user_password_configured": user_pw_configured,
            "min_user_password_length": getattr(runtime.storage, "MIN_USER_PASSWORD_LENGTH", 12),
            "admin_enabled": is_request_admin(request),
            "controlled_settings_count": ctrl_count,
        }

    return JSONResponse(
        await anyio.to_thread.run_sync(_run),
        headers={"Cache-Control": "no-store"},
    )


async def onboarding_configure_db_endpoint(request: Request) -> JSONResponse:
    """Configure Local vs Hosted DB during onboarding, initialize schema, and report Admin password state."""
    from soclens.core_config.settings import save_profile_settings

    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    mode = str(body.get("mode") or "local").strip().lower()
    backend = str(body.get("db_backend") or ("sqlite" if mode == "local" else "postgresql")).strip().lower()
    if backend not in ("sqlite", "postgresql", "mysql", "custom"):
        return JSONResponse({"ok": False, "error": f"Unsupported DB backend: {backend}"}, status_code=400)

    updates: dict[str, Any] = {"db_backend": backend}
    db_keys = (
        "db_sqlite_path",
        "db_host",
        "db_port",
        "db_name",
        "db_user",
        "db_password",
        "db_dsn",
        "db_ssl_mode",
        "db_ssl_ca",
        "db_ssl_cert",
        "db_ssl_key",
    )
    for k in db_keys:
        if k in body and body[k] is not None and str(body[k]).strip() != "":
            updates[k] = str(body[k]).strip()

    def _apply() -> tuple[dict[str, Any], int]:
        prof_name = runtime.storage.config.profile_name
        save_profile_settings(updates, profile=prof_name)
        try:
            runtime.rebind_storage_from_settings()
        except Exception as exc:
            return {
                "ok": False,
                "error": f"Failed to connect/initialize database: {exc}",
                "storage_ok": False,
            }, 400
        pw_configured = runtime.storage.has_admin_password()
        return {
            "ok": True,
            "storage_ok": True,
            "storage_dialect": runtime.storage.dialect,
            "db_password_configured": pw_configured,
        }, 200

    payload, status = await anyio.to_thread.run_sync(_apply)
    local_db_admin = False
    if status == 200 and backend == "sqlite":
        session = getattr(request.state, "web_session", None)
        if session is not None:
            runtime.auth_manager.set_session_admin_unlocked(session.session_id, True)
        runtime.onboarding_completed = True
        local_db_admin = True
        payload["admin_enabled"] = is_request_admin(request)
        payload["local_db_admin"] = True
    else:
        payload["local_db_admin"] = local_db_admin
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def onboarding_setup_admin_endpoint(request: Request) -> JSONResponse:
    """Initial Admin setup when DB has no Admin password yet (requires min 20-char password)."""
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    password = str(body.get("password") or "")
    confirm = body.get("confirm_password")
    if confirm is not None and password != str(confirm):
        return JSONResponse({"ok": False, "error": "Passwords do not match."}, status_code=400)
    if len(password.strip()) < runtime.storage.MIN_ADMIN_PASSWORD_LENGTH:
        return JSONResponse(
            {"ok": False, "error": f"Admin password must be at least {runtime.storage.MIN_ADMIN_PASSWORD_LENGTH} characters."},
            status_code=400,
        )

    def _setup() -> tuple[dict[str, Any], int]:
        if runtime.storage.has_admin_password():
            return {
                "ok": False,
                "error": "Admin password is already configured in this database. Use unlock instead.",
            }, 409
        actor = str(runtime.get_analyst_identity().get("analyst_id") or "onboarding")
        runtime.storage.set_admin_password(password, updated_by=actor)
        rehydrated = runtime.rehydrate_controlled_settings_from_db()
        return {"ok": True, "rehydrated_count": rehydrated}, 200

    payload, status = await anyio.to_thread.run_sync(_setup)
    if status != 200:
        return JSONResponse(payload, status_code=status)

    session = getattr(request.state, "web_session", None)
    if session is not None:
        runtime.auth_manager.set_session_admin_unlocked(session.session_id, True)
    runtime.onboarding_completed = True
    return JSONResponse(
        {
            "ok": True,
            "admin_enabled": is_request_admin(request),
            "db_password_configured": True,
            "rehydrated_count": payload["rehydrated_count"],
        },
        headers={"Cache-Control": "no-store"},
    )


async def onboarding_complete_endpoint(request: Request) -> JSONResponse:
    """Complete onboarding against an existing DB (optional Admin password unlock + settings rehydration)."""
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    is_admin = bool(body.get("is_admin", False))
    password = str(body.get("password") or "")

    def _complete() -> tuple[dict[str, Any], int]:
        if is_admin:
            if not runtime.storage.has_admin_password():
                return {"ok": False, "error": "No Admin password configured in database."}, 403
            if not runtime.storage.verify_admin_password(password):
                return {"ok": False, "error": "Invalid Admin password."}, 401
        rehydrated = runtime.rehydrate_controlled_settings_from_db()
        return {"ok": True, "rehydrated_count": rehydrated}, 200

    payload, status = await anyio.to_thread.run_sync(_complete)
    if status != 200:
        return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})

    session = getattr(request.state, "web_session", None)
    if is_admin and session is not None:
        runtime.auth_manager.set_session_admin_unlocked(session.session_id, True)
    runtime.onboarding_completed = True
    return JSONResponse(
        {
            "ok": True,
            "admin_enabled": is_request_admin(request),
            "rehydrated_count": payload["rehydrated_count"],
        },
        headers={"Cache-Control": "no-store"},
    )


async def onboarding_setup_user_endpoint(request: Request) -> JSONResponse:
    """Create or unlock an individual user profile & password during initial setup."""
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    analyst_id = str(
        body.get("analyst_id") or runtime.get_analyst_identity().get("analyst_id") or ""
    ).strip()
    password = str(body.get("password") or "")
    confirm = body.get("confirm_password")
    display_name = body.get("display_name")
    splunk_es_user = body.get("splunk_es_user")
    warn_days_raw = body.get("token_expiry_warn_days")
    warn_days: int | None = None
    if warn_days_raw is not None and str(warn_days_raw).strip() != "":
        try:
            warn_days = max(1, min(365, int(warn_days_raw)))
        except (TypeError, ValueError):
            return JSONResponse(
                {"ok": False, "error": "token_expiry_warn_days must be a positive integer."},
                status_code=400,
            )
    tz_val = str(body.get("soclens_timezone") or "").strip() or None
    active_profile = str(body.get("active_profile") or "").strip() or None

    if not analyst_id:
        return JSONResponse({"ok": False, "error": "Username / Analyst ID is required."}, status_code=400)
    if not password:
        return JSONResponse({"ok": False, "error": "User password is required."}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        from soclens.core_config.settings import (
            list_profiles,
            save_profile_settings,
            set_active_profile,
        )

        if active_profile:
            known_profs = set(list_profiles()) | set(runtime.storage.list_controlled_profiles()) | {"default"}
            if active_profile in known_profs:
                prev_prof = str(
                    getattr(getattr(runtime.storage, "config", None), "profile_name", "default")
                    or "default"
                ).strip()
                try:
                    set_active_profile(active_profile, create=True)
                    runtime.rebind_storage_from_settings()
                    cur_prof = str(
                        getattr(getattr(runtime.storage, "config", None), "profile_name", "default")
                        or "default"
                    ).strip()
                    if cur_prof != prev_prof:
                        runtime.sse_bus.publish(
                            "settings_updated",
                            {
                                "kind": "profile_switched",
                                "previous_profile": prev_prof,
                                "profile_name": cur_prof,
                                "active_profile": cur_prof,
                                "mock_isolation_active": runtime.is_mock_isolation_active(),
                                "is_db_isolated": runtime.is_mock_db_isolated(),
                            },
                        )
                except Exception:
                    pass

        existing = runtime.storage.get_user_profile(analyst_id)
        dek: bytes | None = None
        if existing and existing.get("password_configured"):
            verified = runtime.storage.verify_and_unlock_user(analyst_id, password)
            if verified is None:
                return {"ok": False, "error": "Invalid password for existing user profile."}, 401
            prof, dek = verified
            if display_name is not None or splunk_es_user is not None or warn_days is not None:
                prof, _ = runtime.storage.create_or_update_user_profile(
                    prof["analyst_id"],
                    display_name=str(display_name) if display_name is not None else None,
                    splunk_es_user=str(splunk_es_user) if splunk_es_user is not None else None,
                    token_expiry_warn_days=warn_days,
                )
            rehydrated_new = False
        else:
            if confirm is not None and password != str(confirm):
                return {"ok": False, "error": "Passwords do not match."}, 400
            try:
                prof, dek = runtime.storage.create_or_update_user_profile(
                    analyst_id,
                    password=password,
                    display_name=str(display_name) if display_name is not None else None,
                    splunk_es_user=str(splunk_es_user) if splunk_es_user is not None else None,
                    token_expiry_warn_days=warn_days,
                )
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}, 400
            rehydrated_new = True
        assert dek is not None
        local_updates: dict[str, str | None] = {"analyst_id": prof["analyst_id"]}
        if prof.get("splunk_es_user"):
            local_updates["splunk_es_default_owner"] = str(prof["splunk_es_user"])
        if warn_days is not None:
            local_updates["token_expiry_warn_days"] = str(prof["token_expiry_warn_days"])
        if tz_val:
            local_updates["soclens_timezone"] = tz_val
            try:
                from soclens.platform.timezone import set_active_timezone

                set_active_timezone(tz_val)
            except Exception:
                pass
        try:
            save_profile_settings(local_updates, replace=False)
        except Exception:
            pass
        creds = runtime.storage.get_user_credentials(
            prof["analyst_id"],
            profile_name=runtime.storage.config.profile_name,
            dek=dek,
        )
        try:
            runtime.set_analyst_identity(prof["analyst_id"], persist=True)
        except Exception:
            pass
        return {
            "prof": prof,
            "dek": dek,
            "creds": creds,
            "created": rehydrated_new,
        }, 200

    res, status = await anyio.to_thread.run_sync(_run)
    if status != 200:
        return JSONResponse(res, status_code=status, headers={"Cache-Control": "no-store"})

    prof = res["prof"]
    dek = res["dek"]
    creds = res["creds"]
    session = getattr(request.state, "web_session", None)
    if session is not None:
        runtime.auth_manager.set_session_user_unlocked(
            session.session_id, analyst_id=prof["analyst_id"], dek=dek, unlocked=True
        )
    await anyio.to_thread.run_sync(lambda: runtime.set_active_user_session(prof["analyst_id"], creds))
    runtime.onboarding_completed = True
    return JSONResponse(
        {
            "ok": True,
            "analyst_id": prof["analyst_id"],
            "user_unlocked": True,
            "created": res["created"],
            "rehydrated_credentials": len(creds),
            "admin_enabled": is_request_admin(request),
        },
        headers={"Cache-Control": "no-store"},
    )
