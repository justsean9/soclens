"""Settings read/write/reset, encryption lock/unlock, named profiles, DB test, and identity endpoints."""

from __future__ import annotations

import contextlib
import json
import os
import sys
from collections.abc import Mapping
from typing import Any

import anyio
from starlette.requests import Request

from soclens.copilot_runtime import clear_microsoft_auth_cache
from soclens.core_config.config import (
    ConfigurationError,
    get_database_config,
    get_effective_setting,
)
from soclens.core_config.settings import (
    SETTING_CATEGORIES,
    SETTING_SPECS,
    SETTING_SPECS_BY_KEY,
    clear_profile_settings,
    clear_session_overrides,
    clear_unlocked_keys,
    delete_profile,
    get_active_profile_name,
    get_env_override_for_setting,
    get_profile_settings,
    get_setting_with_source,
    is_settings_locked,
    is_vault_hydrated_setting,
    lock_settings,
    parse_vault_secret_map,
    resolve_setting_key,
    save_profile_settings,
    serialize_vault_secret_map,
    set_active_profile,
    set_session_overrides,
    unlock_settings,
    validate_settings_values,
)
from soclens.storage_repos import (
    _sanitize_db_error,
    test_db_connection,
)
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    get_request_user_context,
    is_request_admin,
    is_sensitive_setting_key,
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState

from .common import (
    _AI_CACHE_INVALIDATION_KEYS,
    _DB_REBIND_KEYS,
    _MS_AUTH_CACHE_CLEAR_KEYS,
    _MULTI_INSTANCE_SECRET_FIELDS,
    ADMIN_ONLY_SETTING_CATEGORIES,
    ADMIN_ONLY_SETTING_KEYS,
    _build_sanitized_settings_snapshot,
    _clear_denials_for_setting_keys,
    _list_all_profiles,
    _merge_multi_instance_secrets,
    _normalize_setting_ai_value,
    _parse_instance_list_raw,
    _parse_json_body,
    _rehydrate_active_user_from_session,
    logger,
)
from .user_profile_auth import _push_admin_settings_to_db


def _mp_resolve(attr: str, default: object) -> Any:
    mod = sys.modules.get('soclens.web.api_settings')
    if mod is not None and hasattr(mod, attr):
        return getattr(mod, attr)
    return default


async def get_settings_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    profile = request.query_params.get("profile") or None
    scope = str(request.query_params.get("scope") or "").strip().lower()
    is_admin = False if scope == "user" else is_request_admin(request)
    payload = await anyio.to_thread.run_sync(
        lambda: _build_sanitized_settings_snapshot(runtime, profile=profile, is_admin=is_admin)
    )
    return JSONResponse(payload)

_MULTI_INSTANCE_RESET_FIELD_DEFAULTS: dict[str, dict[str, str | None]] = {
    "rf_additional_tokens": {
        "api_token": None,
        "base_url": None,
    },
    "s1_instances": {
        "console_url": None,
        "api_token": None,
        "account_id": None,
        "site_id": None,
        "verify_ssl": None,
        "timeout": "30.0",
    },
    "splunk_instances": {
        "host": None,
        "token": None,
        "username": None,
        "password": None,
        "app": "SplunkEnterpriseSecuritySuite",
        "verify_ssl": "false",
    },
}


def _get_db_locked_keys(
    runtime: WebRuntimeState,
    *,
    is_admin: bool,
    target_profile: str | None = None,
) -> set[str]:
    """Return setting keys locked for non-admin analysts in ``admin_controlled_settings``."""
    db_locked_keys: set[str] = set()
    if not is_admin and runtime.storage_error is None:
        with contextlib.suppress(Exception):
            for item in runtime.storage.get_admin_controlled_settings(
                profile_name=target_profile, include_secrets=False
            ):
                if item.get("locked_for_analysts"):
                    db_locked_keys.add(str(item["key"]))
    return db_locked_keys


def _check_keys_write_permission(
    runtime: WebRuntimeState,
    keys: list[str] | set[str],
    *,
    is_admin: bool,
    target_profile: str | None = None,
) -> str | None:
    """Return an error string if a non-admin cannot modify any key in ``keys``."""
    if is_admin:
        return None
    spec_by_key = SETTING_SPECS_BY_KEY
    db_locked_keys = _get_db_locked_keys(runtime, is_admin=is_admin, target_profile=target_profile)
    for key in keys:
        spec_obj = spec_by_key.get(key)
        if (
            (spec_obj is not None and spec_obj.category in ADMIN_ONLY_SETTING_CATEGORIES)
            or key in ADMIN_ONLY_SETTING_KEYS
            or key in db_locked_keys
        ):
            return f"Admin mode is required to modify setting {key!r}."
    return None


def _apply_setting_mutation_side_effects(
    runtime: WebRuntimeState,
    request: Request,
    keys: list[str] | set[str],
    *,
    tz_value: str | None = None,
    rebind_db: bool = True,
    broadcast_update: bool = False,
) -> str | None:
    """Apply runtime cache, timezone, identity, DB rebind, and client reload side effects."""
    key_set = {str(k) for k in keys if str(k)}
    if not key_set:
        return None

    if rebind_db and any(k in _DB_REBIND_KEYS for k in key_set):
        try:
            runtime.rebind_storage_from_settings()
            _rehydrate_active_user_from_session(runtime, request)
        except Exception as exc:
            return f"DB rebind failed: {redact_web_payload(str(exc))}"

    if any(k in _AI_CACHE_INVALIDATION_KEYS for k in key_set):
        runtime.clear_ai_models_cache()
        runtime.clear_copilot_conversations()
        logger.info("Cleared AI models discovery cache after settings update.")
    if any(k in _MS_AUTH_CACHE_CLEAR_KEYS for k in key_set):
        clear_microsoft_auth_cache()
    _clear_denials_for_setting_keys(runtime, sorted(key_set))

    if "soclens_timezone" in key_set:
        from soclens.platform.timezone import reset_active_timezone, set_active_timezone

        if tz_value:
            set_active_timezone(tz_value)
        else:
            reset_active_timezone()

    if "analyst_id" in key_set:
        set_session_overrides({"analyst_id": None}, vault_hydrated=False)
        id_info = runtime.get_analyst_identity()
        if getattr(getattr(runtime, "storage", None), "config", None) is not None:
            runtime.storage.config.analyst_id = id_info["analyst_id"]
        runtime.sse_bus.publish("broadcast", {"kind": "identity_updated", **id_info})

    runtime.reload_clients(
        reset_ssl_override=any(k in ("rf_verify_ssl", "rf_ca_bundle") for k in key_set)
    )
    if broadcast_update:
        runtime.sse_bus.publish("broadcast", {"kind": "settings_updated", "keys": sorted(key_set)})
    return None


async def post_settings_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    is_admin = is_request_admin(request)
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    req_scope = str(body.get("scope") or request.query_params.get("scope") or "").strip().lower()
    resp_is_admin = False if req_scope == "user" else is_admin

    try:
        should_lock = parse_strict_bool(body.get("lock"), field_name="lock", default=False)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _apply() -> tuple[dict[str, Any], int]:
        if should_lock:
            lock_settings()
            clear_unlocked_keys(mark_locked=True)
            runtime.reload_clients()
            snap = _build_sanitized_settings_snapshot(runtime, is_admin=resp_is_admin)
            snap["message"] = "Settings locked in process memory."
            return snap, 200

        if "unlock_passphrase" in body:
            passphrase = str(body.get("unlock_passphrase") or "")
            try:
                unlock_settings(passphrase)
            except Exception as exc:
                return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
            try:
                runtime.rebind_storage_from_settings()
                _rehydrate_active_user_from_session(runtime, request)
            except Exception as exc:
                logger.warning("Storage rebind warning during settings unlock: %s", redact_web_payload(str(exc)))
            runtime.reload_clients()
            snap = _build_sanitized_settings_snapshot(runtime, is_admin=resp_is_admin)
            snap["message"] = "Settings unlocked in process memory."
            return snap, 200

        session_overrides = body.get("session_overrides")
        if session_overrides is None and str(body.get("target") or "").strip().lower() == "session":
            if isinstance(body.get("settings"), dict):
                session_overrides = body["settings"]
        if isinstance(session_overrides, dict):
            cleaned_sess: dict[str, str | None] = {}
            for k, v in session_overrides.items():
                canon = resolve_setting_key(str(k))
                if canon is None:
                    return {"ok": False, "error": f"Unknown setting key: {k!r}"}, 400
                if canon in _MULTI_INSTANCE_SECRET_FIELDS:
                    cur_val, _ = get_setting_with_source(canon)
                    cleaned_sess[canon] = _merge_multi_instance_secrets(canon, v, cur_val)
                else:
                    if is_sensitive_setting_key(canon) and str(v or "").strip() == "********":
                        continue
                    cleaned_sess[canon] = _normalize_setting_ai_value(
                        canon, v, source_label="POST /api/settings (session_overrides)"
                    )
            validation_errors = validate_settings_values(
                {k: v for k, v in cleaned_sess.items() if v is not None}
            )
            if validation_errors:
                msg = "; ".join(f"{k}: {err}" for k, err in validation_errors)
                return {"ok": False, "error": msg}, 400
            if cleaned_sess:
                set_session_overrides(cleaned_sess, vault_hydrated=False)
                if any(k in _DB_REBIND_KEYS for k in cleaned_sess):
                    try:
                        runtime.rebind_storage_from_settings()
                    except Exception as exc:
                        logger.warning("Storage rebind warning during session overrides: %s", redact_web_payload(str(exc)))
                if any(k in _AI_CACHE_INVALIDATION_KEYS for k in cleaned_sess):
                    runtime.clear_ai_models_cache()
                    runtime.clear_copilot_conversations()
                    logger.info("Cleared AI models discovery cache after session override update.")
                if any(k in _MS_AUTH_CACHE_CLEAR_KEYS for k in cleaned_sess):
                    clear_microsoft_auth_cache()
                _clear_denials_for_setting_keys(runtime, list(cleaned_sess.keys()))
                if "soclens_timezone" in cleaned_sess:
                    from soclens.platform.timezone import reset_active_timezone, set_active_timezone

                    tz_v = cleaned_sess.get("soclens_timezone")
                    if tz_v:
                        set_active_timezone(tz_v)
                    else:
                        reset_active_timezone()
                runtime.reload_clients(
                    reset_ssl_override=any(k in ("rf_verify_ssl", "rf_ca_bundle") for k in cleaned_sess)
                )
            snap = _build_sanitized_settings_snapshot(runtime, is_admin=resp_is_admin)
            snap["message"] = "Session overrides updated in process memory."
            return snap, 200

        raw_updates = body.get("settings")
        if raw_updates is None and any(resolve_setting_key(k) for k in body):
            raw_updates = {k: v for k, v in body.items() if resolve_setting_key(k)}

        if not isinstance(raw_updates, dict):
            return {"ok": False, "error": "Expected 'settings', 'unlock_passphrase', or 'lock'."}, 400

        target_profile = str(body.get("profile") or "").strip() or None
        existing_saved = get_profile_settings(profile=target_profile)
        to_save: dict[str, str | None] = {}
        changed_keys: list[str] = []
        for raw_key, raw_val in raw_updates.items():
            resolved_key = resolve_setting_key(str(raw_key))
            if resolved_key is None:
                return {"ok": False, "error": f"Unknown setting key: {raw_key!r}"}, 400
            perm_err = _check_keys_write_permission(
                runtime, [resolved_key], is_admin=is_admin, target_profile=target_profile
            )
            if perm_err:
                return {"ok": False, "error": perm_err}, 403
            if resolved_key in _MULTI_INSTANCE_SECRET_FIELDS:
                changed_keys.append(resolved_key)
                existing_v = existing_saved.get(resolved_key)
                to_save[resolved_key] = _merge_multi_instance_secrets(
                    resolved_key,
                    raw_val,
                    str(existing_v) if existing_v is not None else None,
                )
                continue
            val_str = "" if raw_val is None else str(raw_val).strip()
            if val_str == "********" and is_sensitive_setting_key(resolved_key):
                if resolved_key in existing_saved:
                    saved_v = existing_saved[resolved_key]
                    to_save[resolved_key] = str(saved_v) if saved_v is not None else None
                continue
            changed_keys.append(resolved_key)
            to_save[resolved_key] = _normalize_setting_ai_value(
                resolved_key, raw_val, source_label="POST /api/settings"
            )

        validation_errors = validate_settings_values(
            {k: v for k, v in to_save.items() if v is not None}
        )
        if validation_errors:
            msg = "; ".join(f"{k}: {err}" for k, err in validation_errors)
            return {"ok": False, "error": msg}, 400

        try:
            save_profile_settings(to_save, profile=target_profile, replace=False)
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        is_active_target = target_profile is None or target_profile == get_active_profile_name()
        if is_active_target:
            cleared_sess = [
                k
                for k, v in to_save.items()
                if v is None or (k in changed_keys and not is_vault_hydrated_setting(k))
            ]
            if cleared_sess:
                clear_session_overrides(cleared_sess)

        if any(k in _DB_REBIND_KEYS for k in to_save):
            try:
                runtime.rebind_storage_from_settings()
                _rehydrate_active_user_from_session(runtime, request)
            except Exception as exc:
                return {"ok": False, "error": f"Saved settings, but DB rebind failed: {redact_web_payload(str(exc))}"}, 400

        if is_admin and runtime.storage_error is None:
            _push_admin_settings_to_db(runtime, to_save, target_profile=target_profile)

        _apply_setting_mutation_side_effects(
            runtime,
            request,
            changed_keys,
            tz_value=to_save.get("soclens_timezone"),
            rebind_db=False,
            broadcast_update=False,
        )
        snap = _build_sanitized_settings_snapshot(runtime, profile=target_profile, is_admin=resp_is_admin)
        snap["message"] = "Settings saved."
        return snap, 200

    payload, status = await anyio.to_thread.run_sync(_apply)
    return JSONResponse(payload, status_code=status)


async def unlock_settings_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    session = getattr(request.state, "web_session", None)
    rl_key = getattr(session, "session_id", None) or "local"
    allowed_rl, retry_after = runtime.auth_manager.rate_limiter.check("settings_unlock", rl_key)
    if not allowed_rl:
        wait_int = max(1, int(retry_after + 0.999))
        return JSONResponse(
            {"ok": False, "error": f"Too many failed settings unlock attempts. Retry in {wait_int}s.", "retry_after": wait_int},
            status_code=429,
            headers={"Cache-Control": "no-store", "Retry-After": str(wait_int)},
        )
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> tuple[dict[str, Any], int, dict[str, str]]:
        passphrase = body.get("passphrase")
        if passphrase is None:
            passphrase = body.get("unlock_passphrase")
        try:
            unlock_settings(str(passphrase) if passphrase is not None else None)
        except Exception as exc:
            _fails, lock_s = runtime.auth_manager.rate_limiter.record_failure("settings_unlock", rl_key)
            if lock_s > 0:
                wait_int = max(1, int(lock_s + 0.999))
                return (
                    {"ok": False, "error": f"Too many failed settings unlock attempts. Retry in {wait_int}s.", "retry_after": wait_int},
                    429,
                    {"Cache-Control": "no-store", "Retry-After": str(wait_int)},
                )
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400, {}
        runtime.auth_manager.rate_limiter.record_success("settings_unlock", rl_key)
        try:
            runtime.rebind_storage_from_settings()
            _rehydrate_active_user_from_session(runtime, request)
        except Exception as exc:
            logger.warning("Storage rebind warning during /api/settings/unlock: %s", redact_web_payload(str(exc)))
        runtime.clear_service_denials(status_codes={401})
        runtime.reload_clients()
        return _build_sanitized_settings_snapshot(runtime), 200, {}

    payload, status, extra_hdrs = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers=extra_hdrs or None)


async def lock_settings_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime

    def _run() -> dict[str, Any]:
        lock_settings()
        clear_unlocked_keys(mark_locked=True)
        clear_microsoft_auth_cache()
        runtime.clear_copilot_conversations()
        runtime.reload_clients()
        return _build_sanitized_settings_snapshot(runtime)

    payload = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload)


async def test_db_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> dict[str, Any]:
        overrides: dict[str, Any] = {"workspace_dir": runtime.workspace_dir}
        key_map = {
            "backend": "backend",
            "db_backend": "backend",
            "sqlite_path": "sqlite_path",
            "db_sqlite_path": "sqlite_path",
            "dsn": "dsn",
            "db_dsn": "dsn",
            "host": "host",
            "db_host": "host",
            "port": "port",
            "db_port": "port",
            "name": "database",
            "database": "database",
            "db_name": "database",
            "user": "username",
            "username": "username",
            "db_user": "username",
            "password": "password",
            "db_password": "password",
            "ssl_mode": "ssl_mode",
            "db_ssl_mode": "ssl_mode",
            "ssl_ca": "ssl_ca",
            "db_ssl_ca": "ssl_ca",
            "ssl_cert": "ssl_cert",
            "db_ssl_cert": "ssl_cert",
            "ssl_key": "ssl_key",
            "db_ssl_key": "ssl_key",
            "pool_size": "pool_size",
            "db_pool_size": "pool_size",
            "max_overflow": "max_overflow",
            "db_max_overflow": "max_overflow",
            "retention_days": "retention_days",
            "db_retention_days": "retention_days",
        }
        for src_key, dst_key in key_map.items():
            if src_key not in body:
                continue
            val = body.get(src_key)
            if val is None or str(val).strip() == "":
                continue
            if dst_key in ("password", "dsn") and str(val).strip() == "********":
                continue
            if dst_key in ("port", "pool_size", "max_overflow", "retention_days"):
                try:
                    if isinstance(val, bool):
                        raise ValueError("Boolean is not a valid integer")
                    overrides[dst_key] = int(val)
                except (TypeError, ValueError):
                    return {
                        "ok": False,
                        "dialect": str(body.get("backend") or "sqlite"),
                        "version": "",
                        "error": f"Invalid integer for {src_key}.",
                    }
            else:
                overrides[dst_key] = str(val).strip()

        try:
            cfg = get_database_config(**overrides)
        except (ConfigurationError, ValueError) as exc:
            err_text = _sanitize_db_error(exc)
            pw_val = str(overrides.get("password") or "")
            if pw_val:
                err_text = err_text.replace(pw_val, "<REDACTED>")
            return dict(
                redact_web_payload(
                    {
                        "ok": False,
                        "dialect": str(overrides.get("backend") or body.get("backend") or "sqlite"),
                        "version": "",
                        "error": err_text,
                    }
                )
            )
        res = _mp_resolve('test_db_connection', test_db_connection)(cfg)
        return dict(redact_web_payload(res))

    payload = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload)


async def list_profiles_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime

    def _run() -> dict[str, Any]:
        return {
            "ok": True,
            "active_profile": get_active_profile_name(),
            "profiles": _list_all_profiles(runtime),
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))


def _publish_profile_switched_sse(
    runtime: WebRuntimeState,
    *,
    previous_profile: str = "",
    action: str = "switched",
) -> None:
    cur_prof = (
        str(getattr(getattr(runtime.storage, "config", None), "profile_name", "default") or "default").strip()
        or "default"
    )
    runtime.sse_bus.publish(
        "settings_updated",
        {
            "kind": "profile_switched",
            "action": str(action or "switched"),
            "previous_profile": str(previous_profile or "").strip(),
            "profile_name": cur_prof,
            "active_profile": get_active_profile_name(),
            "mock_isolation_active": runtime.is_mock_isolation_active(),
            "is_db_isolated": runtime.is_mock_db_isolated(),
        },
    )


async def activate_profile_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    profile = str(body.get("profile") or "").strip()
    if not profile:
        return JSONResponse({"ok": False, "error": "Missing profile name."}, status_code=400)
    try:
        create_profile = parse_strict_bool(body.get("create"), field_name="create", default=True)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    is_admin = is_request_admin(request)
    sess_uid, user_unlocked, sess_dek = get_request_user_context(request)

    def _run() -> tuple[dict[str, Any], int]:
        env_prof = str(os.environ.get("SOCLENS_PROFILE") or "").strip()
        if env_prof and env_prof != profile:
            return {
                "ok": False,
                "error": (
                    f"Active profile is pinned to {env_prof!r} by SOCLENS_PROFILE; "
                    "unset SOCLENS_PROFILE or restart without it to switch profiles."
                ),
            }, 409
        existing_profiles = _list_all_profiles(runtime)
        exists = profile in existing_profiles
        if not exists and not is_admin:
            return {
                "ok": False,
                "error": "Admin mode is required to create new profiles.",
            }, 403
        if create_profile and not exists and not is_admin:
            return {
                "ok": False,
                "error": "Admin mode is required to create new profiles.",
            }, 403
        prev_profile = str(
            getattr(getattr(runtime.storage, "config", None), "profile_name", "default") or "default"
        ).strip()
        try:
            set_active_profile(profile, create=bool(create_profile or exists))
            clear_microsoft_auth_cache()
            runtime.clear_copilot_conversations()
            runtime.rebind_storage_from_settings()
            if user_unlocked and sess_uid and sess_dek is not None and runtime.storage_error is None:
                creds = runtime.storage.get_user_credentials(
                    sess_uid,
                    profile_name=runtime.storage.config.profile_name,
                    dek=sess_dek,
                )
                runtime.set_active_user_session(sess_uid, creds)
            else:
                runtime.reload_clients(reset_ssl_override=True)
            _publish_profile_switched_sse(runtime, previous_profile=prev_profile)
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        return _build_sanitized_settings_snapshot(runtime, is_admin=is_admin), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def delete_profile_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    if not is_request_admin(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to delete profiles."},
            status_code=403,
        )
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    profile = str(body.get("profile") or "").strip()
    if not profile:
        return JSONResponse({"ok": False, "error": "Missing profile name."}, status_code=400)
    sess_uid, user_unlocked, sess_dek = get_request_user_context(request)

    def _run() -> tuple[dict[str, Any], int]:
        prev_profile = str(
            getattr(getattr(runtime.storage, "config", None), "profile_name", "default") or "default"
        ).strip()
        try:
            delete_profile(profile)
            clear_microsoft_auth_cache()
            runtime.clear_copilot_conversations()
            runtime.rebind_storage_from_settings()
            if user_unlocked and sess_uid and sess_dek is not None and runtime.storage_error is None:
                creds = runtime.storage.get_user_credentials(
                    sess_uid,
                    profile_name=runtime.storage.config.profile_name,
                    dek=sess_dek,
                )
                runtime.set_active_user_session(sess_uid, creds)
            else:
                runtime.reload_clients(reset_ssl_override=True)
            _publish_profile_switched_sse(runtime, previous_profile=prev_profile, action="cleared")
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        return _build_sanitized_settings_snapshot(runtime, is_admin=True), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def clear_profile_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    if not is_request_admin(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to clear profiles."},
            status_code=403,
        )
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    profile = str(body.get("profile") or "").strip() or None
    sess_uid, user_unlocked, sess_dek = get_request_user_context(request)

    def _run() -> tuple[dict[str, Any], int]:
        prev_profile = str(
            getattr(getattr(runtime.storage, "config", None), "profile_name", "default") or "default"
        ).strip()
        try:
            clear_profile_settings(profile=profile)
            clear_microsoft_auth_cache()
            runtime.clear_copilot_conversations()
            runtime.rebind_storage_from_settings()
            if user_unlocked and sess_uid and sess_dek is not None and runtime.storage_error is None:
                creds = runtime.storage.get_user_credentials(
                    sess_uid,
                    profile_name=runtime.storage.config.profile_name,
                    dek=sess_dek,
                )
                runtime.set_active_user_session(sess_uid, creds)
            else:
                runtime.reload_clients(reset_ssl_override=True)
            _publish_profile_switched_sse(runtime, previous_profile=prev_profile, action="cleared")
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        return _build_sanitized_settings_snapshot(runtime, is_admin=True), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


def _reset_multi_instance_entry(
    runtime: WebRuntimeState,
    request: Request,
    mi_req: Mapping[str, Any],
    *,
    is_admin: bool,
    resp_is_admin: bool,
    target_profile: str | None,
) -> tuple[dict[str, Any], int]:
    """Reset one or more fields on a single multi-instance entry without deleting the slot."""
    raw_mi_key = str(mi_req.get("key") or "").strip()
    mi_key = resolve_setting_key(raw_mi_key) or raw_mi_key
    if mi_key not in _MULTI_INSTANCE_RESET_FIELD_DEFAULTS:
        return {"ok": False, "error": f"Unsupported multi-instance setting key: {raw_mi_key!r}."}, 400
    perm_err = _check_keys_write_permission(
        runtime, [mi_key], is_admin=is_admin, target_profile=target_profile
    )
    if perm_err:
        return {"ok": False, "error": perm_err}, 403
    if _mp_resolve('is_settings_locked', is_settings_locked)():
        return {"ok": False, "error": "Settings store is locked. Unlock settings before resetting."}, 400

    inst_id = str(mi_req.get("instance_id") or "").strip()
    if not inst_id:
        return {"ok": False, "error": "multi_instance.instance_id is required."}, 400

    defaults_map = _MULTI_INSTANCE_RESET_FIELD_DEFAULTS[mi_key]
    allowed_fields = set(defaults_map.keys()) | {"label", "enabled"}
    if mi_req.get("fields") is not None:
        if not isinstance(mi_req.get("fields"), list) or not mi_req.get("fields"):
            return {"ok": False, "error": "multi_instance.fields must be a non-empty list."}, 400
        target_fields = [str(f).strip() for f in mi_req["fields"] if str(f).strip()]
    elif mi_req.get("field") is not None and str(mi_req.get("field") or "").strip():
        target_fields = [str(mi_req["field"]).strip()]
    else:
        target_fields = list(defaults_map.keys())

    invalid_fields = [f for f in target_fields if f not in allowed_fields]
    if invalid_fields:
        return {
            "ok": False,
            "error": f"Unsupported multi-instance field(s) for {mi_key}: {', '.join(invalid_fields)}.",
        }, 400

    active_profile = get_active_profile_name()
    eff_profile = target_profile or active_profile
    is_active_target = eff_profile == active_profile
    query_profile = None if is_active_target else eff_profile

    existing_saved = get_profile_settings(profile=target_profile)
    saved_raw = existing_saved.get(mi_key)
    only_session = False
    if saved_raw is not None:
        raw_list_val: str | None = str(saved_raw)
    else:
        src_val, src_name = get_setting_with_source(mi_key, profile=query_profile)
        if not src_val or src_name in ("default", "unset"):
            return {"ok": False, "error": f"No saved or session configuration found for {mi_key}."}, 404
        if src_name.startswith("env:") and not (
            runtime.storage_error is None
            and mi_key in runtime.storage.get_admin_controlled_setting_map(profile_name=eff_profile)
        ):
            return {
                "ok": False,
                "error": f"{mi_key} is governed solely by environment variable ({src_name[4:]}) and cannot be reset here.",
            }, 400
        raw_list_val = src_val
        only_session = src_name == "session" and runtime.storage_error is None and (
            mi_key not in runtime.storage.get_admin_controlled_setting_map(profile_name=eff_profile)
        )

    items = _parse_instance_list_raw(raw_list_val)
    prefix = "rf" if mi_key == "rf_additional_tokens" else ("s1" if mi_key == "s1_instances" else "splunk")
    lbl_prefix = "RF Token" if mi_key == "rf_additional_tokens" else ("SentinelOne" if mi_key == "s1_instances" else "Splunk")
    matched_item: dict[str, Any] | None = None
    matched_idx = -1
    for idx, item in enumerate(items):
        cur_id = str(item.get("id") or f"{prefix}-{idx + 2}").strip()
        if cur_id == inst_id:
            matched_item = item
            matched_idx = idx
            break
    if matched_item is None:
        return {"ok": False, "error": f"Instance {inst_id!r} not found in {mi_key}."}, 404

    for fld in target_fields:
        if fld == "label":
            matched_item["label"] = f"{lbl_prefix} {matched_idx + 2}"
        elif fld == "enabled":
            matched_item["enabled"] = True
        else:
            def_val = defaults_map[fld]
            if def_val is None:
                matched_item.pop(fld, None)
            else:
                matched_item[fld] = def_val

    updated_json = json.dumps(items, separators=(",", ":"))
    val_errs = validate_settings_values({mi_key: updated_json})
    if val_errs:
        return {"ok": False, "error": "; ".join(f"{k}: {err}" for k, err in val_errs)}, 400

    if only_session:
        if is_active_target:
            set_session_overrides({mi_key: updated_json}, vault_hydrated=False)
    else:
        try:
            save_profile_settings({mi_key: updated_json}, profile=target_profile, replace=False)
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        if is_active_target and not is_vault_hydrated_setting(mi_key):
            clear_session_overrides([mi_key])
        if is_admin and runtime.storage_error is None:
            _push_admin_settings_to_db(runtime, {mi_key: updated_json}, target_profile=target_profile)

    if is_active_target:
        _apply_setting_mutation_side_effects(runtime, request, [mi_key], broadcast_update=True)

    snap = _build_sanitized_settings_snapshot(runtime, profile=target_profile, is_admin=resp_is_admin)
    snap["reset_keys"] = [mi_key]
    snap["reset_instance_id"] = inst_id
    snap["reset_fields"] = target_fields
    snap["message"] = (
        f"Reset {', '.join(target_fields)} on {matched_item.get('label') or inst_id}."
    )
    return snap, 200


async def reset_settings_endpoint(request: Request) -> JSONResponse:
    """Reset individual setting keys, a category, or a multi-instance slot field to defaults/unset."""
    runtime: WebRuntimeState = request.app.state.runtime
    is_admin = is_request_admin(request)
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    req_scope = str(body.get("scope") or request.query_params.get("scope") or "").strip().lower()
    resp_is_admin = False if req_scope == "user" else is_admin
    target_profile = str(body.get("profile") or "").strip() or None
    try:
        unmap_vault = parse_strict_bool(body.get("unmap_vault"), field_name="unmap_vault", default=False)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        multi_req = body.get("multi_instance")
        if multi_req is not None:
            if not isinstance(multi_req, dict):
                return {"ok": False, "error": "'multi_instance' must be a JSON object."}, 400
            return _reset_multi_instance_entry(
                runtime,
                request,
                multi_req,
                is_admin=is_admin,
                resp_is_admin=resp_is_admin,
                target_profile=target_profile,
            )

        raw_keys = body.get("keys")
        if raw_keys is None and body.get("key") is not None:
            raw_keys = [body.get("key")]
        raw_cat = str(body.get("category") or "").strip()

        if raw_keys is None and not raw_cat:
            return {
                "ok": False,
                "error": "Provide 'keys', 'key', 'category', or 'multi_instance' to reset.",
            }, 400

        reset_keys: list[str] = []
        seen_keys: set[str] = set()

        if raw_keys is not None:
            if not isinstance(raw_keys, list) or not raw_keys:
                return {"ok": False, "error": "'keys' must be a non-empty list of setting keys."}, 400
            resolved_explicit: list[str] = []
            for rk in raw_keys:
                canon = resolve_setting_key(str(rk))
                if canon is None:
                    return {"ok": False, "error": f"Unknown setting key: {rk!r}"}, 400
                if canon not in seen_keys:
                    seen_keys.add(canon)
                    resolved_explicit.append(canon)
            perm_err = _check_keys_write_permission(
                runtime, resolved_explicit, is_admin=is_admin, target_profile=target_profile
            )
            if perm_err:
                return {"ok": False, "error": perm_err}, 403
            reset_keys.extend(resolved_explicit)

        if raw_cat:
            valid_cats = {cid for cid, _clbl in SETTING_CATEGORIES}
            if raw_cat not in valid_cats:
                return {"ok": False, "error": f"Unknown setting category: {raw_cat!r}"}, 400
            if not is_admin and raw_cat in ADMIN_ONLY_SETTING_CATEGORIES:
                return {
                    "ok": False,
                    "error": f"Admin mode is required to reset category {raw_cat!r}.",
                }, 403
            db_locked = _get_db_locked_keys(
                runtime, is_admin=is_admin, target_profile=target_profile
            )
            cat_added = 0
            for spec in SETTING_SPECS:
                if spec.category != raw_cat:
                    continue
                if not is_admin and (spec.key in ADMIN_ONLY_SETTING_KEYS or spec.key in db_locked):
                    continue
                cat_added += 1
                if spec.key not in seen_keys:
                    seen_keys.add(spec.key)
                    reset_keys.append(spec.key)
            if cat_added == 0:
                return {
                    "ok": False,
                    "error": f"No settings in category {raw_cat!r} are editable in your current role.",
                }, 403

        if not reset_keys:
            return {"ok": False, "error": "No valid setting keys selected for reset."}, 400

        if _mp_resolve('is_settings_locked', is_settings_locked)():
            return {
                "ok": False,
                "error": "Settings store is locked. Unlock settings before resetting.",
            }, 400

        existing_saved = get_profile_settings(profile=target_profile)
        disk_updates: dict[str, str | None] = {
            k: None for k in reset_keys if k in existing_saved
        }
        if unmap_vault and is_admin and "vault_secret_map" not in seen_keys:
            raw_vmap = existing_saved.get("vault_secret_map") or get_effective_setting("vault_secret_map")
            if raw_vmap:
                try:
                    vmap = parse_vault_secret_map(raw_vmap, strict=False)
                except ValueError:
                    vmap = {}
                removed_map = False
                for rk in reset_keys:
                    if rk in vmap:
                        vmap.pop(rk, None)
                        removed_map = True
                if removed_map:
                    disk_updates["vault_secret_map"] = serialize_vault_secret_map(vmap) or None

        if disk_updates:
            try:
                save_profile_settings(disk_updates, profile=target_profile, replace=False)
            except Exception as exc:
                return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        active_profile = get_active_profile_name()
        eff_profile = target_profile or active_profile
        is_active_target = eff_profile == active_profile

        if is_active_target:
            clear_session_overrides(reset_keys)
            if "vault_secret_map" in disk_updates:
                clear_session_overrides(["vault_secret_map"])

        if is_admin and runtime.storage_error is None:
            for k in reset_keys:
                if k in runtime.storage._FORBIDDEN_DB_CONTROLLED_KEYS:
                    continue
                runtime.storage.delete_admin_controlled_setting(k, profile_name=target_profile)
            if "vault_secret_map" in disk_updates:
                _push_admin_settings_to_db(
                    runtime,
                    {"vault_secret_map": disk_updates["vault_secret_map"]},
                    target_profile=target_profile,
                )
            elif is_active_target:
                runtime.rehydrate_controlled_settings_from_db()

        if is_active_target:
            rebind_err = _apply_setting_mutation_side_effects(
                runtime,
                request,
                reset_keys,
                tz_value=None,
                rebind_db=True,
                broadcast_update=True,
            )
            if rebind_err:
                return {"ok": False, "error": f"Settings reset, but {rebind_err}"}, 400
            if is_admin and runtime.storage_error is None and any(k in _DB_REBIND_KEYS for k in reset_keys):
                runtime.rehydrate_controlled_settings_from_db()

        env_overridden = [k for k in reset_keys if get_env_override_for_setting(k) is not None]
        snap = _build_sanitized_settings_snapshot(runtime, profile=target_profile, is_admin=resp_is_admin)
        snap["reset_keys"] = reset_keys
        snap["env_overridden_keys"] = env_overridden
        if len(reset_keys) == 1:
            spec_obj = SETTING_SPECS_BY_KEY.get(reset_keys[0])
            lbl = spec_obj.label if spec_obj else reset_keys[0]
            msg = f"Reset {lbl} ({reset_keys[0]})."
        elif raw_cat:
            cat_label = dict(SETTING_CATEGORIES).get(raw_cat, raw_cat)
            msg = f"Reset {len(reset_keys)} setting(s) in {cat_label}."
        else:
            msg = f"Reset {len(reset_keys)} setting(s)."
        if env_overridden:
            msg += f" ENV override remains active for: {', '.join(env_overridden)}."
        snap["message"] = msg
        return snap, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)

async def get_timezone_endpoint(request: Request) -> JSONResponse:
    from soclens.platform.timezone import describe_timezone_for_web

    return JSONResponse({"ok": True, **describe_timezone_for_web()}, headers={"Cache-Control": "no-store"})


async def post_timezone_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    raw_tz = body.get("timezone")
    tz_str = str(raw_tz if raw_tz is not None else "").strip()
    if not tz_str:
        return JSONResponse({"ok": False, "error": "Timezone value cannot be empty."}, status_code=400)
    try:
        persist = parse_strict_bool(body.get("persist"), field_name="persist", default=True)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _apply() -> tuple[dict[str, Any], int]:
        try:
            info = runtime.set_display_timezone(tz_str, persist=persist)
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        return {"ok": True, **info, "message": f"Timezone set to {info['timezone']} ({info['timezone_label']})."}, 200

    payload, status = await anyio.to_thread.run_sync(_apply)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def get_identity_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    return JSONResponse(
        {"ok": True, **runtime.get_analyst_identity()},
        headers={"Cache-Control": "no-store"},
    )


async def post_identity_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    try:
        reset = parse_strict_bool(body.get("reset"), field_name="reset", default=False)
        persist = parse_strict_bool(body.get("persist"), field_name="persist", default=True)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    raw_id = body.get("analyst_id")
    analyst_val = None if reset else ("" if raw_id is None else str(raw_id).strip())
    if not reset and not analyst_val:
        return JSONResponse(
            {"ok": False, "error": "Provide 'analyst_id' or set 'reset': true to revert to auto-detection."},
            status_code=400,
        )
    if analyst_val is not None:
        errs = validate_settings_values({"analyst_id": analyst_val})
        if errs:
            return JSONResponse({"ok": False, "error": errs[0][1]}, status_code=400)

    def _apply() -> tuple[dict[str, Any], int]:
        try:
            info = runtime.set_analyst_identity(analyst_val, persist=persist)
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        action_msg = (
            f"Analyst identity reset to auto-detected '{info['analyst_id']}'."
            if reset
            else f"Analyst identity set to '{info['analyst_id']}'."
        )
        return {"ok": True, **info, "message": action_msg}, 200

    payload, status = await anyio.to_thread.run_sync(_apply)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})
