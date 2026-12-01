"""Settings, in-memory Vault unlock, profile, and database configuration routes."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import time
from collections.abc import Mapping
from typing import Any

import anyio
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from soclens import settings as _settings_mod
from soclens.config import (
    COPILOT_LLM_PROVIDERS,
    DEFAULT_GEMINI_MODEL,
    ConfigurationError,
    _normalize_llm_provider,
    get_database_config,
    get_effective_setting,
    get_local_llm_config,
    get_osint_config,
    get_rf_base_url,
    get_rf_token_instances,
    get_secret_store_config,
    get_sentinelone_config,
    get_sentinelone_instances,
    get_splunk_config,
    get_splunk_instances,
    hydrate_secrets_from_store,
    normalize_llm_model_name,
)
from soclens.copilot import clear_microsoft_auth_cache
from soclens.llm import LocalLLMClient
from soclens.osint import OSINTClient
from soclens.sentinelone import SentinelOneClient
from soclens.settings import (
    DB_SECRET_MANAGED_SETTING_KEYS,
    SECRET_MANAGED_SETTING_KEYS,
    SETTING_CATEGORIES,
    SETTING_SPECS,
    SETTING_SPECS_BY_KEY,
    clear_profile_settings,
    clear_session_overrides,
    clear_unlocked_keys,
    delete_profile,
    describe_all_settings,
    get_active_profile_name,
    get_env_override_for_setting,
    get_profile_settings,
    get_setting_with_source,
    get_settings_storage_info,
    inspect_settings_encryption,
    is_settings_locked,
    is_vault_hydrated_setting,
    list_profiles,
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
from soclens.splunk import SplunkValidator
from soclens.splunk_es import SPLUNK_ES_APP
from soclens.storage import _sanitize_db_error, test_db_connection
from soclens.web.security import (
    get_request_user_context,
    is_request_admin,
    is_sensitive_setting_key,
    parse_strict_bool,
    redact_web_payload,
    sanitize_settings_items_for_web,
)
from soclens.web.state import WebRuntimeState

logger = logging.getLogger("soclens.web")

ADMIN_ONLY_SETTING_CATEGORIES: frozenset[str] = frozenset(
    {
        "database",
        "secret_manager",
        "ai",
        "recorded_future",
        "splunk",
        "sentinelone",
        "network",
        "osint",
    }
)

ADMIN_ONLY_SETTING_KEYS: frozenset[str] = frozenset(
    {
        "soclens_default_table_fields",
        "soclens_default_suppress_fields",
        "soclens_tenant_field",
        "rf_logo_overrides_file",
        "rf_ignored_hashes_file",
        "rf_ignored_hashes",
    }
)

_AI_CACHE_INVALIDATION_KEYS: frozenset[str] = frozenset(
    {
        "rf_llm_provider",
        "rf_llm_model",
        "rf_llm_base_url",
        "rf_llm_api_key",
        "rf_llm_verify_ssl",
        "gemini_api_key",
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
    }
)
_MS_AUTH_CACHE_CLEAR_KEYS: frozenset[str] = frozenset(
    {
        "ms_copilot_auth_mode",
        "ms_copilot_tenant_id",
        "ms_copilot_client_id",
        "ms_copilot_client_secret",
        "ms_copilot_client_cert_path",
        "ms_copilot_oauth_scope",
        "ms_copilot_authority_host",
        "ms_copilot_bearer_token",
    }
)


GLOBAL_SYNC_TOKEN_KEYS: frozenset[str] = frozenset(
    {
        "rf_api_token",
        "rf_sandbox_api_token",
        "rf_asi_api_key",
        "rf_pfi_token",
        "rf_riskrecon_token",
        "rf_additional_tokens",
        "s1_api_token",
        "s1_instances",
        "splunk_token",
        "splunk_username",
        "splunk_password",
        "splunk_instances",
    }
)
HEADLESS_ONLY_TOKEN_KEYS = GLOBAL_SYNC_TOKEN_KEYS


def _normalize_setting_ai_value(key: str, raw_val: Any, *, source_label: str) -> str | None:
    if key == "rf_llm_model":
        cleaned = normalize_llm_model_name(raw_val)
        if raw_val is not None and str(raw_val).strip() and cleaned is None:
            logger.warning(
                "Cleared sentinel AI model value %r on %s.",
                str(raw_val).strip(),
                source_label,
            )
        return cleaned
    if key == "rf_llm_provider":
        cleaned = normalize_llm_model_name(raw_val)
        if cleaned is None:
            return None
        try:
            return _normalize_llm_provider(cleaned)
        except ConfigurationError:
            return cleaned
    if raw_val is None:
        return None
    stripped = str(raw_val).strip()
    return stripped if stripped else None

_DB_REBIND_KEYS: frozenset[str] = frozenset(
    {
        "db_backend",
        "db_sqlite_path",
        "db_dsn",
        "db_host",
        "db_port",
        "db_name",
        "db_user",
        "db_password",
        "db_ssl_mode",
        "db_ssl_ca",
        "db_ssl_cert",
        "db_ssl_key",
        "db_pool_size",
        "db_max_overflow",
        "db_retention_days",
        "workstation_id",
        "analyst_id",
    }
)


def _clear_denials_for_setting_keys(runtime: WebRuntimeState, keys: list[str] | set[str]) -> None:
    """Invalidate stale cached API denials when credentials or connection settings change."""
    if not keys:
        return
    lowered = [str(k or "").strip().lower() for k in keys if str(k or "").strip()]
    if any(
        k.startswith(
            ("rf_api", "rf_additional", "rf_base", "rf_verify", "rf_ca", "rf_asi", "rf_pfi", "rf_riskrecon", "rf_timeout", "https_proxy", "http_proxy")
        )
        for k in lowered
    ):
        runtime.clear_service_denials("recorded_future")
    if any(k.startswith("rf_sandbox") for k in lowered):
        runtime.clear_service_denials("recorded_future_sandbox")
    if any(k.startswith("splunk_") for k in lowered):
        runtime.clear_service_denials("splunk_es")
        runtime.clear_service_denials("splunk")
    if any(k.startswith("s1_") for k in lowered):
        runtime.clear_service_denials("sentinelone")
    if any(
        k.startswith(("vault_", "tss_", "akeyless_", "onepassword_", "bitwarden_"))
        for k in lowered
    ):
        runtime.clear_service_denials(status_codes={401})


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


def _parse_instance_list_raw(raw_val: Any) -> list[dict[str, Any]]:
    if raw_val is None:
        return []
    if isinstance(raw_val, list):
        return [dict(item) for item in raw_val if isinstance(item, dict)]
    cleaned = str(raw_val).strip()
    if not cleaned:
        return []
    try:
        parsed = json.loads(cleaned)
    except ValueError:
        return []
    if not isinstance(parsed, list):
        return []
    return [dict(item) for item in parsed if isinstance(item, dict)]


_MULTI_INSTANCE_SECRET_FIELDS: dict[str, tuple[str, ...]] = {
    "rf_additional_tokens": ("api_token",),
    "s1_instances": ("api_token",),
    "splunk_instances": ("token", "password"),
}


def _merge_multi_instance_secrets(
    canon: str,
    raw_val: Any,
    existing_raw: str | None,
) -> str | None:
    """Merge incoming multi-instance JSON/list with existing saved secrets when masked/omitted."""
    if raw_val is None:
        return None
    if isinstance(raw_val, str):
        if not raw_val.strip():
            return None
        if raw_val.strip() == "********":
            return existing_raw
        try:
            parsed = json.loads(raw_val)
        except ValueError:
            return raw_val.strip()
    elif isinstance(raw_val, list):
        parsed = raw_val
    else:
        return str(raw_val).strip() or None

    if not isinstance(parsed, list):
        return json.dumps(parsed, separators=(",", ":"))

    secret_fields = _MULTI_INSTANCE_SECRET_FIELDS.get(canon, ())
    existing_items = _parse_instance_list_raw(existing_raw)
    existing_by_id: dict[str, dict[str, Any]] = {}
    for idx, ex in enumerate(existing_items):
        ex_id = str(ex.get("id") or f"inst-{idx + 2}").strip()
        if ex_id:
            existing_by_id[ex_id] = ex

    merged: list[dict[str, Any]] = []
    for idx, item in enumerate(parsed):
        if not isinstance(item, dict):
            continue
        out = dict(item)
        inst_id = str(out.get("id") or "").strip()
        if not inst_id:
            prefix = "rf" if canon == "rf_additional_tokens" else ("s1" if canon == "s1_instances" else "splunk")
            inst_id = f"{prefix}-{idx + 2}"
            out["id"] = inst_id
        prev = existing_by_id.get(inst_id, {})
        for sf in secret_fields:
            clear_raw = out.pop(f"clear_{sf}", None)
            if clear_raw is True or (
                isinstance(clear_raw, str) and clear_raw.strip().lower() in ("true", "1", "yes", "on")
            ):
                out.pop(sf, None)
                continue
            incoming = out.get(sf)
            inc_str = "" if incoming is None else str(incoming).strip()
            if not inc_str or inc_str == "********":
                prev_val = prev.get(sf)
                if prev_val is not None and str(prev_val).strip():
                    out[sf] = str(prev_val).strip()
                else:
                    out.pop(sf, None)
            else:
                out[sf] = inc_str
        merged.append(out)
    return json.dumps(merged, separators=(",", ":"))


def _sanitize_multi_instances_for_web(query_profile: str | None) -> dict[str, list[dict[str, Any]]]:
    """Return non-secret multi-instance metadata + boolean configured flags for Web UI."""
    rf_raw, _ = get_setting_with_source("rf_additional_tokens", profile=query_profile)
    s1_raw, _ = get_setting_with_source("s1_instances", profile=query_profile)
    sp_raw, _ = get_setting_with_source("splunk_instances", profile=query_profile)

    rf_list: list[dict[str, Any]] = []
    for idx, item in enumerate(_parse_instance_list_raw(rf_raw)):
        rf_list.append(
            {
                "id": str(item.get("id") or f"rf-{idx + 2}").strip(),
                "label": str(item.get("label") or f"RF Token {idx + 2}").strip(),
                "base_url": str(item.get("base_url") or "https://api.recordedfuture.com").strip(),
                "enabled": item.get("enabled", True) not in (False, "false", "0", "no", "off"),
                "cred_configured": bool(str(item.get("api_token") or "").strip()),
            }
        )

    s1_list: list[dict[str, Any]] = []
    for idx, item in enumerate(_parse_instance_list_raw(s1_raw)):
        s1_list.append(
            {
                "id": str(item.get("id") or f"s1-{idx + 2}").strip(),
                "label": str(item.get("label") or f"SentinelOne {idx + 2}").strip(),
                "console_url": str(item.get("console_url") or "").strip(),
                "account_id": str(item.get("account_id") or "").strip(),
                "site_id": str(item.get("site_id") or "").strip(),
                "verify_ssl": str(item.get("verify_ssl") or "").strip(),
                "timeout": str(item.get("timeout") or "30.0").strip(),
                "enabled": item.get("enabled", True) not in (False, "false", "0", "no", "off"),
                "cred_configured": bool(str(item.get("api_token") or "").strip()),
            }
        )

    sp_list: list[dict[str, Any]] = []
    for idx, item in enumerate(_parse_instance_list_raw(sp_raw)):
        sp_list.append(
            {
                "id": str(item.get("id") or f"splunk-{idx + 2}").strip(),
                "label": str(item.get("label") or f"Splunk {idx + 2}").strip(),
                "host": str(item.get("host") or "").strip(),
                "username": str(item.get("username") or "").strip(),
                "app": str(item.get("app") or "SplunkEnterpriseSecuritySuite").strip(),
                "verify_ssl": str(item.get("verify_ssl") or "false").strip(),
                "enabled": item.get("enabled", True) not in (False, "false", "0", "no", "off"),
                "cred_configured": bool(str(item.get("token") or "").strip()),
                "pass_configured": bool(str(item.get("password") or "").strip()),
            }
        )

    return {
        "rf_additional_tokens": rf_list,
        "s1_instances": s1_list,
        "splunk_instances": sp_list,
    }


def _list_all_profiles(runtime: WebRuntimeState) -> list[str]:
    names = set(list_profiles())
    if runtime.storage_error is None:
        try:
            names.update(runtime.storage.list_controlled_profiles())
        except Exception:
            pass
    names.add("default")
    return sorted(names)


def _build_sanitized_settings_snapshot(
    runtime: WebRuntimeState,
    *,
    profile: str | None = None,
    is_admin: bool = True,
) -> dict[str, Any]:
    locked = is_settings_locked()
    encryption = inspect_settings_encryption()
    storage_info = get_settings_storage_info()
    active_profile = get_active_profile_name()
    target_profile = profile or active_profile
    query_profile = None if (profile is None or profile == active_profile) else target_profile
    profiles = _list_all_profiles(runtime)

    raw_items = describe_all_settings(reveal=False, profile=query_profile)
    raw_lookup: dict[str, tuple[str | None, bool]] = {}
    saved_map = get_profile_settings(profile=target_profile)
    for spec in SETTING_SPECS:
        val, _src = get_setting_with_source(spec.key, profile=query_profile)
        raw_saved = saved_map.get(spec.key)
        if spec.key == "rf_llm_model":
            val = normalize_llm_model_name(val)
            has_saved = bool(normalize_llm_model_name(raw_saved))
        elif spec.key == "rf_llm_provider":
            val = normalize_llm_model_name(val)
            has_saved = bool(normalize_llm_model_name(raw_saved))
        else:
            has_saved = bool(str(raw_saved or "").strip())
        raw_lookup[spec.key] = (val, has_saved)

    controlled_map: dict[str, dict[str, Any]] = {}
    if runtime.storage_error is None:
        try:
            for item in runtime.storage.get_admin_controlled_settings(
                profile_name=target_profile, include_secrets=False
            ):
                controlled_map[str(item["key"])] = item
        except Exception:
            pass

    sanitized_items = sanitize_settings_items_for_web(raw_items, raw_lookup=raw_lookup)
    for item in sanitized_items:
        k = str(item.get("key") or "")
        ctrl = controlled_map.get(k)
        item["admin_controlled"] = bool(ctrl is not None)
        item["locked_for_analysts"] = bool(ctrl and ctrl.get("locked_for_analysts"))
        item["global_sync_only"] = k in GLOBAL_SYNC_TOKEN_KEYS
        item["headless_only"] = False
        if item.get("key") in ("rf_llm_model", "rf_llm_provider"):
            clean_val = normalize_llm_model_name(item.get("value")) or ""
            clean_saved = normalize_llm_model_name(item.get("saved_value")) or ""
            item["value"] = clean_val
            item["saved_value"] = clean_saved
            item["has_saved"] = bool(clean_saved)
            item["configured"] = bool(clean_val) or bool(clean_saved)
            if not item["configured"] and item.get("source") != "unset":
                item["source"] = "unset"

    categories_list = [{"id": cid, "label": clabel} for cid, clabel in SETTING_CATEGORIES]
    if not is_admin:
        categories_list = [
            c for c in categories_list if c["id"] not in ADMIN_ONLY_SETTING_CATEGORIES
        ]
        sanitized_items = [
            it
            for it in sanitized_items
            if str(it.get("category") or "") not in ADMIN_ONLY_SETTING_CATEGORIES
            and str(it.get("key") or "") not in ADMIN_ONLY_SETTING_KEYS
            and not bool(it.get("locked_for_analysts"))
        ]
    db_cfg = runtime.storage.config
    db_summary = {
        "backend": db_cfg.backend,
        "dialect": runtime.storage.dialect,
        "sqlite_path": str(db_cfg.sqlite_path) if db_cfg.sqlite_path else "",
        "host": db_cfg.host or "",
        "port": db_cfg.port,
        "name": db_cfg.database or "",
        "user": db_cfg.username or "",
        "password_configured": bool(db_cfg.password),
        "dsn_configured": bool(db_cfg.dsn),
        "ssl_mode": db_cfg.ssl_mode or "",
        "pool_size": db_cfg.pool_size,
        "max_overflow": db_cfg.max_overflow,
        "retention_days": db_cfg.retention_days,
        "workstation_id": db_cfg.workstation_id,
        "profile_name": db_cfg.profile_name,
        "analyst_id": db_cfg.analyst_id,
        "storage_ok": runtime.storage_error is None,
        "storage_error": runtime.storage_error,
    }
    return redact_web_payload(
        {
            "ok": True,
            "locked": locked,
            "storage_ok": runtime.storage_error is None,
            "storage_error": runtime.storage_error,
            "encryption": {
                "encrypted": bool(encryption.get("encrypted", False)),
                "mode": encryption.get("mode"),
                "locked": locked,
                "kdf": encryption.get("kdf"),
            },
            "active_profile": active_profile,
            "profile": target_profile,
            "profiles": profiles,
            "storage_info": {
                "path": str(storage_info.get("path") or ""),
                "exists": bool(storage_info.get("exists", False)),
                "locked": locked,
            },
            "categories": categories_list,
            "settings": sanitized_items,
            "admin_filtered": not is_admin,
            "multi_instances": _sanitize_multi_instances_for_web(query_profile),
            "db_config": db_summary,
        }
    )


async def get_settings_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    profile = request.query_params.get("profile") or None
    scope = str(request.query_params.get("scope") or "").strip().lower()
    is_admin = False if scope == "user" else is_request_admin(request)
    payload = await anyio.to_thread.run_sync(
        lambda: _build_sanitized_settings_snapshot(runtime, profile=profile, is_admin=is_admin)
    )
    return JSONResponse(payload)


def _rehydrate_active_user_from_session(runtime: WebRuntimeState, request: Request) -> None:
    """Re-sync decrypted personal credentials for the active unlocked HTTP session after storage/profile rebinds."""
    sess_uid, user_unlocked, sess_dek = get_request_user_context(request)
    if not user_unlocked or not sess_uid or sess_dek is None or runtime.storage_error is not None:
        return
    try:
        creds = runtime.storage.get_user_credentials(
            sess_uid,
            profile_name=runtime.storage.config.profile_name,
            dek=sess_dek,
        )
        runtime.set_active_user_session(sess_uid, creds)
    except Exception as exc:
        logger.debug("Unable to rehydrate active user credentials after storage rebind: %s", exc)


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
        from soclens.timezone import reset_active_timezone, set_active_timezone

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
                    from soclens.timezone import reset_active_timezone, set_active_timezone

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
        res = test_db_connection(cfg)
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
    if is_settings_locked():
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

        if is_settings_locked():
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


async def hydrate_secrets_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    is_admin = is_request_admin(request)
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    try:
        force = parse_strict_bool(body.get("force"), field_name="force", default=True)
        overwrite = parse_strict_bool(
            body.get("overwrite_existing"), field_name="overwrite_existing", default=False
        )
        persist = parse_strict_bool(body.get("persist"), field_name="persist", default=False)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        try:
            ovr_settings, _cfg_kw, non_auth = _extract_secret_store_overrides(
                body, allow_all=is_admin
            )
        except PermissionError as exc:
            return {"ok": False, "error": str(exc)}, 403
        except ValueError as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        if non_auth and not is_admin:
            return {
                "ok": False,
                "error": "Admin mode is required to supply secret store configuration overrides.",
            }, 403
        if ovr_settings and not is_admin:
            return {
                "ok": False,
                "error": "Admin mode is required to override global secret store credentials.",
            }, 403

        if ovr_settings:
            val_errors = validate_settings_values(ovr_settings)
            if val_errors:
                msg = "; ".join(f"{k}: {err}" for k, err in val_errors)
                return {"ok": False, "error": msg}, 400
            if persist:
                try:
                    save_profile_settings(ovr_settings, replace=False)
                except Exception as exc:
                    return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
                _push_admin_settings_to_db(runtime, ovr_settings)
            else:
                set_session_overrides(ovr_settings, vault_hydrated=False)

        try:
            hydrated = hydrate_secrets_from_store(
                force=force,
                overwrite_existing=overwrite,
                verify_ssl=runtime._resolve_runtime_verify_ssl_override(),
            )
            if any(k in _DB_REBIND_KEYS for k in hydrated):
                runtime.rebind_storage_from_settings()
                _rehydrate_active_user_from_session(runtime, request)
            _clear_denials_for_setting_keys(runtime, list(hydrated.keys()))
            runtime.clear_service_denials(status_codes={401})
            runtime.reload_clients()
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        hydrated_keys = sorted(hydrated.keys())
        if hydrated_keys:
            runtime.sse_bus.publish(
                "broadcast", {"kind": "settings_updated", "keys": hydrated_keys}
            )
        warning, skipped_keys = _diagnose_empty_hydration(
            hydrated_keys=hydrated_keys,
            force=force,
            overwrite_existing=overwrite,
            verify_ssl=runtime._resolve_runtime_verify_ssl_override(),
        )
        res_payload: dict[str, Any] = {
            "ok": True,
            "hydrated_keys": hydrated_keys,
            "count": len(hydrated_keys),
        }
        if warning:
            res_payload["warning"] = warning
        if skipped_keys:
            res_payload["skipped_keys"] = skipped_keys
        return res_payload, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(redact_web_payload(payload), status_code=status, headers={"Cache-Control": "no-store"})


async def test_connections_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime

    def _run() -> dict[str, Any]:
        results: dict[str, Any] = {}
        try:
            rf = runtime.get_rf_client()
            if rf is None:
                results["recorded_future"] = {"ok": False, "error": "RF token not configured."}
            else:
                ok = rf.check_connection() if hasattr(rf, "check_connection") else True
                ok_bool = bool(ok)
                if ok_bool:
                    runtime.clear_service_denials("recorded_future", status_codes={401})
                    runtime.api_access.record_available(
                        "recorded_future",
                        credential_fp=runtime.get_service_credential_fp("recorded_future"),
                    )
                results["recorded_future"] = {"ok": ok_bool}
        except Exception as exc:
            results["recorded_future"] = {"ok": False, "error": str(redact_web_payload(str(exc)))}

        try:
            splunk_verify = runtime._resolve_runtime_verify_ssl_override(force_insecure_only=True)
            cfg = get_splunk_config(verify_ssl=splunk_verify, required=False)
            if not cfg.has_auth:
                results["splunk"] = {"ok": False, "error": "Splunk credentials not configured."}
            else:
                ok_sp = SplunkValidator(
                    host=cfg.host,
                    token=cfg.token,
                    username=cfg.username,
                    password=cfg.password,
                    app=cfg.app,
                    verify_ssl=cfg.verify_ssl,
                ).check_connection()
                if ok_sp:
                    runtime.clear_service_denials("splunk", status_codes={401})
                    runtime.api_access.record_available(
                        "splunk",
                        credential_fp=runtime.get_service_credential_fp("splunk"),
                    )
                results["splunk"] = {"ok": bool(ok_sp)}
        except Exception as exc:
            results["splunk"] = {"ok": False, "error": str(redact_web_payload(str(exc)))}

        try:
            runtime_verify = runtime._resolve_runtime_verify_ssl_override()
            s1_cfg = get_sentinelone_config(verify_ssl=runtime_verify, required=False)
            if not s1_cfg.has_auth:
                results["sentinelone"] = {"ok": False, "error": "SentinelOne credentials not configured."}
            else:
                s1 = runtime.get_s1_client() or SentinelOneClient(config=s1_cfg)
                s1_res = s1.check_connection()
                if isinstance(s1_res, dict) and s1_res.get("ok", True):
                    runtime.clear_service_denials("sentinelone", status_codes={401})
                    runtime.api_access.record_available(
                        "sentinelone",
                        credential_fp=runtime.get_service_credential_fp("sentinelone"),
                    )
                results["sentinelone"] = dict(redact_web_payload(s1_res))
        except Exception as exc:
            results["sentinelone"] = {"ok": False, "error": str(redact_web_payload(str(exc)))}

        try:
            llm_cfg = get_local_llm_config(verify_ssl=runtime._resolve_runtime_verify_ssl_override())
            llm = LocalLLMClient(llm_cfg)
            results["ai"] = dict(redact_web_payload(llm.check_connection()))
        except (ConfigurationError, Exception) as exc:
            results["ai"] = {"ok": False, "error": str(redact_web_payload(str(exc)))}

        try:
            results["database"] = dict(redact_web_payload(test_db_connection(runtime.storage.config)))
        except Exception as exc:
            results["database"] = {"ok": False, "error": str(redact_web_payload(str(exc)))}

        try:
            osint_verify = runtime._resolve_runtime_verify_ssl_override()
            osint = runtime.get_osint_client() or OSINTClient(
                config=get_osint_config(verify_ssl=osint_verify) if osint_verify is not None else None
            )
            results["osint"] = {"ok": True, "enabled": bool(osint)}
        except Exception as exc:
            results["osint"] = {"ok": False, "error": str(redact_web_payload(str(exc)))}

        return {"ok": True, "results": results}

    return JSONResponse(await anyio.to_thread.run_sync(_run))


def _cap_belongs_to_service(cap_key: str, service_id: str) -> bool:
    cap = str(cap_key or "").strip().lower()
    if service_id == "sentinelone":
        return cap == "sentinelone" or cap.startswith("s1_")
    if service_id == "splunk_es":
        return cap == "splunk_es" or cap.startswith("splunk_es_")
    if service_id == "splunk":
        return cap == "splunk" or (cap.startswith("splunk_") and not cap.startswith("splunk_es"))
    if service_id == "database":
        return cap in ("database", "db", "storage")
    if service_id == "ai":
        return cap in ("ai", "llm")
    if service_id == "recorded_future":
        return not (
            _cap_belongs_to_service(cap, "sentinelone")
            or _cap_belongs_to_service(cap, "splunk_es")
            or _cap_belongs_to_service(cap, "splunk")
            or _cap_belongs_to_service(cap, "database")
            or _cap_belongs_to_service(cap, "ai")
        )
    return False


async def settings_health_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    probe = str(request.query_params.get("probe") or "").strip().lower() in ("1", "true", "yes")
    refresh = str(request.query_params.get("refresh") or "").strip().lower() in ("1", "true", "yes")
    do_probe = probe or refresh

    def _run() -> dict[str, Any]:
        services: list[dict[str, Any]] = []

        # 1. Recorded Future
        t0 = time.perf_counter()
        rf_instances = get_rf_token_instances()
        rf_configured = bool(rf_instances) or runtime.rf_client is not None
        rf_count = len(rf_instances) if rf_instances else (1 if runtime.rf_client is not None else 0)
        if not do_probe:
            services.append(
                {
                    "id": "recorded_future",
                    "label": "Recorded Future",
                    "configured": rf_configured,
                    "ok": rf_configured,
                    "status": "configured" if rf_configured else "unconfigured",
                    "latency_ms": 0.0,
                    "detail": (
                        f"{rf_count} token(s) configured"
                        if rf_count > 1
                        else ("Token configured" if rf_configured else "Not configured")
                    ),
                    "error": "",
                }
            )
        else:
            try:
                rf = runtime.get_rf_client()
                if rf is None:
                    services.append(
                        {
                            "id": "recorded_future",
                            "label": "Recorded Future",
                            "configured": False,
                            "ok": False,
                            "status": "unconfigured",
                            "latency_ms": 0.0,
                            "detail": "Not configured",
                            "error": "",
                        }
                    )
                else:
                    res = rf.check_connection() if hasattr(rf, "check_connection") else {"connected": True}
                    ok_val = bool(res.get("connected", True)) if isinstance(res, dict) else bool(res)
                    if ok_val:
                        runtime.clear_service_denials("recorded_future", status_codes={401})
                        runtime.api_access.record_available(
                            "recorded_future",
                            credential_fp=runtime.get_service_credential_fp("recorded_future"),
                        )
                    services.append(
                        {
                            "id": "recorded_future",
                            "label": "Recorded Future",
                            "configured": True,
                            "ok": ok_val,
                            "status": "healthy" if ok_val else "error",
                            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                            "detail": "Connected" if ok_val else "Check failed",
                            "error": "",
                        }
                    )
            except Exception as exc:
                logger.warning("Health probe recorded_future error: %s", redact_web_payload(str(exc)))
                runtime.record_service_access_denial("recorded_future", exc, capability="recorded_future")
                services.append(
                    {
                        "id": "recorded_future",
                        "label": "Recorded Future",
                        "configured": rf_configured,
                        "ok": False,
                        "status": "error",
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                        "detail": "Connection error",
                        "error": str(exc),
                    }
                )

        # 2. Splunk Core
        t0 = time.perf_counter()
        sp_cfg = get_splunk_config(
            verify_ssl=runtime._resolve_runtime_verify_ssl_override(force_insecure_only=True),
            required=False,
        )
        sp_instances = get_splunk_instances()
        sp_configured = bool(sp_cfg.has_auth) or bool(sp_instances) or runtime.splunk_client is not None
        sp_count = len(sp_instances) if sp_instances else (1 if sp_configured else 0)
        if not do_probe:
            services.append(
                {
                    "id": "splunk",
                    "label": "Splunk Core",
                    "configured": sp_configured,
                    "ok": sp_configured,
                    "status": "configured" if sp_configured else "unconfigured",
                    "latency_ms": 0.0,
                    "detail": (
                        f"{sp_count} instance(s) configured"
                        if sp_count > 1
                        else (f"Host: {sp_cfg.host}" if sp_configured and sp_cfg.host else ("Configured" if sp_configured else "Not configured"))
                    ),
                    "error": "",
                }
            )
        else:
            try:
                sp_client = runtime.get_splunk_client()
                if sp_client is None and not sp_cfg.has_auth:
                    services.append(
                        {
                            "id": "splunk",
                            "label": "Splunk Core",
                            "configured": False,
                            "ok": False,
                            "status": "unconfigured",
                            "latency_ms": 0.0,
                            "detail": "Not configured",
                            "error": "",
                        }
                    )
                else:
                    if sp_client is not None and hasattr(sp_client, "check_connection"):
                        ok_sp = bool(sp_client.check_connection())
                    else:
                        ok_sp = bool(
                            SplunkValidator(
                                host=sp_cfg.host,
                                token=sp_cfg.token,
                                username=sp_cfg.username,
                                password=sp_cfg.password,
                                app=sp_cfg.app,
                                verify_ssl=sp_cfg.verify_ssl,
                            ).check_connection()
                        )
                    if ok_sp:
                        runtime.clear_service_denials("splunk", status_codes={401})
                        runtime.api_access.record_available(
                            "splunk",
                            credential_fp=runtime.get_service_credential_fp("splunk"),
                        )
                    services.append(
                        {
                            "id": "splunk",
                            "label": "Splunk Core",
                            "configured": True,
                            "ok": ok_sp,
                            "status": "healthy" if ok_sp else "error",
                            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                            "detail": "Connected" if ok_sp else "Check failed",
                            "error": "",
                        }
                    )
            except Exception as exc:
                logger.warning("Health probe splunk error: %s", redact_web_payload(str(exc)))
                runtime.record_service_access_denial("splunk", exc, capability="splunk")
                services.append(
                    {
                        "id": "splunk",
                        "label": "Splunk Core",
                        "configured": sp_configured,
                        "ok": False,
                        "status": "error",
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                        "detail": "Connection error",
                        "error": str(exc),
                    }
                )

        # 3. Splunk ES
        t0 = time.perf_counter()
        es_cfg = get_splunk_config(app=SPLUNK_ES_APP, required=False)
        es_instances = get_splunk_instances(app=SPLUNK_ES_APP)
        es_configured = bool(es_cfg.has_auth) or bool(es_instances) or runtime.splunk_es_client is not None
        es_count = len(es_instances) if es_instances else (1 if es_configured else 0)
        if not do_probe:
            services.append(
                {
                    "id": "splunk_es",
                    "label": "Splunk ES",
                    "configured": es_configured,
                    "ok": es_configured,
                    "status": "configured" if es_configured else "unconfigured",
                    "latency_ms": 0.0,
                    "detail": (
                        f"{es_count} instance(s) configured"
                        if es_count > 1
                        else ("Configured" if es_configured else "Not configured")
                    ),
                    "error": "",
                }
            )
        else:
            try:
                es = runtime.get_splunk_es_client()
                if es is None:
                    services.append(
                        {
                            "id": "splunk_es",
                            "label": "Splunk ES",
                            "configured": False,
                            "ok": False,
                            "status": "unconfigured",
                            "latency_ms": 0.0,
                            "detail": "Not configured",
                            "error": "",
                        }
                    )
                else:
                    inner_client = getattr(es, "client", None)
                    es_err = ""
                    if inner_client is not None and hasattr(inner_client, "check_connection"):
                        ok_es = bool(inner_client.check_connection())
                    else:
                        schema = es.get_closing_schema(force_refresh=refresh)
                        ok_es = bool(schema.get("source") == "live")
                        if not ok_es:
                            es_err = str(schema.get("error") or "")
                    if ok_es:
                        runtime.clear_service_denials("splunk_es", status_codes={401})
                        runtime.api_access.record_available(
                            "splunk_es",
                            credential_fp=runtime.get_service_credential_fp("splunk_es"),
                        )
                    services.append(
                        {
                            "id": "splunk_es",
                            "label": "Splunk ES",
                            "configured": True,
                            "ok": ok_es,
                            "status": "healthy" if ok_es else "error",
                            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                            "detail": "Connected" if ok_es else "Check failed",
                            "error": es_err,
                        }
                    )
            except Exception as exc:
                logger.warning("Health probe splunk_es error: %s", redact_web_payload(str(exc)))
                runtime.record_service_access_denial("splunk_es", exc, capability="splunk_es")
                services.append(
                    {
                        "id": "splunk_es",
                        "label": "Splunk ES",
                        "configured": es_configured,
                        "ok": False,
                        "status": "error",
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                        "detail": "Connection error",
                        "error": str(exc),
                    }
                )

        # 4. SentinelOne
        t0 = time.perf_counter()
        s1_cfg = get_sentinelone_config(
            verify_ssl=runtime._resolve_runtime_verify_ssl_override(),
            required=False,
        )
        s1_instances = get_sentinelone_instances()
        s1_configured = bool(s1_cfg.has_auth) or bool(s1_instances) or runtime.s1_client is not None
        s1_count = len(s1_instances) if s1_instances else (1 if s1_configured else 0)
        if not do_probe:
            services.append(
                {
                    "id": "sentinelone",
                    "label": "SentinelOne",
                    "configured": s1_configured,
                    "ok": s1_configured,
                    "status": "configured" if s1_configured else "unconfigured",
                    "latency_ms": 0.0,
                    "detail": (
                        f"{s1_count} instance(s) configured (Case-Only)"
                        if s1_count > 1
                        else ("Configured (Case-Only)" if s1_configured else "Not configured")
                    ),
                    "error": "",
                }
            )
        else:
            try:
                s1 = runtime.get_s1_client()
                if s1 is None:
                    services.append(
                        {
                            "id": "sentinelone",
                            "label": "SentinelOne",
                            "configured": False,
                            "ok": False,
                            "status": "unconfigured",
                            "latency_ms": 0.0,
                            "detail": "Not configured",
                            "error": "",
                        }
                    )
                else:
                    s1_res = s1.check_connection()
                    ok_s1 = bool(s1_res.get("ok", True)) if isinstance(s1_res, dict) else bool(s1_res)
                    if ok_s1:
                        runtime.clear_service_denials("sentinelone", status_codes={401})
                        runtime.api_access.record_available(
                            "sentinelone",
                            credential_fp=runtime.get_service_credential_fp("sentinelone"),
                        )
                    services.append(
                        {
                            "id": "sentinelone",
                            "label": "SentinelOne",
                            "configured": True,
                            "ok": ok_s1,
                            "status": "healthy" if ok_s1 else "error",
                            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                            "detail": "Connected (Case-Only)" if ok_s1 else "Check failed",
                            "error": "",
                        }
                    )
            except Exception as exc:
                logger.warning("Health probe sentinelone error: %s", redact_web_payload(str(exc)))
                runtime.record_service_access_denial("sentinelone", exc, capability="sentinelone")
                services.append(
                    {
                        "id": "sentinelone",
                        "label": "SentinelOne",
                        "configured": s1_configured,
                        "ok": False,
                        "status": "error",
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                        "detail": "Connection error",
                        "error": str(exc),
                    }
                )

        # 5. Database
        t0 = time.perf_counter()
        if not do_probe:
            db_ok = runtime.storage_error is None
            services.append(
                {
                    "id": "database",
                    "label": "Database",
                    "configured": True,
                    "ok": db_ok,
                    "status": "healthy" if db_ok else "error",
                    "latency_ms": 0.0,
                    "detail": f"Dialect: {runtime.storage.dialect}",
                    "error": runtime.storage_error or "",
                }
            )
        else:
            try:
                db_res = test_db_connection(runtime.storage.config)
                db_ok = bool(db_res.get("ok")) if isinstance(db_res, dict) else False
                services.append(
                    {
                        "id": "database",
                        "label": "Database",
                        "configured": True,
                        "ok": db_ok,
                        "status": "healthy" if db_ok else "error",
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                        "detail": f"Dialect: {db_res.get('dialect') or runtime.storage.dialect}",
                        "error": str(db_res.get("error") or "") if isinstance(db_res, dict) else "",
                    }
                )
            except Exception as exc:
                logger.warning("Health probe database error: %s", redact_web_payload(str(exc)))
                services.append(
                    {
                        "id": "database",
                        "label": "Database",
                        "configured": True,
                        "ok": False,
                        "status": "error",
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                        "detail": "DB check error",
                        "error": str(exc),
                    }
                )

        # 6. LLM Provider
        t0 = time.perf_counter()
        llm_cfg = get_local_llm_config(verify_ssl=runtime._resolve_runtime_verify_ssl_override())
        eff_model = (
            normalize_llm_model_name(llm_cfg.model)
            or (DEFAULT_GEMINI_MODEL if llm_cfg.provider == "gemini" else "")
        )
        llm_detail = f"{llm_cfg.provider}/{eff_model}" if eff_model else str(llm_cfg.provider or "unconfigured")
        copilot_configured = llm_cfg.provider in COPILOT_LLM_PROVIDERS and (
            bool(llm_cfg.agent_presets)
            or (
                llm_cfg.provider == "copilot_studio"
                and bool(
                    llm_cfg.ms_d2e_url
                    or llm_cfg.ms_token_endpoint
                    or (llm_cfg.ms_environment_id and llm_cfg.ms_agent_schema)
                    or llm_cfg.base_url
                )
            )
            or (
                llm_cfg.provider == "copilot_directline"
                and bool(llm_cfg.ms_directline_secret or llm_cfg.ms_token_endpoint or llm_cfg.ms_auth_mode != "token")
            )
            or (
                llm_cfg.provider in ("m365_copilot", "security_copilot")
                and bool(llm_cfg.ms_bearer_token or llm_cfg.api_key or llm_cfg.ms_auth_mode != "token")
            )
        )
        ai_configured = bool(llm_cfg.provider and eff_model) or copilot_configured or runtime.llm_client is not None
        if not do_probe:
            services.append(
                {
                    "id": "ai",
                    "label": "LLM Provider",
                    "configured": ai_configured,
                    "ok": ai_configured,
                    "status": "configured" if ai_configured else "unconfigured",
                    "latency_ms": 0.0,
                    "detail": llm_detail if ai_configured else "Not configured",
                    "error": "",
                }
            )
        else:
            try:
                llm = runtime.get_llm_client()
                ai_res = llm.check_connection() if hasattr(llm, "check_connection") else {"ok": True}
                ok_ai = bool(ai_res.get("ok", True)) if isinstance(ai_res, dict) else bool(ai_res)
                services.append(
                    {
                        "id": "ai",
                        "label": "LLM Provider",
                        "configured": ai_configured,
                        "ok": ok_ai,
                        "status": "healthy" if ok_ai else "error",
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                        "detail": llm_detail,
                        "error": str(ai_res.get("error") or "") if isinstance(ai_res, dict) else "",
                    }
                )
            except Exception as exc:
                logger.warning("Health probe ai error: %s", redact_web_payload(str(exc)))
                services.append(
                    {
                        "id": "ai",
                        "label": "LLM Provider",
                        "configured": ai_configured,
                        "ok": False,
                        "status": "error",
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                        "detail": "Connection error",
                        "error": str(exc),
                    }
                )

        api_access = runtime.api_access.snapshot()
        api_denials = {
            k: v
            for k, v in api_access.items()
            if isinstance(v, dict) and v.get("status") == "denied"
        }
        for svc in services:
            svc_id = str(svc.get("id") or "")
            svc_denials = {
                k: v for k, v in api_denials.items() if _cap_belongs_to_service(k, svc_id)
            }
            is_denied = bool(svc_denials)
            svc["denied"] = is_denied
            svc["access_denied"] = is_denied
            svc["denied_capabilities"] = sorted(svc_denials.keys())
            svc["denials"] = svc_denials
            if is_denied:
                first_denial = next(iter(svc_denials.values()))
                svc["denial_reason"] = str(first_denial.get("reason") or "")
                svc["denial_status_code"] = first_denial.get("status_code")
                if svc.get("status") == "configured":
                    svc["status"] = "denied"
                    svc["ok"] = False
                    svc["detail"] = f"Access denied ({', '.join(sorted(svc_denials.keys()))})"

        return dict(
            redact_web_payload(
                {
                    "ok": True,
                    "probed": do_probe,
                    "refreshed": refresh,
                    "storage_ok": runtime.storage_error is None,
                    "services": services,
                    "by_service": {svc["id"]: svc for svc in services},
                    "api_access": api_access,
                    "api_access_denials": api_denials,
                }
            )
        )

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def get_timezone_endpoint(request: Request) -> JSONResponse:
    from soclens.timezone import describe_timezone_for_web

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


def _parse_expiry_timestamp(raw: Any) -> float | None:
    if raw is None:
        return None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw) if float(raw) > 0 else None
    text = str(raw).strip()
    if not text:
        return None
    if text.replace(".", "", 1).isdigit():
        val = float(text)
        return val if val > 0 else None
    from datetime import UTC, datetime

    if len(text) == 10 and text[4] == "-" and text[7] == "-":
        dt = datetime.strptime(text, "%Y-%m-%d").replace(
            hour=23, minute=59, second=59, tzinfo=UTC
        )
        return dt.timestamp()
    norm = text[:-1] + "+00:00" if text.endswith("Z") else text
    dt = datetime.fromisoformat(norm)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.timestamp()


def _annotate_credential_expiry(cred: dict[str, Any], warn_days: int) -> dict[str, Any]:
    from datetime import UTC, datetime

    out = dict(cred)
    out.pop("secrets", None)
    input_at = float(out.get("input_at") or 0.0)
    expires_at = out.get("expires_at")
    out["input_at_iso"] = (
        datetime.fromtimestamp(input_at, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        if input_at > 0
        else ""
    )
    if expires_at is not None and float(expires_at) > 0:
        exp_ts = float(expires_at)
        out["expires_at_iso"] = datetime.fromtimestamp(exp_ts, tz=UTC).strftime("%Y-%m-%d")
        days_left = (exp_ts - time.time()) / 86400.0
        out["days_until_expiry"] = round(days_left, 1)
        if days_left <= 0:
            out["expiry_status"] = "expired"
        elif days_left <= max(1, int(warn_days)):
            out["expiry_status"] = "expiring_soon"
        else:
            out["expiry_status"] = "valid"
    else:
        out["expires_at_iso"] = ""
        out["days_until_expiry"] = None
        out["expiry_status"] = "none"
    return out


_SECRET_STORE_AUTH_FIELDS: dict[tuple[str, str], list[dict[str, str]]] = {
    ("secret_server", "password"): [
        {"key": "tss_username", "label": "Secret Server Username", "type": "text", "placeholder": "DOMAIN\\user or username"},
        {"key": "tss_password", "label": "Secret Server Password", "type": "password", "placeholder": "Password"},
        {"key": "tss_domain", "label": "Domain (Optional)", "type": "text", "placeholder": "Optional AD domain"},
    ],
    ("secret_server", "platform"): [
        {"key": "tss_client_id", "label": "Platform Client ID", "type": "text", "placeholder": "OAuth2 Client ID"},
        {"key": "tss_client_secret", "label": "Platform Client Secret", "type": "password", "placeholder": "OAuth2 Client Secret"},
    ],
    ("secret_server", "oauth2_client_credentials"): [
        {"key": "tss_client_id", "label": "Client ID", "type": "text", "placeholder": "Client ID"},
        {"key": "tss_client_secret", "label": "Client Secret", "type": "password", "placeholder": "Client Secret"},
    ],
    ("secret_server", "token"): [
        {"key": "tss_access_token", "label": "Secret Server Access Token", "type": "password", "placeholder": "Bearer token"},
    ],
    ("hashicorp_vault", "token"): [
        {"key": "vault_token", "label": "Vault Token", "type": "password", "placeholder": "hvs...."},
    ],
    ("hashicorp_vault", "approle"): [
        {"key": "vault_role_id", "label": "AppRole Role ID", "type": "text", "placeholder": "Role ID"},
        {"key": "vault_secret_id", "label": "AppRole Secret ID", "type": "password", "placeholder": "Secret ID"},
    ],
    ("onepassword_connect", "token"): [
        {"key": "op_connect_token", "label": "1Password Connect Token", "type": "password", "placeholder": "Connect API token"},
    ],
    ("bitwarden", "password"): [
        {"key": "bw_master_password", "label": "Bitwarden Master Password", "type": "password", "placeholder": "Master password"},
    ],
    ("akeyless", "access_key"): [
        {"key": "akeyless_access_id", "label": "Akeyless Access ID", "type": "text", "placeholder": "p-..."},
        {"key": "akeyless_access_key", "label": "Akeyless Access Key", "type": "password", "placeholder": "Access key"},
    ],
    ("akeyless", "token"): [
        {"key": "akeyless_token", "label": "Akeyless Token", "type": "password", "placeholder": "Token"},
    ],
}

_SETTING_KEY_TO_USER_SLOT: dict[str, tuple[str, str, str]] = {
    "s1_api_token": ("sentinelone", "primary", "api_token"),
    "rf_api_token": ("recorded_future", "primary", "api_token"),
    "rf_sandbox_token": ("recorded_future", "primary", "sandbox_token"),
    "rf_sandbox_api_token": ("recorded_future", "primary", "sandbox_token"),
    "splunk_token": ("splunk", "primary", "token"),
    "splunk_password": ("splunk", "primary", "password"),
    "splunk_username": ("splunk", "primary", "username"),
}

_SECRET_STORE_SETTING_KEYS: tuple[str, ...] = tuple(
    spec.key for spec in SETTING_SPECS if spec.category == "secret_manager"
)
_SECRET_STORE_KWARG_RENAMES: dict[str, str] = {
    "secret_provider": "provider",
    "secret_store_verify_ssl": "verify_ssl",
    "secret_store_timeout": "timeout",
    "vault_secret_map": "secret_map",
}
_SECRET_STORE_AUTH_ONLY_KEYS: frozenset[str] = frozenset(
    rf["key"] for fields in _SECRET_STORE_AUTH_FIELDS.values() for rf in fields
)
_VALID_USER_PAM_SERVICES: frozenset[str] = frozenset(
    {"sentinelone", "splunk", "recorded_future"}
)


def _all_secret_managed_keys() -> tuple[str, ...]:
    extra = tuple(getattr(_settings_mod, "COPILOT_SECRET_MANAGED_SETTING_KEYS", ()))
    return (*SECRET_MANAGED_SETTING_KEYS, *DB_SECRET_MANAGED_SETTING_KEYS, *extra)


def _push_admin_settings_to_db(
    runtime: WebRuntimeState,
    to_save: Mapping[str, str | None],
    *,
    target_profile: str | None = None,
) -> None:
    """Sync non-forbidden Admin settings to ``admin_controlled_settings`` and rehydrate safely."""
    if runtime.storage_error is not None or not to_save:
        return
    try:
        actor = str(runtime.get_analyst_identity().get("analyst_id") or "")
        forbidden_db = runtime.storage._FORBIDDEN_DB_CONTROLLED_KEYS
        sens_keys = {s.key for s in SETTING_SPECS if s.secret}
        db_push_items: dict[str, Any] = {}
        for k, v in to_save.items():
            if k in forbidden_db:
                continue
            if v is None or str(v).strip() == "":
                runtime.storage.delete_admin_controlled_setting(
                    k, profile_name=target_profile
                )
            else:
                spec_obj = SETTING_SPECS_BY_KEY.get(k)
                db_push_items[k] = {
                    "value": str(v),
                    "category": spec_obj.category if spec_obj else "admin_controlled",
                    "locked_for_analysts": True,
                }
        if db_push_items:
            runtime.storage.push_admin_controlled_settings(
                db_push_items,
                profile_name=target_profile,
                updated_by=actor,
                category="admin_controlled",
                locked_for_analysts=True,
                sensitive_keys=sens_keys,
            )
        runtime.rehydrate_controlled_settings_from_db()
    except Exception as exc:
        logger.warning(
            "Auto-push of admin settings to DB failed: %s",
            redact_web_payload(str(exc)),
        )


def _extract_secret_store_overrides(
    body: dict[str, Any],
    *,
    allow_all: bool,
) -> tuple[dict[str, str], dict[str, Any], bool]:
    """Extract transient secret_manager overrides from a request payload."""
    merged_inputs: dict[str, Any] = {}
    for container_key in ("settings", "secret_store", "overrides"):
        sub = body.get(container_key)
        if isinstance(sub, dict):
            merged_inputs.update(sub)
    for k in _SECRET_STORE_SETTING_KEYS:
        if k in body and body.get(k) is not None:
            merged_inputs[k] = body[k]

    ovr_settings: dict[str, str] = {}
    cfg_kwargs: dict[str, Any] = {}
    has_non_auth_override = False
    for raw_k, raw_v in merged_inputs.items():
        canon = resolve_setting_key(str(raw_k)) or str(raw_k).strip()
        if canon not in _SECRET_STORE_SETTING_KEYS:
            continue
        if raw_v is None:
            continue
        if canon == "vault_secret_map" and isinstance(raw_v, dict):
            cleaned = serialize_vault_secret_map(raw_v)
        elif canon == "user_secret_map" and isinstance(raw_v, dict):
            cleaned_map = {
                str(mk).strip(): str(mv).strip()
                for mk, mv in raw_v.items()
                if str(mk).strip() and str(mv or "").strip()
            }
            cleaned = (
                json.dumps(cleaned_map, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                if cleaned_map
                else ""
            )
        else:
            cleaned = str(raw_v).strip()

        if not cleaned:
            continue
        if cleaned == "********" and is_sensitive_setting_key(canon):
            continue

        if not allow_all and canon not in _SECRET_STORE_AUTH_ONLY_KEYS:
            has_non_auth_override = True
            continue

        ovr_settings[canon] = cleaned
        kw_name = _SECRET_STORE_KWARG_RENAMES.get(canon, canon)
        cfg_kwargs[kw_name] = cleaned

    return ovr_settings, cfg_kwargs, has_non_auth_override


def _resolve_secret_store_cfg_from_request(
    runtime: WebRuntimeState,
    request: Request,
    body: dict[str, Any],
) -> Any:
    """Resolve ``SecretStoreConfig`` honoring RBAC and runtime SSL posture."""
    is_admin = is_request_admin(request)
    ovr_settings, cfg_kwargs, has_non_auth = _extract_secret_store_overrides(
        body, allow_all=is_admin
    )
    if has_non_auth and not is_admin:
        raise PermissionError(
            "Admin mode is required to modify global secret store provider or endpoint settings."
        )
    if ovr_settings and is_admin:
        val_errors = validate_settings_values(ovr_settings)
        if val_errors:
            msg = "; ".join(f"{k}: {err}" for k, err in val_errors)
            raise ValueError(msg)

    rt_verify = runtime._resolve_runtime_verify_ssl_override()
    if rt_verify is False:
        cfg_kwargs["verify_ssl"] = False
    elif "verify_ssl" not in cfg_kwargs and rt_verify is not None:
        cfg_kwargs["verify_ssl"] = rt_verify

    return get_secret_store_config(**cfg_kwargs)


def _diagnose_empty_hydration(
    *,
    hydrated_keys: list[str],
    force: bool,
    overwrite_existing: bool,
    verify_ssl: bool | str | None,
) -> tuple[str, list[str]]:
    if hydrated_keys:
        return "", []
    try:
        cfg = get_secret_store_config(verify_ssl=verify_ssl)
    except Exception:
        return "", []
    if not cfg.is_enabled:
        return (
            "Secret Manager provider is 'none'. Select a Secret Manager provider, set your key/credentials, and save before rehydrating.",
            [],
        )
    allowed = set(_all_secret_managed_keys())
    mapped = {k: v for k, v in cfg.secret_map.items() if k in allowed}
    if not mapped:
        return (
            "No Vault Secret Map entries configured yet. Use the Secret Catalog dropdowns to map vault secrets to Admin backend service tokens (e.g. rf_api_token, s1_api_token, splunk_token).",
            [],
        )
    env_skipped = [
        k
        for k in sorted(mapped)
        if not overwrite_existing and get_env_override_for_setting(k) is not None
    ]
    if env_skipped and len(env_skipped) == len(mapped):
        return (
            f"All {len(env_skipped)} mapped key(s) are overridden by environment variables ({', '.join(env_skipped)}). Enable 'Overwrite ENV' or clear those ENV variables to rehydrate.",
            env_skipped,
        )
    if not force:
        return (
            "Mapped key(s) already have active session values (force=false kept existing overrides).",
            env_skipped,
        )
    return (
        "Secret store returned empty values for mapped key(s). Verify the selected secret item/field names and credentials.",
        env_skipped,
    )


def _parse_user_slot_specs(
    raw_map: dict[str, Any],
    *,
    analyst_id: str = "",
) -> dict[tuple[str, str, str], str]:
    out: dict[tuple[str, str, str], str] = {}
    clean_aid = str(analyst_id or "").strip()

    def _subst(ref: str) -> str:
        return ref.replace("{analyst_id}", clean_aid) if clean_aid else ref

    for raw_slot, raw_ref in raw_map.items():
        if raw_ref is None:
            continue
        if "\n" in str(raw_ref) or "\r" in str(raw_ref):
            raise ValueError(f"Secret reference for {raw_slot!r} cannot contain newlines.")
        ref = _subst(str(raw_ref).strip())
        if not ref:
            continue
        slot_str = str(raw_slot or "").strip()
        if not slot_str:
            continue
        if slot_str in _SETTING_KEY_TO_USER_SLOT:
            out[_SETTING_KEY_TO_USER_SLOT[slot_str]] = ref
            continue
        parts = [p.strip().lower() for p in slot_str.split(":") if p.strip()]
        if len(parts) == 2 and parts[0] in _VALID_USER_PAM_SERVICES:
            svc, inst = parts
            field = "token" if svc == "splunk" else "api_token"
            out[(svc, inst, field)] = ref
        elif len(parts) >= 3 and parts[0] in _VALID_USER_PAM_SERVICES:
            svc, inst, field = parts[0], parts[1], parts[2]
            out[(svc, inst, field)] = ref
    return out


def _resolve_user_pam_slot_map(analyst_id: str) -> dict[tuple[str, str, str], str]:
    """Return ``{(service, instance_id, field_name): pam_ref}`` for the active profile."""
    out: dict[tuple[str, str, str], str] = {}
    clean_aid = str(analyst_id or "").strip()

    raw_vmap = get_effective_setting("vault_secret_map")
    if raw_vmap:
        try:
            vmap = parse_vault_secret_map(raw_vmap, strict=False)
            for k, ref in vmap.items():
                if k in _SETTING_KEY_TO_USER_SLOT:
                    resolved_ref = ref.replace("{analyst_id}", clean_aid) if clean_aid else ref
                    out[_SETTING_KEY_TO_USER_SLOT[k]] = resolved_ref
        except ValueError:
            pass

    raw_umap = get_effective_setting("user_secret_map")
    if raw_umap:
        try:
            parsed = json.loads(raw_umap) if isinstance(raw_umap, str) else raw_umap
        except ValueError:
            parsed = {}
        if isinstance(parsed, dict):
            try:
                out.update(_parse_user_slot_specs(parsed, analyst_id=clean_aid))
            except ValueError:
                pass
    return out


def _get_secret_store_provider_meta(cfg: Any) -> tuple[str, str, list[dict[str, Any]]]:
    """Return ``(auth_mode, url, required_fields)`` for a resolved ``SecretStoreConfig``."""
    provider = cfg.provider
    if provider == "secret_server":
        auth_mode = cfg.tss_auth_mode or "password"
        url = cfg.tss_base_url or cfg.tss_platform_url or ""
    elif provider == "hashicorp_vault":
        auth_mode = cfg.vault_auth_mode or "token"
        url = cfg.vault_addr or ""
    elif provider == "onepassword_connect":
        auth_mode = "token"
        url = cfg.op_connect_url or ""
    elif provider == "bitwarden":
        auth_mode = "password"
        url = cfg.bw_serve_url or ""
    elif provider == "akeyless":
        auth_mode = cfg.akeyless_auth_mode or "access_key"
        url = cfg.akeyless_api_url or ""
    else:
        auth_mode = "token"
        url = ""
    req_fields: list[dict[str, Any]] = [
        dict(f) for f in _SECRET_STORE_AUTH_FIELDS.get((provider, auth_mode), [])
    ]
    return auth_mode, url, req_fields


def _build_user_secret_store_meta(runtime: WebRuntimeState, analyst_id: str) -> dict[str, Any]:
    try:
        cfg = get_secret_store_config(verify_ssl=runtime._resolve_runtime_verify_ssl_override())
    except ConfigurationError:
        return {"enabled": False, "provider": "none", "required_fields": [], "managed_slots": {}}
    if not cfg.is_enabled:
        return {"enabled": False, "provider": "none", "required_fields": [], "managed_slots": {}}
    provider = cfg.provider
    auth_mode, url, req_fields = _get_secret_store_provider_meta(cfg)
    for rf in req_fields:
        rf["configured"] = bool(getattr(cfg, rf["key"], None))

    slot_map = _resolve_user_pam_slot_map(analyst_id)
    managed_slots: dict[str, dict[str, Any]] = {}
    for (svc, inst, field), _ref in slot_map.items():
        key = f"{svc}:{inst}"
        entry = managed_slots.setdefault(key, {"managed": True, "provider": provider, "fields": []})
        if field not in entry["fields"]:
            entry["fields"].append(field)
    pam_status = runtime.get_user_pam_status()
    return {
        "enabled": True,
        "provider": provider,
        "auth_mode": auth_mode,
        "url": url,
        "required_fields": req_fields,
        "managed_slots": managed_slots,
        "hydrated": pam_status["hydrated"],
        "hydrated_slots": pam_status["hydrated_slots"],
        "last_error": pam_status["last_error"],
    }


def _build_user_profile_and_creds_payload(
    runtime: WebRuntimeState, request: Request
) -> dict[str, Any]:
    sess_uid, user_unlocked, sess_dek = get_request_user_context(request)
    id_info = runtime.get_analyst_identity()
    runtime_uid = runtime.get_active_user_analyst_id()
    analyst_id = sess_uid or runtime_uid or str(id_info.get("analyst_id") or "").strip()
    active_prof_name = (
        str(getattr(runtime.storage.config, "profile_name", "default") or "default").strip()
        or "default"
    )

    profile: dict[str, Any] | None = None
    rf_user_mapping: dict[str, Any] | None = None
    any_user_pw = False
    raw_creds: list[dict[str, Any]] = []
    known_user_profiles: list[dict[str, Any]] = []
    other_profiles_with_credentials: list[dict[str, Any]] = []
    if runtime.storage_error is None:
        try:
            bundle_fn = getattr(runtime.storage, "get_user_profile_bundle", None)
            if callable(bundle_fn):
                bundle = bundle_fn(analyst_id, profile_name=active_prof_name)
                any_user_pw = bool(bundle.get("any_user_password_configured"))
                known_user_profiles = [
                    {
                        "analyst_id": str(p.get("analyst_id") or ""),
                        "display_name": str(p.get("display_name") or ""),
                        "password_configured": bool(p.get("password_configured")),
                        "splunk_es_user": str(p.get("splunk_es_user") or ""),
                        "rf_user": str(p.get("rf_user") or ""),
                    }
                    for p in (bundle.get("known_user_profiles") or [])
                    if p.get("analyst_id")
                ]
                profile = bundle.get("profile")
                rf_user_mapping = bundle.get("rf_user_mapping")
                raw_creds = list(bundle.get("raw_creds") or [])
                other_profiles_with_credentials = list(
                    bundle.get("other_profiles_with_credentials") or []
                )
            else:
                any_user_pw = runtime.storage.has_user_profile()
                known_user_profiles = [
                    {
                        "analyst_id": str(p.get("analyst_id") or ""),
                        "display_name": str(p.get("display_name") or ""),
                        "password_configured": bool(p.get("password_configured")),
                        "splunk_es_user": str(p.get("splunk_es_user") or ""),
                        "rf_user": str(p.get("rf_user") or ""),
                    }
                    for p in runtime.storage.list_user_profiles()
                    if p.get("analyst_id")
                ]
                if analyst_id:
                    profile = runtime.storage.get_user_profile(analyst_id)
                    rf_user_mapping = runtime.storage.get_rf_user_mapping(analyst_id, instance_id="primary")
                    raw_creds = runtime.storage.get_user_credentials(
                        analyst_id, profile_name=active_prof_name, dek=None
                    )
                    other_profiles_with_credentials = [
                        p
                        for p in runtime.storage.list_user_credential_profiles(analyst_id)
                        if str(p.get("profile_name") or "") != active_prof_name
                    ]
            if user_unlocked and sess_dek is not None and analyst_id and raw_creds:
                decrypted_creds = runtime.storage.get_user_credentials(
                    analyst_id, profile_name=active_prof_name, dek=sess_dek
                )
                dec_by_key = {(c["service"], c["instance_id"]): c for c in decrypted_creds}
                for rc in raw_creds:
                    dec_item = dec_by_key.get((rc["service"], rc["instance_id"]))
                    if dec_item:
                        for flag in (
                            "api_token_configured",
                            "sandbox_token_configured",
                            "token_configured",
                            "password_configured",
                        ):
                            if flag in dec_item:
                                rc[flag] = bool(dec_item[flag])
        except Exception:
            pass

    warn_days = int((profile or {}).get("token_expiry_warn_days") or 14)
    if not profile:
        try:
            cfg_warn = str(get_effective_setting("token_expiry_warn_days") or "").strip()
            if cfg_warn.isdigit():
                warn_days = max(1, int(cfg_warn))
        except Exception:
            pass

    creds_out = [_annotate_credential_expiry(c, warn_days) for c in raw_creds]
    cred_by_key = {(c["service"], c["instance_id"]): c for c in creds_out}
    ss_meta = _build_user_secret_store_meta(runtime, analyst_id)
    managed_slots = ss_meta.get("managed_slots") or {}
    hydrated_slots_set = set(ss_meta.get("hydrated_slots") or [])

    def _slot_cred(svc: str, inst_id: str) -> dict[str, Any] | None:
        base = cred_by_key.get((svc, inst_id))
        skey = f"{svc}:{inst_id}"
        is_managed = skey in managed_slots
        is_pam_hydrated = skey in hydrated_slots_set
        if base is None and not is_managed and not is_pam_hydrated:
            return None
        out = dict(base or {"service": svc, "instance_id": inst_id, "username": "", "cred_configured": False})
        out["pam_managed"] = is_managed
        out["pam_provider"] = ss_meta.get("provider") if is_managed else ""
        if is_pam_hydrated:
            out["cred_configured"] = True
            out["pam_hydrated"] = True
        return out

    s1_slots: list[dict[str, Any]] = []
    s1_primary_cfg = get_sentinelone_config(required=False)
    s1_slots.append(
        {
            "instance_id": "primary",
            "label": "Primary SentinelOne",
            "url": s1_primary_cfg.console_url or "",
            "enabled": True,
            "is_primary": True,
            "pam_managed": "sentinelone:primary" in managed_slots,
            "credential": _slot_cred("sentinelone", "primary"),
        }
    )
    for inst in get_sentinelone_instances(include_disabled=True, include_unauthenticated=True):
        if inst.is_primary:
            continue
        s1_slots.append(
            {
                "instance_id": inst.instance_id,
                "label": inst.label,
                "url": inst.config.console_url or "",
                "enabled": inst.enabled,
                "is_primary": False,
                "pam_managed": f"sentinelone:{inst.instance_id}" in managed_slots,
                "credential": _slot_cred("sentinelone", inst.instance_id),
            }
        )

    sp_slots: list[dict[str, Any]] = []
    sp_primary_cfg = get_splunk_config(required=False)
    sp_slots.append(
        {
            "instance_id": "primary",
            "label": "Primary Splunk / ES",
            "url": sp_primary_cfg.host or "",
            "app": sp_primary_cfg.app or "SplunkEnterpriseSecuritySuite",
            "enabled": True,
            "is_primary": True,
            "pam_managed": "splunk:primary" in managed_slots,
            "credential": _slot_cred("splunk", "primary"),
        }
    )
    for sp_inst in get_splunk_instances(include_disabled=True, include_unauthenticated=True):
        if sp_inst.is_primary:
            continue
        sp_slots.append(
            {
                "instance_id": sp_inst.instance_id,
                "label": sp_inst.label,
                "url": sp_inst.config.host or "",
                "app": sp_inst.config.app or "SplunkEnterpriseSecuritySuite",
                "enabled": sp_inst.enabled,
                "is_primary": False,
                "pam_managed": f"splunk:{sp_inst.instance_id}" in managed_slots,
                "credential": _slot_cred("splunk", sp_inst.instance_id),
            }
        )

    rf_slots: list[dict[str, Any]] = []
    global_rf_configured = bool(get_effective_setting("rf_api_token"))
    rf_slots.append(
        {
            "instance_id": "primary",
            "label": "Primary Recorded Future",
            "url": get_rf_base_url("core"),
            "enabled": True,
            "is_primary": True,
            "global_key_configured": global_rf_configured,
            "pam_managed": "recorded_future:primary" in managed_slots,
            "credential": _slot_cred("recorded_future", "primary"),
        }
    )
    for rf_inst in get_rf_token_instances(include_disabled=True, include_unauthenticated=True):
        if rf_inst.is_primary:
            continue
        rf_slots.append(
            {
                "instance_id": rf_inst.instance_id,
                "label": rf_inst.label,
                "url": rf_inst.base_url or "",
                "enabled": rf_inst.enabled,
                "is_primary": False,
                "global_key_configured": bool(rf_inst.api_token),
                "pam_managed": f"recorded_future:{rf_inst.instance_id}" in managed_slots,
                "credential": _slot_cred("recorded_future", rf_inst.instance_id),
            }
        )

    expiring_alerts = [
        {
            "service": c["service"],
            "instance_id": c["instance_id"],
            "expiry_status": c["expiry_status"],
            "expires_at_iso": c["expires_at_iso"],
            "days_until_expiry": c["days_until_expiry"],
        }
        for c in creds_out
        if c.get("expiry_status") in ("expired", "expiring_soon")
    ]

    return {
        "ok": True,
        "analyst_id": analyst_id,
        "profile_name": active_prof_name,
        "user_unlocked": user_unlocked,
        "runtime_user_unlocked": runtime.is_user_session_unlocked(),
        "runtime_user_analyst_id": runtime_uid,
        "password_configured": bool(profile and profile.get("password_configured")),
        "any_user_password_configured": any_user_pw,
        "known_user_profiles": known_user_profiles,
        "other_profiles_with_credentials": other_profiles_with_credentials,
        "personal_credentials_active": runtime.get_personal_credentials_summary(),
        "min_user_password_length": getattr(runtime.storage, "MIN_USER_PASSWORD_LENGTH", 12),
        "profile": profile
        or {
            "analyst_id": analyst_id,
            "display_name": "",
            "password_configured": False,
            "splunk_es_user": str(get_effective_setting("splunk_es_default_owner") or "").strip(),
            "rf_user": (
                str(rf_user_mapping.get("rf_user_id") or rf_user_mapping.get("rf_email") or "")
                if rf_user_mapping
                else ""
            ),
            "token_expiry_warn_days": warn_days,
        },
        "rf_user_mapping": rf_user_mapping,
        "slots": {
            "sentinelone": s1_slots,
            "splunk": sp_slots,
            "recorded_future": rf_slots,
        },
        "credentials": creds_out,
        "expiring_alerts": expiring_alerts,
        "secret_store": ss_meta,
    }


async def get_user_profile_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    payload = await anyio.to_thread.run_sync(
        lambda: _build_user_profile_and_creds_payload(runtime, request)
    )
    return JSONResponse(redact_web_payload(payload), headers={"Cache-Control": "no-store"})


async def post_user_profile_endpoint(request: Request) -> JSONResponse:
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

    sess_uid, user_unlocked, sess_dek = get_request_user_context(request)
    raw_aid = body.get("analyst_id")
    analyst_id = str(raw_aid or sess_uid or runtime.get_analyst_identity().get("analyst_id") or "").strip()
    if not analyst_id:
        return JSONResponse({"ok": False, "error": "analyst_id is required."}, status_code=400)

    display_name = body.get("display_name")
    splunk_es_user = body.get("splunk_es_user")
    rf_user = body.get("rf_user")
    rf_user_id = body.get("rf_user_id")
    rf_username = body.get("rf_username")
    rf_email = body.get("rf_email")
    rf_display_name = body.get("rf_display_name")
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

    def _save() -> tuple[dict[str, Any], int]:
        existing = runtime.storage.get_user_profile(analyst_id)
        if existing and existing.get("password_configured") and not (user_unlocked and sess_uid == existing["analyst_id"]):
            return {"ok": False, "error": "Unlock your user profile with your password before editing."}, 403
        eff_rf_str: str | None = None
        if rf_user is not None:
            eff_rf_str = str(rf_user).strip()
        elif rf_user_id is not None or rf_email is not None or rf_username is not None:
            eff_rf_str = str(rf_user_id or rf_email or rf_username or "").strip()
        prof, _ = runtime.storage.create_or_update_user_profile(
            analyst_id,
            display_name=str(display_name) if display_name is not None else None,
            splunk_es_user=str(splunk_es_user) if splunk_es_user is not None else None,
            rf_user=eff_rf_str,
            token_expiry_warn_days=warn_days,
        )
        if eff_rf_str is not None:
            if eff_rf_str:
                runtime.storage.upsert_rf_user_mapping(
                    analyst_id,
                    instance_id=str(body.get("rf_instance_id") or "primary").strip() or "primary",
                    rf_user_id=str(rf_user_id if rf_user_id is not None else eff_rf_str).strip(),
                    rf_username=str(rf_username or "").strip(),
                    rf_email=str(rf_email or (eff_rf_str if "@" in eff_rf_str else "")).strip(),
                    rf_display_name=str(rf_display_name or "").strip(),
                    source="manual",
                    confidence=1.0,
                    locked=True,
                )
            else:
                runtime.storage.delete_rf_user_mapping(
                    analyst_id,
                    instance_id=str(body.get("rf_instance_id") or "primary").strip() or "primary",
                )
        local_updates: dict[str, str | None] = {"analyst_id": prof["analyst_id"]}
        if splunk_es_user is not None:
            local_updates["splunk_es_default_owner"] = prof["splunk_es_user"] or None
        if warn_days is not None:
            local_updates["token_expiry_warn_days"] = str(prof["token_expiry_warn_days"])
        try:
            save_profile_settings(local_updates, replace=False)
        except Exception:
            pass
        runtime.set_analyst_identity(prof["analyst_id"], persist=True)
        with runtime._es_closing_schema_lock:
            runtime._es_closing_schema_cache.clear()
        return _build_user_profile_and_creds_payload(runtime, request), 200

    payload, status = await anyio.to_thread.run_sync(_save)
    return JSONResponse(redact_web_payload(payload), status_code=status, headers={"Cache-Control": "no-store"})


async def user_auth_setup_endpoint(request: Request) -> JSONResponse:
    """Create or rotate an individual user's password and unlock their session."""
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

    sess_uid, _u_ok, _u_dek = get_request_user_context(request)
    analyst_id = str(
        body.get("analyst_id") or sess_uid or runtime.get_analyst_identity().get("analyst_id") or ""
    ).strip()
    new_pw = str(body.get("password") or "")
    confirm_pw = body.get("confirm_password")
    current_pw = body.get("current_password")
    if not analyst_id:
        return JSONResponse({"ok": False, "error": "analyst_id is required."}, status_code=400)
    if confirm_pw is not None and new_pw != str(confirm_pw):
        return JSONResponse({"ok": False, "error": "Passwords do not match."}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        try:
            prof, dek = runtime.storage.rotate_user_password(
                analyst_id,
                str(current_pw) if current_pw is not None else None,
                new_pw,
            )
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}, 400
        if body.get("display_name") is not None or body.get("splunk_es_user") is not None:
            prof, _ = runtime.storage.create_or_update_user_profile(
                prof["analyst_id"],
                display_name=str(body.get("display_name")) if body.get("display_name") is not None else None,
                splunk_es_user=str(body.get("splunk_es_user")) if body.get("splunk_es_user") is not None else None,
            )
        creds = runtime.storage.get_user_credentials(
            prof["analyst_id"],
            profile_name=runtime.storage.config.profile_name,
            dek=dek,
        )
        return {"prof": prof, "dek": dek, "creds": creds}, 200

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
    payload = await anyio.to_thread.run_sync(
        lambda: _build_user_profile_and_creds_payload(runtime, request)
    )
    payload["message"] = f"User password configured and unlocked for '{prof['analyst_id']}'."
    return JSONResponse(redact_web_payload(payload), headers={"Cache-Control": "no-store"})


async def user_auth_unlock_endpoint(request: Request) -> JSONResponse:
    """Unlock an individual user session and rehydrate decrypted personal credentials from DB."""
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
    if not analyst_id or not password:
        return JSONResponse(
            {"ok": False, "error": "analyst_id and password are required."},
            status_code=400,
        )

    session = getattr(request.state, "web_session", None)
    rl_key = f"{analyst_id.lower()}:{getattr(session, 'session_id', 'local')}"
    allowed_rl, retry_after = runtime.auth_manager.rate_limiter.check("user_unlock", rl_key)
    if not allowed_rl:
        wait_int = max(1, int(retry_after + 0.999))
        return JSONResponse(
            {"ok": False, "error": f"Too many failed user unlock attempts. Retry in {wait_int}s.", "retry_after": wait_int},
            status_code=429,
            headers={"Cache-Control": "no-store", "Retry-After": str(wait_int)},
        )

    def _unlock() -> tuple[dict[str, Any], int]:
        verified = runtime.storage.verify_and_unlock_user(analyst_id, password)
        if verified is None:
            _fails, lock_s = runtime.auth_manager.rate_limiter.record_failure("user_unlock", rl_key)
            if lock_s > 0:
                wait_int = max(1, int(lock_s + 0.999))
                return {
                    "ok": False,
                    "error": f"Too many failed user unlock attempts. Retry in {wait_int}s.",
                    "retry_after": wait_int,
                }, 429
            return {"ok": False, "error": "Invalid analyst_id or user password."}, 401
        runtime.auth_manager.rate_limiter.record_success("user_unlock", rl_key)
        prof, dek = verified
        creds = runtime.storage.get_user_credentials(
            prof["analyst_id"],
            profile_name=runtime.storage.config.profile_name,
            dek=dek,
        )
        try:
            runtime.set_analyst_identity(
                prof["analyst_id"], persist=True, broadcast_status=False
            )
        except Exception:
            pass
        return {"prof": prof, "dek": dek, "creds": creds}, 200

    res, status = await anyio.to_thread.run_sync(_unlock)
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
    payload = await anyio.to_thread.run_sync(
        lambda: _build_user_profile_and_creds_payload(runtime, request)
    )
    payload["user_analyst_id"] = prof["analyst_id"]
    payload["message"] = f"User '{prof['analyst_id']}' unlocked and credentials rehydrated."
    return JSONResponse(redact_web_payload(payload), headers={"Cache-Control": "no-store"})


async def user_auth_lock_endpoint(request: Request) -> JSONResponse:
    """Lock the user session and purge decrypted personal credentials from memory."""
    runtime: WebRuntimeState = request.app.state.runtime
    sess_uid, _u_ok, _u_dek = get_request_user_context(request)
    session = getattr(request.state, "web_session", None)
    if session is not None:
        runtime.auth_manager.set_session_user_unlocked(
            session.session_id, analyst_id="", dek=None, unlocked=False
        )
    await anyio.to_thread.run_sync(
        lambda: runtime.clear_active_user_session(analyst_id=sess_uid or None)
    )
    payload = await anyio.to_thread.run_sync(
        lambda: _build_user_profile_and_creds_payload(runtime, request)
    )
    payload["message"] = "User session locked; personal credentials cleared from memory."
    return JSONResponse(redact_web_payload(payload), headers={"Cache-Control": "no-store"})


async def post_user_credentials_endpoint(request: Request) -> JSONResponse:
    """Save or update a personal S1, Splunk, or RF credential for the unlocked user."""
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

    sess_uid, user_unlocked, dek = get_request_user_context(request)
    analyst_id = sess_uid or str(runtime.get_analyst_identity().get("analyst_id") or "").strip()
    if not user_unlocked or dek is None:
        return JSONResponse(
            {
                "ok": False,
                "error": "Set and unlock your individual user password before saving personal API credentials.",
            },
            status_code=403,
        )

    service = str(body.get("service") or "").strip().lower()
    instance_id = str(body.get("instance_id") or "primary").strip() or "primary"
    if service not in {"sentinelone", "splunk", "recorded_future"}:
        return JSONResponse({"ok": False, "error": f"Unsupported service: {service!r}"}, status_code=400)

    ss_meta = _build_user_secret_store_meta(runtime, analyst_id)
    if ss_meta.get("enabled") and f"{service}:{instance_id}" in (ss_meta.get("managed_slots") or {}):
        return JSONResponse(
            {
                "ok": False,
                "error": (
                    f"Credential for {service} ({instance_id}) is managed by "
                    f"{ss_meta.get('provider')} secret management and cannot be set manually."
                ),
            },
            status_code=403,
        )

    username = body.get("username")
    secrets_in: dict[str, str] = {}
    has_secret_update = False
    for sf in ("api_token", "sandbox_token", "token", "password"):
        if sf in body:
            raw_v = body.get(sf)
            val_s = "" if raw_v is None else str(raw_v).strip()
            if val_s and val_s != "********":
                secrets_in[sf] = val_s
                has_secret_update = True
            elif val_s == "":
                has_secret_update = True

    clear_fields_raw = body.get("clear_fields")
    clear_fields: list[str] = []
    if clear_fields_raw is not None:
        if not isinstance(clear_fields_raw, list):
            return JSONResponse({"ok": False, "error": "clear_fields must be a list."}, status_code=400)
        allowed_cf = {"api_token", "sandbox_token", "token", "password", "username", "expires_at"}
        for cf in clear_fields_raw:
            cfs = str(cf or "").strip()
            if cfs not in allowed_cf:
                return JSONResponse({"ok": False, "error": f"Invalid field in clear_fields: {cf!r}"}, status_code=400)
            clear_fields.append(cfs)

    try:
        expires_at = _parse_expiry_timestamp(body.get("expires_at"))
    except ValueError:
        return JSONResponse(
            {"ok": False, "error": "Invalid expires_at date format (expected YYYY-MM-DD or ISO timestamp)."},
            status_code=400,
        )
    clear_expires = "expires_at" in body and (body.get("expires_at") is None or str(body.get("expires_at") or "").strip() == "")

    def _save() -> dict[str, Any]:
        prof_name = runtime.storage.config.profile_name
        runtime.storage.set_user_credential(
            analyst_id,
            profile_name=prof_name,
            service=service,
            instance_id=instance_id,
            username=str(username) if username is not None else None,
            secrets_dict=secrets_in if has_secret_update else None,
            dek=dek,
            expires_at=expires_at,
            clear_expires_at=clear_expires,
            clear_fields=clear_fields or None,
        )
        creds = runtime.storage.get_user_credentials(
            analyst_id, profile_name=prof_name, dek=dek
        )
        runtime.set_active_user_session(analyst_id, creds)
        return _build_user_profile_and_creds_payload(runtime, request)

    payload = await anyio.to_thread.run_sync(_save)
    payload["message"] = f"Saved personal {service} ({instance_id}) credential."
    return JSONResponse(redact_web_payload(payload), headers={"Cache-Control": "no-store"})


async def delete_user_credentials_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    sess_uid, user_unlocked, dek = get_request_user_context(request)
    if not user_unlocked or dek is None:
        return JSONResponse({"ok": False, "error": "User session must be unlocked."}, status_code=403)
    service = str(request.query_params.get("service") or "").strip().lower()
    instance_id = str(request.query_params.get("instance_id") or "primary").strip() or "primary"
    field = str(request.query_params.get("field") or "").strip()
    if not service or not field:
        with contextlib.suppress(ValueError):
            body = await _parse_json_body(request)
            if not service:
                service = str(body.get("service") or "").strip().lower()
            if instance_id == "primary" and body.get("instance_id"):
                instance_id = str(body.get("instance_id") or "primary").strip() or "primary"
            if not field and body.get("field"):
                field = str(body.get("field") or "").strip()

    if service not in {"sentinelone", "splunk", "recorded_future"}:
        return JSONResponse({"ok": False, "error": "Invalid service."}, status_code=400)
    allowed_fields = {"api_token", "sandbox_token", "token", "password", "username", "expires_at"}
    if field and field not in allowed_fields:
        return JSONResponse({"ok": False, "error": f"Invalid credential field: {field!r}"}, status_code=400)

    ss_meta = _build_user_secret_store_meta(runtime, sess_uid)
    if ss_meta.get("enabled") and f"{service}:{instance_id}" in (ss_meta.get("managed_slots") or {}):
        return JSONResponse(
            {
                "ok": False,
                "error": (
                    f"Credential for {service} ({instance_id}) is managed by "
                    f"{ss_meta.get('provider')} secret management and cannot be modified manually."
                ),
            },
            status_code=403,
        )

    def _del() -> dict[str, Any]:
        prof_name = runtime.storage.config.profile_name
        if field:
            runtime.storage.clear_user_credential_field(
                sess_uid,
                profile_name=prof_name,
                service=service,
                instance_id=instance_id,
                field=field,
                dek=dek,
            )
        else:
            runtime.storage.delete_user_credential(
                sess_uid, profile_name=prof_name, service=service, instance_id=instance_id
            )
        creds = runtime.storage.get_user_credentials(
            sess_uid, profile_name=prof_name, dek=dek
        )
        runtime.set_active_user_session(sess_uid, creds)
        return _build_user_profile_and_creds_payload(runtime, request)

    payload = await anyio.to_thread.run_sync(_del)
    payload["message"] = (
        f"Cleared personal {service} ({instance_id}) {field}."
        if field
        else f"Cleared personal {service} ({instance_id}) credential."
    )
    return JSONResponse(redact_web_payload(payload), headers={"Cache-Control": "no-store"})


def _build_secrets_status_payload(runtime: WebRuntimeState, request: Request) -> dict[str, Any]:
    """Return safe, redacted Secret Manager status + target mappings for Admin & User UIs."""
    is_admin = is_request_admin(request)
    sess_uid, user_unlocked, _dek = get_request_user_context(request)
    runtime_uid = runtime.get_active_user_analyst_id()
    analyst_id = sess_uid or runtime_uid or str(runtime.get_analyst_identity().get("analyst_id") or "").strip()

    try:
        cfg = get_secret_store_config(verify_ssl=runtime._resolve_runtime_verify_ssl_override())
        cfg_error = ""
    except ConfigurationError as exc:
        cfg = None
        cfg_error = str(redact_web_payload(str(exc)))

    if cfg is None or not cfg.is_enabled:
        provider = cfg.provider if cfg is not None else "none"
        auth_mode = ""
        url = ""
        timeout_val = float(cfg.timeout) if cfg is not None else 15.0
        req_fields: list[dict[str, Any]] = []
        enabled = False
    else:
        enabled = True
        provider = cfg.provider
        auth_mode, url, req_fields = _get_secret_store_provider_meta(cfg)
        for rf in req_fields:
            rf["configured"] = bool(getattr(cfg, rf["key"], None))
        timeout_val = float(cfg.timeout)

    def _summarize_ref(raw_ref: str) -> str:
        if not raw_ref:
            return ""
        if "://" in raw_ref:
            return "custom vault ref (mapped)"
        if ":" in raw_ref:
            parts = raw_ref.split(":", 2)
            return f"{parts[0]} • {parts[-1]}" if len(parts) >= 3 else f"{parts[0]} (mapped)"
        return "mapped"

    slot_map = _resolve_user_pam_slot_map(analyst_id)
    pam_status = runtime.get_user_pam_status()
    hydrated_slots_set = set(pam_status.get("hydrated_slots") or [])

    slot_field_summaries: dict[tuple[str, str], dict[str, str]] = {}
    for (svc, inst, field), ref in slot_map.items():
        slot_field_summaries.setdefault((svc, inst), {})[field] = _summarize_ref(ref)

    user_slots: list[dict[str, Any]] = []

    def _add_user_slot(
        svc: str,
        inst_id: str,
        label: str,
        slot_url: str,
        available_fields: list[str],
    ) -> None:
        skey = f"{svc}:{inst_id}"
        mapped_fields = slot_field_summaries.get((svc, inst_id), {})
        user_slots.append(
            {
                "slot_key": skey,
                "service": svc,
                "instance_id": inst_id,
                "label": label,
                "url": slot_url,
                "available_fields": list(available_fields),
                "managed": bool(mapped_fields),
                "fields": sorted(mapped_fields.keys()),
                "mapped_summaries": dict(mapped_fields),
                "hydrated": skey in hydrated_slots_set,
            }
        )

    s1_primary = get_sentinelone_config(required=False)
    _add_user_slot("sentinelone", "primary", "Primary SentinelOne", s1_primary.console_url or "", ["api_token"])
    for s1_inst in get_sentinelone_instances(include_disabled=True, include_unauthenticated=True):
        if s1_inst.is_primary:
            continue
        _add_user_slot("sentinelone", s1_inst.instance_id, s1_inst.label, s1_inst.config.console_url or "", ["api_token"])

    sp_primary = get_splunk_config(required=False)
    _add_user_slot(
        "splunk",
        "primary",
        "Primary Splunk / ES",
        sp_primary.host or "",
        ["token", "password", "username"],
    )
    for sp_inst in get_splunk_instances(include_disabled=True, include_unauthenticated=True):
        if sp_inst.is_primary:
            continue
        _add_user_slot(
            "splunk",
            sp_inst.instance_id,
            sp_inst.label,
            sp_inst.config.host or "",
            ["token", "password", "username"],
        )

    _add_user_slot(
        "recorded_future",
        "primary",
        "Primary Recorded Future",
        get_rf_base_url("core"),
        ["api_token", "sandbox_token"],
    )
    for rf_inst in get_rf_token_instances(include_disabled=True, include_unauthenticated=True):
        if rf_inst.is_primary:
            continue
        _add_user_slot(
            "recorded_future",
            rf_inst.instance_id,
            rf_inst.label,
            rf_inst.base_url or "",
            ["api_token"],
        )

    admin_targets: list[dict[str, Any]] = []
    hydrated_admin_keys: list[str] = []
    if is_admin:
        raw_vmap = get_effective_setting("vault_secret_map")
        vmap: dict[str, str] = {}
        if raw_vmap:
            try:
                vmap = parse_vault_secret_map(raw_vmap, strict=False)
            except ValueError:
                vmap = {}
        for key in _all_secret_managed_keys():
            spec = SETTING_SPECS_BY_KEY.get(key)
            ref = vmap.get(key, "")
            eff_val, src = get_setting_with_source(key)
            env_ov = get_env_override_for_setting(key)
            v_hyd = is_vault_hydrated_setting(key)
            if v_hyd:
                hydrated_admin_keys.append(key)
            admin_targets.append(
                {
                    "key": key,
                    "label": spec.label if spec else key,
                    "category": spec.category if spec else "",
                    "mapped": bool(ref),
                    "mapped_summary": _summarize_ref(ref),
                    "configured": bool(eff_val),
                    "vault_hydrated": v_hyd,
                    "env_override": bool(env_ov),
                    "source": src,
                }
            )

    return redact_web_payload(
        {
            "ok": True,
            "is_admin": is_admin,
            "user_unlocked": user_unlocked,
            "analyst_id": analyst_id,
            "enabled": enabled,
            "provider": provider,
            "auth_mode": auth_mode,
            "url": url,
            "timeout": timeout_val,
            "config_error": cfg_error,
            "required_fields": req_fields,
            "admin_targets": admin_targets,
            "user_slots": user_slots,
            "hydrated_admin_keys": hydrated_admin_keys,
            "hydrated_user_slots": list(pam_status.get("hydrated_slots") or []),
            "last_error": pam_status.get("last_error") or "",
        }
    )


async def secrets_status_endpoint(request: Request) -> JSONResponse:
    """Return safe Secret Manager status, target keys, and personal slots."""
    runtime: WebRuntimeState = request.app.state.runtime
    payload = await anyio.to_thread.run_sync(lambda: _build_secrets_status_payload(runtime, request))
    return JSONResponse(payload, headers={"Cache-Control": "no-store"})


async def secrets_test_endpoint(request: Request) -> JSONResponse:
    """Test connectivity and authentication against the configured (or unsaved Admin) Secret Store."""
    from soclens.secret_stores import build_secret_store_provider

    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        try:
            cfg = _resolve_secret_store_cfg_from_request(runtime, request, body)
        except PermissionError as exc:
            return {"ok": False, "error": str(exc)}, 403
        except (ConfigurationError, ValueError) as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        if not cfg.is_enabled:
            return {
                "ok": False,
                "error": "Secret Manager provider is 'none'. Select a Secret Manager provider first.",
            }, 400

        try:
            with build_secret_store_provider(cfg, stop_event=runtime.shutdown_event) as provider:
                res = provider.test_connection()
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        auth_mode, _url, _rf = _get_secret_store_provider_meta(cfg)
        return {
            "ok": True,
            "provider": cfg.provider,
            "auth_mode": auth_mode,
            "result": res,
        }, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(redact_web_payload(payload), status_code=status, headers={"Cache-Control": "no-store"})


def _serialize_catalog_entry(entry: Any) -> dict[str, Any]:
    """Serialize a ``SecretCatalogEntry`` preserving canonical ``provider:item:field`` refs."""
    prov = str(redact_web_payload(str(getattr(entry, "provider", "") or "")))
    item_id = str(
        getattr(entry, "item_id", "") or getattr(entry, "path", "") or getattr(entry, "ref", "")
    )
    field_key = str(getattr(entry, "field_key", "") or "")
    item_title = str(
        redact_web_payload(str(getattr(entry, "item_title", "") or getattr(entry, "path", "") or item_id))
    )
    path = str(redact_web_payload(str(getattr(entry, "path", "") or item_title)))
    display_label = str(redact_web_payload(str(getattr(entry, "display_label", "") or "")))
    raw_ref = str(getattr(entry, "ref", "") or "")
    if raw_ref.count(":") >= 2 and raw_ref.split(":", 1)[0] == prov:
        _, ref_item, ref_field = raw_ref.split(":", 2)
        safe_ref = f"{prov}:{redact_web_payload(ref_item)}:{redact_web_payload(ref_field)}"
    else:
        safe_ref = f"{prov}:{redact_web_payload(item_id)}:{redact_web_payload(field_key)}"
    return {
        "ref": safe_ref,
        "display_label": display_label,
        "provider": prov,
        "item_id": str(redact_web_payload(item_id)),
        "field_key": str(redact_web_payload(field_key)),
        "item_title": item_title,
        "path": path,
        "is_secret": bool(getattr(entry, "is_secret", True)),
    }


async def secrets_catalog_endpoint(request: Request) -> JSONResponse:
    """Discover selectable secret entries and items (never plaintext values) from the Secret Store."""
    from soclens.secret_stores import build_secret_store_provider

    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    query = str(body.get("query") or "").strip()
    raw_limit = body.get("limit", 100)
    try:
        limit = max(1, min(250, int(raw_limit if raw_limit is not None else 100)))
    except (TypeError, ValueError):
        return JSONResponse({"ok": False, "error": "limit must be an integer."}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        try:
            cfg = _resolve_secret_store_cfg_from_request(runtime, request, body)
        except PermissionError as exc:
            return {"ok": False, "error": str(exc)}, 403
        except (ConfigurationError, ValueError) as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        if not cfg.is_enabled:
            return {
                "ok": False,
                "error": "Secret Manager provider is 'none'. Select a Secret Manager provider first.",
            }, 400

        try:
            with build_secret_store_provider(cfg, stop_event=runtime.shutdown_event) as provider:
                entries = provider.list_secrets(query=query, limit=limit)
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        serialized: list[dict[str, Any]] = []
        items_by_id: dict[str, dict[str, Any]] = {}
        for entry in entries:
            rec = _serialize_catalog_entry(entry)
            serialized.append(rec)
            item_id = rec["item_id"]
            if item_id:
                grp = items_by_id.setdefault(
                    item_id,
                    {
                        "item_id": item_id,
                        "item_title": rec["item_title"],
                        "path": rec["path"],
                        "provider": rec["provider"],
                        "fields": [],
                    },
                )
                if rec["field_key"] and not any(
                    f["field_key"] == rec["field_key"] for f in grp["fields"]
                ):
                    grp["fields"].append(
                        {
                            "field_key": rec["field_key"],
                            "ref": rec["ref"],
                            "display_label": rec["display_label"],
                            "is_secret": rec["is_secret"],
                        }
                    )

        return {
            "ok": True,
            "provider": str(redact_web_payload(cfg.provider)),
            "count": len(serialized),
            "entries": serialized,
            "items": list(items_by_id.values()),
        }, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def secrets_fields_endpoint(request: Request) -> JSONResponse:
    """List selectable field keys (never plaintext values) for a single Secret Store item."""
    from soclens.secret_stores import build_secret_store_provider

    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    item_id = str(body.get("item_id") or body.get("ref") or "").strip()
    if not item_id:
        return JSONResponse({"ok": False, "error": "item_id or ref is required."}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        try:
            cfg = _resolve_secret_store_cfg_from_request(runtime, request, body)
        except PermissionError as exc:
            return {"ok": False, "error": str(exc)}, 403
        except (ConfigurationError, ValueError) as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        if not cfg.is_enabled:
            return {
                "ok": False,
                "error": "Secret Manager provider is 'none'. Select a Secret Manager provider first.",
            }, 400

        try:
            with build_secret_store_provider(cfg, stop_event=runtime.shutdown_event) as provider:
                fields = provider.list_secret_fields(item_id)
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        serialized = [_serialize_catalog_entry(f) for f in fields]
        return {
            "ok": True,
            "provider": str(redact_web_payload(cfg.provider)),
            "item_id": str(redact_web_payload(item_id)),
            "count": len(serialized),
            "fields": serialized,
        }, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def secrets_map_endpoint(request: Request) -> JSONResponse:
    """Admin endpoint to map or unmap secret references for backend service tokens or user PAM slots."""
    from soclens.secret_stores import parse_secret_ref

    runtime: WebRuntimeState = request.app.state.runtime
    if not is_request_admin(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode is required to save secret mappings."},
            status_code=403,
        )
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    action = str(body.get("action") or "map").strip().lower()
    if action not in ("map", "unmap"):
        return JSONResponse({"ok": False, "error": "action must be 'map' or 'unmap'."}, status_code=400)
    target_type = str(body.get("target_type") or "admin").strip().lower()
    if target_type not in ("admin", "user"):
        return JSONResponse({"ok": False, "error": "target_type must be 'admin' or 'user'."}, status_code=400)

    try:
        hydrate_now = parse_strict_bool(body.get("hydrate_now"), field_name="hydrate_now", default=True)
        overwrite = parse_strict_bool(
            body.get("overwrite_existing"), field_name="overwrite_existing", default=False
        )
        save_store_config = parse_strict_bool(
            body.get("save_store_config"), field_name="save_store_config", default=True
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    target_profile = str(body.get("profile") or "").strip() or None

    def _run() -> tuple[dict[str, Any], int]:
        try:
            ovr_settings, _cfg_kw, _non_auth = _extract_secret_store_overrides(
                body, allow_all=True
            )
        except ValueError as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        raw_mappings = body.get("mappings")
        if raw_mappings is None:
            tk = str(body.get("target_key") or "").strip()
            sr = body.get("secret_ref")
            if not tk:
                return {"ok": False, "error": "target_key (or mappings dict) is required."}, 400
            raw_mappings = {tk: None if action == "unmap" else str(sr or "").strip()}
        elif not isinstance(raw_mappings, dict) or not raw_mappings:
            return {"ok": False, "error": "mappings must be a non-empty JSON object."}, 400

        existing_saved = get_profile_settings(profile=target_profile)
        to_save: dict[str, str | None] = {}
        if save_store_config and ovr_settings:
            store_subset = {
                k: v
                for k, v in ovr_settings.items()
                if k not in ("vault_secret_map", "user_secret_map")
            }
            if store_subset:
                val_errors = validate_settings_values(store_subset)
                if val_errors:
                    msg = "; ".join(f"{k}: {err}" for k, err in val_errors)
                    return {"ok": False, "error": msg}, 400
                to_save.update(store_subset)

        allowed_admin = set(_all_secret_managed_keys())
        if target_type == "admin":
            try:
                cur_map = parse_vault_secret_map(
                    existing_saved.get("vault_secret_map") or get_effective_setting("vault_secret_map"),
                    strict=False,
                )
            except ValueError:
                cur_map = {}

            for raw_k, raw_ref in raw_mappings.items():
                canon_k = resolve_setting_key(str(raw_k)) or str(raw_k).strip()
                if canon_k not in allowed_admin:
                    return {
                        "ok": False,
                        "error": f"Unsupported admin secret-managed setting key: {raw_k!r}.",
                    }, 400
                if action == "unmap" or raw_ref is None or str(raw_ref).strip() == "":
                    cur_map.pop(canon_k, None)
                    continue
                clean_ref = str(raw_ref).strip()
                if "\n" in clean_ref or "\r" in clean_ref:
                    return {"ok": False, "error": "Secret reference cannot contain newlines."}, 400
                try:
                    parse_secret_ref(clean_ref)
                except Exception as exc:
                    return {"ok": False, "error": str(exc)}, 400
                cur_map[canon_k] = clean_ref

            try:
                serialized_vmap = serialize_vault_secret_map(cur_map)
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}, 400
            to_save["vault_secret_map"] = serialized_vmap or None
        else:
            raw_existing_u = existing_saved.get("user_secret_map") or get_effective_setting("user_secret_map")
            cur_umap: dict[str, str] = {}
            if raw_existing_u:
                try:
                    loaded_u = json.loads(raw_existing_u) if isinstance(raw_existing_u, str) else raw_existing_u
                    if isinstance(loaded_u, dict):
                        cur_umap = {
                            str(k).strip(): str(v).strip()
                            for k, v in loaded_u.items()
                            if str(k).strip() and str(v or "").strip()
                        }
                except ValueError:
                    cur_umap = {}

            for raw_slot, raw_ref in raw_mappings.items():
                slot_key = str(raw_slot or "").strip()
                if action == "unmap" or raw_ref is None or str(raw_ref).strip() == "":
                    cur_umap.pop(slot_key, None)
                    if slot_key.count(":") == 2:
                        # Also remove legacy 2-part shorthand if identical
                        parts_u = slot_key.split(":")
                        if (parts_u[0] == "splunk" and parts_u[2] == "token") or (
                            parts_u[0] != "splunk" and parts_u[2] == "api_token"
                        ):
                            cur_umap.pop(f"{parts_u[0]}:{parts_u[1]}", None)
                    continue
                clean_ref = str(raw_ref).strip()
                if "{analyst_id}" not in clean_ref:
                    try:
                        parse_secret_ref(clean_ref)
                    except Exception as exc:
                        return {"ok": False, "error": str(exc)}, 400
                try:
                    parsed_slots = _parse_user_slot_specs({slot_key: clean_ref})
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}, 400
                if not parsed_slots:
                    return {
                        "ok": False,
                        "error": f"Invalid user credential slot {raw_slot!r}. Expected '<service>:<instance_id>:<field>'.",
                    }, 400
                norm_slot = next(iter(parsed_slots))
                cur_umap[f"{norm_slot[0]}:{norm_slot[1]}:{norm_slot[2]}"] = clean_ref

            to_save["user_secret_map"] = (
                json.dumps(cur_umap, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                if cur_umap
                else None
            )

        try:
            save_profile_settings(to_save, profile=target_profile, replace=False)
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        # Clear any transient session overrides for keys just persisted so profile values take effect
        from soclens.settings import clear_session_overrides

        clear_keys = [k for k in to_save if not is_vault_hydrated_setting(k)]
        if clear_keys:
            clear_session_overrides(clear_keys)

        _push_admin_settings_to_db(runtime, to_save, target_profile=target_profile)

        hydrated_keys: list[str] = []
        warning = ""
        if action == "map" and hydrate_now and target_type == "admin":
            try:
                hydrated = hydrate_secrets_from_store(
                    force=True,
                    overwrite_existing=overwrite,
                    verify_ssl=runtime._resolve_runtime_verify_ssl_override(),
                )
                hydrated_keys = sorted(hydrated.keys())
                if any(k in _DB_REBIND_KEYS for k in hydrated_keys):
                    runtime.rebind_storage_from_settings()
                    _rehydrate_active_user_from_session(runtime, request)
                _clear_denials_for_setting_keys(runtime, hydrated_keys)
                runtime.clear_service_denials(status_codes={401})
                runtime.reload_clients()
            except Exception as exc:
                warning = f"Saved mapping, but secret hydration returned an error: {redact_web_payload(str(exc))}"
        else:
            runtime.reload_clients()

        runtime.sse_bus.publish(
            "broadcast",
            {"kind": "settings_updated", "keys": sorted(set(to_save.keys()) | set(hydrated_keys))},
        )
        status_payload = _build_secrets_status_payload(runtime, request)
        status_payload["hydrated_keys"] = hydrated_keys
        status_payload["count"] = len(hydrated_keys)
        if warning:
            status_payload["warning"] = warning
        if action == "unmap":
            status_payload["message"] = f"Removed mapping for {len(raw_mappings)} target(s)."
        elif target_type == "admin" and hydrated_keys:
            status_payload["message"] = f"Mapped and hydrated {len(hydrated_keys)} admin secret(s)."
        elif target_type == "admin":
            status_payload["message"] = "Saved admin Vault Secret Map."
        else:
            status_payload["message"] = "Saved User Credential PAM Map."
        return status_payload, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(redact_web_payload(payload), status_code=status, headers={"Cache-Control": "no-store"})


async def user_hydrate_secrets_endpoint(request: Request) -> JSONResponse:
    """Authenticate the active user against the profile's Secret Store and hydrate personal credentials in memory."""
    from soclens.secret_stores import build_secret_store_provider

    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    sess_uid, user_unlocked, dek = get_request_user_context(request)
    analyst_id = sess_uid or str(runtime.get_analyst_identity().get("analyst_id") or "").strip()

    def _run() -> tuple[dict[str, Any], int]:
        try:
            cfg = get_secret_store_config(
                verify_ssl=runtime._resolve_runtime_verify_ssl_override(),
                tss_username=str(body.get("tss_username")) if body.get("tss_username") is not None else None,
                tss_password=str(body.get("tss_password")) if body.get("tss_password") is not None else None,
                tss_domain=str(body.get("tss_domain")) if body.get("tss_domain") is not None else None,
                tss_client_id=str(body.get("tss_client_id")) if body.get("tss_client_id") is not None else None,
                tss_client_secret=str(body.get("tss_client_secret")) if body.get("tss_client_secret") is not None else None,
                tss_access_token=str(body.get("tss_access_token")) if body.get("tss_access_token") is not None else None,
                vault_token=str(body.get("vault_token")) if body.get("vault_token") is not None else None,
                vault_role_id=str(body.get("vault_role_id")) if body.get("vault_role_id") is not None else None,
                vault_secret_id=str(body.get("vault_secret_id")) if body.get("vault_secret_id") is not None else None,
                op_connect_token=str(body.get("op_connect_token")) if body.get("op_connect_token") is not None else None,
                bw_master_password=str(body.get("bw_master_password")) if body.get("bw_master_password") is not None else None,
                akeyless_access_id=str(body.get("akeyless_access_id")) if body.get("akeyless_access_id") is not None else None,
                akeyless_access_key=str(body.get("akeyless_access_key")) if body.get("akeyless_access_key") is not None else None,
                akeyless_token=str(body.get("akeyless_token")) if body.get("akeyless_token") is not None else None,
            )
        except ConfigurationError as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        if not cfg.is_enabled:
            return {"ok": False, "error": "Secret management is not enabled for this profile."}, 400

        slot_map = _resolve_user_pam_slot_map(analyst_id)
        session_slot_refs = body.get("session_slot_refs")
        if session_slot_refs is not None:
            if not isinstance(session_slot_refs, dict):
                return {"ok": False, "error": "session_slot_refs must be a JSON object."}, 400
            try:
                slot_map.update(_parse_user_slot_specs(session_slot_refs, analyst_id=analyst_id))
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}, 400

        if not slot_map:
            return {
                "ok": False,
                "error": "No user_secret_map or vault_secret_map entries configured for this profile. Pick a secret and personal slot below, or configure mappings in Secret Manager.",
            }, 400

        ref_map = {f"{svc}:{inst}:{field}": ref for (svc, inst, field), ref in slot_map.items()}
        try:
            with build_secret_store_provider(cfg, stop_event=runtime.shutdown_event) as provider:
                resolved = provider.resolve_mapped_settings(ref_map)
        except Exception as exc:
            err_msg = str(redact_web_payload(str(exc)))
            with runtime._user_cred_lock:
                runtime._user_pam_last_error = err_msg
            return {"ok": False, "error": f"Secret store authentication/hydration failed: {err_msg}"}, 400

        grouped: dict[tuple[str, str], dict[str, Any]] = {}
        for key_str, val in resolved.items():
            cleaned = str(val or "").strip()
            if not cleaned:
                continue
            svc, inst, field = key_str.split(":", 2)
            rec = grouped.setdefault(
                (svc, inst),
                {"service": svc, "instance_id": inst, "username": "", "secrets": {}},
            )
            if field == "username":
                rec["username"] = cleaned
            else:
                rec["secrets"][field] = cleaned

        if not grouped:
            return {
                "ok": False,
                "error": f"Secret store ({cfg.provider}) returned empty values for mapped personal slot(s). Verify the selected secret fields.",
            }, 400

        db_creds: list[dict[str, Any]] = []
        if user_unlocked and dek is not None and runtime.storage_error is None:
            try:
                db_creds = runtime.storage.get_user_credentials(
                    analyst_id,
                    profile_name=runtime.storage.config.profile_name,
                    dek=dek,
                )
            except Exception:
                db_creds = []

        pam_list = list(grouped.values())
        runtime.set_active_user_session(analyst_id, db_creds, pam_creds=pam_list)
        payload = _build_user_profile_and_creds_payload(runtime, request)
        payload["hydrated_slots"] = sorted(f"{svc}:{inst}" for svc, inst in grouped)
        payload["message"] = f"Hydrated {len(pam_list)} credential slot(s) from {cfg.provider}."
        return payload, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(redact_web_payload(payload), status_code=status, headers={"Cache-Control": "no-store"})


async def get_rf_user_mappings_endpoint(request: Request) -> JSONResponse:
    """List Recorded Future user-to-analyst mappings and optionally discover RF portal users."""
    runtime: WebRuntimeState = request.app.state.runtime
    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )
    instance_id = str(request.query_params.get("instance_id") or "").strip() or None
    analyst_id = str(request.query_params.get("analyst_id") or "").strip() or None
    discover = parse_strict_bool(request.query_params.get("discover"), default=False)
    sess_uid, _u_ok, _u_dek = get_request_user_context(request)
    current_aid = str(sess_uid or runtime.get_analyst_identity().get("analyst_id") or "").strip()

    def _run() -> dict[str, Any]:
        mappings = runtime.storage.list_rf_user_mappings(
            instance_id=instance_id,
            analyst_id=analyst_id,
        )
        profiles = runtime.storage.list_user_profiles()
        discovered_users: list[dict[str, str]] = []
        instance_reports: list[dict[str, Any]] = []
        if discover:
            from soclens.rf_user_mapping import discover_rf_portal_users

            discovered_users, instance_reports = discover_rf_portal_users(
                runtime, instance_id=instance_id
            )
        rf_slots = [
            {"instance_id": cid, "label": clbl}
            for cid, clbl, _cli in (
                runtime.get_rf_clients(scope="global")
                or runtime.get_rf_clients(scope="personal")
            )
        ]
        return {
            "ok": True,
            "current_analyst_id": current_aid,
            "is_admin": is_request_admin(request),
            "mappings": mappings,
            "profiles": profiles,
            "discovered_users": discovered_users,
            "instances": instance_reports,
            "rf_instances": rf_slots or [{"instance_id": "primary", "label": "Primary Recorded Future"}],
        }

    payload = await anyio.to_thread.run_sync(_run)
    return JSONResponse(redact_web_payload(payload), headers={"Cache-Control": "no-store"})


async def post_rf_user_mapping_endpoint(request: Request) -> JSONResponse:
    """Create or update a Recorded Future user mapping for an analyst."""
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

    sess_uid, user_unlocked, _u_dek = get_request_user_context(request)
    current_aid = str(sess_uid or runtime.get_analyst_identity().get("analyst_id") or "").strip()
    target_aid = str(body.get("analyst_id") or current_aid or "").strip()
    if not target_aid:
        return JSONResponse({"ok": False, "error": "analyst_id is required."}, status_code=400)

    is_admin = is_request_admin(request)
    if target_aid != current_aid and not is_admin:
        return JSONResponse(
            {"ok": False, "error": "Admin privileges required to edit another analyst's RF user mapping."},
            status_code=403,
        )
    if target_aid == current_aid and not is_admin:
        existing_prof = runtime.storage.get_user_profile(target_aid)
        if existing_prof and existing_prof.get("password_configured") and not (user_unlocked and sess_uid == existing_prof["analyst_id"]):
            return JSONResponse(
                {"ok": False, "error": "Unlock your user profile with your password before editing."},
                status_code=403,
            )

    instance_id = str(body.get("instance_id") or "primary").strip() or "primary"
    rf_user_id = str(body.get("rf_user_id") or body.get("rf_user") or "").strip()
    rf_username = str(body.get("rf_username") or "").strip()
    rf_email = str(body.get("rf_email") or "").strip()
    rf_display_name = str(body.get("rf_display_name") or "").strip()
    if not any((rf_user_id, rf_username, rf_email, rf_display_name)):
        return JSONResponse(
            {"ok": False, "error": "At least one Recorded Future user field (rf_user_id, rf_email, rf_username, or rf_display_name) is required."},
            status_code=400,
        )
    locked = parse_strict_bool(body.get("locked"), default=True)

    def _run() -> dict[str, Any]:
        # Ensure analyst profile exists for clean listing if mapping created before password setup
        if runtime.storage.get_user_profile(target_aid) is None:
            runtime.storage.create_or_update_user_profile(target_aid)
        saved = runtime.storage.upsert_rf_user_mapping(
            target_aid,
            instance_id=instance_id,
            rf_user_id=rf_user_id,
            rf_username=rf_username,
            rf_email=rf_email,
            rf_display_name=rf_display_name,
            source="manual",
            confidence=1.0,
            locked=locked,
            respect_locked=False,
        )
        return {
            "ok": True,
            "mapping": saved,
            "mappings": runtime.storage.list_rf_user_mappings(),
        }

    payload = await anyio.to_thread.run_sync(_run)
    return JSONResponse(redact_web_payload(payload), headers={"Cache-Control": "no-store"})


async def delete_rf_user_mapping_endpoint(request: Request) -> JSONResponse:
    """Delete a Recorded Future user mapping for an analyst."""
    runtime: WebRuntimeState = request.app.state.runtime
    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )
    body: dict[str, Any] = {}
    if request.query_params.get("analyst_id"):
        body = dict(request.query_params)
    else:
        with contextlib.suppress(ValueError):
            body = await _parse_json_body(request)

    sess_uid, user_unlocked, _u_dek = get_request_user_context(request)
    current_aid = str(sess_uid or runtime.get_analyst_identity().get("analyst_id") or "").strip()
    target_aid = str(body.get("analyst_id") or current_aid or "").strip()
    if not target_aid:
        return JSONResponse({"ok": False, "error": "analyst_id is required."}, status_code=400)

    is_admin = is_request_admin(request)
    if target_aid != current_aid and not is_admin:
        return JSONResponse(
            {"ok": False, "error": "Admin privileges required to delete another analyst's RF user mapping."},
            status_code=403,
        )
    if target_aid == current_aid and not is_admin:
        existing_prof = runtime.storage.get_user_profile(target_aid)
        if existing_prof and existing_prof.get("password_configured") and not (user_unlocked and sess_uid == existing_prof["analyst_id"]):
            return JSONResponse(
                {"ok": False, "error": "Unlock your user profile with your password before editing."},
                status_code=403,
            )

    instance_id = str(body.get("instance_id") or "primary").strip() or "primary"

    def _run() -> dict[str, Any]:
        deleted = runtime.storage.delete_rf_user_mapping(target_aid, instance_id=instance_id)
        return {
            "ok": True,
            "deleted": deleted,
            "mappings": runtime.storage.list_rf_user_mappings(),
        }

    payload = await anyio.to_thread.run_sync(_run)
    return JSONResponse(redact_web_payload(payload), headers={"Cache-Control": "no-store"})


async def auto_map_rf_users_endpoint(request: Request) -> JSONResponse:
    """Discover Recorded Future users and auto-map SOCLens analysts."""
    runtime: WebRuntimeState = request.app.state.runtime
    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )
    body: dict[str, Any] = {}
    with contextlib.suppress(ValueError):
        body = await _parse_json_body(request)

    sess_uid, _u_ok, _u_dek = get_request_user_context(request)
    current_aid = str(sess_uid or runtime.get_analyst_identity().get("analyst_id") or "").strip()
    is_admin = is_request_admin(request)
    target_aid = str(body.get("analyst_id") or "").strip() or (None if is_admin else current_aid)
    if target_aid and target_aid != current_aid and not is_admin:
        return JSONResponse(
            {"ok": False, "error": "Admin privileges required to auto-map other analysts."},
            status_code=403,
        )
    instance_id = str(body.get("instance_id") or "").strip() or None
    respect_locked = parse_strict_bool(body.get("respect_locked"), default=True)

    def _run() -> dict[str, Any]:
        from soclens.rf_user_mapping import auto_map_rf_users

        res = auto_map_rf_users(
            runtime,
            instance_id=instance_id,
            analyst_id=target_aid,
            respect_locked=respect_locked,
        )
        return {"ok": True, **res}

    payload = await anyio.to_thread.run_sync(_run)
    return JSONResponse(redact_web_payload(payload), headers={"Cache-Control": "no-store"})


SETTINGS_ROUTES: list[Route] = [
    Route("/api/settings", get_settings_endpoint, methods=["GET"]),
    Route("/api/settings", post_settings_endpoint, methods=["POST"]),
    Route("/api/settings/reset", reset_settings_endpoint, methods=["POST"]),
    Route("/api/settings/health", settings_health_endpoint, methods=["GET"]),
    Route("/api/settings/unlock", unlock_settings_endpoint, methods=["POST"]),
    Route("/api/settings/lock", lock_settings_endpoint, methods=["POST"]),
    Route("/api/settings/test-db", test_db_endpoint, methods=["POST"]),
    Route("/api/settings/profiles", list_profiles_endpoint, methods=["GET"]),
    Route("/api/settings/profiles/activate", activate_profile_endpoint, methods=["POST"]),
    Route("/api/settings/profiles/delete", delete_profile_endpoint, methods=["POST"]),
    Route("/api/settings/profiles/clear", clear_profile_endpoint, methods=["POST"]),
    Route("/api/settings/hydrate-secrets", hydrate_secrets_endpoint, methods=["POST"]),
    Route("/api/settings/secrets/status", secrets_status_endpoint, methods=["GET"]),
    Route("/api/settings/secrets/test", secrets_test_endpoint, methods=["POST"]),
    Route("/api/settings/secrets/catalog", secrets_catalog_endpoint, methods=["POST"]),
    Route("/api/settings/secrets/fields", secrets_fields_endpoint, methods=["POST"]),
    Route("/api/settings/secrets/map", secrets_map_endpoint, methods=["POST"]),
    Route("/api/settings/test-connections", test_connections_endpoint, methods=["POST"]),
    Route("/api/timezone", get_timezone_endpoint, methods=["GET"]),
    Route("/api/timezone", post_timezone_endpoint, methods=["POST"]),
    Route("/api/identity", get_identity_endpoint, methods=["GET"]),
    Route("/api/identity", post_identity_endpoint, methods=["POST"]),
    Route("/api/user/profile", get_user_profile_endpoint, methods=["GET"]),
    Route("/api/user/profile", post_user_profile_endpoint, methods=["POST"]),
    Route("/api/user/auth/setup", user_auth_setup_endpoint, methods=["POST"]),
    Route("/api/user/auth/unlock", user_auth_unlock_endpoint, methods=["POST"]),
    Route("/api/user/auth/lock", user_auth_lock_endpoint, methods=["POST"]),
    Route("/api/user/credentials", post_user_credentials_endpoint, methods=["POST"]),
    Route("/api/user/credentials", delete_user_credentials_endpoint, methods=["DELETE"]),
    Route("/api/user/hydrate-secrets", user_hydrate_secrets_endpoint, methods=["POST"]),
    Route("/api/rf/user-mappings", get_rf_user_mappings_endpoint, methods=["GET"]),
    Route("/api/rf/user-mappings", post_rf_user_mapping_endpoint, methods=["POST"]),
    Route("/api/rf/user-mappings", delete_rf_user_mapping_endpoint, methods=["DELETE"]),
    Route("/api/rf/user-mappings/auto-map", auto_map_rf_users_endpoint, methods=["POST"]),
]
