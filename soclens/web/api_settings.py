"""Settings, in-memory Vault unlock, profile, and database configuration routes."""

from __future__ import annotations

import contextlib
import json
import logging
import time
from typing import Any

import anyio
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from soclens.config import (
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
from soclens.llm import LocalLLMClient
from soclens.osint import OSINTClient
from soclens.sentinelone import SentinelOneClient
from soclens.settings import (
    SETTING_CATEGORIES,
    SETTING_SPECS,
    clear_profile_settings,
    clear_unlocked_keys,
    delete_profile,
    describe_all_settings,
    get_active_profile_name,
    get_profile_settings,
    get_setting_with_source,
    get_settings_storage_info,
    inspect_settings_encryption,
    is_settings_locked,
    list_profiles,
    lock_settings,
    resolve_setting_key,
    save_profile_settings,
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
        "ms_copilot_bearer_token",
        "ms_copilot_graph_base_url",
        "ms_copilot_web_grounding",
        "ms_copilot_directline_url",
        "ms_copilot_token_endpoint",
        "ms_copilot_directline_secret",
        "ms_copilot_agents_json",
        "ms_security_copilot_workspace",
        "ms_security_copilot_poll_interval",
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


async def post_settings_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    is_admin = is_request_admin(request)
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    try:
        should_lock = parse_strict_bool(body.get("lock"), field_name="lock", default=False)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _apply() -> tuple[dict[str, Any], int]:
        if should_lock:
            lock_settings()
            clear_unlocked_keys(mark_locked=True)
            runtime.reload_clients()
            snap = _build_sanitized_settings_snapshot(runtime)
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
            snap = _build_sanitized_settings_snapshot(runtime)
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
                    logger.info("Cleared AI models discovery cache after session override update.")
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
            snap = _build_sanitized_settings_snapshot(runtime)
            snap["message"] = "Session overrides updated in process memory."
            return snap, 200

        raw_updates = body.get("settings")
        if raw_updates is None and any(resolve_setting_key(k) for k in body):
            raw_updates = {k: v for k, v in body.items() if resolve_setting_key(k)}

        if not isinstance(raw_updates, dict):
            return {"ok": False, "error": "Expected 'settings', 'unlock_passphrase', or 'lock'."}, 400

        target_profile = str(body.get("profile") or "").strip() or None
        spec_by_key = {s.key: s for s in SETTING_SPECS}
        db_locked_keys: set[str] = set()
        if not is_admin and runtime.storage_error is None:
            try:
                for item in runtime.storage.get_admin_controlled_settings(
                    profile_name=target_profile, include_secrets=False
                ):
                    if item.get("locked_for_analysts"):
                        db_locked_keys.add(str(item["key"]))
            except Exception:
                pass
        existing_saved = get_profile_settings(profile=target_profile)
        to_save: dict[str, str | None] = {}
        changed_keys: list[str] = []
        for raw_key, raw_val in raw_updates.items():
            resolved_key = resolve_setting_key(str(raw_key))
            if resolved_key is None:
                return {"ok": False, "error": f"Unknown setting key: {raw_key!r}"}, 400
            if not is_admin:
                spec_obj = spec_by_key.get(resolved_key)
                if (
                    (spec_obj is not None and spec_obj.category in ADMIN_ONLY_SETTING_CATEGORIES)
                    or resolved_key in ADMIN_ONLY_SETTING_KEYS
                    or resolved_key in db_locked_keys
                ):
                    return {
                        "ok": False,
                        "error": f"Admin mode is required to modify setting {resolved_key!r}.",
                    }, 403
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

        if any(k in _DB_REBIND_KEYS for k in to_save):
            try:
                runtime.rebind_storage_from_settings()
                _rehydrate_active_user_from_session(runtime, request)
            except Exception as exc:
                return {"ok": False, "error": f"Saved settings, but DB rebind failed: {redact_web_payload(str(exc))}"}, 400

        if is_admin and runtime.storage_error is None:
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
                        spec_obj = spec_by_key.get(k)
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
                logger.warning("Auto-push of admin settings to DB failed: %s", redact_web_payload(str(exc)))

        if any(k in _AI_CACHE_INVALIDATION_KEYS for k in to_save):
            runtime.clear_ai_models_cache()
            logger.info("Cleared AI models discovery cache after AI settings save.")
        _clear_denials_for_setting_keys(runtime, changed_keys)
        if "soclens_timezone" in to_save:
            from soclens.timezone import reset_active_timezone, set_active_timezone

            tz_v = to_save.get("soclens_timezone")
            if tz_v:
                set_active_timezone(tz_v)
            else:
                reset_active_timezone()
        if "analyst_id" in to_save:
            set_session_overrides({"analyst_id": None}, vault_hydrated=False)
            id_info = runtime.get_analyst_identity()
            if getattr(getattr(runtime, "storage", None), "config", None) is not None:
                runtime.storage.config.analyst_id = id_info["analyst_id"]
            runtime.sse_bus.publish("broadcast", {"kind": "identity_updated", **id_info})
        runtime.reload_clients(
            reset_ssl_override=any(k in ("rf_verify_ssl", "rf_ca_bundle") for k in to_save)
        )
        snap = _build_sanitized_settings_snapshot(runtime, profile=target_profile)
        snap["message"] = "Settings saved."
        return snap, 200

    payload, status = await anyio.to_thread.run_sync(_apply)
    return JSONResponse(payload, status_code=status)


async def unlock_settings_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        passphrase = body.get("passphrase")
        if passphrase is None:
            passphrase = body.get("unlock_passphrase")
        try:
            unlock_settings(str(passphrase) if passphrase is not None else None)
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        try:
            runtime.rebind_storage_from_settings()
            _rehydrate_active_user_from_session(runtime, request)
        except Exception as exc:
            logger.warning("Storage rebind warning during /api/settings/unlock: %s", redact_web_payload(str(exc)))
        runtime.clear_service_denials(status_codes={401})
        runtime.reload_clients()
        return _build_sanitized_settings_snapshot(runtime), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def lock_settings_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime

    def _run() -> dict[str, Any]:
        lock_settings()
        clear_unlocked_keys(mark_locked=True)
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
        try:
            set_active_profile(profile, create=bool(create_profile or exists))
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

    def _run() -> tuple[dict[str, Any], int]:
        try:
            delete_profile(profile)
            runtime.rebind_storage_from_settings()
            runtime.reload_clients(reset_ssl_override=True)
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

    def _run() -> tuple[dict[str, Any], int]:
        try:
            clear_profile_settings(profile=profile)
            runtime.rebind_storage_from_settings()
            runtime.reload_clients(reset_ssl_override=True)
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        return _build_sanitized_settings_snapshot(runtime, is_admin=True), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def hydrate_secrets_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    try:
        force = parse_strict_bool(body.get("force"), field_name="force", default=True)
        overwrite = parse_strict_bool(
            body.get("overwrite_existing"), field_name="overwrite_existing", default=False
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        try:
            hydrated = hydrate_secrets_from_store(
                force=force,
                overwrite_existing=overwrite,
                verify_ssl=runtime._resolve_runtime_verify_ssl_override(),
            )
            runtime.rebind_storage_from_settings()
            _clear_denials_for_setting_keys(runtime, list(hydrated.keys()))
            runtime.clear_service_denials(status_codes={401})
            runtime.reload_clients()
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        return {
            "ok": True,
            "hydrated_keys": sorted(hydrated.keys()),
            "count": len(hydrated),
        }, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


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
        ai_configured = bool(llm_cfg.provider and eff_model) or runtime.llm_client is not None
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
    "rf_sandbox_api_token": ("recorded_future", "primary", "sandbox_token"),
    "splunk_token": ("splunk", "primary", "token"),
    "splunk_password": ("splunk", "primary", "password"),
    "splunk_username": ("splunk", "primary", "username"),
}


def _resolve_user_pam_slot_map(analyst_id: str) -> dict[tuple[str, str, str], str]:
    """Return ``{(service, instance_id, field_name): pam_ref}`` for the active profile."""
    from soclens.settings import parse_vault_secret_map

    out: dict[tuple[str, str, str], str] = {}
    clean_aid = str(analyst_id or "").strip()

    def _subst(ref: str) -> str:
        return ref.replace("{analyst_id}", clean_aid) if clean_aid else ref

    raw_vmap = get_effective_setting("vault_secret_map")
    if raw_vmap:
        try:
            vmap = parse_vault_secret_map(raw_vmap, strict=False)
            for k, ref in vmap.items():
                if k in _SETTING_KEY_TO_USER_SLOT:
                    out[_SETTING_KEY_TO_USER_SLOT[k]] = _subst(ref)
        except ValueError:
            pass

    raw_umap = get_effective_setting("user_secret_map")
    if raw_umap:
        try:
            parsed = json.loads(raw_umap) if isinstance(raw_umap, str) else raw_umap
        except ValueError:
            parsed = {}
        if isinstance(parsed, dict):
            for raw_slot, raw_ref in parsed.items():
                ref = _subst(str(raw_ref or "").strip())
                if not ref:
                    continue
                if raw_slot in _SETTING_KEY_TO_USER_SLOT:
                    out[_SETTING_KEY_TO_USER_SLOT[raw_slot]] = ref
                    continue
                parts = [p.strip().lower() for p in str(raw_slot).split(":") if p.strip()]
                if len(parts) == 2:
                    svc, inst = parts
                    field = "token" if svc == "splunk" else "api_token"
                    out[(svc, inst, field)] = ref
                elif len(parts) >= 3:
                    svc, inst, field = parts[0], parts[1], parts[2]
                    out[(svc, inst, field)] = ref
    return out


def _build_user_secret_store_meta(runtime: WebRuntimeState, analyst_id: str) -> dict[str, Any]:
    try:
        cfg = get_secret_store_config()
    except ConfigurationError:
        return {"enabled": False, "provider": "none", "required_fields": [], "managed_slots": {}}
    if not cfg.is_enabled:
        return {"enabled": False, "provider": "none", "required_fields": [], "managed_slots": {}}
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

    req_fields = _SECRET_STORE_AUTH_FIELDS.get((provider, auth_mode), [])
    slot_map = _resolve_user_pam_slot_map(analyst_id)
    managed_slots: dict[str, dict[str, Any]] = {}
    for (svc, inst, field), ref in slot_map.items():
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
    sess_uid, user_unlocked, _dek = get_request_user_context(request)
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

    def _unlock() -> tuple[dict[str, Any], int]:
        verified = runtime.storage.verify_and_unlock_user(analyst_id, password)
        if verified is None:
            return {"ok": False, "error": "Invalid analyst_id or user password."}, 401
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
    session = getattr(request.state, "web_session", None)
    if session is not None:
        runtime.auth_manager.set_session_user_unlocked(
            session.session_id, analyst_id="", dek=None, unlocked=False
        )
    await anyio.to_thread.run_sync(runtime.clear_active_user_session)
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
    if service not in {"sentinelone", "splunk", "recorded_future"}:
        return JSONResponse({"ok": False, "error": "Invalid service."}, status_code=400)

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
        runtime.storage.delete_user_credential(
            sess_uid, profile_name=prof_name, service=service, instance_id=instance_id
        )
        creds = runtime.storage.get_user_credentials(
            sess_uid, profile_name=prof_name, dek=dek
        )
        runtime.set_active_user_session(sess_uid, creds)
        return _build_user_profile_and_creds_payload(runtime, request)

    payload = await anyio.to_thread.run_sync(_del)
    payload["message"] = f"Cleared personal {service} ({instance_id}) credential."
    return JSONResponse(redact_web_payload(payload), headers={"Cache-Control": "no-store"})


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
        if not slot_map:
            return {
                "ok": False,
                "error": "No user_secret_map or vault_secret_map entries configured for this profile.",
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
    Route("/api/settings/health", settings_health_endpoint, methods=["GET"]),
    Route("/api/settings/unlock", unlock_settings_endpoint, methods=["POST"]),
    Route("/api/settings/lock", lock_settings_endpoint, methods=["POST"]),
    Route("/api/settings/test-db", test_db_endpoint, methods=["POST"]),
    Route("/api/settings/profiles", list_profiles_endpoint, methods=["GET"]),
    Route("/api/settings/profiles/activate", activate_profile_endpoint, methods=["POST"]),
    Route("/api/settings/profiles/delete", delete_profile_endpoint, methods=["POST"]),
    Route("/api/settings/profiles/clear", clear_profile_endpoint, methods=["POST"]),
    Route("/api/settings/hydrate-secrets", hydrate_secrets_endpoint, methods=["POST"]),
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
