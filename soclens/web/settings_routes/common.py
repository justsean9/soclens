"""Shared settings category constants, multi-instance secret sanitizers, and snapshot builders."""

from __future__ import annotations

import json
import logging
import sys
from typing import Any

from starlette.requests import Request

from soclens.core_config.config import (
    ConfigurationError,
    _normalize_llm_provider,
    normalize_llm_model_name,
)
from soclens.core_config.settings import (
    SETTING_CATEGORIES,
    SETTING_SPECS,
    describe_all_settings,
    get_active_profile_name,
    get_profile_settings,
    get_setting_with_source,
    get_settings_storage_info,
    inspect_settings_encryption,
    is_settings_locked,
    list_profiles,
)
from soclens.web.security import (
    get_request_user_context,
    redact_web_payload,
    sanitize_settings_items_for_web,
)
from soclens.web.state import WebRuntimeState


def _mp_resolve(attr: str, default: object) -> Any:
    mod = sys.modules.get('soclens.web.api_settings')
    if mod is not None and hasattr(mod, attr):
        return getattr(mod, attr)
    return default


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
    locked = _mp_resolve('is_settings_locked', is_settings_locked)()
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
