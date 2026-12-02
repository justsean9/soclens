"""Per-user PAM/secret-store metadata, analyst profile, and personal credential unlock endpoints."""

from __future__ import annotations

import contextlib
import json
import sys
import time
from collections.abc import Mapping
from typing import Any

import anyio
from starlette.requests import Request

from soclens.core_config import settings as _settings_mod
from soclens.core_config.config import (
    ConfigurationError,
    get_effective_setting,
    get_rf_base_url,
    get_rf_token_instances,
    get_secret_store_config,
    get_sentinelone_config,
    get_sentinelone_instances,
    get_splunk_config,
    get_splunk_instances,
)
from soclens.core_config.settings import (
    DB_SECRET_MANAGED_SETTING_KEYS,
    SECRET_MANAGED_SETTING_KEYS,
    SETTING_SPECS,
    SETTING_SPECS_BY_KEY,
    get_env_override_for_setting,
    parse_vault_secret_map,
    resolve_setting_key,
    save_profile_settings,
    serialize_vault_secret_map,
    validate_settings_values,
)
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    get_request_user_context,
    is_request_admin,
    is_sensitive_setting_key,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState

from .common import (
    _parse_json_body,
    logger,
)


def _mp_resolve(attr: str, default: object) -> Any:
    mod = sys.modules.get('soclens.web.api_settings')
    if mod is not None and hasattr(mod, attr):
        return getattr(mod, attr)
    return default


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

    return _mp_resolve('get_secret_store_config', get_secret_store_config)(**cfg_kwargs)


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
        cfg = _mp_resolve('get_secret_store_config', get_secret_store_config)(verify_ssl=verify_ssl)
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
        cfg = _mp_resolve('get_secret_store_config', get_secret_store_config)(verify_ssl=runtime._resolve_runtime_verify_ssl_override())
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
