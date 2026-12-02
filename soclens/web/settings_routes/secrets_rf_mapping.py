"""PAM secret catalog/mapping endpoints and Recorded Future analyst user-mapping endpoints."""

from __future__ import annotations

import contextlib
import json
import sys
from typing import Any

import anyio
from starlette.requests import Request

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
    hydrate_secrets_from_store,
)
from soclens.core_config.settings import (
    SETTING_SPECS_BY_KEY,
    clear_session_overrides,
    get_env_override_for_setting,
    get_profile_settings,
    get_setting_with_source,
    is_vault_hydrated_setting,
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
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState

from .common import (
    _DB_REBIND_KEYS,
    _clear_denials_for_setting_keys,
    _parse_json_body,
    _rehydrate_active_user_from_session,
)
from .user_profile_auth import (
    _all_secret_managed_keys,
    _build_user_profile_and_creds_payload,
    _extract_secret_store_overrides,
    _get_secret_store_provider_meta,
    _parse_user_slot_specs,
    _push_admin_settings_to_db,
    _resolve_secret_store_cfg_from_request,
    _resolve_user_pam_slot_map,
)


def _mp_resolve(attr: str, default: object) -> Any:
    mod = sys.modules.get('soclens.web.api_settings')
    if mod is not None and hasattr(mod, attr):
        return getattr(mod, attr)
    return default


def _build_secrets_status_payload(runtime: WebRuntimeState, request: Request) -> dict[str, Any]:
    """Return safe, redacted Secret Manager status + target mappings for Admin & User UIs."""
    is_admin = is_request_admin(request)
    sess_uid, user_unlocked, _dek = get_request_user_context(request)
    runtime_uid = runtime.get_active_user_analyst_id()
    analyst_id = sess_uid or runtime_uid or str(runtime.get_analyst_identity().get("analyst_id") or "").strip()

    try:
        cfg = _mp_resolve('get_secret_store_config', get_secret_store_config)(verify_ssl=runtime._resolve_runtime_verify_ssl_override())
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

        clear_keys = [k for k in to_save if not is_vault_hydrated_setting(k)]
        if clear_keys:
            clear_session_overrides(clear_keys)

        _push_admin_settings_to_db(runtime, to_save, target_profile=target_profile)

        hydrated_keys: list[str] = []
        warning = ""
        if action == "map" and hydrate_now and target_type == "admin":
            try:
                hydrated = _mp_resolve('hydrate_secrets_from_store', hydrate_secrets_from_store)(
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
            cfg = _mp_resolve('get_secret_store_config', get_secret_store_config)(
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
            from soclens.connectors.recorded_future.user_mapping import discover_rf_portal_users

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
        from soclens.connectors.recorded_future.user_mapping import auto_map_rf_users

        res = auto_map_rf_users(
            runtime,
            instance_id=instance_id,
            analyst_id=target_aid,
            respect_locked=respect_locked,
        )
        return {"ok": True, **res}

    payload = await anyio.to_thread.run_sync(_run)
    return JSONResponse(redact_web_payload(payload), headers={"Cache-Control": "no-store"})
