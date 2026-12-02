"""Vault secret hydration, connector test-all diagnostics, and settings health probe endpoints."""

from __future__ import annotations

import sys
import time
from typing import Any

import anyio
from starlette.requests import Request

from soclens.connectors.osint import OSINTClient
from soclens.connectors.sentinelone import SentinelOneClient
from soclens.connectors.splunk import SplunkValidator
from soclens.connectors.splunk_es import SPLUNK_ES_APP
from soclens.core_config.config import (
    COPILOT_LLM_PROVIDERS,
    DEFAULT_GEMINI_MODEL,
    ConfigurationError,
    get_local_llm_config,
    get_osint_config,
    get_rf_token_instances,
    get_sentinelone_config,
    get_sentinelone_instances,
    get_splunk_config,
    get_splunk_instances,
    hydrate_secrets_from_store,
    normalize_llm_model_name,
)
from soclens.core_config.settings import (
    save_profile_settings,
    set_session_overrides,
    validate_settings_values,
)
from soclens.llm_runtime import LocalLLMClient
from soclens.storage_repos import test_db_connection
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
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
    logger,
)
from .user_profile_auth import (
    _diagnose_empty_hydration,
    _extract_secret_store_overrides,
    _push_admin_settings_to_db,
)


def _mp_resolve(attr: str, default: object) -> Any:
    mod = sys.modules.get('soclens.web.api_settings')
    if mod is not None and hasattr(mod, attr):
        return getattr(mod, attr)
    return default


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
            hydrated = _mp_resolve('hydrate_secrets_from_store', hydrate_secrets_from_store)(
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
                ok_sp = _mp_resolve('SplunkValidator', SplunkValidator)(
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
            llm = _mp_resolve('LocalLLMClient', LocalLLMClient)(llm_cfg)
            results["ai"] = dict(redact_web_payload(llm.check_connection()))
        except (ConfigurationError, Exception) as exc:
            results["ai"] = {"ok": False, "error": str(redact_web_payload(str(exc)))}

        try:
            results["database"] = dict(redact_web_payload(_mp_resolve('test_db_connection', test_db_connection)(runtime.storage.config)))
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
                            _mp_resolve('SplunkValidator', SplunkValidator)(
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
                db_res = _mp_resolve('test_db_connection', test_db_connection)(runtime.storage.config)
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
