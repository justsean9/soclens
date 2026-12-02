"""Microsoft Entra ID interactive/device-code/token Copilot authentication endpoints."""

from __future__ import annotations

import json
import shutil
import time
from typing import Any
from urllib.parse import (
    parse_qs,
    urlsplit,
)

import anyio
from starlette.requests import Request

from soclens.copilot_runtime import (
    MICROSOFT_REQUIRED_SCOPES_BY_PROVIDER,
    CopilotTokenResolver,
    clear_microsoft_auth_cache,
    default_oauth_scope_for_resource,
    default_resource_for_provider,
    get_microsoft_auth_manager,
)
from soclens.core_config.config import (
    COPILOT_LLM_PROVIDERS,
    ConfigurationError,
    _normalize_llm_provider,
    get_local_llm_config,
)
from soclens.core_config.settings import MS_COPILOT_AUTH_MODES
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    is_request_admin,
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState

from .common import _parse_json_body


def _resolve_ms_auth_context(
    request: Request,
    runtime: WebRuntimeState,
    body: dict[str, Any] | None = None,
    *,
    provider_param: str | None = None,
    account_param: str | None = None,
) -> tuple[dict[str, Any] | None, tuple[dict[str, Any], int] | None]:
    raw_body = body or {}
    raw_prov = str(provider_param or raw_body.get("provider") or "").strip()
    if raw_prov:
        try:
            target_prov = _normalize_llm_provider(raw_prov)
        except ConfigurationError as exc:
            return None, ({"ok": False, "error": str(exc)}, 400)
        if target_prov not in COPILOT_LLM_PROVIDERS:
            return None, (
                {
                    "ok": False,
                    "error": f"Provider '{target_prov}' is not a Microsoft Copilot provider.",
                },
                400,
            )
    else:
        try:
            cur_prov = get_local_llm_config().provider
        except ConfigurationError:
            cur_prov = "copilot_studio"
        target_prov = cur_prov if cur_prov in COPILOT_LLM_PROVIDERS else "copilot_studio"

    override_map = {
        "auth_mode": raw_body.get("auth_mode") or raw_body.get("ms_copilot_auth_mode"),
        "tenant_id": raw_body.get("tenant_id") or raw_body.get("ms_copilot_tenant_id"),
        "client_id": raw_body.get("client_id") or raw_body.get("ms_copilot_client_id"),
        "client_secret": raw_body.get("client_secret") or raw_body.get("ms_copilot_client_secret"),
        "client_cert_path": (
            raw_body.get("client_cert_path") or raw_body.get("ms_copilot_client_cert_path")
        ),
        "oauth_scope": raw_body.get("oauth_scope") or raw_body.get("ms_copilot_oauth_scope"),
        "authority_host": raw_body.get("authority_host") or raw_body.get("ms_copilot_authority_host"),
        "resource": raw_body.get("resource"),
    }
    if str(override_map.get("client_secret") or "").strip() == "********":
        override_map["client_secret"] = None

    has_override = any(v is not None and str(v).strip() != "" for v in override_map.values())
    if has_override and not is_request_admin(request):
        return None, (
            {
                "ok": False,
                "error": "Admin mode is required to override Microsoft Entra ID connection settings.",
            },
            403,
        )

    eff_auth_mode_override = (
        str(override_map["auth_mode"]).strip().lower()
        if override_map["auth_mode"] is not None and str(override_map["auth_mode"]).strip()
        else None
    )
    if eff_auth_mode_override is not None and eff_auth_mode_override not in MS_COPILOT_AUTH_MODES:
        return None, (
            {
                "ok": False,
                "error": f"Unsupported ms_auth_mode '{eff_auth_mode_override}'. Choose from: {', '.join(MS_COPILOT_AUTH_MODES)}",
            },
            400,
        )

    req_account = (
        str(
            account_param
            or raw_body.get("account")
            or raw_body.get("ms_copilot_account")
            or ""
        ).strip()[:256]
        or None
    )

    runtime_verify = runtime._resolve_runtime_verify_ssl_override()
    try:
        cfg = get_local_llm_config(
            provider=target_prov,
            verify_ssl=runtime_verify,
            ms_auth_mode=eff_auth_mode_override,
            ms_tenant_id=(str(override_map["tenant_id"]).strip() if override_map["tenant_id"] else None),
            ms_client_id=(str(override_map["client_id"]).strip() if override_map["client_id"] else None),
            ms_client_secret=(
                str(override_map["client_secret"]).strip() if override_map["client_secret"] else None
            ),
            ms_client_cert_path=(
                str(override_map["client_cert_path"]).strip()
                if override_map["client_cert_path"]
                else None
            ),
            ms_oauth_scope=(
                str(override_map["oauth_scope"]).strip() if override_map["oauth_scope"] else None
            ),
            ms_authority_host=(
                str(override_map["authority_host"]).strip() if override_map["authority_host"] else None
            ),
            ms_account=req_account,
        )
    except ConfigurationError as exc:
        return None, ({"ok": False, "error": str(redact_web_payload(str(exc)))}, 400)

    if override_map["resource"] and str(override_map["resource"]).strip():
        resource = str(override_map["resource"]).strip().rstrip("/")
    else:
        resource = default_resource_for_provider(target_prov, cfg)

    eff_mode = (cfg.ms_auth_mode or "token").strip().lower()
    eff_scope = (
        (cfg.ms_oauth_scope or "").strip()
        or default_oauth_scope_for_resource(resource, auth_mode=eff_mode, provider=target_prov)
    )
    return {
        "provider": target_prov,
        "cfg": cfg,
        "resource": resource,
        "auth_mode": eff_mode,
        "scope": eff_scope,
    }, None


def _ms_auth_status_payload(ctx: dict[str, Any]) -> dict[str, Any]:
    cfg = ctx["cfg"]
    mgr = get_microsoft_auth_manager()
    st = mgr.get_status(
        authority_host=cfg.ms_authority_host,
        tenant_id=cfg.ms_tenant_id,
        client_id=cfg.ms_client_id,
        client_secret=cfg.ms_client_secret,
        client_cert_path=cfg.ms_client_cert_path,
        resource=ctx["resource"],
        scope=ctx["scope"],
        auth_mode=ctx["auth_mode"],
        account=cfg.ms_account,
        provider=ctx["provider"],
    )
    has_bearer = bool((cfg.ms_bearer_token or cfg.api_key or "").strip())
    has_secret = bool((cfg.ms_client_secret or "").strip())
    has_cert = bool((cfg.ms_client_cert_path or "").strip())
    az_available = bool(shutil.which("az"))
    pac_available = bool(shutil.which("pac"))
    mode = ctx["auth_mode"]
    cli_ready = (mode == "az_cli" and az_available) or (mode == "pac_cli" and pac_available)
    signed_in = bool(st.get("signed_in")) or (mode == "token" and has_bearer)
    req_scopes = list(MICROSOFT_REQUIRED_SCOPES_BY_PROVIDER.get(ctx["provider"], ()))
    entra_setup = {
        "provider": ctx["provider"],
        "redirect_uri": "http://localhost",
        "platform_type": "Mobile and desktop applications (Public client/native)",
        "windows_hello_broker": False,
        "required_scopes": req_scopes,
        "resource": ctx["resource"],
    }
    payload = {
        "ok": True,
        "provider": ctx["provider"],
        "auth_mode": st.get("auth_mode") or mode,
        "auth_library": st.get("auth_library") or "msal",
        "msal_version": st.get("msal_version"),
        "persistent_cache": bool(st.get("persistent_cache", True)),
        "allow_broker": False,
        "resource": ctx["resource"],
        "scope": st.get("scope") or ctx["scope"],
        "authority_host": cfg.ms_authority_host,
        "tenant_id": cfg.ms_tenant_id or "",
        "client_id": cfg.ms_client_id or "",
        "has_client_secret": has_secret,
        "has_client_cert": has_cert,
        "has_bearer_token": has_bearer,
        "account": cfg.ms_account or st.get("upn") or "",
        "accounts": st.get("accounts") or [],
        "required_scopes": req_scopes,
        "entra_setup": entra_setup,
        "signed_in": signed_in,
        "upn": st.get("upn"),
        "display_name": st.get("display_name"),
        "expires_at": st.get("expires_at"),
        "expires_in_seconds": st.get("expires_in_seconds", 0),
        "has_refresh_token": bool(st.get("has_refresh_token")),
        "pending_interactive": st.get("pending_interactive"),
        "cli_tools": {"az": az_available, "pac": pac_available},
        "cli_ready": cli_ready,
    }
    redacted = redact_web_payload(payload)
    return dict(redacted) if isinstance(redacted, dict) else payload


async def ai_microsoft_auth_status_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    prov_qp = request.query_params.get("provider")
    acct_qp = request.query_params.get("account")

    def _run() -> tuple[dict[str, Any], int]:
        ctx, err = _resolve_ms_auth_context(
            request,
            runtime,
            provider_param=prov_qp,
            account_param=acct_qp,
        )
        if err is not None or ctx is None:
            return err or ({"ok": False, "error": "Invalid auth context."}, 400)
        return _ms_auth_status_payload(ctx), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def ai_microsoft_auth_interactive_start_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        ctx, err = _resolve_ms_auth_context(request, runtime, body)
        if err is not None or ctx is None:
            return err or ({"ok": False, "error": "Invalid auth context."}, 400)
        cfg = ctx["cfg"]
        mgr = get_microsoft_auth_manager()
        try:
            started = mgr.start_interactive_pkce_flow(
                authority_host=cfg.ms_authority_host,
                tenant_id=cfg.ms_tenant_id,
                client_id=cfg.ms_client_id,
                client_secret=cfg.ms_client_secret,
                client_cert_path=cfg.ms_client_cert_path,
                resource=ctx["resource"],
                scope=ctx["scope"],
                account_hint=cfg.ms_account,
                provider=ctx["provider"],
                verify_ssl=cfg.verify_ssl,
                timeout=max(10.0, float(cfg.timeout)),
                open_browser=False,
                wait=False,
            )
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        out = {
            "ok": True,
            "provider": ctx["provider"],
            "auth_library": "msal",
            "flow_id": started.get("flow_id"),
            "status": started.get("status") or "pending",
            "auth_url": started.get("auth_url"),
            "redirect_uri": started.get("redirect_uri"),
            "expires_in": started.get("expires_in", 300),
            "resource": ctx["resource"],
            "scope": ctx["scope"],
        }
        red = redact_web_payload(out)
        return (dict(red) if isinstance(red, dict) else out), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def ai_microsoft_auth_interactive_poll_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    flow_id = str(request.query_params.get("flow_id") or "").strip()
    if not flow_id:
        return JSONResponse({"ok": False, "error": "flow_id query parameter is required."}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        mgr = get_microsoft_auth_manager()
        polled = mgr.poll_interactive_pkce_flow(flow_id)
        if polled.get("status") == "authenticated":
            runtime.clear_ai_models_cache()
        out = {
            "ok": polled.get("status") not in ("error", "expired", "not_found"),
            **polled,
        }
        red = redact_web_payload(out)
        return (dict(red) if isinstance(red, dict) else out), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def ai_microsoft_auth_interactive_complete_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    flow_id = str(body.get("flow_id") or "").strip()
    raw_code = str(body.get("code") or "").strip()
    redirect_url = str(body.get("redirect_url") or "").strip()
    raw_auth_resp = body.get("auth_response")
    auth_response_map: dict[str, str] | None = (
        {str(k): str(v) for k, v in raw_auth_resp.items() if k is not None and v is not None}
        if isinstance(raw_auth_resp, dict)
        else None
    )
    if not flow_id:
        return JSONResponse({"ok": False, "error": "flow_id is required."}, status_code=400)
    if redirect_url and auth_response_map is None:
        parsed_cb = urlsplit(redirect_url)
        qs_cb = parse_qs(parsed_cb.query)
        extracted = {k: str(vals[0]) for k, vals in qs_cb.items() if vals}
        if extracted:
            auth_response_map = extracted
        if not raw_code:
            raw_code = str(extracted.get("code") or "").strip()
    if not raw_code and not (auth_response_map and ("code" in auth_response_map or "error" in auth_response_map)):
        return JSONResponse(
            {"ok": False, "error": "Provide authorization 'code' or full callback 'redirect_url'."},
            status_code=400,
        )

    def _run() -> tuple[dict[str, Any], int]:
        ctx, err = _resolve_ms_auth_context(request, runtime, body)
        if err is not None:
            return err
        cfg = ctx["cfg"] if ctx is not None else get_local_llm_config()
        mgr = get_microsoft_auth_manager()
        try:
            entry = mgr.complete_interactive_pkce_code(
                flow_id=flow_id,
                code=raw_code or None,
                auth_response=auth_response_map,
                verify_ssl=cfg.verify_ssl,
                timeout=max(10.0, float(cfg.timeout)),
            )
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        runtime.clear_ai_models_cache()
        expires_at = entry.get("expires_at")
        expires_in = entry.get("expires_in_seconds")
        if expires_in is None:
            expires_in = max(0, int(expires_at - time.time())) if isinstance(expires_at, (int, float)) else 0
        out = {
            "ok": True,
            "status": "authenticated",
            "auth_library": "msal",
            "signed_in": True,
            "upn": entry.get("upn"),
            "display_name": entry.get("display_name"),
            "tenant_id": entry.get("tenant_id"),
            "expires_at": expires_at,
            "expires_in_seconds": int(expires_in),
            "resource": entry.get("resource"),
            "scope": entry.get("scope"),
            "accounts": entry.get("accounts") or [],
        }
        red = redact_web_payload(out)
        return (dict(red) if isinstance(red, dict) else out), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def ai_microsoft_auth_device_code_start_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        ctx, err = _resolve_ms_auth_context(request, runtime, body)
        if err is not None or ctx is None:
            return err or ({"ok": False, "error": "Invalid auth context."}, 400)
        cfg = ctx["cfg"]
        mgr = get_microsoft_auth_manager()
        try:
            flow = mgr.start_device_code_flow(
                authority_host=cfg.ms_authority_host,
                tenant_id=cfg.ms_tenant_id,
                client_id=cfg.ms_client_id,
                client_secret=cfg.ms_client_secret,
                client_cert_path=cfg.ms_client_cert_path,
                resource=ctx["resource"],
                scope=ctx["scope"],
                provider=ctx["provider"],
                verify_ssl=cfg.verify_ssl,
                timeout=max(10.0, float(cfg.timeout)),
            )
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        out = {
            "ok": True,
            "provider": ctx["provider"],
            "auth_library": "msal",
            "flow_id": flow.get("flow_id"),
            "user_code": flow.get("user_code"),
            "verification_uri": flow.get("verification_uri"),
            "verification_uri_complete": flow.get("verification_uri_complete"),
            "interval": flow.get("interval", 5),
            "expires_in": flow.get("expires_in", 900),
            "message": flow.get("message", ""),
            "resource": ctx["resource"],
            "scope": ctx["scope"],
        }
        red = redact_web_payload(out)
        return (dict(red) if isinstance(red, dict) else out), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def ai_microsoft_auth_device_code_poll_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    flow_id = str(body.get("flow_id") or "").strip()
    if not flow_id:
        return JSONResponse({"ok": False, "error": "flow_id is required."}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        mgr = get_microsoft_auth_manager()
        try:
            polled = mgr.poll_device_code_flow(flow_id)
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        pstatus = str(polled.get("status") or "")
        if pstatus == "authenticated":
            runtime.clear_ai_models_cache()
        out = {
            "ok": pstatus not in ("error", "expired", "not_found"),
            **polled,
        }
        red = redact_web_payload(out)
        return (dict(red) if isinstance(red, dict) else out), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def ai_microsoft_auth_acquire_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        ctx, err = _resolve_ms_auth_context(request, runtime, body)
        if err is not None or ctx is None:
            return err or ({"ok": False, "error": "Invalid auth context."}, 400)
        cfg = ctx["cfg"]
        resolver = CopilotTokenResolver.from_config(
            cfg,
            resource=ctx["resource"],
            bearer_token=cfg.ms_bearer_token or cfg.api_key,
            provider=ctx["provider"],
        )
        try:
            resolver.get_token(
                force_refresh=bool(parse_strict_bool(body.get("force_refresh")))
                if body.get("force_refresh") is not None
                else False,
                error_cls=RuntimeError,
            )
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
        runtime.clear_ai_models_cache()
        status_payload = _ms_auth_status_payload(ctx)
        status_payload["signed_in"] = True
        status_payload["status"] = "authenticated"
        return status_payload, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def ai_microsoft_auth_logout_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    target_account = str(request.query_params.get("account") or "").strip()
    try:
        raw_body = await request.body()
        if raw_body and raw_body.strip():
            parsed = json.loads(raw_body.decode("utf-8"))
            if isinstance(parsed, dict):
                target_account = str(
                    parsed.get("account") or parsed.get("username") or target_account
                ).strip()
    except (ValueError, UnicodeDecodeError):
        pass

    def _run() -> tuple[dict[str, Any], int]:
        mgr = get_microsoft_auth_manager()
        if target_account:
            cleared = mgr.remove_account(target_account)
        else:
            cleared = clear_microsoft_auth_cache()
        clear_cp = getattr(runtime, "clear_copilot_conversations", None)
        if callable(clear_cp):
            clear_cp()
        runtime.clear_ai_models_cache()
        accounts = mgr.list_accounts()
        return {
            "ok": True,
            "cleared": cleared,
            "signed_in": bool(accounts) if target_account else False,
            "accounts": accounts,
        }, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})
