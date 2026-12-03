"""Microsoft Entra ID / MSAL token cache, interactive/device-code flows, and CLI token resolvers."""

from __future__ import annotations

import hashlib
import html as html_lib
import json
import os
import secrets
import subprocess
import tempfile
import threading
import time
import warnings
import webbrowser
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import msal  # type: ignore[import-untyped]
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from soclens.core_config.config import (
    DEFAULT_MS_AUTHORITY_HOST,
    ConfiguredSession,
    LocalLLMConfig,
    get_clean_subprocess_env,
)
from soclens.core_config.crypto import (
    SettingsLockedError,
    decrypt_settings_envelope,
    encrypt_settings_payload,
)
from soclens.core_config.settings import get_settings_path

from .common import (
    _JWT_EXTRACT_RE,
    _USER_AGENT,
    MICROSOFT_AUTH_REQUIRED_TAG,
    _inspect_jwt_claims,
    _normalize_msal_scopes,
    _resolve_copilot_attr,
    _short_graph_scopes,
    default_scope_for_resource,
    inspect_jwt_expiry,
    logger,
)


class _MsalHttpResponse:
    """Minimal response wrapper satisfying MSAL's ``HttpClient`` protocol."""

    def __init__(self, status_code: int, text: str, headers: dict[str, str]) -> None:
        self.status_code = status_code
        self.text = text
        self.headers = headers

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"Microsoft Entra HTTP {self.status_code}: {self.text[:300]}")


class _MsalHttpClient:
    """Bridges MSAL HTTP calls onto SOCLens's ``requests.Session`` / ``ConfiguredSession``."""

    def __init__(
        self,
        *,
        session: requests.Session | None = None,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
    ) -> None:
        self._session = session
        self._verify_ssl = verify_ssl
        self._timeout = max(5.0, float(timeout))

    def _send(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        data: Any = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> _MsalHttpResponse:
        eff_timeout = float(timeout) if isinstance(timeout, (int, float)) else self._timeout
        req_headers = {"User-Agent": _USER_AGENT, **dict(headers or {})}
        if self._session is not None:
            resp = self._session.request(
                method=method,
                url=url,
                params=params,
                data=data,
                headers=req_headers,
                verify=self._verify_ssl,
                timeout=eff_timeout,
            )
            try:
                return _MsalHttpResponse(int(resp.status_code), resp.text or "", dict(resp.headers))
            finally:
                resp.close()

        with _resolve_copilot_attr("ConfiguredSession", ConfiguredSession)() as owned:
            resp = owned.request(
                method=method,
                url=url,
                params=params,
                data=data,
                headers=req_headers,
                verify=self._verify_ssl,
                timeout=eff_timeout,
            )
            try:
                return _MsalHttpResponse(int(resp.status_code), resp.text or "", dict(resp.headers))
            finally:
                resp.close()

    def get(
        self,
        url: str,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        **kwargs: Any,
    ) -> _MsalHttpResponse:
        return self._send(
            "GET",
            url,
            params=params,
            headers=headers,
            timeout=kwargs.get("timeout"),
        )

    def post(
        self,
        url: str,
        params: Mapping[str, Any] | None = None,
        data: Any = None,
        headers: Mapping[str, str] | None = None,
        **kwargs: Any,
    ) -> _MsalHttpResponse:
        return self._send(
            "POST",
            url,
            params=params,
            data=data,
            headers=headers,
            timeout=kwargs.get("timeout"),
        )


def _load_client_cert_credential(
    cert_path: str,
    *,
    cert_password: str | None = None,
) -> dict[str, Any]:
    """Load an X.509 PEM certificate + (optionally encrypted) PKCS#8 private key for MSAL."""
    resolved = Path(cert_path).expanduser()
    if not resolved.is_file():
        raise RuntimeError(f"Entra client certificate file not found: {resolved}")
    raw_bytes = resolved.read_bytes()
    if len(raw_bytes) > 262_144:
        raise RuntimeError(f"Entra client certificate file exceeds 256 KB limit: {resolved}")
    eff_password = cert_password
    if eff_password is None:
        eff_password = (
            os.environ.get("SOCLENS_MS_COPILOT_CLIENT_CERT_PASSWORD")
            or os.environ.get("AZURE_CLIENT_CERTIFICATE_PASSWORD")
            or None
        )
    pw_bytes = eff_password.encode("utf-8") if eff_password else None
    try:
        cert = x509.load_pem_x509_certificate(raw_bytes)
        priv_key = serialization.load_pem_private_key(raw_bytes, password=pw_bytes)
    except Exception as exc:
        raise RuntimeError(
            f"Invalid or locked PEM certificate/private key at {resolved}: {exc}"
        ) from exc
    key_size = getattr(priv_key, "key_size", None)
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa_mod

    if isinstance(priv_key, _rsa_mod.RSAPrivateKey) and isinstance(key_size, int) and key_size < 2048:
        raise RuntimeError(
            f"Entra client RSA private key at {resolved} is {key_size} bits; minimum 2048 bits required."
        )
    unencrypted_key_pem = priv_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    sha256_hex = cert.fingerprint(hashes.SHA256()).hex().upper()
    return {
        "private_key": unencrypted_key_pem,
        "thumbprint": sha256_hex,
        "public_certificate": cert_pem,
    }


def _secret_fingerprint(secret: str | None) -> str:
    cleaned = (secret or "").strip()
    if not cleaned:
        return ""
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:16]


@dataclass
class _PendingDeviceCodeFlow:
    flow_id: str
    authority_url: str
    tenant_id: str
    client_id: str
    client_secret: str | None
    client_cert_path: str | None
    resource: str
    scopes: tuple[str, ...]
    user_scope: str
    msal_flow: dict[str, Any]
    verify_ssl: bool | str = True
    timeout: float = 30.0
    expires_at: float = 0.0


@dataclass
class _PendingInteractiveFlow:
    flow_id: str
    authority_url: str
    tenant_id: str
    client_id: str
    client_secret: str | None
    client_cert_path: str | None
    resource: str
    scopes: tuple[str, ...]
    user_scope: str
    msal_flow: dict[str, Any]
    redirect_uri: str
    expires_at: float
    verify_ssl: bool | str = True
    timeout: float = 30.0
    status: str = "pending"
    error: str | None = None
    upn: str | None = None
    display_name: str | None = None
    done_event: threading.Event | None = None
    server: HTTPServer | None = None


class MicrosoftAuthManager:
    """Thread-safe Microsoft Entra ID OAuth 2.0 manager powered by MSAL Python.

    Uses ``msal.PublicClientApplication`` and ``msal.ConfidentialClientApplication``
    (explicitly disabling Windows Hello / WAM OS brokers via ``allow_broker=False``)
    with AES-256-GCM encrypted ``SerializableTokenCache`` persistence via
    ``soclens.core_config.crypto``.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._token_cache: msal.SerializableTokenCache = msal.SerializableTokenCache()
        self._loaded_settings_path: Path | None = None
        self._app_cache: dict[tuple[Any, ...], msal.ClientApplication] = {}
        self._client_credential_tokens_meta: dict[tuple[str, ...], dict[str, Any]] = {}
        self._device_flows: dict[str, _PendingDeviceCodeFlow] = {}
        self._interactive_flows: dict[str, _PendingInteractiveFlow] = {}

    @staticmethod
    def build_cache_key(
        *,
        authority_host: str,
        tenant_id: str,
        client_id: str,
        client_secret: str | None,
        resource: str,
        scope: str,
        auth_mode: str,
        user_scope: str = "",
        client_cert_path: str | None = None,
    ) -> tuple[str, ...]:
        eff_tenant = (tenant_id or "organizations").strip().lower() or "organizations"
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/").lower()
        cred_tag = _secret_fingerprint(client_secret) or _secret_fingerprint(client_cert_path)
        return (
            eff_host,
            eff_tenant,
            (client_id or "").strip(),
            cred_tag,
            (resource or "").strip().rstrip("/").lower(),
            (scope or "").strip(),
            (auth_mode or "").strip().lower(),
            (user_scope or "").strip().lower(),
        )

    @staticmethod
    def _msal_error_message(payload: Mapping[str, Any], *, action: str) -> str:
        err_code = str(payload.get("error") or "").strip()
        desc = str(payload.get("error_description") or payload.get("message") or "").strip()
        first_line = desc.splitlines()[0] if desc else ""
        if err_code and first_line:
            return f"Microsoft Entra ID {action} failed ({err_code}): {first_line[:350]}"
        if first_line:
            return f"Microsoft Entra ID {action} failed: {first_line[:350]}"
        if err_code:
            return f"Microsoft Entra ID {action} failed ({err_code})."
        return f"Microsoft Entra ID {action} failed."

    @staticmethod
    def _cache_paths() -> tuple[Path, Path]:
        settings_file = get_settings_path()
        cache_file = settings_file.parent / "msal_token_cache.enc"
        return settings_file, cache_file

    def _ensure_cache_loaded_locked(self) -> None:
        settings_file, cache_file = self._cache_paths()
        if self._loaded_settings_path != settings_file:
            self._token_cache = msal.SerializableTokenCache()
            self._app_cache.clear()
            self._client_credential_tokens_meta.clear()
            self._loaded_settings_path = settings_file
            if cache_file.is_file():
                try:
                    raw_env = json.loads(cache_file.read_text(encoding="utf-8"))
                    dec = decrypt_settings_envelope(
                        raw_env,
                        settings_path=settings_file,
                        allow_env_passphrase=True,
                    )
                    serialized = dec.get("msal_cache") if isinstance(dec, Mapping) else None
                    if isinstance(serialized, str) and serialized.strip():
                        self._token_cache.deserialize(serialized)
                except SettingsLockedError:
                    pass
                except Exception as exc:
                    logger.debug("Skipping unreadable encrypted MSAL token cache %s: %s", cache_file, exc)

    def _persist_cache_locked(self) -> None:
        if not self._token_cache.has_state_changed:
            return
        settings_file, cache_file = self._cache_paths()
        try:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            serialized = self._token_cache.serialize()
            envelope = encrypt_settings_payload(
                {"msal_cache": serialized},
                settings_path=settings_file,
            )
            payload_txt = json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            fd, tmp_name = tempfile.mkstemp(prefix=".msal_cache_", dir=str(cache_file.parent))
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(payload_txt)
                os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, cache_file)
            finally:
                if tmp_path.exists():
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass
        except SettingsLockedError:
            pass
        except Exception as exc:
            logger.debug("Unable to persist encrypted MSAL token cache %s: %s", cache_file, exc)

    def _build_msal_app_locked(
        self,
        *,
        authority_host: str,
        tenant_id: str,
        client_id: str,
        client_secret: str | None = None,
        client_cert_path: str | None = None,
        client_cert_password: str | None = None,
        require_confidential: bool = False,
        allow_confidential: bool = True,
        session: requests.Session | None = None,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
    ) -> msal.ClientApplication:
        self._ensure_cache_loaded_locked()
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/")
        eff_tenant = (tenant_id or "organizations").strip() or "organizations"
        authority_url = f"{eff_host}/{eff_tenant}"
        eff_secret = (client_secret or "").strip() or None
        eff_cert = (client_cert_path or "").strip() or None

        credential: Any = None
        if allow_confidential and (eff_cert or eff_secret):
            credential = (
                _load_client_cert_credential(eff_cert, cert_password=client_cert_password)
                if eff_cert
                else eff_secret
            )

        if require_confidential and credential is None:
            raise RuntimeError(
                "MS Entra ID Client Secret or PEM Client Certificate is required for "
                "'entra_client_credentials'."
            )

        use_confidential = credential is not None
        cred_fp = _secret_fingerprint(eff_cert or eff_secret) if use_confidential else ""
        cache_key = (
            use_confidential,
            authority_url.lower(),
            client_id.strip(),
            cred_fp,
            str(verify_ssl),
        )
        if session is None and cache_key in self._app_cache:
            return self._app_cache[cache_key]

        http_client = _MsalHttpClient(
            session=session,
            verify_ssl=verify_ssl,
            timeout=timeout,
        )
        common_kw: dict[str, Any] = {
            "client_id": client_id.strip(),
            "authority": authority_url,
            "validate_authority": False,
            "instance_discovery": False,
            "allow_broker": False,
            "token_cache": self._token_cache,
            "http_client": http_client,
        }
        app: msal.ClientApplication
        if use_confidential:
            app = msal.ConfidentialClientApplication(client_credential=credential, **common_kw)
        else:
            app = msal.PublicClientApplication(**common_kw)
        if session is None:
            self._app_cache[cache_key] = app
        return app

    @staticmethod
    def _extract_account_identity(result: Mapping[str, Any]) -> tuple[str | None, str | None, str | None]:
        claims = result.get("id_token_claims")
        if not isinstance(claims, Mapping):
            tok = str(result.get("access_token") or "")
            claims = _inspect_jwt_claims(tok) if tok else {}
        upn = claims.get("upn") or claims.get("preferred_username") or claims.get("unique_name")
        name = claims.get("name")
        tid = claims.get("tid")
        return (
            str(upn).strip() if upn else None,
            str(name).strip() if name else None,
            str(tid).strip() if tid else None,
        )

    def _select_account_locked(
        self,
        app: msal.ClientApplication,
        *,
        preferred_account: str | None = None,
        authority_host: str = DEFAULT_MS_AUTHORITY_HOST,
        tenant_id: str = "",
    ) -> dict[str, Any] | None:
        accounts = app.get_accounts()
        if not accounts:
            return None
        if preferred_account and preferred_account.strip():
            needle = preferred_account.strip().lower()
            for acc in accounts:
                if str(acc.get("username") or "").strip().lower() == needle:
                    return dict(acc)
            for acc in accounts:
                if needle in str(acc.get("username") or "").strip().lower():
                    return dict(acc)
        eff_host = (urlsplit(authority_host or DEFAULT_MS_AUTHORITY_HOST).hostname or "").lower()
        eff_tid = (tenant_id or "").strip().lower()
        for acc in accounts:
            env = str(acc.get("environment") or "").lower()
            realm = str(acc.get("realm") or "").lower()
            if eff_host and env and eff_host != env:
                continue
            if eff_tid and eff_tid not in ("organizations", "common", "consumers") and realm and realm != eff_tid:
                continue
            return dict(acc)
        return dict(accounts[-1])

    def _resolve_msal_scopes(
        self,
        *,
        resource: str,
        scope: str,
        auth_mode: str,
        provider: str | None = None,
    ) -> list[str]:
        raw_scope = (scope or "").strip() or default_scope_for_resource(
            resource, auth_mode=auth_mode, provider=provider
        )
        scopes_out = _normalize_msal_scopes(raw_scope) or _normalize_msal_scopes(
            default_scope_for_resource(resource, auth_mode=auth_mode, provider=provider)
        )
        if (
            auth_mode != "entra_client_credentials"
            and resource.strip().rstrip("/").lower() == "https://graph.microsoft.com"
        ):
            return _short_graph_scopes(scopes_out, resource)
        return scopes_out

    def get_token(
        self,
        *,
        auth_mode: str,
        authority_host: str,
        tenant_id: str,
        client_id: str,
        client_secret: str | None,
        resource: str,
        scope: str,
        user_scope: str = "",
        client_cert_path: str | None = None,
        account: str | None = None,
        provider: str | None = None,
        force_refresh: bool = False,
        session: requests.Session | None = None,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
        error_cls: Callable[[str], Exception] = RuntimeError,
    ) -> str:
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/")
        eff_tenant = (tenant_id or "organizations").strip() or "organizations"
        eff_client = (client_id or "").strip()
        if not eff_client:
            raise error_cls(
                f"Microsoft Auth Mode '{auth_mode}' requires MS Entra ID App (Client) ID "
                "(SOCLENS_MS_COPILOT_CLIENT_ID). Configure Client ID & Tenant ID in Settings -> AI & LLM."
            )
        if auth_mode == "entra_client_credentials" and not (
            (client_secret or "").strip() or (client_cert_path or "").strip()
        ):
            raise error_cls(
                "MS Entra ID Client Secret (SOCLENS_MS_COPILOT_CLIENT_SECRET) or Client Cert PEM Path "
                "(SOCLENS_MS_COPILOT_CLIENT_CERT_PATH) is required for 'entra_client_credentials'. "
                "Use 'entra_interactive' or 'entra_device_code' for user sign-in without credentials."
            )

        msal_scopes = self._resolve_msal_scopes(
            resource=resource,
            scope=scope,
            auth_mode=auth_mode,
            provider=provider,
        )

        with self._lock:
            try:
                if auth_mode == "entra_client_credentials":
                    app = self._build_msal_app_locked(
                        authority_host=eff_host,
                        tenant_id=eff_tenant,
                        client_id=eff_client,
                        client_secret=client_secret,
                        client_cert_path=client_cert_path,
                        require_confidential=True,
                        allow_confidential=True,
                        session=session,
                        verify_ssl=verify_ssl,
                        timeout=timeout,
                    )
                    res = app.acquire_token_for_client(scopes=msal_scopes)
                    if not isinstance(res, dict) or "access_token" not in res:
                        msg = self._msal_error_message(
                            res if isinstance(res, Mapping) else {},
                            action="client_credentials",
                        )
                        raise error_cls(msg)
                    tok = str(res["access_token"])
                    self._persist_cache_locked()
                    key = self.build_cache_key(
                        authority_host=eff_host,
                        tenant_id=eff_tenant,
                        client_id=eff_client,
                        client_secret=client_secret,
                        client_cert_path=client_cert_path,
                        resource=resource,
                        scope=" ".join(msal_scopes),
                        auth_mode=auth_mode,
                        user_scope=user_scope,
                    )
                    jwt_info = inspect_jwt_expiry(tok)
                    self._client_credential_tokens_meta[key] = {
                        "expires_at": float(jwt_info["expires_at"])
                        if jwt_info["expires_at"] is not None
                        else (time.time() + float(res.get("expires_in") or 3600)),
                        "upn": jwt_info.get("upn"),
                        "tenant_id": eff_tenant,
                    }
                    return tok

                app = self._build_msal_app_locked(
                    authority_host=eff_host,
                    tenant_id=eff_tenant,
                    client_id=eff_client,
                    client_secret=client_secret,
                    client_cert_path=client_cert_path,
                    require_confidential=False,
                    allow_confidential=(auth_mode != "entra_device_code"),
                    session=session,
                    verify_ssl=verify_ssl,
                    timeout=timeout,
                )
            except Exception as exc:
                if isinstance(exc, RuntimeError) and error_cls is not RuntimeError:
                    raise error_cls(str(exc)) from exc
                if isinstance(exc, Exception) and not isinstance(exc, error_cls if isinstance(error_cls, type) else Exception):
                    raise error_cls(f"Microsoft Entra initialization failed: {exc}") from exc
                raise

            acc = self._select_account_locked(
                app,
                preferred_account=account,
                authority_host=eff_host,
                tenant_id=eff_tenant,
            )
            if acc is not None:
                res = app.acquire_token_silent(
                    msal_scopes,
                    account=acc,
                    force_refresh=force_refresh,
                )
                if not res and "graph.microsoft" in resource.lower():
                    short_scopes = _short_graph_scopes(msal_scopes, resource)
                    if short_scopes != msal_scopes:
                        res = app.acquire_token_silent(
                            short_scopes,
                            account=acc,
                            force_refresh=force_refresh,
                        )
                if isinstance(res, dict) and res.get("access_token"):
                    self._persist_cache_locked()
                    return str(res["access_token"])
                if isinstance(res, dict) and res.get("error"):
                    err_msg = self._msal_error_message(res, action="silent_refresh")
                    raise error_cls(
                        f"{MICROSOFT_AUTH_REQUIRED_TAG} {err_msg} Sign in again with Microsoft Entra ID."
                    )

        raise error_cls(
            f"{MICROSOFT_AUTH_REQUIRED_TAG} No active Microsoft Entra ID session for client '{eff_client}'. "
            "Sign in with Microsoft in Settings -> AI & LLM (or click 'Sign in with Microsoft' in chat, "
            "or run `soclens llm auth login`)."
        )

    def start_device_code_flow(
        self,
        *,
        authority_host: str,
        tenant_id: str,
        client_id: str,
        client_secret: str | None = None,
        client_cert_path: str | None = None,
        resource: str = "https://graph.microsoft.com",
        scope: str = "",
        user_scope: str = "",
        provider: str | None = None,
        session: requests.Session | None = None,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/")
        eff_tenant = (tenant_id or "organizations").strip() or "organizations"
        eff_client = (client_id or "").strip()
        if not eff_client:
            raise RuntimeError("MS Entra ID App (Client) ID is required for Device Code sign-in.")
        msal_scopes = self._resolve_msal_scopes(
            resource=resource,
            scope=scope,
            auth_mode="entra_device_code",
            provider=provider,
        )
        with self._lock:
            app = self._build_msal_app_locked(
                authority_host=eff_host,
                tenant_id=eff_tenant,
                client_id=eff_client,
                client_secret=None,
                client_cert_path=None,
                require_confidential=False,
                allow_confidential=False,
                session=session,
                verify_ssl=verify_ssl,
                timeout=timeout,
            )
            msal_flow = app.initiate_device_flow(scopes=msal_scopes)
        if not isinstance(msal_flow, dict) or "user_code" not in msal_flow:
            msg = self._msal_error_message(
                msal_flow if isinstance(msal_flow, Mapping) else {},
                action="device_code",
            )
            raise RuntimeError(msg)
        flow_id = secrets.token_urlsafe(16)
        expires_in = float(msal_flow.get("expires_in") or 900)
        expires_at = float(msal_flow.get("expires_at") or (time.time() + expires_in))
        flow_obj = _PendingDeviceCodeFlow(
            flow_id=flow_id,
            authority_url=f"{eff_host}/{eff_tenant}",
            tenant_id=eff_tenant,
            client_id=eff_client,
            client_secret=client_secret,
            client_cert_path=client_cert_path,
            resource=resource,
            scopes=tuple(msal_scopes),
            user_scope=user_scope,
            msal_flow=msal_flow,
            verify_ssl=verify_ssl,
            timeout=timeout,
            expires_at=expires_at,
        )
        with self._lock:
            self._device_flows[flow_id] = flow_obj
        return {
            "flow_id": flow_id,
            "user_code": str(msal_flow["user_code"]),
            "verification_uri": str(msal_flow.get("verification_uri") or ""),
            "verification_uri_complete": msal_flow.get("verification_uri_complete"),
            "interval": float(msal_flow.get("interval") or 5.0),
            "expires_in": int(expires_in),
            "message": str(msal_flow.get("message") or ""),
        }

    def poll_device_code_flow(
        self,
        flow_id: str,
        *,
        session: requests.Session | None = None,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        with self._lock:
            flow = self._device_flows.get(flow_id)
        if flow is None:
            return {"status": "not_found", "error": "Device code login session expired or not found."}
        if time.time() >= flow.expires_at:
            with self._lock:
                self._device_flows.pop(flow_id, None)
            return {"status": "expired", "error": "Device code expired before sign-in completed."}

        with self._lock:
            eff_host, _, _ = flow.authority_url.rpartition("/")
            app = self._build_msal_app_locked(
                authority_host=eff_host or DEFAULT_MS_AUTHORITY_HOST,
                tenant_id=flow.tenant_id,
                client_id=flow.client_id,
                client_secret=None,
                client_cert_path=None,
                require_confidential=False,
                allow_confidential=False,
                session=session,
                verify_ssl=flow.verify_ssl,
                timeout=timeout,
            )
            res = app.acquire_token_by_device_flow(
                flow.msal_flow,
                exit_condition=lambda _f: True,
            )

        if isinstance(res, dict) and res.get("access_token"):
            with self._lock:
                self._persist_cache_locked()
                self._device_flows.pop(flow_id, None)
            upn, display_name, tid = self._extract_account_identity(res)
            exp_ts = time.time() + float(res.get("expires_in") or 3600)
            jwt_info = inspect_jwt_expiry(str(res["access_token"]))
            if jwt_info["expires_at"] is not None:
                exp_ts = float(jwt_info["expires_at"])
            return {
                "status": "authenticated",
                "upn": upn,
                "display_name": display_name,
                "tenant_id": tid or flow.tenant_id,
                "expires_at": exp_ts,
                "expires_in_seconds": max(0, int(exp_ts - time.time())),
                "resource": flow.resource,
                "scope": " ".join(flow.scopes),
            }

        err_code = str((res or {}).get("error") or "").strip().lower() if isinstance(res, dict) else ""
        if err_code in ("authorization_pending", "slow_down"):
            return {
                "status": "pending",
                "interval": float(flow.msal_flow.get("interval") or 5.0),
            }
        if err_code == "expired_token":
            with self._lock:
                self._device_flows.pop(flow_id, None)
            return {"status": "expired", "error": "Device code expired before sign-in completed."}

        with self._lock:
            self._device_flows.pop(flow_id, None)
        return {
            "status": "error",
            "error": self._msal_error_message(
                res if isinstance(res, Mapping) else {},
                action="device_code_token",
            ),
        }

    def start_interactive_pkce_flow(
        self,
        *,
        authority_host: str,
        tenant_id: str,
        client_id: str,
        client_secret: str | None = None,
        client_cert_path: str | None = None,
        resource: str = "https://graph.microsoft.com",
        scope: str = "",
        user_scope: str = "",
        account_hint: str | None = None,
        provider: str | None = None,
        session: requests.Session | None = None,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
        open_browser: bool = False,
        wait: bool = False,
        wait_timeout: float = 300.0,
        redirect_uri_override: str | None = None,
    ) -> dict[str, Any]:
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/")
        eff_tenant = (tenant_id or "organizations").strip() or "organizations"
        eff_client = (client_id or "").strip()
        if not eff_client:
            raise RuntimeError("MS Entra ID App (Client) ID is required for Interactive Browser PKCE sign-in.")
        msal_scopes = self._resolve_msal_scopes(
            resource=resource,
            scope=scope,
            auth_mode="entra_interactive",
            provider=provider,
        )

        flow_id = secrets.token_urlsafe(16)
        done_event = threading.Event()
        manager_ref = self
        server: HTTPServer | None = None

        class _PKCECallbackHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _process_params(self, raw_params: dict[str, str]) -> None:
                err_param = str(raw_params.get("error") or "").strip()
                err_desc = str(raw_params.get("error_description") or "").strip()
                if err_param:
                    msg = f"Microsoft sign-in failed ({err_param}): {err_desc or err_param}"
                    manager_ref._finish_interactive_flow(flow_id, error=msg)
                    self._send_html(False, msg)
                    return
                if not raw_params.get("code"):
                    msg = "Missing authorization code in Microsoft callback."
                    manager_ref._finish_interactive_flow(flow_id, error=msg)
                    self._send_html(False, msg)
                    return
                try:
                    info = manager_ref.complete_interactive_pkce_code(
                        flow_id=flow_id,
                        auth_response=raw_params,
                        session=session,
                        verify_ssl=verify_ssl,
                        timeout=timeout,
                    )
                    who = info.get("upn") or "your Microsoft account"
                    self._send_html(
                        True,
                        f"Signed in as {who}. You may close this window and return to SOCLens.",
                    )
                except Exception as exc:
                    err_str = str(exc)
                    manager_ref._finish_interactive_flow(flow_id, error=err_str)
                    self._send_html(False, err_str)

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlsplit(self.path)
                if parsed.path not in ("/callback", "/"):
                    self.send_response(404)
                    self.end_headers()
                    return
                qs = parse_qs(parsed.query)
                flat = {k: str(v[0]) for k, v in qs.items() if v}
                self._process_params(flat)

            def do_POST(self) -> None:  # noqa: N802
                parsed = urlsplit(self.path)
                if parsed.path not in ("/callback", "/"):
                    self.send_response(404)
                    self.end_headers()
                    return
                try:
                    length = max(0, min(int(self.headers.get("Content-Length") or 0), 65536))
                except ValueError:
                    length = 0
                raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
                qs = parse_qs(raw_body)
                flat = {k: str(v[0]) for k, v in qs.items() if v}
                self._process_params(flat)

            def _send_html(self, ok_html: bool, status_msg: str) -> None:
                safe_msg = html_lib.escape(status_msg)
                title = "SOCLens Microsoft Auth Complete" if ok_html else "SOCLens Microsoft Auth Error"
                auto_close = (
                    "<script>if(window.opener){setTimeout(function(){window.close();},900);}</script>"
                    if ok_html
                    else ""
                )
                body_bytes = (
                    f"<!doctype html><html><head><meta charset='utf-8'><title>{title}</title>"
                    "<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;"
                    "display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;}"
                    ".card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:24px;"
                    "max-width:480px;line-height:1.5;}</style></head><body>"
                    f"<div class='card'><h3>{title}</h3><p>{safe_msg}</p></div>{auto_close}</body></html>"
                ).encode()
                self.send_response(200 if ok_html else 400)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body_bytes)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body_bytes)

        if redirect_uri_override:
            redirect_uri = redirect_uri_override
        else:
            server = HTTPServer(("127.0.0.1", 0), _PKCECallbackHandler)
            server.timeout = 1.0
            port = int(server.server_address[1])
            redirect_uri = f"http://localhost:{port}/callback"

        with self._lock:
            app = self._build_msal_app_locked(
                authority_host=eff_host,
                tenant_id=eff_tenant,
                client_id=eff_client,
                client_secret=client_secret,
                client_cert_path=client_cert_path,
                require_confidential=False,
                allow_confidential=True,
                session=session,
                verify_ssl=verify_ssl,
                timeout=timeout,
            )
            with warnings.catch_warnings():
                warnings.filterwarnings("ignore", message=".*form_post.*")
                msal_flow = app.initiate_auth_code_flow(
                    scopes=msal_scopes,
                    redirect_uri=redirect_uri,
                    login_hint=(account_hint or "").strip() or None,
                    response_mode="query",
                )

        if not isinstance(msal_flow, dict) or not msal_flow.get("auth_uri"):
            if server is not None:
                try:
                    server.server_close()
                except Exception:
                    pass
            raise RuntimeError(
                self._msal_error_message(
                    msal_flow if isinstance(msal_flow, Mapping) else {},
                    action="auth_code_init",
                )
            )

        now = time.time()
        expires_at = now + max(30.0, float(wait_timeout))
        pending = _PendingInteractiveFlow(
            flow_id=flow_id,
            authority_url=f"{eff_host}/{eff_tenant}",
            tenant_id=eff_tenant,
            client_id=eff_client,
            client_secret=client_secret,
            client_cert_path=client_cert_path,
            resource=resource,
            scopes=tuple(msal_scopes),
            user_scope=user_scope,
            msal_flow=msal_flow,
            redirect_uri=redirect_uri,
            expires_at=expires_at,
            verify_ssl=verify_ssl,
            timeout=timeout,
            done_event=done_event,
            server=server,
        )
        with self._lock:
            self._interactive_flows[flow_id] = pending

        if server is not None:
            def _serve_loop() -> None:
                try:
                    while not done_event.is_set() and time.time() < expires_at:
                        server.handle_request()
                except Exception:
                    pass
                finally:
                    try:
                        server.server_close()
                    except Exception:
                        pass

            threading.Thread(
                target=_serve_loop,
                daemon=True,
                name=f"soclens-msal-cb-{flow_id[:8]}",
            ).start()

        auth_url = str(msal_flow["auth_uri"])
        if open_browser:
            try:
                webbrowser.open(auth_url)
            except Exception as exc:
                logger.warning("Failed to open default browser for Entra PKCE sign-in: %s", exc)

        if wait:
            done_event.wait(timeout=max(5.0, float(wait_timeout)))
            polled = self.poll_interactive_pkce_flow(flow_id)
            if polled.get("status") == "error":
                raise RuntimeError(str(polled.get("error") or "Interactive MSAL sign-in failed."))
            if polled.get("status") != "authenticated":
                raise RuntimeError("Timed out waiting for Microsoft Interactive PKCE sign-in.")
            return polled

        return {
            "flow_id": flow_id,
            "status": "pending",
            "auth_url": auth_url,
            "redirect_uri": redirect_uri,
            "expires_in": int(wait_timeout),
        }

    def _finish_interactive_flow(self, flow_id: str, *, error: str | None = None) -> None:
        with self._lock:
            flow = self._interactive_flows.get(flow_id)
            if flow is None:
                return
            flow.status = "error" if error else "authenticated"
            flow.error = error
            if flow.done_event is not None:
                flow.done_event.set()

    def complete_interactive_pkce_code(
        self,
        *,
        flow_id: str,
        code: str | None = None,
        auth_response: Mapping[str, str] | None = None,
        session: requests.Session | None = None,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        with self._lock:
            flow = self._interactive_flows.get(flow_id)
        if flow is None:
            raise RuntimeError("Microsoft interactive sign-in session not found or expired.")

        eff_response: dict[str, str] = dict(auth_response) if auth_response else {}
        if code and not eff_response.get("code"):
            eff_response["code"] = code
        if "state" not in eff_response and flow.msal_flow.get("state"):
            eff_response["state"] = str(flow.msal_flow["state"])

        with self._lock:
            eff_host, _, _ = flow.authority_url.rpartition("/")
            app = self._build_msal_app_locked(
                authority_host=eff_host or DEFAULT_MS_AUTHORITY_HOST,
                tenant_id=flow.tenant_id,
                client_id=flow.client_id,
                client_secret=flow.client_secret,
                client_cert_path=flow.client_cert_path,
                require_confidential=False,
                allow_confidential=True,
                session=session,
                verify_ssl=verify_ssl,
                timeout=timeout,
            )
            try:
                res = app.acquire_token_by_auth_code_flow(
                    flow.msal_flow,
                    auth_response=eff_response,
                )
            except Exception as exc:
                self._finish_interactive_flow(flow_id, error=str(exc))
                raise RuntimeError(str(exc)) from exc

            if not isinstance(res, dict) or "access_token" not in res:
                msg = self._msal_error_message(
                    res if isinstance(res, Mapping) else {},
                    action="authorization_code",
                )
                self._finish_interactive_flow(flow_id, error=msg)
                raise RuntimeError(msg)

            self._persist_cache_locked()
            upn, display_name, tid = self._extract_account_identity(res)
            exp_ts = time.time() + float(res.get("expires_in") or 3600)
            jwt_info = inspect_jwt_expiry(str(res["access_token"]))
            if jwt_info["expires_at"] is not None:
                exp_ts = float(jwt_info["expires_at"])

            flow.status = "authenticated"
            flow.error = None
            flow.upn = upn
            flow.display_name = display_name
            if flow.done_event is not None:
                flow.done_event.set()
            return {
                "status": "authenticated",
                "upn": upn,
                "display_name": display_name,
                "tenant_id": tid or flow.tenant_id,
                "expires_at": exp_ts,
                "expires_in_seconds": max(0, int(exp_ts - time.time())),
                "resource": flow.resource,
                "scope": " ".join(flow.scopes),
            }

    def poll_interactive_pkce_flow(self, flow_id: str) -> dict[str, Any]:
        """Return current status of an interactive PKCE flow without blocking."""
        with self._lock:
            now = time.time()
            flow = self._interactive_flows.get(flow_id)
            if flow is None:
                return {
                    "status": "not_found",
                    "error": "Interactive sign-in session expired or not found.",
                }
            if flow.status == "pending" and now >= flow.expires_at:
                self._interactive_flows.pop(flow_id, None)
                if flow.server is not None:
                    try:
                        flow.server.server_close()
                    except Exception:
                        pass
                return {
                    "status": "expired",
                    "error": "Interactive sign-in timed out before completion.",
                }
            res: dict[str, Any] = {
                "flow_id": flow_id,
                "status": flow.status,
                "error": flow.error,
                "expires_in": max(0, int(flow.expires_at - now)),
            }
            if flow.status == "authenticated":
                st = self.get_status(
                    authority_host=flow.authority_url.rpartition("/")[0],
                    tenant_id=flow.tenant_id,
                    client_id=flow.client_id,
                    client_secret=flow.client_secret,
                    client_cert_path=flow.client_cert_path,
                    resource=flow.resource,
                    scope=" ".join(flow.scopes),
                    auth_mode="entra_interactive",
                    account=flow.upn,
                )
                res.update(
                    {
                        "upn": flow.upn or st.get("upn"),
                        "display_name": flow.display_name or st.get("display_name"),
                        "tenant_id": st.get("tenant_id") or flow.tenant_id,
                        "expires_at": st.get("expires_at"),
                        "expires_in_seconds": st.get("expires_in_seconds", 0),
                        "resource": flow.resource,
                        "scope": " ".join(flow.scopes),
                    }
                )
            return res

    def list_accounts(
        self,
        *,
        client_id: str = "",
        authority_host: str = DEFAULT_MS_AUTHORITY_HOST,
    ) -> list[dict[str, str]]:
        """List Microsoft Entra accounts currently cached in MSAL's encrypted cache."""
        with self._lock:
            self._ensure_cache_loaded_locked()
            raw_accounts = list(
                self._token_cache.search(msal.TokenCache.CredentialType.ACCOUNT)
            )
            eff_host = (urlsplit(authority_host or DEFAULT_MS_AUTHORITY_HOST).hostname or "").lower()
            out: list[dict[str, str]] = []
            seen: set[str] = set()
            for acc in raw_accounts:
                if not isinstance(acc, Mapping):
                    continue
                env = str(acc.get("environment") or "").lower()
                if eff_host and env and eff_host != env:
                    continue
                uname = str(acc.get("username") or "").strip()
                hid = str(acc.get("home_account_id") or "").strip()
                dedupe_key = uname.lower() or hid
                if not dedupe_key or dedupe_key in seen:
                    continue
                seen.add(dedupe_key)
                out.append(
                    {
                        "username": uname,
                        "display_name": str(acc.get("name") or "").strip(),
                        "home_account_id": hid,
                        "local_account_id": str(acc.get("local_account_id") or "").strip(),
                        "tenant_id": str(acc.get("realm") or "").strip(),
                        "environment": str(acc.get("environment") or "").strip(),
                    }
                )
            _ = client_id
            return out

    def remove_account(self, username: str) -> int:
        """Remove cached tokens for a single Entra UPN and update encrypted cache."""
        needle = (username or "").strip().lower()
        if not needle:
            return 0
        with self._lock:
            self._ensure_cache_loaded_locked()
            raw_accounts = list(
                self._token_cache.search(msal.TokenCache.CredentialType.ACCOUNT)
            )
            removed = 0
            for acc in raw_accounts:
                if isinstance(acc, Mapping) and str(acc.get("username") or "").strip().lower() == needle:
                    self._token_cache.remove_account(dict(acc))
                    removed += 1
            if removed:
                self._persist_cache_locked()
            return removed

    def get_status(
        self,
        *,
        authority_host: str = DEFAULT_MS_AUTHORITY_HOST,
        tenant_id: str = "",
        client_id: str = "",
        client_secret: str | None = None,
        client_cert_path: str | None = None,
        resource: str = "https://graph.microsoft.com",
        scope: str = "",
        auth_mode: str = "token",
        user_scope: str = "",
        account: str | None = None,
        provider: str | None = None,
    ) -> dict[str, Any]:
        eff_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/")
        eff_tenant = (tenant_id or "organizations").strip() or "organizations"
        eff_client = (client_id or "").strip()
        msal_scopes = self._resolve_msal_scopes(
            resource=resource,
            scope=scope,
            auth_mode=auth_mode,
            provider=provider,
        )

        with self._lock:
            self._ensure_cache_loaded_locked()
            now = time.time()
            accounts = self.list_accounts(client_id=eff_client, authority_host=eff_host)
            _, cache_file = self._cache_paths()

            pending_interactive = [
                {
                    "flow_id": f.flow_id,
                    "status": f.status,
                    "error": f.error,
                    "expires_in": max(0, int(f.expires_at - now)),
                }
                for f in self._interactive_flows.values()
                if f.user_scope.lower() == (user_scope or "").strip().lower() and f.expires_at > now
            ]

            access_tokens = list(
                self._token_cache.search(
                    msal.TokenCache.CredentialType.ACCESS_TOKEN,
                    query={"client_id": eff_client} if eff_client else None,
                )
            )
            refresh_tokens = list(
                self._token_cache.search(
                    msal.TokenCache.CredentialType.REFRESH_TOKEN,
                    query={"client_id": eff_client} if eff_client else None,
                )
            )

            best_at: Mapping[str, Any] | None = None
            best_exp = 0.0
            pref_acc = (account or "").strip().lower()
            matching_account: dict[str, str] | None = None
            for acc in accounts:
                if pref_acc and acc["username"].lower() == pref_acc:
                    matching_account = acc
                    break
            if matching_account is None and accounts:
                matching_account = accounts[-1]

            wanted_hids = {matching_account["home_account_id"]} if matching_account else set()
            scope_tokens = {s.lower().rsplit("/", 1)[-1] for s in msal_scopes}

            for at in access_tokens:
                if not isinstance(at, Mapping):
                    continue
                if wanted_hids and str(at.get("home_account_id") or "") not in wanted_hids:
                    if auth_mode != "entra_client_credentials":
                        continue
                at_target = {t.lower().rsplit("/", 1)[-1] for t in str(at.get("target") or "").split()}
                if scope_tokens and at_target and not (scope_tokens & at_target) and ".default" not in at_target:
                    continue
                try:
                    exp_val = float(at.get("expires_on") or 0)
                except (TypeError, ValueError):
                    exp_val = 0.0
                if exp_val >= best_exp:
                    best_exp = exp_val
                    best_at = at

            has_rt = False
            for rt in refresh_tokens:
                if isinstance(rt, Mapping):
                    if not wanted_hids or str(rt.get("home_account_id") or "") in wanted_hids:
                        has_rt = True
                        break

            rem = max(0, int(best_exp - now)) if best_exp > 0 else 0
            signed_in = (rem > 60) or (has_rt and auth_mode in ("entra_interactive", "entra_device_code"))

            cc_meta: dict[str, Any] | None = None
            if auth_mode == "entra_client_credentials":
                cc_key = self.build_cache_key(
                    authority_host=eff_host,
                    tenant_id=eff_tenant,
                    client_id=eff_client,
                    client_secret=client_secret,
                    client_cert_path=client_cert_path,
                    resource=resource,
                    scope=" ".join(msal_scopes),
                    auth_mode=auth_mode,
                    user_scope=user_scope,
                )
                cc_meta = self._client_credential_tokens_meta.get(cc_key)
                if not signed_in and cc_meta and float(cc_meta.get("expires_at") or 0) > (now + 60.0):
                    signed_in = True
                    best_exp = float(cc_meta["expires_at"])
                    rem = max(0, int(best_exp - now))

            best_at_upn: str | None = None
            if isinstance(best_at, Mapping) and best_at.get("secret"):
                raw_upn = inspect_jwt_expiry(str(best_at.get("secret") or "")).get("upn")
                best_at_upn = str(raw_upn) if raw_upn else None

            upn = (
                matching_account["username"]
                if matching_account and matching_account["username"]
                else ((cc_meta.get("upn") if cc_meta else None) or best_at_upn)
            )
            display_name = (
                matching_account["display_name"]
                if matching_account and matching_account["display_name"]
                else None
            )
            resolved_tid = (
                (best_at.get("realm") if isinstance(best_at, Mapping) else None)
                or (matching_account["tenant_id"] if matching_account else None)
                or (eff_tenant if eff_tenant != "organizations" else None)
            )
            return {
                "signed_in": bool(signed_in),
                "auth_mode": auth_mode,
                "auth_library": "msal",
                "msal_version": msal.__version__,
                "persistent_cache": True,
                "persistent_cache_exists": cache_file.is_file(),
                "resource": resource,
                "scope": " ".join(msal_scopes),
                "upn": upn,
                "display_name": display_name,
                "tenant_id": str(resolved_tid) if resolved_tid else None,
                "expires_at": best_exp if best_exp > 0 else None,
                "expires_in_seconds": rem,
                "has_refresh_token": bool(has_rt),
                "accounts": accounts,
                "pending_interactive": pending_interactive[-1] if pending_interactive else None,
            }

    def clear_cache(self, *, user_scope: str | None = None) -> int:
        with self._lock:
            _ = user_scope
            self._ensure_cache_loaded_locked()
            cnt = len(list(self._token_cache.search(msal.TokenCache.CredentialType.ACCESS_TOKEN)))
            cnt += len(self._client_credential_tokens_meta)
            self._token_cache = msal.SerializableTokenCache()
            self._app_cache.clear()
            self._client_credential_tokens_meta.clear()
            self._device_flows.clear()
            for flow in self._interactive_flows.values():
                if flow.done_event is not None:
                    flow.done_event.set()
                if flow.server is not None:
                    try:
                        flow.server.server_close()
                    except Exception:
                        pass
            self._interactive_flows.clear()
            _, cache_file = self._cache_paths()
            if cache_file.is_file():
                try:
                    cache_file.unlink()
                except OSError:
                    pass
            return cnt


_MS_AUTH_MANAGER = MicrosoftAuthManager()


def get_microsoft_auth_manager() -> MicrosoftAuthManager:
    """Return the process-wide thread-safe ``MicrosoftAuthManager`` singleton."""
    return _MS_AUTH_MANAGER


def clear_microsoft_auth_cache(*, user_scope: str | None = None) -> int:
    """Clear cached in-memory and encrypted-disk Microsoft Entra ID OAuth tokens."""
    return _MS_AUTH_MANAGER.clear_cache(user_scope=user_scope)


class CopilotTokenResolver:
    """Resolves Microsoft Bearer tokens via static token, Azure/Power Platform CLI, or MSAL Entra ID."""

    def __init__(
        self,
        *,
        auth_mode: str = "token",
        bearer_token: str | None = None,
        resource: str = "https://graph.microsoft.com",
        tenant_id: str = "",
        client_id: str = "",
        client_secret: str | None = None,
        client_cert_path: str | None = None,
        account: str | None = None,
        provider: str | None = None,
        oauth_scope: str | None = None,
        authority_host: str = DEFAULT_MS_AUTHORITY_HOST,
        verify_ssl: bool | str = True,
        timeout: float = 30.0,
        session: requests.Session | None = None,
        user_scope: str = "",
        auth_manager: MicrosoftAuthManager | None = None,
    ) -> None:
        self.auth_mode = (auth_mode or "token").strip().lower()
        self._static_token = self._clean_token(bearer_token)
        self.resource = resource.rstrip("/")
        self.tenant_id = (tenant_id or "").strip()
        self.client_id = (client_id or "").strip()
        self.client_secret = (client_secret or "").strip() or None
        self.client_cert_path = (client_cert_path or "").strip() or None
        self.account = (account or "").strip() or None
        self.provider = (provider or "").strip().lower() or None
        self.oauth_scope = (oauth_scope or "").strip() or None
        self.authority_host = (authority_host or DEFAULT_MS_AUTHORITY_HOST).strip().rstrip("/")
        self.verify_ssl = verify_ssl
        self.timeout = float(timeout)
        self.session = session
        self.user_scope = (user_scope or "").strip()
        self._auth_manager = auth_manager or _MS_AUTH_MANAGER
        self._cached_token: str | None = None
        self._cached_expires_at: float = 0.0
        self._lock = threading.Lock()

    @classmethod
    def from_config(
        cls,
        config: LocalLLMConfig,
        *,
        resource: str,
        bearer_token: str | None = None,
        session: requests.Session | None = None,
        user_scope: str = "",
        provider: str | None = None,
        auth_manager: MicrosoftAuthManager | None = None,
    ) -> CopilotTokenResolver:
        eff_token = bearer_token if bearer_token is not None else (config.ms_bearer_token or config.api_key)
        return cls(
            auth_mode=config.ms_auth_mode,
            bearer_token=eff_token,
            resource=resource,
            tenant_id=config.ms_tenant_id,
            client_id=config.ms_client_id,
            client_secret=config.ms_client_secret,
            client_cert_path=config.ms_client_cert_path,
            account=config.ms_account,
            provider=provider or config.provider,
            oauth_scope=config.ms_oauth_scope,
            authority_host=config.ms_authority_host,
            verify_ssl=config.verify_ssl,
            timeout=config.timeout,
            session=session,
            user_scope=user_scope,
            auth_manager=auth_manager,
        )

    def is_auth_configured(self) -> bool:
        """Return True if an auth method beyond an empty static token is configured."""
        return self.auth_mode != "token" or bool(self._static_token)

    def can_supply_microsoft_token(self) -> bool:
        """Return True if this resolver can produce a Microsoft Entra ID / Graph / Power Platform token."""
        if self.auth_mode in (
            "az_cli",
            "pac_cli",
            "entra_interactive",
            "entra_device_code",
            "entra_client_credentials",
        ):
            return True
        return bool(self._static_token)

    @staticmethod
    def _clean_token(raw: str | None) -> str | None:
        if not raw:
            return None
        cleaned = raw.strip()
        if cleaned.lower().startswith("bearer "):
            cleaned = cleaned[7:].strip()
        return cleaned or None

    def resolved_scope(self, scope_override: str | None = None) -> str:
        if scope_override and scope_override.strip():
            raw = scope_override.strip()
            if self.auth_mode == "entra_client_credentials" and not raw.endswith("/.default"):
                if raw.startswith(("http://", "https://", "api://")):
                    base = raw if raw.count("/") <= 2 else raw.rsplit("/", 1)[0]
                    return f"{base.rstrip('/')}/.default"
            return raw
        if self.oauth_scope:
            return self.oauth_scope
        return default_scope_for_resource(
            self.resource,
            auth_mode=self.auth_mode,
            provider=self.provider,
        )

    def get_token(
        self,
        *,
        error_cls: Callable[[str], Exception] = RuntimeError,
        scope_override: str | None = None,
        resource_override: str | None = None,
        force_refresh: bool = False,
    ) -> str:
        """Return a valid Bearer token or raise ``error_cls`` with actionable guidance."""
        target_resource = (resource_override or self.resource).rstrip("/")
        if self.auth_mode == "az_cli":
            return self._get_az_cli_token(
                error_cls=error_cls,
                resource_override=target_resource,
                scope_override=scope_override,
            )
        if self.auth_mode == "pac_cli":
            return self._get_pac_cli_token(error_cls=error_cls)
        if self.auth_mode in ("entra_interactive", "entra_device_code", "entra_client_credentials"):
            return self._auth_manager.get_token(
                auth_mode=self.auth_mode,
                authority_host=self.authority_host,
                tenant_id=self.tenant_id,
                client_id=self.client_id,
                client_secret=self.client_secret,
                client_cert_path=self.client_cert_path,
                account=self.account,
                provider=self.provider,
                resource=target_resource,
                scope=self.resolved_scope(scope_override),
                user_scope=self.user_scope,
                force_refresh=force_refresh,
                session=self.session,
                verify_ssl=self.verify_ssl,
                timeout=self.timeout,
                error_cls=error_cls,
            )

        if not self._static_token:
            raise error_cls(
                f"No Microsoft Bearer token configured for {target_resource}. Configure Microsoft Auth Mode "
                "('entra_interactive', 'entra_device_code', 'entra_client_credentials', 'az_cli', or 'pac_cli') "
                "or paste a Bearer token in Settings. See docs/MICROSOFT_COPILOT_GUIDE.md."
            )
        info = inspect_jwt_expiry(self._static_token)
        if info["expired"] and info["expires_at"] is not None:
            mins = max(1, int((time.time() - info["expires_at"]) // 60))
            raise error_cls(
                f"Microsoft Bearer token expired ~{mins}m ago. Refresh it or switch MS Copilot Auth Mode "
                "to 'entra_interactive', 'entra_device_code', 'entra_client_credentials', or 'az_cli'."
            )
        return self._static_token

    def get_signed_in_upn(self) -> str | None:
        if self.auth_mode in ("entra_interactive", "entra_device_code", "entra_client_credentials"):
            st = self._auth_manager.get_status(
                authority_host=self.authority_host,
                tenant_id=self.tenant_id,
                client_id=self.client_id,
                client_secret=self.client_secret,
                client_cert_path=self.client_cert_path,
                resource=self.resource,
                scope=self.resolved_scope(),
                auth_mode=self.auth_mode,
                user_scope=self.user_scope,
                account=self.account,
                provider=self.provider,
            )
            return str(st["upn"]) if st.get("upn") else None
        if self._static_token:
            return inspect_jwt_expiry(self._static_token).get("upn")
        if self._cached_token:
            return inspect_jwt_expiry(self._cached_token).get("upn")
        return None

    def _get_az_cli_token(
        self,
        *,
        error_cls: Callable[[str], Exception] = RuntimeError,
        resource_override: str | None = None,
        scope_override: str | None = None,
    ) -> str:
        target_resource = (resource_override or self.resource).rstrip("/")
        use_scope = bool(scope_override and " " not in scope_override.strip() and scope_override.strip() != target_resource)
        cache_tag = scope_override.strip() if use_scope and scope_override else target_resource
        with self._lock:
            now = time.time()
            if (
                self._cached_token
                and now < (self._cached_expires_at - 60.0)
                and getattr(self, "_cached_tag", target_resource) == cache_tag
            ):
                return self._cached_token

            if use_scope and scope_override:
                cmd = [
                    "az",
                    "account",
                    "get-access-token",
                    "--scope",
                    scope_override.strip(),
                    "--output",
                    "json",
                ]
            else:
                cmd = [
                    "az",
                    "account",
                    "get-access-token",
                    "--resource",
                    target_resource,
                    "--output",
                    "json",
                ]
            try:
                proc = subprocess.run(
                    cmd,
                    env=get_clean_subprocess_env(),
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
            except FileNotFoundError as exc:
                raise error_cls(
                    "Azure CLI ('az') was not found on PATH. Install Azure CLI and run "
                    "`az login`, or switch MS Copilot Auth Mode to 'entra_interactive', 'entra_device_code', or 'token'."
                ) from exc
            except subprocess.TimeoutExpired as exc:
                raise error_cls("Timed out invoking `az account get-access-token`.") from exc

            if proc.returncode != 0:
                stderr = (proc.stderr or proc.stdout or "").strip()
                extra = ""
                if "AADSTS65002" in stderr or "InsufficientDelegatedPermissions" in stderr:
                    extra = (
                        " (Azure CLI lacks CopilotStudio.Copilots.Invoke pre-authorization in this tenant — "
                        "switch MS Copilot Auth Mode to 'entra_interactive', 'entra_device_code', or 'pac_cli'.)"
                    )
                raise error_cls(
                    f"`az account get-access-token` failed (exit {proc.returncode}): "
                    f"{stderr[:300] or 'Run `az login` first.'}{extra}"
                )

            try:
                data = json.loads(proc.stdout)
            except ValueError as exc:
                raise error_cls(f"Invalid JSON from `az account get-access-token`: {exc}") from exc

            token = self._clean_token(data.get("accessToken") if isinstance(data, dict) else None)
            if not token:
                raise error_cls("`az account get-access-token` did not return an accessToken.")

            expires_at = now + 3000.0
            if isinstance(data, dict):
                if isinstance(data.get("expires_on"), (int, float)):
                    expires_at = float(data["expires_on"])
                else:
                    jwt_info = inspect_jwt_expiry(token)
                    if jwt_info["expires_at"] is not None:
                        expires_at = float(jwt_info["expires_at"])

            self._cached_token = token
            self._cached_expires_at = expires_at
            self._cached_tag = cache_tag
            return token

    def _get_pac_cli_token(self, *, error_cls: Callable[[str], Exception] = RuntimeError) -> str:
        with self._lock:
            now = time.time()
            if self._cached_token and now < (self._cached_expires_at - 60.0):
                return self._cached_token

            try:
                proc = subprocess.run(
                    ["pac", "auth", "token"],
                    env=get_clean_subprocess_env(),
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
            except FileNotFoundError as exc:
                raise error_cls(
                    "Power Platform CLI ('pac') was not found on PATH. Install `pac`, run `pac auth create`, "
                    "or switch MS Copilot Auth Mode to 'entra_interactive' / 'entra_device_code'."
                ) from exc
            except subprocess.TimeoutExpired as exc:
                raise error_cls("Timed out invoking `pac auth token`.") from exc

            combined_out = f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()
            if proc.returncode != 0:
                raise error_cls(
                    f"`pac auth token` failed (exit {proc.returncode}): "
                    f"{combined_out[:300] or 'Run `pac auth create` first.'}"
                )

            match = _JWT_EXTRACT_RE.search(proc.stdout or "") or _JWT_EXTRACT_RE.search(combined_out)
            token = self._clean_token(match.group(0) if match else None)
            if not token:
                raise error_cls(
                    "`pac auth token` did not output a valid JWT access token. Run `pac auth create` first."
                )

            jwt_info = inspect_jwt_expiry(token)
            expires_at = (
                float(jwt_info["expires_at"])
                if jwt_info["expires_at"] is not None
                else (now + 3000.0)
            )
            self._cached_token = token
            self._cached_expires_at = expires_at
            return token
