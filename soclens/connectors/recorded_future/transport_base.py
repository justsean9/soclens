"""Recorded Future HTTP transport, retry/backoff, auth, and error-logging base class."""

from __future__ import annotations

import os
import random
import sys
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

import requests

from soclens.connectors.recorded_future.constants_errors import (
    AUTO_RESOLVED_ENTITY_TYPES,
    RF_ID_PREFIXES,
    WATCHLIST_DEFAULT_LIMIT,
    WATCHLIST_WARNING_THRESHOLD,
    RecordedFutureAPIError,
    RecordedFutureAuthError,
    RecordedFutureRateLimitError,
    _is_rf_entity_id,
    classify_403_permission,
    logger,
    parse_retry_after,
)
from soclens.core_config.config import (
    ConfigurationError,
    ConfiguredSession,
    get_rf_asi_key,
    get_rf_base_url,
    get_rf_pfi_token,
    get_rf_riskrecon_token,
    get_rf_sandbox_token,
    get_rf_token,
    get_rf_verify_ssl,
    has_rf_ssl_config_override,
    parse_ssl_verify,
    record_api_error,
    suppress_insecure_ssl_warnings,
)


def _rf_sleep(seconds: float) -> None:
    mod = sys.modules.get("soclens.connectors.recorded_future")
    fn = getattr(getattr(mod, "time", None), "sleep", None) if mod is not None else None
    (fn or time.sleep)(seconds)


def _rf_random_uniform(a: float, b: float) -> float:
    mod = sys.modules.get("soclens.connectors.recorded_future")
    fn = getattr(getattr(mod, "random", None), "uniform", None) if mod is not None else None
    return (fn or random.uniform)(a, b)


class RecordedFutureTransportBase:
    """Base transport for Recorded Future Core, Sandbox, ASI, PFI, and RiskRecon APIs."""

    CORE_BASE_URL = "https://api.recordedfuture.com"
    SANDBOX_BASE_URL = "https://sandbox.recordedfuture.com/api/v0"
    ASI_BASE_URL = "https://api.securitytrails.com/v2"
    PFI_BASE_URL = "https://pfi.regemini.com/api/v1"
    RISKRECON_BASE_URL = "https://api.riskrecon.com"
    RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})

    if TYPE_CHECKING:
        def get_watchlists(self, *args: Any, **kwargs: Any) -> Any: ...
        def entity_match(self, *args: Any, **kwargs: Any) -> Any: ...
        def _get_json_dict(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...
        def _post_json_dict(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def __init__(
        self,
        api_token: str | None = None,
        sandbox_token: str | None = None,
        base_url: str | None = None,
        session: requests.Session | None = None,
        error_log_dir: Path | str | None = None,
        sandbox_base_url: str | None = None,
        timeout: float = 30.0,
        *,
        stop_event: threading.Event | None = None,
        asi_api_key: str | None = None,
        asi_base_url: str | None = None,
        pfi_token: str | None = None,
        pfi_base_url: str | None = None,
        riskrecon_token: str | None = None,
        riskrecon_base_url: str | None = None,
        verify_ssl: bool | str | Path | None = None,
        insecure: bool | None = None,
        retry_backoff: float | None = None,
        fallback_api_token: str | None = None,
        fallback_sandbox_token: str | None = None,
        fallback_asi_api_key: str | None = None,
        fallback_pfi_token: str | None = None,
        fallback_riskrecon_token: str | None = None,
    ) -> None:
        if api_token is not None:
            self.api_token: str | None = api_token.strip() or None
        else:
            self.api_token = get_rf_token(required=False)

        if sandbox_token is not None:
            self.sandbox_token: str | None = sandbox_token.strip() or None
        else:
            self.sandbox_token = get_rf_sandbox_token(
                required=False, default_core_token=self.api_token
            )

        if asi_api_key is not None:
            self.asi_api_key: str | None = asi_api_key.strip() or None
        else:
            self.asi_api_key = get_rf_asi_key(required=False)

        if pfi_token is not None:
            self.pfi_token: str | None = pfi_token.strip() or None
        else:
            self.pfi_token = get_rf_pfi_token(
                required=False, default_core_token=self.api_token
            )

        if riskrecon_token is not None:
            self.riskrecon_token: str | None = riskrecon_token.strip() or None
        else:
            self.riskrecon_token = get_rf_riskrecon_token(required=False)

        if not self.api_token:
            logger.debug("No Recorded Future Core API token configured at initialization.")

        self.core_base_url = get_rf_base_url("core", explicit=base_url)
        self.sandbox_base_url = get_rf_base_url("sandbox", explicit=sandbox_base_url)
        self.asi_base_url = get_rf_base_url("asi", explicit=asi_base_url)
        self.pfi_base_url = get_rf_base_url("pfi", explicit=pfi_base_url)
        self.riskrecon_base_url = get_rf_base_url("riskrecon", explicit=riskrecon_base_url)
        self.session: requests.Session = (
            session if session is not None else ConfiguredSession()
        )
        if (
            verify_ssl is None
            and insecure is None
            and not has_rf_ssl_config_override()
            and session is not None
        ):
            session_verify = getattr(session, "verify", None)
            if isinstance(session_verify, (bool, str)) and session_verify is not True:
                self.verify_ssl: bool | str = session_verify
            else:
                self.verify_ssl = get_rf_verify_ssl()
        else:
            self.verify_ssl = get_rf_verify_ssl(explicit=verify_ssl, insecure=insecure)

        if session is None or verify_ssl is not None or insecure is not None or self.verify_ssl is not True:
            self.session.verify = self.verify_ssl

        if self.verify_ssl is False:
            suppress_insecure_ssl_warnings()
            logger.warning(
                "SSL certificate verification is DISABLED for Recorded Future API requests (insecure/proxy mode)."
            )

        self.error_log_dir: Path | None = (
            Path(error_log_dir) if error_log_dir is not None else None
        )
        self.timeout = timeout
        if retry_backoff is not None:
            self.retry_backoff = max(0.0, float(retry_backoff))
        else:
            raw_backoff = os.environ.get("SOCLENS_RF_RETRY_BACKOFF", "").strip()
            if raw_backoff:
                try:
                    self.retry_backoff = max(0.0, float(raw_backoff))
                except ValueError:
                    self.retry_backoff = 2.0
            else:
                self.retry_backoff = 2.0
        self._stop_event: threading.Event | None = stop_event
        self.last_trace_id: str | None = None
        self.fallback_api_token: str | None = fallback_api_token.strip() or None if fallback_api_token else None
        self.fallback_sandbox_token: str | None = (
            fallback_sandbox_token.strip() or None
            if fallback_sandbox_token
            else self.fallback_api_token
        )
        self.fallback_asi_api_key: str | None = fallback_asi_api_key.strip() or None if fallback_asi_api_key else None
        self.fallback_pfi_token: str | None = (
            fallback_pfi_token.strip() or None if fallback_pfi_token else self.fallback_api_token
        )
        self.fallback_riskrecon_token: str | None = (
            fallback_riskrecon_token.strip() or None if fallback_riskrecon_token else None
        )
        self._personal_denied_caps: set[str] = set()
        self._cap_lock = threading.RLock()


    @property
    def base_url(self) -> str:
        """Return the configured Core API base URL."""
        return self.core_base_url


    def set_verify_ssl(self, verify_ssl: bool | str | Path) -> bool | str:
        """Update SSL verification behavior at runtime for this client and its session."""
        resolved = parse_ssl_verify(verify_ssl, default=True)
        self.verify_ssl = resolved
        self.session.verify = resolved
        if resolved is False:
            suppress_insecure_ssl_warnings()
            logger.warning(
                "SSL certificate verification is DISABLED for Recorded Future API requests (insecure/proxy mode)."
            )
        else:
            logger.info("Updated Recorded Future SSL verification to %r.", resolved)
        return resolved


    def reload_from_config(self) -> None:
        """Re-resolve tokens, base URLs, and SSL verification from active settings/env."""
        self.api_token = get_rf_token(required=False)
        self.sandbox_token = get_rf_sandbox_token(
            required=False, default_core_token=self.api_token
        )
        self.asi_api_key = get_rf_asi_key(required=False)
        self.pfi_token = get_rf_pfi_token(
            required=False, default_core_token=self.api_token
        )
        self.riskrecon_token = get_rf_riskrecon_token(required=False)
        self.core_base_url = get_rf_base_url("core")
        self.sandbox_base_url = get_rf_base_url("sandbox")
        self.asi_base_url = get_rf_base_url("asi")
        self.pfi_base_url = get_rf_base_url("pfi")
        self.riskrecon_base_url = get_rf_base_url("riskrecon")
        self.set_verify_ssl(get_rf_verify_ssl())


    def check_connection(self) -> dict[str, Any]:
        """Verify Recorded Future Core API connectivity and token validity."""
        lists = self.get_watchlists(limit=1, include_all_types=False)
        return {
            "connected": True,
            "base_url": self.core_base_url,
            "sample_lists": len(lists),
        }


    def _has_fallback_for_mode(self, mode: str) -> bool:
        if mode == "sandbox":
            primary = self.sandbox_token or self.api_token
            fb = self.fallback_sandbox_token or self.fallback_api_token
            return bool(fb and fb != primary)
        if mode == "asi":
            return bool(self.fallback_asi_api_key and self.fallback_asi_api_key != self.asi_api_key)
        if mode == "pfi":
            primary = self.pfi_token or self.api_token
            fb = self.fallback_pfi_token or self.fallback_api_token
            return bool(fb and fb != primary)
        if mode == "riskrecon":
            return bool(
                self.fallback_riskrecon_token and self.fallback_riskrecon_token != self.riskrecon_token
            )
        return bool(self.fallback_api_token and self.fallback_api_token != self.api_token)


    def _get_headers(
        self,
        is_sandbox: bool = False,
        *,
        auth_mode: str | None = None,
        use_fallback: bool = False,
    ) -> dict[str, str]:
        """Return authentication and content-type headers for the target RF platform."""
        mode = auth_mode or ("sandbox" if is_sandbox else "core")
        if mode == "sandbox":
            token = (
                (self.fallback_sandbox_token or self.fallback_api_token)
                if use_fallback
                else (self.sandbox_token or self.api_token)
            )
            if not token:
                raise ConfigurationError(
                    "Recorded Future Sandbox API token is required but not set."
                )
            return {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            }
        if mode == "taxii2":
            tok = self.fallback_api_token if use_fallback else self.api_token
            if not tok:
                raise ConfigurationError("Recorded Future API token is required for TAXII 2.1.")
            return {
                "Accept": "application/taxii+json;version=2.1",
            }
        if mode == "asi":
            key = self.fallback_asi_api_key if use_fallback else self.asi_api_key
            if not key:
                raise ConfigurationError(
                    "Recorded Future ASI API key is required. "
                    "Set RF_ASI_API_KEY or SECURITYTRAILS_API_KEY."
                )
            return {
                "apikey": key,
                "Content-Type": "application/json",
            }
        if mode == "pfi":
            token = (
                (self.fallback_pfi_token or self.fallback_api_token)
                if use_fallback
                else (self.pfi_token or self.api_token)
            )
            if not token:
                raise ConfigurationError(
                    "Recorded Future PFI token is required. Set RF_PFI_TOKEN or RF_API_TOKEN."
                )
            return {
                "X-RFToken": token,
                "Content-Type": "application/json",
            }
        if mode == "riskrecon":
            rr_tok = self.fallback_riskrecon_token if use_fallback else self.riskrecon_token
            if not rr_tok:
                raise ConfigurationError(
                    "Recorded Future RiskRecon token is required. "
                    "Set RF_RISKRECON_TOKEN or RISKRECON_API_TOKEN."
                )
            return {
                "Authorization": f"Bearer {rr_tok}",
                "Content-Type": "application/json",
            }

        core_tok = self.fallback_api_token if use_fallback else self.api_token
        if not core_tok:
            raise ConfigurationError("Recorded Future API token is required but not set.")

        return {
            "X-RFToken": core_tok,
            "Content-Type": "application/json",
        }


    def _compute_backoff(self, backoff: float, attempt: int) -> float:
        """Compute bounded exponential backoff with multiplicative jitter."""
        base = min(max(backoff, 0.0) * (2**attempt), 60.0)
        return base * _rf_random_uniform(0.75, 1.25)


    def _wait_backoff(self, delay: float) -> bool:
        """Sleep for retry backoff; returns True if cancelled via stop_event."""
        if self._stop_event is None:
            _rf_sleep(delay)
            return False
        return self._stop_event.wait(delay)


    def _request(
        self,
        method: str,
        endpoint: str,
        json_data: dict[str, Any] | list[Any] | None = None,
        params: dict[str, Any] | None = None,
        retries: int = 5,
        backoff: float | None = None,
        is_sandbox: bool = False,
        *,
        headers_extra: dict[str, str] | None = None,
        base_url_override: str | None = None,
        timeout: float | None = None,
        raise_on_error: bool = True,
        auth: tuple[str, str] | None = None,
        auth_mode: str | None = None,
    ) -> requests.Response:
        """Execute an HTTP request with retry/backoff and structured error handling."""
        mode = auth_mode or ("sandbox" if is_sandbox else "core")
        if base_url_override:
            base = base_url_override.rstrip("/")
        elif mode == "sandbox":
            base = self.sandbox_base_url
        elif mode == "asi":
            base = self.asi_base_url
        elif mode == "pfi":
            base = self.pfi_base_url
        elif mode == "riskrecon":
            base = self.riskrecon_base_url
        else:
            base = self.core_base_url

        from soclens.platform.api_access import (
            classify_rf_endpoint_capability,
            is_permanent_access_denial,
        )

        cap_key = (
            classify_rf_endpoint_capability(endpoint, auth_mode=mode)
            or f"ep:{str(endpoint or '').split('?', 1)[0].lower()}"
        )
        has_fallback = self._has_fallback_for_mode(mode)
        with self._cap_lock:
            use_fallback = bool(has_fallback and cap_key in self._personal_denied_caps)

        url = f"{base}{endpoint}"
        headers = self._get_headers(
            is_sandbox=is_sandbox, auth_mode=auth_mode, use_fallback=use_fallback
        )
        if headers_extra:
            headers.update(headers_extra)

        req_auth: tuple[str, str] | None = auth
        if req_auth is None and mode == "taxii2":
            taxii_tok = self.fallback_api_token if use_fallback else self.api_token
            if not taxii_tok:
                raise ConfigurationError("Recorded Future API token is required for TAXII 2.1.")
            req_auth = ("", taxii_tok)

        max_attempts = max(1, retries)
        effective_backoff = self.retry_backoff if backoff is None else backoff
        req_timeout = self.timeout if timeout is None else timeout

        for attempt in range(max_attempts):
            if self._stop_event is not None and self._stop_event.is_set():
                raise RecordedFutureAPIError(
                    None,
                    f"Request cancelled for {endpoint}",
                    reason="cancelled",
                    endpoint=endpoint,
                )
            try:
                req_kwargs: dict[str, Any] = {
                    "method": method,
                    "url": url,
                    "headers": headers,
                    "json": json_data,
                    "params": params,
                    "timeout": req_timeout,
                    "verify": self.verify_ssl,
                }
                if req_auth is not None:
                    req_kwargs["auth"] = req_auth
                response = self.session.request(**req_kwargs)
            except requests.exceptions.SSLError as exc:
                logger.error("SSL error on %s %s: %s", method, url, exc)
                self._persist_error_record(
                    {
                        "endpoint": endpoint,
                        "method": method,
                        "status_code": None,
                        "trace_id": None,
                        "message": str(exc),
                        "reason": "ssl_error",
                        "category": "ssl_error",
                    }
                )
                raise RecordedFutureAPIError(
                    None,
                    (
                        f"SSL certificate verification failed on {endpoint}: {exc}. "
                        "If behind an internal/corporate proxy, pass --insecure / -k, "
                        "set RF_VERIFY_SSL=false (or RF_INSECURE_SSL=true), "
                        "or configure a CA bundle via --ca-bundle / RF_CA_BUNDLE."
                    ),
                    reason="ssl_error",
                    endpoint=endpoint,
                ) from exc
            except requests.exceptions.RequestException as exc:
                logger.error("Network error on %s %s: %s", method, url, exc)
                if attempt < max_attempts - 1:
                    delay = self._compute_backoff(effective_backoff, attempt)
                    if self._wait_backoff(delay):
                        raise RecordedFutureAPIError(
                            None,
                            f"Request cancelled for {endpoint}",
                            reason="cancelled",
                            endpoint=endpoint,
                        ) from exc
                    continue

                self._persist_error_record(
                    {
                        "endpoint": endpoint,
                        "method": method,
                        "status_code": None,
                        "trace_id": None,
                        "message": str(exc),
                        "reason": "network_error",
                        "category": "network_error",
                    }
                )
                raise RecordedFutureAPIError(
                    None,
                    f"Network error on {endpoint}: {exc}",
                    reason="network_error",
                    endpoint=endpoint,
                ) from exc

            status_code = response.status_code

            if (
                not use_fallback
                and has_fallback
                and status_code in (401, 403)
                and is_permanent_access_denial(
                    status_code,
                    message=str(getattr(response, "text", "") or "")[:500],
                )
            ):
                with self._cap_lock:
                    self._personal_denied_caps.add(cap_key)
                use_fallback = True
                fb_headers = self._get_headers(
                    is_sandbox=is_sandbox, auth_mode=auth_mode, use_fallback=True
                )
                if headers_extra:
                    fb_headers.update(headers_extra)
                fb_auth = req_auth
                if auth is None and mode == "taxii2" and self.fallback_api_token:
                    fb_auth = ("", self.fallback_api_token)
                fb_kwargs: dict[str, Any] = {
                    "method": method,
                    "url": url,
                    "headers": fb_headers,
                    "json": json_data,
                    "params": params,
                    "timeout": req_timeout,
                    "verify": self.verify_ssl,
                }
                if fb_auth is not None:
                    fb_kwargs["auth"] = fb_auth
                logger.info(
                    "Personal RF key returned HTTP %d for %s (%s); falling back to Global RF key.",
                    status_code,
                    endpoint,
                    cap_key,
                )
                response = self.session.request(**fb_kwargs)
                status_code = response.status_code

            if status_code in self.RETRYABLE_STATUS_CODES:
                retry_after = (
                    parse_retry_after(getattr(response, "headers", None))
                    if status_code == 429
                    else None
                )
                if attempt < max_attempts - 1:
                    if status_code == 429:
                        self._log_api_error(endpoint, response, method=method)
                    if retry_after is not None:
                        delay = min(retry_after, 60.0)
                    else:
                        delay = self._compute_backoff(effective_backoff, attempt)
                    logger.warning(
                        "Retryable HTTP %s on %s %s (attempt %d/%d). Sleeping %.2fs...",
                        status_code,
                        method,
                        url,
                        attempt + 1,
                        max_attempts,
                        delay,
                    )
                    if self._wait_backoff(delay):
                        raise RecordedFutureAPIError(
                            None,
                            f"Request cancelled for {endpoint}",
                            reason="cancelled",
                            endpoint=endpoint,
                        )
                    continue

                meta = self._log_api_error(endpoint, response, method=method)
                if not raise_on_error:
                    return response
                if status_code == 429:
                    raise RecordedFutureRateLimitError(
                        status_code=429,
                        message=meta["message"],
                        trace_id=meta["trace_id"],
                        retry_after=retry_after,
                        reason=meta["reason"],
                        payload=meta["payload"],
                        endpoint=endpoint,
                    )
                raise RecordedFutureAPIError(
                    status_code=status_code,
                    message=meta["message"],
                    trace_id=meta["trace_id"],
                    reason=meta["reason"],
                    payload=meta["payload"],
                    endpoint=endpoint,
                )

            if status_code >= 400:
                meta = self._log_api_error(endpoint, response, method=method)
                if not raise_on_error:
                    return response
                if status_code in (401, 403):
                    perm = (
                        "unauthorized"
                        if status_code == 401
                        else classify_403_permission(
                            meta["message"], meta["reason"], meta["payload"]
                        )
                    )
                    raise RecordedFutureAuthError(
                        status_code=status_code,
                        message=meta["message"],
                        trace_id=meta["trace_id"],
                        permission_type=perm,
                        reason=meta["reason"],
                        payload=meta["payload"],
                        endpoint=endpoint,
                    )
                raise RecordedFutureAPIError(
                    status_code=status_code,
                    message=meta["message"],
                    trace_id=meta["trace_id"],
                    reason=meta["reason"],
                    payload=meta["payload"],
                    endpoint=endpoint,
                )

            return response

        raise RecordedFutureAPIError(None, f"Request to {endpoint} failed", endpoint=endpoint)


    def _persist_error_record(self, entry: dict[str, Any]) -> None:
        """Persist error telemetry to JSONL without masking original API errors."""
        try:
            record_api_error(entry, log_dir=self.error_log_dir)
        except OSError as exc:
            logger.debug("Could not write rf_api_errors.jsonl: %s", exc)


    def _log_api_error(
        self,
        endpoint: str,
        response: requests.Response,
        method: str = "UNKNOWN",
    ) -> dict[str, Any]:
        """Parse and log API errors across all RF payload schemas and persist traceId."""
        headers = getattr(response, "headers", None)
        header_trace_id: str | None = None
        if isinstance(headers, Mapping):
            for key, value in headers.items():
                if isinstance(key, str) and key.lower() in ("trace-id", "x-trace-id"):
                    if isinstance(value, str) and value.strip():
                        header_trace_id = value.strip()
                        break

        status_code = getattr(response, "status_code", None)
        msg = "Unknown error"
        reason = "N/A"
        trace_id: str | None = header_trace_id
        payload: Any = None
        category = "api_error"

        try:
            error_data = response.json()
            if isinstance(error_data, dict):
                payload = error_data
                trace_raw = error_data.get("traceId") or error_data.get("trace_id")
                if isinstance(trace_raw, str) and trace_raw.strip():
                    trace_id = trace_raw.strip()

                err_field = error_data.get("error")
                status_field = error_data.get("status")
                detail_field = error_data.get("detail")

                if isinstance(err_field, dict):
                    # Connect v2: {"error": {"status": ..., "message": ..., "reason": ...}, "traceId": "..."}
                    category = "connect_v2"
                    msg = str(err_field.get("message") or error_data.get("message") or msg)
                    reason = str(err_field.get("reason") or "N/A")
                elif isinstance(err_field, str):
                    # Sandbox v0: {"error": "BAD_REQUEST", "message": "..."}
                    category = "sandbox_v0"
                    reason = err_field
                    msg = str(error_data.get("message") or err_field)
                elif isinstance(status_field, dict):
                    # Playbook Alerts / Cases: {"status": {"status_code": "Error", "status_message": "..."}}
                    category = "playbook_or_case"
                    reason = str(status_field.get("status_code") or "Error")
                    msg = str(
                        status_field.get("status_message")
                        or error_data.get("message")
                        or reason
                    )
                elif isinstance(detail_field, list) and detail_field:
                    # ASI validation error: {"detail": [{"loc": ..., "msg": ..., "type": ...}]}
                    category = "validation_detail"
                    first = detail_field[0]
                    if isinstance(first, dict):
                        msg = str(first.get("msg") or first)
                        reason = str(first.get("type") or "validation_error")
                    else:
                        msg = str(first)
                elif isinstance(detail_field, str) and detail_field.strip():
                    category = "validation_detail"
                    msg = detail_field.strip()
                    reason = str(
                        error_data.get("reason")
                        or error_data.get("status_code")
                        or "N/A"
                    )
                else:
                    # Lists, Detection Rules, Entity Match, Identity, Links, Playbook PUT
                    category = "core_flat"
                    msg = str(
                        error_data.get("message")
                        or error_data.get("status_message")
                        or msg
                    )
                    reason = str(
                        error_data.get("reason")
                        or error_data.get("status_code")
                        or "N/A"
                    )
            elif isinstance(error_data, (list, str, int, float, bool)):
                payload = error_data
                msg = str(error_data)
            else:
                text_body = getattr(response, "text", None)
                if isinstance(text_body, str) and text_body.strip():
                    msg = text_body.strip()[:500]
        except (ValueError, TypeError):
            text_body = getattr(response, "text", None)
            if isinstance(text_body, str) and text_body.strip():
                msg = text_body.strip()[:500]

        self.last_trace_id = trace_id
        logger.error(
            "API Error on %s (HTTP %s): Message: '%s', Reason: '%s', Trace ID: %s",
            endpoint,
            status_code,
            msg,
            reason,
            trace_id or "N/A",
        )

        from soclens.platform.api_access import credential_fingerprint

        if category == "sandbox_v0":
            cred_fp = credential_fingerprint(self.sandbox_token or self.api_token)
        elif category == "asi":
            cred_fp = credential_fingerprint(self.asi_api_key)
        elif category == "pfi":
            cred_fp = credential_fingerprint(self.pfi_token or self.api_token)
        elif category == "riskrecon":
            cred_fp = credential_fingerprint(self.riskrecon_token)
        else:
            cred_fp = credential_fingerprint(self.api_token)

        self._persist_error_record(
            {
                "endpoint": endpoint,
                "method": method,
                "status_code": status_code,
                "trace_id": trace_id,
                "message": msg,
                "reason": reason,
                "category": category,
                "credential_fp": cred_fp,
            }
        )

        return {
            "status_code": status_code,
            "message": msg,
            "reason": reason,
            "trace_id": trace_id,
            "payload": payload,
            "category": category,
        }


    def _json_or_raise(self, response: requests.Response, endpoint: str) -> Any:
        """Decode JSON from a successful response or raise RecordedFutureAPIError."""
        try:
            return response.json()
        except (ValueError, TypeError) as exc:
            raise RecordedFutureAPIError(
                status_code=getattr(response, "status_code", None),
                message=f"Invalid JSON payload returned from {endpoint}: {exc}",
                reason="invalid_json",
                endpoint=endpoint,
            ) from exc


    def _build_entity_ref(
        self,
        entity_type: str | None,
        entity_value: str,
        *,
        is_id: bool | None = None,
        resolve: bool = False,
    ) -> dict[str, str]:
        """Build a Watch List entity reference (``{"id": ...}`` or ``{"type", "name"}``)."""
        clean = entity_value.strip()
        if not clean:
            raise ValueError("Entity value cannot be empty.")

        if entity_type is None:
            return {"id": clean}

        raw_type = entity_type.strip()
        if not raw_type:
            return {"id": clean}

        norm_type = AUTO_RESOLVED_ENTITY_TYPES.get(raw_type.lower(), raw_type)
        if is_id is not None:
            treat_as_id = is_id
        elif resolve:
            lower = clean.lower()
            treat_as_id = (
                not lower.startswith(("http://", "https://"))
                and lower.startswith(RF_ID_PREFIXES)
            )
        else:
            treat_as_id = _is_rf_entity_id(norm_type, clean)
        if treat_as_id:
            return {"id": clean}

        if resolve and norm_type.lower() not in AUTO_RESOLVED_ENTITY_TYPES:
            matches = self.entity_match(clean, types=[norm_type], limit=1)
            if not matches:
                raise RecordedFutureAPIError(
                    404,
                    f"Could not resolve {norm_type} '{clean}' via Entity Match",
                    reason="entity_not_found",
                    endpoint="/entity-match/match",
                )
            return {"id": str(matches[0]["id"])}

        return {"type": norm_type, "name": clean}


    def _warn_if_near_capacity(self, size: int, list_id: str) -> None:
        """Emit a warning when a Watch List approaches or reaches the 1,000-entity cap."""
        if size >= WATCHLIST_DEFAULT_LIMIT:
            logger.warning(
                "Watchlist '%s' has %d entities (>= %d default limit); "
                "additional adds may be rejected by Recorded Future.",
                list_id,
                size,
                WATCHLIST_DEFAULT_LIMIT,
            )
        elif size >= WATCHLIST_WARNING_THRESHOLD:
            logger.warning(
                "Watchlist '%s' has %d entities (approaching %d-entity default limit).",
                list_id,
                size,
                WATCHLIST_DEFAULT_LIMIT,
            )
