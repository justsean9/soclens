"""Shared HTTP retry, cancellation, OAuthCard token-exchange, and stream-filter base transport."""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from typing import Any

import requests
import urllib3

from soclens.core_config.config import LocalLLMConfig, cancellable_http_call
from soclens.platform.perf import compute_retry_delay

from .activity_parser import _StreamThinkSplitter
from .auth import CopilotTokenResolver
from .common import (
    _RETRYABLE_STATUS_CODES,
    _USER_AGENT,
    MICROSOFT_AUTH_REQUIRED_TAG,
    _extract_http_error,
)


class _BaseCopilotTransport:
    """Shared HTTP request, retry, and cancellation helpers for Copilot transports."""

    provider_name: str = "m365_copilot"

    def __init__(
        self,
        config: LocalLLMConfig,
        session: requests.Session,
        *,
        stop_event: threading.Event,
        max_retries: int = 2,
        backoff_base: float = 0.5,
        error_factory: Callable[..., Exception],
        connection_error_factory: Callable[..., Exception],
    ) -> None:
        self.config = config
        self.session = session
        self._stop_event = stop_event
        self.max_retries = max(0, int(max_retries))
        self.backoff_base = max(0.0, float(backoff_base))
        self._make_error = error_factory
        self._make_conn_error = connection_error_factory
        self.conversation_id: str | None = None

    def _acquire_token_for_oauth_card(
        self,
        token_resolver: CopilotTokenResolver,
        card: Mapping[str, Any],
        endpoint: str,
    ) -> str:
        conn_name = str(card.get("connection_name") or "default").strip() or "default"
        ex_uri = str(card.get("token_exchange_uri") or "").strip()
        signin_url = str(card.get("signin_url") or "").strip()
        if not token_resolver.can_supply_microsoft_token():
            url_hint = f" Sign-in URL: {signin_url}" if signin_url else ""
            raise self._make_error(
                f"{MICROSOFT_AUTH_REQUIRED_TAG} Copilot Studio requested Microsoft user authentication "
                f"(OAuth connection '{conn_name}'). Configure MS Copilot Auth Mode "
                "('entra_interactive', 'entra_device_code', 'entra_client_credentials', 'az_cli', or 'pac_cli') "
                "in Settings -> AI & LLM, or switch provider to 'copilot_studio' (Direct-to-Engine)."
                f"{url_hint}",
                provider=self.provider_name,
                endpoint=endpoint,
            )
        scope_override = (self.config.ms_oauth_scope or "").strip() or ex_uri or None
        return token_resolver.get_token(
            scope_override=scope_override,
            error_cls=lambda msg: self._make_error(
                msg, provider=self.provider_name, endpoint=endpoint
            ),
        )

    def _post_oauth_sas_token(self, sas_url: str, ms_token: str) -> None:
        resp = self._request(
            "POST",
            sas_url,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": _USER_AGENT,
            },
            json_payload={"token": ms_token},
        )
        resp.close()

    @staticmethod
    def _is_integrated_auth_channel_error(text: str) -> bool:
        low = (text or "").lower()
        return (
            "integrated authentication is not supported" in low
            or "integratedauthenticationnotsupported" in low
        )

    def _integrated_auth_error(self, detail: str, endpoint: str) -> Exception:
        return self._make_error(
            f"Copilot Studio reported: {detail.strip()} — "
            "Bot Framework Direct Line does not support 'Authenticate with Microsoft' directly. "
            "Either switch SOCLens provider to 'copilot_studio' (Direct-to-Engine, which natively "
            "supports 'Authenticate with Microsoft') OR set Copilot Studio Security -> Authentication "
            "to 'Authenticate manually' (Microsoft Entra ID v2 with SSO).",
            provider=self.provider_name,
            endpoint=endpoint,
        )

    def reset_conversation(self) -> None:
        self.conversation_id = None

    @staticmethod
    def _emit_callback(cb: Callable[[str], None] | None, text: str) -> None:
        if cb is None or not text:
            return
        try:
            cb(str(text))
        except Exception:
            pass

    def _emit_delta_with_think_filter(
        self,
        chunk: str,
        *,
        splitter: _StreamThinkSplitter,
        stream_callback: Callable[[str], None] | None,
        thinking_callback: Callable[[str], None] | None,
        seen_thinking: set[str] | None = None,
        thinking_acc: list[str] | None = None,
    ) -> str:
        vis, think = splitter.feed(chunk)
        if think:
            if seen_thinking is not None:
                t_clean = think.strip()
                if t_clean and t_clean not in seen_thinking:
                    seen_thinking.add(t_clean)
            if thinking_acc is not None:
                thinking_acc.append(think)
            self._emit_callback(thinking_callback, think)
        if vis and stream_callback is not None:
            self._emit_callback(stream_callback, vis)
        return vis

    def _flush_think_filter(
        self,
        *,
        splitter: _StreamThinkSplitter,
        stream_callback: Callable[[str], None] | None,
        thinking_callback: Callable[[str], None] | None,
        thinking_acc: list[str] | None = None,
    ) -> str:
        vis, think = splitter.flush()
        if think:
            if thinking_acc is not None:
                thinking_acc.append(think)
            self._emit_callback(thinking_callback, think)
        if vis and stream_callback is not None:
            self._emit_callback(stream_callback, vis)
        return vis

    def _check_cancelled(self, endpoint: str) -> None:
        if self._stop_event.is_set():
            raise self._make_error(
                f"{self.provider_name} request cancelled.",
                provider=self.provider_name,
                endpoint=endpoint,
            )

    def _wait_or_cancel(self, seconds: float, endpoint: str) -> None:
        if seconds <= 0:
            self._check_cancelled(endpoint)
            return
        if self._stop_event.wait(seconds):
            raise self._make_error(
                f"{self.provider_name} request cancelled.",
                provider=self.provider_name,
                endpoint=endpoint,
            )

    def _request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        json_payload: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
        stream: bool = False,
        timeout: float | None = None,
    ) -> requests.Response:
        eff_timeout = self.config.timeout if timeout is None else timeout
        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            self._check_cancelled(url)
            try:
                with cancellable_http_call(self._stop_event):
                    response = self.session.request(
                        method=method,
                        url=url,
                        headers=headers,
                        json=json_payload,
                        params=params,
                        timeout=eff_timeout,
                        verify=self.config.verify_ssl,
                        stream=stream,
                    )
            except (requests.ConnectionError, requests.Timeout, OSError) as exc:
                self._check_cancelled(url)
                last_exc = exc
                if attempt < self.max_retries:
                    delay = compute_retry_delay(self.backoff_base, attempt)
                    self._wait_or_cancel(delay, url)
                    continue
                raise self._make_conn_error(
                    f"Failed to connect to {self.provider_name} at {url}: {exc}",
                    provider=self.provider_name,
                    endpoint=url,
                ) from exc
            except (requests.RequestException, urllib3.exceptions.HTTPError) as exc:
                self._check_cancelled(url)
                raise self._make_error(
                    f"{self.provider_name} HTTP error ({url}): {exc}",
                    provider=self.provider_name,
                    endpoint=url,
                ) from exc

            if response.status_code in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                delay = compute_retry_delay(
                    self.backoff_base,
                    attempt,
                    headers=getattr(response, "headers", None),
                )
                response.close()
                self._wait_or_cancel(delay, url)
                continue

            if response.status_code >= 400:
                try:
                    with cancellable_http_call(self._stop_event, response=response):
                        detail = _extract_http_error(response)
                except Exception:
                    self._check_cancelled(url)
                    detail = f"HTTP {response.status_code}"
                status = response.status_code
                response.close()
                self._check_cancelled(url)
                hint = ""
                if status == 401:
                    hint = " (Token expired or invalid — refresh your Copilot token.)"
                elif status == 403:
                    hint = (
                        " (Access denied — check your M365 Copilot license / Graph consent "
                        "or Security Copilot RBAC role.)"
                    )
                raise self._make_error(
                    f"{self.provider_name} HTTP {status}: {detail}{hint}",
                    status_code=status,
                    provider=self.provider_name,
                    endpoint=url,
                )
            return response

        raise self._make_conn_error(
            f"Failed to connect to {self.provider_name} at {url}: {last_exc}",
            provider=self.provider_name,
            endpoint=url,
        )

    def _request_with_token_retry(
        self,
        method: str,
        url: str,
        *,
        headers_fn: Callable[[bool], dict[str, str]],
        token_resolver: CopilotTokenResolver,
        auth_active: bool = True,
        json_payload: dict[str, Any] | None = None,
        stream: bool = False,
        timeout: float | None = None,
    ) -> requests.Response:
        """Issue request and retry once with ``force_refresh=True`` on HTTP 401 for Entra MSAL modes."""
        self._check_cancelled(url)
        try:
            with cancellable_http_call(self._stop_event):
                req_headers = headers_fn(False)
            self._check_cancelled(url)
            return self._request(
                method,
                url,
                headers=req_headers,
                json_payload=json_payload,
                stream=stream,
                timeout=timeout,
            )
        except Exception as exc:
            self._check_cancelled(url)
            if (
                auth_active
                and getattr(exc, "status_code", None) == 401
                and token_resolver.auth_mode
                in ("entra_interactive", "entra_device_code", "entra_client_credentials")
            ):
                with cancellable_http_call(self._stop_event):
                    retry_headers = headers_fn(True)
                self._check_cancelled(url)
                return self._request(
                    method,
                    url,
                    headers=retry_headers,
                    json_payload=json_payload,
                    stream=stream,
                    timeout=timeout,
                )
            raise
