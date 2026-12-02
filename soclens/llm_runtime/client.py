"""Multi-provider synchronous & streaming LLM client (Ollama, OpenAI, Gemini, Copilot)."""

from __future__ import annotations

import inspect
import json
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import quote

import requests
import urllib3

from soclens.agent.audit import (
    append_standalone_llm_transcript,
    is_in_orchestrator_transcript_scope,
    redact_sensitive_data,
)
from soclens.copilot_runtime import (
    CopilotDirectLineTransport,
    CopilotStudioD2ETransport,
    M365CopilotTransport,
    SecurityCopilotTransport,
)
from soclens.core_config.config import (
    COPILOT_LLM_PROVIDERS,
    DEFAULT_GEMINI_MODEL,
    SUPPORTED_LLM_PROVIDERS,
    AbortableHTTPAdapter,
    ConfigurationError,
    ConfiguredSession,
    CopilotAgentPreset,
    LocalLLMConfig,
    PivotPayload,
    _clean_optional_str,
    cancellable_http_call,
    get_local_llm_config,
    is_copilot_d2e_url,
    normalize_llm_model_name,
    parse_ssl_verify,
    suppress_insecure_ssl_warnings,
)
from soclens.platform.perf import compute_retry_delay

from .errors_templates import (
    _RETRYABLE_STATUS_CODES,
    SOC_PROMPT_TEMPLATES,
    LocalLLMConfigError,
    LocalLLMConnectionError,
    LocalLLMError,
    _extract_error_detail,
    logger,
)
from .gemini_mixin import LLMGeminiCodecMixin
from .stream_mixin import LLMStreamConsumerMixin
from .thinking_context import (
    _extract_think_tags,
    build_copilot_prompt,
    compact_copilot_context_text,
    format_llm_copilot_context,
)


class LocalLLMClient(LLMGeminiCodecMixin, LLMStreamConsumerMixin):
    """Synchronous + streaming LLM client for Ollama, OpenAI-compatible, Gemini, and Copilot."""

    def __init__(
        self,
        config: LocalLLMConfig | None = None,
        *,
        provider: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        api_key: str | None = None,
        timeout: float | str | None = None,
        verify_ssl: bool | str | Path | None = None,
        temperature: float | str | None = None,
        max_tokens: int | str | None = None,
        ms_auth_mode: str | None = None,
        ms_bearer_token: str | None = None,
        ms_graph_base_url: str | None = None,
        ms_web_grounding: bool | str | None = None,
        ms_directline_url: str | None = None,
        ms_token_endpoint: str | None = None,
        ms_directline_secret: str | None = None,
        ms_security_workspace: str | None = None,
        ms_security_poll_interval: float | str | None = None,
        ms_tenant_id: str | None = None,
        ms_client_id: str | None = None,
        ms_client_secret: str | None = None,
        ms_client_cert_path: str | None = None,
        ms_account: str | None = None,
        ms_oauth_scope: str | None = None,
        ms_authority_host: str | None = None,
        ms_d2e_url: str | None = None,
        ms_environment_id: str | None = None,
        ms_agent_schema: str | None = None,
        ms_directline_user_id: str | None = None,
        agent_name: str | None = None,
        conversation_id: str | None = None,
        conversation_token: str | None = None,
        watermark: str | None = None,
        max_retries: int = 2,
        backoff_base: float = 0.5,
        stop_event: threading.Event | None = None,
        session: requests.Session | None = None,
    ) -> None:
        try:
            if config is not None:
                has_overrides = any(
                    v is not None
                    for v in (
                        provider,
                        base_url,
                        model,
                        api_key,
                        timeout,
                        verify_ssl,
                        temperature,
                        max_tokens,
                        ms_auth_mode,
                        ms_bearer_token,
                        ms_graph_base_url,
                        ms_web_grounding,
                        ms_directline_url,
                        ms_token_endpoint,
                        ms_directline_secret,
                        ms_security_workspace,
                        ms_security_poll_interval,
                        ms_tenant_id,
                        ms_client_id,
                        ms_client_secret,
                        ms_client_cert_path,
                        ms_account,
                        ms_oauth_scope,
                        ms_authority_host,
                        ms_d2e_url,
                        ms_environment_id,
                        ms_agent_schema,
                        ms_directline_user_id,
                    )
                )
                if has_overrides:
                    self.config = get_local_llm_config(
                        provider=provider if provider is not None else config.provider,
                        base_url=base_url if base_url is not None else config.base_url,
                        model=normalize_llm_model_name(model) or normalize_llm_model_name(config.model),
                        api_key=api_key if api_key is not None else config.api_key,
                        timeout=timeout if timeout is not None else config.timeout,
                        verify_ssl=verify_ssl if verify_ssl is not None else config.verify_ssl,
                        temperature=temperature if temperature is not None else config.temperature,
                        max_tokens=max_tokens if max_tokens is not None else config.max_tokens,
                        ms_auth_mode=ms_auth_mode if ms_auth_mode is not None else config.ms_auth_mode,
                        ms_bearer_token=(
                            ms_bearer_token if ms_bearer_token is not None else config.ms_bearer_token
                        ),
                        ms_graph_base_url=(
                            ms_graph_base_url
                            if ms_graph_base_url is not None
                            else config.ms_graph_base_url
                        ),
                        ms_web_grounding=(
                            ms_web_grounding
                            if ms_web_grounding is not None
                            else config.ms_web_grounding
                        ),
                        ms_directline_url=(
                            ms_directline_url
                            if ms_directline_url is not None
                            else config.ms_directline_url
                        ),
                        ms_token_endpoint=(
                            ms_token_endpoint
                            if ms_token_endpoint is not None
                            else config.ms_token_endpoint
                        ),
                        ms_directline_secret=(
                            ms_directline_secret
                            if ms_directline_secret is not None
                            else config.ms_directline_secret
                        ),
                        ms_security_workspace=(
                            ms_security_workspace
                            if ms_security_workspace is not None
                            else config.ms_security_workspace
                        ),
                        ms_security_poll_interval=(
                            ms_security_poll_interval
                            if ms_security_poll_interval is not None
                            else config.ms_security_poll_interval
                        ),
                        ms_tenant_id=ms_tenant_id if ms_tenant_id is not None else config.ms_tenant_id,
                        ms_client_id=ms_client_id if ms_client_id is not None else config.ms_client_id,
                        ms_client_secret=(
                            ms_client_secret
                            if ms_client_secret is not None
                            else config.ms_client_secret
                        ),
                        ms_client_cert_path=(
                            ms_client_cert_path
                            if ms_client_cert_path is not None
                            else config.ms_client_cert_path
                        ),
                        ms_account=ms_account if ms_account is not None else config.ms_account,
                        ms_oauth_scope=(
                            ms_oauth_scope if ms_oauth_scope is not None else config.ms_oauth_scope
                        ),
                        ms_authority_host=(
                            ms_authority_host
                            if ms_authority_host is not None
                            else config.ms_authority_host
                        ),
                        ms_d2e_url=ms_d2e_url if ms_d2e_url is not None else config.ms_d2e_url,
                        ms_environment_id=(
                            ms_environment_id
                            if ms_environment_id is not None
                            else config.ms_environment_id
                        ),
                        ms_agent_schema=(
                            ms_agent_schema if ms_agent_schema is not None else config.ms_agent_schema
                        ),
                        ms_directline_user_id=(
                            ms_directline_user_id
                            if ms_directline_user_id is not None
                            else config.ms_directline_user_id
                        ),
                        agent_presets=config.agent_presets,
                    )
                else:
                    self.config = config
            else:
                self.config = get_local_llm_config(
                    provider=provider,
                    base_url=base_url,
                    model=model,
                    api_key=api_key,
                    timeout=timeout,
                    verify_ssl=verify_ssl,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    ms_auth_mode=ms_auth_mode,
                    ms_bearer_token=ms_bearer_token,
                    ms_graph_base_url=ms_graph_base_url,
                    ms_web_grounding=ms_web_grounding,
                    ms_directline_url=ms_directline_url,
                    ms_token_endpoint=ms_token_endpoint,
                    ms_directline_secret=ms_directline_secret,
                    ms_security_workspace=ms_security_workspace,
                    ms_security_poll_interval=ms_security_poll_interval,
                    ms_tenant_id=ms_tenant_id,
                    ms_client_id=ms_client_id,
                    ms_client_secret=ms_client_secret,
                    ms_client_cert_path=ms_client_cert_path,
                    ms_account=ms_account,
                    ms_oauth_scope=ms_oauth_scope,
                    ms_authority_host=ms_authority_host,
                    ms_d2e_url=ms_d2e_url,
                    ms_environment_id=ms_environment_id,
                    ms_agent_schema=ms_agent_schema,
                    ms_directline_user_id=ms_directline_user_id,
                )
        except ConfigurationError as exc:
            raise LocalLLMConfigError(str(exc)) from exc

        if self.config.model is not None and normalize_llm_model_name(self.config.model) is None:
            self.config = replace(
                self.config,
                model=DEFAULT_GEMINI_MODEL if self.config.provider == "gemini" else None,
            )

        # Apply named agent preset if agent_name or model matches a configured preset
        target_agent = (agent_name or "").strip() or (
            normalize_llm_model_name(self.config.model) or ""
        )
        matched_preset = self._find_agent_preset(target_agent) if target_agent else None
        if matched_preset is not None and (
            agent_name is not None or self.config.provider in COPILOT_LLM_PROVIDERS
        ):
            self.config = self._apply_agent_preset(self.config, matched_preset)

        self.max_retries = max(0, int(max_retries))
        self.backoff_base = max(0.0, float(backoff_base))
        self._owns_stop_event = stop_event is None
        self._stop_event = stop_event if stop_event is not None else threading.Event()
        self._owns_session = session is None
        self._ephemeral_for_orchestrator: bool = False
        self._initial_conversation_id = (conversation_id or "").strip() or None
        self._initial_conversation_token = (conversation_token or "").strip() or None
        self._initial_watermark = (watermark or "").strip() or None
        self._copilot_transport: (
            M365CopilotTransport
            | CopilotStudioD2ETransport
            | CopilotDirectLineTransport
            | SecurityCopilotTransport
            | None
        ) = None

        if session is not None:
            self.session = session
        else:
            self.session = ConfiguredSession()
            adapter = AbortableHTTPAdapter(pool_connections=4, pool_maxsize=8)
            self.session.mount("http://", adapter)
            self.session.mount("https://", adapter)

        self.session.verify = self.config.verify_ssl
        if self.config.verify_ssl is False:
            suppress_insecure_ssl_warnings()


    def _find_agent_preset(self, name: str) -> CopilotAgentPreset | None:
        needle = name.strip().lower()
        if not needle:
            return None
        for preset in self.config.agent_presets:
            if preset.name.strip().lower() == needle:
                return preset
        return None


    @staticmethod
    def _apply_agent_preset(cfg: LocalLLMConfig, preset: CopilotAgentPreset) -> LocalLLMConfig:
        return get_local_llm_config(
            provider=preset.provider,
            base_url=preset.base_url or cfg.base_url,
            model=preset.model or preset.name,
            api_key=cfg.api_key,
            timeout=cfg.timeout,
            verify_ssl=cfg.verify_ssl,
            temperature=cfg.temperature,
            max_tokens=cfg.max_tokens,
            ms_auth_mode=preset.auth_mode or cfg.ms_auth_mode,
            ms_bearer_token=preset.bearer_token or cfg.ms_bearer_token,
            ms_graph_base_url=cfg.ms_graph_base_url,
            ms_web_grounding=(
                preset.web_grounding if preset.web_grounding is not None else cfg.ms_web_grounding
            ),
            ms_directline_url=cfg.ms_directline_url,
            ms_token_endpoint=preset.token_endpoint or cfg.ms_token_endpoint,
            ms_directline_secret=preset.directline_secret or cfg.ms_directline_secret,
            ms_security_workspace=preset.workspace or cfg.ms_security_workspace,
            ms_security_poll_interval=cfg.ms_security_poll_interval,
            ms_tenant_id=preset.tenant_id or cfg.ms_tenant_id,
            ms_client_id=preset.client_id or cfg.ms_client_id,
            ms_client_secret=preset.client_secret or cfg.ms_client_secret,
            ms_client_cert_path=preset.client_cert_path or cfg.ms_client_cert_path,
            ms_account=preset.account or cfg.ms_account,
            ms_oauth_scope=preset.oauth_scope or cfg.ms_oauth_scope,
            ms_authority_host=preset.authority_host or cfg.ms_authority_host,
            ms_d2e_url=preset.d2e_url or cfg.ms_d2e_url,
            ms_environment_id=preset.environment_id or cfg.ms_environment_id,
            ms_agent_schema=preset.agent_schema or cfg.ms_agent_schema,
            ms_directline_user_id=preset.directline_user_id or cfg.ms_directline_user_id,
            agent_presets=cfg.agent_presets,
        )


    @property
    def is_copilot_provider(self) -> bool:
        return self.config.provider in COPILOT_LLM_PROVIDERS


    @property
    def conversation_id(self) -> str | None:
        if self._copilot_transport is not None:
            return self._copilot_transport.conversation_id
        return self._initial_conversation_id


    @property
    def conversation_token(self) -> str | None:
        if self._copilot_transport is not None:
            return getattr(self._copilot_transport, "conversation_token", None)
        return self._initial_conversation_token


    @property
    def watermark(self) -> str | None:
        if self._copilot_transport is not None:
            return getattr(self._copilot_transport, "watermark", None)
        return self._initial_watermark


    def reset_conversation(self) -> None:
        """Reset server-side Copilot / Security Copilot conversation state."""
        self._initial_conversation_id = None
        self._initial_conversation_token = None
        self._initial_watermark = None
        if self._copilot_transport is not None:
            self._copilot_transport.reset_conversation()


    def set_verify_ssl(self, verify_ssl: bool | str) -> bool | str:
        """Update SSL verification mode for both standard LLM and Copilot transports."""
        target: bool | str = parse_ssl_verify(verify_ssl, default=True)
        self.config = replace(self.config, verify_ssl=target)
        if hasattr(self.session, "verify"):
            self.session.verify = target
        if self._copilot_transport is not None:
            self._copilot_transport.config = self.config
        if target is False:
            suppress_insecure_ssl_warnings()
        return target


    def _get_copilot_transport(
        self,
    ) -> (
        M365CopilotTransport
        | CopilotStudioD2ETransport
        | CopilotDirectLineTransport
        | SecurityCopilotTransport
    ):
        if self._copilot_transport is not None:
            return self._copilot_transport
        common_kwargs: dict[str, Any] = {
            "stop_event": self._stop_event,
            "max_retries": self.max_retries,
            "backoff_base": self.backoff_base,
            "error_factory": LocalLLMError,
            "connection_error_factory": LocalLLMConnectionError,
        }
        is_d2e = self.config.provider == "copilot_studio" or (
            self.config.provider == "copilot_directline"
            and (
                is_copilot_d2e_url(self.config.base_url)
                or is_copilot_d2e_url(self.config.ms_token_endpoint)
            )
        )
        if self.config.provider == "m365_copilot":
            transport: (
                M365CopilotTransport
                | CopilotStudioD2ETransport
                | CopilotDirectLineTransport
                | SecurityCopilotTransport
            ) = M365CopilotTransport(self.config, self.session, **common_kwargs)
        elif is_d2e:
            transport = CopilotStudioD2ETransport(self.config, self.session, **common_kwargs)
        elif self.config.provider == "copilot_directline":
            transport = CopilotDirectLineTransport(
                self.config,
                self.session,
                conversation_token=self._initial_conversation_token,
                watermark=self._initial_watermark,
                **common_kwargs,
            )
        elif self.config.provider == "security_copilot":
            transport = SecurityCopilotTransport(self.config, self.session, **common_kwargs)
        else:
            raise LocalLLMConfigError(
                f"Provider '{self.config.provider}' is not a Microsoft Copilot provider."
            )
        if self._initial_conversation_id:
            transport.conversation_id = self._initial_conversation_id
        self._copilot_transport = transport
        return transport


    def __enter__(self) -> LocalLLMClient:
        return self


    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()


    def close(self) -> None:
        """Close the underlying HTTP session if owned by this client."""
        if self._owns_session:
            self.session.close()


    @property
    def provider(self) -> str:
        return self.config.provider


    @property
    def base_url(self) -> str:
        return self.config.base_url


    @property
    def model(self) -> str | None:
        return self.config.model


    def _build_headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if self.config.provider == "openai" and self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        elif self.config.provider == "gemini" and self.config.api_key:
            headers["x-goog-api-key"] = self.config.api_key
        return headers


    def _endpoint_url(self, kind: str, *, model: str | None = None) -> str:
        base = self.config.base_url.rstrip("/")
        if self.config.provider == "ollama":
            if kind == "models":
                return f"{base}/api/tags"
            if kind == "chat":
                return f"{base}/api/chat"
            raise LocalLLMConfigError(f"Unknown endpoint kind: {kind}")

        if self.config.provider == "gemini":
            if base.lower().endswith("/models"):
                base = base[: -len("/models")].rstrip("/")
            low = base.lower()
            has_ver = (
                low.endswith("/v1beta")
                or "/v1beta/" in low
                or low.endswith("/v1")
                or "/v1/" in low
            )
            prefix = "" if has_ver else "/v1beta"
            if kind == "models":
                return f"{base}{prefix}/models"
            model_id = self._normalize_gemini_model_id(model or self.config.model or "")
            if not model_id:
                raise LocalLLMConfigError(
                    "No Gemini model specified. Set RF_LLM_MODEL / GEMINI_MODEL or pass model explicitly."
                )
            encoded_model = quote(model_id, safe=".-_:")
            if kind == "chat":
                return f"{base}{prefix}/models/{encoded_model}:generateContent"
            if kind == "chat_stream":
                return f"{base}{prefix}/models/{encoded_model}:streamGenerateContent?alt=sse"
            raise LocalLLMConfigError(f"Unknown endpoint kind: {kind}")

        # OpenAI-compatible endpoints: avoid duplicating /v1 if base_url already includes it
        for suffix in ("/chat/completions", "/models"):
            if base.lower().endswith(suffix):
                base = base[: -len(suffix)].rstrip("/")
                break
        has_v1 = base.lower().endswith("/v1") or "/v1/" in base.lower()
        prefix = "" if has_v1 else "/v1"
        if kind == "models":
            return f"{base}{prefix}/models"
        if kind == "chat":
            return f"{base}{prefix}/chat/completions"
        raise LocalLLMConfigError(f"Unknown endpoint kind: {kind}")


    def _check_cancelled(self, endpoint: str) -> None:
        if self._stop_event.is_set():
            raise LocalLLMError(
                "Local LLM request cancelled.",
                provider=self.config.provider,
                endpoint=endpoint,
            )


    def _sleep_backoff(
        self,
        attempt: int,
        endpoint: str,
        *,
        headers: Mapping[str, Any] | None = None,
    ) -> None:
        delay = compute_retry_delay(self.backoff_base, attempt, headers=headers)
        if delay <= 0:
            self._check_cancelled(endpoint)
            return
        if self._stop_event.wait(delay):
            raise LocalLLMError(
                "Local LLM request cancelled.",
                provider=self.config.provider,
                endpoint=endpoint,
            )


    def _request(
        self,
        method: str,
        url: str,
        *,
        json_payload: dict[str, Any] | None = None,
        stream: bool = False,
        timeout: float | None = None,
        status_callback: Callable[[str], None] | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> requests.Response:
        eff_timeout = self.config.timeout if timeout is None else timeout
        headers = dict(self._build_headers())
        if extra_headers:
            headers.update(extra_headers)

        def _notify_status(msg: str) -> None:
            if status_callback is None or not msg:
                return
            try:
                status_callback(msg)
            except Exception:
                pass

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
                        timeout=eff_timeout,
                        verify=self.config.verify_ssl,
                        stream=stream,
                    )
            except (requests.ConnectionError, requests.Timeout, OSError) as exc:
                self._check_cancelled(url)
                last_exc = exc
                if attempt < self.max_retries:
                    _notify_status(
                        f"Retrying {self.config.provider} connection "
                        f"(attempt {attempt + 2}/{self.max_retries + 1})…"
                    )
                    logger.warning(
                        "Transient local LLM connection error (%s) on %s (attempt %d/%d); retrying",
                        exc,
                        url,
                        attempt + 1,
                        self.max_retries + 1,
                    )
                    self._sleep_backoff(attempt, url)
                    continue
                logger.error(
                    "Local LLM connection failed (%s %s): %s",
                    self.config.provider,
                    url,
                    redact_sensitive_data(str(exc)),
                )
                raise LocalLLMConnectionError(
                    f"Failed to connect to {self.config.provider} at {url}: {exc}",
                    provider=self.config.provider,
                    endpoint=url,
                ) from exc
            except (requests.RequestException, urllib3.exceptions.HTTPError) as exc:
                self._check_cancelled(url)
                logger.error(
                    "Local LLM HTTP request error (%s %s): %s",
                    self.config.provider,
                    url,
                    redact_sensitive_data(str(exc)),
                )
                raise LocalLLMError(
                    f"Local LLM HTTP request error ({url}): {exc}",
                    provider=self.config.provider,
                    endpoint=url,
                ) from exc

            if response.status_code in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                resp_headers = getattr(response, "headers", None)
                detail = _extract_error_detail(response)
                response.close()
                _notify_status(
                    f"Retrying {self.config.provider} HTTP {response.status_code} "
                    f"(attempt {attempt + 2}/{self.max_retries + 1})…"
                )
                logger.warning(
                    "Transient local LLM HTTP %d on %s (%s); retrying (%d/%d)",
                    response.status_code,
                    url,
                    detail,
                    attempt + 1,
                    self.max_retries + 1,
                )
                self._sleep_backoff(attempt, url, headers=resp_headers)
                continue

            if response.status_code >= 400:
                detail = _extract_error_detail(response)
                status = response.status_code
                response.close()
                logger.error(
                    "Local LLM HTTP %d (%s %s): %s",
                    status,
                    self.config.provider,
                    url,
                    redact_sensitive_data(detail),
                )
                raise LocalLLMError(
                    f"Local LLM HTTP {status} ({self.config.provider}): {detail}",
                    status_code=status,
                    provider=self.config.provider,
                    endpoint=url,
                )

            return response

        logger.error(
            "Local LLM connection failed after retries (%s %s): %s",
            self.config.provider,
            url,
            redact_sensitive_data(str(last_exc)),
        )
        raise LocalLLMConnectionError(
            f"Failed to connect to {self.config.provider} at {url}: {last_exc}",
            provider=self.config.provider,
            endpoint=url,
        )


    def _default_copilot_model_label(self) -> str:
        norm_model = normalize_llm_model_name(self.config.model)
        if norm_model:
            return norm_model
        if self.config.provider == "m365_copilot":
            return "M365 Copilot Chat"
        if self.config.provider in ("copilot_studio", "copilot_directline"):
            schema = _clean_optional_str(self.config.ms_agent_schema)
            return schema or "Copilot Studio Agent"
        if self.config.provider == "security_copilot":
            return f"Security Copilot ({self.config.ms_security_workspace})"
        return self.config.provider


    def list_models(self) -> list[str]:
        """Return available model names/IDs or configured Copilot agent presets."""
        if self.config.provider not in SUPPORTED_LLM_PROVIDERS:
            from soclens.ai_providers.registry import get_ai_provider

            plugin = get_ai_provider(self.config.provider)
            if plugin is not None and not plugin.is_builtin_transport:
                return list(plugin.list_models(self))

        if self.is_copilot_provider:
            names: list[str] = [
                preset.name
                for preset in self.config.agent_presets
                if preset.provider == self.config.provider
            ]
            default_label = self._default_copilot_model_label()
            if default_label not in names:
                names.insert(0, default_label)
            return names

        if self.config.provider == "gemini":
            base_url = self._endpoint_url("models")
            models_out: list[str] = []
            seen_models: set[str] = set()
            next_token: str | None = None
            for _page in range(5):
                url = (
                    f"{base_url}?pageToken={quote(next_token, safe='')}"
                    if next_token
                    else base_url
                )
                response = self._request("GET", url)
                try:
                    payload = response.json()
                except ValueError as exc:
                    raise LocalLLMError(
                        f"Invalid JSON returned by {url}: {exc}",
                        status_code=response.status_code,
                        provider=self.config.provider,
                        endpoint=url,
                    ) from exc
                finally:
                    response.close()

                if not isinstance(payload, dict):
                    break
                raw_items = payload.get("models")
                if isinstance(raw_items, list):
                    for item in raw_items:
                        if isinstance(item, dict):
                            methods = item.get("supportedGenerationMethods")
                            if (
                                isinstance(methods, list)
                                and methods
                                and "generateContent" not in methods
                            ):
                                continue
                            candidate = item.get("name") or item.get("id")
                        elif isinstance(item, str):
                            candidate = item
                        else:
                            candidate = None
                        if isinstance(candidate, str):
                            cleaned = self._normalize_gemini_model_id(candidate)
                            if cleaned and cleaned not in seen_models:
                                seen_models.add(cleaned)
                                models_out.append(cleaned)
                raw_next = payload.get("nextPageToken")
                next_token = str(raw_next).strip() if isinstance(raw_next, str) else ""
                if not next_token:
                    break
            return models_out

        url = self._endpoint_url("models")
        response = self._request("GET", url)
        try:
            payload = response.json()
        except ValueError as exc:
            raise LocalLLMError(
                f"Invalid JSON returned by {url}: {exc}",
                status_code=response.status_code,
                provider=self.config.provider,
                endpoint=url,
            ) from exc
        finally:
            response.close()

        models: list[str] = []
        seen: set[str] = set()
        if isinstance(payload, dict):
            raw_items = (
                payload.get("models")
                if self.config.provider == "ollama"
                else payload.get("data")
            )
            if isinstance(raw_items, list):
                for item in raw_items:
                    if isinstance(item, dict):
                        candidate = (
                            item.get("name") or item.get("model")
                            if self.config.provider == "ollama"
                            else item.get("id") or item.get("name")
                        )
                    elif isinstance(item, str):
                        candidate = item
                    else:
                        candidate = None
                    if isinstance(candidate, str):
                        cleaned = candidate.strip()
                        if cleaned and cleaned not in seen:
                            seen.add(cleaned)
                            models.append(cleaned)
        return models


    def check_connection(self) -> dict[str, Any]:
        """Probe the configured LLM or Microsoft Copilot endpoint and return a health summary."""
        if self.is_copilot_provider:
            transport = self._get_copilot_transport()
            result = transport.check_connection()
            if result.get("ok"):
                presets = self.list_models()
                existing = list(result.get("models") or [])
                merged = list(dict.fromkeys([*presets, *existing]))
                result["models"] = merged
            return result

        try:
            models = self.list_models()
            return {
                "ok": True,
                "provider": self.config.provider,
                "base_url": self.config.base_url,
                "models": models,
                "error": None,
            }
        except LocalLLMError as exc:
            return {
                "ok": False,
                "provider": self.config.provider,
                "base_url": self.config.base_url,
                "models": [],
                "error": str(exc),
            }


    @staticmethod
    def _normalize_tool_calls(raw_tool_calls: Any) -> list[dict[str, Any]]:
        """Normalize Ollama or OpenAI tool_calls into canonical OpenAI function-call dicts."""
        if not isinstance(raw_tool_calls, Sequence) or isinstance(raw_tool_calls, (str, bytes)):
            return []
        normalized: list[dict[str, Any]] = []
        for idx, item in enumerate(raw_tool_calls, start=1):
            if not isinstance(item, Mapping):
                continue
            fn_raw = item.get("function")
            fn = fn_raw if isinstance(fn_raw, Mapping) else item
            name = str(fn.get("name") or "").strip()
            if not name:
                continue
            raw_args = fn.get("arguments")
            if isinstance(raw_args, Mapping):
                args_str = json.dumps(dict(raw_args), ensure_ascii=False, default=str)
            elif isinstance(raw_args, str):
                args_str = raw_args.strip() or "{}"
            elif raw_args is None:
                args_str = "{}"
            else:
                args_str = json.dumps(raw_args, ensure_ascii=False, default=str)
            call_id = str(item.get("id") or f"call_{idx}").strip() or f"call_{idx}"
            normalized.append(
                {
                    "id": call_id,
                    "type": "function",
                    "function": {"name": name, "arguments": args_str},
                }
            )
        return normalized


    def _format_outgoing_message(self, msg: Mapping[str, Any]) -> dict[str, Any]:
        """Format a canonical message dict for Ollama or OpenAI-compatible chat endpoints."""
        role = str(msg.get("role") or "user").strip()
        raw_content = msg.get("content")
        content = "" if raw_content is None else str(raw_content)
        out: dict[str, Any] = {"role": role, "content": content}

        if role == "assistant":
            raw_tcs = msg.get("tool_calls")
            if isinstance(raw_tcs, Sequence) and not isinstance(raw_tcs, (str, bytes)) and raw_tcs:
                if self.config.provider == "ollama":
                    ollama_tcs: list[dict[str, Any]] = []
                    for tc in raw_tcs:
                        if not isinstance(tc, Mapping):
                            continue
                        fn_raw = tc.get("function")
                        fn = fn_raw if isinstance(fn_raw, Mapping) else tc
                        name = str(fn.get("name") or "").strip()
                        if not name:
                            continue
                        raw_args = fn.get("arguments")
                        args_dict: dict[str, Any] = {}
                        if isinstance(raw_args, Mapping):
                            args_dict = dict(raw_args)
                        elif isinstance(raw_args, str):
                            stripped_args = raw_args.strip()
                            if stripped_args:
                                try:
                                    parsed_args = json.loads(stripped_args)
                                    if isinstance(parsed_args, Mapping):
                                        args_dict = dict(parsed_args)
                                except ValueError:
                                    args_dict = {}
                        ollama_tcs.append({"function": {"name": name, "arguments": args_dict}})
                    if ollama_tcs:
                        out["tool_calls"] = ollama_tcs
                else:
                    norm_tcs = self._normalize_tool_calls(raw_tcs)
                    if norm_tcs:
                        out["tool_calls"] = norm_tcs
        elif role == "tool":
            if self.config.provider == "ollama":
                tool_name = msg.get("tool_name") or msg.get("name")
                if tool_name:
                    out["tool_name"] = str(tool_name)
            else:
                if msg.get("tool_call_id"):
                    out["tool_call_id"] = str(msg["tool_call_id"])
                tool_name = msg.get("name") or msg.get("tool_name")
                if tool_name:
                    out["name"] = str(tool_name)

        return out


    def chat(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        model: str | None = None,
        system_prompt: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        stream_callback: Callable[[str], None] | None = None,
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
        conversation_id: str | None = None,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: str | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Send a chat completion request (streaming or non-streaming)."""
        if not messages:
            raise LocalLLMConfigError("At least one chat message is required.")

        if self.config.provider not in SUPPORTED_LLM_PROVIDERS:
            from soclens.ai_providers.registry import get_ai_provider

            plugin = get_ai_provider(self.config.provider)
            if plugin is not None and not plugin.is_builtin_transport:
                return plugin.chat_turn(
                    self,
                    messages,
                    model=model,
                    system_prompt=system_prompt,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    tools=tools,
                    tool_choice=tool_choice,
                    stream_callback=stream_callback,
                    thinking_callback=thinking_callback,
                    status_callback=status_callback,
                    conversation_id=conversation_id,
                )

        if self.is_copilot_provider:
            raw_model_arg = model
            explicit_label = normalize_llm_model_name(model)
            config_label = normalize_llm_model_name(self.config.model)
            selected_label = explicit_label or config_label or self._default_copilot_model_label()
            fallback_reason = ""
            if explicit_label is None:
                if raw_model_arg is not None and str(raw_model_arg).strip():
                    fallback_reason = f"sentinel_model:{str(raw_model_arg).strip()}"
                elif config_label is None:
                    fallback_reason = "default_copilot_label"
            logger.info(
                "LocalLLMClient.chat provider=%s selected_model=%s fallback_reason=%s",
                self.config.provider,
                selected_label,
                fallback_reason or "none",
            )
            last_role = str(messages[-1].get("role") or "").strip().lower()
            if last_role == "tool":
                trailing_tools: list[Mapping[str, Any]] = []
                for msg in reversed(messages):
                    if str(msg.get("role") or "").strip().lower() == "tool":
                        trailing_tools.append(msg)
                    else:
                        break
                trailing_tools.reverse()
                tool_blocks: list[str] = []
                for tmsg in trailing_tools:
                    tname = str(tmsg.get("name") or tmsg.get("tool_name") or "tool").strip()
                    tcontent = str(tmsg.get("content") or "").strip()
                    if "<tool_result" in tcontent or "[Tool Result" in tcontent:
                        tool_blocks.append(tcontent)
                    else:
                        tool_blocks.append(f"[Tool Result: {tname}]\n{tcontent}")
                latest_user = "\n\n".join(b for b in tool_blocks if b).strip()
                if not latest_user:
                    latest_user = str(messages[-1].get("content") or "").strip()
            else:
                # Extract latest user prompt and, when no server conversation_id exists,
                # preserve bounded prior conversation turns so multi-turn context isn't lost.
                latest_idx = -1
                latest_user = ""
                for idx in range(len(messages) - 1, -1, -1):
                    msg = messages[idx]
                    if str(msg.get("role") or "user").strip().lower() == "user":
                        candidate = str(msg.get("content") or "").strip()
                        if candidate:
                            latest_idx = idx
                            latest_user = candidate
                            break
                if not latest_user:
                    latest_idx = len(messages) - 1
                    latest_user = str(messages[-1].get("content") or "").strip()

                prior_block = ""
                active_conv_id = (conversation_id or "").strip() or self.conversation_id
                if not active_conv_id and latest_idx > 0:
                    history_lines: list[str] = []
                    total_chars = 0
                    for prev in messages[max(0, latest_idx - 8) : latest_idx]:
                        role = str(prev.get("role") or "").strip().lower()
                        if role not in ("user", "assistant"):
                            continue
                        content_str = str(prev.get("content") or "").strip()
                        if not content_str:
                            continue
                        label = "Analyst" if role == "user" else "Assistant"
                        snippet = content_str[:800]
                        entry = f"{label}: {snippet}"
                        if total_chars + len(entry) > 3600:
                            break
                        history_lines.append(entry)
                        total_chars += len(entry)
                    if history_lines:
                        prior_block = "[Prior Conversation Context]\n" + "\n".join(history_lines)

                if prior_block:
                    latest_user = f"{prior_block}\n\n[Current Turn]\n{latest_user}"

            transport = self._get_copilot_transport()
            had_active_conv = bool(
                (conversation_id or "").strip() or getattr(transport, "conversation_id", None)
            )
            clean_system = (system_prompt or "").strip()
            freeform_sys = SOC_PROMPT_TEMPLATES["freeform"]["system_prompt"].strip()
            if clean_system and clean_system != freeform_sys:
                if had_active_conv and len(clean_system) > 900:
                    turn_text = (
                        "[Reminder: Follow the Analyst Instructions from Turn 1. "
                        "Do NOT run Python/Code Interpreter scripts; reply directly or emit <tool_call> JSON.]\n\n"
                        f"{latest_user}"
                    )
                else:
                    turn_text = f"[Analyst Instructions]\n{clean_system}\n\n{latest_user}"
            else:
                turn_text = latest_user
            turn_text = compact_copilot_context_text(turn_text)
            turn_kwargs: dict[str, Any] = {
                "conversation_id": conversation_id,
                "stream_callback": stream_callback,
                "model_label": selected_label,
            }
            try:
                turn_sig = inspect.signature(transport.send_turn)
                accepts_var_kw = any(
                    p.kind == inspect.Parameter.VAR_KEYWORD
                    for p in turn_sig.parameters.values()
                )
                if accepts_var_kw or "thinking_callback" in turn_sig.parameters:
                    turn_kwargs["thinking_callback"] = thinking_callback
                if accepts_var_kw or "status_callback" in turn_sig.parameters:
                    turn_kwargs["status_callback"] = status_callback
            except (TypeError, ValueError):
                if isinstance(transport, CopilotStudioD2ETransport):
                    turn_kwargs["thinking_callback"] = thinking_callback
            copilot_res = transport.send_turn(turn_text, **turn_kwargs)
            if isinstance(copilot_res, dict) and isinstance(copilot_res.get("content"), str):
                vis_cp, think_cp = _extract_think_tags(copilot_res["content"])
                if think_cp:
                    copilot_res = dict(copilot_res)
                    copilot_res["content"] = vis_cp
                    existing_think = str(copilot_res.get("thinking") or "").strip()
                    if existing_think and think_cp not in existing_think:
                        copilot_res["thinking"] = f"{existing_think}\n{think_cp}"
                    elif not existing_think:
                        copilot_res["thinking"] = think_cp
                    if not vis_cp.strip():
                        copilot_res["thinking_only"] = True
                        copilot_res["done"] = False
                    if thinking_callback is not None:
                        thinking_callback(think_cp)
            if (
                isinstance(copilot_res, Mapping)
                and not is_in_orchestrator_transcript_scope()
                and not type(self.session).__module__.startswith("unittest.mock")
                and not type(getattr(self.session, "request", None)).__module__.startswith("unittest.mock")
            ):
                append_standalone_llm_transcript(
                    provider=self.config.provider,
                    model=selected_label,
                    system_prompt=system_prompt,
                    messages=messages,
                    turn_text=turn_text,
                    response=copilot_res,
                )
            return copilot_res

        raw_model_arg = model
        explicit_model = normalize_llm_model_name(model)
        config_model = normalize_llm_model_name(self.config.model)
        fallback_reason = ""
        if explicit_model:
            selected_model = explicit_model
        elif config_model:
            selected_model = config_model
            if raw_model_arg is not None and str(raw_model_arg).strip():
                fallback_reason = f"sentinel_model:{str(raw_model_arg).strip()}"
            elif raw_model_arg is not None:
                fallback_reason = "empty_model_arg"
        elif self.config.provider == "gemini":
            selected_model = DEFAULT_GEMINI_MODEL
            if raw_model_arg is not None and str(raw_model_arg).strip():
                fallback_reason = f"sentinel_model:{str(raw_model_arg).strip()}"
            else:
                fallback_reason = "gemini_default_fallback"
        else:
            selected_model = ""
        if not selected_model:
            raise LocalLLMConfigError(
                "No local LLM model specified. Set 'Default AI / LLM Model' in Settings (0), "
                "set RF_LLM_MODEL, or pass model explicitly."
            )
        if fallback_reason:
            logger.warning(
                "LocalLLMClient.chat provider=%s selected_model=%s fallback_reason=%s",
                self.config.provider,
                selected_model,
                fallback_reason,
            )
        else:
            logger.info(
                "LocalLLMClient.chat provider=%s selected_model=%s fallback_reason=none",
                self.config.provider,
                selected_model,
            )

        eff_temp = self.config.temperature if temperature is None else float(temperature)
        eff_max_tokens = self.config.max_tokens if max_tokens is None else int(max_tokens)
        streaming = stream_callback is not None
        tool_list = [dict(t) for t in tools] if tools else []

        if self.config.provider == "gemini":
            url = self._endpoint_url(
                "chat_stream" if streaming else "chat", model=selected_model
            )
            payload = self._build_gemini_payload(
                messages,
                system_prompt=system_prompt,
                temperature=eff_temp,
                max_tokens=eff_max_tokens,
                tools=tool_list,
                tool_choice=tool_choice,
            )
        else:
            full_messages: list[dict[str, Any]] = []
            clean_system = (system_prompt or "").strip()
            if clean_system:
                if not (
                    messages
                    and messages[0].get("role") == "system"
                    and str(messages[0].get("content") or "").strip() == clean_system
                ):
                    full_messages.append({"role": "system", "content": clean_system})
            for msg in messages:
                full_messages.append(self._format_outgoing_message(msg))

            url = self._endpoint_url("chat")
            if self.config.provider == "ollama":
                options: dict[str, Any] = {"temperature": eff_temp}
                if eff_max_tokens is not None:
                    options["num_predict"] = eff_max_tokens
                payload = {
                    "model": selected_model,
                    "messages": full_messages,
                    "stream": streaming,
                    "options": options,
                }
                if tool_list:
                    payload["tools"] = tool_list
            else:
                payload = {
                    "model": selected_model,
                    "messages": full_messages,
                    "stream": streaming,
                    "temperature": eff_temp,
                }
                if eff_max_tokens is not None:
                    payload["max_tokens"] = eff_max_tokens
                if tool_list:
                    payload["tools"] = tool_list
                    if tool_choice is not None:
                        payload["tool_choice"] = (
                            dict(tool_choice) if isinstance(tool_choice, Mapping) else tool_choice
                        )

        response = self._request(
            "POST",
            url,
            json_payload=payload,
            stream=streaming,
            status_callback=status_callback,
        )
        try:
            if streaming:
                res = self._consume_stream(
                    response,
                    selected_model=selected_model,
                    url=url,
                    stream_callback=stream_callback,
                    thinking_callback=thinking_callback,
                    status_callback=status_callback,
                )
                self._check_cancelled(url)
                if (
                    isinstance(res, Mapping)
                    and not is_in_orchestrator_transcript_scope()
                    and not type(self.session).__module__.startswith("unittest.mock")
                    and not type(getattr(self.session, "request", None)).__module__.startswith("unittest.mock")
                ):
                    append_standalone_llm_transcript(
                        provider=self.config.provider,
                        model=selected_model,
                        system_prompt=system_prompt,
                        messages=messages,
                        response=res,
                    )
                return res
            res = self._consume_non_stream(
                response,
                selected_model=selected_model,
                url=url,
                thinking_callback=thinking_callback,
                status_callback=status_callback,
            )
            self._check_cancelled(url)
            if (
                isinstance(res, Mapping)
                and not is_in_orchestrator_transcript_scope()
                and not type(self.session).__module__.startswith("unittest.mock")
                and not type(getattr(self.session, "request", None)).__module__.startswith("unittest.mock")
            ):
                append_standalone_llm_transcript(
                    provider=self.config.provider,
                    model=selected_model,
                    system_prompt=system_prompt,
                    messages=messages,
                    response=res,
                )
            return res
        finally:
            response.close()


    def analyze_with_template(
        self,
        template_key: str,
        content: str,
        *,
        extra_instruction: str = "",
        model: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        stream_callback: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Run a structured SOC prompt template over the provided content."""
        key = template_key.strip().lower()
        template = SOC_PROMPT_TEMPLATES.get(key)
        if template is None:
            available = ", ".join(SOC_PROMPT_TEMPLATES.keys())
            raise LocalLLMConfigError(
                f"Unknown SOC prompt template '{template_key}'. Available: {available}"
            )

        if content.strip():
            system_prompt, user_content = build_copilot_prompt(
                key,
                content,
                extra_instruction=extra_instruction,
            )
        else:
            extra = extra_instruction.strip()
            if not extra:
                raise LocalLLMConfigError("Prompt content cannot be empty.")
            system_prompt = template["system_prompt"]
            user_content = f"Additional analyst instructions:\n{extra}"

        return self.chat(
            [{"role": "user", "content": user_content}],
            model=model,
            system_prompt=system_prompt,
            temperature=temperature,
            max_tokens=max_tokens,
            stream_callback=stream_callback,
        )


    def summarize_attack_chain(
        self,
        context: str | PivotPayload | Mapping[str, Any],
        *,
        extra_instruction: str = "",
        model: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        stream_callback: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Summarize a bundled [ES + Tenant + S1 + RF] triage context into an attack chain."""
        rendered = format_llm_copilot_context(context)
        return self.analyze_with_template(
            "summarize_attack_chain",
            rendered,
            extra_instruction=extra_instruction,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            stream_callback=stream_callback,
        )


    def draft_closing_note(
        self,
        context: str | PivotPayload | Mapping[str, Any],
        *,
        extra_instruction: str = "",
        model: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        stream_callback: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Draft a concise closing note from a bundled [ES + Tenant + S1 + RF] triage context."""
        rendered = format_llm_copilot_context(context)
        return self.analyze_with_template(
            "draft_closing_note",
            rendered,
            extra_instruction=extra_instruction,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            stream_callback=stream_callback,
        )
