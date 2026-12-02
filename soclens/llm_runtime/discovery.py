"""Concurrent multi-provider AI model discovery across configured LLM backends."""

from __future__ import annotations

import threading
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from soclens.agent.audit import redact_sensitive_data
from soclens.core_config.config import (
    SUPPORTED_LLM_PROVIDERS,
    ConfigurationError,
    CopilotAgentPreset,
    _clean_optional_str,
    _normalize_llm_provider,
    get_local_llm_config,
    parse_copilot_agent_presets,
)
from soclens.core_config.settings import get_effective_setting

from .client import LocalLLMClient
from .errors_templates import logger


@dataclass(frozen=True)
class ProviderModelsResult:
    """Result of querying available models/agents from a single AI provider."""

    provider: str
    ok: bool
    models: tuple[str, ...] = ()
    base_url: str = ""
    error: str | None = None


def discover_available_ai_models(
    *,
    providers: Sequence[str] | None = None,
    selected_provider: str | None = None,
    base_url_override: str | None = None,
    gemini_api_key: str | None = None,
    llm_api_key: str | None = None,
    visible_providers: tuple[str, ...] | None = None,
    ms_copilot_auth_mode: str | None = None,
    ms_copilot_bearer_token: str | None = None,
    ms_copilot_token_endpoint: str | None = None,
    ms_copilot_directline_secret: str | None = None,
    ms_copilot_agents_json: str | None = None,
    ms_copilot_d2e_url: str | None = None,
    ms_copilot_environment_id: str | None = None,
    ms_copilot_agent_schema: str | None = None,
    ms_copilot_tenant_id: str | None = None,
    ms_copilot_client_id: str | None = None,
    ms_copilot_client_secret: str | None = None,
    ms_copilot_client_cert_path: str | None = None,
    ms_copilot_account: str | None = None,
    ms_copilot_oauth_scope: str | None = None,
    ms_copilot_authority_host: str | None = None,
    verify_ssl: bool | str | None = None,
    timeout: float = 4.0,
    stop_event: threading.Event | None = None,
) -> list[ProviderModelsResult]:
    """Query available models/agents across configured AI providers concurrently."""
    base_cfg = get_local_llm_config()
    eff_visible = visible_providers if visible_providers is not None else base_cfg.visible_providers
    allowed: set[str] = set(eff_visible) if eff_visible else set(SUPPORTED_LLM_PROVIDERS)

    norm_selected = ""
    if _clean_optional_str(selected_provider):
        try:
            norm_selected = _normalize_llm_provider(selected_provider)
        except ConfigurationError:
            norm_selected = ""

    eff_gemini_key = (
        _clean_optional_str(gemini_api_key)
        or _clean_optional_str(get_effective_setting("gemini_api_key"))
        or (_clean_optional_str(llm_api_key) if norm_selected == "gemini" else None)
    )
    eff_llm_key = _clean_optional_str(llm_api_key) or _clean_optional_str(
        get_effective_setting("rf_llm_api_key")
    )
    eff_base_override = _clean_optional_str(base_url_override)
    eff_ms_token = _clean_optional_str(ms_copilot_bearer_token) or _clean_optional_str(
        get_effective_setting("ms_copilot_bearer_token")
    )
    eff_ms_ep = _clean_optional_str(ms_copilot_token_endpoint) or _clean_optional_str(
        get_effective_setting("ms_copilot_token_endpoint")
    )
    eff_ms_dl_secret = _clean_optional_str(ms_copilot_directline_secret) or _clean_optional_str(
        get_effective_setting("ms_copilot_directline_secret")
    )
    eff_ms_d2e_url = _clean_optional_str(ms_copilot_d2e_url) or _clean_optional_str(
        get_effective_setting("ms_copilot_d2e_url")
    )
    eff_ms_env_id = _clean_optional_str(ms_copilot_environment_id) or _clean_optional_str(
        get_effective_setting("ms_copilot_environment_id")
    )
    eff_ms_schema = _clean_optional_str(ms_copilot_agent_schema) or _clean_optional_str(
        get_effective_setting("ms_copilot_agent_schema")
    )
    eff_ms_tenant = _clean_optional_str(ms_copilot_tenant_id) or _clean_optional_str(
        get_effective_setting("ms_copilot_tenant_id")
    )
    eff_ms_client = _clean_optional_str(ms_copilot_client_id) or _clean_optional_str(
        get_effective_setting("ms_copilot_client_id")
    )
    eff_ms_secret = _clean_optional_str(ms_copilot_client_secret) or _clean_optional_str(
        get_effective_setting("ms_copilot_client_secret")
    )
    eff_ms_cert = _clean_optional_str(ms_copilot_client_cert_path) or _clean_optional_str(
        get_effective_setting("ms_copilot_client_cert_path")
    )
    eff_ms_auth_mode = (
        _clean_optional_str(ms_copilot_auth_mode)
        or _clean_optional_str(get_effective_setting("ms_copilot_auth_mode"))
        or "token"
    ).lower()
    if ms_copilot_agents_json is not None:
        try:
            eff_presets: tuple[CopilotAgentPreset, ...] = parse_copilot_agent_presets(ms_copilot_agents_json)
        except ConfigurationError:
            eff_presets = ()
    else:
        eff_presets = base_cfg.agent_presets

    targets: list[str] = []
    if providers is not None:
        for raw_p in providers:
            if not _clean_optional_str(raw_p):
                continue
            try:
                norm_p = _normalize_llm_provider(raw_p)
            except ConfigurationError:
                continue
            if norm_p not in targets:
                targets.append(norm_p)
    else:
        if norm_selected:
            targets.append(norm_selected)
        if "gemini" in allowed and eff_gemini_key and "gemini" not in targets:
            targets.append("gemini")
        if "ollama" in allowed and "ollama" not in targets:
            targets.append("ollama")
        if (
            "openai" in allowed
            and "openai" not in targets
            and (
                eff_base_override
                or eff_llm_key
                or _clean_optional_str(get_effective_setting("rf_llm_base_url"))
            )
        ):
            targets.append("openai")
        has_ms_non_token_auth = (
            eff_ms_auth_mode in ("az_cli", "pac_cli")
            or (eff_ms_auth_mode in ("entra_interactive", "entra_device_code") and bool(eff_ms_client))
            or (
                eff_ms_auth_mode == "entra_client_credentials"
                and bool(eff_ms_tenant and eff_ms_client and (eff_ms_secret or eff_ms_cert))
            )
        )
        for cp in ("copilot_directline", "copilot_studio", "m365_copilot", "security_copilot"):
            if cp not in allowed or cp in targets:
                continue
            has_preset = any(preset.provider == cp for preset in eff_presets)
            has_creds = (
                (cp == "copilot_directline" and bool(eff_ms_ep or eff_ms_dl_secret))
                or (
                    cp == "copilot_studio"
                    and bool(eff_ms_d2e_url or eff_ms_ep or (eff_ms_env_id and eff_ms_schema))
                )
                or (cp in ("m365_copilot", "security_copilot") and (bool(eff_ms_token) or has_ms_non_token_auth))
            )
            if has_preset or has_creds:
                targets.append(cp)

    if not targets:
        logger.debug("AI model discovery skipped: no target providers")
        return []

    logger.debug("AI model discovery starting for providers=%s", targets)

    def _probe(prov: str) -> ProviderModelsResult:
        if stop_event is not None and stop_event.is_set():
            return ProviderModelsResult(provider=prov, ok=False, models=(), error="Cancelled")
        logger.debug("Probing AI provider=%s", prov)
        prov_base_url = (
            eff_base_override
            if (eff_base_override and (prov == norm_selected or (not norm_selected and prov in ("ollama", "openai", "copilot_studio", "copilot_directline"))))
            else None
        )
        prov_api_key = (
            eff_gemini_key
            if prov == "gemini"
            else (eff_llm_key if prov in ("ollama", "openai") else None)
        )
        try:
            cfg = get_local_llm_config(
                provider=prov,
                base_url=prov_base_url,
                api_key=prov_api_key,
                timeout=timeout,
                verify_ssl=verify_ssl,
                ms_auth_mode=ms_copilot_auth_mode,
                ms_bearer_token=ms_copilot_bearer_token,
                ms_token_endpoint=ms_copilot_token_endpoint,
                ms_directline_secret=ms_copilot_directline_secret,
                ms_d2e_url=ms_copilot_d2e_url,
                ms_environment_id=ms_copilot_environment_id,
                ms_agent_schema=ms_copilot_agent_schema,
                ms_tenant_id=ms_copilot_tenant_id,
                ms_client_id=ms_copilot_client_id,
                ms_client_secret=ms_copilot_client_secret,
                ms_client_cert_path=ms_copilot_client_cert_path,
                ms_account=ms_copilot_account,
                ms_oauth_scope=ms_copilot_oauth_scope,
                ms_authority_host=ms_copilot_authority_host,
                agent_presets=eff_presets if eff_presets else None,
            )
        except Exception as exc:
            err_msg = str(redact_sensitive_data(str(exc)))
            logger.warning("AI model discovery config failed for %s: %s", prov, err_msg)
            return ProviderModelsResult(provider=prov, ok=False, models=(), error=str(exc))

        if prov == "gemini" and not cfg.api_key:
            logger.info("AI model discovery skipped %s: No Gemini API key configured", prov)
            return ProviderModelsResult(
                provider=prov,
                ok=False,
                models=(),
                base_url=cfg.base_url,
                error="No Gemini API key configured",
            )
        try:
            with LocalLLMClient(cfg, stop_event=stop_event) as client:
                models = client.list_models()
            logger.info(
                "AI model discovery %s (%s): discovered %d model(s)",
                prov,
                cfg.base_url,
                len(models),
            )
            return ProviderModelsResult(
                provider=prov,
                ok=True,
                models=tuple(models),
                base_url=cfg.base_url,
            )
        except Exception as exc:
            err_msg = str(redact_sensitive_data(str(exc)))
            logger.warning(
                "AI model discovery failed for %s (%s): %s",
                prov,
                cfg.base_url,
                err_msg,
            )
            return ProviderModelsResult(
                provider=prov,
                ok=False,
                models=(),
                base_url=cfg.base_url,
                error=str(exc),
            )

    if len(targets) == 1:
        return [_probe(targets[0])]
    with ThreadPoolExecutor(max_workers=min(4, len(targets)), thread_name_prefix="soclens-ai-models") as pool:
        return list(pool.map(_probe, targets))
